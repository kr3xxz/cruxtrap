"""Pipeline entrypoint — runs enricher, correlator, alerting, scorer, session recording,
campaign clustering, investigation threshold engine, and alert engine.

Architecture:
  Raw Events → Normalization → Fingerprinting → Detection
  Detection → Behavior Aggregation → Session Intelligence
  Session Intelligence → Investigation Threshold Engine → Investigation
  Investigation → Alert Engine → Campaign → Analyst Alert

All workers run concurrently with:
  - Graceful shutdown via SIGINT/SIGTERM
  - Structured logging with component context
  - Prometheus metrics for observability
  - Centralized connection management
"""

from __future__ import annotations

import os
import sys
import asyncio
import signal
from typing import TYPE_CHECKING

from logging_config import configure_logging, get_logger
from pipeline.metrics import PIPELINE_WORKER_UP

if TYPE_CHECKING:
    from pipeline.alerting import AlertDispatcher

configure_logging()
logger = get_logger("pipeline.main").bind(component="main")


async def _run_migrations():
    import subprocess

    try:
        result = subprocess.run(
            [sys.executable, "-m", "scripts.run_migrations"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if result.returncode == 0:
            logger.info("database schema is up to date")
        elif "No module named 'alembic'" in result.stderr:
            logger.warning("alembic not available, skipping migration")
        elif "DuplicateTable" in result.stderr:
            logger.info("tables already exist, continuing")
        else:
            logger.warning(f"migration warning: {result.stderr[:200]}")
    except Exception as e:
        logger.warning(f"migration skipped: {e}")


async def _run_worker(coro, name: str, stop_event: asyncio.Event):
    """Run a pipeline worker coroutine, tracking its up/down state."""
    PIPELINE_WORKER_UP.labels(component=name).set(1)
    logger.info("Starting worker", component=name)
    try:
        await coro
    except asyncio.CancelledError:
        logger.info("Worker cancelled", component=name)
    except Exception as e:
        logger.error("Worker failed", component=name, exc_info=True, error=str(e))
    finally:
        PIPELINE_WORKER_UP.labels(component=name).set(0)
        logger.info("Worker stopped", component=name)


async def run_pipeline():
    await _run_migrations()

    from pipeline import alerting
    from pipeline.enricher import EventEnricher
    from pipeline.correlator import AttackerCorrelator
    from pipeline.scorer import AttackerScorer
    from pipeline.session_recorder import SessionRecorder
    from pipeline.campaign_clusterer import CampaignClusterer
    from pipeline.alert_engine import AlertEngine

    enricher = EventEnricher()
    correlator = AttackerCorrelator()
    dispatcher = alerting.AlertDispatcher()
    alert_engine = AlertEngine()
    scorer = AttackerScorer()
    session_recorder = SessionRecorder()
    campaign_clusterer = CampaignClusterer()

    stop_event = asyncio.Event()

    def shutdown():
        if not stop_event.is_set():
            logger.info("Shutting down pipeline...")
            stop_event.set()

    loop = asyncio.get_event_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, shutdown)
        except NotImplementedError:
            pass

    try:
        logger.info("Starting pipeline services...")
        await asyncio.gather(
            _run_worker(enricher.process_stream(), "enricher", stop_event),
            _run_worker(correlator.process_stream(), "correlator", stop_event),
            _run_worker(_alert_listener(dispatcher, stop_event), "alerting", stop_event),
            _run_worker(alert_engine.process_investigations(), "alert_engine", stop_event),
            _run_worker(scorer.process_stream(), "scorer", stop_event),
            _run_worker(session_recorder.process_streams(), "session_recorder", stop_event),
            _run_worker(campaign_clusterer.run_forever(), "campaign_clusterer", stop_event),
            _run_worker(correlator.cleanup_old_campaigns(), "campaign_cleanup", stop_event),
        )
    except Exception as e:
        logger.error("Pipeline fatal error", exc_info=True, error=str(e))
    finally:
        await dispatcher.close()
        await alert_engine.close()
        logger.info("Pipeline stopped")


async def _alert_listener(dispatcher: AlertDispatcher, stop_event: asyncio.Event):
    import redis.asyncio as aioredis
    from pipeline.metrics import PIPELINE_EVENTS_PROCESSED

    r = aioredis.Redis(
        host=os.environ.get("REDIS_HOST", "redis"),
        port=int(os.environ.get("REDIS_PORT", 6379)),
        decode_responses=True,
        socket_connect_timeout=5,
        socket_keepalive=True,
    )

    last_id: str = "0-0"
    while not stop_event.is_set():
        try:
            results = await r.xread({"honeypot:alerts": last_id}, count=10, block=3000)
            if results:
                for _stream_name, messages in results:
                    for msg_id, msg_data in messages:
                        alert = dict(msg_data)
                        await dispatcher.dispatch(alert)
                        PIPELINE_EVENTS_PROCESSED.labels(component="alerting", status="success").inc()
                    last_id = msg_id
        except NameError:
            raise
        except Exception as e:
            if not stop_event.is_set():
                logger.error("Alert listener error", error=str(e))
            await asyncio.sleep(1)

    await r.aclose()


if __name__ == "__main__":
    asyncio.run(run_pipeline())