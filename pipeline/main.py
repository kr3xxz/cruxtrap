"""Pipeline entrypoint — runs enricher, correlator, alerting, scorer, and session recording."""

import os
import sys
import asyncio
import signal

from typing import Any
from logging_config import configure_logging, get_logger

configure_logging()
logger = get_logger("pipeline.main")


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


async def run_pipeline():
    await _run_migrations()
    from pipeline import alerting
    from pipeline.enricher import EventEnricher
    from pipeline.correlator import AttackerCorrelator
    from pipeline.scorer import AttackerScorer
    from pipeline.session_recorder import SessionRecorder
    from pipeline.campaign_clusterer import CampaignClusterer

    enricher = EventEnricher()
    correlator = AttackerCorrelator()
    dispatcher = alerting.AlertDispatcher()
    scorer = AttackerScorer()
    session_recorder = SessionRecorder()
    campaign_clusterer = CampaignClusterer()

    stop_event = asyncio.Event()

    def shutdown():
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
            enricher.process_stream(),
            correlator.process_stream(),
            _alert_listener(dispatcher, stop_event),
            scorer.process_stream(),
            session_recorder.process_streams(),
            campaign_clusterer.run_forever(),
            correlator.cleanup_old_campaigns(),
        )
    except Exception as e:
        logger.error(f"Pipeline error: {e}", exc_info=True)
    finally:
        await dispatcher.close()
        logger.info("Pipeline stopped")


async def _alert_listener(dispatcher: Any, stop_event: asyncio.Event):
    import redis.asyncio as aioredis

    r = aioredis.Redis(
        host=os.environ.get("REDIS_HOST", "redis"),
        port=int(os.environ.get("REDIS_PORT", 6379)),
        decode_responses=True,
    )

    last_id = "0-0"
    while not stop_event.is_set():
        try:
            results = await r.xread({"honeypot:alerts": last_id}, count=10, block=3000)
            if results:
                for _stream_name, messages in results:
                    for msg_id, msg_data in messages:
                        alert = dict(msg_data)
                        await dispatcher.dispatch(alert)
                    last_id = msg_id
        except NameError:
            raise
        except Exception as e:
            if not stop_event.is_set():
                logger.error(f"Alert listener error: {e}")
            await asyncio.sleep(1)

    await r.aclose()


if __name__ == "__main__":
    asyncio.run(run_pipeline())
