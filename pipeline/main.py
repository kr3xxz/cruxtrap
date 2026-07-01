"""Pipeline entrypoint — runs enricher, correlator, alerting, blocker, scorer, forecast, federation, and payload scanner."""
import os
import sys
import logging
import asyncio
import signal

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s %(message)s",
)
logger = logging.getLogger("pipeline.main")


async def run_pipeline():
    from pipeline.enricher import EventEnricher
    from pipeline.correlator import AttackerCorrelator
    from pipeline.alerting import AlertDispatcher
    from pipeline.blocker import AutoBlocker
    from pipeline.scorer import AttackerScorer
    from pipeline.forecast import AttackForecaster
    from pipeline.federation import FederationGossip
    from pipeline.payload_scanner import PayloadScanner
    from pipeline.session_recorder import SessionRecorder
    from pipeline.cross_ip_correlator import CrossIPCorrelator
    from pipeline.cowrie_bridge import CowrieSessionBridge
    from pipeline.session_cleanup import SessionCleanup

    enricher = EventEnricher()
    correlator = AttackerCorrelator()
    dispatcher = AlertDispatcher()
    blocker = AutoBlocker()
    scorer = AttackerScorer()
    forecaster = AttackForecaster()
    federation = FederationGossip()
    scanner = PayloadScanner()
    session_recorder = SessionRecorder()
    cross_ip = CrossIPCorrelator()
    cowrie_bridge = CowrieSessionBridge()
    session_cleanup = SessionCleanup()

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
            blocker.process_stream(),
            blocker.cleanup_expired(),
            scorer.process_stream(),
            forecaster.run_forever(),
            federation.run_forever(),
            scanner.process_stream(),
            session_recorder.process_streams(),
            cross_ip.process_stream(),
            cowrie_bridge.process_stream(),
            session_cleanup.run_forever(),
        )
    except Exception as e:
        logger.error(f"Pipeline error: {e}", exc_info=True)
    finally:
        await dispatcher.close()
        logger.info("Pipeline stopped")


async def _alert_listener(dispatcher: "AlertDispatcher", stop_event: asyncio.Event):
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
                for stream_name, messages in results:
                    for msg_id, msg_data in messages:
                        alert = dict(msg_data)
                        await dispatcher.dispatch(alert)
                    last_id = msg_id
        except Exception as e:
            if not stop_event.is_set():
                logger.error(f"Alert listener error: {e}")
            await asyncio.sleep(1)

    await r.aclose()


if __name__ == "__main__":
    asyncio.run(run_pipeline())
