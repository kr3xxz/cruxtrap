import os
import json
import asyncio
import logging

import redis.asyncio as aioredis

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
CHANNEL = "honeypot:events"
STREAM = "honeypot:events"
MAXLEN = 100000

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s"
)
logger = logging.getLogger("cowrie_bridge")


async def bridge():
    r = aioredis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
    logger.info(f"Connected to Redis at {REDIS_HOST}:{REDIS_PORT}")

    pubsub = r.pubsub()
    await pubsub.subscribe(CHANNEL)
    logger.info(f"Subscribed to channel '{CHANNEL}'")

    count = 0
    last_log = 0

    async for message in pubsub.listen():
        try:
            if message["type"] != "message":
                continue

            data = message["data"]
            if isinstance(data, str):
                try:
                    event = json.loads(data)
                except json.JSONDecodeError:
                    event = {"raw": data}
            else:
                event = {"raw": str(data)}

            if "honeypot" not in event:
                event["honeypot"] = event.get("protocol", "ssh")

            stream_event = {}
            for k, v in event.items():
                if isinstance(v, (dict, list)):
                    stream_event[k] = json.dumps(v)
                elif v is None:
                    stream_event[k] = ""
                else:
                    stream_event[k] = str(v)

            await r.xadd(STREAM, stream_event, maxlen=MAXLEN)

            count += 1
            now = asyncio.get_event_loop().time()
            if count == 1 or (count > 0 and now - last_log > 60):
                logger.info(
                    f"Forwarded Cowrie event #{count} to stream (event_type={event.get('event_type', 'unknown')})"
                )
                last_log = now

        except Exception as e:
            logger.error(f"Bridge error: {e}", exc_info=True)
            await asyncio.sleep(5)


if __name__ == "__main__":
    asyncio.run(bridge())
