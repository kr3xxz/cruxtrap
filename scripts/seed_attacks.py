"""Seed 1000+ synthetic attacks into the pipeline for testing."""

import os
import sys
import json
import asyncio
import random
from datetime import datetime, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ml.dataset import generate_dataset
from pipeline.canary import CanaryManager


async def seed_events(redis_host: str = "localhost", redis_port: int = 6379):
    import redis.asyncio as aioredis

    r = aioredis.Redis(host=redis_host, port=redis_port, decode_responses=True)

    try:
        await r.ping()
    except Exception as e:
        print(f"Redis connection failed: {e}")
        print("Make sure Redis is running. Try: docker compose up -d redis")
        return

    print("Generating 1000 synthetic attacks...")
    events = generate_dataset(1000)
    random.shuffle(events)

    # Add timestamps spread over the last 7 days
    for i, event in enumerate(events):
        ts = datetime.utcnow() - timedelta(
            days=random.randint(0, 6),
            hours=random.randint(0, 23),
            minutes=random.randint(0, 59),
        )
        event["timestamp"] = ts.isoformat()

    # Add some canary events
    canary = CanaryManager()
    canary.initialize_tokens()
    tokens = canary.get_tokens()
    for _ in range(5):
        token = random.choice(tokens)
        event = canary.trigger_token(
            token["token"],
            f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
        )
        ts = datetime.utcnow() - timedelta(hours=random.randint(0, 48))
        event["timestamp"] = ts.isoformat()
        events.append(event)

    print(f"Publishing {len(events)} events to Redis stream...")
    count = 0
    for event in events:
        try:
            stream_event = {}
            for k, v in event.items():
                if isinstance(v, (dict, list)):
                    stream_event[k] = json.dumps(v)
                elif isinstance(v, datetime):
                    stream_event[k] = v.isoformat()
                elif v is None:
                    stream_event[k] = ""
                else:
                    stream_event[k] = str(v)

            await r.xadd("honeypot:events", stream_event, maxlen=100000)
            count += 1
            if count % 100 == 0:
                print(f"  Published {count}/{len(events)} events...")
        except Exception as e:
            print(f"  Failed to publish: {e}")

    # Also add to enriched stream for direct pipeline consumption
    print("Adding events to enriched stream...")
    for event in events[:200]:
        country = random.choice(
            ["US", "CN", "RU", "BR", "IN", "DE", "GB", "NG", "VN", "IR"]
        )
        event.update(
            {
                "country": country,
                "city": random.choice(
                    ["Unknown", "Beijing", "Moscow", "Sao Paulo", "New York", "London"]
                ),
                "latitude": random.uniform(-60, 60),
                "longitude": random.uniform(-180, 180),
            }
        )
        stream_event = {}
        for k, v in event.items():
            if isinstance(v, (dict, list)):
                stream_event[k] = json.dumps(v)
            elif isinstance(v, datetime):
                stream_event[k] = v.isoformat()
            elif v is None:
                stream_event[k] = ""
            else:
                stream_event[k] = str(v)

        await r.xadd("honeypot:events:enriched", stream_event, maxlen=100000)

    await r.aclose()
    print(f"\nDone! Published {count} events.")
    print("Check the dashboard at http://localhost:5173")


def main():
    redis_host = os.environ.get("REDIS_HOST", "localhost")
    redis_port = int(os.environ.get("REDIS_PORT", 6379))
    asyncio.run(seed_events(redis_host, redis_port))


if __name__ == "__main__":
    main()
