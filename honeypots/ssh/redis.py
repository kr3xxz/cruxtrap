"""Cowrie Redis output plugin — writes events to Redis stream with origin classification.

Telemetry origin is classified at the earliest possible point based on
the connection characteristics:
  - Loopback (127.0.0.1, ::1): healthcheck
  - All other sources: attacker

This is classification, not filtering. Events flow through the entire
pipeline regardless of origin. Downstream components use origin to
make informed decisions about campaigns, alerts, and investigations.
"""

import json
from configparser import NoOptionError

import redis

import cowrie.core.output
from cowrie.core.config import CowrieConfig


HEALTHCHECK_SOURCES = frozenset({"127.0.0.1", "::1", "localhost", "0.0.0.0"})


def classify_origin(src_ip: str) -> str:
    """Classify telemetry origin at the earliest possible point.

    Healthcheck connections originate from localhost/loopback addresses.
    All other connections are classified as attackers.

    This is NOT a filter. Events are still fully processed regardless of origin.
    """
    return "healthcheck" if src_ip in HEALTHCHECK_SOURCES else "attacker"


class Output(cowrie.core.output.Output):
    """
    Redis output — writes Cowrie events to a Redis STREAM (XADD)
    in the flat key-value format expected by the pipeline enricher.
    """

    def start(self):
        host: str = CowrieConfig.get("output_redis", "host")
        port: int = CowrieConfig.getint("output_redis", "port")

        try:
            db = CowrieConfig.getint("output_redis", "db")
        except NoOptionError:
            db = 0

        try:
            password = CowrieConfig.get("output_redis", "password")
        except NoOptionError:
            password = None

        self.redis = redis.StrictRedis(host=host, port=port, db=db, password=password)
        self.keyname = CowrieConfig.get("output_redis", "keyname")

    def stop(self):
        pass

    def write(self, event):
        for i in list(event):
            if i.startswith("log_"):
                del event[i]

        src_ip = event.get("src_ip", "")

        stream_event = {
            "timestamp": event.get("timestamp", ""),
            "honeypot": event.get("protocol", "ssh"),
            "event_type": event.get("eventid", "unknown"),
            "src_ip": src_ip,
            "src_port": str(event.get("src_port", "")),
            "raw": event.get("message", ""),
            "origin": classify_origin(src_ip),
        }

        data_keys = {k: v for k, v in event.items() if k not in stream_event}
        stream_event["data"] = json.dumps(data_keys) if data_keys else "{}"

        self.redis.xadd(self.keyname, stream_event, maxlen=100000)
