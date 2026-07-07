import json
from configparser import NoOptionError

import redis

import cowrie.core.output
from cowrie.core.config import CowrieConfig


class Output(cowrie.core.output.Output):
    """
    Redis output — writes Cowrie events to a Redis STREAM (XADD)
    in the same flat key-value format expected by the pipeline enricher.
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

        stream_event = {
            "timestamp": event.get("timestamp", ""),
            "honeypot": event.get("protocol", "ssh"),
            "event_type": event.get("eventid", "unknown"),
            "src_ip": event.get("src_ip", ""),
            "src_port": str(event.get("src_port", "")),
            "raw": event.get("message", ""),
        }

        data_keys = {k: v for k, v in event.items() if k not in stream_event}
        stream_event["data"] = json.dumps(data_keys) if data_keys else "{}"

        self.redis.xadd(self.keyname, stream_event, maxlen=100000)
