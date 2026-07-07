"""Redis Honeypot — Realistic Redis 7.2.4 server emulation with full RESP protocol."""

import os
import json
import asyncio
import logging
import random
import time
from datetime import datetime

from session_helper import SessionEmitter

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s"
)
logger = logging.getLogger("redis_honeypot")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
_START_TIME = time.time()
_RUN_ID = "".join(random.choices("0123456789abcdef", k=40))
_CLIENT_ID_COUNTER = 0

_FAKE_DB0 = {
    "user:session:abc123": '{"user_id":12345,"username":"john_doe","role":"admin","email":"john@company.com","last_login":"2026-06-24T15:30:00Z","ip":"10.0.1.50","mfa_enabled":true}',
    "user:session:def456": '{"user_id":12346,"username":"jane_smith","role":"user","email":"jane@company.com","last_login":"2026-06-24T14:22:00Z","ip":"10.0.1.51","mfa_enabled":false}',
    "user:session:ghi789": '{"user_id":12347,"username":"bob_johnson","role":"moderator","email":"bob@company.com","last_login":"2026-06-24T12:00:00Z","ip":"10.0.1.52","mfa_enabled":true}',
    "user:session:jkl012": '{"user_id":12348,"username":"alice_williams","role":"user","email":"alice@company.com","last_login":"2026-06-24T10:15:00Z","ip":"10.0.1.53","mfa_enabled":false}',
    "user:session:mno345": '{"user_id":12349,"username":"charlie_brown","role":"guest","email":"charlie@guest.com","last_login":"2026-06-23T22:00:00Z","ip":"192.168.1.100","mfa_enabled":false}',
    "user:profile:12345": '{"name":"John Doe","email":"john@company.com","department":"Engineering","title":"Senior Developer","phone":"+1-555-0101","location":"New York, NY","created_at":"2024-01-15T08:00:00Z"}',
    "user:profile:12346": '{"name":"Jane Smith","email":"jane@company.com","department":"Marketing","title":"Marketing Lead","phone":"+1-555-0102","location":"San Francisco, CA","created_at":"2024-02-20T09:00:00Z"}',
    "user:profile:12347": '{"name":"Bob Johnson","email":"bob@company.com","department":"Community","title":"Community Manager","phone":"+1-555-0103","location":"Austin, TX","created_at":"2024-03-10T10:00:00Z"}',
    "user:profile:12348": '{"name":"Alice Williams","email":"alice@company.com","department":"Design","title":"UX Designer","phone":"+1-555-0104","location":"Portland, OR","created_at":"2024-04-05T11:00:00Z"}',
    "user:token:abc123": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NSIsIm5hbWUiOiJKb2huIERvZSIsImlhdCI6MTcxODY0MzIwMCwiZXhwIjoxNzE4NzI5NjAwLCJyb2xlIjoiYWRtaW4ifQ.fakesig1",
    "user:token:def456": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NiIsIm5hbWUiOiJKYW5lIFNtaXRoIiwiaWF0IjoxNzE4NjQzMjAwLCJleHAiOjE3MTg3Mjk2MDAsInJvbGUiOiJ1c2VyIn0.fakesig2",
    "user:token:ghi789": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NyIsIm5hbWUiOiJCb2IgSiIsImlhdCI6MTcxODY0MzIwMCwiZXhwIjoxNzE4NzI5NjAwLCJyb2xlIjoibW9kZXJhdG9yIn0.fakesig3",
    "user:email:john@company.com": "12345",
    "user:email:jane@company.com": "12346",
    "user:email:bob@company.com": "12347",
    "user:email:admin@company.com": "12341",
    "user:email:devops@company.com": "12350",
    "user:prefs:12345": '{"theme":"dark","notifications":true,"language":"en","timezone":"America/New_York","items_per_page":50}',
    "user:prefs:12346": '{"theme":"light","notifications":true,"language":"en","timezone":"America/Los_Angeles","items_per_page":25}',
    "user:role:12345": "admin",
    "user:role:12346": "user",
    "user:role:12347": "moderator",
    "user:role:12348": "user",
    "user:role:12349": "guest",
    "cache:page:home": '<!DOCTYPE html><html><head><title>Our Platform</title></head><body><header><nav><a href="/">Home</a><a href="/about">About</a></nav></header><main><h1>Welcome</h1><p>System upgrade June 30 2026.</p></main></body></html>',
    "cache:page:about": "<!DOCTYPE html><html><head><title>About</title></head><body><main><h1>About Us</h1><p>Cloud solutions since 2020. 10K+ customers.</p></main></body></html>",
    "cache:page:contact": "<!DOCTYPE html><html><head><title>Contact</title></head><body><main><h1>Contact</h1><p>support@company.com</p></main></body></html>",
    "cache:page:pricing": "<!DOCTYPE html><html><head><title>Pricing</title></head><body><main><h1>Plans</h1><div>Starter $9.99/mo</div><div>Pro $29.99/mo</div><div>Enterprise $99.99/mo</div></main></body></html>",
    "cache:page:dashboard": "<!DOCTYPE html><html><head><title>Dashboard</title></head><body><main><h1>Dashboard</h1><div>Revenue: $45,200 | Users: 892 active | Orders: 156</div></main></body></html>",
    "cache:page:docs": "<!DOCTYPE html><html><head><title>API Docs</title></head><body><main><h1>API Reference</h1><pre>GET /api/v1/users\nPOST /api/v1/users</pre></main></body></html>",
    "cache:page:blog": "<!DOCTYPE html><html><head><title>Blog</title></head><body><main><article><h1>Scaling Redis</h1><p>Handling 100K+ ops/sec with clustering.</p></article></main></body></html>",
    "cache:api:users": '[{"id":12345,"name":"John","email":"john@company.com"},{"id":12346,"name":"Jane","email":"jane@company.com"},{"id":12347,"name":"Bob","email":"bob@company.com"}]',
    "cache:api:products": '[{"id":1,"name":"Widget Pro","price":29.99,"stock":142},{"id":2,"name":"Gadget X","price":49.99,"stock":87}]',
    "cache:api:orders": '[{"id":5001,"user":12345,"total":149.95,"status":"completed"},{"id":5002,"user":12346,"total":29.99,"status":"pending"}]',
    "cache:api:config": '{"app_name":"MyApp","version":"3.2.1","debug":false,"environment":"production"}',
    "cache:session:store": '{"active_sessions":3,"expired":0,"max_sessions":1000}',
    "cache:rate_limit:api": '{"remaining":950,"limit":1000,"reset":1718729600,"window":"1h"}',
    "cache:rate_limit:login": '{"remaining":3,"limit":5,"reset":1718646800,"window":"15m"}',
    "cache:rate_limit:email": '{"remaining":98,"limit":100,"reset":1718646800,"window":"1h"}',
    "cache:template:header": '<header><nav><a href="/">Home</a><a href="/about">About</a></nav></header>',
    "cache:template:footer": "<footer><p>&copy; 2026 Company Inc.</p></footer>",
    "cache:metrics:cpu": "23.5",
    "cache:metrics:memory": "67.2",
    "cache:metrics:requests": "14523",
    "cache:metrics:errors": "42",
    "cache:metrics:latency_p50": "12",
    "cache:metrics:latency_p99": "198",
    "queue:email:1": '{"to":"user@company.com","subject":"Welcome!","body":"Thank you for signing up."}',
    "queue:email:2": '{"to":"admin@company.com","subject":"Alert: High CPU","body":"CPU 94% on web-01"}',
    "queue:email:3": '{"to":"devops@company.com","subject":"Deploy Complete","body":"v3.2.1 deployed."}',
    "queue:email:4": '{"to":"billing@company.com","subject":"Invoice","body":"$299.99 due Jul 15"}',
    "queue:email:5": '{"to":"security@company.com","subject":"Security Alert","body":"50 failed logins from 185.220.101.x"}',
    "queue:notification:1": '{"user_id":12345,"type":"mention","message":"You were mentioned by @jane"}',
    "queue:notification:2": '{"user_id":12346,"type":"like","message":"Your post was liked"}',
    "queue:notification:3": '{"user_id":12347,"type":"system","message":"Maintenance in 1 hour"}',
    "queue:job:send_emails": "running",
    "queue:job:backup_db": "scheduled",
    "queue:job:generate_report": "pending",
    "queue:job:sync_data": "running",
    "queue:job:cleanup_temp": "completed",
    "queue:metrics:length": "42",
    "queue:metrics:processed": "15623",
    "queue:metrics:failed": "3",
    "queue:metrics:avg_duration": "1.2",
    "lock:deploy": "locked",
    "lock:backup": "unlocked",
    "lock:maintenance": "locked",
    "lock:cache_clear": "unlocked",
    "lock:migration": "unlocked",
    "lock:deploy:web": "locked",
    "lock:deploy:api": "unlocked",
    "lock:deploy:worker": "locked",
    "session:abc123": '{"user_id":12345,"ip":"10.0.1.50","created":1718643200,"expires":1718729600,"ua":"Mozilla/5.0 (Mac)"}',
    "session:def456": '{"user_id":12346,"ip":"10.0.1.51","created":1718643200,"expires":1718729600,"ua":"Mozilla/5.0 (Win)"}',
    "session:ghi789": '{"user_id":12347,"ip":"10.0.1.52","created":1718643200,"expires":1718729600,"ua":"Mozilla/5.0 (Linux)"}',
    "session:jkl012": '{"user_id":12348,"ip":"10.0.1.53","created":1718643200,"expires":1718729600,"ua":"Mozilla/5.0 (iPhone)"}',
    "session:mno345": '{"user_id":12349,"ip":"192.168.1.100","created":1718643200,"expires":1718729600,"ua":"Mozilla/5.0 (Android)"}',
    "ratelimit:api:10.0.1.50": '{"count":42,"remaining":958,"reset":1718729600,"window":"1h"}',
    "ratelimit:api:10.0.1.51": '{"count":15,"remaining":985,"reset":1718729600,"window":"1h"}',
    "ratelimit:api:10.0.1.52": '{"count":78,"remaining":922,"reset":1718729600,"window":"1h"}',
    "ratelimit:api:10.0.1.53": '{"count":156,"remaining":844,"reset":1718729600,"window":"1h"}',
    "ratelimit:login:john_doe": '{"attempts":2,"remaining":3,"locked_until":0}',
    "ratelimit:login:jane_smith": '{"attempts":0,"remaining":5,"locked_until":0}',
    "ratelimit:login:bob_johnson": '{"attempts":5,"remaining":0,"locked_until":1718647600}',
    "temp:weather:new_york": '{"temp":72,"feels_like":68,"humidity":65,"conditions":"partly cloudy"}',
    "temp:weather:london": '{"temp":62,"feels_like":60,"humidity":80,"conditions":"light rain"}',
    "temp:weather:tokyo": '{"temp":85,"feels_like":90,"humidity":70,"conditions":"sunny"}',
    "temp:weather:paris": '{"temp":68,"feels_like":66,"humidity":55,"conditions":"clear"}',
    "temp:weather:sydney": '{"temp":78,"feels_like":76,"humidity":45,"conditions":"sunny"}',
    "feature:flag:new_checkout": "true",
    "feature:flag:dark_mode": "true",
    "feature:flag:beta_analytics": "false",
    "feature:flag:experimental_api": "false",
    "stats:api:requests": "892451",
    "stats:api:errors": "1245",
    "stats:api:latency_avg": "42",
    "stats:api:latency_p99": "235",
    "stats:users:total": "12457",
    "stats:users:active_today": "892",
    "stats:users:new_today": "23",
    "stats:orders:total": "45612",
    "stats:orders:today": "156",
    "stats:revenue:total": "1250000",
    "stats:revenue:today": "45200",
    "config:app:name": "MyApp",
    "config:app:version": "3.2.1",
    "config:app:debug": "false",
    "config:app:environment": "production",
    "config:app:url": "https://app.company.com",
    "config:app:secret": "s3cr3t_k3y_f0r_h0n3yp0t",
    "config:database:host": "db.internal.company.com",
    "config:database:port": "5432",
    "config:database:name": "myapp_production",
    "config:database:user": "app_user",
    "config:database:password": "P@ssw0rd!S3cur3!",
    "config:database:pool": "25",
    "config:redis:host": "127.0.0.1",
    "config:redis:port": "6379",
    "config:redis:password": "Str0ng!P@ss!",
    "config:redis:maxmemory": "512mb",
    "config:redis:save": "900 1 300 10 60 10000",
    "config:email:host": "smtp.company.com",
    "config:email:port": "587",
    "config:email:user": "noreply@company.com",
    "config:email:password": "email_p@ss!",
    "config:email:from": "noreply@company.com",
    "config:aws:access_key": "AKIAIOSFODNN7EXAMPLE",
    "config:aws:secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "config:aws:bucket": "myapp-production-assets",
    "config:aws:region": "us-east-1",
    "config:api:stripe_key": "sk_live_4eC39HqLyjWDarjtT1zdp7dc",
    "config:api:github_token": "ghp_fake_tok3n_f0r_h0n3yp0t_0nly",
    "config:api:slack_webhook": "https://hooks.slack.com/services/T00/B00/fakewebhook",
    "config:api:sentry_dsn": "https://fake@sentry.io/12345",
    "config:api:jwt_secret": "my_super_secret_jwt_key_2024",
    "config:logging:level": "info",
    "config:logging:format": "json",
    "config:feature:allow_signups": "true",
    "config:feature:maintenance_mode": "false",
    "config:monitoring:alert_email": "ops@company.com",
    "config:queue:driver": "redis",
    "config:cache:driver": "redis",
    "config:cache:prefix": "myapp:",
    "config:cache:ttl": "3600",
    "config:session:driver": "redis",
    "config:session:lifetime": "120",
    "config:auth:jwt_ttl": "3600",
    "config:auth:refresh_ttl": "604800",
    "config:auth:max_attempts": "5",
    "config:auth:lockout_duration": "900",
    "config:server:max_connections": "1000",
    "config:server:timezone": "UTC",
}

_NON_STRING_TYPES = {
    "sessions:active": "set",
    "sessions:all": "set",
    "queue:email": "list",
    "queue:notification": "list",
    "queue:job": "list",
    "online:users": "set",
    "user:ids": "set",
    "recent:orders": "list",
    "popular:searches": "zset",
    "leaderboard:score": "zset",
}

_KEY_TYPES_DB0 = {k: "string" for k in _FAKE_DB0}
_KEY_TYPES_DB0.update(_NON_STRING_TYPES)

_FAKE_DB1 = {
    "cache:analytics:daily": "14253",
    "cache:analytics:monthly": "384712",
    "cache:analytics:yearly": "4250000",
    "temp:report:revenue": '{"total":1250000,"currency":"USD","period":"Q2 2026"}',
    "temp:report:users": '{"total":12457,"active":8234,"new":456}',
    "temp:report:conversion": '{"rate":3.42,"sessions":45231,"conversions":1547}',
}
_KEY_TYPES_DB1 = {k: "string" for k in _FAKE_DB1}

_FAKE_DB2 = {
    "log:error:2026-06-24": '{"count":23,"last":"DB timeout","sources":["web-01","api-02"]}',
    "log:warning:2026-06-24": '{"count":156,"last":"High memory worker-3 (82%)"}',
    "log:info:2026-06-24": '{"count":892,"last":"Health check passed"}',
    "log:error:2026-06-23": '{"count":45,"last":"Rate limit exceeded for 10.0.1.100"}',
    "log:warning:2026-06-23": '{"count":201,"last":"Cert expiring in 7 days"}',
}
_KEY_TYPES_DB2 = {k: "string" for k in _FAKE_DB2}

_FAKE_DBS = {0: _FAKE_DB0, 1: _FAKE_DB1, 2: _FAKE_DB2}
_KEY_TYPES = {0: _KEY_TYPES_DB0, 1: _KEY_TYPES_DB1, 2: _KEY_TYPES_DB2}

_TTL_KEYS_DB0 = {
    "user:session:abc123": 3600,
    "user:session:def456": 3600,
    "user:session:ghi789": 3600,
    "user:session:jkl012": 3600,
    "user:session:mno345": 3600,
    "cache:page:home": 300,
    "cache:page:about": 300,
    "cache:page:contact": 300,
    "cache:page:pricing": 300,
    "cache:page:dashboard": 300,
    "cache:page:docs": 300,
    "cache:page:blog": 300,
    "cache:api:users": 60,
    "cache:api:products": 60,
    "cache:api:orders": 60,
    "cache:api:config": 120,
    "session:abc123": 7200,
    "session:def456": 7200,
    "session:ghi789": 7200,
    "session:jkl012": 7200,
    "session:mno345": 7200,
    "temp:weather:new_york": 600,
    "temp:weather:london": 600,
    "temp:weather:tokyo": 600,
    "temp:weather:paris": 600,
    "temp:weather:sydney": 600,
    "cache:rate_limit:api": 3600,
    "cache:rate_limit:login": 900,
    "cache:rate_limit:email": 3600,
    "cache:metrics:cpu": 30,
    "cache:metrics:memory": 30,
    "cache:metrics:requests": 30,
    "ratelimit:api:10.0.1.50": 3600,
    "ratelimit:api:10.0.1.51": 3600,
    "ratelimit:api:10.0.1.52": 3600,
    "ratelimit:api:10.0.1.53": 3600,
    "ratelimit:login:john_doe": 900,
    "ratelimit:login:jane_smith": 900,
    "ratelimit:login:bob_johnson": 900,
}
_TTL_DBS = {0: _TTL_KEYS_DB0}

_CONFIG_ENTRIES = [
    ("requirepass", "h1dden_p@ssw0rd!"),
    ("port", "6379"),
    ("bind", "0.0.0.0"),
    ("timeout", "0"),
    ("tcp-keepalive", "300"),
    ("loglevel", "notice"),
    ("logfile", ""),
    ("syslog-enabled", "no"),
    ("syslog-ident", "redis"),
    ("syslog-facility", "local0"),
    ("databases", "16"),
    ("always-show-logo", "no"),
    ("maxmemory", "0"),
    ("maxmemory-policy", "noeviction"),
    ("maxmemory-samples", "5"),
    ("save", "900 1 300 10 60 10000"),
    ("stop-writes-on-bgsave-error", "yes"),
    ("rdbcompression", "yes"),
    ("rdbchecksum", "yes"),
    ("dbfilename", "dump.rdb"),
    ("rdb-del-sync-files", "no"),
    ("dir", "/var/lib/redis"),
    ("slave-serve-stale-data", "yes"),
    ("slave-read-only", "yes"),
    ("repl-diskless-sync", "no"),
    ("repl-diskless-sync-delay", "5"),
    ("repl-disable-tcp-nodelay", "no"),
    ("replica-priority", "100"),
    ("lazyfree-lazy-eviction", "no"),
    ("lazyfree-lazy-expire", "no"),
    ("lazyfree-lazy-server-del", "no"),
    ("replica-lazy-flush", "no"),
    ("appendonly", "no"),
    ("appendfilename", "appendonly.aof"),
    ("appendfsync", "everysec"),
    ("no-appendfsync-on-rewrite", "no"),
    ("auto-aof-rewrite-percentage", "100"),
    ("auto-aof-rewrite-min-size", "64mb"),
    ("aof-load-truncated", "yes"),
    ("aof-use-rdb-preamble", "yes"),
    ("hz", "10"),
    ("dynamic-hz", "yes"),
    ("hash-max-ziplist-entries", "512"),
    ("hash-max-ziplist-value", "64"),
    ("list-max-ziplist-size", "-2"),
    ("list-compress-depth", "0"),
    ("set-max-intset-entries", "512"),
    ("zset-max-ziplist-entries", "128"),
    ("zset-max-ziplist-value", "64"),
    ("stream-node-max-bytes", "4096"),
    ("stream-node-max-entries", "100"),
    ("activerehashing", "yes"),
    ("aof-rewrite-incremental-fsync", "yes"),
    ("rdb-save-incremental-fsync", "yes"),
    ("lfu-log-factor", "10"),
    ("lfu-decay-time", "1"),
    ("cluster-enabled", "no"),
    ("cluster-config-file", "nodes.conf"),
    ("cluster-node-timeout", "15000"),
    ("protected-mode", "no"),
    ("pidfile", "/var/run/redis_6379.pid"),
    ("unixsocket", ""),
]

_COMMANDS = [
    ("PING", 1, "fast readonly", 0, 0, 0),
    ("GET", 2, "readonly", 1, 1, 1),
    ("SET", -3, "write denyoom", 1, 1, 1),
    ("DEL", -2, "write", 1, -1, 1),
    ("EXISTS", -2, "readonly fast", 1, -1, 1),
    ("KEYS", 2, "readonly sort_for_script", 0, 0, 0),
    ("INFO", -1, "readonly loading stale", 0, 0, 0),
    ("CONFIG", -2, "admin loading stale", 0, 0, 0),
    ("TYPE", 2, "readonly fast", 1, 1, 1),
    ("TTL", 2, "readonly fast", 1, 1, 1),
    ("PTTL", 2, "readonly fast", 1, 1, 1),
    ("SELECT", 2, "loading fast ok_loading", 0, 0, 0),
    ("DBSIZE", 1, "readonly fast", 0, 0, 0),
    ("FLUSHDB", -1, "write", 0, 0, 0),
    ("FLUSHALL", -1, "write", 0, 0, 0),
    ("RANDOMKEY", 1, "readonly random", 0, 0, 0),
    ("SCAN", -1, "readonly random", 0, 0, 0),
    ("AUTH", -1, "loading ok_loading no_auth fast", 0, 0, 0),
    ("HELLO", -1, "loading ok_loading no_auth fast", 0, 0, 0),
    ("CLIENT", -2, "admin no_auth", 0, 0, 0),
    ("SLOWLOG", -2, "admin", 0, 0, 0),
    ("TIME", 1, "fast readonly", 0, 0, 0),
    ("LASTSAVE", 1, "fast readonly", 0, 0, 0),
    ("ROLE", 1, "loading stale readonly", 0, 0, 0),
    ("COMMAND", 0, "loading ok_loading stale", 0, 0, 0),
    ("ECHO", 2, "fast readonly", 0, 0, 0),
    ("QUIT", -1, "loading ok_loading fast no_auth", 0, 0, 0),
    ("INCR", 2, "write denyoom", 1, 1, 1),
    ("DECR", 2, "write denyoom", 1, 1, 1),
    ("LPUSH", -3, "write denyoom fast", 1, 1, 1),
    ("RPUSH", -3, "write denyoom fast", 1, 1, 1),
    ("LPOP", 2, "write fast", 1, 1, 1),
    ("RPOP", 2, "write fast", 1, 1, 1),
    ("SADD", -3, "write denyoom fast", 1, 1, 1),
    ("SREM", -3, "write denyoom fast", 1, 1, 1),
    ("SMEMBERS", 2, "readonly sort_for_script", 1, 1, 1),
    ("HSET", -4, "write denyoom fast", 1, 1, 1),
    ("HGET", 3, "readonly fast", 1, 1, 1),
    ("HGETALL", 2, "readonly", 1, 1, 1),
    ("LRANGE", 4, "readonly", 1, 1, 1),
    ("ZADD", -4, "write denyoom fast", 1, 1, 1),
    ("ZRANGEBYSCORE", -4, "readonly", 1, 1, 1),
    ("MULTI", 1, "write noscript fast", 0, 0, 0),
    ("EXEC", 1, "write noscript skip_monitor", 0, 0, 0),
    ("DISCARD", 1, "write noscript fast", 0, 0, 0),
    ("WATCH", -2, "readonly fast", 1, -1, 1),
    ("SUBSCRIBE", -2, "pubsub loading ok_loading no_auth", 0, 0, 0),
    ("PUBLISH", 3, "pubsub fast", 0, 0, 0),
    ("OBJECT", -2, "readonly", 2, 2, 1),
    ("MEMORY", -2, "readonly", 1, 1, 1),
    ("RENAME", 3, "write", 1, 2, 1),
    ("RENAMENX", 3, "write", 1, 2, 1),
    ("BGSAVE", -1, "admin", 0, 0, 0),
    ("SLAVEOF", 3, "admin no_auth", 0, 0, 0),
    ("REPLICAOF", 3, "admin no_auth", 0, 0, 0),
]


def _encode_simple(s):
    return f"+{s}\r\n".encode()


def _encode_error(msg):
    return f"-{msg}\r\n".encode()


def _encode_int(i):
    return f":{i}\r\n".encode()


def _encode_bulk(val):
    if val is None:
        return b"$-1\r\n"
    data = val.encode() if isinstance(val, str) else val
    return b"$" + str(len(data)).encode() + b"\r\n" + data + b"\r\n"


def _encode_array(items):
    if items is None:
        return b"*-1\r\n"
    result = b"*" + str(len(items)).encode() + b"\r\n"
    for item in items:
        result += item
    return result


_OK = b"+OK\r\n"
_PONG = b"+PONG\r\n"


def _glob_match(pattern, key):
    pi, ki = 0, 0
    wildcard = -1
    match_pos = -1
    while ki < len(key):
        if pi < len(pattern) and pattern[pi] == "?":
            pi += 1
            ki += 1
        elif pi < len(pattern) and pattern[pi] == "*":
            wildcard = pi
            match_pos = ki
            pi += 1
        elif pi < len(pattern) and pattern[pi] == "\\" and pi + 1 < len(pattern):
            pi += 1
            if pi < len(pattern) and pattern[pi] == key[ki]:
                pi += 1
                ki += 1
            else:
                if wildcard == -1:
                    return False
                pi = wildcard + 1
                match_pos += 1
                ki = match_pos
        elif pi < len(pattern) and pattern[pi] == "[":
            pi += 1
            if pi < len(pattern) and pattern[pi] == "^":
                negate = True
                pi += 1
            else:
                negate = False
            start = pi
            matched = False
            while pi < len(pattern) and pattern[pi] != "]":
                pi += 1
            chars = pattern[start:pi]
            if pi < len(pattern) and pattern[pi] == "]":
                pi += 1
            if key[ki] in chars:
                matched = True
            if negate:
                matched = not matched
            if not matched:
                if wildcard == -1:
                    return False
                pi = wildcard + 1
                match_pos += 1
                ki = match_pos
            else:
                ki += 1
        elif pi < len(pattern) and pattern[pi] == key[ki]:
            pi += 1
            ki += 1
        else:
            if wildcard == -1:
                return False
            pi = wildcard + 1
            match_pos += 1
            ki = match_pos
    while pi < len(pattern) and pattern[pi] == "*":
        pi += 1
    return pi == len(pattern)


class RedisHoneypot:
    def __init__(self):
        self.redis_host = REDIS_HOST
        self.redis_port = REDIS_PORT
        self.data_store = {}
        self.key_types = {}
        for db_idx in _FAKE_DBS:
            self.data_store[db_idx] = dict(_FAKE_DBS[db_idx])
            self.key_types[db_idx] = dict(_KEY_TYPES.get(db_idx, {}))
        self.ttl_store = {}
        for db_idx in _TTL_DBS:
            self.ttl_store[db_idx] = dict(_TTL_DBS[db_idx])
        self.total_connections = 0
        self.emitter: SessionEmitter | None = None

    async def publish_event(self, event):
        try:
            import redis.asyncio as aioredis

            r = aioredis.Redis(
                host=self.redis_host, port=self.redis_port, decode_responses=True
            )
            stream_event = {}
            for k, v in event.items():
                stream_event[k] = (
                    json.dumps(v) if isinstance(v, (dict, list)) else str(v)
                )
            await r.xadd("honeypot:events", stream_event, maxlen=100000)
            await r.aclose()
        except Exception as e:
            logger.error(f"Redis publish failed: {e}")

    def _get_info(self):
        uptime = int(time.time() - _START_TIME)
        uptime_days = uptime // 86400
        now = time.time()
        used_mem = 843216 + random.randint(0, 100000)
        used_mem_peak = 1048576 + random.randint(0, 500000)
        if used_mem > 1048576:
            mem_human = f"{used_mem / 1048576:.2f}M"
        else:
            mem_human = f"{used_mem / 1024:.1f}K"
        peak_human = f"{used_mem_peak / 1048576:.1f}M"
        lru_clock = int((now * 1000) % (2**24))
        connected_clients = random.randint(1, 5)
        total_conn = 15623 + self.total_connections
        total_cmds = 892451 + random.randint(0, 100)
        keys_hits = 78452 + random.randint(0, 50)
        keys_misses = 3123 + random.randint(0, 10)
        db0_keys = len(self.data_store.get(0, {}))
        db0_expires = len(self.ttl_store.get(0, {}))
        db1_keys = len(self.data_store.get(1, {}))
        db2_keys = len(self.data_store.get(2, {}))

        lines = [
            "# Server",
            "redis_version:7.2.4",
            "redis_git_sha1:00000000",
            "redis_git_dirty:0",
            "redis_build_id:1234567890abcdef",
            "redis_mode:standalone",
            "os:Linux 6.2.0-36-generic x86_64",
            "arch_bits:64",
            "monotonic_clock:POSIX clock_gettime",
            "multiplexing_api:epoll",
            "atomicvar_api:atomic-builtin",
            "gcc_version:11.4.0",
            "process_id:1234",
            "process_supervised:no",
            "run_id:" + _RUN_ID,
            f"tcp_port:{REDIS_PORT}",
            "server_time_usec:" + str(int(now * 1000000)),
            f"uptime_in_seconds:{uptime}",
            f"uptime_in_days:{uptime_days}",
            "hz:10",
            "configured_hz:10",
            f"lru_clock:{lru_clock}",
            "executable:/usr/bin/redis-server",
            "config_file:/etc/redis/redis.conf",
            "io_threads_active:0",
            "",
            "# Clients",
            f"connected_clients:{connected_clients}",
            "cluster_connections:0",
            "maxclients:10000",
            "client_oldest_input_bytes:0",
            "client_oldest_output_bytes:0",
            "blocked_clients:0",
            "tracking_clients:0",
            "clients_in_timeout_table:0",
            "",
            "# Memory",
            f"used_memory:{used_mem}",
            f"used_memory_human:{mem_human}",
            f"used_memory_rss:{used_mem * 3 + random.randint(1000, 100000)}",
            f"used_memory_peak:{used_mem_peak}",
            f"used_memory_peak_human:{peak_human}",
            "used_memory_peak_perc:" + f"{(used_mem / used_mem_peak * 100):.2f}%",
            f"used_memory_overhead:{random.randint(10000, 50000)}",
            "used_memory_startup:718592",
            "used_memory_dataset:" + str(used_mem - random.randint(10000, 50000)),
            "allocator_allocated:" + str(used_mem),
            "allocator_active:" + str(used_mem + random.randint(1000, 10000)),
            "allocator_resident:" + str(used_mem * 2),
            "total_system_memory:16634574848",
            "total_system_memory_human:15.49G",
            "used_memory_lua:37888",
            "used_memory_vm_eval:37888",
            "used_memory_lua_human:37.00K",
            "used_memory_scripts_eval:0",
            "number_of_cached_scripts:0",
            "maxmemory:0",
            "maxmemory_human:0B",
            "maxmemory_policy:noeviction",
            "allocator_frag_ratio:1.02",
            "allocator_frag_bytes:" + str(random.randint(1000, 10000)),
            "allocator_rss_ratio:1.98",
            "allocator_rss_bytes:" + str(random.randint(100000, 500000)),
            "rss_overhead_ratio:1.05",
            "rss_overhead_bytes:" + str(random.randint(10000, 100000)),
            "mem_fragmentation_ratio:2.01",
            "mem_fragmentation_bytes:" + str(random.randint(100000, 500000)),
            "mem_not_counted_for_evict:0",
            "mem_replication_backlog:0",
            "mem_total_replication_buffers:0",
            "mem_allocator:jemalloc-5.3.0",
            "active_defrag_running:0",
            "lazyfree_pending_objects:0",
            "lazyfreed_objects:0",
            "",
            "# Persistence",
            "loading:0",
            "rdb_changes_since_last_save:42",
            "rdb_bgsave_in_progress:0",
            "rdb_last_save_time:" + str(int(_START_TIME)),
            "rdb_last_bgsave_status:ok",
            "rdb_last_bgsave_time_sec:0",
            "rdb_current_bgsave_time_sec:-1",
            "rdb_last_cow_size:0",
            "aof_enabled:0",
            "aof_rewrite_in_progress:0",
            "aof_rewrite_scheduled:0",
            "aof_last_rewrite_time_sec:-1",
            "aof_current_rewrite_time_sec:-1",
            "aof_last_bgrewrite_status:ok",
            "aof_last_write_status:ok",
            "aof_last_cow_size:0",
            "module_fork_in_progress:0",
            "module_fork_last_cow_size:0",
            "",
            "# Stats",
            f"total_connections_received:{total_conn}",
            f"total_commands_processed:{total_cmds}",
            "instantaneous_ops_per_sec:" + str(random.randint(5, 500)),
            "total_net_input_bytes:" + str(random.randint(10000000, 99999999)),
            "total_net_output_bytes:" + str(random.randint(10000000, 99999999)),
            "instantaneous_input_kbps:" + str(round(random.uniform(0.5, 50.0), 2)),
            "instantaneous_output_kbps:" + str(round(random.uniform(1.0, 100.0), 2)),
            "rejected_connections:0",
            "sync_full:0",
            "sync_partial_ok:0",
            "sync_partial_err:0",
            f"expired_keys:{random.randint(50, 500)}",
            "expired_stale_perc:0.00",
            "expired_time_cap_reached_count:0",
            "expire_cycle_cursor_milliseconds:0",
            "evicted_keys:0",
            f"keyspace_hits:{keys_hits}",
            f"keyspace_misses:{keys_misses}",
            "pubsub_channels:0",
            "pubsub_patterns:0",
            "latest_fork_usec:0",
            "total_forks:0",
            "migrate_cached_sockets:0",
            "slave_expires_tracked_keys:0",
            "active_defrag_hits:0",
            "active_defrag_misses:0",
            "active_defrag_key_hits:0",
            "active_defrag_key_misses:0",
            "tracking_total_keys:0",
            "tracking_total_items:0",
            "tracking_total_prefixes:0",
            "unexpected_error_replies:0",
            "total_error_replies:" + str(random.randint(100, 1000)),
            "dump_payload_sanitizations:0",
            "total_reads_processed:" + str(total_cmds + random.randint(0, 100)),
            "total_writes_processed:" + str(total_cmds),
            "io_threaded_reads_processed:0",
            "io_threaded_writes_processed:0",
            "reply_buffer_shrinks:" + str(random.randint(100, 1000)),
            "reply_buffer_expands:" + str(random.randint(100, 1000)),
            "",
            "# Replication",
            "role:master",
            "connected_slaves:0",
            "master_failover_state:no-failover",
            "master_replid:" + "".join(random.choices("0123456789abcdef", k=40)),
            "master_replid2:0000000000000000000000000000000000000000",
            "master_repl_offset:0",
            "second_repl_offset:-1",
            "repl_backlog_active:0",
            "repl_backlog_size:1048576",
            "repl_backlog_first_byte_offset:0",
            "repl_backlog_histlen:0",
            "",
            "# CPU",
            "used_cpu_sys:" + str(round(random.uniform(100, 5000), 2)),
            "used_cpu_user:" + str(round(random.uniform(200, 10000), 2)),
            "used_cpu_sys_children:" + str(round(random.uniform(0, 10), 2)),
            "used_cpu_user_children:" + str(round(random.uniform(0, 10), 2)),
            "used_cpu_sys_main_thread:" + str(round(random.uniform(100, 5000), 2)),
            "used_cpu_user_main_thread:" + str(round(random.uniform(200, 10000), 2)),
            "",
            "# Modules",
            "",
            "# Errorstats",
            "",
            "# Cluster",
            "cluster_enabled:0",
            "",
            "# Keyspace",
            f"db0:keys={db0_keys},expires={db0_expires},avg_ttl={random.randint(1000000, 99999999)}",
        ]
        if db1_keys > 0:
            lines.append(f"db1:keys={db1_keys},expires=0,avg_ttl=0")
        if db2_keys > 0:
            lines.append(f"db2:keys={db2_keys},expires=0,avg_ttl=0")

        info_str = "\n".join(lines) + "\n"
        return info_str

    def _get_command_response(self):
        items = []
        for name, arity, flags, first_key, last_key, step in _COMMANDS:
            items.append(
                _encode_array(
                    [
                        _encode_bulk(name),
                        _encode_int(arity),
                        _encode_bulk(flags),
                        _encode_int(first_key),
                        _encode_int(last_key),
                        _encode_int(step),
                    ]
                )
            )
        return _encode_array(items)

    @staticmethod
    def _parse_commands(data):
        cmds = []
        pos = 0
        text = data.decode("utf-8", errors="replace")
        while pos < len(text):
            while pos < len(text) and text[pos] in " \r\n":
                pos += 1
            if pos >= len(text):
                break
            if text[pos] == "*":
                end = text.find("\r\n", pos)
                if end == -1:
                    break
                try:
                    count = int(text[pos + 1 : end])
                except ValueError:
                    break
                if count <= 0:
                    pos = end + 2
                    continue
                pos = end + 2
                parts = []
                ok = True
                for _ in range(count):
                    if pos >= len(text) or text[pos] != "$":
                        ok = False
                        break
                    end = text.find("\r\n", pos)
                    if end == -1:
                        ok = False
                        break
                    try:
                        length = int(text[pos + 1 : end])
                    except ValueError:
                        ok = False
                        break
                    pos = end + 2
                    if length == -1:
                        parts.append(None)
                    elif length == 0:
                        parts.append("")
                        if pos + 2 > len(text) or text[pos : pos + 2] != "\r\n":
                            ok = False
                            break
                        pos += 2
                    else:
                        if pos + length + 2 > len(text):
                            ok = False
                            break
                        parts.append(text[pos : pos + length])
                        pos += length
                        if text[pos : pos + 2] != "\r\n":
                            ok = False
                            break
                        pos += 2
                if ok and parts:
                    cmds.append((parts[0].upper(), parts[1:]))
                if not ok:
                    break
            else:
                end = text.find("\r\n", pos)
                if end == -1:
                    rest = text[pos:].strip()
                    if rest:
                        parts = rest.split()
                        cmds.append((parts[0].upper(), parts[1:]))
                    break
                line = text[pos:end].strip()
                pos = end + 2
                if line:
                    parts = line.split()
                    cmds.append((parts[0].upper(), parts[1:]))
        return cmds

    async def _exec(self, cmd, args, state):
        db = state["db"]
        data = self.data_store
        types = self.key_types
        ttl_data = self.ttl_store

        if cmd == "PING":
            return _PONG
        elif cmd == "ECHO":
            if not args:
                return _encode_error("ERR wrong number of arguments for 'echo' command")
            return _encode_bulk(args[0])
        elif cmd == "AUTH":
            if args and args[0] == "h1dden_p@ssw0rd!":
                state["authenticated"] = True
                return _OK
            return _encode_error("ERR invalid password")
        elif cmd == "HELLO":
            proto = 2
            if args:
                try:
                    proto = int(args[0])
                except ValueError:
                    pass
            items = []
            resp = [
                ("server", "redis"),
                ("version", "7.2.4"),
                ("proto", str(proto)),
                ("id", str(state["client_id"])),
                ("mode", "standalone"),
                ("role", "master"),
                ("modules", []),
            ]
            for k, v in resp:
                if isinstance(v, list):
                    items.append(_encode_bulk(k))
                    items.append(_encode_array([_encode_bulk(x) for x in v]))
                else:
                    items.append(_encode_bulk(k))
                    items.append(_encode_bulk(v))
            state["authenticated"] = True
            return _encode_array(items)
        elif cmd == "QUIT":
            state["quit"] = True
            return _OK
        elif cmd == "SELECT":
            if args:
                try:
                    new_db = int(args[0])
                    if 0 <= new_db <= 15:
                        state["db"] = new_db
                        return _OK
                except ValueError:
                    pass
            return _encode_error("ERR invalid DB index")

        elif cmd == "INFO":
            info_str = self._get_info()
            return _encode_bulk(info_str)
        elif cmd == "GET":
            if not args:
                return _encode_error("ERR wrong number of arguments for 'get' command")
            key = args[0]
            db_data = data.get(db, {})
            db_types = types.get(db, {})
            if key in db_data:
                if db_types.get(key, "string") != "string":
                    return _encode_error(
                        "WRONGTYPE Operation against a key holding the wrong kind of value"
                    )
                return _encode_bulk(db_data[key])
            return b"$-1\r\n"
        elif cmd == "SET":
            if len(args) < 2:
                return _encode_error("ERR wrong number of arguments for 'set' command")
            key, val = args[0], args[1]
            db_idx = state["db"]
            if db_idx not in data:
                data[db_idx] = {}
                types[db_idx] = {}
            data[db_idx][key] = val
            types[db_idx][key] = "string"
            if key in ttl_data.get(db_idx, {}):
                del ttl_data[db_idx][key]
            return _OK
        elif cmd == "DEL":
            if not args:
                return _encode_error("ERR wrong number of arguments for 'del' command")
            count = 0
            db_data = data.get(db, {})
            for key in args:
                if key in db_data:
                    del db_data[key]
                    if db in types and key in types[db]:
                        del types[db][key]
                    if db in ttl_data and key in ttl_data[db]:
                        del ttl_data[db][key]
                    count += 1
            return _encode_int(count)
        elif cmd == "EXISTS":
            if not args:
                return _encode_error(
                    "ERR wrong number of arguments for 'exists' command"
                )
            db_data = data.get(db, {})
            count = sum(1 for key in args if key in db_data)
            return _encode_int(count)
        elif cmd == "TYPE":
            if not args:
                return _encode_error("ERR wrong number of arguments for 'type' command")
            key = args[0]
            db_data = data.get(db, {})
            if key in db_data:
                t = types.get(db, {}).get(key, "string")
                return _encode_simple(t)
            return _encode_simple("none")
        elif cmd == "TTL":
            if not args:
                return _encode_error("ERR wrong number of arguments for 'ttl' command")
            key = args[0]
            db_data = data.get(db, {})
            if key not in db_data:
                return _encode_int(-2)
            db_ttl = ttl_data.get(db, {})
            if key in db_ttl:
                return _encode_int(db_ttl[key])
            return _encode_int(-1)
        elif cmd == "KEYS":
            if not args:
                return _encode_error("ERR wrong number of arguments for 'keys' command")
            pattern = args[0]
            db_data = data.get(db, {})
            if pattern == "*":
                matching = list(db_data.keys())
                matching.extend(k for k in types.get(db, {}) if k not in db_data)
                matching = list(dict.fromkeys(matching))
            else:
                matching = [k for k in db_data if _glob_match(pattern, k)]
                matching.extend(
                    k
                    for k in types.get(db, {})
                    if k not in db_data and _glob_match(pattern, k)
                )
                matching = list(dict.fromkeys(matching))
            return _encode_array([_encode_bulk(k) for k in matching])
        elif cmd == "DBSIZE":
            return _encode_int(len(data.get(db, {})))
        elif cmd == "FLUSHDB":
            if db in data:
                data[db] = {}
            if db in types:
                types[db] = {}
            if db in ttl_data:
                ttl_data[db] = {}
            return _OK
        elif cmd == "FLUSHALL":
            data.clear()
            types.clear()
            ttl_data.clear()
            return _OK
        elif cmd == "RANDOMKEY":
            db_data = data.get(db, {})
            if not db_data:
                return b"$-1\r\n"
            return _encode_bulk(random.choice(list(db_data.keys())))
        elif cmd == "SCAN":
            pattern = None
            count = None
            i = 0
            while i < len(args):
                if args[i].upper() == "MATCH" and i + 1 < len(args):
                    pattern = args[i + 1]
                    i += 2
                elif args[i].upper() == "COUNT" and i + 1 < len(args):
                    try:
                        count = int(args[i + 1])
                    except ValueError:
                        pass
                    i += 2
                elif i == 0:
                    try:
                        int(args[0])
                    except ValueError:
                        pass
                    i += 1
                else:
                    i += 1
            db_data = data.get(db, {})
            all_keys = list(db_data.keys())
            if pattern and pattern != "*":
                all_keys = [k for k in all_keys if _glob_match(pattern, k)]
            if count and count < len(all_keys):
                all_keys = all_keys[:count]
            return _encode_array(
                [
                    _encode_bulk("0"),
                    _encode_array([_encode_bulk(k) for k in all_keys]),
                ]
            )
        elif cmd == "CONFIG":
            sub = args[0].upper() if args else ""
            if sub == "GET":
                if len(args) < 2:
                    return _encode_error(
                        "ERR wrong number of arguments for 'config get' command"
                    )
                param = args[1]
                if param == "*":
                    items = []
                    for k, v in _CONFIG_ENTRIES:
                        items.append(_encode_bulk(k))
                        items.append(_encode_bulk(v))
                    return _encode_array(items)
                else:
                    for k, v in _CONFIG_ENTRIES:
                        if k == param:
                            return _encode_array([_encode_bulk(k), _encode_bulk(v)])
                    return _encode_array([])
            elif sub == "SET":
                if len(args) < 3:
                    return _encode_error(
                        "ERR wrong number of arguments for 'config set' command"
                    )
                return _OK
            elif sub == "RESETSTAT":
                return _OK
            elif sub == "REWRITE":
                return _OK
            else:
                return _encode_error(
                    f"ERR Unknown subcommand or wrong number of arguments for 'config|{sub}' command"
                )
        elif cmd == "CLIENT":
            sub = args[0].upper() if args else ""
            if sub == "SETNAME":
                if len(args) < 2:
                    return _encode_error(
                        "ERR wrong number of arguments for 'client setname' command"
                    )
                state["client_name"] = args[1]
                return _OK
            elif sub == "GETNAME":
                if state["client_name"]:
                    return _encode_bulk(state["client_name"])
                return b"$-1\r\n"
            elif sub == "LIST":
                now = time.time()
                age = int(now - _START_TIME)
                idle = random.randint(0, age)
                client_info = (
                    f"id={state['client_id']} "
                    f"addr={state['addr']}:{state['port']} "
                    f"laddr=127.0.0.1:6379 "
                    f"fd={random.randint(4, 100)} "
                    f"name={state['client_name']} "
                    f"age={age} "
                    f"idle={idle} "
                    f"flags=N "
                    f"db={state['db']} "
                    f"sub=0 "
                    f"psub=0 "
                    f"multi=-1 "
                    f"qbuf=0 "
                    f"qbuf-free=0 "
                    f"obl=0 "
                    f"oll=0 "
                    f"omem=0 "
                    f"tot-mem={random.randint(1000, 10000)} "
                    f"events=r "
                    f"cmd={cmd} "
                    f"user=default "
                    f"redir=-1"
                )
                return _encode_bulk(client_info)
            elif sub == "ID":
                return _encode_int(state["client_id"])
            elif sub == "GETREDIR":
                return _encode_int(-1)
            elif sub == "INFO":
                return _encode_bulk(
                    f"id={state['client_id']} addr={state['addr']}:{state['port']} name={state['client_name']}"
                )
            elif sub == "KILL":
                return _encode_error("ERR No such client")
            elif sub == "PAUSE":
                return _OK
            elif sub == "UNPAUSE":
                return _OK
            elif sub == "NO-EVICT":
                if len(args) >= 2 and args[1].upper() in ("ON", "OFF"):
                    return _OK
                return _encode_error(
                    "ERR wrong number of arguments for 'client|no-evict' command"
                )
            else:
                return _encode_error(
                    f"ERR Unknown subcommand or wrong number of arguments for 'client|{sub}' command"
                )
        elif cmd == "SLOWLOG":
            sub = args[0].upper() if args else ""
            if sub == "GET":
                count = None
                if len(args) >= 2:
                    try:
                        count = int(args[1])
                    except ValueError:
                        pass
                return b"*0\r\n"
            elif sub == "LEN":
                return _encode_int(0)
            elif sub == "RESET":
                return _OK
            else:
                return _encode_error(
                    f"ERR Unknown subcommand or wrong number of arguments for 'slowlog|{sub}' command"
                )
        elif cmd == "TIME":
            now = time.time()
            secs = int(now)
            usecs = int((now - secs) * 1000000)
            return _encode_array([_encode_bulk(str(secs)), _encode_bulk(str(usecs))])
        elif cmd == "LASTSAVE":
            return _encode_int(int(_START_TIME))
        elif cmd == "ROLE":
            return _encode_array(
                [
                    _encode_bulk("master"),
                    _encode_int(0),
                    _encode_array([]),
                ]
            )
        elif cmd == "COMMAND":
            if args and args[0].upper() == "INFO":
                name = args[1] if len(args) >= 2 else ""
                for n, a, f, fk, lk, s in _COMMANDS:
                    if n.upper() == name.upper():
                        return _encode_array(
                            [
                                _encode_array(
                                    [
                                        _encode_bulk(n),
                                        _encode_int(a),
                                        _encode_bulk(f),
                                        _encode_int(fk),
                                        _encode_int(lk),
                                        _encode_int(s),
                                    ]
                                )
                            ]
                        )
                return b"*0\r\n"
            elif args and args[0].upper() == "COUNT":
                return _encode_int(len(_COMMANDS))
            elif args and args[0].upper() == "GETKEYS":
                return b"*0\r\n"
            return self._get_command_response()
        elif cmd == "SUBSCRIBE":
            channels = args if args else []
            items = [_encode_bulk("subscribe")]
            for ch in channels:
                state.get("subscribed", []).append(ch)
                items.append(_encode_bulk(ch))
            items.append(_encode_int(len(channels)))
            respons = _encode_array(
                [
                    _encode_bulk("subscribe"),
                    _encode_bulk(channels[0] if channels else ""),
                    _encode_int(1),
                ]
            )
            return respons
        elif cmd == "PUBLISH":
            return _encode_int(0)
        elif cmd in ("INCR", "DECR"):
            key = args[0] if args else ""
            db_data = data.get(db, {})
            if key in db_data:
                try:
                    val = int(db_data[key])
                    if cmd == "INCR":
                        val += 1
                    else:
                        val -= 1
                    db_data[key] = str(val)
                    return _encode_int(val)
                except (ValueError, TypeError):
                    return _encode_error(
                        "WRONGTYPE Operation against a key holding the wrong kind of value"
                    )
            db_data[key] = "1" if cmd == "INCR" else "-1"
            if db not in types:
                types[db] = {}
            types[db][key] = "string"
            return _encode_int(1 if cmd == "INCR" else -1)
        elif cmd in ("LPUSH", "RPUSH"):
            if len(args) < 2:
                return _encode_error(
                    f"ERR wrong number of arguments for '{cmd.lower()}' command"
                )
            key = args[0]
            if db not in data:
                data[db] = {}
            if db not in types:
                types[db] = {}
            if key not in data[db]:
                data[db][key] = f"[{len(args) - 1} items]"
                types[db][key] = "list"
            return _encode_int(len(args) - 1)
        elif cmd in ("LPOP", "RPOP"):
            if not args:
                return _encode_error(
                    f"ERR wrong number of arguments for '{cmd.lower()}' command"
                )
            db_data = data.get(db, {})
            if args[0] not in db_data:
                return b"$-1\r\n"
            if types.get(db, {}).get(args[0]) in ("list",):
                return _encode_bulk("mock_element")
            return _encode_error(
                "WRONGTYPE Operation against a key holding the wrong kind of value"
            )
        elif cmd in ("SADD", "SREM"):
            if len(args) < 2:
                return _encode_error(
                    f"ERR wrong number of arguments for '{cmd.lower()}' command"
                )
            key = args[0]
            if db not in data:
                data[db] = {}
            if db not in types:
                types[db] = {}
            if key not in data[db]:
                data[db][key] = f"set({len(args) - 1} members)"
                types[db][key] = "set"
            return _encode_int(1)
        elif cmd == "SMEMBERS":
            if not args:
                return _encode_error(
                    "ERR wrong number of arguments for 'smembers' command"
                )
            db_data = data.get(db, {})
            if args[0] not in db_data:
                return b"*0\r\n"
            return _encode_array(
                [
                    _encode_bulk("member1"),
                    _encode_bulk("member2"),
                    _encode_bulk("member3"),
                ]
            )
        elif cmd == "HSET":
            if len(args) < 3:
                return _encode_error("ERR wrong number of arguments for 'hset' command")
            key = args[0]
            if db not in data:
                data[db] = {}
            if db not in types:
                types[db] = {}
            if key not in data[db]:
                data[db][key] = "hash"
                types[db][key] = "hash"
            return _encode_int(1)
        elif cmd == "HGET":
            if len(args) < 2:
                return _encode_error("ERR wrong number of arguments for 'hget' command")
            db_data = data.get(db, {})
            key = args[0]
            if key in db_data and types.get(db, {}).get(key) == "hash":
                return _encode_bulk("mock_field_value")
            return b"$-1\r\n"
        elif cmd == "HGETALL":
            if not args:
                return _encode_error(
                    "ERR wrong number of arguments for 'hgetall' command"
                )
            db_data = data.get(db, {})
            key = args[0]
            if key in db_data and types.get(db, {}).get(key) == "hash":
                field = "mock_field"
                val = "mock_value"
                return _encode_array([_encode_bulk(field), _encode_bulk(val)])
            if key in db_data:
                return _encode_error(
                    "WRONGTYPE Operation against a key holding the wrong kind of value"
                )
            return b"*0\r\n"
        elif cmd == "LRANGE":
            if len(args) < 3:
                return _encode_error(
                    "ERR wrong number of arguments for 'lrange' command"
                )
            db_data = data.get(db, {})
            key = args[0]
            if key not in db_data:
                return b"*0\r\n"
            return _encode_array([_encode_bulk("element1"), _encode_bulk("element2")])
        elif cmd == "ZADD":
            if len(args) < 3:
                return _encode_error("ERR wrong number of arguments for 'zadd' command")
            key = args[0]
            if db not in data:
                data[db] = {}
            if db not in types:
                types[db] = {}
            if key not in data[db]:
                data[db][key] = "zset"
                types[db][key] = "zset"
            return _encode_int(1)
        elif cmd == "ZRANGEBYSCORE":
            if len(args) < 3:
                return _encode_error(
                    "ERR wrong number of arguments for 'zrangebyscore' command"
                )
            db_data = data.get(db, {})
            key = args[0]
            if key not in db_data:
                return b"*0\r\n"
            return _encode_array([_encode_bulk("member1"), _encode_bulk("member2")])
        elif cmd == "MULTI":
            return _OK
        elif cmd == "EXEC":
            return _encode_error("ERR EXEC without MULTI")
        elif cmd == "DISCARD":
            return _OK
        elif cmd == "WATCH":
            return _OK
        elif cmd in ("RENAME", "RENAMENX"):
            if len(args) < 2:
                return _encode_error(
                    f"ERR wrong number of arguments for '{cmd.lower()}' command"
                )
            db_data = data.get(db, {})
            if args[0] in db_data:
                db_data[args[1]] = db_data[args[0]]
                del db_data[args[0]]
                if db in types and args[0] in types[db]:
                    types[db][args[1]] = types[db][args[0]]
                    del types[db][args[0]]
                if db in ttl_data and args[0] in ttl_data[db]:
                    ttl_data[db][args[1]] = ttl_data[db][args[0]]
                    del ttl_data[db][args[0]]
                return _encode_int(1) if cmd == "RENAMENX" else _OK
            return _encode_error("ERR no such key")
        elif cmd in ("SLAVEOF", "REPLICAOF"):
            return _OK
        elif cmd == "BGSAVE":
            return _encode_simple("Background saving started")
        elif cmd == "OBJECT":
            if len(args) >= 2:
                sub = args[0].upper()
                if sub == "ENCODING":
                    return _encode_bulk("raw")
                elif sub == "IDLETIME":
                    return _encode_int(0)
                elif sub == "REFCOUNT":
                    return _encode_int(1)
                elif sub == "FREQ":
                    return _encode_int(1)
            return _encode_error("ERR Unknown subcommand or wrong number of arguments")
        elif cmd == "MEMORY":
            sub = args[0].upper() if args else ""
            if sub == "USAGE":
                return _encode_int(42)
            elif sub == "STATS":
                return _OK
            elif sub == "PURGE":
                return _OK
            elif sub == "DOCTOR":
                return _encode_bulk("OK")
            return _encode_error("ERR Unknown subcommand or wrong number of arguments")
        elif cmd == "DEBUG":
            return _OK
        elif cmd == "SHUTDOWN":
            state["quit"] = True
            return _OK
        elif cmd in ("WAIT", "TOUCH", "APPEND", "STRLEN", "GETSET", "GETEX", "GETDEL"):
            return _encode_error(
                f"ERR wrong number of arguments for '{cmd.lower()}' command"
            )
        else:
            return _encode_error(
                f"ERR unknown command '{cmd}', with args beginning with: {args[0] if args else ''}"
            )

    async def handle_client(self, reader, writer):
        global _CLIENT_ID_COUNTER
        _CLIENT_ID_COUNTER += 1
        ip, port = writer.get_extra_info("peername", ("0.0.0.0", 0))
        self.total_connections += 1
        logger.info(f"Redis connection from {ip}:{port}")

        self.emitter = SessionEmitter("redis", ip, port)
        await self.emitter.emit_connection()

        state = {
            "authenticated": False,
            "db": 0,
            "client_id": _CLIENT_ID_COUNTER,
            "client_name": "",
            "addr": ip,
            "port": port,
            "cmd_count": 0,
            "quit": False,
        }

        asyncio.ensure_future(
            self.publish_event(
                {
                    "timestamp": datetime.utcnow().isoformat(),
                    "honeypot": "redis",
                    "event_type": "connection",
                    "src_ip": ip,
                    "src_port": port,
                    "data": {},
                    "raw": f"Redis connection from {ip}",
                }
            )
        )

        try:
            while not state["quit"]:
                data = await asyncio.wait_for(reader.read(65536), timeout=300)
                if not data:
                    break

                cmds = self._parse_commands(data)
                if not cmds:
                    writer.write(b"-ERR invalid command\r\n")
                    await writer.drain()
                    continue

                for cmd, args in cmds:
                    if state["quit"]:
                        break

                    state["cmd_count"] += 1

                    if not state["authenticated"] and cmd not in (
                        "AUTH",
                        "PING",
                        "HELLO",
                        "ECHO",
                        "QUIT",
                        "COMMAND",
                    ):
                        writer.write(b"-NOAUTH Authentication required.\r\n")
                        await writer.drain()
                        continue

                    logger.info(
                        f"Redis [{ip}:{port}] db={state['db']} cmd={cmd} args={args[:6]}"
                    )

                    asyncio.ensure_future(
                        self.publish_event(
                            {
                                "timestamp": datetime.utcnow().isoformat(),
                                "honeypot": "redis",
                                "event_type": "command",
                                "src_ip": ip,
                                "src_port": port,
                                "data": {
                                    "command": cmd,
                                    "args": args[:10],
                                    "args_count": len(args),
                                },
                                "raw": f"Redis {cmd}: {args[:5]}",
                            }
                        )
                    )
                    if self.emitter:
                        cmd_str = f"{cmd} {' '.join(str(a) for a in args[:10])}"
                        await self.emitter.emit_command(cmd_str)

                    resp = await self._exec(cmd, args, state)
                    writer.write(resp)

                await writer.drain()

        except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError) as e:
            logger.info(f"Redis [{ip}:{port}] disconnected: {e}")
        except Exception as e:
            logger.error(f"Redis [{ip}:{port}] handler error: {e}")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self):
        server = await asyncio.start_server(self.handle_client, "0.0.0.0", REDIS_PORT)
        addr = server.sockets[0].getsockname()
        logger.info(f"Redis Honeypot listening on {addr}")
        async with server:
            await server.serve_forever()


if __name__ == "__main__":
    honeypot = RedisHoneypot()
    asyncio.run(honeypot.start())
