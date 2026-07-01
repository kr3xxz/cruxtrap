"""WAF emulation reverse proxy — sits in front of the HTTP honeypot, logs and filters attacks."""
import os
import json
import asyncio
import logging
import re
import uuid
from datetime import datetime
from urllib.parse import urlparse, parse_qs

import aiohttp
import asyncpg
from aiohttp import web

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s %(message)s")
logger = logging.getLogger("waf")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
BACKEND_URL = os.environ.get("WAF_BACKEND_URL", "http://cruxtrap-http:8080")
BLOCK_THRESHOLD = int(os.environ.get("WAF_BLOCK_THRESHOLD", "10"))
PG_DSN = os.environ.get("PG_DSN", "postgresql://cruxtrap:changeme_pr0ducti0n@postgres:5432/cruxtrap")

WAF_RULES = [
    {"id": "SQLI_001", "name": "SQL Injection - UNION", "pattern": re.compile(r"(\bunion\b.*\bselect\b)", re.I), "severity": "critical", "type": "sql_injection"},
    {"id": "SQLI_002", "name": "SQL Injection - OR/AND", "pattern": re.compile(r"(\b(or|and)\b\s+\d+\s*=\s*\d)", re.I), "severity": "high", "type": "sql_injection"},
    {"id": "SQLI_003", "name": "SQL Injection - Comment", "pattern": re.compile(r"(--\s|#|/\*).*(\bselect\b|\bunion\b|\binsert\b)", re.I), "severity": "high", "type": "sql_injection"},
    {"id": "XSS_001", "name": "XSS - Script Tag", "pattern": re.compile(r"<script\b[^>]*>(.*?)</script>", re.I), "severity": "critical", "type": "xss"},
    {"id": "XSS_002", "name": "XSS - Event Handler", "pattern": re.compile(r"\bon\w+\s*=\s*['\"][^'\"]*['\"]", re.I), "severity": "high", "type": "xss"},
    {"id": "XSS_003", "name": "XSS - javascript:", "pattern": re.compile(r"javascript:\s*\w+", re.I), "severity": "high", "type": "xss"},
    {"id": "LFI_001", "name": "Local File Inclusion", "pattern": re.compile(r"(\.\./|\.\.\\)+", re.I), "severity": "high", "type": "directory_traversal"},
    {"id": "LFI_002", "name": "LFI - /etc/passwd", "pattern": re.compile(r"/etc/passwd", re.I), "severity": "critical", "type": "directory_traversal"},
    {"id": "CMD_001", "name": "Command Injection", "pattern": re.compile(r"(;\s*(id|whoami|cat|ls|pwd|wget|curl)\b)", re.I), "severity": "critical", "type": "command_injection"},
    {"id": "CMD_002", "name": "Command Injection - Pipe", "pattern": re.compile(r"\|(\s*(id|whoami|cat|ls|pwd|wget|curl)\b)", re.I), "severity": "critical", "type": "command_injection"},
    {"id": "SCAN_001", "name": "Path Traversal Scan", "pattern": re.compile(r"(wp-admin|phpmyadmin|admin/|\.env|\.git/config)", re.I), "severity": "medium", "type": "vulnerability_scan"},
    {"id": "SCAN_002", "name": "SQLi Scanner Probe", "pattern": re.compile(r"(\'|\")\s*(or|and|union|select|drop|--)\b", re.I), "severity": "medium", "type": "vulnerability_scan"},
]

ip_hit_count = {}


class WAFProxy:
    def __init__(self):
        self.redis = None
        self.pg_pool = None
        self.session = None
        self.backend_url = BACKEND_URL

    async def connect(self):
        import redis.asyncio as aioredis
        self.redis = aioredis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
        for attempt in range(30):
            try:
                self.pg_pool = await asyncpg.create_pool(PG_DSN, min_size=2, max_size=5)
                break
            except Exception as e:
                if attempt < 29:
                    logger.warning(f"PostgreSQL not ready (attempt {attempt+1}/30): {e}")
                    await asyncio.sleep(2)
                else:
                    logger.error(f"PostgreSQL connection failed after 30 attempts: {e}")
        self.session = aiohttp.ClientSession()

    async def handle_request(self, request: web.Request) -> web.Response:
        ip = request.remote or "0.0.0.0"
        method = request.method
        path = request.path
        query = request.query_string
        headers = dict(request.headers)

        try:
            body = await request.read()
            body_str = body.decode("utf-8", errors="replace")
        except Exception:
            body_str = ""

        target = f"{path}?{query}" if query else path
        matched_rules = []

        for rule in WAF_RULES:
            if rule["pattern"].search(target) or rule["pattern"].search(body_str):
                matched_rules.append(rule)

        if matched_rules:
            ip_hit_count[ip] = ip_hit_count.get(ip, 0) + 1
            worst = max(matched_rules, key=lambda r: {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(r["severity"], 0))

            logger.warning(f"WAF BLOCKED {ip}: {worst['name']} on {path}")

            blocked = ip_hit_count.get(ip, 0) >= BLOCK_THRESHOLD

            await self._publish_attack(ip, method, path, query, headers, body_str, matched_rules, blocked)

            if blocked:
                return web.Response(
                    status=403,
                    text="<html><body><h1>403 Forbidden</h1><p>Your IP has been blocked by the WAF.</p></body></html>",
                    content_type="text/html",
                )
            return web.Response(
                status=403,
                text="<html><body><h1>403 Forbidden</h1><p>Request blocked by WAF.</p></body></html>",
                content_type="text/html",
            )

        try:
            async with self.session.request(method, f"{self.backend_url}{path}", params=request.query,
                                            headers={k: v for k, v in headers.items() if k.lower() not in ("host", "content-length")},
                                            data=body if method in ("POST", "PUT", "PATCH") else None,
                                            timeout=aiohttp.ClientTimeout(total=15)) as resp:
                content = await resp.read()
                resp_headers = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-type", "content-length", "transfer-encoding")}
                return web.Response(status=resp.status, body=content,
                                    content_type=resp.content_type, headers=resp_headers)
        except Exception as e:
            logger.error(f"Backend proxy error: {e}")
            return web.Response(status=502, text="Backend unavailable", content_type="text/plain")

    async def _publish_attack(self, ip: str, method: str, path: str, query: str, headers: dict, body: str, rules: list, blocked: bool):
        event = {
            "timestamp": datetime.utcnow().isoformat(),
            "honeypot": "waf",
            "event_type": "waf_blocked",
            "src_ip": ip,
            "data": {
                "method": method,
                "path": path,
                "query": query,
                "user_agent": headers.get("User-Agent", ""),
                "matched_rules": [r["name"] for r in rules],
                "attack_types": list(set(r["type"] for r in rules)),
                "worst_severity": max(r["severity"] for r in rules),
                "ip_hit_count": ip_hit_count.get(ip, 0),
                "blocked": blocked,
                "body_truncated": body[:500] if body else "",
            },
            "raw": f"WAF blocked {path} from {ip} ({[r['name'] for r in rules]})",
        }
        try:
            stream_event = {k: json.dumps(v) if isinstance(v, (dict, list)) else str(v) for k, v in event.items()}
            await self.redis.xadd("honeypot:events", stream_event, maxlen=100000)
        except Exception as e:
            logger.error(f"Redis error: {e}")

        for rule in rules:
            try:
                async with self.pg_pool.acquire() as conn:
                    await conn.execute(
                        """INSERT INTO waf_blocks (id, src_ip, rule_type, method, path, headers, blocked_at)
                           VALUES ($1, $2, $3, $4, $5, $6, NOW())""",
                        str(uuid.uuid4()), ip, rule["type"], method, path, json.dumps(headers),
                    )
            except Exception as e:
                logger.error(f"DB insert error: {e}")

    async def start(self):
        await self.connect()
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", self.handle_request)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "0.0.0.0", 8081)
        logger.info(f"WAF Proxy listening on 0.0.0.0:8081, forwarding to {self.backend_url}")
        await site.start()
        await asyncio.Event().wait()


if __name__ == "__main__":
    waf = WAFProxy()
    asyncio.run(waf.start())
