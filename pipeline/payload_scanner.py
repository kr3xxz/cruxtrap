"""Fileless payload capture and scanning with YARA/ClamAV."""
import os
import json
import asyncio
import hashlib
import logging
import tempfile
from datetime import datetime
from typing import Optional

import asyncpg
import redis.asyncio as aioredis

logger = logging.getLogger("pipeline.payload_scanner")

PG_DSN = os.environ.get("PG_DSN", "postgresql://cruxtrap:changeme_pr0ducti0n@postgres:5432/cruxtrap")
REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
YARA_RULES_PATH = os.environ.get("YARA_RULES_PATH", "/tmp/yara_rules.yar")
PAYLOAD_STORAGE = os.environ.get("PAYLOAD_STORAGE", "/tmp/payloads")

YARA_RULES = """
rule SuspiciousPowerShell {
    strings:
        $a = "-enc" nocase
        $b = "hidden" nocase
        $c = "downloadstring" nocase
        $d = "iex" nocase
    condition: any of them
}

rule Base64Payload {
    strings:
        $a = /[A-Za-z0-9+\/]{100,}={0,2}/
    condition: #a > 2
}

rule WebShell {
    strings:
        $a = "<?php" nocase
        $b = "cmd=" nocase
        $c = "passthru" nocase
        $d = "system(" nocase
    condition: 2 of them
}

rule MaliciousScript {
    strings:
        $a = "eval(" nocase
        $b = "base64_decode" nocase
        $c = "shell_exec" nocase
        $d = "exec(" nocase
    condition: 2 of them
}
"""


class PayloadScanner:
    def __init__(self):
        self.pg_pool = None
        self.redis = None
        self.yara_rules = None
        self._ensure_storage()

    def _ensure_storage(self):
        os.makedirs(PAYLOAD_STORAGE, exist_ok=True)
        os.makedirs(os.path.join(PAYLOAD_STORAGE, "samples"), exist_ok=True)

    async def connect(self):
        self.pg_pool = await asyncpg.create_pool(PG_DSN, min_size=2, max_size=5)
        self.redis = aioredis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)

    async def process_stream(self):
        await self.connect()
        logger.info("Payload scanner listening for events with payloads...")
        last_id = "0-0"

        while True:
            try:
                results = await self.redis.xread({"honeypot:events": last_id}, count=10, block=3000)
                if results:
                    for stream_name, messages in results:
                        for msg_id, msg_data in messages:
                            await self._examine_event(dict(msg_data))
                        last_id = msg_id
            except Exception as e:
                logger.error(f"Payload scanner error: {e}")
                await asyncio.sleep(3)

    async def _examine_event(self, event: dict):
        raw = event.get("raw", "")
        data = event.get("data", {})
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except Exception:
                data = {}

        honeypot = event.get("honeypot", "")
        ip = event.get("src_ip", "")
        event_id = event.get("event_id", "")

        if not event_id:
            return

        payloads = self._extract_payloads(raw, data, honeypot)

        for payload_text, filename in payloads:
            await self._scan_payload(payload_text, filename, event_id, honeypot, ip)

    def _extract_payloads(self, raw: str, data: dict, honeypot: str) -> list:
        payloads = []

        if raw and len(raw) > 50:
            payloads.append((raw, None))

        if honeypot == "ftp" and data.get("filename"):
            payloads.append((data.get("command", ""), data.get("filename")))

        if honeypot == "http":
            body = data.get("body", "") or data.get("raw", "")
            if body and len(body) > 50:
                payloads.append((body, "http_body.txt"))
            for key in ("cmd", "command", "exec"):
                val = data.get(key)
                if val:
                    payloads.append((str(val), f"http_{key}.txt"))

        if honeypot == "smb" and data.get("write_data"):
            payloads.append((str(data["write_data"]), "smb_write.bin"))

        return payloads

    async def _scan_payload(self, content: str, filename: Optional[str], event_id: str, honeypot: str, ip: str):
        content_bytes = content.encode("utf-8", errors="replace")
        sha256 = hashlib.sha256(content_bytes).hexdigest()
        size = len(content_bytes)

        async with self.pg_pool.acquire() as conn:
            existing = await conn.fetchrow(
                "SELECT id FROM payload_samples WHERE file_hash_sha256 = $1", sha256,
            )
            if existing:
                return

        scan_result = await self._clamav_scan(content_bytes)
        yara_matches = self._yara_scan(content_bytes)

        iocs = self._extract_iocs(content)

        sample_path = os.path.join(PAYLOAD_STORAGE, "samples", f"{sha256}.bin")
        try:
            with open(sample_path, "wb") as f:
                f.write(content_bytes)
        except Exception as e:
            logger.error(f"Failed to save sample: {e}")
            sample_path = None

        async with self.pg_pool.acquire() as conn:
            await conn.execute(
                """INSERT INTO payload_samples
                   (id, event_id, honeypot, src_ip, filename, file_hash_sha256, file_size,
                    is_malicious, scan_result, yara_matches, iocs, raw_path, created_at)
                   VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW())""",
                event_id, honeypot, ip, filename, sha256, size,
                scan_result == "malicious" or len(yara_matches) > 0,
                scan_result, json.dumps(yara_matches), json.dumps(iocs), sample_path,
            )

        if scan_result == "malicious" or yara_matches:
            logger.warning(f"Malicious payload detected: {sha256[:16]} from {ip} on {honeypot}")
            await self.redis.xadd("honeypot:alerts", {
                "type": "malicious_payload",
                "sha256": sha256, "src_ip": ip, "honeypot": honeypot,
                "scan_result": scan_result, "yara_matches": json.dumps(yara_matches),
                "timestamp": datetime.utcnow().isoformat(),
            }, maxlen=10000)

    async def _clamav_scan(self, content: bytes) -> str:
        try:
            with tempfile.NamedTemporaryFile(delete=False, suffix=".scan") as f:
                f.write(content)
                tmp_path = f.name

            proc = await asyncio.create_subprocess_exec(
                "clamscan", "--stdout", "--no-summary", tmp_path,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await proc.communicate()
            os.unlink(tmp_path)

            result = stdout.decode().strip()
            if "FOUND" in result:
                return "malicious"
            return "clean"
        except FileNotFoundError:
            return "clamav_unavailable"
        except Exception as e:
            logger.warning(f"ClamAV scan error: {e}")
            return "error"

    def _yara_scan(self, content: bytes) -> list:
        try:
            import yara
            if self.yara_rules is None:
                rules_path = YARA_RULES_PATH
                if not os.path.exists(rules_path):
                    os.makedirs(os.path.dirname(rules_path), exist_ok=True)
                    with open(rules_path, "w") as f:
                        f.write(YARA_RULES)
                self.yara_rules = yara.compile(rules_path)

            matches = self.yara_rules.match(data=content)
            return [str(m.rule) for m in matches]
        except ImportError:
            return []
        except Exception as e:
            logger.warning(f"YARA scan error: {e}")
            return []

    def _extract_iocs(self, content: str) -> list:
        import re
        iocs = []
        ip_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
        domain_pattern = re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b')
        url_pattern = re.compile(r'https?://[^\s\'"<>]+')
        hash_pattern = re.compile(r'\b[a-fA-F0-9]{32,64}\b')

        for match in ip_pattern.findall(content):
            if not match.startswith(("10.", "172.", "192.168.", "127.")):
                iocs.append(f"ip:{match}")
        for match in domain_pattern.findall(content):
            if not match.endswith((".local", ".lan")):
                iocs.append(f"domain:{match.lower()}")
        for match in url_pattern.findall(content):
            iocs.append(f"url:{match}")
        for match in hash_pattern.findall(content):
            iocs.append(f"hash:{match}")

        return list(set(iocs[:50]))
