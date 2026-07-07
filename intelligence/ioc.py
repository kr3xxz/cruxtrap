from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Dict, List, Optional

from intelligence.core.base import IOCExtractor
from intelligence.core.config import IntelligenceConfig
from intelligence.core.types import IOCEntry, IOCTypes, now_iso


IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_PATTERN = re.compile(
    r"\b([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b"
)
URL_PATTERN = re.compile(r"https?://[^\s<>\"']+|ftp://[^\s<>\"']+")
HASH_SHA256_PATTERN = re.compile(r"\b[A-Fa-f0-9]{64}\b")
HASH_SHA1_PATTERN = re.compile(r"\b[A-Fa-f0-9]{40}\b")
HASH_MD5_PATTERN = re.compile(r"\b[A-Fa-f0-9]{32}\b")
EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
USER_AGENT_PATTERN = re.compile(
    r"(Mozilla|Chrome|Safari|Opera|MSIE|Trident|Edge|curl/[\d.]+|Wget/[\d.]+|Python-urllib|Go-http-client)"
    r"/?[\d.]*(?:\([^)]+\))?(?:\s[a-zA-Z0-9/_.-]+)*"
)
REGISTRY_PATTERN = re.compile(
    r"[HKCU|HKLM|HKCR|HKU|HKEY_][A-Z_\\0-9a-z]+",
)
MUTEX_PATTERN = re.compile(
    r"(Global|Local)\\?[A-Za-z0-9_\-]{8,64}",
)
FILENAME_PATTERN = re.compile(
    r"\b[\w\-]+\.(exe|dll|sys|ps1|vbs|js|py|bat|cmd|sh|pl|php|asp|jsp|war|jar|docm|xlsm|ppt m)\b",
    re.IGNORECASE,
)

PRIVATE_IP_RANGES = [
    re.compile(r"^10\."),
    re.compile(r"^172\.(1[6-9]|2\d|3[01])\."),
    re.compile(r"^192\.168\."),
    re.compile(r"^127\."),
    re.compile(r"^169\.254\."),
]


def _is_private_ip(ip: str) -> bool:
    for pattern in PRIVATE_IP_RANGES:
        if pattern.match(ip):
            return True
    return False


class IOCExtractorImpl(IOCExtractor):
    def __init__(self, config: Optional[IntelligenceConfig] = None) -> None:
        super().__init__(config)
        self._store: Dict[str, IOCEntry] = {}

    async def initialize(self) -> None:
        await self._load_store()
        self.logger.info("IOCExtractor initialised (stored: %d)", len(self._store))

    async def shutdown(self) -> None:
        await self._save_store()
        self.logger.info("IOCExtractor shut down")

    async def extract_iocs(
        self,
        text: str,
        source: str,
        context: str = "",
    ) -> List[IOCEntry]:
        iocs: List[IOCEntry] = []
        seen: set = set()
        ts = now_iso()

        for match in IP_PATTERN.finditer(text):
            ip = match.group()
            if _is_private_ip(ip):
                continue
            key = f"ip:{ip}"
            if key not in seen:
                seen.add(key)
                iocs.append(
                    self._make_ioc(IOCTypes.IP, ip, context, source, ts, tags=["ip"])
                )

        for match in DOMAIN_PATTERN.finditer(text):
            domain = match.group().lower()
            if domain in ("localhost",):
                continue
            key = f"domain:{domain}"
            if key not in seen:
                seen.add(key)
                tags = ["domain"]
                iocs.append(
                    self._make_ioc(
                        IOCTypes.DOMAIN, domain, context, source, ts, tags=tags
                    )
                )

        for match in URL_PATTERN.finditer(text):
            url = match.group()
            key = f"url:{url}"
            if key not in seen:
                seen.add(key)
                iocs.append(
                    self._make_ioc(
                        IOCTypes.URL, url, context, source, ts, tags=["url", "network"]
                    )
                )

        for match in HASH_SHA256_PATTERN.finditer(text):
            h = match.group()
            key = f"sha256:{h}"
            if key not in seen:
                seen.add(key)
                iocs.append(
                    self._make_ioc(
                        IOCTypes.HASH_SHA256,
                        h,
                        context,
                        source,
                        ts,
                        tags=["hash", "sha256"],
                    )
                )

        for match in HASH_SHA1_PATTERN.finditer(text):
            h = match.group()
            key = f"sha1:{h}"
            if key not in seen:
                seen.add(key)
                iocs.append(
                    self._make_ioc(
                        IOCTypes.HASH_SHA1,
                        h,
                        context,
                        source,
                        ts,
                        tags=["hash", "sha1"],
                    )
                )

        for match in HASH_MD5_PATTERN.finditer(text):
            h = match.group()
            key = f"md5:{h}"
            if key not in seen:
                seen.add(key)
                iocs.append(
                    self._make_ioc(
                        IOCTypes.HASH_MD5, h, context, source, ts, tags=["hash", "md5"]
                    )
                )

        for match in FILENAME_PATTERN.finditer(text):
            fn = match.group()
            key = f"filename:{fn}"
            if key not in seen:
                seen.add(key)
                tags = ["file"]
                if any(
                    fn.endswith(ext)
                    for ext in [".exe", ".dll", ".sys", ".ps1", ".vbs", ".js"]
                ):
                    tags.append("executable")
                iocs.append(
                    self._make_ioc(
                        IOCTypes.FILENAME, fn, context, source, ts, tags=tags
                    )
                )

        for match in USER_AGENT_PATTERN.finditer(text):
            ua = match.group().strip()[:200]
            if ua:
                key = f"ua:{ua}"
                if key not in seen:
                    seen.add(key)
                    iocs.append(
                        self._make_ioc(
                            IOCTypes.USER_AGENT,
                            ua,
                            context,
                            source,
                            ts,
                            tags=["user_agent"],
                        )
                    )

        for match in REGISTRY_PATTERN.finditer(text):
            rp = match.group()
            key = f"registry:{rp}"
            if key not in seen:
                seen.add(key)
                iocs.append(
                    self._make_ioc(
                        IOCTypes.REGISTRY_PATH,
                        rp,
                        context,
                        source,
                        ts,
                        tags=["registry"],
                    )
                )

        for match in EMAIL_PATTERN.finditer(text):
            em = match.group()
            key = f"email:{em}"
            if key not in seen:
                seen.add(key)
                iocs.append(
                    self._make_ioc(
                        IOCTypes.EMAIL, em, context, source, ts, tags=["email"]
                    )
                )

        for ioc in iocs:
            await self.store_ioc(ioc)

        return iocs

    async def extract_from_session(
        self,
        session_data: Dict[str, Any],
    ) -> List[IOCEntry]:
        all_text = ""
        source = session_data.get("session_id", "unknown")
        actions = session_data.get("actions", [])
        for action in actions:
            all_text += str(action.get("raw", "")) + "\n"
            all_text += str(action.get("data", {})) + "\n"

        for key in ("username", "password", "command", "src_ip"):
            val = session_data.get(key, "")
            if val:
                all_text += str(val) + "\n"

        return await self.extract_iocs(
            all_text, source, context=f"Session {source[:12]}"
        )

    async def store_ioc(self, ioc: IOCEntry) -> None:
        existing = self._store.get(ioc["id"])
        if existing:
            existing["last_seen"] = ioc["last_seen"]
            existing["confidence"] = max(existing["confidence"], ioc["confidence"])
            existing["related_iocs"] = list(
                set(existing["related_iocs"] + ioc["related_iocs"])
            )
        else:
            self._store[ioc["id"]] = ioc

    async def search_iocs(
        self,
        ioc_type: Optional[str] = None,
        value: Optional[str] = None,
        limit: int = 100,
    ) -> List[IOCEntry]:
        results: List[IOCEntry] = []
        for ioc in self._store.values():
            if ioc_type and ioc["ioc_type"] != ioc_type:
                continue
            if value and value.lower() not in ioc["value"].lower():
                continue
            results.append(ioc)
            if len(results) >= limit:
                break
        return results

    async def _load_store(self) -> None:
        path = self.config.ioc_db_path
        if os.path.exists(path):
            try:
                with open(path) as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            data = json.loads(line)
                            entry = IOCEntry(**data)
                            self._store[entry["id"]] = entry
            except Exception as e:
                self.logger.warning("Failed to load IOC store: %s", e)

    async def _save_store(self) -> None:
        path = self.config.ioc_db_path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        try:
            with open(path, "w") as f:
                for entry in self._store.values():
                    f.write(json.dumps(entry) + "\n")
        except Exception as e:
            self.logger.warning("Failed to save IOC store: %s", e)

    def _make_ioc(
        self,
        ioc_type: IOCTypes,
        value: str,
        context: str,
        source: str,
        ts: str,
        tags: Optional[List[str]] = None,
    ) -> IOCEntry:
        raw = f"{ioc_type.value}:{value}"
        entry_id = hashlib.sha256(raw.encode()).hexdigest()[:32]
        return IOCEntry(
            id=entry_id,
            ioc_type=ioc_type.value,
            value=value,
            context=context[:200] if context else "",
            source=source,
            confidence=0.7,
            first_seen=ts,
            last_seen=ts,
            tags=tags or [],
            severity="medium",
            related_iocs=[],
        )
