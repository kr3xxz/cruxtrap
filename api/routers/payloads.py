"""Payload analysis API — list scanned payloads and IOCs."""
import json
import logging
from typing import Optional, List
from pydantic import BaseModel

from fastapi import APIRouter, Depends, HTTPException, Query
import asyncpg

from api.dependencies import get_db_connection

logger = logging.getLogger("api.payloads")
router = APIRouter(tags=["payloads"])


class PayloadSampleResponse(BaseModel):
    id: str
    honeypot: str
    src_ip: str
    filename: Optional[str] = None
    file_hash_sha256: str
    file_size: int
    is_malicious: Optional[bool] = None
    scan_result: Optional[str] = None
    yara_matches: List[str] = []
    iocs: List[str] = []
    created_at: str


@router.get("/api/payloads", response_model=List[PayloadSampleResponse])
async def list_payloads(
    limit: int = Query(50, le=200),
    malicious_only: bool = Query(False),
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")
    if malicious_only:
        rows = await conn.fetch(
            "SELECT * FROM payload_samples WHERE is_malicious = true ORDER BY created_at DESC LIMIT $1",
            limit,
        )
    else:
        rows = await conn.fetch(
            "SELECT * FROM payload_samples ORDER BY created_at DESC LIMIT $1", limit,
        )
    return [
        PayloadSampleResponse(
            id=r["id"], honeypot=r["honeypot"], src_ip=r["src_ip"],
            filename=r.get("filename"), file_hash_sha256=r["file_hash_sha256"],
            file_size=r["file_size"], is_malicious=r.get("is_malicious"),
            scan_result=r.get("scan_result"),
            yara_matches=json.loads(r.get("yara_matches", "[]")),
            iocs=json.loads(r.get("iocs", "[]")),
            created_at=r["created_at"].isoformat(),
        )
        for r in rows
    ]


@router.get("/api/payloads/stats")
async def payload_stats(conn: asyncpg.Connection = Depends(get_db_connection)):
    if not conn:
        raise HTTPException(503, "Database unavailable")
    total = await conn.fetchval("SELECT COUNT(*) FROM payload_samples") or 0
    malicious = await conn.fetchval("SELECT COUNT(*) FROM payload_samples WHERE is_malicious = true") or 0
    unique_iocs = await conn.fetchval(
        "SELECT COUNT(DISTINCT elem) FROM payload_samples, jsonb_array_elements_text(iocs::jsonb) AS elem",
    ) or 0
    return {"total_samples": total, "malicious": malicious, "unique_iocs": unique_iocs, "yara_rules_loaded": True}


@router.get("/api/payloads/iocs")
async def list_iocs(
    limit: int = Query(100, le=500),
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")
    rows = await conn.fetch(
        "SELECT iocs FROM payload_samples ORDER BY created_at DESC LIMIT $1", limit,
    )
    all_iocs = []
    for r in rows:
        all_iocs.extend(json.loads(r.get("iocs", "[]")))
    unique = list(set(all_iocs))
    return {"total": len(unique), "iocs": unique[:limit]}
