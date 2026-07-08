"""Payload analysis API routes — stub implementation."""

from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/api/payloads", tags=["payloads"])


@router.get("")
async def list_payloads():
    raise HTTPException(503, "Payload analysis module not available")


@router.get("/stats")
async def payload_stats():
    raise HTTPException(503, "Payload analysis module not available")


@router.get("/iocs")
async def payload_iocs():
    raise HTTPException(503, "Payload analysis module not available")
