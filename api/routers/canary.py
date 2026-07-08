"""Canary token API routes — stub implementation."""

from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/api/canary", tags=["canary"])


@router.get("/events")
async def canary_events():
    raise HTTPException(503, "Canary module not available")


@router.get("/tokens")
async def canary_tokens():
    raise HTTPException(503, "Canary module not available")
