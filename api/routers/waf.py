"""WAF monitoring API routes — stub implementation."""

from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/api/waf", tags=["waf"])


@router.get("/blocked")
async def waf_blocked(page: int = 1, per_page: int = 10):
    raise HTTPException(503, "WAF module not available")


@router.get("/stats")
async def waf_stats():
    raise HTTPException(503, "WAF module not available")
