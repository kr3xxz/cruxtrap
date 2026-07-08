"""Intelligence API routes — stub implementation."""

from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/api/intelligence", tags=["intelligence"])


@router.get("/health")
async def intelligence_health():
    raise HTTPException(503, "Intelligence module not available")


@router.get("/iocs")
async def intelligence_iocs():
    raise HTTPException(503, "Intelligence module not available")


@router.get("/sigma-rules")
async def intelligence_sigma_rules():
    raise HTTPException(503, "Intelligence module not available")


@router.get("/yara-rules")
async def intelligence_yara_rules():
    raise HTTPException(503, "Intelligence module not available")


@router.post("/analyze-session")
async def intelligence_analyze_session():
    raise HTTPException(503, "Intelligence module not available")


@router.post("/analyze-file")
async def intelligence_analyze_file():
    raise HTTPException(503, "Intelligence module not available")