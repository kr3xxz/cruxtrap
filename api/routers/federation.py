"""Federation API routes — stub implementation."""

from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/api/federation", tags=["federation"])


@router.get("/peers")
async def list_peers():
    raise HTTPException(503, "Federation module not available")


@router.post("/peers")
async def add_peer():
    raise HTTPException(503, "Federation module not available")


@router.delete("/peers/{peer_id}")
async def delete_peer(peer_id: str):
    raise HTTPException(503, "Federation module not available")


@router.get("/sightings")
async def list_sightings(source: str | None = None):
    raise HTTPException(503, "Federation module not available")
