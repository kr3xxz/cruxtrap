"""Threat intelligence (STIX) API routes."""
from fastapi import APIRouter, Depends, HTTPException
from api.dependencies import get_pg
from api.schemas import STIXFeedResponse, MITREMatrixResponse
from pipeline.stix_gen import events_to_stix_bundle
from pipeline.mitre_mapper import get_mitre_matrix

router = APIRouter(prefix="/api", tags=["threat_intel"])


@router.get("/stix/feed")
async def stix_feed(pg=Depends(get_pg)):
    if pg is None:
        return STIXFeedResponse(bundle={"type": "bundle", "objects": []})

    rows = await pg.fetch("""
        SELECT * FROM attack_events
        ORDER BY timestamp DESC
        LIMIT 200
    """)
    events = [dict(row) for row in rows]
    bundle = events_to_stix_bundle(events)
    return {"bundle": bundle}


@router.get("/mitre/matrix")
async def mitre_matrix():
    matrix = get_mitre_matrix()
    return {"matrix": matrix}
