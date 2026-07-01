"""Extended geo endpoint with heatmap coordinates."""
import logging
from typing import Optional, List
from pydantic import BaseModel

from fastapi import APIRouter, Depends, HTTPException, Query
import asyncpg

from api.dependencies import get_db_connection

logger = logging.getLogger("api.geo")
router = APIRouter(tags=["geo"])


class HeatmapPoint(BaseModel):
    latitude: float
    longitude: float
    intensity: float = 1.0


@router.get("/api/geo/heatmap", response_model=List[HeatmapPoint])
async def get_heatmap(
    hours: int = Query(24, le=168),
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")
    rows = await conn.fetch(
        """SELECT latitude, longitude, COUNT(*) as intensity
           FROM attack_events
           WHERE latitude IS NOT NULL AND longitude IS NOT NULL
             AND timestamp > NOW() - INTERVAL '1 hour' * $1
           GROUP BY latitude, longitude
           LIMIT 5000""",
        hours,
    )
    return [
        HeatmapPoint(latitude=r["latitude"], longitude=r["longitude"], intensity=float(r["intensity"]))
        for r in rows
    ]
