"""Extended geo endpoints with time-decay heatmap and detailed point data."""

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
    attack_types: list[str] = []
    severities: list[str] = []
    country: Optional[str] = None
    city: Optional[str] = None


class GeoDetailPoint(BaseModel):
    latitude: float
    longitude: float
    intensity: float
    attack_type: str
    severity: str
    country: Optional[str] = None
    city: Optional[str] = None
    count: int = 1


@router.get("/api/geo/heatmap", response_model=List[HeatmapPoint])
async def get_heatmap(
    hours: int = Query(24, le=168),
    min_severity: Optional[str] = Query(None, regex="^(low|medium|high|critical)$"),
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")

    severity_filter = ""
    params: list = [hours]
    if min_severity:
        severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        sev_idx = severity_order.get(min_severity, 0)
        severity_filter = "AND CASE severity WHEN 'critical' THEN 3 WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END >= $2"
        params.append(sev_idx)

    rows = await conn.fetch(
        f"""SELECT latitude, longitude,
                   COUNT(*) as raw_intensity,
                   AVG(EXTRACT(EPOCH FROM (NOW() - timestamp)) / 3600) as avg_age_hours,
                   ARRAY_AGG(DISTINCT attack_type) FILTER (WHERE attack_type IS NOT NULL) as attack_types,
                   ARRAY_AGG(DISTINCT severity) FILTER (WHERE severity IS NOT NULL) as severities,
                   MAX(country) as country,
                   MAX(city) as city
            FROM attack_events
            WHERE latitude IS NOT NULL AND longitude IS NOT NULL
              AND timestamp > NOW() - INTERVAL '1 hour' * $1
              {severity_filter}
            GROUP BY latitude, longitude
            ORDER BY raw_intensity DESC
            LIMIT 5000""",
        *params,
    )

    result = []
    for r in rows:
        raw_intensity = float(r["raw_intensity"])
        avg_age = float(r["avg_age_hours"]) if r["avg_age_hours"] is not None else 24.0
        decay = max(0.1, 1.0 - (avg_age / hours) * 0.7)
        intensity = round(raw_intensity * decay, 2)

        result.append(
            HeatmapPoint(
                latitude=float(r["latitude"]),
                longitude=float(r["longitude"]),
                intensity=min(intensity, 100.0),
                attack_types=list(r["attack_types"]) if r["attack_types"] else [],
                severities=list(r["severities"]) if r["severities"] else [],
                country=r["country"],
                city=r["city"],
            )
        )

    return result


@router.get("/api/geo/points", response_model=List[GeoDetailPoint])
async def get_geo_points(
    hours: int = Query(24, le=168),
    limit: int = Query(300, le=1000),
    min_severity: Optional[str] = Query(None, regex="^(low|medium|high|critical)$"),
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")

    severity_filter = ""
    params: list = [hours, limit]
    if min_severity:
        severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        sev_idx = severity_order.get(min_severity, 0)
        severity_filter = "AND CASE severity WHEN 'critical' THEN 3 WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END >= $3"
        params.append(sev_idx)

    rows = await conn.fetch(
        f"""SELECT latitude, longitude, attack_type, severity,
                   country, city, COUNT(*) as cnt
            FROM attack_events
            WHERE latitude IS NOT NULL AND longitude IS NOT NULL
              AND latitude != 0 AND longitude != 0
              AND timestamp > NOW() - INTERVAL '1 hour' * $1
              {severity_filter}
            GROUP BY latitude, longitude, attack_type, severity, country, city
            ORDER BY cnt DESC
            LIMIT $2""",
        *params,
    )

    return [
        GeoDetailPoint(
            latitude=float(r["latitude"]),
            longitude=float(r["longitude"]),
            intensity=float(r["cnt"]),
            attack_type=r["attack_type"] or "unknown",
            severity=r["severity"] or "info",
            country=r["country"],
            city=r["city"],
            count=r["cnt"],
        )
        for r in rows
    ]
