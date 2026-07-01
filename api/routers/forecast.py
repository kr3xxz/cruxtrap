"""Time-series forecasting API."""
import json
import logging
from typing import Optional, List
from datetime import datetime
from pydantic import BaseModel

from fastapi import APIRouter, Depends, HTTPException, Query
import asyncpg

from api.dependencies import get_db_connection

logger = logging.getLogger("api.forecast")
router = APIRouter(tags=["forecast"])


class ForecastPoint(BaseModel):
    forecast_hour: str
    predicted_count: int
    lower_bound: int
    upper_bound: int


class ForecastResponse(BaseModel):
    forecasts: List[ForecastPoint]
    current_hour_count: int = 0
    trend: str = "stable"


@router.get("/api/forecast", response_model=ForecastResponse)
async def get_forecast(
    hours: int = Query(6, ge=1, le=48),
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")

    rows = await conn.fetch(
        "SELECT * FROM forecast_cache ORDER BY forecast_hour ASC LIMIT $1", hours,
    )

    current = await conn.fetchval(
        "SELECT COUNT(*) FROM attack_events WHERE timestamp > date_trunc('hour', NOW())",
    ) or 0

    forecasts = [
        ForecastPoint(
            forecast_hour=r["forecast_hour"].isoformat(),
            predicted_count=r["predicted_count"],
            lower_bound=r["lower_bound"],
            upper_bound=r["upper_bound"],
        )
        for r in rows
    ]

    trend = "stable"
    if len(forecasts) >= 3:
        first = forecasts[0].predicted_count
        last = forecasts[-1].predicted_count
        diff = last - first
        if diff > 5:
            trend = "increasing"
        elif diff < -5:
            trend = "decreasing"

    return ForecastResponse(forecasts=forecasts, current_hour_count=current or 0, trend=trend)
