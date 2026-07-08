"""Threat forecast endpoint — provides short-term attack predictions based on intelligence engine."""

from fastapi import APIRouter, Depends, HTTPException

from api.dependencies import deps, get_pg

router = APIRouter(prefix="/api/forecast", tags=["forecast"])


@router.get("")
async def get_forecast(pg=Depends(get_pg)):
    if pg is None:
        raise HTTPException(503, "Database not available")

    rows = await pg.fetch(
        """
        SELECT
            COUNT(*) AS total_attacks,
            COUNT(DISTINCT source_ip) AS unique_attackers,
            COUNT(DISTINCT attack_type) AS attack_types,
            COALESCE(AVG(threat_score), 0.0) AS avg_threat_score,
            MAX(threat_score) AS max_threat_score
        FROM attack_events
        WHERE timestamp >= NOW() - INTERVAL '24 hours'
        """
    )
    if not rows:
        return {
            "period_hours": 24,
            "total_attacks": 0,
            "unique_attackers": 0,
            "attack_types": 0,
            "avg_threat_score": 0.0,
            "max_threat_score": 0.0,
        }

    row = rows[0]
    return {
        "total_hours": 24,
        "total_attacks": row["total_attacks"],
        "unique_attackers": row["unique_attackers"],
        "attack_types": row["attack_types"],
        "avg_threat_score": float(row["avg_threat_score"]) if row["avg_threat_score"] else 0.0,
        "max_threat_score": float(row["max_threat_score"]) if row["max_threat_score"] else 0.0,
    }