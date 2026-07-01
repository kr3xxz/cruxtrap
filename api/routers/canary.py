"""Canary token API routes."""
from fastapi import APIRouter, Depends, HTTPException
from api.dependencies import get_pg
from api.schemas import CanaryEventResponse
from pipeline.canary import CanaryManager

router = APIRouter(prefix="/api/canary", tags=["canary"])

canary_manager = CanaryManager()


@router.get("/events", response_model=list[CanaryEventResponse])
async def canary_events(pg=Depends(get_pg)):
    rows = canary_manager.get_triggered_events()
    # Also try from DB
    if pg:
        db_rows = await pg.fetch("""
            SELECT * FROM canary_tokens
            WHERE is_triggered = true
            ORDER BY triggered_at DESC
            LIMIT 50
        """)
        for row in db_rows:
            rows.append({
                "id": row["id"],
                "token": row["token"],
                "token_type": row["token_type"],
                "honeypot": row["honeypot"],
                "location": row["location"],
                "description": row["description"],
                "is_triggered": True,
                "triggered_at": row["triggered_at"].isoformat() if row["triggered_at"] else "",
                "triggered_by_ip": row["triggered_by_ip"],
            })

    return [
        CanaryEventResponse(
            id=t.get("id", ""),
            token=t.get("token", ""),
            token_type=t.get("token_type", ""),
            honeypot=t.get("honeypot", ""),
            location=t.get("location", ""),
            description=t.get("description"),
            is_triggered=t.get("is_triggered", False),
            triggered_at=t.get("triggered_at"),
            triggered_by_ip=t.get("triggered_by_ip"),
        )
        for t in rows
    ]


@router.get("/tokens", response_model=list[CanaryEventResponse])
async def canary_tokens():
    tokens = canary_manager.get_tokens()
    return [
        CanaryEventResponse(
            id=t.get("id", ""),
            token=t.get("token", ""),
            token_type=t.get("token_type", ""),
            honeypot=t.get("honeypot", ""),
            location=t.get("location", ""),
            description=t.get("description"),
            is_triggered=t.get("is_triggered", False),
            triggered_at=t.get("triggered_at"),
            triggered_by_ip=t.get("triggered_by_ip"),
        )
        for t in tokens
    ]
