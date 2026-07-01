"""Campaign/correlation API routes."""
import json
from typing import Any
from fastapi import APIRouter, Depends, HTTPException
from api.dependencies import get_pg
from api.schemas import CampaignResponse

router = APIRouter(prefix="/api/campaigns", tags=["campaigns"])


def _parse_json_field(val: Any) -> Any:
    if isinstance(val, str):
        try:
            return json.loads(val)
        except (json.JSONDecodeError, TypeError):
            return val
    return val or []


@router.get("", response_model=list[CampaignResponse])
async def list_campaigns(pg=Depends(get_pg)):
    if pg is None:
        return []

    rows = await pg.fetch("""
        SELECT * FROM attacker_campaigns
        ORDER BY severity_score DESC, end_time DESC
        LIMIT 100
    """)

    return [
        CampaignResponse(
            id=row["id"],
            attacker_ip=row["attacker_ip"],
            start_time=row["start_time"].isoformat() if row["start_time"] else "",
            end_time=row["end_time"].isoformat() if row["end_time"] else "",
            honeypots_touched=_parse_json_field(row["honeypots_touched"]),
            event_count=row["event_count"],
            techniques_used=_parse_json_field(row["techniques_used"]),
            severity_score=row["severity_score"],
            severity=row["severity"],
            timeline=_parse_json_field(row["timeline"]),
            is_active=row["is_active"],
        )
        for row in rows
    ]


@router.get("/{campaign_id}", response_model=CampaignResponse)
async def get_campaign(campaign_id: str, pg=Depends(get_pg)):
    if pg is None:
        raise HTTPException(404, "Database not available")

    row = await pg.fetchrow(
        "SELECT * FROM attacker_campaigns WHERE id = $1", campaign_id
    )
    if not row:
        raise HTTPException(404, "Campaign not found")

    return CampaignResponse(
        id=row["id"],
        attacker_ip=row["attacker_ip"],
        start_time=row["start_time"].isoformat() if row["start_time"] else "",
        end_time=row["end_time"].isoformat() if row["end_time"] else "",
        honeypots_touched=_parse_json_field(row["honeypots_touched"]),
        event_count=row["event_count"],
        techniques_used=_parse_json_field(row["techniques_used"]),
        severity_score=row["severity_score"],
        severity=row["severity"],
        timeline=_parse_json_field(row["timeline"]),
        is_active=row["is_active"],
    )
