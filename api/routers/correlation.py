"""Campaign API routes — now backed by campaign_clusters (enterprise clusters)."""
import json
import logging
from typing import Any
from fastapi import APIRouter, Depends, HTTPException
from api.dependencies import get_pg
from api.schemas import CampaignResponse

logger = logging.getLogger("api.correlation")
router = APIRouter(prefix="/api/campaigns", tags=["campaigns"])


def _parse_json_field(val: Any) -> Any:
    if isinstance(val, str):
        try:
            return json.loads(val)
        except (json.JSONDecodeError, TypeError):
            return val
    return val or []


CAMPAIGN_COLUMNS = """
    id, primary_ip AS attacker_ip, start_time, end_time,
    honeypots_touched, session_count AS event_count,
    techniques_used, confidence AS severity_score, severity,
    tools_detected, '[]'::jsonb AS attack_types,
    timeline, TRUE AS is_active
"""


@router.get("")
async def list_campaigns(pg=Depends(get_pg)):
    if pg is None:
        return []

    rows = await pg.fetch(f"""
        SELECT {CAMPAIGN_COLUMNS}
        FROM campaign_clusters
        ORDER BY confidence DESC, end_time DESC NULLS LAST
        LIMIT 100
    """)

    result = []
    for row in rows:
        try:
            item = {
                "id": row["id"],
                "attacker_ip": row["attacker_ip"],
                "start_time": row["start_time"].isoformat() if row["start_time"] else "",
                "end_time": row["end_time"].isoformat() if row["end_time"] else "",
                "honeypots_touched": _parse_json_field(row["honeypots_touched"]),
                "event_count": row["event_count"],
                "techniques_used": _parse_json_field(row["techniques_used"]),
                "severity_score": row["severity_score"],
                "severity": row["severity"],
                "timeline": _parse_json_field(row["timeline"]),
                "is_active": row["is_active"],
                "attack_types": _parse_json_field(row["attack_types"]),
                "tools_detected": _parse_json_field(row["tools_detected"]),
            }
            result.append(item)
        except Exception as e:
            logger.error(f"Error building campaign {row.get('id', '?')}: {e}")
    return result


@router.get("/{campaign_id}")
async def get_campaign(campaign_id: str, pg=Depends(get_pg)):
    if pg is None:
        raise HTTPException(503, "Database unavailable")

    row = await pg.fetchrow(
        f"SELECT {CAMPAIGN_COLUMNS} FROM campaign_clusters WHERE id = $1",
        campaign_id,
    )
    if not row:
        raise HTTPException(404, "Campaign not found")

    return {
        "id": row["id"],
        "attacker_ip": row["attacker_ip"],
        "start_time": row["start_time"].isoformat() if row["start_time"] else "",
        "end_time": row["end_time"].isoformat() if row["end_time"] else "",
        "honeypots_touched": _parse_json_field(row["honeypots_touched"]),
        "event_count": row["event_count"],
        "techniques_used": _parse_json_field(row["techniques_used"]),
        "severity_score": row["severity_score"],
        "severity": row["severity"],
        "timeline": _parse_json_field(row["timeline"]),
        "is_active": row["is_active"],
        "attack_types": _parse_json_field(row["attack_types"]),
        "tools_detected": _parse_json_field(row["tools_detected"]),
    }
