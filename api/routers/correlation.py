"""Campaign API routes — full detail from campaign_clusters."""

import json
import logging
from typing import Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from api.dependencies import get_pg
from api.schemas import CampaignResponse, CampaignListResponse, CampaignStatsResponse

logger = logging.getLogger("api.correlation")
router = APIRouter(prefix="/api/campaigns", tags=["campaigns"])


def _parse_json_field(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, str):
        try:
            return json.loads(val)
        except (json.JSONDecodeError, TypeError):
            return val
    if isinstance(val, (list, dict)):
        return val
    return val


CAMPAIGN_COLUMNS = """
    id, name, primary_ip AS attacker_ip, attacker_ips, start_time, end_time,
    duration_hours, session_count AS event_count,
    honeypots_touched, techniques_used, tools_detected, phases, ttp_evolution,
    objectives, confidence AS severity_score, severity, coherence, radius,
    timeline, session_ids, status, multi_ip_linked, behaviour_summary,
    investigation_id, last_activity, created_at, updated_at,
    summary, objective, behavior_score, risk_score, change_feed,
    command_count, credential_count, file_count, payload_count,
    mitre_techniques, investigation_status
"""


def _build_filter_clause(
    status: Optional[str],
    risk: Optional[str],
    behavior: Optional[str],
    objective: Optional[str],
    honeypot: Optional[str],
    ip_search: Optional[str],
    mitre_tactic: Optional[str],
    mitre_technique: Optional[str],
    time_range: Optional[str],
    is_new: Optional[bool],
    is_updated: Optional[bool],
) -> tuple[str, list]:
    wheres = []
    params = []
    idx = 1

    if status and status != "all":
        if status == "active_new":
            wheres.append(f"(investigation_status IN ('new', 'active', 'updated'))")
        elif status == "stale_closed":
            wheres.append(f"(investigation_status IN ('stale', 'closed'))")
        else:
            wheres.append(f"investigation_status = ${idx}::varchar")
            params.append(status)
            idx += 1

    if risk and risk != "all":
        risk_map = {"critical": 0.8, "high": 0.6, "medium": 0.4, "low": 0.2}
        min_risk = risk_map.get(risk, 0)
        wheres.append(f"risk_score >= ${idx}::float8")
        params.append(str(min_risk))
        idx += 1

    if behavior and behavior != "all":
        wheres.append(f"behavior_score >= ${idx}::float8")
        params.append(behavior)
        idx += 1

    if objective and objective != "all":
        wheres.append(f"objective ILIKE ${idx}::varchar")
        params.append(f"%{objective}%")
        idx += 1

    if honeypot and honeypot != "all":
        wheres.append(f"honeypots_touched::text ILIKE ${idx}::varchar")
        params.append(f"%{honeypot}%")
        idx += 1

    if ip_search:
        wheres.append(f"(primary_ip ILIKE ${idx}::varchar OR attacker_ips::text ILIKE ${idx}::varchar)")
        params.append(f"%{ip_search}%")
        idx += 1

    if mitre_tactic:
        wheres.append(f"phases::text ILIKE ${idx}::varchar")
        params.append(f"%{mitre_tactic}%")
        idx += 1

    if mitre_technique:
        wheres.append(f"mitre_techniques::text ILIKE ${idx}::varchar")
        params.append(f"%{mitre_technique}%")
        idx += 1

    if time_range and time_range != "all":
        wheres.append(f"last_activity >= NOW() - (${idx}::varchar || ' hours')::interval")
        params.append(time_range)
        idx += 1

    if is_new:
        wheres.append(f"investigation_status = 'new'")
    if is_updated:
        wheres.append(f"investigation_status = 'updated'")

    clause = " AND ".join(wheres) if wheres else "TRUE"
    return clause, params


@router.get("", response_model=CampaignListResponse)
async def list_campaigns(
    pg=Depends(get_pg),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    sort_by: str = Query("last_activity", regex="^(last_activity|created_at|risk_score|behavior_score|severity_score|event_count|start_time)$"),
    sort_dir: str = Query("desc", regex="^(asc|desc)$"),
    status: Optional[str] = Query(None),
    risk: Optional[str] = Query(None),
    behavior: Optional[str] = Query(None),
    objective: Optional[str] = Query(None),
    honeypot: Optional[str] = Query(None),
    ip: Optional[str] = Query(None),
    mitre_tactic: Optional[str] = Query(None),
    mitre_technique: Optional[str] = Query(None),
    time_range: Optional[str] = Query(None),
    is_new: Optional[bool] = Query(None),
    is_updated: Optional[bool] = Query(None),
    search: Optional[str] = Query(None),
):
    if pg is None:
        return {"items": [], "total": 0, "page": page, "page_size": page_size}

    where_clause, params = _build_filter_clause(
        status, risk, behavior, objective, honeypot, ip,
        mitre_tactic, mitre_technique, time_range, is_new, is_updated,
    )
    where_clause += " AND status != 'infrastructure'"

    if search:
        search_idx = len(params) + 1
        where_clause += f" AND (id::text ILIKE ${search_idx}::varchar OR name ILIKE ${search_idx}::varchar OR primary_ip ILIKE ${search_idx}::varchar OR investigation_id ILIKE ${search_idx}::varchar OR summary ILIKE ${search_idx}::varchar)"
        params.append(f"%{search}%")

    order = f"{sort_by} {sort_dir.upper()} NULLS LAST" if sort_by != "severity_score" else f"confidence {sort_dir.upper()} NULLS LAST"
    offset = (page - 1) * page_size
    param_idx = len(params) + 1

    count_sql = f"SELECT COUNT(*) FROM campaign_clusters WHERE {where_clause}"
    total = await pg.fetchval(count_sql, *params)

    sql = f"""
        SELECT {CAMPAIGN_COLUMNS}
        FROM campaign_clusters
        WHERE {where_clause}
        ORDER BY {order}
        LIMIT ${param_idx} OFFSET ${param_idx + 1}
    """
    rows = await pg.fetch(sql, *params, page_size, offset)

    result = []
    for row in rows:
        try:
            item = _row_to_campaign(row)
            result.append(item)
        except Exception as e:
            logger.error(f"Error building campaign {row.get('id', '?')}: {e}")

    return {"items": result, "total": total, "page": page, "page_size": page_size}


@router.get("/stats", response_model=CampaignStatsResponse)
async def campaign_stats(pg=Depends(get_pg)):
    if pg is None:
        return {}
    row = await pg.fetchrow("""
        SELECT
            COUNT(*) AS total,
            COUNT(*) FILTER (WHERE investigation_status = 'new') AS new_count,
            COUNT(*) FILTER (WHERE investigation_status = 'active') AS active_count,
            COUNT(*) FILTER (WHERE investigation_status = 'updated') AS updated_count,
            COUNT(*) FILTER (WHERE investigation_status IN ('stale','closed')) AS archived_count,
            COUNT(*) FILTER (WHERE risk_score >= 0.8) AS critical_count,
            COUNT(*) FILTER (WHERE risk_score >= 0.6 AND risk_score < 0.8) AS high_count,
            COALESCE(AVG(risk_score), 0) AS avg_risk,
            COALESCE(AVG(behavior_score), 0) AS avg_behavior,
            COALESCE(SUM(command_count), 0) AS total_commands,
            COALESCE(SUM(credential_count), 0) AS total_credentials,
            COALESCE(SUM(file_count), 0) AS total_files
        FROM campaign_clusters
    """)
    return dict(row)


@router.get("/{campaign_id}", response_model=CampaignResponse)
async def get_campaign(campaign_id: str, pg=Depends(get_pg)):
    if pg is None:
        raise HTTPException(503, "Database unavailable")

    row = await pg.fetchrow(
        f"SELECT {CAMPAIGN_COLUMNS} FROM campaign_clusters WHERE id = $1",
        campaign_id,
    )
    if not row:
        raise HTTPException(404, "Campaign not found")
    return _row_to_campaign(row)


@router.patch("/{campaign_id}/status")
async def update_campaign_status(campaign_id: str, status: str, pg=Depends(get_pg)):
    if pg is None:
        raise HTTPException(503, "Database unavailable")
    valid = ("investigation", "contained", "resolved", "monitoring", "closed")
    if status not in valid:
        raise HTTPException(400, f"Invalid status. Must be one of: {', '.join(valid)}")
    await pg.execute(
        "UPDATE campaign_clusters SET investigation_status = $1 WHERE id = $2",
        status, campaign_id,
    )
    return {"status": "ok"}


def _normalize_timeline(timeline: list) -> list:
    result = []
    for t in (timeline or []):
        if not isinstance(t, dict):
            continue
        hp = t.get("honeypot") or ""
        if not hp or hp == "unknown":
            continue
        result.append({
            "timestamp": t.get("timestamp") or t.get("start") or "",
            "event_id": t.get("event_id") or t.get("session_id") or "",
            "honeypot": hp,
            "event_type": t.get("event_type") or t.get("attack_type") or "session",
            "attack_type": t.get("attack_type") or "",
            "severity": t.get("severity") or "info",
            "tools": t.get("tools") or [],
            "techniques": t.get("techniques") or [],
        })
    return result


def _age_string(dt_str: Optional[str]) -> str:
    if not dt_str:
        return ""
    from datetime import datetime, timezone
    try:
        dt = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
        delta = datetime.now(timezone.utc) - dt
        secs = int(delta.total_seconds())
        if secs < 10:
            return "just now"
        if secs < 60:
            return f"{secs}s ago"
        mins = secs // 60
        if mins < 60:
            return f"{mins}m {secs % 60}s ago"
        hours = mins // 60
        if hours < 24:
            return f"{hours}h {mins % 60}m ago"
        days = hours // 24
        return f"{days}d ago"
    except Exception:
        return dt_str


def _normalize_strings(items: Any) -> list:
    """Ensure every item in a list/JSONB field is a plain string.

    Handles four shapes:
      - Already strings:              ["recon", "exec"]
      - Phase objects from clusterer: [{"phase": "recon", …}, …]
      - Stringified JSON:             '[{"phase": "recon", …}]'
      - Nested stringified array:     ["[\\"recon\\"]"]
    """
    raw = _parse_json_field(items) or []
    result = []
    for item in raw:
        if isinstance(item, str):
            parsed = _parse_json_field(item)
            if isinstance(parsed, list):
                result.extend(_normalize_strings(parsed))
            else:
                result.append(item)
        elif isinstance(item, dict):
            name = item.get("phase") or item.get("name") or ""
            if name:
                result.append(str(name))
    return result


def _row_to_campaign(row) -> dict:
    ts = lambda v: v.isoformat() if v else ""
    _n = lambda v: 0.0 if v is None else float(v)
    result = {
        "id": row["id"],
        "name": row["name"],
        "attacker_ip": row["attacker_ip"] or "",
        "attacker_ips": _parse_json_field(row["attacker_ips"]) or [],
        "start_time": ts(row["start_time"]),
        "end_time": ts(row["end_time"]),
        "duration_hours": _n(row["duration_hours"]),
        "event_count": int(_n(row["event_count"])),
        "honeypots_touched": _parse_json_field(row["honeypots_touched"]) or [],
        "techniques_used": _parse_json_field(row["techniques_used"]) or [],
        "tools_detected": _parse_json_field(row["tools_detected"]) or [],
        "phases": _normalize_strings(row["phases"]),
        "ttp_evolution": _parse_json_field(row["ttp_evolution"]) or [],
        "objectives": _parse_json_field(row["objectives"]) or [],
        "severity_score": _n(row["severity_score"]),
        "severity": row["severity"] or "info",
        "coherence": _n(row["coherence"]),
        "radius": _n(row["radius"]),
        "session_ids": _parse_json_field(row["session_ids"]) or [],
        "timeline": _normalize_timeline(_parse_json_field(row["timeline"])),
        "status": row["status"] or "unknown",
        "multi_ip_linked": row["multi_ip_linked"] or False,
        "behaviour_summary": _parse_json_field(row.get("behaviour_summary")) or None,
        "investigation_id": row.get("investigation_id") or "",
        "last_activity": ts(row.get("last_activity")),
        "created_at": ts(row.get("created_at")),
        "updated_at": ts(row.get("updated_at")),
        "summary": row.get("summary") or "",
        "objective": row.get("objective") or "",
        "behavior_score": _n(row.get("behavior_score")),
        "risk_score": _n(row.get("risk_score")),
        "change_feed": _parse_json_field(row.get("change_feed")) or [],
        "command_count": int(_n(row.get("command_count"))),
        "credential_count": int(_n(row.get("credential_count"))),
        "file_count": int(_n(row.get("file_count"))),
        "payload_count": int(_n(row.get("payload_count"))),
        "mitre_techniques": _parse_json_field(row.get("mitre_techniques")) or [],
        "investigation_status": row.get("investigation_status") or "new",
    }
    result["last_activity_age"] = _age_string(result.get("last_activity"))
    result["created_at_age"] = _age_string(result.get("created_at"))
    result["age_seconds"] = _compute_age_seconds(result.get("created_at"))
    return result


def _compute_age_seconds(ts_str: Optional[str]) -> int:
    if not ts_str:
        return 0
    from datetime import datetime, timezone
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        return int((datetime.now(timezone.utc) - dt).total_seconds())
    except Exception:
        return 0
