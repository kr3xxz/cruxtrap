"""Session replay API — list, view, replay, and export attacker sessions."""

import json
import gzip
import csv
import io
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
import asyncpg

from api.dependencies import get_db_connection
from pipeline.session_recorder import BehaviourClassifier
from prometheus_client import Counter, REGISTRY

_behaviour_classifier = BehaviourClassifier()

try:
    SESSION_COUNT = Counter(
        "sessions_total", "Sessions created/replayed/exported", ["action"]
    )
except ValueError:
    SESSION_COUNT = REGISTRY._names_to_collectors["sessions_total"]
try:
    SESSION_TOOL_DETECTIONS = Counter(
        "session_tool_detections_total", "Tool signatures detected", ["tool"]
    )
except ValueError:
    SESSION_TOOL_DETECTIONS = REGISTRY._names_to_collectors[
        "session_tool_detections_total"
    ]

logger = logging.getLogger("api.sessions")

router = APIRouter(prefix="/api/sessions", tags=["sessions"])


@router.get("")
async def list_sessions(
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
    honeypot: Optional[str] = None,
    ip: Optional[str] = None,
    severity: Optional[str] = None,
    malicious_only: Optional[bool] = None,
    sort_by: str = Query(
        "start_time", pattern="^(start_time|end_time|action_count|severity|duration)$"
    ),
    sort_order: str = Query("desc", pattern="^(asc|desc)$"),
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")

    conditions = ["TRUE"]
    params = []
    idx = 1

    if honeypot:
        conditions.append(f"honeypot = ${idx}")
        params.append(honeypot)
        idx += 1
    if ip:
        conditions.append(f"src_ip = ${idx}")
        params.append(ip)
        idx += 1
    if severity:
        conditions.append(f"severity = ${idx}")
        params.append(severity)
        idx += 1
    if malicious_only:
        conditions.append("is_malicious = TRUE")

    where_clause = " AND ".join(conditions)
    order_dir = "DESC" if sort_order == "desc" else "ASC"

    count_sql = f"SELECT COUNT(*) FROM session_replays WHERE {where_clause}"
    total = await conn.fetchval(count_sql, *params)

    data_sql = f"""
        SELECT id, session_id, honeypot, src_ip, src_port,
               start_time, end_time, duration,
               action_count, command_count, keystroke_count,
               file_transfers, credential_count,
               tools_detected, tags, severity,
               is_malicious, has_payloads, has_c2_beacon,
               country, is_tor, is_scanner, abuse_confidence,
               attack_type, attack_types, tool_name,
               behaviour_data
        FROM session_replays
        WHERE {where_clause}
        ORDER BY {sort_by} {order_dir}
        LIMIT ${idx} OFFSET ${idx+1}
    """
    params.append(per_page)
    params.append((page - 1) * per_page)

    rows = await conn.fetch(data_sql, *params)

    SESSION_COUNT.labels(action="list").inc()

    return {
        "total": total,
        "page": page,
        "per_page": per_page,
        "sessions": [
            {
                "id": str(r["id"]),
                "session_id": r["session_id"],
                "honeypot": r["honeypot"],
                "src_ip": r["src_ip"],
                "src_port": r["src_port"],
                "start_time": r["start_time"].isoformat() if r["start_time"] else None,
                "end_time": r["end_time"].isoformat() if r["end_time"] else None,
                "duration": r["duration"],
                "action_count": r["action_count"],
                "command_count": r["command_count"],
                "keystroke_count": r["keystroke_count"],
                "file_transfers": r["file_transfers"],
                "credential_count": r["credential_count"],
                "tools_detected": r["tools_detected"]
                if isinstance(r["tools_detected"], list)
                else json.loads(r["tools_detected"] or "[]"),
                "tags": r["tags"]
                if isinstance(r["tags"], list)
                else json.loads(r["tags"] or "[]"),
                "severity": r["severity"],
                "is_malicious": r["is_malicious"],
                "has_payloads": r["has_payloads"],
                "has_c2_beacon": r["has_c2_beacon"],
                "country": r["country"],
                "is_tor": r["is_tor"],
                "is_scanner": r["is_scanner"],
                "abuse_confidence": r["abuse_confidence"],
                "attack_type": r.get("attack_type"),
                "attack_types": r.get("attack_types")
                if isinstance(r.get("attack_types"), list)
                else json.loads(r.get("attack_types") or "[]"),
                "tool_name": r.get("tool_name"),
                "behaviour": r.get("behaviour_data")
                if isinstance(r.get("behaviour_data"), dict)
                else json.loads(r.get("behaviour_data") or "null") if r.get("behaviour_data") else None,
            }
            for r in rows
        ],
    }


@router.get("/{session_id}")
async def get_session(
    session_id: str,
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")

    row = await conn.fetchrow(
        """SELECT id, session_id, honeypot, src_ip, src_port,
                  start_time, end_time, duration,
                  action_count, command_count, keystroke_count,
                  file_transfers, credential_count,
                  actions_compressed, commands_list,
                  credentials_captured, urls_accessed,
                  files_accessed, queries_executed,
                  tools_detected, tags, severity,
                  is_malicious, has_payloads, has_c2_beacon,
                  country, city, is_tor, is_proxy, is_scanner,
                  abuse_confidence, reputation_score,
                  created_at, updated_at,
                  behaviour_data
           FROM session_replays
           WHERE session_id = $1""",
        session_id,
    )
    if not row:
        raise HTTPException(status_code=404, detail="Session not found")

    SESSION_COUNT.labels(action="detail").inc()
    # Record tool detections
    tools = row["tools_detected"]
    if isinstance(tools, str):
        try:
            tools = json.loads(tools)
        except (json.JSONDecodeError, TypeError):
            tools = []
    if isinstance(tools, list):
        for tool in tools:
            if isinstance(tool, str):
                SESSION_TOOL_DETECTIONS.labels(tool=tool).inc()

    actions = []
    if row["actions_compressed"]:
        try:
            actions = json.loads(gzip.decompress(row["actions_compressed"]).decode())
        except Exception:
            pass

    fields = {
        "commands_list": row["commands_list"],
        "credentials_captured": row["credentials_captured"],
        "urls_accessed": row["urls_accessed"],
        "files_accessed": row["files_accessed"],
        "queries_executed": row["queries_executed"],
        "tools_detected": row["tools_detected"],
        "tags": row["tags"],
    }
    parsed = {}
    for key, val in fields.items():
        if isinstance(val, list):
            parsed[key] = val
        elif isinstance(val, str):
            try:
                parsed[key] = json.loads(val)
            except (json.JSONDecodeError, TypeError):
                parsed[key] = []
        else:
            parsed[key] = []

    return {
        "id": str(row["id"]),
        "session_id": row["session_id"],
        "honeypot": row["honeypot"],
        "src_ip": row["src_ip"],
        "src_port": row["src_port"],
        "start_time": row["start_time"].isoformat() if row["start_time"] else None,
        "end_time": row["end_time"].isoformat() if row["end_time"] else None,
        "duration": row["duration"],
        "action_count": row["action_count"],
        "command_count": row["command_count"],
        "keystroke_count": row["keystroke_count"],
        "file_transfers": row["file_transfers"],
        "credential_count": row["credential_count"],
        "actions": actions,
        **parsed,
        "severity": row["severity"],
        "is_malicious": row["is_malicious"],
        "has_payloads": row["has_payloads"],
        "has_c2_beacon": row["has_c2_beacon"],
        "country": row["country"],
        "city": row["city"],
        "is_tor": row["is_tor"],
        "is_proxy": row["is_proxy"],
        "is_scanner": row["is_scanner"],
        "abuse_confidence": row["abuse_confidence"],
        "reputation_score": row["reputation_score"],
        "created_at": row["created_at"].isoformat() if row["created_at"] else None,
        "updated_at": row["updated_at"].isoformat() if row["updated_at"] else None,
        "behaviour": _parse_behaviour_data(row),
    }


def _parse_behaviour_data(row) -> Optional[dict]:
    raw = row.get("behaviour_data")
    if raw and isinstance(raw, dict):
        return raw
    if raw and isinstance(raw, str):
        try:
            return json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            pass
    if row.get("actions_compressed"):
        try:
            raw_actions = json.loads(gzip.decompress(row["actions_compressed"]).decode())
        except Exception:
            return None
        tools = row.get("tools_detected")
        if isinstance(tools, str):
            try:
                tools = json.loads(tools)
            except Exception:
                tools = []
        commands = row.get("commands_list")
        if isinstance(commands, str):
            try:
                commands = json.loads(commands)
            except Exception:
                commands = []
        creds = row.get("credentials_captured")
        if isinstance(creds, str):
            try:
                creds = json.loads(creds)
            except Exception:
                creds = []
        return _behaviour_classifier.classify_for_backfill(
            raw_actions, commands, tools, creds
        )
    return None


@router.get("/{session_id}/export")
async def export_session(
    session_id: str,
    format: str = Query("jsonl", pattern="^(jsonl|csv)$"),
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    """Export a session's actions in JSONL or CSV format."""
    if not conn:
        raise HTTPException(503, "Database unavailable")

    row = await conn.fetchrow(
        """SELECT actions_compressed, honeypot, src_ip, src_port,
                  start_time, end_time, action_count
           FROM session_replays
           WHERE session_id = $1""",
        session_id,
    )
    if not row:
        raise HTTPException(status_code=404, detail="Session not found")

    actions = []
    if row["actions_compressed"]:
        try:
            actions = json.loads(gzip.decompress(row["actions_compressed"]).decode())
        except Exception:
            raise HTTPException(500, "Failed to decompress session actions")

    SESSION_COUNT.labels(action="export").inc()

    if format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["seq", "type", "direction", "timestamp", "raw", "data"])
        for a in actions:
            writer.writerow(
                [
                    a.get("seq", ""),
                    a.get("type", ""),
                    a.get("direction", ""),
                    a.get("ts", ""),
                    a.get("raw", ""),
                    json.dumps(a.get("data", {}), default=str),
                ]
            )
        csv_content = output.getvalue()
        return Response(
            content=csv_content,
            media_type="text/csv",
            headers={
                "Content-Disposition": f'attachment; filename="session_{session_id[:12]}.csv"',
            },
        )

    # JSONL format (default)
    lines = "\n".join(json.dumps(a, default=str) for a in actions)
    return Response(
        content=lines,
        media_type="application/x-ndjson",
        headers={
            "Content-Disposition": f'attachment; filename="session_{session_id[:12]}.jsonl"',
        },
    )


@router.delete("/{session_id}")
async def delete_session(
    session_id: str,
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")

    result = await conn.fetchval(
        "DELETE FROM session_replays WHERE session_id = $1 RETURNING id",
        session_id,
    )
    if not result:
        raise HTTPException(status_code=404, detail="Session not found")
    SESSION_COUNT.labels(action="delete").inc()
    return {"status": "deleted", "session_id": session_id}
