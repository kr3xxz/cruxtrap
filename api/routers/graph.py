"""Investigation Graph API — unified entity graph, global search, and unified timeline.

Every endpoint accepts any entity type and returns all linked entities so analysts
can click-through from any object to the full investigation context without manual
cross-referencing.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from fastapi import APIRouter, Depends, HTTPException, Query
import asyncpg

from api.dependencies import get_db_connection
from api.schemas import (
    EntityLink,
    GraphEdge,
    GraphNode,
    GraphResponse,
    SearchResponse,
    SearchResult,
    UnifiedTimelineItem,
)
from ml.classifier import RECENT_PREDICTIONS

logger = logging.getLogger("api.graph")
router = APIRouter(prefix="/api/graph", tags=["investigation-graph"])


# ── Helpers ──────────────────────────────────────────────────────────────


def _json_val(val: Any):
    if isinstance(val, (list, dict)):
        return val
    if isinstance(val, str):
        try:
            return json.loads(val)
        except Exception:
            return val
    return val


def _ts(val: Any) -> str:
    if hasattr(val, "isoformat"):
        return val.isoformat()
    if isinstance(val, str):
        return val
    return str(val) if val else ""


def _fmt(s: Any) -> str:
    return str(s) if s else ""


def _make_link(entity_type: str, entity_id: str, label: str = "") -> EntityLink:
    return EntityLink(
        entity_type=entity_type,
        entity_id=entity_id,
        label=label or entity_id,
        api_url=f"/api/{'attackers' if entity_type == 'attacker' else entity_type + 's' if entity_type not in ('attacker',) else ''}/{entity_id}",
    )


# ── Graph Builder ────────────────────────────────────────────────────────


class GraphBuilder:
    """Builds a unified investigation graph of interconnected entities."""

    def __init__(self):
        self.nodes: List[GraphNode] = []
        self.edges: List[GraphEdge] = []
        self._node_ids: Set[str] = set()

    def add_node(
        self,
        nid: str,
        ntype: str,
        label: str,
        meta: Optional[Dict[str, Any]] = None,
        severity: str = "info",
        timestamp: Optional[str] = None,
    ):
        if nid not in self._node_ids:
            self._node_ids.add(nid)
            self.nodes.append(
                GraphNode(
                    id=nid,
                    type=ntype,
                    label=label,
                    metadata=meta or {},
                    severity=severity,
                    timestamp=timestamp,
                )
            )

    def add_edge(
        self,
        src: str,
        tgt: str,
        rel: str,
        meta: Optional[Dict[str, Any]] = None,
        confidence: float = 1.0,
        label: str = "",
    ):
        self.edges.append(
            GraphEdge(
                source=src,
                target=tgt,
                relationship=rel,
                metadata=meta or {},
                confidence=confidence,
                label=label,
            )
        )

    def build(self, root_link: Optional[EntityLink] = None) -> GraphResponse:
        return GraphResponse(
            nodes=self.nodes,
            edges=self.edges,
            total_nodes=len(self.nodes),
            total_edges=len(self.edges),
            root_entity=root_link,
        )


# ── Graph by entity type ─────────────────────────────────────────────────


async def _graph_from_attacker(ip: str, conn: asyncpg.Connection) -> GraphResponse:
    g = GraphBuilder()
    g.add_node(f"attacker:{ip}", "attacker", ip)

    # Sessions
    sessions = await conn.fetch(
        """SELECT session_id, honeypot, start_time, severity, action_count,
                  command_count, tools_detected, commands_list, has_payloads,
                  has_c2_beacon, campaign_cluster_id
           FROM session_replays
           WHERE src_ip = $1
           ORDER BY start_time DESC
           LIMIT 50""",
        ip,
    )
    for s in sessions:
        sid = s["session_id"]
        g.add_node(
            f"session:{sid}",
            "session",
            sid[:12] + "...",
            {"honeypot": _fmt(s["honeypot"]), "action_count": s["action_count"]},
            severity=_fmt(s["severity"]),
            timestamp=_ts(s["start_time"]),
        )
        g.add_edge(f"attacker:{ip}", f"session:{sid}", "executed")

        if s["campaign_cluster_id"]:
            cid = s["campaign_cluster_id"]
            g.add_node(f"campaign:{cid}", "campaign", cid[:12] + "...")
            g.add_edge(f"session:{sid}", f"campaign:{cid}", "part_of")

    # Campaigns
    campaigns = await conn.fetch(
        """SELECT id, name, severity, session_count
           FROM campaign_clusters
           WHERE attacker_ips::jsonb ? $1
           LIMIT 20""",
        ip,
    )
    for c in campaigns:
        cid = c["id"]
        g.add_node(
            f"campaign:{cid}",
            "campaign",
            c["name"] or cid[:12],
            {"session_count": c["session_count"]},
            severity=_fmt(c["severity"]),
        )
        g.add_edge(f"attacker:{ip}", f"campaign:{cid}", "part_of")

    # Tools
    for s in sessions:
        tools = _json_val(s["tools_detected"]) or []
        if isinstance(tools, list):
            for t in tools[:10]:
                tid = f"tool:{hash(str(t)) % 10**8}"
                g.add_node(tid, "tool", str(t)[:60])
                g.add_edge(f"session:{s['session_id']}", tid, "used")

    # Techniques
    for s in sessions:
        cmds = _json_val(s["commands_list"]) or []
        if isinstance(cmds, list):
            for cmd in cmds[:10]:
                cid = f"cmd:{hash(str(cmd)) % 10**8}"
                g.add_node(cid, "command", str(cmd)[:80])
                g.add_edge(f"session:{s['session_id']}", cid, "ran")

    # Predictions (from in-memory buffer)
    for p in RECENT_PREDICTIONS:
        if p.get("src_ip") == ip:
            pid = p.get("id", "")
            g.add_node(
                f"prediction:{pid}",
                "prediction",
                f"{p.get('attack_type', '?')} ({p.get('confidence', 0):.0%})",
                {"attack_type": _fmt(p.get("attack_type"))},
                severity=_fmt(p.get("severity", "info")),
                timestamp=_fmt(p.get("timestamp")),
            )
            g.add_edge(f"attacker:{ip}", f"prediction:{pid}", "classified_as")

    return g.build(_make_link("attacker", ip, ip))


async def _graph_from_session(session_id: str, conn: asyncpg.Connection) -> GraphResponse:
    g = GraphBuilder()

    row = await conn.fetchrow(
        """SELECT session_id, honeypot, src_ip, start_time, severity,
                  action_count, command_count, tools_detected, commands_list,
                  credentials_captured, files_accessed, urls_accessed,
                  has_payloads, has_c2_beacon, campaign_cluster_id,
                  attack_type, tool_name
           FROM session_replays
           WHERE session_id = $1""",
        session_id,
    )
    if not row:
        raise HTTPException(404, "Session not found")

    g.add_node(
        f"session:{session_id}",
        "session",
        session_id[:12] + "...",
        {"honeypot": _fmt(row["honeypot"]), "action_count": row["action_count"]},
        severity=_fmt(row["severity"]),
        timestamp=_ts(row["start_time"]),
    )

    ip = row["src_ip"]
    g.add_node(f"attacker:{ip}", "attacker", ip)
    g.add_edge(f"session:{session_id}", f"attacker:{ip}", "originates_from")

    # Campaign
    cid = row["campaign_cluster_id"]
    if cid:
        g.add_node(f"campaign:{cid}", "campaign", cid[:12] + "...")
        g.add_edge(f"session:{session_id}", f"campaign:{cid}", "part_of")

    # Commands
    cmds = _json_val(row["commands_list"]) or []
    if isinstance(cmds, list):
        for cmd in cmds[:20]:
            nid = f"cmd:{hash(str(cmd)) % 10**8}"
            g.add_node(nid, "command", str(cmd)[:80])
            g.add_edge(f"session:{session_id}", nid, "ran")

    # Tools
    tools = _json_val(row["tools_detected"]) or []
    if isinstance(tools, list):
        for t in tools[:10]:
            nid = f"tool:{hash(str(t)) % 10**8}"
            g.add_node(nid, "tool", str(t)[:60])
            g.add_edge(f"session:{session_id}", nid, "used")

    # Credentials
    creds = _json_val(row["credentials_captured"]) or []
    if isinstance(creds, list):
        for cred in creds[:10]:
            val = _fmt(cred.get("username", cred.get("user", cred.get("password", ""))))
            if val:
                nid = f"cred:{hash(val) % 10**8}"
                g.add_node(nid, "credential", val[:40])
                g.add_edge(f"session:{session_id}", nid, "captured")

    # Files
    files = _json_val(row["files_accessed"]) or []
    if isinstance(files, list):
        for f in files[:10]:
            nid = f"file:{hash(str(f)) % 10**8}"
            g.add_node(nid, "file", str(f)[:60])
            g.add_edge(f"session:{session_id}", nid, "accessed")

    # URLs
    urls = _json_val(row["urls_accessed"]) or []
    if isinstance(urls, list):
        for u in urls[:10]:
            nid = f"url:{hash(str(u)) % 10**8}"
            g.add_node(nid, "url", str(u)[:60])
            g.add_edge(f"session:{session_id}", nid, "contacted")

    # Events with this session (via src_ip + time proximity)
    events = await conn.fetch(
        """SELECT id, event_type, attack_type, severity, timestamp, mitre_technique_id,
                  campaign_id
           FROM attack_events
           WHERE src_ip = $1
             AND timestamp >= $2::timestamptz - interval '1 hour'
             AND timestamp <= $2::timestamptz + interval '1 hour'
           ORDER BY timestamp DESC
           LIMIT 20""",
        ip,
        row["start_time"],
    )
    for e in events:
        eid = e["id"]
        g.add_node(
            f"event:{eid}",
            "event",
            f"{e['event_type']} ({e.get('attack_type', '?')})",
            {"attack_type": _fmt(e.get("attack_type"))},
            severity=_fmt(e.get("severity", "info")),
            timestamp=_ts(e["timestamp"]),
        )
        g.add_edge(f"session:{session_id}", f"event:{eid}", "contains")

        if e.get("mitre_technique_id"):
            mtid = e["mitre_technique_id"]
            g.add_node(
                f"mitre:{mtid}",
                "mitre",
                mtid,
                {"technique_name": _fmt(e.get("mitre_technique_name"))},
            )
            g.add_edge(f"event:{eid}", f"mitre:{mtid}", "maps_to")

    # Predictions
    for p in RECENT_PREDICTIONS:
        if p.get("session_id") == session_id or (
            p.get("src_ip") == ip
            and p.get("timestamp", "")[:10] == _ts(row["start_time"])[:10]
        ):
            pid = p.get("id", "")
            g.add_node(
                f"prediction:{pid}",
                "prediction",
                f"{p.get('attack_type', '?')} ({p.get('confidence', 0):.0%})",
                {"attack_type": _fmt(p.get("attack_type"))},
                severity=_fmt(p.get("severity", "info")),
                timestamp=_fmt(p.get("timestamp")),
            )
            g.add_edge(f"session:{session_id}", f"prediction:{pid}", "classified_as")

    return g.build(_make_link("session", session_id, session_id[:12] + "..."))


async def _graph_from_event(event_id: str, conn: asyncpg.Connection) -> GraphResponse:
    g = GraphBuilder()

    row = await conn.fetchrow("SELECT * FROM attack_events WHERE id = $1", event_id)
    if not row:
        raise HTTPException(404, "Event not found")

    g.add_node(
        f"event:{event_id}",
        "event",
        f"{row['event_type']} ({_fmt(row.get('attack_type', '?'))})",
        {
            "honeypot": _fmt(row["honeypot"]),
            "attack_type": _fmt(row.get("attack_type")),
            "event_type": row["event_type"],
        },
        severity=_fmt(row.get("severity", "info")),
        timestamp=_ts(row["timestamp"]),
    )

    ip = row["src_ip"]
    g.add_node(f"attacker:{ip}", "attacker", ip)
    g.add_edge(f"event:{event_id}", f"attacker:{ip}", "originates_from")

    # Campaign
    if row.get("campaign_id"):
        cid = row["campaign_id"]
        g.add_node(f"campaign:{cid}", "campaign", cid[:12] + "...")
        g.add_edge(f"event:{event_id}", f"campaign:{cid}", "part_of")

    # MITRE
    if row.get("mitre_technique_id"):
        mtid = row["mitre_technique_id"]
        g.add_node(
            f"mitre:{mtid}",
            "mitre",
            mtid,
            {"technique_name": _fmt(row.get("mitre_technique_name"))},
        )
        g.add_edge(f"event:{event_id}", f"mitre:{mtid}", "maps_to")

    # Predictions for this event
    for p in RECENT_PREDICTIONS:
        if p.get("id") == event_id:
            pid = p.get("id", "")
            g.add_node(
                f"prediction:{pid}",
                "prediction",
                f"{p.get('attack_type', '?')} ({p.get('confidence', 0):.0%})",
            )
            g.add_edge(f"event:{event_id}", f"prediction:{pid}", "predicted_as")

    # Find nearby sessions
    sessions = await conn.fetch(
        """SELECT session_id, honeypot, start_time, severity
           FROM session_replays
           WHERE src_ip = $1
             AND timestamp >= $2::timestamptz - interval '30 minutes'
             AND timestamp <= $2::timestamptz + interval '30 minutes'
           ORDER BY start_time DESC
           LIMIT 10""",
        ip,
        row["timestamp"],
    )
    for s in sessions:
        sid = s["session_id"]
        g.add_node(
            f"session:{sid}",
            "session",
            sid[:12] + "...",
            {"honeypot": _fmt(s["honeypot"])},
            severity=_fmt(s.get("severity", "info")),
            timestamp=_ts(s["start_time"]),
        )
        g.add_edge(f"event:{event_id}", f"session:{sid}", "related_to")

    return g.build(_make_link("event", event_id, f"{row['event_type']} @ {ip}"))


async def _graph_from_campaign(campaign_id: str, conn: asyncpg.Connection) -> GraphResponse:
    g = GraphBuilder()

    row = await conn.fetchrow(
        """SELECT id, name, primary_ip, attacker_ips, severity, session_count,
                  techniques_used, tools_detected, session_ids
           FROM campaign_clusters
           WHERE id = $1""",
        campaign_id,
    )
    if not row:
        raise HTTPException(404, "Campaign not found")

    g.add_node(
        f"campaign:{campaign_id}",
        "campaign",
        row["name"] or campaign_id[:12],
        {"session_count": row["session_count"]},
        severity=_fmt(row["severity"]),
    )

    # Attackers
    ips = _json_val(row["attacker_ips"]) or []
    if row["primary_ip"]:
        ips = [row["primary_ip"]] + [ip for ip in ips if ip != row["primary_ip"]]
    for ip in ips[:5]:
        g.add_node(f"attacker:{ip}", "attacker", ip)
        g.add_edge(f"campaign:{campaign_id}", f"attacker:{ip}", "involves")

    # Sessions
    session_ids = _json_val(row["session_ids"]) or []
    for sid in session_ids[:50]:
        g.add_node(f"session:{sid}", "session", sid[:12] + "...")
        g.add_edge(f"campaign:{campaign_id}", f"session:{sid}", "contains")

    # Techniques
    techniques = _json_val(row["techniques_used"]) or []
    if isinstance(techniques, list):
        for t in techniques[:15]:
            tid = f"mitre:{t}" if "T" in str(t) else f"tech:{t}"
            g.add_node(tid, "mitre", str(t)[:30])
            g.add_edge(f"campaign:{campaign_id}", tid, "uses")

    # Tools
    tools = _json_val(row["tools_detected"]) or []
    if isinstance(tools, list):
        for t in tools[:10]:
            nid = f"tool:{hash(str(t)) % 10**8}"
            g.add_node(nid, "tool", str(t)[:60])
            g.add_edge(f"campaign:{campaign_id}", nid, "employs")

    return g.build(_make_link("campaign", campaign_id, row["name"] or campaign_id[:12]))


async def _graph_from_investigation(
    investigation_id: str, conn: asyncpg.Connection
) -> GraphResponse:
    g = GraphBuilder()

    row = await conn.fetchrow(
        """SELECT id, session_id, src_ip, honeypot, level, primary_behavior,
                  risk, tools_detected, commands_executed, mitre_phases,
                  start_time, end_time
           FROM investigations
           WHERE id = $1""",
        investigation_id,
    )
    if not row:
        raise HTTPException(404, "Investigation not found")

    g.add_node(
        f"investigation:{investigation_id}",
        "investigation",
        f"{row['level']} — {_fmt(row['primary_behavior'] or '?')}",
        {
            "honeypot": _fmt(row["honeypot"]),
            "level": _fmt(row["level"]),
            "commands_executed": row["commands_executed"],
        },
        severity=_fmt(row.get("risk", "info")),
        timestamp=_ts(row["start_time"]),
    )

    ip = row["src_ip"]
    g.add_node(f"attacker:{ip}", "attacker", ip)
    g.add_edge(f"investigation:{investigation_id}", f"attacker:{ip}", "investigates")

    if row.get("session_id"):
        sid = row["session_id"]
        g.add_node(f"session:{sid}", "session", sid[:12] + "...")
        g.add_edge(f"investigation:{investigation_id}", f"session:{sid}", "examines")

    # Tools
    tools = _json_val(row["tools_detected"]) or []
    if isinstance(tools, list):
        for t in tools[:10]:
            nid = f"tool:{hash(str(t)) % 10**8}"
            g.add_node(nid, "tool", str(t)[:60])
            g.add_edge(f"investigation:{investigation_id}", nid, "observed")

    # MITRE phases
    phases = _json_val(row["mitre_phases"]) or []
    if isinstance(phases, list):
        for p in phases[:10]:
            nid = f"mitre:{hash(str(p)) % 10**8}"
            g.add_node(nid, "mitre", str(p)[:40])
            g.add_edge(f"investigation:{investigation_id}", nid, "covers")

    return g.build(
        _make_link(
            "investigation",
            investigation_id,
            f"{row['level']} — {_fmt(row.get('primary_behavior', ''))}",
        )
    )


async def _graph_from_prediction(
    prediction_id: str, conn: asyncpg.Connection
) -> GraphResponse:
    g = GraphBuilder()

    # Try in-memory first
    pred = None
    for p in RECENT_PREDICTIONS:
        if p.get("id") == prediction_id:
            pred = p
            break

    if not pred:
        row = await conn.fetchrow(
            "SELECT * FROM attack_events WHERE id = $1", prediction_id
        )
        if not row:
            raise HTTPException(404, "Prediction not found")
        pred = {
            "id": row["id"],
            "src_ip": row["src_ip"],
            "honeypot": row["honeypot"],
            "attack_type": row.get("attack_type", "unknown"),
            "confidence": float(row.get("confidence", 0) or 0),
            "severity": row.get("severity", "info"),
            "timestamp": _ts(row["timestamp"]),
            "campaign_id": row.get("campaign_id", ""),
            "event_type": row["event_type"],
        }

    g.add_node(
        f"prediction:{prediction_id}",
        "prediction",
        f"{pred.get('attack_type', '?')} ({pred.get('confidence', 0):.0%})",
        {
            "attack_type": _fmt(pred.get("attack_type")),
            "honeypot": _fmt(pred.get("honeypot")),
        },
        severity=_fmt(pred.get("severity", "info")),
        timestamp=_fmt(pred.get("timestamp")),
    )

    ip = pred.get("src_ip", "")
    if ip:
        g.add_node(f"attacker:{ip}", "attacker", ip)
        g.add_edge(f"prediction:{prediction_id}", f"attacker:{ip}", "about")

    # Campaign
    cid = pred.get("campaign_id", "")
    if cid:
        g.add_node(f"campaign:{cid}", "campaign", cid[:12] + "...")
        g.add_edge(f"prediction:{prediction_id}", f"campaign:{cid}", "belongs_to")

    # Event (same ID)
    g.add_node(
        f"event:{prediction_id}",
        "event",
        f"{pred.get('event_type', '?')} @ {ip}",
        {"event_type": _fmt(pred.get("event_type")), "honeypot": _fmt(pred.get("honeypot"))},
        severity=_fmt(pred.get("severity", "info")),
        timestamp=_fmt(pred.get("timestamp")),
    )
    g.add_edge(f"prediction:{prediction_id}", f"event:{prediction_id}", "classifies")

    # Session from DB
    row = await conn.fetchrow(
        """SELECT session_id, campaign_cluster_id
           FROM session_replays
           WHERE src_ip = $1
           ORDER BY start_time DESC
           LIMIT 1""",
        ip,
    )
    if row:
        sid = row["session_id"]
        g.add_node(f"session:{sid}", "session", sid[:12] + "...")
        g.add_edge(f"prediction:{prediction_id}", f"session:{sid}", "related_to")

    return g.build(
        _make_link("prediction", prediction_id, f"{pred.get('attack_type', '?')}")
    )


ENTITY_GRAPH_DISPATCH = {
    "attacker": _graph_from_attacker,
    "session": _graph_from_session,
    "event": _graph_from_event,
    "campaign": _graph_from_campaign,
    "cluster": _graph_from_campaign,
    "investigation": _graph_from_investigation,
    "prediction": _graph_from_prediction,
}


# ── Global Search ────────────────────────────────────────────────────────


async def _search_events(
    q: str, conn: asyncpg.Connection, limit: int
) -> List[SearchResult]:
    results: List[SearchResult] = []
    like = f"%{q}%"

    rows = await conn.fetch(
        """SELECT id, timestamp, src_ip, event_type, attack_type, severity,
                  honeypot, mitre_technique_id, mitre_technique_name, campaign_id
           FROM attack_events
           WHERE src_ip ILIKE $1
              OR attack_type ILIKE $1
              OR honeypot ILIKE $1
              OR mitre_technique_id ILIKE $1
              OR mitre_technique_name ILIKE $1
              OR mitre_tactic ILIKE $1
              OR id::text ILIKE $1
           ORDER BY timestamp DESC
           LIMIT $2""",
        like,
        limit,
    )
    for r in rows:
        links = [_make_link("event", r["id"], _fmt(r.get("attack_type")))]
        if r.get("campaign_id"):
            links.append(_make_link("campaign", r["campaign_id"]))
        matched = _find_match(q, r, ["src_ip", "attack_type", "mitre_technique_id", "mitre_technique_name", "id", "honeypot"])
        results.append(
            SearchResult(
                entity_type="event",
                entity_id=r["id"],
                label=f"{r['event_type']} — {_fmt(r.get('attack_type', '?'))} @ {r['src_ip']}",
                description=f"{r['honeypot']} | {_fmt(r.get('attack_type', ''))}",
                severity=_fmt(r.get("severity", "info")),
                timestamp=_ts(r["timestamp"]),
                matched_field=matched[0],
                matched_value=matched[1],
                links=links,
            )
        )
    return results


async def _search_sessions(
    q: str, conn: asyncpg.Connection, limit: int
) -> List[SearchResult]:
    results: List[SearchResult] = []
    like = f"%{q}%"

    rows = await conn.fetch(
        """SELECT session_id, honeypot, src_ip, start_time, severity,
                  command_count, tools_detected, commands_list,
                  credentials_captured, files_accessed, urls_accessed,
                  campaign_cluster_id, tool_name, attack_type
           FROM session_replays
           WHERE src_ip ILIKE $1
              OR session_id ILIKE $1
              OR honeypot ILIKE $1
              OR tool_name ILIKE $1
              OR attack_type ILIKE $1
              OR commands_list::text ILIKE $1
              OR tools_detected::text ILIKE $1
              OR credentials_captured::text ILIKE $1
              OR files_accessed::text ILIKE $1
              OR urls_accessed::text ILIKE $1
           ORDER BY start_time DESC
           LIMIT $2""",
        like,
        limit,
    )
    for r in rows:
        links = [_make_link("session", r["session_id"])]
        if r.get("campaign_cluster_id"):
            links.append(_make_link("campaign", r["campaign_cluster_id"]))
        matched = _find_match(
            q, r,
            ["session_id", "src_ip", "tool_name", "attack_type", "honeypot",
             "commands_list", "tools_detected", "files_accessed", "urls_accessed"],
        )
        results.append(
            SearchResult(
                entity_type="session",
                entity_id=r["session_id"],
                label=f"Session {r['session_id'][:12]}... @ {r['honeypot']}",
                description=f"{r['src_ip']} | {r.get('attack_type', '')} | {r['command_count']} cmds",
                severity=_fmt(r.get("severity", "info")),
                timestamp=_ts(r["start_time"]),
                matched_field=matched[0],
                matched_value=matched[1],
                links=links,
            )
        )
    return results


async def _search_attackers(
    q: str, conn: asyncpg.Connection, limit: int
) -> List[SearchResult]:
    results: List[SearchResult] = []
    like = f"%{q}%"

    rows = await conn.fetch(
        """SELECT ip, first_seen, last_seen, total_sessions, total_commands,
                  reputation_level, tags, tools_detected
           FROM attacker_profiles
           WHERE ip ILIKE $1
              OR tags::text ILIKE $1
              OR tools_detected::text ILIKE $1
           ORDER BY last_seen DESC
           LIMIT $2""",
        like,
        limit,
    )
    for r in rows:
        matched = _find_match(q, r, ["ip", "tags", "tools_detected"])
        results.append(
            SearchResult(
                entity_type="attacker",
                entity_id=r["ip"],
                label=f"Attacker {r['ip']}",
                description=f"{r['total_sessions']} sessions | {r['total_commands']} cmds | {_fmt(r.get('reputation_level', ''))}",
                severity=r.get("reputation_level", "info") or "info",
                timestamp=_ts(r["last_seen"]),
                matched_field=matched[0],
                matched_value=matched[1],
                links=[_make_link("attacker", r["ip"], r["ip"])],
            )
        )
    return results


async def _search_campaigns(
    q: str, conn: asyncpg.Connection, limit: int
) -> List[SearchResult]:
    results: List[SearchResult] = []
    like = f"%{q}%"

    rows = await conn.fetch(
        """SELECT id, name, primary_ip, attacker_ips, severity, session_count,
                  start_time, objectives, techniques_used, tools_detected,
                  investigation_id, summary
           FROM campaign_clusters
           WHERE name ILIKE $1
              OR primary_ip ILIKE $1
              OR attacker_ips::text ILIKE $1
              OR investigation_id ILIKE $1
              OR id::text ILIKE $1
              OR summary ILIKE $1
              OR objectives::text ILIKE $1
              OR techniques_used::text ILIKE $1
              OR tools_detected::text ILIKE $1
           ORDER BY start_time DESC
           LIMIT $2""",
        like,
        limit,
    )
    for r in rows:
        links = [_make_link("campaign", r["id"], r["name"] or r["id"][:12])]
        if r.get("investigation_id"):
            links.append(_make_link("investigation", r["investigation_id"]))
        matched = _find_match(
            q, r,
            ["name", "primary_ip", "investigation_id", "id", "summary", "objectives"],
        )
        results.append(
            SearchResult(
                entity_type="campaign",
                entity_id=r["id"],
                label=r["name"] or f"Campaign {r['id'][:12]}",
                description=f"{r['primary_ip'] or 'N/A'} | {r['session_count']} sessions",
                severity=_fmt(r.get("severity", "info")),
                timestamp=_ts(r["start_time"]),
                matched_field=matched[0],
                matched_value=matched[1],
                links=links,
            )
        )
    return results


async def _search_investigations(
    q: str, conn: asyncpg.Connection, limit: int
) -> List[SearchResult]:
    results: List[SearchResult] = []
    like = f"%{q}%"

    rows = await conn.fetch(
        """SELECT id, session_id, src_ip, honeypot, level, primary_behavior,
                  risk, start_time
           FROM investigations
           WHERE src_ip ILIKE $1
              OR session_id ILIKE $1
              OR id::text ILIKE $1
              OR primary_behavior ILIKE $1
              OR level ILIKE $1
           ORDER BY start_time DESC
           LIMIT $2""",
        like,
        limit,
    )
    for r in rows:
        links = [_make_link("investigation", r["id"])]
        if r.get("session_id"):
            links.append(_make_link("session", r["session_id"]))
        matched = _find_match(q, r, ["src_ip", "session_id", "id", "primary_behavior", "level"])
        results.append(
            SearchResult(
                entity_type="investigation",
                entity_id=r["id"],
                label=f"{r['level']} — {_fmt(r.get('primary_behavior', '?'))}",
                description=f"{r['src_ip']} @ {r['honeypot']}",
                severity=_fmt(r.get("risk", "info")),
                timestamp=_ts(r["start_time"]),
                matched_field=matched[0],
                matched_value=matched[1],
                links=links,
            )
        )
    return results


def _find_match(q: str, row: asyncpg.Record, fields: List[str]) -> tuple[str, str]:
    """Find which field matched the query and return the matched value."""
    ql = q.lower()
    for f in fields:
        val = row.get(f)
        if val is None:
            continue
        if isinstance(val, str) and ql in val.lower():
            return (f, val[:200])
        if isinstance(val, (list, dict)):
            s = json.dumps(val)
            if ql in s.lower():
                return (f, str(val)[:200])
    return ("", q)


# ── Unified Timeline ────────────────────────────────────────────────────


async def _timeline_for_attacker(
    ip: str, conn: asyncpg.Connection, limit: int
) -> List[UnifiedTimelineItem]:
    items: List[UnifiedTimelineItem] = []

    # Sessions
    sessions = await conn.fetch(
        """SELECT session_id, honeypot, start_time, severity, action_count,
                  command_count, has_payloads, has_c2_beacon
           FROM session_replays
           WHERE src_ip = $1
           ORDER BY start_time DESC
           LIMIT $2""",
        ip,
        limit,
    )
    for s in sessions:
        items.append(
            UnifiedTimelineItem(
                timestamp=_ts(s["start_time"]),
                event_type="session",
                entity_type="session",
                entity_id=s["session_id"],
                label=f"Session on {s['honeypot']}",
                description=f"{s['action_count']} actions, {s['command_count']} commands",
                severity=_fmt(s.get("severity", "info")),
                source=ip,
                data={
                    "action_count": s["action_count"],
                    "command_count": s["command_count"],
                    "honeypot": s["honeypot"],
                },
                links=[_make_link("session", s["session_id"])],
            )
        )

    # Campaigns
    campaigns = await conn.fetch(
        """SELECT id, name, start_time, severity, session_count
           FROM campaign_clusters
           WHERE attacker_ips::jsonb ? $1
           ORDER BY start_time DESC
           LIMIT 20""",
        ip,
    )
    for c in campaigns:
        items.append(
            UnifiedTimelineItem(
                timestamp=_ts(c["start_time"]),
                event_type="campaign",
                entity_type="campaign",
                entity_id=c["id"],
                label=f"Campaign: {c['name'] or c['id'][:12]}",
                description=f"{c['session_count']} sessions",
                severity=_fmt(c.get("severity", "info")),
                source=ip,
                data={"session_count": c["session_count"]},
                links=[_make_link("campaign", c["id"], c["name"] or c["id"][:12])],
            )
        )

    # Predictions
    for p in RECENT_PREDICTIONS:
        if p.get("src_ip") == ip:
            items.append(
                UnifiedTimelineItem(
                    timestamp=_fmt(p.get("timestamp", "")),
                    event_type="prediction",
                    entity_type="prediction",
                    entity_id=p.get("id", ""),
                    label=f"ML: {p.get('attack_type', '?')} ({p.get('confidence', 0):.0%})",
                    description=f"Model: {p.get('model_used', '?')}",
                    severity=_fmt(p.get("severity", "info")),
                    source=ip,
                    data={
                        "attack_type": p.get("attack_type", ""),
                        "confidence": p.get("confidence", 0),
                    },
                    links=[_make_link("prediction", p.get("id", ""))],
                )
            )

    items.sort(key=lambda x: x.timestamp, reverse=True)
    return items[:limit]


async def _timeline_for_session(
    session_id: str, conn: asyncpg.Connection, limit: int
) -> List[UnifiedTimelineItem]:
    items: List[UnifiedTimelineItem] = []

    row = await conn.fetchrow(
        """SELECT session_id, honeypot, src_ip, start_time, severity,
                  commands_list, credentials_captured, files_accessed,
                  urls_accessed, action_count, command_count
           FROM session_replays
           WHERE session_id = $1""",
        session_id,
    )
    if not row:
        raise HTTPException(404, "Session not found")

    ip = row["src_ip"]

    # Session start
    items.append(
        UnifiedTimelineItem(
            timestamp=_ts(row["start_time"]),
            event_type="session_start",
            entity_type="session",
            entity_id=session_id,
            label=f"Session started on {row['honeypot']}",
            description=f"From {ip}",
            severity=_fmt(row.get("severity", "info")),
            source=ip,
            links=[_make_link("session", session_id), _make_link("attacker", ip, ip)],
        )
    )

    # Commands
    cmds = _json_val(row["commands_list"]) or []
    if isinstance(cmds, list):
        for i, cmd in enumerate(cmds[:limit]):
            items.append(
                UnifiedTimelineItem(
                    timestamp=_ts(row["start_time"]),
                    event_type="command",
                    entity_type="session",
                    entity_id=session_id,
                    label=f"Command #{i + 1}",
                    description=str(cmd)[:200],
                    severity="info",
                    source=ip,
                    data={"command": str(cmd)[:500], "seq": i},
                    links=[_make_link("session", session_id)],
                )
            )

    # Credentials
    creds = _json_val(row["credentials_captured"]) or []
    if isinstance(creds, list):
        for cred in creds[:20]:
            val = _fmt(cred.get("username", cred.get("user", "")))
            if val:
                items.append(
                    UnifiedTimelineItem(
                        timestamp=_ts(row["start_time"]),
                        event_type="credential",
                        entity_type="session",
                        entity_id=session_id,
                        label="Credential captured",
                        description=f"{val}:{_fmt(cred.get('password', cred.get('pass', '')))}",
                        severity="high",
                        source=ip,
                        links=[_make_link("session", session_id)],
                    )
                )

    # Events near this session
    events = await conn.fetch(
        """SELECT id, event_type, attack_type, severity, timestamp, mitre_technique_id,
                  campaign_id
           FROM attack_events
           WHERE src_ip = $1
             AND timestamp >= $2::timestamptz - interval '1 hour'
             AND timestamp <= $2::timestamptz + interval '1 hour'
           ORDER BY timestamp DESC
           LIMIT 20""",
        ip,
        row["start_time"],
    )
    for e in events:
        items.append(
            UnifiedTimelineItem(
                timestamp=_ts(e["timestamp"]),
                event_type="event",
                entity_type="event",
                entity_id=e["id"],
                label=f"Event: {e['event_type']}",
                description=_fmt(e.get("attack_type", "")),
                severity=_fmt(e.get("severity", "info")),
                source=ip,
                data={
                    "attack_type": _fmt(e.get("attack_type")),
                    "mitre_technique_id": _fmt(e.get("mitre_technique_id")),
                },
                links=[_make_link("event", e["id"])],
            )
        )

    items.sort(key=lambda x: x.timestamp, reverse=True)
    return items[:limit]


async def _timeline_for_campaign(
    campaign_id: str, conn: asyncpg.Connection, limit: int
) -> List[UnifiedTimelineItem]:
    items: List[UnifiedTimelineItem] = []

    row = await conn.fetchrow(
        """SELECT id, name, primary_ip, attacker_ips, start_time, severity,
                  session_count, session_ids, timeline
           FROM campaign_clusters
           WHERE id = $1""",
        campaign_id,
    )
    if not row:
        raise HTTPException(404, "Campaign not found")

    items.append(
        UnifiedTimelineItem(
            timestamp=_ts(row["start_time"]),
            event_type="campaign_start",
            entity_type="campaign",
            entity_id=campaign_id,
            label=f"Campaign started: {row['name'] or campaign_id[:12]}",
            description=f"{row['session_count']} sessions planned",
            severity=_fmt(row.get("severity", "info")),
            source=_fmt(row.get("primary_ip", "")),
            links=[_make_link("campaign", campaign_id, row["name"] or campaign_id[:12])],
        )
    )

    # Session timelines
    session_ids = _json_val(row["session_ids"]) or []
    for sid in session_ids[:limit]:
        try:
            session_items = await _timeline_for_session(sid, conn, 5)
            items.extend(session_items)
        except HTTPException:
            continue

    items.sort(key=lambda x: x.timestamp, reverse=True)
    return items[:limit]


TIMELINE_DISPATCH = {
    "attacker": _timeline_for_attacker,
    "session": _timeline_for_session,
    "campaign": _timeline_for_campaign,
    "cluster": _timeline_for_campaign,
}


# ── Endpoints ────────────────────────────────────────────────────────────


@router.get("/search", response_model=SearchResponse)
async def global_search(
    q: str = Query(..., min_length=1),
    limit: int = Query(20, ge=1, le=100),
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")

    per_type = max(1, limit // 5)
    results: List[SearchResult] = []
    results.extend(await _search_events(q, conn, per_type))
    results.extend(await _search_sessions(q, conn, per_type))
    results.extend(await _search_attackers(q, conn, per_type))
    results.extend(await _search_campaigns(q, conn, per_type))
    results.extend(await _search_investigations(q, conn, per_type))

    # Sort by severity: critical > high > medium > low > info
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    results.sort(key=lambda x: (sev_order.get(x.severity, 5), x.timestamp or ""), reverse=False)

    return SearchResponse(
        results=results[:limit],
        total=len(results),
        query=q,
    )


@router.get("/{entity_type}/{entity_id}", response_model=GraphResponse)
async def get_investigation_graph(
    entity_type: str,
    entity_id: str,
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")

    handler = ENTITY_GRAPH_DISPATCH.get(entity_type)
    if not handler:
        raise HTTPException(400, f"Unknown entity type: {entity_type}. Supported: {', '.join(ENTITY_GRAPH_DISPATCH)}")

    return await handler(entity_id, conn)


@router.get("/{entity_type}/{entity_id}/graph", response_model=GraphResponse)
async def get_investigation_graph_alt(
    entity_type: str,
    entity_id: str,
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    """Alternate path: /api/graph/{type}/{id}/graph for API consistency."""
    return await get_investigation_graph(entity_type, entity_id, conn)


@router.get("/timeline/{entity_type}/{entity_id}", response_model=List[UnifiedTimelineItem])
async def get_unified_timeline(
    entity_type: str,
    entity_id: str,
    limit: int = Query(50, ge=1, le=200),
    conn: asyncpg.Connection = Depends(get_db_connection),
):
    if not conn:
        raise HTTPException(503, "Database unavailable")

    handler = TIMELINE_DISPATCH.get(entity_type)
    if not handler:
        raise HTTPException(400, f"Timeline not supported for entity type: {entity_type}. Supported: {', '.join(TIMELINE_DISPATCH)}")

    return await handler(entity_id, conn, limit)
