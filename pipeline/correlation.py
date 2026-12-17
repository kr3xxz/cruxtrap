"""Correlation engine: ATT&CK mapping, alerts, indicators, campaigns, threat levels.

Everything is rule-based and readable; no statistics.

Per event (called from the enricher):
* `techniques_for`  -> the MITRE ATT&CK technique and tactic of the action
* `alerts_for`      -> alerts worth an analyst's attention right now
* `indicators_for`  -> values that can link different attacker IPs together

Periodically (`refresh`):
* each attacker's kill-chain progress, labels and threat level
* campaigns: attacker IPs linked by a shared indicator (same malware URL,
  same command script, same planted credential, same phishing link…)
"""

import hashlib
import json
import logging
import re
from typing import Optional

logger = logging.getLogger("pipeline.correlation")

# ATT&CK tactics in kill-chain order.
TACTICS = (
    "Reconnaissance", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
    "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection",
    "Command and Control", "Exfiltration", "Impact",
)

T = {  # technique id -> (name, tactic)
    "T1595": ("Active Scanning", "Reconnaissance"),
    "T1589.002": ("Gather Victim Identity Information: Email Addresses", "Reconnaissance"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "Credential Access"),
    "T1003.008": ("OS Credential Dumping: /etc/passwd and /etc/shadow", "Credential Access"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", "Execution"),
    "T1059.006": ("Command and Scripting Interpreter: Python", "Execution"),
    "T1140": ("Deobfuscate/Decode Files or Information", "Defense Evasion"),
    "T1222.002": ("File and Directory Permissions Modification: Linux", "Defense Evasion"),
    "T1070.003": ("Indicator Removal: Clear Command History", "Defense Evasion"),
    "T1485": ("Data Destruction", "Impact"),
    "T1561": ("Disk Wipe", "Impact"),
    "T1489": ("Service Stop", "Impact"),
    "T1496": ("Resource Hijacking", "Impact"),
    "T1548.003": ("Abuse Elevation Control Mechanism: Sudo", "Privilege Escalation"),
    "T1053.003": ("Scheduled Task/Job: Cron", "Persistence"),
    "T1098.004": ("Account Manipulation: SSH Authorized Keys", "Persistence"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1082": ("System Information Discovery", "Discovery"),
    "T1016": ("System Network Configuration Discovery", "Discovery"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1021.004": ("Remote Services: SSH", "Lateral Movement"),
    "T1005": ("Data from Local System", "Collection"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1566": ("Phishing", "Initial Access"),
    "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration"),
}

PATTERN_TECHNIQUE = {
    "download": "T1105", "remote_shell": "T1059.004", "code_execution": "T1059.006",
    "shell_execution": "T1059.004", "encoding": "T1140", "permissions": "T1222.002",
    "destructive": "T1485", "disk_operations": "T1561", "privilege_escalation": "T1548.003",
    "credential_access": "T1552.001", "process_control": "T1489", "persistence": "T1053.003",
    "discovery": "T1082", "cleanup": "T1070.003", "lateral_movement": "T1021.004",
    # MySQL query patterns
    "file_read": "T1005", "file_write": "T1105", "udf_command_exec": "T1059.004",
    "command_exec": "T1059.004", "sql_injection": "T1190", "time_based": "T1190",
    "privilege_change": "T1098", "ransom": "T1485", "recon": "T1082",
    # HTTP-style legacy names, harmless if they appear
    "xss_attempt": "T1190", "lfi_attempt": "T1190", "directory_traversal": "T1190",
}

_MINER = re.compile(r"xmrig|minerd|cpuminer|stratum\+tcp|nicehash|monero", re.I)
_AUTH_KEYS = re.compile(r">>?\s*\S*authorized_keys", re.I)
_SHADOW = re.compile(r"/etc/shadow", re.I)
# `\b` cannot match before "/", so the hosts file is matched outside the word-boundary group.
_NET_DISCOVERY = re.compile(r"\b(ifconfig|ip\s+(a|addr|r|route|neigh)|arp|netstat|ss\s+-\w+|route)\b|/etc/hosts\b", re.I)
_SCAN = re.compile(r"\b(nmap|masscan|zmap)\b", re.I)
_URL = re.compile(r"\b(?:https?|ftp|tftp)://[^\s'\"|;<>]+", re.I)

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def technique_info(tid: Optional[str]) -> tuple[str, str, str]:
    if not tid or tid not in T:
        return "", "", ""
    name, tactic = T[tid]
    return tid, name, tactic


def techniques_for(ev: dict) -> Optional[str]:
    """The most specific ATT&CK technique id for one normalized event, or None."""
    action, pattern, command, data = ev["action_type"], ev["rl_pattern"], ev["command"] or "", ev["data"]
    if action == "lateral_movement":
        return "T1021.004"
    if action in ("login_success", "login_failure"):
        if data.get("breadcrumb"):
            return "T1552.001" if action == "login_failure" else "T1078"
        return "T1078" if action == "login_success" else "T1110.001"
    if action == "probe":
        return "T1595"
    if action == "enumeration":
        return "T1589.002"
    if action == "mail_captured":
        return "T1566"
    if action == "file_upload":
        return "T1105"
    if action == "file_download":
        return "T1005"
    if action in ("command", "query"):
        if _MINER.search(command):
            return "T1496"
        if _AUTH_KEYS.search(command):
            return "T1098.004"
        if _SHADOW.search(command):
            return "T1003.008"
        if _SCAN.search(command):
            return "T1046"
        if pattern == "discovery" and _NET_DISCOVERY.search(command):
            return "T1016"
        return PATTERN_TECHNIQUE.get(pattern)
    return None


def alerts_for(ev: dict, ip: str) -> list[dict]:
    """Alerts for one event. `dedup` keeps one alert per kind per session."""
    out = []
    data, action, sid = ev["data"], ev["action_type"], ev["session_id"]
    proto = ev["protocol"]

    def add(kind, severity, title, **details):
        out.append({"kind": kind, "severity": severity, "title": title, "src_ip": ip, "session_id": sid or None,
                    "protocol": proto, "details": details, "dedup": f"{kind}:{ip}:{sid or details.get('key', '')}"})

    if data.get("breadcrumb"):
        where = data.get("breadcrumb_found_in", "a planted file")
        add("breadcrumb_used", "high",
            f"Planted credential '{data.get('username')}' used on {proto.upper()} (found in {where})",
            breadcrumb=data["breadcrumb"], found_in=where, valid_here=data.get("breadcrumb_valid"))
    if action == "lateral_movement":
        if data.get("success"):
            add("lateral_movement", "critical",
                f"Lateral movement: {data.get('username')} → {data.get('to_host')} from {data.get('from_host')}",
                to_host=data.get("to_host"), from_host=data.get("from_host"))
        else:
            add("lateral_attempt", "medium",
                f"Lateral movement attempt to {data.get('to_host')} ({data.get('reason', 'failed')})",
                to_host=data.get("to_host"))
    tid = ev.get("technique")
    if tid in ("T1053.003", "T1098.004", "T1098"):
        add("persistence", "high", f"Persistence attempt ({T[tid][0]})", command=ev["command"][:300], technique=tid)
    if tid == "T1105" and action in ("command", "file_upload"):
        url = (_URL.search(ev["command"] or "") or [None])[0] if action == "command" else data.get("filename")
        add("tool_transfer", "high", f"Malware/tool transfer: {url or ev['command'][:120]}", url=url, technique=tid)
    if tid == "T1496":
        add("miner", "high", "Cryptominer activity", command=ev["command"][:300])
    if tid in ("T1485", "T1561"):
        add("destructive", "high", f"Destructive command ({T[tid][0]})", command=ev["command"][:300])
    if tid == "T1070.003":
        add("cleanup", "medium", "Attacker cleared their tracks", command=ev["command"][:300])
    if action == "mail_captured":
        add("phishing", "medium", f"Spam/phishing relayed: \"{data.get('subject', '')[:80]}\"",
            mail_from=data.get("mail_from"), recipients=data.get("rcpt_count"))
    if action == "authentication" and proto == "rdp" and data.get("staff_account"):
        add("rdp_staff_logon", "medium", f"RDP logon as staff account {data.get('domain')}\\{data.get('username')}",
            workstation=data.get("workstation"))
    return out


def command_fingerprint(commands: list[str]) -> Optional[str]:
    """Same first commands in the same order = same script (botnets reuse them)."""
    norm = [re.sub(r"\d+", "N", c.strip().lower())[:200] for c in commands if c.strip()][:8]
    if len(norm) < 3:
        return None
    return hashlib.sha1("\n".join(norm).encode()).hexdigest()[:16]


def indicators_for(ev: dict) -> list[tuple[str, str]]:
    """(type, value) pairs that can link attacker IPs together."""
    out, data, action = [], ev["data"], ev["action_type"]
    if action == "command" and ev["rl_pattern"] == "download":
        for url in _URL.findall(ev["command"] or ""):
            out.append(("url", url[:500]))
            host = re.sub(r"^\w+://", "", url).split("/")[0].split(":")[0]
            out.append(("payload_host", host[:255]))
    if data.get("breadcrumb"):
        out.append(("breadcrumb", data["breadcrumb"]))
    if action == "mail_captured":
        for url in data.get("urls") or []:
            out.append(("mail_url", str(url)[:500]))
        if data.get("mail_from"):
            out.append(("mail_from", str(data["mail_from"])[:255]))
    if action == "file_upload" and data.get("filename"):
        out.append(("upload_name", str(data["filename"])[:255]))
    if action == "authentication" and ev["protocol"] == "rdp":
        ws = (data.get("workstation") or "").strip()
        if ws and ws.upper() not in ("", "WORKSTATION", "LOCALHOST", "DESKTOP", "VM", "KALI"):
            out.append(("rdp_workstation", ws[:100]))
    return out


# Indicator types strong enough to say "same actor / same campaign".
LINKING_TYPES = ("url", "payload_host", "breadcrumb", "mail_url", "upload_name", "rdp_workstation", "command_fingerprint")


class _UnionFind:
    def __init__(self):
        self.parent: dict = {}

    def find(self, x):
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def group_campaigns(links: list[tuple]) -> list[dict]:
    """links: (ip, indicator_type, value[, first_seen]). Returns groups of ≥2 IPs sharing an indicator.

    A campaign is named after its *earliest* shared indicator, so its id stays
    the same when newer evidence (a second shared indicator) shows up later.
    """
    uf, by_value, seen = _UnionFind(), {}, {}
    for link in links:
        ip, typ, value = link[:3]
        by_value.setdefault((typ, value), set()).add(ip)
        if len(link) > 3 and link[3] is not None:
            seen[(typ, value)] = min(seen.get((typ, value), link[3]), link[3])
    for ips in by_value.values():
        ips = sorted(ips)
        for other in ips[1:]:
            uf.union(ips[0], other)
    groups: dict = {}
    for (typ, value), ips in by_value.items():
        for ip in ips:
            g = groups.setdefault(uf.find(ip), {"ips": set(), "indicators": set()})
            g["ips"].add(ip)
            if len(ips) > 1:
                g["indicators"].add((typ, value))
    out = []
    for g in groups.values():
        if len(g["ips"]) < 2:
            continue
        key = min(g["indicators"], key=lambda k: (seen.get(k) is None, seen.get(k) or 0, k))
        cid = "CMP-" + hashlib.sha1(f"{key[0]}:{key[1]}".encode()).hexdigest()[:8].upper()
        out.append({"id": cid, "ips": sorted(g["ips"]), "indicators": sorted(g["indicators"])})
    return out


def threat_level(labels: set[str], tactics: set[str]) -> str:
    if {"lateral_movement", "breadcrumb_pivot"} & labels or "Impact" in tactics:
        return "critical"
    if {"used_breadcrumb", "malware_dropper", "persistence"} & labels or "Persistence" in tactics:
        return "high"
    if {"interactive", "cross_protocol", "bruteforcer"} & labels or tactics - {"Reconnaissance"}:
        return "medium"
    return "low"


# ------------------------------------------------------------------ database

async def store_event_correlations(pg_conn, ev: dict, ip: str, when):
    """Alerts + indicators for one event (inside the event's transaction)."""
    for a in alerts_for(ev, ip):
        await pg_conn.execute("""
            INSERT INTO alerts (created_at, severity, kind, title, src_ip, session_id, protocol, details, dedup_key)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9)
            ON CONFLICT (dedup_key) DO UPDATE SET last_seen = EXCLUDED.created_at, hits = alerts.hits + 1
        """, when, a["severity"], a["kind"], a["title"][:300], ip, a["session_id"], a["protocol"],
           json.dumps(a["details"], default=str), a["dedup"][:300])
    for typ, value in indicators_for(ev):
        await pg_conn.execute("""
            INSERT INTO indicators (type, value, src_ip, session_id, protocol, first_seen, last_seen)
            VALUES ($1, $2, $3, $4, $5, $6, $6)
            ON CONFLICT (type, value, src_ip) DO UPDATE SET last_seen = GREATEST(indicators.last_seen, $6),
                hits = indicators.hits + 1
        """, typ, value, ip, ev["session_id"] or None, ev["protocol"], when)


async def refresh(pg_conn):
    """Recompute command fingerprints, attacker profiles and campaigns."""
    # 1. command-script fingerprints for sessions that ran enough commands
    rows = await pg_conn.fetch("""
        SELECT s.id, s.src_ip, s.protocol, array_agg(a.command ORDER BY a.action_seq) AS cmds
        FROM sessions s JOIN session_actions a ON a.session_id = s.id
        WHERE a.action_type = 'command' AND s.fingerprint IS NULL
          AND s.end_time < NOW() - INTERVAL '30 seconds'
        GROUP BY s.id, s.src_ip, s.protocol LIMIT 500
    """)
    for r in rows:
        fp = command_fingerprint(list(r["cmds"])) or ""
        await pg_conn.execute("UPDATE sessions SET fingerprint = $2 WHERE id = $1", r["id"], fp)
        if fp:
            await pg_conn.execute("""
                INSERT INTO indicators (type, value, src_ip, session_id, protocol, first_seen, last_seen)
                VALUES ('command_fingerprint', $1, $2, $3, $4, NOW(), NOW())
                ON CONFLICT (type, value, src_ip) DO UPDATE SET last_seen = NOW(), hits = indicators.hits + 1
            """, fp, r["src_ip"], r["id"], r["protocol"])

    # 2. attacker labels, kill chain, threat level
    facts = await pg_conn.fetch("""
        SELECT s.src_ip,
               array_agg(DISTINCT s.protocol) AS protocols,
               array_remove(array_agg(DISTINCT a.mitre_tactic), NULL) AS tactics,
               COUNT(*) FILTER (WHERE a.action_type IN ('login_failure', 'login_success')) AS logins,
               COUNT(DISTINCT a.password) FILTER (WHERE a.action_type IN ('login_failure', 'login_success')) AS passwords,
               BOOL_OR(a.details ? 'breadcrumb') AS used_breadcrumb,
               BOOL_OR(a.details->>'breadcrumb_valid' = 'true'
                       AND s.protocol <> split_part(a.details->>'breadcrumb_found_in', ':', 1)) AS breadcrumb_pivot,
               BOOL_OR(a.action_type = 'lateral_movement' AND a.details->>'success' = 'true') AS lateral,
               BOOL_OR(a.mitre_technique = 'T1105') AS dropper,
               BOOL_OR(a.mitre_technique = 'T1496') AS miner,
               BOOL_OR(a.mitre_tactic = 'Persistence') AS persistence,
               BOOL_OR(s.profile = 'human') AS interactive,
               BOOL_OR(a.action_type = 'probe') AND NOT BOOL_OR(a.action_type IN ('login_success','command','query')) AS scanner_only
        FROM sessions s LEFT JOIN session_actions a ON a.session_id = s.id
        GROUP BY s.src_ip
    """)
    for f in facts:
        labels = set()
        if len(f["protocols"] or []) >= 2:
            labels.add("cross_protocol")
        # Many different passwords tried = password guessing, even where our honeypots accept them.
        if (f["logins"] or 0) >= 10 and (f["passwords"] or 0) >= 5:
            labels.add("bruteforcer")
        for col, label in (("used_breadcrumb", "used_breadcrumb"), ("breadcrumb_pivot", "breadcrumb_pivot"),
                           ("lateral", "lateral_movement"), ("dropper", "malware_dropper"), ("miner", "miner"),
                           ("persistence", "persistence"), ("interactive", "interactive"), ("scanner_only", "scanner")):
            if f[col]:
                labels.add(label)
        tactics = set(f["tactics"] or [])
        chain = [t for t in TACTICS if t in tactics]
        await pg_conn.execute("""
            UPDATE attackers SET labels = $2, kill_chain = $3, threat_level = $4 WHERE src_ip = $1
        """, f["src_ip"], sorted(labels), chain, threat_level(labels, tactics))

    # 3. campaigns
    links = await pg_conn.fetch(
        "SELECT src_ip, type, value, first_seen FROM indicators WHERE type = ANY($1::text[])", list(LINKING_TYPES))
    campaigns = group_campaigns([(r["src_ip"], r["type"], r["value"], r["first_seen"].timestamp()) for r in links])
    live = [c["id"] for c in campaigns]
    await pg_conn.execute("DELETE FROM campaigns WHERE NOT (id = ANY($1::text[]))", live)
    await pg_conn.execute("""DELETE FROM alerts WHERE kind = 'campaign'
                             AND NOT (dedup_key = ANY(SELECT 'campaign:' || unnest($1::text[])))""", live)
    await pg_conn.execute("UPDATE attackers SET campaign_id = NULL WHERE campaign_id IS NOT NULL")
    for c in campaigns:
        summary = await pg_conn.fetchrow("""
            SELECT MIN(start_time) AS first_seen, MAX(end_time) AS last_seen, COUNT(*) AS sessions,
                   array_agg(DISTINCT protocol) AS protocols
            FROM sessions WHERE src_ip = ANY($1::text[])
        """, c["ips"])
        indicators = [{"type": t, "value": v} for t, v in c["indicators"][:50]]
        await pg_conn.execute("""
            INSERT INTO campaigns (id, first_seen, last_seen, ip_count, session_count, protocols, indicators, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, NOW())
            ON CONFLICT (id) DO UPDATE SET first_seen = $2, last_seen = $3, ip_count = $4, session_count = $5,
                protocols = $6, indicators = $7::jsonb, updated_at = NOW()
        """, c["id"], summary["first_seen"], summary["last_seen"], len(c["ips"]), summary["sessions"],
           summary["protocols"] or [], json.dumps(indicators))
        await pg_conn.execute("UPDATE attackers SET campaign_id = $1 WHERE src_ip = ANY($2::text[])", c["id"], c["ips"])
        await pg_conn.execute("""
            INSERT INTO alerts (created_at, severity, kind, title, src_ip, protocol, details, dedup_key)
            VALUES (NOW(), 'medium', 'campaign', $1, $2, NULL, $3::jsonb, $4)
            ON CONFLICT (dedup_key) DO UPDATE SET last_seen = NOW(), title = EXCLUDED.title, details = EXCLUDED.details
        """, f"Campaign {c['id']}: {len(c['ips'])} IPs linked by {c['indicators'][0][0].replace('_', ' ')}",
           c["ips"][0], json.dumps({"ips": c["ips"][:50], "indicators": indicators[:10]}), f"campaign:{c['id']}")
    return {"fingerprints": len(rows), "attackers": len(facts), "campaigns": len(campaigns)}
