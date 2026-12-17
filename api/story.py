"""Turn an attacker's full timeline into a short story for the top of their page.

One step for the first time each ATT&CK tactic shows up, in time order, so a
reader sees "logged in → looked around → moved to jenkins-01" at a glance
instead of scrolling through every command.
"""

from typing import Iterable

MAX_STEPS = 8


def _title(e: dict) -> str:
    kind = e.get("action_type")
    if kind == "login_success":
        return f"Logged in to {(e.get('protocol') or '?').upper()}"
    if kind == "lateral_movement":
        target = e.get("to_host") or "another host"
        return f"Moved to {target}" if str(e.get("success")).lower() == "true" else f"Tried to reach {target}"
    return e.get("mitre_tactic") or "Activity"


def _detail(e: dict) -> str:
    if e.get("action_type") == "login_success":
        who = e.get("username") or "unknown user"
        crumb = e.get("breadcrumb")
        return f"as {who} with planted credential {crumb}" if crumb else f"as {who}"
    if e.get("action_type") == "lateral_movement":
        return f"ssh {e.get('username') or ''}@{e.get('to_host') or ''}".replace(" @", " ")
    return (e.get("command") or "")[:120]


def attack_story(timeline: Iterable[dict], limit: int = MAX_STEPS) -> list[dict]:
    steps, seen = [], set()
    for e in timeline:
        tactic = e.get("mitre_tactic")
        if not tactic or tactic in seen:
            continue
        seen.add(tactic)
        steps.append({
            "tactic": tactic,
            "protocol": e.get("protocol"),
            "host": e.get("host"),
            "title": _title(e),
            "detail": _detail(e),
            "time": e.get("timestamp"),
            "session_id": e.get("session_id"),
        })
        if len(steps) >= limit:
            break
    return steps
