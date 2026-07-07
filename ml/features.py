"""40+ feature extractors for ML classification."""

import math
from typing import List, Dict, Any
from datetime import datetime

import numpy as np
import pandas as pd


def extract_features(
    event: Dict[str, Any], history: List[Dict] = None
) -> Dict[str, float]:
    """Extract features from a single event with optional history."""
    features = {}
    data = event.get("data", {})

    # ─── Time-based features ───────────────────────────────────────
    timestamp = event.get("timestamp", "")
    try:
        dt = datetime.fromisoformat(timestamp) if timestamp else datetime.utcnow()
        features["hour_of_day"] = dt.hour
        features["day_of_week"] = dt.weekday()
        features["is_weekend"] = 1.0 if dt.weekday() >= 5 else 0.0
        features["is_night"] = 1.0 if dt.hour < 6 or dt.hour > 22 else 0.0
    except (ValueError, TypeError):
        features["hour_of_day"] = -1
        features["day_of_week"] = -1
        features["is_weekend"] = 0.0
        features["is_night"] = 0.0

    # ─── Connection features ──────────────────────────────────────
    features["src_port"] = float(event.get("src_port") or 0)
    features["has_src_port"] = 1.0 if event.get("src_port") else 0.0

    # ─── Honeypot-specific features ────────────────────────────────
    honeypot = event.get("honeypot", "")
    features.update(_extract_honeypot_features(honeypot))

    # ─── Event type features ──────────────────────────────────────
    event_type = event.get("event_type", "")
    features.update(_extract_event_type_features(event_type))

    # ─── Data features ────────────────────────────────────────────
    if isinstance(data, dict):
        features.update(_extract_data_features(data, honeypot))

    # ─── Historical features (if available) ───────────────────────
    if history:
        features.update(_extract_history_features(event, history, honeypot))

    # ─── Raw payload features ─────────────────────────────────────
    raw = event.get("raw", "")
    features.update(_extract_raw_features(raw))

    return features


def _extract_honeypot_features(honeypot: str) -> Dict[str, float]:
    honeypots = ["ssh", "http", "ftp", "mysql", "telnet", "rdp", "smb", "redis"]
    result = {}
    for h in honeypots:
        result[f"honeypot_{h}"] = 1.0 if honeypot == h else 0.0
    return result


def _extract_event_type_features(event_type: str) -> Dict[str, float]:
    types = [
        "connection",
        "login",
        "login_attempt",
        "command",
        "probe",
        "credential_capture",
        "sql_injection_attempt",
        "canary_access",
        "ntlm_capture",
        "file_access",
        "path_scan",
    ]
    result = {}
    for t in types:
        result[f"event_type_{t}"] = 1.0 if event_type == t else 0.0
    return result


def _extract_data_features(data: dict, honeypot: str) -> Dict[str, float]:
    features = {}

    # Username/password characteristics
    username = str(data.get("username", data.get("user", "")))
    password = str(data.get("password", data.get("pass", "")))

    features["username_length"] = float(len(username))
    features["password_length"] = float(len(password))
    features["username_entropy"] = _calc_entropy(username)
    features["password_entropy"] = _calc_entropy(password)
    features["username_has_digits"] = 1.0 if any(c.isdigit() for c in username) else 0.0
    features["password_has_digits"] = 1.0 if any(c.isdigit() for c in password) else 0.0
    features["username_has_special"] = (
        1.0 if any(not c.isalnum() for c in username) else 0.0
    )
    features["password_has_special"] = (
        1.0 if any(not c.isalnum() for c in password) else 0.0
    )
    features["username_has_upper"] = 1.0 if any(c.isupper() for c in username) else 0.0
    features["password_has_upper"] = 1.0 if any(c.isupper() for c in password) else 0.0
    features["username_is_admin"] = (
        1.0 if username.lower() in ("admin", "root", "administrator") else 0.0
    )
    features["username_is_common"] = (
        1.0
        if username.lower()
        in ("admin", "root", "user", "test", "guest", "info", "support")
        else 0.0
    )

    # SQL keywords in data
    sql_keywords = [
        "SELECT",
        "UNION",
        "DROP",
        "DELETE",
        "INSERT",
        "UPDATE",
        "OR 1=1",
        "' OR",
        "1=1",
        "--",
        "/*",
    ]
    combined_text = str(data)
    features["sql_keyword_count"] = float(
        sum(1 for kw in sql_keywords if kw.upper() in combined_text.upper())
    )

    # Path analysis (HTTP)
    path = str(data.get("path", data.get("command", "")))
    features["path_depth"] = float(path.count("/"))
    features["path_length"] = float(len(path))
    features["path_has_extension"] = 1.0 if "." in path else 0.0
    features["path_has_double_dot"] = 1.0 if ".." in path else 0.0

    # User agent analysis
    ua = str(data.get("user_agent", ""))
    features["user_agent_length"] = float(len(ua))
    features["has_common_browser"] = (
        1.0
        if any(b in ua for b in ["Mozilla", "Chrome", "Safari", "Firefox", "Edge"])
        else 0.0
    )

    # Query param count
    query_params = data.get("query_params", {})
    if isinstance(query_params, dict):
        features["query_param_count"] = float(len(query_params))
    elif isinstance(query_params, str):
        features["query_param_count"] = float(query_params.count("="))

    # HTTP method
    method = str(data.get("method", ""))
    features["method_get"] = 1.0 if method.upper() == "GET" else 0.0
    features["method_post"] = 1.0 if method.upper() == "POST" else 0.0

    # Command analysis (Telnet/SSH)
    command = str(data.get("command", ""))
    features["command_length"] = float(len(command))
    features["command_entropy"] = _calc_entropy(command)
    dangerous_cmds = [
        "wget",
        "curl",
        "nc",
        "ncat",
        "bash",
        "sh",
        "python",
        "perl",
        "wget ",
        "curl ",
    ]
    features["has_dangerous_command"] = (
        1.0 if any(c in command.lower() for c in dangerous_cmds) else 0.0
    )

    return features


def _extract_raw_features(raw: str) -> Dict[str, float]:
    features = {}
    if not raw:
        features["raw_length"] = 0.0
        features["raw_entropy"] = 0.0
        return features

    features["raw_length"] = float(len(raw))
    features["raw_entropy"] = _calc_entropy(raw)
    features["raw_has_http"] = 1.0 if "HTTP" in raw.upper() else 0.0
    features["raw_has_base64"] = 1.0 if _looks_like_base64(raw) else 0.0
    return features


def _extract_history_features(
    event: dict, history: List[dict], honeypot: str
) -> Dict[str, float]:
    features = {}

    if not history:
        features["events_last_60s"] = 0.0
        features["unique_ips_last_60s"] = 0.0
        features["avg_interval_seconds"] = 0.0
        features["connection_frequency"] = 0.0
        return features

    ip = event.get("src_ip", "")
    now = datetime.utcnow()
    window_60s = [
        h
        for h in history
        if (
            now - datetime.fromisoformat(h.get("timestamp", now.isoformat()))
        ).total_seconds()
        < 60
    ]

    features["events_last_60s"] = float(len(window_60s))
    features["unique_ips_last_60s"] = float(
        len(set(h.get("src_ip", "") for h in window_60s))
    )
    features["attack_rate_per_min"] = features["events_last_60s"]

    # Interval between events from same IP
    ip_events = [h for h in history if h.get("src_ip") == ip]
    if len(ip_events) > 1:
        timestamps = sorted(
            datetime.fromisoformat(h.get("timestamp", now.isoformat()))
            for h in ip_events
        )
        intervals = [
            (timestamps[i] - timestamps[i - 1]).total_seconds()
            for i in range(1, len(timestamps))
        ]
        features["avg_interval_seconds"] = float(np.mean(intervals))
        features["std_interval_seconds"] = (
            float(np.std(intervals)) if len(intervals) > 1 else 0.0
        )
        features["connection_frequency"] = (
            60.0 / features["avg_interval_seconds"]
            if features["avg_interval_seconds"] > 0
            else 0.0
        )
    else:
        features["avg_interval_seconds"] = 0.0
        features["std_interval_seconds"] = 0.0
        features["connection_frequency"] = 0.0

    # Honeypot diversity
    touched_honeypots = set(
        h.get("honeypot", "") for h in history if h.get("src_ip") == ip
    )
    features["honeypots_touched"] = float(len(touched_honeypots))
    features["multi_honeypot_attacker"] = 1.0 if len(touched_honeypots) > 1 else 0.0

    return features


def _calc_entropy(text: str) -> float:
    if not text:
        return 0.0
    prob = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in prob if p > 0)


def _looks_like_base64(text: str) -> bool:
    if len(text) < 10:
        return False
    b64_chars = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
    return sum(1 for c in text if c in b64_chars) / len(text) > 0.85


def extract_features_batch(
    events: List[Dict[str, Any]], history: List[Dict] = None
) -> pd.DataFrame:
    """Extract features for a batch of events."""
    features_list = []
    for event in events:
        feat = extract_features(event, history)
        feat["event_id"] = event.get("id", event.get("event_id", ""))
        feat["src_ip"] = event.get("src_ip", "")
        feat["attack_type"] = event.get("attack_type", "unknown")
        features_list.append(feat)

    df = pd.DataFrame(features_list)
    df = df.fillna(0)
    return df
