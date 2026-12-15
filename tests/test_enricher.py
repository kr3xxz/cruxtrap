import json

from pipeline.enricher import normalize_event


def test_cowrie_style_ssh_command():
    ev = normalize_event({
        "honeypot": "ssh", "event_type": "cowrie.command.input", "raw": "input: ls",
        "data": json.dumps({"session": "s1", "username": "root", "command": "wget x",
                            "rl_action": "FAKE", "rl_pattern": "download", "is_malicious": "True"}),
    })
    assert ev["protocol"] == "ssh" and ev["session_id"] == "s1"
    assert ev["action_type"] == "command" and ev["is_command"]
    assert ev["rl_action"] == "FAKE" and ev["is_malicious"]


def test_session_helper_events_from_new_honeypots():
    login = normalize_event({
        "honeypot": "telnet", "protocol": "telnet", "event_type": "login_failure", "session_id": "t1",
        "action_seq": "2", "data": json.dumps({"username": "admin", "password": "admin", "success": False}),
    })
    assert login["protocol"] == "telnet" and login["action_seq"] == 2
    assert login["is_login_attempt"] and not login["is_login_success"]
    assert login["command"] == ""  # logins carry no command text

    query = normalize_event({
        "protocol": "mysql", "event_type": "query", "session_id": "m1",
        "data": json.dumps({"query": "select load_file('/etc/passwd')", "pattern": "file_read",
                            "is_malicious": True}),
    })
    assert query["is_command"] and query["is_malicious"] and query["rl_pattern"] == "file_read"

    mail = normalize_event({
        "protocol": "smtp", "event_type": "mail_captured", "session_id": "e1",
        "raw": "MAIL FROM:<a@b> to 2 recipient(s): hi", "data": json.dumps({"is_malicious": True}),
    })
    assert mail["command"].startswith("MAIL FROM") and not mail["is_command"]


def test_hostile_action_types_and_bad_payloads():
    assert normalize_event({"event_type": "enumeration", "session_id": "f1", "data": "{}"})["is_malicious"]
    ev = normalize_event({"event_type": "request", "data": "not json"})
    assert ev["data"] == {} and ev["command"] == "GET /" and ev["session_id"] == ""
