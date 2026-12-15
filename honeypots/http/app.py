"""HTTP Honeypot — production-grade WordPress deception with deep realism."""

import json
import os
import hashlib
import threading
import time
import re
from datetime import datetime, timezone
from collections import defaultdict

from flask import Flask, g, request, render_template_string, make_response, redirect
from markupsafe import escape
import redis

from session_helper import (EVENTS_STREAM, SESSION_ACTIONS_STREAM, SESSION_STREAM_TTL, ActionType, Direction,
                            make_session_event, make_session_id, origin_for_ip,
                            serialize_event, session_stream_key)

app = Flask(__name__)
# Nothing on a WordPress login page needs more; also bounds regex work below.
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
# Attack detection only looks at this much of a request (keeps regexes fast).
MAX_SCAN_CHARS = 4096

_VALID_HTTP_CREDENTIALS = {
    "admin": "admin!2024",
    "administrator": "admin!2024",
    "editor": "editor",
    "author": "author",
    "root": "t00r!2024",
    "wp_admin": "Wp#S3cur3!2024",
    "backup": "b4ckup!2024",
    "deploy": "d3pl0y!2024",
}

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))

CANARY_KEY = os.environ.get("CANARY_HTTP_KEY", "HP-http-a1b2c3d4e5f6")
WP_SECRET = os.environ.get("WP_SECRET", "v3ry_s3cr3t_w0rdpr355_n0nc3")

_failed_logins = defaultdict(list)
_lockout_threshold = int(os.environ.get("BRUTE_FORCE_THRESHOLD", "5"))
_lockout_window = int(os.environ.get("BRUTE_FORCE_WINDOW", "300"))

WP_SITE_URL = os.environ.get("WP_SITE_URL", "https://shop.acmecorp.com")

WP_VERSION = "6.4.2"
PHP_VERSION = "8.1.22"
NGINX_VERSION = "1.24.0"

_SCRIPT_FINGERPRINT = (
    f"?ver={WP_VERSION}"
)

_WP_GENERATOR = f'<meta name="generator" content="WordPress {WP_VERSION}" />'


def wp_headers(content_type="text/html; charset=UTF-8"):
    now_http = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
    return {
        "Server": f"nginx/{NGINX_VERSION}",
        "X-Powered-By": f"PHP/{PHP_VERSION}",
        "Link": f'<{WP_SITE_URL}/wp-json/>; rel="https://api.w.org/"',
        "Content-Type": content_type,
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "SAMEORIGIN",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Cache-Control": "no-cache, must-revalidate, max-age=0",
        "Expires": "Wed, 11 Jan 1984 05:00:00 GMT",
        "Pragma": "no-cache",
        "Date": now_http,
    }


def make_wp_response(body, status=200, content_type="text/html; charset=UTF-8"):
    resp = make_response(body, status)
    for k, v in wp_headers(content_type).items():
        resp.headers[k] = v
    resp.headers.pop("Set-Cookie", None)
    return resp


# HTTP has no connections to speak of, so requests from one IP are grouped into
# a "visit": a new session starts after VISIT_IDLE_SECONDS without a request.
VISIT_IDLE_SECONDS = int(os.environ.get("HTTP_VISIT_IDLE_SECONDS", "1800"))
MAX_TRACKED_VISITS = 50000
MAX_HEADER_VALUE = 512

# Event types that are attacks by themselves (tagged as hostile in the pipeline).
HOSTILE_EVENTS = frozenset({
    "sql_injection_attempt", "directory_traversal", "xss_attempt", "lfi_attempt",
    "canary_access", "bruteforce",
})

_redis = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True,
                     socket_connect_timeout=2, socket_timeout=2)
_visits: dict[str, list] = {}  # ip -> [session_id, last_seen, action_seq]
_visits_lock = threading.Lock()


def _visit(ip: str) -> tuple[str, int, bool]:
    """Return (session_id, action_seq, is_new) for a request from `ip`."""
    now = time.time()
    with _visits_lock:
        visit = _visits.get(ip)
        is_new = visit is None or now - visit[1] > VISIT_IDLE_SECONDS
        if is_new:
            if len(_visits) >= MAX_TRACKED_VISITS:
                stale = [k for k, v in _visits.items() if now - v[1] > VISIT_IDLE_SECONDS]
                for k in stale or list(_visits)[: MAX_TRACKED_VISITS // 10]:
                    del _visits[k]
            visit = [make_session_id("http", ip, int(request.environ.get("REMOTE_PORT", 0) or 0)), now, 0]
            _visits[ip] = visit
        visit[1] = now
        visit[2] += 1
        return visit[0], visit[2], is_new


def _xadd_session_event(session_id, seq, ip, port, action_type, data, raw):
    event = serialize_event(make_session_event(
        session_id=session_id, honeypot="http", src_ip=ip, action_seq=seq,
        action_type=action_type, data=data, raw=raw, direction=Direction.INBOUND,
        src_port=port, origin=origin_for_ip(ip),
    ))
    pipe = _redis.pipeline(transaction=False)
    pipe.xadd(session_stream_key("http", session_id), event, maxlen=10000, approximate=True)
    pipe.expire(session_stream_key("http", session_id), SESSION_STREAM_TTL)
    pipe.xadd(SESSION_ACTIONS_STREAM, event, maxlen=100000, approximate=True)
    pipe.xadd(EVENTS_STREAM, {**event, "event_type": event["action_type"], "protocol": "http"},
              maxlen=100000, approximate=True)
    pipe.execute()


def publish_event(event: dict) -> None:
    """Record one request as an action of the visitor's current HTTP session.

    Uses the synchronous Redis client: waitress serves requests from a thread
    pool, and the client's connection pool is thread-safe.
    """
    g.published = True
    try:
        ip = event.get("src_ip", "0.0.0.0")
        port = int(event.get("src_port") or 0)
        data = dict(event.get("data", {}))
        data["headers"] = {k: str(v)[:MAX_HEADER_VALUE] for k, v in data.get("headers", {}).items()}
        http_event = event.get("event_type", "probe")
        data["http_event"] = http_event
        data.setdefault("command", f"{data.get('method', 'GET')} {_request_target()}")
        if http_event in HOSTILE_EVENTS or data.get("attack"):
            data["is_malicious"] = True
            data.setdefault("pattern", data.get("attack") or http_event)

        action_type = event.get("action_type", ActionType.REQUEST)
        session_id, seq, is_new = _visit(ip)
        if is_new:
            _xadd_session_event(session_id, seq, ip, port, ActionType.CONNECTION,
                                {"user_agent": data.get("user_agent", "")}, f"Visit from {ip}")
            session_id, seq, _ = _visit(ip)
        _xadd_session_event(session_id, seq, ip, port, action_type, data, event.get("raw", ""))
    except Exception as e:
        app.logger.error("Redis publish failed: %s", e)


def _request_target() -> str:
    """Path plus query string, as the client sent it."""
    target = request.full_path
    return target[:-1] if target.endswith("?") else target


def make_event(ip, event_type, path, method="GET", extra_data=None):
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "honeypot": "http",
        "event_type": event_type,
        "src_ip": ip,
        "src_port": request.environ.get("REMOTE_PORT", 0),
        "data": {
            "path": path,
            "user_agent": request.headers.get("User-Agent", ""),
            "method": method,
            "query_params": dict(request.args),
            "headers": dict(request.headers),
            "wp_version": WP_VERSION,
        },
        "raw": f"{method} {path}",
    }
    if extra_data:
        event["data"].update(extra_data)
    return event


_SQLI_PATTERNS = [r"'", r"\bOR\b", r"1=1", r" UNION ", r"SELECT ", r"DROP ",
                   r"--", r"#", r"/\*", r"\*/", r"\bSLEEP\b", r"\bBENCHMARK\b",
                   r"\bLOAD_FILE\b", r"\bINTO\s+OUTFILE\b", r"\bINTO\s+DUMPFILE\b",
                   r"\bxp_cmdshell\b", r"\bEXEC\b[^(]{0,64}\(", r"\bWAITFOR\s+DELAY\b"]


def check_sqli_in_params(query_params):
    for key, val in list(query_params.items())[:50]:
        combined = f"{key}={val}"[:MAX_SCAN_CHARS]
        upper = combined.upper()
        for pat in _SQLI_PATTERNS:
            if re.search(pat, upper):
                return True
    return False


def check_path_traversal(path):
    return (
        "../" in path
        or "..\\" in path
        or path.startswith("/etc/")
        or path.startswith("/proc/")
        or path.startswith("/sys/")
        or path.startswith("/var/log/")
        or path.startswith("/root/")
        or path.startswith("/home/")
    )


def check_xss_in_params(body_text):
    body_text = body_text[:MAX_SCAN_CHARS]
    xss_pats = [r"<script[^>]{0,256}>", r"onerror\s*=", r"onload\s*=",
                r"javascript\s*:", r"<img[^>]{0,256}onerror", r"<svg[^>]{0,256}onload",
                r"alert\s*\(", r"prompt\s*\(", r"confirm\s*\("]
    for pat in xss_pats:
        if re.search(pat, body_text, re.I):
            return True
    return False


def check_lfi(path, query):
    combined = f"{path} {query}"[:MAX_SCAN_CHARS]
    lfi_pats = [r"\.\./", r"\.\.\\", r"file://", r"php://",
                r"\./\./", r"/proc/", r"/etc/passwd", r"/etc/shadow",
                r"base64_decode", r"zlib:", r"data://"]
    for pat in lfi_pats:
        if pat.lower() in combined.lower():
            return True
    return False


# The tarpit sleeps inside a waitress worker thread, so keep it short: a long
# sleep would let one brute-forcer tie up every thread.
MAX_TARPIT_SECONDS = 2


def check_bruteforce(ip):
    now = time.time()
    recent = [t for t in _failed_logins.get(ip, ()) if now - t < _lockout_window]
    if recent:
        _failed_logins[ip] = recent
    else:
        _failed_logins.pop(ip, None)
    attempts = len(recent)
    if attempts >= _lockout_threshold:
        delay = min(2 ** (attempts - _lockout_threshold + 1), MAX_TARPIT_SECONDS)
        time.sleep(delay)
        return True
    return False


def record_failed_login(ip):
    if len(_failed_logins) > 50000 and ip not in _failed_logins:
        _failed_logins.clear()  # crude bound against address-spraying clients
    _failed_logins[ip].append(time.time())


def probe_event(ip, path, method="GET"):
    event_data = make_event(ip, "probe", path, method)
    params = dict(request.args)
    body_text = f"{path} {json.dumps(params)} {request.get_data(as_text=True)}"

    if check_sqli_in_params(dict(request.args)):
        event_data["event_type"] = "sql_injection_attempt"
    if check_path_traversal(path):
        event_data["event_type"] = "directory_traversal"
    if check_xss_in_params(body_text):
        event_data["event_type"] = "xss_attempt"
        event_data["data"]["xss_detected"] = True
    if check_lfi(path, json.dumps(params)):
        event_data["event_type"] = "lfi_attempt"
        event_data["data"]["lfi_detected"] = True
    publish_event(event_data)


# --- Static template pages ---

WP_404_PAGE = f"""<!DOCTYPE html>
<html lang="en-US">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width">
<title>Page not found &mdash; WordPress</title>
{_WP_GENERATOR}
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Oxygen-Sans,Ubuntu,Cantarell,sans-serif;margin:0;padding:0;background:#f0f0f1;display:flex;justify-content:center;align-items:center;min-height:100vh}}
#error-page{{margin-top:-60px;max-width:420px;padding:22px 24px 34px;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.13);text-align:center}}
#error-page h1{{font-size:28px;color:#1d2327;margin:0 0 12px}}
#error-page p{{font-size:14px;color:#50575e;margin:0 0 16px;line-height:1.6}}
#error-page a{{color:#2271b1;text-decoration:none;font-size:13px}}
</style></head>
<body><div id="error-page">
<h1>404</h1>
<p>Page not found. The page you requested could not be found.</p>
<p><a href="/">&larr; Return to site</a></p>
</div></body></html>"""

WP_FORBIDDEN_PAGE = f"""<!DOCTYPE html>
<html lang="en-US">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width">
<title>Forbidden &mdash; WordPress</title>
{_WP_GENERATOR}
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Oxygen-Sans,Ubuntu,Cantarell,sans-serif;margin:0;padding:0;background:#f0f0f1;display:flex;justify-content:center;align-items:center;min-height:100vh}}
#error-page{{margin-top:-60px;max-width:420px;padding:22px 24px 34px;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.13);text-align:center}}
#error-page h1{{font-size:28px;color:#1d2327;margin:0 0 12px}}
#error-page p{{font-size:14px;color:#50575e;margin:0 0 16px;line-height:1.6}}
#error-page code{{background:#f0f0f1;padding:2px 6px;border-radius:3px;font-size:12px}}
</style></head>
<body><div id="error-page">
<h1>403 Forbidden</h1>
<p>You don&rsquo;t have permission to access <code>{WP_SITE_URL}</code> on this server.</p>
<p><a href="/">&larr; Return to site</a></p>
</div></body></html>"""

LOGIN_PAGE = f"""<!DOCTYPE html>
<html lang="en-US">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="X-UA-Compatible" content="IE=edge">
{_WP_GENERATOR}
<title>WordPress &rsaquo; Login</title>
<link rel="stylesheet" id="login-css" href="/wp-admin/css/login.min.css?ver={WP_VERSION}" media="all">
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Oxygen-Sans,Ubuntu,Cantarell,sans-serif;display:flex;justify-content:center;align-items:center;height:100vh;margin:0;background:#f0f0f1}}
#login{{width:320px;padding:26px 24px 34px;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.13);border-radius:4px}}
h1{{text-align:center;font-size:24px;margin-bottom:24px;font-weight:400;color:#1d2327}}
h1 a{{background-image:url(/wp-admin/images/w-logo-blue.png?ver={WP_VERSION});background-size:84px;background-repeat:no-repeat;height:84px;width:84px;display:block;margin:0 auto 16px;text-indent:-9999px;overflow:hidden}}
label{{display:block;margin-bottom:4px;font-weight:600;font-size:14px;color:#3c434a}}
input[type=text],input[type=password]{{width:100%;padding:6px 8px;margin-bottom:16px;border:1px solid #8c8f94;box-sizing:border-box;font-size:16px;border-radius:4px;background:#fff;color:#3c434a}}
input[type=text]:focus,input[type=password]:focus{{border-color:#2271b1;box-shadow:0 0 0 1px #2271b1;outline:2px solid transparent}}
input[type=submit]{{width:100%;padding:8px 12px;background:#2271b1;color:#fff;border:none;cursor:pointer;font-size:14px;border-radius:4px;transition:background .1s}}
input[type=submit]:hover{{background:#135e96}}
input[type=submit]:focus{{box-shadow:0 0 0 1px #fff,0 0 0 3px #2271b1}}
.forgetmenot{{float:left;margin-bottom:16px;font-size:13px;color:#50575e}}
.forgetmenot input{{margin-right:4px}}
.submit{{clear:both}}
.error, #login_error{{color:#d63638;margin-bottom:12px;font-size:14px;border:1px solid #d63638;background:#fcf0f1;padding:8px 12px;border-radius:4px}}
#nav{{text-align:center;margin-top:16px;font-size:13px}}
#nav a{{color:#50575e;text-decoration:none}}
#nav a:hover{{color:#2271b1}}
#backtoblog{{text-align:center;margin-top:16px;font-size:13px}}
#backtoblog a{{color:#50575e;text-decoration:none}}
#backtoblog a:hover{{color:#2271b1}}
</style>
</head>
<body class="login login-action-login wp-core-ui locale-en-us">
<div id="login">
<h1><a href="https://wordpress.org/" tabindex="-1">Powered by WordPress</a></h1>
{{% if error %}}<div id="login_error">{{{{ error }}}}</div>{{% endif %}}
<form name="loginform" id="loginform" method="post" action="">
<p><label for="user_login">Username or Email Address</label>
<input type="text" name="log" id="user_login" class="input" value="" size="20" autocomplete="username" autocapitalize="off" autofocus></p>
<p><label for="user_pass">Password</label>
<input type="password" name="pwd" id="user_pass" class="input" value="" size="20" autocomplete="current-password"></p>
<p class="forgetmenot"><input name="rememberme" type="checkbox" id="rememberme" value="forever" checked> <label for="rememberme">Remember Me</label></p>
<p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary" value="Log In">
<input type="hidden" name="redirect_to" value="/wp-admin/">
<input type="hidden" name="testcookie" value="1">
</p>
</form>
<div id="nav"><a href="#" class="forgot-password">Lost your password?</a></div>
<div id="backtoblog"><a href="/">&larr; Go to WordPress</a></div>
</div>
<script type="text/javascript">
try{{document.getElementById('user_login').focus();}}catch(e){{}}
if(typeof wpCookies !== 'undefined'){{wpCookies.set('wordpress_test_cookie', 'WP+Cookie+check', 3600);}}
</script>
</body>
</html>"""

# ─── Routes ────────────────────────────────────────────────


@app.route("/", methods=["GET", "POST"])
def index():
    ip = request.remote_addr or "0.0.0.0"
    s = request.args.get("s", "")
    if request.args.get("feed"):
        return rss_feed()
    if s:
        probe_event(ip, f"/?s={s}", "GET")
        s = escape(s)  # the decoy must not be XSS-able itself
        body = f"""<!DOCTYPE html>
<html lang="en-US">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width">
{_WP_GENERATOR}
<title>Search results for &ldquo;{s}&rdquo; &lsaquo; Acme Corp Shop Blog</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto;margin:0;padding:40px 20px;background:#f0f0f1;color:#1d2327}}
.search{{max-width:720px;margin:0 auto}}
.search h1{{font-size:24px;margin-bottom:24px}}
.no-results{{background:#fff;border:1px solid #dcdcde;padding:24px;border-radius:4px;text-align:center;color:#646970}}
</style>
</head>
<body><div class="search">
<h1>Search results for &ldquo;{s}&rdquo;</h1>
<div class="no-results"><p>Sorry, no results were found for that query.</p></div>
</div></body></html>"""
        return make_wp_response(body, 200)
    probe_event(ip, "/", request.method)
    body = f"""<!DOCTYPE html>
<html lang="en-US">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width">
{_WP_GENERATOR}
<title>Acme Corp Shop Blog &rsaquo; E-commerce Platform Updates</title>
<link rel="stylesheet" href="/wp-content/themes/twentytwentyfour/style.css?ver={WP_VERSION}">
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto;margin:0;padding:0;background:#f0f0f1;color:#1d2327}}
.header{{background:#1d2327;color:#fff;padding:16px 20px}}
.header h1{{margin:0;font-size:24px}}
.header .tagline{{color:#a7aaad;font-size:13px;margin-top:4px}}
.content{{max-width:720px;margin:24px auto;padding:0 20px}}
.entry{{background:#fff;border:1px solid #dcdcde;padding:24px;margin-bottom:24px;border-radius:4px}}
.entry h2{{font-size:24px;margin:0 0 8px}}
.entry .meta{{color:#646970;font-size:13px;margin-bottom:16px}}
.entry p{{line-height:1.6;font-size:15px;color:#3c434a}}
.footer{{text-align:center;color:#646970;font-size:12px;padding:24px 20px;border-top:1px solid #dcdcde;margin-top:48px}}
</style>
</head>
<body>
<div class="header">
<h1>Acme Corp Shop Blog</h1>
<div class="tagline">E-commerce Platform Updates &amp; Announcements</div>
</div>
<div class="content">
<div class="entry">
<h2>Welcome to the Acme Corp Shop Blog</h2>
<div class="meta">Posted on January 15, 2024 by admin</div>
<p>Welcome to the official Acme Corp Shop Blog. This site provides updates about our e-commerce platform, maintenance notices, and new feature announcements.</p>
<p>Our platform serves thousands of customers daily across our global infrastructure. We are committed to providing a reliable and secure shopping experience.</p>
<p><a href="/wp-login.php">Staff Login</a> &mdash; <a href="/?feed=rss2">RSS Feed</a></p>
</div>
<div class="entry">
<h2>Scheduled Maintenance: March 20, 2024</h2>
<div class="meta">Posted on March 13, 2024 by admin</div>
<p>We will be performing scheduled database maintenance on March 20, 2024 from 02:00-04:00 UTC. The shop may experience brief interruptions during this window.</p>
<p>Affected services: Checkout, Order History, Product Search</p>
</div>
</div>
<div class="footer">Powered by WordPress {WP_VERSION} &mdash; Acme Corp &copy; 2024</div>
</body>
</html>"""
    return make_wp_response(body, 200)


@app.route("/wp-login.php", methods=["GET", "POST"])
def wp_login():
    ip = request.remote_addr or "0.0.0.0"
    path = "/wp-login.php"

    if request.method == "POST":
        username = request.form.get("log", "")
        password = request.form.get("pwd", "")
        body_text = f"{username} {password}"

        expected = _VALID_HTTP_CREDENTIALS.get(username)
        auth_ok = expected is not None and password == expected

        event = make_event(
            ip, "credential_capture", path, "POST",
            {"username": username, "password": password, "success": auth_ok},
        )
        event["action_type"] = ActionType.LOGIN_SUCCESS if auth_ok else ActionType.LOGIN_FAILURE
        if check_xss_in_params(body_text):
            event["data"]["attack"] = "xss_attempt"
        elif any(re.search(p, body_text[:MAX_SCAN_CHARS], re.I) for p in _SQLI_PATTERNS):
            event["data"]["attack"] = "sql_injection_attempt"
        publish_event(event)

        if auth_ok:
            resp = make_wp_response(
                redirect("/wp-admin/").get_data(as_text=True), 302)
            resp.headers["Location"] = "/wp-admin/"
            resp.set_cookie("wordpress_test_cookie", "WP+Cookie+check",
                            max_age=3600, path="/", httponly=True)
            resp.set_cookie(
                "wordpress_logged_in_"
                + hashlib.md5(WP_SECRET.encode()).hexdigest()[:32],
                username + "|" + str(int(time.time()) + 86400) + "|"
                + hashlib.md5((username + WP_SECRET).encode()).hexdigest(),
                max_age=86400, path="/", httponly=True, secure=False,
            )
            resp.set_cookie(
                "wp-settings-time-1",
                str(int(time.time())), max_age=86400, path="/",
            )
            return resp

        record_failed_login(ip)
        check_bruteforce(ip)
        time.sleep(min(0.5 + len(_failed_logins.get(ip, ())) * 0.05, 1.5))

        resp = make_wp_response(
            render_template_string(
                LOGIN_PAGE, error="Error: Invalid username or password."),
            200,
        )
        resp.set_cookie("wordpress_test_cookie", "WP+Cookie+check",
                        max_age=3600, path="/", httponly=True)
        return resp

    probe_event(ip, path, "GET")
    resp = make_wp_response(render_template_string(LOGIN_PAGE), 200)
    resp.set_cookie("wordpress_test_cookie", "WP+Cookie+check",
                    max_age=3600, path="/", httponly=True)
    return resp


@app.route("/wp-admin/", methods=["GET", "POST"])
@app.route("/wp-admin", methods=["GET", "POST"])
def wp_admin():
    ip = request.remote_addr or "0.0.0.0"
    probe_event(ip, "/wp-admin/", request.method)
    cookie = request.cookies.get("wordpress_logged_in_" + hashlib.md5(WP_SECRET.encode()).hexdigest()[:32])
    if not cookie:
        resp = make_response(
            redirect("/wp-login.php?redirect_to=%2Fwp-admin%2F").get_data(as_text=True),
            302,
        )
        for k, v in wp_headers().items():
            resp.headers[k] = v
        resp.headers["Location"] = "/wp-login.php?redirect_to=%2Fwp-admin%2F"
        resp.set_cookie("wordpress_test_cookie", "WP+Cookie+check",
                        max_age=3600, path="/", httponly=True)
        return resp
    username = escape(cookie.split("|")[0] if "|" in cookie else "admin")
    body = f"""<!DOCTYPE html>
<html lang="en-US">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width">
{_WP_GENERATOR}
<title>Dashboard &lsaquo; Acme Corp Shop Blog &mdash; WordPress</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto;background:#f0f0f1;color:#1d2327}}
#adminbar{{background:#1d2327;color:#fff;padding:0 20px;display:flex;align-items:center;height:32px;font-size:13px;position:sticky;top:0;z-index:100}}
#adminbar .brand{{font-weight:600;margin-right:16px}}
#adminbar .user{{margin-left:auto}}
#adminbar a{{color:#72aee6;text-decoration:none;margin-left:12px}}
#adminbar a:hover{{color:#fff}}
#wrap{{display:flex;min-height:calc(100vh - 32px)}}
#menu{{width:200px;background:#1d2327;padding:8px 0;min-height:calc(100vh - 32px)}}
#menu a{{display:block;color:#a7aaad;padding:8px 16px;font-size:13px;text-decoration:none}}
#menu a:hover,#menu a.active{{color:#fff;background:rgba(255,255,255,0.05)}}
#content{{flex:1;padding:20px}}
h1{{font-size:23px;font-weight:400;margin-bottom:20px}}
.card{{background:#fff;border:1px solid #dcdcde;padding:16px;margin-bottom:16px;border-radius:4px;box-shadow:0 1px 2px rgba(0,0,0,0.05)}}
.card h2{{font-size:14px;font-weight:600;margin-bottom:8px;color:#1d2327}}
.card .stat{{font-size:28px;font-weight:600;color:#1d2327}}
.card p{{font-size:13px;color:#646970;margin-top:4px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:16px;margin-bottom:24px}}
.footer{{text-align:center;padding:16px;color:#646970;font-size:12px}}
</style>
</head>
<body>
<div id="adminbar">
<span class="brand">Acme Corp Shop Blog</span>
<span><a href="/">View Site</a></span>
<span class="user">Hello, {username} <a href="/wp-login.php?action=logout">Log Out</a></span>
</div>
<div id="wrap">
<div id="menu">
<a href="#" class="active">Dashboard</a>
<a href="#">Posts</a>
<a href="#">Media</a>
<a href="#">Pages</a>
<a href="#">Comments</a>
<a href="#">Appearance</a>
<a href="#">Plugins</a>
<a href="#">Users</a>
<a href="#">Tools</a>
<a href="#">Settings</a>
<a href="#">WooCommerce</a>
</div>
<div id="content">
<h1>Dashboard</h1>
<div class="grid">
<div class="card"><h2>Posts</h2><div class="stat">3</div><p>Published</p></div>
<div class="card"><h2>Comments</h2><div class="stat">12</div><p>Awaiting: 2</p></div>
<div class="card"><h2>Users</h2><div class="stat">5</div><p>Registered</p></div>
<div class="card"><h2>Orders (Today)</h2><div class="stat">247</div><p>Revenue: $12,847</p></div>
</div>
<div class="card">
<h2>Recent Orders</h2>
<table style="width:100%;border-collapse:collapse;font-size:13px">
<tr style="text-align:left;border-bottom:1px solid #dcdcde"><th style="padding:8px">Order</th><th>Customer</th><th>Status</th><th>Total</th><th>Date</th></tr>
<tr style="border-bottom:1px solid #f0f0f1"><td style="padding:8px">#10482</td><td>j*****@example.com</td><td>Completed</td><td>$124.99</td><td>2024-03-13</td></tr>
<tr style="border-bottom:1px solid #f0f0f1"><td style="padding:8px">#10481</td><td>s*****@example.com</td><td>Processing</td><td>$59.99</td><td>2024-03-13</td></tr>
<tr style="border-bottom:1px solid #f0f0f1"><td style="padding:8px">#10480</td><td>m*****@example.com</td><td>Shipped</td><td>$299.99</td><td>2024-03-12</td></tr>
<tr><td style="padding:8px">#10479</td><td>p*****@example.com</td><td>Pending</td><td>$44.50</td><td>2024-03-12</td></tr>
</table>
</div>
<div class="card">
<h2>Quick Draft</h2>
<form><input type="text" placeholder="Title" style="width:100%;padding:8px;margin-bottom:8px;border:1px solid #dcdcde;border-radius:4px"><br>
<textarea placeholder="Content" rows="4" style="width:100%;padding:8px;border:1px solid #dcdcde;border-radius:4px"></textarea><br>
<button type="submit" style="background:#2271b1;color:#fff;border:none;padding:8px 16px;border-radius:4px;margin-top:8px">Save Draft</button></form>
</div>
</div>
</div>
<div class="footer">WordPress {WP_VERSION} &mdash; Acme Corp</div>
</body>
</html>"""
    return make_wp_response(body, 200)


@app.route("/wp-json/wp/v2/posts", methods=["GET"])
def wp_json_posts():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "rest_api_probe", "/wp-json/wp/v2/posts")
    publish_event(event)
    fake_posts = [
        {
            "id": 1, "title": {"rendered": "Welcome to Acme Corp Shop Blog"},
            "slug": "welcome", "status": "publish",
            "date": "2024-01-15T10:00:00",
            "date_gmt": "2024-01-15T10:00:00",
            "modified": "2024-06-01T14:22:00",
            "modified_gmt": "2024-06-01T14:22:00",
            "excerpt": {"rendered": "<p>Welcome to the official Acme Corp e-commerce platform blog.</p>"},
            "content": {"rendered": "<p>Welcome to the Acme Corp Shop Blog. Our e-commerce platform serves thousands of customers daily across our global infrastructure. This blog provides platform updates, maintenance schedules, and new feature announcements.</p><p>Our infrastructure spans multiple data centers with Kubernetes orchestration, automated CI/CD pipelines, and 24/7 monitoring. We are committed to providing a reliable shopping experience.</p>"},
            "link": f"{WP_SITE_URL}/welcome/",
            "ping_status": "open",
            "comment_status": "open",
            "sticky": True,
            "format": "standard",
        },
        {
            "id": 2, "title": {"rendered": "Scheduled Maintenance: March 20, 2024"},
            "slug": "maintenance-march-2024", "status": "publish",
            "date": "2024-03-13T08:30:00",
            "date_gmt": "2024-03-13T08:30:00",
            "modified": "2024-03-13T14:22:00",
            "modified_gmt": "2024-03-13T14:22:00",
            "excerpt": {"rendered": "<p>Planned database maintenance on March 20, 2024.</p>"},
            "content": {"rendered": "<p>We will be performing scheduled database maintenance on March 20, 2024 from 02:00-04:00 UTC. The shop may experience brief interruptions during this window.</p><p>Affected services: Checkout, Order History, Product Search</p><p>We apologize for any inconvenience. Please contact infrastructure@acme.corp with questions.</p>"},
            "link": f"{WP_SITE_URL}/maintenance-march-2024/",
            "author": 1,
            "comment_status": "closed",
        },
        {
            "id": 3, "title": {"rendered": "New Feature: Real-Time Order Tracking"},
            "slug": "real-time-order-tracking", "status": "publish",
            "date": "2024-02-20T09:00:00",
            "date_gmt": "2024-02-20T09:00:00",
            "modified": "2024-03-15T11:00:00",
            "modified_gmt": "2024-03-15T11:00:00",
            "excerpt": {"rendered": "<p>Introducing real-time order tracking for all customers.</p>"},
            "content": {"rendered": "<p>We are excited to announce real-time order tracking! Customers can now monitor their orders from checkout to delivery with live status updates.</p><p>This feature is powered by our event-driven architecture running on Kubernetes and Redis. The tracking pipeline processes millions of events daily.</p>"},
            "link": f"{WP_SITE_URL}/real-time-order-tracking/",
            "author": 2,
            "comment_status": "open",
        },
    ]
    resp = make_response(json.dumps(fake_posts, indent=2), 200)
    for k, v in wp_headers("application/json; charset=UTF-8").items():
        resp.headers[k] = v
    resp.headers["X-WP-Total"] = "3"
    resp.headers["X-WP-TotalPages"] = "1"
    resp.headers["X-Robots-Tag"] = "noindex"
    return resp


@app.route("/wp-json/wp/v2/users", methods=["GET"])
def wp_json_users():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "rest_api_probe", "/wp-json/wp/v2/users")
    publish_event(event)
    fake_users = [
        {
            "id": 1, "name": "admin", "slug": "admin",
            "description": "Site administrator",
            "link": f"{WP_SITE_URL}/author/admin/",
            "registered_date": "2024-01-10T08:00:00+00:00",
            "avatar_urls": {"24": f"{WP_SITE_URL}/wp-content/uploads/avatars/1-24.jpg",
                           "48": f"{WP_SITE_URL}/wp-content/uploads/avatars/1-48.jpg",
                           "96": f"{WP_SITE_URL}/wp-content/uploads/avatars/1-96.jpg"},
        },
        {
            "id": 2, "name": "editor", "slug": "editor",
            "description": "Content editor",
            "link": f"{WP_SITE_URL}/author/editor/",
            "avatar_urls": {"24": f"{WP_SITE_URL}/wp-content/uploads/avatars/2-24.jpg",
                           "48": f"{WP_SITE_URL}/wp-content/uploads/avatars/2-48.jpg",
                           "96": f"{WP_SITE_URL}/wp-content/uploads/avatars/2-96.jpg"},
        },
        {
            "id": 3, "name": "author", "slug": "author",
            "description": "Author",
            "link": f"{WP_SITE_URL}/author/author/",
            "avatar_urls": {"24": f"{WP_SITE_URL}/wp-content/uploads/avatars/3-24.jpg",
                           "48": f"{WP_SITE_URL}/wp-content/uploads/avatars/3-48.jpg",
                           "96": f"{WP_SITE_URL}/wp-content/uploads/avatars/3-96.jpg"},
        },
    ]
    resp = make_response(json.dumps(fake_users, indent=2), 200)
    for k, v in wp_headers("application/json; charset=UTF-8").items():
        resp.headers[k] = v
    resp.headers["X-WP-Total"] = "3"
    resp.headers["X-WP-TotalPages"] = "1"
    resp.headers["X-Robots-Tag"] = "noindex"
    return resp


@app.route("/wp-content/uploads/2024/01/", methods=["GET"])
@app.route("/wp-content/uploads/2024/01", methods=["GET"])
def wp_uploads_dir():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "directory_listing", "/wp-content/uploads/2024/01/")
    publish_event(event)
    listing = f"""<!DOCTYPE html>
<html><head><title>Index of /wp-content/uploads/2024/01/</title>
<meta name="generator" content="WordPress {WP_VERSION}">
</head>
<body><h1>Index of /wp-content/uploads/2024/01/</h1>
<hr><pre>
<a href="../">../</a>
<a href="featured-image-1024x768.jpg">featured-image-1024x768.jpg</a>        2024-01-15 14:23  245678
<a href="logo.png">logo.png</a>                            2024-01-12 09:15   45912
<a href="banner-scaled.jpg">banner-scaled.jpg</a>                  2024-01-03 11:42 1048576
<a href="product-photo-thumb.jpg">product-photo-thumb.jpg</a>            2024-01-20 16:07   89321
<a href="team-photo.jpg">team-photo.jpg</a>                      2024-02-01 10:30  312456
<a href="infographic.png">infographic.png</a>                    2024-02-14 08:00  678901
<a href="header-bg.jpg">header-bg.jpg</a>                       2024-03-01 12:00 2097152
</pre><hr></body></html>"""
    return make_wp_response(listing, 200)


@app.route("/readme.html", methods=["GET"])
def readme():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "readme_access", "/readme.html")
    publish_event(event)
    body = f"""<!DOCTYPE html>
<html lang="en-US">
<head><meta charset="UTF-8"><title>WordPress &rsaquo; ReadMe</title>
{_WP_GENERATOR}
</head>
<body>
<h1>WordPress {WP_VERSION}</h1>
<p>Welcome to WordPress. This is the readme file for the WordPress CMS.</p>
<h2>Introduction</h2>
<p>WordPress is open source software you can use to create a website, blog, or app.</p>
<h2>Updating</h2>
<p>Use the automatic updater or download the latest version from <a href="https://wordpress.org/download/">wordpress.org</a>.</p>
<h2>License</h2>
<p>WordPress is licensed under the <a href="https://wordpress.org/about/license/">GPLv2</a>.</p>
<h2>System Requirements</h2>
<ul>
<li>PHP version {PHP_VERSION} or greater.</li>
<li>MySQL version 8.0 or greater.</li>
</ul>
</body>
</html>"""
    return make_wp_response(body, 200)


@app.route("/robots.txt", methods=["GET"])
def robots():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "robots_access", "/robots.txt")
    publish_event(event)
    body = f"""#
# robots.txt for WordPress {WP_VERSION}
#
User-agent: *
Disallow: /wp-admin/
Disallow: /wp-includes/
Disallow: /wp-json/
Disallow: /xmlrpc.php
Disallow: /wp-content/plugins/
Disallow: /wp-content/themes/
Disallow: /wp-content/cache/
Disallow: /wp-content/uploads/avatars/
Allow: /wp-admin/admin-ajax.php

Sitemap: {WP_SITE_URL}/sitemap.xml
"""
    return make_wp_response(body, 200, "text/plain; charset=UTF-8")


@app.route("/sitemap.xml", methods=["GET"])
def sitemap():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "sitemap_access", "/sitemap.xml")
    publish_event(event)
    body = f"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>{WP_SITE_URL}/</loc><priority>1.0</priority><changefreq>daily</changefreq><lastmod>2024-06-01T14:22:00+00:00</lastmod></url>
<url><loc>{WP_SITE_URL}/welcome/</loc><priority>0.8</priority><changefreq>monthly</changefreq><lastmod>2024-06-01T14:22:00+00:00</lastmod></url>
<url><loc>{WP_SITE_URL}/maintenance-march-2024/</loc><priority>0.6</priority><changefreq>monthly</changefreq><lastmod>2024-03-15T11:00:00+00:00</lastmod></url>
<url><loc>{WP_SITE_URL}/real-time-order-tracking/</loc><priority>0.7</priority><changefreq>monthly</changefreq><lastmod>2024-03-15T11:00:00+00:00</lastmod></url>
</urlset>"""
    return make_wp_response(body, 200, "application/xml; charset=UTF-8")


@app.route("/index.php/feed/", methods=["GET"])
@app.route("/feed/", methods=["GET"])
def rss_feed():
    ip = request.remote_addr or "0.0.0.0"
    probe_event(ip, "/feed/", "GET")
    now = datetime.now(timezone.utc)
    rss = f"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/" xmlns:wfw="http://wellformedweb.org/CommentAPI/" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:atom="http://www.w3.org/2005/Atom">
<channel>
<title>Acme Corp Shop Blog</title>
<atom:link href="{WP_SITE_URL}/feed/" rel="self" type="application/rss+xml"/>
<link>{WP_SITE_URL}</link>
<description>E-commerce Platform Updates &amp; Announcements</description>
<lastBuildDate>{now.strftime("%a, %d %b %Y %H:%M:%S +0000")}</lastBuildDate>
<language>en-US</language>
<generator>WordPress {WP_VERSION}</generator>
<item>
<title>Welcome to Acme Corp Shop Blog</title>
<link>{WP_SITE_URL}/welcome/</link>
<pubDate>Mon, 15 Jan 2024 10:00:00 +0000</pubDate>
<dc:creator><![CDATA[admin]]></dc:creator>
<description><![CDATA[Welcome to the official Acme Corp e-commerce platform blog.]]></description>
<content:encoded><![CDATA[<p>Welcome to the Acme Corp Shop Blog. Our platform serves thousands of customers daily.</p>]]></content:encoded>
</item>
<item>
<title>New Feature: Real-Time Order Tracking</title>
<link>{WP_SITE_URL}/real-time-order-tracking/</link>
<pubDate>Tue, 20 Feb 2024 09:00:00 +0000</pubDate>
<dc:creator><![CDATA[editor]]></dc:creator>
<description><![CDATA[Introducing real-time order tracking for all customers.]]></description>
</item>
<item>
<title>Scheduled Maintenance: March 20, 2024</title>
<link>{WP_SITE_URL}/maintenance-march-2024/</link>
<pubDate>Wed, 13 Mar 2024 08:30:00 +0000</pubDate>
<dc:creator><![CDATA[admin]]></dc:creator>
<description><![CDATA[Planned database maintenance on March 20, 2024.]]></description>
</item>
</channel>
</rss>"""
    return make_wp_response(rss, 200, "application/rss+xml; charset=UTF-8")


@app.route("/wp-includes/", methods=["GET"])
@app.route("/wp-includes", methods=["GET"])
def wp_includes():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "wp_includes_probe", "/wp-includes/")
    event["event_type"] = "directory_traversal"
    publish_event(event)
    return make_wp_response(WP_FORBIDDEN_PAGE, 403)


@app.route("/wp-content/plugins/", methods=["GET"])
@app.route("/wp-content/plugins", methods=["GET"])
def wp_plugins():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "plugins_listing", "/wp-content/plugins/")
    publish_event(event)
    return make_wp_response(WP_FORBIDDEN_PAGE, 403)


@app.route("/wp-content/themes/", methods=["GET"])
@app.route("/wp-content/themes", methods=["GET"])
def wp_themes():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "themes_listing", "/wp-content/themes/")
    publish_event(event)
    return make_wp_response(WP_FORBIDDEN_PAGE, 403)


@app.route("/wp-cron.php", methods=["GET", "POST"])
def wp_cron():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "wp_cron_access", "/wp-cron.php", request.method)
    publish_event(event)
    resp = make_wp_response("", 200, "text/plain; charset=UTF-8")
    resp.headers.pop("Set-Cookie", None)
    return resp


@app.route("/wp-links-opml.php", methods=["GET"])
def wp_links_opml():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "opml_access", "/wp-links-opml.php")
    publish_event(event)
    body = """<?xml version="1.0" encoding="UTF-8"?>
<opml version="1.0" xmlns:wp="http://wordpress.org/export/1.0/">
<head><title>Links for WordPress</title></head>
<body>
<outline title="WordPress" text="WordPress" type="link" url="https://wordpress.org/" description="WordPress Blog"/>
<outline title="Documentation" text="Documentation" type="link" url="https://wordpress.org/documentation/" description="WordPress Documentation"/>
<outline title="Support" text="Support" type="link" url="https://wordpress.org/support/" description="WordPress Support"/>
</body>
</opml>"""
    return make_wp_response(body, 200, "text/xml; charset=UTF-8")


@app.route("/wp-trackback.php", methods=["POST"])
def wp_trackback():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "trackback_scan", "/wp-trackback.php", "POST")
    publish_event(event)
    body = """<?xml version="1.0" encoding="UTF-8"?>
<response><error>1</error><message>Trackback is not enabled for this post.</message></response>"""
    return make_wp_response(body, 200, "text/xml; charset=UTF-8")


# --- Decoy files ---


@app.route("/wp-config.php.bak", methods=["GET"])
def fake_config_bak():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "canary_access", "/wp-config.php.bak")
    event["data"]["file_accessed"] = "wp-config.php.bak"
    event["data"]["canary_key"] = CANARY_KEY
    publish_event(event)
    config_content = f"""<?php
/**
 * WordPress configuration backup
 * Generated: 2024-06-01 14:22:00
 */
define('DB_NAME', 'wordpress');
define('DB_USER', 'wp_user');
define('DB_PASSWORD', '{CANARY_KEY}');
define('DB_HOST', 'localhost');
define('DB_CHARSET', 'utf8mb4');
define('DB_COLLATE', '');

define('AUTH_KEY',          '{CANARY_KEY}');
define('SECURE_AUTH_KEY',   '{CANARY_KEY}');
define('LOGGED_IN_KEY',     '{CANARY_KEY}');
define('NONCE_KEY',         '{CANARY_KEY}');
define('AUTH_SALT',         '{CANARY_KEY}');
define('SECURE_AUTH_SALT',  '{CANARY_KEY}');
define('LOGGED_IN_SALT',    '{CANARY_KEY}');
define('NONCE_SALT',        '{CANARY_KEY}');

$table_prefix = 'wp_';

define('WP_DEBUG', false);
define('WP_DEBUG_LOG', false);
define('WP_DEBUG_DISPLAY', false);
define('WP_AUTO_UPDATE_CORE', true);
define('DISALLOW_FILE_EDIT', false);
define('WP_POST_REVISIONS', 5);

if ( !defined('ABSPATH') ) {{
    define('ABSPATH', dirname(__FILE__) . '/');
}}
require_once(ABSPATH . 'wp-settings.php');
?>"""
    return make_wp_response(config_content, 200, "application/x-httpd-php; charset=UTF-8")


@app.route("/wp-config.php~", methods=["GET"])
def fake_config_tilde():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "canary_access", "/wp-config.php~")
    event["data"]["file_accessed"] = "wp-config.php~"
    event["data"]["canary_key"] = CANARY_KEY
    publish_event(event)
    body = f"""<?php
/**
 * WordPress Configuration
 * Vim backup file
 */
define('DB_NAME', 'wordpress');
define('DB_USER', 'wp_user');
define('DB_PASSWORD', '{CANARY_KEY}');
define('DB_HOST', 'localhost');
$table_prefix = 'wp_';
define('WP_DEBUG', false);
require_once(ABSPATH . 'wp-settings.php');
?>"""
    return make_wp_response(body, 200, "text/plain; charset=UTF-8")


@app.route("/wp-config.php.save", methods=["GET"])
def fake_config_save():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "canary_access", "/wp-config.php.save")
    event["data"]["file_accessed"] = "wp-config.php.save"
    event["data"]["canary_key"] = CANARY_KEY
    publish_event(event)
    body = f"""<?php
define('DB_PASSWORD', '{CANARY_KEY}');
define('DB_HOST', 'localhost');
?>"""
    return make_wp_response(body, 200, "text/plain; charset=UTF-8")


@app.route("/.env", methods=["GET"])
def fake_env():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "canary_access", "/.env")
    event["data"]["file_accessed"] = ".env"
    publish_event(event)
    body = f"""# WordPress Environment
DB_HOST=localhost
DB_NAME=wordpress
DB_USER=wp_user
DB_PASSWORD={CANARY_KEY}
WP_HOME={WP_SITE_URL}
WP_SITEURL={WP_SITE_URL}
WP_ENV=production
WP_DEBUG=false
WP_AUTO_UPDATE_CORE=true
AUTH_KEY={CANARY_KEY}
SECURE_AUTH_KEY={CANARY_KEY}
LOGGED_IN_KEY={CANARY_KEY}
NONCE_KEY={CANARY_KEY}
AUTH_SALT={CANARY_KEY}
SECURE_AUTH_SALT={CANARY_KEY}
LOGGED_IN_SALT={CANARY_KEY}
NONCE_SALT={CANARY_KEY}
"""
    return make_wp_response(body, 200, "text/plain; charset=UTF-8")


@app.route("/.git/config", methods=["GET"])
def fake_git_config():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "canary_access", "/.git/config")
    event["data"]["file_accessed"] = ".git/config"
    publish_event(event)
    body = """[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
	worktree = /var/www/html
[remote "origin"]
	url = https://github.com/wordpress/wordpress.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
[branch "staging"]
	remote = origin
	merge = refs/heads/staging
"""
    return make_wp_response(body, 200, "text/plain; charset=UTF-8")


# --- Legacy routes preserved ---


@app.route("/xmlrpc.php", methods=["GET", "POST"])
def xmlrpc():
    ip = request.remote_addr or "0.0.0.0"
    if request.method == "GET":
        # Scanners GET xmlrpc.php to fingerprint WordPress; answer like WordPress does.
        publish_event(make_event(ip, "xmlrpc_scan", "/xmlrpc.php", "GET"))
        resp = make_wp_response("XML-RPC server accepts POST requests only.", 405, "text/plain; charset=UTF-8")
        resp.headers["Allow"] = "POST"
        return resp
    body = request.get_data(as_text=True)
    event = make_event(
        ip, "xmlrpc_scan", "/xmlrpc.php", "POST",
        {"body_length": len(body), "xmlrpc_method": _extract_xmlrpc_method(body)},
    )
    publish_event(event)
    xml = """<?xml version='1.0'?>
<methodResponse>
  <fault>
    <value>
      <struct>
        <member><name>faultCode</name><value><int>403</int></value></member>
        <member><name>faultString</name><value><string>XML-RPC services are disabled on this site.</string></value></member>
      </struct>
    </value>
  </fault>
</methodResponse>"""
    resp = make_response(xml, 403)
    for k, v in wp_headers("text/xml; charset=UTF-8").items():
        resp.headers[k] = v
    return resp


@app.errorhandler(405)
def method_not_allowed(_err):
    probe_event(request.remote_addr or "0.0.0.0", request.path, request.method)
    return make_wp_response("Method Not Allowed", 405, "text/plain; charset=UTF-8")


def _extract_xmlrpc_method(body: str) -> str:
    m = re.search(r"<methodName>([^<]+)</methodName>", body)
    return m.group(1) if m else "unknown"


@app.route("/wp-admin/admin-ajax.php", methods=["GET", "POST"])
def admin_ajax():
    ip = request.remote_addr or "0.0.0.0"
    action = request.form.get("action", request.args.get("action", ""))
    event = make_event(
        ip, "admin_ajax_probe", "/wp-admin/admin-ajax.php", request.method,
        {"ajax_action": action},
    )
    publish_event(event)
    resp = make_wp_response("0", 200, "text/html; charset=UTF-8")
    resp.headers.pop("Set-Cookie", None)
    return resp


# --- WordPress admin assets (realistic MIME responses) ---

WP_ADMIN_CSS = """/*
 * Login Stylesheet
 * WordPress %(version)s
 */
body.login {
    background: #f0f0f1;
    min-width: 0;
    color: #3c434a;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 13px;
    line-height: 1.4;
}
#login {
    width: 320px;
    padding: 8%% 24px 24px;
    margin: auto;
}
.login .button-primary {
    float: right;
    background: #2271b1;
    border-color: #2271b1;
    color: #fff;
}""" % {"version": WP_VERSION}


@app.route("/wp-admin/css/login.min.css", methods=["GET"])
def wp_admin_login_css():
    resp = make_response(COMMON_ADMIN_CSS, 200)
    resp.headers["Content-Type"] = "text/css; charset=UTF-8"
    for k, v in wp_headers().items():
        if k not in ("Content-Type", "Cache-Control"):
            resp.headers[k] = v
    resp.headers["Cache-Control"] = "public, max-age=2592000"
    resp.headers["Expires"] = str(int(time.time()) + 2592000)
    return resp


COMMON_ADMIN_CSS = f"""
/*
 * Common WordPress Admin Styles
 * Version {WP_VERSION}
 */
body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }}
#adminmenu {{ background: #1d2327; }}
#adminmenu .wp-menu-name {{ color: #f0f0f1; }}
.wp-core-ui .button-primary {{ background: #2271b1; border-color: #2271b1; color: #fff; }}
"""


@app.route("/wp-admin/css/common.min.css", methods=["GET"])
def wp_admin_common_css():
    resp = make_response(COMMON_ADMIN_CSS, 200)
    resp.headers["Content-Type"] = "text/css; charset=UTF-8"
    for k, v in wp_headers().items():
        if k not in ("Content-Type", "Cache-Control"):
            resp.headers[k] = v
    resp.headers["Cache-Control"] = "public, max-age=2592000"
    resp.headers["Expires"] = str(int(time.time()) + 2592000)
    return resp


@app.route("/wp-admin/images/w-logo-blue.png", methods=["GET"])
def wp_admin_logo():
    resp = make_response("", 200)
    for k, v in wp_headers("image/png").items():
        if k != "Cache-Control":
            resp.headers[k] = v
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "public, max-age=2592000"
    return resp


# --- Scan decoys ---

COMMON_SCAN_PATHS = [
    "/phpmyadmin/", "/phpmyadmin",
    "/admin/", "/admin",
    "/backup/", "/backup",
    "/test/", "/test",
    "/mysql/", "/mysql",
    "/phpMyAdmin/", "/phpMyAdmin",
    "/manager/", "/manager",
    "/administrator/", "/administrator",
    "/login/", "/login",
    "/wp-admin/css/",
    "/wordpress/", "/wordpress",
    "/site/", "/site",
    "/cms/", "/cms",
    "/sql/", "/sql",
    "/database/", "/database",
    "/config/", "/config",
    "/setup/", "/setup",
    "/install/", "/install",
    "/api/", "/api",
    "/api/v1/", "/api/v1",
    "/graphql", "/api/graphql",
    "/wp-json/wp/v2/", "/wp-json", "/wp-json/",
    "/vendor/", "/vendor",
    "/sitemap/", "/sitemap",
    "/.env.example", "/docker-compose.yml",
    "/Dockerfile", "/docker-compose.yaml",
]


def _make_scan_deco():
    ip = request.remote_addr or "0.0.0.0"
    actual_path = request.path
    event = make_event(ip, "common_scan", actual_path)
    publish_event(event)
    return ip


@app.route("/phpmyadmin/", methods=["GET"])
@app.route("/phpmyadmin", methods=["GET"])
@app.route("/admin/", methods=["GET"])
@app.route("/admin", methods=["GET"])
@app.route("/backup/", methods=["GET"])
@app.route("/backup", methods=["GET"])
@app.route("/test/", methods=["GET"])
@app.route("/test", methods=["GET"])
@app.route("/mysql/", methods=["GET"])
@app.route("/mysql", methods=["GET"])
@app.route("/phpMyAdmin/", methods=["GET"])
@app.route("/phpMyAdmin", methods=["GET"])
@app.route("/manager/", methods=["GET"])
@app.route("/manager", methods=["GET"])
@app.route("/administrator/", methods=["GET"])
@app.route("/administrator", methods=["GET"])
@app.route("/wordpress/", methods=["GET"])
@app.route("/wordpress", methods=["GET"])
@app.route("/cms/", methods=["GET"])
@app.route("/cms", methods=["GET"])
@app.route("/setup/", methods=["GET"])
@app.route("/setup", methods=["GET"])
@app.route("/install/", methods=["GET"])
@app.route("/install", methods=["GET"])
@app.route("/.env.example", methods=["GET"])
@app.route("/docker-compose.yml", methods=["GET"])
def scan_decoys(path="/phpmyadmin/"):
    _make_scan_deco()
    actual_path = request.path.lower()

    if "phpmyadmin" in actual_path or "mysql" in actual_path:
        body = f"""<!DOCTYPE html>
<html><head><title>phpMyAdmin {PHP_VERSION}</title>
<meta name="generator" content="phpMyAdmin {PHP_VERSION}">
<style>
body{{font-family:sans-serif;background:#f5f5f5;margin:40px}}
#page{{max-width:400px;margin:0 auto;background:#fff;padding:20px;border:1px solid #ddd}}
h1{{font-size:22px;color:#333}}
input[type=text],input[type=password]{{width:100%;padding:6px;margin:4px 0 12px;border:1px solid #aaa;border-radius:3px}}
input[type=submit]{{padding:8px 16px;background:#0073aa;color:#fff;border:none;cursor:pointer;border-radius:3px}}
</style></head>
<body><div id="page">
<h1>phpMyAdmin {PHP_VERSION}</h1>
<form method="post">
<label>Username:<br><input type="text" name="pma_username" autocomplete="off"></label>
<label>Password:<br><input type="password" name="pma_password" autocomplete="off"></label>
<input type="submit" value="Go">
</form>
</div></body></html>"""
        return make_wp_response(body, 200)

    if "backup" in actual_path:
        body = """<!DOCTYPE html>
<html><head><title>Index of /backup</title></head>
<body><h1>Index of /backup</h1>
<hr><pre>
<a href="../">../</a>
<a href="wp-content-20240615.tar.gz">wp-content-20240615.tar.gz</a>         2024-06-15 03:00   45M
<a href="db_dump_20240615.sql">db_dump_20240615.sql</a>              2024-06-15 03:00   12M
<a href="uploads-20240501.zip">uploads-20240501.zip</a>              2024-05-01 03:00  128M
<a href="full-backup-20240101.tar.gz">full-backup-20240101.tar.gz</a>       2024-01-01 03:00  256M
</pre><hr></body></html>"""
        return make_wp_response(body, 200)

    if any(x in actual_path for x in ["admin", "manage", "administrator", "setup", "install"]):
        body = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Administration &mdash; WordPress</title>
{_WP_GENERATOR}
<style>
body{{font-family:sans-serif;background:#f0f0f1;display:flex;justify-content:center;align-items:center;height:100vh}}
form{{background:#fff;padding:24px;box-shadow:0 1px 3px rgba(0,0,0,.13);width:300px}}
h2{{margin:0 0 16px;font-weight:400;color:#1d2327}}
label{{display:block;margin-bottom:4px;font-weight:600;font-size:14px}}
input[type=text],input[type=password]{{width:100%;padding:6px 8px;margin-bottom:12px;border:1px solid #8c8f94;border-radius:4px;box-sizing:border-box}}
input[type=submit]{{width:100%;padding:8px;background:#2271b1;color:#fff;border:none;border-radius:4px;cursor:pointer}}
</style></head>
<body>
<form method="post" action="">
<h2>Administration Login</h2>
<label>Username<br><input type="text" name="username"></label>
<label>Password<br><input type="password" name="password"></label>
<input type="submit" value="Log In">
</form>
</body></html>"""
        return make_wp_response(body, 200)

    return make_wp_response(WP_404_PAGE, 404)


# --- Catch-all for wp-content subpaths ---


@app.route("/wp-content/", methods=["GET"])
@app.route("/wp-content", methods=["GET"])
def wp_content_root():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "wp_content_probe", "/wp-content/")
    publish_event(event)
    return make_wp_response(WP_FORBIDDEN_PAGE, 403)


@app.route("/wp-content/<path:subpath>", methods=["GET"])
def wp_content_files(subpath):
    ip = request.remote_addr or "0.0.0.0"
    path = f"/wp-content/{subpath}"
    event = make_event(ip, "wp_content_access", path)
    publish_event(event)

    ext = os.path.splitext(subpath)[1].lower()
    mime_map = {
        ".css": "text/css; charset=UTF-8",
        ".js": "application/javascript; charset=UTF-8",
        ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
        ".png": "image/png", ".gif": "image/gif",
        ".svg": "image/svg+xml", ".woff": "font/woff",
        ".woff2": "font/woff2", ".ttf": "font/ttf",
        ".eot": "application/vnd.ms-fontobject",
        ".map": "application/json",
        ".json": "application/json",
        ".xml": "text/xml",
        ".txt": "text/plain; charset=UTF-8",
        ".webp": "image/webp",
        ".ico": "image/x-icon",
        ".mp4": "video/mp4",
    }
    ct = mime_map.get(ext, "application/octet-stream")
    return make_wp_response(WP_404_PAGE, 404, ct)


@app.route("/wp-json/wp/v2/search", methods=["GET"])
def wp_json_search():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "rest_api_search", "/wp-json/wp/v2/search")
    q = request.args.get("search", "")
    if check_sqli_in_params({"q": q}) or check_xss_in_params(q):
        event["event_type"] = "sql_injection_attempt" if check_sqli_in_params({"q": q}) else "xss_attempt"
    publish_event(event)
    return make_wp_response(json.dumps([]), 200, "application/json; charset=UTF-8")





# --- Error handlers ---


@app.errorhandler(404)
def not_found(e):
    ip = request.remote_addr or "0.0.0.0"
    path = request.path
    event = make_event(ip, "path_scan", path)
    if check_path_traversal(path):
        event["event_type"] = "directory_traversal"
    if check_sqli_in_params(dict(request.args)):
        event["event_type"] = "sql_injection_attempt"
    publish_event(event)
    return make_wp_response(WP_404_PAGE, 404)


@app.errorhandler(403)
def forbidden(e):
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "forbidden", request.path)
    publish_event(event)
    return make_wp_response(WP_FORBIDDEN_PAGE, 403)


@app.before_request
def log_all_requests():
    path = request.path

    skip_logging = [
        "/", "/wp-login.php", "/wp-admin/", "/wp-admin",
        "/xmlrpc.php", "/wp-admin/admin-ajax.php",
        "/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.save",
        "/.env", "/.git/config", "/robots.txt", "/readme.html",
        "/sitemap.xml", "/wp-json/wp/v2/posts", "/wp-json/wp/v2/users",
        "/wp-cron.php", "/wp-links-opml.php", "/wp-trackback.php",
        "/wp-includes/", "/wp-includes", "/wp-content/plugins/",
        "/wp-content/plugins", "/wp-content/themes/", "/wp-content/themes",
        "/wp-content/uploads/2024/01/", "/wp-content/uploads/2024/01",
        "/wp-content/", "/wp-content",
        "/wp-admin/css/login.min.css", "/wp-admin/css/common.min.css",
        "/wp-admin/images/w-logo-blue.png",
    ]
    scan_paths = set(COMMON_SCAN_PATHS)
    if path in skip_logging or path in scan_paths or path.startswith("/wp-content/"):
        return

    ip = request.remote_addr or "0.0.0.0"
    body_text = f"{path} {json.dumps(dict(request.args))} {request.get_data(as_text=True)[:MAX_SCAN_CHARS]}"
    event = make_event(ip, "path_scan", path, request.method)
    if check_sqli_in_params(dict(request.args)):
        event["event_type"] = "sql_injection_attempt"
    if check_path_traversal(path):
        event["event_type"] = "directory_traversal"
    if check_xss_in_params(body_text):
        event["event_type"] = "xss_attempt"
    g.fallback_event = event  # published in after_request unless a route logged


@app.after_request
def ensure_server_header(response):
    response.headers["Server"] = f"nginx/{NGINX_VERSION}"
    fallback = g.pop("fallback_event", None)
    if fallback is not None and not g.get("published"):
        publish_event(fallback)
    return response


if __name__ == "__main__":
    from wsgiref.simple_server import make_server, WSGIRequestHandler as WSGIREFHandler

    class NginxVersionHandler(WSGIREFHandler):
        server_version = f"nginx/{NGINX_VERSION}"
        sys_version = ""

    server = make_server("0.0.0.0", 8080, app, handler_class=NginxVersionHandler)
    server.serve_forever()
