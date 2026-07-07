"""HTTP Honeypot — Realistic WordPress honeypot with deep deception layer."""

import json
import os
import hashlib
import time
from datetime import datetime
from collections import defaultdict

from flask import Flask, request, render_template_string, make_response, redirect
from session_helper import SessionEmitter, Direction

app = Flask(__name__)

_http_emitters: dict[str, SessionEmitter] = {}

_VALID_HTTP_CREDENTIALS = {
    "admin": "admin",
    "administrator": "admin123",
    "editor": "editor",
    "author": "author",
    "root": "toor",
}


def get_emitter(ip: str) -> SessionEmitter:
    if ip not in _http_emitters:
        _http_emitters[ip] = SessionEmitter(
            "http", ip, int(request.environ.get("REMOTE_PORT", 0))
        )
    return _http_emitters[ip]


REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))

CANARY_KEY = os.environ.get("CANARY_HTTP_KEY", "HP-http-a1b2c3d4e5f6")
WP_SECRET = os.environ.get("WP_SECRET", "v3ry_s3cr3t_w0rdpr355_n0nc3")

# Brute force tracking
_failed_logins = defaultdict(list)
_lockout_threshold = int(os.environ.get("BRUTE_FORCE_THRESHOLD", "5"))
_lockout_window = int(os.environ.get("BRUTE_FORCE_WINDOW", "300"))

WP_404_PAGE = """<!DOCTYPE html>
<html lang="en-US">
<head><meta charset="UTF-8"><title>Page not found &mdash; WordPress</title>
<style>
body{font-family: -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto;margin:0;padding:0;background:#f0f0f1;display:flex;justify-content:center;align-items:center;min-height:100vh}
#error-page{margin-top:-60px;max-width:420px;padding:22px 24px;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.13);text-align:center}
#error-page h1{font-size:28px;color:#1d2327;margin:0 0 12px}
#error-page p{font-size:14px;color:#50575e;margin:0 0 16px;line-height:1.6}
#error-page a{color:#2271b1;text-decoration:none}
</style></head>
<body>
<div id="error-page">
<h1>404</h1>
<p>Page not found. The page you requested could not be found.</p>
<p><a href="/">Return to site</a></p>
</div>
</body>
</html>"""

WP_FORBIDDEN_PAGE = """<!DOCTYPE html>
<html lang="en-US">
<head><meta charset="UTF-8"><title>Forbidden &mdash; WordPress</title>
<style>
body{font-family: -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto;margin:0;padding:0;background:#f0f0f1;display:flex;justify-content:center;align-items:center;min-height:100vh}
#error-page{margin-top:-60px;max-width:420px;padding:22px 24px;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.13);text-align:center}
#error-page h1{font-size:28px;color:#1d2327;margin:0 0 12px}
#error-page p{font-size:14px;color:#50575e;margin:0 0 16px;line-height:1.6}
</style></head>
<body>
<div id="error-page">
<h1>403</h1>
<p>You do not have permission to access this resource.</p>
</div>
</body>
</html>"""

LOGIN_PAGE = """<!DOCTYPE html>
<html lang="en-US">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>WordPress &rsaquo; Login</title>
<style>
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto;display:flex;justify-content:center;align-items:center;height:100vh;margin:0;background:#f0f0f1}
#login{width:320px;padding:26px 24px;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.13)}
h1{text-align:center;font-size:24px;margin-bottom:24px;font-weight:400;color:#1d2327}
label{display:block;margin-bottom:4px;font-weight:600;font-size:14px;color:#3c434a}
input[type=text],input[type=password]{width:100%;padding:6px 8px;margin-bottom:16px;border:1px solid #8c8f94;box-sizing:border-box;font-size:16px;border-radius:4px}
input[type=submit]{width:100%;padding:8px 12px;background:#2271b1;color:#fff;border:none;cursor:pointer;font-size:14px;border-radius:4px}
input[type=submit]:hover{background:#135e96}
.error{color:#d63638;margin-bottom:12px;font-size:14px;border:1px solid #d63638;background:#fcf0f1;padding:8px 12px;border-radius:4px}
#nav{text-align:center;margin-top:16px;font-size:13px}
#nav a{color:#50575e;text-decoration:none}
#nav a:hover{color:#2271b1}
#backtoblog{text-align:center;margin-top:16px;font-size:13px}
#backtoblog a{color:#50575e;text-decoration:none}
</style>
</head>
<body>
<div id="login">
<h1>WordPress</h1>
{% if error %}<div class="error">{{ error }}</div>{% endif %}
<form name="loginform" id="loginform" method="post" action="">
<p><label for="user_login">Username or Email Address</label>
<input type="text" name="log" id="user_login" class="input" value="" size="20" autocomplete="username" autofocus></p>
<p><label for="user_pass">Password</label>
<input type="password" name="pwd" id="user_pass" class="input" value="" size="20" autocomplete="current-password"></p>
<p><input type="submit" name="wp-submit" id="wp-submit" value="Log In"></p>
<input type="hidden" name="redirect_to" value="/wp-admin/">
<input type="hidden" name="testcookie" value="1">
</form>
<div id="nav"><a href="#">Lost your password?</a></div>
<div id="backtoblog"><a href="/">&larr; Go to site</a></div>
</div>
</body>
</html>"""


WP_SITE_URL = os.environ.get("WP_SITE_URL", "http://localhost:8080")


def wp_headers():
    return {
        "Server": "nginx/1.24.0",
        "X-Powered-By": "PHP/8.1.22",
        "Link": f'<{WP_SITE_URL}/wp-json/>; rel="https://api.w.org/"',
        "Content-Type": "text/html; charset=UTF-8",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "SAMEORIGIN",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Cache-Control": "no-cache, must-revalidate, max-age=0",
        "Expires": "Wed, 11 Jan 1984 05:00:00 GMT",
        "Pragma": "no-cache",
    }


def make_wp_response(body, status=200, content_type="text/html; charset=UTF-8"):
    resp = make_response(body, status)
    resp.headers["Content-Type"] = content_type
    for k, v in wp_headers().items():
        if k != "Content-Type":
            resp.headers[k] = v
    return resp


def publish_event(event: dict) -> None:
    import redis.asyncio as aioredis
    import asyncio

    try:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        r = aioredis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
        stream_event = {
            k: json.dumps(v) if isinstance(v, (dict, list)) else str(v)
            for k, v in event.items()
        }
        loop.run_until_complete(r.xadd("honeypot:events", stream_event, maxlen=100000))
        loop.close()

        # Also emit session REQUEST event
        try:
            ip = event.get("src_ip", "0.0.0.0")
            emitter = get_emitter(ip)
            emitter.reset_redis()  # Force fresh connection for this request
            loop2 = asyncio.new_event_loop()
            asyncio.set_event_loop(loop2)
            loop2.run_until_complete(
                emitter.emit_request(
                    method=event.get("data", {}).get("method", "GET"),
                    path=event.get("data", {}).get("path", "/"),
                    headers=event.get("data", {}).get("headers", {}),
                    body=event.get("data", {}).get("body", ""),
                    direction=Direction.INBOUND,
                )
            )
            loop2.close()
        except Exception as sess_err:
            app.logger.warning(f"Session emit failed: {sess_err}")
    except Exception as e:
        app.logger.error(f"Redis publish failed: {e}")


def make_event(ip, event_type, path, method="GET", extra_data=None):
    event = {
        "timestamp": datetime.utcnow().isoformat(),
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
        },
        "raw": f"{method} {path}",
    }
    if extra_data:
        event["data"].update(extra_data)
    return event


def check_sqli_in_params(query_params):
    sqli_patterns = [
        "'",
        "OR",
        "1=1",
        " UNION ",
        "SELECT ",
        "DROP ",
        "--",
        "#",
        "/*",
        "*/",
    ]
    for key, val in query_params.items():
        combined = f"{key}={val}"
        for pat in sqli_patterns:
            if pat in combined.upper():
                return True
    return False


def check_path_traversal(path):
    return (
        "../" in path
        or "..\\" in path
        or path.startswith("/etc/")
        or path.startswith("/proc/")
    )


def check_bruteforce(ip):
    now = time.time()
    _failed_logins[ip] = [t for t in _failed_logins[ip] if now - t < _lockout_window]
    attempts = len(_failed_logins[ip])
    if attempts >= _lockout_threshold:
        delay = min(2 ** (attempts - _lockout_threshold + 1), 30)
        time.sleep(delay)
        return True
    return False


def record_failed_login(ip):
    _failed_logins[ip].append(time.time())


def probe_event(ip, path):
    event = make_event(ip, "probe", path)
    if check_sqli_in_params(dict(request.args)):
        event["event_type"] = "sql_injection_attempt"
    if check_path_traversal(path):
        event["event_type"] = "directory_traversal"
    publish_event(event)


# ---------------------------------------------------------------------------
# ROUTES
# ---------------------------------------------------------------------------


@app.route("/", methods=["GET", "POST"])
def index():
    ip = request.remote_addr or "0.0.0.0"
    probe_event(ip, "/")
    resp = make_wp_response(redirect("/wp-login.php").get_data(as_text=True), 302)
    resp.headers["Location"] = "/wp-login.php"
    return resp


@app.route("/wp-login.php", methods=["GET", "POST"])
def wp_login():
    ip = request.remote_addr or "0.0.0.0"
    path = "/wp-login.php"

    if request.method == "POST":
        username = request.form.get("log", "")
        password = request.form.get("pwd", "")
        event = make_event(
            ip,
            "credential_capture",
            path,
            "POST",
            {
                "username": username,
                "password": password,
            },
        )
        sqli_keywords = ["'", "OR", "1=1", " UNION ", "SELECT ", "DROP ", "--", "#"]
        for kw in sqli_keywords:
            if kw in username.upper() or kw in password.upper():
                event["event_type"] = "sql_injection_attempt"
                break
        publish_event(event)

        expected = _VALID_HTTP_CREDENTIALS.get(username)
        auth_ok = expected is not None and password == expected

        if auth_ok:
            resp = make_wp_response(redirect("/wp-admin/").get_data(as_text=True), 302)
            resp.headers["Location"] = "/wp-admin/"
            resp.set_cookie(
                "wordpress_test_cookie", "WP+Cookie+check", max_age=3600, path="/"
            )
            resp.set_cookie(
                "wordpress_logged_in_"
                + hashlib.md5(WP_SECRET.encode()).hexdigest()[:32],
                username
                + "|"
                + str(int(time.time()) + 86400)
                + "|"
                + hashlib.md5((username + WP_SECRET).encode()).hexdigest(),
                max_age=86400,
                path="/",
                httponly=True,
            )
            return resp

        record_failed_login(ip)
        check_bruteforce(ip)
        time.sleep(0.3)

        resp = make_wp_response(
            render_template_string(LOGIN_PAGE, error="Invalid username or password."),
            200,
        )
        resp.set_cookie(
            "wordpress_test_cookie", "WP+Cookie+check", max_age=3600, path="/"
        )
        return resp

    # GET
    probe_event(ip, path)
    resp = make_wp_response(render_template_string(LOGIN_PAGE), 200)
    resp.set_cookie("wordpress_test_cookie", "WP+Cookie+check", max_age=3600, path="/")
    return resp


@app.route("/wp-admin/", methods=["GET", "POST"])
@app.route("/wp-admin", methods=["GET", "POST"])
def wp_admin():
    ip = request.remote_addr or "0.0.0.0"
    probe_event(ip, "/wp-admin/")
    resp = make_wp_response(redirect("/wp-login.php").get_data(as_text=True), 302)
    resp.headers["Location"] = "/wp-login.php?redirect_to=%2Fwp-admin%2F"
    return resp


@app.route("/wp-json/wp/v2/posts", methods=["GET"])
def wp_json_posts():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "rest_api_probe", "/wp-json/wp/v2/posts")
    publish_event(event)
    fake_posts = [
        {
            "id": 1,
            "title": {"rendered": "Hello World"},
            "slug": "hello-world",
            "status": "publish",
            "date": "2024-01-15T10:00:00",
            "excerpt": {"rendered": "Welcome to WordPress. This is your first post."},
            "link": f"{WP_SITE_URL}/hello-world/",
        },
        {
            "id": 2,
            "title": {"rendered": "Sample Page"},
            "slug": "sample-page",
            "status": "publish",
            "date": "2024-01-16T08:30:00",
            "excerpt": {"rendered": "This is a sample page."},
            "link": f"{WP_SITE_URL}/sample-page/",
        },
    ]
    resp = make_wp_response(
        json.dumps(fake_posts, indent=2), 200, "application/json; charset=UTF-8"
    )
    resp.headers["X-WP-Total"] = "2"
    resp.headers["X-WP-TotalPages"] = "1"
    return resp


@app.route("/wp-json/wp/v2/users", methods=["GET"])
def wp_json_users():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "rest_api_probe", "/wp-json/wp/v2/users")
    publish_event(event)
    fake_users = [
        {
            "id": 1,
            "name": "admin",
            "slug": "admin",
            "avatar_urls": {"48": f"{WP_SITE_URL}/wp-content/uploads/avatars/1-48.jpg"},
        },
        {
            "id": 2,
            "name": "editor",
            "slug": "editor",
            "avatar_urls": {"48": f"{WP_SITE_URL}/wp-content/uploads/avatars/2-48.jpg"},
        },
    ]
    resp = make_wp_response(
        json.dumps(fake_users, indent=2), 200, "application/json; charset=UTF-8"
    )
    resp.headers["X-WP-Total"] = "2"
    resp.headers["X-WP-TotalPages"] = "1"
    return resp


@app.route("/wp-content/uploads/2024/01/", methods=["GET"])
@app.route("/wp-content/uploads/2024/01", methods=["GET"])
def wp_uploads_dir():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "directory_listing", "/wp-content/uploads/2024/01/")
    publish_event(event)
    listing = """<!DOCTYPE html>
<html><head><title>Index of /wp-content/uploads/2024/01/</title></head>
<body><h1>Index of /wp-content/uploads/2024/01/</h1>
<hr><pre>
<a href="../">../</a>
<a href="featured-image-1024x768.jpg">featured-image-1024x768.jpg</a>        2024-01-15 14:23  245678
<a href="logo.png">logo.png</a>                            2024-01-12 09:15   45912
<a href="banner-scaled.jpg">banner-scaled.jpg</a>                  2024-01-03 11:42 1048576
<a href="product-photo-thumb.jpg">product-photo-thumb.jpg</a>            2024-01-20 16:07   89321
</pre><hr></body></html>"""
    return make_wp_response(listing, 200)


@app.route("/readme.html", methods=["GET"])
def readme():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "readme_access", "/readme.html")
    publish_event(event)
    body = """<!DOCTYPE html>
<html lang="en-US">
<head><meta charset="UTF-8"><title>WordPress &rsaquo; ReadMe</title></head>
<body>
<h1>WordPress 6.4.2</h1>
<p>Welcome to WordPress. This is the readme file for the WordPress CMS.</p>
<h2>Introduction</h2>
<p>WordPress is open source software you can use to create a website.</p>
<h2>Updating</h2>
<p>Use the automatic updater or download the latest version from <a href="https://wordpress.org/download/">wordpress.org</a>.</p>
<h2>License</h2>
<p>WordPress is licensed under the GPLv2.</p>
</body>
</html>"""
    return make_wp_response(body, 200)


@app.route("/robots.txt", methods=["GET"])
def robots():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "robots_access", "/robots.txt")
    publish_event(event)
    body = f"""User-agent: *
Disallow: /wp-admin/
Disallow: /wp-includes/
Disallow: /wp-json/
Disallow: /xmlrpc.php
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
<url><loc>{WP_SITE_URL}/</loc><priority>1.0</priority><changefreq>daily</changefreq></url>
<url><loc>{WP_SITE_URL}/hello-world/</loc><priority>0.8</priority><changefreq>monthly</changefreq></url>
<url><loc>{WP_SITE_URL}/sample-page/</loc><priority>0.6</priority><changefreq>monthly</changefreq></url>
</urlset>"""
    return make_wp_response(body, 200, "application/xml; charset=UTF-8")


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
    event = make_event(ip, "wp_cron_access", "/wp-cron.php")
    publish_event(event)
    return make_wp_response("", 200, "text/plain; charset=UTF-8")


@app.route("/wp-links-opml.php", methods=["GET"])
def wp_links_opml():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "opml_access", "/wp-links-opml.php")
    publish_event(event)
    body = """<?xml version="1.0" encoding="UTF-8"?>
<opml version="1.0">
<head><title>Links for WordPress</title></head>
<body>
<outline title="WordPress" text="WordPress" type="link" url="https://wordpress.org/" />
<outline title="Documentation" text="Documentation" type="link" url="https://wordpress.org/documentation/" />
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
define('DB_NAME', 'wordpress');
define('DB_USER', 'wp_user');
define('DB_PASSWORD', '{CANARY_KEY}');
define('DB_HOST', 'localhost');
define('DB_CHARSET', 'utf8mb4');
define('DB_COLLATE', '');
define('AUTH_KEY', '{CANARY_KEY}');
define('SECURE_AUTH_KEY', '{CANARY_KEY}');
define('LOGGED_IN_KEY', '{CANARY_KEY}');
define('NONCE_KEY', '{CANARY_KEY}');
define('AUTH_SALT', '{CANARY_KEY}');
define('SECURE_AUTH_SALT', '{CANARY_KEY}');
define('LOGGED_IN_SALT', '{CANARY_KEY}');
define('NONCE_SALT', '{CANARY_KEY}');
$table_prefix = 'wp_';
define('WP_DEBUG', false);
?>
"""
    return make_wp_response(config_content, 200, "text/plain; charset=UTF-8")


@app.route("/wp-config.php~", methods=["GET"])
def fake_config_tilde():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "canary_access", "/wp-config.php~")
    event["data"]["file_accessed"] = "wp-config.php~"
    event["data"]["canary_key"] = CANARY_KEY
    publish_event(event)
    return make_wp_response(
        f"<?php\ndefine('DB_PASSWORD', '{CANARY_KEY}');\n?>",
        200,
        "text/plain; charset=UTF-8",
    )


@app.route("/wp-config.php.save", methods=["GET"])
def fake_config_save():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "canary_access", "/wp-config.php.save")
    event["data"]["file_accessed"] = "wp-config.php.save"
    event["data"]["canary_key"] = CANARY_KEY
    publish_event(event)
    return make_wp_response(
        f"<?php\ndefine('DB_PASSWORD', '{CANARY_KEY}');\n?>",
        200,
        "text/plain; charset=UTF-8",
    )


@app.route("/.env", methods=["GET"])
def fake_env():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "canary_access", "/.env")
    event["data"]["file_accessed"] = ".env"
    publish_event(event)
    body = f"""DB_HOST=localhost
DB_NAME=wordpress
DB_USER=wp_user
DB_PASSWORD={CANARY_KEY}
WP_HOME={WP_SITE_URL}
WP_SITEURL={WP_SITE_URL}
AUTH_KEY={CANARY_KEY}
SECURE_AUTH_KEY={CANARY_KEY}
LOGGED_IN_KEY={CANARY_KEY}
NONCE_KEY={CANARY_KEY}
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
[remote "origin"]
	url = https://github.com/wordpress/wordpress.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
"""
    return make_wp_response(body, 200, "text/plain; charset=UTF-8")


# --- Legacy routes preserved ---


@app.route("/xmlrpc.php", methods=["POST"])
def xmlrpc():
    ip = request.remote_addr or "0.0.0.0"
    body = request.get_data(as_text=True)
    event = make_event(
        ip, "xmlrpc_scan", "/xmlrpc.php", "POST", {"body_length": len(body)}
    )
    publish_event(event)
    xml = "<?xml version='1.0'?><methodResponse><params><param><value><struct><member><name>faultCode</name><value><int>403</int></value></member></struct></value></param></params></methodResponse>"
    resp = make_wp_response(xml, 403, "text/xml; charset=UTF-8")
    return resp


@app.route("/wp-admin/admin-ajax.php", methods=["GET", "POST"])
def admin_ajax():
    ip = request.remote_addr or "0.0.0.0"
    event = make_event(
        ip, "admin_ajax_probe", "/wp-admin/admin-ajax.php", request.method
    )
    publish_event(event)
    resp = make_wp_response("0", 200, "text/html; charset=UTF-8")
    return resp


# --- Scan decoys ---

COMMON_SCAN_PATHS = [
    "/phpmyadmin/",
    "/phpmyadmin",
    "/admin/",
    "/admin",
    "/backup/",
    "/backup",
    "/test/",
    "/test",
    "/mysql/",
    "/mysql",
    "/phpMyAdmin/",
    "/phpMyAdmin",
    "/manager/",
    "/manager",
    "/administrator/",
    "/administrator",
    "/login/",
    "/login",
    "/wp-admin/css/",
]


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
def scan_decoys(path="/phpmyadmin/"):
    ip = request.remote_addr or "0.0.0.0"
    actual_path = request.path
    event = make_event(ip, "common_scan", actual_path)
    publish_event(event)
    if "phpmyadmin" in actual_path.lower() or "mysql" in actual_path.lower():
        body = """<!DOCTYPE html>
<html><head><title>phpMyAdmin</title></head>
<body><h1>Welcome to phpMyAdmin</h1>
<form method="post" action="">
<label>Username: <input type="text" name="pma_username"></label>
<label>Password: <input type="password" name="pma_password"></label>
<input type="submit" value="Go">
</form></body></html>"""
        return make_wp_response(body, 200)
    if "backup" in actual_path.lower():
        body = """Index of /backup
<hr><pre>
<a href="../">../</a>
<a href="wp-content.tar.gz">wp-content.tar.gz</a>         2024-06-15 03:00  45M
<a href="db_dump.sql">db_dump.sql</a>               2024-06-15 03:00  12M
</pre><hr>"""
        return make_wp_response(body, 200, "text/html; charset=UTF-8")
    if (
        "admin" in actual_path.lower()
        or "manage" in actual_path.lower()
        or "administrator" in actual_path.lower()
    ):
        body = """<!DOCTYPE html>
<html><head><title>Login</title></head>
<body><form method="post"><input name="user"><input name="pass" type="password"><input type="submit"></form></body></html>"""
        return make_wp_response(body, 200)
    return make_wp_response(WP_404_PAGE, 404)


# --- Catch-all for wp-content subpaths (simulate real WP) ---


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
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".png": "image/png",
        ".gif": "image/gif",
        ".svg": "image/svg+xml",
        ".woff": "font/woff",
        ".woff2": "font/woff2",
    }
    ct = mime_map.get(ext, "application/octet-stream")
    return make_wp_response(WP_404_PAGE, 404, ct)


# --- Error handlers ---


@app.errorhandler(404)
def not_found(e):
    ip = request.remote_addr or "0.0.0.0"
    path = request.path
    event = make_event(ip, "path_scan", path)
    if check_path_traversal(path):
        event["event_type"] = "directory_traversal"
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

    # Skip routes that have their own logging to avoid double logging
    skip_logging = [
        "/",
        "/wp-login.php",
        "/wp-admin/",
        "/wp-admin",
        "/xmlrpc.php",
        "/wp-admin/admin-ajax.php",
        "/wp-config.php.bak",
        "/wp-config.php~",
        "/wp-config.php.save",
        "/.env",
        "/.git/config",
        "/robots.txt",
        "/readme.html",
        "/sitemap.xml",
        "/wp-json/wp/v2/posts",
        "/wp-json/wp/v2/users",
        "/wp-cron.php",
        "/wp-links-opml.php",
        "/wp-trackback.php",
        "/wp-includes/",
        "/wp-includes",
        "/wp-content/plugins/",
        "/wp-content/plugins",
        "/wp-content/themes/",
        "/wp-content/themes",
        "/wp-content/uploads/2024/01/",
        "/wp-content/uploads/2024/01",
        "/wp-content/",
        "/wp-content",
        "/phpmyadmin/",
        "/phpmyadmin",
        "/admin/",
        "/admin",
        "/backup/",
        "/backup",
        "/test/",
        "/test",
        "/mysql/",
        "/mysql",
        "/phpMyAdmin/",
        "/phpMyAdmin",
        "/manager/",
        "/manager",
        "/administrator/",
        "/administrator",
    ]

    if path in skip_logging or path.startswith("/wp-content/"):
        return

    ip = request.remote_addr or "0.0.0.0"
    event = make_event(ip, "path_scan", path)
    if check_sqli_in_params(dict(request.args)):
        event["event_type"] = "sql_injection_attempt"
    if check_path_traversal(path):
        event["event_type"] = "directory_traversal"
    publish_event(event)


@app.after_request
def ensure_server_header(response):
    response.headers["Server"] = "nginx/1.24.0"
    return response


if __name__ == "__main__":
    from wsgiref.simple_server import make_server, WSGIRequestHandler as WSGIREFHandler

    class NginxVersionHandler(WSGIREFHandler):
        server_version = "nginx/1.24.0"
        sys_version = ""

    server = make_server("0.0.0.0", 8080, app, handler_class=NginxVersionHandler)
    server.serve_forever()
