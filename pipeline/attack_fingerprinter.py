"""Attack Fingerprinting Engine — detects specific tools, attacks, and techniques
per honeypot type from raw event data. Runs in the enricher pipeline to set
attack_type, tool_name, confidence, and MITRE ATT&CK fields on every event."""

import re
import json
import logging

logger = logging.getLogger("pipeline.fingerprinter")

# ─── HTTP Attack Signatures ──────────────────────────────────────────

HTTP_TOOL_UA = {
    "sqlmap": re.compile(r"sqlmap|sqlmap/", re.I),
    "nmap": re.compile(r"Nmap|nmap_scan", re.I),
    "nikto": re.compile(r"nikto|Nikto", re.I),
    "gobuster": re.compile(r"gobuster|GoBuster", re.I),
    "wpscan": re.compile(r"WPScan|wpscan", re.I),
    "metasploit": re.compile(
        r"Metasploit|metasploit|Mozilla/5.0 \(compatible; MSIE|Mozilla/4.0 \(compatible; metasploit",
        re.I,
    ),
    "acunetix": re.compile(r"acunetix|Acunetix|acunetix-websecurity", re.I),
    "burpsuite": re.compile(r"BurpSuite|burpsuite|Burp-Suite", re.I),
    "dirbuster": re.compile(r"DirBuster|dirbuster", re.I),
    "hydra": re.compile(r"hydra|Hydra", re.I),
    "python_requests": re.compile(r"python-requests|Python-urllib", re.I),
    "curl": re.compile(r"^curl/", re.I),
    "masscan": re.compile(r"masscan", re.I),
    "zgrab": re.compile(r"ZGrab|zgrab", re.I),
    "chrome": re.compile(r"Chrome/\d+", re.I),
    "firefox": re.compile(r"Firefox/\d+", re.I),
}

HTTP_ATTACK_PATH = [
    (
        re.compile(r"/wp-admin|/wp-login|/wp-content|/wp-includes|/xmlrpc\.php", re.I),
        "wpscan",
        "brute_force",
    ),
    (
        re.compile(r"/admin|/administrator|/manager|/backend", re.I),
        "dirbuster",
        "directory_traversal",
    ),
    (
        re.compile(r"/phpmyadmin|/phpPgAdmin|/mysql|/pma", re.I),
        "dirbuster",
        "directory_traversal",
    ),
    (
        re.compile(r"/\.git|/\.env|/\.svn|/\.htaccess|/\.bash_history", re.I),
        "dirbuster",
        "directory_traversal",
    ),
    (re.compile(r"/cgi-bin|/cgibin", re.I), "nikto", "vulnerability_scan"),
    (
        re.compile(r"/console|/debug|/test|/api/docs|/swagger", re.I),
        "nikto",
        "vulnerability_scan",
    ),
    (
        re.compile(r"/server-status|/server-info|/phpinfo\.php", re.I),
        "nikto",
        "information_disclosure",
    ),
    (re.compile(r"/wp-json/", re.I), "wpscan", "vulnerability_scan"),
    (
        re.compile(r"/shell|/cmd|/exec|/backdoor", re.I),
        "metasploit",
        "ransomware_probe",
    ),
    (
        re.compile(r"/\.\./|/\.\?|/%2e%2e|/%00", re.I),
        "dirbuster",
        "directory_traversal",
    ),
    (
        re.compile(r"/wp-content/plugins|/wp-content/themes|/wp-content/uploads", re.I),
        "wpscan",
        "vulnerability_scan",
    ),
    (
        re.compile(r"/vendor/|/composer\.json|/package\.json", re.I),
        "nikto",
        "vulnerability_scan",
    ),
    (re.compile(r"/proxy|/squid|/cgi-proxy", re.I), "nikto", "vulnerability_scan"),
    (re.compile(r"/w00tw00t|/W00TW00T", re.I), "nikto", "port_scan"),
]

HTTP_SQLI_PATTERNS = [
    re.compile(r"(\%27)|(\')|(\-\-)|(%23)|(#)", re.I),
    re.compile(r"(union.*select)|(select.*from)|(insert.*into)|(drop.*table)", re.I),
    re.compile(r"(admin'?--)|('?or'?1'?='?1)|('?or'?1'?='?1'?--)", re.I),
    re.compile(r"(waitfor|delay|pg_sleep|sleep\(|benchmark)", re.I),
]

HTTP_XSS_PATTERNS = [
    re.compile(r"(<script)|(alert\()|(onerror=)|(onload=)|(onclick=)", re.I),
    re.compile(r"(<img)|(<svg)|(<iframe)|(<body)|(<input)", re.I),
    re.compile(r"(javascript:)|(data:)|(vbscript:)", re.I),
]

HTTP_JWT_PATTERNS = [
    re.compile(r"^eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+$", re.I),
    re.compile(r"Bearer\s+eyJ", re.I),
]

HTTP_SSRF_PATTERNS = [
    re.compile(r"(file://|gopher://|dict://|ftp://)", re.I),
    re.compile(r"(169\.254\.169\.254|metadata\.google\.internal|metadata\.amazonaws)", re.I),
    re.compile(r"(localhost|127\.0\.0\.1|0\.0\.0\.0)(:|%3a)\d{1,5}", re.I),
]

HTTP_API_ABUSE_PATTERNS = [
    re.compile(r"/(graphql|query|gql)", re.I),
    re.compile(r" introspection|__schema|__type", re.I),
    re.compile(r"Content-Type:\s*application/graphql", re.I),
    re.compile(r"/(api/v\d|v\d/api|rest/v\d).*(\*|all|bulk|mass)", re.I),
    re.compile(r"/(swagger|openapi|api-docs|api/doc|docs/)", re.I),
]

HTTP_PATH_TRAVERSAL_ENHANCED = [
    re.compile(r"(\.\.%252f|\.\.%c0%ae|\.\.%252e%252e)", re.I),
    re.compile(r"(%00|null|null|None)", re.I),
]

HTTP_LFI_PATTERNS = [
    re.compile(r"(\.\./)|(\.\.\\)|(\.\.%2f)|(\.\.%5c)", re.I),
    re.compile(r"(/etc/passwd)|(/windows/win\.ini)|(/boot\.ini)", re.I),
    re.compile(r"(file://)|(php://)|(expect://)", re.I),
    re.compile(r"(/proc/self|/proc/1/environ|/proc/net/fib)", re.I),
]

HTTP_BODY_ATTACK_PATTERNS = {
    "sql_injection": [
        re.compile(r"(union.*select)|(select.*from)|(insert.*into)|(drop.*table)", re.I),
        re.compile(r"(admin'?--)|('?or'?\s*'?\d'\s*'?='?\"?)", re.I),
        re.compile(r"(waitfor|delay|pg_sleep|sleep\(|benchmark)", re.I),
    ],
    "xss": [
        re.compile(r"(<script|</script)", re.I),
        re.compile(r"(onload=|onerror=|onclick=|onmouse)", re.I),
    ],
    "command_injection": [
        re.compile(r"(;\s*(cat|curl|wget|id|whoami|uname|nmap|nc)\s)", re.I),
        re.compile(r"(\|\s*(cat|curl|wget|bash|sh)\s)", re.I),
        re.compile(r"(`.*(cat|curl|wget|id).*`)", re.I),
        re.compile(r"(\$\(.*(cat|curl|wget|id).*\))", re.I),
    ],
    "ssrf": [
        re.compile(r"(url|uri|dest|target|file|path)\s*[=:]\s*(http|https|ftp|gopher)", re.I),
    ],
    "xxe": [
        re.compile(r"<!ENTITY|<\!DOCTYPE|<!ELEMENT", re.I),
        re.compile(r"(ENTITY\s+SYSTEM)", re.I),
    ],
}

HTTP_LFI_PATTERNS = [
    re.compile(r"(\.\./)|(\.\.\\)|(\.\.%2f)|(\.\.%5c)", re.I),
    re.compile(r"(/etc/passwd)|(/windows/win\.ini)|(/boot\.ini)", re.I),
    re.compile(r"(file://)|(php://)|(expect://)", re.I),
]

# ─── SSH Attack Signatures ───────────────────────────────────────────

SSH_CLIENT_SIGNATURES = [
    (re.compile(r"libssh", re.I), "libssh", "port_scan"),
    (re.compile(r"paramiko", re.I), "paramiko", "brute_force"),
    (re.compile(r"SSH-2\.0-PUTTY", re.I), "putty", "normal_traffic"),
    (re.compile(r"SSH-2\.0-OpenSSH_7", re.I), "openssh_legacy", "brute_force"),
    (re.compile(r"SSH-2\.0-OpenSSH_8", re.I), "openssh", "normal_traffic"),
    (re.compile(r"SSH-2\.0-OpenSSH_9", re.I), "openssh", "normal_traffic"),
    (re.compile(r"dropbear", re.I), "dropbear", "iot_scan"),
    (re.compile(r"rufus", re.I), "rufus", "brute_force"),
    (re.compile(r"cowrie", re.I), "cowrie", "honeypot_detection"),
    (re.compile(r"kex_exchange_identification", re.I), "nmap", "port_scan"),
    (re.compile(r"SSH-2\.0-1\.82", re.I), "libssh", "port_scan"),
]

SSH_COMMAND_PATTERNS = [
    (re.compile(r"(wget|curl)\s+.*http", re.I), "wget_download", "payload_delivery"),
    (
        re.compile(r"(cat|/bin/cat)\s+/etc/passwd", re.I),
        "credential_theft",
        "credential_stuffing",
    ),
    (
        re.compile(r"(cat|/bin/cat)\s+/etc/shadow", re.I),
        "credential_theft",
        "credential_stuffing",
    ),
    (
        re.compile(r"(python|perl|ruby)\s+-[ce].*(sh|bash|exec|system)", re.I),
        "code_execution",
        "ransomware_probe",
    ),
    (
        re.compile(r"wget.*\/shell|curl.*\/shell", re.I),
        "shell_download",
        "payload_delivery",
    ),
    (
        re.compile(r"chmod\s+\+x|chmod\s+777", re.I),
        "permission_escalation",
        "ransomware_probe",
    ),
    (
        re.compile(r"iptables\s+-F|iptables\s+-P", re.I),
        "firewall_tampering",
        "ransomware_probe",
    ),
    (
        re.compile(r"vssadmin|bcdedit|wmic\s+shadowcopy", re.I),
        "ransomware_probe",
        "ransomware_probe",
    ),
    (re.compile(r"nmap|masscan|zmap", re.I), "network_scanner", "port_scan"),
    (re.compile(r"sshpass|expect\s+-c\s+.*ssh", re.I), "ssh_bruteforce", "brute_force"),
    (
        re.compile(r"^whoami$|^id$|^uname\s+-a$|^hostname$", re.I),
        "recon",
        "vulnerability_scan",
    ),
    (
        re.compile(r"^ps\s+(aux|-ef)$|^top$|^w$|^who$", re.I),
        "process_enum",
        "vulnerability_scan",
    ),
    (re.compile(r"^netstat|^ss\s+|^lsof", re.I), "network_enum", "vulnerability_scan"),
    (
        re.compile(r"^ifconfig|^ip\s+addr|^ip\s+link", re.I),
        "network_enum",
        "vulnerability_scan",
    ),
    (
        re.compile(r"mysql|psql|sqlite3|redis-cli", re.I),
        "database_access",
        "data_exfiltration",
    ),
    (
        re.compile(r"^find\s+/.*\(.*perm|^find\s+/.*writable", re.I),
        "enumeration",
        "vulnerability_scan",
    ),
    (
        re.compile(r"^crontab|echo.*cron|echo.*>/etc/cron", re.I),
        "persistence",
        "ransomware_probe",
    ),
    (
        re.compile(r"(miner|mine)\s|pool\.|stratum", re.I),
        "crypto_miner",
        "ransomware_probe",
    ),
    (
        re.compile(r"docker\s+|kubectl\s+|kubelet", re.I),
        "container_escape",
        "vulnerability_scan",
    ),
]

# ─── MySQL Attack Signatures ─────────────────────────────────────────

MYSQL_SCAN_QUERIES = [
    (re.compile(r"information_schema", re.I), "sqlmap", "sql_injection"),
    (
        re.compile(r"load_file|into\s+dumpfile|into\s+outfile", re.I),
        "sqlmap",
        "data_exfiltration",
    ),
    (re.compile(r"0x[0-9a-f]{10,}", re.I), "sqlmap", "sql_injection"),
    (re.compile(r"sleep\(|benchmark\(|waitfor", re.I), "sqlmap", "sql_injection"),
    (re.compile(r"union.*select.*from", re.I), "sqlmap", "sql_injection"),
    (re.compile(r"@@version|version\(\)|@|\@\@", re.I), "sqlmap", "vulnerability_scan"),
    (
        re.compile(r"grant\s+|create\s+user|alter\s+user", re.I),
        "metasploit",
        "privilege_escalation",
    ),
    (
        re.compile(r"into\s+@|into\s+variable|bulk\s+collect", re.I),
        "sqlmap",
        "sql_injection",
    ),
    (re.compile(r"admin'|'or'1'='1|'--", re.I), "sql_injection", "sql_injection"),
]

# ─── Redis Attack Signatures ─────────────────────────────────────────

REDIS_ATTACK_COMMANDS = [
    (re.compile(r"^CONFIG\s+SET", re.I), "redis_exploit", "vulnerability_scan"),
    (re.compile(r"^SLAVEOF", re.I), "redis_exploit", "vulnerability_scan"),
    (re.compile(r"^EVAL\s+.*os\.execute", re.I), "redis_exploit", "code_execution"),
    (
        re.compile(r"^MODULE\s+LOAD|^MODULE\s+LIST", re.I),
        "redis_exploit",
        "vulnerability_scan",
    ),
    (re.compile(r"^DEBUG", re.I), "redis_exploit", "vulnerability_scan"),
    (re.compile(r"^KEYS\s+\*$|^KEYS\s+\*:", re.I), "redis_scan", "vulnerability_scan"),
    (
        re.compile(r"^FLUSHALL|^FLUSHDB|^SHUTDOWN", re.I),
        "redis_attack",
        "ransomware_probe",
    ),
    (re.compile(r"^RESTORE", re.I), "redis_exploit", "vulnerability_scan"),
    (re.compile(r"^MIGRATE", re.I), "redis_exploit", "vulnerability_scan"),
    (re.compile(r"^SCRIPT\s+", re.I), "redis_exploit", "code_execution"),
    (re.compile(r"^ACL\s+SETUSER", re.I), "redis_exploit", "privilege_escalation"),
]

# ─── Telnet Attack Signatures ────────────────────────────────────────

TELNET_IOT_PATTERNS = [
    (re.compile(r"^root$|^admin$|^default$", re.I), "iot_scan", "brute_force"),
    (
        re.compile(r"^enable$|^system$|^view$|^config$", re.I),
        "iot_exploit",
        "privilege_escalation",
    ),
    (re.compile(r"busybox|wget|tftp|ftpget", re.I), "iot_malware", "payload_delivery"),
    (
        re.compile(r"/tmp/.*\.bin|/tmp/.*\.arm|/tmp/mips", re.I),
        "iot_malware",
        "payload_delivery",
    ),
    (
        re.compile(r"cat\s+/proc/cpuinfo|cat\s+/proc/meminfo", re.I),
        "iot_recon",
        "vulnerability_scan",
    ),
    (
        re.compile(r"ps$|mount|df\s+-h|free\s+-m", re.I),
        "iot_recon",
        "vulnerability_scan",
    ),
    (re.compile(r"kill\s+-9|killall", re.I), "iot_malware", "ransomware_probe"),
    (
        re.compile(r"echo\s+.*>/proc|echo\s+.*>/sys", re.I),
        "iot_exploit",
        "privilege_escalation",
    ),
]

# ─── FTP Attack Signatures ───────────────────────────────────────────

FTP_ATTACK_PATTERNS = [
    (re.compile(r"(\.\./)|(\.\.\\)", re.I), "path_traversal", "directory_traversal"),
    (re.compile(r"admin|root|test", re.I), "brute_force", "brute_force"),
    (re.compile(r"^anonymous$", re.I), "anonymous_login", "credential_access"),
    (
        re.compile(r"RETR\s+/etc|RETR\s+/var|RETR\s+/windows", re.I),
        "path_traversal",
        "data_exfiltration",
    ),
    (re.compile(r"PORT\s+0,0,0,0|PORT\s+127,0,0,1", re.I), "ftp_scan", "port_scan"),
    (re.compile(r"RETR\s+.*passwd|RETR\s+.*shadow|RETR\s+.*credential", re.I), "credential_access", "credential_access"),
    (re.compile(r"RETR\s+.*\.sql|RETR\s+.*\.dump|RETR\s+.*\.backup", re.I), "data_exfil", "data_exfiltration"),
    (re.compile(r"RETR\s+.*\.xlsx|RETR\s+.*\.xls|RETR\s+.*\.csv|RETR\s+.*payroll", re.I), "data_exfil", "data_exfiltration"),
    (re.compile(r"STOR\s+.*\.exe|STOR\s+.*\.dll|STOR\s+.*\.bat|STOR\s+.*\.ps1", re.I), "payload_delivery", "payload_delivery"),
    (re.compile(r"STOR\s+.*\.php|STOR\s+.*\.asp|STOR\s+.*\.jsp|STOR\s+.*\.pl", re.I), "web_shell_upload", "payload_delivery"),
    (re.compile(r"RETR\s+.*\.pem|RETR\s+.*\.key|RETR\s+.*cert|RETR\s+.*\.p12", re.I), "credential_access", "credential_access"),
    (re.compile(r"CWD\s+\.\.|CWD\s+/|CWD\s+\.\./\.\.", re.I), "path_traversal", "directory_traversal"),
    (re.compile(r"USER\s+anonymous|USER\s+ftp|USER\s+guest", re.I), "anonymous_login", "credential_access"),
    (re.compile(r"ACCT\s+|SMNT\s+|ALLO\s+", re.I), "ftp_scan", "port_scan"),
]

# ─── SMB Attack Signatures ──────────────────────────────────────────

SMB_ATTACK_PATTERNS = [
    (re.compile(r"IPC\$", re.I), "enumeration", "vulnerability_scan"),
    (
        re.compile(r"ADMIN\$|C\$|D\$", re.I),
        "admin_share_access",
        "privilege_escalation",
    ),
    (
        re.compile(r"srvsvc|wkssvc|browser|netlogon", re.I),
        "enumeration",
        "vulnerability_scan",
    ),
    (
        re.compile(r"EternalBlue|MS17-010|smb_exec", re.I),
        "eternalblue",
        "ransomware_probe",
    ),
]

# ─── Generic Attack Signatures ───────────────────────────────────────

RAPID_LOGIN_THRESHOLD = 5  # events within window to flag as brute force
RAPID_LOGIN_WINDOW = 60  # seconds


def _extract_data(event: dict) -> dict:
    data = event.get("data")
    if isinstance(data, dict):
        return data
    if isinstance(data, str):
        try:
            return json.loads(data)
        except (json.JSONDecodeError, TypeError):
            pass
    return {}


def _get_ua(data: dict, raw: str = "") -> str:
    ua = data.get("user_agent", data.get("http_user_agent", ""))
    if not ua and raw and "User-Agent:" in raw:
        for line in raw.split("\\n"):
            if line.startswith("User-Agent:"):
                ua = line[12:].strip()
    return ua or ""


def _get_path(data: dict, event: dict) -> str:
    path = data.get("path", data.get("url", ""))
    if not path:
        raw = event.get("raw", "")
        m = re.search(r" (/\S*) HTTP", raw)
        if m:
            path = m.group(1)
    return path or ""


def _get_query(data: dict) -> str:
    return data.get("query", data.get("query_string", ""))


def _get_command(event: dict) -> str:
    data = _extract_data(event)
    return data.get("command", event.get("command", ""))


def _get_username(event: dict) -> str:
    data = _extract_data(event)
    return data.get("username", event.get("username", ""))


class ContextTracker:
    """Tracks recent events per IP for brute-force detection."""

    def __init__(self):
        self._login_attempts: dict[str, list[float]] = {}

    def is_brute_force(self, ip: str, timestamp: float) -> bool:
        import time

        now = time.time()
        if ip not in self._login_attempts:
            self._login_attempts[ip] = []
        self._login_attempts[ip].append(now)
        window_start = now - RAPID_LOGIN_WINDOW
        self._login_attempts[ip] = [
            t for t in self._login_attempts[ip] if t > window_start
        ]
        return len(self._login_attempts[ip]) >= RAPID_LOGIN_THRESHOLD

    def reset(self, ip: str):
        self._login_attempts.pop(ip, None)


context = ContextTracker()


def fingerprint_event(event: dict) -> dict:
    """Analyze a single event and return fingerprint data.

    Returns dict with keys:
      - attack_type: str or None
      - tool_name: str or None
      - confidence: float (0.0-1.0)
      - mitre_technique_id: str or None
      - mitre_technique_name: str or None
      - mitre_tactic: str or None
    """
    honeypot = event.get("honeypot", "")
    data = _extract_data(event)
    raw = event.get("raw", "")

    fingerprinter = _HONEYPOT_FINGERPRINTERS.get(honeypot)
    if fingerprinter:
        result = fingerprinter(event, data, raw)
    else:
        result = _fingerprint_generic(event, data, raw)

    return result


def _get_body(data: dict, raw: str = "") -> str:
    body = data.get("body", data.get("payload", ""))
    if not body and raw:
        # Extract body after headers (split on double newline)
        parts = raw.split("\\n\\n", 1)
        if len(parts) > 1:
            body = parts[1]
    return body or ""


def _fingerprint_http(event: dict, data: dict, raw: str) -> dict:
    ua = _get_ua(data, raw)
    path = _get_path(data, event)
    query = _get_query(data)
    body = _get_body(data, raw)
    combined = f"{query} {path}"
    combined_all = f"{query} {path} {body}"

    best_tool = None
    best_attack = None
    best_confidence = 0.0
    best_mitre_id = None
    best_mitre_name = None
    best_mitre_tactic = None

    # Check UA-based tool detection
    for tool_name, tool_pattern in HTTP_TOOL_UA.items():
        if tool_pattern.search(ua):
            conf = (
                0.9
                if "sqlmap" in tool_name.lower() or "nikto" in tool_name.lower()
                else 0.75
            )
            if conf > best_confidence:
                best_tool = tool_name
                best_attack = _tool_to_attack_type(tool_name)
                best_confidence = conf
                break

    # Check path-based attack detection
    for path_pattern, tool_name, attack_type in HTTP_ATTACK_PATH:
        if path_pattern.search(path):
            conf = 0.85
            if conf > best_confidence:
                best_tool = best_tool or tool_name
                best_attack = attack_type
                best_confidence = conf

    # Check SQL injection in query/path
    if best_confidence < 0.9:
        for sqli_re in HTTP_SQLI_PATTERNS:
            if sqli_re.search(combined):
                if best_confidence < 0.95:
                    best_tool = "sqlmap"
                    best_attack = "sql_injection"
                    best_confidence = 0.95
                    best_mitre_id = "T1190"
                    best_mitre_name = "SQL Injection"
                    best_mitre_tactic = "initial_access"
                break

    # Check XSS
    if best_confidence < 0.85:
        for xss_re in HTTP_XSS_PATTERNS:
            if xss_re.search(combined) or xss_re.search(body):
                best_tool = best_tool or "generic_scanner"
                best_attack = "xss"
                best_confidence = max(best_confidence, 0.8)
                best_mitre_id = "T1059.007"
                best_mitre_name = "Cross-Site Scripting"
                best_mitre_tactic = "execution"
                break

    # Check LFI
    if best_confidence < 0.85:
        for lfi_re in HTTP_LFI_PATTERNS:
            if lfi_re.search(combined):
                best_tool = best_tool or "nikto"
                best_attack = "directory_traversal"
                best_confidence = max(best_confidence, 0.85)
                best_mitre_id = "T1005"
                best_mitre_name = "Local File Inclusion"
                best_mitre_tactic = "collection"
                break

    # Check SSRF
    if best_confidence < 0.85:
        for ssrf_re in HTTP_SSRF_PATTERNS:
            if ssrf_re.search(combined) or ssrf_re.search(body):
                best_tool = best_tool or "nikto"
                best_attack = "vulnerability_scan"
                best_confidence = max(best_confidence, 0.8)
                best_mitre_id = "T1190"
                best_mitre_name = "Server-Side Request Forgery"
                best_mitre_tactic = "initial_access"
                break

    # Check GraphQL introspection / API abuse
    if best_confidence < 0.85:
        for api_re in HTTP_API_ABUSE_PATTERNS:
            if api_re.search(path) or api_re.search(body):
                best_tool = best_tool or "nikto"
                best_attack = "vulnerability_scan"
                best_confidence = max(best_confidence, 0.75)
                break

    # Check JWT token exposure
    if best_confidence < 0.5:
        for jwt_re in HTTP_JWT_PATTERNS:
            if jwt_re.search(path) or jwt_re.search(query) or jwt_re.search(body):
                best_tool = best_tool or "generic_scanner"
                best_attack = "information_disclosure"
                best_confidence = max(best_confidence, 0.6)
                best_mitre_id = "T1213"
                best_mitre_name = "Credential Disclosure"
                best_mitre_tactic = "credential_access"
                break

    # Enhanced path traversal (encoded variants)
    if best_confidence < 0.8:
        for traversal_re in HTTP_PATH_TRAVERSAL_ENHANCED:
            if traversal_re.search(path) or traversal_re.search(query):
                best_tool = best_tool or "dirbuster"
                best_attack = "directory_traversal"
                best_confidence = max(best_confidence, 0.8)
                best_mitre_id = "T1005"
                best_mitre_name = "Directory Traversal (encoded)"
                best_mitre_tactic = "collection"
                break

    # Body-based attack detection
    if best_confidence < 0.9 and body:
        for body_attack_type, body_patterns in HTTP_BODY_ATTACK_PATTERNS.items():
            for body_re in body_patterns:
                if body_re.search(body):
                    best_tool = best_tool or "metasploit"
                    best_attack = body_attack_type
                    best_confidence = max(best_confidence, 0.85)
                    break
            # If we found a match, stop checking other body categories
            # if best_attack == body_attack_type:  # simpler: just take first
            #     break

    # Check command injection across all fields
    if best_confidence < 0.85:
        for ci_re in HTTP_BODY_ATTACK_PATTERNS["command_injection"]:
            if ci_re.search(combined_all):
                best_tool = best_tool or "metasploit"
                best_attack = "code_execution"
                best_confidence = max(best_confidence, 0.85)
                best_mitre_id = "T1203"
                best_mitre_name = "Command Injection"
                best_mitre_tactic = "execution"
                break

    # Check for generic scanning (many random paths)
    if best_confidence < 0.5 and path and path != "/":
        if re.search(r"/\d{3}$|/\d{4}$", path):
            best_tool = best_tool or "dirbuster"
            best_attack = "port_scan"
            best_confidence = 0.5

    return {
        "attack_type": best_attack,
        "tool_name": best_tool,
        "confidence": best_confidence,
        "mitre_technique_id": best_mitre_id,
        "mitre_technique_name": best_mitre_name,
        "mitre_tactic": best_mitre_tactic,
    }


def _fingerprint_ssh(event: dict, data: dict, raw: str) -> dict:
    client_version = event.get("client_version", data.get("client_version", raw))
    command = _get_command(event)

    best_tool = None
    best_attack = None
    best_confidence = 0.0

    # Check client version
    for pattern, tool_name, attack_type in SSH_CLIENT_SIGNATURES:
        if isinstance(client_version, str) and pattern.search(client_version):
            best_tool = tool_name
            best_attack = attack_type
            best_confidence = 0.85
            break

    # Check for brute force (many failed logins)
    if event.get("event_type") in ("login_attempt", "cowrie.login.failed"):
        ip = event.get("src_ip", "")
        ts_str = event.get("timestamp", "")
        import time

        try:
            from datetime import datetime

            ts = (
                datetime.fromisoformat(ts_str.replace("Z", "+00:00")).timestamp()
                if ts_str
                else time.time()
            )
        except (ValueError, TypeError):
            ts = time.time()
        if context.is_brute_force(ip, ts):
            best_attack = "brute_force"
            best_confidence = max(best_confidence, 0.8)
            best_tool = best_tool or "hydra"

    # Check command patterns
    if command:
        for pattern, tool_name, attack_type in SSH_COMMAND_PATTERNS:
            if pattern.search(command):
                best_tool = best_tool or tool_name
                best_attack = attack_type
                best_confidence = max(best_confidence, 0.8)
                break

    return {
        "attack_type": best_attack,
        "tool_name": best_tool,
        "confidence": best_confidence,
        "mitre_technique_id": None,
        "mitre_technique_name": None,
        "mitre_tactic": None,
    }


def _fingerprint_mysql(event: dict, data: dict, raw: str) -> dict:
    query = _get_command(event) or data.get("query", "")
    if not query:
        query = event.get("raw", "")

    for pattern, tool_name, attack_type in MYSQL_SCAN_QUERIES:
        if isinstance(query, str) and pattern.search(query):
            return {
                "attack_type": attack_type,
                "tool_name": tool_name,
                "confidence": 0.85,
                "mitre_technique_id": "T1190"
                if attack_type == "sql_injection"
                else None,
                "mitre_technique_name": "SQL Injection"
                if attack_type == "sql_injection"
                else None,
                "mitre_tactic": "initial_access"
                if attack_type == "sql_injection"
                else None,
            }

    return {
        "attack_type": None,
        "tool_name": None,
        "confidence": 0.0,
        "mitre_technique_id": None,
        "mitre_technique_name": None,
        "mitre_tactic": None,
    }


def _fingerprint_redis(event: dict, data: dict, raw: str) -> dict:
    command = _get_command(event) or data.get("command", "")
    if not command:
        command = event.get("raw", "")

    for pattern, tool_name, attack_type in REDIS_ATTACK_COMMANDS:
        if isinstance(command, str) and pattern.search(command):
            return {
                "attack_type": attack_type,
                "tool_name": tool_name,
                "confidence": 0.9,
                "mitre_technique_id": "T1190",
                "mitre_technique_name": "Exploit Public-Facing Application",
                "mitre_tactic": "initial_access",
            }

    return {
        "attack_type": None,
        "tool_name": None,
        "confidence": 0.0,
        "mitre_technique_id": None,
        "mitre_technique_name": None,
        "mitre_tactic": None,
    }


def _fingerprint_telnet(event: dict, data: dict, raw: str) -> dict:
    command = _get_command(event)
    username = _get_username(event)

    for pattern, tool_name, attack_type in TELNET_IOT_PATTERNS:
        if isinstance(command, str) and pattern.search(command):
            return {
                "attack_type": attack_type,
                "tool_name": tool_name,
                "confidence": 0.85,
                "mitre_technique_id": "T1190"
                if attack_type == "payload_delivery"
                else None,
                "mitre_technique_name": None,
                "mitre_tactic": None,
            }

    if username in ("root", "admin", "guest", "support", "user", "ubnt", "pi"):
        return {
            "attack_type": "brute_force",
            "tool_name": "iot_scanner",
            "confidence": 0.7,
            "mitre_technique_id": None,
            "mitre_technique_name": None,
            "mitre_tactic": None,
        }

    return {
        "attack_type": None,
        "tool_name": None,
        "confidence": 0.0,
        "mitre_technique_id": None,
        "mitre_technique_name": None,
        "mitre_tactic": None,
    }


FTP_MITRE_MAP = {
    "directory_traversal": ("T1190", "Exploit Public-Facing Application", "initial_access"),
    "data_exfiltration": ("T1048", "Exfiltration Over Alternative Protocol", "exfiltration"),
    "brute_force": ("T1110", "Brute Force", "credential_access"),
    "credential_access": ("T1003", "OS Credential Dumping", "credential_access"),
    "port_scan": ("T1046", "Network Service Discovery", "discovery"),
    "payload_delivery": ("T1204.002", "User Execution: Malicious File", "execution"),
    "anonymous_login": ("T1078.001", "Default Accounts", "defense_evasion"),
}

FTP_CLIENT_SIGNATURES = [
    (re.compile(r"FileZilla", re.I), "filezilla", "normal_traffic"),
    (re.compile(r"WinSCP|winscp", re.I), "winscp", "normal_traffic"),
    (re.compile(r"FlashFXP", re.I), "flashfxp", "normal_traffic"),
    (re.compile(r"CuteFTP", re.I), "cuteftp", "normal_traffic"),
    (re.compile(r"SmartFTP", re.I), "smartftp", "normal_traffic"),
    (re.compile(r"Transmit", re.I), "transmit", "normal_traffic"),
    (re.compile(r"Cyberduck", re.I), "cyberduck", "normal_traffic"),
    (re.compile(r"WS_FTP", re.I), "ws_ftp", "normal_traffic"),
    (re.compile(r"TotalCommander|totalcmd", re.I), "total_commander", "normal_traffic"),
    (re.compile(r"lftp|LFTP", re.I), "lftp", "normal_traffic"),
    (re.compile(r"ncftp|NcFTP", re.I), "ncftp", "normal_traffic"),
    (re.compile(r"curl.*ftp", re.I), "curl", "normal_traffic"),
    (re.compile(r"wget.*ftp", re.I), "wget", "normal_traffic"),
    (re.compile(r"python.*ftplib|ftplib", re.I), "python_ftplib", "normal_traffic"),
]


def _fingerprint_ftp(event: dict, data: dict, raw: str) -> dict:
    command = _get_command(event)
    combined = f"{command} {raw}"

    for pattern, tool_name, attack_type in FTP_ATTACK_PATTERNS:
        if isinstance(combined, str) and pattern.search(combined):
            mid, mname, mtac = FTP_MITRE_MAP.get(attack_type, (None, None, None))
            return {
                "attack_type": attack_type,
                "tool_name": tool_name,
                "confidence": 0.85,
                "mitre_technique_id": mid,
                "mitre_technique_name": mname,
                "mitre_tactic": mtac,
            }

    event_type = event.get("event_type", "")
    if event_type == "login_success":
        return {
            "attack_type": "brute_force",
            "tool_name": None,
            "confidence": 0.3,
            "mitre_technique_id": "T1110",
            "mitre_technique_name": "Brute Force",
            "mitre_tactic": "credential_access",
        }

    if event_type == "login_failure":
        return {
            "attack_type": "brute_force",
            "tool_name": None,
            "confidence": 0.5,
            "mitre_technique_id": "T1110",
            "mitre_technique_name": "Brute Force",
            "mitre_tactic": "credential_access",
        }

    if event_type == "file_upload":
        return {
            "attack_type": "payload_delivery",
            "tool_name": None,
            "confidence": 0.5,
            "mitre_technique_id": "T1204.002",
            "mitre_technique_name": "User Execution: Malicious File",
            "mitre_tactic": "execution",
        }

    if event_type == "sensitive_file_download":
        return {
            "attack_type": "data_exfiltration",
            "tool_name": None,
            "confidence": 0.6,
            "mitre_technique_id": "T1048",
            "mitre_technique_name": "Exfiltration Over Alternative Protocol",
            "mitre_tactic": "exfiltration",
        }

    if event_type == "attack_detected":
        at = data.get("attack_type", "")
        if at == "data_exfiltration":
            return {
                "attack_type": "data_exfiltration",
                "tool_name": None,
                "confidence": 0.9,
                "mitre_technique_id": "T1048",
                "mitre_technique_name": "Exfiltration Over Alternative Protocol",
                "mitre_tactic": "exfiltration",
            }

    return {
        "attack_type": None,
        "tool_name": None,
        "confidence": 0.0,
        "mitre_technique_id": None,
        "mitre_technique_name": None,
        "mitre_tactic": None,
    }


def _fingerprint_smb(event: dict, data: dict, raw: str) -> dict:
    combined = f"{raw} {data.get('pipe', '')} {data.get('share', '')}"

    for pattern, tool_name, attack_type in SMB_ATTACK_PATTERNS:
        if isinstance(combined, str) and pattern.search(combined):
            return {
                "attack_type": attack_type,
                "tool_name": tool_name,
                "confidence": 0.75,
                "mitre_technique_id": "T1021.002"
                if attack_type == "privilege_escalation"
                else None,
                "mitre_technique_name": "SMB/Windows Admin Shares"
                if attack_type == "privilege_escalation"
                else None,
                "mitre_tactic": "lateral_movement",
            }

    return {
        "attack_type": None,
        "tool_name": None,
        "confidence": 0.0,
        "mitre_technique_id": None,
        "mitre_technique_name": None,
        "mitre_tactic": None,
    }


def _fingerprint_generic(event: dict, data: dict, raw: str) -> dict:
    event_type = event.get("event_type", "")

    if event_type in (
        "login_attempt",
        "login_failed",
        "login_failure",
        "cowrie.login.failed",
        "cowrie.login.success",
    ):
        return {
            "attack_type": "brute_force",
            "tool_name": None,
            "confidence": 0.5,
            "mitre_technique_id": "T1110",
            "mitre_technique_name": "Brute Force",
            "mitre_tactic": "credential_access",
        }

    if event_type in ("login_success",):
        return {
            "attack_type": "brute_force",
            "tool_name": None,
            "confidence": 0.3,
            "mitre_technique_id": "T1110",
            "mitre_technique_name": "Brute Force",
            "mitre_tactic": "credential_access",
        }

    if event_type in ("path_scan", "probe", "connection"):
        return {
            "attack_type": "port_scan",
            "tool_name": None,
            "confidence": 0.4,
            "mitre_technique_id": "T1046",
            "mitre_technique_name": "Network Service Discovery",
            "mitre_tactic": "discovery",
        }

    if event_type in ("file_upload", "sensitive_file_download"):
        return {
            "attack_type": "data_exfiltration",
            "tool_name": None,
            "confidence": 0.5,
            "mitre_technique_id": "T1048",
            "mitre_technique_name": "Exfiltration Over Alternative Protocol",
            "mitre_tactic": "exfiltration",
        }

    return {
        "attack_type": None,
        "tool_name": None,
        "confidence": 0.0,
        "mitre_technique_id": None,
        "mitre_technique_name": None,
        "mitre_tactic": None,
    }


def _tool_to_attack_type(tool_name: str) -> str:
    mapping = {
        "sqlmap": "sql_injection",
        "nmap": "port_scan",
        "nikto": "vulnerability_scan",
        "gobuster": "directory_traversal",
        "wpscan": "vulnerability_scan",
        "metasploit": "ransomware_probe",
        "acunetix": "vulnerability_scan",
        "burpsuite": "vulnerability_scan",
        "dirbuster": "directory_traversal",
        "hydra": "brute_force",
        "curl": "normal_traffic",
        "python_requests": "normal_traffic",
        "masscan": "port_scan",
        "zgrab": "port_scan",
        "chrome": "normal_traffic",
        "firefox": "normal_traffic",
        "openssh": "normal_traffic",
        "openssh_legacy": "brute_force",
        "paramiko": "brute_force",
        "libssh": "port_scan",
        "dropbear": "iot_scan",
        "putty": "normal_traffic",
    }
    return mapping.get(tool_name, "vulnerability_scan")


_HONEYPOT_FINGERPRINTERS = {
    "http": _fingerprint_http,
    "ssh": _fingerprint_ssh,
    "cowrie": _fingerprint_ssh,
    "mysql": _fingerprint_mysql,
    "redis": _fingerprint_redis,
    "telnet": _fingerprint_telnet,
    "ftp": _fingerprint_ftp,
    "smb": _fingerprint_smb,
}
