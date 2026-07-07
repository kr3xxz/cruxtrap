from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from intelligence.core.base import IntentPredictor
from intelligence.core.config import IntelligenceConfig
from intelligence.core.types import AttackIntent, IntentPrediction


class ToolFingerprint:
    def __init__(
        self, name: str, patterns: List[str], intent: AttackIntent, confidence: float
    ) -> None:
        self.name = name
        self.patterns = [re.compile(p, re.IGNORECASE) for p in patterns]
        self.intent = intent
        self.confidence = confidence


TOOL_FINGERPRINTS: List[ToolFingerprint] = [
    ToolFingerprint(
        "Mimikatz",
        [r"mimikatz", r"sekurlsa", r"kerberos::", r"lsadump::"],
        AttackIntent.CREDENTIAL_HARVESTING,
        1.0,
    ),
    ToolFingerprint(
        "CrackMapExec",
        [r"crackmapexec", r"cme\b", r"netexec"],
        AttackIntent.LATERAL_MOVEMENT,
        0.95,
    ),
    ToolFingerprint(
        "Impacket",
        [r"impacket", r"secretsdump", r"wmiexec", r"psexec\.py", r"smbexec\.py"],
        AttackIntent.LATERAL_MOVEMENT,
        0.95,
    ),
    ToolFingerprint(
        "Metasploit",
        [r"msfconsole", r"msfvenom", r"meterpreter", r"exploit/multi"],
        AttackIntent.INITIAL_ACCESS_BROKER,
        1.0,
    ),
    ToolFingerprint(
        "Cobalt Strike",
        [r"cobalt.?strike", r"beacon\.(exe|dll)", r"artifact\.exe"],
        AttackIntent.INITIAL_ACCESS_BROKER,
        1.0,
    ),
    ToolFingerprint(
        "Empire",
        [r"powershell.?empire", r"psempire", r"stager\.ps1"],
        AttackIntent.INITIAL_ACCESS_BROKER,
        0.95,
    ),
    ToolFingerprint(
        "XMRig",
        [r"xmrig", r"\.\/xmrig", r"config\.json.*pool"],
        AttackIntent.CRYPTOMINING,
        1.0,
    ),
    ToolFingerprint(
        "LockBit", [r"lockbit", r"lockbit\.(exe|dll)"], AttackIntent.RANSOMWARE, 1.0
    ),
    ToolFingerprint(
        "CryptoLocker",
        [r"cryptolocker", r"cryptowall", r"teslacrypt"],
        AttackIntent.RANSOMWARE,
        1.0,
    ),
    ToolFingerprint(
        "Mirai", [r"mirai", r"bot\.mirai", r"scanner\.c"], AttackIntent.BOTNET, 1.0
    ),
    ToolFingerprint(
        "Chisel",
        [r"chisel (client|server)", r"chisel\.exe"],
        AttackIntent.LATERAL_MOVEMENT,
        0.9,
    ),
    ToolFingerprint(
        "BloodHound",
        [r"bloodhound", r"sharphound", r"neo4j"],
        AttackIntent.CREDENTIAL_HARVESTING,
        0.9,
    ),
    ToolFingerprint(
        "Hydra",
        [r"hydra -l", r"hydra -L", r"hydra.*ssh", r"hydra.*rdp"],
        AttackIntent.INITIAL_ACCESS_BROKER,
        0.9,
    ),
    ToolFingerprint(
        "SQLMap", [r"sqlmap", r"sqlmap\.py"], AttackIntent.INITIAL_ACCESS_BROKER, 0.9
    ),
    ToolFingerprint(
        "Nmap",
        [r"nmap -sV", r"nmap -sC", r"nmap -A", r"nmap -O", r"nmap -p"],
        AttackIntent.RECONNAISSANCE,
        0.85,
    ),
    ToolFingerprint(
        "Masscan",
        [r"masscan", r"masscan\.(exe|bin)"],
        AttackIntent.RECONNAISSANCE,
        0.85,
    ),
    ToolFingerprint(
        "Keylogger",
        [r"keylogger\.(py|exe)", r"logkeys", r"Get-Keystrokes", r"KeyLogger"],
        AttackIntent.CREDENTIAL_HARVESTING,
        1.0,
    ),
    ToolFingerprint(
        "PsExec",
        [r"psexec", r"psexec\.exe", r"psexec\.py"],
        AttackIntent.LATERAL_MOVEMENT,
        0.9,
    ),
    ToolFingerprint(
        "WinRM",
        [r"winrm", r"invoke-command", r"Enter-PSSession"],
        AttackIntent.LATERAL_MOVEMENT,
        0.85,
    ),
    ToolFingerprint(
        "WMI",
        [r"wmic /node:", r"wmic /user:", r"wmic process call"],
        AttackIntent.LATERAL_MOVEMENT,
        0.8,
    ),
    ToolFingerprint(
        "CronWorm",
        [r"cron\.\d+\.pl", r"perl.*cron", r"cron\.(php|py)"],
        AttackIntent.PERSISTENCE,
        0.85,
    ),
]

SIGNATURE_DATABASE: Dict[AttackIntent, List[Dict[str, Any]]] = {
    AttackIntent.CRYPTOMINING: [
        {
            "p": [
                r"\b(stratum[+:]?tcp|stratum1|stratum2)\b",
                r"pool\.(mine|monero|eth|nicehash|hashrate)",
                r"mine\.(monero|xmr|ethereum)",
                r"pool\.supportxmr",
                r"pool\.minexmr",
            ],
            "w": 1.0,
            "f": "command",
            "d": "Mining pool connection",
        },
        {
            "p": [
                r"\b(xmrig|minerd|cpuminer|ccminer|nanominer|ethminer|claymore|ewbf|sgminer|bfgminer|cgminer)\b"
            ],
            "w": 1.0,
            "f": "command",
            "d": "Cryptominer binary",
        },
        {
            "p": [
                r"\./(xmrig|minerd|ccminer|ethminer|cpuminer)",
                r"\/tmp\/(xmrig|miner)",
            ],
            "w": 1.0,
            "f": "command",
            "d": "Cryptominer execution",
        },
        {
            "p": [
                r"wget.*(xmrig|miner|ccminer|ethminer|cpuminer)\.(tar\.gz|zip)",
                r"curl.*(xmrig|miner)\.(tar\.gz|zip)",
            ],
            "w": 0.95,
            "f": "command",
            "d": "Miner download",
        },
        {
            "p": [
                r"(cryptonight|randomx|cryptonight-lite|cryptonight-heavy|ethash|equihash|kawpow)",
                r"\b(hashrate|kh/s|mh/s)\b",
                r"--donate-level",
                r"--coin\s+(monero|ethereum)",
            ],
            "w": 0.8,
            "f": "command",
            "d": "Mining algorithm configuration",
        },
        {
            "p": [
                r"cpulimit.*minerd",
                r"nice.*(xmrig|minerd)",
                r"screen.*(xmrig|minerd|miner)",
                r"tmux.*(xmrig|minerd)",
            ],
            "w": 0.7,
            "f": "command",
            "d": "Miner process hiding",
        },
        {
            "p": [
                r"wallet",
                r"worker.*name",
                r"\"pool\"",
                r"\"url\".*stratum",
                r"coin\b",
            ],
            "w": 0.3,
            "f": "command",
            "d": "Mining configuration artifact",
        },
        {
            "p": [r"(xmrig|miner|ccminer)\.(json|conf|cfg)"],
            "w": 0.9,
            "f": "filename",
            "d": "Miner configuration file",
        },
    ],
    AttackIntent.RANSOMWARE: [
        {
            "p": [
                r"\b(vssadmin|diskshadow)\s+(delete|resize).*(shadows|shadowcopy)",
                r"wbadmin\s+delete",
                r"bcdedit\s+/set\s+.*bootstatuspolicy",
                r"wevtutil\s+(cl|clear-log)",
                r"wmic\s+shadowcopy\s+delete",
            ],
            "w": 1.0,
            "f": "command",
            "d": "Volume shadow copy deletion — ransomware hallmark",
        },
        {
            "p": [
                r"\b(cipher\.exe)\s+/(e|w)",
                r"\bgpg\b.*--symmetric",
                r"\bgpg\b.*--encrypt",
                r"openssl\s+enc\s+-aes",
                r"openssl\s+enc\s+-des3",
            ],
            "w": 0.85,
            "f": "command",
            "d": "File encryption with system tools",
        },
        {
            "p": [
                r"rename\s+.*\.(encrypt|locked|crypt|onion|enc)",
                r"ren\s+.*\.(encrypt|locked|crypt|onion|enc)",
            ],
            "w": 0.9,
            "f": "command",
            "d": "File rename to encrypted extension",
        },
        {
            "p": [
                r"\b(lockbit|revil|blackcat|blackmatter|conti|ryuk|sodinokibi|darkside|babuk|hive|royal|ako)",
                r"\b(phobos|dharma|crysis|stop|djvu|gandcrab|cerber|spora|wallet|petya|notpetya|badrabbit)\b",
            ],
            "w": 1.0,
            "f": "command",
            "d": "Known ransomware family name",
        },
        {
            "p": [
                r"\b(tor2web|onion\.(link|site|city)|\.onion$)",
                r"bitcoin:\s*[13][a-km-zA-HJ-NP-Z0-9]{26,33}",
                r"how\s+to\s+(decrypt|recover).*(file|data)",
                r"ransom.*(note|readme)",
            ],
            "w": 0.85,
            "f": "url",
            "d": "Ransom payment/communication channel",
        },
        {
            "p": [
                r"\b(takeown|icacls)\s+.*\/grant",
                r"attrib\s+-r\s+.*\/s",
                r"chmod\s+(000|444|555|777)\s+.*-R",
            ],
            "w": 0.5,
            "f": "command",
            "d": "File permission manipulation",
        },
        {
            "p": [r"\b(encrypt|decrypt|ransomware|cryptolocker)\b"],
            "w": 0.6,
            "f": "filename",
            "d": "Ransomware-associated filename",
        },
        {
            "p": [r"schtasks.*\/create.*\/tr.*(encrypt|ransom|bitcoin)"],
            "w": 0.9,
            "f": "command",
            "d": "Scheduled ransomware execution",
        },
    ],
    AttackIntent.BOTNET: [
        {
            "p": [
                r"\b(irc\.[a-z]|\.irc\.(net|com|org))",
                r"join\s+#",
                r"nick\s+\w+[0-9]{4,}",
                r"USER\s+\w+\s+\w+\s+\w+\s+:\w+",
                r"PASS\s+\w+\s+nickserv",
            ],
            "w": 0.85,
            "f": "command",
            "d": "IRC bot communication",
        },
        {
            "p": [
                r"\b(ddos|flood|udpflood|synflood|slowloris|hping3|goldeneye)",
                r"\b(mirai|bashlite|gafgyt|qbot|trickbot)\b",
            ],
            "w": 1.0,
            "f": "command",
            "d": "DDoS/botnet framework",
        },
        {
            "p": [
                r"\b(beacon|beacon\.exe|beacon\.dll)",
                r"\b(c2|c&c|command.?control)\b",
                r"\b(sendudp|sendtcp|sendhttp)\b",
            ],
            "w": 0.95,
            "f": "command",
            "d": "C2 beacon indicator",
        },
        {
            "p": [
                r"\b(system\.net\.sockets|httpclient\.post|webclient\.download)",
                r"start-bitstransfer",
                r"bitsadmin\s+/transfer",
            ],
            "w": 0.7,
            "f": "command",
            "d": "C2 communication via system APIs",
        },
        {
            "p": [r"\b(autorun|startup\.(vbs|ps1|bat|exe))", r"run\.d\/S"],
            "w": 0.5,
            "f": "filename",
            "d": "Botnet autorun persistence",
        },
        {
            "p": [r"scan.*(port|network|subnet)", r"port.*scan", r"masscan.*--rate"],
            "w": 0.4,
            "f": "command",
            "d": "Botnet propagation scanning",
        },
        {
            "p": [r"\b(socat|ncat)\s.*(exec|system)", r"powercat\b"],
            "w": 0.7,
            "f": "command",
            "d": "Botnet relay/proxy setup",
        },
    ],
    AttackIntent.INITIAL_ACCESS_BROKER: [
        {
            "p": [
                r"\b(CVE-\d{4}-\d{4,})\b",
                r"\b(exploit|exploitation)\b",
                r"\b(rce|remote.?code.?exec(ution)?)\b",
                r"\b(shellshock|heartbleed|eternalblue|bluekeep)\b",
                r"\b(log4j|log4shell|log4j-shell)\b",
                r"\b(dirtypipe|dirtycow|pwnkit)\b",
            ],
            "w": 1.0,
            "f": "command",
            "d": "Known CVE/exploit reference",
        },
        {
            "p": [
                r"\b(msfconsole|msfvenom|meterpreter|msf6|msf5)\b",
                r"\b(exploit/multi|exploit/linux|exploit/windows)",
            ],
            "w": 1.0,
            "f": "command",
            "d": "Metasploit framework usage",
        },
        {
            "p": [
                r"\b(sqlmap|sqlninja|havij|pangolin)\b",
                r"sql.*inject(ion)?",
                r"(\%27|%22|--\s|UNION.*SELECT)",
            ],
            "w": 0.95,
            "f": "command",
            "d": "SQL injection tool/pattern",
        },
        {
            "p": [r"\b(nikto|wpscan|joomscan|droopescan)\b"],
            "w": 0.9,
            "f": "command",
            "d": "Web application scanner",
        },
        {
            "p": [
                r"\b(gobuster|dirb|dirbuster|ffuf|wfuzz)\b",
                r"\b(wordlist|lfi|rfi|path.*traversal)\b",
            ],
            "w": 0.85,
            "f": "command",
            "d": "Web content discovery/brute forcing",
        },
        {
            "p": [
                r"\b(hydra|medusa|ncrack|crowbar|thc-pptp-bruter)\b",
                r"password.*spray(ing)?",
                r"brute.?force",
            ],
            "w": 0.9,
            "f": "command",
            "d": "Credential brute forcing tool",
        },
        {
            "p": [r"\b(nmap|masscan|zmap|unicornscan)\s+(-sS|-sT|-sV|-O|-A)"],
            "w": 0.8,
            "f": "command",
            "d": "Network/service discovery scanning",
        },
        {
            "p": [r"\b(shodan|fofa|censys|zoomeye)\b"],
            "w": 0.7,
            "f": "command",
            "d": "Internet-wide scanning platform",
        },
        {
            "p": [
                r"\b(access|shell|foothold)\s+(sell|sold|broker|price)",
                r"\b(price|USD|\\$)\s*(access|shell|rce)",
            ],
            "w": 0.95,
            "f": "raw",
            "d": "Access broker terminology",
        },
        {
            "p": [r"\b(cobalt.?strike|beacon\.exe|cobaltstrike)\b"],
            "w": 1.0,
            "f": "command",
            "d": "Cobalt Strike — IAB tooling",
        },
    ],
    AttackIntent.CREDENTIAL_HARVESTING: [
        {
            "p": [
                r"\b(mimikatz|sekurlsa|lsadump|cachedump)\b",
                r"\b(procdump)\s+.*(lsass|lsaas)",
            ],
            "w": 1.0,
            "f": "command",
            "d": "Credential dumping tool",
        },
        {
            "p": [r"\b(impacket|secretsdump|wmiexec|smbexec|atexec|dcomexec)\b"],
            "w": 0.95,
            "f": "command",
            "d": "Impacket credential access tool",
        },
        {
            "p": [r"\b(wce\.exe|gsecdump|fgdump|pwdump|samdump2)\b"],
            "w": 1.0,
            "f": "command",
            "d": "Legacy credential dumper",
        },
        {
            "p": [
                r"grep\s+.*(passw|cred|secret|token)",
                r"find\s+.*(passw|cred|secret|token)",
                r"cat\s+.*\/etc\/(shadow|passwd|security)",
                r"cat\s+.*(wp-config|\.env|credentials)",
                r"cat\s+.*\/\.(docker|git-credentials|npmrc|netrc)",
            ],
            "w": 1.0,
            "f": "command",
            "d": "Credential file read",
        },
        {
            "p": [r"\b(bloodhound|sharphound)\b", r"neo4j\s+start"],
            "w": 0.9,
            "f": "command",
            "d": "AD enumeration tool for credential targeting",
        },
        {
            "p": [
                r"\b(chrome|firefox|opera|brave|edge).*Login\s*(Data|Info)",
                r"login\.data",
                r"cookies\.(sqlite|txt)",
                r"signons\.sqlite",
                r"key4\.db",
                r"logins\.json",
            ],
            "w": 0.9,
            "f": "command",
            "d": "Browser credential store access",
        },
        {
            "p": [
                r"\b(keylogger|logkeys|keylog|kl\.(exe|py))",
                r"Get-Keystrokes",
                r"KeyLogger",
            ],
            "w": 1.0,
            "f": "filename",
            "d": "Keystroke logging tool",
        },
        {
            "p": [
                r"reg\s+(save|export).*(sam|system|security)",
                r"reg\s+query.*(HKLM\\SAM|HKLM\\SYSTEM|CurrentVersion\\Run)",
            ],
            "w": 0.9,
            "f": "command",
            "d": "Registry credential extraction",
        },
        {
            "p": [r"\b(ncrack|hydra|medusa|crowbar)\b.*(ssh|rdp|smb|mysql|mssql)"],
            "w": 0.85,
            "f": "command",
            "d": "Credential brute forcing against services",
        },
        {
            "p": [
                r"\b(credentials|password)\s*(dump|steal|harvest|grab)",
                r"\b(passw|secret)\s*(file|list|txt|csv)",
            ],
            "w": 0.6,
            "f": "raw",
            "d": "Credential harvesting terminology",
        },
    ],
    AttackIntent.DATA_THEFT: [
        {
            "p": [r"\b(exfil|exfiltrat)\b", r"\b(steal|theft)\s*(data|info|document)"],
            "w": 1.0,
            "f": "command",
            "d": "Exfiltration terminology",
        },
        {
            "p": [
                r"\b(mysqldump|pg_dump|mongoexport|sqlcmd|sqlite3)\s+.*(dump|export|backup)"
            ],
            "w": 0.95,
            "f": "command",
            "d": "Database extraction",
        },
        {
            "p": [
                r"\b(tar|zip|7z|rar|gzip)\s+(-[cvzrf]{2,}|a\s+).*\.(tar|gz|zip|7z|rar)",
                r"\b(compress|archive)\s+.*\.(tar|gz|zip)",
            ],
            "w": 0.6,
            "f": "command",
            "d": "Archive creation for exfiltration",
        },
        {
            "p": [r"\b(scp|rsync)\s+.*@", r"\b(ftp|sftp)\s+(put|send|upload)"],
            "w": 0.85,
            "f": "command",
            "d": "Network file transfer (scp/rsync/ftp)",
        },
        {
            "p": [
                r"\b(curl|wget)\s+(-F|--form|--post-file|--upload)",
                r"\b(curl|wget)\s+.*-d @",
            ],
            "w": 0.8,
            "f": "command",
            "d": "HTTP-based data upload",
        },
        {
            "p": [
                r"\b(base64|uuencode|xxd|btoa)\s+.*(--decode|decode)",
                r"\b(split|dd)\s+.*(bs=|count=)",
            ],
            "w": 0.45,
            "f": "command",
            "d": "Data encoding/splitting for transfer",
        },
        {
            "p": [
                r"\b(sensitive|confidential|proprietary|pii|customer.*data|financial.*data|trade.*secret)"
            ],
            "w": 0.65,
            "f": "filename",
            "d": "Sensitive data filename",
        },
        {
            "p": [r"\b(s3cmd|aws\s+s3|az\s+storage|gsutil)\s+(cp|sync|mv)\b"],
            "w": 0.85,
            "f": "command",
            "d": "Cloud storage data exfiltration",
        },
        {
            "p": [r"copy\s+(.*\.(pdf|xls|xlsx|doc|docx|csv|sql|dump))\s+\\\\"],
            "w": 0.8,
            "f": "command",
            "d": "SMB file copy (likely data theft)",
        },
        {
            "p": [r"tar\s+.*etc\s+|tar\s+.*var\s+|tar\s+.*opt\s+|tar\s+.*home\s+"],
            "w": 0.5,
            "f": "command",
            "d": "System directory archiving",
        },
        {
            "p": [r"\b(gdrive|megacmd|rclone)\b", r"rclone\s+(copy|sync)"],
            "w": 0.85,
            "f": "command",
            "d": "Cloud exfiltration tool",
        },
    ],
    AttackIntent.LATERAL_MOVEMENT: [
        {
            "p": [
                r"ssh\s+(\w+@)?(\d{1,3}\.){3}\d{1,3}",
                r"ssh\s+\w+@\w+\.(local|internal|corp|lan)",
            ],
            "w": 0.85,
            "f": "command",
            "d": "SSH to internal host",
        },
        {
            "p": [
                r"\b(psexec|psexec\.(exe|py|ps1))\b",
                r"\b(wmic|wmic\.exe)\s+/node:",
                r"\b(wmic)\s+process\s+call",
            ],
            "w": 1.0,
            "f": "command",
            "d": "Remote execution via PsExec/WMI",
        },
        {
            "p": [
                r"\b(invoke-command|enter-pssession|new-pssession)\b",
                r"\b(winrm|winrm\.ps1)\b",
            ],
            "w": 0.95,
            "f": "command",
            "d": "PowerShell remote session (WinRM)",
        },
        {
            "p": [r"net\s+(use|view)\s+\\\\", r"copy\s+.*\\\\", r"dir\s+\\\\"],
            "w": 0.9,
            "f": "command",
            "d": "SMB share access",
        },
        {
            "p": [
                r"\b(smbclient|smbmap|enum4linux)\b",
                r"\b(admin\$|c\$|ipc\$)",
                r"rpcclient\b",
            ],
            "w": 0.85,
            "f": "command",
            "d": "SMB enumeration/client",
        },
        {
            "p": [
                r"\b(chisel|frp|frpc|frps|ngrok|bore)\b",
                r"ssh\s+(-L|-R|-D)\s+\d+",
                r"\b(socat|ncat)\s+tcp",
            ],
            "w": 0.9,
            "f": "command",
            "d": "Pivot/tunnel/proxy setup",
        },
        {
            "p": [r"\b(xfreerdp|rdesktop|mstsc|remmina)\b", r"\b(rdp)\s+(/v:|//)"],
            "w": 0.8,
            "f": "command",
            "d": "RDP connection",
        },
        {
            "p": [r"\b(schtasks)\s+/(create|run|s)\s+/s\b", r"\b(at\s+\\\\)\b"],
            "w": 0.9,
            "f": "command",
            "d": "Scheduled task remote execution",
        },
        {
            "p": [r"\b(crackmapexec|cme)\b", r"\b(netexec)\b"],
            "w": 0.95,
            "f": "command",
            "d": "CrackMapExec — lateral movement swiss army knife",
        },
        {
            "p": [r"\b(jump.?host|pivot|proxy.?chain|ssh.?proxy)\b"],
            "w": 0.8,
            "f": "command",
            "d": "Pivoting infrastructure",
        },
    ],
    AttackIntent.PERSISTENCE: [
        {
            "p": [
                r"\b(crontab|cron\.d|\/etc\/cron\.|\/var\/spool\/cron)\b",
                r"@reboot|@daily|@weekly|@monthly",
                r"cron\s+.*[*0-9]",
            ],
            "w": 1.0,
            "f": "command",
            "d": "Cron job creation",
        },
        {
            "p": [
                r"\b(systemctl|systemd)\s+(enable|mask|add-wants)",
                r"\b(update-rc\.d|chkconfig)\s+.*(on|enable)",
            ],
            "w": 1.0,
            "f": "command",
            "d": "Systemd service enable",
        },
        {
            "p": [r"\b(schtasks|schtasks\.exe)\s+\/(create|change)\b"],
            "w": 1.0,
            "f": "command",
            "d": "Windows scheduled task",
        },
        {
            "p": [
                r"\b(sc\.exe|sc\b)\s+(create|config)\b",
                r"\b(new-service|new-serviceproperty)\b",
            ],
            "w": 0.95,
            "f": "command",
            "d": "Windows service installation",
        },
        {
            "p": [
                r"reg\s+(add|import)\s+.*(CurrentVersion\\Run|CurrentVersion\\RunOnce|CurrentVersion\\Windows)",
                r"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            ],
            "w": 0.95,
            "f": "command",
            "d": "Registry Run key persistence",
        },
        {
            "p": [
                r"(\/etc\/profile|\/etc\/bashrc|~\/\.bashrc|~\/\.bash_profile|~\/\.profile|~\/\.zshrc|~\/\.config\/autostart)"
            ],
            "w": 0.85,
            "f": "filename",
            "d": "Shell startup persistence",
        },
        {
            "p": [r"(\/etc\/rc\.d|\/etc\/init\.d|\/etc\/rc\.local|\/etc\/rc\d+\.d)"],
            "w": 0.9,
            "f": "command",
            "d": "SysV init persistence",
        },
        {
            "p": [r"(ssh.*authorized_keys|cat.*\.ssh\/id_rsa\.pub|ssh-keygen.*-f)"],
            "w": 0.8,
            "f": "command",
            "d": "SSH key persistence",
        },
        {
            "p": [
                r"\b(startup\.)(bat|cmd|vbs|ps1|exe)",
                r"\b(Start\s+Menu\\Programs\\Startup)",
            ],
            "w": 0.85,
            "f": "filename",
            "d": "Startup folder persistence",
        },
        {
            "p": [
                r"\b(launchd|plist)\b",
                r"\/Library\/LaunchDaemons",
                r"\/Library\/LaunchAgents",
            ],
            "w": 0.8,
            "f": "command",
            "d": "macOS launchd persistence",
        },
        {
            "p": [
                r"\b(docker.*run.*--restart|docker.*update.*--restart)",
                r"\/etc\/docker\/daemon\.json",
            ],
            "w": 0.7,
            "f": "command",
            "d": "Docker restart policy persistence",
        },
        {
            "p": [r"\b(/etc/systemd/system|/usr/lib/systemd/system).*\.service"],
            "w": 0.9,
            "f": "filename",
            "d": "Custom systemd service unit",
        },
    ],
    AttackIntent.RECONNAISSANCE: [
        {
            "p": [
                r"\b(uname\s+(-a|-r|-s|-n))\b",
                r"\b(hostnamectl|hostname)\b",
                r"\b(cat\s+\/etc\/os-release|cat\s+\/etc\/\*release|lsb_release)\b",
                r"\b(cat\s+\/proc\/version|cat\s+\/proc\/cpuinfo|lscpu)\b",
            ],
            "w": 0.55,
            "f": "command",
            "d": "System information gathering",
        },
        {
            "p": [r"\b(whoami|id\b|who\b|w\b|last\b|finger\b|users\b|logname)\b"],
            "w": 0.5,
            "f": "command",
            "d": "User enumeration",
        },
        {
            "p": [
                r"\b(ifconfig|ip\s+(addr|a|address|link|route))\b",
                r"\b(netstat|ss\b|route\b|arp\b|ip neigh)\b",
            ],
            "w": 0.55,
            "f": "command",
            "d": "Network configuration discovery",
        },
        {
            "p": [
                r"\b(cat\s+\/etc\/hosts|cat\s+\/etc\/resolv\.conf|cat\s+\/etc\/network)\b"
            ],
            "w": 0.6,
            "f": "command",
            "d": "Network infrastructure discovery",
        },
        {
            "p": [
                r"\b(nslookup|dig\b|host\b)\s+",
                r"\b(dnsrecon|dnsmap|dnsenum|fierce)\b",
            ],
            "w": 0.7,
            "f": "command",
            "d": "DNS enumeration",
        },
        {
            "p": [r"\b(ps\s+(aux|-ef|-aux)|top\b|htop\b|pslist)\b"],
            "w": 0.55,
            "f": "command",
            "d": "Process enumeration",
        },
        {
            "p": [r"\b(df\s+-h|df\s+-i|mount\b|lsblk|blkid|fdisk\s+-l)\b"],
            "w": 0.4,
            "f": "command",
            "d": "Disk partition/volume enumeration",
        },
        {
            "p": [
                r"\b(find\s+\/.*(-name|-type)|locate\s+)\b",
                r"\b(ls\s+-la\s+\/|ls\s+-la\s+\/etc|ls\s+-la\s+\/var)\b",
                r"\b(ls\s+-la\s+\/home|ls\s+-la\s+\/opt|ls\s+-la\s+\/tmp)\b",
            ],
            "w": 0.35,
            "f": "command",
            "d": "File system exploration",
        },
        {
            "p": [
                r"\b(cat\s+\/etc\/passwd|cat\s+\/etc\/group|getent\s+(passwd|group|shadow))\b",
                r"\b(compgen\s+(-u|-g))\b",
                r"\b(localusers|net\s+users|net\s+localgroup)\b",
            ],
            "w": 0.6,
            "f": "command",
            "d": "Account/password database discovery",
        },
        {
            "p": [
                r"\b(dpkg\s+(-l|--list)|rpm\s+(-qa|-qia)|apt\s+list|yum\s+list\s+installed|brew\s+list)\b"
            ],
            "w": 0.55,
            "f": "command",
            "d": "Installed software enumeration",
        },
        {
            "p": [r"\b(lsof\s+(-i|-n|-P)|fuser\b)\b"],
            "w": 0.65,
            "f": "command",
            "d": "Open file/port enumeration",
        },
        {
            "p": [r"\b(cat\s+\/etc\/fstab|cat\s+\/etc\/exports|showmount\b)\b"],
            "w": 0.6,
            "f": "command",
            "d": "Mount/share enumeration",
        },
        {
            "p": [r"\b(lsmod|modprobe|kmod|modinfo)\b", r"\b(cat\s+\/proc\/modules)\b"],
            "w": 0.5,
            "f": "command",
            "d": "Kernel module enumeration",
        },
        {
            "p": [r"\b(env\b|set\b|export\b|printenv\b|cat\s+\/etc\/environment)\b"],
            "w": 0.4,
            "f": "command",
            "d": "Environment variable discovery",
        },
        {
            "p": [r"\b(nmap|masscan|zmap|unicornscan)\s"],
            "w": 0.9,
            "f": "command",
            "d": "Active network scanning",
        },
        {
            "p": [
                r"\b(git\s+(log|branch|remote|config|status))\b",
                r"\b(svn\s+info)\b",
            ],
            "w": 0.35,
            "f": "command",
            "d": "Version control discovery",
        },
    ],
}


class AttackIntentPredictor(IntentPredictor):
    def __init__(self, config: Optional[IntelligenceConfig] = None) -> None:
        super().__init__(config)
        self._tool_index: Dict[str, ToolFingerprint] = {
            tf.name.lower(): tf for tf in TOOL_FINGERPRINTS
        }

    async def initialize(self) -> None:
        self.logger.info(
            "AttackIntentPredictor initialised (%d intents, %d tool fingerprints, ~%d patterns)",
            len(SIGNATURE_DATABASE),
            len(TOOL_FINGERPRINTS),
            sum(len(sigs) for sigs in SIGNATURE_DATABASE.values()),
        )

    async def shutdown(self) -> None:
        self.logger.info("AttackIntentPredictor shut down")

    async def predict_intent(
        self,
        session_id: str,
        actions: List[Dict[str, Any]],
        commands: List[str],
        files: List[Dict[str, Any]],
        network_data: List[Dict[str, Any]],
    ) -> List[IntentPrediction]:
        all_text_by_field: Dict[str, str] = {
            "command": " ".join(commands),
            "filename": " ".join(f.get("filename", "") for f in files),
            "url": " ".join(n.get("url", "") for n in network_data),
            "raw": " ".join(str(a.get("raw", "")) for a in actions),
        }

        tool_hits: List[Tuple[str, AttackIntent, float]] = self._detect_tools(
            all_text_by_field["command"]
        )
        intent_from_tools: Dict[AttackIntent, float] = {}
        for tool_name, intent, conf in tool_hits:
            intent_from_tools[intent] = intent_from_tools.get(intent, 0.0) + conf

        raw_scores: Dict[AttackIntent, Dict[str, Any]] = {}
        for intent, signatures in SIGNATURE_DATABASE.items():
            matched_evidence: Set[str] = set()
            pattern_count = 0
            unique_pattern_categories: Set[str] = set()

            for sig in signatures:
                field = sig.get("f", "command")
                text = all_text_by_field.get(field, "")
                weight = sig["w"]
                description = sig.get("d", "")

                for pattern in sig["p"]:
                    matches = re.finditer(pattern, text, re.IGNORECASE)
                    for m in matches:
                        pattern_count += 1
                        match_text = m.group()
                        evidence_key = f"[{field}] {match_text}"
                        matched_evidence.add(evidence_key)
                        unique_pattern_categories.add(description)
                        raw_scores.setdefault(
                            intent,
                            {
                                "evidence": set(),
                                "assets": set(),
                                "raw_weight": 0.0,
                                "unique_categories": set(),
                            },
                        )
                    if matches:
                        raw_scores.setdefault(
                            intent,
                            {
                                "evidence": set(),
                                "assets": set(),
                                "raw_weight": 0.0,
                                "unique_categories": set(),
                            },
                        )
                        for m in re.finditer(pattern, text, re.IGNORECASE):
                            raw_scores[intent]["raw_weight"] += weight
                            raw_scores[intent]["evidence"].add(f"[{field}] {m.group()}")
                            raw_scores[intent]["unique_categories"].add(description)
                            if field == "command":
                                raw_scores[intent]["assets"].add(
                                    f"shell:{m.group()[:50]}"
                                )
                            elif field == "filename":
                                raw_scores[intent]["assets"].add(f"file:{m.group()}")
                            elif field == "url":
                                raw_scores[intent]["assets"].add(f"network:{m.group()}")

        predictions: List[IntentPrediction] = []
        for intent, score_data in raw_scores.items():
            tool_boost = intent_from_tools.get(intent, 0.0)
            raw_weight = score_data["raw_weight"]
            category_count = len(score_data["unique_categories"])
            evidence_count = len(score_data["evidence"])

            if raw_weight <= 0 and tool_boost <= 0:
                continue

            combined_score = raw_weight + (tool_boost * 1.5)
            capped_weight = min(combined_score, 5.0)

            coverage_factor = min(1.0, category_count / 3.0)
            evidence_factor = min(1.0, evidence_count / 5.0)
            confidence = min(
                1.0,
                (capped_weight / 3.0) * 0.6
                + coverage_factor * 0.25
                + evidence_factor * 0.15,
            )

            if confidence < self.config.intent_confidence_threshold:
                continue

            evidence_list = list(score_data["evidence"])[:20]
            assets_list = (
                list(score_data["assets"])[:10] if score_data["assets"] else ["unknown"]
            )

            reasoning = self._build_reasoning(
                intent, evidence_count, category_count, tool_boost > 0
            )
            predictions.append(
                IntentPrediction(
                    intent=intent.value,
                    confidence=round(confidence, 3),
                    reasoning=reasoning,
                    evidence=evidence_list,
                    affected_assets=assets_list if assets_list else ["unknown"],
                )
            )

        predictions.sort(key=lambda p: p["confidence"], reverse=True)
        return predictions

    def _detect_tools(self, text: str) -> List[Tuple[str, AttackIntent, float]]:
        hits: List[Tuple[str, AttackIntent, float]] = []
        for tf in TOOL_FINGERPRINTS:
            for pattern in tf.patterns:
                if pattern.search(text):
                    hits.append((tf.name, tf.intent, tf.confidence))
                    break
        return hits

    def _build_reasoning(
        self, intent: AttackIntent, evidence: int, categories: int, has_tool: bool
    ) -> str:
        templates = {
            AttackIntent.CRYPTOMINING: (
                f"Identified {evidence} cryptomining indicators across {categories} categories"
                f"{' with confirmed miner tooling' if has_tool else ''}. "
                f"Evidence includes mining pool connections, miner binary execution, and "
                f"resource allocation consistent with cryptocurrency mining operations."
            ),
            AttackIntent.RANSOMWARE: (
                f"Detected {evidence} ransomware behaviors spanning {categories} categories"
                f"{' with confirmed ransomware tool' if has_tool else ''}. "
                f"Patterns include volume shadow copy deletion, file encryption commands, "
                f"and ransomware-specific artifacts indicating extortion intent."
            ),
            AttackIntent.BOTNET: (
                f"Found {evidence} botnet indicators across {categories} distinct patterns"
                f"{' with confirmed botnet framework' if has_tool else ''}. "
                f"Evidence of C2 communication, DDoS capability, and automated "
                f"propagation behavior consistent with botnet recruitment."
            ),
            AttackIntent.INITIAL_ACCESS_BROKER: (
                f"Observed {evidence} initial access techniques spanning {categories} categories"
                f"{' with confirmed exploitation tooling' if has_tool else ''}. "
                f"Combination of vulnerability scanning, exploitation attempts, and "
                f"credential brute forcing suggests access broker operations."
            ),
            AttackIntent.CREDENTIAL_HARVESTING: (
                f"Detected {evidence} credential harvesting behaviors across {categories} categories"
                f"{' with confirmed credential dumping tool' if has_tool else ''}. "
                f"Password file access, credential dumping tools, and browser credential "
                f"store queries indicate systematic credential collection."
            ),
            AttackIntent.DATA_THEFT: (
                f"Found {evidence} data theft indicators spanning {categories} categories"
                f"{' with confirmed exfiltration tool' if has_tool else ''}. "
                f"Archive creation, network transfers, and sensitive data targeting "
                f"suggest organized data exfiltration campaign."
            ),
            AttackIntent.LATERAL_MOVEMENT: (
                f"Identified {evidence} lateral movement behaviors across {categories} categories"
                f"{' with confirmed lateral movement tool' if has_tool else ''}. "
                f"Remote execution, network traversal, and pivot setup indicate "
                f"active lateral movement through the environment."
            ),
            AttackIntent.PERSISTENCE: (
                f"Observed {evidence} persistence mechanisms spanning {categories} categories"
                f"{' with confirmed persistence technique' if has_tool else ''}. "
                f"Cron jobs, startup scripts, service installation, and authentication "
                f"key modifications ensure long-term access retention."
            ),
            AttackIntent.RECONNAISSANCE: (
                f"Detected {evidence} reconnaissance activities across {categories} categories"
                f"{' with confirmed scanning tool' if has_tool else ''}. "
                f"System enumeration, network discovery, user identification, and "
                f"software inventory gathering indicate active reconnaissance phase."
            ),
        }
        return templates.get(
            intent,
            f"Behavioral analysis identified {evidence} indicators across {categories} categories",
        )
