# CRUXTRAP

A multi-protocol honeypot platform that pretends to be the network of one
fake company, **Northbridge Logistics**. Six decoy services record what
attackers do. A pipeline enriches the events, links them to MITRE ATT&CK
and groups related attackers into campaigns. A dashboard shows the whole
picture, including the decisions of a Q-learning agent that chooses how the
shells respond.

## The fake company

Every service tells the same story, so an attacker who moves between them
finds a consistent company rather than six unrelated traps.

| Host | IP | Service (host port) | Role |
|---|---|---|---|
| web-prod-01 | 10.20.1.10 | **SSH** (2222) | Ubuntu web server for the customer portal |
| db-prod-01 | 10.20.2.20 | **MySQL** (3306) | MySQL 8.0, `portal_prod` and `ops` databases |
| ftp-backup-01 | 10.20.3.30 | **FTP** (2121) | ProFTPD backup server with IT documents |
| mail-01 | 10.20.4.40 | **SMTP** (2525) | Postfix, `mail.northbridge-logistics.com` |
| ts-01 | 10.20.5.20 | **RDP** (3389) | Windows Server 2022 terminal server in `NORTHBRIDGE` |
| iot-gw-01 | 10.20.7.5 | **Telnet** (2323) | BusyBox warehouse IoT gateway |

Other hosts (edge router, replica web server, domain controller, Jenkins)
exist only inside the story: they appear in `/etc/hosts`, `known_hosts`
and documents, and some can be reached by lateral movement.

`honeypots/infra.py` is the single source of truth: hosts, staff accounts,
domain names (`northbridge-logistics.com`, `corp.northbridge.local`) and the
breadcrumbs below. The dashboard's **Infrastructure** page draws it.

### Breadcrumbs

Breadcrumbs are credentials planted in one service that work in another.
When an attacker uses one, we know they found it on our decoy, which is a
strong sign of a hands-on intruder, and the event is tagged with where the
credential came from.

| Credential | Planted in | Works on |
|---|---|---|
| `app_rw` | SSH `/var/www/portal/.env` | MySQL |
| `svc_backup` | SSH `/opt/scripts/nightly_backup.sh` | FTP, SSH |
| `j.harper` | FTP `/docs/IT_onboarding_checklist.txt` | SSH, Telnet, RDP, SMTP |
| `deploy` | MySQL `ops.ci_credentials` | SSH |
| `relay` | FTP `/configs/postfix/sasl_passwd` | SMTP |

### Lateral movement

From the SSH or Telnet shell, `ssh user@10.20.x.x` (or `sshpass`, `-l`) is
emulated: known internal hosts ask for a password and accept the right
staff or breadcrumb credential, then open a new fake shell for that host
(for example `jenkins-01` with a Jenkins `credentials.xml`). Unknown or
outside addresses time out. Every hop is logged as a `lateral_movement`
event.

## Honeypots

| Service | What it captures |
|---|---|
| **SSH** | credentials, interactive and `ssh host 'cmd'` commands, lateral movement |
| **Telnet** | credentials, shell commands, IoT-bot probes (`/bin/busybox XYZ`, `enable`, `shell`) |
| **FTP** | credentials, commands, uploads (name and size, 20 MB cap) and downloads, path traversal, canary files |
| **SMTP** | AUTH credentials, sender, recipients, subject, URLs, body preview (nothing is delivered) |
| **MySQL** | usernames, challenge-response hash (hashcat mode 11200), every query; flags file read/write, UDF exec, credential dumps; recognises planted passwords |
| **RDP** | TLS + CredSSP (NLA) + NTLM logon: username, domain, workstation, and whether a planted password was used. No crackable hash is stored |

The RDP service answers scanners as a real server would (`nmap
rdp-ntlm-info` shows `TS-01 / corp.northbridge.local`) and FreeRDP gets a
normal "logon failure" after it sends its credentials.

## Correlation

`pipeline/correlation.py` is rule-based and runs inside the pipeline:

- **MITRE ATT&CK**: each recorded action gets a technique and tactic
  (for example `wget` → T1105 Ingress Tool Transfer, `crontab` → T1053.003
  Cron). The **ATT&CK matrix** page shows which techniques were
  seen and how often.
- **Kill chain and threat level**: each attacker's tactics are ordered into
  a kill chain. Labels (`bruteforcer`, `malware_dropper`, `used_breadcrumb`,
  `lateral_movement`, `cross_protocol`, ...) decide the threat level: low,
  medium, high or critical.
- **Indicators**: download URLs, payload hosts, breadcrumbs, phishing links,
  upload names, RDP workstation names and command fingerprints.
- **Campaigns**: attackers that share an indicator are joined into one
  campaign (union-find), so a bot family or one person using several IPs
  shows up as a single group.
- **Alerts**: breadcrumb use, lateral movement, persistence, tool transfer,
  log cleanup, phishing and new campaigns raise de-duplicated alerts.

## Q-learning agent

The SSH and Telnet shells ask a Q-learning agent how to answer each command:
`ALLOW`, `DELAY`, `FAKE` (plausible fake error), `TARPIT` (very slow output)
or `BLOCK`. The goal is to keep attackers busy and learn as much as possible.

- **State**: what the command is (15 patterns such as reconnaissance,
  download, persistence, lateral movement), how far into the session it is
  (early, middle, late) and whether the typing looks like a bot or a human.
- **Reward**: +1 when the attacker sends another command, plus a bonus for
  valuable commands (downloads, persistence, lateral movement), minus a
  small cost for annoying actions; −1 when they leave.
- **Learning rate** starts high and shrinks as a state is seen more
  (1 / visits, never below 0.05). **Exploration** starts at 30 % and falls
  as the agent gains experience (never below 5 %).
- **Shared learning**: all shells merge what they learn into one Q-table in
  Redis, so the SSH and Telnet agents learn from each other's attackers.
- **Control group**: 15 % of sessions always get `ALLOW`. The RL page
  compares their session length with the learning agent's, so you can see
  whether learning actually helps.

## Architecture

```
honeypots ──► Redis stream ──► pipeline (GeoIP, ATT&CK, campaigns) ──► PostgreSQL ──► api (dashboard)
    └───────── shared Q-table in Redis ◄────────────────────────────────────────┘
```

- **honeypots/**: one container per protocol, all emitting events through
  `honeypots/session_helper.py` (SSH has its own emitter).
- **pipeline/**: reads the stream as a consumer group and writes
  `attackers`, `sessions`, `session_actions`, `indicators`, `alerts` and
  `campaigns`.
- **api/**: FastAPI + Jinja2 dashboard (no build step): overview with the
  threat picture, alerts, campaigns, ATT&CK matrix, infrastructure map,
  attacker profiles with a cross-protocol timeline and kill chain, sessions,
  credentials, captures and the RL agent.
- **db/schema.sql**: applied by the pipeline at startup; safe to re-run on
  older databases.

### Deployment hardening

- Two networks: honeypots only reach Redis (`ingest`); PostgreSQL sits on
  an `internal` network (`storage`) that only the pipeline and dashboard join.
- Every built container runs as a non-root user with a read-only root
  filesystem, all Linux capabilities dropped and `no-new-privileges`.
- Honeypots have memory and process limits.

## Quick start

```bash
cp .env.example .env            # set POSTGRES_PASSWORD
docker compose up --build -d
open http://127.0.0.1:8000      # dashboard
```

Try the honeypots:

```bash
ssh -p 2222 root@127.0.0.1                         # any password; try j.harper / Summer2024!
telnet 127.0.0.1 2323                              # first try fails unless it's a common default
ftp 127.0.0.1 2121                                 # svc_backup / B4ckup#Nbl2024
mysql -h 127.0.0.1 -P 3306 -u app_rw -p            # any password; Nb!app_rw_2024 is "planted"
swaks --server 127.0.0.1:2525 --to a@b.example --auth LOGIN --auth-user relay --auth-password 'Rel@y-Nb-2024'
xfreerdp /v:127.0.0.1:3389 /u:j.harper /d:NORTHBRIDGE /p:'Summer2024!' +auth-only
```

Ports are bound to `127.0.0.1`. To expose a honeypot to the internet, edit
its `ports:` entry in `docker-compose.yml` (for example `"0.0.0.0:23:2323"`
for Telnet on the standard port). Keep the dashboard (8000) private.

## Development

```bash
pip install -r requirements-dev.txt
pytest                       # protocol tests run the honeypots in-process, no Docker needed
ruff check .
```

## Project structure

```
cruxtrap/
├── honeypots/
│   ├── infra.py            # the fake company: hosts, staff, breadcrumbs
│   ├── session_helper.py   # shared event emitter
│   ├── ssh/                # asyncssh honeypot, RL agent, fake FS, commands, lateral movement
│   ├── telnet/             # Telnet honeypot (reuses ssh/ shell + agent)
│   ├── ftp/                # pyftpdlib honeypot
│   ├── smtp/               # Postfix-like SMTP honeypot
│   ├── mysql/              # MySQL wire-protocol honeypot
│   └── rdp/                # RDP (TLS + CredSSP + NTLM) honeypot
├── pipeline/               # enricher + correlation (ATT&CK, campaigns, alerts)
├── api/                    # dashboard
├── db/                     # PostgreSQL schema
├── tests/                  # pytest suite
├── geoip/                  # GeoLite2-City.mmdb
└── docker-compose.yml
```
