<div align="center">

# CRUXTRAP

**An adaptive multi-protocol honeypot that pretends to be a whole company,
learns how to keep attackers talking, and turns their actions into an attack story.**

![Python](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-dashboard-009688?logo=fastapi&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-7-DC382D?logo=redis&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![Tests](https://img.shields.io/badge/tests-105%20passing-2ea44f)
![License](https://img.shields.io/badge/license-MIT-blue)

<img src="assets/screenshots/overview.png" alt="CruxTrap dashboard overview" width="100%">

</div>

---

## Contents

- [Why CruxTrap](#why-cruxtrap)
- [Highlights](#highlights)
- [Screenshots](#screenshots)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Try an attack](#try-an-attack)
- [Configuration](#configuration)
- [Dashboard](#dashboard)
- [Security and ethics](#security-and-ethics)
- [Development](#development)
- [Project structure](#project-structure)
- [Limitations and roadmap](#limitations-and-roadmap)
- [License](#license)

## Why CruxTrap

Every server on the internet is scanned and attacked within minutes of going
online. Most honeypots are a single fake service: they collect usernames and
passwords, but they look nothing like a real company, so attackers leave
before showing what they actually came to do.

CruxTrap runs **six decoy services that all belong to one fake company,
Northbridge Logistics**. Credentials planted in one service work in another,
and attackers can `ssh` from one fake server to the next. Someone who takes
the bait reveals their whole playbook: how they got in, what they looked for,
what they downloaded and where they tried to go next.

## Highlights

- **Six protocols**: SSH, Telnet, FTP, SMTP, MySQL and RDP, each emulated at
  the protocol level.
- **One believable company**: 10 hosts on `10.20.x.x`, staff accounts, an
  Active Directory domain, and company files on every server.
- **Breadcrumbs and lateral movement**: five planted credentials lead from one
  service to the next. Every hop between fake servers is recorded.
- **Adaptive shells**: a Q-learning agent picks how the SSH and Telnet shells
  answer each command (`ALLOW`, `DELAY`, `FAKE`, `TARPIT`, `BLOCK`). Both
  shells share what they learn, and a built-in control group shows whether
  learning helps.
- **Attack correlation**: every action is mapped to MITRE ATT&CK. Each attacker
  gets a kill chain, labels and a threat level. Attackers who share evidence
  are grouped into campaigns, and important events raise alerts.
- **Attacker origins**: a GeoIP tab places every public attacking address on a
  world map (MaxMind GeoLite2), with top countries and cities.
- **Live dashboard**: an animated network map, an attack story for every
  attacker, session replay, an ATT&CK heat map, and dark and light themes.
- **Safe by design**: nothing an attacker types is executed, mail is never
  delivered, and the containers are locked down and isolated from the database.

## Screenshots

**Live network map.** Attacks travel across the decoy network as they happen.

<img src="assets/screenshots/live-map.gif" alt="Live network map with animated attack traffic" width="100%">

<table>
  <tr>
    <td width="50%"><img src="assets/screenshots/attacker-profile.png" alt="Attacker profile"><br><sub><b>Attacker profile:</b> how the attack unfolded, kill chain and campaign</sub></td>
    <td width="50%"><img src="assets/screenshots/session-replay.png" alt="Session timeline"><br><sub><b>Session timeline:</b> every command, the agent's answer and its ATT&CK technique</sub></td>
  </tr>
  <tr>
    <td><img src="assets/screenshots/attack-matrix.png" alt="ATT&CK matrix"><br><sub><b>MITRE ATT&CK matrix:</b> techniques seen, coloured by how often</sub></td>
    <td><img src="assets/screenshots/campaigns.png" alt="Campaigns"><br><sub><b>Campaigns:</b> attackers linked by shared evidence</sub></td>
  </tr>
  <tr>
    <td><img src="assets/screenshots/infrastructure.png" alt="Decoy infrastructure"><br><sub><b>Decoy infrastructure:</b> the fake company, planted credentials and lateral moves</sub></td>
    <td><img src="assets/screenshots/rl-agent.png" alt="RL agent"><br><sub><b>RL agent:</b> learning vs. static control group, and the shared score table</sub></td>
  </tr>
  <tr>
    <td><img src="assets/screenshots/alerts.png" alt="Alerts"><br><sub><b>Alerts:</b> de-duplicated, ranked by severity</sub></td>
    <td><img src="assets/screenshots/captures.png" alt="Captures"><br><sub><b>Captures:</b> phishing mail, malicious SQL and file transfers</sub></td>
  </tr>
  <tr>
    <td><img src="assets/screenshots/overview-light.png" alt="Light theme"><br><sub><b>Light theme</b></sub></td>
    <td align="center"><img src="assets/screenshots/mobile.png" alt="Mobile layout" width="70%"><br><sub><b>Works on phones</b></sub></td>
  </tr>
</table>

## How it works

```mermaid
flowchart LR
    A((Attackers)) --> H
    subgraph H[Honeypots: one fake company]
        SSH[SSH<br>web-prod-01]
        TEL[Telnet<br>iot-gw-01]
        FTP[FTP<br>ftp-backup-01]
        SMTP[SMTP<br>mail-01]
        SQL[MySQL<br>db-prod-01]
        RDP[RDP<br>ts-01]
    end
    H -- events --> R[(Redis stream)]
    SSH <-. shared Q-table .-> R
    TEL <-. shared Q-table .-> R
    R --> P[Pipeline<br>ATT&CK, GeoIP,<br>alerts, campaigns]
    P --> DB[(PostgreSQL)]
    DB --> D[Dashboard<br>FastAPI]
```

1. **Honeypots** emulate six protocols. Every connection, login, command,
   query, email and file transfer becomes an event on the Redis stream
   `honeypot:events`.
2. The **pipeline** (`pipeline/enricher.py`) reads the stream as a consumer
   group. It maps each action to an ATT&CK technique, raises alerts and
   records indicators, then writes everything to PostgreSQL. Each new source
   address is also looked up once in GeoLite2 for the Origins tab. Every
   30 seconds it recomputes kill chains, threat levels and campaigns.
3. The **dashboard** (`api/`) reads PostgreSQL and updates itself live.

### The fake company

Every service tells the same story, so an attacker who moves between them
finds one consistent company instead of six unrelated traps.
`honeypots/infra.py` is the single source of truth for hosts, staff accounts,
domains (`northbridge-logistics.com`, `corp.northbridge.local`) and
breadcrumbs.

| Host | IP | Honeypot (host port) | Role |
|---|---|---|---|
| web-prod-01 | 10.20.1.10 | **SSH** (2222) | Ubuntu 22.04 server for the customer portal |
| db-prod-01 | 10.20.2.20 | **MySQL** (3306) | MySQL 8.0 with `portal_prod` and `ops` databases |
| ftp-backup-01 | 10.20.3.30 | **FTP** (2121) | Backup server holding IT documents |
| mail-01 | 10.20.4.40 | **SMTP** (2525) | Postfix relay for `mail.northbridge-logistics.com` |
| ts-01 | 10.20.5.20 | **RDP** (3389) | Windows Server 2022 terminal server in `NORTHBRIDGE` |
| iot-gw-01 | 10.20.7.5 | **Telnet** (2323) | BusyBox warehouse scanner gateway |
| gw-edge-01, web-prod-02, dc-01, jenkins-01 | | none | Exist only in the story; some are reachable by lateral movement |

### Breadcrumbs and lateral movement

Breadcrumbs are credentials planted in one service that work in another. When
an attacker uses one, we know they found it on our decoy, which is a strong
sign of a hands-on intruder. The event is tagged with where the credential
was planted.

| Credential | Planted in | Works on |
|---|---|---|
| `app_rw` | SSH `/var/www/portal/.env` | MySQL |
| `svc_backup` | SSH `/opt/scripts/nightly_backup.sh` | FTP, SSH |
| `j.harper` | FTP `/docs/IT_onboarding_checklist.txt` | SSH, Telnet, RDP, SMTP |
| `deploy` | MySQL `ops.ci_credentials` | SSH |
| `relay` | FTP `/configs/postfix/sasl_passwd` | SMTP |

From the SSH or Telnet shell, `ssh user@host`, `sshpass -p … ssh …`,
`ssh -l user host` and `ssh host 'cmd'` behave like the real thing:
- Internal Linux hosts ask for a password, accept staff and breadcrumb
  credentials, and open that host's own fake filesystem (for example
  `jenkins-01` with a Jenkins `credentials.xml`).
- Windows hosts refuse SSH, unknown names don't resolve and outside addresses
  time out.

Every attempt is logged as a `lateral_movement` event.

### The six honeypots

| Service | Pretends to be | What it captures |
|---|---|---|
| **SSH** | OpenSSH on Ubuntu 22.04 | any password, 47 emulated commands on a per-session fake filesystem, `ssh host 'cmd'`, lateral movement |
| **Telnet** | BusyBox IoT gateway | default-password logins, shell commands, Mirai-style probes (`/bin/busybox XYZ`, `enable`, `shell`) |
| **FTP** | ProFTPD backup server | logins, commands, downloads, uploads (name and size, 20 MB cap), path traversal, canary files |
| **SMTP** | Postfix open relay | AUTH credentials, sender, recipients, subject, URLs and body preview; nothing is ever delivered |
| **MySQL** | MySQL 8.0 wire protocol | usernames, the challenge-response hash, every query; flags file read/write, UDF exec and credential dumps; recognises planted passwords |
| **RDP** | Windows terminal server | X.224, then TLS, then CredSSP (NLA), then NTLM logon: username, domain, workstation, and whether a planted password was used. No crackable hash is stored |

### Correlation engine

`pipeline/correlation.py` is rule-based:

- **MITRE ATT&CK**: every action gets a technique and tactic. For example,
  `wget` becomes T1105 Ingress Tool Transfer, `crontab` becomes T1053.003
  Cron, and a password guess becomes T1110.001.
- **Kill chain and threat level**: each attacker's tactics are put in ATT&CK
  order, and labels set the threat level:
  - Labels: `bruteforcer`, `used_breadcrumb`, `breadcrumb_pivot`,
    `lateral_movement`, `malware_dropper`, `persistence`, `cross_protocol`,
    `interactive` and more.
  - **Critical**: lateral movement, a breadcrumb pivot, or any Impact tactic.
  - **High**: a breadcrumb used, a malware download, or persistence.
  - **Medium**: human-like, multi-protocol or brute-force activity.
  - **Low**: everything else.
- **Campaigns**: attackers who share an indicator are joined with union-find.
  Indicators include a download URL, a payload host, a planted credential, a
  phishing link or a command-script fingerprint. A bot family or one person
  using many IPs shows up as a single campaign with a stable id.
- **Alerts**: breadcrumb use, lateral movement, persistence, tool transfer,
  cryptominers, destructive commands, log cleanup, phishing and new campaigns.
  Repeats of the same alert are de-duplicated.

### Q-learning agent

The SSH and Telnet shells ask a small Q-learning agent how to answer each
command. The goal is to keep attackers engaged long enough to learn what
they are after.

| Action | Effect |
|---|---|
| `ALLOW` | run the command normally |
| `DELAY` | pause 1.5–3.5 s, then answer |
| `FAKE` | reply with a plausible error |
| `TARPIT` | pause 4–7 s, then dribble the output slowly |
| `BLOCK` | show a fake "you have been reported" notice and disconnect |

- **State**: three things together:
  - what kind of command it is (15 patterns, such as download, persistence
    or lateral movement);
  - how far into the session it is (early, mid or late);
  - whether the attacker behaves like a bot or a human.
- **Reward**:
  - +1 when the attacker sends another command;
  - plus a bonus for revealing commands (downloads, persistence and lateral
    movement are worth the most);
  - minus a small cost for slowing the attacker down;
  - −1 when they leave.
- **Update rule**: `new = old + step × (reward + 0.9 × best next score − old)`.
  - The step size starts at 1 and shrinks with experience, never below 0.05.
  - Exploration starts at 30 % in a new situation and falls to 5 %.
- **Shared learning**: SSH and Telnet send their score changes to one table in
  Redis, so each learns from the other's attackers.
- **Control group**: 15 % of sessions always get `ALLOW`. The RL page compares
  them with the learning agent, so you can see whether learning helps.

## Quick start

Requirements: Docker with the Compose plugin.

```bash
git clone https://github.com/kr3xxz/cruxtrap.git
cd cruxtrap
cp .env.example .env              # set POSTGRES_PASSWORD
docker compose up --build -d
```

Open the dashboard at **http://127.0.0.1:8000**.

| Service | Port (on 127.0.0.1) |
|---|---|
| Dashboard | 8000 |
| SSH | 2222 |
| Telnet | 2323 |
| FTP | 2121 (passive 50000–50009) |
| SMTP | 2525 |
| MySQL | 3306 |
| RDP | 3389 |

All ports are bound to `127.0.0.1`. To expose a honeypot to the internet,
change its `ports:` entry in `docker-compose.yml`, for example
`"0.0.0.0:23:2323"` for Telnet on the standard port. Keep the dashboard
private.

## Try an attack

Play the attacker and follow the breadcrumb trail. Each step uses a
credential found in the previous one:

```bash
# 1. SSH: any password works. Read the files a careless admin left behind.
ssh -p 2222 root@127.0.0.1
#    cat /opt/scripts/nightly_backup.sh    -> FTP account svc_backup
#    cat /var/www/portal/.env               -> database account app_rw

# 2. FTP: the backup account can read the whole backup server
ftp 127.0.0.1 2121                      # svc_backup / B4ckup#Nbl2024
#    get docs/IT_onboarding_checklist.txt   -> IT lead j.harper's password
#    get configs/postfix/sasl_passwd        -> mail relay account

# 3. MySQL: the portal's database account
mysql -h 127.0.0.1 -P 3306 -u app_rw -p   # Nb!app_rw_2024
#    SELECT * FROM ops.ci_credentials;      -> CI deploy account

# 4. Back on SSH: hop to the internal Jenkins server
#    sshpass -p 'd3pl0y-Nbl!' ssh deploy@jenkins-01

# 5. SMTP, RDP and Telnet with what you found
swaks --server 127.0.0.1:2525 --to s.lin@northbridge-logistics.com \
      --auth LOGIN --auth-user relay --auth-password 'Rel@y-Nb-2024'    # never delivered
xfreerdp /v:127.0.0.1:3389 /u:j.harper /d:NORTHBRIDGE /p:'Summer2024!' +auth-only
telnet 127.0.0.1 2323                   # j.harper / Summer2024!
```

Then open the dashboard. The attacker shows up as **critical**, with the
whole path drawn as a story, a kill chain and a set of alerts.

> The pipeline ignores connections whose source is `127.0.0.1` (health
> checks). Through Docker's published ports, attacks from the same machine
> arrive from the Docker network gateway instead (for example `172.18.0.1`),
> so they are recorded.

## Configuration

Settings live in `.env`. The main ones:

| Variable | Default | Purpose |
|---|---|---|
| `POSTGRES_PASSWORD` | (required) | Database password |
| `SEED_SALT` | `cruxtrap-rl-2024` | Salt for the per-session fake filesystems |
| `SMTP_HOSTNAME` | `mail.northbridge-logistics.com` | Name in the SMTP banner |
| `MYSQL_AUTH_MODE` | `accept` | `accept` lets attackers in; `deny` rejects every login |
| `FTP_MASQUERADE_ADDRESS` | (empty) | Public IP announced for passive FTP when exposed to the internet |
| `RL_CONTROL_SHARE` | `0.15` | Share of SSH/Telnet sessions in the static control group |

### GeoIP

The pipeline reads `geoip/GeoLite2-City.mmdb` (mounted into its container).
Private, loopback and documentation addresses are never located: they show as
"Private network". Without the file, GeoIP is simply switched off. To refresh
the database, download GeoLite2 City from MaxMind (free account) and replace
the file. This product includes GeoLite2 data created by MaxMind, available
from https://www.maxmind.com.

## Dashboard

| Page | What it shows |
|---|---|
| **Overview** | Key numbers with trend lines, live network map, threat donut, honeypot cards, 1h / 24h / 7d activity, top alerts, live hostile feed, top attackers |
| **Alerts** | Every alert, filterable by severity |
| **Sessions** | Every connection; the session page has a terminal-style timeline with replay |
| **Attackers** | Per IP: attack story, kill chain, campaign peers, timeline grouped by session, credentials, sessions and alerts |
| **Origins** | GeoIP world map of attacking addresses, top countries and cities, and every address looked up |
| **Campaigns** | Groups of attackers and the evidence that links them |
| **ATT&CK matrix** | Heat map of techniques seen, with example commands |
| **Credentials / Captures** | Top usernames and passwords; captured emails, malicious SQL and file transfers |
| **Infrastructure** | The fake company, planted credentials and lateral moves |
| **RL agent** | Action mix, learning vs. static comparison, shared score table |

Keyboard shortcuts:
- <kbd>Ctrl</kbd>+<kbd>K</kbd> opens search.
- <kbd>?</kbd> lists all shortcuts.
- <kbd>g</kbd> then a letter jumps to a page (for example <kbd>g</kbd> <kbd>t</kbd> for Attackers, <kbd>g</kbd> <kbd>w</kbd> for Origins).
- <kbd>Shift</kbd>+<kbd>T</kbd> switches theme.
- <kbd>/</kbd> filters the current table.

JSON endpoints:
- `/api/stats` and `/api/feed` drive the live counters and hostile feed.
- `/api/activity?range=1h|24h|7d` drives the activity chart.
- `/api/map` drives the network map.

## Security and ethics

A honeypot invites attackers in, so it must never become a tool for them:

- **Nothing is executed.** Every command, query and file is emulated. The SMTP
  relay never delivers mail, and RDP keeps no crackable password hash.
- **Isolated networks.** Honeypots sit on the `ingest` network with Redis only.
  PostgreSQL is on an `internal` network that only the pipeline and dashboard
  can reach.
- **Locked-down containers.** Each runs as a non-root user with a read-only root
  filesystem, all Linux capabilities dropped and `no-new-privileges`.
  Honeypots also have memory and process limits.
- **Private by default.** Every port is bound to localhost until you choose to
  expose it.

Run honeypots only on networks and systems you are allowed to use, and treat
the collected data, which includes attacker IP addresses, as sensitive.

## Development

```bash
pip install -r requirements-dev.txt
pytest          # 105 tests; protocol tests run the honeypots in-process, no Docker needed
ruff check .
```

The tests start each honeypot in-process and check what it records. They also
cover the Q-learning agent, the correlation rules, the attack story and every
dashboard page.

## Project structure

```
cruxtrap/
├── honeypots/
│   ├── infra.py            # the fake company: hosts, staff, breadcrumbs
│   ├── session_helper.py   # shared event emitter
│   ├── ssh/                # asyncssh honeypot, Q-learning agent, fake filesystem, commands, lateral movement
│   ├── telnet/             # Telnet honeypot (reuses the SSH shell and agent)
│   ├── ftp/                # pyftpdlib honeypot
│   ├── smtp/               # Postfix-like SMTP honeypot
│   ├── mysql/              # MySQL wire-protocol honeypot
│   └── rdp/                # RDP honeypot (X.224, TLS, CredSSP, NTLM)
├── pipeline/               # event enricher, GeoIP lookup, correlation (ATT&CK, alerts, campaigns)
├── api/                    # FastAPI dashboard: templates, static JS/CSS, attack story
├── db/schema.sql           # PostgreSQL schema (6 tables)
├── tests/                  # pytest suite
├── geoip/                  # GeoLite2-City database for the Origins tab
├── assets/screenshots/     # images used in this README
└── docker-compose.yml
```

**Tech stack:**
- Backend: Python 3.11 (asyncio), asyncssh, pyftpdlib.
- Data: Redis 7 (Streams), PostgreSQL 16 with asyncpg.
- Dashboard: FastAPI and Jinja2, with vanilla JavaScript and CSS (no build step).
- Deployment: Docker Compose.
- Quality: pytest and ruff.

## Limitations and roadmap

- Correlation is rule-based. Machine-learning anomaly scoring would catch
  behaviour the rules don't describe.
- The reward is a stand-in for "information gained". Proving that learning
  beats the static control group needs a long run on the open internet.
- The services are emulations, so a determined attacker can fingerprint them.
- Planned:
  - more protocols (HTTP, SMB, Redis);
  - deeper Windows emulation;
  - STIX/TAXII export of indicators;
  - several sensors feeding one dashboard.



## License

[MIT](LICENSE)
