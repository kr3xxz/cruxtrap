# CRUXTRAP

A multi-protocol honeypot platform. Six fake services record what attackers
do; a pipeline enriches the events with GeoIP and stores them in PostgreSQL;
a dashboard shows sessions, captured credentials, emails, SQL and the
reinforcement-learning agent's decisions.

## Honeypots

| Service | Port (host) | What it pretends to be | What it captures |
|---|---|---|---|
| **SSH** | 2222 | Ubuntu 22.04 server (asyncssh) | credentials, interactive and `ssh host 'cmd'` commands |
| **Telnet** | 2323 | Ubuntu / BusyBox device | credentials, shell commands, IoT-bot probes (`/bin/busybox XYZ`, `enable`, `shell`) |
| **FTP** | 2121 | ProFTPD server with decoy files | credentials, commands, uploads/downloads, path traversal |
| **HTTP** | 8080 | WordPress site | requests, login attempts, scanner probes |
| **SMTP** | 2525 | Postfix mail server / open relay | AUTH credentials, sender, recipients, subject, URLs, body preview — nothing is delivered |
| **MySQL** | 3306 | MySQL 8.0 with tempting databases | usernames, challenge-response hash (hashcat mode 11200), every query; flags file read/write, UDF exec, credential dumps |

The SSH and Telnet shells share the same fake filesystem, command emulator,
command classifier and Q-learning agent, which picks a response for each
command (`ALLOW`, `DELAY`, `FAKE`, `INSULT`, `BLOCK`). Each honeypot keeps its
own agent state.

## Architecture

```
honeypots ──► Redis stream honeypot:events ──► pipeline (GeoIP) ──► PostgreSQL ──► api (dashboard)
```

- **honeypots/** — one container per protocol. All but SSH use
  `honeypots/session_helper.py` to emit events.
- **pipeline/** — reads the stream as a consumer group and writes
  `attackers`, `sessions` and `session_actions`.
- **api/** — FastAPI + Jinja2 dashboard (no build step): overview with
  per-honeypot cards, 24-hour activity chart and hostile-activity feed;
  sessions with a terminal-style timeline; attacker profiles; captured
  credentials; captures (emails, malicious SQL, file transfers); RL agent
  decisions. Dark and light themes, live counters, instant table search
  (press `/`), responsive down to phone width.
- **db/schema.sql** — applied by the pipeline at startup; safe to re-run on
  older databases.

## Quick start

```bash
cp .env.example .env            # set POSTGRES_PASSWORD
docker compose up --build -d
open http://127.0.0.1:8000      # dashboard
```

Try the honeypots:

```bash
ssh -p 2222 root@127.0.0.1                    # any password
telnet 127.0.0.1 2323                         # first try fails unless it's a common default like root/admin
mysql -h 127.0.0.1 -P 3306 -u root -p         # any password
swaks --server 127.0.0.1:2525 --to a@b.example --auth LOGIN --auth-user x --auth-password y
curl http://127.0.0.1:8080/wp-login.php
ftp 127.0.0.1 2121                            # see honeypots/ftp/config.py for accepted logins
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
│   ├── session_helper.py   # shared event emitter (all honeypots but SSH)
│   ├── ssh/                # asyncssh honeypot, RL agent, fake FS, command emulator
│   ├── telnet/             # Telnet honeypot (reuses ssh/ shell + agent)
│   ├── ftp/                # pyftpdlib honeypot
│   ├── http/               # Flask WordPress honeypot
│   ├── smtp/               # Postfix-like SMTP honeypot
│   └── mysql/              # MySQL wire-protocol honeypot
├── pipeline/               # event enricher (GeoIP + PostgreSQL)
├── api/                    # dashboard
├── db/                     # PostgreSQL schema
├── tests/                  # pytest suite
├── geoip/                  # GeoLite2-City.mmdb
└── docker-compose.yml
```
