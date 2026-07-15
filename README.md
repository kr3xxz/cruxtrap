# CRUXTRAP

A lightweight SSH honeypot with Reinforcement Learning agent and dashboard.

## Architecture

- **cruxtrap-ssh** — asyncssh-based honeypot with Q-learning agent and procedural filesystem
- **postgres** — session/attack/action storage with GeoIP enrichment
- **redis** — event streaming from honeypot to pipeline
- **pipeline** — event consumer: GeoIP lookup + PostgreSQL persistence
- **api** — FastAPI dashboard (Jinja2 + vanilla JS)

## Quick Start

```bash
docker compose up --build -d
ssh -p 2222 root@127.0.0.1  # any password works
open http://127.0.0.1:8000
```

## Project Structure

```
cruxtrap/
├── honeypots/ssh/     # SSH honeypot (RL agent, fake FS, event emitter)
├── pipeline/          # Event enricher (GeoIP + PostgreSQL)
├── api/               # Dashboard (FastAPI, Jinja2, static JS/CSS)
├── db/                # PostgreSQL schema
├── geoip/             # GeoLite2-City.mmdb
└── docker-compose.yml
```
