<div align="center">
  <img src="dashboard/public/logo.svg" alt="CRUXTRAP" width="120" height="120" />
  <h1 align="center">CRUXTRAP</h1>
  <p align="center">
    <strong>A production-grade deception & threat detection platform</strong>
    <br />
    <strong>CI/CD • NFTables Hardening • Automated Deployment • Security Hardening • Database Backups</strong>
    <br />
    8-protocol honeypot farm • ML-powered attack classification • Real-time WAF
    <br />
    Auto-blocking • P2P Federation • STIX intelligence feeds • SOC Investigation Platform
  </p>
  <p>
    <a href="#-architecture">Architecture</a> •
    <a href="#-quick-start">Quick Start</a> •
    <a href="#-api-reference">API Reference</a> •
    <a href="#-components">Components</a> •
    <a href="#-monitoring">Monitoring</a>
  </p>
  <p>
    <img src="https://img.shields.io/badge/python-3.11+-blue?style=flat-square&logo=python" alt="Python 3.11+" />
    <img src="https://img.shields.io/badge/FastAPI-0.115-009688?style=flat-square&logo=fastapi" alt="FastAPI" />
    <img src="https://img.shields.io/badge/license-MIT-yellow?style=flat-square" alt="License MIT" />
    <img src="https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker" alt="Docker" />
    <img src="https://img.shields.io/badge/Helm-0F1689?style=flat-square&logo=helm" alt="Kubernetes (Helm)" />
    <img src="https://img.shields.io/badge/ML-XGBoost%20%2B%20scikit--learn-EC4E3F?style=flat-square" alt="ML: XGBoost + scikit-learn" />
    <img src="https://img.shields.io/badge/PostgreSQL%20(TimescaleDB)-4169E1?style=flat-square&logo=postgresql" alt="PostgreSQL (TimescaleDB)" />
    <img src="https://img.shields.io/badge/tests-285%20passing-success?style=flat-square" alt="Tests (285 passing)" />
    <img src="https://img.shields.io/badge/code%20style-ruff-9651CB?style=flat-square" alt="Code style: ruff" />
    <img src="https://img.shields.io/badge/PRs-welcome-brightgreen?style=flat-square" alt="PRs: welcome" />
  </p>
</div>

---

## Architecture

> **Full PlantUML diagram:** [`docs/architecture.puml`](docs/architecture.puml) — render at [plantuml.com](https://www.plantuml.com/plantuml/uml/SyfFKj2rKt3CoKnELR1Io4ZDoSa70000) or with `plantuml -tsvg docs/architecture.puml`.

```
  Internet / Attacker
       │
       ├──► WAF (:8081) ──► HTTP
       ├──► SSH  (:2222)
       ├──► HTTP (:8080)
       ├──► FTP  (:2121)
       ├──► MySQL(:3307)
       ├──► Redis(:6380)
       ├──► Telnet(:2323)
       ├──► RDP  (:3389)
       └──► SMB  (:1445)
              │
              ▼
       ┌─────────────┐
       │  Redis 7    │◄── honeypot:events stream
       │  Streams    │
       └──────┬──────┘
              │
              ▼
       ┌─────────────────────────────────────────┐
       │  Pipeline (27 async processors)         │
       │  Logger → Enricher → Correlator → Scorer│
       │  → Blocker → Fingerprinter → MITRE      │
       │  → AlertDispatcher → Forecaster → ...   │
       │  SessionRecorder → CampaignClusterer    │
       │  CrossSessionCorrelator → ThreatIntel   │
       └──────────────────┬──────────────────────┘
              │                        │
              ▼                        ▼
       ┌──────────────┐      ┌──────────────────┐
       │  PostgreSQL  │      │  FastAPI :8000   │
       │  TimescaleDB │◄────►│  95+ endpoints   │
       │  12 tables   │      │  21 routers      │
       └──────────────┘      └────────┬─────────┘
                                     │
                                     ▼
                            ┌──────────────────┐
                            │  React + TS      │
                            │  Dashboard :5173 │
                            │  35+ components  │
                            └──────────────────┘
```

### Layer Overview

| Layer | Technology | Purpose |
|-------|-----------|---------|
| **Deception** | 8 custom honeypots + WAF | Full protocol emulation, credential capture, rate limiting |
| **Event Bus** | Redis 7 Streams | Durable event pipeline with consumer groups |
| **Pipeline** | 27 async Python processors | Enrich, correlate, score, block, fingerprint, forecast, federate |
| **ML Engine** | Random Forest + XGBoost + Isolation Forest + SHAP | 10-class attack classification, anomaly detection, explainability |
| **Storage** | TimescaleDB (PostgreSQL 16) | Hypertables for time-series, JSONB for flexible schemas |
| **API** | FastAPI (21 routers) | REST + WebSocket, Prometheus metrics, rate limiting |
| **Dashboard** | React 18 + TypeScript + Vite | 35+ components, glassmorphism UI, real-time updates |
| **Monitoring** | Prometheus + Grafana | Pre-built dashboards for attacks, pipeline, honeypots |

### Honeypot Matrix

| Honeypot | Emulates | Port | Protocol | Lines | Notable Features |
|----------|----------|------|----------|-------|-----------------|
| **SSH** | OpenSSH 8.9p1 Ubuntu | 2222 | SSH-2.0 | Config-driven | 755-file fs, auth logs, bash histories |
| **HTTP** | WordPress 6.x | 8080 | HTTP/1.1 | 500+ | 20+ routes, brute-force lockdown, WP-JSON |
| **FTP** | ProFTPD 1.3.5e | 2121 | FTP | 1004 | 50+ commands, MLSD/MLST, TLS simulation |
| **MySQL** | MySQL 5.7.38 | 3307 | Wire protocol | 1592 | Prepared stmts, 200+ status vars, auth challenge |
| **Redis** | Redis 7.2.4 | 6380 | RESP | 1321 | 152 fake keys, 30+ commands, SLOWLOG |
| **Telnet** | Cisco IOS-like | 2323 | RFC 854 | 1769 | 90+ commands, 4 privilege levels |
| **RDP** | Windows Server 2022 | 3389 | RDP 8.0 | 2589 | TLS + CredSSP/NLA, 15 capability sets |
| **SMB** | Windows 10/Server 2022 | 1445 | SMB 3.1.1 | 1846 | 6 shares, named pipes, RAP |

---

## Quick Start

### Prerequisites

- Docker & Docker Compose v2
- Git
- 4+ CPU cores, 8GB+ RAM recommended

### 1. Clone & Start

```bash
git clone <repo-url> cruxtrap
cd cruxtrap
```

### 2. Create `.env` (optional)

```env
POSTGRES_DB=cruxtrap
POSTGRES_USER=cruxtrap
POSTGRES_PASSWORD=changeme_pr0ducti0n
```

### 3. Launch Everything

```bash
make up
```

This builds and starts all 18 services. First build takes 5-10 minutes.

### 4. Seed Training Data

```bash
make seed      # Generate synthetic attack events
make train     # Train ML models (RF + XGBoost + IF)
```

### 5. Access the Dashboard

| Service | URL | Credentials |
|---------|-----|-------------|
| Dashboard | http://localhost:5173 | — |
| API | http://localhost:8000/docs | — |
| Grafana | http://localhost:3000 | admin / admin |

### 6. Send Test Traffic

```bash
# Test HTTP honeypot
curl http://localhost:8080/wp-login.php

# Test WAF blocking
curl "http://localhost:8081/?id=1'%20OR%20'1'='1"

# Test SSH
ssh -p 2222 root@localhost

# Test FTP
ftp localhost 2121  # user: ftpuser / pass: ftpuser
```

---

## Makefile Commands

```bash
make up          # Start all services (build if needed)
make down        # Stop all services
make build       # Rebuild all containers
make restart     # Restart all services
make logs        # Tail logs from all services
make logs-%      # Tail logs from specific service (e.g., make logs-api)
make seed        # Generate synthetic attack events
make train       # Train ML classification model
make lint        # Syntax-check all Python files
make test        # Run all tests
make ps          # Show service status
make clean       # Remove all containers + volumes
```

---

## Dashboard Screenshots

> *Actual screenshots from a running deployment.*

### Attack Monitoring

| View | Description |
|------|-------------|
| **Live Attack Feed** | Real-time event stream with severity colors, search, filters, auto-scroll |
| **Stats Cards** | Animated counters for total attacks, unique IPs, top attack type, active honeypots |
| **Geo Map** | Leaflet heatmap with protocol filters, per-country density grid |
| **Attack Timeline** | Stacked bar chart (Recharts) with 24h attack type breakdown |
| **Top Attackers** | Ranked IP table with TOR badges, country flags, Block action button |

### Intelligence & Analysis

| View | Description |
|------|-------------|
| **MITRE ATT&CK Matrix** | 14-tactic grid with technique cards, drill-down detail |
| **Campaign View** | Cross-honeypot campaigns with severity gradients, timeline breadcrumbs |
| **Threat Intel Feed** | Summaries, top IPs, MITRE heatmap, APT attribution, trend analysis |
| **Forecast Widget** | Area chart with confidence band, per-attack-type predictions |
| **Payload Scanner** | YARA/ClamAV results, IOC extraction, hash analysis |

### SOC Investigation Platform

| View | Description |
|------|-------------|
| **Attacker Dossier** | IP search, risk score (5 dimensions), reputation, campaigns, tools, commands |
| **Attack Story** | AI-generated narrative with objectives, tactics, evidence grid |
| **Investigation Timeline** | MITRE phase-colored timeline with expandable technique details |
| **Session Evidence** | 10-tab viewer: Commands, Files, URLs, Credentials, IOCs, MITRE, AI |
| **Replay Console** | Session playback with speed controls (0.5x–8x), timeline scrubber |
| **Attacker Relationship Graph** | SVG force-directed graph with 8 node types, pan/zoom/filter |
| **Attack Path Viewer** | 7-stage reconstructed chain (Internet → Protocol → Auth → ... → Exfil) |

### Enterprise Features

| View | Description |
|------|-------------|
| **Enterprise Network Viz** | Infrastructure graph with IP/domain/tool/technique/campaign nodes |
| **Deception Detection** | VM/sandbox/filesystem/timing indicator breakdown |
| **IOC Explorer** | 13-type filter, text search, time range, CSV export |
| **CruXDR Status** | Sigma/YARA rule sync status, rule validator |
| **Threat Dashboard** | Campaigns, emerging threats, malware, gap analysis |
| **AI Summaries** | Executive/SOC/Technical/IOC scope-aware reports |

---

## API Reference

### Core

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/health` | Service health + PG/Redis/ML status |
| `GET` | `/api/metrics` | Prometheus metrics |
| `WS` | `/ws` | Real-time event stream |

### Dashboard

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/dashboard/summary` | Aggregated attack stats |
| `GET` | `/api/dashboard/timeline` | 24h timeline breakdown |
| `GET` | `/api/dashboard/geo` | Geographic event distribution |
| `GET` | `/api/dashboard/honeypots` | Per-honeypot status + counts |
| `GET` | `/api/dashboard/attackers/top` | Top attacking IPs |

### Attacks & Sessions

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/attacks` | Paginated attack list |
| `GET` | `/api/attacks/:id` | Single attack detail |
| `GET` | `/api/sessions` | Session recording list |
| `GET` | `/api/sessions/:id` | Session detail with actions |
| `DELETE` | `/api/sessions/:id` | Delete a session |
| `GET` | `/api/sessions/:id/export` | Export as JSONL or CSV |
| `GET` | `/api/campaigns` | Cross-honeypot campaigns |
| `GET` | `/api/geo/heatmap` | Heatmap intensity points |

### Security

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/blocked-ips` | List blocked IPs |
| `POST` | `/api/blocked-ips` | Block an IP |
| `DELETE` | `/api/blocked-ips/:ip` | Unblock an IP |
| `GET` | `/api/waf/blocked` | WAF blocked requests |
| `GET` | `/api/waf/stats` | WAF statistics |
| `GET` | `/api/reputation/top` | Top attacker reputation scores |
| `GET` | `/api/reputation/:ip` | Single IP reputation |

### Intelligence

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/mitre/matrix` | MITRE ATT&CK mappings |
| `GET` | `/api/stix/feed` | STIX 2.1 intelligence bundle |
| `GET` | `/api/forecast` | ARIMA attack forecast |
| `GET` | `/api/canary/events` | Canary token triggers |
| `GET` | `/api/intelligence/health` | Intel pipeline status |

### ML

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ml/model-info` | Model performance metrics |
| `POST` | `/api/ml/predict` | Classify an attack sample |

### Federation

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/federation/peers` | List federation peers |
| `POST` | `/api/federation/peers` | Add a peer |
| `GET` | `/api/federation/sightings` | Shared threat sightings |

### Enterprise

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/enterprise/correlations` | Cross-session correlations |
| `GET` | `/api/enterprise/correlations/:session_id` | Correlations for session |
| `GET` | `/api/enterprise/campaigns` | Campaign clusters |
| `GET` | `/api/enterprise/campaigns/:id` | Single campaign detail |
| `GET` | `/api/enterprise/threat-intel/current` | Current intel feed |
| `GET` | `/api/enterprise/threat-intel/history` | Historical intel |
| `GET` | `/api/enterprise/threat-intel/export` | Export as STIX/MISP |
| `GET` | `/api/enterprise/deception-detection` | Deception detection list |
| `POST` | `/api/enterprise/replay` | Trigger attack replay |
| `GET` | `/api/enterprise/replay/test-cases` | Generated test cases |
| `GET` | `/api/enterprise/cruxdr/status` | CruXDR sync status |
| `POST` | `/api/enterprise/cruxdr/validate-sigma` | Validate Sigma rule |

### Investigation

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/investigation/dossier/:ip` | Full attacker dossier |
| `GET` | `/api/investigation/story/:id` | AI attack narrative |
| `GET` | `/api/investigation/timeline/:id` | MITRE-phase timeline |
| `GET` | `/api/investigation/evidence/:id` | Extracted evidence |
| `GET` | `/api/investigation/summary/:id` | Text summary |
| `GET` | `/api/investigation/graph/:ip` | Attacker relationship graph |
| `GET` | `/api/investigation/attack-path/:session_id` | 7-stage attack chain |

### Threat Platform

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/enterprise/threat-dashboard` | Aggregated threat overview |
| `POST` | `/api/enterprise/malware/analyze` | Analyze malware sample |
| `GET` | `/api/enterprise/gap-analysis` | Detection coverage gaps |
| `GET` | `/api/enterprise/iocs` | Search IOC database |
| `GET` | `/api/enterprise/iocs/stats` | IOC type distribution |
| `POST` | `/api/enterprise/search/natural` | Natural language search |
| `POST` | `/api/enterprise/summaries/generate` | AI summaries |
| `GET` | `/api/enterprise/playbook/generate` | Generate SOC playbook |
| `GET` | `/api/enterprise/runbook/generate` | Generate incident runbook |

---

## Tech Stack

### Backend
- **Python 3.11** — asyncio, asyncpg, aiohttp
- **FastAPI** — 95+ REST endpoints + WebSocket
- **TimescaleDB (PostgreSQL 16)** — hypertables for time-series attack data
- **Redis 7** — Streams for event pipeline + caching
- **Prometheus** — metrics exposition

### Frontend
- **React 18** + TypeScript + Vite
- **Recharts** — timeline, forecast charts
- **Leaflet** — geographic heatmap
- **Framer Motion** — smooth animations

### ML
- **scikit-learn** — Random Forest (10-class), Isolation Forest
- **xgboost** — Gradient boosting ensemble
- **statsmodels** — ARIMA forecasting
- **SHAP** — model explainability

### DevOps
- **Docker Compose** — 18 services, production overlay
- **Prometheus + Grafana** — monitoring stack
- **Nginx** — dashboard serving, reverse proxy
- **GitHub Actions** — CI with lint + test + build

---

## Monitoring

The API exposes Prometheus metrics at `/api/metrics`:

```
# HELP api_requests_total Total API requests
# TYPE api_requests_total counter
api_requests_total{method="GET",endpoint="/api/health"} 42
api_requests_total{method="POST",endpoint="/api/blocked-ips"} 5
```

### Grafana Dashboards

Pre-built dashboards are available at `grafana/dashboards/`:

| Dashboard | Description |
|-----------|-------------|
| `attack_overview.json` | Attack rate, top IPs, honeypot distribution |
| `pipeline_monitoring.json` | Pipeline health, event throughput, latency |
| `honeypot_detail.json` | Per-protocol metrics, connection rates |

Import them from Grafana UI → Dashboards → Import, or they auto-provision when using the included compose profile:

```bash
docker compose --profile monitoring up -d
```

---

## Testing

```bash
# Backend tests (253+ passing)
make test

# Frontend tests
cd dashboard && npx vitest run

# All tests with coverage
cd dashboard && npx vitest run --coverage
```

| Suite | Tests | Scope |
|-------|-------|-------|
| API | 103 | 21 routers, ~95 endpoints (accepts 503 for DB-dep) |
| Pipeline | 59 | 27 modules: fingerprinter, MITRE, forecast, cleanup, ... |
| Session System | 46 | Recording, tool detection, export, severity |
| Enterprise | 16 | Similarity, clustering, fingerprinting, vectors |
| Correlator | 3 | Campaign correlation, cross-honeypot |
| ML | 6 | Model loading, prediction, feature extraction |
| **Frontend** | **52** | **15 test files: hooks + 12 component suites** |

**Total: 285 passing tests**

---

## Project Structure

```
.
├── api/                    # FastAPI (21 routers, 95+ endpoints)
│   ├── routers/            # blocking, sessions, investigation, threat_platform, ...
│   ├── dependencies.py     # DB, Redis, ML singletons
│   └── main.py             # App entry + lifespan
├── dashboard/              # React + TypeScript SPA (35+ components)
│   ├── src/
│   │   ├── components/     # Core dashboard components
│   │   ├── threat/         # Threat Platform components (7)
│   │   ├── investigation/  # Investigation components (5)
│   │   ├── hooks/          # useDashboardData, useWebSocket
│   │   ├── api/            # Typed API client
│   │   └── types/          # TypeScript interfaces
│   └── Dockerfile
├── deception/              # Deception engine (11 files, ~7000 lines)
├── honeypots/              # 8 custom honeypots
│   ├── http/ ftp/ mysql/ redis/ telnet/ rdp/ smb/ smtp/
│   └── ssh/                # Cowrie config + fake filesystem
├── pipeline/               # 27 async stream processors
├── ml/                     # RF + XGBoost + IF + SHAP training
├── waf/                    # Reverse proxy WAF (13 rules)
├── integration/            # CruXDR sync bridge
├── intelligence/           # Correlation engine, clustering, similarity
├── db/                     # SQL migrations (6 files)
├── grafana/                # Pre-built dashboards
├── docs/                   # Architecture diagram (PlantUML)
├── tests/                  # 100+ backend tests
├── docker-compose.yml      # 18 services
└── Makefile                # Developer commands
```
---

## Project Status

**Production-ready.** CRUXTRAP is a fully operational deception platform running **18 services** across 8 honeypot protocols, a 27-processor async pipeline, ML-driven classification (XGBoost + Random Forest + Isolation Forest), real-time WAF, P2P federation, and a full SOC investigation dashboard with 35+ React components.

The project is actively maintained and used for security research, detection engineering, and purple-team exercises.

---

## Documentation

| Resource | Description |
|----------|-------------|
| [`docs/openapi/`](docs/openapi/) | OpenAPI 3.0 spec (JSON + interactive HTML) |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Full threat model — assets, adversaries, attack trees |
| [`docs/INTERVIEW_NOTES.md`](docs/INTERVIEW_NOTES.md) | SOC analyst interview findings and UX decisions |
| [`docs/architecture.puml`](docs/architecture.puml) | PlantUML architecture diagram (render with `plantuml -tsvg`) |
| [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) | Step-by-step demonstration walkthrough |

See the [API Reference](#-api-reference) section above for the complete endpoint catalog.

---

## Contributing

We welcome contributions! Please see [`CONTRIBUTING.md`](CONTRIBUTING.md) for:

- Development setup and quick start
- Running tests and code style (ruff)
- Pull request process and commit conventions

---

## License

Distributed under the MIT License. See [`LICENSE`](LICENSE) for more information.

---

<p align="center">
  Built for research & educational purposes.
  <br />
  <a href="https://github.com/anomalyco/opencode">OpenCode</a> •
  <a href="CONTRIBUTING.md">Contributing</a> •
  <a href=".github/ISSUE_TEMPLATE/bug_report.md">Report Bug</a> •
  <a href=".github/ISSUE_TEMPLATE/feature_request.md">Request Feature</a>
</p>
