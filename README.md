<div align="center">
  <img src="dashboard/public/logo.svg" alt="CruXTrap" width="120" height="120" />
  <h1 align="center">CruXTrap</h1>
  <p align="center">
    <strong>A production-grade deception & threat detection platform</strong>
    <br />
    Multi-protocol honeypot farm • ML-powered attack classification • Real-time WAF
    <br />
    Auto-blocking • P2P Federation • STIX intelligence feeds • Prometheus metrics
  </p>
  <p>
    <a href="#-architecture">Architecture</a> •
    <a href="#-quick-start">Quick Start</a> •
    <a href="#-api-reference">API Reference</a> •
    <a href="#-components">Components</a> •
    <a href="#-monitoring">Monitoring</a>
  </p>
  <p>
    <img src="https://img.shields.io/badge/python-3.11-blue?logo=python" alt="Python 3.11" />
    <img src="https://img.shields.io/badge/docker-compose-2496ED?logo=docker" alt="Docker Compose" />
    <img src="https://img.shields.io/badge/react-18-61DAFB?logo=react" alt="React 18" />
    <img src="https://img.shields.io/badge/fastapi-0.115-009688?logo=fastapi" alt="FastAPI" />
    <img src="https://img.shields.io/badge/postgresql-16-4169E1?logo=postgresql" alt="PostgreSQL 16" />
    <img src="https://img.shields.io/badge/license-MIT-green" alt="License MIT" />
    <img src="https://img.shields.io/badge/stability-stable-success" alt="Stability" />
  </p>
</div>

---

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         Internet                                   │
└──────────────────┬──────────────────────────────────────────────────┘
                   │
    ┌──────────────┼──────────────┬──────────────┬──────────────────┐
    ▼              ▼              ▼              ▼                  ▼
┌───────┐   ┌──────────┐   ┌─────────┐   ┌──────────┐   ┌──────────┐
│  WAF  │   │  SSH     │   │  HTTP   │   │ FTP/Mysql│   │Telnet/RDP│
│ :8081 │   │ :2222    │   │ :8080   │   │ :2121/.. │   │ :2323/.. │
│(proxy)│   │(Cowrie)  │   │(FlaskWP)│   │(custom)  │   │(custom)  │
└───┬───┘   └──────────┘   └─────────┘   └──────────┘   └──────────┘
    │                          │
    └──────────┬───────────────┘               ┌──────────────────┐
               ▼                               │  Grafana :3000   │
        ┌──────────┐                           │  Prometheus      │
        │  Redis   │◄──────── events ──────────│ (optional)       │
        │  :6379   │                           └──────────────────┘
        └────┬─────┘
             │
             ▼
    ┌────────────────┐
    │   Pipeline     │
    │ ┌────────────┐ │
    │ │ Enricher   │ │── GeoIP, Tor, AbuseIPDB
    │ │ Correlator │ │── Cross-honeypot campaign detection
    │ │ Scorer     │ │── Attacker reputation scoring
    │ │ Blocker    │ │── Auto-block with iptables
    │ │ Forecaster │ │── ARIMA attack forecasting
    │ │ Federation │ │── P2P gossip protocol
    │ │ Payload    │ │── ClamAV + YARA scanning
    │ └────────────┘ │
    └───────┬────────┘
            │
            ▼
    ┌────────────────┐        ┌──────────────┐
    │  PostgreSQL    │        │  Dashboard   │
    │  TimescaleDB   │◄──────►│  React + TS  │
    │  :5432         │        │  :5173       │
    └────────────────┘        └──────────────┘
            ▲
            │
    ┌───────┴────────┐
    │  FastAPI :8000 │
    │  30+ endpoints │
    └────────────────┘
```

### Component Matrix

| Service | Protocol | Port | Base Image | Lines |
|---------|----------|------|-----------|-------|
| **SSH** | SSH-2.0 | 2222 | cowrie/cowrie | Config-driven |
| **HTTP** | WordPress | 8080 | Python Flask | 500+ |
| **FTP** | ProFTPD 1.3.5e | 2121 | Python pyftpdlib | 1004 |
| **MySQL** | MySQL 5.7.38 | 3307 | Python asyncio | 1592 |
| **Redis** | RESP v7.2.4 | 6380 | Python asyncio | 1321 |
| **Telnet** | RFC 854 | 2323 | Python asyncio | 1769 |
| **RDP** | RDP 8.0 | 3389 | Python asyncio | 2589 |
| **SMB** | SMB 3.1.1 | 1445 | Python asyncio | 1846 |
| **WAF** | Reverse proxy | 8081 | Python aiohttp | 160 |
| **Pipeline** | Stream processor | — | Python asyncio | 7 modules |
| **API** | REST + WebSocket | 8000 | FastAPI | 15 routers |
| **Dashboard** | React SPA | 5173 | React + TS | 19 components |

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

```bash
POSTGRES_DB=cruxtrap
POSTGRES_USER=cruxtrap
POSTGRES_PASSWORD=changeme_pr0ducti0n
```

### 3. Launch Everything

```bash
make up
```

This builds and starts all 14 services. First build takes 5-10 minutes.

### 4. Seed Training Data

```bash
make seed      # Generate synthetic attack events
make train     # Train the ML classification model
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

## API Reference

### Core Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/health` | Service health + status |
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

### Attacks

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/attacks` | Paginated attack list |
| `GET` | `/api/attacks/:id` | Single attack detail |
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
| `GET` | `/api/reputation/top` | Top attacker reputation |

### Intelligence

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/mitre/matrix` | MITRE ATT&CK mappings |
| `GET` | `/api/stix/feed` | STIX 2.1 intelligence bundle |
| `GET` | `/api/forecast` | ARIMA attack forecast |
| `GET` | `/api/canary/events` | Canary token triggers |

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

## Honeypot Details

All custom honeypots are built with:
- **Full protocol emulation** — not just banner grabbing, but complete wire protocol handshakes
- **Realistic file systems** — fake Linux/Windows files with realistic content
- **Credential capture** — all passwords, tokens, and payloads logged to Redis Streams
- **Event publishing** — every interaction becomes a structured event in the pipeline
- **Rate limiting & backoff** — exponential backoff per IP to slow down brute force

| Honeypot | Emulates | Notable Features |
|----------|----------|-----------------|
| SSH | OpenSSH 8.9p1 Ubuntu | 755-file filesystem, auth logs, bash histories |
| HTTP | WordPress 6.x | 20+ routes, brute-force lockdown, WP-JSON API |
| FTP | ProFTPD 1.3.5e | 50+ commands, MLSD/MLST, TLS simulation |
| MySQL | MySQL 5.7.38 | Full wire protocol, prepared statements, 200+ status vars |
| Redis | Redis 7.2.4 | 152 fake keys, 30+ commands, SLOWLOG, CLIENT |
| Telnet | Cisco IOS-like | 90+ commands, 4 privilege levels, tab completion |
| RDP | Windows Server 2022 | TLS + CredSSP/NLA, 15 capability sets |
| SMB | Windows 10/Server 2022 | SMB 3.1.1, 6 shares, named pipes, RAP |

---

## Tech Stack

### Backend
- **Python 3.11** — asyncio, asyncpg, aiohttp
- **FastAPI** — 30+ REST endpoints + WebSocket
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
- **statsmodels** — ARIMA forecasting
- **SHAP** — model explainability

### DevOps
- **Docker Compose** — 14 services, production overlay
- **Prometheus + Grafana** — monitoring stack
- **Nginx** — dashboard serving, reverse proxy

---

## Project Structure

```
.
├── api/                  # FastAPI application (15 routers)
│   ├── routers/          # blocking, reputation, forecast, payloads, waf, ...
│   ├── dependencies.py   # DB, Redis, ML singletons
│   └── main.py           # App entry + lifespan
├── dashboard/            # React + TypeScript SPA
│   ├── src/
│   │   ├── components/   # 19 React components
│   │   ├── hooks/        # useDashboardData, useWebSocket
│   │   ├── api/          # API client
│   │   └── types/        # TypeScript interfaces
│   └── Dockerfile
├── honeypots/            # 8 custom honeypots (1 per subdir)
│   ├── http/             # Flask WordPress
│   ├── ftp/              # pyftpdlib ProFTPD
│   ├── mysql/            # asyncio wire protocol
│   ├── redis/            # asyncio RESP protocol
│   ├── telnet/           # asyncio RFC 854 + 90+ commands
│   ├── rdp/              # asyncio RDP stack (2589 lines)
│   └── smb/              # asyncio SMB2/3 stack (1846 lines)
├── honeypots/ssh/        # Cowrie config + fake filesystem
├── ml/                   # ML training + classifier
├── pipeline/             # 7 async stream processors
├── waf/                  # Reverse proxy WAF (13 rules)
├── grafana/              # Pre-built dashboards
│   └── dashboards/       # JSON dashboard definitions
├── docker-compose.yml    # 14 services
└── Makefile              # Developer commands
```

---

## License

Distributed under the MIT License. See `LICENSE` for more information.

---

<p align="center">
  Built for research & educational purposes.
  <br />
  <a href="https://github.com/anomalyco/opencode">OpenCode</a> •
  <a href="#">Report Bug</a> •
  <a href="#">Request Feature</a>
</p>
