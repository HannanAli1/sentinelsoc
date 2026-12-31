# SentinelSOC

[![CI](https://github.com/HannanAli1/sentinelsoc/actions/workflows/ci.yml/badge.svg)](https://github.com/HannanAli1/sentinelsoc/actions/workflows/ci.yml)

**SentinelSOC** is a lightweight Security Operations Center (SOC) dashboard for real-time authentication and network log monitoring. It ingests structured security events through a FastAPI backend, scores them with an **Isolation Forest** anomaly detection engine (`scikit-learn`), persists alerts in SQLite (or PostgreSQL via SQLAlchemy), and streams live alerts over WebSockets to a React + TypeScript + Tailwind CSS dashboard.

---

## Architecture

```mermaid
flowchart LR
    G[Synthetic Log Generator / External Collectors] -->|POST /api/logs| API[FastAPI Ingestion Service]
    API --> DET[Isolation Forest + Heuristic Scorer]
    DET -->|Persist Events & Alerts| DB[(SQLite / PostgreSQL)]
    DET -->|Anomalies| WS[WebSocket Broadcaster /ws/alerts]
    WS -->|Live Alert Stream| UI[React + TypeScript + Tailwind Dashboard]
    UI -->|Triage, Analytics, Log Search & Simulation REST Calls| API
```

---

## Features

- **Real-time Log Ingestion**: Single and batch ingestion of authentication and network flow events (`POST /api/logs`).
- **ML Anomaly Detection**: Unsupervised `IsolationForest` trained on normal traffic baselines, paired with explainable rule tags (`high_failed_auth`, `port_scan_burst`, `large_outbound_transfer`, `off_hours_access`, `suspicious_destination_port`).
- **Live Alert Streaming**: Instant WebSocket broadcast (`/ws/alerts`) pushes newly flagged anomalies to connected SOC analysts.
- **Built-in Traffic Simulator**: Trigger realistic benign traffic or simulated attack bursts (SSH brute force, port scans, data exfiltration, credential stuffing) directly from the UI or API (`POST /api/simulate`).
- **Alert Triage Workflow**: Filter by severity or status and transition alerts between `open`, `acknowledged`, `resolved`, and `false_positive`.
- **Analytics Charts**: Recharts timeline of events and alerts by severity over UTC time, with selectable ranges and event types, plus an alert severity distribution.
- **Log Explorer**: Browse all ingested events with pagination, inspect event details, and filter by source or destination IP, event type, anomaly detection, and keywords. Open matching logs directly from the alert inspector.
- **Containerized Stack**: Ready to run locally or with Docker Compose.

---

## Tech Stack

- **Backend**: Python 3.11+, FastAPI, Uvicorn, SQLAlchemy 2.0, Pydantic v2, scikit-learn, NumPy
- **Database**: SQLite (default, zero-config with WAL mode) — SQLAlchemy-ready for PostgreSQL
- **Frontend**: React, TypeScript, Vite, Tailwind CSS, Recharts
- **Testing**: pytest, httpx / FastAPI TestClient
- **Deployment**: Docker & Docker Compose

---

## Quick Start

### Option 1: Docker Compose

```bash
docker compose up --build
```

- Dashboard: `http://localhost:5173`
- API & OpenAPI Docs: `http://localhost:8000/docs`

### Option 2: Local Development

#### Backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
uvicorn app.main:app --reload --port 8000
```

Run the test suite:

```bash
cd backend
pytest -v
```

#### Frontend

```bash
cd frontend
npm install
npm run dev
```

---

## API Overview

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Service health check and model readiness |
| `POST` | `/api/logs` | Ingest one or more auth/network log events and score for anomalies |
| `GET` | `/api/logs` | Browse stored logs, newest first, with `page` and `page_size` (max 100). Filter by `ip` (source or destination), `source_ip`, `dest_ip`, `event_type`, `is_anomaly`, `q` (message, username, action), and `start` / `end` |
| `POST` | `/api/simulate` | Generate and ingest synthetic traffic with configurable attack ratio |
| `GET` | `/api/alerts` | List alerts with optional `severity`, `status`, and `limit` filters |
| `PATCH` | `/api/alerts/{id}` | Update alert triage status (`open`, `acknowledged`, `resolved`, `false_positive`) |
| `GET` | `/api/stats` | Aggregate metrics (total logs, open alerts, severity breakdown, anomaly rate) |
| `GET` | `/api/stats/timeline` | Events and alerts in UTC time buckets. Accepts `bucket_minutes`, `buckets` (number of buckets), `event_type`, `anchor` (`latest` event by default, or `now`), and an explicit `end` |
| `WS` | `/ws/alerts` | Real-time WebSocket stream of newly detected anomalies |

---

The timeline ends by default at the latest stored event, because simulated events are spread across the UTC day and may have timestamps later than the current time. Both events and alerts are bucketed by event timestamp. Empty buckets are returned with zero counts.

## Roadmap

- [x] Project scaffold, Docker Compose, and architecture documentation
- [x] Synthetic auth & network log generator with attack scenarios
- [x] Isolation Forest anomaly detection engine with explainable reason tags & tests
- [x] FastAPI ingestion API, SQLite persistence, and WebSocket alert streaming
- [x] React + TypeScript + Tailwind SOC dashboard with live feed & triage controls
- [x] Time-series anomaly & severity charts (Recharts)
- [x] Log Explorer with IP/event-type search
- [ ] Model retraining endpoint & configurable contamination threshold
- [ ] PostgreSQL production profile & exported JSON/CSV incident reports
- [ ] Dashboard screenshots & live deployed demo

---

## License

MIT — see [LICENSE](LICENSE).
