# SentinelSOC

[![CI](https://github.com/HannanAli1/sentinelsoc/actions/workflows/ci.yml/badge.svg)](https://github.com/HannanAli1/sentinelsoc/actions/workflows/ci.yml)

**SentinelSOC** is a full-stack Security Operations Center (SOC) dashboard for real-time authentication and network log monitoring. It ingests structured security events through a FastAPI backend, scores them with an **Isolation Forest** anomaly detection engine (`scikit-learn`), persists events and alerts in SQLite (or PostgreSQL via SQLAlchemy 2.0), and streams live alerts over WebSockets to a React + TypeScript + Tailwind CSS dashboard.

---

## Architecture

```mermaid
flowchart LR
    G[Synthetic Log Generator / External Collectors] -->|POST /api/logs| API[FastAPI Ingestion Service]
    API --> DET[Isolation Forest + Heuristic Scorer]
    DET -->|Persist Events & Alerts| DB[(SQLite / PostgreSQL)]
    DET -->|Anomalies| WS[WebSocket Broadcaster /ws/alerts]
    WS -->|Live Alert Stream| UI[React + TypeScript + Tailwind Dashboard]
    UI -->|Triage, Analytics, Model Tuning & Export| API
```

---

## Features

- **Real-Time Log Ingestion**: Single and batch ingestion of authentication and network flow events (`POST /api/logs`).
- **ML Anomaly Detection & Live Tuning**: Unsupervised `IsolationForest` paired with explainable SOC reason tags (`high_failed_auth`, `port_scan_burst`, `large_outbound_transfer`, `off_hours_access`, `suspicious_destination_port`, `external_source_ip`). Adjust contamination threshold and retrain on synthetic baselines or ingested benign logs via the API or Model Settings modal.
- **Live Alert Streaming**: Instant WebSocket broadcast (`/ws/alerts`) pushes new anomalies and triage updates to connected analysts.
- **Analytics & Log Explorer**: Recharts severity distribution and time-bucketed anomaly timelines, plus a tabbed Log Explorer with pagination, IP/event-type filtering, and full-text search.
- **Built-In Attack Simulator**: Trigger realistic benign traffic or targeted attack bursts (SSH brute force, port scans, data exfiltration, credential stuffing) from the UI or API.
- **Triage & Incident Export**: Transition alerts between `open`, `acknowledged`, `resolved`, and `false_positive`, and export filtered incident reports as CSV or JSON.
- **Containerized Deployment**: Zero-config SQLite Docker Compose setup plus an optional PostgreSQL profile for production-style deployments.

---

## Tech Stack

- **Backend**: Python 3.11+, FastAPI, Uvicorn, SQLAlchemy 2.0, Pydantic v2, scikit-learn, NumPy
- **Database**: SQLite (WAL mode, default) or PostgreSQL 16 (via optional `postgres` profile)
- **Frontend**: React 19, TypeScript, Vite, Tailwind CSS v4, Recharts, Lucide Icons
- **Testing & CI**: pytest (34 automated tests), FastAPI TestClient, GitHub Actions CI

---

## Quick Start

### Option 1: Docker Compose (SQLite, Zero-Config)

```bash
docker compose up --build
```

- Dashboard: `http://localhost:5173`
- API & Interactive OpenAPI Docs: `http://localhost:8000/docs`

### Option 2: Docker Compose with PostgreSQL

```bash
DATABASE_URL=postgresql+psycopg://sentinelsoc:sentinelsoc@postgres:5432/sentinelsoc \
  docker compose --profile postgres up --build
```

### Option 3: Local Development

#### Backend

```bash
cd backend
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
uvicorn app.main:app --reload --port 8000
```

Run the backend test suite:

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

Build for production:

```bash
cd frontend
npm run build
```

---

## API Walkthrough (`curl`)

```bash
# 1. Verify API health and model readiness
curl -s http://localhost:8000/api/health

# 2. Simulate 25 mixed auth & network events (30% attack ratio)
curl -s -X POST http://localhost:8000/api/simulate \
  -H "Content-Type: application/json" \
  -d '{"count": 25, "attack_ratio": 0.3, "scenario": "mixed"}'

# 3. Query paginated logs filtered by anomaly flag
curl -s "http://localhost:8000/api/logs?is_anomaly=true&page=1&page_size=10"

# 4. Inspect or tune Isolation Forest parameters
curl -s http://localhost:8000/api/model/config
curl -s -X PATCH http://localhost:8000/api/model/config \
  -H "Content-Type: application/json" \
  -d '{"contamination": 0.03}'

# 5. Export critical alerts as a JSON incident report
curl -s "http://localhost:8000/api/alerts/export?format=json&severity=critical" -o alerts.json
```

---

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Service health check, model readiness, and active WebSocket count |
| `POST` | `/api/logs` | Ingest one or more auth/network log events and score for anomalies |
| `GET` | `/api/logs` | Paginated log explorer with IP, event type, anomaly, time-range, and text filters |
| `POST` | `/api/simulate` | Generate and ingest synthetic traffic with configurable attack ratio & scenario |
| `GET` | `/api/alerts` | List alerts with optional `severity`, `status`, and `limit` filters |
| `GET` | `/api/alerts/export` | Export filtered alerts as downloadable `csv` or `json` incident reports |
| `PATCH` | `/api/alerts/{id}` | Update alert triage status (`open`, `acknowledged`, `resolved`, `false_positive`) |
| `GET` | `/api/stats` | Aggregate KPIs (total logs, open alerts, severity breakdown, anomaly rate) |
| `GET` | `/api/stats/timeline` | Time-bucketed event and alert series for dashboard charts |
| `GET` | `/api/model/config` | Inspect current Isolation Forest hyperparameters and training metadata |
| `PATCH` | `/api/model/config` | Update contamination threshold / tree count and retrain baseline |
| `POST` | `/api/model/retrain` | Retrain model on synthetic benign baseline or stored benign logs |
| `WS` | `/ws/alerts` | Real-time WebSocket stream of newly created and updated alerts |

---

## Roadmap

- [x] Project scaffold, Docker Compose, and Mermaid architecture documentation
- [x] Synthetic auth & network log generator with 4 attack scenarios
- [x] Isolation Forest anomaly detection engine with explainable reason tags & tests
- [x] FastAPI ingestion API, SQLite WAL persistence, and WebSocket alert streaming
- [x] React + TypeScript + Tailwind SOC dashboard with live feed & triage inspector
- [x] Time-series anomaly & severity charts (Recharts) and tabbed Log Explorer with IP drill-down
- [x] Model retraining endpoint, configurable contamination threshold, and Model Settings UI
- [x] Downloadable CSV & JSON incident report exports
- [x] Optional PostgreSQL Docker Compose profile, `.env.example`, and GitHub Actions CI

---

## License

MIT — see [LICENSE](LICENSE).
