from __future__ import annotations

import csv
import io
import json
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Response, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.analytics import router as analytics_router, to_utc
from app.database import AlertRecord, LogEventRecord, get_db, init_db
from app.detector import AnomalyDetector
from app.generator import generate_batch
from app.schemas import (
    AlertOut,
    AlertStatus,
    AlertStatusUpdate,
    DashboardStats,
    ModelConfigOut,
    ModelConfigUpdate,
    ModelRetrainRequest,
    ModelRetrainResponse,
    EventType,
    IngestBatchIn,
    IngestResponse,
    LogEventIn,
    Severity,
    SimulateRequest,
)
from app.ws import AlertConnectionManager

default_contamination = float(os.getenv("DEFAULT_CONTAMINATION", "0.02"))
detector = AnomalyDetector(contamination=default_contamination, random_state=42)
ws_manager = AlertConnectionManager()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    if not detector.is_trained:
        detector.fit_default_baseline(n_samples=500, seed=42)
    yield


app = FastAPI(
    title="SentinelSOC API",
    description="Real-time auth & network log ingestion with Isolation Forest anomaly detection",
    version="0.1.0",
    lifespan=lifespan,
)

app.include_router(analytics_router)

cors_origins = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _alert_record_to_out(record: AlertRecord) -> AlertOut:
    return AlertOut(
        id=record.id,
        event_id=record.event_id,
        created_at=record.created_at,
        event_type=EventType(record.event_type),
        source_ip=record.source_ip,
        dest_ip=record.dest_ip,
        dest_port=record.dest_port,
        protocol=record.protocol,
        username=record.username,
        severity=Severity(record.severity),
        status=AlertStatus(record.status),
        anomaly_score=record.anomaly_score,
        reasons=json.loads(record.reasons_json),
        summary=record.summary,
        message=record.message,
    )


async def _process_events(events: list[LogEventIn], db: Session) -> IngestResponse:
    created_alerts: list[AlertOut] = []

    for ev in events:
        detection = detector.score(ev)
        log_row = LogEventRecord(
            timestamp=to_utc(ev.timestamp),
            event_type=ev.event_type.value,
            source_ip=ev.source_ip,
            dest_ip=ev.dest_ip,
            dest_port=ev.dest_port,
            protocol=ev.protocol,
            username=ev.username,
            action=ev.action,
            status=ev.status,
            failed_attempts=ev.failed_attempts,
            bytes_sent=ev.bytes_sent,
            bytes_received=ev.bytes_received,
            packets=ev.packets,
            duration_ms=ev.duration_ms,
            unique_ports_contacted=ev.unique_ports_contacted,
            message=ev.message,
            anomaly_score=detection.anomaly_score,
            is_anomaly=detection.is_anomaly,
        )
        db.add(log_row)
        db.flush()

        if detection.is_anomaly and detection.severity is not None:
            alert_row = AlertRecord(
                event_id=log_row.id,
                event_type=ev.event_type.value,
                source_ip=ev.source_ip,
                dest_ip=ev.dest_ip,
                dest_port=ev.dest_port,
                protocol=ev.protocol,
                username=ev.username,
                severity=detection.severity.value,
                status=AlertStatus.OPEN.value,
                anomaly_score=detection.anomaly_score,
                reasons_json=json.dumps(detection.reasons),
                summary=detection.summary,
                message=ev.message,
            )
            db.add(alert_row)
            db.flush()
            created_alerts.append(_alert_record_to_out(alert_row))

    db.commit()

    for alert in created_alerts:
        await ws_manager.broadcast_alert(
            {"type": "alert.created", "alert": alert.model_dump(mode="json")}
        )

    return IngestResponse(
        ingested=len(events),
        anomalies_detected=len(created_alerts),
        alerts=created_alerts,
    )


@app.get("/api/health")
def health() -> dict[str, object]:
    return {
        "status": "ok",
        "model_trained": detector.is_trained,
        "ws_clients": ws_manager.active_count,
    }


@app.post("/api/logs", response_model=IngestResponse)
async def ingest_logs(
    payload: LogEventIn | IngestBatchIn,
    db: Session = Depends(get_db),
) -> IngestResponse:
    events = payload.events if isinstance(payload, IngestBatchIn) else [payload]
    return await _process_events(events, db)


@app.post("/api/simulate", response_model=IngestResponse)
async def simulate_traffic(
    req: SimulateRequest,
    db: Session = Depends(get_db),
) -> IngestResponse:
    events = generate_batch(
        count=req.count,
        attack_ratio=req.attack_ratio,
        scenario=req.scenario,
    )
    return await _process_events(events, db)


@app.get("/api/alerts", response_model=list[AlertOut])
def list_alerts(
    severity: Severity | None = Query(default=None),
    status: AlertStatus | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[AlertOut]:
    stmt = select(AlertRecord).order_by(AlertRecord.id.desc()).limit(limit)
    if severity is not None:
        stmt = stmt.where(AlertRecord.severity == severity.value)
    if status is not None:
        stmt = stmt.where(AlertRecord.status == status.value)
    rows = db.execute(stmt).scalars().all()
    return [_alert_record_to_out(r) for r in rows]


@app.get("/api/alerts/export")
def export_alerts(
    format: Literal["csv", "json"] = Query(default="csv"),
    severity: Severity | None = Query(default=None),
    status: AlertStatus | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=2000),
    db: Session = Depends(get_db),
) -> Response:
    stmt = select(AlertRecord).order_by(AlertRecord.id.desc()).limit(limit)
    if severity is not None:
        stmt = stmt.where(AlertRecord.severity == severity.value)
    if status is not None:
        stmt = stmt.where(AlertRecord.status == status.value)
    rows = db.execute(stmt).scalars().all()
    alerts = [_alert_record_to_out(r) for r in rows]

    if format == "json":
        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total": len(alerts),
            "filters": {
                "severity": severity.value if severity else None,
                "status": status.value if status else None,
            },
            "alerts": [a.model_dump(mode="json") for a in alerts],
        }
        return Response(
            content=json.dumps(report, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="sentinelsoc-alerts.json"'},
        )

    buf = io.StringIO()
    fieldnames = [
        "id",
        "event_id",
        "created_at",
        "event_type",
        "severity",
        "status",
        "anomaly_score",
        "source_ip",
        "dest_ip",
        "dest_port",
        "protocol",
        "username",
        "reasons",
        "summary",
        "message",
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for a in alerts:
        writer.writerow(
            {
                "id": a.id,
                "event_id": a.event_id,
                "created_at": a.created_at.isoformat(),
                "event_type": a.event_type.value,
                "severity": a.severity.value,
                "status": a.status.value,
                "anomaly_score": a.anomaly_score,
                "source_ip": a.source_ip,
                "dest_ip": a.dest_ip,
                "dest_port": a.dest_port,
                "protocol": a.protocol,
                "username": a.username or "",
                "reasons": ";".join(a.reasons),
                "summary": a.summary,
                "message": a.message,
            }
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="sentinelsoc-alerts.csv"'},
    )


@app.patch("/api/alerts/{alert_id}", response_model=AlertOut)
async def update_alert_status(
    alert_id: int,
    update: AlertStatusUpdate,
    db: Session = Depends(get_db),
) -> AlertOut:
    record = db.get(AlertRecord, alert_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    record.status = update.status.value
    db.commit()
    db.refresh(record)
    alert = _alert_record_to_out(record)
    await ws_manager.broadcast_alert(
        {"type": "alert.updated", "alert": alert.model_dump(mode="json")}
    )
    return alert


@app.get("/api/stats", response_model=DashboardStats)
def get_stats(db: Session = Depends(get_db)) -> DashboardStats:
    total_logs = db.scalar(select(func.count(LogEventRecord.id))) or 0
    total_alerts = db.scalar(select(func.count(AlertRecord.id))) or 0
    open_alerts = (
        db.scalar(
            select(func.count(AlertRecord.id)).where(
                AlertRecord.status == AlertStatus.OPEN.value
            )
        )
        or 0
    )

    sev_rows = db.execute(
        select(AlertRecord.severity, func.count(AlertRecord.id)).group_by(
            AlertRecord.severity
        )
    ).all()
    by_severity = {s.value: 0 for s in Severity}
    for sev, cnt in sev_rows:
        by_severity[sev] = cnt

    status_rows = db.execute(
        select(AlertRecord.status, func.count(AlertRecord.id)).group_by(
            AlertRecord.status
        )
    ).all()
    by_status = {st.value: 0 for st in AlertStatus}
    for st, cnt in status_rows:
        by_status[st] = cnt

    anomaly_rate = round((total_alerts / total_logs) * 100, 2) if total_logs > 0 else 0.0
    return DashboardStats(
        total_logs=total_logs,
        total_alerts=total_alerts,
        open_alerts=open_alerts,
        anomaly_rate=anomaly_rate,
        by_severity=by_severity,
        by_status=by_status,
    )


@app.get("/api/model/config", response_model=ModelConfigOut)
def get_model_config() -> ModelConfigOut:
    return ModelConfigOut(**detector.metadata())


@app.patch("/api/model/config", response_model=ModelConfigOut)
def update_model_config(update: ModelConfigUpdate) -> ModelConfigOut:
    if update.contamination is None and update.n_estimators is None:
        raise HTTPException(status_code=400, detail="Provide contamination or n_estimators to update")
    detector.configure(
        contamination=update.contamination,
        n_estimators=update.n_estimators,
        retrain_baseline=True,
    )
    return ModelConfigOut(**detector.metadata())


@app.post("/api/model/retrain", response_model=ModelRetrainResponse)
def retrain_model(
    req: ModelRetrainRequest,
    db: Session = Depends(get_db),
) -> ModelRetrainResponse:
    if req.contamination is not None:
        detector.contamination = req.contamination

    if req.source == "ingested_logs":
        rows = (
            db.execute(
                select(LogEventRecord)
                .where(LogEventRecord.is_anomaly.is_(False))
                .order_by(LogEventRecord.id.desc())
                .limit(req.n_samples)
            )
            .scalars()
            .all()
        )
        if len(rows) >= 20:
            events = [
                LogEventIn(
                    timestamp=to_utc(r.timestamp),
                    event_type=EventType(r.event_type),
                    source_ip=r.source_ip,
                    dest_ip=r.dest_ip,
                    dest_port=r.dest_port,
                    protocol=r.protocol,  # type: ignore[arg-type]
                    username=r.username,
                    action=r.action,
                    status=r.status,  # type: ignore[arg-type]
                    failed_attempts=r.failed_attempts,
                    bytes_sent=r.bytes_sent,
                    bytes_received=r.bytes_received,
                    packets=r.packets,
                    duration_ms=r.duration_ms,
                    unique_ports_contacted=r.unique_ports_contacted,
                    message=r.message,
                )
                for r in rows
            ]
            detector.fit(events, source="ingested_logs")
            return ModelRetrainResponse(
                **detector.metadata(),
                message=f"Retrained Isolation Forest on {len(events)} ingested benign logs",
            )
        detector.fit_default_baseline(n_samples=req.n_samples, seed=detector.random_state)
        return ModelRetrainResponse(
            **detector.metadata(),
            message=(
                f"Only {len(rows)} benign logs stored (minimum 20 required); "
                f"fell back to {req.n_samples} synthetic baseline events"
            ),
        )

    detector.fit_default_baseline(n_samples=req.n_samples, seed=detector.random_state)
    return ModelRetrainResponse(
        **detector.metadata(),
        message=f"Retrained Isolation Forest on {req.n_samples} synthetic baseline events",
    )


@app.websocket("/ws/alerts")
async def alerts_websocket(websocket: WebSocket) -> None:
    await ws_manager.connect(websocket)
    try:
        while True:
            # Keep connection alive; clients may send ping messages
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
