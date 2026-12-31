from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, field_validator
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.database import AlertRecord, LogEventRecord, get_db
from app.schemas import EventType, Severity

router = APIRouter()

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def to_utc(value: datetime) -> datetime:
    """Treat naive timestamps as UTC and convert aware timestamps to UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _query_time(db: Session, value: datetime) -> datetime:
    try:
        result = to_utc(value)
    except OverflowError:
        raise HTTPException(status_code=422, detail="Timestamp is out of range") from None
    # SQLite stores timestamps without an offset; PostgreSQL keeps them.
    if db.get_bind().dialect.name == "sqlite":
        return result.replace(tzinfo=None)
    return result


class LogEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    event_type: EventType
    source_ip: str
    dest_ip: str
    dest_port: int
    protocol: str
    username: str | None
    action: str
    status: str
    failed_attempts: int
    bytes_sent: int
    bytes_received: int
    packets: int
    duration_ms: float
    unique_ports_contacted: int
    message: str
    anomaly_score: float
    is_anomaly: bool
    alert_id: int | None = None
    severity: Severity | None = None

    @field_validator("timestamp")
    @classmethod
    def ensure_utc(cls, value: datetime) -> datetime:
        return to_utc(value)


class LogPage(BaseModel):
    items: list[LogEventOut]
    total: int
    page: int
    page_size: int
    total_pages: int


class TimelineBucket(BaseModel):
    start: datetime
    events: int = 0
    alerts: int = 0
    auth_events: int = 0
    network_events: int = 0
    by_severity: dict[str, int]


class TimelineStats(BaseModel):
    bucket_minutes: int
    start: datetime
    end: datetime
    total_events: int
    total_alerts: int
    by_severity: dict[str, int]
    buckets: list[TimelineBucket]


def _severity_counts() -> dict[str, int]:
    return {s.value: 0 for s in Severity}


@router.get("/api/logs", response_model=LogPage)
def list_logs(
    page: int = Query(default=1, ge=1, le=1_000_000),
    page_size: int = Query(default=25, ge=1, le=100),
    ip: str | None = Query(
        default=None, max_length=45, description="Partial match on source or destination IP"
    ),
    source_ip: str | None = Query(default=None, max_length=45),
    dest_ip: str | None = Query(default=None, max_length=45),
    event_type: EventType | None = Query(default=None),
    is_anomaly: bool | None = Query(default=None),
    q: str | None = Query(
        default=None, max_length=200, description="Case-insensitive search in message, username and action"
    ),
    start: datetime | None = Query(default=None, description="Inclusive start time (UTC if no offset)"),
    end: datetime | None = Query(default=None, description="Exclusive end time (UTC if no offset)"),
    db: Session = Depends(get_db),
) -> LogPage:
    filters = []

    def match(column, term: str):
        escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return column.ilike(f"%{escaped}%", escape="\\")

    if ip and ip.strip():
        term = ip.strip()
        filters.append(
            or_(match(LogEventRecord.source_ip, term), match(LogEventRecord.dest_ip, term))
        )
    if source_ip and source_ip.strip():
        filters.append(match(LogEventRecord.source_ip, source_ip.strip()))
    if dest_ip and dest_ip.strip():
        filters.append(match(LogEventRecord.dest_ip, dest_ip.strip()))
    if event_type is not None:
        filters.append(LogEventRecord.event_type == event_type.value)
    if is_anomaly is not None:
        filters.append(LogEventRecord.is_anomaly == is_anomaly)
    if q and q.strip():
        term = q.strip()
        filters.append(
            or_(
                match(LogEventRecord.message, term),
                match(LogEventRecord.username, term),
                match(LogEventRecord.action, term),
            )
        )

    start_db = _query_time(db, start) if start is not None else None
    end_db = _query_time(db, end) if end is not None else None
    if start_db is not None and end_db is not None and start_db >= end_db:
        raise HTTPException(status_code=422, detail="start must be earlier than end")
    if start_db is not None:
        filters.append(LogEventRecord.timestamp >= start_db)
    if end_db is not None:
        filters.append(LogEventRecord.timestamp < end_db)

    total = db.scalar(select(func.count(LogEventRecord.id)).where(*filters)) or 0
    offset = (page - 1) * page_size
    logs = db.scalars(
        select(LogEventRecord)
        .where(*filters)
        .order_by(LogEventRecord.timestamp.desc(), LogEventRecord.id.desc())
        .offset(offset)
        .limit(page_size)
    ).all()

    alerts_by_event: dict[int, tuple[int, str]] = {}
    if logs:
        rows = db.execute(
            select(AlertRecord.event_id, AlertRecord.id, AlertRecord.severity)
            .where(AlertRecord.event_id.in_([log.id for log in logs]))
            .order_by(AlertRecord.id)
        ).all()
        for event_id, alert_id, severity in rows:
            alerts_by_event[event_id] = (alert_id, severity)

    items = []
    for log in logs:
        item = LogEventOut.model_validate(log)
        if log.id in alerts_by_event:
            alert_id, severity = alerts_by_event[log.id]
            item.alert_id = alert_id
            item.severity = Severity(severity)
        items.append(item)

    return LogPage(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=(total + page_size - 1) // page_size,
    )


@router.get("/api/stats/timeline", response_model=TimelineStats)
def get_timeline(
    bucket_minutes: int = Query(default=60, ge=1, le=1440),
    buckets: int = Query(default=24, ge=1, le=168),
    event_type: EventType | None = Query(default=None),
    anchor: Literal["latest", "now"] = Query(
        default="latest",
        description="End at the latest stored event (falling back to now) or at the current time",
    ),
    end: datetime | None = Query(
        default=None, description="Explicit time contained in the final bucket; overrides anchor"
    ),
    db: Session = Depends(get_db),
) -> TimelineStats:
    """Aggregate events and their alerts into UTC time buckets, filling gaps with zeros.

    Both events and alerts are placed according to the event timestamp.
    """
    event_filters = []
    if event_type is not None:
        event_filters.append(LogEventRecord.event_type == event_type.value)

    reference = end
    if reference is None and anchor == "latest":
        reference = db.scalar(select(func.max(LogEventRecord.timestamp)).where(*event_filters))
    if reference is None:
        reference = datetime.now(timezone.utc)

    width = timedelta(minutes=bucket_minutes)
    try:
        last_index = (to_utc(reference) - EPOCH) // width
        first_index = last_index - buckets + 1
        window_start = EPOCH + first_index * width
        window_end = EPOCH + (last_index + 1) * width
    except OverflowError:
        raise HTTPException(status_code=422, detail="Timeline range is out of range") from None

    series = {
        index: TimelineBucket(start=EPOCH + index * width, by_severity=_severity_counts())
        for index in range(first_index, last_index + 1)
    }
    filters = [
        *event_filters,
        LogEventRecord.timestamp >= _query_time(db, window_start),
        LogEventRecord.timestamp < _query_time(db, window_end),
    ]

    def bucket_for(timestamp: datetime) -> TimelineBucket | None:
        return series.get((to_utc(timestamp) - EPOCH) // width)

    event_rows = db.execute(
        select(LogEventRecord.timestamp, LogEventRecord.event_type)
        .where(*filters)
        .execution_options(yield_per=1000)
    )
    for timestamp, kind in event_rows:
        bucket = bucket_for(timestamp)
        if bucket is None:
            continue
        bucket.events += 1
        if kind == EventType.AUTH.value:
            bucket.auth_events += 1
        elif kind == EventType.NETWORK.value:
            bucket.network_events += 1

    severity_totals = _severity_counts()
    alert_rows = db.execute(
        select(LogEventRecord.timestamp, AlertRecord.severity)
        .select_from(AlertRecord)
        .join(LogEventRecord, AlertRecord.event_id == LogEventRecord.id)
        .where(*filters)
        .execution_options(yield_per=1000)
    )
    for timestamp, severity in alert_rows:
        bucket = bucket_for(timestamp)
        if bucket is None:
            continue
        bucket.alerts += 1
        bucket.by_severity[severity] = bucket.by_severity.get(severity, 0) + 1
        severity_totals[severity] = severity_totals.get(severity, 0) + 1

    ordered = list(series.values())
    return TimelineStats(
        bucket_minutes=bucket_minutes,
        start=window_start,
        end=window_end,
        total_events=sum(b.events for b in ordered),
        total_alerts=sum(b.alerts for b in ordered),
        by_severity=severity_totals,
        buckets=ordered,
    )
