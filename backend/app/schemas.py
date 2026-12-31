from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class EventType(str, Enum):
    AUTH = "auth"
    NETWORK = "network"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(str, Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class LogEventIn(BaseModel):
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    event_type: EventType
    source_ip: str = Field(..., min_length=7, max_length=45)
    dest_ip: str = Field(default="10.0.1.10", min_length=7, max_length=45)
    dest_port: int = Field(default=443, ge=1, le=65535)
    protocol: Literal["TCP", "UDP", "SSH", "HTTP", "HTTPS", "RDP", "SMB"] = "HTTPS"
    username: str | None = None
    action: str = Field(default="allow", max_length=64)
    status: Literal["success", "failure", "blocked", "timeout"] = "success"
    failed_attempts: int = Field(default=0, ge=0, le=10000)
    bytes_sent: int = Field(default=0, ge=0)
    bytes_received: int = Field(default=0, ge=0)
    packets: int = Field(default=1, ge=1)
    duration_ms: float = Field(default=12.0, ge=0.0)
    unique_ports_contacted: int = Field(default=1, ge=1, le=65535)
    message: str = Field(default="", max_length=500)


class IngestBatchIn(BaseModel):
    events: list[LogEventIn] = Field(..., min_length=1, max_length=500)


class DetectionResult(BaseModel):
    is_anomaly: bool
    anomaly_score: float = Field(description="Higher value indicates stronger anomaly")
    severity: Severity | None = None
    reasons: list[str] = Field(default_factory=list)
    summary: str = ""


class AlertOut(BaseModel):
    id: int
    event_id: int
    created_at: datetime
    event_type: EventType
    source_ip: str
    dest_ip: str
    dest_port: int
    protocol: str
    username: str | None = None
    severity: Severity
    status: AlertStatus
    anomaly_score: float
    reasons: list[str]
    summary: str
    message: str


class AlertStatusUpdate(BaseModel):
    status: AlertStatus


class IngestResponse(BaseModel):
    ingested: int
    anomalies_detected: int
    alerts: list[AlertOut]


class SimulateRequest(BaseModel):
    count: int = Field(default=20, ge=1, le=200)
    attack_ratio: float = Field(default=0.2, ge=0.0, le=1.0)
    scenario: Literal[
        "mixed",
        "ssh_brute_force",
        "port_scan",
        "data_exfiltration",
        "credential_stuffing",
    ] = "mixed"


class DashboardStats(BaseModel):
    total_logs: int
    total_alerts: int
    open_alerts: int
    anomaly_rate: float
    by_severity: dict[str, int]
    by_status: dict[str, int]


class ModelConfigOut(BaseModel):
    contamination: float
    n_estimators: int
    is_trained: bool
    trained_at: datetime | None = None
    training_samples: int
    training_source: Literal["untrained", "default_baseline", "ingested_logs"]


class ModelConfigUpdate(BaseModel):
    contamination: float | None = Field(default=None, ge=0.001, le=0.5)
    n_estimators: int | None = Field(default=None, ge=50, le=500)


class ModelRetrainRequest(BaseModel):
    source: Literal["default_baseline", "ingested_logs"] = "default_baseline"
    n_samples: int = Field(default=500, ge=50, le=5000)
    contamination: float | None = Field(default=None, ge=0.001, le=0.5)


class ModelRetrainResponse(ModelConfigOut):
    message: str
