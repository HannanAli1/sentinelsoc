from __future__ import annotations

import math
from typing import Sequence

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from app.generator import generate_benign_event
from app.schemas import DetectionResult, EventType, LogEventIn, Severity

SUSPICIOUS_PORTS = {23, 445, 3389, 4444, 5900, 6379}
OFF_HOURS = {0, 1, 2, 3, 4, 23}


def extract_features(event: LogEventIn) -> list[float]:
    """Convert a structured log event into a fixed-length numerical feature vector."""
    hour = event.timestamp.hour
    is_off_hours = 1.0 if hour in OFF_HOURS else 0.0
    is_auth = 1.0 if event.event_type == EventType.AUTH else 0.0
    is_failure = 1.0 if event.status in ("failure", "blocked") else 0.0
    is_suspicious_port = 1.0 if event.dest_port in SUSPICIOUS_PORTS else 0.0
    is_external_src = 0.0 if event.source_ip.startswith(("10.", "192.168.", "172.16.")) else 1.0

    return [
        float(event.failed_attempts),
        math.log1p(event.bytes_sent),
        math.log1p(event.bytes_received),
        math.log1p(event.packets),
        math.log1p(event.duration_ms),
        float(event.unique_ports_contacted),
        is_off_hours,
        is_auth,
        is_failure,
        is_suspicious_port,
        is_external_src,
    ]


def explain_event(event: LogEventIn) -> list[str]:
    """Return human-readable indicator tags explaining why an event is suspicious."""
    reasons: list[str] = []
    if event.failed_attempts >= 10:
        reasons.append("high_failed_auth")
    if event.unique_ports_contacted >= 15:
        reasons.append("port_scan_burst")
    if event.bytes_sent >= 5_000_000:
        reasons.append("large_outbound_transfer")
    if event.timestamp.hour in OFF_HOURS:
        reasons.append("off_hours_access")
    if event.dest_port in SUSPICIOUS_PORTS:
        reasons.append("suspicious_destination_port")
    if not event.source_ip.startswith(("10.", "192.168.", "172.16.")):
        reasons.append("external_source_ip")
    return reasons


class AnomalyDetector:
    """Isolation Forest anomaly detector paired with explainable SOC severity mapping."""

    def __init__(self, contamination: float = 0.02, random_state: int = 42) -> None:
        self.contamination = contamination
        self.random_state = random_state
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            n_estimators=150,
            contamination=contamination,
            random_state=random_state,
        )
        self.is_trained = False

    def fit(self, events: Sequence[LogEventIn]) -> None:
        if len(events) < 20:
            raise ValueError("Need at least 20 baseline events to fit AnomalyDetector")
        matrix = np.array([extract_features(ev) for ev in events], dtype=float)
        scaled = self.scaler.fit_transform(matrix)
        self.model.fit(scaled)
        self.is_trained = True

    def fit_default_baseline(self, n_samples: int = 500, seed: int = 42) -> None:
        import random

        rng = random.Random(seed)
        baseline = [generate_benign_event(rng=rng) for _ in range(n_samples)]
        self.fit(baseline)

    def score(self, event: LogEventIn) -> DetectionResult:
        if not self.is_trained:
            self.fit_default_baseline()

        vec = np.array([extract_features(event)], dtype=float)
        scaled = self.scaler.transform(vec)
        # decision_function > 0 for inliers, < 0 for outliers.
        # Invert so higher anomaly_score means more anomalous.
        raw_decision = float(self.model.decision_function(scaled)[0])
        anomaly_score = round(-raw_decision, 4)
        pred = int(self.model.predict(scaled)[0])

        reasons = explain_event(event)
        strong_rule_hit = any(
            r in reasons
            for r in ("high_failed_auth", "port_scan_burst", "large_outbound_transfer")
        )
        is_anomaly = (pred == -1) or strong_rule_hit

        if not is_anomaly:
            return DetectionResult(
                is_anomaly=False,
                anomaly_score=anomaly_score,
                severity=None,
                reasons=[],
                summary="Normal activity",
            )

        if not reasons:
            reasons.append("statistical_outlier")

        severity = self._classify_severity(anomaly_score, reasons)
        summary = self._build_summary(event, reasons)
        return DetectionResult(
            is_anomaly=True,
            anomaly_score=anomaly_score,
            severity=severity,
            reasons=reasons,
            summary=summary,
        )

    @staticmethod
    def _classify_severity(anomaly_score: float, reasons: list[str]) -> Severity:
        if "large_outbound_transfer" in reasons:
            return Severity.CRITICAL
        if "high_failed_auth" in reasons and ("external_source_ip" in reasons or anomaly_score > 0.12):
            return Severity.HIGH
        if "port_scan_burst" in reasons:
            return Severity.HIGH
        if anomaly_score >= 0.18 or len(reasons) >= 3:
            return Severity.HIGH
        if anomaly_score >= 0.08 or len(reasons) >= 2:
            return Severity.MEDIUM
        return Severity.LOW

    @staticmethod
    def _build_summary(event: LogEventIn, reasons: list[str]) -> str:
        if "large_outbound_transfer" in reasons:
            mb = event.bytes_sent / 1_048_576
            return f"Suspected data exfiltration ({mb:.1f} MB) from {event.source_ip} to {event.dest_ip}:{event.dest_port}"
        if "port_scan_burst" in reasons:
            return f"Port scan detected from {event.source_ip} ({event.unique_ports_contacted} ports probed)"
        if "high_failed_auth" in reasons:
            return f"Authentication brute-force from {event.source_ip} ({event.failed_attempts} failed attempts)"
        return f"Anomalous {event.event_type.value} event from {event.source_ip} to {event.dest_ip}:{event.dest_port}"
