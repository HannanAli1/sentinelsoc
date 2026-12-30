import random

from app.detector import AnomalyDetector
from app.generator import generate_attack_event, generate_benign_event
from app.schemas import Severity


def test_detector_flags_all_attack_scenarios():
    detector = AnomalyDetector()
    detector.fit_default_baseline(n_samples=500, seed=42)
    rng = random.Random(99)

    for scenario in ("ssh_brute_force", "port_scan", "data_exfiltration", "credential_stuffing"):
        event = generate_attack_event(scenario=scenario, rng=rng)
        result = detector.score(event)
        assert result.is_anomaly is True, f"Expected {scenario} to be flagged"
        assert result.severity in (Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
        assert len(result.reasons) >= 1


def test_detector_keeps_false_positive_rate_low_on_benign_traffic():
    detector = AnomalyDetector(contamination=0.02)
    detector.fit_default_baseline(n_samples=500, seed=42)
    rng = random.Random(123)

    benign_events = [generate_benign_event(rng=rng) for _ in range(100)]
    flagged = sum(1 for ev in benign_events if detector.score(ev).is_anomaly)
    assert flagged <= 8, f"Too many false positives on benign traffic: {flagged}/100"


def test_exfiltration_is_critical_severity():
    detector = AnomalyDetector()
    detector.fit_default_baseline(n_samples=400, seed=42)
    event = generate_attack_event("data_exfiltration", rng=random.Random(7))
    result = detector.score(event)
    assert result.is_anomaly is True
    assert result.severity == Severity.CRITICAL
    assert "large_outbound_transfer" in result.reasons
