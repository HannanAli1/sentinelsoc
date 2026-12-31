from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.database import Base, build_engine, get_db
from app.main import app, detector


@pytest.fixture()
def client(tmp_path):
    db_file = tmp_path / "test_model.db"
    test_engine = build_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(bind=test_engine)
    TestingSessionLocal = sessionmaker(
        bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    orig_contamination = detector.contamination
    orig_estimators = detector.n_estimators
    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as tc:
        yield tc
    app.dependency_overrides.clear()
    detector.configure(contamination=orig_contamination, n_estimators=orig_estimators, retrain_baseline=True)
    test_engine.dispose()


def test_get_and_patch_model_config(client: TestClient):
    res = client.get("/api/model/config")
    assert res.status_code == 200
    body = res.json()
    assert body["is_trained"] is True
    assert body["contamination"] == pytest.approx(0.02)
    assert body["training_samples"] >= 500

    patch = client.patch("/api/model/config", json={"contamination": 0.05, "n_estimators": 100})
    assert patch.status_code == 200
    updated = patch.json()
    assert updated["contamination"] == pytest.approx(0.05)
    assert updated["n_estimators"] == 100
    assert updated["is_trained"] is True


def test_patch_model_config_validation(client: TestClient):
    bad = client.patch("/api/model/config", json={"contamination": 0.9})
    assert bad.status_code == 422

    empty = client.patch("/api/model/config", json={})
    assert empty.status_code == 400


def test_retrain_synthetic_and_ingested_logs(client: TestClient):
    # Fallback when fewer than 20 benign logs exist
    fb = client.post("/api/model/retrain", json={"source": "ingested_logs", "n_samples": 120})
    assert fb.status_code == 200
    assert fb.json()["training_source"] == "default_baseline"
    assert "fell back" in fb.json()["message"]

    # Ingest 30 benign events then retrain on ingested logs
    sim = client.post("/api/simulate", json={"count": 30, "attack_ratio": 0.0, "scenario": "mixed"})
    assert sim.status_code == 200

    retrained = client.post(
        "/api/model/retrain",
        json={"source": "ingested_logs", "n_samples": 100, "contamination": 0.03},
    )
    assert retrained.status_code == 200
    data = retrained.json()
    assert data["training_source"] == "ingested_logs"
    assert data["training_samples"] >= 20
    assert data["contamination"] == pytest.approx(0.03)

    # Retrain back on synthetic baseline
    synth = client.post("/api/model/retrain", json={"source": "default_baseline", "n_samples": 200})
    assert synth.status_code == 200
    assert synth.json()["training_source"] == "default_baseline"
    assert synth.json()["training_samples"] == 200


def test_export_alerts_csv_and_json_with_filters(client: TestClient):
    # Empty export works cleanly
    empty_csv = client.get("/api/alerts/export?format=csv")
    assert empty_csv.status_code == 200
    assert "text/csv" in empty_csv.headers["content-type"]
    assert "sentinelsoc-alerts.csv" in empty_csv.headers["content-disposition"]
    assert empty_csv.text.strip().startswith("id,event_id,created_at,")

    # Generate attacks so alerts exist
    client.post("/api/simulate", json={"count": 6, "attack_ratio": 1.0, "scenario": "data_exfiltration"})
    client.post("/api/simulate", json={"count": 4, "attack_ratio": 1.0, "scenario": "port_scan"})

    # JSON export filtered by critical severity
    json_res = client.get("/api/alerts/export?format=json&severity=critical")
    assert json_res.status_code == 200
    assert "application/json" in json_res.headers["content-type"]
    assert "sentinelsoc-alerts.json" in json_res.headers["content-disposition"]
    report = json_res.json()
    assert report["total"] >= 1
    assert report["filters"]["severity"] == "critical"
    assert all(a["severity"] == "critical" for a in report["alerts"])

    # CSV export includes rows
    csv_res = client.get("/api/alerts/export?format=csv")
    assert csv_res.status_code == 200
    lines = [line for line in csv_res.text.splitlines() if line.strip()]
    assert len(lines) >= 2
