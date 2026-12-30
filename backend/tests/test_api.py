from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.database import Base, build_engine, get_db
from app.main import app


@pytest.fixture()
def client(tmp_path):
    db_file = tmp_path / "test_soc.db"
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

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as tc:
        yield tc
    app.dependency_overrides.clear()
    test_engine.dispose()


def test_health_endpoint(client: TestClient):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["model_trained"] is True


def test_ingest_attack_creates_alert_and_updates_stats(client: TestClient):
    attack_payload = {
        "event_type": "auth",
        "source_ip": "185.220.101.42",
        "dest_ip": "10.0.10.12",
        "dest_port": 22,
        "protocol": "SSH",
        "username": "root",
        "action": "login",
        "status": "failure",
        "failed_attempts": 85,
        "bytes_sent": 14000,
        "bytes_received": 9000,
        "packets": 220,
        "duration_ms": 4200.0,
        "unique_ports_contacted": 1,
        "message": "SSH brute force test",
    }
    res = client.post("/api/logs", json=attack_payload)
    assert res.status_code == 200
    data = res.json()
    assert data["ingested"] == 1
    assert data["anomalies_detected"] == 1
    alert_id = data["alerts"][0]["id"]
    assert data["alerts"][0]["severity"] in ("high", "critical")

    # List alerts
    alerts_res = client.get("/api/alerts")
    assert alerts_res.status_code == 200
    assert len(alerts_res.json()) == 1

    # Update alert status
    patch_res = client.patch(
        f"/api/alerts/{alert_id}", json={"status": "acknowledged"}
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["status"] == "acknowledged"

    # Stats reflect acknowledged alert
    stats_res = client.get("/api/stats")
    assert stats_res.status_code == 200
    stats = stats_res.json()
    assert stats["total_logs"] == 1
    assert stats["total_alerts"] == 1
    assert stats["open_alerts"] == 0
    assert stats["by_status"]["acknowledged"] == 1


def test_simulate_and_websocket_broadcast(client: TestClient):
    with client.websocket_connect("/ws/alerts") as ws:
        sim_res = client.post(
            "/api/simulate",
            json={"count": 5, "attack_ratio": 1.0, "scenario": "port_scan"},
        )
        assert sim_res.status_code == 200
        body = sim_res.json()
        assert body["ingested"] == 5
        assert body["anomalies_detected"] >= 1

        msg = ws.receive_json()
        assert msg["type"] == "alert.created"
        assert "alert" in msg
        assert "port_scan_burst" in msg["alert"]["reasons"]
