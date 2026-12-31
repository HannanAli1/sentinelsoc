from __future__ import annotations

from datetime import datetime, timedelta, timezone

import random

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.database import Base, build_engine, get_db
from app.generator import generate_attack_event, generate_benign_event
from app.main import app


@pytest.fixture()
def client(tmp_path):
    test_engine = build_engine(f"sqlite:///{tmp_path / 'analytics.db'}")
    Base.metadata.create_all(bind=test_engine)
    sessions = sessionmaker(
        bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    def override_get_db():
        with sessions() as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as tc:
        yield tc
    app.dependency_overrides.clear()
    test_engine.dispose()


def benign(timestamp="2026-12-10T10:00:00Z", **overrides):
    data = generate_benign_event(random.Random(1)).model_dump(mode="json")
    data.update({
        "timestamp": timestamp,
        "event_type": "network",
        "source_ip": "10.0.1.14",
        "dest_ip": "10.0.10.5",
        "username": None,
        "action": "allow",
        "status": "success",
        "failed_attempts": 0,
        "message": "Routine session",
    })
    data.update(overrides)
    return data


def attack(timestamp="2026-12-10T10:30:00Z", **overrides):
    event = generate_attack_event("ssh_brute_force", rng=random.Random(2))
    data = event.model_dump(mode="json")
    data.update({
        "timestamp": timestamp,
        "source_ip": "185.220.101.42",
        "dest_ip": "10.0.10.12",
        "failed_attempts": 85,
    })
    data.update(overrides)
    return data


def ingest(client, events):
    response = client.post("/api/logs", json={"events": events})
    assert response.status_code == 200, response.text
    return response.json()


def parse(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def test_empty_logs_and_timeline(client):
    logs = client.get("/api/logs")
    assert logs.status_code == 200
    assert logs.json() == {
        "items": [], "total": 0, "page": 1, "page_size": 25, "total_pages": 0
    }
    timeline = client.get("/api/stats/timeline")
    assert timeline.status_code == 200
    body = timeline.json()
    assert len(body["buckets"]) == 24
    assert body["total_events"] == 0
    assert body["total_alerts"] == 0
    assert body["by_severity"] == {"low": 0, "medium": 0, "high": 0, "critical": 0}


def test_logs_pagination_is_stable_and_newest_first(client):
    ingest(client, [
        benign("2026-12-10T09:00:00Z"),
        benign("2026-12-10T11:00:00Z"),
        benign("2026-12-10T10:00:00Z"),
        benign("2026-12-10T11:00:00Z"),
        benign("2026-12-10T08:00:00Z"),
    ])
    pages = [
        client.get("/api/logs", params={"page": p, "page_size": 2}).json()
        for p in (1, 2, 3, 4)
    ]
    assert [[item["id"] for item in p["items"]] for p in pages] == [
        [4, 2], [3, 1], [5], []
    ]
    assert all(p["total"] == 5 and p["total_pages"] == 3 for p in pages)
    assert parse(pages[0]["items"][0]["timestamp"]).utcoffset() == timedelta(0)


def test_logs_combined_filters_and_alert_details(client):
    result = ingest(client, [
        benign(),
        benign(event_type="auth", source_ip="192.168.1.20", dest_ip="10.0.10.12",
               username="alice", action="login", message="User alice logged in"),
        attack(),
        benign(source_ip="10.0.2.47", dest_ip="185.220.101.42"),
    ])
    assert result["anomalies_detected"] == 1

    def ids(**params):
        response = client.get("/api/logs", params=params)
        assert response.status_code == 200, response.text
        return sorted(item["id"] for item in response.json()["items"])

    assert ids(ip="185.220.101.42") == [3, 4]
    assert ids(source_ip="185.220") == [3]
    assert ids(dest_ip="185.220") == [4]
    assert ids(event_type="auth") == [2, 3]
    assert ids(event_type="auth", ip="192.168") == [2]
    assert ids(is_anomaly=True) == [3]
    assert ids(is_anomaly=False) == [1, 2, 4]
    assert ids(q="ALICE") == [2]
    assert ids(event_type="network", q="alice") == []

    anomalous = client.get("/api/logs", params={"is_anomaly": True}).json()["items"][0]
    assert anomalous["alert_id"] == result["alerts"][0]["id"]
    assert anomalous["severity"] == result["alerts"][0]["severity"]


def test_logs_search_treats_wildcards_literally(client):
    ingest(client, [
        benign(message="Disk 100% full"),
        benign(message="Disk 1000 full"),
        benign(username="svc_backup"),
        benign(username="svcXbackup"),
        benign(message="back\\slash"),
    ])
    for term, expected in [("%", [1]), ("_", [3]), ("\\", [5])]:
        response = client.get("/api/logs", params={"q": term})
        assert response.status_code == 200
        assert [item["id"] for item in response.json()["items"]] == expected


def test_logs_time_range_normalizes_timezone(client):
    ingest(client, [
        benign("2026-12-10T12:00:00+02:00"),  # 10:00 UTC
        benign("2026-12-10T10:30:00Z"),
        benign("2026-12-10T11:00:00Z"),
    ])
    response = client.get("/api/logs", params={
        "start": "2026-12-10T05:00:00-05:00",
        "end": "2026-12-10T11:00:00Z",
    })
    assert response.status_code == 200
    items = response.json()["items"]
    assert [item["id"] for item in items] == [2, 1]
    assert parse(items[1]["timestamp"]) == datetime(2026, 12, 10, 10, tzinfo=timezone.utc)


def test_timeline_buckets_events_alerts_and_gaps(client):
    result = ingest(client, [
        benign("2026-12-10T06:59:59Z"),   # before window
        benign("2026-12-10T07:00:00Z"),   # inclusive first bucket
        attack("2026-12-10T07:59:59Z"),
        attack("2026-12-10T11:00:00+02:00"),  # 09:00 UTC
        benign("2026-12-10T09:30:00Z"),
        benign("2026-12-10T10:00:00Z"),   # exclusive end
    ])
    assert result["anomalies_detected"] == 2

    response = client.get("/api/stats/timeline", params={
        "buckets": 3, "bucket_minutes": 60, "end": "2026-12-10T09:45:00Z"
    })
    assert response.status_code == 200
    body = response.json()
    buckets = body["buckets"]
    assert [parse(b["start"]).hour for b in buckets] == [7, 8, 9]
    assert [b["events"] for b in buckets] == [2, 0, 2]
    assert [b["alerts"] for b in buckets] == [1, 0, 1]
    assert [b["auth_events"] for b in buckets] == [1, 0, 1]
    assert [b["network_events"] for b in buckets] == [1, 0, 1]
    assert body["total_events"] == 4
    assert body["total_alerts"] == 2
    assert sum(body["by_severity"].values()) == 2
    assert parse(body["start"]) == datetime(2026, 12, 10, 7, tzinfo=timezone.utc)
    assert parse(body["end"]) == datetime(2026, 12, 10, 10, tzinfo=timezone.utc)

    auth = client.get("/api/stats/timeline", params={
        "buckets": 3, "end": "2026-12-10T09:45:00Z", "event_type": "auth"
    }).json()
    assert auth["total_events"] == 2
    assert auth["total_alerts"] == 2


def test_timeline_anchors(client):
    ingest(client, [benign("2020-01-01T12:20:00Z"), attack("2020-01-01T12:10:00Z")])

    latest = client.get("/api/stats/timeline", params={
        "bucket_minutes": 15, "buckets": 2
    }).json()
    assert [parse(b["start"]) for b in latest["buckets"]] == [
        datetime(2020, 1, 1, 12, 0, tzinfo=timezone.utc),
        datetime(2020, 1, 1, 12, 15, tzinfo=timezone.utc),
    ]
    assert latest["total_events"] == 2

    current = client.get("/api/stats/timeline", params={"anchor": "now"}).json()
    assert current["total_events"] == 0
    now = datetime.now(timezone.utc)
    assert parse(current["start"]) <= now < parse(current["end"])


def test_timeline_includes_simulated_events(client):
    sim = client.post("/api/simulate", json={"count": 20, "attack_ratio": 0.5})
    assert sim.status_code == 200
    timeline = client.get("/api/stats/timeline", params={"buckets": 48}).json()
    assert timeline["total_events"] == 20
    assert timeline["total_alerts"] == sim.json()["anomalies_detected"]
    assert client.get("/api/logs").json()["total"] == 20


@pytest.mark.parametrize("params", [
    {"page": 0},
    {"page_size": 0},
    {"page_size": 101},
    {"event_type": "unknown"},
    {"start": "not-a-date"},
    {"start": "2026-12-10T11:00:00Z", "end": "2026-12-10T10:00:00Z"},
])
def test_logs_reject_invalid_parameters(client, params):
    assert client.get("/api/logs", params=params).status_code == 422


@pytest.mark.parametrize("params", [
    {"bucket_minutes": 0},
    {"bucket_minutes": 1441},
    {"buckets": 0},
    {"buckets": 169},
    {"anchor": "other"},
    {"event_type": "unknown"},
    {"end": "9999-12-31T23:59:59Z"},
])
def test_timeline_rejects_invalid_parameters(client, params):
    assert client.get("/api/stats/timeline", params=params).status_code == 422
