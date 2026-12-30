from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from typing import Literal

from app.schemas import EventType, LogEventIn

INTERNAL_IPS = [
    "10.0.1.14",
    "10.0.1.22",
    "10.0.1.35",
    "10.0.2.18",
    "10.0.2.47",
    "10.0.3.9",
]

SERVER_IPS = [
    "10.0.10.5",   # web-gateway
    "10.0.10.12",  # auth-svc
    "10.0.10.20",  # db-primary
    "10.0.10.33",  # file-srv
]

EXTERNAL_ATTACKER_IPS = [
    "185.220.101.42",
    "45.155.205.91",
    "194.26.135.18",
    "91.240.118.77",
    "103.149.86.14",
]

USERS = ["alice", "bob", "charlie", "dana", "evan", "svc-backup", "admin"]

AttackScenario = Literal[
    "mixed",
    "ssh_brute_force",
    "port_scan",
    "data_exfiltration",
    "credential_stuffing",
]


def _work_hours_timestamp(rng: random.Random) -> datetime:
    now = datetime.now(timezone.utc)
    hour = rng.randint(8, 18)
    minute = rng.randint(0, 59)
    second = rng.randint(0, 59)
    return now.replace(hour=hour, minute=minute, second=second, microsecond=0)


def _off_hours_timestamp(rng: random.Random) -> datetime:
    now = datetime.now(timezone.utc)
    hour = rng.choice([0, 1, 2, 3, 4, 23])
    minute = rng.randint(0, 59)
    second = rng.randint(0, 59)
    return now.replace(hour=hour, minute=minute, second=second, microsecond=0)


def generate_benign_event(rng: random.Random | None = None) -> LogEventIn:
    rng = rng or random.Random()
    if rng.random() < 0.45:
        user = rng.choice(USERS[:5])
        failed = 1 if rng.random() < 0.08 else 0
        return LogEventIn(
            timestamp=_work_hours_timestamp(rng),
            event_type=EventType.AUTH,
            source_ip=rng.choice(INTERNAL_IPS),
            dest_ip="10.0.10.12",
            dest_port=rng.choice([22, 443]),
            protocol=rng.choice(["SSH", "HTTPS"]),
            username=user,
            action="login",
            status="failure" if failed else "success",
            failed_attempts=failed,
            bytes_sent=rng.randint(300, 3200),
            bytes_received=rng.randint(500, 6400),
            packets=rng.randint(4, 24),
            duration_ms=round(rng.uniform(15.0, 240.0), 2),
            unique_ports_contacted=1,
            message=f"User {user} authentication {'failed' if failed else 'succeeded'}",
        )

    dest_port = rng.choice([80, 443, 5432, 8080])
    proto = "HTTPS" if dest_port == 443 else ("HTTP" if dest_port in (80, 8080) else "TCP")
    return LogEventIn(
        timestamp=_work_hours_timestamp(rng),
        event_type=EventType.NETWORK,
        source_ip=rng.choice(INTERNAL_IPS),
        dest_ip=rng.choice(SERVER_IPS),
        dest_port=dest_port,
        protocol=proto,
        action="allow",
        status="success",
        failed_attempts=0,
        bytes_sent=rng.randint(400, 45_000),
        bytes_received=rng.randint(1_000, 120_000),
        packets=rng.randint(6, 140),
        duration_ms=round(rng.uniform(8.0, 450.0), 2),
        unique_ports_contacted=rng.randint(1, 2),
        message=f"Routine {proto} session to port {dest_port}",
    )


def generate_attack_event(
    scenario: AttackScenario = "mixed",
    rng: random.Random | None = None,
) -> LogEventIn:
    rng = rng or random.Random()
    chosen = scenario
    if chosen == "mixed":
        chosen = rng.choice(
            ["ssh_brute_force", "port_scan", "data_exfiltration", "credential_stuffing"]
        )

    attacker_ip = rng.choice(EXTERNAL_ATTACKER_IPS)

    if chosen == "ssh_brute_force":
        attempts = rng.randint(25, 160)
        return LogEventIn(
            timestamp=_off_hours_timestamp(rng),
            event_type=EventType.AUTH,
            source_ip=attacker_ip,
            dest_ip="10.0.10.12",
            dest_port=22,
            protocol="SSH",
            username=rng.choice(["root", "admin", "ubuntu"]),
            action="login",
            status="failure",
            failed_attempts=attempts,
            bytes_sent=rng.randint(4_000, 28_000),
            bytes_received=rng.randint(2_000, 15_000),
            packets=rng.randint(80, 450),
            duration_ms=round(rng.uniform(1200.0, 9500.0), 2),
            unique_ports_contacted=1,
            message=f"Repeated SSH authentication failures ({attempts} attempts) from {attacker_ip}",
        )

    if chosen == "port_scan":
        ports = rng.randint(45, 400)
        dest_port = rng.choice([23, 445, 3389, 5900, 6379])
        return LogEventIn(
            timestamp=_off_hours_timestamp(rng),
            event_type=EventType.NETWORK,
            source_ip=attacker_ip,
            dest_ip=rng.choice(SERVER_IPS),
            dest_port=dest_port,
            protocol="TCP",
            action="probe",
            status="blocked",
            failed_attempts=0,
            bytes_sent=rng.randint(1_500, 12_000),
            bytes_received=rng.randint(0, 1_000),
            packets=rng.randint(150, 900),
            duration_ms=round(rng.uniform(400.0, 3500.0), 2),
            unique_ports_contacted=ports,
            message=f"Horizontal/vertical TCP SYN scan touching {ports} ports from {attacker_ip}",
        )

    if chosen == "data_exfiltration":
        mb_sent = rng.randint(15, 95)
        bytes_sent = mb_sent * 1_048_576
        return LogEventIn(
            timestamp=_off_hours_timestamp(rng),
            event_type=EventType.NETWORK,
            source_ip=rng.choice(INTERNAL_IPS),
            dest_ip=attacker_ip,
            dest_port=rng.choice([443, 8443, 4444]),
            protocol="TCP",
            username=rng.choice(["svc-backup", "admin"]),
            action="egress",
            status="success",
            failed_attempts=0,
            bytes_sent=bytes_sent,
            bytes_received=rng.randint(2_000, 25_000),
            packets=rng.randint(8_000, 40_000),
            duration_ms=round(rng.uniform(12_000.0, 90_000.0), 2),
            unique_ports_contacted=1,
            message=f"Unusually large outbound transfer ({mb_sent} MB) to external host {attacker_ip}",
        )

    # credential_stuffing
    attempts = rng.randint(18, 90)
    return LogEventIn(
        timestamp=_off_hours_timestamp(rng),
        event_type=EventType.AUTH,
        source_ip=attacker_ip,
        dest_ip="10.0.10.5",
        dest_port=443,
        protocol="HTTPS",
        username=rng.choice(USERS),
        action="api_login",
        status="failure",
        failed_attempts=attempts,
        bytes_sent=rng.randint(12_000, 65_000),
        bytes_received=rng.randint(10_000, 45_000),
        packets=rng.randint(90, 380),
        duration_ms=round(rng.uniform(900.0, 6000.0), 2),
        unique_ports_contacted=1,
        message=f"High-velocity credential stuffing burst ({attempts} failed logins) from {attacker_ip}",
    )


def generate_batch(
    count: int = 20,
    attack_ratio: float = 0.2,
    scenario: AttackScenario = "mixed",
    seed: int | None = None,
) -> list[LogEventIn]:
    rng = random.Random(seed)
    events: list[LogEventIn] = []
    base_time = datetime.now(timezone.utc)
    for idx in range(count):
        if rng.random() < attack_ratio:
            event = generate_attack_event(scenario=scenario, rng=rng)
        else:
            event = generate_benign_event(rng=rng)
        # Preserve work-hours/off-hours hour while staggering seconds slightly
        event.timestamp = event.timestamp - timedelta(seconds=idx)
        events.append(event)
    return events
