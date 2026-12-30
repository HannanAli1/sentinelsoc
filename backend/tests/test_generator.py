from app.generator import generate_attack_event, generate_batch, generate_benign_event
from app.schemas import EventType


def test_generate_benign_event_bounds():
    for _ in range(50):
        ev = generate_benign_event()
        assert ev.event_type in (EventType.AUTH, EventType.NETWORK)
        assert ev.failed_attempts <= 1
        assert ev.unique_ports_contacted <= 2
        assert ev.bytes_sent <= 45_000


def test_generate_attack_scenarios():
    brute = generate_attack_event("ssh_brute_force")
    assert brute.event_type == EventType.AUTH
    assert brute.failed_attempts >= 25
    assert brute.dest_port == 22

    scan = generate_attack_event("port_scan")
    assert scan.event_type == EventType.NETWORK
    assert scan.unique_ports_contacted >= 45

    exfil = generate_attack_event("data_exfiltration")
    assert exfil.bytes_sent >= 15 * 1_048_576

    stuffing = generate_attack_event("credential_stuffing")
    assert stuffing.event_type == EventType.AUTH
    assert stuffing.failed_attempts >= 18


def test_generate_batch_deterministic_with_seed():
    b1 = generate_batch(count=15, attack_ratio=0.3, seed=42)
    b2 = generate_batch(count=15, attack_ratio=0.3, seed=42)
    assert len(b1) == 15
    assert [e.source_ip for e in b1] == [e.source_ip for e in b2]
    assert [e.bytes_sent for e in b1] == [e.bytes_sent for e in b2]
