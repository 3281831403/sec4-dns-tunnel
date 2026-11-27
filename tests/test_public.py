import hashlib

import pytest

from engine.dnst import (
    count_unique,
    detect_batch,
    label_entropy,
    parse_query,
    score,
)


def _policy(**overrides):
    policy = {
        "window_seconds": 60,
        "entropy_threshold": 3.0,
        "rate_threshold": 20,
        "unique_threshold": 10,
        "suspicious_score": 0.45,
        "tunnel_score": 0.7,
        "suppress": [],
    }
    policy.update(overrides)
    return policy


def _token(index):
    return hashlib.sha256(f"dns-tunnel-{index}".encode("utf-8")).hexdigest()[:16]


def _query(index, client, ts):
    return {
        "name": f"{_token(index)}.example.com",
        "qtype": "A",
        "client": client,
        "ts": float(ts),
    }


def test_parse_query_normalizes_name_client_and_type():
    parsed = parse_query(
        {"name": "WWW.Example.COM.", "qtype": "a", "client": "Client-A", "ts": 12}
    )
    assert parsed["name"] == "www.example.com"
    assert parsed["labels"] == ["www", "example", "com"]
    assert parsed["qtype"] == "A"
    assert parsed["client"] == "client-a"
    assert parsed["ts"] == 12.0


def test_label_entropy_uses_character_distribution():
    assert label_entropy(["aaaa"]) == pytest.approx(0.0)
    assert label_entropy(["aabb"]) == pytest.approx(1.0)
    assert label_entropy(["abcd"]) == pytest.approx(2.0)


def test_count_unique_deduplicates_names_per_client():
    window = [
        {"name": "a1.example.com", "client": "client-a", "ts": 1},
        {"name": "a1.example.com", "client": "client-a", "ts": 2},
        {"name": "b2.example.com", "client": "client-a", "ts": 3},
        {"name": "b2.example.com", "client": "client-a", "ts": 4},
        {"name": "c3.example.com", "client": "client-a", "ts": 5},
        {"name": "other.example.com", "client": "client-b", "ts": 6},
    ]
    assert count_unique(window, "client-a") == 3
    assert count_unique(window, "client-b") == 1


def test_score_rewards_entropy_and_uniqueness_not_label_length():
    policy = _policy()
    client = "client-score"
    window = [_query(index, client, 1000 + index) for index in range(30)]
    high = score(window[-1], window, policy)

    long_name = {"name": "a" * 32 + ".example.com", "client": client, "ts": 2000}
    low = score(long_name, [long_name], policy)

    assert high >= 0.7
    assert high >= low + 0.3
    assert low < 0.4


def test_detect_batch_keeps_two_clients_independent():
    policy = _policy()
    client_a = [_query(index, "client-a", index) for index in range(30)]
    client_b = [
        {"name": "www.example.com", "client": "client-b", "ts": 30},
        {"name": "mail.example.com", "client": "client-b", "ts": 31},
    ]

    result = detect_batch(client_a + client_b, policy)

    assert result["clients"]["client-a"]["verdict"] == "隧道"
    assert result["clients"]["client-b"]["verdict"] == "正常"