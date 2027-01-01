"""Milestone 6 tests: canary tokens, auto-response blocklist, stats, rule hot-reload."""
import pytest


@pytest.fixture(autouse=True)
def _clean_blocklist():
    from app import responder
    responder._blocked.clear()
    yield
    responder._blocked.clear()


# ---------------- canary / deception ----------------
def test_web_canary_triggers_alert(client):
    r = client.get("/api/canary/secret-admin-panel")
    assert r.status_code == 200  # believable decoy response
    ids = {a["rule_id"] for a in client.get("/api/alerts").json()}
    assert "canary-triggered" in ids


def test_agent_canary_file_detection(tmp_path):
    from aegis_agent.collector import TelemetryCollector

    decoy = tmp_path / "passwords.xlsx"
    decoy.write_text("decoy contents")
    collector = TelemetryCollector(canary_paths=[str(decoy)])
    assert collector.collect_canary() == []          # unchanged -> silent
    decoy.write_text("touched by an intruder")
    events = collector.collect_canary()
    assert len(events) == 1
    assert events[0]["event_type"] == "canary_triggered"
    assert events[0]["data"]["action"] == "modified" and events[0]["data"]["kind"] == "file"


# ---------------- auto-response / blocklist ----------------
def test_manual_blocklist_api(client):
    assert client.post("/api/blocklist/9.9.9.9").json()["blocked"] is True
    assert "9.9.9.9" in [b["ip"] for b in client.get("/api/blocklist").json()]
    client.delete("/api/blocklist/9.9.9.9")
    assert "9.9.9.9" not in [b["ip"] for b in client.get("/api/blocklist").json()]


def test_blocklist_middleware_rejects_blocked_ip(client):
    from app import responder
    from app.middleware import BlocklistMiddleware
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    app2 = FastAPI()
    app2.add_middleware(BlocklistMiddleware)

    @app2.get("/x")
    def _x():
        return {"ok": True}

    c = TestClient(app2)
    assert c.get("/x").status_code == 200          # TestClient host not blocked
    responder._blocked.add("testclient")
    assert c.get("/x").status_code == 403          # now rejected by the middleware


def test_auto_block_policy_on_bruteforce(client, monkeypatch):
    from app import config, responder
    monkeypatch.setattr(config, "AUTO_BLOCK", True)
    monkeypatch.setattr(config, "AUTO_BLOCK_RULES", {"web-bruteforce"})

    ev = {"agent_id": "x", "event_type": "auth_attempt",
          "data": {"username": "admin", "success": False, "source_ip": "203.0.113.50",
                   "target": "/login"}}
    client.post("/api/ingest", json={"events": [ev] * 5})  # crosses the brute-force threshold
    assert "203.0.113.50" in responder.list_blocked()


# ---------------- threat-hunting ----------------
def test_stats_endpoint(client):
    client.post("/api/ingest", json={"events": [
        {"agent_id": "a", "event_type": "process", "data": {"name": "mimikatz.exe"}}
    ]})
    s = client.get("/api/stats").json()
    assert s["alerts_total"] >= 1
    assert s["events_by_type"].get("process", 0) >= 1
    assert "by_severity" in s and "by_tactic" in s and "top_agents" in s


def test_rules_hot_reload(client):
    r = client.post("/api/rules/reload")
    assert r.status_code == 200 and r.json()["reloaded"] is True and r.json()["rules"] > 0


def _login(client, ip, *outcomes, username="admin"):
    return client.post("/api/ingest", json={"events": [
        {"agent_id": "auth-server", "event_type": "auth_attempt",
         "data": {"username": username, "success": ok, "source_ip": ip, "target": "/login"}}
        for ok in outcomes
    ]}).json()


@pytest.fixture()
def auto_block(monkeypatch):
    from app import config, responder

    monkeypatch.setattr(config, "AUTO_BLOCK", True)
    return responder.list_blocked


def test_one_mistyped_password_does_not_block_anyone(client, auto_block):
    _login(client, "203.0.113.1", True, True, True, True, False)
    assert auto_block() == []


def test_only_the_address_that_attacks_is_blocked(client, auto_block):
    _login(client, "203.0.113.66", False, False, False, False)
    _login(client, "198.51.100.7", False)  # a colleague mistypes: the 5th failure in the window
    assert "web-bruteforce" in {a["rule_id"] for a in client.get("/api/alerts").json()}
    assert auto_block() == []
    _login(client, "203.0.113.66", False)  # the 5th failure of this address
    assert auto_block() == ["203.0.113.66"]


def test_a_second_attacker_is_blocked_while_the_alert_is_open(client, auto_block):
    _login(client, "203.0.113.66", *[False] * 5)
    result = _login(client, "203.0.113.77", *[False] * 5)
    assert result["alerts_created"] == 0  # counted in the open alert
    assert auto_block() == ["203.0.113.66", "203.0.113.77"]


def test_the_real_user_is_not_blocked_after_an_attack_on_the_account(client, auto_block):
    _login(client, "203.0.113.66", *[False] * 5)
    _login(client, "198.51.100.7", True)
    assert "bruteforce-success" in {a["rule_id"] for a in client.get("/api/alerts").json()}
    assert auto_block() == ["203.0.113.66"]


def test_the_target_of_an_outbound_flood_is_not_blocked(client, auto_block):
    """The agent names the peer its host talks to; only the server's own detector names a sender."""
    flood = {"target_ip": "203.0.113.9", "connection_count": 99, "window_sec": 60}
    client.post("/api/ingest", json={"events": [
        {"agent_id": "a", "event_type": "flood_detected", "data": {**flood, "source": "agent-outbound"}}
    ]})
    assert auto_block() == []


def test_a_flood_of_requests_blocks_the_sender(client, auto_block, monkeypatch):
    from app.middleware import RateLimitMiddleware
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    app2 = FastAPI()
    app2.add_middleware(RateLimitMiddleware, limit_per_min=2)
    c = TestClient(app2, client=("203.0.113.88", 50000))
    assert [c.get("/x").status_code for _ in range(4)] == [404, 404, 429, 429]
    assert auto_block() == ["203.0.113.88"]


def test_the_docker_gateway_is_never_blocked_automatically(client, auto_block, monkeypatch):
    """Inside a container every request from the host comes from the gateway: blocking it would lock
    out the dashboard, and with it the only way to undo the block."""
    from app import responder

    route = (
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
        "eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\n"
        "eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\n"
    )
    assert responder.default_gateways(route) == {"172.18.0.1"}
    assert responder.default_gateways("") == set()
    monkeypatch.setattr(responder, "_SAFE_IPS", responder._SAFE_IPS | {"172.18.0.1"})
    _login(client, "172.18.0.1", *[False] * 5)
    assert auto_block() == []
