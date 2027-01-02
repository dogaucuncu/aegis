"""Rule engine tests — end-to-end via the API (ingest -> alert)."""
import datetime as dt


def _rule_ids(client):
    return {a["rule_id"] for a in client.get("/api/alerts").json()}


def test_suspicious_cmdline(client):
    r = client.post("/api/ingest", json={"events": [
        {"agent_id": "t", "event_type": "process",
         "data": {"name": "powershell.exe", "cmdline": "powershell -enc QQQ="}}
    ]})
    assert r.status_code == 200
    assert "suspicious-cmdline" in _rule_ids(client)


def test_suspicious_process_name(client):
    client.post("/api/ingest", json={"events": [
        {"agent_id": "t", "event_type": "process", "data": {"name": "mimikatz.exe"}}
    ]})
    assert "suspicious-process-name" in _rule_ids(client)


def test_brute_force_threshold(client):
    ev = {"agent_id": "bf", "event_type": "auth_failure",
          "data": {"username": "root", "source_ip": "1.2.3.4"}}
    r = client.post("/api/ingest", json={"events": [ev] * 6})
    assert r.json()["alerts_created"] >= 1
    assert "brute-force" in _rule_ids(client)


def test_vuln_and_ml_findings(client):
    client.post("/api/ingest", json={"events": [
        {"agent_id": "s", "event_type": "vuln_finding",
         "data": {"type": "sqli", "url": "http://x/?id=1", "param": "id", "severity": "high"}},
        {"agent_id": "ml", "event_type": "phishing",
         "data": {"url": "http://evil.tk", "score": 0.95}},
    ]})
    ids = _rule_ids(client)
    assert "vuln-sqli" in ids and "ml-phishing" in ids


def test_benign_process_no_alert(client):
    r = client.post("/api/ingest", json={"events": [
        {"agent_id": "t", "event_type": "process",
         "data": {"name": "chrome.exe", "cmdline": "chrome.exe --type=renderer"}}
    ]})
    assert r.json()["alerts_created"] == 0


def _vuln(url):
    return {"agent_id": "s", "event_type": "vuln_finding",
            "data": {"type": "sqli", "url": url, "param": "id", "severity": "high"}}


def test_alert_dedup_same_finding(client):
    client.post("/api/ingest", json={"events": [_vuln("http://x/?id=1")]})
    client.post("/api/ingest", json={"events": [_vuln("http://x/?id=1")]})
    sqli = [a for a in client.get("/api/alerts").json() if a["rule_id"] == "vuln-sqli"]
    assert len(sqli) == 1 and sqli[0]["count"] == 2


def test_acknowledged_alert_counts_on_until_it_is_closed(client):
    """Somebody is already looking into it: the next event of the same attack raised a second alert."""
    def sqli():
        client.post("/api/ingest", json={"events": [_vuln("http://x/?id=1")]})
        rows = [a for a in client.get("/api/alerts").json() if a["rule_id"] == "vuln-sqli"]
        return sorted((a["id"], a["status"], a["count"]) for a in rows)

    first = sqli()[0][0]
    client.post(f"/api/alerts/{first}/status?status=acknowledged")
    assert sqli() == [(first, "acknowledged", 2)]
    for done in ("resolved", "closed"):  # it comes back after that: worth a new alert
        client.post(f"/api/alerts/{first}/status?status={done}")
        before = len(sqli())
        assert sqli()[-1][1:] == ("open", 2) and len(sqli()) == before
        first = sqli()[-1][0]
    assert len(sqli()) == 3


def test_alert_no_dedup_different_finding(client):
    client.post("/api/ingest", json={"events": [_vuln("http://x/?id=1")]})
    client.post("/api/ingest", json={"events": [_vuln("http://y/?id=2")]})
    sqli = [a for a in client.get("/api/alerts").json() if a["rule_id"] == "vuln-sqli"]
    assert len(sqli) == 2


def test_event_signed_flag_plain(client):
    client.post("/api/ingest", json={"events": [
        {"agent_id": "t", "event_type": "process", "data": {"name": "x"}}
    ]})
    assert client.get("/api/events").json()[0]["signed"] is False


def test_file_integrity_alert(client):
    client.post("/api/ingest", json={"events": [
        {"agent_id": "a", "event_type": "file_change",
         "data": {"path": "/etc/passwd", "action": "modified", "hash": "abc123"}}
    ]})
    assert "file-integrity" in _rule_ids(client)


def test_gte_operator_fires_above_threshold(client):
    client.post("/api/ingest", json={"events": [
        {"agent_id": "ml", "event_type": "ueba_anomaly", "data": {"username": "bob", "score": 0.92}}
    ]})
    assert "ml-ueba-anomaly" in _rule_ids(client)


def test_gte_operator_silent_below_threshold(client):
    r = client.post("/api/ingest", json={"events": [
        {"agent_id": "ml", "event_type": "ueba_anomaly", "data": {"username": "bob", "score": 0.30}}
    ]})
    assert r.json()["alerts_created"] == 0


def test_numeric_and_regex_operators_unit():
    """Directly exercise the new _check operators without the DB."""
    from app import models, rules

    ev = models.Event(agent_id="t", event_type="x",
                      data={"cmd": "SELECT * FROM users", "n": 7})
    assert rules._check({"field": "data.cmd", "op": "regex_match", "value": "select", "lower": True}, ev) is True
    assert rules._check({"field": "data.cmd", "op": "regex_match", "value": "drop"}, ev) is False
    assert rules._check({"field": "data.n", "op": "gte", "value": 5}, ev) is True
    assert rules._check({"field": "data.n", "op": "lt", "value": 5}, ev) is False


def test_vuln_alert_carries_per_finding_mitre(client):
    """The generic vuln rule pulls tactic/technique from the scanner's finding data (M2)."""
    client.post("/api/ingest", json={"events": [
        {"agent_id": "s", "event_type": "vuln_finding",
         "data": {"type": "ssti", "url": "http://x/greet", "param": "name",
                  "severity": "high", "tactic": "Execution", "technique": "T1059"}}
    ]})
    alert = next(a for a in client.get("/api/alerts").json() if a["rule_id"] == "vuln-ssti")
    assert alert["tactic"] == "Execution" and alert["technique"] == "T1059"


def test_new_web_vuln_types_alert(client):
    """Each new finding type maps to a vuln-<type> alert via the generic rule."""
    events = [
        {"agent_id": "s", "event_type": "vuln_finding",
         "data": {"type": t, "url": f"http://x/{t}", "param": "p", "severity": "high"}}
        for t in ("command_injection", "path_traversal", "ssrf", "idor", "prompt_injection")
    ]
    client.post("/api/ingest", json={"events": events})
    ids = _rule_ids(client)
    for t in ("command_injection", "path_traversal", "ssrf", "idor", "prompt_injection"):
        assert f"vuln-{t}" in ids


def test_waf_inspection_middleware_raises_alert(client):
    """The opt-in request-inspection middleware flags an attack signature in the URL."""
    from app.middleware import RequestInspectionMiddleware
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    waf_app = FastAPI()
    waf_app.add_middleware(RequestInspectionMiddleware, enabled=True)

    @waf_app.get("/x")
    def _x():
        return {"ok": True}

    # Malicious query string (SQLi signature) — detection-only, request still succeeds.
    assert TestClient(waf_app).get("/x", params={"id": "1' OR '1'='1"}).status_code == 200
    # The alert is written to the shared DB the main app reads from.
    assert "waf-signature" in _rule_ids(client)


def _attempts(client, *outcomes, seconds_apart=1, start="2026-01-01T12:00:00", **data):
    """Login attempts, True = successful, reported with their own timestamps."""
    first = dt.datetime.fromisoformat(start)
    events = [
        {"agent_id": "auth-server", "event_type": "auth_attempt",
         "timestamp": (first + dt.timedelta(seconds=i * seconds_apart)).isoformat(),
         "data": {"target": "/login", "username": "admin", "success": ok, **data}}
        for i, ok in enumerate(outcomes)
    ]
    assert client.post("/api/ingest", json={"events": events}).status_code == 200
    return {a["rule_id"]: a["title"] for a in client.get("/api/alerts").json()}


def test_successful_logins_do_not_count_as_brute_force(client):
    assert _attempts(client, True, True, True, True, False) == {}


def test_brute_force_counts_only_failures(client):
    alerts = _attempts(client, False, True, False, False, True, False, False)
    assert alerts["web-bruteforce"] == "Login brute-force: 5 başarısız deneme / 120s"


def test_events_that_arrive_late_are_judged_by_their_own_time(client):
    """The agent delivers what it could not send earlier; its clock may also be wrong."""
    assert "web-bruteforce" in _attempts(client, *[False] * 5, start="2026-01-01T03:00:00")


def test_failures_spread_over_hours_are_not_a_brute_force(client):
    assert _attempts(client, *[False] * 6, seconds_apart=3600) == {}


def test_the_oldest_possible_timestamp_is_accepted(client):
    # The zero time of some languages; there is nothing 120 seconds before it.
    assert "web-bruteforce" in _attempts(client, *[False] * 5, start="0001-01-01T00:00:00")


def test_a_login_flood_is_counted_up_to_a_limit(client):
    """Every further event re-reads the window, so it may not read an unlimited number of rows."""
    _attempts(client, *[False] * 600, seconds_apart=0.1)
    alert = next(a for a in client.get("/api/alerts").json() if a["rule_id"] == "web-bruteforce")
    client.post(f"/api/alerts/{alert['id']}/status?status=closed")
    _attempts(client, False, start="2026-01-01T12:01:01")
    alert, = client.get("/api/alerts?status=open").json()
    assert alert["title"] == "Login brute-force: 500+ başarısız deneme / 120s"


def test_login_after_the_lockout_is_reported_as_a_compromise(client, monkeypatch):
    """Five failures lock the account; the guess that succeeds comes after the lock has expired."""
    from app import config
    from app.api import auth_login

    start = dt.datetime(2026, 1, 1, 12)
    clock = {"now": start}
    for module in ("app.api.auth_login", "app.ingest_service"):
        monkeypatch.setattr(f"{module}.now_utc", lambda: clock["now"])
    assert auth_login.now_utc() == start

    client.post("/api/auth/register", json={"username": "neo", "password": "right"})
    login = lambda pw: client.post("/api/auth/login", json={"username": "neo", "password": pw})  # noqa: E731
    for _ in range(config.AUTH_MAX_FAILS):
        login("guess")
        clock["now"] += dt.timedelta(seconds=1)
    assert login("right").status_code == 423
    clock["now"] += dt.timedelta(seconds=config.AUTH_LOCK_SECONDS)
    assert login("right").status_code == 200
    assert "bruteforce-success" in _rule_ids(client)
