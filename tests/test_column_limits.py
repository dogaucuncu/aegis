"""Attacker-controlled text must never cost the SOC a batch of events.

PostgreSQL enforces String(n) and refuses NUL; SQLite does neither. A long encoded PowerShell
command line used to end in HTTP 500, and every other event in the same batch was lost with it.
On SQLite the length assertions below stand in for the database; CI also runs on PostgreSQL.
"""
import json
import math

import pytest
from app import models
from sqlalchemy import String

LONG = "powershell.exe -nop -w hidden -enc " + "SQBFAFgAKABOAGUAdwAt" * 20


def _post(client, *events):
    # json.dumps, not json=: httpx would refuse the lone surrogate an attacker can send as \\ud800.
    return client.post(
        "/api/ingest",
        content=json.dumps({"events": list(events)}),
        headers={"Content-Type": "application/json"},
    )


def _event(event_type, agent_id="ws-01", **data):
    return {"agent_id": agent_id, "event_type": event_type, "data": data}


def _stored_alerts():
    from app.database import SessionLocal

    with SessionLocal() as db:
        rows = db.query(models.Alert).order_by(models.Alert.id).all()
        for row in rows:
            for col in models.Alert.__table__.columns:
                value = getattr(row, col.name)
                if isinstance(col.type, String) and col.type.length and value is not None:
                    assert len(value) <= col.type.length, (col.name, len(value))
        return [(r.rule_id, r.count, r.dedup_key) for r in rows]


def test_long_command_line_does_not_lose_the_batch(client):
    r = _post(
        client,
        _event("process", name="mimikatz.exe", cmdline="mimikatz.exe"),
        _event("process", name="powershell.exe", cmdline=LONG),
    )
    assert r.status_code == 200, r.text
    assert r.json() == {"ingested": 2, "alerts_created": 3}
    full = [a for a in client.get("/api/alerts").json() if a["title"] == "Şüpheli komut satırı"]
    assert any(LONG in a["description"] for a in full)  # the analyst still sees all of it


@pytest.mark.parametrize(
    "event",
    [
        _event("phishing", url="http://paypal.secure-login.verify.tk/" + "a" * 300, score=0.97),
        _event("file_change", path="C:/Users/x/" + "proje/" * 60 + "a.docx", action="modified"),
        _event("vuln_finding", type="x" * 200, severity="y" * 90, url="u" * 400, param="p",
               tactic="t" * 200, technique="T" * 200),
        _event("vuln_finding", type="sqli", severity=["high"], tactic={"a": 1}, technique=5),
        _event("dga_detection", domain="d" * 600, score=0.99),
        _event("waf_detection", category="sqli", path="/" + "p" * 900, source_ip="1.2.3.4"),
        _event("canary_triggered", kind="web", token="k" * 400, source_ip="1.2.3.4"),
        _event("process", name="nc.exe", cmdline="nc -e \x00 \ud800"),
    ],
    ids=["phishing", "file", "vuln", "vuln-types", "dga", "waf", "canary", "nul"],
)
def test_odd_values_still_raise_an_alert(client, event):
    r = _post(client, event)
    assert r.status_code == 200, r.text
    assert r.json()["alerts_created"] >= 1
    _stored_alerts()


def test_long_keys_still_tell_alerts_apart(client):
    _post(client, _event("process", cmdline=LONG + "1"), _event("process", cmdline=LONG + "1"))
    _post(client, _event("process", cmdline=LONG + "2"))
    rows = [(count, key) for rule, count, key in _stored_alerts() if rule == "suspicious-cmdline"]
    assert [count for count, _ in rows] == [2, 1]
    assert rows[0][1].startswith("ws-01|cmd|powershell.exe")


def test_long_canary_token_is_recorded(client):
    assert client.get("/api/canary/" + "k" * 300).status_code == 200
    assert [rule for rule, _, _ in _stored_alerts()] == ["canary-triggered"]


@pytest.mark.parametrize(
    "event",
    [_event("process", agent_id="a" * 129), _event("e" * 65), _event("process", agent_id="a\x00b"),
     _event("process", agent_id="a\ud800"), _event("e\ud800")],
    ids=["agent_id", "event_type", "nul", "surrogate", "surrogate-type"],
)
def test_unstorable_identity_is_a_clear_client_error(client, event):
    r = _post(client, event)
    assert r.status_code == 422
    assert client.get("/api/events").json() == []


def test_triage_and_blocklist_reject_what_cannot_be_stored(client):
    _post(client, _event("process", name="nc.exe"))
    alert_id = client.get("/api/alerts").json()[0]["id"]
    for body in ({"assignee": "x" * 129}, {"tags": "x" * 257}, {"note": "a\x00b"}):
        assert client.post(f"/api/alerts/{alert_id}/triage", json=body).status_code == 422
    assert client.post("/api/blocklist/not-an-ip").status_code == 422
    assert client.get("/api/blocklist").json() == []


def test_auto_block_ignores_a_source_that_is_not_an_ip(client, monkeypatch):
    from app import config, responder

    monkeypatch.setattr(config, "AUTO_BLOCK", True)
    responder._blocked.clear()  # filled at import time from the previous run's database
    try:
        for source in ("h" * 300, {"ip": "1.2.3.4"}, "evil.example", "fe80::1%" + "z" * 300):
            r = _post(client, _event("canary_triggered", kind="web", token="t", source_ip=source))
            assert (r.status_code, r.json()["alerts_created"]) == (200, 1), r.text
        assert responder.list_blocked() == []
        _post(client, _event("canary_triggered", kind="web", token="t2", source_ip="9.9.9.9"))
        assert responder.list_blocked() == ["9.9.9.9"]
    finally:
        responder._blocked.clear()


@pytest.mark.parametrize(
    "value,text", [(math.nan, "NaN"), (math.inf, "Infinity"), (-math.inf, "-Infinity")]
)
def test_a_number_json_does_not_know_does_not_lose_the_batch(client, value, text):
    """Python reads and writes NaN and Infinity (1e999 is enough); PostgreSQL refuses the row."""
    r = _post(client, _event("ueba_anomaly", username="x", score=value, more=[{"deep": value}]),
              _event("process", name="mimikatz.exe"))
    assert r.status_code == 200, r.text
    assert r.json()["ingested"] == 2
    stored = client.get("/api/events").json()[1]["data"]
    assert stored["score"] == stored["more"][0]["deep"] == text
    assert client.get("/api/integrity/verify").json()["valid"] is True


def test_a_name_that_is_not_text_does_not_empty_the_event_list(client):
    """Linux accepts a file called b"\\xff" and Windows one with half a character; Python sends both as
    half a surrogate pair. One such file, which anyone can create, made GET /api/events fail."""
    data = {"path": "/srv/\udcff.txt", "action": "created", "more": [{"\ud800": "\U0001f600"}]}
    assert _post(client, _event("file_change", **data)).status_code == 200
    r = client.get("/api/events")
    assert r.status_code == 200
    shown = r.json()[0]["data"]
    assert shown == {"path": r"/srv/\udcff.txt", "action": "created", "more": [{r"\ud800": "\U0001f600"}]}
    assert client.get("/api/integrity/verify").json()["valid"] is True  # stored exactly as it was sent


@pytest.mark.parametrize("levels,status", [(99, 200), (300, 422), (5000, 422)])
def test_data_nested_too_deeply_to_be_shown_is_refused(client, levels, status):
    """The same with 300 brackets: accepted, and no answer could contain it."""
    nested = "[" * levels + "]" * levels
    r = client.post(
        "/api/ingest", headers={"Content-Type": "application/json"},
        content='{"events": [{"agent_id": "a", "event_type": "b", "data": {"x": %s}}]}' % nested,
    )
    assert r.status_code == status, r.text[:200]
    r = client.get("/api/events")
    assert (r.status_code, len(r.json())) == (200, 1 if status == 200 else 0)
