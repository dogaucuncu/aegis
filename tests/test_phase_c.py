"""Phase C tests: agent inventory, triage, MITRE mapping, filters, webhook."""
import pytest


def _ingest(client, agent_id, name):
    return client.post("/api/ingest", json={"events": [
        {"agent_id": agent_id, "event_type": "process", "data": {"name": name}}
    ]})


def test_agent_inventory_heartbeat(client):
    _ingest(client, "ws-01", "chrome.exe")
    _ingest(client, "ws-01", "code.exe")
    _ingest(client, "ws-02", "bash")

    agents = {a["agent_id"]: a for a in client.get("/api/agents").json()}
    assert set(agents) == {"ws-01", "ws-02"}
    assert agents["ws-01"]["event_count"] == 2
    assert agents["ws-02"]["event_count"] == 1
    assert agents["ws-01"]["last_seen"]


def test_mitre_mapping_on_alert(client):
    _ingest(client, "ws-02", "mimikatz.exe")
    alert = client.get("/api/alerts").json()[0]
    assert alert["tactic"] == "Credential Access"
    assert alert["technique"] == "T1003"


def test_alert_triage(client):
    _ingest(client, "ws-02", "mimikatz.exe")
    alert_id = client.get("/api/alerts").json()[0]["id"]

    r = client.post(
        f"/api/alerts/{alert_id}/triage",
        json={"assignee": "alice", "tags": "ir,priority"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["assignee"] == "alice"
    assert body["tags"] == "ir,priority"
    assert body["note"] is None  # untouched (exclude_unset)


def test_alert_filters(client):
    _ingest(client, "ws-02", "mimikatz.exe")   # high
    _ingest(client, "ws-03", "nmap")           # benign, no alert

    # text query matches the suspicious-process title
    hits = client.get("/api/alerts?q=mimikatz").json()
    assert len(hits) == 1
    # severity filter
    assert all(a["severity"] == "high" for a in client.get("/api/alerts?severity=high").json())
    # event text filter
    evs = client.get("/api/events?q=ws-03").json()
    assert evs and all(e["agent_id"] == "ws-03" for e in evs)


def test_alert_filters_find_what_newer_alerts_have_covered(client):
    """The dashboard shows the newest 200 alerts, and apart from them the findings of a scan, for example."""
    from app import models
    from app.database import SessionLocal

    client.post("/api/ingest", json={"events": [
        {"agent_id": "scanner-01", "event_type": "vuln_finding",
         "data": {"type": "sqli", "severity": "critical", "url": "http://lab/", "param": "id"}},
        *({"agent_id": f"pc-{i}", "event_type": "process", "data": {"name": "mimikatz.exe"}} for i in range(3)),
    ]})
    with SessionLocal() as db:  # stored like this by an older version
        db.query(models.Alert).filter(models.Alert.agent_id == "pc-0").update({"severity": "HIGH"})
        db.commit()

    def rules(query):
        return {a["rule_id"] for a in client.get(f"/api/alerts?limit=3&{query}").json()}

    assert rules("") == {"suspicious-process-name"}
    assert rules("rule=vuln-") == rules("rule=vuln-sqli") == rules("severity=critical") == {"vuln-sqli"}
    assert rules("rule=suspicious_process") == rules("rule=process") == set()  # the start, taken literally
    assert len(client.get("/api/alerts?severity=high").json()) == 3


def test_webhook_fires_for_high_severity(client, monkeypatch):
    from app import config, notifications

    captured = []
    monkeypatch.setattr(notifications, "_deliver", lambda url, payload: captured.append((url, payload)))
    monkeypatch.setattr(config, "WEBHOOK_URL", "http://hook.local/test")

    _ingest(client, "ws-02", "mimikatz.exe")  # high-severity alert
    assert len(captured) == 1
    assert "mimikatz" in captured[0][1]["text"].lower()


def test_webhook_text_cannot_carry_slack_markup(monkeypatch):
    from app import config, notifications

    captured = []
    monkeypatch.setattr(notifications, "_deliver", lambda url, payload: captured.append(payload))
    monkeypatch.setattr(config, "WEBHOOK_URL", "http://hook.local/test")
    notifications.notify_alert("r", "high", "user <!channel>", "<https://evil.example|Reset>")
    assert "<" not in captured[0]["text"]


def test_webhook_disabled_by_default(client, monkeypatch):
    from app import notifications

    captured = []
    monkeypatch.setattr(notifications, "_deliver", lambda url, payload: captured.append((url, payload)))
    # WEBHOOK_URL empty by default -> no delivery
    _ingest(client, "ws-02", "mimikatz.exe")
    assert captured == []


@pytest.mark.parametrize("severity,sent", [("critical", 1), ("CRITICAL", 1), ("high", 1), ("medium", 0)])
def test_webhook_fires_for_the_most_severe_alerts(client, monkeypatch, severity, sent):
    from app import config, notifications

    captured = []
    monkeypatch.setattr(notifications, "_deliver", lambda url, payload: captured.append(payload))
    monkeypatch.setattr(config, "WEBHOOK_URL", "http://hook.local/test")
    client.post("/api/ingest", json={"events": [
        {"agent_id": "s", "event_type": "vuln_finding",
         "data": {"type": "command_injection", "url": "http://x", "param": "cmd", "severity": severity}}
    ]})
    assert len(captured) == sent
    # The dashboard filters and colours by the lower-case name.
    assert client.get("/api/alerts").json()[0]["severity"] == severity.lower()
