"""API key auth tests (WP4)."""


def test_auth_off_by_default(client):
    # AEGIS_API_KEYS not set -> ingest works without a key (demo compatibility)
    r = client.post("/api/ingest", json={"events": [
        {"agent_id": "t", "event_type": "process", "data": {"name": "x"}}
    ]})
    assert r.status_code == 200


def test_auth_enforced_when_configured(client, monkeypatch):
    from app import config

    monkeypatch.setattr(config, "API_KEYS", {"secret123"})
    body = {"events": [{"agent_id": "t", "event_type": "process", "data": {"name": "x"}}]}

    assert client.post("/api/ingest", json=body).status_code == 401
    assert client.post("/api/ingest", json=body, headers={"X-API-Key": "wrong"}).status_code == 401
    assert client.post("/api/ingest", json=body, headers={"X-API-Key": "secret123"}).status_code == 200
    # Read endpoints stay open (dashboard polling)
    assert client.get("/api/alerts").status_code == 200


def test_alert_status_change_requires_key(client, monkeypatch):
    from app import config

    # first produce an alert (while auth is off)
    client.post("/api/ingest", json={"events": [
        {"agent_id": "t", "event_type": "process", "data": {"name": "mimikatz.exe"}}
    ]})
    alert_id = client.get("/api/alerts").json()[0]["id"]

    monkeypatch.setattr(config, "API_KEYS", {"k"})
    assert client.post(f"/api/alerts/{alert_id}/status?status=closed").status_code == 401
    assert client.post(
        f"/api/alerts/{alert_id}/status?status=closed", headers={"X-API-Key": "k"}
    ).status_code == 200


def test_audit_line_names_the_key_by_its_place_and_gives_nothing_of_it_away(client, monkeypatch, caplog):
    """A hash of the key in the log would let anyone who reads the log try guesses against it."""
    import hashlib

    from app import config

    monkeypatch.setattr(config, "API_KEYS", ["first", "second"])
    with caplog.at_level("INFO", logger="aegis.audit"):
        for key, ip in (("second", "9.9.9.1"), ("first", "9.9.9.2")):
            assert client.post(f"/api/blocklist/{ip}", headers={"X-API-Key": key}).status_code == 200
    lines = [rec.getMessage() for rec in caplog.records if rec.name == "aegis.audit"]
    assert [line.split("actor=")[1].split()[0] for line in lines] == ["key#2", "key#1"]
    for key in ("first", "second"):
        assert hashlib.sha256(key.encode()).hexdigest()[:8] not in caplog.text
        assert key not in caplog.text


def test_non_ascii_key_is_401_not_500(client, monkeypatch):
    from app import config

    monkeypatch.setattr(config, "API_KEYS", {"secret123"})
    r = client.post("/api/ingest", json={"events": []}, headers={"X-API-Key": "\u00e9".encode("latin-1")})
    assert r.status_code == 401


def test_request_id_is_kept_only_when_plain(client):
    assert client.get("/", headers={"X-Request-ID": "abc-1.2_3"}).headers["X-Request-ID"] == "abc-1.2_3"
    for bad in ("x" * 65, "a b", "a ip=1.2.3.4"):
        assert client.get("/", headers={"X-Request-ID": bad}).headers["X-Request-ID"] != bad


def test_list_limit_must_be_positive(client):
    for path in ("/api/alerts", "/api/events"):
        assert client.get(f"{path}?limit=-1").status_code == 422
