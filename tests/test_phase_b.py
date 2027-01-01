"""Phase B tests: request-id header, audit logging, retention pruning."""
import datetime as dt
import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_request_id_header_present(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.headers.get("X-Request-ID")


def test_request_id_propagated(client):
    r = client.get("/health", headers={"X-Request-ID": "abc123"})
    assert r.headers.get("X-Request-ID") == "abc123"


def test_audit_log_on_status_change(client, caplog):
    client.post("/api/ingest", json={"events": [
        {"agent_id": "t", "event_type": "process", "data": {"name": "mimikatz.exe"}}
    ]})
    alert_id = client.get("/api/alerts").json()[0]["id"]

    with caplog.at_level(logging.INFO, logger="aegis.audit"):
        r = client.post(f"/api/alerts/{alert_id}/status?status=resolved")
    assert r.status_code == 200
    assert any("alert_status_change" in rec.message for rec in caplog.records)


def test_prune_old_closed_alerts(client):
    from app import maintenance, models
    from app.database import SessionLocal
    from app.utils import now_utc

    client.post("/api/ingest", json={"events": [
        {"agent_id": "t", "event_type": "process", "data": {"name": "mimikatz.exe"}}
    ]})

    db = SessionLocal()
    try:
        alert = db.query(models.Alert).first()
        alert.status = "closed"
        alert.created_at = now_utc() - dt.timedelta(days=40)
        db.commit()

        # Within retention window -> nothing removed.
        assert maintenance.prune(db, retention_days=90)["alerts_deleted"] == 0
        # Older than window -> removed.
        assert maintenance.prune(db, retention_days=30)["alerts_deleted"] == 1
        assert db.query(models.Alert).count() == 0
    finally:
        db.close()


def test_prune_disabled_is_noop(client):
    from app import maintenance
    from app.database import SessionLocal

    db = SessionLocal()
    try:
        assert maintenance.prune(db, retention_days=0) == {"alerts_deleted": 0, "events_deleted": 0}
    finally:
        db.close()


def test_audit_and_access_lines_reach_the_server_output(tmp_path):
    """caplog sees every record, so nothing showed that the real server printed none of them."""
    code = """
import logging.config
import uvicorn.config
logging.config.dictConfig(uvicorn.config.LOGGING_CONFIG)  # what `uvicorn app.main:app` does first
import app.main
from fastapi.testclient import TestClient
client = TestClient(app.main.app)
client.post("/api/blocklist/9.9.9.9", headers={"X-Request-ID": "abc123"})
client.delete("/api/blocklist/9.9.9.9")
client.get("/no-such%0apage%1b[2J")
"""
    run = subprocess.run(
        [sys.executable, "-W", "ignore", "-c", code], cwd=ROOT / "server", capture_output=True,
        env={**os.environ, "AEGIS_DATABASE_URL": f"sqlite:///{(tmp_path / 'a.db').as_posix()}"},
        text=True, timeout=120,
    )
    assert run.returncode == 0, run.stderr
    lines = run.stderr.splitlines()

    def only(text):
        hits = [line for line in lines if text in line]
        assert len(hits) == 1, (text, run.stderr)
        return hits[0]

    assert "aegis.audit" in only("manual_block ip=9.9.9.9 actor=anonymous rid=abc123")
    only("unblock ip=9.9.9.9 actor=anonymous rid=")
    only("POST /api/blocklist/9.9.9.9 -> 200")
    only("GET /no-suchpage%1B%5B2J -> 404")  # a path cannot send control codes to the reader's terminal


def _prune_events(client, *ages, days=30):
    """Ingest events that claim to be `ages` days old, prune, return the surviving data."""
    from app import maintenance, models
    from app.database import SessionLocal
    from app.utils import now_utc

    stamps = [(now_utc() - dt.timedelta(days=age)).isoformat() for age in ages]
    client.post("/api/ingest", json={"events": [
        {"agent_id": "t", "event_type": "process", "timestamp": ts, "data": {"name": "nc.exe", "n": i}}
        for i, ts in enumerate(stamps)
    ]})
    with SessionLocal() as db:
        deleted = maintenance.prune(db, days, include_events=True)["events_deleted"]
        left = [ev.data["n"] for ev in db.query(models.Event).order_by(models.Event.id)]
        linked = [a.event_id for a in db.query(models.Alert)]
        assert all(e is None or db.get(models.Event, e) for e in linked)
    assert deleted == len(ages) - len(left)
    return left


@pytest.mark.parametrize(
    "ages,left",
    [
        ((50, 40, 2, 1), [2, 3]),
        ((50, 1, 400, 2), [1, 2, 3]),     # an agent whose clock is behind: its event is not old
        ((50, -900, 40, 2), [3]),         # an agent whose clock is ahead must not stop pruning
        ((60, 50, 40), [2]),              # the newest event stays: the chain head points at it
        ((3, 2, 1), [0, 1, 2]),
    ],
    ids=["plain", "clock-behind", "clock-ahead", "all-old", "nothing-old"],
)
def test_pruning_events_keeps_the_chain_whole(client, ages, left):
    assert _prune_events(client, *ages) == left
    assert client.get("/api/integrity/verify").json()["valid"] is True
    # ... and the next event still fits.
    client.post("/api/ingest", json={"events": [{"agent_id": "t", "event_type": "x", "data": {}}]})
    assert client.get("/api/integrity/verify").json()["valid"] is True


@pytest.mark.parametrize("command", [
    [str(ROOT / "scripts" / "prune.py")],
    ["-m", "app.maintenance", "prune"],  # inside the container there is no scripts/ folder
], ids=["script", "module"])
def test_prune_command(client, command):
    run = subprocess.run(
        [sys.executable, *command, "--days", "30", "--include-events"], cwd=ROOT / "server",
        capture_output=True, text=True, timeout=120,
    )
    assert run.returncode == 0, run.stderr
    assert "0 alerts, 0 events" in run.stdout
