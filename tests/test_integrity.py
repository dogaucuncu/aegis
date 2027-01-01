"""Hash-chain integrity (tamper-evident log) tests."""
import datetime as dt

import pytest


def test_integrity_valid_then_detects_tamper(client):
    client.post("/api/ingest", json={"events": [
        {"agent_id": "t", "event_type": "process", "data": {"name": "a"}},
        {"agent_id": "t", "event_type": "process", "data": {"name": "b"}},
    ]})
    assert client.get("/api/integrity/verify").json()["valid"] is True

    # Manually modify an event in the DB (tampering)
    from app import models
    from app.database import SessionLocal

    db = SessionLocal()
    ev = db.query(models.Event).order_by(models.Event.id.asc()).first()
    ev.data = {"tampered": True}
    db.commit()
    tampered_id = ev.id
    db.close()

    res = client.get("/api/integrity/verify").json()
    assert res["valid"] is False
    assert res["broken_at_event_id"] == tampered_id


def _ingest(client, *timestamps):
    events = [
        {"agent_id": "t", "event_type": "process", "timestamp": ts, "data": {"n": i}}
        for i, ts in enumerate(timestamps)
    ]
    assert client.post("/api/ingest", json={"events": events}).status_code == 200


def _verify(client):
    return client.get("/api/integrity/verify").json()


def _delete_events(keep):
    from app import models
    from app.database import SessionLocal

    with SessionLocal() as db:
        ids = [i for (i,) in db.query(models.Event.id).order_by(models.Event.id)]
        db.query(models.Event).filter(models.Event.id.in_(ids[keep:])).delete()
        db.commit()
        return ids


def test_deleting_the_newest_events_is_noticed(client):
    """An intruder removes the newest events, their own traces: the rest is still a valid chain."""
    _ingest(client, None, None, None)
    ids = _delete_events(keep=1)
    res = _verify(client)
    assert (res["valid"], res["total_events"], res["broken_at_event_id"]) == (False, 1, None)
    assert f"#{ids[0]}" in res["message"]  # where the log ends now

    _ingest(client, None)  # the next event continues the chain after the gap, which stays visible
    assert _verify(client)["valid"] is False


def test_deleting_every_event_is_noticed(client):
    assert _verify(client)["valid"] is True  # a new installation has nothing to compare yet
    _ingest(client, None)
    _delete_events(keep=0)
    assert _verify(client)["valid"] is False


def test_a_missing_chain_head_is_noticed(client):
    from app import models
    from app.database import SessionLocal

    _ingest(client, None, None)
    with SessionLocal() as db:
        db.query(models.ChainHead).delete()
        db.commit()
    assert _verify(client)["valid"] is False


@pytest.mark.parametrize(
    "sent,stored",
    [
        ("2026-01-01T12:00:00Z", "2026-01-01T12:00:00"),
        ("2026-01-01T12:00:00+03:00", "2026-01-01T09:00:00"),
        (1767268800, "2026-01-01T12:00:00"),
        ("0001-01-01T00:00:00+03:00", "0001-01-01T00:00:00"),  # before year 1 in UTC
    ],
    ids=["z", "offset", "number", "year-1"],
)
def test_a_time_zone_does_not_break_the_chain(client, sent, stored):
    """The database keeps no time zone, so the hash must be made without one too."""
    _ingest(client, sent, None)
    assert client.get("/api/events?limit=2").json()[1]["timestamp"] == stored
    assert _verify(client)["valid"] is True


def test_events_hashed_with_a_time_zone_by_an_older_version_still_verify(client):
    from app import integrity, models
    from app.database import SessionLocal

    _ingest(client, "2026-01-01T12:00:00")
    with SessionLocal() as db:
        ev = db.query(models.Event).one()
        old = integrity.compute_hash(
            None, ev.agent_id, ev.event_type, ev.timestamp.replace(tzinfo=dt.timezone.utc), ev.data
        )
        ev.hash = old
        db.get(models.ChainHead, 1).last_hash = old
        db.commit()
    assert _verify(client)["valid"] is True


def test_filters_understand_time_zones(client):
    _ingest(client, "2026-01-01T12:00:00Z")
    hits = lambda **kw: len(client.get("/api/events", params=kw).json())  # noqa: E731
    assert hits(since="2026-01-01T14:30:00+03:00") == 1  # 11:30 UTC
    assert hits(since="2026-01-01T15:30:00+03:00") == 0
    assert hits(until="2026-01-01T14:30:00+03:00") == 0


# ---------- a log that is read in several parts ----------
@pytest.fixture()
def short_pages(monkeypatch):
    from app.api import events

    monkeypatch.setattr(events, "PAGE", 2)


@pytest.mark.parametrize("place", range(5))
def test_a_change_is_found_in_every_part_of_a_long_log(client, short_pages, place):
    from app import models
    from app.database import SessionLocal

    _ingest(client, *[None] * 5)
    assert (_verify(client)["valid"], _verify(client)["total_events"]) == (True, 5)
    with SessionLocal() as db:
        changed = db.query(models.Event).order_by(models.Event.id).offset(place).first()
        changed.data = {"n": "changed"}
        db.commit()
        changed = changed.id
    res = _verify(client)
    assert (res["valid"], res["broken_at_event_id"], res["total_events"]) == (False, changed, 5)


@pytest.mark.parametrize("gone", [2, 3], ids=["end-of-a-part", "start-of-a-part"])
def test_a_deleted_event_is_found_between_two_parts(client, short_pages, gone):
    from app import models
    from app.database import SessionLocal

    _ingest(client, *[None] * 5)
    with SessionLocal() as db:
        ids = [i for (i,) in db.query(models.Event.id).order_by(models.Event.id)]
        db.query(models.Event).filter(models.Event.id == ids[gone - 1]).delete()
        db.commit()
    assert _verify(client)["broken_at_event_id"] == ids[gone]


def test_pruning_while_the_log_is_read_is_not_tampering(client, short_pages, monkeypatch):
    from app import integrity, models
    from app.database import SessionLocal

    _ingest(client, *[None] * 7)
    check, checked = integrity.hash_fits, []

    def prune_after_the_first_part(event, prev_hash):
        checked.append(event.id)
        if len(checked) == 2:
            with SessionLocal() as db:
                db.query(models.Event).filter(models.Event.id < checked[0] + 5).delete()
                db.commit()
        return check(event, prev_hash)

    monkeypatch.setattr(integrity, "hash_fits", prune_after_the_first_part)
    res = _verify(client)
    assert (res["valid"], res["total_events"]) == (True, 2)
