"""Secure ingestion tests: valid=200, forged signature=401, wrong key=400, replay=409."""
import base64
import datetime as dt

import pytest
from aegis_crypto import aesgcm, canonical, derive_aes_key, keys, signing


def _now_iso():
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None).isoformat()


@pytest.fixture()
def provisioned(tmp_path, monkeypatch):
    """Points the keystore to a temp directory; generates the ECDH keys.

    Returns: (agent_id, ed25519_priv, derived_aes_key)
    """
    from app import keystore

    agents_dir = tmp_path / "agents"
    agents_dir.mkdir()
    monkeypatch.setattr(keystore, "SERVER_KEYS_DIR", tmp_path)
    monkeypatch.setattr(keystore, "KEYS_DIR", agents_dir)

    # Server X25519 pair
    server_x = keys.generate_x25519()
    keys.save_x25519_private(server_x, tmp_path / "server_x25519.key")
    keys.save_x25519_public(server_x, tmp_path / "server_x25519.pub")

    # Agent Ed25519 (signing) + X25519 (ECDH)
    ed = keys.generate_ed25519()
    keys.save_public_key(ed, agents_dir / "ag.pub")
    agent_x = keys.generate_x25519()
    keys.save_x25519_public(agent_x, agents_dir / "ag.x25519.pub")

    # Agent-side derived AES (must equal the one derived from server_priv + agent_pub)
    aes = derive_aes_key(agent_x, server_x.public_key())
    return "ag", ed, aes


def _envelope(agent, priv, aes, events, ts=None):
    signed = []
    for e in events:
        cb = canonical.event_canonical(agent, e["event_type"], e["timestamp"], e["data"])
        signed.append({**e, "agent_id": agent, "signature": signing.sign(priv, cb)})
    pt = canonical.canonical_bytes({"ts": ts or _now_iso(), "events": signed})
    nonce, ct = aesgcm.encrypt(aes, pt)
    return {"agent_id": agent, "nonce": nonce, "ciphertext": ct}, signed


_EV = [{"event_type": "process", "timestamp": "2026-01-01T00:00:00", "data": {"name": "x"}}]


def test_secure_valid(client, provisioned):
    agent, priv, aes = provisioned
    env, _ = _envelope(agent, priv, aes, _EV)
    assert client.post("/api/ingest/secure", json=env).status_code == 200
    # An event from the secure channel is marked as signed.
    assert client.get("/api/events").json()[0]["signed"] is True


def test_secure_forged_signature(client, provisioned):
    agent, priv, aes = provisioned
    _, signed = _envelope(agent, priv, aes, _EV)
    bad = bytearray(base64.b64decode(signed[0]["signature"]))
    bad[-1] ^= 0x01
    signed[0]["signature"] = base64.b64encode(bytes(bad)).decode()
    pt = canonical.canonical_bytes({"ts": _now_iso(), "events": signed})
    nonce, ct = aesgcm.encrypt(aes, pt)
    r = client.post("/api/ingest/secure", json={"agent_id": agent, "nonce": nonce, "ciphertext": ct})
    assert r.status_code == 401


def test_secure_wrong_key(client, provisioned):
    agent, priv, _aes = provisioned
    env, _ = _envelope(agent, priv, keys.generate_aes_key(), _EV)  # wrong AES
    assert client.post("/api/ingest/secure", json=env).status_code == 400


@pytest.mark.parametrize("field,value", [
    ("event_type", "e" * 65), ("event_type", "tpm_attestation"), ("timestamp", "yesterday"),
])
def test_secure_unstorable_event_is_422(client, provisioned, field, value):
    """A correctly signed event can still hold what the database cannot store."""
    agent, priv, aes = provisioned
    env, _ = _envelope(agent, priv, aes, [{**_EV[0], field: value}])
    r = client.post("/api/ingest/secure", json=env)
    assert (r.status_code, r.json()["detail"]) == (422, f"Invalid event field: {field}")
    assert client.get("/api/events").json() == []


def test_secure_unknown_agent(client, provisioned):
    _, priv, aes = provisioned
    env, _ = _envelope("ag", priv, aes, _EV)
    env["agent_id"] = "unknown"
    assert client.post("/api/ingest/secure", json=env).status_code == 401


def test_secure_replay_rejected(client, provisioned):
    agent, priv, aes = provisioned
    env, _ = _envelope(agent, priv, aes, _EV)
    assert client.post("/api/ingest/secure", json=env).status_code == 200
    # Send the same envelope again -> replay
    assert client.post("/api/ingest/secure", json=env).status_code == 409


@pytest.mark.parametrize("variant", ["\n", " ", "!", "===="])
def test_secure_replay_with_reencoded_nonce_rejected(client, provisioned, variant):
    """The base64 decoder ignores stray characters, so the same nonce can be written many ways."""
    agent, priv, aes = provisioned
    env, _ = _envelope(agent, priv, aes, _EV)
    assert client.post("/api/ingest/secure", json=env).status_code == 200
    env["nonce"] += variant
    assert client.post("/api/ingest/secure", json=env).status_code in (400, 409)


def test_secure_event_for_another_agent_rejected(client, provisioned):
    """A registered agent must not be able to write events in another agent's name."""
    agent, priv, aes = provisioned
    cb = canonical.event_canonical("other", "process", "2026-01-01T00:00:00", {"name": "x"})
    ev = {**_EV[0], "agent_id": "other", "signature": signing.sign(priv, cb)}
    nonce, ct = aesgcm.encrypt(aes, canonical.canonical_bytes({"ts": _now_iso(), "events": [ev]}))
    r = client.post("/api/ingest/secure", json={"agent_id": agent, "nonce": nonce, "ciphertext": ct})
    assert r.status_code == 401
    assert client.get("/api/events").json() == []


@pytest.mark.parametrize("payload", [[], {"ts": 5, "events": [1]}, {"ts": None}, {"events": "x"}])
def test_secure_malformed_content_is_400(client, provisioned, payload):
    agent, _, aes = provisioned
    if isinstance(payload, dict) and payload.get("ts") == 5:
        payload = {**payload, "ts": _now_iso()}
    nonce, ct = aesgcm.encrypt(aes, canonical.canonical_bytes(payload))
    r = client.post("/api/ingest/secure", json={"agent_id": agent, "nonce": nonce, "ciphertext": ct})
    assert r.status_code == 400


def test_secure_timezone_aware_timestamp_accepted(client, provisioned):
    agent, priv, aes = provisioned
    env, _ = _envelope(agent, priv, aes, _EV, ts=_now_iso() + "+00:00")
    assert client.post("/api/ingest/secure", json=env).status_code == 200


def test_secure_impossible_timestamp_rejected(client, provisioned):
    agent, priv, aes = provisioned
    env, _ = _envelope(agent, priv, aes, _EV, ts="0001-01-01T00:00:00+03:00")  # before the year 1 in UTC
    assert client.post("/api/ingest/secure", json=env).status_code == 401


def test_secure_stale_timestamp_rejected(client, provisioned):
    agent, priv, aes = provisioned
    old = (dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) - dt.timedelta(hours=1)).isoformat()
    env, _ = _envelope(agent, priv, aes, _EV, ts=old)
    assert client.post("/api/ingest/secure", json=env).status_code == 401


def _pfs_envelope(agent, priv, server_pub, events, ts=None):
    """Build a version-2 (PFS) envelope: fresh ephemeral key, AES from ECDH(eph, server_pub)."""
    from aegis_crypto import pfs

    aes, epk = pfs.sender_session_key(server_pub)
    signed = []
    for e in events:
        cb = canonical.event_canonical(agent, e["event_type"], e["timestamp"], e["data"])
        signed.append({**e, "agent_id": agent, "signature": signing.sign(priv, cb)})
    pt = canonical.canonical_bytes({"ts": ts or _now_iso(), "events": signed})
    nonce, ct = aesgcm.encrypt(aes, pt)
    return {"agent_id": agent, "nonce": nonce, "ciphertext": ct, "version": 2, "epk": epk}


def test_secure_valid_pfs_v2(client, provisioned):
    """A PFS (ephemeral-static ECDH) envelope decrypts and verifies end-to-end."""
    from app import keystore

    agent, priv, _aes = provisioned
    server_pub = keystore.server_x25519_private().public_key()
    env = _pfs_envelope(agent, priv, server_pub, _EV)
    assert client.post("/api/ingest/secure", json=env).status_code == 200
    assert client.get("/api/events").json()[0]["signed"] is True


def test_secure_pfs_bad_epk_rejected(client, provisioned):
    """A malformed ephemeral public key is rejected (400), not a 500."""
    from app import keystore

    agent, priv, _aes = provisioned
    server_pub = keystore.server_x25519_private().public_key()
    env = _pfs_envelope(agent, priv, server_pub, _EV)
    env["epk"] = "not-a-valid-key"
    assert client.post("/api/ingest/secure", json=env).status_code == 400


@pytest.mark.parametrize("change", [
    {"timestamp": "2026-01-01T00:00:00Z"}, {"timestamp": "2026-01-01 00:00:00"},
    {"timestamp": "2026-01-01T00:00:00.5"}, {"timestamp": None}, {"data": None},
    {"data": {"score": float("nan")}},
], ids=["zone", "space", "short-fraction", "no-time", "no-data", "nan"])
def test_secure_event_that_could_not_be_verified_again_is_refused(client, provisioned, change):
    """Signatures are checked again later against the stored event. One that is stored in another
    spelling than the signed one would be reported as forged for ever."""
    agent, priv, aes = provisioned
    env, _ = _envelope(agent, priv, aes, [{**_EV[0], **change}])
    r = client.post("/api/ingest/secure", json=env)
    assert r.status_code == 422, r.text
    assert next(iter(change)) in r.json()["detail"]
    assert client.get("/api/events").json() == []


def test_secure_events_pass_the_signature_audit(client, provisioned):
    agent, priv, aes = provisioned
    events = [{**_EV[0], "timestamp": ts} for ts in ("2026-01-01T00:00:00", "2026-01-01T00:00:00.500000")]
    env, _ = _envelope(agent, priv, aes, events)
    assert client.post("/api/ingest/secure", json=env).status_code == 200
    audit = client.get("/api/crypto/verify-signatures").json()
    assert (audit["total_signed"], audit["valid"]) == (2, 2)


def test_unreadable_server_key_is_explained_in_the_log(client, provisioned, monkeypatch, caplog):
    """In Docker on Linux the server runs as uid 1000, and the key belongs to whoever created it."""
    def refuse(path):
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr(keys, "load_x25519_private", refuse)
    agent, priv, aes = provisioned
    env, _ = _envelope(agent, priv, aes, _EV)
    with pytest.raises(PermissionError):
        client.post("/api/ingest/secure", json=env)
    assert "server_x25519.key" in caplog.text and "AEGIS_UID" in caplog.text
