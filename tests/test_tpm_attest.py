"""TPM 2.0 attestation tests (Milestone 7).

Unit: soft-TPM extend / quote / verify / drift.
Integration: enroll -> challenge -> quote, with pass / drift / replay / forgery outcomes and the
matching SOC alerts.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest
import requests
from aegis_agent.client import SocClient
from aegis_crypto import keys, tpm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

GOLDEN = {
    0: b"UEFI firmware v1.0",
    4: b"Boot manager: bootmgfw.efi",
    7: b"Secure Boot: ENABLED",
    8: b"OS loader: kernel sig=ok",
}


def _measure(components):
    soft = tpm.SoftTPM()
    soft.measure_boot(components)
    return soft.read(sorted(components))


def _pem(priv):
    return (
        priv.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )


# --------------------------- unit: soft-TPM ---------------------------
def test_extend_is_deterministic_and_order_sensitive():
    a, b = tpm.SoftTPM(), tpm.SoftTPM()
    a.measure_boot(GOLDEN)
    b.measure_boot(GOLDEN)
    assert a.read(sorted(GOLDEN)) == b.read(sorted(GOLDEN))
    # A different measurement in one PCR changes only that PCR.
    c = tpm.SoftTPM()
    c.measure_boot({**GOLDEN, 7: b"Secure Boot: DISABLED"})
    got = c.read(sorted(GOLDEN))
    assert got[7] != a.read([7])[7]
    assert got[0] == a.read([0])[0]


def test_quote_roundtrip_verifies():
    ak = keys.generate_ed25519()
    quote = tpm.make_quote(ak, "nonce123", _measure(GOLDEN))
    ok, reason = tpm.verify_quote(ak.public_key(), quote, "nonce123")
    assert ok and reason == ""


def test_quote_tampered_pcr_breaks_digest():
    ak = keys.generate_ed25519()
    quote = tpm.make_quote(ak, "n", _measure(GOLDEN))
    # Flip a reported PCR without re-signing -> digest no longer matches.
    quote["pcrs"]["7"] = "00" * 32
    ok, reason = tpm.verify_quote(ak.public_key(), quote, "n")
    assert not ok and reason == "pcr_digest_mismatch"


def test_quote_forged_signature_rejected():
    ak, rogue = keys.generate_ed25519(), keys.generate_ed25519()
    quote = tpm.make_quote(ak, "n", _measure(GOLDEN))
    ok, reason = tpm.verify_quote(rogue.public_key(), quote, "n")
    assert not ok and reason == "bad_signature"


def test_quote_nonce_mismatch_rejected():
    ak = keys.generate_ed25519()
    quote = tpm.make_quote(ak, "old", _measure(GOLDEN))
    ok, reason = tpm.verify_quote(ak.public_key(), quote, "fresh")
    assert not ok and reason == "nonce_mismatch"


def test_diff_baseline_reports_changed_pcrs():
    base = _measure(GOLDEN)
    tampered = _measure({**GOLDEN, 7: b"Secure Boot: DISABLED"})
    assert tpm.diff_baseline(tampered, base) == [7]
    assert tpm.diff_baseline(base, base) == []


# --------------------------- integration: SOC ---------------------------
def _enroll(client, ak, pcrs=None):
    pcrs = pcrs or _measure(GOLDEN)
    r = client.post(
        "/api/attest/enroll",
        json={
            "agent_id": "ep1",
            "ak_pubkey": _pem(ak),
            "pcrs": pcrs,
            "selection": sorted(pcrs),
        },
    )
    assert r.status_code == 200
    return pcrs


def _nonce(client):
    r = client.post("/api/attest/challenge", json={"agent_id": "ep1"})
    assert r.status_code == 200
    return r.json()["nonce"]


def _alert_rule_ids(client):
    return {a["rule_id"] for a in client.get("/api/alerts").json()}


def test_challenge_unenrolled_agent_404(client):
    assert client.post("/api/attest/challenge", json={"agent_id": "nope"}).status_code == 404


def test_attest_pass_no_alert(client):
    ak = keys.generate_ed25519()
    _enroll(client, ak)
    quote = tpm.make_quote(ak, _nonce(client), _measure(GOLDEN))
    res = client.post("/api/attest/quote", json={"agent_id": "ep1", "quote": quote}).json()
    assert res == {"verified": True, "result": "pass", "reason": "", "drifted_pcrs": []}
    assert "tpm-pcr-drift" not in _alert_rule_ids(client)
    assert "tpm-attestation-fail" not in _alert_rule_ids(client)


def test_attest_drift_raises_alert(client):
    ak = keys.generate_ed25519()
    _enroll(client, ak)
    tampered = _measure({**GOLDEN, 7: b"Secure Boot: DISABLED"})
    quote = tpm.make_quote(ak, _nonce(client), tampered)
    res = client.post("/api/attest/quote", json={"agent_id": "ep1", "quote": quote}).json()
    assert res["result"] == "pcr_drift" and res["drifted_pcrs"] == [7]
    assert "tpm-pcr-drift" in _alert_rule_ids(client)


def test_attest_replay_rejected(client):
    ak = keys.generate_ed25519()
    _enroll(client, ak)
    captured = tpm.make_quote(ak, _nonce(client), _measure(GOLDEN))
    _nonce(client)  # server rotates the nonce -> the captured quote is stale
    res = client.post("/api/attest/quote", json={"agent_id": "ep1", "quote": captured}).json()
    assert res["result"] == "attestation_fail" and res["reason"] == "nonce_mismatch"
    assert "tpm-attestation-fail" in _alert_rule_ids(client)


def test_attest_forged_key_rejected(client):
    ak, rogue = keys.generate_ed25519(), keys.generate_ed25519()
    _enroll(client, ak)
    forged = tpm.make_quote(rogue, _nonce(client), _measure(GOLDEN))
    res = client.post("/api/attest/quote", json={"agent_id": "ep1", "quote": forged}).json()
    assert res["result"] == "attestation_fail" and res["reason"] == "bad_signature"
    assert "tpm-attestation-fail" in _alert_rule_ids(client)


def test_quote_without_challenge_rejected(client):
    ak = keys.generate_ed25519()
    _enroll(client, ak)
    # No /challenge issued -> nothing to answer.
    quote = tpm.make_quote(ak, "made-up-nonce", _measure(GOLDEN))
    res = client.post("/api/attest/quote", json={"agent_id": "ep1", "quote": quote}).json()
    assert res["result"] == "attestation_fail" and res["reason"] == "no_challenge_or_stale"


def test_status_reports_worst_first(client):
    ak = keys.generate_ed25519()
    _enroll(client, ak)
    # Drive one drift verdict, then read the per-endpoint status surface.
    tampered = _measure({**GOLDEN, 7: b"Secure Boot: DISABLED"})
    client.post(
        "/api/attest/quote",
        json={"agent_id": "ep1", "quote": tpm.make_quote(ak, _nonce(client), tampered)},
    )
    rows = client.get("/api/attest/status").json()
    assert len(rows) == 1
    row = rows[0]
    assert row["agent_id"] == "ep1"
    assert row["last_result"] == "pcr_drift"
    assert row["drifted_pcrs"] == [7]
    assert row["pcr_count"] == len(GOLDEN)


def test_enroll_invalid_pubkey_rejected(client):
    r = client.post(
        "/api/attest/enroll",
        json={"agent_id": "ep1", "ak_pubkey": "not-a-pem", "pcrs": _measure(GOLDEN)},
    )
    assert r.status_code == 400


def _try_enroll(client, ak, pcrs, **extra):
    return client.post("/api/attest/enroll", json={"agent_id": "ep1", "ak_pubkey": _pem(ak), "pcrs": pcrs, **extra})


def test_enrolling_again_cannot_replace_the_baseline(client):
    """A tampered machine that restarts must not make its new state the trusted one."""
    ak = keys.generate_ed25519()
    _enroll(client, ak)
    tampered = _measure({**GOLDEN, 4: b"Boot manager: evil.efi"})
    assert _try_enroll(client, ak, tampered).status_code == 409
    assert _try_enroll(client, keys.generate_ed25519(), _measure(GOLDEN)).status_code == 409
    assert _try_enroll(client, ak, tampered, replace=True).status_code == 409  # no such shortcut
    assert _try_enroll(client, ak, _measure(GOLDEN)).status_code == 200  # the same again is fine

    quote = tpm.make_quote(ak, _nonce(client), tampered)
    res = client.post("/api/attest/quote", json={"agent_id": "ep1", "quote": quote}).json()
    assert res["result"] == "pcr_drift"
    assert "tpm-pcr-drift" in _alert_rule_ids(client)


def test_an_administrator_can_accept_a_new_baseline(client):
    """After a planned firmware update: on the server itself, not with the key every agent holds."""
    ak = keys.generate_ed25519()
    _enroll(client, ak)

    def forget(agent_id):
        return subprocess.run(
            [sys.executable, "-m", "app.maintenance", "forget-baseline", agent_id],
            cwd=Path(__file__).resolve().parent.parent / "server", env=dict(os.environ),
            capture_output=True, text=True, timeout=120,
        )

    assert forget("nobody").returncode == 1
    done = forget("ep1")
    assert done.returncode == 0, done.stderr
    assert client.post("/api/attest/challenge", json={"agent_id": "ep1"}).status_code == 404
    updated = _measure({**GOLDEN, 0: b"UEFI firmware v2.0"})
    assert _try_enroll(client, ak, updated).status_code == 200


@pytest.mark.parametrize("pcrs", [{"abc": "00" * 32}, {"24": "00" * 32}, {"-1": "00" * 32},
                                  {"0": "zz" * 32}, {"0": "00"}, {"0": 5}])
def test_enroll_refuses_a_baseline_no_quote_can_match(client, pcrs):
    assert _try_enroll(client, keys.generate_ed25519(), pcrs).status_code == 422


def test_enroll_refuses_a_key_that_cannot_sign_quotes(client):
    assert _try_enroll(client, rsa.generate_private_key(65537, 2048), _measure(GOLDEN)).status_code == 400


@pytest.mark.parametrize("quote", [
    {"pcrs": []}, {"pcrs": "x"}, {"pcrs": {"0": "zz"}}, {"pcrs": {"0": "00" * 32}, "selection": 7},
    {"pcrs": {"0": "00" * 32}, "selection": ["1e999"]},
], ids=["list", "text", "not-hex", "selection", "selection-text"])
def test_a_malformed_quote_is_an_alert_not_a_server_error(client, quote):
    """An error used up the challenge and told the SOC nothing."""
    _enroll(client, keys.generate_ed25519())
    body = {"nonce": _nonce(client), "pcr_digest": "x", "sig": "x", **quote}
    r = client.post("/api/attest/quote", json={"agent_id": "ep1", "quote": body})
    assert (r.status_code, r.json()["reason"]) == (200, "malformed_quote")
    assert "tpm-attestation-fail" in _alert_rule_ids(client)


def test_an_endpoint_cannot_report_its_own_verdict(client):
    """The API key is stored on the endpoint: whoever controls it could write "pass" over the alert."""
    ak = keys.generate_ed25519()
    _enroll(client, ak)
    drifted = tpm.make_quote(ak, _nonce(client), _measure({**GOLDEN, 7: b"Secure Boot: DISABLED"}))
    client.post("/api/attest/quote", json={"agent_id": "ep1", "quote": drifted})
    fake = {"agent_id": "ep1", "event_type": "tpm_attestation", "data": {"result": "pass"}}
    assert client.post("/api/ingest", json={"events": [fake]}).status_code == 422
    assert client.get("/api/attest/status").json()[0]["last_result"] == "pcr_drift"


@pytest.fixture()
def agent(client, tmp_path, monkeypatch):
    """Starts the agent's own attestation code against the test server."""
    from aegis_agent import tpm_attest

    def post(url, json=None, headers=None, timeout=None, **_tls):
        return client.post(url.removeprefix("http://soc"), json=json, headers=headers)

    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setattr(tpm, "real_pcr_read", lambda selection: None)
    return lambda boot=GOLDEN: tpm_attest.TpmAttestor("ep1", tmp_path / "ak.key", boot)


def test_agent_restarted_on_a_tampered_machine_raises_the_alert(client, agent):
    soc = SocClient("http://soc")
    assert agent().attest(soc)["result"] == "pass"  # the first contact enrolls
    evil = {**GOLDEN, 4: b"Boot manager: evil.efi"}
    assert agent(evil).attest(soc)["result"] == "pcr_drift"
    assert agent(evil).attest(soc)["result"] == "pcr_drift"
    assert "tpm-pcr-drift" in _alert_rule_ids(client)


def test_agent_enrolls_with_the_api_key(client, agent, monkeypatch):
    from app import config

    monkeypatch.setattr(config, "API_KEYS", {"k1"})
    with pytest.raises(Exception, match="401"):
        agent().attest(SocClient("http://soc"))
    assert agent().attest(SocClient("http://soc", api_key="k1"))["result"] == "pass"


def test_a_stranger_cannot_use_up_the_nonce_of_an_agent(client, monkeypatch):
    """Both calls were open to the whole network: a healthy endpoint then failed its attestation."""
    from app import config

    ak = keys.generate_ed25519()
    _enroll(client, ak)
    nonce = _nonce(client)
    monkeypatch.setattr(config, "API_KEYS", ["k1"])
    for path, extra in (("challenge", {}), ("quote", {"quote": {}})):
        r = client.post(f"/api/attest/{path}", json={"agent_id": "ep1", **extra})
        assert r.status_code == 401, path
    quote = {"agent_id": "ep1", "quote": tpm.make_quote(ak, nonce, _measure(GOLDEN))}
    r = client.post("/api/attest/quote", json=quote, headers={"X-API-Key": "k1"})
    assert r.json()["result"] == "pass"
    assert "tpm-attestation-fail" not in _alert_rule_ids(client)


def test_agent_does_not_need_the_server_when_it_starts(client, agent, tmp_path, monkeypatch):
    """Enrollment was tried once, at the start: if the server was down then, attestation never worked."""
    from aegis_agent import main

    rounds, reach = [], requests.post

    def post(*args, **kwargs):
        if not rounds:
            raise ConnectionError("the server is still starting")
        return reach(*args, **kwargs)

    def sleep(_seconds):
        rounds.append(1)
        if len(rounds) == 2:
            raise KeyboardInterrupt

    config = tmp_path / "config.yaml"
    config.write_text("server_url: http://soc\nagent_id: ep1\ntpm_attest: true\ntpm_attest_interval: 0\n"
                      f"tpm_ak_key: {(tmp_path / 'ak.key').as_posix()}\n", encoding="utf-8")
    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setattr(main.TelemetryCollector, "collect", lambda self: [])
    monkeypatch.setattr(main.time, "sleep", sleep)
    monkeypatch.setattr(sys, "argv", ["aegis-agent", "--config", str(config)])
    with pytest.raises(KeyboardInterrupt):
        main.main()
    assert client.get("/api/attest/status").json()[0]["last_result"] == "pass"
