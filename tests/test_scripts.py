"""The demo scripts and the honeypot against a server that requires an API key, as the README recommends."""
import importlib
import socket
import sys

import pytest
import requests

SOC, ML = "http://127.0.0.1:8000", "http://127.0.0.1:8001"


@pytest.fixture()
def soc(client, tmp_path, monkeypatch):
    """The server requires a key everywhere; the scripts reach it through `requests` as usual."""
    import aegis_ml.serve
    import provision_agent
    import secure_demo
    from app import config, keystore

    def call(method):
        def send(url, json=None, headers=None, timeout=None, **_):
            if url.startswith(ML):
                label = {"/score/url": "phishing", "/score/flow": "attack", "/score/domain": "dga"}
                status, content = 200, b'{"label": "%s", "score": 0.9}' % label[url.removeprefix(ML)].encode()
            elif url.startswith(SOC):
                answer = client.request(method, url.removeprefix(SOC), json=json, headers=headers)
                status, content = answer.status_code, answer.content
            else:
                raise requests.ConnectionError(f"{url} is not running")
            response = requests.Response()
            response.status_code, response._content, response.url = status, content, url
            return response

        return send

    monkeypatch.setattr(requests, "post", call("POST"))
    monkeypatch.setattr(requests, "get", call("GET"))
    monkeypatch.setattr(config, "API_KEYS", ["panel-key", "script-key"])
    monkeypatch.setattr(config, "REQUIRE_AUTH_READS", True)
    monkeypatch.setenv("AEGIS_API_KEY", "script-key")
    # Keys go to a folder of their own, a model is not needed.
    monkeypatch.setattr(keystore, "SERVER_KEYS_DIR", tmp_path / "server")
    monkeypatch.setattr(keystore, "KEYS_DIR", tmp_path / "server" / "agents")
    monkeypatch.setattr(provision_agent, "SERVER_KEYS", tmp_path / "server")
    monkeypatch.setattr(provision_agent, "SERVER_AGENTS", tmp_path / "server" / "agents")
    monkeypatch.setattr(provision_agent, "AGENT_SECRETS", tmp_path / "agent")
    monkeypatch.setattr(secure_demo, "SECRETS", tmp_path / "agent")
    monkeypatch.setattr(aegis_ml.serve, "load", lambda name: None)
    monkeypatch.setattr(aegis_ml.serve, "score_url", lambda bundle, url: {
        "label": "phishing" if url.startswith("http://") else "benign"})
    return client


def _run(script, *args):
    module = importlib.import_module(script)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(sys, "argv", [script, *args])
        module.main()


def _stored(client):
    answer = client.get("/api/events?limit=500", headers={"X-API-Key": "panel-key"})
    return [e["event_type"] for e in answer.json()]


@pytest.mark.parametrize("script,event_type", [
    ("simulate", "port_scan"), ("seed_demo", "phishing"), ("arp_spoof_sim", "arp_change"),
    ("ml_demo", "dga_detection"), ("adversarial_test", "ml_evasion"), ("killchain_demo", "ueba_anomaly"),
    ("tpm_replay_attack", "tpm_attestation"),
])
def test_demo_scripts_send_the_api_key(soc, tmp_path, script, event_type):
    _run(script, *(["--fixture", str(tmp_path / "arp.json")] if script == "arp_spoof_sim" else []))
    assert event_type in _stored(soc)


def test_secure_demo_sends_the_api_key_and_checks_its_own_result(soc, monkeypatch, capsys):
    _run("provision_agent", "--agent-id", "agent-local")
    with pytest.raises(SystemExit) as stop:
        _run("secure_demo")
    assert not stop.value.code, capsys.readouterr().out
    assert "process" in _stored(soc)
    monkeypatch.setenv("AEGIS_API_KEY", "wrong")
    with pytest.raises(SystemExit) as stop:
        _run("secure_demo")
    assert stop.value.code


def test_scripts_say_that_a_key_is_needed(soc, monkeypatch):
    monkeypatch.delenv("AEGIS_API_KEY")
    with pytest.raises(requests.HTTPError, match="set AEGIS_API_KEY"):
        _run("simulate")


@pytest.fixture()
def visit_the_honeypot(capsys):
    """Somebody connects to the decoy and types "root"; returns what it printed."""
    import honeypot

    def visit():
        here, there = socket.socketpair()
        with here:
            here.sendall(b"root")
            honeypot._handle(there, ("203.0.113.5", 4711), SOC, 2222)
            assert here.recv(64).startswith(b"SSH-2.0-")
        return capsys.readouterr().out

    return visit


def test_honeypot_reports_with_the_api_key(soc, visit_the_honeypot):
    assert "canary_triggered reported" in visit_the_honeypot()
    (event,) = soc.get("/api/events", headers={"X-API-Key": "panel-key"}).json()
    assert event["event_type"] == "canary_triggered"
    assert (event["data"]["source_ip"], event["data"]["probe"]) == ("203.0.113.5", "root")


def test_honeypot_does_not_claim_a_report_that_failed(soc, visit_the_honeypot, monkeypatch):
    """It printed "reported" whatever happened: the one trace of an intruder was lost without a word."""
    monkeypatch.delenv("AEGIS_API_KEY")
    out = visit_the_honeypot()
    assert "203.0.113.5" in out and "NOT reported" in out and "401" in out
    assert _stored(soc) == []
