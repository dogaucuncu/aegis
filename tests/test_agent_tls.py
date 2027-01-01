"""The agent over real TLS, with the certificates that scripts/gen_certs.py makes."""
import hashlib
import json
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from aegis_agent import main
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    """Two sets: the one of this installation, and one of a stranger who sits in the middle."""
    import gen_certs

    folders = {}
    with pytest.MonkeyPatch.context() as patch:
        for name in ("ours", "stranger"):
            folders[name] = tmp_path_factory.mktemp(name)
            patch.setattr(gen_certs, "CERTS", folders[name])
            gen_certs.main()
    return folders


def _fingerprint(folder):
    cert = x509.load_pem_x509_certificate((folder / "server.pem").read_bytes())
    return hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()


@pytest.fixture()
def soc(client, certs):
    """The server behind TLS; like uvicorn in the README it wants a client certificate."""
    asked = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            asked.append((self.path, self.headers.get("X-API-Key"), body))
            answer = client.post(self.path, content=body, headers={"Content-Type": "application/json"})
            self.send_response(answer.status_code)
            self.send_header("Content-Length", str(len(answer.content)))
            self.end_headers()
            self.wfile.write(answer.content)

        def log_message(self, *args):
            pass

    class TlsServer(HTTPServer):
        def handle_error(self, request, client_address):
            pass  # a refused handshake

        def get_request(self):
            sock, address = super().get_request()
            return self.contexts[0 if len(self.contexts) == 1 else min(next(self.visit), 1)].wrap_socket(
                sock, server_side=True, do_handshake_on_connect=False), address

    def context(folder):
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=certs["ours"] / "ca.pem")
        ctx.load_cert_chain(folder / "server.pem", folder / "server.key")
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    server = TlsServer(("127.0.0.1", 0), Handler)
    server.contexts, server.visit = [context(certs["ours"])], iter(range(1000))
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    server.url, server.asked, server.context = f"https://127.0.0.1:{server.server_port}", asked, context
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture()
def run_agent(soc, certs, tmp_path, monkeypatch):
    """One round of the agent's own main() with this `tls` section."""
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AEGIS_API_KEY", "secret")
    monkeypatch.setattr(main.TelemetryCollector, "collect", lambda self: [
        {"event_type": "process", "timestamp": "2027-01-01T10:00:00", "data": {"name": "sh"}}])

    def run(url=soc.url, **tls):
        ours = certs["ours"]
        config = tmp_path / "config.yaml"
        config.write_text(json.dumps({
            "server_url": url, "agent_id": "ep1", "tpm_attest": True,
            "tpm_ak_key": str(tmp_path / "ak.key"), "queue_file": str(tmp_path / "waiting.jsonl"),
            "tls": {"ca_cert": str(ours / "ca.pem"), "client_cert": str(ours / "client.pem"),
                    "client_key": str(ours / "client.key"), **tls},
        }))

        def sleep(_seconds):
            raise KeyboardInterrupt

        monkeypatch.setattr(main.time, "sleep", sleep)
        monkeypatch.setattr(sys, "argv", ["aegis-agent", "--config", str(config)])
        with pytest.raises(KeyboardInterrupt):
            main.main()
        return [(path.rsplit("/", 1)[1], key) for path, key, _body in soc.asked]

    return run


EVERYTHING = [(step, "secret") for step in ("ingest", "challenge", "enroll", "challenge", "quote")]


def test_events_and_attestation_use_the_certificates_from_the_config(run_agent, client):
    """Attestation knew neither the CA nor the client certificate: with mTLS it never got through."""
    assert run_agent() == EVERYTHING
    assert client.get("/api/attest/status").json()[0]["last_result"] == "pass"


def test_without_the_client_certificate_nothing_gets_through(run_agent):
    assert run_agent(client_cert=None) == []


def test_the_right_pin_is_accepted(run_agent, certs):
    pin = _fingerprint(certs["ours"]).upper()
    assert run_agent(pin_sha256=":".join(pin[i:i + 2] for i in range(0, 64, 2))) == EVERYTHING


def test_with_the_wrong_pin_nothing_is_sent(run_agent, certs, caplog):
    assert run_agent(pin_sha256=_fingerprint(certs["stranger"])) == []
    assert "1 events are waiting" in caplog.text and "ingerprint" in caplog.text


def test_a_stranger_in_the_middle_gets_nothing(run_agent, soc, certs, caplog):
    """They let the first connection through to the real server and answer the next ones themselves, with
    a certificate that the agent trusts: the pin has to be checked on the connection that carries the data."""
    soc.contexts.append(soc.context(certs["stranger"]))
    both = certs["ours"].parent / "both.pem"
    both.write_bytes((certs["ours"] / "ca.pem").read_bytes() + (certs["stranger"] / "ca.pem").read_bytes())
    sent = run_agent(pin_sha256=_fingerprint(certs["ours"]), ca_cert=str(both))
    assert sent == [("ingest", "secret")]  # only over the first connection, which was the real server
    assert "TPM attestation: no answer" in caplog.text


def test_the_selftest_is_as_strict_as_the_agent(certs, monkeypatch, capsys):
    """It said "SUCCESS" for certificates that every client on Python 3.13 refuses."""
    import mtls_selftest

    monkeypatch.setattr(mtls_selftest, "CERTS", certs["ours"])
    mtls_selftest.main()
    assert "SUCCESS" in capsys.readouterr().out
