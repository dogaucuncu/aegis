"""Phase A hardening tests: /health, alert status enum, read-endpoint auth, settings, CORS."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_health_ok(client):
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["db"] is True


def test_health_reports_503_when_the_database_is_down(client):
    """The compose healthcheck only sees the status code; 200 hid a dead DB."""
    from app.database import get_db

    class DeadSession:
        def execute(self, *_):
            raise ConnectionError("db down")

    client.app.dependency_overrides[get_db] = DeadSession
    try:
        r = client.get("/health")
    finally:
        del client.app.dependency_overrides[get_db]
    assert r.status_code == 503
    assert r.json() == {"status": "degraded", "db": False}


def test_compose_ports_are_local_only_and_pg_volume_is_startable():
    """No API key is set by default, so nothing may listen on all interfaces.
    PostgreSQL 18 images exit when the volume is mounted on .../data."""
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    ports = re.findall(r'^\s+- "([\d.:]+)"$', compose, flags=re.M)
    assert len(ports) == 3
    assert all(p.startswith("127.0.0.1:") for p in ports), ports
    assert "- pgdata:/var/lib/postgresql\n" in compose


def test_alert_status_enum_validation(client):
    # Produce an alert.
    client.post("/api/ingest", json={"events": [
        {"agent_id": "t", "event_type": "process", "data": {"name": "mimikatz.exe"}}
    ]})
    alert_id = client.get("/api/alerts").json()[0]["id"]

    # Invalid status -> 422 (no longer a free-form string).
    assert client.post(f"/api/alerts/{alert_id}/status?status=bogus").status_code == 422

    # Valid status -> 200 and persisted.
    r = client.post(f"/api/alerts/{alert_id}/status?status=acknowledged")
    assert r.status_code == 200
    assert r.json()["status"] == "acknowledged"


def test_read_auth_enforced_when_configured(client, monkeypatch):
    from app import config

    monkeypatch.setattr(config, "API_KEYS", {"k"})
    monkeypatch.setattr(config, "REQUIRE_AUTH_READS", True)

    # Reads now require a key.
    assert client.get("/api/alerts").status_code == 401
    assert client.get("/api/alerts", headers={"X-API-Key": "k"}).status_code == 200
    assert client.get("/api/events", headers={"X-API-Key": "k"}).status_code == 200

    # Health stays open for liveness probes.
    assert client.get("/health").status_code == 200


def test_reads_open_by_default(client, monkeypatch):
    from app import config

    # Even with API keys set, reads stay open unless AEGIS_REQUIRE_AUTH_READS=1.
    monkeypatch.setattr(config, "API_KEYS", {"k"})
    assert client.get("/api/alerts").status_code == 200


def _settings(env_file=None, **env):
    """What config.py ends up with in a fresh process (or the error it stops with)."""
    code = (
        "import json; from app import config; print(json.dumps({k: sorted(v) if isinstance(v, set) else v "
        "for k, v in vars(config).items() if k.isupper() and not k.endswith('_DIR')}))"
    )
    clean = {k: v for k, v in os.environ.items() if not k.startswith("AEGIS_")}
    run = subprocess.run(
        [sys.executable, "-c", code], cwd=ROOT / "server", capture_output=True, text=True, timeout=60,
        env={**clean, "AEGIS_ENV_FILE": str(env_file or os.devnull), **env},
    )
    if run.returncode:
        return run.stderr.strip().splitlines()[-1]
    return json.loads(run.stdout)


def test_settings_are_read_from_the_env_file(tmp_path):
    env = tmp_path / ".env"
    # Notepad and PowerShell like to put a byte order mark in front.
    env.write_text("AEGIS_API_KEYS=second, first, second\nAEGIS_AUTO_BLOCK=1\n", encoding="utf-8-sig")
    read = _settings(env)
    # In the order of the file: the audit log names a key by its place.
    assert (read["API_KEYS"], read["AUTO_BLOCK"]) == (["second", "first"], True)
    # What the shell or the container sets wins.
    assert _settings(env, AEGIS_API_KEYS="from-shell")["API_KEYS"] == ["from-shell"]


def test_the_env_file_is_looked_for_where_the_example_lies():
    """Run a copy of config.py, so that a real .env of the developer is neither read nor touched."""
    source = (ROOT / "server/app/config.py").read_text(encoding="utf-8")
    assert 'BASE_DIR.parent / ".env"' in source and (ROOT / ".env.example").is_file()


@pytest.mark.parametrize("value,on", [("1", True), ("true", True), ("0", False), ("false", False),
                                      ("No", False), (" off ", False), ("", None)])
def test_switches_understand_the_usual_words(monkeypatch, value, on):
    from app import config

    monkeypatch.setenv("AEGIS_AUTO_BLOCK", value)
    for default in (True, False):
        assert config._flag("AEGIS_AUTO_BLOCK", default) is (default if on is None else on)


@pytest.mark.parametrize("value", ["disabled", "hayir", "2", "fasle"])
def test_an_unknown_word_does_not_switch_anything_on(value):
    assert "AEGIS_AUTO_BLOCK must be 1 or 0" in _settings(AEGIS_AUTO_BLOCK=value)


def test_numbers_are_checked_at_the_start():
    assert _settings(AEGIS_AUTH_LOCK_SECONDS="")["AUTH_LOCK_SECONDS"] == 300  # empty = default
    assert "AEGIS_RATE_LIMIT_PER_MIN must be a whole number" in _settings(AEGIS_RATE_LIMIT_PER_MIN="ten")


def test_every_setting_reaches_the_container_and_the_example():
    """docker-compose.yml passed on four settings; auto-block, webhook, rate limit and WAF did nothing."""
    config = (ROOT / "server/app/config.py").read_text(encoding="utf-8")
    names = set(re.findall(r'"(AEGIS_[A-Z_]+)"', config)) - {"AEGIS_ENV_FILE", "AEGIS_DATA_DIR"}
    assert len(names) > 12
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert names <= set(re.findall(r"^      (AEGIS_[A-Z_]+):", compose, flags=re.M))
    assert names <= set(re.findall(r"^#? ?(AEGIS_[A-Z_]+)=", example, flags=re.M))


def test_migrations_accept_a_percent_sign_in_the_database_address(tmp_path):
    """A password with special characters needs one: p@ss is written p%40ss."""
    run = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"], cwd=ROOT / "server",
        capture_output=True, text=True, timeout=60,
        env={**os.environ, "AEGIS_DATABASE_URL": f"sqlite:///{(tmp_path / 'a%40b.db').as_posix()}"},
    )
    assert run.returncode == 0, run.stderr
    assert (tmp_path / "a@b.db").stat().st_size > 0


def test_the_example_settings_are_the_defaults():
    """Copying .env.example must change nothing until a line is edited."""
    copied, default = _settings(ROOT / ".env.example"), _settings()
    assert copied.pop("JWT_SECRET") != default.pop("JWT_SECRET")  # random in every process
    assert copied == default and len(default) > 12


@pytest.mark.parametrize("origin", ["http://localhost:5173", "http://127.0.0.1:5173",
                                    "http://localhost:8080", "http://127.0.0.1:8080"])
def test_the_dashboard_may_ask_from_either_name(client, origin):
    r = client.get("/api/alerts", headers={"Origin": origin})
    assert r.headers.get("access-control-allow-origin") == origin


def test_refusals_carry_the_cors_header(client, monkeypatch):
    """Without it the browser hides the answer and the dashboard cannot say why it was refused."""
    from app import responder

    origin = {"Origin": "http://localhost:8080"}
    monkeypatch.setattr(responder, "_blocked", {"testclient"})
    r = client.get("/api/alerts", headers=origin)
    assert (r.status_code, r.headers.get("access-control-allow-origin")) == (403, origin["Origin"])

    from app.main import app
    from app.middleware import RateLimitMiddleware
    from fastapi.middleware.cors import CORSMiddleware

    order = [m.cls for m in app.user_middleware]  # outermost first
    assert order.index(CORSMiddleware) < order.index(RateLimitMiddleware)
