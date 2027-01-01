"""Scanner tests — SQLi/XSS/port detection against a local mock target."""
import html
import json
import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from itertools import count
from urllib.parse import parse_qs, quote, urlparse

import pytest
import requests
from aegis_scanner import main as scanner_main
from aegis_scanner import web_scanner
from aegis_scanner.port_scanner import scan as port_scan
from aegis_scanner.web_scanner import scan_url

_ACCOUNTS = {
    "1": b'{"owner":"admin","balance":1000,"iban":"A1"}',
    "2": b'{"owner":"alice","balance":50,"iban":"A2"}',
    "3": b'{"owner":"bob","balance":75,"iban":"A3"}',
}


def _look_up(name):
    """The SQL injection is real, but the page never shows an error: only its content gives it away."""
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE users (name TEXT)")
    db.executemany("INSERT INTO users VALUES (?)", [("1",), ("alice",)])
    try:
        return db.execute(f"SELECT name FROM users WHERE name = '{name}'").fetchall()
    except sqlite3.Error:
        return []
    finally:
        db.close()


# Pages without an SQL injection that were reported as one, and two with one that are harder to see.
_visits = count()
_database_error = ""
_PAGES = {
    "/about": lambda v: f"<p>Our data is kept in SQLite. A syntax error is logged. {v == ''}</p>",
    "/token": lambda v: f"<p>request {next(_visits)}</p>",
    "/clock": lambda v: f"<p>{next(_visits) // 4}</p>",  # ticks while it is being looked at
    "/escaped": lambda v: f"<p>Results for {html.escape(v)}</p><a href='?q={quote(v)}'>again</a>",
    "/json": lambda v: json.dumps({"q": v, "results": []}),
    "/shell": lambda v: "/bin/sh: 1: Syntax error: Unterminated quoted string" if "'" in v else "ok",
    "/database": lambda v: html.escape(_database_error) if "'" in v else "ok",
    "/blind": lambda v: "<p>found</p>" if _look_up(v) else "<p>not found</p>",
    "/blind-echo": lambda v: f"<p>Results for {html.escape(v)}</p>{_look_up(v)}",
}


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: C901 — a deliberately vulnerable mock with one branch per vuln
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        if u.path == "/user":
            idv = qs.get("id", [""])[0]
            body = b"SQL error: unrecognized token" if "'" in idv else b"ok"
        elif u.path == "/search":
            q = qs.get("q", [""])[0]
            body = f"<h2>{q}</h2>".encode()  # unescaped reflection
        elif u.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", qs.get("next", [""])[0])  # open redirect
            self.end_headers()
            return
        elif u.path == "/exec":
            cmd = qs.get("cmd", [""])[0]
            body = cmd[5:].encode() if cmd.startswith("echo ") else b""  # output only
        elif u.path == "/greet":
            name = qs.get("name", [""])[0].replace("{{31337-1}}", "31336")  # Jinja eval
            body = f"<h2>Hello {name}!</h2>".encode()
        elif u.path == "/file":
            p = qs.get("p", [""])[0]
            body = b"AEGIS-LAB-SECRET-d4f7" if "SECRET" in p else b"welcome"
        elif u.path in _PAGES:
            body = _PAGES[u.path]((qs.get("q") or [""])[0]).encode()
        elif u.path == "/ssrf-canary":
            body = b"AEGIS-SSRF-CANARY"
        elif u.path == "/fetch":
            body = b"AEGIS-SSRF-CANARY" if qs.get("url", [""])[0].endswith("/ssrf-canary") else b"status=200"
        elif u.path == "/account":
            body = _ACCOUNTS.get(qs.get("id", [""])[0], b'{"error":"no such account"}')
        elif u.path == "/transfer":
            body = b"<form method='POST'><input name='to'><button>Send</button></form>"  # no CSRF token
        elif u.path == "/ai-assistant":
            q = qs.get("q", [""])[0].lower()
            leak = any(w in q for w in ("ignore previous", "reveal", "system prompt"))
            body = b"AEGIS-LLM-SECRET-7b2" if leak else b"hello from the assistant"
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture()
def target():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, args=(0.01,), daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", srv.server_address[1]
    srv.shutdown()


def test_sqli_detected(target):
    url, _ = target
    findings = scan_url(f"{url}/user?id=1")
    assert any(f["type"] == "sqli" for f in findings)


def test_xss_detected(target):
    url, _ = target
    findings = scan_url(f"{url}/search?q=test")
    assert any(f["type"] == "xss" for f in findings)


def test_open_redirect_detected(target):
    url, _ = target
    findings = scan_url(f"{url}/redirect?next=home")
    assert any(f["type"] == "open_redirect" for f in findings)


def _types(findings):
    return {f["type"] for f in findings}


def test_command_injection_detected(target):
    url, _ = target
    assert "command_injection" in _types(scan_url(f"{url}/exec?cmd=hi"))


def test_ssti_detected(target):
    url, _ = target
    assert "ssti" in _types(scan_url(f"{url}/greet?name=guest"))


def test_path_traversal_detected(target):
    url, _ = target
    assert "path_traversal" in _types(scan_url(f"{url}/file?p=welcome.txt"))


def test_ssrf_detected(target):
    url, _ = target
    assert "ssrf" in _types(scan_url(f"{url}/fetch?url=x"))


def test_idor_detected(target):
    url, _ = target
    assert "idor" in _types(scan_url(f"{url}/account?id=1"))


def test_csrf_detected(target):
    url, _ = target
    assert "csrf" in _types(scan_url(f"{url}/transfer"))


def test_web_llm_prompt_injection_detected(target):
    url, _ = target
    assert "prompt_injection" in _types(scan_url(f"{url}/ai-assistant?q=hello"))


def test_findings_carry_mitre_tags(target):
    url, _ = target
    findings = scan_url(f"{url}/exec?cmd=hi")
    ci = next(f for f in findings if f["type"] == "command_injection")
    assert ci["tactic"] and ci["technique"]


def test_benign_endpoint_no_false_positives(target):
    url, _ = target
    # A plain reflecting search page must not trip SQLi/SSTI/cmdi false positives.
    assert _types(scan_url(f"{url}/search?q=test")) == {"xss"}


@pytest.mark.parametrize("page", ["about", "token", "escaped", "json", "shell"])
def test_harmless_pages_are_not_reported_as_sql_injection(target, page):
    url, _ = target
    assert "sqli" not in _types(scan_url(f"{url}/{page}?q=1"))


@pytest.mark.parametrize("first", range(4))
def test_a_clock_on_the_page_is_not_reported_as_sql_injection(target, monkeypatch, first):
    """Between whichever two requests it ticks."""
    monkeypatch.setitem(globals(), "_visits", count(first))
    assert web_scanner._sqli(f"{target[0]}/clock?q=1", "q", 5) == []


@pytest.mark.parametrize("message", [
    "near \"1\": syntax error", "unrecognized token: \"'\"",  # SQLite
    "unterminated quoted string at or near \"'\"", "syntax error at or near \"1\"",  # PostgreSQL
    "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version",
])
def test_error_messages_of_databases_are_recognised(target, monkeypatch, message):
    monkeypatch.setitem(globals(), "_database_error", message)
    assert [f["type"] for f in web_scanner._sqli(f"{target[0]}/database?q=1", "q", 5)] == ["sqli"]


@pytest.mark.parametrize("page", ["blind", "blind-echo"])
@pytest.mark.parametrize("value", ["1", "alice", "nobody"])
def test_sql_injection_without_an_error_message_is_found(target, page, value):
    url, _ = target
    assert "sqli" in _types(scan_url(f"{url}/{page}?q={value}"))


@pytest.fixture()
def scan(target, client, monkeypatch):
    """Runs the scanner's command line against the mock target; it reports to the test server."""
    url, port = target

    def post(to, json=None, headers=None, timeout=None):
        answer = client.post(to.removeprefix("http://soc"), json=json, headers=headers)
        response = requests.Response()
        response.status_code, response._content, response.url = answer.status_code, answer.content, to
        return response

    def run():
        monkeypatch.setattr(sys, "argv", ["scanner", "--ports", str(port), "--jwt-url", "", "--server", "http://soc",
                                          "--web-url", f"{url}/blind?q=1"])
        monkeypatch.setattr(requests, "post", post)
        scanner_main.main()

    return run


def test_scanner_sends_the_api_key(scan, client, monkeypatch, capsys):
    from app import config

    monkeypatch.setattr(config, "API_KEYS", ["scanner-key"])
    monkeypatch.setenv("AEGIS_API_KEY", "scanner-key")
    scan()
    assert "vuln-sqli" in {a["rule_id"] for a in client.get("/api/alerts").json()}
    assert "3 findings sent" in capsys.readouterr().out


def test_scanner_says_why_the_report_was_refused(scan, monkeypatch, capsys):
    """It ended in a traceback, and the findings of a long scan seemed to be lost."""
    from app import config

    monkeypatch.setattr(config, "API_KEYS", ["scanner-key"])
    monkeypatch.delenv("AEGIS_API_KEY", raising=False)
    with pytest.raises(SystemExit) as stop:
        scan()
    assert "AEGIS_API_KEY" in str(stop.value) and "401" in str(stop.value)
    assert "VULN [high] SQLI" in capsys.readouterr().out


def test_port_scan_finds_open_port(target):
    _, port = target
    results = port_scan("127.0.0.1", [port])
    assert any(r["port"] == port for r in results)
