"""Agent collector tests: FIM (file integrity) + auth-log failed-login tail."""
from contextlib import nullcontext

from aegis_agent.collector import TelemetryCollector


def test_fim_detects_created_modified_deleted(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("v1")
    col = TelemetryCollector(watch_paths=[str(tmp_path)])  # baseline: a.txt=v1

    f.write_text("v2-changed")
    modified = col.collect_file_changes()
    assert any(e["data"]["action"] == "modified" and e["data"]["path"].endswith("a.txt") for e in modified)

    (tmp_path / "b.txt").write_text("new")
    created = col.collect_file_changes()
    assert any(e["data"]["action"] == "created" for e in created)

    f.unlink()
    deleted = col.collect_file_changes()
    assert any(e["data"]["action"] == "deleted" for e in deleted)


def test_auth_failure_tail(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("startup line\n")
    col = TelemetryCollector(auth_log=str(log))  # offset = current size

    with open(log, "a", encoding="utf-8") as f:
        f.write("Jun 21 10:00 host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\n")
        f.write("Jun 21 10:01 host sshd[1]: Failed password for invalid user admin from 198.51.100.2 port 22 ssh2\n")

    events = col.collect_auth_failures()
    assert len(events) == 2
    assert events[0]["data"] == {"username": "root", "source_ip": "203.0.113.9"}
    assert events[1]["data"]["username"] == "admin"
    # If there are no new lines, returns empty (offset advanced)
    assert col.collect_auth_failures() == []


def test_no_watch_no_events(tmp_path):
    col = TelemetryCollector()
    assert col.collect_file_changes() == []
    assert col.collect_auth_failures() == []


def test_a_failing_source_does_not_take_the_others_with_it(tmp_path, monkeypatch):
    decoy = tmp_path / "passwords.txt"
    decoy.write_text("decoy")
    col = TelemetryCollector(canary_paths=[str(decoy)])

    def broken():
        raise RuntimeError("the system refused to answer")

    monkeypatch.setattr(col, "collect_network", broken)
    decoy.write_text("touched")
    assert "canary_triggered" in {e["event_type"] for e in col.collect()}


def test_a_process_that_cannot_be_read_does_not_hide_the_others(monkeypatch):
    """It was tried again in every round, and every time the round ended there."""
    from aegis_agent import collector

    class Process:
        def __init__(self, pid):
            self.pid = pid

        def __getattr__(self, name):
            if self.pid == 2 and name == "username":
                raise OSError(1332, "No mapping between account names and security IDs was done")
            return {"cmdline": lambda: ["x"], "oneshot": nullcontext}.get(name, lambda: name)

    monkeypatch.setattr(collector.psutil, "pids", lambda: [1])
    col = TelemetryCollector()
    monkeypatch.setattr(collector.psutil, "pids", lambda: [1, 2, 3])
    monkeypatch.setattr(collector.psutil, "Process", Process)
    assert [e["data"]["pid"] for e in col.collect_new_processes()] == [3]
