"""Network-layer detection tests (Milestone 3): ARP spoofing + flood, agent-side and via the API."""
import json
import os
from types import SimpleNamespace

import pytest
from aegis_agent import arp_monitor, collector
from aegis_agent.arp_monitor import ARPMonitor
from aegis_agent.flood_detector import FloodDetector

# `arp -a` on a Turkish Windows, in the encoding of its console (code page 857).
_WINDOWS_ARP = """
Arabirim: 192.168.1.34 --- 0x9
  İnternet Adresi       Fiziksel Adres        Türü
  192.168.1.1           3c-84-6a-11-22-33     dinamik
  192.168.1.20          a4-5e-60-aa-bb-cc     dinamik
  192.168.1.255         ff-ff-ff-ff-ff-ff     statik
  224.0.0.22            01-00-5e-00-00-16     statik
  224.0.0.251           01-00-5e-00-00-fb     statik
  239.255.255.250       01-00-5e-7f-ff-fa     statik
  255.255.255.255       ff-ff-ff-ff-ff-ff     statik

Arabirim: 192.168.56.1 --- 0x5
  İnternet Adresi       Fiziksel Adres        Türü
  192.168.56.255        ff-ff-ff-ff-ff-ff     statik
  224.0.0.22            01-00-5e-00-00-16     statik
""".encode("cp857")


def test_arp_mac_change_detected(tmp_path):
    f = tmp_path / "arp.json"
    f.write_text(json.dumps({"192.168.1.1": "aa:aa:aa:aa:aa:aa"}))
    mon = ARPMonitor(str(f))
    f.write_text(json.dumps({"192.168.1.1": "de:ad:be:ef:13:37"}))
    events = mon.collect()
    assert all(e["event_type"] == "arp_change" for e in events)
    assert "mac_changed" in {e["data"]["risk"] for e in events}


def test_arp_duplicate_mac_detected(tmp_path):
    f = tmp_path / "arp.json"
    f.write_text(json.dumps({"10.0.0.1": "aa:aa:aa:aa:aa:aa"}))
    mon = ARPMonitor(str(f))
    f.write_text(json.dumps({"10.0.0.1": "de:ad:be:ef:13:37", "10.0.0.2": "de:ad:be:ef:13:37"}))
    assert "duplicate_mac" in {e["data"]["risk"] for e in mon.collect()}


def test_arp_no_change_no_events(tmp_path):
    f = tmp_path / "arp.json"
    f.write_text(json.dumps({"10.0.0.1": "aa:aa:aa:aa:aa:aa"}))
    mon = ARPMonitor(str(f))
    assert mon.collect() == []


@pytest.fixture()
def arp(tmp_path, monkeypatch):
    """Puts an `arp` command on the path that prints the given table."""
    if os.name == "nt":
        pytest.skip("stands in for the system command with a shell script")
    monkeypatch.setattr(arp_monitor, "PROC_ARP", tmp_path / "no-such-file")  # or Linux reads its own table

    def says(table):
        (tmp_path / "table").write_bytes(table)
        (tmp_path / "arp").write_text(f"#!/bin/sh\ncat '{tmp_path}/table'\n")
        (tmp_path / "arp").chmod(0o755)
        monkeypatch.setenv("PATH", str(tmp_path), prepend=os.pathsep)

    return says


def test_arp_table_of_an_ordinary_windows_is_quiet(arp):
    """Broadcast and multicast rows share one MAC by design: every round raised an alert for them."""
    arp(_WINDOWS_ARP)
    monitor = ARPMonitor()
    assert [monitor.collect() for _ in range(3)] == [[], [], []]


def test_arp_spoofing_is_seen_in_the_same_table(arp):
    arp(_WINDOWS_ARP)
    monitor = ARPMonitor()
    arp(_WINDOWS_ARP.replace(b"3c-84-6a-11-22-33", b"a4-5e-60-aa-bb-cc"))
    assert [e["data"]["risk"] for e in monitor.collect()] == ["mac_changed", "duplicate_mac"]


def test_arp_duplicate_mac_is_reported_once_a_day_per_address(tmp_path, monkeypatch):
    """A router that answers for two addresses does so for ever: no alert every round for it."""
    now = [1_000_000.0]
    monkeypatch.setattr(arp_monitor.time, "time", lambda: now[0])
    f = tmp_path / "arp.json"
    table = {"10.0.0.1": "aa:aa:aa:aa:aa:aa", "10.0.0.2": "aa:aa:aa:aa:aa:aa"}
    f.write_text(json.dumps(table))
    monitor = ARPMonitor(str(f))
    assert [len(monitor.collect()) for _ in range(3)] == [1, 0, 0]
    f.write_text(json.dumps({**table, "10.0.0.3": "aa:aa:aa:aa:aa:aa"}))
    assert [e["data"]["ips"] for e in monitor.collect()] == [["10.0.0.1", "10.0.0.2", "10.0.0.3"]]
    f.write_text(json.dumps(table))  # entries leave the table and come back
    assert monitor.collect() == []
    f.write_text(json.dumps({**table, "10.0.0.3": "aa:aa:aa:aa:aa:aa"}))
    assert monitor.collect() == []
    now[0] += 86_401  # an attack that is still going on comes back after its alert was closed
    assert [len(monitor.collect()) for _ in range(2)] == [1, 0]
    f.write_text("{}")  # somebody who invents a new address every second must not fill the memory
    now[0] += 86_401
    monitor.collect()
    now[0] += arp_monitor.AWAY_MAX
    monitor.collect()
    assert not monitor._reported and not monitor._left


@pytest.fixture()
def kernel(tmp_path, monkeypatch):
    """Stands in for /proc/net/arp on a Linux without the `arp` command. Takes {ip: (flags, MAC)}."""
    table = tmp_path / "proc_net_arp"
    monkeypatch.setattr(arp_monitor, "PROC_ARP", table)
    monkeypatch.setenv("PATH", "")

    def says(rows):
        table.write_text("IP address       HW type     Flags       HW address            Mask     Device\n" + "".join(
            f"{ip:<16} 0x1         {flags}         {mac}     *        eth0\n" for ip, (flags, mac) in rows.items()))

    return says


ROUTER, SPOOFER = ("0x2", "3c:84:6a:11:22:33"), ("0x2", "de:ad:be:ef:13:37")


def test_arp_spoofing_is_seen_without_the_arp_command(kernel):
    """Most Linux distributions no longer install it: the monitor saw nothing and did not say so."""
    unanswered = {"192.168.1.77": ("0x0", "00:00:00:00:00:00"), "192.168.1.78": ("0x0", ROUTER[1])}
    kernel({"192.168.1.1": ROUTER, **unanswered})
    monitor = ARPMonitor()
    assert monitor.collect() == []
    kernel({"192.168.1.1": SPOOFER, **unanswered})
    assert [(e["data"]["risk"], e["data"]["ip"]) for e in monitor.collect()] == [("mac_changed", "192.168.1.1")]


def test_arp_spoofer_who_answers_while_the_address_is_unknown(kernel, monkeypatch):
    now = [1_000_000.0]
    monkeypatch.setattr(arp_monitor.time, "time", lambda: now[0])
    kernel({"192.168.1.1": ROUTER})
    monitor = ARPMonitor()

    def replaced(row, after=5):
        now[0] += after
        kernel({"192.168.1.1": row} if row else {})
        return [e["data"]["old_mac"] for e in monitor.collect()]

    assert replaced(("0x0", ROUTER[1])) == []  # the kernel asks for it again
    assert replaced(SPOOFER) == [ROUTER[1]]
    assert replaced(None) == []
    assert replaced(ROUTER, after=arp_monitor.AWAY_MAX) == []  # the laptop is in another network
    assert replaced(SPOOFER, after=3600) == [ROUTER[1]]  # an agent that looks once an hour


def test_arp_table_that_cannot_be_read_is_reported_once(kernel, tmp_path, caplog):
    kernel({"192.168.1.1": ROUTER})
    monitor = ARPMonitor()
    (tmp_path / "proc_net_arp").unlink()  # neither the file nor the command
    assert [monitor.collect() for _ in range(3)] == [[], [], []]
    assert [r.message.split(":")[0] for r in caplog.records] == ["the ARP table cannot be read, spoofing goes unseen"]
    kernel({"192.168.1.1": SPOOFER})  # what happened meanwhile is not lost
    assert len(monitor.collect()) == 1


def test_flood_detector_threshold():
    det = FloodDetector(window_sec=60, threshold=10)
    net = [{"data": {"raddr": "9.9.9.9:443"}} for _ in range(12)]
    events = det.analyze(net)
    assert len(events) == 1
    assert events[0]["event_type"] == "flood_detected"
    assert events[0]["data"]["target_ip"] == "9.9.9.9"
    assert det.analyze(net) == []  # re-alert throttled within the window


def test_flood_detector_below_threshold():
    det = FloodDetector(window_sec=60, threshold=10)
    assert det.analyze([{"data": {"raddr": "9.9.9.9:443"}} for _ in range(3)]) == []


def _open(ports, peer="9.9.9.9:443", pid=7):
    return [{"data": {"pid": pid, "laddr": f"10.0.0.2:{port}", "raddr": peer}} for port in ports]


def test_connections_that_stay_open_are_not_a_flood():
    """Every round lists all open connections: five of them became "50 connections" in ten rounds."""
    det = FloodDetector(window_sec=60, threshold=10)
    assert [det.analyze(_open(range(50000, 50005))) for _ in range(15)] == [[]] * 15


def test_new_connections_in_every_round_are_a_flood():
    det = FloodDetector(window_sec=60, threshold=10)
    rounds = [det.analyze(_open(range(50000 + 4 * n, 50004 + 4 * n))) for n in range(4)]
    assert [[e["data"]["connection_count"] for e in found] for found in rounds] == [[], [], [12], []]


def test_connections_from_before_the_agent_started_are_not_a_flood(monkeypatch):
    conns = [SimpleNamespace(status="ESTABLISHED", pid=1, laddr=SimpleNamespace(ip="10.0.0.2", port=port),
                             raddr=SimpleNamespace(ip="10.0.0.9", port=5432)) for port in range(40000, 40020)]
    monkeypatch.setattr(collector.psutil, "net_connections", lambda kind: conns)
    agent = collector.TelemetryCollector(monitor_flood=True, flood_threshold=10)
    assert "flood_detected" not in {e["event_type"] for e in agent.collect()}


def test_arp_rule_alerts(client):
    client.post("/api/ingest", json={"events": [
        {"agent_id": "a", "event_type": "arp_change",
         "data": {"ip": "192.168.1.1", "old_mac": "aa:aa", "new_mac": "de:ad", "risk": "mac_changed"}}
    ]})
    ids = {a["rule_id"] for a in client.get("/api/alerts").json()}
    assert "arp-spoofing" in ids


def test_flood_rule_alerts(client):
    client.post("/api/ingest", json={"events": [
        {"agent_id": "a", "event_type": "flood_detected",
         "data": {"target_ip": "9.9.9.9", "connection_count": 120, "window_sec": 60, "source": "agent-outbound"}}
    ]})
    ids = {a["rule_id"] for a in client.get("/api/alerts").json()}
    assert "network-flood" in ids


def test_portscan_summary_rule_alerts(client):
    client.post("/api/ingest", json={"events": [
        {"agent_id": "scanner", "event_type": "port_scan",
         "data": {"target": "127.0.0.1", "source_ip": "scanner", "ports": list(range(1, 15))}}
    ]})
    ids = {a["rule_id"] for a in client.get("/api/alerts").json()}
    assert "port-scan" in ids
