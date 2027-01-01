"""What the agent does with its events when the server is down, slow, locked or refuses one of them."""
import json
import os
import stat
import sys

import pytest
import requests
from aegis_agent import main, outbox
from aegis_agent.outbox import Outbox


def _event(n, event_type="process", **data):
    return {"event_type": event_type, "timestamp": f"2027-01-01T10:{n // 60:02}:{n % 60:02}", "data": {"n": n, **data}}


class Server:
    """Takes the place of `sender.send`: remembers what it took and fails as told."""

    def __init__(self):
        self.got, self.calls = [], []
        self.fail = lambda events: None  # -> a status code, an exception or None

    def __call__(self, events):
        self.calls.append(len(events))
        problem = self.fail(events)
        if isinstance(problem, int):
            response = requests.Response()
            response.status_code = problem
            response.raise_for_status()
        if problem:
            raise problem
        self.got += events

    @property
    def numbers(self):
        return [e["data"].get("n") for e in self.got]


@pytest.fixture()
def server():
    return Server()


def _round(box, server, *events):
    """One round of the agent; what the server did not take stays in the box."""
    try:
        return box.deliver(list(events), server)
    except requests.RequestException:
        return 0


def test_events_wait_for_the_server_and_arrive_in_order(tmp_path, server):
    box = Outbox(tmp_path / "waiting.jsonl")
    for outage in (requests.ConnectionError(), requests.ReadTimeout(), 401, 403, 404, 429, 500, 502, 503):
        server.fail = lambda events: outage
        assert _round(box, server, _event(len(box))) == 0
    assert (server.got, len(box)) == ([], 9)
    server.fail = lambda events: None
    assert _round(box, server, _event(9)) == 10
    assert server.numbers == list(range(10))
    assert len(box) == 0


def test_events_survive_a_restart_of_the_agent(tmp_path, server):
    path = tmp_path / "queue" / "waiting.jsonl"
    server.fail = lambda events: requests.ConnectionError()
    box = Outbox(path)
    for n in range(3):
        _round(box, server, _event(n, cmdline="rm -rf \udcff \u0131"))
    if os.name != "nt":
        assert oct(stat.S_IMODE(path.stat().st_mode)) == "0o600"  # command lines are not for everyone
    with open(path, "a", encoding="utf-8") as f:
        f.write('5\n{"event_type": "process", "timest')  # the power went out in the middle of a line
    server.fail = lambda events: None
    box = Outbox(path)
    assert _round(box, server, _event(3)) == 4
    assert server.numbers == [0, 1, 2, 3]
    assert server.got[0] == _event(0, cmdline="rm -rf \udcff \u0131")
    assert not path.exists()
    assert len(Outbox(path)) == 0


def test_nothing_is_written_while_the_server_answers(tmp_path, server):
    box = Outbox(tmp_path / "queue" / "waiting.jsonl")
    assert _round(box, server, _event(0)) == 1
    assert list(tmp_path.iterdir()) == []


def test_restart_after_half_of_the_queue_was_delivered(tmp_path, server):
    path = tmp_path / "waiting.jsonl"
    box = Outbox(path)
    server.fail = lambda events: requests.ConnectionError()
    _round(box, server, *map(_event, range(500)))
    server.fail = lambda events: requests.ConnectionError() if len(server.got) >= 200 else None
    _round(box, server)
    assert (len(server.got), len(box)) == (200, 300)
    server.fail = lambda events: None
    _round(Outbox(path), server, _event(500))
    assert server.numbers == list(range(501))


def test_an_open_connection_is_stored_once_during_an_outage(tmp_path, server):
    """Every round lists all open connections again: they would push everything else out of the queue."""
    box = Outbox(tmp_path / "waiting.jsonl")
    server.fail = lambda events: requests.ConnectionError()
    link = {"laddr": "", "raddr": "203.0.113.9:4444"}
    for n in range(5):
        two = [{"event_type": "network", "timestamp": f"2027-01-01T10:00:0{n}", "data": dict(link)}] * 2
        _round(box, server, *two, _event(n))
    server.fail = lambda events: None
    _round(box, server)
    # Two that look the same within one round are two connections, and stay two.
    assert [e["timestamp"][-2:] for e in server.got if e["event_type"] == "network"] == ["00", "00"]
    assert len(server.got) == 7


def test_one_event_the_server_refuses_does_not_hold_up_the_rest(tmp_path, server):
    box = Outbox(tmp_path / "waiting.jsonl")
    server.fail = lambda events: 422 if any(e["data"].get("bad") for e in events) else None
    _round(box, server, *[_event(n, bad=n == 117) for n in range(300)])
    assert len(box) == 0
    assert [n for n in server.numbers if n is not None] == [n for n in range(300) if n != 117]
    (note,) = [e for e in server.got if e["event_type"] == "agent_events_lost"]
    assert note["data"] == {"reason": "refused by the server (HTTP 422)", "event_type": "process"}
    assert note["timestamp"] == _event(117)["timestamp"]


@pytest.mark.parametrize("problem", [500, requests.ReadTimeout()], ids=["500", "no answer"])
def test_an_event_that_breaks_the_server_does_not_block_the_queue(tmp_path, server, problem):
    """Before there was a queue such an event was lost once; now it would silence the agent for good."""
    box = Outbox(tmp_path / "waiting.jsonl")
    server.fail = lambda events: problem if any(e["data"].get("bad") for e in events) else None
    _round(box, server, *[_event(n, bad=n == 3) for n in range(10)])
    for _ in range(5):
        _round(box, server)
    assert [n for n in server.numbers if n is not None] == [n for n in range(10) if n != 3]
    assert [e["event_type"] for e in server.got].count("agent_events_lost") == 1
    assert len(box) == 0


@pytest.mark.parametrize("problem", [500, requests.ReadTimeout()], ids=["500", "no answer"])
def test_a_single_waiting_event_is_kept_and_the_failure_is_not_hidden(tmp_path, server, problem):
    """There is no second event that could show whose fault it is."""
    box = Outbox(tmp_path / "waiting.jsonl")
    server.fail = lambda events: problem
    for event in ([_event(0)], [], []):
        with pytest.raises(requests.RequestException):
            box.deliver(event, server)
    assert len(box) == 1


def test_a_server_that_fails_for_everything_loses_nothing(tmp_path, server):
    """Its disk is full or its database is down: that is not the fault of an event."""
    box = Outbox(tmp_path / "waiting.jsonl")
    server.fail = lambda events: 500
    for n in range(20):
        _round(box, server, _event(n))
    assert len(box) == 20
    server.fail = lambda events: None
    _round(box, server)
    assert server.numbers == list(range(20))


def test_a_single_hiccup_does_not_cost_an_event(tmp_path, server):
    """SQLite answers "database is locked" now and then: the same event goes through a moment later."""
    box = Outbox(tmp_path / "waiting.jsonl")
    answers = iter([500, 500, 500])
    server.fail = lambda events: next(answers, None)
    _round(box, server, *map(_event, range(4)))
    assert sorted(server.numbers) == [0, 1, 2, 3]


def test_big_events_travel_in_small_batches(tmp_path, server):
    box = Outbox(tmp_path / "waiting.jsonl")
    _round(box, server, *[_event(n, cmdline="x" * 200_000) for n in range(7)])
    assert server.numbers == list(range(7))
    assert max(server.calls) <= 3


def test_a_slow_server_gets_less_at_once(tmp_path, server):
    box = Outbox(tmp_path / "waiting.jsonl")
    server.fail = lambda events: requests.ReadTimeout() if len(events) > 40 else None
    for _ in range(4):
        _round(box, server, *([] if len(box) else map(_event, range(200))))
    assert server.numbers[:200] == list(range(200))


def test_a_long_queue_does_not_stop_the_collection(tmp_path, server):
    """Ten thousand events take the server a minute: meanwhile nobody would watch the endpoint."""
    box = Outbox(tmp_path / "waiting.jsonl")
    server.fail = lambda events: requests.ConnectionError()
    _round(box, server, *map(_event, range(1000)))
    server.fail = lambda events: None
    assert [box.deliver([], server, seconds=0) for _ in range(3)] == [200, 200, 200]


def test_a_full_queue_keeps_the_first_traces_and_says_that_some_are_missing(tmp_path, server, client):
    box = Outbox(tmp_path / "waiting.jsonl", limit=50)
    server.fail = lambda events: requests.ConnectionError()
    for start in range(0, 200, 10):
        _round(box, server, *map(_event, range(start, start + 10)))
    server.fail = lambda events: None
    _round(Outbox(tmp_path / "waiting.jsonl", limit=50), server)
    assert server.numbers[:50] == list(range(50))
    (note,) = server.got[50:]
    assert (note["event_type"], note["timestamp"]) == ("agent_events_lost", _event(50)["timestamp"])
    client.post("/api/ingest", json={"events": [{"agent_id": "a", **note}]})
    assert [a["rule_id"] for a in client.get("/api/alerts").json()] == ["agent-events-lost"]


def test_a_few_huge_events_cannot_fill_the_memory(tmp_path, server, monkeypatch):
    """The command line of a process can have 100 kB and more; anybody can start some thousands of them."""
    monkeypatch.setattr(outbox, "MAX_BYTES", 1_000_000)
    box = Outbox(tmp_path / "waiting.jsonl")
    server.fail = lambda events: requests.ConnectionError()
    for n in range(30):
        _round(box, server, _event(n, cmdline="x" * 100_000), _event(n))
    assert (tmp_path / "waiting.jsonl").stat().st_size < 1_100_000
    server.fail = lambda events: None
    for n in range(30, 33):
        _round(box, server, _event(n))
    kinds = [e["event_type"] for e in server.got]
    assert kinds.count("agent_events_lost") == 1  # one note for the whole gap, not one per event
    assert server.numbers[-2:] == [31, 32]  # and then it goes on


def test_a_folder_that_cannot_be_written_only_costs_the_copy_on_disk(tmp_path, server):
    """An intruder can fill the disk: the agent must still deliver."""
    (tmp_path / "file").write_text("a file where the folder should be")
    box = Outbox(tmp_path / "file" / "waiting.jsonl")
    server.fail = lambda events: requests.ConnectionError()
    for n in range(3):
        _round(box, server, _event(n))
    server.fail = lambda events: None
    _round(box, server)
    assert server.numbers == [0, 1, 2]


# ---------------- the whole agent against the real server ----------------
class Stop(Exception):
    pass


@pytest.fixture()
def run_agent(client, tmp_path, monkeypatch):
    """Runs the agent's own main() for some rounds. `before(round)` may change the world or the network."""
    decoy, auth_log = tmp_path / "passwords.txt", tmp_path / "auth.log"
    decoy.write_text("decoy")
    auth_log.write_text("")
    network = {"up": True}

    def post(url, json=None, headers=None, timeout=None, **_tls):
        if not network["up"]:
            raise requests.ConnectionError("connection refused")
        answer = client.post(url.removeprefix("http://soc"), json=json, headers=headers)
        response = requests.Response()
        response.status_code, response._content, response.url = answer.status_code, answer.content, url
        return response

    def run(rounds, before, **settings):
        config = tmp_path / "config.yaml"
        config.write_text(json.dumps({
            "server_url": "http://soc", "agent_id": "ws-1", "canary_paths": [str(decoy)],
            "auth_log": str(auth_log), "queue_file": str(tmp_path / "waiting.jsonl"), **settings,
        }))
        done = [0]

        def sleep(_seconds):
            done[0] += 1
            if done[0] == rounds:
                raise Stop
            before(done[0])

        monkeypatch.setattr(main.time, "sleep", sleep)
        monkeypatch.setattr(sys, "argv", ["aegis-agent", "--config", str(config)])
        with pytest.raises(Stop):
            main.main()

    monkeypatch.setattr(requests, "post", post)
    run.decoy, run.auth_log, run.network = decoy, auth_log, network
    return run


def _break_in(run_agent):
    run_agent.decoy.write_text("touched")
    with open(run_agent.auth_log, "a") as f:
        f.writelines("sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\n" for _ in range(6))


def _alerts(client):
    return {a["rule_id"] for a in client.get("/api/alerts").json()}


def test_what_happens_while_the_server_is_down_is_reported_later(client, run_agent):
    def world(n):
        if n == 1:
            run_agent.network["up"] = False  # first the server is cut off ...
            _break_in(run_agent)             # ... then the intruder goes to work
        if n == 4:
            run_agent.network["up"] = True

    run_agent(6, world)
    assert {"canary-triggered", "brute-force"} <= _alerts(client)


def test_it_is_reported_even_if_the_agent_was_restarted_meanwhile(client, run_agent):
    run_agent.network["up"] = False
    run_agent(3, lambda n: _break_in(run_agent) if n == 1 else None)
    assert _alerts(client) == set()
    run_agent.network["up"] = True
    run_agent(2, lambda n: None)
    assert {"canary-triggered", "brute-force"} <= _alerts(client)


@pytest.mark.parametrize("mode", ["plain", "secure", "secure with forward secrecy"])
def test_agent_sends_the_api_key(client, run_agent, monkeypatch, tmp_path, mode):
    """With AEGIS_API_KEYS set on the server, as recommended, the agent got 401 for everything."""
    from aegis_crypto import keys
    from app import config, keystore

    settings = {"api_key": "agent-key"}
    if mode != "plain":
        monkeypatch.setattr(keystore, "SERVER_KEYS_DIR", tmp_path / "server")
        monkeypatch.setattr(keystore, "KEYS_DIR", tmp_path / "server" / "agents")
        (tmp_path / "server" / "agents").mkdir(parents=True)
        keystore.server_x25519_private()
        sign, exchange = keys.generate_ed25519(), keys.generate_x25519()
        keys.save_private_key(sign, tmp_path / "sign.key")
        keys.save_x25519_private(exchange, tmp_path / "x.key")
        keys.save_public_key(sign, tmp_path / "server" / "agents" / "ws-1.pub")
        keys.save_x25519_public(exchange, tmp_path / "server" / "agents" / "ws-1.x25519.pub")
        settings |= {"mode": "secure", "private_key": str(tmp_path / "sign.key"),
                     "x25519_key": str(tmp_path / "x.key"), "pfs": "forward" in mode,
                     "server_x25519_pub": str(tmp_path / "server" / "server_x25519.pub")}
    monkeypatch.setattr(config, "API_KEYS", ["panel-key", "agent-key"])

    run_agent(3, lambda n: _break_in(run_agent) if n == 1 else None, **{**settings, "api_key": "old key"})
    assert client.get("/api/events").json() == []
    monkeypatch.setenv("AEGIS_API_KEY", " agent-key\n")  # wins over the file
    run_agent(2, lambda n: None, **{**settings, "api_key": "old key"})
    assert {"canary-triggered", "brute-force"} <= _alerts(client)  # and nothing was lost meanwhile
    monkeypatch.delenv("AEGIS_API_KEY")
    run_agent.decoy.write_text("again")
    before = len(client.get("/api/events").json())
    run_agent(3, lambda n: run_agent.decoy.write_text("and again"), **settings)
    events = client.get("/api/events").json()
    assert len(events) > before
    assert all(e["signed"] is (mode != "plain") for e in events)
