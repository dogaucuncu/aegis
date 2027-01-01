"""Events on their way to the server; what does not get through waits here.

An intruder may start by cutting the endpoint off from the server. What happens then is kept, also on
disk, and delivered in order once the server is back, with the time at which it was seen.

Delivery is "at least once": if the connection breaks after the server has stored a batch but before its
answer arrives, that batch is sent again.
"""
import json
import logging
import os
import time
from itertools import islice
from pathlib import Path
from typing import Callable, Dict, List, Optional

import requests

log = logging.getLogger("aegis.agent.outbox")

MAX_EVENTS = 20_000
MAX_BYTES = 20_000_000  # most events have less than 1 kB, but a long command line can have 100 kB
BATCH_EVENTS = 200  # less than a second of work for the server, also with the rule that costs most
BATCH_BYTES = 500_000  # below the usual 1 MB limit of a reverse proxy, also when encrypted

LOST = "agent_events_lost"
QUEUE_FULL = "queue full"


def _lost(event: Dict, **data) -> Dict:
    """Takes the place of an event that cannot be delivered, so that the gap is known on the server."""
    return {"event_type": LOST, "timestamp": event.get("timestamp"), "data": data}


def _for_the_owner(path, flags):
    return os.open(path, flags, 0o600)


class Outbox:
    def __init__(self, path: str | Path, limit: int = MAX_EVENTS):
        self._path = Path(path)
        self._limit = limit
        self._batch_size = BATCH_EVENTS
        # How many of the waiting events (from the first on) are in the file; None = write it anew.
        self._stored: Optional[int] = 0
        self._waiting: List[Dict] = self._load()

    def __len__(self) -> int:
        return len(self._waiting)

    def deliver(self, events: List[Dict], send: Callable[[List[Dict]], object], seconds: float = 30) -> int:
        """Send what is waiting and then `events`, oldest first; returns how many were sent.

        Ends after `seconds`, so that a long queue does not stop the collection, or with the exception of
        `send` if the server does not take them now. What is left waits for the next call.
        """
        self._add(events)
        if self._stored:
            self._store()  # the server was away: do not lose these while trying again
        try:
            return self._send(send, time.monotonic() + seconds)
        finally:
            self._store()

    def _add(self, events: List[Dict]) -> None:
        def key(event):
            return json.dumps(event.get("data"), sort_keys=True)

        # Every round lists all open connections again. While they wait, once is enough.
        connections = {key(e) for e in self._waiting if e["event_type"] == "network"}
        size = sum(len(json.dumps(e)) for e in self._waiting)
        for event in events:
            if event["event_type"] == "network" and key(event) in connections:
                continue
            size += len(json.dumps(event))
            if self._waiting and (len(self._waiting) >= self._limit or size > MAX_BYTES):
                # The first traces stay: nobody can push them out by making noise.
                if self._waiting[-1]["data"].get("reason") != QUEUE_FULL:
                    log.error("the queue is full; what happens from now on is lost")
                    self._waiting.append(_lost(event, reason=QUEUE_FULL))
                return
            self._waiting.append(event)

    def _batch(self, start: int, count: int) -> List[Dict]:
        batch: List[Dict] = []
        size = 0
        for event in islice(self._waiting, start, start + count):
            size += len(json.dumps(event))
            if batch and size > BATCH_BYTES:
                break
            batch.append(event)
        return batch

    def _send(self, send, until: float) -> int:
        sent = start = 0
        count = self._batch_size
        suspect = problem = None  # an event that made the server fail when it was sent alone
        while start < len(self._waiting) and (not sent or time.monotonic() < until):
            batch = self._batch(start, count)
            try:
                send(batch)
            except (requests.HTTPError, requests.ReadTimeout) as exc:
                status = exc.response.status_code if exc.response is not None else None
                if status not in (None, 413, 422, 500):
                    raise  # not about the events: wrong key, too many requests, server or proxy down
                if len(batch) > 1:
                    count = len(batch) // 2  # look for the one it is about
                    if status is None:  # or it is too much at once for a slow server
                        self._batch_size = count
                        raise
                elif status in (None, 500) and batch[0] is not suspect:
                    if start:
                        raise  # two different events in a row: it is the server
                    suspect, problem, start = batch[0], exc, 1  # see what it says to the next one
                else:
                    self._refused(start, f"HTTP {status}" if status else "no answer")
                    suspect, start = None, 0
            else:
                del self._waiting[start:start + len(batch)]
                self._stored = None
                sent += len(batch)
                start = 0
                count = min(self._batch_size, 2 * count)
        if start and not sent:
            raise problem  # there is no other event to compare with
        if not self._waiting:
            self._batch_size = BATCH_EVENTS
        return sent

    def _refused(self, index: int, answer: str) -> None:
        event = self._waiting[index]
        log.error("the server refuses this event (%s), it is dropped: %.300s", answer, json.dumps(event))
        self._stored = None
        if event["event_type"] == LOST:
            del self._waiting[index]
        else:
            self._waiting[index] = _lost(
                event, reason=f"refused by the server ({answer})", event_type=event["event_type"])

    # ---------- the copy on disk, for a restart of the agent ----------
    def _load(self) -> List[Dict]:
        events: List[Dict] = []
        try:
            lines = self._path.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return events
        except (OSError, ValueError) as exc:
            log.error("the waiting events in %s cannot be read: %s", self._path, exc)
            return events
        for line in lines:
            try:
                event = json.loads(line)
                events.append({k: event[k] for k in ("event_type", "timestamp", "data")})
            except (ValueError, TypeError, KeyError):
                log.warning("skipped a damaged line in %s", self._path)
        self._stored = len(events) if len(events) == len(lines) else None
        if events:
            log.info("%s events from before the restart are waiting", len(events))
        return events

    def _store(self) -> None:
        """Bring the file up to date: new events are added at its end, otherwise it is written anew."""
        if self._stored == len(self._waiting):
            return
        anew = self._stored is None
        target = self._path.with_name(self._path.name + ".new") if anew else self._path
        try:
            if not self._waiting:
                target.unlink(missing_ok=True)
                self._path.unlink(missing_ok=True)
            else:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                with open(target, "w" if anew else "a", encoding="utf-8", opener=_for_the_owner) as f:
                    f.writelines(json.dumps(e) + "\n" for e in self._waiting[self._stored or 0:])
                if anew:
                    os.replace(target, self._path)
            self._stored = len(self._waiting)
        except OSError as exc:
            self._stored = None
            log.warning("%s waiting events are only in memory, %s cannot be written: %s",
                        len(self._waiting), self._path, exc)
