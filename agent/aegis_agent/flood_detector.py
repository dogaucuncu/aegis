"""Outbound flood / scan detection from network telemetry (defensive).

Watches the rate of new outbound connections per remote IP across a sliding window. When the host
opens an abnormal number of connections to one peer (a volumetric flood or a port sweep) it
emits a `flood_detected` event. It re-alerts at most once per window per peer to avoid spam.
"""
import datetime as dt
from collections import Counter, defaultdict
from typing import Dict, Iterable, List, Tuple


def _connections(network_events: Iterable[Dict]) -> Counter:
    """(pid, local end, remote end) -> how many, for the connections listed in `network` events."""
    data = [ev.get("data") or {} for ev in network_events]
    return Counter((d.get("pid"), d.get("laddr"), d["raddr"]) for d in data if d.get("raddr"))


class FloodDetector:
    def __init__(self, window_sec: int = 60, threshold: int = 50, already_open: Iterable[Dict] = ()):
        self.window_sec = window_sec
        self.threshold = threshold
        self._open = _connections(already_open)  # as of the last round
        self._events: List[Tuple[str, dt.datetime]] = []  # (remote_ip, ts)
        self._alerted: Dict[str, dt.datetime] = {}

    def analyze(self, network_events: List[Dict]) -> List[Dict]:
        """`network_events`: every connection that is open now. Those of the last round do not count again."""
        now = dt.datetime.now(dt.timezone.utc)
        cutoff = now - dt.timedelta(seconds=self.window_sec)
        # Slide the window, then add the connections that are new in this round.
        self._events = [(ip, ts) for ip, ts in self._events if ts > cutoff]
        current = _connections(network_events)
        for _pid, _laddr, raddr in (current - self._open).elements():
            self._events.append((raddr.rsplit(":", 1)[0], now))
        self._open = current

        counts: Dict[str, int] = defaultdict(int)
        for ip, _ts in self._events:
            counts[ip] += 1

        out: List[Dict] = []
        for ip, count in counts.items():
            if count < self.threshold:
                continue
            last = self._alerted.get(ip)
            if last is not None and last > cutoff:
                continue  # already alerted for this peer within the window
            self._alerted[ip] = now
            out.append({
                "event_type": "flood_detected",
                "timestamp": now.replace(tzinfo=None).isoformat(),
                "data": {
                    "target_ip": ip,
                    "connection_count": count,
                    "window_sec": self.window_sec,
                    "source": "agent-outbound",
                    "severity": "high" if count > 2 * self.threshold else "medium",
                },
            })
        return out
