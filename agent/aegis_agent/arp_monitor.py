"""ARP table monitor — detects ARP-spoofing / man-in-the-middle indicators (defensive).

This is a *detector*, not an attacker. It reads the host ARP cache (`/proc/net/arp` on Linux,
`arp -a` on Windows) and flags two classic adversary-in-the-middle (MITRE T1557) signatures:

  1. an IP whose MAC address changed (cache poisoning), and
  2. one MAC claiming multiple IPs (a spoofer impersonating several hosts / the gateway); reported once
     a day per address, because a router or a host with two addresses looks the same and stays that way.

For lab demos an explicit `table_file` (a JSON ``{ip: mac}`` fixture) can be supplied instead
of the live cache, so a simulation can "poison" the table on disk without touching the network.
"""
import datetime as dt
import json
import logging
import re
import subprocess
import time
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

log = logging.getLogger("aegis.agent.arp")

DAY = 86_400
# So long is the MAC of an address remembered after it left the table. A spoofer likes to answer at just
# that moment. After a longer absence another MAC is normal: a new DHCP lease, or the laptop is in another
# network, where 192.168.1.1 is another router.
AWAY_MAX = 600

# Most Linux distributions no longer install the `arp` command.
PROC_ARP = Path("/proc/net/arp")

# Matches an IPv4 + MAC pair on a line of `arp -a` on Windows ("aa-bb-..") or of /proc/net/arp ("aa:bb:..").
_ARP_RE = re.compile(
    r"(\d{1,3}(?:\.\d{1,3}){3}).*?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})"
)


def _is_device(mac: str) -> bool:
    """False for broadcast and multicast (lowest bit of the first byte): they stand for many addresses by
    design, and every Windows lists them. Also for 00:00:..., an address nobody has answered for."""
    return not int(mac[:2], 16) & 1 and mac != "00:00:00:00:00:00"


def _parse_arp(text: str) -> Dict[str, str]:
    table: Dict[str, str] = {}
    for line in text.splitlines():
        m = _ARP_RE.search(line)
        if m:
            mac = m.group(2).lower().replace("-", ":")
            if _is_device(mac):
                table[m.group(1)] = mac
    return table


class ARPMonitor:
    def __init__(self, table_file: Optional[str] = None):
        # table_file: optional JSON {ip: mac} fixture (lab simulation). None = the live table.
        self._table_file = Path(table_file) if table_file else None
        self._unreadable = False
        self._baseline = self._read_table() or {}
        self._left: Dict[str, Tuple[str, float]] = {}  # address no longer in the table -> (MAC, since when)
        self._reported: Dict[Tuple[str, str], float] = {}  # (MAC, address) -> when

    def _read_table(self) -> Optional[Dict[str, str]]:
        """None if it cannot be read. The log says so once, not every round."""
        try:
            if self._table_file is None:
                table = self._read_system_arp()
            else:
                table = {str(k): str(v).lower() for k, v in
                         json.loads(self._table_file.read_text(encoding="utf-8")).items()}
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            if not self._unreadable:
                log.warning("the ARP table cannot be read, spoofing goes unseen: %s", exc)
            self._unreadable = True
            return None
        self._unreadable = False
        return table

    @staticmethod
    def _read_system_arp() -> Dict[str, str]:
        if PROC_ARP.exists():
            # Flags 0x0: nobody has answered yet, the row may still show the previous MAC.
            rows = PROC_ARP.read_text(encoding="ascii", errors="replace").splitlines()
            return _parse_arp("\n".join(row for row in rows if "0x0" not in row.split()))
        # The headings are in the language and the encoding of the console; the rows are plain ASCII.
        return _parse_arp(subprocess.check_output(["arp", "-a"], text=True, errors="replace", timeout=5))

    @staticmethod
    def _now() -> str:
        return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None).isoformat()

    def collect(self) -> List[Dict]:
        """Compare the current ARP table to the baseline and emit arp_change events."""
        current = self._read_table()
        if current is None:
            return []
        events: List[Dict] = []
        now = time.time()

        # 1) A known IP now maps to a different MAC -> cache poisoning.
        self._left = {ip: entry for ip, entry in self._left.items() if now - entry[1] < AWAY_MAX}
        for ip, mac in current.items():
            old = self._baseline.get(ip) or self._left.pop(ip, (None,))[0]
            if old and old != mac:
                events.append({
                    "event_type": "arp_change", "timestamp": self._now(),
                    "data": {"ip": ip, "old_mac": old, "new_mac": mac, "risk": "mac_changed"},
                })

        # 2) One MAC claiming several IPs -> a spoofer impersonating multiple hosts.
        by_mac: Dict[str, List[str]] = defaultdict(list)
        for ip, mac in current.items():
            by_mac[mac].append(ip)
        self._reported = {pair: when for pair, when in self._reported.items() if now - when < DAY}
        for mac, ips in by_mac.items():
            pairs = {(mac, ip) for ip in ips}
            if len(ips) >= 2 and not pairs <= self._reported.keys():
                self._reported.update(dict.fromkeys(pairs, now))
                events.append({
                    "event_type": "arp_change", "timestamp": self._now(),
                    "data": {"mac": mac, "ips": sorted(ips), "risk": "duplicate_mac"},
                })

        self._left.update((ip, (mac, now)) for ip, mac in self._baseline.items() if ip not in current)
        self._baseline = current
        return events
