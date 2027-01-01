"""Automated response (Milestone 6): auto-block the source IP of selected high-severity alerts.

A small policy engine called for every event that raises an alert or is counted in an open one. When
`AEGIS_AUTO_BLOCK=1` and the alert's rule is in the policy set, the event's source IP is added to the
blocklist (persisted + mirrored in memory). `BlocklistMiddleware` then rejects further requests from
that IP with 403. Every block is written to the audit log.
"""
import ipaddress
import logging
import socket
import struct
from pathlib import Path
from typing import Any, Optional

from sqlalchemy.orm import Session

from . import config, models, rules
from .utils import now_utc

audit = logging.getLogger("aegis.audit")


def default_gateways(routes: str) -> set[str]:
    """The default gateways in the text of Linux's /proc/net/route."""
    fields = [line.split() for line in routes.splitlines()[1:]]
    return {
        socket.inet_ntoa(struct.pack("=L", int(f[2], 16)))
        for f in fields if len(f) > 2 and f[1] == "00000000" and f[2] != "00000000"
    }


def _routes() -> str:
    try:
        return Path("/proc/net/route").read_text()
    except OSError:  # not Linux
        return ""


# In-memory mirror of the blocklist so the middleware avoids a DB hit per request.
_blocked: set[str] = set()
# IPs we never auto-block: our own tools / placeholders, and the gateway. In a container every request
# from the host comes from the gateway, so blocking it would lock out the dashboard as well, and with
# it the way to undo the block.
_SAFE_IPS = {"scanner", "unknown", "127.0.0.1", "::1", "testclient"} | default_gateways(_routes())


def load_blocked(db: Session) -> int:
    _blocked.clear()
    _blocked.update(ip for (ip,) in db.query(models.BlockedIP.ip).all())
    return len(_blocked)


def is_blocked(ip: str) -> bool:
    return ip in _blocked


def list_blocked() -> list:
    return sorted(_blocked)


def block_ip(db: Session, ip: str, reason: str, rule_id: str | None = None) -> bool:
    if not ip or ip in _blocked:
        return False
    db.merge(models.BlockedIP(ip=ip, reason=reason, rule_id=rule_id, created_at=now_utc()))
    _blocked.add(ip)
    return True


def unblock_ip(db: Session, ip: str) -> bool:
    obj = db.get(models.BlockedIP, ip)
    if obj is not None:
        db.delete(obj)
    removed = ip in _blocked
    _blocked.discard(ip)
    return removed


def as_ip(value: Any) -> Optional[str]:
    """The address in its usual spelling, or None: event data is written by others, so a "source
    IP" can be a host name, a 5 KB string or a dict. None of those can ever match a request."""
    try:
        ip = str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None
    # "fe80::1%<zone>" is valid with a zone of any length.
    return ip if len(ip) <= models.BlockedIP.__table__.c.ip.type.length else None


def _source(event) -> Optional[str]:
    return as_ip((event.data or {}).get("source_ip"))


def consider(db: Session, match: rules.Match, event: models.Event) -> None:
    """Apply the auto-block policy to an event that matched a rule (no-op unless enabled)."""
    rule_id = match.alert.rule_id
    if not config.AUTO_BLOCK or rule_id not in config.AUTO_BLOCK_RULES:
        return
    ip = _source(event)
    if ip is None or ip in _SAFE_IPS or is_blocked(ip):
        return
    # A rule that counts adds up every address. Whoever mistypes a password while someone else is
    # attacking must not be blocked for it, so this address has to reach the threshold on its own.
    if match.counted is not None and sum(_source(r) == ip for r in match.counted) < match.threshold:
        return
    if block_ip(db, ip, reason=rule_id, rule_id=rule_id):
        audit.info("auto_block ip=%s rule=%s event_id=%s", ip, rule_id, event.id)
