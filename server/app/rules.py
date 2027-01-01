"""Rule engine — loads and evaluates YAML (Sigma-like) detection rules.

The rules live in `detection_rules/*.yml`. Each rule takes an Event and returns 0+ Matches.
Supported ops: in, contains_any, equals, len_gte, gte, lt, regex_match; optional `window`
(N similar events within a time window) or `correlation` (N earlier events of another kind).
"""
import datetime as dt
import hashlib
import re
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional

import yaml
from sqlalchemy.orm import Session

from . import models

RULES_DIR = Path(__file__).resolve().parent / "detection_rules"
_PLACEHOLDER = re.compile(r"\{([^}]+)\}")

# A `window` rule is checked for every event of its type, one event at a time. It reads at most this
# many of the latest ones, so a login flood cannot slow down everything else that is being reported.
_WINDOW_ROWS = 500


class Match(NamedTuple):
    """A rule that fired: the alert, and for a rule that counts, the events it counted."""

    alert: models.Alert
    counted: Optional[list] = None
    threshold: int = 1


def _load_rules() -> List[dict]:
    rules: List[dict] = []
    for path in sorted(RULES_DIR.glob("*.yml")):
        with open(path, encoding="utf-8") as fh:
            rules.extend(yaml.safe_load(fh) or [])
    return rules


_RULES = _load_rules()


def reload_rules() -> int:
    """Hot-reload the YAML rules without restarting the server (threat-hunting / tuning)."""
    global _RULES
    _RULES = _load_rules()
    return len(_RULES)


def _get(event: models.Event, path: str, extra: Optional[Dict] = None) -> Any:
    if extra and path in extra:
        return extra[path]
    parts = path.split(".")
    if parts[0] == "data":
        val: Any = event.data or {}
        for key in parts[1:]:
            if isinstance(val, dict):
                val = val.get(key)
            else:
                return None
        return val
    return getattr(event, parts[0], None)


def _check(cond: dict, event: models.Event) -> bool:
    field = _get(event, cond["field"])
    if field is None:
        return False
    op = cond["op"]
    value = cond.get("value")
    lower = cond.get("lower", False)
    if op == "equals":
        return field == value
    if op == "in":
        f = str(field).lower() if lower else field
        vals = [str(v).lower() for v in value] if lower else value
        return f in vals
    if op == "contains_any":
        f = str(field).lower() if lower else str(field)
        toks = [str(v).lower() for v in value] if lower else value
        return any(t in f for t in toks)
    if op == "len_gte":
        return isinstance(field, list) and len(field) >= value
    if op in ("gte", "lt"):
        try:
            f, v = float(field), float(value)
        except (TypeError, ValueError):
            return False
        return f >= v if op == "gte" else f < v
    if op == "regex_match":
        flags = re.IGNORECASE if lower else 0
        return re.search(str(value), str(field), flags) is not None
    return False


def _text(value: Any) -> str:
    """Event data as text every database can store (PostgreSQL has no NUL, UTF-8 no surrogates)."""
    return str(value).replace("\x00", "").encode("utf-8", "replace").decode("utf-8")


def _fit(value: Any, column: str) -> Optional[str]:
    """Shorten text taken from an event to the length of its Alert column.

    PostgreSQL rejects a longer value (SQLite does not) and the whole batch went with it: one long
    encoded command line was enough to hide everything reported along with it.
    """
    if value is None:
        return None
    limit = models.Alert.__table__.c[column].type.length
    text = _text(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _fit_dedup_key(key: str) -> str:
    """Like `_fit`, but two long keys that differ only near the end must stay different."""
    limit = models.Alert.__table__.c.dedup_key.type.length
    if len(key) <= limit:
        return key
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
    return f"{key[: limit - len(digest) - 1]}#{digest}"


def _interpolate(template: str, event: models.Event, extra: Dict) -> str:
    def repl(match: "re.Match") -> str:
        val = _get(event, match.group(1), extra)
        return _text(val) if val is not None else ""

    return _PLACEHOLDER.sub(repl, template)


def _recent(event: models.Event, db: Session, event_type: str, seconds: float):
    """Query for the events of a type up to `event`, newest first.

    Measured from the event's own time, not from the server's clock: an agent that was cut off delivers
    its backlog late, and its clock may be wrong. Data conditions are checked in Python, because the
    JSON operators of PostgreSQL raise an error on text an attacker can send (a NUL character).
    """
    e = models.Event
    span = min(dt.timedelta(seconds=seconds), event.timestamp - dt.datetime.min)
    return (
        db.query(e.id, e.agent_id, e.event_type, e.timestamp, e.data)
        .filter(
            e.event_type == event_type,
            e.timestamp >= event.timestamp - span,
            e.timestamp <= event.timestamp,
        )
        .order_by(e.id.desc())
    )


def _in_window(rule: dict, event: models.Event, db: Session) -> tuple[list, int, str]:
    """Events like this one (same type, same conditions) within the rule's time window."""
    win = rule["window"]
    limit = max(_WINDOW_ROWS, 10 * win["threshold"])
    q = _recent(event, db, event.event_type, win["seconds"])
    if win.get("group_by", "agent_id") == "agent_id":
        q = q.filter(models.Event.agent_id == event.agent_id)
    rows = q.limit(limit).all()
    found = [r for r in rows if all(_check(c, r) for c in rule.get("conditions", []))]
    return found, win["threshold"], f"{len(found)}{'+' if len(rows) == limit else ''}"


def _before(rule: dict, event: models.Event, db: Session) -> tuple[list, int, str]:
    """Earlier events that, together with this triggering event, form an attack sequence.

    A `correlation` rule fires when >= `threshold` prior events of `prior_event_type` (matching
    `prior_conditions` and sharing the `group_by` value) occurred within `window_seconds` before
    the triggering event. Classic use: a successful login preceded by many failed attempts.
    """
    corr = rule["correlation"]
    group_by = corr.get("group_by")
    group = _get(event, group_by) if group_by else None
    conditions = corr.get("prior_conditions", [])
    found = [
        r for r in _recent(event, db, corr.get("prior_event_type", event.event_type),
                           corr.get("window_seconds", 120))
        if r.id != event.id
        and (not group_by or _get(r, group_by) == group)
        and all(_check(c, r) for c in conditions)
    ]
    return found, corr.get("threshold", 5), str(len(found))


def evaluate(event: models.Event, db: Session) -> List[Match]:
    matches: List[Match] = []
    for rule in _RULES:
        if rule.get("event_type") and rule["event_type"] != event.event_type:
            continue
        if not all(_check(c, event) for c in rule.get("conditions", [])):
            continue

        extra: Dict[str, Any] = {}
        counted, threshold = None, 1
        if rule.get("type") == "correlation":
            counted, threshold, extra["prior_count"] = _before(rule, event, db)
        elif "window" in rule:
            counted, threshold, extra["window_count"] = _in_window(rule, event, db)
        if counted is not None and len(counted) < threshold:
            continue

        severity = rule.get("severity") or _get(event, rule.get("severity_field", "")) or "medium"
        if rule.get("id_prefix"):
            rule_id = rule["id_prefix"] + str(_get(event, rule["id_field"]))
        else:
            rule_id = rule["id"]

        title = _interpolate(rule.get("title", ""), event, extra)
        if "dedup" in rule:
            dedup_key = _interpolate(rule["dedup"], event, extra)
        else:
            dedup_key = _text(f"{rule_id}|{event.agent_id}|{title}")

        # MITRE tags may be static on the rule, or pulled per-event (e.g. the generic vuln rule
        # reads the tactic/technique the scanner attached to each finding).
        tactic = rule.get("tactic") or _get(event, rule.get("tactic_field", ""))
        technique = rule.get("technique") or _get(event, rule.get("technique_field", ""))

        alert = models.Alert(
            rule_id=_fit(rule_id, "rule_id"),
            # Lower case is what the notification, the filter and the colours go by.
            severity=_fit(str(severity).lower(), "severity"),
            title=_fit(title, "title"),
            description=_interpolate(rule.get("description", ""), event, extra),
            dedup_key=_fit_dedup_key(dedup_key),
            tactic=_fit(tactic, "tactic"),
            technique=_fit(technique, "technique"),
        )
        matches.append(Match(alert, counted, threshold))
    return matches
