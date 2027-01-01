"""Administrator tasks, run on the server itself (they talk to the database, not to the API).

    cd server
    python -m app.maintenance prune --days 30 [--include-events]
    python -m app.maintenance forget-baseline <agent_id>

With Docker: docker compose exec soc python -m app.maintenance ...

Hash-chain note: pruning old events removes the chain *prefix*. `verify_integrity` anchors on
the earliest **remaining** event's stored `prev_hash`, so the retained window stays verifiable
(the pruned prefix is gone and is no longer attestable — that is the intended retention trade-off).
"""
import argparse
import datetime as dt
import sys
from typing import Dict, List, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from . import config, models
from .database import SessionLocal
from .utils import now_utc


def _first_to_keep(db: Session, cutoff: dt.datetime) -> int:
    """Id of the oldest event that stays; everything before it goes.

    Only the start of the chain may go: a gap in the middle looks like tampering. The timestamps come
    from the senders, so one wrong clock must neither cut a hole (behind) nor stop the clean-up for
    good (ahead). The newest event always stays, because chain_head names it.
    """
    e = models.Event
    newest = db.query(func.max(e.id)).scalar()
    recent = (
        db.query(func.min(e.id))
        .filter(e.timestamp >= cutoff, e.timestamp <= now_utc() + dt.timedelta(days=1))
        .scalar()
    )
    return recent or newest or 0


def prune(db: Session, retention_days: int, include_events: bool = False) -> Dict[str, int]:
    """Delete data older than `retention_days`.

    - Always: alerts in a terminal state (closed/resolved) older than the cutoff.
    - Optional (`include_events`): raw events recorded before the first one that is newer than the
      cutoff. Referencing alerts are detached (event_id -> NULL) first to respect the FK on PostgreSQL.
    """
    if retention_days <= 0:
        return {"alerts_deleted": 0, "events_deleted": 0}

    cutoff = now_utc() - dt.timedelta(days=retention_days)

    alerts_deleted = (
        db.query(models.Alert)
        .filter(
            models.Alert.created_at < cutoff,
            models.Alert.status.in_(["closed", "resolved"]),
        )
        .delete(synchronize_session=False)
    )

    events_deleted = 0
    if include_events:
        keep_from = _first_to_keep(db, cutoff)
        db.query(models.Alert).filter(models.Alert.event_id < keep_from).update(
            {"event_id": None}, synchronize_session=False
        )
        events_deleted = (
            db.query(models.Event)
            .filter(models.Event.id < keep_from)
            .delete(synchronize_session=False)
        )

    db.commit()
    return {"alerts_deleted": alerts_deleted, "events_deleted": events_deleted}


def forget_baseline(db: Session, agent_id: str) -> bool:
    """Let an endpoint enroll its TPM baseline again, after a planned firmware or OS update.

    Deliberately not an API call: the API key is stored on every endpoint, and the baseline exists for
    the day one of them is compromised.
    """
    challenge, baseline = models.AttestationChallenge, models.AttestationBaseline
    db.query(challenge).filter(challenge.agent_id == agent_id).delete(synchronize_session=False)
    found = db.query(baseline).filter(baseline.agent_id == agent_id).delete(synchronize_session=False)
    db.commit()
    return found > 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.maintenance", description="Aegis maintenance")
    jobs = parser.add_subparsers(dest="job", required=True)
    job = jobs.add_parser("prune", help="delete data older than the retention window")
    job.add_argument(
        "--days", type=int, default=config.RETENTION_DAYS, help="default: AEGIS_RETENTION_DAYS"
    )
    job.add_argument(
        "--include-events",
        action="store_true",
        help="also delete raw events older than the cutoff (prunes the hash-chain prefix)",
    )
    job = jobs.add_parser(
        "forget-baseline", help="accept a new TPM baseline from this agent (planned update)"
    )
    job.add_argument("agent_id")
    args = parser.parse_args(argv)

    with SessionLocal() as db:
        if args.job == "forget-baseline":
            if not forget_baseline(db, args.agent_id):
                print(f"No baseline is enrolled for {args.agent_id!r}.", file=sys.stderr)
                return 1
            print(f"Baseline of {args.agent_id!r} removed; the next one it enrolls will be trusted.")
            return 0

        if args.days <= 0:
            print("Retention disabled (days <= 0); nothing to do. Set --days or AEGIS_RETENTION_DAYS.")
            return 0
        result = prune(db, args.days, include_events=args.include_events)
    print(
        f"Pruned: {result['alerts_deleted']} alerts, {result['events_deleted']} events "
        f"(older than {args.days} days)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
