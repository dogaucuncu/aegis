"""Event query endpoints + log integrity verification."""
from typing import Iterator, List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from .. import integrity, models, schemas
from ..database import get_db

router = APIRouter(prefix="/api", tags=["events"])

PAGE = 5_000  # events the integrity check reads at once


@router.get("/events", response_model=List[schemas.EventOut])
def list_events(
    agent_id: Optional[str] = None,
    event_type: Optional[str] = None,
    q: Optional[str] = Query(None, description="case-insensitive match on agent_id/event_type"),
    since: Optional[schemas.UtcTime] = None,
    until: Optional[schemas.UtcTime] = None,
    limit: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db),
):
    query = db.query(models.Event)
    if agent_id:
        query = query.filter(models.Event.agent_id == agent_id)
    if event_type:
        query = query.filter(models.Event.event_type == event_type)
    if q:
        like = f"%{q}%"
        query = query.filter(
            or_(models.Event.agent_id.ilike(like), models.Event.event_type.ilike(like))
        )
    if since:
        query = query.filter(models.Event.timestamp >= since)
    if until:
        query = query.filter(models.Event.timestamp <= until)
    return query.order_by(models.Event.id.desc()).limit(limit).all()


def _all_events(db: Session) -> Iterator[models.Event]:
    """Oldest first, and never all of them in memory: after a few days that would be gigabytes."""
    event, last = models.Event, 0
    while page := db.query(event).filter(event.id > last).order_by(event.id).limit(PAGE).all():
        yield from page
        last = page[-1].id


def _check_chain(db: Session) -> schemas.IntegrityResult:
    # The head first: events that arrive between the two queries come after the one it names.
    head = db.get(models.ChainHead, 1)
    newest = head.last_hash if head is not None else None
    total, last_id, prev_hash, newest_found = 0, None, None, False
    for ev in _all_events(db):
        if not integrity.hash_fits(ev, prev_hash if total else ev.prev_hash):
            return schemas.IntegrityResult(
                total_events=db.query(func.count(models.Event.id)).scalar(),
                valid=False,
                broken_at_event_id=ev.id,
                message=f"Chain broken: event #{ev.id} may have been tampered with.",
            )
        total, last_id, prev_hash = total + 1, ev.id, ev.hash
        newest_found = newest_found or ev.hash == newest

    # A chain whose newest links were deleted is still a valid, shorter chain, and the newest events are
    # the ones an intruder wants to remove. Only the separate record of the last hash shows it.
    problem = None
    if newest is None:
        problem = "The record of the newest event is missing." if total else None
    elif not newest_found:
        problem = f"Events recorded after #{last_id} are missing." if total else "All events are missing."
    return schemas.IntegrityResult(
        total_events=total,
        valid=problem is None,
        message=problem or "The entire log chain integrity was verified.",
    )


@router.get("/integrity/verify", response_model=schemas.IntegrityResult)
def verify_integrity(db: Session = Depends(get_db)):
    """Recomputes the hash chain over retained events and reports whether tampering occurred.

    Anchors on the earliest remaining event's stored prev_hash so the chain stays verifiable
    after retention pruning (see maintenance.prune)."""
    result = _check_chain(db)
    if not result.valid:
        # Old events may have been pruned between two pages, which is no tampering: look again.
        db.rollback()
        result = _check_chain(db)
    return result
