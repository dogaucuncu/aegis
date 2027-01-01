"""Event query endpoints + log integrity verification."""
from typing import List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_
from sqlalchemy.orm import Session

from .. import integrity, models, schemas
from ..database import get_db

router = APIRouter(prefix="/api", tags=["events"])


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


def _cut_off(head: Optional[models.ChainHead], events: List[models.Event]) -> Optional[str]:
    """What is wrong with the end of the log, if anything.

    A chain whose newest links were deleted is still a valid, shorter chain, and the newest events are
    the ones an intruder wants to remove. Only the separate record of the last hash shows it.
    """
    last = head.last_hash if head is not None else None
    if last is None:
        return "The record of the newest event is missing." if events else None
    if any(ev.hash == last for ev in reversed(events)):
        return None
    return f"Events recorded after #{events[-1].id} are missing." if events else "All events are missing."


@router.get("/integrity/verify", response_model=schemas.IntegrityResult)
def verify_integrity(db: Session = Depends(get_db)):
    """Recomputes the hash chain over retained events and reports whether tampering occurred.

    Anchors on the earliest remaining event's stored prev_hash so the chain stays verifiable
    after retention pruning (see maintenance.prune)."""
    # The head first: events that arrive between the two queries come after the one it names.
    head = db.get(models.ChainHead, 1)
    events = db.query(models.Event).order_by(models.Event.id.asc()).all()
    prev_hash = events[0].prev_hash if events else None
    for ev in events:
        if not integrity.hash_fits(ev, prev_hash):
            return schemas.IntegrityResult(
                total_events=len(events),
                valid=False,
                broken_at_event_id=ev.id,
                message=f"Chain broken: event #{ev.id} may have been tampered with.",
            )
        prev_hash = ev.hash
    problem = _cut_off(head, events)
    if problem:
        return schemas.IntegrityResult(total_events=len(events), valid=False, message=problem)
    return schemas.IntegrityResult(
        total_events=len(events),
        valid=True,
        message="The entire log chain integrity was verified.",
    )
