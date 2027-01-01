"""Alert query and status update endpoints."""
import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from .. import models, schemas
from ..auth import require_api_key, who
from ..database import get_db

router = APIRouter(prefix="/api", tags=["alerts"])
audit = logging.getLogger("aegis.audit")


@router.get("/alerts", response_model=List[schemas.AlertOut])
def list_alerts(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    rule: Optional[str] = Query(None, description="rule id or its beginning: vuln- = all scanner findings"),
    q: Optional[str] = Query(None, description="case-insensitive match on title/description"),
    since: Optional[schemas.UtcTime] = None,
    until: Optional[schemas.UtcTime] = None,
    limit: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db),
):
    query = db.query(models.Alert)
    if severity:
        # New alerts have it in lower case, older ones as the sender wrote it.
        query = query.filter(func.lower(models.Alert.severity) == severity.lower())
    if status:
        query = query.filter(models.Alert.status == status)
    if rule:
        query = query.filter(models.Alert.rule_id.startswith(rule, autoescape=True))
    if q:
        like = f"%{q}%"
        query = query.filter(
            or_(models.Alert.title.ilike(like), models.Alert.description.ilike(like))
        )
    if since:
        query = query.filter(models.Alert.created_at >= since)
    if until:
        query = query.filter(models.Alert.created_at <= until)
    return query.order_by(models.Alert.id.desc()).limit(limit).all()


@router.post(
    "/alerts/{alert_id}/status",
    response_model=schemas.AlertOut,
    dependencies=[Depends(require_api_key)],
)
def update_status(
    alert_id: int,
    status: schemas.AlertStatus,
    request: Request,
    db: Session = Depends(get_db),
):
    alert = db.get(models.Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    old = alert.status
    alert.status = status.value
    db.commit()
    db.refresh(alert)
    audit.info(
        "alert_status_change alert_id=%s %s->%s %s", alert_id, old, status.value, who(request)
    )
    return alert


@router.post(
    "/alerts/{alert_id}/triage",
    response_model=schemas.AlertOut,
    dependencies=[Depends(require_api_key)],
)
def update_triage(
    alert_id: int,
    body: schemas.TriageIn,
    request: Request,
    db: Session = Depends(get_db),
):
    alert = db.get(models.Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    fields = body.model_dump(exclude_unset=True)
    for field, value in fields.items():
        setattr(alert, field, value)
    db.commit()
    db.refresh(alert)
    audit.info(
        "alert_triage alert_id=%s fields=%s %s", alert_id, ",".join(fields) or "-", who(request)
    )
    return alert
