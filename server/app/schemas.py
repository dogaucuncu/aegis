"""Pydantic schemas (request/response contracts)."""
from datetime import datetime
from enum import Enum
from typing import Annotated, Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

# Limits of the columns in models.py. PostgreSQL enforces them and cannot store NUL, so a value
# that does not fit has to be refused here (422); otherwise it is an HTTP 500 at INSERT time.
_NO_NUL = r"^[^\x00]*$"
AgentId = Annotated[str, Field(max_length=128, pattern=_NO_NUL)]
EventType = Annotated[str, Field(max_length=64, pattern=_NO_NUL)]


class AlertStatus(str, Enum):
    """Allowed alert lifecycle states (SOC triage workflow)."""

    open = "open"
    acknowledged = "acknowledged"
    resolved = "resolved"
    closed = "closed"


class EventIn(BaseModel):
    agent_id: AgentId
    event_type: EventType
    timestamp: Optional[datetime] = None
    data: Dict[str, Any] = {}


class EventBatch(BaseModel):
    events: List[EventIn]


class EventOut(BaseModel):
    id: int
    agent_id: str
    event_type: str
    timestamp: datetime
    data: Dict[str, Any]
    prev_hash: Optional[str] = None
    hash: Optional[str] = None
    signed: bool = False

    model_config = ConfigDict(from_attributes=True)


class AlertOut(BaseModel):
    id: int
    created_at: datetime
    rule_id: str
    severity: str
    title: str
    description: str
    agent_id: Optional[str] = None
    event_id: Optional[int] = None
    status: str
    count: int = 1
    last_seen: Optional[datetime] = None
    assignee: Optional[str] = None
    note: Optional[str] = None
    tags: Optional[str] = None
    tactic: Optional[str] = None
    technique: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class TriageIn(BaseModel):
    """Partial triage update; only provided fields are changed."""

    assignee: Optional[str] = Field(None, max_length=128, pattern=_NO_NUL)
    note: Optional[str] = Field(None, pattern=_NO_NUL)
    tags: Optional[str] = Field(None, max_length=256, pattern=_NO_NUL)


class AgentOut(BaseModel):
    agent_id: str
    first_seen: datetime
    last_seen: datetime
    version: Optional[str] = None
    event_count: int = 0

    model_config = ConfigDict(from_attributes=True)


class IngestResult(BaseModel):
    ingested: int
    alerts_created: int


class IntegrityResult(BaseModel):
    total_events: int
    valid: bool
    broken_at_event_id: Optional[int] = None
    message: str


class SecureEnvelope(BaseModel):
    """Secure ingestion envelope: an AES-GCM encrypted batch of events.

    Decrypted content: {"events": [{agent_id, event_type, timestamp, data, signature}, ...]}
    The signatures are inside the encrypted content (confidential in transit too).

    version 1 (default): static-static ECDH (the long-lived agent+server X25519 keys).
    version 2: ephemeral-static ECDH (Perfect Forward Secrecy) — `epk` carries the agent's
               per-message ephemeral X25519 public key (base64 raw bytes).
    """

    agent_id: str
    nonce: str
    ciphertext: str
    version: int = 1
    epk: Optional[str] = None


class SignatureAudit(BaseModel):
    total_signed: int
    valid: int
    invalid: int
    invalid_event_ids: List[int]
    message: str
