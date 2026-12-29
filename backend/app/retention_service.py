from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import EvidenceItem


def enforce_evidence_retention(db: Session, *, now: datetime | None = None, batch_size: int = 1000) -> int:
    """Expire evidence in bounded batches without exposing expired content.

    Evidence is retained as a tombstone with its original hash so audit and
    integrity references remain useful. API queries already exclude expired
    rows; this operation removes the stored payload and marks the retention
    state for scheduled operational enforcement.
    """
    if batch_size < 1 or batch_size > 10_000:
        raise ValueError("batch_size must be between 1 and 10000")
    current = now or datetime.now(timezone.utc)
    items = db.scalars(
        select(EvidenceItem)
        .where(EvidenceItem.retention_state == "active", EvidenceItem.expires_at.is_not(None), EvidenceItem.expires_at <= current)
        .order_by(EvidenceItem.expires_at.asc())
        .limit(batch_size)
        .with_for_update(skip_locked=True)
    ).all()
    for item in items:
        item.content = {"retention_state": "expired", "content_hash": item.content_hash}
        item.retention_state = "expired"
    if items:
        db.commit()
    return len(items)
