"""Apply the configured audit retention policy in bounded batches.

Audit events are append-only through the application API. This maintenance job
is the only supported deletion path and should run under a dedicated database
maintenance role on a schedule. It deletes only events older than the policy
cutoff and never deletes current records.

Run:
    python scripts/enforce_audit_retention.py --limit 5000
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import delete, select

from app.config import get_settings
from app.db import SessionLocal
from app.models import AuditEvent


def enforce_audit_retention(*, batch_size: int = 5000, now: datetime | None = None) -> int:
    if batch_size < 1 or batch_size > 50_000:
        raise ValueError("batch_size must be between 1 and 50000")
    settings = get_settings()
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=settings.audit_retention_days)
    with SessionLocal() as db:
        ids = db.scalars(
            select(AuditEvent.id)
            .where(AuditEvent.created_at < cutoff)
            .order_by(AuditEvent.created_at.asc())
            .limit(batch_size)
        ).all()
        if not ids:
            return 0
        deleted = db.execute(delete(AuditEvent).where(AuditEvent.id.in_(ids))).rowcount or 0
        db.commit()
        return int(deleted)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=5000)
    args = parser.parse_args()
    print({"deleted": enforce_audit_retention(batch_size=args.limit)})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
