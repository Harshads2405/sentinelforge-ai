"""Process durable RAG ingestion jobs.

Run this script from a worker/scheduler, for example:
    python scripts/process_knowledge_jobs.py --limit 10

Jobs are claimed with PostgreSQL row locks and can be safely run by multiple
workers. The source record remains durable when Ollama is unavailable.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import select

from app.config import get_settings
from app.db import SessionLocal
from app.models import AuditEvent, KnowledgeIngestionJob, Organization, Project
from app.rag_service import EmbeddingProviderError, ingest_knowledge_source


def _claim_job() -> str | None:
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        job = db.scalar(
            select(KnowledgeIngestionJob)
            .where(
                KnowledgeIngestionJob.status.in_(["queued", "failed"]),
                KnowledgeIngestionJob.next_attempt_at <= now,
            )
            .order_by(KnowledgeIngestionJob.next_attempt_at.asc(), KnowledgeIngestionJob.created_at.asc())
            .with_for_update(skip_locked=True)
        )
        if not job:
            return None
        job.status = "processing"
        job.attempts += 1
        job.locked_at = now
        db.commit()
        return str(job.id)


def _process_job(job_id: str) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        job = db.get(KnowledgeIngestionJob, job_id)
        if not job:
            return "missing"
        project = db.get(Project, job.project_id)
        organization = db.get(Organization, project.organization_id) if project else None
        try:
            document, chunk_count, deduplicated = ingest_knowledge_source(
                db,
                project_id=job.project_id,
                source_type=job.source_type,
                source_reference=job.source_reference,
                content=job.content,
                title=job.title,
                metadata=job.document_metadata,
                created_by_user_id=job.created_by_user_id,
                repository_snapshot_id=job.repository_snapshot_id,
                settings=settings,
            )
            job.status = "completed"
            job.completed_at = now
            job.locked_at = None
            job.last_error = None
            if organization:
                db.add(
                    AuditEvent(
                        actor_user_id=job.created_by_user_id,
                        organization_id=organization.id,
                        project_id=job.project_id,
                        action="knowledge.auto_ingested",
                        outcome="success",
                        target_type="knowledge_ingestion_job",
                        target_id=str(job.id),
                        details={"document_id": str(document.id), "chunk_count": chunk_count, "deduplicated": deduplicated, "attempts": job.attempts},
                    )
                )
            db.commit()
            return "completed"
        except (EmbeddingProviderError, ValueError) as error:
            terminal = job.attempts >= settings.rag_job_max_attempts
            job.status = "failed" if terminal else "queued"
            job.locked_at = None
            job.last_error = f"{type(error).__name__}: {error}"[:1000]
            job.next_attempt_at = now + timedelta(seconds=settings.rag_job_retry_backoff_seconds * (2 ** min(job.attempts - 1, 6)))
            if organization:
                db.add(
                    AuditEvent(
                        actor_user_id=job.created_by_user_id,
                        organization_id=organization.id,
                        project_id=job.project_id,
                        action="knowledge.auto_ingestion_failed" if terminal else "knowledge.auto_ingestion_retry_scheduled",
                        outcome="failure" if terminal else "retrying",
                        target_type="knowledge_ingestion_job",
                        target_id=str(job.id),
                        details={"reason": type(error).__name__, "attempts": job.attempts, "terminal": terminal},
                    )
                )
            db.commit()
            return "failed" if terminal else "retrying"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args()
    if args.limit < 1 or args.limit > 1000:
        raise SystemExit("--limit must be between 1 and 1000")
    results = []
    for _ in range(args.limit):
        job_id = _claim_job()
        if not job_id:
            break
        results.append(_process_job(job_id))
    print({"processed": len(results), "results": results})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
