"""Process durable PostgreSQL-backed incident analysis jobs.

Run from a worker or scheduler:
    python scripts/process_analysis_jobs.py --limit 1

Jobs are claimed with PostgreSQL row locks so multiple workers can safely run
against the same queue. The API only creates the queued AnalysisRun; this
worker performs retrieval and the Ollama generation.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import select

from app.analysis_service import build_incident_context, generate_incident_analysis
from app.config import get_settings
from app.db import SessionLocal
from app.models import AnalysisRun, AuditEvent, Incident, Project
from app.rag_service import EmbeddingProviderError, search_knowledge_chunks


def _recover_stale_jobs(db, settings, now: datetime) -> None:
    stale_before = now - timedelta(seconds=settings.analysis_job_stale_timeout_seconds)
    stale_runs = db.scalars(
        select(AnalysisRun)
        .where(AnalysisRun.status == "running", AnalysisRun.locked_at.is_not(None), AnalysisRun.locked_at < stale_before)
        .with_for_update(skip_locked=True)
    ).all()
    for run in stale_runs:
        if run.attempts >= settings.analysis_job_max_attempts:
            run.status = "failed"
            run.error_message = "Analysis worker lease expired after maximum attempts"
            run.completed_at = now
        else:
            run.status = "queued"
            run.next_attempt_at = now
            run.locked_at = None
    if stale_runs:
        db.commit()


def _claim_job(settings) -> str | None:
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        _recover_stale_jobs(db, settings, now)
        run = db.scalar(
            select(AnalysisRun)
            .where(AnalysisRun.status.in_(["queued", "failed"]), AnalysisRun.next_attempt_at <= now)
            .order_by(AnalysisRun.created_at.asc())
            .with_for_update(skip_locked=True)
        )
        if not run:
            return None
        run.status = "running"
        run.started_at = now
        run.locked_at = now
        run.attempts += 1
        db.commit()
        return str(run.id)


def _audit(db, run: AnalysisRun, project: Project, action: str, outcome: str, details: dict) -> None:
    db.add(
        AuditEvent(
            actor_user_id=run.requested_by_user_id,
            organization_id=project.organization_id,
            project_id=project.id,
            action=action,
            outcome=outcome,
            request_id=f"analysis-run:{run.id}",
            target_type="analysis_run",
            target_id=str(run.id),
            details=details,
        )
    )


def process_analysis_run(run_id: str) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        run = db.get(AnalysisRun, run_id)
        if not run:
            return "missing"
        incident = db.get(Incident, run.incident_id)
        project = db.get(Project, run.project_id)
        if not incident or not project:
            run.status = "failed"
            run.error_message = "Analysis target no longer exists"
            run.completed_at = now
            db.commit()
            return "failed"
        try:
            context = run.input_context or build_incident_context(db, incident)
            rag_results = []
            rag_status = "disabled"
            if settings.rag_enabled:
                rag_query = f"{incident.title} severity {incident.severity} fingerprint {incident.fingerprint}"
                try:
                    rag_results = search_knowledge_chunks(db, project.id, rag_query, settings.rag_top_k, settings)
                    rag_status = "retrieved"
                except EmbeddingProviderError:
                    rag_status = "unavailable_fallback"
            context["retrieved_knowledge"] = rag_results
            run.input_hash = hashlib.sha256(json.dumps(context, sort_keys=True, default=str).encode()).hexdigest()
            run.input_context = context
            run.context_metadata = {
                **(run.context_metadata or {}),
                "evidence_count": len(context.get("evidence", [])),
                "timeline_count": len(context.get("timeline", [])),
                "knowledge_count": len(rag_results),
                "rag_status": rag_status,
                "has_repository_snapshot": bool(context.get("repository", {}).get("snapshot_id")),
            }
            run.result = generate_incident_analysis(context)
            run.status = "completed"
            run.error_message = None
            run.locked_at = None
            run.completed_at = now
            _audit(db, run, project, "remediation.analysis.completed", "success", {"input_hash": run.input_hash, "rag_status": rag_status, "knowledge_count": len(rag_results)})
            db.commit()
            return "completed"
        except Exception as error:
            terminal = run.attempts >= settings.analysis_job_max_attempts
            run.status = "failed" if terminal else "queued"
            run.error_message = f"{type(error).__name__}: analysis provider failed"
            run.locked_at = None
            run.next_attempt_at = now + timedelta(seconds=settings.analysis_job_retry_backoff_seconds * (2 ** min(run.attempts - 1, 6)))
            if terminal:
                run.completed_at = now
            _audit(
                db,
                run,
                project,
                "remediation.analysis.failed" if terminal else "remediation.analysis.retry_scheduled",
                "failure" if terminal else "retrying",
                {"reason": type(error).__name__, "attempts": run.attempts, "terminal": terminal},
            )
            db.commit()
            return "failed" if terminal else "retrying"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args()
    if args.limit < 1 or args.limit > 1000:
        raise SystemExit("--limit must be between 1 and 1000")
    settings = get_settings()
    results = []
    for _ in range(args.limit):
        run_id = _claim_job(settings)
        if not run_id:
            break
        results.append(process_analysis_run(run_id))
    print({"processed": len(results), "results": results})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
