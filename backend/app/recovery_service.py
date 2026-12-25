from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import AnalysisRun, EvidenceItem, Incident, IncidentEvent, InvestigationNote, RecoveryRun, RemediationExecution, RemediationProposal, TimelineEntry


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def build_replay_snapshot(db: Session, incident: Incident) -> dict:
    events = db.scalars(select(IncidentEvent).where(IncidentEvent.incident_id == incident.id).order_by(IncidentEvent.created_at.asc())).all()
    evidence = db.scalars(select(EvidenceItem).where(EvidenceItem.incident_id == incident.id).order_by(EvidenceItem.occurred_at.asc())).all()
    timeline = db.scalars(select(TimelineEntry).where(TimelineEntry.incident_id == incident.id).order_by(TimelineEntry.occurred_at.asc())).all()
    notes = db.scalars(select(InvestigationNote).where(InvestigationNote.incident_id == incident.id).order_by(InvestigationNote.created_at.asc())).all()
    analyses = db.scalars(select(AnalysisRun).where(AnalysisRun.incident_id == incident.id).order_by(AnalysisRun.created_at.asc())).all()
    proposals = db.scalars(select(RemediationProposal).where(RemediationProposal.incident_id == incident.id).order_by(RemediationProposal.created_at.asc())).all()
    executions = db.scalars(select(RemediationExecution).where(RemediationExecution.incident_id == incident.id).order_by(RemediationExecution.created_at.asc())).all()
    recoveries = db.scalars(select(RecoveryRun).where(RecoveryRun.incident_id == incident.id).order_by(RecoveryRun.created_at.asc())).all()
    return {
        "incident": {"id": str(incident.id), "title": incident.title, "severity": incident.severity, "status": incident.status, "fingerprint": incident.fingerprint, "first_seen_at": incident.first_seen_at.isoformat(), "last_seen_at": incident.last_seen_at.isoformat()},
        "incident_events": [{"id": str(item.id), "event_type": item.event_type, "details": item.details, "created_at": item.created_at.isoformat()} for item in events],
        "evidence": [{"id": str(item.id), "source_type": item.source_type, "source_reference": item.source_reference, "content_hash": item.content_hash, "occurred_at": item.occurred_at.isoformat()} for item in evidence],
        "timeline": [{"id": str(item.id), "event_type": item.event_type, "source": item.source, "source_id": item.source_id, "occurred_at": item.occurred_at.isoformat()} for item in timeline],
        "notes": [{"id": str(item.id), "version": item.version, "created_at": item.created_at.isoformat()} for item in notes],
        "analysis_runs": [{"id": str(item.id), "status": item.status, "input_hash": item.input_hash, "created_at": item.created_at.isoformat()} for item in analyses],
        "proposals": [{"id": str(item.id), "status": item.status, "patch_digest": item.patch_digest, "base_commit_sha": item.base_commit_sha, "created_at": item.created_at.isoformat()} for item in proposals],
        "executions": [{"id": str(item.id), "status": item.status, "exit_code": item.exit_code, "created_at": item.created_at.isoformat()} for item in executions],
        "recovery_runs": [{"id": str(item.id), "status": item.status, "created_at": item.created_at.isoformat()} for item in recoveries],
    }


def verify_validation_execution(execution: RemediationExecution | None) -> tuple[str, dict, str | None]:
    if not execution:
        return "failed", {"expected": {"status": "passed"}, "observed": None}, "Validation execution was not found"
    observed = {"status": execution.status, "exit_code": execution.exit_code}
    if execution.status == "passed" and execution.exit_code == 0:
        return "passed", {"expected": {"status": "passed", "exit_code": 0}, "observed": observed}, None
    return "failed", {"expected": {"status": "passed", "exit_code": 0}, "observed": observed}, "Validation execution did not pass"
