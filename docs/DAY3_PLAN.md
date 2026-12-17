# SentinelForge — Day 3 plan

## Theme

Evidence-driven incident investigation. Day 3 turns the Day 2 telemetry and incident foundation into a reliable investigation workflow with persisted evidence, deterministic timelines, and auditable investigation state.

## Objectives

1. Persist investigation evidence in PostgreSQL.
2. Build a normalized incident timeline from telemetry and incident events.
3. Add evidence integrity, retention, and access controls.
4. Provide APIs and dashboard views for investigators.
5. Keep every investigation action auditable and replayable.

## Database work

Add migrations and indexes for:

- `evidence_items`: project, incident, source type, source reference, content metadata, collected time, hash, retention state.
- `incident_timeline_entries`: incident, event type, source, occurred time, correlation ID, payload summary, evidence reference.
- `investigation_notes`: incident, author, body, version, timestamps.
- `investigation_assignments`: incident, assignee, status, timestamps.

Requirements:

- UUID primary keys and foreign keys.
- Project isolation on every record.
- SHA-256 content hashes for evidence integrity.
- Indexes for incident/time, project/time, correlation ID, and source reference.
- No raw credentials, access tokens, or passwords in evidence.

## API work

Implement:

```text
GET  /api/v1/incidents/{incident_id}/timeline
GET  /api/v1/incidents/{incident_id}/evidence
POST /api/v1/incidents/{incident_id}/evidence
POST /api/v1/incidents/{incident_id}/notes
GET  /api/v1/incidents/{incident_id}/notes
PATCH /api/v1/incidents/{incident_id}/assignment
```

Enforce:

- Viewer: read-only incident timeline/evidence.
- Reviewer: read and add investigation notes.
- Developer: operational investigation updates.
- Admin: full access and assignment management.
- Every access denial produces an audit event.

## Investigation behavior

- Build timeline entries from telemetry, incident events, status changes, and audit records.
- Preserve source timestamps and ingestion timestamps separately.
- Use correlation IDs to group related signals.
- Deduplicate identical evidence by content hash and source reference.
- Return stable pagination and deterministic ordering.
- Redact known secret patterns before persistence.

## Frontend work

- Incident timeline panel.
- Evidence list with source, timestamp, hash, and correlation ID.
- Investigation notes with author and timestamp.
- Assignment/status controls based on RBAC.
- Loading, empty, authorization, and API-error states.

## Verification gates

- Migration applies cleanly to an empty PostgreSQL database.
- Migration applies cleanly to the current Day 2 schema.
- Cross-project evidence access is denied.
- Duplicate evidence is handled deterministically.
- Secret-redaction tests pass.
- Timeline ordering and pagination tests pass.
- Audit records exist for evidence creation, note creation, assignment changes, and authorization failures.
- Full backend suite, frontend type-check, Bandit, pip-audit, and GitHub Actions CI pass.

## Day 3 exit criteria

Day 3 is complete only when the evidence/timeline workflow is PostgreSQL-backed, RBAC-protected, audited, covered by automated tests, visible in the dashboard, and verified by green CI. No AI-generated remediation or command execution is included in Day 3; those require the later approval and sandbox phases.
