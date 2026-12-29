# SentinelForge implementation status

Last reviewed: 2026-12-25

## Scope

SentinelForge is being built as an industry-track operational control plane, not a prototype. Docker is intentionally deferred; PostgreSQL-backed behavior is the current source of truth.

## Completed and verified

- FastAPI backend and Next.js dashboard foundation.
- PostgreSQL models and Alembic migrations for organizations, users, projects, memberships, sessions, audit events, services, telemetry, incidents, and incident events.
- Password hashing, registration, login, expiring access tokens, refresh-token rotation, reuse detection, logout, logout-all, lockout, and login rate-limit hooks.
- Organization/project RBAC with Admin, Developer, Reviewer, and Viewer roles.
- Project, member, telemetry, incident, deduplication, and incident-status APIs.
- Audit persistence for authentication, authorization, project, telemetry, incident, and membership actions.
- Frontend login, refresh-cookie session, projects, telemetry demo, and incident dashboard.
- Automated test result before production hardening: `8 passed, 3 warnings`.
- Manual verification: login/me, project creation, telemetry ingestion, incident creation, duplicate event rejection, and incident status update.

## Current verification status

Authentication, investigation, repository, remediation, recovery, and RAG APIs are implemented as PostgreSQL-backed vertical slices. The system is **not yet production-ready** until the external staging gates below are completed.

## Latest implementation updates

- Database timeline pagination now runs as a server-side PostgreSQL union with deterministic ordering and audit-event inclusion.
- Evidence expiry is enforceable through the bounded retention worker in `backend/scripts/enforce_retention.py`.
- Audit retention is enforceable through the bounded maintenance worker in `backend/scripts/enforce_audit_retention.py`; audit events have no application update/delete API.
- Repository snapshots persist a project-scoped source index with content hashes, symbols, dependencies, and secret-file exclusion.
- Repository file listing, lexical code search, and dependency-graph APIs are available to authorized project members.
- RAG automatic ingestion can use a durable PostgreSQL job/outbox path with bounded retries through `backend/scripts/process_knowledge_jobs.py`.
- Production remediation execution is fail-closed unless `EXECUTION_BACKEND=container`; the container profile disables network access, drops capabilities, applies resource limits, and mounts only the temporary workspace.
- CI now includes a real Valkey service for rate-limit integration coverage.

## Active external-validation work

1. Apply the latest migration and run the full PostgreSQL + Valkey suite in CI.
2. Run the container execution profile in a rootless staging runtime.
3. Connect staging email, OIDC, secret manager, Prometheus, OpenTelemetry, Ollama, and browser E2E services.
4. Perform a real backup/restore and rollback drill with recorded RPO/RTO results.
5. Run the labeled RAG/replay benchmark and retain its report as a release artifact.

## Known repository hygiene work

- Keep generated `frontend/.next/`, dependency folders, local cookies, and local environment files out of Git.
- Review unrelated pre-existing edits before committing; do not reset or delete them automatically.

## Not yet implemented from the full blueprint

The current code includes the core investigation, repository, approval, recovery/replay, RAG, and observability vertical slices. Full blueprint modules such as EvalMind benchmark datasets, PredictMind anomaly/risk analysis, BusinessMind impact analysis, MCP/LangGraph workers, and the 36-variant replay lab remain outside the completed nine-day slice.

## Release rule

Do not label the project production-ready until the hardening tests, migration, PostgreSQL verification, and deployment configuration have all passed in the target environment.
