# SentinelForge implementation status

Last reviewed: 2026-12-16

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

Authentication and Day 2 APIs are functionally verified in local development, but the system is **not yet production-ready**. The next gate is production security hardening and its migration/tests.

## Active production-hardening work

1. Remove the insecure JWT-secret default and require a strong secret in production.
2. Bind access tokens to revocable sessions and enforce token-version checks.
3. Ensure logout and logout-all invalidate applicable access sessions immediately.
4. Enforce secure refresh-cookie settings in production.
5. Add automated tests for secret validation and access-token revocation.
6. Generate/apply the required Alembic migration and rerun the complete test suite.

## Known repository hygiene work

- Keep generated `frontend/.next/`, dependency folders, local cookies, and local environment files out of Git.
- Review unrelated pre-existing edits before committing; do not reset or delete them automatically.

## Not yet implemented from the full blueprint

Evidence investigation, repository intelligence, patch generation, approval workflows, sandbox execution, recovery/replay, evaluation agents, and production deployment/observability remain later phases.

## Release rule

Do not label the project production-ready until the hardening tests, migration, PostgreSQL verification, and deployment configuration have all passed in the target environment.
