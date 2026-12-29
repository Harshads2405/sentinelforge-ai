# SentinelForge AI

Industry-track foundation for the SentinelForge AI reliability platform. The ten-day delivery target is a complete, local-first MVP workflow: detect an incident, collect evidence, propose and test a patch, obtain approval, verify recovery, and retain the audit/replay record.

## Local development

Backend: `cd backend`, create a Python 3.11 virtual environment, install `requirements.txt`, then run `uvicorn app.main:app --reload --port 8000`.

Frontend: `cd frontend`, run `npm install`, then `npm run dev`.

Docker is intentionally deferred during local development. The Compose contract remains in `compose.yaml` for PostgreSQL/pgvector and Valkey.

Ollama is optional for Day 1. Configure `OLLAMA_BASE_URL` and `OLLAMA_MODEL` in `.env` when available.

RAG uses a separate embedding model from the generation model. Configure `OLLAMA_EMBEDDING_MODEL=nomic-embed-text` and install/pull that model before ingesting knowledge documents.

Production execution must set `EXECUTION_BACKEND=container` and use a rootless
Podman/Docker-compatible runtime. Host execution is limited to development and
tests. When `RAG_ASYNC_INGESTION=true`, schedule
`backend/scripts/process_knowledge_jobs.py`; schedule
`backend/scripts/enforce_retention.py` for evidence expiry.
Schedule `backend/scripts/enforce_audit_retention.py` for bounded audit-event
retention according to `AUDIT_RETENTION_DAYS`. Application APIs never expose
an update/delete operation for audit events.

## Acceptance checks

- `GET /health` and `GET /health/live` return service status.
- `GET /health/ready` reports dependency readiness honestly; configured URLs are not treated as live services.
- `GET /api/v1/system/info` returns runtime information.
- The frontend renders the platform foundation dashboard.
- PostgreSQL and Valkey configuration is represented in `compose.yaml`.
- Model availability is reported without failing when Ollama is absent.
- Repository snapshots persist a secret-filtered source index with symbols and dependency metadata.
- Repository code search and dependency graph APIs are project-scoped.

## Delivery rules

- No production feature may depend on in-memory state.
- Authentication, authorization, audit records, and approvals must be persisted and tested before the workflow is called production-ready.
- Docker is optional for the current local coding loop, but PostgreSQL/Valkey are the target runtime dependencies.
