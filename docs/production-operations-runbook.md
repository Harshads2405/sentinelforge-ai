# SentinelForge production operations runbook

## PostgreSQL backup

Run from the repository root with a database URL supplied securely through the shell or secret manager:

```powershell
pwsh .\ops\backup_postgres.ps1 `
  -DatabaseUrl $env:DATABASE_URL `
  -OutputDirectory .\backups
```

The script creates a PostgreSQL custom-format archive, validates it with `pg_restore --list`, and writes a SHA-256 JSON manifest beside the archive. Store both files in protected backup storage.

## PostgreSQL restore

Restore only into an isolated, explicitly selected target database. The command requires an explicit confirmation switch:

```powershell
pwsh .\ops\restore_postgres.ps1 `
  -DatabaseUrl $env:RECOVERY_DATABASE_URL `
  -BackupFile .\backups\sentinelforge-YYYYMMDD-HHMMSS.dump `
  -ConfirmRestore
```

The restore script verifies the manifest when present, restores with `pg_restore --exit-on-error`, upgrades migrations to head, and confirms the resulting Alembic state.

## Deployment validation

After deployment, verify:

```powershell
Invoke-RestMethod http://localhost:8000/health/live
Invoke-RestMethod http://localhost:8000/health/ready
Invoke-RestMethod http://localhost:8000/metrics
Invoke-RestMethod http://localhost:8000/openapi.json
```

The deployment is not accepted if readiness is degraded, migrations are not at head, or the metrics endpoint is unavailable.

## Durable workers

When `RAG_ASYNC_INGESTION=true`, run one or more workers against the same
PostgreSQL database:

```powershell
python .\backend\scripts\process_knowledge_jobs.py --limit 50
```

When the AI analysis queue is enabled, run one or more analysis workers against
the same PostgreSQL database as well:

```powershell
python .\backend\scripts\process_analysis_jobs.py --limit 10
```

The analysis API returns `202 Accepted` with a queued analysis ID. The worker
claims queued runs with PostgreSQL row locks, performs project-scoped retrieval
and Ollama generation, then persists `completed` or `failed` status and an
audit event. Monitor queued/running/failed analysis runs and keep this worker
under the same scheduler and restart policy as the ingestion worker.

Schedule the worker with the deployment scheduler and monitor queued, retrying,
and terminally failed jobs. It uses PostgreSQL row locks so multiple workers
can run without claiming the same job.

Analysis jobs use bounded retries and a stale-worker lease timeout. A crashed
worker is reclaimed after `ANALYSIS_JOB_STALE_TIMEOUT_SECONDS`; jobs stop after
`ANALYSIS_JOB_MAX_ATTEMPTS` and remain auditable as terminal failures.

Run evidence retention as a separate scheduled operation:

```powershell
python .\backend\scripts\enforce_retention.py --batch-size 1000
```

Run audit retention separately. The application exposes no audit update/delete
API; this bounded maintenance task is the only supported deletion path for
records older than `AUDIT_RETENTION_DAYS`.

```powershell
python .\backend\scripts\enforce_audit_retention.py --limit 5000
```
