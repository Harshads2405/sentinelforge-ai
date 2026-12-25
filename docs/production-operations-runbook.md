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
