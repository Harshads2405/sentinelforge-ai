# SentinelForge disaster recovery runbook

## Recovery objectives

Set service-specific RPO/RTO values before production launch. The database backup schedule, retention, and restore destination must be documented in the deployment environment.

## Backup

Run the approved backup script from a trusted operations host:

```powershell
.\ops\backup_postgres.ps1 -DatabaseUrl $env:DATABASE_URL -OutputDirectory .\backups
```

Store the resulting compressed dump in encrypted, access-controlled storage. Never commit dumps or credentials to Git.

## Restore drill

1. Provision an isolated PostgreSQL instance; do not restore over production first.
2. Restore with `ops/restore_postgres.ps1`.
3. Run `alembic current` and `alembic upgrade head`.
4. Verify required tables and foreign keys.
5. Run the complete backend test suite against the restored database.
6. Record backup identifier, schema revision, checksums, start/end times, and test result.

## Deployment validation

- Confirm `JWT_SECRET` and database credentials come from the deployment secret manager.
- Confirm HTTPS and secure cookies.
- Confirm `/health/live`, `/health/ready`, and `/metrics`.
- Confirm the migration head is applied before traffic is enabled.
- Confirm backups, restore drill date, retention, and alerting are current.

## Incident procedure

Freeze writes if corruption is suspected, preserve audit/log evidence, identify the last known-good backup, restore into an isolated instance, validate migrations and tests, then perform a controlled cutover with an approval record.
