# Vercel deployment

Vercel is the frontend deployment target. The FastAPI API, PostgreSQL, Valkey,
Ollama, repository worker, retention workers, and isolated execution runtime
must remain on a backend platform or private infrastructure that supports
long-running services and private networking.

## Frontend

1. Push the repository to GitHub.
2. In Vercel, import `Harshads2405/sentinelforge-ai` and set **Root Directory**
   to `frontend`.
3. Set `NEXT_PUBLIC_API_URL` to the public API URL ending in `/api/v1`.
4. Configure the API's `FRONTEND_ORIGIN` to the exact HTTPS Vercel domain.
5. Deploy and verify `/`, sign-in, refresh, sign-out, project loading, and the
   incident investigation flow.

## API deployment gate

Do not point the Vercel frontend at a local API. Before switching the public
frontend to production, the API platform must provide PostgreSQL, Valkey,
HTTPS, the configured email/OIDC providers, a secret manager, and a rootless
container runtime for remediation validation. Set `APP_ENV=production`,
`EXECUTION_BACKEND=container`, and `RAG_ASYNC_INGESTION=true` when RAG is
enabled. Apply migrations before accepting traffic:

```powershell
cd backend
alembic upgrade head
alembic check
```

Then run the deployment probe against the public API:

```powershell
pwsh .\ops\validate_deployment.ps1 -ApiBaseUrl https://api.example.com
```

The deployment is not considered complete until the API readiness check,
backup/restore drill, Valkey integration, email/OIDC checks, and browser
acceptance test have been recorded in `docs/release-checklist.md`.
