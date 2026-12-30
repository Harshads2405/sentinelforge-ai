# RAG deployment runbook

SentinelForge RAG has three separate runtime responsibilities:

1. The FastAPI service accepts incidents and queues durable jobs in PostgreSQL.
2. The knowledge worker embeds queued source material.
3. The analysis worker retrieves project-scoped knowledge and calls Ollama.

Vercel hosts only the frontend. It cannot run either worker, and an Ollama
process on a developer laptop (`127.0.0.1:11434`) is not reachable by a hosted
API or worker. Production must use a model endpoint reachable from the backend
network, with the same `OLLAMA_BASE_URL`, generation model, and embedding model
available to the API and both workers.

## Required production settings

```text
APP_ENV=production
RAG_ENABLED=true
RAG_ASYNC_INGESTION=true
OLLAMA_BASE_URL=https://<reachable-ollama-service>
OLLAMA_MODEL=qwen2.5-coder:7b
OLLAMA_EMBEDDING_MODEL=nomic-embed-text
EXECUTION_BACKEND=container
```

The application rejects production RAG configured with `localhost`,
`127.0.0.1`, or `::1` so a deployment cannot appear healthy while all AI jobs
fail to reach the model service.

## Worker processes

Run the API and workers as separate long-running services or scheduled jobs
with the same `DATABASE_URL`, `JWT_SECRET`, RAG settings, and model endpoint:

```powershell
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
python scripts/process_knowledge_jobs.py --limit 50
python scripts/process_analysis_jobs.py --limit 10
```

Workers are safe to scale horizontally because PostgreSQL row locks claim each
job once. The analysis worker has bounded retries and stale-lease recovery;
monitor queued, retrying, and terminally failed jobs in the database and logs.

## Acceptance flow

1. Apply migrations with `alembic upgrade head` and verify `alembic check`.
2. Confirm `/health/ready` reports the database and model provider as ready.
3. Create or ingest a knowledge source and confirm the knowledge worker marks it
   `embedded`.
4. Create an incident and select **Analyze selected incident** in the UI.
5. Confirm the analysis run reaches `completed`, `context_metadata.rag_status`
   is `retrieved`, and the UI displays the retrieved source count and citation
   IDs.
6. Verify `remediation.analysis.queued` and
   `remediation.analysis.completed` audit events.

For local development, keep using Ollama at `http://127.0.0.1:11434` and run
the two worker commands manually. Do not use that endpoint in production.
