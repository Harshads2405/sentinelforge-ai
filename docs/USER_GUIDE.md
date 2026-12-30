# SentinelForge operator guide

SentinelForge is an audited incident-response control plane. Use the workflow below for a normal investigation.

## Open the hosted workspace

Open the Vercel URL supplied for the deployment. The free Render API may take up to a minute to wake after inactivity.

## First-time setup

1. Select **Create account**.
2. Enter a company email, a password of at least 12 characters, and an organization name.
3. Select **Create secure workspace**.
4. For an existing account, use **Sign in** instead.

## Standard incident workflow

1. **Choose a project** — select an existing project or create one.
2. **Create an incident** — select **Create demo incident** for a safe smoke test, or ingest telemetry from a service/API key.
3. **Investigate** — select an incident and click **Investigate**. This loads the timeline, evidence, notes, and remediation controls for that incident.
4. **Add evidence** — provide a source type, source reference, and a concise evidence summary. Use references such as a runbook, log query, metric, or repository path.
5. **Add a note** — record the conclusion or next action. Assign the incident to a valid project member when required.
6. **Create a remediation plan** — describe the proposed change, risk, test strategy, and rollback strategy.
7. **Review and approve** — submit the proposal for review. A permitted reviewer/admin must approve it; self-approval is rejected by policy.
8. **Analyze with AI** — select **Analyze selected incident**. The request is queued durably in PostgreSQL; the UI polls the analysis run while the worker performs project-scoped retrieval and Ollama generation.
9. **Validate** — run the selected validation profile only after approval. Review the command, exit code, and redacted output.
10. **Recover** — verify recovery, run the read-only replay, accept the evaluation, and finalize the incident.

## Repository intelligence

Connect a public repository from the **Repository intelligence** panel and select **Sync**. A successful sync displays a status and commit SHA. Private repositories require a configured credential reference; do not paste raw credentials into the UI.

## What each navigation item means

- **Overview** — system summary and the guided workflow.
- **How to use** — this quick-start guide.
- **Projects** — workspace selection and demo incident creation.
- **Incidents** — active operational signals and status changes.
- **Investigation** — evidence, notes, timeline, remediation, and recovery.
- **API Docs** — the FastAPI OpenAPI documentation.

## Hosted free-tier limitations

- The Render API can sleep and has a cold-start delay.
- The free PostgreSQL instance is temporary and requires an upgrade before its expiry date.
- Free Valkey has no persistence guarantee.
- Ollama is not hosted in the free deployment. AI analysis requires the local Ollama setup or a configured hosted model provider.
- For local AI analysis, keep `process_analysis_jobs.py` running after enabling `RAG_ENABLED=true`; otherwise runs remain safely queued.

## Smoke-test checklist

- Register or sign in.
- Create/select a project.
- Create one demo incident.
- Investigate it.
- Add evidence and a note.
- Create a remediation plan.
- Confirm status and timeline updates.
- Sign out and sign in again.
