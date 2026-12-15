# SentinelForge AI

Day 1 foundation for the SentinelForge AI reliability platform.

## Local development

Backend: `cd backend`, create a Python 3.11 virtual environment, install `requirements.txt`, then run `uvicorn app.main:app --reload --port 8000`.

Frontend: `cd frontend`, run `npm install`, then `npm run dev`.

Optional services: run `docker compose up -d postgres valkey` when Docker is installed.

Ollama is optional for Day 1. Configure `OLLAMA_BASE_URL` and `OLLAMA_MODEL` in `.env` when available.

## Acceptance checks

- `GET /health` returns service status.
- `GET /api/v1/system/info` returns runtime information.
- The frontend renders the platform foundation dashboard.
- PostgreSQL and Valkey configuration is represented in `compose.yaml`.
- Model availability is reported without failing when Ollama is absent.
