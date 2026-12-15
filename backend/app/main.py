from datetime import datetime, timezone
import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from .config import get_settings

settings = get_settings()
app = FastAPI(title="SentinelForge AI API", version="0.1.0")
app.add_middleware(CORSMiddleware, allow_origins=[settings.frontend_origin], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

@app.get("/health", tags=["system"])
def health() -> dict:
    return {"status": "ok", "service": "sentinelforge-api", "timestamp": datetime.now(timezone.utc)}

@app.get("/api/v1/system/info", tags=["system"])
def system_info() -> dict:
    return {"environment": settings.app_env, "api_version": app.version, "model": settings.ollama_model, "dependencies": {"database": "configured", "valkey": "configured", "ollama": "optional"}}

@app.get("/api/v1/model/status", tags=["system"])
async def model_status() -> dict:
    try:
        async with httpx.AsyncClient(timeout=2) as client:
            response = await client.get(f"{settings.ollama_base_url}/api/tags")
            response.raise_for_status()
            models = response.json().get("models", [])
            available = any(model.get("name") == settings.ollama_model for model in models)
            return {"available": available, "configured_model": settings.ollama_model, "models": models}
    except (httpx.HTTPError, ValueError):
        return {"available": False, "configured_model": settings.ollama_model, "reason": "Ollama is unavailable"}
