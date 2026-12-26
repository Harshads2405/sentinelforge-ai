from __future__ import annotations

import hashlib
import re

import httpx

from .analysis_service import redact
from .config import Settings, get_settings


class EmbeddingProviderError(RuntimeError):
    pass


def content_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def split_document(value: str, chunk_size: int | None = None, overlap: int | None = None) -> list[str]:
    settings = get_settings()
    size = chunk_size or settings.rag_chunk_size
    overlap = settings.rag_chunk_overlap if overlap is None else overlap
    cleaned = redact(value).strip()
    if not cleaned:
        return []
    chunks: list[str] = []
    start = 0
    while start < len(cleaned):
        end = min(start + size, len(cleaned))
        if end < len(cleaned):
            boundary = cleaned.rfind("\n\n", start + size // 2, end)
            if boundary > start:
                end = boundary
        chunk = cleaned[start:end].strip()
        if chunk:
            chunks.append(chunk)
        if end >= len(cleaned):
            break
        next_start = end - overlap
        start = max(next_start, start + 1)
    return chunks


def embed_text(value: str, settings: Settings | None = None) -> list[float]:
    settings = settings or get_settings()
    try:
        response = httpx.post(
            f"{settings.ollama_base_url.rstrip('/')}/api/embeddings",
            json={"model": settings.ollama_embedding_model, "prompt": value},
            timeout=30,
        )
        response.raise_for_status()
        payload = response.json()
        embedding = payload.get("embedding")
        if embedding is None and isinstance(payload.get("embeddings"), list) and payload["embeddings"]:
            embedding = payload["embeddings"][0]
        if not isinstance(embedding, list) or len(embedding) != settings.rag_embedding_dimensions or not all(isinstance(item, (int, float)) for item in embedding):
            raise ValueError("embedding provider returned an invalid vector")
        return [float(item) for item in embedding]
    except (httpx.HTTPError, ValueError, TypeError) as error:
        raise EmbeddingProviderError(type(error).__name__) from error
