from __future__ import annotations

import hashlib
import re

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from .analysis_service import redact
from .config import Settings, get_settings
from .models import KnowledgeChunk, KnowledgeDocument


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


def search_knowledge_chunks(db: Session, project_id, query: str, top_k: int, settings: Settings | None = None) -> list[dict]:
    settings = settings or get_settings()
    query_embedding = embed_text(redact(query), settings)
    distance = KnowledgeChunk.embedding.cosine_distance(query_embedding).label("distance")
    rows = db.execute(
        select(KnowledgeChunk, KnowledgeDocument, distance)
        .join(KnowledgeDocument, KnowledgeDocument.id == KnowledgeChunk.document_id)
        .where(KnowledgeChunk.project_id == project_id, KnowledgeChunk.status == "embedded", KnowledgeDocument.status == "embedded", KnowledgeChunk.embedding.is_not(None))
        .order_by(distance)
        .limit(top_k)
    ).all()
    return [{"chunk_id": str(chunk.id), "document_id": str(document.id), "source_type": document.source_type, "source_reference": document.source_reference, "title": document.title, "content": chunk.content, "score": round(max(0.0, 1.0 - float(distance_value)), 6), "ordinal": chunk.ordinal} for chunk, document, distance_value in rows]
