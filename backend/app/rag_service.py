from __future__ import annotations

import hashlib
import re
import time

import httpx
from sqlalchemy import delete, func, select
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
    last_error: Exception | None = None
    for attempt in range(settings.ollama_embedding_max_attempts):
        try:
            response = httpx.post(
                f"{settings.ollama_base_url.rstrip('/')}/api/embeddings",
                json={"model": settings.ollama_embedding_model, "prompt": value},
                timeout=settings.ollama_embedding_timeout_seconds,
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
            last_error = error
            if attempt + 1 < settings.ollama_embedding_max_attempts and settings.ollama_embedding_retry_backoff_seconds:
                time.sleep(settings.ollama_embedding_retry_backoff_seconds * (2 ** attempt))
    raise EmbeddingProviderError(type(last_error).__name__ if last_error else "unknown") from last_error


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


def ingest_knowledge_source(
    db: Session,
    *,
    project_id,
    source_type: str,
    source_reference: str,
    content: str,
    title: str | None = None,
    metadata: dict | None = None,
    created_by_user_id=None,
    repository_snapshot_id=None,
    settings: Settings | None = None,
) -> tuple[KnowledgeDocument, int, bool]:
    """Persist a redacted source and its embeddings inside the caller's transaction.

    The nested transaction is intentional. Automatic ingestion is best-effort: an
    Ollama outage must not roll back the evidence, note, or repository snapshot
    that triggered ingestion. The caller can catch ``EmbeddingProviderError`` and
    commit the source operation plus a failure audit event.
    """
    settings = settings or get_settings()
    cleaned_content = redact(content).strip()
    chunks = split_document(cleaned_content, settings.rag_chunk_size, settings.rag_chunk_overlap)
    if not chunks:
        raise ValueError("Knowledge source has no usable content")
    digest = content_hash(cleaned_content)
    reference = source_reference.strip()
    kind = source_type.strip()
    existing = db.scalar(
        select(KnowledgeDocument).where(
            KnowledgeDocument.project_id == project_id,
            KnowledgeDocument.source_type == kind,
            KnowledgeDocument.source_reference == reference,
            KnowledgeDocument.content_hash == digest,
        )
    )
    if existing and existing.status == "embedded":
        chunk_count = db.scalar(select(func.count()).where(KnowledgeChunk.document_id == existing.id)) or 0
        return existing, int(chunk_count), True

    with db.begin_nested():
        if existing:
            db.execute(delete(KnowledgeChunk).where(KnowledgeChunk.document_id == existing.id))
            document = existing
            document.repository_snapshot_id = repository_snapshot_id
            document.created_by_user_id = created_by_user_id
            document.title = title.strip() if title else None
            document.document_metadata = redact(metadata or {})
            document.status = "pending"
            document.error_message = None
        else:
            document = KnowledgeDocument(
                project_id=project_id,
                repository_snapshot_id=repository_snapshot_id,
                created_by_user_id=created_by_user_id,
                source_type=kind,
                source_reference=reference,
                content_hash=digest,
                title=title.strip() if title else None,
                document_metadata=redact(metadata or {}),
                status="pending",
            )
            db.add(document)
            db.flush()
        for ordinal, chunk_text in enumerate(chunks):
            db.add(
                KnowledgeChunk(
                    document_id=document.id,
                    project_id=project_id,
                    ordinal=ordinal,
                    content=chunk_text,
                    content_hash=content_hash(chunk_text),
                    embedding=embed_text(chunk_text, settings),
                    embedding_model=settings.ollama_embedding_model,
                    status="embedded",
                )
            )
        document.status = "embedded"
        document.error_message = None
        db.flush()
    return document, len(chunks), False
