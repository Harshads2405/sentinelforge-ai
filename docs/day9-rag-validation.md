# Day 9 RAG validation

## Automatic source ingestion

When `RAG_ENABLED=true`, successful repository syncs, evidence creation, and
investigation-note creation are automatically redacted, chunked, embedded with
`OLLAMA_EMBEDDING_MODEL`, and stored in project-scoped `knowledge_documents`
and `knowledge_chunks`. The source operation remains successful if Ollama is
unavailable; `knowledge.auto_ingestion_failed` records the failure and the
source record is preserved. Repeated identical sources are deduplicated by
project, source, and content hash.

For production, set `RAG_ASYNC_INGESTION=true`. Source operations then write a
redacted durable PostgreSQL job before returning, and
`backend/scripts/process_knowledge_jobs.py` performs bounded, retryable
embedding work. This keeps evidence, notes, and repository sync independent of
Ollama availability.

## Prompt-injection and citation controls

Retrieved material is sent to the generation model as explicitly untrusted
reference data. Common instruction-like strings are neutralized before prompt
construction. Model `source_citations` are validated against the retrieved
document/chunk IDs; unsupported citations fail the analysis instead of being
persisted as trustworthy output.

## Ollama embedding retries

Embedding calls use bounded exponential backoff. Configure:

```text
OLLAMA_EMBEDDING_TIMEOUT_SECONDS=30
OLLAMA_EMBEDDING_MAX_ATTEMPTS=3
OLLAMA_EMBEDDING_RETRY_BACKOFF_SECONDS=0.25
```

## Relevance and latency benchmark

Run from `backend` after migrations and `RAG_ENABLED=true`:

```powershell
python scripts/benchmark_rag.py `
  --project-id <project-uuid> `
  --dataset .\fixtures\rag_eval.jsonl `
  --iterations 10 `
  --max-p95-ms 1500 `
  --min-relevance 0.80
```

The command exits non-zero when the latency or expected-term hit-rate gate is
not met and prints a JSON report suitable for CI artifacts.
