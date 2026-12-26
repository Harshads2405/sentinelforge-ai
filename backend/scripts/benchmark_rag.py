"""Measure project-scoped RAG latency and simple relevance metrics.

Example:
    python scripts/benchmark_rag.py --project-id <uuid> \
        --query "database pool exhaustion" --expected-term "pool" \
        --iterations 10 --max-p95-ms 1500

The benchmark intentionally uses the same database search service as the API.
It therefore measures embedding generation plus the PostgreSQL/pgvector query,
which is the useful production latency boundary for this feature.
"""

from __future__ import annotations

import argparse
import json
import time

from app.config import get_settings
from app.db import SessionLocal
from app.rag_service import EmbeddingProviderError, search_knowledge_chunks


def percentile(values: list[float], percentile_value: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, round((percentile_value / 100) * (len(ordered) - 1)))
    return ordered[index]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-id", required=True)
    parser.add_argument("--query", action="append", required=True)
    parser.add_argument("--expected-term", action="append", default=[])
    parser.add_argument("--iterations", type=int, default=10)
    parser.add_argument("--top-k", type=int, default=None)
    parser.add_argument("--max-p95-ms", type=float, default=1500)
    parser.add_argument("--min-relevance", type=float, default=0.0)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.iterations < 1:
        raise SystemExit("--iterations must be positive")
    settings = get_settings()
    latencies: list[float] = []
    relevance_hits = 0
    total_queries = 0
    samples: list[dict] = []
    with SessionLocal() as db:
        for query in args.query:
            for _ in range(args.iterations):
                started = time.perf_counter()
                try:
                    results = search_knowledge_chunks(db, args.project_id, query, args.top_k or settings.rag_top_k, settings)
                except EmbeddingProviderError as error:
                    raise SystemExit(f"embedding provider failed: {error}") from error
                elapsed_ms = (time.perf_counter() - started) * 1000
                latencies.append(elapsed_ms)
                total_queries += 1
                matched = any(any(term.lower() in result.get("content", "").lower() for term in args.expected_term) for result in results)
                relevance_hits += int(matched)
                samples.append({"query": query, "latency_ms": round(elapsed_ms, 2), "result_count": len(results), "relevance_hit": matched})
    p95 = percentile(latencies, 95)
    relevance = relevance_hits / total_queries if total_queries else 0.0
    report = {
        "project_id": args.project_id,
        "queries": len(args.query),
        "iterations": args.iterations,
        "samples": total_queries,
        "latency_ms": {"p50": round(percentile(latencies, 50), 2), "p95": round(p95, 2), "max": round(max(latencies), 2)},
        "relevance": {"hit_rate": round(relevance, 4), "expected_terms": args.expected_term},
        "thresholds": {"max_p95_ms": args.max_p95_ms, "min_relevance": args.min_relevance},
        "passed": p95 <= args.max_p95_ms and relevance >= args.min_relevance,
    }
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
