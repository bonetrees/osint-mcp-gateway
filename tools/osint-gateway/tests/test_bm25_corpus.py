"""BM25 retrieval corpus regression test.

Loads the query corpus at tests/data/bm25_query_corpus.yaml, runs each
query through the live gateway's search_tools, and checks the expected
tool's rank in the result list. Reports top-1 and top-3 hit rates and
asserts against the v0.2.0 acceptance targets.

Runs against the gateway HTTP endpoint at $OSINT_GATEWAY_URL (default
http://localhost:9000/mcp). Skips when the gateway isn't reachable —
this is a tuning aid, not a unit test, and the live catalog is needed
for meaningful results. In CI, this only acts as a regression gate
when the live gateway is running and reachable at the configured URL;
otherwise the entire module is skipped (silently passing). Tracking
issue #65 covers wiring this into a CI lane that brings the gateway
up first.

Usage:
    # Iterate during description enrichment (verbose, capture-disabled)
    poetry run pytest tests/test_bm25_corpus.py -v -s

    # Regression check, assuming the live gateway is started and reachable
    poetry run pytest tests/test_bm25_corpus.py
"""

import asyncio
import os
import pathlib
import socket
from typing import Any

import httpx
import pytest
import pytest_asyncio
import yaml
from fastmcp import Client

# Connectivity errors that legitimately mean the gateway isn't reachable.
# Anything else (parse errors, unexpected response shapes, 4xx/5xx
# responses from a reachable-but-misbehaving gateway, missing corpus
# file, server-side bugs) should fail the test run, not skip silently.
#   - httpx.HTTPError is avoided because it's the parent of
#     HTTPStatusError (4xx/5xx), which IS a regression to surface.
#   - OSError is avoided because it's the parent of FileNotFoundError
#     and PermissionError — local-FS issues should fail loudly, not
#     skip with a "gateway not reachable" message.
_CONNECTIVITY_ERRORS: tuple[type[BaseException], ...] = (
    ConnectionError,  # built-in: ConnectionRefusedError, ConnectionResetError, etc.
    socket.gaierror,  # DNS resolution failure
    asyncio.TimeoutError,
    httpx.ConnectError,
    httpx.TimeoutException,
)

CORPUS_PATH = pathlib.Path(__file__).parent / "data" / "bm25_query_corpus.yaml"
GATEWAY_URL = os.getenv("OSINT_GATEWAY_URL", "http://localhost:9000/mcp")

TOP1_TARGET = 0.70
TOP3_TARGET = 0.90


def _load_corpus() -> list[dict[str, str]]:
    with CORPUS_PATH.open() as f:
        return yaml.safe_load(f)["queries"]


async def _run_corpus(client: Client) -> list[dict[str, Any]]:
    """Run every corpus query through search_tools, return per-query records.

    Each record carries the query text, the expected tool, the ordered
    list of returned tool names, and the 1-indexed rank of the expected
    tool (or None if the tool didn't appear in the result list at all).
    """
    records: list[dict[str, Any]] = []
    for entry in _load_corpus():
        query = entry["query"]
        expected = entry["expected_tool"]
        result = await client.call_tool("search_tools", {"query": query})
        # BM25 returns the result list via structured_content even when
        # content is empty (no matches).
        hits = result.structured_content.get("result", [])
        names = [h["name"] for h in hits]
        rank = names.index(expected) + 1 if expected in names else None
        records.append(
            {
                "query": query,
                "expected": expected,
                "returned": names,
                "rank": rank,
            }
        )
    return records


def _summarize(records: list[dict[str, Any]]) -> tuple[int, int, int]:
    """Return (n, top1_count, top3_count)."""
    total = len(records)
    top1 = sum(1 for r in records if r["rank"] == 1)
    top3 = sum(1 for r in records if r["rank"] is not None and r["rank"] <= 3)
    return total, top1, top3


def _print_report(records: list[dict[str, Any]]) -> None:
    total, top1, top3 = _summarize(records)
    print()
    print("=" * 72)
    print(f"BM25 Corpus Results — {total} queries")
    print("=" * 72)
    print(
        f"Top-1: {top1}/{total} ({top1 / total * 100:5.1f}%)  "
        f"target {TOP1_TARGET * 100:.0f}%"
    )
    print(
        f"Top-3: {top3}/{total} ({top3 / total * 100:5.1f}%)  "
        f"target {TOP3_TARGET * 100:.0f}%"
    )
    print()
    misses = [r for r in records if r["rank"] is None or r["rank"] > 3]
    if not misses:
        print("(no top-3 misses)")
        return
    print(f"Misses (expected not in top 3) — {len(misses)}:")
    for r in misses:
        rank_repr = "absent" if r["rank"] is None else f"#{r['rank']}"
        top3_actual = r["returned"][:3]
        print(f"  [{rank_repr}] {r['query']!r}")
        print(f"          expected: {r['expected']}")
        print(f"          got top-3: {top3_actual}")


@pytest_asyncio.fixture(scope="module")
async def corpus_records() -> list[dict[str, Any]]:
    """Run the corpus once per test module and cache the records.

    Skips the test module if the live gateway isn't reachable — this
    test is a tuning aid for the BM25 catalog, not a unit test, so it
    needs the real backend descriptions to mean anything.
    """
    try:
        async with Client(GATEWAY_URL) as client:
            await client.list_tools()
            return await _run_corpus(client)
    except _CONNECTIVITY_ERRORS as exc:
        pytest.skip(
            f"Live gateway not reachable at {GATEWAY_URL} ({exc!r}). "
            "Start it with `docker compose up osint-gateway` and rerun."
        )


class TestBM25Corpus:
    """Regression checks against the v0.2.0 retrieval targets."""

    async def test_corpus_has_30_to_50_queries(self) -> None:
        """Plan calls for 30-50 representative investigative queries."""
        queries = _load_corpus()
        assert 30 <= len(queries) <= 50, f"Corpus has {len(queries)} queries"

    async def test_top3_hit_rate_meets_target(
        self,
        corpus_records,  # pylint: disable=redefined-outer-name
    ) -> None:
        """Expected tool appears in top-3 search results for >= 90% of queries."""
        _print_report(corpus_records)
        total, _, top3 = _summarize(corpus_records)
        assert top3 / total >= TOP3_TARGET, (
            f"Top-3 hit rate {top3}/{total} ({top3 / total * 100:.1f}%) "
            f"below target {TOP3_TARGET * 100:.0f}%"
        )

    async def test_top1_hit_rate_meets_target(
        self,
        corpus_records,  # pylint: disable=redefined-outer-name
    ) -> None:
        """Expected tool ranks #1 for >= 70% of queries."""
        total, top1, _ = _summarize(corpus_records)
        assert top1 / total >= TOP1_TARGET, (
            f"Top-1 hit rate {top1}/{total} ({top1 / total * 100:.1f}%) "
            f"below target {TOP1_TARGET * 100:.0f}%"
        )
