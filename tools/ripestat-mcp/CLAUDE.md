# RIPEStat MCP Server

MCP server providing Claude with BGP routing intelligence, prefix analysis, registration history, DNS delegation data, geolocation, and RPKI validation via the RIPEstat Data API. No API key required. 22 tools across 5 domains.
Supports streamable HTTP (recommended), SSE (legacy), and stdio (local dev) transports.

## Commands

- `poetry install` — install dependencies
- `poetry run python -m ripestat_mcp` — run (streamable-http, default port 8000)
- `poetry run python -m ripestat_mcp --transport sse --port 8000` — SSE transport
- `poetry run python -m ripestat_mcp --transport stdio` — stdio (Claude Desktop)
- `poetry run black src/ tests/` — format code
- `poetry run pylint src/ripestat_mcp/` — lint code
- `poetry run pytest tests/ -v` — run tests

## Architecture

```
src/ripestat_mcp/
├── __init__.py              # Version metadata
├── __main__.py              # CLI: --transport, --host, --port, load_dotenv
├── server.py                # FastMCP instance, lifespan, get_client()
├── client.py                # RIPEStatClient — generic query(), RIPEStatAPIError
├── validation_types.py      # Pydantic Annotated types: ASNStr, IPAddressStr, etc.
├── logging_config.py        # Centralized logging, RIPESTAT_MCP_LOG_LEVEL env var
└── tools/
    ├── __init__.py          # Imports all tools (triggers registration)
    ├── asn_neighbours.py    # asn_neighbours: BGP peer ASNs
    ├── routing_status.py    # routing_status: BGP state for ASN or prefix
    ├── bgp_updates.py       # bgp_updates: recent announcements/withdrawals
    ├── looking_glass.py     # looking_glass: live BGP routes from RIS collectors
    ├── as_routing_consistency.py  # as_routing_consistency: IRR vs BGP comparison
    ├── announced_prefixes.py     # announced_prefixes: all prefixes for an ASN
    ├── related_prefixes.py       # related_prefixes: topologically related prefixes
    ├── network_info.py           # network_info: containing prefix + ASN for an IP
    ├── visibility.py             # visibility: RIS collector visibility for a prefix
    ├── address_space_hierarchy.py # address_space_hierarchy: RIPE DB hierarchy
    ├── historical_whois.py       # historical_whois: WHOIS object change history
    ├── rir.py                    # rir: which RIR manages a resource
    ├── rir_geo.py                # rir_geo: country-level geo from RIR data
    ├── iana_registry_info.py     # iana_registry_info: IANA registry entries
    ├── dns_chain.py              # dns_chain: full DNS delegation chain
    ├── reverse_dns.py            # reverse_dns: reverse DNS delegations for prefix
    ├── reverse_dns_ip.py         # reverse_dns_ip: PTR for single IP
    ├── reverse_dns_consistency.py # reverse_dns_consistency: delegation health check
    ├── dns_blocklists.py         # dns_blocklists: DNSBL listing check
    ├── maxmind_geo_lite.py       # maxmind_geo_lite: IP geolocation via MaxMind
    ├── rpki_validation.py        # rpki_validation: validate prefix-ASN against ROAs
    └── rpki_history.py           # rpki_history: ROA change history
tests/
├── __init__.py
├── conftest.py              # Mock client fixture, pkgutil auto-discovery
├── test_validation_types.py # TypeAdapter tests for all 5 types
├── test_curators.py         # Pure function tests for _curate_*()
├── test_client.py           # httpx.MockTransport tests for RIPEStatClient
└── test_tools.py            # FastMCP Client(mcp) integration tests
```

## Key Patterns

- **No API key.** RIPEstat is free and public. `RIPEStatClient.from_environment()` reads optional timeout and sourceapp config only. Server always starts.
- **Env var loading.** `python-dotenv` with `load_dotenv(override=True)` in `__main__.py`. Timeout and sourceapp read via `os.environ.get()` in `from_environment()`. No `python-decouple`.
- **Library is natively async.** `httpx.AsyncClient` — no sync wrapping or `anyio.to_thread.run_sync()` needed.
- **Generic client method.** Single `async def query(endpoint, params) -> dict` on `RIPEStatClient`. All 22 tools use the same method — per-tool logic is param construction + curation only. No per-tool client methods. The client appends `sourceapp` to every request and extracts `result["data"]` from the response envelope.
- **Timeout enforcement.** `httpx.Timeout(timeout=30.0)` set at client construction. Configurable via `RIPESTAT_TIMEOUT` env var. On timeout: `httpx.TimeoutException` caught in tools, re-raised as `ToolError`.
- **Lifespan sequence.** Create `RIPEStatClient.from_environment()` → enter async context (`async with client`) → yield `{"client": client}`. No bootstrap, no initialization — client is stateless.
- **`get_client(ctx)` pattern.** Extract from `ctx.request_context.lifespan_context["client"]` with try/except + isinstance validation. Isolated in `server.py`.
- **Pydantic Annotated types.** `ASNStr`, `IPAddressStr`, `PrefixStr`, `DomainStr`, `ResourceStr`. FastMCP validates before tool entry.
  - `ASNStr` strips "AS"/"as" prefix, validates numeric remainder.
  - `IPAddressStr` rejects private/loopback/link-local.
  - `PrefixStr` normalizes host bits, allows private ranges (empty results are valid investigative info).
  - `ResourceStr` tries sub-validators sequentially: ASN → IP → prefix → domain. Accepts first match, rejects if none.
- **Errors raise ToolError.** Client raises `RIPEStatAPIError` (for `status != "ok"` envelopes). Tools catch `RIPEStatAPIError`, `httpx.TimeoutException`, `httpx.HTTPStatusError`, and raise `ToolError`. Never return `{"error": ...}` dicts.
- **Curated responses.** Each tool has a `_curate_*()` pure function extracting fields from `data["data"]`. Return dicts, not strings. Cap large lists (e.g., `asn_neighbours` caps at top 20 per direction). Datetime fields are already ISO strings from RIPEstat — pass through directly, no conversion needed.
- **Curated field naming.** Use `snake_case` for all output keys. Prefer descriptive names over RIPEstat originals (e.g., `holder` not `block.name`, `origin_asn` not `asn`). Keep names consistent across tools — if two tools return the same concept, use the same key.
- **Tool naming.** Python function names match endpoint names with hyphens → underscores (e.g., `asn_neighbours`). MCP names are the same via `name=` param (no namespace). When the gateway mounts this server with `mount(namespace="ripestat")`, the namespace value is `ripestat` and the resulting tool-name prefix is `ripestat_`, so MCP names become `ripestat_asn_neighbours`, `ripestat_network_info`, etc.
- **Tool annotations.** All tools: `readOnlyHint=True`, `openWorldHint=True`. Tags include `"ripestat"` plus domain tags (e.g., `"bgp"`, `"dns"`, `"rpki"`).
- **Logging.** `%s` lazy formatting, write to stderr, centralized `setup_logging()`. Log tool invocations at INFO, raw responses at DEBUG, errors at ERROR.
- **Concurrency.** RIPEstat allows 8 concurrent requests per IP. Not enforced client-side in v0.1.0 — documented only.

## Known Issues / Gotchas

### RIPEstat response envelope

Every response has the same wrapper. The client's `query()` method handles this — tools receive only the inner `data` dict:

```python
# Raw response shape (client handles this):
{"status": "ok", "status_code": 200, "data": {...}, "cached": true, ...}

# Tools receive only: result["data"]
```

If `status != "ok"`, the client raises `RIPEStatAPIError` before the tool sees it.

### Exception types to catch in every tool

Three exception types, always in this order:

```python
from ..client import RIPEStatAPIError

try:
    raw = await client.query("endpoint-name", {"resource": value})
    return _curate_result(raw)
except RIPEStatAPIError as e:
    raise ToolError(f"RIPEstat endpoint-name: {e}") from e
except httpx.TimeoutException:
    raise ToolError(f"RIPEstat endpoint-name timed out after {client.timeout}s") from None
except httpx.HTTPStatusError as e:
    raise ToolError(f"RIPEstat endpoint-name returned HTTP {e.response.status_code}") from e
```

`KeyError`/`TypeError` from unexpected response shapes can propagate — FastMCP catches unhandled exceptions.

### `bgp_updates` default time window

RIPEstat does not default `starttime`/`endtime`. The tool applies defaults in code: `starttime` = 1 hour ago, `endtime` = now (UTC ISO 8601). Use `datetime.now(datetime.timezone.utc)` — not the deprecated `datetime.utcnow()`.

### `dns_blocklists` processing status

RIPEstat may return `"status": "processing"` when DNSBL results aren't ready yet. The tool returns this status to the caller — retry is LLM-driven, not tool-internal. The docstring tells Claude to retry after ~5 seconds.

### `rpki_validation` dual-param input

When `resource` is an ASN, the `prefix` param is required. When `resource` is a prefix, `prefix` is ignored. Validate this in the tool body — raise `ToolError("prefix parameter is required when resource is an ASN")`.

### `asn_neighbours` list capping

The raw response can contain thousands of neighbours. Cap at top 20 per direction (left/right), sorted by `power` descending. Include total counts in the response so the LLM knows the full scale.

### Empty results are not errors

Many endpoints return empty lists for resources with no data (e.g., private IPs, unannounced prefixes). Return the curated structure with empty lists and zero counts. Do NOT raise `ToolError` for empty results.

### RIPEstat server-side caching

RIPEstat caches responses server-side (indicated by `"cached": true` in envelope). No client-side caching in v0.1.0. If stale results are suspected, the `cache=ignore` query param can bypass RIPEstat's cache — but this is not exposed in v0.1.0.

### Verify curated output shapes against live responses

The PRD defines target output shapes, but RIPEstat's actual response structure should be verified during implementation. Call each endpoint with a known resource (e.g., AS3333, 193.0.0.0/21, 8.8.8.8) and log the raw `data` dict before writing the curator.

### Test mock strategy

All 22 tools use the same `RIPEStatClient.query()` method. Tests use:
- **Client layer (`test_client.py`):** `httpx.MockTransport` returning pre-built JSON envelopes. Cover: ok response, error envelope, HTTP 500, timeout.
- **Tool integration (`test_tools.py`):** `fastmcp.Client(mcp)` with `get_client` patched via `pkgutil.iter_modules()` auto-discovery in `conftest.py`. The mock client's `query()` returns pre-built `data["data"]` dicts (the inner payload, not the envelope). New tools are auto-discovered — no fixture updates needed.
- **Curators (`test_curators.py`):** Pure function tests. Pass raw `data["data"]`-shaped dicts, assert on output shape.

## Adding a Tool

1. Create `src/ripestat_mcp/tools/new_tool.py`
2. Import `mcp`, `get_client` from `..server` and types from `..validation_types`
3. Write `_curate_new_result(raw: dict) -> dict` — receives `data["data"]` from the response. Datetime fields pass through as-is (already ISO strings).
4. Write `@mcp.tool(name="tool_name", annotations={"readOnlyHint": True, "openWorldHint": True}, tags={"ripestat", "domain"})` async function. The `name=` must match the Python function name (endpoint with hyphens → underscores). Construct params dict, call `client.query("endpoint-name", params)`, curate, return. Catch all 3 exception types (see Known Issues), raise `ToolError`.
5. No per-tool client method needed — use the generic `client.query("endpoint-name", params)`.
6. Add import to `tools/__init__.py` and `__all__`
7. Add curator tests in `test_curators.py` (pure function, no async). Integration tests auto-discovered by `conftest.py` fixture via `pkgutil.iter_modules()`.
8. Run: `poetry run pytest tests/ -v && poetry run black src/ tests/ && poetry run pylint src/ripestat_mcp/`

## Code Style

- Python 3.13, type hints on all function signatures
- Black + Pylint (dev dependencies only)
- LLM-facing docstrings on `@mcp.tool()` functions: what it does, when to use it, example inputs, cross-references to related tools
- `%s` lazy formatting in log calls, not f-strings
- `ToolError` for all tool-level failures, never `{"error": ...}` dicts

## Environment

| Variable | Default | Description |
|---|---|---|
| `RIPESTAT_MCP_HOST` | `0.0.0.0` | Bind host for HTTP transports |
| `RIPESTAT_MCP_PORT` | `8000` | Bind port for HTTP transports |
| `RIPESTAT_MCP_LOG_LEVEL` | `INFO` | Logging level |
| `RIPESTAT_TIMEOUT` | `30.0` | HTTP timeout in seconds |
| `RIPESTAT_SOURCEAPP` | `ripestat-mcp` | sourceapp param for RIPEstat usage tracking |

Loaded via `python-dotenv` with `load_dotenv(override=True)` in `__main__.py`.

## Dependencies

**Runtime:** `fastmcp (>=2.14.5,<3.0.0)`, `httpx (>=0.28.0,<1.0.0)`, `python-dotenv (>=1.0.0,<2.0.0)`

**Dev:** `pytest ^9.0`, `pytest-asyncio ^1.0`, `black ^25.1`, `pylint ^3.3`