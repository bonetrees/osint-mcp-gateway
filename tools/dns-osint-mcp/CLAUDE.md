# DNS OSINT MCP Server

MCP server providing Claude with DNS reconnaissance capabilities. No API key required.
Supports streamable HTTP (recommended), SSE (legacy), and stdio (local dev) transports.

## Commands

- `poetry install` — install dependencies
- `poetry run python -m dns_osint_mcp` — run (streamable-http, default port 8000)
- `poetry run python -m dns_osint_mcp --transport sse --port 8000` — SSE transport
- `poetry run python -m dns_osint_mcp --transport stdio` — stdio (Claude Desktop)
- `poetry run black src/ tests/` — format code
- `poetry run pylint src/dns_osint_mcp/` — lint code
- `poetry run pytest tests/ -v` — run tests

## Architecture

```
src/dns_osint_mcp/
├── __init__.py              # Version metadata
├── __main__.py              # CLI: --transport, --host, --port
├── server.py                # FastMCP instance, lifespan, get_client()
├── client.py                # DNSClient — owns resolver factory + DNSRateLimiter
├── validation_types.py      # Pydantic Annotated types: DomainStr, IPv4Str, etc.
├── logging_config.py        # Centralized logging, DNS_MCP_LOG_LEVEL env var
└── tools/
    ├── __init__.py          # Imports all tools (triggers registration)
    ├── _curation_helpers.py # Shared: detect_cdn_pattern, curate_resolver_result
    ├── dns_query.py         # query: single record type lookup
    ├── dns_reverse_lookup.py # reverse_lookup: PTR for an IP
    ├── dns_query_all.py     # query_all: all record types concurrently
    ├── dns_bulk_query.py    # bulk_query: concurrent queries for many domains
    ├── dns_bulk_reverse_lookup.py  # bulk_reverse_lookup: concurrent PTR for IPs
    ├── dns_propagation_check.py    # propagation_check: consistency across resolvers
    └── dns_wildcard_check.py       # wildcard_check: random subdomain probing
```

## Key Patterns

- **No API key.** `DNSClient.from_environment()` reads optional config only. Server always starts.
- **Lifespan manages DNSClient.** Client owns `DNSRateLimiter`. `get_client(ctx)` extracts from `ctx.request_context.lifespan_context["client"]`.
- **Pydantic Annotated types.** `DomainStr`, `IPv4Str`, `RecordTypeStr`, `ResolverTypeStr`, `ClampedWorkers`, `ClampedTestCount`, `DomainList`, `IPList`. FastMCP validates before tool entry.
- **Errors raise ToolError.** Client raises `DNSQueryError`. Tools catch and raise `ToolError` for tool-level failures. Tools never return top-level `{"error": ...}` payloads instead of raising `ToolError`.
- **Curated responses.** Data + compact signal flags (`is_consistent`, `has_wildcard`, `cdn_pattern_detected`). No OSINT narrative.
- **Tool naming.** Each `@mcp.tool()` decorator has an explicit `name=` parameter (e.g. `name="query"`). Python function names stay prefixed (`dns_query`) for code clarity. The gateway mounts this server with `mount(proxy, namespace="dns")` — the namespace value is `dns` and the resulting tool-name prefix is `dns_`.
- **Bulk input caps + per-item errors.** `DomainList` and `IPList` capped at 500 entries. Individual items validated per-entry in tool body. Within successful bulk responses, individual results may include an `error` field (partial success, e.g. `error_type: "VALIDATION"` for bad entries), which is distinct from tool-level failures handled via `ToolError`.

## Adding a Tool

1. Create `src/dns_osint_mcp/tools/new_tool.py`
2. Import `mcp`, `get_client` from `..server` and types from `..validation_types`
3. Write `_curate_new_result(...)` pure function
4. Write `@mcp.tool()` async function catching `DNSQueryError`, raising `ToolError`
5. Add client method to `client.py` if needed
6. Add import to `tools/__init__.py` and `__all__`
7. Add curator tests in `test_curators.py`, integration tests auto-discovered in `test_tools.py`
8. Run: `poetry run pytest tests/ -v && poetry run black src/ tests/ && poetry run pylint src/dns_osint_mcp/`

## Known Issues / Gotchas

### pycares attribute names differ from DNS RFC field names

`aiodns` uses `pycares` internally. Record objects use different attribute names than DNS RFC:

| Record Type | Use This | NOT This |
|-------------|----------|----------|
| MX | `record.priority`, `record.host` | `record.preference`, `record.exchange` |
| SOA | `record.nsname`, `record.hostmaster`, `record.expires`, `record.minttl` | `record.mname`, `record.rname`, `record.expire`, `record.minimum` |
| CAA | `record.critical`, `record.property`, `record.value` | `record.flags`, `record.tag`, `record.value` |
| NS | `record.host` | `record.name` |
| TXT | `record.text` (may be `bytes`) | — decode with `.decode("utf-8", errors="replace")` |

`_format_record()` in `client.py` handles all of these. Do not add record formatting elsewhere.

### NXDOMAIN vs NODATA in dns_query_all

Most record types return NXDOMAIN/NODATA — expected. Silently drop `DNSQueryError` with `error_type in ("NXDOMAIN", "NODATA")`. Only `TIMEOUT`, `SERVFAIL`, `REFUSED`, `UNKNOWN` go into `failed_types`.

### SERVFAIL in dns_wildcard_check

Some nameservers return SERVFAIL (pycares error code 3: `"DNS server returned general failure"`) instead of NXDOMAIN for non-existent subdomains. The wildcard tool treats SERVFAIL as silent (no wildcard) alongside NXDOMAIN/NODATA. Note: `_classify_aiodns_error` uses string matching — `"GENERAL FAILURE"` maps to SERVFAIL. A migration to pycares error codes is tracked as technical debt.

### Bulk tool per-entry validation

`DomainList` and `IPList` cap list size but don't validate individual entries. Catch invalid entries per-item inside the concurrent task, return `error_type: "VALIDATION"` for that entry, continue the batch.

### Rate limiter is per-resolver-id

One `Throttler` per resolver ID string. Concurrent calls to same resolver share a throttler; different resolvers are independent. `dns_propagation_check` queries 6 IPs concurrently without shared rate limit — intentional.

## Environment

- `DNS_MCP_LOG_LEVEL` — optional, default `INFO`
- `DNS_MCP_RATE_LIMIT` — optional, default `30` (requests/second per resolver)
- No API key required
