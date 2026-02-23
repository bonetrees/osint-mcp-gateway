# DNS MCP Server (v0.1.0)

DNS OSINT MCP server providing 8 async DNS reconnaissance tools. Functional but pre-template — being replaced by `dns-osint-mcp` v0.2.0 (built at `../dns-osint-mcp/`). This codebase serves as DNS logic reference for the rewrite.

**Status:** Legacy. No new features. Bug fixes only if blocking active use.

**v0.2.0 rewrite progress:** Phase 1 (Scaffold + Validation) complete. Next: Phase 2 (Client + Server Core).

## Commands

- `poetry install` — install dependencies
- `poetry run python -m dns_mcp_server` — run server (stdio only)
- `poetry run pytest tests/ -v` — run tests (some hit real DNS)
- `poetry run black dns_mcp_server/` — format
- `poetry run pylint dns_mcp_server/` — lint

## Architecture

```
dns_mcp_server/              # Flat layout (no src/)
├── __init__.py              # Exports mcp, __version__
├── __main__.py              # Entry point — calls server.main()
├── server.py                # FastMCP("DNS OSINT Server"), imports tool modules
├── config.py                # DNSServerConfig dataclass, RESOLVER_CONFIGS, CDN_INDICATORS, validators
├── resolvers.py             # AsyncDNSResolver class, create_resolver() factory
├── rate_limiter.py          # DNSRateLimiter + global dns_rate_limiter singleton
├── formatters.py            # format_dns_response(), format_error_response(), OSINT narrative
├── param_utils.py           # ensure_int() workaround for FastMCP 0.2.x type coercion
├── core_tools.py            # dns_query, dns_reverse_lookup, dns_query_all
├── bulk_tools.py            # dns_bulk_query, dns_bulk_reverse_lookup
└── osint_tools.py           # dns_propagation_check, dns_wildcard_check, dns_response_analysis
```

## How It Differs from Template

This was built before the MCP Server Template existed. Key gaps:

- **Flat layout** — `dns_mcp_server/` at root, not `src/dns_mcp_server/`
- **FastMCP 0.2.x** — template requires >=2.14.5. No lifespan, no tool annotations, no ToolError
- **Grouped tools** — 3 files with 2-3 tools each, not one-per-file
- **No lifespan** — tools create resolvers via `create_resolver()` factory, global rate limiter singleton
- **No validation types** — `param_utils.py` workarounds for FastMCP type coercion bugs
- **No ToolError** — all errors return `{"error": ...}` dicts via `format_error_response()`
- **No response curation** — `formatters.py` adds OSINT narrative (osint_insights, investigation_tips, possible_scenarios)
- **stdio only** — no `--transport` flag, no HTTP transport
- **`[tool.poetry]` metadata** — not PEP 621 `[project]`
- **Python >=3.10** — template requires >=3.13

## What's Worth Preserving (for v0.2.0 reference)

### DNS Logic — copy and adapt, don't import

- **`resolvers.py` `_format_record()`** (lines 128-179) — pycares attribute mapping. The definitive reference for how aiodns record objects expose fields. v0.1.0 has RFC fallbacks (`record.preference`/`record.exchange` for MX) — v0.2.0 drops those since we only use pycares.

- **`rate_limiter.py` `DNSRateLimiter`** — clean per-resolver throttling with asyncio-throttle. Moves into `client.py` in v0.2.0, global singleton removed.

- **`config.py` constants** — `RESOLVER_CONFIGS`, `DEFAULT_PROPAGATION_RESOLVERS`, `CDN_INDICATORS`, `SUPPORTED_RECORD_TYPES`. All move to appropriate v0.2.0 modules.

- **`core_tools.py` `dns_query_all`** (lines 147-226) — concurrent gather with semaphore pattern. The semaphore-limited concurrent query approach is the model for v0.2.0.

- **`bulk_tools.py`** (lines 1-150) — per-domain concurrent task with error isolation. Reference for v0.2.0 bulk tools' per-item error handling.

- **`osint_tools.py` `dns_propagation_check`** (lines 78-230) — multi-resolver concurrent query, consistency analysis, timing stats. Core logic preserved in v0.2.0, OSINT narrative stripped.

- **`osint_tools.py` `dns_wildcard_check`** (lines 232-430) — random subdomain generation with `secrets.choice()`, CDN detection. Logic preserved, formatting overhauled.

- **`tests/test_dns_server.py` `TestRecordFormatting`** — mock record class patterns for pycares objects. Use as reference for v0.2.0 test mocks.

### What's Being Discarded

- `formatters.py` — 218 lines of OSINT narrative generation. Replaced by `_curate_*()` functions and `ToolError`
- `param_utils.py` — FastMCP 0.2.x workarounds. Replaced by Pydantic Annotated types
- `config.py` `DNSServerConfig` dataclass — over-engineered for 3-4 settings
- `dns_response_analysis` tool — dropped entirely (see PRD AD-7)
- All `osint_insights`, `investigation_tips`, `security_implications` blocks
- `examples/`, `debug_aiodns.py`, `debug_caa.py`

## Known Issues / Gotchas

### pycares attribute names ≠ DNS RFC field names

This is the #1 source of bugs. `aiodns` uses `pycares` internally and record objects have non-standard attribute names:

| Record | pycares (use this) | RFC (don't use) |
|--------|-------------------|-----------------|
| MX | `record.priority`, `record.host` | `record.preference`, `record.exchange` |
| SOA | `record.nsname`, `record.hostmaster`, `record.expires`, `record.minttl` | `record.mname`, `record.rname`, `record.expire`, `record.minimum` |
| CAA | `record.critical`, `record.property`, `record.value` | `record.flags`, `record.tag` |
| NS | `record.host` | `record.name` |
| TXT | `record.text` (may be `bytes`) | — decode with `.decode("utf-8", errors="replace")` |

`_format_record()` in `resolvers.py` handles all of these. It includes `hasattr` fallbacks for RFC names — v0.2.0 drops the fallbacks.

### Global rate limiter singleton

`rate_limiter.py` creates `dns_rate_limiter = DNSRateLimiter(rate_limit=30)` at module level. All tools share this instance via import. Works but not lifecycle-managed — v0.2.0 moves it into `DNSClient` via lifespan.

### Tests hit real DNS

Most tests in `tests/` perform actual DNS queries. They can fail due to network conditions, DNS caching, or resolver availability. No mocking layer — v0.2.0 fixes this with mocked aiodns resolvers.

### FastMCP 0.2.x type coercion

`param_utils.py` exists because FastMCP 0.2.x sometimes passes string representations of integers. `ensure_int()` normalizes these. Not needed with FastMCP >=2.14.5 + Pydantic Annotated types.

### dns_response_analysis is noisy

Sends N sequential queries with delays, computes timing stats, flags "anomalies" with arbitrary thresholds. Hammers resolvers repeatedly. Dropped in v0.2.0.

## Environment

- Python >=3.10 (runs on 3.13)
- No API key required
- No env vars required (hardcoded defaults in `config.py`)
