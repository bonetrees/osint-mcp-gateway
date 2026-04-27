# OTX MCP Server

MCP server providing Claude with AlienVault OTX community threat intelligence — indicator enrichment, pulse exploration, IOC extraction, and pulse creation. Wraps the official OTXv2 Python SDK (synchronous, `requests`-based) with async dispatch via `anyio.to_thread.run_sync()`. 8 of 8 tools operational. Requires API key.
Supports streamable HTTP (recommended), SSE (legacy), and stdio (local dev) transports.

## Commands

- `poetry install` — install dependencies
- `poetry run python -m otx_mcp` — run (streamable-http, default port 8000)
- `poetry run python -m otx_mcp --transport sse --port 8000` — SSE transport
- `poetry run python -m otx_mcp --transport stdio` — stdio (Claude Desktop)
- `poetry run black src/ tests/` — format code
- `poetry run pylint src/otx_mcp/` — lint code
- `poetry run pytest tests/ -v` — run tests

## Architecture

```
tools/otx-mcp/
├── CLAUDE.md                # This file
├── .claude/settings.json    # Pre-approved Claude Code commands
├── .claudeignore            # Exclude noise from context
├── .env.example             # All env vars with commented defaults
├── .gitignore
├── pyproject.toml           # PEP 621 metadata, Poetry build
├── src/
│   └── otx_mcp/
│       ├── __init__.py              # Version metadata
│       ├── __main__.py              # CLI: --transport, --host, --port, load_dotenv
│       ├── server.py                # FastMCP instance, lifespan, get_client()
│       ├── client.py                # OTXAsyncClient — async wrapper around sync OTXv2 SDK
│       ├── validation_types.py      # Pydantic Annotated types: PulseIdStr, clamped_limit factory, TLPStr, ISODatetimeStr
│       ├── logging_config.py        # Centralized logging, OTX_MCP_LOG_LEVEL env var
│       └── tools/
│           ├── __init__.py          # Imports all tools (triggers registration)
│           ├── indicator_full.py    # indicator_full: all sections for an indicator
│           ├── indicator_section.py # indicator_section: specific section with per-section curation
│           ├── pulse_details.py     # pulse_details: full pulse metadata by ID
│           ├── pulse_indicators.py  # pulse_indicators: extract IOCs from a pulse
│           ├── search_pulses.py     # search_pulses: keyword search across OTX
│           ├── subscribed_pulses.py # subscribed_pulses: user's subscription feed
│           ├── create_pulse.py      # create_pulse: create new pulse (write operation)
│           └── my_pulses.py         # my_pulses: list user-created pulses
└── tests/
    ├── __init__.py
    ├── conftest.py              # Mock client fixture, pkgutil auto-discovery
    ├── test_validation_types.py # TypeAdapter tests for PulseIdStr, clamped_limit types, TLPStr, ISODatetimeStr
    ├── test_client.py           # Mock OTXv2 SDK instance, test async wrapping + get_client()
    ├── test_curators.py         # Pure function tests for _curate_*()
    ├── test_health.py           # /health endpoint test
    └── test_tools.py            # FastMCP Client(mcp) integration tests
```

## Key Patterns

- **Sync SDK, async wrapping.** The OTXv2 SDK is synchronous (`requests`-based). Every client method wraps the sync call in `anyio.to_thread.run_sync(abandon_on_cancel=True)` with `anyio.fail_after()` for timeout (same pattern as WHOIS MCP):
  ```python
  async def get_indicator_full(self, indicator_type: str, indicator: str) -> dict:
      itype = self._resolve_indicator_type(indicator_type)
      def _call():
          return self._otx.get_indicator_details_full(itype, indicator)
      with anyio.fail_after(self._timeout):
          return await anyio.to_thread.run_sync(_call, abandon_on_cancel=True)
  ```
- **Env var loading.** `python-dotenv` with `load_dotenv(override=True)` in `__main__.py`. API key read via `os.environ.get("OTX_API_KEY")` in `from_environment()`. No `python-decouple`.
- **Fail-fast API key.** `from_environment()` validates `OTX_API_KEY` is set and non-empty, raises `RuntimeError` if missing. The SDK requires the key at construction (`OTXv2(api_key)`). Same pattern as VirusTotal.
- **Non-loopback security warning.** `__main__.py` logs a warning when binding to a non-loopback host on HTTP transports (streamable-http or SSE). No built-in authentication on the HTTP transport — API credentials are exposed to anyone who can reach the server.
- **Per-method client API.** Unlike RIPEStat (generic `query()`), the OTX client has per-SDK-method wrappers because each SDK method has different signatures and return shapes. 8 client methods mapping to 8 tools.
- **SDK return shapes vary.** `search_pulses()` returns a dict with `results`/`count`/`exact_match` keys. `get_pulse_indicators()`, `getall()`, and `get_my_pulses()` return **flat lists** (no pagination wrapper). `get_pulse_details()` and `create_pulse()` return single dicts. Curators must handle these different shapes.
- **IndicatorType resolution.** The SDK uses `IndicatorTypes` module-level objects (NOT Python enums). Build a lookup dict from `IndicatorTypes.supported_api_types` at module level:
  ```python
  INDICATOR_TYPE_MAP: dict[str, object] = {
      it.name: it for it in IndicatorTypes.supported_api_types
  }
  ```
  Resolution via `_resolve_indicator_type(type_str)` — dict lookup, raise `OTXAPIError` listing valid types on miss. **9 supported types:** IPv4, IPv6, domain, hostname, URL, FileHash-MD5, FileHash-SHA1, FileHash-SHA256, CVE.
- **Section validation.** For `indicator_section`, validate the `section` param against the resolved IndicatorType's `.sections` attribute. The SDK raises `TypeError` if invalid — catch and re-raise as `OTXAPIError` listing valid sections for that type. **7 section types:** general, reputation (IPv4/IPv6 only), geo, malware, url_list, passive_dns, analysis (FileHash-* only). There are NO `whois` or `http_scans` sections.
- **Timeout enforcement.** `with anyio.fail_after(self._timeout)` (sync context manager, NOT `async with`) wrapping the `to_thread.run_sync()` call. Env var: `OTX_TIMEOUT` (default: **60.0**). Default is 60s to accommodate the SDK's built-in retry (5 retries, exponential backoff up to ~31s on retryable errors). On timeout: `TimeoutError` caught in tools, re-raised as `ToolError`.
- **Lifespan sequence.** `from_environment()` (validate key) → `__aenter__` (create `OTXv2(api_key)` instance) → yield `{"client": client}` → `__aexit__` (close SDK session if present).
- **`get_client(ctx)` pattern.** Extract from `ctx.request_context.lifespan_context["client"]` with try/except + isinstance validation. Isolated in `server.py`.
- **`ClampedLimit` factory.** Different tools use different clamping ranges. `validation_types.py` has a `clamped_limit(min_val, max_val)` factory returning `Annotated` types: `IndicatorLimit` [1, 500], `SearchLimit` [1, 25], `SubscriptionLimit` [1, 50]. Defaults applied via `Field(default=...)` on tool params.
- **`ISODatetimeStr` validation.** Used by `subscribed_pulses` for the `modified_since` parameter. Parses via `datetime.fromisoformat()`, rejects with a clear message including an example format. Returns the validated string (not a datetime object) — the SDK accepts ISO strings directly.
- **Tool naming.** Python function names = MCP names (e.g., `indicator_full`, `search_pulses`). The gateway mounts this server with `mount(namespace="otx")` — the namespace value is `otx` and the resulting tool-name prefix is `otx_`.
- **Tool annotations.** All tools: `readOnlyHint=True`, `openWorldHint=True` — except `create_pulse` which is `readOnlyHint=False`. Tags include `"otx"` plus domain tags (`"indicator"`, `"pulse"`, etc.).
- **Error chain.** SDK exceptions (`InvalidAPIKey`, `BadRequest`, `NotFound`, `RetryError`, and generic `Exception` for unexpected HTTP errors) → `OTXAPIError` (client) → `ToolError` (tool) → `is_error=True` MCP response. Never return `{"error": ...}` dicts.
- **`indicator_full` applies list caps only.** All sections returned, but list fields are capped for context window safety: url_list 50 entries, passive_dns 50, malware 20. Otherwise passes section data through. `indicator_section` applies full per-section curation for targeted queries.
- **Pulse metadata curation.** `TLP` → `tlp` (lowercase). `is_active` (int 0/1) → `bool`. Descriptions truncated to 300 chars in list views. Drop social metrics, internal fields, image URLs. Drop `indicators` list from `pulse_details` (use `pulse_indicators` tool instead).
- **`get_my_pulses` mapping.** SDK signature is `get_my_pulses(query=None, max_items=200)` with hardcoded `limit=50` per page. Our tool's `limit` param maps to `max_items`, not the SDK's internal page size.
- **Logging.** `%s` lazy formatting, write to stderr, centralized `setup_logging()`. Log tool invocations at INFO, SDK calls at DEBUG, errors at ERROR.
- **Empty results are not errors.** Indicator lookups and pulse searches can return empty results for valid queries. Return the curated structure with empty lists and zero counts. Do NOT raise `ToolError` for empty results.

## Known Issues / Gotchas

### Exception types to catch in every tool

```python
from ..client import OTXAPIError

try:
    raw = await client.some_method(param)
    return _curate_result(raw)
except OTXAPIError as e:
    raise ToolError(str(e)) from e
except TimeoutError:
    raise ToolError(f"OTX query timed out after {client.timeout}s") from None
```

The client catches all SDK-level exceptions (`InvalidAPIKey`, `BadRequest`, `NotFound`, `RetryError`, `requests.ConnectionError`, `TypeError`) and re-raises as `OTXAPIError`. Tools only need to catch `OTXAPIError` and `TimeoutError`.

### SDK built-in retry

The SDK configures `requests` with `Retry(total=5, status_forcelist=[429, 500, 502, 503, 504], backoff_factor=1)`. A single call can take up to ~31s on retryable errors. On exhaustion, the SDK raises `RetryError` (caught by client as `OTXAPIError`). The 60s timeout accommodates this.

### OTXv2 session lifecycle

The SDK lazily creates a `requests.Session` on first use (in the `session()` method). The attribute is `request_session` (confirmed: `OTXv2.py:111`). In `__aexit__`, check `self._otx.request_session is not None` before calling `.close()`. The SDK doesn't have a formal close method — we clean up the session ourselves.

### IndicatorTypes are NOT enums

They are plain class instances with `.name`, `.slug`, `.description`, `.api_support`, `.sections` attributes. The `INDICATOR_TYPE_MAP` dict is keyed by `.name` (the unique identifier). Multiple types can share the same `.slug` (e.g., all FileHash types use slug `"file"`). Always use `.name` for matching, never `.slug`. Only 9 types in `supported_api_types` — types like CIDR, Mutex, etc. exist in `all_types` (valid for pulse creation) but can't be used with `get_indicator_details_*`.

### Sections are type-specific — no `whois` or `http_scans`

The SDK defines sections per IndicatorType. `reputation` exists only for IPv4/IPv6. `analysis` exists only for FileHash-*. There are NO `whois` or `http_scans` sections in any type definition. The 7 sections are: general, reputation, geo, malware, url_list, passive_dns, analysis.

### Flat list vs. dict return shapes

Three SDK methods return flat lists (no `count` wrapper): `get_pulse_indicators()`, `getall()`, `get_my_pulses()`. Use `len()` for `returned_count`. Only `search_pulses()` returns a dict with `count` and `exact_match`. This must be handled per-tool in curators.

### `subscribed_pulses` pagination cap

`OTXv2.getall()` can download thousands of pulses. Always pass `max_page=1` to cap at one page. The tool's `limit` param controls page size. This prevents accidentally downloading the user's entire subscription history.

### `create_pulse` details

- SDK accepts `TLP` (uppercase key), default `"green"`. Our tool accepts lowercase `tlp` and maps it.
- Name must be 5-64 chars. SDK raises `ValueError` if empty, API returns `BadRequest` if <5 chars.
- If TLP is "red" or "amber", `public` must be false (API rejects the combination).
- Indicator `type` values for creation use `all_types` names (broader set than `supported_api_types`).

### Thread safety

`requests.Session` is thread-safe for concurrent requests. The `OTXv2` instance lives on one lifespan-managed client. Each `anyio.to_thread.run_sync()` call gets its own thread slot. No synchronization needed.

### Verify indicator section response shapes

Before writing curators for `indicator_section`, call each section against the live OTX API with known indicators (e.g., `8.8.8.8`, `google.com`, a known file hash) and log the raw response. The PRD field mappings for `reputation`, `malware`, `url_list`, and `analysis` sections are based on API docs and third-party examples — verify against actual responses.

### Test mock strategy

The OTXv2 SDK is synchronous — no httpx MockTransport. Instead:
- **Client layer (`test_client.py`):** Patch `OTXv2` constructor (`@patch("otx_mcp.client.OTXv2")`). The mock instance's methods return pre-built dicts. Test: successful calls, `InvalidAPIKey`, `BadRequest`, `NotFound`, `RetryError`, `_resolve_indicator_type` with valid/invalid types, `TypeError` for invalid sections.
- **Tool integration (`test_tools.py`):** `fastmcp.Client(mcp)` with `get_client` patched via `pkgutil.iter_modules()` auto-discovery in `conftest.py`. The mock client returns pre-built curated-input dicts. New tools auto-discovered.
- **Curators (`test_curators.py`):** Pure function tests. Pass SDK-shaped dicts, assert on output shape.

## Adding a Tool

1. Create `src/otx_mcp/tools/new_tool.py`
2. Import `mcp`, `get_client` from `..server` and types from `..validation_types`
3. Write `_curate_new_result(raw: ...) -> dict` — receives raw SDK response (dict or list depending on method). Rename `TLP` → `tlp`, convert `is_active` 0/1 → bool, truncate descriptions in list views. For flat-list returns, use `len()` for `returned_count`.
4. Write `@mcp.tool(name="tool_name", annotations={"readOnlyHint": True, "openWorldHint": True}, tags={"otx", "domain"})` async function. Catch `OTXAPIError` and `TimeoutError`, raise `ToolError`.
5. Add corresponding async method to `client.py` — wrap SDK method with `anyio.to_thread.run_sync()` and `anyio.fail_after()`. Catch SDK exceptions (`InvalidAPIKey`, `BadRequest`, `NotFound`, `RetryError`, `TypeError`, `requests.ConnectionError`, and generic `Exception` for unexpected errors), re-raise as `OTXAPIError`.
6. Add import to `tools/__init__.py` and `__all__`
7. Add curator tests in `test_curators.py`. Integration tests auto-discovered by `conftest.py`.
8. Run: `poetry run pytest tests/ -v && poetry run black src/ tests/ && poetry run pylint src/otx_mcp/`

## Code Style

- Python 3.13, type hints on all function signatures
- Black + Pylint (dev dependencies only)
- LLM-facing docstrings on `@mcp.tool()` functions: what, when, examples, tips
- `%s` lazy formatting in log calls, not f-strings
- `ToolError` for all tool-level failures, never `{"error": ...}` dicts

## Environment

| Variable | Default | Description |
|---|---|---|
| `OTX_API_KEY` | — (required) | OTX API key from https://otx.alienvault.com/settings |
| `OTX_MCP_LOG_LEVEL` | `INFO` | Logging level |
| `OTX_TIMEOUT` | `60.0` | Timeout in seconds for SDK calls (accounts for SDK retry backoff) |

Loaded via `python-dotenv` with `load_dotenv(override=True)` in `__main__.py`. Bind host and port for HTTP transports are configured via the `--host` and `--port` CLI arguments.

## Dependencies

**Runtime:** `fastmcp (>=2.14.5,<3.0.0)`, `OTXv2 (>=1.5.12,<2.0.0)`, `anyio (>=4.0.0,<5.0.0)`, `python-dotenv (>=1.0.0,<2.0.0)`

**Dev:** `pytest ^9.0`, `pytest-asyncio ^1.0`, `black ^25.1`, `pylint ^3.3`
