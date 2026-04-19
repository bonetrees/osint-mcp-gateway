# VirusTotal MCP Server

MCP server providing Claude with VirusTotal threat intelligence for file/URL/domain/IP lookups, URL scanning, and VT Intelligence search. Supports streamable HTTP (recommended), SSE (legacy), and stdio (local dev) transports.

## Phase Status

- **Phase 1** (Scaffold + Foundation): Complete — merged to main
- **Phase 2** (Client + Server Core): Complete — merged to main
- **Phase 3** (Tools + Curators): Complete — merged to main
- **Phase 4** (Packaging + Deployment): Complete — merged to main
- **v0.2.0** (Relationship Fields): In progress — resolutions, subdomains, HTTPS certificates

## Commands

- `poetry install` — install dependencies
- `poetry run python -m vt_mcp` — run server (streamable HTTP, default)
- `poetry run python -m vt_mcp --transport streamable-http --port 8000` — run server (explicit HTTP)
- `poetry run python -m vt_mcp --transport sse --port 8000` — run server (SSE, legacy)
- `poetry run python -m vt_mcp --transport stdio` — run server (stdio, Claude Desktop)
- `poetry run black src/ tests/` — format code
- `poetry run pylint src/vt_mcp/` — lint code
- `poetry run pytest tests/ -v` — run tests

## Architecture

```
src/vt_mcp/
├── __init__.py          # Package metadata (__version__, __author__)
├── __main__.py          # CLI entrypoint: argparse, transport selection
├── server.py            # FastMCP instance, lifespan, get_client(), configure()
├── client.py            # VirusTotalClient — async wrapper around vt.Client (vt-py SDK)
├── validation_types.py  # Pydantic Annotated types: FileHashStr, DomainStr, IPv4Str, URLStr, SearchQueryStr, SearchLimit, RelationshipLimit
├── logging_config.py    # Python stdlib logging setup, VT_MCP_LOG_LEVEL env var
└── tools/               # One module per tool, each a @mcp.tool() decorated function
    ├── __init__.py      # Imports all tools (triggers registration on shared mcp instance)
    ├── _curation_helpers.py  # Shared: extract_detection_stats, extract_top_detections, format_timestamp
    ├── file_report.py   # file_report (MCP name): hash → detection summary + metadata
    ├── url_report.py    # url_report (MCP name): URL → detection summary + categories
    ├── domain_report.py # domain_report (MCP name): domain → reputation + DNS + registrar + subdomains + cert
    ├── ip_report.py     # ip_report (MCP name): IP → reputation + ASN + owner + resolutions
    ├── url_scan.py      # url_scan (MCP name): submit URL for scanning (write operation)
    └── search.py        # search (MCP name): VT Intelligence queries (premium feature)
```

## Key Patterns

- **vt-py SDK, not httpx**: `client.py` wraps the official `vt-py` SDK (`vt.Client`), which is async-native and uses aiohttp internally. httpx is NOT a dependency. All API calls use `vt.Client.*_async()` methods. Objects come back as `vt.Object` and are converted to plain dicts via `.to_dict()` before leaving the client layer. The `vt.Client` agent string derives from `vt_mcp.__version__` (not hardcoded).
- **Single registration path**: All tools are `@mcp.tool()` decorated async functions on the shared `FastMCP` instance in `server.py`. New tools: add a module in `tools/`, decorate with `@mcp.tool()`, import in `tools/__init__.py`.
- **Pydantic Annotated types for validation**: Tool params use `Annotated[FileHashStr, Field(...)]` etc. from `validation_types.py`. FastMCP validates inputs via Pydantic *before* the tool function executes — no manual validation needed. Individual `Annotated` params (not `BaseModel`) keep MCP schemas flat.
- **Lifespan-managed client**: `vt_lifespan()` creates a `VirusTotalClient.from_environment()` on startup, enters its async context (which constructs `vt.Client`), and yields it. Tool functions get the client via `get_client(ctx)`, which extracts it from `ctx.request_context.lifespan_context["client"]`. All private-attribute access is isolated in `get_client()` with validation.
- **Fail-fast key validation**: Unlike Shodan (deferred), the VT server fails at startup if `VT_API_KEY` is missing or empty. `client.py` reads `os.environ.get("VT_API_KEY")` directly — `__main__.py` pre-loads `.env` via `load_dotenv(override=True)` so the key is in `os.environ` before the lifespan runs. Containers surface the error immediately in logs.
- **Shared curation helpers**: `tools/_curation_helpers.py` contains `extract_detection_stats()`, `extract_top_detections()`, and `format_timestamp()` — used by all report tools. This is a private module, NOT a tool, NOT imported in `tools/__init__.py`.
- **Aggressive response curation**: VT responses are 50KB+ (70+ vendor verdicts). Every `_curate_*()` function extracts only what an LLM needs: detection counts, top 10 malicious/suspicious detections, threat labels, key metadata. Target <2-3KB curated responses.
- **Unified transports**: All three transports (streamable-http, sse, stdio) use the same FastMCP instance. No branching.
- **Context injection**: Tool functions take `ctx: Context` as first parameter. FastMCP strips it from the MCP schema.
- **Tools return `dict`**: FastMCP serializes to JSON TextContent. Each tool module contains a private `_curate_*()` function.
- **Errors raise `ToolError`**: Tool functions catch `VirusTotalAPIError` (from `client.py`) and raise `fastmcp.exceptions.ToolError`. FastMCP converts to `is_error=True` MCP response. The client catches `vt.APIError` and re-raises as `VirusTotalAPIError` with `.code` and `.message`.
- **Error chain**: `vt.APIError` → `VirusTotalAPIError` (client layer) → `ToolError` (tool layer) → `is_error=True` MCP response.
- **URL ID encoding**: `vt_url_report` uses `vt.url_id(url)` to convert URLs to VT's base64-encoded ID format. This is handled in the client, not the tool.
- **Non-blocking scan**: `vt_url_scan` does NOT set `wait_for_completion=True`. Returns analysis ID immediately. Caller checks `vt_url_report` later for results.
- **Tool naming**: All tools use explicit `name=` in `@mcp.tool()` to set short MCP-facing names (e.g., `file_report`, `url_scan`). Python function names retain the `vt_` prefix for internal clarity. When mounted behind the gateway with `prefix="vt"`, MCP names become `vt_file_report`, `vt_url_scan`, etc.
- **Tool annotations**: All tools are `readOnlyHint=True` except `url_scan` (`readOnlyHint=False`). All tools are `openWorldHint=True`.
- **Relationship fields (v0.2.0)**: `ip_report` and `domain_report` include bundled relationship descriptors by default (resolutions, subdomains) via `?relationships=` URL parameter — single API call. `enrich=True` opts into a second API call against the dedicated relationship endpoint for full records. `last_https_certificate` is a plain attribute on domains, not a relationship. Partial failure on enrich call returns main data with `enrich_error` marker. `RelationshipLimit` type clamps to [1, 200] with DEBUG log.
- **Circular import safety**: `server.py` creates `mcp` and imports `client.py`. Tool modules import from `server.py`. `__main__.py` imports `server` first, then `tools`. The lifespan references `VirusTotalClient` but isn't called at import time.

## Adding a Tool

1. Create `src/vt_mcp/tools/new_tool.py`
2. Import `mcp`, `get_client` from `..server` and types from `..validation_types`
3. Write `_curate_new_result(raw: dict) -> dict` — use helpers from `_curation_helpers.py`
4. Write `@mcp.tool()` async function with Annotated params, catch `VirusTotalAPIError`, raise `ToolError`
5. Add client method to `client.py` if needed (catch `vt.APIError`, re-raise as `VirusTotalAPIError`)
6. Add import to `tools/__init__.py` and `__all__`
7. Add curator tests to `test_curators.py`, integration tests auto-discovered in `test_tools.py`
8. Run: `poetry run pytest tests/ -v && poetry run black src/ tests/ && poetry run pylint src/vt_mcp/`

## Code Style

- Python >=3.13, <3.14, type hints on all function signatures
- Black for formatting, Pylint for linting
- Comprehensive docstrings: tool docstrings are LLM-facing (what, when, examples, tips)
- Use `logging_config.setup_logging()` for new loggers, not raw `logging.getLogger()`
- Use `%s` lazy formatting in logging calls, not f-strings
- Errors raise `ToolError` from `fastmcp.exceptions` — never return `{"error": ...}` dicts
- Curated responses: truncate lists (detections ≤10, names ≤5, DNS records ≤20), omit empty/null noise

## Testing

Four layers — all must pass before a phase is complete:

1. **`test_validation_types.py`** — Pydantic `TypeAdapter` tests for all 6 Annotated types
2. **`test_curators.py`** — Pure function tests for `_curate_*()` and `_curation_helpers`
3. **`test_client.py`** — Mock `vt.Client` via `@patch("vt_mcp.client.vt.Client")` with `AsyncMock()` return values. Do NOT use `AsyncMock(spec=vt.Client)` inside patched tests — the class reference is already replaced, and reapplying a spec causes `InvalidSpecError`. Use `MagicMock(return_value=async_gen())` for `iterator()` since it's synchronous returning an async iterable.
4. **`test_tools.py`** — Integration via `fastmcp.Client(mcp)` with `get_client` patched in all tool modules (dynamic discovery via `pkgutil.iter_modules()`)

## Environment

- Requires `VT_API_KEY` in `.env` — get from https://www.virustotal.com/gui/my-apikey
- Optional: `VT_MCP_LOG_LEVEL` (default: INFO)

## Dependencies

- `fastmcp` (>=2.14.5, <3.0.0) — FastMCP framework (server, tool registration, ToolError, serialization)
- `vt-py` (>=0.22.0, <1.0.0) — Official VirusTotal Python SDK (async-native, aiohttp-based)
- `python-dotenv` (>=1.0.0, <2.0.0) — `.env` file loading (`load_dotenv(override=True)` in `__main__.py`)

## Known Considerations

- IPv6 addresses not yet supported (validator rejects them — deferred to a future version)
- `vt_search` uses `vt.Client.iterator()` for VT Intelligence — this is a premium/enterprise feature. Free API keys will get an API error.
- `vt-py` uses aiohttp internally. If aiohttp causes event loop issues during testing, ensure `pytest-asyncio` is configured with `asyncio_mode = "auto"` in `pyproject.toml`.
- `get_client()` accesses `ctx.request_context.lifespan_context["client"]` — swap for a public accessor when FastMCP provides one.
- `configure()` defaults to `host="127.0.0.1"` for security. Docker/containerized deployments should pass `--host 0.0.0.0` explicitly via `__main__.py`.
- Free VT API tier: 4 requests/minute, 500 requests/day, 15.5K requests/month.
