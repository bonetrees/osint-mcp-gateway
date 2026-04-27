# Shodan MCP Server

MCP server providing Claude with Shodan API access for IP lookups, service discovery, and vulnerability scanning. Supports streamable HTTP (recommended), SSE (legacy), and stdio (local dev) transports.

## Commands

- `poetry install` — install dependencies
- `poetry run python -m shodan_mcp` — run server (streamable HTTP, default)
- `poetry run python -m shodan_mcp --transport sse --port 8000` — run server (SSE, legacy)
- `poetry run python -m shodan_mcp --transport stdio` — run server (stdio, Claude Desktop)
- `poetry run black src/` — format code
- `poetry run pylint src/` — lint code
- `poetry run pytest tests/` — run tests

## Architecture

```
src/shodan_mcp/
├── __main__.py          # CLI entrypoint, transport selection (stdio / streamable-http / sse)
├── server.py            # FastMCP instance + lifespan-managed client + transport config
├── client.py            # ShodanAsyncClient — async httpx-based Shodan REST API wrapper
├── validation_types.py  # Pydantic Annotated types: IPv4Str, QueryStr, ClampedLimit
├── logging_config.py    # Python stdlib logging setup (MCP protocol logging unused since Phase 1)
└── tools/               # One module per tool, each a @mcp.tool() decorated function
    ├── __init__.py      # Imports all tools (triggers registration on shared mcp instance)
    ├── host_lookup.py   # host_lookup (MCP name) + _curate_host_info
    ├── search.py        # search (MCP name) + _curate_search_results
    ├── count.py         # count (MCP name) + _curate_count_results
    └── info.py          # info (MCP name) + _curate_account_info
```

## Key Patterns

- **Single registration path**: All tools are `@mcp.tool()` decorated async functions on the shared `FastMCP` instance in `server.py`. New tools: add a module in `tools/`, decorate with `@mcp.tool()`, import in `tools/__init__.py`.
- **Pydantic Annotated types for validation**: Tool params use `Annotated[IPv4Str, Field(...)]` etc. from `validation_types.py`. FastMCP validates inputs via Pydantic *before* the tool function executes — no manual validation boilerplate needed. Individual `Annotated` params (not `BaseModel`) keep MCP schemas flat.
- **Lifespan-managed async client**: `shodan_lifespan()` creates a `ShodanAsyncClient` on startup via FastMCP's lifespan pattern. Tool functions receive the client through `get_client(ctx)`, which extracts it from `ctx.request_context.lifespan_context["client"]`. All access is isolated in `get_client()` with validation — swap for a public accessor when FastMCP provides one.
- **Unified transports**: All three transports (stdio, streamable-http, SSE) use the same FastMCP instance and `mcp.run(transport=..., **run_kwargs)`. No branching between server implementations.
- `ClampedLimit` **clamps** rather than rejecting — out-of-range values are silently clamped to `[1, 100]`.
- **Deferred API key validation**: `ShodanAsyncClient.from_environment()` reads `SHODAN_API_KEY` via `os.environ.get()` — `__main__.py` pre-loads `.env` via `load_dotenv(override=True)` so the key is in `os.environ` before the lifespan runs. If the key is missing or empty, the client is still created (`api_key=None`, logs a warning). The error is raised on the first `_request()` call, so the server starts cleanly without a key and reports the problem through the MCP tool response.
- **Context injection**: Tool functions take `ctx: Context` as their first parameter. FastMCP strips it from the MCP schema via `without_injected_parameters()`, so clients never see it.
- **Transport config**: `server.run_kwargs` dict is populated by `configure(host, port)`. These are passed to `mcp.run(transport=..., **run_kwargs)` at startup. FastMCP 2.x deprecated `mcp.settings.host/port` — host and port must be passed directly to `mcp.run()`.
- **Tools return** `dict`: FastMCP serializes to `TextContent` (JSON text) and provides `structured_content` (raw dict). Each tool module contains a private `_curate_*()` function that extracts/renames fields from raw Shodan API responses.
- **Errors raise** `ToolError`: Tool functions raise `fastmcp.exceptions.ToolError` for API errors — FastMCP converts this to `is_error=True` MCP response. Unhandled exceptions are caught by FastMCP itself.
- **Tool naming**: All tools use explicit `name=` in `@mcp.tool()` to set short MCP-facing names (e.g., `host_lookup`, `search`). Python function names retain the `shodan_` prefix for internal clarity. When mounted behind the gateway with `namespace="shodan"`, MCP names become `shodan_host_lookup`, `shodan_search`, etc.
- **Tool annotations and tags**: All tools declare `annotations` (MCP `ToolAnnotations` hints) and `tags` (FastMCP categorization) in their `@mcp.tool()` decorator. All tools are `readOnlyHint=True` (no state modification). External-querying tools (`host_lookup`, `search`, `count`) use `openWorldHint=True`; `info` uses `openWorldHint=False` (queries own account, not external hosts).
- **Circular import safety**: `server.py` creates `mcp` and `get_client()` and imports `client.py` (no tool imports). Tool modules import from `server.py`. `__main__.py` imports `server` first, then `tools` (triggering registration). The lifespan function references `ShodanAsyncClient` but isn't called at import time.

## Code Style

- Python >=3.13, <4.0, type hints on all function signatures
- Black for formatting, Pylint for linting
- Comprehensive docstrings with Args/Returns on all public functions
- Use `logging_config.setup_logging()` for new loggers, not raw `logging.getLogger()`
- Errors raise `ToolError` from `fastmcp.exceptions` (validation errors are caught by FastMCP before tool entry)
- Use `%s` lazy formatting in logging calls, not f-strings

## Known Issues

- IPv6 addresses not supported (validator rejects them)
- Test suite covers validation types (via `TypeAdapter`), curators (`_curate_*()` functions), async client, and tool-level integration (via `fastmcp.Client(mcp)` with mocked `ShodanAsyncClient`)
- `get_client()` accesses `ctx.request_context.lifespan_context["client"]` — not a fully public API but more stable than the previous `_lifespan_result` approach. Swap for a public accessor when FastMCP provides one.

## Environment

- Requires `SHODAN_API_KEY` in `.env` — get from https://account.shodan.io/
- Optional: `SHODAN_MCP_LOG_LEVEL` (default: INFO)

## Dependencies

- `fastmcp` (>=2.14.5, <3.0.0) — FastMCP framework (server, tool registration, ToolError, serialization); `mcp` is a transitive dependency
- `httpx` (>=0.28.0) — Async HTTP client for Shodan REST API
- `python-dotenv` (>=1.0.0, <2.0.0) — `.env` file loading (`load_dotenv(override=True)` in `__main__.py`)
