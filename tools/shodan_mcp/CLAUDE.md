# Shodan MCP Server

MCP server providing Claude with Shodan API access for IP lookups, service discovery, and vulnerability scanning. Supports stdio (Claude Desktop), streamable HTTP (recommended for HTTP), and SSE (legacy) transports.

## Commands

- `poetry install` — install dependencies
- `poetry run python -m shodan_mcp` — run server (stdio transport)
- `poetry run python -m shodan_mcp --transport streamable-http --port 8002` — run server (streamable HTTP, recommended)
- `poetry run python -m shodan_mcp --transport sse --port 8002` — run server (SSE, legacy)
- `poetry run black src/` — format code
- `poetry run pylint src/` — lint code
- `poetry run pytest tests/` — run tests

## Architecture

```
src/shodan_mcp/
├── __main__.py          # CLI entrypoint, transport selection (stdio / streamable-http / sse)
├── server.py            # FastMCP instance + client singleton + transport config
├── client.py            # ShodanClient wrapper around shodan library
├── validation_types.py  # Pydantic Annotated types: IPv4Str, QueryStr, ClampedLimit
├── formatters.py        # Response formatting to MCP TextContent
├── logging_config.py    # Python stdlib logging setup (MCP protocol logging unused since Phase 1)
└── tools/               # One module per tool, each a @mcp.tool() decorated function
    ├── __init__.py      # Imports all tools (triggers registration on shared mcp instance)
    ├── host_lookup.py   # shodan_host_lookup — IP address investigation
    ├── search.py        # shodan_search — device/service discovery
    ├── count.py         # shodan_count — result counting without data fetch
    └── info.py          # shodan_info — API account/credits status
```

## Key Patterns

- **Single registration path**: All tools are `@mcp.tool()` decorated async functions on the shared `FastMCP` instance in `server.py`. New tools: add a module in `tools/`, decorate with `@mcp.tool()`, import in `tools/__init__.py`.
- **Pydantic Annotated types for validation**: Tool params use `Annotated[IPv4Str, Field(...)]` etc. from `validation_types.py`. FastMCP validates inputs via Pydantic *before* the tool function executes — no manual validation boilerplate needed. Individual `Annotated` params (not `BaseModel`) keep MCP schemas flat.
- **Lazy client singleton**: `server.get_client()` returns a cached `ShodanClient`, initialized on first call. Tool functions call `get_client()` — no module-level globals.
- **Unified transports**: All three transports (stdio, streamable-http, SSE) use the same FastMCP instance and `mcp.run(transport=..., **run_kwargs)`. No branching between server implementations.
- **`ClampedLimit` clamps** rather than rejecting — out-of-range values are silently clamped to `[1, 100]`.
- **ShodanClient.from_environment()** returns `None` on failure (missing API key, bad key) — `get_client()` handles this and logs a warning.
- **Transport config**: `server.run_kwargs` dict is populated by `configure(host, port)`. These are passed to `mcp.run(transport=..., **run_kwargs)` at startup. FastMCP 2.x deprecated `mcp.settings.host/port` — host and port must be passed directly to `mcp.run()`.
- **Tools return `list[TextContent]`**: FastMCP natively serializes `list[TextContent]` for all transports — no dict conversion or re-parsing needed.
- **Circular import safety**: `server.py` creates `mcp` and `get_client()` but does NOT import from `tools/`. Tool modules import from `server.py`. `__main__.py` imports `server` first, then `tools` (triggering registration).

## Code Style

- Python >=3.13, <4.0, type hints on all function signatures
- Black for formatting, Pylint for linting
- Comprehensive docstrings with Args/Returns on all public functions
- Use `logging_config.setup_logging()` for new loggers, not raw `logging.getLogger()`
- Errors return `format_error()` TextContent, never raise through tool boundaries (validation errors are caught by FastMCP before tool entry)
- Use `%s` lazy formatting in logging calls, not f-strings

## Known Issues

- ShodanClient methods are synchronous — they block the event loop when called from async tool functions. Wrapping with `asyncio.to_thread()` or building an async client would fix this for concurrent HTTP use (planned for Phase 3)
- IPv6 addresses not supported (validator rejects them)
- Test suite covers validation types (via `TypeAdapter`) and formatters; tool functions and client not yet tested
- MCP protocol-level logging (`MCPLoggerWrapper`) removed in Phase 1 — tools use stdlib logging only. Can be re-added via FastMCP context in a future phase

## Environment

- Requires `SHODAN_API_KEY` in `.env` — get from https://account.shodan.io/
- Optional: `SHODAN_MCP_LOG_LEVEL` and `SHODAN_MCP_PROTOCOL_LOG_LEVEL` (default: INFO)

## Dependencies

- `mcp` (>=1.24.0, <2.0.0) — MCP SDK (used for `mcp.types.TextContent`)
- `fastmcp` (>=2.14.5, <3.0.0) — FastMCP framework (sole server/tool registration mechanism)
- `shodan` (>=1.31.0) — Shodan Python library
- `python-decouple` (>=3.8) — env var management
