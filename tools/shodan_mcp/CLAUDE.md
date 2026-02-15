# Shodan MCP Server

MCP server providing Claude with Shodan API access for IP lookups, service discovery, and vulnerability scanning. Supports stdio (Claude Desktop), streamable HTTP (recommended for HTTP), and SSE (legacy) transports.

## Commands

- `poetry install` — install dependencies
- `poetry run python -m shodan_mcp` — run server (stdio transport)
- `poetry run python -m shodan_mcp --transport streamable-http --port 8002` — run server (streamable HTTP, recommended)
- `poetry run python -m shodan_mcp --transport sse --port 8002` — run server (SSE, legacy)
- `poetry run black src/` — format code
- `poetry run pylint src/` — lint code
- `poetry run pytest tests/` — run tests (when tests exist)

## Architecture

```
src/shodan_mcp/
├── __main__.py          # CLI entrypoint, transport selection (stdio / streamable-http / sse)
├── server.py            # Low-level MCP server (stdio transport)
├── fastmcp_instance.py  # Shared FastMCP instance + run_kwargs for transport config
├── server_fastmcp.py    # FastMCP server (HTTP transports)
├── tools_fastmcp.py     # FastMCP adapter layer wrapping tool classes
├── client.py            # ShodanClient wrapper around shodan library
├── validators.py        # Input validation (IP, query, limit)
├── formatters.py        # Response formatting to MCP TextContent
├── logging_config.py    # Dual logging: Python stdlib + MCP protocol
└── tools/               # One module per tool, each with get_schema() + execute()
    ├── host_lookup.py   # shodan_host_lookup — IP address investigation
    ├── search.py        # shodan_search — device/service discovery
    ├── count.py         # shodan_count — result counting without data fetch
    └── info.py          # shodan_info — API account/credits status
```

## Key Patterns

- **Tool registry**: `server.py` maps tool names to tool classes in `TOOLS` dict. New tools: add a class in `tools/`, register in the dict, and add a FastMCP wrapper in `tools_fastmcp.py`.
- **Validation returns tuples**: validators return `(is_valid, error_message)` — check `is_valid` before proceeding.
- **`validate_limit` clamps** rather than rejecting — out-of-range values are silently clamped to `[min_val, max_val]`.
- **ShodanClient.from_environment()** returns `None` on failure (missing API key, bad key) — all callers must check for `None`.
- **Triple transport**: stdio server uses low-level `mcp` SDK; HTTP transports (streamable-http and SSE) use `fastmcp` >=2.14.5. Both expose the same 4 tools. The FastMCP adapter in `tools_fastmcp.py` re-parses TextContent back to dicts — this is a known area for improvement.
- **Transport config**: `fastmcp_instance.py` stores a `run_kwargs` dict populated by `configure(host, port)`. These are passed to `mcp.run(transport=..., **run_kwargs)` at startup. FastMCP 2.x deprecated `mcp.settings.host/port` — host and port must be passed directly to `mcp.run()`.
- **Formatters produce TextContent** with a markdown header + JSON body. The `tools_fastmcp.py` adapter strips the header and parses JSON back out.

## Code Style

- Python >=3.13, <4.0, type hints on all function signatures
- Black for formatting, Pylint for linting
- Comprehensive docstrings with Args/Returns/Examples on all public methods
- Use `logging_config.setup_logging()` for new loggers, not raw `logging.getLogger()`
- Errors return `format_error()` TextContent, never raise through tool boundaries

## Known Issues

- ShodanClient methods are synchronous — they block the event loop when called from `tools_fastmcp.py` (the `_execute_tool` helper awaits `tool_class.execute()`, but the underlying `client.host()`, `client.search()`, etc. are sync). Wrapping with `asyncio.to_thread()` or building an async client would fix this for concurrent SSE/streamable-http use
- IPv6 addresses not supported (validator rejects them)
- Test suite covers validators and formatters; tool classes and client not yet tested

## Environment

- Requires `SHODAN_API_KEY` in `.env` — get from https://account.shodan.io/
- Optional: `SHODAN_MCP_LOG_LEVEL` and `SHODAN_MCP_PROTOCOL_LOG_LEVEL` (default: INFO)

## Dependencies

- `mcp` (>=1.10.1, <2.0.0) — MCP SDK
- `fastmcp` (>=2.14.5, <3.0.0) — FastMCP framework
- `shodan` (>=1.31.0) — Shodan Python library
- `python-decouple` (>=3.8) — env var management
