# Shodan MCP Server

MCP server providing Claude with Shodan API access for IP lookups, service discovery, and vulnerability scanning. Supports stdio (Claude Desktop) and SSE (HTTP/FastMCP) transports.

## Commands

- `poetry install` — install dependencies
- `poetry run python -m shodan_mcp` — run server (stdio transport)
- `poetry run python -m shodan_mcp --transport sse --port 8002` — run server (SSE transport)
- `poetry run black src/` — format code
- `poetry run pylint src/` — lint code
- `poetry run pytest tests/` — run tests (when tests exist)

## Architecture

```
src/shodan_mcp/
├── __main__.py          # CLI entrypoint, transport selection (stdio vs SSE)
├── server.py            # Low-level MCP server (stdio transport)
├── fastmcp_instance.py  # Shared FastMCP instance (avoids circular imports)
├── server_fastmcp.py    # FastMCP server (SSE transport)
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
- **Dual transport**: stdio server uses low-level `mcp` SDK; SSE server uses `fastmcp`. Both expose the same 4 tools. The FastMCP adapter in `tools_fastmcp.py` re-parses TextContent back to dicts — this is a known area for improvement.
- **Formatters produce TextContent** with a markdown header + JSON body. The `tools_fastmcp.py` adapter strips the header and parses JSON back out.

## Code Style

- Python 3.13+, type hints on all function signatures
- Black for formatting, Pylint for linting
- Comprehensive docstrings with Args/Returns/Examples on all public methods
- Use `logging_config.setup_logging()` for new loggers, not raw `logging.getLogger()`
- Errors return `format_error()` TextContent, never raise through tool boundaries

## Known Issues

- Version mismatch: `pyproject.toml` says 0.3.0, `__init__.py` and `server.py` say 0.1.0 — `pyproject.toml` is the source of truth
- `black` and `pylint` are in runtime dependencies; should be dev dependencies
- ShodanClient methods are synchronous — they block the event loop under concurrent SSE use
- IPv6 addresses not supported (validator rejects them)
- Test suite covers validators and formatters; tool classes and client not yet tested

## Environment

- Requires `SHODAN_API_KEY` in `.env` — get from https://account.shodan.io/
- Optional: `SHODAN_MCP_LOG_LEVEL` and `SHODAN_MCP_PROTOCOL_LOG_LEVEL` (default: INFO)
