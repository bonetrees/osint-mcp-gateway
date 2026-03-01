# MCP Server Development Template

Reference architecture and patterns for building OSINT MCP servers in this project. Based on lessons learned from the Shodan MCP server (v0.4.0) and informed by gaps identified in the DNS OSINT and OTX servers.

This document is for Claude (Code or conversational) — it describes what good looks like so you can build new servers or refactor existing ones to match.

---

## Design Philosophy

Every MCP server in this project is a self-contained, independently deployable service that exposes a focused set of OSINT capabilities through the Model Context Protocol. Servers are designed to work as conversational tools — Claude calls them naturally during investigations.

**Core principles:**

- **One capability domain per server.** Shodan, DNS, OTX, VirusTotal — not "all OSINT in one server."
- **Cloud-deployable by default.** Use streamable-http or SSE transport, not stdio. Servers must work behind Cloud Run, a reverse proxy, or in Docker without modification.
- **Async throughout.** MCP servers handle concurrent tool calls. Blocking the event loop breaks this. All I/O must be async.
- **Validate early, fail clearly.** Bad inputs should never reach business logic. Errors should tell the caller what went wrong and how to fix it.
- **Curate responses.** Raw API responses waste context window. Extract and rename fields into a consistent, minimal shape that LLMs can reason about.

---

## Transport

**Default to streamable-http.** This is the recommended HTTP transport for FastMCP 2.x and is compatible with Cloud Run, Docker, mcp-remote bridges, and direct client connections.

Support all three transports through a CLI flag:

- `--transport streamable-http` — recommended for HTTP, containerized, and cloud deployments (endpoint: `/mcp`)
- `--transport sse` — legacy HTTP transport for older MCP clients (endpoint: `/sse`)
- `--transport stdio` — for direct Claude Desktop integration during local development

All transports use the same FastMCP instance and registered tools. No branching, no separate server implementations.

**Security:** When binding to non-loopback addresses, warn that the HTTP transport has no built-in authentication. API credentials are exposed to anyone who can reach the server.

---

## Project Layout

Use the `src/` layout with PEP 621 `[project]` metadata in `pyproject.toml`:

```
project-name/
├── CLAUDE.md                  # Claude Code project context (see below)
├── .claude/settings.json      # Pre-approved Claude Code commands
├── .claudeignore              # Exclude from Claude Code context
├── .env.example               # Template for required environment variables
├── .gitignore
├── pyproject.toml             # PEP 621 metadata, Poetry build, dev dependencies
├── README.md                  # User-facing setup and usage documentation
├── src/
│   └── package_name/
│       ├── __init__.py        # Package metadata (__version__, __author__)
│       ├── __main__.py        # CLI entrypoint: argparse, transport selection
│       ├── server.py          # FastMCP instance, lifespan, get_client(), configure()
│       ├── client.py          # Async API client (httpx-based or domain-specific)
│       ├── validation_types.py # Pydantic Annotated types for tool parameter validation
│       ├── logging_config.py  # Centralized stdlib logging setup
│       └── tools/
│           ├── __init__.py    # Imports all tool modules (triggers @mcp.tool() registration)
│           ├── tool_one.py    # One tool per file: decorated function + _curate_*()
│           └── tool_two.py
└── tests/
    ├── __init__.py
    ├── test_validation_types.py  # Pydantic TypeAdapter tests
    ├── test_curators.py          # Pure function tests for _curate_*()
    ├── test_client.py            # Async client with httpx.MockTransport
    └── test_tools.py             # Integration: FastMCP Client(mcp) + mock client
```

**Why `src/` layout:** Prevents accidental imports of the local package during development. The installed package and the source tree are unambiguously separate.

**Why one tool per file:** Each tool has its own imports, curator function, logging, and test surface. Adding a tool means adding a file and an import — no merge conflicts, no growing god-modules.

---

## Package Configuration

```toml
[project]
name = "server-name-mcp"
version = "0.1.0"
description = "MCP server for [capability]"
authors = [{name = "bonetrees"}]
license = {text = "MIT"}
readme = "README.md"
requires-python = ">=3.13,<3.14"
dependencies = [
    "fastmcp (>=2.14.5,<3.0.0)",
    "httpx (>=0.28.0,<1.0.0)",
    "python-dotenv (>=1.0.0,<2.0.0)",
]

[build-system]
requires = ["poetry-core>=2.0.0,<3.0.0"]
build-backend = "poetry.core.masonry.api"

[tool.poetry.group.dev.dependencies]
pytest = "^9.0"
black = "^25.1"
pylint = "^3.3"
pytest-asyncio = "^1.0"

[tool.pytest.ini_options]
asyncio_mode = "auto"
```

**Key choices:**
- `fastmcp >=2.14.5` — tool annotations, lifespan pattern, streamable-http transport
- `httpx` — async HTTP client for REST API wrappers (replace with domain-specific library if not wrapping a REST API, e.g., `dnspython` for DNS)
- `python-dotenv` — loads `.env` files via `load_dotenv(override=True)` in `__main__.py` before any imports that read env vars. Keys read via `os.environ.get()` in `from_environment()`. Do not use `python-decouple` — it prioritizes empty shell env vars over `.env` values, which breaks container workflows where keys pass through environment. Keyless servers (e.g., DNS) use bare `os.environ.get()` with defaults and need no config library.
- Dev tools stay in `[tool.poetry.group.dev.dependencies]` — never in runtime dependencies
- `asyncio_mode = "auto"` — eliminates `@pytest.mark.asyncio` boilerplate

---

## Server Core (`server.py`)

This module is the shared hub. Tool modules import from it. `__main__.py` imports it to start the server.

**Responsibilities:**
1. Create the `FastMCP` instance with a lifespan function
2. Expose `get_client(ctx)` to extract the lifespan-managed client
3. Expose `configure(host, port)` and `run_kwargs` for transport setup

```python
# Lifespan pattern — create async resources on startup, tear down on shutdown
@asynccontextmanager
async def service_lifespan(server: FastMCP) -> AsyncIterator[dict]:
    client = ServiceAsyncClient.from_environment()
    async with client:
        yield {"client": client}

mcp = FastMCP("Service Name", lifespan=service_lifespan)
```

**`get_client()` encapsulates lifespan context access.** Extract the client from `ctx.request_context.lifespan_context["client"]` with try/except and isinstance validation. This isn't a fully public API but is more stable than the internal `_lifespan_result` attribute. All access is isolated in `get_client()` so only that function needs updating when FastMCP provides a public accessor.

**Circular import safety:** `server.py` creates `mcp` and imports `client.py`. Tool modules import `mcp` and `get_client` from `server.py`. `__main__.py` imports `server` first, then `tools` (which triggers registration). The lifespan references the client class but isn't called at import time.

---

## API Client (`client.py`)

Wrap external APIs in a dedicated async client class. This is the only module that knows about HTTP endpoints, authentication, and response parsing.

**Pattern:**
- Async context manager (`__aenter__`/`__aexit__`) managing the underlying HTTP session
- `from_environment()` classmethod that reads API keys via `os.environ.get()`
- `_transport` parameter for test injection (httpx.MockTransport)
- Domain-specific error class (e.g., `ShodanAPIError`) with message and status code
- Individual methods per API endpoint returning parsed dicts

**API key validation — two strategies, driven by the underlying client library:**
- **Deferred validation** (default for httpx wrappers): Create the client even without a key, raise on first API call. Allows the server to start and serve `/health` without credentials. Use when the HTTP client doesn't require credentials at construction (e.g., Shodan with httpx).
- **Fail-fast validation** (for SDK wrappers): Validate key presence in `from_environment()` and raise `RuntimeError` if missing or empty. Appropriate when the underlying SDK requires credentials at construction time (e.g., `vt.Client`). In container deployments, a missing key fails immediately with a clear error in logs.

**For non-REST services** (e.g., DNS with `dnspython`): The same pattern applies — wrap the domain library in an async client class with lifespan management. If the library is synchronous, use `anyio.to_thread.run_sync()` to avoid blocking the event loop, but prefer native async libraries when available.

---

## Input Validation (`validation_types.py`)

Define Pydantic `Annotated` types that FastMCP applies automatically before tool functions execute.

**Pattern:**
```python
IPv4Str = Annotated[str, AfterValidator(validate_ipv4)]
QueryStr = Annotated[str, AfterValidator(validate_query)]
ClampedLimit = Annotated[int, AfterValidator(clamp_limit)]
```

**Guidelines:**
- Validators are pure functions: take a value, return the validated value or raise `ValueError`
- Use `AfterValidator` — Pydantic handles type coercion first, then your validator runs
- Clamp rather than reject when reasonable (e.g., limit values)
- Reject with clear error messages that include the invalid input
- Keep flat `Annotated` params on tool functions, not `BaseModel` — this keeps MCP schemas flat and readable for LLM clients
- Test with `TypeAdapter(AnnotatedType).validate_python()` to simulate FastMCP's validation path

---

## Tool Implementation (`tools/*.py`)

Each tool file contains one `@mcp.tool()` decorated async function and one private `_curate_*()` function.

**Structure:**
```python
from ..server import mcp, get_client
from ..validation_types import IPv4Str
from ..client import ServiceAPIError

def _curate_result(raw: dict) -> dict:
    """Extract and rename fields from raw API response."""
    ...

@mcp.tool(
    annotations={"title": "Tool Title", "readOnlyHint": True, "openWorldHint": True},
    tags={"service", "category"},
)
async def tool_name(ctx: Context, param: Annotated[IPv4Str, Field(...)]) -> dict:
    """Docstring optimized for LLM consumption.

    Include: what it does, when to use it, example inputs, tips.
    """
    client = get_client(ctx)
    try:
        raw = await client.api_method(param)
        return _curate_result(raw)
    except ServiceAPIError as e:
        raise ToolError(f"Failed to ...: {e}") from e
```

**Tool docstrings are LLM-facing.** They appear in MCP tool discovery. Write them for an LLM that's deciding which tool to call:
- Lead with what the tool does and what it returns
- List concrete use cases and example queries
- Include tips (e.g., "use shodan_count before large searches")
- Don't duplicate the parameter descriptions — those come from `Field(description=...)`

**Tool annotations:**
- `readOnlyHint=True` for tools that only query (most OSINT tools)
- `openWorldHint=True` for tools that query external systems; `False` for account/config tools
- `tags` for FastMCP categorization

**Response curation:**
- Return dicts, not formatted strings — FastMCP serializes to JSON TextContent
- Extract only fields the LLM needs to reason about
- Rename cryptic API field names to readable ones
- Truncate large fields (e.g., banners to 200 chars)
- Keep response shapes consistent across tools in the same server

**Error handling:**
- Catch domain-specific errors and raise `ToolError` with a human-readable message
- FastMCP converts `ToolError` to `is_error=True` MCP response
- Validation errors are caught by FastMCP before the tool function runs — no manual validation needed

---

## Logging (`logging_config.py`)

Centralized stdlib logging. One function, one env var.

```python
LOG_LEVEL = os.getenv("SERVICE_MCP_LOG_LEVEL", "INFO").upper()

def setup_logging(name: str = "service-mcp") -> logging.Logger:
    ...
```

**Guidelines:**
- Use `%s` lazy formatting in log calls, not f-strings — avoids string construction when the level is filtered out
- Log at INFO: tool invocations, successful results (summary), client lifecycle events
- Log at ERROR: API failures, unexpected exceptions
- Log at DEBUG: raw API responses, detailed parameter values
- Write to stderr — stdout is reserved for MCP protocol messages in stdio transport
- Each module gets its own logger via `setup_logging("service-mcp.module_name")`

---

## Testing Strategy

Four test layers, each with a specific purpose:

### 1. Validation Types (`test_validation_types.py`)
Test Pydantic types via `TypeAdapter.validate_python()` — simulates exactly how FastMCP validates inputs. Cover valid inputs, boundary values, rejection cases, and error messages.

### 2. Curators (`test_curators.py`)
Test `_curate_*()` functions as pure functions. Pass raw API-shaped dicts, assert on output shape. Cover missing fields, empty data, truncation boundaries.

### 3. Client (`test_client.py`)
Test the async client using `httpx.MockTransport` — deterministic, no network. Cover: correct endpoints/params, HTTP error handling (401, 403, 502), JSON parse failures, API-level errors in response body, missing API key behavior, connection errors.

### 4. Tool Integration (`test_tools.py`)
Test the full MCP pipeline using `fastmcp.Client(mcp)` with a mock client. This exercises: FastMCP validation → tool function → get_client(ctx) → client call → _curate_*() → return dict. Also test error propagation (ToolError → is_error response) and validation rejection.

**Dynamic mock patching:** Use `pkgutil.iter_modules()` to discover tool submodules and patch `get_client` in each one automatically. New tools get test coverage without updating the fixture.

**For non-REST servers:** Replace `httpx.MockTransport` in layer 3 with appropriate mocks for the domain library (e.g., mock DNS resolvers).

---

## Claude Code Integration

### CLAUDE.md
Project context file for Claude Code sessions. Keep it focused on what Claude Code needs:
- Commands (install, run, lint, test, format)
- Architecture map (file tree with one-line descriptions)
- Key patterns and conventions (what to do when adding a tool, how errors work)
- Code style rules that linters don't catch
- Known issues and workarounds

**Keep it concise.** Claude Code can follow ~150-200 instructions effectively. Don't duplicate what's in tool schemas, README, or docstrings.

### `.claude/settings.json`
Pre-approve safe commands:
```json
{
  "permissions": {
    "allow": [
      "Bash(poetry install)",
      "Bash(poetry run python -m package_name*)",
      "Bash(poetry run black*)",
      "Bash(poetry run pylint*)",
      "Bash(poetry run pytest*)",
      "Bash(cat *)",
      "Bash(ls *)",
      "Bash(find *)"
    ]
  }
}
```

### `.claudeignore`
Exclude noise from context: `poetry.lock`, `.venv/`, `__pycache__/`, `.env`, `dist/`, `build/`, IDE dirs.

---

## Anti-Patterns to Avoid

These are patterns found in earlier servers that the template explicitly corrects:

- **Synchronous API clients in async tools.** Blocks the event loop. Use `httpx.AsyncClient` or `anyio.to_thread.run_sync()` for sync libraries.
- **Module-level client initialization.** Creates the client at import time with no lifecycle management. Use lifespan instead.
- **Returning raw API responses.** Wastes context window and exposes unstable field names. Curate responses.
- **Returning `{"error": "..."}` dicts from tools.** The caller can't distinguish errors from data. Raise `ToolError` — FastMCP sets `is_error=True` on the MCP response.
- **Catching bare `Exception` and swallowing it.** Hides bugs. Catch domain-specific errors, let unexpected exceptions propagate (FastMCP catches them).
- **Dual server implementations for different transports.** One FastMCP instance serves all transports.
- **Manual input validation in tool bodies.** Use Pydantic `Annotated` types — FastMCP validates before entry.
- **f-strings in logging calls.** Use `%s` lazy formatting.
- **Dev tools in runtime dependencies.** pytest, black, pylint belong in dev dependencies only.
- **stdio-only transport.** Servers must support HTTP for cloud deployment.
- **`[tool.poetry]` metadata format.** Use PEP 621 `[project]` — it's the standard, and other build tools can read it.

---

## Adding a New Tool (Checklist)

1. Create `src/package_name/tools/new_tool.py`
2. Import `mcp`, `get_client` from `..server` and validation types from `..validation_types`
3. Write `_curate_new_result(raw: dict) -> dict`
4. Write `@mcp.tool()` decorated async function with `Annotated` params, `ToolError` error handling, and an LLM-optimized docstring
5. Add import to `tools/__init__.py` and `__all__`
6. Add corresponding client method to `client.py` if needed
7. Add tests: curator in `test_curators.py`, integration in `test_tools.py` (auto-discovered by fixture)
8. Run `poetry run pytest tests/ && poetry run black src/ && poetry run pylint src/`
9. Update CLAUDE.md architecture map if the tool introduces new patterns
