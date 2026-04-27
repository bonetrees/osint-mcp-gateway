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
- **Search-indexed descriptions.** Backend servers run behind the OSINT Gateway, which uses FastMCP's `BM25SearchTransform` to expose tools by search rather than a flat catalog. Tool names, descriptions, and parameter names/descriptions are all search-indexed; tool tags are not. The tokenizer doesn't stem, so docstrings must include linguistic variants and OSINT synonyms explicitly. See "Description Enrichment for BM25 Discovery" below.
- **Gateway-composable by default.** Backend servers are designed to be mounted behind the OSINT Gateway via `create_proxy()` + `mount(namespace=...)`. This means short, unprefixed tool names (the gateway adds the domain namespace), no hardcoded tool name cross-references in docstrings, and clean response shapes that need no gateway-level transformation. See "Tool Naming for Gateway Composition" below.

---

## Transport

**Default to streamable-http.** This is the recommended HTTP transport for FastMCP 2.x and is compatible with Cloud Run, Docker, mcp-remote bridges, and direct client connections.

Support all three transports through a CLI flag:

- `--transport streamable-http` — recommended for HTTP, containerized, and cloud deployments (endpoint: `/mcp`)
- `--transport sse` — legacy HTTP transport for older MCP clients (endpoint: `/sse`)
- `--transport stdio` — for direct Claude Desktop integration during local development

All transports use the same FastMCP instance and registered tools. No branching, no separate server implementations.

**Default port:** `8000` for development and as the Docker internal port. Docker-compose maps to the 9100 range externally (e.g., `9102:8000`). The `--port` CLI flag defaults to `8000`.

**Security:** When binding to non-loopback addresses, warn that the HTTP transport has no built-in authentication. API credentials are exposed to anyone who can reach the server.

---

## Project Layout

Use the `src/` layout with PEP 621 `[project]` metadata in `pyproject.toml`:

```
project-name/
├── CLAUDE.md                  # Claude Code project context (see below)
├── .claude/settings.json      # Pre-approved Claude Code commands
├── .claudeignore              # Exclude from Claude Code context
├── .dockerignore              # Exclude from Docker build context
├── .env.example               # Template for required environment variables
├── .gitignore
├── Dockerfile                 # Multi-stage build (see Docker section)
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
│           ├── _curation_helpers.py  # Shared curation logic (optional, see below)
│           ├── tool_one.py    # One tool per file: decorated function + _curate_*()
│           └── tool_two.py
└── tests/
    ├── __init__.py
    ├── conftest.py               # Shared fixtures (optional, see Testing Strategy)
    ├── test_validation_types.py  # Pydantic TypeAdapter tests
    ├── test_curators.py          # Pure function tests for _curate_*()
    ├── test_client.py            # Async client with httpx.MockTransport
    ├── test_health.py            # Health endpoint (Starlette TestClient)
    └── test_tools.py             # Integration: FastMCP Client(mcp) + mock client
```

**Why** `src/` **layout:** Prevents accidental imports of the local package during development. The installed package and the source tree are unambiguously separate.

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
    "fastmcp>=2.14.5,<3.0.0",
    "httpx>=0.28.0,<1.0.0",
    "python-dotenv>=1.0.0,<2.0.0",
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

- `fastmcp >=3.2.4,<4.0.0` — tool annotations, lifespan pattern, streamable-http transport, gateway composition via `create_proxy()` + `mount(namespace=...)`, and BM25-based tool discovery via `BM25SearchTransform`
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

`get_client()` **encapsulates lifespan context access.** Extract the client from `ctx.request_context.lifespan_context["client"]` with try/except and isinstance validation. This isn't a fully public API but is more stable than the internal `_lifespan_result` attribute. All access is isolated in `get_client()` so only that function needs updating when FastMCP provides a public accessor.

**Circular import safety:** `server.py` creates `mcp` and imports `client.py`. Tool modules import `mcp` and `get_client` from `server.py`. `__main__.py` imports `server` first, then `tools` (which triggers registration). The lifespan references the client class but isn't called at import time.

`run_kwargs` **pattern:** Use a module-level dict that `configure()` populates and `__main__.py` unpacks into `mcp.run()`. Transport selection stays in `__main__.py` where CLI args live. Don't use a function that returns a dict — the module-level dict is simpler and keeps all transport logic in one place.

```python
run_kwargs: dict[str, str | int] = {}

def configure(host: str = "127.0.0.1", port: int = 8000) -> None:
    run_kwargs["host"] = host
    run_kwargs["port"] = port
```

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

### Tool Naming for Gateway Composition

Backend tools use short, unprefixed action names as their MCP-facing name. The OSINT Gateway adds the domain namespace when it mounts the server via `create_proxy()` + `mount(namespace=...)`.

**Convention:** Set an explicit `name=` parameter on every `@mcp.tool()` decorator. The MCP-facing name should be the clearest short action name for what the tool does. The Python function name can retain the domain prefix for internal readability.

```python
# MCP-facing name: "host_lookup"
# Gateway-facing name (after mount with namespace="shodan"): "shodan_host_lookup"
@mcp.tool(
    name="host_lookup",
    annotations={"title": "Host Lookup", "readOnlyHint": True, "openWorldHint": True},
    tags={"shodan", "reconnaissance"},
)
async def shodan_host_lookup(ctx: Context, ip: Annotated[IPv4Str, Field(...)]) -> dict:
    ...
```

**Why `name=` is explicit, not derived:** FastMCP derives the MCP tool name from the Python function name by default. Without `name=`, a function called `shodan_host_lookup` becomes MCP tool `shodan_host_lookup`, which the gateway would namespace to `shodan_shodan_host_lookup`. The explicit `name=` breaks this coupling.

**Collision safety:** Short names like `search` may appear in multiple backends. At the gateway level, the prefix disambiguates (`shodan_search`, `vt_search`). In standalone mode, the implicit context of "I'm connected to the Shodan server" makes `search` clear. Prefer specific names (`ip_report`) over generic ones (`lookup`) when possible, but common verbs are fine.

### Docstring Cross-Reference Policy

Tool docstrings must not reference sibling tools by MCP name, because the name differs between standalone and gateway contexts. Describe the **workflow intent** instead.
```python
# BAD — name-dependent, breaks when standalone ("count") vs gateway ("shodan_count")
"""Use `shodan_count` before `shodan_search` to check result volume."""

# GOOD — describes intent, works in any context
"""Check result counts before running full searches to estimate API credit cost."""
```

This produces better LLM-facing guidance regardless of gateway composition — it tells Claude *what to do* rather than *what to call*.

### Description Enrichment for BM25 Discovery

Backend tools run behind the OSINT Gateway. The gateway uses FastMCP's `BM25SearchTransform` to hide the full tool catalog from `tools/list` and expose discovery via `search_tools(query=...)`. Tool docstrings and parameter descriptions are therefore the primary signal an LLM uses to find a tool. They must be written for search.

**What is indexed:**

- Tool name (after tokenization — `shodan_host_lookup` → `[shodan, host, lookup]`)
- Tool description (the docstring)
- Parameter names (after tokenization)
- Parameter descriptions (`Field(description=...)`)

**What is NOT indexed:**

- Tool tags. They're useful for `Visibility` transforms but invisible to BM25 — don't add tags expecting search benefit.

**Tokenizer behavior** (authoritative reference: `fastmcp/server/transforms/search/bm25.py`):

```python
def _tokenize(text: str) -> list[str]:
    """Lowercase, split on non-alphanumeric, filter short tokens."""
    return [t for t in re.split(r"[^a-z0-9]+", text.lower()) if len(t) > 1]
```

That's the entire preprocessing pipeline — no stemming, no lemmatization, no synonym expansion, no stopword removal. `vulnerability` and `vulnerabilities` are different tokens. `query` and `queries` are different tokens.

**Two-pass enrichment:**

**Pass 1 — Linguistic variants (mechanical).** Add inflectional forms where absent. Singular/plural, present/past tense.

```python
# Before
"""Check known vulnerabilities (CVEs) for services on an IP address."""

# After
"""Check known vulnerabilities and vulnerability reports (CVEs) for services on an IP address."""
```

**Pass 2 — Synonym coverage (domain judgment).** Add OSINT synonyms where the same concept is named differently across communities. Don't over-pad — diluting term frequency hurts ranking.

| Concept | Synonyms |
|---------|----------|
| Domain registration | WHOIS, registrar info |
| Vulnerability | CVE, advisory |
| Hash | fingerprint, digest |
| Reverse DNS | PTR record |
| Subdomain | hostname |
| Pulse (OTX) | threat report |
| Network range | prefix, CIDR |
| ASN | autonomous system, AS number |
| RDAP | WHOIS protocol |

**Regression test:** the gateway's BM25 corpus at `tools/osint-gateway/tests/data/bm25_query_corpus.yaml` is a YAML file mapping investigative queries to expected tools. When adding or modifying a backend tool, add queries that exercise the new description and run the corpus tests against a running gateway. Current targets: top-3 ≥ 90% and top-1 ≥ 70%. v0.2.0 ships at 100% / 97.8% across 46 queries. After changing tool descriptions, restart the gateway container so its BM25 index re-fetches the upstream catalog (`docker compose restart osint-gateway`); the index rebuilds on first search.

### Structure

```python
from ..server import mcp, get_client
from ..validation_types import IPv4Str
from ..client import ServiceAPIError

def _curate_result(raw: dict) -> dict:
    """Extract and rename fields from raw API response."""
    ...

@mcp.tool(
    name="tool_action",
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
- Include workflow tips that describe intent, not tool names (see Docstring Cross-Reference Policy above)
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

**Shared curation helpers (`tools/_curation_helpers.py`):** When 2+ tools share extraction or formatting logic (e.g., timestamp formatting, detection stat extraction, CDN pattern detection), factor it into a private `_curation_helpers.py` module in the `tools/` directory. This module is not imported in `tools/__init__.py` (it doesn't register tools), helpers remain pure functions (no async, no context, no side effects), and they're tested alongside other curators in `test_curators.py`. Not every server needs this — Shodan has no shared helpers across its 4 tools, and that's fine. Use when needed, not by default.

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

Five test layers, each with a specific purpose:

### 1. Validation Types (`test_validation_types.py`)

Test Pydantic types via `TypeAdapter.validate_python()` — simulates exactly how FastMCP validates inputs. Cover valid inputs, boundary values, rejection cases, and error messages.

### 2. Curators (`test_curators.py`)

Test `_curate_*()` functions as pure functions. Pass raw API-shaped dicts, assert on output shape. Cover missing fields, empty data, truncation boundaries.

### 3. Client (`test_client.py`)

Test the async client using `httpx.MockTransport` — deterministic, no network. Cover: correct endpoints/params, HTTP error handling (401, 403, 502), JSON parse failures, API-level errors in response body, missing API key behavior, connection errors.

### 4. Tool Integration (`test_tools.py`)

Test the full MCP pipeline using `fastmcp.Client(mcp)` with a mock client. This exercises: FastMCP validation → tool function → `get_client(ctx)` → client call → `_curate_*()` → return dict. Also test error propagation (`ToolError` → `is_error` response) and validation rejection.

**Dynamic mock patching:** Use `pkgutil.iter_modules()` to discover tool submodules and patch `get_client` in each one automatically. New tools get test coverage without updating the fixture.

### 5. Health Endpoint (`test_health.py`)

Test the `/health` HTTP endpoint using Starlette's `TestClient` against the FastMCP ASGI app. Verify: 200 response with status field, correct content type. Lightweight — typically just a few assertions — but catches regressions in the health route that the Docker HEALTHCHECK depends on.

**For non-REST servers:** Replace `httpx.MockTransport` in layer 3 with appropriate mocks for the domain library (e.g., mock DNS resolvers).

**Shared fixtures (`tests/conftest.py`):** Use `conftest.py` for shared pytest fixtures when the server has 3+ tools with similar mock response shapes, the mock client fixture is used across multiple test files, or sample response dicts are large enough to clutter individual test files. Centralise realistic sample responses (e.g., `sample_file_report`), mock client factories, and mock SDK objects here. For smaller servers, inline fixtures in individual test files are fine.

---

## Docker

Every server ships with a `Dockerfile` and `.dockerignore`. Containers are the primary deployment target — the template's cloud-deployable-by-default principle means Docker patterns are as important as code patterns.

### Multi-Stage Build

Use a multi-stage build so Poetry is never installed in the runtime image:

```dockerfile
FROM python:3.13-slim AS builder
WORKDIR /app
RUN pip install "poetry>=2.0,<3.0" poetry-plugin-export
COPY pyproject.toml poetry.lock* ./
RUN poetry export -f requirements.txt --output requirements.txt --without dev

FROM python:3.13-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src
RUN useradd --create-home --shell /bin/bash appuser
COPY --from=builder /app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src/ src/
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=4)"]
CMD ["python", "-m", "package_name", "--transport", "streamable-http", "--host", "0.0.0.0", "--port", "8000"]
```

**Why multi-stage:** `poetry.lock` is the single source of truth for pinned versions. No manual `requirements.txt` regeneration after dependency changes. The builder stage is discarded — Poetry and its plugins never appear in the runtime image.

### Container Conventions

- **Base image:** `python:3.13-slim` — matches the `requires-python` constraint
- **Non-root user:** `appuser` — never run as root in production
- **Environment:** `PYTHONDONTWRITEBYTECODE=1` (no `.pyc` files), `PYTHONUNBUFFERED=1` (immediate log output), `PYTHONPATH=/app/src` (package importable without editable install)
- **Only copy** `src/` — never tests, `.env`, poetry config, or dev tooling. No `pip install .` in the runtime stage — `PYTHONPATH=/app/src` makes the package importable without an editable install or `pyproject.toml` in the image.
- **Internal port:** `8000` — the canonical default, matching `--port` CLI default
- **CMD, not ENTRYPOINT:** `CMD` can be overridden by `docker run` arguments without `--entrypoint`. More flexible for debugging and local development.
- **HEALTHCHECK:** Use stdlib `urllib.request` to hit `/health` — no extra dependencies. 30s interval, 5s timeout, 10s start period, 3 retries.

### `.dockerignore`

```
.git
.env
.env.*
__pycache__
*.pyc
tests/
.venv/
dist/
build/
*.egg-info/
.claude/
.claudeignore
CLAUDE.md
```

### Docker Compose Conventions

Backend servers in the shared `docker-compose.yml` follow these conventions:

- **External ports:** Localhost-bound, 9100 range (e.g., Shodan `127.0.0.1:9102:8000`, VT `127.0.0.1:9103:8000`, DNS `127.0.0.1:9104:8000`). Internal port is always `8000`. Localhost binding prevents external access — these servers have no built-in authentication.
- `read_only: true` — filesystem is read-only in production
- **API keys:** Passed via `environment:` from host env or `.env` file. Never baked into the image.
- `restart: unless-stopped` — auto-restart on failure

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
- **Returning** `{"error": "..."}` **dicts from tools.** The caller can't distinguish errors from data. Raise `ToolError` — FastMCP sets `is_error=True` on the MCP response.
- **Catching bare** `Exception` **and swallowing it.** Hides bugs. Catch domain-specific errors, let unexpected exceptions propagate (FastMCP catches them).
- **Dual server implementations for different transports.** One FastMCP instance serves all transports.
- **Manual input validation in tool bodies.** Use Pydantic `Annotated` types — FastMCP validates before entry.
- **f-strings in logging calls.** Use `%s` lazy formatting.
- **Dev tools in runtime dependencies.** pytest, black, pylint belong in dev dependencies only.
- **stdio-only transport.** Servers must support HTTP for cloud deployment.
- **Missing `name=` on `@mcp.tool()`.** Without an explicit short name, the gateway doubles the prefix (`shodan_shodan_host_lookup`). Always set `name=` to the short action name.
- `[tool.poetry]` **metadata format.** Use PEP 621 `[project]` — it's the standard, and other build tools can read it.
- **Hardcoded tool name cross-references in docstrings.** Names change between standalone (`count`) and gateway (`shodan_count`) contexts. Describe the workflow intent instead. See Docstring Cross-Reference Policy.
- **Relying on tool tags for search.** `BM25SearchTransform` indexes names, descriptions, and parameter names/descriptions — not tags. Tags can stay for `Visibility` transforms or categorization, but they don't surface tools through search. Put discoverable concepts in the description.

---

## Adding a New Tool (Checklist)

 1. Create `src/package_name/tools/new_tool.py`
 2. Import `mcp`, `get_client` from `..server` and validation types from `..validation_types`
 3. Write `_curate_new_result(raw: dict) -> dict`
 4. Write `@mcp.tool(name="short_action")` decorated async function with `Annotated` params, `ToolError` error handling, and an LLM-optimized docstring (no hardcoded tool name cross-references; include linguistic variants and OSINT synonyms for BM25 discovery — see "Description Enrichment for BM25 Discovery")
 5. Add import to `tools/__init__.py` and `__all__`
 6. Add corresponding client method to `client.py` if needed
 7. Add tests: curator in `test_curators.py`, integration in `test_tools.py` (auto-discovered by fixture)
 8. Run `poetry run pytest tests/ && poetry run black src/ && poetry run pylint src/`
 9. Add representative queries for the new tool to `tools/osint-gateway/tests/data/bm25_query_corpus.yaml` and re-run corpus tests against a running gateway
10. Update `CLAUDE.md` architecture map if the tool introduces new patterns