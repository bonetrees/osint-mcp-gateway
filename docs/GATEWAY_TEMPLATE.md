# MCP Gateway Development Template

Reference architecture for building an MCP composition gateway that aggregates multiple backend servers into a single endpoint. Based on the OSINT Gateway v0.1.0 implementation.

This document is a companion to `MCP_SERVER_TEMPLATE.md` — it covers where the gateway diverges from the backend server pattern. For shared conventions (tool naming with `name=`, docstring cross-reference policy, PEP 621 metadata, logging, Docker multi-stage builds), see the backend template.

---

## Design Philosophy

The gateway is **pure routing**. It holds no API keys, makes no direct calls to external services, and stores no state beyond health check status. It exists so investigators connect to one endpoint instead of wiring up multiple backends manually.

**How it differs from backend servers:**

- **No `client.py`** — the gateway doesn't call external APIs. FastMCP's proxy layer handles backend communication.
- **No `validation_types.py`** — local tools have trivial or no parameters.
- **No `_curate_*()` functions** — backends handle response curation. The gateway passes responses through untouched.
- **`gateway.py` instead of `server.py`** — different name signals different role.
- **`backends.py` replaces the client layer** — it defines the backend topology, not API endpoints.
- **`health.py` is unique to the gateway** — the background health monitor is the gateway's primary capability beyond routing.

**What the gateway provides:**
- Single MCP endpoint exposing all backend tools under namespaced names (`shodan_host_lookup`, `dns_query`, `vt_file_report`)
- Local introspection tools (`list_backends`, `gateway_status`)
- Periodic health monitoring with status-transition logging
- Degraded-mode operation — one backend going down doesn't take the gateway offline

**What the gateway does NOT do:**
- Hold API keys (those stay with the backends)
- Curate or transform tool responses (backends handle curation)
- Validate tool inputs (backends handle validation via Pydantic types)
- Implement retry logic for backend failures (FastMCP proxy surfaces errors naturally)

---

## Project Layout

```
gateway-name/
├── CLAUDE.md
├── .claude/settings.json
├── .claudeignore
├── .dockerignore
├── .env.example
├── .gitignore
├── Dockerfile
├── pyproject.toml
├── README.md
├── src/
│   └── package_name/
│       ├── __init__.py           # Package metadata
│       ├── __main__.py           # CLI: --transport, --host, --port, --health-interval
│       ├── gateway.py            # FastMCP instance, mount backends, lifespan, /health route
│       ├── backends.py           # Backend topology: BACKENDS dict, URL config
│       ├── health.py             # HealthMonitor: asyncio task, status tracking
│       ├── logging_config.py     # Centralized logging (same pattern as backends)
│       └── tools/
│           ├── __init__.py       # Imports local tools (triggers registration)
│           ├── list_backends.py  # Introspection: available backends and tools
│           └── gateway_status.py # Diagnostics: per-backend health state
└── tests/
    ├── __init__.py
    ├── test_gateway.py           # Composition wiring tests with mock backends
    └── test_health.py            # HealthMonitor tests with httpx.MockTransport
```

## Package Configuration

```toml
[project]
name = "osint-gateway"
version = "0.1.0"
description = "MCP gateway aggregating OSINT backend servers"
authors = [{name = "bonetrees"}]
license = {text = "MIT"}
readme = "README.md"
requires-python = ">=3.13,<3.14"
dependencies = [
    "fastmcp>=3.2.4,<4.0.0",
    "httpx>=0.28.0,<1.0.0",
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

**Key differences from backend servers:**
- `httpx` is a runtime dependency — used by the health monitor to check backend `/health` endpoints. FastMCP's proxy handles the actual MCP protocol transport internally.
- No domain-specific library (no `vt-py`, `aiodns`, etc.)
- No `python-dotenv` — backend URLs use bare `os.getenv()` with docker-compose defaults.

---

## Backend Topology (`backends.py`)

This module is the single source of truth for what backends exist and how to reach them. Every other gateway module iterates `BACKENDS` — `gateway.py` mounts proxies, `health.py` checks health, local tools build responses. Adding a backend is a one-line dict addition with no code changes elsewhere.

```python
import os
from .logging_config import setup_logging

logger = setup_logging("osint-gateway.backends")

BACKENDS: dict[str, dict] = {
    "shodan": {
        "url": os.getenv("SHODAN_MCP_URL", "http://shodan:8000/mcp"),
        "display_name": "Shodan",
        "description": "Internet-connected device search and host reconnaissance",
        "tool_count": 4,
    },
    "dns": {
        "url": os.getenv("DNS_MCP_URL", "http://dns-osint:8000/mcp"),
        "display_name": "DNS OSINT",
        "description": "DNS record queries, propagation checks, and bulk lookups",
        "tool_count": 7,
    },
}

# Local tools registered directly on the gateway (list_backends, gateway_status).
# Counted in total_tools to reflect the gateway's full capability surface.
LOCAL_TOOL_COUNT = 2
```

**Backend dict fields:**
- `url` — streamable-http MCP endpoint, configurable via env var. Defaults use docker-compose service names and internal port 8000.
- `display_name` — human-readable name for tool responses and logging.
- `description` — one-line capability summary, surfaced by the `list_backends` tool.
- `tool_count` — authoritative count of tools the backend exposes when healthy. Maintained alongside the `display_name`/`description` (same maintenance moment when a backend ships a new tool). The `list_backends` tool reads this value directly rather than introspecting the FastMCP catalog (in 3.x `get_tools()` is removed and `list_tools()` is filtered by `BM25SearchTransform`). `total_tools` is computed as `sum(tool_count) + LOCAL_TOOL_COUNT`.

**URL configuration:** Each backend URL has an env var override with a docker-compose default. Zero-config for `docker compose up` — containers communicate on internal ports using service names. Override per-environment for production (different hostnames, load balancers, service mesh).

**Health URL derivation:** `get_health_url(key)` replaces the `/mcp` path suffix with `/health`. Backend servers expose health at the server root, not under the MCP path. This is a convention — FastMCP does not auto-expose `/health`, so each backend registers it via `@mcp.custom_route("/health")`.

---

## Gateway Core (`gateway.py`)

The composition hub. Creates the gateway FastMCP instance, mounts backend proxies, runs the health monitor in the lifespan, and exposes the `/health` route.

### Composition Pattern

```python
from fastmcp.server import create_proxy
from fastmcp.server.transforms.search import BM25SearchTransform

gateway = FastMCP(
    "OSINT Gateway",
    lifespan=gateway_lifespan,
    transforms=[
        BM25SearchTransform(
            max_results=8,
            always_visible=["list_backends", "gateway_status"],
        ),
    ],
)

# /health route — FastMCP does NOT auto-expose this
@gateway.custom_route("/health", methods=["GET"])
async def health_check(_request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "server": "osint-gateway"})

# Mount backend proxies — create_proxy() is lazy, no connection at mount time
for key, config in BACKENDS.items():
    logger.info("Mounting backend: %s → %s", key, config["url"])
    gateway.mount(create_proxy(config["url"]), namespace=key)
```

`create_proxy(url)` (FastMCP 3.x; replaces the 2.x `FastMCP.as_proxy()` classmethod) creates a proxy that forwards tool calls to the backend at `url`. It returns a `FastMCPProxy` (subclass of `FastMCP`), compatible with `mount()`.

`mount(proxy, namespace=key)` namespaces all tools from the proxy under the given namespace. A backend tool named `host_lookup` becomes `shodan_host_lookup` at the gateway level. This is why backend tools use short names via the `name=` parameter on `@mcp.tool()` — see `MCP_SERVER_TEMPLATE.md` "Tool Naming for Gateway Composition". (FastMCP 2.x used `prefix=` for this parameter; the 3.x rename to `namespace=` reflects MCP convention.)

**Lazy connection:** `create_proxy()` does not connect to the backend at creation time. Connection happens on first tool call. This is critical for degraded-mode startup — the gateway starts even if backends are down. Module-level mounting is safe.

`BM25SearchTransform` replaces the full tool catalog with two synthetic tools (`search_tools`, `call_tool`) and pins anything in `always_visible` to remain in `tools/list`. The 51 namespaced backend tools are hidden from `tools/list` but remain fully callable — both via the `call_tool` proxy (Path A: search → call_tool) and directly by name (Path B). The transform indexes tool names, descriptions, and parameter names/descriptions; tags are not indexed. Tokenizer is lowercase + alphanumeric split + filter ≤1-char tokens, no stemming. See `tools/osint-gateway/CLAUDE.md` "Tool Discovery (BM25)" and `MCP_SERVER_TEMPLATE.md` "Description Enrichment for BM25 Discovery" for full guidance.

`/health` **route:** Registered via `@gateway.custom_route()` because FastMCP does not auto-expose a `/health` endpoint. This route is what the Docker HEALTHCHECK hits. It returns a simple JSON status — it does not check backend health (that's the `HealthMonitor`'s job, exposed via the `gateway_status` tool).

### Lifespan

The gateway lifespan manages the `HealthMonitor` lifecycle. Same pattern as backend servers, but with a health monitor instead of an API client:

```python
@asynccontextmanager
async def gateway_lifespan(server: FastMCP) -> AsyncIterator[dict]:
    monitor = HealthMonitor(interval=_health_interval)
    await monitor.start()
    try:
        yield {"health_monitor": monitor}
    finally:
        await monitor.stop()
```

### `get_health_monitor(ctx)`

Same role as `get_client(ctx)` in backend servers — extracts the lifespan-managed resource from `ctx.request_context.lifespan_context`. Includes type validation via `isinstance` check. Local tools call this instead of accessing the lifespan context directly.

### `configure()` and `run_kwargs`

Same module-level dict pattern as backend servers (see `MCP_SERVER_TEMPLATE.md`), with an additional `health_interval` parameter:

```python
run_kwargs: dict[str, str | int] = {}

def configure(host: str | None = None, port: int | None = None,
              health_interval: int = 60) -> None:
    global _health_interval
    if host is not None:
        run_kwargs["host"] = host
    if port is not None:
        run_kwargs["port"] = port
    _health_interval = health_interval
```

---

## Health Monitoring (`health.py`)

Background asyncio task that periodically checks backend `/health` endpoints and tracks status transitions. The gateway's unique capability beyond routing.

### HealthMonitor Class

```python
class HealthMonitor:
    def __init__(self, interval: int = 60, timeout: float = 5.0): ...
    async def start(self) -> None: ...   # Idempotent — no-op if already running
    async def stop(self) -> None: ...    # Cancels task, closes client, resets to None
    @property
    def state(self) -> dict: ...         # Read-only copy of per-backend status
    @property
    def all_healthy(self) -> bool: ...
    @property
    def summary(self) -> str: ...        # "all healthy" or "degraded: vt down"
```

**State per backend:**

```python
{
    "status": "up",           # "unknown" | "up" | "down"
    "last_check": "2026-03-01T12:00:00+00:00",
    "last_error": None,       # None when healthy, error string when down
}
```

**Key behaviors:**

- **Immediate initial check:** `start()` runs `_check_all()` before starting the periodic loop. The gateway knows backend status from the moment it's ready to serve.
- **Concurrent checks:** `_check_all()` uses `asyncio.gather()` to check all backends in parallel.
- **Status-transition logging:** Only logs when status changes — initial state at INFO, transitions (UP → DOWN, DOWN → UP) at WARNING. No "still down" noise.
- **Idempotent start:** Calling `start()` twice is a no-op. The guard checks `self._client is not None`.
- **Clean shutdown:** `stop()` cancels the background task, closes the httpx client, and resets both to `None`.
- **Interval=0 disables periodic loop:** Used in tests. The initial check still runs.
- **Client guard:** `_check_one()` raises `RuntimeError` if called before `start()`.
- **Read-only state:** The `state` property returns a copy — callers can't mutate internal state.

**Error classification in `_check_one()`:**

- HTTP 200 → `"up"`, no error
- Non-200 HTTP → `"down"`, error = `"HTTP {status_code}"`
- `httpx.ConnectError` → `"down"`, error = `"Connection refused"`
- `httpx.TimeoutException` → `"down"`, error = `"Timeout"`
- Any other exception → `"down"`, error = `str(exc)`

---

## Local Tools

Local tools are registered directly on the gateway's FastMCP instance, not proxied from backends. They provide introspection and diagnostics.

**How they differ from backend tools:**

- Registered on `gateway` (the gateway's FastMCP instance), not `mcp` (the backend's instance)
- Use `get_health_monitor(ctx)` instead of `get_client(ctx)`
- No `_curate_*()` functions — they construct responses directly
- No `ToolError` — they always succeed (health state is always available, even if all backends are down)
- Annotations: `readOnlyHint=True`, `openWorldHint=False` (they query internal state, not external systems)

**`list_backends`:** Orientation tool for the start of an investigation. Returns topology + health + per-backend `tool_count` (no per-backend tool name lists). Counts are hardcoded in `BACKENDS` in `backends.py` and updated when backends ship new tools — same maintenance moment as descriptions. The function does not call FastMCP introspection: in 3.x `get_tools()` is removed, and `list_tools()` is filtered by `BM25SearchTransform` so it never returns the namespaced backend catalog. Tool discovery happens through `search_tools` instead. The `total_tools` field reflects what backends offer when healthy, not what's reachable right now — `status` is the canonical reachability signal per backend.

**`gateway_status`:** Diagnostics tool. Reads `HealthMonitor.state` and derives overall status: `"healthy"` (all up), `"degraded"` (some up, some down/unknown), or `"all_down"` (none up).

**Important API distinction:** Pre-3.x, `gateway.get_tools()` was the server-side method that returned all registered tools, and `Client.list_tools()` was the client-side MCP method. In FastMCP 3.x, `get_tools()` is removed; `gateway.list_tools()` is the equivalent but is filtered by any active transforms. With `BM25SearchTransform`, server-side enumeration only returns synthetic + pinned tools, never the full namespaced catalog. Local tools therefore read configuration directly (e.g., `BACKENDS["shodan"]["tool_count"]`) rather than introspecting the live catalog.

---

## CLI (`__main__.py`)

Same pattern as backend servers with one additional flag:

- `--transport` — `streamable-http` (default), `sse`, `stdio`
- `--host` — default `0.0.0.0` (gateway is typically the entry point, bound to all interfaces)
- `--port` — default `9000` (gateway uses a different port range than backends)
- `--health-interval` — default `60` seconds, `0` to disable periodic checks

**Deferred imports:** `gateway` is imported inside `main()`, not at module level. This controls when the module-level mount loop runs and its log output. The `tools` package is imported after `configure()` to ensure health interval is set before lifespan runs.

**Security warning:** Same loopback detection as backend servers — logs a WARNING when binding to non-loopback addresses.

---

## Testing Strategy

The gateway's test surface is different from backends — there's no API client to mock, no validation types, and no curators. Tests focus on composition wiring and health monitoring.

### Composition Tests (`test_gateway.py`)

Verify that the gateway correctly namespaces tools, routes calls to the right backend, and that local tools work.

**Mock backend pattern:**

```python
def create_mock_backend(name: str, tool_name: str) -> FastMCP:
    server = FastMCP(name)

    @server.tool(name=tool_name)
    async def dummy_tool() -> dict:
        return {"source": name}

    return server


# Mount mock backends on a test gateway
test_gw = FastMCP("Test Gateway")
test_gw.mount(create_mock_backend("Shodan", "host_lookup"), namespace="shodan")
```

**Test categories:**

1. **Composition wiring** — `list_tools()` returns namespaced names, `call_tool()` routes to the correct mock backend, responses pass through intact.
2. **Local tools** — `gateway_status` returns correct overall status for healthy/degraded/all_down states. `list_backends` returns correct structure with per-backend `tool_count` (read from `BACKENDS` config) and health status.
3. **Unreachable backends** — when proxy backends are unreachable, their tools are silently excluded from `list_tools()`, but local tools still work and `list_backends` still shows all backends with health status.

**Testing local tools with health state:** Use a helper that patches `httpx.AsyncClient` with `MockTransport` to control health check responses, sets `_health_interval=0` to disable the periodic loop, and runs the real `gateway_lifespan`. Handler functions (`_ok_handler`, `_error_handler`, `_mixed_handler`) return different HTTP responses to simulate backend states.

### Health Monitor Tests (`test_health.py`)

Test the `HealthMonitor` class independently using `httpx.MockTransport`. This is the gateway's equivalent of the backend template's client tests.

**Test categories:**

1. **Initial state** — all backends `"unknown"` before `start()`, properties report correctly.
2. **All healthy** — after check with 200 responses: all `"up"`, `all_healthy=True`, correct summary.
3. **All down** — HTTP 500, connection refused, timeout: all `"down"` with correct error strings.
4. **State transitions** — unknown→up, up→down, down→up. Verify logging: initial at INFO, transitions at WARNING, no log when unchanged.
5. **State isolation** — `state` property returns a copy, mutations don't affect internal state.
6. **Lifecycle** — `start()` runs initial check, idempotent on double-call, `interval=0` produces no background task, `stop()` cancels task and closes client, `_check_all()` without `start()` raises `RuntimeError`.
7. **Mixed states** — one backend down, others up: `all_healthy=False`, summary contains "degraded".

**Testing gotchas:**

- **`setup_logging()` sets `propagate=False`** — pytest's `caplog` won't capture logs unless you temporarily set `propagate=True` on the logger. Always save/restore the original value.
- **`monkeypatch` on `httpx.AsyncClient`** — lifecycle tests that exercise `start()`/`stop()` need to replace the client constructor, not just inject a transport. Use a factory function that returns a real `AsyncClient` with `MockTransport`.

---

## Docker

The gateway Dockerfile follows the same multi-stage pattern as backend servers (see `MCP_SERVER_TEMPLATE.md` Docker section) with minor differences:

- **No API keys** — the gateway container needs no secrets. Environment variables are limited to backend URLs and log level.
- **Internal port `8000`** — same as backends. Docker-compose maps externally to `9000` for the gateway.
- **`depends_on` for backends** — start-order only, not health-gated. The gateway starts in degraded mode and the health monitor tracks when backends come online.
- **`/health` route** — registered via `@gateway.custom_route()`, not auto-exposed by FastMCP.

### Docker Compose

```yaml
osint-gateway:
  build:
    context: ./tools/osint-gateway
    dockerfile: Dockerfile
  container_name: osint-gateway
  ports:
    - "127.0.0.1:9000:8000"
  environment:
    - GATEWAY_LOG_LEVEL=INFO
    - SHODAN_MCP_URL=http://shodan:8000/mcp
    - DNS_MCP_URL=http://dns-osint:8000/mcp
    - VT_MCP_URL=http://virustotal:8000/mcp
  depends_on:
    - shodan
    - dns-osint
    - virustotal
  read_only: true
  restart: unless-stopped
```

Backend URLs are passed explicitly even though `backends.py` defaults match — this makes the topology visible in the compose file rather than hidden in code. Localhost binding (`127.0.0.1:`) prevents external access; the gateway has no built-in authentication.

---

## Adding a Backend (Checklist)

1. Add entry to `BACKENDS` dict in `backends.py` — key, URL env var with docker-compose default, display name, description
2. `gateway.py` auto-mounts it (iterates `BACKENDS`)
3. `health.py` auto-checks it (iterates `BACKENDS`)
4. `list_backends` tool auto-includes it (iterates `BACKENDS`)
5. Add env var to `.env.example`
6. Add service dependency to `docker-compose.yml`
7. Run tests — verify namespace doesn't collide with existing backends
8. Smoke test: `docker compose up`, connect to gateway, verify new backend's tools appear in `list_backends`

---

## Anti-Patterns (Gateway-Specific)

These are in addition to the anti-patterns in `MCP_SERVER_TEMPLATE.md`:

- **Gateway-level response curation.** Backends curate their own responses. If a backend's response isn't shaped right, fix it in the backend — don't add transformation logic to the gateway.
- **Gateway-level input validation.** Same principle — backends own their Pydantic types. The gateway passes parameters through.
- **Eager proxy connection.** `create_proxy()` is lazy. Don't add try/except around `mount()` — it can't fail because it doesn't connect. Down backends are detected by the health monitor, not at mount time.
- **On-demand health checks in tool calls.** Health checks run on a timer in the background. The `gateway_status` tool reads cached state — it never triggers a new check. Adding latency to tool calls for health checks defeats the purpose of background monitoring.
- **Hardcoded backend URLs.** Always use `os.getenv()` with docker-compose defaults. Never put URLs directly in `gateway.py` or the mount loop.
- **Separate gateway implementations per transport.** One `FastMCP` instance, same as backend servers. The gateway supports all three transports through the same CLI flag.
