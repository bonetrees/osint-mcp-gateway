# OSINT Gateway

MCP gateway that aggregates Shodan, DNS OSINT, and VirusTotal backend servers into a single endpoint. Claude connects to one gateway instead of three separate servers.

## Commands

```bash
# Install
cd tools/osint-gateway && poetry install

# Test
poetry run pytest tests/ -v

# Lint
poetry run black src/ tests/ --check
poetry run pylint src/osint_gateway/

# Run
poetry run python -m osint_gateway --transport streamable-http --port 9000
```

## Architecture

```
src/osint_gateway/
├── __init__.py            # Version metadata
├── logging_config.py      # Centralized logging (GATEWAY_LOG_LEVEL env var)
├── backends.py            # BACKENDS dict — single source of truth for topology
├── health.py              # HealthMonitor — async background health checks
├── gateway.py             # FastMCP instance + composition + lifespan
├── __main__.py            # CLI entrypoint (argparse: transport, host, port, health-interval)
└── tools/
    ├── __init__.py         # Imports local tools (triggers registration)
    ├── list_backends.py    # Introspection: backends + tools overview
    └── gateway_status.py   # Diagnostics: per-backend health state
```

## Key Patterns

### Backend Topology (`backends.py`)
- `BACKENDS` dict is the single source of truth — gateway, health monitor, and tools iterate it
- URLs configurable via env vars (`SHODAN_MCP_URL`, `DNS_MCP_URL`, `VT_MCP_URL`)
- Defaults use docker-compose service names: `http://shodan:8000/mcp`, etc.
- `get_health_url(key)` derives `/health` from `/mcp` URL

### Health Monitor (`health.py`)
- `HealthMonitor(interval=60, timeout=5.0)` — async background task
- `start()` is idempotent (no-op if already running), creates httpx client + runs initial check
- `stop()` cancels task and closes client, resets both to `None`
- `_check_one()` guards against `None` client with `RuntimeError`
- State per backend: `status` (unknown/up/down), `last_check`, `last_error`
- Transition logging: initial state at INFO, UP/DOWN changes at WARNING, no log when unchanged
- Properties: `state` (read-only copy), `all_healthy`, `summary`
- `interval=0` disables periodic loop (used in tests)

### Gateway Composition (`gateway.py`)
- `FastMCP("OSINT Gateway")` with `gateway_lifespan` managing HealthMonitor lifecycle
- `/health` route via `@gateway.custom_route("/health")` — FastMCP does NOT auto-expose this
- Module-level mount loop: `FastMCP.as_proxy(url)` + `mount(proxy, prefix=key)` for each backend
- `as_proxy()` is lazy — no connection at mount time, safe for degraded startup
- `get_health_monitor(ctx)` extracts from `ctx.request_context.lifespan_context["health_monitor"]`
- `configure(host, port, health_interval)` sets `run_kwargs` and `_health_interval` before `run()`

### Local Tools (`tools/`)
- Registered directly on the `gateway` FastMCP instance (not proxied)
- Access health state via `get_health_monitor(ctx)` from `gateway.py`
- `list_backends`: calls `gateway.get_tools()` (server-side API, returns `dict[str, Tool]`), filters by prefix to build per-backend tool lists, overlays health status
- `gateway_status`: reads HealthMonitor state, derives overall status (healthy/degraded/all_down)
- Both return dicts — FastMCP serializes to JSON. Designed as read-only status helpers, but gateway misconfiguration (missing lifespan context) can still surface as errors.
- Annotations: `readOnlyHint=True`, `openWorldHint=False`
- Note: `FastMCP.get_tools()` is the server-side method; `Client.list_tools()` is client-side

### CLI (`__main__.py`)
- argparse: `--transport` (streamable-http), `--host` (0.0.0.0), `--port` (9000), `--health-interval` (60)
- Deferred imports: `gateway` imported inside `main()` to control module-level mount logging
- Security warning logged when host is not loopback
- `tools` package imported for side-effect registration

### Testing
- `httpx.MockTransport` with handler functions for health check simulation
- `monkeypatch` on `httpx.AsyncClient` for lifecycle tests that exercise `start()`/`stop()`
- `caplog` + temporary `propagate=True` for log assertion (save/restore original value)
- 40 tests: 26 health (8 classes) + 14 gateway (4 classes)

## Implementation Status

| Phase | Status | PR |
|-------|--------|----|
| 1 — Scaffold | Complete | #35 |
| 2 — Health Monitor | Complete | #36 |
| 3 — Gateway Composition + CLI | Complete | #37 |
| 4 — Local Tools | Complete | #38 |
| 5 — Tests | Complete | #39 |
| 6 — Docker + Docs | Complete | #40 |

## Docker

- **Dockerfile** follows the `dns-osint-mcp` pattern: multi-stage build, `python:3.13-slim`, non-root `appuser`
- **Internal port 8000** — compose maps externally to 9000. `__main__.py` defaults to 9000 for local dev; Docker overrides via CMD
- **`read_only: true`** in compose for security
- **HEALTHCHECK** uses `urllib.request.urlopen('http://localhost:8000/health')` — `/health` registered via `@gateway.custom_route` in `gateway.py`

```bash
# Full stack
docker compose up --build

# Gateway only (backends must be running)
docker compose up --build osint-gateway

# Health check
curl http://localhost:9000/health

# Build image standalone
docker build -t osint-gateway tools/osint-gateway/
```

## Gotchas

- **`setup_logging()` sets `propagate=False`** — pytest's `caplog` won't capture logs unless you temporarily set `propagate=True` on the logger. Always save/restore the original value.
- **Black vs pylint on broad except** — Black may split `except Exception as exc:` across lines, moving the `# pylint: disable` comment to a line pylint doesn't check. Put the disable on the `except (` line.
- **`as_proxy()` is lazy** — no connection at creation time. Safe for module-level mounting. Down backends don't crash the gateway.
