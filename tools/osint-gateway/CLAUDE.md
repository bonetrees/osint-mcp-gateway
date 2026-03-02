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

# Run (once Phase 3 is complete)
poetry run python -m osint_gateway --transport streamable-http --port 9000
```

## Architecture

```
src/osint_gateway/
├── __init__.py            # Version metadata
├── logging_config.py      # Centralized logging (GATEWAY_LOG_LEVEL env var)
├── backends.py            # BACKENDS dict — single source of truth for topology
├── health.py              # HealthMonitor — async background health checks
├── gateway.py             # (Phase 3) FastMCP instance + composition
├── __main__.py            # (Phase 3) CLI entrypoint
└── tools/
    ├── __init__.py         # (Phase 4) Tool registration
    ├── list_backends.py    # (Phase 4) Enumerate backends + tools
    └── gateway_status.py   # (Phase 4) Health state for Claude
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

### Testing
- `httpx.MockTransport` with handler functions for health check simulation
- `monkeypatch` on `httpx.AsyncClient` for lifecycle tests that exercise `start()`/`stop()`
- `caplog` + temporary `propagate=True` for log assertion (save/restore original value)
- 26 tests across 8 classes

## Implementation Status

| Phase | Status | PR |
|-------|--------|----|
| 1 — Scaffold | Complete | #35 |
| 2 — Health Monitor | Complete | #36 |
| 3 — Gateway Composition + CLI | In Progress | — |
| 4 — Local Tools | Not Started | — |
| 5 — Tests | Not Started | — |
| 6 — Docker + Docs | Not Started | — |

## Gotchas

- **`setup_logging()` sets `propagate=False`** — pytest's `caplog` won't capture logs unless you temporarily set `propagate=True` on the logger. Always save/restore the original value.
- **Black vs pylint on broad except** — Black may split `except Exception as exc:` across lines, moving the `# pylint: disable` comment to a line pylint doesn't check. Put the disable on the `except (` line.
- **`as_proxy()` is lazy** — no connection at creation time. Safe for module-level mounting. Down backends don't crash the gateway.
