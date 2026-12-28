# OSINT Gateway

MCP gateway that aggregates six OSINT backend servers (Shodan, DNS OSINT, VirusTotal, WHOIS, RIPEStat, OTX) into a single endpoint. Claude connects to one gateway and discovers tools by intent via BM25 search instead of receiving the full 53-tool catalog up front.

## Commands

```bash
# Install
cd tools/osint-gateway && poetry install

# Test (50 unit + 3 BM25 corpus tests; corpus tests skip if gateway isn't running)
poetry run pytest tests/ -v

# Check that every backend tool is findable through a running gateway
poetry run python scripts/check_catalog.py

# Lint
poetry run black src/ tests/ scripts/ --check
poetry run pylint src/osint_gateway/ scripts/

# Run
poetry run python -m osint_gateway --transport streamable-http --port 9000
```

## Architecture

```
src/osint_gateway/
├── __init__.py            # Version metadata
├── logging_config.py      # Centralized logging (GATEWAY_LOG_LEVEL env var)
├── backends.py            # BACKENDS dict — single source of truth for topology + tool_count
├── health.py              # HealthMonitor — async background health checks
├── gateway.py             # FastMCP instance + composition + lifespan + BM25SearchTransform
├── __main__.py            # CLI entrypoint (argparse: transport, host, port, health-interval)
└── tools/
    ├── __init__.py         # Imports local tools (triggers registration)
    ├── list_backends.py    # Introspection: backends + health + tool_count from config
    └── gateway_status.py   # Diagnostics: per-backend health state
```

## How It Works

1. `FastMCP("OSINT Gateway", ...)` is constructed with a `BM25SearchTransform` and a `gateway_lifespan` that runs the HealthMonitor.
2. The constructor passes `transforms=[BM25SearchTransform(max_results=8, always_visible=["list_backends", "gateway_status"])]`.
3. The module-level mount loop calls `create_proxy(url)` + `gateway.mount(proxy, namespace=key)` for each backend. `create_proxy()` is lazy — no connection at mount time, so down backends don't crash the gateway.
4. `BM25SearchTransform` builds its index lazily on the first search after gateway startup. For upstream backend changes (e.g. backend tool descriptions edited), restart the gateway so the proxies re-fetch the catalog; the index then rebuilds on the next search. See the "Stale BM25 index after backend rebuild" gotcha for the operational flow.
5. `/health` is registered via `@gateway.custom_route("/health")` for Docker HEALTHCHECK and orchestrator probes.
6. The HealthMonitor runs on its own task during the lifespan; tools access it via `get_health_monitor(ctx)`.
7. `BM25SearchTransform` replaces the full tool catalog with two synthetic tools (`search_tools`, `call_tool`). `list_backends` and `gateway_status` are pinned as always-visible. The 51 backend tools are hidden from `list_tools()` but remain fully callable — both via the `call_tool` proxy (Path A: `search_tools` → `call_tool`) and directly by name (Path B: a known tool name skips the proxy and is invoked directly). Both paths run through the same registration/auth pipeline; the transform controls discovery, not access.
8. `list_backends` returns topology + health + tool counts (no per-backend tool name lists). Counts are hardcoded in `BACKENDS` in `backends.py` and updated when backends ship new tools. Discovery happens via `search_tools`.

## Key Patterns

### Backend Topology (`backends.py`)

- `BACKENDS` dict is the single source of truth — gateway, health monitor, and tools iterate it
- Each entry carries `url`, `display_name`, `description`, and `tool_count`. `tool_count` is the per-backend authoritative count and is summed (plus `LOCAL_TOOL_COUNT = 2`) to produce `total_tools`
- URLs configurable via env vars (`SHODAN_MCP_URL`, `DNS_MCP_URL`, `VT_MCP_URL`, `WHOIS_MCP_URL`, `RIPESTAT_MCP_URL`, `OTX_MCP_URL`)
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

- `FastMCP("OSINT Gateway", lifespan=..., transforms=[BM25SearchTransform(...)])` constructor
- `/health` route via `@gateway.custom_route("/health")` — FastMCP does NOT auto-expose this
- Module-level mount loop: `create_proxy(url)` (imported from `fastmcp.server`) + `gateway.mount(proxy, namespace=key)` for each backend
- `create_proxy()` is lazy — no connection at mount time, safe for degraded startup
- `get_health_monitor(ctx)` extracts from `ctx.request_context.lifespan_context["health_monitor"]`
- `configure(host, port, health_interval)` sets `run_kwargs` and `_health_interval` before `run()`

### Tool Discovery (BM25)

> **Naming note:** docs in this repo refer to the catalog enumeration both as `tools/list` (the MCP JSON-RPC method name, used in protocol-level prose like the project root `CLAUDE.md` and `MCP_SERVER_TEMPLATE.md`) and as `list_tools()` (the FastMCP Python API, used in this file and other code-adjacent prose). They mean the same thing — the call clients make to enumerate the tool catalog.

- `BM25SearchTransform` (FastMCP 3.2.4+) indexes proxied tool **names**, **descriptions**, and **parameter names/descriptions**. Tool tags are NOT indexed — they're useful for `Visibility` transforms but invisible to BM25.
- Tokenizer is lowercase + alphanumeric split + filter ≤1-char tokens; **no stemming**, no synonym expansion. Authoritative reference: `fastmcp/server/transforms/search/bm25.py`.
- `always_visible=["list_backends", "gateway_status"]` pins both local tools so Claude has orientation without searching.
- `max_results=8` accommodates cross-backend overlap (e.g. IP enrichment from Shodan + OTX + VirusTotal).
- **Two call paths**: clients can call discovered tools either via the `call_tool` proxy (Path A: `search → call_tool`) or directly by name (Path B). Both go through the same pipeline. Direct calls work even when a tool is hidden from `list_tools()` — the transform controls discovery, not access.
- **Description enrichment** is part of every backend's tool docstring contract: include linguistic variants (singular / plural, present / past) and OSINT synonyms (PTR / reverse DNS, CIDR / prefix, ASN / autonomous system, pulse / threat report, etc.). The corpus at `tests/data/bm25_query_corpus.yaml` is the regression test for this contract.

### Local Tools (`tools/`)

- Registered directly on the `gateway` FastMCP instance (not proxied)
- Access health state via `get_health_monitor(ctx)` from `gateway.py`
- `list_backends`: returns topology + health + `tool_count` from `BACKENDS` config. Does NOT call FastMCP introspection (in 3.x `get_tools()` is removed and `list_tools()` is BM25-filtered anyway). Counts are maintained alongside descriptions per backend — same maintenance moment.
- `gateway_status`: reads HealthMonitor state, derives overall status (healthy/degraded/all_down)
- Both return dicts — FastMCP serializes to JSON. Designed as read-only status helpers, but gateway misconfiguration (missing lifespan context) can still surface as errors.
- Annotations: `readOnlyHint=True`, `openWorldHint=False`

### CLI (`__main__.py`)

- argparse: `--transport` (streamable-http), `--host` (0.0.0.0), `--port` (9000), `--health-interval` (60)
- Deferred imports: `gateway` imported inside `main()` to control module-level mount logging
- Security warning logged when host is not loopback
- `tools` package imported for side-effect registration

### Testing

- `httpx.MockTransport` with handler functions for health check simulation
- `monkeypatch` on `httpx.AsyncClient` for lifecycle tests that exercise `start()`/`stop()`
- `caplog` + temporary `propagate=True` for log assertion (save/restore original value)
- `composition_client` fixture builds a test gateway with the same BM25 transform plus stub `list_backends` / `gateway_status` tools so `always_visible` has something to pin. Mock backends are mounted directly (not via `create_proxy`) so their tools are reachable without a network handshake.
- Empty BM25 search results surface via `result.structured_content["result"]`, not `content[0].text` (content is empty when there are no hits).
- 50 unit tests + 3 corpus tests in four modules: `tests/test_gateway.py` (TestComposition, TestGatewayStatus, TestListBackends, TestUnreachableProxyBehavior, TestToolSearch), `tests/test_health.py` (HealthMonitor), `tests/test_check_catalog.py` (catalog check) and `tests/test_bm25_corpus.py` (corpus regression).

## Docker

- **Dockerfile** follows the `dns-osint-mcp` pattern: multi-stage build, `python:3.13-slim`, non-root `appuser`. FastMCP version flows from `pyproject.toml` → `poetry.lock` → exported `requirements.txt` — no version pinning in the Dockerfile itself.
- **Internal port 8000** — compose maps externally to 9000. `__main__.py` defaults to 9000 for local dev; Docker overrides via CMD
- `read_only: true` in compose for security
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

- `setup_logging()` **sets** `propagate=False` — pytest's `caplog` won't capture logs unless you temporarily set `propagate=True` on the logger. Always save/restore the original value.
- **Black vs pylint on broad except** — Black may split `except Exception as exc:` across lines, moving the `# pylint: disable` comment to a line pylint doesn't check. Put the disable on the `except (` line.
- `create_proxy()` **is lazy** — no connection at creation time. Safe for module-level mounting. Down backends don't crash the gateway.
- `gateway.list_tools()` **is BM25-filtered** — server-side enumeration only returns synthetic + pinned tools, not the full namespaced catalog. The 2.x `get_tools()` API is removed in 3.x. `list_backends` therefore reads `tool_count` from `BACKENDS` config rather than introspecting the live catalog.
- **Empty BM25 search results** — when no tools match, `result.content` is empty (`[]`) and the empty list is in `result.structured_content["result"]`. Test assertions that parse `content[0].text` will hit `IndexError`.
- **Stale BM25 index after backend rebuild** — when a backend's tool descriptions change, restart the gateway container so its BM25 index re-fetches the upstream catalog (`docker compose restart osint-gateway`). The index rebuilds on first search.
- `tool_count` **drift** — counts in `BACKENDS` can fall out of sync if a backend ships a new tool without updating the gateway. Treat `tool_count` as part of the same maintenance moment as descriptions: update both when a backend adds or removes tools, along with `EXPECTED_TOOLS` in `scripts/check_catalog.py` (a unit test fails if the counts disagree).
- **Green health, empty search** — `/health` and `gateway_status` only show that containers are up. A FastMCP 4.x gateway in front of 3.x backends stays green while clients on the newer protocol see no backend tools. Run `scripts/check_catalog.py` after changing FastMCP versions.
