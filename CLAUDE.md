# OSINT MCP Server Project

Monorepo for OSINT and threat intelligence MCP servers. Each server is independently deployable, wraps one intelligence source, and follows a shared architecture template. Servers compose through conversation — Claude calls them naturally during investigations.

## Repo Layout

```
├── CLAUDE.md                          # This file — project-level context
├── docs/
│   ├── MCP_SERVER_TEMPLATE.md         # Canonical architecture template
│   ├── GATEWAY_TEMPLATE.md            # Gateway-specific architecture template
│   └── PROJECT_VISION.md             # "Vibe Investigate" concept
├── docker-compose.yml                 # All servers, localhost-bound ports
├── tools/
│   ├── shodan_mcp/                    # Shodan API — IP/service/vuln lookups
│   │   └── CLAUDE.md                  # Server-specific patterns and gotchas
│   ├── dns-osint-mcp/                 # DNS recon — no API key required
│   │   └── CLAUDE.md
│   ├── vt_mcp/                        # VirusTotal — file/URL/domain/IP intel
│   │   └── CLAUDE.md
│   ├── whois-mcp/                     # WHOIS — RDAP registration + routing data
│   │   └── CLAUDE.md
│   ├── otx-mcp/                       # AlienVault OTX — community threat intel
│   │   └── CLAUDE.md
│   └── osint-gateway/                 # Gateway — aggregates all backends
│       └── CLAUDE.md
└── .env                               # API keys (SHODAN_API_KEY, VT_API_KEY, OTX_API_KEY)
```

Each server has its own `CLAUDE.md` with server-specific commands, architecture map, known issues, and gotchas. Read those when working inside a specific server.

## Server Inventory

| Server | Package | Status | Tools | Port | API Key |
|--------|---------|--------|-------|------|---------|
| Shodan | `shodan_mcp` | v0.4.2 — mature, 93 tests | 4 | 9102 | `SHODAN_API_KEY` |
| DNS OSINT | `dns_osint_mcp` | v0.2.2 — mature, 260 tests | 7 | 9104 | None |
| VirusTotal | `vt_mcp` | v0.2.2 — mature, 186 tests | 6 | 9103 | `VT_API_KEY` |
| WHOIS | `whois_mcp` | v0.1.2 — in progress, 173 tests | 4 | 9105 | None |
| RIPEStat | `ripestat_mcp` | v0.1.2 — complete, 273 tests | 22 | 9106 | None |
| OTX | `otx_mcp` | v0.1.2 — complete, 159 tests | 8 | 9107 | `OTX_API_KEY` |
| **Gateway** | `osint_gateway` | v0.2.0 — BM25 tool search, 47 tests (44 unit + 3 BM25 corpus) | 4 visible (`search_tools`, `call_tool`, `list_backends`, `gateway_status`) over 53-tool catalog (2 local + 51 proxied) | 9000 | None |

**Not started:** URLScan.io, Passive DNS, nmap, amass, Sublist3r

## Cross-Server Conventions

These patterns are shared across all servers. The template (`docs/MCP_SERVER_TEMPLATE.md`) has the full specification with code examples.

### Architecture

- **src/ layout** with PEP 621 `[project]` metadata in `pyproject.toml`
- **One tool per file** in `tools/` directory, each with `@mcp.tool()` function + `_curate_*()` pure function
- **Lifespan-managed clients** — API clients created in FastMCP lifespan, accessed via `get_client(ctx)`
- `get_client(ctx)` extracts from `ctx.request_context.lifespan_context["client"]` with try/except + isinstance check
- **Pydantic Annotated types** for input validation — FastMCP validates before tool entry
- **ToolError for failures** — never return `{"error": ...}` dicts
- **Response curation** — `_curate_*()` functions extract minimal fields, target <2-3KB responses
- **All three transports** — streamable-http (default), sse, stdio via `--transport` CLI flag

### Tool Discovery (BM25 Search)

The OSINT Gateway exposes backend tools through FastMCP's `BM25SearchTransform` — clients call `search_tools(query=...)` to find tools by intent and `call_tool(name=..., arguments=...)` to invoke them. The full 53-tool catalog is hidden from `tools/list`; only `search_tools`, `call_tool`, `list_backends`, and `gateway_status` appear there. Tool docstrings are therefore the primary signal for discovery — they're search-indexed, the LLM never sees them in a flat catalog.

**What is indexed:** tool names, descriptions, and parameter names/descriptions. **Not indexed:** tool tags. The tokenizer is lowercase + alphanumeric split + filter ≤1-char tokens — **no stemming, no synonym expansion**. `vulnerability` and `vulnerabilities` are different tokens.

**Convention for backend tool docstrings:** include linguistic variants (singular/plural, present/past) and OSINT synonyms (PTR/reverse DNS, CIDR/prefix, ASN/autonomous system, pulse/threat report, etc.) explicitly. Don't rely on stemming or LLM phrasing to bridge the gap. The full template guidance with examples lives in `docs/MCP_SERVER_TEMPLATE.md` "Description Enrichment for BM25 Discovery".

**Regression test:** the gateway's BM25 query corpus at `tools/osint-gateway/tests/data/bm25_query_corpus.yaml` is the canonical regression test for description quality. After changing tool descriptions, restart the gateway container so its proxies re-fetch the upstream catalog (`docker compose restart osint-gateway`); the BM25 index then rebuilds on the next search. Re-run the corpus tests against the running gateway (current targets: top-3 ≥ 90%, top-1 ≥ 70%; v0.2.0 ships at 100% / 97.8% over 46 queries).

### Environment and Config

- **Servers requiring API keys** use `python-dotenv`. `load_dotenv(override=True)` in `__main__.py` before any imports that read env vars. Keys read via `os.environ.get()` in `from_environment()`.
- **Keyless servers** (DNS) use bare `os.environ.get()` with defaults. No config library.
- **Do not use python-decouple** — it prioritizes empty shell env vars over `.env` values, which breaks container workflows where keys pass through environment.

### API Key Validation

Two strategies, driven by the underlying client library:

- **Deferred** (httpx wrappers like Shodan): Create client without key, raise on first API call. Server starts and serves /health without credentials.
- **Fail-fast** (SDK wrappers like vt-py): Validate in `from_environment()`, raise `RuntimeError` if missing. SDK requires key at construction.

### Testing

Four core layers in every server, plus an optional fifth:

1. **Validation types** — `TypeAdapter(AnnotatedType).validate_python()`
2. **Curators** — pure function tests, no async or mocks
3. **Client** — `httpx.MockTransport` or SDK-level mocks
4. **Tool integration** — `fastmcp.Client(mcp)` with `get_client` patched via `pkgutil.iter_modules()` auto-discovery
5. **Health endpoint** *(recommended)* — `Starlette TestClient` against the FastMCP ASGI app, asserting the `/health` route the Docker `HEALTHCHECK` depends on. Adopted by OTX and the gateway; backfill into other servers when convenient.

See `docs/MCP_SERVER_TEMPLATE.md` "Testing Strategy" for the full layer-by-layer guidance.

### Docker

- `python:3.13-slim`, non-root `appuser`, `read_only: true` in compose
- Internal port 8000, external ports in 9100 range (see docker-compose.yml)
- `/health` endpoint on every server for HEALTHCHECK and orchestrator probes
- `.env` at repo root, keys passed via `environment:` in compose — never baked into images

## Commands (Project-Level)

```bash
# Start all servers
docker compose up --build

# Start one server
docker compose up --build shodan

# Health check
curl http://localhost:9000/health  # Gateway
curl http://localhost:9102/health  # Shodan
curl http://localhost:9104/health  # DNS
curl http://localhost:9103/health  # VT
curl http://localhost:9105/health  # WHOIS
curl http://localhost:9106/health  # RIPEStat
curl http://localhost:9107/health  # OTX
```

For per-server dev commands (poetry install, test, lint), see each server's `CLAUDE.md`.

### Use prebuilt GHCR images instead of building locally

```bash
# One-time auth (PAT with read:packages, or via gh CLI; username is your own GitHub login)
gh auth refresh -s read:packages && gh auth token | docker login ghcr.io -u "$(gh api user -q .login)" --password-stdin

# Pull the latest published images and bring up the stack (re-run pull to refresh after a new merge)
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml pull
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml up -d

# Pin to a specific build for rollback / reproducibility (Compose pulls the SHA-tagged image on first up)
IMAGE_TAG=<short-sha> docker compose -f docker-compose.yml -f docker-compose.ghcr.yml up -d
```

Images are pushed to `ghcr.io/bonetrees/<service>` by `.github/workflows/build-images.yml` on every merge to `main`. Both `latest` and short-SHA tags are published.

## Working on a Specific Server

```bash
cd tools/shodan_mcp && poetry install && poetry run pytest tests/ -v
cd tools/dns-osint-mcp && poetry install && poetry run pytest tests/ -v
cd tools/vt_mcp && poetry install && poetry run pytest tests/ -v
cd tools/whois-mcp && poetry install && poetry run pytest tests/ -v
cd tools/ripestat-mcp && poetry install && poetry run pytest tests/ -v
cd tools/otx-mcp && poetry install && poetry run pytest tests/ -v
cd tools/osint-gateway && poetry install && poetry run pytest tests/ -v
```

Each server is a standalone Poetry project. Dependencies, tests, and linting are scoped to that server.

## Adding a New Server

1. Copy the structure from an existing server (RIPEStat or OTX are the most recent references)
2. Follow `docs/MCP_SERVER_TEMPLATE.md` for the full pattern (including description enrichment for BM25 discovery — see Cross-Server Conventions above)
3. Add service to `docker-compose.yml` with next available port
4. Create server-specific `CLAUDE.md` with commands, architecture, and gotchas
5. Add representative queries for the new server's tools to `tools/osint-gateway/tests/data/bm25_query_corpus.yaml` to extend regression coverage
6. Update this file's Server Inventory table

## Key Documentation

- **Architecture template:** `docs/MCP_SERVER_TEMPLATE.md` — the canonical reference for all patterns
- **Obsidian vault:** `DevProjects` — PRDs, session logs, implementation phases, and design decisions for each server
- **Per-server docs:** Each server's `CLAUDE.md` and `README.md`

## Style Rules (All Servers)

- Python >=3.13, type hints on all function signatures
- Black for formatting, Pylint for linting
- `%s` lazy formatting in logging calls, not f-strings
- Tool docstrings are LLM-facing: what it does, when to use it, example inputs, tips
- Errors raise `ToolError` from `fastmcp.exceptions`
- Dev dependencies (pytest, black, pylint) never in runtime deps
