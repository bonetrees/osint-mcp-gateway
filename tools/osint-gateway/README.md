# OSINT Gateway

MCP gateway that aggregates six OSINT backend servers (Shodan, DNS OSINT, VirusTotal, WHOIS, RIPEStat, OTX) into a single endpoint. Claude connects to one gateway and discovers tools by intent via BM25 search instead of receiving the full 53-tool catalog upfront. The gateway proxies backend tools under namespace prefixes (`shodan_*`, `dns_*`, etc.), monitors backend health in the background, and exposes two local tools for introspection and diagnostics.

## Quick Start

### Docker Compose (recommended)

From the repo root:

```bash
# Start the full stack (gateway + all backends)
docker compose up --build

# Health check
curl http://localhost:9000/health
```

The gateway is available at `http://localhost:9000/mcp`. Clients see four tools — `search_tools`, `call_tool`, `list_backends`, `gateway_status` — and discover the full 53-tool catalog (51 proxied across 6 backends + 2 local) via search.

### Claude Desktop

With the gateway running via Docker Compose, add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "osint-gateway": {
      "command": "/usr/local/bin/npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://localhost:9000/mcp"
      ]
    }
  }
}
```

`mcp-remote` bridges stdio (Claude Desktop) to streamable-http (gateway). The four visible tools appear; backend tools are discovered through `search_tools` and invoked via `call_tool`.

### Local Development

```bash
cd tools/osint-gateway
poetry install

# Start (requires backends running separately)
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
├── __main__.py            # CLI entrypoint (transport, host, port, health-interval)
└── tools/
    ├── __init__.py        # Imports local tools (triggers registration)
    ├── list_backends.py   # Introspection: backend topology, health, and tool counts (use `search_tools` for tool-level discovery)
    └── gateway_status.py  # Diagnostics: per-backend health state
```

The gateway uses `create_proxy()` + `mount(namespace=...)` to proxy each backend, and `BM25SearchTransform` to expose the catalog via search. Proxy connections are lazy — down backends don't crash the gateway at startup. The BM25 index builds on the first search after gateway startup. If a backend changes its tool descriptions upstream, restart the gateway so it can re-fetch the catalog; the index is then rebuilt on the first search after the restart.

A `HealthMonitor` runs in the background (default: 60s interval), checking each backend's `/health` endpoint. Health state is exposed through the `gateway_status` local tool.

## Configuration

| Environment Variable | Default | Description |
|----------------------|---------|-------------|
| `SHODAN_MCP_URL` | `http://shodan:8000/mcp` | Shodan backend MCP endpoint |
| `DNS_MCP_URL` | `http://dns-osint:8000/mcp` | DNS OSINT backend MCP endpoint |
| `VT_MCP_URL` | `http://virustotal:8000/mcp` | VirusTotal backend MCP endpoint |
| `WHOIS_MCP_URL` | `http://whois:8000/mcp` | WHOIS backend MCP endpoint |
| `RIPESTAT_MCP_URL` | `http://ripestat:8000/mcp` | RIPEStat backend MCP endpoint |
| `OTX_MCP_URL` | `http://otx:8000/mcp` | AlienVault OTX backend MCP endpoint |
| `GATEWAY_LOG_LEVEL` | `INFO` | Log level (DEBUG, INFO, WARNING, ERROR) |

### CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--transport` | `streamable-http` | MCP transport (`streamable-http`, `sse`, `stdio`) |
| `--host` | `0.0.0.0` | Host to bind to |
| `--port` | `9000` | Port to listen on |
| `--health-interval` | `60` | Health check interval in seconds (0 to disable) |

## Tool Inventory

53 tools total: 2 local + 51 proxied from 6 backends (Shodan 4, DNS OSINT 7, VirusTotal 6, WHOIS 4, RIPEStat 22, OTX 8).

**How clients reach these tools.** With BM25 active, the MCP-visible surface is just `search_tools`, `call_tool`, `list_backends`, and `gateway_status`. Backend tools are discovered via `search_tools(query="...")` and invoked via `call_tool(name="shodan_host_lookup", arguments={...})`. They can also be called directly by namespaced name — the transform controls discovery, not access.

For tool-level discovery and descriptions, use `search_tools`. Use `list_backends` for backend topology, per-backend `tool_count`, and health (no tool names or descriptions are returned). Per-backend tool definitions live in each backend's source under `tools/{backend}-mcp/src/`.

### Local Tools

| Tool | Description |
|------|-------------|
| `list_backends` | Backend topology + per-backend `tool_count` (from config) + health status |
| `gateway_status` | Per-backend health diagnostics (status, last check, errors) |
| `search_tools` | (synthetic) BM25 search across the full backend catalog |
| `call_tool` | (synthetic) Invoke any backend tool by namespaced name |

## Development

```bash
cd tools/osint-gateway
poetry install

# Run tests
poetry run pytest tests/ -v

# Format
poetry run black src/ tests/

# Lint
poetry run pylint src/osint_gateway/

# Run locally
poetry run python -m osint_gateway --port 9000
```

## Docker

The Dockerfile uses a multi-stage build:

1. **Builder** — exports Poetry dependencies to `requirements.txt` (no dev deps)
2. **Runtime** — `python:3.13-slim`, non-root `appuser`, `read_only: true` in compose

Internal port 8000 (compose maps to external 9000). Health check via `/health`.

```bash
# Build image
docker build -t osint-gateway tools/osint-gateway/

# Run standalone (backends must be reachable)
# On Linux, add: --add-host=host.docker.internal:host-gateway
docker run -p 9000:8000 \
  -e SHODAN_MCP_URL=http://host.docker.internal:9102/mcp \
  -e DNS_MCP_URL=http://host.docker.internal:9104/mcp \
  -e VT_MCP_URL=http://host.docker.internal:9103/mcp \
  -e WHOIS_MCP_URL=http://host.docker.internal:9105/mcp \
  -e RIPESTAT_MCP_URL=http://host.docker.internal:9106/mcp \
  -e OTX_MCP_URL=http://host.docker.internal:9107/mcp \
  osint-gateway
```
