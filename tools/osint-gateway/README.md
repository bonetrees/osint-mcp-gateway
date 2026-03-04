# OSINT Gateway

MCP gateway that aggregates Shodan, DNS OSINT, and VirusTotal backend servers into a single endpoint. Claude connects to one gateway instead of three separate servers. The gateway proxies all backend tools with namespace prefixes, monitors backend health in the background, and exposes two local tools for introspection and diagnostics.

## Quick Start

### Docker Compose (recommended)

From the repo root:

```bash
# Start the full stack (gateway + all backends)
docker compose up --build

# Health check
curl http://localhost:9000/health
```

The gateway is available at `http://localhost:9000/mcp` with all 19 tools.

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

`mcp-remote` bridges stdio (Claude Desktop) to streamable-http (gateway). All 19 tools appear as a single server.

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
    ├── __init__.py         # Imports local tools (triggers registration)
    ├── list_backends.py    # Introspection: backends + tools overview
    └── gateway_status.py   # Diagnostics: per-backend health state
```

The gateway uses `FastMCP.as_proxy()` + `mount()` to proxy each backend with a namespace prefix. Proxy connections are lazy — down backends don't crash the gateway at startup.

A `HealthMonitor` runs in the background (default: 60s interval), checking each backend's `/health` endpoint. Health state is exposed through the `gateway_status` local tool.

## Configuration

| Environment Variable | Default | Description |
|---------------------|---------|-------------|
| `SHODAN_MCP_URL` | `http://shodan:8000/mcp` | Shodan backend MCP endpoint |
| `DNS_MCP_URL` | `http://dns-osint:8000/mcp` | DNS OSINT backend MCP endpoint |
| `VT_MCP_URL` | `http://virustotal:8000/mcp` | VirusTotal backend MCP endpoint |
| `GATEWAY_LOG_LEVEL` | `INFO` | Log level (DEBUG, INFO, WARNING, ERROR) |

### CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--transport` | `streamable-http` | MCP transport (`streamable-http`, `sse`, `stdio`) |
| `--host` | `0.0.0.0` | Host to bind to |
| `--port` | `9000` | Port to listen on |
| `--health-interval` | `60` | Health check interval in seconds (0 to disable) |

## Tool Inventory

19 tools total: 2 local + 17 proxied from 3 backends.

### Local Tools

| Tool | Description |
|------|-------------|
| `list_backends` | List all backends with their tools and health status |
| `gateway_status` | Per-backend health diagnostics (status, last check, errors) |

### Shodan (prefix: `shodan_`)

| Tool | Description |
|------|-------------|
| `shodan_host_lookup` | IP address reconnaissance — open ports, services, vulns |
| `shodan_search` | Search Shodan for internet-connected devices |
| `shodan_count` | Count matching results without consuming query credits |
| `shodan_info` | API plan info and query credits remaining |

### DNS OSINT (prefix: `dns_`)

| Tool | Description |
|------|-------------|
| `dns_query` | Single DNS record type lookup |
| `dns_reverse_lookup` | PTR record lookup for an IP address |
| `dns_query_all` | All record types for a domain concurrently |
| `dns_bulk_query` | Concurrent DNS queries for multiple domains |
| `dns_bulk_reverse_lookup` | Concurrent PTR lookups for multiple IPs |
| `dns_propagation_check` | DNS consistency across multiple resolvers |
| `dns_wildcard_check` | Wildcard DNS detection via random subdomain probing |

### VirusTotal (prefix: `vt_`)

| Tool | Description |
|------|-------------|
| `vt_domain_report` | Domain threat intelligence and analysis |
| `vt_file_report` | File hash threat intelligence and AV detections |
| `vt_ip_report` | IP address threat intelligence and reputation |
| `vt_url_report` | URL threat intelligence and analysis |
| `vt_url_scan` | Submit a URL for scanning |
| `vt_search` | Search VirusTotal intelligence database |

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
  osint-gateway
```
