# DNS OSINT MCP Server

An MCP (Model Context Protocol) server that provides Claude with DNS reconnaissance and OSINT capabilities. No API key required — supports both your system resolver and public DNS resolvers.

## Features

- **DNS Query**: Look up specific record types (A, AAAA, MX, TXT, NS, SOA, CNAME, CAA, SRV, PTR)
- **Reverse Lookup**: Find hostnames for an IP address via PTR records
- **Query All**: Query all record types for a domain concurrently
- **Bulk Query**: Query multiple domains for the same record type concurrently
- **Bulk Reverse Lookup**: Reverse-lookup multiple IPs concurrently
- **Propagation Check**: Verify DNS consistency across major public resolvers
- **Wildcard Check**: Detect wildcard DNS records and CDN patterns

## Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/bonetrees/claude-threat-intel-project-instructions.git
   cd claude-threat-intel-project-instructions/tools/dns-osint-mcp
   ```

2. **Install dependencies using Poetry:**
   ```bash
   poetry install
   ```

   No API key setup required.

## Usage

### Running the Server

The server supports three transport modes:

#### Streamable HTTP Transport (Default, Recommended)
Best for containerization, remote access, or gateway integration:
```bash
poetry run python -m dns_osint_mcp
# or explicitly:
poetry run python -m dns_osint_mcp --transport streamable-http --port 8001
```

#### SSE Transport (Legacy)
Preserved for backward compatibility with older MCP clients:
```bash
poetry run python -m dns_osint_mcp --transport sse --port 8001
```

#### stdio Transport
Best for direct Claude Desktop integration:
```bash
poetry run python -m dns_osint_mcp --transport stdio
```

### Connecting to Claude Desktop

Add this configuration to your Claude Desktop config file:

**macOS**: `~/Library/Application\ Support/Claude/claude_desktop_config.json`
**Windows**: `%APPDATA%/Claude/claude_desktop_config.json`

#### Option 1: stdio Transport (Direct)

```json
{
  "mcpServers": {
    "dns-osint": {
      "command": "/full/path/to/poetry",
      "args": ["-C", "/path/to/dns-osint-mcp", "run", "python", "-m", "dns_osint_mcp"],
      "cwd": "/path/to/dns-osint-mcp"
    }
  }
}
```

Replace `/path/to/dns-osint-mcp` with the actual path to this project.
Find your Poetry path with: `which poetry`

#### Option 2: Streamable HTTP Transport (via mcp-remote bridge)

**Step 1:** Start the server in a separate terminal:
```bash
cd /path/to/dns-osint-mcp
poetry run python -m dns_osint_mcp --transport streamable-http --port 8001
```

**Step 2:** Fix npm permissions (if needed):
```bash
sudo chown -R $(id -u):$(id -g) "$HOME/.npm"
```

**Step 3:** Configure Claude Desktop:
```json
{
  "mcpServers": {
    "dns-osint": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://127.0.0.1:8001/mcp"
      ]
    }
  }
}
```

**Step 4:** Restart Claude Desktop

**Note:** The `mcp-remote` package acts as a bridge between Claude Desktop's stdio protocol and the HTTP server. If you encounter stale connections after restarting the server, kill the old mcp-remote process and restart the integration.

#### Option 3: SSE Transport (Legacy, via mcp-remote bridge)

For older MCP clients that don't support streamable HTTP:

**Step 1:** Start the SSE server:
```bash
poetry run python -m dns_osint_mcp --transport sse --port 8001
```

**Step 2:** Configure Claude Desktop:
```json
{
  "mcpServers": {
    "dns-osint": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://127.0.0.1:8001/sse"
      ]
    }
  }
}
```

### Docker

Build and run the server in a container:

```bash
cd tools/dns-osint-mcp
docker build -t dns-osint-mcp .
docker run --rm -p 127.0.0.1:8001:8001 dns-osint-mcp
```

The server runs on `http://localhost:8001/mcp` (streamable-http transport).

Verify it's running:
```bash
curl http://localhost:8001/health
# {"status":"ok","server":"dns-osint-mcp"}
```

To connect Claude Desktop, add to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "dns-osint": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://localhost:8001/mcp"
      ]
    }
  }
}
```

## Available Tools

### 1. `dns_query`
Query DNS records for a domain.

**Parameters:**
- `domain` (required): Domain name to query (e.g. example.com)
- `record_type` (optional): DNS record type — A, AAAA, MX, TXT, NS, SOA, CNAME, CAA, SRV, PTR (default: A)
- `nameserver` (optional): Custom nameserver IPv4 address
- `resolver_type` (optional): Resolver preset — system, google, cloudflare, quad9, opendns, public (default: system)
- `timeout` (optional): Query timeout in seconds (default: 10.0)

**Example queries:**
- "Look up A records for example.com"
- "Check MX records to find mail servers for example.org"
- "Query TXT records for SPF/DKIM configuration"

### 2. `dns_reverse_lookup`
Reverse DNS lookup — find hostnames for an IP address.

**Parameters:**
- `ip` (required): IPv4 address to reverse-lookup (e.g. 8.8.8.8)
- `nameserver` (optional): Custom nameserver IPv4 address
- `resolver_type` (optional): Resolver preset (default: system)
- `timeout` (optional): Query timeout in seconds (default: 10.0)

**Example queries:**
- "Find the hostname for 8.8.8.8"
- "Identify the owner of IP 93.184.216.34"

### 3. `dns_query_all`
Query all DNS record types for a domain concurrently.

**Parameters:**
- `domain` (required): Domain name to query
- `nameserver` (optional): Custom nameserver IPv4 address
- `resolver_type` (optional): Resolver preset (default: system)
- `timeout` (optional): Per-type query timeout in seconds (default: 10.0)

**Example queries:**
- "Full DNS reconnaissance on example.com"
- "Enumerate all DNS records for security assessment"

### 4. `dns_bulk_query`
Query DNS records for multiple domains concurrently.

**Parameters:**
- `domains` (required): List of domain names (max 500)
- `record_type` (optional): DNS record type (default: A)
- `nameserver` (optional): Custom nameserver IPv4 address
- `resolver_type` (optional): Resolver preset (default: system)
- `timeout` (optional): Per-domain timeout in seconds (default: 10.0)
- `max_workers` (optional): Maximum concurrent queries, 1-50 (default: 10)

**Example queries:**
- "Check A records for a list of subdomains"
- "Bulk TXT record audit for SPF compliance"

### 5. `dns_bulk_reverse_lookup`
Reverse DNS lookup for multiple IP addresses concurrently.

**Parameters:**
- `ips` (required): List of IPv4 addresses (max 500)
- `nameserver` (optional): Custom nameserver IPv4 address
- `resolver_type` (optional): Resolver preset (default: system)
- `timeout` (optional): Per-IP timeout in seconds (default: 10.0)
- `max_workers` (optional): Maximum concurrent lookups, 1-50 (default: 10)

**Example queries:**
- "Map a list of IPs to their hostnames"
- "Bulk PTR record audit for an IP range"

### 6. `dns_propagation_check`
Check DNS propagation across multiple public resolvers.

**Parameters:**
- `domain` (required): Domain name to check
- `record_type` (optional): DNS record type (default: A)
- `resolvers` (optional): Custom resolver map `{name: ip}` (defaults to Google, Cloudflare, Quad9, OpenDNS, Level3, Verisign)
- `timeout` (optional): Per-resolver timeout in seconds (default: 10.0)

**Example queries:**
- "Verify DNS change has propagated globally for example.com"
- "Check if all major resolvers see the same MX records"

### 7. `dns_wildcard_check`
Check if a domain has wildcard DNS records configured.

**Parameters:**
- `domain` (required): Domain name to check
- `test_count` (optional): Number of random subdomains to test, 1-10 (default: 3)
- `nameserver` (optional): Custom nameserver IPv4 address
- `resolver_type` (optional): Resolver preset (default: system)
- `timeout` (optional): Per-query timeout in seconds (default: 10.0)

**Example queries:**
- "Check if *.example.com resolves (wildcard A record)"
- "Detect CDN-based wildcard configurations"

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `DNS_MCP_LOG_LEVEL` | `INFO` | Python logging level (DEBUG, INFO, WARNING, ERROR) |
| `DNS_MCP_RATE_LIMIT` | `30` | Max requests/second per resolver |

No API key required.

## Development

### Project Structure
```
src/dns_osint_mcp/
├── __init__.py              # Package metadata (__version__, __author__)
├── __main__.py              # CLI entrypoint, transport selection
├── server.py                # FastMCP instance + lifespan-managed client
├── client.py                # DNSClient — async DNS with rate limiting
├── validation_types.py      # Pydantic Annotated types for tool parameters
├── logging_config.py        # Python stdlib logging setup
└── tools/                   # One module per tool
    ├── __init__.py          # Imports all tools (triggers registration)
    ├── _curation_helpers.py # Shared helpers: CDN detection, resolver ID
    ├── dns_query.py         # dns_query
    ├── dns_reverse_lookup.py # dns_reverse_lookup
    ├── dns_query_all.py     # dns_query_all
    ├── dns_bulk_query.py    # dns_bulk_query
    ├── dns_bulk_reverse_lookup.py # dns_bulk_reverse_lookup
    ├── dns_propagation_check.py   # dns_propagation_check
    └── dns_wildcard_check.py      # dns_wildcard_check
```

### Dependencies
- `fastmcp` (>=2.14.5, <3.0.0) — FastMCP framework
- `aiodns` (>=3.5.0, <4.0.0) — Async DNS resolver (pycares)
- `dnspython` (>=2.4.0, <3.0.0) — DNS utility (reverse name generation)
- `asyncio-throttle` (>=1.0.2, <2.0.0) — Rate limiting

### Python Version
Requires Python 3.13.x (>=3.13, <3.14)

### Commands
```bash
poetry install               # Install dependencies
poetry run pytest tests/ -v  # Run tests
poetry run black src/ tests/ # Format code
poetry run pylint src/dns_osint_mcp/ # Lint code
```

## License

MIT License - see [LICENSE](../../LICENSE) file for details.
