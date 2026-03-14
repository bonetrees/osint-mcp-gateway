# WHOIS MCP Server

An MCP (Model Context Protocol) server that provides Claude with RDAP-based registration and routing data for domains, IP addresses, ASNs, and CIDR prefixes. No API key required — all data comes from public RDAP endpoints and RIPEstat.

## Features

- **Domain Lookup**: Registration data, nameservers, expiration dates, WHOIS privacy detection
- **IP Lookup**: IPv4/IPv6 network registration, ownership, and abuse contacts via RDAP
- **ASN Lookup**: Autonomous System registration, operator details, and allocated ranges
- **Prefix Lookup**: CIDR registration data combined with BGP routing visibility from RIPEstat

## Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/bonetrees/claude-threat-intel-project-instructions.git
   cd claude-threat-intel-project-instructions/tools/whois-mcp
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
poetry run python -m whois_mcp
# or explicitly:
poetry run python -m whois_mcp --transport streamable-http --port 8000
```

#### SSE Transport (Legacy)
Preserved for backward compatibility with older MCP clients:
```bash
poetry run python -m whois_mcp --transport sse --port 8000
```

#### stdio Transport
Best for direct Claude Desktop integration:
```bash
poetry run python -m whois_mcp --transport stdio
```

### Connecting to Claude Desktop

Add this configuration to your Claude Desktop config file:

**macOS**: `~/Library/Application\ Support/Claude/claude_desktop_config.json`
**Windows**: `%APPDATA%/Claude/claude_desktop_config.json`

#### Option 1: stdio Transport (Direct)

```json
{
  "mcpServers": {
    "whois": {
      "command": "/full/path/to/poetry",
      "args": ["-C", "/path/to/whois-mcp", "run", "python", "-m", "whois_mcp"],
      "cwd": "/path/to/whois-mcp"
    }
  }
}
```

Replace `/path/to/whois-mcp` with the actual path to this project.
Find your Poetry path with: `which poetry`

#### Option 2: Streamable HTTP Transport (via mcp-remote bridge)

**Step 1:** Start the server in a separate terminal:
```bash
cd /path/to/whois-mcp
poetry run python -m whois_mcp --transport streamable-http --port 8000
```

**Step 2:** Fix npm permissions (if needed):
```bash
sudo chown -R $(id -u):$(id -g) "$HOME/.npm"
```

**Step 3:** Configure Claude Desktop:
```json
{
  "mcpServers": {
    "whois": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://127.0.0.1:8000/mcp"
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
poetry run python -m whois_mcp --transport sse --port 8000
```

**Step 2:** Configure Claude Desktop:
```json
{
  "mcpServers": {
    "whois": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://127.0.0.1:8000/sse"
      ]
    }
  }
}
```

### Docker

#### Using Docker Compose (Recommended)

From the project root:
```bash
docker compose up whois -d
```

The server runs on `http://localhost:9105/mcp` (streamable-http transport).

Verify it's running:
```bash
curl http://localhost:9105/health
# {"status":"ok","server":"whois-mcp"}
```

#### Standalone

```bash
cd tools/whois-mcp
docker build -t whois-mcp .
docker run --rm -p 127.0.0.1:8000:8000 whois-mcp
```

The server runs on `http://localhost:8000/mcp` (streamable-http transport).

To connect Claude Desktop, add to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "whois": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://localhost:8000/mcp"
      ]
    }
  }
}
```

## Available Tools

### 1. `domain`
Look up domain registration data via RDAP.

**Parameters:**
- `domain` (required): Domain name to look up (e.g. example.com)

**Example queries:**
- "Who owns example.com?" — domain registration and registrant
- "When does suspicious-site.net expire?" — expiration date
- "Is this domain behind WHOIS privacy?" — privacy_redacted field

### 2. `ip`
Look up IP address registration data via RDAP.

**Parameters:**
- `ip` (required): IPv4 or IPv6 address to look up (e.g. 8.8.8.8, 2606:4700::1111)

**Example queries:**
- "Who owns 8.8.8.8?" — network registration and organization
- "What network is 1.1.1.1 part of?" — CIDR block and RIR
- "Find abuse contact for a suspicious IP" — abuse_email field

### 3. `asn`
Look up ASN registration data via RDAP.

**Parameters:**
- `asn` (required): Autonomous System Number (e.g. 15169 or AS15169)

**Example queries:**
- "Who operates AS15169?" — Google's ASN registration
- "What organization owns ASN 13335?" — Cloudflare
- "Find abuse contact for an ASN" — abuse_email field

### 4. `prefix`
Look up CIDR prefix registration and BGP routing visibility.

**Parameters:**
- `prefix` (required): CIDR prefix to look up (e.g. 1.1.1.0/24, 2001:4860::/32)

**Example queries:**
- "Who owns 1.1.1.0/24?" — registration and announcing ASNs
- "Is 192.0.2.0/24 announced in BGP?" — announced field
- "What ASNs announce this prefix?" — announcing_asns list

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `WHOIS_MCP_HOST` | `0.0.0.0` | Bind host for HTTP transports |
| `WHOIS_MCP_PORT` | `8000` | Bind port for HTTP transports |
| `WHOIS_MCP_LOG_LEVEL` | `INFO` | Logging verbosity |
| `WHOIS_MCP_HTTP_TIMEOUT` | `10` | Timeout in seconds for RDAP and RIPEstat queries |

No API key required.

## Development

### Project Structure
```
src/whois_mcp/
├── __init__.py          # Package metadata (__version__, __author__)
├── __main__.py          # CLI entrypoint, transport selection
├── server.py            # FastMCP instance + lifespan-managed client
├── client.py            # WhoisClient — wraps whoisit (RDAP) + httpx (RIPEstat)
├── validation_types.py  # Pydantic Annotated types for tool parameters
├── logging_config.py    # Python stdlib logging setup
└── tools/               # One module per tool
    ├── __init__.py      # Imports all tools (triggers registration)
    ├── whois_domain.py  # domain
    ├── whois_ip.py      # ip
    ├── whois_asn.py     # asn
    └── whois_prefix.py  # prefix
```

### Dependencies
- `fastmcp` (>=2.14.5, <3.0.0) — FastMCP framework
- `whoisit` (>=4.0.0, <5.0.0) — RDAP client (sync; thread-wrapped throughout)
- `httpx` (>=0.28.0, <1.0.0) — RIPEstat API calls
- `anyio` (>=4.0.0, <5.0.0) — Async thread wrapping and timeouts
- `tldextract` (>=5.1.0, <6.0.0) — Registered domain extraction
- `python-dotenv` (>=1.0.0, <2.0.0) — Environment variable loading

### Python Version
Requires Python 3.13.x (>=3.13, <3.14)

### Commands
```bash
poetry install               # Install dependencies
poetry run pytest tests/ -v  # Run tests
poetry run black src/ tests/ # Format code
poetry run pylint src/whois_mcp/ # Lint code
```

## License

MIT License - see [LICENSE](../../LICENSE) file for details.
