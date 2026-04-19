# VirusTotal MCP Server

An MCP (Model Context Protocol) server that provides Claude with access to [VirusTotal](https://www.virustotal.com/) for file, URL, domain, and IP lookups, URL scanning, and VT Intelligence search.

## Features

- **File Report**: Look up files by SHA-256, SHA-1, or MD5 hash for detection summaries
- **URL Report**: Check URLs against 70+ security vendors for malicious/phishing flags
- **Domain Report**: Get domain reputation, DNS records, registrar info, subdomains, HTTPS certificate, and threat categories
- **IP Report**: Look up IP address reputation, ASN, owner, resolutions, and security vendor verdicts
- **URL Scan**: Submit URLs to VirusTotal for fresh analysis (write operation)
- **Intelligence Search**: Query VirusTotal's database with VT Intelligence syntax (premium)

## Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/bonetrees/claude-threat-intel-project-instructions.git
   cd claude-threat-intel-project-instructions/tools/vt_mcp
   ```

2. **Install dependencies using Poetry:**
   ```bash
   poetry install
   ```

3. **Set up your VirusTotal API key:**
   ```bash
   cp .env.example .env
   # Edit .env and add your VirusTotal API key
   ```

   Get your API key from [VirusTotal API Key](https://www.virustotal.com/gui/my-apikey).

## Usage

### Running the Server

The server supports three transport modes:

#### Streamable HTTP Transport (Default, Recommended)
Best for containerization, remote access, or gateway integration:
```bash
poetry run python -m vt_mcp
# or explicitly:
poetry run python -m vt_mcp --transport streamable-http --port 8000
```

#### SSE Transport (Legacy)
Preserved for backward compatibility with older MCP clients:
```bash
poetry run python -m vt_mcp --transport sse --port 8000
```

#### stdio Transport
Best for direct Claude Desktop integration:
```bash
poetry run python -m vt_mcp --transport stdio
```

### Connecting to Claude Desktop

Add this configuration to your Claude Desktop config file:

**macOS**: `~/Library/Application\ Support/Claude/claude_desktop_config.json`
**Windows**: `%APPDATA%/Claude/claude_desktop_config.json`

#### Option 1: stdio Transport (Direct)

```json
{
  "mcpServers": {
    "virustotal": {
      "command": "/full/path/to/poetry",
      "args": ["run", "-C", "/path/to/your/vt_mcp", "python", "-m", "vt_mcp"],
      "cwd": "/path/to/your/vt_mcp"
    }
  }
}
```

Replace `/path/to/your/vt_mcp` with the actual path to this project.
Find your Poetry path with: `which poetry`

#### Option 2: Streamable HTTP Transport (via mcp-remote bridge)

**Step 1:** Start the server in a separate terminal:
```bash
cd /path/to/your/vt_mcp
poetry run python -m vt_mcp --transport streamable-http --port 8000
```

**Step 2:** Fix npm permissions (if needed):
```bash
sudo chown -R $(id -u):$(id -g) "$HOME/.npm"
```

**Step 3:** Configure Claude Desktop:
```json
{
  "mcpServers": {
    "virustotal": {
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
poetry run python -m vt_mcp --transport sse --port 8000
```

**Step 2:** Configure Claude Desktop:
```json
{
  "mcpServers": {
    "virustotal": {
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

Run the server in a container using Docker Compose (from the repo root):

```bash
# Set your API key (or add to a .env file at the repo root)
export VT_API_KEY=your_key_here

# Start the server
docker compose up virustotal -d

# Verify it's running (returns {"status":"ok","server":"virustotal-mcp"})
curl http://localhost:9103/health
```

The server runs on `http://localhost:9103/mcp` (streamable-http transport).

To connect Claude Desktop, add to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "virustotal": {
      "command": "npx",
      "args": [
        "mcp-remote",
        "http://localhost:9103/mcp"
      ]
    }
  }
}
```

Or standalone without Compose:

```bash
cd tools/vt_mcp
docker build -t virustotal-mcp .
docker run --rm -e VT_API_KEY=$VT_API_KEY -p 127.0.0.1:9103:8000 virustotal-mcp
```

## Available Tools

### 1. `file_report`
Look up a file on VirusTotal by hash and return a detection summary.

**Parameters:**
- `file_hash` (required): SHA-256, SHA-1, or MD5 hash of the file

**Example queries:**
- "Check if this SHA-256 hash is malicious: 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
- "Look up this MD5 on VirusTotal: 44d88612fea8a8f36de82e1278abb02f"

### 2. `url_report`
Look up a URL on VirusTotal and return a detection summary.

**Parameters:**
- `url` (required): URL to look up (http or https)

**Example queries:**
- "Is this URL malicious? https://example.com/suspicious-page"
- "Check this URL on VirusTotal: http://example.com"

### 3. `domain_report`
Look up a domain on VirusTotal and return reputation, DNS info, subdomains, and HTTPS certificate.

**Parameters:**
- `domain` (required): Domain name to look up
- `subdomains_limit` (optional): Maximum subdomains to return (1-200, default: 50). Default mode caps at ~20 due to VT's bundled limit.
- `enrich` (optional): Set to `true` to fetch full subdomain details via a second API call (credit cost: 2). Default mode returns subdomain names only (credit cost: 1).

**Example queries:**
- "What's the VirusTotal reputation for example.com?"
- "Show me DNS records and threat info for suspicious-domain.xyz"
- "Get enriched subdomain data for example.com with enrich=true"

### 4. `ip_report`
Look up an IP address on VirusTotal and return reputation, network info, and resolutions.

**Parameters:**
- `ip` (required): IPv4 address to look up
- `resolutions_limit` (optional): Maximum resolutions to return (1-200, default: 50). Default mode caps at ~20 due to VT's bundled limit.
- `enrich` (optional): Set to `true` to fetch full resolution details with detection stats via a second API call (credit cost: 2). Default mode returns hostnames only (credit cost: 1).

**Example queries:**
- "Check the reputation of 8.8.8.8 on VirusTotal"
- "What does VirusTotal know about IP 192.168.1.1?"
- "Get enriched resolution data for 8.8.8.8 with enrich=true"

### 5. `url_scan`
Submit a URL to VirusTotal for scanning (write operation).

**Parameters:**
- `url` (required): URL to submit for scanning

**Note:** This is non-blocking — it returns an analysis ID immediately. Check the URL report later to see results.

**Example queries:**
- "Submit https://example.com for a fresh VirusTotal scan"

### 6. `search`
Search VirusTotal Intelligence with rich query syntax (premium feature).

**Parameters:**
- `query` (required): VT Intelligence search query
- `limit` (optional): Maximum results to return (1-300, default: 10)

**Example queries:**
- "Search VirusTotal for files tagged as ransomware"
- "Find recently submitted files with detection rate > 10"

**Note:** Requires a VirusTotal Premium or Enterprise API key. Free API keys will receive an API error.

## API Quota Notes

VirusTotal enforces rate limits based on your API tier:

| Tier | Requests/Minute | Requests/Day | Requests/Month |
|------|-----------------|--------------|----------------|
| Free | 4 | 500 | 15,500 |
| Premium | Higher | Higher | Higher |

- `vt_search` (VT Intelligence) requires a **Premium or Enterprise** API key
- All other tools work with the free tier, subject to rate limits
- `ip_report` and `domain_report` with `enrich=True` make **2 API calls** (1 for main report + 1 for relationship data)
- The server does not implement client-side rate limiting — VT's API returns quota errors directly

## Logging

The server uses Python stdlib logging. Logs are written to stderr for debugging and monitoring.

### Configuration
Control the logging level via environment variable:

```bash
# Python logging level (DEBUG, INFO, WARNING, ERROR)
VT_MCP_LOG_LEVEL=INFO
```

Add this to your `.env` file to customize logging behavior.

## Development

### Project Structure
```
src/vt_mcp/
├── __init__.py          # Package metadata (__version__, __author__)
├── __main__.py          # CLI entrypoint, transport selection (stdio / streamable-http / sse)
├── server.py            # FastMCP instance + lifespan-managed client + transport config
├── client.py            # VirusTotalClient — async wrapper around vt-py SDK
├── validation_types.py  # Pydantic Annotated types: FileHashStr, DomainStr, IPv4Str, URLStr, SearchQueryStr, SearchLimit, RelationshipLimit
├── logging_config.py    # Python stdlib logging setup
└── tools/               # One module per tool, each a @mcp.tool() decorated function
    ├── __init__.py      # Imports all tools (triggers registration on shared mcp instance)
    ├── _curation_helpers.py  # Shared helpers: extract_detection_stats, extract_top_detections, format_timestamp
    ├── file_report.py   # vt_file_report: hash → detection summary + metadata
    ├── url_report.py    # vt_url_report: URL → detection summary + categories
    ├── domain_report.py # vt_domain_report: domain → reputation + DNS + registrar + subdomains + cert
    ├── ip_report.py     # vt_ip_report: IP → reputation + ASN + owner + resolutions
    ├── url_scan.py      # vt_url_scan: submit URL for scanning (write operation)
    └── search.py        # vt_search: VT Intelligence queries (premium feature)
```

### Dependencies
- `fastmcp` (>=2.14.5, <3.0.0) — FastMCP framework (server, tool registration, serialization)
- `vt-py` (>=0.22.0, <1.0.0) — Official VirusTotal Python SDK (async-native, aiohttp-based)
- `python-dotenv` (>=1.0.0, <2.0.0) — `.env` file loading

### Python Version
Requires Python 3.13.x (>=3.13, <3.14)

### Commands
```bash
poetry install               # Install dependencies
poetry run pytest tests/ -v  # Run tests
poetry run black src/ tests/ # Format code
poetry run pylint src/vt_mcp/ # Lint code
```

## License

MIT License - see [LICENSE](../../LICENSE) file for details.
