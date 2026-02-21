# Shodan MCP Server

An unofficial MCP (Model Context Protocol) server that provides Claude with access to [Shodan](https://www.shodan.io/) for IP address lookups, service discovery, and vulnerability scanning.

## Features

- **Host Lookup**: Get detailed information about any IPv4 address
- **Search**: Query Shodan's database using filters (e.g., `apache port:80`, `country:US`)
- **Count**: Get result counts for queries without fetching full data
- **Account Info**: Check your Shodan API usage and limits

## Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/bonetrees/shodan_mcp.git
   cd shodan_mcp
   ```

2. **Install dependencies using Poetry:**
   ```bash
   poetry install
   ```

3. **Set up your Shodan API key:**
   ```bash
   cp .env.example .env
   # Edit .env and add your Shodan API key
   ```

   Get your API key from [Shodan Account](https://account.shodan.io/).

## Usage

### Running the Server

The server supports three transport modes:

#### stdio Transport (Default)
Best for direct Claude Desktop integration:
```bash
poetry run python -m shodan_mcp
```

#### Streamable HTTP Transport (Recommended for HTTP)
Best for containerization, remote access, or gateway integration:
```bash
poetry run python -m shodan_mcp --transport streamable-http --port 8002
```

#### SSE Transport (Legacy)
Preserved for backward compatibility with older MCP clients:
```bash
poetry run python -m shodan_mcp --transport sse --port 8002
```

### Connecting to Claude Desktop

Add this configuration to your Claude Desktop config file:

**macOS**: `~/Library/Application\ Support/Claude/claude_desktop_config.json`  
**Windows**: `%APPDATA%/Claude/claude_desktop_config.json`

#### Option 1: stdio Transport (Direct)

```json
{
  "mcpServers": {
    "shodan": {
      "command": "/full/path/to/poetry",
      "args": ["run","-C","/path/to/your/shodan_mcp","python", "-m", "shodan_mcp"],
      "cwd": "/path/to/your/shodan_mcp"
    }
  }
}
```

Replace `/path/to/your/shodan_mcp` with the actual path to this project.  
Find your Poetry path with: `which poetry`

#### Option 2: Streamable HTTP Transport (via mcp-remote bridge)

**Step 1:** Start the server in a separate terminal:
```bash
cd /path/to/your/shodan_mcp
poetry run python -m shodan_mcp --transport streamable-http --port 8002
```

**Step 2:** Fix npm permissions (if needed):
```bash
sudo chown -R $(id -u):$(id -g) "$HOME/.npm"
```

**Step 3:** Configure Claude Desktop:
```json
{
  "mcpServers": {
    "shodan": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://127.0.0.1:8002/mcp"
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
poetry run python -m shodan_mcp --transport sse --port 8002
```

**Step 2:** Configure Claude Desktop:
```json
{
  "mcpServers": {
    "shodan": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://127.0.0.1:8002/sse"
      ]
    }
  }
}
```

### Docker

Run the server in a container using Docker Compose (from the repo root):

```bash
# Set your API key (or add to a .env file at the repo root)
export SHODAN_API_KEY=your_key_here

# Start the server
docker compose up shodan -d

# Verify it's running
curl http://localhost:9102/health
```

The server runs on `http://localhost:9102/mcp` (streamable-http transport).

To connect Claude Desktop, add to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "shodan": {
      "command": "npx",
      "args": [
        "mcp-remote",
        "http://localhost:9102/mcp"
      ]
    }
  }
}
```

Or standalone without Compose:

```bash
cd tools/shodan_mcp
docker build -t shodan-mcp .
docker run --rm -e SHODAN_API_KEY=$SHODAN_API_KEY -p 9102:8000 shodan-mcp
```

## Available Tools

### 1. `shodan_host_lookup`
Look up detailed information about a specific IP address.

**Parameters:**
- `ip` (required): IPv4 address to look up
- `history` (optional): Include historical data (default: false)
- `minify` (optional): Return minimal data (default: false)

**Example:**
```
Look up information for IP 8.8.8.8
```

### 2. `shodan_search`
Search Shodan's database using query filters.

**Parameters:**
- `query` (required): Shodan search query
- `limit` (optional): Maximum results to return (1-100, default: 10)

**Example queries:**
- `apache port:80` - Apache servers on port 80
- `country:US ssl:true` - SSL servers in the US
- `product:nginx` - Nginx servers
- `port:22` - SSH servers

### 3. `shodan_count`
Get the total count of results for a query without fetching the actual data.

**Parameters:**
- `query` (required): Shodan search query

### 4. `shodan_info`
Get information about your Shodan API account (credits, plan, etc.).

**Parameters:** None

## Example Usage with Claude

Once connected, you can ask Claude things like:

- "Look up the IP address 1.1.1.1 using Shodan"
- "Search for Apache servers in the US"
- "How many SSH servers are there globally?"
- "What's my current Shodan API usage?"

## Logging

The server uses Python stdlib logging. Logs are written to stderr for debugging and monitoring.

### Configuration
Control the logging level via environment variable:

```bash
# Python logging level (DEBUG, INFO, WARNING, ERROR)
SHODAN_MCP_LOG_LEVEL=INFO
```

Add this to your `.env` file to customize logging behavior.

## Development

### Project Structure
```
src/shodan_mcp/
├── __main__.py          # CLI entrypoint, transport selection (stdio / streamable-http / sse)
├── server.py            # FastMCP instance + lifespan-managed client + transport config
├── client.py            # ShodanAsyncClient — async httpx-based Shodan REST API wrapper
├── validation_types.py  # Pydantic Annotated types: IPv4Str, QueryStr, ClampedLimit
├── logging_config.py    # Python stdlib logging setup
└── tools/               # One module per tool, each a @mcp.tool() decorated function
    ├── __init__.py      # Imports all tools (triggers registration on shared mcp instance)
    ├── host_lookup.py   # shodan_host_lookup + _curate_host_info
    ├── search.py        # shodan_search + _curate_search_results
    ├── count.py         # shodan_count + _curate_count_results
    └── info.py          # shodan_info + _curate_account_info
```

### Dependencies
- `fastmcp` (>=2.14.5, <3.0.0) — FastMCP framework (server, tool registration, serialization); `mcp` is a transitive dependency
- `httpx` (>=0.28.0) — Async HTTP client for Shodan REST API
- `python-decouple` (>=3.8) — Environment variable management

### Python Version
Requires Python 3.13.x (>=3.13, <3.14)

### Commands
```bash
poetry install               # Install dependencies
poetry run pytest tests/ -v  # Run tests
poetry run black src/        # Format code
poetry run pylint src/       # Lint code
```

## License

MIT License - see [LICENSE](LICENSE) file for details.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## Disclaimer

This is an unofficial tool. Please respect Shodan's terms of service and rate limits.
