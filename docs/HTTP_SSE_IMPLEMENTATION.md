# HTTP/SSE Transport Implementation Guide

## What We Just Built

Converted Shodan MCP server to support **HTTP/SSE transport** for localhost development, while maintaining backward compatibility with stdio transport.

## Architecture

```
Shodan MCP Server (v0.3.0)
├── stdio transport (original) ← Works with Claude Desktop
└── SSE transport (new) ← HTTP/localhost development
```

**Both transports are localhost-only. No public exposure.**

## Installation

### 1. Install FastMCP dependency

```bash
cd /Users/sa/repos/claude-threat-intel-project-instructions/tools/shodan_mcp
pip install fastmcp
# or with poetry
poetry add fastmcp
```

### 2. Verify installation

```bash
python -m shodan_mcp --help
```

You should see:
```
usage: __main__.py [-h] [--transport {stdio,sse}] [--port PORT] [--host HOST]

options:
  --transport {stdio,sse}  stdio (default) or sse (HTTP)
  --port PORT              Port for SSE (default: 8002)
  --host HOST              Host for SSE (default: 127.0.0.1)
```

## Running the Server

### Option 1: stdio transport (Original - for Claude Desktop)

```bash
python -m shodan_mcp
# or explicitly:
python -m shodan_mcp --transport stdio
```

This is what Claude Desktop uses currently (spawns process with stdin/stdout).

### Option 2: SSE transport (New - for HTTP/localhost)

```bash
python -m shodan_mcp --transport sse --port 8002
```

Server starts on `http://127.0.0.1:8002`

You should see:
```
Starting Shodan MCP Server with SSE transport on 127.0.0.1:8002...
Connect Claude Desktop to: http://127.0.0.1:8002/sse
```

The server is now running and waiting for connections at `http://localhost:8002/sse`

## Testing the SSE Server

### Test 1: Server Health Check

```bash
# In another terminal, check if server is running:
curl http://localhost:8002/health
```

### Test 2: List Available Tools

```bash
curl -X POST http://localhost:8002/messages \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc": "2.0", "method": "tools/list", "id": 1}'
```

Should return JSON with all 4 tools: shodan_host_lookup, shodan_search, shodan_count, shodan_info

### Test 3: Call a Tool (shodan_info)

```bash
curl -X POST http://localhost:8002/messages \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "method": "tools/call",
    "params": {
      "name": "shodan_info",
      "arguments": {}
    },
    "id": 2
  }'
```

Should return your Shodan account information!

### Test 4: Host Lookup

```bash
curl -X POST http://localhost:8002/messages \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "method": "tools/call",
    "params": {
      "name": "shodan_host_lookup",
      "arguments": {
        "ip": "8.8.8.8"
      }
    },
    "id": 3
  }'
```

Should return Google DNS (8.8.8.8) host information!

## Configuring Claude Desktop for SSE

Claude Desktop doesn't directly support SSE URLs. Instead, use the `mcp-remote` bridge which acts as a stdio-to-SSE translator.

### Step 1: Start the SSE Server

```bash
cd /Users/sa/repos/claude-threat-intel-project-instructions/tools/shodan_mcp
poetry run python -m shodan_mcp --transport sse --port 8002
```

Server should start and show:
```
Starting Shodan MCP Server with SSE transport on 127.0.0.1:8002...
Connect Claude Desktop to: http://127.0.0.1:8002/sse
```

### Step 2: Fix npm Permissions (If Needed)

If you encounter npm EACCES errors when Claude Desktop tries to run mcp-remote:

```bash
sudo chown -R $(id -u):$(id -g) "$HOME/.npm"
```

This fixes npm's cache folder permissions.

### Step 3: Configure Claude Desktop

Update your `~/Library/Application Support/Claude/claude_desktop_config.json`:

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

**How it works:**
```
Claude Desktop (stdio)
    ↓
npx mcp-remote (bridge process)
    ↓
http://127.0.0.1:8002/sse (your SSE server)
```

### Step 4: Restart Claude Desktop

1. Quit Claude Desktop completely (Cmd+Q on macOS)
2. Reopen Claude Desktop
3. The Shodan tools should now be available!

### Verification

Check the Claude Desktop logs to ensure connection:
```bash
tail -f ~/Library/Logs/Claude/mcp*.log
```

You should see:
```
[shodan] Server started and connected successfully
```

## What Changed

### New Files:
- `server_fastmcp.py` - FastMCP server implementation
- `tools_fastmcp.py` - FastMCP tool adapters (thin wrapper around our refactored tools)

### Modified Files:
- `__main__.py` - Now supports both transports with CLI args
- `pyproject.toml` - Added fastmcp dependency, bumped version to 0.3.0

### Unchanged (The Refactor Pays Off!):
- ✅ `client.py` - Same API wrapper
- ✅ `validators.py` - Same validation logic
- ✅ `formatters.py` - Same formatting functions
- ✅ `tools/` directory - All tool logic unchanged!

This is why the refactor was so valuable - we can swap transport layers without touching business logic!

## Troubleshooting

### "Module 'fastmcp' not found"
```bash
pip install fastmcp
```

### "Address already in use"
Another process is using port 8002. Try a different port:
```bash
python -m shodan_mcp --transport sse --port 8003
```

### "Shodan API not initialized"
Make sure `SHODAN_API_KEY` environment variable is set:
```bash
export SHODAN_API_KEY=your_key_here
python -m shodan_mcp --transport sse
```

### Can't connect from Claude Desktop
SSE transport in Claude Desktop may require app updates. For now:
1. Use stdio for Claude Desktop (`python -m shodan_mcp`)
2. Use SSE for curl testing and future gateway

## Next Steps

1. ✅ Install fastmcp
2. ✅ Test SSE server with curl
3. ⬜ Convert DNS-OSINT to use same pattern (already uses FastMCP!)
4. ⬜ Create docker-compose.yml with both servers
5. ⬜ Test both servers running simultaneously on different ports

## Architecture Benefits

**Stdio (Current):**
- ✅ Works with Claude Desktop now
- ❌ Can't run in containers easily
- ❌ No remote access

**HTTP/SSE (New):**
- ✅ Containerizable
- ✅ Gateway-compatible
- ✅ Network accessible (localhost only for now)
- ✅ Easy to test (curl)
- ⚠️ May need Claude Desktop updates

**Best of Both:**
We support BOTH! Use stdio for Desktop, SSE for everything else.

---

**Status:** Shodan MCP Server now supports HTTP/SSE transport on localhost! 🎉
