# DNS OSINT MCP Server (v0.1.0)

DNS reconnaissance MCP server for threat intelligence and OSINT investigations. Provides 8 async DNS tools with multiple resolver support and concurrent operations.

**Status:** Legacy. Being replaced by `dns-osint-mcp` v0.2.0 (template-compliant rewrite). No new features — bug fixes only if blocking active use.

## Tools

| Tool | Description |
|------|-------------|
| `dns_query` | Query a specific DNS record type (A, AAAA, MX, TXT, NS, SOA, CNAME, CAA, SRV, PTR) |
| `dns_reverse_lookup` | Reverse DNS (PTR) lookup for an IP address |
| `dns_query_all` | Query all record types concurrently for domain profiling |
| `dns_bulk_query` | Concurrent queries for multiple domains |
| `dns_bulk_reverse_lookup` | Concurrent reverse lookups for multiple IPs |
| `dns_propagation_check` | Check DNS consistency across multiple resolvers |
| `dns_wildcard_check` | Detect wildcard DNS configurations |
| `dns_response_analysis` | Analyze DNS response times (deprecated — dropped in v0.2.0) |

## Resolver Types

| Type | Nameservers |
|------|-------------|
| `system` | OS default resolvers |
| `public` | 8.8.8.8, 1.1.1.1, 9.9.9.9 |
| `google` | 8.8.8.8, 8.8.4.4 |
| `cloudflare` | 1.1.1.1, 1.0.0.1 |
| `quad9` | 9.9.9.9, 149.112.112.112 |
| `opendns` | 208.67.222.222, 208.67.220.220 |

## Prerequisites

- Python 3.10+
- Poetry

## Setup

```bash
cd tools/dns-mcp-server
poetry install
```

## Running

```bash
# stdio transport (only transport supported in v0.1.0)
poetry run python -m dns_mcp_server
```

### Claude Desktop Configuration

```json
{
  "mcpServers": {
    "dns-osint": {
      "command": "poetry",
      "args": ["run", "-C", "/path/to/dns-mcp-server", "python", "-m", "dns_mcp_server"],
      "cwd": "/path/to/dns-mcp-server"
    }
  }
}
```

## Testing

```bash
poetry run pytest tests/ -v
```

Note: Most tests perform real DNS queries and may fail due to network conditions or resolver availability.

## Development

See `CLAUDE.md` for architecture details, known issues, and what's being preserved for v0.2.0.

## License

MIT
