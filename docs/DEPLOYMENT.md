# Deployment Strategy

## Core Architecture Decisions

### HTTP/SSE Transport (REQUIRED)

All MCP servers MUST use HTTP/SSE transport, not stdio. This is a non-negotiable constraint.

**Reasons:**
- Cloud Run only supports HTTP endpoints
- Enables independent testing with curl/Postman
- Same container works locally and in production
- FastMCP natively supports HTTP mode

### One Container Per Tool

Each MCP server gets its own container and deployment.

**Benefits:**
- Independent scaling per tool
- Update one tool without affecting others
- Clear separation of concerns
- Easier debugging and monitoring

## Local Development (Docker Compose)

```yaml
# docker-compose.yml structure
services:
  dns-osint:
    build: ./tools/dns-osint
    ports:
      - "8001:8000"  # Map to unique external port
    
  shodan:
    build: ./tools/shodan
    ports:
      - "8002:8000"
    
  # Future tools follow same pattern
```

**Claude Desktop Configuration (Local):**
```json
{
  "mcpServers": {
    "dns-osint": {
      "url": "http://localhost:8001"
    },
    "shodan": {
      "url": "http://localhost:8002"
    }
  }
}
```

## Production Deployment (Cloud Run)

Each tool deployed as a separate Cloud Run service:

```bash
# Example deployment
cd tools/dns-osint
gcloud run deploy dns-osint-mcp \
  --source . \
  --platform managed \
  --region us-central1
```

**Claude Desktop Configuration (Production):**
```json
{
  "mcpServers": {
    "dns-osint": {
      "url": "https://dns-osint-mcp-xxx.run.app"
    },
    "shodan": {
      "url": "https://shodan-mcp-xxx.run.app"
    }
  }
}
```

## Container Standards

Every tool container must:
- Expose HTTP endpoint on port 8000
- Use FastMCP with HTTP/SSE transport
- Include a Dockerfile in its tool directory
- Be independently buildable and testable
- Have minimal dependencies (no shared libraries between tools)

## Deployment Workflow

1. **Develop locally** - Use docker-compose to run all tools
2. **Test individually** - Each container can be tested in isolation
3. **Deploy to Cloud Run** - Each tool deployed separately
4. **Update Claude config** - Point to Cloud Run URLs

## Future Considerations

- Centralized logging/monitoring (if needed)
- Shared authentication layer (if needed)
- Rate limiting coordination (if needed)

These will be added if they become necessary, not speculatively.
