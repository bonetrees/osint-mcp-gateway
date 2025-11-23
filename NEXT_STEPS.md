# Next Steps - Implementation Roadmap

This document outlines the concrete steps needed to containerize and deploy the OSINT MCP tools with HTTP/SSE transport.

## Phase 1: DNS-OSINT Containerization

### 1.1 Convert to HTTP/SSE Transport
- [ ] Research FastMCP HTTP transport configuration
- [ ] Modify `dns_mcp_server/server.py` to use HTTP mode instead of stdio
- [ ] Update `pyproject.toml` if additional dependencies needed
- [ ] Test locally that HTTP endpoint works (e.g., curl health check)

### 1.2 Create Dockerfile
- [ ] Create `tools/dns-mcp-server/Dockerfile`
- [ ] Use `python:3.13-slim` as base image
- [ ] Copy project files
- [ ] Install poetry and dependencies
- [ ] Expose port 8000
- [ ] Set appropriate CMD to run server in HTTP mode
- [ ] Build and test: `docker build -t dns-osint-mcp .`

### 1.3 Local Testing
- [ ] Run container: `docker run -p 8001:8000 dns-osint-mcp`
- [ ] Test HTTP endpoint with curl
- [ ] Verify tool discovery works
- [ ] Test a few DNS queries

## Phase 2: Shodan Containerization

### 2.1 Convert to HTTP/SSE Transport
- [ ] Research MCP SDK HTTP/SSE transport (different from FastMCP)
- [ ] Modify `src/shodan_mcp/server.py` to use HTTP instead of stdio_server
- [ ] Handle SHODAN_API_KEY from environment
- [ ] Test locally that HTTP endpoint works

### 2.2 Create Dockerfile
- [ ] Create `tools/shodan_mcp/Dockerfile`
- [ ] Use `python:3.13-slim` as base image
- [ ] Copy project files (including src/ structure)
- [ ] Install dependencies
- [ ] Expose port 8000
- [ ] Handle .env file or environment variables properly
- [ ] Set appropriate CMD to run server in HTTP mode
- [ ] Build and test: `docker build -t shodan-mcp .`

### 2.3 Local Testing
- [ ] Run container with API key: `docker run -e SHODAN_API_KEY=xxx -p 8002:8000 shodan-mcp`
- [ ] Test HTTP endpoint with curl
- [ ] Verify tool discovery works
- [ ] Test a Shodan query

## Phase 3: Docker Compose Integration

### 3.1 Update docker-compose.yml
- [ ] Uncomment dns-osint service
- [ ] Uncomment shodan service
- [ ] Configure build contexts correctly
- [ ] Set up environment variables (especially SHODAN_API_KEY)
- [ ] Set port mappings (8001:8000, 8002:8000)
- [ ] Add restart policies

### 3.2 Integration Testing
- [ ] Run `docker-compose build`
- [ ] Run `docker-compose up`
- [ ] Verify both services start successfully
- [ ] Check logs for any errors
- [ ] Test endpoints: `curl http://localhost:8001` and `curl http://localhost:8002`

## Phase 4: Claude Desktop Integration

### 4.1 Update Claude Desktop Config
- [ ] Add dns-osint MCP server pointing to `http://localhost:8001`
- [ ] Add shodan MCP server pointing to `http://localhost:8002`
- [ ] Restart Claude Desktop
- [ ] Verify tools appear in tool list

### 4.2 End-to-End Testing
- [ ] Test DNS queries through Claude Desktop
- [ ] Test Shodan queries through Claude Desktop
- [ ] Verify responses are formatted correctly
- [ ] Test error handling (bad queries, rate limits, etc.)

## Phase 5: Documentation Updates

### 5.1 Update Tool READMEs
- [ ] Update `tools/dns-mcp-server/README.md` with Docker instructions
- [ ] Update `tools/shodan_mcp/README.md` with Docker instructions
- [ ] Document environment variables needed
- [ ] Add examples of running containers

### 5.2 Update Project Docs
- [ ] Update `docs/TOOLS.md` with "Status: Containerized" for both tools
- [ ] Add Claude Desktop configuration examples to `docs/DEPLOYMENT.md`
- [ ] Document any issues encountered and solutions

## Phase 6: Cloud Run Preparation (Future)

*Not needed immediately, but keep in mind:*
- [ ] Test building containers for Cloud Run (may need multi-stage builds)
- [ ] Document gcloud deployment commands
- [ ] Handle secrets/API keys in Cloud Run (Secret Manager)
- [ ] Test deployed endpoints
- [ ] Update Claude Desktop config with Cloud Run URLs

---

## Key Technical References

**FastMCP HTTP Mode:**
- Check FastMCP docs for HTTP/SSE transport examples
- May need to use `mcp.run(transport="sse")` or similar

**MCP SDK HTTP/SSE:**
- Different from FastMCP - uses ASGI framework
- May need to use `sse_server()` instead of `stdio_server()`
- Check MCP Python SDK examples for HTTP transport

**Docker Best Practices:**
- Use multi-stage builds if images get large
- .dockerignore to exclude unnecessary files
- Poetry configuration in Docker (consider `poetry install --no-dev`)

**Environment Variables:**
- Use docker-compose .env file for local development
- Cloud Run uses Secret Manager for production
- Never commit .env files with real secrets

---

## Potential Issues to Watch For

1. **Port conflicts** - Make sure 8001 and 8002 aren't in use
2. **FastMCP vs MCP SDK differences** - HTTP setup is different between them
3. **Poetry in Docker** - May need to configure poetry not to create venv
4. **Shodan API key** - Must be provided via environment, test with invalid key to verify error handling
5. **File permissions** - Docker runs as root by default, may need user mapping
6. **Log visibility** - Ensure logs are visible in docker-compose output

---

## Success Criteria

✅ Both containers build successfully  
✅ Both containers run and expose HTTP on port 8000  
✅ docker-compose orchestrates both services  
✅ Claude Desktop can connect and discover tools  
✅ Tools are functional and return correct results  
✅ Error handling works appropriately  
✅ Documentation is updated
