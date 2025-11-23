# Changelog

## [Unreleased] - 2024-11-23

### Added - Initial Project Setup

#### Project Structure
- Created monorepo structure for OSINT MCP tools development
- Added `/docs` directory with comprehensive project documentation:
  - `PROJECT_VISION.md` - Defines "vibe investigate" concept and project goals
  - `DEPLOYMENT.md` - Docker/HTTP/Cloud Run deployment strategy
  - `TOOLS.md` - Living inventory of OSINT tools (active and planned)
  - `DEVELOPMENT.md` - Critical guidelines for using filesystem MCP tools vs container tools
- Created `/tools` directory for MCP server implementations
- Added `docker-compose.yml` template for local orchestration
- Updated main `README.md` with project overview and structure

#### Tool Migration
- Migrated DNS-OSINT MCP server to `/tools/dns-mcp-server/`
- Migrated Shodan MCP server to `/tools/shodan_mcp/`
- Removed nested `.git` repositories (now part of monorepo)

#### Documentation
- Established core architecture decisions:
  - HTTP/SSE transport required (not stdio)
  - One container per tool
  - Port 8000 standard for all containers
  - docker-compose for local, Cloud Run for production
- Documented filesystem access patterns to avoid container/host confusion

### Project Goals Established

**What This Project IS:**
- A collection of standalone MCP servers for OSINT tasks
- Containerized, HTTP-based services ready for Cloud Run
- Self-documenting tools with clear capabilities
- A development workspace for building new investigative tools

**What This Project IS NOT:**
- A reporting system (no ICD compliance, no secdoc2vec integration)
- A multi-agent orchestration platform
- An investigation workspace (that's a separate Claude Project)
- A monolithic application

### Next Steps (Not Yet Implemented)

The following work items are ready to be tackled in the next session:

1. **Convert DNS-OSINT to HTTP/SSE Transport**
   - Currently uses stdio transport via FastMCP
   - Needs to expose HTTP endpoint on port 8000
   - Update server.py to use HTTP mode

2. **Convert Shodan to HTTP/SSE Transport**
   - Currently uses stdio transport via stdio_server
   - Needs to expose HTTP endpoint on port 8000
   - Update server initialization for HTTP mode

3. **Create Dockerfile for DNS-OSINT**
   - Base image: python:3.13-slim
   - Install dependencies via poetry
   - Expose port 8000
   - Set CMD to run server in HTTP mode

4. **Create Dockerfile for Shodan**
   - Base image: python:3.13-slim
   - Install dependencies (consider poetry or pip)
   - Handle .env for SHODAN_API_KEY
   - Expose port 8000
   - Set CMD to run server in HTTP mode

5. **Update docker-compose.yml**
   - Uncomment and configure dns-osint service (port 8001:8000)
   - Uncomment and configure shodan service (port 8002:8000)
   - Add environment variable configuration
   - Test local orchestration

6. **Testing & Validation**
   - Build containers locally
   - Test with `docker-compose up`
   - Verify HTTP endpoints respond
   - Test Claude Desktop connection to localhost:8001 and localhost:8002
   - Validate tool discovery and invocation

### Notes

- Both tools currently functional with stdio transport
- Filesystem MCP tools must be used for file operations (not container tools)
- This is a development-only project; investigation work happens in separate Claude Project
- Python 3.13 chosen as baseline for both tools

### Technical Debt / Known Issues

- DNS-OSINT uses FastMCP, Shodan uses low-level MCP SDK (different patterns)
- Need to standardize HTTP/SSE configuration approach
- Shodan has .env file that needs to be handled properly in Docker
- Both tools have their own dependency management (poetry) to maintain

---

## References

- FastMCP HTTP transport docs: (to be consulted during implementation)
- MCP HTTP/SSE spec: (to be consulted during implementation)
- Docker multi-stage builds: (may be useful for optimization)
