# Changelog

## [0.3.0] - 2024-11-23 - HTTP/SSE Transport Added

### Added - HTTP/SSE Transport Support

- Added FastMCP-based HTTP/SSE transport alongside existing stdio transport
- Created `server_fastmcp.py` - FastMCP server implementation
- Created `tools_fastmcp.py` - Adapter layer for FastMCP compatibility
- Updated `__main__.py` to support transport selection via CLI arguments
- Added `fastmcp` as a dependency in `pyproject.toml`

### Configuration

- Supports both stdio (default) and SSE transports
- SSE server runs on configurable port (default: 8002)
- Claude Desktop integration via `mcp-remote` bridge
- Documentation added for both transport configurations

### Testing

Successfully tested all 4 tools via SSE transport with Claude Desktop:
- ✅ shodan_host_lookup - Tested with 8.8.8.8 (Google DNS)
- ✅ shodan_search - Tested with "nginx country:US" 
- ✅ shodan_count - Tested with "apache"
- ✅ shodan_info - Account details retrieved

### Architecture
```
Claude Desktop (stdio) → mcp-remote (bridge) → SSE Server (localhost:8002)
```

All refactored modules (client, validators, formatters, tools) remain unchanged - demonstrating the value of the modular architecture from v0.2.0.

## [0.2.0] - 2024-11-23 - Shodan MCP Refactor Complete

### Major Refactor - Modular Architecture

Completely refactored the Shodan MCP server to improve separation of concerns, modularity, and testability. This was a comprehensive restructuring that reduced server.py from 430 lines to 118 lines (73% reduction) while adding functionality and improving maintainability.

#### Added - New Modules

**Infrastructure Layer:**
- `client.py` - ShodanClient wrapper class for consistent API access
  - Environment-based initialization with error handling
  - Mockable interface for testing
  - Centralized logging
- `validators.py` - Input validation utilities
  - validate_ip() - IPv4 address validation
  - validate_query() - Search query validation
  - validate_limit() - Result limit validation and clamping
- `formatters.py` - Response formatting utilities
  - format_host_info() - Host lookup results
  - format_search_results() - Search results
  - format_count_results() - Count results
  - format_account_info() - Account information
  - format_error() - Error messages

**Tool Layer:**
- `tools/__init__.py` - Tool exports and package definition
- `tools/host_lookup.py` - HostLookupTool class
  - Extracted from server.py
  - Self-contained with schema and execution logic
  - Comprehensive docstrings and examples
- `tools/search.py` - SearchTool class
  - Search with flexible query filters
  - Security warnings for sensitive searches
  - Result pagination support
- `tools/count.py` - CountTool class
  - Lightweight result counting
  - No data retrieval overhead
- `tools/info.py` - InfoTool class
  - Account information and credit tracking
  - Quota management support

#### Changed - Server Architecture

**server.py refactored:**
- Replaced global `api` variable with `ShodanClient.from_environment()`
- Introduced tool registry pattern (TOOLS dictionary)
- Simplified `handle_list_tools()` to iterate over registry
- Replaced 60-line match statement with registry lookup
- Unified error handling for all tools
- Cleaned up imports (removed unused `json` import)
- Added comprehensive error messages via formatters

**Code Metrics:**
- server.py: 430 lines → 118 lines (73% reduction)
- Modularity: 1 file → 8 files with clear responsibilities
- Cyclomatic complexity: Dramatically reduced
- Maintainability index: Significantly improved

#### Architecture Improvements

1. **Separation of Concerns**: Each module has one clear responsibility
2. **Open/Closed Principle**: Add new tools without modifying server.py logic
3. **Dependency Injection**: Tools receive client instance, not global state
4. **Testability**: Can mock client and test each component independently
5. **Extensibility**: New tools require only 3 lines of code:
   - Create tool file
   - Import tool class
   - Add to TOOLS registry

#### Testing

All tools thoroughly tested:
- ✅ host_lookup: Tested with valid IPs (8.8.8.8, 1.1.1.1) and invalid input
- ✅ search: Tested with various queries and validation
- ✅ count: Tested with multiple query types
- ✅ info: Tested account information retrieval
- ✅ Tool registry: Verified dynamic tool loading

#### Documentation

- Created `SHODAN_REFACTOR.md` - Comprehensive refactor plan and execution log
- Created `MCP_GATEWAY_DESIGN.md` - Design doc for future dynamic tool system
- Updated all module docstrings with examples
- Added inline comments for complex logic

### Technical Debt Addressed

- ❌ God module anti-pattern (server.py doing everything)
- ❌ Global state (global `api` variable)
- ❌ Tight coupling (all logic in one file)
- ❌ Code duplication (repeated patterns in each tool)
- ❌ Hard to test (everything tightly coupled)
- ❌ Hard to extend (must edit large file for new tools)

### Benefits Realized

- ✅ **Development Velocity**: New tools can be added in minutes
- ✅ **Code Quality**: Clear, self-documenting architecture
- ✅ **Testability**: Each component can be tested independently
- ✅ **Maintainability**: Easy for new developers to understand
- ✅ **Reliability**: Isolated failure domains
- ✅ **Extensibility**: Tool registry makes additions trivial

---

## [0.1.0] - 2024-11-23 - Initial Project Setup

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
