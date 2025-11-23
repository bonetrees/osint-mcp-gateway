# MCP Gateway: Dynamic Tool Discovery & Hot Reload System

**Status:** Concept / Design Phase  
**Priority:** High - Game changer for investigative workflows  
**Date:** 2024-11-23

## Executive Summary

An MCP Gateway would enable dynamic discovery, aggregation, and hot-reloading of multiple MCP servers, allowing Claude to access new tools without restart and potentially write/test new tools on-the-fly. This creates a recursive development environment where investigative tools can be rapidly prototyped and deployed during active investigations.

## The Core Problem

**Current State:**
- Each MCP server runs independently
- Claude Desktop needs restart to discover new tools
- Tool development requires manual configuration updates
- No way to dynamically add capabilities during an investigation

**Desired State:**
- One gateway aggregates all MCP servers
- New tools discovered automatically
- Hot-reload for rapid iteration
- Claude can write and test new tools immediately

## The Vision: Recursive AI Development

```
┌─────────────────────────────────────────────┐
│  Claude needs a tool to analyze X           │
│              ↓                               │
│  Claude writes MCP server for X             │
│              ↓                               │
│  Gateway detects & hot-reloads server       │
│              ↓                               │
│  Claude immediately has access to tool      │
│              ↓                               │
│  Claude tests tool, finds issues            │
│              ↓                               │
│  Claude fixes code, gateway reloads         │
│              ↓                               │
│  Tool works, investigation continues        │
└─────────────────────────────────────────────┘
```

## Architecture

### High-Level Design

```
┌──────────────────────────────────────────┐
│       Claude Desktop (MCP Client)        │
└──────────────┬───────────────────────────┘
               │ Single MCP Connection
               │
┌──────────────▼───────────────────────────┐
│          MCP Gateway (Router)            │
│  ┌────────────────────────────────────┐  │
│  │  Tool Discovery & Registration    │  │
│  │  - Scans servers/ directory       │  │
│  │  - Aggregates tool schemas        │  │
│  │  - Maps tool → server             │  │
│  └────────────────────────────────────┘  │
│  ┌────────────────────────────────────┐  │
│  │  Request Routing                   │  │
│  │  - Routes tool calls to servers   │  │
│  │  - Handles responses              │  │
│  │  - Error aggregation              │  │
│  └────────────────────────────────────┘  │
│  ┌────────────────────────────────────┐  │
│  │  Hot Reload (watchdog)             │  │
│  │  - Monitors file changes          │  │
│  │  - Reloads modified servers       │  │
│  │  - Updates tool registry          │  │
│  └────────────────────────────────────┘  │
│  ┌────────────────────────────────────┐  │
│  │  Safety & Approval System          │  │
│  │  - Review queue for new servers   │  │
│  │  - Sandboxing & resource limits   │  │
│  │  - Audit logging                  │  │
│  └────────────────────────────────────┘  │
└──┬────────┬────────┬────────┬────────────┘
   │        │        │        │
   ▼        ▼        ▼        ▼
┌─────┐  ┌─────┐  ┌─────┐  ┌─────┐
│DNS  │  │Shodan│ │Packet│ │ ... │
│MCP  │  │MCP  │  │Analyze│ │     │
└─────┘  └─────┘  └─────┘  └─────┘
```

### Directory Structure

```
mcp-gateway/
├── gateway/
│   ├── __init__.py
│   ├── router.py          # Main gateway logic
│   ├── discovery.py       # Server discovery & loading
│   ├── reloader.py        # Hot reload with watchdog
│   ├── safety.py          # Sandboxing & approval
│   └── server.py          # HTTP/SSE MCP server
├── servers/               # MCP servers directory
│   ├── approved/          # Human-approved servers
│   │   ├── dns-osint/
│   │   ├── shodan/
│   │   └── ...
│   ├── pending/           # Awaiting approval
│   │   └── new-tool/
│   └── templates/         # Server templates
│       └── basic-mcp-server/
├── config/
│   ├── gateway.yml        # Gateway configuration
│   └── approved_servers.json
├── logs/
│   ├── gateway.log
│   └── server_loads.log
└── README.md
```

## Implementation Options

### Option 1: Process-Based Isolation (Recommended for Safety)

**Architecture:**
- Each MCP server runs as separate subprocess
- stdio communication with each server
- Gateway translates between HTTP/SSE and stdio

**Pros:**
- Strong isolation between servers
- Server crash doesn't crash gateway
- Easy resource limiting (CPU, memory)
- Clear security boundaries

**Cons:**
- Overhead of process management
- More complex IPC
- Slower startup time

**Code Sketch:**
```python
import subprocess
import json
from typing import Dict, Any

class ProcessMCPGateway:
    def __init__(self, servers_dir: str):
        self.servers_dir = servers_dir
        self.processes: Dict[str, subprocess.Popen] = {}
        self.tool_map: Dict[str, str] = {}  # tool_name -> server_name
        
    def start_server(self, server_name: str) -> bool:
        """Start MCP server as subprocess."""
        try:
            proc = subprocess.Popen(
                ['python', '-m', f'servers.{server_name}'],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1
            )
            self.processes[server_name] = proc
            
            # Discover tools from this server
            self.discover_tools(server_name, proc)
            return True
        except Exception as e:
            logger.error(f"Failed to start {server_name}: {e}")
            return False
    
    def discover_tools(self, server_name: str, proc: subprocess.Popen):
        """Get tool list from server via stdio."""
        request = {
            "jsonrpc": "2.0",
            "method": "tools/list",
            "id": 1
        }
        proc.stdin.write(json.dumps(request) + '\n')
        proc.stdin.flush()
        
        response = json.loads(proc.stdout.readline())
        for tool in response.get('result', {}).get('tools', []):
            self.tool_map[tool['name']] = server_name
    
    def call_tool(self, tool_name: str, arguments: dict) -> Any:
        """Route tool call to appropriate server."""
        server_name = self.tool_map.get(tool_name)
        if not server_name:
            raise ValueError(f"Unknown tool: {tool_name}")
        
        proc = self.processes[server_name]
        request = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments
            },
            "id": 2
        }
        
        proc.stdin.write(json.dumps(request) + '\n')
        proc.stdin.flush()
        
        response = json.loads(proc.stdout.readline())
        return response.get('result')
    
    def reload_server(self, server_name: str):
        """Hot reload a server."""
        if server_name in self.processes:
            self.processes[server_name].terminate()
            self.processes[server_name].wait()
        
        self.start_server(server_name)
```

### Option 2: HTTP/SSE Transport (Best for Production)

**Architecture:**
- Each MCP server runs as HTTP service on different port
- Gateway aggregates via HTTP requests
- Natural fit for our containerization plans

**Pros:**
- Clean separation of concerns
- Easy to scale horizontally
- Works with containers
- Standard protocols
- Easier debugging (curl, Postman, etc.)

**Cons:**
- More network overhead
- Need port management
- More complex configuration

**Code Sketch:**
```python
import httpx
from fastapi import FastAPI
from typing import Dict, List

class HTTPMCPGateway:
    def __init__(self):
        self.app = FastAPI()
        self.servers: Dict[str, str] = {}  # name -> URL
        self.tool_map: Dict[str, str] = {}  # tool -> server_name
        
    def register_server(self, name: str, url: str):
        """Register a new MCP server."""
        self.servers[name] = url
        asyncio.create_task(self.discover_tools(name))
    
    async def discover_tools(self, server_name: str):
        """Discover tools from an HTTP MCP server."""
        url = self.servers[server_name]
        async with httpx.AsyncClient() as client:
            response = await client.get(f"{url}/mcp/tools")
            tools = response.json()
            
            for tool in tools:
                self.tool_map[tool['name']] = server_name
    
    @app.get("/mcp/tools")
    async def list_tools(self):
        """Aggregate tools from all servers."""
        all_tools = []
        
        async with httpx.AsyncClient() as client:
            tasks = [
                client.get(f"{url}/mcp/tools")
                for url in self.servers.values()
            ]
            responses = await asyncio.gather(*tasks)
            
            for response in responses:
                all_tools.extend(response.json())
        
        return all_tools
    
    @app.post("/mcp/tools/{tool_name}/call")
    async def call_tool(self, tool_name: str, arguments: dict):
        """Route tool call to appropriate server."""
        server_name = self.tool_map.get(tool_name)
        if not server_name:
            raise HTTPException(404, f"Unknown tool: {tool_name}")
        
        server_url = self.servers[server_name]
        
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{server_url}/mcp/tools/{tool_name}/call",
                json=arguments
            )
            return response.json()
```

### Option 3: Import-Based (Fastest, Least Isolated)

**Architecture:**
- Import MCP server modules directly
- Call functions in-process
- Use importlib.reload() for hot-reload

**Pros:**
- Fastest (no IPC overhead)
- Simplest code
- Easy debugging

**Cons:**
- No isolation (server crash = gateway crash)
- Shared memory space
- Security concerns
- Resource limits harder to enforce

**Not recommended for production, but useful for development.**

## Hot Reload Implementation

### File Watching with Watchdog

```python
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import time

class MCPReloadHandler(FileSystemEventHandler):
    def __init__(self, gateway, approval_required=True):
        self.gateway = gateway
        self.approval_required = approval_required
        self.pending_reloads = set()
        
    def on_modified(self, event):
        if not event.is_directory and event.src_path.endswith('.py'):
            server_name = self.extract_server_name(event.src_path)
            
            # Debounce: wait for multiple changes to settle
            self.pending_reloads.add(server_name)
            time.sleep(0.5)  # Simple debounce
            
            if server_name in self.pending_reloads:
                self.reload_server(server_name)
                self.pending_reloads.remove(server_name)
    
    def reload_server(self, server_name: str):
        """Reload a modified server."""
        if self.approval_required and not self.is_approved(server_name):
            logger.warning(f"Server {server_name} modified but not approved")
            self.gateway.queue_for_approval(server_name)
            return
        
        logger.info(f"🔄 Reloading {server_name}...")
        try:
            self.gateway.reload_server(server_name)
            logger.info(f"✓ {server_name} reloaded successfully")
        except Exception as e:
            logger.error(f"✗ Failed to reload {server_name}: {e}")
    
    def extract_server_name(self, file_path: str) -> str:
        """Extract server name from file path."""
        # e.g., /servers/dns-osint/server.py -> dns-osint
        parts = file_path.split('/')
        if 'servers' in parts:
            idx = parts.index('servers')
            return parts[idx + 1]
        return None
    
    def is_approved(self, server_name: str) -> bool:
        """Check if server is in approved list."""
        return server_name in self.gateway.approved_servers

# Usage
gateway = MCPGateway('./servers/')
handler = MCPReloadHandler(gateway, approval_required=True)
observer = Observer()
observer.schedule(handler, './servers/', recursive=True)
observer.start()

try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    observer.stop()
observer.join()
```

## Safety & Security

### Critical Safety Features

1. **Approval System**
   - New servers go to `pending/` directory
   - Human reviews code before approval
   - Approved servers moved to `approved/`
   - Approval logged with timestamp and reviewer

2. **Sandboxing**
   - Each server runs in restricted subprocess
   - Resource limits (CPU, memory, network)
   - File system access restrictions
   - No access to gateway internals

3. **Code Review Requirements**
   ```python
   class ServerApprovalSystem:
       def __init__(self):
           self.pending = []
           self.approved = set()
           self.rejected = set()
       
       def detect_new_server(self, server_path: str):
           """New server detected, queue for review."""
           if not self.is_approved(server_path):
               self.pending.append({
                   'path': server_path,
                   'detected_at': datetime.now(),
                   'status': 'pending_review'
               })
               self.notify_user(f"⚠️ New server requires approval: {server_path}")
       
       def approve_server(self, server_path: str, reviewer: str):
           """Human approves server after review."""
           self.approved.add(server_path)
           self.log_approval(server_path, reviewer)
           self.gateway.load_server(server_path)
           logger.info(f"✓ Server approved: {server_path} by {reviewer}")
       
       def reject_server(self, server_path: str, reason: str):
           """Human rejects server."""
           self.rejected.add(server_path)
           self.log_rejection(server_path, reason)
   ```

4. **Resource Limits**
   ```python
   import resource
   
   def set_resource_limits():
       """Set limits for subprocess."""
       # Max 1GB memory
       resource.setrlimit(
           resource.RLIMIT_AS,
           (1024 * 1024 * 1024, 1024 * 1024 * 1024)
       )
       
       # Max 60 seconds CPU time
       resource.setrlimit(
           resource.RLIMIT_CPU,
           (60, 60)
       )
   
   # Apply when starting server
   subprocess.Popen(
       [...],
       preexec_fn=set_resource_limits
   )
   ```

5. **Audit Logging**
   ```python
   class AuditLogger:
       def log_server_load(self, server_name: str, approved_by: str):
           audit_entry = {
               'event': 'server_load',
               'server': server_name,
               'timestamp': datetime.now().isoformat(),
               'approved_by': approved_by,
               'gateway_version': VERSION
           }
           self.write_audit_log(audit_entry)
       
       def log_tool_call(self, tool_name: str, server: str, args: dict):
           audit_entry = {
               'event': 'tool_call',
               'tool': tool_name,
               'server': server,
               'timestamp': datetime.now().isoformat(),
               'arguments': self.sanitize_args(args)  # Remove sensitive data
           }
           self.write_audit_log(audit_entry)
   ```

### Security Best Practices

- **Principle of Least Privilege**: Servers only get permissions they need
- **Defense in Depth**: Multiple layers of security (sandbox, limits, approval)
- **Audit Trail**: Every action logged for review
- **Fail Closed**: On error, deny access rather than allowing
- **Code Review**: All new servers reviewed before activation
- **Version Control**: All approved servers in git with change tracking

## Development Roadmap

### Phase 0: Foundation (Current)
- ✅ Build modular MCP servers (DNS, Shodan)
- ✅ Understand MCP protocol deeply
- ✅ Add HTTP/SSE transport to servers

### Phase 1: Basic Gateway (2-3 weeks)
**Goal:** Static configuration, manual server management

- [ ] Implement basic HTTP MCP gateway
- [ ] Static server configuration (config file)
- [ ] Request routing to multiple servers
- [ ] Tool aggregation and discovery
- [ ] Basic error handling
- [ ] Initial testing with DNS + Shodan

**Deliverable:** Gateway that aggregates existing MCP servers

### Phase 2: Hot Reload (1-2 weeks)
**Goal:** Development velocity improvement

- [ ] Add watchdog file monitoring
- [ ] Implement server reload logic
- [ ] Debouncing for rapid file changes
- [ ] Error recovery on failed reload
- [ ] Reload notifications to Claude

**Deliverable:** Changes to MCP servers take effect immediately

### Phase 3: Approval System (1-2 weeks)
**Goal:** Safety for dynamic server loading

- [ ] Pending/approved directory structure
- [ ] Code review UI (web interface?)
- [ ] Approval logging and audit trail
- [ ] Rejection with reason tracking
- [ ] Server signature/checksum verification

**Deliverable:** Safe system for adding new servers

### Phase 4: Sandboxing & Limits (2-3 weeks)
**Goal:** Production-ready security

- [ ] Process isolation for each server
- [ ] Resource limits (CPU, memory, network)
- [ ] File system restrictions
- [ ] Network access controls
- [ ] Crash isolation and recovery

**Deliverable:** Secure, production-ready gateway

### Phase 5: Self-Service Tooling (Advanced)
**Goal:** Claude can write and deploy tools

- [ ] Server template system
- [ ] Automated testing for new servers
- [ ] Claude can generate new MCP servers
- [ ] Approval workflow for AI-generated servers
- [ ] Rapid prototyping during investigations

**Deliverable:** Recursive AI development environment

## Use Cases

### Use Case 1: Investigation-Driven Development

**Scenario:** During threat intel investigation, need to analyze pcap files

**Current Workflow:**
1. Realize need packet analysis tool
2. Write MCP server for packet analysis
3. Configure Claude Desktop to use it
4. Restart Claude Desktop
5. Continue investigation
**Time:** 30+ minutes of context switching

**With Gateway:**
1. Realize need packet analysis tool
2. Write MCP server (Claude or human)
3. Gateway detects, queues for approval
4. Review and approve (30 seconds)
5. Tool immediately available
**Time:** 5 minutes, minimal context loss

### Use Case 2: Rapid Prototyping

**Scenario:** Testing different approaches to subdomain enumeration

**With Gateway:**
- Write v1 of subdomain tool
- Test immediately
- Find issues, fix code
- Gateway reloads
- Test again
- Iterate until perfect

**Benefits:**
- Tight feedback loop
- No configuration management
- Focus on tool logic, not plumbing

### Use Case 3: Collaborative Investigations

**Scenario:** Team investigation, members have specialized tools

**With Gateway:**
- Each investigator writes tools for their domain
- Tools shared via git
- Gateway discovers new tools automatically
- Team has access to all tools instantly

**Benefits:**
- Knowledge sharing through tools
- Collective capability building
- No manual coordination

### Use Case 4: Learning & Exploration

**Scenario:** Exploring new OSINT technique

**With Gateway:**
- Read about technique
- Prototype MCP server implementation
- Test technique immediately
- Iterate and refine
- Keep or discard based on results

**Benefits:**
- Low friction experimentation
- Learn by building
- Quick validation of ideas

## Technical Challenges

### Challenge 1: State Management
**Problem:** Servers may maintain state between calls  
**Solution:** 
- Document stateless design pattern
- Provide state management utilities
- Clear lifecycle hooks (init, cleanup)

### Challenge 2: Error Propagation
**Problem:** Error in one server shouldn't crash gateway  
**Solution:**
- Try/catch around all server calls
- Graceful degradation
- Error reporting to user
- Server health checks

### Challenge 3: Performance
**Problem:** Routing overhead for every call  
**Solution:**
- Connection pooling
- Response caching (where appropriate)
- Async/await throughout
- Profiling and optimization

### Challenge 4: Version Compatibility
**Problem:** MCP protocol evolves, servers may be on different versions  
**Solution:**
- Version negotiation
- Backward compatibility layer
- Clear version requirements
- Migration guides

## Future Enhancements

### Auto-Generated Documentation
- Gateway generates API docs from tool schemas
- Searchable tool catalog
- Usage examples
- Performance metrics

### Tool Marketplace
- Community-contributed MCP servers
- Ratings and reviews
- Security scanning
- One-click installation

### Analytics & Telemetry
- Tool usage patterns
- Performance monitoring
- Error tracking
- Investigation workflows

### Smart Routing
- Load balancing across identical tools
- Failover for critical tools
- Caching frequently-used results
- Rate limiting per tool

## Success Metrics

- **Development Velocity**: Time from "need tool" to "using tool"
  - Target: < 5 minutes (vs 30+ minutes currently)

- **Tool Diversity**: Number of available tools
  - Target: 20+ specialized OSINT tools

- **Investigation Efficiency**: Tools used per investigation
  - Target: 5+ tools per investigation (vs 1-2 currently)

- **Reliability**: Gateway uptime and error rate
  - Target: 99.9% uptime, <1% error rate

- **Safety**: Zero security incidents from dynamic loading
  - Target: 100% of new servers reviewed and approved

## Conclusion

An MCP Gateway represents a fundamental shift in how investigative tools are built and used. By enabling dynamic discovery, hot-reload, and potentially AI-generated tools, we create a recursive development environment where the tools themselves become part of the investigation workflow.

The key insight: **Investigation and tool development should be the same activity, not separate phases.**

This gateway makes that vision possible.

---

## References

- Model Context Protocol Spec: https://modelcontextprotocol.io/
- Watchdog (Python file monitoring): https://python-watchdog.readthedocs.io/
- FastAPI (HTTP framework): https://fastapi.tiangolo.com/
- Subprocess Security: https://docs.python.org/3/library/subprocess.html

## Next Steps

1. ✅ Complete Shodan MCP refactor
2. ✅ Add HTTP/SSE transport to both DNS and Shodan servers
3. [ ] Build Phase 1: Basic gateway with static config
4. [ ] Test with existing servers
5. [ ] Add hot-reload (Phase 2)
6. [ ] Build approval system (Phase 3)

---

**This is a game-changer. Let's build it.** 🚀
