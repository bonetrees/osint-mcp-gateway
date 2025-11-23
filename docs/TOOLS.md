# OSINT Tools Inventory

Living document tracking all MCP servers in this project.

## Active Tools

### DNS-OSINT
**Status:** Built, needs containerization  
**Capabilities:**
- Standard DNS queries (A, AAAA, MX, TXT, NS, SOA, CNAME, CAA, SRV, PTR)
- Bulk DNS operations
- DNS propagation checking (detect cache poisoning, geographic steering)
- Wildcard DNS detection
- Response time analysis for anomaly detection
- Reverse DNS lookups

**Use Cases:**
- Domain ownership and configuration analysis
- Detecting DNS hijacking or manipulation
- Infrastructure reconnaissance
- CDN and hosting identification

**Location:** `tools/dns-osint/` (to be added)

---

### Shodan
**Status:** Built, needs containerization  
**Capabilities:**
- Host lookup with service details
- Search with flexible query filters
- Result count and statistics
- Account information and quota tracking

**Use Cases:**
- Internet-connected device discovery
- Infrastructure reconnaissance
- Vulnerability research
- Service version detection

**Location:** `tools/shodan/` (to be added)

---

## Planned Tools

### WHOIS
**Status:** Not started  
**Capabilities:** Domain registration and ownership information

### VirusTotal
**Status:** Not started  
**Capabilities:** File, URL, domain, IP reputation checking

### URLScan.io
**Status:** Not started  
**Capabilities:** URL analysis and screenshot capture

### Passive DNS
**Status:** Not started  
**Capabilities:** Historical DNS resolution data

---

## Adding New Tools

When adding a new tool:
1. Create directory under `tools/[tool-name]/`
2. Implement MCP server with HTTP transport
3. Create Dockerfile
4. Add service to docker-compose.yml
5. Update this inventory
6. Document capabilities and use cases

## Tool Design Principles

- **Single responsibility** - Each tool does one thing well
- **Self-documenting** - Tool descriptions in MCP protocol should be clear
- **Independent** - No dependencies on other tools
- **Standard interface** - HTTP on port 8000, FastMCP conventions
