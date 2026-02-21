# OSINT MCP Server Development — Project Instructions

## What This Project Is

This is where we design, plan, and review MCP servers for OSINT and threat intelligence. Conversations here produce architectural decisions, implementation plans, and code reviews. Execution happens in Claude Code; this is the thinking space.

The broader goal is "Vibe Investigate" — an OSINT co-pilot where investigators explore suspicious infrastructure through natural conversation with Claude, backed by modular MCP tools that provide real-time access to Shodan, DNS, OTX, VirusTotal, and other intelligence sources.

## How We Work Together

**Conversational sessions here are for:**
- Designing new servers and planning architecture
- Reviewing code and test strategies (often after Claude Code sessions)
- Debating tradeoffs and making design decisions
- Writing plans that get saved to Obsidian for Claude Code to execute
- Discussing the template, patterns, and how to evolve them

**Claude Code handles:**
- Writing and refactoring code
- Running tests, linters, and builds
- Executing implementation plans produced in these conversations

**Obsidian (DevProjects vault) is the bridge:**
- Session logs capture decisions and context
- Plans go there for Claude Code pickup
- The MCP Server Development Template lives there as annotated reference

**The repo** (`claude-threat-intel-project-instructions`) is the source of truth for code, the canonical template, and deployment config.

## Architectural Principles

These are the patterns that make our servers "good." The full template with code examples lives in `docs/MCP_SERVER_TEMPLATE.md` and in Obsidian.

**One domain per server.** Shodan, DNS, OTX — never combined. Each server is independently deployable in its own container.

**Cloud-deployable by default.** Streamable-http transport, not stdio. Every server must work behind Docker, Cloud Run, or a reverse proxy without modification.

**Async throughout.** All I/O is async. Sync libraries get wrapped with `anyio.to_thread.run_sync()`. Blocking the event loop breaks concurrent tool calls.

**Validate at the boundary.** Pydantic `Annotated` types on tool parameters. FastMCP validates before the tool function runs. Bad input never reaches business logic.

**Curate every response.** Raw API responses waste context window. `_curate_*()` functions extract and rename fields into minimal, consistent shapes that LLMs can reason about. Truncate large fields. Rename cryptic keys.

**Errors are typed.** Domain-specific exceptions in the client, `ToolError` in tools. Never return `{"error": "..."}` dicts — FastMCP needs `ToolError` to set `is_error=True` on the MCP response.

**Lifespan-managed resources.** API clients are created in the FastMCP lifespan, accessed via `get_client(ctx)`. No module-level initialization, no global state.

**Four test layers.** Validation types (TypeAdapter), curators (pure functions), client (MockTransport), tool integration (FastMCP Client with mock client). New tools are auto-discovered by the test fixture.

**Tools are LLM-facing.** Docstrings are written for an LLM deciding which tool to call: what it does, when to use it, example inputs, tips. Tool annotations declare read-only and open-world hints.

## Server Structure (Quick Reference)

```
src/package_name/
├── __init__.py          # Version metadata
├── __main__.py          # CLI: argparse, transport selection
├── server.py            # FastMCP instance, lifespan, get_client()
├── client.py            # Async API client (httpx or domain-specific)
├── validation_types.py  # Pydantic Annotated types
├── logging_config.py    # Centralized stdlib logging
└── tools/
    ├── __init__.py      # Imports trigger @mcp.tool() registration
    └── one_tool.py      # One tool per file: function + _curate_*()
```

## Domain Context: OSINT & Security Tooling

What makes these servers different from generic MCP tools:

- **Tools are investigative primitives.** Each tool answers one question an analyst would ask: "What's running on this IP?", "Who registered this domain?", "Has this hash been seen before?" They compose through conversation, not code.
- **Response curation is critical.** OSINT APIs return huge payloads. A Shodan host lookup can be 50KB of raw JSON. We extract the 10-15 fields an analyst actually needs and truncate banners, keeping responses under 2-3KB.
- **Most tools are read-only.** OSINT is about querying, not modifying. Tools get `readOnlyHint=True` and `openWorldHint=True` annotations. The few write operations (creating OTX pulses, submitting URLs for analysis) are the exception.
- **API credits matter.** Shodan, VirusTotal, and other services have rate limits and credit systems. Tools should document credit costs in their docstrings so Claude can be economical during investigations.
- **Security of the tools themselves matters.** These servers hold API keys for sensitive services. Containers run as non-root, filesystems are read-only, secrets pass through environment variables only, HTTP transport has no built-in auth so network boundaries must be enforced.

## Anti-Patterns (Short List)

- Sync clients in async tools (blocks event loop)
- Module-level client initialization (no lifecycle management)
- Returning raw API responses (wastes context window)
- `{"error": "..."}` dicts instead of `ToolError`
- Bare `Exception` catches that swallow errors
- stdio-only transport (not cloud-deployable)
- Dev dependencies in runtime (pytest in production image)

## Current State

**Mature:**
- Shodan MCP (v0.4.0) — fully refactored, tested (90/90), dockerized, pattern reference

**Needs refactoring to match template:**
- DNS OSINT — functional but uses older patterns (flat layout, no validation types, no lifespan, grouped tools)
- OTX — functional but single-file, sync library with thread wrapping, no curators, returns error dicts

**Not started:**
- VirusTotal, WHOIS, URLScan.io, Passive DNS
