# Project Vision

## Goal

Build an OSINT investigation co-pilot by creating modular, conversational MCP tools that enable natural language threat intelligence research.

## Core Concept: "Vibe Investigate"

Instead of manual tool orchestration or rigid workflows, investigators should be able to explore suspicious activity through natural conversation. When you find something suspicious (an IP, domain, hash, etc.), you ask Claude to investigate, and it has immediate access to the right OSINT tools.

## What This Project IS

- A collection of standalone MCP servers for OSINT tasks
- Containerized, HTTP-based services ready for Cloud Run
- Self-documenting tools with clear capabilities
- A development workspace for building new investigative tools

## What This Project IS NOT

- A reporting system (no ICD compliance, no secdoc2vec integration)
- A multi-agent orchestration platform
- An investigation workspace (that's a separate Claude Project)
- A monolithic application

## Philosophy

**Tools should be:**
- **Modular** - One capability per server, independently deployable
- **Self-contained** - No shared dependencies between tools
- **Conversational** - Designed to work naturally with LLM interaction
- **Portable** - Same container runs locally and in production

**Development should be:**
- **Iterative** - Build one tool, containerize it, deploy it, repeat
- **Practical** - Documentation emerges from actual use, not speculation
- **Focused** - Each tool does one thing well

## Success Criteria

You can spin up all OSINT tools with one command locally, deploy them independently to Cloud Run, and conduct fluid, conversational investigations without switching contexts or manually orchestrating tools.
