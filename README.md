# OSINT MCP Tools Development

A collection of modular MCP (Model Context Protocol) servers for OSINT and threat intelligence investigation, designed to work as a conversational investigation toolkit with Claude.

## Purpose

This project focuses on **building and maintaining** investigative tools, not conducting investigations. Each tool is a self-contained MCP server that exposes specific OSINT capabilities through a standardized interface.

## Architecture

- **One container per tool** - Each MCP server is independently deployable
- **HTTP/SSE transport** - All servers use HTTP (required for Cloud Run)
- **Docker Compose for local dev** - Spin up all tools with one command
- **Cloud Run for production** - Each tool deployed as separate service

## Current Tools

- **DNS-OSINT** - Comprehensive DNS reconnaissance and analysis
- **Shodan** - Internet-connected device and service discovery

## Project Structure

```
/docs              Project documentation
/tools             Individual MCP server implementations
docker-compose.yml Local orchestration
```

## Documentation

- **[PROJECT_VISION.md](docs/PROJECT_VISION.md)** - What we're building and why
- **[DEPLOYMENT.md](docs/DEPLOYMENT.md)** - Docker/Cloud Run deployment strategy
- **[TOOLS.md](docs/TOOLS.md)** - Inventory of all OSINT tools
- **[DEVELOPMENT.md](docs/DEVELOPMENT.md)** - Development guidelines and tool usage ⚠️ **READ THIS FIRST**

## Usage

See individual tool READMEs for specific documentation. For investigation workflows using these tools, see the separate "Threat Intel Investigation" Claude Project.

## Development

⚠️ **IMPORTANT:** When working on this project with Claude, always use **filesystem MCP tools** for file operations, not container tools. See [DEVELOPMENT.md](docs/DEVELOPMENT.md) for details.

This is a development workspace. All tools follow consistent patterns for containerization, HTTP transport, and deployment to maintain portability and ease of use.
