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
- **[MCP_SERVER_TEMPLATE.md](docs/MCP_SERVER_TEMPLATE.md)** - Reference architecture and patterns for building new MCP servers
- **[GATEWAY_TEMPLATE.md](docs/GATEWAY_TEMPLATE.md)** - Gateway-specific architecture and composition patterns

## Usage

See individual tool READMEs for specific documentation.

## Development

Each MCP server follows the patterns documented in [MCP_SERVER_TEMPLATE.md](docs/MCP_SERVER_TEMPLATE.md). See individual tool READMEs and CLAUDE.md files for server-specific development guidance.

This is a development workspace. All tools follow consistent patterns for containerization, HTTP transport, and deployment to maintain portability and ease of use.
