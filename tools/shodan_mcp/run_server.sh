#!/bin/bash
# Shodan MCP Server Wrapper Script

# Change to the project directory
cd "$(dirname "$0")"

# Add common Poetry paths to PATH
export PATH="$HOME/.local/bin:$HOME/.poetry/bin:/usr/local/bin:$PATH"

# Try to find and run poetry
if command -v poetry &> /dev/null; then
    poetry run python -m shodan_mcp
else
    echo "Poetry not found in PATH" >&2
    exit 1
fi
