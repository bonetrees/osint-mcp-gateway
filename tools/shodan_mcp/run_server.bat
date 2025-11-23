@echo off
REM Shodan MCP Server Wrapper Script for Windows

REM Change to the project directory
cd /d "%~dp0"

REM Try to find and run poetry
where poetry >nul 2>nul
if %errorlevel% == 0 (
    poetry run python -m shodan_mcp
) else (
    echo Poetry not found in PATH >&2
    exit /b 1
)
