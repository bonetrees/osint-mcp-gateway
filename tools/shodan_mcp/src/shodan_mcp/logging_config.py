"""
Logging configuration for Shodan MCP server.

This module provides centralized logging configuration using
Python standard logging.
"""

import logging
import os

# Environment variable to control logging level
LOG_LEVEL = os.getenv("SHODAN_MCP_LOG_LEVEL", "INFO").upper()

# Valid log levels
VALID_LEVELS = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


def setup_logging(name: str = "shodan-mcp") -> logging.Logger:
    """
    Set up logging configuration for the Shodan MCP server.

    Args:
        name: Logger name (default: "shodan-mcp")

    Returns:
        Configured logger instance
    """
    # Validate log level
    level = LOG_LEVEL if LOG_LEVEL in VALID_LEVELS else "INFO"

    # Create logger
    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, level))

    # Remove existing handlers to avoid duplicates
    logger.handlers = []

    # Create console handler with custom format
    handler = logging.StreamHandler()
    handler.setLevel(getattr(logging, level))

    # Create formatter
    formatter = logging.Formatter(
        "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    handler.setFormatter(formatter)

    # Add handler to logger
    logger.addHandler(handler)

    return logger
