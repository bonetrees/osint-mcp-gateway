"""
Logging configuration for RIPEStat MCP server.

This module provides centralized logging configuration using
Python standard logging.
"""

import logging
import os

# Environment variable to control logging level
LOG_LEVEL = os.getenv("RIPESTAT_MCP_LOG_LEVEL", "INFO").upper()

# Valid log levels
VALID_LEVELS = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


def setup_logging(name: str = "ripestat-mcp") -> logging.Logger:
    """
    Set up logging configuration for the RIPEStat MCP server.

    Args:
        name: Logger name (default: "ripestat-mcp")

    Returns:
        Configured logger instance
    """
    # Validate log level
    level = LOG_LEVEL if LOG_LEVEL in VALID_LEVELS else "INFO"

    # Create logger
    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, level))

    # Remove existing handlers to avoid duplicates and close them properly
    for existing_handler in list(logger.handlers):
        logger.removeHandler(existing_handler)
        existing_handler.close()

    # Prevent log records from being propagated to ancestor loggers
    logger.propagate = False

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
