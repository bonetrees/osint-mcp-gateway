"""Logging configuration for the OSINT Gateway."""

import logging
import os

LOG_LEVEL = os.getenv("GATEWAY_LOG_LEVEL", "INFO").upper()

VALID_LEVELS = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


def setup_logging(name: str = "osint-gateway") -> logging.Logger:
    """Set up logging for the OSINT Gateway.

    Args:
        name: Logger name (default: "osint-gateway")

    Returns:
        Configured logger instance
    """
    level = LOG_LEVEL if LOG_LEVEL in VALID_LEVELS else "INFO"

    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, level))

    # Remove existing handlers to avoid duplicates
    for existing_handler in list(logger.handlers):
        logger.removeHandler(existing_handler)
        existing_handler.close()

    logger.propagate = False

    handler = logging.StreamHandler()
    handler.setLevel(getattr(logging, level))

    formatter = logging.Formatter(
        "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    handler.setFormatter(formatter)

    logger.addHandler(handler)

    return logger
