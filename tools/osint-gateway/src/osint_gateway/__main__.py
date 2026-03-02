"""CLI entrypoint for the OSINT Gateway.

Usage:
    python -m osint_gateway
    python -m osint_gateway --transport stdio
    python -m osint_gateway --port 9000 --health-interval 30
"""

import argparse
import ipaddress
import sys

from .logging_config import setup_logging

logger = setup_logging("osint-gateway.main")

TRANSPORTS = ("streamable-http", "sse", "stdio")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        prog="osint_gateway",
        description="OSINT Gateway — MCP gateway aggregating OSINT backend servers",
    )
    parser.add_argument(
        "--transport",
        choices=TRANSPORTS,
        default="streamable-http",
        help="MCP transport (default: streamable-http)",
    )
    parser.add_argument(
        "--host",
        default="0.0.0.0",
        help="Host to bind to (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=9000,
        help="Port to listen on (default: 9000)",
    )
    parser.add_argument(
        "--health-interval",
        type=int,
        default=60,
        help="Health check interval in seconds, 0 to disable periodic checks (default: 60)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """Run the OSINT Gateway."""
    args = parse_args(argv)

    # Deferred import — gateway triggers module-level mount loop
    from .gateway import (  # pylint: disable=import-outside-toplevel
        configure,
        gateway,
        run_kwargs,
    )

    if args.transport == "stdio":
        logger.info("Starting OSINT Gateway with stdio transport...")
        configure(health_interval=args.health_interval)
    else:
        # Security warning for non-loopback host
        def _is_loopback(host: str) -> bool:
            if host == "localhost":
                return True
            try:
                return ipaddress.ip_address(host).is_loopback
            except ValueError:
                return False

        if not _is_loopback(args.host):
            logger.warning(
                "Binding to %s — the gateway will be reachable from other machines on the network (non-loopback address)",
                args.host,
            )

        logger.info(
            "Starting OSINT Gateway (transport=%s, port=%s, health_interval=%ss)",
            args.transport,
            args.port,
            args.health_interval,
        )

        configure(
            host=args.host,
            port=args.port,
            health_interval=args.health_interval,
        )

    # Import tools package to trigger local tool registration (Phase 4)
    from . import (  # pylint: disable=import-outside-toplevel,unused-import
        tools,  # noqa: F401
    )

    gateway.run(transport=args.transport, **run_kwargs)


if __name__ == "__main__":
    sys.exit(main())
