"""Gateway local tool modules — imported for side-effect registration with FastMCP."""

from . import (  # noqa: F401
    gateway_status,
    list_backends,
)

__all__ = [
    "gateway_status",
    "list_backends",
]
