"""
DNS client with rate limiting for the DNS OSINT MCP server.

Owns resolver creation, record formatting, and rate limiting.
Managed via FastMCP lifespan — use get_client(ctx) in tools.
"""

import os

import aiodns
import dns.reversename
from asyncio_throttle import Throttler

from .logging_config import setup_logging

logger = setup_logging("dns-mcp.client")

RESOLVER_CONFIGS: dict[str, list[str]] = {
    "public": ["8.8.8.8", "1.1.1.1", "9.9.9.9"],
    "google": ["8.8.8.8", "8.8.4.4"],
    "cloudflare": ["1.1.1.1", "1.0.0.1"],
    "quad9": ["9.9.9.9", "149.112.112.112"],
    "opendns": ["208.67.222.222", "208.67.220.220"],
}

SUPPORTED_RECORD_TYPES = [
    "A",
    "AAAA",
    "MX",
    "TXT",
    "NS",
    "SOA",
    "CNAME",
    "CAA",
    "SRV",
    "PTR",
]


class DNSQueryError(Exception):
    """Domain-specific error wrapping aiodns exceptions."""

    def __init__(self, message: str, error_type: str = "UNKNOWN"):
        self.error_type = error_type
        self.message = message
        super().__init__(f"[{error_type}] {message}")


class DNSRateLimiter:  # pylint: disable=too-few-public-methods
    """Per-resolver-type rate limiter using asyncio-throttle."""

    def __init__(self, rate_limit: int = 30):
        self.rate_limit = rate_limit
        self._throttlers: dict[str, Throttler] = {}

    def _get_throttler(self, resolver_id: str) -> Throttler:
        if resolver_id not in self._throttlers:
            self._throttlers[resolver_id] = Throttler(
                rate_limit=self.rate_limit, period=1.0
            )
        return self._throttlers[resolver_id]

    async def acquire(self, resolver_id: str) -> None:
        """Acquire rate limit token for the given resolver."""
        throttler = self._get_throttler(resolver_id)
        async with throttler:
            pass


class DNSClient:
    """Async DNS client with rate limiting.

    Owned by FastMCP lifespan. Use get_client(ctx) in tools.
    """

    def __init__(self, rate_limit: int = 30):
        self._rate_limiter = DNSRateLimiter(rate_limit=rate_limit)

    @classmethod
    def from_environment(cls) -> "DNSClient":
        """Create a DNSClient configured from environment variables."""
        default_rate_limit = 30
        env_value = os.environ.get("DNS_MCP_RATE_LIMIT")
        if env_value is None:
            rate_limit = default_rate_limit
        else:
            try:
                rate_limit = int(env_value)
            except ValueError:
                logger.warning(
                    "Invalid DNS_MCP_RATE_LIMIT value %r; using default %s",
                    env_value,
                    default_rate_limit,
                )
                rate_limit = default_rate_limit
        logger.info("DNS client configured (rate_limit=%s req/s)", rate_limit)
        return cls(rate_limit=rate_limit)

    async def __aenter__(self) -> "DNSClient":
        logger.info("DNS client started")
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        logger.info("DNS client stopped")

    def _make_resolver(
        self,
        nameserver: str | None,
        resolver_type: str,
        timeout: float,
    ) -> tuple[aiodns.DNSResolver, str]:
        resolver = aiodns.DNSResolver(timeout=timeout)
        if nameserver:
            resolver.nameservers = [nameserver]
            resolver_id = f"custom-{nameserver}"
        elif resolver_type in RESOLVER_CONFIGS:
            resolver.nameservers = RESOLVER_CONFIGS[resolver_type]
            resolver_id = resolver_type
        else:
            resolver_id = "system"
        return resolver, resolver_id

    def _format_record(  # pylint: disable=too-many-return-statements
        self, record_type: str, record
    ) -> str:
        """Format a pycares DNS record object to string.

        CRITICAL: pycares attribute names differ from DNS RFC field names.
        Key mappings: MX uses priority/host (not preference/exchange),
        SOA uses nsname/hostmaster/expires/minttl, CAA uses critical/property/value,
        NS uses host (not name), TXT text may be bytes.
        Do not add record formatting logic elsewhere.
        """
        rt = record_type.upper()
        if rt == "MX":
            return f"{record.priority} {record.host}"
        if rt == "SOA":
            return (
                f"{record.nsname} {record.hostmaster} {record.serial} "
                f"{record.refresh} {record.retry} {record.expires} "
                f"{record.minttl}"
            )
        if rt == "TXT":
            text = record.text
            if isinstance(text, bytes):
                return text.decode("utf-8", errors="replace")
            return str(text)
        if rt == "SRV":
            return (
                f"{record.priority} {record.weight} {record.port} " f"{record.target}"
            )
        if rt == "CAA":
            return f"{record.critical} {record.property} {record.value}"
        if rt == "NS":
            return str(record.host)
        # Default: A, AAAA, CNAME, PTR
        return str(record.host if hasattr(record, "host") else record)

    async def query(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        domain: str,
        record_type: str,
        nameserver: str | None = None,
        resolver_type: str = "system",
        timeout: float = 10.0,
    ) -> list[str]:
        """Perform a rate-limited DNS query. Returns list of formatted record strings.

        Raises DNSQueryError on failure.
        """
        resolver, resolver_id = self._make_resolver(nameserver, resolver_type, timeout)
        await self._rate_limiter.acquire(resolver_id)
        try:
            result = await resolver.query(domain, record_type.upper())
            records = result if isinstance(result, list) else [result]
            return [self._format_record(record_type, r) for r in records]
        except aiodns.error.DNSError as e:
            error_type = _classify_aiodns_error(e)
            raise DNSQueryError(str(e), error_type) from e

    async def reverse_lookup(
        self,
        ip: str,
        nameserver: str | None = None,
        resolver_type: str = "system",
        timeout: float = 10.0,
    ) -> tuple[str, list[str]]:
        """Reverse DNS lookup. Returns (reverse_domain, hostnames).

        Raises DNSQueryError on failure.
        """
        reverse_name = dns.reversename.from_address(ip)
        reverse_domain = str(reverse_name)
        hostnames = await self.query(
            reverse_domain, "PTR", nameserver, resolver_type, timeout
        )
        return reverse_domain, hostnames


def _classify_aiodns_error(error: Exception) -> str:
    """Classify aiodns error for curation.

    Uses string matching on error messages. pycares error codes (error.args[0])
    are more stable across versions — consider migrating to code-based
    classification if message format changes break this.
    """
    msg = str(error).upper()
    if "NXDOMAIN" in msg:
        return "NXDOMAIN"
    if "NODATA" in msg or "NO ANSWER" in msg:
        return "NODATA"
    if "TIMEOUT" in msg:
        return "TIMEOUT"
    if "SERVFAIL" in msg or "GENERAL FAILURE" in msg:
        return "SERVFAIL"
    if "REFUSED" in msg:
        return "REFUSED"
    return "UNKNOWN"
