# WHOIS MCP Server

MCP server providing Claude with RDAP-based registration and routing data for domains,
IP addresses (v4 and v6), ASNs, and CIDR prefixes. No API key required.
Supports streamable HTTP (recommended), SSE (legacy), and stdio (local dev) transports.

## Commands

- `poetry install` — install dependencies
- `poetry run python -m whois_mcp` — run server (streamable-http, default port 8000)
- `poetry run python -m whois_mcp --transport sse --port 8000` — SSE transport
- `poetry run python -m whois_mcp --transport stdio` — stdio (Claude Desktop)
- `poetry run black src/ tests/` — format code
- `poetry run pylint src/whois_mcp/` — lint code
- `poetry run pytest tests/ -v` — run tests

## Architecture

```
src/whois_mcp/
├── __init__.py          # Version metadata (__version__ = "0.1.0")
├── __main__.py          # CLI: --transport, --host, --port; non-loopback security warning
├── server.py            # FastMCP instance, lifespan, get_client(), configure()
├── client.py            # WhoisClient — wraps whoisit (RDAP) + httpx (RIPEstat)
├── validation_types.py  # Pydantic Annotated types: DomainStr, IPAddressStr, ASNStr, PrefixStr
├── logging_config.py    # Centralized logging, WHOIS_MCP_LOG_LEVEL env var
└── tools/
    ├── __init__.py      # Imports all tools (triggers registration)
    ├── whois_domain.py  # whois_domain: domain registration via RDAP
    ├── whois_ip.py      # whois_ip: IPv4/IPv6 registration via RDAP
    ├── whois_asn.py     # whois_asn: ASN registration via RDAP
    └── whois_prefix.py  # whois_prefix: CIDR registration (RDAP) + routing (RIPEstat)

tests/
├── __init__.py
├── conftest.py          # Mock WhoisClient + auto-patched get_client fixture
├── test_validation_types.py
├── test_curators.py
├── test_client.py
└── test_tools.py
```

## Key Patterns

- **No API key.** `WhoisClient.from_environment()` creates the client unconditionally. Server always
  starts. All RDAP data comes from public RIR endpoints; RIPEstat is unauthenticated.
- **`python-dotenv` with `load_dotenv(override=True)`.** Even though this is a keyless server,
  we use `python-dotenv` for consistency with the rest of the project. `__main__.py` calls
  `load_dotenv(override=True)` before any imports that read env vars. All env vars are then read
  with `os.environ.get("VAR", "default")` in `from_environment()` and elsewhere. Do not use
  `python-decouple` — it breaks container workflows (see project-level CLAUDE.md).
- **whoisit is sync — wrap every call.** `anyio.to_thread.run_sync()` is required for all whoisit
  calls without exception. whoisit's `_async` variants are internally thread-wrapped, not native async.
  Use `anyio.to_thread.run_sync(lambda: whoisit.domain(...))` throughout `client.py`.
- **Timeout via `anyio.fail_after()`.** Every whoisit call in `client.py` is wrapped in
  `anyio.fail_after(self._timeout)` around the `anyio.to_thread.run_sync()` call. The timeout
  value comes from `WHOIS_MCP_HTTP_TIMEOUT` env var (default 10s), read by `from_environment()`.
  For `domain()`, the `fail_after` wraps the entire `follow_related` fallback sequence — not each
  attempt individually (total timeout, not per-attempt). RIPEstat uses
  `httpx.AsyncClient(timeout=self._timeout)` instead. On timeout, tools raise `ToolError` with a
  message including the current timeout value.
- **Bootstrap via `await client.bootstrap()` in lifespan.** Call `await client.bootstrap()` exactly
  once in the FastMCP lifespan, after entering the client's async context (`async with client:`).
  The `bootstrap()` method internally calls
  `anyio.to_thread.run_sync(lambda: whoisit.bootstrap(overrides=True))` inside
  `anyio.fail_after(self._timeout * 3)` (3x the per-query timeout, since bootstrap fetches from
  multiple IANA registries). Do not call `whoisit.bootstrap()` directly anywhere — always go
  through the client method. After bootstrap,
  whoisit's module-level state is read-only — concurrent calls are thread-safe. No serialization or
  refresh logic — containers restart frequently enough.
- **Lifespan sequence matters.** `from_environment()` → `async with client` (creates httpx session) →
  `await client.bootstrap()` → `yield {"client": client}`. If bootstrap fails, context manager exits
  cleanly (httpx session torn down).
- **`configure()` and `run_kwargs`.** `server.py` exposes a `configure(host, port)` function and a
  `run_kwargs` dict for transport setup. `__main__.py` calls `configure()` with CLI args, then passes
  `run_kwargs` to `mcp.run()`. This matches the pattern used across all servers in the stack.
- **`ASNStr` returns `int` at runtime despite `str` base annotation.** The `AfterValidator` strips
  `AS`/`as` prefix and casts to int. Pydantic allows this type change via `AfterValidator`. The tool
  receives an `int` — pass directly to `whoisit.asn()`. Add `# ASNStr validates to int` comment in
  tool functions using this type.
- **`DomainStr` uses `tldextract` for registered domain extraction.** After stripping protocol, path,
  and `www.` prefix, a module-level `_extractor = tldextract.TLDExtract(cache_dir=False)` identifies
  the registered domain and TLD correctly for multi-level suffixes like `.co.uk`, `.com.au`. Reject
  if no valid suffix remains. `cache_dir=False` uses the bundled PSL snapshot with no disk writes —
  safe for read-only containers and offline CI.
- **`whois_prefix` uses `asyncio.gather(return_exceptions=True)`.** It's the only tool making two
  concurrent calls: whoisit RDAP for registration data and RIPEstat for routing visibility. Use
  `return_exceptions=True` so both calls complete independently. Before processing results, re-raise
  `CancelledError`/`KeyboardInterrupt` — these must not be swallowed. Check the RDAP result first —
  if it's an exception, raise `ToolError` via `_raise_rdap_error()` helper (extracted to keep the
  tool function under pylint's branch limit). If RDAP succeeded but RIPEstat failed, return
  registration data with `announced: null` and populate `routing_error`. RIPEstat timeout handling
  catches both `TimeoutError` (from `anyio.fail_after`) and `httpx.TimeoutException` (httpx raises
  `ReadTimeout`, not built-in `TimeoutError`). `_curate_prefix(rdap_result, ripestat_result)` takes
  two args; the tool function handles exceptions before calling the curator.
- **Lifespan and `get_client()`.** Same pattern as all servers: lifespan yields `{"client": WhoisClient}`,
  `get_client(ctx)` extracts from `ctx.request_context.lifespan_context["client"]`. All private
  access isolated in `get_client()`.
- **Tool naming.** Python function names keep the `whois_` prefix for internal clarity (e.g.
  `whois_domain`). MCP-facing names are the short forms without the prefix: `domain`, `ip`, `asn`,
  `prefix` (set via explicit `name=` in `@mcp.tool()`). The gateway mounts with `namespace="whois"`,
  producing the final tool names `whois_domain`, `whois_ip`, `whois_asn`, `whois_prefix`. This
  matches the pattern used by all other servers in the stack.
- **Tool tags.** Each tool gets the service name `"whois"` plus entity/capability descriptors:
  - `whois_domain` → `tags={"whois", "domain", "registration"}`
  - `whois_ip` → `tags={"whois", "ip", "registration"}`
  - `whois_asn` → `tags={"whois", "asn", "routing"}`
  - `whois_prefix` → `tags={"whois", "prefix", "routing", "bgp"}`
- **All tools are `readOnlyHint=True`, `openWorldHint=True`.** No write operations in this server.
- **`WhoisClient.timeout` property.** Read-only property exposing `_timeout` — used in tool error
  messages to include the current timeout value. Avoids protected-access lint warnings in tool
  modules.
- **Errors raise `ToolError`.** Catch specific whoisit exceptions (see Known Issues), re-raise as
  `fastmcp.exceptions.ToolError`. Never return `{"error": ...}` dicts. Also catch `TimeoutError`
  from `anyio.fail_after()` and raise `ToolError` with the timeout value in the message.
- **`whois_domain` curated output uses `registry`, not `rir`.** For domain lookups, the RDAP server
  is a registry (e.g. VeriSign, PIR), not a Regional Internet Registry. Use `"registry"` as the field
  name. The IP, ASN, and prefix tools correctly use `"rir"` since those queries go to ARIN, RIPE, etc.
  Both map from `raw["rir"]` in whoisit output — the domain curator renames the key.

## Known Issues / Gotchas

### whoisit exception types — catch these specifically, not bare `Exception`

| Exception | When raised | Tool response |
|---|---|---|
| `whoisit.errors.QueryError` | HTTP error from RDAP server (404, 429, 5xx) | `ToolError` with status code if available via `e.status_code` |
| `whoisit.errors.UnsupportedError` | TLD has no RDAP service; entity has no detectable RIR | `ToolError("No RDAP service available for ...")` |
| `whoisit.errors.BootstrapError` | Bootstrap data missing or corrupt | Fatal at startup; `ToolError` if hit at query time |
| `whoisit.errors.ArgumentError` | Invalid argument combination | Let propagate — this is a code bug, not user error |

Distinguish 404 (not found) from 429 (rate limited) in error messages using `e.status_code`.

### `follow_related` fallback in `client.domain()`

whoisit follows related RDAP subrequests by default (`follow_related=True`). Some TLD registries
return malformed RDAP that causes parse failures. Use a silent fallback within `anyio.fail_after()`:

```python
async def domain(self, domain: str) -> dict:
    with anyio.fail_after(self._timeout):
        try:
            return await anyio.to_thread.run_sync(
                lambda: whoisit.domain(domain, follow_related=True)
            )
        except Exception:
            return await anyio.to_thread.run_sync(
                lambda: whoisit.domain(domain, follow_related=False)
            )
```

Do NOT log a warning on the first failure — it's expected for some TLDs. Only raise `ToolError`
if the second attempt also fails. The bare `except Exception` here is intentional — whoisit can
raise a variety of internal parse errors from malformed RDAP responses that aren't cleanly typed.
Do not replicate this pattern elsewhere; all other whoisit calls should catch specific exception types.

The `fail_after` wraps both attempts — if the first takes 9s and fails, the fallback gets only 1s.
This is intentional: 10s total per tool call is the contract.

### whoisit returns datetime objects and ipaddress objects, not strings

Dates (`registration_date`, `last_changed_date`, `expiration_date`) are `datetime` objects with
timezone info (dateutil `tzutc()`), not ISO 8601 strings. Curators must call `.isoformat()` for
serialization. Network ranges (`network` field on IP lookups) are `IPv4Network`/`IPv6Network`
objects from stdlib `ipaddress` — convert with `str()`.

Entity contact information (registrant, abuse, etc.) is nested inside `entities` dict keyed by
role name. Entities may be `None`, empty lists, or contain entries with `None`/empty values for
redacted contacts. Always use the defensive pattern:

```python
entities = raw.get("entities") or {}          # handles None
registrant = (entities.get("registrant") or [{}])[0]  # handles [] and missing key
abuse = (entities.get("abuse") or [{}])[0]
```

Do not use `raw.get("entities", {}).get("abuse", [{}])[0]` — this does not protect against
`entities=None` (returns `None`, then `.get()` raises `AttributeError`).

### `IPAddressStr` — rejection messages for both IPv4 and IPv6

Analysts frequently encounter private addresses in server configs, headers, and log files. The
validator uses `ip.is_loopback`, `ip.is_link_local`, and `ip.is_private` from stdlib `ipaddress` —
these work uniformly for both IPv4 and IPv6. Rejection messages should explain *why* and suggest
next steps:
- IPv4 loopback (`127.0.0.0/8`) and IPv6 loopback (`::1`)
- IPv4 link-local (`169.254.0.0/16`) and IPv6 link-local (`fe80::/10`)
- IPv4 private (RFC1918) and IPv6 ULA (`fc00::/7`)
See the PRD validation spec for exact message text.

### `privacy_redacted` detection in `_curate_domain()`

Heuristic: `True` if the registrant entity's `name` contains any of `["REDACTED", "GDPR",
"Privacy", "Withheld", "DATA PROTECTED"]` (case-insensitive), or if all registrant contact fields
are `None` despite a registrant entity having contact keys (`name`, `organization`, `email`).
Empty dict entities (`[{}]`) are not flagged — these are parse artifacts, not privacy redaction.
This is imperfect but covers the common cases.

### LACNIC rate limiting

LACNIC enforces ~60 requests/minute. No retry logic in v0.1.0 — surface a clear `ToolError`
with a message asking the caller to retry. Do not add backoff or retry logic; that's v0.2.0.

### Mock strategy in tests differs by data source

- **whoisit calls**: mock via `unittest.mock.patch("whois_mcp.client.whoisit")` — whoisit does
  not use httpx internally, so `httpx.MockTransport` won't intercept it.
- **RIPEstat calls**: mock via `httpx.MockTransport` — these go through the `httpx.AsyncClient`
  in `WhoisClient`. Always pass `request=request` to `httpx.Response()` in transport handlers —
  without it, `raise_for_status()` fails on error paths.
Both strategies are used in `test_client.py` for their respective data sources.

### `anyio.fail_after()` timeout testing — do not use real delays

`anyio.to_thread.run_sync()` with the default `cancellable=False` waits for the thread to complete
even after timeout fires. Tests that use `time.sleep()` in mocked functions will not trigger
`TimeoutError` reliably. Instead, mock `anyio.fail_after` with a fake context manager that captures
the deadline value. See `_fake_fail_after()` helper in `test_client.py` — it returns a
`(context_manager, captured_dict)` tuple. Assert `captured["deadline"]` equals the expected timeout.

Similarly, use `_passthrough_run_sync()` to replace `anyio.to_thread.run_sync` — it calls the
function directly in the current thread, avoiding thread-pool overhead in tests.

### `tldextract` PSL caching

`validation_types.py` creates a module-level `_extractor = tldextract.TLDExtract(cache_dir=False)`.
This uses the bundled PSL snapshot with no network fetches or disk cache writes — safe for read-only
container filesystems and offline CI environments. Do not use `tldextract.extract()` directly (it
uses default config which writes to `$HOME/.cache/python-tldextract`). Always use `_extractor(value)`.

## Adding a Tool

1. Create `src/whois_mcp/tools/new_tool.py`
2. Import `mcp`, `get_client` from `..server` and types from `..validation_types`
3. Write `_curate_new_result(raw: dict) -> dict` — extract only fields the LLM needs; serialize
   datetimes with `.isoformat()`, network objects with `str()`
4. Write `@mcp.tool()` async function: set `name=` to short name (without `whois_` prefix),
   add `tags={"whois", ...}`, catch `whoisit.errors.QueryError`,
   `whoisit.errors.UnsupportedError`, and `TimeoutError`; raise `ToolError`. Let `ArgumentError`
   propagate.
5. Add client method to `client.py` if needed (wrap with `anyio.to_thread.run_sync()` inside
   `anyio.fail_after(self._timeout)`)
6. Add import to `tools/__init__.py` and `__all__`
7. Add curator tests in `test_curators.py`; integration tests are auto-discovered in `test_tools.py`
   via the `conftest.py` fixture
8. Run: `poetry run pytest tests/ -v && poetry run black src/ tests/ && poetry run pylint src/whois_mcp/`

Note: build `whois_prefix` last — it's the most complex tool (concurrent gather, two data sources,
non-fatal RIPEstat failure path).

### `duplicate-code` pylint suppression

The `whois_ip`, `whois_asn`, and `whois_prefix` tool modules share entity extraction logic
(intentionally, per one-tool-per-file pattern). Each has a file-level `# pylint: disable=duplicate-code`
comment. Do not move this to `pyproject.toml` globally — duplication elsewhere should still be flagged.
`whois_domain` does not need the disable because its entity extraction differs (registrant-specific
fields like `organization`, `address`).

## Code Style

- Python >=3.13, <3.14 with type hints on all function signatures
- Black for formatting, Pylint for linting
- Tool docstrings are LLM-facing: lead with what the tool does and when to use it, include example
  inputs and tips (related tools to pivot to). Describe workflows, not tool names — docstrings should
  work identically in standalone and gateway-mounted modes.
- Use `logging_config.setup_logging()` for new loggers, never raw `logging.getLogger()`
- Use `%s` lazy formatting in log calls, not f-strings
- Errors raise `ToolError` from `fastmcp.exceptions` — never return `{"error": ...}` dicts

## Environment

| Variable | Default | Description |
|---|---|---|
| `WHOIS_MCP_HOST` | `0.0.0.0` | Bind host for HTTP transports |
| `WHOIS_MCP_PORT` | `8000` | Bind port for HTTP transports |
| `WHOIS_MCP_LOG_LEVEL` | `INFO` | Logging verbosity |
| `WHOIS_MCP_HTTP_TIMEOUT` | `10` | Timeout in seconds for RDAP (`anyio.fail_after`) + RIPEstat (`httpx` timeout) |

No API keys required. `.env.example` documents these variables with commented defaults.

## Dependencies

**Runtime:**
- `fastmcp (>=2.14.5, <3.0.0)` — FastMCP framework
- `whoisit (>=4.0.0, <5.0.0)` — RDAP client (sync; thread-wrapped throughout)
- `httpx (>=0.28.0, <1.0.0)` — RIPEstat calls + `MockTransport` in tests
- `anyio (>=4.0.0, <5.0.0)` — `anyio.to_thread.run_sync()` + `anyio.fail_after()` for whoisit calls
- `tldextract (>=5.1.0, <6.0.0)` — registered domain extraction from URLs/subdomains in `DomainStr` validator
- `python-dotenv (>=1.0.0, <2.0.0)` — `.env` file loading in `__main__.py`

**Dev:** `pytest ^9.0`, `pytest-asyncio ^1.0`, `black ^25.1`, `pylint ^3.3`
