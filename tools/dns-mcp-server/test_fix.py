#!/usr/bin/env python3
"""Quick test of SOA/CAA fixes"""

import asyncio
import sys
import os
sys.path.insert(0, '/Users/sa/repos/dns-mcp-server')

async def test_soa_caa():
    from dns_mcp_server.core_tools import dns_query
    
    print("Testing SOA record for cloudflare.com...")
    soa_result = await dns_query(
        domain="cloudflare.com",
        record_type="SOA",
        resolver_type="cloudflare"
    )
    print(f"SOA Result: {soa_result}")
    print()
    
    print("Testing CAA record for cloudflare.com...")
    caa_result = await dns_query(
        domain="cloudflare.com",
        record_type="CAA",
        resolver_type="cloudflare"
    )
    print(f"CAA Result: {caa_result}")
    print()
    
    print("Testing CAA record for letsencrypt.org...")
    caa_result2 = await dns_query(
        domain="letsencrypt.org",
        record_type="CAA",
        resolver_type="cloudflare"
    )
    print(f"CAA Result (letsencrypt): {caa_result2}")

if __name__ == "__main__":
    asyncio.run(test_soa_caa())
