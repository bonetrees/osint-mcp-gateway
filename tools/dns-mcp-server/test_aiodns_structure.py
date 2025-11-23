#!/usr/bin/env python3
"""Test script to understand aiodns record structures"""

import asyncio
import sys
sys.path.insert(0, '/Users/sa/repos/dns-mcp-server')

async def test_records():
    import aiodns
    
    resolver = aiodns.DNSResolver()
    resolver.nameservers = ["1.1.1.1"]
    
    # Test SOA
    print("=== Testing SOA Record ===")
    try:
        result = await resolver.query("google.com", "SOA")
        print(f"SOA type: {type(result)}")
        print(f"SOA attributes: {[attr for attr in dir(result) if not attr.startswith('_')]}")
        for attr in dir(result):
            if not attr.startswith('_'):
                print(f"  {attr}: {getattr(result, attr, 'N/A')}")
    except Exception as e:
        print(f"SOA Error: {e}")
    
    print("\n=== Testing CAA Record ===")
    # Try a domain known to have CAA records
    for domain in ["cloudflare.com", "github.com", "letsencrypt.org"]:
        print(f"\nTrying {domain}:")
        try:
            result = await resolver.query(domain, "CAA")
            if result:
                print(f"CAA type: {type(result)}")
                if isinstance(result, list):
                    print(f"First item type: {type(result[0])}")
                    print(f"First item attributes: {[attr for attr in dir(result[0]) if not attr.startswith('_')]}")
                    for attr in dir(result[0]):
                        if not attr.startswith('_'):
                            print(f"  {attr}: {getattr(result[0], attr, 'N/A')}")
                break
        except Exception as e:
            print(f"CAA Error for {domain}: {e}")

if __name__ == "__main__":
    asyncio.run(test_records())
