#!/usr/bin/env python3
"""Debug CAA record structure"""

import asyncio
import aiodns

async def test_caa():
    resolver = aiodns.DNSResolver()
    resolver.nameservers = ["1.1.1.1"]
    
    try:
        result = await resolver.query("github.com", "CAA")
        print(f"CAA result type: {type(result)}")
        if result:
            print(f"Result is list: {isinstance(result, list)}")
            if isinstance(result, list):
                item = result[0]
                print(f"First item type: {type(item)}")
                print(f"First item dir: {[a for a in dir(item) if not a.startswith('_')]}")
                for attr in dir(item):
                    if not attr.startswith('_'):
                        try:
                            val = getattr(item, attr)
                            print(f"  {attr}: {val} (type: {type(val)})")
                        except:
                            print(f"  {attr}: <error accessing>")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    asyncio.run(test_caa())
