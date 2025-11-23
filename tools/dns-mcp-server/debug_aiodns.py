#!/usr/bin/env python3
"""Debug script to inspect aiodns result structures"""

import asyncio
import aiodns
import pprint

async def inspect_records():
    resolver = aiodns.DNSResolver()
    resolver.nameservers = ["1.1.1.1"]
    
    print("Testing different record types to inspect their structure:\n")
    
    # Test SOA record
    try:
        print("=== SOA Record Structure ===")
        soa_result = await resolver.query("google.com", "SOA")
        print(f"Type: {type(soa_result)}")
        print(f"Dir: {dir(soa_result)}")
        if hasattr(soa_result, '__dict__'):
            print(f"Dict: {soa_result.__dict__}")
        print(f"Result: {soa_result}")
        print()
    except Exception as e:
        print(f"SOA Error: {e}\n")
    
    # Test CAA record
    try:
        print("=== CAA Record Structure ===")
        caa_result = await resolver.query("google.com", "CAA")
        print(f"Type: {type(caa_result)}")
        if isinstance(caa_result, list) and caa_result:
            print(f"First item type: {type(caa_result[0])}")
            print(f"First item dir: {dir(caa_result[0])}")
            if hasattr(caa_result[0], '__dict__'):
                print(f"First item dict: {caa_result[0].__dict__}")
        print(f"Result: {caa_result}")
        print()
    except Exception as e:
        print(f"CAA Error: {e}\n")
    
    # Test a domain that has CAA records
    try:
        print("=== CAA Record Structure (cloudflare.com) ===")
        caa_result = await resolver.query("cloudflare.com", "CAA")
        print(f"Type: {type(caa_result)}")
        if isinstance(caa_result, list) and caa_result:
            print(f"First item type: {type(caa_result[0])}")
            print(f"First item dir: {dir(caa_result[0])}")
            if hasattr(caa_result[0], '__dict__'):
                print(f"First item dict: {caa_result[0].__dict__}")
        print(f"Result: {caa_result}")
        print()
    except Exception as e:
        print(f"CAA Error (cloudflare): {e}\n")

if __name__ == "__main__":
    asyncio.run(inspect_records())
