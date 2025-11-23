# DNS OSINT MCP Server - Implementation Plan

## Overview
This implementation plan provides actionable steps to enhance the DNS OSINT MCP Server with improved performance, better error handling, enhanced OSINT features, and better code organization. Each section includes specific implementation details and code examples.

## Phase 1: Performance Optimization (Priority: High)

### 1.1 Concurrent Bulk Queries
**Current Issue:** `dns_bulk_query` processes domains sequentially, causing unnecessary delays.

**Implementation Steps:**
1. Modify `dns_bulk_query` to use ThreadPoolExecutor
2. Implement thread-safe result collection
3. Add rate limiting to prevent resolver overwhelming

**Code Template:**
```python
from concurrent.futures import ThreadPoolExecutor, as_completed

@mcp.tool()
def dns_bulk_query(
    domains: List[str],
    record_type: str = "A",
    nameserver: Optional[str] = None,
    resolver_type: str = "system",
    timeout: int = 10,
    max_workers: int = 10
) -> Dict:
    """Enhanced bulk DNS queries with concurrent execution"""
    
    start_time = time.time()
    results = []
    
    def query_domain(domain: str) -> Dict:
        """Thread-safe domain query"""
        thread_resolver = setup_resolver(nameserver, resolver_type, timeout)
        domain_result = query_single_record(domain, record_type.upper(), thread_resolver)
        
        domain_response = {
            "domain": domain,
            "record_type": record_type.upper()
        }
        
        if isinstance(domain_result, dict) and "error" in domain_result:
            domain_response["error"] = domain_result
        else:
            domain_response["records"] = domain_result
            domain_response["record_count"] = len(domain_result)
        
        return domain_response
    
    # Limit workers to prevent overwhelming resolvers
    actual_workers = min(max_workers, len(domains))
    
    with ThreadPoolExecutor(max_workers=actual_workers) as executor:
        # Submit all queries
        future_to_domain = {
            executor.submit(query_domain, domain): domain 
            for domain in domains
        }
        
        # Collect results as they complete
        for future in as_completed(future_to_domain):
            try:
                result = future.result(timeout=timeout)
                results.append(result)
            except Exception as e:
                domain = future_to_domain[future]
                results.append({
                    "domain": domain,
                    "record_type": record_type.upper(),
                    "error": {
                        "error": "query_failed",
                        "type": type(e).__name__,
                        "details": str(e)
                    }
                })
    
    total_time = time.time() - start_time
    
    return {
        "bulk_query": True,
        "record_type": record_type.upper(),
        "nameserver": nameserver or resolver_type,
        "domain_count": len(domains),
        "total_query_time_seconds": round(total_time, 3),
        "average_query_time_seconds": round(total_time / len(domains), 3),
        "results": results
    }
```

## Phase 2: Enhanced Error Handling with OSINT Context (Priority: High)

### 2.1 OSINT-Aware Error Messages
**Goal:** Provide intelligence context for DNS errors to aid threat analysis.

**Implementation Steps:**
1. Create new error handler with OSINT insights
2. Add timestamp to errors for timeline analysis
3. Include resolver information in error context

**Code Template:**
```python
from datetime import datetime

def handle_dns_exceptions_with_osint(func):
    """Enhanced error handling with OSINT context and insights"""
    
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except dns.resolver.NXDOMAIN:
            return {
                "error": "domain_not_found",
                "type": "NXDOMAIN",
                "timestamp": datetime.utcnow().isoformat(),
                "osint_insights": {
                    "possible_scenarios": [
                        "Domain never existed (typosquatting target)",
                        "Domain expired (abandoned infrastructure)",
                        "Domain suspended (possible takedown)",
                        "DNS configuration error"
                    ],
                    "investigation_tips": [
                        "Check historical DNS records",
                        "Search for similar domain variations",
                        "Verify domain registration status"
                    ]
                }
            }
        except dns.resolver.NoAnswer:
            return {
                "error": "no_records",
                "type": "NoAnswer",
                "timestamp": datetime.utcnow().isoformat(),
                "osint_insights": {
                    "possible_scenarios": [
                        "Record type not configured",
                        "Selective DNS response (geo-blocking)",
                        "DNS filtering/sinkholing"
                    ],
                    "investigation_tips": [
                        "Try different record types",
                        "Query from different resolver locations",
                        "Check if domain is parked"
                    ]
                }
            }
        except dns.resolver.Timeout:
            return {
                "error": "timeout",
                "type": "Timeout",
                "timestamp": datetime.utcnow().isoformat(),
                "osint_insights": {
                    "possible_scenarios": [
                        "Slow/overloaded nameserver",
                        "Network filtering",
                        "DDoS protection triggering"
                    ],
                    "investigation_tips": [
                        "Retry with longer timeout",
                        "Try alternative resolver",
                        "Check nameserver health"
                    ]
                }
            }
        except Exception as e:
            return {
                "error": "unexpected",
                "type": type(e).__name__,
                "details": str(e),
                "timestamp": datetime.utcnow().isoformat()
            }
    
    return wrapper
```

## Phase 3: New OSINT Features (Priority: Medium-High)

### 3.1 DNS Propagation Check
**Purpose:** Detect DNS manipulation and inconsistencies across resolvers.

**Implementation:**
```python
@mcp.tool()
def dns_propagation_check(
    domain: str,
    record_type: str = "A",
    timeout: int = 10
) -> Dict:
    """
    Check DNS propagation across multiple resolvers
    Useful for detecting DNS poisoning or selective responses
    """
    resolvers_to_check = {
        "google": "8.8.8.8",
        "cloudflare": "1.1.1.1", 
        "quad9": "9.9.9.9",
        "opendns": "208.67.222.222",
        "level3": "4.2.2.1",
        "verisign": "64.6.64.6"
    }
    
    results = {}
    inconsistencies = []
    
    with ThreadPoolExecutor(max_workers=len(resolvers_to_check)) as executor:
        futures = {}
        
        for resolver_name, resolver_ip in resolvers_to_check.items():
            resolver = setup_resolver(nameserver=resolver_ip, timeout=timeout)
            future = executor.submit(
                query_single_record, 
                domain, 
                record_type, 
                resolver
            )
            futures[future] = resolver_name
        
        for future in as_completed(futures):
            resolver_name = futures[future]
            try:
                result = future.result()
                results[resolver_name] = {
                    "records": result if not isinstance(result, dict) else None,
                    "error": result if isinstance(result, dict) and "error" in result else None
                }
            except Exception as e:
                results[resolver_name] = {
                    "error": {"type": type(e).__name__, "details": str(e)}
                }
    
    # Analyze consistency
    unique_responses = {}
    for resolver_name, response in results.items():
        if response.get("records"):
            record_set = frozenset(response["records"])
            if record_set not in unique_responses:
                unique_responses[record_set] = []
            unique_responses[record_set].append(resolver_name)
    
    is_consistent = len(unique_responses) <= 1
    
    return {
        "domain": domain,
        "record_type": record_type,
        "is_consistent": is_consistent,
        "unique_response_count": len(unique_responses),
        "resolver_results": results,
        "response_groups": [
            {
                "resolvers": resolvers,
                "records": list(record_set)
            }
            for record_set, resolvers in unique_responses.items()
        ],
        "osint_analysis": {
            "consistency_status": "CONSISTENT" if is_consistent else "INCONSISTENT",
            "potential_issues": [] if is_consistent else [
                "Possible DNS cache poisoning",
                "Geographic DNS steering", 
                "DNS filtering/censorship",
                "Propagation in progress"
            ]
        }
    }
```

### 3.2 Wildcard Detection
**Purpose:** Identify wildcard DNS entries that could indicate catch-all configurations.

**Implementation:**
```python
import random
import string

@mcp.tool()
def dns_wildcard_check(
    domain: str,
    nameserver: Optional[str] = None,
    resolver_type: str = "system",
    timeout: int = 10
) -> Dict:
    """
    Check if domain has wildcard DNS entries
    Important for identifying catch-all configurations
    """
    resolver = setup_resolver(nameserver, resolver_type, timeout)
    
    # Generate random subdomain (unlikely to exist)
    random_subdomain = ''.join(random.choices(string.ascii_lowercase + string.digits, k=32))
    test_domain = f"{random_subdomain}.{domain}"
    
    # Test both A and CNAME records
    wildcard_results = {}
    
    for record_type in ["A", "CNAME"]:
        result = query_single_record(test_domain, record_type, resolver)
        
        if not isinstance(result, dict) or "error" not in result:
            # Got a response for random subdomain = wildcard exists
            wildcard_results[record_type] = {
                "has_wildcard": True,
                "wildcard_records": result
            }
        else:
            wildcard_results[record_type] = {
                "has_wildcard": False,
                "error": result
            }
    
    has_any_wildcard = any(r["has_wildcard"] for r in wildcard_results.values())
    
    return {
        "domain": domain,
        "test_subdomain": test_domain,
        "has_wildcard": has_any_wildcard,
        "wildcard_details": wildcard_results,
        "osint_insights": {
            "risk_level": "HIGH" if has_any_wildcard else "LOW",
            "implications": [
                "All subdomains resolve to same IP",
                "Possible phishing infrastructure",
                "Could be legitimate CDN/hosting setup"
            ] if has_any_wildcard else [
                "Specific subdomain configuration",
                "Lower risk of subdomain takeover"
            ]
        }
    }
```

### 3.3 DNS Response Time Analysis
**Purpose:** Detect anomalous response times that might indicate issues.

**Implementation:**
```python
import statistics

@mcp.tool()
def dns_response_analysis(
    domain: str,
    iterations: int = 10,
    record_type: str = "A",
    nameserver: Optional[str] = None,
    resolver_type: str = "system",
    timeout: int = 10
) -> Dict:
    """
    Analyze DNS response times for anomaly detection
    Useful for identifying DDoS protection, rate limiting, or infrastructure issues
    """
    resolver = setup_resolver(nameserver, resolver_type, timeout)
    
    response_times = []
    errors = []
    
    for i in range(iterations):
        start_time = time.time()
        result = query_single_record(domain, record_type, resolver)
        response_time = time.time() - start_time
        
        if isinstance(result, dict) and "error" in result:
            errors.append({
                "iteration": i + 1,
                "error": result,
                "response_time": response_time
            })
        else:
            response_times.append(response_time)
        
        # Small delay to avoid rate limiting
        time.sleep(0.1)
    
    analysis = {}
    if response_times:
        analysis = {
            "min_time": round(min(response_times), 4),
            "max_time": round(max(response_times), 4),
            "avg_time": round(statistics.mean(response_times), 4),
            "median_time": round(statistics.median(response_times), 4),
            "std_dev": round(statistics.stdev(response_times), 4) if len(response_times) > 1 else 0
        }
        
        # Detect anomalies (times > 2 std dev from mean)
        if len(response_times) > 2:
            mean = statistics.mean(response_times)
            std_dev = statistics.stdev(response_times)
            anomalies = [
                round(t, 4) for t in response_times 
                if abs(t - mean) > 2 * std_dev
            ]
            analysis["anomalous_times"] = anomalies
            analysis["anomaly_count"] = len(anomalies)
    
    return {
        "domain": domain,
        "record_type": record_type,
        "iterations": iterations,
        "successful_queries": len(response_times),
        "failed_queries": len(errors),
        "response_time_analysis": analysis,
        "errors": errors,
        "osint_insights": {
            "performance_rating": "GOOD" if analysis.get("avg_time", 1) < 0.1 else 
                                 "MODERATE" if analysis.get("avg_time", 1) < 0.5 else "POOR",
            "anomaly_detection": "DETECTED" if analysis.get("anomaly_count", 0) > 0 else "NONE",
            "possible_issues": [
                "Rate limiting detected" if len(errors) > iterations * 0.3 else None,
                "High latency detected" if analysis.get("avg_time", 0) > 0.5 else None,
                "Inconsistent performance" if analysis.get("std_dev", 0) > 0.2 else None
            ]
        }
    }
```

## Phase 4: Code Organization (Priority: Medium)

### 4.1 Module Structure
Create the following new files in the `dns_mcp_server` directory:

**resolvers.py:**
```python
"""DNS resolver configuration and management"""

from typing import Optional
import dns.resolver

RESOLVER_CONFIGS = {
    "public": ["8.8.8.8", "1.1.1.1", "9.9.9.9"],
    "google": ["8.8.8.8", "8.8.4.4"],
    "cloudflare": ["1.1.1.1", "1.0.0.1"],
    "quad9": ["9.9.9.9", "149.112.112.112"],
    "opendns": ["208.67.222.222", "208.67.220.220"]
}

def setup_resolver(
    nameserver: Optional[str] = None, 
    resolver_type: str = "system", 
    timeout: int = 10
) -> dns.resolver.Resolver:
    # Move existing setup_resolver function here
    pass
```

**formatters.py:**
```python
"""DNS record formatting utilities"""

def format_record_data(record_type: str, rdata) -> str:
    # Move existing format_record_data function here
    pass

def format_error_response(error: Exception, context: dict = None) -> dict:
    """Format error responses with additional context"""
    pass
```

**osint_tools.py:**
```python
"""OSINT-specific DNS analysis tools"""

# Move new OSINT functions here:
# - dns_propagation_check
# - dns_wildcard_check  
# - dns_response_analysis
```

**server.py** (refactored):
```python
"""Main MCP server with core DNS tools"""

from .resolvers import setup_resolver
from .formatters import format_record_data
from .osint_tools import (
    dns_propagation_check,
    dns_wildcard_check,
    dns_response_analysis
)

# Keep only the core @mcp.tool() decorated functions
```

## Phase 5: Testing Enhancements (Priority: Low-Medium)

### 5.1 Mock-based Unit Tests
Create `tests/test_mocked_dns.py`:

```python
"""Unit tests with mocked DNS responses"""

from unittest.mock import Mock, patch
import pytest
import dns.resolver

from dns_mcp_server.server import query_single_record

@patch('dns.resolver.Resolver.resolve')
def test_query_single_record_success(mock_resolve):
    """Test successful DNS query with mocked response"""
    # Create mock response
    mock_rdata = Mock()
    mock_rdata.__str__ = Mock(return_value="192.168.1.1")
    mock_result = [mock_rdata]
    mock_resolve.return_value = mock_result
    
    resolver = Mock()
    resolver.resolve = mock_resolve
    
    result = query_single_record("example.com", "A", resolver)
    
    assert result == ["192.168.1.1"]
    mock_resolve.assert_called_once_with("example.com", "A")

@patch('dns.resolver.Resolver.resolve')
def test_query_single_record_nxdomain(mock_resolve):
    """Test NXDOMAIN error handling"""
    mock_resolve.side_effect = dns.resolver.NXDOMAIN
    
    resolver = Mock()
    resolver.resolve = mock_resolve
    
    result = query_single_record("nonexistent.com", "A", resolver)
    
    assert result["error"] == "domain_not_found"
    assert result["type"] == "NXDOMAIN"
```

### 5.2 Edge Case Tests
Create `tests/test_edge_cases.py`:

```python
"""Edge case testing"""

def test_invalid_ip_reverse_lookup():
    """Test reverse lookup with invalid IP"""
    from dns_mcp_server.server import dns_reverse_lookup
    
    result = dns_reverse_lookup("not.an.ip.address")
    assert "error" in result
    assert result["error"]["error"] == "invalid_ip"

def test_empty_domain_list():
    """Test bulk query with empty domain list"""
    from dns_mcp_server.server import dns_bulk_query
    
    result = dns_bulk_query(domains=[])
    assert result["domain_count"] == 0
    assert result["results"] == []
```

## Implementation Order

1. **Week 1:** Performance optimization (Phase 1)
   - Implement concurrent bulk queries
   - Test with various domain list sizes

2. **Week 2:** Enhanced error handling and OSINT features (Phases 2 & 3)
   - Add OSINT-aware error messages
   - Implement propagation check
   - Add wildcard detection

3. **Week 3:** Code organization and testing (Phases 4 & 5)
   - Refactor into modules
   - Add comprehensive tests
   - Documentation updates

## Success Metrics

- **Performance:** Bulk queries should be 5-10x faster for 10+ domains
- **Intelligence Value:** Error messages provide actionable OSINT insights
- **Reliability:** 90%+ test coverage with mocked tests
- **Maintainability:** Clear module separation with single responsibilities

## Notes for Implementation

1. Always maintain backward compatibility with existing MCP tool signatures
2. Add logging for debugging (consider using Python's logging module)
3. Consider adding rate limiting to prevent resolver abuse
4. Document all new OSINT insights and their significance
5. Test with real-world malicious infrastructure (safely)

## Additional Considerations
- Implement DNSSEC validation for security-conscious investigations