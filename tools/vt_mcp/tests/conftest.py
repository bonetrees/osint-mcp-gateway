"""Shared pytest fixtures for VirusTotal MCP tests.

Provides mock ``vt.Client`` and ``vt.Object`` instances, plus realistic
sample response dicts for each VT endpoint. Reused across test_client,
test_curators, and test_tools.
"""

from unittest.mock import AsyncMock, MagicMock

import pytest
import vt


@pytest.fixture()
def mock_vt_object() -> MagicMock:
    """A ``MagicMock(spec=vt.Object)`` with ``.to_dict()`` returning a
    realistic file report dict."""
    obj = MagicMock(spec=vt.Object)
    obj.to_dict.return_value = {
        "type": "file",
        "id": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "attributes": {
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "md5": "d41d8cd98f00b204e9800998ecf8427e",
            "meaningful_name": "empty_file.txt",
            "type_description": "Text",
            "size": 0,
            "first_submission_date": 1600000000,
            "last_analysis_date": 1700000000,
            "last_analysis_stats": {
                "malicious": 3,
                "suspicious": 1,
                "undetected": 60,
                "harmless": 0,
                "timeout": 0,
                "confirmed-timeout": 0,
                "failure": 2,
                "type-unsupported": 5,
            },
            "last_analysis_results": {
                "EngineA": {
                    "engine_name": "EngineA",
                    "category": "malicious",
                    "result": "Trojan.GenericKD",
                },
                "EngineB": {
                    "engine_name": "EngineB",
                    "category": "malicious",
                    "result": "Win32.Malware",
                },
                "EngineC": {
                    "engine_name": "EngineC",
                    "category": "malicious",
                    "result": "Malware.Generic",
                },
                "EngineD": {
                    "engine_name": "EngineD",
                    "category": "suspicious",
                    "result": "PUA.Suspicious",
                },
                "EngineE": {
                    "engine_name": "EngineE",
                    "category": "undetected",
                    "result": None,
                },
            },
            "reputation": -15,
            "tags": ["peexe", "overlay"],
            "popular_threat_classification": {
                "suggested_threat_label": "trojan.generickd",
                "popular_threat_category": [
                    {"value": "Trojan", "count": 18},
                ],
                "popular_threat_name": [
                    {"value": "trojan", "count": 20},
                    {"value": "generickd", "count": 15},
                ],
            },
            "last_submission_date": 1700000000,
            "names": ["empty_file.txt", "blank.txt"],
        },
    }
    return obj


@pytest.fixture()
def mock_vt_client(mock_vt_object: MagicMock) -> AsyncMock:
    """An ``AsyncMock(spec=vt.Client)`` with ``get_object_async`` returning
    ``mock_vt_object``."""
    client = AsyncMock(spec=vt.Client)
    client.get_object_async.return_value = mock_vt_object
    client.scan_url_async.return_value = mock_vt_object
    client.close_async.return_value = None
    return client


@pytest.fixture()
def sample_file_report() -> dict:
    """Realistic anonymized dict matching VT file report shape."""
    return {
        "type": "file",
        "id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
        "attributes": {
            "sha256": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
            "sha1": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
            "md5": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
            "meaningful_name": "setup.exe",
            "type_description": "Win32 EXE",
            "size": 524288,
            "first_submission_date": 1600000000,
            "last_analysis_date": 1700000000,
            "last_analysis_stats": {
                "malicious": 45,
                "suspicious": 2,
                "undetected": 15,
                "harmless": 0,
                "timeout": 1,
                "confirmed-timeout": 0,
                "failure": 3,
                "type-unsupported": 5,
            },
            "last_analysis_results": {
                f"Engine{i}": {
                    "engine_name": f"Engine{i}",
                    "category": "malicious" if i < 45 else "undetected",
                    "result": f"Trojan.Variant{i}" if i < 45 else None,
                }
                for i in range(71)
            },
            "reputation": -100,
            "tags": ["peexe", "signed", "overlay"],
            "popular_threat_classification": {
                "suggested_threat_label": "trojan.agent",
                "popular_threat_category": [
                    {"value": "Trojan", "count": 35},
                ],
                "popular_threat_name": [
                    {"value": "trojan", "count": 40},
                    {"value": "agent", "count": 25},
                ],
            },
            "last_submission_date": 1700000000,
            "names": ["setup.exe", "installer.exe", "setup.exe"],
        },
    }


@pytest.fixture()
def sample_url_report() -> dict:
    """Minimal realistic dict matching VT URL report shape."""
    return {
        "type": "url",
        "id": "aHR0cHM6Ly9leGFtcGxlLmNvbQ",
        "attributes": {
            "url": "https://example.com",
            "last_final_url": "https://example.com/",
            "last_http_response_code": 200,
            "last_analysis_date": 1700000000,
            "last_analysis_stats": {
                "malicious": 0,
                "suspicious": 0,
                "undetected": 65,
                "harmless": 5,
                "timeout": 0,
            },
            "last_analysis_results": {
                "EngineA": {
                    "engine_name": "EngineA",
                    "category": "harmless",
                    "result": "clean site",
                },
            },
            "categories": {
                "Forcepoint ThreatSeeker": "information technology",
                "sophos": "information technology",
            },
            "reputation": 0,
            "times_submitted": 100,
            "first_submission_date": 1600000000,
        },
    }


@pytest.fixture()
def sample_domain_report() -> dict:
    """Minimal realistic dict matching VT domain report shape."""
    return {
        "type": "domain",
        "id": "example.com",
        "attributes": {
            "registrar": "Example Registrar, Inc.",
            "creation_date": 1156286400,
            "last_update_date": 1690000000,
            "last_analysis_date": 1700000000,
            "last_analysis_stats": {
                "malicious": 0,
                "suspicious": 0,
                "undetected": 60,
                "harmless": 10,
                "timeout": 0,
            },
            "last_analysis_results": {
                "EngineA": {
                    "engine_name": "EngineA",
                    "category": "harmless",
                    "result": "clean",
                },
            },
            "reputation": 50,
            "last_dns_records": [
                {"type": "A", "value": "93.184.216.34", "ttl": 3600},
                {"type": "AAAA", "value": "2606:2800:220:1::", "ttl": 3600},
                {"type": "NS", "value": "ns1.example.com", "ttl": 86400},
            ],
            "categories": {
                "Forcepoint ThreatSeeker": "information technology",
            },
            "whois": "Domain Name: EXAMPLE.COM\nRegistrar: Example Registrar",
            "tags": [],
            "popularity_ranks": {
                "Alexa": {"rank": 12345, "timestamp": 1700000000},
            },
            "last_https_certificate": {
                "thumbprint_sha256": "aabbccdd1122",
                "issuer": {"CN": "R3", "O": "Let's Encrypt"},
                "subject": {"CN": "example.com"},
                "extensions": {
                    "subject_alternative_name": [
                        "example.com",
                        "www.example.com",
                    ],
                },
                "validity": {
                    "not_before": "2024-01-01 00:00:00",
                    "not_after": "2025-01-01 00:00:00",
                },
                "serial_number": "0123456789ABCDEF",
                "cert_signature": {
                    "signature_algorithm": "sha256WithRSAEncryption",
                },
            },
        },
        "relationships": {
            "subdomains": {
                "data": [
                    {
                        "type": "domain",
                        "id": "www.example.com",
                        "context_attributes": {"timestamp": 1700000000},
                    },
                    {
                        "type": "domain",
                        "id": "mail.example.com",
                        "context_attributes": {"timestamp": 1690000000},
                    },
                ],
            },
        },
    }


@pytest.fixture()
def sample_ip_report() -> dict:
    """Minimal realistic dict matching VT IP report shape."""
    return {
        "type": "ip_address",
        "id": "8.8.8.8",
        "attributes": {
            "as_owner": "GOOGLE",
            "asn": 15169,
            "country": "US",
            "continent": "NA",
            "network": "8.8.8.0/24",
            "last_analysis_date": 1700000000,
            "last_analysis_stats": {
                "malicious": 1,
                "suspicious": 0,
                "undetected": 70,
                "harmless": 5,
                "timeout": 0,
            },
            "last_analysis_results": {
                "EngineA": {
                    "engine_name": "EngineA",
                    "category": "harmless",
                    "result": "clean",
                },
                "EngineB": {
                    "engine_name": "EngineB",
                    "category": "malicious",
                    "result": "malware site",
                },
            },
            "reputation": 10,
            "whois": "NetRange: 8.8.8.0 - 8.8.8.255\nOrgName: Google LLC",
            "tags": [],
        },
        "relationships": {
            "resolutions": {
                "data": [
                    {
                        "type": "resolution",
                        "id": "8.8.8.8dns.google",
                    },
                    {
                        "type": "resolution",
                        "id": "8.8.8.8google-public-dns-a.google.com",
                    },
                ],
            },
        },
    }


@pytest.fixture()
def sample_scan_result() -> dict:
    """Minimal realistic dict matching VT URL scan submission result."""
    return {
        "type": "analysis",
        "id": "u-1234567890abcdef-1700000000",
        "attributes": {
            "date": 1700000000,
            "status": "queued",
            "stats": {
                "malicious": 0,
                "suspicious": 0,
                "undetected": 0,
                "harmless": 0,
                "timeout": 0,
            },
        },
    }


@pytest.fixture()
def sample_search_results() -> list[dict]:
    """List of 2 dicts for search curator tests — one file, one URL."""
    return [
        {
            "type": "file",
            "id": "abc123def456abc123def456abc123def456abc123def456abc123def456abc123de",
            "attributes": {
                "sha256": "abc123def456abc123def456abc123def456abc123def456abc123def456abc123de",
                "type_description": "Win32 EXE",
                "size": 102400,
                "reputation": -50,
                "last_analysis_stats": {
                    "malicious": 30,
                    "suspicious": 1,
                    "undetected": 20,
                    "harmless": 0,
                    "timeout": 0,
                },
                "last_analysis_results": {
                    "EngineA": {
                        "engine_name": "EngineA",
                        "category": "malicious",
                        "result": "Trojan.Gen",
                    },
                },
                "popular_threat_classification": {
                    "suggested_threat_label": "trojan.gen",
                },
            },
        },
        {
            "type": "url",
            "id": "aHR0cHM6Ly9iYWQuc2l0ZQ",
            "attributes": {
                "url": "https://bad.site",
                "reputation": -10,
                "last_analysis_stats": {
                    "malicious": 5,
                    "suspicious": 0,
                    "undetected": 60,
                    "harmless": 5,
                    "timeout": 0,
                },
                "last_analysis_results": {},
            },
        },
    ]
