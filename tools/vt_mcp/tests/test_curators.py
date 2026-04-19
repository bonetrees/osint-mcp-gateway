"""Tests for curation helpers and per-tool curator functions.

All tests are pure function tests — no async, no mocks, no network.
"""

from vt_mcp.tools._curation_helpers import (
    extract_detection_stats,
    extract_top_detections,
    format_timestamp,
)
from vt_mcp.tools.domain_report import _curate_certificate, _curate_domain_report
from vt_mcp.tools.file_report import _curate_file_report
from vt_mcp.tools.ip_report import _curate_ip_report
from vt_mcp.tools.search import _curate_search_results
from vt_mcp.tools.url_report import _curate_url_report
from vt_mcp.tools.url_scan import _curate_scan_result


# ── extract_detection_stats ──────────────────────────────────────────


class TestExtractDetectionStats:
    """Tests for the shared extract_detection_stats helper."""

    def test_full_stats(self) -> None:
        attrs = {
            "last_analysis_stats": {
                "malicious": 10,
                "suspicious": 2,
                "undetected": 50,
                "harmless": 5,
                "timeout": 1,
                "confirmed-timeout": 0,
                "failure": 3,
                "type-unsupported": 4,
            }
        }
        result = extract_detection_stats(attrs)
        assert result == {
            "malicious": 10,
            "suspicious": 2,
            "undetected": 50,
            "harmless": 5,
            "timeout": 1,
        }

    def test_missing_stats_default_to_zero(self) -> None:
        result = extract_detection_stats({})
        assert result == {
            "malicious": 0,
            "suspicious": 0,
            "undetected": 0,
            "harmless": 0,
            "timeout": 0,
        }

    def test_partial_stats_fill_zeros(self) -> None:
        attrs = {"last_analysis_stats": {"malicious": 5}}
        result = extract_detection_stats(attrs)
        assert result["malicious"] == 5
        assert result["suspicious"] == 0
        assert result["undetected"] == 0

    def test_drops_noise_keys(self) -> None:
        attrs = {
            "last_analysis_stats": {
                "malicious": 1,
                "confirmed-timeout": 99,
                "failure": 99,
                "type-unsupported": 99,
            }
        }
        result = extract_detection_stats(attrs)
        assert "confirmed-timeout" not in result
        assert "failure" not in result
        assert "type-unsupported" not in result

    def test_empty_stats_dict(self) -> None:
        result = extract_detection_stats({"last_analysis_stats": {}})
        assert all(v == 0 for v in result.values())


# ── extract_top_detections ───────────────────────────────────────────


class TestExtractTopDetections:
    """Tests for the shared extract_top_detections helper."""

    def test_filters_malicious_and_suspicious(self) -> None:
        attrs = {
            "last_analysis_results": {
                "A": {"engine_name": "A", "category": "malicious", "result": "Trojan"},
                "B": {"engine_name": "B", "category": "undetected", "result": None},
                "C": {"engine_name": "C", "category": "suspicious", "result": "PUA"},
            }
        }
        result = extract_top_detections(attrs)
        assert len(result) == 2
        assert result[0]["vendor"] == "A"
        assert result[0]["category"] == "malicious"
        assert result[1]["vendor"] == "C"
        assert result[1]["category"] == "suspicious"

    def test_truncates_at_max_count(self) -> None:
        attrs = {
            "last_analysis_results": {
                f"E{i}": {
                    "engine_name": f"E{i}",
                    "category": "malicious",
                    "result": f"Mal{i}",
                }
                for i in range(20)
            }
        }
        result = extract_top_detections(attrs, max_count=5)
        assert len(result) == 5

    def test_empty_results(self) -> None:
        assert extract_top_detections({}) == []
        assert extract_top_detections({"last_analysis_results": {}}) == []

    def test_no_malicious_or_suspicious(self) -> None:
        attrs = {
            "last_analysis_results": {
                "A": {"engine_name": "A", "category": "harmless", "result": "clean"},
                "B": {"engine_name": "B", "category": "undetected", "result": None},
            }
        }
        assert extract_top_detections(attrs) == []

    def test_engine_name_fallback_to_vendor_key(self) -> None:
        attrs = {
            "last_analysis_results": {
                "VendorX": {"category": "malicious", "result": "Trojan"},
            }
        }
        result = extract_top_detections(attrs)
        assert result[0]["vendor"] == "VendorX"

    def test_default_max_count_is_ten(self) -> None:
        attrs = {
            "last_analysis_results": {
                f"E{i}": {
                    "engine_name": f"E{i}",
                    "category": "malicious",
                    "result": f"Mal{i}",
                }
                for i in range(15)
            }
        }
        result = extract_top_detections(attrs)
        assert len(result) == 10


# ── format_timestamp ─────────────────────────────────────────────────


class TestFormatTimestamp:
    """Tests for the shared format_timestamp helper."""

    def test_valid_epoch(self) -> None:
        result = format_timestamp(1700000000)
        assert result == "2023-11-14T22:13:20+00:00"

    def test_none_returns_none(self) -> None:
        assert format_timestamp(None) is None

    def test_epoch_zero(self) -> None:
        result = format_timestamp(0)
        assert result == "1970-01-01T00:00:00+00:00"


# ── _curate_file_report ─────────────────────────────────────────────


class TestCurateFileReport:
    """Tests for the file report curator."""

    def test_full_report(self, sample_file_report: dict) -> None:
        result = _curate_file_report(sample_file_report)
        assert result["sha256"] == sample_file_report["attributes"]["sha256"]
        assert result["sha1"] == sample_file_report["attributes"]["sha1"]
        assert result["md5"] == sample_file_report["attributes"]["md5"]
        assert result["detection_stats"]["malicious"] == 45
        assert result["reputation"] == -100
        assert result["threat_label"] == "trojan.agent"
        assert result["type_description"] == "Win32 EXE"
        assert result["size"] == 524288

    def test_missing_attributes(self) -> None:
        result = _curate_file_report({"type": "file", "id": "abc"})
        assert result["sha256"] is None
        assert result["detection_stats"]["malicious"] == 0
        assert result["top_detections"] == []
        assert result["names"] == []

    def test_tags_truncated_to_ten(self) -> None:
        attrs = {"tags": [f"tag{i}" for i in range(20)]}
        result = _curate_file_report({"attributes": attrs})
        assert len(result["tags"]) == 10

    def test_names_deduplicated_and_limited(self, sample_file_report: dict) -> None:
        result = _curate_file_report(sample_file_report)
        # sample has meaningful_name="setup.exe" + names=["setup.exe", "installer.exe", "setup.exe"]
        # After dedup: ["setup.exe", "installer.exe"]
        assert result["names"] == ["setup.exe", "installer.exe"]
        assert len(result["names"]) <= 5

    def test_names_capped_at_five(self) -> None:
        attrs = {
            "meaningful_name": "main.exe",
            "names": [f"file{i}.exe" for i in range(10)],
        }
        result = _curate_file_report({"attributes": attrs})
        assert len(result["names"]) == 5
        assert result["names"][0] == "main.exe"

    def test_threat_category_extraction(self, sample_file_report: dict) -> None:
        result = _curate_file_report(sample_file_report)
        assert result["threat_category"] == "Trojan"

    def test_threat_category_missing(self) -> None:
        attrs = {"popular_threat_classification": {"suggested_threat_label": "trojan"}}
        result = _curate_file_report({"attributes": attrs})
        assert result["threat_category"] is None

    def test_timestamps_formatted(self, sample_file_report: dict) -> None:
        result = _curate_file_report(sample_file_report)
        assert result["first_seen"] is not None
        assert result["last_seen"] is not None
        assert result["last_analysis_date"] is not None
        assert "2020" in result["first_seen"]  # epoch 1600000000 → 2020


# ── _curate_url_report ──────────────────────────────────────────────


class TestCurateUrlReport:
    """Tests for the URL report curator."""

    def test_full_report(self, sample_url_report: dict) -> None:
        result = _curate_url_report(sample_url_report)
        assert result["url"] == "https://example.com"
        assert result["final_url"] == "https://example.com/"
        assert result["detection_stats"]["malicious"] == 0
        assert result["reputation"] == 0
        assert result["times_submitted"] == 100

    def test_threat_names_from_malicious_results(self) -> None:
        raw = {
            "attributes": {
                "last_analysis_results": {
                    "A": {"category": "malicious", "result": "Phishing"},
                    "B": {"category": "malicious", "result": "Malware"},
                    "C": {"category": "malicious", "result": "Phishing"},  # dup
                    "D": {"category": "harmless", "result": "clean"},
                },
                "last_analysis_stats": {},
            }
        }
        result = _curate_url_report(raw)
        assert result["threat_names"] == ["Phishing", "Malware"]

    def test_threat_names_limited_to_five(self) -> None:
        results = {
            f"E{i}": {"category": "malicious", "result": f"Threat{i}"}
            for i in range(10)
        }
        raw = {
            "attributes": {
                "last_analysis_results": results,
                "last_analysis_stats": {},
            }
        }
        result = _curate_url_report(raw)
        assert len(result["threat_names"]) == 5

    def test_categories_limited_to_ten(self) -> None:
        cats = {f"Vendor{i}": f"Category{i}" for i in range(15)}
        raw = {"attributes": {"categories": cats, "last_analysis_stats": {}}}
        result = _curate_url_report(raw)
        assert len(result["categories"]) == 10

    def test_missing_attributes(self) -> None:
        result = _curate_url_report({"type": "url", "id": "abc"})
        assert result["url"] is None
        assert result["threat_names"] == []
        assert result["categories"] == {}

    def test_first_seen_timestamp(self, sample_url_report: dict) -> None:
        result = _curate_url_report(sample_url_report)
        assert result["first_seen"] is not None
        assert "2020" in result["first_seen"]


# ── _curate_domain_report ───────────────────────────────────────────


class TestCurateDomainReport:
    """Tests for the domain report curator."""

    def test_full_report(self, sample_domain_report: dict) -> None:
        result = _curate_domain_report(sample_domain_report)
        assert result["domain"] == "example.com"
        assert result["reputation"] == 50
        assert result["registrar"] == "Example Registrar, Inc."
        assert result["detection_stats"]["malicious"] == 0

    def test_domain_from_id(self) -> None:
        raw = {"id": "test.org", "attributes": {}}
        result = _curate_domain_report(raw)
        assert result["domain"] == "test.org"

    def test_dns_records_limited_to_twenty(self) -> None:
        records = [{"type": "A", "value": f"1.2.3.{i}", "ttl": 300} for i in range(30)]
        raw = {"attributes": {"last_dns_records": records}}
        result = _curate_domain_report(raw)
        assert len(result["dns_records"]) == 20

    def test_popularity_ranks_limited_to_five(self) -> None:
        ranks = {
            f"Source{i}": {"rank": i * 1000, "timestamp": 1700000000} for i in range(10)
        }
        raw = {"attributes": {"popularity_ranks": ranks}}
        result = _curate_domain_report(raw)
        assert len(result["popularity_ranks"]) == 5

    def test_categories_limited_to_ten(self) -> None:
        cats = {f"Vendor{i}": f"Cat{i}" for i in range(15)}
        raw = {"attributes": {"categories": cats}}
        result = _curate_domain_report(raw)
        assert len(result["categories"]) == 10

    def test_missing_attributes(self) -> None:
        result = _curate_domain_report({"id": "x.com"})
        assert result["domain"] == "x.com"
        assert result["dns_records"] == []
        assert result["popularity_ranks"] == {}

    def test_last_https_certificate_present(self, sample_domain_report: dict) -> None:
        result = _curate_domain_report(sample_domain_report)
        cert = result["last_https_certificate"]
        assert cert is not None
        assert cert["thumbprint_sha256"] == "aabbccdd1122"
        assert cert["issuer_cn"] == "R3"
        assert cert["issuer_o"] == "Let's Encrypt"
        assert cert["subject_cn"] == "example.com"
        assert cert["not_before"] == "2024-01-01 00:00:00"
        assert cert["not_after"] == "2025-01-01 00:00:00"
        assert cert["serial_number"] == "0123456789ABCDEF"
        assert cert["signature_algorithm"] == "sha256WithRSAEncryption"
        assert len(cert["subject_alternative_names"]) == 2

    def test_last_https_certificate_absent(self) -> None:
        result = _curate_domain_report({"id": "nocert.com", "attributes": {}})
        assert result["last_https_certificate"] is None

    def test_certificate_san_truncated_to_twenty(self) -> None:
        cert = {
            "extensions": {
                "subject_alternative_name": [f"sub{i}.example.com" for i in range(30)],
            },
        }
        result = _curate_certificate(cert)
        assert len(result["subject_alternative_names"]) == 20

    def test_default_subdomains_from_bundled(self, sample_domain_report: dict) -> None:
        result = _curate_domain_report(sample_domain_report)
        subs = result["subdomains"]
        assert subs["returned_count"] == 2
        assert subs["requested_limit"] == 50
        assert subs["bundled_cap_hint"] == 20
        assert subs["records"][0]["name"] == "www.example.com"
        assert subs["records"][0]["observed_date"] is not None
        assert subs["records"][1]["name"] == "mail.example.com"

    def test_subdomain_context_attributes_absent(self) -> None:
        raw = {
            "id": "t.com",
            "attributes": {},
            "relationships": {
                "subdomains": {
                    "data": [{"type": "domain", "id": "a.t.com"}],
                },
            },
        }
        result = _curate_domain_report(raw)
        assert result["subdomains"]["records"][0]["observed_date"] is None

    def test_subdomain_context_attributes_empty(self) -> None:
        raw = {
            "id": "t.com",
            "attributes": {},
            "relationships": {
                "subdomains": {
                    "data": [
                        {
                            "type": "domain",
                            "id": "a.t.com",
                            "context_attributes": {},
                        },
                    ],
                },
            },
        }
        result = _curate_domain_report(raw)
        assert result["subdomains"]["records"][0]["observed_date"] is None

    def test_enrich_subdomains(self) -> None:
        enriched = [
            {
                "type": "domain",
                "id": "api.example.com",
                "attributes": {
                    "last_analysis_date": 1700000000,
                    "last_analysis_stats": {
                        "malicious": 2,
                        "suspicious": 0,
                        "undetected": 50,
                        "harmless": 10,
                        "timeout": 0,
                    },
                    "reputation": -5,
                    "registrar": "Test Registrar",
                    "creation_date": 1600000000,
                },
            },
        ]
        result = _curate_domain_report(
            {"id": "example.com", "attributes": {}},
            enrich=True,
            enriched_subdomains=enriched,
            subdomains_limit=50,
        )
        subs = result["subdomains"]
        assert subs["returned_count"] == 1
        assert "bundled_cap_hint" not in subs
        rec = subs["records"][0]
        assert rec["name"] == "api.example.com"
        assert rec["observed_date"] is None
        assert rec["last_analysis_stats"]["malicious"] == 2
        assert rec["reputation"] == -5
        assert rec["registrar"] == "Test Registrar"

    def test_enrich_subdomains_partial_failure(self) -> None:
        result = _curate_domain_report(
            {"id": "example.com", "attributes": {}},
            enrich=True,
            enrich_error="Rate limit exceeded",
            subdomains_limit=50,
        )
        subs = result["subdomains"]
        assert subs["returned_count"] == 0
        assert subs["records"] == []
        assert subs["enrich_error"] == "Rate limit exceeded"

    def test_no_relationships_key(self) -> None:
        result = _curate_domain_report({"id": "bare.com", "attributes": {}})
        assert result["subdomains"]["returned_count"] == 0
        assert result["subdomains"]["records"] == []


# ── _curate_ip_report ───────────────────────────────────────────────


class TestCurateIpReport:
    """Tests for the IP report curator."""

    def test_full_report(self, sample_ip_report: dict) -> None:
        result = _curate_ip_report(sample_ip_report)
        assert result["ip"] == "8.8.8.8"
        assert result["owner"] == "GOOGLE"
        assert result["asn"] == 15169
        assert result["country"] == "US"
        assert result["continent"] == "NA"
        assert result["network"] == "8.8.8.0/24"

    def test_ip_from_id(self) -> None:
        raw = {"id": "1.1.1.1", "attributes": {}}
        result = _curate_ip_report(raw)
        assert result["ip"] == "1.1.1.1"

    def test_missing_continent_graceful(self) -> None:
        raw = {"id": "2.2.2.2", "attributes": {"as_owner": "ISP"}}
        result = _curate_ip_report(raw)
        assert result["continent"] is None
        assert result["owner"] == "ISP"

    def test_detection_stats(self, sample_ip_report: dict) -> None:
        result = _curate_ip_report(sample_ip_report)
        assert result["detection_stats"]["malicious"] == 1
        assert result["detection_stats"]["undetected"] == 70

    def test_missing_attributes(self) -> None:
        result = _curate_ip_report({"id": "3.3.3.3"})
        assert result["ip"] == "3.3.3.3"
        assert result["owner"] is None
        assert result["tags"] == []

    def test_default_resolutions_from_bundled(self, sample_ip_report: dict) -> None:
        result = _curate_ip_report(sample_ip_report, resolutions_limit=50)
        resolutions = result["resolutions"]
        assert resolutions["returned_count"] == 2
        assert resolutions["requested_limit"] == 50
        assert resolutions["bundled_cap_hint"] == 20
        assert resolutions["records"][0]["hostname"] == "dns.google"
        assert resolutions["records"][1]["hostname"] == "google-public-dns-a.google.com"

    def test_default_resolutions_hostname_starts_with_digit(self) -> None:
        raw = {
            "id": "1.2.3.4",
            "attributes": {},
            "relationships": {
                "resolutions": {
                    "data": [
                        {"type": "resolution", "id": "1.2.3.456host.example.com"},
                    ],
                },
            },
        }
        result = _curate_ip_report(raw)
        assert result["resolutions"]["records"][0]["hostname"] == "56host.example.com"

    def test_enrich_resolutions(self) -> None:
        enriched = [
            {
                "attributes": {
                    "host_name": "dns.google",
                    "date": 1700000000,
                    "host_name_last_analysis_stats": {
                        "malicious": 0,
                        "suspicious": 0,
                        "undetected": 60,
                        "harmless": 5,
                        "timeout": 0,
                    },
                    "resolver": "VirusTotal",
                },
            },
        ]
        result = _curate_ip_report(
            {"id": "8.8.8.8", "attributes": {}},
            enrich=True,
            enriched_resolutions=enriched,
            resolutions_limit=50,
        )
        resolutions = result["resolutions"]
        assert resolutions["returned_count"] == 1
        assert "bundled_cap_hint" not in resolutions
        rec = resolutions["records"][0]
        assert rec["hostname"] == "dns.google"
        assert rec["resolved_date"] is not None
        assert rec["hostname_analysis_stats"]["malicious"] == 0
        assert rec["resolver"] == "VirusTotal"

    def test_enrich_partial_failure(self, sample_ip_report: dict) -> None:
        result = _curate_ip_report(
            sample_ip_report,
            enrich=True,
            enrich_error="Rate limit exceeded",
            resolutions_limit=50,
        )
        resolutions = result["resolutions"]
        assert resolutions["returned_count"] == 0
        assert resolutions["records"] == []
        assert resolutions["enrich_error"] == "Rate limit exceeded"
        # Main data should still be intact
        assert result["ip"] == "8.8.8.8"
        assert result["owner"] == "GOOGLE"

    def test_no_relationships_key(self) -> None:
        result = _curate_ip_report({"id": "5.5.5.5", "attributes": {}})
        assert result["resolutions"]["returned_count"] == 0
        assert result["resolutions"]["records"] == []


# ── _curate_scan_result ─────────────────────────────────────────────


class TestCurateScanResult:
    """Tests for the URL scan curator."""

    def test_full_result(self, sample_scan_result: dict) -> None:
        result = _curate_scan_result(sample_scan_result, "https://example.com")
        assert result["analysis_id"] == "u-1234567890abcdef-1700000000"
        assert result["status"] == "queued"
        assert result["url"] == "https://example.com"

    def test_analysis_id_from_id(self) -> None:
        raw = {"id": "u-abc-123", "attributes": {"status": "completed"}}
        result = _curate_scan_result(raw, "https://test.com")
        assert result["analysis_id"] == "u-abc-123"

    def test_url_injected_from_input(self) -> None:
        raw = {"id": "u-xyz", "attributes": {}}
        result = _curate_scan_result(raw, "https://injected.url")
        assert result["url"] == "https://injected.url"

    def test_missing_attributes(self) -> None:
        result = _curate_scan_result({}, "https://x.com")
        assert result["analysis_id"] is None
        assert result["status"] is None
        assert result["url"] == "https://x.com"


# ── _curate_search_results ──────────────────────────────────────────


class TestCurateSearchResults:
    """Tests for the search curator."""

    def test_file_enrichment(self, sample_search_results: list[dict]) -> None:
        result = _curate_search_results(sample_search_results)
        file_result = result["results"][0]
        assert file_result["type"] == "file"
        assert file_result["sha256"] is not None
        assert file_result["threat_label"] == "trojan.gen"
        assert file_result["type_description"] == "Win32 EXE"
        assert file_result["size"] == 102400

    def test_url_common_fields_only(self, sample_search_results: list[dict]) -> None:
        result = _curate_search_results(sample_search_results)
        url_result = result["results"][1]
        assert url_result["type"] == "url"
        assert "sha256" not in url_result
        assert "threat_label" not in url_result
        assert url_result["detection_stats"]["malicious"] == 5

    def test_total_results_count(self, sample_search_results: list[dict]) -> None:
        result = _curate_search_results(sample_search_results)
        assert result["total_results"] == 2

    def test_empty_list(self) -> None:
        result = _curate_search_results([])
        assert result["total_results"] == 0
        assert result["results"] == []

    def test_mixed_types(self) -> None:
        raw = [
            {
                "type": "file",
                "id": "f1",
                "attributes": {"sha256": "abc", "last_analysis_stats": {}},
            },
            {"type": "domain", "id": "d1", "attributes": {"last_analysis_stats": {}}},
            {"type": "url", "id": "u1", "attributes": {"last_analysis_stats": {}}},
        ]
        result = _curate_search_results(raw)
        assert result["total_results"] == 3
        # Only file gets enrichment
        assert "sha256" in result["results"][0]
        assert "sha256" not in result["results"][1]
        assert "sha256" not in result["results"][2]

    def test_file_missing_threat_classification(self) -> None:
        raw = [{"type": "file", "id": "f1", "attributes": {"sha256": "abc"}}]
        result = _curate_search_results(raw)
        assert result["results"][0]["threat_label"] is None
