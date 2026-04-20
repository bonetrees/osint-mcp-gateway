"""Tests for VirusTotal MCP validation types.

Tests each Annotated type via ``TypeAdapter(Type).validate_python()``.
"""

import pytest
from pydantic import TypeAdapter, ValidationError

from vt_mcp.validation_types import (
    FileHashStr,
    DomainStr,
    IPv4Str,
    URLStr,
    SearchQueryStr,
    SearchLimit,
    RelationshipLimit,
)


# ---------------------------------------------------------------------------
# FileHashStr
# ---------------------------------------------------------------------------


class TestFileHashStr:
    """Tests for FileHashStr validation type."""

    adapter = TypeAdapter(FileHashStr)

    def test_valid_sha256(self) -> None:
        result = self.adapter.validate_python(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
        assert (
            result == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )

    def test_valid_sha1(self) -> None:
        result = self.adapter.validate_python(
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        )
        assert result == "da39a3ee5e6b4b0d3255bfef95601890afd80709"

    def test_valid_md5(self) -> None:
        result = self.adapter.validate_python("d41d8cd98f00b204e9800998ecf8427e")
        assert result == "d41d8cd98f00b204e9800998ecf8427e"

    def test_uppercase_normalized_to_lowercase(self) -> None:
        result = self.adapter.validate_python("D41D8CD98F00B204E9800998ECF8427E")
        assert result == "d41d8cd98f00b204e9800998ecf8427e"

    def test_whitespace_stripped(self) -> None:
        result = self.adapter.validate_python("  d41d8cd98f00b204e9800998ecf8427e  ")
        assert result == "d41d8cd98f00b204e9800998ecf8427e"

    def test_wrong_length_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("abcdef1234567890")

    def test_non_hex_characters_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python(
                "g3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            )

    def test_empty_string_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("")

    def test_mixed_case_sha256(self) -> None:
        result = self.adapter.validate_python(
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        )
        assert (
            result == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )


# ---------------------------------------------------------------------------
# DomainStr
# ---------------------------------------------------------------------------


class TestDomainStr:
    """Tests for DomainStr validation type."""

    adapter = TypeAdapter(DomainStr)

    def test_valid_domain(self) -> None:
        result = self.adapter.validate_python("example.com")
        assert result == "example.com"

    def test_valid_subdomain(self) -> None:
        result = self.adapter.validate_python("sub.domain.co.uk")
        assert result == "sub.domain.co.uk"

    def test_uppercase_normalized_to_lowercase(self) -> None:
        result = self.adapter.validate_python("EXAMPLE.COM")
        assert result == "example.com"

    def test_whitespace_stripped(self) -> None:
        result = self.adapter.validate_python("  example.com  ")
        assert result == "example.com"

    def test_bare_tld_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("com")

    def test_ip_address_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("192.168.1.1")

    def test_url_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("https://example.com")

    def test_empty_string_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("")

    def test_hyphenated_domain(self) -> None:
        result = self.adapter.validate_python("my-domain.example.com")
        assert result == "my-domain.example.com"

    def test_label_exceeding_63_chars_rejected(self) -> None:
        overlong_label_domain = "a" * 64 + ".example.com"
        with pytest.raises(ValidationError):
            self.adapter.validate_python(overlong_label_domain)


# ---------------------------------------------------------------------------
# IPv4Str
# ---------------------------------------------------------------------------


class TestIPv4Str:
    """Tests for IPv4Str validation type."""

    adapter = TypeAdapter(IPv4Str)

    def test_valid_ip(self) -> None:
        result = self.adapter.validate_python("8.8.8.8")
        assert result == "8.8.8.8"

    def test_boundary_zero(self) -> None:
        result = self.adapter.validate_python("0.0.0.0")
        assert result == "0.0.0.0"

    def test_boundary_max(self) -> None:
        result = self.adapter.validate_python("255.255.255.255")
        assert result == "255.255.255.255"

    def test_whitespace_stripped(self) -> None:
        result = self.adapter.validate_python("  8.8.8.8  ")
        assert result == "8.8.8.8"

    def test_octet_out_of_range_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("256.0.0.1")

    def test_negative_octet_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("-1.0.0.1")

    def test_too_few_octets_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("8.8.8")

    def test_too_many_octets_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("8.8.8.8.8")

    def test_non_numeric_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("abc.def.ghi.jkl")

    def test_ipv6_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("::1")

    def test_whitespace_in_octets_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("8.8. 8.8")

    def test_leading_zeros_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("192.168.001.1")
        with pytest.raises(ValidationError):
            self.adapter.validate_python("010.0.0.1")

    def test_empty_string_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("")


# ---------------------------------------------------------------------------
# URLStr
# ---------------------------------------------------------------------------


class TestURLStr:
    """Tests for URLStr validation type."""

    adapter = TypeAdapter(URLStr)

    def test_valid_https(self) -> None:
        result = self.adapter.validate_python("https://example.com")
        assert result == "https://example.com"

    def test_valid_http(self) -> None:
        result = self.adapter.validate_python("http://example.com")
        assert result == "http://example.com"

    def test_url_with_path_and_query(self) -> None:
        result = self.adapter.validate_python("https://example.com/path?q=1&b=2")
        assert result == "https://example.com/path?q=1&b=2"

    def test_whitespace_stripped(self) -> None:
        result = self.adapter.validate_python("  https://example.com  ")
        assert result == "https://example.com"

    def test_no_scheme_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("example.com")

    def test_ftp_scheme_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("ftp://example.com")

    def test_url_with_fragment(self) -> None:
        result = self.adapter.validate_python("https://example.com#section")
        assert result == "https://example.com#section"

    def test_url_with_dollar_sign(self) -> None:
        result = self.adapter.validate_python("https://example.com/$test")
        assert result == "https://example.com/$test"

    def test_url_with_minimal_host(self) -> None:
        result = self.adapter.validate_python("https://a.b")
        assert result == "https://a.b"

    def test_trailing_junk_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("https://example.com evil")

    def test_empty_string_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("")


# ---------------------------------------------------------------------------
# SearchQueryStr
# ---------------------------------------------------------------------------


class TestSearchQueryStr:
    """Tests for SearchQueryStr validation type."""

    adapter = TypeAdapter(SearchQueryStr)

    def test_valid_query(self) -> None:
        result = self.adapter.validate_python("type:peexe positives:5+")
        assert result == "type:peexe positives:5+"

    def test_whitespace_stripped(self) -> None:
        result = self.adapter.validate_python("  malware  ")
        assert result == "malware"

    def test_empty_string_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("")

    def test_whitespace_only_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("   ")

    def test_over_1000_chars_rejected(self) -> None:
        with pytest.raises(ValidationError):
            self.adapter.validate_python("a" * 1001)

    def test_exactly_1000_chars_accepted(self) -> None:
        result = self.adapter.validate_python("a" * 1000)
        assert len(result) == 1000


# ---------------------------------------------------------------------------
# SearchLimit
# ---------------------------------------------------------------------------


class TestSearchLimit:
    """Tests for SearchLimit validation type."""

    adapter = TypeAdapter(SearchLimit)

    def test_in_range_passthrough(self) -> None:
        result = self.adapter.validate_python(10)
        assert result == 10

    def test_boundary_min(self) -> None:
        result = self.adapter.validate_python(1)
        assert result == 1

    def test_boundary_max(self) -> None:
        result = self.adapter.validate_python(300)
        assert result == 300

    def test_zero_clamped_to_min(self) -> None:
        result = self.adapter.validate_python(0)
        assert result == 1

    def test_negative_clamped_to_min(self) -> None:
        result = self.adapter.validate_python(-5)
        assert result == 1

    def test_over_max_clamped(self) -> None:
        result = self.adapter.validate_python(500)
        assert result == 300


# ---------------------------------------------------------------------------
# RelationshipLimit
# ---------------------------------------------------------------------------


class TestRelationshipLimit:
    """Tests for RelationshipLimit validation type."""

    adapter = TypeAdapter(RelationshipLimit)

    def test_in_range_passthrough(self) -> None:
        result = self.adapter.validate_python(50)
        assert result == 50

    def test_boundary_min(self) -> None:
        result = self.adapter.validate_python(1)
        assert result == 1

    def test_boundary_max(self) -> None:
        result = self.adapter.validate_python(200)
        assert result == 200

    def test_zero_clamped_to_min(self) -> None:
        result = self.adapter.validate_python(0)
        assert result == 1

    def test_negative_clamped_to_min(self) -> None:
        result = self.adapter.validate_python(-5)
        assert result == 1

    def test_over_max_clamped(self) -> None:
        result = self.adapter.validate_python(500)
        assert result == 200
