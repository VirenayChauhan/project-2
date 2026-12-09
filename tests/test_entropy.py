import pytest

from secret_guard.entropy import has_suspicious_context, scan_line, shannon_entropy

HIGH_ENTROPY_B64 = "aB3dEf7hJkLmNpQrStUvWxYz0123456789+/AB"  # 38 chars
HIGH_ENTROPY_HEX = "0123456789abcdef0123456789abcdef012345"  # 38 chars


def test_entropy_empty_and_constant():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0


def test_entropy_known_values():
    assert shannon_entropy("ab") == pytest.approx(1.0)
    assert shannon_entropy("abcd") == pytest.approx(2.0)
    assert shannon_entropy("aabbccdd") == pytest.approx(2.0)


def test_entropy_high_entropy_string():
    assert shannon_entropy(HIGH_ENTROPY_B64) > 4.5
    assert shannon_entropy(HIGH_ENTROPY_HEX) > 3.0


def test_context_keywords_normalized():
    assert has_suspicious_context('api_key = "x"')
    assert has_suspicious_context('API-KEY: "x"')
    assert has_suspicious_context('myApiKey = "x"')
    assert has_suspicious_context("Authorization: Bearer x")
    assert not has_suspicious_context('username = "x"')


def test_flags_high_entropy_with_context():
    hits = scan_line(f'api_key = "{HIGH_ENTROPY_B64}"')
    assert len(hits) == 1
    assert hits[0].token == HIGH_ENTROPY_B64


def test_no_flag_without_context():
    assert scan_line(f'value = "{HIGH_ENTROPY_B64}"') == []


def test_flags_hex_above_threshold():
    hits = scan_line(f'secret = "{HIGH_ENTROPY_HEX}"')
    assert len(hits) == 1


def test_low_entropy_not_flagged():
    assert scan_line('password = "aaaaaaaaaaaaaaaaaaaaaaaa"') == []
    assert scan_line('token = "abababababababababababab"') == []


def test_excludes_uuid_sha_and_md5():
    assert scan_line('token = "550e8400-e29b-41d4-a716-446655440000"') == []
    assert scan_line('token = "da39a3ee5e6b4b0d3255bfef95601890afd80709"') == []
    assert scan_line('token = "d41d8cd98f00b204e9800998ecf8427e"') == []


def test_excludes_regex_matched_spans():
    line = f'api_key = "{HIGH_ENTROPY_B64}"'
    start = line.index(HIGH_ENTROPY_B64)
    span = (start, start + len(HIGH_ENTROPY_B64))
    assert scan_line(line, exclude_spans=[span]) == []


def test_short_tokens_ignored():
    assert scan_line('api_key = "short123"') == []
