"""Live verification (--verify): mocked urllib only — no network in tests."""

import json
import urllib.error

import pytest

from secret_guard.models import Finding
from secret_guard.verify import (
    ACTIVE,
    REVOKED,
    UNKNOWN,
    UNVERIFIABLE,
    USER_AGENT,
    VERIFY_RULES,
    _classify_http,
    _raw_token,
    verify_findings,
)

GH_TOKEN = "ghp_" + "D" * 36  # nosecret
TOKEN_LINE = f'key = "{GH_TOKEN}"  # nosecret\n'


class FakeResponse:
    def __init__(self, status=200, body=b""):
        self.status = status
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def http(monkeypatch):
    """Record requests; reply per `replies` queue of (status, body)."""
    calls = []
    replies = []

    def fake_urlopen(request, timeout=None):
        calls.append((request, timeout))
        if not replies:
            return FakeResponse()
        status, body = replies.pop(0)
        if isinstance(status, Exception):
            raise status
        return FakeResponse(status, body)

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    return calls, replies


def make_finding(rule="github-classic-token", path="app.py", line=1, start_col=8, end_col=None):
    if start_col is None:
        span = (None, None)
    else:
        span = (start_col, start_col + len(GH_TOKEN) - 1)
    return Finding(
        file_path=path,
        line_number=line,
        rule_id=rule,
        severity="high",
        redacted_match="ghp_****",
        message="GitHub token",
        start_col=span[0],
        end_col=end_col if end_col is not None else span[1],
        match_hash="x" * 64,
    )


# ---- classification ----

def test_classify_http_states():
    assert _classify_http(200, b"") == ACTIVE
    assert _classify_http(401, b"") == REVOKED
    assert _classify_http(403, b"") == REVOKED
    assert _classify_http(500, b"") == UNKNOWN
    assert _classify_http(429, b"") == UNKNOWN
    assert _classify_http(None, b"") == UNKNOWN


def test_classify_slack_ok_json():
    ok = json.dumps({"ok": True}).encode()
    bad = json.dumps({"ok": False, "error": "invalid_auth"}).encode()
    assert _classify_http(200, ok, ok_json=True) == ACTIVE
    assert _classify_http(200, bad, ok_json=True) == REVOKED
    assert _classify_http(200, b"not json", ok_json=True) == UNKNOWN


# ---- request hygiene ----

def test_user_agent_sent_on_every_request(http):
    calls, replies = http
    replies.append((200, b"{}"))
    replies.append((401, b""))
    findings = [make_finding(), make_finding(rule="gitlab-personal-token", line=2)]
    verify_findings(findings, lambda p: TOKEN_LINE + TOKEN_LINE)
    assert len(calls) == 2
    for request, _timeout in calls:
        assert request.get_header("User-agent") == USER_AGENT


def test_http_error_statuses_reach_classifier(http):
    calls, replies = http
    replies.append((urllib.error.HTTPError("https://x", 401, "no", {}, None), b""))
    finding = make_finding()
    verify_findings([finding], lambda p: TOKEN_LINE)
    assert finding.verification == REVOKED


# ---- verify_findings ----

def test_verifies_supported_rules_and_extracts_raw_token(http):
    calls, replies = http
    replies.append((200, b"{}"))
    finding = make_finding()
    verify_findings([finding], lambda p: TOKEN_LINE)
    assert finding.verification == ACTIVE
    request, _ = calls[0]
    assert request.get_header("Authorization") == f"Bearer {GH_TOKEN}"


def test_unsupported_rule_is_unverifiable():
    finding = make_finding(rule="aws-access-key-id")
    verify_findings([finding], lambda p: TOKEN_LINE)
    assert finding.verification == UNVERIFIABLE
    filename_finding = make_finding(rule="forbidden-filename", start_col=None, end_col=None)
    verify_findings([filename_finding], lambda p: TOKEN_LINE)
    assert filename_finding.verification == UNVERIFIABLE


def test_network_failure_is_unknown(http):
    calls, replies = http
    replies.append((urllib.error.URLError("boom"), b""))
    finding = make_finding()
    verify_findings([finding], lambda p: TOKEN_LINE)
    assert finding.verification == UNKNOWN


def test_checker_exception_is_unknown(monkeypatch):
    def boom(token, timeout=3.0):
        raise RuntimeError("unexpected")

    monkeypatch.setitem(VERIFY_RULES, "github-classic-token", boom)
    finding = make_finding()
    verify_findings([finding], lambda p: TOKEN_LINE)
    assert finding.verification == UNKNOWN


def test_per_run_cap_marks_rest_unknown(http):
    calls, replies = http
    replies.append((200, b"{}"))
    real = [make_finding(line=i) for i in range(1, 4)]
    verify_findings(real, lambda p: TOKEN_LINE * 3, max_verifications=1)
    assert real[0].verification == ACTIVE
    assert real[1].verification == UNKNOWN  # beyond cap: not checked
    assert real[2].verification == UNKNOWN
    assert len(calls) == 1


def test_raw_token_extraction():
    finding = make_finding()
    assert _raw_token(finding, lambda p: TOKEN_LINE) == GH_TOKEN
    assert _raw_token(finding, lambda p: None) is None
    oob = make_finding(line=99, start_col=1, end_col=5)
    assert _raw_token(oob, lambda p: TOKEN_LINE) is None
