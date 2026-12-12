"""Optional live, read-only token verification (`--verify`).

Strictly opt-in: the pre-commit path never touches the network. For
supported rules, a read-only API check classifies a finding as:

    active       — the credential authenticates right now
    revoked      — the provider definitively rejects it (401/403)
    unknown      — timeout / network error / rate limit / 5xx
    unverifiable — rule has no safe read-only check (AWS key IDs need a
                   secret key to sign with; JWTs, private keys, DB URIs,
                   Slack webhooks, ... )

Raw secrets are never stored on findings: the token is re-extracted
from the source line via the finding's column span at verification time.
Every request carries a `User-Agent` header (GitHub returns 403 without
one, which would misclassify tokens as REVOKED) and a short timeout.
Tokens only ever egress to the provider's own fixed HTTPS endpoint.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from secret_guard import __version__
from secret_guard.models import Finding

USER_AGENT = f"py-secret-guard/{__version__} (+https://github.com/VirenayChauhan/project-2)"
DEFAULT_TIMEOUT = 3.0
MAX_VERIFICATIONS = 20

ACTIVE = "active"
REVOKED = "revoked"
UNKNOWN = "unknown"
UNVERIFIABLE = "unverifiable"


def _http(url: str, *, headers: dict[str, str] | None = None, method: str = "GET",
          timeout: float = DEFAULT_TIMEOUT) -> tuple[int | None, bytes]:
    """Return (status, body); (None, b'') on network failure."""
    all_headers = {"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})}
    request = urllib.request.Request(url, headers=all_headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read() if e.fp else b""
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None, b""


def _classify_http(status: int | None, body: bytes, *, ok_json: bool = False) -> str:
    if status is None:
        return UNKNOWN
    if status == 200:
        if ok_json:
            try:
                if json.loads(body).get("ok") is True:
                    return ACTIVE
            except (json.JSONDecodeError, AttributeError):
                return UNKNOWN
            return REVOKED  # 200 with ok:false — Slack rejects bad tokens this way
        return ACTIVE
    if status in (401, 403):
        return REVOKED
    return UNKNOWN  # 404/429/5xx: no verdict


def _verify_github(token: str, timeout: float = DEFAULT_TIMEOUT) -> str:
    status, body = _http("https://api.github.com/user", headers={"Authorization": f"Bearer {token}"}, timeout=timeout)
    return _classify_http(status, body)


def _verify_gitlab(token: str, timeout: float = DEFAULT_TIMEOUT) -> str:
    status, body = _http("https://gitlab.com/api/v4/user", headers={"PRIVATE-TOKEN": token}, timeout=timeout)
    return _classify_http(status, body)


def _verify_slack(token: str, timeout: float = DEFAULT_TIMEOUT) -> str:
    status, body = _http(
        "https://slack.com/api/auth.test",
        headers={"Authorization": f"Bearer {token}"},
        method="POST",
        timeout=timeout,
    )
    return _classify_http(status, body, ok_json=True)


def _verify_stripe(token: str, timeout: float = DEFAULT_TIMEOUT) -> str:
    status, body = _http("https://api.stripe.com/v1/account", headers={"Authorization": f"Bearer {token}"}, timeout=timeout)
    return _classify_http(status, body)


def _verify_sendgrid(token: str, timeout: float = DEFAULT_TIMEOUT) -> str:
    status, body = _http("https://api.sendgrid.com/v3/scopes", headers={"Authorization": f"Bearer {token}"}, timeout=timeout)
    return _classify_http(status, body)


# Read-only checks per rule. Everything absent is UNVERIFIABLE by design.
VERIFY_RULES = {
    "github-classic-token": _verify_github,
    "github-fine-grained-token": _verify_github,
    "gitlab-personal-token": _verify_gitlab,
    "slack-token": _verify_slack,
    "stripe-secret-key": _verify_stripe,
    "sendgrid-api-key": _verify_sendgrid,
}


def _raw_token(finding: Finding, text_getter) -> str | None:
    """Re-extract the raw match from source via the finding's span."""
    text = text_getter(finding.file_path)
    if text is None:
        return None
    lines = text.splitlines()
    if not (1 <= finding.line_number <= len(lines)):
        return None
    line = lines[finding.line_number - 1]
    if finding.start_col is None or finding.end_col is None:
        return None
    token = line[finding.start_col - 1:finding.end_col]
    return token or None


def verify_findings(
    findings: list[Finding],
    text_getter,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_verifications: int = MAX_VERIFICATIONS,
) -> None:
    """Annotate each finding's `verification` in place (never raises)."""
    def classify(finding: Finding) -> tuple[Finding, str]:
        checker = VERIFY_RULES.get(finding.rule_id)
        if checker is None:
            return finding, UNVERIFIABLE
        token = _raw_token(finding, text_getter)
        if token is None:
            return finding, UNKNOWN
        try:
            return finding, checker(token, timeout)
        except Exception:
            return finding, UNKNOWN  # verification must never break a scan

    verifiable = [f for f in findings if f.rule_id in VERIFY_RULES]
    checked, rest = verifiable[:max_verifications], verifiable[max_verifications:]
    if checked:
        with ThreadPoolExecutor(max_workers=min(len(checked), 8)) as pool:
            for finding, verdict in pool.map(classify, checked):
                finding.verification = verdict
    for finding in rest:
        finding.verification = UNKNOWN  # per-run cap: not checked
    for finding in findings:
        if finding.verification is None:
            finding.verification = UNVERIFIABLE
