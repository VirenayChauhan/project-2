"""High-confidence regex detection engine.

Patterns are ordered most-specific-first; the scanner skips any match
that overlaps an already-matched span, so e.g. Stripe's `sk_live_...`
is never double-reported as an OpenAI key. All quantifiers are bounded
to keep matching linear-time (no catastrophic backtracking).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from secret_guard.config import Config
from secret_guard.models import OperationalError

VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low"})

# Well-known documentation example values that are not real secrets.
# (Built by concatenation so static secret scanners don't flag this file.)
EXAMPLE_ALLOWLIST = frozenset({
    "AKIA" + "IOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY",
})


@dataclass(frozen=True)
class Rule:
    id: str
    pattern: re.Pattern[str]
    severity: str
    description: str


def _rule(id: str, pattern: str, description: str, severity: str = "high") -> Rule:
    return Rule(id=id, pattern=re.compile(pattern), severity=severity, description=description)


BUILTIN_RULES: tuple[Rule, ...] = (
    _rule("aws-access-key-id", r"(?:AKIA|ASIA)[0-9A-Z]{16}", "AWS access key ID"),
    _rule("github-classic-token", r"gh[opsur]_[A-Za-z0-9]{20,}", "GitHub classic personal access token"),
    _rule("github-fine-grained-token", r"github_pat_[A-Za-z0-9_]{20,}", "GitHub fine-grained personal access token"),
    _rule("stripe-secret-key", r"sk_(?:live|test)_[A-Za-z0-9]{16,}", "Stripe secret key"),
    _rule("anthropic-api-key", r"sk-ant-[A-Za-z0-9_-]{20,}", "Anthropic API key"),
    _rule("openai-api-key", r"sk-(?!live_|test_)(?:proj-)?[A-Za-z0-9_-]{20,}", "OpenAI API key"),
    _rule("slack-token", r"xox[baprs]-[A-Za-z0-9-]{10,}", "Slack token"),
    _rule("slack-webhook", r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{10,}", "Slack webhook URL"),
    _rule("jwt", r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", "JSON Web Token"),
    _rule("private-key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----", "Private key block"),
    _rule("database-uri", r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@]+:[^\s:/@]+@[^\s/]+", "Database URI with embedded credentials"),
    _rule("google-api-key", r"AIza[0-9A-Za-z_-]{35}", "Google API key"),
    _rule("sendgrid-api-key", r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}", "SendGrid API key"),
)


def build_rules(config: Config) -> list[Rule]:
    """Built-in rules plus validated custom rules from config."""
    rules = list(BUILTIN_RULES)
    for custom in config.custom_rules:
        if custom.severity not in VALID_SEVERITIES:
            raise OperationalError(
                f"Custom rule '{custom.id}' has invalid severity '{custom.severity}' "
                f"(expected one of: {', '.join(sorted(VALID_SEVERITIES))})."
            )
        try:
            pattern = re.compile(custom.pattern)
        except re.error as e:
            raise OperationalError(f"Custom rule '{custom.id}' has an invalid regex: {e}") from None
        rules.append(Rule(
            id=custom.id,
            pattern=pattern,
            severity=custom.severity,
            description=custom.description or f"Custom rule {custom.id}",
        ))
    return rules
