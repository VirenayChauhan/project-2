# NOTE: fake secrets below are built by string concatenation so that
# GitHub push protection (and other static secret scanners) do not flag
# this file. The runtime values are unchanged.
import pytest

from secret_guard.config import Config, CustomRule
from secret_guard.models import OperationalError
from secret_guard.rules import BUILTIN_RULES, build_rules


def find_rule(rule_id):
    return next(r for r in BUILTIN_RULES if r.id == rule_id)


def assert_matches(rule_id, text):
    assert find_rule(rule_id).pattern.search(text), f"{rule_id} should match {text!r}"


def assert_no_match(rule_id, text):
    assert find_rule(rule_id).pattern.search(text) is None, f"{rule_id} should not match {text!r}"


def test_aws():
    assert_matches("aws-access-key-id", "AKIA" + "1234567890ABCDEF")  # nosecret
    assert_matches("aws-access-key-id", "ASIA" + "1234567890ABCDEF")  # nosecret
    assert_no_match("aws-access-key-id", "AKIA123")  # too short


def test_github():
    assert_matches("github-classic-token", "ghp_" + "A" * 36)  # nosecret
    assert_matches("github-classic-token", "gho_" + "b" * 36)  # nosecret
    assert_matches("github-fine-grained-token", "github_pat_" + "A" * 82)  # nosecret
    assert_no_match("github-classic-token", "ghp_short")


def test_stripe():
    assert_matches("stripe-secret-key", "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc")  # nosecret
    assert_matches("stripe-secret-key", "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc")  # nosecret


def test_openai():
    assert_matches("openai-api-key", "sk-" + "A" * 48)  # nosecret
    assert_matches("openai-api-key", "sk-proj-" + "A" * 40)  # nosecret
    # Stripe keys must not be reported as OpenAI keys.
    assert_no_match("openai-api-key", "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc")  # nosecret
    assert_no_match("openai-api-key", "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc")  # nosecret


def test_anthropic():
    assert_matches("anthropic-api-key", "sk-ant-api03-" + "A" * 40)  # nosecret


def test_slack():
    assert_matches("slack-token", "xoxb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUv")  # nosecret
    assert_matches("slack-webhook", "https://hooks.slack.com/services/" + "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX")  # nosecret


def test_jwt():
    jwt = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"  # nosecret
    assert_matches("jwt", jwt)
    assert_no_match("jwt", "eyJhbGciOiJIUzI1NiJ9.not-a-jwt")


def test_private_key():
    assert_matches("private-key", "-----BEGIN RSA PRIVATE KEY-----")  # nosecret
    assert_matches("private-key", "-----BEGIN PRIVATE KEY-----")  # nosecret
    assert_matches("private-key", "-----BEGIN OPENSSH PRIVATE KEY-----")  # nosecret
    assert_no_match("private-key", "-----BEGIN CERTIFICATE-----")


def test_database_uri():
    assert_matches("database-uri", "postgres://user:pass123" + "@db.example.com:5432/mydb")  # nosecret
    assert_matches("database-uri", "postgresql://user:pass123" + "@db.example.com/mydb")  # nosecret
    assert_matches("database-uri", "mongodb+srv://admin:s3cret" + "@cluster0.example.net/db")  # nosecret
    assert_matches("database-uri", "mysql://root:root" + "@localhost/app")  # nosecret
    assert_no_match("database-uri", "postgres://db.example.com/mydb")  # no credentials


def test_google_and_sendgrid():
    assert_matches("google-api-key", "AIza" + "A" * 35)  # nosecret
    assert_matches("sendgrid-api-key", "SG." + "A" * 22 + "." + "B" * 43)  # nosecret


def test_custom_rules():
    config = Config(custom_rules=[
        CustomRule(id="internal", pattern=r"INTERNAL_[A-Z0-9]{20,}", severity="medium", description="Internal token"),
    ])
    rules = build_rules(config)
    custom = next(r for r in rules if r.id == "internal")
    assert custom.severity == "medium"
    assert custom.pattern.search("INTERNAL_" + "A" * 20)  # nosecret


def test_invalid_custom_regex():
    config = Config(custom_rules=[CustomRule(id="bad", pattern="[unclosed")])
    with pytest.raises(OperationalError):
        build_rules(config)


def test_invalid_custom_severity():
    config = Config(custom_rules=[CustomRule(id="bad", pattern="foo", severity="urgent")])
    with pytest.raises(OperationalError):
        build_rules(config)
