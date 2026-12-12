# NOTE: fake secrets are built by string concatenation so static secret
# scanners (e.g. GitHub push protection) do not flag this file.
import pytest

from secret_guard.config import Config, CustomRule
from secret_guard.models import AddedLine
from secret_guard.scanner import scan_lines

AWS_KEY = "AKIA" + "1234567890ABCDEF"  # nosecret
JWT = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"  # nosecret
HIGH_ENTROPY = "aB3dEf7hJkLmNpQrStUvWxYz0123456789+/AB"  # nosecret


def line(path, content, number=1):
    return AddedLine(file_path=path, line_number=number, content=content)


def test_regex_finding():
    findings = scan_lines([line("app.py", f'key = "{AWS_KEY}"')], Config())
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "aws-access-key-id"
    assert f.severity == "high"
    assert f.redacted_match == "AKIA************CDEF"
    assert AWS_KEY not in f.redacted_snippet
    assert "AKIA************CDEF" in f.redacted_snippet


def test_entropy_finding():
    findings = scan_lines([line("app.py", f'api_key = "{HIGH_ENTROPY}"')], Config())
    assert len(findings) == 1
    assert findings[0].rule_id == "high-entropy-token"
    assert findings[0].severity == "medium"


def test_no_finding_without_context():
    assert scan_lines([line("app.py", f'value = "{HIGH_ENTROPY}"')], Config()) == []


def test_nosecret_suppression():
    assert scan_lines([line("app.py", f'key = "{AWS_KEY}"  # nosecret')], Config()) == []


def test_forbidden_filename_critical():
    findings = scan_lines([line(".env", "FOO=bar")], Config())
    assert len(findings) == 1
    assert findings[0].rule_id == "forbidden-filename"
    assert findings[0].severity == "critical"


def test_forbidden_filename_wins_over_ignore():
    config = Config(ignore_patterns=[".env"])
    findings = scan_lines([line(".env", "FOO=bar")], config)
    assert any(f.rule_id == "forbidden-filename" for f in findings)


def test_env_example_allowed():
    assert scan_lines([line(".env.example", "FOO=bar")], Config()) == []


def test_lockfile_skipped():
    assert scan_lines([line("package-lock.json", f'key = "{AWS_KEY}"')], Config()) == []


def test_user_ignore_pattern():
    config = Config(ignore_patterns=["*.min.js"])
    assert scan_lines([line("app.min.js", f'key = "{AWS_KEY}"')], config) == []


def test_jwt_not_double_reported():
    findings = scan_lines([line("app.py", f'token = "{JWT}"')], Config())
    assert [f.rule_id for f in findings] == ["jwt"]


def test_aws_example_allowlisted():
    assert scan_lines([line("docs.md", "Example: AKIA" + "IOSFODNN7EXAMPLE")], Config()) == []  # nosecret


def test_findings_sorted():
    lines = [
        line("b.py", f'key = "{AWS_KEY}"', 5),
        line("a.py", f'key = "{AWS_KEY}"', 3),
    ]
    findings = scan_lines(lines, Config())
    assert [(f.file_path, f.line_number) for f in findings] == [("a.py", 3), ("b.py", 5)]


def test_empty_forbidden_file_flagged_via_paths():
    findings = scan_lines([], Config(), paths=[".env"])
    assert len(findings) == 1
    assert findings[0].rule_id == "forbidden-filename"
    assert findings[0].severity == "critical"
    assert findings[0].file_path == ".env"


def test_deletion_only_forbidden_file_flagged_via_paths():
    # A deletion-only change to a forbidden file emits no AddedLines at all.
    findings = scan_lines([], Config(), paths=["keys/id_rsa"])
    assert [f.rule_id for f in findings] == ["forbidden-filename"]


def test_paths_and_lines_no_duplicate_forbidden_findings():
    findings = scan_lines([line(".env", "FOO=bar")], Config(), paths=[".env", "app.py"])
    assert [f.rule_id for f in findings] == ["forbidden-filename"]


def test_paths_with_no_forbidden_names_clean():
    assert scan_lines([], Config(), paths=["app.py", ".env.example", "package-lock.json"]) == []


def test_custom_rule_applied():
    config = Config(custom_rules=[
        CustomRule(id="internal", pattern=r"INTERNAL_[A-Z0-9]{20,}", severity="medium", description="Internal token"),
    ])
    findings = scan_lines([line("app.py", 'x = "INTERNAL_' + "A" * 20 + '"')], config)  # nosecret
    assert [f.rule_id for f in findings] == ["internal"]


TWILIO_SID = "SK" + "A1b2C3d4" * 4  # nosecret
AZURE_CONN = (
    "DefaultEndpointsProtocol=https;AccountName=myacct;AccountKey="
    + "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY="
    + ";EndpointSuffix=core.windows.net"
)  # nosecret


def test_twilio_requires_context():
    # Shape-only: without a Twilio keyword on the line, SK<32 hex> must
    # not fire (and the all-hex token is not entropy either).
    assert scan_lines([line("app.py", f'x = "{TWILIO_SID}"')], Config()) == []


def test_twilio_with_context():
    findings = scan_lines([line("app.py", f'TWILIO_API_KEY = "{TWILIO_SID}"')], Config())
    assert [f.rule_id for f in findings] == ["twilio-api-key"]


def test_azure_no_entropy_double_trigger():
    findings = scan_lines([line("app.py", f'conn = "{AZURE_CONN}"')], Config())
    assert [f.rule_id for f in findings] == ["azure-storage-connection-string"]
    f = findings[0]
    assert "AccountName=myacct" in f.redacted_match
    assert "AccountKey=****" in f.redacted_match
    assert "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY=" not in f.redacted_match  # nosecret


def test_gcp_service_account_marker():
    findings = scan_lines([line("sa.json", '  "type": "service_account",')], Config())  # nosecret
    assert [f.rule_id for f in findings] == ["gcp-service-account"]
    assert findings[0].severity == "medium"


@pytest.mark.parametrize("path", [
    ".npmrc", ".pypirc", ".netrc", "kubeconfig", "app.jks", "app.keystore",
    ".npmrc.local", ".netrc.production",
])
def test_new_forbidden_filenames(path):
    findings = scan_lines([line(path, "x = 1")], Config())
    assert [f.rule_id for f in findings] == ["forbidden-filename"]
    assert findings[0].severity == "critical"


@pytest.mark.parametrize("path", [
    ".npmrc.example", ".npmrc.sample", ".npmrc.template",
    ".pypirc.example", ".netrc.template", ".env.template",
    "app.py", "kubeconfig.yaml",
])
def test_template_and_normal_files_allowed(path):
    assert scan_lines([line(path, "x = 1")], Config()) == []
