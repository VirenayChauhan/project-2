# NOTE: fake secrets are built by string concatenation so static secret
# scanners (e.g. GitHub push protection) do not flag this file.
from secret_guard.redaction import redact_match, redact_spans


def test_redact_long_match_keeps_prefix_suffix():
    assert redact_match("AKIA" + "1234567890ABCDEF") == "AKIA************CDEF"  # nosecret


def test_redact_short_match_fully_masked():
    assert redact_match("abc") == "***"
    assert redact_match("abcdefgh") == "********"


def test_redact_nine_chars():
    assert redact_match("abcdefghi") == "abcd*fghi"


def test_redact_database_uri_masks_password_only():
    assert redact_match("postgres://user:pass123" + "@db.example.com:5432/mydb") == "postgres://user:****@db.example.com:5432/mydb"  # nosecret
    assert redact_match("mongodb+srv://admin:s3cret" + "@cluster0.example.net/db") == "mongodb+srv://admin:****@cluster0.example.net/db"  # nosecret


def test_redact_spans():
    line = "key = AKIA" + "1234567890ABCDEF end"  # nosecret
    start = line.index("AKIA" + "1234567890ABCDEF")  # nosecret
    assert redact_spans(line, [(start, start + 20)]) == "key = AKIA************CDEF end"


def test_redact_spans_no_spans():
    assert redact_spans("plain line", []) == "plain line"
