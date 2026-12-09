import pytest

from secret_guard.config import load_config
from secret_guard.models import OperationalError
from secret_guard.scanner import forbidden_reason, matches_ignore


def write(tmp_path, name, content):
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


def test_load_yaml_config(tmp_path):
    path = write(tmp_path, ".secretguard.yml", "ignore:\n  - '*.min.js'\ncustom_rules:\n  - id: internal\n    pattern: 'INTERNAL_[A-Z0-9]{20,}'\n    severity: medium\n    description: Internal token\n")
    config = load_config(path)
    assert config.ignore_patterns == ["*.min.js"]
    assert config.custom_rules[0].id == "internal"
    assert config.custom_rules[0].severity == "medium"


def test_load_plain_text_secretignore(tmp_path):
    path = write(tmp_path, ".secretignore", "# comment\n*.lock\ndocs/**\n")
    config = load_config(path)
    assert config.ignore_patterns == ["*.lock", "docs/**"]


def test_load_yaml_list_secretignore(tmp_path):
    path = write(tmp_path, ".secretignore", "- '*.lock'\n- 'docs/**'\n")
    config = load_config(path)
    assert config.ignore_patterns == ["*.lock", "docs/**"]


def test_invalid_yaml_raises(tmp_path):
    path = write(tmp_path, ".secretguard.yml", "ignore: [unclosed\n")
    with pytest.raises(OperationalError):
        load_config(path)


def test_missing_explicit_config_raises(tmp_path):
    with pytest.raises(OperationalError):
        load_config(tmp_path / "nope.yml")


def test_custom_rule_missing_fields_raises(tmp_path):
    path = write(tmp_path, ".secretguard.yml", "custom_rules:\n  - pattern: 'foo'\n")
    with pytest.raises(OperationalError):
        load_config(path)


def test_ignore_scalar_string_rejected(tmp_path):
    path = write(tmp_path, ".secretguard.yml", 'ignore: "*.log"\n')
    with pytest.raises(OperationalError):
        load_config(path)


def test_ignore_non_list_rejected(tmp_path):
    path = write(tmp_path, ".secretguard.yml", "ignore: 42\n")
    with pytest.raises(OperationalError):
        load_config(path)


def test_ignore_non_string_entry_rejected(tmp_path):
    path = write(tmp_path, ".secretguard.yml", "ignore:\n  - 123\n")
    with pytest.raises(OperationalError):
        load_config(path)


def test_custom_rules_mapping_rejected(tmp_path):
    path = write(tmp_path, ".secretguard.yml", "custom_rules:\n  id: x\n  pattern: y\n")
    with pytest.raises(OperationalError):
        load_config(path)


def test_matches_ignore():
    assert matches_ignore("foo.lock", ["*.lock"])
    assert matches_ignore("a/b/foo.lock", ["*.lock"])
    assert matches_ignore("docs/a/b.txt", ["docs/**"])
    assert matches_ignore("vendor/lib.js", ["vendor/"])
    assert not matches_ignore("src/app.py", ["*.lock"])
    assert not matches_ignore("src/app.py", ["vendor/"])


def test_forbidden_filenames():
    assert forbidden_reason(".env") is not None
    assert forbidden_reason("config/.env") is not None
    assert forbidden_reason(".env.local") is not None
    assert forbidden_reason(".env.production") is not None
    assert forbidden_reason(".env.example") is None
    assert forbidden_reason(".env.sample") is None
    assert forbidden_reason("id_rsa") is not None
    assert forbidden_reason("keys/id_ed25519") is not None
    assert forbidden_reason("cert.pem") is not None
    assert forbidden_reason("store.p12") is not None
    assert forbidden_reason("app.py") is None
    assert forbidden_reason("env.py") is None
