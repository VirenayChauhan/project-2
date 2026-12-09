# secret-guard

A fast pre-commit **secret & vulnerability scanner CLI**. It scans only your
*staged* changes for API keys, database URLs, private keys, and other
credentials — and blocks the commit before a secret ever enters Git history.
(Git is append-only: once a secret is committed, deleting it in a later
commit does not remove it from `.git/objects`.)

## Install

```bash
pipx install secret-guard        # recommended
# or
pip install secret-guard
```

Requires Python 3.11+ and `git` on your `PATH`.

## Quick start

```bash
cd your-repo
secret-guard init      # create .secretguard.yml (optional)
secret-guard install   # install the pre-commit hook
git add . && git commit -m "..."   # hook scans staged changes
```

## Commands

### `secret-guard scan`

Scans for secrets and prints a table of findings.

```bash
secret-guard scan                          # staged changes (default)
secret-guard scan --all                    # staged + unstaged vs HEAD
secret-guard scan --diff origin/main..HEAD # commit range (CI mode)
secret-guard scan --config path/to/config.yml
```

`--all` and `--diff` are mutually exclusive (exit `2`), and `--no-staged`
alone has nothing to scan and also exits `2`.

Exit codes:

| Code | Meaning |
|------|---------|
| `0` | Clean — no secrets found |
| `1` | Secrets found (commit blocked) |
| `2` | Operational error (not a git repo, git missing, bad config) |

### `secret-guard install`

Writes `.git/hooks/pre-commit` pointing at
`python -m secret_guard scan` (using the current interpreter, so it works
across platforms and virtualenvs). An existing hook is backed up to
`pre-commit.bak` first. If `core.hooksPath` is set, the hook is written
there instead.

### `secret-guard init`

Creates a default `.secretguard.yml` in the repository root. No-op if one
already exists.

## Detection

Two engines run on every added line. Forbidden filenames are checked
per file — including empty files and deletion-only changes, which
produce no added lines at all:

1. **Regex rules** (high confidence): AWS access keys, GitHub tokens
   (`ghp_…`, `github_pat_…`), Stripe, OpenAI, Anthropic, Slack tokens and
   webhooks, JWTs, private key blocks, database URIs with credentials,
   Google and SendGrid keys.
2. **Shannon entropy** (medium confidence): tokens ≥ 20 chars with
   H > 3.0 (hex) or H > 4.5 (base64/alphanumeric), only when the line
   contains suspicious context (`api_key`, `secret`, `token`, `password`,
   `auth`, `bearer`, …). UUIDs, MD5s, and git SHAs are excluded.

Forbidden filenames (`.env`, `id_rsa`, `*.pem`, `*.p12`, …) are flagged as
**critical** regardless of content. `.env.example` and `.env.sample` are
allowed.

**Redaction:** secrets are never printed in full — only masked previews like
`AKIA************MPLE`. Database URIs keep scheme/user/host and mask only
the password.

**False positives:** add `# nosecret` (or `// nosecret`) to a line to
suppress it. Known documentation example values (e.g. AWS's published
example access key) are allowlisted automatically.

## Configuration

`.secretguard.yml` at the repo root (a legacy plain-text `.secretignore`
with one glob per line is also accepted):

```yaml
ignore:
  - "*.min.js"
  - "vendor/**"

custom_rules:
  - id: internal-token
    pattern: "INTERNAL_[A-Z0-9]{20,}"
    severity: high
    description: "Internal service token"
```

Built-in skips: lockfiles (`package-lock.json`, `yarn.lock`, …) and binary
files (images, archives, fonts, …). Forbidden filenames always win over
`ignore:`.

## CI usage

```yaml
- run: pip install secret-guard
- run: secret-guard scan --diff origin/${{ github.base_ref }}..HEAD
```

## pre-commit framework

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/VirenayChauhan/project-2
    rev: v0.1.0
    hooks:
      - id: secret-guard
```

## Development

```bash
pip install -e ".[dev]"
pytest
```

## Roadmap (v2)

- `--format sarif` for GitHub Code Scanning
- `scan-history` (`git log -p`) + `git filter-repo` remediation guidance
- AST-aware scanning (tree-sitter) to ignore comments/test mocks
- `--verify` for read-only live key validation
