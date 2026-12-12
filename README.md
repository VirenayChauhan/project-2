# secret-guard

A fast pre-commit **secret & vulnerability scanner CLI**. It scans only your
*staged* changes for API keys, database URLs, private keys, and other
credentials — and blocks the commit before a secret ever enters Git history.
(Git is append-only: once a secret is committed, deleting it in a later
commit does not remove it from `.git/objects`.)

## Install

```bash
pipx install py-secret-guard        # recommended
# or
pip install py-secret-guard
```

The PyPI distribution is `py-secret-guard`; the CLI command is still
`secret-guard` (and the import package is still `secret_guard`).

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
secret-guard scan --all                    # every tracked file (full content)
secret-guard scan --diff origin/main..HEAD # commit range (CI mode)
secret-guard scan --format sarif           # SARIF v2.1.0 on stdout
secret-guard scan --fail-on high           # only high/critical findings block
secret-guard scan --config path/to/config.yml
```

`--all` and `--diff` are mutually exclusive (exit `2`), and `--no-staged`
alone has nothing to scan and also exits `2`.

**Output formats** (`--format table|json|sarif`, default `table`):

- `table` — rich terminal table (default).
- `json` — machine-readable document with summary counts and strictly
  redacted findings. Stdout carries the JSON document and nothing else.
- `sarif` — SARIF v2.1.0 for
  [`github/codeql-action/upload-sarif`](https://github.com/github/codeql-action)
  (GitHub Code Scanning). Severities map `critical`/`high` → `error`,
  `medium` → `warning`, `low` → `note`, with `security-severity` scores.
  GitHub caps uploads at 25,000 results — `scan-history` warns past that.

**Severity threshold** (`--fail-on critical|high|medium|low`, default `low`):
findings below the threshold still appear in the output (marked `*` in the
table, `belowFailOnThreshold` in SARIF) but the scan exits `0` unless a
finding meets or exceeds the threshold. Default `low` preserves "any
finding fails".

Exit codes:

| Code | Meaning |
|------|---------|
| `0` | Clean — no findings at or above `--fail-on` |
| `1` | Blocking findings (commit blocked) |
| `2` | Operational error (not a git repo, git missing, bad config) |

### `secret-guard scan-history`

Scans commit history (`git log --first-parent`) with the same detection
and redaction engines, and prints `git filter-repo` remediation commands
when leaks are found:

```bash
secret-guard scan-history                    # last 100 mainline commits
secret-guard scan-history --limit 500
secret-guard scan-history --format json      # includes a "remediation" array
secret-guard scan-history --fail-on high
```

Merge commits are scanned as their diff against the first parent, so
PR-merged secrets are caught exactly once. Requires git ≥ 2.31. In CI use
`fetch-depth: 0` — a shallow clone only scans fetched commits (a warning
is printed).

When leaks are found, the remediation block lists the affected commit
SHAs and the exact `git filter-repo --invert-paths --path …` command to
purge them. Rewriting history does not un-leak a secret: **rotate every
exposed credential** after purging. In `--format sarif` the block goes to
stderr; in `json` it is a structured `remediation` array.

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
produce no added lines at all. Text files with a UTF-16/UTF-32 BOM
(e.g. PowerShell `>` redirection output on Windows, which git calls
"binary") are decoded and scanned like any other text; only true
binaries — NUL-byte blobs without such a BOM — are skipped:

1. **Regex rules** (high confidence): AWS access keys, GitHub tokens
   (`ghp_…`, `github_pat_…`), Stripe, OpenAI, Anthropic, Slack tokens and
   webhooks, JWTs, private key blocks, database URIs with credentials,
   Google and SendGrid keys, GitLab personal access tokens (including
   routed `glpat-…` tokens), npm access tokens (`npm_…`), PyPI API tokens
   (`pypi-…`), Azure storage connection strings (AccountKey masked
   individually), Twilio API key SIDs (context-gated), Mailgun API keys,
   and GCP service-account credential files.
2. **Shannon entropy** (medium confidence): tokens ≥ 20 chars with
   H > 3.0 (hex) or H > 4.5 (base64/alphanumeric), only when the line
   contains suspicious context (`api_key`, `secret`, `token`, `password`,
   `auth`, `bearer`, …). UUIDs, MD5s, and git SHAs are excluded, and
   regex-matched spans are never re-reported.

Forbidden filenames are flagged **critical** regardless of content (and
win over `ignore:`): `.env`, `id_rsa`/`id_ed25519`/…, `*.pem`, `*.p12`,
`*.pfx`, `*.key`, `*.jks`, `*.keystore`, `.npmrc`, `.pypirc`, `.netrc`,
`kubeconfig`. Template variants (`.example`, `.sample`, `.template` —
e.g. `.env.example`, `.npmrc.template`) are allowed.

**Redaction:** secrets are never printed in full — only masked previews like
`AKIA************MPLE`. Database URIs keep scheme/user/host and mask only
the password; Azure connection strings keep AccountName/EndpointSuffix and
mask only `AccountKey`. All output formats are redacted identically.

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
- uses: actions/checkout@v4
  with:
    fetch-depth: 0            # full history for scan-history
- run: pip install secret-guard
- run: secret-guard scan --diff origin/${{ github.base_ref }}..HEAD
- run: secret-guard scan-history --fail-on high

# Upload findings to GitHub Code Scanning:
- run: secret-guard scan --diff origin/${{ github.base_ref }}..HEAD --format sarif > results.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

## pre-commit framework

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/VirenayChauhan/project-2
    rev: v0.2.2
    hooks:
      - id: secret-guard
```

## Development

```bash
pip install -e ".[dev]"
pytest
```

## Releasing (maintainers)

Pushing a `v*` tag runs `.github/workflows/release.yml`: tests across
Python 3.11–3.13, a tag/version consistency check, then a PyPI upload via
Trusted Publishing (OIDC, no tokens to store). One-time setup on PyPI:
create the `py-secret-guard` project and register a trusted publisher for
`VirenayChauhan/project-2`, workflow `release.yml`, environment `pypi`.
The GitHub environment `pypi` is referenced by the workflow.

## Roadmap

Shipped in v2: `--format table|json|sarif`, `--fail-on`, `scan-history`
with `git filter-repo` remediation, expanded detector pack.

Future ideas:

- AST-aware scanning (tree-sitter) to ignore comments/test mocks
- `--verify` for read-only live key validation
