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

### `secret-guard menu`

An interactive Command Matrix for anyone who does not want to memorize
CLI flags. Run `secret-guard menu` — or just `secret-guard` in a
terminal — and pick a numbered action:

```text
[1] Scan Staged Changes            secret-guard scan
[2] Scan Staged + Live Verify      secret-guard scan --verify
[3] Audit All Tracked Files        secret-guard scan --all
[4] Audit All (Ignore Comments & Tests)
                                   secret-guard scan --all --ignore-comments --ignore-tests
[5] Scan Commit History (Last 100) secret-guard scan-history
[6] Create / Refresh Baseline      secret-guard baseline
[7] Install Pre-Commit Hook        secret-guard install
[8] Initialize .secretguard.yml    secret-guard init
[9] Connect GitHub Repo (Picker)   secret-guard connect
[0] Exit
```

Modifier toggles (`C` Ignore Comments, `T` Ignore Tests, `V` Live
Verify, `B` Use Baseline — flip with a single keystroke) rewrite the
command for scan actions `[1]`–`[5]`; `B` OFF appends `--no-baseline`.
`[G] Global Hook: ON/OFF/Not Installed` is a live switch — one
keystroke installs or flips global protection, and `[7]` picks local or
global hook setup to match (its row shows the exact command that will
run). The exact resolved `secret-guard ...` command is printed before it
runs, so the CLI syntax teaches itself, and the menu exits with the
command's exit code (`0`/`1`/`2`).

Bare `secret-guard` (no arguments) opens the menu on a terminal and
prints `--help` in non-interactive/CI shells. `secret-guard menu` without
a TTY exits `2` with `Error: interactive menu requires a terminal (TTY).`
Ctrl+C and Ctrl+D exit cleanly with `0`.

### `secret-guard scan`

Scans for secrets and prints a table of findings.

```bash
secret-guard scan                          # staged changes (default)
secret-guard scan --all                    # every tracked file (full content)
secret-guard scan --diff origin/main..HEAD # commit range (CI mode)
secret-guard scan --format sarif           # SARIF v2.1.0 on stdout
secret-guard scan --fail-on high           # only high/critical findings block
secret-guard scan --ignore-comments        # skip secrets inside comments
secret-guard scan --ignore-tests           # skip test files (content only)
secret-guard scan --verify                 # live, read-only token verification
secret-guard scan --no-baseline            # ignore .secretguard-baseline.json
secret-guard scan --config path/to/config.yml
```

`--all` and `--diff` are mutually exclusive (exit `2`), and `--no-staged`
alone has nothing to scan and also exits `2`. `--all` scans large
repositories with a parallel process pool (automatic, deterministic
output).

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

### `secret-guard baseline`

Snapshots every current finding into `.secretguard-baseline.json` so an
existing codebase can adopt the scanner without silencing legacy code
with `# nosecret` everywhere:

```bash
secret-guard baseline        # acknowledge everything found in --all today
secret-guard scan            # baselined findings suppressed; NEW leaks block
secret-guard baseline        # re-run to refresh (stale entries are pruned)
```

Entries are keyed by `(file, rule, secret-hash)` — **never raw secrets
and never line numbers**, so code churn does not break the baseline, and
the file merges cleanly across branches. `scan` never writes the
baseline (a hook must not be able to amnesty a staged secret) — only
this command does. Baseline suppression applies to `scan`, `scan --all`,
`scan --diff`, and `scan-history`; pass `--no-baseline` anywhere to
report everything. Suppressed counts appear in the JSON summary as
`baseline_suppressed` and under the table as a one-line note.

### `secret-guard install`

Writes `.git/hooks/pre-commit` pointing at
`python -m secret_guard scan` (using the current interpreter, so it works
across platforms and virtualenvs). An existing hook is backed up to
`pre-commit.bak` first. If `core.hooksPath` is set, the hook is written
there instead.

**Protect every repository** with `--global`:

```bash
secret-guard install --global    # ~/.git-hooks/pre-commit + global core.hooksPath
secret-guard install --global --force   # take over a conflicting core.hooksPath
```

The global hook runs for every repository on the machine. It exits
silently when the guard is toggled off (`secret-guard hook off`), and it
always chains the repository's own `.git/hooks/pre-commit` first, so
existing repo hooks keep working even though `core.hooksPath` bypasses
them. If `core.hooksPath` already points at a custom directory,
`install --global` refuses to hijack it (exit `2` with a warning) unless
you pass `--force`; unrelated hook files are never overwritten without a
`pre-commit.bak` backup.

### `secret-guard hook`

One-command toggling of the hook guard (`secretguard.enabled`) —
disable the scanner for one repository or everywhere without
uninstalling anything:

```bash
secret-guard hook off             # silence the guard here (local overrides global)
secret-guard hook on              # re-enable it
secret-guard hook off --global    # silence everywhere
secret-guard hook status          # local + global: hook installed? guard ON/OFF
```

Scope: `--local` (default inside a repository), `--global` (default
outside one). `status` always reports both scopes. Exit `0` on success,
`2` on error.

### `secret-guard connect`

One command to protect a GitHub repository — no typing URLs, no manual
`gh` setup (`secret-guard setup-github` is an alias):

```bash
secret-guard connect                  # interactive picker of your GitHub repos
secret-guard connect owner/repo       # or a Git URL, or a local path
secret-guard connect --sarif          # workflow uploads to GitHub Code Scanning
secret-guard connect --no-hook --no-push
```

With no `REPO` on a terminal, a numbered table lists your repositories
(visibility + default branch) with `[M] custom path/URL` and
`[0] Cancel`. Missing GitHub CLI? You are offered the native installer
(`winget` / `brew` / `apt` / `dnf`) and a one-question `gh auth login`
browser flow. With `GITHUB_TOKEN`/`GH_TOKEN` set, the stdlib API fallback
is used instead. The selected repository is cloned if needed, then set
up in one pass: `.secretguard.yml`, the pre-commit hook (`--no-hook` to
skip), and `.github/workflows/secret-guard.yml` (`--sarif` adds the
Code Scanning upload). Finally it asks
`[y/N] Commit and push .github/workflows/secret-guard.yml to GitHub now?`
(`--yes` to assume yes, `--no-push` to never) so Actions starts
protecting the repo immediately. If the current directory is not
writable (e.g. `C:\Windows\System32`), the clone silently goes to
`%USERPROFILE%\Documents\GitHub\<repo>` instead. Exit `0` on success/cancel, `2` on error.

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

### False-positive filtering (v0.3.0)

Comments and unit-test mocks are the most common false-positive sources.
Two opt-in flags (combinable) suppress them precisely:

- `--ignore-comments` — drops findings whose match **starts inside a
  comment**. Detection is string-aware (`"https://example.com"` is not a
  `//` comment; `'# not a comment'` is not one either) and span-aware (a
  real secret before a trailing comment is still reported). Python is
  tokenized with the standard library; JS/TS/Go/Java/C/Rust use a
  `//` + `/* */` lexer; YAML/shell use `#`. Docstrings are not comments.
- `--ignore-tests` — drops **content** findings in test locations
  (`tests/**`, `test/**`, `__tests__/**`, `spec/**`, `test_*.py`,
  `*_test.py`, `*_test.go`, `*_test.rb`, `*.test.*`, `*.spec.*`).
  Forbidden filenames keep firing everywhere — use the baseline for
  legacy fixtures. Extra locations go in `.secretguard.yml`:

```yaml
ignore_tests:
  - "fixtures/**"
```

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

### Live verification (`--verify`)

An optional, strictly read-only check that answers "is this credential
**live right now**?" — turning a static scanner into a prevention suite
that tells real leaks from dead keys:

```bash
secret-guard scan --verify     # findings annotated active/revoked/unknown
```

- **Off by default** and never used by the pre-commit hook (offline and
  < 150 ms stays the default path). Requests use a 3 s timeout and at
  most 20 checks per run.
- Read-only API checks per provider (GitHub, GitLab, Slack, Stripe,
  SendGrid). Findings without a safe check (AWS key IDs need a secret
  key to sign with, JWTs, private keys, database URIs, …) are marked
  `unverifiable`.
- Result states: `active` (credential authenticates now — treat as an
  incident), `revoked` (provider rejects it), `unknown` (network/timeout/
  rate limit — no verdict).
- **Annotations never change exit codes**: a revoked key is still a
  finding and still blocks the commit — rotate it and remove it from the
  code either way.
- **Privacy**: tokens are sent only to the provider's own fixed HTTPS
  endpoints (e.g. `api.github.com/user`) — never to any third party.

## CI usage

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0            # full history for scan-history
- run: pip install py-secret-guard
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
    rev: v0.6.2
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

Shipped in v3: baseline allowlisting (`.secretguard-baseline.json`),
comment/test-mock filtering (`--ignore-comments`, `--ignore-tests`),
live read-only verification (`--verify`), parallel `--all` scanning.

Shipped in v4: interactive Command Matrix (`secret-guard menu`) with
modifier toggles and resolved-command preview.

Shipped in v5: global hook installation (`install --global`) with
repo-hook chaining, one-command toggling (`secret-guard hook
on|off|status`), and the `[G]` switch in the menu.

Shipped in v6: interactive GitHub repository picker (`secret-guard
connect` / `setup-github`) with guided `gh` install/login and one-step
repo setup (config + hook + CI workflow + optional push).

Future ideas:

- Per-rule verification adapters for more providers
- Baseline expiry / staleness warnings
