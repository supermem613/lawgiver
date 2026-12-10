# Safe Rollout, Baselines, Approvals, and CI Gates

Introduce new laws without breaking existing developer flow by progressing through four stages.

## Stage 0: Repository Scaffolding (`lawgiver init`)

Bootstrap a new repository in one command:

```bash
lawgiver init -p core -g -w        # lawgiver.toml, starter law+test, GitHub Actions CI, zero-install wrapper
lawgiver init -p hooks -a all      # starter hook laws + Copilot, Claude Code, and Codex CLI hook configs
```

In GitHub Actions, `uses: supermem613/lawgiver@main` installs `latest` by default with SHA-256 verification and `RUNNER_TOOL_CACHE` caching (or accepts `version: vX.Y.Z` to pin). For local contributors without `lawgiver` on `PATH`, `scripts/lawgiver.mjs` (from `-w`) prefers local `PATH` and otherwise downloads the latest verified release binary into `~/.lawgiver/bin/` once.

## Stage 1: Shadow Calibration

Tag a new or heuristic law with `@severity shadow`. Violations append to `.lawgiver/shadow.jsonl` without failing CI or blocking hooks. Run over real commits and coding-agent sessions, inspect `.lawgiver/shadow.jsonl` for false positives, and fold every discovered FP into `<stem>.test.toml` before promotion.

## Stage 2: Baseline Ratcheting (Legacy Repos)

When onboarding a repo with pre-existing violations, freeze current debt so only new regressions fail:

```bash
lawgiver baseline -o .lawgiver/baseline.json
lawgiver enforce -U -b .lawgiver/baseline.json
```

Check `.lawgiver/baseline.json` into source control. Passing `-b <file>` suppresses already-recorded findings while failing on any new violation added in new or modified code. Periodically shrink the baseline as debt clears.

## Stage 3: Scoped Approvals (Break-Glass Without Weakening)

When a one-off exception is genuinely required, issue a time-boxed, scoped approval instead of disabling the law:

```bash
lawgiver approve -l <law-id> -c "<command-or-pattern>" -p "<path-pattern>" -t 900 -u 1
lawgiver approve -L              # list active approvals
lawgiver approve -x <id>         # revoke early (or -x all)
```

Verify exact flag shapes with `lawgiver schema approve`. Approvals expire automatically after `-t <secs>` or `-u <count>` uses and leave an audit trail.

## Stage 4: CI Enforcement and Anti-Weakening

Run Lawgiver in CI with machine-readable output and policy-diff protection:

```bash
lawgiver enforce -U -b .lawgiver/baseline.json -f sarif   # GitHub Code Scanning / SARIF upload
lawgiver enforce -U -b .lawgiver/baseline.json -f github  # inline PR annotations
lawgiver diff -r origin/main                              # exit 1 if PR weakens, deletes, or relaxes laws
```

`lawgiver diff -r origin/main` catches attempts to disable a law, downgrade `@severity`, loosen `exclude` globs, or delete `.dl` rules in pull requests.

## Performance and Cache Hygiene

- Profile scan latency with `lawgiver enforce -U -z` (or `-Z` for slow-file detail) whenever adding recursive or regex-heavy laws.
- Inspect and maintain extraction caches with `lawgiver cache` and `lawgiver clean` if stale state is suspected after major branch switches.
