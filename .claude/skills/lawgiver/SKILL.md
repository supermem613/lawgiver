---
name: lawgiver
description: Use when authoring Lawgiver Datalog (.dl) laws, calibrating test suites (*.test.toml), wiring agent hooks, routing golden registries, or rolling out shadow and CI gates.
compatibility: Requires Lawgiver 0.3.0 CLI on PATH.
metadata:
  version: 0.3.0
---

# Lawgiver

Lawgiver compiles `.dl` laws over code, text, data, git-diff, shell-AST, and agent-hook facts. Native extractors and Datalog guards remain the authority.

## Route by Task

| Need | Read |
|------|------|
| Author or refactor laws | [references/author-laws.md](references/author-laws.md) |
| Audit repo guards and harvest laws | [references/harvest-repo-guards.md](references/harvest-repo-guards.md) |
| Build unit or statistical corpus tests | [references/statistical-testing.md](references/statistical-testing.md) |
| Wire Copilot, Claude, or Codex hooks | [references/agent-hooks/README.md](references/agent-hooks/README.md) |
| Roll out shadow, baseline, and CI gates | [references/rollout-and-ci.md](references/rollout-and-ci.md) |
| Register Gort-style golden paths | [references/golden-registry.md](references/golden-registry.md) |
| Lint skill and agent guidance files | [references/skill-linting.md](references/skill-linting.md) |
| Browse every reference | [references/README.md](references/README.md) |

## Matrix v5

Use only public single-letter flags. Query `lawgiver schema -s`, `lawgiver schema -r`, and `lawgiver schema <command>` before invoking unfamiliar commands. Reject long and multi-character public flags.

Core test contract:

- `-n <index>` selects one exact corpus case or reproducer.
- `-n <index> -m` selects an exact case and mutes violation heads for mutation proof.
- `reproArgs` is the exact argument vector needed to reproduce a mismatch.
- A mismatch exits `1`; invalid setup or law-filter failures exit `2`.
- `notRun` is the explicit result for filtered or non-selected cases.

Core rollout contract:

- Baseline format v2 is the only supported format.
- Baselines key exact severity, so changing severity requires a separate baseline decision.
- Shadow severity captures findings in `.lawgiver/shadow.jsonl` and reports calibration data. Shadow never auto-promotes.
- `process_spawn` facts are static facts from source or hook parsing, not runtime evidence. Do not infer command execution, expansion, or exit status from them.
- Root `golden_paths.json` is a Gort-style registry convention. Native Lawgiver JSON parsing and `.dl` laws decide actual validity and enforcement.

## Workflow

1. Query live schema and relation contracts.
2. Load only the matching reference.
3. Author `.dl` laws and sibling `.test.toml` cases together.
4. Add exact positive lines and at least 15 diverse hard-negative corpus cases for heuristic rules.
5. Run `lawgiver test <path-or-dir>`, audit reproArgs and mutation mismatches, then run `lawgiver enforce -U -z`.
6. Capture shadow findings, review them, and decide promotion manually.
7. For checked-in debt, write baseline v2, run exact-severity enforcement, and gate CI with `lawgiver diff -r origin/main`.

## Verification Checklist

- Active laws show the intended `@severity`, `@decision`, and `@lang`.
- Test suites pass with exact lines and corpus thresholds.
- Shadow reports contain no unreviewed false positives.
- Baselines use v2 keying.
- Golden registries keep native guards authoritative.
- Hooks return the expected JSON contract and fail closed on setup errors.
