---
name: lawgiver
description: Use when authoring Lawgiver Datalog (.dl) laws, harvesting existing repo lints or tests into Lawgiver rules, writing statistical precision and recall test suites (*.test.toml), wiring Copilot CLI, Claude Code, or Codex CLI hooks, linting SKILL.md or AGENTS.md files, or rolling out baselines and CI gates.
compatibility: Requires lawgiver CLI on PATH.
metadata:
  version: 0.2.0
---

# Lawgiver - Deterministic Policy Authoring, Testing, and Rollout

Lawgiver compiles declarative Datalog (`.dl`) laws over AST, Markdown, JSON, YAML, TOML, shell-AST, git-diff, and agent-hook facts into one deterministic enforcement engine.

## Route by Task

Pick the branch that matches the request and read its reference before editing `.dl` or `.test.toml` files.

| Need | Read |
|------|------|
| Overview of every reference branch | [references/README.md](references/README.md) |
| Author or refactor `.dl` laws for code, docs, JSON, or diffs | [references/author-laws.md](references/author-laws.md) |
| Audit an existing repo's lints, scripts, CI checks, tests, or guidance and codify them into laws | [references/harvest-repo-guards.md](references/harvest-repo-guards.md) |
| Design unit tests or statistical precision/recall corpora (`*.test.toml`) | [references/statistical-testing.md](references/statistical-testing.md) |
| Author or wire Copilot CLI, Claude Code, or Codex CLI hooks | [references/agent-hooks/README.md](references/agent-hooks/README.md) |
| Lint skill files and agent guidance instructions | [references/skill-linting.md](references/skill-linting.md) |
| Roll out via shadow mode, baselines, approvals, CI anti-weakening, or profiling | [references/rollout-and-ci.md](references/rollout-and-ci.md) |

## Core Workflow

Run this loop for every law change. Each step ends on a checkable exit state.

1. **Query live CLI contracts first.** Run `lawgiver schema -s` for commands and flags, `lawgiver schema -r` for the active fact relation catalog, and `lawgiver doctor` for workspace health. Rely on live `schema` output rather than memory.
   - *Done when:* exact relation names, arities, and single-letter flags for the task are verified from CLI output.
2. **Load the branch reference.** Open only the reference file(s) from the routing table above that match the active task.
   - *Done when:* the target relation set, test strategy (unit vs statistical corpus), and rollout tier are chosen.
3. **Write laws and sibling tests together (Red -> Green).** Author `.dl` rules with `@law`, `@severity`, `@message`, `@fix`, and `@lang` (when language-scoped). Add sibling `<stem>.test.toml` cases covering true positives, exact line numbers (`expect_lines`), hard-negative false-positive traps, and bypass attempts.
   - *Done when:* new test cases fail against an intentionally broken rule or unfixed fixture and pass against the authored `.dl` law.
4. **Verify accuracy and speed.** Run `lawgiver test <path-or-dir>` and inspect precision, recall, `fp`, and `fnCount`. Run `lawgiver enforce -U -z` on the target repo to check real-world findings and timing.
   - *Done when:* every suite passes its `min_precision` and `min_recall` thresholds, `lawgiver doctor` reports zero conflicts, and scan latency stays within budget.
5. **Choose the safe rollout tier.** Start noisy or legacy-repo laws in `@severity shadow` or snapshot existing debt with `lawgiver baseline -o .lawgiver/baseline.json`, then enforce new regressions with `lawgiver enforce -U -b .lawgiver/baseline.json` and CI `lawgiver diff -r origin/main`.
   - *Done when:* rollout mode matches the repo's existing debt and CI/hook integration is verified with a real invocation.

## Standing Rules

- **Matrix v5 flags:** Lawgiver uses single-letter short flags (such as `-f`, `-l`, `-U`, `-z`, `-b`, `-r`, `-a`). Run `lawgiver schema <cmd>` before invoking any subcommand you have not verified in this session.
- **Policy in `.dl`, facts in extractors:** Express every allowlist, path carve-out, and heuristic predicate in `.dl` rules rather than hardcoding policy into extractors or wrapper scripts.
- **Sibling tests only:** Place tests in `<stem>.test.toml` beside `<stem>.dl`; keep `.dl` files free of inline test blocks.
- **Host-neutral hook logic:** Match parsed shell AST relations (`shell_cmd`, `shell_arg`, `shell_io`, `shell_opaque`) and `hook_event`/`hook_tool_kind` so one hook law protects Copilot CLI, Claude Code, and Codex CLI identically.
- **Personal guardrails:** Mark user-owned global laws with `@locked true` so project configs can only tighten them.

## Verification Checklist

Confirm every applicable gate before reporting completion:

- `lawgiver laws` lists every new law with the intended `@severity`, `@decision`, and `@lang`.
- `lawgiver test <suite-or-dir>` passes with `failed: 0` and meets `min_precision` / `min_recall`.
- `lawgiver enforce -U -z` exits cleanly (or shows only expected baselined/shadowed findings) with acceptable extraction and solve milliseconds.
- `lawgiver doctor` reports `healthy: true` with zero `W110` guidance-vs-hook conflicts.
- For hook changes: `lawgiver hook -f <copilot|claude|codex>` tested with both an allow payload and a block payload returns the expected JSON contract.
