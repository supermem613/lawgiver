# Lawgiver Skill References

Read only the reference matching the active branch.

| Branch | Reference | Focus |
|--------|-----------|-------|
| Law authoring | [author-laws.md](author-laws.md) | Directives, Datalog patterns, stratification, negation, recursion, path scoping, and `violation/4` vs `violation/5` |
| Repo harvesting | [harvest-repo-guards.md](harvest-repo-guards.md) | Mining existing repo lints, scripts, CI checks, tests, and docs (such as `soda` and `gort` style audits) into `.dl` laws |
| Statistical & unit testing | [statistical-testing.md](statistical-testing.md) | Deciding unit vs corpus tests, sampling real repo TP/FP sets, `expect_lines`, precision/recall thresholds, and calibration loops |
| Agent hooks | [agent-hooks/README.md](agent-hooks/README.md) | Bypass-resistant hook laws, stateful session `Stop` gates, and wiring Copilot CLI, Claude Code, and Codex CLI |
| Skill & guidance linting | [skill-linting.md](skill-linting.md) | Enforcing `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, and Copilot instruction invariants plus `W110` contradiction checks |
| Rollout & CI gates | [rollout-and-ci.md](rollout-and-ci.md) | Shadow mode, baseline ratcheting, time-boxed approvals, CI anti-weakening (`lawgiver diff`), and `-z` profiling |
