# Harvesting Existing Repo Lints, Scripts, and Tests into Lawgiver

Use this workflow when onboarding a repository (for example, auditing codebases like `soda` or `gort`) to turn scattered scripts, ad-hoc tests, and prose rules into deterministic `.dl` laws.

## Step 1: Inventory Every Existing Enforcement Surface

Scan the target repo across six sources before writing any law:

1. **Linter and formatter configs:** `.eslintrc*`, `biome.json`, `clippy.toml`, `ruff.toml`, `pyproject.toml`, `.editorconfig`.
2. **Custom check scripts:** `scripts/lint*`, `scripts/check*`, `tools/`, `Makefile`, `justfile`, `package.json` scripts.
3. **CI workflows:** `.github/workflows/*.yml`, `azure-pipelines.yml` (grep for `grep`, `rg`, `awk`, `python`, or `node` one-liners acting as makeshift guards).
4. **Architecture and guard tests:** tests that read source files off disk (`fs.readFileSync`, `include_str!`, `glob`, `walkdir`) to assert import boundaries, forbidden APIs, golden path invariants, or naming rules.
5. **Agent guidance and docs:** `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.github/copilot-instructions.md`, and PR review checklists. Extract every enforceable claim ("must use X", "route through Y", "avoid Z").
6. **Bug history and incident postmortems:** recent regressions where a deterministic structural check would have blocked the bug before review.

## Step 2: Classify Each Candidate

Assign every candidate to one bucket. Keep tools where they belong instead of forcing typechecking into Datalog.

| Bucket | Examples | Action |
|--------|----------|--------|
| **Deterministic structural law** | Forbidden imports, layer boundaries, circular deps, `unsafe` outside FFI, direct `Command::new` outside runner, dead exports, skill frontmatter, broken links, shell hook bans | Author `.dl` law + exact-line unit tests (`min_precision = 1.0`, `min_recall = 1.0`) |
| **Heuristic or noisy pattern law** | Secret detection, prose style/cliches, broad regex scans, naming heuristics, legacy API migration | Author `.dl` law + statistical corpus (`*.test.toml`) + `@severity shadow` or `lawgiver baseline` |
| **Native compiler or runtime test** | Type inference, borrow checking, business logic correctness, async race behavior | Leave in compiler, typechecker, or unit/integration tests |
| **Judgment or taste guidance** | Architectural clarity, decomposition taste, UX copy tone | Keep in prose under an advisory section (such as `## Guidelines`) |

## Step 3: Map to Live Fact Relations

Run `lawgiver schema -r` and map each codifiable rule to the narrowest neutral relation:

- Cross-module architecture -> `import`, `export_symbol`, `ref_symbol`, `call_edge`, `glob_match`
- Forbidden APIs and wrappers -> `call`, `call_arg`, `rust_unsafe`, `rust_const`, `attr`, `fn_in_test`
- Config and manifest invariants -> `json_key`, `json_value`, `repo_file`, `file_lines`
- Agent safety and workflow gates -> `shell_cmd`, `shell_arg`, `shell_io`, `shell_opaque`, `hook_target_dir`, `ancestor_has`, `session_edited`, `session_test_run`
- Skill and doc hygiene -> `md_frontmatter`, `md_link`, `md_code_span`, `md_section`, `md_paragraph`, `md_prose_line`

If a candidate needs syntax facts no relation emits yet, record the exact missing neutral fact (language + AST node) as an extractor enhancement rather than approximating it with brittle `text_line` regexes.

## Step 4: Prove Parity Before Retiring Legacy Checks

1. Harvest real failing examples and known carve-outs from the legacy script or test directly into `<stem>.test.toml`.
2. Run `lawgiver enforce -U -l <new-law>` across the full repository and compare findings 1-to-1 against the legacy checker.
3. Account for every discrepancy: fix missing carve-outs in the `.dl` rule or fix blind spots the legacy script missed.
4. Run `lawgiver doctor` to catch `W110` contradictions between repo docs and newly added hooks.
5. Retire the redundant ad-hoc script only after the Lawgiver law matches or exceeds its coverage in CI.
