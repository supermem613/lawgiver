# Harvesting Existing Repo Lints, Scripts, and Tests into Lawgiver

Use this workflow when onboarding a repository to turn scattered scripts, ad-hoc tests, and prose rules into deterministic `.dl` laws.

## Step 1: Inventory Every Existing Enforcement Surface

Scan the target repo across six sources before writing any law:

1. **Linter and formatter configs:** `.eslintrc*`, `biome.json`, `clippy.toml`, `ruff.toml`, `pyproject.toml`, `.editorconfig`.
2. **Custom check scripts:** `scripts/lint*`, `scripts/check*`, `tools/`, `Makefile`, `justfile`, `package.json` scripts.
3. **CI workflows:** `.github/workflows/*.yml`, `azure-pipelines.yml` (grep for `grep`, `rg`, `awk`, `python`, or `node` one-liners acting as makeshift guards).
4. **Architecture and guard tests:** tests that read source files off disk (`fs.readFileSync`, `include_str!`, `glob`, `walkdir`) to assert import boundaries, forbidden APIs, golden path invariants, or naming rules.
5. **Agent guidance and docs:** `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.github/copilot-instructions.md`, and PR review checklists. Extract every enforceable claim ("must use X", "route through Y", "avoid Z").
6. **Bug history and incident postmortems:** recent regressions where a deterministic structural check would have blocked the bug before review.

## Step 2: Classify Each Candidate

Apply the Lint vs. Law rule first: **Lint checks how code uses a language or framework. Law checks whether the repository keeps a contract about how it is built, changed, or operated.** If a native lint rule covers the full requirement, keep it in lint.

| Bucket | Examples | Action |
|--------|----------|--------|
| **Built, Changed, or Operated `.dl` law (deterministic)** | Multi-artifact owner contracts (code + manifest + docs), cross-layer architecture boundaries tied to manifests/CI, pinning required CI linter commands and configs, banning inline suppressions, `unsafe` outside FFI, direct `Command::new` outside runner, skill frontmatter, broken doc links, pre-tool agent hook bans | Author `.dl` law + exact-line unit tests (`min_precision = 1.0`, `min_recall = 1.0`) |
| **Heuristic or noisy pattern `.dl` law** | Secret detection, prose style/cliches, broad regex scans, naming heuristics, legacy API migration | Author `.dl` law + statistical corpus (`*.test.toml`) + `@severity shadow` or `lawgiver baseline` |
| **Native linter, compiler, or runtime test** | Type casts and type inference, borrow checking, variable binding/scope resolution, control/data flow, nested JSX/expression checks, framework rules (React hooks, TanStack, Tailwind), autofixable code quality, single-language rules already covered in full by `oxlint`/`clippy`/`tsc`/`fallow`, unit/integration tests | Keep in the native tool; optionally add a Lawgiver law to verify protected CI runs that tool with the required config |
| **Build-artifact or runtime verification script** | Standalone scripts that inspect compiled bundles, execute platform tools, or assert runtime output (such as verifying packed artifacts contain no forbidden binaries) | Convert to a native test suite (`vitest`, `cargo test`, etc.) instead of keeping a standalone `.cjs`/`.mjs` script or forcing it into `.dl` |
| **Judgment or taste guidance** | Architectural clarity, decomposition taste, UX copy tone | Keep in prose under an advisory section (such as `## Guidelines`) |

## Step 3: Map to Live Fact Relations

Run `lawgiver schema -r` and map each codifiable rule to the narrowest neutral relation:

- Cross-module architecture, directory budgets, and cycles -> `import_resolved` (resolved TS/JS and Rust `crate::`/`super::`/`self::` module graph, including `tsconfig.json` aliases and dynamic imports), `import_cycle` (SCC cycle pairs), `dir_entry_count` (per-directory file and subdir budgets), `import`, `export_symbol`, `ref_symbol`, `call_edge`, `glob_match`
- Forbidden APIs, platform guards, single-owner wrappers, and test skips -> `call`, `def` (functions, arrow/function vars, class methods, and arrow/function class properties), `ts_call_arg` (8-arity literal/template/identifier call arguments), `rust_call_arg`, `rust_path_ref` (alias-expanded Rust paths with `IsBorrowed` and enclosing `#[cfg(...)]` guard), `rust_unsafe`, `rust_const`, `comment` (lexical line and nested block comments), `attr`, `ignored_test` (including computed `describe["skip"]` and aliased skips), `fn_in_test`
- Config, workflow, and manifest invariants -> `data_parse_error` (fail-closed malformed JSON/JSONC/YAML/TOML detection), `git_base_data_value` (base vs. working-tree anti-downgrade locks), `json_value` (JSON and JSONC comments/trailing commas), `yaml_value`, `data_value`, `suppression`, `git_changed_file`, `repo_file`, `file_lines`
- Agent safety and workflow gates -> `shell_cmd`, `shell_arg`, `shell_io`, `shell_opaque`, `hook_target_dir`, `ancestor_has`, `session_edited`, `session_test_run`
- Skill and doc hygiene -> `md_frontmatter`, `md_link`, `md_code_span`, `md_section`, `md_paragraph`, `md_prose_line`

If a candidate needs a fact no relation emits yet, do **not** approximate it with brittle `text_line` regexes and do **not** propose compiler semantics in Lawgiver. Record an extractor gap only when all criteria pass: proven gap in existing native/Lawgiver checks, concrete reuse, strictly policy-neutral, single-pass syntactic (no type checking, binding resolution, control flow, dataflow, or nested expression-tree walking), and fact count linear in examined syntax nodes. Otherwise, keep the rule in the native linter.

## Step 4: Apply Proven Contract Migration Patterns

Apply these four patterns when replacing custom ESLint/Oxlint plugins, Fallow boundaries, or Node guard scripts:

1. **Copy legacy ignore scope first:** Before parity checking, mirror the legacy tool's exact `ignorePatterns` (such as `scripts/`, `tests/`, `e2e/`, `*.test.*`, `*.stories.*`, and `test-helpers/`) into `.dl` carve-outs so single-owner production laws match real enforcement scope.
2. **Pair config laws with fail-closed parse and anti-downgrade laws:** Whenever a law checks `data_value` or `json_value` on a critical config (`.oxlintrc.json`, `package.json`, `quality-checks.json`), add a companion `data_parse_error/3` law so syntax errors cannot cause rules to pass vacuously. Add a `git_base_data_value/3` law for ratchet/anti-downgrade checks (see `examples/ci-guard.dl`).
3. **Move JS runner arrays into a JSON manifest:** If a guard script inspects a JS runner file (such as `scripts/quality-check.mjs`) to verify which checks run in CI, move the declarative check list into a JSON manifest (`scripts/quality-checks.json`). Check the manifest with `json_value`/`data_value` and add one thin law verifying the runner reads that manifest, instead of regex-parsing JS code.
4. **Account for `.lawgiver/` exclusion from `repo_file/1`:** Workspace scans omit `.lawgiver/` by design so laws are not linted as source files. In registry file-existence laws (such as checking `golden_paths.json`), exclude `!starts_with(RefPath, ".lawgiver/")` and rely on `lawgiver test` and `lawgiver doctor` to verify `.lawgiver/laws/*.dl`.

## Step 5: Prove Parity Before Retiring Legacy Checks

1. Harvest real failing examples and known carve-outs from the legacy script or test directly into `<stem>.test.toml`.
2. Run `lawgiver enforce -U -l <new-law> -z` across the full repository and compare findings 1-to-1 against the legacy checker. Check `slowestLaws` in `-z` output to verify latency stays low on large repos.
3. Account for every discrepancy: fix missing carve-outs in the `.dl` rule or fix blind spots the legacy script missed.
4. Wire package scripts with repeatable `-l <law-id>` flags (`lawgiver enforce -U -l <id1> -l <id2> -z`). Note that `lawgiver enforce` does not accept a `-L <file>` flag.
5. Run `lawgiver doctor` to catch `W110` contradictions between repo docs and newly added hooks.
6. Delete the superseded plugin, script, and its legacy test file only after the Lawgiver law matches or exceeds its coverage in CI, and update `golden_paths.json` and repo docs (`AGENTS.md`).
