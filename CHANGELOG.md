# Changelog

## 0.7.0

Breaking:

- Native Rust extractors implement `Extractor::extract(&self, input, facts: &mut FactSink) -> Result<(), CoreError>`. Push each fact with `facts.push(relation, || row)` instead of returning a `Vec<RawFact>`. To get every fact of a file, pass `FactSink::all()` and call `into_facts()`. External process extractors do not change.
- `LawDemand` has a new field, `callee_filter`. Set it to `None` to load every call.
- `emit_data_parse_error` and `emit_data_documents` in `lawgiver_extract::data_common` are no longer public.

Changed:

- Uncached `lawgiver enforce` is faster. Built-in extractors build only the facts that active laws need, and skip the parse when no law needs a fact from it. On Windows, a repository with 435 Rust files runs about 30% faster than with 0.6.1, and one with 2,000 TypeScript files takes about half the time. Findings are unchanged.
- `lawgiver enforce -r <git-ref>` and `-G <csv>` load git facts only when an active law reads them. Without such a law, a run with `-r` checks the ref and can use the saved result. A wrong ref is still an error.
- A law that reads no facts no longer makes `lawgiver enforce` load every fact. `lawgiver doctor` warns about such laws, because their result never changes. The warning does not change the exit code.
- `lawgiver enforce` loads only the `call` facts whose `Callee` an active law can match. A law that uses `call` without a condition on `Callee` in the same clause still gets every call. The fact count in the output can be lower.
- An invalid `matches` pattern in a law is now always an error. Before, `lawgiver enforce` passed silently if the workspace had no fact that reached the pattern.

## 0.6.1

Changed:

- Uncached `lawgiver enforce` is faster on Rust repositories. On Windows, a 370-file repository went from 784 ms to 436 ms. Cached runs are unchanged.
- On Windows, the CLI uses the mimalloc allocator. The libraries do not depend on it.

## 0.6.0

Added:

- Run repository laws in Cargo integration tests with `lawgiver::enforce_workspace()` or `lawgiver::enforce_at(path)`. Select language extractors with Cargo features. The CLI retains all extractors.
- The Release workflow publishes the libraries to crates.io by default after the approved binary release. Clear `publish_crates` to release only the binaries.

## 0.5.1

Fixed:

- Hooks store session history and shadow logs in `~/.lawgiver/state/<worktree-hash>/` even when the checkout contains `.lawgiver/`. Concurrent sessions keep their updates. Existing checkout logs are not imported, modified, or deleted.

## 0.5.0

Added:

- Configurable `[laws."<id>"]` overrides for `decision`, `message`, `fix`, `context`, and `[laws."<id>".params]` injected as `law_param(LawId, Key, Value)` facts (with tighten-only enforcement for repositories on `@locked true` user laws).
- Segment-scoped `shell_target_dir(ToolName, SegmentIdx, Dir)` relation tracking `cd`, `pushd`, `Set-Location`, `-C <dir>`, and structured `atrium-run` / `{tool, args, cwd}` invocations into `shell_cmd` and `shell_arg`.
- Recursive JSON argument flattening for `hook_arg(ToolName, Key, Value)` and bounded (256 KiB) `{ "file": "<path>" }` argument inspection with `shell_opaque("file_arg_truncated")` fail-closed signaling.
- Multi-finding hook aggregation combining all concurrent `deny`, `ask`, and `warn` findings with `{symbol}`, `{file}`, and `{law_id}` template interpolation.
- User-home runtime state under `~/.lawgiver/state/<repo-hash>/` so unmanaged repositories never receive `.lawgiver/` files, plus global scoped approvals via `lawgiver approve -g`.
- Dynamic per-call workspace resolution and stat-validated hot-reload caching in `lawgiver hook -S` stream mode.
- Global hook installation (`lawgiver hook-install -g` and `-j`) with embedded Copilot CLI SDK extension files and `onPostToolUse` / `onSessionStart` lifecycle wiring.
- Opt-in JSONL hook audit logging via `[hooks] audit_log = true` in `lawgiver.toml`.

Fixed:

- `copilot-lawgiver-bridge.mjs` now preserves `additionalContext` on `permissionDecision: "allow"` responses (for `@decision warn` and scoped approval notices).
- `load_workspace_laws` skips loading repo `.lawgiver` when `repo_root` is `$HOME` so user laws are never double-loaded as unlocked repository laws.

## 0.4.2

Fixed:

- On Windows GitHub Actions runners, `action.yml` falls back from `unzip` to PowerShell (`System.IO.Compression.FileSystem` via `pwsh`, `powershell.exe`, or `powershell` with `cygpath -w`) and then to `7z`.

## 0.4.0

Added:

- JSONC support in `json-manifest` (`.jsonc` files, `//` and `/* */` comments, and trailing commas with exact line preservation and fail-closed errors on unterminated comments or invalid syntax).
- `git_base_data_value(File, KeyPath, Value)` workspace relation exposing base-ref structured data leaves for changed JSON, JSONC, YAML, and TOML files, plus `[case.base_files]` in `*.test.toml`.
- `import_resolved(FromFile, TargetFile)` workspace relation resolving relative imports, TypeScript ESM `.js`-to-`.ts` specifiers, static-literal dynamic `import("...")`, `tsconfig.json` `compilerOptions.paths` / `baseUrl` aliases, and Rust `crate::`/`super::`/`self::` module paths, plus `import_type(File, Spec)` excluding erased TypeScript type-only imports and inline Rust `#[cfg(test)]` imports from runtime `import_cycle`.
- `dir_entry_count(Dir, Lang, DirectFiles, DirectSubdirs, TotalEntries)` workspace relation counting direct files and non-empty immediate subdirectories per language.
- `rust_path_ref(File, Line, Col, Path, Context, IsBorrowed, CfgGuard)` neutral Rust path-reference relation with alias expansion, borrow state, and enclosing `#[cfg(...)]` guard stack.
- Single-pass lexical Rust `comment(File, Line, Col, Text)` scanner skipping string, raw string, and char literals while capturing trailing line comments and nested `/* ... */` block comments.
- `ts_call_arg(File, Line, Col, Callee, ArgIndex, ArgKind, ArgText, InTest)` single-pass syntactic call-argument relation for TypeScript and JavaScript.
- Fail-closed CI and config guard starter pack (`examples/ci-guard.dl` and `examples/ci-guard.test.toml`).
- Lint vs. Law boundary documentation in `README.md`, `SKILL.md`, and `law-harvester`.
- Iterator-callback loop call tracking (`forEach`, `map`, `flatMap`, `filter`, `reduce`, `some`, `every`, `find`) and expanded `examples/performance.dl` laws.

Changed:

- Removed `core/max-file-lines` in favor of structural code-health laws.

Performance:

- Added stat- and git-index-validated workspace snapshot cache (v4), column-typed tagless binary encoding, parallel chunk decoding, Rayon directory walking, static per-relation column-0 file-filter pushdown, compact flat relations (arity 1-8), sorted col-0 run skipping, greedy selectivity join ordering, indexed negation, and literal fast-path matching for `matches()`.

## 0.3.0

Breaking:

- Baseline v2 is the only supported baseline format. Baseline keys include exact severity.

Added:

- Matrix v5 single-letter CLI flags.
- Exact test case selection with `-n`, mutation selection with `-m`, and `reproArgs` mismatch reproduction.
- Shadow reports and `.lawgiver/shadow.jsonl` capture without automatic promotion.
- Root `golden_paths.json` routing with native guards authoritative.
- Release dispatch requires `approved_sha`, `tag`, and `expected_checksums`; publication checks immutable SHA and exact checksums.
