# Changelog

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
