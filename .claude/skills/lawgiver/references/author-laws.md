# Authoring Datalog Laws

Discover live fact relations and exact command switches before drafting rules:

```powershell
lawgiver schema -r
lawgiver schema enforce
```

## Matrix v5 CLI

Every public flag uses one hyphen and one ASCII letter, for example `-l`, `-n`, `-m`, `-U`, `-z`, `-b`, `-r`, and `-f`. Long flags and multi-character flags are invalid.

Use `lawgiver test -n <index>` for exact case selection, `lawgiver test -n <index> -m` for exact mutation proof, and `lawgiver test -l <law-id>` for law filtering. For `lawgiver enforce`, pass repeatable `-l <law-id>` flags to run a subset of laws; there is no `-L <file>` flag.

Mismatch output must include `reproArgs`, the exact argument vector for reproducing it. A mismatch is exit `1`. Invalid setup or law-filter failure is exit `2`, and a filtered case is `notRun`.

## Key Contract Relations

Query `lawgiver schema -r` for exact arities. High-leverage contract relations include:

- `import_resolved(FromFile, ToFile)` and `import_cycle(FileA, FileB)`: resolved TS/JS and Rust module edges (supporting `tsconfig.json` path aliases, relative and dynamic TS/JS imports, and Rust `crate::`/`super::`/`self::` module paths while excluding bare external packages and inline Rust `#[cfg(test)]` imports from runtime cycles) and SCC cycle pairs.
- `dir_entry_count(Dir, Lang, DirectFiles, DirectSubdirs, TotalEntries)`: per-directory counts of direct source files and non-empty immediate subdirectories for each language. Omit `@lang` on laws that emit `violation(Dir, ...)` because `Dir` is a directory path rather than a file path and `Lang` is matched directly in the relation.
- `path_ref(File, Line, Col, Path, Context, IsBorrowed, CfgGuard)`: alias-expanded Rust path references (`use`, `fn_param`, `type`, `expr_path`) with borrow state (`&T`) and normalized enclosing `#[cfg(...)]` guard stack.
- `call_arg(File, Line, Col, Callee, ArgIndex, ArgKind, ArgText, InTest)`: syntactic call arguments in Rust and TS/JS for single-owner state-file and API contracts.
- `def(File, Line, Col, Name)`: top-level functions, arrow/function variables, class methods, and arrow/function class properties.
- `ignored_test(File, Line, Col, Kind)`: skipped tests, including computed (`describe["skip"]`) and aliased (`const s = it.skip`) forms.
- `data_parse_error(File, Line, Error)`: fail-closed parse errors on malformed JSON, JSONC, YAML, or TOML files. `.json` and `.jsonc` files accept JSONC comments and trailing commas.
- `git_base_data_value(File, KeyPath, BaseValue)`: flattened data values from the git base ref for anti-downgrade config locks (see `examples/ci-guard.dl`).

Note: workspace scanning excludes `.lawgiver/` from `repo_file/1` by default so laws are not linted as source files. Guard `!starts_with(RefPath, ".lawgiver/")` in registry path-existence laws.

## Directives

| Directive | Purpose |
|-----------|---------|
| `@law <namespace/name>` | Stable law ID |
| `@severity error\|warning\|info\|shadow` | Severity and enforcement behavior |
| `@decision deny\|ask\|warn\|allow` | Hook decision override |
| `@message "..."` | Default diagnostic |
| `@fix "..."` | Resolution guidance |
| `@context "..."` | Hook recovery guidance |
| `@lang <tag>` | One supported language tag, or `any`. Unknown tags fail at load time. |
| `@file "<glob>" [nocase]` | Whole basename, or whole repository-relative path if the pattern contains `/`. Repeat for OR. `nocase` ignores ASCII case. |
| `@locked true` | Personal guard cannot be weakened |

## Static Process Facts

`process_spawn` facts report static source or payload evidence. They do not prove runtime execution, arguments after expansion, shell outcome, or process exit status.

Use hook shell facts and source call facts together only when the law can state that limitation explicitly. A dynamic binary, opaque shell pipe, or expanded argument may be absent or unresolved. Treat `process_spawn` as an evidence fact, not a runtime trace.

## Baselines

Baseline v2 is the only supported format. It records exact severity keying; changing severity is not the same key. Create and enforce with:

```powershell
lawgiver baseline -o .lawgiver/baseline.json
lawgiver enforce -U -b .lawgiver/baseline.json
```

Do not describe or support older baseline formats.

## Golden Registries

Root `golden_paths.json` may use `paths` and `guard_paths` arrays. Keep native `.dl` laws and extractors authoritative. The registry is an orchestration aid and may not replace validation or enforcement.

Register files that native guards cannot or should not infer. When adding a golden registry entry, ensure the native law can prove or audit the file and add a regression case.

## Precision and Performance

- Prefer AST and structured data relations over raw text.
- Pair config-value laws with a `data_parse_error/3` law so malformed configs fail closed.
- Combine `@lang text` with `@file "*.md" nocase` for Markdown only. Both apply to the reported file. Keep filters on supporting files in the clause body.
- For names without an extractor, use `@file "Makefile"` with `repo_file(File)` and omit `@lang`.
- Put selective file filters (`File == "..."` or `matches(File, ...)`) before wide joins (`import_resolved`, `data_value`) and check `slowestLaws` via `lawgiver enforce -U -z`.
- Copy legacy linter ignore scope (`scripts/`, `tests/`, `e2e/`, `*.test.*`, `*.stories.*`) into `.dl` carve-outs explicitly.
- Put exact `expect_lines` in sibling tests.
- Heuristic laws require 15 or more diverse hard negatives.
- Shadow findings require manual review. There is no auto-promotion.
