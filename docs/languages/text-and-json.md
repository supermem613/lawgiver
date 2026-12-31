# Markdown, Skills, Text, JSON, YAML, and TOML Guide

Lawgiver enforces policies on documentation, agent skill/guidance Markdown (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`), plain text, and structured JSON, YAML, and TOML files with four built-in extractors: `text-markdown` (domain `text`), `json-manifest`, `yaml-manifest`, and `toml-manifest` (domain `data`).

## Extractor Summary

| Extractor | Domain | `@lang` tag | Extensions | Relations Emitted |
|---|---|---|---|---|
| `text-markdown` | `text` | `text` | `.md`, `.mdx`, `.txt`, `.rst` | `file`, `line_count`, `text_line`, `text_frontmatter`, `text_frontmatter_error`, `text_link`, `text_code_span`, `text_fence`, `text_section`, `text_paragraph` |
| `json-manifest` | `data` | `json` | `.json`, `.jsonc` | `file`, `line_count`, `data_value`, `data_doc`, `data_field`, `data_array_item`, `data_scalar`, `data_parse_error` |
| `yaml-manifest` | `data` | `yaml` | `.yml`, `.yaml` | `file`, `line_count`, `data_value`, `data_doc`, `data_field`, `data_array_item`, `data_scalar`, `data_parse_error`, `anchor_decl` |
| `toml-manifest` | `data` | `toml` | `.toml` | `file`, `line_count`, `data_value`, `data_doc`, `data_field`, `data_array_item`, `data_scalar`, `data_parse_error` |

None of these extractors embed hardcoded prose rules, skill schemas, or manifest policies. All style checks, skill linting rules, CI guards, and manifest integrity checks are expressed in `.dl` laws.

## Text, Markdown, and Skill Capabilities (`text-markdown`)

`text-markdown` emits both flat line facts and structured Markdown facts:

- `text_line(File, Line, Kind, Text)`: Non-empty lines outside fenced code blocks (`Kind` is `"heading"` or `"prose"`, inline backtick code spans stripped).
- `text_frontmatter(File, Line, Key, Value)` and `text_frontmatter_error(File, Line, Error)`: Leading YAML frontmatter scalars and list items, plus unclosed or malformed frontmatter diagnostics.
- `text_link(File, Line, Label, Target, ResolvedPath)`: Local links and `@path` includes. Use `!repo_file(ResolvedPath)` to catch dead links.
- `text_code_span(File, Line, Text)` and `text_fence(File, Line, Indent, Lang, Content)`: Inline code spans and fenced code blocks.
- `text_section(File, Line, Heading)` and `text_paragraph(File, Line, Hash, Text)`: Active headings and normalized paragraphs.
- Use `@lang text` and `@file "SKILL.md"` for skill files at any depth. Run `lawgiver doctor` to catch `W110` contradictions where guidance docs recommend a command blocked by an active hook law.

### Example prose law: check only Markdown

`@file "*.md" nocase` includes `.md` and `.MD` but excludes `.mdx`, `.txt`, and `.rst`. Omit it to check all text formats. See [file selectors](../LAW-AUTHORING.md#select-files-without-a-regular-expression) for exact names and paths.

```prolog
@law docs/no-em-dash-in-prose
@severity error
@message "Do not use em-dashes in documentation prose."
@fix "Replace the em-dash with a period, comma, colon, or spaced hyphen."
@lang text
@file "*.md" nocase

violation(File, Line, 1, "em-dash") :-
    text_line(File, Line, _, Text),
    matches(Text, "\\x{2014}").
```

## Structured Data Capabilities (`json-manifest`, `yaml-manifest`, `toml-manifest`)

All three structured-data extractors share indexed tree and flattened value relations:

- `data_doc(File, Line, DocIndex, RootPath, Kind)`: Document roots (`$` for doc 0, `doc[N]` for subsequent multi-doc YAML documents).
- `data_field(File, Line, ObjPath, Key, ChildPath, Kind)`: Object/table key-value entries with exact 1-based key line numbers and indexed paths (for example `paths[0]` -> `owner_files` -> `paths[0].owner_files`).
- `data_array_item(File, Line, ArrayPath, Index, ItemPath, Kind)`: Indexed array/sequence elements (`paths[0]`, `jobs.ci.steps[2]`), enabling per-entry sibling joins across fields of the same element.
- `data_scalar(File, Line, NodePath, Value, Type)`: Typed leaf scalars (`string`, `int`, `float`, `bool`, `null`, `datetime`) with exact 1-based line numbers.
- `data_value(File, KeyPath, Value)`: Flattened wildcard key paths (`paths[].owner_files[]`, `jobs.ci.steps[].run`, `dependencies.serde.version`). JSON retains number spelling and distinct values for duplicate keys. Use `data_scalar` for nulls.
- `data_parse_error(File, Line, Error)`: Emitted when a manifest fails to parse so broken configs fail closed.
- `anchor_decl(File, Line, NodePath, Name)`: YAML anchor definitions (`&base`). `yaml-manifest` also expands aliases (`*base`) and YAML merge keys (`<<: *base` and `<<: [*a, *b]`) with explicit key override precedence and multi-document stream support.

Because the engine also emits `repo_file(RelPath)` and `git_changed_file(File, Status)` (supporting `-r <git-ref>` and `-G <csv>`), laws can join structured data paths against live workspace files and PR diffs to enforce registry integrity, drift locks, CI anti-bypass guards, and `Cargo.toml`/`pyproject.toml` dependency policies.

### Example indexed-data law: verify `drift_watch_files` is a subset of `owner_files` per entry

```prolog
@law registry/drift-watch-subset-of-owners
@severity error
@message "Every drift_watch_files entry must also appear in the same item's owner_files."
@fix "Add the watched file to owner_files on the same registry entry."

owner_entry(File, EntryPath, Target) :-
    data_array_item(File, _, "paths", _, EntryPath, "object"),
    data_field(File, _, EntryPath, "owner_files", OwnersPath, "array"),
    data_array_item(File, _, OwnersPath, _, ItemPath, _),
    data_scalar(File, _, ItemPath, Target, "string").

violation(File, Line, 1, Target) :-
    data_array_item(File, _, "paths", _, EntryPath, "object"),
    data_field(File, _, EntryPath, "drift_watch_files", WatchPath, "array"),
    data_array_item(File, Line, WatchPath, _, ItemPath, _),
    data_scalar(File, _, ItemPath, Target, "string"),
    !owner_entry(File, EntryPath, Target).
```

## Testing Prose and Structured Data Laws

For a scoped law, set a matching `file` for a positive case. Repeat the same input with a nonmatching `file` and expect a pass. The test runner does not invent a path that matches `@file`.

`@lang text` defaults to `docs/case.md`, `@lang json` to `data/case.json`, `@lang yaml` to `data/case.yml`, and `@lang toml` to `data/case.toml`. Cases can also declare `changed_files = ["M:src/app.rs"]` and `[case.changed_lines]` to unit-test git diff drift-lock laws without running git. Set top-level `file` when all cases in a suite target one named path, and add `min_precision` / `min_recall` for false-positive boundary suites:

```toml
law = "docs/no-em-dash-in-prose"
file = "docs/guide.md"
min_precision = 1.0
min_recall = 1.0

[[case]]
name = "flags em-dash in prose and ignores inline code and fences"
code = """
Fast and deterministic.
Fast \u2014 and deterministic.
Inline `\u2014` stays clean.
"""
expect_lines = [2]
```

## Relevant Starter Examples

- [`examples/yaml-ci.dl`](../../examples/yaml-ci.dl) ([tests](../../examples/yaml-ci.test.toml)): 7 laws and 12 test cases covering GitHub Actions anti-bypass (`continue-on-error: true`, `|| true`/`set +e`, unpinned actions, required test steps), multi-doc Kubernetes YAML hardening with anchor/merge-key resolution, and YAML parse errors
- [`examples/toml-manifest.dl`](../../examples/toml-manifest.dl) ([tests](../../examples/toml-manifest.test.toml)): 6 laws and 10 test cases covering `Cargo.toml` wildcard dependencies, unpinned git dependencies, `[package]` edition/license checks, `[[bin]]` path existence, `pyproject.toml` dependency bounds, and TOML parse errors
- [`examples/data-registry.dl`](../../examples/data-registry.dl) ([tests](../../examples/data-registry.test.toml)): 5 laws and 9 test cases enforcing cross-format JSON/YAML/TOML golden-path registry integrity, indexed sibling joins, `concat(...)` spec checks, and PR drift locks via `changed_files`
- [`examples/skills.dl`](../../examples/skills.dl) ([tests](../../examples/skills.test.toml)): 11 starter laws and 24 test cases covering `SKILL.md` frontmatter, name/description budgets, broken relative links, absolute paths, unfilled templates, unsafe shell fences, and `CLAUDE.md`/`AGENTS.md` size limits
- [`examples/docs.dl`](../../examples/docs.dl) ([tests](../../examples/docs.test.toml)): `docs/no-emoji-in-copy`, `docs/no-marketing-cliches`, `docs/no-em-dash-in-prose`, `docs/no-semicolon-in-prose`, `docs/no-placeholder-markers`
- [`examples/testing.dl`](../../examples/testing.dl) ([tests](../../examples/testing.test.toml)): `testing/golden-registry-valid-json`, `testing/golden-registry-no-missing-files`, `testing/golden-registry-self-guarded`
- [`.lawgiver/laws/text.dl`](../../.lawgiver/laws/text.dl) ([tests](../../.lawgiver/tests/text.test.toml)): Active documentation laws checked on this repository
