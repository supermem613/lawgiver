# Markdown, Text, and JSON Guide

Lawgiver enforces policies on documentation, plain text, and structured JSON registries with two built-in extractors: `text-markdown` (domain `text`) and `json-manifest` (domain `data`).

## Extractor Summary

| Extractor | Domain | `@lang` tag | Extensions | Relations Emitted |
|---|---|---|---|---|
| `text-markdown` | `text` | `text` | `.md`, `.mdx`, `.txt`, `.rst` | `file`, `line_count`, `text_line` |
| `json-manifest` | `data` | `json` | `.json` | `file`, `line_count`, `json_value`, `json_parse_error` |

Neither extractor embeds hardcoded prose rules or schema policies. All style checks, banned-term checks, and JSON integrity checks are expressed in `.dl` laws.

## Text and Markdown Capabilities (`text-markdown`)

`text-markdown` emits `text_line(File, Line, Kind, Text)` for every non-empty line outside fenced code blocks:

- `Kind` is `"heading"` for Markdown headings (`# ...`) and `"prose"` for regular text lines.
- Lines inside triple-backtick or tilde code fences are omitted so code samples never trigger prose rules.
- Inline backtick code spans (such as `` `foo(bar)` ``) are stripped from `Text` before emission so code tokens do not trigger punctuation or cliche checks.

### Example prose law: ban em-dashes and placeholders in docs

```prolog
@law docs/no-em-dash-in-prose
@severity error
@message "Do not use em-dashes in documentation prose."
@fix "Replace the em-dash with a period, comma, colon, or spaced hyphen."
@lang text

violation(File, Line, 1, "em-dash") :-
    text_line(File, Line, _, Text),
    matches(Text, "\\x{2014}").
```

## JSON Manifest Capabilities (`json-manifest`)

`json-manifest` parses every `.json` file recursively and emits two relations:

- `json_value(File, KeyPath, Value)`: Flattens nested objects and arrays using dotted key paths and `[]` array markers (for example `paths[].owner_files[]`, `scripts.build`, `dependencies.react`). Values are stringified primitives.
- `json_parse_error(File, Error)`: Emitted whenever a `.json` file contains invalid JSON syntax so a broken manifest fails closed.

Because the engine also emits `repo_file(RelPath)` for every live file in the workspace, laws can join `json_value` with `!repo_file(...)` to lock registries (such as `golden_paths.json`, plugin catalogs, or package manifests) against dead paths.

### Example JSON law: fail if any path in `golden_paths.json` is missing from disk

```prolog
@law registry/no-missing-files
@severity error
@message "Registry references a file path that does not exist in the repository."
@fix "Update golden_paths.json to match the current file path."
@lang json

violation(File, 1, 1, Target) :-
    json_value(File, KeyPath, Target),
    ends_with(File, "golden_paths.json"),
    contains(KeyPath, "files[]"),
    !repo_file(Target).
```

## Testing Prose and JSON Laws

`@lang text` laws default to `docs/case.md` and `@lang json` laws default to `data/case.json`. Set top-level `file` when all cases in a suite target one named path, and add `min_precision` / `min_recall` for false-positive boundary suites:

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

- [`examples/docs.dl`](../../examples/docs.dl) ([tests](../../examples/docs.test.toml)): `docs/no-emoji-in-copy`, `docs/no-marketing-cliches`, `docs/no-em-dash-in-prose`, `docs/no-semicolon-in-prose`, `docs/no-placeholder-markers`
- [`examples/testing.dl`](../../examples/testing.dl) ([tests](../../examples/testing.test.toml)): `testing/golden-registry-valid-json`, `testing/golden-registry-no-missing-files`, `testing/golden-registry-self-guarded`
- [`.lawgiver/laws/text.dl`](../../.lawgiver/laws/text.dl) ([tests](../../.lawgiver/tests/text.test.toml)): Active documentation laws checked on this repository
