# Markdown, Skills, Text, and JSON Guide

Lawgiver enforces policies on documentation, agent skill/guidance Markdown (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`), plain text, and structured JSON registries with two built-in extractors: `text-markdown` (domain `text`) and `json-manifest` (domain `data`).

## Extractor Summary

| Extractor | Domain | `@lang` tag | Extensions | Relations Emitted |
|---|---|---|---|---|
| `text-markdown` | `text` | `text` | `.md`, `.mdx`, `.txt`, `.rst` | `file`, `line_count`, `text_line`, `md_frontmatter`, `md_frontmatter_error`, `md_link`, `md_code_span`, `md_code_fence`, `md_section`, `md_paragraph` |
| `json-manifest` | `data` | `json` | `.json` | `file`, `line_count`, `json_value`, `json_parse_error` |

Neither extractor embeds hardcoded prose rules, skill schemas, or JSON policies. All style checks, skill linting rules, and JSON integrity checks are expressed in `.dl` laws.

## Text, Markdown, and Skill Capabilities (`text-markdown`)

`text-markdown` emits both flat line facts and structured Markdown facts:

- `text_line(File, Line, Kind, Text)`: Non-empty lines outside fenced code blocks (`Kind` is `"heading"` or `"prose"`, inline backtick code spans stripped).
- `md_frontmatter(File, Key, Value, Line)` and `md_frontmatter_error(File, Line, Error)`: Leading YAML frontmatter scalars and list items, plus unclosed or malformed frontmatter diagnostics.
- `md_link(File, Line, Kind, Text, Target)`: Markdown links (`Kind` is `"link"` or `"image"`). Join relative targets with `!repo_file(...)` to catch dead links.
- `md_code_span(File, Line, Text)` and `md_code_fence(File, StartLine, EndLine, Lang, Content)`: Inline code spans and fenced code blocks so laws can inspect shell examples or forbidden commands inside skills without polluting prose checks.
- `md_section(File, Level, Heading, StartLine, EndLine)` and `md_paragraph(File, Line, CharLen)`: Section spans and paragraph byte/char lengths for context-budget rules on `SKILL.md`, `CLAUDE.md`, and `AGENTS.md`.
- Combine `md_*` relations with `glob_match(File, "**/SKILL.md")` to scope laws cleanly. Run `lawgiver doctor` to catch `W110` contradictions where guidance docs recommend a command blocked by an active hook law.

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

- [`examples/skills.dl`](../../examples/skills.dl) ([tests](../../examples/skills.test.toml)): 11 starter laws and 24 test cases covering `SKILL.md` frontmatter, name/description budgets, broken relative links, absolute paths, unfilled templates, unsafe shell fences, and `CLAUDE.md`/`AGENTS.md` size limits
- [`examples/docs.dl`](../../examples/docs.dl) ([tests](../../examples/docs.test.toml)): `docs/no-emoji-in-copy`, `docs/no-marketing-cliches`, `docs/no-em-dash-in-prose`, `docs/no-semicolon-in-prose`, `docs/no-placeholder-markers`
- [`examples/testing.dl`](../../examples/testing.dl) ([tests](../../examples/testing.test.toml)): `testing/golden-registry-valid-json`, `testing/golden-registry-no-missing-files`, `testing/golden-registry-self-guarded`
- [`.lawgiver/laws/text.dl`](../../.lawgiver/laws/text.dl) ([tests](../../.lawgiver/tests/text.test.toml)): Active documentation laws checked on this repository
