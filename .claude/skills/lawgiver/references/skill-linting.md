# Linting `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, and Copilot Instructions

Lawgiver extracts full Markdown structure so guidance files are verified deterministically instead of rotting silently.

## Available Markdown and Repo Relations

Query `lawgiver schema -r` for exact arities. The primary guidance-linting relations are:

- `text_frontmatter(File, Line, Key, Value)` and `text_frontmatter_error(File, Line, Error)` for YAML frontmatter validation.
- `text_link(File, Line, Label, Target, ResolvedPath)` for relative Markdown links and `@path` include directives.
- `text_code_span(File, Line, Text)` and `text_fence(File, Line, Indent, Lang, Content)` for inline paths, commands, and fence indentation.
- `text_section(File, Line, Heading)` and `text_paragraph(File, Line, Hash, Text)` for section scoping and cross-file duplicate detection.
- `text_line(File, Line, "prose", Text)` for prose-only checks that ignore code fences and inline backticks.
- `repo_file(Path)` and `glob_match(Path, Glob)` for verifying referenced paths and frontmatter globs against live files.

## High-Value Guidance Laws to Adopt

1. **Frontmatter validity and naming:** Require valid YAML (`text_frontmatter_error`), required `name` and `description` on `**/SKILL.md`, and kebab-case `name` matching the parent directory (`skills/<name>/SKILL.md`).
2. **Zero dead references:** Check every relative `text_link` target and backticked repo path (`src/...`, `crates/...`, `docs/...`, `scripts/...`) against `repo_file`. Verify every `globs`/`paths`/`applyTo` frontmatter pattern matches at least one `repo_file` via `glob_match`.
3. **Zero stale package scripts or lockfile contradictions:** Join backticked `npm run <script>` / `pnpm run <script>` commands against `data_value("package.json", "scripts.<script>", _)` and check package-manager mentions against actual lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`).
4. **Zero duplicate guidance paragraphs:** Join `text_paragraph(FileA, LineA, Hash, Text)` and `text_paragraph(FileB, LineB, Hash, _)` where `FileA != FileB` and `matches(Text, ".{40}")` to force single-source-of-truth linking.
5. **Enforceable claims backed by laws:** Flag strong normative wording (`must`, `never`, `always`, `do not`) outside advisory headings (`Advice`, `Notes`, `Preferences`, `Style`, `Guidelines`) so checkable rules migrate into `.dl` laws.

## Guidance-vs-Hook Contradiction Check (`W110`)

Run `lawgiver doctor` after editing guidance files or hook laws. `doctor` scans `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, and `.github/copilot-instructions.md` for backticked commands that an active hook law would `deny` and emits warning `W110` with file, line, command, and blocking law ID. Resolve every `W110` by updating the stale instruction or scoping the hook law's carve-out.
