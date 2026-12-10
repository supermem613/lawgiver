# Authoring Datalog (`.dl`) Laws

Discover live fact relations before drafting any rule:

```bash
lawgiver schema -r
```

## Directives

Place directives directly above the rules for each law. A file may contain multiple `@law` blocks; helper predicates declared inside a block are scoped to that law.

| Directive | Purpose |
|-----------|---------|
| `@law <namespace/name>` | Unique kebab-case ID (for example `arch/no-circular-imports`) |
| `@severity error\|warning\|info\|shadow` | Failure level; `shadow` logs to `.lawgiver/shadow.jsonl` without failing exit codes |
| `@decision deny\|ask\|warn\|allow` | Hook enforcement action (default `deny` for hook laws) |
| `@message "..."` | Short human- and agent-readable explanation |
| `@fix "..."` | Concrete action to resolve the violation |
| `@context "..."` | Recovery guidance injected back into the coding agent after a hook block or warn |
| `@lang <lang>` | Restricts evaluation to one language (`rust`, `typescript`, `javascript`, `python`, `go`, `csharp`, `markdown`, `json`, `hook`) |
| `@locked true` | Prevents project configs from disabling or weakening a user-level law |

## Violation Head Shapes

Emit violations with either 4 or 5 terms:

- `violation(File, Line, Col, Detail)` uses the law's `@message` and renders `Detail` as the diagnostic subject.
- `violation(File, Line, Col, Detail, CustomMsg)` overrides `@message` per match when dynamic context (such as a cycle path or line count) makes fixes faster.

## Built-In Predicates and Stratification

Available built-ins: `contains(S, Sub)`, `contains_ci(S, Sub)`, `starts_with(S, Prefix)`, `ends_with(S, Suffix)`, `matches(S, Regex)`, `glob_match(Path, Glob)`, `ancestor_has(Dir, Marker)`.

- **Regex syntax:** `matches/2` uses Rust `regex` syntax (no lookahead/lookbehind). Escape backslashes twice inside `.dl` double-quoted strings (`"\\\\bfoo\\\\b"`).
- **Stratified negation:** Prefix negative goals with `!pred(...)`. Bind every variable appearing inside a negated predicate or comparison (`<`, `>`, `!=`) in a positive body goal first. Keep recursion monotonic (positive cycles only; place negation on a lower stratum).
- **Multi-file graph rules:** Build recursive relations over `import(From, To)` or `call_edge(File, Caller, Callee, Line, Col)` for circular dependency checks, layer boundary rules, and dead-export detection.
- **Diff-scoped rules:** Join against `git_changed_file(File, Status)` or `git_changed_line(File, Line)` so strict rules check only lines touched in the active change. Lawgiver runs `git diff` only when an active law references those relations.

## Scope and Precision Patterns

- **Tag `@lang` whenever possible.** Scoping a Rust rule with `@lang rust` avoids scanning Markdown, JSON, and TypeScript files.
- **Prefer AST relations over raw text.** Use `call`, `import`, `rust_unsafe`, `md_prose_line`, `json_key`, or `shell_cmd` instead of `text_line` regexes so comments, string literals, and code fences stay noise-free.
- **Exclude test and boundary modules explicitly** using `glob_match(File, "**/*_test.rs")`, `fn_in_test`, or helper predicates like `allowed_boundary(File)` so exceptions remain transparent and auditable.
- **Deduplicate noisy lines.** When a rule joins on multiple sub-facts per line, project a clean helper relation `flagged(File, Line, Col, Detail)` before emitting `violation(...)`.
