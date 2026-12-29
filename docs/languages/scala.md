# Scala Guide

Lawgiver inspects Scala source and script files with the built-in `scala-ts` Tree-sitter extractor covering `.scala` and `.sc`.

## Extractor Summary

| Property | Value |
|---|---|
| Extractor | `scala-ts` |
| Domain | `code` |
| `@lang` tag | `scala` |
| Extensions | `.scala`, `.sc` |
| Cross-language gaps (`missingIn`) | `import_type`, `await_in_loop`, `call_arg` |
| Language-specific relations | None (uses cross-language code relations) |

## Supported Capabilities

### Cross-Language Code Relations

- **Definitions and exports**: `def`, `export` (non-`private` symbols), and `fn_meta` (visibility, parameter count, body line span).
- **Calls and reachability**: `call`, `method_call`, and `call_edge`.
- **Imports**: `import` and `import_symbol` (`*` for wildcard `._` or `.*` imports).
- **Loops**: `loop_stmt` (all loop forms with nesting depth) and `loop_call`.
- **Attributes and literals**: `attr` (`@deprecated`, `@nowarn`), `comment`, and `string_lit`.
- **Normalized test and hygiene facts**:
  - `test_fn`: ScalaTest and MUnit `test("...")` registrations and `@Test` methods.
  - `ignored_test`: `ignore("...")` calls and `@Ignore` annotations.
  - `suppression`: `@nowarn` and `@SuppressWarnings` annotations.

### Known Coverage Gaps (`missingIn`)

- `call_arg` and `import_type`: Only the Rust and TypeScript/JavaScript extractors emit these facts.
- `await_in_loop`: Scala uses `Future` or effect combinators rather than a built-in `await` keyword, so `scala-ts` does not emit `await_in_loop`. Use `loop_call` to catch `Await.result` or blocking calls inside loops instead.

## Quick Setup

```powershell
New-Item -ItemType Directory -Force .lawgiver\laws | Out-Null
Copy-Item examples\correctness.dl, examples\performance.dl, examples\testing.dl .lawgiver\laws\
lawgiver enforce
```

Exclude build artifacts in `lawgiver.toml`:

```toml
exclude = ["target/**", ".bloop/**", ".metals/**"]
```

## Example Scala Laws

### Ban `Await.result` inside production code

```prolog
@law scala/no-await-result
@severity error
@message "Await.result blocks execution threads in production code."
@fix "Compose Futures with map, flatMap, or Future.sequence instead."
@lang scala

violation(File, Line, Col, "Await.result") :-
    method_call(File, Line, Col, "result", Receiver, false),
    contains(Receiver, "Await").
```

### Block `@nowarn` compiler suppressions

```prolog
@law scala/no-nowarn
@severity error
@message "Compiler warning suppressions hide real issues."
@fix "Address the underlying compiler warning instead of annotating with @nowarn."
@lang scala

violation(File, Line, Col, Text) :-
    suppression(File, Line, Col, Text).
```

### Catch ignored ScalaTest or MUnit tests

```prolog
@law scala/no-ignored-tests
@severity error
@message "Ignored tests hide regressions."
@fix "Fix and re-enable the test or delete it."
@lang scala

violation(File, Line, Col, Name) :-
    ignored_test(File, Line, Col, Name).
```

## Testing Scala Laws

`@lang scala` laws default to `src/case.scala` when `code` omits `file`:

```toml
law = "scala/no-ignored-tests"

[[case]]
name = "flags ScalaTest ignore block"
code = "class Spec {\n  ignore(\"skipped\") { assert(true) }\n}\n"
expect_lines = [2]

[[case]]
name = "allows active ScalaTest block"
code = "class Spec { test(\"active\") { assert(true) } }\n"
expect = "pass"
```

## Relevant Starter Examples

- [`examples/correctness.dl`](../../examples/correctness.dl) ([tests](../../examples/correctness.test.toml)): `correctness/no-lint-suppression`, `correctness/max-fn-params`, `correctness/max-fn-body-lines`, `correctness/no-todo-comments`
- [`examples/performance.dl`](../../examples/performance.dl) ([tests](../../examples/performance.test.toml)): `perf/no-deep-loop-nesting`, `perf/no-wildcard-namespace-import`
- [`examples/security.dl`](../../examples/security.dl) ([tests](../../examples/security.test.toml)): `security/no-process-spawn`, `security/no-env-config-read`, `security/no-hardcoded-secret-prefix`
- [`examples/testing.dl`](../../examples/testing.dl) ([tests](../../examples/testing.test.toml)): `testing/no-ignored-tests`, `testing/no-test-sleep`
