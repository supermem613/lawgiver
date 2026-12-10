# C# Guide

Lawgiver inspects C# source files with the built-in `csharp-ts` Tree-sitter extractor. C# has full coverage across all 18 cross-language code relations, including xUnit/NUnit/MSTest test normalization, `#pragma warning disable` and `[SuppressMessage]` suppressions, and `async`/`await` loop checks.

## Extractor Summary

| Property | Value |
|---|---|
| Extractor | `csharp-ts` |
| Domain | `code` |
| `@lang` tag | `csharp` |
| Extensions | `.cs` |
| Cross-language coverage | 18 of 18 (`missingIn`: none) |
| Language-specific relations | None (uses cross-language code relations) |

## Supported Capabilities

### Cross-Language Code Relations

- **Definitions and exports**: `def`, `export` (`public` types and members), `fn_meta` (`async` flag, `public` export flag, parameter count, body line span).
- **Calls and reachability**: `call`, `method_call`, `call_edge`.
- **Imports and cycles**: `import` (`using Namespace;`), `import_symbol`, `import_cycle`, `scc`.
- **Loops and async hot paths**: `loop_stmt` (`for`, `foreach`, `while`, `do_while` with depth), `loop_call`, `await_in_loop` (`await` inside loops).
- **Attributes, comments, and literals**: `attr` (`[Fact]`, `[Obsolete]`, `[Authorize]`, `[SuppressMessage]`, etc.), `comment`, `string_lit`.
- **Normalized test and hygiene facts**:
  - `test_fn`: Methods annotated with `[Fact]`, `[Theory]`, `[Test]`, `[TestMethod]`, or `[TestCase]`.
  - `ignored_test`: Methods annotated with `[Ignore]`, `[Fact(Skip = "...")]`, `[Theory(Skip = "...")]`, or `[Skip]`.
  - `suppression`: `#pragma warning disable` directives and `[SuppressMessage(...)]` attributes.

## Quick Setup

```powershell
New-Item -ItemType Directory -Force .lawgiver\laws | Out-Null
Copy-Item examples\correctness.dl, examples\performance.dl, examples\testing.dl .lawgiver\laws\
lawgiver enforce
```

Exclude build artifacts in `lawgiver.toml`:

```toml
exclude = ["**/bin/**", "**/obj/**"]
```

## Example C# Laws

### Ban blocking `.Result` or `.Wait()` calls inside `async` methods

```prolog
@law csharp/no-sync-over-async
@severity error
@message "Blocking on Task.Wait() or Task.GetAwaiter().GetResult() causes thread-pool starvation and deadlocks."
@fix "Await the Task asynchronously instead."
@lang csharp

violation(File, Line, Col, Method) :-
    method_call(File, Line, Col, Method, _, false),
    matches(Method, "^(Wait|GetResult)$").
```

### Ban `await` inside loops

```prolog
@law csharp/no-await-in-loop
@severity error
@message "Awaiting inside a loop serializes async operations."
@fix "Collect Tasks and await Task.WhenAll."
@lang csharp

violation(File, Line, Col, "await") :-
    await_in_loop(File, Line, Col, _).
```

### Catch skipped xUnit or MSTest tests

```prolog
@law csharp/no-skipped-tests
@severity error
@message "Skipped tests hide broken behavior."
@fix "Fix and re-enable the test or remove it."
@lang csharp

violation(File, Line, Col, Name) :-
    ignored_test(File, Line, Col, Name).
```

## Testing C# Laws

`@lang csharp` laws default to `src/case.cs` when `code` omits `file`:

```toml
law = "csharp/no-skipped-tests"

[[case]]
name = "flags skipped xUnit fact"
code = "class T {\n  [Fact(Skip = \"flaky\")]\n  public void Run() {}\n}\n"
expect_lines = [3]

[[case]]
name = "allows active xUnit fact"
code = "class T { [Fact] public void Run() {} }\n"
expect = "pass"
```

## Relevant Starter Examples

- [`examples/correctness.dl`](../../examples/correctness.dl) ([tests](../../examples/correctness.test.toml)): `correctness/no-lint-suppression`, `correctness/max-fn-params`, `correctness/max-fn-body-lines`, `correctness/no-todo-comments`
- [`examples/performance.dl`](../../examples/performance.dl) ([tests](../../examples/performance.test.toml)): `perf/no-await-in-loop`, `perf/no-regex-compile-in-loop`, `perf/no-deep-loop-nesting`, `perf/no-blocking-in-async`
- [`examples/security.dl`](../../examples/security.dl) ([tests](../../examples/security.test.toml)): `security/no-process-spawn`, `security/no-env-config-read`, `security/no-hardcoded-secret-prefix`
- [`examples/testing.dl`](../../examples/testing.dl) ([tests](../../examples/testing.test.toml)): `testing/no-ignored-tests`, `testing/no-test-sleep`
