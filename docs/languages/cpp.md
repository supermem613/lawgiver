# C++ Guide

Lawgiver inspects C++ source and header files with the built-in `cpp-ts` Tree-sitter extractor. C++ has full coverage across all 18 cross-language code relations, including C++20 `co_await` detection inside loops and shared `.h` header handling.

## Extractor Summary

| Property | Value |
|---|---|
| Extractor | `cpp-ts` |
| Domain | `code` |
| `@lang` tag | `cpp` |
| Extensions | `.cpp`, `.cxx`, `.cc`, `.hpp`, `.hxx`, `.hh`, `.h` (`.h` matches both `c` and `cpp`) |
| Cross-language coverage | 18 of 18 (`missingIn`: none) |
| Language-specific relations | None (uses cross-language code relations) |

## Supported Capabilities

### Cross-Language Code Relations

- **Definitions and exports**: `def`, `export`, `fn_meta` (parameter count, body line span, coroutine/async flag, visibility).
- **Calls and reachability**: `call`, `method_call`, `call_edge` (intra-procedural call edges for reachability and dead-code queries).
- **Includes and cycles**: `import` (`#include "..."` and `#include <...>`), `import_symbol`, `import_cycle`, `scc` across `.hpp`, `.hxx`, `.hh`, `.h`, and `.cpp` files.
- **Loops and coroutines**: `loop_stmt` (`for`, range-based `for`, `while`, `do_while` with depth), `loop_call`, `await_in_loop` (`co_await` inside loops).
- **Attributes, comments, and literals**: `attr` (`[[nodiscard]]`, `[[deprecated]]`, `__attribute__((...))`), `comment`, `string_lit`.
- **Normalized test and hygiene facts**: `test_fn` (GoogleTest `TEST`/`TEST_F`/`TEST_P`, Catch2 `TEST_CASE`), `ignored_test` (`DISABLED_*`), `suppression` (`NOLINT`, `NOLINTNEXTLINE`, `#pragma warning(disable: ...)`, `#pragma clang diagnostic ignored`).

Shared `.h` headers are parsed once by `cpp-ts` and tagged with both `c` and `cpp`. See the [C Guide](c.md) if your repository mixes C and C++.

## Quick Setup

```powershell
New-Item -ItemType Directory -Force .lawgiver\laws | Out-Null
Copy-Item examples\architecture.dl, examples\correctness.dl, examples\performance.dl .lawgiver\laws\
lawgiver enforce
```

Exclude build directories in `lawgiver.toml`:

```toml
exclude = ["build/**", "out/**", "third_party/**"]
```

## Example C++ Laws

### Ban sequential `co_await` inside loops

```prolog
@law cpp/no-co-await-in-loop
@severity error
@message "Sequential co_await inside a loop serializes coroutine work."
@fix "Launch tasks concurrently and await them as a batch."
@lang cpp

violation(File, Line, Col, "co_await") :-
    await_in_loop(File, Line, Col, _).
```

### Block `NOLINT` and compiler warning suppressions

```prolog
@law cpp/no-lint-suppression
@severity error
@message "Inline lint or compiler warning suppressions are prohibited."
@fix "Fix the root cause instead of suppressing diagnostics with NOLINT or pragma."
@lang cpp

violation(File, Line, Col, Text) :-
    suppression(File, Line, Col, Text).
```

### Catch disabled GoogleTest cases (`DISABLED_*`)

```prolog
@law cpp/no-disabled-gtest
@severity error
@message "Disabled tests hide regressions."
@fix "Fix and re-enable the test or remove it with an issue link."
@lang cpp

violation(File, Line, Col, Name) :-
    ignored_test(File, Line, Col, Name).
```

## Testing C++ Laws

`@lang cpp` laws default to `src/case.cpp` when `code` omits `file`:

```toml
law = "cpp/no-co-await-in-loop"

[[case]]
name = "flags co_await inside loop"
code = "task<void> run(const vec& xs) {\n  for (auto x : xs) {\n    co_await fetch(x);\n  }\n}\n"
expect_lines = [3]

[[case]]
name = "allows co_await outside loop"
code = "task<void> run() { co_await fetch_all(); }\n"
expect = "pass"
```

## Relevant Starter Examples

- [`examples/architecture.dl`](../../examples/architecture.dl) ([tests](../../examples/architecture.test.toml)): `arch/no-import-cycles`
- [`examples/correctness.dl`](../../examples/correctness.dl) ([tests](../../examples/correctness.test.toml)): `correctness/no-lint-suppression`, `correctness/max-fn-params`, `correctness/max-fn-body-lines`, `correctness/no-todo-comments`
- [`examples/performance.dl`](../../examples/performance.dl) ([tests](../../examples/performance.test.toml)): `perf/no-await-in-loop`, `perf/no-regex-compile-in-loop`, `perf/no-deep-loop-nesting`
- [`examples/security.dl`](../../examples/security.dl) ([tests](../../examples/security.test.toml)): `security/no-process-spawn`, `security/no-env-config-read`
- [`examples/testing.dl`](../../examples/testing.dl) ([tests](../../examples/testing.test.toml)): `testing/no-ignored-tests`, `testing/no-test-sleep`

The Rust dead-code templates in [`examples/dead-code.dl`](../../examples/dead-code.dl) (`dead-code/unused-private-fn` and `dead-code/unreachable-helper`) also work for C++ when copied with `@lang cpp`.
