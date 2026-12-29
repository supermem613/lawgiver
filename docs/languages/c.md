# C Guide

Lawgiver inspects C source files with the built-in `c-ts` Tree-sitter extractor (`.c`) and inspects shared `.h` headers through `cpp-ts` so `@lang c` laws cover both implementation files and headers without parsing headers twice.

## Extractor Summary

| Property | Value |
|---|---|
| Extractor | `c-ts` (`.c`), plus `cpp-ts` for shared `.h` headers |
| Domain | `code` |
| `@lang` tag | `c` |
| Extensions | `.c`, `.h` (shared with `cpp`) |
| Cross-language gaps (`missingIn`) | `import_type`, `await_in_loop`, `call_arg` |
| Language-specific relations | None (uses cross-language code relations) |

## How Shared `.h` Headers Work

C and C++ repositories frequently share `.h` header files. Lawgiver parses `.h` files once using the C++ superset grammar (`cpp-ts`) and emits both `file(Path, "c")` and `file(Path, "cpp")`. As a result:

- Any law tagged `@lang c` sees both `.c` and `.h` files.
- Any law tagged `@lang cpp` sees `.cpp`, `.cxx`, `.cc`, `.hpp`, `.hxx`, `.hh`, and `.h` files.
- Repositories with only `@lang c` laws skip parsing `.cpp`/`.hpp` files while still scanning `.c` and `.h` files.

See the [C++ Guide](cpp.md) for C++-specific features such as `co_await`.

## Supported Capabilities

### Cross-Language Code Relations

- **Definitions and exports**: `def`, `export` (non-`static` functions and declarations), `fn_meta` (visibility, parameter count, body line span).
- **Calls and reachability**: `call`, `method_call` (struct function-pointer member calls), `call_edge`.
- **Includes and cycles**: `import` (`#include "..."` and `#include <...>`), `import_symbol` (`*`), plus relative header cycle detection via `import_cycle` and `scc`.
- **Loops**: `loop_stmt` (`for`, `while`, `do_while` with nesting depth), `loop_call`.
- **Attributes, comments, and literals**: `attr` (`__attribute__((...))`, `[[...]]`), `comment`, `string_lit`.
- **Normalized test and hygiene facts**: `test_fn` (Unity/Criterion/GoogleTest-style test macros and `test_*` functions), `ignored_test` (`DISABLED_*`), `suppression` (`NOLINT`, `NOLINTNEXTLINE`, `#pragma warning disable`, `#pragma GCC diagnostic ignored`).

### Known Coverage Gaps (`missingIn`)

- `call_arg` and `import_type`: Only the Rust and TypeScript/JavaScript extractors emit these facts.
- `await_in_loop`: Standard C has no `await` keyword, so `c-ts` does not emit `await_in_loop`.

## Quick Setup

```powershell
New-Item -ItemType Directory -Force .lawgiver\laws | Out-Null
Copy-Item examples\correctness.dl, examples\performance.dl, examples\security.dl .lawgiver\laws\
lawgiver enforce
```

## Example C Laws

### Ban unsafe string functions (`strcpy`, `strcat`, `sprintf`, `gets`)

```prolog
@law c/no-unbounded-string-calls
@severity error
@message "Unbounded C string functions risk buffer overflows."
@fix "Use bounded alternatives such as snprintf or strlcpy."
@lang c

violation(File, Line, Col, Callee) :-
    call(File, Line, Col, Callee, false),
    matches(Callee, "^(strcpy|strcat|sprintf|vsprintf|gets)$").
```

### Prevent heap allocation inside hot loops

```prolog
@law c/no-malloc-in-loop
@severity error
@message "Heap allocation inside a loop increases latency and fragmentation."
@fix "Pre-allocate a buffer outside the loop or use an arena allocator."
@lang c

violation(File, Line, Col, Callee) :-
    loop_call(File, Line, Col, Callee, _, false),
    matches(Callee, "^(malloc|calloc|realloc)$").
```

### Block circular `#include` dependencies across headers

```prolog
@law c/no-header-cycles
@severity error
@message "Circular #include cycle between headers."
@fix "Forward-declare structs or extract shared types into a lower-level header."
@lang c

violation(FileA, 1, 1, FileB) :-
    import_cycle(FileA, FileB).
```

## Testing C Laws

`@lang c` laws default to `src/case.c` when `code` omits `file`:

```toml
law = "c/no-unbounded-string-calls"

[[case]]
name = "flags strcpy on exact line"
code = "void copy(char *dst, const char *src) {\n    strcpy(dst, src);\n}\n"
expect_lines = [2]

[[case]]
name = "allows bounded snprintf"
code = "void copy(char *dst, size_t n, const char *src) { snprintf(dst, n, \"%s\", src); }\n"
expect = "pass"
```

## Relevant Starter Examples

- [`examples/architecture.dl`](../../examples/architecture.dl) ([tests](../../examples/architecture.test.toml)): `arch/no-import-cycles`
- [`examples/correctness.dl`](../../examples/correctness.dl) ([tests](../../examples/correctness.test.toml)): `correctness/no-lint-suppression`, `correctness/max-fn-params`, `correctness/max-fn-body-lines`, `correctness/no-todo-comments`
- [`examples/performance.dl`](../../examples/performance.dl) ([tests](../../examples/performance.test.toml)): `perf/no-deep-loop-nesting`, `perf/no-blocking-io-in-loop`
- [`examples/security.dl`](../../examples/security.dl) ([tests](../../examples/security.test.toml)): `security/no-process-spawn`, `security/no-env-config-read`
- [`examples/testing.dl`](../../examples/testing.dl) ([tests](../../examples/testing.test.toml)): `testing/no-ignored-tests`, `testing/no-test-sleep`
