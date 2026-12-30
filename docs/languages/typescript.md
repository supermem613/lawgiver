# TypeScript and JavaScript Guide

Lawgiver uses the built-in `ts-oxc` extractor and the OXC parser for TypeScript and JavaScript under `@lang ts`. It treats `.mts`, `.cts`, `.mjs`, and `.cjs` files as modules even without an `import` or `export` statement.

## Extractor Summary

| Property | Value |
|---|---|
| Extractor | `ts-oxc` |
| Domain | `code` |
| `@lang` tag | `ts` |
| Extensions | `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs` |
| Cross-language gaps (`missingIn`) | `attr`, `test_fn` |
| Language-specific relations | `imported_call`, `jsx_attr`, `global_object_member`, `process_spawn` |

## Supported Capabilities

### Cross-Language Code Relations

- **Definitions and exports**: `def`, `export` (`fn`, `type`, `const`, `default`, `reexport`), `fn_meta` (async flag, export visibility, parameter count, body line count).
- **Calls and reachability**: `call`, `call_arg`, `method_call`, `call_edge`.
- **Imports and cycles**: `import`, `import_symbol` (`*` for namespace imports like `import * as foo`), plus relative module cycle detection via `import_cycle` and `scc`.
  An explicit `.mjs` or `.cjs` import can resolve to `.mts` or `.cts`, respectively. Extensionless imports do not select these files. Type-only imports count for boundaries but not for runtime cycles.
- **Loops and async hot paths**: `loop_stmt`, `loop_call`, `await_in_loop` (sequential `await` inside `for`, `while`, `do`, or `for...of`).
- **Comments and literals**: `comment`, `string_lit`.
- **Normalized hygiene facts**: `suppression` (`eslint-disable`, `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck`), `ignored_test` (`it.skip`, `test.skip`, `describe.skip`, `xit`, `xtest`, `xdescribe`).

Test file context (`InTest = true`) applies automatically to files matching `.test.*`, `.spec.*`, or `__tests__/` paths, and to calls inside test blocks.

### Known Coverage Gaps (`missingIn`)

- `attr`: TypeScript decorators are not emitted into `attr` yet.
- `test_fn`: Test registrations (`test(...)`, `it(...)`) are captured as `call` facts rather than normalized `test_fn` tuples. Match them via `call(File, Line, Col, Callee, _)` when needed, or use `ignored_test` for skipped tests.

Run `lawgiver schema -r` to confirm the live matrix.

### TypeScript and JSX-Specific Relations

| Relation | Columns | Purpose |
|---|---|---|
| `imported_call(File, Line, Col, Spec, Imported, Local, Member, InTest)` | `str, int, int, str, str, str, str, bool` | Links a [call on a named import](../FACT-SCHEMA.md#calls-on-named-imports) to its module and original name, including renames |
| `jsx_attr(File, Line, Col, Component, Attr, Value)` | `str, int, int, str, str, str` | Audits JSX props such as `dangerouslySetInnerHTML`, `style`, or design-system overrides |
| `global_object_member(File, Line, Col, Access)` | `str, int, int, str` | Detects direct members of `window` and `globalThis` |

## Quick Setup

```powershell
New-Item -ItemType Directory -Force .lawgiver\laws | Out-Null
Copy-Item examples\architecture.dl, examples\performance.dl, examples\security.dl .lawgiver\laws\
lawgiver enforce
```

Exclude build artifacts and dependencies in `lawgiver.toml`:

```toml
exclude = ["node_modules/**", "dist/**", "build/**", ".next/**"]
```

## Example TypeScript Laws

### Block `dangerouslySetInnerHTML` in React components

```prolog
@law ts/no-dangerous-inner-html
@severity error
@message "dangerouslySetInnerHTML exposes raw HTML injection."
@fix "Render structured React elements or sanitize HTML in an approved wrapper."
@lang ts

violation(File, Line, Col, Attr) :-
    jsx_attr(File, Line, Col, _, Attr, _),
    Attr == "dangerouslySetInnerHTML".
```

### Block browser globals inside shared packages

```prolog
@law ts/no-dom-globals-in-shared
@severity error
@message "Shared modules must not access window or globalThis."
@fix "Accept platform capabilities through function parameters."
@lang ts

violation(File, Line, Col, Access) :-
    global_object_member(File, Line, Col, Access),
    starts_with(File, "packages/shared/"),
    matches(Access, "^(window|globalThis)\\.").
```

### Detect unused exported symbols across the repository

```prolog
@law ts/unused-export
@severity warning
@message "Exported symbol is never imported anywhere in the repository."
@fix "Remove the export keyword or delete the unused symbol."
@lang ts

used_symbol(Name) :- import_symbol(_, _, Name).
used_symbol(Name) :- import_symbol(_, _, "*").

violation(File, Line, Col, Name) :-
    export(File, Line, Col, Name, Kind),
    Kind != "default",
    !ends_with(File, "index.ts"),
    !used_symbol(Name).
```

## Testing TypeScript Laws

Single-file `@lang ts` unit tests default to `src/case.ts`, and multi-file import or export checks use `[case.files]`:

```toml
law = "ts/unused-export"

[[case]]
name = "flags only unreferenced export"
expect_lines = [2]
[case.files]
"src/util.ts" = "export function used() { return 1; }\nexport function orphan() { return 2; }\n"
"src/index.ts" = "import { used } from './util'; export const x = used();\n"

[[case]]
name = "allows barrel exports from index.ts"
file = "src/index.ts"
code = "export function publicApi() { return 1; }"
expect = "pass"
```

## Relevant Starter Examples

- [`examples/architecture.dl`](../../examples/architecture.dl) ([tests](../../examples/architecture.test.toml)): `arch/no-import-cycles`, `arch/no-runtime-builtins-in-shared`, `arch/no-host-bridge-globals`, `arch/no-bare-ipc-registration`, `arch/single-owner-parser`, `arch/no-owned-style-override`
- [`examples/correctness.dl`](../../examples/correctness.dl) ([tests](../../examples/correctness.test.toml)): `correctness/no-lint-suppression`, `correctness/max-fn-params`, `correctness/max-fn-body-lines`, `correctness/no-bare-json-parse`
- [`examples/dead-code.dl`](../../examples/dead-code.dl) ([tests](../../examples/dead-code.test.toml)): local bindings, unread writes, statements and private declarations. Exported declarations are not candidates.
- [`examples/performance.dl`](../../examples/performance.dl) ([tests](../../examples/performance.test.toml)): `perf/no-await-in-loop`, `perf/no-regex-compile-in-loop`, `perf/no-blocking-io-in-loop`, `perf/no-wildcard-namespace-import`
- [`examples/security.dl`](../../examples/security.dl) ([tests](../../examples/security.test.toml)): `security/no-dynamic-eval`, `security/no-dangerous-inner-html`, `security/no-env-config-read`, `security/no-raw-egress`
- [`examples/testing.dl`](../../examples/testing.dl) ([tests](../../examples/testing.test.toml)): `testing/no-ignored-tests`, `testing/no-focused-tests`, `testing/no-networkidle-wait`
