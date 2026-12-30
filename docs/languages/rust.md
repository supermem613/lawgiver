# Rust Guide

Lawgiver inspects Rust source files with the built-in `rust-syn` extractor, which parses `.rs` files directly with `syn` into typed Datalog relations. Run `lawgiver schema -r` for the current relation list.

## Extractor Summary

| Property | Value |
|---|---|
| Extractor | `rust-syn` |
| Domain | `code` |
| `@lang` tag | `rust` |
| Extensions | `.rs` |
| Cross-language gaps (`missingIn`) | none |
| Language-specific relations | [Rust-specific relations](#rust-specific-relations) |

## Supported Capabilities

### Cross-Language Code Relations

Every standard code relation is populated for `.rs` files:

- **Definitions and exports**: `def`, `export`, `fn_meta` (async flag, `pub` visibility, parameter count, body line count).
- **Calls and reachability**: `call`, `call_arg`, `method_call`, `call_edge` (intra-procedural edges for transitive reachability and dead-code queries).
- **Imports and cycles**: `import`, `import_symbol` (`*` for glob imports), `import_cycle`, `scc`.
- **Loops and async hot paths**: `loop_stmt`, `loop_call`, `await_in_loop` (`.await` inside `for`, `while`, or `loop`).
- **Attributes, comments, and literals**: `attr` (`#[...]`), `comment`, `string_lit`.
- **Normalized test and hygiene facts**: `test_fn` (`#[test]`, `#[tokio::test]`, `#[rstest]`), `ignored_test` (`#[ignore]`), `suppression` (`#[allow(...)]`).

`rust-syn` tracks test context accurately (`InTest = true` inside `#[test]` functions, `#[cfg(test)]` modules, and files under `tests/`). Laws can therefore ban `.unwrap()`, `println!`, or `std::process::Command` in production code without flagging unit tests.

### Rust-Specific Relations

| Relation | Columns | Purpose |
|---|---|---|
| `unsafe_site(File, Line, Col, Kind)` | `str, int, int, str` | Flags `unsafe` blocks, functions, traits, or `impl` items |
| `glob_export(File, Line, Col, Path)` | `str, int, int, str` | Flags `pub use ...::*` wildcard re-exports |
| `unit_return(File, Line, Col, Name)` | `str, int, int, str` | Flags redundant explicit `-> ()` return annotations |
| `macro_call(File, Line, Col, Macro, InTest)` | `str, int, int, str, bool` | Flags macro calls such as `println!`, `dbg!`, `todo!`, or `unimplemented!` |
| `struct_def(File, Line, Col, Name)` | `str, int, int, str` | Enforces single-owner schema or struct definitions |
| `const_def(File, Line, Col, Name, Type, InTest)` | `str, int, int, str, str, bool` | Audits constant declarations and type shapes (used in Lawgiver's own `.lawgiver/laws/lawgiver.dl` to keep extractors free of hardcoded policy wordlists) |
| `symbol_decl(File, Line, Col, Name, Kind, Visibility, InTest)` | `str, int, int, str, str, str, bool` | Audits item definitions (`fn`, `method`, `struct`, `enum`, `trait`, `type`, `const`, `static`) with visibility (`pub`, `pub(crate)`, `private`) and `InTest` flag |
| `module_decl(File, Line, Col, Name, IsInline, InTest)` | `str, int, int, str, bool, bool` | Audits inline and external `mod` declarations (joins with `concat` and `repo_file` to verify module layout) |
| `module_stem(File, Line, Col, Stem)` | `str, int, int, str` | Gives the external module name with its enclosing inline module directories |
| `attr_owner(File, AttrLine, AttrCol, OwnerLine, OwnerCol)` | `str, int, int, int, int` | Joins an attribute to its [owning declaration](../FACT-SCHEMA.md#rust-attribute-ownership) by file, line and column |
| `method_chain(File, Line, Col, Root, Method, FullChain, InTest)` | `str, int, int, str, str, str, bool` | Inspects fluent method chains linked to their resolved root call and full chain (for example `std::process::Command::new.arg.output`) |
| `method_chain_link(File, Line, Col, ReceiverLine, ReceiverCol)` | `str, int, int, int, int` | Links [adjacent methods](../FACT-SCHEMA.md#rust-method-receivers) so a law can join their `call_arg` rows by source site |
| `path_ref(File, Line, Col, Path, Context, IsBorrowed, CfgGuard)` | `str, int, int, str, str, bool, str` | Gives the alias-expanded path, use context, borrow state and enclosing `cfg` guards |
| `cfg_requirement(File, Line, Col, Option, Enabled)` | `str, int, int, str, bool` | Gives the [required or excluded options](../FACT-SCHEMA.md#rust-cfg-requirements) at a `path_ref` site |

`rust-syn` also walks macro token streams (`format!`, `println!`, `vec!`, etc.) to emit `string_lit` facts for string literals inside macro invocations.

## Quick Setup

Copy starter laws into `<repo>/.lawgiver/laws/` and run `lawgiver enforce`:

```powershell
New-Item -ItemType Directory -Force .lawgiver\laws | Out-Null
Copy-Item examples\correctness.dl, examples\security.dl, examples\performance.dl .lawgiver\laws\
lawgiver enforce
```

To exclude generated code or integration tests from specific paths, add `lawgiver.toml` at the repository root:

```toml
exclude = ["target/**", "crates/*/tests/**"]
```

## Example Rust Laws

### Ban `.unwrap()` and `.expect()` in production code

```prolog
@law rust/no-production-unwrap
@severity error
@message "Production code must not call .unwrap() or .expect()."
@fix "Propagate errors with ? or handle None explicitly."
@lang rust

violation(File, Line, Col, Method) :-
    method_call(File, Line, Col, Method, _, false),
    Method == "unwrap".

violation(File, Line, Col, Method) :-
    method_call(File, Line, Col, Method, _, false),
    Method == "expect".
```

### Confine `unsafe` to one FFI module

```prolog
@law rust/confine-unsafe-to-ffi
@severity error
@message "Unsafe code is only allowed inside src/ffi/."
@fix "Move the unsafe block into src/ffi/ behind a safe wrapper."
@lang rust

violation(File, Line, Col, Kind) :-
    unsafe_site(File, Line, Col, Kind),
    !starts_with(File, "src/ffi/").
```

### Prevent `Regex::new` inside loops

```prolog
@law rust/no-regex-in-loop
@severity error
@message "Compiling a regular expression inside a loop wastes CPU."
@fix "Hoist Regex::new into OnceLock or outside the loop."
@lang rust

violation(File, Line, Col, Callee) :-
    loop_call(File, Line, Col, Callee, _, false),
    contains(Callee, "Regex::new").
```

## Testing Rust Laws

Because `@lang rust` laws default to `src/case.rs`, plain unit tests only need `file` when verifying path exemptions:

```toml
law = "rust/confine-unsafe-to-ffi"

[[case]]
name = "flags unsafe in production modules"
code = "pub fn bad() { unsafe { std::hint::unreachable_unchecked(); } }"
expect_lines = [1]

[[case]]
name = "allows unsafe inside src/ffi/"
file = "src/ffi/win32.rs"
code = "pub fn ok() { unsafe { std::hint::unreachable_unchecked(); } }"
expect = "pass"
```

Run `lawgiver test <file.test.toml>` (or `lawgiver test` for `.lawgiver/tests/*.test.toml`).

## Relevant Starter Examples

- [`examples/rust-guards.dl`](../../examples/rust-guards.dl) ([tests](../../examples/rust-guards.test.toml)): `rust/single-owner-canonical-fn`, `rust/no-raw-git-command-outside-owner`, `rust/no-git-no-verify-flag`, `rust/mod-file-must-exist`, `rust/no-hardcoded-bypass-in-macros`
- [`examples/architecture.dl`](../../examples/architecture.dl) ([tests](../../examples/architecture.test.toml)): `arch/no-public-glob-reexports`, `arch/single-owner-state-write`, `arch/single-owner-schema-struct`
- [`examples/correctness.dl`](../../examples/correctness.dl) ([tests](../../examples/correctness.test.toml)): `correctness/no-lint-suppression`, `correctness/no-explicit-unit-return`, `correctness/no-production-stdout`, `correctness/no-production-unwrap`
- [`examples/dead-code.dl`](../../examples/dead-code.dl) ([tests](../../examples/dead-code.test.toml)): `dead-code/unused-private-fn`, `dead-code/unreachable-helper`
- [`examples/performance.dl`](../../examples/performance.dl) ([tests](../../examples/performance.test.toml)): `perf/no-await-in-loop`, `perf/no-regex-compile-in-loop`, `perf/no-blocking-io-in-loop`, `perf/no-clone-in-nested-loop`
- [`examples/security.dl`](../../examples/security.dl) ([tests](../../examples/security.test.toml)): `security/no-unsafe-code`, `security/no-process-spawn`, `security/no-env-config-read`
- [`examples/testing.dl`](../../examples/testing.dl) ([tests](../../examples/testing.test.toml)): `testing/no-ignored-tests`, `testing/no-test-sleep`
- [`.lawgiver/laws/lawgiver.dl`](../../.lawgiver/laws/lawgiver.dl) ([tests](../../.lawgiver/tests/lawgiver.test.toml)): Live dogfooding laws enforcing extractor neutrality in Lawgiver itself
