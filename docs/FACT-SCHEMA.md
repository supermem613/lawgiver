# Fact Schema

Extractors emit tuples into a typed relational schema defined in `crates/lawgiver-core/src/facts.rs` (`RELATION_CATALOG`). Datalog laws query these relations without coupling to a specific parser.

Run `lawgiver schema -r` to inspect the live JSON catalog of domains, built-in extractors, relations, `supportedBy` lists, and `missingIn` gaps.

## Dimensions (Domains)

Lawgiver organizes extractors and relations across five domains:

| Domain | Scope | Built-in Producers |
|---|---|---|
| `workspace` | Repository file inventory and import graph | `engine`, all file extractors |
| `code` | Source-code AST, call-graph, comment, and normalized test or suppression facts | `rust-syn`, `ts-oxc`, `c-ts`, `cpp-ts`, `csharp-ts`, `scala-ts` |
| `text` | Prose and heading lines from Markdown and plain-text documents | `text-markdown` |
| `data` | Structured JSON, YAML, and TOML configuration and manifest data | `json-manifest`, `yaml-manifest`, `toml-manifest` |
| `hook` | Runtime agent and CLI hook tool-call payloads | `hook-copilot` |

## Relation Scopes and Kinds

Every cataloged relation carries a **scope** and a **kind**:

- `global`: Emitted by the engine (`repo_file`, `import_cycle`, `scc`) or by every file extractor (`file`, `line_count`).
- `cross_language`: Shared across extractors in the same domain (`def`, `call`, `suppression`, `text_line`, `hook_event`). Any extractor in that domain that omits a `cross_language` relation appears under `missingIn` in `lawgiver schema -r`.
- `language_specific`: Namespaced to one language or format (`rust_*`, `ts_*`, `json_*`, `yaml_*`, `toml_*`).
- `primitive`: Direct structural or syntax facts with no policy or framework classification.
- `normalized`: Derived cross-language convenience relations (`test_context`, `test_fn`, `suppression`, `ignored_test`) mapped from language-specific syntax.

## Value Types

Every tuple element has one of three types:

- **String (`str`)**: Interned into `StringInterner` as a 32-bit `SymbolId` for fast equality joins.
- **Integer (`int`)**: Signed 64-bit integer (`i64`) used for line numbers, columns, counts, and SCC IDs.
- **Boolean (`bool`)**: `true` or `false` used for test flags and binary attributes.

## Built-in Extractor Capability Matrix

| Extractor | Domain | Language | Extensions | Gaps in Domain (`missingIn`) |
|---|---|---|---|---|
| `rust-syn` | `code` | `rust` | `.rs` | None |
| `ts-oxc` | `code` | `ts` | `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs` | `attr`, `test_fn` |
| `c-ts` | `code` | `c` | `.c` | `await_in_loop` |
| `cpp-ts` | `code` | `cpp` | `.cpp`, `.cxx`, `.cc`, `.hpp`, `.hxx`, `.hh`, `.h` (`.h` matches both `c` and `cpp`) | None |
| `csharp-ts` | `code` | `csharp` | `.cs` | None |
| `scala-ts` | `code` | `scala` | `.scala`, `.sc` | `await_in_loop` |
| `text-markdown` | `text` | `text` | `.md`, `.mdx`, `.txt`, `.rst` | None |
| `json-manifest` | `data` | `json` | `.json`, `.jsonc` | None |
| `yaml-manifest` | `data` | `yaml` | `.yml`, `.yaml` | None |
| `toml-manifest` | `data` | `toml` | `.toml` | None |
| `hook-copilot` | `hook` | `hook` | stdin / `-i` JSON payload | None |

`cpp-ts` parses `.h` headers with the C++ Tree-sitter grammar and emits both `file(Path, "cpp")` and `file(Path, "c")`. This lets `@lang c` laws and `@lang cpp` laws both inspect `.h` files while parsing each header once.

External extractors configured in `lawgiver.toml` can also declare `domain` (default `code`) and `emits = [...]` so custom languages (such as Python, Go, or Java) participate in capability reporting.

## Global Workspace Relations

| Relation | Columns | Kind | Producer | Description |
|---|---|---|---|---|
| `file(File, Lang)` | `str, str` | `primitive` | All file extractors | Every scanned file with normalized `/` path and language tag |
| `line_count(File, Lines)` | `str, int` | `primitive` | All file extractors | Total line count for file-size laws |
| `repo_file(RelPath)` | `str` | `primitive` | `engine` | Normalized `/` relative path for every live non-ignored file in the workspace |
| `import_resolved(FromFile, TargetFile)` | `str, str` | `primitive` | `engine` | Intra-repository import edge resolved against workspace files, tsconfig path aliases, and Rust `crate::`/`super::`/`self::` module paths |
| `import_cycle(FileA, FileB)` | `str, str` | `primitive` | `engine` | Computed by Tarjan SCC when two files participate in a dependency cycle |
| `scc(File, ComponentId)` | `str, int` | `primitive` | `engine` | Strongly connected component assignment for `import` edges |
| `source_reference(File, Owner, TargetFile, Target)` | `str, int, str, int` | `primitive` | `engine` | Possible reference edge. Owner zero denotes file scope. A negative ID denotes a group of possible targets. |
| `source_coverage(File, Complete)` | `str, bool` | `primitive` | `engine` | Whether the requested workspace supplies declaration evidence. False for targeted scans. |
| `dir_entry_count(Dir, Lang, DirectFiles, DirectSubdirs, TotalEntries)` | `str, str, int, int, int` | `primitive` | `engine` | Per-directory count of direct source files and non-empty immediate subdirectories for each language |
| `git_changed_file(File, Status)` | `str, str` | `primitive` | `engine` | Changed or untracked file from `<base>...HEAD` (`-r`), working tree `git status`, or `-G` (`A`, `M`, `D`, `R`, `?`) |
| `git_changed_line(File, Line)` | `str, int` | `primitive` | `engine` | 1-based added or modified line number from `<base>...HEAD` (`-r`) or `git diff -U0 HEAD` |
| `git_base_data_value(File, KeyPath, Value)` | `str, str, str` | `primitive` | `engine` | Structured data key-value leaf from the git base ref for changed JSON, JSONC, YAML, and TOML files |
| `law_param(LawId, Key, Value)` | `str, str, str` | `primitive` | `engine` | Configured parameter value from `[laws."<id>".params]` in `lawgiver.toml` (immutable on `@locked true` user laws) |

## Cross-Language Code Relations

The `source_*` relations reuse the parser for each file. The planner requests only the
families an active law needs. Join identities with their file, and points with their
file and body. IDs are opaque within one scan, not stable across edits. A read with
`Escaped` set can outlive the statement. A write occurs after reads at the same point.
Successors describe possible paths, not execution traces. Only use absence of a row
as evidence when the relevant body or workspace has complete coverage.

A reference with one possible target links the caller to that declaration.
For multiple targets, follow the edge to the group, then the edges from the
group to its candidates. A group is not an entry point. Only a reachable caller
can make the group reachable.

| Relation | Columns | Kind | Supported By | Missing In | Description |
|---|---|---|---|---|---|
| `def(File, Line, Col, Name)` | `str, int, int, str` | `primitive` | All 6 `code` extractors | None | Top-level or nested function, method, or symbol definition |
| `call(File, Line, Col, Callee, InTest)` | `str, int, int, str, bool` | `primitive` | All 6 `code` extractors | None | Function or qualified call expression (`InTest` marks test context) |
| `method_call(File, Line, Col, Method, Receiver, InTest)` | `str, int, int, str, str, bool` | `primitive` | All 6 `code` extractors | None | Receiver method call (for example `unwrap`, `expect`, `handle`) |
| `call_edge(Caller, Callee)` | `str, str` | `primitive` | All 6 `code` extractors | None | Intra-procedural call graph edge for reachability queries |
| `call_site(File, Line, Col, Callee, OwnerLine, OwnerCol)` | `str, int, int, str, int, int` | `primitive` | All 6 `code` extractors | None | On demand only. Join `def` or `fn_meta` on `(File, OwnerLine, OwnerCol)`. The callee is a syntactic name, not a resolved target. Rust normalizes inline `super::` paths relative to the file. Anonymous callbacks have no owner except direct non-async iterator callbacks recognized by the Rust and TS/JS extractors. |
| `source_unit(File, Lang, Complete)` | `str, str, bool` | `primitive` | All 6 `code` extractors | None | File language and declaration coverage |
| `source_symbol(File, Id, Line, Col, Name, Kind, Access, Exported, Receiver)` | `str, int, int, int, str, str, str, bool, str` | `primitive` | All 6 `code` extractors | None | Declaration identity, access, export and enclosing type name when known |
| `source_mention(File, Owner, Point, Name, Receiver)` | `str, int, int, str, str` | `primitive` | All 6 `code` extractors | None | Possible use in a declaration or file scope (owner zero). Empty receiver means unresolved. |
| `source_body(File, Body, Complete)` | `str, int, bool` | `primitive` | All 6 `code` extractors | None | Body and local evidence coverage |
| `source_binding(File, Body, Point, Id, Line, Col, Name)` | `str, int, int, int, int, int, str` | `primitive` | All 6 `code` extractors | None | Lexical binding and its declaration point |
| `source_read(File, Body, Point, Id, Escaped)` | `str, int, int, int, bool` | `primitive` | All 6 `code` extractors | None | Possible read or escape of a binding |
| `source_write(File, Body, Point, Id, Line, Col, Initial)` | `str, int, int, int, int, int, bool` | `primitive` | All 6 `code` extractors | None | Definite initialization or assignment |
| `source_statement(File, Body, Point, Line, Col)` | `str, int, int, int, int` | `primitive` | All 6 `code` extractors | None | Statement location |
| `source_entry(File, Body, Point)` | `str, int, int` | `primitive` | All 6 `code` extractors | None | Entry point of a nonempty body |
| `source_successor(File, Body, From, To)` | `str, int, int, int` | `primitive` | All 6 `code` extractors | None | Possible next point within a body |
| `import(File, Spec)` | `str, str` | `primitive` | All 6 `code` extractors | None | Module, crate, `#include`, `using`, or package import path |
| `import_type(File, Spec)` | `str, str` | `primitive` | `ts-oxc`, `rust-syn` | None | Non-runtime import path (TypeScript `import type`/`export type` or inline Rust `#[cfg(test)]` imports); included in `import_resolved` but excluded from runtime `import_cycle` |
| `import_symbol(File, Spec, Symbol)` | `str, str, str` | `primitive` | All 6 `code` extractors | None | Imported symbol name (`*` for namespace, glob, or header imports) |
| `export(File, Line, Col, Name, Kind)` | `str, int, int, str, str` | `primitive` | All 6 `code` extractors | None | Publicly exported symbol (`fn`, `type`, `const`, `default`, or `reexport`) |
| `fn_meta(File, Line, Col, Name, IsAsync, IsExported, ParamCount, BodyLines)` | `str, int, int, str, bool, bool, int, int` | `primitive` | All 6 `code` extractors | None | Function metadata: async flag, export visibility, parameter count, and body line span |
| `loop_stmt(File, Line, Col, Depth, Kind)` | `str, int, int, int, str` | `primitive` | All 6 `code` extractors | None | Loop statement (`for`, `while`, `loop`, `do_while`, `foreach`) with 1-based nesting depth |
| `loop_call(File, Line, Col, Callee, Depth, InTest)` | `str, int, int, str, int, bool` | `primitive` | All 6 `code` extractors | None | Function or method call inside a loop at nesting depth >= 1 |
| `await_in_loop(File, Line, Col, Depth)` | `str, int, int, int` | `primitive` | `rust-syn`, `ts-oxc`, `cpp-ts`, `csharp-ts` | `c-ts`, `scala-ts` | Sequential `await` or `co_await` expression inside a loop |
| `attr(File, Line, Col, Name, Args)` | `str, int, int, str, str` | `primitive` | `rust-syn`, `c-ts`, `cpp-ts`, `csharp-ts`, `scala-ts` | `ts-oxc` | Language attribute, annotation, or decorator |
| `comment(File, Line, Col, Text)` | `str, int, int, str` | `primitive` | All 6 `code` extractors | None | Line or block comment text |
| `string_lit(File, Line, Col, Value)` | `str, int, int, str` | `primitive` | All 6 `code` extractors | None | String literal value |
| `test_context(File, Line, Col, InTest)` | `str, int, int, bool` | `normalized` | All 6 `code` extractors | None | Test scope at the start of a `def`, `call`, `method_call`, or `string_lit` |
| `test_fn(File, Line, Col, Name)` | `str, int, int, str` | `normalized` | `rust-syn`, `c-ts`, `cpp-ts`, `csharp-ts`, `scala-ts` | `ts-oxc` | Test function or test case registration |
| `suppression(File, Line, Col, Text)` | `str, int, int, str` | `normalized` | All 6 `code` extractors | None | Lint suppression (`#[allow(...)]`, `eslint-disable`, `NOLINT`, `#pragma warning disable`, `@nowarn`) |
| `ignored_test(File, Line, Col, Name)` | `str, int, int, str` | `normalized` | All 6 `code` extractors | None | Skipped or ignored test (`#[ignore]`, `it.skip`, `DISABLED_*`, `[Fact(Skip=...)]`, `ignore(...)`) |

Join `test_context` on all three coordinates. For example, `string_lit(File, Line, Col, Value), test_context(File, Line, Col, false)` selects strings outside recognized test scopes, including strings in Rust macro arguments. A call and its receiver can share a position. They get one context row. A missing row does not mean `false`.

Scans skip this relation unless a law requests it. If every use joins a supported site on the same file, line, and column, the extractors only produce context for the required kinds of sites. A standalone lookup or a partial join can require all four kinds.

`InTest` uses the same rules as `call`. It describes where the code appears, not whether a test runs it. All six extractors recognize test file paths. Rust also recognizes test attributes, test-only `cfg` guards, and `tests` modules. C and C++ recognize test function names and GoogleTest definitions. C# and Scala recognize test annotations. Scala also marks arguments of recognized test registrations. TypeScript and JavaScript use file paths only.

## Cross-Language Text and Hook Relations

| Relation | Domain | Columns | Kind | Supported By | Description |
|---|---|---|---|---|---|
| `text_line(File, Line, Kind, Text)` | `text` | `str, int, str, str` | `primitive` | `text-markdown` | Neutral `heading` or `prose` line outside code fences with inline code stripped |
| `md_frontmatter(File, Line, Key, Value)` | `text` | `str, int, str, str` | `primitive` | `text-markdown` | Parsed YAML frontmatter key/value pair from a Markdown document (one row per list item) |
| `md_frontmatter_error(File, Line, Error)` | `text` | `str, int, str` | `primitive` | `text-markdown` | YAML frontmatter syntax error or unclosed delimiter in a Markdown document |
| `md_link(File, Line, Label, Target, ResolvedPath)` | `text` | `str, int, str, str, str` | `primitive` | `text-markdown` | Local Markdown link or `@path` include with normalized repo-relative target path |
| `md_code_span(File, Line, Text)` | `text` | `str, int, str` | `primitive` | `text-markdown` | Inline backtick code span extracted from Markdown prose |
| `md_fence(File, Line, Indent, Lang, Content)` | `text` | `str, int, int, str, str` | `primitive` | `text-markdown` | Fenced code block with leading space count, info language tag, and raw content |
| `md_section(File, Line, Heading)` | `text` | `str, int, str` | `primitive` | `text-markdown` | Active ATX heading context for a non-empty Markdown body line |
| `md_paragraph(File, Line, Hash, Text)` | `text` | `str, int, str, str` | `primitive` | `text-markdown` | Normalized contiguous prose paragraph with a deterministic content hash |
| `hook_event(EventName, ToolName)` | `hook` | `str, str` | `primitive` | `hook-copilot` | Copilot CLI hook event name and target tool |
| `hook_command(ToolName, Command)` | `hook` | `str, str` | `primitive` | `hook-copilot` | Shell or process command string inside a hook payload |
| `hook_path(ToolName, Path)` | `hook` | `str, str` | `primitive` | `hook-copilot` | Normalized file path targeted by a hook payload |
| `hook_arg(ToolName, Key, Value)` | `hook` | `str, str, str` | `primitive` | `hook-copilot` | Flattened `tool_input` key/value argument |
| `hook_target_dir(ToolName, Dir)` | `hook` | `str, str` | `primitive` | `hook-copilot` | Resolved target directory derived from tool `cwd`, `workingDirectory`, `possiblePaths`, or shell `cd`/`-C` segments |
| `shell_cmd(ToolName, SegmentIdx, Binary, Subcommand, Depth)` | `hook` | `str, int, str, str, int` | `primitive` | `hook-copilot` | Parsed shell command segment with normalized binary basename, first subcommand, and nesting depth |
| `shell_arg(ToolName, SegmentIdx, Index, Value)` | `hook` | `str, int, int, str` | `primitive` | `hook-copilot` | Unquoted argument or normalized short flag belonging to a parsed shell command segment |
| `shell_io(ToolName, SegmentIdx, Kind, Target)` | `hook` | `str, int, str, str` | `primitive` | `hook-copilot` | Shell pipeline sink or file redirection (`pipe`, `write`, `append`, `read`, `heredoc`) for a command segment |
| `shell_opaque(ToolName, Reason, Snippet)` | `hook` | `str, str, str` | `primitive` | `hook-copilot` | Unresolvable or dynamic shell construct (`dynamic_binary`, `eval`, `encoded_shell_pipe`, `unclosed_quote`, `depth_limit`, `file_arg_truncated`) |
| `shell_target_dir(ToolName, SegmentIdx, Dir)` | `hook` | `str, int, str` | `primitive` | `hook-copilot` | Effective resolved working directory for a specific shell command segment (tracking `cd`, `pushd`, `Set-Location`, `-C <dir>`, and tool `cwd`) |
| `session_edited(SessionId, File)` | `hook` | `str, str` | `primitive` | `hook-copilot` | File path modified during the active agent hook session |
| `session_test_run(SessionId, Command, Status)` | `hook` | `str, str, str` | `primitive` | `hook-copilot` | Completed shell command recorded during the active hook session (`ok` or `fail`) |

## Cross-Language Structured Data Relations

All three structured-data extractors (`json-manifest`, `yaml-manifest`, `toml-manifest`) emit a uniform line-accurate indexed tree schema so one law can audit JSON, YAML, and TOML files identically:

| Relation | Domain | Columns | Kind | Supported By | Description |
|---|---|---|---|---|---|
| `data_value(File, KeyPath, Value)` | `data` | `str, str, str` | `primitive` | `json-manifest`, `yaml-manifest`, `toml-manifest` | Flattened recursive wildcard key path (`a.b`, `items[].field`) and primitive value across JSON, YAML, and TOML |
| `data_doc(File, Line, DocIndex, RootPath, Kind)` | `data` | `str, int, int, str, str` | `primitive` | `json-manifest`, `yaml-manifest`, `toml-manifest` | Top-level document root (`$` for doc 0, `doc[N]` for subsequent multi-doc YAML documents) with 1-based line and value kind |
| `data_field(File, Line, ObjPath, Key, ChildPath, Kind)` | `data` | `str, int, str, str, str, str` | `primitive` | `json-manifest`, `yaml-manifest`, `toml-manifest` | Object or table key-value entry with 1-based key line, indexed parent path, child path, and value kind |
| `data_array_item(File, Line, ArrayPath, Index, ItemPath, Kind)` | `data` | `str, int, str, int, str, str` | `primitive` | `json-manifest`, `yaml-manifest`, `toml-manifest` | Indexed array or sequence element with 1-based line, 0-based index, `ArrayPath[Index]` item path, and value kind |
| `data_scalar(File, Line, NodePath, Value, Type)` | `data` | `str, int, str, str, str` | `primitive` | `json-manifest`, `yaml-manifest`, `toml-manifest` | Typed scalar leaf (`string`, `int`, `float`, `bool`, `null`, `datetime`) at an indexed node path with 1-based line |
| `data_parse_error(File, Line, Error)` | `data` | `str, int, str` | `primitive` | `json-manifest`, `yaml-manifest`, `toml-manifest` | Syntax error with 1-based line reported when a JSON, YAML, or TOML file fails to parse |

## Language-Specific Relations

Language-specific extractors emit prefixed relations when a law needs syntax or format structure that does not generalize across languages:

| Relation | Domain | Language | Columns | Description |
|---|---|---|---|---|
| `json_value(File, KeyPath, Value)` | `data` | `json` | `str, str, str` | Flattened recursive key path (`a.b`, `items[].field`) and primitive value from any JSON file |
| `json_parse_error(File, Error)` | `data` | `json` | `str, str` | JSON syntax error reported when a `.json` file fails to parse |
| `yaml_value(File, KeyPath, Value)` | `data` | `yaml` | `str, str, str` | Flattened recursive key path (`jobs.ci.steps[].run`, `doc[1].spec.containers[].image`) and primitive value from any YAML file |
| `yaml_parse_error(File, Error)` | `data` | `yaml` | `str, str` | YAML syntax error reported when a `.yml` or `.yaml` file fails to parse |
| `yaml_anchor(File, Line, NodePath, Name)` | `data` | `yaml` | `str, int, str, str` | YAML anchor declaration (`&name`) with 1-based line and indexed node path |
| `toml_value(File, KeyPath, Value)` | `data` | `toml` | `str, str, str` | Flattened recursive key path (`package.edition`, `dependencies.serde.version`) and primitive value from any TOML file |
| `toml_parse_error(File, Error)` | `data` | `toml` | `str, str` | TOML syntax error reported when a `.toml` file fails to parse |
| `rust_unsafe(File, Line, Col, Kind)` | `code` | `rust` | `str, int, int, str` | Rust `unsafe` block, function, trait, or impl item |
| `rust_glob_export(File, Line, Col, Path)` | `code` | `rust` | `str, int, int, str` | Rust `pub use ...::*` glob re-export |
| `rust_unit_return(File, Line, Col, Name)` | `code` | `rust` | `str, int, int, str` | Rust function with an explicit unit (`-> ()`) return type |
| `rust_macro_call(File, Line, Col, Macro, InTest)` | `code` | `rust` | `str, int, int, str, bool` | Rust macro invocation (`println!`, `todo!`, etc.) |
| `rust_struct_def(File, Line, Col, Name)` | `code` | `rust` | `str, int, int, str` | Rust `struct` item definition |
| `rust_const(File, Line, Col, Name, Type, InTest)` | `code` | `rust` | `str, int, int, str, str, bool` | Rust `const` or `static` declaration with normalized type string |
| `rust_def(File, Line, Col, Name, Kind, Visibility, InTest)` | `code` | `rust` | `str, int, int, str, str, str, bool` | Rust item definition (`fn`, `method`, `struct`, `enum`, `trait`, `type`, `const`, `static`) with visibility and test-context flag |
| `rust_mod(File, Line, Col, Name, IsInline, InTest)` | `code` | `rust` | `str, int, int, str, bool, bool` | Rust `mod` item declaration (inline or external file) with test-context flag |
| `rust_mod_stem(File, Line, Col, Stem)` | `code` | `rust` | `str, int, int, str` | External module name with its enclosing inline module directories, before its own `#[path]` override |
| `rust_attr_owner(File, AttrLine, AttrCol, OwnerLine, OwnerCol)` | `code` | `rust` | `str, int, int, int, int` | Links a Rust `attr` site to the item that owns it. Crate attributes have no item owner. |
| `rust_call_arg(File, Line, Col, Callee, ArgIndex, ArgKind, ArgText, InTest)` | `code` | `rust` | `str, int, int, str, int, str, str, bool` | Positional argument to a Rust function or method call with resolved callee, 0-based index, kind, and unquoted literal text |
| `rust_method_chain(File, Line, Col, Root, Method, FullChain, InTest)` | `code` | `rust` | `str, int, int, str, str, str, bool` | Full Rust method-call receiver chain preserving resolved root expression and intermediate methods |
| `rust_path_ref(File, Line, Col, Path, Context, IsBorrowed, CfgGuard)` | `code` | `rust` | `str, int, int, str, str, bool, str` | Alias-expanded Rust path reference (`use`, `fn_param`, `type`, `expr_path`) with borrow state and enclosing `#[cfg(...)]` guard |
| `ts_jsx_attr(File, Line, Col, Component, Attr, Value)` | `code` | `ts` | `str, int, int, str, str, str` | Quoted JSX values, braced string literals, and templates without substitutions retain their string value. Other expressions use `<expr>`. Spreads do not produce attribute rows. |
| `ts_global_access(File, Line, Col, Access)` | `code` | `ts` | `str, int, int, str` | Direct member of `window` or `globalThis`, including literal identifier keys in brackets |
| `ts_call_arg(File, Line, Col, Callee, ArgIndex, ArgKind, ArgText, InTest)` | `code` | `ts` | `str, int, int, str, int, str, str, bool` | Single-pass syntactic argument passed to a TypeScript/JavaScript function or method call (`string`, `int`, `bool`, `ident`, `path`, `expr`) |
| `process_spawn(File, Line, Col, Module, Api)` | `code` | `ts` | `str, int, int, str, str` | Statically resolved Node child_process call fact for `spawn`, `spawnSync`, `exec`, `execSync`, `execFile`, `execFileSync`, or `fork` |

## Rust attribute ownership

Join both coordinates on each side. For example, this finds only paths on external test modules and reports the attribute location:

```datalog
test_module_path(File, Line, Col, Path) :-
    attr(File, Line, Col, "path", Path),
    rust_attr_owner(File, Line, Col, ModLine, ModCol),
    rust_mod(File, ModLine, ModCol, _, false, true).
```

The owner position matches the existing declaration fact. For modules it starts at the first outer attribute if present. For functions it starts at the signature. An inner attribute belongs to its enclosing item, not the next declaration. The relation covers item attributes emitted by `attr`, without expanding macros or `cfg_attr`. Laws that do not request it incur no ownership rows.

`rust_mod_stem` uses the same declaration position as `rust_mod`. In `mod outer { #[path = "real.rs"] mod inner; }`, the stem is `outer/inner`. Resolve `real.rs` against that stem to get `outer/real.rs`. An enclosing inline module's `#[path]` replaces its directory name. Raw identifiers omit `r#` in the stem. The stem does not include the containing file's directory or infer a crate root. See `rust/mod-file-must-exist` in `examples/rust-guards.dl` for the `lib.rs` case.

## JavaScript and TypeScript member names

For calls, receiver paths, and global access, `obj["name"]` and `` obj[`name`] `` have the same dotted name as `obj.name`. The key must be a string literal or a template without substitutions whose decoded value is one JavaScript identifier. Parentheses around the key are allowed. Locations refer to the original source.

Lawgiver does not infer a member name from `obj[key]`, concatenate strings, or split `obj["a.b"]` into two members. A known method on an unknown receiver can still appear as `<expr>.method`. These facts describe syntax, not bindings or runtime targets.

## Static Process Spawn Fact

`process_spawn` is static evidence for source or hook parsing. It records a syntactic process or spawn intent. It does not include runtime argument expansion, shell expansion success, process start confirmation, process exit status, or result data.

Laws that inspect `process_spawn` must describe the static boundary. Dynamic binaries and unresolved shell constructs may not emit complete facts. Use hook shell relations only for payload evidence, never for a runtime claim.
