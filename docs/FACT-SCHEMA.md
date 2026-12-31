# Fact Schema

Extractors emit tuples into a typed relational schema defined in `crates/lawgiver-core/src/facts.rs` (`RELATION_CATALOG`). Datalog laws query these relations without coupling to a specific parser.

Run `lawgiver schema -r` to inspect the live JSON catalog of domains, built-in extractors, relations, `supportedBy` lists, and `missingIn` gaps.

Name a fact for the structure it describes, not for the extractor. Keep a specific term such as `jsx_attr` when it identifies the syntax. A shared name does not imply support in every extractor. Use `@lang` to limit a law to one language or join `file(File, Lang)` to select rows in a mixed-language law.

## Upgrading to fact schema 2

Lawgiver 1.0 changes the fact catalog, not the `.dl` grammar. Keep `@schema 1`. There are no aliases. The loader reports the law file, law ID and invalid relation before evaluation, including for negated facts. `diff` checks the current laws but can compare them with a base that uses the old catalog.

| Previous name | Replacement |
|---|---|
| `rust_def`, `rust_const`, `rust_mod`, `rust_mod_stem` | `symbol_decl`, `const_def`, `module_decl`, `module_stem` |
| `rust_unsafe`, `rust_method_receiver` | `unsafe_site`, `method_chain_link` |
| `rust_glob_export`, `rust_unit_return`, `rust_macro_call`, `rust_struct_def`, `rust_attr_owner`, `rust_method_chain`, `rust_path_ref` | Remove `rust_` |
| `rust_call_arg`, `ts_call_arg` | `call_arg` with [shared argument kinds](#call-arguments) |
| `ts_jsx_attr`, `ts_global_access` | `jsx_attr`, `global_object_member` |
| `md_frontmatter`, `md_frontmatter_error`, `md_link`, `md_code_span`, `md_fence`, `md_section`, `md_paragraph` | Replace `md_` with `text_` |
| `json_value`, `yaml_value`, `toml_value` | `data_value` |
| `json_parse_error`, `yaml_parse_error`, `toml_parse_error` | `data_parse_error`. Include the line as the second argument. Use `_` for an unused line. |
| `yaml_anchor` | `anchor_decl` |

Check the scope when replacing a format-specific fact. For example, join `file(File, "json")` to `data_parse_error(File, _, Error)` if the law must ignore YAML and TOML.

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
- `language_specific`: The `language` field identifies the producer language or format, for example `method_chain_link` in Rust or `anchor_decl` in YAML.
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
| `ts-oxc` | `code` | `ts` | `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs` | `attr`, `test_fn` |
| `c-ts` | `code` | `c` | `.c` | `import_type`, `await_in_loop`, `call_arg` |
| `cpp-ts` | `code` | `cpp` | `.cpp`, `.cxx`, `.cc`, `.hpp`, `.hxx`, `.hh`, `.h` (`.h` matches both `c` and `cpp`) | `import_type`, `call_arg` |
| `csharp-ts` | `code` | `csharp` | `.cs` | `import_type`, `call_arg` |
| `scala-ts` | `code` | `scala` | `.scala`, `.sc` | `import_type`, `await_in_loop`, `call_arg` |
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
| `import_resolution(File, Spec, Status, Target)` | `str, str, str, str` | `primitive` | `engine` | One result per distinct import request. `resolved` gives a workspace path. `declaration_only` gives a declaration path that can satisfy a type site but does not prove a runtime target. Declaration fallback adds no graph edges. Other statuses have an empty target. A relative miss is `unresolved_relative`. JS/TS distinguishes `unresolved_alias` (a specific path mapping), `external` (a bare package or Node built-in), and `unknown` (other misses). A catch-all mapping or `baseUrl` miss does not identify a local alias. Other languages use `unknown` for unclassified misses. |
| `import_cycle(FileA, FileB)` | `str, str` | `primitive` | `engine` | Computed by Tarjan SCC when two files participate in a dependency cycle |
| `import_cycle_representative(FileA, FileB)` | `str, str` | `primitive` | `engine` | First direct `import_cycle` edge per cyclic component in lexical path order, including self-loops. This uses the whole runtime graph, not a policy-filtered subset. |
| `scc(File, ComponentId)` | `str, int` | `primitive` | `engine` | Strongly connected component assignment for `import` edges |
| `source_reference(File, Owner, TargetFile, Target)` | `str, int, str, int` | `primitive` | `engine` | Possible reference edge. Owner zero denotes file scope. A negative ID denotes a group of possible targets. |
| `source_coverage(File, Complete)` | `str, bool` | `primitive` | `engine` | Whether the requested workspace supplies declaration evidence. False for targeted scans. |
| `dir_entry_count(Dir, Lang, DirectFiles, DirectSubdirs, TotalEntries)` | `str, str, int, int, int` | `primitive` | `engine` | Per-directory count of direct source files and non-empty immediate subdirectories for each language |
| `git_changed_file(File, Status)` | `str, str` | `primitive` | `engine` | Changed or untracked file from `<base>...HEAD` (`-r`), working tree `git status`, or `-G` (`A`, `M`, `D`, `R`, `?`) |
| `git_changed_line(File, Line)` | `str, int` | `primitive` | `engine` | 1-based added or modified line number from `<base>...HEAD` (`-r`) or `git diff -U0 HEAD` |
| `git_base_data_value(File, KeyPath, Value)` | `str, str, str` | `primitive` | `engine` | Structured data key-value leaf from the git base ref for changed JSON, JSONC, YAML, and TOML files |
| `law_param(LawId, Key, Value)` | `str, str, str` | `primitive` | `engine` | Configured parameter value from `[laws."<id>".params]` in `lawgiver.toml` (immutable on `@locked true` user laws) |
| `loaded_policy(RelPath)` | `str` | `primitive` | `engine` | Scan only. One repository-relative path with `/` separators per repo-layer file that contributes an active law after overrides, selection, and deduplication. A registry entry or `repo_file` alone does not prove a load. |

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
| `call_arg(File, Line, Col, Callee, ArgIndex, ArgKind, ArgText, InTest)` | `str, int, int, str, int, str, str, bool` | `primitive` | `rust-syn`, `ts-oxc` | `c-ts`, `cpp-ts`, `csharp-ts`, `scala-ts` | Positional argument with zero-based index, syntactic kind (`string`, `int`, `bool`, `ident`, `path`, `expr`) and normalized text. `int` includes a single unary minus. Floating-point literals such as `1.0` and `1e2` are `expr`. Rust method coordinates refer to the method name. |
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
| `import(File, Spec)` | `str, str` | `primitive` | All 6 `code` extractors | None | Module, crate, `#include`, `using`, or package import path. JavaScript and TypeScript include direct calls to `require` and Node loaders created with `createRequire(import.meta.url)`. See the loader rules below. |
| `import_type(File, Spec)` | `str, str` | `primitive` | `ts-oxc`, `rust-syn` | `c-ts`, `cpp-ts`, `csharp-ts`, `scala-ts` | Non-runtime import path (TypeScript `import type`, `export type`, inline types such as `import("./mod").T` and `typeof import("./mod")`, or inline Rust `#[cfg(test)]` imports). Included in `import_resolved` but excluded from `import_cycle`. A runtime import of the same specifier in the same TypeScript file takes precedence. |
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

### Call arguments

`call_arg` describes syntax, not a computed value. The index starts at zero and excludes the receiver. Rust method sites use the method name position. Only Rust and TypeScript/JavaScript emit this relation.

| Kind | `ArgText` |
|---|---|
| `string` | Decoded string literal, including a borrowed Rust string literal or a template without substitutions. A Rust character is not a string. |
| `int` | Integer spelling with at most one unary minus. Keep the radix and digit separators, but omit Rust type suffixes. `0xFEu8` and `0xFE` both give `0xFE`. |
| `bool` | `true` or `false` |
| `ident` | A single name as written. Do not expand import aliases. |
| `path` | A qualified name or static chain of named members rooted at a name. Keep Rust `::` and use `.` for members. `obj["key"]` gives `obj.key`. |
| `expr` | Other syntax, including `1.0`, `1e2`, `get().key`, dynamic indexing and spreads. The text is a source preview, not an identity. It uses up to 256 UTF-8 bytes with whitespace collapsed. |

## Cross-Language Text and Hook Relations

| Relation | Domain | Columns | Kind | Supported By | Description |
|---|---|---|---|---|---|
| `text_line(File, Line, Kind, Text)` | `text` | `str, int, str, str` | `primitive` | `text-markdown` | Neutral `heading` or `prose` line outside code fences with inline code stripped |
| `text_prose(File, Line, Col, Text)` | `text` | `str, int, int, str` | `primitive` | `text-markdown` | Visible source spans in headings and prose. Link labels remain. Code, link destinations, and entity syntax do not. The column identifies the span start, not a match inside it. |
| `text_frontmatter(File, Line, Key, Value)` | `text` | `str, int, str, str` | `primitive` | `text-markdown` | Parsed YAML frontmatter key/value pair from a Markdown document (one row per list item) |
| `text_frontmatter_error(File, Line, Error)` | `text` | `str, int, str` | `primitive` | `text-markdown` | YAML frontmatter syntax error or unclosed delimiter in a Markdown document |
| `text_link(File, Line, Label, Target, ResolvedPath)` | `text` | `str, int, str, str, str` | `primitive` | `text-markdown` | Local Markdown link or `@path` include with normalized repo-relative target path |
| `text_code_span(File, Line, Text)` | `text` | `str, int, str` | `primitive` | `text-markdown` | Inline backtick code span extracted from Markdown prose |
| `text_fence(File, Line, Indent, Lang, Content)` | `text` | `str, int, int, str, str` | `primitive` | `text-markdown` | Fenced code block with leading space count, info language tag, and raw content |
| `text_section(File, Line, Heading)` | `text` | `str, int, str` | `primitive` | `text-markdown` | Active ATX heading context for a non-empty Markdown body line |
| `text_paragraph(File, Line, Hash, Text)` | `text` | `str, int, str, str` | `primitive` | `text-markdown` | Normalized contiguous prose paragraph with a deterministic content hash |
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
| `session_event(Session, Sequence, Event, Tool, CallId)` | `hook` | `str, int, str, str, str` | `primitive` | `hook-copilot` | Persisted hook observation in session order. An empty host call ID cannot correlate a start and completion. |
| `session_event_path(Session, Sequence, Path)` | `hook` | `str, int, str` | `primitive` | `hook-copilot` | Path observed for this event. A path alone does not imply an edit. |
| `session_event_command(Session, Sequence, Command, Status)` | `hook` | `str, int, str, str` | `primitive` | `hook-copilot` | Command at this event. Status is `pending`, `ok`, `fail`, or `unknown`. |
| `powershell_command(Tool, Segment, Executable, Status)` | `hook` | `str, int, str, str` | `primitive` | `hook-copilot` | Lowercase command name per PowerShell segment. Status is `static` or `unknown`. |
| `powershell_arg(Tool, Segment, Index, Kind, Value)` | `hook` | `str, int, int, str, str` | `primitive` | `hook-copilot` | Zero-based argument. A `parameter` has a lowercase name without the leading dash. A `value` is a literal. |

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

These relations currently have one producer language or format:

| Relation | Domain | Language | Columns | Description |
|---|---|---|---|---|
| `anchor_decl(File, Line, NodePath, Name)` | `data` | `yaml` | `str, int, str, str` | YAML anchor declaration (`&name`) with 1-based line and indexed node path |
| `yaml_command(File, Path, Line, Col, Segment, Executable, Status)` | `data` | `yaml` | `str, str, int, int, int, str, str` | Command in a `run` scalar at an indexed YAML path. Line and column start at 1. `static` describes syntax, not execution. Treat `unknown` as insufficient evidence. |
| `yaml_command_arg(File, Path, Segment, Index, Arg)` | `data` | `yaml` | `str, str, int, int, str` | Argument after the executable, starting at index 0. Join on file, indexed path, and segment. |
| `unsafe_site(File, Line, Col, Kind)` | `code` | `rust` | `str, int, int, str` | Rust `unsafe` block, function, trait, or impl item |
| `glob_export(File, Line, Col, Path)` | `code` | `rust` | `str, int, int, str` | Rust `pub use ...::*` glob re-export |
| `unit_return(File, Line, Col, Name)` | `code` | `rust` | `str, int, int, str` | Rust function with an explicit unit (`-> ()`) return type |
| `macro_call(File, Line, Col, Macro, InTest)` | `code` | `rust` | `str, int, int, str, bool` | Rust macro invocation (`println!`, `todo!`, etc.) |
| `struct_def(File, Line, Col, Name)` | `code` | `rust` | `str, int, int, str` | Rust `struct` item definition |
| `const_def(File, Line, Col, Name, Type, InTest)` | `code` | `rust` | `str, int, int, str, str, bool` | Rust `const` or `static` declaration with normalized type string |
| `symbol_decl(File, Line, Col, Name, Kind, Visibility, InTest)` | `code` | `rust` | `str, int, int, str, str, str, bool` | Rust item definition (`fn`, `method`, `struct`, `enum`, `trait`, `type`, `const`, `static`) with visibility and test-context flag |
| `module_decl(File, Line, Col, Name, IsInline, InTest)` | `code` | `rust` | `str, int, int, str, bool, bool` | Rust `mod` item declaration (inline or external file) with test-context flag |
| `module_stem(File, Line, Col, Stem)` | `code` | `rust` | `str, int, int, str` | External module name with its enclosing inline module directories, before its own `#[path]` override |
| `attr_owner(File, AttrLine, AttrCol, OwnerLine, OwnerCol)` | `code` | `rust` | `str, int, int, int, int` | Links a Rust `attr` site to the item that owns it. Crate attributes have no item owner. |
| `conditional_attr(File, Line, Col, AttrLine, AttrCol, Name)` | `code` | `rust` | `str, int, int, int, int, str` | Attribute path inside a Rust `cfg_attr`, linked to the outer attribute site |
| `method_chain(File, Line, Col, Root, Method, FullChain, InTest)` | `code` | `rust` | `str, int, int, str, str, str, bool` | Full Rust method-call receiver chain preserving resolved root expression and intermediate methods |
| `method_chain_link(File, Line, Col, ReceiverLine, ReceiverCol)` | `code` | `rust` | `str, int, int, int, int` | Links a method to the [preceding method](#rust-method-receivers) in the same receiver chain |
| `path_ref(File, Line, Col, Path, Context, IsBorrowed, CfgGuard)` | `code` | `rust` | `str, int, int, str, str, bool, str` | Alias-expanded Rust path reference (`use`, `fn_param`, `type`, `expr_path`) with borrow state and enclosing `#[cfg(...)]` guard |
| `cfg_requirement(File, Line, Col, Option, Enabled)` | `code` | `rust` | `str, int, int, str, bool` | Rust `cfg` option (`name` or `key=value`) required on or off by enclosing guards at a `path_ref` site |
| `import_site(File, Line, Col, Spec, Kind)` | `code` | `ts` | `str, int, int, str, str` | Start of a declaration, re-export, import expression or recognized loader call with a static request. `Kind` is `type` or `value` at this site, even when another site uses the same specifier. Join to `import_resolution` on both `File` and `Spec`. |
| `imported_call(File, Line, Col, Spec, Imported, Local, Member, InTest)` | `code` | `ts` | `str, int, int, str, str, str, str, bool` | Direct call or single static member call on a named value import. `Member` is empty for a direct call. |
| `jsx_attr(File, Line, Col, Component, Attr, Value)` | `code` | `ts` | `str, int, int, str, str, str` | Quoted JSX values, braced string literals, and templates without substitutions retain their string value. Other expressions use `<expr>`. Spreads do not produce attribute rows. |
| `jsx_spread(File, Line, Col, Component)` | `code` | `ts` | `str, int, int, str` | One site per JSX spread. No property names or values are inferred. |
| `literal_context(File, Line, Col, Kind, Owner, Name, Value)` | `code` | `ts` | `str, int, int, str, str, str, str` | `string`, static `template`, or nonempty `fragment` of an interpolated template. The direct owner is `variable`, `property`, `call`, `jsx_attr`, or `other`. `Name` is empty when unknown. No substitution is evaluated. |
| `global_object_member(File, Line, Col, Access)` | `code` | `ts` | `str, int, int, str` | Direct member of `window` or `globalThis`, including literal identifier keys in brackets |
| `process_spawn(File, Line, Col, Module, Api)` | `code` | `ts` | `str, int, int, str, str` | Statically resolved Node child_process call fact for `spawn`, `spawnSync`, `exec`, `execSync`, `execFile`, `execFileSync`, or `fork` |

## Rust cfg requirements

Join `cfg_requirement` to `path_ref` by file, line and column. Use it instead of searching `CfgGuard` for a required option. That string preserves the original flattened format, not the grouping of nested predicates.

`Option` is a flag name or a key and decoded string value separated by the first `=`. `Enabled` is `true` for a required option and `false` for an excluded option. For example, `#[cfg(not(any(a, not(b))))]` requires `a` off and `b` on. No row means the extractor did not prove a requirement.

Enclosing `#[cfg]` attributes and `all` combine requirements. `any` keeps only requirements common to its alternatives. `not` reverses the polarity and exchanges `all` with `any`. This is a structural check within one file. It does not expand macros or `cfg_attr`, follow external modules, infer equivalent targets, or solve correlations between separate predicates.

## Rust method receivers

For `opts.write(true).read(true).open(path)`, the links go from `open` to `read` and from `read` to `write`. Both sites use the method name position from `call_arg` and `method_chain`, not the start of the expression from `method_call`. Join by file, line and column even when both calls are on one line.

```datalog
write_then_open(File, Line, Col, Path) :-
    call_arg(File, Line, Col, "open", 0, "string", Path, false),
    method_chain_link(File, Line, Col, PrevLine, PrevCol),
    call_arg(File, PrevLine, PrevCol, "write", 0, "bool", "true", false).
```

This matches an immediate `.write(true).open("config.json")`. Follow another link for each intervening method. The extractor skips parentheses, groups, references, `?` and `.await`. It does not follow variables, fields or calls inside arguments. The links describe syntax, not receiver types or final option values. Only laws that request the relation need these rows.

## Rust attribute ownership

Join both coordinates on each side. For example, this finds only paths on external test modules and reports the attribute location:

```datalog
test_module_path(File, Line, Col, Path) :-
    attr(File, Line, Col, "path", Path),
    attr_owner(File, Line, Col, ModLine, ModCol),
    module_decl(File, ModLine, ModCol, _, false, true).
```

The owner position matches the existing declaration fact. For modules it starts at the first outer attribute if present. For functions it starts at the signature. An inner attribute belongs to its enclosing item, not the next declaration. The relation covers item attributes emitted by `attr`, without expanding macros or `cfg_attr`. Laws that do not request it incur no ownership rows.

Rust `attr` records direct attributes at the `#`, including those on local bindings, fields, and enum variants. Each direct `allow` or `expect` also emits one `suppression`. For `#[cfg_attr(test, allow(dead_code))]`, `attr` records `cfg_attr` and `conditional_attr` records `allow`. The extractor does not evaluate `test` or emit an unconditional `suppression` for the nested attribute.

`conditional_attr` reports each attribute that a `cfg_attr` could apply, without evaluating the condition. For `#[cfg_attr(test, cfg_attr(unix, tool::check), doc = "allow")]`, the two names are `tool::check` and `doc`. The extractor skips the conditions, nested wrappers and argument contents. It removes `r#` from path segments. It does not resolve aliases or expand macros.

`Line` and `Col` locate the nested path. `AttrLine` and `AttrCol` locate the outermost `#` for joins with `attr` or `attr_owner`. The relation covers the same sites as Rust `attr`, including crate attributes. Only laws that request it parse the payloads. The direct `attr`, `suppression` and `ignored_test` facts do not change.

`module_stem` uses the same declaration position as `module_decl`. In `mod outer { #[path = "real.rs"] mod inner; }`, the stem is `outer/inner`. Resolve `real.rs` against that stem to get `outer/real.rs`. An enclosing inline module's `#[path]` replaces its directory name. Raw identifiers omit `r#` in the stem. The stem does not include the containing file's directory or infer a crate root. See `rust/mod-file-must-exist` in `examples/rust-guards.dl` for the `lib.rs` case.

## JavaScript and TypeScript member names

For calls, receiver paths, and global access, `obj["name"]` and `` obj[`name`] `` have the same dotted name as `obj.name`. The key must be a string literal or a template without substitutions whose decoded value is one JavaScript identifier. Parentheses around the key are allowed. Locations refer to the original source.

Lawgiver does not infer a member name from `obj[key]`, concatenate strings, or split `obj["a.b"]` into two members. A known method on an unknown receiver can still appear as `<expr>.method`. These facts describe syntax, not bindings or runtime targets.

## JavaScript and TypeScript loader calls

For `import`, a loader call must have one string literal or a template without substitutions. The extractor recognizes the unshadowed CommonJS `require` and Node loaders based at `import.meta.url`. Import `createRequire` from `node:module` or `module` by name, with an optional alias, or access it on a default or namespace import. Call the loader directly, as in `createRequire(import.meta.url)("./panel.cjs")`, or use a variable, as in `const load = createRequire(import.meta.url); load("./panel.cjs")`.

Local value declarations hide outer bindings. The extractor follows traversal order, not runtime control flow. It ignores calls through a variable before its loader initializer or after a write. It does not follow copies of the loader, other base paths, or loader methods such as `require.resolve`.

## Calls on named imports

For `import { client as api } from "sdk"; api.send(data)`, `imported_call` records `"sdk", "client", "api", "send"` at the start of the call. `call` still records `api.send`. An import may follow the call in the file.

Match `Spec` and `Imported` to check the original name. To report a member call, use `concat(Local, ".", Member, Callee)` instead of requesting all `call` rows. For a direct call, report `Local`. If you need another fact at the same site, join by file, line and column, not just the local name.

The TypeScript and JavaScript extractor emits this fact only on demand. It uses named value imports and the static member rules above. It omits shadowed or conflicting names, type-only imports and files with parse errors. It does not follow assignments, re-exports across files, default or namespace imports, `require`, or nested member paths. `Spec` is the written module specifier, not a resolved file. The fact does not prove which code runs.

## Static Process Spawn Fact

`process_spawn` is static evidence for source or hook parsing. It records a syntactic process or spawn intent. It does not include runtime argument expansion, shell expansion success, process start confirmation, process exit status, or result data.

Laws that inspect `process_spawn` must describe the static boundary. Dynamic binaries and unresolved shell constructs may not emit complete facts. Use hook shell relations only for payload evidence, never for a runtime claim.
