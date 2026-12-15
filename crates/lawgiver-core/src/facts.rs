use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::intern::{StringInterner, SymbolId};

// Canonical language-agnostic relation names shared by all extractors.
pub const REL_FILE: &str = "file";
pub const REL_LINE_COUNT: &str = "line_count";
pub const REL_DEF: &str = "def";
pub const REL_CALL: &str = "call";
pub const REL_METHOD_CALL: &str = "method_call";
pub const REL_CALL_EDGE: &str = "call_edge";
pub const REL_IMPORT: &str = "import";
pub const REL_IMPORT_TYPE: &str = "import_type";
pub const REL_IMPORT_SYMBOL: &str = "import_symbol";
pub const REL_EXPORT: &str = "export";
pub const REL_FN_META: &str = "fn_meta";
pub const REL_LOOP_STMT: &str = "loop_stmt";
pub const REL_LOOP_CALL: &str = "loop_call";
pub const REL_AWAIT_IN_LOOP: &str = "await_in_loop";
pub const REL_ATTR: &str = "attr";
pub const REL_COMMENT: &str = "comment";
pub const REL_STRING_LIT: &str = "string_lit";
pub const REL_TEST_FN: &str = "test_fn";
pub const REL_SUPPRESSION: &str = "suppression";
pub const REL_IGNORED_TEST: &str = "ignored_test";
pub const REL_TEXT_LINE: &str = "text_line";
pub const REL_MD_FRONTMATTER: &str = "md_frontmatter";
pub const REL_MD_FRONTMATTER_ERROR: &str = "md_frontmatter_error";
pub const REL_MD_LINK: &str = "md_link";
pub const REL_MD_CODE_SPAN: &str = "md_code_span";
pub const REL_MD_FENCE: &str = "md_fence";
pub const REL_MD_SECTION: &str = "md_section";
pub const REL_MD_PARAGRAPH: &str = "md_paragraph";
pub const REL_REPO_FILE: &str = "repo_file";
pub const REL_DATA_VALUE: &str = "data_value";
pub const REL_DATA_DOC: &str = "data_doc";
pub const REL_DATA_FIELD: &str = "data_field";
pub const REL_DATA_ARRAY_ITEM: &str = "data_array_item";
pub const REL_DATA_SCALAR: &str = "data_scalar";
pub const REL_DATA_PARSE_ERROR: &str = "data_parse_error";
pub const REL_JSON_VALUE: &str = "json_value";
pub const REL_JSON_PARSE_ERROR: &str = "json_parse_error";
pub const REL_YAML_VALUE: &str = "yaml_value";
pub const REL_YAML_PARSE_ERROR: &str = "yaml_parse_error";
pub const REL_YAML_ANCHOR: &str = "yaml_anchor";
pub const REL_TOML_VALUE: &str = "toml_value";
pub const REL_TOML_PARSE_ERROR: &str = "toml_parse_error";
pub const REL_HOOK_EVENT: &str = "hook_event";
pub const REL_HOOK_COMMAND: &str = "hook_command";
pub const REL_HOOK_PATH: &str = "hook_path";
pub const REL_HOOK_ARG: &str = "hook_arg";
pub const REL_HOOK_TARGET_DIR: &str = "hook_target_dir";
pub const REL_SHELL_CMD: &str = "shell_cmd";
pub const REL_SHELL_ARG: &str = "shell_arg";
pub const REL_SHELL_IO: &str = "shell_io";
pub const REL_SHELL_OPAQUE: &str = "shell_opaque";
pub const REL_SESSION_EDITED: &str = "session_edited";
pub const REL_SESSION_TEST_RUN: &str = "session_test_run";
pub const REL_GIT_CHANGED_FILE: &str = "git_changed_file";
pub const REL_GIT_CHANGED_LINE: &str = "git_changed_line";
pub const REL_GIT_BASE_DATA_VALUE: &str = "git_base_data_value";
pub const REL_IMPORT_RESOLVED: &str = "import_resolved";
pub const REL_IMPORT_CYCLE: &str = "import_cycle";
pub const REL_SCC: &str = "scc";
pub const REL_DIR_ENTRY_COUNT: &str = "dir_entry_count";

// Namespaced language-specific relation names.
pub const REL_RUST_UNSAFE: &str = "rust_unsafe";
pub const REL_RUST_GLOB_EXPORT: &str = "rust_glob_export";
pub const REL_RUST_UNIT_RETURN: &str = "rust_unit_return";
pub const REL_RUST_MACRO_CALL: &str = "rust_macro_call";
pub const REL_RUST_STRUCT_DEF: &str = "rust_struct_def";
pub const REL_RUST_CONST: &str = "rust_const";
pub const REL_RUST_DEF: &str = "rust_def";
pub const REL_RUST_MOD: &str = "rust_mod";
pub const REL_RUST_CALL_ARG: &str = "rust_call_arg";
pub const REL_RUST_METHOD_CHAIN: &str = "rust_method_chain";
pub const REL_RUST_PATH_REF: &str = "rust_path_ref";
pub const REL_TS_JSX_ATTR: &str = "ts_jsx_attr";
pub const REL_TS_GLOBAL_ACCESS: &str = "ts_global_access";
pub const REL_TS_CALL_ARG: &str = "ts_call_arg";
pub const REL_PROCESS_SPAWN: &str = "process_spawn";

/// Relations emitted directly by the workspace/graph engine rather than a per-file extractor.
pub const ENGINE_PRODUCER_ID: &str = "engine";
pub const ENGINE_RELATIONS: &[&str] = &[
    REL_REPO_FILE,
    REL_IMPORT_RESOLVED,
    REL_IMPORT_CYCLE,
    REL_SCC,
    REL_DIR_ENTRY_COUNT,
    REL_GIT_CHANGED_FILE,
    REL_GIT_CHANGED_LINE,
    REL_GIT_BASE_DATA_VALUE,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationDomain {
    Workspace,
    Code,
    Text,
    Data,
    Hook,
}

impl RelationDomain {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Code => "code",
            Self::Text => "text",
            Self::Data => "data",
            Self::Hook => "hook",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationScope {
    Global,
    CrossLanguage,
    LanguageSpecific,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationKind {
    Primitive,
    Normalized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ColumnType {
    Str,
    Int,
    Bool,
}

impl ColumnType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Str => "str",
            Self::Int => "int",
            Self::Bool => "bool",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ColumnSpec {
    pub name: &'static str,
    #[serde(rename = "type")]
    pub ty: ColumnType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainSpec {
    pub id: RelationDomain,
    pub description: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelationSpec {
    pub name: &'static str,
    pub domain: RelationDomain,
    pub scope: RelationScope,
    pub kind: RelationKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<&'static str>,
    pub columns: &'static [ColumnSpec],
    pub description: &'static str,
}

impl RelationSpec {
    pub fn signature(&self) -> String {
        let cols: Vec<&str> = self.columns.iter().map(|c| c.name).collect();
        format!("{}({})", self.name, cols.join(", "))
    }

    pub fn column_types(&self) -> String {
        let types: Vec<&str> = self.columns.iter().map(|c| c.ty.as_str()).collect();
        types.join(", ")
    }
}

pub static DOMAIN_CATALOG: &[DomainSpec] = &[
    DomainSpec {
        id: RelationDomain::Workspace,
        description: "Repository-wide file inventory, file metadata, and import graph relations",
    },
    DomainSpec {
        id: RelationDomain::Code,
        description:
            "Source-code AST, call-graph, comment, and normalized test/suppression relations",
    },
    DomainSpec {
        id: RelationDomain::Text,
        description: "Prose and heading relations extracted from Markdown and plain-text documents",
    },
    DomainSpec {
        id: RelationDomain::Data,
        description: "Structured configuration and manifest data relations (JSON, YAML, TOML)",
    },
    DomainSpec {
        id: RelationDomain::Hook,
        description: "Runtime agent and CLI hook tool-call payload relations",
    },
];

const fn col(name: &'static str, ty: ColumnType) -> ColumnSpec {
    ColumnSpec { name, ty }
}

pub static RELATION_CATALOG: &[RelationSpec] = &[
    // Workspace / global relations
    RelationSpec {
        name: REL_FILE,
        domain: RelationDomain::Workspace,
        scope: RelationScope::Global,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[col("File", ColumnType::Str), col("Lang", ColumnType::Str)],
        description: "Every scanned file with normalized `/` path and language tag",
    },
    RelationSpec {
        name: REL_LINE_COUNT,
        domain: RelationDomain::Workspace,
        scope: RelationScope::Global,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[col("File", ColumnType::Str), col("Lines", ColumnType::Int)],
        description: "Total line count for file-size laws",
    },
    RelationSpec {
        name: REL_REPO_FILE,
        domain: RelationDomain::Workspace,
        scope: RelationScope::Global,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[col("RelPath", ColumnType::Str)],
        description: "Normalized `/` relative path for every live non-ignored file in the workspace",
    },
    RelationSpec {
        name: REL_IMPORT_RESOLVED,
        domain: RelationDomain::Workspace,
        scope: RelationScope::Global,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("FromFile", ColumnType::Str),
            col("TargetFile", ColumnType::Str),
        ],
        description: "Intra-repository import edge resolved against workspace files, tsconfig path aliases, and Rust crate/super/self module paths",
    },
    RelationSpec {
        name: REL_DIR_ENTRY_COUNT,
        domain: RelationDomain::Workspace,
        scope: RelationScope::Global,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("Dir", ColumnType::Str),
            col("Lang", ColumnType::Str),
            col("DirectFiles", ColumnType::Int),
            col("DirectSubdirs", ColumnType::Int),
            col("TotalEntries", ColumnType::Int),
        ],
        description: "Per-directory count of direct source files and non-empty immediate subdirectories for each language",
    },
    RelationSpec {
        name: REL_IMPORT_CYCLE,
        domain: RelationDomain::Workspace,
        scope: RelationScope::Global,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[col("FileA", ColumnType::Str), col("FileB", ColumnType::Str)],
        description: "Computed by Tarjan SCC when two files participate in a dependency cycle",
    },
    RelationSpec {
        name: REL_SCC,
        domain: RelationDomain::Workspace,
        scope: RelationScope::Global,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("ComponentId", ColumnType::Int),
        ],
        description: "Strongly connected component assignment for `import` edges",
    },
    RelationSpec {
        name: REL_GIT_CHANGED_FILE,
        domain: RelationDomain::Workspace,
        scope: RelationScope::Global,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Status", ColumnType::Str),
        ],
        description: "Working-tree modified or untracked file from `git status --porcelain` (`A`, `M`, `D`, `R`, `?`)",
    },
    RelationSpec {
        name: REL_GIT_CHANGED_LINE,
        domain: RelationDomain::Workspace,
        scope: RelationScope::Global,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
        ],
        description: "1-based added or modified line number from `git diff -U0 HEAD`",
    },
    RelationSpec {
        name: REL_GIT_BASE_DATA_VALUE,
        domain: RelationDomain::Workspace,
        scope: RelationScope::Global,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("KeyPath", ColumnType::Str),
            col("Value", ColumnType::Str),
        ],
        description: "Structured data key-value leaf from the git base ref for changed JSON/YAML/TOML files",
    },
    // Cross-language code relations (primitives)
    RelationSpec {
        name: REL_DEF,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Name", ColumnType::Str),
        ],
        description: "Top-level or nested function, method, or symbol definition",
    },
    RelationSpec {
        name: REL_CALL,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Callee", ColumnType::Str),
            col("InTest", ColumnType::Bool),
        ],
        description: "Function or qualified call expression (`InTest` marks test context)",
    },
    RelationSpec {
        name: REL_METHOD_CALL,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Method", ColumnType::Str),
            col("Receiver", ColumnType::Str),
            col("InTest", ColumnType::Bool),
        ],
        description: "Receiver method call (for example `unwrap`, `expect`, `handle`)",
    },
    RelationSpec {
        name: REL_CALL_EDGE,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("Caller", ColumnType::Str),
            col("Callee", ColumnType::Str),
        ],
        description: "Intra-procedural call graph edge for reachability queries",
    },
    RelationSpec {
        name: REL_IMPORT,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[col("File", ColumnType::Str), col("Spec", ColumnType::Str)],
        description: "Module, crate, or package import path",
    },
    RelationSpec {
        name: REL_IMPORT_TYPE,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[col("File", ColumnType::Str), col("Spec", ColumnType::Str)],
        description: "Compile-time-only type import path (`import type` / `export type`); included in `import_resolved` but excluded from runtime `import_cycle`",
    },
    RelationSpec {
        name: REL_IMPORT_SYMBOL,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Spec", ColumnType::Str),
            col("Symbol", ColumnType::Str),
        ],
        description: "Imported symbol name (`*` for namespace, glob, or header imports)",
    },
    RelationSpec {
        name: REL_EXPORT,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Name", ColumnType::Str),
            col("Kind", ColumnType::Str),
        ],
        description: "Publicly exported symbol (`fn`, `type`, `const`, `default`, or `reexport`)",
    },
    RelationSpec {
        name: REL_FN_META,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Name", ColumnType::Str),
            col("IsAsync", ColumnType::Bool),
            col("IsExported", ColumnType::Bool),
            col("ParamCount", ColumnType::Int),
            col("BodyLines", ColumnType::Int),
        ],
        description: "Function metadata: async flag, export visibility, parameter count, and body line span",
    },
    RelationSpec {
        name: REL_LOOP_STMT,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Depth", ColumnType::Int),
            col("Kind", ColumnType::Str),
        ],
        description: "Loop statement (`for`, `while`, `loop`, `do_while`, `foreach`) with 1-based nesting depth",
    },
    RelationSpec {
        name: REL_LOOP_CALL,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Callee", ColumnType::Str),
            col("Depth", ColumnType::Int),
            col("InTest", ColumnType::Bool),
        ],
        description: "Function or method call occurring inside a loop at nesting depth >= 1",
    },
    RelationSpec {
        name: REL_AWAIT_IN_LOOP,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Depth", ColumnType::Int),
        ],
        description: "Sequential `await` / `co_await` expression occurring inside a loop",
    },
    RelationSpec {
        name: REL_ATTR,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Name", ColumnType::Str),
            col("Args", ColumnType::Str),
        ],
        description: "Language attribute or decorator",
    },
    RelationSpec {
        name: REL_COMMENT,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Text", ColumnType::Str),
        ],
        description: "Line or block comment text",
    },
    RelationSpec {
        name: REL_STRING_LIT,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Value", ColumnType::Str),
        ],
        description: "String literal value",
    },
    // Cross-language code relations (normalized convenience mappings)
    RelationSpec {
        name: REL_TEST_FN,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Normalized,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Name", ColumnType::Str),
        ],
        description: "Test function or test case registration",
    },
    RelationSpec {
        name: REL_SUPPRESSION,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Normalized,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Text", ColumnType::Str),
        ],
        description: "Lint suppression (`#[allow(...)]`, `eslint-disable`, `@ts-ignore`)",
    },
    RelationSpec {
        name: REL_IGNORED_TEST,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Normalized,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Name", ColumnType::Str),
        ],
        description: "Skipped or ignored test (`#[ignore]`, `it.skip`, `test.skip`)",
    },
    // Text domain relations
    RelationSpec {
        name: REL_TEXT_LINE,
        domain: RelationDomain::Text,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Kind", ColumnType::Str),
            col("Text", ColumnType::Str),
        ],
        description: "Neutral `heading` or `prose` line outside code fences with inline code stripped",
    },
    RelationSpec {
        name: REL_MD_FRONTMATTER,
        domain: RelationDomain::Text,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Key", ColumnType::Str),
            col("Value", ColumnType::Str),
        ],
        description: "Parsed YAML frontmatter key/value pair from a Markdown document (one row per list item)",
    },
    RelationSpec {
        name: REL_MD_FRONTMATTER_ERROR,
        domain: RelationDomain::Text,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Error", ColumnType::Str),
        ],
        description: "YAML frontmatter syntax error or unclosed delimiter in a Markdown document",
    },
    RelationSpec {
        name: REL_MD_LINK,
        domain: RelationDomain::Text,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Label", ColumnType::Str),
            col("Target", ColumnType::Str),
            col("ResolvedPath", ColumnType::Str),
        ],
        description: "Local Markdown link or `@path` include with normalized repo-relative target path",
    },
    RelationSpec {
        name: REL_MD_CODE_SPAN,
        domain: RelationDomain::Text,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Text", ColumnType::Str),
        ],
        description: "Inline backtick code span extracted from Markdown prose",
    },
    RelationSpec {
        name: REL_MD_FENCE,
        domain: RelationDomain::Text,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Indent", ColumnType::Int),
            col("Lang", ColumnType::Str),
            col("Content", ColumnType::Str),
        ],
        description: "Fenced code block with leading space count, info language tag, and raw content",
    },
    RelationSpec {
        name: REL_MD_SECTION,
        domain: RelationDomain::Text,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Heading", ColumnType::Str),
        ],
        description: "Active ATX heading context for a non-empty Markdown body line",
    },
    RelationSpec {
        name: REL_MD_PARAGRAPH,
        domain: RelationDomain::Text,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Hash", ColumnType::Str),
            col("Text", ColumnType::Str),
        ],
        description: "Normalized contiguous prose paragraph with a deterministic content hash",
    },
    // Data domain relations (cross-format across JSON, YAML, TOML)
    RelationSpec {
        name: REL_DATA_VALUE,
        domain: RelationDomain::Data,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("KeyPath", ColumnType::Str),
            col("Value", ColumnType::Str),
        ],
        description: "Flattened recursive key path (`a.b`, `items[].field`) and primitive scalar value across JSON, YAML, and TOML",
    },
    RelationSpec {
        name: REL_DATA_DOC,
        domain: RelationDomain::Data,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("DocIndex", ColumnType::Int),
            col("RootPath", ColumnType::Str),
            col("Kind", ColumnType::Str),
        ],
        description: "Root document node with 0-based document index (`$` for doc 0, `doc[N]` for multi-doc YAML) and value kind",
    },
    RelationSpec {
        name: REL_DATA_FIELD,
        domain: RelationDomain::Data,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("ObjPath", ColumnType::Str),
            col("Key", ColumnType::Str),
            col("ChildPath", ColumnType::Str),
            col("Kind", ColumnType::Str),
        ],
        description: "Object/mapping/table entry linking parent node path and key to indexed child path, value kind, and source line",
    },
    RelationSpec {
        name: REL_DATA_ARRAY_ITEM,
        domain: RelationDomain::Data,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("ArrayPath", ColumnType::Str),
            col("Index", ColumnType::Int),
            col("ItemPath", ColumnType::Str),
            col("Kind", ColumnType::Str),
        ],
        description: "Array/sequence element linking parent array path and 0-based index to indexed item path, value kind, and source line",
    },
    RelationSpec {
        name: REL_DATA_SCALAR,
        domain: RelationDomain::Data,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("NodePath", ColumnType::Str),
            col("Value", ColumnType::Str),
            col("Type", ColumnType::Str),
        ],
        description: "Scalar leaf value at canonical indexed node path with exact source line and scalar type (`string`, `int`, `float`, `bool`, `null`, `datetime`)",
    },
    RelationSpec {
        name: REL_DATA_PARSE_ERROR,
        domain: RelationDomain::Data,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Error", ColumnType::Str),
        ],
        description: "Syntax or parse error reported for any JSON, YAML, or TOML file with 1-based line number",
    },
    // Data domain relations (format-specific)
    RelationSpec {
        name: REL_JSON_VALUE,
        domain: RelationDomain::Data,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("json"),
        columns: &[
            col("File", ColumnType::Str),
            col("KeyPath", ColumnType::Str),
            col("Value", ColumnType::Str),
        ],
        description: "Flattened recursive key path (`a.b`, `items[].field`) and primitive value from any JSON file",
    },
    RelationSpec {
        name: REL_JSON_PARSE_ERROR,
        domain: RelationDomain::Data,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("json"),
        columns: &[col("File", ColumnType::Str), col("Error", ColumnType::Str)],
        description: "JSON syntax error reported when a `.json` file fails to parse",
    },
    RelationSpec {
        name: REL_YAML_VALUE,
        domain: RelationDomain::Data,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("yaml"),
        columns: &[
            col("File", ColumnType::Str),
            col("KeyPath", ColumnType::Str),
            col("Value", ColumnType::Str),
        ],
        description: "Flattened recursive key path (`a.b`, `items[].field`) and primitive value from any YAML file",
    },
    RelationSpec {
        name: REL_YAML_PARSE_ERROR,
        domain: RelationDomain::Data,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("yaml"),
        columns: &[col("File", ColumnType::Str), col("Error", ColumnType::Str)],
        description: "YAML syntax error reported when a `.yml` or `.yaml` file fails to parse",
    },
    RelationSpec {
        name: REL_YAML_ANCHOR,
        domain: RelationDomain::Data,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("yaml"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("NodePath", ColumnType::Str),
            col("Name", ColumnType::Str),
        ],
        description: "YAML anchor definition (`&name`) with source line and canonical node path",
    },
    RelationSpec {
        name: REL_TOML_VALUE,
        domain: RelationDomain::Data,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("toml"),
        columns: &[
            col("File", ColumnType::Str),
            col("KeyPath", ColumnType::Str),
            col("Value", ColumnType::Str),
        ],
        description: "Flattened recursive key path (`a.b`, `items[].field`) and primitive value from any TOML file",
    },
    RelationSpec {
        name: REL_TOML_PARSE_ERROR,
        domain: RelationDomain::Data,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("toml"),
        columns: &[col("File", ColumnType::Str), col("Error", ColumnType::Str)],
        description: "TOML syntax error reported when a `.toml` file fails to parse",
    },
    // Hook domain relations
    RelationSpec {
        name: REL_HOOK_EVENT,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("EventName", ColumnType::Str),
            col("ToolName", ColumnType::Str),
        ],
        description: "Copilot CLI hook event name and target tool",
    },
    RelationSpec {
        name: REL_HOOK_COMMAND,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("ToolName", ColumnType::Str),
            col("Command", ColumnType::Str),
        ],
        description: "Shell or process command string inside a hook payload",
    },
    RelationSpec {
        name: REL_HOOK_PATH,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[col("ToolName", ColumnType::Str), col("Path", ColumnType::Str)],
        description: "Normalized file path targeted by a hook payload",
    },
    RelationSpec {
        name: REL_HOOK_ARG,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("ToolName", ColumnType::Str),
            col("Key", ColumnType::Str),
            col("Value", ColumnType::Str),
        ],
        description: "Flattened `tool_input` key/value argument",
    },
    RelationSpec {
        name: REL_HOOK_TARGET_DIR,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("ToolName", ColumnType::Str),
            col("Dir", ColumnType::Str),
        ],
        description: "Resolved target directory where a hook tool invocation or command operates",
    },
    RelationSpec {
        name: REL_SHELL_CMD,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("ToolName", ColumnType::Str),
            col("SegmentIdx", ColumnType::Int),
            col("Binary", ColumnType::Str),
            col("Subcommand", ColumnType::Str),
            col("Depth", ColumnType::Int),
        ],
        description: "Parsed shell command segment with normalized binary basename, first subcommand, and nesting depth",
    },
    RelationSpec {
        name: REL_SHELL_ARG,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("ToolName", ColumnType::Str),
            col("SegmentIdx", ColumnType::Int),
            col("Index", ColumnType::Int),
            col("Value", ColumnType::Str),
        ],
        description: "Unquoted argument or normalized short flag belonging to a parsed shell command segment",
    },
    RelationSpec {
        name: REL_SHELL_IO,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("ToolName", ColumnType::Str),
            col("SegmentIdx", ColumnType::Int),
            col("Kind", ColumnType::Str),
            col("Target", ColumnType::Str),
        ],
        description: "Shell pipeline sink or file redirection (`pipe`, `write`, `append`, `read`, `heredoc`) for a command segment",
    },
    RelationSpec {
        name: REL_SHELL_OPAQUE,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("ToolName", ColumnType::Str),
            col("Reason", ColumnType::Str),
            col("Snippet", ColumnType::Str),
        ],
        description: "Unresolvable or dynamic shell construct (`dynamic_binary`, `eval`, `encoded_shell_pipe`, `unclosed_quote`, `depth_limit`)",
    },
    RelationSpec {
        name: REL_SESSION_EDITED,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("SessionId", ColumnType::Str),
            col("File", ColumnType::Str),
        ],
        description: "File path modified during the active agent hook session",
    },
    RelationSpec {
        name: REL_SESSION_TEST_RUN,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("SessionId", ColumnType::Str),
            col("Command", ColumnType::Str),
            col("Status", ColumnType::Str),
        ],
        description: "Completed shell command recorded during the active hook session (`ok` or `fail`)",
    },
    // Language-specific code relations: Rust
    RelationSpec {
        name: REL_RUST_UNSAFE,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("rust"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Kind", ColumnType::Str),
        ],
        description: "Rust `unsafe` block, function, trait, or impl item",
    },
    RelationSpec {
        name: REL_RUST_GLOB_EXPORT,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("rust"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Path", ColumnType::Str),
        ],
        description: "Rust `pub use ...::*` glob re-export",
    },
    RelationSpec {
        name: REL_RUST_UNIT_RETURN,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("rust"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Name", ColumnType::Str),
        ],
        description: "Rust function with an explicit unit (`-> ()`) return type",
    },
    RelationSpec {
        name: REL_RUST_MACRO_CALL,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("rust"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Macro", ColumnType::Str),
            col("InTest", ColumnType::Bool),
        ],
        description: "Rust macro invocation (`println!`, `todo!`, etc.)",
    },
    RelationSpec {
        name: REL_RUST_STRUCT_DEF,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("rust"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Name", ColumnType::Str),
        ],
        description: "Rust `struct` item definition",
    },
    RelationSpec {
        name: REL_RUST_CONST,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("rust"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Name", ColumnType::Str),
            col("Type", ColumnType::Str),
            col("InTest", ColumnType::Bool),
        ],
        description: "Rust `const` or `static` declaration with normalized type string",
    },
    RelationSpec {
        name: REL_RUST_DEF,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("rust"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Name", ColumnType::Str),
            col("Kind", ColumnType::Str),
            col("Visibility", ColumnType::Str),
            col("InTest", ColumnType::Bool),
        ],
        description: "Rust item definition (`fn`, `method`, `struct`, `enum`, `trait`, `type`, `const`, `static`) with visibility and test-context flag",
    },
    RelationSpec {
        name: REL_RUST_MOD,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("rust"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Name", ColumnType::Str),
            col("IsInline", ColumnType::Bool),
            col("InTest", ColumnType::Bool),
        ],
        description: "Rust `mod` item declaration (`mod foo;` vs inline `mod foo { ... }`) with test-context flag",
    },
    RelationSpec {
        name: REL_RUST_CALL_ARG,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("rust"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Callee", ColumnType::Str),
            col("ArgIndex", ColumnType::Int),
            col("ArgKind", ColumnType::Str),
            col("ArgText", ColumnType::Str),
            col("InTest", ColumnType::Bool),
        ],
        description: "Function or method call argument with 0-based index, syntactic kind (`string`, `int`, `bool`, `ident`, `path`, `expr`), and normalized text",
    },
    RelationSpec {
        name: REL_RUST_METHOD_CHAIN,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("rust"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Root", ColumnType::Str),
            col("Method", ColumnType::Str),
            col("FullChain", ColumnType::Str),
            col("InTest", ColumnType::Bool),
        ],
        description: "Full Rust method-call receiver chain preserving root expression and intermediate method calls",
    },
    RelationSpec {
        name: REL_RUST_PATH_REF,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("rust"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Path", ColumnType::Str),
            col("Context", ColumnType::Str),
            col("IsBorrowed", ColumnType::Bool),
            col("CfgGuard", ColumnType::Str),
        ],
        description: "Alias-expanded Rust path reference (`use`, `fn_param`, `type`, `expr_path`) with borrow state and enclosing `#[cfg(...)]` guard",
    },
    // Language-specific code relations: TypeScript / JSX
    RelationSpec {
        name: REL_TS_JSX_ATTR,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("ts"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Component", ColumnType::Str),
            col("Attr", ColumnType::Str),
            col("Value", ColumnType::Str),
        ],
        description: "JSX element attribute name and value",
    },
    RelationSpec {
        name: REL_TS_GLOBAL_ACCESS,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("ts"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Access", ColumnType::Str),
        ],
        description: "Access to browser or Node global object (`window.*`, `document.*`, `process.env`)",
    },
    RelationSpec {
        name: REL_TS_CALL_ARG,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("ts"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Callee", ColumnType::Str),
            col("ArgIndex", ColumnType::Int),
            col("ArgKind", ColumnType::Str),
            col("ArgText", ColumnType::Str),
            col("InTest", ColumnType::Bool),
        ],
        description: "Single-pass syntactic argument passed to a TypeScript/JavaScript function or method call (`string`, `int`, `bool`, `ident`, `expr`)",
    },
    RelationSpec {
        name: REL_PROCESS_SPAWN,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("ts"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Module", ColumnType::Str),
            col("Api", ColumnType::Str),
        ],
        description: "Statically resolved Node child_process API call",
    },
];

pub fn relation_spec(name: &str) -> Option<&'static RelationSpec> {
    RELATION_CATALOG.iter().find(|spec| spec.name == name)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RawValue {
    Bool(bool),
    Int(i64),
    Str(String),
}

impl RawValue {
    pub fn str(value: impl Into<String>) -> Self {
        Self::Str(value.into())
    }

    pub fn int(value: i64) -> Self {
        Self::Int(value)
    }

    pub fn bool(value: bool) -> Self {
        Self::Bool(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RawFact {
    pub relation: String,
    pub args: Vec<RawValue>,
}

impl RawFact {
    pub fn new(relation: impl Into<String>, args: Vec<RawValue>) -> Self {
        Self {
            relation: relation.into(),
            args,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFacts {
    pub path: String,
    pub language: String,
    pub extractor_id: String,
    pub extractor_version: String,
    pub content_hash: String,
    pub facts: Vec<RawFact>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FactValue {
    Sym(SymbolId),
    Int(i64),
    Bool(bool),
}

impl FactValue {
    pub fn as_str<'a>(&self, interner: &'a StringInterner) -> Option<&'a str> {
        match self {
            FactValue::Sym(id) => Some(interner.resolve(*id)),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            FactValue::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn display(&self, interner: &StringInterner) -> String {
        match self {
            FactValue::Sym(id) => interner.resolve(*id).to_owned(),
            FactValue::Int(n) => n.to_string(),
            FactValue::Bool(b) => b.to_string(),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct FactDatabase {
    pub interner: StringInterner,
    relations: BTreeMap<String, BTreeSet<Vec<FactValue>>>,
}

impl FactDatabase {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn intern_raw(&mut self, value: &RawValue) -> FactValue {
        match value {
            RawValue::Str(s) => FactValue::Sym(self.interner.intern(s)),
            RawValue::Int(n) => FactValue::Int(*n),
            RawValue::Bool(b) => FactValue::Bool(*b),
        }
    }

    pub fn insert_raw(&mut self, fact: &RawFact) -> bool {
        let tuple: Vec<FactValue> = fact.args.iter().map(|v| self.intern_raw(v)).collect();
        self.relations
            .entry(fact.relation.clone())
            .or_default()
            .insert(tuple)
    }

    pub fn insert_file_facts(&mut self, file_facts: &FileFacts) {
        for fact in &file_facts.facts {
            self.insert_raw(fact);
        }
    }

    pub fn insert_tuple(&mut self, relation: &str, tuple: Vec<FactValue>) -> bool {
        self.relations
            .entry(relation.to_owned())
            .or_default()
            .insert(tuple)
    }

    pub fn relation(&self, name: &str) -> Option<&BTreeSet<Vec<FactValue>>> {
        self.relations.get(name)
    }

    pub fn relation_names(&self) -> Vec<&str> {
        self.relations.keys().map(String::as_str).collect()
    }

    pub fn total_facts(&self) -> usize {
        self.relations.values().map(BTreeSet::len).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relation_catalog_invariants_hold() {
        let mut seen = BTreeSet::new();
        for spec in RELATION_CATALOG {
            assert!(
                seen.insert(spec.name),
                "duplicate relation in RELATION_CATALOG: {}",
                spec.name
            );
            assert!(
                !spec.columns.is_empty(),
                "relation {} must declare at least one column",
                spec.name
            );
            assert!(
                !spec.description.trim().is_empty(),
                "relation {} must include a description",
                spec.name
            );
            match spec.scope {
                RelationScope::LanguageSpecific => assert!(
                    spec.language.is_some(),
                    "language-specific relation {} must set `language`",
                    spec.name
                ),
                RelationScope::Global | RelationScope::CrossLanguage => assert!(
                    spec.language.is_none(),
                    "non-language-specific relation {} must not set `language`",
                    spec.name
                ),
            }
        }

        for engine_rel in ENGINE_RELATIONS {
            let spec = relation_spec(engine_rel)
                .unwrap_or_else(|| panic!("missing engine relation {engine_rel} in catalog"));
            assert_eq!(spec.domain, RelationDomain::Workspace);
            assert_eq!(spec.scope, RelationScope::Global);
        }

        let domains: BTreeSet<RelationDomain> = DOMAIN_CATALOG.iter().map(|d| d.id).collect();
        assert_eq!(domains.len(), 5);
        for spec in RELATION_CATALOG {
            assert!(domains.contains(&spec.domain));
        }
    }
}
