use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::intern::{StringInterner, SymbolId};

// Canonical language-agnostic relation names shared by all extractors.
pub const REL_FILE: &str = "file";
pub const REL_LINE_COUNT: &str = "line_count";
pub const REL_DEF: &str = "def";
pub const REL_CALL: &str = "call";
pub const REL_METHOD_CALL: &str = "method_call";
pub const REL_CALL_EDGE: &str = "call_edge";
pub const REL_CALL_SITE: &str = "call_site";
pub const REL_IMPORT: &str = "import";
pub const REL_IMPORT_SITE: &str = "import_site";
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
pub const REL_TEST_CONTEXT: &str = "test_context";
pub const REL_TEST_FN: &str = "test_fn";
pub const REL_SUPPRESSION: &str = "suppression";
pub const REL_IGNORED_TEST: &str = "ignored_test";
pub const REL_TEXT_LINE: &str = "text_line";
pub const REL_TEXT_PROSE: &str = "text_prose";
pub const REL_LOADED_POLICY: &str = "loaded_policy";
pub const REL_TEXT_FRONTMATTER: &str = "text_frontmatter";
pub const REL_TEXT_FRONTMATTER_ERROR: &str = "text_frontmatter_error";
pub const REL_TEXT_LINK: &str = "text_link";
pub const REL_TEXT_CODE_SPAN: &str = "text_code_span";
pub const REL_TEXT_FENCE: &str = "text_fence";
pub const REL_TEXT_SECTION: &str = "text_section";
pub const REL_TEXT_PARAGRAPH: &str = "text_paragraph";
pub const REL_REPO_FILE: &str = "repo_file";
pub const REL_DATA_VALUE: &str = "data_value";
pub const REL_DATA_DOC: &str = "data_doc";
pub const REL_DATA_FIELD: &str = "data_field";
pub const REL_DATA_ARRAY_ITEM: &str = "data_array_item";
pub const REL_DATA_SCALAR: &str = "data_scalar";
pub const REL_YAML_COMMAND: &str = "yaml_command";
pub const REL_YAML_COMMAND_ARG: &str = "yaml_command_arg";
pub const REL_DATA_PARSE_ERROR: &str = "data_parse_error";
pub const REL_ANCHOR_DECL: &str = "anchor_decl";
pub const REL_HOOK_EVENT: &str = "hook_event";
pub const REL_HOOK_COMMAND: &str = "hook_command";
pub const REL_HOOK_PATH: &str = "hook_path";
pub const REL_HOOK_ARG: &str = "hook_arg";
pub const REL_HOOK_TARGET_DIR: &str = "hook_target_dir";
pub const REL_SHELL_CMD: &str = "shell_cmd";
pub const REL_SHELL_ARG: &str = "shell_arg";
pub const REL_SHELL_IO: &str = "shell_io";
pub const REL_SHELL_OPAQUE: &str = "shell_opaque";
pub const REL_SHELL_TARGET_DIR: &str = "shell_target_dir";
pub const REL_LAW_PARAM: &str = "law_param";
pub const REL_SESSION_EDITED: &str = "session_edited";
pub const REL_SESSION_EVENT: &str = "session_event";
pub const REL_SESSION_EVENT_PATH: &str = "session_event_path";
pub const REL_SESSION_EVENT_COMMAND: &str = "session_event_command";
pub const REL_POWERSHELL_COMMAND: &str = "powershell_command";
pub const REL_POWERSHELL_ARG: &str = "powershell_arg";
pub const REL_SESSION_TEST_RUN: &str = "session_test_run";
pub const REL_GIT_CHANGED_FILE: &str = "git_changed_file";
pub const REL_GIT_CHANGED_LINE: &str = "git_changed_line";
pub const REL_GIT_BASE_DATA_VALUE: &str = "git_base_data_value";
pub const REL_IMPORT_RESOLVED: &str = "import_resolved";
pub const REL_IMPORT_RESOLUTION: &str = "import_resolution";
pub const REL_IMPORT_CYCLE: &str = "import_cycle";
pub const REL_IMPORT_CYCLE_REPRESENTATIVE: &str = "import_cycle_representative";
pub const REL_SCC: &str = "scc";
pub const REL_DIR_ENTRY_COUNT: &str = "dir_entry_count";

// Additional structural facts. The catalog records which extractors support them.
pub const REL_UNSAFE_SITE: &str = "unsafe_site";
pub const REL_GLOB_EXPORT: &str = "glob_export";
pub const REL_UNIT_RETURN: &str = "unit_return";
pub const REL_MACRO_CALL: &str = "macro_call";
pub const REL_STRUCT_DEF: &str = "struct_def";
pub const REL_CONST_DEF: &str = "const_def";
pub const REL_SYMBOL_DECL: &str = "symbol_decl";
pub const REL_MODULE_DECL: &str = "module_decl";
pub const REL_MODULE_STEM: &str = "module_stem";
pub const REL_ATTR_OWNER: &str = "attr_owner";
pub const REL_CONDITIONAL_ATTR: &str = "conditional_attr";
pub const REL_CALL_ARG: &str = "call_arg";
pub const REL_METHOD_CHAIN: &str = "method_chain";
pub const REL_METHOD_CHAIN_LINK: &str = "method_chain_link";
pub const REL_PATH_REF: &str = "path_ref";
pub const REL_CFG_REQUIREMENT: &str = "cfg_requirement";
pub const REL_IMPORTED_CALL: &str = "imported_call";
pub const REL_JSX_ATTR: &str = "jsx_attr";
pub const REL_JSX_SPREAD: &str = "jsx_spread";
pub const REL_LITERAL_CONTEXT: &str = "literal_context";
pub const REL_GLOBAL_OBJECT_MEMBER: &str = "global_object_member";
pub const REL_PROCESS_SPAWN: &str = "process_spawn";
pub const REL_SOURCE_REFERENCE: &str = "source_reference";
pub const REL_SOURCE_COVERAGE: &str = "source_coverage";

/// Per-file source evidence shared by the built-in code extractors.
pub const SOURCE_RELATIONS: &[&str] = &[
    "source_symbol",
    "source_mention",
    "source_unit",
    "source_body",
    "source_binding",
    "source_read",
    "source_write",
    "source_statement",
    "source_entry",
    "source_successor",
];

/// Relations emitted directly by the workspace/graph engine rather than a per-file extractor.
pub const ENGINE_PRODUCER_ID: &str = "engine";
pub const ENGINE_RELATIONS: &[&str] = &[
    REL_SOURCE_REFERENCE,
    REL_SOURCE_COVERAGE,
    REL_REPO_FILE,
    REL_LOADED_POLICY,
    REL_LAW_PARAM,
    REL_IMPORT_RESOLVED,
    REL_IMPORT_RESOLUTION,
    REL_IMPORT_CYCLE,
    REL_IMPORT_CYCLE_REPRESENTATIVE,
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

macro_rules! source_relation {
    ($name:expr, $description:literal, $($column:literal : $ty:ident),+) => {
        RelationSpec {
            name: $name,
            domain: RelationDomain::Code,
            scope: RelationScope::CrossLanguage,
            kind: RelationKind::Primitive,
            language: None,
            columns: &[col("File", ColumnType::Str), $(col($column, ColumnType::$ty)),+],
            description: $description,
        }
    };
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
        name: REL_LOADED_POLICY,
        domain: RelationDomain::Workspace,
        scope: RelationScope::Global,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[col("RelPath", ColumnType::Str)],
        description: "Repository policy file contributing at least one active law to this scan",
    },
    RelationSpec {
        name: REL_LAW_PARAM,
        domain: RelationDomain::Workspace,
        scope: RelationScope::Global,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("LawId", ColumnType::Str),
            col("Key", ColumnType::Str),
            col("Value", ColumnType::Str),
        ],
        description: "Configured key/value parameter for a law injected from `[laws.\"<id>\".params]` in `lawgiver.toml`",
    },
    RelationSpec {
        name: REL_IMPORT_RESOLUTION,
        domain: RelationDomain::Workspace,
        scope: RelationScope::Global,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Spec", ColumnType::Str),
            col("Status", ColumnType::Str),
            col("Target", ColumnType::Str),
        ],
        description: "Workspace import result: resolved or declaration_only with a target, otherwise unresolved_relative, unresolved_alias, external or unknown with an empty target.",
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
        name: REL_IMPORT_CYCLE_REPRESENTATIVE,
        domain: RelationDomain::Workspace,
        scope: RelationScope::Global,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[col("FileA", ColumnType::Str), col("FileB", ColumnType::Str)],
        description: "Lexicographically first direct import_cycle edge per cyclic component",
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
        name: REL_CALL_SITE,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Callee", ColumnType::Str),
            col("OwnerLine", ColumnType::Int),
            col("OwnerCol", ColumnType::Int),
        ],
        description: "Call expression and its enclosing definition site in the same file. Callee is not a resolved definition.",
    },
    RelationSpec {
        name: REL_IMPORT,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[col("File", ColumnType::Str), col("Spec", ColumnType::Str)],
        description: "Module, crate, or package import path, including static JavaScript and TypeScript calls to `require` and Node loaders created with `createRequire(import.meta.url)`",
    },
    RelationSpec {
        name: REL_IMPORT_TYPE,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[col("File", ColumnType::Str), col("Spec", ColumnType::Str)],
        description: "Compile-time-only import path, including TypeScript `import type`, `export type`, and inline import types. Included in `import_resolved` but excluded from runtime `import_cycle`",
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
        name: REL_TEST_CONTEXT,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Normalized,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("InTest", ColumnType::Bool),
        ],
        description: "Lexical test context at def, call, method_call and string_lit positions",
    },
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
        name: REL_TEXT_PROSE,
        domain: RelationDomain::Text,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Text", ColumnType::Str),
        ],
        description: "Visible prose span at its original source position",
    },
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
        name: REL_TEXT_FRONTMATTER,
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
        name: REL_TEXT_FRONTMATTER_ERROR,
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
        name: REL_TEXT_LINK,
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
        name: REL_TEXT_CODE_SPAN,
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
        name: REL_TEXT_FENCE,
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
        name: REL_TEXT_SECTION,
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
        name: REL_TEXT_PARAGRAPH,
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
        name: REL_YAML_COMMAND,
        domain: RelationDomain::Data,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("yaml"),
        columns: &[
            col("File", ColumnType::Str),
            col("Path", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Segment", ColumnType::Int),
            col("Executable", ColumnType::Str),
            col("Status", ColumnType::Str),
        ],
        description: "Command in a YAML run scalar at its source location. Status is static or unknown, never runtime evidence.",
    },
    RelationSpec {
        name: REL_YAML_COMMAND_ARG,
        domain: RelationDomain::Data,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("yaml"),
        columns: &[
            col("File", ColumnType::Str),
            col("Path", ColumnType::Str),
            col("Segment", ColumnType::Int),
            col("Index", ColumnType::Int),
            col("Arg", ColumnType::Str),
        ],
        description: "Zero-based argument after the executable in a YAML run command segment.",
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
        name: REL_ANCHOR_DECL,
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
        description: "Unresolvable or dynamic shell construct (`dynamic_binary`, `eval`, `encoded_shell_pipe`, `unclosed_quote`, `depth_limit`, `file_arg_truncated`)",
    },
    RelationSpec {
        name: REL_SHELL_TARGET_DIR,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("ToolName", ColumnType::Str),
            col("SegmentIdx", ColumnType::Int),
            col("Dir", ColumnType::Str),
        ],
        description: "Effective target directory for a specific parsed shell or structured-exec command segment",
    },
    RelationSpec {
        name: REL_POWERSHELL_COMMAND,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("Tool", ColumnType::Str),
            col("Segment", ColumnType::Int),
            col("Executable", ColumnType::Str),
            col("Status", ColumnType::Str),
        ],
        description: "Lowercase PowerShell command per segment with static or unknown syntax.",
    },
    RelationSpec {
        name: REL_POWERSHELL_ARG,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("Tool", ColumnType::Str),
            col("Segment", ColumnType::Int),
            col("Index", ColumnType::Int),
            col("Kind", ColumnType::Str),
            col("Value", ColumnType::Str),
        ],
        description: "PowerShell parameter name or literal value in argument order, starting at zero.",
    },
    RelationSpec {
        name: REL_SESSION_EVENT,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("Session", ColumnType::Str),
            col("Sequence", ColumnType::Int),
            col("Event", ColumnType::Str),
            col("Tool", ColumnType::Str),
            col("CallId", ColumnType::Str),
        ],
        description: "Hook observation in session order. A missing host call ID is an empty string.",
    },
    RelationSpec {
        name: REL_SESSION_EVENT_PATH,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("Session", ColumnType::Str),
            col("Sequence", ColumnType::Int),
            col("Path", ColumnType::Str),
        ],
        description: "Path associated with a hook observation, not necessarily a write.",
    },
    RelationSpec {
        name: REL_SESSION_EVENT_COMMAND,
        domain: RelationDomain::Hook,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("Session", ColumnType::Str),
            col("Sequence", ColumnType::Int),
            col("Command", ColumnType::Str),
            col("Status", ColumnType::Str),
        ],
        description: "Observed command and result: pending, ok, fail or unknown.",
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
        name: REL_UNSAFE_SITE,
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
        name: REL_GLOB_EXPORT,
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
        name: REL_UNIT_RETURN,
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
        name: REL_MACRO_CALL,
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
        name: REL_STRUCT_DEF,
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
        name: REL_CONST_DEF,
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
        name: REL_SYMBOL_DECL,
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
        name: REL_MODULE_DECL,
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
        name: REL_MODULE_STEM,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("rust"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Stem", ColumnType::Str),
        ],
        description: "External Rust module name prefixed by enclosing inline module directories, before its own #[path] override",
    },
    RelationSpec {
        name: REL_ATTR_OWNER,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("rust"),
        columns: &[
            col("File", ColumnType::Str),
            col("AttrLine", ColumnType::Int),
            col("AttrCol", ColumnType::Int),
            col("OwnerLine", ColumnType::Int),
            col("OwnerCol", ColumnType::Int),
        ],
        description: "Links a Rust `attr` site to its item's declaration site, excluding crate attributes",
    },
    RelationSpec {
        name: REL_CONDITIONAL_ATTR,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("rust"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("AttrLine", ColumnType::Int),
            col("AttrCol", ColumnType::Int),
            col("Name", ColumnType::Str),
        ],
        description: "Rust attribute path inside `cfg_attr` with its outer attribute site, without evaluating the condition",
    },
    RelationSpec {
        name: REL_CALL_ARG,
        domain: RelationDomain::Code,
        scope: RelationScope::CrossLanguage,
        kind: RelationKind::Primitive,
        language: None,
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
        name: REL_METHOD_CHAIN,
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
        name: REL_METHOD_CHAIN_LINK,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("rust"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("ReceiverLine", ColumnType::Int),
            col("ReceiverCol", ColumnType::Int),
        ],
        description: "Links a Rust method name to the immediately preceding method name in its receiver chain",
    },
    RelationSpec {
        name: REL_PATH_REF,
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
    RelationSpec {
        name: REL_CFG_REQUIREMENT,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("rust"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Option", ColumnType::Str),
            col("Enabled", ColumnType::Bool),
        ],
        description: "Rust `cfg` option (`name` or `key=value`) required on or off by enclosing guards at a `path_ref` site",
    },
    // Language-specific code relations: TypeScript / JSX
    RelationSpec {
        name: REL_IMPORT_SITE,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("ts"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Spec", ColumnType::Str),
            col("Kind", ColumnType::Str),
        ],
        description: "Static module request at the declaration, call or import expression, with per-site kind `type` or `value`",
    },
    RelationSpec {
        name: REL_IMPORTED_CALL,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("ts"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Spec", ColumnType::Str),
            col("Imported", ColumnType::Str),
            col("Local", ColumnType::Str),
            col("Member", ColumnType::Str),
            col("InTest", ColumnType::Bool),
        ],
        description: "Call on a named value import, with its original and local names. Member is empty for a direct call.",
    },
    RelationSpec {
        name: REL_LITERAL_CONTEXT,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("ts"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Kind", ColumnType::Str),
            col("Owner", ColumnType::Str),
            col("Name", ColumnType::Str),
            col("Value", ColumnType::Str),
        ],
        description: "String, static template or literal fragment with its syntactic owner",
    },
    RelationSpec {
        name: REL_JSX_SPREAD,
        domain: RelationDomain::Code,
        scope: RelationScope::LanguageSpecific,
        kind: RelationKind::Primitive,
        language: Some("ts"),
        columns: &[
            col("File", ColumnType::Str),
            col("Line", ColumnType::Int),
            col("Col", ColumnType::Int),
            col("Component", ColumnType::Str),
        ],
        description: "JSX spread attribute site without assumptions about supplied properties",
    },
    RelationSpec {
        name: REL_JSX_ATTR,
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
        description: "JSX attribute with quoted or braced string or static template value. Other expressions use `<expr>`.",
    },
    RelationSpec {
        name: REL_GLOBAL_OBJECT_MEMBER,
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
        description: "Direct member of `window` or `globalThis`, including literal identifier keys in brackets",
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
    source_relation!("source_unit", "Source language and completeness of declaration evidence",
        "Lang":Str, "Complete":Bool),
    source_relation!("source_symbol", "Declaration identity, access and export evidence",
        "Id":Int, "Line":Int, "Col":Int, "Name":Str, "Kind":Str, "Access":Str, "Exported":Bool, "Receiver":Str),
    source_relation!("source_mention", "Identifier use in a declaration or the file scope (owner zero)",
        "Owner":Int, "Point":Int, "Name":Str, "Receiver":Str),
    RelationSpec {
        name: REL_SOURCE_REFERENCE,
        domain: RelationDomain::Workspace,
        scope: RelationScope::Global,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[
            col("File", ColumnType::Str),
            col("Owner", ColumnType::Int),
            col("TargetFile", ColumnType::Str),
            col("Target", ColumnType::Int),
        ],
        description: "Possible reference edge. Zero is file scope and negative IDs are groups of possible targets.",
    },
    RelationSpec {
        name: REL_SOURCE_COVERAGE,
        domain: RelationDomain::Workspace,
        scope: RelationScope::Global,
        kind: RelationKind::Primitive,
        language: None,
        columns: &[col("File", ColumnType::Str), col("Complete", ColumnType::Bool)],
        description: "Declaration coverage of the configured workspace for this file",
    },
    source_relation!("source_body", "Body identity and completeness of local evidence",
        "Body":Int, "Complete":Bool),
    source_relation!("source_binding", "Lexical binding introduced at a statement",
        "Body":Int, "Point":Int, "Id":Int, "Line":Int, "Col":Int, "Name":Str),
    source_relation!("source_read", "Possible read of a binding or escape beyond local analysis",
        "Body":Int, "Point":Int, "Id":Int, "Escaped":Bool),
    source_relation!("source_write", "Definite initialization or assignment to a binding",
        "Body":Int, "Point":Int, "Id":Int, "Line":Int, "Col":Int, "Initial":Bool),
    source_relation!("source_statement", "Statement location in a body",
        "Body":Int, "Point":Int, "Line":Int, "Col":Int),
    source_relation!("source_entry", "First executable point of a body",
        "Body":Int, "Point":Int),
    source_relation!("source_successor", "Possible next point in the same body",
        "Body":Int, "From":Int, "To":Int),
];

pub fn relation_spec(name: &str) -> Option<&'static RelationSpec> {
    RELATION_CATALOG.iter().find(|spec| spec.name == name)
}

/// Returns true when `name` is a known non-hook relation whose column 0 is a workspace-relative
/// `File` path, making column-0 static path-filter pushdown sound.
pub fn relation_has_file_col0(name: &str) -> bool {
    relation_spec(name).is_some_and(|spec| {
        spec.domain != RelationDomain::Hook
            && spec.columns.first().is_some_and(|c| c.name == "File")
    })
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

/// Compact sorted relation storage avoiding per-tuple heap allocations for fixed arities 1..=8.
///
/// Tuples are stored lexicographically sorted and deduplicated, giving O(log N) exact membership
/// checks (`contains`) and O(log N) column-0 range scans (`range_by_col0`) with minimal drop cost.
#[derive(Debug, Default, Clone)]
pub struct FactRelation {
    storage: RelationStorage,
}

#[derive(Debug, Default, Clone)]
enum RelationStorage {
    #[default]
    Empty,
    Arity1(Vec<[FactValue; 1]>),
    Arity2(Vec<[FactValue; 2]>),
    Arity3(Vec<[FactValue; 3]>),
    Arity4(Vec<[FactValue; 4]>),
    Arity5(Vec<[FactValue; 5]>),
    Arity6(Vec<[FactValue; 6]>),
    Arity7(Vec<[FactValue; 7]>),
    Arity8(Vec<[FactValue; 8]>),
    General(Vec<Vec<FactValue>>),
}

pub enum FactRelationIter<'a> {
    Empty,
    Arity1(std::slice::Iter<'a, [FactValue; 1]>),
    Arity2(std::slice::Iter<'a, [FactValue; 2]>),
    Arity3(std::slice::Iter<'a, [FactValue; 3]>),
    Arity4(std::slice::Iter<'a, [FactValue; 4]>),
    Arity5(std::slice::Iter<'a, [FactValue; 5]>),
    Arity6(std::slice::Iter<'a, [FactValue; 6]>),
    Arity7(std::slice::Iter<'a, [FactValue; 7]>),
    Arity8(std::slice::Iter<'a, [FactValue; 8]>),
    General(std::slice::Iter<'a, Vec<FactValue>>),
}

impl<'a> Iterator for FactRelationIter<'a> {
    type Item = &'a [FactValue];

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::Arity1(it) => it.next().map(|a| a.as_slice()),
            Self::Arity2(it) => it.next().map(|a| a.as_slice()),
            Self::Arity3(it) => it.next().map(|a| a.as_slice()),
            Self::Arity4(it) => it.next().map(|a| a.as_slice()),
            Self::Arity5(it) => it.next().map(|a| a.as_slice()),
            Self::Arity6(it) => it.next().map(|a| a.as_slice()),
            Self::Arity7(it) => it.next().map(|a| a.as_slice()),
            Self::Arity8(it) => it.next().map(|a| a.as_slice()),
            Self::General(it) => it.next().map(Vec::as_slice),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Empty => (0, Some(0)),
            Self::Arity1(it) => it.size_hint(),
            Self::Arity2(it) => it.size_hint(),
            Self::Arity3(it) => it.size_hint(),
            Self::Arity4(it) => it.size_hint(),
            Self::Arity5(it) => it.size_hint(),
            Self::Arity6(it) => it.size_hint(),
            Self::Arity7(it) => it.size_hint(),
            Self::Arity8(it) => it.size_hint(),
            Self::General(it) => it.size_hint(),
        }
    }
}

impl ExactSizeIterator for FactRelationIter<'_> {}

impl<'a> IntoIterator for &'a FactRelation {
    type Item = &'a [FactValue];
    type IntoIter = FactRelationIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

macro_rules! range_col0_fixed {
    ($rows:expr, $col0:expr, $variant:ident) => {{
        let start = $rows.partition_point(|row| row[0] < $col0);
        if start >= $rows.len() || $rows[start][0] != $col0 {
            FactRelationIter::Empty
        } else {
            let end = start + $rows[start..].partition_point(|row| row[0] == $col0);
            FactRelationIter::$variant($rows[start..end].iter())
        }
    }};
}

#[inline]
fn gallop_col0_end<const N: usize>(rows: &[[FactValue; N]], start: usize) -> usize {
    let val = rows[start][0];
    let mut step = 1usize;
    let mut hi = start + 1;
    while hi < rows.len() && rows[hi][0] == val {
        step <<= 1;
        hi = start.saturating_add(step).min(rows.len());
    }
    let lo = start + (step >> 1);
    lo + rows[lo..hi].partition_point(|r| r[0] == val)
}

impl FactRelation {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn len(&self) -> usize {
        match &self.storage {
            RelationStorage::Empty => 0,
            RelationStorage::Arity1(v) => v.len(),
            RelationStorage::Arity2(v) => v.len(),
            RelationStorage::Arity3(v) => v.len(),
            RelationStorage::Arity4(v) => v.len(),
            RelationStorage::Arity5(v) => v.len(),
            RelationStorage::Arity6(v) => v.len(),
            RelationStorage::Arity7(v) => v.len(),
            RelationStorage::Arity8(v) => v.len(),
            RelationStorage::General(v) => v.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn iter(&self) -> FactRelationIter<'_> {
        match &self.storage {
            RelationStorage::Empty => FactRelationIter::Empty,
            RelationStorage::Arity1(v) => FactRelationIter::Arity1(v.iter()),
            RelationStorage::Arity2(v) => FactRelationIter::Arity2(v.iter()),
            RelationStorage::Arity3(v) => FactRelationIter::Arity3(v.iter()),
            RelationStorage::Arity4(v) => FactRelationIter::Arity4(v.iter()),
            RelationStorage::Arity5(v) => FactRelationIter::Arity5(v.iter()),
            RelationStorage::Arity6(v) => FactRelationIter::Arity6(v.iter()),
            RelationStorage::Arity7(v) => FactRelationIter::Arity7(v.iter()),
            RelationStorage::Arity8(v) => FactRelationIter::Arity8(v.iter()),
            RelationStorage::General(v) => FactRelationIter::General(v.iter()),
        }
    }

    /// Returns the number of tuples whose column 0 equals `col0` in O(log N).
    #[inline]
    pub fn range_len_by_col0(&self, col0: FactValue) -> usize {
        self.range_by_col0(col0).len()
    }
}

/// Contiguous slice of tuples sharing the same column-0 value, preserving fixed arity so
/// inner scan loops hoist storage dispatch out of per-tuple iteration.
pub enum FactRun<'a> {
    Empty,
    Arity1(&'a [[FactValue; 1]]),
    Arity2(&'a [[FactValue; 2]]),
    Arity3(&'a [[FactValue; 3]]),
    Arity4(&'a [[FactValue; 4]]),
    Arity5(&'a [[FactValue; 5]]),
    Arity6(&'a [[FactValue; 6]]),
    Arity7(&'a [[FactValue; 7]]),
    Arity8(&'a [[FactValue; 8]]),
    General(&'a [Vec<FactValue>]),
}

impl<'a> FactRun<'a> {
    #[inline]
    pub fn try_for_each<E, F>(&self, expected_arity: usize, mut f: F) -> Result<(), E>
    where
        F: FnMut(&'a [FactValue]) -> Result<(), E>,
    {
        macro_rules! walk_fixed {
            ($slice:expr, $arity:literal) => {{
                if expected_arity == $arity {
                    for row in *$slice {
                        f(row.as_slice())?;
                    }
                }
                Ok(())
            }};
        }

        match self {
            Self::Empty => Ok(()),
            Self::Arity1(s) => walk_fixed!(s, 1),
            Self::Arity2(s) => walk_fixed!(s, 2),
            Self::Arity3(s) => walk_fixed!(s, 3),
            Self::Arity4(s) => walk_fixed!(s, 4),
            Self::Arity5(s) => walk_fixed!(s, 5),
            Self::Arity6(s) => walk_fixed!(s, 6),
            Self::Arity7(s) => walk_fixed!(s, 7),
            Self::Arity8(s) => walk_fixed!(s, 8),
            Self::General(s) => {
                for row in *s {
                    if row.len() == expected_arity {
                        f(row.as_slice())?;
                    }
                }
                Ok(())
            }
        }
    }
}

impl FactRelation {
    /// Returns the contiguous typed slice of tuples whose column 0 equals `col0` in O(log N).
    #[inline]
    pub fn range_run_by_col0(&self, col0: FactValue) -> FactRun<'_> {
        macro_rules! slice_fixed {
            ($v:expr, $variant:ident) => {{
                let start = $v.partition_point(|row| row[0] < col0);
                if start == $v.len() || $v[start][0] != col0 {
                    FactRun::Empty
                } else {
                    let end = gallop_col0_end($v, start);
                    FactRun::$variant(&$v[start..end])
                }
            }};
        }

        match &self.storage {
            RelationStorage::Empty => FactRun::Empty,
            RelationStorage::Arity1(v) => slice_fixed!(v, Arity1),
            RelationStorage::Arity2(v) => slice_fixed!(v, Arity2),
            RelationStorage::Arity3(v) => slice_fixed!(v, Arity3),
            RelationStorage::Arity4(v) => slice_fixed!(v, Arity4),
            RelationStorage::Arity5(v) => slice_fixed!(v, Arity5),
            RelationStorage::Arity6(v) => slice_fixed!(v, Arity6),
            RelationStorage::Arity7(v) => slice_fixed!(v, Arity7),
            RelationStorage::Arity8(v) => slice_fixed!(v, Arity8),
            RelationStorage::General(v) => {
                let start = v.partition_point(|row| row.first().is_none_or(|&c| c < col0));
                let end = start
                    + v[start..].partition_point(|row| row.first().is_some_and(|&c| c == col0));
                if start == end {
                    FactRun::Empty
                } else {
                    FactRun::General(&v[start..end])
                }
            }
        }
    }

    /// Invokes `f(col0_val, run)` once for each distinct column-0 value in sorted order,
    /// exposing the contiguous typed slice for zero-dispatch per-tuple scanning.
    #[inline]
    pub fn for_each_col0_slice<E, F>(&self, mut f: F) -> Result<(), E>
    where
        F: FnMut(FactValue, FactRun<'_>) -> Result<(), E>,
    {
        macro_rules! walk_slices_fixed {
            ($rows:expr, $variant:ident) => {{
                let mut start = 0usize;
                let len = $rows.len();
                while start < len {
                    let col0 = $rows[start][0];
                    let end = gallop_col0_end($rows, start);
                    f(col0, FactRun::$variant(&$rows[start..end]))?;
                    start = end;
                }
                Ok(())
            }};
        }

        match &self.storage {
            RelationStorage::Empty => Ok(()),
            RelationStorage::Arity1(v) => walk_slices_fixed!(v, Arity1),
            RelationStorage::Arity2(v) => walk_slices_fixed!(v, Arity2),
            RelationStorage::Arity3(v) => walk_slices_fixed!(v, Arity3),
            RelationStorage::Arity4(v) => walk_slices_fixed!(v, Arity4),
            RelationStorage::Arity5(v) => walk_slices_fixed!(v, Arity5),
            RelationStorage::Arity6(v) => walk_slices_fixed!(v, Arity6),
            RelationStorage::Arity7(v) => walk_slices_fixed!(v, Arity7),
            RelationStorage::Arity8(v) => walk_slices_fixed!(v, Arity8),
            RelationStorage::General(v) => {
                let mut start = 0usize;
                let len = v.len();
                while start < len {
                    let Some(&col0) = v[start].first() else {
                        start += 1;
                        continue;
                    };
                    let end = start
                        + v[start..].partition_point(|r| r.first().is_some_and(|&c| c == col0));
                    f(col0, FactRun::General(&v[start..end]))?;
                    start = end;
                }
                Ok(())
            }
        }
    }
}

impl FactRelation {
    /// Invokes `f(col0_val, run_iter)` once for each distinct column-0 value in sorted order,
    /// using exponential galloping + binary search to jump over contiguous runs in O(log run_len).
    #[inline]
    pub fn for_each_col0_run<E, F>(&self, mut f: F) -> Result<(), E>
    where
        F: FnMut(FactValue, FactRelationIter<'_>) -> Result<(), E>,
    {
        macro_rules! walk_runs_fixed {
            ($rows:expr, $variant:ident) => {{
                let mut start = 0usize;
                let len = $rows.len();
                while start < len {
                    let col0 = $rows[start][0];
                    let end = gallop_col0_end($rows, start);
                    f(col0, FactRelationIter::$variant($rows[start..end].iter()))?;
                    start = end;
                }
                Ok(())
            }};
        }

        match &self.storage {
            RelationStorage::Empty => Ok(()),
            RelationStorage::Arity1(v) => walk_runs_fixed!(v, Arity1),
            RelationStorage::Arity2(v) => walk_runs_fixed!(v, Arity2),
            RelationStorage::Arity3(v) => walk_runs_fixed!(v, Arity3),
            RelationStorage::Arity4(v) => walk_runs_fixed!(v, Arity4),
            RelationStorage::Arity5(v) => walk_runs_fixed!(v, Arity5),
            RelationStorage::Arity6(v) => walk_runs_fixed!(v, Arity6),
            RelationStorage::Arity7(v) => walk_runs_fixed!(v, Arity7),
            RelationStorage::Arity8(v) => walk_runs_fixed!(v, Arity8),
            RelationStorage::General(v) => {
                let mut start = 0usize;
                let len = v.len();
                while start < len {
                    let Some(&col0) = v[start].first() else {
                        start += 1;
                        continue;
                    };
                    let end = start
                        + v[start..].partition_point(|r| r.first().is_some_and(|&c| c == col0));
                    f(col0, FactRelationIter::General(v[start..end].iter()))?;
                    start = end;
                }
                Ok(())
            }
        }
    }

    /// Returns an iterator over the contiguous sorted slice of tuples whose column 0 equals `col0`.
    #[inline]
    pub fn range_by_col0(&self, col0: FactValue) -> FactRelationIter<'_> {
        match &self.storage {
            RelationStorage::Empty => FactRelationIter::Empty,
            RelationStorage::Arity1(v) => range_col0_fixed!(v, col0, Arity1),
            RelationStorage::Arity2(v) => range_col0_fixed!(v, col0, Arity2),
            RelationStorage::Arity3(v) => range_col0_fixed!(v, col0, Arity3),
            RelationStorage::Arity4(v) => range_col0_fixed!(v, col0, Arity4),
            RelationStorage::Arity5(v) => range_col0_fixed!(v, col0, Arity5),
            RelationStorage::Arity6(v) => range_col0_fixed!(v, col0, Arity6),
            RelationStorage::Arity7(v) => range_col0_fixed!(v, col0, Arity7),
            RelationStorage::Arity8(v) => range_col0_fixed!(v, col0, Arity8),
            RelationStorage::General(v) => {
                let start = v.partition_point(|row| row.first().is_none_or(|&c| c < col0));
                let end = start
                    + v[start..].partition_point(|row| row.first().is_some_and(|&c| c == col0));
                if start == end {
                    FactRelationIter::Empty
                } else {
                    FactRelationIter::General(v[start..end].iter())
                }
            }
        }
    }

    #[inline]
    pub fn contains(&self, tuple: &[FactValue]) -> bool {
        match (&self.storage, tuple.len()) {
            (RelationStorage::Empty, _) => false,
            (RelationStorage::Arity1(v), 1) => v.binary_search(&[tuple[0]]).is_ok(),
            (RelationStorage::Arity2(v), 2) => v.binary_search(&[tuple[0], tuple[1]]).is_ok(),
            (RelationStorage::Arity3(v), 3) => {
                v.binary_search(&[tuple[0], tuple[1], tuple[2]]).is_ok()
            }
            (RelationStorage::Arity4(v), 4) => v
                .binary_search(&[tuple[0], tuple[1], tuple[2], tuple[3]])
                .is_ok(),
            (RelationStorage::Arity5(v), 5) => v
                .binary_search(&[tuple[0], tuple[1], tuple[2], tuple[3], tuple[4]])
                .is_ok(),
            (RelationStorage::Arity6(v), 6) => v
                .binary_search(&[tuple[0], tuple[1], tuple[2], tuple[3], tuple[4], tuple[5]])
                .is_ok(),
            (RelationStorage::Arity7(v), 7) => v
                .binary_search(&[
                    tuple[0], tuple[1], tuple[2], tuple[3], tuple[4], tuple[5], tuple[6],
                ])
                .is_ok(),
            (RelationStorage::Arity8(v), 8) => v
                .binary_search(&[
                    tuple[0], tuple[1], tuple[2], tuple[3], tuple[4], tuple[5], tuple[6], tuple[7],
                ])
                .is_ok(),
            (RelationStorage::General(v), _) => {
                v.binary_search_by(|row| row.as_slice().cmp(tuple)).is_ok()
            }
            _ => false,
        }
    }

    /// Plans binary encoding so callers can pre-allocate one output buffer and encode all
    /// relations directly into disjoint slices in parallel.
    pub fn plan_binary_encode(&self) -> RelationEncodePlan<'_> {
        match &self.storage {
            RelationStorage::Empty => RelationEncodePlan::Empty,
            RelationStorage::Arity1(v) => plan_fixed_rows(1, v, self),
            RelationStorage::Arity2(v) => plan_fixed_rows(2, v, self),
            RelationStorage::Arity3(v) => plan_fixed_rows(3, v, self),
            RelationStorage::Arity4(v) => plan_fixed_rows(4, v, self),
            RelationStorage::Arity5(v) => plan_fixed_rows(5, v, self),
            RelationStorage::Arity6(v) => plan_fixed_rows(6, v, self),
            RelationStorage::Arity7(v) => plan_fixed_rows(7, v, self),
            RelationStorage::Arity8(v) => plan_fixed_rows(8, v, self),
            RelationStorage::General(_) => {
                let mut blob = Vec::new();
                self.encode_binary(&mut blob);
                RelationEncodePlan::Fallback(blob)
            }
        }
    }

    /// Encodes this already-sorted relation into a compact binary stream.
    pub fn encode_binary(&self, out: &mut Vec<u8>) {
        match &self.storage {
            RelationStorage::Empty => {
                out.push(0);
                out.extend_from_slice(&0u32.to_le_bytes());
            }
            RelationStorage::Arity1(v) => encode_fixed_rows(1, v, out),
            RelationStorage::Arity2(v) => encode_fixed_rows(2, v, out),
            RelationStorage::Arity3(v) => encode_fixed_rows(3, v, out),
            RelationStorage::Arity4(v) => encode_fixed_rows(4, v, out),
            RelationStorage::Arity5(v) => encode_fixed_rows(5, v, out),
            RelationStorage::Arity6(v) => encode_fixed_rows(6, v, out),
            RelationStorage::Arity7(v) => encode_fixed_rows(7, v, out),
            RelationStorage::Arity8(v) => encode_fixed_rows(8, v, out),
            RelationStorage::General(v) => {
                out.push(0);
                out.extend_from_slice(&(v.len() as u32).to_le_bytes());
                for row in v {
                    out.extend_from_slice(&(row.len() as u32).to_le_bytes());
                    for &val in row {
                        encode_fact_value(val, out);
                    }
                }
            }
        }
    }

    /// Decodes a `FactRelation` written by `encode_binary`, verifying every `SymbolId` is in
    /// range (`< interner_len`) and that the stream is consumed exactly.
    pub fn decode_binary(data: &[u8], interner_len: usize) -> Option<Self> {
        let mut pos = 0usize;
        let tag = *read_fact_slice(data, &mut pos, 1)?.first()?;
        let row_count = read_fact_u32(data, &mut pos)? as usize;
        let storage = match tag {
            0 => {
                if row_count == 0 {
                    RelationStorage::Empty
                } else {
                    let mut rows = Vec::with_capacity(row_count);
                    for _ in 0..row_count {
                        let cols = read_fact_u32(data, &mut pos)? as usize;
                        let mut row = Vec::with_capacity(cols);
                        for _ in 0..cols {
                            row.push(decode_fact_value(data, &mut pos, interner_len)?);
                        }
                        rows.push(row);
                    }
                    RelationStorage::General(rows)
                }
            }
            1 => RelationStorage::Arity1(decode_fixed_rows::<1>(
                data,
                &mut pos,
                row_count,
                interner_len,
            )?),
            2 => RelationStorage::Arity2(decode_fixed_rows::<2>(
                data,
                &mut pos,
                row_count,
                interner_len,
            )?),
            3 => RelationStorage::Arity3(decode_fixed_rows::<3>(
                data,
                &mut pos,
                row_count,
                interner_len,
            )?),
            4 => RelationStorage::Arity4(decode_fixed_rows::<4>(
                data,
                &mut pos,
                row_count,
                interner_len,
            )?),
            5 => RelationStorage::Arity5(decode_fixed_rows::<5>(
                data,
                &mut pos,
                row_count,
                interner_len,
            )?),
            6 => RelationStorage::Arity6(decode_fixed_rows::<6>(
                data,
                &mut pos,
                row_count,
                interner_len,
            )?),
            7 => RelationStorage::Arity7(decode_fixed_rows::<7>(
                data,
                &mut pos,
                row_count,
                interner_len,
            )?),
            8 => RelationStorage::Arity8(decode_fixed_rows::<8>(
                data,
                &mut pos,
                row_count,
                interner_len,
            )?),
            0x81 => RelationStorage::Arity1(decode_typed_fixed_rows::<1>(
                data,
                &mut pos,
                row_count,
                interner_len,
            )?),
            0x82 => RelationStorage::Arity2(decode_typed_fixed_rows::<2>(
                data,
                &mut pos,
                row_count,
                interner_len,
            )?),
            0x83 => RelationStorage::Arity3(decode_typed_fixed_rows::<3>(
                data,
                &mut pos,
                row_count,
                interner_len,
            )?),
            0x84 => RelationStorage::Arity4(decode_typed_fixed_rows::<4>(
                data,
                &mut pos,
                row_count,
                interner_len,
            )?),
            0x85 => RelationStorage::Arity5(decode_typed_fixed_rows::<5>(
                data,
                &mut pos,
                row_count,
                interner_len,
            )?),
            0x86 => RelationStorage::Arity6(decode_typed_fixed_rows::<6>(
                data,
                &mut pos,
                row_count,
                interner_len,
            )?),
            0x87 => RelationStorage::Arity7(decode_typed_fixed_rows::<7>(
                data,
                &mut pos,
                row_count,
                interner_len,
            )?),
            0x88 => RelationStorage::Arity8(decode_typed_fixed_rows::<8>(
                data,
                &mut pos,
                row_count,
                interner_len,
            )?),
            _ => return None,
        };
        if pos != data.len() {
            return None;
        }
        Some(Self { storage })
    }
}

const COL_SYM: u8 = 0;
const COL_INT_U32: u8 = 1;
const COL_INT_I64: u8 = 2;
const COL_BOOL: u8 = 3;

#[inline]
fn col_type_width(col_type: u8) -> Option<usize> {
    match col_type {
        COL_SYM | COL_INT_U32 => Some(4),
        COL_INT_I64 => Some(8),
        COL_BOOL => Some(1),
        _ => None,
    }
}

const PAR_ROW_THRESHOLD: usize = 16_384;
const CHUNK_ROWS: usize = 4_096;

fn infer_uniform_col_types_slice<const N: usize>(rows: &[[FactValue; N]]) -> Option<[u8; N]> {
    let first = rows.first()?;
    let mut types = [0u8; N];
    for c in 0..N {
        types[c] = match first[c] {
            FactValue::Sym(_) => COL_SYM,
            FactValue::Int(i) => {
                if u32::try_from(i).is_ok() {
                    COL_INT_U32
                } else {
                    COL_INT_I64
                }
            }
            FactValue::Bool(_) => COL_BOOL,
        };
    }
    for row in &rows[1..] {
        for c in 0..N {
            match (types[c], row[c]) {
                (COL_SYM, FactValue::Sym(_)) | (COL_BOOL, FactValue::Bool(_)) => {}
                (COL_INT_U32, FactValue::Int(i)) => {
                    if u32::try_from(i).is_err() {
                        types[c] = COL_INT_I64;
                    }
                }
                (COL_INT_I64, FactValue::Int(_)) => {}
                _ => return None,
            }
        }
    }
    Some(types)
}

fn merge_uniform_col_types<const N: usize>(a: [u8; N], b: [u8; N]) -> Option<[u8; N]> {
    let mut merged = a;
    for c in 0..N {
        merged[c] = match (a[c], b[c]) {
            (x, y) if x == y => x,
            (COL_INT_U32, COL_INT_I64) | (COL_INT_I64, COL_INT_U32) => COL_INT_I64,
            _ => return None,
        };
    }
    Some(merged)
}

fn infer_uniform_col_types<const N: usize>(rows: &[[FactValue; N]]) -> Option<[u8; N]> {
    use rayon::prelude::*;

    if rows.len() < PAR_ROW_THRESHOLD {
        return infer_uniform_col_types_slice(rows);
    }
    let chunk_types: Option<Vec<[u8; N]>> = rows
        .par_chunks(CHUNK_ROWS)
        .map(infer_uniform_col_types_slice)
        .collect();
    let mut iter = chunk_types?.into_iter();
    let first = iter.next()?;
    iter.try_fold(first, merge_uniform_col_types)
}

#[inline]
fn encode_fact_value(val: FactValue, out: &mut Vec<u8>) {
    match val {
        FactValue::Sym(sym) => {
            out.push(0);
            out.extend_from_slice(&sym.0.to_le_bytes());
        }
        FactValue::Int(i) => {
            if let Ok(u) = u32::try_from(i) {
                out.push(1);
                out.extend_from_slice(&u.to_le_bytes());
            } else {
                out.push(2);
                out.extend_from_slice(&i.to_le_bytes());
            }
        }
        FactValue::Bool(false) => out.push(3),
        FactValue::Bool(true) => out.push(4),
    }
}

#[inline]
fn encode_typed_chunk<const N: usize>(
    rows: &[[FactValue; N]],
    dst: &mut [u8],
    col_types: &[u8; N],
    col_offsets: &[usize; N],
    row_bytes: usize,
) {
    for (row, raw_row) in rows.iter().zip(dst.chunks_exact_mut(row_bytes)) {
        for c in 0..N {
            let off = col_offsets[c];
            match (col_types[c], row[c]) {
                (COL_SYM, FactValue::Sym(sym)) => {
                    raw_row[off..off + 4].copy_from_slice(&sym.0.to_le_bytes());
                }
                (COL_INT_U32, FactValue::Int(i)) => {
                    raw_row[off..off + 4].copy_from_slice(&(i as u32).to_le_bytes());
                }
                (COL_INT_I64, FactValue::Int(i)) => {
                    raw_row[off..off + 8].copy_from_slice(&i.to_le_bytes());
                }
                (COL_BOOL, FactValue::Bool(b)) => {
                    raw_row[off] = u8::from(b);
                }
                _ => unreachable!("infer_uniform_col_types validated every column"),
            }
        }
    }
}

/// Pre-sized binary encoding plan for a `FactRelation`, allowing callers to allocate a single
/// output buffer and encode every relation directly into disjoint slices in parallel.
pub enum RelationEncodePlan<'a> {
    Empty,
    Typed {
        relation: &'a FactRelation,
        arity: u8,
        col_types: [u8; 8],
        row_bytes: usize,
        encoded_len: usize,
    },
    Fallback(Vec<u8>),
}

impl RelationEncodePlan<'_> {
    /// Exact encoded byte length written by `write_into`.
    #[inline]
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::Empty => 5,
            Self::Typed { encoded_len, .. } => *encoded_len,
            Self::Fallback(blob) => blob.len(),
        }
    }

    /// Writes the planned binary stream into `dst`, which must be `self.encoded_len()` bytes.
    pub fn write_into(self, dst: &mut [u8]) {
        debug_assert_eq!(dst.len(), self.encoded_len());
        match self {
            Self::Empty => {
                dst[0] = 0;
                dst[1..5].copy_from_slice(&0u32.to_le_bytes());
            }
            Self::Typed {
                relation,
                arity,
                col_types,
                row_bytes,
                ..
            } => match &relation.storage {
                RelationStorage::Arity1(v) => {
                    encode_typed_into(arity, v, &col_types[..1], row_bytes, dst);
                }
                RelationStorage::Arity2(v) => {
                    encode_typed_into(arity, v, &col_types[..2], row_bytes, dst);
                }
                RelationStorage::Arity3(v) => {
                    encode_typed_into(arity, v, &col_types[..3], row_bytes, dst);
                }
                RelationStorage::Arity4(v) => {
                    encode_typed_into(arity, v, &col_types[..4], row_bytes, dst);
                }
                RelationStorage::Arity5(v) => {
                    encode_typed_into(arity, v, &col_types[..5], row_bytes, dst);
                }
                RelationStorage::Arity6(v) => {
                    encode_typed_into(arity, v, &col_types[..6], row_bytes, dst);
                }
                RelationStorage::Arity7(v) => {
                    encode_typed_into(arity, v, &col_types[..7], row_bytes, dst);
                }
                RelationStorage::Arity8(v) => {
                    encode_typed_into(arity, v, &col_types[..8], row_bytes, dst);
                }
                _ => unreachable!("Typed plan only created for Arity1..=Arity8"),
            },
            Self::Fallback(blob) => {
                dst.copy_from_slice(&blob);
            }
        }
    }
}

fn plan_fixed_rows<'a, const N: usize>(
    arity: u8,
    rows: &[[FactValue; N]],
    relation: &'a FactRelation,
) -> RelationEncodePlan<'a> {
    if let Some(inferred) = infer_uniform_col_types(rows) {
        let mut col_types = [0u8; 8];
        let mut row_bytes = 0usize;
        for c in 0..N {
            col_types[c] = inferred[c];
            row_bytes += col_type_width(inferred[c]).unwrap_or(0);
        }
        let encoded_len = 1 + 4 + N + rows.len() * row_bytes;
        RelationEncodePlan::Typed {
            relation,
            arity,
            col_types,
            row_bytes,
            encoded_len,
        }
    } else {
        let mut blob = Vec::new();
        encode_fixed_rows(arity, rows, &mut blob);
        RelationEncodePlan::Fallback(blob)
    }
}

fn encode_typed_into<const N: usize>(
    arity: u8,
    rows: &[[FactValue; N]],
    col_types_slice: &[u8],
    row_bytes: usize,
    dst: &mut [u8],
) {
    use rayon::prelude::*;

    let mut col_types = [0u8; N];
    let mut col_offsets = [0usize; N];
    let mut off = 0usize;
    for c in 0..N {
        col_types[c] = col_types_slice[c];
        col_offsets[c] = off;
        off += col_type_width(col_types[c]).unwrap_or(0);
    }
    let header_len = 1 + 4 + N;
    dst[0] = arity | 0x80;
    dst[1..5].copy_from_slice(&(rows.len() as u32).to_le_bytes());
    dst[5..header_len].copy_from_slice(&col_types);
    let payload = &mut dst[header_len..];
    if rows.len() >= PAR_ROW_THRESHOLD && row_bytes > 0 {
        let chunk_bytes = CHUNK_ROWS * row_bytes;
        payload
            .par_chunks_mut(chunk_bytes)
            .zip(rows.par_chunks(CHUNK_ROWS))
            .for_each(|(dst_chunk, row_chunk)| {
                encode_typed_chunk(row_chunk, dst_chunk, &col_types, &col_offsets, row_bytes);
            });
    } else if row_bytes > 0 {
        encode_typed_chunk(rows, payload, &col_types, &col_offsets, row_bytes);
    }
}

#[inline]
fn encode_fixed_rows<const N: usize>(arity: u8, rows: &[[FactValue; N]], out: &mut Vec<u8>) {
    use rayon::prelude::*;

    if let Some(col_types) = infer_uniform_col_types(rows) {
        let mut col_offsets = [0usize; N];
        let mut row_bytes = 0usize;
        for c in 0..N {
            col_offsets[c] = row_bytes;
            row_bytes += col_type_width(col_types[c]).unwrap_or(0);
        }
        let payload_len = rows.len() * row_bytes;
        let header_len = 1 + 4 + N;
        let start = out.len();
        out.resize(start + header_len + payload_len, 0);
        out[start] = arity | 0x80;
        out[start + 1..start + 5].copy_from_slice(&(rows.len() as u32).to_le_bytes());
        out[start + 5..start + header_len].copy_from_slice(&col_types);
        let payload = &mut out[start + header_len..];
        if rows.len() >= PAR_ROW_THRESHOLD && row_bytes > 0 {
            let chunk_bytes = CHUNK_ROWS * row_bytes;
            payload
                .par_chunks_mut(chunk_bytes)
                .zip(rows.par_chunks(CHUNK_ROWS))
                .for_each(|(dst_chunk, row_chunk)| {
                    encode_typed_chunk(row_chunk, dst_chunk, &col_types, &col_offsets, row_bytes);
                });
        } else if row_bytes > 0 {
            encode_typed_chunk(rows, payload, &col_types, &col_offsets, row_bytes);
        }
        return;
    }

    out.push(arity);
    out.extend_from_slice(&(rows.len() as u32).to_le_bytes());
    out.reserve(rows.len() * N * 5);
    for row in rows {
        for &val in row {
            encode_fact_value(val, out);
        }
    }
}

#[inline]
fn decode_typed_row<const N: usize>(
    raw_row: &[u8],
    col_types: &[u8; N],
    col_offsets: &[usize; N],
    interner_len: usize,
) -> Option<[FactValue; N]> {
    let mut row = [FactValue::Bool(false); N];
    for c in 0..N {
        let off = col_offsets[c];
        row[c] = match col_types[c] {
            COL_SYM => {
                let id = u32::from_le_bytes([
                    raw_row[off],
                    raw_row[off + 1],
                    raw_row[off + 2],
                    raw_row[off + 3],
                ]);
                if (id as usize) >= interner_len {
                    return None;
                }
                FactValue::Sym(SymbolId(id))
            }
            COL_INT_U32 => {
                let v = u32::from_le_bytes([
                    raw_row[off],
                    raw_row[off + 1],
                    raw_row[off + 2],
                    raw_row[off + 3],
                ]);
                FactValue::Int(i64::from(v))
            }
            COL_INT_I64 => {
                let v = i64::from_le_bytes([
                    raw_row[off],
                    raw_row[off + 1],
                    raw_row[off + 2],
                    raw_row[off + 3],
                    raw_row[off + 4],
                    raw_row[off + 5],
                    raw_row[off + 6],
                    raw_row[off + 7],
                ]);
                FactValue::Int(v)
            }
            COL_BOOL => match raw_row[off] {
                0 => FactValue::Bool(false),
                1 => FactValue::Bool(true),
                _ => return None,
            },
            _ => return None,
        };
    }
    Some(row)
}

fn decode_typed_fixed_rows<const N: usize>(
    data: &[u8],
    pos: &mut usize,
    row_count: usize,
    interner_len: usize,
) -> Option<Vec<[FactValue; N]>> {
    use rayon::prelude::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    let raw_types = read_fact_slice(data, pos, N)?;
    let mut col_types = [0u8; N];
    let mut col_offsets = [0usize; N];
    let mut row_bytes = 0usize;
    for c in 0..N {
        let t = raw_types[c];
        let w = col_type_width(t)?;
        col_types[c] = t;
        col_offsets[c] = row_bytes;
        row_bytes = row_bytes.checked_add(w)?;
    }

    let payload_len = row_count.checked_mul(row_bytes)?;
    let payload = read_fact_slice(data, pos, payload_len)?;
    if row_count == 0 || row_bytes == 0 {
        return Some(vec![[FactValue::Bool(false); N]; row_count]);
    }

    if row_count >= PAR_ROW_THRESHOLD {
        // Rayon's IndexedParallelIterator::collect writes directly into uninitialized spare
        // capacity in parallel, eliminating a serial 30+ MB pre-initialization pass over rows.
        let valid = AtomicBool::new(true);
        let rows: Vec<[FactValue; N]> = payload
            .par_chunks_exact(row_bytes)
            .with_min_len(CHUNK_ROWS)
            .map(|raw_row| {
                if let Some(row) = decode_typed_row(raw_row, &col_types, &col_offsets, interner_len)
                {
                    row
                } else {
                    valid.store(false, Ordering::Relaxed);
                    [FactValue::Bool(false); N]
                }
            })
            .collect();
        if !valid.load(Ordering::Relaxed) {
            return None;
        }
        Some(rows)
    } else {
        let mut rows = Vec::with_capacity(row_count);
        for raw_row in payload.chunks_exact(row_bytes) {
            rows.push(decode_typed_row(
                raw_row,
                &col_types,
                &col_offsets,
                interner_len,
            )?);
        }
        Some(rows)
    }
}

#[inline]
fn read_fact_slice<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = pos.checked_add(len)?;
    let slice = data.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

#[inline]
fn read_fact_u32(data: &[u8], pos: &mut usize) -> Option<u32> {
    let bytes: [u8; 4] = read_fact_slice(data, pos, 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

#[inline]
fn decode_fact_value(data: &[u8], pos: &mut usize, interner_len: usize) -> Option<FactValue> {
    let tag = *read_fact_slice(data, pos, 1)?.first()?;
    match tag {
        0 => {
            let id = read_fact_u32(data, pos)?;
            if (id as usize) >= interner_len {
                return None;
            }
            Some(FactValue::Sym(SymbolId(id)))
        }
        1 => Some(FactValue::Int(i64::from(read_fact_u32(data, pos)?))),
        2 => {
            let bytes: [u8; 8] = read_fact_slice(data, pos, 8)?.try_into().ok()?;
            Some(FactValue::Int(i64::from_le_bytes(bytes)))
        }
        3 => Some(FactValue::Bool(false)),
        4 => Some(FactValue::Bool(true)),
        _ => None,
    }
}

fn decode_fixed_rows<const N: usize>(
    data: &[u8],
    pos: &mut usize,
    row_count: usize,
    interner_len: usize,
) -> Option<Vec<[FactValue; N]>> {
    let mut rows = Vec::with_capacity(row_count);
    for _ in 0..row_count {
        let mut row = [FactValue::Bool(false); N];
        for slot in &mut row {
            *slot = decode_fact_value(data, pos, interner_len)?;
        }
        rows.push(row);
    }
    Some(rows)
}

impl FactRelation {
    fn promote_to_general(&mut self) {
        let prev = std::mem::take(&mut self.storage);
        let rows: Vec<Vec<FactValue>> = match prev {
            RelationStorage::Empty => Vec::new(),
            RelationStorage::Arity1(v) => v.into_iter().map(|a| a.to_vec()).collect(),
            RelationStorage::Arity2(v) => v.into_iter().map(|a| a.to_vec()).collect(),
            RelationStorage::Arity3(v) => v.into_iter().map(|a| a.to_vec()).collect(),
            RelationStorage::Arity4(v) => v.into_iter().map(|a| a.to_vec()).collect(),
            RelationStorage::Arity5(v) => v.into_iter().map(|a| a.to_vec()).collect(),
            RelationStorage::Arity6(v) => v.into_iter().map(|a| a.to_vec()).collect(),
            RelationStorage::Arity7(v) => v.into_iter().map(|a| a.to_vec()).collect(),
            RelationStorage::Arity8(v) => v.into_iter().map(|a| a.to_vec()).collect(),
            RelationStorage::General(v) => v,
        };
        self.storage = RelationStorage::General(rows);
    }

    /// Appends a tuple without maintaining sort order. Call `sort_and_dedup` after bulk loading.
    pub fn push_unsorted(&mut self, tuple: &[FactValue]) {
        if matches!(self.storage, RelationStorage::Empty) {
            self.storage = match tuple.len() {
                1 => RelationStorage::Arity1(vec![[tuple[0]]]),
                2 => RelationStorage::Arity2(vec![[tuple[0], tuple[1]]]),
                3 => RelationStorage::Arity3(vec![[tuple[0], tuple[1], tuple[2]]]),
                4 => RelationStorage::Arity4(vec![[tuple[0], tuple[1], tuple[2], tuple[3]]]),
                5 => RelationStorage::Arity5(vec![[
                    tuple[0], tuple[1], tuple[2], tuple[3], tuple[4],
                ]]),
                6 => RelationStorage::Arity6(vec![[
                    tuple[0], tuple[1], tuple[2], tuple[3], tuple[4], tuple[5],
                ]]),
                7 => RelationStorage::Arity7(vec![[
                    tuple[0], tuple[1], tuple[2], tuple[3], tuple[4], tuple[5], tuple[6],
                ]]),
                8 => RelationStorage::Arity8(vec![[
                    tuple[0], tuple[1], tuple[2], tuple[3], tuple[4], tuple[5], tuple[6], tuple[7],
                ]]),
                _ => RelationStorage::General(vec![tuple.to_vec()]),
            };
            return;
        }
        match (&mut self.storage, tuple.len()) {
            (RelationStorage::Arity1(v), 1) => v.push([tuple[0]]),
            (RelationStorage::Arity2(v), 2) => v.push([tuple[0], tuple[1]]),
            (RelationStorage::Arity3(v), 3) => v.push([tuple[0], tuple[1], tuple[2]]),
            (RelationStorage::Arity4(v), 4) => v.push([tuple[0], tuple[1], tuple[2], tuple[3]]),
            (RelationStorage::Arity5(v), 5) => {
                v.push([tuple[0], tuple[1], tuple[2], tuple[3], tuple[4]])
            }
            (RelationStorage::Arity6(v), 6) => {
                v.push([tuple[0], tuple[1], tuple[2], tuple[3], tuple[4], tuple[5]])
            }
            (RelationStorage::Arity7(v), 7) => v.push([
                tuple[0], tuple[1], tuple[2], tuple[3], tuple[4], tuple[5], tuple[6],
            ]),
            (RelationStorage::Arity8(v), 8) => v.push([
                tuple[0], tuple[1], tuple[2], tuple[3], tuple[4], tuple[5], tuple[6], tuple[7],
            ]),
            (RelationStorage::General(v), _) => v.push(tuple.to_vec()),
            _ => {
                self.promote_to_general();
                if let RelationStorage::General(v) = &mut self.storage {
                    v.push(tuple.to_vec());
                }
            }
        }
    }

    /// Appends the rows of `other` unsorted, replacing each symbol id with `symbols[id]`.
    fn append_renumbered(&mut self, other: FactRelation, symbols: &[SymbolId]) {
        let renumber = |value: &mut FactValue| {
            if let FactValue::Sym(id) = value {
                *id = symbols[id.0 as usize];
            }
        };
        macro_rules! append_rows {
            ($rows:expr, $variant:ident) => {{
                let mut rows = $rows;
                rows.iter_mut().flatten().for_each(renumber);
                match &mut self.storage {
                    RelationStorage::Empty => self.storage = RelationStorage::$variant(rows),
                    RelationStorage::$variant(existing) => existing.append(&mut rows),
                    _ => rows.iter().for_each(|row| self.push_unsorted(row)),
                }
            }};
        }
        match other.storage {
            RelationStorage::Empty => {}
            RelationStorage::Arity1(v) => append_rows!(v, Arity1),
            RelationStorage::Arity2(v) => append_rows!(v, Arity2),
            RelationStorage::Arity3(v) => append_rows!(v, Arity3),
            RelationStorage::Arity4(v) => append_rows!(v, Arity4),
            RelationStorage::Arity5(v) => append_rows!(v, Arity5),
            RelationStorage::Arity6(v) => append_rows!(v, Arity6),
            RelationStorage::Arity7(v) => append_rows!(v, Arity7),
            RelationStorage::Arity8(v) => append_rows!(v, Arity8),
            RelationStorage::General(v) => append_rows!(v, General),
        }
    }

    /// Sorts and deduplicates tuples in place after bulk loading.
    ///
    /// One relation can hold half of all rows, so sorting whole relations side by side is not enough.
    /// Rayon sorts small slices on the calling thread.
    pub fn sort_and_dedup(&mut self) {
        use rayon::slice::ParallelSliceMut;

        match &mut self.storage {
            RelationStorage::Empty => {}
            RelationStorage::Arity1(v) => {
                v.par_sort_unstable();
                v.dedup();
            }
            RelationStorage::Arity2(v) => {
                v.par_sort_unstable();
                v.dedup();
            }
            RelationStorage::Arity3(v) => {
                v.par_sort_unstable();
                v.dedup();
            }
            RelationStorage::Arity4(v) => {
                v.par_sort_unstable();
                v.dedup();
            }
            RelationStorage::Arity5(v) => {
                v.par_sort_unstable();
                v.dedup();
            }
            RelationStorage::Arity6(v) => {
                v.par_sort_unstable();
                v.dedup();
            }
            RelationStorage::Arity7(v) => {
                v.par_sort_unstable();
                v.dedup();
            }
            RelationStorage::Arity8(v) => {
                v.par_sort_unstable();
                v.dedup();
            }
            RelationStorage::General(v) => {
                v.par_sort_unstable();
                v.dedup();
            }
        }
    }

    /// Merges a newly appended unsorted suffix (`self[prefix_len..]`) into an already-sorted and
    /// deduplicated prefix (`self[..prefix_len]`), preserving sorted deduplicated order in `O(N)`
    /// (and `O(log N + tail + shift)` with zero allocation when the tail lands in one contiguous
    /// range, as in single-file incremental patches).
    pub fn merge_sorted_tail(&mut self, prefix_len: usize) {
        match &mut self.storage {
            RelationStorage::Empty => {}
            RelationStorage::Arity1(v) => merge_sorted_tail_vec(v, prefix_len),
            RelationStorage::Arity2(v) => merge_sorted_tail_vec(v, prefix_len),
            RelationStorage::Arity3(v) => merge_sorted_tail_vec(v, prefix_len),
            RelationStorage::Arity4(v) => merge_sorted_tail_vec(v, prefix_len),
            RelationStorage::Arity5(v) => merge_sorted_tail_vec(v, prefix_len),
            RelationStorage::Arity6(v) => merge_sorted_tail_vec(v, prefix_len),
            RelationStorage::Arity7(v) => merge_sorted_tail_vec(v, prefix_len),
            RelationStorage::Arity8(v) => merge_sorted_tail_vec(v, prefix_len),
            RelationStorage::General(v) => merge_sorted_tail_vec(v, prefix_len),
        }
    }

    /// Removes all rows whose column 0 appears in `evict_sorted` (which must be sorted ascending),
    /// preserving the sorted deduplicated order of the remaining rows.
    pub fn retain_col0_not_in(&mut self, evict_sorted: &[FactValue]) -> bool {
        if evict_sorted.is_empty() {
            return false;
        }
        macro_rules! evict_fixed {
            ($vec:expr) => {{
                let before = $vec.len();
                if evict_sorted.len() == 1 {
                    let target = evict_sorted[0];
                    let start = $vec.partition_point(|row| row[0] < target);
                    let end = start + $vec[start..].partition_point(|row| row[0] == target);
                    if end > start {
                        $vec.drain(start..end);
                    }
                } else {
                    $vec.retain(|row| evict_sorted.binary_search(&row[0]).is_err());
                }
                $vec.len() < before
            }};
        }
        match &mut self.storage {
            RelationStorage::Empty => false,
            RelationStorage::Arity1(v) => evict_fixed!(v),
            RelationStorage::Arity2(v) => evict_fixed!(v),
            RelationStorage::Arity3(v) => evict_fixed!(v),
            RelationStorage::Arity4(v) => evict_fixed!(v),
            RelationStorage::Arity5(v) => evict_fixed!(v),
            RelationStorage::Arity6(v) => evict_fixed!(v),
            RelationStorage::Arity7(v) => evict_fixed!(v),
            RelationStorage::Arity8(v) => evict_fixed!(v),
            RelationStorage::General(v) => {
                let before = v.len();
                if evict_sorted.len() == 1 {
                    let target = evict_sorted[0];
                    let start = v.partition_point(|row| row.first().is_none_or(|&c| c < target));
                    let end = start
                        + v[start..]
                            .partition_point(|row| row.first().is_some_and(|&c| c == target));
                    if end > start {
                        v.drain(start..end);
                    }
                } else {
                    v.retain(|row| {
                        row.first()
                            .is_none_or(|c| evict_sorted.binary_search(c).is_err())
                    });
                }
                v.len() < before
            }
        }
    }

    /// Inserts a tuple while preserving sorted deduplicated order.
    pub fn insert_sorted(&mut self, tuple: &[FactValue]) -> bool {
        if matches!(self.storage, RelationStorage::Empty) {
            self.push_unsorted(tuple);
            return true;
        }
        match (&mut self.storage, tuple.len()) {
            (RelationStorage::Arity1(v), 1) => {
                let row = [tuple[0]];
                match v.binary_search(&row) {
                    Ok(_) => false,
                    Err(idx) => {
                        v.insert(idx, row);
                        true
                    }
                }
            }
            (RelationStorage::Arity2(v), 2) => {
                let row = [tuple[0], tuple[1]];
                match v.binary_search(&row) {
                    Ok(_) => false,
                    Err(idx) => {
                        v.insert(idx, row);
                        true
                    }
                }
            }
            (RelationStorage::Arity3(v), 3) => {
                let row = [tuple[0], tuple[1], tuple[2]];
                match v.binary_search(&row) {
                    Ok(_) => false,
                    Err(idx) => {
                        v.insert(idx, row);
                        true
                    }
                }
            }
            (RelationStorage::Arity4(v), 4) => {
                let row = [tuple[0], tuple[1], tuple[2], tuple[3]];
                match v.binary_search(&row) {
                    Ok(_) => false,
                    Err(idx) => {
                        v.insert(idx, row);
                        true
                    }
                }
            }
            (RelationStorage::Arity5(v), 5) => {
                let row = [tuple[0], tuple[1], tuple[2], tuple[3], tuple[4]];
                match v.binary_search(&row) {
                    Ok(_) => false,
                    Err(idx) => {
                        v.insert(idx, row);
                        true
                    }
                }
            }
            (RelationStorage::Arity6(v), 6) => {
                let row = [tuple[0], tuple[1], tuple[2], tuple[3], tuple[4], tuple[5]];
                match v.binary_search(&row) {
                    Ok(_) => false,
                    Err(idx) => {
                        v.insert(idx, row);
                        true
                    }
                }
            }
            (RelationStorage::Arity7(v), 7) => {
                let row = [
                    tuple[0], tuple[1], tuple[2], tuple[3], tuple[4], tuple[5], tuple[6],
                ];
                match v.binary_search(&row) {
                    Ok(_) => false,
                    Err(idx) => {
                        v.insert(idx, row);
                        true
                    }
                }
            }
            (RelationStorage::Arity8(v), 8) => {
                let row = [
                    tuple[0], tuple[1], tuple[2], tuple[3], tuple[4], tuple[5], tuple[6], tuple[7],
                ];
                match v.binary_search(&row) {
                    Ok(_) => false,
                    Err(idx) => {
                        v.insert(idx, row);
                        true
                    }
                }
            }
            (RelationStorage::General(v), _) => {
                match v.binary_search_by(|row| row.as_slice().cmp(tuple)) {
                    Ok(_) => false,
                    Err(idx) => {
                        v.insert(idx, tuple.to_vec());
                        true
                    }
                }
            }
            _ => {
                self.promote_to_general();
                self.sort_and_dedup();
                self.insert_sorted(tuple)
            }
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct FactDatabase {
    pub interner: StringInterner,
    relations: BTreeMap<String, FactRelation>,
}

impl FactDatabase {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn intern_raw(&mut self, value: &RawValue) -> FactValue {
        match value {
            RawValue::Str(s) => FactValue::Sym(self.interner.intern(s)),
            RawValue::Int(n) => FactValue::Int(*n),
            RawValue::Bool(b) => FactValue::Bool(*b),
        }
    }

    fn intern_raw_into<'a>(
        &mut self,
        args: &[RawValue],
        scratch: &'a mut Vec<FactValue>,
    ) -> &'a [FactValue] {
        scratch.clear();
        for v in args {
            let fv = match v {
                RawValue::Str(s) => FactValue::Sym(self.interner.intern(s)),
                RawValue::Int(n) => FactValue::Int(*n),
                RawValue::Bool(b) => FactValue::Bool(*b),
            };
            scratch.push(fv);
        }
        scratch.as_slice()
    }

    pub fn insert_raw(&mut self, fact: &RawFact) -> bool {
        let mut scratch = Vec::with_capacity(fact.args.len());
        self.intern_raw_into(&fact.args, &mut scratch);
        if let Some(rel) = self.relations.get_mut(fact.relation.as_str()) {
            rel.insert_sorted(&scratch)
        } else {
            let mut rel = FactRelation::new();
            let inserted = rel.insert_sorted(&scratch);
            self.relations.insert(fact.relation.clone(), rel);
            inserted
        }
    }

    /// Appends a raw fact without sorting. Call `finalize` (or sort `relations_mut`) before querying.
    pub fn push_raw_unsorted(&mut self, fact: &RawFact, scratch: &mut Vec<FactValue>) {
        self.push_parts_unsorted(&fact.relation, &fact.args, scratch);
    }

    pub(crate) fn push_parts_unsorted(
        &mut self,
        relation: &str,
        args: &[RawValue],
        scratch: &mut Vec<FactValue>,
    ) {
        self.intern_raw_into(args, scratch);
        if let Some(rel) = self.relations.get_mut(relation) {
            rel.push_unsorted(scratch);
        } else {
            let mut rel = FactRelation::new();
            rel.push_unsorted(scratch);
            self.relations.insert(relation.to_owned(), rel);
        }
    }

    /// Appends all facts from a `FileFacts` bundle without sorting (for bulk load paths).
    pub fn push_file_facts_unsorted(
        &mut self,
        file_facts: &FileFacts,
        scratch: &mut Vec<FactValue>,
    ) {
        for fact in &file_facts.facts {
            self.push_raw_unsorted(fact, scratch);
        }
    }

    /// Appends all facts of `other` without sorting. Symbols are interned in the id order of
    /// `other`, so the result has the same ids as pushing the original facts one by one.
    pub fn append_unsorted(&mut self, other: FactDatabase) {
        let symbols: Vec<SymbolId> = (0..other.interner.len() as u32)
            .map(|id| self.interner.intern(other.interner.resolve(SymbolId(id))))
            .collect();
        for (name, rows) in other.relations {
            self.relations
                .entry(name)
                .or_default()
                .append_renumbered(rows, &symbols);
        }
    }

    pub fn insert_file_facts(&mut self, file_facts: &FileFacts) {
        let mut scratch = Vec::with_capacity(8);
        self.push_file_facts_unsorted(file_facts, &mut scratch);
        self.finalize();
    }

    pub fn insert_tuple(&mut self, relation: &str, tuple: Vec<FactValue>) -> bool {
        if let Some(rel) = self.relations.get_mut(relation) {
            rel.insert_sorted(&tuple)
        } else {
            let mut rel = FactRelation::new();
            let inserted = rel.insert_sorted(&tuple);
            self.relations.insert(relation.to_owned(), rel);
            inserted
        }
    }

    /// Bulk-inserts a batch of tuples into one relation and sorts/deduplicates it once.
    pub fn insert_tuples_bulk(&mut self, relation: &str, tuples: Vec<Vec<FactValue>>) {
        if tuples.is_empty() {
            return;
        }
        let rel = self.relations.entry(relation.to_owned()).or_default();
        for tuple in &tuples {
            rel.push_unsorted(tuple);
        }
        rel.sort_and_dedup();
    }

    /// Sorts and deduplicates all relations after bulk `push_*_unsorted` calls.
    pub fn finalize(&mut self) {
        for rel in self.relations.values_mut() {
            rel.sort_and_dedup();
        }
    }

    /// Mutable access to all relations so callers with Rayon can finalize relations in parallel.
    pub fn relations_mut(&mut self) -> Vec<&mut FactRelation> {
        self.relations.values_mut().collect()
    }

    /// Mutable `(name, relation)` pairs so callers with Rayon can filter or sort relations in parallel.
    pub fn named_relations_mut(&mut self) -> Vec<(&str, &mut FactRelation)> {
        self.relations
            .iter_mut()
            .map(|(k, v)| (k.as_str(), v))
            .collect()
    }

    pub fn remove_relation(&mut self, name: &str) -> Option<FactRelation> {
        self.relations.remove(name)
    }

    pub fn relation_mut(&mut self, name: &str) -> Option<&mut FactRelation> {
        self.relations.get_mut(name)
    }

    pub fn relations(&self) -> &BTreeMap<String, FactRelation> {
        &self.relations
    }

    pub fn from_parts(interner: StringInterner, relations: BTreeMap<String, FactRelation>) -> Self {
        Self {
            interner,
            relations,
        }
    }

    pub fn relation(&self, name: &str) -> Option<&FactRelation> {
        self.relations.get(name)
    }

    pub fn relation_names(&self) -> Vec<&str> {
        self.relations.keys().map(String::as_str).collect()
    }

    pub fn total_facts(&self) -> usize {
        self.relations.values().map(FactRelation::len).sum()
    }
}

fn merge_sorted_tail_vec<T: Ord>(v: &mut Vec<T>, prefix_len: usize) {
    if prefix_len >= v.len() {
        return;
    }
    if prefix_len == 0 {
        v.sort_unstable();
        v.dedup();
        return;
    }

    v[prefix_len..].sort_unstable();
    let mut write = prefix_len + 1;
    for read in (prefix_len + 1)..v.len() {
        if v[read] != v[write - 1] {
            if write != read {
                v.swap(write, read);
            }
            write += 1;
        }
    }
    v.truncate(write);

    let tail_len = v.len() - prefix_len;
    if tail_len == 0 {
        return;
    }
    if v[prefix_len - 1] < v[prefix_len] {
        return;
    }

    let insert_pos = v[..prefix_len].partition_point(|row| row < &v[prefix_len]);
    if insert_pos < prefix_len && v[v.len() - 1] < v[insert_pos] {
        v[insert_pos..].rotate_right(tail_len);
        return;
    }

    let tail = v.split_off(prefix_len);
    let prefix = std::mem::take(v);
    let mut merged = Vec::with_capacity(prefix.len() + tail.len());
    let mut left = prefix.into_iter().peekable();
    let mut right = tail.into_iter().peekable();
    while let (Some(l), Some(r)) = (left.peek(), right.peek()) {
        match l.cmp(r) {
            std::cmp::Ordering::Less => merged.push(left.next().unwrap()),
            std::cmp::Ordering::Greater => merged.push(right.next().unwrap()),
            std::cmp::Ordering::Equal => {
                merged.push(left.next().unwrap());
                let _ = right.next();
            }
        }
    }
    merged.extend(left);
    merged.extend(right);
    *v = merged;
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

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

    #[test]
    fn typed_tagless_relation_binary_roundtrip_and_parallel_decode() {
        // Large uniform relation (> PAR_ROW_THRESHOLD) with u32, negative i64, sym, and bool.
        let mut rows: Vec<[FactValue; 4]> = (0..20_000u32)
            .map(|i| {
                [
                    FactValue::Sym(SymbolId(i % 100)),
                    FactValue::Int(i64::from(i)),
                    FactValue::Int(if i == 19_999 { -42 } else { i64::from(i) }),
                    FactValue::Bool(i % 2 == 0),
                ]
            })
            .collect();
        rows.sort_unstable();
        rows.dedup();
        let rel = FactRelation {
            storage: RelationStorage::Arity4(rows.clone()),
        };

        let mut blob = Vec::new();
        rel.encode_binary(&mut blob);
        assert_eq!(blob[0], 0x84);
        assert_eq!(blob.len(), 1 + 4 + 4 + rows.len() * (4 + 4 + 8 + 1));

        let decoded = FactRelation::decode_binary(&blob, 100).expect("valid decode");
        assert_eq!(decoded.len(), rows.len());
        assert!(decoded.contains(&rows[0]));
        assert!(decoded.contains(&rows[rows.len() - 1]));

        // Reject out-of-range SymbolId.
        assert!(FactRelation::decode_binary(&blob, 50).is_none());

        // Mixed-type column falls back cleanly to tagged encoding.
        let mixed = FactRelation {
            storage: RelationStorage::Arity2(vec![
                [FactValue::Sym(SymbolId(0)), FactValue::Int(1)],
                [FactValue::Sym(SymbolId(1)), FactValue::Bool(true)],
            ]),
        };
        let mut mixed_blob = Vec::new();
        mixed.encode_binary(&mut mixed_blob);
        assert_eq!(mixed_blob[0], 2);
        let decoded_mixed = FactRelation::decode_binary(&mixed_blob, 10).expect("mixed decode");
        assert_eq!(decoded_mixed.len(), 2);

        // Verify for_each_col0_run groups all sorted runs accurately via galloping.
        let mut seen_runs = Vec::new();
        decoded
            .for_each_col0_run(|col0, iter| -> Result<(), ()> {
                seen_runs.push((col0, iter.len()));
                Ok(())
            })
            .unwrap();
        assert_eq!(seen_runs.len(), 100);
        assert_eq!(seen_runs.iter().map(|(_, n)| *n).sum::<usize>(), 20_000);
    }

    #[test]
    fn merge_sorted_tail_handles_append_contiguous_and_scattered_duplicates() {
        // 1. Strictly greater tail (O(1) fast path after tail sort/dedup).
        let mut v = vec![1, 3, 5, 9, 7, 9];
        merge_sorted_tail_vec(&mut v, 3);
        assert_eq!(v, vec![1, 3, 5, 7, 9]);

        // 2. Contiguous middle insertion (single-file incremental patch fast path).
        let mut v = vec![1, 2, 10, 11, 5, 4, 5, 6];
        merge_sorted_tail_vec(&mut v, 4);
        assert_eq!(v, vec![1, 2, 4, 5, 6, 10, 11]);

        // 3. Scattered multi-file insertion with duplicates overlapping prefix and tail.
        let mut v = vec![2, 4, 6, 8, 6, 1, 8, 5, 1, 9];
        merge_sorted_tail_vec(&mut v, 4);
        assert_eq!(v, vec![1, 2, 4, 5, 6, 8, 9]);

        // 4. Empty prefix and empty tail edge cases.
        let mut v = vec![3, 1, 2, 1];
        merge_sorted_tail_vec(&mut v, 0);
        assert_eq!(v, vec![1, 2, 3]);
        merge_sorted_tail_vec(&mut v, 3);
        assert_eq!(v, vec![1, 2, 3]);
    }
}
