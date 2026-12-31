use std::collections::BTreeSet;
use std::sync::Arc;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use lawgiver_core::finding::{HookDecision, Severity};
use lawgiver_core::schema::legacy_default_schema_version;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawProgram {
    pub id: String,
    #[serde(default = "legacy_default_schema_version")]
    pub schema_version: u32,
    pub severity: Severity,
    #[serde(default)]
    pub decision: Option<HookDecision>,
    pub message: String,
    pub fix: Option<String>,
    #[serde(default)]
    pub context: Option<String>,
    pub lang: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileSelector>,
    pub locked: bool,
    pub clauses: Vec<Clause>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FileSpec {
    pattern: String,
    nocase: bool,
}

/// A compiled `@file` glob. Only the pattern and case mode are persisted.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "FileSpec")]
pub struct FileSelector {
    #[serde(flatten)]
    spec: FileSpec,
    #[serde(skip)]
    matcher: FileMatcher,
}

#[derive(Debug, Clone)]
enum FileMatcher {
    Literal,
    BasenameSuffix,
    Glob(Arc<GlobSet>),
}

impl PartialEq for FileSelector {
    fn eq(&self, other: &Self) -> bool {
        self.spec == other.spec
    }
}

impl Eq for FileSelector {}

impl TryFrom<FileSpec> for FileSelector {
    type Error = String;

    fn try_from(spec: FileSpec) -> Result<Self, String> {
        Self::new(spec.pattern, spec.nocase)
    }
}

impl FileSelector {
    pub fn new(pattern: String, nocase: bool) -> Result<Self, String> {
        let pattern = pattern.replace('\\', "/");
        let glob = pattern.strip_prefix("./").unwrap_or(&pattern);
        if glob.trim().is_empty()
            || glob.contains('\0')
            || glob.as_bytes().get(1) == Some(&b':')
            || glob.split('/').any(|part| matches!(part, "" | "." | ".."))
        {
            return Err("expected a non-empty basename or repository-relative path glob".into());
        }
        // Avoid compiling a case-insensitive automaton for simple names and extensions.
        let literal = |s: &str| !s.contains(['*', '?', '[', ']', '{', '}']);
        let matcher = if literal(glob) {
            FileMatcher::Literal
        } else if !pattern.contains('/') && glob.strip_prefix('*').is_some_and(literal) {
            FileMatcher::BasenameSuffix
        } else {
            let glob = GlobBuilder::new(glob)
                .literal_separator(true)
                .backslash_escape(false)
                .case_insensitive(nocase)
                .build()
                .map_err(|e| e.to_string())?;
            let set = GlobSetBuilder::new()
                .add(glob)
                .build()
                .map_err(|e| e.to_string())?;
            FileMatcher::Glob(Arc::new(set))
        };
        Ok(Self {
            spec: FileSpec { pattern, nocase },
            matcher,
        })
    }

    pub fn matches(&self, path: &str) -> bool {
        let (pattern, nocase) = self.key();
        let normalized;
        let path = if !pattern.contains('/') {
            path.rsplit(['/', '\\']).next().unwrap_or(path)
        } else if path.contains('\\') {
            normalized = path.replace('\\', "/");
            normalized.strip_prefix("./").unwrap_or(&normalized)
        } else {
            path.strip_prefix("./").unwrap_or(path)
        };
        let equal = |a: &str, b: &str| {
            if nocase {
                a.eq_ignore_ascii_case(b)
            } else {
                a == b
            }
        };
        match &self.matcher {
            FileMatcher::Literal => equal(path, pattern.strip_prefix("./").unwrap_or(pattern)),
            FileMatcher::BasenameSuffix => {
                let suffix = &pattern[1..];
                path.get(path.len().saturating_sub(suffix.len())..)
                    .is_some_and(|end| equal(end, suffix))
            }
            FileMatcher::Glob(set) => set.is_match(path),
        }
    }

    pub(crate) fn key(&self) -> (&str, bool) {
        (&self.spec.pattern, self.spec.nocase)
    }
}

impl LawProgram {
    /// Returns the base relations that can contribute to a violation.
    pub fn edb_relations(&self) -> BTreeSet<String> {
        self.demand_plan().relations
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Clause {
    pub head: Atom,
    pub body: Vec<Literal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Atom {
    pub predicate: String,
    pub terms: Vec<Term>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Term {
    Var(String),
    Wildcard,
    Str(String),
    Int(i64),
    Bool(bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CompareOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StringPredOp {
    Contains,
    ContainsCi,
    StartsWith,
    EndsWith,
    Matches,
    GlobMatch,
    AncestorHas,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Literal {
    Pos(Atom),
    Neg(Atom),
    Compare {
        op: CompareOp,
        left: Term,
        right: Term,
    },
    StringPred {
        negated: bool,
        op: StringPredOp,
        left: Term,
        right: Term,
    },
    Concat {
        parts: Vec<Term>,
        out: Term,
    },
    ResolvePath {
        base: Term,
        rel: Term,
        out: Term,
    },
}
