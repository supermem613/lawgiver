use std::collections::BTreeSet;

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
    pub locked: bool,
    pub clauses: Vec<Clause>,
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
