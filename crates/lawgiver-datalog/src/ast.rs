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
    /// Returns base (EDB) relation names read by this law's clause bodies.
    pub fn edb_relations(&self) -> BTreeSet<String> {
        let heads: BTreeSet<&str> = self
            .clauses
            .iter()
            .map(|c| c.head.predicate.as_str())
            .collect();
        let mut edb = BTreeSet::new();
        for clause in &self.clauses {
            for lit in &clause.body {
                match lit {
                    Literal::Pos(atom) | Literal::Neg(atom) => {
                        if !heads.contains(atom.predicate.as_str()) {
                            edb.insert(atom.predicate.clone());
                        }
                    }
                    Literal::Compare { .. }
                    | Literal::StringPred { .. }
                    | Literal::Concat { .. }
                    | Literal::ResolvePath { .. } => {}
                }
            }
        }
        edb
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
