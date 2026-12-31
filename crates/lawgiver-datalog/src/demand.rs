use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use lawgiver_core::extractor::TestContextSites;
use lawgiver_core::facts::{
    relation_has_file_col0, ENGINE_RELATIONS, REL_CALL, REL_FILE, REL_IMPORT_CYCLE,
    REL_IMPORT_CYCLE_REPRESENTATIVE, REL_IMPORT_RESOLUTION, REL_IMPORT_RESOLVED, REL_TEST_CONTEXT,
};
use regex::Regex;

use crate::ast::{Clause, CompareOp, FileSelector, LawProgram, Literal, StringPredOp, Term};
use crate::canonical::file_fingerprint;
use crate::eval::glob_matches;

const MAX_CONJUNCTION_BRANCHES: usize = 64;
const MAX_FIXPOINT_ITERS: usize = 16;

/// One ground predicate over a workspace-relative file path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum PathAtom {
    Exact { negated: bool, value: String },
    StartsWith { negated: bool, value: String },
    EndsWith { negated: bool, value: String },
    Contains { negated: bool, value: String },
    ContainsCi { negated: bool, value: String },
    Matches { negated: bool, value: String },
    GlobMatch { negated: bool, value: String },
}

impl PathAtom {
    fn fingerprint(&self) -> String {
        let (neg, tag, val) = match self {
            PathAtom::Exact { negated, value } => (*negated, "eq", value.as_str()),
            PathAtom::StartsWith { negated, value } => (*negated, "sw", value.as_str()),
            PathAtom::EndsWith { negated, value } => (*negated, "ew", value.as_str()),
            PathAtom::Contains { negated, value } => (*negated, "ct", value.as_str()),
            PathAtom::ContainsCi { negated, value } => (*negated, "ci", value.as_str()),
            PathAtom::Matches { negated, value } => (*negated, "re", value.as_str()),
            PathAtom::GlobMatch { negated, value } => (*negated, "gl", value.as_str()),
        };
        let prefix = if neg { "!" } else { "" };
        format!("{prefix}{tag}:{}:{}", val.len(), val)
    }

    fn compile(&self) -> CompiledAtom {
        match self {
            PathAtom::Exact { negated, value } => CompiledAtom::Exact {
                negated: *negated,
                value: value.clone(),
            },
            PathAtom::StartsWith { negated, value } => CompiledAtom::StartsWith {
                negated: *negated,
                value: value.clone(),
            },
            PathAtom::EndsWith { negated, value } => CompiledAtom::EndsWith {
                negated: *negated,
                value: value.clone(),
            },
            PathAtom::Contains { negated, value } => CompiledAtom::Contains {
                negated: *negated,
                value: value.clone(),
            },
            PathAtom::ContainsCi { negated, value } => CompiledAtom::ContainsCi {
                negated: *negated,
                needle_lower: value.to_ascii_lowercase(),
            },
            PathAtom::Matches { negated, value } => CompiledAtom::Matches {
                negated: *negated,
                pattern: value.clone(),
                regex: OnceLock::new(),
            },
            PathAtom::GlobMatch { negated, value } => CompiledAtom::GlobMatch {
                negated: *negated,
                pattern: value.clone(),
            },
        }
    }
}

#[derive(Debug)]
enum CompiledAtom {
    Exact {
        negated: bool,
        value: String,
    },
    StartsWith {
        negated: bool,
        value: String,
    },
    EndsWith {
        negated: bool,
        value: String,
    },
    Contains {
        negated: bool,
        value: String,
    },
    ContainsCi {
        negated: bool,
        needle_lower: String,
    },
    Matches {
        negated: bool,
        pattern: String,
        regex: OnceLock<Option<Regex>>,
    },
    GlobMatch {
        negated: bool,
        pattern: String,
    },
}

impl CompiledAtom {
    #[inline]
    fn matches(&self, path: &str) -> bool {
        let (negated, hit) = match self {
            CompiledAtom::Exact { negated, value } => (*negated, path == value),
            CompiledAtom::StartsWith { negated, value } => (*negated, path.starts_with(value)),
            CompiledAtom::EndsWith { negated, value } => (*negated, path.ends_with(value)),
            CompiledAtom::Contains { negated, value } => (*negated, path.contains(value)),
            CompiledAtom::ContainsCi {
                negated,
                needle_lower,
            } => (
                *negated,
                path.to_ascii_lowercase().contains(needle_lower.as_str()),
            ),
            CompiledAtom::Matches {
                negated,
                pattern,
                regex,
            } => {
                // Lazily compile on first cache-miss check so warm snapshot hits never call
                // `Regex::new`. Invalid regexes fail open (`true`) so Datalog eval reports them.
                let Some(re) = regex.get_or_init(|| Regex::new(pattern).ok()) else {
                    return true;
                };
                (*negated, re.is_match(path))
            }
            CompiledAtom::GlobMatch { negated, pattern } => (*negated, glob_matches(path, pattern)),
        };
        if negated {
            !hit
        } else {
            hit
        }
    }
}

/// Conjunction (AND) of atomic path constraints. An empty set matches every path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
struct PathConjunction {
    atoms: BTreeSet<PathAtom>,
}

impl PathConjunction {
    fn is_unconstrained(&self) -> bool {
        self.atoms.is_empty()
    }

    fn and_with(&self, other: &PathConjunction) -> PathConjunction {
        let mut atoms = self.atoms.clone();
        atoms.extend(other.atoms.iter().cloned());
        PathConjunction { atoms }
    }

    fn fingerprint(&self) -> String {
        let parts: Vec<String> = self.atoms.iter().map(PathAtom::fingerprint).collect();
        parts.join("&")
    }
}

/// Disjunction (OR) of path conjunctions.
///
/// Lattice order: `Empty` (bottom, matches nothing) <= `Union(branches)` <= `Any` (top, matches all).
#[derive(Debug, Clone, PartialEq, Eq)]
enum PathFilter {
    Empty,
    Union(BTreeSet<PathConjunction>),
    Any,
}

impl PathFilter {
    fn single(conj: PathConjunction) -> Self {
        if conj.is_unconstrained() {
            PathFilter::Any
        } else {
            let mut set = BTreeSet::new();
            set.insert(conj);
            PathFilter::Union(set)
        }
    }

    fn exact(value: &str) -> Self {
        let mut conj = PathConjunction::default();
        conj.atoms.insert(PathAtom::Exact {
            negated: false,
            value: value.to_owned(),
        });
        Self::single(conj)
    }

    fn union_with(&self, other: &PathFilter) -> PathFilter {
        match (self, other) {
            (PathFilter::Any, _) | (_, PathFilter::Any) => PathFilter::Any,
            (PathFilter::Empty, x) | (x, PathFilter::Empty) => x.clone(),
            (PathFilter::Union(a), PathFilter::Union(b)) => {
                let mut merged = a.clone();
                merged.extend(b.iter().cloned());
                if merged.len() > MAX_CONJUNCTION_BRANCHES
                    || merged.iter().any(PathConjunction::is_unconstrained)
                {
                    PathFilter::Any
                } else {
                    PathFilter::Union(merged)
                }
            }
        }
    }

    fn intersect_with(&self, other: &PathFilter) -> PathFilter {
        match (self, other) {
            (PathFilter::Empty, _) | (_, PathFilter::Empty) => PathFilter::Empty,
            (PathFilter::Any, x) | (x, PathFilter::Any) => x.clone(),
            (PathFilter::Union(a), PathFilter::Union(b)) => {
                if a.len().saturating_mul(b.len()) > MAX_CONJUNCTION_BRANCHES {
                    // Widening an intersection to either side is always sound (A && B => A).
                    return if a.len() <= b.len() {
                        PathFilter::Union(a.clone())
                    } else {
                        PathFilter::Union(b.clone())
                    };
                }
                let mut out = BTreeSet::new();
                for ca in a {
                    for cb in b {
                        out.insert(ca.and_with(cb));
                    }
                }
                PathFilter::Union(out)
            }
        }
    }

    fn compile(&self) -> Option<CompiledPathFilter> {
        let PathFilter::Union(branches) = self else {
            return None;
        };
        let mut compiled_branches = Vec::with_capacity(branches.len());
        let mut fp_parts = Vec::with_capacity(branches.len());
        for conj in branches {
            let atoms: Vec<CompiledAtom> = conj.atoms.iter().map(PathAtom::compile).collect();
            compiled_branches.push(atoms);
            fp_parts.push(conj.fingerprint());
        }
        let fingerprint = format!("v1:{}", fp_parts.join("|"));
        let matcher: Arc<dyn Fn(&str) -> bool + Send + Sync> = Arc::new(move |path: &str| {
            compiled_branches
                .iter()
                .any(|conj| conj.iter().all(|atom| atom.matches(path)))
        });
        Some(CompiledPathFilter {
            fingerprint,
            matcher,
        })
    }
}

/// Compiled static path filter for one EDB relation in a law.
#[derive(Clone)]
pub struct CompiledPathFilter {
    pub fingerprint: String,
    pub matcher: Arc<dyn Fn(&str) -> bool + Send + Sync>,
}

impl std::fmt::Debug for CompiledPathFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledPathFilter")
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

impl CompiledPathFilter {
    fn for_selectors(files: &[FileSelector]) -> Self {
        let fingerprint = file_fingerprint(files);
        let selectors = files.to_vec();
        Self {
            fingerprint,
            matcher: Arc::new(move |path| selectors.iter().any(|file| file.matches(path))),
        }
    }

    fn and(self, other: Self) -> Self {
        Self {
            fingerprint: format!("{}&{}", self.fingerprint, other.fingerprint),
            matcher: Arc::new(move |path| self.matches(path) && other.matches(path)),
        }
    }

    #[inline]
    pub fn matches(&self, rel_path: &str) -> bool {
        (self.matcher)(rel_path)
    }
}

/// Collects direct ground `PathAtom` constraints placed on `var` within `clause.body`.
fn direct_atoms_for_var(clause: &Clause, var: &str) -> PathConjunction {
    let mut conj = PathConjunction::default();
    for lit in &clause.body {
        match lit {
            Literal::StringPred {
                negated,
                op,
                left: Term::Var(v),
                right: Term::Str(pat),
            } if v == var => {
                let atom = match op {
                    StringPredOp::Contains => Some(PathAtom::Contains {
                        negated: *negated,
                        value: pat.clone(),
                    }),
                    StringPredOp::ContainsCi => Some(PathAtom::ContainsCi {
                        negated: *negated,
                        value: pat.clone(),
                    }),
                    StringPredOp::StartsWith => Some(PathAtom::StartsWith {
                        negated: *negated,
                        value: pat.clone(),
                    }),
                    StringPredOp::EndsWith => Some(PathAtom::EndsWith {
                        negated: *negated,
                        value: pat.clone(),
                    }),
                    StringPredOp::Matches => Some(PathAtom::Matches {
                        negated: *negated,
                        value: pat.clone(),
                    }),
                    StringPredOp::GlobMatch => Some(PathAtom::GlobMatch {
                        negated: *negated,
                        value: pat.clone(),
                    }),
                    StringPredOp::AncestorHas => None,
                };
                if let Some(atom) = atom {
                    conj.atoms.insert(atom);
                }
            }
            Literal::Compare {
                op: op @ (CompareOp::Eq | CompareOp::Ne),
                left,
                right,
            } => {
                let matched_str = match (left, right) {
                    (Term::Var(v), Term::Str(s)) if v == var => Some(s),
                    (Term::Str(s), Term::Var(v)) if v == var => Some(s),
                    _ => None,
                };
                if let Some(s) = matched_str {
                    conj.atoms.insert(PathAtom::Exact {
                        negated: *op == CompareOp::Ne,
                        value: s.clone(),
                    });
                }
            }
            _ => {}
        }
    }
    conj
}

/// Computes the provable `PathFilter` for `var` inside `clause.body`, combining direct atoms
/// with bottom-up filters of any positive unary IDB helper predicates applied to `var`.
fn var_filter_in_clause(
    clause: &Clause,
    var: &str,
    idb_bottom_up: &BTreeMap<String, PathFilter>,
) -> PathFilter {
    let mut filter = PathFilter::single(direct_atoms_for_var(clause, var));
    for lit in &clause.body {
        if let Literal::Pos(atom) = lit {
            if atom.terms.len() == 1 {
                if let Term::Var(v) = &atom.terms[0] {
                    if v == var {
                        if let Some(helper_filter) = idb_bottom_up.get(&atom.predicate) {
                            filter = filter.intersect_with(helper_filter);
                        }
                    }
                }
            }
        }
    }
    filter
}

/// Finds all IDB predicates whose clauses all have arity 1 and are non-recursive.
fn non_recursive_unary_idb_preds(program: &DemandPlan<'_>) -> BTreeSet<String> {
    let mut arities: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
    for clause in &program.clauses {
        arities
            .entry(clause.head.predicate.as_str())
            .or_default()
            .insert(clause.head.terms.len());
    }

    let unary_preds: BTreeSet<&str> = arities
        .iter()
        .filter_map(|(&pred, sizes)| (sizes.len() == 1 && sizes.contains(&1)).then_some(pred))
        .collect();

    // Build predicate dependency edges among IDB predicates to conservatively exclude any cycle.
    let idb_heads: BTreeSet<&str> = arities.keys().copied().collect();
    let mut deps: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for clause in &program.clauses {
        let head = clause.head.predicate.as_str();
        let entry = deps.entry(head).or_default();
        for lit in &clause.body {
            if let Literal::Pos(atom) | Literal::Neg(atom) = lit {
                if idb_heads.contains(atom.predicate.as_str()) {
                    entry.insert(atom.predicate.as_str());
                }
            }
        }
    }

    unary_preds
        .into_iter()
        .filter(|&pred| !can_reach(&deps, pred, pred))
        .map(str::to_owned)
        .collect()
}

fn can_reach(deps: &BTreeMap<&str, BTreeSet<&str>>, start: &str, target: &str) -> bool {
    let mut stack: Vec<&str> = deps
        .get(start)
        .map(|s| s.iter().copied().collect())
        .unwrap_or_default();
    let mut visited = BTreeSet::new();
    while let Some(node) = stack.pop() {
        if node == target {
            return true;
        }
        if visited.insert(node) {
            if let Some(nexts) = deps.get(node) {
                stack.extend(nexts.iter().copied());
            }
        }
    }
    false
}

/// The backward slice of one validated law. All clauses remain available for validation.
pub struct DemandPlan<'a> {
    clauses: Vec<&'a Clause>,
    files: &'a [FileSelector],
    pub relations: BTreeSet<String>,
    /// Inputs whose first column is not necessarily the reported file.
    pub cross_file: BTreeSet<String>,
    /// A finding can originate without a per-file producer supplying its language.
    pub needs_language_files: bool,
}

/// A positive file-producing input on every branch already supplies the @lang lookup.
/// Follow one positive helper if needed. Exceptions and unrelated helpers cannot widen it.
fn needs_language_files(definitions: &BTreeMap<&str, Vec<&Clause>>) -> bool {
    let mut pending = vec!["violation"];
    let mut visited = BTreeSet::new();
    while let Some(head) = pending.pop() {
        if !visited.insert(head) {
            continue;
        }
        let Some(clauses) = definitions.get(head) else {
            continue;
        };
        'branch: for clause in clauses {
            let Some(file @ (Term::Var(_) | Term::Str(_))) = clause.head.terms.first() else {
                return true;
            };
            let mut helper = None;
            for lit in &clause.body {
                let Literal::Pos(atom) = lit else { continue };
                if atom.terms.first() != Some(file) {
                    continue;
                }
                let name = atom.predicate.as_str();
                if definitions.contains_key(name) {
                    helper = Some(name);
                } else if matches!(
                    name,
                    REL_IMPORT_RESOLVED
                        | REL_IMPORT_RESOLUTION
                        | REL_IMPORT_CYCLE
                        | REL_IMPORT_CYCLE_REPRESENTATIVE
                ) || (relation_has_file_col0(name) && !ENGINE_RELATIONS.contains(&name))
                {
                    continue 'branch;
                }
            }
            let Some(helper) = helper else { return true };
            pending.push(helper);
        }
    }
    false
}

impl LawProgram {
    pub fn demand_plan(&self) -> DemandPlan<'_> {
        let mut definitions = BTreeMap::<&str, Vec<&Clause>>::new();
        for clause in &self.clauses {
            definitions
                .entry(&clause.head.predicate)
                .or_default()
                .push(clause);
        }
        // @lang and @file filter results, not inputs to joins or negation. Revisit a helper
        // reached in both contexts, including through a recursive edge to a different file.
        let scoped = self.lang.is_some() || !self.files.is_empty();
        let mut pending = vec![("violation", scoped)];
        let mut visited = BTreeSet::new();
        let mut relations = BTreeSet::new();
        let mut cross_file = BTreeSet::new();
        while let Some((head, local)) = pending.pop() {
            if !visited.insert((head, local)) {
                continue;
            }
            if let Some(clauses) = definitions.get(head) {
                for clause in clauses {
                    let file = clause
                        .head
                        .terms
                        .first()
                        .filter(|t| local && matches!(t, Term::Var(_) | Term::Str(_)));
                    for literal in &clause.body {
                        if let Literal::Pos(atom) | Literal::Neg(atom) = literal {
                            let name = atom.predicate.as_str();
                            let same_file = file.is_some() && atom.terms.first() == file;
                            // A language literal alone never proves the path matches @file.
                            let same_lang = self.files.is_empty()
                                && name == REL_FILE
                                && matches!(atom.terms.get(1), Some(Term::Str(lang)) if self.lang.as_ref() == Some(lang));
                            pending.push((name, same_file || same_lang));
                        }
                    }
                }
            } else if head != "violation" {
                relations.insert(head.to_owned());
                if scoped && (!local || !relation_has_file_col0(head)) {
                    cross_file.insert(head.to_owned());
                }
            }
        }
        let clauses = self
            .clauses
            .iter()
            .filter(|c| {
                let head = c.head.predicate.as_str();
                visited.contains(&(head, false)) || visited.contains(&(head, true))
            })
            .collect();
        DemandPlan {
            clauses,
            files: &self.files,
            relations,
            cross_file,
            needs_language_files: self.lang.is_some() && needs_language_files(&definitions),
        }
    }

    pub fn callee_filter(&self) -> Option<CompiledPathFilter> {
        self.demand_plan().callee_filter()
    }

    pub fn edb_file_filters(&self) -> BTreeMap<String, CompiledPathFilter> {
        self.demand_plan().edb_file_filters()
    }
}

impl DemandPlan<'_> {
    /// Only a positive input at the exact same position can bound a context lookup.
    pub fn test_context_sites(&self) -> TestContextSites {
        if !self.relations.contains(REL_TEST_CONTEXT) {
            return TestContextSites::NONE;
        }
        let mut sites = TestContextSites::NONE;
        for clause in &self.clauses {
            for lit in &clause.body {
                let (Literal::Pos(atom) | Literal::Neg(atom)) = lit else {
                    continue;
                };
                if atom.predicate != REL_TEST_CONTEXT {
                    continue;
                }
                let Some(at) = atom.terms.get(..3) else {
                    return TestContextSites::ALL;
                };
                if at.contains(&Term::Wildcard) {
                    return TestContextSites::ALL;
                }
                let joined = clause.body.iter().find_map(|input| match input {
                    // A law can define its own predicate with a built-in name.
                    Literal::Pos(other)
                        if other.terms.get(..3) == Some(at)
                            && self.relations.contains(&other.predicate) =>
                    {
                        TestContextSites::for_relation(&other.predicate)
                    }
                    _ => None,
                });
                let Some(joined) = joined else {
                    return TestContextSites::ALL;
                };
                sites = sites.union(joined);
            }
        }
        sites
    }

    /// Derives which `Callee` values of `call` this law can use. `None` means any value.
    ///
    /// Only conditions on the variable in the same clause count. A use without one, such as a
    /// wildcard, a join, or a pattern from another fact, needs every value.
    pub fn callee_filter(&self) -> Option<CompiledPathFilter> {
        const CALLEE: usize = 3;
        let mut all = PathFilter::Empty;
        for clause in &self.clauses {
            for lit in &clause.body {
                let (Literal::Pos(atom) | Literal::Neg(atom)) = lit else {
                    continue;
                };
                if atom.predicate != REL_CALL {
                    continue;
                }
                let one = match atom.terms.get(CALLEE) {
                    Some(Term::Str(value)) => PathFilter::exact(value),
                    Some(Term::Var(var)) => PathFilter::single(direct_atoms_for_var(clause, var)),
                    _ => PathFilter::Any,
                };
                all = all.union_with(&one);
            }
        }
        all.compile()
    }

    /// Statically derives sound per-EDB-relation column-0 (`File`) path filters for this law.
    ///
    /// A relation is present in the returned map only when every reachable occurrence of that
    /// relation in this law is provably constrained to a strict subset of file paths (and the
    /// relation's column 0 is a workspace-relative `File` path per `RELATION_CATALOG`).
    /// Absent relations are unconstrained and must be extracted for all matching files.
    pub fn edb_file_filters(&self) -> BTreeMap<String, CompiledPathFilter> {
        let idb_heads: BTreeSet<&str> = self
            .clauses
            .iter()
            .map(|c| c.head.predicate.as_str())
            .collect();
        let unary_idb = non_recursive_unary_idb_preds(self);

        // 1. Bottom-up: compute sound path filters guaranteed by every non-recursive unary IDB.
        let mut idb_bottom_up: BTreeMap<String, PathFilter> = unary_idb
            .iter()
            .map(|p| (p.clone(), PathFilter::Empty))
            .collect();

        for step in 0..MAX_FIXPOINT_ITERS {
            let mut changed = false;
            for pred in &unary_idb {
                let mut acc = PathFilter::Empty;
                for clause in &self.clauses {
                    if clause.head.predicate != *pred {
                        continue;
                    }
                    let cf = match clause.head.terms.first() {
                        Some(Term::Str(lit)) => PathFilter::exact(lit),
                        Some(Term::Var(v)) => var_filter_in_clause(clause, v, &idb_bottom_up),
                        _ => PathFilter::Any,
                    };
                    acc = acc.union_with(&cf);
                }
                if idb_bottom_up.get(pred) != Some(&acc) {
                    idb_bottom_up.insert(pred.clone(), acc);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
            // A partial union can exclude files required by a longer dependency chain.
            if step + 1 == MAX_FIXPOINT_ITERS {
                return BTreeMap::new();
            }
        }

        // 2. Top-down: propagate caller path demand from `violation` into unary IDB helpers.
        let mut idb_top_down: BTreeMap<String, PathFilter> = unary_idb
            .iter()
            .map(|p| (p.clone(), PathFilter::Empty))
            .collect();

        for step in 0..MAX_FIXPOINT_ITERS {
            let mut changed = false;
            for clause in &self.clauses {
                let head_pred = clause.head.predicate.as_str();
                let head_demand = if head_pred == "violation" || !unary_idb.contains(head_pred) {
                    PathFilter::Any
                } else {
                    idb_top_down
                        .get(head_pred)
                        .cloned()
                        .unwrap_or(PathFilter::Any)
                };
                if matches!(head_demand, PathFilter::Empty) {
                    continue;
                }

                let head_var = match (unary_idb.contains(head_pred), clause.head.terms.first()) {
                    (true, Some(Term::Var(v))) => Some(v.as_str()),
                    _ => None,
                };

                for lit in &clause.body {
                    let (Literal::Pos(atom) | Literal::Neg(atom)) = lit else {
                        continue;
                    };
                    if !unary_idb.contains(&atom.predicate) || atom.terms.len() != 1 {
                        continue;
                    }
                    let call_filter = match &atom.terms[0] {
                        Term::Str(lit) => PathFilter::exact(lit),
                        Term::Var(v) => {
                            let mut f = var_filter_in_clause(clause, v, &idb_bottom_up);
                            if head_var == Some(v.as_str()) {
                                f = f.intersect_with(&head_demand);
                            }
                            f
                        }
                        _ => PathFilter::Any,
                    };
                    let prev = idb_top_down
                        .get(&atom.predicate)
                        .cloned()
                        .unwrap_or(PathFilter::Empty);
                    let next = prev.union_with(&call_filter);
                    if next != prev {
                        idb_top_down.insert(atom.predicate.clone(), next);
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
            if step + 1 == MAX_FIXPOINT_ITERS {
                return BTreeMap::new();
            }
        }

        // 3. Collect union of column-0 path filters for every referenced file-col0 EDB relation.
        let mut edb_filters: BTreeMap<String, PathFilter> = BTreeMap::new();
        for clause in &self.clauses {
            let head_pred = clause.head.predicate.as_str();
            let head_demand = if head_pred == "violation" || !unary_idb.contains(head_pred) {
                PathFilter::Any
            } else {
                idb_top_down
                    .get(head_pred)
                    .cloned()
                    .unwrap_or(PathFilter::Any)
            };
            if matches!(head_demand, PathFilter::Empty) {
                continue;
            }

            let head_var = match (unary_idb.contains(head_pred), clause.head.terms.first()) {
                (true, Some(Term::Var(v))) => Some(v.as_str()),
                _ => None,
            };

            for lit in &clause.body {
                let (Literal::Pos(atom) | Literal::Neg(atom)) = lit else {
                    continue;
                };
                if idb_heads.contains(atom.predicate.as_str()) {
                    continue;
                }
                if !relation_has_file_col0(&atom.predicate) {
                    continue;
                }

                let occ_filter = match atom.terms.first() {
                    Some(Term::Str(lit)) => PathFilter::exact(lit),
                    Some(Term::Var(v)) => {
                        let mut f = var_filter_in_clause(clause, v, &idb_bottom_up);
                        if head_var == Some(v.as_str()) {
                            f = f.intersect_with(&head_demand);
                        }
                        f
                    }
                    _ => PathFilter::Any,
                };

                let entry = edb_filters
                    .entry(atom.predicate.clone())
                    .or_insert(PathFilter::Empty);
                *entry = entry.union_with(&occ_filter);
            }
        }

        let scope = (!self.files.is_empty()).then(|| CompiledPathFilter::for_selectors(self.files));
        let mut compiled = BTreeMap::new();
        for (rel, filter) in edb_filters {
            let mut filter = filter.compile();
            if let Some(scope) = scope.as_ref().filter(|_| !self.cross_file.contains(&rel)) {
                filter = Some(match filter {
                    Some(body) => scope.clone().and(body),
                    None => scope.clone(),
                });
            }
            if let Some(cf) = filter {
                compiled.insert(rel, cf);
            }
        }
        compiled
    }
}

#[cfg(test)]
mod tests {
    use crate::parser::parse_laws;

    #[test]
    fn demand_follows_only_violation_dependencies_including_negation_and_cycles() {
        let laws = parse_laws(
            r#"
@law test/closure
@severity warning
@message "unreferenced"
unused(F) :- git_changed_file(F, _), call(F, _, _, _, _).
unused(F) :- unused(F), string_lit(F, _, _, _).
root(N) :- export(_, _, _, N, _).
root(N) :- root(M), call_edge(M, N).
skip(F) :- call(F, _, _, "ignore", _).
violation(F, L, C, N) :- def(F, L, C, N), !root(N), !skip(F).
violation(F, 1, 1, N) :- import(F, N).
"#,
        )
        .unwrap();
        let law = &laws[0];
        assert_eq!(
            law.edb_relations(),
            ["def", "export", "call_edge", "call", "import"]
                .map(String::from)
                .into()
        );
        let filter = law
            .callee_filter()
            .expect("unused helper must not widen call demand");
        assert!(filter.matches("ignore"));
        assert!(!filter.matches("unrelated"));
    }

    #[test]
    fn derives_direct_regex_and_literal_file_filters() {
        let src = r#"
@law test/json-config
@severity error
@lang json
@message "bad"
violation(File, Line, 1, Val) :-
    data_scalar(File, Line, "scripts.test", Val, "string"),
    matches(File, "(^|/)package\\.json$").
violation(".github/workflows/ci.yml", Line, 1, Val) :-
    data_scalar(".github/workflows/ci.yml", Line, _, Val, "string").
"#;
        let laws = parse_laws(src).unwrap();
        let filters = laws[0].edb_file_filters();
        let ds = filters.get("data_scalar").expect("data_scalar filtered");
        assert!(ds.matches("package.json"));
        assert!(ds.matches("sub/package.json"));
        assert!(ds.matches(".github/workflows/ci.yml"));
        assert!(!ds.matches("test-results/report.json"));
    }

    #[test]
    fn propagates_bottom_up_and_top_down_unary_idb_filters() {
        let src = r#"
@law test/idb-filters
@severity error
@lang rust
@message "bad"
non_test_src(File) :-
    file(File, "rust"),
    starts_with(File, "src/"),
    not contains(File, "/tests/"),
    not ends_with(File, "_tests.rs").
guard_file("xtask/src/main.rs").
guard_file("tools/lint/src/main.rs").
references_manifest(File) :-
    string_lit(File, _, _, Val),
    contains(Val, "manifest").
violation(File, Line, Col, Method) :-
    non_test_src(File),
    method_call(File, Line, Col, Method, _, false).
violation(File, 1, 1, "missing") :-
    guard_file(File),
    !references_manifest(File).
"#;
        let laws = parse_laws(src).unwrap();
        let filters = laws[0].edb_file_filters();

        let mc = filters.get("method_call").expect("method_call filtered");
        assert!(mc.matches("src/core/config.rs"));
        assert!(!mc.matches("tests/integration.rs"));
        assert!(!mc.matches("src/core/tests/a.rs"));
        assert!(!mc.matches("src/core/foo_tests.rs"));

        let sl = filters
            .get("string_lit")
            .expect("string_lit top-down filtered");
        assert!(sl.matches("xtask/src/main.rs"));
        assert!(sl.matches("tools/lint/src/main.rs"));
        assert!(!sl.matches("src/core/config.rs"));
    }

    #[test]
    fn widens_to_unconstrained_when_any_rule_is_unfiltered_or_regex_invalid() {
        let src = r#"
@law test/unfiltered
@severity error
@lang ts
@message "bad"
violation(File, Line, Col, Callee) :-
    call(File, Line, Col, Callee, false),
    matches(File, "^src/").
violation(File, Line, Col, Callee) :-
    call(File, Line, Col, Callee, false).
"#;
        let laws = parse_laws(src).unwrap();
        let filters = laws[0].edb_file_filters();
        assert!(!filters.contains_key("call"));

        let bad_re = r#"
@law test/bad-regex
@severity error
@lang ts
@message "bad"
violation(File, Line, Col, Callee) :-
    call(File, Line, Col, Callee, false),
    matches(File, "[unclosed").
"#;
        let bad_laws = parse_laws(bad_re).unwrap();
        let bad_filters = bad_laws[0].edb_file_filters();
        if let Some(call_filter) = bad_filters.get("call") {
            assert!(
                call_filter.matches("any/path.ts"),
                "invalid regex must fail open when lazily compiled"
            );
        }
    }

    #[test]
    fn callee_filter_keeps_every_call_that_a_law_can_use() {
        let filter = |body: &str| {
            let src = format!("@law t/x\n@severity error\n@message \"m\"\n{body}\n");
            parse_laws(&src).unwrap()[0].callee_filter()
        };
        // Each case lists callees that must pass and callees that must not.
        for (body, keeps, drops) in [
            (
                r#"violation(F, L, C, N) :- call(F, L, C, N, _), matches(N, "^(a|b)$")."#,
                vec!["a", "b"],
                vec!["ab"],
            ),
            (
                r#"violation(F, L, C, "x") :- call(F, L, C, "eval", false)."#,
                vec!["eval"],
                vec!["evaluate"],
            ),
            (
                r#"violation(F, L, C, N) :- call(F, L, C, N, _), !starts_with(N, "ok.")."#,
                vec!["bad", "x.ok."],
                vec!["ok.run"],
            ),
            // Two uses in one law keep the calls of both.
            (
                r#"violation(F, L, C, N) :- call(F, L, C, N, _), N == "a".
violation(F, L, C, N) :- call(F, L, C, N, _), ends_with(N, "z")."#,
                vec!["a", "xz"],
                vec!["b"],
            ),
            // A negated use needs the same values as the variable it tests.
            (
                r#"violation(F, 1, 1, N) :- def(F, _, _, N), N == "init", !call(F, _, _, N, _)."#,
                vec!["init"],
                vec!["other"],
            ),
        ] {
            let filter = filter(body).unwrap_or_else(|| panic!("no filter for {body}"));
            for callee in keeps {
                assert!(filter.matches(callee), "{callee} must pass: {body}");
            }
            for callee in drops {
                assert!(!filter.matches(callee), "{callee} must not pass: {body}");
            }
        }
        // These laws can use any callee, so there must be no filter.
        for body in [
            "violation(F, L, C, N) :- call(F, L, C, N, _).",
            "violation(F, L, C, \"x\") :- call(F, L, C, _, _).",
            "violation(F, L, C, N) :- call(F, L, C, N, _), law_param(\"t/x\", \"p\", P), matches(N, P).",
            "violation(F, L, C, N) :- def(F, L, C, N), !call(F, _, _, N, _).",
            "violation(F, L, C, N) :- call(F, L, C, N, _), N == \"a\".\nviolation(F, L, C, N) :- call(F, L, C, N, _), def(F, _, _, N).",
        ] {
            assert!(filter(body).is_none(), "{body}");
        }
    }
}
