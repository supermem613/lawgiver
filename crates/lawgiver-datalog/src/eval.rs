use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};
use std::path::{Component, Path, PathBuf};

use lawgiver_core::facts::{FactDatabase, FactRelation, FactValue};

use crate::ast::{Atom, Clause, CompareOp, LawProgram, Literal, StringPredOp, Term};
use crate::fast_regex::CompiledRegex;
use crate::DatalogError;

/// Fast non-cryptographic hasher for internal join/anti-join tables and derived tuple sets.
/// Output ordering never depends on hash order because violations are sorted before returning.
#[derive(Default)]
struct FastHasher {
    hash: u64,
}

impl FastHasher {
    const K: u64 = 0x517c_c1b7_2722_0a95;

    #[inline]
    fn add_to_hash(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(Self::K);
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let word = u64::from_ne_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            self.add_to_hash(word);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let word = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            self.add_to_hash(u64::from(word));
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let word = u16::from_ne_bytes([bytes[0], bytes[1]]);
            self.add_to_hash(u64::from(word));
            bytes = &bytes[2..];
        }
        if let Some(&b) = bytes.first() {
            self.add_to_hash(u64::from(b));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add_to_hash(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add_to_hash(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add_to_hash(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_to_hash(i as u64);
    }

    #[inline]
    fn write_i64(&mut self, i: i64) {
        self.add_to_hash(i as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }
}

type FastHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FastHasher>>;
type FastHashSet<T> = HashSet<T, BuildHasherDefault<FastHasher>>;

/// Reusable evaluation cache shared across multiple `evaluate_law_with_cache` calls
/// (for example across events in `lawgiver hook -S` stream mode).
#[derive(Debug, Default)]
pub struct EvalCache {
    regex_cache: HashMap<String, CompiledRegex>,
    ancestor_cache: HashMap<(String, String), bool>,
    ancestor_root: Option<PathBuf>,
    ancestor_base: Option<PathBuf>,
    #[cfg(test)]
    join_plans: Vec<JoinStrategy>,
    #[cfg(test)]
    clause_rows: Vec<(String, usize)>,
}

impl EvalCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a cache whose `ancestor_has` probes never ascend above `root`.
    /// Used by `lawgiver test` marker fixtures so host filesystem markers outside the
    /// synthetic test directory cannot pollute hermetic tests.
    pub fn with_ancestor_root(root: PathBuf) -> Self {
        Self {
            ancestor_root: Some(root),
            ..Self::default()
        }
    }

    /// Resolve relative marker probes from the request directory, not the worker's directory.
    pub fn set_ancestor_base(&mut self, base: Option<&Path>) {
        if self.ancestor_base.as_deref() != base {
            self.ancestor_base = base.map(Path::to_path_buf);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawViolation {
    pub file: String,
    pub line: i64,
    pub column: i64,
    pub symbol: String,
    pub custom_message: Option<String>,
}

struct LocalInterner<'a> {
    base: &'a lawgiver_core::intern::StringInterner,
    base_len: u32,
    extra_to_id: HashMap<String, lawgiver_core::intern::SymbolId>,
    extra_to_str: Vec<String>,
}

impl<'a> LocalInterner<'a> {
    fn new(base: &'a lawgiver_core::intern::StringInterner) -> Self {
        Self {
            base,
            base_len: base.len() as u32,
            extra_to_id: HashMap::new(),
            extra_to_str: Vec::new(),
        }
    }

    fn intern(&mut self, value: &str) -> lawgiver_core::intern::SymbolId {
        if let Some(id) = self.base.get(value) {
            return id;
        }
        if let Some(&id) = self.extra_to_id.get(value) {
            return id;
        }
        let id = lawgiver_core::intern::SymbolId(self.base_len + self.extra_to_str.len() as u32);
        let owned = value.to_owned();
        self.extra_to_str.push(owned.clone());
        self.extra_to_id.insert(owned, id);
        id
    }

    fn get(&self, value: &str) -> Option<lawgiver_core::intern::SymbolId> {
        self.base
            .get(value)
            .or_else(|| self.extra_to_id.get(value).copied())
    }

    fn resolve(&self, id: lawgiver_core::intern::SymbolId) -> &str {
        if id.0 < self.base_len {
            self.base.resolve(id)
        } else {
            &self.extra_to_str[(id.0 - self.base_len) as usize]
        }
    }

    fn display(&self, value: FactValue) -> String {
        match value {
            FactValue::Sym(id) => self.resolve(id).to_owned(),
            FactValue::Int(n) => n.to_string(),
            FactValue::Bool(b) => b.to_string(),
        }
    }
}

/// Evaluates a single `LawProgram` against the read-only base `FactDatabase` using
/// stratified semi-naive fixpoint evaluation.
pub fn evaluate_law(
    law: &LawProgram,
    base_db: &FactDatabase,
) -> Result<Vec<RawViolation>, DatalogError> {
    let mut cache = EvalCache::new();
    evaluate_law_with_cache(law, base_db, &mut cache)
}

/// Evaluates a single `LawProgram` using a caller-owned `EvalCache` so compiled regexes
/// and `ancestor_has` filesystem probes are reused across repeated evaluations.
pub fn evaluate_law_with_cache(
    law: &LawProgram,
    base_db: &FactDatabase,
    cache: &mut EvalCache,
) -> Result<Vec<RawViolation>, DatalogError> {
    let strata = stratify(&law.clauses)?;
    // A clause without facts is skipped, and scans load only facts that a law can match. Check
    // every pattern first, so that a broken law is an error and not a silent pass.
    validate_clause_regexes(&law.clauses, cache)?;
    let mut derived: RelationMap = BTreeMap::new();
    let mut interner = LocalInterner::new(&base_db.interner);

    // Seed ground unit clauses first.
    for clause in &law.clauses {
        if clause.body.is_empty() {
            let tuple: Vec<FactValue> = clause
                .head
                .terms
                .iter()
                .map(|term| ground_term_to_val(term, &mut interner))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| DatalogError::UnsafeVariable {
                    law_id: law.id.clone(),
                    var: "<unit-clause-var>".into(),
                })?;
            derived
                .entry(clause.head.predicate.clone())
                .or_default()
                .insert(tuple);
        }
    }

    // Collect predicates defined by any clause head so we can distinguish pure-base relations.
    let defined_preds: FastHashSet<&str> = law
        .clauses
        .iter()
        .map(|c| c.head.predicate.as_str())
        .collect();
    let pos_referenced_preds: FastHashSet<&str> = law
        .clauses
        .iter()
        .flat_map(|c| c.body.iter())
        .filter_map(|lit| match lit {
            Literal::Pos(atom) => Some(atom.predicate.as_str()),
            _ => None,
        })
        .collect();

    let mut lazy_clauses: FastHashMap<&str, Vec<&Clause>> = FastHashMap::default();
    let mut lazy_cache: FastHashMap<&str, LazyNegCache> = FastHashMap::default();
    let mut sym_memos: SymMemoMap = FastHashMap::default();

    // Evaluate each SCC stratum in bottom-up topological order.
    for stratum in strata {
        let stratum_clauses: Vec<&Clause> = law
            .clauses
            .iter()
            .filter(|c| !c.body.is_empty() && stratum.preds.contains(&c.head.predicate))
            .collect();
        if stratum_clauses.is_empty() {
            continue;
        }

        if !stratum.recursive {
            if stratum.preds.len() == 1 {
                let pred = stratum_clauses[0].head.predicate.as_str();
                if is_lazy_neg_eligible(
                    pred,
                    &stratum_clauses,
                    base_db,
                    &derived,
                    &defined_preds,
                    &pos_referenced_preds,
                ) {
                    lazy_clauses.insert(pred, stratum_clauses);
                    continue;
                }
            }
            for clause in &stratum_clauses {
                let mut ctx = EvalCtx {
                    base_db,
                    derived: &mut derived,
                    lazy_clauses: &lazy_clauses,
                    lazy_cache: &mut lazy_cache,
                    sym_memos: &mut sym_memos,
                    cache,
                    interner: &mut interner,
                    law_id: &law.id,
                };
                let produced = eval_clause(clause, None, None, &mut ctx)?;
                if produced.is_empty() {
                    continue;
                }
                let base_rel = base_db.relation(&clause.head.predicate);
                let target = derived.entry(clause.head.predicate.clone()).or_default();
                for tuple in produced {
                    if base_rel.is_none_or(|rows| !rows.contains(&tuple)) {
                        target.insert(tuple);
                    }
                }
            }
            continue;
        }

        if let Some((path, edge)) = cycle_query(&stratum_clauses, &law.clauses) {
            if !derived.contains_key(path)
                && base_db.relation(path).is_none()
                && base_db.relation(edge).is_none()
            {
                if let Some(edges) = derived.get(edge) {
                    let paths = cycle_return_paths(edges);
                    derived.insert(path.to_owned(), paths);
                }
                continue;
            }
        }

        let mut delta: RelationMap = BTreeMap::new();
        for pred in &stratum.preds {
            if let Some(seed) = derived.get(pred) {
                delta.insert(pred.clone(), seed.clone());
            }
        }

        let mut first_round = true;
        loop {
            let mut next_delta: RelationMap = BTreeMap::new();
            for clause in &stratum_clauses {
                let is_recursive = clause.body.iter().any(|lit| match lit {
                    Literal::Pos(atom) => stratum.preds.contains(&atom.predicate),
                    _ => false,
                });

                if !first_round && !is_recursive {
                    continue;
                }

                let produced = if first_round || !is_recursive {
                    let mut ctx = EvalCtx {
                        base_db,
                        derived: &mut derived,
                        lazy_clauses: &lazy_clauses,
                        lazy_cache: &mut lazy_cache,
                        sym_memos: &mut sym_memos,
                        cache,
                        interner: &mut interner,
                        law_id: &law.id,
                    };
                    eval_clause(clause, None, None, &mut ctx)?
                } else {
                    let mut all_new = Vec::new();
                    for (lit_idx, lit) in clause.body.iter().enumerate() {
                        if let Literal::Pos(atom) = lit {
                            if delta
                                .get(&atom.predicate)
                                .is_some_and(|rows| !rows.is_empty())
                            {
                                let mut ctx = EvalCtx {
                                    base_db,
                                    derived: &mut derived,
                                    lazy_clauses: &lazy_clauses,
                                    lazy_cache: &mut lazy_cache,
                                    sym_memos: &mut sym_memos,
                                    cache,
                                    interner: &mut interner,
                                    law_id: &law.id,
                                };
                                let rows =
                                    eval_clause(clause, Some((lit_idx, &delta)), None, &mut ctx)?;
                                all_new.extend(rows);
                            }
                        }
                    }
                    all_new
                };

                let base_rel = base_db.relation(&clause.head.predicate);
                let derived_rel = derived.get(&clause.head.predicate);
                for tuple in produced {
                    let exists_in_base = base_rel.is_some_and(|rows| rows.contains(&tuple));
                    let exists_in_derived = derived_rel.is_some_and(|rows| rows.contains(&tuple));
                    if !exists_in_base && !exists_in_derived {
                        next_delta
                            .entry(clause.head.predicate.clone())
                            .or_default()
                            .insert(tuple);
                    }
                }
            }

            first_round = false;
            if next_delta.is_empty() {
                break;
            }
            for (pred, rows) in &next_delta {
                derived
                    .entry(pred.clone())
                    .or_default()
                    .extend(rows.iter().cloned());
            }
            delta = next_delta;
        }
    }

    let mut violations = Vec::new();
    let lang_filter: Option<(FactValue, &FactRelation)> = law.lang.as_deref().and_then(|req| {
        let file_rows = base_db.relation("file")?;
        let sym = base_db.interner.get(req);
        // When `file` facts exist in the DB, keep only violations whose file matches `@lang`.
        // If `req` was never interned, no file has that language tag, so an empty match filters all.
        let lang_val = sym
            .map(FactValue::Sym)
            .unwrap_or_else(|| FactValue::Sym(interner.intern(req)));
        Some((lang_val, file_rows))
    });

    // Inventory paths can exist without any file facts. A combined file and language
    // selector needs positive evidence of the language. Hook payloads have no file table.
    if !law.files.is_empty()
        && lang_filter.is_none()
        && law.lang.as_deref().is_some_and(|tag| tag != "hook")
    {
        return Ok(violations);
    }

    if let Some(rows) = derived.get("violation") {
        for tuple in rows {
            if tuple.len() < 3 {
                continue;
            }
            if let Some((lang_val, file_rows)) = lang_filter {
                if !file_rows.contains(&[tuple[0], lang_val]) {
                    continue;
                }
            }
            let file = interner.display(tuple[0]);
            if !law.files.is_empty() && !law.files.iter().any(|selector| selector.matches(&file)) {
                continue;
            }
            let line = tuple[1].as_int().unwrap_or(1);
            let column = tuple[2].as_int().unwrap_or(1);
            let symbol = tuple
                .get(3)
                .map(|v| interner.display(*v))
                .unwrap_or_default();
            let custom_message = tuple.get(4).map(|v| interner.display(*v));
            violations.push(RawViolation {
                file,
                line,
                column,
                symbol,
                custom_message,
            });
        }
    }

    violations.sort_unstable_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.symbol.cmp(&b.symbol))
            .then_with(|| a.custom_message.cmp(&b.custom_message))
    });

    Ok(violations)
}

fn ground_term_to_val(term: &Term, interner: &mut LocalInterner<'_>) -> Option<FactValue> {
    match term {
        Term::Str(s) => Some(FactValue::Sym(interner.intern(s))),
        Term::Int(n) => Some(FactValue::Int(*n)),
        Term::Bool(b) => Some(FactValue::Bool(*b)),
        Term::Var(_) | Term::Wildcard => None,
    }
}

type DerivedRelation = FastHashSet<Vec<FactValue>>;
type RelationMap = BTreeMap<String, DerivedRelation>;
type SlotEnv = Vec<Option<FactValue>>;

// A full transitive closure is unnecessary only when every read of path(B,A)
// is constrained by edge(A,B). Match the exact seed and extension, not names.
fn cycle_query<'a>(rules: &[&'a Clause], clauses: &[Clause]) -> Option<(&'a str, &'a str)> {
    fn pair(atom: &Atom) -> Option<(&str, &str)> {
        match atom.terms.as_slice() {
            [Term::Var(a), Term::Var(b)] if a != b => Some((a, b)),
            _ => None,
        }
    }
    let [seed, step] = rules else { return None };
    let [Literal::Pos(edge)] = seed.body.as_slice() else {
        return None;
    };
    let [Literal::Pos(prefix), Literal::Pos(last)] = step.body.as_slice() else {
        return None;
    };
    let path = seed.head.predicate.as_str();
    let (a, b) = pair(&step.head)?;
    let (start, mid) = pair(prefix)?;
    if path == "violation"
        || path == edge.predicate
        || step.head.predicate != path
        || prefix.predicate != path
        || edge.predicate != last.predicate
        || pair(&seed.head)? != pair(edge)?
        || a != start
        || pair(last)? != (mid, b)
    {
        return None;
    }
    for clause in clauses {
        if clause.head.predicate == path {
            continue;
        }
        for literal in &clause.body {
            match literal {
                Literal::Neg(atom) if atom.predicate == path => return None,
                Literal::Pos(atom) if atom.predicate == path => {
                    let (x, y) = pair(atom)?;
                    if !clause.body.iter().any(|lit| {
                        matches!(lit, Literal::Pos(other)
                        if other.predicate == edge.predicate && pair(other) == Some((y,x)))
                    }) {
                        return None;
                    }
                }
                _ => {}
            }
        }
    }
    Some((path, &edge.predicate))
}

fn cycle_return_paths(edges: &DerivedRelation) -> DerivedRelation {
    let mut adj = BTreeMap::<_, BTreeSet<_>>::new();
    for row in edges {
        if let &[from, to] = row.as_slice() {
            adj.entry(from).or_default().insert(to);
        }
    }
    let mut paths = DerivedRelation::default();
    for mut group in lawgiver_core::graph::strongly_connected_components(&adj) {
        for (from, to) in lawgiver_core::graph::component_edges(&adj, &mut group) {
            paths.insert(vec![to, from]);
        }
    }
    paths
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JoinStrategy {
    SortedMerge,
    Indexed,
    #[cfg(test)]
    General,
}

#[derive(Default)]
struct LazyNegCache {
    evaluated_col0: FastHashSet<FactValue>,
    fully_materialized: bool,
}

type SymMemoKey = (StringPredOp, lawgiver_core::intern::SymbolId);
type SymMemoMap = FastHashMap<SymMemoKey, SymPredMemo>;

struct EvalCtx<'a, 'b, 'law> {
    base_db: &'a FactDatabase,
    derived: &'a mut RelationMap,
    lazy_clauses: &'a FastHashMap<&'law str, Vec<&'law Clause>>,
    lazy_cache: &'a mut FastHashMap<&'law str, LazyNegCache>,
    sym_memos: &'a mut SymMemoMap,
    cache: &'a mut EvalCache,
    interner: &'a mut LocalInterner<'b>,
    law_id: &'a str,
}

fn is_lazy_neg_eligible(
    pred: &str,
    clauses: &[&Clause],
    base_db: &FactDatabase,
    derived: &RelationMap,
    defined_preds: &FastHashSet<&str>,
    pos_referenced_preds: &FastHashSet<&str>,
) -> bool {
    if pred == "violation"
        || base_db.relation(pred).is_some()
        || derived.contains_key(pred)
        || pos_referenced_preds.contains(pred)
    {
        return false;
    }
    clauses.iter().all(|clause| {
        let Some(Term::Var(v0)) = clause.head.terms.first() else {
            return false;
        };
        clause.body.iter().any(|lit| match lit {
            Literal::Pos(atom) => {
                atom.terms
                    .first()
                    .is_some_and(|t| matches!(t, Term::Var(v) if v == v0))
                    && base_db.relation(&atom.predicate).is_some()
                    && !defined_preds.contains(atom.predicate.as_str())
            }
            _ => false,
        })
    })
}

fn validate_clause_regexes(clauses: &[Clause], cache: &mut EvalCache) -> Result<(), DatalogError> {
    for clause in clauses {
        for lit in &clause.body {
            if let Literal::StringPred {
                op: StringPredOp::Matches,
                right: Term::Str(pat),
                ..
            } = lit
            {
                if !cache.regex_cache.contains_key(pat.as_str()) {
                    let compiled = CompiledRegex::compile(pat)?;
                    cache.regex_cache.insert(pat.clone(), compiled);
                }
            }
        }
    }
    Ok(())
}

const MAX_LAZY_SEED_KEYS: usize = 32;

fn ensure_lazy_neg_materialized(
    pred: &str,
    seed_vals: Option<&[FactValue]>,
    ctx: &mut EvalCtx<'_, '_, '_>,
) -> Result<(), DatalogError> {
    let Some((&pred_key, clauses)) = ctx.lazy_clauses.get_key_value(pred) else {
        return Ok(());
    };
    let entry = ctx.lazy_cache.entry(pred_key).or_default();
    if entry.fully_materialized {
        return Ok(());
    }

    let missing: Option<Vec<FactValue>> = match seed_vals {
        Some(vals) => {
            let mut unseen = Vec::new();
            for &v in vals {
                if entry.evaluated_col0.insert(v) {
                    unseen.push(v);
                }
            }
            if unseen.is_empty() {
                return Ok(());
            }
            if unseen.len() > MAX_LAZY_SEED_KEYS {
                // Large demand sets (e.g., whole-graph anti-joins like `!allowed_edge`) are
                // faster when evaluated by the normal join planner than by seeding every key.
                entry.fully_materialized = true;
                None
            } else {
                Some(unseen)
            }
        }
        None => {
            entry.fully_materialized = true;
            None
        }
    };

    for &clause in clauses {
        let produced = eval_clause(clause, None, missing.as_deref(), ctx)?;
        if produced.is_empty() {
            continue;
        }
        let target = ctx.derived.entry(pred.to_owned()).or_default();
        for tuple in produced {
            target.insert(tuple);
        }
    }
    Ok(())
}

fn ensure_lazy_neg_for_envs(
    atom: &CompiledAtom<'_>,
    envs: &[SlotEnv],
    ctx: &mut EvalCtx<'_, '_, '_>,
) -> Result<(), DatalogError> {
    if envs.is_empty() || !ctx.lazy_clauses.contains_key(atom.predicate) {
        return Ok(());
    }
    match atom.terms.first().copied() {
        Some(CompiledTerm::Ground(val)) => {
            ensure_lazy_neg_materialized(atom.predicate, Some(&[val]), ctx)
        }
        Some(CompiledTerm::Var(slot)) => {
            let mut vals = Vec::with_capacity(envs.len());
            for env in envs {
                if let Some(v) = env[slot] {
                    vals.push(v);
                } else {
                    return ensure_lazy_neg_materialized(atom.predicate, None, ctx);
                }
            }
            ensure_lazy_neg_materialized(atom.predicate, Some(&vals), ctx)
        }
        _ => ensure_lazy_neg_materialized(atom.predicate, None, ctx),
    }
}

fn ensure_lazy_neg_for_single_env(
    atom: &CompiledAtom<'_>,
    env: &SlotEnv,
    ctx: &mut EvalCtx<'_, '_, '_>,
) -> Result<(), DatalogError> {
    if !ctx.lazy_clauses.contains_key(atom.predicate) {
        return Ok(());
    }
    match atom.terms.first().copied() {
        Some(CompiledTerm::Ground(val)) => {
            ensure_lazy_neg_materialized(atom.predicate, Some(&[val]), ctx)
        }
        Some(CompiledTerm::Var(slot)) => match env[slot] {
            Some(val) => ensure_lazy_neg_materialized(atom.predicate, Some(&[val]), ctx),
            None => ensure_lazy_neg_materialized(atom.predicate, None, ctx),
        },
        _ => ensure_lazy_neg_materialized(atom.predicate, None, ctx),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CompiledTerm {
    Var(usize),
    Wildcard,
    Ground(FactValue),
}

struct CompiledAtom<'a> {
    predicate: &'a str,
    terms: Vec<CompiledTerm>,
}

enum CompiledFilter<'a> {
    Neg(CompiledAtom<'a>),
    Compare {
        op: CompareOp,
        left: CompiledTerm,
        right: CompiledTerm,
    },
    StringPred {
        negated: bool,
        op: StringPredOp,
        left: CompiledTerm,
        right: CompiledTerm,
    },
    Concat {
        parts: Vec<CompiledTerm>,
        out: CompiledTerm,
    },
    ResolvePath {
        base: CompiledTerm,
        rel: CompiledTerm,
        out: CompiledTerm,
    },
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum JoinKey {
    One(FactValue),
    Two(FactValue, FactValue),
    Many(Vec<FactValue>),
}

impl JoinKey {
    #[inline]
    fn from_tuple(cols: &[(usize, usize)], tuple: &[FactValue]) -> Self {
        match cols {
            [(c0, _)] => Self::One(tuple[*c0]),
            [(c0, _), (c1, _)] => Self::Two(tuple[*c0], tuple[*c1]),
            _ => Self::Many(cols.iter().map(|(c, _)| tuple[*c]).collect()),
        }
    }

    #[inline]
    fn from_env(cols: &[(usize, usize)], env: &[Option<FactValue>]) -> Self {
        match cols {
            [(_, v0)] => Self::One(env[*v0].expect("bound join var")),
            [(_, v0), (_, v1)] => Self::Two(
                env[*v0].expect("bound join var"),
                env[*v1].expect("bound join var"),
            ),
            _ => Self::Many(
                cols.iter()
                    .map(|(_, v)| env[*v].expect("bound join var"))
                    .collect(),
            ),
        }
    }

    #[inline]
    fn from_neg_tuple(cols: &[(usize, CompiledTerm)], tuple: &[FactValue]) -> Self {
        match cols {
            [(c0, _)] => Self::One(tuple[*c0]),
            [(c0, _), (c1, _)] => Self::Two(tuple[*c0], tuple[*c1]),
            _ => Self::Many(cols.iter().map(|(c, _)| tuple[*c]).collect()),
        }
    }

    #[inline]
    fn from_neg_env(cols: &[(usize, CompiledTerm)], env: &[Option<FactValue>]) -> Option<Self> {
        match cols {
            [(_, t0)] => Some(Self::One(resolve_compiled_term(*t0, env)?)),
            [(_, t0), (_, t1)] => Some(Self::Two(
                resolve_compiled_term(*t0, env)?,
                resolve_compiled_term(*t1, env)?,
            )),
            _ => {
                let mut key = Vec::with_capacity(cols.len());
                for (_, term) in cols {
                    key.push(resolve_compiled_term(*term, env)?);
                }
                Some(Self::Many(key))
            }
        }
    }
}

struct VarTable<'a> {
    by_name: HashMap<&'a str, usize>,
    names: Vec<&'a str>,
}

impl<'a> VarTable<'a> {
    fn new() -> Self {
        Self {
            by_name: HashMap::new(),
            names: Vec::new(),
        }
    }

    fn slot(&mut self, name: &'a str) -> usize {
        if let Some(&id) = self.by_name.get(name) {
            return id;
        }
        let id = self.names.len();
        self.names.push(name);
        self.by_name.insert(name, id);
        id
    }

    fn compile_term(&mut self, term: &'a Term, interner: &mut LocalInterner<'_>) -> CompiledTerm {
        match term {
            Term::Var(name) => CompiledTerm::Var(self.slot(name.as_str())),
            Term::Wildcard => CompiledTerm::Wildcard,
            Term::Str(s) => CompiledTerm::Ground(FactValue::Sym(interner.intern(s))),
            Term::Int(n) => CompiledTerm::Ground(FactValue::Int(*n)),
            Term::Bool(b) => CompiledTerm::Ground(FactValue::Bool(*b)),
        }
    }

    fn compile_atom(
        &mut self,
        atom: &'a Atom,
        interner: &mut LocalInterner<'_>,
    ) -> CompiledAtom<'a> {
        CompiledAtom {
            predicate: atom.predicate.as_str(),
            terms: atom
                .terms
                .iter()
                .map(|t| self.compile_term(t, interner))
                .collect(),
        }
    }
}

#[inline]
fn resolve_compiled_term(term: CompiledTerm, env: &[Option<FactValue>]) -> Option<FactValue> {
    match term {
        CompiledTerm::Var(slot) => env[slot],
        CompiledTerm::Wildcard => None,
        CompiledTerm::Ground(val) => Some(val),
    }
}

#[inline]
fn term_is_bound(term: CompiledTerm, bound: &[bool]) -> bool {
    match term {
        CompiledTerm::Var(slot) => bound[slot],
        CompiledTerm::Wildcard | CompiledTerm::Ground(_) => true,
    }
}

fn mark_terms_live(terms: &[CompiledTerm], live: &mut [bool]) {
    for &term in terms {
        if let CompiledTerm::Var(slot) = term {
            live[slot] = true;
        }
    }
}

fn mark_filter_vars_live(filter: &CompiledFilter<'_>, live: &mut [bool]) {
    match filter {
        CompiledFilter::Neg(atom) => mark_terms_live(&atom.terms, live),
        CompiledFilter::Compare { left, right, .. }
        | CompiledFilter::StringPred { left, right, .. } => {
            mark_terms_live(&[*left, *right], live);
        }
        CompiledFilter::Concat { parts, out } => {
            mark_terms_live(parts, live);
            mark_terms_live(&[*out], live);
        }
        CompiledFilter::ResolvePath { base, rel, out } => {
            mark_terms_live(&[*base, *rel, *out], live);
        }
    }
}

fn filter_is_ready(filter: &CompiledFilter<'_>, bound: &[bool]) -> bool {
    match filter {
        CompiledFilter::Compare { left, right, .. }
        | CompiledFilter::StringPred { left, right, .. } => {
            term_is_bound(*left, bound) && term_is_bound(*right, bound)
        }
        CompiledFilter::Neg(atom) => atom.terms.iter().all(|t| term_is_bound(*t, bound)),
        CompiledFilter::Concat { parts, .. } => parts.iter().all(|p| term_is_bound(*p, bound)),
        CompiledFilter::ResolvePath { base, rel, .. } => {
            term_is_bound(*base, bound) && term_is_bound(*rel, bound)
        }
    }
}

fn is_inlineable_filter(filter: &CompiledFilter<'_>) -> bool {
    matches!(
        filter,
        CompiledFilter::Compare { .. } | CompiledFilter::StringPred { .. }
    )
}

fn select_next_atom(
    remaining: &[(usize, CompiledAtom<'_>)],
    bound_vars: &[bool],
    any_bound: bool,
    filters: &[CompiledFilter<'_>],
    filter_applied: &[bool],
    delta_override: Option<(usize, &RelationMap)>,
    ctx: &EvalCtx<'_, '_, '_>,
) -> usize {
    if remaining.len() == 1 {
        return 0;
    }

    let mut best_idx = 0usize;
    let mut best_score = (u8::MAX, usize::MAX);

    for (pos, &(lit_idx, ref atom)) in remaining.iter().enumerate() {
        let (base_source, derived_source) = match delta_override {
            Some((target_idx, delta_map)) if target_idx == lit_idx => {
                (None, delta_map.get(atom.predicate))
            }
            _ => (
                ctx.base_db.relation(atom.predicate),
                ctx.derived.get(atom.predicate),
            ),
        };
        let base_len = base_source.map_or(0, FactRelation::len);
        let derived_len = derived_source.map_or(0, DerivedRelation::len);

        let mut ground_non_col0 = 0usize;
        let mut has_bound_var = false;
        let mut col0_bound = false;
        let mut col0_ground: Option<FactValue> = None;
        let mut col0_new_var: Option<usize> = None;

        for (col, term) in atom.terms.iter().enumerate() {
            match *term {
                CompiledTerm::Wildcard => {}
                CompiledTerm::Ground(v) => {
                    if col == 0 {
                        col0_ground = Some(v);
                    } else {
                        ground_non_col0 += 1;
                    }
                }
                CompiledTerm::Var(slot) => {
                    if bound_vars[slot] {
                        has_bound_var = true;
                        if col == 0 {
                            col0_bound = true;
                        }
                    } else if col == 0 {
                        col0_new_var = Some(slot);
                    }
                }
            }
        }

        let mut est =
            if let (Some(v), Some(base_rows), None) = (col0_ground, base_source, derived_source) {
                base_rows.range_len_by_col0(v)
            } else {
                base_len.saturating_add(derived_len)
            };

        for _ in 0..ground_non_col0 {
            est = est.div_ceil(8);
        }

        if let Some(slot0) = col0_new_var {
            let has_col0_filter = filters.iter().enumerate().any(|(idx, f)| {
                !filter_applied[idx]
                    && is_inlineable_filter(f)
                    && filter_depends_only_on_slot(f, slot0, bound_vars)
            });
            if has_col0_filter {
                est = est.div_ceil(4);
            }
        }

        let tier = if !any_bound || (has_bound_var && (col0_bound || col0_ground.is_some())) {
            0
        } else if has_bound_var {
            1
        } else {
            2
        };

        let score = (tier, est);
        if score < best_score {
            best_score = score;
            best_idx = pos;
        }
    }

    best_idx
}

#[inline]
fn filter_depends_only_on_slot(
    filter: &CompiledFilter<'_>,
    slot0: usize,
    bound_vars: &[bool],
) -> bool {
    let check = |term: CompiledTerm| match term {
        CompiledTerm::Var(slot) => slot == slot0 || bound_vars[slot],
        CompiledTerm::Wildcard | CompiledTerm::Ground(_) => true,
    };
    match filter {
        CompiledFilter::Compare { left, right, .. }
        | CompiledFilter::StringPred { left, right, .. } => check(*left) && check(*right),
        _ => false,
    }
}

fn prefer_indexed(keys: usize, rows: usize) -> bool {
    keys.saturating_mul(16) < rows
}

struct PrefixJoin<'db> {
    keys: &'db FactRelation,
    rows: &'db FactRelation,
    excluded: Option<&'db FactRelation>,
    qualifier: FactValue,
    key_len: usize,
    row_len: usize,
    slots: Vec<usize>,
}

impl<'db> PrefixJoin<'db> {
    // K is a prefix of V. A(K, constant) is a membership test, not a
    // many-to-many join. Only the trailing columns of B(V, ...) may be ignored.
    fn plan(
        keys: &CompiledAtom<'_>,
        rows: &CompiledAtom<'_>,
        filters: &[CompiledFilter<'_>],
        ctx: &EvalCtx<'db, '_, '_>,
    ) -> Option<Self> {
        let (CompiledTerm::Ground(qualifier), prefix) = keys.terms.split_last()? else {
            return None;
        };
        if prefix.is_empty() || !rows.terms.starts_with(prefix) {
            return None;
        }
        let mut slots = Vec::new();
        for term in &rows.terms {
            match *term {
                CompiledTerm::Var(slot) if !slots.contains(&slot) => slots.push(slot),
                CompiledTerm::Wildcard => break,
                _ => return None,
            }
        }
        if slots.len() <= prefix.len()
            || !rows.terms[slots.len()..]
                .iter()
                .all(|t| *t == CompiledTerm::Wildcard)
        {
            return None;
        }

        let base = |name: &str| {
            if ctx.derived.contains_key(name) || ctx.lazy_clauses.contains_key(name) {
                return None;
            }
            ctx.base_db.relation(name)
        };
        // Fixed patterns are validated before planning. Dynamic patterns and filesystem
        // probes must not be deferred past a join that could discard their inputs.
        let excluded = match filters.first() {
            Some(CompiledFilter::Neg(first)) => {
                for filter in filters {
                    let CompiledFilter::Neg(atom) = filter else {
                        return None;
                    };
                    if atom.terms != rows.terms[..slots.len()] {
                        return None;
                    }
                }
                // Later exclusions can still require lazy materialization.
                Some(base(first.predicate)?)
            }
            _ => {
                for filter in filters {
                    let CompiledFilter::StringPred {
                        op,
                        left: CompiledTerm::Var(slot),
                        right: CompiledTerm::Ground(FactValue::Sym(_)),
                        ..
                    } = filter
                    else {
                        return None;
                    };
                    if *op == StringPredOp::AncestorHas || !slots.contains(slot) {
                        return None;
                    }
                }
                None
            }
        };
        Some(Self {
            keys: base(keys.predicate)?,
            rows: base(rows.predicate)?,
            excluded,
            qualifier: *qualifier,
            key_len: prefix.len(),
            row_len: rows.terms.len(),
            slots,
        })
    }

    fn select(&self) -> (JoinStrategy, impl Iterator<Item = &'db [FactValue]> + '_) {
        let mut prefixes = self.keys.iter().filter_map(|key| {
            let (qualifier, prefix) = key.split_last()?;
            (prefix.len() == self.key_len && *qualifier == self.qualifier).then_some(prefix)
        });
        // A rare qualifier can make a large relation selective. Keep only enough
        // matching prefixes to decide, then continue the same iterator without a rescan.
        let mut buffered = Vec::new();
        let mut strategy = JoinStrategy::Indexed;
        if !prefer_indexed(self.keys.len(), self.rows.len()) {
            for prefix in prefixes.by_ref() {
                buffered.push(prefix);
                if !prefer_indexed(buffered.len(), self.rows.len()) {
                    strategy = JoinStrategy::SortedMerge;
                    break;
                }
            }
        }
        (strategy, buffered.into_iter().chain(prefixes))
    }

    fn execute(
        &self,
        strategy: JoinStrategy,
        prefixes: impl Iterator<Item = &'db [FactValue]>,
        num_vars: usize,
    ) -> Vec<SlotEnv> {
        let mut output = Vec::new();
        let mut rows = self.rows.iter().peekable();
        let mut excluded = self
            .excluded
            .into_iter()
            .flat_map(FactRelation::iter)
            .peekable();
        let mut indexed_key = None;
        for prefix in prefixes {
            if strategy == JoinStrategy::Indexed && indexed_key != Some(prefix[0]) {
                rows = self.rows.range_by_col0(prefix[0]).peekable();
                indexed_key = Some(prefix[0]);
            }
            // Finalized facts are sorted by the full tuple. Each cursor only
            // moves forward, including across keys with the same first column.
            while let Some(&row) = rows.peek() {
                if row.len() != self.row_len || &row[..self.key_len] < prefix {
                    rows.next();
                    continue;
                }
                if &row[..self.key_len] != prefix {
                    break;
                }
                rows.next();
                let values = &row[..self.slots.len()];
                if strategy == JoinStrategy::Indexed {
                    if self.excluded.is_some_and(|rel| rel.contains(values)) {
                        continue;
                    }
                } else {
                    while excluded.peek().is_some_and(|r| *r < values) {
                        excluded.next();
                    }
                    if excluded.peek() == Some(&values) {
                        continue;
                    }
                }
                let mut env = vec![None; num_vars];
                for (&slot, &value) in self.slots.iter().zip(values) {
                    env[slot] = Some(value);
                }
                output.push(env);
            }
        }
        output
    }
}

fn eval_clause(
    clause: &Clause,
    delta_override: Option<(usize, &RelationMap)>,
    seed_col0: Option<&[FactValue]>,
    ctx: &mut EvalCtx<'_, '_, '_>,
) -> Result<Vec<Vec<FactValue>>, DatalogError> {
    let mut vars = VarTable::new();
    let head_terms: Vec<CompiledTerm> = clause
        .head
        .terms
        .iter()
        .map(|t| vars.compile_term(t, ctx.interner))
        .collect();

    let mut pos_atoms: Vec<(usize, CompiledAtom<'_>)> = Vec::new();
    let mut filters: Vec<CompiledFilter<'_>> = Vec::new();

    for (idx, lit) in clause.body.iter().enumerate() {
        match lit {
            Literal::Pos(atom) => pos_atoms.push((idx, vars.compile_atom(atom, ctx.interner))),
            Literal::Neg(atom) => {
                filters.push(CompiledFilter::Neg(vars.compile_atom(atom, ctx.interner)))
            }
            Literal::Compare { op, left, right } => filters.push(CompiledFilter::Compare {
                op: *op,
                left: vars.compile_term(left, ctx.interner),
                right: vars.compile_term(right, ctx.interner),
            }),
            Literal::StringPred {
                negated,
                op,
                left,
                right,
            } => filters.push(CompiledFilter::StringPred {
                negated: *negated,
                op: *op,
                left: vars.compile_term(left, ctx.interner),
                right: vars.compile_term(right, ctx.interner),
            }),
            Literal::Concat { parts, out } => filters.push(CompiledFilter::Concat {
                parts: parts
                    .iter()
                    .map(|p| vars.compile_term(p, ctx.interner))
                    .collect(),
                out: vars.compile_term(out, ctx.interner),
            }),
            Literal::ResolvePath { base, rel, out } => filters.push(CompiledFilter::ResolvePath {
                base: vars.compile_term(base, ctx.interner),
                rel: vars.compile_term(rel, ctx.interner),
                out: vars.compile_term(out, ctx.interner),
            }),
        }
    }

    let num_vars = vars.names.len();
    let mut bound_vars = vec![false; num_vars];
    let mut envs: Vec<SlotEnv> = match seed_col0 {
        Some(vals) => {
            if vals.is_empty() {
                return Ok(Vec::new());
            }
            let CompiledTerm::Var(v0_slot) = head_terms[0] else {
                return Ok(Vec::new());
            };
            bound_vars[v0_slot] = true;
            vals.iter()
                .map(|&v| {
                    let mut e = vec![None; num_vars];
                    e[v0_slot] = Some(v);
                    e
                })
                .collect()
        }
        None => vec![vec![None; num_vars]],
    };
    let mut filter_applied = vec![false; filters.len()];

    // Evaluate ground (or seed-bound) filters first if any exist.
    apply_ready_filters(
        &mut envs,
        &mut bound_vars,
        &filters,
        &mut filter_applied,
        ctx,
    )?;
    if envs.is_empty() {
        return Ok(Vec::new());
    }

    // Fast fail if any positive atom has zero candidate rows, and track variables constrained
    // by at least one pure-base positive atom (all their symbols must exist in `base_db.interner`).
    let base_interner_len = ctx.base_db.interner.len();
    let mut domain_empty = false;
    let mut base_only_vars = vec![false; num_vars];
    for &(lit_idx, ref atom) in &pos_atoms {
        let (base_source, derived_source) = match delta_override {
            Some((target_idx, delta_map)) if target_idx == lit_idx => {
                (None, delta_map.get(atom.predicate))
            }
            _ => (
                ctx.base_db.relation(atom.predicate),
                ctx.derived.get(atom.predicate),
            ),
        };
        let count = base_source.map_or(0, FactRelation::len)
            + derived_source.map_or(0, DerivedRelation::len);
        if count == 0 {
            return Ok(Vec::new());
        }
        if derived_source.is_none() {
            for &term in &atom.terms {
                match term {
                    CompiledTerm::Var(slot) => base_only_vars[slot] = true,
                    CompiledTerm::Ground(FactValue::Sym(id))
                        if (id.0 as usize) >= base_interner_len =>
                    {
                        domain_empty = true;
                    }
                    _ => {}
                }
            }
        }
    }

    // Pre-loop empty-domain short-circuit: if a pure-base atom constant, positive `Compare::Eq`,
    // or positive `matches(Var, ExactAny)` filter requires a symbol absent from `base_db.interner`,
    // the clause has provably zero solutions without scanning any relation.
    // Validate every ground regex in the clause before short-circuiting so invalid regex errors
    // are never masked.
    for filter in &filters {
        match filter {
            CompiledFilter::StringPred {
                negated,
                op: StringPredOp::Matches,
                left,
                right: CompiledTerm::Ground(FactValue::Sym(pat_id)),
            } => {
                let pattern = ctx.interner.resolve(*pat_id);
                let compiled = if let Some(existing) = ctx.cache.regex_cache.get(pattern) {
                    existing.clone()
                } else {
                    let c = CompiledRegex::compile(pattern)?;
                    ctx.cache.regex_cache.insert(pattern.to_owned(), c.clone());
                    c
                };
                if !*negated {
                    if let (CompiledTerm::Var(slot), CompiledRegex::ExactAny(lits)) =
                        (left, &compiled)
                    {
                        if base_only_vars[*slot]
                            && lits
                                .iter()
                                .all(|lit| ctx.base_db.interner.get(lit).is_none())
                        {
                            domain_empty = true;
                        }
                    }
                }
            }
            CompiledFilter::Compare {
                op: CompareOp::Eq,
                left,
                right,
            } => {
                let missing_sym = match (*left, *right) {
                    (CompiledTerm::Var(slot), CompiledTerm::Ground(FactValue::Sym(id)))
                    | (CompiledTerm::Ground(FactValue::Sym(id)), CompiledTerm::Var(slot)) => {
                        base_only_vars[slot] && (id.0 as usize) >= base_interner_len
                    }
                    _ => false,
                };
                if missing_sym {
                    domain_empty = true;
                }
            }
            _ => {}
        }
    }
    if domain_empty {
        return Ok(Vec::new());
    }

    let unseeded_pair = pos_atoms.len() == 2 && seed_col0.is_none() && delta_override.is_none();
    let mut remaining_atoms = pos_atoms;
    while !remaining_atoms.is_empty() {
        let any_bound = bound_vars.iter().any(|&b| b);
        let best_pos = select_next_atom(
            &remaining_atoms,
            &bound_vars,
            any_bound,
            &filters,
            &filter_applied,
            delta_override,
            ctx,
        );
        if unseeded_pair && remaining_atoms.len() == 2 && !any_bound {
            if let Some(join) = PrefixJoin::plan(
                &remaining_atoms[best_pos].1,
                &remaining_atoms[1 - best_pos].1,
                &filters,
                ctx,
            ) {
                let (strategy, prefixes) = join.select();
                #[cfg(test)]
                ctx.cache.join_plans.push(strategy);
                envs = join.execute(strategy, prefixes, num_vars);
                for &slot in &join.slots {
                    bound_vars[slot] = true;
                }
                if join.excluded.is_some() {
                    filter_applied[0] = true;
                }
                apply_ready_filters(
                    &mut envs,
                    &mut bound_vars,
                    &filters,
                    &mut filter_applied,
                    ctx,
                )?;
                break;
            }
            #[cfg(test)]
            ctx.cache.join_plans.push(JoinStrategy::General);
        }
        let (lit_idx, atom) = remaining_atoms.swap_remove(best_pos);
        let (base_source, derived_source): (Option<&FactRelation>, Option<&DerivedRelation>) =
            match delta_override {
                Some((target_idx, delta_map)) if target_idx == lit_idx => {
                    (None, delta_map.get(atom.predicate))
                }
                _ => (
                    ctx.base_db.relation(atom.predicate),
                    ctx.derived.get(atom.predicate),
                ),
            };

        if base_source.is_none() && derived_source.is_none() {
            return Ok(Vec::new());
        }

        let arity = atom.terms.len();
        let mut const_cols: Vec<(usize, FactValue)> = Vec::new();
        let mut join_cols: Vec<(usize, usize)> = Vec::new();
        let mut new_var_cols: Vec<(usize, usize)> = Vec::new();
        let mut dup_new_cols: Vec<(usize, usize)> = Vec::new();
        let mut first_new_col: Vec<Option<usize>> = vec![None; num_vars];

        for (col, term) in atom.terms.iter().enumerate() {
            match *term {
                CompiledTerm::Wildcard => {}
                CompiledTerm::Ground(val) => const_cols.push((col, val)),
                CompiledTerm::Var(slot) => {
                    if bound_vars[slot] {
                        join_cols.push((col, slot));
                    } else if let Some(prev_col) = first_new_col[slot] {
                        dup_new_cols.push((col, prev_col));
                    } else {
                        first_new_col[slot] = Some(col);
                        new_var_cols.push((col, slot));
                    }
                }
            }
        }

        let mut post_bound = bound_vars.clone();
        for &(_, slot) in &new_var_cols {
            post_bound[slot] = true;
        }

        // Fuse cheap ready filters (`Compare` / `StringPred`) into the scan so non-matching
        // tuples never allocate an environment.
        let mut inline_filter_indices: Vec<usize> = Vec::new();
        for (idx, filter) in filters.iter().enumerate() {
            if !filter_applied[idx]
                && is_inlineable_filter(filter)
                && filter_is_ready(filter, &post_bound)
            {
                inline_filter_indices.push(idx);
                filter_applied[idx] = true;
            }
        }
        let total_candidates: usize = base_source.map_or(0, FactRelation::len)
            + derived_source.map_or(0, DerivedRelation::len);
        // Memoizing per-symbol predicate results only pays back the 16-32 KB bitset allocation
        // when the scanned relation is large enough for symbols to repeat heavily.
        let allow_memo = total_candidates >= 512;
        let mut inline_runner = InlineFilterRunner::new(
            &inline_filter_indices,
            &filters,
            base_interner_len,
            allow_memo,
        );
        inline_runner.prepare(&filters, ctx.cache, ctx.interner, ctx.sym_memos)?;
        if inline_runner.is_impossible() {
            inline_runner.release_memos(ctx.sym_memos);
            return Ok(Vec::new());
        }

        let mut next_envs: Vec<SlotEnv> = Vec::new();
        let mut kept_in_place = false;

        if envs.len() == 1 {
            // Fold bound join columns into constant checks for a single-env scan (including the
            // first positive atom).
            let base_env = &envs[0];
            for &(col, slot) in &join_cols {
                const_cols.push((col, base_env[slot].expect("bound join var")));
            }
            let const_col0 = const_cols.iter().find_map(|&(c, v)| (c == 0).then_some(v));
            let col0_new_slot = new_var_cols
                .iter()
                .find_map(|&(c, slot)| (c == 0).then_some(slot));
            let mut scratch = base_env.clone();

            if let Some(base_rows) = base_source {
                if let Some(col0_val) = const_col0 {
                    let lead_col = inline_runner.lead_step_slot().and_then(|lead_slot| {
                        new_var_cols
                            .iter()
                            .find_map(|&(c, s)| (s == lead_slot).then_some(c))
                    });
                    base_rows.range_run_by_col0(col0_val).try_for_each(
                        arity,
                        |tuple| -> Result<(), DatalogError> {
                            if const_cols.iter().any(|&(c, v)| tuple[c] != v)
                                || (!dup_new_cols.is_empty()
                                    && dup_new_cols.iter().any(|&(c, p)| tuple[c] != tuple[p]))
                            {
                                return Ok(());
                            }
                            let start_step = if let Some(lc) = lead_col {
                                if !inline_runner.matches_step0_val(
                                    tuple[lc],
                                    ctx.cache,
                                    ctx.interner,
                                ) {
                                    return Ok(());
                                }
                                1
                            } else {
                                0
                            };
                            for &(col, slot) in &new_var_cols {
                                scratch[slot] = Some(tuple[col]);
                            }
                            if !inline_runner.matches_from(
                                start_step,
                                &filters,
                                &scratch,
                                ctx.cache,
                                ctx.interner,
                            )? {
                                return Ok(());
                            }
                            next_envs.push(scratch.clone());
                            Ok(())
                        },
                    )?;
                } else if let Some(slot0) = col0_new_slot {
                    // Partition inline filters into those that depend only on col-0 (plus prior
                    // bound vars) vs the rest. When col-0 filters exist, jump over entire sorted
                    // col-0 runs in O(log run_len) whenever a distinct col-0 value is rejected.
                    let mut bound_plus_col0 = bound_vars.clone();
                    bound_plus_col0[slot0] = true;
                    let mut col0_filter_indices = Vec::new();
                    let mut rest_filter_indices = Vec::new();
                    for &idx in &inline_filter_indices {
                        if filter_is_ready(&filters[idx], &bound_plus_col0) {
                            col0_filter_indices.push(idx);
                        } else {
                            rest_filter_indices.push(idx);
                        }
                    }
                    if !col0_filter_indices.is_empty() {
                        inline_runner.release_memos(ctx.sym_memos);
                        // Every `col0_val` visited by `for_each_col0_slice` is strictly distinct,
                        // so memoizing `col0_runner` has a 0% hit rate; disable memoization there.
                        let mut col0_runner = InlineFilterRunner::new(
                            &col0_filter_indices,
                            &filters,
                            base_interner_len,
                            false,
                        );
                        col0_runner.prepare(&filters, ctx.cache, ctx.interner, ctx.sym_memos)?;
                        let mut rest_runner = InlineFilterRunner::new(
                            &rest_filter_indices,
                            &filters,
                            base_interner_len,
                            allow_memo,
                        );
                        rest_runner.prepare(&filters, ctx.cache, ctx.interner, ctx.sym_memos)?;
                        if col0_runner.is_impossible() || rest_runner.is_impossible() {
                            col0_runner.release_memos(ctx.sym_memos);
                            rest_runner.release_memos(ctx.sym_memos);
                            return Ok(Vec::new());
                        }
                        let lead_col = rest_runner.lead_step_slot().and_then(|lead_slot| {
                            new_var_cols
                                .iter()
                                .find_map(|&(c, s)| (s == lead_slot && c != 0).then_some(c))
                        });
                        base_rows.for_each_col0_slice(
                            |col0_val, run| -> Result<(), DatalogError> {
                                scratch[slot0] = Some(col0_val);
                                if !col0_runner.matches(
                                    &filters,
                                    &scratch,
                                    ctx.cache,
                                    ctx.interner,
                                )? {
                                    return Ok(());
                                }
                                run.try_for_each(arity, |tuple| -> Result<(), DatalogError> {
                                    if const_cols.iter().any(|&(c, v)| tuple[c] != v)
                                        || (!dup_new_cols.is_empty()
                                            && dup_new_cols
                                                .iter()
                                                .any(|&(c, p)| tuple[c] != tuple[p]))
                                    {
                                        return Ok(());
                                    }
                                    let start_step = if let Some(lc) = lead_col {
                                        if !rest_runner.matches_step0_val(
                                            tuple[lc],
                                            ctx.cache,
                                            ctx.interner,
                                        ) {
                                            return Ok(());
                                        }
                                        1
                                    } else {
                                        0
                                    };
                                    for &(col, slot) in &new_var_cols {
                                        if col != 0 {
                                            scratch[slot] = Some(tuple[col]);
                                        }
                                    }
                                    if !rest_runner.matches_from(
                                        start_step,
                                        &filters,
                                        &scratch,
                                        ctx.cache,
                                        ctx.interner,
                                    )? {
                                        return Ok(());
                                    }
                                    next_envs.push(scratch.clone());
                                    Ok(())
                                })
                            },
                        )?;
                        col0_runner.release_memos(ctx.sym_memos);
                        rest_runner.release_memos(ctx.sym_memos);
                    } else {
                        let lead_col = inline_runner.lead_step_slot().and_then(|lead_slot| {
                            new_var_cols
                                .iter()
                                .find_map(|&(c, s)| (s == lead_slot).then_some(c))
                        });
                        base_rows.for_each_col0_slice(|_, run| -> Result<(), DatalogError> {
                            run.try_for_each(arity, |tuple| -> Result<(), DatalogError> {
                                if const_cols.iter().any(|&(c, v)| tuple[c] != v)
                                    || (!dup_new_cols.is_empty()
                                        && dup_new_cols.iter().any(|&(c, p)| tuple[c] != tuple[p]))
                                {
                                    return Ok(());
                                }
                                let start_step = if let Some(lc) = lead_col {
                                    if !inline_runner.matches_step0_val(
                                        tuple[lc],
                                        ctx.cache,
                                        ctx.interner,
                                    ) {
                                        return Ok(());
                                    }
                                    1
                                } else {
                                    0
                                };
                                for &(col, slot) in &new_var_cols {
                                    scratch[slot] = Some(tuple[col]);
                                }
                                if !inline_runner.matches_from(
                                    start_step,
                                    &filters,
                                    &scratch,
                                    ctx.cache,
                                    ctx.interner,
                                )? {
                                    return Ok(());
                                }
                                next_envs.push(scratch.clone());
                                Ok(())
                            })
                        })?;
                    }
                } else {
                    let lead_col = inline_runner.lead_step_slot().and_then(|lead_slot| {
                        new_var_cols
                            .iter()
                            .find_map(|&(c, s)| (s == lead_slot).then_some(c))
                    });
                    base_rows.for_each_col0_slice(|_, run| -> Result<(), DatalogError> {
                        run.try_for_each(arity, |tuple| -> Result<(), DatalogError> {
                            if const_cols.iter().any(|&(c, v)| tuple[c] != v)
                                || (!dup_new_cols.is_empty()
                                    && dup_new_cols.iter().any(|&(c, p)| tuple[c] != tuple[p]))
                            {
                                return Ok(());
                            }
                            let start_step = if let Some(lc) = lead_col {
                                if !inline_runner.matches_step0_val(
                                    tuple[lc],
                                    ctx.cache,
                                    ctx.interner,
                                ) {
                                    return Ok(());
                                }
                                1
                            } else {
                                0
                            };
                            for &(col, slot) in &new_var_cols {
                                scratch[slot] = Some(tuple[col]);
                            }
                            if !inline_runner.matches_from(
                                start_step,
                                &filters,
                                &scratch,
                                ctx.cache,
                                ctx.interner,
                            )? {
                                return Ok(());
                            }
                            next_envs.push(scratch.clone());
                            Ok(())
                        })
                    })?;
                }
            }
            if let Some(derived_rows) = derived_source {
                for tuple in derived_rows {
                    let tuple = tuple.as_slice();
                    if tuple.len() != arity
                        || const_cols.iter().any(|&(c, v)| tuple[c] != v)
                        || dup_new_cols.iter().any(|&(c, p)| tuple[c] != tuple[p])
                    {
                        continue;
                    }
                    for &(col, slot) in &new_var_cols {
                        scratch[slot] = Some(tuple[col]);
                    }
                    if !inline_runner.matches(&filters, &scratch, ctx.cache, ctx.interner)? {
                        continue;
                    }
                    next_envs.push(scratch.clone());
                }
            }
        } else if !join_cols.is_empty() {
            let const_col0 = const_cols.iter().find_map(|&(c, v)| (c == 0).then_some(v));
            let join_col0_slot = join_cols
                .iter()
                .find_map(|&(c, slot)| (c == 0).then_some(slot));
            let single_col0_join = join_cols.len() == 1 && join_cols[0].0 == 0;

            // Once the head is bound, additional witnesses for a final comparison
            // cannot produce a different tuple. Do not materialize every matching pair.
            let one_witness = remaining_atoms.is_empty()
                && !inline_filter_indices.is_empty()
                && filter_applied.iter().all(|&applied| applied)
                && inline_filter_indices
                    .iter()
                    .all(|&i| matches!(filters[i], CompiledFilter::Compare { .. }))
                && head_terms
                    .iter()
                    .all(|term| !matches!(term, CompiledTerm::Var(slot) if !bound_vars[*slot]));

            if envs.len() <= total_candidates {
                // Build hash index on the smaller `envs` side so scanning a large base relation
                // allocates nothing for non-matching tuples.
                let mut env_index: FastHashMap<JoinKey, Vec<usize>> =
                    FastHashMap::with_capacity_and_hasher(envs.len(), Default::default());
                for (env_idx, env) in envs.iter().enumerate() {
                    let key = JoinKey::from_env(&join_cols, env);
                    env_index.entry(key).or_default().push(env_idx);
                }
                let mut scratch = vec![None; num_vars];

                if let Some(base_rows) = base_source {
                    if let Some(col0_val) = const_col0 {
                        for tuple in base_rows.range_by_col0(col0_val) {
                            if tuple.len() != arity
                                || const_cols.iter().any(|&(c, v)| tuple[c] != v)
                                || dup_new_cols.iter().any(|&(c, p)| tuple[c] != tuple[p])
                            {
                                continue;
                            }
                            let key = JoinKey::from_tuple(&join_cols, tuple);
                            if let Some(env_indices) = env_index.get(&key) {
                                for &env_idx in env_indices {
                                    scratch.copy_from_slice(&envs[env_idx]);
                                    for &(col, slot) in &new_var_cols {
                                        scratch[slot] = Some(tuple[col]);
                                    }
                                    if !inline_runner.matches(
                                        &filters,
                                        &scratch,
                                        ctx.cache,
                                        ctx.interner,
                                    )? {
                                        continue;
                                    }
                                    next_envs.push(scratch.clone());
                                }
                            }
                        }
                    } else if let Some(col0_slot) = join_col0_slot {
                        // Collect distinct col-0 values from `envs`; when selective, probe
                        // sorted col-0 ranges in O(K log N) instead of full-scanning the base table.
                        let mut distinct_col0: Vec<FactValue> = Vec::with_capacity(envs.len());
                        for env in &envs {
                            distinct_col0.push(env[col0_slot].expect("bound col0 join var"));
                        }
                        distinct_col0.sort_unstable();
                        distinct_col0.dedup();
                        let indexed = prefer_indexed(distinct_col0.len(), base_rows.len());
                        if single_col0_join && indexed {
                            // Hoist `env_index` lookup (and single-env copy) outside the inner
                            // col-0 range scan because every tuple in the slice shares `col0_val`.
                            let lead_col = inline_runner.lead_step_slot().and_then(|lead_slot| {
                                new_var_cols
                                    .iter()
                                    .find_map(|&(c, s)| (s == lead_slot).then_some(c))
                            });
                            for col0_val in distinct_col0 {
                                let Some(env_indices) = env_index.get(&JoinKey::One(col0_val))
                                else {
                                    continue;
                                };
                                let run = base_rows.range_run_by_col0(col0_val);
                                if env_indices.len() == 1 {
                                    scratch.copy_from_slice(&envs[env_indices[0]]);
                                    run.try_for_each(arity, |tuple| -> Result<(), DatalogError> {
                                        if const_cols.iter().any(|&(c, v)| tuple[c] != v)
                                            || (!dup_new_cols.is_empty()
                                                && dup_new_cols
                                                    .iter()
                                                    .any(|&(c, p)| tuple[c] != tuple[p]))
                                        {
                                            return Ok(());
                                        }
                                        let start_step = if let Some(lc) = lead_col {
                                            if !inline_runner.matches_step0_val(
                                                tuple[lc],
                                                ctx.cache,
                                                ctx.interner,
                                            ) {
                                                return Ok(());
                                            }
                                            1
                                        } else {
                                            0
                                        };
                                        for &(col, slot) in &new_var_cols {
                                            scratch[slot] = Some(tuple[col]);
                                        }
                                        if !inline_runner.matches_from(
                                            start_step,
                                            &filters,
                                            &scratch,
                                            ctx.cache,
                                            ctx.interner,
                                        )? {
                                            return Ok(());
                                        }
                                        next_envs.push(scratch.clone());
                                        Ok(())
                                    })?;
                                } else {
                                    run.try_for_each(arity, |tuple| -> Result<(), DatalogError> {
                                        if const_cols.iter().any(|&(c, v)| tuple[c] != v)
                                            || (!dup_new_cols.is_empty()
                                                && dup_new_cols
                                                    .iter()
                                                    .any(|&(c, p)| tuple[c] != tuple[p]))
                                        {
                                            return Ok(());
                                        }
                                        let start_step = if let Some(lc) = lead_col {
                                            if !inline_runner.matches_step0_val(
                                                tuple[lc],
                                                ctx.cache,
                                                ctx.interner,
                                            ) {
                                                return Ok(());
                                            }
                                            1
                                        } else {
                                            0
                                        };
                                        for &env_idx in env_indices {
                                            scratch.copy_from_slice(&envs[env_idx]);
                                            for &(col, slot) in &new_var_cols {
                                                scratch[slot] = Some(tuple[col]);
                                            }
                                            if !inline_runner.matches_from(
                                                start_step,
                                                &filters,
                                                &scratch,
                                                ctx.cache,
                                                ctx.interner,
                                            )? {
                                                continue;
                                            }
                                            next_envs.push(scratch.clone());
                                        }
                                        Ok(())
                                    })?;
                                }
                            }
                        } else if indexed {
                            for col0_val in distinct_col0 {
                                for tuple in base_rows.range_by_col0(col0_val) {
                                    if tuple.len() != arity
                                        || const_cols.iter().any(|&(c, v)| tuple[c] != v)
                                        || dup_new_cols.iter().any(|&(c, p)| tuple[c] != tuple[p])
                                    {
                                        continue;
                                    }
                                    let key = JoinKey::from_tuple(&join_cols, tuple);
                                    if let Some(env_indices) = env_index.get(&key) {
                                        for &env_idx in env_indices {
                                            scratch.copy_from_slice(&envs[env_idx]);
                                            for &(col, slot) in &new_var_cols {
                                                scratch[slot] = Some(tuple[col]);
                                            }
                                            if !inline_runner.matches(
                                                &filters,
                                                &scratch,
                                                ctx.cache,
                                                ctx.interner,
                                            )? {
                                                continue;
                                            }
                                            next_envs.push(scratch.clone());
                                        }
                                    }
                                }
                            }
                        } else if single_col0_join {
                            let lead_col = inline_runner.lead_step_slot().and_then(|lead_slot| {
                                new_var_cols
                                    .iter()
                                    .find_map(|&(c, s)| (s == lead_slot).then_some(c))
                            });
                            base_rows.for_each_col0_slice(
                                |col0_val, run| -> Result<(), DatalogError> {
                                    let Some(env_indices) = env_index.get(&JoinKey::One(col0_val))
                                    else {
                                        return Ok(());
                                    };
                                    if env_indices.len() == 1 {
                                        scratch.copy_from_slice(&envs[env_indices[0]]);
                                        run.try_for_each(
                                            arity,
                                            |tuple| -> Result<(), DatalogError> {
                                                if const_cols.iter().any(|&(c, v)| tuple[c] != v)
                                                    || (!dup_new_cols.is_empty()
                                                        && dup_new_cols
                                                            .iter()
                                                            .any(|&(c, p)| tuple[c] != tuple[p]))
                                                {
                                                    return Ok(());
                                                }
                                                let start_step = if let Some(lc) = lead_col {
                                                    if !inline_runner.matches_step0_val(
                                                        tuple[lc],
                                                        ctx.cache,
                                                        ctx.interner,
                                                    ) {
                                                        return Ok(());
                                                    }
                                                    1
                                                } else {
                                                    0
                                                };
                                                for &(col, slot) in &new_var_cols {
                                                    scratch[slot] = Some(tuple[col]);
                                                }
                                                if !inline_runner.matches_from(
                                                    start_step,
                                                    &filters,
                                                    &scratch,
                                                    ctx.cache,
                                                    ctx.interner,
                                                )? {
                                                    return Ok(());
                                                }
                                                next_envs.push(scratch.clone());
                                                Ok(())
                                            },
                                        )
                                    } else {
                                        run.try_for_each(
                                            arity,
                                            |tuple| -> Result<(), DatalogError> {
                                                if const_cols.iter().any(|&(c, v)| tuple[c] != v)
                                                    || (!dup_new_cols.is_empty()
                                                        && dup_new_cols
                                                            .iter()
                                                            .any(|&(c, p)| tuple[c] != tuple[p]))
                                                {
                                                    return Ok(());
                                                }
                                                let start_step = if let Some(lc) = lead_col {
                                                    if !inline_runner.matches_step0_val(
                                                        tuple[lc],
                                                        ctx.cache,
                                                        ctx.interner,
                                                    ) {
                                                        return Ok(());
                                                    }
                                                    1
                                                } else {
                                                    0
                                                };
                                                for &env_idx in env_indices {
                                                    scratch.copy_from_slice(&envs[env_idx]);
                                                    for &(col, slot) in &new_var_cols {
                                                        scratch[slot] = Some(tuple[col]);
                                                    }
                                                    if !inline_runner.matches_from(
                                                        start_step,
                                                        &filters,
                                                        &scratch,
                                                        ctx.cache,
                                                        ctx.interner,
                                                    )? {
                                                        continue;
                                                    }
                                                    next_envs.push(scratch.clone());
                                                }
                                                Ok(())
                                            },
                                        )
                                    }
                                },
                            )?;
                        } else {
                            for tuple in base_rows {
                                if tuple.len() != arity
                                    || const_cols.iter().any(|&(c, v)| tuple[c] != v)
                                    || dup_new_cols.iter().any(|&(c, p)| tuple[c] != tuple[p])
                                {
                                    continue;
                                }
                                let key = JoinKey::from_tuple(&join_cols, tuple);
                                if let Some(env_indices) = env_index.get(&key) {
                                    for &env_idx in env_indices {
                                        scratch.copy_from_slice(&envs[env_idx]);
                                        for &(col, slot) in &new_var_cols {
                                            scratch[slot] = Some(tuple[col]);
                                        }
                                        if !inline_runner.matches(
                                            &filters,
                                            &scratch,
                                            ctx.cache,
                                            ctx.interner,
                                        )? {
                                            continue;
                                        }
                                        next_envs.push(scratch.clone());
                                    }
                                }
                            }
                        }
                    } else {
                        for tuple in base_rows {
                            if tuple.len() != arity
                                || const_cols.iter().any(|&(c, v)| tuple[c] != v)
                                || dup_new_cols.iter().any(|&(c, p)| tuple[c] != tuple[p])
                            {
                                continue;
                            }
                            let key = JoinKey::from_tuple(&join_cols, tuple);
                            if let Some(env_indices) = env_index.get(&key) {
                                for &env_idx in env_indices {
                                    scratch.copy_from_slice(&envs[env_idx]);
                                    for &(col, slot) in &new_var_cols {
                                        scratch[slot] = Some(tuple[col]);
                                    }
                                    if !inline_runner.matches(
                                        &filters,
                                        &scratch,
                                        ctx.cache,
                                        ctx.interner,
                                    )? {
                                        continue;
                                    }
                                    next_envs.push(scratch.clone());
                                }
                            }
                        }
                    }
                }
                if let Some(derived_rows) = derived_source {
                    for tuple in derived_rows {
                        let tuple = tuple.as_slice();
                        if tuple.len() != arity
                            || const_cols.iter().any(|&(c, v)| tuple[c] != v)
                            || dup_new_cols.iter().any(|&(c, p)| tuple[c] != tuple[p])
                        {
                            continue;
                        }
                        let key = JoinKey::from_tuple(&join_cols, tuple);
                        if let Some(env_indices) = env_index.get_mut(&key) {
                            let mut i = 0;
                            while i < env_indices.len() {
                                let env_idx = env_indices[i];
                                scratch.copy_from_slice(&envs[env_idx]);
                                for &(col, slot) in &new_var_cols {
                                    scratch[slot] = Some(tuple[col]);
                                }
                                if inline_runner.matches(
                                    &filters,
                                    &scratch,
                                    ctx.cache,
                                    ctx.interner,
                                )? {
                                    next_envs.push(scratch.clone());
                                    if one_witness {
                                        env_indices.swap_remove(i);
                                        continue;
                                    }
                                }
                                i += 1;
                            }
                        }
                    }
                }
            } else {
                // Candidate relation is smaller than `envs`; index the candidate relation.
                // Push atom-local inline filters (depending only on variables bound by this atom)
                // into the index build so rejected tuples are never indexed or re-checked per env.
                let mut atom_only_bound = vec![false; num_vars];
                for &(_, slot) in &join_cols {
                    atom_only_bound[slot] = true;
                }
                for &(_, slot) in &new_var_cols {
                    atom_only_bound[slot] = true;
                }
                let mut atom_local_indices = Vec::new();
                let mut cross_indices = Vec::new();
                for &idx in &inline_filter_indices {
                    if filter_is_ready(&filters[idx], &atom_only_bound) {
                        atom_local_indices.push(idx);
                    } else {
                        cross_indices.push(idx);
                    }
                }
                let has_atom_local = !atom_local_indices.is_empty();
                let mut atom_local_runner = InlineFilterRunner::new(
                    &atom_local_indices,
                    &filters,
                    base_interner_len,
                    allow_memo,
                );
                let mut cross_runner = if has_atom_local {
                    inline_runner.release_memos(ctx.sym_memos);
                    let mut r = InlineFilterRunner::new(
                        &cross_indices,
                        &filters,
                        base_interner_len,
                        allow_memo,
                    );
                    atom_local_runner.prepare(&filters, ctx.cache, ctx.interner, ctx.sym_memos)?;
                    r.prepare(&filters, ctx.cache, ctx.interner, ctx.sym_memos)?;
                    if atom_local_runner.is_impossible() || r.is_impossible() {
                        atom_local_runner.release_memos(ctx.sym_memos);
                        r.release_memos(ctx.sym_memos);
                        return Ok(Vec::new());
                    }
                    r
                } else {
                    std::mem::replace(
                        &mut inline_runner,
                        InlineFilterRunner::new(&[], &filters, base_interner_len, false),
                    )
                };

                // Detect pure semi-join: no cross-env filters and none of this atom's newly bound
                // variables are referenced by the head, remaining atoms, or remaining filters.
                // Semi-joins filter `envs` in place against a flat `FastHashSet<JoinKey>`, avoiding
                // per-key `Vec` allocations and `SlotEnv` clones.
                let is_semi_join = cross_indices.is_empty()
                    && (new_var_cols.is_empty() || {
                        let mut live = vec![false; num_vars];
                        mark_terms_live(&head_terms, &mut live);
                        for (_, rem) in &remaining_atoms {
                            mark_terms_live(&rem.terms, &mut live);
                        }
                        for (idx, filter) in filters.iter().enumerate() {
                            if !filter_applied[idx] {
                                mark_filter_vars_live(filter, &mut live);
                            }
                        }
                        new_var_cols.iter().all(|&(_, slot)| !live[slot])
                    });

                let mut rel_scratch = vec![None; num_vars];
                let mut accept_tuple = |tuple: &[FactValue]| -> Result<bool, DatalogError> {
                    if tuple.len() != arity
                        || const_cols.iter().any(|&(c, v)| tuple[c] != v)
                        || dup_new_cols.iter().any(|&(c, p)| tuple[c] != tuple[p])
                    {
                        return Ok(false);
                    }
                    if has_atom_local {
                        for &(_, slot) in &join_cols {
                            rel_scratch[slot] = None;
                        }
                        for &(col, slot) in &join_cols {
                            if let Some(prev) = rel_scratch[slot] {
                                if prev != tuple[col] {
                                    return Ok(false);
                                }
                            } else {
                                rel_scratch[slot] = Some(tuple[col]);
                            }
                        }
                        for &(col, slot) in &new_var_cols {
                            rel_scratch[slot] = Some(tuple[col]);
                        }
                        if !atom_local_runner.matches(
                            &filters,
                            &rel_scratch,
                            ctx.cache,
                            ctx.interner,
                        )? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                };

                if is_semi_join {
                    let mut rel_set: FastHashSet<JoinKey> =
                        FastHashSet::with_capacity_and_hasher(total_candidates, Default::default());
                    if let Some(base_rows) = base_source {
                        if let Some(col0_val) = const_col0 {
                            for tuple in base_rows.range_by_col0(col0_val) {
                                if accept_tuple(tuple)? {
                                    rel_set.insert(JoinKey::from_tuple(&join_cols, tuple));
                                }
                            }
                        } else {
                            for tuple in base_rows {
                                if accept_tuple(tuple)? {
                                    rel_set.insert(JoinKey::from_tuple(&join_cols, tuple));
                                }
                            }
                        }
                    }
                    if let Some(derived_rows) = derived_source {
                        for tuple in derived_rows {
                            let slice = tuple.as_slice();
                            if accept_tuple(slice)? {
                                rel_set.insert(JoinKey::from_tuple(&join_cols, slice));
                            }
                        }
                    }
                    if rel_set.is_empty() {
                        envs.clear();
                    } else {
                        envs.retain(|env| rel_set.contains(&JoinKey::from_env(&join_cols, env)));
                    }
                    kept_in_place = true;
                } else {
                    let mut rel_index: FastHashMap<JoinKey, Vec<&[FactValue]>> =
                        FastHashMap::with_capacity_and_hasher(total_candidates, Default::default());
                    if let Some(base_rows) = base_source {
                        if let Some(col0_val) = const_col0 {
                            for tuple in base_rows.range_by_col0(col0_val) {
                                if accept_tuple(tuple)? {
                                    let key = JoinKey::from_tuple(&join_cols, tuple);
                                    rel_index.entry(key).or_default().push(tuple);
                                }
                            }
                        } else {
                            for tuple in base_rows {
                                if accept_tuple(tuple)? {
                                    let key = JoinKey::from_tuple(&join_cols, tuple);
                                    rel_index.entry(key).or_default().push(tuple);
                                }
                            }
                        }
                    }
                    if let Some(derived_rows) = derived_source {
                        for tuple in derived_rows {
                            let slice = tuple.as_slice();
                            if accept_tuple(slice)? {
                                let key = JoinKey::from_tuple(&join_cols, slice);
                                rel_index.entry(key).or_default().push(slice);
                            }
                        }
                    }
                    if !rel_index.is_empty() {
                        let mut scratch = vec![None; num_vars];
                        for env in &envs {
                            let key = JoinKey::from_env(&join_cols, env);
                            if let Some(matching) = rel_index.get(&key) {
                                for tuple in matching {
                                    scratch.copy_from_slice(env);
                                    for &(col, slot) in &new_var_cols {
                                        scratch[slot] = Some(tuple[col]);
                                    }
                                    if !cross_runner.matches(
                                        &filters,
                                        &scratch,
                                        ctx.cache,
                                        ctx.interner,
                                    )? {
                                        continue;
                                    }
                                    next_envs.push(scratch.clone());
                                    if one_witness {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                atom_local_runner.release_memos(ctx.sym_memos);
                cross_runner.release_memos(ctx.sym_memos);
            }
        } else {
            // Cartesian product (no shared join columns with previous atoms).
            let const_col0 = const_cols.iter().find_map(|&(c, v)| (c == 0).then_some(v));
            let mut scratch = vec![None; num_vars];
            for env in &envs {
                let mut visit_tuple = |tuple: &[FactValue]| -> Result<(), DatalogError> {
                    if tuple.len() != arity {
                        return Ok(());
                    }
                    if const_cols.iter().any(|&(c, v)| tuple[c] != v) {
                        return Ok(());
                    }
                    if dup_new_cols.iter().any(|&(c, p)| tuple[c] != tuple[p]) {
                        return Ok(());
                    }
                    scratch.copy_from_slice(env);
                    for &(col, slot) in &new_var_cols {
                        scratch[slot] = Some(tuple[col]);
                    }
                    if !inline_runner.matches(&filters, &scratch, ctx.cache, ctx.interner)? {
                        return Ok(());
                    }
                    next_envs.push(scratch.clone());
                    Ok(())
                };
                if let Some(base_rows) = base_source {
                    if let Some(col0_val) = const_col0 {
                        for tuple in base_rows.range_by_col0(col0_val) {
                            visit_tuple(tuple)?;
                        }
                    } else {
                        for tuple in base_rows {
                            visit_tuple(tuple)?;
                        }
                    }
                }
                if let Some(derived_rows) = derived_source {
                    for tuple in derived_rows {
                        visit_tuple(tuple.as_slice())?;
                    }
                }
            }
        }

        inline_runner.release_memos(ctx.sym_memos);
        if !kept_in_place {
            bound_vars = post_bound;
            envs = next_envs;
        }
        if envs.is_empty() {
            return Ok(Vec::new());
        }

        // Push down any remaining filter (including Neg, Concat, ResolvePath) whose variables
        // are now all bound.
        apply_ready_filters(
            &mut envs,
            &mut bound_vars,
            &filters,
            &mut filter_applied,
            ctx,
        )?;
        if envs.is_empty() {
            return Ok(Vec::new());
        }
    }

    // Apply any remaining filters (e.g., negated atoms containing unbound existential variables,
    // or invalid Concat/ResolvePath referencing unbound inputs).
    let has_remaining = filter_applied.iter().any(|&a| !a);
    let surviving = if !has_remaining {
        envs
    } else {
        let mut kept = Vec::with_capacity(envs.len());
        'env_loop: for mut env in envs {
            for (idx, filter) in filters.iter().enumerate() {
                if filter_applied[idx] {
                    continue;
                }
                match filter {
                    CompiledFilter::Concat { parts, out } => {
                        if let Some(slot) = parts.iter().find_map(|p| match *p {
                            CompiledTerm::Var(slot) if env[slot].is_none() => Some(slot),
                            _ => None,
                        }) {
                            return Err(DatalogError::UnsafeVariable {
                                law_id: ctx.law_id.to_owned(),
                                var: vars.names[slot].to_owned(),
                            });
                        }
                        if !eval_concat(parts, *out, &mut env, ctx.interner) {
                            continue 'env_loop;
                        }
                    }
                    CompiledFilter::ResolvePath { base, rel, out } => {
                        if let Some(slot) = [*base, *rel].into_iter().find_map(|p| match p {
                            CompiledTerm::Var(slot) if env[slot].is_none() => Some(slot),
                            _ => None,
                        }) {
                            return Err(DatalogError::UnsafeVariable {
                                law_id: ctx.law_id.to_owned(),
                                var: vars.names[slot].to_owned(),
                            });
                        }
                        if !eval_resolve_path(*base, *rel, *out, &mut env, ctx.interner) {
                            continue 'env_loop;
                        }
                    }
                    CompiledFilter::Neg(atom) => {
                        ensure_lazy_neg_for_single_env(atom, &env, ctx)?;
                        if !eval_neg_existential(atom, &env, num_vars, ctx.base_db, ctx.derived) {
                            continue 'env_loop;
                        }
                    }
                    _ => {
                        if !eval_simple_filter(filter, &env, ctx.cache, ctx.interner)? {
                            continue 'env_loop;
                        }
                    }
                }
            }
            kept.push(env);
        }
        kept
    };

    #[cfg(test)]
    ctx.cache
        .clause_rows
        .push((clause.head.predicate.clone(), surviving.len()));
    let mut results = Vec::with_capacity(surviving.len());
    for env in surviving {
        let mut head_tuple = Vec::with_capacity(head_terms.len());
        for &term in &head_terms {
            let val = resolve_compiled_term(term, &env).ok_or_else(|| {
                let var = match term {
                    CompiledTerm::Var(slot) => vars.names[slot].to_owned(),
                    _ => "_".into(),
                };
                DatalogError::UnsafeVariable {
                    law_id: ctx.law_id.to_owned(),
                    var,
                }
            })?;
            head_tuple.push(val);
        }
        results.push(head_tuple);
    }

    Ok(results)
}

// 8,192 packed `u32` slots = 32 KB fallback when `base_interner_len` exceeds dense bitset cap.
const INLINE_MEMO_SLOTS: usize = 8192;
const INLINE_MEMO_SHIFT: u32 = 19;
// Up to 131,072 symbols * 2 bits = 32 KB dense L1-resident bitset (zero hash collisions).
const MAX_DENSE_BITSET_SYMS: usize = 131_072;

#[derive(Default)]
enum SymPredMemo {
    #[default]
    Empty,
    /// Two bits per `SymbolId` in `0..base_interner_len`: `0b00` = unknown, `0b10` = false, `0b11` = true.
    /// Stores the positive predicate outcome so positive and negated checks share one bitset.
    Dense { base_len: usize, words: Vec<u64> },
    /// Packed direct-mapped fallback storing `(sym_id + 1) << 1 | positive_res`.
    Hashed(Vec<u32>),
}

impl SymPredMemo {
    #[inline]
    fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    #[inline]
    fn get_or_eval(
        &mut self,
        l_id: lawgiver_core::intern::SymbolId,
        base_interner_len: usize,
        eval_positive: impl FnOnce() -> bool,
    ) -> bool {
        if matches!(self, Self::Empty) {
            if base_interner_len <= MAX_DENSE_BITSET_SYMS {
                let word_count = (base_interner_len * 2).div_ceil(64).max(1);
                *self = Self::Dense {
                    base_len: base_interner_len,
                    words: vec![0u64; word_count],
                };
            } else {
                *self = Self::Hashed(vec![0u32; INLINE_MEMO_SLOTS]);
            }
        }
        match self {
            Self::Dense { base_len, words } => {
                let idx = l_id.0 as usize;
                if idx < *base_len {
                    let bit = idx << 1;
                    let word_idx = bit >> 6;
                    let shift = bit & 63;
                    let state = (words[word_idx] >> shift) & 3;
                    if state != 0 {
                        return (state & 1) != 0;
                    }
                    let matched = eval_positive();
                    words[word_idx] |= (2u64 | u64::from(matched)) << shift;
                    matched
                } else {
                    eval_positive()
                }
            }
            Self::Hashed(table) => {
                let can_cache = l_id.0 < ((u32::MAX >> 1) - 1);
                let tag_bits = l_id.0.wrapping_add(1) << 1;
                let bucket = (l_id.0.wrapping_mul(0x9E37_79B9) >> INLINE_MEMO_SHIFT) as usize;
                let entry = table[bucket];
                if can_cache && (entry & !1u32) == tag_bits {
                    return (entry & 1u32) != 0;
                }
                let matched = eval_positive();
                if can_cache {
                    table[bucket] = tag_bits | u32::from(matched);
                }
                matched
            }
            Self::Empty => unreachable!(),
        }
    }
}

enum InlineFilterStep {
    SymInSet {
        negated: bool,
        left_slot: usize,
        syms: Vec<lawgiver_core::intern::SymbolId>,
    },
    GroundStringPred {
        negated: bool,
        op: StringPredOp,
        left_slot: usize,
        needle_id: lawgiver_core::intern::SymbolId,
        regex: Option<CompiledRegex>,
        memo: SymPredMemo,
    },
    Generic(usize),
}

impl InlineFilterStep {
    #[inline]
    fn eval_value(
        &mut self,
        val: FactValue,
        base_interner_len: usize,
        use_memo: bool,
        cache: &mut EvalCache,
        interner: &LocalInterner<'_>,
    ) -> bool {
        match self {
            Self::SymInSet { negated, syms, .. } => {
                let FactValue::Sym(l_id) = val else {
                    return *negated;
                };
                let matched = syms.contains(&l_id);
                if *negated {
                    !matched
                } else {
                    matched
                }
            }
            Self::GroundStringPred {
                negated,
                op,
                needle_id,
                regex,
                memo,
                ..
            } => {
                let FactValue::Sym(l_id) = val else {
                    return *negated;
                };
                let mut eval_positive = || {
                    let haystack = interner.resolve(l_id);
                    match op {
                        StringPredOp::Contains => haystack.contains(interner.resolve(*needle_id)),
                        StringPredOp::ContainsCi => {
                            contains_ascii_ci(haystack, interner.resolve(*needle_id))
                        }
                        StringPredOp::StartsWith => {
                            haystack.starts_with(interner.resolve(*needle_id))
                        }
                        StringPredOp::EndsWith => haystack.ends_with(interner.resolve(*needle_id)),
                        StringPredOp::Matches => {
                            regex.as_ref().is_some_and(|re| re.is_match(haystack))
                        }
                        StringPredOp::GlobMatch => {
                            glob_matches(haystack, interner.resolve(*needle_id))
                        }
                        StringPredOp::AncestorHas => check_ancestor_has(
                            haystack,
                            interner.resolve(*needle_id),
                            cache.ancestor_root.as_deref(),
                            cache.ancestor_base.as_deref(),
                            &mut cache.ancestor_cache,
                        ),
                    }
                };
                let matched = if use_memo
                    && !matches!(op, StringPredOp::StartsWith | StringPredOp::EndsWith)
                {
                    memo.get_or_eval(l_id, base_interner_len, eval_positive)
                } else {
                    eval_positive()
                };
                if *negated {
                    !matched
                } else {
                    matched
                }
            }
            Self::Generic(_) => unreachable!("eval_value only valid for non-Generic steps"),
        }
    }
}

struct InlineFilterRunner {
    steps: Vec<InlineFilterStep>,
    base_interner_len: usize,
    use_memo: bool,
    compiled: bool,
    impossible: bool,
}

impl InlineFilterRunner {
    fn new(
        indices: &[usize],
        filters: &[CompiledFilter<'_>],
        base_interner_len: usize,
        use_memo: bool,
    ) -> Self {
        let mut ranked: Vec<(u8, InlineFilterStep)> = Vec::with_capacity(indices.len());
        for &idx in indices {
            match &filters[idx] {
                CompiledFilter::Compare { .. } => {
                    ranked.push((0, InlineFilterStep::Generic(idx)));
                }
                CompiledFilter::StringPred {
                    negated,
                    op,
                    left: CompiledTerm::Var(left_slot),
                    right: CompiledTerm::Ground(FactValue::Sym(needle_id)),
                } => {
                    let priority = match op {
                        StringPredOp::StartsWith
                        | StringPredOp::EndsWith
                        | StringPredOp::Contains
                        | StringPredOp::ContainsCi => 1,
                        StringPredOp::Matches
                        | StringPredOp::GlobMatch
                        | StringPredOp::AncestorHas => 2,
                    };
                    ranked.push((
                        priority,
                        InlineFilterStep::GroundStringPred {
                            negated: *negated,
                            op: *op,
                            left_slot: *left_slot,
                            needle_id: *needle_id,
                            regex: None,
                            memo: SymPredMemo::Empty,
                        },
                    ));
                }
                _ => ranked.push((3, InlineFilterStep::Generic(idx))),
            }
        }
        ranked.sort_by_key(|(prio, _)| *prio);
        let steps = ranked.into_iter().map(|(_, step)| step).collect();
        Self {
            steps,
            base_interner_len,
            use_memo,
            compiled: false,
            impossible: false,
        }
    }

    #[inline]
    fn is_impossible(&self) -> bool {
        self.impossible
    }

    #[inline]
    fn lead_step_slot(&self) -> Option<usize> {
        match self.steps.first()? {
            InlineFilterStep::SymInSet { left_slot, .. }
            | InlineFilterStep::GroundStringPred { left_slot, .. } => Some(*left_slot),
            InlineFilterStep::Generic(_) => None,
        }
    }

    fn prepare(
        &mut self,
        _filters: &[CompiledFilter<'_>],
        cache: &mut EvalCache,
        interner: &LocalInterner<'_>,
        sym_memos: &mut SymMemoMap,
    ) -> Result<(), DatalogError> {
        if self.compiled {
            return Ok(());
        }
        let mut new_steps = Vec::with_capacity(self.steps.len());
        for step in self.steps.drain(..) {
            match step {
                InlineFilterStep::GroundStringPred {
                    negated,
                    op: StringPredOp::Matches,
                    left_slot,
                    needle_id,
                    ..
                } => {
                    let needle = interner.resolve(needle_id);
                    let compiled = if let Some(existing) = cache.regex_cache.get(needle) {
                        existing.clone()
                    } else {
                        let c = CompiledRegex::compile(needle)?;
                        cache.regex_cache.insert(needle.to_owned(), c.clone());
                        c
                    };
                    if let CompiledRegex::ExactAny(ref lits) = compiled {
                        // Every SymbolId in base/derived relations and prior envs is already
                        // interned in `interner`, so exact literal matching lowers to integer
                        // SymbolId comparisons with zero string resolution or memo allocation.
                        let mut syms: Vec<lawgiver_core::intern::SymbolId> =
                            Vec::with_capacity(lits.len());
                        for lit in lits {
                            if let Some(id) = interner.get(lit) {
                                if !syms.contains(&id) {
                                    syms.push(id);
                                }
                            }
                        }
                        if !negated && syms.is_empty() {
                            self.impossible = true;
                            continue;
                        }
                        if negated && syms.is_empty() {
                            // Negated ExactAny where none of the excluded strings exist in the
                            // interner is vacuously true for every value.
                            continue;
                        }
                        new_steps.push(InlineFilterStep::SymInSet {
                            negated,
                            left_slot,
                            syms,
                        });
                    } else {
                        let memo = if self.use_memo {
                            sym_memos
                                .remove(&(StringPredOp::Matches, needle_id))
                                .unwrap_or_default()
                        } else {
                            SymPredMemo::Empty
                        };
                        new_steps.push(InlineFilterStep::GroundStringPred {
                            negated,
                            op: StringPredOp::Matches,
                            left_slot,
                            needle_id,
                            regex: Some(compiled),
                            memo,
                        });
                    }
                }
                InlineFilterStep::GroundStringPred {
                    negated,
                    op,
                    left_slot,
                    needle_id,
                    regex,
                    ..
                } => {
                    let memo = if self.use_memo
                        && !matches!(op, StringPredOp::StartsWith | StringPredOp::EndsWith)
                    {
                        sym_memos.remove(&(op, needle_id)).unwrap_or_default()
                    } else {
                        SymPredMemo::Empty
                    };
                    new_steps.push(InlineFilterStep::GroundStringPred {
                        negated,
                        op,
                        left_slot,
                        needle_id,
                        regex,
                        memo,
                    });
                }
                other => new_steps.push(other),
            }
        }
        // Order steps so cheap, selective checks run before expensive substring/regex scans:
        // 0: positive O(1) SymbolId set membership (`SymInSet`)
        // 1: generic comparisons (`Compare`, etc.)
        // 2: positive O(1) slice-anchored predicates (`StartsWith`/`EndsWith` or anchored fast regex)
        // 3: positive substring / general regex predicates
        // 4: negated predicates (typically low selectivity)
        new_steps.sort_by_key(|s| match s {
            InlineFilterStep::SymInSet { negated: false, .. } => 0u8,
            InlineFilterStep::Generic(_) => 1u8,
            InlineFilterStep::GroundStringPred {
                negated: false,
                op: StringPredOp::StartsWith | StringPredOp::EndsWith,
                ..
            } => 2u8,
            InlineFilterStep::GroundStringPred {
                negated: false,
                op: StringPredOp::Matches,
                regex:
                    Some(
                        CompiledRegex::ExactAny(_)
                        | CompiledRegex::PrefixAny(_)
                        | CompiledRegex::SuffixAny(_)
                        | CompiledRegex::PrefixOrDelim { .. }
                        | CompiledRegex::SuffixOrDelim { .. },
                    ),
                ..
            } => 2u8,
            InlineFilterStep::GroundStringPred { negated: false, .. } => 3u8,
            InlineFilterStep::SymInSet { negated: true, .. }
            | InlineFilterStep::GroundStringPred { negated: true, .. } => 4u8,
        });
        self.steps = new_steps;
        self.compiled = true;
        Ok(())
    }

    fn release_memos(&mut self, sym_memos: &mut SymMemoMap) {
        for step in &mut self.steps {
            if let InlineFilterStep::GroundStringPred {
                op,
                needle_id,
                memo,
                ..
            } = step
            {
                if !memo.is_empty() {
                    let taken = std::mem::take(memo);
                    sym_memos.insert((*op, *needle_id), taken);
                }
            }
        }
    }

    #[inline]
    fn matches_step0_val(
        &mut self,
        val: FactValue,
        cache: &mut EvalCache,
        interner: &LocalInterner<'_>,
    ) -> bool {
        debug_assert!(self.compiled && !self.impossible);
        self.steps[0].eval_value(val, self.base_interner_len, self.use_memo, cache, interner)
    }

    #[inline]
    fn matches(
        &mut self,
        filters: &[CompiledFilter<'_>],
        env: &[Option<FactValue>],
        cache: &mut EvalCache,
        interner: &LocalInterner<'_>,
    ) -> Result<bool, DatalogError> {
        self.matches_from(0, filters, env, cache, interner)
    }

    #[inline]
    fn matches_from(
        &mut self,
        start_step: usize,
        filters: &[CompiledFilter<'_>],
        env: &[Option<FactValue>],
        cache: &mut EvalCache,
        interner: &LocalInterner<'_>,
    ) -> Result<bool, DatalogError> {
        if self.impossible {
            return Ok(false);
        }
        if start_step >= self.steps.len() {
            return Ok(true);
        }
        debug_assert!(self.compiled);
        let base_len = self.base_interner_len;
        let use_memo = self.use_memo;
        for step in &mut self.steps[start_step..] {
            match step {
                InlineFilterStep::SymInSet { left_slot, .. }
                | InlineFilterStep::GroundStringPred { left_slot, .. } => {
                    let Some(val) = env[*left_slot] else {
                        return Ok(false);
                    };
                    if !step.eval_value(val, base_len, use_memo, cache, interner) {
                        return Ok(false);
                    }
                }
                InlineFilterStep::Generic(idx) => {
                    if !eval_simple_filter(&filters[*idx], env, cache, interner)? {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }
}

fn eval_concat(
    parts: &[CompiledTerm],
    out: CompiledTerm,
    env: &mut [Option<FactValue>],
    interner: &mut LocalInterner<'_>,
) -> bool {
    let mut joined = String::new();
    for &part in parts {
        let Some(val) = resolve_compiled_term(part, env) else {
            return false;
        };
        match val {
            FactValue::Sym(id) => joined.push_str(interner.resolve(id)),
            FactValue::Int(n) => joined.push_str(&n.to_string()),
            FactValue::Bool(b) => joined.push_str(if b { "true" } else { "false" }),
        }
    }
    bind_or_match_string_out(&joined, out, env, interner)
}

fn bind_or_match_string_out(
    value: &str,
    out: CompiledTerm,
    env: &mut [Option<FactValue>],
    interner: &mut LocalInterner<'_>,
) -> bool {
    let sym = FactValue::Sym(interner.intern(value));
    match out {
        CompiledTerm::Wildcard => true,
        CompiledTerm::Var(slot) => {
            if let Some(existing) = env[slot] {
                existing == sym
            } else {
                env[slot] = Some(sym);
                true
            }
        }
        CompiledTerm::Ground(expected) => expected == sym,
    }
}

fn eval_resolve_path(
    base: CompiledTerm,
    rel: CompiledTerm,
    out: CompiledTerm,
    env: &mut [Option<FactValue>],
    interner: &mut LocalInterner<'_>,
) -> bool {
    let (Some(FactValue::Sym(base_id)), Some(FactValue::Sym(rel_id))) = (
        resolve_compiled_term(base, env),
        resolve_compiled_term(rel, env),
    ) else {
        return false;
    };
    let resolved = resolve_relative_repo_path(interner.resolve(base_id), interner.resolve(rel_id));
    bind_or_match_string_out(&resolved, out, env, interner)
}

fn resolve_relative_repo_path(base_file: &str, rel_path: &str) -> String {
    let norm_base = base_file.replace('\\', "/");
    let norm_rel = rel_path.replace('\\', "/");

    // Preserve absolute paths (POSIX `/...` or Windows `C:...`) so they never alias an in-repo file.
    if norm_rel.starts_with('/') || is_windows_drive_path(&norm_rel) {
        return norm_rel;
    }

    let mut parts: Vec<&str> = Vec::new();
    let mut escaped_up: usize = 0;
    if let Some((dir, _)) = norm_base.rsplit_once('/') {
        for seg in dir.split('/') {
            apply_rel_segment(&mut parts, &mut escaped_up, seg);
        }
    }
    for seg in norm_rel.split('/') {
        apply_rel_segment(&mut parts, &mut escaped_up, seg);
    }

    let mut out: Vec<&str> = Vec::with_capacity(escaped_up + parts.len());
    out.extend(std::iter::repeat_n("..", escaped_up));
    out.extend(parts);
    out.join("/")
}

fn is_windows_drive_path(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn apply_rel_segment<'a>(parts: &mut Vec<&'a str>, escaped_up: &mut usize, seg: &'a str) {
    match seg {
        "" | "." => {}
        ".." => {
            if parts.pop().is_none() {
                *escaped_up += 1;
            }
        }
        other => parts.push(other),
    }
}

fn apply_ready_filters(
    envs: &mut Vec<SlotEnv>,
    bound_vars: &mut [bool],
    filters: &[CompiledFilter<'_>],
    applied: &mut [bool],
    ctx: &mut EvalCtx<'_, '_, '_>,
) -> Result<(), DatalogError> {
    loop {
        if envs.is_empty() {
            return Ok(());
        }
        let ready_indices: Vec<usize> = filters
            .iter()
            .enumerate()
            .filter(|(idx, filter)| !applied[*idx] && filter_is_ready(filter, bound_vars))
            .map(|(idx, _)| idx)
            .collect();
        if ready_indices.is_empty() {
            return Ok(());
        }

        let mut bound_any_output = false;
        for &idx in &ready_indices {
            applied[idx] = true;
            match &filters[idx] {
                CompiledFilter::Concat { out, .. } | CompiledFilter::ResolvePath { out, .. } => {
                    if let CompiledTerm::Var(slot) = *out {
                        if !bound_vars[slot] {
                            bound_vars[slot] = true;
                            bound_any_output = true;
                        }
                    }
                }
                _ => {}
            }
        }

        // Apply indexed negations first in batch so we eliminate non-matching rows in O(log N)/O(1)
        // before running string/concat work.
        for &idx in &ready_indices {
            if let CompiledFilter::Neg(atom) = &filters[idx] {
                ensure_lazy_neg_for_envs(atom, envs, ctx)?;
                apply_neg_batch(envs, atom, ctx.base_db, ctx.derived);
                if envs.is_empty() {
                    return Ok(());
                }
            }
        }

        let non_neg: Vec<usize> = ready_indices
            .into_iter()
            .filter(|&idx| !matches!(filters[idx], CompiledFilter::Neg(_)))
            .collect();

        if !non_neg.is_empty() {
            let prev = std::mem::take(envs);
            for mut env in prev {
                let mut keep = true;
                for &idx in &non_neg {
                    match &filters[idx] {
                        CompiledFilter::Concat { parts, out } => {
                            if !eval_concat(parts, *out, &mut env, ctx.interner) {
                                keep = false;
                                break;
                            }
                        }
                        CompiledFilter::ResolvePath { base, rel, out } => {
                            if !eval_resolve_path(*base, *rel, *out, &mut env, ctx.interner) {
                                keep = false;
                                break;
                            }
                        }
                        other => {
                            if !eval_simple_filter(other, &env, ctx.cache, ctx.interner)? {
                                keep = false;
                                break;
                            }
                        }
                    }
                }
                if keep {
                    envs.push(env);
                }
            }
        }

        if !bound_any_output {
            return Ok(());
        }
    }
}

/// Applies a fully-bound negated atom across all current environments using O(log N) exact
/// set lookups (when no wildcards exist) or a single O(|R| + |envs|) projected hash anti-join
/// (when wildcards exist).
fn apply_neg_batch(
    envs: &mut Vec<SlotEnv>,
    atom: &CompiledAtom<'_>,
    base_db: &FactDatabase,
    derived: &RelationMap,
) {
    let base_rows = base_db.relation(atom.predicate);
    let derived_rows = derived.get(atom.predicate);
    if base_rows.is_none() && derived_rows.is_none() {
        return;
    }

    let arity = atom.terms.len();
    let has_wildcard = atom
        .terms
        .iter()
        .any(|t| matches!(t, CompiledTerm::Wildcard));

    if !has_wildcard {
        let mut probe = Vec::with_capacity(arity);
        envs.retain(|env| {
            probe.clear();
            for &term in &atom.terms {
                let Some(val) = resolve_compiled_term(term, env) else {
                    return true;
                };
                probe.push(val);
            }
            if base_rows.is_some_and(|rows| rows.contains(&probe)) {
                return false;
            }
            if derived_rows.is_some_and(|rows| rows.contains(&probe)) {
                return false;
            }
            true
        });
        return;
    }

    // Separate constant constraints and variable/ground columns that need runtime probing.
    let mut const_cols: Vec<(usize, FactValue)> = Vec::new();
    let mut check_cols: Vec<(usize, CompiledTerm)> = Vec::new();
    for (col, &term) in atom.terms.iter().enumerate() {
        match term {
            CompiledTerm::Wildcard => {}
            CompiledTerm::Ground(val) => const_cols.push((col, val)),
            CompiledTerm::Var(_) => check_cols.push((col, term)),
        }
    }

    if check_cols.is_empty() {
        // Every non-wildcard term is constant; either a matching tuple exists (reject all) or not.
        let base_exists = base_rows.is_some_and(|rows| {
            rows.iter()
                .any(|tuple| tuple.len() == arity && const_cols.iter().all(|&(c, v)| tuple[c] == v))
        });
        let derived_exists = !base_exists
            && derived_rows.is_some_and(|rows| {
                rows.iter().any(|tuple| {
                    tuple.len() == arity && const_cols.iter().all(|&(c, v)| tuple[c] == v)
                })
            });
        if base_exists || derived_exists {
            envs.clear();
        }
        return;
    }

    let total_rel_rows: usize =
        base_rows.map_or(0, FactRelation::len) + derived_rows.map_or(0, DerivedRelation::len);
    let mut blocked: FastHashSet<JoinKey> = FastHashSet::with_capacity_and_hasher(
        total_rel_rows.min(envs.len() * 4 + 16),
        Default::default(),
    );
    if let Some(rows) = base_rows {
        for tuple in rows {
            if tuple.len() != arity {
                continue;
            }
            if const_cols.iter().any(|&(c, v)| tuple[c] != v) {
                continue;
            }
            blocked.insert(JoinKey::from_neg_tuple(&check_cols, tuple));
        }
    }
    if let Some(rows) = derived_rows {
        for tuple in rows {
            if tuple.len() != arity {
                continue;
            }
            if const_cols.iter().any(|&(c, v)| tuple[c] != v) {
                continue;
            }
            blocked.insert(JoinKey::from_neg_tuple(&check_cols, tuple));
        }
    }
    if blocked.is_empty() {
        return;
    }
    envs.retain(|env| match JoinKey::from_neg_env(&check_cols, env) {
        Some(key) => !blocked.contains(&key),
        None => true,
    });
}

fn eval_neg_existential(
    atom: &CompiledAtom<'_>,
    env: &[Option<FactValue>],
    num_vars: usize,
    base_db: &FactDatabase,
    derived: &RelationMap,
) -> bool {
    let base_rows = base_db.relation(atom.predicate);
    let derived_rows = derived.get(atom.predicate);
    let arity = atom.terms.len();
    let mut local_bindings: Vec<Option<FactValue>> = vec![None; num_vars];
    let mut matches_tuple = |tuple: &[FactValue]| -> bool {
        if tuple.len() != arity {
            return false;
        }
        local_bindings.copy_from_slice(env);
        for (&term, &fact_val) in atom.terms.iter().zip(tuple.iter()) {
            match term {
                CompiledTerm::Wildcard => {}
                CompiledTerm::Ground(expected) => {
                    if expected != fact_val {
                        return false;
                    }
                }
                CompiledTerm::Var(slot) => {
                    if let Some(existing) = local_bindings[slot] {
                        if existing != fact_val {
                            return false;
                        }
                    } else {
                        local_bindings[slot] = Some(fact_val);
                    }
                }
            }
        }
        true
    };
    if let Some(rows) = base_rows {
        for tuple in rows {
            if matches_tuple(tuple) {
                return false;
            }
        }
    }
    if let Some(rows) = derived_rows {
        for tuple in rows {
            if matches_tuple(tuple.as_slice()) {
                return false;
            }
        }
    }
    true
}

#[inline]
fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn eval_simple_filter(
    filter: &CompiledFilter<'_>,
    env: &[Option<FactValue>],
    cache: &mut EvalCache,
    interner: &LocalInterner<'_>,
) -> Result<bool, DatalogError> {
    match filter {
        CompiledFilter::Neg(_)
        | CompiledFilter::Concat { .. }
        | CompiledFilter::ResolvePath { .. } => Ok(true),
        CompiledFilter::Compare { op, left, right } => {
            let Some(l) = resolve_compiled_term(*left, env) else {
                return Ok(false);
            };
            let Some(r) = resolve_compiled_term(*right, env) else {
                return Ok(false);
            };
            Ok(match op {
                CompareOp::Eq => l == r,
                CompareOp::Ne => l != r,
                CompareOp::Lt | CompareOp::Le | CompareOp::Gt | CompareOp::Ge => match (l, r) {
                    (FactValue::Int(a), FactValue::Int(b)) => match op {
                        CompareOp::Lt => a < b,
                        CompareOp::Le => a <= b,
                        CompareOp::Gt => a > b,
                        CompareOp::Ge => a >= b,
                        _ => false,
                    },
                    (FactValue::Sym(a), FactValue::Sym(b)) => {
                        let a_s = interner.resolve(a);
                        let b_s = interner.resolve(b);
                        match op {
                            CompareOp::Lt => a_s < b_s,
                            CompareOp::Le => a_s <= b_s,
                            CompareOp::Gt => a_s > b_s,
                            CompareOp::Ge => a_s >= b_s,
                            _ => false,
                        }
                    }
                    (FactValue::Bool(a), FactValue::Bool(b)) => match op {
                        CompareOp::Lt => !a && b,
                        CompareOp::Le => a <= b,
                        CompareOp::Gt => a && !b,
                        CompareOp::Ge => a >= b,
                        _ => false,
                    },
                    _ => false,
                },
            })
        }
        CompiledFilter::StringPred {
            negated,
            op,
            left,
            right,
        } => {
            let Some(l) = resolve_compiled_term(*left, env) else {
                return Ok(false);
            };
            let Some(r) = resolve_compiled_term(*right, env) else {
                return Ok(false);
            };
            let (FactValue::Sym(l_id), FactValue::Sym(r_id)) = (l, r) else {
                return Ok(*negated);
            };
            let haystack = interner.resolve(l_id);
            let needle = interner.resolve(r_id);
            let matched = match op {
                StringPredOp::Contains => haystack.contains(needle),
                StringPredOp::ContainsCi => contains_ascii_ci(haystack, needle),
                StringPredOp::StartsWith => haystack.starts_with(needle),
                StringPredOp::EndsWith => haystack.ends_with(needle),
                StringPredOp::Matches => {
                    if let Some(re) = cache.regex_cache.get(needle) {
                        re.is_match(haystack)
                    } else {
                        let compiled = CompiledRegex::compile(needle)?;
                        let matched = compiled.is_match(haystack);
                        cache.regex_cache.insert(needle.to_owned(), compiled);
                        matched
                    }
                }
                StringPredOp::GlobMatch => glob_matches(haystack, needle),
                StringPredOp::AncestorHas => check_ancestor_has(
                    haystack,
                    needle,
                    cache.ancestor_root.as_deref(),
                    cache.ancestor_base.as_deref(),
                    &mut cache.ancestor_cache,
                ),
            };
            Ok(if *negated { !matched } else { matched })
        }
    }
}

/// Pure path glob matcher supporting `*`, `**`, `?`, `[a-z]`/`[!a-z]`, and `{a,b}`
/// brace alternations, with Windows backslashes normalized to `/`.
pub fn glob_matches(path: &str, pattern: &str) -> bool {
    let norm_path = path.replace('\\', "/");
    let norm_pat = pattern.replace('\\', "/");
    let norm_path = norm_path.strip_prefix("./").unwrap_or(&norm_path);
    let norm_pat = norm_pat.strip_prefix("./").unwrap_or(&norm_pat);

    for expanded in expand_braces(norm_pat) {
        let p_chars: Vec<char> = expanded.chars().collect();
        let s_chars: Vec<char> = norm_path.chars().collect();
        if glob_match_chars(&s_chars, &p_chars) {
            return true;
        }
    }
    false
}

fn expand_braces(pattern: &str) -> Vec<String> {
    let bytes = pattern.as_bytes();
    let Some(open) = bytes.iter().position(|&b| b == b'{') else {
        return vec![pattern.to_owned()];
    };
    let mut depth = 0usize;
    let mut close = None;
    let mut splits = vec![open];
    for (i, &b) in bytes.iter().enumerate().skip(open) {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close = Some(i);
                    break;
                }
            }
            b',' if depth == 1 => splits.push(i),
            _ => {}
        }
    }
    let Some(close_idx) = close else {
        return vec![pattern.to_owned()];
    };
    splits.push(close_idx);
    let prefix = &pattern[..open];
    let suffix = &pattern[close_idx + 1..];
    let mut out = Vec::new();
    for pair in splits.windows(2) {
        let item = &pattern[pair[0] + 1..pair[1]];
        let candidate = format!("{prefix}{item}{suffix}");
        // Cap expansion to prevent combinatorial blowup on adversarial nested braces.
        if out.len() >= 64 {
            break;
        }
        for sub in expand_braces(&candidate) {
            out.push(sub);
            if out.len() >= 64 {
                break;
            }
        }
    }
    out
}

fn glob_match_chars(s: &[char], p: &[char]) -> bool {
    let mut memo = vec![vec![0u8; p.len() + 1]; s.len() + 1];
    glob_match_dp(s, p, 0, 0, &mut memo)
}

fn glob_match_dp(s: &[char], p: &[char], si: usize, pi: usize, memo: &mut [Vec<u8>]) -> bool {
    if memo[si][pi] != 0 {
        return memo[si][pi] == 2;
    }
    let matched = if pi == p.len() {
        si == s.len()
    } else if pi + 1 < p.len() && p[pi] == '*' && p[pi + 1] == '*' {
        // Collapse consecutive `*` and allow `**/` to match zero or more directories.
        let mut next_pi = pi + 2;
        while next_pi < p.len() && p[next_pi] == '*' {
            next_pi += 1;
        }
        let skip_slash = next_pi < p.len() && p[next_pi] == '/';
        (skip_slash && glob_match_dp(s, p, si, next_pi + 1, memo))
            || glob_match_dp(s, p, si, next_pi, memo)
            || (si < s.len() && glob_match_dp(s, p, si + 1, pi, memo))
    } else if p[pi] == '*' {
        if glob_match_dp(s, p, si, pi + 1, memo) {
            true
        } else if si < s.len() && s[si] != '/' {
            glob_match_dp(s, p, si + 1, pi, memo)
        } else {
            false
        }
    } else if p[pi] == '?' {
        si < s.len() && s[si] != '/' && glob_match_dp(s, p, si + 1, pi + 1, memo)
    } else if p[pi] == '[' {
        if let Some((class_ok, next_pi)) = match_char_class(s.get(si).copied(), p, pi) {
            class_ok && glob_match_dp(s, p, si + 1, next_pi, memo)
        } else {
            si < s.len() && s[si] == '[' && glob_match_dp(s, p, si + 1, pi + 1, memo)
        }
    } else {
        si < s.len() && s[si] == p[pi] && glob_match_dp(s, p, si + 1, pi + 1, memo)
    };
    memo[si][pi] = if matched { 2 } else { 1 };
    matched
}

fn match_char_class(ch: Option<char>, p: &[char], start: usize) -> Option<(bool, usize)> {
    let c = ch?;
    if c == '/' {
        return None;
    }
    let mut i = start + 1;
    let negated = if i < p.len() && (p[i] == '!' || p[i] == '^') {
        i += 1;
        true
    } else {
        false
    };
    let mut found = false;
    let mut has_any = false;
    while i < p.len() {
        if p[i] == ']' && has_any {
            return Some((if negated { !found } else { found }, i + 1));
        }
        has_any = true;
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            if c >= p[i] && c <= p[i + 2] {
                found = true;
            }
            i += 3;
        } else {
            if c == p[i] {
                found = true;
            }
            i += 1;
        }
    }
    None
}

/// Checks whether `start_path` or any ancestor directory contains `rel_marker`,
/// caching the boolean result by `(start_path, rel_marker)`.
///
/// Rejects empty, absolute, or parent-traversing (`..`) marker paths so laws cannot
/// probe outside the ancestor chain of `start_path`.
fn check_ancestor_has(
    start_path: &str,
    rel_marker: &str,
    ancestor_root: Option<&Path>,
    ancestor_base: Option<&Path>,
    cache: &mut HashMap<(String, String), bool>,
) -> bool {
    if start_path.is_empty() || rel_marker.is_empty() {
        return false;
    }
    let marker_path = Path::new(rel_marker);
    if marker_path.is_absolute()
        || marker_path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return false;
    }

    let path = Path::new(start_path);
    let absolute = ancestor_base
        .filter(|_| path.is_relative())
        .map(|base| base.join(path));
    let key = (
        absolute
            .as_deref()
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned(),
        rel_marker.to_owned(),
    );
    if let Some(&cached) = cache.get(&key) {
        return cached;
    }

    let candidate = absolute.unwrap_or_else(|| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        }
    });

    let mut found = false;
    let mut current: &Path = candidate.as_path();
    loop {
        if let Some(bound) = ancestor_root {
            if !current.starts_with(bound) {
                break;
            }
        }
        if current.join(marker_path).exists() {
            found = true;
            break;
        }
        if let Some(bound) = ancestor_root {
            if current == bound {
                break;
            }
        }
        match current.parent() {
            Some(parent) if parent != current => current = parent,
            _ => break,
        }
    }

    cache.insert(key, found);
    found
}

struct Stratum {
    preds: HashSet<String>,
    recursive: bool,
}

/// Computes a stratified bottom-up SCC evaluation order for derived predicates.
///
/// Fails with `DatalogError::Unstratifiable` if any cycle passes through negation or if a
/// value-generating literal (`concat`, `resolve_path`) participates in positive recursion.
fn stratify(clauses: &[Clause]) -> Result<Vec<Stratum>, DatalogError> {
    // In a reverse scan, a reference to any head seen so far is a self or
    // forward dependency. Otherwise source order already separates all strata.
    let mut later_heads = FastHashSet::default();
    let mut ordered = Vec::new();
    let in_order = clauses.iter().rev().all(|clause| {
        let head = clause.head.predicate.as_str();
        if later_heads.insert(head) {
            ordered.push(head);
        }
        !clause.body.iter().any(|lit| match lit {
            Literal::Pos(atom) | Literal::Neg(atom) => {
                later_heads.contains(atom.predicate.as_str())
            }
            _ => false,
        })
    });
    if in_order {
        return Ok(ordered
            .into_iter()
            .rev()
            .map(|head| Stratum {
                preds: HashSet::from([head.to_owned()]),
                recursive: false,
            })
            .collect());
    }

    let mut derived_preds: BTreeSet<String> = BTreeSet::new();
    for clause in clauses {
        derived_preds.insert(clause.head.predicate.clone());
    }

    let pred_list: Vec<&str> = derived_preds.iter().map(String::as_str).collect();
    let pred_to_id: HashMap<&str, usize> = pred_list
        .iter()
        .enumerate()
        .map(|(idx, &name)| (name, idx))
        .collect();
    let n = pred_list.len();

    // Build directed dependency graph `head -> dep` tagged with whether the dependency is negated.
    let mut adj: Vec<Vec<(usize, bool)>> = vec![Vec::new(); n];
    let mut pos_edges: HashMap<&str, HashSet<&str>> = HashMap::new();
    for clause in clauses {
        let head = clause.head.predicate.as_str();
        let head_id = pred_to_id[head];
        for lit in &clause.body {
            let (dep, is_neg) = match lit {
                Literal::Pos(atom) => (atom.predicate.as_str(), false),
                Literal::Neg(atom) => (atom.predicate.as_str(), true),
                _ => continue,
            };
            if let Some(&dep_id) = pred_to_id.get(dep) {
                adj[head_id].push((dep_id, is_neg));
                if !is_neg {
                    pos_edges.entry(head).or_default().insert(dep);
                }
            }
        }
    }

    // Disallow value-creating `concat`/`resolve_path` inside truly recursive clauses so fixpoint
    // evaluation is guaranteed to terminate on every input.
    for clause in clauses {
        let has_value_generating = clause
            .body
            .iter()
            .any(|lit| matches!(lit, Literal::Concat { .. } | Literal::ResolvePath { .. }));
        if !has_value_generating {
            continue;
        }
        let head = clause.head.predicate.as_str();
        let is_recursive = clause.body.iter().any(|lit| match lit {
            Literal::Pos(atom) => {
                atom.predicate == head || pred_reaches(atom.predicate.as_str(), head, &pos_edges)
            }
            _ => false,
        });
        if is_recursive {
            return Err(DatalogError::Unstratifiable {
                predicate: clause.head.predicate.clone(),
            });
        }
    }

    // Tarjan SCC on `head -> dep`: finishes dependency SCCs before dependent SCCs, yielding
    // exact bottom-up topological evaluation order.
    struct TarjanState {
        index: usize,
        indices: Vec<Option<usize>>,
        lowlink: Vec<usize>,
        on_stack: Vec<bool>,
        stack: Vec<usize>,
        sccs: Vec<Vec<usize>>,
    }

    fn strongconnect(v: usize, adj: &[Vec<(usize, bool)>], st: &mut TarjanState) {
        st.indices[v] = Some(st.index);
        st.lowlink[v] = st.index;
        st.index += 1;
        st.stack.push(v);
        st.on_stack[v] = true;

        for &(w, _) in &adj[v] {
            if st.indices[w].is_none() {
                strongconnect(w, adj, st);
                st.lowlink[v] = st.lowlink[v].min(st.lowlink[w]);
            } else if st.on_stack[w] {
                st.lowlink[v] = st.lowlink[v].min(st.indices[w].expect("visited index"));
            }
        }

        if st.lowlink[v] == st.indices[v].expect("visited index") {
            let mut comp = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack[w] = false;
                comp.push(w);
                if w == v {
                    break;
                }
            }
            st.sccs.push(comp);
        }
    }

    let mut st = TarjanState {
        index: 0,
        indices: vec![None; n],
        lowlink: vec![0; n],
        on_stack: vec![false; n],
        stack: Vec::new(),
        sccs: Vec::new(),
    };
    for v in 0..n {
        if st.indices[v].is_none() {
            strongconnect(v, &adj, &mut st);
        }
    }

    let mut strata = Vec::with_capacity(st.sccs.len());
    for comp in st.sccs {
        let comp_set: HashSet<usize> = comp.iter().copied().collect();
        let mut recursive = comp.len() > 1;
        for &u in &comp {
            for &(v, is_neg) in &adj[u] {
                if comp_set.contains(&v) {
                    if is_neg {
                        return Err(DatalogError::Unstratifiable {
                            predicate: pred_list[u].to_owned(),
                        });
                    }
                    if u == v {
                        recursive = true;
                    }
                }
            }
        }
        let preds: HashSet<String> = comp
            .into_iter()
            .map(|id| pred_list[id].to_owned())
            .collect();
        strata.push(Stratum { preds, recursive });
    }

    Ok(strata)
}

fn pred_reaches(start: &str, target: &str, edges: &HashMap<&str, HashSet<&str>>) -> bool {
    let mut stack = vec![start];
    let mut visited = HashSet::new();
    while let Some(node) = stack.pop() {
        if !visited.insert(node) {
            continue;
        }
        if let Some(nexts) = edges.get(node) {
            for &next in nexts {
                if next == target {
                    return true;
                }
                stack.push(next);
            }
        }
    }
    false
}

#[cfg(test)]
#[path = "eval_tests.rs"]
mod tests;
