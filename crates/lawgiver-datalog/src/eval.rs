use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use lawgiver_core::facts::{FactDatabase, FactValue};
use regex::Regex;

use crate::ast::{Atom, Clause, CompareOp, LawProgram, Literal, StringPredOp, Term};
use crate::DatalogError;

/// Reusable evaluation cache shared across multiple `evaluate_law_with_cache` calls
/// (for example across events in `lawgiver hook -S` stream mode).
#[derive(Debug, Default)]
pub struct EvalCache {
    regex_cache: HashMap<String, Regex>,
    ancestor_cache: HashMap<(String, String), bool>,
}

impl EvalCache {
    pub fn new() -> Self {
        Self::default()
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
    let mut derived: BTreeMap<String, BTreeSet<Vec<FactValue>>> = BTreeMap::new();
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

    // Evaluate each stratum to fixpoint using semi-naive delta tracking.
    for stratum_preds in strata {
        let stratum_clauses: Vec<&Clause> = law
            .clauses
            .iter()
            .filter(|c| !c.body.is_empty() && stratum_preds.contains(&c.head.predicate))
            .collect();
        if stratum_clauses.is_empty() {
            continue;
        }

        let mut delta: BTreeMap<String, BTreeSet<Vec<FactValue>>> = BTreeMap::new();
        for pred in &stratum_preds {
            if let Some(seed) = derived.get(pred) {
                delta.insert(pred.clone(), seed.clone());
            }
        }

        let mut first_round = true;
        loop {
            let mut next_delta: BTreeMap<String, BTreeSet<Vec<FactValue>>> = BTreeMap::new();
            for clause in &stratum_clauses {
                let is_recursive = clause.body.iter().any(|lit| match lit {
                    Literal::Pos(atom) => stratum_preds.contains(&atom.predicate),
                    _ => false,
                });

                if !first_round && !is_recursive {
                    continue;
                }

                let produced = if first_round || !is_recursive {
                    eval_clause(
                        clause,
                        base_db,
                        &derived,
                        None,
                        cache,
                        &mut interner,
                        &law.id,
                    )?
                } else {
                    let mut all_new = Vec::new();
                    for (lit_idx, lit) in clause.body.iter().enumerate() {
                        if let Literal::Pos(atom) = lit {
                            if delta
                                .get(&atom.predicate)
                                .is_some_and(|rows| !rows.is_empty())
                            {
                                let rows = eval_clause(
                                    clause,
                                    base_db,
                                    &derived,
                                    Some((lit_idx, &delta)),
                                    cache,
                                    &mut interner,
                                    &law.id,
                                )?;
                                all_new.extend(rows);
                            }
                        }
                    }
                    all_new
                };

                for tuple in produced {
                    let exists_in_base = base_db
                        .relation(&clause.head.predicate)
                        .is_some_and(|rows| rows.contains(&tuple));
                    let exists_in_derived = derived
                        .get(&clause.head.predicate)
                        .is_some_and(|rows| rows.contains(&tuple));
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
    let lang_filter: Option<(FactValue, &BTreeSet<Vec<FactValue>>)> = law.lang.as_deref().and_then(|req| {
        let file_rows = base_db.relation("file")?;
        let sym = base_db.interner.get(req);
        // When `file` facts exist in the DB, keep only violations whose file matches `@lang`.
        // If `req` was never interned, no file has that language tag, so an empty match filters all.
        let lang_val = sym
            .map(FactValue::Sym)
            .unwrap_or_else(|| FactValue::Sym(interner.intern(req)));
        Some((lang_val, file_rows))
    });

    if let Some(rows) = derived.get("violation") {
        for tuple in rows {
            if tuple.len() < 3 {
                continue;
            }
            if let Some((lang_val, file_rows)) = lang_filter {
                let key = vec![tuple[0], lang_val];
                if !file_rows.contains(&key) {
                    continue;
                }
            }
            let file = interner.display(tuple[0]);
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

type RelationMap = BTreeMap<String, BTreeSet<Vec<FactValue>>>;

fn eval_clause(
    clause: &Clause,
    base_db: &FactDatabase,
    derived: &RelationMap,
    delta_override: Option<(usize, &RelationMap)>,
    cache: &mut EvalCache,
    interner: &mut LocalInterner<'_>,
    law_id: &str,
) -> Result<Vec<Vec<FactValue>>, DatalogError> {
    let mut pos_atoms: Vec<(usize, &Atom)> = Vec::new();
    let mut filters: Vec<&Literal> = Vec::new();

    for (idx, lit) in clause.body.iter().enumerate() {
        match lit {
            Literal::Pos(atom) => pos_atoms.push((idx, atom)),
            other => filters.push(other),
        }
    }

    let mut envs: Vec<HashMap<String, FactValue>> = vec![HashMap::new()];
    let mut filter_applied = vec![false; filters.len()];

    // Evaluate ground filters first if any exist.
    apply_ready_filters(
        &mut envs,
        &filters,
        &mut filter_applied,
        base_db,
        derived,
        cache,
        interner,
    )?;
    if envs.is_empty() {
        return Ok(Vec::new());
    }

    for (lit_idx, atom) in pos_atoms {
        let mut next_envs = Vec::new();
        let candidate_sets: Vec<&BTreeSet<Vec<FactValue>>> = match delta_override {
            Some((target_idx, delta_map)) if target_idx == lit_idx => delta_map
                .get(&atom.predicate)
                .into_iter()
                .collect(),
            _ => {
                let mut sets = Vec::new();
                if let Some(base_rows) = base_db.relation(&atom.predicate) {
                    sets.push(base_rows);
                }
                if let Some(derived_rows) = derived.get(&atom.predicate) {
                    sets.push(derived_rows);
                }
                sets
            }
        };

        if candidate_sets.is_empty() {
            return Ok(Vec::new());
        }

        // Pre-resolve constant positions and identify already-bound join columns for O(1) hash join.
        let mut const_cols: Vec<(usize, FactValue)> = Vec::new();
        let mut join_cols: Vec<(usize, String)> = Vec::new();
        let sample_env = &envs[0];
        for (col, term) in atom.terms.iter().enumerate() {
            match term {
                Term::Wildcard => {}
                Term::Var(name) => {
                    if sample_env.contains_key(name) {
                        join_cols.push((col, name.clone()));
                    }
                }
                other => {
                    if let Some(val) = ground_term_to_val(other, interner) {
                        const_cols.push((col, val));
                    } else {
                        return Ok(Vec::new());
                    }
                }
            }
        }

        if !join_cols.is_empty() && envs.len() > 1 {
            // Hash-indexed equi-join: O(|R| + |envs|) instead of O(|R| * |envs|).
            let mut index: HashMap<Vec<FactValue>, Vec<&Vec<FactValue>>> = HashMap::new();
            for set in &candidate_sets {
                for tuple in *set {
                    if tuple.len() != atom.terms.len() {
                        continue;
                    }
                    if const_cols.iter().any(|(c, v)| tuple[*c] != *v) {
                        continue;
                    }
                    let key: Vec<FactValue> = join_cols.iter().map(|(c, _)| tuple[*c]).collect();
                    index.entry(key).or_default().push(tuple);
                }
            }

            for env in &envs {
                let key: Vec<FactValue> = join_cols
                    .iter()
                    .map(|(_, name)| env[name])
                    .collect();
                if let Some(matching) = index.get(&key) {
                    for tuple in matching {
                        if let Some(bound) = unify_atom(atom, tuple, env, interner) {
                            next_envs.push(bound);
                        }
                    }
                }
            }
        } else {
            for env in &envs {
                for set in &candidate_sets {
                    for tuple in *set {
                        if tuple.len() != atom.terms.len() {
                            continue;
                        }
                        if const_cols.iter().any(|(c, v)| tuple[*c] != *v) {
                            continue;
                        }
                        if let Some(bound) = unify_atom(atom, tuple, env, interner) {
                            next_envs.push(bound);
                        }
                    }
                }
            }
        }

        envs = next_envs;
        if envs.is_empty() {
            return Ok(Vec::new());
        }

        // Push down any filter whose variables are now all bound.
        apply_ready_filters(
            &mut envs,
            &filters,
            &mut filter_applied,
            base_db,
            derived,
            cache,
            interner,
        )?;
        if envs.is_empty() {
            return Ok(Vec::new());
        }
    }

    // Apply any remaining filters (for example negated atoms).
    let mut surviving = Vec::new();
    'env_loop: for env in envs {
        for (idx, lit) in filters.iter().enumerate() {
            if filter_applied[idx] {
                continue;
            }
            if !eval_filter(lit, &env, base_db, derived, cache, interner)? {
                continue 'env_loop;
            }
        }
        surviving.push(env);
    }

    let mut results = Vec::new();
    for env in surviving {
        let mut head_tuple = Vec::with_capacity(clause.head.terms.len());
        for term in &clause.head.terms {
            let val = resolve_term(term, &env, interner).ok_or_else(|| {
                let var = match term {
                    Term::Var(v) => v.clone(),
                    _ => "_".into(),
                };
                DatalogError::UnsafeVariable {
                    law_id: law_id.to_owned(),
                    var,
                }
            })?;
            head_tuple.push(val);
        }
        results.push(head_tuple);
    }

    Ok(results)
}

fn term_vars_bound(term: &Term, env: &HashMap<String, FactValue>) -> bool {
    match term {
        Term::Var(v) => env.contains_key(v),
        _ => true,
    }
}

fn filter_is_ready(lit: &Literal, env: &HashMap<String, FactValue>) -> bool {
    match lit {
        Literal::Compare { left, right, .. } | Literal::StringPred { left, right, .. } => {
            term_vars_bound(left, env) && term_vars_bound(right, env)
        }
        Literal::Neg(atom) => atom.terms.iter().all(|t| term_vars_bound(t, env)),
        Literal::Pos(_) => false,
    }
}

fn apply_ready_filters(
    envs: &mut Vec<HashMap<String, FactValue>>,
    filters: &[&Literal],
    applied: &mut [bool],
    base_db: &FactDatabase,
    derived: &RelationMap,
    cache: &mut EvalCache,
    interner: &mut LocalInterner<'_>,
) -> Result<(), DatalogError> {
    let Some(sample) = envs.first() else {
        return Ok(());
    };
    let ready_indices: Vec<usize> = filters
        .iter()
        .enumerate()
        .filter(|(idx, lit)| !applied[*idx] && filter_is_ready(lit, sample))
        .map(|(idx, _)| idx)
        .collect();
    if ready_indices.is_empty() {
        return Ok(());
    }
    for &idx in &ready_indices {
        applied[idx] = true;
    }

    let prev = std::mem::take(envs);
    for env in prev {
        let mut keep = true;
        for &idx in &ready_indices {
            if !eval_filter(filters[idx], &env, base_db, derived, cache, interner)? {
                keep = false;
                break;
            }
        }
        if keep {
            envs.push(env);
        }
    }
    Ok(())
}

fn unify_atom(
    atom: &Atom,
    tuple: &[FactValue],
    env: &HashMap<String, FactValue>,
    interner: &mut LocalInterner<'_>,
) -> Option<HashMap<String, FactValue>> {
    let mut updated = env.clone();
    for (term, &fact_val) in atom.terms.iter().zip(tuple.iter()) {
        match term {
            Term::Wildcard => {}
            Term::Var(name) => {
                if let Some(&existing) = updated.get(name) {
                    if existing != fact_val {
                        return None;
                    }
                } else {
                    updated.insert(name.clone(), fact_val);
                }
            }
            other => {
                let expected = ground_term_to_val(other, interner)?;
                if expected != fact_val {
                    return None;
                }
            }
        }
    }
    Some(updated)
}

fn resolve_term(
    term: &Term,
    env: &HashMap<String, FactValue>,
    interner: &mut LocalInterner<'_>,
) -> Option<FactValue> {
    match term {
        Term::Var(name) => env.get(name).copied(),
        Term::Wildcard => None,
        other => ground_term_to_val(other, interner),
    }
}

fn eval_filter(
    lit: &Literal,
    env: &HashMap<String, FactValue>,
    base_db: &FactDatabase,
    derived: &BTreeMap<String, BTreeSet<Vec<FactValue>>>,
    cache: &mut EvalCache,
    interner: &mut LocalInterner<'_>,
) -> Result<bool, DatalogError> {
    match lit {
        Literal::Pos(_) => Ok(true),
        Literal::Neg(atom) => {
            let mut sets = Vec::new();
            if let Some(base_rows) = base_db.relation(&atom.predicate) {
                sets.push(base_rows);
            }
            if let Some(derived_rows) = derived.get(&atom.predicate) {
                sets.push(derived_rows);
            }
            for set in sets {
                for tuple in set {
                    if tuple.len() == atom.terms.len()
                        && unify_atom(atom, tuple, env, interner).is_some()
                    {
                        return Ok(false);
                    }
                }
            }
            Ok(true)
        }
        Literal::Compare { op, left, right } => {
            let Some(l) = resolve_term(left, env, interner) else {
                return Ok(false);
            };
            let Some(r) = resolve_term(right, env, interner) else {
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
        Literal::StringPred {
            negated,
            op,
            left,
            right,
        } => {
            let Some(l) = resolve_term(left, env, interner) else {
                return Ok(false);
            };
            let Some(r) = resolve_term(right, env, interner) else {
                return Ok(false);
            };
            let (FactValue::Sym(l_id), FactValue::Sym(r_id)) = (l, r) else {
                return Ok(*negated);
            };
            let haystack = interner.resolve(l_id);
            let needle = interner.resolve(r_id);
            let matched = match op {
                StringPredOp::Contains => haystack.contains(needle),
                StringPredOp::ContainsCi => haystack
                    .to_ascii_lowercase()
                    .contains(&needle.to_ascii_lowercase()),
                StringPredOp::StartsWith => haystack.starts_with(needle),
                StringPredOp::EndsWith => haystack.ends_with(needle),
                StringPredOp::Matches => {
                    if !cache.regex_cache.contains_key(needle) {
                        let compiled =
                            Regex::new(needle).map_err(|err| DatalogError::InvalidRegex {
                                pattern: needle.to_owned(),
                                message: err.to_string(),
                            })?;
                        cache.regex_cache.insert(needle.to_owned(), compiled);
                    }
                    cache.regex_cache[needle].is_match(haystack)
                }
                StringPredOp::GlobMatch => glob_matches(haystack, needle),
                StringPredOp::AncestorHas => {
                    check_ancestor_has(haystack, needle, &mut cache.ancestor_cache)
                }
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
    cache: &mut HashMap<(String, String), bool>,
) -> bool {
    if start_path.is_empty() || rel_marker.is_empty() {
        return false;
    }
    let marker_path = Path::new(rel_marker);
    if marker_path.is_absolute()
        || marker_path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
    {
        return false;
    }

    let key = (start_path.to_owned(), rel_marker.to_owned());
    if let Some(&cached) = cache.get(&key) {
        return cached;
    }

    let candidate: PathBuf = {
        let p = Path::new(start_path);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(p))
                .unwrap_or_else(|_| p.to_path_buf())
        }
    };

    let mut found = false;
    let mut current: &Path = candidate.as_path();
    loop {
        if current.join(marker_path).exists() {
            found = true;
            break;
        }
        match current.parent() {
            Some(parent) if parent != current => current = parent,
            _ => break,
        }
    }

    cache.insert(key, found);
    found
}

/// Computes a stratified evaluation order for derived predicates.
///
/// Fails with `DatalogError::Unstratifiable` if any cycle passes through negation.
fn stratify(clauses: &[Clause]) -> Result<Vec<HashSet<String>>, DatalogError> {
    let mut derived_preds: BTreeSet<String> = BTreeSet::new();
    for clause in clauses {
        derived_preds.insert(clause.head.predicate.clone());
    }

    let mut strata: BTreeMap<String, usize> = derived_preds
        .iter()
        .map(|p| (p.clone(), 0usize))
        .collect();
    let max_stratum = derived_preds.len();

    let mut changed = true;
    while changed {
        changed = false;
        for clause in clauses {
            let head = &clause.head.predicate;
            for lit in &clause.body {
                let (dep, is_neg) = match lit {
                    Literal::Pos(atom) => (&atom.predicate, false),
                    Literal::Neg(atom) => (&atom.predicate, true),
                    _ => continue,
                };
                if !derived_preds.contains(dep) {
                    continue;
                }
                let dep_stratum = strata[dep];
                let required = if is_neg { dep_stratum + 1 } else { dep_stratum };
                if required > max_stratum {
                    return Err(DatalogError::Unstratifiable {
                        predicate: head.clone(),
                    });
                }
                if strata[head] < required {
                    strata.insert(head.clone(), required);
                    changed = true;
                }
            }
        }
    }

    let mut grouped: BTreeMap<usize, HashSet<String>> = BTreeMap::new();
    for (pred, level) in strata {
        grouped.entry(level).or_default().insert(pred);
    }
    Ok(grouped.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_laws;
    use lawgiver_core::facts::{RawFact, RawValue};

    #[test]
    fn evaluates_transitive_reachability_and_negation() {
        let laws = parse_laws(
            r#"
@law golden/transitive-bypass
@severity error
@message "Transitive bypass of single owner"

reaches(A, B) :- call_edge(A, B).
reaches(A, C) :- call_edge(A, B), reaches(B, C).

violation(File, Line, Col, Caller) :-
    def(File, Line, Col, Caller),
    reaches(Caller, Target),
    protected(Target, Owner),
    File != Owner.
"#,
        )
        .expect("parse");

        let mut db = FactDatabase::new();
        db.insert_raw(&RawFact::new(
            "def",
            vec![
                RawValue::str("src/rogue.rs"),
                RawValue::int(12),
                RawValue::int(1),
                RawValue::str("rogue_entry"),
            ],
        ));
        db.insert_raw(&RawFact::new(
            "def",
            vec![
                RawValue::str("src/owner.rs"),
                RawValue::int(5),
                RawValue::int(1),
                RawValue::str("owner_entry"),
            ],
        ));
        db.insert_raw(&RawFact::new(
            "call_edge",
            vec![RawValue::str("rogue_entry"), RawValue::str("mid_helper")],
        ));
        db.insert_raw(&RawFact::new(
            "call_edge",
            vec![RawValue::str("mid_helper"), RawValue::str("write_config")],
        ));
        db.insert_raw(&RawFact::new(
            "call_edge",
            vec![RawValue::str("owner_entry"), RawValue::str("write_config")],
        ));
        db.insert_raw(&RawFact::new(
            "protected",
            vec![RawValue::str("write_config"), RawValue::str("src/owner.rs")],
        ));

        let violations = evaluate_law(&laws[0], &db).expect("eval");
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].file, "src/rogue.rs");
        assert_eq!(violations[0].line, 12);
        assert_eq!(violations[0].symbol, "rogue_entry");
    }

    #[test]
    fn evaluates_backward_reachability_on_large_graph() {
        let laws = parse_laws(
            r#"
@law soda/single-owner-pending-write
@severity error
@message "Pending state writes must stay inside the canonical pending owner."

reaches_pending(Caller, Target) :-
    call_edge(Caller, Target),
    matches(Target, "(^|::)(write_pending|save_pending)$").
reaches_pending(Caller, Target) :-
    reaches_pending(Mid, Target),
    call_edge(Caller, Mid).

violation(File, Line, Col, Name) :-
    reaches_pending(Name, _),
    def(File, Line, Col, Name),
    !contains(File, "pending").
"#,
        )
        .expect("parse");

        let mut db = FactDatabase::new();
        // Build 500 unrelated call edges plus a 10-hop chain into write_pending.
        for i in 0..500 {
            let caller = format!("fn_{i}");
            let callee = format!("fn_{}", (i + 1) % 500);
            db.insert_raw(&RawFact::new(
                "call_edge",
                vec![RawValue::str(&caller), RawValue::str(&callee)],
            ));
            db.insert_raw(&RawFact::new(
                "def",
                vec![
                    RawValue::str(format!("src/mod_{}.rs", i % 20)),
                    RawValue::int(i + 1),
                    RawValue::int(1),
                    RawValue::str(&caller),
                ],
            ));
        }
        for i in 0..9 {
            db.insert_raw(&RawFact::new(
                "call_edge",
                vec![
                    RawValue::str(format!("hop_{i}")),
                    RawValue::str(format!("hop_{}", i + 1)),
                ],
            ));
        }
        db.insert_raw(&RawFact::new(
            "call_edge",
            vec![RawValue::str("hop_9"), RawValue::str("write_pending")],
        ));
        db.insert_raw(&RawFact::new(
            "def",
            vec![
                RawValue::str("src/rogue.rs"),
                RawValue::int(42),
                RawValue::int(1),
                RawValue::str("hop_0"),
            ],
        ));
        db.insert_raw(&RawFact::new(
            "def",
            vec![
                RawValue::str("src/pending.rs"),
                RawValue::int(7),
                RawValue::int(1),
                RawValue::str("hop_9"),
            ],
        ));

        let violations = evaluate_law(&laws[0], &db).expect("eval");
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].file, "src/rogue.rs");
        assert_eq!(violations[0].symbol, "hop_0");
    }

    #[test]
    fn false_ground_filter_returns_empty_without_panicking() {
        let laws = parse_laws(
            r#"
@law core/false-ground
@severity error
violation(F, 1, 1, F) :- 1 == 2, file(F, _).
"#,
        )
        .expect("parse");
        let mut db = FactDatabase::new();
        db.insert_raw(&RawFact::new(
            "file",
            vec![RawValue::str("src/a.rs"), RawValue::str("rust")],
        ));
        let violations = evaluate_law(&laws[0], &db).expect("eval");
        assert!(violations.is_empty());
    }

    #[test]
    fn enforces_lang_directive_against_file_relation() {
        let laws = parse_laws(
            r#"
@law c/no-gets
@severity error
@lang c
violation(F, L, C, Callee) :- call(F, L, C, Callee, false), Callee == "gets".
"#,
        )
        .expect("parse");

        let mut db = FactDatabase::new();
        db.insert_raw(&RawFact::new(
            "file",
            vec![RawValue::str("src/a.c"), RawValue::str("c")],
        ));
        db.insert_raw(&RawFact::new(
            "file",
            vec![RawValue::str("include/shared.h"), RawValue::str("cpp")],
        ));
        db.insert_raw(&RawFact::new(
            "file",
            vec![RawValue::str("include/shared.h"), RawValue::str("c")],
        ));
        db.insert_raw(&RawFact::new(
            "file",
            vec![RawValue::str("src/b.cpp"), RawValue::str("cpp")],
        ));
        for f in ["src/a.c", "include/shared.h", "src/b.cpp"] {
            db.insert_raw(&RawFact::new(
                "call",
                vec![
                    RawValue::str(f),
                    RawValue::int(1),
                    RawValue::int(1),
                    RawValue::str("gets"),
                    RawValue::bool(false),
                ],
            ));
        }

        let violations = evaluate_law(&laws[0], &db).expect("eval");
        let mut files: Vec<&str> = violations.iter().map(|v| v.file.as_str()).collect();
        files.sort();
        assert_eq!(files, vec!["include/shared.h", "src/a.c"]);
    }

    #[test]
    fn rejects_unstratifiable_negative_cycle() {
        let laws = parse_laws(
            r#"
@law bad/cycle
a(X) :- file(X, _), !b(X).
b(X) :- file(X, _), !a(X).
violation(X, 1, 1, X) :- a(X).
"#,
        )
        .expect("parse");
        let db = FactDatabase::new();
        let err = evaluate_law(&laws[0], &db).expect_err("must fail stratification");
        assert!(matches!(err, DatalogError::Unstratifiable { .. }));
    }

    #[test]
    fn evaluates_ancestor_has_negation_caching_and_unsafe_markers() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "lawgiver-ancestor-test-{}-{}",
            std::process::id(),
            stamp
        ));
        let managed_sub = root.join("managed").join("crates").join("app");
        let plain_sub = root.join("plain").join("src");
        let marker_dir = root.join("managed").join(".lawgiver-test-marker");
        let marker_file = marker_dir.join("meta.json");
        std::fs::create_dir_all(&managed_sub).expect("mkdir managed");
        std::fs::create_dir_all(&plain_sub).expect("mkdir plain");
        std::fs::create_dir_all(&marker_dir).expect("mkdir marker");
        std::fs::write(&marker_file, "{}").expect("write marker");

        let pos_law = parse_laws(
            r#"
@law hooks/managed-only
@severity error
@message "Managed repo hit."
violation("<hook>", 1, 1, Dir) :-
    hook_target_dir(_, Dir),
    ancestor_has(Dir, ".lawgiver-test-marker/meta.json").
"#,
        )
        .expect("parse pos");

        let neg_law = parse_laws(
            r#"
@law hooks/plain-only
@severity error
@message "Plain repo hit."
violation("<hook>", 1, 1, Dir) :-
    hook_target_dir(_, Dir),
    !ancestor_has(Dir, ".lawgiver-test-marker/meta.json").
"#,
        )
        .expect("parse neg");

        let unsafe_law = parse_laws(
            r#"
@law hooks/unsafe-marker
@severity error
@message "Unsafe marker must never match."
violation("<hook>", 1, 1, Dir) :-
    hook_target_dir(_, Dir),
    ancestor_has(Dir, "../.lawgiver-test-marker/meta.json").
"#,
        )
        .expect("parse unsafe");

        let managed_s = managed_sub.to_string_lossy().replace('\\', "/");
        let plain_s = plain_sub.to_string_lossy().replace('\\', "/");

        let mut db = FactDatabase::new();
        db.insert_raw(&RawFact::new(
            "hook_target_dir",
            vec![RawValue::str("powershell"), RawValue::str(&managed_s)],
        ));
        db.insert_raw(&RawFact::new(
            "hook_target_dir",
            vec![RawValue::str("powershell"), RawValue::str(&plain_s)],
        ));

        let mut cache = EvalCache::new();
        let pos_hits = evaluate_law_with_cache(&pos_law[0], &db, &mut cache).expect("eval pos");
        assert_eq!(pos_hits.len(), 1);
        assert_eq!(pos_hits[0].symbol, managed_s);

        let neg_hits = evaluate_law_with_cache(&neg_law[0], &db, &mut cache).expect("eval neg");
        assert_eq!(neg_hits.len(), 1);
        assert_eq!(neg_hits[0].symbol, plain_s);

        let unsafe_hits =
            evaluate_law_with_cache(&unsafe_law[0], &db, &mut cache).expect("eval unsafe");
        assert!(unsafe_hits.is_empty());

        // Removing the marker on disk proves EvalCache serves the cached result without re-stating.
        std::fs::remove_file(&marker_file).expect("remove marker");
        let cached_hits =
            evaluate_law_with_cache(&pos_law[0], &db, &mut cache).expect("eval cached");
        assert_eq!(cached_hits.len(), 1);

        // Fresh uncached evaluation sees the removal.
        let fresh_hits = evaluate_law(&pos_law[0], &db).expect("eval fresh");
        assert!(fresh_hits.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn evaluates_glob_match_with_wildcards_braces_and_negation() {
        assert!(glob_matches("src/a/b/foo.tsx", "**/*.{ts,tsx}"));
        assert!(glob_matches("foo.ts", "**/*.{ts,tsx}"));
        assert!(!glob_matches("src/foo.rs", "**/*.{ts,tsx}"));
        assert!(glob_matches("src/v2/api.rs", "src/v[0-9]/*.rs"));
        assert!(!glob_matches("src/v2/sub/api.rs", "src/v[0-9]/*.rs"));
        assert!(glob_matches("docs\\guide.md", "docs/*.md"));

        let law = parse_laws(
            r#"
@law test/dead-glob
@severity warning
has_match(Pat) :- md_frontmatter(_, _, "globs", Pat), repo_file(F), glob_match(F, Pat).
violation(File, Line, 1, Pat) :-
    md_frontmatter(File, Line, "globs", Pat),
    !has_match(Pat).
"#,
        )
        .expect("parse");

        let mut db = FactDatabase::new();
        db.insert_raw(&RawFact::new("repo_file", vec![RawValue::str("src/app.ts")]));
        db.insert_raw(&RawFact::new(
            "md_frontmatter",
            vec![
                RawValue::str("AGENTS.md"),
                RawValue::int(2),
                RawValue::str("globs"),
                RawValue::str("**/*.{ts,tsx}"),
            ],
        ));
        db.insert_raw(&RawFact::new(
            "md_frontmatter",
            vec![
                RawValue::str("AGENTS.md"),
                RawValue::int(3),
                RawValue::str("globs"),
                RawValue::str("legacy/**/*.py"),
            ],
        ));

        let hits = evaluate_law(&law[0], &db).expect("eval");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].line, 3);
        assert_eq!(hits[0].symbol, "legacy/**/*.py");
    }
}
