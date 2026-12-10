use std::collections::{BTreeMap, BTreeSet};

use crate::facts::{
    FactDatabase, FactValue, REL_FILE, REL_IMPORT, REL_IMPORT_CYCLE, REL_REPO_FILE, REL_SCC,
};

/// Computes Tarjan strongly connected components over directed `import(File, Target)`
/// facts and populates `scc(Node, ComponentId)` and `import_cycle(Node, Peer)` facts.
/// Relative import specifiers (such as `./b`, `../shared/util`, or local headers) are
/// resolved against known repository files when present so cross-file cycles connect.
pub fn compute_import_sccs(db: &mut FactDatabase) {
    let mut known_files: BTreeSet<String> = BTreeSet::new();
    for rel in [REL_FILE, REL_REPO_FILE] {
        if let Some(tuples) = db.relation(rel) {
            for tuple in tuples {
                if let Some(FactValue::Sym(id)) = tuple.first() {
                    known_files.insert(db.interner.resolve(*id).to_string());
                }
            }
        }
    }

    let raw_edges: Vec<(FactValue, FactValue, Option<String>)> = db
        .relation(REL_IMPORT)
        .map(|imports| {
            imports
                .iter()
                .filter(|t| t.len() >= 2)
                .map(|t| {
                    let from = t[0];
                    let to = t[1];
                    let resolved = match (from, to) {
                        (FactValue::Sym(from_id), FactValue::Sym(to_id)) => {
                            let from_s = db.interner.resolve(from_id);
                            let to_s = db.interner.resolve(to_id);
                            resolve_import_target(from_s, to_s, &known_files)
                        }
                        _ => None,
                    };
                    (from, to, resolved)
                })
                .collect()
        })
        .unwrap_or_default();

    let mut adj: BTreeMap<FactValue, BTreeSet<FactValue>> = BTreeMap::new();
    let mut nodes: BTreeSet<FactValue> = BTreeSet::new();

    for (from, to, resolved) in raw_edges {
        let target = match resolved {
            Some(path) => FactValue::Sym(db.interner.intern(&path)),
            None => to,
        };
        nodes.insert(from);
        nodes.insert(target);
        adj.entry(from).or_default().insert(target);
    }

    let mut state = TarjanState {
        index: 0,
        indices: BTreeMap::new(),
        lowlink: BTreeMap::new(),
        stack: Vec::new(),
        on_stack: BTreeSet::new(),
        sccs: Vec::new(),
    };

    for node in &nodes {
        if !state.indices.contains_key(node) {
            strongconnect(*node, &adj, &mut state);
        }
    }

    let mut scc_facts = Vec::new();
    let mut cycle_facts = Vec::new();

    for (comp_id, component) in state.sccs.iter().enumerate() {
        for &node in component {
            scc_facts.push(vec![node, FactValue::Int(comp_id as i64)]);
        }
        if component.len() > 1 {
            for &a in component {
                if let Some(targets) = adj.get(&a) {
                    for &b in component {
                        if a != b && targets.contains(&b) {
                            cycle_facts.push(vec![a, b]);
                        }
                    }
                }
            }
        } else if let Some(&single) = component.first() {
            if adj
                .get(&single)
                .is_some_and(|targets| targets.contains(&single))
            {
                cycle_facts.push(vec![single, single]);
            }
        }
    }

    for tuple in scc_facts {
        db.insert_tuple(REL_SCC, tuple);
    }
    for tuple in cycle_facts {
        db.insert_tuple(REL_IMPORT_CYCLE, tuple);
    }
}

struct TarjanState {
    index: usize,
    indices: BTreeMap<FactValue, usize>,
    lowlink: BTreeMap<FactValue, usize>,
    stack: Vec<FactValue>,
    on_stack: BTreeSet<FactValue>,
    sccs: Vec<Vec<FactValue>>,
}

fn strongconnect(
    v: FactValue,
    adj: &BTreeMap<FactValue, BTreeSet<FactValue>>,
    state: &mut TarjanState,
) {
    state.indices.insert(v, state.index);
    state.lowlink.insert(v, state.index);
    state.index += 1;
    state.stack.push(v);
    state.on_stack.insert(v);

    if let Some(neighbors) = adj.get(&v) {
        for &w in neighbors {
            if !state.indices.contains_key(&w) {
                strongconnect(w, adj, state);
                let low_w = state.lowlink[&w];
                let low_v = state.lowlink[&v];
                state.lowlink.insert(v, low_v.min(low_w));
            } else if state.on_stack.contains(&w) {
                let idx_w = state.indices[&w];
                let low_v = state.lowlink[&v];
                state.lowlink.insert(v, low_v.min(idx_w));
            }
        }
    }

    if state.lowlink[&v] == state.indices[&v] {
        let mut component = Vec::new();
        while let Some(w) = state.stack.pop() {
            state.on_stack.remove(&w);
            component.push(w);
            if w == v {
                break;
            }
        }
        state.sccs.push(component);
    }
}

fn resolve_import_target(
    from_file: &str,
    spec: &str,
    known_files: &BTreeSet<String>,
) -> Option<String> {
    if known_files.is_empty() || known_files.contains(spec) {
        return None;
    }
    let clean_spec = spec
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '<' || c == '>');
    if clean_spec.is_empty() {
        return None;
    }

    let base_dir = from_file.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
    let candidate = if clean_spec.starts_with("./") || clean_spec.starts_with("../") {
        normalize_rel_join(base_dir, clean_spec)
    } else if !base_dir.is_empty() {
        let sibling = normalize_rel_join(base_dir, clean_spec);
        if let Some(hit) = match_known_file(&sibling, known_files) {
            return Some(hit);
        }
        clean_spec.to_string()
    } else {
        clean_spec.to_string()
    };

    match_known_file(&candidate, known_files)
}

fn normalize_rel_join(base_dir: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').filter(|s| !s.is_empty()).collect()
    };
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn match_known_file(candidate: &str, known_files: &BTreeSet<String>) -> Option<String> {
    if known_files.contains(candidate) {
        return Some(candidate.to_string());
    }
    const EXTS: &[&str] = &[
        ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".rs", ".c", ".h", ".cpp",
        ".hpp", ".hxx", ".cxx", ".cs", ".scala",
    ];
    for ext in EXTS {
        let with_ext = format!("{candidate}{ext}");
        if known_files.contains(&with_ext) {
            return Some(with_ext);
        }
    }
    const INDEXES: &[&str] = &[
        "/index.ts",
        "/index.tsx",
        "/index.js",
        "/index.jsx",
        "/mod.rs",
    ];
    for idx in INDEXES {
        let with_idx = format!("{candidate}{idx}");
        if known_files.contains(&with_idx) {
            return Some(with_idx);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::{RawFact, RawValue};

    #[test]
    fn detects_import_cycles_deterministically() {
        let mut db = FactDatabase::new();
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![RawValue::str("a.rs"), RawValue::str("b.rs")],
        ));
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![RawValue::str("b.rs"), RawValue::str("a.rs")],
        ));
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![RawValue::str("c.rs"), RawValue::str("a.rs")],
        ));

        compute_import_sccs(&mut db);

        let cycles = db.relation(REL_IMPORT_CYCLE).expect("cycle facts");
        assert_eq!(cycles.len(), 2);
    }

    #[test]
    fn resolves_relative_ts_and_header_import_cycles() {
        let mut db = FactDatabase::new();
        for f in ["src/a.ts", "src/b.ts"] {
            db.insert_raw(&RawFact::new(REL_REPO_FILE, vec![RawValue::str(f)]));
        }
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![RawValue::str("src/a.ts"), RawValue::str("./b")],
        ));
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![RawValue::str("src/b.ts"), RawValue::str("./a")],
        ));

        compute_import_sccs(&mut db);

        let cycles = db.relation(REL_IMPORT_CYCLE).expect("cycle facts");
        assert_eq!(cycles.len(), 2);
    }
}
