use std::collections::{BTreeMap, BTreeSet};

use crate::facts::{
    FactDatabase, FactValue, REL_DIR_ENTRY_COUNT, REL_FILE, REL_IMPORT, REL_IMPORT_CYCLE,
    REL_IMPORT_CYCLE_REPRESENTATIVE, REL_IMPORT_RESOLUTION, REL_IMPORT_RESOLVED, REL_IMPORT_TYPE,
    REL_REPO_FILE, REL_SCC,
};

/// A workspace path-alias rule (for example from `tsconfig.json` `compilerOptions.paths`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathAliasRule {
    pub pattern: String,
    pub targets: Vec<String>,
}

/// Computes Tarjan strongly connected components over directed `import(File, Target)`
/// facts and populates `import_resolved(FromFile, TargetFile)`, `scc(Node, ComponentId)`,
/// and `import_cycle(Node, Peer)` facts.
/// Relative import specifiers (such as `./b`, `../shared/util`, or local headers) are
/// resolved against known repository files when present so cross-file cycles connect.
pub fn compute_import_sccs(db: &mut FactDatabase) {
    compute_import_sccs_with_aliases(db, &[]);
}

/// Like [`compute_import_sccs`], additionally resolving path-alias rules (such as `@/*` -> `./src/*`).
pub fn compute_import_sccs_with_aliases(db: &mut FactDatabase, aliases: &[PathAliasRule]) {
    compute_import_graph(db, aliases, |rel| rel != REL_IMPORT_CYCLE_REPRESENTATIVE);
}

/// Resolve edges for requested graph relations. Resolution alone does not require Tarjan.
pub fn compute_import_graph(
    db: &mut FactDatabase,
    aliases: &[PathAliasRule],
    needs: impl Fn(&str) -> bool,
) {
    let resolved = needs(REL_IMPORT_RESOLVED);
    let resolution = needs(REL_IMPORT_RESOLUTION);
    let cycles = needs(REL_IMPORT_CYCLE);
    let representatives = needs(REL_IMPORT_CYCLE_REPRESENTATIVE);
    let components = needs(REL_SCC);
    let need_scc = cycles || representatives || components;
    if !resolved && !resolution && !need_scc {
        return;
    }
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

    let sorted_aliases = sort_alias_rules(aliases);

    let raw_edges: Vec<_> = db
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
                            resolve_import_target(
                                from_s,
                                to_s,
                                &known_files,
                                &sorted_aliases,
                                resolution,
                            )
                        }
                        _ => Err(ImportMiss::Unknown),
                    };
                    (from, to, resolved)
                })
                .collect()
        })
        .unwrap_or_default();

    if resolution {
        let mut rows = Vec::with_capacity(raw_edges.len());
        for (from, spec, path) in &raw_edges {
            let (status, target) = match path {
                Ok(path) if is_declaration(path) => ("declaration_only", path.as_str()),
                Ok(path) => ("resolved", path.as_str()),
                Err(ImportMiss::Declaration(path)) => ("declaration_only", path.as_str()),
                Err(ImportMiss::Relative) => ("unresolved_relative", ""),
                Err(ImportMiss::Alias) => ("unresolved_alias", ""),
                Err(ImportMiss::External) => ("external", ""),
                Err(ImportMiss::Unknown) => ("unknown", ""),
            };
            rows.push(vec![
                *from,
                *spec,
                FactValue::Sym(db.interner.intern(status)),
                FactValue::Sym(db.interner.intern(target)),
            ]);
        }
        db.insert_tuples_bulk(REL_IMPORT_RESOLUTION, rows);
    }
    if !need_scc {
        if !resolved {
            return;
        }
        let rows = raw_edges
            .into_iter()
            .filter_map(|(from, _, target)| {
                target
                    .ok()
                    .map(|path| vec![from, FactValue::Sym(db.interner.intern(&path))])
            })
            .collect();
        db.insert_tuples_bulk(REL_IMPORT_RESOLVED, rows);
        return;
    }

    let type_only_edges: BTreeSet<(FactValue, FactValue)> = db
        .relation(REL_IMPORT_TYPE)
        .map(|tuples| {
            tuples
                .iter()
                .filter(|t| t.len() >= 2)
                .map(|t| (t[0], t[1]))
                .collect()
        })
        .unwrap_or_default();

    let mut adj: BTreeMap<FactValue, BTreeSet<FactValue>> = BTreeMap::new();
    let mut resolved_facts: Vec<Vec<FactValue>> = Vec::new();

    for (from, to, path) in raw_edges {
        let is_type_only = type_only_edges.contains(&(from, to));
        let (target, resolved_path) = match path {
            Ok(path) => {
                let target_sym = FactValue::Sym(db.interner.intern(&path));
                if resolved {
                    resolved_facts.push(vec![from, target_sym]);
                }
                (target_sym, Some(path))
            }
            Err(_) => {
                // A package or unresolved alias can spell a real file. Do not restore that edge by name.
                if let FactValue::Sym(id) = to {
                    if known_files.contains(db.interner.resolve(id)) {
                        continue;
                    }
                }
                (to, None)
            }
        };
        let is_rust_parent_child = match (from, resolved_path.as_deref()) {
            (FactValue::Sym(from_id), Some(to_path)) => {
                is_rust_module_ancestor_edge(db.interner.resolve(from_id), to_path)
            }
            _ => false,
        };
        if !is_type_only && !is_rust_parent_child {
            adj.entry(from).or_default().insert(target);
        }
    }

    let mut scc_facts = Vec::new();
    let mut cycle_facts = Vec::new();
    let mut representative_facts = Vec::new();

    for (comp_id, mut component) in strongly_connected_components(&adj).into_iter().enumerate() {
        if components {
            for &node in &component {
                scc_facts.push(vec![node, FactValue::Int(comp_id as i64)]);
            }
        }
        if !cycles && !representatives {
            continue;
        }
        let mut minimum = None;
        for (from, to) in component_edges(&adj, &mut component) {
            if cycles {
                cycle_facts.push(vec![from, to]);
            }
            if representatives {
                // Intern IDs depend on file traversal order. Compare actual paths.
                if let (Some(a), Some(b)) = (from.as_str(&db.interner), to.as_str(&db.interner)) {
                    let candidate = (a, b, from, to);
                    minimum = Some(minimum.map_or(candidate, |prev| candidate.min(prev)));
                }
            }
        }
        if let Some((_, _, from, to)) = minimum {
            representative_facts.push(vec![from, to]);
        }
    }

    if resolved {
        db.insert_tuples_bulk(REL_IMPORT_RESOLVED, resolved_facts);
    }
    if components {
        db.insert_tuples_bulk(REL_SCC, scc_facts);
    }
    if cycles {
        db.insert_tuples_bulk(REL_IMPORT_CYCLE, cycle_facts);
    }
    if representatives {
        db.insert_tuples_bulk(REL_IMPORT_CYCLE_REPRESENTATIVE, representative_facts);
    }
}

/// Returns true when `a` and `b` are Rust files in an enclosing parent-module / descendant-module
/// relationship (`mod.rs`, `lib.rs`, or `main.rs` and a file under its directory). Rust submodules
/// commonly import shared parent types via `super::` while the parent facade re-exports or calls
/// children via `self::`; that parent-child facade is not a peer module cycle.
fn is_rust_module_ancestor_edge(a: &str, b: &str) -> bool {
    if !a.ends_with(".rs") || !b.ends_with(".rs") || a == b {
        return false;
    }
    rust_root_dir(a).is_some_and(|dir| is_strict_descendant(b, dir))
        || rust_root_dir(b).is_some_and(|dir| is_strict_descendant(a, dir))
}

fn rust_root_dir(path: &str) -> Option<&str> {
    let normalized = path.trim_start_matches("./");
    let (dir, file) = match normalized.rsplit_once('/') {
        Some((dir, file)) => (dir, file),
        None => ("", normalized),
    };
    matches!(file, "mod.rs" | "lib.rs" | "main.rs").then_some(dir)
}

fn is_strict_descendant(path: &str, dir: &str) -> bool {
    let normalized = path.trim_start_matches("./");
    if dir.is_empty() {
        return true;
    }
    normalized
        .strip_prefix(dir)
        .is_some_and(|rest| rest.starts_with('/'))
}

#[derive(Default)]
struct DirMembers {
    files: BTreeSet<String>,
    subdirs: BTreeSet<String>,
}

/// Computes neutral `dir_entry_count(Dir, Lang, DirectFiles, DirectSubdirs, TotalEntries)` facts
/// from `(rel_path, lang)` workspace file pairs in linear time over path depth.
pub fn compute_dir_entry_counts(db: &mut FactDatabase, files: &[(&str, &str)]) {
    let mut dirs: BTreeMap<(String, &str), DirMembers> = BTreeMap::new();

    for &(rel_path, lang) in files {
        let normalized = rel_path.trim_start_matches("./");
        if normalized.is_empty() {
            continue;
        }
        let segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
        if segments.is_empty() {
            continue;
        }
        let file_name = segments[segments.len() - 1];
        let parent_dir = if segments.len() == 1 {
            ".".to_owned()
        } else {
            segments[..segments.len() - 1].join("/")
        };
        dirs.entry((parent_dir, lang))
            .or_default()
            .files
            .insert(file_name.to_owned());

        // Propagate non-empty immediate subdirectory membership up every ancestor directory.
        for depth in 0..segments.len().saturating_sub(1) {
            let ancestor = if depth == 0 {
                ".".to_owned()
            } else {
                segments[..depth].join("/")
            };
            let child_dir = segments[depth];
            dirs.entry((ancestor, lang))
                .or_default()
                .subdirs
                .insert(child_dir.to_owned());
        }
    }

    let tuples: Vec<Vec<FactValue>> = dirs
        .into_iter()
        .map(|((dir, lang), members)| {
            let df = members.files.len() as i64;
            let ds = members.subdirs.len() as i64;
            let dir_sym = FactValue::Sym(db.interner.intern(&dir));
            let lang_sym = FactValue::Sym(db.interner.intern(lang));
            vec![
                dir_sym,
                lang_sym,
                FactValue::Int(df),
                FactValue::Int(ds),
                FactValue::Int(df + ds),
            ]
        })
        .collect();

    for tuple in tuples {
        db.insert_tuple(REL_DIR_ENTRY_COUNT, tuple);
    }
}

/// Components of the supplied direct edges, including sink-only nodes.
pub fn strongly_connected_components(
    adj: &BTreeMap<FactValue, BTreeSet<FactValue>>,
) -> Vec<Vec<FactValue>> {
    let mut nodes = BTreeSet::new();
    for (&from, targets) in adj {
        nodes.insert(from);
        nodes.extend(targets);
    }
    let mut state = TarjanState::default();
    // Policy-selected paths can be deeper than the evaluator thread's stack.
    let neighbors = |node| adj.get(&node).into_iter().flatten().copied();
    let mut frames = Vec::new();
    for root in nodes {
        if state.indices.contains_key(&root) {
            continue;
        }
        state.enter(root);
        frames.push((root, neighbors(root)));
        while let Some((v, remaining)) = frames.last_mut() {
            let v = *v;
            if let Some(w) = remaining.next() {
                if !state.indices.contains_key(&w) {
                    state.enter(w);
                    frames.push((w, neighbors(w)));
                } else if state.on_stack.contains(&w) {
                    state
                        .lowlink
                        .insert(v, state.lowlink[&v].min(state.indices[&w]));
                }
                continue;
            }
            frames.pop();
            if let Some(&(parent, _)) = frames.last() {
                state
                    .lowlink
                    .insert(parent, state.lowlink[&parent].min(state.lowlink[&v]));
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
    }
    state.sccs
}

/// Each direct edge inside an SCC has a return path, including a self-loop.
pub fn component_edges<'a>(
    adj: &'a BTreeMap<FactValue, BTreeSet<FactValue>>,
    component: &'a mut [FactValue],
) -> impl Iterator<Item = (FactValue, FactValue)> + 'a {
    component.sort_unstable();
    let nodes: &[FactValue] = component;
    nodes.iter().flat_map(move |&from| {
        adj.get(&from)
            .into_iter()
            .flatten()
            .filter(move |to| nodes.binary_search(to).is_ok())
            .map(move |&to| (from, to))
    })
}

#[derive(Default)]
struct TarjanState {
    indices: BTreeMap<FactValue, usize>,
    lowlink: BTreeMap<FactValue, usize>,
    stack: Vec<FactValue>,
    on_stack: BTreeSet<FactValue>,
    sccs: Vec<Vec<FactValue>>,
}

impl TarjanState {
    fn enter(&mut self, v: FactValue) {
        let index = self.indices.len();
        self.indices.insert(v, index);
        self.lowlink.insert(v, index);
        self.stack.push(v);
        self.on_stack.insert(v);
    }
}

fn sort_alias_rules(aliases: &[PathAliasRule]) -> Vec<&PathAliasRule> {
    let mut rules: Vec<&PathAliasRule> = aliases.iter().collect();
    // Exact keys sort first. TypeScript breaks equal prefix lengths by declaration order.
    rules.sort_by_key(|rule| rule.pattern.find('*').map(std::cmp::Reverse));
    rules
}

fn select_alias<'a, 's>(
    spec: &'s str,
    aliases: &[&'a PathAliasRule],
) -> Option<(&'a PathAliasRule, Option<&'s str>)> {
    for rule in aliases {
        if let Some((prefix, suffix)) = rule.pattern.split_once('*') {
            if suffix.contains('*') {
                continue;
            }
            if let Some(capture) = spec
                .strip_prefix(prefix)
                .and_then(|s| s.strip_suffix(suffix))
            {
                return Some((rule, Some(capture)));
            }
        } else if spec == rule.pattern {
            return Some((rule, None));
        }
    }
    None
}

enum ImportMiss {
    Declaration(String),
    Relative,
    Alias,
    External,
    Unknown,
}

fn resolve_import_target(
    from_file: &str,
    spec: &str,
    known_files: &BTreeSet<String>,
    aliases: &[&PathAliasRule],
    report_declarations: bool,
) -> Result<String, ImportMiss> {
    if known_files.is_empty() {
        return Err(ImportMiss::Unknown);
    }
    let clean_spec = spec
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '<' || c == '>');
    if clean_spec.is_empty() {
        return Err(ImportMiss::Unknown);
    }
    let ext = from_file.rsplit_once('.').map(|(_, ext)| ext);
    let ts = matches!(ext, Some("ts" | "tsx" | "mts" | "cts"));
    let js_ts = ts || matches!(ext, Some("js" | "jsx" | "mjs" | "cjs"));
    let lookup = if js_ts {
        FileLookup::Js
    } else {
        FileLookup::Other
    };
    if !js_ts && known_files.contains(clean_spec) {
        return Ok(clean_spec.to_string());
    }

    // A declaration is evidence for type sites, never a new runtime edge. Keep
    // searching later alias targets for the same implementation as before.
    let mut declaration = None;
    let mut probe = |path: &str, mode, directory| {
        let hit = if directory {
            match_js_ts_index(path, known_files)
        } else {
            match_known_file(path, known_files, mode)
        };
        if hit.is_none() && report_declarations && js_ts && declaration.is_none() {
            declaration = match_declaration(path, directory, known_files);
        }
        hit
    };
    let base_dir = from_file.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
    if clean_spec.starts_with("./")
        || clean_spec.starts_with("../")
        || (js_ts && matches!(clean_spec, "." | ".."))
    {
        let candidate = normalize_rel_join(base_dir, clean_spec).ok_or(ImportMiss::Relative)?;
        // Normalization makes "./panel/" and "./panel" identical, but only the latter can name a file.
        let directory = js_ts && matches!(clean_spec.rsplit('/').next(), Some("" | "." | ".."));
        let relative = if ts { FileLookup::TsRelative } else { lookup };
        return probe(&candidate, relative, directory)
            .ok_or_else(|| declaration.map_or(ImportMiss::Relative, ImportMiss::Declaration));
    }

    if let Some((rule, wildcard)) = select_alias(clean_spec, aliases) {
        // Missing files permit fallback within this key, never to another key.
        let hit = rule.targets.iter().find_map(|target| {
            let expanded = match (wildcard, target.split_once('*')) {
                (Some(capture), Some((pre, post))) => Some(format!("{pre}{capture}{post}")),
                _ => None,
            };
            let target = expanded.as_deref().unwrap_or(target);
            let path = normalize_rel_join("", target)?;
            // Unlike relative imports, an expanded alias ending in "/." still tries files first.
            probe(&path, lookup, js_ts && target.ends_with('/'))
        });
        if let Some(path) = hit {
            return Ok(path);
        }
        if let Some(path) = declaration {
            return Err(ImportMiss::Declaration(path));
        }
        // A baseUrl lookup uses a catch-all. A miss does not establish a local alias.
        if js_ts && rule.pattern != "*" {
            return Err(ImportMiss::Alias);
        }
    }

    // In JS/TS, bare specifiers (e.g. `import ... from "sonner"`) refer to external
    // packages unless matched by an explicit tsconfig path alias or baseUrl above.
    // Only non-JS/TS languages (such as C/C++ `#include "foo.h"`) resolve bare names
    // relative to the importing file's directory.
    if js_ts {
        return Err(
            if clean_spec.starts_with(['/', '#', '\\'])
                || (clean_spec.contains(':') && !clean_spec.starts_with("node:"))
            {
                ImportMiss::Unknown
            } else {
                ImportMiss::External
            },
        );
    }

    if is_rust_path(from_file) {
        return resolve_rust_import_target(from_file, clean_spec, known_files)
            .ok_or(ImportMiss::Unknown);
    }

    if !base_dir.is_empty() {
        let sibling = normalize_rel_join(base_dir, clean_spec).ok_or(ImportMiss::Unknown)?;
        if let Some(hit) = match_known_file(&sibling, known_files, lookup) {
            return Ok(hit);
        }
    }

    match_known_file(clean_spec, known_files, lookup).ok_or(ImportMiss::Unknown)
}

fn is_declaration(path: &str) -> bool {
    path.ends_with(".d.ts") || path.ends_with(".d.mts") || path.ends_with(".d.cts")
}

fn match_declaration(path: &str, directory: bool, files: &BTreeSet<String>) -> Option<String> {
    if !directory {
        let declaration = match path.rsplit_once('.') {
            Some((stem, "js" | "jsx" | "ts" | "tsx")) => format!("{stem}.d.ts"),
            Some((stem, "mjs" | "mts")) => format!("{stem}.d.mts"),
            Some((stem, "cjs" | "cts")) => format!("{stem}.d.cts"),
            _ => format!("{path}.d.ts"),
        };
        if files.contains(&declaration) {
            return Some(declaration);
        }
    }
    let separator = if path.is_empty() { "" } else { "/" };
    let index = format!("{path}{separator}index.d.ts");
    files.contains(&index).then_some(index)
}

fn is_rust_path(path: &str) -> bool {
    path.ends_with(".rs")
}

/// Resolves intra-crate Rust `use` paths (`crate::...`, `super::...`, `self::...`, and
/// crate-root relative module paths from `lib.rs` / `main.rs`) to known `.rs` module files.
/// Walks prefixes from longest to shortest so symbol imports (e.g. `crate::ops::stream::Foo`)
/// resolve cleanly to `src/ops/stream.rs` or `src/ops/stream/mod.rs`.
fn resolve_rust_import_target(
    from_file: &str,
    spec: &str,
    known_files: &BTreeSet<String>,
) -> Option<String> {
    let raw_segs: Vec<&str> = spec.split("::").filter(|s| !s.is_empty()).collect();
    if raw_segs.is_empty() {
        return None;
    }

    let (crate_root, rel_in_crate) = split_rust_crate_root(from_file);
    let is_crate_root_file = rel_in_crate == "lib.rs" || rel_in_crate == "main.rs";
    let mod_path: Vec<&str> = if is_crate_root_file {
        Vec::new()
    } else if let Some(dir) = rel_in_crate.strip_suffix("/mod.rs") {
        dir.split('/').filter(|s| !s.is_empty()).collect()
    } else {
        rel_in_crate
            .strip_suffix(".rs")
            .unwrap_or(rel_in_crate)
            .split('/')
            .filter(|s| !s.is_empty())
            .collect()
    };

    let mut base: Vec<&str>;
    let mut idx = 0usize;
    match raw_segs[0] {
        "crate" => {
            base = Vec::new();
            idx = 1;
        }
        "self" => {
            base = mod_path;
            idx = 1;
        }
        "super" => {
            base = mod_path;
            while idx < raw_segs.len() && raw_segs[idx] == "super" {
                base.pop()?;
                idx += 1;
            }
        }
        first if is_crate_root_file && !matches!(first, "std" | "core" | "alloc") => {
            base = Vec::new();
        }
        _ => return None,
    }

    for &seg in &raw_segs[idx..] {
        if seg == "*" || seg == "self" {
            break;
        }
        base.push(seg);
    }

    for len in (1..=base.len()).rev() {
        let mod_rel = base[..len].join("/");
        let prefix = if crate_root.is_empty() {
            mod_rel
        } else {
            format!("{crate_root}/{mod_rel}")
        };
        let file_cand = format!("{prefix}.rs");
        if known_files.contains(&file_cand) {
            return (file_cand != from_file).then_some(file_cand);
        }
        let mod_cand = format!("{prefix}/mod.rs");
        if known_files.contains(&mod_cand) {
            return (mod_cand != from_file).then_some(mod_cand);
        }
    }

    None
}

fn split_rust_crate_root(path: &str) -> (&str, &str) {
    if let Some(pos) = path.rfind("/src/") {
        let root = &path[..pos + 4];
        let rel = &path[pos + 5..];
        return (root, rel);
    }
    if let Some(rel) = path.strip_prefix("src/") {
        return ("src", rel);
    }
    ("", path)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileLookup {
    TsRelative,
    Js,
    Other,
}

fn normalize_rel_join(base_dir: &str, rel: &str) -> Option<String> {
    let mut parts: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').filter(|s| !s.is_empty()).collect()
    };
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

fn match_known_file(
    candidate: &str,
    known_files: &BTreeSet<String>,
    lookup: FileLookup,
) -> Option<String> {
    let source_first = lookup == FileLookup::TsRelative;
    if !source_first && known_files.contains(candidate) {
        return Some(candidate.to_string());
    }
    // Relative TypeScript imports can name the JS output even when both files exist.
    let (stem, ext) = candidate.rsplit_once('.').unwrap_or((candidate, ""));
    let (sources, alternate): (&[&str], Option<&str>) = match ext {
        "js" => (&["ts", "tsx"], Some("jsx")),
        "jsx" => (&["tsx", "ts"], Some("js")),
        "mjs" => (&["mts"], None),
        "cjs" => (&["cts"], None),
        _ => (&[], None),
    };
    for source in sources {
        let mapped = format!("{stem}.{source}");
        if known_files.contains(&mapped) {
            return Some(mapped);
        }
    }
    if source_first {
        if known_files.contains(candidate) {
            return Some(candidate.to_string());
        }
        if let Some(ext) = alternate {
            let path = format!("{stem}.{ext}");
            if known_files.contains(&path) {
                return Some(path);
            }
        }
    }
    let js_ts = lookup != FileLookup::Other;
    // TypeScript requires an explicit extension for ESM and CommonJS variants.
    // Guessing one here can hide the next target in a paths mapping.
    let suffixes: &[&str] = if js_ts {
        &[".ts", ".tsx", ".js", ".jsx"]
    } else {
        &[
            ".ts",
            ".tsx",
            ".mts",
            ".cts",
            ".js",
            ".jsx",
            ".mjs",
            ".cjs",
            ".rs",
            ".c",
            ".h",
            ".cpp",
            ".hpp",
            ".hxx",
            ".cxx",
            ".cs",
            ".scala",
            "/index.ts",
            "/index.tsx",
            "/index.js",
            "/index.jsx",
            "/mod.rs",
        ]
    };
    for suffix in suffixes {
        let path = format!("{candidate}{suffix}");
        if known_files.contains(&path) {
            return Some(path);
        }
    }
    if js_ts && !candidate.is_empty() {
        return match_js_ts_index(candidate, known_files);
    }
    None
}

fn match_js_ts_index(dir: &str, known_files: &BTreeSet<String>) -> Option<String> {
    let separator = if dir.is_empty() { "" } else { "/" };
    ["index.ts", "index.tsx", "index.js", "index.jsx"]
        .into_iter()
        .map(|name| format!("{dir}{separator}{name}"))
        .find(|path| known_files.contains(path))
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
        assert!(db.relation(REL_IMPORT_CYCLE_REPRESENTATIVE).is_none());
    }

    #[test]
    fn cycle_representatives_are_actual_minimum_edges_independent_of_intern_order() {
        let mut edges = [
            ("z.ts", "./a"),
            ("a.ts", "./z"),
            ("a.ts", "./c"),
            ("c.ts", "./b"),
            ("b.ts", "./a"),
            ("a.ts", "./aa"),
            ("solo.ts", "./solo"),
        ];
        for only in [true, false] {
            let mut db = FactDatabase::new();
            for (file, spec) in edges {
                db.insert_raw(&RawFact::new(REL_REPO_FILE, vec![RawValue::str(file)]));
                db.insert_raw(&RawFact::new(
                    REL_IMPORT,
                    vec![RawValue::str(file), RawValue::str(spec)],
                ));
            }
            db.insert_raw(&RawFact::new(REL_REPO_FILE, vec![RawValue::str("aa.ts")]));
            compute_import_graph(&mut db, &[], |r| {
                !only || r == "import_cycle_representative"
            });
            let pairs = db
                .relation("import_cycle_representative")
                .into_iter()
                .flatten()
                .map(|row| {
                    (
                        row[0].as_str(&db.interner).unwrap(),
                        row[1].as_str(&db.interner).unwrap(),
                    )
                })
                .collect::<BTreeSet<_>>();
            assert_eq!(
                pairs,
                BTreeSet::from([("a.ts", "c.ts"), ("solo.ts", "solo.ts")])
            );
            assert_eq!(
                db.relation(REL_IMPORT_CYCLE).map_or(0, |r| r.len()),
                if only { 0 } else { 6 }
            );
            edges.reverse();
        }
    }

    #[test]
    fn keeps_self_imports_in_larger_cycles() {
        let mut db = FactDatabase::new();
        for file in ["a.ts", "b.ts", "leaf.ts"] {
            db.insert_raw(&RawFact::new(REL_REPO_FILE, vec![RawValue::str(file)]));
        }
        for (from, spec) in [
            ("a.ts", "./a"),
            ("a.ts", "./b"),
            ("b.ts", "./a"),
            ("b.ts", "./leaf"),
        ] {
            db.insert_raw(&RawFact::new(
                REL_IMPORT,
                vec![RawValue::str(from), RawValue::str(spec)],
            ));
        }

        compute_import_sccs(&mut db);

        let cycles: BTreeSet<_> = db
            .relation(REL_IMPORT_CYCLE)
            .expect("cycle facts")
            .iter()
            .map(|edge| {
                (
                    edge[0].as_str(&db.interner).unwrap(),
                    edge[1].as_str(&db.interner).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            cycles,
            BTreeSet::from([("a.ts", "a.ts"), ("a.ts", "b.ts"), ("b.ts", "a.ts")])
        );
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

    fn assert_resolved_imports(
        files: &[&str],
        aliases: &[PathAliasRule],
        imports: &[(&str, &str)],
        expected: &[(&str, &str)],
    ) {
        let mut db = FactDatabase::new();
        for &file in files {
            db.insert_raw(&RawFact::new(REL_REPO_FILE, vec![RawValue::str(file)]));
        }
        for &(from, spec) in imports {
            db.insert_raw(&RawFact::new(REL_REPO_FILE, vec![RawValue::str(from)]));
            db.insert_raw(&RawFact::new(
                REL_IMPORT,
                vec![RawValue::str(from), RawValue::str(spec)],
            ));
        }

        compute_import_graph(&mut db, aliases, |rel| rel == REL_IMPORT_RESOLVED);

        let edges: BTreeSet<_> = db
            .relation(REL_IMPORT_RESOLVED)
            .expect("resolved imports")
            .iter()
            .map(|edge| {
                (
                    edge[0].as_str(&db.interner).unwrap(),
                    edge[1].as_str(&db.interner).unwrap(),
                )
            })
            .collect();
        assert_eq!(edges, expected.iter().copied().collect());
    }

    #[test]
    fn resolution_keeps_the_original_request_and_distinguishes_workspace_misses() {
        let mut db = FactDatabase::new();
        for file in ["a.ts", "lib/b.ts", "pkg"] {
            db.insert_raw(&RawFact::new(REL_REPO_FILE, vec![RawValue::str(file)]));
        }
        for spec in ["@ui/b", "@ui/c", "./missing", "pkg", "#internal"] {
            db.insert_raw(&RawFact::new(
                REL_IMPORT,
                vec![RawValue::str("a.ts"), RawValue::str(spec)],
            ));
        }
        let aliases = [PathAliasRule {
            pattern: "@ui/*".into(),
            targets: vec!["./absent/*".into(), "./lib/*".into()],
        }];
        compute_import_graph(&mut db, &aliases, |rel| rel == "import_resolution");
        let rows: BTreeSet<_> = db
            .relation("import_resolution")
            .into_iter()
            .flatten()
            .map(|row| {
                row.iter()
                    .map(|v| v.as_str(&db.interner).unwrap())
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(
            rows,
            BTreeSet::from([
                vec!["a.ts", "@ui/b", "resolved", "lib/b.ts"],
                vec!["a.ts", "@ui/c", "unresolved_alias", ""],
                vec!["a.ts", "./missing", "unresolved_relative", ""],
                vec!["a.ts", "pkg", "external", ""],
                vec!["a.ts", "#internal", "unknown", ""],
            ])
        );
    }

    #[test]
    fn substitutes_relative_js_extensions_for_typescript_importers() {
        assert_resolved_imports(
            &[
                "panel.ts",
                "panel.tsx",
                "panel.js",
                "panel.jsx",
                "esm.mts",
                "esm.mjs",
                "lib.cts",
                "lib.cjs",
                "view.jsx",
                "util.js",
            ],
            &[],
            &[
                ("app.ts", "./panel.js"),
                ("app.js", "./panel.js"),
                ("app.tsx", "./panel.jsx"),
                ("app.mts", "./esm.mjs"),
                ("app.cts", "./lib.cjs"),
                ("app.ts", "./view.js"),
                ("app.ts", "./util.jsx"),
            ],
            &[
                ("app.ts", "panel.ts"),
                ("app.js", "panel.js"),
                ("app.tsx", "panel.tsx"),
                ("app.mts", "esm.mts"),
                ("app.cts", "lib.cts"),
                ("app.ts", "view.jsx"),
                ("app.ts", "util.js"),
            ],
        );
    }

    #[test]
    fn resolves_explicit_js_directories_only_to_indexes() {
        assert_resolved_imports(
            &["index.ts", "ui.ts", "ui/index.tsx", "leaf.js"],
            &[],
            &[
                ("app.ts", "./ui/"),
                ("main.js", "./ui"),
                ("ui/view.ts", "."),
                ("ui/sub/view.ts", ".."),
                ("ui/root.ts", "../"),
                ("ui/parent.ts", "./sub/.."),
                ("other.js", "./leaf/"),
            ],
            &[
                ("app.ts", "ui/index.tsx"),
                ("main.js", "ui.ts"),
                ("ui/view.ts", "ui/index.tsx"),
                ("ui/sub/view.ts", "ui/index.tsx"),
                ("ui/root.ts", "index.ts"),
                ("ui/parent.ts", "ui/index.tsx"),
            ],
        );
    }

    #[test]
    fn resolves_directory_aliases_after_wildcard_expansion() {
        assert_resolved_imports(
            &["ui.ts", "ui/index.ts", "leaf.ts", "fallback.ts"],
            &[
                PathAliasRule {
                    pattern: "@ui".into(),
                    targets: vec!["./ui/".into()],
                },
                PathAliasRule {
                    pattern: "@dir/*".into(),
                    targets: vec!["./*/".into(), "./fallback".into()],
                },
                PathAliasRule {
                    pattern: "@lib/*".into(),
                    targets: vec!["./*".into()],
                },
            ],
            &[
                ("exact.ts", "@ui"),
                ("target.ts", "@dir/ui"),
                ("capture.js", "@lib/ui/"),
                ("missing.ts", "@lib/leaf/"),
                ("next.ts", "@dir/leaf"),
                ("plain.ts", "@lib/ui"),
                ("dot.ts", "@lib/ui/."),
            ],
            &[
                ("exact.ts", "ui/index.ts"),
                ("target.ts", "ui/index.ts"),
                ("capture.js", "ui/index.ts"),
                ("next.ts", "fallback.ts"),
                ("plain.ts", "ui.ts"),
                ("dot.ts", "ui.ts"),
            ],
        );
    }

    #[test]
    fn resolves_tsconfig_aliases_and_emits_import_resolved() {
        let mut db = FactDatabase::new();
        for f in [
            "src/app.ts",
            "src/features/home.ts",
            "common/types.ts",
            "common/midgard-error.ts",
        ] {
            db.insert_raw(&RawFact::new(REL_REPO_FILE, vec![RawValue::str(f)]));
        }
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![
                RawValue::str("src/app.ts"),
                RawValue::str("@/features/home"),
            ],
        ));
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![
                RawValue::str("src/features/home.ts"),
                RawValue::str("@common/types.js"),
            ],
        ));
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![
                RawValue::str("src/app.ts"),
                RawValue::str("@1js/midgard-error"),
            ],
        ));
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![RawValue::str("src/app.ts"), RawValue::str("react")],
        ));
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![
                RawValue::str("src/features/home.ts"),
                RawValue::str("@/app"),
            ],
        ));

        let aliases = vec![
            PathAliasRule {
                pattern: "@/*".into(),
                targets: vec!["./src/*".into()],
            },
            PathAliasRule {
                pattern: "@common/*".into(),
                targets: vec!["./common/*".into()],
            },
            PathAliasRule {
                pattern: "@1js/midgard-error".into(),
                targets: vec!["./common/midgard-error.ts".into()],
            },
        ];

        compute_import_sccs_with_aliases(&mut db, &aliases);

        let resolved: BTreeSet<(String, String)> = db
            .relation(REL_IMPORT_RESOLVED)
            .expect("resolved import facts")
            .iter()
            .map(|t| {
                let FactValue::Sym(from) = t[0] else {
                    panic!("expected sym");
                };
                let FactValue::Sym(to) = t[1] else {
                    panic!("expected sym");
                };
                (
                    db.interner.resolve(from).to_string(),
                    db.interner.resolve(to).to_string(),
                )
            })
            .collect();

        assert!(resolved.contains(&("src/app.ts".into(), "src/features/home.ts".into())));
        assert!(resolved.contains(&("src/features/home.ts".into(), "common/types.ts".into())));
        assert!(resolved.contains(&("src/app.ts".into(), "common/midgard-error.ts".into())));
        assert!(resolved.contains(&("src/features/home.ts".into(), "src/app.ts".into())));
        assert_eq!(
            resolved.len(),
            4,
            "external package `react` must not appear in import_resolved"
        );

        let cycles = db.relation(REL_IMPORT_CYCLE).expect("cycle across alias");
        assert_eq!(cycles.len(), 2);
    }

    #[test]
    fn type_only_import_resolves_for_boundaries_but_breaks_runtime_cycle() {
        let mut db = FactDatabase::new();
        db.insert_raw(&RawFact::new(
            REL_FILE,
            vec![RawValue::str("src/a.ts"), RawValue::str("ts")],
        ));
        db.insert_raw(&RawFact::new(
            REL_FILE,
            vec![RawValue::str("src/b.ts"), RawValue::str("ts")],
        ));
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![RawValue::str("src/a.ts"), RawValue::str("./b")],
        ));
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![RawValue::str("src/b.ts"), RawValue::str("./a")],
        ));
        db.insert_raw(&RawFact::new(
            REL_IMPORT_TYPE,
            vec![RawValue::str("src/b.ts"), RawValue::str("./a")],
        ));

        compute_import_sccs(&mut db);

        let resolved: BTreeSet<(String, String)> = db
            .relation(REL_IMPORT_RESOLVED)
            .expect("import_resolved populated")
            .iter()
            .map(|t| {
                let FactValue::Sym(a) = t[0] else {
                    panic!("expected sym")
                };
                let FactValue::Sym(b) = t[1] else {
                    panic!("expected sym")
                };
                (
                    db.interner.resolve(a).to_owned(),
                    db.interner.resolve(b).to_owned(),
                )
            })
            .collect();
        assert!(resolved.contains(&("src/a.ts".into(), "src/b.ts".into())));
        assert!(resolved.contains(&("src/b.ts".into(), "src/a.ts".into())));
        assert!(
            db.relation(REL_IMPORT_CYCLE)
                .map(|r| r.is_empty())
                .unwrap_or(true),
            "type-only back-edge must not form a runtime import_cycle"
        );
    }

    #[test]
    fn bare_npm_package_import_in_ts_does_not_resolve_to_sibling_file() {
        let mut db = FactDatabase::new();
        db.insert_raw(&RawFact::new(
            REL_FILE,
            vec![
                RawValue::str("src/components/ui/sonner.tsx"),
                RawValue::str("ts"),
            ],
        ));
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![
                RawValue::str("src/components/ui/sonner.tsx"),
                RawValue::str("sonner"),
            ],
        ));

        compute_import_sccs(&mut db);

        assert!(
            db.relation(REL_IMPORT_RESOLVED)
                .map(|r| r.is_empty())
                .unwrap_or(true),
            "bare npm package specifier must not resolve to sibling sonner.tsx"
        );
        assert!(
            db.relation(REL_IMPORT_CYCLE)
                .map(|r| r.is_empty())
                .unwrap_or(true),
            "bare npm package specifier must not form a self-cycle"
        );
    }

    #[test]
    fn resolves_rust_crate_super_self_imports_and_detects_cycles() {
        let mut db = FactDatabase::new();
        for f in [
            "crates/app/src/lib.rs",
            "crates/app/src/ops/mod.rs",
            "crates/app/src/ops/a.rs",
            "crates/app/src/ops/b.rs",
            "crates/app/src/state/store.rs",
        ] {
            db.insert_raw(&RawFact::new(
                REL_FILE,
                vec![RawValue::str(f), RawValue::str("rust")],
            ));
        }
        // Mutual sibling cycle via `super::` and `crate::` with trailing symbol names.
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![
                RawValue::str("crates/app/src/ops/a.rs"),
                RawValue::str("super::b::run_b"),
            ],
        ));
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![
                RawValue::str("crates/app/src/ops/b.rs"),
                RawValue::str("crate::ops::a::run_a"),
            ],
        ));
        // Acyclic cross-module import + external crate + self-import (must not self-loop).
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![
                RawValue::str("crates/app/src/ops/a.rs"),
                RawValue::str("crate::state::store::Store"),
            ],
        ));
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![
                RawValue::str("crates/app/src/ops/a.rs"),
                RawValue::str("std::fs::read_to_string"),
            ],
        ));
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![
                RawValue::str("crates/app/src/ops/a.rs"),
                RawValue::str("self::local_helper"),
            ],
        ));
        // `mod.rs` sibling import via `super::` resolves to parent's sibling, not self.
        db.insert_raw(&RawFact::new(
            REL_IMPORT,
            vec![
                RawValue::str("crates/app/src/ops/mod.rs"),
                RawValue::str("super::state::store::Store"),
            ],
        ));

        compute_import_sccs(&mut db);

        let resolved: BTreeSet<(String, String)> = db
            .relation(REL_IMPORT_RESOLVED)
            .expect("import_resolved populated")
            .iter()
            .map(|t| {
                let (FactValue::Sym(a), FactValue::Sym(b)) = (t[0], t[1]) else {
                    panic!("expected syms")
                };
                (
                    db.interner.resolve(a).to_owned(),
                    db.interner.resolve(b).to_owned(),
                )
            })
            .collect();

        assert!(resolved.contains(&(
            "crates/app/src/ops/a.rs".into(),
            "crates/app/src/ops/b.rs".into()
        )));
        assert!(resolved.contains(&(
            "crates/app/src/ops/b.rs".into(),
            "crates/app/src/ops/a.rs".into()
        )));
        assert!(resolved.contains(&(
            "crates/app/src/ops/a.rs".into(),
            "crates/app/src/state/store.rs".into()
        )));
        assert!(resolved.contains(&(
            "crates/app/src/ops/mod.rs".into(),
            "crates/app/src/state/store.rs".into()
        )));
        assert_eq!(
            resolved.len(),
            4,
            "external crates and self-references must not appear in import_resolved: {resolved:?}"
        );

        let cycles: BTreeSet<(String, String)> = db
            .relation(REL_IMPORT_CYCLE)
            .expect("import_cycle populated")
            .iter()
            .map(|t| {
                let (FactValue::Sym(a), FactValue::Sym(b)) = (t[0], t[1]) else {
                    panic!("expected syms")
                };
                (
                    db.interner.resolve(a).to_owned(),
                    db.interner.resolve(b).to_owned(),
                )
            })
            .collect();
        assert!(cycles.contains(&(
            "crates/app/src/ops/a.rs".into(),
            "crates/app/src/ops/b.rs".into()
        )));
        assert!(cycles.contains(&(
            "crates/app/src/ops/b.rs".into(),
            "crates/app/src/ops/a.rs".into()
        )));
        assert_eq!(cycles.len(), 2);
    }

    #[test]
    fn computes_dir_entry_counts_per_language() {
        let mut db = FactDatabase::new();
        compute_dir_entry_counts(
            &mut db,
            &[
                ("src/lib.rs", "rust"),
                ("src/ops/mod.rs", "rust"),
                ("src/ops/a.rs", "rust"),
                ("src/ops/sub/b.rs", "rust"),
                ("src/ops/notes.md", "markdown"),
            ],
        );

        let rows: BTreeMap<(String, String), (i64, i64, i64)> = db
            .relation(REL_DIR_ENTRY_COUNT)
            .expect("dir_entry_count populated")
            .iter()
            .map(|t| {
                let (
                    FactValue::Sym(d),
                    FactValue::Sym(l),
                    FactValue::Int(df),
                    FactValue::Int(ds),
                    FactValue::Int(tot),
                ) = (t[0], t[1], t[2], t[3], t[4])
                else {
                    panic!("unexpected tuple shape")
                };
                (
                    (
                        db.interner.resolve(d).to_owned(),
                        db.interner.resolve(l).to_owned(),
                    ),
                    (df, ds, tot),
                )
            })
            .collect();

        assert_eq!(
            rows.get(&("src/ops/sub".into(), "rust".into())),
            Some(&(1, 0, 1))
        );
        assert_eq!(
            rows.get(&("src/ops".into(), "rust".into())),
            Some(&(2, 1, 3))
        );
        assert_eq!(rows.get(&("src".into(), "rust".into())), Some(&(1, 1, 2)));
        assert_eq!(rows.get(&(".".into(), "rust".into())), Some(&(0, 1, 1)));
        assert_eq!(
            rows.get(&("src/ops".into(), "markdown".into())),
            Some(&(1, 0, 1))
        );
    }

    #[test]
    fn rust_mod_parent_child_is_not_a_cycle_but_sibling_cycle_is() {
        let mut db = FactDatabase::new();
        for f in ["src/ops/mod.rs", "src/ops/a.rs", "src/ops/b.rs"] {
            let sym = FactValue::Sym(db.interner.intern(f));
            let lang = FactValue::Sym(db.interner.intern("rust"));
            db.insert_tuple(REL_FILE, vec![sym, lang]);
        }
        let edges = [
            ("src/ops/mod.rs", "self::a::run"),
            ("src/ops/a.rs", "super::SharedError"),
            ("src/ops/a.rs", "super::b::helper"),
            ("src/ops/b.rs", "super::a::run"),
        ];
        for (from, to) in edges {
            let f = FactValue::Sym(db.interner.intern(from));
            let t = FactValue::Sym(db.interner.intern(to));
            db.insert_tuple(REL_IMPORT, vec![f, t]);
        }

        compute_import_sccs(&mut db);

        let cycles: BTreeSet<(String, String)> = db
            .relation(REL_IMPORT_CYCLE)
            .expect("cycles computed")
            .iter()
            .filter_map(|t| match (t[0], t[1]) {
                (FactValue::Sym(a), FactValue::Sym(b)) => Some((
                    db.interner.resolve(a).to_owned(),
                    db.interner.resolve(b).to_owned(),
                )),
                _ => None,
            })
            .collect();

        assert!(cycles.contains(&("src/ops/a.rs".into(), "src/ops/b.rs".into())));
        assert!(cycles.contains(&("src/ops/b.rs".into(), "src/ops/a.rs".into())));
        assert!(!cycles.contains(&("src/ops/mod.rs".into(), "src/ops/a.rs".into())));
    }
}
