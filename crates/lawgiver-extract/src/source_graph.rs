use std::collections::{HashMap, HashSet};

use lawgiver_core::facts::{FactDatabase, FactValue, REL_SOURCE_COVERAGE, REL_SOURCE_REFERENCE};

use crate::{CandidateFile, ExtractionPlan, ExtractorRegistry};

impl ExtractorRegistry {
    pub(super) fn link_sources(
        &self,
        db: &mut FactDatabase,
        plan: &ExtractionPlan<'_>,
        files: &[CandidateFile],
        workspace: bool,
    ) {
        let coverage = plan.needs(REL_SOURCE_COVERAGE);
        let references = plan.needs(REL_SOURCE_REFERENCE);
        if !coverage && !references {
            return;
        }
        // Snapshot patches retain mentions, not links: either end may have changed.
        db.remove_relation(REL_SOURCE_COVERAGE);
        db.remove_relation(REL_SOURCE_REFERENCE);
        let Some(units) = db.relation("source_unit") else {
            return;
        };
        let mut languages = HashMap::new();
        let mut missing = HashSet::new();
        for row in units.iter() {
            if let Some(lang) = row[1].as_str(&db.interner) {
                languages.insert(row[0], lang);
                if row[2] != FactValue::Bool(true) {
                    missing.insert(lang.to_owned());
                }
            }
        }
        let mut rows = Vec::new();
        if coverage {
            for file in files {
                if db
                    .interner
                    .get(&file.rel_path)
                    .is_some_and(|id| languages.contains_key(&FactValue::Sym(id)))
                {
                    continue;
                }
                // An oversized or undecodable source file has no unit row.
                if let Some(ext) = self.find_for_path(&file.rel_path) {
                    if ext.emits().iter().any(|r| r == "source_unit") {
                        missing.insert(ext.language().to_owned());
                    }
                }
            }
            for row in units.iter() {
                let lang = languages[&row[0]];
                let complete = workspace
                    && row[2] == FactValue::Bool(true)
                    && (matches!(lang, "ts" | "c") || !missing.contains(lang));
                rows.push(vec![row[0], FactValue::Bool(complete)]);
            }
        }
        let edges = if references {
            resolve(db, &languages)
        } else {
            Vec::new()
        };
        db.insert_tuples_bulk(REL_SOURCE_COVERAGE, rows);
        db.insert_tuples_bulk(REL_SOURCE_REFERENCE, edges);
    }
}

fn resolve(db: &FactDatabase, languages: &HashMap<FactValue, &str>) -> Vec<Vec<FactValue>> {
    let (Some(symbols), Some(mentions)) =
        (db.relation("source_symbol"), db.relation("source_mention"))
    else {
        return Vec::new();
    };
    let scope = |lang: &str, file| matches!(lang, "ts" | "c").then_some(file);
    let receiver = |value: FactValue| value.as_str(&db.interner).is_some_and(|s| !s.is_empty());
    let mut declared_names = vec![false; db.interner.len()];
    let mut targets = HashMap::<_, Vec<_>>::new();
    for row in symbols.iter() {
        let (file, symbol, name) = (row[0], row[1], row[4]);
        let Some(&lang) = languages.get(&file) else {
            continue;
        };
        if let FactValue::Sym(id) = name {
            declared_names[id.0 as usize] = true;
        }
        let unit = scope(lang, file);
        targets
            .entry((lang, unit, name, None))
            .or_default()
            .push((file, symbol));
        if receiver(row[8]) {
            targets
                .entry((lang, unit, name, Some(row[8])))
                .or_default()
                .push((file, symbol));
        }
    }

    let mut edges = HashSet::new();
    let mut groups = HashMap::new();
    for row in mentions.iter() {
        let (file, owner, name) = (row[0], row[1], row[3]);
        // An absent name cannot match even the receiver-independent fallback.
        if matches!(name, FactValue::Sym(id) if !declared_names[id.0 as usize]) {
            continue;
        }
        let Some(&lang) = languages.get(&file) else {
            continue;
        };
        let unit = scope(lang, file);
        let mut key = (lang, unit, name, Some(row[4]));
        if !receiver(row[4]) || !targets.contains_key(&key) {
            key.3 = None;
        }
        let Some(matches) = targets.get(&key) else {
            continue;
        };
        if let &[(other, target)] = matches.as_slice() {
            edges.insert([file, owner, other, target]);
        } else {
            // Preserve every caller with N + M edges instead of N * M.
            let (origin, group) = *groups.entry(key).or_insert_with(|| {
                // Use source order, not interner order, so a patched snapshot matches a cold scan.
                // Receiver groups are disjoint subsets. Their maxima cannot be the minimum
                // of the whole name group because every ambiguous subset has at least two items.
                let order = |(path, id): &&(FactValue, FactValue)| (path.as_str(&db.interner), *id);
                let &(origin, anchor) = if key.3.is_some() {
                    matches.iter().max_by_key(order)
                } else {
                    matches.iter().min_by_key(order)
                }
                .unwrap();
                let group = FactValue::Int(-anchor.as_int().unwrap());
                for &(other, target) in matches {
                    edges.insert([origin, group, other, target]);
                }
                (origin, group)
            });
            edges.insert([file, owner, origin, group]);
        }
    }
    edges.into_iter().map(Vec::from).collect()
}
