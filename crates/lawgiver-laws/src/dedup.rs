use std::collections::{BTreeMap, BTreeSet};

use lawgiver_core::finding::{Finding, FindingSite, LawLayer, Severity};
use lawgiver_datalog::ast::LawProgram;
use lawgiver_datalog::canonical::semantic_hash;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub struct LoadedLaw {
    pub program: LawProgram,
    pub layer: LawLayer,
    pub source_path: String,
    pub semantic_hash: String,
    pub enabled: bool,
    pub locked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupEvent {
    pub level: u8,
    pub kind: String,
    pub kept_law_id: String,
    pub dropped_law_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DedupReport {
    pub input_laws: usize,
    pub active_laws: usize,
    pub collapsed_by_id: usize,
    pub collapsed_by_ast: usize,
    pub lock_protections: usize,
    pub events: Vec<DedupEvent>,
}

pub struct DedupedLawSet {
    pub laws: Vec<LoadedLaw>,
    pub report: DedupReport,
}

/// Applies Level-1 (canonical law ID with `locked` protection) and Level-2
/// (alpha-renamed semantic AST BLAKE3 hash) deduplication across layers.
pub fn deduplicate_laws(candidates: Vec<LoadedLaw>) -> DedupedLawSet {
    let mut report = DedupReport {
        input_laws: candidates.len(),
        ..Default::default()
    };

    // Level 1: Deduplicate by canonical law ID respecting layer precedence and `locked`.
    let mut by_id: BTreeMap<String, LoadedLaw> = BTreeMap::new();
    for law in candidates {
        if let Some(existing) = by_id.get(&law.program.id) {
            if existing.locked && law.layer == LawLayer::Repo {
                report.lock_protections += 1;
                report.collapsed_by_id += 1;
                report.events.push(DedupEvent {
                    level: 1,
                    kind: "locked_preserved".into(),
                    kept_law_id: existing.program.id.clone(),
                    dropped_law_id: law.program.id.clone(),
                    reason: format!(
                        "Repo law from `{}` cannot override locked {:?} law",
                        law.source_path, existing.layer
                    ),
                });
                continue;
            }
            report.collapsed_by_id += 1;
            report.events.push(DedupEvent {
                level: 1,
                kind: "id_override".into(),
                kept_law_id: law.program.id.clone(),
                dropped_law_id: existing.program.id.clone(),
                reason: format!(
                    "{:?} layer replaced {:?} layer law",
                    law.layer, existing.layer
                ),
            });
            by_id.insert(law.program.id.clone(), law);
        } else {
            by_id.insert(law.program.id.clone(), law);
        }
    }

    // Level 2: Deduplicate distinct law IDs with identical alpha-renamed Datalog AST hash.
    let mut by_hash: BTreeMap<String, LoadedLaw> = BTreeMap::new();
    for (_, mut law) in by_id {
        if !law.enabled {
            continue;
        }
        if law.semantic_hash.is_empty() {
            law.semantic_hash = semantic_hash(&law.program);
        }
        if let Some(existing) = by_hash.get_mut(&law.semantic_hash) {
            let sev_cmp =
                severity_rank(law.program.severity).cmp(&severity_rank(existing.program.severity));
            let strongest_severity = if sev_cmp.is_gt() {
                law.program.severity
            } else {
                existing.program.severity
            };
            let merged_locked = existing.locked || law.locked;
            let prefer_new = !existing.locked
                && (law.locked
                    || sev_cmp.is_gt()
                    || (sev_cmp.is_eq() && law.layer > existing.layer));

            report.collapsed_by_ast += 1;
            if prefer_new {
                let dropped_id = existing.program.id.clone();
                law.program.severity = strongest_severity;
                law.locked = merged_locked;
                report.events.push(DedupEvent {
                    level: 2,
                    kind: "ast_hash_dedup".into(),
                    kept_law_id: law.program.id.clone(),
                    dropped_law_id: dropped_id,
                    reason: format!(
                        "Identical canonical Datalog AST ({})",
                        &law.semantic_hash[..12]
                    ),
                });
                *existing = law;
            } else {
                existing.program.severity = strongest_severity;
                existing.locked = merged_locked;
                report.events.push(DedupEvent {
                    level: 2,
                    kind: "ast_hash_dedup".into(),
                    kept_law_id: existing.program.id.clone(),
                    dropped_law_id: law.program.id.clone(),
                    reason: format!(
                        "Identical canonical Datalog AST ({})",
                        &law.semantic_hash[..12]
                    ),
                });
            }
        } else {
            by_hash.insert(law.semantic_hash.clone(), law);
        }
    }

    let mut active: Vec<LoadedLaw> = by_hash.into_values().collect();
    active.sort_by(|a, b| a.program.id.cmp(&b.program.id));
    report.active_laws = active.len();

    DedupedLawSet {
        laws: active,
        report,
    }
}

fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Error => 3,
        Severity::Warning => 2,
        Severity::Info => 1,
        Severity::Shadow => 0,
    }
}

/// Applies Level-3 finding-site deduplication across `(file, line, column, symbol)`,
/// retaining the highest-severity diagnostic deterministically.
pub fn deduplicate_findings(mut findings: Vec<Finding>) -> (Vec<Finding>, usize) {
    findings.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    let mut seen: BTreeSet<(FindingSite, String)> = BTreeSet::new();
    let mut seen_sites: BTreeMap<FindingSite, usize> = BTreeMap::new();
    let mut kept: Vec<Finding> = Vec::with_capacity(findings.len());
    let mut collapsed = 0usize;

    for finding in findings {
        let site = finding.site();
        if !seen.insert((site.clone(), finding.law_id.clone())) {
            collapsed += 1;
            continue;
        }
        // If two laws flag the exact same site and symbol with the same message, collapse once.
        if let Some(&idx) = seen_sites.get(&site) {
            if kept[idx].message == finding.message {
                collapsed += 1;
                continue;
            }
        } else {
            seen_sites.insert(site, kept.len());
        }
        kept.push(finding);
    }

    (kept, collapsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lawgiver_datalog::parser::parse_laws;

    #[test]
    fn locked_user_law_blocks_repo_override_and_ast_dedup_collapses_clones() {
        let user_law = parse_laws(
            r#"
@law user/no-force-push
@severity error
@locked true
violation("<hook>", 1, 1, C) :- hook_command(_, C), contains(C, "--force").
"#,
        )
        .expect("parse")
        .remove(0);

        let repo_override = parse_laws(
            r#"
@law user/no-force-push
@severity info
violation("<hook>", 1, 1, C) :- hook_command(_, C), contains(C, "never").
"#,
        )
        .expect("parse")
        .remove(0);

        let repo_clone = parse_laws(
            r#"
@law repo/duplicate-force-push
@severity warning
violation("<hook>", 1, 1, Cmd) :- hook_command(_, Cmd), contains(Cmd, "--force").
"#,
        )
        .expect("parse")
        .remove(0);

        let result = deduplicate_laws(vec![
            LoadedLaw {
                semantic_hash: semantic_hash(&user_law),
                program: user_law,
                layer: LawLayer::User,
                source_path: "user/hooks.dl".into(),
                enabled: true,
                locked: true,
            },
            LoadedLaw {
                semantic_hash: semantic_hash(&repo_override),
                program: repo_override,
                layer: LawLayer::Repo,
                source_path: ".lawgiver/laws/override.dl".into(),
                enabled: true,
                locked: false,
            },
            LoadedLaw {
                semantic_hash: semantic_hash(&repo_clone),
                program: repo_clone,
                layer: LawLayer::Repo,
                source_path: ".lawgiver/laws/clone.dl".into(),
                enabled: true,
                locked: false,
            },
        ]);

        assert_eq!(result.laws.len(), 1);
        assert_eq!(result.laws[0].program.id, "user/no-force-push");
        assert_eq!(result.report.lock_protections, 1);
        assert_eq!(result.report.collapsed_by_ast, 1);
    }

    #[test]
    fn ast_dedup_never_weakens_error_to_warning() {
        let user_error = parse_laws(
            r#"
@law core/strict-law
@severity error
violation(F, 1, 1, F) :- file(F, "rust").
"#,
        )
        .expect("parse")
        .remove(0);

        let repo_warning_clone = parse_laws(
            r#"
@law repo/weaker-clone
@severity warning
violation(Path, 1, 1, Path) :- file(Path, "rust").
"#,
        )
        .expect("parse")
        .remove(0);

        let result = deduplicate_laws(vec![
            LoadedLaw {
                semantic_hash: semantic_hash(&user_error),
                program: user_error,
                layer: LawLayer::User,
                source_path: "user/core.dl".into(),
                enabled: true,
                locked: false,
            },
            LoadedLaw {
                semantic_hash: semantic_hash(&repo_warning_clone),
                program: repo_warning_clone,
                layer: LawLayer::Repo,
                source_path: ".lawgiver/laws/clone.dl".into(),
                enabled: true,
                locked: false,
            },
        ]);

        assert_eq!(result.laws.len(), 1);
        assert_eq!(result.laws[0].program.severity, Severity::Error);
        assert_eq!(result.laws[0].program.id, "core/strict-law");
    }
}
