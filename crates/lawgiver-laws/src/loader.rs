use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use lawgiver_core::cache::{stat_snapshot_path, SnapshotFileStat};
use lawgiver_core::facts::{relation_spec, FactDatabase, RawFact, RawValue, REL_LAW_PARAM};
use lawgiver_core::finding::{HookDecision, LawLayer, Severity};
use lawgiver_datalog::ast::{LawProgram, Literal};
use lawgiver_datalog::canonical::semantic_hash;
use lawgiver_datalog::parser::parse_laws;
use walkdir::WalkDir;

use crate::config::{default_user_dir, HooksConfig, LawOverride, LawgiverConfig};
use crate::dedup::{deduplicate_laws, DedupedLawSet, LoadedLaw};
use crate::LawsError;

#[derive(Debug, Clone)]
pub struct LoadOptions {
    pub repo_root: PathBuf,
    pub config_path: Option<PathBuf>,
    pub user_dir: Option<PathBuf>,
    pub include_user_laws: bool,
    pub filter_laws: Vec<String>,
}

pub struct LoadedWorkspaceLaws {
    pub config: LawgiverConfig,
    pub law_set: DedupedLawSet,
    pub repo_config_path: Option<PathBuf>,
    pub user_dir: PathBuf,
    /// Extractor IDs defined in the repository's `lawgiver.toml` without a matching
    /// personal-config definition. Callers must explicitly opt in before executing them.
    pub untrusted_repo_extractors: BTreeSet<String>,
    /// Effective merged `[laws."<id>".params]` respecting `@locked true` user laws.
    pub effective_params: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

impl LoadedWorkspaceLaws {
    /// Injects effective configured `law_param(LawId, Key, Value)` facts into `db`.
    pub fn inject_law_params(&self, db: &mut FactDatabase) {
        inject_law_params_map(&self.effective_params, db);
    }
}

/// Injects `law_param(LawId, Key, Value)` facts from a structured parameter map.
pub fn inject_law_params_map(
    params: &BTreeMap<String, BTreeMap<String, Vec<String>>>,
    db: &mut FactDatabase,
) {
    for (law_id, entries) in params {
        for (key, values) in entries {
            for val in values {
                db.insert_raw(&RawFact::new(
                    REL_LAW_PARAM,
                    vec![
                        RawValue::Str(law_id.clone()),
                        RawValue::Str(key.clone()),
                        RawValue::Str(val.clone()),
                    ],
                ));
            }
        }
    }
}

/// Stat manifest covering every config file and `.dl` law file that affects `load_workspace_laws`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LawConfigManifest {
    pub user_dir: PathBuf,
    pub config_manifest: Vec<SnapshotFileStat>,
    pub law_manifest: Vec<SnapshotFileStat>,
}

/// Loads only the merged `lawgiver.toml` configuration (without parsing `.dl` files) so callers
/// can resolve `cache_dir`, `exclude`, and external extractor configuration before probing caches.
pub fn load_early_config(options: &LoadOptions) -> Result<(PathBuf, LawgiverConfig), LawsError> {
    let layers = load_config_layers(options)?;
    Ok((layers.user_dir, layers.config))
}

pub struct ConfigLayers {
    pub user_dir: PathBuf,
    pub config: LawgiverConfig,
    pub untrusted_repo_extractors: BTreeSet<String>,
    user_config: Option<LawgiverConfig>,
    repo_config: Option<LawgiverConfig>,
    repo_config_path: Option<PathBuf>,
    repo_is_user_home: bool,
}

/// Resolve extractor declarations and trust without loading unrelated workspace laws.
pub fn load_config_layers(options: &LoadOptions) -> Result<ConfigLayers, LawsError> {
    let user_dir = options.user_dir.clone().unwrap_or_else(default_user_dir);
    let user_config = if options.include_user_laws {
        LawgiverConfig::load_optional(&user_dir.join("lawgiver.toml"))?
    } else {
        None
    };

    let repo_dot_dir = options.repo_root.join(".lawgiver");
    let repo_is_user_home = options.include_user_laws && repo_dot_dir == user_dir;
    let repo_config_path = match &options.config_path {
        Some(explicit) => Some(explicit.clone()),
        None => {
            let root_cfg = options.repo_root.join("lawgiver.toml");
            let dot_cfg = repo_dot_dir.join("lawgiver.toml");
            if root_cfg.exists() {
                Some(root_cfg)
            } else if !repo_is_user_home && dot_cfg.exists() {
                Some(dot_cfg)
            } else {
                None
            }
        }
    };

    let repo_config = match &repo_config_path {
        Some(path) => Some(LawgiverConfig::load_from_file(path)?),
        None => None,
    };

    let untrusted_repo_extractors = repo_config
        .iter()
        .flat_map(|cfg| cfg.extractors.keys().cloned())
        .collect();
    Ok(ConfigLayers {
        user_dir,
        config: merge_configs(user_config.as_ref(), repo_config.as_ref()),
        untrusted_repo_extractors,
        user_config,
        repo_config,
        repo_config_path,
        repo_is_user_home,
    })
}

/// Captures stat metadata for every config location and `.dl` file inspected by `load_workspace_laws`.
pub fn collect_law_and_config_manifest(options: &LoadOptions) -> LawConfigManifest {
    let user_dir = options.user_dir.clone().unwrap_or_else(default_user_dir);
    let repo_dot_dir = options.repo_root.join(".lawgiver");
    let repo_is_user_home = options.include_user_laws && repo_dot_dir == user_dir;
    let mut config_manifest = Vec::with_capacity(3);
    if options.include_user_laws {
        let p = user_dir.join("lawgiver.toml");
        config_manifest.push(stat_snapshot_path(
            &p,
            format!("user:{}", p.to_string_lossy()),
        ));
    }
    match &options.config_path {
        Some(explicit) => {
            config_manifest.push(stat_snapshot_path(
                explicit,
                format!("explicit:{}", explicit.to_string_lossy()),
            ));
        }
        None => {
            let root_cfg = options.repo_root.join("lawgiver.toml");
            config_manifest.push(stat_snapshot_path(
                &root_cfg,
                format!("repo-root:{}", root_cfg.to_string_lossy()),
            ));
            if !repo_is_user_home {
                let dot_cfg = repo_dot_dir.join("lawgiver.toml");
                config_manifest.push(stat_snapshot_path(
                    &dot_cfg,
                    format!("repo-dot:{}", dot_cfg.to_string_lossy()),
                ));
            }
        }
    }

    let mut law_manifest = Vec::new();
    if options.include_user_laws {
        collect_dl_dir_stats(&user_dir.join("laws"), "user:", &mut law_manifest);
    }
    if !repo_is_user_home {
        collect_dl_dir_stats(&repo_dot_dir.join("laws"), "repo:", &mut law_manifest);
    }

    LawConfigManifest {
        user_dir,
        config_manifest,
        law_manifest,
    }
}

fn collect_dl_dir_stats(dir: &Path, prefix: &str, out: &mut Vec<SnapshotFileStat>) {
    if !dir.exists() {
        return;
    }
    let mut files = Vec::new();
    for entry in WalkDir::new(dir).follow_links(false).into_iter().flatten() {
        if entry.file_type().is_file()
            && entry
                .path()
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("dl"))
        {
            files.push(entry.into_path());
        }
    }
    files.sort();
    for path in files {
        let key = format!("{prefix}{}", path.to_string_lossy());
        out.push(stat_snapshot_path(&path, key));
    }
}

pub fn load_workspace_laws(options: &LoadOptions) -> Result<LoadedWorkspaceLaws, LawsError> {
    // Metadata-only callers can inspect configured laws without running extractors.
    load_workspace_laws_for_scan(options, true)
}

/// Validate active laws against the extractors available to this scan.
pub fn load_workspace_laws_for_scan(
    options: &LoadOptions,
    allow_repo_extractors: bool,
) -> Result<LoadedWorkspaceLaws, LawsError> {
    let ConfigLayers {
        user_dir,
        config: merged_config,
        untrusted_repo_extractors,
        user_config,
        repo_config,
        repo_config_path,
        repo_is_user_home,
    } = load_config_layers(options)?;

    let mut candidates = Vec::new();

    // 1. Per-user `.dl` laws (`~/.lawgiver/laws/*.dl`).
    if options.include_user_laws {
        let user_laws_dir = user_dir.join("laws");
        for (path, program) in load_dl_dir(&user_laws_dir)? {
            let hash = semantic_hash(&program);
            let locked = program.locked
                || user_config
                    .as_ref()
                    .and_then(|c| c.laws.get(&program.id))
                    .and_then(|o| o.locked)
                    .unwrap_or(false);
            candidates.push(LoadedLaw {
                program,
                layer: LawLayer::User,
                source_path: path.to_string_lossy().to_string(),
                semantic_hash: hash,
                enabled: true,
                locked,
            });
        }
        if let Some(ucfg) = &user_config {
            apply_overrides(&mut candidates, &ucfg.laws, LawLayer::User);
        }
    }

    // 2. Per-repo `.dl` laws (`<repo>/.lawgiver/laws/*.dl`).
    // Skip when `repo_root` is `$HOME` and user laws are already loaded to avoid double-loading
    // `~/.lawgiver/laws` as unlocked repo laws.
    if !repo_is_user_home {
        let repo_laws_dir = options.repo_root.join(".lawgiver").join("laws");
        for (path, program) in load_dl_dir(&repo_laws_dir)? {
            let hash = semantic_hash(&program);
            candidates.push(LoadedLaw {
                program,
                layer: LawLayer::Repo,
                source_path: path.to_string_lossy().to_string(),
                semantic_hash: hash,
                enabled: true,
                locked: false,
            });
        }
    }

    if let Some(rcfg) = &repo_config {
        apply_overrides(&mut candidates, &rcfg.laws, LawLayer::Repo);
    }

    // Optional explicit `-l <law>` filter.
    if !options.filter_laws.is_empty() {
        let allowed: BTreeSet<&str> = options.filter_laws.iter().map(String::as_str).collect();
        candidates.retain(|l| allowed.contains(l.program.id.as_str()));
    }

    let locked_ids: BTreeSet<String> = candidates
        .iter()
        .filter(|l| l.locked)
        .map(|l| l.program.id.clone())
        .collect();
    let effective_params =
        build_effective_params(user_config.as_ref(), repo_config.as_ref(), &locked_ids);

    let law_set = deduplicate_laws(candidates);
    for law in &law_set.laws {
        validate_program(
            &law.program,
            &law.source_path,
            &merged_config,
            (!allow_repo_extractors).then_some(&untrusted_repo_extractors),
        )?;
    }

    Ok(LoadedWorkspaceLaws {
        config: merged_config,
        law_set,
        repo_config_path,
        user_dir,
        untrusted_repo_extractors,
        effective_params,
    })
}

/// Validate against the build and configuration, not the current input files.
pub fn validate_program(
    program: &LawProgram,
    path: &str,
    config: &LawgiverConfig,
    skipped: Option<&BTreeSet<String>>,
) -> Result<(), LawsError> {
    validate_language(program, path, config, skipped)?;
    validate_fact_references(program, path, config)
}

fn validate_language(
    program: &LawProgram,
    path: &str,
    config: &LawgiverConfig,
    skipped: Option<&BTreeSet<String>>,
) -> Result<(), LawsError> {
    let Some(tag) = &program.lang else {
        return Ok(());
    };
    let builtins = lawgiver_extract::ExtractorRegistry::builtin_languages();
    if builtins.contains(tag) {
        return Ok(());
    }
    let mut available = BTreeSet::new();
    let mut disabled = false;
    for (id, ext) in &config.extractors {
        if skipped.is_some_and(|ids| ids.contains(id)) {
            disabled |= ext.language == *tag;
        } else if ext.language == *tag {
            return Ok(());
        } else {
            available.insert(ext.language.as_str());
        }
    }
    available.extend(builtins.iter().map(String::as_str));
    available.insert("any");
    Err(LawsError::InvalidLanguage {
        path: path.to_owned(),
        law_id: program.id.clone(),
        tag: tag.clone(),
        reason: if disabled {
            "repository extractor skipped. Review its command before enabling it with -X".into()
        } else {
            format!(
                "supported tags: {}",
                available.into_iter().collect::<Vec<_>>().join(", ")
            )
        },
    })
}

/// Validate against declared relations, not the rows available in a particular scan.
pub fn validate_fact_references(
    program: &LawProgram,
    path: &str,
    config: &LawgiverConfig,
) -> Result<(), LawsError> {
    let invalid = |message| LawsError::InvalidRelation {
        path: path.to_owned(),
        law_id: program.id.clone(),
        message,
    };
    let mut arities = BTreeMap::new();
    for clause in &program.clauses {
        let name = clause.head.predicate.as_str();
        let count = clause.head.terms.len();
        if name == "violation" {
            // Findings require a site. Symbol and per-site message are optional.
            if !(3..=5).contains(&count) {
                return Err(invalid(format!(
                    "`violation` expects 3 to 5 arguments, got {count}"
                )));
            }
        } else if let Some(expected) = arities.insert(name, count) {
            if expected != count {
                return Err(invalid(format!(
                    "`{name}` has conflicting definitions with {expected} and {count} arguments"
                )));
            }
        }
    }
    for literal in program.clauses.iter().flat_map(|clause| &clause.body) {
        let (Literal::Pos(atom) | Literal::Neg(atom)) = literal else {
            continue;
        };
        let name = atom.predicate.as_str();
        let count = atom.terms.len();
        let expected = if let Some(&arity) = arities.get(name) {
            arity
        } else if let Some(spec) = relation_spec(name) {
            spec.columns.len()
        } else if config
            .extractors
            .values()
            .any(|ext| ext.emits.iter().any(|r| r == name))
        {
            // External `emits` declares names only. Require consistent use within this law.
            arities.insert(name, count);
            continue;
        } else {
            return Err(invalid(format!("unknown fact `{name}`. Check `lawgiver schema -r` or declare it in the extractor's `emits`.")));
        };
        if count != expected {
            let noun = if expected == 1 {
                "argument"
            } else {
                "arguments"
            };
            return Err(invalid(format!(
                "`{name}` expects {expected} {noun}, got {count}"
            )));
        }
    }
    Ok(())
}

fn build_effective_params(
    user: Option<&LawgiverConfig>,
    repo: Option<&LawgiverConfig>,
    locked_ids: &BTreeSet<String>,
) -> BTreeMap<String, BTreeMap<String, Vec<String>>> {
    let mut out: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
    if let Some(u) = user {
        for (law_id, ov) in &u.laws {
            if ov.params.is_empty() {
                continue;
            }
            let entry = out.entry(law_id.clone()).or_default();
            for (k, v) in &ov.params {
                entry.insert(k.clone(), v.to_vec());
            }
        }
    }
    if let Some(r) = repo {
        for (law_id, ov) in &r.laws {
            if ov.params.is_empty() || locked_ids.contains(law_id) {
                continue;
            }
            let entry = out.entry(law_id.clone()).or_default();
            for (k, v) in &ov.params {
                entry.insert(k.clone(), v.to_vec());
            }
        }
    }
    out
}

fn merge_configs(user: Option<&LawgiverConfig>, repo: Option<&LawgiverConfig>) -> LawgiverConfig {
    let mut exclude = Vec::new();
    if let Some(u) = user {
        exclude.extend(u.exclude.iter().cloned());
    }
    if let Some(r) = repo {
        exclude.extend(r.exclude.iter().cloned());
    }

    let cache_dir = repo
        .and_then(|r| r.cache_dir.clone())
        .or_else(|| user.and_then(|u| u.cache_dir.clone()));

    // Hook audit logging and its destination path are user-owned settings only so an
    // untrusted repository cannot enable host logging or redirect writes to arbitrary paths.
    let hooks = HooksConfig {
        audit_log: user.is_some_and(|u| u.hooks.audit_log),
        audit_log_path: user.and_then(|u| u.hooks.audit_log_path.clone()),
    };

    let mut extractors = BTreeMap::new();
    if let Some(u) = user {
        for (k, v) in &u.extractors {
            extractors.insert(k.clone(), v.clone());
        }
    }
    if let Some(r) = repo {
        for (k, v) in &r.extractors {
            extractors.insert(k.clone(), v.clone());
        }
    }

    let mut laws = BTreeMap::new();
    if let Some(u) = user {
        for (k, v) in &u.laws {
            laws.insert(k.clone(), v.clone());
        }
    }
    if let Some(r) = repo {
        for (k, v) in &r.laws {
            laws.insert(k.clone(), v.clone());
        }
    }

    LawgiverConfig {
        schema_version: lawgiver_core::schema::CONFIG_SCHEMA_VERSION,
        exclude,
        cache_dir,
        hooks,
        laws,
        extractors,
    }
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Shadow => 0,
        Severity::Info => 1,
        Severity::Warning => 2,
        Severity::Error => 3,
    }
}

fn decision_rank(decision: HookDecision) -> u8 {
    match decision {
        HookDecision::Allow => 0,
        HookDecision::Warn => 1,
        HookDecision::Ask => 2,
        HookDecision::Deny => 3,
    }
}

fn effective_law_decision(program: &lawgiver_datalog::ast::LawProgram) -> HookDecision {
    if program.severity == Severity::Shadow {
        return HookDecision::Allow;
    }
    program.decision.unwrap_or(match program.severity {
        Severity::Error => HookDecision::Deny,
        Severity::Warning | Severity::Info => HookDecision::Warn,
        Severity::Shadow => HookDecision::Allow,
    })
}

fn apply_overrides(
    candidates: &mut [LoadedLaw],
    overrides: &BTreeMap<String, LawOverride>,
    override_layer: LawLayer,
) {
    for law in candidates.iter_mut() {
        let Some(ov) = overrides.get(&law.program.id) else {
            continue;
        };
        if law.locked && override_layer == LawLayer::Repo {
            // A repository may tighten a locked user law (stricter severity or hook decision)
            // but may never disable, unlock, weaken, or alter its guidance/parameters.
            if let Some(severity) = ov.severity {
                if severity_rank(severity) > severity_rank(law.program.severity) {
                    law.program.severity = severity;
                }
            }
            if let Some(decision) = ov.decision {
                if decision_rank(decision) > decision_rank(effective_law_decision(&law.program)) {
                    law.program.decision = Some(decision);
                }
            }
            continue;
        }
        if let Some(enabled) = ov.enabled {
            law.enabled = enabled;
        }
        if let Some(severity) = ov.severity {
            law.program.severity = severity;
        }
        if let Some(decision) = ov.decision {
            law.program.decision = Some(decision);
        }
        if let Some(message) = &ov.message {
            law.program.message = message.clone();
        }
        if let Some(fix) = &ov.fix {
            law.program.fix = Some(fix.clone());
        }
        if let Some(context) = &ov.context {
            law.program.context = Some(context.clone());
        }
        if let Some(locked) = ov.locked {
            if override_layer == LawLayer::User {
                law.locked = locked;
            }
        }
    }
}

fn load_dl_dir(dir: &Path) -> Result<Vec<(PathBuf, lawgiver_datalog::ast::LawProgram)>, LawsError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for entry in WalkDir::new(dir).follow_links(false).into_iter().flatten() {
        if entry.file_type().is_file()
            && entry
                .path()
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("dl"))
        {
            files.push(entry.into_path());
        }
    }
    files.sort();

    use rayon::prelude::*;
    let load_one =
        |path: PathBuf| -> Result<(PathBuf, Vec<lawgiver_datalog::ast::LawProgram>), LawsError> {
            let raw = fs::read_to_string(&path).map_err(|source| LawsError::Io {
                path: path.to_string_lossy().to_string(),
                source,
            })?;
            let parsed = parse_laws(&raw).map_err(|source| LawsError::Datalog {
                path: path.to_string_lossy().to_string(),
                source,
            })?;
            Ok((path, parsed))
        };
    let parsed_files: Result<Vec<_>, LawsError> = if files.len() >= 4 {
        files.into_par_iter().map(load_one).collect()
    } else {
        files.into_iter().map(load_one).collect()
    };

    let mut out = Vec::new();
    for (path, parsed) in parsed_files? {
        for law in parsed {
            out.push((path.clone(), law));
        }
    }
    Ok(out)
}
