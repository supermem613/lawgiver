use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use lawgiver_core::cache::{stat_snapshot_path, SnapshotFileStat};
use lawgiver_core::facts::{relation_spec, FactDatabase, RawFact, RawValue, REL_LAW_PARAM};
use lawgiver_core::finding::LawLayer;
use lawgiver_datalog::ast::{LawProgram, Literal, StringPredOp};
use lawgiver_datalog::canonical::semantic_hash;
use lawgiver_datalog::parser::parse_laws;
use walkdir::WalkDir;

use crate::config::{HooksConfig, LawOverride, LawgiverConfig};
use crate::dedup::{deduplicate_laws, DedupedLawSet, LoadedLaw};
use crate::LawsError;

#[derive(Debug, Clone)]
pub struct LoadOptions {
    pub repo_root: PathBuf,
    pub config_path: Option<PathBuf>,
    pub hook_laws_dir: Option<PathBuf>,
    pub filter_laws: Vec<String>,
}

pub struct LoadedWorkspaceLaws {
    pub config: LawgiverConfig,
    pub law_set: DedupedLawSet,
    pub repo_config_path: Option<PathBuf>,
    /// Extractor IDs defined by the repository. Callers must opt in to execute them.
    pub untrusted_repo_extractors: BTreeSet<String>,
    /// Parameters from the selected configuration.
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
    pub config_manifest: Vec<SnapshotFileStat>,
    pub law_manifest: Vec<SnapshotFileStat>,
}

pub struct PolicyConfig {
    pub config: LawgiverConfig,
    pub untrusted_repo_extractors: BTreeSet<String>,
    config_path: Option<PathBuf>,
    repo_policy_dir: Option<PathBuf>,
}

fn repo_policy_dir(options: &LoadOptions) -> Option<PathBuf> {
    if options.hook_laws_dir.is_some() {
        return None;
    }
    let dir = options.repo_root.join(".lawgiver");
    (!crate::config::is_user_state_dir(&dir)).then_some(dir)
}

/// Load the selected policy's configuration without parsing its laws.
pub fn load_policy_config(options: &LoadOptions) -> Result<PolicyConfig, LawsError> {
    let repo_policy_dir = repo_policy_dir(options);
    let config_path = match (&options.hook_laws_dir, &options.config_path) {
        (Some(dir), _) => Some(dir.join("lawgiver.toml")).filter(|path| path.exists()),
        (None, Some(explicit)) => Some(explicit.clone()),
        (None, None) => repo_policy_dir.as_ref().and_then(|dir| {
            let root_cfg = options.repo_root.join("lawgiver.toml");
            if root_cfg.exists() {
                Some(root_cfg)
            } else {
                let dot_cfg = dir.join("lawgiver.toml");
                Some(dot_cfg).filter(|path| path.exists())
            }
        }),
    };

    let mut config = match &config_path {
        Some(path) => LawgiverConfig::load_from_file(path)?,
        None => LawgiverConfig::default(),
    };

    let untrusted_repo_extractors = if options.hook_laws_dir.is_none() {
        config.hooks = HooksConfig::default();
        config.extractors.keys().cloned().collect()
    } else {
        BTreeSet::new()
    };
    Ok(PolicyConfig {
        config,
        untrusted_repo_extractors,
        config_path,
        repo_policy_dir,
    })
}

/// Captures stat metadata for every config location and `.dl` file inspected by `load_workspace_laws`.
pub fn collect_law_and_config_manifest(options: &LoadOptions) -> LawConfigManifest {
    let repo_policy_dir = repo_policy_dir(options);
    let mut config_manifest = Vec::with_capacity(2);
    if let Some(dir) = &options.hook_laws_dir {
        let p = dir.join("lawgiver.toml");
        config_manifest.push(stat_snapshot_path(
            &p,
            format!("hook:{}", p.to_string_lossy()),
        ));
    } else if let Some(explicit) = &options.config_path {
        config_manifest.push(stat_snapshot_path(
            explicit,
            format!("explicit:{}", explicit.to_string_lossy()),
        ));
    } else if let Some(dir) = &repo_policy_dir {
        let root_cfg = options.repo_root.join("lawgiver.toml");
        config_manifest.push(stat_snapshot_path(
            &root_cfg,
            format!("repo-root:{}", root_cfg.to_string_lossy()),
        ));
        let dot_cfg = dir.join("lawgiver.toml");
        config_manifest.push(stat_snapshot_path(
            &dot_cfg,
            format!("repo-dot:{}", dot_cfg.to_string_lossy()),
        ));
    }

    let mut law_manifest = Vec::new();
    if let Some(dir) = &options.hook_laws_dir {
        collect_dl_dir_stats(dir, "hook:", true, &mut law_manifest);
    } else if let Some(dir) = repo_policy_dir {
        collect_dl_dir_stats(&dir.join("laws"), "repo:", false, &mut law_manifest);
    }

    LawConfigManifest {
        config_manifest,
        law_manifest,
    }
}

fn dl_entries(dir: &Path, direct: bool) -> walkdir::IntoIter {
    let walker = WalkDir::new(dir).follow_links(false);
    if direct {
        walker.min_depth(1).max_depth(1).into_iter()
    } else {
        walker.into_iter()
    }
}

fn collect_dl_dir_stats(dir: &Path, prefix: &str, direct: bool, out: &mut Vec<SnapshotFileStat>) {
    if !dir.exists() {
        return;
    }
    let mut files = Vec::new();
    for entry in dl_entries(dir, direct).flatten() {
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
    let policy = load_policy_config(options)?;
    let mut candidates = Vec::new();

    let layer = if let Some(laws_dir) = &options.hook_laws_dir {
        let laws = load_dl_dir(laws_dir, true)?;
        if laws.is_empty() {
            return Err(LawsError::Config {
                path: laws_dir.display().to_string(),
                message: "Hook policy must contain at least one .dl law.".into(),
            });
        }
        for (path, program) in laws {
            candidates.push(hook_candidate(&path, program));
        }
        LawLayer::Hook
    } else {
        if let Some(dir) = &policy.repo_policy_dir {
            for (path, program) in load_dl_dir(&dir.join("laws"), false)? {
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
        LawLayer::Repo
    };
    assemble_policy(
        policy,
        candidates,
        layer,
        &options.filter_laws,
        allow_repo_extractors,
    )
}

/// Parse a hook law file before applying directory-level configuration.
pub fn read_hook_law_file(path: &Path) -> Result<Vec<LoadedLaw>, LawsError> {
    Ok(read_dl_file(path)?
        .into_iter()
        .map(|program| hook_candidate(path, program))
        .collect())
}

fn hook_candidate(path: &Path, program: LawProgram) -> LoadedLaw {
    LoadedLaw {
        semantic_hash: semantic_hash(&program),
        locked: program.locked,
        program,
        layer: LawLayer::Hook,
        source_path: path.to_string_lossy().into_owned(),
        enabled: true,
    }
}

/// Assemble hook policy from cached, unmodified inputs.
pub fn assemble_hook_policy(
    laws_dir: &Path,
    config: LawgiverConfig,
    candidates: Vec<LoadedLaw>,
    filter_laws: &[String],
) -> Result<LoadedWorkspaceLaws, LawsError> {
    if candidates.is_empty() {
        return Err(LawsError::Config {
            path: laws_dir.display().to_string(),
            message: "Hook policy must contain at least one .dl law.".into(),
        });
    }
    assemble_policy(
        PolicyConfig {
            config,
            config_path: None,
            repo_policy_dir: None,
            untrusted_repo_extractors: BTreeSet::new(),
        },
        candidates,
        LawLayer::Hook,
        filter_laws,
        true,
    )
}

fn assemble_policy(
    policy: PolicyConfig,
    mut candidates: Vec<LoadedLaw>,
    layer: LawLayer,
    filter_laws: &[String],
    allow_repo_extractors: bool,
) -> Result<LoadedWorkspaceLaws, LawsError> {
    let PolicyConfig {
        config,
        config_path,
        untrusted_repo_extractors,
        ..
    } = policy;
    apply_overrides(&mut candidates, &config.laws, layer);

    // Optional explicit `-l <law>` filter.
    if !filter_laws.is_empty() {
        let allowed: BTreeSet<&str> = filter_laws.iter().map(String::as_str).collect();
        candidates.retain(|l| allowed.contains(l.program.id.as_str()));
    }

    let effective_params = config
        .laws
        .iter()
        .filter(|(_, rule)| !rule.params.is_empty())
        .map(|(id, rule)| {
            (
                id.clone(),
                rule.params
                    .iter()
                    .map(|(key, values)| (key.clone(), values.to_vec()))
                    .collect(),
            )
        })
        .collect();

    let law_set = deduplicate_laws(candidates);
    for law in &law_set.laws {
        validate_program(
            &law.program,
            &law.source_path,
            &config,
            (!allow_repo_extractors).then_some(&untrusted_repo_extractors),
        )?;
    }

    Ok(LoadedWorkspaceLaws {
        config,
        law_set,
        repo_config_path: (layer == LawLayer::Repo).then_some(config_path).flatten(),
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

/// Read and validate only the named law files, without policy discovery or configuration.
pub fn load_explicit_law_files(paths: &[PathBuf]) -> Result<DedupedLawSet, LawsError> {
    let mut laws = Vec::new();
    for path in paths {
        laws.extend(load_explicit_law_file(path)?);
    }
    Ok(deduplicate_laws(laws))
}

/// Load one explicit file without deduplicating across policy files.
pub fn load_explicit_law_file(path: &Path) -> Result<Vec<LoadedLaw>, LawsError> {
    let source_path = path.to_string_lossy().into_owned();
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("dl"))
        || !path.is_file()
    {
        return Err(LawsError::Io {
            path: source_path,
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "expected a .dl file"),
        });
    }
    let config = LawgiverConfig::default();
    read_dl_file(path)?
        .into_iter()
        .map(|program| {
            validate_program(&program, &source_path, &config, None)?;
            validate_payload_only(&program, &source_path, "isolated scans")?;
            Ok(LoadedLaw {
                semantic_hash: semantic_hash(&program),
                program,
                layer: LawLayer::Explicit,
                source_path: source_path.clone(),
                enabled: true,
                locked: false,
            })
        })
        .collect()
}

pub fn validate_payload_only(
    program: &LawProgram,
    path: &str,
    mode: &str,
) -> Result<(), LawsError> {
    if program.clauses.iter().flat_map(|c| &c.body).any(|literal| {
        matches!(
            literal,
            Literal::StringPred {
                op: StringPredOp::AncestorHas,
                ..
            }
        )
    }) {
        return Err(LawsError::InvalidRelation {
            path: path.into(),
            law_id: program.id.clone(),
            message: format!("`ancestor_has` is unavailable in {mode}."),
        });
    }
    Ok(())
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

fn apply_overrides(
    candidates: &mut [LoadedLaw],
    overrides: &BTreeMap<String, LawOverride>,
    override_layer: LawLayer,
) {
    for law in candidates.iter_mut() {
        let Some(ov) = overrides.get(&law.program.id) else {
            continue;
        };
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
            if override_layer == LawLayer::Hook {
                law.locked = locked;
            }
        }
    }
}

fn load_dl_dir(dir: &Path, direct: bool) -> Result<Vec<(PathBuf, LawProgram)>, LawsError> {
    if !direct && !dir.exists() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for entry in dl_entries(dir, direct) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) if direct => {
                return Err(LawsError::Config {
                    path: dir.display().to_string(),
                    message: err.to_string(),
                })
            }
            Err(_) => continue,
        };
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
    let load_one = |path: PathBuf| {
        let parsed = read_dl_file(&path)?;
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

fn read_dl_file(path: &Path) -> Result<Vec<LawProgram>, LawsError> {
    let raw = fs::read_to_string(path).map_err(|source| LawsError::Io {
        path: path.to_string_lossy().into_owned(),
        source,
    })?;
    parse_laws(&raw).map_err(|source| LawsError::Datalog {
        path: path.to_string_lossy().into_owned(),
        source,
    })
}
