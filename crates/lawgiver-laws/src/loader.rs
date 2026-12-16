use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use lawgiver_core::cache::{stat_snapshot_path, SnapshotFileStat};
use lawgiver_core::finding::LawLayer;
use lawgiver_datalog::canonical::semantic_hash;
use lawgiver_datalog::parser::parse_laws;
use walkdir::WalkDir;

use crate::config::{default_user_dir, LawOverride, LawgiverConfig};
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
}

/// Stat manifest covering every config file and `.dl` law file that affects `load_workspace_laws`.
#[derive(Debug, Clone)]
pub struct LawConfigManifest {
    pub user_dir: PathBuf,
    pub config_manifest: Vec<SnapshotFileStat>,
    pub law_manifest: Vec<SnapshotFileStat>,
}

/// Loads only the merged `lawgiver.toml` configuration (without parsing `.dl` files) so callers
/// can resolve `cache_dir`, `exclude`, and external extractor configuration before probing caches.
pub fn load_early_config(options: &LoadOptions) -> Result<(PathBuf, LawgiverConfig), LawsError> {
    let user_dir = options.user_dir.clone().unwrap_or_else(default_user_dir);
    let user_config = if options.include_user_laws {
        LawgiverConfig::load_optional(&user_dir.join("lawgiver.toml"))?
    } else {
        None
    };

    let repo_config_path = match &options.config_path {
        Some(explicit) => Some(explicit.clone()),
        None => {
            let root_cfg = options.repo_root.join("lawgiver.toml");
            let dot_cfg = options.repo_root.join(".lawgiver").join("lawgiver.toml");
            if root_cfg.exists() {
                Some(root_cfg)
            } else if dot_cfg.exists() {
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

    Ok((
        user_dir,
        merge_configs(user_config.as_ref(), repo_config.as_ref()),
    ))
}

/// Captures stat metadata for every config location and `.dl` file inspected by `load_workspace_laws`.
pub fn collect_law_and_config_manifest(options: &LoadOptions) -> LawConfigManifest {
    let user_dir = options.user_dir.clone().unwrap_or_else(default_user_dir);
    let mut config_manifest = Vec::with_capacity(3);
    if options.include_user_laws {
        let p = user_dir.join("lawgiver.toml");
        config_manifest.push(stat_snapshot_path(&p, format!("user:{}", p.to_string_lossy())));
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
            let dot_cfg = options.repo_root.join(".lawgiver").join("lawgiver.toml");
            config_manifest.push(stat_snapshot_path(
                &root_cfg,
                format!("repo-root:{}", root_cfg.to_string_lossy()),
            ));
            config_manifest.push(stat_snapshot_path(
                &dot_cfg,
                format!("repo-dot:{}", dot_cfg.to_string_lossy()),
            ));
        }
    }

    let mut law_manifest = Vec::new();
    if options.include_user_laws {
        collect_dl_dir_stats(&user_dir.join("laws"), "user:", &mut law_manifest);
    }
    collect_dl_dir_stats(
        &options.repo_root.join(".lawgiver").join("laws"),
        "repo:",
        &mut law_manifest,
    );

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
    let user_dir = options.user_dir.clone().unwrap_or_else(default_user_dir);
    let user_config = if options.include_user_laws {
        LawgiverConfig::load_optional(&user_dir.join("lawgiver.toml"))?
    } else {
        None
    };

    let repo_config_path = match &options.config_path {
        Some(explicit) => Some(explicit.clone()),
        None => {
            let root_cfg = options.repo_root.join("lawgiver.toml");
            let dot_cfg = options.repo_root.join(".lawgiver").join("lawgiver.toml");
            if root_cfg.exists() {
                Some(root_cfg)
            } else if dot_cfg.exists() {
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

    let merged_config = merge_configs(user_config.as_ref(), repo_config.as_ref());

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

    if let Some(rcfg) = &repo_config {
        apply_overrides(&mut candidates, &rcfg.laws, LawLayer::Repo);
    }

    // Optional explicit `-l <law>` filter.
    if !options.filter_laws.is_empty() {
        let allowed: BTreeSet<&str> = options.filter_laws.iter().map(String::as_str).collect();
        candidates.retain(|l| allowed.contains(l.program.id.as_str()));
    }

    // Every extractor declared in a repository's lawgiver.toml requires explicit `-X` opt-in.
    // Personal extractors run with cwd = user_dir so a scanned repository can never hijack relative scripts.
    let mut untrusted_repo_extractors = BTreeSet::new();
    if let Some(rcfg) = &repo_config {
        for id in rcfg.extractors.keys() {
            untrusted_repo_extractors.insert(id.clone());
        }
    }

    let law_set = deduplicate_laws(candidates);

    Ok(LoadedWorkspaceLaws {
        config: merged_config,
        law_set,
        repo_config_path,
        user_dir,
        untrusted_repo_extractors,
    })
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
        laws,
        extractors,
    }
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
            continue;
        }
        if let Some(enabled) = ov.enabled {
            law.enabled = enabled;
        }
        if let Some(severity) = ov.severity {
            law.program.severity = severity;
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
    let load_one = |path: PathBuf| -> Result<(PathBuf, Vec<lawgiver_datalog::ast::LawProgram>), LawsError> {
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
