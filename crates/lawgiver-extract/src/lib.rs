pub mod data_common;
pub mod external;
pub mod hook;
pub mod json_facts;
pub mod rust;
pub mod shell;
pub mod text;
pub mod toml_facts;
pub mod treesitter;
pub mod ts;
pub mod yaml_facts;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use globset::{Glob, GlobSet, GlobSetBuilder};
use lawgiver_core::cache::{CacheStats, FlatCache};
use lawgiver_core::extractor::{ExtractInput, Extractor};
use lawgiver_core::facts::{
    ColumnSpec, FactDatabase, FileFacts, RawFact, RawValue, RelationDomain, RelationKind,
    RelationScope, DOMAIN_CATALOG, ENGINE_PRODUCER_ID, ENGINE_RELATIONS, RELATION_CATALOG,
    REL_GIT_CHANGED_FILE, REL_GIT_CHANGED_LINE, REL_IMPORT, REL_IMPORT_CYCLE, REL_REPO_FILE,
    REL_SCC,
};
use lawgiver_core::graph::compute_import_sccs;
use lawgiver_core::{hash_bytes, normalize_rel_path, CoreError};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::external::ExternalExtractor;
use crate::hook::hook_extractor_info;
use crate::json_facts::JsonExtractor;
use crate::rust::RustExtractor;
use crate::text::TextExtractor;
use crate::toml_facts::TomlExtractor;
use crate::treesitter::{CExtractor, CSharpExtractor, CppExtractor, ScalaExtractor};
use crate::ts::TsExtractor;
use crate::yaml_facts::YamlExtractor;

const DEFAULT_IGNORED_DIRS: &[&str] = &[
    ".git",
    ".sd",
    ".lawgiver",
    "target",
    "node_modules",
    "dist",
    "build",
    ".next",
    "out",
    "coverage",
    ".turbo",
    ".venv",
    "__pycache__",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalExtractorSpec {
    pub id: String,
    #[serde(default = "default_ext_domain")]
    pub domain: RelationDomain,
    pub language: String,
    pub version: String,
    pub extensions: Vec<String>,
    #[serde(default)]
    pub emits: Vec<String>,
    pub command: Vec<String>,
    #[serde(default)]
    pub work_dir: Option<PathBuf>,
}

fn default_ext_domain() -> RelationDomain {
    RelationDomain::Code
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractorInfo {
    pub id: String,
    pub domain: RelationDomain,
    pub language: String,
    pub version: String,
    pub extensions: Vec<String>,
    pub emits: Vec<String>,
    pub external: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainSummary {
    pub id: RelationDomain,
    pub description: &'static str,
    pub extractors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelationCapability {
    pub name: &'static str,
    pub signature: String,
    pub domain: RelationDomain,
    pub scope: RelationScope,
    pub kind: RelationKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<&'static str>,
    pub columns: &'static [ColumnSpec],
    pub description: &'static str,
    pub supported_by: Vec<String>,
    pub missing_in: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityMatrix {
    pub domains: Vec<DomainSummary>,
    pub extractors: Vec<ExtractorInfo>,
    pub relations: Vec<RelationCapability>,
}

pub fn builtin_capability_matrix() -> CapabilityMatrix {
    let mut extractors = ExtractorRegistry::with_builtins().list();
    extractors.push(hook_extractor_info());
    build_capability_matrix(&extractors)
}

pub fn build_capability_matrix(extractors: &[ExtractorInfo]) -> CapabilityMatrix {
    let domains = DOMAIN_CATALOG
        .iter()
        .map(|d| {
            let mut ext_ids: Vec<String> = extractors
                .iter()
                .filter(|e| e.domain == d.id)
                .map(|e| e.id.clone())
                .collect();
            if d.id == RelationDomain::Workspace {
                ext_ids.insert(0, ENGINE_PRODUCER_ID.to_owned());
            }
            DomainSummary {
                id: d.id,
                description: d.description,
                extractors: ext_ids,
            }
        })
        .collect();

    let relations = RELATION_CATALOG
        .iter()
        .map(|spec| {
            let (supported_by, missing_in) = if ENGINE_RELATIONS.contains(&spec.name) {
                (vec![ENGINE_PRODUCER_ID.to_owned()], Vec::new())
            } else {
                match spec.scope {
                    RelationScope::Global => {
                        let file_extractors = extractors
                            .iter()
                            .filter(|e| e.domain != RelationDomain::Hook);
                        let mut supported = Vec::new();
                        let mut missing = Vec::new();
                        for ext in file_extractors {
                            if ext.emits.iter().any(|r| r == spec.name) {
                                supported.push(ext.id.clone());
                            } else {
                                missing.push(ext.id.clone());
                            }
                        }
                        (supported, missing)
                    }
                    RelationScope::CrossLanguage => {
                        let mut supported = Vec::new();
                        let mut missing = Vec::new();
                        for ext in extractors.iter().filter(|e| e.domain == spec.domain) {
                            if ext.emits.iter().any(|r| r == spec.name) {
                                supported.push(ext.id.clone());
                            } else {
                                missing.push(ext.id.clone());
                            }
                        }
                        (supported, missing)
                    }
                    RelationScope::LanguageSpecific => {
                        let mut supported = Vec::new();
                        let mut missing = Vec::new();
                        for ext in extractors {
                            let emits_it = ext.emits.iter().any(|r| r == spec.name);
                            if emits_it {
                                supported.push(ext.id.clone());
                            } else if spec.language == Some(ext.language.as_str()) {
                                missing.push(ext.id.clone());
                            }
                        }
                        (supported, missing)
                    }
                }
            };

            RelationCapability {
                name: spec.name,
                signature: spec.signature(),
                domain: spec.domain,
                scope: spec.scope,
                kind: spec.kind,
                language: spec.language,
                columns: spec.columns,
                description: spec.description,
                supported_by,
                missing_in,
            }
        })
        .collect();

    CapabilityMatrix {
        domains,
        extractors: extractors.to_vec(),
        relations,
    }
}

#[derive(Debug, Clone)]
pub struct LawDemand {
    pub lang: Option<String>,
    pub relations: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct ExtractOptions {
    pub exclude_globs: Vec<String>,
    pub use_cache: bool,
    pub max_file_bytes: u64,
    /// When `Some`, extract only files whose extractor satisfies at least one active law's
    /// `@lang` and EDB relation requirements. `None` extracts all recognized files.
    pub law_demands: Option<Vec<LawDemand>>,
    /// Optional git base ref (e.g. `origin/main` or a commit SHA) used to populate
    /// `git_changed_file` and `git_changed_line` across `<base>...HEAD` (plus working tree).
    pub git_base_ref: Option<String>,
    /// Optional explicit changed file paths (or `STATUS:path`) injected into `git_changed_file`
    /// for deterministic CI or offline drift-lock checks.
    pub changed_files: Vec<String>,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            exclude_globs: Vec::new(),
            use_cache: true,
            // 4 MiB cap skips generated bundles and binary-like huge text dumps safely.
            max_file_bytes: 4 * 1024 * 1024,
            law_demands: None,
            git_base_ref: None,
            changed_files: Vec::new(),
        }
    }
}

fn extractor_needed_for_path(
    extractor: &dyn Extractor,
    rel_path: &str,
    demands: &[LawDemand],
) -> bool {
    let langs = extractor.languages_for_path(rel_path);
    let emits = extractor.emits();
    demands.iter().any(|demand| {
        let lang_ok = match demand.lang.as_deref() {
            None => true,
            Some(req) => langs.contains(&req),
        };
        if !lang_ok {
            return false;
        }
        if emits.is_empty() || demand.relations.is_empty() {
            return true;
        }
        demand.relations.iter().any(|rel| {
            if emits.iter().any(|e| e == rel) {
                return true;
            }
            if (rel == REL_IMPORT_CYCLE || rel == REL_SCC) && emits.iter().any(|e| e == REL_IMPORT)
            {
                return true;
            }
            false
        })
    })
}

pub struct ExtractOutput {
    pub db: FactDatabase,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub cache_stats: CacheStats,
    pub languages_seen: Vec<String>,
}

pub struct ExtractorRegistry {
    extractors: Vec<(Arc<dyn Extractor>, bool)>,
}

impl ExtractorRegistry {
    pub fn with_builtins() -> Self {
        let mut registry = Self {
            extractors: Vec::new(),
        };
        registry.register_builtin(Arc::new(RustExtractor::new()));
        registry.register_builtin(Arc::new(TsExtractor::new()));
        registry.register_builtin(Arc::new(CExtractor::new()));
        registry.register_builtin(Arc::new(CppExtractor::new()));
        registry.register_builtin(Arc::new(CSharpExtractor::new()));
        registry.register_builtin(Arc::new(ScalaExtractor::new()));
        registry.register_builtin(Arc::new(TextExtractor::new()));
        registry.register_builtin(Arc::new(JsonExtractor::new()));
        registry.register_builtin(Arc::new(YamlExtractor::new()));
        registry.register_builtin(Arc::new(TomlExtractor::new()));
        registry
    }

    pub fn register_builtin(&mut self, extractor: Arc<dyn Extractor>) {
        self.extractors.push((extractor, false));
    }

    pub fn register_external(&mut self, spec: ExternalExtractorSpec) -> Result<(), CoreError> {
        let ext = ExternalExtractor::new(spec)?;
        self.extractors.push((Arc::new(ext), true));
        Ok(())
    }

    pub fn list(&self) -> Vec<ExtractorInfo> {
        self.extractors
            .iter()
            .map(|(ext, is_external)| ExtractorInfo {
                id: ext.id().to_owned(),
                domain: ext.domain(),
                language: ext.language().to_owned(),
                version: ext.version().to_owned(),
                extensions: ext.extensions().to_vec(),
                emits: ext.emits().to_vec(),
                external: *is_external,
            })
            .collect()
    }

    pub fn find_for_path(&self, rel_path: &str) -> Option<Arc<dyn Extractor>> {
        // External extractors registered later can override defaults if matching explicitly.
        for (ext, _) in self.extractors.iter().rev() {
            if ext.matches_path(rel_path) {
                return Some(Arc::clone(ext));
            }
        }
        None
    }

    pub fn extract_paths(
        &self,
        repo_root: &Path,
        targets: &[PathBuf],
        cache: Option<&FlatCache>,
        options: &ExtractOptions,
    ) -> Result<ExtractOutput, CoreError> {
        let exclude_set = build_globset(&options.exclude_globs)?;
        let candidate_files = collect_files(repo_root, targets, &exclude_set)?;

        let hits = AtomicUsize::new(0);
        let misses = AtomicUsize::new(0);
        let writes = AtomicUsize::new(0);
        let skipped = AtomicUsize::new(0);

        let per_file: Result<Vec<Option<FileFacts>>, CoreError> = candidate_files
            .par_iter()
            .map(|(abs_path, rel_path)| {
                let Some(extractor) = self.find_for_path(rel_path) else {
                    skipped.fetch_add(1, Ordering::Relaxed);
                    return Ok(None);
                };

                if let Some(demands) = &options.law_demands {
                    if !extractor_needed_for_path(extractor.as_ref(), rel_path, demands) {
                        skipped.fetch_add(1, Ordering::Relaxed);
                        return Ok(None);
                    }
                }

                let meta = match fs::metadata(abs_path) {
                    Ok(m) => m,
                    Err(_) => {
                        skipped.fetch_add(1, Ordering::Relaxed);
                        return Ok(None);
                    }
                };
                if !meta.is_file() || meta.len() > options.max_file_bytes {
                    skipped.fetch_add(1, Ordering::Relaxed);
                    return Ok(None);
                }

                let bytes = fs::read(abs_path)?;
                let Ok(source) = String::from_utf8(bytes) else {
                    skipped.fetch_add(1, Ordering::Relaxed);
                    return Ok(None);
                };
                let content_hash = hash_bytes(source.as_bytes());

                if options.use_cache {
                    if let Some(cache) = cache {
                        if let Some(cached) =
                            cache.get(&content_hash, extractor.id(), extractor.version(), rel_path)
                        {
                            hits.fetch_add(1, Ordering::Relaxed);
                            return Ok(Some(cached));
                        }
                    }
                }

                misses.fetch_add(1, Ordering::Relaxed);
                let input = ExtractInput {
                    rel_path,
                    abs_path,
                    source: &source,
                    content_hash: &content_hash,
                };
                let facts = extractor.extract(&input)?;
                let file_facts = FileFacts {
                    path: rel_path.clone(),
                    language: extractor.language().to_owned(),
                    extractor_id: extractor.id().to_owned(),
                    extractor_version: extractor.version().to_owned(),
                    content_hash,
                    facts,
                };
                if options.use_cache {
                    if let Some(cache) = cache {
                        if cache.put(&file_facts).is_ok() {
                            writes.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Ok(Some(file_facts))
            })
            .collect();

        let extracted = per_file?;
        let mut db = FactDatabase::new();
        let mut files_scanned = 0usize;
        let mut lang_set = std::collections::BTreeSet::new();

        for item in extracted.into_iter().flatten() {
            files_scanned += 1;
            lang_set.insert(item.language.clone());
            db.insert_file_facts(&item);
        }

        // Emit neutral `repo_file(RelPath)` facts only when active laws reference `repo_file`
        // (or when `law_demands` is unrestricted).
        let need_repo_file = match &options.law_demands {
            None => true,
            Some(demands) => demands
                .iter()
                .any(|d| d.relations.is_empty() || d.relations.contains(REL_REPO_FILE)),
        };
        if need_repo_file {
            if targets.is_empty() {
                for (_, rel_path) in &candidate_files {
                    db.insert_raw(&RawFact::new(REL_REPO_FILE, vec![RawValue::str(rel_path)]));
                }
            } else {
                let all_repo_files = collect_files(repo_root, &[], &exclude_set)?;
                for (_, rel_path) in &all_repo_files {
                    db.insert_raw(&RawFact::new(REL_REPO_FILE, vec![RawValue::str(rel_path)]));
                }
            }
        }

        let need_scc = match &options.law_demands {
            None => true,
            Some(demands) => demands.iter().any(|d| {
                d.relations.is_empty()
                    || d.relations.contains(REL_IMPORT_CYCLE)
                    || d.relations.contains(REL_SCC)
            }),
        };
        if need_scc {
            compute_import_sccs(&mut db);
        }

        let need_git_diff = options.git_base_ref.is_some()
            || !options.changed_files.is_empty()
            || match &options.law_demands {
                None => false,
                Some(demands) => demands.iter().any(|d| {
                    d.relations.contains(REL_GIT_CHANGED_FILE)
                        || d.relations.contains(REL_GIT_CHANGED_LINE)
                }),
            };
        if need_git_diff {
            extract_git_diff_facts_with_options(
                repo_root,
                options.git_base_ref.as_deref(),
                &options.changed_files,
                &mut db,
            )?;
        }

        Ok(ExtractOutput {
            db,
            files_scanned,
            files_skipped: skipped.load(Ordering::Relaxed),
            cache_stats: CacheStats {
                hits: hits.load(Ordering::Relaxed),
                misses: misses.load(Ordering::Relaxed),
                writes: writes.load(Ordering::Relaxed),
            },
            languages_seen: lang_set.into_iter().collect(),
        })
    }

    /// Extracts facts from in-memory `(rel_path, source)` fixtures for law unit tests (`lawgiver test`).
    pub fn extract_memory_files(&self, files: &[(&str, &str)]) -> Result<FactDatabase, CoreError> {
        let mut db = FactDatabase::new();
        for &(rel_path, source) in files {
            let norm = rel_path.replace('\\', "/");
            db.insert_raw(&RawFact::new(REL_REPO_FILE, vec![RawValue::str(&norm)]));
            if let Some(extractor) = self.find_for_path(&norm) {
                let content_hash = hash_bytes(source.as_bytes());
                let input = ExtractInput {
                    rel_path: &norm,
                    abs_path: Path::new(&norm),
                    source,
                    content_hash: &content_hash,
                };
                let facts = extractor.extract(&input)?;
                for fact in &facts {
                    db.insert_raw(fact);
                }
            }
        }
        compute_import_sccs(&mut db);
        Ok(db)
    }
}

fn build_globset(patterns: &[String]) -> Result<GlobSet, CoreError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = Glob::new(pat).map_err(|err| CoreError::Extract {
            path: pat.clone(),
            message: format!("invalid exclude glob: {err}"),
        })?;
        builder.add(glob);
    }
    builder.build().map_err(|err| CoreError::Extract {
        path: "<excludes>".into(),
        message: format!("failed to build exclude globset: {err}"),
    })
}

/// Extract `git_changed_file(File, Status)` and `git_changed_line(File, Line)` from the local git
/// working tree. Only invoked when at least one active law demands one of those relations.
pub fn extract_git_diff_facts(repo_root: &Path, db: &mut FactDatabase) {
    let _ = extract_git_diff_facts_with_options(repo_root, None, &[], db);
}

/// Extract `git_changed_file(File, Status)` and `git_changed_line(File, Line)` from an optional
/// base git ref (strictly resolved via `git merge-base <base> HEAD` and diffed against the
/// scanned working tree), local working-tree changes, and any caller-supplied changed file paths
/// (`path` or `STATUS:path`).
///
/// Fails closed with `CoreError::Extract` when an explicit `git_base_ref` is blank, cannot be
/// resolved, or shares no merge-base with `HEAD`, preventing PR drift-lock laws from passing
/// silently on shallow checkouts, unrelated histories, or typos.
pub fn extract_git_diff_facts_with_options(
    repo_root: &Path,
    git_base_ref: Option<&str>,
    extra_changed_files: &[String],
    db: &mut FactDatabase,
) -> Result<(), CoreError> {
    for raw_entry in extra_changed_files {
        if let Some((status, clean)) = parse_and_normalize_changed_file_entry(raw_entry) {
            db.insert_raw(&RawFact::new(
                REL_GIT_CHANGED_FILE,
                vec![RawValue::str(clean), RawValue::str(status)],
            ));
        }
    }

    if let Some(raw_base) = git_base_ref {
        let base_ref = raw_base.trim();
        if base_ref.is_empty() {
            return Err(CoreError::Extract {
                path: String::new(),
                message: "explicit git base ref (`-r`) cannot be blank".into(),
            });
        }
        let merge_base = resolve_git_merge_base(repo_root, base_ref)?;

        // Diff directly from merge-base to the scanned working tree with explicit prefixes and
        // unquoted paths so committed PR changes and local edits produce exact worktree line numbers.
        let name_status_bytes = run_git_checked(
            repo_root,
            &[
                "-c",
                "core.quotepath=false",
                "diff",
                "--name-status",
                "-z",
                &merge_base,
            ],
            base_ref,
        )?;
        ingest_nul_name_status(&name_status_bytes, db);

        let diff_patch_bytes = run_git_checked(
            repo_root,
            &[
                "-c",
                "core.quotepath=false",
                "diff",
                "--no-ext-diff",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                "-U0",
                &merge_base,
            ],
            base_ref,
        )?;
        let diff_patch = String::from_utf8_lossy(&diff_patch_bytes);
        ingest_unified_diff_lines(&diff_patch, db);

        // Also capture untracked (`??`) files in the working tree.
        if let Ok(output) = std::process::Command::new("git")
            .args(["status", "--porcelain", "-uall", "-z"])
            .current_dir(repo_root)
            .output()
        {
            if output.status.success() {
                ingest_nul_porcelain_status(&output.stdout, db, true);
            }
        }
    } else {
        if let Ok(output) = std::process::Command::new("git")
            .args(["status", "--porcelain", "-uall", "-z"])
            .current_dir(repo_root)
            .output()
        {
            if output.status.success() {
                ingest_nul_porcelain_status(&output.stdout, db, false);
            }
        }

        if let Ok(output) = std::process::Command::new("git")
            .args([
                "-c",
                "core.quotepath=false",
                "diff",
                "--no-ext-diff",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                "-U0",
                "HEAD",
            ])
            .current_dir(repo_root)
            .output()
        {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                ingest_unified_diff_lines(&stdout, db);
            }
        }
    }

    Ok(())
}

/// Parses an explicit changed-file entry (`path` or `STATUS:path`) into `(status, normalized_path)`.
/// Shared between `lawgiver enforce -G` and `lawgiver test` `changed_files` fixtures.
pub fn parse_and_normalize_changed_file_entry(entry: &str) -> Option<(&str, String)> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (status, raw_path) = parse_changed_file_entry(trimmed);
    let clean = normalize_repo_rel_path(raw_path);
    if clean.is_empty() {
        None
    } else {
        Some((status, clean))
    }
}

pub fn parse_changed_file_entry(entry: &str) -> (&str, &str) {
    if let Some((prefix, rest)) = entry.split_once(':') {
        if matches!(prefix, "A" | "M" | "D" | "R" | "?") && !rest.is_empty() {
            return (prefix, rest);
        }
    }
    ("M", entry)
}

fn normalize_repo_rel_path(raw: &str) -> String {
    raw.trim()
        .trim_matches('"')
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_owned()
}

fn resolve_git_merge_base(repo_root: &Path, base_ref: &str) -> Result<String, CoreError> {
    let bytes = run_git_checked(repo_root, &["merge-base", base_ref, "HEAD"], base_ref)?;
    let sha = String::from_utf8_lossy(&bytes).trim().to_owned();
    if sha.is_empty() {
        return Err(CoreError::Extract {
            path: base_ref.to_owned(),
            message: format!("failed to establish merge-base between `{base_ref}` and HEAD"),
        });
    }
    Ok(sha)
}

fn run_git_checked(repo_root: &Path, args: &[&str], base_ref: &str) -> Result<Vec<u8>, CoreError> {
    let output = std::process::Command::new("git")
        .args(args)
        .current_dir(repo_root)
        .output()
        .map_err(|err| CoreError::Extract {
            path: base_ref.to_owned(),
            message: format!("failed to invoke git for base ref `{base_ref}`: {err}"),
        })?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(CoreError::Extract {
            path: base_ref.to_owned(),
            message: format!(
                "failed to resolve git diff against base ref `{base_ref}`: {}",
                if stderr.is_empty() {
                    "git exited non-zero"
                } else {
                    &stderr
                }
            ),
        })
    }
}

fn ingest_nul_name_status(bytes: &[u8], db: &mut FactDatabase) {
    let mut iter = bytes.split(|&b| b == 0).filter(|tok| !tok.is_empty());
    while let Some(code_bytes) = iter.next() {
        let code = String::from_utf8_lossy(code_bytes);
        let status = match code.as_bytes().first().copied() {
            Some(b'A') => "A",
            Some(b'D') => "D",
            Some(b'R') => "R",
            Some(b'C') => "A",
            Some(b'M') => "M",
            _ => "M",
        };
        // For renames/copies (`R100\0old\0new\0`), consume old path and record new path.
        let path_bytes = if code.starts_with('R') || code.starts_with('C') {
            let _old = iter.next();
            iter.next()
        } else {
            iter.next()
        };
        if let Some(pb) = path_bytes {
            let clean = String::from_utf8_lossy(pb)
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_owned();
            if !clean.is_empty() {
                db.insert_raw(&RawFact::new(
                    REL_GIT_CHANGED_FILE,
                    vec![RawValue::str(clean), RawValue::str(status)],
                ));
            }
        }
    }
}

fn ingest_nul_porcelain_status(bytes: &[u8], db: &mut FactDatabase, untracked_only: bool) {
    let mut iter = bytes.split(|&b| b == 0).filter(|tok| !tok.is_empty());
    while let Some(record) = iter.next() {
        if record.len() < 4 {
            continue;
        }
        let x = record[0] as char;
        let y = record[1] as char;
        let status = if x == '?' && y == '?' {
            "?"
        } else if x == 'R' || y == 'R' {
            "R"
        } else if x == 'D' || y == 'D' {
            "D"
        } else if x == 'A' || y == 'A' {
            "A"
        } else {
            "M"
        };
        // In `git status --porcelain -z`, renames/copies emit `XY new_path\0old_path\0`.
        if x == 'R' || y == 'R' || x == 'C' || y == 'C' {
            let _old = iter.next();
        }
        if untracked_only && status != "?" {
            continue;
        }
        let clean = String::from_utf8_lossy(&record[3..])
            .replace('\\', "/")
            .trim_start_matches("./")
            .to_owned();
        if !clean.is_empty() {
            db.insert_raw(&RawFact::new(
                REL_GIT_CHANGED_FILE,
                vec![RawValue::str(clean), RawValue::str(status)],
            ));
        }
    }
}

/// Decodes a Git C-quoted path (`"..."` with `\\`, `\"`, `\t`, `\n`, `\r`, and `\ooo` octal UTF-8).
fn unquote_git_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if !(trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"')) {
        return trimmed.to_owned();
    }
    let inner = &trimmed.as_bytes()[1..trimmed.len() - 1];
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0;
    while i < inner.len() {
        if inner[i] == b'\\' && i + 1 < inner.len() {
            i += 1;
            match inner[i] {
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'a' => out.push(0x07),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0C),
                b'v' => out.push(0x0B),
                b'0'..=b'3' if i + 2 < inner.len() => {
                    let d0 = inner[i].wrapping_sub(b'0');
                    let d1 = inner[i + 1].wrapping_sub(b'0');
                    let d2 = inner[i + 2].wrapping_sub(b'0');
                    if d1 < 8 && d2 < 8 {
                        out.push((d0 << 6) | (d1 << 3) | d2);
                        i += 2;
                    } else {
                        out.push(inner[i]);
                    }
                }
                other => out.push(other),
            }
        } else {
            out.push(inner[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn ingest_unified_diff_lines(patch: &str, db: &mut FactDatabase) {
    let mut current_file: Option<String> = None;
    let mut current_new_line: i64 = 0;
    let mut remaining_old: i64 = 0;
    let mut remaining_new: i64 = 0;

    for line in patch.lines() {
        if remaining_old > 0 || remaining_new > 0 {
            if line.starts_with('+') {
                if let Some(file) = current_file.as_deref() {
                    db.insert_raw(&RawFact::new(
                        REL_GIT_CHANGED_LINE,
                        vec![RawValue::str(file), RawValue::Int(current_new_line)],
                    ));
                }
                current_new_line += 1;
                remaining_new = (remaining_new - 1).max(0);
                continue;
            }
            if line.starts_with('-') {
                remaining_old = (remaining_old - 1).max(0);
                continue;
            }
            if line.starts_with(' ') || line.is_empty() {
                current_new_line += 1;
                remaining_old = (remaining_old - 1).max(0);
                remaining_new = (remaining_new - 1).max(0);
                continue;
            }
            if line.starts_with("\\ ") {
                continue;
            }
            remaining_old = 0;
            remaining_new = 0;
        }

        if let Some(rest) = line.strip_prefix("+++ ") {
            let trimmed = rest.trim();
            if trimmed == "/dev/null" {
                current_file = None;
            } else {
                // Unquote C-escaped Git paths BEFORE stripping the `b/` prefix.
                let unquoted = unquote_git_path(trimmed);
                let path = unquoted.strip_prefix("b/").unwrap_or(&unquoted);
                let clean = path.replace('\\', "/").trim_start_matches("./").to_owned();
                current_file = if clean.is_empty() { None } else { Some(clean) };
            }
            continue;
        }
        if line.starts_with("@@ ") {
            if let Some((old_count, new_start, new_count)) = parse_unified_hunk_ranges(line) {
                remaining_old = old_count;
                remaining_new = new_count;
                current_new_line = new_start;
            }
        }
    }
}

fn parse_unified_hunk_ranges(header: &str) -> Option<(i64, i64, i64)> {
    // Format: `@@ -old_start[,old_count] +new_start[,new_count] @@ ...`
    let after_open = header.strip_prefix("@@ ")?;
    let mut tokens = after_open.split_whitespace();
    let old_tok = tokens.next()?.strip_prefix('-')?;
    let new_tok = tokens.next()?.strip_prefix('+')?;
    let (_, old_count) = parse_hunk_span(old_tok)?;
    let (new_start, new_count) = parse_hunk_span(new_tok)?;
    Some((old_count.max(0), new_start, new_count.max(0)))
}

fn parse_hunk_span(token: &str) -> Option<(i64, i64)> {
    let (start_str, count_str) = match token.split_once(',') {
        Some((s, c)) => (s, Some(c)),
        None => (token, None),
    };
    let start: i64 = start_str.parse().ok()?;
    let count: i64 = match count_str {
        Some(c) => c.parse().ok()?,
        None => 1,
    };
    Some((start, count))
}

fn collect_files(
    repo_root: &Path,
    targets: &[PathBuf],
    exclude_set: &GlobSet,
) -> Result<Vec<(PathBuf, String)>, CoreError> {
    let roots: Vec<PathBuf> = if targets.is_empty() {
        vec![repo_root.to_path_buf()]
    } else {
        targets
            .iter()
            .map(|p| {
                if p.is_absolute() {
                    p.clone()
                } else {
                    repo_root.join(p)
                }
            })
            .collect()
    };

    let mut seen = std::collections::BTreeSet::new();
    let mut results = Vec::new();

    for target in roots {
        if !target.exists() {
            return Err(CoreError::Extract {
                path: target.to_string_lossy().to_string(),
                message: "target path does not exist".into(),
            });
        }
        if target.is_file() {
            let rel = make_rel_path(repo_root, &target);
            if !exclude_set.is_match(&rel) && seen.insert(rel.clone()) {
                results.push((target, rel));
            }
            continue;
        }

        for entry in WalkDir::new(&target)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                if e.file_type().is_dir() {
                    let name = e.file_name().to_string_lossy();
                    return !DEFAULT_IGNORED_DIRS.iter().any(|ignored| *ignored == name);
                }
                true
            })
        {
            let Ok(entry) = entry else {
                continue;
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let abs = entry.into_path();
            let rel = make_rel_path(repo_root, &abs);
            if exclude_set.is_match(&rel) {
                continue;
            }
            if seen.insert(rel.clone()) {
                results.push((abs, rel));
            }
        }
    }

    results.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(results)
}

fn make_rel_path(repo_root: &Path, abs: &Path) -> String {
    match abs.strip_prefix(repo_root) {
        Ok(rel) => normalize_rel_path(rel),
        Err(_) => normalize_rel_path(abs),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use lawgiver_core::extractor::{ExtractInput, Extractor};
    use lawgiver_core::facts::{relation_spec, RELATION_CATALOG};

    use crate::hook::{extract_hook_payload, hook_extractor_info};
    use crate::json_facts::JsonExtractor;
    use crate::rust::RustExtractor;
    use crate::text::TextExtractor;
    use crate::toml_facts::TomlExtractor;
    use crate::treesitter::{CExtractor, CSharpExtractor, CppExtractor, ScalaExtractor};
    use crate::ts::TsExtractor;
    use crate::yaml_facts::YamlExtractor;
    use crate::{builtin_capability_matrix, ExtractOptions, ExtractorRegistry, LawDemand};

    fn assert_extractor_coverage(ext: &dyn Extractor, rel_path: &str, samples: &[&str]) {
        let declared: BTreeSet<&str> = ext.emits().iter().map(String::as_str).collect();
        for rel in &declared {
            assert!(
                relation_spec(rel).is_some(),
                "extractor `{}` declares uncataloged relation `{rel}`",
                ext.id()
            );
        }

        let mut observed = BTreeSet::new();
        for source in samples {
            let facts = ext
                .extract(&ExtractInput {
                    rel_path,
                    abs_path: Path::new(rel_path),
                    source,
                    content_hash: "test",
                })
                .expect("extract sample");
            for f in facts {
                assert!(
                    relation_spec(&f.relation).is_some(),
                    "extractor `{}` emitted uncataloged relation `{}`",
                    ext.id(),
                    f.relation
                );
                assert!(
                    declared.contains(f.relation.as_str()),
                    "extractor `{}` emitted undeclared relation `{}`",
                    ext.id(),
                    f.relation
                );
                observed.insert(f.relation);
            }
        }

        for rel in &declared {
            assert!(
                observed.contains(*rel),
                "extractor `{}` declared `{rel}` in emits() but sample did not emit it",
                ext.id()
            );
        }
    }

    #[test]
    fn builtin_extractors_match_declared_emits_and_relation_catalog() {
        let rust_sample = r#"
// a normal comment
pub use crate::inner::*;
use std::fmt;
mod child;

#[allow(dead_code)]
const LIMIT: usize = 10;

pub struct Sample {
    pub value: usize,
}

pub async fn run() -> () {
    let label = "hello";
    println!("{}", label);
    for _ in 0..2 {
        let _ = helper(label);
        let _ = label.len();
        let _ = async_step().await;
    }
    unsafe {
        let _ = 1;
    }
}

async fn async_step() -> usize {
    1
}

fn helper(s: &str) -> usize {
    s.len()
}

#[test]
#[ignore]
fn skipped_test() {}
"#;
        assert_extractor_coverage(&RustExtractor::new(), "src/lib.rs", &[rust_sample]);

        let ts_sample = r#"
// eslint-disable-next-line no-console
import { foo } from "./foo";
import { spawn } from "node:child_process";

export async function render(items: string[]) {
    const label = "hi";
    for (const item of items) {
        await foo(item);
        spawn("node");
        window.location.reload();
    }
    return <Button kind="primary">{label}</Button>;
}

it.skip("ignored case", () => {
    render([]);
});
"#;
        assert_extractor_coverage(&TsExtractor::new(), "src/App.tsx", &[ts_sample]);

        let c_sample = r#"
#include <stdio.h>
#pragma warning(disable: 4996)

struct Widget {
    int (*run)(int);
};

__attribute__((unused))
void test_widget(struct Widget *w) {
    // NOLINT
    for (int i = 0; i < 2; i++) {
        printf("hello\n");
        w->run(i);
    }
}

void DISABLED_old_case(void) {}
"#;
        assert_extractor_coverage(&CExtractor::new(), "src/widget.c", &[c_sample]);

        let cpp_sample = r#"
#include <string>

class Service {
public:
    [[nodiscard]] int run() {
        // NOLINTNEXTLINE
        for (int i = 0; i < 2; i++) {
            log("ok");
            co_await worker.step();
        }
        return 0;
    }
};

TEST(ServiceSuite, Works) {
    log("test");
}

TEST(ServiceSuite, DISABLED_Flaky) {}
"#;
        assert_extractor_coverage(&CppExtractor::new(), "src/service.cpp", &[cpp_sample]);

        let csharp_sample = r#"
using System;
#pragma warning disable CS0168

public class Demo {
    [Fact]
    public async Task RunsCleanly() {
        // regular comment
        for (var i = 0; i < 2; i++) {
            Console.WriteLine("hi");
            await Helper();
        }
    }

    [Fact(Skip = "pending")]
    public void SkippedCase() {}

    private Task Helper() { return Task.CompletedTask; }
}
"#;
        assert_extractor_coverage(&CSharpExtractor::new(), "src/Demo.cs", &[csharp_sample]);

        let scala_sample = r#"
import scala.util.Try

object Demo {
  // scalafix:ok
  @nowarn
  def run(): Unit = {
    val msg = "hi"
    for (i <- 1 to 2) {
      println(msg)
      msg.length()
    }
  }

  test("works") {
    run()
  }

  ignore("skipped") {
    run()
  }
}
"#;
        assert_extractor_coverage(&ScalaExtractor::new(), "src/Demo.scala", &[scala_sample]);

        let md_sample = "---\nname: demo\n---\n# Title\n\nSee [guide](./docs/guide.md) and run `cargo test`.\n\n```bash\ncargo test\n```\n";
        let md_bad_fm = "---\nname: demo\n# unclosed frontmatter\n";
        assert_extractor_coverage(&TextExtractor::new(), "README.md", &[md_sample, md_bad_fm]);

        assert_extractor_coverage(
            &JsonExtractor::new(),
            "data.json",
            &[
                r#"{"name":"lawgiver","ok":true,"items":[1,2]}"#,
                "{invalid json",
            ],
        );

        assert_extractor_coverage(
            &YamlExtractor::new(),
            "workflow.yml",
            &[
                "defaults: &base\n  timeout: 10\nitems:\n  - one\n  - two\n",
                "bad: [unclosed\n",
            ],
        );

        assert_extractor_coverage(
            &TomlExtractor::new(),
            "Cargo.toml",
            &[
                "[package]\nname = \"demo\"\nkeywords = [\"a\", \"b\"]\n",
                "[broken\nname = \"oops\"\n",
            ],
        );

        let hook_info = hook_extractor_info();
        let hook_declared: BTreeSet<&str> = hook_info.emits.iter().map(String::as_str).collect();
        let hook_db = extract_hook_payload(
            r#"{"hookEventName":"PreToolUse","toolName":"powershell","workingDirectory":".","sessionId":"s1","sessionEdited":["src/lib.rs"],"sessionTestRun":[{"command":"cargo test","status":"ok"}],"toolArgs":{"command":"git status | sh && eval \"echo ok\"","path":"src/lib.rs"}}"#,
            None,
        )
        .expect("hook extract");
        let hook_observed: BTreeSet<&str> = hook_db.relation_names().into_iter().collect();
        assert_eq!(hook_observed, hook_declared);
        for rel in &hook_observed {
            assert!(relation_spec(rel).is_some());
        }
    }

    #[test]
    fn capability_matrix_covers_every_catalog_relation_and_surfaces_gaps() {
        let matrix = builtin_capability_matrix();
        assert_eq!(matrix.domains.len(), 5);
        assert_eq!(matrix.extractors.len(), 11);
        assert_eq!(matrix.relations.len(), RELATION_CATALOG.len());

        for rel_name in [
            "data_value",
            "data_doc",
            "data_field",
            "data_array_item",
            "data_scalar",
            "data_parse_error",
        ] {
            let rel = matrix
                .relations
                .iter()
                .find(|r| r.name == rel_name)
                .unwrap_or_else(|| panic!("missing data relation `{rel_name}`"));
            assert_eq!(
                rel.supported_by,
                vec!["json-manifest", "yaml-manifest", "toml-manifest"]
            );
            assert!(rel.missing_in.is_empty());
        }

        for rel in &matrix.relations {
            assert!(
                !rel.supported_by.is_empty(),
                "catalog relation `{}` has no built-in producer",
                rel.name
            );
        }

        let test_fn = matrix
            .relations
            .iter()
            .find(|r| r.name == "test_fn")
            .expect("test_fn");
        assert_eq!(
            test_fn.supported_by,
            vec!["rust-syn", "c-ts", "cpp-ts", "csharp-ts", "scala-ts"]
        );
        assert_eq!(test_fn.missing_in, vec!["ts-oxc"]);

        let attr = matrix
            .relations
            .iter()
            .find(|r| r.name == "attr")
            .expect("attr");
        assert_eq!(
            attr.supported_by,
            vec!["rust-syn", "c-ts", "cpp-ts", "csharp-ts", "scala-ts"]
        );
        assert_eq!(attr.missing_in, vec!["ts-oxc"]);

        let suppression = matrix
            .relations
            .iter()
            .find(|r| r.name == "suppression")
            .expect("suppression");
        assert_eq!(
            suppression.supported_by,
            vec![
                "rust-syn",
                "ts-oxc",
                "c-ts",
                "cpp-ts",
                "csharp-ts",
                "scala-ts"
            ]
        );
        assert!(suppression.missing_in.is_empty());

        for rel_name in [
            "export",
            "import_symbol",
            "fn_meta",
            "loop_stmt",
            "loop_call",
        ] {
            let rel = matrix
                .relations
                .iter()
                .find(|r| r.name == rel_name)
                .unwrap_or_else(|| panic!("missing relation `{rel_name}`"));
            assert_eq!(
                rel.supported_by,
                vec![
                    "rust-syn",
                    "ts-oxc",
                    "c-ts",
                    "cpp-ts",
                    "csharp-ts",
                    "scala-ts"
                ]
            );
            assert!(rel.missing_in.is_empty());
        }

        let await_in_loop = matrix
            .relations
            .iter()
            .find(|r| r.name == "await_in_loop")
            .expect("await_in_loop");
        assert_eq!(
            await_in_loop.supported_by,
            vec!["rust-syn", "ts-oxc", "cpp-ts", "csharp-ts"]
        );
        assert_eq!(await_in_loop.missing_in, vec!["c-ts", "scala-ts"]);
    }

    #[test]
    fn law_demands_skip_unrequested_languages_and_route_dot_h_to_c_and_cpp() {
        let dir =
            std::env::temp_dir().join(format!("lawgiver-extract-filter-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("main.rs"), "fn main() {}\n").expect("write rs");
        std::fs::write(dir.join("mod.c"), "void f(void) {}\n").expect("write c");
        std::fs::write(dir.join("api.h"), "int api(void);\n").expect("write h");
        std::fs::write(dir.join("impl.cpp"), "int impl() { return 1; }\n").expect("write cpp");
        std::fs::write(dir.join("App.cs"), "class App {}\n").expect("write cs");
        std::fs::write(dir.join("Main.scala"), "object Main {}\n").expect("write scala");

        let registry = ExtractorRegistry::with_builtins();

        // Only @lang rust active: skips C, C++, .h, C#, Scala.
        let rust_only = registry
            .extract_paths(
                &dir,
                &[],
                None,
                &ExtractOptions {
                    use_cache: false,
                    law_demands: Some(vec![LawDemand {
                        lang: Some("rust".into()),
                        relations: BTreeSet::from(["def".into()]),
                    }]),
                    ..ExtractOptions::default()
                },
            )
            .expect("extract rust only");
        assert_eq!(rust_only.files_scanned, 1);
        assert_eq!(rust_only.languages_seen, vec!["rust"]);

        // Only @lang c active: extracts mod.c AND api.h, skips impl.cpp, main.rs, App.cs, Main.scala.
        let c_only = registry
            .extract_paths(
                &dir,
                &[],
                None,
                &ExtractOptions {
                    use_cache: false,
                    law_demands: Some(vec![LawDemand {
                        lang: Some("c".into()),
                        relations: BTreeSet::from(["def".into()]),
                    }]),
                    ..ExtractOptions::default()
                },
            )
            .expect("extract c only");
        assert_eq!(c_only.files_scanned, 2);

        // Only @lang cpp active: extracts api.h AND impl.cpp, skips mod.c, main.rs, App.cs, Main.scala.
        let cpp_only = registry
            .extract_paths(
                &dir,
                &[],
                None,
                &ExtractOptions {
                    use_cache: false,
                    law_demands: Some(vec![LawDemand {
                        lang: Some("cpp".into()),
                        relations: BTreeSet::from(["def".into()]),
                    }]),
                    ..ExtractOptions::default()
                },
            )
            .expect("extract cpp only");
        assert_eq!(cpp_only.files_scanned, 2);
        assert_eq!(cpp_only.languages_seen, vec!["cpp"]);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
