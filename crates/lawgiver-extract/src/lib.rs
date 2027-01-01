#[cfg(any(feature = "json", feature = "toml", feature = "yaml"))]
pub mod data_common;
pub mod external;
mod git_index;
pub mod hook;
#[cfg(feature = "json")]
pub mod json_facts;
mod jsonc;
#[cfg(feature = "rust")]
pub mod rust;
pub mod shell;
#[cfg(any(
    feature = "rust",
    feature = "typescript",
    feature = "c",
    feature = "cpp",
    feature = "csharp",
    feature = "scala"
))]
mod source;
mod source_graph;
#[cfg(feature = "text")]
pub mod text;
#[cfg(feature = "toml")]
pub mod toml_facts;
#[cfg(any(feature = "c", feature = "cpp", feature = "csharp", feature = "scala"))]
pub mod treesitter;
#[cfg(feature = "typescript")]
pub mod ts;
#[cfg(feature = "yaml")]
pub mod yaml_facts;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use globset::{Glob, GlobSet, GlobSetBuilder};
use lawgiver_core::cache::{
    decode_workspace_snapshot_header, encode_workspace_snapshot_with_git, snapshot_stat_matches,
    stat_snapshot_path, CacheStats, CachedGitStatus, FlatCache, SnapshotFileStat,
    WorkspaceSnapshotHeader, WorkspaceSnapshotInput,
};
use lawgiver_core::extractor::{ExtractInput, Extractor, FactSink, TestContextSites};
use lawgiver_core::facts::{
    relation_has_file_col0, ColumnSpec, FactDatabase, FactRelation, FactValue, FileFacts, RawFact,
    RawValue, RelationDomain, RelationKind, RelationScope, DOMAIN_CATALOG, ENGINE_PRODUCER_ID,
    ENGINE_RELATIONS, RELATION_CATALOG, REL_CALL, REL_CALL_EDGE, REL_DATA_VALUE,
    REL_DIR_ENTRY_COUNT, REL_FILE, REL_GIT_BASE_DATA_VALUE, REL_GIT_CHANGED_FILE,
    REL_GIT_CHANGED_LINE, REL_IMPORT, REL_IMPORT_CYCLE, REL_IMPORT_CYCLE_REPRESENTATIVE,
    REL_IMPORT_RESOLUTION, REL_IMPORT_RESOLVED, REL_IMPORT_TYPE, REL_REPO_FILE, REL_SCC,
    REL_SOURCE_COVERAGE, REL_SOURCE_REFERENCE, REL_TEST_CONTEXT, SOURCE_RELATIONS,
};
use lawgiver_core::graph::{compute_dir_entry_counts, compute_import_graph, PathAliasRule};
use lawgiver_core::intern::StringInterner;
use lawgiver_core::schema::CACHE_SCHEMA_VERSION;
use lawgiver_core::{hash_bytes, normalize_rel_path, CoreError};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::external::ExternalExtractor;
use crate::hook::hook_extractor_info;
#[cfg(feature = "json")]
use crate::json_facts::JsonExtractor;
#[cfg(feature = "rust")]
use crate::rust::RustExtractor;
#[cfg(feature = "text")]
use crate::text::TextExtractor;
#[cfg(feature = "toml")]
use crate::toml_facts::TomlExtractor;
#[cfg(feature = "c")]
use crate::treesitter::CExtractor;
#[cfg(feature = "csharp")]
use crate::treesitter::CSharpExtractor;
#[cfg(feature = "cpp")]
use crate::treesitter::CppExtractor;
#[cfg(feature = "scala")]
use crate::treesitter::ScalaExtractor;
#[cfg(feature = "typescript")]
use crate::ts::TsExtractor;
#[cfg(feature = "yaml")]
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

/// Static column-0 (`File`) path filter supplied by the caller for one relation.
#[derive(Clone)]
pub struct RelationPathFilter {
    /// Canonical deterministic fingerprint hashed into `workspace_snapshot_key`.
    pub fingerprint: String,
    /// Returns true if `rel_path` may satisfy at least one rule referencing this relation.
    pub matcher: Arc<dyn Fn(&str) -> bool + Send + Sync>,
}

impl std::fmt::Debug for RelationPathFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelationPathFilter")
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

#[derive(Debug, Clone, Default)]
pub struct LawDemand {
    pub lang: Option<String>,
    pub relations: BTreeSet<String>,
    /// Optional per-relation static path filters. Absent relations are unconstrained.
    pub relation_filters: BTreeMap<String, RelationPathFilter>,
    /// The `Callee` values of `call` that this law can use. `None` means any value.
    pub callee_filter: Option<RelationPathFilter>,
    /// Defaults to all supported positions for an unrestricted `test_context` lookup.
    pub test_context_sites: TestContextSites,
}

impl LawDemand {
    fn matches_path(&self, relation: &str, path: &str) -> bool {
        self.relation_filters
            .get(relation)
            .is_none_or(|filter| (filter.matcher)(path))
    }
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
    /// When `true`, record fine-grained extraction sub-phase timings for `-z`/`-Z` perf traces.
    pub collect_timings: bool,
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
            collect_timings: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExtractPhaseSample {
    pub name: &'static str,
    pub duration: std::time::Duration,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtractorPathNeed {
    Skip,
    FileFactOnly,
    Full,
}

fn demands_need_git(demands: Option<&[LawDemand]>) -> bool {
    demands.is_none_or(|list| {
        list.iter().any(|demand| {
            demand.relations.is_empty()
                || [
                    REL_GIT_CHANGED_FILE,
                    REL_GIT_CHANGED_LINE,
                    REL_GIT_BASE_DATA_VALUE,
                ]
                .iter()
                .any(|rel| demand.relations.contains(*rel))
        })
    })
}

/// Group consumers once. A missing demand list is the unrestricted extraction API.
struct ExtractionPlan<'a> {
    all: bool,
    wildcards: Vec<&'a LawDemand>,
    consumers: BTreeMap<&'a str, Vec<&'a LawDemand>>,
}

impl<'a> ExtractionPlan<'a> {
    fn new(demands: Option<&'a [LawDemand]>) -> Self {
        let mut plan = Self {
            all: demands.is_none(),
            wildcards: Vec::new(),
            consumers: BTreeMap::new(),
        };
        for demand in demands.unwrap_or_default() {
            if demand.relations.is_empty() {
                plan.wildcards.push(demand);
            }
            for rel in &demand.relations {
                plan.consumers.entry(rel).or_default().push(demand);
            }
        }
        plan
    }

    fn needs(&self, relation: &str) -> bool {
        self.all || !self.wildcards.is_empty() || self.consumers.contains_key(relation)
    }

    fn needs_global_path(&self, relation: &str, path: &str) -> bool {
        // A global relation's File column is not restricted by the law's language.
        self.all
            || !self.wildcards.is_empty()
            || self
                .consumers
                .get(relation)
                .is_some_and(|consumers| consumers.iter().any(|d| d.matches_path(relation, path)))
    }

    fn graph(&self) -> bool {
        self.needs(REL_IMPORT_RESOLVED)
            || self.needs(REL_IMPORT_RESOLUTION)
            || self.needs(REL_IMPORT_CYCLE)
            || self.needs(REL_IMPORT_CYCLE_REPRESENTATIVE)
            || self.needs(REL_SCC)
    }

    fn for_file(&self, extractor: &dyn Extractor, path: &str) -> FilePlan<'a> {
        let langs = extractor.languages_for_path(path);
        let applies = |d: &LawDemand| d.lang.as_deref().is_none_or(|lang| langs.contains(&lang));
        let mut file = FilePlan {
            all: self.all || self.wildcards.iter().any(|d| applies(d)),
            relations: Vec::new(),
            callees: None,
            test_context_sites: TestContextSites::NONE,
        };
        if file.all {
            return file;
        }
        let emits = extractor.emits();
        let produces = |rel: &str| emits.is_empty() || emits.iter().any(|e| e == rel);
        for (&rel, consumers) in &self.consumers {
            if matches!(rel, REL_SOURCE_REFERENCE | REL_SOURCE_COVERAGE) {
                // Paths on a result never restrict the set of possible callers.
                if produces("source_unit") && consumers.iter().any(|d| applies(d)) {
                    file.relations.push("source_unit");
                    if rel == REL_SOURCE_REFERENCE {
                        file.relations.extend(["source_symbol", "source_mention"]);
                    }
                }
                continue;
            }
            if matches!(
                rel,
                REL_IMPORT_CYCLE | REL_IMPORT_CYCLE_REPRESENTATIVE | REL_SCC
            ) {
                // Neither the result path nor its language constrains intermediate vertices.
                if produces(REL_IMPORT) {
                    file.relations.push(REL_IMPORT);
                    if produces(REL_IMPORT_TYPE) {
                        file.relations.push(REL_IMPORT_TYPE);
                    }
                }
                continue;
            }
            if matches!(rel, REL_IMPORT_RESOLVED | REL_IMPORT_RESOLUTION) {
                if produces(REL_IMPORT) && consumers.iter().any(|d| applies(d)) {
                    file.relations.push(REL_IMPORT);
                }
                continue;
            }
            if !produces(rel) {
                continue;
            }
            let mut matched = consumers
                .iter()
                .copied()
                .filter(|d| applies(d) && d.matches_path(rel, path))
                .peekable();
            if matched.peek().is_some() {
                file.relations.push(rel);
                if rel == REL_CALL {
                    file.callees = matched.map(|d| d.callee_filter.as_ref()).collect();
                } else if rel == REL_TEST_CONTEXT {
                    for demand in matched {
                        file.test_context_sites =
                            file.test_context_sites.union(demand.test_context_sites);
                    }
                }
            }
        }
        file
    }
}

struct FilePlan<'a> {
    all: bool,
    relations: Vec<&'a str>,
    callees: Option<Vec<&'a RelationPathFilter>>,
    test_context_sites: TestContextSites,
}

impl FilePlan<'_> {
    fn need(&self) -> ExtractorPathNeed {
        if self.all || self.relations.iter().any(|&r| r != REL_FILE) {
            ExtractorPathNeed::Full
        } else if self.relations.is_empty() {
            ExtractorPathNeed::Skip
        } else {
            ExtractorPathNeed::FileFactOnly
        }
    }

    fn extract(
        &self,
        extractor: &dyn Extractor,
        input: &ExtractInput<'_>,
        rows: Option<&mut FactDatabase>,
    ) -> Result<Vec<RawFact>, CoreError> {
        // File identity also drives @lang filtering and incremental snapshot accounting.
        let needed = |rel: &str| self.all || rel == REL_FILE || self.relations.contains(&rel);
        let mut facts = if self.all {
            FactSink::all()
        } else {
            FactSink::new(&needed).with_test_context_sites(self.test_context_sites)
        };
        let keep;
        if let Some(filters) = &self.callees {
            keep = |callee: &str| filters.iter().any(|filter| (filter.matcher)(callee));
            facts = facts.with_callee_filter(&keep);
        }
        if let Some(rows) = rows {
            if self.all || self.relations.iter().any(|r| SOURCE_RELATIONS.contains(r)) {
                facts = facts.with_database(rows);
            }
        }
        extractor.extract(input, &mut facts)?;
        Ok(facts.into_facts())
    }

    /// Key targeted entries by actual coverage, not by law IDs or the whole workspace plan.
    fn cache_version(&self, version: &str) -> String {
        if self.all {
            return version.to_owned();
        }
        let mut hash = blake3::Hasher::new();
        for rel in &self.relations {
            hash.update(&(rel.len() as u64).to_le_bytes());
            hash.update(rel.as_bytes());
            if *rel == REL_TEST_CONTEXT {
                hash.update(&[self.test_context_sites.bits()]);
            }
        }
        if let Some(filters) = &self.callees {
            hash.update(b"\xff");
            let mut keys: Vec<_> = filters.iter().map(|f| f.fingerprint.as_str()).collect();
            keys.sort_unstable();
            keys.dedup();
            for key in keys {
                hash.update(&(key.len() as u64).to_le_bytes());
                hash.update(key.as_bytes());
            }
        }
        format!("{version}:{}", hash.finalize().to_hex())
    }
}

/// Neutral workspace manifest and git-metadata snapshot emitted by `extract_paths` so callers
/// (such as a CLI findings cache) can validate whether workspace inputs changed without decoding
/// the full `FactDatabase`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceValidationState {
    pub written_at_secs: u64,
    pub snapshot_key: String,
    pub exclude_globs: Vec<String>,
    pub file_manifest: Vec<SnapshotFileStat>,
    pub extra_manifest: Vec<SnapshotFileStat>,
    pub need_git_diff: bool,
    pub need_git_changed_line: bool,
    pub git_status: Option<CachedGitStatus>,
}

/// Result of validating a `WorkspaceValidationState` against the live workspace.
/// On a miss, returns the already-completed `WalkOutput` so callers do not walk twice.
pub enum WorkspaceValidationOutcome {
    Hit,
    Miss { walk: WalkOutput },
}

/// Preloaded workspace snapshot bytes and decoded header ready to pass into
/// `ExtractorRegistry::extract_paths_with_preloaded`.
pub struct PreloadedSnapshot {
    bytes: Vec<u8>,
    header: WorkspaceSnapshotHeader,
}

/// Preloads a workspace snapshot from `cache` by key (bytes + header only).
pub fn preload_snapshot_for_key(cache: &FlatCache, key: &str) -> Option<PreloadedSnapshot> {
    let (bytes, header) = preload_workspace_snapshot(cache, key)?;
    Some(PreloadedSnapshot { bytes, header })
}

/// Walks the workspace files once using `exclude_globs`, returning a `WalkOutput` that can be
/// validated against a `WorkspaceValidationState` and reused directly by
/// `ExtractorRegistry::extract_paths_with_preloaded` on a cache miss.
pub fn walk_workspace_files(
    repo_root: &Path,
    exclude_globs: &[String],
) -> Result<WalkOutput, CoreError> {
    let exclude_set = build_globset(exclude_globs)?;
    let dir_prune_set = build_dir_prune_globset(exclude_globs)?;
    collect_files_with_walk(repo_root, &[], &exclude_set, &dir_prune_set)
}

/// Validates an already-completed `WalkOutput` against `state` strictly before `safe_cutoff_secs`.
pub fn validate_workspace_state_with_walk(
    repo_root: &Path,
    state: &WorkspaceValidationState,
    walk: &WalkOutput,
    safe_cutoff_secs: u64,
    collect_timings: bool,
) -> (bool, Vec<ExtractPhaseSample>) {
    let mut timings = Vec::new();
    let extras_valid = state.extra_manifest.iter().all(|expected| {
        let abs = repo_root.join(&expected.rel_path);
        snapshot_entry_matches(&abs, expected, safe_cutoff_secs)
    });
    if !extras_valid || state.file_manifest.len() != walk.files.len() {
        return (false, timings);
    }

    let files_valid =
        walk.files
            .iter()
            .zip(state.file_manifest.iter())
            .all(|(candidate, expected)| {
                candidate.rel_path == expected.rel_path
                    && snapshot_stat_matches(&candidate.stat, expected, safe_cutoff_secs)
            });
    if !files_valid {
        return (false, timings);
    }

    if state.need_git_diff {
        let t_gv = collect_timings.then(std::time::Instant::now);
        let git_hit = state.git_status.as_ref().is_some_and(|cached_git| {
            git_index::validate_cached_git_status(
                repo_root,
                cached_git,
                walk,
                state.need_git_changed_line,
                safe_cutoff_secs,
            )
        });
        if let Some(t0) = t_gv {
            timings.push(ExtractPhaseSample {
                name: "findings.validate_git",
                duration: t0.elapsed(),
                detail: Some(if git_hit { "hit" } else { "miss" }.to_owned()),
            });
        }
        if !git_hit {
            return (false, timings);
        }
    }

    (true, timings)
}

/// Validates whether the live workspace files, extra manifests, and (when demanded) git status
/// match `state` strictly before `safe_cutoff_secs`.
pub fn validate_workspace_state(
    repo_root: &Path,
    state: &WorkspaceValidationState,
    safe_cutoff_secs: u64,
    collect_timings: bool,
) -> Result<(WorkspaceValidationOutcome, Vec<ExtractPhaseSample>), CoreError> {
    let mut timings = Vec::new();
    let t_walk = collect_timings.then(std::time::Instant::now);
    let walk = walk_workspace_files(repo_root, &state.exclude_globs)?;
    if let Some(t0) = t_walk {
        timings.push(ExtractPhaseSample {
            name: "findings.walk",
            duration: t0.elapsed(),
            detail: Some(format!("{} files", walk.files.len())),
        });
    }
    let (hit, mut val_timings) = validate_workspace_state_with_walk(
        repo_root,
        state,
        &walk,
        safe_cutoff_secs,
        collect_timings,
    );
    timings.append(&mut val_timings);
    if hit {
        Ok((WorkspaceValidationOutcome::Hit, timings))
    } else {
        Ok((WorkspaceValidationOutcome::Miss { walk }, timings))
    }
}

fn strip_git_payloads(g: &CachedGitStatus) -> CachedGitStatus {
    CachedGitStatus {
        includes_unified_diff: g.includes_unified_diff,
        git_meta_manifest: g.git_meta_manifest.clone(),
        tracked_extra_manifest: g.tracked_extra_manifest.clone(),
        skipped_dirs: g.skipped_dirs.clone(),
        skipped_files: g.skipped_files.clone(),
        ignored_symlinks: g.ignored_symlinks.clone(),
        unignored_extra_roots: g.unignored_extra_roots.clone(),
        ignored_extra_dirs: g.ignored_extra_dirs.clone(),
        unignored_extra_files: g.unignored_extra_files.clone(),
        porcelain_nul: Vec::new(),
        unified_diff: Vec::new(),
    }
}

pub struct ExtractOutput {
    pub db: FactDatabase,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub cache_stats: CacheStats,
    pub languages_seen: Vec<String>,
    pub timings: Vec<ExtractPhaseSample>,
    pub validation: Option<WorkspaceValidationState>,
}

pub struct ExtractorRegistry {
    extractors: Vec<(Arc<dyn Extractor>, bool)>,
}

impl ExtractorRegistry {
    /// Tags this build can emit, including secondary tags on shared extensions.
    pub fn builtin_languages() -> &'static BTreeSet<String> {
        static TAGS: std::sync::LazyLock<BTreeSet<String>> = std::sync::LazyLock::new(|| {
            let mut tags = BTreeSet::from([hook_extractor_info().language]);
            for (ext, _) in ExtractorRegistry::with_builtins().extractors {
                tags.extend(ext.language_tags().into_iter().map(str::to_owned));
            }
            tags
        });
        &TAGS
    }

    pub fn with_builtins() -> Self {
        Self {
            extractors: vec![
                #[cfg(feature = "rust")]
                (Arc::new(RustExtractor::new()), false),
                #[cfg(feature = "typescript")]
                (Arc::new(TsExtractor::new()), false),
                #[cfg(feature = "c")]
                (Arc::new(CExtractor::new()), false),
                #[cfg(feature = "cpp")]
                (Arc::new(CppExtractor::new()), false),
                #[cfg(feature = "csharp")]
                (Arc::new(CSharpExtractor::new()), false),
                #[cfg(feature = "scala")]
                (Arc::new(ScalaExtractor::new()), false),
                #[cfg(feature = "text")]
                (Arc::new(TextExtractor::new()), false),
                #[cfg(feature = "json")]
                (Arc::new(JsonExtractor::new()), false),
                #[cfg(feature = "yaml")]
                (Arc::new(YamlExtractor::new()), false),
                #[cfg(feature = "toml")]
                (Arc::new(TomlExtractor::new()), false),
            ],
        }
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
        self.extract_paths_with_preloaded(repo_root, targets, cache, options, None, None)
    }

    pub fn extract_paths_with_preloaded(
        &self,
        repo_root: &Path,
        targets: &[PathBuf],
        cache: Option<&FlatCache>,
        options: &ExtractOptions,
        pre_walk: Option<WalkOutput>,
        preloaded_snapshot: Option<(String, PreloadedSnapshot)>,
    ) -> Result<ExtractOutput, CoreError> {
        let has_git_options = options.git_base_ref.is_some() || !options.changed_files.is_empty();
        if !has_git_options || demands_need_git(options.law_demands.as_deref()) {
            return self.extract_paths_for_options(
                repo_root,
                targets,
                cache,
                options,
                pre_walk,
                preloaded_snapshot,
            );
        }
        // No law reads what the git options would load, so this is an ordinary scan. A wrong base
        // ref must still be an error, not a silent pass.
        let without_git = ExtractOptions {
            git_base_ref: None,
            changed_files: Vec::new(),
            ..options.clone()
        };
        std::thread::scope(|scope| {
            let ref_check = options
                .git_base_ref
                .as_deref()
                .map(|base_ref| scope.spawn(move || check_git_base_ref(repo_root, base_ref)));
            let output = self.extract_paths_for_options(
                repo_root,
                targets,
                cache,
                &without_git,
                pre_walk,
                preloaded_snapshot,
            );
            if let Some(handle) = ref_check {
                match handle.join() {
                    Ok(checked) => checked?,
                    Err(panic) => std::panic::resume_unwind(panic),
                }
            }
            output
        })
    }

    fn extract_paths_for_options(
        &self,
        repo_root: &Path,
        targets: &[PathBuf],
        cache: Option<&FlatCache>,
        options: &ExtractOptions,
        pre_walk: Option<WalkOutput>,
        preloaded_snapshot: Option<(String, PreloadedSnapshot)>,
    ) -> Result<ExtractOutput, CoreError> {
        let collect_timings = options.collect_timings;
        let mut timings: Vec<ExtractPhaseSample> = Vec::new();
        let t_setup = collect_timings.then(std::time::Instant::now);

        let exclude_set = build_globset(&options.exclude_globs)?;
        let dir_prune_set = build_dir_prune_globset(&options.exclude_globs)?;

        let plan = ExtractionPlan::new(options.law_demands.as_deref());
        let need_scc = plan.graph();
        let need_dir_entry_count = plan.needs(REL_DIR_ENTRY_COUNT);
        let need_repo_file = need_scc || plan.needs(REL_REPO_FILE);

        let need_base_data = if plan.all {
            options.git_base_ref.is_some()
        } else {
            plan.needs(REL_GIT_BASE_DATA_VALUE)
        };
        let extract_base_data = |db: &mut FactDatabase, collected: &CollectedGitDiff| {
            if !need_base_data {
                return Ok(());
            }
            self.extract_git_base_data_for_plan(
                repo_root,
                collected.merge_base.as_deref(),
                &plan,
                db,
            )
        };

        let need_git_changed_line = match &options.law_demands {
            None => options.git_base_ref.is_some(),
            Some(demands) => demands
                .iter()
                .any(|d| d.relations.is_empty() || d.relations.contains(REL_GIT_CHANGED_LINE)),
        };

        let need_git_diff = need_base_data
            || need_git_changed_line
            || options.git_base_ref.is_some()
            || !options.changed_files.is_empty()
            || match &options.law_demands {
                None => false,
                Some(demands) => demands
                    .iter()
                    .any(|d| d.relations.contains(REL_GIT_CHANGED_FILE)),
            };

        // Fast path: when scanning the whole workspace with caching enabled, try loading a
        // stat-validated, pre-interned and pre-sorted FactDatabase snapshot before touching
        // per-file source reads, blake3 hashing, or postcard caches.
        let snapshot_key = if options.use_cache && targets.is_empty() && cache.is_some() {
            Some(self.workspace_snapshot_key(
                options,
                need_scc,
                need_repo_file,
                need_dir_entry_count,
            ))
        } else {
            None
        };

        let snapshot_started = SystemTime::now();
        if let Some(t0) = t_setup {
            timings.push(ExtractPhaseSample {
                name: "extract.setup",
                duration: t0.elapsed(),
                detail: None,
            });
        }

        // Fast path for whole-workspace cached scans without an explicit `-r` base ref:
        // overlap reading the workspace snapshot + decoding its header with the parallel
        // directory walk, then validate manifests and `.git/index` before spawning `git.exe`.
        let snapshot_started_secs = snapshot_started
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // Git runs on its own thread, so that a scan without a usable snapshot can parse files
        // while git works. Dropping the handle after an early error only detaches a read-only query.
        let spawn_git_diff = || {
            let repo_root = repo_root.to_path_buf();
            let base_ref = options.git_base_ref.clone();
            std::thread::spawn(move || {
                collect_git_diff_raw(&repo_root, base_ref.as_deref(), need_git_changed_line)
            })
        };
        let (walk, pending_git_diff) = if snapshot_key.is_some() && options.git_base_ref.is_none() {
            let matching_preloaded = preloaded_snapshot.and_then(|(k, p)| {
                if snapshot_key.as_deref() == Some(k.as_str()) {
                    Some((p.bytes, p.header))
                } else {
                    None
                }
            });
            let (walk_res, preloaded_snap) = match (pre_walk, matching_preloaded) {
                (Some(walk), Some(snap)) => (Ok(walk), Some(snap)),
                (Some(walk), None) => {
                    let t_pre = collect_timings.then(std::time::Instant::now);
                    let snap = snapshot_key
                        .as_deref()
                        .and_then(|key| preload_workspace_snapshot(cache?, key));
                    if let Some(t0) = t_pre {
                        timings.push(ExtractPhaseSample {
                            name: "extract.preload_only",
                            duration: t0.elapsed(),
                            detail: None,
                        });
                    }
                    (Ok(walk), snap)
                }
                (None, Some(snap)) => {
                    let t_w = collect_timings.then(std::time::Instant::now);
                    let w =
                        collect_files_with_walk(repo_root, targets, &exclude_set, &dir_prune_set);
                    if let Some(t0) = t_w {
                        timings.push(ExtractPhaseSample {
                            name: "extract.walk_only",
                            duration: t0.elapsed(),
                            detail: None,
                        });
                    }
                    (w, Some(snap))
                }
                (None, None) => {
                    let t_par = collect_timings.then(std::time::Instant::now);
                    let mut walk_dur = std::time::Duration::ZERO;
                    let mut preload_dur = std::time::Duration::ZERO;
                    let (walk_res, preloaded_snap) = std::thread::scope(|scope| {
                        let snap_handle = scope.spawn(|| {
                            let t0 = collect_timings.then(std::time::Instant::now);
                            let res = snapshot_key
                                .as_deref()
                                .and_then(|key| preload_workspace_snapshot(cache?, key));
                            let elapsed = t0.map(|t| t.elapsed()).unwrap_or_default();
                            (res, elapsed)
                        });
                        let tw = collect_timings.then(std::time::Instant::now);
                        let walk_res = collect_files_with_walk(
                            repo_root,
                            targets,
                            &exclude_set,
                            &dir_prune_set,
                        );
                        if let Some(t) = tw {
                            walk_dur = t.elapsed();
                        }
                        let (snap_opt, p_elapsed) = snap_handle
                            .join()
                            .ok()
                            .unwrap_or((None, std::time::Duration::ZERO));
                        preload_dur = p_elapsed;
                        (walk_res, snap_opt)
                    });
                    if let Some(t0) = t_par {
                        timings.push(ExtractPhaseSample {
                            name: "extract.walk_and_preload",
                            duration: t0.elapsed(),
                            detail: Some(format!(
                                "walk={:.2}ms preload={:.2}ms",
                                walk_dur.as_secs_f64() * 1000.0,
                                preload_dur.as_secs_f64() * 1000.0,
                            )),
                        });
                    }
                    (walk_res, preloaded_snap)
                }
            };
            let walk = walk_res?;
            let t_cls = collect_timings.then(std::time::Instant::now);
            let need_call_edge = plan.needs(REL_CALL_EDGE);
            let snap_outcome = match preloaded_snap {
                Some((bytes, header)) => classify_preloaded_snapshot(
                    bytes,
                    header,
                    repo_root,
                    &walk.files,
                    !need_call_edge,
                ),
                None => PreloadedSnapshotOutcome::FullRebuild,
            };
            if let Some(t0) = t_cls {
                let detail = match &snap_outcome {
                    PreloadedSnapshotOutcome::ExactHit(_) => "exact_hit".to_owned(),
                    PreloadedSnapshotOutcome::Patchable(p) => format!(
                        "patchable(+{} ~{} -{})",
                        p.added_indices.len(),
                        p.modified_indices.len(),
                        p.removed_paths.len()
                    ),
                    PreloadedSnapshotOutcome::FullRebuild => "full_rebuild".to_owned(),
                };
                timings.push(ExtractPhaseSample {
                    name: "extract.classify",
                    duration: t0.elapsed(),
                    detail: Some(detail),
                });
            }

            match snap_outcome {
                PreloadedSnapshotOutcome::ExactHit(snap) => {
                    if !need_git_diff {
                        let validation =
                            snapshot_key
                                .as_ref()
                                .map(|snap_key| WorkspaceValidationState {
                                    written_at_secs: snap.header.written_at_secs,
                                    snapshot_key: snap_key.clone(),
                                    exclude_globs: options.exclude_globs.clone(),
                                    file_manifest: snap.header.file_manifest.clone(),
                                    extra_manifest: snap.header.extra_manifest.clone(),
                                    need_git_diff: false,
                                    need_git_changed_line: false,
                                    git_status: None,
                                });
                        if let Some((db, files_scanned, files_skipped, languages_seen)) =
                            decode_workspace_snapshot_body(snap, collect_timings, &mut timings)
                        {
                            return Ok(ExtractOutput {
                                db,
                                files_scanned,
                                files_skipped,
                                cache_stats: CacheStats {
                                    hits: files_scanned,
                                    misses: 0,
                                    writes: 0,
                                },
                                languages_seen,
                                timings,
                                validation,
                            });
                        }
                    } else if let Some(cached_git) = {
                        let t_gv = collect_timings.then(std::time::Instant::now);
                        let res = snap.header.git_status.as_ref().filter(|g| {
                            git_index::validate_cached_git_status(
                                repo_root,
                                g,
                                &walk,
                                need_git_changed_line,
                                snap.safe_cutoff,
                            )
                        });
                        if let Some(t0) = t_gv {
                            timings.push(ExtractPhaseSample {
                                name: "extract.validate_git",
                                duration: t0.elapsed(),
                                detail: Some(if res.is_some() { "hit" } else { "miss" }.to_owned()),
                            });
                        }
                        res
                    } {
                        let collected = CollectedGitDiff {
                            merge_base: None,
                            name_status_nul: None,
                            porcelain_nul: Some((cached_git.porcelain_nul.clone(), false)),
                            unified_diff: need_git_changed_line
                                .then(|| cached_git.unified_diff.clone()),
                        };
                        let validation =
                            snapshot_key
                                .as_ref()
                                .map(|snap_key| WorkspaceValidationState {
                                    written_at_secs: snap.header.written_at_secs,
                                    snapshot_key: snap_key.clone(),
                                    exclude_globs: options.exclude_globs.clone(),
                                    file_manifest: snap.header.file_manifest.clone(),
                                    extra_manifest: snap.header.extra_manifest.clone(),
                                    need_git_diff,
                                    need_git_changed_line,
                                    git_status: Some(strip_git_payloads(cached_git)),
                                });
                        if let Some((mut db, files_scanned, files_skipped, languages_seen)) =
                            decode_workspace_snapshot_body(snap, collect_timings, &mut timings)
                        {
                            let t_apply = collect_timings.then(std::time::Instant::now);
                            apply_collected_git_diff(&options.changed_files, &collected, &mut db);
                            if let Some(t0) = t_apply {
                                timings.push(ExtractPhaseSample {
                                    name: "extract.apply_git",
                                    duration: t0.elapsed(),
                                    detail: None,
                                });
                            }
                            extract_base_data(&mut db, &collected)?;
                            return Ok(ExtractOutput {
                                db,
                                files_scanned,
                                files_skipped,
                                cache_stats: CacheStats {
                                    hits: files_scanned,
                                    misses: 0,
                                    writes: 0,
                                },
                                languages_seen,
                                timings,
                                validation,
                            });
                        }
                    } else {
                        // Workspace FactDatabase is fresh, only git status needs refreshing:
                        // overlap snapshot body decode with live git status/diff, then persist
                        // the refreshed CachedGitStatus so subsequent runs skip `git.exe`.
                        let refresh_manifest = snap.header.file_manifest.clone();
                        let refresh_extra = snap.header.extra_manifest.clone();
                        let prev_git_status = snap.header.git_status.clone();
                        let prev_safe_cutoff = snap.safe_cutoff;
                        let (decoded_opt, git_res) = std::thread::scope(|scope| {
                            let git_handle = scope.spawn(|| {
                                collect_git_diff_raw(repo_root, None, need_git_changed_line)
                            });
                            let decoded =
                                decode_workspace_snapshot_body(snap, collect_timings, &mut timings);
                            let git_res = git_worker_result(git_handle.join());
                            (decoded, git_res)
                        });
                        let collected = git_res?;
                        if let Some((mut db, files_scanned, files_skipped, languages_seen)) =
                            decoded_opt
                        {
                            let mut refreshed_git_validation = None;
                            if let (Some(cache), Some(ref snap_key)) = (cache, &snapshot_key) {
                                let fresh_git = build_git_status_for_snapshot(
                                    repo_root,
                                    &walk,
                                    need_git_changed_line,
                                    &collected,
                                    prev_git_status.as_ref().map(|g| (g, prev_safe_cutoff)),
                                    || git_index::find_unignored_extras(repo_root, &walk),
                                );
                                if let Some(ref cached_git) = fresh_git {
                                    refreshed_git_validation = Some(strip_git_payloads(cached_git));
                                    let t_enc = collect_timings.then(std::time::Instant::now);
                                    let encoded = encode_workspace_snapshot_with_git(
                                        WorkspaceSnapshotInput {
                                            written_at: snapshot_started,
                                            files_scanned,
                                            files_skipped,
                                            languages_seen: &languages_seen,
                                            file_manifest: &refresh_manifest,
                                            extra_manifest: &refresh_extra,
                                            git_status: Some(cached_git),
                                        },
                                        &db,
                                    );
                                    let t_wr = collect_timings.then(std::time::Instant::now);
                                    let _ = cache.write_snapshot_bytes(snap_key, &encoded);
                                    if let (Some(t0), Some(tw)) = (t_enc, t_wr) {
                                        timings.push(ExtractPhaseSample {
                                            name: "extract.encode_snapshot",
                                            duration: t0.elapsed(),
                                            detail: Some(format!(
                                                "bytes={}KB encode={:.2}ms write={:.2}ms",
                                                encoded.len() / 1024,
                                                tw.duration_since(t0).as_secs_f64() * 1000.0,
                                                tw.elapsed().as_secs_f64() * 1000.0,
                                            )),
                                        });
                                    }
                                }
                            }
                            apply_collected_git_diff(&options.changed_files, &collected, &mut db);
                            extract_base_data(&mut db, &collected)?;
                            let validation =
                                snapshot_key
                                    .as_ref()
                                    .map(|snap_key| WorkspaceValidationState {
                                        written_at_secs: snapshot_started_secs,
                                        snapshot_key: snap_key.clone(),
                                        exclude_globs: options.exclude_globs.clone(),
                                        file_manifest: refresh_manifest,
                                        extra_manifest: refresh_extra,
                                        need_git_diff,
                                        need_git_changed_line,
                                        git_status: refreshed_git_validation,
                                    });
                            return Ok(ExtractOutput {
                                db,
                                files_scanned,
                                files_skipped,
                                cache_stats: CacheStats {
                                    hits: files_scanned,
                                    misses: 0,
                                    writes: 0,
                                },
                                languages_seen,
                                timings,
                                validation,
                            });
                        }
                    }
                }
                PreloadedSnapshotOutcome::Patchable(patch) => {
                    let patch_ctx = PatchExtractCtx {
                        repo_root,
                        walk: &walk,
                        cache,
                        snapshot_key: snapshot_key.as_deref(),
                        snapshot_started,
                        options,
                        plan: &plan,
                        need_scc,
                        need_repo_file,
                        need_dir_entry_count,
                        need_git_diff,
                        need_git_changed_line,
                        need_base_data,
                    };
                    if let Some(output) =
                        self.apply_incremental_snapshot_patch(&patch_ctx, patch, &mut timings)?
                    {
                        return Ok(output);
                    }
                }
                PreloadedSnapshotOutcome::FullRebuild => {}
            }

            (walk, None)
        } else {
            // Overlap read-only git status/diff subprocesses with directory walking and
            // workspace snapshot loading when `-r <ref>` or non-snapshot scans are active.
            let pending_git_diff = need_git_diff.then(spawn_git_diff);
            let walk = match pre_walk {
                Some(walk) => walk,
                None => collect_files_with_walk(repo_root, targets, &exclude_set, &dir_prune_set)?,
            };
            let loaded_snap = match (cache, &snapshot_key) {
                (Some(cache), Some(snap_key)) => {
                    validate_workspace_snapshot(cache, snap_key, repo_root, &walk.files).and_then(
                        |snap| decode_workspace_snapshot_body(snap, false, &mut Vec::new()),
                    )
                }
                _ => None,
            };

            if let Some((mut db, files_scanned, files_skipped, languages_seen)) = loaded_snap {
                if let Some(handle) = pending_git_diff {
                    let collected = git_worker_result(handle.join())?;
                    apply_collected_git_diff(&options.changed_files, &collected, &mut db);
                    extract_base_data(&mut db, &collected)?;
                }
                return Ok(ExtractOutput {
                    db,
                    files_scanned,
                    files_skipped,
                    cache_stats: CacheStats {
                        hits: files_scanned,
                        misses: 0,
                        writes: 0,
                    },
                    languages_seen,
                    timings,
                    validation: None,
                });
            }

            (walk, pending_git_diff)
        };

        let candidate_files = &walk.files;

        let hits = AtomicUsize::new(0);
        let misses = AtomicUsize::new(0);
        let writes = AtomicUsize::new(0);
        let skipped = AtomicUsize::new(0);

        let pending_git_diff = pending_git_diff.or_else(|| need_git_diff.then(spawn_git_diff));
        let caches_git_status =
            need_git_diff && snapshot_key.is_some() && options.git_base_ref.is_none();
        let (merged, unignored_extras) = std::thread::scope(|scope| {
            let extras_handle = caches_git_status
                .then(|| scope.spawn(|| git_index::find_unignored_extras(repo_root, &walk)));
            let racy_cutoff_secs = snapshot_started
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs().saturating_sub(1))
                .unwrap_or(0);
            let single_ctx = SingleFileExtractCtx {
                cache,
                options,
                plan: &plan,
                snapshot_racy_cutoff_secs: snapshot_key.is_some().then_some(racy_cutoff_secs),
                hits: &hits,
                misses: &misses,
                writes: &writes,
                skipped: &skipped,
            };
            // The merge is serial, so overlap it with extraction on its own thread, and let each
            // worker intern its file first: the merge then sees every string once per file. The
            // channel is unbounded: workers never wait for the merge, even when the caller is a
            // rayon worker.
            let (sender, receiver) = std::sync::mpsc::channel();
            let merge_handle = scope.spawn(move || merge_in_file_order(&receiver));
            // Claim files in merge order to reduce buffering. Workers can still finish out of order.
            let extracted: Result<(), CoreError> = candidate_files
                .iter()
                .enumerate()
                .par_bridge()
                .try_for_each_with(sender, |sender, (index, candidate)| {
                    let mut rows = FactDatabase::new();
                    let file_facts =
                        self.extract_single_candidate(candidate, &single_ctx, Some(&mut rows))?;
                    // A send fails only if the merge panicked, and the join below reports that.
                    let _ = sender.send((index, file_facts.map(|f| FileRows::new(f, rows))));
                    Ok(())
                });
            let merged = match merge_handle.join() {
                Ok(merged) => extracted.map(|()| merged),
                Err(panic) => std::panic::resume_unwind(panic),
            };
            let extras = extras_handle.and_then(|h| h.join().ok().flatten());
            (merged, extras)
        });

        let MergedFacts {
            mut db,
            files_scanned,
            languages: lang_set,
        } = merged?;
        let file_manifest: Vec<SnapshotFileStat> = if snapshot_key.is_some() {
            candidate_files.iter().map(|c| c.stat.clone()).collect()
        } else {
            Vec::new()
        };
        // Sort and deduplicate each relation in parallel across cores.
        db.relations_mut()
            .into_par_iter()
            .for_each(FactRelation::sort_and_dedup);

        self.link_sources(&mut db, &plan, candidate_files, targets.is_empty());
        if need_repo_file || need_dir_entry_count {
            let owned_all_files;
            let workspace_files: &[CandidateFile] = if targets.is_empty() {
                candidate_files
            } else {
                owned_all_files =
                    collect_files_with_walk(repo_root, &[], &exclude_set, &dir_prune_set)?.files;
                &owned_all_files
            };
            if need_repo_file {
                let repo_tuples: Vec<Vec<FactValue>> = workspace_files
                    .iter()
                    .map(|c| vec![FactValue::Sym(db.interner.intern(&c.rel_path))])
                    .collect();
                db.insert_tuples_bulk(REL_REPO_FILE, repo_tuples);
            }
            if need_dir_entry_count {
                let files_with_lang: Vec<(String, String)> = workspace_files
                    .iter()
                    .filter_map(|c| {
                        self.find_for_path(&c.rel_path)
                            .map(|ext| (c.rel_path.clone(), ext.language().to_owned()))
                    })
                    .collect();
                let refs: Vec<(&str, &str)> = files_with_lang
                    .iter()
                    .map(|(p, l)| (p.as_str(), l.as_str()))
                    .collect();
                compute_dir_entry_counts(&mut db, &refs);
            }
        }

        let mut extra_manifest: Vec<SnapshotFileStat> = Vec::new();
        if need_scc {
            let (aliases, visited_tsconfigs) = load_tsconfig_aliases_from_disk(repo_root);
            if snapshot_key.is_some() {
                extra_manifest = visited_tsconfigs
                    .into_iter()
                    .map(|rel| stat_snapshot_path(&repo_root.join(&rel), rel))
                    .collect();
            }
            compute_import_graph(&mut db, &aliases, |rel| plan.needs(rel));
        }

        let files_skipped = skipped.load(Ordering::Relaxed);
        let languages_seen: Vec<String> = lang_set.into_iter().collect();

        // Join git only here: sorting and the import graph above do not need its facts.
        let collected_git_diff = pending_git_diff
            .map(|handle| git_worker_result(handle.join()))
            .transpose()?;

        // Save the clean workspace snapshot BEFORE adding live git-diff / git-base-data facts,
        // attaching a stat- and `.git/index`-validated `CachedGitStatus` when available.
        let mut validation = None;
        if let (Some(cache), Some(ref snap_key)) = (cache, &snapshot_key) {
            let cached_git_status = if options.git_base_ref.is_none() {
                collected_git_diff.as_ref().and_then(|collected| {
                    build_git_status_for_snapshot(
                        repo_root,
                        &walk,
                        need_git_changed_line,
                        collected,
                        None,
                        || unignored_extras,
                    )
                })
            } else {
                None
            };
            let t_enc = collect_timings.then(std::time::Instant::now);
            let encoded = encode_workspace_snapshot_with_git(
                WorkspaceSnapshotInput {
                    written_at: snapshot_started,
                    files_scanned,
                    files_skipped,
                    languages_seen: &languages_seen,
                    file_manifest: &file_manifest,
                    extra_manifest: &extra_manifest,
                    git_status: cached_git_status.as_ref(),
                },
                &db,
            );
            let t_wr = collect_timings.then(std::time::Instant::now);
            let _ = cache.write_snapshot_bytes(snap_key, &encoded);
            if let (Some(t0), Some(tw)) = (t_enc, t_wr) {
                timings.push(ExtractPhaseSample {
                    name: "extract.encode_snapshot",
                    duration: t0.elapsed(),
                    detail: Some(format!(
                        "bytes={}KB encode={:.2}ms write={:.2}ms",
                        encoded.len() / 1024,
                        tw.duration_since(t0).as_secs_f64() * 1000.0,
                        tw.elapsed().as_secs_f64() * 1000.0,
                    )),
                });
            }
            if options.git_base_ref.is_none() {
                validation = Some(WorkspaceValidationState {
                    written_at_secs: snapshot_started_secs,
                    snapshot_key: snap_key.clone(),
                    exclude_globs: options.exclude_globs.clone(),
                    file_manifest,
                    extra_manifest,
                    need_git_diff,
                    need_git_changed_line,
                    git_status: cached_git_status.as_ref().map(strip_git_payloads),
                });
            }
        }

        if let Some(ref collected) = collected_git_diff {
            apply_collected_git_diff(&options.changed_files, collected, &mut db);
            extract_base_data(&mut db, collected)?;
        }

        Ok(ExtractOutput {
            db,
            files_scanned,
            files_skipped,
            cache_stats: CacheStats {
                hits: hits.load(Ordering::Relaxed),
                misses: misses.load(Ordering::Relaxed),
                writes: writes.load(Ordering::Relaxed),
            },
            languages_seen,
            timings,
            validation,
        })
    }

    fn apply_incremental_snapshot_patch(
        &self,
        ctx: &PatchExtractCtx<'_>,
        patch: PatchableSnapshot,
        timings: &mut Vec<ExtractPhaseSample>,
    ) -> Result<Option<ExtractOutput>, CoreError> {
        let repo_root = ctx.repo_root;
        let walk = ctx.walk;
        let cache = ctx.cache;
        let snapshot_key = ctx.snapshot_key;
        let snapshot_started = ctx.snapshot_started;
        let options = ctx.options;
        let plan = ctx.plan;
        let need_scc = ctx.need_scc;
        let need_repo_file = ctx.need_repo_file;
        let need_dir_entry_count = ctx.need_dir_entry_count;
        let need_git_diff = ctx.need_git_diff;
        let need_git_changed_line = ctx.need_git_changed_line;
        let need_base_data = ctx.need_base_data;
        let PatchableSnapshot {
            bytes,
            header,
            safe_cutoff: prev_safe_cutoff,
            removed_paths,
            added_indices,
            modified_indices,
            extras_valid,
        } = patch;

        let changed_indices: Vec<usize> = added_indices
            .iter()
            .chain(modified_indices.iter())
            .copied()
            .collect();
        let hits = AtomicUsize::new(0);
        let misses = AtomicUsize::new(0);
        let writes = AtomicUsize::new(0);
        let skipped = AtomicUsize::new(0);
        let racy_cutoff_secs = snapshot_started
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs().saturating_sub(1))
            .unwrap_or(0);
        let single_ctx = SingleFileExtractCtx {
            cache,
            options,
            plan,
            snapshot_racy_cutoff_secs: snapshot_key.is_some().then_some(racy_cutoff_secs),
            hits: &hits,
            misses: &misses,
            writes: &writes,
            skipped: &skipped,
        };

        let prev_git_status = header.git_status.clone();
        let ignore_rules_unchanged = !removed_paths.iter().any(|p| is_git_rule_path(p))
            && !added_indices
                .iter()
                .chain(modified_indices.iter())
                .any(|&idx| is_git_rule_path(&walk.files[idx].rel_path));

        let collect_timings = options.collect_timings;
        let t_patch_git = collect_timings.then(std::time::Instant::now);
        // Fast zero-git path: when only tracked existing files were modified and git metadata /
        // extras are unchanged, patch the cached git status in-process via `.git/index` blob OIDs.
        let patched_git_status = if need_git_diff
            && options.git_base_ref.is_none()
            && removed_paths.is_empty()
            && added_indices.is_empty()
            && !modified_indices.is_empty()
        {
            prev_git_status.as_ref().and_then(|prev| {
                let mod_paths: Vec<&str> = modified_indices
                    .iter()
                    .map(|&idx| walk.files[idx].rel_path.as_str())
                    .collect();
                git_index::try_patch_cached_git_status(
                    repo_root,
                    prev,
                    walk,
                    &mod_paths,
                    need_git_changed_line,
                    prev_safe_cutoff,
                )
            })
        } else {
            None
        };
        if let Some(t0) = t_patch_git {
            timings.push(ExtractPhaseSample {
                name: "extract.patch_git",
                duration: t0.elapsed(),
                detail: Some(
                    if patched_git_status.is_some() {
                        "hit"
                    } else {
                        "miss"
                    }
                    .to_owned(),
                ),
            });
        }

        let spawn_live_git = need_git_diff && patched_git_status.is_none();
        let t_patch_extract = collect_timings.then(std::time::Instant::now);
        let mut extract_changed_dur = std::time::Duration::ZERO;
        let ((decoded_opt, changed_extracted), git_res) = std::thread::scope(|scope| {
            let git_handle = spawn_live_git.then(|| {
                scope.spawn(|| collect_git_diff_raw(repo_root, None, need_git_changed_line))
            });

            let snap = ValidatedSnapshot {
                bytes,
                header,
                safe_cutoff: prev_safe_cutoff,
            };
            let prev_extra_manifest = snap.header.extra_manifest.clone();
            let decoded = decode_workspace_snapshot_body(snap, collect_timings, timings)
                .map(|(db, _, _, _)| (db, prev_extra_manifest));

            let tc = collect_timings.then(std::time::Instant::now);
            let changed_res: Result<Vec<Option<FileFacts>>, CoreError> = changed_indices
                .par_iter()
                .map(|&idx| {
                    let candidate = &walk.files[idx];
                    self.extract_single_candidate(candidate, &single_ctx, None)
                })
                .collect();
            if let Some(t) = tc {
                extract_changed_dur = t.elapsed();
            }

            let git_res = git_handle.map(|h| git_worker_result(h.join()));

            ((decoded, changed_res), git_res)
        });
        if let Some(t0) = t_patch_extract {
            timings.push(ExtractPhaseSample {
                name: "extract.patch_decode_and_extract",
                duration: t0.elapsed(),
                detail: Some(format!(
                    "changed={} extract={:.2}ms live_git={}",
                    changed_indices.len(),
                    extract_changed_dur.as_secs_f64() * 1000.0,
                    spawn_live_git,
                )),
            });
        }

        let collected_git_diff = if let Some(ref patched) = patched_git_status {
            Some(CollectedGitDiff {
                merge_base: None,
                name_status_nul: None,
                porcelain_nul: Some((patched.porcelain_nul.clone(), false)),
                unified_diff: need_git_changed_line.then(|| patched.unified_diff.clone()),
            })
        } else {
            match git_res {
                Some(res) => Some(res?),
                None => None,
            }
        };
        let Some((mut db, prev_extra_manifest)) = decoded_opt else {
            return Ok(None);
        };
        let changed_items = changed_extracted?;

        let t_patch_merge = collect_timings.then(std::time::Instant::now);
        // Build sorted SymbolId eviction list for removed and modified paths.
        let mut evict_syms: Vec<FactValue> =
            Vec::with_capacity(removed_paths.len() + modified_indices.len());
        for rel in &removed_paths {
            if let Some(sym) = db.interner.get(rel) {
                evict_syms.push(FactValue::Sym(sym));
            }
        }
        for &idx in &modified_indices {
            if let Some(sym) = db.interner.get(&walk.files[idx].rel_path) {
                evict_syms.push(FactValue::Sym(sym));
            }
        }
        evict_syms.sort_unstable();
        evict_syms.dedup();

        // Snapshot prior import specs for modified files when SCC might be reusable.
        let can_reuse_scc =
            need_scc && extras_valid && removed_paths.is_empty() && added_indices.is_empty();
        let old_imports = if can_reuse_scc {
            Some(collect_file_imports_from_db(&db, &evict_syms))
        } else {
            None
        };

        // Evict stale per-file rows in parallel across all file-keyed relations.
        if !evict_syms.is_empty() {
            db.named_relations_mut()
                .into_par_iter()
                .for_each(|(name, rel)| {
                    if !is_workspace_derived_relation(name) && relation_has_file_col0(name) {
                        rel.retain_col0_not_in(&evict_syms);
                    }
                });
        }

        // Insert newly extracted facts and record each dirty relation's pre-append sorted prefix.
        let mut scratch = Vec::with_capacity(8);
        let mut dirty_prefix_lens: BTreeMap<String, usize> = BTreeMap::new();
        for item in changed_items.iter().flatten() {
            for fact in &item.facts {
                if !dirty_prefix_lens.contains_key(fact.relation.as_str()) {
                    let prefix_len = db.relation(fact.relation.as_str()).map_or(0, |r| r.len());
                    dirty_prefix_lens.insert(fact.relation.clone(), prefix_len);
                }
                db.push_raw_unsorted(fact, &mut scratch);
            }
        }
        drop(changed_items);

        // Merge only the appended tail into each dirty relation's already-sorted prefix.
        db.named_relations_mut()
            .into_par_iter()
            .for_each(|(name, rel)| {
                if let Some(&prefix_len) = dirty_prefix_lens.get(name) {
                    rel.merge_sorted_tail(prefix_len);
                }
            });

        // Update workspace-wide file/dir relations only when the file list changed.
        let file_set_changed = !removed_paths.is_empty() || !added_indices.is_empty();
        if file_set_changed {
            if need_repo_file {
                db.remove_relation(REL_REPO_FILE);
                let repo_tuples: Vec<Vec<FactValue>> = walk
                    .files
                    .iter()
                    .map(|c| vec![FactValue::Sym(db.interner.intern(&c.rel_path))])
                    .collect();
                db.insert_tuples_bulk(REL_REPO_FILE, repo_tuples);
            }
            if need_dir_entry_count {
                db.remove_relation(REL_DIR_ENTRY_COUNT);
                let files_with_lang: Vec<(String, String)> = walk
                    .files
                    .iter()
                    .filter_map(|c| {
                        self.find_for_path(&c.rel_path)
                            .map(|ext| (c.rel_path.clone(), ext.language().to_owned()))
                    })
                    .collect();
                let refs: Vec<(&str, &str)> = files_with_lang
                    .iter()
                    .map(|(p, l)| (p.as_str(), l.as_str()))
                    .collect();
                compute_dir_entry_counts(&mut db, &refs);
            }
        }

        // Recompute import resolution and SCCs only when imports, file set, or tsconfig changed.
        let mut extra_manifest = prev_extra_manifest;
        let recompute_scc = if !need_scc {
            false
        } else if let Some(prev_imports) = old_imports {
            let mut new_syms: Vec<FactValue> = Vec::with_capacity(modified_indices.len());
            for &idx in &modified_indices {
                if let Some(sym) = db.interner.get(&walk.files[idx].rel_path) {
                    new_syms.push(FactValue::Sym(sym));
                }
            }
            new_syms.sort_unstable();
            new_syms.dedup();
            let new_imports = collect_file_imports_from_db(&db, &new_syms);
            prev_imports != new_imports
        } else {
            true
        };
        if recompute_scc {
            db.remove_relation(REL_IMPORT_RESOLVED);
            db.remove_relation(REL_IMPORT_RESOLUTION);
            db.remove_relation(REL_IMPORT_CYCLE);
            db.remove_relation(REL_IMPORT_CYCLE_REPRESENTATIVE);
            db.remove_relation(REL_SCC);
            let (aliases, visited_tsconfigs) = load_tsconfig_aliases_from_disk(repo_root);
            extra_manifest = visited_tsconfigs
                .into_iter()
                .map(|rel| stat_snapshot_path(&repo_root.join(&rel), rel))
                .collect();
            compute_import_graph(&mut db, &aliases, |rel| plan.needs(rel));
        }

        self.link_sources(&mut db, plan, &walk.files, true);

        // Recompute exact scanned/skipped counts and languages_seen from the sorted `file` relation.
        let mut files_scanned = 0usize;
        let mut lang_set: BTreeSet<&str> = BTreeSet::new();
        if let Some(file_rel) = db.relation(REL_FILE) {
            let mut prev_sym: Option<FactValue> = None;
            for row in file_rel.iter() {
                if let Some(&first) = row.first() {
                    if prev_sym != Some(first) {
                        prev_sym = Some(first);
                        files_scanned += 1;
                        if let FactValue::Sym(sym_id) = first {
                            let rel_path = db.interner.resolve(sym_id);
                            if let Some((ext, _)) = self
                                .extractors
                                .iter()
                                .rev()
                                .find(|(e, _)| e.matches_path(rel_path))
                            {
                                lang_set.insert(ext.language());
                            }
                        }
                    }
                }
            }
        }
        let files_skipped = walk.files.len().saturating_sub(files_scanned);
        let languages_seen: Vec<String> = lang_set.into_iter().map(str::to_owned).collect();
        if let Some(t0) = t_patch_merge {
            timings.push(ExtractPhaseSample {
                name: "extract.patch_merge",
                duration: t0.elapsed(),
                detail: Some(format!("recompute_scc={recompute_scc}")),
            });
        }

        let mut validation = None;
        if let (Some(cache), Some(snap_key)) = (cache, snapshot_key) {
            let file_manifest: Vec<SnapshotFileStat> =
                walk.files.iter().map(|c| c.stat.clone()).collect();
            let cached_git_status = if options.git_base_ref.is_none() {
                if let Some(patched) = patched_git_status {
                    Some(patched)
                } else {
                    let prev_hint = ignore_rules_unchanged
                        .then_some(prev_git_status.as_ref().map(|g| (g, prev_safe_cutoff)))
                        .flatten();
                    collected_git_diff.as_ref().and_then(|collected| {
                        build_git_status_for_snapshot(
                            repo_root,
                            walk,
                            need_git_changed_line,
                            collected,
                            prev_hint,
                            || git_index::find_unignored_extras(repo_root, walk),
                        )
                    })
                }
            } else {
                None
            };
            let t_enc = collect_timings.then(std::time::Instant::now);
            let encoded = encode_workspace_snapshot_with_git(
                WorkspaceSnapshotInput {
                    written_at: snapshot_started,
                    files_scanned,
                    files_skipped,
                    languages_seen: &languages_seen,
                    file_manifest: &file_manifest,
                    extra_manifest: &extra_manifest,
                    git_status: cached_git_status.as_ref(),
                },
                &db,
            );
            let t_wr = collect_timings.then(std::time::Instant::now);
            let _ = cache.write_snapshot_bytes(snap_key, &encoded);
            if let (Some(t0), Some(tw)) = (t_enc, t_wr) {
                timings.push(ExtractPhaseSample {
                    name: "extract.encode_snapshot",
                    duration: t0.elapsed(),
                    detail: Some(format!(
                        "bytes={}KB encode={:.2}ms write={:.2}ms",
                        encoded.len() / 1024,
                        tw.duration_since(t0).as_secs_f64() * 1000.0,
                        tw.elapsed().as_secs_f64() * 1000.0,
                    )),
                });
            }
            if options.git_base_ref.is_none() {
                let snapshot_started_secs = snapshot_started
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                validation = Some(WorkspaceValidationState {
                    written_at_secs: snapshot_started_secs,
                    snapshot_key: snap_key.to_owned(),
                    exclude_globs: options.exclude_globs.clone(),
                    file_manifest,
                    extra_manifest,
                    need_git_diff,
                    need_git_changed_line,
                    git_status: cached_git_status.as_ref().map(strip_git_payloads),
                });
            }
        }

        if let Some(ref collected) = collected_git_diff {
            apply_collected_git_diff(&options.changed_files, collected, &mut db);
            if need_base_data {
                self.extract_git_base_data_for_plan(
                    repo_root,
                    collected.merge_base.as_deref(),
                    plan,
                    &mut db,
                )?;
            }
        }

        let per_file_misses = misses.load(Ordering::Relaxed);
        let per_file_writes = writes.load(Ordering::Relaxed);
        let total_hits = files_scanned.saturating_sub(per_file_misses);
        Ok(Some(ExtractOutput {
            db,
            files_scanned,
            files_skipped,
            cache_stats: CacheStats {
                hits: total_hits,
                misses: per_file_misses,
                writes: per_file_writes,
            },
            languages_seen,
            timings: std::mem::take(timings),
            validation,
        }))
    }

    fn extract_single_candidate(
        &self,
        candidate: &CandidateFile,
        ctx: &SingleFileExtractCtx<'_>,
        rows: Option<&mut FactDatabase>,
    ) -> Result<Option<FileFacts>, CoreError> {
        let cache = ctx.cache;
        let options = ctx.options;
        let hits = ctx.hits;
        let misses = ctx.misses;
        let writes = ctx.writes;
        let skipped = ctx.skipped;
        let abs_path = &candidate.abs_path;
        let rel_path = &candidate.rel_path;

        if !candidate.stat.exists {
            skipped.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }

        let Some(extractor) = self.find_for_path(rel_path) else {
            skipped.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        };

        let file = ctx.plan.for_file(extractor.as_ref(), rel_path);
        let path_need = file.need();
        if path_need == ExtractorPathNeed::Skip {
            skipped.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }

        if candidate.stat.len > options.max_file_bytes {
            skipped.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }

        if path_need == ExtractorPathNeed::FileFactOnly {
            let facts = extractor
                .languages_for_path(rel_path)
                .iter()
                .map(|lang| {
                    RawFact::new(
                        REL_FILE,
                        vec![RawValue::str(rel_path.clone()), RawValue::str(*lang)],
                    )
                })
                .collect();
            return Ok(Some(FileFacts {
                path: rel_path.clone(),
                language: extractor.language().to_owned(),
                extractor_id: extractor.id().to_owned(),
                extractor_version: extractor.version().to_owned(),
                content_hash: String::new(),
                facts,
            }));
        }

        let bytes = fs::read(abs_path)?;
        // Whole-workspace snapshot builds already persist all extracted facts in one LGWS file,
        // so skip per-file `.bin` lookups/writes and BLAKE3 hashing for settled files; keep
        // per-file caching for targeted runs and for files modified within the 1s racy window.
        let use_per_file_cache = options.use_cache
            && cache.is_some()
            && ctx
                .snapshot_racy_cutoff_secs
                .is_none_or(|cutoff| candidate.stat.mtime_secs >= cutoff);
        let content_hash = if use_per_file_cache {
            hash_bytes(&bytes)
        } else {
            String::new()
        };

        let extractor_version = if use_per_file_cache {
            file.cache_version(extractor.version())
        } else {
            extractor.version().to_owned()
        };
        if use_per_file_cache {
            if let Some(cache) = cache {
                if let Some(cached) =
                    cache.get(&content_hash, extractor.id(), &extractor_version, rel_path)
                {
                    hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(Some(cached));
                }
            }
        }

        let Ok(source) = String::from_utf8(bytes) else {
            skipped.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        };

        misses.fetch_add(1, Ordering::Relaxed);
        let input = ExtractInput {
            rel_path,
            abs_path,
            source: &source,
            content_hash: &content_hash,
        };
        // Per-file cache entries and incremental patches need the complete raw bundle.
        let rows = if use_per_file_cache { None } else { rows };
        let facts = file.extract(extractor.as_ref(), &input, rows)?;
        let file_facts = FileFacts {
            path: rel_path.clone(),
            language: extractor.language().to_owned(),
            extractor_id: extractor.id().to_owned(),
            extractor_version,
            content_hash,
            facts,
        };
        if use_per_file_cache {
            if let Some(cache) = cache {
                if cache.put(&file_facts).is_ok() {
                    writes.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        Ok(Some(file_facts))
    }

    fn workspace_snapshot_key(
        &self,
        options: &ExtractOptions,
        need_scc: bool,
        need_repo_file: bool,
        need_dir_entry_count: bool,
    ) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"lawgiver-workspace-snapshot-v1\0");
        if need_scc {
            // Snapshots store the resolved graph, not just the per-file import facts.
            hasher.update(b"import-graph-v10\0");
        }
        hasher.update(&CACHE_SCHEMA_VERSION.to_le_bytes());
        hasher.update(&(options.max_file_bytes).to_le_bytes());
        hasher.update(&[
            u8::from(need_scc),
            u8::from(need_repo_file),
            u8::from(need_dir_entry_count),
        ]);

        let mut ext_sigs: Vec<(&str, &str)> = self
            .extractors
            .iter()
            .map(|(ext, _)| (ext.id(), ext.version()))
            .collect();
        ext_sigs.sort_unstable();
        hasher.update(&(ext_sigs.len() as u64).to_le_bytes());
        for (id, ver) in ext_sigs {
            hasher.update(id.as_bytes());
            hasher.update(b"\0");
            hasher.update(ver.as_bytes());
            hasher.update(b"\0");
        }

        let mut excludes = options.exclude_globs.clone();
        excludes.sort();
        excludes.dedup();
        hasher.update(&(excludes.len() as u64).to_le_bytes());
        for pat in &excludes {
            hasher.update(pat.as_bytes());
            hasher.update(b"\0");
        }

        match &options.law_demands {
            None => {
                hasher.update(&[0]);
            }
            Some(demands) => {
                type CanonicalDemand<'a> = (
                    Option<&'a str>,
                    Vec<&'a str>,
                    Vec<(&'a str, &'a str)>,
                    Option<&'a str>,
                    TestContextSites,
                );
                hasher.update(&[4]);
                let mut canonical: Vec<CanonicalDemand<'_>> = demands
                    .iter()
                    .map(|d| {
                        let mut rels: Vec<&str> = d.relations.iter().map(String::as_str).collect();
                        rels.sort_unstable();
                        let filters: Vec<(&str, &str)> = d
                            .relation_filters
                            .iter()
                            .map(|(k, v)| (k.as_str(), v.fingerprint.as_str()))
                            .collect();
                        let callees = d.callee_filter.as_ref().map(|f| f.fingerprint.as_str());
                        (
                            d.lang.as_deref(),
                            rels,
                            filters,
                            callees,
                            d.test_context_sites,
                        )
                    })
                    .collect();
                canonical.sort();
                canonical.dedup();
                hasher.update(&(canonical.len() as u64).to_le_bytes());
                for (lang, rels, filters, callees, sites) in canonical {
                    if let Some(l) = lang {
                        hasher.update(&[1]);
                        hasher.update(l.as_bytes());
                    } else {
                        hasher.update(&[0]);
                    }
                    hasher.update(b"\0");
                    hasher.update(&(rels.len() as u64).to_le_bytes());
                    for r in rels {
                        hasher.update(r.as_bytes());
                        hasher.update(b"\0");
                        if r == REL_TEST_CONTEXT {
                            hasher.update(&[sites.bits()]);
                        }
                    }
                    hasher.update(&(filters.len() as u64).to_le_bytes());
                    for (rel, fp) in filters {
                        hasher.update(rel.as_bytes());
                        hasher.update(b"\0");
                        hasher.update(fp.as_bytes());
                        hasher.update(b"\0");
                    }
                    if let Some(fp) = callees {
                        hasher.update(&[1]);
                        hasher.update(fp.as_bytes());
                    } else {
                        hasher.update(&[0]);
                    }
                    hasher.update(b"\0");
                }
            }
        }

        hasher.finalize().to_hex().to_string()
    }

    /// Extracts facts from in-memory `(rel_path, source)` fixtures for law unit tests (`lawgiver test`).
    pub fn extract_memory_files(&self, files: &[(&str, &str)]) -> Result<FactDatabase, CoreError> {
        self.extract_memory_files_for_demands(files, None)
    }

    /// Uses the disk scan's producer selection without reading a workspace or cache.
    pub fn extract_memory_files_for_demands(
        &self,
        files: &[(&str, &str)],
        demands: Option<&[LawDemand]>,
    ) -> Result<FactDatabase, CoreError> {
        self.extract_memory(files, demands, true)
    }

    pub fn extract_single_file_for_demands(
        &self,
        path: &str,
        source: &str,
        demands: &[LawDemand],
    ) -> Result<FactDatabase, CoreError> {
        self.extract_memory(&[(path, source)], Some(demands), false)
    }

    fn extract_memory(
        &self,
        files: &[(&str, &str)],
        demands: Option<&[LawDemand]>,
        workspace: bool,
    ) -> Result<FactDatabase, CoreError> {
        let plan = ExtractionPlan::new(demands);
        let graph = plan.graph();
        let repo_files = graph || plan.needs(REL_REPO_FILE);
        let dirs = plan.needs(REL_DIR_ENTRY_COUNT);
        let mut db = FactDatabase::new();
        let mut tsconfig_src: Option<(&str, &str)> = None;
        let mut files_with_lang: Vec<(String, String)> = Vec::new();
        for &(rel_path, source) in files {
            let norm = rel_path.replace('\\', "/");
            if graph && norm == "tsconfig.json" {
                tsconfig_src = Some((rel_path, source));
            }
            if repo_files {
                db.insert_raw(&RawFact::new(REL_REPO_FILE, vec![RawValue::str(&norm)]));
            }
            if let Some(extractor) = self.find_for_path(&norm) {
                if dirs {
                    files_with_lang.push((norm.clone(), extractor.language().to_owned()));
                }
                let file = plan.for_file(extractor.as_ref(), &norm);
                match file.need() {
                    ExtractorPathNeed::Skip => continue,
                    ExtractorPathNeed::FileFactOnly => {
                        for lang in extractor.languages_for_path(&norm) {
                            db.insert_raw(&RawFact::new(
                                REL_FILE,
                                vec![RawValue::str(&norm), RawValue::str(lang)],
                            ));
                        }
                        continue;
                    }
                    ExtractorPathNeed::Full => {}
                }
                let content_hash = hash_bytes(source.as_bytes());
                let input = ExtractInput {
                    rel_path: &norm,
                    abs_path: Path::new(&norm),
                    source,
                    content_hash: &content_hash,
                };
                for fact in &file.extract(extractor.as_ref(), &input, None)? {
                    db.insert_raw(fact);
                }
            }
        }
        self.link_sources(&mut db, &plan, &[], workspace);
        if graph {
            let mut aliases = TsAliases::default();
            if let Some((_, src)) = tsconfig_src {
                aliases.inherit(src, "");
            }
            compute_import_graph(&mut db, &aliases.into_rules(), |rel| plan.needs(rel));
        }
        if dirs {
            let dir_refs: Vec<(&str, &str)> = files_with_lang
                .iter()
                .map(|(p, l)| (p.as_str(), l.as_str()))
                .collect();
            compute_dir_entry_counts(&mut db, &dir_refs);
        }
        Ok(db)
    }

    /// Extracts `git_base_data_value(File, KeyPath, Value)` facts from in-memory base-ref data
    /// fixtures (`base_files` in `*.test.toml`).
    pub fn extract_memory_base_data(
        &self,
        base_files: &[(&str, &str)],
        db: &mut FactDatabase,
    ) -> Result<(), CoreError> {
        for &(rel_path, source) in base_files {
            let norm = normalize_repo_rel_path(rel_path);
            let Some(extractor) = self.find_for_path(&norm) else {
                continue;
            };
            if extractor.domain() != RelationDomain::Data {
                continue;
            }
            let content_hash = hash_bytes(source.as_bytes());
            let input = ExtractInput {
                rel_path: &norm,
                abs_path: Path::new(&norm),
                source,
                content_hash: &content_hash,
            };
            let mut facts = FactSink::new(&|rel| rel == REL_DATA_VALUE);
            extractor.extract(&input, &mut facts)?;
            for fact in facts.into_facts() {
                if fact.args.len() == 3 {
                    db.insert_raw(&RawFact::new(REL_GIT_BASE_DATA_VALUE, fact.args));
                }
            }
        }
        Ok(())
    }

    /// Reads the base-ref content of each changed data file (`JSON`/`JSONC`/`YAML`/`TOML`) via
    /// `git show <base_commit>:<file>` and emits `git_base_data_value(File, KeyPath, Value)` facts.
    pub fn extract_git_base_data_facts(
        &self,
        repo_root: &Path,
        git_base_ref: Option<&str>,
        db: &mut FactDatabase,
    ) -> Result<(), CoreError> {
        let merge_base = git_base_ref
            .map(|base| resolve_git_merge_base(repo_root, base.trim()))
            .transpose()?;
        self.extract_git_base_data_for_plan(
            repo_root,
            merge_base.as_deref(),
            &ExtractionPlan::new(None),
            db,
        )
    }

    fn extract_git_base_data_for_plan(
        &self,
        repo_root: &Path,
        merge_base: Option<&str>,
        plan: &ExtractionPlan<'_>,
        db: &mut FactDatabase,
    ) -> Result<(), CoreError> {
        let changed_data_files: Vec<String> = db
            .relation(REL_GIT_CHANGED_FILE)
            .map(|tuples| {
                tuples
                    .iter()
                    .filter_map(|t| {
                        let (Some(FactValue::Sym(file_id)), Some(FactValue::Sym(status_id))) =
                            (t.first(), t.get(1))
                        else {
                            return None;
                        };
                        let status = db.interner.resolve(*status_id);
                        if status == "A" || status == "?" {
                            return None;
                        }
                        let file = db.interner.resolve(*file_id);
                        if !plan.needs_global_path(REL_GIT_BASE_DATA_VALUE, file) {
                            return None;
                        }
                        let ext = self.find_for_path(file)?;
                        (ext.domain() == RelationDomain::Data).then(|| file.to_owned())
                    })
                    .collect()
            })
            .unwrap_or_default();

        if changed_data_files.is_empty() {
            return Ok(());
        }

        let base_commit = match merge_base {
            Some(commit) => commit,
            None if git_has_head(repo_root)? => "HEAD",
            None => return Ok(()),
        };

        for rel_path in changed_data_files {
            let Some(extractor) = self.find_for_path(&rel_path) else {
                continue;
            };
            let spec = format!("{base_commit}:{rel_path}");
            let bytes = match run_worktree_git(
                repo_root,
                &format!("git show {spec}"),
                &[
                    "--no-optional-locks",
                    "-c",
                    "core.quotepath=false",
                    "show",
                    &spec,
                ],
            ) {
                Ok(bytes) => bytes,
                Err(err) => {
                    // Renames and caller-supplied paths may not exist at the base.
                    // An existing path with an unreadable blob is an error instead.
                    let entry = run_worktree_git(
                        repo_root,
                        "git ls-tree",
                        &[
                            "--literal-pathspecs",
                            "ls-tree",
                            "--full-tree",
                            "-z",
                            base_commit,
                            "--",
                            &rel_path,
                        ],
                    )?;
                    if entry.is_empty() {
                        continue;
                    }
                    return Err(err);
                }
            };
            let Ok(source) = String::from_utf8(bytes) else {
                continue;
            };
            let content_hash = hash_bytes(source.as_bytes());
            let input = ExtractInput {
                rel_path: &rel_path,
                abs_path: Path::new(&rel_path),
                source: &source,
                content_hash: &content_hash,
            };
            let mut facts = FactSink::new(&|rel| rel == REL_DATA_VALUE);
            extractor.extract(&input, &mut facts)?;
            for fact in facts.into_facts() {
                if fact.args.len() == 3 {
                    db.insert_raw(&RawFact::new(REL_GIT_BASE_DATA_VALUE, fact.args));
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn stat_from_metadata(meta: &fs::Metadata, rel_path: String) -> SnapshotFileStat {
    if !meta.is_file() {
        return SnapshotFileStat {
            rel_path,
            exists: false,
            len: 0,
            mtime_secs: 0,
            mtime_nanos: 0,
        };
    }
    let (mtime_secs, mtime_nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0));
    SnapshotFileStat {
        rel_path,
        exists: true,
        len: meta.len(),
        mtime_secs,
        mtime_nanos,
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CandidateFile {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub stat: SnapshotFileStat,
}

#[derive(Debug, Default)]
pub struct WalkOutput {
    pub(crate) files: Vec<CandidateFile>,
    pub(crate) skipped_dirs: Vec<String>,
    pub(crate) skipped_files: Vec<String>,
    pub(crate) symlinks: Vec<String>,
}

fn snapshot_entry_matches(
    abs_path: &Path,
    expected: &SnapshotFileStat,
    safe_mtime_cutoff_secs: u64,
) -> bool {
    let actual = stat_snapshot_path(abs_path, String::new());
    snapshot_stat_matches(&actual, expected, safe_mtime_cutoff_secs)
}

struct PatchExtractCtx<'a> {
    repo_root: &'a Path,
    walk: &'a WalkOutput,
    cache: Option<&'a FlatCache>,
    snapshot_key: Option<&'a str>,
    snapshot_started: SystemTime,
    options: &'a ExtractOptions,
    plan: &'a ExtractionPlan<'a>,
    need_scc: bool,
    need_repo_file: bool,
    need_dir_entry_count: bool,
    need_git_diff: bool,
    need_git_changed_line: bool,
    need_base_data: bool,
}

struct MergedFacts {
    db: FactDatabase,
    files_scanned: usize,
    languages: BTreeSet<String>,
}

/// Facts of one file, interned into a database of their own by the worker that extracted them.
struct FileRows {
    language: String,
    rows: FactDatabase,
}

impl FileRows {
    fn new(file_facts: FileFacts, mut rows: FactDatabase) -> Self {
        if !file_facts.facts.is_empty() {
            rows.push_file_facts_unsorted(&file_facts, &mut Vec::with_capacity(8));
        }
        Self {
            language: file_facts.language,
            rows,
        }
    }
}

/// Merges per-file facts strictly by file index, whatever order they arrive in, so symbol ids
/// and relation contents do not depend on worker timing.
fn merge_in_file_order(
    receiver: &std::sync::mpsc::Receiver<(usize, Option<FileRows>)>,
) -> MergedFacts {
    let mut db = FactDatabase::new();
    let mut languages = BTreeSet::new();
    let mut files_scanned = 0usize;
    let mut early: BTreeMap<usize, Option<FileRows>> = BTreeMap::new();
    let mut next_index = 0usize;
    for (index, facts) in receiver {
        early.insert(index, facts);
        while let Some(ready) = early.remove(&next_index) {
            next_index += 1;
            if let Some(file) = ready {
                languages.insert(file.language);
                db.append_unsorted(file.rows);
                files_scanned += 1;
            }
        }
    }
    MergedFacts {
        db,
        files_scanned,
        languages,
    }
}

struct SingleFileExtractCtx<'a> {
    cache: Option<&'a FlatCache>,
    options: &'a ExtractOptions,
    plan: &'a ExtractionPlan<'a>,
    /// When building or patching a workspace snapshot, only files with `mtime_secs >= cutoff`
    /// use the per-file `.bin` cache so settled files avoid redundant per-file NTFS writes.
    snapshot_racy_cutoff_secs: Option<u64>,
    hits: &'a AtomicUsize,
    misses: &'a AtomicUsize,
    writes: &'a AtomicUsize,
    skipped: &'a AtomicUsize,
}

struct ValidatedSnapshot {
    bytes: Vec<u8>,
    header: WorkspaceSnapshotHeader,
    safe_cutoff: u64,
}

struct PatchableSnapshot {
    bytes: Vec<u8>,
    header: WorkspaceSnapshotHeader,
    safe_cutoff: u64,
    removed_paths: Vec<String>,
    added_indices: Vec<usize>,
    modified_indices: Vec<usize>,
    extras_valid: bool,
}

enum PreloadedSnapshotOutcome {
    ExactHit(ValidatedSnapshot),
    Patchable(PatchableSnapshot),
    FullRebuild,
}

fn is_workspace_derived_relation(name: &str) -> bool {
    matches!(
        name,
        REL_REPO_FILE
            | REL_DIR_ENTRY_COUNT
            | REL_IMPORT_RESOLVED
            | REL_IMPORT_RESOLUTION
            | REL_IMPORT_CYCLE
            | REL_IMPORT_CYCLE_REPRESENTATIVE
            | REL_SCC
            | REL_SOURCE_REFERENCE
            | REL_SOURCE_COVERAGE
    )
}

fn collect_file_imports_from_db(
    db: &FactDatabase,
    file_syms: &[FactValue],
) -> Vec<(String, String, bool)> {
    let mut out = Vec::new();
    for (rel_name, is_type) in [(REL_IMPORT, false), (REL_IMPORT_TYPE, true)] {
        if let Some(rel) = db.relation(rel_name) {
            for &sym in file_syms {
                for row in rel.range_by_col0(sym) {
                    if let (Some(&FactValue::Sym(f)), Some(&FactValue::Sym(s))) =
                        (row.first(), row.get(1))
                    {
                        out.push((
                            db.interner.resolve(f).to_owned(),
                            db.interner.resolve(s).to_owned(),
                            is_type,
                        ));
                    }
                }
            }
        }
    }
    out.sort_unstable();
    out
}

/// Cap incremental snapshot patching to bounded deltas so massive branch switches or
/// clean checkouts rebuild directly instead of churning the existing interner and relations.
const MAX_INCREMENTAL_PATCH_FILES: usize = 256;

fn classify_preloaded_snapshot(
    bytes: Vec<u8>,
    header: WorkspaceSnapshotHeader,
    repo_root: &Path,
    candidate_files: &[CandidateFile],
    allow_patch: bool,
) -> PreloadedSnapshotOutcome {
    // Strictly require mtime < written_at - 1s to defeat coarse filesystem timestamp races.
    let safe_cutoff = header.written_at_secs.saturating_sub(1);

    let extras_valid = header.extra_manifest.iter().all(|expected| {
        let abs = repo_root.join(&expected.rel_path);
        snapshot_entry_matches(&abs, expected, safe_cutoff)
    });

    // Fast path: check exact 1:1 match first when manifest length matches.
    if extras_valid && header.file_manifest.len() == candidate_files.len() {
        let all_match =
            candidate_files
                .iter()
                .zip(header.file_manifest.iter())
                .all(|(candidate, expected)| {
                    candidate.rel_path == expected.rel_path
                        && snapshot_stat_matches(&candidate.stat, expected, safe_cutoff)
                });
        if all_match {
            return PreloadedSnapshotOutcome::ExactHit(ValidatedSnapshot {
                bytes,
                header,
                safe_cutoff,
            });
        }
    }

    if !allow_patch {
        return PreloadedSnapshotOutcome::FullRebuild;
    }

    // Fail closed if the snapshot contains any relation that is neither workspace-derived
    // nor keyed by workspace-relative `File` in column 0.
    let all_patchable = header
        .relation_spans
        .iter()
        .all(|(name, _, _)| is_workspace_derived_relation(name) || relation_has_file_col0(name));
    if !all_patchable {
        return PreloadedSnapshotOutcome::FullRebuild;
    }

    // Both `header.file_manifest` and `candidate_files` are sorted ascending by `rel_path`.
    let mut removed_paths = Vec::new();
    let mut added_indices = Vec::new();
    let mut modified_indices = Vec::new();
    let mut old_i = 0usize;
    let mut new_i = 0usize;
    let old_list = &header.file_manifest;
    while old_i < old_list.len() && new_i < candidate_files.len() {
        match old_list[old_i]
            .rel_path
            .cmp(&candidate_files[new_i].rel_path)
        {
            std::cmp::Ordering::Equal => {
                if !snapshot_stat_matches(
                    &candidate_files[new_i].stat,
                    &old_list[old_i],
                    safe_cutoff,
                ) {
                    modified_indices.push(new_i);
                }
                old_i += 1;
                new_i += 1;
            }
            std::cmp::Ordering::Less => {
                removed_paths.push(old_list[old_i].rel_path.clone());
                old_i += 1;
            }
            std::cmp::Ordering::Greater => {
                added_indices.push(new_i);
                new_i += 1;
            }
        }
    }
    while old_i < old_list.len() {
        removed_paths.push(old_list[old_i].rel_path.clone());
        old_i += 1;
    }
    while new_i < candidate_files.len() {
        added_indices.push(new_i);
        new_i += 1;
    }

    let changed_total = removed_paths.len() + added_indices.len() + modified_indices.len();
    if changed_total == 0 && extras_valid {
        return PreloadedSnapshotOutcome::ExactHit(ValidatedSnapshot {
            bytes,
            header,
            safe_cutoff,
        });
    }
    if changed_total <= MAX_INCREMENTAL_PATCH_FILES
        && changed_total * 4 < candidate_files.len().max(4)
    {
        PreloadedSnapshotOutcome::Patchable(PatchableSnapshot {
            bytes,
            header,
            safe_cutoff,
            removed_paths,
            added_indices,
            modified_indices,
            extras_valid,
        })
    } else {
        PreloadedSnapshotOutcome::FullRebuild
    }
}

fn is_git_rule_path(rel_path: &str) -> bool {
    let base = rel_path.rsplit('/').next().unwrap_or(rel_path);
    base == ".gitignore" || base == ".gitattributes"
}

fn build_git_status_for_snapshot(
    repo_root: &Path,
    walk: &WalkOutput,
    need_changed_lines: bool,
    collected: &CollectedGitDiff,
    prev_hint: Option<(&CachedGitStatus, u64)>,
    find_extras: impl FnOnce() -> Option<git_index::UnignoredExtras>,
) -> Option<CachedGitStatus> {
    let (porcelain_bytes, untracked_only) = collected.porcelain_nul.as_ref()?;
    if *untracked_only {
        return None;
    }
    let includes_unified_diff =
        porcelain_bytes.is_empty() || (need_changed_lines && collected.unified_diff.is_some());
    if let Some((prev, prev_safe_cutoff)) = prev_hint {
        if let Some(refreshed) = git_index::refresh_cached_git_status(
            repo_root,
            prev,
            walk,
            prev_safe_cutoff,
            includes_unified_diff,
            porcelain_bytes,
            collected.unified_diff.as_deref(),
        ) {
            return Some(refreshed);
        }
    }
    git_index::build_cached_git_status(
        repo_root,
        walk,
        find_extras()?,
        includes_unified_diff,
        porcelain_bytes,
        collected.unified_diff.as_deref(),
    )
}

fn preload_workspace_snapshot(
    cache: &FlatCache,
    snap_key: &str,
) -> Option<(Vec<u8>, WorkspaceSnapshotHeader)> {
    let bytes = cache.read_snapshot_bytes(snap_key)?;
    let header = decode_workspace_snapshot_header(&bytes)?;
    Some((bytes, header))
}

fn validate_workspace_snapshot(
    cache: &FlatCache,
    snap_key: &str,
    repo_root: &Path,
    candidate_files: &[CandidateFile],
) -> Option<ValidatedSnapshot> {
    let (bytes, header) = preload_workspace_snapshot(cache, snap_key)?;
    validate_preloaded_snapshot(bytes, header, repo_root, candidate_files)
}

fn validate_preloaded_snapshot(
    bytes: Vec<u8>,
    header: WorkspaceSnapshotHeader,
    repo_root: &Path,
    candidate_files: &[CandidateFile],
) -> Option<ValidatedSnapshot> {
    if header.file_manifest.len() != candidate_files.len() {
        return None;
    }
    // Strictly require mtime < written_at - 1s to defeat coarse filesystem timestamp races.
    let safe_cutoff = header.written_at_secs.saturating_sub(1);

    let files_valid =
        candidate_files
            .iter()
            .zip(header.file_manifest.iter())
            .all(|(candidate, expected)| {
                candidate.rel_path == expected.rel_path
                    && snapshot_stat_matches(&candidate.stat, expected, safe_cutoff)
            });
    if !files_valid {
        return None;
    }

    let extras_valid = header.extra_manifest.iter().all(|expected| {
        let abs = repo_root.join(&expected.rel_path);
        snapshot_entry_matches(&abs, expected, safe_cutoff)
    });
    if !extras_valid {
        return None;
    }

    Some(ValidatedSnapshot {
        bytes,
        header,
        safe_cutoff,
    })
}

fn decode_workspace_snapshot_body(
    snap: ValidatedSnapshot,
    collect_timings: bool,
    timings: &mut Vec<ExtractPhaseSample>,
) -> Option<(FactDatabase, usize, usize, Vec<String>)> {
    let t_total = collect_timings.then(std::time::Instant::now);
    let ValidatedSnapshot { bytes, header, .. } = snap;
    let total_bytes = bytes.len();
    let interner_end = header.interner_offset.checked_add(header.interner_len)?;
    let interner_slice = bytes.get(header.interner_offset..interner_end)?;
    let interner_len = header.interner_symbol_count;

    let mut intern_dur = std::time::Duration::ZERO;
    let mut rels_dur = std::time::Duration::ZERO;
    let (interner_opt, decoded_relations) = rayon::join(
        || {
            let t0 = collect_timings.then(std::time::Instant::now);
            let res = StringInterner::decode_binary(interner_slice);
            if let Some(t) = t0 {
                intern_dur = t.elapsed();
            }
            res
        },
        || -> Option<Vec<(String, FactRelation)>> {
            let t0 = collect_timings.then(std::time::Instant::now);
            let res = header
                .relation_spans
                .par_iter()
                .map(|(name, off, len)| {
                    let end = off.checked_add(*len)?;
                    let rel = FactRelation::decode_binary(bytes.get(*off..end)?, interner_len)?;
                    Some((name.clone(), rel))
                })
                .collect();
            if let Some(t) = t0 {
                rels_dur = t.elapsed();
            }
            res
        },
    );
    let interner = interner_opt?;
    if interner.len() != interner_len {
        return None;
    }
    let relations: BTreeMap<String, FactRelation> = decoded_relations?.into_iter().collect();
    if let Some(t0) = t_total {
        timings.push(ExtractPhaseSample {
            name: "extract.decode_snapshot",
            duration: t0.elapsed(),
            detail: Some(format!(
                "bytes={}KB interner={:.2}ms ({}KB) rels={:.2}ms ({} rels)",
                total_bytes / 1024,
                intern_dur.as_secs_f64() * 1000.0,
                header.interner_len / 1024,
                rels_dur.as_secs_f64() * 1000.0,
                header.relation_spans.len(),
            )),
        });
    }

    Some((
        FactDatabase::from_parts(interner, relations),
        header.files_scanned,
        header.files_skipped,
        header.languages_seen,
    ))
}

fn load_tsconfig_aliases_from_disk(repo_root: &Path) -> (Vec<PathAliasRule>, Vec<String>) {
    let mut aliases = TsAliases::default();
    let mut visited = BTreeSet::new();
    load_tsconfig_chain(
        repo_root,
        Path::new("tsconfig.json"),
        0,
        &mut visited,
        &mut aliases,
    );
    let visited_rels = visited
        .into_iter()
        .map(|p| normalize_rel_path(&p))
        .collect();
    (aliases.into_rules(), visited_rels)
}

fn load_tsconfig_chain(
    repo_root: &Path,
    rel_config: &Path,
    depth: usize,
    visited: &mut BTreeSet<PathBuf>,
    aliases: &mut TsAliases,
) {
    if depth >= 4 || !visited.insert(rel_config.to_path_buf()) {
        return;
    }
    let abs = repo_root.join(rel_config);
    let Ok(raw) = fs::read_to_string(&abs) else {
        return;
    };
    let config_dir = rel_config
        .parent()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    if let Some(extends) = aliases.inherit(&raw, &config_dir) {
        if extends.starts_with("./") || extends.starts_with("../") {
            let parent = rel_config.parent().unwrap_or_else(|| Path::new(""));
            let mut next = parent.join(extends);
            if next.extension().is_none() {
                next.set_extension("json");
            }
            load_tsconfig_chain(repo_root, &next, depth + 1, visited, aliases);
        }
    }
}

#[derive(Deserialize)]
struct TsConfig {
    #[serde(default, rename = "compilerOptions")]
    options: TsCompilerOptions,
    extends: Option<serde_json::Value>,
}

#[derive(Default, Deserialize)]
struct TsCompilerOptions {
    #[serde(rename = "baseUrl")]
    base_url: Option<String>,
    paths: Option<OrderedPaths>,
}

// A serde_json::Value object can sort keys, losing the tie-breaker for equal prefixes.
#[derive(Deserialize)]
struct OrderedPaths(#[serde(deserialize_with = "ordered_paths")] Vec<(String, serde_json::Value)>);

fn ordered_paths<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<(String, serde_json::Value)>, D::Error> {
    struct Paths;

    impl<'de> serde::de::Visitor<'de> for Paths {
        type Value = Vec<(String, serde_json::Value)>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a TypeScript paths object")
        }

        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut map: M,
        ) -> Result<Self::Value, M::Error> {
            let mut paths = Vec::new();
            while let Some(entry) = map.next_entry()? {
                paths.push(entry);
            }
            Ok(paths)
        }
    }

    deserializer.deserialize_map(Paths)
}

#[derive(Default)]
struct TsAliases {
    base_url: Option<String>,
    paths: Option<(String, OrderedPaths)>,
}

impl TsAliases {
    fn inherit(&mut self, source: &str, config_dir: &str) -> Option<String> {
        let cleaned = crate::jsonc::strip_jsonc(source).ok()?;
        let config = serde_json::from_str::<TsConfig>(&cleaned).ok()?;
        // Visit the child first. A paths object replaces the entire parent map,
        // but baseUrl is inherited independently and applies to the winning map.
        if self.base_url.is_none() {
            self.base_url = config
                .options
                .base_url
                .map(|url| join_rel_prefix(config_dir, &url));
        }
        if self.paths.is_none() {
            self.paths = config
                .options
                .paths
                .map(|paths| (config_dir.to_owned(), paths));
        }
        match config.extends {
            Some(serde_json::Value::String(path)) => Some(path),
            _ => None,
        }
    }

    fn into_rules(self) -> Vec<PathAliasRule> {
        let mut rules = Vec::new();
        if let Some((dir, OrderedPaths(paths))) = self.paths {
            let base = self.base_url.as_deref().unwrap_or(&dir);
            for (pattern, targets_val) in paths {
                let Some(arr) = targets_val.as_array() else {
                    continue;
                };
                let targets: Vec<String> = arr
                    .iter()
                    .filter_map(|item| item.as_str())
                    .map(|target| join_rel_prefix(base, target))
                    .filter(|t| !t.is_empty())
                    .collect();
                if !targets.is_empty() {
                    rules.push(PathAliasRule { pattern, targets });
                }
            }
        }
        if let Some(base) = self.base_url {
            rules.push(PathAliasRule {
                pattern: "*".to_owned(),
                targets: vec![join_rel_prefix(&base, "*")],
            });
        }
        rules
    }
}

fn join_rel_prefix(base: &str, rel: &str) -> String {
    // Keep parent segments until the graph can check the complete, substituted target.
    let rel = rel.replace('\\', "/");
    if base.is_empty() {
        rel
    } else {
        format!("{base}/{rel}")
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

/// Builds a directory-pruning globset for exclude patterns ending in `/**`.
/// Matching directories cannot contain any non-excluded files, so `WalkDir` can skip the entire
/// subtree without descending into thousands of ignored entries.
fn build_dir_prune_globset(patterns: &[String]) -> Result<GlobSet, CoreError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let normalized = pat.replace('\\', "/");
        let trimmed = normalized.strip_prefix("./").unwrap_or(&normalized);
        if trimmed.starts_with('!') {
            continue;
        }
        let Some(dir_pat) = trimmed.strip_suffix("/**") else {
            continue;
        };
        if dir_pat.is_empty() {
            continue;
        }
        let glob = Glob::new(dir_pat).map_err(|err| CoreError::Extract {
            path: pat.clone(),
            message: format!("invalid exclude directory glob: {err}"),
        })?;
        builder.add(glob);
    }
    builder.build().map_err(|err| CoreError::Extract {
        path: "<exclude-dirs>".into(),
        message: format!("failed to build exclude directory globset: {err}"),
    })
}

/// Best-effort local Git facts. Use [`extract_git_diff_facts_with_options`] for enforcement.
pub fn extract_git_diff_facts(repo_root: &Path, db: &mut FactDatabase) {
    let _ = extract_git_diff_facts_with_options(repo_root, None, &[], db);
}

#[derive(Default)]
struct CollectedGitDiff {
    // Base data must come from the same commit as the diff, even if the ref moves.
    merge_base: Option<String>,
    name_status_nul: Option<Vec<u8>>,
    porcelain_nul: Option<(Vec<u8>, bool)>,
    unified_diff: Option<Vec<u8>>,
}

fn git_worker_result<T>(result: std::thread::Result<Result<T, CoreError>>) -> Result<T, CoreError> {
    result.map_err(|_| CoreError::Extract {
        path: String::new(),
        message: "Git change collection worker panicked".into(),
    })?
}

fn run_worktree_git(repo_root: &Path, action: &str, args: &[&str]) -> Result<Vec<u8>, CoreError> {
    let failed = |reason: String| CoreError::Extract {
        path: repo_root.display().to_string(),
        message: format!("{action} failed: {reason}"),
    };
    let output = std::process::Command::new("git")
        .args(args)
        .current_dir(repo_root)
        .output()
        .map_err(|err| failed(err.to_string()))?;
    if !output.status.success() {
        return Err(failed(format!(
            "{}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(output.stdout)
}

fn git_porcelain_status(repo_root: &Path) -> Result<Vec<u8>, CoreError> {
    run_worktree_git(
        repo_root,
        "git status",
        &[
            "--no-optional-locks",
            "status",
            "--porcelain",
            "-uall",
            "-z",
        ],
    )
}

fn git_has_head(repo_root: &Path) -> Result<bool, CoreError> {
    let output = std::process::Command::new("git")
        .args([
            "--no-optional-locks",
            "rev-parse",
            "--verify",
            "--quiet",
            "HEAD",
        ])
        .current_dir(repo_root)
        .output();
    let reason = match output {
        Ok(out) if out.status.success() => return Ok(true),
        Ok(out) if out.status.code() == Some(1) || outside_git_worktree(repo_root) => {
            return Ok(false)
        }
        Ok(out) => String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        Err(_) if outside_git_worktree(repo_root) => return Ok(false),
        Err(err) => err.to_string(),
    };
    Err(CoreError::Extract {
        path: repo_root.display().to_string(),
        message: format!("git rev-parse HEAD failed: {reason}"),
    })
}

// Git uses exit 128 for both a missing repository and a corrupt index. Only check
// for a worktree on failure, including linked worktrees and scans of subdirectories.
fn outside_git_worktree(repo_root: &Path) -> bool {
    if std::env::var_os("GIT_DIR").is_some() || std::env::var_os("GIT_WORK_TREE").is_some() {
        return false;
    }
    let Ok(root) = repo_root.canonicalize() else {
        return false;
    };
    let ceilings = std::env::var_os("GIT_CEILING_DIRECTORIES").unwrap_or_default();
    let ceilings: Vec<_> = std::env::split_paths(&ceilings)
        .filter(|p| p.is_absolute())
        .filter_map(|p| p.canonicalize().ok())
        .collect();
    // Git always checks the starting directory, but never ascends into a ceiling.
    root.ancestors()
        .take_while(|dir| *dir == root || !ceilings.iter().any(|p| p == dir))
        .all(|dir| {
            matches!(fs::symlink_metadata(dir.join(".git")), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        })
}

fn collect_git_diff_raw(
    repo_root: &Path,
    git_base_ref: Option<&str>,
    need_changed_lines: bool,
) -> Result<CollectedGitDiff, CoreError> {
    let mut out = CollectedGitDiff::default();

    if let Some(raw_base) = git_base_ref {
        let base_ref = raw_base.trim();
        // Untracked (`??`) files do not depend on the base ref, so list them beside the diff.
        let status_root = repo_root.to_path_buf();
        let untracked = std::thread::spawn(move || git_porcelain_status(&status_root));
        let merge_base = resolve_git_merge_base(repo_root, base_ref)?;

        // Diff directly from merge-base to the scanned working tree with explicit prefixes and
        // unquoted paths so committed PR changes and local edits produce exact worktree line numbers.
        let name_status_bytes = run_git_checked(
            repo_root,
            &[
                "--no-optional-locks",
                "-c",
                "core.quotepath=false",
                "diff",
                "--name-status",
                "-z",
                &merge_base,
                "--",
            ],
            base_ref,
        )?;
        let has_diff = !name_status_bytes.is_empty();
        out.name_status_nul = Some(name_status_bytes);

        if need_changed_lines && has_diff {
            out.unified_diff = Some(git_changed_lines(repo_root, &merge_base)?);
        }

        out.merge_base = Some(merge_base);
        out.porcelain_nul = Some((git_worker_result(untracked.join())?, true));
    } else {
        let stdout = match git_porcelain_status(repo_root) {
            Ok(stdout) => stdout,
            Err(_) if outside_git_worktree(repo_root) => return Ok(out),
            Err(err) => return Err(err),
        };
        let has_status = !stdout.is_empty();
        out.porcelain_nul = Some((stdout, false));

        if need_changed_lines && has_status {
            out.unified_diff = match git_changed_lines(repo_root, "HEAD") {
                Ok(bytes) => Some(bytes),
                // A repository with no commits has no HEAD to diff against.
                Err(_) if !git_has_head(repo_root)? => None,
                Err(err) => return Err(err),
            };
        }
    }

    Ok(out)
}

fn git_changed_lines(repo_root: &Path, commit: &str) -> Result<Vec<u8>, CoreError> {
    run_worktree_git(
        repo_root,
        "git diff",
        &[
            "--no-optional-locks",
            "-c",
            "core.quotepath=false",
            "diff",
            "--no-ext-diff",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "-U0",
            commit,
            "--",
        ],
    )
}

fn apply_collected_git_diff(
    extra_changed_files: &[String],
    collected: &CollectedGitDiff,
    db: &mut FactDatabase,
) {
    for raw_entry in extra_changed_files {
        if let Some((status, clean)) = parse_and_normalize_changed_file_entry(raw_entry) {
            db.insert_raw(&RawFact::new(
                REL_GIT_CHANGED_FILE,
                vec![RawValue::str(clean), RawValue::str(status)],
            ));
        }
    }
    if let Some(ref name_status_bytes) = collected.name_status_nul {
        ingest_nul_name_status(name_status_bytes, db);
    }
    if let Some((ref porcelain_bytes, untracked_only)) = collected.porcelain_nul {
        ingest_nul_porcelain_status(porcelain_bytes, db, untracked_only);
    }
    if let Some(ref diff_patch_bytes) = collected.unified_diff {
        let diff_patch = String::from_utf8_lossy(diff_patch_bytes);
        ingest_unified_diff_lines(&diff_patch, db);
    }
}

/// Extract changed files and lines relative to a merge base or the local working tree.
/// Caller-supplied paths (`path` or `STATUS:path`) supplement Git's changes.
///
/// Returns `CoreError::Extract` if worktree status fails or an explicit base is blank,
/// cannot be resolved, or shares no merge base with `HEAD`.
pub fn extract_git_diff_facts_with_options(
    repo_root: &Path,
    git_base_ref: Option<&str>,
    extra_changed_files: &[String],
    db: &mut FactDatabase,
) -> Result<(), CoreError> {
    let collected = collect_git_diff_raw(repo_root, git_base_ref, true)?;
    apply_collected_git_diff(extra_changed_files, &collected, db);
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

/// Fails when `base_ref` is blank, unknown, or shares no history with `HEAD`.
pub fn check_git_base_ref(repo_root: &Path, base_ref: &str) -> Result<(), CoreError> {
    resolve_git_merge_base(repo_root, base_ref.trim()).map(|_| ())
}

fn resolve_git_merge_base(repo_root: &Path, base_ref: &str) -> Result<String, CoreError> {
    if base_ref.is_empty() {
        return Err(CoreError::Extract {
            path: String::new(),
            message: "explicit git base ref (`-r`) cannot be blank".into(),
        });
    }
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

fn walk_dir_parallel(
    repo_root: &Path,
    dir: &Path,
    rel_dir: Option<&str>,
    exclude_set: &GlobSet,
    dir_prune_set: &GlobSet,
) -> WalkOutput {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return WalkOutput::default();
    };
    let mut out = WalkOutput::default();
    let mut subdirs: Vec<(PathBuf, Option<String>)> = Vec::new();

    for entry in read_dir {
        let Ok(entry) = entry else {
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();
        if ft.is_symlink() {
            let abs = entry.path();
            let rel = match rel_dir {
                Some("") => name.into_owned(),
                Some(prefix) => format!("{prefix}/{name}"),
                None => make_rel_path(repo_root, &abs),
            };
            out.symlinks.push(rel);
            continue;
        }
        if ft.is_dir() {
            let sub_path = entry.path();
            let sub_rel = rel_dir.map(|prefix| {
                if prefix.is_empty() {
                    name.clone().into_owned()
                } else {
                    format!("{prefix}/{name}")
                }
            });
            if DEFAULT_IGNORED_DIRS.iter().any(|ignored| *ignored == name) {
                if name != ".git" {
                    let rel = sub_rel.unwrap_or_else(|| make_rel_path(repo_root, &sub_path));
                    out.skipped_dirs.push(rel);
                }
                continue;
            }
            if !dir_prune_set.is_empty() {
                let rel_for_match = match &sub_rel {
                    Some(r) => r.as_str(),
                    None => "",
                };
                if sub_rel.is_some() {
                    if dir_prune_set.is_match(rel_for_match) {
                        if let Some(rel) = sub_rel {
                            out.skipped_dirs.push(rel);
                        }
                        continue;
                    }
                } else {
                    let rel = make_rel_path(repo_root, &sub_path);
                    if dir_prune_set.is_match(&rel) {
                        out.skipped_dirs.push(rel);
                        continue;
                    }
                }
            }
            subdirs.push((sub_path, sub_rel));
        } else if ft.is_file() {
            let abs = entry.path();
            let rel = match rel_dir {
                Some("") => name.into_owned(),
                Some(prefix) => format!("{prefix}/{name}"),
                None => make_rel_path(repo_root, &abs),
            };
            if exclude_set.is_match(&rel) {
                out.skipped_files.push(rel);
                continue;
            }
            // On Windows, `DirEntry::metadata()` reads `WIN32_FIND_DATA` already returned by
            // `FindNextFileW` with zero extra kernel syscalls.
            let stat = match entry.metadata() {
                Ok(meta) => stat_from_metadata(&meta, rel.clone()),
                Err(_) => SnapshotFileStat {
                    rel_path: rel.clone(),
                    exists: false,
                    len: 0,
                    mtime_secs: 0,
                    mtime_nanos: 0,
                },
            };
            out.files.push(CandidateFile {
                abs_path: abs,
                rel_path: rel,
                stat,
            });
        }
    }

    if !subdirs.is_empty() {
        let nested: Vec<WalkOutput> = subdirs
            .par_iter()
            .map(|(sub_path, sub_rel)| {
                walk_dir_parallel(
                    repo_root,
                    sub_path,
                    sub_rel.as_deref(),
                    exclude_set,
                    dir_prune_set,
                )
            })
            .collect();
        let total_nested_files: usize = nested.iter().map(|b| b.files.len()).sum();
        out.files.reserve(total_nested_files);
        for mut batch in nested {
            out.files.append(&mut batch.files);
            out.skipped_dirs.append(&mut batch.skipped_dirs);
            out.skipped_files.append(&mut batch.skipped_files);
            out.symlinks.append(&mut batch.symlinks);
        }
    }

    out
}

fn collect_files_with_walk(
    repo_root: &Path,
    targets: &[PathBuf],
    exclude_set: &GlobSet,
    dir_prune_set: &GlobSet,
) -> Result<WalkOutput, CoreError> {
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

    let mut out = WalkOutput::default();

    for target in roots {
        let Ok(meta) = fs::metadata(&target) else {
            return Err(CoreError::Extract {
                path: target.to_string_lossy().to_string(),
                message: "target path does not exist".into(),
            });
        };
        if meta.is_file() {
            let rel = make_rel_path(repo_root, &target);
            if exclude_set.is_match(&rel) {
                out.skipped_files.push(rel);
            } else {
                let stat = stat_from_metadata(&meta, rel.clone());
                out.files.push(CandidateFile {
                    abs_path: target,
                    rel_path: rel,
                    stat,
                });
            }
            continue;
        }

        let initial_rel = target.strip_prefix(repo_root).ok().map(normalize_rel_path);
        let mut dir_walk = walk_dir_parallel(
            repo_root,
            &target,
            initial_rel.as_deref(),
            exclude_set,
            dir_prune_set,
        );
        out.files.append(&mut dir_walk.files);
        out.skipped_dirs.append(&mut dir_walk.skipped_dirs);
        out.skipped_files.append(&mut dir_walk.skipped_files);
        out.symlinks.append(&mut dir_walk.symlinks);
    }

    out.files
        .sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
    out.files.dedup_by(|a, b| a.rel_path == b.rel_path);
    out.skipped_dirs.sort_unstable();
    out.skipped_dirs.dedup();
    out.skipped_files.sort_unstable();
    out.skipped_files.dedup();
    out.symlinks.sort_unstable();
    out.symlinks.dedup();
    Ok(out)
}

fn make_rel_path(repo_root: &Path, abs: &Path) -> String {
    match abs.strip_prefix(repo_root) {
        Ok(rel) => normalize_rel_path(rel),
        Err(_) => normalize_rel_path(abs),
    }
}

#[cfg(all(test, feature = "full"))]
mod tests;
