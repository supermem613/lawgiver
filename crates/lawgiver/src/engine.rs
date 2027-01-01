use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use lawgiver_core::cache::{snapshot_stat_matches, FlatCache, SnapshotFileStat};
use lawgiver_core::facts::{
    FactDatabase, FactValue, REL_CALL, REL_FILE, REL_LOADED_POLICY, REL_TEST_CONTEXT,
};
use lawgiver_core::finding::{Finding, HookDecision, LawLayer, Severity};
use lawgiver_core::schema::CACHE_SCHEMA_VERSION;
use lawgiver_datalog::ast::LawProgram;
use lawgiver_datalog::eval::{evaluate_law_with_cache, EvalCache, RawViolation};
use lawgiver_extract::{
    check_git_base_ref, preload_snapshot_for_key, validate_workspace_state_with_walk,
    walk_workspace_files, ExtractOptions, LawDemand, RelationPathFilter, WorkspaceValidationState,
};
use lawgiver_extract::{ExternalExtractorSpec, ExtractorRegistry};
use lawgiver_laws::config::{default_cache_dir, LawgiverConfig};
use lawgiver_laws::dedup::{DedupReport, LoadedLaw};
use lawgiver_laws::loader::{
    collect_law_and_config_manifest, load_explicit_law_files, load_policy_config,
    load_workspace_laws_for_scan, LoadOptions,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::perf::{duration_ms, LawTiming, PerfCollector, PerfMode};

#[derive(Default)]
pub struct ScanOptions {
    pub paths: Vec<String>,
    pub laws: Vec<String>,
    pub config: Option<String>,
    pub cache_dir: Option<String>,
    pub base_ref: Option<String>,
    pub changed_files: Vec<String>,
    pub use_cache: bool,
    pub allow_repo_extractors: bool,
    pub excludes: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("law loading failed: {0}")]
    Load(String),
    #[error("extractor registration failed: {0}")]
    Registry(String),
    #[error("extraction failed: {0}")]
    Extract(String),
}

const FINDINGS_CACHE_MAGIC: &[u8; 8] = b"LGFR\x01\x00\x00\x00";

/// Postcard-safe mirror of `Finding` without `skip_serializing_if` attributes that break
/// non-self-describing binary formats.
#[derive(Debug, Serialize, Deserialize)]
struct CachedFinding {
    law_id: String,
    severity: Severity,
    file: String,
    line: i64,
    column: i64,
    symbol: String,
    message: String,
    fix: Option<String>,
    context: Option<String>,
    decision: Option<HookDecision>,
    layer: LawLayer,
}

impl From<&Finding> for CachedFinding {
    fn from(f: &Finding) -> Self {
        Self {
            law_id: f.law_id.clone(),
            severity: f.severity,
            file: f.file.clone(),
            line: f.line,
            column: f.column,
            symbol: f.symbol.clone(),
            message: f.message.clone(),
            fix: f.fix.clone(),
            context: f.context.clone(),
            decision: f.decision,
            layer: f.layer,
        }
    }
}

impl From<CachedFinding> for Finding {
    fn from(c: CachedFinding) -> Self {
        Self {
            law_id: c.law_id,
            severity: c.severity,
            file: c.file,
            line: c.line,
            column: c.column,
            symbol: c.symbol,
            message: c.message,
            fix: c.fix,
            context: c.context,
            decision: c.decision,
            layer: c.layer,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct FindingsCacheEntry {
    written_at_secs: u64,
    config_manifest: Vec<SnapshotFileStat>,
    law_manifest: Vec<SnapshotFileStat>,
    workspace: WorkspaceValidationState,
    files_scanned: usize,
    files_skipped: usize,
    laws_evaluated: usize,
    deduped_laws: usize,
    total_facts: usize,
    relations: usize,
    languages_seen: Vec<String>,
    skipped_untrusted_extractors: Vec<String>,
    dedup_report: DedupReport,
    raw_findings: Vec<CachedFinding>,
}

fn current_exe_fingerprint() -> (u64, u64, u32) {
    std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| {
            let (secs, nanos) = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| (d.as_secs(), d.subsec_nanos()))
                .unwrap_or((0, 0));
            (m.len(), secs, nanos)
        })
        .unwrap_or((0, 0, 0))
}

fn findings_cache_key(opts: &ScanOptions, resolved_config: Option<&Path>) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(FINDINGS_CACHE_MAGIC);
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(b"\0");
    hasher.update(&CACHE_SCHEMA_VERSION.to_le_bytes());
    let (exe_len, exe_secs, exe_nanos) = current_exe_fingerprint();
    hasher.update(&exe_len.to_le_bytes());
    hasher.update(&exe_secs.to_le_bytes());
    hasher.update(&exe_nanos.to_le_bytes());
    hasher.update(b"\0");
    hasher.update(&[u8::from(opts.allow_repo_extractors)]);
    if let Some(cfg) = resolved_config {
        hasher.update(b"cfg:");
        hasher.update(cfg.to_string_lossy().as_bytes());
    }
    hasher.update(b"\0laws:");
    hasher.update(&(opts.laws.len() as u64).to_le_bytes());
    for l in &opts.laws {
        hasher.update(l.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(b"excl:");
    hasher.update(&(opts.excludes.len() as u64).to_le_bytes());
    for x in &opts.excludes {
        hasher.update(x.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(b"chg:");
    hasher.update(&(opts.changed_files.len() as u64).to_le_bytes());
    for c in &opts.changed_files {
        hasher.update(c.as_bytes());
        hasher.update(b"\0");
    }
    hasher.finalize().to_hex().to_string()
}

fn manifest_matches(
    actual: &[SnapshotFileStat],
    expected: &[SnapshotFileStat],
    safe_cutoff_secs: u64,
) -> bool {
    actual.len() == expected.len()
        && actual
            .iter()
            .zip(expected.iter())
            .all(|(a, e)| a.rel_path == e.rel_path && snapshot_stat_matches(a, e, safe_cutoff_secs))
}

fn stats_are_settled(stats: &[SnapshotFileStat], safe_cutoff_secs: u64) -> bool {
    stats
        .iter()
        .all(|s| !s.exists || s.mtime_secs < safe_cutoff_secs)
}

fn findings_inputs_are_settled(
    config_manifest: &[SnapshotFileStat],
    law_manifest: &[SnapshotFileStat],
    ws: &WorkspaceValidationState,
    safe_cutoff_secs: u64,
) -> bool {
    if !stats_are_settled(config_manifest, safe_cutoff_secs)
        || !stats_are_settled(law_manifest, safe_cutoff_secs)
        || !stats_are_settled(&ws.file_manifest, safe_cutoff_secs)
        || !stats_are_settled(&ws.extra_manifest, safe_cutoff_secs)
    {
        return false;
    }
    if ws.need_git_diff {
        let Some(git) = ws.git_status.as_ref() else {
            return false;
        };
        if !stats_are_settled(&git.git_meta_manifest, safe_cutoff_secs)
            || !stats_are_settled(&git.tracked_extra_manifest, safe_cutoff_secs)
            || !stats_are_settled(&git.unignored_extra_files, safe_cutoff_secs)
        {
            return false;
        }
    }
    true
}

fn decode_findings_cache_entry(bytes: &[u8]) -> Option<FindingsCacheEntry> {
    if bytes.get(..8) != Some(FINDINGS_CACHE_MAGIC.as_slice()) {
        return None;
    }
    postcard::from_bytes(&bytes[8..]).ok()
}

fn encode_findings_cache_entry(entry: &FindingsCacheEntry) -> Option<Vec<u8>> {
    let payload = postcard::to_allocvec(entry).ok()?;
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(FINDINGS_CACHE_MAGIC);
    out.extend_from_slice(&payload);
    Some(out)
}

pub fn resolve_cache_dir(
    cli_override: Option<&str>,
    config_override: Option<&str>,
    repo_root: &Path,
) -> PathBuf {
    if let Some(dir) = cli_override {
        let p = PathBuf::from(dir);
        return if p.is_absolute() {
            p
        } else {
            repo_root.join(p)
        };
    }
    if let Some(dir) = config_override {
        let p = PathBuf::from(dir);
        return if p.is_absolute() {
            p
        } else {
            repo_root.join(p)
        };
    }
    default_cache_dir()
}

pub fn build_registry(
    repo_root: &Path,
    config: &LawgiverConfig,
    allow_repo_extractors: bool,
) -> Result<(ExtractorRegistry, Vec<String>), String> {
    let mut registry = ExtractorRegistry::with_builtins();
    let mut skipped_untrusted = Vec::new();
    for (id, ext) in &config.extractors {
        if !allow_repo_extractors {
            skipped_untrusted.push(id.clone());
            continue;
        }
        registry
            .register_external(ExternalExtractorSpec {
                id: id.clone(),
                domain: ext.domain,
                language: ext.language.clone(),
                version: ext.version.clone(),
                extensions: ext.extensions.clone(),
                emits: ext.emits.clone(),
                command: ext.command.clone(),
                work_dir: Some(repo_root.to_path_buf()),
            })
            .map_err(|e| e.to_string())?;
    }
    Ok((registry, skipped_untrusted))
}

/// Interpolates `{symbol}`, `{file}`, and `{law_id}` placeholders in `@message`, `@fix`,
/// and `@context` templates so findings and hook guidance can report exact matched tokens.
pub fn interpolate_finding_template(
    template: &str,
    law_id: &str,
    file: &str,
    symbol: &str,
) -> String {
    if !template.contains('{') {
        return template.to_owned();
    }
    template
        .replace("{symbol}", symbol)
        .replace("{file}", file)
        .replace("{law_id}", law_id)
}

pub fn raw_to_finding(loaded: &LoadedLaw, raw: RawViolation) -> Finding {
    let law_id = loaded.program.id.clone();
    let raw_msg = raw
        .custom_message
        .unwrap_or_else(|| loaded.program.message.clone());
    let message = interpolate_finding_template(&raw_msg, &law_id, &raw.file, &raw.symbol);
    let fix = loaded
        .program
        .fix
        .as_deref()
        .map(|s| interpolate_finding_template(s, &law_id, &raw.file, &raw.symbol));
    let context = loaded
        .program
        .context
        .as_deref()
        .map(|s| interpolate_finding_template(s, &law_id, &raw.file, &raw.symbol));
    Finding {
        law_id,
        severity: loaded.program.severity,
        file: raw.file,
        line: raw.line,
        column: raw.column,
        symbol: raw.symbol,
        message,
        fix,
        context,
        decision: loaded.program.decision,
        layer: loaded.layer,
    }
}

pub fn build_law_demands(laws: &[LoadedLaw]) -> Vec<LawDemand> {
    laws.iter()
        .flat_map(|loaded| program_demands(&loaded.program))
        .collect()
}

/// Split result-file inputs from dependencies that may come from other languages.
pub fn program_demands(program: &LawProgram) -> Vec<LawDemand> {
    let plan = program.demand_plan();
    let convert = |filter: lawgiver_datalog::demand::CompiledPathFilter| RelationPathFilter {
        fingerprint: filter.fingerprint,
        matcher: filter.matcher,
    };
    let mut local = LawDemand {
        lang: program.lang.clone(),
        ..LawDemand::default()
    };
    let mut global = LawDemand::default();
    let mut filters = plan.edb_file_filters();
    let mut callees = plan.callee_filter().map(convert);
    let context_sites = plan.test_context_sites();
    for rel in plan.relations {
        let demand = if plan.cross_file.contains(&rel) {
            &mut global
        } else {
            &mut local
        };
        if let Some(filter) = filters.remove(&rel) {
            demand.relation_filters.insert(rel.clone(), convert(filter));
        }
        if rel == REL_CALL {
            demand.callee_filter = callees.take();
        } else if rel == REL_TEST_CONTEXT {
            demand.test_context_sites = context_sites;
        }
        demand.relations.insert(rel);
    }
    if plan.needs_language_files && program.lang.as_deref() != Some("hook") {
        global.relations.insert(REL_FILE.into());
        global.relation_filters.remove(REL_FILE);
    }
    // An empty LawDemand is a wildcard, not a request for zero facts.
    [local, global]
        .into_iter()
        .filter(|d| !d.relations.is_empty())
        .collect()
}

pub struct ScanReport {
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub laws_evaluated: usize,
    pub languages_seen: Vec<String>,
    pub cache_dir: Option<String>,
    pub cache_hits: usize,
    pub cache_misses: usize,
    pub skipped_untrusted_extractors: Vec<String>,
    pub dedup_report: DedupReport,
    pub raw_findings: Vec<Finding>,
    pub law_errors: Vec<String>,
}

pub fn scan_explicit_file(
    cwd: &Path,
    input: &str,
    policy_files: &[String],
    perf: &mut PerfCollector,
) -> Result<ScanReport, ScanError> {
    let started = Instant::now();
    let paths: Vec<_> = policy_files.iter().map(|p| resolve_path(cwd, p)).collect();
    let law_set =
        load_explicit_law_files(&paths).map_err(|err| ScanError::Load(err.to_string()))?;
    perf.counts.active_laws = law_set.laws.len();
    perf.counts.deduped_laws = law_set.report.collapsed_by_id + law_set.report.collapsed_by_ast;
    perf.record_phase("load_laws", started.elapsed(), None);

    let started = Instant::now();
    let path = resolve_path(cwd, input);
    if !path.is_file() {
        return Err(ScanError::Extract(format!(
            "expected a target file: {}",
            path.display()
        )));
    }
    let name = path
        .strip_prefix(cwd)
        .unwrap_or(&path)
        .to_string_lossy()
        .replace('\\', "/");
    let registry = ExtractorRegistry::with_builtins();
    let extractor = registry
        .find_for_path(&name)
        .ok_or_else(|| ScanError::Extract(format!("no built-in extractor for `{name}`")))?;
    let source = std::fs::read_to_string(&path)
        .map_err(|err| ScanError::Extract(format!("{}: {err}", path.display())))?;
    let demands = build_law_demands(&law_set.laws);
    let db = registry
        .extract_single_file_for_demands(&name, &source, &demands)
        .map_err(|err| ScanError::Extract(err.to_string()))?;
    perf.counts.files_scanned = 1;
    perf.counts.total_facts = db.total_facts();
    perf.counts.relations = db.relation_names().len();
    perf.record_phase("extract_file", started.elapsed(), None);

    let (raw_findings, law_errors) = evaluate_scan_laws(&law_set.laws, &db, perf);
    Ok(ScanReport {
        files_scanned: 1,
        files_skipped: 0,
        laws_evaluated: law_set.laws.len(),
        languages_seen: vec![extractor.language().to_owned()],
        cache_dir: None,
        cache_hits: 0,
        cache_misses: 0,
        skipped_untrusted_extractors: Vec::new(),
        dedup_report: law_set.report,
        raw_findings,
        law_errors,
    })
}

pub fn scan(
    cwd: &Path,
    opts: &ScanOptions,
    perf: &mut PerfCollector,
) -> Result<ScanReport, ScanError> {
    let run_started_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let resolved_config = opts.config.as_deref().map(|p| resolve_path(cwd, p));
    let load_opts = LoadOptions {
        repo_root: cwd.to_path_buf(),
        config_path: resolved_config.clone(),
        hook_laws_dir: None,
        filter_laws: opts.laws.clone(),
    };

    // 0. Deterministic findings-result cache fast path for unchanged whole-workspace scans.
    // Bypasses `.dl` parsing, 11+ MB snapshot decoding, Datalog evaluation, and heap teardown
    // whenever config, `.dl` files, workspace files, and git state all match before `safe_cutoff`.
    let eligible_for_findings_cache =
        opts.use_cache && opts.paths.is_empty() && perf.mode != PerfMode::Verbose;
    let mut early_manifest = None;
    let mut early_cache: Option<FlatCache> = None;
    let mut findings_key: Option<String> = None;
    let mut pre_walk = None;
    let mut preload_snap_key: Option<String> = None;

    if eligible_for_findings_cache {
        let probe_start = Instant::now();
        if let Ok(settings) = load_policy_config(&load_opts) {
            let early_config = settings.config;
            if early_config.extractors.is_empty() {
                let cache_root = resolve_cache_dir(
                    opts.cache_dir.as_deref(),
                    early_config.cache_dir.as_deref(),
                    cwd,
                );
                let mut expected_excludes = early_config.exclude;
                expected_excludes.extend(opts.excludes.iter().cloned());
                let key = findings_cache_key(opts, resolved_config.as_deref());
                let collect_timings = perf.enabled();

                // Overlap the parallel workspace walk with cache bucket open, law/config manifest
                // statting, and findings-cache decode so probe overhead is hidden behind the walk.
                let mut walk_dur = std::time::Duration::ZERO;
                let mut meta_dur = std::time::Duration::ZERO;
                let (walk_res, (cache, manifest, cached_entry)) = std::thread::scope(|scope| {
                    let meta_handle = scope.spawn(|| {
                        let t0 = collect_timings.then(Instant::now);
                        let cache = FlatCache::for_repo(&cache_root, cwd);
                        let manifest = collect_law_and_config_manifest(&load_opts);
                        let entry = cache
                            .read_snapshot_bytes(&key)
                            .and_then(|bytes| decode_findings_cache_entry(&bytes));
                        let elapsed = t0.map(|t| t.elapsed()).unwrap_or_default();
                        ((cache, manifest, entry), elapsed)
                    });
                    let tw = collect_timings.then(Instant::now);
                    let walk_res = walk_workspace_files(cwd, &expected_excludes);
                    if let Some(t) = tw {
                        walk_dur = t.elapsed();
                    }
                    let (meta, m_elapsed) = meta_handle.join().unwrap_or_else(|_| {
                        (
                            (
                                FlatCache::for_repo(&cache_root, cwd),
                                collect_law_and_config_manifest(&load_opts),
                                None,
                            ),
                            std::time::Duration::ZERO,
                        )
                    });
                    meta_dur = m_elapsed;
                    (walk_res, meta)
                });

                // The key does not contain the base ref, so an entry can answer a run with one only
                // when no law reads git facts.
                let cached_entry = cached_entry
                    .filter(|entry| opts.base_ref.is_none() || !entry.workspace.need_git_diff);

                if let Ok(walk) = walk_res {
                    if let Some(entry) = cached_entry {
                        let safe_cutoff = entry.written_at_secs.saturating_sub(1);
                        let laws_and_cfg_match = manifest_matches(
                            &manifest.config_manifest,
                            &entry.config_manifest,
                            safe_cutoff,
                        ) && manifest_matches(
                            &manifest.law_manifest,
                            &entry.law_manifest,
                            safe_cutoff,
                        ) && entry.workspace.exclude_globs
                            == expected_excludes;

                        if laws_and_cfg_match {
                            let (hit, val_timings) = validate_workspace_state_with_walk(
                                cwd,
                                &entry.workspace,
                                &walk,
                                safe_cutoff,
                                collect_timings,
                            );
                            if hit {
                                if let Some(base_ref) = opts.base_ref.as_deref() {
                                    check_git_base_ref(cwd, base_ref)
                                        .map_err(|err| ScanError::Extract(err.to_string()))?;
                                }
                                perf.counts.active_laws = entry.laws_evaluated;
                                perf.counts.deduped_laws = entry.deduped_laws;
                                perf.counts.files_scanned = entry.files_scanned;
                                perf.counts.cache_hits = entry.files_scanned;
                                perf.counts.total_facts = entry.total_facts;
                                perf.counts.relations = entry.relations;
                                perf.record_phase(
                                    "findings_cache",
                                    probe_start.elapsed(),
                                    Some(format!(
                                        "hit (walk={:.2}ms meta={:.2}ms, {} files, {} laws)",
                                        walk_dur.as_secs_f64() * 1000.0,
                                        meta_dur.as_secs_f64() * 1000.0,
                                        entry.files_scanned,
                                        entry.laws_evaluated,
                                    )),
                                );
                                for sample in val_timings {
                                    perf.record_phase(sample.name, sample.duration, sample.detail);
                                }
                                let cache_dir_str =
                                    Some(cache.root().to_string_lossy().to_string());
                                return Ok(ScanReport {
                                    files_scanned: entry.files_scanned,
                                    files_skipped: entry.files_skipped,
                                    laws_evaluated: entry.laws_evaluated,
                                    languages_seen: entry.languages_seen,
                                    cache_dir: cache_dir_str,
                                    cache_hits: entry.files_scanned,
                                    cache_misses: 0,
                                    skipped_untrusted_extractors: entry
                                        .skipped_untrusted_extractors,
                                    dedup_report: entry.dedup_report,
                                    raw_findings: entry
                                        .raw_findings
                                        .into_iter()
                                        .map(Finding::from)
                                        .collect(),
                                    law_errors: Vec::new(),
                                });
                            }
                            perf.record_phase(
                                "findings_cache",
                                probe_start.elapsed(),
                                Some(format!(
                                    "miss (workspace/git, walk={:.2}ms meta={:.2}ms)",
                                    walk_dur.as_secs_f64() * 1000.0,
                                    meta_dur.as_secs_f64() * 1000.0,
                                )),
                            );
                            for sample in val_timings {
                                perf.record_phase(sample.name, sample.duration, sample.detail);
                            }
                            preload_snap_key = Some(entry.workspace.snapshot_key);
                        } else {
                            perf.record_phase(
                                "findings_cache",
                                probe_start.elapsed(),
                                Some(format!(
                                    "miss (laws/config, walk={:.2}ms meta={:.2}ms)",
                                    walk_dur.as_secs_f64() * 1000.0,
                                    meta_dur.as_secs_f64() * 1000.0,
                                )),
                            );
                        }
                    } else {
                        perf.record_phase(
                            "findings_cache",
                            probe_start.elapsed(),
                            Some(format!(
                                "miss (cold, walk={:.2}ms meta={:.2}ms)",
                                walk_dur.as_secs_f64() * 1000.0,
                                meta_dur.as_secs_f64() * 1000.0,
                            )),
                        );
                    }
                    pre_walk = Some(walk);
                }

                early_manifest = Some(manifest);
                early_cache = Some(cache);
                findings_key = Some(key);
            }
        }
    }

    // 1. Load laws & config (overlapped with workspace snapshot preload when a workspace/git miss
    // already validated laws & config and completed the directory walk).
    let phase_start = Instant::now();
    let (workspace_res, preloaded_snapshot) =
        if let (Some(ref cache), Some(snap_key)) = (&early_cache, preload_snap_key) {
            std::thread::scope(|scope| {
                let snap_handle = scope.spawn(|| {
                    preload_snapshot_for_key(cache, &snap_key).map(|p| (snap_key.clone(), p))
                });
                let ws = load_workspace_laws_for_scan(&load_opts, opts.allow_repo_extractors);
                let preloaded = snap_handle.join().ok().flatten();
                (ws, preloaded)
            })
        } else {
            (
                load_workspace_laws_for_scan(&load_opts, opts.allow_repo_extractors),
                None,
            )
        };
    let workspace = workspace_res.map_err(|err| ScanError::Load(err.to_string()))?;
    perf.counts.active_laws = workspace.law_set.laws.len();
    perf.counts.deduped_laws =
        workspace.law_set.report.collapsed_by_id + workspace.law_set.report.collapsed_by_ast;
    perf.record_phase(
        "load_laws",
        phase_start.elapsed(),
        Some(format!(
            "{} active ({} deduped)",
            workspace.law_set.laws.len(),
            perf.counts.deduped_laws
        )),
    );

    let phase_start = Instant::now();
    let (registry, skipped_untrusted_extractors) =
        build_registry(cwd, &workspace.config, opts.allow_repo_extractors)
            .map_err(ScanError::Registry)?;

    let cache = if !opts.use_cache {
        None
    } else if let Some(c) = early_cache {
        Some(c)
    } else {
        let cache_root = resolve_cache_dir(
            opts.cache_dir.as_deref(),
            workspace.config.cache_dir.as_deref(),
            cwd,
        );
        Some(FlatCache::for_repo(&cache_root, cwd))
    };
    perf.record_phase("build_registry", phase_start.elapsed(), None);

    // 2. Discover files, extract facts in parallel, and build whole-repo import graph.
    let phase_start = Instant::now();
    let mut exclude_globs = workspace.config.exclude.clone();
    exclude_globs.extend(opts.excludes.iter().cloned());
    let targets: Vec<PathBuf> = opts.paths.iter().map(|p| resolve_path(cwd, p)).collect();
    let law_demands = build_law_demands(&workspace.law_set.laws);
    let need_policy_paths = law_demands
        .iter()
        .any(|d| d.relations.contains(REL_LOADED_POLICY));
    let extract_opts = ExtractOptions {
        exclude_globs,
        use_cache: opts.use_cache,
        law_demands: Some(law_demands),
        git_base_ref: opts.base_ref.clone(),
        changed_files: opts.changed_files.clone(),
        collect_timings: perf.enabled(),
        ..ExtractOptions::default()
    };

    let extraction = registry
        .extract_paths_with_preloaded(
            cwd,
            &targets,
            cache.as_ref(),
            &extract_opts,
            pre_walk,
            preloaded_snapshot,
        )
        .map_err(|err| ScanError::Extract(err.to_string()))?;

    let mut db = extraction.db;
    workspace.inject_law_params(&mut db);
    // Use the effective law set, not discovery or the per-file fact cache.
    if need_policy_paths {
        db.remove_relation(REL_LOADED_POLICY);
        for law in &workspace.law_set.laws {
            if law.layer == LawLayer::Repo {
                if let Ok(path) = Path::new(&law.source_path).strip_prefix(cwd) {
                    let path = path.to_string_lossy().replace('\\', "/");
                    let id = db.interner.intern(&path);
                    db.insert_tuple(REL_LOADED_POLICY, vec![FactValue::Sym(id)]);
                }
            }
        }
    }
    let total_facts = db.total_facts();
    let relations = db.relation_names().len();
    perf.counts.files_scanned = extraction.files_scanned;
    perf.counts.cache_hits = extraction.cache_stats.hits;
    perf.counts.cache_misses = extraction.cache_stats.misses;
    perf.counts.cache_writes = extraction.cache_stats.writes;
    perf.counts.total_facts = total_facts;
    perf.counts.relations = relations;
    perf.record_phase(
        "extract_and_graph",
        phase_start.elapsed(),
        Some(format!(
            "{} files ({} hits / {} misses), {} facts across {} relations",
            extraction.files_scanned,
            extraction.cache_stats.hits,
            extraction.cache_stats.misses,
            perf.counts.total_facts,
            perf.counts.relations
        )),
    );
    for sample in extraction.timings {
        perf.record_phase(sample.name, sample.duration, sample.detail);
    }

    let (raw_findings, law_errors) = evaluate_scan_laws(&workspace.law_set.laws, &db, perf);

    // Persist deterministic findings-result cache when all inputs are stat/git-verifiable, pure,
    // and strictly older than `safe_cutoff` (writing an entry with unsettled files can never hit).
    if eligible_for_findings_cache
        && law_errors.is_empty()
        && workspace.config.extractors.is_empty()
    {
        if let (Some(cache_ref), Some(ws_state)) = (cache.as_ref(), extraction.validation) {
            let manifest =
                early_manifest.unwrap_or_else(|| collect_law_and_config_manifest(&load_opts));
            let safe_cutoff = run_started_secs.saturating_sub(1);
            if findings_inputs_are_settled(
                &manifest.config_manifest,
                &manifest.law_manifest,
                &ws_state,
                safe_cutoff,
            ) {
                let write_start = Instant::now();
                let key = findings_key
                    .unwrap_or_else(|| findings_cache_key(opts, resolved_config.as_deref()));
                let entry = FindingsCacheEntry {
                    written_at_secs: run_started_secs,
                    config_manifest: manifest.config_manifest,
                    law_manifest: manifest.law_manifest,
                    workspace: ws_state,
                    files_scanned: extraction.files_scanned,
                    files_skipped: extraction.files_skipped,
                    laws_evaluated: workspace.law_set.laws.len(),
                    deduped_laws: perf.counts.deduped_laws,
                    total_facts,
                    relations,
                    languages_seen: extraction.languages_seen.clone(),
                    skipped_untrusted_extractors: skipped_untrusted_extractors.clone(),
                    dedup_report: workspace.law_set.report.clone(),
                    raw_findings: raw_findings.iter().map(CachedFinding::from).collect(),
                };
                if let Some(encoded) = encode_findings_cache_entry(&entry) {
                    let bytes_kb = encoded.len() / 1024;
                    let _ = cache_ref.write_snapshot_bytes(&key, &encoded);
                    perf.record_phase(
                        "findings_cache_write",
                        write_start.elapsed(),
                        Some(format!("bytes={bytes_kb}KB")),
                    );
                }
            }
        }
    }

    let cache_dir_str = cache
        .as_ref()
        .map(|c| c.root().to_string_lossy().to_string());
    Ok(ScanReport {
        files_scanned: extraction.files_scanned,
        files_skipped: extraction.files_skipped,
        laws_evaluated: workspace.law_set.laws.len(),
        languages_seen: extraction.languages_seen,
        cache_dir: cache_dir_str,
        cache_hits: extraction.cache_stats.hits,
        cache_misses: extraction.cache_stats.misses,
        skipped_untrusted_extractors,
        dedup_report: workspace.law_set.report,
        raw_findings,
        law_errors,
    })
}

fn evaluate_scan_laws(
    laws: &[LoadedLaw],
    db: &FactDatabase,
    perf: &mut PerfCollector,
) -> (Vec<Finding>, Vec<String>) {
    let phase_start = Instant::now();
    let measure_laws = perf.enabled();
    struct LawEvalOutcome {
        result: Result<Vec<Finding>, String>,
        timing: Option<LawTiming>,
    }

    let eval_results: Vec<LawEvalOutcome> = laws
        .par_iter()
        .map_init(EvalCache::new, |cache, loaded| {
            let l_start = if measure_laws {
                Some(Instant::now())
            } else {
                None
            };
            let result = evaluate_law_with_cache(&loaded.program, db, cache)
                .map(|raws| {
                    raws.into_iter()
                        .map(|raw| raw_to_finding(loaded, raw))
                        .collect::<Vec<_>>()
                })
                .map_err(|e| format!("{}: {e}", loaded.program.id));
            let count = result.as_ref().map(Vec::len).unwrap_or(0);
            let timing = l_start.map(|t| LawTiming {
                law_id: loaded.program.id.clone(),
                duration_ms: duration_ms(t.elapsed()),
                findings: count,
            });
            LawEvalOutcome { result, timing }
        })
        .collect();

    let mut raw_findings = Vec::new();
    let mut law_errors = Vec::new();
    let mut law_timings = Vec::new();
    for outcome in eval_results {
        match outcome.result {
            Ok(mut findings) => raw_findings.append(&mut findings),
            Err(err) => law_errors.push(err),
        }
        if let Some(t) = outcome.timing {
            law_timings.push(t);
        }
    }
    perf.set_law_timings(law_timings);
    perf.record_phase(
        "evaluate_laws",
        phase_start.elapsed(),
        Some(format!("{} raw findings", raw_findings.len())),
    );
    (raw_findings, law_errors)
}

pub fn resolve_path(cwd: &Path, input: &str) -> PathBuf {
    let p = PathBuf::from(input);
    if p.is_absolute() {
        p
    } else {
        cwd.join(p)
    }
}
