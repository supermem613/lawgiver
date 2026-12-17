use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use lawgiver_core::cache::{snapshot_stat_matches, FlatCache, SnapshotFileStat};
use lawgiver_core::finding::{Finding, HookDecision, LawLayer, Severity};
use lawgiver_core::schema::CACHE_SCHEMA_VERSION;
use lawgiver_datalog::eval::{evaluate_law_with_cache, EvalCache};
use lawgiver_extract::{
    preload_snapshot_for_key, validate_workspace_state_with_walk, walk_workspace_files,
    ExtractOptions, LawDemand, RelationPathFilter, WorkspaceValidationState,
};
use lawgiver_laws::dedup::{deduplicate_findings, DedupReport};
use lawgiver_laws::loader::{
    collect_law_and_config_manifest, load_early_config, load_workspace_laws, LoadOptions,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::args::{EnforceOpts, GlobalOpts, OutputFormat};
use crate::commands::{build_registry, raw_to_finding, resolve_cache_dir, write_err, write_ok};
use crate::perf::{duration_ms, LawTiming, PerfCollector, PerfMode};
use crate::{RunOutcome, VERSION};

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

fn findings_cache_key(
    user_dir: &Path,
    opts: &EnforceOpts,
    resolved_config: Option<&Path>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(FINDINGS_CACHE_MAGIC);
    hasher.update(VERSION.as_bytes());
    hasher.update(b"\0");
    hasher.update(&CACHE_SCHEMA_VERSION.to_le_bytes());
    let (exe_len, exe_secs, exe_nanos) = current_exe_fingerprint();
    hasher.update(&exe_len.to_le_bytes());
    hasher.update(&exe_secs.to_le_bytes());
    hasher.update(&exe_nanos.to_le_bytes());
    hasher.update(user_dir.to_string_lossy().as_bytes());
    hasher.update(b"\0");
    hasher.update(&[u8::from(opts.no_user_laws), u8::from(opts.allow_repo_extractors)]);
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
        && actual.iter().zip(expected.iter()).all(|(a, e)| {
            a.rel_path == e.rel_path && snapshot_stat_matches(a, e, safe_cutoff_secs)
        })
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

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct EnforceSummary {
    files_scanned: usize,
    files_skipped: usize,
    laws_evaluated: usize,
    errors: usize,
    warnings: usize,
    infos: usize,
    shadows: usize,
    baseline_suppressed: usize,
    collapsed_findings: usize,
    languages: Vec<String>,
    cache_dir: Option<String>,
    cache_hits: usize,
    cache_misses: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    skipped_untrusted_extractors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shadow_log_error: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct EnforceOutput {
    summary: EnforceSummary,
    dedup: DedupReport,
    findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    law_errors: Vec<String>,
}

pub(crate) fn build_law_demands(laws: &[lawgiver_laws::dedup::LoadedLaw]) -> Vec<LawDemand> {
    laws.iter()
        .map(|loaded| {
            let relation_filters = loaded
                .program
                .edb_file_filters()
                .into_iter()
                .map(|(rel, compiled)| {
                    (
                        rel,
                        RelationPathFilter {
                            fingerprint: compiled.fingerprint,
                            matcher: compiled.matcher,
                        },
                    )
                })
                .collect();
            LawDemand {
                lang: loaded.program.lang.clone(),
                relations: loaded.program.edb_relations(),
                relation_filters,
            }
        })
        .collect()
}

struct EnforceFinishInput {
    files_scanned: usize,
    files_skipped: usize,
    laws_evaluated: usize,
    languages_seen: Vec<String>,
    cache_dir: Option<String>,
    cache_hits: usize,
    cache_misses: usize,
    skipped_untrusted_extractors: Vec<String>,
    dedup_report: DedupReport,
    raw_findings: Vec<Finding>,
    law_errors: Vec<String>,
}

fn finish_enforce<W: Write>(
    opts: &EnforceOpts,
    cwd: &Path,
    started: Instant,
    mut perf: PerfCollector,
    input: EnforceFinishInput,
    stdout: &mut W,
) -> RunOutcome {
    let EnforceFinishInput {
        files_scanned,
        files_skipped,
        laws_evaluated,
        languages_seen,
        cache_dir,
        cache_hits,
        cache_misses,
        skipped_untrusted_extractors,
        dedup_report,
        mut raw_findings,
        law_errors,
    } = input;

    let shadow_findings: Vec<Finding> = raw_findings
        .iter()
        .filter(|finding| finding.severity == Severity::Shadow)
        .cloned()
        .collect();

    // Baseline ratcheting on raw per-law findings, then Level-3 finding deduplication.
    let phase_start = Instant::now();
    let baseline_suppressed = if let Some(base_arg) = opts.baseline.as_deref() {
        let base_path = resolve_path(cwd, base_arg);
        match crate::commands::baseline::load_baseline_snapshot(&base_path) {
            Ok(snapshot) => {
                let (filtered, suppressed) =
                    crate::commands::baseline::apply_baseline(raw_findings, &snapshot);
                raw_findings = filtered;
                suppressed
            }
            Err(err) => {
                return write_err(
                    "enforce",
                    "baseline_error",
                    err,
                    Some("Generate a baseline first with `lawgiver baseline`.".into()),
                    started,
                    perf.finish(),
                    stdout,
                );
            }
        }
    } else {
        0
    };
    let mut shadow_log_error: Option<String> = None;
    if opts.shadow && law_errors.is_empty() {
        let refs = shadow_findings.iter().collect::<Vec<_>>();
        if let Err(err) = crate::session::append_shadow_scan_findings(cwd, refs.as_slice()) {
            shadow_log_error = Some(err);
        }
    }
    let (mut findings, collapsed_findings) = deduplicate_findings(raw_findings);
    if opts.quiet {
        findings.retain(|f| f.severity != Severity::Info && f.severity != Severity::Shadow);
    }
    perf.counts.findings = findings.len();
    perf.record_phase(
        "dedup_findings",
        phase_start.elapsed(),
        Some(format!(
            "{} kept ({} collapsed, {} baselined)",
            findings.len(),
            collapsed_findings,
            baseline_suppressed
        )),
    );

    let errors = findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    let warnings = findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();
    let infos = findings
        .iter()
        .filter(|f| f.severity == Severity::Info)
        .count();
    let shadows = findings
        .iter()
        .filter(|f| f.severity == Severity::Shadow)
        .count();
    let exit_code = if !law_errors.is_empty() {
        2
    } else if errors > 0 {
        1
    } else {
        0
    };

    match opts.format {
        OutputFormat::Sarif => {
            let sarif = build_sarif(&findings);
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string(&sarif).unwrap_or_else(|_| "{}".into())
            );
            RunOutcome { exit_code }
        }
        OutputFormat::Github => {
            write_github_annotations(&findings, stdout);
            if let Some(err) = shadow_log_error.as_deref() {
                let _ = writeln!(
                    stdout,
                    "::warning title=shadow-log::{}",
                    escape_gh_data(&format!(
                        "Could not append .lawgiver/shadow-scan.jsonl: {err}"
                    ))
                );
            }
            RunOutcome { exit_code }
        }
        OutputFormat::Json => {
            let output = EnforceOutput {
                summary: EnforceSummary {
                    files_scanned,
                    files_skipped,
                    laws_evaluated,
                    errors,
                    warnings,
                    infos,
                    shadows,
                    baseline_suppressed,
                    collapsed_findings,
                    languages: languages_seen,
                    cache_dir,
                    cache_hits,
                    cache_misses,
                    skipped_untrusted_extractors,
                    shadow_log_error,
                },
                dedup: dedup_report,
                findings,
                law_errors,
            };
            write_ok("enforce", output, started, perf.finish(), exit_code, stdout)
        }
    }
}

pub fn run<W: Write>(
    opts: EnforceOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let mut perf = PerfCollector::new(global.perf, started);
    let run_started_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let resolved_config = opts.config.as_deref().map(|p| resolve_path(cwd, p));
    let load_opts = LoadOptions {
        repo_root: cwd.to_path_buf(),
        config_path: resolved_config.clone(),
        user_dir: None,
        include_user_laws: !opts.no_user_laws,
        filter_laws: opts.laws.clone(),
    };

    // 0. Deterministic findings-result cache fast path for unchanged whole-workspace scans.
    // Bypasses `.dl` parsing, 11+ MB snapshot decoding, Datalog evaluation, and heap teardown
    // whenever config, `.dl` files, workspace files, and git state all match before `safe_cutoff`.
    let eligible_for_findings_cache = !opts.no_cache
        && opts.paths.is_empty()
        && opts.base_ref.is_none()
        && global.perf != PerfMode::Verbose;
    let mut early_manifest = None;
    let mut early_cache: Option<FlatCache> = None;
    let mut findings_key: Option<String> = None;
    let mut pre_walk = None;
    let mut preload_snap_key: Option<String> = None;

    if eligible_for_findings_cache {
        let probe_start = Instant::now();
        if let Ok((user_dir, early_config)) = load_early_config(&load_opts) {
            if early_config.extractors.is_empty() {
                let cache_root = resolve_cache_dir(
                    opts.cache_dir.as_deref(),
                    early_config.cache_dir.as_deref(),
                    cwd,
                );
                let mut expected_excludes = early_config.exclude;
                expected_excludes.extend(opts.excludes.iter().cloned());
                let key = findings_cache_key(&user_dir, &opts, resolved_config.as_deref());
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
                        ) && entry.workspace.exclude_globs == expected_excludes;

                        if laws_and_cfg_match {
                            let (hit, val_timings) = validate_workspace_state_with_walk(
                                cwd,
                                &entry.workspace,
                                &walk,
                                safe_cutoff,
                                collect_timings,
                            );
                            if hit {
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
                                    perf.record_phase(
                                        sample.name,
                                        sample.duration,
                                        sample.detail,
                                    );
                                }
                                let cache_dir_str =
                                    Some(cache.root().to_string_lossy().to_string());
                                return finish_enforce(
                                    &opts,
                                    cwd,
                                    started,
                                    perf,
                                    EnforceFinishInput {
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
                                    },
                                    stdout,
                                );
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
    let (workspace_res, preloaded_snapshot) = if let (Some(ref cache), Some(snap_key)) =
        (&early_cache, preload_snap_key)
    {
        std::thread::scope(|scope| {
            let snap_handle = scope.spawn(|| {
                preload_snapshot_for_key(cache, &snap_key).map(|p| (snap_key.clone(), p))
            });
            let ws = load_workspace_laws(&load_opts);
            let preloaded = snap_handle.join().ok().flatten();
            (ws, preloaded)
        })
    } else {
        (load_workspace_laws(&load_opts), None)
    };
    let workspace = match workspace_res {
        Ok(w) => w,
        Err(err) => {
            return write_err(
                "enforce",
                "law_load_error",
                err.to_string(),
                Some("Check lawgiver.toml and .dl law syntax, or run `lawgiver doctor`.".into()),
                started,
                perf.finish(),
                stdout,
            );
        }
    };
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
    let (registry, skipped_untrusted_extractors) = match build_registry(
        cwd,
        &workspace.user_dir,
        &workspace.config,
        &workspace.untrusted_repo_extractors,
        opts.allow_repo_extractors,
    ) {
        Ok(r) => r,
        Err(err) => {
            return write_err(
                "enforce",
                "extractor_error",
                err,
                Some("Verify external extractor command paths in lawgiver.toml.".into()),
                started,
                perf.finish(),
                stdout,
            );
        }
    };

    let cache = if opts.no_cache {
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
    let extract_opts = ExtractOptions {
        exclude_globs,
        use_cache: !opts.no_cache,
        law_demands: Some(law_demands),
        git_base_ref: opts.base_ref.clone(),
        changed_files: opts.changed_files.clone(),
        collect_timings: perf.enabled(),
        ..ExtractOptions::default()
    };

    let extraction = match registry.extract_paths_with_preloaded(
        cwd,
        &targets,
        cache.as_ref(),
        &extract_opts,
        pre_walk,
        preloaded_snapshot,
    ) {
        Ok(out) => out,
        Err(err) => {
            return write_err(
                "enforce",
                "extract_error",
                err.to_string(),
                Some("Inspect exclude globs or external extractor stderr.".into()),
                started,
                perf.finish(),
                stdout,
            );
        }
    };

    let mut db = extraction.db;
    workspace.inject_law_params(&mut db);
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

    // 3. Parallel Datalog law evaluation.
    let phase_start = Instant::now();
    let measure_laws = perf.enabled();
    struct LawEvalOutcome {
        result: Result<Vec<Finding>, String>,
        timing: Option<LawTiming>,
    }

    let eval_results: Vec<LawEvalOutcome> = workspace
        .law_set
        .laws
        .par_iter()
        .map_init(EvalCache::new, |cache, loaded| {
            let l_start = if measure_laws {
                Some(Instant::now())
            } else {
                None
            };
            let result = evaluate_law_with_cache(&loaded.program, &db, cache)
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
                let key = findings_key.unwrap_or_else(|| {
                    findings_cache_key(&workspace.user_dir, &opts, resolved_config.as_deref())
                });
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
    finish_enforce(
        &opts,
        cwd,
        started,
        perf,
        EnforceFinishInput {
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
        },
        stdout,
    )
}

fn resolve_path(cwd: &Path, input: &str) -> PathBuf {
    let p = PathBuf::from(input);
    if p.is_absolute() {
        p
    } else {
        cwd.join(p)
    }
}

fn build_sarif(findings: &[Finding]) -> serde_json::Value {
    let results: Vec<serde_json::Value> = findings
        .iter()
        .filter(|f| f.severity != Severity::Shadow)
        .map(|f| {
            let level = match f.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
                Severity::Info | Severity::Shadow => "note",
            };
            let mut msg = f.message.clone();
            if let Some(fix) = &f.fix {
                if !fix.is_empty() {
                    msg.push_str(" Fix: ");
                    msg.push_str(fix);
                }
            }
            // OASIS SARIF 2.1.0 requires the wire key name `ruleId`.
            serde_json::json!({
                "ruleId": f.law_id,
                "level": level,
                "message": { "text": msg },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file },
                        "region": {
                            "startLine": f.line.max(1),
                            "startColumn": f.column.max(1)
                        }
                    }
                }]
            })
        })
        .collect();

    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "lawgiver",
                    "version": VERSION
                }
            },
            "results": results
        }]
    })
}

fn write_github_annotations<W: Write>(findings: &[Finding], stdout: &mut W) {
    for f in findings {
        if f.severity == Severity::Shadow {
            continue;
        }
        let kind = match f.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info | Severity::Shadow => "notice",
        };
        let mut msg = f.message.clone();
        if let Some(fix) = &f.fix {
            if !fix.is_empty() {
                msg.push_str(" Fix: ");
                msg.push_str(fix);
            }
        }
        let _ = writeln!(
            stdout,
            "::{kind} file={},line={},col={},title={}::{}",
            escape_gh_prop(&f.file),
            f.line.max(1),
            f.column.max(1),
            escape_gh_prop(&f.law_id),
            escape_gh_data(&msg),
        );
    }
}

fn escape_gh_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn escape_gh_prop(s: &str) -> String {
    escape_gh_data(s).replace(':', "%3A").replace(',', "%2C")
}
