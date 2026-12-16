use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use lawgiver_core::cache::FlatCache;
use lawgiver_core::finding::{Finding, Severity};
use lawgiver_datalog::eval::{evaluate_law_with_cache, EvalCache};
use lawgiver_extract::{ExtractOptions, LawDemand, RelationPathFilter};
use lawgiver_laws::dedup::{deduplicate_findings, DedupReport};
use lawgiver_laws::loader::{load_workspace_laws, LoadOptions};
use rayon::prelude::*;
use serde::Serialize;

use crate::args::{EnforceOpts, GlobalOpts, OutputFormat};
use crate::commands::{build_registry, raw_to_finding, resolve_cache_dir, write_err, write_ok};
use crate::perf::{duration_ms, LawTiming, PerfCollector};
use crate::{RunOutcome, VERSION};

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

pub fn run<W: Write>(
    opts: EnforceOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let mut perf = PerfCollector::new(global.perf, started);

    // 1. Load laws & config.
    let phase_start = Instant::now();
    let load_opts = LoadOptions {
        repo_root: cwd.to_path_buf(),
        config_path: opts.config.as_deref().map(|p| resolve_path(cwd, p)),
        user_dir: None,
        include_user_laws: !opts.no_user_laws,
        filter_laws: opts.laws.clone(),
    };
    let workspace = match load_workspace_laws(&load_opts) {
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

    let cache_root = resolve_cache_dir(
        opts.cache_dir.as_deref(),
        workspace.config.cache_dir.as_deref(),
        cwd,
    );
    let cache = if opts.no_cache {
        None
    } else {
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

    let extraction = match registry.extract_paths(cwd, &targets, cache.as_ref(), &extract_opts) {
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

    let db = extraction.db;
    perf.counts.files_scanned = extraction.files_scanned;
    perf.counts.cache_hits = extraction.cache_stats.hits;
    perf.counts.cache_misses = extraction.cache_stats.misses;
    perf.counts.cache_writes = extraction.cache_stats.writes;
    perf.counts.total_facts = db.total_facts();
    perf.counts.relations = db.relation_names().len();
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
    let shadow_findings: Vec<Finding> = raw_findings
        .iter()
        .filter(|finding| finding.severity == Severity::Shadow)
        .cloned()
        .collect();

    // 4. Baseline ratcheting on raw per-law findings, then Level-3 finding deduplication.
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
                    files_scanned: extraction.files_scanned,
                    files_skipped: extraction.files_skipped,
                    laws_evaluated: workspace.law_set.laws.len(),
                    errors,
                    warnings,
                    infos,
                    shadows,
                    baseline_suppressed,
                    collapsed_findings,
                    languages: extraction.languages_seen,
                    cache_dir: cache
                        .as_ref()
                        .map(|c| c.root().to_string_lossy().to_string()),
                    cache_hits: extraction.cache_stats.hits,
                    cache_misses: extraction.cache_stats.misses,
                    skipped_untrusted_extractors,
                    shadow_log_error,
                },
                dedup: workspace.law_set.report,
                findings,
                law_errors,
            };
            write_ok("enforce", output, started, perf.finish(), exit_code, stdout)
        }
    }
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
