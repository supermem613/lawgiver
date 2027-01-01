use std::io::Write;
use std::path::Path;
use std::time::Instant;

pub(crate) use lawgiver::engine::build_law_demands;
use lawgiver::engine::{
    resolve_path, scan, scan_explicit_file, ScanError, ScanOptions, ScanReport,
};
use lawgiver_core::finding::{Finding, Severity};
use lawgiver_laws::dedup::{deduplicate_findings, DedupReport};
use serde::Serialize;

use crate::args::{EnforceOpts, GlobalOpts, OutputFormat};
use crate::commands::{write_err, write_ok};
use crate::perf::PerfCollector;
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

fn finish_enforce<W: Write>(
    opts: &EnforceOpts,
    cwd: &Path,
    started: Instant,
    mut perf: PerfCollector,
    input: ScanReport,
    stdout: &mut W,
) -> RunOutcome {
    let ScanReport {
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
    mut opts: EnforceOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let mut perf = PerfCollector::new(global.perf, started);
    let explicit = !opts.policy_files.is_empty();
    let report = if explicit {
        scan_explicit_file(cwd, &opts.paths[0], &opts.policy_files, &mut perf)
    } else {
        let options = ScanOptions {
            paths: std::mem::take(&mut opts.paths),
            laws: std::mem::take(&mut opts.laws),
            config: opts.config.take(),
            cache_dir: opts.cache_dir.take(),
            base_ref: opts.base_ref.take(),
            changed_files: std::mem::take(&mut opts.changed_files),
            use_cache: !opts.no_cache,
            allow_repo_extractors: opts.allow_repo_extractors,
            excludes: std::mem::take(&mut opts.excludes),
        };
        scan(cwd, &options, &mut perf)
    };
    match report {
        Ok(report) => finish_enforce(&opts, cwd, started, perf, report, stdout),
        Err(err) => {
            let (code, message, hint) = match err {
                ScanError::Load(msg) => (
                    "law_load_error",
                    msg,
                    if explicit {
                        "Check the selected .dl files."
                    } else {
                        "Check lawgiver.toml and .dl law syntax, or run `lawgiver doctor`."
                    },
                ),
                ScanError::Registry(msg) => (
                    "extractor_error",
                    msg,
                    "Verify external extractor command paths in lawgiver.toml.",
                ),
                ScanError::Extract(msg) => (
                    "extract_error",
                    msg,
                    if explicit {
                        "Provide one readable UTF-8 file supported by a built-in extractor."
                    } else {
                        "Inspect exclude globs or external extractor stderr."
                    },
                ),
            };
            write_err(
                "enforce",
                code,
                message,
                Some(hint.into()),
                started,
                perf.finish(),
                stdout,
            )
        }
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
