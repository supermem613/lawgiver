use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use lawgiver_core::cache::FlatCache;
use lawgiver_core::finding::{Finding, Severity};
use lawgiver_core::schema::BASELINE_SCHEMA_VERSION;
use lawgiver_datalog::eval::evaluate_law;
use lawgiver_extract::{ExtractOptions, LawDemand};
use lawgiver_laws::loader::{load_workspace_laws, LoadOptions};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::args::{BaselineOpts, GlobalOpts};
use crate::commands::{build_registry, raw_to_finding, resolve_cache_dir, write_err, write_ok};
use crate::perf::PerfCollector;
use crate::session::now_unix;
use crate::RunOutcome;

pub const DEFAULT_BASELINE_PATH: &str = ".lawgiver/baseline.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BaselineEntry {
    pub law_id: String,
    pub file: String,
    pub symbol: String,
    pub severity: Severity,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BaselineSnapshot {
    pub version: u32,
    pub generated_at_unix: u64,
    pub entries: Vec<BaselineEntry>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BaselineOutput {
    output_path: String,
    files_scanned: usize,
    laws_evaluated: usize,
    findings_recorded: usize,
    entries: usize,
}

pub fn build_baseline_snapshot(findings: &[Finding]) -> BaselineSnapshot {
    let mut counts: BTreeMap<(String, String, String, Severity), usize> = BTreeMap::new();
    for f in findings {
        if f.severity == Severity::Shadow {
            continue;
        }
        *counts
            .entry((
                f.law_id.clone(),
                f.file.clone(),
                f.symbol.clone(),
                f.severity,
            ))
            .or_insert(0) += 1;
    }
    let entries = counts
        .into_iter()
        .map(|((law_id, file, symbol, severity), count)| BaselineEntry {
            law_id,
            file,
            symbol,
            severity,
            count,
        })
        .collect();
    BaselineSnapshot {
        version: BASELINE_SCHEMA_VERSION,
        generated_at_unix: now_unix(),
        entries,
    }
}

pub fn load_baseline_snapshot(path: &Path) -> Result<BaselineSnapshot, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read baseline `{}`: {e}", path.display()))?;
    if !raw.trim_start().starts_with('{') {
        return Err(format!(
            "invalid baseline JSON in `{}`: expected JSON object",
            path.display()
        ));
    }
    let snapshot: BaselineSnapshot = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid baseline JSON in `{}`: {e}", path.display()))?;
    if snapshot.version != BASELINE_SCHEMA_VERSION {
        return Err(format!(
            "invalid baseline `{}`: unsupported baseline schema version {}; expected exactly {}",
            path.display(),
            snapshot.version,
            BASELINE_SCHEMA_VERSION
        ));
    }
    Ok(snapshot)
}

/// Filters out findings covered by a baseline snapshot's
/// `(law_id, file, symbol, severity)` count budget.
/// Returns `(remaining_findings, suppressed_count)`.
pub fn apply_baseline(
    findings: Vec<Finding>,
    snapshot: &BaselineSnapshot,
) -> (Vec<Finding>, usize) {
    let mut budgets: BTreeMap<(String, String, String, Severity), usize> = BTreeMap::new();
    for entry in &snapshot.entries {
        *budgets
            .entry((
                entry.law_id.clone(),
                entry.file.clone(),
                entry.symbol.clone(),
                entry.severity,
            ))
            .or_insert(0) += entry.count;
    }

    let mut remaining = Vec::with_capacity(findings.len());
    let mut suppressed = 0usize;
    for f in findings {
        let key = (
            f.law_id.clone(),
            f.file.clone(),
            f.symbol.clone(),
            f.severity,
        );
        if let Some(rem) = budgets.get_mut(&key) {
            if *rem > 0 {
                *rem -= 1;
                suppressed += 1;
                continue;
            }
        }
        remaining.push(f);
    }
    (remaining, suppressed)
}

pub fn run<W: Write>(
    opts: BaselineOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let mut perf = PerfCollector::new(global.perf, started);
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
                "baseline",
                "law_load_error",
                err.to_string(),
                Some("Check lawgiver.toml and .dl law syntax, or run `lawgiver doctor`.".into()),
                started,
                perf.finish(),
                stdout,
            );
        }
    };
    let (registry, _) = match build_registry(
        cwd,
        &workspace.user_dir,
        &workspace.config,
        &workspace.untrusted_repo_extractors,
        opts.allow_repo_extractors,
    ) {
        Ok(r) => r,
        Err(err) => {
            return write_err(
                "baseline",
                "extractor_error",
                err,
                None,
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

    let mut exclude_globs = workspace.config.exclude.clone();
    exclude_globs.extend(opts.excludes.iter().cloned());
    let targets: Vec<PathBuf> = opts.paths.iter().map(|p| resolve_path(cwd, p)).collect();
    let law_demands: Vec<LawDemand> = workspace
        .law_set
        .laws
        .iter()
        .map(|loaded| LawDemand {
            lang: loaded.program.lang.clone(),
            relations: loaded.program.edb_relations(),
        })
        .collect();
    let extract_opts = ExtractOptions {
        exclude_globs,
        use_cache: !opts.no_cache,
        law_demands: Some(law_demands),
        ..ExtractOptions::default()
    };
    let extraction = match registry.extract_paths(cwd, &targets, cache.as_ref(), &extract_opts) {
        Ok(e) => e,
        Err(err) => {
            return write_err(
                "baseline",
                "extract_error",
                err.to_string(),
                None,
                started,
                perf.finish(),
                stdout,
            );
        }
    };

    let db = &extraction.db;
    let eval_results: Vec<Result<Vec<Finding>, String>> = workspace
        .law_set
        .laws
        .par_iter()
        .map(|loaded| match evaluate_law(&loaded.program, db) {
            Ok(raws) => Ok(raws
                .into_iter()
                .map(|raw| raw_to_finding(loaded, raw))
                .collect()),
            Err(err) => Err(format!("{}: {err}", loaded.program.id)),
        })
        .collect();

    let mut raw_findings = Vec::new();
    for res in eval_results {
        match res {
            Ok(mut f) => raw_findings.append(&mut f),
            Err(err) => {
                return write_err(
                    "baseline",
                    "law_eval_error",
                    err,
                    None,
                    started,
                    perf.finish(),
                    stdout,
                );
            }
        }
    }
    let snapshot = build_baseline_snapshot(&raw_findings);

    let out_rel = opts.output.as_deref().unwrap_or(DEFAULT_BASELINE_PATH);
    let out_path = resolve_path(cwd, out_rel);
    if out_path.is_file() {
        if let Err(err) = load_baseline_snapshot(&out_path) {
            return write_err(
                "baseline",
                "invalid_baseline",
                format!("refusing to overwrite incompatible existing baseline: {err}"),
                None,
                started,
                perf.finish(),
                stdout,
            );
        }
    }
    if let Some(parent) = out_path.parent() {
        if let Err(err) = fs::create_dir_all(parent) {
            return write_err(
                "baseline",
                "io_error",
                format!("failed to create `{}`: {err}", parent.display()),
                None,
                started,
                perf.finish(),
                stdout,
            );
        }
    }
    let json = match serde_json::to_string_pretty(&snapshot) {
        Ok(j) => j,
        Err(err) => {
            return write_err(
                "baseline",
                "serialize_error",
                err.to_string(),
                None,
                started,
                perf.finish(),
                stdout,
            );
        }
    };
    if let Err(err) = fs::write(&out_path, json) {
        return write_err(
            "baseline",
            "io_error",
            format!("failed to write `{}`: {err}", out_path.display()),
            None,
            started,
            perf.finish(),
            stdout,
        );
    }

    perf.counts.files_scanned = extraction.files_scanned;
    perf.counts.active_laws = workspace.law_set.laws.len();
    perf.counts.findings = raw_findings.len();

    write_ok(
        "baseline",
        BaselineOutput {
            output_path: out_path.to_string_lossy().to_string(),
            files_scanned: extraction.files_scanned,
            laws_evaluated: workspace.law_set.laws.len(),
            findings_recorded: raw_findings.len(),
            entries: snapshot.entries.len(),
        },
        started,
        perf.finish(),
        0,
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
