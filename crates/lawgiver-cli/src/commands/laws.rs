use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use lawgiver_core::finding::{LawLayer, Severity};
use lawgiver_laws::dedup::DedupReport;
use lawgiver_laws::loader::{load_workspace_laws, LoadOptions};
use serde::Serialize;

use crate::args::{GlobalOpts, LawsOpts};
use crate::commands::{write_err, write_ok};
use crate::perf::PerfCollector;
use crate::RunOutcome;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct LawInfo {
    id: String,
    schema_version: u32,
    severity: Severity,
    layer: LawLayer,
    locked: bool,
    semantic_hash: String,
    source_path: String,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fix: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct LawsOutput {
    user_laws_dir: String,
    repo_laws_dir: String,
    dedup: DedupReport,
    laws: Vec<LawInfo>,
}

pub fn run<W: Write>(
    opts: LawsOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let mut perf = PerfCollector::new(global.perf, started);
    let phase_start = Instant::now();

    let load_opts = LoadOptions {
        repo_root: cwd.to_path_buf(),
        config_path: opts.config.as_deref().map(|p| {
            let pb = PathBuf::from(p);
            if pb.is_absolute() {
                pb
            } else {
                cwd.join(pb)
            }
        }),
        user_dir: None,
        include_user_laws: !opts.no_user_laws,
        filter_laws: Vec::new(),
    };

    let workspace = match load_workspace_laws(&load_opts) {
        Ok(w) => w,
        Err(err) => {
            return write_err(
                "laws",
                "law_load_error",
                err.to_string(),
                None,
                started,
                perf.finish(),
                stdout,
            );
        }
    };

    perf.counts.active_laws = workspace.law_set.laws.len();
    perf.counts.deduped_laws =
        workspace.law_set.report.collapsed_by_id + workspace.law_set.report.collapsed_by_ast;
    perf.record_phase("load_laws", phase_start.elapsed(), None);

    let user_laws_dir = workspace
        .user_dir
        .join("laws")
        .to_string_lossy()
        .to_string();
    let repo_laws_dir = cwd
        .join(".lawgiver")
        .join("laws")
        .to_string_lossy()
        .to_string();

    let laws = workspace
        .law_set
        .laws
        .into_iter()
        .map(|l| LawInfo {
            id: l.program.id,
            schema_version: l.program.schema_version,
            severity: l.program.severity,
            layer: l.layer,
            locked: l.locked,
            semantic_hash: l.semantic_hash,
            source_path: l.source_path,
            message: l.program.message,
            fix: l.program.fix,
        })
        .collect();

    write_ok(
        "laws",
        LawsOutput {
            user_laws_dir,
            repo_laws_dir,
            dedup: workspace.law_set.report,
            laws,
        },
        started,
        perf.finish(),
        0,
        stdout,
    )
}
