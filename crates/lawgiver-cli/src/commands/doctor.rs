use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use lawgiver_core::finding::LawLayer;
use lawgiver_laws::loader::{load_workspace_laws, LoadOptions};
use serde::Serialize;

use crate::args::{DoctorOpts, GlobalOpts};
use crate::commands::{build_registry, resolve_cache_dir, write_ok};
use crate::perf::PerfCollector;
use crate::{RunOutcome, VERSION};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CheckItem {
    name: String,
    ok: bool,
    detail: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DoctorOutput {
    version: &'static str,
    healthy: bool,
    repo_root: String,
    cache_dir: String,
    user_laws_dir: String,
    checks: Vec<CheckItem>,
}

pub fn run<W: Write>(
    opts: DoctorOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let mut perf = PerfCollector::new(global.perf, started);
    let phase_start = Instant::now();
    let mut checks = Vec::new();
    let mut healthy = true;

    // 1. Verify workspace + user law loading.
    let load_opts = LoadOptions {
        repo_root: cwd.to_path_buf(),
        config_path: opts.config.as_deref().map(|p| {
            let pb = PathBuf::from(p);
            if pb.is_absolute() { pb } else { cwd.join(pb) }
        }),
        user_dir: None,
        include_user_laws: !opts.no_user_laws,
        filter_laws: Vec::new(),
    };

    let (cache_dir, user_dir, extractors_count, active_laws_count) =
        match load_workspace_laws(&load_opts) {
            Ok(w) => {
                let ext_count = match build_registry(
                    cwd,
                    &w.user_dir,
                    &w.config,
                    &w.untrusted_repo_extractors,
                    opts.allow_repo_extractors,
                ) {
                    Ok((reg, skipped)) => {
                        let list = reg.list();
                        let detail = if skipped.is_empty() {
                            format!("{} registered extractors", list.len())
                        } else {
                            format!(
                                "{} registered extractors ({} untrusted repo extractor(s) skipped; pass -X to trust: {})",
                                list.len(),
                                skipped.len(),
                                skipped.join(", ")
                            )
                        };
                        checks.push(CheckItem {
                            name: "extractors".into(),
                            ok: true,
                            detail,
                        });
                        list.len()
                    }
                    Err(err) => {
                        healthy = false;
                        checks.push(CheckItem {
                            name: "extractors".into(),
                            ok: false,
                            detail: err,
                        });
                        0
                    }
                };
                let cdir = resolve_cache_dir(
                    opts.cache_dir.as_deref(),
                    w.config.cache_dir.as_deref(),
                    cwd,
                );
                let user_count = w
                    .law_set
                    .laws
                    .iter()
                    .filter(|l| l.layer == LawLayer::User)
                    .count();
                let repo_count = w
                    .law_set
                    .laws
                    .iter()
                    .filter(|l| l.layer == LawLayer::Repo)
                    .count();
                let active_count = w.law_set.laws.len();
                checks.push(CheckItem {
                    name: "workspace_laws".into(),
                    ok: true,
                    detail: format!(
                        "{active_count} active laws ({user_count} user, {repo_count} repo)"
                    ),
                });
                (cdir, w.user_dir, ext_count, active_count)
            }
            Err(err) => {
                healthy = false;
                checks.push(CheckItem {
                    name: "workspace_laws".into(),
                    ok: false,
                    detail: err.to_string(),
                });
                let cdir = resolve_cache_dir(opts.cache_dir.as_deref(), None, cwd);
                let udir = lawgiver_laws::config::default_user_dir();
                (cdir, udir, 0, 0)
            }
        };

    // 2. Verify cache directory writability.
    let cache_ok = std::fs::create_dir_all(&cache_dir).is_ok();
    if !cache_ok {
        healthy = false;
    }
    checks.push(CheckItem {
        name: "cache_dir".into(),
        ok: cache_ok,
        detail: if cache_ok {
            format!("writable at {}", cache_dir.display())
        } else {
            format!("cannot create {}", cache_dir.display())
        },
    });

    perf.counts.active_laws = active_laws_count;
    perf.record_phase(
        "doctor",
        phase_start.elapsed(),
        Some(format!("{extractors_count} extractors")),
    );

    let exit_code = if healthy { 0 } else { 2 };
    write_ok(
        "doctor",
        DoctorOutput {
            version: VERSION,
            healthy,
            repo_root: cwd.to_string_lossy().to_string(),
            cache_dir: cache_dir.to_string_lossy().to_string(),
            user_laws_dir: user_dir.join("laws").to_string_lossy().to_string(),
            checks,
        },
        started,
        perf.finish(),
        exit_code,
        stdout,
    )
}
