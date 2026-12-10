use std::io::Write;
use std::path::Path;
use std::time::Instant;

use lawgiver_core::cache::{CleanOptions, FlatCache};
use lawgiver_laws::config::LawgiverConfig;

use crate::args::{CleanOpts, GlobalOpts};
use crate::commands::{resolve_cache_dir, write_err, write_ok};
use crate::perf::PerfCollector;
use crate::RunOutcome;

pub fn run<W: Write>(
    opts: CleanOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let mut perf = PerfCollector::new(global.perf, started);
    let phase_start = Instant::now();

    let repo_cfg = LawgiverConfig::load_optional(&cwd.join("lawgiver.toml"))
        .ok()
        .flatten();
    let cache_root = resolve_cache_dir(
        opts.cache_dir.as_deref(),
        repo_cfg.as_ref().and_then(|c| c.cache_dir.as_deref()),
        cwd,
    );

    let report = match FlatCache::clean_root(
        &cache_root,
        CleanOptions {
            max_age_days: opts.max_age_days,
            dry_run: opts.dry_run,
            all: opts.all,
        },
    ) {
        Ok(r) => r,
        Err(err) => {
            return write_err(
                "clean",
                "io_error",
                format!("Failed to clean cache `{}`: {err}", cache_root.display()),
                None,
                started,
                perf.finish(),
                stdout,
            );
        }
    };

    perf.record_phase(
        "clean_cache",
        phase_start.elapsed(),
        Some(format!(
            "{} buckets, {} entries freed ({} bytes)",
            report.removed_buckets, report.expired_entries, report.freed_bytes
        )),
    );

    write_ok("clean", report, started, perf.finish(), 0, stdout)
}
