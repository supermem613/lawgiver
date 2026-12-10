use std::io::Write;
use std::path::Path;
use std::time::Instant;

use lawgiver_core::cache::{CleanOptions, FlatCache};
use lawgiver_laws::config::LawgiverConfig;

use crate::args::{CacheOpts, GlobalOpts};
use crate::commands::{resolve_cache_dir, write_err, write_ok};
use crate::perf::PerfCollector;
use crate::RunOutcome;

pub fn run<W: Write>(
    opts: CacheOpts,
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

    if opts.clear {
        let report = match FlatCache::clean_root(
            &cache_root,
            CleanOptions {
                max_age_days: 0,
                dry_run: false,
                all: true,
            },
        ) {
            Ok(r) => r,
            Err(err) => {
                return write_err(
                    "cache",
                    "io_error",
                    format!("Failed to clear cache `{}`: {err}", cache_root.display()),
                    None,
                    started,
                    perf.finish(),
                    stdout,
                );
            }
        };
        perf.record_phase("clear_cache", phase_start.elapsed(), None);
        return write_ok("cache", report, started, perf.finish(), 0, stdout);
    }

    let status = match FlatCache::inspect_root(&cache_root) {
        Ok(s) => s,
        Err(err) => {
            return write_err(
                "cache",
                "io_error",
                format!("Failed to inspect cache `{}`: {err}", cache_root.display()),
                None,
                started,
                perf.finish(),
                stdout,
            );
        }
    };
    perf.record_phase("inspect_cache", phase_start.elapsed(), None);
    write_ok("cache", status, started, perf.finish(), 0, stdout)
}
