pub mod approve;
pub mod baseline;
pub mod cache;
pub mod clean;
pub mod diff;
pub mod doctor;
pub mod enforce;
pub mod hook;
pub mod hook_install;
pub mod init;
pub mod laws;
pub mod schema;
pub mod shadow;
pub mod test;
pub mod test_repro;
pub mod update;

use std::io::Write;
use std::path::Path;
use std::time::Instant;

pub use lawgiver::engine::{
    build_registry, interpolate_finding_template, raw_to_finding, resolve_cache_dir,
};

use crate::args::{CommandSpec, Invocation};
use crate::envelope::{ErrorDetail, JsonEnvelope};
use crate::perf::PerfTrace;
use crate::RunOutcome;

pub fn dispatch<W1: Write, W2: Write>(
    inv: Invocation,
    cwd: &Path,
    started: Instant,
    stdout: &mut W1,
    _stderr: &mut W2,
) -> RunOutcome {
    match inv.command {
        CommandSpec::Enforce(opts) => enforce::run(opts, &inv.global, cwd, started, stdout),
        CommandSpec::Hook(opts) => hook::run(opts, &inv.global, cwd, started, stdout),
        CommandSpec::Shadow(opts) => shadow::run(opts, &inv.global, cwd, started, stdout),
        CommandSpec::Laws(opts) => laws::run(opts, &inv.global, cwd, started, stdout),
        CommandSpec::Test(opts) => test::run(opts, &inv.global, cwd, started, stdout),
        CommandSpec::Approve(opts) => approve::run(opts, &inv.global, cwd, started, stdout),
        CommandSpec::Baseline(opts) => baseline::run(opts, &inv.global, cwd, started, stdout),
        CommandSpec::Diff(opts) => diff::run(opts, &inv.global, cwd, started, stdout),
        CommandSpec::HookInstall(opts) => {
            hook_install::run(opts, &inv.global, cwd, started, stdout)
        }
        CommandSpec::Init(opts) => init::run(opts, &inv.global, cwd, started, stdout),
        CommandSpec::Cache(opts) => cache::run(opts, &inv.global, cwd, started, stdout),
        CommandSpec::Clean(opts) => clean::run(opts, &inv.global, cwd, started, stdout),
        CommandSpec::Doctor(opts) => doctor::run(opts, &inv.global, cwd, started, stdout),
        CommandSpec::Update(opts) => update::run(opts, &inv.global, cwd, started, stdout),
        CommandSpec::Schema(opts) => schema::run(opts, &inv.global, started, stdout),
    }
}

pub fn write_ok<T: serde::Serialize, W: Write>(
    command: &str,
    data: T,
    started: Instant,
    perf: Option<PerfTrace>,
    exit_code: i32,
    stdout: &mut W,
) -> RunOutcome {
    let env = JsonEnvelope::ok(command, data, started, perf);
    let _ = writeln!(
        stdout,
        "{}",
        serde_json::to_string(&env).unwrap_or_else(|_| "{\"ok\":true}".into())
    );
    RunOutcome { exit_code }
}

pub fn write_err<W: Write>(
    command: &str,
    code: &str,
    message: impl Into<String>,
    hint: Option<String>,
    started: Instant,
    perf: Option<PerfTrace>,
    stdout: &mut W,
) -> RunOutcome {
    let env: JsonEnvelope<serde_json::Value> = JsonEnvelope::err(
        command,
        ErrorDetail {
            code: code.into(),
            message: message.into(),
            hint,
            schema: Some(format!("lawgiver schema {command}")),
        },
        started,
        perf,
    );
    let _ = writeln!(
        stdout,
        "{}",
        serde_json::to_string(&env).unwrap_or_else(|_| "{\"ok\":false}".into())
    );
    RunOutcome { exit_code: 2 }
}
