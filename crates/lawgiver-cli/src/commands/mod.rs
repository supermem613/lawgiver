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
use std::path::{Path, PathBuf};
use std::time::Instant;

use lawgiver_core::finding::Finding;
use lawgiver_datalog::eval::RawViolation;
use lawgiver_extract::{ExternalExtractorSpec, ExtractorRegistry};
use lawgiver_laws::config::{default_cache_dir, LawgiverConfig};
use lawgiver_laws::dedup::LoadedLaw;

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
    user_dir: &Path,
    config: &LawgiverConfig,
    untrusted_repo_extractors: &std::collections::BTreeSet<String>,
    allow_repo_extractors: bool,
) -> Result<(ExtractorRegistry, Vec<String>), String> {
    let mut registry = ExtractorRegistry::with_builtins();
    let mut skipped_untrusted = Vec::new();
    for (id, ext) in &config.extractors {
        let is_repo_defined = untrusted_repo_extractors.contains(id);
        if is_repo_defined && !allow_repo_extractors {
            skipped_untrusted.push(id.clone());
            continue;
        }
        // Personal extractors run from `user_dir` so relative scripts cannot be hijacked
        // by files inside an untrusted scanned repository.
        let work_dir = if is_repo_defined {
            repo_root.to_path_buf()
        } else {
            user_dir.to_path_buf()
        };
        registry
            .register_external(ExternalExtractorSpec {
                id: id.clone(),
                domain: ext.domain,
                language: ext.language.clone(),
                version: ext.version.clone(),
                extensions: ext.extensions.clone(),
                emits: ext.emits.clone(),
                command: ext.command.clone(),
                work_dir: Some(work_dir),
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
