pub mod args;
pub mod catalog;
pub mod commands;
pub mod envelope;
pub mod perf;
pub mod session;

use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;

use crate::args::{parse_cli, CliAction, MatrixError};
use crate::catalog::{render_command_help, render_root_help};
use crate::envelope::{ErrorDetail, JsonEnvelope};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct RunOutcome {
    pub exit_code: i32,
}

pub fn run_from_args<I, S>(args: I) -> RunOutcome
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    run_with_io(args, &mut stdout, &mut stderr)
}

pub fn run_with_io<I, S, W1, W2>(
    args: I,
    stdout: &mut W1,
    stderr: &mut W2,
) -> RunOutcome
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
    W1: Write,
    W2: Write,
{
    let started = Instant::now();
    let raw: Vec<String> = args.into_iter().map(Into::into).collect();

    let parsed = match parse_cli(&raw) {
        Ok(action) => action,
        Err(err) => {
            return emit_matrix_error(err, started, stdout);
        }
    };

    match parsed {
        CliAction::Version => {
            let _ = writeln!(stdout, "lawgiver v{VERSION}");
            RunOutcome { exit_code: 0 }
        }
        CliAction::Help(cmd) => {
            let text = match cmd.as_deref() {
                Some(name) => render_command_help(name).unwrap_or_else(render_root_help),
                None => render_root_help(),
            };
            let _ = write!(stderr, "{text}");
            RunOutcome { exit_code: 0 }
        }
        CliAction::Execute(inv) => {
            let cwd = match &inv.global.cwd {
                Some(dir) => PathBuf::from(dir),
                None => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            };
            commands::dispatch(*inv, &cwd, started, stdout, stderr)
        }
    }
}

fn emit_matrix_error<W: Write>(
    err: MatrixError,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let env: JsonEnvelope<serde_json::Value> = JsonEnvelope::err(
        err.command.unwrap_or_else(|| "lawgiver".into()),
        ErrorDetail {
            code: err.code,
            message: err.message,
            hint: err.hint,
            schema: err.schema,
        },
        started,
        None,
    );
    let _ = writeln!(
        stdout,
        "{}",
        serde_json::to_string(&env).unwrap_or_else(|_| "{\"ok\":false}".into())
    );
    RunOutcome { exit_code: 2 }
}
