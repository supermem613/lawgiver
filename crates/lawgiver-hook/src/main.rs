mod ipc;
mod policy;

use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use lawgiver_cli::args::{parse_cli, CliAction, CommandSpec, GlobalOpts, HookFormat, HookOpts};

#[cfg(windows)]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

const USAGE: &str = "\
Usage:
  lawgiver-hook stream -p <laws-dir> [-f copilot|claude|codex|json]
  lawgiver-hook serve <endpoint> -p <laws-dir> [-f claude|codex]
  lawgiver-hook request <endpoint>

Use a local pipe name on Windows or an absolute socket path in a private directory on Unix.";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("-V" | "--version") => {
            println!("lawgiver-hook v{}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("-h" | "--help") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("stream") => report(stream(args)),
        Some("serve") => report(serve(args).map(|()| 0)),
        Some("request") => report(
            request(args)
                .map(|()| 0)
                .map_err(|err| format!("Lawgiver hook worker unavailable (fail-closed): {err}")),
        ),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn report(result: Result<u8, String>) -> ExitCode {
    match result {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(2)
        }
    }
}

fn parse_worker_args(args: impl Iterator<Item = String>) -> Result<(HookOpts, GlobalOpts), String> {
    let args: Vec<_> = ["hook".into(), "-S".into()]
        .into_iter()
        .chain(args)
        .collect();
    let CliAction::Execute(inv) = parse_cli(&args).map_err(|err| err.message)? else {
        return Err(USAGE.into());
    };
    let CommandSpec::Hook(opts) = inv.command else {
        return Err(USAGE.into());
    };
    Ok((opts, inv.global))
}

fn worker_cwd(global: &GlobalOpts) -> Result<PathBuf, String> {
    match &global.cwd {
        Some(dir) => Ok(PathBuf::from(dir)),
        None => std::env::current_dir().map_err(|err| err.to_string()),
    }
}

fn stream(args: impl Iterator<Item = String>) -> Result<u8, String> {
    let (opts, global) = parse_worker_args(args)?;
    let cwd = worker_cwd(&global)?;
    let mut worker = policy::worker(&opts, &global, &cwd)?;
    let out = worker.stream(&cwd, &mut io::stdout().lock());
    u8::try_from(out.exit_code).map_err(|err| err.to_string())
}

fn serve(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let endpoint = args.next().ok_or(USAGE)?;
    let (mut opts, global) = parse_worker_args(args)?;
    if opts.format != HookFormat::Codex {
        opts.format = HookFormat::Claude;
    }
    let cwd = worker_cwd(&global)?;
    let mut worker = policy::worker(&opts, &global, &cwd)?;
    runtime()?
        .block_on(ipc::serve(&endpoint, &mut worker))
        .map_err(|err| err.to_string())
}

fn request(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let endpoint = args.next().ok_or(USAGE)?;
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    let mut payload = String::new();
    io::stdin()
        .read_to_string(&mut payload)
        .map_err(|err| err.to_string())?;
    let cwd = std::env::current_dir().map_err(|err| err.to_string())?;
    let response = runtime()?
        .block_on(ipc::request(&endpoint, cwd, payload))
        .map_err(|err| err.to_string())?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{response}")
        .and_then(|()| stdout.flush())
        .map_err(|err| err.to_string())
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| err.to_string())
}
