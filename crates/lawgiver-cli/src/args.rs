use crate::catalog::{FlagSchema, COMMANDS, GLOBAL_FLAGS};
use crate::perf::PerfMode;

#[derive(Debug, Clone)]
pub struct MatrixError {
    pub code: String,
    pub command: Option<String>,
    pub message: String,
    pub hint: Option<String>,
    pub schema: Option<String>,
}

#[derive(Debug, Clone)]
pub struct GlobalOpts {
    pub cwd: Option<String>,
    pub perf: PerfMode,
}

impl Default for GlobalOpts {
    fn default() -> Self {
        Self {
            cwd: None,
            perf: PerfMode::Off,
        }
    }
}

#[derive(Debug, Clone)]
pub enum OutputFormat {
    Json,
    Sarif,
    Github,
}

#[derive(Debug, Clone)]
pub struct EnforceOpts {
    pub paths: Vec<String>,
    pub laws: Vec<String>,
    pub policy_files: Vec<String>,
    pub config: Option<String>,
    pub cache_dir: Option<String>,
    pub baseline: Option<String>,
    pub base_ref: Option<String>,
    pub changed_files: Vec<String>,
    pub no_cache: bool,
    pub allow_repo_extractors: bool,
    pub excludes: Vec<String>,
    pub format: OutputFormat,
    pub quiet: bool,
    pub shadow: bool,
}

#[derive(Debug, Clone)]
pub struct ShadowOpts {
    pub input: Option<String>,
    pub laws: Vec<String>,
    pub limit: usize,
}

#[derive(Debug, Clone)]
pub struct ApproveOpts {
    pub law: Option<String>,
    pub command: Option<String>,
    pub path: Option<String>,
    pub ttl_secs: u64,
    pub uses: u32,
    pub list: bool,
    pub revoke: Option<String>,
    pub global: bool,
}

#[derive(Debug, Clone)]
pub struct BaselineOpts {
    pub paths: Vec<String>,
    pub laws: Vec<String>,
    pub config: Option<String>,
    pub cache_dir: Option<String>,
    pub output: Option<String>,
    pub no_cache: bool,
    pub allow_repo_extractors: bool,
    pub excludes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DiffOpts {
    pub base_ref: Option<String>,
    pub base_dir: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookInstallAgent {
    Copilot,
    Claude,
    Codex,
    All,
}

#[derive(Debug, Clone)]
pub struct HookInstallOpts {
    pub agent: HookInstallAgent,
    pub dry_run: bool,
    pub global: bool,
    pub json_hooks: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitPack {
    Core,
    Hooks,
    Skills,
    Security,
    Docs,
    All,
}

#[derive(Debug, Clone)]
pub struct InitOpts {
    pub packs: Vec<InitPack>,
    pub with_ci: bool,
    pub with_wrapper: bool,
    pub agent: Option<HookInstallAgent>,
    pub force: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookFormat {
    Copilot,
    Claude,
    Codex,
    Json,
}

#[derive(Debug, Clone)]
pub struct HookOpts {
    pub input: Option<String>,
    pub laws: Vec<String>,
    pub policy_dir: String,
    pub format: HookFormat,
    pub stream: bool,
}

#[derive(Debug, Clone)]
pub struct LawsOpts {
    pub config: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CacheOpts {
    pub cache_dir: Option<String>,
    pub clear: bool,
}

#[derive(Debug, Clone)]
pub struct CleanOpts {
    pub cache_dir: Option<String>,
    pub max_age_days: u64,
    pub dry_run: bool,
    pub all: bool,
}

#[derive(Debug, Clone)]
pub struct DoctorOpts {
    pub config: Option<String>,
    pub cache_dir: Option<String>,
    pub allow_repo_extractors: bool,
}

#[derive(Debug, Clone)]
pub struct TestOpts {
    pub paths: Vec<String>,
    pub laws: Vec<String>,
    pub config: Option<String>,
    pub allow_repo_extractors: bool,
    pub exact_case: Option<String>,
    pub mute_mutant: bool,
}

#[derive(Debug, Clone)]
pub struct SchemaOpts {
    pub command: Option<String>,
    pub summary: bool,
    pub relations: bool,
}

#[derive(Debug, Clone)]
pub struct UpdateOpts {
    pub dry_run: bool,
    pub version: Option<String>,
    pub repo: Option<String>,
    pub source_dir: Option<String>,
}

#[derive(Debug, Clone)]
pub enum CommandSpec {
    Enforce(EnforceOpts),
    Hook(HookOpts),
    Shadow(ShadowOpts),
    Laws(LawsOpts),
    Test(TestOpts),
    Approve(ApproveOpts),
    Baseline(BaselineOpts),
    Diff(DiffOpts),
    HookInstall(HookInstallOpts),
    Init(InitOpts),
    Cache(CacheOpts),
    Clean(CleanOpts),
    Doctor(DoctorOpts),
    Update(UpdateOpts),
    Schema(SchemaOpts),
}

#[derive(Debug, Clone)]
pub struct Invocation {
    pub global: GlobalOpts,
    pub command: CommandSpec,
}

#[derive(Debug, Clone)]
pub enum CliAction {
    Help(Option<String>),
    Version,
    Execute(Box<Invocation>),
}

fn is_public_long_flag(arg: &str) -> bool {
    arg.starts_with("--") && arg.len() > 2
}

fn is_public_multi_character_short_flag(arg: &str) -> bool {
    arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 2
}

fn find_flag_schema(cmd: Option<&str>, arg: &str) -> Option<&'static FlagSchema> {
    if let Some(found) = GLOBAL_FLAGS.iter().find(|flag| flag.flag == arg) {
        return Some(found);
    }
    cmd.and_then(|name| COMMANDS.iter().find(|command| command.name == name))
        .and_then(|command| command.flags.iter().find(|flag| flag.flag == arg))
}

fn validate_matrix_flags(args: &[String], cmd: Option<&str>) -> Result<(), MatrixError> {
    let schema = cmd
        .map(|c| format!("lawgiver schema {c}"))
        .unwrap_or_else(|| "lawgiver schema".into());

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if let Some(flag) = find_flag_schema(cmd, arg) {
            i += 1;
            if flag.value.is_some() {
                i += 1;
            }
            continue;
        }
        if is_public_long_flag(arg) {
            return Err(MatrixError {
                code: "invalid_args".into(),
                command: cmd.map(ToOwned::to_owned),
                message: format!("Unsupported long flag `{arg}`."),
                hint: Some(
                    "Matrix v5: use single-letter flags (-h, -V, -z, -l, ...). No --name or multi-character -word public flags."
                        .into(),
                ),
                schema: Some(schema),
            });
        }
        if is_public_multi_character_short_flag(arg) {
            return Err(MatrixError {
                code: "invalid_args".into(),
                command: cmd.map(ToOwned::to_owned),
                message: format!("Unsupported multi-character flag `{arg}`."),
                hint: Some(
                    "Matrix v5: use single-letter flags (-h, -V, -z, -l, ...). No --name or multi-character -word public flags."
                        .into(),
                ),
                schema: Some(schema),
            });
        }
        i += 1;
    }
    Ok(())
}

fn command_help_requested(args: &[String], cmd: &str) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if arg == "-h" {
            return true;
        }
        if let Some(flag) = find_flag_schema(Some(cmd), arg) {
            i += 1;
            if flag.value.is_some() {
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    false
}

fn take_value(
    args: &[String],
    i: &mut usize,
    flag: &str,
    cmd: Option<&str>,
) -> Result<String, MatrixError> {
    *i += 1;
    if *i >= args.len() {
        return Err(MatrixError {
            code: "invalid_args".into(),
            command: cmd.map(ToOwned::to_owned),
            message: format!("Flag `{flag}` requires a value."),
            hint: Some(format!("Pass a value immediately after `{flag}`.")),
            schema: Some(
                cmd.map(|c| format!("lawgiver schema {c}"))
                    .unwrap_or_else(|| "lawgiver schema".into()),
            ),
        });
    }
    Ok(args[*i].clone())
}

fn push_csv(target: &mut Vec<String>, value: &str) {
    for part in value.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            target.push(trimmed.to_owned());
        }
    }
}

pub fn parse_cli(args: &[String]) -> Result<CliAction, MatrixError> {
    if args.is_empty() {
        return Ok(CliAction::Help(None));
    }

    // First scan top-level global options before the subcommand.
    let mut global = GlobalOpts::default();
    let mut i = 0usize;
    let mut cmd_name: Option<String> = None;

    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if is_public_long_flag(arg) || is_public_multi_character_short_flag(arg) {
            let is_known_global = GLOBAL_FLAGS.iter().any(|flag| flag.flag == arg.as_str());
            if !is_known_global {
                validate_matrix_flags(&args[i..], None)?;
            }
        }
        match arg.as_str() {
            "-h" => return Ok(CliAction::Help(None)),
            "-V" => return Ok(CliAction::Version),
            "-z" => {
                global.perf = PerfMode::Summary;
                i += 1;
            }
            "-Z" => {
                global.perf = PerfMode::Verbose;
                i += 1;
            }
            "-C" => {
                global.cwd = Some(take_value(args, &mut i, "-C", None)?);
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: None,
                    message: format!("Unknown global flag `{other}`."),
                    hint: Some("Valid global flags: -h, -V, -z, -Z, -C <dir>.".into()),
                    schema: Some("lawgiver schema".into()),
                });
            }
            other => {
                cmd_name = Some(other.to_owned());
                i += 1;
                break;
            }
        }
    }

    let Some(cmd) = cmd_name else {
        return Ok(CliAction::Help(None));
    };

    let rest = &args[i..];
    validate_matrix_flags(rest, Some(&cmd))?;

    if cmd == "help" {
        let target = rest.first().filter(|s| !s.starts_with('-')).cloned();
        return Ok(CliAction::Help(target));
    }

    // Any command with `-h` prints command help to stderr and exits 0.
    if command_help_requested(rest, &cmd) {
        return Ok(CliAction::Help(Some(cmd)));
    }

    let command = match cmd.as_str() {
        "enforce" => parse_enforce(rest, &mut global)?,
        "hook" => parse_hook(rest, &mut global)?,
        "shadow" => parse_shadow(rest, &mut global)?,
        "laws" => parse_laws_cmd(rest, &mut global)?,
        "test" => parse_test(rest, &mut global)?,
        "approve" => parse_approve(rest, &mut global)?,
        "baseline" => parse_baseline(rest, &mut global)?,
        "diff" => parse_diff(rest, &mut global)?,
        "hook-install" => parse_hook_install(rest, &mut global)?,
        "init" => parse_init(rest, &mut global)?,
        "cache" => parse_cache(rest, &mut global)?,
        "clean" => parse_clean(rest, &mut global)?,
        "doctor" => parse_doctor(rest, &mut global)?,
        "update" => parse_update(rest, &mut global)?,
        "schema" => parse_schema(rest, &mut global)?,
        unknown => {
            return Err(MatrixError {
                code: "unknown_command".into(),
                command: Some(unknown.to_owned()),
                message: format!("Unknown command `{unknown}`."),
                hint: Some(
                    "Valid commands: enforce, hook, shadow, hook-install, init, laws, test, approve, baseline, diff, cache, clean, doctor, update, schema, help."
                        .into(),
                ),
                schema: Some("lawgiver schema".into()),
            });
        }
    };

    Ok(CliAction::Execute(Box::new(Invocation { global, command })))
}

fn parse_enforce(args: &[String], global: &mut GlobalOpts) -> Result<CommandSpec, MatrixError> {
    let mut opts = EnforceOpts {
        paths: Vec::new(),
        laws: Vec::new(),
        policy_files: Vec::new(),
        config: None,
        cache_dir: None,
        baseline: None,
        base_ref: None,
        changed_files: Vec::new(),
        no_cache: false,
        allow_repo_extractors: false,
        excludes: Vec::new(),
        format: OutputFormat::Json,
        quiet: false,
        shadow: false,
    };

    let mut i = 0usize;
    let mut positional_only = false;
    while i < args.len() {
        let arg = &args[i];
        if !positional_only && arg == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        if positional_only || !arg.starts_with('-') {
            opts.paths.push(arg.clone());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "-z" => global.perf = PerfMode::Summary,
            "-Z" => global.perf = PerfMode::Verbose,
            "-C" => global.cwd = Some(take_value(args, &mut i, "-C", Some("enforce"))?),
            "-l" => {
                let v = take_value(args, &mut i, "-l", Some("enforce"))?;
                push_csv(&mut opts.laws, &v);
            }
            "-p" => opts
                .policy_files
                .push(take_value(args, &mut i, "-p", Some("enforce"))?),
            "-c" => opts.config = Some(take_value(args, &mut i, "-c", Some("enforce"))?),
            "-d" => opts.cache_dir = Some(take_value(args, &mut i, "-d", Some("enforce"))?),
            "-b" => opts.baseline = Some(take_value(args, &mut i, "-b", Some("enforce"))?),
            "-r" => opts.base_ref = Some(take_value(args, &mut i, "-r", Some("enforce"))?),
            "-G" => {
                let v = take_value(args, &mut i, "-G", Some("enforce"))?;
                push_csv(&mut opts.changed_files, &v);
            }
            "-N" => opts.no_cache = true,
            "-X" => opts.allow_repo_extractors = true,
            "-q" => opts.quiet = true,
            "-S" => opts.shadow = true,
            "-e" => opts
                .excludes
                .push(take_value(args, &mut i, "-e", Some("enforce"))?),
            "-f" => {
                let fmt = take_value(args, &mut i, "-f", Some("enforce"))?;
                opts.format = match fmt.as_str() {
                    "json" => OutputFormat::Json,
                    "sarif" => OutputFormat::Sarif,
                    "github" => OutputFormat::Github,
                    other => {
                        return Err(MatrixError {
                            code: "invalid_args".into(),
                            command: Some("enforce".into()),
                            message: format!("Unsupported format `{other}` for `-f`."),
                            hint: Some("Valid formats: json, sarif, github.".into()),
                            schema: Some("lawgiver schema enforce".into()),
                        });
                    }
                };
            }
            other => {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: Some("enforce".into()),
                    message: format!("Unknown flag `{other}` for `enforce`."),
                    hint: Some("Run `lawgiver schema enforce` to inspect valid flags.".into()),
                    schema: Some("lawgiver schema enforce".into()),
                });
            }
        }
        i += 1;
    }

    if !opts.policy_files.is_empty() {
        let error = |message: String| MatrixError {
            code: "invalid_args".into(),
            command: Some("enforce".into()),
            message,
            hint: Some("Use `lawgiver enforce -p <law.dl> [-p <law.dl>] <file>`.".into()),
            schema: Some("lawgiver schema enforce".into()),
        };
        if opts.paths.len() != 1 || opts.paths[0].is_empty() {
            return Err(error(
                "`enforce -p` requires exactly one target file.".into(),
            ));
        }
        for (present, flag) in [
            (!opts.laws.is_empty(), "-l"),
            (opts.config.is_some(), "-c"),
            (opts.cache_dir.is_some(), "-d"),
            (opts.baseline.is_some(), "-b"),
            (opts.base_ref.is_some(), "-r"),
            (!opts.changed_files.is_empty(), "-G"),
            (opts.allow_repo_extractors, "-X"),
            (!opts.excludes.is_empty(), "-e"),
            (opts.shadow, "-S"),
        ] {
            if present {
                return Err(error(format!(
                    "`enforce -p` cannot be combined with `{flag}`."
                )));
            }
        }
    }
    Ok(CommandSpec::Enforce(opts))
}

fn parse_hook(args: &[String], global: &mut GlobalOpts) -> Result<CommandSpec, MatrixError> {
    let mut opts = HookOpts {
        input: None,
        laws: Vec::new(),
        policy_dir: String::new(),
        format: HookFormat::Copilot,
        stream: false,
    };

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-z" => global.perf = PerfMode::Summary,
            "-Z" => global.perf = PerfMode::Verbose,
            "-C" => global.cwd = Some(take_value(args, &mut i, "-C", Some("hook"))?),
            "-i" => opts.input = Some(take_value(args, &mut i, "-i", Some("hook"))?),
            "-l" => {
                let v = take_value(args, &mut i, "-l", Some("hook"))?;
                push_csv(&mut opts.laws, &v);
            }
            "-p" => {
                let dir = take_value(args, &mut i, "-p", Some("hook"))?;
                if !opts.policy_dir.is_empty() || dir.trim().is_empty() {
                    return Err(MatrixError {
                        code: "invalid_args".into(),
                        command: Some("hook".into()),
                        message: "Pass exactly one nonempty `-p <laws-dir>`.".into(),
                        hint: None,
                        schema: Some("lawgiver schema hook".into()),
                    });
                }
                opts.policy_dir = dir;
            }
            "-S" => opts.stream = true,
            "-f" => {
                let v = take_value(args, &mut i, "-f", Some("hook"))?;
                opts.format = match v.as_str() {
                    "copilot" => HookFormat::Copilot,
                    "claude" => HookFormat::Claude,
                    "codex" => HookFormat::Codex,
                    "json" => HookFormat::Json,
                    other => {
                        return Err(MatrixError {
                            code: "invalid_args".into(),
                            command: Some("hook".into()),
                            message: format!(
                                "Unknown format `{other}` for `hook` (expected `copilot`, `claude`, `codex`, or `json`)."
                            ),
                            hint: Some(
                                "Use `-f copilot` (default), `-f claude` / `-f codex` (hookSpecificOutput protocol), or `-f json` (diagnostic output)."
                                    .into(),
                            ),
                            schema: Some("lawgiver schema hook".into()),
                        });
                    }
                };
            }
            other => {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: Some("hook".into()),
                    message: format!("Unknown argument `{other}` for `hook`."),
                    hint: Some("Run `lawgiver schema hook` to inspect valid flags.".into()),
                    schema: Some("lawgiver schema hook".into()),
                });
            }
        }
        i += 1;
    }

    if opts.stream && opts.input.is_some() {
        return Err(MatrixError {
            code: "invalid_args".into(),
            command: Some("hook".into()),
            message: "Cannot combine `-S` (stdin stream mode) with `-i <file>`.".into(),
            hint: Some("Pipe NDJSON lines to stdin with `-S`, or omit `-S` to read one payload from `-i <file>`.".into()),
            schema: Some("lawgiver schema hook".into()),
        });
    }

    if opts.policy_dir.is_empty() {
        return Err(MatrixError {
            code: "invalid_args".into(),
            command: Some("hook".into()),
            message: "Hook requires `-p <laws-dir>`.".into(),
            hint: Some("Pass a directory containing .dl laws and optional lawgiver.toml.".into()),
            schema: Some("lawgiver schema hook".into()),
        });
    }

    Ok(CommandSpec::Hook(opts))
}

fn parse_shadow(args: &[String], global: &mut GlobalOpts) -> Result<CommandSpec, MatrixError> {
    let mut opts = ShadowOpts {
        input: None,
        laws: Vec::new(),
        limit: 10,
    };

    let mut i = 0usize;
    let mut positional_only = false;
    while i < args.len() {
        let arg = &args[i];
        if !positional_only && arg == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        if positional_only {
            return Err(MatrixError {
                code: "invalid_args".into(),
                command: Some("shadow".into()),
                message: format!("Unknown argument `{arg}` for `shadow`."),
                hint: Some("Run `lawgiver schema shadow` to inspect valid flags.".into()),
                schema: Some("lawgiver schema shadow".into()),
            });
        }
        match arg.as_str() {
            "-z" => global.perf = PerfMode::Summary,
            "-Z" => global.perf = PerfMode::Verbose,
            "-C" => global.cwd = Some(take_value(args, &mut i, "-C", Some("shadow"))?),
            "-i" => opts.input = Some(take_value(args, &mut i, "-i", Some("shadow"))?),
            "-l" => {
                let value = take_value(args, &mut i, "-l", Some("shadow"))?;
                push_csv(&mut opts.laws, &value);
            }
            "-n" => {
                let raw = take_value(args, &mut i, "-n", Some("shadow"))?;
                opts.limit = raw.parse::<usize>().map_err(|_| MatrixError {
                    code: "invalid_args".into(),
                    command: Some("shadow".into()),
                    message: format!("Invalid limit `{raw}` for `-n`."),
                    hint: Some("Pass a non-negative integer sample limit.".into()),
                    schema: Some("lawgiver schema shadow".into()),
                })?;
            }
            other => {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: Some("shadow".into()),
                    message: format!("Unknown argument `{other}` for `shadow`."),
                    hint: Some("Run `lawgiver schema shadow` to inspect valid flags.".into()),
                    schema: Some("lawgiver schema shadow".into()),
                });
            }
        }
        i += 1;
    }

    Ok(CommandSpec::Shadow(opts))
}

fn parse_laws_cmd(args: &[String], global: &mut GlobalOpts) -> Result<CommandSpec, MatrixError> {
    let mut opts = LawsOpts { config: None };

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-z" => global.perf = PerfMode::Summary,
            "-Z" => global.perf = PerfMode::Verbose,
            "-C" => global.cwd = Some(take_value(args, &mut i, "-C", Some("laws"))?),
            "-c" => opts.config = Some(take_value(args, &mut i, "-c", Some("laws"))?),
            other => {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: Some("laws".into()),
                    message: format!("Unknown argument `{other}` for `laws`."),
                    hint: Some("Run `lawgiver schema laws` to inspect valid flags.".into()),
                    schema: Some("lawgiver schema laws".into()),
                });
            }
        }
        i += 1;
    }

    Ok(CommandSpec::Laws(opts))
}

fn parse_cache(args: &[String], global: &mut GlobalOpts) -> Result<CommandSpec, MatrixError> {
    let mut opts = CacheOpts {
        cache_dir: None,
        clear: false,
    };

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-z" => global.perf = PerfMode::Summary,
            "-Z" => global.perf = PerfMode::Verbose,
            "-C" => global.cwd = Some(take_value(args, &mut i, "-C", Some("cache"))?),
            "-d" => opts.cache_dir = Some(take_value(args, &mut i, "-d", Some("cache"))?),
            "-c" => opts.clear = true,
            other => {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: Some("cache".into()),
                    message: format!("Unknown argument `{other}` for `cache`."),
                    hint: Some("Run `lawgiver schema cache` to inspect valid flags.".into()),
                    schema: Some("lawgiver schema cache".into()),
                });
            }
        }
        i += 1;
    }

    Ok(CommandSpec::Cache(opts))
}

fn parse_clean(args: &[String], global: &mut GlobalOpts) -> Result<CommandSpec, MatrixError> {
    let mut opts = CleanOpts {
        cache_dir: None,
        max_age_days: lawgiver_core::cache::DEFAULT_MAX_AGE_DAYS,
        dry_run: false,
        all: false,
    };

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-z" => global.perf = PerfMode::Summary,
            "-Z" => global.perf = PerfMode::Verbose,
            "-C" => global.cwd = Some(take_value(args, &mut i, "-C", Some("clean"))?),
            "-d" => opts.cache_dir = Some(take_value(args, &mut i, "-d", Some("clean"))?),
            "-n" => opts.dry_run = true,
            "-A" => opts.all = true,
            "-a" => {
                let raw = take_value(args, &mut i, "-a", Some("clean"))?;
                opts.max_age_days = raw.parse::<u64>().map_err(|_| MatrixError {
                    code: "invalid_args".into(),
                    command: Some("clean".into()),
                    message: format!("Invalid days value `{raw}` for `-a`."),
                    hint: Some("Pass a non-negative integer number of days, e.g. `-a 30`.".into()),
                    schema: Some("lawgiver schema clean".into()),
                })?;
            }
            other => {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: Some("clean".into()),
                    message: format!("Unknown argument `{other}` for `clean`."),
                    hint: Some("Run `lawgiver schema clean` to inspect valid flags.".into()),
                    schema: Some("lawgiver schema clean".into()),
                });
            }
        }
        i += 1;
    }

    Ok(CommandSpec::Clean(opts))
}

fn parse_doctor(args: &[String], global: &mut GlobalOpts) -> Result<CommandSpec, MatrixError> {
    let mut opts = DoctorOpts {
        config: None,
        cache_dir: None,
        allow_repo_extractors: false,
    };

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-z" => global.perf = PerfMode::Summary,
            "-Z" => global.perf = PerfMode::Verbose,
            "-C" => global.cwd = Some(take_value(args, &mut i, "-C", Some("doctor"))?),
            "-c" => opts.config = Some(take_value(args, &mut i, "-c", Some("doctor"))?),
            "-d" => opts.cache_dir = Some(take_value(args, &mut i, "-d", Some("doctor"))?),
            "-X" => opts.allow_repo_extractors = true,
            other => {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: Some("doctor".into()),
                    message: format!("Unknown argument `{other}` for `doctor`."),
                    hint: Some("Run `lawgiver schema doctor` to inspect valid flags.".into()),
                    schema: Some("lawgiver schema doctor".into()),
                });
            }
        }
        i += 1;
    }

    Ok(CommandSpec::Doctor(opts))
}

fn parse_test(args: &[String], global: &mut GlobalOpts) -> Result<CommandSpec, MatrixError> {
    let mut opts = TestOpts {
        paths: Vec::new(),
        laws: Vec::new(),
        config: None,
        allow_repo_extractors: false,
        exact_case: None,
        mute_mutant: false,
    };

    let mut i = 0usize;
    let mut positional_only = false;
    while i < args.len() {
        let arg = &args[i];
        if !positional_only && arg == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        if positional_only || !arg.starts_with('-') {
            opts.paths.push(arg.clone());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "-z" => global.perf = PerfMode::Summary,
            "-Z" => global.perf = PerfMode::Verbose,
            "-C" => global.cwd = Some(take_value(args, &mut i, "-C", Some("test"))?),
            "-l" => {
                let v = take_value(args, &mut i, "-l", Some("test"))?;
                push_csv(&mut opts.laws, &v);
            }
            "-c" => opts.config = Some(take_value(args, &mut i, "-c", Some("test"))?),
            "-X" => opts.allow_repo_extractors = true,
            "-n" => {
                if opts.exact_case.is_some() {
                    return Err(MatrixError {
                        code: "invalid_args".into(),
                        command: Some("test".into()),
                        message: "Duplicate exact case selection (`-n`)".into(),
                        hint: Some("Pass `-n` only once with exactly one suite.".into()),
                        schema: Some("lawgiver schema test".into()),
                    });
                }
                let value = take_value(args, &mut i, "-n", Some("test"))?;
                if value.trim().is_empty() {
                    return Err(MatrixError {
                        code: "invalid_args".into(),
                        command: Some("test".into()),
                        message: "Exact case selection is empty".into(),
                        hint: Some(
                            "Pass a non-empty exact case name or 1-based case number.".into(),
                        ),
                        schema: Some("lawgiver schema test".into()),
                    });
                }
                opts.exact_case = Some(value);
            }
            "-m" => {
                if opts.mute_mutant {
                    return Err(MatrixError {
                        code: "invalid_args".into(),
                        command: Some("test".into()),
                        message: "Duplicate mute mutant flag (`-m`)".into(),
                        hint: Some("Pass `-m` once after `-n`.".into()),
                        schema: Some("lawgiver schema test".into()),
                    });
                }
                opts.mute_mutant = true;
            }
            other => {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: Some("test".into()),
                    message: format!("Unknown flag `{other}` for `test`."),
                    hint: Some("Run `lawgiver schema test` to inspect valid flags.".into()),
                    schema: Some("lawgiver schema test".into()),
                });
            }
        }
        i += 1;
    }

    if opts.mute_mutant && opts.exact_case.is_none() {
        return Err(MatrixError {
            code: "invalid_args".into(),
            command: Some("test".into()),
            message: "Mute mutation (`-m`) requires exact case selection (`-n`)".into(),
            hint: Some("Use `test -n <case> -m <suite.test.toml>`.".into()),
            schema: Some("lawgiver schema test".into()),
        });
    }

    Ok(CommandSpec::Test(opts))
}

fn parse_schema(args: &[String], global: &mut GlobalOpts) -> Result<CommandSpec, MatrixError> {
    let mut opts = SchemaOpts {
        command: None,
        summary: false,
        relations: false,
    };

    let mut i = 0usize;
    let mut positional_only = false;
    while i < args.len() {
        let arg = &args[i];
        if !positional_only && arg == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        if positional_only {
            if opts.command.is_none() {
                opts.command = Some(arg.clone());
            } else {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: Some("schema".into()),
                    message: format!("Unknown argument `{arg}` for `schema`."),
                    hint: Some("Usage: lawgiver schema [-s|-r] [command]".into()),
                    schema: Some("lawgiver schema".into()),
                });
            }
            i += 1;
            continue;
        }
        match arg.as_str() {
            "-z" => global.perf = PerfMode::Summary,
            "-Z" => global.perf = PerfMode::Verbose,
            "-s" => opts.summary = true,
            "-r" => opts.relations = true,
            other if !other.starts_with('-') && opts.command.is_none() => {
                opts.command = Some(other.to_owned());
            }
            other => {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: Some("schema".into()),
                    message: format!("Unknown argument `{other}` for `schema`."),
                    hint: Some("Usage: lawgiver schema [-s|-r] [command]".into()),
                    schema: Some("lawgiver schema".into()),
                });
            }
        }
        i += 1;
    }

    Ok(CommandSpec::Schema(opts))
}

fn parse_approve(args: &[String], global: &mut GlobalOpts) -> Result<CommandSpec, MatrixError> {
    let mut opts = ApproveOpts {
        law: None,
        command: None,
        path: None,
        ttl_secs: crate::commands::approve::DEFAULT_APPROVAL_TTL_SECS,
        uses: 1,
        list: false,
        revoke: None,
        global: false,
    };

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-z" => global.perf = PerfMode::Summary,
            "-Z" => global.perf = PerfMode::Verbose,
            "-C" => global.cwd = Some(take_value(args, &mut i, "-C", Some("approve"))?),
            "-l" => opts.law = Some(take_value(args, &mut i, "-l", Some("approve"))?),
            "-c" => opts.command = Some(take_value(args, &mut i, "-c", Some("approve"))?),
            "-p" => opts.path = Some(take_value(args, &mut i, "-p", Some("approve"))?),
            "-g" => opts.global = true,
            "-t" => {
                let raw = take_value(args, &mut i, "-t", Some("approve"))?;
                opts.ttl_secs = raw.parse::<u64>().map_err(|_| MatrixError {
                    code: "invalid_args".into(),
                    command: Some("approve".into()),
                    message: format!("Invalid TTL seconds `{raw}` for `-t`."),
                    hint: Some("Pass a positive integer number of seconds, e.g. `-t 300`.".into()),
                    schema: Some("lawgiver schema approve".into()),
                })?;
            }
            "-u" => {
                let raw = take_value(args, &mut i, "-u", Some("approve"))?;
                opts.uses = raw.parse::<u32>().map_err(|_| MatrixError {
                    code: "invalid_args".into(),
                    command: Some("approve".into()),
                    message: format!("Invalid use count `{raw}` for `-u`."),
                    hint: Some("Pass a non-negative integer (`0` = unlimited until TTL).".into()),
                    schema: Some("lawgiver schema approve".into()),
                })?;
            }
            "-L" => opts.list = true,
            "-x" => opts.revoke = Some(take_value(args, &mut i, "-x", Some("approve"))?),
            other => {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: Some("approve".into()),
                    message: format!("Unknown argument `{other}` for `approve`."),
                    hint: Some("Run `lawgiver schema approve` to inspect valid flags.".into()),
                    schema: Some("lawgiver schema approve".into()),
                });
            }
        }
        i += 1;
    }

    Ok(CommandSpec::Approve(opts))
}

fn parse_baseline(args: &[String], global: &mut GlobalOpts) -> Result<CommandSpec, MatrixError> {
    let mut opts = BaselineOpts {
        paths: Vec::new(),
        laws: Vec::new(),
        config: None,
        cache_dir: None,
        output: None,
        no_cache: false,
        allow_repo_extractors: false,
        excludes: Vec::new(),
    };

    let mut i = 0usize;
    let mut positional_only = false;
    while i < args.len() {
        let arg = &args[i];
        if !positional_only && arg == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        if positional_only || !arg.starts_with('-') {
            opts.paths.push(arg.clone());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "-z" => global.perf = PerfMode::Summary,
            "-Z" => global.perf = PerfMode::Verbose,
            "-C" => global.cwd = Some(take_value(args, &mut i, "-C", Some("baseline"))?),
            "-l" => {
                let v = take_value(args, &mut i, "-l", Some("baseline"))?;
                push_csv(&mut opts.laws, &v);
            }
            "-c" => opts.config = Some(take_value(args, &mut i, "-c", Some("baseline"))?),
            "-d" => opts.cache_dir = Some(take_value(args, &mut i, "-d", Some("baseline"))?),
            "-o" => opts.output = Some(take_value(args, &mut i, "-o", Some("baseline"))?),
            "-N" => opts.no_cache = true,
            "-X" => opts.allow_repo_extractors = true,
            "-e" => opts
                .excludes
                .push(take_value(args, &mut i, "-e", Some("baseline"))?),
            other => {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: Some("baseline".into()),
                    message: format!("Unknown flag `{other}` for `baseline`."),
                    hint: Some("Run `lawgiver schema baseline` to inspect valid flags.".into()),
                    schema: Some("lawgiver schema baseline".into()),
                });
            }
        }
        i += 1;
    }

    Ok(CommandSpec::Baseline(opts))
}

fn parse_diff(args: &[String], global: &mut GlobalOpts) -> Result<CommandSpec, MatrixError> {
    let mut opts = DiffOpts {
        base_ref: None,
        base_dir: None,
    };

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-z" => global.perf = PerfMode::Summary,
            "-Z" => global.perf = PerfMode::Verbose,
            "-C" => global.cwd = Some(take_value(args, &mut i, "-C", Some("diff"))?),
            "-r" => opts.base_ref = Some(take_value(args, &mut i, "-r", Some("diff"))?),
            "-p" => opts.base_dir = Some(take_value(args, &mut i, "-p", Some("diff"))?),
            other => {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: Some("diff".into()),
                    message: format!("Unknown argument `{other}` for `diff`."),
                    hint: Some("Run `lawgiver schema diff` to inspect valid flags.".into()),
                    schema: Some("lawgiver schema diff".into()),
                });
            }
        }
        i += 1;
    }

    Ok(CommandSpec::Diff(opts))
}

fn parse_agent_value(raw: &str, cmd: &str) -> Result<HookInstallAgent, MatrixError> {
    match raw {
        "copilot" => Ok(HookInstallAgent::Copilot),
        "claude" => Ok(HookInstallAgent::Claude),
        "codex" => Ok(HookInstallAgent::Codex),
        "all" => Ok(HookInstallAgent::All),
        other => Err(MatrixError {
            code: "invalid_args".into(),
            command: Some(cmd.into()),
            message: format!("Unsupported agent `{other}` for `-a`."),
            hint: Some("Valid agents: copilot, claude, codex, all.".into()),
            schema: Some(format!("lawgiver schema {cmd}")),
        }),
    }
}

fn parse_hook_install(
    args: &[String],
    global: &mut GlobalOpts,
) -> Result<CommandSpec, MatrixError> {
    let mut opts = HookInstallOpts {
        agent: HookInstallAgent::All,
        dry_run: false,
        global: false,
        json_hooks: false,
    };

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-z" => global.perf = PerfMode::Summary,
            "-Z" => global.perf = PerfMode::Verbose,
            "-C" => global.cwd = Some(take_value(args, &mut i, "-C", Some("hook-install"))?),
            "-n" => opts.dry_run = true,
            "-g" => opts.global = true,
            "-j" => opts.json_hooks = true,
            "-a" => {
                let raw = take_value(args, &mut i, "-a", Some("hook-install"))?;
                opts.agent = parse_agent_value(&raw, "hook-install")?;
            }
            other => {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: Some("hook-install".into()),
                    message: format!("Unknown argument `{other}` for `hook-install`."),
                    hint: Some("Run `lawgiver schema hook-install` to inspect valid flags.".into()),
                    schema: Some("lawgiver schema hook-install".into()),
                });
            }
        }
        i += 1;
    }

    Ok(CommandSpec::HookInstall(opts))
}

fn parse_init(args: &[String], global: &mut GlobalOpts) -> Result<CommandSpec, MatrixError> {
    let mut opts = InitOpts {
        packs: Vec::new(),
        with_ci: false,
        with_wrapper: false,
        agent: None,
        force: false,
        dry_run: false,
    };

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-z" => global.perf = PerfMode::Summary,
            "-Z" => global.perf = PerfMode::Verbose,
            "-C" => global.cwd = Some(take_value(args, &mut i, "-C", Some("init"))?),
            "-g" => opts.with_ci = true,
            "-w" => opts.with_wrapper = true,
            "-f" => opts.force = true,
            "-n" => opts.dry_run = true,
            "-a" => {
                let raw = take_value(args, &mut i, "-a", Some("init"))?;
                opts.agent = Some(parse_agent_value(&raw, "init")?);
            }
            "-p" => {
                let raw = take_value(args, &mut i, "-p", Some("init"))?;
                let pack = match raw.as_str() {
                    "core" => InitPack::Core,
                    "hooks" => InitPack::Hooks,
                    "skills" => InitPack::Skills,
                    "security" => InitPack::Security,
                    "docs" => InitPack::Docs,
                    "all" => InitPack::All,
                    other => {
                        return Err(MatrixError {
                            code: "invalid_args".into(),
                            command: Some("init".into()),
                            message: format!("Unsupported pack `{other}` for `-p`."),
                            hint: Some(
                                "Valid packs: core, hooks, skills, security, docs, all.".into(),
                            ),
                            schema: Some("lawgiver schema init".into()),
                        });
                    }
                };
                opts.packs.push(pack);
            }
            other => {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: Some("init".into()),
                    message: format!("Unknown argument `{other}` for `init`."),
                    hint: Some("Run `lawgiver schema init` to inspect valid flags.".into()),
                    schema: Some("lawgiver schema init".into()),
                });
            }
        }
        i += 1;
    }

    Ok(CommandSpec::Init(opts))
}

fn parse_update(args: &[String], global: &mut GlobalOpts) -> Result<CommandSpec, MatrixError> {
    let mut opts = UpdateOpts {
        dry_run: false,
        version: None,
        repo: None,
        source_dir: None,
    };

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-z" => global.perf = PerfMode::Summary,
            "-Z" => global.perf = PerfMode::Verbose,
            "-C" => global.cwd = Some(take_value(args, &mut i, "-C", Some("update"))?),
            "-n" => opts.dry_run = true,
            "-v" => opts.version = Some(take_value(args, &mut i, "-v", Some("update"))?),
            "-r" => opts.repo = Some(take_value(args, &mut i, "-r", Some("update"))?),
            "-s" => opts.source_dir = Some(take_value(args, &mut i, "-s", Some("update"))?),
            other => {
                return Err(MatrixError {
                    code: "invalid_args".into(),
                    command: Some("update".into()),
                    message: format!("Unknown argument `{other}` for `update`."),
                    hint: Some("Run `lawgiver schema update` to inspect valid flags.".into()),
                    schema: Some("lawgiver schema update".into()),
                });
            }
        }
        i += 1;
    }

    Ok(CommandSpec::Update(opts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_long_and_multi_char_flags() {
        let args: Vec<String> = vec!["enforce".into(), "--pack".into(), "app".into()];
        let err = parse_cli(&args).expect_err("must reject --pack");
        assert_eq!(err.code, "invalid_args");
        assert!(err.hint.unwrap().contains("Matrix v5"));

        let args2: Vec<String> = vec!["enforce".into(), "-pack".into(), "app".into()];
        let err2 = parse_cli(&args2).expect_err("must reject -pack");
        assert_eq!(err2.code, "invalid_args");
    }

    #[test]
    fn accepts_single_letter_flags_and_perf_trace() {
        let args: Vec<String> = vec![
            "-z".into(),
            "enforce".into(),
            "-l".into(),
            "app/no-unsafe-code,core/no-lint-suppression".into(),
            "-N".into(),
            "src".into(),
        ];
        let CliAction::Execute(inv) = parse_cli(&args).expect("parse") else {
            panic!("expected execute");
        };
        assert_eq!(inv.global.perf, PerfMode::Summary);
        let CommandSpec::Enforce(opts) = inv.command else {
            panic!("expected enforce");
        };
        assert_eq!(
            opts.laws,
            vec!["app/no-unsafe-code", "core/no-lint-suppression"]
        );
        assert!(opts.no_cache);
        assert_eq!(opts.paths, vec!["src"]);
    }

    #[test]
    fn consumes_literal_option_values_before_help_dispatch() {
        let args: Vec<String> = vec!["update".into(), "-n".into(), "-v".into(), "-h".into()];
        let CliAction::Execute(inv) = parse_cli(&args).expect("parse") else {
            panic!("literal -h option value must not dispatch help");
        };
        let CommandSpec::Update(opts) = inv.command else {
            panic!("expected update");
        };
        assert!(opts.dry_run);
        assert_eq!(opts.version.as_deref(), Some("-h"));
    }

    #[test]
    fn preserves_literal_h_and_schema_operands_after_separator() {
        let enforce_args: Vec<String> = vec!["enforce".into(), "--".into(), "-h".into()];
        let CliAction::Execute(inv) = parse_cli(&enforce_args).expect("parse") else {
            panic!("positional -h must not dispatch help");
        };
        let CommandSpec::Enforce(opts) = inv.command else {
            panic!("expected enforce");
        };
        assert_eq!(opts.paths, vec!["-h"]);

        let schema_args: Vec<String> = vec!["schema".into(), "--".into(), "enforce".into()];
        let CliAction::Execute(inv) = parse_cli(&schema_args).expect("parse") else {
            panic!("positional schema operand must execute");
        };
        let CommandSpec::Schema(opts) = inv.command else {
            panic!("expected schema");
        };
        assert_eq!(opts.command.as_deref(), Some("enforce"));
    }
}
