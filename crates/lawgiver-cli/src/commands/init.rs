use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::Instant;

use serde::Serialize;

use crate::args::{GlobalOpts, InitOpts, InitPack};
use crate::commands::hook_install::{install_agent_hooks, HookInstallFileResult};
use crate::commands::{write_err, write_ok};
use crate::perf::PerfCollector;
use crate::RunOutcome;

const STARTER_CONFIG: &str = r#"# Lawgiver repository configuration.
# Active laws live in .lawgiver/laws/*.dl.
exclude = ["target/**", "node_modules/**", "dist/**", "build/**", ".git/**", ".sd/**"]
"#;

const STARTER_CORE_DL: &str = r#"@schema 1

@law core/no-import-cycles
@severity error
@message "Circular import detected between modules."
@fix "Break the cycle by extracting shared types into a lower-level module."
@lang any

violation(File, 1, 1, Peer) :-
    import_cycle(File, Peer).
"#;

const STARTER_CORE_TEST: &str = r#"laws = ["core.dl"]

[[case]]
name = "allows acyclic typescript imports"
law = "core/no-import-cycles"
files = { "src/a.ts" = "import { b } from './b'; export const a = b;", "src/b.ts" = "export const b = 1;" }
expect = "pass"

[[case]]
name = "flags two-file typescript import cycle"
law = "core/no-import-cycles"
files = { "src/a.ts" = "import { b } from './b'; export const a = b;", "src/b.ts" = "import { a } from './a'; export const b = a;" }
expect = "fail"
"#;

const STARTER_CI_WORKFLOW: &str = r#"name: Lawgiver

on:
  push:
    branches: [main]
  pull_request:

jobs:
  laws:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: supermem613/lawgiver@main
        with:
          version: latest
      - name: Test repository laws
        run: lawgiver test .lawgiver/laws
      - name: Enforce repository laws
        run: lawgiver enforce -U -f github
      - name: Block law weakening on pull requests
        if: github.event_name == 'pull_request'
        run: lawgiver diff -r origin/${{ github.base_ref }}
"#;

const PACK_HOOKS_DL: &str = include_str!("../../../../examples/hooks.dl");
const PACK_HOOKS_TEST: &str = include_str!("../../../../examples/hooks.test.toml");
const PACK_SKILLS_DL: &str = include_str!("../../../../examples/skills.dl");
const PACK_SKILLS_TEST: &str = include_str!("../../../../examples/skills.test.toml");
const PACK_SECURITY_DL: &str = include_str!("../../../../examples/security.dl");
const PACK_SECURITY_TEST: &str = include_str!("../../../../examples/security.test.toml");
const PACK_DOCS_DL: &str = include_str!("../../../../examples/docs.dl");
const PACK_DOCS_TEST: &str = include_str!("../../../../examples/docs.test.toml");
const WRAPPER_MJS: &str = include_str!("../../../../scripts/wrapper/lawgiver.mjs");

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct InitFileResult {
    kind: &'static str,
    path: String,
    action: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct InitOutput {
    dry_run: bool,
    packs: Vec<&'static str>,
    files: Vec<InitFileResult>,
    hooks: Vec<HookInstallFileResult>,
    next_steps: Vec<&'static str>,
}

pub fn run<W: Write>(
    opts: InitOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let perf = PerfCollector::new(global.perf, started);

    let packs = expand_packs(&opts.packs);
    let mut files = Vec::new();

    if let Err(err) = write_init_file(
        "config",
        &cwd.join("lawgiver.toml"),
        STARTER_CONFIG,
        opts.force,
        opts.dry_run,
        &mut files,
    ) {
        return write_err(
            "init",
            "io_error",
            err,
            None,
            started,
            perf.finish(),
            stdout,
        );
    }

    let laws_dir = cwd.join(".lawgiver").join("laws");
    for pack in &packs {
        let (stem, dl, test_toml) = match pack {
            InitPack::Core => ("core", STARTER_CORE_DL, STARTER_CORE_TEST),
            InitPack::Hooks => ("hooks", PACK_HOOKS_DL, PACK_HOOKS_TEST),
            InitPack::Skills => ("skills", PACK_SKILLS_DL, PACK_SKILLS_TEST),
            InitPack::Security => ("security", PACK_SECURITY_DL, PACK_SECURITY_TEST),
            InitPack::Docs => ("docs", PACK_DOCS_DL, PACK_DOCS_TEST),
            InitPack::All => unreachable!(),
        };
        if let Err(err) = write_init_file(
            "law",
            &laws_dir.join(format!("{stem}.dl")),
            dl,
            opts.force,
            opts.dry_run,
            &mut files,
        ) {
            return write_err(
                "init",
                "io_error",
                err,
                None,
                started,
                perf.finish(),
                stdout,
            );
        }
        if let Err(err) = write_init_file(
            "test",
            &laws_dir.join(format!("{stem}.test.toml")),
            test_toml,
            opts.force,
            opts.dry_run,
            &mut files,
        ) {
            return write_err(
                "init",
                "io_error",
                err,
                None,
                started,
                perf.finish(),
                stdout,
            );
        }
    }

    if opts.with_ci {
        let ci_path = cwd.join(".github").join("workflows").join("lawgiver.yml");
        if let Err(err) = write_init_file(
            "ci",
            &ci_path,
            STARTER_CI_WORKFLOW,
            opts.force,
            opts.dry_run,
            &mut files,
        ) {
            return write_err(
                "init",
                "io_error",
                err,
                None,
                started,
                perf.finish(),
                stdout,
            );
        }
    }

    if opts.with_wrapper {
        let wrapper_path = cwd.join("scripts").join("lawgiver.mjs");
        if let Err(err) = write_init_file(
            "wrapper",
            &wrapper_path,
            WRAPPER_MJS,
            opts.force,
            opts.dry_run,
            &mut files,
        ) {
            return write_err(
                "init",
                "io_error",
                err,
                None,
                started,
                perf.finish(),
                stdout,
            );
        }
    }

    let hooks = match opts.agent {
        Some(agent) => match install_agent_hooks(agent, opts.dry_run, cwd) {
            Ok(items) => items,
            Err(err) => {
                return write_err(
                    "init",
                    "io_error",
                    err,
                    None,
                    started,
                    perf.finish(),
                    stdout,
                );
            }
        },
        None => Vec::new(),
    };

    let pack_names: Vec<&'static str> = packs
        .iter()
        .map(|p| match p {
            InitPack::Core => "core",
            InitPack::Hooks => "hooks",
            InitPack::Skills => "skills",
            InitPack::Security => "security",
            InitPack::Docs => "docs",
            InitPack::All => "all",
        })
        .collect();

    let next_steps = vec![
        "lawgiver test .lawgiver/laws",
        "lawgiver enforce -U",
        "lawgiver baseline -o .lawgiver/baseline.json",
        "lawgiver doctor",
    ];

    write_ok(
        "init",
        InitOutput {
            dry_run: opts.dry_run,
            packs: pack_names,
            files,
            hooks,
            next_steps,
        },
        started,
        perf.finish(),
        0,
        stdout,
    )
}

fn expand_packs(requested: &[InitPack]) -> Vec<InitPack> {
    if requested.is_empty() {
        return vec![InitPack::Core];
    }
    let mut out = Vec::new();
    for pack in requested {
        match pack {
            InitPack::All => {
                for p in [
                    InitPack::Core,
                    InitPack::Hooks,
                    InitPack::Skills,
                    InitPack::Security,
                    InitPack::Docs,
                ] {
                    if !out.contains(&p) {
                        out.push(p);
                    }
                }
            }
            other => {
                if !out.contains(other) {
                    out.push(*other);
                }
            }
        }
    }
    out
}

fn write_init_file(
    kind: &'static str,
    path: &Path,
    content: &str,
    force: bool,
    dry_run: bool,
    out: &mut Vec<InitFileResult>,
) -> Result<(), String> {
    let existed = path.is_file();
    let action = if existed && !force {
        "skipped"
    } else if dry_run {
        if existed {
            "would_overwrite"
        } else {
            "would_create"
        }
    } else {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::write(path, content).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        if existed {
            "overwritten"
        } else {
            "created"
        }
    };

    out.push(InitFileResult {
        kind,
        path: path.to_string_lossy().to_string(),
        action,
    });
    Ok(())
}
