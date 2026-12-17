use lawgiver_core::schema::ArtifactVersions;
use lawgiver_extract::{
    builtin_capability_matrix, DomainSummary, ExtractorInfo, RelationCapability,
};
use serde::Serialize;

use crate::VERSION;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlagSchema {
    pub flag: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<&'static str>,
    pub repeatable: bool,
    pub description: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandSchema {
    pub name: &'static str,
    pub summary: &'static str,
    pub usage: &'static str,
    pub exit_codes: &'static [&'static str],
    pub flags: &'static [FlagSchema],
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CliCatalog {
    pub name: &'static str,
    pub version: &'static str,
    pub artifact_versions: ArtifactVersions,
    pub flag_contract: &'static str,
    pub default_cache_dir: &'static str,
    pub default_user_laws_dir: &'static str,
    pub global_flags: &'static [FlagSchema],
    pub commands: &'static [CommandSchema],
    pub domains: Vec<DomainSummary>,
    pub extractors: Vec<ExtractorInfo>,
    pub relations: Vec<RelationCapability>,
}

pub static GLOBAL_FLAGS: &[FlagSchema] = &[
    FlagSchema {
        flag: "-h",
        value: None,
        repeatable: false,
        description: "Print human usage help to stderr and exit 0",
    },
    FlagSchema {
        flag: "-V",
        value: None,
        repeatable: false,
        description: "Print lawgiver version and exit 0",
    },
    FlagSchema {
        flag: "-z",
        value: None,
        repeatable: false,
        description: "Attach phase-level performance trace (`perf`) to JSON output",
    },
    FlagSchema {
        flag: "-Z",
        value: None,
        repeatable: false,
        description: "Attach verbose performance trace including every law timing",
    },
    FlagSchema {
        flag: "-C",
        value: Some("<dir>"),
        repeatable: false,
        description: "Run as if lawgiver was started in <dir>",
    },
];

static ENFORCE_FLAGS: &[FlagSchema] = &[
    FlagSchema {
        flag: "-l",
        value: Some("<law>"),
        repeatable: true,
        description: "Run only the specified law ID(s)",
    },
    FlagSchema {
        flag: "-c",
        value: Some("<file>"),
        repeatable: false,
        description: "Explicit lawgiver.toml config path",
    },
    FlagSchema {
        flag: "-d",
        value: Some("<dir>"),
        repeatable: false,
        description: "Override flat BLAKE3 cache directory (default ~/.lawgiver/cache)",
    },
    FlagSchema {
        flag: "-b",
        value: Some("<file>"),
        repeatable: false,
        description: "Suppress findings covered by a baseline snapshot JSON file",
    },
    FlagSchema {
        flag: "-r",
        value: Some("<git-ref>"),
        repeatable: false,
        description: "Include committed git diff facts from <git-ref>...HEAD in git_changed_file/git_changed_line",
    },
    FlagSchema {
        flag: "-G",
        value: Some("<csv>"),
        repeatable: true,
        description: "Inject explicit changed file path(s) (path or STATUS:path) into git_changed_file",
    },
    FlagSchema {
        flag: "-N",
        value: None,
        repeatable: false,
        description: "Bypass cache reads and writes for this run",
    },
    FlagSchema {
        flag: "-U",
        value: None,
        repeatable: false,
        description: "Disable per-user laws (~/.lawgiver/laws)",
    },
    FlagSchema {
        flag: "-X",
        value: None,
        repeatable: false,
        description: "Trust and execute repository-defined external extractors from lawgiver.toml",
    },
    FlagSchema {
        flag: "-e",
        value: Some("<glob>"),
        repeatable: true,
        description: "Additional path exclude substring or suffix",
    },
    FlagSchema {
        flag: "-f",
        value: Some("<fmt>"),
        repeatable: false,
        description: "Output format: json (default), sarif, or github",
    },
    FlagSchema {
        flag: "-q",
        value: None,
        repeatable: false,
        description: "Omit info-severity findings",
    },
    FlagSchema {
        flag: "-S",
        value: None,
        repeatable: false,
        description: "Capture effective shadow findings in .lawgiver/shadow-scan.jsonl",
    },
];

static HOOK_FLAGS: &[FlagSchema] = &[
    FlagSchema {
        flag: "-i",
        value: Some("<file>"),
        repeatable: false,
        description: "Read hook JSON payload from <file> instead of stdin",
    },
    FlagSchema {
        flag: "-l",
        value: Some("<law>"),
        repeatable: true,
        description: "Run only the specified law ID(s)",
    },
    FlagSchema {
        flag: "-c",
        value: Some("<file>"),
        repeatable: false,
        description: "Explicit lawgiver.toml config path",
    },
    FlagSchema {
        flag: "-U",
        value: None,
        repeatable: false,
        description: "Disable per-user laws (~/.lawgiver/laws)",
    },
    FlagSchema {
        flag: "-f",
        value: Some("<fmt>"),
        repeatable: false,
        description: "Output format: copilot (default), claude, codex (hookSpecificOutput protocol), or json (diagnostic output)",
    },
    FlagSchema {
        flag: "-S",
        value: None,
        repeatable: false,
        description: "Stream mode: read one hook JSON payload per stdin line and emit one decision JSON line per response until EOF",
    },
];

static LAWS_FLAGS: &[FlagSchema] = &[
    FlagSchema {
        flag: "-c",
        value: Some("<file>"),
        repeatable: false,
        description: "Explicit lawgiver.toml config path",
    },
    FlagSchema {
        flag: "-U",
        value: None,
        repeatable: false,
        description: "Disable per-user laws (~/.lawgiver/laws)",
    },
];

static TEST_FLAGS: &[FlagSchema] = &[
    FlagSchema {
        flag: "-l",
        value: Some("<law>"),
        repeatable: true,
        description: "Run only test cases targeting the specified law ID(s)",
    },
    FlagSchema {
        flag: "-c",
        value: Some("<file>"),
        repeatable: false,
        description: "Explicit lawgiver.toml config path",
    },
    FlagSchema {
        flag: "-U",
        value: None,
        repeatable: false,
        description: "Disable per-user laws and tests (~/.lawgiver/laws, ~/.lawgiver/tests)",
    },
    FlagSchema {
        flag: "-X",
        value: None,
        repeatable: false,
        description: "Trust and execute repository-defined external extractors from lawgiver.toml",
    },
    FlagSchema {
        flag: "-n",
        value: Some("<case>"),
        repeatable: false,
        description: "Run exactly one named or numbered test case",
    },
    FlagSchema {
        flag: "-m",
        value: None,
        repeatable: false,
        description: "Mute violation heads for exact-case mutation proof",
    },
];

static SHADOW_FLAGS: &[FlagSchema] = &[
    FlagSchema {
        flag: "-i",
        value: Some("<ndjson>"),
        repeatable: false,
        description: "Read shadow observations from an explicit NDJSON file",
    },
    FlagSchema {
        flag: "-l",
        value: Some("<law>"),
        repeatable: true,
        description: "Filter shadow observations to the specified law ID(s)",
    },
    FlagSchema {
        flag: "-n",
        value: Some("<limit>"),
        repeatable: false,
        description: "Limit displayed shadow samples (default 10)",
    },
];

static CACHE_FLAGS: &[FlagSchema] = &[
    FlagSchema {
        flag: "-d",
        value: Some("<dir>"),
        repeatable: false,
        description: "Override cache directory (default ~/.lawgiver/cache)",
    },
    FlagSchema {
        flag: "-c",
        value: None,
        repeatable: false,
        description: "Clear all cached fact files",
    },
];

static CLEAN_FLAGS: &[FlagSchema] = &[
    FlagSchema {
        flag: "-a",
        value: Some("<days>"),
        repeatable: false,
        description: "Remove cache entries older than <days> days (default: 30)",
    },
    FlagSchema {
        flag: "-n",
        value: None,
        repeatable: false,
        description: "Dry run: report orphaned buckets and aged entries without deleting",
    },
    FlagSchema {
        flag: "-A",
        value: None,
        repeatable: false,
        description: "Remove all repo cache buckets regardless of backlink or age",
    },
    FlagSchema {
        flag: "-d",
        value: Some("<dir>"),
        repeatable: false,
        description: "Override cache directory (default ~/.lawgiver/cache)",
    },
];

static DOCTOR_FLAGS: &[FlagSchema] = &[
    FlagSchema {
        flag: "-c",
        value: Some("<file>"),
        repeatable: false,
        description: "Explicit lawgiver.toml config path",
    },
    FlagSchema {
        flag: "-d",
        value: Some("<dir>"),
        repeatable: false,
        description: "Override cache directory",
    },
    FlagSchema {
        flag: "-U",
        value: None,
        repeatable: false,
        description: "Disable per-user laws (~/.lawgiver/laws)",
    },
    FlagSchema {
        flag: "-X",
        value: None,
        repeatable: false,
        description: "Trust repository-defined external extractors",
    },
];

static SCHEMA_FLAGS: &[FlagSchema] = &[
    FlagSchema {
        flag: "-s",
        value: None,
        repeatable: false,
        description: "Emit compact summary without per-flag details",
    },
    FlagSchema {
        flag: "-r",
        value: None,
        repeatable: false,
        description: "Emit relation catalog and extractor capability matrix",
    },
];

static APPROVE_FLAGS: &[FlagSchema] = &[
    FlagSchema {
        flag: "-l",
        value: Some("<law>"),
        repeatable: false,
        description: "Law ID or glob pattern to approve",
    },
    FlagSchema {
        flag: "-c",
        value: Some("<pattern>"),
        repeatable: false,
        description: "Command substring or glob pattern to approve",
    },
    FlagSchema {
        flag: "-p",
        value: Some("<pattern>"),
        repeatable: false,
        description: "Path substring or glob pattern to approve",
    },
    FlagSchema {
        flag: "-t",
        value: Some("<secs>"),
        repeatable: false,
        description: "Time-to-live in seconds (default 300, max 86400)",
    },
    FlagSchema {
        flag: "-u",
        value: Some("<count>"),
        repeatable: false,
        description: "Maximum hook uses before expiry (default 1; 0 = unlimited until TTL)",
    },
    FlagSchema {
        flag: "-L",
        value: None,
        repeatable: false,
        description: "List active non-expired approvals",
    },
    FlagSchema {
        flag: "-x",
        value: Some("<id|all>"),
        repeatable: false,
        description: "Revoke one approval by ID or `all`",
    },
    FlagSchema {
        flag: "-g",
        value: None,
        repeatable: false,
        description: "Store or inspect user-global approvals in ~/.lawgiver/approvals.json",
    },
];

static BASELINE_FLAGS: &[FlagSchema] = &[
    FlagSchema {
        flag: "-o",
        value: Some("<file>"),
        repeatable: false,
        description: "Output baseline JSON file (default .lawgiver/baseline.json)",
    },
    FlagSchema {
        flag: "-l",
        value: Some("<law>"),
        repeatable: true,
        description: "Record only the specified law ID(s)",
    },
    FlagSchema {
        flag: "-c",
        value: Some("<file>"),
        repeatable: false,
        description: "Explicit lawgiver.toml config path",
    },
    FlagSchema {
        flag: "-d",
        value: Some("<dir>"),
        repeatable: false,
        description: "Override flat BLAKE3 cache directory",
    },
    FlagSchema {
        flag: "-N",
        value: None,
        repeatable: false,
        description: "Bypass cache reads and writes",
    },
    FlagSchema {
        flag: "-U",
        value: None,
        repeatable: false,
        description: "Disable per-user laws (~/.lawgiver/laws)",
    },
    FlagSchema {
        flag: "-X",
        value: None,
        repeatable: false,
        description: "Trust repository-defined external extractors",
    },
    FlagSchema {
        flag: "-e",
        value: Some("<glob>"),
        repeatable: true,
        description: "Additional path exclude substring or suffix",
    },
];

static DIFF_FLAGS: &[FlagSchema] = &[
    FlagSchema {
        flag: "-r",
        value: Some("<git-ref>"),
        repeatable: false,
        description: "Compare working tree laws against <git-ref> (default HEAD)",
    },
    FlagSchema {
        flag: "-p",
        value: Some("<dir>"),
        repeatable: false,
        description: "Compare working tree laws against baseline repository directory <dir>",
    },
];

static HOOK_INSTALL_FLAGS: &[FlagSchema] = &[
    FlagSchema {
        flag: "-a",
        value: Some("<agent>"),
        repeatable: false,
        description: "Target agent config: copilot, claude, codex, or all (default)",
    },
    FlagSchema {
        flag: "-g",
        value: None,
        repeatable: false,
        description: "Install user-global agent hooks/extension under $HOME (~/.copilot, ~/.claude, ~/.codex)",
    },
    FlagSchema {
        flag: "-j",
        value: None,
        repeatable: false,
        description: "With -g and copilot, install ~/.copilot/hooks/lawgiver.json instead of the persistent SDK extension",
    },
    FlagSchema {
        flag: "-n",
        value: None,
        repeatable: false,
        description: "Dry run: report target files without writing",
    },
];

static INIT_FLAGS: &[FlagSchema] = &[
    FlagSchema {
        flag: "-p",
        value: Some("<pack>"),
        repeatable: true,
        description:
            "Starter law pack to install: core (default), hooks, skills, security, docs, or all",
    },
    FlagSchema {
        flag: "-g",
        value: None,
        repeatable: false,
        description:
            "Generate .github/workflows/lawgiver.yml CI workflow using supermem613/lawgiver",
    },
    FlagSchema {
        flag: "-w",
        value: None,
        repeatable: false,
        description:
            "Install cross-platform scripts/lawgiver.mjs bootstrap wrapper for zero-install clones",
    },
    FlagSchema {
        flag: "-a",
        value: Some("<agent>"),
        repeatable: false,
        description: "Also install hook configs for copilot, claude, codex, or all",
    },
    FlagSchema {
        flag: "-f",
        value: None,
        repeatable: false,
        description: "Overwrite existing files instead of skipping them",
    },
    FlagSchema {
        flag: "-n",
        value: None,
        repeatable: false,
        description: "Dry run: report planned files without writing",
    },
];

static UPDATE_FLAGS: &[FlagSchema] = &[
    FlagSchema {
        flag: "-n",
        value: None,
        repeatable: false,
        description: "Dry run: detect mode and report planned update without modifying the binary",
    },
    FlagSchema {
        flag: "-v",
        value: Some("<tag>"),
        repeatable: false,
        description: "Pin a specific GitHub release tag (forces release mode)",
    },
    FlagSchema {
        flag: "-r",
        value: Some("<owner/repo>"),
        repeatable: false,
        description:
            "Override GitHub release repository (default supermem613/lawgiver; forces release mode)",
    },
    FlagSchema {
        flag: "-s",
        value: Some("<dir>"),
        repeatable: false,
        description:
            "Pull and rebuild from an explicit local Lawgiver checkout (forces source mode)",
    },
];

pub static COMMANDS: &[CommandSchema] = &[
    CommandSchema {
        name: "enforce",
        summary: "Extract facts and evaluate active Datalog laws across repository files",
        usage: "lawgiver enforce [-l <law>] [-c <file>] [-d <dir>] [-b <file>] [-r <git-ref>] [-G <csv>] [-N] [-U] [-X] [-e <glob>] [-f json|sarif|github] [-q] [-S] [-z|-Z] [paths...]",
        exit_codes: &[
            "0: clean (zero error-severity findings)",
            "1: one or more error-severity findings",
            "2: invalid arguments or runtime/config error",
        ],
        flags: ENFORCE_FLAGS,
    },
    CommandSchema {
        name: "hook",
        summary: "Evaluate one agent CLI hook JSON payload (or an NDJSON stream with -S) against Datalog hook laws",
        usage: "lawgiver hook [-i <file>] [-l <law>] [-c <file>] [-U] [-S] [-f copilot|claude|codex|json] [-z|-Z]",
        exit_codes: &[
            "0: evaluated in copilot/claude/codex host mode or -S stream mode (JSON carries allow/deny decision), or allowed in one-shot -f json mode",
            "2: blocked in one-shot -f json mode, or invalid payload/args/runtime error",
        ],
        flags: HOOK_FLAGS,
    },
    CommandSchema {
        name: "shadow",
        summary: "Report opt-in scan and hook shadow observations from local JSONL logs",
        usage: "lawgiver shadow [-i <ndjson>] [-l <law>] [-n <limit>] [-z|-Z]",
        exit_codes: &[
            "0: report generated",
            "2: missing explicit input or malformed shadow log",
        ],
        flags: SHADOW_FLAGS,
    },
    CommandSchema {
        name: "laws",
        summary: "List active laws, layers, lock status, AST hashes, and dedup summary",
        usage: "lawgiver laws [-c <file>] [-U] [-z|-Z]",
        exit_codes: &["0: success", "2: invalid arguments or law error"],
        flags: LAWS_FLAGS,
    },
    CommandSchema {
        name: "test",
        summary: "Run optional *.test.toml unit test and precision/recall suites against laws",
        usage: "lawgiver test [-l <law>] [-c <file>] [-U] [-X] [-z|-Z] [paths...]",
        exit_codes: &[
            "0: all test cases and suite precision/recall thresholds passed",
            "1: one or more test cases or precision/recall thresholds failed",
            "2: invalid arguments, parse error, unknown law, or runtime error",
        ],
        flags: TEST_FLAGS,
    },
    CommandSchema {
        name: "approve",
        summary: "Grant, list, or revoke scoped time-boxed hook approvals (.lawgiver/approvals.json)",
        usage: "lawgiver approve [-l <law>] [-c <pattern>] [-p <pattern>] [-t <secs>] [-u <count>] | -L | -x <id|all>",
        exit_codes: &["0: success", "2: invalid arguments or I/O error"],
        flags: APPROVE_FLAGS,
    },
    CommandSchema {
        name: "baseline",
        summary: "Snapshot existing findings into a line-independent baseline file for incremental ratcheting",
        usage: "lawgiver baseline [-o <file>] [-l <law>] [-c <file>] [-d <dir>] [-N] [-U] [-X] [-e <glob>] [paths...]",
        exit_codes: &["0: baseline written", "2: invalid arguments or runtime/config error"],
        flags: BASELINE_FLAGS,
    },
    CommandSchema {
        name: "diff",
        summary: "CI anti-weakening gate: fail if active laws were removed, disabled, downgraded, or unlocked",
        usage: "lawgiver diff [-r <git-ref>] [-p <base-dir>] [-z|-Z]",
        exit_codes: &[
            "0: no law weakening detected",
            "1: one or more laws were removed, disabled, downgraded, or unlocked",
            "2: invalid arguments or git/load error",
        ],
        flags: DIFF_FLAGS,
    },
    CommandSchema {
        name: "hook-install",
        summary: "Install or merge hook config files for Copilot CLI, Claude Code, and Codex CLI",
        usage: "lawgiver hook-install [-a copilot|claude|codex|all] [-n] [-z|-Z]",
        exit_codes: &["0: success", "2: invalid arguments or I/O error"],
        flags: HOOK_INSTALL_FLAGS,
    },
    CommandSchema {
        name: "init",
        summary: "Scaffold lawgiver.toml, starter .lawgiver/laws packs, optional CI workflow, bootstrap wrapper, and agent hooks",
        usage: "lawgiver init [-p core|hooks|skills|security|docs|all] [-g] [-w] [-a copilot|claude|codex|all] [-f] [-n] [-z|-Z]",
        exit_codes: &["0: initialized", "2: invalid arguments or I/O error"],
        flags: INIT_FLAGS,
    },
    CommandSchema {
        name: "cache",
        summary: "Inspect repo cache buckets or clear the sharded BLAKE3 fact cache",
        usage: "lawgiver cache [-d <dir>] [-c] [-z|-Z]",
        exit_codes: &["0: success", "2: invalid arguments or I/O error"],
        flags: CACHE_FLAGS,
    },
    CommandSchema {
        name: "clean",
        summary: "Prune orphaned repo cache buckets (via repo.json backlinks) and aged-out entries",
        usage: "lawgiver clean [-a <days>] [-n] [-A] [-d <dir>] [-z|-Z]",
        exit_codes: &["0: success", "2: invalid arguments or I/O error"],
        flags: CLEAN_FLAGS,
    },
    CommandSchema {
        name: "doctor",
        summary: "Verify extractors, workspace laws, configs, and cache health",
        usage: "lawgiver doctor [-c <file>] [-d <dir>] [-U] [-X] [-z|-Z]",
        exit_codes: &["0: healthy", "2: invalid arguments or broken health check"],
        flags: DOCTOR_FLAGS,
    },
    CommandSchema {
        name: "update",
        summary: "Self-update lawgiver from its local source checkout (if built locally) or GitHub Releases (with SHA-256 verification)",
        usage: "lawgiver update [-n] [-v <tag>] [-r <owner/repo>] [-s <dir>] [-z|-Z]",
        exit_codes: &["0: updated, up-to-date, or dry-run planned", "2: invalid arguments or update failure"],
        flags: UPDATE_FLAGS,
    },
    CommandSchema {
        name: "schema",
        summary: "Emit machine-readable CLI schema and relation capability matrix as JSON",
        usage: "lawgiver schema [-s|-r] [command]",
        exit_codes: &["0: success", "2: unknown command or invalid args"],
        flags: SCHEMA_FLAGS,
    },
];

pub fn catalog() -> CliCatalog {
    let matrix = builtin_capability_matrix();
    CliCatalog {
        name: "lawgiver",
        version: VERSION,
        artifact_versions: ArtifactVersions::current(),
        flag_contract: "Matrix v5: single '-' + single-letter flags only. No --name or multi-character -word public flags.",
        default_cache_dir: "~/.lawgiver/cache",
        default_user_laws_dir: "~/.lawgiver/laws",
        global_flags: GLOBAL_FLAGS,
        commands: COMMANDS,
        domains: matrix.domains,
        extractors: matrix.extractors,
        relations: matrix.relations,
    }
}

pub fn render_root_help() -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "lawgiver v{VERSION} - Datalog static guardrail CLI\n\n"
    ));
    out.push_str("USAGE:\n  lawgiver [-C <dir>] [-z|-Z] <command> [flags] [args]\n\n");
    out.push_str("GLOBAL FLAGS:\n");
    for f in GLOBAL_FLAGS {
        let val = f.value.map(|v| format!(" {v}")).unwrap_or_default();
        out.push_str(&format!(
            "  {:<10} {}\n",
            format!("{}{}", f.flag, val),
            f.description
        ));
    }
    out.push_str("\nCOMMANDS:\n");
    for c in COMMANDS {
        out.push_str(&format!("  {:<10} {}\n", c.name, c.summary));
    }
    out.push_str("  help       Print usage help to stderr\n\n");
    out.push_str("DISCOVERY:\n  lawgiver schema           Full JSON command and relation catalog\n  lawgiver schema -r        Relation catalog and extractor capability matrix\n  lawgiver schema <cmd>     JSON schema for one command\n");
    out
}

pub fn render_command_help(name: &str) -> Option<String> {
    let cmd = COMMANDS.iter().find(|c| c.name == name)?;
    let mut out = String::new();
    out.push_str(&format!("lawgiver {} - {}\n\n", cmd.name, cmd.summary));
    out.push_str(&format!("USAGE:\n  {}\n\n", cmd.usage));
    if !cmd.flags.is_empty() {
        out.push_str("FLAGS:\n");
        for f in cmd.flags {
            let val = f.value.map(|v| format!(" {v}")).unwrap_or_default();
            out.push_str(&format!(
                "  {:<10} {}\n",
                format!("{}{}", f.flag, val),
                f.description
            ));
        }
        out.push('\n');
    }
    out.push_str("EXIT CODES:\n");
    for code in cmd.exit_codes {
        out.push_str(&format!("  {code}\n"));
    }
    Some(out)
}
