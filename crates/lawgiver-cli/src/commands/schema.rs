use std::io::Write;
use std::time::Instant;

use lawgiver_core::schema::ArtifactVersions;
use lawgiver_extract::builtin_capability_matrix;
use serde::Serialize;

use crate::args::{GlobalOpts, SchemaOpts};
use crate::catalog::{catalog, COMMANDS};
use crate::commands::{write_err, write_ok};
use crate::perf::PerfCollector;
use crate::RunOutcome;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SummaryItem {
    name: &'static str,
    summary: &'static str,
    usage: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SchemaSummary {
    name: &'static str,
    version: &'static str,
    artifact_versions: ArtifactVersions,
    flag_contract: &'static str,
    commands: Vec<SummaryItem>,
}

pub fn run<W: Write>(
    opts: SchemaOpts,
    global: &GlobalOpts,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let perf = PerfCollector::new(global.perf, started);

    if let Some(cmd_name) = &opts.command {
        let Some(cmd) = COMMANDS.iter().find(|c| c.name == cmd_name) else {
            return write_err(
                "schema",
                "unknown_command",
                format!("No schema entry for command `{cmd_name}`."),
                Some("Run `lawgiver schema -s` to list valid commands.".into()),
                started,
                perf.finish(),
                stdout,
            );
        };
        return write_ok("schema", cmd, started, perf.finish(), 0, stdout);
    }

    if opts.relations {
        let matrix = builtin_capability_matrix();
        return write_ok("schema", matrix, started, perf.finish(), 0, stdout);
    }

    let full = catalog();
    if opts.summary {
        let summary = SchemaSummary {
            name: full.name,
            version: full.version,
            artifact_versions: full.artifact_versions,
            flag_contract: full.flag_contract,
            commands: full
                .commands
                .iter()
                .map(|c| SummaryItem {
                    name: c.name,
                    summary: c.summary,
                    usage: c.usage,
                })
                .collect(),
        };
        return write_ok("schema", summary, started, perf.finish(), 0, stdout);
    }

    write_ok("schema", full, started, perf.finish(), 0, stdout)
}
