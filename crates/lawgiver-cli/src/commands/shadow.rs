use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Instant;

use lawgiver_core::schema::SHADOW_LOG_SCHEMA_VERSION;
use serde::Serialize;

use crate::args::{GlobalOpts, ShadowOpts};
use crate::commands::{write_err, write_ok};
use crate::perf::PerfCollector;
use crate::RunOutcome;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ShadowRecord {
    source: String,
    at_unix: u64,
    session_id: String,
    event: String,
    law_id: String,
    file: String,
    line: i64,
    symbol: String,
    message: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ShadowReportOutput {
    records: usize,
    law_id: Option<String>,
    unique_sites: usize,
    samples: Vec<ShadowRecord>,
}

pub fn run<W: std::io::Write>(
    opts: ShadowOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let perf = PerfCollector::new(global.perf, started);
    let mut records = Vec::new();

    let read_result = if let Some(input) = opts.input.as_deref() {
        let path = resolve_path(cwd, input);
        match fs::read_to_string(&path) {
            Ok(raw) => parse_shadow_ndjson(&path, &raw, "input")
                .map(|mut values| records.append(&mut values)),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                Err(format!("shadow input file not found: `{}`", path.display()))
            }
            Err(err) => Err(format!("failed to read `{}`: {err}", path.display())),
        }
    } else {
        let scan_path = cwd.join(".lawgiver").join("shadow-scan.jsonl");
        match fs::read_to_string(&scan_path) {
            Ok(raw) => parse_shadow_ndjson(&scan_path, &raw, "scan")
                .map(|mut values| records.append(&mut values)),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("failed to read `{}`: {err}", scan_path.display())),
        }
        .and_then(|_| {
            let hook_path = cwd.join(".lawgiver").join("shadow.jsonl");
            match fs::read_to_string(&hook_path) {
                Ok(raw) => parse_shadow_ndjson(&hook_path, &raw, "hook")
                    .map(|mut values| records.append(&mut values)),
                Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
                Err(err) => Err(format!("failed to read `{}`: {err}", hook_path.display())),
            }
        })
    };

    if let Err(err) = read_result {
        return write_err(
            "shadow",
            "shadow_log_error",
            err,
            Some("Check shadow NDJSON files and use valid shadow record JSON.".into()),
            started,
            perf.finish(),
            stdout,
        );
    }

    if !opts.laws.is_empty() {
        records.retain(|record| opts.laws.contains(&record.law_id));
    }

    let unique_sites = records
        .iter()
        .map(|record| {
            (
                record.law_id.clone(),
                record.file.clone(),
                record.line,
                record.symbol.clone(),
            )
        })
        .collect::<BTreeSet<_>>()
        .len();

    records.sort_by(|a, b| {
        (
            &a.law_id, &a.file, &a.line, &a.symbol, &a.source, &a.at_unix,
        )
            .cmp(&(
                &b.law_id, &b.file, &b.line, &b.symbol, &b.source, &b.at_unix,
            ))
    });

    let record_count = records.len();
    let samples = records.into_iter().take(opts.limit).collect::<Vec<_>>();
    let law_id = if opts.laws.len() == 1 {
        opts.laws.first().cloned()
    } else {
        None
    };

    write_ok(
        "shadow",
        ShadowReportOutput {
            records: record_count,
            law_id,
            unique_sites,
            samples,
        },
        started,
        perf.finish(),
        0,
        stdout,
    )
}

fn resolve_path(cwd: &Path, input: &str) -> PathBuf {
    let path = PathBuf::from(input);
    if path.is_absolute() {
        path
    } else {
        cwd.join(path)
    }
}

fn parse_shadow_ndjson(
    path: &Path,
    raw: &str,
    default_source: &str,
) -> Result<Vec<ShadowRecord>, String> {
    let mut records = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line_no = idx + 1;
        let value: serde_json::Value = serde_json::from_str(trimmed).map_err(|err| {
            format!(
                "invalid shadow log record in `{}` line {line_no}: {err}",
                path.display()
            )
        })?;
        if !value.is_object() {
            return Err(format!(
                "invalid shadow log record in `{}` line {line_no}: expected JSON object",
                path.display()
            ));
        }

        let schema = value
            .get("schemaVersion")
            .or_else(|| value.get("schema_version"));
        let schema_version = match schema {
            None => 1,
            Some(value) => value.as_u64().ok_or_else(|| {
                format!(
                    "invalid shadow log `{}` line {line_no}: schemaVersion must be an integer",
                    path.display()
                )
            })?,
        };
        if schema_version != SHADOW_LOG_SCHEMA_VERSION as u64 {
            return Err(format!(
                "invalid shadow log `{}` line {line_no}: incompatible schemaVersion {schema_version}",
                path.display()
            ));
        }

        let source = value
            .get("source")
            .and_then(|value| value.as_str())
            .unwrap_or(default_source)
            .to_string();
        let at_unix = value
            .get("atUnix")
            .and_then(|value| value.as_u64())
            .unwrap_or(0);
        let session_id = value
            .get("sessionId")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        let event = value
            .get("event")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        let law_id = required_string(&value, "lawId", path, line_no)?;
        let file = required_string(&value, "file", path, line_no)?;
        let symbol = required_string(&value, "symbol", path, line_no)?;
        let message = required_string(&value, "message", path, line_no)?;
        let line_value = value
            .get("line")
            .and_then(|value| value.as_i64())
            .ok_or_else(|| {
                format!(
                    "invalid shadow log record in `{}` line {line_no}: missing integer `line`",
                    path.display()
                )
            })?;
        records.push(ShadowRecord {
            source,
            at_unix,
            session_id,
            event,
            law_id,
            file,
            line: line_value,
            symbol,
            message,
        });
    }
    Ok(records)
}

fn required_string(
    value: &serde_json::Value,
    key: &str,
    path: &Path,
    line_no: usize,
) -> Result<String, String> {
    value
        .get(key)
        .and_then(|value| value.as_str())
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            format!(
                "invalid shadow log record in `{}` line {line_no}: missing string `{key}`",
                path.display()
            )
        })
}
