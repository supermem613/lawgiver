use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use lawgiver_core::finding::{HookDecision, Severity};
use lawgiver_datalog::ast::LawProgram;
use lawgiver_datalog::parser::parse_laws;
use lawgiver_laws::config::{LawOverride, LawgiverConfig};
use serde::Serialize;

use crate::args::{DiffOpts, GlobalOpts};
use crate::commands::{write_err, write_ok};
use crate::perf::PerfCollector;
use crate::RunOutcome;

#[derive(Debug, Clone)]
struct LawSnapshot {
    severity: Severity,
    decision: Option<HookDecision>,
    locked: bool,
    disabled: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct WeakeningFinding {
    law_id: String,
    kind: &'static str,
    detail: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DiffOutput {
    base: String,
    passed: bool,
    added: Vec<String>,
    removed: Vec<String>,
    strengthened: Vec<String>,
    weakened: Vec<WeakeningFinding>,
    unchanged: usize,
}

pub fn run<W: Write>(
    opts: DiffOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let perf = PerfCollector::new(global.perf, started);

    let (base_label, base_laws) = match &opts.base_dir {
        Some(dir) => {
            let p = resolve_path(cwd, dir);
            match load_snapshot_from_dir(&p, false) {
                Ok(map) => (p.to_string_lossy().to_string(), map),
                Err(err) => {
                    return write_err(
                        "diff",
                        "base_load_error",
                        err,
                        None,
                        started,
                        perf.finish(),
                        stdout,
                    );
                }
            }
        }
        None => {
            let git_ref = opts.base_ref.as_deref().unwrap_or("HEAD");
            match load_snapshot_from_git_ref(cwd, git_ref) {
                Ok(map) => (git_ref.to_owned(), map),
                Err(err) => {
                    return write_err(
                        "diff",
                        "git_error",
                        err,
                        Some("Pass `-r <git-ref>` in a git repo or `-p <base-dir>` to compare two directories.".into()),
                        started,
                        perf.finish(),
                        stdout,
                    );
                }
            }
        }
    };

    let head_laws = match load_snapshot_from_dir(cwd, true) {
        Ok(map) => map,
        Err(err) => {
            return write_err(
                "diff",
                "head_load_error",
                err,
                None,
                started,
                perf.finish(),
                stdout,
            );
        }
    };

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut strengthened = Vec::new();
    let mut weakened = Vec::new();
    let mut unchanged = 0usize;

    for (id, base) in &base_laws {
        if base.disabled {
            continue;
        }
        match head_laws.get(id) {
            None => {
                removed.push(id.clone());
                weakened.push(WeakeningFinding {
                    law_id: id.clone(),
                    kind: "removed",
                    detail: "Active law was deleted.".into(),
                });
            }
            Some(head) => {
                let mut is_weakened = false;
                let mut is_strengthened = false;
                if head.disabled && !base.disabled {
                    is_weakened = true;
                    weakened.push(WeakeningFinding {
                        law_id: id.clone(),
                        kind: "disabled",
                        detail: "Law was added to disabled_laws.".into(),
                    });
                }
                if severity_rank(head.severity) < severity_rank(base.severity) {
                    is_weakened = true;
                    weakened.push(WeakeningFinding {
                        law_id: id.clone(),
                        kind: "severity_downgraded",
                        detail: format!(
                            "Severity downgraded from {:?} to {:?}.",
                            base.severity, head.severity
                        ),
                    });
                } else if severity_rank(head.severity) > severity_rank(base.severity) {
                    is_strengthened = true;
                }

                let base_dec = effective_decision_rank(base.severity, base.decision);
                let head_dec = effective_decision_rank(head.severity, head.decision);
                if head_dec < base_dec {
                    is_weakened = true;
                    weakened.push(WeakeningFinding {
                        law_id: id.clone(),
                        kind: "decision_weakened",
                        detail: format!(
                            "Hook decision weakened from {:?} to {:?}.",
                            base.decision, head.decision
                        ),
                    });
                } else if head_dec > base_dec {
                    is_strengthened = true;
                }

                if base.locked && !head.locked {
                    is_weakened = true;
                    weakened.push(WeakeningFinding {
                        law_id: id.clone(),
                        kind: "unlocked",
                        detail: "@locked true directive was removed.".into(),
                    });
                } else if !base.locked && head.locked {
                    is_strengthened = true;
                }

                if is_strengthened && !is_weakened {
                    strengthened.push(id.clone());
                } else if !is_weakened {
                    unchanged += 1;
                }
            }
        }
    }

    for (id, head) in &head_laws {
        if !head.disabled && !base_laws.contains_key(id) {
            added.push(id.clone());
        }
    }

    let passed = weakened.is_empty();
    let exit_code = if passed { 0 } else { 1 };
    write_ok(
        "diff",
        DiffOutput {
            base: base_label,
            passed,
            added,
            removed,
            strengthened,
            weakened,
            unchanged,
        },
        started,
        perf.finish(),
        exit_code,
        stdout,
    )
}

fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Shadow => 0,
        Severity::Info => 1,
        Severity::Warning => 2,
        Severity::Error => 3,
    }
}

fn effective_decision_rank(s: Severity, d: Option<HookDecision>) -> u8 {
    if s == Severity::Shadow {
        return 0;
    }
    match d {
        Some(HookDecision::Deny) => 3,
        Some(HookDecision::Ask) => 2,
        Some(HookDecision::Warn) => 1,
        Some(HookDecision::Allow) => 0,
        None => match s {
            Severity::Error => 3,
            Severity::Warning => 1,
            Severity::Info | Severity::Shadow => 0,
        },
    }
}

fn load_snapshot_from_dir(
    root: &Path,
    current: bool,
) -> Result<BTreeMap<String, LawSnapshot>, String> {
    let mut config_path = root.join("lawgiver.toml");
    if !config_path.is_file() {
        config_path = root.join(".lawgiver").join("lawgiver.toml");
    }
    let config = LawgiverConfig::load_optional(&config_path)
        .map_err(|e| e.to_string())?
        .unwrap_or_default();

    let laws_dir = root.join(".lawgiver").join("laws");
    let mut files = Vec::new();
    if laws_dir.is_dir() {
        collect_dl_files(&laws_dir, &mut files)?;
    }
    files.sort();

    let mut out = BTreeMap::new();
    for file in files {
        let src = fs::read_to_string(&file)
            .map_err(|e| format!("failed to read {}: {e}", file.display()))?;
        let programs =
            parse_laws(&src).map_err(|e| format!("parse error in {}: {e}", file.display()))?;
        // The base may predate a fact migration. Only the current laws must run today.
        if current {
            for program in &programs {
                lawgiver_laws::loader::validate_program(
                    program,
                    &file.to_string_lossy(),
                    &config,
                    None,
                )
                .map_err(|e| e.to_string())?;
            }
        }
        insert_programs(&mut out, programs, &config.laws);
    }
    Ok(out)
}

fn load_snapshot_from_git_ref(
    repo_root: &Path,
    git_ref: &str,
) -> Result<BTreeMap<String, LawSnapshot>, String> {
    let mut overrides = BTreeMap::new();
    for path in ["lawgiver.toml", ".lawgiver/lawgiver.toml"] {
        if let Some(raw) = git_show_file(repo_root, git_ref, path)? {
            let cfg: LawgiverConfig =
                toml::from_str(&raw).map_err(|e| format!("invalid {path} at {git_ref}: {e}"))?;
            overrides = cfg.laws;
            break;
        }
    }

    let list = Command::new("git")
        .current_dir(repo_root)
        .args(["ls-tree", "-r", "--name-only", git_ref, ".lawgiver/laws"])
        .output()
        .map_err(|e| format!("failed to spawn git: {e}"))?;
    if !list.status.success() {
        let stderr = String::from_utf8_lossy(&list.stderr);
        if stderr.contains("Not a valid object") || stderr.contains("bad revision") {
            return Err(format!("unknown git ref `{git_ref}`: {}", stderr.trim()));
        }
        return Ok(BTreeMap::new());
    }

    let stdout = String::from_utf8_lossy(&list.stdout);
    let mut out = BTreeMap::new();
    for rel in stdout.lines() {
        let rel = rel.trim();
        if !rel.ends_with(".dl") {
            continue;
        }
        if let Some(src) = git_show_file(repo_root, git_ref, rel)? {
            let programs =
                parse_laws(&src).map_err(|e| format!("parse error in {git_ref}:{rel}: {e}"))?;
            insert_programs(&mut out, programs, &overrides);
        }
    }
    Ok(out)
}

fn git_show_file(repo_root: &Path, git_ref: &str, rel: &str) -> Result<Option<String>, String> {
    let spec = format!("{git_ref}:{rel}");
    let out = Command::new("git")
        .current_dir(repo_root)
        .args(["show", &spec])
        .output()
        .map_err(|e| format!("failed to spawn git: {e}"))?;
    if out.status.success() {
        Ok(Some(String::from_utf8_lossy(&out.stdout).to_string()))
    } else {
        Ok(None)
    }
}

fn insert_programs(
    map: &mut BTreeMap<String, LawSnapshot>,
    programs: Vec<LawProgram>,
    overrides: &BTreeMap<String, LawOverride>,
) {
    for p in programs {
        let ov = overrides.get(&p.id);
        let is_disabled = ov.and_then(|o| o.enabled) == Some(false);
        let severity = ov.and_then(|o| o.severity).unwrap_or(p.severity);
        let decision = ov.and_then(|o| o.decision).or(p.decision);
        let locked = ov.and_then(|o| o.locked).unwrap_or(p.locked);
        map.insert(
            p.id,
            LawSnapshot {
                severity,
                decision,
                locked,
                disabled: is_disabled,
            },
        );
    }
}

fn collect_dl_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_dl_files(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("dl") {
            out.push(path);
        }
    }
    Ok(())
}

fn resolve_path(cwd: &Path, input: &str) -> PathBuf {
    let p = PathBuf::from(input);
    if p.is_absolute() {
        p
    } else {
        cwd.join(p)
    }
}
