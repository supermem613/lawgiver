use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use lawgiver_datalog::ast::LawProgram;
use lawgiver_datalog::eval::{evaluate_law_with_cache, EvalCache};
use lawgiver_laws::loader::{load_config_layers, load_workspace_laws_for_scan, LoadOptions};

use crate::commands::test_repro::{
    actual_sites, build_case_db, case_failure, collect_dir_files, compute_ratio, dedup_paths,
    discover_companion_dl, display_rel, is_dl_file, is_test_toml, load_dl_into_pool,
    mute_violation_clauses, repro_args, resolve_path, round4, score_case, select_exact_case,
    sibling_test_toml, validate_suite_spec, CaseFailureEvidence, LoadedSuite, SuiteResult,
    TestCaseFailure, TestCaseOutcome, TestOutput, TestSuiteFile, TestSummary,
};

use crate::args::{GlobalOpts, TestOpts};
use crate::commands::{build_registry, write_err, write_ok};
use crate::perf::PerfCollector;
use crate::RunOutcome;

pub fn run<W: Write>(
    opts: TestOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let mut perf = PerfCollector::new(global.perf, started);
    let phase_start = Instant::now();

    let law_filter: BTreeSet<String> = opts.laws.iter().cloned().collect();
    let mut law_pool: BTreeMap<String, LawProgram> = BTreeMap::new();
    let mut suite_paths: Vec<PathBuf> = Vec::new();
    let load_opts = LoadOptions {
        repo_root: cwd.to_path_buf(),
        config_path: opts.config.as_deref().map(|p| resolve_path(cwd, p)),
        user_dir: None,
        include_user_laws: !opts.no_user_laws,
        filter_laws: opts.laws.clone(),
    };
    let settings = if opts.paths.is_empty() {
        load_workspace_laws_for_scan(&load_opts, opts.allow_repo_extractors).map(|workspace| {
            for loaded in workspace.law_set.laws {
                law_pool.insert(loaded.program.id.clone(), loaded.program);
            }
            (
                workspace.user_dir,
                workspace.config,
                workspace.untrusted_repo_extractors,
            )
        })
    } else {
        load_config_layers(&load_opts).map(|layers| {
            (
                layers.user_dir,
                layers.config,
                layers.untrusted_repo_extractors,
            )
        })
    };
    let (user_dir, config, untrusted) = match settings {
        Ok(settings) => settings,
        Err(err) => {
            return write_err(
                "test",
                "law_load_error",
                err.to_string(),
                Some("Check lawgiver.toml and .dl law syntax.".into()),
                started,
                perf.finish(),
                stdout,
            )
        }
    };
    let skipped = (!opts.allow_repo_extractors).then_some(&untrusted);
    let registry = match build_registry(
        cwd,
        &user_dir,
        &config,
        &untrusted,
        opts.allow_repo_extractors,
    ) {
        Ok((reg, _)) => reg,
        Err(err) => {
            return write_err(
                "test",
                "extractor_error",
                err,
                Some("Check [extractors.*] entries in lawgiver.toml.".into()),
                started,
                perf.finish(),
                stdout,
            )
        }
    };

    if opts.paths.is_empty() {
        // Discover workspace and user *.test.toml suites.
        let mut search_dirs = vec![
            cwd.join(".lawgiver").join("tests"),
            cwd.join(".lawgiver").join("laws"),
        ];
        if !opts.no_user_laws {
            search_dirs.push(user_dir.join("tests"));
            search_dirs.push(user_dir.join("laws"));
        }
        for dir in search_dirs {
            if dir.is_dir() {
                if let Err(err) = collect_dir_files(&dir, is_test_toml, &mut suite_paths) {
                    return write_err(
                        "test",
                        "io_error",
                        err,
                        None,
                        started,
                        perf.finish(),
                        stdout,
                    );
                }
            }
        }
    } else {
        let mut dl_paths: Vec<PathBuf> = Vec::new();
        for raw in &opts.paths {
            let path = resolve_path(cwd, raw);
            if !path.exists() {
                return write_err(
                    "test",
                    "invalid_path",
                    format!("path `{}` does not exist", path.display()),
                    Some("Pass one or more .test.toml files, .dl files, or directories.".into()),
                    started,
                    perf.finish(),
                    stdout,
                );
            }
            if path.is_dir() {
                if let Err(err) = collect_dir_files(&path, is_dl_file, &mut dl_paths) {
                    return write_err(
                        "test",
                        "io_error",
                        err,
                        None,
                        started,
                        perf.finish(),
                        stdout,
                    );
                }
                if let Err(err) = collect_dir_files(&path, is_test_toml, &mut suite_paths) {
                    return write_err(
                        "test",
                        "io_error",
                        err,
                        None,
                        started,
                        perf.finish(),
                        stdout,
                    );
                }
            } else if is_test_toml(&path) {
                suite_paths.push(path);
            } else if is_dl_file(&path) {
                if let Some(sibling) = sibling_test_toml(&path) {
                    if sibling.is_file() {
                        suite_paths.push(sibling);
                    }
                }
                dl_paths.push(path);
            } else {
                return write_err(
                    "test",
                    "invalid_path",
                    format!(
                        "unsupported test path `{}` (expected .test.toml, .dl, or directory)",
                        path.display()
                    ),
                    None,
                    started,
                    perf.finish(),
                    stdout,
                );
            }
        }

        dedup_paths(&mut dl_paths);
        for dl in &dl_paths {
            if let Err(err) =
                load_dl_into_pool(dl, cwd, &config, skipped, &law_filter, &mut law_pool)
            {
                return write_err(
                    "test",
                    "law_load_error",
                    err,
                    Some("Fix the syntax or validation error in the .dl file.".into()),
                    started,
                    perf.finish(),
                    stdout,
                );
            }
        }
    }

    dedup_paths(&mut suite_paths);

    let exact_case = opts.exact_case.clone();
    let mute_mutant = opts.mute_mutant;
    if let Some(selector) = exact_case.as_deref() {
        if opts.paths.len() != 1 {
            return write_err(
                "test",
                "invalid_args",
                "exact case selection (`-n`) requires exactly one explicit `.test.toml` suite",
                Some(
                    "Pass one suite path and no directories, .dl files, or additional suites."
                        .into(),
                ),
                started,
                perf.finish(),
                stdout,
            );
        }
        let explicit_path = resolve_path(cwd, &opts.paths[0]);
        if explicit_path.is_dir() || !is_test_toml(&explicit_path) {
            return write_err(
                "test",
                "invalid_args",
                "exact case selection (`-n`) requires exactly one explicit `.test.toml` suite",
                Some("Pass the suite file itself with `-n <case>`.".into()),
                started,
                perf.finish(),
                stdout,
            );
        }
        if suite_paths.len() != 1 {
            return write_err(
                "test",
                "invalid_args",
                "exact case selection (`-n`) resolved no suite or multiple suites",
                Some("Pass exactly one explicit `.test.toml` suite.".into()),
                started,
                perf.finish(),
                stdout,
            );
        }
        if selector.trim().is_empty() {
            return write_err(
                "test",
                "invalid_args",
                "exact case selection is empty",
                Some("Pass a non-empty exact case name or 1-based case number.".into()),
                started,
                perf.finish(),
                stdout,
            );
        }
        if mute_mutant && opts.paths.is_empty() {
            return write_err(
                "test",
                "invalid_args",
                "mute mutation (`-m`) requires exact case selection from one suite",
                Some("Use `-n <case> -m <suite.test.toml>`.".into()),
                started,
                perf.finish(),
                stdout,
            );
        }
    }

    // Parse all discovered suites and load any suite-referenced or sibling `.dl` files.
    let mut suites: Vec<LoadedSuite> = Vec::with_capacity(suite_paths.len());
    for suite_path in &suite_paths {
        let label = display_rel(cwd, suite_path);
        let content = match fs::read_to_string(suite_path) {
            Ok(c) => c,
            Err(err) => {
                return write_err(
                    "test",
                    "io_error",
                    format!("failed to read `{label}`: {err}"),
                    None,
                    started,
                    perf.finish(),
                    stdout,
                );
            }
        };
        let spec: TestSuiteFile = match toml::from_str(&content) {
            Ok(s) => s,
            Err(err) => {
                return write_err(
                    "test",
                    "test_parse_error",
                    format!("{label}: {err}"),
                    Some("Check the TOML schema in the .test.toml file.".into()),
                    started,
                    perf.finish(),
                    stdout,
                );
            }
        };
        if let Err(err) = validate_suite_spec(&spec) {
            return write_err(
                "test",
                "test_validation_error",
                format!("{label}: {err}"),
                None,
                started,
                perf.finish(),
                stdout,
            );
        }

        // Load suite-local law references relative to the suite directory.
        let suite_dir = suite_path.parent().unwrap_or(cwd);
        let mut extra_dl = Vec::new();
        if !spec.laws.is_empty() {
            for rel in &spec.laws {
                let target = suite_dir.join(rel);
                if !target.exists() {
                    return write_err(
                        "test",
                        "invalid_path",
                        format!("{label}: law path `{rel}` does not exist"),
                        None,
                        started,
                        perf.finish(),
                        stdout,
                    );
                }
                if target.is_dir() {
                    if let Err(err) = collect_dir_files(&target, is_dl_file, &mut extra_dl) {
                        return write_err(
                            "test",
                            "io_error",
                            err,
                            None,
                            started,
                            perf.finish(),
                            stdout,
                        );
                    }
                } else {
                    extra_dl.push(target);
                }
            }
        } else if !opts.paths.is_empty() {
            // Auto-discover sibling `<stem>.dl` or `../laws/<stem>.dl` when running explicit suites.
            if let Some(candidate) = discover_companion_dl(suite_path) {
                extra_dl.push(candidate);
            }
        }
        dedup_paths(&mut extra_dl);
        for dl in &extra_dl {
            if let Err(err) =
                load_dl_into_pool(dl, cwd, &config, skipped, &law_filter, &mut law_pool)
            {
                return write_err(
                    "test",
                    "law_load_error",
                    err,
                    Some("Fix the syntax or validation error in the .dl file.".into()),
                    started,
                    perf.finish(),
                    stdout,
                );
            }
        }

        suites.push(LoadedSuite {
            path: suite_path.clone(),
            label,
            spec,
        });
    }

    // If explicit `.test.toml` files referenced laws from the active workspace without declaring
    // `laws = [...]`, fall back to workspace law loading.
    if !opts.paths.is_empty() && law_pool.is_empty() && !suites.is_empty() {
        let workspace = match load_workspace_laws_for_scan(&load_opts, opts.allow_repo_extractors) {
            Err(err) => {
                return write_err(
                    "test",
                    "law_load_error",
                    err.to_string(),
                    None,
                    started,
                    perf.finish(),
                    stdout,
                )
            }
            Ok(workspace) => workspace,
        };
        for loaded in workspace.law_set.laws {
            law_pool.insert(loaded.program.id.clone(), loaded.program);
        }
    }

    let visible_laws: BTreeSet<String> = law_pool
        .keys()
        .filter(|id| law_filter.is_empty() || law_filter.contains(*id))
        .cloned()
        .collect();

    perf.counts.active_laws = visible_laws.len();
    perf.record_phase(
        "load_tests",
        phase_start.elapsed(),
        Some(format!(
            "{} laws, {} test suites",
            visible_laws.len(),
            suites.len()
        )),
    );

    let eval_start = Instant::now();
    let mut tested_laws: BTreeSet<String> = BTreeSet::new();
    let mut demands = BTreeMap::new();
    let mut failures: Vec<TestCaseFailure> = Vec::new();
    let mut suite_results: Vec<SuiteResult> = Vec::with_capacity(suites.len());
    let mut outcomes: Vec<TestCaseOutcome> = Vec::new();
    let mut total_cases = 0usize;
    let mut total_passed = 0usize;
    let mut total_failed = 0usize;
    let mut total_tp = 0usize;
    let mut total_fp = 0usize;
    let mut total_fn = 0usize;
    let mut any_suite_failed = false;
    let mut any_status2 = false;

    for suite in &suites {
        let suite_dir = suite.path.parent().unwrap_or(cwd);
        let benchmark_mode = suite.spec.min_precision.is_some() || suite.spec.min_recall.is_some();
        let exact_index = if let Some(selector) = exact_case.as_deref() {
            match select_exact_case(&suite.spec, selector) {
                Ok(idx) => Some(idx),
                Err(reason) => {
                    let case_name = selector.trim();
                    let kind = if reason.starts_with("ambiguous") {
                        "contradictory"
                    } else {
                        "setup"
                    };
                    let failure = case_failure(
                        &suite.label,
                        case_name,
                        suite.spec.law.as_deref().unwrap_or_default(),
                        reason,
                        kind,
                        CaseFailureEvidence::new(
                            exact_case.as_deref(),
                            mute_mutant,
                            2,
                            Some("notRun"),
                            &[],
                        ),
                    );
                    failures.push(failure);
                    outcomes.push(TestCaseOutcome {
                        suite: suite.label.clone(),
                        case: case_name.to_string(),
                        law_id: suite.spec.law.clone().unwrap_or_default(),
                        status: 2,
                        kind: kind.to_string(),
                        outcome: "notRun".to_string(),
                        repro_args: repro_args(exact_case.as_deref(), mute_mutant, &suite.label),
                        actual: Vec::new(),
                    });
                    any_status2 = true;
                    suite_results.push(SuiteResult {
                        suite: suite.label.clone(),
                        cases_total: 0,
                        cases_passed: 0,
                        cases_failed: 1,
                        tp: 0,
                        fp: 0,
                        fn_count: 0,
                        precision: 1.0,
                        recall: 1.0,
                        min_precision: suite.spec.min_precision,
                        min_recall: suite.spec.min_recall,
                        passed: false,
                        exact_case: exact_case.clone(),
                        outcome: Some("notRun".to_string()),
                    });
                    total_cases += 0;
                    total_failed += 1;
                    any_suite_failed = true;
                    continue;
                }
            }
        } else {
            None
        };
        let mut s_cases = 0usize;
        let mut s_passed = 0usize;
        let mut s_failed = 0usize;
        let mut s_tp = 0usize;
        let mut s_fp = 0usize;
        let mut s_fn = 0usize;
        let mut s_hard_failures = 0usize;
        let mut s_metric_failures: Vec<TestCaseFailure> = Vec::new();

        for (idx, case) in suite.spec.cases.iter().enumerate() {
            if let Some(exact_idx) = exact_index {
                if idx != exact_idx {
                    continue;
                }
            }
            let case_name = case
                .name
                .clone()
                .unwrap_or_else(|| format!("case #{}", idx + 1));
            let law_id = match case.law.as_deref().or(suite.spec.law.as_deref()) {
                Some(id) => id.to_string(),
                None => {
                    s_cases += 1;
                    s_failed += 1;
                    s_hard_failures += 1;
                    let status = if exact_index.is_some() { 2 } else { 1 };
                    if status == 2 {
                        any_status2 = true;
                    }
                    let failure = case_failure(
                        &suite.label,
                        &case_name,
                        "",
                        "case must specify `law` (or set top-level `law` in the suite)".into(),
                        "setup",
                        CaseFailureEvidence::new(
                            exact_case.as_deref(),
                            mute_mutant,
                            status,
                            if exact_index.is_some() {
                                Some("notRun")
                            } else {
                                None
                            },
                            &[],
                        ),
                    );
                    failures.push(failure);
                    if exact_index.is_some() {
                        outcomes.push(TestCaseOutcome {
                            suite: suite.label.clone(),
                            case: case_name,
                            law_id: String::new(),
                            status,
                            kind: "setup".to_string(),
                            outcome: "notRun".to_string(),
                            repro_args: repro_args(
                                exact_case.as_deref(),
                                mute_mutant,
                                &suite.label,
                            ),
                            actual: Vec::new(),
                        });
                    }
                    continue;
                }
            };

            if !law_filter.is_empty() && !law_filter.contains(&law_id) {
                if exact_index.is_some() {
                    s_cases += 1;
                    s_failed += 1;
                    s_hard_failures += 1;
                    any_status2 = true;
                    let mut mismatch_args = vec![
                        "test".to_string(),
                        "-n".to_string(),
                        exact_case.clone().unwrap_or_else(|| case_name.clone()),
                    ];
                    for filter_law in &law_filter {
                        mismatch_args.push("-l".to_string());
                        mismatch_args.push(filter_law.clone());
                    }
                    if mute_mutant {
                        mismatch_args.push("-m".to_string());
                    }
                    mismatch_args.push(suite.label.clone());
                    let mut failure = case_failure(
                        &suite.label,
                        &case_name,
                        &law_id,
                        format!(
                            "exact case `{}` selects law `{law_id}`, which is excluded by -l law filter",
                            exact_case.as_deref().unwrap_or(&case_name)
                        ),
                        "setup",
                        CaseFailureEvidence::new(
                            exact_case.as_deref(),
                            mute_mutant,
                            2,
                            Some("notRun"),
                            &[],
                        ),
                    );
                    failure.repro_args = mismatch_args.clone();
                    failures.push(failure);
                    outcomes.push(TestCaseOutcome {
                        suite: suite.label.clone(),
                        case: case_name,
                        law_id: law_id.clone(),
                        status: 2,
                        kind: "setup".to_string(),
                        outcome: "notRun".to_string(),
                        repro_args: mismatch_args,
                        actual: Vec::new(),
                    });
                }
                continue;
            }

            s_cases += 1;
            let Some(program) = law_pool.get(&law_id) else {
                s_failed += 1;
                s_hard_failures += 1;
                let status = if exact_index.is_some() { 2 } else { 1 };
                if status == 2 {
                    any_status2 = true;
                }
                let failure = case_failure(
                    &suite.label,
                    &case_name,
                    &law_id,
                    "law not found in loaded .dl files".into(),
                    "setup",
                    CaseFailureEvidence::new(
                        exact_case.as_deref(),
                        mute_mutant,
                        status,
                        if exact_index.is_some() {
                            Some("notRun")
                        } else {
                            None
                        },
                        &[],
                    ),
                );
                failures.push(failure);
                if exact_index.is_some() {
                    outcomes.push(TestCaseOutcome {
                        suite: suite.label.clone(),
                        case: case_name,
                        law_id: law_id.clone(),
                        status,
                        kind: "setup".to_string(),
                        outcome: "notRun".to_string(),
                        repro_args: repro_args(exact_case.as_deref(), mute_mutant, &suite.label),
                        actual: Vec::new(),
                    });
                }
                continue;
            };

            tested_laws.insert(law_id.clone());

            let demand = demands
                .entry(law_id.clone())
                .or_insert_with(|| lawgiver::engine::program_demands(program));
            let case_ctx = match build_case_db(
                case,
                &law_id,
                suite.spec.file.as_deref(),
                program.lang.as_deref(),
                demand.as_slice(),
                suite_dir,
                &registry,
            ) {
                Ok(ctx) => ctx,
                Err(err) => {
                    s_failed += 1;
                    s_hard_failures += 1;
                    let status = if exact_index.is_some() { 2 } else { 1 };
                    if status == 2 {
                        any_status2 = true;
                    }
                    let failure = case_failure(
                        &suite.label,
                        &case_name,
                        &law_id,
                        err,
                        "extract",
                        CaseFailureEvidence::new(
                            exact_case.as_deref(),
                            mute_mutant,
                            status,
                            if exact_index.is_some() {
                                Some("notRun")
                            } else {
                                None
                            },
                            &[],
                        ),
                    );
                    failures.push(failure);
                    if exact_index.is_some() {
                        outcomes.push(TestCaseOutcome {
                            suite: suite.label.clone(),
                            case: case_name,
                            law_id: law_id.clone(),
                            status,
                            kind: "extract".to_string(),
                            outcome: "notRun".to_string(),
                            repro_args: repro_args(
                                exact_case.as_deref(),
                                mute_mutant,
                                &suite.label,
                            ),
                            actual: Vec::new(),
                        });
                    }
                    continue;
                }
            };

            let mut eval_cache = match case_ctx.temp_root() {
                Some(root) => EvalCache::with_ancestor_root(root.to_path_buf()),
                None => EvalCache::new(),
            };
            let violations = match evaluate_law_with_cache(program, &case_ctx.db, &mut eval_cache) {
                Ok(v) => v,
                Err(err) => {
                    s_failed += 1;
                    s_hard_failures += 1;
                    let status = if exact_index.is_some() { 2 } else { 1 };
                    if status == 2 {
                        any_status2 = true;
                    }
                    let failure = case_failure(
                        &suite.label,
                        &case_name,
                        &law_id,
                        format!("evaluation error: {err}"),
                        "eval",
                        CaseFailureEvidence::new(
                            exact_case.as_deref(),
                            mute_mutant,
                            status,
                            if exact_index.is_some() {
                                Some("notRun")
                            } else {
                                None
                            },
                            &[],
                        ),
                    );
                    failures.push(failure);
                    if exact_index.is_some() {
                        outcomes.push(TestCaseOutcome {
                            suite: suite.label.clone(),
                            case: case_name,
                            law_id: law_id.clone(),
                            status,
                            kind: "eval".to_string(),
                            outcome: "notRun".to_string(),
                            repro_args: repro_args(
                                exact_case.as_deref(),
                                mute_mutant,
                                &suite.label,
                            ),
                            actual: Vec::new(),
                        });
                    }
                    continue;
                }
            };

            match score_case(case, program, &violations) {
                Ok((original_metrics, original_fail_reason)) => {
                    if original_metrics.metric_ok && original_metrics.extra_ok {
                        if exact_index.is_some() && mute_mutant {
                            let Some(mutant) = mute_violation_clauses(program) else {
                                s_failed += 1;
                                s_hard_failures += 1;
                                any_status2 = true;
                                let failure = case_failure(
                                    &suite.label,
                                    &case_name,
                                    &law_id,
                                    "mute mutant cannot be applied: no violation head found".into(),
                                    "contradictory",
                                    CaseFailureEvidence::new(
                                        exact_case.as_deref(),
                                        true,
                                        2,
                                        Some("notRun"),
                                        &[],
                                    ),
                                );
                                failures.push(failure);
                                outcomes.push(TestCaseOutcome {
                                    suite: suite.label.clone(),
                                    case: case_name,
                                    law_id: law_id.clone(),
                                    status: 2,
                                    kind: "contradictory".to_string(),
                                    outcome: "notRun".to_string(),
                                    repro_args: repro_args(
                                        exact_case.as_deref(),
                                        true,
                                        &suite.label,
                                    ),
                                    actual: actual_sites(&violations),
                                });
                                continue;
                            };

                            let mut mutant_cache = match case_ctx.temp_root() {
                                Some(root) => EvalCache::with_ancestor_root(root.to_path_buf()),
                                None => EvalCache::new(),
                            };
                            let mutant_violations = match evaluate_law_with_cache(
                                &mutant,
                                &case_ctx.db,
                                &mut mutant_cache,
                            ) {
                                Ok(v) => v,
                                Err(err) => {
                                    s_failed += 1;
                                    s_hard_failures += 1;
                                    any_status2 = true;
                                    let failure = case_failure(
                                        &suite.label,
                                        &case_name,
                                        &law_id,
                                        format!("mute mutant evaluation error: {err}"),
                                        "eval",
                                        CaseFailureEvidence::new(
                                            exact_case.as_deref(),
                                            true,
                                            2,
                                            Some("notRun"),
                                            &[],
                                        ),
                                    );
                                    failures.push(failure);
                                    outcomes.push(TestCaseOutcome {
                                        suite: suite.label.clone(),
                                        case: case_name,
                                        law_id: law_id.clone(),
                                        status: 2,
                                        kind: "eval".to_string(),
                                        outcome: "notRun".to_string(),
                                        repro_args: repro_args(
                                            exact_case.as_deref(),
                                            true,
                                            &suite.label,
                                        ),
                                        actual: Vec::new(),
                                    });
                                    continue;
                                }
                            };

                            match score_case(case, &mutant, &mutant_violations) {
                                Ok((mutant_metrics, _))
                                    if mutant_metrics.metric_ok && mutant_metrics.extra_ok =>
                                {
                                    s_tp += mutant_metrics.tp;
                                    s_fp += mutant_metrics.fp;
                                    s_fn += mutant_metrics.fn_count;
                                    s_passed += 1;
                                    outcomes.push(TestCaseOutcome {
                                        suite: suite.label.clone(),
                                        case: case_name,
                                        law_id,
                                        status: 0,
                                        kind: "assertion".to_string(),
                                        outcome: "survived".to_string(),
                                        repro_args: repro_args(
                                            exact_case.as_deref(),
                                            true,
                                            &suite.label,
                                        ),
                                        actual: actual_sites(&mutant_violations),
                                    });
                                }
                                Ok((mutant_metrics, mutant_fail_reason)) => {
                                    s_tp += mutant_metrics.tp;
                                    s_fp += mutant_metrics.fp;
                                    s_fn += mutant_metrics.fn_count;
                                    s_failed += 1;
                                    s_hard_failures += 1;
                                    let reason = mutant_fail_reason
                                        .unwrap_or_else(|| "mute mutant escaped".into());
                                    let failure = case_failure(
                                        &suite.label,
                                        &case_name,
                                        &law_id,
                                        reason,
                                        "assertion",
                                        CaseFailureEvidence::new(
                                            exact_case.as_deref(),
                                            true,
                                            1,
                                            Some("killed"),
                                            &mutant_violations,
                                        ),
                                    );
                                    failures.push(failure);
                                    outcomes.push(TestCaseOutcome {
                                        suite: suite.label.clone(),
                                        case: case_name,
                                        law_id,
                                        status: 1,
                                        kind: "assertion".to_string(),
                                        outcome: "killed".to_string(),
                                        repro_args: repro_args(
                                            exact_case.as_deref(),
                                            true,
                                            &suite.label,
                                        ),
                                        actual: actual_sites(&mutant_violations),
                                    });
                                }
                                Err(err) => {
                                    s_failed += 1;
                                    s_hard_failures += 1;
                                    any_status2 = true;
                                    let failure = case_failure(
                                        &suite.label,
                                        &case_name,
                                        &law_id,
                                        format!("mute mutant contradictory: {err}"),
                                        "contradictory",
                                        CaseFailureEvidence::new(
                                            exact_case.as_deref(),
                                            true,
                                            2,
                                            Some("notRun"),
                                            &mutant_violations,
                                        ),
                                    );
                                    failures.push(failure);
                                    outcomes.push(TestCaseOutcome {
                                        suite: suite.label.clone(),
                                        case: case_name,
                                        law_id,
                                        status: 2,
                                        kind: "contradictory".to_string(),
                                        outcome: "notRun".to_string(),
                                        repro_args: repro_args(
                                            exact_case.as_deref(),
                                            true,
                                            &suite.label,
                                        ),
                                        actual: actual_sites(&mutant_violations),
                                    });
                                }
                            }
                        } else {
                            s_tp += original_metrics.tp;
                            s_fp += original_metrics.fp;
                            s_fn += original_metrics.fn_count;
                            s_passed += 1;
                            if exact_index.is_some() {
                                outcomes.push(TestCaseOutcome {
                                    suite: suite.label.clone(),
                                    case: case_name,
                                    law_id: law_id.clone(),
                                    status: 0,
                                    kind: "assertion".to_string(),
                                    outcome: "passed".to_string(),
                                    repro_args: repro_args(
                                        exact_case.as_deref(),
                                        mute_mutant,
                                        &suite.label,
                                    ),
                                    actual: actual_sites(&violations),
                                });
                            }
                        }
                    } else {
                        s_tp += original_metrics.tp;
                        s_fp += original_metrics.fp;
                        s_fn += original_metrics.fn_count;
                        s_failed += 1;
                        let reason = original_fail_reason
                            .unwrap_or_else(|| "case expectation not met".into());
                        let status = if exact_index.is_some() && mute_mutant {
                            2
                        } else {
                            1
                        };
                        if status == 2 {
                            any_status2 = true;
                        }
                        let failure = case_failure(
                            &suite.label,
                            &case_name,
                            &law_id,
                            reason,
                            if exact_index.is_some() && mute_mutant {
                                "contradictory"
                            } else {
                                "assertion"
                            },
                            CaseFailureEvidence::new(
                                exact_case.as_deref(),
                                mute_mutant,
                                status,
                                if exact_index.is_some() && mute_mutant {
                                    Some("notRun")
                                } else {
                                    None
                                },
                                &violations,
                            ),
                        );
                        if !benchmark_mode || !original_metrics.extra_ok {
                            s_hard_failures += 1;
                            failures.push(failure);
                        } else {
                            s_metric_failures.push(failure);
                        }
                        if exact_index.is_some() {
                            outcomes.push(TestCaseOutcome {
                                suite: suite.label.clone(),
                                case: case_name,
                                law_id,
                                status,
                                kind: if mute_mutant {
                                    "contradictory".to_string()
                                } else {
                                    "assertion".to_string()
                                },
                                outcome: if mute_mutant {
                                    "notRun".to_string()
                                } else {
                                    "failed".to_string()
                                },
                                repro_args: repro_args(
                                    exact_case.as_deref(),
                                    mute_mutant,
                                    &suite.label,
                                ),
                                actual: actual_sites(&violations),
                            });
                        }
                    }
                }
                Err(err) => {
                    s_failed += 1;
                    s_hard_failures += 1;
                    let status = if exact_index.is_some() { 2 } else { 1 };
                    if status == 2 {
                        any_status2 = true;
                    }
                    let failure = case_failure(
                        &suite.label,
                        &case_name,
                        &law_id,
                        err,
                        if exact_index.is_some() {
                            "contradictory"
                        } else {
                            "assertion"
                        },
                        CaseFailureEvidence::new(
                            exact_case.as_deref(),
                            mute_mutant,
                            status,
                            if exact_index.is_some() {
                                Some("notRun")
                            } else {
                                None
                            },
                            &violations,
                        ),
                    );
                    failures.push(failure);
                    if exact_index.is_some() {
                        outcomes.push(TestCaseOutcome {
                            suite: suite.label.clone(),
                            case: case_name,
                            law_id,
                            status,
                            kind: "contradictory".to_string(),
                            outcome: "notRun".to_string(),
                            repro_args: repro_args(
                                exact_case.as_deref(),
                                mute_mutant,
                                &suite.label,
                            ),
                            actual: actual_sites(&violations),
                        });
                    }
                }
            }
        }

        if s_cases == 0 && !law_filter.is_empty() {
            continue;
        }

        let precision = compute_ratio(s_tp, s_fp);
        let recall = compute_ratio(s_tp, s_fn);
        let mut suite_passed = s_hard_failures == 0;

        if let Some(min_p) = suite.spec.min_precision {
            if precision < min_p {
                suite_passed = false;
                failures.push(case_failure(
                    &suite.label,
                    "<suite precision>",
                    &suite.spec.law.clone().unwrap_or_default(),
                    format!(
                        "suite precision {:.4} (tp={s_tp}, fp={s_fp}) below min_precision {:.4}",
                        precision, min_p
                    ),
                    "assertion",
                    CaseFailureEvidence::new(exact_case.as_deref(), mute_mutant, 1, None, &[]),
                ));
            }
        }
        if let Some(min_r) = suite.spec.min_recall {
            if recall < min_r {
                suite_passed = false;
                failures.push(case_failure(
                    &suite.label,
                    "<suite recall>",
                    &suite.spec.law.clone().unwrap_or_default(),
                    format!(
                        "suite recall {:.4} (tp={s_tp}, fn={s_fn}) below min_recall {:.4}",
                        recall, min_r
                    ),
                    "assertion",
                    CaseFailureEvidence::new(exact_case.as_deref(), mute_mutant, 1, None, &[]),
                ));
            }
        }
        if !suite_passed {
            failures.extend(s_metric_failures);
        }

        if !suite_passed {
            any_suite_failed = true;
        }

        total_cases += s_cases;
        total_passed += s_passed;
        total_failed += s_failed;
        total_tp += s_tp;
        total_fp += s_fp;
        total_fn += s_fn;

        suite_results.push(SuiteResult {
            suite: suite.label.clone(),
            cases_total: s_cases,
            cases_passed: s_passed,
            cases_failed: s_failed,
            tp: s_tp,
            fp: s_fp,
            fn_count: s_fn,
            precision: round4(precision),
            recall: round4(recall),
            min_precision: suite.spec.min_precision,
            min_recall: suite.spec.min_recall,
            passed: suite_passed,
            exact_case: exact_case.clone(),
            outcome: outcomes
                .iter()
                .rev()
                .find(|outcome| outcome.suite == suite.label)
                .map(|outcome| outcome.outcome.clone()),
        });
    }

    perf.record_phase(
        "run_tests",
        eval_start.elapsed(),
        Some(format!(
            "{total_passed}/{total_cases} cases passed across {} suites",
            suite_results.len()
        )),
    );

    let untested_laws: Vec<String> = visible_laws.difference(&tested_laws).cloned().collect();
    let laws_tested = visible_laws.len().saturating_sub(untested_laws.len());
    let exit_code = if any_status2 {
        2
    } else if any_suite_failed {
        1
    } else {
        0
    };

    let output = TestOutput {
        summary: TestSummary {
            suites_run: suite_results.len(),
            laws_total: visible_laws.len(),
            laws_tested,
            laws_untested: untested_laws.len(),
            cases_total: total_cases,
            cases_passed: total_passed,
            cases_failed: total_failed,
            tp: total_tp,
            fp: total_fp,
            fn_count: total_fn,
            precision: round4(compute_ratio(total_tp, total_fp)),
            recall: round4(compute_ratio(total_tp, total_fn)),
        },
        untested_laws,
        failures,
        suites: suite_results,
        outcomes,
    };

    write_ok("test", output, started, perf.finish(), exit_code, stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::test_repro::{expand_repeat, resolve_case_file, RepeatSpec, TestCaseSpec};
    use lawgiver_datalog::eval::RawViolation;
    use lawgiver_datalog::parser::parse_laws;

    fn dummy_law() -> LawProgram {
        parse_laws(
            r#"
@law demo-law
@severity error
@message "bad call"
@fix "avoid bad()"
@context "use safe() instead"
violation(F, L, C, N) :- call(F, L, C, N), N = "bad".
"#,
        )
        .unwrap()
        .pop()
        .unwrap()
    }

    #[test]
    fn expand_repeat_builds_and_caps_size() {
        let ok = expand_repeat(&RepeatSpec {
            prefix: "fn f() {\n".into(),
            text: "let x = 1;\n".into(),
            count: 3,
            suffix: "}\n".into(),
        })
        .unwrap();
        assert_eq!(ok, "fn f() {\nlet x = 1;\nlet x = 1;\nlet x = 1;\n}\n");

        let err = expand_repeat(&RepeatSpec {
            prefix: String::new(),
            text: "x".repeat(1024),
            count: 2048,
            suffix: String::new(),
        })
        .unwrap_err();
        assert!(err.contains("max"));
    }

    #[test]
    fn score_case_distinguishes_sites_on_the_same_line() {
        let case: TestCaseSpec = toml::from_str(
            r#"
expect_lines = [1]
expect_count = 2
expect_sites = [
    { file = "b.rs", line = 1, column = 4, symbol = "run" },
    { file = "a.rs", line = 1, column = 4, symbol = "run" },
]
"#,
        )
        .unwrap();
        let site = |file: &str, column, symbol: &str| RawViolation {
            file: file.into(),
            line: 1,
            column,
            symbol: symbol.into(),
            custom_message: None,
        };
        let law = dummy_law();
        for wrong in [
            site("c.rs", 4, "run"),
            site("b.rs", 8, "run"),
            site("b.rs", 4, "other"),
            site("a.rs", 4, "run"),
        ] {
            let (m, reason) = score_case(&case, &law, &[site("a.rs", 4, "run"), wrong]).unwrap();
            assert_eq!((m.tp, m.fp, m.fn_count), (1, 1, 1));
            assert!(!m.metric_ok);
            assert!(reason.unwrap().contains("b.rs"));
        }
        let actual = [site("a.rs", 4, "run"), site("b.rs", 4, "run")];
        let (m, reason) = score_case(&case, &law, &actual).unwrap();
        assert_eq!((m.tp, m.fp, m.fn_count), (2, 0, 0));
        assert!(m.metric_ok && reason.is_none());
    }

    #[test]
    fn score_case_keeps_supplemental_failures_out_of_site_metrics() {
        let mut case: TestCaseSpec = toml::from_str(
            r#"
expect_sites = [{ file = "a.rs", line = 1, column = 4, symbol = "run" }]
expect_decision = "allow"
"#,
        )
        .unwrap();
        let actual = [RawViolation {
            file: "a.rs".into(),
            line: 1,
            column: 4,
            symbol: "run".into(),
            custom_message: None,
        }];
        for count in [None, Some(1)] {
            case.expect_count = count;
            let (m, reason) = score_case(&case, &dummy_law(), &actual).unwrap();
            assert!(!m.extra_ok && m.metric_ok);
            assert!(reason.unwrap().contains("expected decision"));
            assert_eq!((m.tp, m.fp, m.fn_count), (1, 0, 0));
        }
    }

    #[test]
    fn score_case_computes_exact_line_tp_fp_fn() {
        let law = dummy_law();
        let case = TestCaseSpec {
            name: Some("line-check".into()),
            law: Some("demo-law".into()),
            file: None,
            code: None,
            repeat: None,
            fixture: None,
            files: BTreeMap::new(),
            base_files: BTreeMap::new(),
            fixtures: BTreeMap::new(),
            hook: None,
            markers: Vec::new(),
            params: BTreeMap::new(),
            changed_files: Vec::new(),
            changed_lines: BTreeMap::new(),
            expect: None,
            expect_lines: Some(vec![2, 5, 9]),
            expect_sites: None,
            expect_count: None,
            expect_contains: Some("bad".into()),
            expect_decision: None,
            expect_context_contains: Some("safe()".into()),
        };
        let violations = vec![
            RawViolation {
                file: "a.rs".into(),
                line: 2,
                column: 1,
                symbol: "bad".into(),
                custom_message: None,
            },
            RawViolation {
                file: "a.rs".into(),
                line: 5,
                column: 1,
                symbol: "bad".into(),
                custom_message: None,
            },
            RawViolation {
                file: "a.rs".into(),
                line: 7,
                column: 1,
                symbol: "bad".into(),
                custom_message: None,
            },
        ];

        let (metrics, reason) = score_case(&case, &law, &violations).unwrap();
        assert_eq!(metrics.tp, 2);
        assert_eq!(metrics.fp, 1);
        assert_eq!(metrics.fn_count, 1);
        assert!(!metrics.metric_ok);
        assert!(metrics.extra_ok);
        assert!(reason.unwrap().contains("expected lines"));
    }

    #[test]
    fn rejects_unknown_toml_fields() {
        let raw = r#"
[[case]]
law = "x"
expected_lines = [1]
"#;
        assert!(toml::from_str::<TestSuiteFile>(raw).is_err());
    }

    #[test]
    fn resolve_case_file_prefers_case_then_suite_then_lang_default() {
        let registry = lawgiver_extract::ExtractorRegistry::with_builtins();
        assert_eq!(
            resolve_case_file(Some("a.rs"), Some("b.rs"), Some("ts"), &registry, "code").unwrap(),
            "a.rs"
        );
        assert_eq!(
            resolve_case_file(None, Some("docs/guide.md"), Some("text"), &registry, "code")
                .unwrap(),
            "docs/guide.md"
        );
        assert_eq!(
            resolve_case_file(None, None, Some("rust"), &registry, "code").unwrap(),
            "src/case.rs"
        );
        assert_eq!(
            resolve_case_file(None, None, Some("text"), &registry, "code").unwrap(),
            "docs/case.md"
        );
        assert_eq!(
            resolve_case_file(None, None, Some("json"), &registry, "code").unwrap(),
            "data/case.json"
        );
        let err = resolve_case_file(None, None, None, &registry, "code").unwrap_err();
        assert!(err.contains("@lang any"));
    }
}
