use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use lawgiver_core::facts::{
    FactDatabase, RawFact, RawValue, RelationDomain, REL_GIT_CHANGED_FILE, REL_GIT_CHANGED_LINE,
};
use lawgiver_core::finding::Severity;
use lawgiver_core::schema::{
    legacy_default_schema_version, validate_schema_version, TEST_SUITE_SCHEMA_VERSION,
};
use lawgiver_datalog::ast::LawProgram;
use lawgiver_datalog::eval::{evaluate_law, RawViolation};
use lawgiver_datalog::parser::parse_laws;
use lawgiver_extract::hook::extract_hook_payload_with_base;
use lawgiver_extract::{parse_and_normalize_changed_file_entry, ExtractorRegistry};
use lawgiver_laws::loader::{load_workspace_laws, LoadOptions};
use serde::{Deserialize, Serialize};

use crate::args::{GlobalOpts, TestOpts};
use crate::commands::{build_registry, write_err, write_ok};
use crate::perf::PerfCollector;
use crate::RunOutcome;

/// Maximum expanded byte size for a single `repeat` test input.
/// Measured against threshold laws (a 1,501-line threshold input is ~15 KiB);
/// 1 MiB gives >65x headroom while bounding memory against malformed counts.
const MAX_TEST_CONTENT_BYTES: usize = 1_048_576;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TestSuiteFile {
    #[serde(default = "legacy_default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    laws: Vec<String>,
    law: Option<String>,
    file: Option<String>,
    min_precision: Option<f64>,
    min_recall: Option<f64>,
    #[serde(default, rename = "case")]
    cases: Vec<TestCaseSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RepeatSpec {
    #[serde(default)]
    prefix: String,
    text: String,
    count: usize,
    #[serde(default)]
    suffix: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TestCaseSpec {
    name: Option<String>,
    law: Option<String>,
    file: Option<String>,
    code: Option<String>,
    repeat: Option<RepeatSpec>,
    fixture: Option<String>,
    #[serde(default)]
    files: BTreeMap<String, String>,
    #[serde(default)]
    fixtures: BTreeMap<String, String>,
    hook: Option<String>,
    #[serde(default)]
    markers: Vec<String>,
    #[serde(default)]
    changed_files: Vec<String>,
    #[serde(default)]
    changed_lines: BTreeMap<String, Vec<i64>>,
    expect: Option<String>,
    expect_lines: Option<Vec<usize>>,
    expect_count: Option<usize>,
    expect_contains: Option<String>,
    expect_decision: Option<String>,
    expect_context_contains: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TestCaseFailure {
    suite: String,
    case: String,
    law_id: String,
    reason: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SuiteResult {
    suite: String,
    cases_total: usize,
    cases_passed: usize,
    cases_failed: usize,
    tp: usize,
    fp: usize,
    fn_count: usize,
    precision: f64,
    recall: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    min_precision: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    min_recall: Option<f64>,
    passed: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TestSummary {
    suites_run: usize,
    laws_total: usize,
    laws_tested: usize,
    laws_untested: usize,
    cases_total: usize,
    cases_passed: usize,
    cases_failed: usize,
    tp: usize,
    fp: usize,
    fn_count: usize,
    precision: f64,
    recall: f64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TestOutput {
    summary: TestSummary,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    untested_laws: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    failures: Vec<TestCaseFailure>,
    suites: Vec<SuiteResult>,
}

struct LoadedSuite {
    path: PathBuf,
    label: String,
    spec: TestSuiteFile,
}

struct CaseContext {
    db: FactDatabase,
    _temp_dir: Option<TempTestDir>,
}

#[derive(Debug, Clone, Copy, Default)]
struct CaseMetrics {
    tp: usize,
    fp: usize,
    fn_count: usize,
    metric_ok: bool,
    extra_ok: bool,
}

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
    let mut registry = ExtractorRegistry::with_builtins();

    if opts.paths.is_empty() {
        let load_opts = LoadOptions {
            repo_root: cwd.to_path_buf(),
            config_path: opts.config.as_deref().map(|p| resolve_path(cwd, p)),
            user_dir: None,
            include_user_laws: !opts.no_user_laws,
            filter_laws: opts.laws.clone(),
        };
        let workspace = match load_workspace_laws(&load_opts) {
            Ok(w) => w,
            Err(err) => {
                return write_err(
                    "test",
                    "law_load_error",
                    err.to_string(),
                    Some("Check lawgiver.toml and .dl law syntax.".into()),
                    started,
                    perf.finish(),
                    stdout,
                );
            }
        };
        registry = match build_registry(
            cwd,
            &workspace.user_dir,
            &workspace.config,
            &workspace.untrusted_repo_extractors,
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
                );
            }
        };
        for loaded in workspace.law_set.laws {
            law_pool.insert(loaded.program.id.clone(), loaded.program);
        }

        // Discover workspace and user *.test.toml suites.
        let mut search_dirs = vec![
            cwd.join(".lawgiver").join("tests"),
            cwd.join(".lawgiver").join("laws"),
        ];
        if !opts.no_user_laws {
            search_dirs.push(workspace.user_dir.join("tests"));
            search_dirs.push(workspace.user_dir.join("laws"));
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
            if let Err(err) = load_dl_into_pool(dl, cwd, &mut law_pool) {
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
            if let Err(err) = load_dl_into_pool(dl, cwd, &mut law_pool) {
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
        let load_opts = LoadOptions {
            repo_root: cwd.to_path_buf(),
            config_path: opts.config.as_deref().map(|p| resolve_path(cwd, p)),
            user_dir: None,
            include_user_laws: !opts.no_user_laws,
            filter_laws: opts.laws.clone(),
        };
        if let Ok(workspace) = load_workspace_laws(&load_opts) {
            if let Ok((reg, _)) = build_registry(
                cwd,
                &workspace.user_dir,
                &workspace.config,
                &workspace.untrusted_repo_extractors,
                opts.allow_repo_extractors,
            ) {
                registry = reg;
            }
            for loaded in workspace.law_set.laws {
                law_pool.insert(loaded.program.id.clone(), loaded.program);
            }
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
    let mut failures: Vec<TestCaseFailure> = Vec::new();
    let mut suite_results: Vec<SuiteResult> = Vec::with_capacity(suites.len());
    let mut total_cases = 0usize;
    let mut total_passed = 0usize;
    let mut total_failed = 0usize;
    let mut total_tp = 0usize;
    let mut total_fp = 0usize;
    let mut total_fn = 0usize;
    let mut any_suite_failed = false;

    for suite in &suites {
        let suite_dir = suite.path.parent().unwrap_or(cwd);
        let benchmark_mode =
            suite.spec.min_precision.is_some() || suite.spec.min_recall.is_some();
        let mut s_cases = 0usize;
        let mut s_passed = 0usize;
        let mut s_failed = 0usize;
        let mut s_tp = 0usize;
        let mut s_fp = 0usize;
        let mut s_fn = 0usize;
        let mut s_hard_failures = 0usize;
        let mut s_metric_failures: Vec<TestCaseFailure> = Vec::new();

        for (idx, case) in suite.spec.cases.iter().enumerate() {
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
                    failures.push(TestCaseFailure {
                        suite: suite.label.clone(),
                        case: case_name,
                        law_id: String::new(),
                        reason: "case must specify `law` (or set top-level `law` in the suite)"
                            .into(),
                    });
                    continue;
                }
            };

            if !law_filter.is_empty() && !law_filter.contains(&law_id) {
                continue;
            }

            s_cases += 1;
            let Some(program) = law_pool.get(&law_id) else {
                s_failed += 1;
                s_hard_failures += 1;
                failures.push(TestCaseFailure {
                    suite: suite.label.clone(),
                    case: case_name,
                    law_id,
                    reason: "law not found in loaded .dl files".into(),
                });
                continue;
            };

            tested_laws.insert(law_id.clone());

            let case_ctx = match build_case_db(
                case,
                suite.spec.file.as_deref(),
                program.lang.as_deref(),
                suite_dir,
                &registry,
            ) {
                Ok(ctx) => ctx,
                Err(err) => {
                    s_failed += 1;
                    s_hard_failures += 1;
                    failures.push(TestCaseFailure {
                        suite: suite.label.clone(),
                        case: case_name,
                        law_id,
                        reason: err,
                    });
                    continue;
                }
            };

            let violations = match evaluate_law(program, &case_ctx.db) {
                Ok(v) => v,
                Err(err) => {
                    s_failed += 1;
                    s_hard_failures += 1;
                    failures.push(TestCaseFailure {
                        suite: suite.label.clone(),
                        case: case_name,
                        law_id,
                        reason: format!("evaluation error: {err}"),
                    });
                    continue;
                }
            };

            match score_case(case, program, &violations) {
                Ok((metrics, fail_reason)) => {
                    s_tp += metrics.tp;
                    s_fp += metrics.fp;
                    s_fn += metrics.fn_count;
                    if metrics.metric_ok && metrics.extra_ok {
                        s_passed += 1;
                    } else {
                        s_failed += 1;
                        let failure = TestCaseFailure {
                            suite: suite.label.clone(),
                            case: case_name,
                            law_id,
                            reason: fail_reason
                                .unwrap_or_else(|| "case expectation not met".into()),
                        };
                        if !benchmark_mode || !metrics.extra_ok {
                            s_hard_failures += 1;
                            failures.push(failure);
                        } else {
                            s_metric_failures.push(failure);
                        }
                    }
                }
                Err(err) => {
                    s_failed += 1;
                    s_hard_failures += 1;
                    failures.push(TestCaseFailure {
                        suite: suite.label.clone(),
                        case: case_name,
                        law_id,
                        reason: err,
                    });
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
                failures.push(TestCaseFailure {
                    suite: suite.label.clone(),
                    case: "<suite precision>".into(),
                    law_id: suite.spec.law.clone().unwrap_or_default(),
                    reason: format!(
                        "suite precision {:.4} (tp={s_tp}, fp={s_fp}) below min_precision {:.4}",
                        precision, min_p
                    ),
                });
            }
        }
        if let Some(min_r) = suite.spec.min_recall {
            if recall < min_r {
                suite_passed = false;
                failures.push(TestCaseFailure {
                    suite: suite.label.clone(),
                    case: "<suite recall>".into(),
                    law_id: suite.spec.law.clone().unwrap_or_default(),
                    reason: format!(
                        "suite recall {:.4} (tp={s_tp}, fn={s_fn}) below min_recall {:.4}",
                        recall, min_r
                    ),
                });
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

    let untested_laws: Vec<String> = visible_laws
        .difference(&tested_laws)
        .cloned()
        .collect();
    let laws_tested = visible_laws.len().saturating_sub(untested_laws.len());
    let exit_code = if any_suite_failed { 1 } else { 0 };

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
    };

    write_ok("test", output, started, perf.finish(), exit_code, stdout)
}

fn validate_suite_spec(spec: &TestSuiteFile) -> Result<(), String> {
    validate_schema_version("test suite", spec.schema_version, TEST_SUITE_SCHEMA_VERSION)?;
    if let Some(p) = spec.min_precision {
        if !(0.0..=1.0).contains(&p) || p.is_nan() {
            return Err(format!("min_precision `{p}` must be within 0.0..=1.0"));
        }
    }
    if let Some(r) = spec.min_recall {
        if !(0.0..=1.0).contains(&r) || r.is_nan() {
            return Err(format!("min_recall `{r}` must be within 0.0..=1.0"));
        }
    }
    Ok(())
}

fn resolve_case_file(
    case_file: Option<&str>,
    suite_file: Option<&str>,
    program_lang: Option<&str>,
    registry: &ExtractorRegistry,
    input_field: &str,
) -> Result<String, String> {
    if let Some(path) = case_file.or(suite_file) {
        return Ok(path.to_string());
    }
    if let Some(lang) = program_lang {
        if let Some(info) = registry.list().into_iter().find(|e| e.language == lang) {
            if let Some(ext) = info.extensions.first() {
                let ext = ext.trim_start_matches('.');
                let dir = match info.domain {
                    RelationDomain::Text => "docs",
                    RelationDomain::Data => "data",
                    _ => "src",
                };
                return Ok(format!("{dir}/case.{ext}"));
            }
        }
    }
    Err(format!(
        "case with `{input_field}` must specify `file` (or set top-level `file` on the suite) when the law uses `@lang any` or omits `@lang`"
    ))
}

fn build_case_db(
    case: &TestCaseSpec,
    suite_file: Option<&str>,
    program_lang: Option<&str>,
    suite_dir: &Path,
    registry: &ExtractorRegistry,
) -> Result<CaseContext, String> {
    let has_code_inputs = case.code.is_some()
        || case.repeat.is_some()
        || case.fixture.is_some()
        || !case.files.is_empty()
        || !case.fixtures.is_empty();

    if let Some(payload) = &case.hook {
        if has_code_inputs {
            return Err("case cannot combine `hook` with code/fixture inputs".into());
        }
        if case.markers.is_empty() {
            let db = extract_hook_payload_with_base(payload, None, None)
                .map_err(|e| format!("hook extraction error: {e}"))?;
            return Ok(CaseContext {
                db,
                _temp_dir: None,
            });
        }
        let marker_files: Vec<(String, String)> = case
            .markers
            .iter()
            .map(|p| (p.clone(), String::new()))
            .collect();
        let tmp = TempTestDir::create_with_files(&marker_files)?;
        let db = extract_hook_payload_with_base(payload, None, Some(tmp.path()))
            .map_err(|e| format!("hook extraction error: {e}"))?;
        return Ok(CaseContext {
            db,
            _temp_dir: Some(tmp),
        });
    }

    if !case.markers.is_empty() {
        return Err("`markers` is only supported on `hook` test cases".into());
    }

    let mut virtual_files: Vec<(String, String)> = Vec::new();

    if let Some(code) = &case.code {
        let path = resolve_case_file(
            case.file.as_deref(),
            suite_file,
            program_lang,
            registry,
            "code",
        )?;
        virtual_files.push((path, code.clone()));
    }

    if let Some(rep) = &case.repeat {
        if case.code.is_some() {
            return Err("case cannot set both `code` and `repeat`".into());
        }
        let path = resolve_case_file(
            case.file.as_deref(),
            suite_file,
            program_lang,
            registry,
            "repeat",
        )?;
        let expanded = expand_repeat(rep)?;
        virtual_files.push((path, expanded));
    }

    if let Some(rel_fixture) = &case.fixture {
        let content = read_fixture(suite_dir, rel_fixture)?;
        let virtual_path = case
            .file
            .clone()
            .unwrap_or_else(|| rel_fixture.replace('\\', "/"));
        virtual_files.push((virtual_path, content));
    }

    for (vpath, content) in &case.files {
        virtual_files.push((vpath.clone(), content.clone()));
    }

    for (vpath, rel_fixture) in &case.fixtures {
        let content = read_fixture(suite_dir, rel_fixture)?;
        virtual_files.push((vpath.clone(), content));
    }

    if virtual_files.is_empty() {
        return Err(
            "case must provide an input (`code`, `repeat`, `fixture`, `files`, `fixtures`, or `hook`)"
                .into(),
        );
    }

    let pairs: Vec<(&str, &str)> = virtual_files
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_str()))
        .collect();
    let mut db = registry
        .extract_memory_files(&pairs)
        .map_err(|e| format!("extraction error: {e}"))?;
    for entry in &case.changed_files {
        if let Some((status, clean)) = parse_and_normalize_changed_file_entry(entry) {
            db.insert_raw(&RawFact::new(
                REL_GIT_CHANGED_FILE,
                vec![RawValue::str(clean), RawValue::str(status)],
            ));
        }
    }
    for (file, lines) in &case.changed_lines {
        let clean = file
            .trim()
            .replace('\\', "/")
            .trim_start_matches("./")
            .to_owned();
        if clean.is_empty() {
            continue;
        }
        for &line in lines {
            db.insert_raw(&RawFact::new(
                REL_GIT_CHANGED_LINE,
                vec![RawValue::str(&clean), RawValue::int(line)],
            ));
        }
    }
    Ok(CaseContext {
        db,
        _temp_dir: None,
    })
}

fn expand_repeat(rep: &RepeatSpec) -> Result<String, String> {
    let repeated = rep
        .text
        .len()
        .checked_mul(rep.count)
        .and_then(|n| n.checked_add(rep.prefix.len()))
        .and_then(|n| n.checked_add(rep.suffix.len()))
        .ok_or_else(|| "repeat input size overflows usize".to_string())?;
    if repeated > MAX_TEST_CONTENT_BYTES {
        return Err(format!(
            "repeat input expands to {repeated} bytes (max {MAX_TEST_CONTENT_BYTES})"
        ));
    }
    let mut out = String::with_capacity(repeated);
    out.push_str(&rep.prefix);
    for _ in 0..rep.count {
        out.push_str(&rep.text);
    }
    out.push_str(&rep.suffix);
    Ok(out)
}

fn read_fixture(suite_dir: &Path, rel: &str) -> Result<String, String> {
    let full = suite_dir.join(rel);
    fs::read_to_string(&full).map_err(|e| format!("failed to read fixture `{rel}`: {e}"))
}

fn score_case(
    case: &TestCaseSpec,
    program: &LawProgram,
    violations: &[RawViolation],
) -> Result<(CaseMetrics, Option<String>), String> {
    if case.expect.is_none()
        && case.expect_lines.is_none()
        && case.expect_count.is_none()
        && case.expect_decision.is_none()
    {
        return Err(
            "case must declare at least one expectation (`expect`, `expect_lines`, `expect_count`, or `expect_decision`)"
                .into(),
        );
    }

    let mut metrics = CaseMetrics {
        metric_ok: true,
        extra_ok: true,
        ..CaseMetrics::default()
    };
    let mut reasons: Vec<String> = Vec::new();
    let actual_count = violations.len();

    if let Some(expected_vec) = &case.expect_lines {
        let expected: BTreeSet<usize> = expected_vec.iter().copied().collect();
        let actual: BTreeSet<usize> = violations
            .iter()
            .filter_map(|v| usize::try_from(v.line).ok())
            .collect();
        metrics.tp = actual.intersection(&expected).count();
        metrics.fp = actual.difference(&expected).count();
        metrics.fn_count = expected.difference(&actual).count();
        if metrics.fp > 0 || metrics.fn_count > 0 {
            metrics.metric_ok = false;
            reasons.push(format!(
                "expected lines {:?}, got {:?}",
                expected.iter().copied().collect::<Vec<_>>(),
                actual.iter().copied().collect::<Vec<_>>()
            ));
        }
        if let Some(n) = case.expect_count {
            if actual_count != n {
                metrics.metric_ok = false;
                reasons.push(format!("expected {n} violations, got {actual_count}"));
            }
        }
    } else if let Some(n) = case.expect_count {
        metrics.tp = actual_count.min(n);
        metrics.fp = actual_count.saturating_sub(n);
        metrics.fn_count = n.saturating_sub(actual_count);
        if actual_count != n {
            metrics.metric_ok = false;
            reasons.push(format!("expected {n} violations, got {actual_count}"));
        }
    } else if let Some(decision) = &case.expect_decision {
        let actual_decision = if actual_count > 0 && program.severity == Severity::Error {
            "deny"
        } else {
            "allow"
        };
        match decision.as_str() {
            "deny" => {
                if actual_decision == "deny" {
                    metrics.tp = 1;
                } else {
                    metrics.fn_count = 1;
                    metrics.metric_ok = false;
                    reasons.push(format!(
                        "expected decision `deny`, got `allow` ({actual_count} violations, severity {:?})",
                        program.severity
                    ));
                }
            }
            "allow" => {
                if actual_decision == "allow" {
                    metrics.fp = 0;
                } else {
                    metrics.fp = actual_count.max(1);
                    metrics.metric_ok = false;
                    reasons.push(format!(
                        "expected decision `allow`, got `deny` ({})",
                        first_violation_summary(violations)
                    ));
                }
            }
            other => {
                return Err(format!(
                    "invalid `expect_decision` value `{other}` (expected `deny` or `allow`)"
                ));
            }
        }
    } else if let Some(exp) = &case.expect {
        match exp.as_str() {
            "fail" => {
                if actual_count > 0 {
                    metrics.tp = 1;
                } else {
                    metrics.fn_count = 1;
                    metrics.metric_ok = false;
                    reasons.push("expected >= 1 violation (`fail`), got 0".into());
                }
            }
            "pass" => {
                if actual_count == 0 {
                    metrics.fp = 0;
                } else {
                    metrics.fp = actual_count;
                    metrics.metric_ok = false;
                    reasons.push(format!(
                        "expected 0 violations (`pass`), got {actual_count} ({})",
                        first_violation_summary(violations)
                    ));
                }
            }
            other => {
                return Err(format!(
                    "invalid `expect` value `{other}` (expected `fail` or `pass`)"
                ));
            }
        }
    }

    // Cross-check `expect` if also paired with `expect_lines` or `expect_count`.
    if case.expect_lines.is_some() || case.expect_count.is_some() {
        if let Some(exp) = &case.expect {
            match exp.as_str() {
                "fail" if actual_count == 0 => {
                    metrics.metric_ok = false;
                    reasons.push("expected >= 1 violation (`fail`), got 0".into());
                }
                "pass" if actual_count > 0 => {
                    metrics.metric_ok = false;
                    reasons.push(format!(
                        "expected 0 violations (`pass`), got {actual_count}"
                    ));
                }
                "fail" | "pass" => {}
                other => {
                    return Err(format!(
                        "invalid `expect` value `{other}` (expected `fail` or `pass`)"
                    ));
                }
            }
        }
    }

    if let Some(needle) = &case.expect_contains {
        let matched = violations.iter().any(|v| {
            let msg = v
                .custom_message
                .as_deref()
                .unwrap_or(program.message.as_str());
            msg.contains(needle.as_str()) || v.symbol.contains(needle.as_str())
        });
        if !matched {
            metrics.extra_ok = false;
            reasons.push(format!(
                "no violation message or symbol contained `{needle}`"
            ));
        }
    }

    if let Some(needle) = &case.expect_context_contains {
        let ctx = program
            .context
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| program.fix.as_deref().filter(|s| !s.is_empty()));
        let matched = actual_count > 0 && ctx.is_some_and(|s| s.contains(needle.as_str()));
        if !matched {
            metrics.extra_ok = false;
            reasons.push(format!(
                "expected hook context containing `{needle}` (violations={actual_count})"
            ));
        }
    }

    let reason = if reasons.is_empty() {
        None
    } else {
        Some(reasons.join("; "))
    };
    Ok((metrics, reason))
}

fn first_violation_summary(violations: &[RawViolation]) -> String {
    match violations.first() {
        Some(first) => format!(
            "first: {}:{}:{} `{}`",
            first.file, first.line, first.column, first.symbol
        ),
        None => "no violations".into(),
    }
}

fn compute_ratio(num: usize, other: usize) -> f64 {
    let denom = num + other;
    if denom == 0 {
        1.0
    } else {
        num as f64 / denom as f64
    }
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

fn load_dl_into_pool(
    file: &Path,
    cwd: &Path,
    pool: &mut BTreeMap<String, LawProgram>,
) -> Result<(), String> {
    let label = display_rel(cwd, file);
    let content =
        fs::read_to_string(file).map_err(|e| format!("failed to read `{label}`: {e}"))?;
    let parsed = parse_laws(&content).map_err(|e| format!("{label}: {e}"))?;
    for prog in parsed {
        evaluate_law(&prog, &FactDatabase::new())
            .map_err(|e| format!("{label} ({}): {e}", prog.id))?;
        pool.insert(prog.id.clone(), prog);
    }
    Ok(())
}

fn is_dl_file(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()) == Some("dl")
}

fn is_test_toml(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".test.toml"))
}

fn sibling_test_toml(dl_path: &Path) -> Option<PathBuf> {
    let stem = dl_path.file_stem()?.to_str()?;
    Some(dl_path.with_file_name(format!("{stem}.test.toml")))
}

fn discover_companion_dl(suite_path: &Path) -> Option<PathBuf> {
    let name = suite_path.file_name()?.to_str()?;
    let stem = name.strip_suffix(".test.toml")?;
    let sibling = suite_path.with_file_name(format!("{stem}.dl"));
    if sibling.is_file() {
        return Some(sibling);
    }
    let parent_laws = suite_path
        .parent()?
        .parent()?
        .join("laws")
        .join(format!("{stem}.dl"));
    if parent_laws.is_file() {
        return Some(parent_laws);
    }
    None
}

fn collect_dir_files(
    dir: &Path,
    pred: fn(&Path) -> bool,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory `{}`: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("directory entry error: {e}"))?;
        let path = entry.path();
        if path.is_dir() {
            collect_dir_files(&path, pred, out)?;
        } else if pred(&path) {
            out.push(path);
        }
    }
    Ok(())
}

fn dedup_paths(paths: &mut Vec<PathBuf>) {
    paths.sort();
    paths.dedup();
}

fn resolve_path(cwd: &Path, raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        p
    } else {
        cwd.join(p)
    }
}

fn display_rel(cwd: &Path, path: &Path) -> String {
    path.strip_prefix(cwd)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

static TEMP_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Ephemeral workspace materialized for hook test cases that assert `ancestor_has(...)`
/// against real marker files.
struct TempTestDir {
    root: PathBuf,
}

impl TempTestDir {
    fn create_with_files(files: &[(String, String)]) -> Result<Self, String> {
        let seq = TEMP_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "lawgiver-test-{}-{}-{}",
            std::process::id(),
            stamp,
            seq
        ));
        fs::create_dir_all(&root).map_err(|e| format!("failed to create test temp dir: {e}"))?;

        let guard = Self { root };
        for (path_str, content) in files {
            let rel = Path::new(path_str);
            if rel.is_absolute()
                || rel.components().any(|c| {
                    matches!(
                        c,
                        Component::ParentDir | Component::RootDir | Component::Prefix(_)
                    )
                })
            {
                return Err(format!(
                    "marker path `{path_str}` must be relative without `..`"
                ));
            }
            let dest = guard.root.join(rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create dir for `{path_str}`: {e}"))?;
            }
            fs::write(&dest, content)
                .map_err(|e| format!("failed to write marker `{path_str}`: {e}"))?;
        }
        Ok(guard)
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            fixtures: BTreeMap::new(),
            hook: None,
            markers: Vec::new(),
            changed_files: Vec::new(),
            changed_lines: BTreeMap::new(),
            expect: None,
            expect_lines: Some(vec![2, 5, 9]),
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
        let registry = ExtractorRegistry::with_builtins();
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
