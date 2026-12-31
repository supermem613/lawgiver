use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use lawgiver_core::facts::{
    FactDatabase, RawFact, RawValue, RelationDomain, REL_GIT_CHANGED_FILE, REL_GIT_CHANGED_LINE,
};
use lawgiver_core::finding::Severity;
use lawgiver_core::schema::{
    legacy_default_schema_version, validate_schema_version, TEST_SUITE_SCHEMA_VERSION,
};
use lawgiver_datalog::ast::{CompareOp, LawProgram, Literal, Term};
use lawgiver_datalog::eval::{evaluate_law, RawViolation};
use lawgiver_datalog::parser::parse_laws;
use lawgiver_extract::hook::extract_hook_payload_with_base;
use lawgiver_extract::{parse_and_normalize_changed_file_entry, ExtractorRegistry};
use serde::{Deserialize, Serialize};

/// Maximum expanded byte size for a single `repeat` test input.
const MAX_TEST_CONTENT_BYTES: usize = 1_048_576;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TestSuiteFile {
    #[serde(default = "legacy_default_schema_version")]
    pub(crate) schema_version: u32,
    #[serde(default)]
    pub(crate) laws: Vec<String>,
    pub(crate) law: Option<String>,
    pub(crate) file: Option<String>,
    pub(crate) min_precision: Option<f64>,
    pub(crate) min_recall: Option<f64>,
    #[serde(default, rename = "case")]
    pub(crate) cases: Vec<TestCaseSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RepeatSpec {
    #[serde(default)]
    pub(crate) prefix: String,
    pub(crate) text: String,
    pub(crate) count: usize,
    #[serde(default)]
    pub(crate) suffix: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TestCaseSpec {
    pub(crate) name: Option<String>,
    pub(crate) law: Option<String>,
    pub(crate) file: Option<String>,
    pub(crate) code: Option<String>,
    pub(crate) repeat: Option<RepeatSpec>,
    pub(crate) fixture: Option<String>,
    #[serde(default)]
    pub(crate) files: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) base_files: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) fixtures: BTreeMap<String, String>,
    pub(crate) hook: Option<String>,
    #[serde(default)]
    pub(crate) markers: Vec<String>,
    #[serde(default)]
    pub(crate) params: BTreeMap<String, lawgiver_laws::config::ParamValues>,
    #[serde(default)]
    pub(crate) changed_files: Vec<String>,
    #[serde(default)]
    pub(crate) changed_lines: BTreeMap<String, Vec<i64>>,
    pub(crate) expect: Option<String>,
    pub(crate) expect_lines: Option<Vec<usize>>,
    pub(crate) expect_sites: Option<Vec<TestActualSite>>,
    pub(crate) expect_count: Option<usize>,
    pub(crate) expect_contains: Option<String>,
    pub(crate) expect_decision: Option<String>,
    pub(crate) expect_context_contains: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TestCaseFailure {
    pub(crate) suite: String,
    pub(crate) case: String,
    pub(crate) law_id: String,
    pub(crate) reason: String,
    pub(crate) kind: String,
    pub(crate) repro_args: Vec<String>,
    pub(crate) actual: Vec<TestActualSite>,
    pub(crate) status: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) outcome: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TestActualSite {
    pub(crate) file: String,
    pub(crate) line: i64,
    pub(crate) column: i64,
    pub(crate) symbol: String,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub(crate) custom_message: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TestCaseOutcome {
    pub(crate) suite: String,
    pub(crate) case: String,
    pub(crate) law_id: String,
    pub(crate) status: i32,
    pub(crate) kind: String,
    pub(crate) outcome: String,
    pub(crate) repro_args: Vec<String>,
    pub(crate) actual: Vec<TestActualSite>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SuiteResult {
    pub(crate) suite: String,
    pub(crate) cases_total: usize,
    pub(crate) cases_passed: usize,
    pub(crate) cases_failed: usize,
    pub(crate) tp: usize,
    pub(crate) fp: usize,
    pub(crate) fn_count: usize,
    pub(crate) precision: f64,
    pub(crate) recall: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) min_precision: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) min_recall: Option<f64>,
    pub(crate) passed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) exact_case: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) outcome: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TestSummary {
    pub(crate) suites_run: usize,
    pub(crate) laws_total: usize,
    pub(crate) laws_tested: usize,
    pub(crate) laws_untested: usize,
    pub(crate) cases_total: usize,
    pub(crate) cases_passed: usize,
    pub(crate) cases_failed: usize,
    pub(crate) tp: usize,
    pub(crate) fp: usize,
    pub(crate) fn_count: usize,
    pub(crate) precision: f64,
    pub(crate) recall: f64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TestOutput {
    pub(crate) summary: TestSummary,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) untested_laws: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) failures: Vec<TestCaseFailure>,
    pub(crate) suites: Vec<SuiteResult>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) outcomes: Vec<TestCaseOutcome>,
}

pub(crate) struct LoadedSuite {
    pub(crate) path: PathBuf,
    pub(crate) label: String,
    pub(crate) spec: TestSuiteFile,
}

pub(crate) struct CaseContext {
    pub(crate) db: FactDatabase,
    pub(crate) _temp_dir: Option<TempTestDir>,
}

impl CaseContext {
    pub(crate) fn temp_root(&self) -> Option<&Path> {
        self._temp_dir.as_ref().map(TempTestDir::path)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CaseMetrics {
    pub(crate) tp: usize,
    pub(crate) fp: usize,
    pub(crate) fn_count: usize,
    pub(crate) metric_ok: bool,
    pub(crate) extra_ok: bool,
}

pub(crate) fn actual_sites(violations: &[RawViolation]) -> Vec<TestActualSite> {
    violations
        .iter()
        .map(|violation| TestActualSite {
            file: violation.file.clone(),
            line: violation.line,
            column: violation.column,
            symbol: violation.symbol.clone(),
            custom_message: violation.custom_message.clone(),
        })
        .collect()
}

pub(crate) fn repro_args(exact_case: Option<&str>, mute_mutant: bool, suite: &str) -> Vec<String> {
    if let Some(case) = exact_case {
        let mut args = vec!["test".to_string(), "-n".to_string(), case.to_string()];
        if mute_mutant {
            args.push("-m".to_string());
        }
        args.push(suite.to_string());
        args
    } else {
        vec!["test".to_string(), suite.to_string()]
    }
}

pub(crate) struct CaseFailureEvidence<'a> {
    pub exact_case: Option<&'a str>,
    pub mute_mutant: bool,
    pub status: i32,
    pub outcome: Option<&'a str>,
    pub actual: &'a [RawViolation],
}

impl<'a> CaseFailureEvidence<'a> {
    pub(crate) fn new(
        exact_case: Option<&'a str>,
        mute_mutant: bool,
        status: i32,
        outcome: Option<&'a str>,
        actual: &'a [RawViolation],
    ) -> Self {
        Self {
            exact_case,
            mute_mutant,
            status,
            outcome,
            actual,
        }
    }
}

pub(crate) fn case_failure(
    suite: &str,
    case: &str,
    law_id: &str,
    reason: String,
    kind: &str,
    evidence: CaseFailureEvidence<'_>,
) -> TestCaseFailure {
    TestCaseFailure {
        suite: suite.to_string(),
        case: case.to_string(),
        law_id: law_id.to_string(),
        reason,
        kind: kind.to_string(),
        repro_args: repro_args(evidence.exact_case, evidence.mute_mutant, suite),
        actual: actual_sites(evidence.actual),
        status: evidence.status,
        outcome: evidence.outcome.map(ToOwned::to_owned),
    }
}

pub(crate) fn mute_violation_clauses(program: &LawProgram) -> Option<LawProgram> {
    let mut mutant = program.clone();
    let mut changed = false;
    for clause in &mut mutant.clauses {
        if clause.head.predicate == "violation" {
            clause.body.push(Literal::Compare {
                op: CompareOp::Eq,
                left: Term::Int(1),
                right: Term::Int(0),
            });
            changed = true;
        }
    }
    changed.then_some(mutant)
}

pub(crate) fn select_exact_case(spec: &TestSuiteFile, selector: &str) -> Result<usize, String> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Err("exact case selection is empty".into());
    }

    let mut name_matches = Vec::new();
    for (idx, case) in spec.cases.iter().enumerate() {
        if case.name.as_deref() == Some(trimmed) {
            name_matches.push(idx);
        }
    }

    let number_match = trimmed
        .parse::<usize>()
        .ok()
        .filter(|n| *n > 0)
        .and_then(|n| spec.cases.get(n - 1).map(|_| n - 1));

    match (name_matches.as_slice(), number_match) {
        (matches, Some(_)) if !matches.is_empty() => Err(format!(
            "ambiguous exact case `{trimmed}`: matches both a case name and a 1-based case number"
        )),
        ([idx], None) => Ok(*idx),
        (matches, _) if matches.len() > 1 => Err(format!(
            "ambiguous exact case name `{trimmed}`: {} cases have that name",
            matches.len()
        )),
        ([], Some(idx)) => Ok(idx),
        _ => Err(format!(
            "unknown exact case `{trimmed}` (use an exact case name or 1-based case number)"
        )),
    }
}

pub(crate) fn validate_suite_spec(spec: &TestSuiteFile) -> Result<(), String> {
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

pub(crate) fn resolve_case_file(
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

pub(crate) fn build_case_db(
    case: &TestCaseSpec,
    law_id: &str,
    suite_file: Option<&str>,
    program_lang: Option<&str>,
    demands: &[lawgiver_extract::LawDemand],
    suite_dir: &Path,
    registry: &ExtractorRegistry,
) -> Result<CaseContext, String> {
    let has_code_inputs = case.code.is_some()
        || case.repeat.is_some()
        || case.fixture.is_some()
        || !case.files.is_empty()
        || !case.fixtures.is_empty();

    let mut ctx = if let Some(payload) = &case.hook {
        if has_code_inputs {
            return Err("case cannot combine `hook` with code/fixture inputs".into());
        }
        if case.markers.is_empty() {
            let db = extract_hook_payload_with_base(payload, None, None)
                .map_err(|e| format!("hook extraction error: {e}"))?;
            CaseContext {
                db,
                _temp_dir: None,
            }
        } else {
            let marker_files: Vec<(String, String)> = case
                .markers
                .iter()
                .map(|p| (p.clone(), String::new()))
                .collect();
            let tmp = TempTestDir::create_with_files(&marker_files)?;
            let db = extract_hook_payload_with_base(payload, None, Some(tmp.path()))
                .map_err(|e| format!("hook extraction error: {e}"))?;
            CaseContext {
                db,
                _temp_dir: Some(tmp),
            }
        }
    } else {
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
            .extract_memory_files_for_demands(&pairs, Some(demands))
            .map_err(|e| format!("extraction error: {e}"))?;
        let needs = |rel: &str| demands.iter().any(|d| d.relations.contains(rel));
        if !case.base_files.is_empty() && needs(lawgiver_core::facts::REL_GIT_BASE_DATA_VALUE) {
            let base_pairs: Vec<(&str, &str)> = case
                .base_files
                .iter()
                .map(|(p, c)| (p.as_str(), c.as_str()))
                .collect();
            registry
                .extract_memory_base_data(&base_pairs, &mut db)
                .map_err(|e| format!("base_files extraction error: {e}"))?;
        }
        if needs(REL_GIT_CHANGED_FILE) {
            for entry in &case.changed_files {
                if let Some((status, clean)) = parse_and_normalize_changed_file_entry(entry) {
                    db.insert_raw(&RawFact::new(
                        REL_GIT_CHANGED_FILE,
                        vec![RawValue::str(clean), RawValue::str(status)],
                    ));
                }
            }
        }
        if needs(REL_GIT_CHANGED_LINE) {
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
        }
        CaseContext {
            db,
            _temp_dir: None,
        }
    };

    if !case.params.is_empty() {
        let mut by_law: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
        let entry = by_law.entry(law_id.to_owned()).or_default();
        for (k, v) in &case.params {
            entry.insert(k.clone(), v.to_vec());
        }
        lawgiver_laws::loader::inject_law_params_map(&by_law, &mut ctx.db);
    }

    Ok(ctx)
}

#[test]
fn test_context_plans_only_exact_joins_and_widens_for_standalone_uses() {
    let registry = ExtractorRegistry::with_builtins();
    let files = [("src/lib.rs", r#"fn run() { emit("x"); step(); }"#)];
    let programs = parse_laws(
        r#"
@law test/literal
@severity warning
@message "string"
production(F, L, C, S) :- string_lit(F, L, C, S), test_context(F, L, C, false).
violation(F, L, C, S) :- production(F, L, C, S).
@law test/definition
@severity warning
@message "definition"
violation(F, L, C, S) :- def(F, L, C, S), !test_context(F, L, C, true).
@law test/line
@severity warning
@message "line"
violation(F, L, C, S) :- string_lit(F, L, _, S), test_context(F, L, C, false).
"#,
    )
    .unwrap();
    let full = registry.extract_memory_files(&files).unwrap();
    let mut demands = Vec::new();
    for (program, count) in programs.iter().zip([1, 2, 4]) {
        demands.extend(lawgiver::engine::program_demands(program));
        let db = registry
            .extract_memory_files_for_demands(&files, Some(&demands))
            .unwrap();
        let sites = |db: &FactDatabase| {
            evaluate_law(program, db)
                .unwrap()
                .into_iter()
                .map(|v| (v.line, v.column, v.symbol))
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(db.relation("test_context").unwrap().len(), count);
        assert_eq!(sites(&db), sites(&full));
    }
}

#[test]
fn test_context_does_not_infer_sites_from_a_law_defined_predicate() {
    let registry = ExtractorRegistry::with_builtins();
    let files = [("src/lib.rs", "fn run() {}")];
    let programs = parse_laws(
        r#"
@law test/derived
@severity warning
@message "derived"
string_lit(F, L, C, S) :- def(F, L, C, S).
violation(F, L, C, S) :- string_lit(F, L, C, S), test_context(F, L, C, false).
"#,
    )
    .unwrap();
    let program = &programs[0];
    let demands = lawgiver::engine::program_demands(program);
    let db = registry
        .extract_memory_files_for_demands(&files, Some(&demands))
        .unwrap();
    let sites = evaluate_law(program, &db).unwrap();
    assert_eq!(
        sites.iter().map(|v| v.symbol.as_str()).collect::<Vec<_>>(),
        ["run"]
    );
}

#[test]
fn file_language_guards_do_not_widen_for_exceptions_or_peer_files() {
    let registry = ExtractorRegistry::with_builtins();
    let files = [
        ("a.ts", "check();"),
        ("peer.ts", ""),
        ("other.rs", "fn other() {}"),
    ];
    let programs = parse_laws(
        r#"
@law test/bounds
@lang ts
@severity warning
@message "bounds"
exempt("skip.ts").
peer(G) :- file(G, "ts").
violation(F, L, C, G) :- call(F, L, C, "check", _), !exempt(F), peer(G), F != G.
"#,
    )
    .unwrap();
    let law = &programs[0];
    let demands = lawgiver::engine::program_demands(law);
    let db = registry
        .extract_memory_files_for_demands(&files, Some(&demands))
        .unwrap();
    let sites = evaluate_law(law, &db).unwrap();
    assert_eq!(
        (
            db.relation("file").unwrap().len(),
            sites.len(),
            sites[0].symbol.as_str()
        ),
        (2, 1, "peer.ts")
    );
}

#[test]
fn scoped_components_match_full_evaluation_alone_and_with_another_graph_law() {
    let files = [
        ("a.c", "#include \"b.cpp\"\n"),
        ("b.cpp", "#include \"a.c\"\n"),
    ];
    let registry = ExtractorRegistry::with_builtins();
    let programs = parse_laws(
        r#"
@law test/component
@lang c
@severity warning
@message "component"
violation(F, 1, 1, Id) :- scc(F, Id).
@law test/resolved
@severity warning
@message "resolved"
violation(F, 1, 1, T) :- import_resolved(F, T).
"#,
    )
    .unwrap();
    let sites = |db: &FactDatabase| {
        evaluate_law(&programs[0], db)
            .unwrap()
            .into_iter()
            .map(|site| (site.file, site.symbol))
            .collect::<Vec<_>>()
    };
    let expected = sites(&registry.extract_memory_files(&files).unwrap());
    assert_eq!(expected, [("a.c".into(), "0".into())]);
    let mut demands = Vec::new();
    for program in &programs {
        demands.extend(lawgiver::engine::program_demands(program));
        let db = registry
            .extract_memory_files_for_demands(&files, Some(&demands))
            .unwrap();
        assert_eq!(sites(&db), expected);
    }
}

#[test]
fn language_limits_findings_not_cross_file_dependencies() {
    let registry = ExtractorRegistry::with_builtins();
    let files = [
        ("a.c", "#include \"b.cpp\"\n"),
        ("b.cpp", "#include \"a.c\"\nvoid run() { check(); }\n"),
        ("other.rs", "fn other() { check(); }"),
    ];
    let full = registry.extract_memory_files(&files).unwrap();
    let programs = parse_laws(
        r#"
@law test/cross
@lang c
@severity warning
@message "cross"
peer(G) :- call(G, _, _, "check", _).
violation(F, 1, 1, T) :- import_cycle(F, T).
violation(F, 1, 1, "peer") :- file(F, "c"), peer("b.cpp").
violation(F, 1, 1, "missing") :- file(F, "c"), !peer("b.cpp").
@law test/manifest
@lang c
@severity warning
@message "manifest"
violation(F, 1, 1, "manifest") :- repo_file(F).
"#,
    )
    .unwrap();
    let mut results = Vec::new();
    for (program, expected) in programs
        .iter()
        .zip([vec!["b.cpp", "peer"], vec!["manifest"]])
    {
        let symbols = |db| {
            evaluate_law(program, db)
                .unwrap()
                .into_iter()
                .map(|site| site.symbol)
                .collect::<Vec<_>>()
        };
        assert_eq!(symbols(&full), expected);
        let demand = lawgiver::engine::program_demands(program);
        let planned = registry
            .extract_memory_files_for_demands(&files, Some(demand.as_slice()))
            .unwrap();
        results.push((
            symbols(&planned),
            planned.relation("call").map_or(0, |r| r.len()),
        ));
    }
    assert_eq!(
        results,
        [
            (vec!["b.cpp".into(), "peer".into()], 1),
            (vec!["manifest".into()], 0)
        ]
    );
}

#[test]
fn planned_fixtures_match_full_evaluation_for_every_builtin() {
    let registry = ExtractorRegistry::with_builtins();
    let files = [
        ("main.rs", "fn run() { check(); }"),
        ("main.ts", "export function run() { check(); }"),
        ("main.js", "function run() { check(); }"),
        ("main.c", "void run(void) { check(); }"),
        ("main.cpp", "void run() { check(); }"),
        ("main.h", "static void run(void) { check(); }"),
        ("Main.cs", "class Main { void Run() { check(); } }"),
        (
            "Main.scala",
            "object Main { def run(): Unit = { check() } }",
        ),
        ("doc.md", "# Heading"),
        ("doc.txt", "plain text"),
        ("data.json", r#"{"key":1}"#),
        ("data.yaml", "key: 1"),
        ("data.toml", "key = 1"),
    ];
    let mut case: TestCaseSpec = toml::from_str("name = 'planned'").unwrap();
    case.files = files
        .iter()
        .map(|&(p, s)| (p.to_owned(), s.to_owned()))
        .collect();
    let full = registry.extract_memory_files(&files).unwrap();
    let programs = parse_laws(
        r#"
@law test/metadata
@severity warning
@message "metadata"
unused(F) :- string_lit(F, _, _, _).
violation(F, L, 1, Lang) :- file(F, Lang), line_count(F, L).
@law test/calls
@severity warning
@message "calls"
ignore(F) :- call(F, _, _, "skip", _).
violation(F, L, C, "check") :- call(F, L, C, "check", _), !ignore(F).
"#,
    )
    .unwrap();
    for program in &programs {
        let demand = lawgiver::engine::program_demands(program);
        let ctx = build_case_db(
            &case,
            &program.id,
            None,
            program.lang.as_deref(),
            demand.as_slice(),
            Path::new("."),
            &registry,
        )
        .unwrap();
        let sites =
            |db| serde_json::to_value(actual_sites(&evaluate_law(program, db).unwrap())).unwrap();
        let expected = sites(&full);
        let required = if program.id == "test/metadata" {
            vec!["file", "line_count"]
        } else {
            vec!["call", "file"]
        };
        assert_eq!(
            (ctx.db.relation_names(), sites(&ctx.db)),
            (required, expected)
        );
    }
}

pub(crate) fn expand_repeat(rep: &RepeatSpec) -> Result<String, String> {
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

pub(crate) fn read_fixture(suite_dir: &Path, rel: &str) -> Result<String, String> {
    let full = suite_dir.join(rel);
    fs::read_to_string(&full).map_err(|e| format!("failed to read fixture `{rel}`: {e}"))
}

pub(crate) fn score_case(
    case: &TestCaseSpec,
    program: &LawProgram,
    violations: &[RawViolation],
) -> Result<(CaseMetrics, Option<String>), String> {
    if case.expect.is_none()
        && case.expect_lines.is_none()
        && case.expect_sites.is_none()
        && case.expect_count.is_none()
        && case.expect_decision.is_none()
    {
        return Err(
            "case must declare at least one expectation (`expect`, `expect_lines`, `expect_sites`, `expect_count`, or `expect_decision`)"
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
    let has_location_or_count = case.expect_lines.is_some() || case.expect_count.is_some();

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
    }
    if let Some(decision) = case
        .expect_decision
        .as_ref()
        .filter(|_| !has_location_or_count || case.expect_sites.is_some())
    {
        let effective = if actual_count == 0 || program.severity == Severity::Shadow {
            lawgiver_core::finding::HookDecision::Allow
        } else {
            program.decision.unwrap_or(match program.severity {
                Severity::Error => lawgiver_core::finding::HookDecision::Deny,
                Severity::Warning => lawgiver_core::finding::HookDecision::Warn,
                Severity::Info | Severity::Shadow => lawgiver_core::finding::HookDecision::Allow,
            })
        };
        let actual_decision = effective.as_str();
        match decision.as_str() {
            "deny" | "ask" | "warn" => {
                if actual_decision == decision.as_str() {
                    metrics.tp = 1;
                } else {
                    metrics.fn_count = 1;
                    metrics.metric_ok = false;
                    reasons.push(format!(
                        "expected decision `{decision}`, got `{actual_decision}` ({actual_count} violations, severity {:?}, decision {:?})",
                        program.severity, program.decision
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
                        "expected decision `allow`, got `{actual_decision}` ({})",
                        first_violation_summary(violations)
                    ));
                }
            }
            other => {
                return Err(format!(
                    "invalid `expect_decision` value `{other}` (expected `deny`, `ask`, `warn`, or `allow`)"
                ));
            }
        }
    } else if let Some(exp) = case.expect.as_ref().filter(|_| !has_location_or_count) {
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

    if has_location_or_count || (case.expect_sites.is_some() && case.expect_decision.is_some()) {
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

    if let Some(expected) = &case.expect_sites {
        // Site counts drive benchmark thresholds. Other assertions must still pass.
        metrics.extra_ok = metrics.metric_ok;
        metrics.metric_ok = true;
        // Count each occurrence once, independent of the solver's output order.
        let mut missing = BTreeMap::new();
        for site in expected {
            let key = (
                site.file.as_str(),
                site.line,
                site.column,
                site.symbol.as_str(),
            );
            *missing.entry(key).or_insert(0usize) += 1;
        }
        let mut matched = 0;
        for v in violations {
            let key = (v.file.as_str(), v.line, v.column, v.symbol.as_str());
            if let Some(count) = missing.get_mut(&key) {
                if *count > 0 {
                    *count -= 1;
                    matched += 1;
                }
            }
        }
        metrics.tp = matched;
        metrics.fp = actual_count - matched;
        metrics.fn_count = expected.len() - matched;
        if metrics.fp != 0 || metrics.fn_count != 0 {
            metrics.metric_ok = false;
            missing.retain(|_, count| *count > 0);
            reasons.push(format!(
                "expected sites: missing {missing:?}, {} unexpected",
                metrics.fp
            ));
        }
    }

    if let Some(needle) = &case.expect_contains {
        let matched = violations.iter().any(|v| {
            let raw_msg = v
                .custom_message
                .as_deref()
                .unwrap_or(program.message.as_str());
            let msg = crate::commands::interpolate_finding_template(
                raw_msg,
                &program.id,
                &v.file,
                &v.symbol,
            );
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
        let ctx_tpl = program
            .context
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| program.fix.as_deref().filter(|s| !s.is_empty()));
        let matched = actual_count > 0
            && ctx_tpl.is_some_and(|tpl| {
                violations.iter().any(|v| {
                    let rendered = crate::commands::interpolate_finding_template(
                        tpl,
                        &program.id,
                        &v.file,
                        &v.symbol,
                    );
                    rendered.contains(needle.as_str())
                })
            });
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

pub(crate) fn first_violation_summary(violations: &[RawViolation]) -> String {
    violations
        .first()
        .map(|v| format!("{}:{}:{}", v.file, v.line, v.symbol))
        .unwrap_or_else(|| "no violations".into())
}

pub(crate) fn compute_ratio(num: usize, other: usize) -> f64 {
    if num + other == 0 {
        1.0
    } else {
        round4(num as f64 / (num + other) as f64)
    }
}

pub(crate) fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

pub(crate) fn load_dl_into_pool(
    file: &Path,
    cwd: &Path,
    config: &lawgiver_laws::config::LawgiverConfig,
    skipped: Option<&BTreeSet<String>>,
    law_filter: &BTreeSet<String>,
    pool: &mut BTreeMap<String, LawProgram>,
) -> Result<(), String> {
    let label = display_rel(cwd, file);
    let content = fs::read_to_string(file).map_err(|e| format!("failed to read `{label}`: {e}"))?;
    let parsed = parse_laws(&content).map_err(|e| format!("{label}: {e}"))?;
    for prog in parsed {
        if law_filter.is_empty() || law_filter.contains(&prog.id) {
            lawgiver_laws::loader::validate_program(&prog, &label, config, skipped)
                .map_err(|e| e.to_string())?;
            evaluate_law(&prog, &FactDatabase::new())
                .map_err(|e| format!("{label} ({}): {e}", prog.id))?;
        }
        // A filtered-out pack is still an explicit source, not a request for workspace fallback.
        pool.insert(prog.id.clone(), prog);
    }
    Ok(())
}

pub(crate) fn is_dl_file(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()) == Some("dl")
}

pub(crate) fn is_test_toml(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".test.toml"))
}

pub(crate) fn sibling_test_toml(dl_path: &Path) -> Option<PathBuf> {
    let stem = dl_path.file_stem()?.to_str()?;
    Some(dl_path.with_file_name(format!("{stem}.test.toml")))
}

pub(crate) fn discover_companion_dl(suite_path: &Path) -> Option<PathBuf> {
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

pub(crate) fn collect_dir_files(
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

pub(crate) fn dedup_paths(paths: &mut Vec<PathBuf>) {
    paths.sort();
    paths.dedup();
}

pub(crate) fn resolve_path(cwd: &Path, raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        p
    } else {
        cwd.join(p)
    }
}

pub(crate) fn display_rel(cwd: &Path, path: &Path) -> String {
    path.strip_prefix(cwd)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

static TEMP_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) struct TempTestDir {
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
