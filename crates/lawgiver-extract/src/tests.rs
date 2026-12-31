use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use lawgiver_core::extractor::{ExtractInput, Extractor, FactSink};
use lawgiver_core::facts::{
    relation_spec, FactValue, FileFacts, RawFact, RawValue, RELATION_CATALOG, REL_FILE,
};
use lawgiver_core::intern::SymbolId;
use lawgiver_core::CoreError;

use crate::hook::{extract_hook_payload, hook_extractor_info};
use crate::json_facts::JsonExtractor;
use crate::rust::RustExtractor;
use crate::text::TextExtractor;
use crate::toml_facts::TomlExtractor;
use crate::treesitter::{CExtractor, CSharpExtractor, CppExtractor, ScalaExtractor};
use crate::ts::TsExtractor;
use crate::yaml_facts::YamlExtractor;
use crate::{
    builtin_capability_matrix, merge_in_file_order, ExtractOptions, ExtractorRegistry, FileRows,
    LawDemand,
};

pub(crate) trait ExtractAll: Extractor {
    fn extract_all(&self, input: &ExtractInput<'_>) -> Result<Vec<RawFact>, CoreError> {
        let mut facts = FactSink::all();
        self.extract(input, &mut facts)?;
        Ok(facts.into_facts())
    }
}

impl<T: Extractor + ?Sized> ExtractAll for T {}

/// Checks each relation alone, and all relations except that one.
pub(crate) fn assert_needed_facts_match_full_extraction(
    ext: &dyn Extractor,
    input: &ExtractInput<'_>,
    full: &[RawFact],
) {
    for relation in ext.emits() {
        for alone in [true, false] {
            let needed = |rel: &str| (rel == relation) == alone;
            let mut sink = FactSink::new(&needed);
            ext.extract(input, &mut sink).expect("needed extract");
            let expected: Vec<RawFact> = full
                .iter()
                .filter(|fact| needed(&fact.relation))
                .cloned()
                .collect();
            assert_eq!(
                sink.into_facts(),
                expected,
                "{} {relation} alone={alone}",
                ext.id()
            );
            let demand = [LawDemand {
                lang: Some(ext.language().to_owned()),
                relations: ext.emits().iter().filter(|r| needed(r)).cloned().collect(),
                ..LawDemand::default()
            }];
            let plan = crate::ExtractionPlan::new(Some(&demand));
            let file = plan.for_file(ext, input.rel_path);
            let selected = file.extract(ext, input, None).unwrap();
            let expected: Vec<_> = full
                .iter()
                .filter(|f| f.relation == REL_FILE || needed(&f.relation))
                .cloned()
                .collect();
            assert_eq!(
                selected,
                expected,
                "planned {} {relation} alone={alone}",
                ext.id()
            );
        }
    }
}

fn assert_extractor_coverage(ext: &dyn Extractor, rel_path: &str, samples: &[&str]) {
    let declared: BTreeSet<&str> = ext.emits().iter().map(String::as_str).collect();
    for rel in &declared {
        assert!(
            relation_spec(rel).is_some(),
            "extractor `{}` declares uncataloged relation `{rel}`",
            ext.id()
        );
    }

    let mut observed = BTreeSet::new();
    for source in samples {
        let input = ExtractInput {
            rel_path,
            abs_path: Path::new(rel_path),
            source,
            content_hash: "test",
        };
        let facts = ext.extract_all(&input).expect("extract sample");
        assert_needed_facts_match_full_extraction(ext, &input, &facts);
        for f in facts {
            assert!(
                relation_spec(&f.relation).is_some(),
                "extractor `{}` emitted uncataloged relation `{}`",
                ext.id(),
                f.relation
            );
            assert!(
                declared.contains(f.relation.as_str()),
                "extractor `{}` emitted undeclared relation `{}`",
                ext.id(),
                f.relation
            );
            observed.insert(f.relation);
        }
    }

    for rel in &declared {
        assert!(
            observed.contains(*rel),
            "extractor `{}` declared `{rel}` in emits() but sample did not emit it",
            ext.id()
        );
    }
}

#[test]
fn call_arg_distinguishes_integer_and_fractional_literals_across_languages() {
    let samples: [(&dyn Extractor, &str, &str); 2] = [
        (
            &TsExtractor::new(),
            "app.ts",
            "put(-1, 1.5, -1.5, 1.0, 1e2, -(2), -(-3), 0xFE, 1E-2);",
        ),
        (
            &RustExtractor::new(),
            "lib.rs",
            "fn f() { put(-1, 1.5, -1.5, 1.0, 1e2, -(2), -(-3), 0xFE, 1f32); }",
        ),
    ];
    for (ext, rel_path, source) in samples {
        let facts = ext
            .extract_all(&ExtractInput {
                rel_path,
                abs_path: Path::new(rel_path),
                source,
                content_hash: "test",
            })
            .unwrap();
        let args: Vec<_> = facts
            .iter()
            .filter(|fact| fact.relation == "call_arg")
            .map(|fact| &fact.args[5])
            .collect();
        let expected = [
            "int", "expr", "expr", "expr", "expr", "int", "expr", "int", "expr",
        ]
        .map(RawValue::str);
        assert_eq!(args, expected.each_ref(), "{rel_path}");
    }
}

#[test]
fn call_arg_describes_syntax_not_resolved_names_or_values() {
    let rust = RustExtractor::new();
    let ts = TsExtractor::new();
    let samples: [(&dyn Extractor, &str, &str, &str); 2] = [
        (&rust, "lib.rs", "\u{feff}#!/usr/bin/env rust-script\nuse m::VALUE as local;\nfn f() { put(local, obj.inner.key, get().key, a + b, 0xFEu8, 'c'); }", "'c'"),
        (&ts, "app.ts", "import { VALUE as local } from 'm'; put(local, obj['inner'].key, get().key, a + b, 0xFE, ...rest);", "...rest"),
    ];
    for (ext, rel_path, source, special) in samples {
        let facts = ext
            .extract_all(&ExtractInput {
                rel_path,
                abs_path: Path::new(rel_path),
                source,
                content_hash: "test",
            })
            .unwrap();
        let args: Vec<_> = facts
            .iter()
            .filter(|fact| fact.relation == "call_arg" && fact.args[3] == RawValue::str("put"))
            .map(|fact| &fact.args[5..7])
            .collect();
        let expected = [
            ("ident", "local"),
            ("path", "obj.inner.key"),
            ("expr", "get().key"),
            ("expr", "a + b"),
            ("int", "0xFE"),
            ("expr", special),
        ]
        .map(|(kind, text)| [RawValue::str(kind), RawValue::str(text)]);
        assert_eq!(args, expected, "{rel_path}");
    }
}

#[test]
fn ts_static_members_preserve_dotted_call_facts_under_demand() {
    let dotted = r#"function run(items) {
  items.map(item =>
    consume(item));
  globalThis.service.send(IPC.SAVE);
  test.concurrent.skip("later", run);
}"#;
    let computed = r#"function run(items) {
  items[`map`](item =>
    consume(item));
  globalThis["service"][`s\u0065nd`](IPC["SAVE"]);
  test["concurrent"].skip("later", run);
  items[key]();
  items["map.send"]();
  test["concurrent.skip"]();
}"#;
    let ext = TsExtractor::new();
    let input = |source| ExtractInput {
        rel_path: "src/app.ts",
        abs_path: Path::new("src/app.ts"),
        source,
        content_hash: "test",
    };
    let calls = |source| {
        let facts = ext.extract_all(&input(source)).unwrap();
        facts
            .into_iter()
            .filter(|f| {
                matches!(
                    f.relation.as_str(),
                    "call"
                        | "method_call"
                        | "call_edge"
                        | "call_site"
                        | "loop_call"
                        | "call_arg"
                        | "global_object_member"
                        | "ignored_test"
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(calls(computed), calls(dotted));
    let input = input(computed);
    assert_needed_facts_match_full_extraction(&ext, &input, &ext.extract_all(&input).unwrap());
}

#[test]
fn test_context_matches_definition_call_and_literal_sites_on_demand() {
    let samples: [(&dyn Extractor, &str, &str, i64); 6] = [
        (
            &RustExtractor::new(),
            "a.rs",
            "#[test]\nfn check() {\n  log(\"x\");\n}",
            1,
        ),
        (
            &TsExtractor::new(),
            "a.test.ts",
            "\nfunction check() {\n  log(\"x\");\n}",
            10,
        ),
        (
            &CExtractor::new(),
            "a.c",
            "\nvoid test_run(void) {\n  log(\"x\");\n}",
            1,
        ),
        (
            &CppExtractor::new(),
            "a.cpp",
            "\nvoid test_run() {\n  log(\"x\");\n}",
            1,
        ),
        (
            &CSharpExtractor::new(),
            "a.cs",
            "class A {\n[Fact] void Check() {\n  log(\"x\");\n} }",
            13,
        ),
        (
            &ScalaExtractor::new(),
            "tests/a.scala",
            "object A {\ndef check() = {\n  log(\"x\")\n} }",
            5,
        ),
    ];
    for (ext, rel_path, source, col) in samples {
        let input = ExtractInput {
            rel_path,
            abs_path: Path::new(rel_path),
            source,
            content_hash: "test",
        };
        let facts = ext.extract_all(&input).unwrap();
        let mut contexts: Vec<_> = facts
            .iter()
            .filter(|f| f.relation == "test_context")
            .map(|f| match f.args.as_slice() {
                [RawValue::Str(file), RawValue::Int(line), RawValue::Int(col), RawValue::Bool(test)]
                    if file == rel_path =>
                {
                    (*line, *col, *test)
                }
                args => panic!("unexpected context {args:?}"),
            })
            .collect();
        contexts.sort_unstable();
        let mut expected = vec![(2, col, true), (3, 3, true), (3, 7, true)];
        match rel_path {
            "a.cs" => expected.insert(0, (1, 7, false)),
            "tests/a.scala" => expected.insert(0, (1, 8, true)),
            _ => {}
        }
        assert_eq!(contexts, expected, "{rel_path}");
        assert_needed_facts_match_full_extraction(ext, &input, &facts);
    }
}

#[test]
fn test_context_restores_production_scope_and_deduplicates_shared_sites() {
    let ext = RustExtractor::new();
    let input = ExtractInput {
        rel_path: "src/contest.rs",
        abs_path: Path::new("src/contest.rs"),
        source: r#"#[cfg(test)] mod cases { fn f() { log!("same"); } }
#[cfg(not(test))] fn f() { "same".trim().len(); }"#,
        content_hash: "test",
    };
    let mut sink = FactSink::new(&|rel| rel == "test_context");
    ext.extract(&input, &mut sink).unwrap();
    let facts = sink.into_facts();
    for (idx, line) in input.source.lines().enumerate() {
        let col = line.find('"').unwrap() + 1;
        let at_literal: Vec<_> = facts
            .iter()
            .filter(|f| {
                f.args[1] == RawValue::int((idx + 1) as i64)
                    && f.args[2] == RawValue::int(col as i64)
            })
            .map(|f| &f.args[3])
            .collect();
        assert_eq!(at_literal, [&RawValue::bool(idx == 0)]);
    }
}

#[test]
fn loop_depth_stops_at_deferred_functions() {
    let samples: [(&dyn Extractor, &str, &str); 6] = [
        (
            &TsExtractor::new(),
            "a.ts",
            "while (ok) {
                function later() { work(); }
                const job = () => { work(); while (ok) work(); };
                (() => work())();
                work();
            }",
        ),
        (
            &TsExtractor::new(),
            "a.js",
            "xs.map(function (x) {
                const later = () => work();
                const job = () => { work(); while (ok) work(); };
                (function () { work(); })();
                work();
                return () => work();
            });",
        ),
        (
            &RustExtractor::new(),
            "a.rs",
            "fn run() { while ok {
                fn later() { work(); }
                let job = || { work(); while ok { work(); } };
                (|| work())();
                work();
            } }",
        ),
        (
            &CppExtractor::new(),
            "a.cpp",
            "void run() { while (ok) {
                struct Later { void run() { work(); } };
                auto job = [] { work(); while (ok) work(); };
                [] { work(); }();
                work();
            } }",
        ),
        (
            &CSharpExtractor::new(),
            "a.cs",
            "class App { void Run() { while (ok) {
                void Later() { work(); }
                Action job = () => { work(); while (ok) work(); };
                ((Action)(() => work()))();
                work();
            } } }",
        ),
        (
            &ScalaExtractor::new(),
            "a.scala",
            "object App { def run() = { while (ok) {
                def later() = work()
                val job = () => { work(); while (ok) work() }
                (() => work())()
                work()
            } } }",
        ),
    ];
    for (ext, rel_path, source) in samples {
        let input = ExtractInput {
            rel_path,
            abs_path: Path::new(rel_path),
            source,
            content_hash: "test",
        };
        let facts = ext.extract_all(&input).unwrap();
        let depths: Vec<_> = facts
            .iter()
            .filter(|f| f.relation == "loop_call" && f.args[3] == RawValue::str("work"))
            .map(|f| (f.args[1].clone(), f.args[4].clone()))
            .collect();
        assert_eq!(
            depths,
            [3, 4, 5].map(|line| (RawValue::int(line), RawValue::int(1))),
            "{rel_path}"
        );
    }
}

#[test]
fn loop_depth_distinguishes_construction_from_execution() {
    let samples: [(&dyn Extractor, &str, &str); 3] = [
        (
            &CppExtractor::new(),
            "a.cpp",
            "void run() { while (ok) {
                auto later = [x = work()] { work(); };
                consume([] { work(); });
            } }",
        ),
        (
            &RustExtractor::new(),
            "a.rs",
            "async fn run() { while ok {
                (async { work(); }).await;
                let later = async move { work().await; };
                let jobs = xs.iter().map(|x| move || work());
                let future = (async || work())();
            } }",
        ),
        (
            &TsExtractor::new(),
            "a.ts",
            "while (ok) {
                ((() => work()) as Function)();
                const jobs = xs.map(x => () => work());
                const iter = (function* () { yield work(); })();
            }",
        ),
    ];
    for (ext, rel_path, source) in samples {
        let input = ExtractInput {
            rel_path,
            abs_path: Path::new(rel_path),
            source,
            content_hash: "test",
        };
        let facts = ext.extract_all(&input).unwrap();
        let calls: Vec<_> = facts
            .iter()
            .filter(|f| f.relation == "loop_call" && f.args[3] == RawValue::str("work"))
            .map(|f| (&f.args[1], &f.args[2]))
            .collect();
        let col = source.lines().nth(1).unwrap().find("work").unwrap() as i64 + 1;
        assert_eq!(
            calls,
            [(&RawValue::int(2), &RawValue::int(col))],
            "{rel_path}"
        );
    }
}

#[test]
fn loop_depth_preserves_immediate_calls_under_selective_demand() {
    let samples: [(&dyn Extractor, &str, &str); 2] = [
        (
            &TsExtractor::new(),
            "a.ts",
            "async function run() { while (ok) {
                const job = async () => { await wait(); while (ok) await wait(); };
                xs.forEach(((x) => { while (ok) work(); }) as (x: string) => void);
                new (function () { work(); })();
                await wait();
            } }",
        ),
        (
            &RustExtractor::new(),
            "a.rs",
            "async fn run() { while ok {
                let job = async { wait().await; while ok { wait().await; } };
                xs.iter().for_each(|x| { while ok { work(); } });
                (async || work())().await;
                wait().await;
            } }",
        ),
    ];
    for (ext, rel_path, source) in samples {
        let input = ExtractInput {
            rel_path,
            abs_path: Path::new(rel_path),
            source,
            content_hash: "test",
        };
        let facts = ext.extract_all(&input).unwrap();
        let depths = |relation: &str, depth: usize| {
            facts
                .iter()
                .filter(|f| {
                    f.relation == relation
                        && (relation != "loop_call" || f.args[3] == RawValue::str("work"))
                })
                .map(|f| (f.args[1].clone(), f.args[depth].clone()))
                .collect::<Vec<_>>()
        };
        let site = |line, depth| (RawValue::int(line), RawValue::int(depth));
        assert_eq!(
            depths("loop_call", 4),
            [site(3, 3), site(4, 1)],
            "{rel_path}"
        );
        assert_eq!(
            depths("loop_stmt", 3),
            [site(1, 1), site(2, 1), site(3, 2)],
            "{rel_path}"
        );
        let mut awaits = vec![site(2, 1), site(5, 1)];
        if rel_path == "a.rs" {
            awaits.insert(1, site(4, 1));
        }
        assert_eq!(depths("await_in_loop", 3), awaits, "{rel_path}");
        assert_needed_facts_match_full_extraction(ext, &input, &facts);
    }
}

#[test]
fn call_sites_use_the_enclosing_definition_only_when_requested() {
    let samples: [(&dyn Extractor, &str, &str, i64); 6] = [
        (&RustExtractor::new(), "a.rs", "fn run() {\n  work();\n}", 1),
        (
            &TsExtractor::new(),
            "a.ts",
            "function run() {\n  work();\n}\nwork();",
            10,
        ),
        (
            &CExtractor::new(),
            "a.c",
            "void run(void) {\n  work();\n}",
            1,
        ),
        (
            &CppExtractor::new(),
            "a.cpp",
            "void run() {\n  work();\n}",
            1,
        ),
        (
            &CSharpExtractor::new(),
            "a.cs",
            "class A { void run() {\n  work();\n} }",
            16,
        ),
        (
            &ScalaExtractor::new(),
            "a.scala",
            "object A { def run() = {\n  work();\n} }",
            16,
        ),
    ];
    for (ext, rel_path, source, owner_col) in samples {
        let input = ExtractInput {
            rel_path,
            abs_path: Path::new(rel_path),
            source,
            content_hash: "test",
        };
        let extract = |relation: &str| {
            let needed = |name: &str| name == relation;
            let mut sink = FactSink::new(&needed);
            ext.extract(&input, &mut sink).unwrap();
            sink.into_facts()
        };
        assert_eq!(
            extract("call_site"),
            [RawFact::new(
                "call_site",
                vec![
                    RawValue::str(rel_path),
                    RawValue::int(2),
                    RawValue::int(3),
                    RawValue::str("work"),
                    RawValue::int(1),
                    RawValue::int(owner_col),
                ]
            )],
            "{rel_path}"
        );
        assert_eq!(
            extract("call_edge"),
            [RawFact::new(
                "call_edge",
                vec![RawValue::str("run"), RawValue::str("work")]
            )],
            "{rel_path}"
        );
    }
}

#[test]
fn builtin_extractors_match_declared_emits_and_relation_catalog() {
    let rust_sample = r#"
// a normal comment
pub use crate::inner::*;
use std::fmt;
mod child;

#[allow(dead_code)]
const LIMIT: usize = 10;

#[cfg_attr(test, derive(Debug))]
pub struct Sample {
pub value: usize,
}

pub async fn run() -> () {
let label = "hello";
println!("{}", label);
for _ in 0..2 {
    let _ = helper(label);
    let _ = label.trim().len();
    let _ = async_step().await;
}
unsafe {
    let _ = 1;
}
}

async fn async_step() -> usize {
1
}

fn helper(s: &str) -> usize {
s.len()
}

#[test]
#[ignore]
fn skipped_test() {}

#[cfg(test)]
mod tests {
    use super::*;
}
"#;
    assert_extractor_coverage(
        &RustExtractor::new(),
        "src/lib.rs",
        &[rust_sample, "pub fn run() -> i32 { let x = 1; x }"],
    );

    let ts_sample = r#"
// eslint-disable-next-line no-console
import { foo } from "./foo";
import type { FooType } from "./foo-types";
import { spawn } from "node:child_process";

export async function render(items: string[]) {
const label = "hi";
for (const item of items) {
    await foo(item);
    spawn("node");
    window.location.reload();
}
return <Button kind="primary" {...{ title: label }}>{label}</Button>;
}

it.skip("ignored case", () => {
render([]);
});
"#;
    assert_extractor_coverage(
        &TsExtractor::new(),
        "src/App.tsx",
        &[
            ts_sample,
            "export function run() { const x = 1; return x; }",
        ],
    );

    let c_sample = r#"
#include <stdio.h>
#pragma warning(disable: 4996)

struct Widget {
int (*run)(int);
};

__attribute__((unused))
void test_widget(struct Widget *w) {
// NOLINT
for (int i = 0; i < 2; i++) {
    printf("hello\n");
    w->run(i);
}
}

void DISABLED_old_case(void) {}
"#;
    assert_extractor_coverage(
        &CExtractor::new(),
        "src/widget.c",
        &[c_sample, "int run(void) { int x = 1; return x; }"],
    );

    let cpp_sample = r#"
#include <string>

class Service {
public:
[[nodiscard]] int run() {
    // NOLINTNEXTLINE
    for (int i = 0; i < 2; i++) {
        log("ok");
        co_await worker.step();
    }
    return 0;
}
};

TEST(ServiceSuite, Works) {
log("test");
}

TEST(ServiceSuite, DISABLED_Flaky) {}
"#;
    assert_extractor_coverage(
        &CppExtractor::new(),
        "src/service.cpp",
        &[cpp_sample, "int run() { int x = 1; return x; }"],
    );

    let csharp_sample = r#"
using System;
#pragma warning disable CS0168

public class Demo {
[Fact]
public async Task RunsCleanly() {
    // regular comment
    for (var i = 0; i < 2; i++) {
        Console.WriteLine("hi");
        await Helper();
    }
}

[Fact(Skip = "pending")]
public void SkippedCase() {}

private Task Helper() { return Task.CompletedTask; }
}
"#;
    assert_extractor_coverage(
        &CSharpExtractor::new(),
        "src/Demo.cs",
        &[
            csharp_sample,
            "class Demo { public int Run() { int x = 1; return x; } }",
        ],
    );

    let scala_sample = r#"
import scala.util.Try

object Demo {
  // scalafix:ok
  @nowarn
  def run(): Unit = {
val msg = "hi"
for (i <- 1 to 2) {
  println(msg)
  msg.length()
}
  }

  test("works") {
run()
  }

  ignore("skipped") {
run()
  }
}
"#;
    assert_extractor_coverage(
        &ScalaExtractor::new(),
        "src/Demo.scala",
        &[
            scala_sample,
            "object Demo { def run(): Int = { val x = 1; x } }",
        ],
    );

    let md_sample = "---\nname: demo\n---\n# Title\n\nSee [guide](./docs/guide.md) and run `cargo test`.\n\n```bash\ncargo test\n```\n";
    let md_bad_fm = "---\nname: demo\n# unclosed frontmatter\n";
    assert_extractor_coverage(&TextExtractor::new(), "README.md", &[md_sample, md_bad_fm]);

    assert_extractor_coverage(
        &JsonExtractor::new(),
        "data.json",
        &[
            r#"{"name":"lawgiver","ok":true,"items":[1,2]}"#,
            "{invalid json",
        ],
    );

    assert_extractor_coverage(
        &YamlExtractor::new(),
        "workflow.yml",
        &[
            "defaults: &base\n  timeout: 10\nitems:\n  - one\n  - two\nsteps:\n  - run: cargo test\n",
            "bad: [unclosed\n",
        ],
    );

    assert_extractor_coverage(
        &TomlExtractor::new(),
        "Cargo.toml",
        &[
            "[package]\nname = \"demo\"\nkeywords = [\"a\", \"b\"]\n",
            "[broken\nname = \"oops\"\n",
        ],
    );

    let hook_info = hook_extractor_info();
    let hook_declared: BTreeSet<&str> = hook_info.emits.iter().map(String::as_str).collect();
    let mut hook_db = extract_hook_payload(
        r#"{"hookEventName":"PreToolUse","toolName":"powershell","workingDirectory":".","sessionId":"s1","sessionEdited":["src/lib.rs"],"sessionTestRun":[{"command":"cargo test","status":"ok"}],"toolArgs":{"command":"Get-Item -Path src; git status | sh && eval \"echo ok\"","path":"src/lib.rs"}}"#,
        None,
    )
    .expect("hook extract");
    crate::hook::SessionEvent {
        sequence: 1,
        event: "PostToolUse".into(),
        tool: "powershell".into(),
        call_id: "call-1".into(),
        paths: vec!["src/lib.rs".into()],
        commands: vec!["cargo test".into()],
        status: "ok".into(),
    }
    .emit("s1", &mut hook_db);
    let hook_observed: BTreeSet<&str> = hook_db.relation_names().into_iter().collect();
    assert_eq!(hook_observed, hook_declared);
    for rel in &hook_observed {
        assert!(relation_spec(rel).is_some());
    }
}

#[test]
fn catalog_names_do_not_start_with_code_producer_tags() {
    let matrix = builtin_capability_matrix();
    let mut languages = BTreeSet::from(["javascript", "typescript", "js"]);
    for ext in &matrix.extractors {
        if ext.domain == lawgiver_core::facts::RelationDomain::Code {
            languages.insert(ext.language.as_str());
        }
    }
    let violations: Vec<_> = matrix
        .relations
        .iter()
        .filter(|rel| {
            rel.name
                .split_once('_')
                .is_some_and(|(prefix, _)| languages.contains(prefix))
        })
        .map(|rel| rel.name)
        .collect();
    assert!(
        violations.is_empty(),
        "producer prefix in fact names: {violations:?}"
    );
}

#[test]
fn capability_matrix_covers_every_catalog_relation_and_surfaces_gaps() {
    let matrix = builtin_capability_matrix();
    assert_eq!(matrix.domains.len(), 5);
    assert_eq!(matrix.extractors.len(), 11);
    assert_eq!(matrix.relations.len(), RELATION_CATALOG.len());

    let args = matrix
        .relations
        .iter()
        .find(|r| r.name == "call_arg")
        .unwrap();
    assert_eq!(args.supported_by, ["rust-syn", "ts-oxc"]);
    assert_eq!(args.missing_in, ["c-ts", "cpp-ts", "csharp-ts", "scala-ts"]);

    for rel_name in [
        "data_value",
        "data_doc",
        "data_field",
        "data_array_item",
        "data_scalar",
        "data_parse_error",
    ] {
        let rel = matrix
            .relations
            .iter()
            .find(|r| r.name == rel_name)
            .unwrap_or_else(|| panic!("missing data relation `{rel_name}`"));
        assert_eq!(
            rel.supported_by,
            vec!["json-manifest", "yaml-manifest", "toml-manifest"]
        );
        assert!(rel.missing_in.is_empty());
    }

    for rel in &matrix.relations {
        assert!(
            !rel.supported_by.is_empty(),
            "catalog relation `{}` has no built-in producer",
            rel.name
        );
    }

    let test_fn = matrix
        .relations
        .iter()
        .find(|r| r.name == "test_fn")
        .expect("test_fn");
    assert_eq!(
        test_fn.supported_by,
        vec!["rust-syn", "c-ts", "cpp-ts", "csharp-ts", "scala-ts"]
    );
    assert_eq!(test_fn.missing_in, vec!["ts-oxc"]);

    let attr = matrix
        .relations
        .iter()
        .find(|r| r.name == "attr")
        .expect("attr");
    assert_eq!(
        attr.supported_by,
        vec!["rust-syn", "c-ts", "cpp-ts", "csharp-ts", "scala-ts"]
    );
    assert_eq!(attr.missing_in, vec!["ts-oxc"]);

    let suppression = matrix
        .relations
        .iter()
        .find(|r| r.name == "suppression")
        .expect("suppression");
    assert_eq!(
        suppression.supported_by,
        vec![
            "rust-syn",
            "ts-oxc",
            "c-ts",
            "cpp-ts",
            "csharp-ts",
            "scala-ts"
        ]
    );
    assert!(suppression.missing_in.is_empty());

    for rel_name in [
        "export",
        "import_symbol",
        "fn_meta",
        "call_site",
        "loop_stmt",
        "loop_call",
    ] {
        let rel = matrix
            .relations
            .iter()
            .find(|r| r.name == rel_name)
            .unwrap_or_else(|| panic!("missing relation `{rel_name}`"));
        assert_eq!(
            rel.supported_by,
            vec![
                "rust-syn",
                "ts-oxc",
                "c-ts",
                "cpp-ts",
                "csharp-ts",
                "scala-ts"
            ]
        );
        assert!(rel.missing_in.is_empty());
    }

    let await_in_loop = matrix
        .relations
        .iter()
        .find(|r| r.name == "await_in_loop")
        .expect("await_in_loop");
    assert_eq!(
        await_in_loop.supported_by,
        vec!["rust-syn", "ts-oxc", "cpp-ts", "csharp-ts"]
    );
    assert_eq!(await_in_loop.missing_in, vec!["c-ts", "scala-ts"]);
}

#[test]
fn law_demands_skip_unrequested_languages_and_route_dot_h_to_c_and_cpp() {
    let dir = std::env::temp_dir().join(format!("lawgiver-extract-filter-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(dir.join("main.rs"), "fn main() {}\n").expect("write rs");
    std::fs::write(dir.join("mod.c"), "void f(void) {}\n").expect("write c");
    std::fs::write(dir.join("api.h"), "int api(void);\n").expect("write h");
    std::fs::write(dir.join("impl.cpp"), "int impl() { return 1; }\n").expect("write cpp");
    std::fs::write(dir.join("App.cs"), "class App {}\n").expect("write cs");
    std::fs::write(dir.join("Main.scala"), "object Main {}\n").expect("write scala");

    let registry = ExtractorRegistry::with_builtins();

    // Only @lang rust active: skips C, C++, .h, C#, Scala.
    let rust_only = registry
        .extract_paths(
            &dir,
            &[],
            None,
            &ExtractOptions {
                use_cache: false,
                law_demands: Some(vec![LawDemand {
                    lang: Some("rust".into()),
                    relations: BTreeSet::from(["def".into()]),
                    ..LawDemand::default()
                }]),
                ..ExtractOptions::default()
            },
        )
        .expect("extract rust only");
    assert_eq!(rust_only.files_scanned, 1);
    assert_eq!(rust_only.languages_seen, vec!["rust"]);

    // Only @lang c active: extracts mod.c AND api.h, skips impl.cpp, main.rs, App.cs, Main.scala.
    let c_only = registry
        .extract_paths(
            &dir,
            &[],
            None,
            &ExtractOptions {
                use_cache: false,
                law_demands: Some(vec![LawDemand {
                    lang: Some("c".into()),
                    relations: BTreeSet::from(["def".into()]),
                    ..LawDemand::default()
                }]),
                ..ExtractOptions::default()
            },
        )
        .expect("extract c only");
    assert_eq!(c_only.files_scanned, 2);

    // Only @lang cpp active: extracts api.h AND impl.cpp, skips mod.c, main.rs, App.cs, Main.scala.
    let cpp_only = registry
        .extract_paths(
            &dir,
            &[],
            None,
            &ExtractOptions {
                use_cache: false,
                law_demands: Some(vec![LawDemand {
                    lang: Some("cpp".into()),
                    relations: BTreeSet::from(["def".into()]),
                    ..LawDemand::default()
                }]),
                ..ExtractOptions::default()
            },
        )
        .expect("extract cpp only");
    assert_eq!(cpp_only.files_scanned, 2);
    assert_eq!(cpp_only.languages_seen, vec!["cpp"]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn component_demand_keeps_cross_language_edges_without_building_cycle_rows() {
    let files = [
        ("a.c", "#include \"b.cpp\"\n"),
        ("b.cpp", "#include \"a.c\"\n"),
    ];
    let demand = [LawDemand {
        lang: Some("c".into()),
        relations: ["scc".into()].into(),
        ..LawDemand::default()
    }];
    let db = ExtractorRegistry::with_builtins()
        .extract_memory_files_for_demands(&files, Some(&demand))
        .unwrap();
    let components: BTreeSet<_> = db
        .relation("scc")
        .unwrap()
        .iter()
        .map(|row| row[1])
        .collect();
    assert_eq!(
        (
            db.relation("import").unwrap().len(),
            components.len(),
            db.relation_names()
        ),
        (2, 1, vec!["file", "import", "repo_file", "scc"])
    );
}

fn resolved_edges(db: &lawgiver_core::facts::FactDatabase) -> BTreeSet<(&str, &str)> {
    db.relation("import_resolved")
        .into_iter()
        .flat_map(|edges| edges.iter())
        .map(|row| {
            let (FactValue::Sym(from), FactValue::Sym(to)) = (row[0], row[1]) else {
                panic!("expected import edge")
            };
            (db.interner.resolve(from), db.interner.resolve(to))
        })
        .collect()
}

#[test]
fn create_require_adds_runtime_edges_even_with_a_type_import() {
    let db = ExtractorRegistry::with_builtins()
        .extract_memory_files(&[
            (
                "common/start.mts",
                "import { createRequire as make } from 'node:module';\n\
                 import type { Panel } from '../src/ui/panel.cjs';\n\
                 const load = make(import.meta.url);\n\
                 load('../src/ui/panel.cjs');",
            ),
            ("src/ui/panel.cjs", "import('../../common/start.mts');"),
        ])
        .unwrap();
    assert_eq!(
        (
            resolved_edges(&db),
            db.relation("import_cycle").map_or(0, |rows| rows.len())
        ),
        (
            [
                ("common/start.mts", "src/ui/panel.cjs"),
                ("src/ui/panel.cjs", "common/start.mts"),
            ]
            .into(),
            2
        )
    );
}

#[test]
fn commonjs_require_resolves_runtime_cycles_and_directory_imports() {
    let db = ExtractorRegistry::with_builtins()
        .extract_memory_files(&[
            ("common/start.js", "const { panel } = require('../src/ui');"),
            (
                "src/ui/index.js",
                "module.exports = require('./panel.cjs');",
            ),
            ("src/ui/panel.cjs", "require('../../common/start');"),
        ])
        .unwrap();
    assert_eq!(
        (
            resolved_edges(&db),
            db.relation("import_cycle").map_or(0, |rows| rows.len())
        ),
        (
            [
                ("common/start.js", "src/ui/index.js"),
                ("src/ui/index.js", "src/ui/panel.cjs"),
                ("src/ui/panel.cjs", "common/start.js"),
            ]
            .into(),
            3
        )
    );
}

#[test]
fn inline_import_types_resolve_without_creating_runtime_cycles() {
    let db = ExtractorRegistry::with_builtins()
        .extract_memory_files(&[
            (
                "app.ts",
                "type View = import('./box').Box<typeof import('./panel')>;\n\
                 type Data = import('./data').Data;\n\
                 import './data';",
            ),
            (
                "box.ts",
                "import './app'; export type Box<T> = { value: T };",
            ),
            ("panel.ts", "import './app'; export const panel = 1;"),
            ("data.ts", "import './app'; export type Data = string;"),
        ])
        .unwrap();
    assert_eq!(
        (
            resolved_edges(&db),
            db.relation("import_cycle").map_or(0, |rows| rows.len())
        ),
        (
            [
                ("app.ts", "box.ts"),
                ("app.ts", "panel.ts"),
                ("app.ts", "data.ts"),
                ("box.ts", "app.ts"),
                ("panel.ts", "app.ts"),
                ("data.ts", "app.ts"),
            ]
            .into(),
            2
        )
    );
}

#[test]
fn typescript_module_extensions_resolve_explicit_imports_and_type_only_edges() {
    let registry = ExtractorRegistry::with_builtins();
    for (back_edge, cycles) in [
        ("import './app.mjs';", 2),
        ("import type { App } from './app.mjs';", 0),
    ] {
        let db = registry
            .extract_memory_files(&[
                (
                    "app.mts",
                    "import './worker.cjs'; export type App = string;",
                ),
                ("worker.cts", back_edge),
                ("entry.ts", "import './app'; import './worker';"),
            ])
            .unwrap();
        assert_eq!(
            (
                resolved_edges(&db),
                db.relation("import_cycle").map_or(0, |rows| rows.len())
            ),
            (
                [("app.mts", "worker.cts"), ("worker.cts", "app.mts")].into(),
                cycles
            ),
            "{back_edge}"
        );
    }
}

#[test]
fn extensionless_imports_skip_explicit_only_and_native_targets() {
    let db = ExtractorRegistry::with_builtins()
        .extract_memory_files(&[
            (
                "tsconfig.json",
                r#"{"compilerOptions":{"paths":{"@panel":["./common/panel","./ui/panel"]}}}"#,
            ),
            (
                "app.ts",
                "import '@panel'; import './worker'; import './native';",
            ),
            ("common/panel.mjs", ""),
            ("ui/panel.ts", ""),
            ("worker.cjs", ""),
            ("native/mod.rs", ""),
            (
                "entry.js",
                "import './common/panel.mjs'; import './worker.cjs';",
            ),
        ])
        .unwrap();
    assert_eq!(
        resolved_edges(&db),
        [
            ("app.ts", "ui/panel.ts"),
            ("entry.js", "common/panel.mjs"),
            ("entry.js", "worker.cjs"),
        ]
        .into()
    );
}

#[test]
fn imports_above_root_do_not_resolve_to_local_files_or_hide_alias_fallbacks() {
    let config = r#"{"compilerOptions":{"paths":{
        "@panel": ["../common/leaf", "./src/ui/panel"],
        "@outside": ["../src/ui/panel"],
        "@*": ["./fallback/*"]
    }}}"#;
    let db = ExtractorRegistry::with_builtins()
        .extract_memory_files(&[
            ("tsconfig.json", config),
            ("common/start.ts", "import '../../src/ui/panel.js';"),
            ("src/ui/panel.ts", "import '../../common/start';"),
            ("common/leaf.ts", ""),
            ("app.ts", "import '@panel';"),
            ("other.ts", "import '@outside';"),
            ("fallback/outside.ts", ""),
        ])
        .unwrap();
    assert_eq!(
        (
            resolved_edges(&db),
            db.relation("import_cycle").map_or(0, |rows| rows.len())
        ),
        (
            [
                ("app.ts", "src/ui/panel.ts"),
                ("src/ui/panel.ts", "common/start.ts"),
            ]
            .into(),
            0
        )
    );
}

#[test]
fn tsconfig_paths_normalizes_parent_segments_after_wildcard_expansion() {
    let config = r#"{"compilerOptions":{"paths":{"@pkg/*":["./src/*/../panel"]}}}"#;
    let db = ExtractorRegistry::with_builtins()
        .extract_memory_files(&[
            ("tsconfig.json", config),
            ("common/start.ts", "import '@pkg/a/b';"),
            ("src/panel.ts", ""),
            ("src/a/panel.ts", ""),
        ])
        .unwrap();
    assert_eq!(
        resolved_edges(&db),
        [("common/start.ts", "src/a/panel.ts")].into()
    );
}

#[test]
fn tsconfig_paths_selects_one_pattern_before_probing_targets() {
    let config = r#"{"compilerOptions":{"paths":{
        "@ui/*/button": ["./legacy/*/button"],
        "@ui/list/*": ["./missing/*", "./current/*"],
        "@ui/list/icon": ["./missing/icon"],
        "@ui/*": ["./fallback/*"]
    }}}"#;
    let db = ExtractorRegistry::with_builtins()
        .extract_memory_files(&[
            ("tsconfig.json", config),
            (
                "app.ts",
                "import '@ui/list/button'; import '@ui/list/icon'; import '@ui/list/title';",
            ),
            ("current/button.ts", ""),
            ("current/icon.ts", ""),
            ("legacy/list/button.ts", ""),
            ("fallback/list/title.ts", ""),
        ])
        .unwrap();
    assert_eq!(
        resolved_edges(&db),
        [("app.ts", "current/button.ts")].into()
    );
}

#[test]
fn tsconfig_paths_breaks_prefix_ties_in_declaration_order() {
    let registry = ExtractorRegistry::with_builtins();
    for (patterns, expected) in [
        (
            r#""@ui/*/tab":["./specific"], "@ui/*":["./general"]"#,
            "specific.ts",
        ),
        (
            r#""@ui/*":["./general"], "@ui/*/tab":["./specific"]"#,
            "general.ts",
        ),
    ] {
        let config = format!(r#"{{"compilerOptions":{{"paths":{{{patterns}}}}}}}"#);
        let db = registry
            .extract_memory_files(&[
                ("tsconfig.json", &config),
                ("app.ts", "import '@ui/list/tab';"),
                ("general.ts", ""),
                ("specific.ts", ""),
            ])
            .unwrap();
        assert_eq!(resolved_edges(&db), [("app.ts", expected)].into());
    }
}

#[test]
fn bare_js_ts_packages_do_not_link_to_identically_named_workspace_files() {
    let registry = ExtractorRegistry::with_builtins();
    for (entry, config) in [
        ("app.ts", "{}"),
        (
            "app.js",
            r#"{"compilerOptions":{"paths":{"@app/*":["./src/*"]}}}"#,
        ),
    ] {
        let db = registry
            .extract_memory_files(&[
                ("tsconfig.json", config),
                (entry, "import 'src/panel.js';"),
                ("src/panel.js", "import '../app';"),
            ])
            .unwrap();
        assert_eq!(
            (
                resolved_edges(&db),
                db.relation("import_cycle").map_or(0, |rows| rows.len())
            ),
            ([("src/panel.js", entry)].into(), 0),
            "{entry}"
        );
    }
}

#[test]
fn tsconfig_paths_takes_precedence_over_coincidental_file_names() {
    let db = ExtractorRegistry::with_builtins()
        .extract_memory_files(&[
            (
                "tsconfig.json",
                r#"{"compilerOptions":{"paths":{
                    "alias.ts": ["./actual.ts"],
                    "missing.ts": ["./absent.ts"]
                }}}"#,
            ),
            ("app.ts", "import 'alias.ts'; import 'missing.ts';"),
            ("alias.ts", "import './app';"),
            ("missing.ts", "import './app';"),
            ("actual.ts", ""),
        ])
        .unwrap();
    assert_eq!(
        resolved_edges(&db),
        [
            ("app.ts", "actual.ts"),
            ("alias.ts", "app.ts"),
            ("missing.ts", "app.ts"),
        ]
        .into()
    );
    assert!(db.relation("import_cycle").is_none_or(|r| r.is_empty()));
}

#[test]
fn tsconfig_paths_miss_does_not_hide_native_module_resolution() {
    let db = ExtractorRegistry::with_builtins()
        .extract_memory_files(&[
            ("tsconfig.json", r#"{"compilerOptions":{"baseUrl":"."}}"#),
            ("src/lib.rs", "use crate::model::Item;"),
            ("src/model.rs", "pub struct Item;"),
        ])
        .unwrap();
    assert_eq!(resolved_edges(&db), [("src/lib.rs", "src/model.rs")].into());
}

#[test]
fn tsconfig_paths_inherits_options_before_applying_base_url() {
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    std::fs::create_dir(root.join("config")).unwrap();
    std::fs::create_dir(root.join("mapped")).unwrap();
    std::fs::write(
        root.join("config/base.json"),
        r#"{"compilerOptions":{"paths":{"*":["./mapped/*"],"old":["./legacy"]}}}"#,
    )
    .unwrap();
    std::fs::write(root.join("app.ts"), "import 'widget'; import 'old';").unwrap();
    std::fs::write(root.join("config/legacy.ts"), "").unwrap();
    std::fs::write(root.join("mapped/widget.ts"), "").unwrap();
    let registry = ExtractorRegistry::with_builtins();
    for options in [
        r#"{"baseUrl":"."}"#,
        r#"{"paths":{"widget":["./mapped/widget"]}}"#,
    ] {
        std::fs::write(
            root.join("tsconfig.json"),
            format!(r#"{{"extends":"./config/base.json","compilerOptions":{options}}}"#),
        )
        .unwrap();
        let out = registry
            .extract_paths(
                root,
                &[],
                None,
                &ExtractOptions {
                    use_cache: false,
                    ..ExtractOptions::default()
                },
            )
            .unwrap();
        assert_eq!(
            resolved_edges(&out.db),
            [("app.ts", "mapped/widget.ts")].into()
        );
    }
}

#[test]
fn extracts_tsconfig_aliases_and_import_resolved_in_workspace() {
    use lawgiver_core::facts::{FactValue, REL_IMPORT_CYCLE, REL_IMPORT_RESOLVED};
    let dir =
        std::env::temp_dir().join(format!("lawgiver_tsconfig_aliases_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src/ui")).expect("mkdir src/ui");
    std::fs::create_dir_all(dir.join("common")).expect("mkdir common");
    std::fs::write(
        dir.join("tsconfig.json"),
        r#"{
          /* Bundler mode */
          "compilerOptions": {
            "paths": {
              "@/*": ["./src/*"],
              "@common/*": ["./common/*"],
              "@exact/err": ["./common/err.ts"],
            },
          },
        }"#,
    )
    .expect("write tsconfig");
    std::fs::write(
        dir.join("src/ui/page.ts"),
        "import { err } from '@exact/err';\nexport const load = () => import('@common/util');\n",
    )
    .expect("write page.ts");
    std::fs::write(
        dir.join("common/util.ts"),
        "import { load } from '@/ui/page';\nexport const u = load;\n",
    )
    .expect("write util.ts");
    std::fs::write(dir.join("common/err.ts"), "export const err = 1;\n").expect("write err.ts");

    let registry = ExtractorRegistry::with_builtins();
    let out = registry
        .extract_paths(
            &dir,
            &[],
            None,
            &ExtractOptions {
                use_cache: false,
                law_demands: Some(vec![LawDemand {
                    lang: None,
                    relations: BTreeSet::from(["import_resolved".into()]),
                    ..LawDemand::default()
                }]),
                ..ExtractOptions::default()
            },
        )
        .expect("extract workspace");

    let resolved: BTreeSet<(String, String)> = out
        .db
        .relation(REL_IMPORT_RESOLVED)
        .expect("import_resolved facts")
        .iter()
        .filter_map(|t| match (t.first(), t.get(1)) {
            (Some(FactValue::Sym(a)), Some(FactValue::Sym(b))) => Some((
                out.db.interner.resolve(*a).to_owned(),
                out.db.interner.resolve(*b).to_owned(),
            )),
            _ => None,
        })
        .collect();

    assert!(resolved.contains(&("src/ui/page.ts".into(), "common/err.ts".into())));
    assert!(resolved.contains(&("src/ui/page.ts".into(), "common/util.ts".into())));
    assert!(resolved.contains(&("common/util.ts".into(), "src/ui/page.ts".into())));
    assert_eq!(
        (
            resolved.len(),
            out.db.relation("scc").map_or(0, |r| r.len()),
            out.db.relation(REL_IMPORT_CYCLE).map_or(0, |r| r.len())
        ),
        (3, 0, 0)
    );
    let cycles = registry
        .extract_paths(
            &dir,
            &[],
            None,
            &ExtractOptions {
                use_cache: false,
                law_demands: Some(vec![LawDemand {
                    relations: [REL_IMPORT_CYCLE.to_owned()].into(),
                    ..LawDemand::default()
                }]),
                ..ExtractOptions::default()
            },
        )
        .unwrap();
    assert!(cycles
        .db
        .relation(REL_IMPORT_CYCLE)
        .is_some_and(|c| c.len() == 2));
    assert!(cycles.db.relation(REL_IMPORT_RESOLVED).is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn git_base_data_uses_the_union_of_consumer_paths() {
    use crate::RelationPathFilter;
    use lawgiver_core::facts::REL_GIT_BASE_DATA_VALUE;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    let git = |args: &[&str]| {
        let output = std::process::Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    git(&["init"]);
    let files = [
        ("first.json", r#"{"key":"old"}"#),
        ("second.toml", "key = 'old'"),
        ("other.yaml", "key: old"),
    ];
    for (path, body) in files {
        std::fs::write(root.join(path), body).unwrap();
    }
    git(&["add", "."]);
    git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "commit",
        "-m",
        "base",
    ]);
    // Settle the snapshot and leave enough unchanged files for a single-file patch.
    let settled = SystemTime::now() - Duration::from_secs(10);
    for (path, body) in files
        .into_iter()
        .chain([("a.json", "{}"), ("b.json", "{}")])
    {
        let file = root.join(path);
        std::fs::write(&file, body.replace("old", "current")).unwrap();
        std::fs::File::options()
            .write(true)
            .open(file)
            .unwrap()
            .set_modified(settled)
            .unwrap();
    }

    let demand = |path: &'static str| LawDemand {
        relations: BTreeSet::from([REL_FILE.into(), REL_GIT_BASE_DATA_VALUE.into()]),
        relation_filters: BTreeMap::from([(
            REL_GIT_BASE_DATA_VALUE.into(),
            RelationPathFilter {
                fingerprint: format!("exact:{path}"),
                matcher: Arc::new(move |file| file == path),
            },
        )]),
        ..LawDemand::default()
    };
    let registry = ExtractorRegistry::with_builtins();
    let storage = tempfile::tempdir().unwrap();
    let cache = lawgiver_core::cache::FlatCache::for_repo(storage.path(), root);
    let extract = |demands: Vec<LawDemand>, use_cache| {
        let opts = ExtractOptions {
            use_cache,
            collect_timings: true,
            law_demands: Some(demands),
            ..ExtractOptions::default()
        };
        let out = registry
            .extract_paths(root, &[], Some(&cache), &opts)
            .unwrap();
        let rows = out
            .db
            .relation(REL_GIT_BASE_DATA_VALUE)
            .into_iter()
            .flatten()
            .map(|row| {
                (
                    row[0].display(&out.db.interner),
                    row[2].display(&out.db.interner),
                )
            })
            .collect::<BTreeSet<_>>();
        (rows, out.timings)
    };
    let requested = vec![demand("first.json"), demand("second.toml")];
    let expected = BTreeSet::from([
        ("first.json".into(), "old".into()),
        ("second.toml".into(), "old".into()),
    ]);
    assert_eq!(extract(requested.clone(), false).0, expected);
    assert_eq!(extract(requested.clone(), true).0, expected);
    let (hit, timings) = extract(requested.clone(), true);
    assert!(timings.iter().any(|t| t.name == "extract.decode_snapshot"));
    assert_eq!(hit, expected);
    std::fs::write(root.join("other.yaml"), "key: edited_again").unwrap();
    let (patched, timings) = extract(requested.clone(), true);
    assert!(timings.iter().any(|t| t.name == "extract.patch_merge"));
    assert_eq!(patched, expected);

    let mut all = expected;
    all.insert(("other.yaml".into(), "old".into()));
    let unrestricted = LawDemand {
        relations: BTreeSet::from([REL_GIT_BASE_DATA_VALUE.into()]),
        ..LawDemand::default()
    };
    for consumer in [unrestricted, LawDemand::default()] {
        let mut demands = requested.clone();
        demands.push(consumer);
        assert_eq!(extract(demands, false).0, all);
    }
}

#[test]
fn extracts_git_base_data_value_for_changed_jsonc_config() {
    use lawgiver_core::facts::{FactValue, REL_DATA_VALUE, REL_GIT_BASE_DATA_VALUE};
    let dir = std::env::temp_dir().join(format!("lawgiver_base_data_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");

    let run_git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(&dir)
            .status()
            .expect("run git");
        assert!(status.success(), "git {:?} failed", args);
    };

    run_git(&["init"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);

    std::fs::write(
        dir.join(".oxlintrc.json"),
        "{\n  // committed baseline\n  \"rules\": {\n    \"no-eval\": \"error\",\n  },\n}\n",
    )
    .expect("write base config");
    run_git(&["add", ".oxlintrc.json"]);
    run_git(&["commit", "-m", "baseline"]);

    // Downgrade rule in working tree.
    std::fs::write(
        dir.join(".oxlintrc.json"),
        "{\n  // weakened locally\n  \"rules\": {\n    \"no-eval\": \"warn\",\n  },\n}\n",
    )
    .expect("write modified config");

    let registry = ExtractorRegistry::with_builtins();
    let out = registry
        .extract_paths(
            &dir,
            &[],
            None,
            &ExtractOptions {
                use_cache: false,
                law_demands: Some(vec![LawDemand {
                    lang: None,
                    relations: BTreeSet::from(["data_value".into(), "git_base_data_value".into()]),
                    ..LawDemand::default()
                }]),
                ..ExtractOptions::default()
            },
        )
        .expect("extract git base data");

    let has_base = out
        .db
        .relation(REL_GIT_BASE_DATA_VALUE)
        .expect("git_base_data_value")
        .iter()
        .any(|t| {
            matches!(
                (t.first(), t.get(1), t.get(2)),
                (Some(FactValue::Sym(f)), Some(FactValue::Sym(k)), Some(FactValue::Sym(v)))
                    if out.db.interner.resolve(*f) == ".oxlintrc.json"
                        && out.db.interner.resolve(*k) == "rules.no-eval"
                        && out.db.interner.resolve(*v) == "error"
            )
        });
    let has_curr = out
        .db
        .relation(REL_DATA_VALUE)
        .expect("data_value")
        .iter()
        .any(|t| {
            matches!(
                (t.first(), t.get(1), t.get(2)),
                (Some(FactValue::Sym(f)), Some(FactValue::Sym(k)), Some(FactValue::Sym(v)))
                    if out.db.interner.resolve(*f) == ".oxlintrc.json"
                        && out.db.interner.resolve(*k) == "rules.no-eval"
                        && out.db.interner.resolve(*v) == "warn"
            )
        });

    assert!(
        has_base,
        "expected committed baseline error in git_base_data_value"
    );
    assert!(has_curr, "expected modified warn in data_value");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_files_prunes_excluded_dir_subtrees_without_over_pruning() {
    let dir = std::env::temp_dir().join(format!("lawgiver_dir_prune_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src").join("keep")).expect("src/keep");
    std::fs::create_dir_all(dir.join("release").join("nested")).expect("release/nested");
    std::fs::create_dir_all(dir.join("extensions").join("vs").join("dist"))
        .expect("extensions/vs/dist");

    std::fs::write(
        dir.join("src").join("keep").join("app.ts"),
        "export const x = 1;",
    )
    .expect("write app.ts");
    std::fs::write(
        dir.join("src").join("keep").join("generated.ts"),
        "export const g = 1;",
    )
    .expect("write generated.ts");
    std::fs::write(
        dir.join("release").join("nested").join("bundle.js"),
        "console.log(1);",
    )
    .expect("write bundle.js");
    std::fs::write(
        dir.join("extensions")
            .join("vs")
            .join("dist")
            .join("out.js"),
        "console.log(2);",
    )
    .expect("write out.js");

    let excludes = vec![
        "release/**".to_owned(),
        "extensions/**/dist/**".to_owned(),
        "src/*/generated.ts".to_owned(),
    ];
    let exclude_set = crate::build_globset(&excludes).expect("exclude_set");
    let dir_prune_set = crate::build_dir_prune_globset(&excludes).expect("dir_prune_set");

    assert!(dir_prune_set.is_match("release"));
    assert!(dir_prune_set.is_match("extensions/vs/dist"));
    assert!(!dir_prune_set.is_match("src"));
    assert!(!dir_prune_set.is_match("src/keep"));

    let collected = crate::collect_files_with_walk(&dir, &[], &exclude_set, &dir_prune_set)
        .expect("collect")
        .files;
    let rels: Vec<&str> = collected.iter().map(|c| c.rel_path.as_str()).collect();
    assert_eq!(rels, vec!["src/keep/app.ts"]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn workspace_snapshot_invalidates_on_rapid_edit_and_file_add() {
    let dir = std::env::temp_dir().join(format!("lawgiver_ws_snap_{}", std::process::id()));
    let cache_dir =
        std::env::temp_dir().join(format!("lawgiver_ws_snap_cache_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&cache_dir);
    std::fs::create_dir_all(dir.join("src")).expect("create src");
    std::fs::write(
        dir.join("src").join("a.ts"),
        "export function alpha() { return 1; }\n",
    )
    .expect("write a.ts");

    let registry = ExtractorRegistry::with_builtins();
    let cache = lawgiver_core::cache::FlatCache::for_repo(&cache_dir, &dir);
    let opts = ExtractOptions::default();

    let first = registry
        .extract_paths(&dir, &[], Some(&cache), &opts)
        .expect("first extract");
    assert_eq!(first.files_scanned, 1);
    assert!(first.db.interner.get("alpha").is_some());

    // Rapid same-second edit must never return stale snapshot facts.
    std::fs::write(
        dir.join("src").join("a.ts"),
        "export function beta() { return 2; }\n",
    )
    .expect("overwrite a.ts");
    let second = registry
        .extract_paths(&dir, &[], Some(&cache), &opts)
        .expect("second extract");
    assert_eq!(second.files_scanned, 1);
    assert!(
        second.db.interner.get("beta").is_some(),
        "rapid edit must invalidate snapshot and expose new symbol"
    );
    assert!(
        second.db.interner.get("alpha").is_none(),
        "stale symbol from overwritten file must not leak"
    );

    // Adding a new file must also invalidate the snapshot.
    std::fs::write(
        dir.join("src").join("b.ts"),
        "export function gamma() { return 3; }\n",
    )
    .expect("write b.ts");
    let third = registry
        .extract_paths(&dir, &[], Some(&cache), &opts)
        .expect("third extract");
    assert_eq!(third.files_scanned, 2);
    assert!(third.db.interner.get("gamma").is_some());

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[test]
fn cached_git_status_validates_and_invalidates_soundly() {
    let dir = std::env::temp_dir().join(format!("lawgiver_git_snap_test_{}", std::process::id()));
    let cache_dir =
        std::env::temp_dir().join(format!("lawgiver_git_snap_cache_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&cache_dir);
    std::fs::create_dir_all(dir.join("src")).expect("create src");
    std::fs::create_dir_all(dir.join(".lawgiver").join("laws")).expect("create .lawgiver/laws");
    std::fs::write(dir.join("src").join("a.ts"), "export const a = 1;\n").expect("write a.ts");
    std::fs::write(dir.join(".lawgiver").join("laws").join("a.dl"), "// law\n")
        .expect("write a.dl");

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(&dir)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test User"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "initial"]);

    let exclude = crate::build_globset(&[]).expect("exclude");
    let prune = crate::build_dir_prune_globset(&[]).expect("prune");
    let walk = crate::collect_files_with_walk(&dir, &[], &exclude, &prune).expect("walk");
    assert!(walk.skipped_dirs.iter().any(|d| d == ".lawgiver"));

    let extras = crate::git_index::find_unignored_extras(&dir, &walk).expect("find extras");
    let cached = crate::git_index::build_cached_git_status(&dir, &walk, extras, false, b"", None)
        .expect("build cached git status");
    assert!(
        cached
            .unignored_extra_roots
            .iter()
            .any(|r| r == ".lawgiver"),
        "non-gitignored .lawgiver must be tracked in unignored_extra_roots"
    );
    assert!(crate::git_index::validate_cached_git_status(
        &dir,
        &cached,
        &walk,
        false,
        u64::MAX
    ));
    // Demanding unified diff when cached status did not include it must miss.
    assert!(!crate::git_index::validate_cached_git_status(
        &dir,
        &cached,
        &walk,
        true,
        u64::MAX
    ));

    // Adding an untracked file inside skipped-but-unignored `.lawgiver` must invalidate.
    let new_law = dir.join(".lawgiver").join("laws").join("b.dl");
    std::fs::write(&new_law, "// new\n").expect("write b.dl");
    assert!(!crate::git_index::validate_cached_git_status(
        &dir,
        &cached,
        &walk,
        false,
        u64::MAX
    ));
    std::fs::remove_file(&new_law).expect("remove b.dl");
    assert!(crate::git_index::validate_cached_git_status(
        &dir,
        &cached,
        &walk,
        false,
        u64::MAX
    ));

    // Modifying `.git/index` via `git add` must invalidate even if candidate_files look unchanged.
    std::fs::write(dir.join("src").join("a.ts"), "export const a = 2;\n").expect("edit a.ts");
    run_git(&["add", "src/a.ts"]);
    assert!(!crate::git_index::validate_cached_git_status(
        &dir,
        &cached,
        &walk,
        false,
        u64::MAX
    ));

    // Full extract_paths roundtrip with git_changed_file demand must reflect live git state.
    let registry = ExtractorRegistry::with_builtins();
    let cache = lawgiver_core::cache::FlatCache::for_repo(&cache_dir, &dir);
    let mut demanded = std::collections::BTreeSet::new();
    demanded.insert(lawgiver_core::facts::REL_GIT_CHANGED_FILE.to_owned());
    let opts = ExtractOptions {
        law_demands: Some(vec![LawDemand {
            relations: demanded,
            lang: None,
            ..LawDemand::default()
        }]),
        ..ExtractOptions::default()
    };
    let out1 = registry
        .extract_paths(&dir, &[], Some(&cache), &opts)
        .expect("extract staged change");
    assert!(
        out1.db
            .relation(lawgiver_core::facts::REL_GIT_CHANGED_FILE)
            .map_or(0, |r| r.len())
            >= 1,
        "staged edit to src/a.ts must produce git_changed_file"
    );

    run_git(&["commit", "-q", "-m", "update a"]);
    let out2 = registry
        .extract_paths(&dir, &[], Some(&cache), &opts)
        .expect("extract clean after commit");
    assert_eq!(
        out2.db
            .relation(lawgiver_core::facts::REL_GIT_CHANGED_FILE)
            .map_or(0, |r| r.len()),
        0,
        "committing staged edit must clear git_changed_file"
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[test]
fn demand_skips_unrequested_work_on_cache_misses_and_hits() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[derive(Default)]
    struct Probe {
        emits: Vec<String>,
        visits: AtomicUsize,
        builds: AtomicUsize,
        call_builds: AtomicUsize,
    }

    impl Extractor for Probe {
        fn id(&self) -> &str {
            "probe"
        }
        fn version(&self) -> &str {
            "1"
        }
        fn domain(&self) -> lawgiver_core::facts::RelationDomain {
            lawgiver_core::facts::RelationDomain::Code
        }
        fn language(&self) -> &str {
            "probe"
        }
        fn extensions(&self) -> &[String] {
            &[]
        }
        fn matches_path(&self, path: &str) -> bool {
            path.ends_with(".probe")
        }
        fn emits(&self) -> &[String] {
            &self.emits
        }
        fn extract(
            &self,
            input: &ExtractInput<'_>,
            sink: &mut FactSink<'_>,
        ) -> Result<(), CoreError> {
            self.visits.fetch_add(1, Ordering::Relaxed);
            sink.push("file", || {
                vec![RawValue::str(input.rel_path), RawValue::str("probe")]
            });
            sink.push("line_count", || {
                vec![RawValue::str(input.rel_path), RawValue::int(1)]
            });
            for name in ["found", "unused"] {
                sink.push_call(name, || {
                    self.call_builds.fetch_add(1, Ordering::Relaxed);
                    vec![
                        RawValue::str(input.rel_path),
                        RawValue::int(1),
                        RawValue::int(1),
                        RawValue::str(name),
                        RawValue::bool(false),
                    ]
                });
            }
            if sink.wants("def") {
                self.builds.fetch_add(1, Ordering::Relaxed);
                sink.push("def", || {
                    vec![
                        RawValue::str(input.rel_path),
                        RawValue::int(1),
                        RawValue::int(1),
                        RawValue::str("found"),
                    ]
                });
            }
            Ok(())
        }
    }

    let repo = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let cache = lawgiver_core::cache::FlatCache::for_repo(dir.path(), repo.path());
    let target = repo.path().join("a.probe");
    std::fs::write(&target, "found").unwrap();
    let mut registry = ExtractorRegistry::with_builtins();
    let probe = Arc::new(Probe {
        emits: ["file", "def", "line_count", "call"]
            .map(String::from)
            .into(),
        ..Probe::default()
    });
    registry.register_builtin(probe.clone());
    let run = |rel: &str| {
        let opts = ExtractOptions {
            law_demands: Some(vec![LawDemand {
                relations: [rel.to_owned()].into(),
                callee_filter: (rel == "call").then(|| crate::RelationPathFilter {
                    fingerprint: "found".into(),
                    matcher: Arc::new(|name| name == "found"),
                }),
                ..LawDemand::default()
            }]),
            ..ExtractOptions::default()
        };
        registry
            .extract_paths(
                repo.path(),
                std::slice::from_ref(&target),
                Some(&cache),
                &opts,
            )
            .unwrap()
    };
    let counts = || {
        (
            probe.visits.load(Ordering::Relaxed),
            probe.builds.load(Ordering::Relaxed),
        )
    };
    let skipped = run("comment");
    let metadata = run("file");
    let first = run("line_count");
    let hit = run("line_count");
    assert_eq!(
        (
            skipped.files_scanned,
            metadata.files_scanned,
            first.cache_stats.misses,
            hit.cache_stats.hits,
            counts()
        ),
        (0, 1, 1, 1, (1, 0))
    );
    let expanded = run("def");
    assert_eq!(expanded.db.relation("def").unwrap().len(), 1);
    assert_eq!(
        (
            run("def").cache_stats.hits,
            run("line_count").cache_stats.hits,
            counts()
        ),
        (1, 1, (2, 1))
    );
    let calls = run("call");
    assert_eq!(
        (
            calls.db.relation("call").unwrap().len(),
            run("call").cache_stats.hits,
            probe.call_builds.load(Ordering::Relaxed),
        ),
        (1, 1, 1)
    );
}

#[test]
fn test_context_cache_distinguishes_site_demands_for_files_and_workspaces() {
    use lawgiver_core::extractor::TestContextSites as Sites;

    let registry = ExtractorRegistry::with_builtins();
    let repo = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let cache = lawgiver_core::cache::FlatCache::for_repo(dir.path(), repo.path());
    let target = repo.path().join("a.rs");
    std::fs::write(&target, "fn run() {\n  emit(\"x\");\n  obj.step();\n}").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&target)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH)
        .unwrap();
    let run = |paths: &[std::path::PathBuf], sites| {
        let opts = ExtractOptions {
            law_demands: Some(vec![LawDemand {
                relations: ["test_context".to_owned()].into(),
                test_context_sites: sites,
                ..LawDemand::default()
            }]),
            ..ExtractOptions::default()
        };
        let out = registry
            .extract_paths(repo.path(), paths, Some(&cache), &opts)
            .unwrap();
        let positions = out
            .db
            .relation("test_context")
            .unwrap()
            .iter()
            .map(|row| {
                (
                    row[1].display(&out.db.interner),
                    row[2].display(&out.db.interner),
                )
            })
            .collect::<BTreeSet<_>>();
        (positions, out.cache_stats.hits)
    };
    for paths in [std::slice::from_ref(&target), &[]] {
        let (calls, _) = run(paths, Sites::CALLS);
        assert_eq!(calls, [("2".into(), "3".into())].into());
        let (methods, _) = run(paths, Sites::METHODS);
        assert_eq!(methods, [("3".into(), "3".into())].into());
        assert_eq!(run(paths, Sites::ALL).0.len(), 4);
        assert_eq!(run(paths, Sites::CALLS), (calls, 1));
    }
}

#[test]
fn planned_cache_isolates_callee_filters_and_respects_language() {
    let registry = ExtractorRegistry::with_builtins();
    let repo = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let cache = lawgiver_core::cache::FlatCache::for_repo(dir.path(), repo.path());
    let target = repo.path().join("a.ts");
    std::fs::write(&target, "first(); second();").unwrap();
    let run = |callee: Option<&'static str>| {
        let opts = ExtractOptions {
            law_demands: Some(vec![
                LawDemand {
                    lang: Some("ts".into()),
                    relations: ["call".to_owned()].into(),
                    callee_filter: callee.map(|name| crate::RelationPathFilter {
                        fingerprint: name.into(),
                        matcher: std::sync::Arc::new(move |s| s == name),
                    }),
                    ..LawDemand::default()
                },
                LawDemand {
                    lang: Some("rust".into()),
                    relations: ["call".to_owned(), "line_count".to_owned()].into(),
                    ..LawDemand::default()
                },
            ]),
            ..ExtractOptions::default()
        };
        let out = registry
            .extract_paths(
                repo.path(),
                std::slice::from_ref(&target),
                Some(&cache),
                &opts,
            )
            .unwrap();
        let mut calls: Vec<_> = out
            .db
            .relation("call")
            .unwrap()
            .iter()
            .map(|row| row[3].display(&out.db.interner))
            .collect();
        calls.sort();
        assert_eq!(out.db.relation_names(), ["call", "file"]);
        (calls, out.cache_stats.hits)
    };
    assert_eq!(run(Some("first")), (vec!["first".into()], 0));
    assert_eq!(run(None), (vec!["first".into(), "second".into()], 0));
    assert_eq!(run(Some("second")), (vec!["second".into()], 0));
    assert_eq!(run(Some("first")), (vec!["first".into()], 1));
}

#[test]
fn relation_path_filters_prune_unmatched_files_and_relations() {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    let dir = std::env::temp_dir().join(format!("lawgiver_rel_filter_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join("tests")).unwrap();
    std::fs::write(dir.join("package.json"), r#"{"name":"app"}"#).unwrap();
    std::fs::write(dir.join("other.json"), r#"{"big":[1,2,3]}"#).unwrap();
    std::fs::write(dir.join("src/a.ts"), "foo('hello');\n").unwrap();
    std::fs::write(dir.join("tests/a.test.ts"), "bar('world');\n").unwrap();

    let registry = ExtractorRegistry::with_builtins();
    let json_filter = crate::RelationPathFilter {
        fingerprint: "exact:package.json".into(),
        matcher: Arc::new(|p: &str| p == "package.json"),
    };
    let ts_src_filter = crate::RelationPathFilter {
        fingerprint: "sw:src/".into(),
        matcher: Arc::new(|p: &str| p.starts_with("src/")),
    };
    let opts = ExtractOptions {
        use_cache: false,
        law_demands: Some(vec![
            LawDemand {
                lang: Some("json".into()),
                relations: BTreeSet::from(["data_scalar".into(), "file".into()]),
                relation_filters: BTreeMap::from([("data_scalar".into(), json_filter)]),
                ..LawDemand::default()
            },
            LawDemand {
                lang: Some("ts".into()),
                relations: BTreeSet::from(["call".into(), "string_lit".into()]),
                relation_filters: BTreeMap::from([("string_lit".into(), ts_src_filter)]),
                ..LawDemand::default()
            },
        ]),
        ..ExtractOptions::default()
    };

    let out = registry
        .extract_paths(&dir, &[], None, &opts)
        .expect("extract with relation filters");

    // Unfiltered `file` still sees other.json (via FileFactOnly without parsing data_scalar).
    let file_rel = out.db.relation("file").expect("file relation");
    let file_paths: Vec<String> = file_rel
        .iter()
        .map(|row| row[0].display(&out.db.interner))
        .collect();
    assert!(file_paths.iter().any(|p| p == "package.json"));
    assert!(file_paths.iter().any(|p| p == "other.json"));

    // Filtered `data_scalar` only extracts package.json, never other.json.
    let scalar_rel = out.db.relation("data_scalar").expect("data_scalar");
    let scalar_paths: Vec<String> = scalar_rel
        .iter()
        .map(|row| row[0].display(&out.db.interner))
        .collect();
    assert!(scalar_paths.iter().all(|p| p == "package.json"));
    assert!(!scalar_paths.is_empty());

    // Filtered `string_lit` keeps src/a.ts and prunes tests/a.test.ts while `call` keeps both.
    let lit_rel = out.db.relation("string_lit").expect("string_lit");
    let lit_paths: Vec<String> = lit_rel
        .iter()
        .map(|row| row[0].display(&out.db.interner))
        .collect();
    assert!(lit_paths.iter().all(|p| p == "src/a.ts"));
    assert!(!lit_paths.is_empty());

    let call_rel = out.db.relation("call").expect("call");
    let call_paths: Vec<String> = call_rel
        .iter()
        .map(|row| row[0].display(&out.db.interner))
        .collect();
    assert!(call_paths.iter().any(|p| p == "src/a.ts"));
    assert!(call_paths.iter().any(|p| p == "tests/a.test.ts"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn direct_emission_keeps_filtered_source_rows_without_a_raw_copy() {
    let ext = RustExtractor::new();
    let input = ExtractInput {
        rel_path: "api.rs",
        abs_path: Path::new("api.rs"),
        source: "fn run() { let x = 1; keep(x); skip(); }",
        content_hash: "",
    };
    let demand = [LawDemand {
        relations: ["source_read".into(), "call".into()].into(),
        callee_filter: Some(crate::RelationPathFilter {
            fingerprint: "keep".into(),
            matcher: std::sync::Arc::new(|name| name == "keep"),
        }),
        ..LawDemand::default()
    }];
    let plan = crate::ExtractionPlan::new(Some(&demand));
    let file = plan.for_file(&ext, input.rel_path);
    let mut rows = crate::FactDatabase::new();
    let raw = file.extract(&ext, &input, Some(&mut rows)).unwrap();
    rows.finalize();
    assert_eq!(
        (raw.len(), rows.relation_names()),
        (0, vec!["call", "file", "source_read"])
    );
    let calls = rows.relation("call").unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls.iter().next().unwrap()[3].display(&rows.interner),
        "keep"
    );
}

#[test]
fn source_demand_skips_collection_and_separates_fact_families() {
    let mut sink = FactSink::new(&|relation| relation == "call");
    let emits = [
        "file".into(),
        "call".into(),
        "source_mention".into(),
        "source_body".into(),
    ];
    assert!(!crate::source::produce_only(
        "api.rs",
        "rust",
        &mut sink,
        &emits,
        |_| { panic!("ordinary demand must not enter source collection") }
    ));
    let mut coverage = FactSink::new(&|relation| relation == "source_body");
    assert!(crate::source::produce_only(
        "api.ts",
        "ts",
        &mut coverage,
        &emits,
        |demand| {
            assert!(demand.bodies());
            assert!(!demand.locals && !demand.flow && !demand.symbols && !demand.references);
            crate::source::Unit::default()
        }
    ));
    let mut mentions = FactSink::new(&|relation| relation == "source_mention");
    assert!(crate::source::produce_only(
        "api.ts",
        "ts",
        &mut mentions,
        &emits,
        |demand| {
            assert!(demand.references && !demand.symbols && !demand.bodies());
            crate::source::Unit::default()
        }
    ));
    let files = [
        ("api.rs", "pub fn api() { let x = 1; work(x); } fn work(x: i32) {}"),
        ("api.ts", "export function api() { const x = 1; work(x); } function work(x: number) {}"),
        ("api.c", "static void work(int x) {} void api(void) { int x = 1; work(x); }"),
        ("api.h", "static void work(int x) {} void api() { int x = 1; work(x); }"),
        ("Api.cs", "public class Api { public void Run() { int x = 1; Work(x); } private void Work(int x) {} }"),
        ("Api.scala", "object Api { def run(): Unit = { val x = 1; work(x) }; private def work(x: Int): Unit = {} }"),
    ];
    let registry = ExtractorRegistry::with_builtins();
    let select = |name: &str| {
        registry
            .extract_memory_files_for_demands(
                &files,
                Some(&[LawDemand {
                    relations: [name.to_owned()].into(),
                    ..LawDemand::default()
                }]),
            )
            .unwrap()
    };
    let ordinary = select("call");
    assert_eq!(ordinary.relation_names(), ["call", "file"]);
    for name in ["source_read", "source_successor"] {
        let db = select(name);
        assert_eq!(db.relation_names(), ["file", name]);
        assert_eq!(db.relation(name).unwrap().len(), files.len());
    }
    let graph = select("source_reference");
    let full = registry.extract_memory_files(&files).unwrap();
    let edges = |db: &lawgiver_core::facts::FactDatabase| -> BTreeSet<Vec<String>> {
        db.relation("source_reference")
            .unwrap()
            .iter()
            .map(|row| row.iter().map(|v| v.display(&db.interner)).collect())
            .collect()
    };
    assert_eq!(edges(&graph), edges(&full));
    assert!(edges(&graph).len() >= files.len());
    for &name in lawgiver_core::facts::SOURCE_RELATIONS
        .iter()
        .chain(&["source_coverage"])
    {
        let rows = |db: &lawgiver_core::facts::FactDatabase| -> BTreeSet<Vec<String>> {
            db.relation(name)
                .unwrap()
                .iter()
                .map(|row| row.iter().map(|v| v.display(&db.interner)).collect())
                .collect()
        };
        let expected = rows(&full);
        assert!(expected.len() >= files.len(), "{name}");
        assert_eq!(rows(&select(name)), expected, "{name}");
    }
}

#[test]
fn source_body_coverage_is_independent_of_other_consumers() {
    let files = [
        ("api.ts", "export function api() { eval('run()'); }"),
        ("api.rs", "pub fn api() { let x = some_macro!(); }"),
        ("lib.ts", "export function good() { return 1; }"),
    ];
    let registry = ExtractorRegistry::with_builtins();
    let complete = |db: &lawgiver_core::facts::FactDatabase| {
        db.relation("source_body")
            .unwrap()
            .iter()
            .map(|r| (r[0].display(&db.interner), r[2] == FactValue::Bool(true)))
            .collect::<BTreeSet<_>>()
    };
    let full = complete(&registry.extract_memory_files(&files).unwrap());
    assert_eq!(full.iter().filter(|(_, ok)| *ok).count(), 1);
    for relation in ["source_entry", "source_read", "source_body"] {
        let db = registry
            .extract_memory_files_for_demands(
                &files,
                Some(&[LawDemand {
                    relations: [relation.into(), "source_body".into()].into(),
                    ..LawDemand::default()
                }]),
            )
            .unwrap();
        assert_eq!(complete(&db), full, "{relation}");
    }
}

#[test]
fn source_links_follow_unchanged_callers_and_partial_scans_abstain() {
    use std::time::{Duration, SystemTime};
    let root = tempfile::tempdir().unwrap();
    let storage = tempfile::tempdir().unwrap();
    let cache = lawgiver_core::cache::FlatCache::for_repo(storage.path(), root.path());
    let registry = ExtractorRegistry::with_builtins();
    let opts = ExtractOptions {
        law_demands: Some(vec![LawDemand {
            relations: lawgiver_core::facts::SOURCE_RELATIONS
                .iter()
                .copied()
                .chain(["source_reference", "source_coverage"])
                .map(String::from)
                .collect(),
            ..LawDemand::default()
        }]),
        ..ExtractOptions::default()
    };
    let write = |name: &str, text: &str| {
        let path = root.path().join(name);
        std::fs::write(&path, text).unwrap();
        let file = std::fs::File::options().write(true).open(path).unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(10))
            .unwrap();
    };
    write("lib.rs", "mod child; fn work() {}");
    write("child.rs", "pub fn api() { super::work(); }");
    // Editing Body.cs must rebuild the ambiguous Foo group, even if interner order changes.
    write("Extra.cs", "class Other { int Foo() { return 0; } }");
    let fixtures = [
        ("body.rs", "fn f() { let n = 1; f(); consume(n); }"),
        (
            "body.ts",
            "export function run(){ const n = 1; run(); consume(n); }",
        ),
        (
            "body.js",
            "export function go(){ const n = 1; go(); consume(n); }",
        ),
        (
            "body.c",
            "static int foo(void){ int n = 1; return foo() + n; }",
        ),
        (
            "body.cpp",
            "static int foo(){ int n = 1; return foo() + n; }",
        ),
        (
            "Body.cs",
            "class Body { int Foo(){ int n = 1; return Foo() + n; } }",
        ),
        (
            "Body.scala",
            "object Body { def foo(): Int = { val n = 1; foo() + n } }",
        ),
    ];
    for (name, source) in fixtures {
        write(name, source);
    }
    let scan = |targets: &[std::path::PathBuf]| {
        registry
            .extract_paths(root.path(), targets, Some(&cache), &opts)
            .unwrap()
    };
    let compare = || {
        let cached = scan(&[]);
        let cold = registry
            .extract_paths(root.path(), &[], None, &opts)
            .unwrap();
        assert_eq!(db_signature(&cached.db), db_signature(&cold.db));
        cached
    };
    let linked = compare();
    for (name, _) in fixtures {
        for &rel in lawgiver_core::facts::SOURCE_RELATIONS
            .iter()
            .chain(&["source_reference", "source_coverage"])
        {
            assert!(
                linked
                    .db
                    .relation(rel)
                    .unwrap()
                    .iter()
                    .any(|r| r[0].as_str(&linked.db.interner) == Some(name)),
                "{name} {rel}"
            );
        }
    }
    let edges = linked.db.relation("source_reference").unwrap();
    assert!(edges
        .iter()
        .any(|r| r[0].as_str(&linked.db.interner) == Some("child.rs")
            && r[2].as_str(&linked.db.interner) == Some("lib.rs")));
    let partial = scan(&[root.path().join("lib.rs")]);
    let hit = scan(&[root.path().join("lib.rs")]);
    assert_eq!(hit.cache_stats.hits, 1);
    assert_eq!(db_signature(&hit.db), db_signature(&partial.db));
    assert_eq!(
        partial
            .db
            .relation("source_coverage")
            .unwrap()
            .iter()
            .next()
            .unwrap()[1],
        FactValue::Bool(false)
    );
    write("lib.rs", "mod child; fn something_else() {}");
    let patched = compare();
    assert_eq!(patched.cache_stats.misses, 1);
    assert!(patched
        .db
        .relation("source_reference")
        .unwrap()
        .iter()
        .all(|r| r[2].as_str(&patched.db.interner) != Some("lib.rs")));
    write("lib.rs", "mod child; fn work() {}");
    assert_eq!(compare().cache_stats.misses, 1);
    std::fs::rename(root.path().join("child.rs"), root.path().join("other.rs")).unwrap();
    let renamed = compare();
    assert_eq!(renamed.cache_stats.misses, 1);
    assert!(renamed
        .db
        .relation("source_reference")
        .unwrap()
        .iter()
        .any(|r| r[0].as_str(&renamed.db.interner) == Some("other.rs")));
    for (name, source) in fixtures {
        write(
            name,
            &source
                .replace(" n ", " newer ")
                .replace("(n)", "(newer)")
                .replace("+ n", "+ newer"),
        );
        assert_eq!(compare().cache_stats.misses, 1, "edit {name}");
        std::fs::remove_file(root.path().join(name)).unwrap();
        assert_eq!(compare().cache_stats.misses, 0, "remove {name}");
        write(name, source);
        assert_eq!(compare().cache_stats.misses, 1, "add {name}");
    }
}

fn db_signature(db: &lawgiver_core::facts::FactDatabase) -> BTreeMap<String, Vec<Vec<String>>> {
    let mut out = BTreeMap::new();
    for (name, rel) in db.relations() {
        if rel.is_empty() {
            continue;
        }
        let mut rows: Vec<Vec<String>> = rel
            .iter()
            .map(|row| row.iter().map(|v| v.display(&db.interner)).collect())
            .collect();
        rows.sort();
        out.insert(name.clone(), rows);
    }
    out
}

#[test]
fn incremental_snapshot_patch_matches_cold_extract_across_edit_import_add_delete() {
    use std::time::{Duration, SystemTime};
    let ts_ns = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("lawgiver-inc-snap-{ts_ns}"));
    let cache_dir = std::env::temp_dir().join(format!("lawgiver-inc-snap-cache-{ts_ns}"));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&cache_dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();

    // Seed 6 files with mtime in the past so snapshot safe_cutoff accepts unchanged files immediately.
    let past = SystemTime::now() - Duration::from_secs(10);
    let write_with_mtime = |path: &std::path::Path, body: &str, mtime: SystemTime| {
        std::fs::write(path, body).unwrap();
        let f = std::fs::File::options().write(true).open(path).unwrap();
        f.set_modified(mtime).unwrap();
    };
    for (name, body) in [
        (
            "src/a.ts",
            "import { b } from './b';\nexport function a() { return b(); }\n",
        ),
        ("src/b.ts", "export function b() { return foo(); }\n"),
        ("src/c.ts", "export function c() { return 1; }\n"),
        ("src/d.ts", "export function d() { return 2; }\n"),
        ("src/e.ts", "export function e() { return 3; }\n"),
        ("src/f.ts", "export function f() { return 4; }\n"),
    ] {
        write_with_mtime(&dir.join(name), body, past);
    }

    let registry = ExtractorRegistry::with_builtins();
    let cache = lawgiver_core::cache::FlatCache::for_repo(&cache_dir, &dir);
    let demands = vec![LawDemand {
        lang: Some("ts".into()),
        relations: BTreeSet::from([
            "file".into(),
            "call".into(),
            "call_site".into(),
            "import".into(),
            "import_resolved".into(),
            "import_cycle".into(),
            "scc".into(),
            "repo_file".into(),
            "dir_entry_count".into(),
            "source_reference".into(),
            "source_coverage".into(),
            "source_successor".into(),
            "source_binding".into(),
        ]),
        ..LawDemand::default()
    }];
    let cached_opts = ExtractOptions {
        use_cache: true,
        law_demands: Some(demands.clone()),
        ..ExtractOptions::default()
    };
    let cold_opts = ExtractOptions {
        use_cache: false,
        law_demands: Some(demands),
        ..ExtractOptions::default()
    };

    let initial = registry
        .extract_paths(&dir, &[], Some(&cache), &cached_opts)
        .unwrap();
    assert_eq!(initial.files_scanned, 6);

    // 1. Body-only edit (no import change) -> incremental patch reuses SCC and matches cold.
    write_with_mtime(
        &dir.join("src/b.ts"),
        "export function b() { return bar(); }\n",
        SystemTime::now() - Duration::from_secs(5),
    );
    let patched1 = registry
        .extract_paths(&dir, &[], Some(&cache), &cached_opts)
        .unwrap();
    let cold1 = registry.extract_paths(&dir, &[], None, &cold_opts).unwrap();
    assert_eq!(patched1.files_scanned, cold1.files_scanned);
    assert_eq!(patched1.files_skipped, cold1.files_skipped);
    assert_eq!(patched1.languages_seen, cold1.languages_seen);
    assert_eq!(db_signature(&patched1.db), db_signature(&cold1.db));
    assert_eq!(patched1.cache_stats.misses, 1);
    assert_eq!(patched1.db.relation("call_site").unwrap().len(), 2);

    // 2. Import edit creating a cycle (a <-> b) -> SCC recomputed and matches cold.
    write_with_mtime(
        &dir.join("src/b.ts"),
        "import { a } from './a';\nexport function b() { return a(); }\n",
        SystemTime::now() - Duration::from_secs(4),
    );
    let patched2 = registry
        .extract_paths(&dir, &[], Some(&cache), &cached_opts)
        .unwrap();
    let cold2 = registry.extract_paths(&dir, &[], None, &cold_opts).unwrap();
    assert_eq!(db_signature(&patched2.db), db_signature(&cold2.db));
    assert!(patched2
        .db
        .relation("import_cycle")
        .is_some_and(|r| !r.is_empty()));

    // 3. Add a new file -> repo_file, dir_entry_count, files_scanned updated.
    write_with_mtime(
        &dir.join("src/g.ts"),
        "export function g() { return baz(); }\n",
        SystemTime::now() - Duration::from_secs(3),
    );
    let patched3 = registry
        .extract_paths(&dir, &[], Some(&cache), &cached_opts)
        .unwrap();
    let cold3 = registry.extract_paths(&dir, &[], None, &cold_opts).unwrap();
    assert_eq!(patched3.files_scanned, 7);
    assert_eq!(db_signature(&patched3.db), db_signature(&cold3.db));

    // 4. Delete a file -> stale facts evicted and matches cold.
    std::fs::remove_file(dir.join("src/g.ts")).unwrap();
    let patched4 = registry
        .extract_paths(&dir, &[], Some(&cache), &cached_opts)
        .unwrap();
    let cold4 = registry.extract_paths(&dir, &[], None, &cold_opts).unwrap();
    assert_eq!(patched4.files_scanned, 6);
    assert_eq!(db_signature(&patched4.db), db_signature(&cold4.db));

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[test]
fn incremental_git_status_patch_tracks_dirty_and_revert_without_drift() {
    use std::process::Command;
    use std::time::{Duration, SystemTime};

    let unique = format!("lawgiver_inc_git_{}", std::process::id());
    let dir = std::env::temp_dir().join(&unique);
    let cache_dir = std::env::temp_dir().join(format!("{unique}_cache"));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&cache_dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&dir)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_git(&["init"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);
    run_git(&["config", "core.autocrlf", "false"]);

    let orig_b = "export function b() { return 1; }\n";
    let files = [
        ("src/a.ts", "export function a() { return 0; }\n"),
        ("src/b.ts", orig_b),
        ("src/c.ts", "export function c() { return 2; }\n"),
        ("src/d.ts", "export function d() { return 3; }\n"),
        ("src/e.ts", "export function e() { return 4; }\n"),
    ];
    for (rel, body) in &files {
        std::fs::write(dir.join(rel), body).unwrap();
    }
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "init"]);

    // Backdate working tree and `.git` metadata so `safe_cutoff` is immediately satisfied.
    let settled = SystemTime::now() - Duration::from_secs(20);
    fn backdate_tree(root: &std::path::Path, ts: SystemTime) {
        if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    backdate_tree(&p, ts);
                } else if let Ok(f) = std::fs::File::options().write(true).open(&p) {
                    let _ = f.set_modified(ts);
                }
            }
        }
    }
    backdate_tree(&dir, settled);

    let registry = ExtractorRegistry::with_builtins();
    let cache = lawgiver_core::cache::FlatCache::for_repo(&cache_dir, &dir);
    let demands = vec![LawDemand {
        lang: None,
        relations: BTreeSet::from(["file".into(), "git_changed_file".into()]),
        ..LawDemand::default()
    }];

    let cached_opts = ExtractOptions {
        use_cache: true,
        law_demands: Some(demands.clone()),
        ..ExtractOptions::default()
    };
    let cold_opts = ExtractOptions {
        use_cache: false,
        law_demands: Some(demands),
        ..ExtractOptions::default()
    };

    // Cold seed: clean working tree -> no `git_changed_file` rows.
    let seed = registry
        .extract_paths(&dir, &[], Some(&cache), &cached_opts)
        .unwrap();
    assert!(seed
        .db
        .relation("git_changed_file")
        .is_none_or(|r| r.is_empty()));

    // 1. Real content edit on tracked `src/b.ts` -> clean -> dirty (`M`) via in-process patch.
    std::fs::write(dir.join("src/b.ts"), "export function b() { return 99; }\n").unwrap();
    std::fs::File::options()
        .write(true)
        .open(dir.join("src/b.ts"))
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(10))
        .unwrap();
    let dirty_patched = registry
        .extract_paths(&dir, &[], Some(&cache), &cached_opts)
        .unwrap();
    let dirty_cold = registry.extract_paths(&dir, &[], None, &cold_opts).unwrap();
    let dirty_rows = dirty_patched
        .db
        .relation("git_changed_file")
        .expect("git_changed_file present");
    assert_eq!(dirty_rows.len(), 1);
    assert_eq!(
        dirty_patched
            .db
            .interner
            .resolve(match dirty_rows.iter().next().unwrap()[0] {
                lawgiver_core::facts::FactValue::Sym(s) => s,
                _ => panic!("expected sym"),
            }),
        "src/b.ts"
    );
    assert_eq!(
        dirty_rows.len(),
        dirty_cold.db.relation("git_changed_file").unwrap().len()
    );

    // 2. Revert `src/b.ts` back to exact HEAD bytes -> dirty -> clean (`git_changed_file` empty).
    std::fs::write(dir.join("src/b.ts"), orig_b).unwrap();
    std::fs::File::options()
        .write(true)
        .open(dir.join("src/b.ts"))
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(5))
        .unwrap();
    let clean_patched = registry
        .extract_paths(&dir, &[], Some(&cache), &cached_opts)
        .unwrap();
    let clean_cold = registry.extract_paths(&dir, &[], None, &cold_opts).unwrap();
    assert!(clean_patched
        .db
        .relation("git_changed_file")
        .is_none_or(|r| r.is_empty()));
    assert!(clean_cold
        .db
        .relation("git_changed_file")
        .is_none_or(|r| r.is_empty()));

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[test]
fn merge_result_does_not_depend_on_arrival_order() {
    let file = |index: usize| {
        // Some files are skipped, as for paths that no extractor handles.
        (index != 2 && index != 5).then(|| FileFacts {
            path: format!("f{index}.rs"),
            language: if index.is_multiple_of(2) {
                "rust"
            } else {
                "ts"
            }
            .to_owned(),
            extractor_id: String::new(),
            extractor_version: String::new(),
            content_hash: String::new(),
            facts: vec![RawFact::new(
                REL_FILE,
                vec![
                    RawValue::str(format!("f{index}.rs")),
                    RawValue::str("shared"),
                ],
            )],
        })
    };
    let merge = |order: &[usize]| {
        let (sender, receiver) = std::sync::mpsc::channel();
        for &index in order {
            sender
                .send((
                    index,
                    file(index).map(|f| FileRows::new(f, crate::FactDatabase::new())),
                ))
                .expect("receiver is alive");
        }
        drop(sender);
        let merged = merge_in_file_order(&receiver);
        let rows: Vec<Vec<FactValue>> = merged
            .db
            .relation(REL_FILE)
            .expect("file relation")
            .iter()
            .map(<[FactValue]>::to_vec)
            .collect();
        let symbols: Vec<String> = (0..merged.db.interner.len() as u32)
            .map(|id| merged.db.interner.resolve(SymbolId(id)).to_owned())
            .collect();
        (rows, symbols, merged.files_scanned, merged.languages)
    };

    let in_order = merge(&[0, 1, 2, 3, 4, 5, 6]);
    // Ids follow first use in file order, as if every fact were pushed into one database.
    assert_eq!(
        in_order.1,
        ["f0.rs", "shared", "f1.rs", "f3.rs", "f4.rs", "f6.rs"]
    );
    assert_eq!(in_order.0.len(), 5);
    assert_eq!(merge(&[6, 5, 4, 3, 2, 1, 0]), in_order);
    assert_eq!(merge(&[3, 0, 6, 2, 1, 5, 4]), in_order);
}
