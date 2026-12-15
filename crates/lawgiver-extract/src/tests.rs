use std::collections::BTreeSet;
use std::path::Path;

use lawgiver_core::extractor::{ExtractInput, Extractor};
use lawgiver_core::facts::{relation_spec, RELATION_CATALOG};

use crate::hook::{extract_hook_payload, hook_extractor_info};
use crate::json_facts::JsonExtractor;
use crate::rust::RustExtractor;
use crate::text::TextExtractor;
use crate::toml_facts::TomlExtractor;
use crate::treesitter::{CExtractor, CSharpExtractor, CppExtractor, ScalaExtractor};
use crate::ts::TsExtractor;
use crate::yaml_facts::YamlExtractor;
use crate::{builtin_capability_matrix, ExtractOptions, ExtractorRegistry, LawDemand};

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
        let facts = ext
            .extract(&ExtractInput {
                rel_path,
                abs_path: Path::new(rel_path),
                source,
                content_hash: "test",
            })
            .expect("extract sample");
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
fn builtin_extractors_match_declared_emits_and_relation_catalog() {
    let rust_sample = r#"
// a normal comment
pub use crate::inner::*;
use std::fmt;
mod child;

#[allow(dead_code)]
const LIMIT: usize = 10;

pub struct Sample {
pub value: usize,
}

pub async fn run() -> () {
let label = "hello";
println!("{}", label);
for _ in 0..2 {
    let _ = helper(label);
    let _ = label.len();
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
    assert_extractor_coverage(&RustExtractor::new(), "src/lib.rs", &[rust_sample]);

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
return <Button kind="primary">{label}</Button>;
}

it.skip("ignored case", () => {
render([]);
});
"#;
    assert_extractor_coverage(&TsExtractor::new(), "src/App.tsx", &[ts_sample]);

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
    assert_extractor_coverage(&CExtractor::new(), "src/widget.c", &[c_sample]);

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
    assert_extractor_coverage(&CppExtractor::new(), "src/service.cpp", &[cpp_sample]);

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
    assert_extractor_coverage(&CSharpExtractor::new(), "src/Demo.cs", &[csharp_sample]);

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
    assert_extractor_coverage(&ScalaExtractor::new(), "src/Demo.scala", &[scala_sample]);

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
            "defaults: &base\n  timeout: 10\nitems:\n  - one\n  - two\n",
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
    let hook_db = extract_hook_payload(
        r#"{"hookEventName":"PreToolUse","toolName":"powershell","workingDirectory":".","sessionId":"s1","sessionEdited":["src/lib.rs"],"sessionTestRun":[{"command":"cargo test","status":"ok"}],"toolArgs":{"command":"git status | sh && eval \"echo ok\"","path":"src/lib.rs"}}"#,
        None,
    )
    .expect("hook extract");
    let hook_observed: BTreeSet<&str> = hook_db.relation_names().into_iter().collect();
    assert_eq!(hook_observed, hook_declared);
    for rel in &hook_observed {
        assert!(relation_spec(rel).is_some());
    }
}

#[test]
fn capability_matrix_covers_every_catalog_relation_and_surfaces_gaps() {
    let matrix = builtin_capability_matrix();
    assert_eq!(matrix.domains.len(), 5);
    assert_eq!(matrix.extractors.len(), 11);
    assert_eq!(matrix.relations.len(), RELATION_CATALOG.len());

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
    let dir =
        std::env::temp_dir().join(format!("lawgiver-extract-filter-{}", std::process::id()));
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
fn extracts_tsconfig_aliases_and_import_resolved_in_workspace() {
    use lawgiver_core::facts::{FactValue, REL_IMPORT_CYCLE, REL_IMPORT_RESOLVED};
    let dir = std::env::temp_dir().join(format!(
        "lawgiver_tsconfig_aliases_{}",
        std::process::id()
    ));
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
    std::fs::write(dir.join("common/err.ts"), "export const err = 1;\n")
        .expect("write err.ts");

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
    assert!(out
        .db
        .relation(REL_IMPORT_CYCLE)
        .is_some_and(|c| c.len() == 2));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn extracts_git_base_data_value_for_changed_jsonc_config() {
    use lawgiver_core::facts::{FactValue, REL_DATA_VALUE, REL_GIT_BASE_DATA_VALUE};
    let dir = std::env::temp_dir().join(format!(
        "lawgiver_base_data_{}",
        std::process::id()
    ));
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
                    relations: BTreeSet::from([
                        "data_value".into(),
                        "git_base_data_value".into(),
                    ]),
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

    assert!(has_base, "expected committed baseline error in git_base_data_value");
    assert!(has_curr, "expected modified warn in data_value");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_files_prunes_excluded_dir_subtrees_without_over_pruning() {
    let dir = std::env::temp_dir().join(format!(
        "lawgiver_dir_prune_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src").join("keep")).expect("src/keep");
    std::fs::create_dir_all(dir.join("release").join("nested")).expect("release/nested");
    std::fs::create_dir_all(dir.join("extensions").join("vs").join("dist"))
        .expect("extensions/vs/dist");

    std::fs::write(dir.join("src").join("keep").join("app.ts"), "export const x = 1;")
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
        dir.join("extensions").join("vs").join("dist").join("out.js"),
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
    let dir = std::env::temp_dir().join(format!(
        "lawgiver_ws_snap_{}",
        std::process::id()
    ));
    let cache_dir = std::env::temp_dir().join(format!(
        "lawgiver_ws_snap_cache_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&cache_dir);
    std::fs::create_dir_all(dir.join("src")).expect("create src");
    std::fs::write(dir.join("src").join("a.ts"), "export function alpha() { return 1; }\n")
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
    std::fs::write(dir.join("src").join("a.ts"), "export function beta() { return 2; }\n")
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
    std::fs::write(dir.join("src").join("b.ts"), "export function gamma() { return 3; }\n")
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
    let dir = std::env::temp_dir().join(format!(
        "lawgiver_git_snap_test_{}",
        std::process::id()
    ));
    let cache_dir = std::env::temp_dir().join(format!(
        "lawgiver_git_snap_cache_{}",
        std::process::id()
    ));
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

    let cached = crate::git_index::build_cached_git_status(&dir, &walk, false, b"", None)
        .expect("build cached git status");
    assert!(
        cached.unignored_extra_roots.iter().any(|r| r == ".lawgiver"),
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
fn relation_path_filters_prune_unmatched_files_and_relations() {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    let dir = std::env::temp_dir().join(format!(
        "lawgiver_rel_filter_{}",
        std::process::id()
    ));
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
            },
            LawDemand {
                lang: Some("ts".into()),
                relations: BTreeSet::from(["call".into(), "string_lit".into()]),
                relation_filters: BTreeMap::from([("string_lit".into(), ts_src_filter)]),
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
