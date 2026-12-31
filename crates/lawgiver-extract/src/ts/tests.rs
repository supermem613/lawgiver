use super::*;
use crate::tests::ExtractAll;
use lawgiver_core::facts::RawFact;
use std::path::Path;

#[test]
fn import_sites_preserve_each_request_kind_before_edge_deduplication() {
    let facts = TsExtractor::new()
        .extract_all(&ExtractInput {
            rel_path: "a.ts",
            abs_path: Path::new("a.ts"),
            source:
                "import type { T } from './p';\n  export * from './p';\ntype A = import('./p').T;",
            content_hash: "test",
        })
        .unwrap();
    let sites: Vec<_> = facts
        .iter()
        .filter(|f| f.relation == "import_site")
        .collect();
    let expected = [(1, 1, "type"), (2, 3, "value"), (3, 10, "type")].map(|(line, col, kind)| {
        RawFact::new(
            "import_site",
            vec![
                RawValue::str("a.ts"),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str("./p"),
                RawValue::str(kind),
            ],
        )
    });
    assert_eq!(sites, expected.iter().collect::<Vec<_>>());
}

#[test]
fn imported_call_preserves_named_imports_and_exact_call_sites() {
    let ext = TsExtractor::new();
    for path in ["service.ts", "service.test.js"] {
        let input = ExtractInput {
            rel_path: path,
            abs_path: Path::new(path),
            source: "ipc.handle(); desktop['openExternal']();\n\
                     import { ipcMain as ipc, shell as desktop } from 'electron';\n\
                     import { StoredSessionSchema as session, run } from './schema';\n\
                     session.safeParse(data); run();\n\
                     desktop[key](); other.desktop.openExternal();",
            content_hash: "test",
        };
        let facts = ext.extract_all(&input).unwrap();
        let rows: Vec<_> = facts
            .iter()
            .filter(|f| f.relation == "imported_call")
            .collect();
        let expected = [
            (1, 1, "electron", "ipcMain", "ipc", "handle"),
            (1, 15, "electron", "shell", "desktop", "openExternal"),
            (
                4,
                1,
                "./schema",
                "StoredSessionSchema",
                "session",
                "safeParse",
            ),
            (4, 26, "./schema", "run", "run", ""),
        ]
        .map(|(line, col, spec, imported, local, member)| {
            RawFact::new(
                "imported_call",
                vec![
                    RawValue::str(path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(spec),
                    RawValue::str(imported),
                    RawValue::str(local),
                    RawValue::str(member),
                    RawValue::bool(path == "service.test.js"),
                ],
            )
        });
        assert_eq!(rows, expected.iter().collect::<Vec<_>>());
        crate::tests::assert_needed_facts_match_full_extraction(&ext, &input, &facts);
    }
}

#[test]
fn imported_call_excludes_non_values_and_shadowed_receivers_only_in_their_scope() {
    let input = ExtractInput {
        rel_path: "ui.ts",
        abs_path: Path::new("ui.ts"),
        source: r#"import { client as api, type Stub } from 'lib';
import type { Other } from 'types';
import defaultApi, * as ns from 'other';
Stub.send(); Other(); defaultApi(); ns.send();
api.start();
function local(api) { api.send(); }
const f = ({ api }) => api.send();
{ const nested = () => api.send(); let api = local; }
function hoist() { api.send(); if (ok) { var api = local; } }
{ api(); function api() {} }
try {} catch (api) { api.send(); }
const factory = function api() { api(); };
const model = class api { read() { api.send(); } };
function real() { api.finish(); }
"#,
        content_hash: "test",
    };
    let facts = TsExtractor::new().extract_all(&input).unwrap();
    let sites: Vec<_> = facts
        .iter()
        .filter(|f| f.relation == "imported_call")
        .map(|f| (f.args[1].clone(), f.args[6].clone()))
        .collect();
    assert_eq!(
        sites,
        [
            (RawValue::int(5), RawValue::str("start")),
            (RawValue::int(14), RawValue::str("finish")),
        ]
    );
}

#[test]
fn imported_call_distinguishes_type_names_from_value_bindings() {
    let input = ExtractInput {
        rel_path: "model.ts",
        abs_path: Path::new("model.ts"),
        source: r#"import { fetch as client } from './api';
type client = { value: number };
client();
function read<client>() { client(); }
enum Choice { client = 1, next = client.valueOf() }
{ class client {} client.open(); }
function make(ctor: new (client: number) => object) { client(); }
function invoke(fn: { (client: number): void }) { client(); }
"#,
        content_hash: "test",
    };
    let facts = TsExtractor::new().extract_all(&input).unwrap();
    let lines: Vec<_> = facts
        .iter()
        .filter(|f| f.relation == "imported_call")
        .map(|f| f.args[1].clone())
        .collect();
    assert_eq!(lines, [3, 4, 7, 8].map(RawValue::int));
}

#[test]
fn imported_call_keeps_parameter_defaults_outside_body_declarations() {
    let input = ExtractInput {
        rel_path: "defaults.js",
        abs_path: Path::new("defaults.js"),
        source: r#"import { api } from 'lib';
function f(x = api()) {
    var api;
    api();
}
const g = (x = api.read()) => { const api = x; api.read(); };
function h(x = api(), api) { api(); }"#,
        content_hash: "test",
    };
    let facts = TsExtractor::new().extract_all(&input).unwrap();
    let lines: Vec<_> = facts
        .iter()
        .filter(|f| f.relation == "imported_call")
        .map(|f| f.args[1].clone())
        .collect();
    assert_eq!(lines, [RawValue::int(2), RawValue::int(6)]);
}

#[test]
fn stale_flow_cache_is_rebuilt_and_keeps_process_spawn() {
    let repo = tempfile::tempdir().unwrap();
    let storage = tempfile::tempdir().unwrap();
    let cache = lawgiver_core::cache::FlatCache::for_repo(storage.path(), repo.path());
    let path = repo.path().join("api.ts");
    let source = "import { spawn } from 'node:child_process'; export function api() { const p = spawn('tool'); while (true) {} return p; } export function each(items) { for (const item of items) {} }";
    std::fs::write(&path, source).unwrap();
    let registry = crate::ExtractorRegistry::with_builtins();
    let scan = || {
        registry
            .extract_paths(
                repo.path(),
                std::slice::from_ref(&path),
                Some(&cache),
                &crate::ExtractOptions::default(),
            )
            .unwrap()
    };
    let hash = crate::hash_bytes(source.as_bytes());
    let ext = TsExtractor::new();
    let mut previous = crate::FileFacts {
        path: "api.ts".into(),
        language: "ts".into(),
        extractor_id: ext.id().into(),
        extractor_version: "10".into(),
        content_hash: hash,
        facts: ext
            .extract_all(&ExtractInput {
                rel_path: "api.ts",
                abs_path: &path,
                source,
                content_hash: "",
            })
            .unwrap(),
    };
    // The previous collector did not emit a binding for a for-of declaration.
    previous
        .facts
        .retain(|fact| fact.relation != "source_binding" || fact.args[6] != RawValue::str("item"));
    cache.put(&previous).unwrap();
    let fresh = scan();
    assert_eq!(fresh.cache_stats.misses, 1);
    let warm = scan();
    assert_eq!(warm.cache_stats.hits, 1);
    for db in [fresh.db, warm.db] {
        assert_eq!(db.relation(REL_PROCESS_SPAWN).unwrap().len(), 1);
        let bindings = db.relation("source_binding").unwrap();
        assert!(bindings
            .iter()
            .any(|row| row[6].as_str(&db.interner) == Some("item")));
        let edges = db.relation("source_successor").unwrap();
        assert_eq!(edges.len(), 3);
        assert_eq!(edges.iter().filter(|edge| edge[2] == edge[3]).count(), 2);
    }
}

#[test]
fn emits_loop_call_for_iterator_callbacks_without_flagging_concurrent_map_await() {
    let ext = TsExtractor::new();
    let src = r#"
export async function run(paths: string[]) {
  const syncReads = paths.map((p) => fs.readFileSync(p, "utf8"));
  paths.forEach((p) => fs.rmSync(p));
  await Promise.all(paths.map(async (p) => await fs.promises.readFile(p, "utf8")));
  return syncReads;
}
"#;
    let facts = ext
        .extract_all(&ExtractInput {
            rel_path: "src/io.ts",
            abs_path: Path::new("src/io.ts"),
            source: src,
            content_hash: "h",
        })
        .expect("extract");

    let loop_calls: Vec<&str> = facts
        .iter()
        .filter(|f| f.relation == REL_LOOP_CALL)
        .filter_map(|f| match &f.args[3] {
            RawValue::Str(s) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    assert!(loop_calls.contains(&"fs.readFileSync"), "{loop_calls:?}");
    assert!(loop_calls.contains(&"fs.rmSync"), "{loop_calls:?}");
    assert!(
        !facts.iter().any(|f| f.relation == REL_AWAIT_IN_LOOP),
        "async map callback await is concurrent and must not emit await_in_loop"
    );
}

#[test]
fn extracts_ts_imports_suppressions_skips_globals_and_jsx() {
    let ext = TsExtractor::new();
    let src = r#"
import fs from "node:fs";
// eslint-disable-next-line no-console
export function View() {
  const api = window.api;
  fetch("https://example.com");
  return <Button className="bg-red-500 px-4">Click</Button>;
}
test.skip("broken", () => {});
"#;
    let facts = ext
        .extract_all(&ExtractInput {
            rel_path: "src/renderer/View.tsx",
            abs_path: Path::new("src/renderer/View.tsx"),
            source: src,
            content_hash: "h",
        })
        .expect("extract");

    let has_rel = |rel: &str| facts.iter().any(|f| f.relation == rel);
    assert!(has_rel(REL_IMPORT));
    assert!(has_rel(REL_SUPPRESSION));
    assert!(has_rel(REL_GLOBAL_OBJECT_MEMBER));
    assert!(has_rel(REL_JSX_ATTR));
    assert!(has_rel(REL_IGNORED_TEST));
    assert!(facts.iter().any(|f| {
        f.relation == REL_CALL && matches!(f.args.get(3), Some(RawValue::Str(s)) if s == "fetch")
    }));
}

#[test]
fn process_spawn_guard_rejects_shadowed_and_reassigned_bindings() {
    let ext = TsExtractor::new();
    let src = r#"
import { exec, type spawn } from "node:child_process";
spawn("type-only");

function arrayShadow([spawn]) {
  spawn("array-shadow");
}
function objectShadow({ spawn }) {
  spawn("object-shadow");
}

const cp = require("node:child_process");
cp["spawn"] = other;
cp.spawn("bracket-reassigned");

const computed = require("node:child_process");
computed["sp" + "awn"] = other;
computed.spawn("computed-reassigned");

const whitespace = require(" child_process ");
whitespace.spawn("not-canonical");
exec("runtime-positive");
"#;
    let facts = ext
        .extract_all(&ExtractInput {
            rel_path: "src/process-red.ts",
            abs_path: Path::new("src/process-red.ts"),
            source: src,
            content_hash: "red",
        })
        .expect("extract");
    let process_facts: Vec<&RawFact> = facts
        .iter()
        .filter(|fact| fact.relation == REL_PROCESS_SPAWN)
        .collect();

    assert_eq!(
        process_facts.len(),
        1,
        "guard must emit only the runtime-positive exec call: {process_facts:#?}"
    );
    assert!(matches!(
        process_facts[0].args.get(4),
        Some(RawValue::Str(api)) if api == "exec"
    ));
}

#[test]
fn process_spawn_relation_capabilities_resolves_only_child_process_calls() {
    let ext = TsExtractor::new();
    let src = r#"
import { spawn as launch, execSync, type exec as mixedTypeExec } from "node:child_process";
import * as cp from "child_process";
import defaultCp from "node:child_process";
import type { fork as typeFork } from "child_process";

const direct = require("child_process");
const { spawn: runSpawn, exec: runExec } = require("node:child_process");

launch("node-a");
execSync("node-b");
cp.spawnSync("node-c");
defaultCp.execFile("node-d");
direct.execFileSync("node-e");
runSpawn("node-f");
runExec("node-g");
require("child_process").fork("node-h");

const unrelated = { spawn() {} };
unrelated.spawn();
cp["spawn"]("dynamic");
launch = other;
launch("reassigned");
mixedTypeExec("mixed-type-import");
function destructuredSpawn({ spawn: launch }) {
  launch("destructured-function");
}
const destructuredArrow = ({ exec: execSync }) => execSync("destructured-arrow");
function arraySpawn([launch]) {
  launch("array-function");
}
const arrayArrow = ([execSync]) => execSync("array-arrow");
function nestedObjectSpawn({ nested: { spawn: launch } }) {
  launch("nested-object-function");
}
const nestedObjectArrow = ({ nested: { exec: execSync } }) => execSync("nested-object-arrow");
function nestedArrayObject([{ spawn: launch }]) {
  launch("nested-array-object");
}
cp['spawn'] = other;
cp.spawn("bracket-reassigned");
const dynamicKey = "spawn";
cp[dynamicKey] = other;
cp.spawn("dynamic-reassigned");
cp[dynamicKey]("dynamic-bracket-call");
const shadowed = require("child_process");
function shadow(shadowed) {
  shadowed.spawn("shadowed");
}
"#;
    let facts = ext
        .extract_all(&ExtractInput {
            rel_path: "src/process.ts",
            abs_path: Path::new("src/process.ts"),
            source: src,
            content_hash: "h",
        })
        .expect("extract");

    let process_facts: Vec<&RawFact> = facts
        .iter()
        .filter(|fact| fact.relation == REL_PROCESS_SPAWN)
        .collect();

    assert_eq!(process_facts.len(), 8, "resolved facts: {process_facts:#?}");
    let apis: Vec<&str> = process_facts
        .iter()
        .filter_map(|fact| match fact.args.get(4) {
            Some(RawValue::Str(api)) => Some(api.as_str()),
            _ => None,
        })
        .collect();
    assert!(apis.contains(&"spawn"));
    assert!(apis.contains(&"spawnSync"));
    assert!(apis.contains(&"execSync"));
    assert!(apis.contains(&"execFile"));
    assert!(apis.contains(&"execFileSync"));
    assert!(apis.contains(&"fork"));

    for fact in &process_facts {
        assert_eq!(
            fact.args.get(3),
            Some(&RawValue::Str("child_process".into()))
        );
    }

    let type_only = ext
        .extract_all(&ExtractInput {
            rel_path: "src/type-only.ts",
            abs_path: Path::new("src/type-only.ts"),
            source: r#"import type { spawn } from "child_process"; spawn("no");"#,
            content_hash: "h",
        })
        .expect("extract");
    assert!(!type_only
        .iter()
        .any(|fact| fact.relation == REL_PROCESS_SPAWN));

    let malformed = ext
        .extract_all(&ExtractInput {
            rel_path: "src/malformed.ts",
            abs_path: Path::new("src/malformed.ts"),
            source: r#"const cp = require("child_process"); cp.spawn("no");"#,
            content_hash: "h",
        })
        .expect("extract");
    assert!(malformed
        .iter()
        .any(|fact| fact.relation == REL_PROCESS_SPAWN));

    let unclosed = ext
        .extract_all(&ExtractInput {
            rel_path: "src/unclosed.ts",
            abs_path: Path::new("src/unclosed.ts"),
            source: r#"const cp = require("child_process"); cp.spawn("#,
            content_hash: "unclosed",
        })
        .expect("extract");
    assert!(!unclosed
        .iter()
        .any(|fact| fact.relation == REL_PROCESS_SPAWN));
}

#[test]
fn extracts_dynamic_literal_import_and_ts_call_args() {
    let ext = TsExtractor::new();
    let src = concat!(
        "async function load(name: string) {\n",
        "  const a = await import('./lazy-panel');\n",
        "  const b = await import(`@/features/modal`);\n",
        "  const c = await import(name);\n",
        "  fs.writeFileSync('out.json', data, -1, true, IPC.SAVE, fn());\n",
        "  return [a, b, c];\n",
        "}\n"
    );
    let facts = ext
        .extract_all(&ExtractInput {
            rel_path: "src/loader.ts",
            abs_path: Path::new("src/loader.ts"),
            source: src,
            content_hash: "dyn1",
        })
        .expect("extract");

    let imports: Vec<&str> = facts
        .iter()
        .filter(|f| f.relation == REL_IMPORT)
        .filter_map(|f| match f.args.get(1) {
            Some(RawValue::Str(s)) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    assert!(imports.contains(&"./lazy-panel"));
    assert!(imports.contains(&"@/features/modal"));
    assert_eq!(
        imports.len(),
        2,
        "non-literal dynamic import must not emit import()"
    );

    let call_args: Vec<(i64, &str, &str)> = facts
        .iter()
        .filter(|f| {
            f.relation == REL_CALL_ARG
                && f.args.get(3) == Some(&RawValue::Str("fs.writeFileSync".into()))
        })
        .filter_map(|f| match (f.args.get(4), f.args.get(5), f.args.get(6)) {
            (Some(RawValue::Int(i)), Some(RawValue::Str(k)), Some(RawValue::Str(v))) => {
                Some((*i, k.as_str(), v.as_str()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        call_args,
        vec![
            (0, "string", "out.json"),
            (1, "ident", "data"),
            (2, "int", "-1"),
            (3, "bool", "true"),
            (4, "path", "IPC.SAVE"),
            (5, "expr", "fn()"),
        ]
    );
}

#[test]
fn import_equals_tracks_external_modules_and_preserves_runtime_imports() {
    let ext = TsExtractor::new();
    let input = ExtractInput {
        rel_path: "src/app.ts",
        abs_path: Path::new("src/app.ts"),
        source: r#"
import type Types = require('./types');
import type { Shape } from './panel';
export import Panel = require('./panel');
import Local = Palette.Colors;
function load(require: (name: string) => void) { require('./other'); }
"#,
        content_hash: "test",
    };
    let facts = ext.extract_all(&input).unwrap();
    let imports: BTreeSet<_> = facts
        .iter()
        .filter_map(|f| match (f.relation.as_str(), f.args.as_slice()) {
            (REL_IMPORT | REL_IMPORT_TYPE, [_, RawValue::Str(spec)]) => {
                Some((f.relation.as_str(), spec.as_str(), ""))
            }
            (REL_IMPORT_SYMBOL, [_, RawValue::Str(spec), RawValue::Str(symbol)]) => {
                Some((REL_IMPORT_SYMBOL, spec.as_str(), symbol.as_str()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        imports,
        [
            (REL_IMPORT, "./types", ""),
            (REL_IMPORT_TYPE, "./types", ""),
            (REL_IMPORT_SYMBOL, "./types", "*"),
            (REL_IMPORT, "./panel", ""),
            (REL_IMPORT_SYMBOL, "./panel", "Shape"),
            (REL_IMPORT_SYMBOL, "./panel", "*"),
        ]
        .into()
    );
    crate::tests::assert_needed_facts_match_full_extraction(&ext, &input, &facts);
}

fn assert_loader_imports<const N: usize>(rel_path: &str, source: &str, expected: [&str; N]) {
    let ext = TsExtractor::new();
    let input = ExtractInput {
        rel_path,
        abs_path: Path::new(rel_path),
        source,
        content_hash: "test",
    };
    let facts = ext.extract_all(&input).unwrap();
    let imports: Vec<_> = facts
        .iter()
        .filter(|f| f.relation == REL_IMPORT)
        .map(|f| f.args[1].clone())
        .collect();
    assert_eq!(imports, expected.map(RawValue::str), "{source}");
    crate::tests::assert_needed_facts_match_full_extraction(&ext, &input, &facts);
}

#[test]
fn create_require_tracks_only_the_visible_node_loader() {
    assert_loader_imports(
        "app.mjs",
        r#"
import { createRequire, isBuiltin } from 'node:module';
import * as Module from 'module';
const require = createRequire(import.meta.url);
require('node:fs');
function local(require) { require = stub; require('./param'); }
{ const deferred = () => require('./late'); const require = stub; }
function hoisted() { require('./var'); if (ok) { var require; } }
function fake(createRequire) {
    const require = createRequire(import.meta.url);
    require('./fake');
}
{ const require = Module.createRequire(import.meta.url); require(`./inside`); }
const elsewhere = createRequire(other.url);
elsewhere('./wrong-base');
require.resolve('./resolve');
require(`./${name}`);
require('./extra', other);
isBuiltin('node:fs');
require('./outside');
"#,
        ["node:module", "module", "node:fs", "./inside", "./outside"],
    );
}

#[test]
fn create_require_respects_factory_aliases_and_loader_writes() {
    assert_loader_imports(
        "app.ts",
        r#"
import { createRequire as make } from 'module';
import { createRequire as mock } from 'test-double';
import type { createRequire as typed } from 'node:module';
const fake = mock(import.meta.url), erased = typed(import.meta.url);
fake('./mock');
erased('./type');
function run() {
    { var load = make(import.meta.url); }
    load('./hoisted');
    { let load = stub; load = other; load('./local'); }
    let x;
    ({ x = fallback() } = values());
    ({ load } = load('./replacement'));
    load('./after');
    var other = make(import.meta.url);
    other('./before');
    var other = stub;
    other('./redeclared');
}
const load = make(import.meta.url);
load('./outer');
"#,
        [
            "module",
            "test-double",
            "node:module",
            "./hoisted",
            "./replacement",
            "./before",
            "./outer",
        ],
    );
}

#[test]
fn create_require_accepts_inline_loads_only_from_node() {
    assert_loader_imports(
        "app.mjs",
        r#"
import Module, { createRequire as make } from 'node:module';
make(import.meta.url)('./direct');
Module.createRequire(import.meta.url)(`./default`);
function local(make) { make(import.meta.url)('./fake'); }
make(new URL('./other/index.mjs', import.meta.url))('./wrong-base');
make(import.meta.url)(name);
make(import.meta.url).resolve('./resolve');
"#,
        ["node:module", "./direct", "./default"],
    );
}

#[test]
fn create_require_loop_assignments_replace_the_hoisted_loader() {
    for head in [
        "var load of load('./items')",
        "var load in load('./items')",
        "load of load('./items')",
    ] {
        let source = format!(
            "import {{createRequire}} from 'module'; var load = createRequire(import.meta.url);
             for ({head}) {{ load('./in-loop'); }} load('./after');"
        );
        assert_loader_imports("app.mjs", &source, ["module", "./items"]);
    }
}

#[test]
fn commonjs_require_tracks_only_static_calls_to_the_loader() {
    let ext = TsExtractor::new();
    let input = ExtractInput {
        rel_path: "common/start.cjs",
        abs_path: Path::new("common/start.cjs"),
        source: r#"
const { readFile } = require('node:fs');
function local(require) { require = stub; require('./param'); }
{ const deferred = () => require('./block'); let require = stub; }
function hoisted() { require('./var'); if (ok) { var require; } }
try {} catch (require) { require('./catch'); }
host.require = stub;
host.require('./member');
require.resolve('./resolve');
require(name);
require(`./${name}`);
require('./extra', other);
const text = "require('./text')";
module.exports = require(`./panel`);
require = stub;
require('./reassigned');
"#,
        content_hash: "test",
    };
    let facts = ext.extract_all(&input).unwrap();
    let imports: Vec<_> = facts
        .iter()
        .filter(|f| f.relation == REL_IMPORT)
        .map(|f| f.args[1].clone())
        .collect();
    assert_eq!(imports, ["node:fs", "./panel"].map(RawValue::str));
    crate::tests::assert_needed_facts_match_full_extraction(&ext, &input, &facts);
}

#[test]
fn commonjs_require_distinguishes_imported_values_from_types() {
    let ext = TsExtractor::new();
    let input = ExtractInput {
        rel_path: "app.ts",
        abs_path: Path::new("app.ts"),
        source: "import { load as require } from 'lib'; require('./not-a-module');",
        content_hash: "test",
    };
    let facts = ext.extract_all(&input).unwrap();
    let specs = |facts: &[RawFact], relation: &str, index: usize| {
        facts
            .iter()
            .filter(|f| f.relation == relation)
            .map(|f| f.args[index].clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(specs(&facts, REL_IMPORT, 1), [RawValue::str("lib")]);
    assert_eq!(specs(&facts, REL_IMPORTED_CALL, 3), [RawValue::str("lib")]);
    crate::tests::assert_needed_facts_match_full_extraction(&ext, &input, &facts);

    for source in [
        "import type { require } from 'types'; require('./panel');",
        "import type require = require('types'); require('./panel');",
    ] {
        let input = ExtractInput { source, ..input };
        let facts = ext.extract_all(&input).unwrap();
        assert_eq!(
            specs(&facts, REL_IMPORT, 1),
            ["types", "./panel"].map(RawValue::str),
            "{source}"
        );
        assert_eq!(specs(&facts, REL_IMPORT_TYPE, 1), [RawValue::str("types")]);
        crate::tests::assert_needed_facts_match_full_extraction(&ext, &input, &facts);
    }
}

#[test]
fn commonjs_require_reads_the_loader_before_replacing_it() {
    for source in [
        "require = require('./loader'); require('./other');",
        "({ require } = require('./loader')); require('./other');",
    ] {
        let facts = TsExtractor::new()
            .extract_all(&ExtractInput {
                rel_path: "start.cjs",
                abs_path: Path::new("start.cjs"),
                source,
                content_hash: "test",
            })
            .unwrap();
        let imports: Vec<_> = facts
            .iter()
            .filter(|f| f.relation == REL_IMPORT)
            .map(|f| f.args[1].clone())
            .collect();
        assert_eq!(imports, [RawValue::str("./loader")], "{source}");
    }
}

#[test]
fn emits_import_type_only_for_pure_type_imports() {
    let ext = TsExtractor::new();
    let content = r#"
import type { A } from './type-only';
import { type B } from './inline-type-only';
import { type C, val } from './mixed';
import type { D } from './both';
import { run } from './both';
export type { E } from './reexport-type';
type Module = typeof import(`./template`);
type Value = import('./mixed').Value;
type Panel = import('./panel').Panel;
const panel = require('./panel');
const text = "import('./text').Type";
"#;
    let input = ExtractInput {
        rel_path: "src/app.ts",
        abs_path: Path::new("src/app.ts"),
        source: content,
        content_hash: "h",
    };
    let facts = ext.extract_all(&input).expect("extract");

    let type_only: Vec<&str> = facts
        .iter()
        .filter(|f| f.relation == lawgiver_core::facts::REL_IMPORT_TYPE)
        .filter_map(|f| match f.args.get(1) {
            Some(RawValue::Str(s)) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        type_only,
        vec![
            "./inline-type-only",
            "./reexport-type",
            "./template",
            "./type-only"
        ]
    );
    crate::tests::assert_needed_facts_match_full_extraction(&ext, &input, &facts);
}

#[test]
fn emits_defs_for_class_methods_and_ignored_tests_for_computed_or_aliased_members() {
    let ext = TsExtractor::new();
    let content = r#"
class Parser {
  constructor() {}
  readYamlFrontmatterFields(raw: string) { return raw; }
  wrapUntrusted = (s: string) => s;
}
describe["skip"]("computed", () => {});
const aliased = cond ? describe.skip : describe;
sharedTest.skip("shared", () => {});
"#;
    let facts = ext
        .extract_all(&ExtractInput {
            rel_path: "src/parser.test.ts",
            abs_path: Path::new("src/parser.test.ts"),
            source: content,
            content_hash: "h",
        })
        .expect("extract");

    let defs: Vec<&str> = facts
        .iter()
        .filter(|f| f.relation == lawgiver_core::facts::REL_DEF)
        .filter_map(|f| match f.args.get(3) {
            Some(RawValue::Str(s)) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    assert!(defs.contains(&"readYamlFrontmatterFields"), "defs={defs:?}");
    assert!(defs.contains(&"wrapUntrusted"), "defs={defs:?}");
    assert!(!defs.contains(&"constructor"), "defs={defs:?}");

    let ignored: Vec<&str> = facts
        .iter()
        .filter(|f| f.relation == lawgiver_core::facts::REL_IGNORED_TEST)
        .filter_map(|f| match f.args.get(3) {
            Some(RawValue::Str(s)) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        ignored,
        vec!["describe.skip", "describe.skip", "sharedTest.skip"]
    );
}

#[test]
fn literal_context_preserves_owner_kind_value_and_jsx_spread_presence() {
    let ext = TsExtractor::new();
    let source = concat!(
        "const help = \"Read the docs\";\n",
        "const css = { background: \"linear-red\", style: `linear-${kind}-grid` };\n",
        "greet(\"hello\");\n",
        "const plain = `complete-template`;\n",
        "const dynamicOnly = `${name}`;\n",
        "const el = <Named className=\"bg-red-500\" title={`Hello ${title}!`} />;\n",
        "const spread = <Spread {...props} />;\n",
        "(\"standalone\");\n",
        "class Banner { title = \"Welcome\"; }\n",
        "<UI.Button {...props} />;\n",
    );
    let facts = ext
        .extract_all(&ExtractInput {
            rel_path: "src/context.tsx",
            abs_path: Path::new("src/context.tsx"),
            source,
            content_hash: "literal-context",
        })
        .expect("extract");

    let context: Vec<(i64, i64, &str, &str, &str, &str)> = facts
        .iter()
        .filter(|fact| fact.relation == "literal_context")
        .filter_map(|fact| {
            match (
                &fact.args[1],
                &fact.args[2],
                &fact.args[3],
                &fact.args[4],
                &fact.args[5],
                &fact.args[6],
            ) {
                (
                    RawValue::Int(line),
                    RawValue::Int(col),
                    RawValue::Str(kind),
                    RawValue::Str(owner),
                    RawValue::Str(name),
                    RawValue::Str(value),
                ) => Some((
                    *line,
                    *col,
                    kind.as_str(),
                    owner.as_str(),
                    name.as_str(),
                    value.as_str(),
                )),
                _ => None,
            }
        })
        .collect();

    assert!(context.contains(&(1, 14, "string", "variable", "help", "Read the docs")));
    assert!(context.contains(&(2, 27, "string", "property", "background", "linear-red")));
    assert!(context.contains(&(3, 7, "string", "call", "greet", "hello")));
    assert!(context.contains(&(4, 15, "template", "variable", "plain", "complete-template")));
    assert!(context.contains(&(6, 29, "string", "jsx_attr", "className", "bg-red-500")));
    assert!(context.contains(&(8, 2, "string", "other", "", "standalone")));
    assert!(context.contains(&(9, 24, "string", "property", "title", "Welcome")));

    assert!(
        context.contains(&(2, 49, "fragment", "property", "style", "linear-")),
        "{context:?}"
    );
    assert!(
        context.contains(&(2, 63, "fragment", "property", "style", "-grid")),
        "{context:?}"
    );
    assert!(context.iter().any(|row| row.2 == "fragment"
        && row.3 == "jsx_attr"
        && row.4 == "title"
        && row.5 == "Hello "));
    assert!(context
        .iter()
        .any(|row| row.2 == "fragment" && row.3 == "jsx_attr" && row.4 == "title" && row.5 == "!"));
    assert!(
        !context
            .iter()
            .any(|row| row.3 == "variable" && row.4 == "dynamicOnly"),
        "dynamic-only templates must not infer expressions as literal values: {context:#?}"
    );

    let spreads: Vec<(i64, i64, &str)> = facts
        .iter()
        .filter(|fact| fact.relation == "jsx_spread")
        .filter_map(|fact| match (&fact.args[1], &fact.args[2], &fact.args[3]) {
            (RawValue::Int(line), RawValue::Int(col), RawValue::Str(tag)) => {
                Some((*line, *col, tag.as_str()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(spreads, vec![(7, 24, "Spread"), (10, 12, "UI.Button")]);

    assert!(facts.iter().any(|fact| fact.relation == "string_lit"
        && matches!(fact.args.get(3), Some(RawValue::Str(value)) if value == "Read the docs")));
    assert!(facts.iter().any(|fact| fact.relation == "jsx_attr"
        && matches!(fact.args.get(4), Some(RawValue::Str(name)) if name == "className")
        && matches!(fact.args.get(5), Some(RawValue::Str(value)) if value == "bg-red-500")));
}

#[test]
fn literal_context_and_jsx_spread_demand_only_emit_requested_facts() {
    let ext = TsExtractor::new();
    let input = ExtractInput {
        rel_path: "src/demand.tsx",
        abs_path: Path::new("src/demand.tsx"),
        source: "const help = \"docs\";\nconst el = <Button className=\"x\" {...props} />;",
        content_hash: "demand",
    };

    let context_needed = |relation: &str| relation == "literal_context";
    let mut context_sink = FactSink::new(&context_needed);
    ext.extract(&input, &mut context_sink)
        .expect("context demand");
    let context_facts = context_sink.into_facts();
    assert!(!context_facts.is_empty());
    assert!(context_facts
        .iter()
        .all(|fact| fact.relation == "literal_context"));

    let spread_needed = |relation: &str| relation == "jsx_spread";
    let mut spread_sink = FactSink::new(&spread_needed);
    ext.extract(&input, &mut spread_sink)
        .expect("spread demand");
    let spread_facts = spread_sink.into_facts();
    assert_eq!(spread_facts.len(), 1);
    assert_eq!(spread_facts[0].relation, "jsx_spread");
}
