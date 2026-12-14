use super::*;
use std::path::Path;

#[test]
fn process_spawn_extractor_version_invalidates_cached_facts() {
    assert_eq!(TsExtractor::new().version(), "4");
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
        .extract(&ExtractInput {
            rel_path: "src/renderer/View.tsx",
            abs_path: Path::new("src/renderer/View.tsx"),
            source: src,
            content_hash: "h",
        })
        .expect("extract");

    let has_rel = |rel: &str| facts.iter().any(|f| f.relation == rel);
    assert!(has_rel(REL_IMPORT));
    assert!(has_rel(REL_SUPPRESSION));
    assert!(has_rel(REL_TS_GLOBAL_ACCESS));
    assert!(has_rel(REL_TS_JSX_ATTR));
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
        .extract(&ExtractInput {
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
        .extract(&ExtractInput {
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
        .extract(&ExtractInput {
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
        .extract(&ExtractInput {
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
        .extract(&ExtractInput {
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
