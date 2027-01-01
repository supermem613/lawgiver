use std::fs;
use std::path::Path;
use std::process::Command;

use lawgiver_cli::run_with_io;
use lawgiver_cli::session::{session_state_path, shadow_log_path, shared_session_state_path};
use serde_json::Value;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_lawgiver")
}

fn run_cli(args: &[&str]) -> (i32, String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let outcome = run_with_io(owned, &mut stdout, &mut stderr);
    (
        outcome.exit_code,
        String::from_utf8(stdout).expect("utf8 stdout"),
        String::from_utf8(stderr).expect("utf8 stderr"),
    )
}

/// The state file of one session in a worktree's state directory.
fn session_store(bucket: &Path, session_id: &str) -> serde_json::Value {
    let files: Vec<_> = fs::read_dir(bucket.join("sessions"))
        .unwrap_or_else(|err| panic!("missing state in {bucket:?}: {err}"))
        .map(|entry| parse_json(&fs::read_to_string(entry.unwrap().path()).unwrap()))
        .filter(|store| store["sessions"].get(session_id).is_some())
        .collect();
    assert_eq!(files.len(), 1, "{session_id} in {bucket:?}");
    files.into_iter().next().unwrap()
}

fn parse_json(raw: &str) -> Value {
    serde_json::from_str(raw.trim()).unwrap_or_else(|e| panic!("invalid JSON ({e}):\n{raw}"))
}

fn directory_alias(alias: &Path, target: &Path) {
    #[cfg(windows)]
    {
        let out = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(alias)
            .arg(target)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, alias).unwrap();
}

#[test]
fn loaded_policy_tracks_effective_repo_packs_not_registry_or_disk() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let laws = root.join(".lawgiver/laws");
    fs::create_dir_all(&laws).unwrap();
    fs::write(
        root.join("registry.json"),
        r#"{"guards":[".lawgiver/laws/missing.dl","unused.dl"]}"#,
    )
    .unwrap();
    let pack = "@law demo/pack\n@severity warning\n@message \"pack\"\nviolation(F,1,1,F) :- file(F,\"rust\").\n";
    fs::write(root.join("unused.dl"), pack).unwrap();
    fs::write(laws.join("active.dl"), pack).unwrap();
    fs::write(
        laws.join("registry.dl"),
        r#"@law demo/registry
@severity warning
@message "Loaded pack"
@lang json
violation(F, 1, 1, P) :- file(F, "json"), loaded_policy(P).
"#,
    )
    .unwrap();
    let scan = |extra: &[&str]| {
        let mut args = vec!["-C", root.to_str().unwrap(), "enforce"];
        args.extend_from_slice(extra);
        let (code, out, err) = run_cli(&args);
        assert_eq!(code, 0, "{out} {err}");
        let doc = parse_json(&out);
        let mut paths = doc["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["symbol"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        paths.sort();
        paths
    };
    assert_eq!(
        scan(&[]),
        [".lawgiver/laws/active.dl", ".lawgiver/laws/registry.dl"]
    );
    assert_eq!(
        scan(&["-l", "demo/registry"]),
        [".lawgiver/laws/registry.dl"]
    );
    fs::write(
        root.join(".lawgiver/lawgiver.toml"),
        "[laws.\"demo/pack\"]\nenabled = false\n",
    )
    .unwrap();
    assert_eq!(scan(&[]), [".lawgiver/laws/registry.dl"]);

    let (command, script) = make_external_extractor_cmd(root);
    let output = r#"[{"relation":"loaded_policy","args":["unused.dl"]}]"#;
    #[cfg(windows)]
    fs::write(script, format!("@echo off\r\necho {output}\r\n")).unwrap();
    #[cfg(unix)]
    fs::write(script, format!("#!/bin/sh\necho '{output}'\n")).unwrap();
    fs::write(root.join("input.py"), "").unwrap();
    fs::write(
        root.join(".lawgiver/lawgiver.toml"),
        format!(
        "[extractors.custom]\nlanguage = \"python\"\nextensions = [\"py\"]\ncommand = {command}\n"
    ),
    )
    .unwrap();
    fs::write(
        laws.join("registry.dl"),
        r#"@law demo/registry
@severity warning
@message "Loaded pack"
violation(F, 1, 1, P) :- file(F, "python"), loaded_policy(P).
"#,
    )
    .unwrap();
    assert_eq!(
        scan(&["-X", "-N"]),
        [".lawgiver/laws/active.dl", ".lawgiver/laws/registry.dl"]
    );
    fs::write(laws.join("registry.test.toml"),
        "law = \"demo/registry\"\n[[case]]\nfile = \"input.py\"\ncode = \"pass\"\nexpect = \"pass\"\n").unwrap();
    let (code, out, _) = run_cli(&[
        "-C",
        root.to_str().unwrap(),
        "test",
        "-X",
        ".lawgiver/laws/registry.test.toml",
    ]);
    assert_eq!(
        (
            code,
            parse_json(&out)["data"]["summary"]["casesPassed"].as_u64()
        ),
        (0, Some(1)),
        "{out}"
    );
}

#[test]
fn matrix_v5_rejects_long_and_multi_char_flags_and_routes_help_to_stderr() {
    let (code, out, _) = run_cli(&["enforce", "--pack", "app"]);
    assert_eq!(code, 2);
    let json = parse_json(&out);
    assert_eq!(json["ok"], false);
    assert_eq!(json["error"]["code"], "invalid_args");
    assert!(json["error"]["hint"]
        .as_str()
        .unwrap()
        .contains("Matrix v5"));

    let (code2, out2, _) = run_cli(&["enforce", "-pack", "app"]);
    assert_eq!(code2, 2);
    assert_eq!(parse_json(&out2)["error"]["code"], "invalid_args");

    let (hcode, hout, herr) = run_cli(&["-h"]);
    assert_eq!(hcode, 0);
    assert!(hout.is_empty(), "help must keep stdout empty");
    assert!(herr.contains("lawgiver"));
    assert!(herr.contains("clean"));

    let (vcode, vout, _) = run_cli(&["-V"]);
    assert_eq!(vcode, 0);
    assert!(vout.starts_with("lawgiver v"));

    let (scode, sout, _) = run_cli(&["schema", "-s"]);
    assert_eq!(scode, 0);
    let sjson = parse_json(&sout);
    assert_eq!(sjson["ok"], true);
    assert!(sjson["data"]["commands"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["name"] == "clean"));
}

#[test]
fn matrix_v5_consumes_option_values_before_help_dispatch() {
    let (update_code, update_out, update_err) = run_cli(&["update", "-n", "-v", "-h"]);
    assert_eq!(update_code, 0);
    assert!(update_err.is_empty());
    let update_json = parse_json(&update_out);
    assert_eq!(update_json["ok"], true);
    assert_eq!(update_json["command"], "update");
    assert_eq!(update_json["data"]["targetVersion"], "v-h");

    let (positional_code, positional_out, positional_err) = run_cli(&["enforce", "--", "-h"]);
    assert_eq!(positional_code, 2);
    let positional_json = parse_json(&positional_out);
    assert_eq!(positional_json["ok"], false);
    assert_eq!(positional_json["command"], "enforce");
    assert_eq!(positional_json["error"]["code"], "extract_error");
    assert!(positional_err.is_empty());
}

#[test]
fn matrix_v5_preserves_schema_command_operand_after_separator() {
    let (code, out, err) = run_cli(&["schema", "--", "enforce"]);
    assert_eq!(code, 0);
    let json = parse_json(&out);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "schema");
    assert_eq!(json["data"]["name"], "enforce");
    assert!(err.is_empty());
}

#[test]
fn test_repro_proof_and_law_filter_mismatch() {
    let root = tempfile::tempdir().expect("tempdir");
    let root_s = root.path().to_string_lossy().to_string();
    let proof = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("workspace")
        .join("examples")
        .join("testing")
        .join("repro-proof")
        .join("proof.test.toml");
    let proof_s = proof.to_string_lossy().to_string();

    let (green_code, green_out, _) = run_cli(&["-C", &root_s, "test", "-n", "positive", &proof_s]);
    assert_eq!(green_code, 0, "positive exact case failed:\n{green_out}");

    let (mismatch_code, mismatch_out, _) = run_cli(&[
        "-C",
        &root_s,
        "test",
        "-n",
        "positive",
        "-l",
        "proof/mismatched-law",
        &proof_s,
    ]);
    assert_eq!(mismatch_code, 2);
    let mismatch_json = parse_json(&mismatch_out);
    assert_eq!(mismatch_json["data"]["outcomes"][0]["status"], 2);
    assert_eq!(mismatch_json["data"]["outcomes"][0]["outcome"], "notRun");
    let repro_args = mismatch_json["data"]["outcomes"][0]["reproArgs"]
        .as_array()
        .expect("reproArgs");
    assert!(repro_args.iter().any(|arg| arg == "proof/mismatched-law"));
}

#[test]
fn shadow_report_and_capture_preserves_enforcement() {
    let root = tempfile::tempdir().expect("tempdir");
    let root_s = root.path().to_string_lossy().to_string();

    let (code, out, _) = run_cli(&["-C", &root_s, "shadow", "-i", "missing.jsonl"]);
    assert_eq!(code, 2);
    let json = parse_json(&out);
    assert_eq!(json["error"]["code"], "shadow_log_error");
}

fn copy_example_laws(repo: &Path, files: &[&str]) {
    let examples_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .join("examples");
    let laws_dir = repo.join(".lawgiver").join("laws");
    fs::create_dir_all(&laws_dir).expect("mkdir .lawgiver/laws");
    for name in files {
        let src = examples_dir.join(name);
        let dst = laws_dir.join(name);
        fs::copy(&src, &dst)
            .unwrap_or_else(|e| panic!("copy {} -> {}: {e}", src.display(), dst.display()));
    }
}

#[test]
fn repository_policy_excludes_the_user_state_directory() {
    let root = tempfile::tempdir().expect("tempdir");
    let fake_home = root.path().join("home");
    let home_laws = fake_home.join(".lawgiver").join("laws");
    fs::create_dir_all(&home_laws).expect("mkdir home laws");
    fs::write(home_laws.join("invalid.dl"), "invalid law").unwrap();
    fs::write(fake_home.join("lawgiver.toml"), "[invalid").unwrap();

    let repo = root.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("mkdir");
    fs::write(
        repo.join("src").join("lib.rs"),
        "#[allow(clippy::all)]\npub fn f() { println!(\"hi\"); }\n",
    )
    .expect("write rs");

    let repo_s = repo.to_string_lossy().to_string();
    let at_home = Command::new(bin())
        .args(["-C", &fake_home.to_string_lossy(), "laws"])
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .output()
        .unwrap();
    assert!(at_home.status.success());
    let at_home = parse_json(&String::from_utf8(at_home.stdout).unwrap());
    assert_eq!(at_home["data"]["laws"], serde_json::json!([]));
    assert_eq!(
        at_home["data"].get("repoLawsDir"),
        Some(&serde_json::Value::Null)
    );

    let repo_laws = repo.join(".lawgiver").join("laws");
    fs::create_dir_all(&repo_laws).expect("mkdir repo laws");
    fs::write(
        repo_laws.join("repo.dl"),
        r#"
@law repo/honored
@severity error
@message "Repository law is honored."
@lang rust
violation(F, L, C, "repo") :- macro_call(F, L, C, "println", false).
"#,
    )
    .expect("write repo law");

    let repo_output = Command::new(bin())
        .args(["-C", &repo_s, "enforce", "-N"])
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .output()
        .unwrap();
    let repo_code = repo_output.status.code().unwrap();
    let repo_out = String::from_utf8(repo_output.stdout).unwrap();
    assert_eq!(repo_code, 1, "repository law must be enforced:\n{repo_out}");
    let repo_json = parse_json(&repo_out);
    assert_eq!(repo_json["data"]["findings"][0]["law_id"], "repo/honored");
}

#[test]
fn enforce_explicit_laws_uses_only_the_named_file_and_laws_without_cache() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let home = temp.path().join("home");
    let laws = temp.path().join("selected");
    for dir in [
        repo.join(".lawgiver").join("laws"),
        home.join(".lawgiver").join("laws"),
        laws.clone(),
    ] {
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("ambient.dl"),
            "@law ambient/invalid\nviolation(.\n",
        )
        .unwrap();
    }
    for dir in [&repo, &laws] {
        fs::write(dir.join("lawgiver.toml"), "[invalid").unwrap();
    }
    fs::write(repo.join("target.rs"), "fn run() { println!(); dbg!(1); }").unwrap();
    fs::write(
        repo.join("neighbor.rs"),
        "fn run() { println!(); dbg!(1); }",
    )
    .unwrap();
    for (file, macro_name) in [("print.dl", "println"), ("debug.dl", "dbg")] {
        fs::write(
            laws.join(file),
            format!(
                r#"@law selected/{macro_name}
@severity error
@message "Found {macro_name}."
violation(F, L, C, "{macro_name}") :- macro_call(F, L, C, "{macro_name}", false).
"#
            ),
        )
        .unwrap();
    }

    let output = Command::new(bin())
        .current_dir(&repo)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .args(["enforce", "-p"])
        .arg(laws.join("print.dl"))
        .arg("-p")
        .arg(laws.join("debug.dl"))
        .arg("target.rs")
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let json = parse_json(&stdout);
    let data = &json["data"];
    let findings = data["findings"].as_array().map(|rows| {
        let mut sites = rows
            .iter()
            .map(|row| {
                (
                    row["law_id"].as_str().unwrap(),
                    row["file"].as_str().unwrap(),
                )
            })
            .collect::<Vec<_>>();
        sites.sort_unstable();
        sites
    });
    let summary = &data["summary"];
    assert_eq!(
        (
            output.status.code(),
            findings,
            summary["filesScanned"].as_u64(),
            summary["lawsEvaluated"].as_u64(),
            summary["cacheHits"].as_u64(),
            summary["cacheMisses"].as_u64(),
        ),
        (
            Some(1),
            Some(vec![
                ("selected/dbg", "target.rs"),
                ("selected/println", "target.rs"),
            ]),
            Some(1),
            Some(2),
            Some(0),
            Some(0),
        ),
        "{stdout}"
    );
    assert_eq!(summary.get("cacheDir"), Some(&serde_json::Value::Null));
    assert!(!home.join(".lawgiver").join("cache").exists());
}

#[test]
fn enforce_explicit_laws_rejects_filesystem_predicates() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("marker"), "").unwrap();
    fs::write(root.path().join("target.rs"), "fn run() {}").unwrap();
    fs::write(
        root.path().join("probe.dl"),
        r#"@law selected/probe
@severity error
@message "Found a marker."
violation(F, 1, 1, "marker") :- file(F, "rust"), ancestor_has(F, "marker").
"#,
    )
    .unwrap();

    let output = Command::new(bin())
        .current_dir(root.path())
        .args(["enforce", "-p", "probe.dl", "target.rs"])
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let json = parse_json(&stdout);
    assert_eq!(
        (
            output.status.code(),
            json["error"]["code"].as_str(),
            json["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("`ancestor_has` is unavailable in isolated scans")),
        ),
        (Some(2), Some("law_load_error"), true),
        "{stdout}"
    );
}

#[test]
fn hook_requires_exactly_one_nonempty_policy_path() {
    for (args, expected) in [
        (&["hook"][..], "requires `-p <laws-dir>`"),
        (&["hook", "-p", ""][..], "exactly one nonempty"),
        (
            &["hook", "-p", "first", "-p", "second"][..],
            "exactly one nonempty",
        ),
    ] {
        let (code, out, _) = run_cli(args);
        assert_eq!(code, 2);
        let err = parse_json(&out);
        assert_eq!(err["error"]["code"], "invalid_args");
        assert!(err["error"]["message"].as_str().unwrap().contains(expected));
    }
}

#[test]
fn check_perf_trace_and_cache_clean_lifecycle() {
    let root = tempfile::tempdir().expect("tempdir");
    let repo = root.path().join("sample-repo");
    let cache_dir = root.path().join("shared-cache");
    fs::create_dir_all(repo.join("src")).expect("mkdir");
    copy_example_laws(&repo, &["correctness.dl", "security.dl"]);
    fs::write(
        repo.join("src").join("lib.rs"),
        r#"
#[allow(clippy::all)]
pub fn noisy() {
    println!("oops");
}
"#,
    )
    .expect("write rs");

    let repo_s = repo.to_string_lossy().to_string();
    let cache_s = cache_dir.to_string_lossy().to_string();

    // 1. Default check omits `perf` and flags correctness violations.
    let (code1, out1, _) = run_cli(&["-C", &repo_s, "enforce", "-d", &cache_s]);
    assert_eq!(code1, 1);
    let j1 = parse_json(&out1);
    assert!(j1.get("perf").is_none(), "default output must omit perf");
    assert!(j1["data"]["summary"]["cacheMisses"].as_u64().unwrap() >= 1);
    let findings = j1["data"]["findings"].as_array().unwrap();
    assert!(findings
        .iter()
        .any(|f| f["law_id"] == "correctness/no-lint-suppression"));

    // 2. Second check with `-z` hits the cache and attaches phase trace.
    let (code2, out2, _) = run_cli(&["-C", &repo_s, "enforce", "-d", &cache_s, "-z"]);
    assert_eq!(code2, 1);
    let j2 = parse_json(&out2);
    assert!(j2["perf"]["phases"].as_array().unwrap().len() >= 3);
    assert_eq!(j2["data"]["summary"]["cacheMisses"], 0);
    assert!(j2["data"]["summary"]["cacheHits"].as_u64().unwrap() >= 1);

    // 3. Verbose `-Z` populates `allLaws` and `-l` filters to one law.
    let (_, out3, _) = run_cli(&["-C", &repo_s, "enforce", "-d", &cache_s, "-Z"]);
    let j3 = parse_json(&out3);
    assert!(!j3["perf"]["allLaws"].as_array().unwrap().is_empty());

    let (fcode, fout, _) = run_cli(&[
        "-C",
        &repo_s,
        "enforce",
        "-l",
        "correctness/no-lint-suppression",
        "-d",
        &cache_s,
    ]);
    assert_eq!(fcode, 1);
    let jf = parse_json(&fout);
    assert_eq!(jf["data"]["summary"]["lawsEvaluated"], 1);

    let (lcode, lout, _) = run_cli(&["-C", &repo_s, "laws"]);
    assert_eq!(lcode, 0);
    let jl = parse_json(&lout);
    assert_eq!(jl["command"], "laws");
    assert!(!jl["data"]["laws"].as_array().unwrap().is_empty());

    // 4. Inspect cache shows live repo bucket.
    let (ccode, cout, _) = run_cli(&["cache", "-d", &cache_s]);
    assert_eq!(ccode, 0);
    let cjson = parse_json(&cout);
    assert_eq!(cjson["data"]["buckets"], 1);
    assert_eq!(cjson["data"]["orphanedBuckets"], 0);

    // 5. Delete repo -> `clean -n` reports orphan without deleting, then `clean` removes it.
    fs::remove_dir_all(&repo).expect("remove repo");
    let (dcode, dout, _) = run_cli(&["clean", "-n", "-d", &cache_s]);
    assert_eq!(dcode, 0);
    let djson = parse_json(&dout);
    assert_eq!(djson["data"]["dryRun"], true);
    assert_eq!(djson["data"]["removedBuckets"], 1);

    let (clcode, clout, _) = run_cli(&["clean", "-d", &cache_s]);
    assert_eq!(clcode, 0);
    let cljson = parse_json(&clout);
    assert_eq!(cljson["data"]["removedBuckets"], 1);
    assert_eq!(cljson["data"]["remainingBuckets"], 0);
}

#[test]
fn semantic_pillar_and_hook_laws_fire_deterministically() {
    let root = tempfile::tempdir().expect("tempdir");
    let repo = root.path().join("multi-repo");
    fs::create_dir_all(repo.join("src")).expect("mkdir");
    copy_example_laws(
        &repo,
        &[
            "architecture.dl",
            "correctness.dl",
            "security.dl",
            "docs.dl",
            "testing.dl",
            "hooks.dl",
        ],
    );

    // TS file triggering architecture and security laws (renderer Node builtin, window.api, raw fetch, Tailwind on Button).
    fs::create_dir_all(repo.join("src").join("renderer")).expect("mkdir renderer");
    fs::write(
        repo.join("src").join("renderer").join("App.tsx"),
        r#"
import fs from "node:fs";
// eslint-disable-next-line no-console
export function App() {
    const api = window.api;
    fetch("https://example.com");
    console.log(fs, api);
    return <Button className="bg-red-500 px-4">Click</Button>;
}
"#,
    )
    .expect("write tsx");

    // Markdown file triggering docs laws (and fenced code block that must NOT trigger).
    fs::write(
        repo.join("NOTES.md"),
        "# Notes\n\nLet us delve into this — 🚀\n\n```text\n— 🚀 delve\n```\n",
    )
    .expect("write md");

    // golden_paths.json referencing one missing file.
    fs::write(
        repo.join("golden_paths.json"),
        r#"{
  "core_paths": ["src/renderer/App.tsx", "src/does_not_exist.ts"],
  "guard_paths": ["golden_paths.json"],
  "paths": []
}"#,
    )
    .expect("write golden");

    let repo_s = repo.to_string_lossy().to_string();
    let repo_laws_s = repo
        .join(".lawgiver")
        .join("laws")
        .to_string_lossy()
        .to_string();
    let (code, out, _) = run_cli(&["-C", &repo_s, "enforce", "-N"]);
    assert_eq!(code, 1);
    let json = parse_json(&out);
    let law_ids: Vec<&str> = json["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["law_id"].as_str().unwrap())
        .collect();

    assert!(law_ids.contains(&"arch/no-runtime-builtins-in-shared"));
    assert!(law_ids.contains(&"arch/no-host-bridge-globals"));
    assert!(law_ids.contains(&"security/no-raw-egress"));
    assert!(law_ids.contains(&"arch/no-owned-style-override"));
    assert!(law_ids.contains(&"docs/no-emoji-in-copy"));
    assert!(law_ids.contains(&"docs/no-em-dash-in-prose"));
    assert!(law_ids.contains(&"docs/no-marketing-cliches"));
    assert!(law_ids.contains(&"testing/golden-registry-no-missing-files"));

    // Hook pack blocks force push and allows safe status.
    let bad_hook = root.path().join("bad-hook.json");
    let ok_hook = root.path().join("ok-hook.json");
    fs::write(
        &bad_hook,
        r#"{"hookEventName":"PreToolUse","toolName":"powershell","toolInput":{"command":"git push --force origin main"}}"#,
    )
    .expect("write bad hook");
    fs::write(
        &ok_hook,
        r#"{"hookEventName":"PreToolUse","toolName":"powershell","toolInput":{"command":"git status"}}"#,
    )
    .expect("write ok hook");

    // Default Copilot host protocol (-f copilot): exit 0 with host-native JSON on stdout.
    let (bcode, bout, _) = run_cli(&[
        "-C",
        &repo_s,
        "hook",
        "-p",
        &repo_laws_s,
        "-i",
        &bad_hook.to_string_lossy(),
    ]);
    assert_eq!(
        bcode, 0,
        "copilot host mode must exit 0 with permissionDecision JSON:\\n{bout}"
    );
    let bjson = parse_json(&bout);
    assert_eq!(bjson["permissionDecision"], "deny");
    assert!(bjson["permissionDecisionReason"].is_string());

    let (ocode, oout, _) = run_cli(&[
        "-C",
        &repo_s,
        "hook",
        "-p",
        &repo_laws_s,
        "-i",
        &ok_hook.to_string_lossy(),
    ]);
    assert_eq!(ocode, 0);
    let ojson = parse_json(&oout);
    assert_eq!(ojson["permissionDecision"], "allow");

    // Mixed batch toolCalls in default Copilot host mode must exit 0 and emit a bare map
    // containing ONLY denied call IDs -> reason strings, omitting allowed call IDs.
    let batch_hook = root.path().join("batch_hook.json");
    fs::write(
        &batch_hook,
        r#"{
            "hookEventName": "PreToolUse",
            "toolCalls": [
                {"id": "call-safe", "toolName": "powershell", "toolArgs": "{\"command\":\"git status\"}"},
                {"id": "call-bad", "toolName": "powershell", "toolArgs": "{\"command\":\"git push --force origin main\"}"}
            ]
        }"#,
    )
    .expect("write batch hook");
    let (batch_code, batch_out, _) = run_cli(&[
        "-C",
        &repo_s,
        "hook",
        "-p",
        &repo_laws_s,
        "-i",
        &batch_hook.to_string_lossy(),
    ]);
    assert_eq!(
        batch_code, 0,
        "copilot batch hook must exit 0:\\n{batch_out}"
    );
    let batch_json = parse_json(&batch_out);
    let batch_map = batch_json.as_object().expect("bare map of denied call IDs");
    assert_eq!(
        batch_map.len(),
        1,
        "only denied call ID should appear: {batch_json}"
    );
    assert!(!batch_map.contains_key("call-safe"));
    assert!(batch_map["call-bad"]
        .as_str()
        .unwrap()
        .contains("hooks/no-force-push"));

    // Diagnostic envelope mode (-f json) exits 2 on block and carries structured findings + decisions.
    let (jcode, jout, _) = run_cli(&[
        "-C",
        &repo_s,
        "hook",
        "-p",
        &repo_laws_s,
        "-f",
        "json",
        "-i",
        &batch_hook.to_string_lossy(),
    ]);
    assert_eq!(jcode, 2);
    let jjson = parse_json(&jout);
    assert_eq!(jjson["data"]["decision"], "block");
    assert_eq!(
        jjson["data"]["decisions"]["call-safe"]["permissionDecision"],
        "allow"
    );
    assert_eq!(
        jjson["data"]["decisions"]["call-bad"]["permissionDecision"],
        "deny"
    );

    // Malformed repository law must fail-closed with host-native denials in copilot mode
    // (never leaking a diagnostic envelope that could bypass personal guardrails) while
    // returning a diagnostic error envelope in `-f json` mode.
    let broken_repo = root.path().join("broken-hook-repo");
    fs::create_dir_all(broken_repo.join(".lawgiver").join("laws")).expect("mkdir broken");
    fs::write(
        broken_repo.join(".lawgiver").join("laws").join("broken.dl"),
        "@law broken/syntax\nviolation(X :- unclosed(\n",
    )
    .expect("write broken law");
    let broken_s = broken_repo.to_string_lossy().to_string();
    let broken_laws_s = broken_repo
        .join(".lawgiver")
        .join("laws")
        .to_string_lossy()
        .to_string();

    let (fb_single_code, fb_single_out, _) = run_cli(&[
        "-C",
        &broken_s,
        "hook",
        "-p",
        &broken_laws_s,
        "-i",
        &ok_hook.to_string_lossy(),
    ]);
    assert_eq!(fb_single_code, 0);
    let fb_single_json = parse_json(&fb_single_out);
    assert_eq!(fb_single_json["permissionDecision"], "deny");
    assert!(fb_single_json["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("fail-closed"));

    let (fb_batch_code, fb_batch_out, _) = run_cli(&[
        "-C",
        &broken_s,
        "hook",
        "-p",
        &broken_laws_s,
        "-i",
        &batch_hook.to_string_lossy(),
    ]);
    assert_eq!(fb_batch_code, 0);
    let fb_batch_json = parse_json(&fb_batch_out);
    let fb_map = fb_batch_json
        .as_object()
        .expect("bare fail-closed denial map");
    assert!(fb_map.contains_key("call-safe"));
    assert!(fb_map.contains_key("call-bad"));

    let (fb_diag_code, fb_diag_out, _) = run_cli(&[
        "-C",
        &broken_s,
        "hook",
        "-p",
        &broken_laws_s,
        "-f",
        "json",
        "-i",
        &ok_hook.to_string_lossy(),
    ]);
    assert_eq!(fb_diag_code, 2);
    let fb_diag_json = parse_json(&fb_diag_out);
    assert_eq!(fb_diag_json["ok"], false);
    assert_eq!(fb_diag_json["error"]["code"], "law_load_error");

    // Empty golden_paths.json must still fail registry self-registration check,
    // malformed golden_paths.json must fire `testing/golden-registry-valid-json` via neutral `data_parse_error`,
    // and arch/no-runtime-builtins-in-shared must flag common/*.ts imports.
    let bad_golden_repo = root.path().join("bad-golden");
    fs::create_dir_all(&bad_golden_repo).expect("mkdir bad golden");
    copy_example_laws(&bad_golden_repo, &["testing.dl"]);
    fs::write(bad_golden_repo.join("golden_paths.json"), "{ invalid json").expect("write bad json");
    let bad_golden_s = bad_golden_repo.to_string_lossy().to_string();
    let (bg_code, bg_out, _) = run_cli(&["-C", &bad_golden_s, "enforce", "-N"]);
    assert_eq!(
        bg_code, 1,
        "malformed golden_paths.json must fire testing/golden-registry-valid-json:\n{bg_out}"
    );
    let bg_json = parse_json(&bg_out);
    assert!(bg_json["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["law_id"] == "testing/golden-registry-valid-json"));
    let parity_repo = root.path().join("parity-repo");
    fs::create_dir_all(parity_repo.join("src").join("common")).expect("mkdir common");
    copy_example_laws(&parity_repo, &["testing.dl", "architecture.dl"]);
    fs::write(
        parity_repo.join("golden_paths.json"),
        r#"{"paths": [], "guard_paths": []}"#,
    )
    .expect("write empty golden");
    fs::write(
        parity_repo.join("src").join("common").join("util.ts"),
        "import fs from 'fs';\nexport const x = fs;\n",
    )
    .expect("write common ts");
    let parity_s = parity_repo.to_string_lossy().to_string();
    let (pcode, pout, _) = run_cli(&["-C", &parity_s, "enforce", "-N"]);
    assert_eq!(
        pcode, 1,
        "expected testing + architecture parity errors, got:\n{pout}"
    );
    let pjson = parse_json(&pout);
    let pfindings = pjson["data"]["findings"].as_array().unwrap();
    let plaws: Vec<&str> = pfindings
        .iter()
        .filter_map(|f| f["law_id"].as_str())
        .collect();
    assert!(
        plaws.contains(&"testing/golden-registry-self-guarded"),
        "got {plaws:?}"
    );
    assert!(
        plaws.contains(&"arch/no-runtime-builtins-in-shared"),
        "got {plaws:?}"
    );
}

#[test]
fn repo_extractor_neutrality_laws_catch_hardcoded_policy_and_pass_on_workspace() {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root");
    let law_src = workspace_root
        .join(".lawgiver")
        .join("laws")
        .join("lawgiver.dl");

    let root = tempfile::tempdir().expect("tempdir");
    let bad_repo = root.path().join("violating-repo");
    fs::create_dir_all(bad_repo.join(".lawgiver").join("laws")).expect("mkdir laws");
    fs::create_dir_all(bad_repo.join("crates").join("lawgiver-extract").join("src"))
        .expect("mkdir extract src");
    fs::copy(
        &law_src,
        bad_repo.join(".lawgiver").join("laws").join("lawgiver.dl"),
    )
    .expect("copy lawgiver.dl");
    fs::write(
        bad_repo
            .join("crates")
            .join("lawgiver-extract")
            .join("src")
            .join("bad.rs"),
        r#"
use regex::Regex;
use lawgiver_laws::loader;

const HARDCODED_WORDS: &[&str] = &["delve", "tapestry"];

pub fn check() -> usize {
    HARDCODED_WORDS.len()
}
"#,
    )
    .expect("write bad extractor");

    let bad_s = bad_repo.to_string_lossy().to_string();
    let (bad_code, bad_out, _) = run_cli(&["-C", &bad_s, "enforce", "-N"]);
    assert_eq!(bad_code, 1, "expected neutrality violations:\n{bad_out}");
    let bad_json = parse_json(&bad_out);
    let bad_laws: Vec<&str> = bad_json["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["law_id"].as_str())
        .collect();
    assert!(bad_laws.contains(&"lawgiver/no-policy-wordlists-in-extractors"));
    assert!(bad_laws.contains(&"lawgiver/no-regex-in-extractors"));
    assert!(bad_laws.contains(&"lawgiver/no-law-coupling-in-extractors"));

    // Lawgiver's own repository must pass all of its own laws cleanly.
    let ws_s = workspace_root.to_string_lossy().to_string();
    let (ws_code, ws_out, _) = run_cli(&["-C", &ws_s, "enforce", "-N"]);
    assert_eq!(ws_code, 0, "workspace must pass its own laws:\n{ws_out}");
    let ws_json = parse_json(&ws_out);
    assert_eq!(ws_json["data"]["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn law_language_is_validated_before_scanning_even_an_empty_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_str().unwrap();
    let laws = tmp.path().join(".lawgiver/laws");
    fs::create_dir_all(&laws).unwrap();
    let write = |directive: &str| {
        fs::write(
            laws.join("scope.dl"),
            format!("@law demo/scope\n{directive}\nviolation(F,1,1,F) :- file(F,_).\n"),
        )
        .unwrap();
    };
    write("@lang md");
    for args in [&["test", ".lawgiver/laws/scope.dl"]] {
        let (code, out, err) = run_cli(&[&["-C", root][..], args].concat());
        assert_eq!(code, 2, "{out} {err}");
        for expected in ["demo/scope", "scope.dl", "@lang", "md", "text"] {
            assert!(out.contains(expected), "{out}");
        }
    }
    for directive in ["@lang TeXT", "@lang c", "@lang hook", "@lang any", ""] {
        write(directive);
        let (code, out, err) = run_cli(&["-C", root, "enforce", "-N"]);
        assert_eq!(code, 0, "{directive}: {out} {err}");
    }
}

#[test]
fn law_language_in_an_explicit_pack_is_checked_only_for_selected_laws() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(
        root.join("pack.dl"),
        r#"@law test/selected
@lang text
@file "*.md" nocase
violation(F,L,1) :- text_line(F,L,_,_).
@law test/typo
@lang md
violation(F,1,1) :- file(F,_)."#,
    )
    .unwrap();
    fs::write(
        root.join("pack.test.toml"),
        r#"[[case]]
law = "test/selected"
file = "docs/a.MD"
code = "prose"
expect_lines = [1]
"#,
    )
    .unwrap();
    let run = |id| {
        run_cli(&[
            "-C",
            root.to_str().unwrap(),
            "test",
            "-l",
            id,
            "pack.test.toml",
        ])
    };
    let (code, out, _) = run("test/selected");
    assert_eq!(code, 0, "{out}");
    assert_eq!(parse_json(&out)["data"]["summary"]["casesPassed"], 1);
    let (code, out, _) = run("test/typo");
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("test/typo") && out.contains("@lang"), "{out}");
}

#[test]
fn external_extractor_extends_lawgiver_to_new_language() {
    let root = tempfile::tempdir().expect("tempdir");
    let repo = root.path().join("ext-repo");
    fs::create_dir_all(repo.join(".lawgiver").join("laws")).expect("mkdir");
    fs::write(repo.join("script.py"), "eval('1 + 1')\n").expect("write py");

    // Custom Datalog law over canonical `call` facts for Python.
    fs::write(
        repo.join(".lawgiver").join("laws").join("python.dl"),
        r#"
@law py/no-eval
@severity error
@message "Direct eval() call is prohibited in Python."
@fix "Use ast.literal_eval() instead."
violation(F, L, C, "eval") :- file(F, "python"), call(F, L, C, "eval", _).
"#,
    )
    .expect("write law");

    // Cross-platform echo-style external extractor referenced by RELATIVE path inside `-C <repo>`.
    let (cmd_arr, helper_file) = make_external_extractor_cmd(&repo);
    assert!(Path::new(&helper_file).exists());

    fs::write(
        repo.join("lawgiver.toml"),
        format!(
            r#"
[extractors.python-custom]
language = "python"
version = "1"
extensions = ["py"]
command = {cmd_arr}
"#
        ),
    )
    .expect("write toml");

    let repo_s = repo.to_string_lossy().to_string();

    // Without `-X`, repo-defined external extractors must NOT be executed.
    let (code_untrusted, out_untrusted, _) = run_cli(&["-C", &repo_s, "enforce", "-N"]);
    assert_eq!(
        code_untrusted, 0,
        "untrusted repo extractor must be skipped:\n{out_untrusted}"
    );
    let untrusted_json = parse_json(&out_untrusted);
    assert_eq!(
        untrusted_json["data"]["summary"]["skippedUntrustedExtractors"],
        serde_json::json!(["python-custom"])
    );

    // Explicitly requesting a language with no trusted producer must not silently pass.
    let path = repo.join(".lawgiver/laws/python.dl");
    let law = fs::read_to_string(&path).unwrap();
    fs::write(path, law.replace("@severity", "@lang python\n@severity")).unwrap();
    let (code, out, _) = run_cli(&["-C", &repo_s, "enforce", "-N"]);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("@lang") && out.contains("python") && out.contains("-X"),
        "{out}"
    );
    // With `-X`, the extractor runs with cwd = `-C <repo>` and flags `py/no-eval`.
    let (code, out, _) = run_cli(&["-C", &repo_s, "enforce", "-N", "-X"]);
    assert_eq!(code, 1, "expected py/no-eval error, got:\n{out}");
    let json = parse_json(&out);
    let findings = json["data"]["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["law_id"] == "py/no-eval"));
}

#[cfg(windows)]
fn make_external_extractor_cmd(repo: &Path) -> (String, std::path::PathBuf) {
    let script = repo.join("extract_py.cmd");
    fs::write(
        &script,
        "@echo off\r\necho [{\"relation\":\"call\",\"args\":[\"%~1\",1,1,\"eval\",\"<module>\"]}]\r\n",
    )
    .expect("write cmd");
    ("[\"cmd\", \"/C\", \".\\\\extract_py.cmd\"]".into(), script)
}

#[cfg(not(windows))]
fn make_external_extractor_cmd(repo: &Path) -> (String, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let script = repo.join("extract_py.sh");
    fs::write(
        &script,
        "#!/bin/sh\necho \"[{\\\"relation\\\":\\\"call\\\",\\\"args\\\":[\\\"$1\\\",1,1,\\\"eval\\\",\\\"<module>\\\"]}]\"\n",
    )
    .expect("write sh");
    let mut perms = fs::metadata(&script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script, perms).unwrap();
    ("[\"./extract_py.sh\"]".into(), script)
}

#[test]
fn schema_exposes_relation_catalog_and_extractor_capability_matrix() {
    let (code, out, _) = run_cli(&["schema", "-r"]);
    assert_eq!(code, 0, "schema -r must exit 0:\n{out}");
    let json = parse_json(&out);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "schema");

    let domains = json["data"]["domains"].as_array().expect("domains array");
    assert_eq!(domains.len(), 5);
    let domain_ids: Vec<&str> = domains
        .iter()
        .map(|d| d["id"].as_str().expect("domain id"))
        .collect();
    assert_eq!(
        domain_ids,
        vec!["workspace", "code", "text", "data", "hook"]
    );

    let extractors = json["data"]["extractors"]
        .as_array()
        .expect("extractors array");
    assert_eq!(extractors.len(), 11);
    for expected in [
        "rust-syn",
        "ts-oxc",
        "c-ts",
        "cpp-ts",
        "csharp-ts",
        "scala-ts",
        "text-markdown",
        "json-manifest",
        "yaml-manifest",
        "toml-manifest",
        "hook-copilot",
    ] {
        assert!(
            extractors.iter().any(|e| e["id"] == expected),
            "missing extractor `{expected}`"
        );
    }

    let relations = json["data"]["relations"]
        .as_array()
        .expect("relations array");
    assert_eq!(
        relations.len(),
        lawgiver_core::facts::RELATION_CATALOG.len()
    );

    let test_fn = relations
        .iter()
        .find(|r| r["name"] == "test_fn")
        .expect("test_fn relation");
    assert_eq!(test_fn["domain"], "code");
    assert_eq!(test_fn["scope"], "cross_language");
    assert_eq!(test_fn["kind"], "normalized");
    assert_eq!(
        test_fn["supportedBy"],
        serde_json::json!(["rust-syn", "c-ts", "cpp-ts", "csharp-ts", "scala-ts"])
    );
    assert_eq!(test_fn["missingIn"], serde_json::json!(["ts-oxc"]));

    // Full `lawgiver schema` also embeds domains, extractors, and relations alongside commands.
    let (full_code, full_out, _) = run_cli(&["schema"]);
    assert_eq!(full_code, 0);
    let full = parse_json(&full_out);
    assert!(full["data"]["commands"].is_array());
    assert_eq!(full["data"]["domains"].as_array().unwrap().len(), 5);
    assert_eq!(
        full["data"]["relations"].as_array().unwrap().len(),
        lawgiver_core::facts::RELATION_CATALOG.len()
    );
}

#[test]
fn fact_schema_doc_matches_relation_catalog() {
    let doc_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .join("docs")
        .join("FACT-SCHEMA.md");
    let content = fs::read_to_string(&doc_path).expect("read docs/FACT-SCHEMA.md");

    for domain in lawgiver_core::facts::DOMAIN_CATALOG {
        let token = format!("`{}`", domain.id.as_str());
        assert!(
            content.contains(&token),
            "docs/FACT-SCHEMA.md is missing domain {token}"
        );
    }

    let matrix = lawgiver_extract::builtin_capability_matrix();
    for ext in &matrix.extractors {
        let token = format!("`{}`", ext.id);
        assert!(
            content.contains(&token),
            "docs/FACT-SCHEMA.md is missing built-in extractor {token}"
        );
    }

    // Verify every cataloged relation appears in a markdown table row with exact signature and column types.
    for spec in lawgiver_core::facts::RELATION_CATALOG {
        let sig = format!("| `{}` |", spec.signature());
        let types = format!("| `{}` |", spec.column_types());
        let matched_line = content
            .lines()
            .find(|line| line.contains(&sig))
            .unwrap_or_else(|| {
                panic!(
                    "docs/FACT-SCHEMA.md is missing table row for `{}`",
                    spec.signature()
                )
            });
        assert!(
            matched_line.contains(&types),
            "docs/FACT-SCHEMA.md row for `{}` has mismatched column types (expected `{}`):\n{matched_line}",
            spec.signature(),
            spec.column_types()
        );
    }

    // Also verify no stale/uncataloged relation rows remain in docs/FACT-SCHEMA.md.
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("| `") {
            continue;
        }
        let rest = &trimmed[3..];
        let Some(end_tick) = rest.find('`') else {
            continue;
        };
        let cell = &rest[..end_tick];
        let Some(open_paren) = cell.find('(') else {
            continue;
        };
        let rel_name = &cell[..open_paren];
        assert!(
            lawgiver_core::facts::relation_spec(rel_name).is_some(),
            "docs/FACT-SCHEMA.md documents unknown/stale relation `{rel_name}` in row:\n{line}"
        );
    }
}

#[test]
fn check_filters_extraction_to_active_laws_and_enforces_lang_directive() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let root_str = root.to_str().expect("utf8 path");
    let laws_dir = root.join(".lawgiver").join("laws");
    fs::create_dir_all(&laws_dir).expect("mkdir laws");

    fs::write(root.join("lib.rs"), "pub fn rs_fn() { bad_call(); }\n").expect("write rs");
    fs::write(root.join("mod.c"), "void c_fn(void) { bad_call(); }\n").expect("write c");
    fs::write(
        root.join("shared.h"),
        "static inline void h_fn(void) { bad_call(); }\n",
    )
    .expect("write h");
    fs::write(root.join("impl.cpp"), "void cpp_fn() { bad_call(); }\n").expect("write cpp");
    fs::write(root.join("extra.cxx"), "void cxx_fn() { bad_call(); }\n").expect("write cxx");
    fs::write(
        root.join("types.hpp"),
        "inline void hpp_fn() { bad_call(); }\n",
    )
    .expect("write hpp");
    fs::write(
        root.join("defs.hxx"),
        "inline void hxx_fn() { bad_call(); }\n",
    )
    .expect("write hxx");
    fs::write(
        root.join("App.cs"),
        "public class App { void F() { bad_call(); } }\n",
    )
    .expect("write cs");
    fs::write(
        root.join("Main.scala"),
        "object Main { def f(): Unit = bad_call() }\n",
    )
    .expect("write scala");

    // 1. Only @lang rust active: scans only lib.rs and flags only lib.rs.
    fs::write(
        laws_dir.join("test.dl"),
        r#"
@law filter/no-bad-rust
@severity error
@message "bad call"
@lang rust
violation(F, L, C, Callee) :- call(F, L, C, Callee, false), Callee == "bad_call".
"#,
    )
    .expect("write rust law");
    let (code, out, _) = run_cli(&["-C", root_str, "enforce", "-N", "-z"]);
    assert_eq!(code, 1);
    let json = parse_json(&out);
    assert_eq!(json["data"]["summary"]["filesScanned"], 1);
    let rust_files: Vec<&str> = json["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert_eq!(rust_files, vec!["lib.rs"]);

    // 2. Only @lang c active: scans mod.c and shared.h, skips .cpp/.cxx/.hpp/.hxx and others.
    fs::write(
        laws_dir.join("test.dl"),
        r#"
@law filter/no-bad-c
@severity error
@message "bad call"
@lang c
violation(F, L, C, Callee) :- call(F, L, C, Callee, false), Callee == "bad_call".
"#,
    )
    .expect("write c law");
    let (code, out, _) = run_cli(&["-C", root_str, "enforce", "-N", "-z"]);
    assert_eq!(code, 1);
    let json = parse_json(&out);
    assert_eq!(json["data"]["summary"]["filesScanned"], 2);
    let mut c_files: Vec<&str> = json["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    c_files.sort();
    assert_eq!(c_files, vec!["mod.c", "shared.h"]);

    // 3. Only @lang cpp active: scans .cpp, .cxx, .hpp, .hxx, and shared.h (5 files), skips mod.c.
    fs::write(
        laws_dir.join("test.dl"),
        r#"
@law filter/no-bad-cpp
@severity error
@message "bad call"
@lang cpp
violation(F, L, C, Callee) :- call(F, L, C, Callee, false), Callee == "bad_call".
"#,
    )
    .expect("write cpp law");
    let (code, out, _) = run_cli(&["-C", root_str, "enforce", "-N", "-z"]);
    assert_eq!(code, 1);
    let json = parse_json(&out);
    assert_eq!(json["data"]["summary"]["filesScanned"], 5);
    let mut cpp_files: Vec<&str> = json["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    cpp_files.sort();
    assert_eq!(
        cpp_files,
        vec!["defs.hxx", "extra.cxx", "impl.cpp", "shared.h", "types.hpp"]
    );
}

#[test]
fn check_runs_cross_language_laws_across_c_cpp_csharp_and_scala() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let root_str = root.to_str().expect("utf8 path");
    let laws_dir = root.join(".lawgiver").join("laws");
    fs::create_dir_all(&laws_dir).expect("mkdir laws");

    fs::write(
        laws_dir.join("cross.dl"),
        r#"
@law cross/no-ignored-test
@severity error
@message "Ignored test is not allowed."
violation(F, L, C, Name) :- ignored_test(F, L, C, Name).

@law cross/no-suppression
@severity error
@message "Lint suppression is not allowed."
violation(F, L, C, Text) :- suppression(F, L, C, Text).
"#,
    )
    .expect("write cross law");

    fs::write(
        root.join("a.c"),
        "// NOLINT\nvoid DISABLED_c_test(void) {}\n",
    )
    .expect("write a.c");
    fs::write(
        root.join("b.hpp"),
        "// NOLINTNEXTLINE\nTEST(Suite, DISABLED_CppTest) {}\n",
    )
    .expect("write b.hpp");
    fs::write(
        root.join("c.cs"),
        "#pragma warning disable CS0168\nclass T { [Fact(Skip = \"slow\")] void Skipped() {} }\n",
    )
    .expect("write c.cs");
    fs::write(
        root.join("d.scala"),
        "object T { @nowarn def f(): Unit = (); ignore(\"skipped\") { () } }\n",
    )
    .expect("write d.scala");

    let (code, out, _) = run_cli(&["-C", root_str, "enforce", "-N", "-z"]);
    assert_eq!(code, 1);
    let json = parse_json(&out);
    assert_eq!(json["data"]["summary"]["filesScanned"], 4);

    let findings = json["data"]["findings"].as_array().expect("findings");
    for file in ["a.c", "b.hpp", "c.cs", "d.scala"] {
        assert!(
            findings
                .iter()
                .any(|f| f["file"] == file && f["law_id"] == "cross/no-ignored-test"),
            "expected cross/no-ignored-test finding in {file}, got: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f["file"] == file && f["law_id"] == "cross/no-suppression"),
            "expected cross/no-suppression finding in {file}, got: {findings:?}"
        );
    }
}

#[test]
fn all_example_pillar_laws_pass_toml_tests() {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root");
    let examples_dir = workspace_root.join("examples");
    let expected_pillars = [
        "architecture",
        "correctness",
        "data-registry",
        "dead-code",
        "docs",
        "hooks",
        "import-graph",
        "performance",
        "rust-guards",
        "security",
        "skills",
        "testing",
        "toml-manifest",
        "yaml-ci",
    ];
    for pillar in expected_pillars {
        assert!(
            examples_dir.join(format!("{pillar}.dl")).is_file(),
            "missing semantic example pillar `{pillar}.dl`"
        );
        assert!(
            examples_dir.join(format!("{pillar}.test.toml")).is_file(),
            "missing example test suite `{pillar}.test.toml`"
        );
    }

    let ws_s = workspace_root.to_string_lossy().to_string();
    let (code, out, _) = run_cli(&["-C", &ws_s, "test", "examples"]);
    assert_eq!(code, 0, "all example law tests must pass:\n{out}");
    let json = parse_json(&out);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "test");
    assert_eq!(json["data"]["summary"]["suitesRun"], 17);
    assert_eq!(json["data"]["summary"]["lawsUntested"], 0);
    assert_eq!(json["data"]["summary"]["casesFailed"], 0);
    assert_eq!(json["data"]["summary"]["precision"], 1.0);
    assert_eq!(json["data"]["summary"]["recall"], 1.0);
    assert!(
        json["data"]["summary"]["lawsTotal"].as_u64().unwrap() >= 50,
        "expected rich semantic example catalog, got: {json}"
    );

    // Also verify all active workspace laws in .lawgiver/laws/ pass .lawgiver/tests/.
    let (repo_code, repo_out, _) = run_cli(&["-C", &ws_s, "test"]);
    assert_eq!(
        repo_code, 0,
        "all workspace laws in .lawgiver/laws must pass .lawgiver/tests:\n{repo_out}"
    );
    let repo_json = parse_json(&repo_out);
    assert_eq!(repo_json["data"]["summary"]["lawsUntested"], 0);
    assert_eq!(repo_json["data"]["summary"]["casesFailed"], 0);
}

#[test]
fn lawgiver_test_runs_unit_tests_fixtures_and_precision_recall_suites() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let laws_dir = root.join(".lawgiver").join("laws");
    let tests_dir = root.join(".lawgiver").join("tests");
    let fixtures_dir = tests_dir.join("fixtures");
    fs::create_dir_all(&laws_dir).expect("mkdir laws");
    fs::create_dir_all(&fixtures_dir).expect("mkdir fixtures");

    // 1. Pure .dl law with no test file: valid in both `enforce` and `test` (tests are optional).
    fs::write(
        laws_dir.join("policy.dl"),
        r#"
@law demo/no-println
@severity error
@message "Do not call println directly."
@lang rust

violation(F, L, C, M) :- macro_call(F, L, C, M, false), M == "println".

@law demo/untested
@severity warning
@message "Untested law still enforces."
@lang any

violation(F, L, C, T) :- suppression(F, L, C, T).
"#,
    )
    .expect("write policy.dl");
    fs::write(root.join("clean.rs"), "pub fn ok() {}\n").expect("write clean.rs");

    let root_s = root.to_string_lossy().to_string();
    let (ecode, eout, _) = run_cli(&["-C", &root_s, "enforce", "-N"]);
    assert_eq!(ecode, 0, "pure .dl laws must enforce cleanly:\n{eout}");

    let (tcode0, tout0, _) = run_cli(&["-C", &root_s, "test"]);
    assert_eq!(
        tcode0, 0,
        "untested laws are optional and must exit 0:\n{tout0}"
    );
    let tjson0 = parse_json(&tout0);
    assert_eq!(tjson0["data"]["summary"]["suitesRun"], 0);
    assert_eq!(tjson0["data"]["summary"]["lawsUntested"], 2);

    // 2. Unit test with exact line expectations and an external fixture file.
    fs::write(
        fixtures_dir.join("sample.rs"),
        "pub fn ok() {}\npub fn noisy() {\n    println!(\"a\");\n    println!(\"b\");\n}\n",
    )
    .expect("write fixture");
    fs::write(
        tests_dir.join("unit.test.toml"),
        r#"
law = "demo/no-println"

[[case]]
name = "flags exact lines in external fixture"
file = "src/sample.rs"
fixture = "fixtures/sample.rs"
expect_lines = [3, 4]
expect_count = 2
expect_contains = "println"

[[case]]
name = "allows clean code"
file = "src/ok.rs"
code = "pub fn ok() {}\n"
expect = "pass"
"#,
    )
    .expect("write unit.test.toml");

    let (ucode, uout, _) = run_cli(&["-C", &root_s, "test"]);
    assert_eq!(ucode, 0, "unit test suite should pass:\n{uout}");
    let ujson = parse_json(&uout);
    assert_eq!(ujson["data"]["summary"]["casesPassed"], 2);
    assert_eq!(ujson["data"]["summary"]["tp"], 2);
    assert_eq!(ujson["data"]["summary"]["fp"], 0);
    assert_eq!(ujson["data"]["summary"]["fnCount"], 0);
    assert_eq!(ujson["data"]["summary"]["lawsTested"], 1);
    assert_eq!(ujson["data"]["summary"]["lawsUntested"], 1);

    // 3. Precision/recall benchmark suite: 2 TP, 1 FP (precision = 0.6667, recall = 1.0).
    let bench_pass = root.join("bench_pass.test.toml");
    fs::write(
        &bench_pass,
        r#"
laws = [".lawgiver/laws/policy.dl"]
law = "demo/no-println"
min_precision = 0.65
min_recall = 0.90

[[case]]
name = "two true positives plus one unexpected line"
file = "src/corpus.rs"
code = "fn f() {\n  println!(\"1\");\n  println!(\"2\");\n  println!(\"extra\");\n}\n"
expect_lines = [2, 3]
"#,
    )
    .expect("write bench_pass");
    let bench_pass_s = bench_pass.to_string_lossy().to_string();
    let (bp_code, bp_out, _) = run_cli(&["test", &bench_pass_s]);
    assert_eq!(
        bp_code, 0,
        "benchmark meeting thresholds must pass:\n{bp_out}"
    );
    let bp_json = parse_json(&bp_out);
    assert_eq!(bp_json["data"]["summary"]["tp"], 2);
    assert_eq!(bp_json["data"]["summary"]["fp"], 1);
    assert_eq!(bp_json["data"]["summary"]["fnCount"], 0);

    let bench_fail = root.join("bench_fail.test.toml");
    fs::write(
        &bench_fail,
        r#"
laws = [".lawgiver/laws/policy.dl"]
law = "demo/no-println"
min_precision = 0.90

[[case]]
name = "fails precision gate with 1 FP"
file = "src/corpus.rs"
code = "fn f() {\n  println!(\"1\");\n  println!(\"extra\");\n}\n"
expect_lines = [2]
"#,
    )
    .expect("write bench_fail");
    let bench_fail_s = bench_fail.to_string_lossy().to_string();
    let (bf_code, bf_out, _) = run_cli(&["test", &bench_fail_s]);
    assert_eq!(
        bf_code, 1,
        "benchmark below min_precision must exit 1:\n{bf_out}"
    );
    let bf_json = parse_json(&bf_out);
    assert!(bf_json["data"]["failures"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("min_precision"));

    // 4. Inline @fail directives inside .dl files are rejected (pure policy only).
    let legacy_dl = root.join("legacy.dl");
    fs::write(
        &legacy_dl,
        r#"
@law demo/legacy
@severity error
@message "Legacy inline test."
@fail a.rs "fn f() {}"
violation(F, L, C, T) :- suppression(F, L, C, T).
"#,
    )
    .expect("write legacy");
    let legacy_s = legacy_dl.to_string_lossy().to_string();
    let (lcode, lout, _) = run_cli(&["test", &legacy_s]);
    assert_eq!(lcode, 2, "removed @fail directive must fail parse:\n{lout}");
    assert_eq!(parse_json(&lout)["error"]["code"], "law_load_error");
}

#[test]
fn standalone_tests_recognize_declared_facts_but_only_run_trusted_extractors() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (command, script) = make_external_extractor_cmd(root);
    let body = fs::read_to_string(&script)
        .unwrap()
        .replace("call", "custom_fact");
    fs::write(script, body).unwrap();
    fs::write(root.join("lawgiver.toml"), format!(
        "[extractors.custom]\nlanguage = \"python\"\nextensions = [\"py\"]\nemits = [\"custom_fact\"]\ncommand = {command}\n"
    )).unwrap();
    fs::write(root.join("check.dl"), "@law check/custom\n@message \"Custom\"\nviolation(F, L, C, Name) :- custom_fact(F, L, C, Name, _).\n").unwrap();
    for (trust, count) in [(false, 0), (true, 1)] {
        fs::write(root.join("check.test.toml"), format!(
            "law = \"check/custom\"\n[[case]]\nfile = \"script.py\"\ncode = \"eval('1')\"\nexpect_count = {count}\n"
        )).unwrap();
        let mut args = vec!["-C", root.to_str().unwrap(), "test", "check.test.toml"];
        if trust {
            args.push("-X");
        }
        let (code, out, _) = run_cli(&args);
        assert_eq!(
            (
                code,
                parse_json(&out)["data"]["summary"]["casesPassed"].as_u64()
            ),
            (0, Some(1)),
            "{out}"
        );
    }
}

#[test]
fn diff_checks_the_current_schema_but_can_compare_pre_migration_laws() {
    let base = tempfile::tempdir().unwrap();
    let head = tempfile::tempdir().unwrap();
    let args = [
        "-C",
        head.path().to_str().unwrap(),
        "diff",
        "-p",
        base.path().to_str().unwrap(),
    ];
    for root in [base.path(), head.path()] {
        let laws = root.join(".lawgiver").join("laws");
        fs::create_dir_all(&laws).unwrap();
        fs::write(laws.join("check.dl"), "@law check/data\n@message \"Broken data\"\nviolation(F, 1, 1, Msg) :- json_parse_error(F, Msg).\n").unwrap();
    }
    let (code, out, _) = run_cli(&args);
    assert_eq!(
        (code, parse_json(&out)["error"]["code"].as_str()),
        (2, Some("head_load_error")),
        "{out}"
    );
    assert!(out.contains("unknown fact `json_parse_error`"), "{out}");
    fs::write(head.path().join(".lawgiver").join("laws").join("check.dl"),
        "@law check/data\n@message \"Broken data\"\nviolation(F, L, 1, Msg) :- data_parse_error(F, L, Msg).\n").unwrap();
    let (code, out, _) = run_cli(&args);
    assert_eq!(
        (code, parse_json(&out)["data"]["passed"].as_bool()),
        (0, Some(true)),
        "{out}"
    );
}

#[test]
fn diff_uses_the_same_nested_extractor_config_for_git_and_disk() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let config = root.join(".lawgiver");
    let laws = config.join("laws");
    fs::create_dir_all(&laws).unwrap();
    fs::write(
        config.join("lawgiver.toml"),
        r#"[extractors.custom]
language = "custom"
extensions = ["custom"]
emits = ["event"]
command = ["not-executed"]

[laws."check/event"]
severity = "warning"
"#,
    )
    .unwrap();
    fs::write(
        laws.join("check.dl"),
        "@law check/event\n@severity error\n@message \"Event\"\nviolation(F, 1, 1, X) :- event(F, X).\n",
    )
    .unwrap();
    let git = |args: &[&str]| {
        let result = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        String::from_utf8(result.stdout).unwrap()
    };
    git(&["init"]);
    git(&["add", ".lawgiver"]);
    let tree = git(&["write-tree"]);
    let (code, out, _) = run_cli(&["-C", root.to_str().unwrap(), "diff", "-r", tree.trim()]);
    assert_eq!(
        (code, parse_json(&out)["data"]["unchanged"].as_u64()),
        (0, Some(1)),
        "{out}"
    );
}

#[test]
fn stale_fact_references_fail_at_law_load_even_without_matching_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let laws = root.join(".lawgiver").join("laws");
    fs::create_dir_all(&laws).unwrap();
    let path = laws.join("check.dl");
    for (rules, expected) in [
        (
            "violation(F, 1, 1, \"bad\") :- missing_fact(F, _).",
            "unknown fact `missing_fact`",
        ),
        (
            "violation(F, 1, 1, \"bad\") :- file(F, _), !data_parse_error(F, _).",
            "`data_parse_error` expects 3 arguments, got 2",
        ),
        (
            "violation(F, 1, 1, \"bad\") :- helper(F, _).\nhelper(F) :- file(F, _).",
            "`helper` expects 1 argument, got 2",
        ),
        (
            "violation(F, 1) :- file(F, _).",
            "`violation` expects 3 to 5 arguments, got 2",
        ),
    ] {
        fs::write(
            &path,
            format!("@law check/schema\n@message \"Check schema\"\n{rules}\n"),
        )
        .unwrap();
        for args in [vec!["enforce", "-N"], vec!["test", path.to_str().unwrap()]] {
            let mut cmd = vec!["-C", root.to_str().unwrap()];
            cmd.extend(args);
            let (code, out, _) = run_cli(&cmd);
            let error = &parse_json(&out)["error"];
            assert_eq!(
                (code, error["code"].as_str()),
                (2, Some("law_load_error")),
                "{out}"
            );
            let message = error["message"].as_str().unwrap();
            assert!(
                message.contains("check/schema")
                    && message.contains("check.dl")
                    && message.contains(expected),
                "{out}"
            );
        }
    }
}

#[test]
fn new_cross_language_primitives_fire_across_all_six_code_languages() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let laws_dir = root.join(".lawgiver").join("laws");
    fs::create_dir_all(&laws_dir).expect("mkdir laws");

    fs::write(
        laws_dir.join("primitives.dl"),
        r#"
@law prim/many-params
@severity error
@message "Function has more than 4 params."
violation(F, L, C, Name) :- fn_meta(F, L, C, Name, _, _, Params, _), Params > 4.

@law prim/loop-call
@severity error
@message "Hot call inside loop."
violation(F, L, C, Callee) :- loop_call(F, L, C, Callee, _, false), contains(Callee, "hot").
"#,
    )
    .expect("write prim law");

    fs::write(
        root.join("a.rs"),
        "pub fn f(a: i32, b: i32, c: i32, d: i32, e: i32) { for _ in 0..2 { hot_rs(); } }\n",
    )
    .expect("write a.rs");
    fs::write(
        root.join("b.ts"),
        "export function f(a: number, b: number, c: number, d: number, e: number) { for (let i = 0; i < 2; i++) { hot_ts(); } }\n",
    )
    .expect("write b.ts");
    fs::write(
        root.join("c.c"),
        "void f(int a, int b, int c, int d, int e) { for (int i = 0; i < 2; i++) { hot_c(); } }\n",
    )
    .expect("write c.c");
    fs::write(
        root.join("d.cpp"),
        "void f(int a, int b, int c, int d, int e) { for (int i = 0; i < 2; i++) { hot_cpp(); } }\n",
    )
    .expect("write d.cpp");
    fs::write(
        root.join("e.cs"),
        "public class C { public void F(int a, int b, int c, int d, int e) { for (int i = 0; i < 2; i++) { hot_cs(); } } }\n",
    )
    .expect("write e.cs");
    fs::write(
        root.join("f.scala"),
        "object S { def f(a: Int, b: Int, c: Int, d: Int, e: Int): Unit = { while (true) { hot_scala() } } }\n",
    )
    .expect("write f.scala");

    let root_s = root.to_string_lossy().to_string();
    let (code, out, _) = run_cli(&["-C", &root_s, "enforce", "-N"]);
    assert_eq!(
        code, 1,
        "expected violations across all 6 languages:\n{out}"
    );
    let json = parse_json(&out);
    let findings = json["data"]["findings"].as_array().expect("findings");

    for file in ["a.rs", "b.ts", "c.c", "d.cpp", "e.cs", "f.scala"] {
        assert!(
            findings
                .iter()
                .any(|f| f["file"] == file && f["law_id"] == "prim/many-params"),
            "expected prim/many-params in {file}, got: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f["file"] == file && f["law_id"] == "prim/loop-call"),
            "expected prim/loop-call in {file}, got: {findings:?}"
        );
    }
}

#[test]
fn hook_stream_mode_evaluates_multiple_events_and_fails_closed() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let managed = root.join("managed").join("sub");
    let plain = root.join("plain");

    fs::create_dir_all(root.join("managed").join(".vcs-wrapper")).expect("create marker dir");
    fs::write(
        root.join("managed").join(".vcs-wrapper").join("meta.json"),
        "{}",
    )
    .expect("write marker");
    fs::create_dir_all(&managed).expect("create managed");
    fs::create_dir_all(&plain).expect("create plain");
    copy_example_laws(root, &["hooks.dl"]);

    let managed_s = managed.to_string_lossy().replace('\\', "/");
    let plain_s = plain.to_string_lossy().replace('\\', "/");

    let stdin_lines = [
        serde_json::json!({
            "hookEventName": "PreToolUse",
            "toolName": "powershell",
            "workingDirectory": managed_s,
            "toolArgs": { "command": "git status" }
        })
        .to_string(),
        serde_json::json!({
            "hookEventName": "PreToolUse",
            "toolName": "powershell",
            "workingDirectory": plain_s,
            "toolArgs": { "command": "git status" }
        })
        .to_string(),
        serde_json::json!({
            "kind": "shell",
            "fullCommandText": "git status",
            "possiblePaths": [format!("{managed_s}/lib.rs")]
        })
        .to_string(),
        serde_json::json!({
            "kind": "shell",
            "fullCommandText": "git status",
            "possiblePaths": [format!("{plain_s}/lib.rs")]
        })
        .to_string(),
        "{not valid json".to_string(),
    ]
    .join("\n")
        + "\n";

    let root_s = root.to_string_lossy().to_string();
    let laws_s = root
        .join(".lawgiver")
        .join("laws")
        .to_string_lossy()
        .to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_lawgiver"))
        .args(["-C", &root_s, "hook", "-p", &laws_s, "-S"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn lawgiver hook -S");

    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin
            .write_all(stdin_lines.as_bytes())
            .expect("write NDJSON lines");
    }

    let output = child.wait_with_output().expect("wait lawgiver hook -S");
    let out = String::from_utf8(output.stdout).expect("utf8 stdout");
    let err = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stream mode must exit 0 on EOF; stderr={err}"
    );

    let responses: Vec<Value> = out
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(parse_json)
        .collect();
    assert_eq!(
        responses.len(),
        5,
        "expected 5 NDJSON responses, got: {out}"
    );

    // 1. PreToolUse inside managed repo -> deny with additionalContext
    assert_eq!(responses[0]["permissionDecision"], "deny");
    assert!(
        responses[0]["additionalContext"]
            .as_str()
            .unwrap_or("")
            .contains("wrapper VCS CLI"),
        "expected @context in additionalContext: {}",
        responses[0]
    );

    // 2. PreToolUse inside plain repo -> allow
    assert_eq!(responses[1]["permissionDecision"], "allow");

    // 3. PermissionRequest inside managed repo -> reject with feedback
    assert_eq!(responses[2]["kind"], "reject");
    assert!(
        responses[2]["feedback"]
            .as_str()
            .unwrap_or("")
            .contains("hooks/no-raw-vcs-in-managed-repo"),
        "expected law ID in feedback: {}",
        responses[2]
    );

    // 4. PermissionRequest inside plain repo -> no-result
    assert_eq!(responses[3]["kind"], "no-result");

    // 5. Malformed JSON line -> fail closed without terminating stream
    assert_eq!(responses[4]["permissionDecision"], "deny");
}

#[test]
fn hook_rejects_stream_combined_with_input_file() {
    let dir = tempfile::tempdir().unwrap();
    let laws = dir.path().join("laws");
    fs::create_dir_all(&laws).unwrap();
    fs::write(laws.join("inert.dl"), "@law test/inert\n@lang hook\n").unwrap();
    let (code, out, _) = run_cli(&[
        "hook",
        "-p",
        &laws.to_string_lossy(),
        "-S",
        "-i",
        "payload.json",
    ]);
    assert_eq!(code, 2, "combining -S and -i must fail with exit 2");
    let json = parse_json(&out);
    assert_eq!(json["ok"], false);
    assert_eq!(json["error"]["code"], "invalid_args");
}

#[test]
fn hook_claude_and_codex_formats_emit_hook_specific_output_and_never_force_allow() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let managed = root.join("managed").join("sub");
    let plain = root.join("plain");
    fs::create_dir_all(root.join("managed").join(".vcs-wrapper")).expect("create marker dir");
    fs::write(
        root.join("managed").join(".vcs-wrapper").join("meta.json"),
        "{}",
    )
    .expect("write marker");
    fs::create_dir_all(&managed).expect("create managed");
    fs::create_dir_all(&plain).expect("create plain");
    copy_example_laws(root, &["hooks.dl"]);

    let managed_s = managed.to_string_lossy().replace('\\', "/");
    let plain_s = plain.to_string_lossy().replace('\\', "/");
    let root_s = root.to_string_lossy().to_string();
    let laws_s = root
        .join(".lawgiver")
        .join("laws")
        .to_string_lossy()
        .to_string();

    let pre_deny = root.join("pre_deny.json");
    let pre_allow = root.join("pre_allow.json");
    let perm_deny = root.join("perm_deny.json");
    let perm_allow = root.join("perm_allow.json");

    fs::write(
        &pre_deny,
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": managed_s,
            "tool_input": { "command": "git status" }
        })
        .to_string(),
    )
    .expect("write pre_deny");
    fs::write(
        &pre_allow,
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": plain_s,
            "tool_input": { "command": "git status" }
        })
        .to_string(),
    )
    .expect("write pre_allow");
    fs::write(
        &perm_deny,
        serde_json::json!({
            "hook_event_name": "PermissionRequest",
            "tool_name": "Bash",
            "cwd": managed_s,
            "tool_input": { "command": "git status" }
        })
        .to_string(),
    )
    .expect("write perm_deny");
    fs::write(
        &perm_allow,
        serde_json::json!({
            "hook_event_name": "PermissionRequest",
            "tool_name": "Bash",
            "cwd": plain_s,
            "tool_input": { "command": "git status" }
        })
        .to_string(),
    )
    .expect("write perm_allow");

    for fmt in ["claude", "codex"] {
        let (code, out, _) = run_cli(&[
            "-C",
            &root_s,
            "hook",
            "-p",
            &laws_s,
            "-f",
            fmt,
            "-i",
            &pre_deny.to_string_lossy(),
        ]);
        assert_eq!(code, 0, "{fmt} PreToolUse deny must exit 0");
        let j = parse_json(&out);
        assert_eq!(j["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert_eq!(j["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(j["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or("")
            .contains("hooks/no-raw-vcs-in-managed-repo"));
        assert!(j["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap_or("")
            .contains("wrapper VCS CLI"));

        let (code, out, _) = run_cli(&[
            "-C",
            &root_s,
            "hook",
            "-p",
            &laws_s,
            "-f",
            fmt,
            "-i",
            &pre_allow.to_string_lossy(),
        ]);
        assert_eq!(code, 0, "{fmt} PreToolUse allow must exit 0");
        assert_eq!(
            parse_json(&out),
            serde_json::json!({}),
            "{fmt} allow must emit empty object so user confirmation prompts are never bypassed"
        );

        let (code, out, _) = run_cli(&[
            "-C",
            &root_s,
            "hook",
            "-p",
            &laws_s,
            "-f",
            fmt,
            "-i",
            &perm_deny.to_string_lossy(),
        ]);
        assert_eq!(code, 0, "{fmt} PermissionRequest deny must exit 0");
        let j = parse_json(&out);
        assert_eq!(
            j["hookSpecificOutput"]["hookEventName"],
            "PermissionRequest"
        );
        assert_eq!(j["hookSpecificOutput"]["decision"]["behavior"], "deny");
        assert!(j["hookSpecificOutput"]["decision"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("hooks/no-raw-vcs-in-managed-repo"));

        let (code, out, _) = run_cli(&[
            "-C",
            &root_s,
            "hook",
            "-p",
            &laws_s,
            "-f",
            fmt,
            "-i",
            &perm_allow.to_string_lossy(),
        ]);
        assert_eq!(code, 0, "{fmt} PermissionRequest allow must exit 0");
        assert_eq!(parse_json(&out), serde_json::json!({}));
    }

    // Broken workspace law fails closed in claude/codex mode.
    let broken = root.join("broken");
    fs::create_dir_all(broken.join(".lawgiver").join("laws")).expect("mkdir broken");
    fs::write(
        broken.join(".lawgiver").join("laws").join("bad.dl"),
        "@law broken/syntax\nviolation( :-",
    )
    .expect("write bad.dl");
    let broken_s = broken.to_string_lossy().to_string();
    let broken_laws_s = broken
        .join(".lawgiver")
        .join("laws")
        .to_string_lossy()
        .to_string();
    let (code, out, _) = run_cli(&[
        "-C",
        &broken_s,
        "hook",
        "-p",
        &broken_laws_s,
        "-f",
        "claude",
        "-i",
        &pre_allow.to_string_lossy(),
    ]);
    assert_eq!(
        code, 0,
        "fail-closed claude hook must exit 0 with deny JSON"
    );
    let j = parse_json(&out);
    assert_eq!(j["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(j["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap_or("")
        .contains("fail-closed"));
}

#[test]
fn doctor_flags_guidance_vs_hook_conflicts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let laws_dir = root.join(".lawgiver").join("laws");
    fs::create_dir_all(&laws_dir).expect("mkdir laws");

    fs::write(
        laws_dir.join("hooks.dl"),
        r#"
@law hook/no-force-push
@severity error
@message "Never force-push."
@lang hook

violation("hook", 1, 1, Cmd) :-
    hook_command(_, Cmd),
    matches(Cmd, "\\bgit\\s+push\\b.*--force\\b").
"#,
    )
    .expect("write hooks.dl");

    // 1. Guidance recommending the blocked command must trigger a doctor conflict (exit 2).
    fs::write(
        root.join("CLAUDE.md"),
        "# Deploy\nRun `git push --force origin main` after rebasing.\n",
    )
    .expect("write CLAUDE.md");

    let root_s = root.to_string_lossy().to_string();
    let (code, out, _) = run_cli(&["-C", &root_s, "doctor"]);
    assert_eq!(code, 2, "guidance/hook conflict must fail doctor:\n{out}");
    let j = parse_json(&out);
    assert_eq!(j["data"]["healthy"], false);
    let checks = j["data"]["checks"].as_array().expect("checks array");
    let conflict_check = checks
        .iter()
        .find(|c| c["name"] == "guidance_hook_conflicts")
        .expect("guidance_hook_conflicts check");
    assert_eq!(conflict_check["ok"], false);
    assert!(conflict_check["detail"]
        .as_str()
        .unwrap_or("")
        .contains("hook/no-force-push"));

    // 2. Guidance prohibiting the blocked command must pass doctor cleanly.
    fs::write(
        root.join("CLAUDE.md"),
        "# Deploy\nNever run `git push --force origin main`.\n",
    )
    .expect("rewrite CLAUDE.md");

    let (code2, out2, _) = run_cli(&["-C", &root_s, "doctor"]);
    assert_eq!(code2, 0, "prohibition guidance must pass doctor:\n{out2}");
    let j2 = parse_json(&out2);
    assert_eq!(j2["data"]["healthy"], true);
}

#[test]
fn doctor_checks_only_the_replacement_column_of_instead_tables() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let laws_dir = root.join(".lawgiver").join("laws");
    fs::create_dir_all(&laws_dir).expect("mkdir laws");
    fs::write(
        laws_dir.join("hooks.dl"),
        r#"
@law hook/no-git
@severity error
@message "Use the wrapper."
@lang hook
violation("hook", 1, 1, Bin) :- shell_cmd(_, _, Bin, _, _), Bin = "git".
"#,
    )
    .expect("write hooks.dl");
    let root_s = root.to_string_lossy().to_string();

    let cases = [
        // A replaced command is not a recommendation, with or without an escaped pipe.
        (
            r"| You'd reach for | Use `vc` instead |
| --- | --- |
| `git status` | `vc status` |
| `git log \| cat` | `vc history` |
",
            None,
        ),
        // The replacement column is a recommendation.
        (
            r"| Old | Use this instead |
| --- | --- |
| `vc status` | `git status` |
",
            Some("CLAUDE.md:3 recommends `git status`"),
        ),
        // A command in both columns is still recommended.
        (
            r"| Old | Use this instead |
| --- | --- |
| `git status` | `git status` |
",
            Some("CLAUDE.md:3 recommends `git status`"),
        ),
        // A table without a replacement column recommends its commands.
        (
            r"| Task | Command |
| --- | --- |
| Status | `git status` |
",
            Some("CLAUDE.md:3 recommends `git status`"),
        ),
        // Text after the table is outside it.
        (
            r"| Old | Use this instead |
| --- | --- |
| `git diff` | `vc diff` |

Run `git status` | now.
",
            Some("CLAUDE.md:5 recommends `git status`"),
        ),
    ];
    for (guidance, expected) in cases {
        fs::write(root.join("CLAUDE.md"), guidance).expect("write CLAUDE.md");
        let (code, out, _) = run_cli(&["-C", &root_s, "doctor"]);
        let j = parse_json(&out);
        let check = j["data"]["checks"]
            .as_array()
            .expect("checks array")
            .iter()
            .find(|c| c["name"] == "guidance_hook_conflicts")
            .expect("guidance_hook_conflicts check");
        match expected {
            None => {
                assert_eq!(code, 0, "{guidance}\n{out}");
                assert_eq!(check["ok"], true, "{guidance}\n{out}");
            }
            Some(conflict) => {
                assert_eq!(code, 2, "{guidance}\n{out}");
                let detail = check["detail"].as_str().expect("detail");
                assert!(detail.starts_with("1 conflict(s)"), "{guidance}\n{out}");
                assert!(detail.contains(conflict), "{guidance}\n{out}");
            }
        }
    }
}

#[test]
fn hook_supports_shadow_decision_ask_approvals_and_repeat_deny_escalation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let laws_dir = root.join(".lawgiver").join("laws");
    fs::create_dir_all(&laws_dir).expect("mkdir laws");

    fs::write(
        laws_dir.join("hooks.dl"),
        r#"
@law hook/shadow-ls
@severity shadow
@message "Shadow observation of ls."
@lang hook
violation("hook", 1, 1, Bin) :- shell_cmd(_, _, Bin, _, _), Bin = "ls".

@law hook/ask-deploy
@severity error
@decision ask
@message "Confirm before running deploy."
@lang hook
violation("hook", 1, 1, Bin) :- shell_cmd(_, _, Bin, _, _), Bin = "deploy".

@law hook/deny-rm
@severity error
@message "Destructive rm blocked."
@lang hook
violation("hook", 1, 1, Bin) :- shell_cmd(_, _, Bin, _, _), Bin = "rm".
"#,
    )
    .expect("write hooks.dl");

    let root_s = root.to_string_lossy().to_string();
    let laws_s = laws_dir.to_string_lossy().to_string();

    // 1. Shadow law allows execution and logs to the user's worktree state directory.
    let ls_payload = root.join("ls.json");
    fs::write(
        &ls_payload,
        r#"{"session_id":"sess-1","tool_name":"bash","tool_input":{"command":"ls -la"}}"#,
    )
    .expect("write ls.json");
    let (code, out, _) = run_cli(&[
        "-C",
        &root_s,
        "hook",
        "-p",
        &laws_s,
        "-f",
        "copilot",
        "-i",
        &ls_payload.to_string_lossy(),
    ]);
    assert_eq!(code, 0);
    assert_eq!(parse_json(&out)["permissionDecision"], "allow");
    let shadow_log = fs::read_to_string(shadow_log_path(root)).expect("shadow.jsonl must exist");
    assert!(shadow_log.contains("hook/shadow-ls"));
    let shadow_entry: serde_json::Value =
        serde_json::from_str(shadow_log.lines().next().expect("shadow line"))
            .expect("parse shadow entry");
    assert_eq!(shadow_entry["schemaVersion"], 1);

    // 2. @decision ask emits ask in both Copilot and Claude formats.
    let deploy_payload = root.join("deploy.json");
    fs::write(
        &deploy_payload,
        r#"{"session_id":"sess-1","tool_name":"bash","tool_input":{"command":"deploy prod"}}"#,
    )
    .expect("write deploy.json");
    let (_, copilot_ask, _) = run_cli(&[
        "-C",
        &root_s,
        "hook",
        "-p",
        &laws_s,
        "-f",
        "copilot",
        "-i",
        &deploy_payload.to_string_lossy(),
    ]);
    assert_eq!(parse_json(&copilot_ask)["permissionDecision"], "ask");
    let (_, claude_ask, _) = run_cli(&[
        "-C",
        &root_s,
        "hook",
        "-p",
        &laws_s,
        "-f",
        "claude",
        "-i",
        &deploy_payload.to_string_lossy(),
    ]);
    assert_eq!(
        parse_json(&claude_ask)["hookSpecificOutput"]["permissionDecision"],
        "ask"
    );

    // 3. Scoped single-use approval grants one execution, then expires.
    let (apr_code, apr_out, _) = run_cli(&[
        "-C",
        &root_s,
        "approve",
        "-l",
        "hook/deny-rm",
        "-c",
        "rm",
        "-t",
        "60",
        "-u",
        "1",
    ]);
    assert_eq!(apr_code, 0, "approve must succeed:\n{apr_out}");
    let rm_payload = root.join("rm.json");
    fs::write(
        &rm_payload,
        r#"{"session_id":"sess-1","tool_name":"bash","tool_input":{"command":"rm -rf build"}}"#,
    )
    .expect("write rm.json");
    let (_, first_rm, _) = run_cli(&[
        "-C",
        &root_s,
        "hook",
        "-p",
        &laws_s,
        "-f",
        "copilot",
        "-i",
        &rm_payload.to_string_lossy(),
    ]);
    assert_eq!(
        parse_json(&first_rm)["permissionDecision"],
        "allow",
        "first call must consume single-use approval"
    );

    // 4. Next 3 calls deny, and the 3rd denial escalates with repeat-denial guidance.
    let mut third_reason = String::new();
    for attempt in 1..=3 {
        let (_, rm_out, _) = run_cli(&[
            "-C",
            &root_s,
            "hook",
            "-p",
            &laws_s,
            "-f",
            "copilot",
            "-i",
            &rm_payload.to_string_lossy(),
        ]);
        let j = parse_json(&rm_out);
        assert_eq!(j["permissionDecision"], "deny");
        let reason = j["permissionDecisionReason"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        if attempt < 3 {
            assert!(!reason.contains("Repeated denial"));
        } else {
            third_reason = reason;
        }
    }
    assert!(
        third_reason.contains("Repeated denial (3x"),
        "expected repeat-deny escalation on 3rd denial, got: {third_reason}"
    );
}

#[test]
fn baseline_v2_exact_severity() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let root_s = root.to_string_lossy().to_string();
    let laws_dir = root.join(".lawgiver").join("laws");
    let src_dir = root.join("src");
    fs::create_dir_all(&laws_dir).expect("mkdir laws");
    fs::create_dir_all(&src_dir).expect("mkdir src");

    fs::write(
        laws_dir.join("severity.dl"),
        r#"
@law demo/exact
@severity warning
@message "Exact warning."
@lang rust
violation(F, L, C, "exact") :- macro_call(F, L, C, "println", false).

@law demo/promotion
@severity warning
@message "Promoted diagnostic."
@lang rust
violation(F, L, C, "promotion") :- macro_call(F, L, C, "println", false).

@law demo/downgrade
@severity error
@message "Downgraded diagnostic."
@lang rust
violation(F, L, C, "downgrade") :- macro_call(F, L, C, "println", false).
"#,
    )
    .expect("write severity.dl");

    fs::write(
        src_dir.join("lib.rs"),
        "pub fn alpha() {\n    println!(\"baseline\");\n}\n",
    )
    .expect("write baseline src");

    let (baseline_code, baseline_out, baseline_err) = run_cli(&["-C", &root_s, "baseline", "-N"]);
    assert_eq!(
        baseline_code, 0,
        "v2 baseline must generate: {baseline_err}\n{baseline_out}"
    );

    let baseline_file = root.join(".lawgiver").join("baseline.json");
    let baseline_raw = fs::read_to_string(&baseline_file).expect("read generated baseline");
    let baseline_json: Value = serde_json::from_str(&baseline_raw).expect("parse baseline");
    assert_eq!(baseline_json["version"], 2);
    let entries = baseline_json["entries"]
        .as_array()
        .expect("baseline entries");
    assert_eq!(
        entries.len(),
        3,
        "baseline must contain raw per-law entries"
    );

    for (law_id, severity) in [
        ("demo/exact", "warning"),
        ("demo/promotion", "warning"),
        ("demo/downgrade", "error"),
    ] {
        let entry = entries
            .iter()
            .find(|entry| entry["lawId"] == law_id)
            .unwrap_or_else(|| panic!("missing baseline entry for {law_id}: {entries:?}"));
        assert_eq!(entry["severity"], severity);
        assert_eq!(entry["count"], 1);
    }

    fs::write(
        src_dir.join("lib.rs"),
        "pub fn alpha() {\n    println!(\"baseline\");\n    println!(\"extra\");\n}\n",
    )
    .expect("write extra finding");
    fs::write(
        root.join("lawgiver.toml"),
        r#"
[laws."demo/promotion"]
severity = "error"

[laws."demo/downgrade"]
severity = "warning"
"#,
    )
    .expect("write effective-severity overrides");

    let baseline_s = baseline_file.to_string_lossy().to_string();
    let (enforce_code, enforce_out, enforce_err) =
        run_cli(&["-C", &root_s, "enforce", "-N", "-b", &baseline_s]);
    assert_eq!(
        enforce_code, 1,
        "promoted findings must remain visible: {enforce_err}\n{enforce_out}"
    );
    let enforce_json = parse_json(&enforce_out);
    assert_eq!(enforce_json["data"]["summary"]["baselineSuppressed"], 1);

    let findings = enforce_json["data"]["findings"]
        .as_array()
        .expect("findings array");
    let exact: Vec<&Value> = findings
        .iter()
        .filter(|finding| finding["law_id"] == "demo/exact")
        .collect();
    assert_eq!(exact.len(), 1, "one exact-key finding should be extra");
    assert_eq!(exact[0]["severity"], "warning");

    let promoted: Vec<&Value> = findings
        .iter()
        .filter(|finding| finding["law_id"] == "demo/promotion")
        .collect();
    assert_eq!(
        promoted.len(),
        2,
        "promotion must defeat the warning budget"
    );
    assert!(
        promoted
            .iter()
            .all(|finding| finding["severity"] == "error"),
        "promoted findings must remain error severity: {promoted:?}"
    );

    let downgraded: Vec<&Value> = findings
        .iter()
        .filter(|finding| finding["law_id"] == "demo/downgrade")
        .collect();
    assert_eq!(
        downgraded.len(),
        2,
        "downgrade must defeat the error budget"
    );
    assert!(
        downgraded
            .iter()
            .all(|finding| finding["severity"] == "warning"),
        "downgraded findings must remain warning severity: {downgraded:?}"
    );

    for bad_raw in [
        r#"{"generatedAtUnix":1,"entries":[]}"#,
        r#"{"version":1,"generatedAtUnix":1,"entries":[]}"#,
        r#"{"version":0,"generatedAtUnix":1,"entries":[]}"#,
        r#"{"version":3,"generatedAtUnix":1,"entries":[]}"#,
        r#"{"version":2,"generatedAtUnix":1,"entries":[{"lawId":"demo/exact","file":"src/lib.rs","symbol":"exact","count":1}]}"#,
    ] {
        fs::write(&baseline_file, bad_raw).expect("write bad v2 baseline");
        let (bad_code, bad_out, _) = run_cli(&["-C", &root_s, "enforce", "-N", "-b", &baseline_s]);
        assert_eq!(
            bad_code, 2,
            "strict v2 baseline must reject `{bad_raw}`:\n{bad_out}"
        );
    }
}

#[test]
fn baseline_ratchets_findings_across_line_shifts_and_github_annotations_emit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let laws_dir = root.join(".lawgiver").join("laws");
    let src_dir = root.join("src");
    fs::create_dir_all(&laws_dir).expect("mkdir laws");
    fs::create_dir_all(&src_dir).expect("mkdir src");

    fs::write(
        laws_dir.join("policy.dl"),
        r#"
@law demo/no-println
@severity error
@message "Do not call println."
@lang rust
violation(F, L, C, "println") :- macro_call(F, L, C, "println", false).

@law demo/shadow-note
@severity shadow
@message "Shadow observe fn."
@lang rust
violation(F, L, C, Name) :- fn_meta(F, L, C, Name, _, _, _, _).
"#,
    )
    .expect("write policy.dl");

    fs::write(
        src_dir.join("lib.rs"),
        "pub fn alpha() {\n    println!(\"legacy\");\n}\n",
    )
    .expect("write lib.rs");

    let root_s = root.to_string_lossy().to_string();

    // 1. Baseline captures existing finding.
    let (b_code, b_out, _) = run_cli(&["-C", &root_s, "baseline", "-N"]);
    assert_eq!(b_code, 0, "baseline must succeed:\n{b_out}");
    assert!(root.join(".lawgiver").join("baseline.json").is_file());

    // 2. Shift line numbers by inserting blank lines — baseline still suppresses legacy finding!
    fs::write(
        src_dir.join("lib.rs"),
        "\n\n\npub fn alpha() {\n    println!(\"legacy\");\n}\n",
    )
    .expect("shift lib.rs");
    let (e_code, e_out, _) = run_cli(&[
        "-C",
        &root_s,
        "enforce",
        "-N",
        "-b",
        ".lawgiver/baseline.json",
    ]);
    assert_eq!(
        e_code, 0,
        "baselined finding shifted lines must pass:\n{e_out}"
    );
    let ej = parse_json(&e_out);
    assert_eq!(ej["data"]["summary"]["errors"], 0);
    assert_eq!(ej["data"]["summary"]["baselineSuppressed"], 1);

    // 3. Adding a new violation breaks the ratchet and emits GitHub Actions annotations.
    fs::write(
        src_dir.join("lib.rs"),
        "\n\n\npub fn alpha() {\n    println!(\"legacy\");\n    println!(\"new\");\n}\n",
    )
    .expect("add new violation");
    let (gh_code, gh_out, _) = run_cli(&[
        "-C",
        &root_s,
        "enforce",
        "-N",
        "-b",
        ".lawgiver/baseline.json",
        "-f",
        "github",
    ]);
    assert_eq!(gh_code, 1, "new finding beyond baseline count must fail");
    assert!(gh_out.contains("::error file=src/lib.rs,line=6,"));
    assert!(gh_out.contains("title=demo/no-println::"));
    assert!(
        !gh_out.contains("demo/shadow-note"),
        "shadow must not emit github annotations"
    );
}

#[test]
fn diff_detects_law_weakening_and_sync_generates_agent_configs() {
    let base_dir = tempfile::tempdir().expect("base tempdir");
    let head_dir = tempfile::tempdir().expect("head tempdir");

    for dir in [base_dir.path(), head_dir.path()] {
        let laws_dir = dir.join(".lawgiver").join("laws");
        fs::create_dir_all(&laws_dir).expect("mkdir laws");
        fs::write(
            laws_dir.join("policy.dl"),
            r#"
@law sec/locked-rule
@severity error
@decision deny
@locked true
@message "Locked error."
violation(F, L, C, T) :- suppression(F, L, C, T).

@law sec/keep-rule
@severity error
@message "Keep me."
violation(F, L, C, T) :- suppression(F, L, C, T).
"#,
        )
        .expect("write policy.dl");
    }

    let base_s = base_dir.path().to_string_lossy().to_string();
    let head_s = head_dir.path().to_string_lossy().to_string();

    // 1. Identical laws pass diff.
    let (ok_code, ok_out, _) = run_cli(&["-C", &head_s, "diff", "-p", &base_s]);
    assert_eq!(ok_code, 0, "identical laws must pass diff:\n{ok_out}");
    assert_eq!(parse_json(&ok_out)["data"]["passed"], true);

    // 2. Weakening (deleting sec/keep-rule, downgrading + unlocking sec/locked-rule) fails diff.
    fs::write(
        head_dir
            .path()
            .join(".lawgiver")
            .join("laws")
            .join("policy.dl"),
        r#"
@law sec/locked-rule
@severity warning
@decision warn
@message "Downgraded and unlocked."
violation(F, L, C, T) :- suppression(F, L, C, T).
"#,
    )
    .expect("weaken policy.dl");
    let (w_code, w_out, _) = run_cli(&["-C", &head_s, "diff", "-p", &base_s]);
    assert_eq!(w_code, 1, "weakened laws must exit 1:\n{w_out}");
    let wj = parse_json(&w_out);
    assert_eq!(wj["data"]["passed"], false);
    let kinds: Vec<&str> = wj["data"]["weakened"]
        .as_array()
        .expect("weakened array")
        .iter()
        .filter_map(|item| item["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"removed"));
    assert!(kinds.contains(&"severity_downgraded"));
    assert!(kinds.contains(&"decision_weakened"));
    assert!(kinds.contains(&"unlocked"));

    // 3. `lawgiver hook-install` preserves existing Claude settings keys and writes all 3 agent configs.
    let claude_dir = head_dir.path().join(".claude");
    fs::create_dir_all(&claude_dir).expect("mkdir .claude");
    fs::write(
        claude_dir.join("settings.json"),
        r#"{"theme":"dark","customFlag":true}"#,
    )
    .expect("seed claude settings");

    let (dry_code, dry_out, _) = run_cli(&["-C", &head_s, "hook-install", "-a", "all", "-n"]);
    assert_eq!(dry_code, 0, "hook-install dry-run must succeed:\n{dry_out}");
    assert!(!head_dir.path().join(".codex").join("hooks.json").exists());

    let (hi_code, hi_out, _) = run_cli(&["-C", &head_s, "hook-install", "-a", "all"]);
    assert_eq!(hi_code, 0, "hook-install must succeed:\n{hi_out}");
    let hi_json = parse_json(&hi_out);
    assert_eq!(hi_json["command"], "hook-install");
    let claude_json: Value = serde_json::from_str(
        &fs::read_to_string(claude_dir.join("settings.json")).expect("read claude settings"),
    )
    .expect("parse claude settings");
    assert_eq!(
        claude_json["theme"], "dark",
        "existing keys must be preserved"
    );
    assert!(claude_json["hooks"]["PreToolUse"].is_array());
    assert_eq!(
        claude_json["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
        format!(
            "lawgiver hook -f claude -p '{}'",
            claude_dir
                .join("hooks")
                .join("lawgiver")
                .join("laws")
                .display()
        )
    );
    let codex_dir = head_dir.path().join(".codex");
    let codex_json =
        parse_json(&fs::read_to_string(codex_dir.join("hooks.json")).expect("read Codex hooks"));
    let codex_command = format!(
        "lawgiver hook -f codex -p '{}'",
        codex_dir
            .join("hooks")
            .join("lawgiver")
            .join("laws")
            .display()
    );
    let codex_hook = &codex_json["hooks"]["PreToolUse"][0]["hooks"][0];
    assert_eq!(codex_hook["command"], codex_command);
    assert_eq!(codex_hook["command_windows"], codex_command);
    let copilot_hooks = head_dir.path().join(".github").join("hooks");
    let copilot_json = parse_json(
        &fs::read_to_string(copilot_hooks.join("lawgiver.json")).expect("read Copilot hooks"),
    );
    assert_eq!(
        copilot_json["hooks"]["preToolUse"][0]["powershell"],
        format!(
            "lawgiver hook -f copilot -p '{}'",
            copilot_hooks.join("lawgiver-laws").display()
        )
    );
}

#[test]
fn ordered_session_events_require_a_fresh_completed_run() {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let laws = dir.path().join(".lawgiver/laws");
    fs::create_dir_all(&laws).unwrap();
    fs::write(
        laws.join("hooks.dl"),
        include_str!("../../../examples/hooks.dl"),
    )
    .unwrap();
    let laws_s = laws.to_string_lossy().to_string();
    let send = |payload: Value| {
        let path = dir.path().join("call.json");
        fs::write(&path, payload.to_string()).unwrap();
        let out = Command::new(bin())
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .arg("-C")
            .arg(dir.path())
            .args(["hook", "-p", &laws_s, "-f", "claude", "-i"])
            .arg(path)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        parse_json(&String::from_utf8(out.stdout).unwrap())
    };
    let edit = || {
        send(
            serde_json::json!({"hookEventName":"PostToolUse","sessionId":"s","toolName":"edit","toolArgs":{"path":"src/a.rs"}}),
        )
    };
    let stop = || send(serde_json::json!({"hookEventName":"Stop","sessionId":"s"}));
    let run = |event: &str, id: &str, status: Value| {
        send(
            serde_json::json!({"hookEventName":event,"sessionId":"s","toolName":"bash","tool_use_id":id,
            "toolArgs":{"command":"cargo test --workspace"},"tool_response":status}),
        )
    };
    let start = |id| run("PreToolUse", id, Value::Null);
    let finish = |id| run("PostToolUse", id, serde_json::json!({"exit_code":0}));
    start("early");
    finish("early");
    edit();
    assert_eq!(stop()["decision"], "block", "pass before edit");
    start("overlap");
    edit();
    finish("overlap");
    assert_eq!(stop()["decision"], "block", "edit during run");
    start("unknown");
    run("PostToolUse", "unknown", Value::Null);
    finish("unmatched");
    assert_eq!(stop()["decision"], "block", "missing result or start");
    start("failed");
    run("PostToolUseFailure", "failed", Value::Null);
    assert_eq!(stop()["decision"], "block", "failed result");
    for event in ["PreToolUse", "PostToolUse"] {
        send(
            serde_json::json!({"hookEventName":event,"sessionId":"s","toolName":"bash",
            "toolCallId":"masked","toolArgs":{"command":"cargo test\ntrue"},"toolResponse":{"exitCode":0}}),
        );
    }
    assert_eq!(
        stop()["decision"],
        "block",
        "exit code belongs to a later command"
    );
    start("fresh");
    finish("fresh");
    assert_eq!(stop(), serde_json::json!({}));
    let state = fs::read_dir(home.path().join(".lawgiver/state"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let history = session_store(&state, "s");
    let events = history["sessions"]["s"]["events"].as_array().unwrap();
    assert_eq!(events.last().unwrap()["event"], "PostToolUse");
    assert_eq!(events.last().unwrap()["callId"], "fresh");
    edit();
    assert_eq!(stop()["decision"], "block", "repeat edit of the same file");
    send(serde_json::json!({"hookEventName":"SessionStart","sessionId":"s"}));
    assert_eq!(stop(), serde_json::json!({}));
    edit();
    start("");
    finish("");
    assert_eq!(stop()["decision"], "block", "missing host identity");
    for event in ["PreToolUse", "PostToolUse"] {
        send(
            serde_json::json!({"hookEventName":event,"sessionId":"s","isError":true,
            "toolCalls":[{"toolCallId":"batch","toolName":"bash","toolArgs":{"command":"cargo test"},
                          "toolResponse":{"exitCode":0}}]}),
        );
    }
    assert_eq!(
        stop()["decision"],
        "block",
        "failed batch cannot establish success"
    );

    fs::write(
        laws.join("history.dl"),
        r#"@law hook/observe-stop
@severity error
@message "Observed stop"
@lang hook
violation("<hook>", 1, 1, E) :- session_event(_, _, E, _, _), E = "Stop".
"#,
    )
    .unwrap();
    send(serde_json::json!({"hookEventName":"SessionStart","sessionId":"s"}));
    assert_eq!(stop()["decision"], "block", "a variable can observe Stop");
}

#[test]
fn stateful_session_lifecycle_and_git_diff_scoped_laws_work_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let root_s = root.to_string_lossy().to_string();
    let laws_dir = root.join(".lawgiver").join("laws");
    let src_dir = root.join("src");
    fs::create_dir_all(&laws_dir).expect("mkdir laws");
    fs::create_dir_all(&src_dir).expect("mkdir src");
    let laws_s = laws_dir.to_string_lossy().to_string();

    // 1. Stateful session Stop gate: SessionStart -> edit -> Stop(block) -> failed test -> Stop(block) -> ok test -> Stop(allow) -> SessionStart reset.
    fs::write(
        laws_dir.join("stop.dl"),
        r#"@law hook/stop-requires-tests
@severity error
@message "Run passing tests before stopping."
@lang hook

ok_test(Sid) :-
    session_test_run(Sid, Cmd, "ok"),
    contains(Cmd, "cargo test").

violation("<hook>", 1, 1, File) :-
    hook_event("Stop", _),
    session_edited(Sid, File),
    not ok_test(Sid).
"#,
    )
    .expect("write stop.dl");

    let send_hook = |name: &str, body: &str| -> Value {
        let p = root.join(name);
        fs::write(&p, body).expect("write payload");
        let (code, out, err) = run_cli(&[
            "-C",
            &root_s,
            "hook",
            "-p",
            &laws_s,
            "-f",
            "claude",
            "-i",
            &p.to_string_lossy(),
        ]);
        assert_eq!(code, 0, "hook {name} failed: {err}\n{out}");
        parse_json(&out)
    };

    let _ = send_hook(
        "s0.json",
        r#"{"hookEventName":"sessionStart","session_id":"sess-a"}"#,
    );
    let _ = send_hook(
        "s1.json",
        r#"{"hookEventName":"postToolUse","session_id":"sess-a","tool_name":"edit","tool_input":{"path":"src/lib.rs"}}"#,
    );
    let stop1 = send_hook(
        "s2.json",
        r#"{"hookEventName":"agentStop","session_id":"sess-a"}"#,
    );
    assert_eq!(
        stop1["decision"], "block",
        "Stop after edit without tests must block: {stop1}"
    );

    let _ = send_hook(
        "s3.json",
        r#"{"hookEventName":"postToolUse","session_id":"sess-a","tool_name":"bash","tool_input":{"command":"cargo test"},"tool_response":{"exit_code":1}}"#,
    );
    let stop2 = send_hook(
        "s4.json",
        r#"{"hookEventName":"Stop","session_id":"sess-a"}"#,
    );
    assert_eq!(
        stop2["decision"], "block",
        "Stop after failing test must still block: {stop2}"
    );

    let _ = send_hook(
        "s5.json",
        r#"{"hookEventName":"PostToolUse","session_id":"sess-a","tool_name":"bash","tool_input":{"command":"cargo test --workspace"},"tool_response":{"exit_code":0}}"#,
    );
    let stop3 = send_hook(
        "s6.json",
        r#"{"hookEventName":"Stop","session_id":"sess-a"}"#,
    );
    assert!(
        stop3.get("decision").is_none(),
        "Stop after passing test must allow ({{}}): {stop3}"
    );

    // 2. Diff-scoped code enforcement using `git_changed_file` and `git_changed_line`.
    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(root)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);

    fs::write(
        src_dir.join("old.rs"),
        "pub fn legacy() {\n    let _ = Some(1).unwrap();\n}\n",
    )
    .expect("write old.rs");
    fs::write(
        src_dir.join("active.rs"),
        "pub fn existing() {\n    let _ = Some(1).unwrap();\n}\n",
    )
    .expect("write active.rs");
    run_git(&["add", "src/old.rs", "src/active.rs"]);
    run_git(&["commit", "-q", "-m", "init"]);

    // Modify active.rs on line 5 with a new unwrap; old.rs and active.rs line 2 remain untouched.
    fs::write(
        src_dir.join("active.rs"),
        "pub fn existing() {\n    let _ = Some(1).unwrap();\n}\npub fn added() {\n    let _ = Some(2).unwrap();\n}\n",
    )
    .expect("modify active.rs");

    fs::write(
        laws_dir.join("diff_only.dl"),
        r#"@law rust/no-new-unwrap
@severity error
@message "Avoid adding `.unwrap()` on changed lines."
@lang rust

violation(File, Line, Col, "unwrap") :-
    git_changed_file(File, _),
    git_changed_line(File, Line),
    method_call(File, Line, Col, "unwrap", _, _).
"#,
    )
    .expect("write diff_only.dl");

    let (code, out, err) = run_cli(&["-C", &root_s, "enforce", "-f", "json", "src"]);
    assert_eq!(
        code, 1,
        "diff-scoped law must catch new unwrap: {err}\n{out}"
    );
    let j = parse_json(&out);
    let findings = j["data"]["findings"].as_array().expect("findings array");
    assert_eq!(
        findings.len(),
        1,
        "only the newly added unwrap on active.rs line 5 should fire, got: {findings:?}"
    );
    assert_eq!(findings[0]["file"], "src/active.rs");
    assert_eq!(findings[0]["line"], 5);
}

#[test]
fn enforce_evaluates_yaml_toml_and_indexed_json_laws_end_to_end() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let root_s = root.to_string_lossy().to_string();
    let laws_dir = root.join(".lawgiver").join("laws");
    fs::create_dir_all(&laws_dir).expect("laws dir");
    fs::create_dir_all(root.join(".github").join("workflows")).expect("workflows dir");
    fs::create_dir_all(root.join("specs")).expect("specs dir");
    fs::create_dir_all(root.join("src")).expect("src dir");

    fs::write(root.join("specs").join("submit.md"), "# Submit\n").expect("spec");
    fs::write(root.join("src").join("submit.rs"), "pub fn run() {}\n").expect("submit.rs");

    fs::write(
        root.join(".github").join("workflows").join("ci.yml"),
        "name: CI\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Bypass\n        continue-on-error: true\n        run: cargo test\n",
    )
    .expect("ci.yml");

    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nedition = \"2021\"\nlicense = \"MIT\"\n\n[dependencies]\nfoo = { version = \"*\" }\n",
    )
    .expect("Cargo.toml");

    fs::write(
        root.join("golden-paths.json"),
        "{\n  \"paths\": [\n    {\n      \"id\": \"submit\",\n      \"owner_files\": [\"src/submit.rs\"],\n      \"drift_watch_files\": [\"src/submit.rs\"]\n    },\n    {\n      \"id\": \"missing-spec\",\n      \"owner_files\": [\"src/submit.rs\"],\n      \"drift_watch_files\": [\"src/other.rs\"]\n    }\n  ]\n}\n",
    )
    .expect("golden-paths.json");

    fs::write(
        laws_dir.join("data_suite.dl"),
        r#"@law test/yaml-no-continue-on-error
@severity error
@message "CI workflow cannot enable continue-on-error: true."
@lang yaml

violation(File, Line, 1, ChildPath) :-
    data_field(File, Line, _, "continue-on-error", ChildPath, "bool"),
    data_scalar(File, _, ChildPath, "true", "bool").

@law test/toml-no-wildcard
@severity error
@message "Cargo.toml cannot use wildcard version."
@lang toml

violation(File, Line, 1, Dep) :-
    data_field(File, _, "dependencies", Dep, DepPath, "object"),
    data_field(File, Line, DepPath, "version", VerPath, "string"),
    data_scalar(File, _, VerPath, "*", "string").

@law test/json-spec-exists
@severity error
@message "Missing specs/<id>.md for golden path."
@lang any

violation(File, Line, 1, SpecPath) :-
    data_array_item(File, _, "paths", _, EntryPath, "object"),
    data_field(File, Line, EntryPath, "id", IdPath, "string"),
    data_scalar(File, _, IdPath, Id, "string"),
    concat("specs/", Id, ".md", SpecPath),
    !repo_file(SpecPath).
"#,
    )
    .expect("write data_suite.dl");

    let (code, out, err) = run_cli(&["-C", &root_s, "enforce", "-f", "json"]);
    assert_eq!(
        code, 1,
        "expected findings across yaml/toml/json: {err}\n{out}"
    );
    let j = parse_json(&out);
    let findings = j["data"]["findings"].as_array().expect("findings array");
    assert_eq!(findings.len(), 3, "expected 3 findings, got: {findings:?}");

    let by_law: std::collections::BTreeMap<&str, (&str, i64)> = findings
        .iter()
        .map(|f| {
            (
                f["law_id"].as_str().unwrap(),
                (f["file"].as_str().unwrap(), f["line"].as_i64().unwrap()),
            )
        })
        .collect();
    assert_eq!(
        by_law.get("test/yaml-no-continue-on-error"),
        Some(&(".github/workflows/ci.yml", 7))
    );
    assert_eq!(
        by_law.get("test/toml-no-wildcard"),
        Some(&("Cargo.toml", 7))
    );
    assert_eq!(
        by_law.get("test/json-spec-exists"),
        Some(&("golden-paths.json", 9))
    );
}

#[test]
fn enforce_supports_git_base_ref_and_explicit_changed_files_for_committed_pr_drift_lock() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let root_s = root.to_string_lossy().to_string();
    let laws_dir = root.join(".lawgiver").join("laws");
    let src_dir = root.join("src");
    let tests_dir = root.join("tests");
    fs::create_dir_all(&laws_dir).expect("laws dir");
    fs::create_dir_all(&src_dir).expect("src dir");
    fs::create_dir_all(&tests_dir).expect("tests dir");

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(root)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);

    fs::write(
        root.join("golden-paths.yaml"),
        "paths:\n  - id: submit\n    owner_files:\n      - src/submit.rs\n    oracle_files:\n      - tests/submit_oracle.rs\n    drift_watch_files:\n      - src/submit.rs\n",
    )
    .expect("write golden-paths.yaml");
    fs::write(src_dir.join("submit.rs"), "pub fn submit() {}\n").expect("write submit.rs");
    fs::write(tests_dir.join("submit_oracle.rs"), "#[test] fn ok() {}\n").expect("write oracle");
    fs::write(
        laws_dir.join("drift.dl"),
        r#"@law registry/drift-lock
@severity error
@message "Drift-watched file changed without updating its oracle."
@lang any

oracle_updated(File, EntryPath) :-
    data_array_item(File, _, "paths", _, EntryPath, "object"),
    data_field(File, _, EntryPath, "oracle_files", OraclesPath, "array"),
    data_array_item(File, _, OraclesPath, _, ItemPath, "string"),
    data_scalar(File, _, ItemPath, Oracle, "string"),
    git_changed_file(Oracle, _).

violation(File, Line, 1, Watched) :-
    data_array_item(File, _, "paths", _, EntryPath, "object"),
    data_field(File, _, EntryPath, "drift_watch_files", WatchPath, "array"),
    data_array_item(File, Line, WatchPath, _, ItemPath, "string"),
    data_scalar(File, _, ItemPath, Watched, "string"),
    git_changed_file(Watched, _),
    !oracle_updated(File, EntryPath).
"#,
    )
    .expect("write drift.dl");

    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "base"]);

    // Commit a change ONLY to src/submit.rs (working tree is now completely clean).
    fs::write(
        src_dir.join("submit.rs"),
        "pub fn submit() { let _ = 1; }\n",
    )
    .expect("edit submit");
    run_git(&["add", "src/submit.rs"]);
    run_git(&["commit", "-q", "-m", "pr change without oracle"]);

    // Without -r, working tree is clean so git_changed_file is empty.
    let (code_clean, out_clean, err_clean) = run_cli(&["-C", &root_s, "enforce", "-f", "json"]);
    assert_eq!(
        code_clean, 0,
        "clean tree without -r should pass: {err_clean}\n{out_clean}"
    );

    // With -r HEAD~1, committed PR change triggers drift lock on exact line 8.
    let (code_ref, out_ref, err_ref) =
        run_cli(&["-C", &root_s, "enforce", "-r", "HEAD~1", "-f", "json"]);
    assert_eq!(
        code_ref, 1,
        "-r HEAD~1 must catch committed drift: {err_ref}\n{out_ref}"
    );
    let j_ref = parse_json(&out_ref);
    let findings = j_ref["data"]["findings"].as_array().expect("findings");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["file"], "golden-paths.yaml");
    assert_eq!(findings[0]["line"], 8);

    // With explicit -G src/submit.rs, drift lock triggers without git diff.
    let (code_g, out_g, err_g) = run_cli(&[
        "-C",
        &root_s,
        "enforce",
        "-G",
        "src/submit.rs",
        "-f",
        "json",
    ]);
    assert_eq!(
        code_g, 1,
        "-G src/submit.rs must trigger drift lock: {err_g}\n{out_g}"
    );

    // With explicit -G src/submit.rs,tests/submit_oracle.rs, drift lock passes.
    let (code_g_ok, out_g_ok, err_g_ok) = run_cli(&[
        "-C",
        &root_s,
        "enforce",
        "-G",
        "src/submit.rs,tests/submit_oracle.rs",
        "-f",
        "json",
    ]);
    assert_eq!(
        code_g_ok, 0,
        "-G with both owner and oracle must pass: {err_g_ok}\n{out_g_ok}"
    );

    // Invalid -r base ref must fail closed with a nonzero exit code instead of silently passing.
    let (code_bad_ref, out_bad_ref, err_bad_ref) = run_cli(&[
        "-C",
        &root_s,
        "enforce",
        "-r",
        "nonexistent-base-ref-xyz",
        "-f",
        "json",
    ]);
    assert_ne!(
        code_bad_ref, 0,
        "invalid -r base ref must fail closed, got exit 0: {err_bad_ref}\n{out_bad_ref}"
    );
}

#[test]
fn enforce_evaluates_deep_rust_ast_and_concat_laws_end_to_end() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let root_s = root.to_string_lossy().to_string();
    let laws_dir = root.join(".lawgiver").join("laws");
    let src_dir = root.join("src");
    fs::create_dir_all(&laws_dir).expect("laws dir");
    fs::create_dir_all(&src_dir).expect("src dir");

    fs::write(src_dir.join("real_mod.rs"), "pub fn ok() {}\n").expect("real_mod.rs");
    fs::write(
        src_dir.join("lib.rs"),
        r#"use std::process::Command;

mod real_mod;
mod missing_mod;

pub fn canonical_commit() {}

pub fn bad_git() {
    let _ = Command::new("git")
        .arg("commit")
        .arg("--no-verify")
        .output();
}

#[cfg(test)]
mod tests {
    fn canonical_commit() {}
}

fn options(flag: bool) {
    a.write(false).open("read"); b.write(true).open("save");
    c.write(flag).open("unknown");
}
"#,
    )
    .expect("write lib.rs");

    fs::write(
        laws_dir.join("rust_deep.dl"),
        r#"@law test/single-owner
@severity error
@message "canonical_commit outside src/submit.rs."
@lang rust

violation(File, Line, Col, Name) :-
    symbol_decl(File, Line, Col, Name, _, _, false),
    Name == "canonical_commit",
    !matches(File, "(^|/)src/submit\\.rs$").

@law test/no-git-no-verify
@severity error
@message "Command::new chain passes --no-verify."
@lang rust

violation(File, Line, Col, Chain) :-
    method_chain(File, Line, Col, Root, "arg", Chain, false),
    matches(Root, "(^|::)Command::new$"),
    call_arg(File, Line, Col, "arg", 0, "string", "--no-verify", false).

@law test/write-then-open
@severity error
@message "Opening a path with writes enabled."
@lang rust

violation(File, Line, Col, Path) :-
    call_arg(File, Line, Col, "open", 0, "string", Path, false),
    method_chain_link(File, Line, Col, PrevLine, PrevCol),
    call_arg(File, PrevLine, PrevCol, "write", 0, "bool", "true", false).

@law test/mod-exists
@severity error
@message "External mod file is missing."
@lang rust

mod_exists(Name) :-
    module_decl(_, _, _, Name, false, false),
    concat("src/", Name, ".rs", Path),
    repo_file(Path).

violation(File, Line, Col, Name) :-
    module_decl(File, Line, Col, Name, false, false),
    !mod_exists(Name).
"#,
    )
    .expect("write rust_deep.dl");

    let (code, out, err) = run_cli(&["-C", &root_s, "enforce", "-f", "json"]);
    assert_eq!(code, 1, "expected deep Rust AST findings: {err}\n{out}");
    let j = parse_json(&out);
    let findings = j["data"]["findings"].as_array().expect("findings");
    assert_eq!(findings.len(), 4, "expected 4 findings, got: {findings:?}");

    let by_law: std::collections::BTreeMap<&str, i64> = findings
        .iter()
        .map(|f| (f["law_id"].as_str().unwrap(), f["line"].as_i64().unwrap()))
        .collect();
    assert_eq!(by_law.get("test/mod-exists"), Some(&4));
    assert_eq!(by_law.get("test/single-owner"), Some(&6));
    assert_eq!(by_law.get("test/no-git-no-verify"), Some(&11));
    let open = findings
        .iter()
        .find(|f| f["law_id"] == "test/write-then-open")
        .unwrap();
    assert_eq!(open["symbol"], "save");
}

#[test]
fn artifact_schema_versions_are_exposed_validated_and_fail_closed() {
    // 1. `lawgiver schema` and `lawgiver schema -s` expose all artifact schema versions.
    let (s_code, s_out, _) = run_cli(&["schema", "-s"]);
    assert_eq!(s_code, 0, "schema -s failed:\n{s_out}");
    let s_json = parse_json(&s_out);
    let av = &s_json["data"]["artifactVersions"];
    for key in [
        "factSchema",
        "law",
        "testSuite",
        "config",
        "baseline",
        "approvals",
        "sessionState",
        "shadowLog",
        "cache",
    ] {
        let expected = if matches!(key, "baseline" | "factSchema") {
            2
        } else {
            1
        };
        assert_eq!(
            av[key], expected,
            "expected artifactVersions.{key} == {expected}"
        );
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let root_s = root.to_string_lossy().to_string();
    let laws_dir = root.join(".lawgiver").join("laws");
    let tests_dir = root.join(".lawgiver").join("tests");
    fs::create_dir_all(&laws_dir).expect("laws dir");
    fs::create_dir_all(&tests_dir).expect("tests dir");

    // 2. Explicit `@schema 1` law loads and reports `schemaVersion: 1` in `lawgiver laws`.
    fs::write(
        laws_dir.join("v1.dl"),
        "@schema 1\n@law demo/v1\n@severity error\n@lang rust\nviolation(F, L, C, X) :- call(F, L, C, X, false), X == \"forbidden\".\n",
    )
    .expect("write v1.dl");
    let (l_code, l_out, _) = run_cli(&["-C", &root_s, "laws"]);
    assert_eq!(l_code, 0, "laws failed:\n{l_out}");
    let l_json = parse_json(&l_out);
    assert_eq!(l_json["data"]["laws"][0]["schemaVersion"], 1);

    // 3. `lawgiver.toml` rejects future `schema_version = 2`.
    let bad_cfg = root.join("bad-config.toml");
    fs::write(&bad_cfg, "schema_version = 2\n").expect("write bad config");
    let bad_cfg_s = bad_cfg.to_string_lossy().to_string();
    let (c_code, c_out, _) = run_cli(&["-C", &root_s, "laws", "-c", &bad_cfg_s]);
    assert_eq!(c_code, 2, "future config schema must fail:\n{c_out}");
    assert!(c_out.contains("upgrade lawgiver"));

    // 4. `.dl` with `@schema 2` fails closed.
    let bad_law_dir = tempfile::tempdir().expect("bad law dir");
    let bad_law_root = bad_law_dir.path();
    let bad_law_root_s = bad_law_root.to_string_lossy().to_string();
    fs::create_dir_all(bad_law_root.join(".lawgiver").join("laws")).expect("mkdir");
    fs::write(
        bad_law_root
            .join(".lawgiver")
            .join("laws")
            .join("future.dl"),
        "@schema 2\n@law demo/future\nviolation(F, L, C, X) :- call(F, L, C, X, false).\n",
    )
    .expect("write future.dl");
    let (fl_code, fl_out, _) = run_cli(&["-C", &bad_law_root_s, "laws"]);
    assert_eq!(fl_code, 2, "future law schema must fail:\n{fl_out}");
    assert!(fl_out.contains("upgrade lawgiver"));

    // 5. `*.test.toml` accepts `schema_version = 1` and rejects `schema_version = 2`.
    let good_suite = tests_dir.join("v1.test.toml");
    fs::write(
        &good_suite,
        "schema_version = 1\nlaws = [\"../laws/v1.dl\"]\n[[case]]\nlaw = \"demo/v1\"\ncode = \"fn ok() {}\"\nexpect = \"pass\"\n",
    )
    .expect("write v1.test.toml");
    let (t_code, t_out, _) = run_cli(&["-C", &root_s, "test", &good_suite.to_string_lossy()]);
    assert_eq!(t_code, 0, "v1 test suite must pass:\n{t_out}");

    let bad_suite = tests_dir.join("v2.test.toml");
    fs::write(
        &bad_suite,
        "schema_version = 2\nlaws = [\"../laws/v1.dl\"]\n[[case]]\nlaw = \"demo/v1\"\ncode = \"fn ok() {}\"\nexpect = \"pass\"\n",
    )
    .expect("write v2.test.toml");
    let (bt_code, bt_out, _) = run_cli(&["-C", &root_s, "test", &bad_suite.to_string_lossy()]);
    assert_eq!(bt_code, 2, "v2 test suite must fail:\n{bt_out}");
    assert!(bt_out.contains("upgrade lawgiver"));

    // 6. Baseline: only an exact v2 baseline loads. Omitted, v1, v0, future, aliased,
    //    and malformed entries fail closed; baseline generation never overwrites them.
    let baseline_file = root.join(".lawgiver").join("baseline.json");
    let baseline_s = baseline_file.to_string_lossy().to_string();
    fs::write(&baseline_file, r#"{"generatedAtUnix": 1, "entries": []}"#)
        .expect("write omitted-version baseline");
    let (bo_code, bo_out, _) = run_cli(&["-C", &root_s, "enforce", "-b", &baseline_s]);
    assert_eq!(
        bo_code, 2,
        "omitted-version baseline must fail closed:\n{bo_out}"
    );

    for bad_raw in [
        r#"{"generatedAtUnix": 1, "entries": []}"#,
        r#"{"version": 1, "generatedAtUnix": 1, "entries": []}"#,
        r#"{"version": 0, "generatedAtUnix": 1, "entries": []}"#,
        r#"{"version": 3, "generatedAtUnix": 1, "entries": []}"#,
        r#"{"schema_version": 2, "generatedAtUnix": 1, "entries": []}"#,
        r#"{"version": 2, "generatedAtUnix": 1, "entries": [{"lawId":"demo/v1","file":"src/lib.rs","symbol":"v","count":1}]}"#,
    ] {
        fs::write(&baseline_file, bad_raw).expect("write bad baseline");
        let (b_code, b_out, _) = run_cli(&["-C", &root_s, "enforce", "-b", &baseline_s]);
        assert_eq!(b_code, 2, "bad baseline `{bad_raw}` must fail:\n{b_out}");

        let (bw_code, bw_out, _) = run_cli(&["-C", &root_s, "baseline", "-o", &baseline_s]);
        assert_eq!(
            bw_code, 2,
            "baseline command must refuse to overwrite incompatible baseline `{bad_raw}`:\n{bw_out}"
        );
        assert_eq!(
            fs::read_to_string(&baseline_file).expect("re-read baseline"),
            bad_raw,
            "incompatible baseline.json must be preserved byte-for-byte"
        );
    }
    fs::remove_file(&baseline_file).expect("rm bad baseline");

    // 7. Approvals: legacy bare-array and omitted-schemaVersion envelope upgrade to v1;
    //    version 0, schemaVersion 2, and schema_version 2 fail closed without overwriting.
    let approvals_file = root.join(".lawgiver").join("approvals.json");
    fs::write(
        &approvals_file,
        r#"[{"id":"apr-legacy","lawId":"demo/v1","createdAtUnix":1,"expiresAtUnix":4102444800,"usesRemaining":2,"usedCount":0}]"#,
    )
    .expect("write legacy approvals");
    let (al_code, al_out, _) = run_cli(&["-C", &root_s, "approve", "-L"]);
    assert_eq!(al_code, 0, "legacy approvals array must load:\n{al_out}");
    let al_json = parse_json(&al_out);
    assert_eq!(al_json["data"]["active"][0]["id"], "apr-legacy");
    let upgraded: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&approvals_file).expect("read upgraded"))
            .expect("parse upgraded");
    assert_eq!(upgraded["schemaVersion"], 1);
    assert_eq!(upgraded["approvals"][0]["id"], "apr-legacy");

    fs::write(
        &approvals_file,
        r#"{"approvals":[{"id":"apr-omitted","lawId":"demo/v1","createdAtUnix":1,"expiresAtUnix":4102444800,"usesRemaining":1,"usedCount":0}]}"#,
    )
    .expect("write omitted-version approvals object");
    let (ao_code, ao_out, _) = run_cli(&["-C", &root_s, "approve", "-L"]);
    assert_eq!(
        ao_code, 0,
        "omitted-version approvals envelope must default to v1:\n{ao_out}"
    );
    assert_eq!(
        parse_json(&ao_out)["data"]["active"][0]["id"],
        "apr-omitted"
    );

    for bad_approvals in [
        r#"{"schemaVersion": 0, "approvals": []}"#,
        r#"{"schemaVersion": 2, "approvals": []}"#,
        r#"{"schema_version": 2, "approvals": []}"#,
        r#"{"schemaVersion": 2, "schemaVersion": 1, "approvals": []}"#,
        r#"{"schemaVersion": 2, "schema_version": 1, "approvals": []}"#,
    ] {
        fs::write(&approvals_file, bad_approvals).expect("write bad approvals");
        let (af_code, af_out, _) = run_cli(&["-C", &root_s, "approve", "-L"]);
        assert_eq!(
            af_code, 2,
            "bad approvals `{bad_approvals}` must fail:\n{af_out}"
        );
        assert_eq!(
            fs::read_to_string(&approvals_file).expect("read untouched"),
            bad_approvals,
            "incompatible approvals.json must not be overwritten"
        );
    }

    // 8. A future session file, or a future shared `session-state.json`, fails doctor, fails closed
    //    in hooks (blocking Stop / returning error in json format), and is never clobbered.
    let hook_in = root.join("session-start.json");
    fs::write(
        &hook_in,
        r#"{"session_id":"s1","hook_event_name":"SessionStart"}"#,
    )
    .expect("write hook input");
    for session_file in [
        session_state_path(root, "s1"),
        shared_session_state_path(root),
    ] {
        fs::create_dir_all(session_file.parent().expect("session state parent"))
            .expect("create session state parent");
        let future_session_raw = r#"{"schema_version": 2, "sessions": {}}"#;
        fs::write(&session_file, future_session_raw).expect("write future session");

        let (d_code, d_out, _) = run_cli(&["-C", &root_s, "doctor"]);
        assert_eq!(
            d_code, 2,
            "doctor must flag incompatible artifacts:\n{d_out}"
        );
        let d_json = parse_json(&d_out);
        assert_eq!(d_json["data"]["healthy"], false);
        let artifact_check = d_json["data"]["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .find(|c| c["name"] == "artifact_schemas")
            .expect("artifact_schemas check");
        assert_eq!(artifact_check["ok"], false);
        let file_name = session_file.file_name().unwrap().to_string_lossy();
        assert!(
            artifact_check.to_string().contains(&*file_name),
            "doctor must name {file_name}:\n{d_out}"
        );

        // Stop hook must fail closed (block), NOT silently evaluate against empty session history.
        write_stateful_hook_law(&laws_dir);
        let stop_in = root.join("stop.json");
        fs::write(&stop_in, r#"{"session_id":"s1","hook_event_name":"Stop"}"#)
            .expect("write stop hook");
        let (hs_code, hs_out, _) = run_cli(&[
            "-C",
            &root_s,
            "hook",
            "-p",
            &laws_dir.to_string_lossy(),
            "-f",
            "claude",
            "-i",
            &stop_in.to_string_lossy(),
        ]);
        assert_eq!(
            hs_code, 0,
            "host hook returns 0 with block envelope:\n{hs_out}"
        );
        assert_eq!(
            parse_json(&hs_out)["decision"],
            "block",
            "Stop hook must block on incompatible session-state.json:\n{hs_out}"
        );
        assert!(hs_out.contains("upgrade lawgiver"));

        let (hj_code, hj_out, _) = run_cli(&[
            "-C",
            &root_s,
            "hook",
            "-p",
            &laws_dir.to_string_lossy(),
            "-f",
            "json",
            "-i",
            &stop_in.to_string_lossy(),
        ]);
        assert_eq!(
            hj_code, 2,
            "hook -f json must exit 2 on incompatible session-state:\n{hj_out}"
        );

        // Triggering SessionStart must NOT overwrite future session-state.json.
        let (h_code, h_out, _) = run_cli(&[
            "-C",
            &root_s,
            "hook",
            "-p",
            &laws_dir.to_string_lossy(),
            "-f",
            "claude",
            "-i",
            &hook_in.to_string_lossy(),
        ]);
        assert_eq!(h_code, 0);
        assert!(
            h_out.contains("deny") && h_out.contains("upgrade lawgiver"),
            "SessionStart must fail closed on future session-state.json:\n{h_out}"
        );
        assert_eq!(
            fs::read_to_string(&session_file).expect("read future session"),
            future_session_raw,
            "future session-state.json must not be clobbered"
        );
        fs::remove_file(&session_file).expect("rm session");
    }

    // 9. Shadow log (`shadow.jsonl`): omitted schemaVersion is accepted as v1; future
    //    schemaVersion fails doctor and blocks shadow append without modifying the file.
    fs::remove_file(&approvals_file).expect("rm approvals");
    fs::write(
        laws_dir.join("shadow.dl"),
        "@schema 1\n@law demo/shadow\n@severity shadow\n@lang hook\nviolation(\"<hook>\", 1, 1, Cmd) :- hook_command(_, Cmd), contains(Cmd, \"echo shadow\").\n",
    )
    .expect("write shadow.dl");
    let shadow_file = shadow_log_path(root);
    // Omit trailing newline to verify append inserts a newline separator instead of corrupting JSONL.
    let legacy_shadow = "{\"atUnix\":1,\"sessionId\":\"s0\",\"event\":\"PreToolUse\",\"lawId\":\"demo/shadow\",\"file\":\"<hook>\",\"line\":1,\"symbol\":\"x\",\"message\":\"m\"}";
    fs::write(&shadow_file, legacy_shadow).expect("write legacy shadow");
    let shadow_in = root.join("shadow-call.json");
    fs::write(
        &shadow_in,
        r#"{"session_id":"s1","tool_name":"bash","tool_input":{"command":"echo shadow"}}"#,
    )
    .expect("write shadow call");
    let (sh_ok, sh_out, _) = run_cli(&[
        "-C",
        &root_s,
        "hook",
        "-p",
        &laws_dir.to_string_lossy(),
        "-f",
        "copilot",
        "-i",
        &shadow_in.to_string_lossy(),
    ]);
    assert_eq!(
        sh_ok, 0,
        "legacy shadow log must accept v1 append:\n{sh_out}"
    );
    assert_eq!(parse_json(&sh_out)["permissionDecision"], "allow");
    let lines: Vec<String> = fs::read_to_string(&shadow_file)
        .expect("read shadow log")
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(parse_json(&lines[1])["schemaVersion"], 1);
    let (d_sh_ok, d_sh_out, _) = run_cli(&["-C", &root_s, "doctor"]);
    assert_eq!(
        d_sh_ok, 0,
        "doctor must pass after appending to non-newline-terminated shadow.jsonl:\n{d_sh_out}"
    );

    for bad_shadow in [
        "{\"schemaVersion\":2,\"atUnix\":1,\"sessionId\":\"s0\"}\n",
        "{\"schemaVersion\":2,\"schemaVersion\":1,\"atUnix\":1}\n",
        "{\"schemaVersion\":2,\"schema_version\":1,\"atUnix\":1}\n",
        "[1]\n",
    ] {
        fs::write(&shadow_file, bad_shadow).expect("write bad shadow");
        let (ds_code, ds_out, _) = run_cli(&["-C", &root_s, "doctor"]);
        assert_eq!(
            ds_code, 2,
            "doctor must flag incompatible shadow.jsonl `{bad_shadow}`:\n{ds_out}"
        );

        let (sh_bad, sh_bad_out, _) = run_cli(&[
            "-C",
            &root_s,
            "hook",
            "-p",
            &laws_dir.to_string_lossy(),
            "-f",
            "json",
            "-i",
            &shadow_in.to_string_lossy(),
        ]);
        assert_eq!(
            sh_bad, 2,
            "hook must fail closed on bad shadow.jsonl `{bad_shadow}`:\n{sh_bad_out}"
        );
        assert_eq!(
            fs::read_to_string(&shadow_file).expect("re-read bad shadow"),
            bad_shadow,
            "incompatible shadow.jsonl must not be modified"
        );
    }

    // 10. Remove incompatible shadow log, verify clean v1 session write + healthy doctor.
    fs::remove_file(&shadow_file).expect("rm future shadow");
    let (h2_code, h2_out, h2_err) = run_cli(&[
        "-C",
        &root_s,
        "hook",
        "-p",
        &laws_dir.to_string_lossy(),
        "-f",
        "claude",
        "-i",
        &hook_in.to_string_lossy(),
    ]);
    assert_eq!(h2_code, 0, "hook SessionStart 2 failed: {h2_err}\n{h2_out}");
    let fresh_session: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(session_state_path(root, "s1")).expect("read fresh session"),
    )
    .expect("parse fresh session");
    assert_eq!(fresh_session["schemaVersion"], 1);

    let (d2_code, d2_out, _) = run_cli(&["-C", &root_s, "doctor"]);
    assert_eq!(
        d2_code, 0,
        "doctor must be healthy on valid v1 artifacts:\n{d2_out}"
    );
    let d2_json = parse_json(&d2_out);
    assert_eq!(d2_json["data"]["healthy"], true);
}

#[test]
fn init_scaffolds_packs_ci_wrapper_and_hooks_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let root_s = root.to_string_lossy().to_string();

    // 1. Dry-run reports planned files without writing anything.
    let (dry_code, dry_out, _) = run_cli(&[
        "-C", &root_s, "init", "-p", "all", "-g", "-w", "-a", "all", "-n",
    ]);
    assert_eq!(dry_code, 0, "init dry-run must succeed:\n{dry_out}");
    let dry_json = parse_json(&dry_out);
    assert_eq!(dry_json["command"], "init");
    assert_eq!(dry_json["data"]["dryRun"], true);
    assert!(!root.join("lawgiver.toml").exists());
    assert!(!root.join(".lawgiver").exists());

    // 2. Full init writes config, all 5 starter packs + tests, CI workflow, wrapper, and hooks.
    let (code, out, _) = run_cli(&["-C", &root_s, "init", "-p", "all", "-g", "-w", "-a", "all"]);
    assert_eq!(code, 0, "init must succeed:\n{out}");
    assert!(root.join("lawgiver.toml").is_file());
    for stem in ["core", "hooks", "skills", "security", "docs"] {
        assert!(root
            .join(".lawgiver")
            .join("laws")
            .join(format!("{stem}.dl"))
            .is_file());
        assert!(root
            .join(".lawgiver")
            .join("laws")
            .join(format!("{stem}.test.toml"))
            .is_file());
    }
    let ci_yml = fs::read_to_string(root.join(".github").join("workflows").join("lawgiver.yml"))
        .expect("read lawgiver.yml");
    assert!(ci_yml.contains("supermem613/lawgiver@main"));
    assert!(ci_yml.contains("version: latest"));
    assert!(root.join("scripts").join("lawgiver.mjs").is_file());
    assert!(root.join(".claude").join("settings.json").is_file());
    assert!(root.join(".codex").join("hooks.json").is_file());
    assert!(root
        .join(".github")
        .join("hooks")
        .join("lawgiver.json")
        .is_file());

    // 3. Re-running init without -f skips existing files; -f overwrites.
    let (skip_code, skip_out, _) = run_cli(&["-C", &root_s, "init"]);
    assert_eq!(skip_code, 0, "repeat init must succeed:\n{skip_out}");
    let skip_json = parse_json(&skip_out);
    assert_eq!(skip_json["data"]["files"][0]["action"], "skipped");

    let (force_code, force_out, _) = run_cli(&["-C", &root_s, "init", "-f"]);
    assert_eq!(force_code, 0, "init -f must succeed:\n{force_out}");
    let force_json = parse_json(&force_out);
    assert_eq!(force_json["data"]["files"][0]["action"], "overwritten");

    // 4. Every generated starter law pack passes `lawgiver test` out of the box.
    let (test_code, test_out, test_err) = run_cli(&["-C", &root_s, "test", ".lawgiver/laws"]);
    assert_eq!(
        test_code, 0,
        "generated starter suites must pass lawgiver test:\n{test_err}\n{test_out}"
    );
    let test_json = parse_json(&test_out);
    assert_eq!(test_json["data"]["summary"]["casesFailed"], 0);
}

#[test]
fn update_dry_run_supports_source_and_release_modes() {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root");
    let ws_str = workspace_root.to_str().expect("utf8 workspace root");

    // 1. Explicit source mode dry-run works everywhere (including CI where build root is omitted).
    let (code, out, err) = run_cli(&["update", "-n", "-s", ws_str]);
    assert_eq!(code, 0, "update -n -s must succeed:\n{err}\n{out}");
    let json = parse_json(&out);
    assert_eq!(json["ok"], true);
    assert_eq!(json["command"], "update");
    assert_eq!(json["data"]["mode"], "source");
    assert_eq!(json["data"]["status"], "planned");
    assert_eq!(json["data"]["dryRun"], true);

    // 2. Explicit release tag dry-run does not require network access.
    let (rc, rout, rerr) = run_cli(&["update", "-n", "-v", "9.9.9"]);
    assert_eq!(rc, 0, "update -n -v must succeed:\n{rerr}\n{rout}");
    let rjson = parse_json(&rout);
    assert_eq!(rjson["data"]["mode"], "release");
    assert_eq!(rjson["data"]["status"], "update-available");
    assert_eq!(rjson["data"]["targetVersion"], "v9.9.9");

    // 3. Conflicting -s and -v flags fail cleanly with exit 2.
    let (cc, cout, _) = run_cli(&["update", "-n", "-s", ws_str, "-v", "0.2.0"]);
    assert_eq!(cc, 2, "conflicting -s and -v must fail:\n{cout}");

    // 4. Schema documents `update`.
    let (sc, sout, _) = run_cli(&["schema", "update"]);
    assert_eq!(sc, 0, "schema update must succeed:\n{sout}");
    let sjson = parse_json(&sout);
    assert_eq!(sjson["data"]["name"], "update");
}

#[test]
fn findings_result_cache_hits_and_invalidates_across_all_inputs() {
    fn find_phase<'a>(json: &'a serde_json::Value, name: &str) -> Option<&'a serde_json::Value> {
        json["perf"]["phases"]
            .as_array()?
            .iter()
            .find(|p| p["name"].as_str() == Some(name))
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let cache_tmp = tempfile::tempdir().expect("cache tempdir");
    let root = tmp.path();
    let root_s = root.to_str().expect("utf8 root").to_owned();
    let cache_s = cache_tmp.path().to_str().expect("utf8 cache").to_owned();

    fs::create_dir_all(root.join(".lawgiver").join("laws")).expect("mkdir laws");
    fs::create_dir_all(root.join("src")).expect("mkdir src");
    fs::write(
        root.join(".lawgiver").join("lawgiver.toml"),
        "exclude = []\n",
    )
    .expect("write config");
    fs::write(
        root.join(".lawgiver").join("laws").join("no_todo.dl"),
        r#"@law no-todo
@severity error
@message "Found banned marker"
violation(F, L, "found marker") :-
    comment(F, L, _, T),
    contains(T, "BANNED_MARKER").
"#,
    )
    .expect("write law");
    fs::write(
        root.join("src").join("a.rs"),
        "fn a() { /* BANNED_MARKER */ }\n",
    )
    .expect("write a.rs");

    // 1. Immediate run while files are unsettled (< 1s old) misses and skips un-hittable write.
    let (c0, out0, err0) = run_cli(&["-C", &root_s, "enforce", "-z", "-d", &cache_s]);
    assert_eq!(c0, 1, "expected violation:\n{err0}\n{out0}");
    let j0 = parse_json(&out0);
    assert_eq!(j0["data"]["findings"].as_array().map(|a| a.len()), Some(1));
    assert!(
        find_phase(&j0, "findings_cache_write").is_none(),
        "must not write un-hittable findings cache while files are unsettled"
    );

    // Wait >2s so mtimes are strictly older than safe_cutoff (run_started_secs - 1).
    std::thread::sleep(std::time::Duration::from_millis(2100));

    // 2. First settled run populates findings cache; second run hits it cleanly.
    let (c1, out1, err1) = run_cli(&["-C", &root_s, "enforce", "-z", "-d", &cache_s]);
    assert_eq!(c1, 1, "expected violation on populate:\n{err1}\n{out1}");
    let j1 = parse_json(&out1);
    assert!(
        find_phase(&j1, "findings_cache_write").is_some(),
        "settled run must write findings cache"
    );

    let (c2, out2, err2) = run_cli(&["-C", &root_s, "enforce", "-z", "-d", &cache_s]);
    assert_eq!(c2, 1, "expected violation on hit:\n{err2}\n{out2}");
    let j2 = parse_json(&out2);
    let fc2 = find_phase(&j2, "findings_cache").expect("findings_cache phase");
    assert!(
        fc2["detail"]
            .as_str()
            .is_some_and(|d| d.starts_with("hit ")),
        "expected findings_cache hit, got: {fc2}"
    );
    assert!(
        find_phase(&j2, "evaluate_laws").is_none(),
        "cache hit must skip evaluate_laws"
    );
    assert_eq!(j2["data"]["findings"].as_array().map(|a| a.len()), Some(1));
    assert_eq!(j2["data"]["summary"]["cacheMisses"], 0);

    // 3. Post-processing flags (-S shadow capture, -f sarif, -q quiet, -b baseline) still execute fresh on hit.
    let (cs, outs, _) = run_cli(&["-C", &root_s, "enforce", "-z", "-S", "-d", &cache_s]);
    assert_eq!(
        cs, 1,
        "shadow capture preserves error enforcement on cache hit:\n{outs}"
    );
    let js = parse_json(&outs);
    assert!(
        find_phase(&js, "findings_cache")
            .and_then(|p| p["detail"].as_str())
            .is_some_and(|d| d.starts_with("hit ")),
        "shadow mode must still hit findings cache"
    );
    assert_eq!(js["data"]["findings"].as_array().map(|a| a.len()), Some(1));

    let (cf, outf, _) = run_cli(&["-C", &root_s, "enforce", "-f", "sarif", "-d", &cache_s]);
    assert_eq!(cf, 1, "sarif mode must preserve exit 1:\n{outf}");
    let jf = parse_json(&outf);
    assert_eq!(jf["version"], "2.1.0");
    assert_eq!(
        jf["runs"][0]["results"].as_array().map(|a| a.len()),
        Some(1)
    );

    let (cq, outq, _) = run_cli(&["-C", &root_s, "enforce", "-q", "-d", &cache_s]);
    assert_eq!(cq, 1, "quiet mode must preserve exit 1:\n{outq}");
    let jq = parse_json(&outq);
    assert_eq!(jq["data"]["findings"].as_array().map(|a| a.len()), Some(1));

    let baseline_path = root.join(".lawgiver").join("baseline.json");
    let baseline_s = baseline_path.to_str().expect("utf8 baseline").to_owned();
    let (cb_gen, _, err_bg) =
        run_cli(&["-C", &root_s, "baseline", "-o", &baseline_s, "-d", &cache_s]);
    assert_eq!(cb_gen, 0, "baseline write must succeed:\n{err_bg}");
    let (cb, outb, _) = run_cli(&[
        "-C",
        &root_s,
        "enforce",
        "-z",
        "-b",
        &baseline_s,
        "-d",
        &cache_s,
    ]);
    assert_eq!(cb, 0, "baselined violation must exit 0:\n{outb}");
    let jb = parse_json(&outb);
    assert_eq!(jb["data"]["findings"].as_array().map(|a| a.len()), Some(0));

    // 4. Editing a source file invalidates immediately.
    fs::write(
        root.join("src").join("a.rs"),
        "fn a() { /* SECOND_MARKER */ }\n",
    )
    .expect("fix a.rs");
    let (c4, out4, _) = run_cli(&["-C", &root_s, "enforce", "-z", "-d", &cache_s]);
    assert_eq!(c4, 0, "fixed source must exit 0:\n{out4}");
    let j4 = parse_json(&out4);
    assert_eq!(j4["data"]["findings"].as_array().map(|a| a.len()), Some(0));

    // 5. Adding a source file invalidates immediately.
    fs::write(
        root.join("src").join("b.rs"),
        "fn b() { /* BANNED_MARKER */ }\n",
    )
    .expect("write b.rs");
    let (c5, out5, _) = run_cli(&["-C", &root_s, "enforce", "-z", "-d", &cache_s]);
    assert_eq!(c5, 1, "added violating file must exit 1:\n{out5}");
    let j5 = parse_json(&out5);
    assert_eq!(j5["data"]["findings"].as_array().map(|a| a.len()), Some(1));

    // 6. Adding and deleting a .dl law invalidates immediately (without touching source files).
    let extra_law = root.join(".lawgiver").join("laws").join("extra.dl");
    fs::write(
        &extra_law,
        r#"@law no-second-marker
@severity error
@message "No second marker"
violation(F, L, "found second marker") :-
    comment(F, L, _, T),
    contains(T, "SECOND_MARKER").
"#,
    )
    .expect("write extra.dl");
    let (c6a, out6a, _) = run_cli(&["-C", &root_s, "enforce", "-z", "-d", &cache_s]);
    assert_eq!(c6a, 1, "added law must trigger:\n{out6a}");
    let j6a = parse_json(&out6a);
    assert_eq!(j6a["data"]["findings"].as_array().map(|a| a.len()), Some(2));

    fs::remove_file(&extra_law).expect("remove extra.dl");
    let (c6b, out6b, _) = run_cli(&["-C", &root_s, "enforce", "-z", "-d", &cache_s]);
    assert_eq!(c6b, 1, "deleted law must stop firing:\n{out6b}");
    let j6b = parse_json(&out6b);
    assert_eq!(j6b["data"]["findings"].as_array().map(|a| a.len()), Some(1));

    // 7. Editing lawgiver.toml config invalidates immediately.
    fs::write(
        root.join(".lawgiver").join("lawgiver.toml"),
        "exclude = [\"src/b.rs\"]\n",
    )
    .expect("update config");
    let (c7, out7, _) = run_cli(&["-C", &root_s, "enforce", "-z", "-d", &cache_s]);
    assert_eq!(
        c7, 0,
        "updated exclude config must clear b.rs violation:\n{out7}"
    );
    let j7 = parse_json(&out7);
    assert_eq!(j7["data"]["findings"].as_array().map(|a| a.len()), Some(0));
}

#[test]
fn enforce_git_base_resolves_once_for_changes_and_old_values() {
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let root = repo.path();
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .current_dir(root)
            .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    };
    git(&["init", "-q"]);
    let law = root.join(".lawgiver/laws/base.dl");
    fs::create_dir_all(law.parent().unwrap()).unwrap();
    fs::write(
        &law,
        r#"@law changed-rule
@severity error
@message "Changed rule"
violation(F, L, 1, Old) :-
    git_changed_file(F, "M"),
    git_changed_line(F, L),
    data_value(F, "rule", "new"),
    git_base_data_value(F, "rule", Old).
"#,
    )
    .unwrap();
    let data = root.join("rules.json");
    fs::write(&data, "{\"rule\":\"old\"}\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-qm", "base"]);
    fs::write(&data, "{\"rule\":\"intermediate\"}\n").unwrap();
    git(&["commit", "-qam", "change on branch"]);
    fs::write(&data, "{\"rule\":\"new\"}\n").unwrap();
    // Put the fixture before the snapshot's one-second timestamp cutoff.
    for path in [law, data] {
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1))
            .unwrap();
    }

    for (pass, hits) in [("full", 0), ("snapshot", 1)] {
        let trace = cache.path().join(format!("{pass}.jsonl"));
        let output = Command::new(bin())
            .current_dir(root)
            .args(["enforce", "-z", "-r", "HEAD~1", "-d"])
            .arg(cache.path())
            .env("GIT_TRACE2_EVENT", &trace)
            .output()
            .unwrap();
        let report = parse_json(std::str::from_utf8(&output.stdout).unwrap());
        let resolutions = fs::read_to_string(trace)
            .unwrap()
            .lines()
            .map(parse_json)
            .filter(|e| e["event"] == "cmd_name" && e["name"] == "merge-base")
            .count();
        assert_eq!(resolutions, 1, "{pass}");
        assert_eq!(output.status.code(), Some(1), "{report}");
        assert_eq!(report["perf"]["counts"]["cacheHits"], hits, "{pass}");
        let findings = report["data"]["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["file"], "rules.json");
        assert_eq!(findings[0]["line"], 1);
        assert_eq!(findings[0]["symbol"], "old");
    }
}

#[test]
fn git_status_failure_is_not_a_clean_scan_or_an_allowed_stop() {
    let repo = tempfile::tempdir().unwrap();
    let inputs = tempfile::tempdir().unwrap();
    let root = repo.path();
    let laws = root.join(".lawgiver/laws");
    fs::create_dir_all(&laws).unwrap();
    fs::write(
        laws.join("dirty.dl"),
        "@law dirty\n@severity error\n@message \"Dirty\"\nviolation(F, 1, 1, S) :- git_changed_file(F, S).\n",
    )
    .unwrap();
    let (code, out, _) = run_cli(&[
        "-C",
        root.to_str().unwrap(),
        "enforce",
        "-N",
        "-G",
        "M:manual.txt",
    ]);
    assert_eq!(code, 1, "{out}");
    assert_eq!(
        parse_json(&out)["data"]["findings"][0]["file"],
        "manual.txt"
    );

    assert!(Command::new("git")
        .current_dir(root)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    let stop = inputs.path().join("stop.json");
    fs::write(&stop, r#"{"hook_event_name":"Stop"}"#).unwrap();
    fs::write(root.join(".git/index"), "invalid").unwrap();
    for args in [
        &["enforce", "-N"][..],
        &[
            "hook",
            "-p",
            laws.to_str().unwrap(),
            "-f",
            "json",
            "-i",
            stop.to_str().unwrap(),
        ][..],
    ] {
        let output = Command::new(bin())
            .current_dir(root)
            .args(args)
            .output()
            .unwrap();
        let result = parse_json(std::str::from_utf8(&output.stdout).unwrap());
        assert_eq!(output.status.code(), Some(2), "{result}");
        assert!(result["error"]["message"]
            .as_str()
            .unwrap()
            .contains("git status"));
    }

    let nested = root.join("nested");
    let nested_laws = nested.join(".lawgiver/laws");
    fs::create_dir_all(&nested_laws).unwrap();
    fs::copy(laws.join("dirty.dl"), nested_laws.join("dirty.dl")).unwrap();
    let output = Command::new(bin())
        .current_dir(&nested)
        .args(["enforce", "-N", "-G", "M:manual.txt"])
        .env("GIT_CEILING_DIRECTORIES", root)
        .output()
        .unwrap();
    let report = parse_json(std::str::from_utf8(&output.stdout).unwrap());
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert_eq!(report["data"]["findings"][0]["file"], "manual.txt");
}

#[test]
fn findings_result_cache_validates_and_invalidates_git_diff_state() {
    fn find_phase<'a>(json: &'a serde_json::Value, name: &str) -> Option<&'a serde_json::Value> {
        json["perf"]["phases"]
            .as_array()?
            .iter()
            .find(|p| p["name"].as_str() == Some(name))
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let cache_tmp = tempfile::tempdir().expect("cache tempdir");
    let root = tmp.path();
    let root_s = root.to_str().expect("utf8 root").to_owned();
    let cache_s = cache_tmp.path().to_str().expect("utf8 cache").to_owned();

    let run_git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(root)
            .status()
            .expect("spawn git");
        assert!(status.success(), "git {args:?} failed");
    };

    run_git(&["init"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);

    fs::create_dir_all(root.join(".lawgiver").join("laws")).expect("mkdir laws");
    fs::write(
        root.join(".lawgiver").join("lawgiver.toml"),
        "exclude = []\n",
    )
    .expect("write config");
    fs::write(
        root.join(".lawgiver").join("laws").join("no_dirty.dl"),
        r#"@law no-dirty
@severity error
@message "No dirty files"
violation(F, 1, "dirty") :-
    git_changed_file(F, _).
"#,
    )
    .expect("write law");
    fs::write(root.join("tracked.txt"), "clean\n").expect("write tracked.txt");
    run_git(&["add", ".lawgiver", "tracked.txt"]);
    run_git(&["commit", "-m", "init"]);

    std::thread::sleep(std::time::Duration::from_millis(2100));

    // Use the same binary for all three runs. The findings key includes its fingerprint.
    let trace = cache_tmp.path().join("git-trace.jsonl");
    let enforce = |expected_exit| {
        let output = Command::new(bin())
            .args(["-C", &root_s, "enforce", "-z", "-d", &cache_s])
            .env("GIT_TRACE2_EVENT", &trace)
            .env("GIT_FLUSH", "0")
            .output()
            .expect("run enforce");
        assert_eq!(output.status.code(), Some(expected_exit), "{output:?}");
        parse_json(std::str::from_utf8(&output.stdout).unwrap())
    };
    let checks = || {
        fs::read_to_string(&trace)
            .expect("Git trace")
            .lines()
            .map(parse_json)
            .filter(|e| e["event"] == "cmd_name" && e["name"] == "check-ignore")
            .count()
    };
    let j1 = enforce(0);
    assert_eq!(checks(), 1, "reuse check-ignore for .lawgiver and its laws");
    assert!(
        find_phase(&j1, "findings_cache_write").is_some(),
        "clean settled git repo must populate findings cache"
    );

    // Repeat hits both findings_cache and findings.validate_git.
    let j2 = enforce(0);
    assert_eq!(checks(), 1, "warm hit must not run check-ignore again");
    assert!(
        find_phase(&j2, "findings_cache")
            .and_then(|p| p["detail"].as_str())
            .is_some_and(|d| d.starts_with("hit ")),
        "expected findings_cache hit on clean git repo:\n{j2}"
    );
    assert_eq!(
        find_phase(&j2, "findings.validate_git").and_then(|p| p["detail"].as_str()),
        Some("hit")
    );

    // The cached result describes the default index and object store.
    let alternate = cache_tmp.path().join("index");
    fs::write(&alternate, "invalid").unwrap();
    for key in ["GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY"] {
        let failed = Command::new(bin())
            .args(["-C", &root_s, "enforce", "-d", &cache_s])
            .env(key, &alternate)
            .output()
            .unwrap();
        let error = parse_json(std::str::from_utf8(&failed.stdout).unwrap());
        assert_eq!(failed.status.code(), Some(2), "{key}: {error}");
        assert_eq!(error["error"]["code"], "extract_error");
    }

    // Dirtying tracked file invalidates immediately and reports git_diff_file violation.
    fs::write(root.join("tracked.txt"), "dirty\n").expect("modify tracked.txt");
    let j3 = enforce(1);
    assert_eq!(j3["data"]["findings"].as_array().map(|a| a.len()), Some(1));

    // A shared clone can lose its objects without changing HEAD or the index.
    let objects = root.join(".git/objects");
    let borrowed = cache_tmp.path().join("borrowed");
    fs::rename(&objects, &borrowed).unwrap();
    let missing = enforce(2);
    assert_eq!(missing["error"]["code"], "extract_error");
    fs::create_dir_all(objects.join("info")).unwrap();
    fs::write(
        objects.join("info/alternates"),
        borrowed.to_str().unwrap().replace('\\', "/"),
    )
    .unwrap();
    let shared = enforce(1);
    assert_eq!(shared["data"]["findings"][0]["file"], "tracked.txt");
    fs::rename(borrowed, cache_tmp.path().join("offline")).unwrap();
    let offline = enforce(2);
    assert_eq!(offline["error"]["code"], "extract_error");
}

#[test]
fn hook_overrides_interpolate_aggregate_and_audit_findings() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let fake_home = root.join("home");
    let hook_laws = root.join("hook-laws");
    let repo = root.join("repo");
    fs::create_dir_all(&hook_laws).expect("mkdir hook laws");
    fs::create_dir_all(&repo).expect("mkdir repo");

    let audit_path = root.join("audit.jsonl");
    let audit_s = audit_path.to_string_lossy().replace('\\', "/");

    fs::write(
        hook_laws.join("lawgiver.toml"),
        format!(
            r#"
[hooks]
audit_log = true
audit_log_path = "{audit_s}"

[laws."guard/no-blocked-token"]
message = "Custom override blocked token: {{symbol}}."
fix = "Strip {{symbol}} before submitting."
context = "Policy context for {{symbol}}."

[laws."guard/no-blocked-token".params]
tokens = ["BEGIN pr-telemetry", "agentic-cli"]
"#
        ),
    )
    .expect("write hook lawgiver.toml");

    fs::write(
        hook_laws.join("guard.dl"),
        r#"
@law guard/no-blocked-token
@severity error
@decision deny
@message "Default message."
@lang hook
@locked true

violation("<hook>", 1, 1, Token) :-
    hook_arg(_, _, Val),
    law_param("guard/no-blocked-token", "tokens", Token),
    contains(Val, Token).

@law guard/no-second-issue
@severity error
@decision deny
@message "Second issue hit: {symbol}."
@fix "Fix second issue."
@lang hook
@locked true

violation("<hook>", 1, 1, Key) :-
    hook_arg(_, Key, Val),
    contains(Val, "second-bad-marker").

@law guard/warn-note
@severity warning
@decision warn
@message "Advisory note for {symbol}."
@lang hook
@locked true

violation("<hook>", 1, 1, Tool) :-
    hook_event(_, Tool),
    hook_arg(_, _, Val),
    contains(Val, "second-bad-marker").
"#,
    )
    .expect("write guard.dl");

    // Nested JSON payload + file arg pointing to a temp body file containing the second marker.
    let body_file = repo.join("pr-body.md");
    fs::write(&body_file, "Contains second-bad-marker inside file arg.").expect("write body");
    let payload_file = root.join("payload.json");
    let payload = serde_json::json!({
        "hookEventName": "PreToolUse",
        "session_id": "sess-v05",
        "toolName": "atrium-run",
        "workingDirectory": repo.to_string_lossy(),
        "toolArgs": {
            "tool": "gh",
            "args": [
                "pr",
                "create",
                "--body-file",
                { "file": body_file.to_string_lossy() }
            ],
            "nested": {
                "meta": {
                    "footer": "<!-- BEGIN pr-telemetry -->"
                }
            }
        }
    });
    fs::write(&payload_file, payload.to_string()).expect("write payload");

    let output = Command::new(bin())
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .args([
            "-C",
            &repo.to_string_lossy(),
            "hook",
            "-p",
            &hook_laws.to_string_lossy(),
            "-f",
            "copilot",
            "-i",
            &payload_file.to_string_lossy(),
        ])
        .output()
        .expect("run lawgiver hook");
    assert_eq!(output.status.code(), Some(0));
    let j = parse_json(&String::from_utf8_lossy(&output.stdout));
    assert_eq!(j["permissionDecision"], "deny");

    let reason = j["permissionDecisionReason"].as_str().unwrap_or("");
    assert!(
        reason.contains("Custom override blocked token: BEGIN pr-telemetry."),
        "expected interpolated hook message override, got: {reason}"
    );
    assert!(
        reason.contains("Second issue hit:"),
        "expected second simultaneous denial in reason, got: {reason}"
    );
    let ctx = j["additionalContext"].as_str().unwrap_or("");
    assert!(
        ctx.contains("Policy context for BEGIN pr-telemetry."),
        "expected interpolated context, got: {ctx}"
    );
    assert!(
        ctx.contains("Advisory note for atrium-run."),
        "expected concurrent warning aggregated into additionalContext, got: {ctx}"
    );

    // Verify F8 JSONL audit log wrote an entry without leaking raw symbols.
    let audit_raw = fs::read_to_string(&audit_path).expect("read audit log");
    let audit_line = audit_raw.lines().next().expect("at least one audit line");
    let audit_json: serde_json::Value = serde_json::from_str(audit_line).expect("parse audit json");
    assert_eq!(audit_json["decision"], "block");
    assert_eq!(audit_json["tool"], "atrium-run");
    assert_eq!(audit_json["sessionId"], "sess-v05");
    assert!(
        !audit_line.contains("BEGIN pr-telemetry"),
        "audit log must omit raw finding symbols by default: {audit_line}"
    );
}

#[test]
fn hook_session_keeps_linked_worktrees_clean_and_separate() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("main");
    let linked = dir.path().join("linked");
    let home = dir.path().join("home");
    let policy = repo.join(".lawgiver");
    fs::create_dir_all(policy.join("laws")).unwrap();
    fs::create_dir(&home).unwrap();
    fs::write(policy.join("lawgiver.toml"), "schema_version = 1\n").unwrap();
    fs::write(
        policy.join("laws").join("lawgiver.toml"),
        "schema_version = 1\n",
    )
    .unwrap();
    fs::write(policy.join("laws").join("observe.dl"),
        "@law demo/observe\n@severity shadow\n@lang hook\nviolation(\"<hook>\", 1, 1, Cmd) :- session_test_run(_, Cmd, \"ok\").\n").unwrap();
    let git = |root: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(root)
            .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        out.stdout
    };
    git(&repo, &["init", "-q"]);
    git(&repo, &["add", ".lawgiver"]);
    git(&repo, &["commit", "-qm", "policy"]);
    git(&repo, &["worktree", "add", "--detach", "../linked"]);
    fs::write(
        policy.join("session-state.json"),
        r#"{"sessions":{"legacy":{}}}"#,
    )
    .unwrap();
    git(&repo, &["add", ".lawgiver/session-state.json"]);
    git(&repo, &["commit", "-qm", "tracked legacy state"]);

    let input = dir.path().join("post.json");
    for (root, cmd) in [(&repo, "cargo test main"), (&linked, "cargo test linked")] {
        fs::write(
            &input,
            serde_json::json!({
                "hook_event_name":"PostToolUse","session_id":"same","tool_name":"bash",
                "tool_input":{"command":cmd},"tool_response":{"exit_code":0}
            })
            .to_string(),
        )
        .unwrap();
        let out = Command::new(bin())
            .current_dir(root)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .args([
                "hook",
                "-p",
                &policy.join("laws").to_string_lossy(),
                "-f",
                "json",
                "-i",
            ])
            .arg(&input)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(git(root, &["status", "--porcelain", "--untracked-files=all"]).is_empty());
    }
    let mut runs = Vec::new();
    for worktree in fs::read_dir(home.join(".lawgiver").join("state")).unwrap() {
        let path = worktree.unwrap().path();
        let store = session_store(&path, "same");
        let run = &store["sessions"]["same"]["testRuns"][0]["command"];
        runs.push(run.as_str().unwrap().to_owned());
        assert!(fs::read_to_string(path.join("shadow.jsonl"))
            .unwrap()
            .contains("demo/observe"));
    }
    runs.sort();
    assert_eq!(runs, ["cargo test linked", "cargo test main"]);
}

#[test]
fn hook_home_lifecycle_shares_state_across_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let alias = dir.path().join("home-alias");
    let laws = dir.path().join("hook-laws");
    fs::create_dir_all(&laws).unwrap();
    fs::create_dir_all(home.join(".sd")).unwrap();
    fs::write(
        laws.join("block.dl"),
        "@law hook/block-token\n@locked true\n@lang hook\nviolation(\"<hook>\", 1, 1, Cmd) :- hook_command(_, Cmd), contains(Cmd, \"blocked-token\").\n",
    )
    .unwrap();
    write_stateful_hook_law(&laws);
    directory_alias(&alias, &home);

    let input = dir.path().join("hook.json");
    for format in ["claude", "codex"] {
        for (root, event, command) in [
            (&home, "SessionStart", "pwd"),
            (&alias, "PreToolUse", "pwd"),
            (&alias, "PreToolUse", "blocked-token"),
            (&alias, "PostToolUse", "cargo test"),
            (&home, "Stop", "pwd"),
        ] {
            fs::write(
                &input,
                serde_json::json!({
                    "hook_event_name": event,
                    "session_id": format,
                    "cwd": root,
                    "tool_name": "Bash",
                    "tool_input": {"command": command},
                    "tool_response": {"exit_code": 0}
                })
                .to_string(),
            )
            .unwrap();
            let out = Command::new(bin())
                .env("HOME", &home)
                .env("USERPROFILE", &home)
                .arg("-C")
                .arg(root)
                .args(["hook", "-p", &laws.to_string_lossy(), "-f", format, "-i"])
                .arg(&input)
                .output()
                .unwrap();
            let stdout = String::from_utf8(out.stdout).unwrap();
            let response = parse_json(&stdout);
            if command == "blocked-token" {
                assert_eq!(
                    response["hookSpecificOutput"]["permissionDecision"], "deny",
                    "{format} {root:?} {event}: {stdout}"
                );
                assert!(response["hookSpecificOutput"]["permissionDecisionReason"]
                    .as_str()
                    .unwrap()
                    .contains("hook/block-token"));
            } else {
                assert_eq!(
                    response,
                    serde_json::json!({}),
                    "{format} {root:?} {event}: {stdout}"
                );
            }
            assert!(out.status.success(), "{format} {event}: {stdout}");
        }
    }
    let buckets: Vec<_> = fs::read_dir(home.join(".lawgiver").join("state"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(buckets.len(), 1, "aliases must share canonical state");
    for format in ["claude", "codex"] {
        let store = session_store(&buckets[0], format);
        assert_eq!(
            store["sessions"][format]["testRuns"][0]["command"],
            "cargo test"
        );
        assert_eq!(store["sessions"][format]["testRuns"][0]["status"], "ok");
    }
}

/// Codex reports an error for `ask` and then runs the command, so Lawgiver must deny.
#[test]
fn codex_denies_where_the_host_cannot_ask_and_events_keep_their_names() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let laws = dir.path().join("laws");
    fs::create_dir_all(home.join(".sd")).unwrap();
    fs::create_dir_all(&laws).unwrap();
    fs::write(
        laws.join("decisions.dl"),
        r#"@law hook/ask-deploy
@decision ask
@locked true
@message "Confirm the deployment."
@lang hook
violation("<hook>", 1, 1, Bin) :- shell_cmd(_, _, Bin, _, _), Bin = "deploy".

@law hook/deny-wipe
@message "Wiping is blocked."
@lang hook
violation("<hook>", 1, 1, Bin) :- shell_cmd(_, _, Bin, _, _), Bin = "wipe".
"#,
    )
    .unwrap();
    let input = dir.path().join("event.json");
    let run = |args: &[&str]| {
        let out = Command::new(bin())
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .arg("-C")
            .arg(&home)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
        parse_json(&String::from_utf8(out.stdout).unwrap())
    };
    let hook = |format: &str, event: &str, command: &str| {
        fs::write(
            &input,
            serde_json::json!({
                "hook_event_name": event,
                "session_id": "test",
                "cwd": home,
                "tool_name": "Bash",
                "tool_input": {"command": command},
                "tool_response": {"exit_code": 0}
            })
            .to_string(),
        )
        .unwrap();
        run(&[
            "hook",
            "-p",
            &laws.to_string_lossy(),
            "-f",
            format,
            "-i",
            &input.to_string_lossy(),
        ])["hookSpecificOutput"]
            .clone()
    };

    let claude = hook("claude", "PreToolUse", "deploy prod");
    assert_eq!(claude["permissionDecision"], "ask", "{claude}");
    let codex = hook("codex", "PreToolUse", "deploy prod");
    assert_eq!(codex["permissionDecision"], "deny", "{codex}");
    let reason = codex["permissionDecisionReason"].as_str().unwrap();
    assert!(reason.contains("hook/ask-deploy"), "{reason}");
    assert!(reason.contains("lawgiver approve"), "{reason}");

    for format in ["claude", "codex"] {
        // The host shows its own prompt for this event.
        let permission = hook(format, "PermissionRequest", "deploy prod");
        assert!(permission.is_null(), "{format}: {permission}");
        // The command already ran, so there is nothing left to confirm or deny.
        let asked = hook(format, "PostToolUse", "deploy prod");
        assert!(asked.is_null(), "{format}: {asked}");
        let denied = hook(format, "PostToolUse", "wipe disk");
        assert_eq!(denied["hookEventName"], "PostToolUse", "{format}: {denied}");
        assert!(denied["permissionDecision"].is_null(), "{format}: {denied}");
        assert!(
            denied["additionalContext"]
                .as_str()
                .is_some_and(|context| context.contains("hook/deny-wipe")),
            "{format}: {denied}"
        );
    }

    run(&[
        "approve",
        "-l",
        "hook/ask-deploy",
        "-c",
        "deploy",
        "-u",
        "1",
    ]);
    let approved = hook("codex", "PreToolUse", "deploy prod");
    assert!(approved["permissionDecision"].is_null(), "{approved}");
    let used = hook("codex", "PreToolUse", "deploy prod");
    assert_eq!(used["permissionDecision"], "deny", "{used}");
}

fn write_inert_hook_law(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("inert.dl"),
        r#"@law test/inert
@lang hook
violation("<hook>", 1, 1, Cmd) :- hook_command(_, Cmd), Cmd = "fixture never runs this".
"#,
    )
    .unwrap();
}

fn write_stateful_hook_law(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("history.dl"),
        "@law test/history\n@lang hook\nviolation(\"<hook>\", 1, 1, Cmd) :- session_test_run(_, Cmd, \"ok\"), Cmd = \"fixture never runs this\".\n",
    )
    .unwrap();
}

#[test]
fn hook_persists_all_denied_laws_in_one_write() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let repo = dir.path().join("repo");
    let laws = dir.path().join("laws");
    for path in [&home, &repo, &laws] {
        fs::create_dir(path).unwrap();
    }
    fs::write(
        laws.join("denials.dl"),
        r#"@law hook/command
@lang hook
violation("hook", 1, 1, Cmd) :- hook_command(_, Cmd), Cmd = "fixture".

@law hook/binary
@lang hook
violation("hook", 1, 1, Bin) :- shell_cmd(_, _, Bin, _, _), Bin = "fixture".
"#,
    )
    .unwrap();
    let input = dir.path().join("event.json");
    fs::write(
        &input,
        r#"{"hook_event_name":"PreToolUse","session_id":"test","tool_name":"Bash","tool_input":{"command":"fixture"}}"#,
    )
    .unwrap();

    let out = Command::new(bin())
        .current_dir(&repo)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .args([
            "hook",
            "-p",
            laws.to_str().unwrap(),
            "-f",
            "json",
            "-z",
            "-i",
        ])
        .arg(&input)
        .output()
        .unwrap();
    let response = parse_json(&String::from_utf8(out.stdout).unwrap());
    let writes = response["perf"]["phases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|phase| phase["name"] == "hook.persist_denials")
        .count();
    let bucket = fs::read_dir(home.join(".lawgiver").join("state"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let state = session_store(&bucket, "test");
    assert_eq!(
        (writes, &state["sessions"]["test"]["denyCounts"]),
        (1, &serde_json::json!({"hook/command": 1, "hook/binary": 1}))
    );
}

#[test]
fn hook_allows_stateless_events_without_opening_session_state() {
    use std::io::Write;
    use std::process::Stdio;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home-checkout");
    let laws = dir.path().join("hook-laws");
    write_inert_hook_law(&laws);
    fs::write(laws.join("lawgiver.toml"), "[hooks]\naudit_log = true\n").unwrap();
    fs::create_dir(&home).unwrap();
    fs::write(home.join(".git"), "checkout").unwrap();
    let input = dir.path().join("event.json");

    let hook = || {
        let mut cmd = Command::new(bin());
        cmd.current_dir(&home)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .args(["hook", "-p", laws.to_str().unwrap(), "-f", "json"]);
        cmd
    };
    let mut ndjson = String::new();
    for event in ["PreToolUse", "PostToolUse"] {
        let payload = serde_json::json!({
            "hook_event_name": event,
            "session_id": "stateless",
            "tool_name": "Bash",
            "tool_input": {"command": "cargo test"},
            "tool_response": {"exit_code": 0}
        })
        .to_string();
        fs::write(&input, &payload).unwrap();
        ndjson.push_str(&payload);
        ndjson.push('\n');
        let out = hook().arg("-i").arg(&input).output().unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        let response = parse_json(&stdout);
        assert_eq!(
            (out.status.code(), response["data"]["decision"].as_str()),
            (Some(0), Some("allow")),
            "{event}: {stdout}"
        );
        assert!(
            !home.join(".lawgiver").exists(),
            "{event} created user state"
        );
    }

    let mut child = hook()
        .arg("-S")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(ndjson.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success(), "{stdout}");
    let decisions: Vec<_> = stdout
        .lines()
        .map(|line| parse_json(line)["data"]["decision"].clone())
        .collect();
    assert_eq!(decisions, ["allow", "allow"]);
    assert!(
        !home.join(".lawgiver").exists(),
        "stream created user state"
    );
}

#[test]
fn hook_home_global_soda_storage_does_not_merge_workspaces() {
    use std::io::Write;
    use std::process::Stdio;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let alias = dir.path().join("home-alias");
    let laws = dir.path().join("hook-laws");
    write_stateful_hook_law(&laws);
    fs::create_dir_all(home.join(".sd")).unwrap();
    directory_alias(&alias, &home);
    let mut child = Command::new(bin())
        .current_dir(&home)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .args(["hook", "-p", &laws.to_string_lossy(), "-S", "-f", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    for name in ["first", "second"] {
        fs::create_dir(home.join(name)).unwrap();
        let root = if name == "first" {
            home.join(name)
        } else {
            alias.join(name)
        };
        writeln!(
            child.stdin.as_mut().unwrap(),
            "{}",
            serde_json::json!({
                "hook_event_name": "PostToolUse",
                "session_id": "same",
                "cwd": root,
                "tool_name": "Bash",
                "tool_input": {"command": format!("cargo test {name}")},
                "tool_response": {"exit_code": 0}
            })
        )
        .unwrap();
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let mut runs = Vec::new();
    for entry in fs::read_dir(home.join(".lawgiver").join("state")).unwrap() {
        let store = session_store(&entry.unwrap().path(), "same");
        runs.push(
            store["sessions"]["same"]["testRuns"][0]["command"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    runs.sort();
    assert_eq!(
        runs,
        ["cargo test first", "cargo test second"],
        "global Soda storage must not select home as both workspaces: {stdout}"
    );
    assert!(out.status.success(), "{stdout}");
}

#[test]
fn hook_home_checkout_still_rejects_in_tree_state() {
    let dir = tempfile::tempdir().unwrap();
    let laws = dir.path().join("hook-laws");
    write_stateful_hook_law(&laws);
    for marker in ["git", "soda"] {
        let home = dir.path().join(marker);
        let path = if marker == "git" {
            home.join(".git")
        } else {
            home.join(".sd").join("meta.json")
        };
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "checkout").unwrap();
        let input = dir.path().join("hook.json");
        fs::write(
            &input,
            r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"pwd"}}"#,
        )
        .unwrap();
        let out = Command::new(bin())
            .current_dir(&home)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .args(["hook", "-p", &laws.to_string_lossy(), "-f", "claude", "-i"])
            .arg(&input)
            .output()
            .unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        let response = parse_json(&stdout);
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(response["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("hook state must be outside the worktree"));
        assert!(out.status.success(), "{stdout}");
    }
}

#[test]
fn hook_home_state_rejects_alias_into_checkout() {
    let dir = tempfile::tempdir().unwrap();
    let laws = dir.path().join("hook-laws");
    write_inert_hook_law(&laws);
    for nested in [true, false] {
        let root = dir.path().join(if nested { "nested" } else { "external" });
        let home = root.join("home");
        let user_dir = home.join(".lawgiver");
        let checkout = if nested {
            home.join("checkout")
        } else {
            root.join("checkout")
        };
        let checkout_state = checkout.join(".lawgiver").join("state");
        fs::create_dir_all(&user_dir).unwrap();
        fs::create_dir_all(&checkout_state).unwrap();
        fs::write(checkout.join(".git"), "checkout").unwrap();
        directory_alias(&user_dir.join("state"), &checkout_state);
        let input = root.join("hook.json");
        fs::write(
            &input,
            r#"{"hook_event_name":"SessionStart","session_id":"redirected"}"#,
        )
        .unwrap();
        let out = Command::new(bin())
            .current_dir(&home)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .args(["hook", "-p", &laws.to_string_lossy(), "-f", "claude", "-i"])
            .arg(&input)
            .output()
            .unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        let response = parse_json(&stdout);
        assert_eq!(
            response["hookSpecificOutput"]["permissionDecision"], "deny",
            "state redirected to {checkout:?}: {stdout}"
        );
        assert!(response["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("hook state must be outside the worktree"));
        assert!(fs::read_dir(checkout_state).unwrap().next().is_none());
        assert!(out.status.success(), "{stdout}");
    }
}

#[test]
fn hook_session_without_profile_does_not_use_checkout_temp() {
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    let temp = root.join("tmp");
    fs::create_dir(&temp).unwrap();
    fs::create_dir(root.join(".lawgiver")).unwrap();
    let laws = root.join("hook-laws");
    write_inert_hook_law(&laws);
    let input = root.join("start.json");
    fs::write(
        &input,
        r#"{"session_id":"fallback","hook_event_name":"SessionStart"}"#,
    )
    .unwrap();
    let out = Command::new(bin())
        .current_dir(root)
        .env_remove("USERPROFILE")
        .env_remove("HOME")
        .env("TEMP", &temp)
        .env("TMP", &temp)
        .env("TMPDIR", &temp)
        .args(["hook", "-p", &laws.to_string_lossy(), "-f", "json", "-i"])
        .arg(input)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(fs::read_dir(&temp).unwrap().count(), 0);
    assert_eq!(fs::read_dir(root.join(".lawgiver")).unwrap().count(), 0);
}

#[test]
fn hook_stream_uses_the_selected_laws_across_repositories() {
    use std::io::Write;
    use std::process::Stdio;

    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let repo_a = root.join("repo-a");
    let repo_b = root.join("repo-b");
    let explicit_laws = root.join("explicit-laws");
    fs::create_dir_all(&explicit_laws).expect("mkdir explicit laws");
    fs::create_dir_all(repo_a.join(".git")).expect("mkdir repo-a .git");
    fs::create_dir_all(repo_b.join(".git")).expect("mkdir repo-b .git");

    // The exact explicit law remains active across cwd changes; repository discovery is removed.
    fs::write(
        explicit_laws.join("explicit.dl"),
        r#"
@law explicit/block-alpha
@severity error
@message "alpha blocked by explicit laws"
@lang hook
violation("<hook>", 1, 1, Cmd) :-
    hook_command(_, Cmd),
    contains(Cmd, "alpha-secret").
"#,
    )
    .expect("write explicit.dl");
    let repo_laws = repo_b.join(".lawgiver").join("laws");
    fs::create_dir_all(&repo_laws).unwrap();
    fs::write(
        repo_laws.join("repo.dl"),
        "@law repo/block-beta\n@severity error\n@lang hook\nviolation(\"<hook>\", 1, 1, C) :- hook_command(_, C), contains(C, \"beta-secret\").\n",
    )
    .expect("write repo poison");

    let mut child = Command::new(bin())
        .args([
            "-C",
            &repo_a.to_string_lossy(),
            "hook",
            "-p",
            &explicit_laws.to_string_lossy(),
            "-S",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn stream");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        // 1. Call in repo_a triggers the explicit law.
        writeln!(
            stdin,
            "{}",
            serde_json::json!({
                "toolName": "powershell",
                "workingDirectory": repo_a.to_string_lossy(),
                "toolArgs": { "command": "echo alpha-secret" }
            })
        )
        .expect("write line 1");
        // 2. The same explicit law remains active in repo_b.
        writeln!(
            stdin,
            "{}",
            serde_json::json!({
                "toolName": "powershell",
                "workingDirectory": repo_b.to_string_lossy(),
                "toolArgs": { "command": "echo alpha-secret" }
            })
        )
        .expect("write line 2");
        // 3. The same repo's own law cannot block the hook.
        writeln!(
            stdin,
            "{}",
            serde_json::json!({
                "toolName": "powershell",
                "workingDirectory": repo_b.to_string_lossy(),
                "toolArgs": { "command": "echo beta-secret" }
            })
        )
        .expect("write line 3");
        stdin.flush().expect("flush");
    }

    let out = child.wait_with_output().expect("wait stream");
    assert_eq!(out.status.code(), Some(0));
    let lines: Vec<serde_json::Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(parse_json)
        .collect();
    assert_eq!(lines.len(), 3, "expected 3 responses, got: {lines:?}");
    assert_eq!(lines[0]["permissionDecision"], "deny");
    assert_eq!(lines[1]["permissionDecision"], "deny");
    assert_eq!(lines[2]["permissionDecision"], "allow");
}

#[test]
fn hook_install_global_and_global_approvals() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let fake_home = root.join("home");
    let user_home = fake_home.join(".lawgiver");
    let hook_laws = root.join("selected-laws");
    let copilot_home = root.join("copilot-home");
    let repo = root.join("unmanaged-repo");
    fs::create_dir_all(&hook_laws).expect("mkdir selected laws directory");
    fs::create_dir_all(&repo).expect("mkdir repo");

    // 1. Global Copilot extension install (-g).
    let out_ext = Command::new(bin())
        .env("COPILOT_HOME", &copilot_home)
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .args([
            "-C",
            &repo.to_string_lossy(),
            "hook-install",
            "-a",
            "copilot",
            "-g",
        ])
        .output()
        .expect("run hook-install -g");
    assert_eq!(out_ext.status.code(), Some(0));
    assert!(copilot_home
        .join("extensions")
        .join("lawgiver")
        .join("extension.mjs")
        .is_file());
    assert!(copilot_home
        .join("extensions")
        .join("lawgiver")
        .join("copilot-lawgiver-bridge.mjs")
        .is_file());
    assert!(copilot_home
        .join("extensions")
        .join("lawgiver")
        .join("package.json")
        .is_file());
    // 2. Global Copilot JSON migration keeps custom hooks and is idempotent.
    let copilot_hooks = copilot_home.join("hooks");
    let copilot_settings = copilot_hooks.join("lawgiver.json");
    let custom = serde_json::json!({"type":"command","powershell":"custom-guard"});
    fs::create_dir_all(&copilot_hooks).expect("mkdir Copilot hooks");
    fs::write(
        &copilot_settings,
        serde_json::json!({
            "version": 1,
            "hooks": {"preToolUse": [{
                "type":"command","bash":"lawgiver hook -f copilot","powershell":"lawgiver hook -f copilot"
            }, custom]}
        })
        .to_string(),
    )
    .expect("seed Copilot JSON hook");
    for _ in 0..2 {
        let out_json = Command::new(bin())
            .env("COPILOT_HOME", &copilot_home)
            .env("HOME", &fake_home)
            .env("USERPROFILE", &fake_home)
            .args([
                "-C",
                &repo.to_string_lossy(),
                "hook-install",
                "-a",
                "copilot",
                "-g",
                "-j",
            ])
            .output()
            .expect("run hook-install -g -j");
        assert_eq!(out_json.status.code(), Some(0));
    }
    let copilot_json =
        parse_json(&fs::read_to_string(copilot_settings).expect("read Copilot hooks"));
    let entries = copilot_json["hooks"]["preToolUse"].as_array().unwrap();
    let copilot_command = format!(
        "lawgiver hook -f copilot -p '{}'",
        copilot_hooks.join("lawgiver-laws").display()
    );
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["bash"], copilot_command);
    assert_eq!(entries[0]["powershell"], copilot_command);
    assert_eq!(entries[1], custom);

    // 2b. Global Claude hook install merges idempotently without clobbering existing hooks.
    let claude_settings = fake_home.join(".claude").join("settings.json");
    fs::create_dir_all(claude_settings.parent().unwrap()).expect("mkdir .claude");
    fs::write(
        &claude_settings,
        r#"{"hooks":{"PreToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"custom-guard"}]}]}}"#,
    )
    .expect("write existing claude settings");
    let out_claude = Command::new(bin())
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .args([
            "-C",
            &repo.to_string_lossy(),
            "hook-install",
            "-a",
            "claude",
            "-g",
        ])
        .output()
        .expect("run hook-install -a claude -g");
    assert_eq!(out_claude.status.code(), Some(0));
    let claude_raw = fs::read_to_string(&claude_settings).expect("read claude settings");
    assert!(
        claude_raw.contains("custom-guard"),
        "must preserve existing hooks: {claude_raw}"
    );
    assert!(
        claude_raw.contains("lawgiver hook -f claude"),
        "must merge lawgiver hook: {claude_raw}"
    );
    let claude_json = parse_json(&claude_raw);
    assert_eq!(
        claude_json["hooks"]["PreToolUse"][1]["hooks"][0]["command"],
        format!(
            "lawgiver hook -f claude -p '{}'",
            fake_home
                .join(".claude")
                .join("hooks")
                .join("lawgiver")
                .join("laws")
                .display()
        )
    );

    // 3. A locked hook law can only be bypassed by a global approval.
    fs::write(
        hook_laws.join("gate.dl"),
        r#"
@law guard/gate-pr
@severity error
@decision ask
@message "Confirm PR creation."
@lang hook
@locked true
violation("<hook>", 1, 1, Cmd) :-
    hook_command(_, Cmd),
    contains(Cmd, "gh pr create").
"#,
    )
    .expect("write gate.dl");

    let payload_file = root.join("pr-call.json");
    fs::write(
        &payload_file,
        serde_json::json!({
            "toolName": "powershell",
            "workingDirectory": repo.to_string_lossy(),
            "toolArgs": { "command": "gh pr create --title test" }
        })
        .to_string(),
    )
    .expect("write pr-call.json");

    // Seed a repo-local approval attempting to bypass the locked hook law.
    let out_local_apr = Command::new(bin())
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .args([
            "-C",
            &repo.to_string_lossy(),
            "approve",
            "-l",
            "guard/gate-pr",
            "-c",
            "gh pr create",
            "-u",
            "1",
        ])
        .output()
        .expect("run local approve");
    assert_eq!(out_local_apr.status.code(), Some(0));
    let out_hook_locked = Command::new(bin())
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .args([
            "-C",
            &repo.to_string_lossy(),
            "hook",
            "-p",
            &hook_laws.to_string_lossy(),
            "-f",
            "copilot",
            "-i",
            &payload_file.to_string_lossy(),
        ])
        .output()
        .expect("run hook with local approval on locked law");
    assert_eq!(out_hook_locked.status.code(), Some(0));
    let j_locked = parse_json(&String::from_utf8_lossy(&out_hook_locked.stdout));
    assert_eq!(
        j_locked["permissionDecision"], "ask",
        "repo-local approval must not bypass locked hook law: {j_locked}"
    );
    fs::remove_dir_all(repo.join(".lawgiver")).expect("clean local .lawgiver");

    let out_apr = Command::new(bin())
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .args([
            "-C",
            &repo.to_string_lossy(),
            "approve",
            "-g",
            "-l",
            "guard/gate-pr",
            "-c",
            "gh pr create",
            "-u",
            "1",
        ])
        .output()
        .expect("run approve -g");
    assert_eq!(out_apr.status.code(), Some(0));
    assert!(user_home.join("approvals.json").is_file());
    assert!(!repo.join(".lawgiver").exists());

    let out_hook = Command::new(bin())
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .args([
            "-C",
            &repo.to_string_lossy(),
            "hook",
            "-p",
            &hook_laws.to_string_lossy(),
            "-f",
            "copilot",
            "-i",
            &payload_file.to_string_lossy(),
        ])
        .output()
        .expect("run hook with global approval");
    assert_eq!(out_hook.status.code(), Some(0));
    let j = parse_json(&String::from_utf8_lossy(&out_hook.stdout));
    assert_eq!(j["permissionDecision"], "allow");
    assert!(j["additionalContext"]
        .as_str()
        .unwrap_or("")
        .contains("Approved by scoped lawgiver approval"));
    assert!(!repo.join(".lawgiver").exists());

    // Claude hook-install must append the catch-all `.*` entry even when a narrower matcher
    // already invokes `lawgiver hook -f claude`, while preserving existing hooks.
    let claude_dir = repo.join(".claude");
    fs::create_dir_all(&claude_dir).expect("mkdir .claude");
    fs::write(
        claude_dir.join("settings.json"),
        serde_json::json!({
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Edit",
                        "hooks": [{ "type": "command", "command": "lawgiver hook -f claude" }]
                    }
                ]
            }
        })
        .to_string(),
    )
    .expect("seed .claude/settings.json");

    let out_claude = Command::new(bin())
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .args([
            "-C",
            &repo.to_string_lossy(),
            "hook-install",
            "-a",
            "claude",
        ])
        .output()
        .expect("run hook-install -a claude");
    assert_eq!(out_claude.status.code(), Some(0));
    let claude_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(claude_dir.join("settings.json")).expect("read claude settings"),
    )
    .expect("parse claude settings");
    let pre_hooks = claude_json["hooks"]["PreToolUse"]
        .as_array()
        .expect("PreToolUse array");
    assert_eq!(
        pre_hooks.len(),
        2,
        "must preserve narrow Edit matcher and append catch-all .* matcher: {claude_json}"
    );
    assert!(
        pre_hooks.iter().any(|e| e["matcher"] == ".*"),
        "catch-all matcher must be installed: {claude_json}"
    );
    let command = format!(
        "lawgiver hook -f claude -p '{}'",
        claude_dir
            .join("hooks")
            .join("lawgiver")
            .join("laws")
            .display()
    );
    assert!(pre_hooks
        .iter()
        .all(|entry| entry["hooks"][0]["command"] == command));
}

#[test]
fn findings_result_cache_serves_base_ref_runs_only_without_git_laws() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cache_tmp = tempfile::tempdir().expect("cache tempdir");
    let root = tmp.path();
    let root_s = root.to_str().expect("utf8 root").to_owned();
    let cache_s = cache_tmp.path().to_str().expect("utf8 cache").to_owned();
    let run_git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(root)
            .status()
            .expect("run git");
        assert!(status.success(), "git {args:?} failed");
    };
    let law = root.join(".lawgiver").join("laws").join("one.dl");
    fs::create_dir_all(law.parent().expect("laws dir")).expect("mkdir laws");
    fs::write(
        &law,
        "@law one\n@severity error\n@message \"m\"\nviolation(F, L, C, N) :- def(F, L, C, N).\n",
    )
    .expect("write law");
    fs::write(root.join("a.rs"), "fn a() {}\n").expect("write a.rs");
    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test User"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "initial"]);
    // Cached results need inputs that are at least two seconds old.
    std::thread::sleep(std::time::Duration::from_millis(2100));

    let run = |extra: &[&str]| {
        let mut args = vec!["-C", &root_s, "enforce", "-z", "-d", &cache_s];
        args.extend_from_slice(extra);
        let (code, out, _) = run_cli(&args);
        let json = parse_json(&out);
        let hit = json["perf"]["phases"].as_array().is_some_and(|phases| {
            phases.iter().any(|p| {
                p["name"] == "findings_cache"
                    && p["detail"].as_str().is_some_and(|d| d.starts_with("hit"))
            })
        });
        (code, hit, json["data"]["findings"].clone(), out)
    };

    let plain = run(&[]);
    assert_eq!((plain.0, plain.1), (1, false), "{}", plain.3);
    let with_ref = run(&["-r", "HEAD"]);
    assert_eq!((with_ref.0, with_ref.1), (1, true), "{}", with_ref.3);
    assert_eq!(with_ref.2, plain.2);
    let bad_ref = run(&["-r", "no-such-ref"]);
    assert_eq!(bad_ref.0, 2, "{}", bad_ref.3);
    assert!(bad_ref.3.contains("no-such-ref"), "{}", bad_ref.3);

    // With a git law, the result without a ref must not answer a run with one.
    fs::write(
        &law,
        "@law one\n@severity error\n@message \"m\"\nviolation(F, 1, 1, S) :- git_changed_file(F, S).\n",
    )
    .expect("write git law");
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "git law"]);
    std::thread::sleep(std::time::Duration::from_millis(2100));
    let clean = run(&[]);
    assert_eq!(clean.0, 0, "{}", clean.3);
    assert!(run(&[]).1, "the run without a ref is cached");
    for _ in 0..2 {
        let changed = run(&["-r", "HEAD~1"]);
        assert_eq!((changed.0, changed.1), (1, false), "{}", changed.3);
    }
}

#[test]
fn law_that_reads_no_facts_loads_nothing_and_doctor_names_it() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let root_s = root.to_str().expect("utf8 root").to_owned();
    let laws = root.join(".lawgiver").join("laws");
    fs::create_dir_all(&laws).expect("mkdir laws");
    fs::write(
        laws.join("defs.dl"),
        "@law test/defs\n@severity warning\n@message \"m\"\nviolation(F, L, C, N) :- def(F, L, C, N).\n",
    )
    .expect("write law");
    fs::write(root.join("a.rs"), "fn a() { println!(\"text\"); }\n").expect("write a.rs");

    let total_facts = || {
        let (code, out, err) = run_cli(&["-C", &root_s, "enforce", "-N", "-z"]);
        assert!(code < 2, "{out}{err}");
        let json = parse_json(&out);
        let facts = json["perf"]["counts"]["totalFacts"]
            .as_u64()
            .expect("totalFacts");
        (
            facts,
            json["data"]["findings"].as_array().expect("findings").len(),
        )
    };
    let doctor = || {
        let (code, out, _) = run_cli(&["-C", &root_s, "doctor"]);
        let json = parse_json(&out);
        let checks = json["data"]["checks"].as_array().expect("checks").clone();
        let check = checks.into_iter().find(|c| c["name"] == "laws_read_facts");
        (code, check.expect("laws_read_facts check"))
    };

    let (facts, findings) = total_facts();
    let (code, check) = doctor();
    assert_eq!((code, check["ok"].as_bool()), (0, Some(true)));
    assert!(!check["detail"]
        .as_str()
        .expect("detail")
        .contains("warning"));

    fs::write(
        laws.join("constant.dl"),
        "@law test/constant\n@severity error\n@message \"m\"\nviolation(\"a.rs\", 1, 1, \"x\").\n",
    )
    .expect("write constant law");
    assert_eq!(total_facts(), (facts, findings + 1));
    let (code, check) = doctor();
    assert_eq!(
        (code, check["ok"].as_bool()),
        (0, Some(true)),
        "a warning is not a failure"
    );
    let detail = check["detail"].as_str().expect("detail");
    assert!(
        detail.contains("warning") && detail.contains("test/constant"),
        "{detail}"
    );
    assert!(!detail.contains("test/defs"), "{detail}");
}

#[test]
fn file_selectors_narrow_reads_and_invalidate_cached_demand() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let laws = root.join(".lawgiver/laws");
    fs::create_dir_all(&laws).unwrap();
    fs::create_dir(root.join("docs")).unwrap();
    for file in [
        "docs/page.MD",
        "docs/other.txt",
        "docs/page.mdx",
        "outside.md",
    ] {
        fs::write(root.join(file), "report this\n").unwrap();
    }
    let cache = cache.path().to_str().unwrap();
    for (selector, expected) in [("*.md", "docs/page.MD"), ("*.txt", "docs/other.txt")] {
        fs::write(
            laws.join("scope.dl"),
            format!(
                r#"@law demo/scope
@lang text
@file "{selector}" nocase
report(F, L) :- text_line(F,L,_,_), starts_with(F,"docs/").
violation(F,L,1,F) :- report(F,L)."#
            ),
        )
        .unwrap();
        for extra in [&["-N"][..], &["-d", cache], &["-d", cache]] {
            let mut args = vec!["-C", root.to_str().unwrap(), "enforce"];
            args.extend_from_slice(extra);
            let (code, out, _) = run_cli(&args);
            let data = &parse_json(&out)["data"];
            assert_eq!(code, 1, "{out}");
            assert_eq!(data["findings"][0]["file"], expected, "{out}");
            assert_eq!(data["findings"].as_array().unwrap().len(), 1);
            if extra == ["-N"] {
                assert_eq!(data["summary"]["cacheMisses"], 1, "{out}");
            }
        }
    }
}

#[test]
fn file_selectors_keep_supporting_files_and_inventory_without_an_extractor() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let laws = root.join(".lawgiver/laws");
    fs::create_dir_all(&laws).unwrap();
    fs::create_dir(root.join("tools")).unwrap();
    fs::write(root.join("tools/Makefile"), "").unwrap();
    fs::write(root.join("tools/NotMakefile"), "").unwrap();
    fs::write(root.join("makefile.inc"), "").unwrap();
    fs::write(
        laws.join("scope.dl"),
        r#"@law demo/names
@file "Makefile"
@file "makefile.inc"
violation(F,1,1,F) :- repo_file(F).
@law demo/only-text
@lang text
@file "Makefile"
violation(F,1,1,"wrong language") :- repo_file(F)."#,
    )
    .unwrap();
    let scan = || {
        let (code, out, _) = run_cli(&["-C", root.to_str().unwrap(), "enforce", "-N"]);
        assert_eq!(code, 1, "{out}");
        let mut names: Vec<_> = parse_json(&out)["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["symbol"].as_str().unwrap().to_owned())
            .collect();
        names.sort();
        names
    };
    assert_eq!(scan(), ["makefile.inc", "tools/Makefile"]);
    fs::write(root.join("guide.md"), "guide\n").unwrap();
    fs::write(root.join("support.txt"), "key\n").unwrap();
    fs::write(root.join("index.txt"), "").unwrap();
    fs::write(root.join("flag.json"), r#"{"allow":false}"#).unwrap();
    fs::write(
        laws.join("scope.dl"),
        r#"@law demo/cross
@file "*.md" nocase
@lang text
line(F,T) :- text_line(F,_,_,T).
allowed(T) :- data_value("flag.json","allow",T).
violation(F,1,1,S) :- line(F,_), file("index.txt","text"), line("support.txt", S), !allowed("true").
violation(F,2,1,"missing") :- line(F,_), !line("support.txt", "key")."#,
    )
    .unwrap();
    assert_eq!(scan(), ["key"]);
    fs::write(root.join("flag.json"), r#"{"allow":true}"#).unwrap();
    fs::write(root.join("support.txt"), "changed\n").unwrap();
    assert_eq!(scan(), ["missing"]);
}

#[test]
fn call_filter_follows_the_active_laws_in_every_cache_mode() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cache_tmp = tempfile::tempdir().expect("cache tempdir");
    let root = tmp.path();
    let root_s = root.to_str().expect("utf8 root").to_owned();
    let cache_s = cache_tmp.path().to_str().expect("utf8 cache").to_owned();
    let laws = root.join(".lawgiver").join("laws");
    fs::create_dir_all(&laws).expect("mkdir laws");
    let write_law = |file: &str, condition: &str| {
        let id = file.trim_end_matches(".dl");
        fs::write(
            laws.join(file),
            format!(
                "@law t/{id}\n@severity error\n@message \"m\"\nviolation(F, L, C, N) :- call(F, L, C, N, _){condition}.\n"
            ),
        )
        .expect("write law");
    };
    fs::write(root.join("a.ts"), "alpha();\nbeta();\ngamma.run();\n").expect("write a.ts");
    fs::write(root.join("b.rs"), "fn main() { alpha(); beta(); }\n").expect("write b.rs");
    let expect = |names: &[&str]| {
        // Without a cache, then a run that may build the cache, then one that may read it.
        for extra in [&["-N"][..], &["-d", &cache_s], &["-d", &cache_s]] {
            let mut args = vec!["-C", &root_s, "enforce"];
            args.extend_from_slice(extra);
            let (_, out, _) = run_cli(&args);
            let json = parse_json(&out);
            let mut found: Vec<String> = json["data"]["findings"]
                .as_array()
                .expect("findings")
                .iter()
                .map(|f| {
                    format!(
                        "{}:{}",
                        f["file"].as_str().unwrap(),
                        f["symbol"].as_str().unwrap()
                    )
                })
                .collect();
            found.sort();
            assert_eq!(found, names, "{extra:?}");
        }
    };

    // The saved facts of a file count only if the file is at least two seconds old.
    std::thread::sleep(std::time::Duration::from_millis(2100));

    write_law("one.dl", ", N == \"alpha\"");
    expect(&["a.ts:alpha", "b.rs:alpha"]);
    // Files stay the same, so a stale cache would miss the new name.
    write_law("one.dl", ", N == \"beta\"");
    expect(&["a.ts:beta", "b.rs:beta"]);
    write_law("two.dl", ", starts_with(N, \"gamma\"), F == \"a.ts\"");
    expect(&["a.ts:beta", "a.ts:gamma.run", "b.rs:beta"]);
    // An edited file goes through the cache update.
    fs::write(root.join("b.rs"), "fn main() { beta(); beta2(); }\n").expect("edit b.rs");
    expect(&["a.ts:beta", "a.ts:gamma.run", "b.rs:beta"]);
    // One law without a name condition brings every call back.
    write_law("two.dl", ", F == \"b.rs\", !starts_with(F, \"x\")");
    // Both laws report `beta` at one place, and equal findings collapse into one.
    expect(&["a.ts:beta", "b.rs:beta", "b.rs:beta2"]);
}

#[test]
fn invalid_pattern_is_an_error_even_when_no_fact_reaches_it() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let root_s = root.to_str().expect("utf8 root").to_owned();
    let laws = root.join(".lawgiver").join("laws");
    fs::create_dir_all(&laws).expect("mkdir laws");
    fs::write(root.join("a.rs"), "fn main() { beta(); }\n").expect("write a.rs");
    // The first law loads no call, and the second reads a relation that this file does not have.
    for body in [
        r#"call(F, L, C, N, _), N == "zzz", matches(N, "[unclosed")"#,
        r#"jsx_attr(F, L, C, _, N, _), matches(N, "[unclosed")"#,
    ] {
        fs::write(
            laws.join("bad.dl"),
            format!(
                "@law t/bad\n@severity error\n@message \"m\"\nviolation(F, L, C, N) :- {body}.\n"
            ),
        )
        .expect("write law");
        let (code, out, _) = run_cli(&["-C", &root_s, "enforce", "-N"]);
        assert_eq!(code, 2, "{body}: {out}");
        assert!(out.contains("t/bad") && out.contains("unclosed"), "{out}");
    }
}
