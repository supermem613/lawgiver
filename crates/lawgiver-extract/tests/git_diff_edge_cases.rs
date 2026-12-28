use std::process::Command;

use lawgiver_core::facts::{FactDatabase, REL_GIT_CHANGED_FILE, REL_GIT_CHANGED_LINE};
use lawgiver_extract::{
    extract_git_diff_facts_with_options, ExtractOptions, ExtractorRegistry, LawDemand,
};

fn run_git(root: &std::path::Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn git_diff_extraction_handles_base_ref_and_explicit_changed_files() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    run_git(root, &["init"]);
    run_git(root, &["config", "user.email", "test@example.com"]);
    run_git(root, &["config", "user.name", "Test"]);
    std::fs::write(root.join("a.rs"), "fn a() {}\n").expect("write a");
    std::fs::write(root.join("b.rs"), "fn b() {}\n").expect("write b");
    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-m", "base"]);
    let base_sha = String::from_utf8_lossy(
        &Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(root)
            .output()
            .expect("rev-parse")
            .stdout,
    )
    .trim()
    .to_owned();

    // Commit a change on top of base_sha so the working tree is clean.
    std::fs::write(root.join("a.rs"), "fn a() {}\nfn a2() {}\n").expect("modify a");
    std::fs::write(root.join("c.rs"), "fn c() {}\n").expect("add c");
    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-m", "pr commit"]);

    let mut db = FactDatabase::default();
    extract_git_diff_facts_with_options(
        root,
        Some(&base_sha),
        &["A:extra/added.rs".into(), "manual/mod.rs".into()],
        &mut db,
    )
    .expect("extract git diff with base ref");

    let files = db.relation(REL_GIT_CHANGED_FILE).expect("git_changed_file");
    let has_file = |path: &str, status: &str| {
        files.iter().any(|row| {
            row.first().and_then(|v| v.as_str(&db.interner)) == Some(path)
                && row.get(1).and_then(|v| v.as_str(&db.interner)) == Some(status)
        })
    };
    assert!(has_file("a.rs", "M"));
    assert!(has_file("c.rs", "A"));
    assert!(has_file("extra/added.rs", "A"));
    assert!(has_file("manual/mod.rs", "M"));

    let lines = db.relation(REL_GIT_CHANGED_LINE).expect("git_changed_line");
    assert!(lines.iter().any(|row| {
        row.first().and_then(|v| v.as_str(&db.interner)) == Some("a.rs")
            && row.get(1).and_then(|v| v.as_int()) == Some(2)
    }));
}

#[test]
fn git_changes_report_unreadable_objects_instead_of_missing_facts() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    run_git(root, &["init", "-q"]);
    run_git(root, &["config", "user.email", "test@example.com"]);
    run_git(root, &["config", "user.name", "Test"]);
    let data = root.join("rules.json");
    std::fs::write(&data, "{\"rule\":\"old\"}\n").unwrap();
    run_git(root, &["add", "."]);
    run_git(root, &["-c", "gc.auto=0", "commit", "-qm", "base"]);
    std::fs::write(&data, "{\"rule\":\"changed\"}\n").unwrap();

    // Keep the path in HEAD and the index but make its old content unavailable.
    let blob = Command::new("git")
        .args(["rev-parse", "HEAD:rules.json"])
        .current_dir(root)
        .output()
        .unwrap();
    assert!(blob.status.success());
    let oid = std::str::from_utf8(&blob.stdout).unwrap().trim();
    let object = root.join(".git/objects").join(&oid[..2]).join(&oid[2..]);
    std::fs::rename(object, root.join("withheld")).unwrap();

    let subdir = root.join("subdir");
    std::fs::create_dir(&subdir).unwrap();
    let registry = ExtractorRegistry::with_builtins();
    let extract = |relation: &str| {
        let options = ExtractOptions {
            law_demands: Some(vec![LawDemand {
                relations: [relation.to_owned()].into(),
                ..LawDemand::default()
            }]),
            ..ExtractOptions::default()
        };
        registry
            .extract_paths(&subdir, &[], None, &options)
            .err()
            .map(|e| e.to_string())
    };
    let lines = extract(REL_GIT_CHANGED_LINE);
    let base = extract(lawgiver_core::facts::REL_GIT_BASE_DATA_VALUE);
    assert!(
        lines.as_ref().is_some_and(|e| e.contains("git diff"))
            && base
                .as_ref()
                .is_some_and(|e| e.contains("git show") && e.contains("rules.json")),
        "lines: {lines:?}, base: {base:?}"
    );
}

#[test]
fn invalid_blank_and_unmerged_base_refs_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    run_git(root, &["init"]);
    run_git(root, &["config", "user.email", "test@example.com"]);
    run_git(root, &["config", "user.name", "Test"]);
    std::fs::write(root.join("a.rs"), "fn a() {}\n").expect("write a");
    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-m", "init"]);

    // 1. Nonexistent ref fails closed.
    let mut db = FactDatabase::default();
    let err =
        extract_git_diff_facts_with_options(root, Some("nonexistent-base-ref-xyz"), &[], &mut db)
            .expect_err("invalid base ref must return Err");
    assert!(
        err.to_string().contains("nonexistent-base-ref-xyz"),
        "error should name the invalid ref, got: {err}"
    );

    // 2. Blank explicit `-r` fails closed instead of silently falling back to worktree mode.
    let mut db_blank = FactDatabase::default();
    let err_blank = extract_git_diff_facts_with_options(root, Some("   "), &[], &mut db_blank)
        .expect_err("blank base ref must return Err");
    assert!(
        err_blank.to_string().contains("blank"),
        "error should explain blank base ref, got: {err_blank}"
    );

    // 3. Valid ref with NO common merge-base (orphan history) fails closed rather than silently
    // substituting a two-dot comparison.
    let main_sha = String::from_utf8_lossy(
        &Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(root)
            .output()
            .expect("rev-parse main")
            .stdout,
    )
    .trim()
    .to_owned();
    run_git(root, &["checkout", "--orphan", "unrelated-branch"]);
    std::fs::write(root.join("orphan.rs"), "fn orphan() {}\n").expect("write orphan");
    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-m", "orphan root"]);
    let orphan_sha = String::from_utf8_lossy(
        &Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(root)
            .output()
            .expect("rev-parse orphan")
            .stdout,
    )
    .trim()
    .to_owned();
    run_git(root, &["checkout", &main_sha]);

    let mut db_unrelated = FactDatabase::default();
    let err_unrelated =
        extract_git_diff_facts_with_options(root, Some(&orphan_sha), &[], &mut db_unrelated)
            .expect_err("missing merge-base must fail closed");
    assert!(
        err_unrelated.to_string().contains(&orphan_sha),
        "error should name the unmerged ref, got: {err_unrelated}"
    );
}

#[test]
fn git_diff_joins_non_ascii_space_renamed_mnemonic_prefix_and_dirty_worktree_lines() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    run_git(root, &["init"]);
    run_git(root, &["config", "user.email", "test@example.com"]);
    run_git(root, &["config", "user.name", "Test"]);
    // Force hostile repo config: C-quoting, mnemonic prefixes, and custom dstPrefix/srcPrefix.
    run_git(root, &["config", "core.quotepath", "true"]);
    run_git(root, &["config", "diff.mnemonicPrefix", "true"]);
    run_git(root, &["config", "diff.srcPrefix", "before/"]);
    run_git(root, &["config", "diff.dstPrefix", "after/"]);

    std::fs::create_dir_all(root.join("dir with space")).expect("mkdir");
    std::fs::write(root.join("café.rs"), "fn one() {}\n").expect("write cafe");
    std::fs::write(
        root.join("old name.rs"),
        "fn l1() {}\nfn l2() {}\nfn l3() {}\nfn l4() {}\n",
    )
    .expect("write old");
    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-m", "base"]);

    let base_sha = String::from_utf8_lossy(
        &Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(root)
            .output()
            .expect("rev-parse")
            .stdout,
    )
    .trim()
    .to_owned();

    // Commit: modify non-ASCII file, rename file with spaces (keeping >80% similarity for R).
    std::fs::write(root.join("café.rs"), "fn one() {}\nfn two() {}\n").expect("modify cafe");
    std::fs::remove_file(root.join("old name.rs")).expect("remove old");
    std::fs::write(
        root.join("dir with space").join("new name.rs"),
        "fn l1() {}\nfn l2() {}\nfn l3() {}\nfn l4() {}\nfn renamed() {}\n",
    )
    .expect("write renamed");
    run_git(root, &["add", "-A"]);
    run_git(root, &["commit", "-m", "update"]);

    // Local dirty worktree insertion ABOVE the committed line in `café.rs`:
    // committed `fn two()` shifts from line 2 to line 3 in the actual scanned worktree file.
    std::fs::write(
        root.join("café.rs"),
        "// local header\nfn one() {}\nfn two() {}\n",
    )
    .expect("dirty cafe");

    let mut db = FactDatabase::default();
    extract_git_diff_facts_with_options(root, Some(&base_sha), &[], &mut db)
        .expect("extract git diff");

    let files = db.relation(REL_GIT_CHANGED_FILE).expect("git_changed_file");
    let lines = db.relation(REL_GIT_CHANGED_LINE).expect("git_changed_line");

    let has_file_status = |path: &str, status: &str| {
        files.iter().any(|row| {
            row.first().and_then(|v| v.as_str(&db.interner)) == Some(path)
                && row.get(1).and_then(|v| v.as_str(&db.interner)) == Some(status)
        })
    };
    let has_line = |path: &str, line: i64| {
        lines.iter().any(|row| {
            row.first().and_then(|v| v.as_str(&db.interner)) == Some(path)
                && row.get(1).and_then(|v| v.as_int()) == Some(line)
        })
    };

    assert!(
        has_file_status("café.rs", "M"),
        "expected unquoted non-ASCII path in git_changed_file"
    );
    // Worktree lines 1 (`// local header`) and 3 (`fn two()`) changed relative to base_sha,
    // while unchanged line 2 (`fn one()`) must NOT be marked changed.
    assert!(has_line("café.rs", 1), "expected dirty header line 1");
    assert!(
        !has_line("café.rs", 2),
        "unchanged line 2 must not be marked changed"
    );
    assert!(
        has_line("café.rs", 3),
        "expected committed line shifted to worktree line 3"
    );
    assert!(
        has_file_status("dir with space/new name.rs", "R"),
        "expected rename status R for renamed file with spaces"
    );
    assert!(
        has_line("dir with space/new name.rs", 5),
        "expected matching renamed path with spaces at line 5 in git_changed_line"
    );
}

#[test]
fn git_diff_hunk_containing_header_like_content_does_not_misattribute_subsequent_hunks() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    run_git(root, &["init"]);
    run_git(root, &["config", "user.email", "test@example.com"]);
    run_git(root, &["config", "user.name", "Test"]);
    run_git(root, &["config", "diff.dstPrefix", "after/"]);

    // Multi-hunk file where hunk 1 inserts text starting with `+++ b/hijacked.rs`, separated by
    // unchanged lines including a blank line (`l4` is empty) to test `diff.suppressBlankEmpty`.
    let base = "l1\nl2\nl3\n\nl5\nl6\nl7\nl8\n";
    std::fs::write(root.join("real.txt"), base).expect("write base");
    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-m", "base"]);

    let updated = "l1\n++ b/hijacked.rs\nl2\nl3\n\nl5\nl6\nl7\ninserted_tail\nl8\n";
    std::fs::write(root.join("real.txt"), updated).expect("write updated");
    std::fs::write(root.join("HEAD"), "a filename, not a revision").unwrap();

    let mut db = FactDatabase::default();
    extract_git_diff_facts_with_options(root, None, &[], &mut db).expect("extract git diff");

    let lines = db.relation(REL_GIT_CHANGED_LINE).expect("git_changed_line");
    let has_line = |path: &str, line: i64| {
        lines.iter().any(|row| {
            row.first().and_then(|v| v.as_str(&db.interner)) == Some(path)
                && row.get(1).and_then(|v| v.as_int()) == Some(line)
        })
    };

    // Hunk 1 adds `++ b/hijacked.rs` (appears as `+++ b/hijacked.rs` in the unified diff!),
    // which must NOT hijack hunk 2 (`inserted_tail` at line 9) away from `real.txt`.
    assert!(
        has_line("real.txt", 2),
        "expected hunk 1 line 2 on real.txt"
    );
    assert!(
        has_line("real.txt", 9),
        "expected hunk 2 line 9 on real.txt"
    );
    assert!(
        !has_line("hijacked.rs", 9),
        "header-like added content must not hijack subsequent hunks"
    );

    // Even when `diff.interHunkContext=20` and `diff.suppressBlankEmpty=true` fuse the two hunks
    // with bare empty context lines between them, only actual `+` lines (2 and 9) are changed.
    run_git(root, &["config", "diff.interHunkContext", "20"]);
    run_git(root, &["config", "diff.suppressBlankEmpty", "true"]);
    let mut ctx_db = FactDatabase::default();
    extract_git_diff_facts_with_options(root, None, &[], &mut ctx_db).expect("extract interHunk");
    let ctx_lines = ctx_db
        .relation(REL_GIT_CHANGED_LINE)
        .expect("git_changed_line");
    let has_ctx_line = |path: &str, line: i64| {
        ctx_lines.iter().any(|row| {
            row.first().and_then(|v| v.as_str(&ctx_db.interner)) == Some(path)
                && row.get(1).and_then(|v| v.as_int()) == Some(line)
        })
    };
    assert!(has_ctx_line("real.txt", 2));
    assert!(has_ctx_line("real.txt", 9));
    for unchanged in [1, 3, 4, 5, 6, 7, 8, 10] {
        assert!(
            !has_ctx_line("real.txt", unchanged),
            "unchanged context line {unchanged} must not be marked changed under diff.interHunkContext"
        );
    }
}

#[test]
fn git_options_load_facts_only_when_a_law_needs_them() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    run_git(root, &["init"]);
    run_git(root, &["config", "user.email", "test@example.com"]);
    run_git(root, &["config", "user.name", "Test"]);
    std::fs::write(root.join("a.rs"), "fn a() {}\n").expect("write a");
    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-m", "base"]);
    std::fs::write(root.join("a.rs"), "fn a() {}\nfn a2() {}\n").expect("modify a");

    let registry = ExtractorRegistry::with_builtins();
    let extract = |relation: Option<&str>, base_ref: Option<&str>, changed: &[&str]| {
        let options = ExtractOptions {
            law_demands: relation.map(|name| {
                vec![LawDemand {
                    relations: [name.to_owned()].into(),
                    ..LawDemand::default()
                }]
            }),
            git_base_ref: base_ref.map(str::to_owned),
            changed_files: changed.iter().map(|c| (*c).to_owned()).collect(),
            ..ExtractOptions::default()
        };
        registry
            .extract_paths(root, &[], None, &options)
            .map(|out| {
                let rows = |name| out.db.relation(name).map_or(0, |r| r.len());
                (
                    rows("def"),
                    rows(REL_GIT_CHANGED_FILE),
                    rows(REL_GIT_CHANGED_LINE),
                )
            })
    };

    // A law that reads no git facts gets none, and still gets its own facts.
    assert_eq!(
        extract(Some("def"), Some("HEAD"), &[]).expect("ref"),
        (2, 0, 0)
    );
    assert_eq!(
        extract(Some("def"), None, &["x.rs"]).expect("list"),
        (2, 0, 0)
    );
    // A law that reads them, or a caller without law demands, still gets them.
    let changed = Some(REL_GIT_CHANGED_FILE);
    assert_eq!(extract(changed, Some("HEAD"), &[]).expect("ref").1, 1);
    assert_eq!(extract(changed, None, &["x.rs"]).expect("list").1, 2);
    assert_eq!(extract(None, Some("HEAD"), &[]).expect("no demands").1, 1);
    // A wrong ref is an error in both cases.
    for relation in ["def", REL_GIT_CHANGED_FILE] {
        for (bad, reason) in [("no-such-ref", "no-such-ref"), ("  ", "blank")] {
            let err = extract(Some(relation), Some(bad), &[]).expect_err("wrong ref");
            assert!(err.to_string().contains(reason), "{relation}: {err}");
        }
    }
}
