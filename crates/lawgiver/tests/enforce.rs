#![cfg(feature = "rust")]

use std::fs;

use lawgiver::{enforce_at, Error, Severity};

#[test]
fn direct_rust_suppressions_report_each_attribute_site() {
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    let laws = root.join(".lawgiver/laws");
    let file = "crates/duckling-core/src/lib.rs";
    fs::create_dir_all(&laws).unwrap();
    fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
    fs::write(
        laws.join("guards.dl"),
        r#"@schema 1

@law duckling/no-lint-suppression
@severity error
@lang rust
@message "Fix the lint instead of suppressing it with #[allow] or #[expect]."

violation(File, Line, Col, Text) :-
    suppression(File, Line, Col, Text),
    starts_with(File, "crates/").
"#,
    )
    .unwrap();
    fs::write(
        root.join(file),
        r#"#![allow(dead_code)]
#[derive(Debug)]
struct Clean;
#[expect(unused_variables)]
fn read() {
    #[allow(unused_mut)]
    let mut x = 0;
    #[expect(unused_variables)]
    let y = 1;
}
struct Record {
    #[allow(dead_code)]
    value: i32,
}
enum Choice {
    #[expect(dead_code)]
    Unused,
}
#[cfg_attr(test, allow(dead_code))]
fn conditional() {}
"#,
    )
    .unwrap();

    let Error::Violations(findings) = enforce_at(root).unwrap_err() else {
        panic!("expected lint suppression findings");
    };
    let mut sites: Vec<_> = findings
        .iter()
        .map(|f| (f.file.as_str(), f.line, f.column))
        .collect();
    sites.sort_unstable();
    assert_eq!(
        sites,
        [
            (file, 1, 1),
            (file, 4, 1),
            (file, 6, 5),
            (file, 8, 5),
            (file, 12, 5),
            (file, 16, 5),
        ]
    );
}

#[test]
fn discovery_stops_before_personal_laws() {
    use std::process::Command;

    if let Ok(case) = std::env::var("LAWGIVER_DISCOVERY_CHILD") {
        let cwd = std::env::current_dir().unwrap();
        let home = cwd.parent().unwrap().parent().unwrap();
        assert!(matches!(
            enforce_at(home),
            Err(Error::Execution(message)) if message.contains("personal policy directory")
        ));
        let result = lawgiver::enforce_workspace();
        assert_eq!(std::env::current_dir().unwrap(), cwd);
        match case.as_str() {
            "missing" => assert!(
                matches!(result, Err(Error::Execution(message)) if message.contains("no repository laws"))
            ),
            "member" => assert_eq!(result.unwrap()[0].law_id, "test/member"),
            _ => unreachable!(),
        }
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let repo = home.path().join("workspace");
    let member = repo.join("member");
    fs::create_dir_all(&member).unwrap();
    fs::create_dir_all(home.path().join(".lawgiver/laws")).unwrap();
    fs::write(
        home.path().join(".lawgiver/laws/personal.dl"),
        "invalid law",
    )
    .unwrap();
    let run = |case| {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "discovery_stops_before_personal_laws"])
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env("LAWGIVER_DISCOVERY_CHILD", case)
            .current_dir(&member)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    };
    run("missing");
    fs::create_dir_all(repo.join(".lawgiver/laws")).unwrap();
    fs::write(member.join("lib.rs"), "fn member() {}").unwrap();
    fs::write(
        repo.join(".lawgiver/laws/member.dl"),
        r#"@schema 1
@law test/member
@severity warning
@message "Member"
@lang rust
violation(F, L, C, Name) :- def(F, L, C, Name).
"#,
    )
    .unwrap();
    run("member");
}

#[test]
fn repository_checks_report_locations_and_distinguish_invalid_rules() {
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    let laws = root.join(".lawgiver/laws");
    fs::create_dir_all(&laws).unwrap();
    let rule = laws.join("test.dl");
    let source = root.join("lib.rs");
    let policy = r#"@schema 1
@law test/forbidden
@severity error
@message "Rename {symbol}"
@lang rust
violation(F, L, C, Name) :- def(F, L, C, Name), Name == "forbidden".
"#;
    fs::write(&rule, policy).unwrap();
    fs::write(&source, "fn allowed() {}").unwrap();
    assert!(enforce_at(root).unwrap().is_empty());
    fs::write(&source, "\nfn forbidden() {}").unwrap();
    let error = enforce_at(root).unwrap_err();
    let diagnostic = format!("{error:?}");
    let Error::Violations(findings) = error else {
        panic!("{diagnostic}");
    };
    assert_eq!(findings[0].law_id, "test/forbidden");
    assert_eq!(findings[0].severity, Severity::Error);
    assert!(diagnostic.contains("lib.rs:2:"));
    assert!(diagnostic.contains("Rename forbidden"));

    fs::write(&rule, policy.replace("severity error", "severity warning")).unwrap();
    assert_eq!(enforce_at(root).unwrap()[0].severity, Severity::Warning);
    fs::write(rule, "@schema 1\n@law bad/syntax\nviolation(").unwrap();
    assert!(matches!(enforce_at(root), Err(Error::Execution(_))));
}
