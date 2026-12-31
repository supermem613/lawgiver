use super::*;
use crate::tests::{assert_needed_facts_match_full_extraction, ExtractAll};
use lawgiver_core::facts::RawFact;
use std::path::Path;

#[test]
fn extracts_suppressions_unsafe_calls_and_macros() {
    let ext = RustExtractor::new();
    let src = r#"
use std::process::Command;

const SAMPLE_WORDS: &[&str] = &["alpha", "beta"];

#[allow(dead_code)]
fn run() -> () {
    println!("hi");
    let _ = Command::new("echo");
    unsafe { }
}

#[test]
#[ignore]
fn skipped_test() {
    std::thread::sleep(std::time::Duration::from_millis(5));
}
"#;
    let facts = ext
        .extract_all(&ExtractInput {
            rel_path: "src/lib.rs",
            abs_path: Path::new("src/lib.rs"),
            source: src,
            content_hash: "h",
        })
        .expect("extract");

    let has_rel = |rel: &str| facts.iter().any(|f| f.relation == rel);
    assert!(has_rel(REL_SUPPRESSION));
    assert!(has_rel(REL_IGNORED_TEST));
    assert!(has_rel(REL_UNSAFE_SITE));
    assert!(has_rel(REL_UNIT_RETURN));
    assert!(has_rel(REL_MACRO_CALL));
    assert!(facts.iter().any(|f| {
        f.relation == REL_CONST_DEF
            && matches!(
                (f.args.get(3), f.args.get(4), f.args.get(5)),
                (
                    Some(RawValue::Str(name)),
                    Some(RawValue::Str(ty)),
                    Some(RawValue::Bool(false)),
                ) if name == "SAMPLE_WORDS" && ty == "&[&str]"
            )
    }));
    assert!(facts.iter().any(|f| {
        f.relation == REL_CALL
            && matches!(f.args.get(3), Some(RawValue::Str(s)) if s == "std::process::Command::new")
    }));
    assert!(facts.iter().any(|f| {
        f.relation == REL_SYMBOL_DECL
            && matches!(
                (f.args.get(3), f.args.get(4), f.args.get(5), f.args.get(6)),
                (
                    Some(RawValue::Str(name)),
                    Some(RawValue::Str(kind)),
                    Some(RawValue::Str(vis)),
                    Some(RawValue::Bool(false)),
                ) if name == "run" && kind == "fn" && vis == "private"
            )
    }));
    assert!(facts.iter().any(|f| {
        f.relation == REL_SYMBOL_DECL
            && matches!(
                (f.args.get(3), f.args.get(6)),
                (Some(RawValue::Str(name)), Some(RawValue::Bool(true))) if name == "skipped_test"
            )
    }));
    assert!(facts.iter().any(|f| {
        f.relation == REL_CALL_ARG
            && matches!(
                (
                    f.args.get(3),
                    f.args.get(4),
                    f.args.get(5),
                    f.args.get(6),
                    f.args.get(7)
                ),
                (
                    Some(RawValue::Str(callee)),
                    Some(RawValue::Int(0)),
                    Some(RawValue::Str(kind)),
                    Some(RawValue::Str(text)),
                    Some(RawValue::Bool(false)),
                ) if callee == "std::process::Command::new" && kind == "string" && text == "echo"
            )
    }));
    assert!(facts.iter().any(|f| {
        f.relation == REL_STRING_LIT && matches!(f.args.get(3), Some(RawValue::Str(s)) if s == "hi")
    }));
}

#[test]
fn method_chain_links_only_adjacent_method_sites() {
    let ext = RustExtractor::new();
    let input = ExtractInput {
        rel_path: "src/lib.rs",
        abs_path: Path::new("src/lib.rs"),
        source: "async fn run() {
a.write(true).open(x); b.read(true).open(y);
(&q.step(inner.one().two())?.await)
    .next().finish();
factory(a.write(true)).open(x);
a.write(true).field.open(x);
}",
        content_hash: "h",
    };
    let facts = ext.extract_all(&input).unwrap();
    let links: Vec<_> = facts
        .iter()
        .filter(|f| f.relation == "method_chain_link")
        .collect();
    let expected = [
        (2, 15, 2, 3),
        (2, 37, 2, 26),
        (4, 13, 4, 6),
        (4, 6, 3, 5),
        (3, 22, 3, 16),
    ]
    .map(|(line, col, receiver_line, receiver_col)| {
        RawFact::new(
            "method_chain_link",
            vec![
                RawValue::str(input.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::int(receiver_line),
                RawValue::int(receiver_col),
            ],
        )
    });
    assert_eq!(links, expected.iter().collect::<Vec<_>>());
    assert_needed_facts_match_full_extraction(&ext, &input, &facts);
}

#[test]
fn direct_rust_attributes_are_recorded_once_across_syntax_nodes() {
    let ext = RustExtractor::new();
    let input = ExtractInput {
        rel_path: "src/lib.rs",
        abs_path: Path::new("src/lib.rs"),
        source: r##"#![allow(dead_code)]
#[derive(Debug)]
struct Record { #[expect(dead_code)] field: i32 }
enum Choice { #[allow(dead_code)] Unused }
#[test]
#[ignore]
fn skipped() {
    #[allow(unused_mut)] let mut x = 0;
    #[expect(unused_variables)] let y = "#[allow(fake)]";
    // #[expect(fake)]
    #[cfg_attr(test, allow(unused))] let z = 1;
    #[allow(unused)] match x { #[expect(unused)] _ => () }
}
#[expect(unused)]
fn read<#[allow(unused)] T>(#[allow(unused)] arg: T) {}
trait Trait<const N: usize> {}
fn bounded<T>() where T: Trait<{
    #[allow(unused_variables)] let unused = 0;
    1
}> {}
"##,
        content_hash: "h",
    };
    let facts = ext.extract_all(&input).unwrap();
    let rows = |relation: &str| {
        facts
            .iter()
            .filter(|fact| fact.relation == relation)
            .map(|fact| fact.args.as_slice())
            .collect::<Vec<_>>()
    };
    let attrs = rows(REL_ATTR);
    let sites: Vec<_> = attrs
        .iter()
        .map(|args| match args {
            [RawValue::Str(file), RawValue::Int(line), RawValue::Int(col), RawValue::Str(name), RawValue::Str(args)] => {
                assert_eq!(file, input.rel_path);
                (*line, *col, name.as_str(), args.as_str())
            }
            _ => panic!("invalid attr: {args:?}"),
        })
        .collect();
    assert_eq!(
        sites,
        [
            (1, 1, "allow", "dead_code"),
            (2, 1, "derive", "Debug"),
            (3, 17, "expect", "dead_code"),
            (4, 15, "allow", "dead_code"),
            (5, 1, "test", ""),
            (6, 1, "ignore", ""),
            (8, 5, "allow", "unused_mut"),
            (9, 5, "expect", "unused_variables"),
            (11, 5, "cfg_attr", "test , allow (unused)"),
            (12, 5, "allow", "unused"),
            (12, 32, "expect", "unused"),
            (14, 1, "expect", "unused"),
            (15, 9, "allow", "unused"),
            (15, 29, "allow", "unused"),
            (18, 5, "allow", "unused_variables"),
        ]
    );
    let suppressions: Vec<_> = sites
        .iter()
        .filter(|(_, _, name, _)| matches!(*name, "allow" | "expect"))
        .map(|(line, col, name, args)| {
            [
                RawValue::str(input.rel_path),
                RawValue::int(*line),
                RawValue::int(*col),
                RawValue::str(format!("#[{name}({args})]")),
            ]
        })
        .collect();
    assert_eq!(rows(REL_SUPPRESSION), suppressions);
    assert_eq!(
        rows(REL_IGNORED_TEST),
        [[
            RawValue::str(input.rel_path),
            RawValue::int(6),
            RawValue::int(1),
            RawValue::str("skipped"),
        ]]
    );
    assert_needed_facts_match_full_extraction(&ext, &input, &facts);
}

#[test]
fn conditional_attr_links_payload_paths_to_the_outer_attribute() {
    let ext = RustExtractor::new();
    let input = ExtractInput {
        rel_path: "src/lib.rs",
        abs_path: Path::new("src/lib.rs"),
        source: r#"#![cfg_attr(feature = "mockall::automock", doc = "test_retry::retry")]
  #[cfg_attr(all(test, feature = "a"),
    test_retry::retry(2), cfg_attr(test,
      mockall::automock, expect(dead_code),),
    derive(Clone, Debug))]
fn run() {}
#[allow(unused)]
fn direct() {}
"#,
        content_hash: "h",
    };
    let facts = ext.extract_all(&input).unwrap();
    let paths: Vec<_> = facts
        .iter()
        .filter(|f| f.relation == "conditional_attr")
        .collect();
    let expected = [
        (1, 44, 1, 1, "doc"),
        (3, 5, 2, 3, "test_retry::retry"),
        (4, 7, 2, 3, "mockall::automock"),
        (4, 26, 2, 3, "expect"),
        (5, 5, 2, 3, "derive"),
    ]
    .map(|(line, col, attr_line, attr_col, name)| {
        RawFact::new(
            "conditional_attr",
            vec![
                RawValue::str(input.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::int(attr_line),
                RawValue::int(attr_col),
                RawValue::str(name),
            ],
        )
    });
    assert_eq!(paths, expected.iter().collect::<Vec<_>>());
    assert_needed_facts_match_full_extraction(&ext, &input, &facts);
}

#[test]
fn attr_owner_links_only_the_attached_item() {
    let ext = RustExtractor::new();
    let input = ExtractInput {
        rel_path: "src/lib.rs",
        abs_path: Path::new("src/lib.rs"),
        source: r#"#![allow(dead_code)]
#[cfg(test)]
  #[path = "../tests.rs"]
mod tests; #[path = "../prod.rs"] mod prod;
mod nested {
  #![allow(unused)]
  #[inline]
  pub fn run() {}
}
"#,
        content_hash: "h",
    };
    let facts = ext.extract_all(&input).unwrap();
    let owners: Vec<_> = facts
        .iter()
        .filter(|f| f.relation == "attr_owner")
        .collect();
    let expected = [
        (2, 1, 2, 1),
        (3, 3, 2, 1),
        (4, 12, 4, 12),
        (6, 3, 5, 1),
        (7, 3, 8, 7),
    ]
    .map(|(line, col, owner_line, owner_col)| {
        RawFact::new(
            "attr_owner",
            vec![
                RawValue::str(input.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::int(owner_line),
                RawValue::int(owner_col),
            ],
        )
    });
    assert_eq!(owners, expected.iter().collect::<Vec<_>>());
    assert_needed_facts_match_full_extraction(&ext, &input, &facts);
}

#[test]
fn module_stem_tracks_only_enclosing_inline_modules() {
    let ext = RustExtractor::new();
    let input = ExtractInput {
        rel_path: "src/lib.rs",
        abs_path: Path::new("src/lib.rs"),
        source: r#"mod outer {
    #[path = "alternate"] mod renamed {
        #[path = "../real.rs"] mod r#type;
    }
    mod other;
}
mod sibling;"#,
        content_hash: "h",
    };
    let facts = ext.extract_all(&input).unwrap();
    let stems: Vec<_> = facts
        .iter()
        .filter(|f| f.relation == "module_stem")
        .collect();
    let expected = [
        (3, 9, "outer/alternate/type"),
        (5, 5, "outer/other"),
        (7, 1, "sibling"),
    ]
    .map(|(line, col, stem)| {
        RawFact::new(
            "module_stem",
            vec![
                RawValue::str(input.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(stem),
            ],
        )
    });
    assert_eq!(stems, expected.iter().collect::<Vec<_>>());
    assert_needed_facts_match_full_extraction(&ext, &input, &facts);
}

#[test]
fn extracts_rust_mod_method_chains_and_visibility() {
    let ext = RustExtractor::new();
    let src = r#"
use std::process::Command;

mod external_owner;

pub(crate) struct Engine;

impl Engine {
    pub fn run_git(&self) {
        let _ = Command::new("git").arg("commit").arg("--no-verify").output();
        let _ = format!("forbidden {}", "git push");
    }
}

#[cfg(test)]
mod tests {
    pub fn helper_in_test() {}
}
"#;
    let facts = ext
        .extract_all(&ExtractInput {
            rel_path: "src/engine.rs",
            abs_path: Path::new("src/engine.rs"),
            source: src,
            content_hash: "h2",
        })
        .expect("extract");

    assert!(facts.iter().any(|f| {
        f.relation == REL_MODULE_DECL
            && matches!(
                (f.args.get(3), f.args.get(4), f.args.get(5)),
                (
                    Some(RawValue::Str(name)),
                    Some(RawValue::Bool(false)),
                    Some(RawValue::Bool(false)),
                ) if name == "external_owner"
            )
    }));
    assert!(facts.iter().any(|f| {
        f.relation == REL_MODULE_DECL
            && matches!(
                (f.args.get(3), f.args.get(4), f.args.get(5)),
                (
                    Some(RawValue::Str(name)),
                    Some(RawValue::Bool(true)),
                    Some(RawValue::Bool(true)),
                ) if name == "tests"
            )
    }));
    assert!(facts.iter().any(|f| {
        f.relation == REL_SYMBOL_DECL
            && matches!(
                (f.args.get(3), f.args.get(4), f.args.get(5), f.args.get(6)),
                (
                    Some(RawValue::Str(name)),
                    Some(RawValue::Str(kind)),
                    Some(RawValue::Str(vis)),
                    Some(RawValue::Bool(false)),
                ) if name == "Engine" && kind == "struct" && vis == "pub(crate)"
            )
    }));
    assert!(facts.iter().any(|f| {
        f.relation == REL_SYMBOL_DECL
            && matches!(
                (f.args.get(3), f.args.get(4), f.args.get(6)),
                (
                    Some(RawValue::Str(name)),
                    Some(RawValue::Str(kind)),
                    Some(RawValue::Bool(true)),
                ) if name == "helper_in_test" && kind == "fn"
            )
    }));
    assert!(facts.iter().any(|f| {
        f.relation == REL_METHOD_CHAIN
            && matches!(
                (f.args.get(3), f.args.get(4), f.args.get(5), f.args.get(6)),
                (
                    Some(RawValue::Str(root)),
                    Some(RawValue::Str(method)),
                    Some(RawValue::Str(chain)),
                    Some(RawValue::Bool(false)),
                ) if root == "std::process::Command::new"
                    && method == "output"
                    && chain == "std::process::Command::new.arg.arg.output"
            )
    }));
    assert!(facts.iter().any(|f| {
        f.relation == REL_CALL_ARG
            && matches!(
                (f.args.get(3), f.args.get(4), f.args.get(5), f.args.get(6)),
                (
                    Some(RawValue::Str(callee)),
                    Some(RawValue::Int(0)),
                    Some(RawValue::Str(kind)),
                    Some(RawValue::Str(arg)),
                ) if callee == "arg" && kind == "string" && arg == "--no-verify"
            )
    }));
    assert!(facts.iter().any(|f| {
        f.relation == REL_STRING_LIT
            && matches!(f.args.get(3), Some(RawValue::Str(s)) if s == "git push")
    }));
}

fn contexts<'a>(facts: &'a [RawFact], relation: &str) -> Vec<(&'a str, bool)> {
    facts
        .iter()
        .filter(|f| f.relation == relation)
        .map(|f| match (&f.args[3], f.args.last()) {
            (RawValue::Str(name), Some(RawValue::Bool(flag))) => (name.as_str(), *flag),
            _ => panic!("missing test flag: {f:?}"),
        })
        .collect()
}

#[test]
fn cfg_test_context_is_scoped_to_the_guarded_syntax() {
    let input = ExtractInput {
        rel_path: "src/lib.rs",
        abs_path: Path::new("src/lib.rs"),
        source: r#"
#![cfg(not(test_driver))]
#[cfg(test)] use crate::fixture;
#[cfg(not(test))] use crate::runtime;
#[cfg(test)] mod support {}
#[cfg(all(test, windows,))] trait Helper { fn run() { in_trait!(); } }
#[cfg(any(test, feature = "contest"))] struct Shared;
#[cfg(test)] const VALUE: usize = from_const!();
#[cfg(test)] declare!();
fn work() {
    #[cfg(test)] statement!();
    #[cfg(not(test))] production!();
    #[cfg(test)] let _ = local!();
    #[cfg(test)] if true { branch!(); }
    match 1 { #[cfg(test)] 1 => arm!(), _ => other!() }
    #[cfg(test)] for _ in 0..1 { helper(1).check(2); }
    after!();
}
"#,
        content_hash: "cfg",
    };
    let ext = RustExtractor::new();
    let facts = ext.extract_all(&input).expect("extract");
    assert_eq!(
        contexts(&facts, REL_MACRO_CALL),
        [
            ("in_trait", true),
            ("from_const", true),
            ("declare", true),
            ("statement", true),
            ("production", false),
            ("local", true),
            ("branch", true),
            ("arm", true),
            ("other", false),
            ("after", false),
        ]
    );
    assert_eq!(
        contexts(&facts, REL_SYMBOL_DECL),
        [
            ("Helper", true),
            ("Shared", false),
            ("VALUE", true),
            ("work", false)
        ]
    );
    assert_eq!(contexts(&facts, REL_CALL), [("helper", true)]);
    assert_eq!(contexts(&facts, REL_METHOD_CALL), [("check", true)]);
    assert_eq!(
        facts
            .iter()
            .filter(|f| f.relation == REL_IMPORT_TYPE)
            .map(|f| &f.args[1])
            .collect::<Vec<_>>(),
        [&RawValue::str("crate::fixture")]
    );
    assert_needed_facts_match_full_extraction(&ext, &input, &facts);
}

#[test]
fn cfg_test_import_cannot_hide_a_production_import_of_the_same_target() {
    let input = ExtractInput {
        rel_path: "src/lib.rs",
        abs_path: Path::new("src/lib.rs"),
        source: r#"
#[cfg(test)] use crate::a::run;
#[cfg(not(test))] use crate::a::run;
use crate::b::work;
#[cfg(test)] use crate::b::work as test_work;
#[cfg(test)] use crate::c::fixture;
"#,
        content_hash: "cfg",
    };
    let ext = RustExtractor::new();
    let facts = ext.extract_all(&input).expect("extract");
    let specs = |relation: &str| {
        facts
            .iter()
            .filter(|f| f.relation == relation)
            .map(|f| match &f.args[1] {
                RawValue::Str(spec) => spec.as_str(),
                _ => panic!("expected import: {f:?}"),
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(specs(REL_IMPORT_TYPE), ["crate::c::fixture"].into());
    assert_eq!(
        specs(REL_IMPORT),
        ["crate::a::run", "crate::b::work", "crate::c::fixture"].into()
    );
    assert_needed_facts_match_full_extraction(&ext, &input, &facts);
}

#[test]
fn cfg_scopes_macros_in_declarations_and_parameter_types() {
    let facts = RustExtractor::new()
        .extract_all(&ExtractInput {
            rel_path: "src/lib.rs",
            abs_path: Path::new("src/lib.rs"),
            source: r#"
#[cfg(test)] extern "C" { static FIXTURE: [u8; outer!()]; }
extern "C" {
    #[cfg(test)] static SAMPLE: [u8; inner!()];
    static API: [u8; shared!()];
}
#[cfg(test)] union Payload { bytes: [u8; size!()] }
trait Buffer { #[cfg(test)] const LEN: usize = default_len!(); }
impl Buffer for Data { #[cfg(test)] type Bytes = [u8; length!()]; }
fn read(#[cfg(test)] value: [u8; param!()], other: [u8; always!()]) {}
"#,
            content_hash: "cfg",
        })
        .expect("extract");
    assert_eq!(
        contexts(&facts, REL_MACRO_CALL),
        [
            ("outer", true),
            ("inner", true),
            ("shared", false),
            ("size", true),
            ("default_len", true),
            ("length", true),
            ("param", true),
            ("always", false),
        ]
    );
}

#[test]
fn cfg_on_an_argument_does_not_exempt_the_call_or_other_arguments() {
    let facts = RustExtractor::new()
        .extract_all(&ExtractInput {
            rel_path: "src/lib.rs",
            abs_path: Path::new("src/lib.rs"),
            source: r#"fn work() { send(#[cfg(test)] "fixture", "live"); }"#,
            content_hash: "cfg",
        })
        .expect("extract");
    let actual: Vec<_> = facts
        .iter()
        .filter_map(|f| match f.relation.as_str() {
            REL_CALL_ARG => Some((&f.args[6], &f.args[7])),
            REL_CALL => Some((&f.args[3], &f.args[4])),
            _ => None,
        })
        .collect();
    assert_eq!(
        actual,
        [
            (&RawValue::str("send"), &RawValue::bool(false)),
            (&RawValue::str("fixture"), &RawValue::bool(true)),
            (&RawValue::str("live"), &RawValue::bool(false)),
        ]
    );
}

#[test]
fn cfg_requires_a_possible_test_build_and_no_production_build() {
    let facts = RustExtractor::new()
        .extract_all(&ExtractInput {
            rel_path: "src/lib.rs",
            abs_path: Path::new("src/lib.rs"),
            source: r#"
#[cfg(test)] #[cfg(not(test))] fn impossible() {}
#[cfg(test)] #[cfg(unix)] fn unix_test() {}
#[cfg(any(test, all()))] fn always() {}
#[cfg(any(test, any()))] fn test_only() {}
#[cfg(not(not(test,),))] fn double_negative() {}
#[cfg(test = "value")] fn option() {}
#[cfg(not(test, unix))] fn malformed() {}
#[cfg(test)] mod helpers { fn inside() {} }
mod tests { fn named() {} }
#[tokio::test] async fn explicit() {}
"#,
            content_hash: "cfg",
        })
        .expect("extract");
    assert_eq!(
        contexts(&facts, REL_SYMBOL_DECL),
        [
            ("impossible", false),
            ("unix_test", true),
            ("always", false),
            ("test_only", true),
            ("double_negative", true),
            ("option", false),
            ("malformed", false),
            ("inside", true),
            ("named", true),
            ("explicit", true),
        ]
    );
}

#[test]
fn extracts_rust_path_refs_with_borrow_and_cfg_guards() {
    let ext = RustExtractor::new();
    let src = r#"
use serde_json::Value;
#[cfg(windows)]
use windows_sys::Win32::Foundation::HANDLE;

fn takes_owned(payload: Value) -> Option<HANDLE> {
    let _ = std::process::Command::new("echo");
    None
}

fn takes_borrowed(payload: &Value) {}

#[cfg(all(windows, not(test)))]
fn win_only() {
    let _ = windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
}

#[cfg(not(windows))]
fn non_windows_misuse() {
    let _ = windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
}

#[cfg(any(windows, unix))]
fn any_os_misuse() {
    let _ = windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
}
"#;
    let facts = ext
        .extract_all(&ExtractInput {
            rel_path: "src/platform.rs",
            abs_path: Path::new("src/platform.rs"),
            source: src,
            content_hash: "h3",
        })
        .expect("extract");

    let has_path_ref = |path: &str, ctx: &str, borrowed: bool, cfg: &str| {
        facts.iter().any(|f| {
            f.relation == REL_PATH_REF
                && matches!(
                    (f.args.get(3), f.args.get(4), f.args.get(5), f.args.get(6)),
                    (
                        Some(RawValue::Str(p)),
                        Some(RawValue::Str(c)),
                        Some(RawValue::Bool(b)),
                        Some(RawValue::Str(g)),
                    ) if p == path && c == ctx && *b == borrowed && g == cfg
                )
        })
    };

    assert!(has_path_ref(
        "windows_sys::Win32::Foundation::HANDLE",
        "use",
        false,
        "windows"
    ));
    assert!(has_path_ref("serde_json::Value", "fn_param", false, ""));
    assert!(has_path_ref("serde_json::Value", "fn_param", true, ""));
    assert!(has_path_ref(
        "windows_sys::Win32::Foundation::HANDLE",
        "type",
        false,
        ""
    ));
    assert!(has_path_ref(
        "std::process::Command::new",
        "expr_path",
        false,
        ""
    ));
    assert!(has_path_ref(
        "windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE",
        "expr_path",
        false,
        "windows,not(test)"
    ));
    assert!(has_path_ref(
        "windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE",
        "expr_path",
        false,
        "not(windows)"
    ));
    assert!(has_path_ref(
        "windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE",
        "expr_path",
        false,
        "any(windows|unix)"
    ));
}

#[test]
fn lexical_comment_scanner_skips_strings_and_handles_nested_blocks() {
    let ext = RustExtractor::new();
    let src = r##"
// leading line comment
fn demo<'a>(x: &'a str) -> &'a str {
    let url = "https://example.com // not a comment";
    let raw = r#"
// also not a comment inside raw string
/* nor this block comment */
"#;
    let quote_char = '\'';
    let _ = (url, raw, quote_char);
    let y = 1; // trailing line comment
    /* outer /* nested */ block comment */
    let _ = y;
    x
}
"##;
    let facts = ext
        .extract_all(&ExtractInput {
            rel_path: "src/comments.rs",
            abs_path: Path::new("src/comments.rs"),
            source: src,
            content_hash: "h4",
        })
        .expect("extract");

    let comments: Vec<String> = facts
        .iter()
        .filter(|f| f.relation == REL_COMMENT)
        .filter_map(|f| match f.args.get(3) {
            Some(RawValue::Str(s)) => Some(s.clone()),
            _ => None,
        })
        .collect();

    assert_eq!(
        comments,
        vec![
            "// leading line comment",
            "// trailing line comment",
            "/* outer /* nested */ block comment */",
        ]
    );
}

#[test]
fn lexical_comment_scanner_merges_contiguous_standalone_line_comments() {
    let ext = RustExtractor::new();
    let src = "\
// WHY: Preserve external order.
// Continuation line stays in the same block.

// Separate block after blank line.
/// Doc comment stays distinct.
//// Four-slash ordinary comment.
fn demo() {
    let a = 1; // inline trailing comment
    // standalone comment on next line
    let _ = a;
}
";
    let facts = ext
        .extract_all(&ExtractInput {
            rel_path: "src/blocks.rs",
            abs_path: Path::new("src/blocks.rs"),
            source: src,
            content_hash: "h5",
        })
        .expect("extract");

    let comments: Vec<(i64, String)> = facts
        .iter()
        .filter(|f| f.relation == REL_COMMENT)
        .filter_map(|f| match (f.args.get(1), f.args.get(3)) {
            (Some(RawValue::Int(line)), Some(RawValue::Str(s))) => Some((*line, s.clone())),
            _ => None,
        })
        .collect();

    assert_eq!(
        comments,
        vec![
            (
                1,
                "// WHY: Preserve external order.\n// Continuation line stays in the same block."
                    .to_owned()
            ),
            (4, "// Separate block after blank line.".to_owned()),
            (5, "/// Doc comment stays distinct.".to_owned()),
            (6, "//// Four-slash ordinary comment.".to_owned()),
            (8, "// inline trailing comment".to_owned()),
            (9, "// standalone comment on next line".to_owned()),
        ]
    );
}

#[test]
fn cfg_requirements_follow_path_sites_even_without_path_ref_demand() {
    let ext = RustExtractor::new();
    let input = ExtractInput {
        rel_path: "src/lib.rs",
        abs_path: Path::new("src/lib.rs"),
        source: r##"#[cfg(not(any(a, not(b))))]
mod outer {
    #[cfg(any(all(feature = r#"x,y"#, c), all(d, feature = "x,y")))]
    use api::Item;
    fn run(arg: api::Ty) { api::call(); }
}
#[cfg(any(b, d))]
fn other() { api::other(); }"##,
        content_hash: "cfg",
    };
    let facts = ext.extract_all(&input).expect("extract");
    let rows: Vec<_> = facts
        .iter()
        .filter(|fact| fact.relation == "cfg_requirement")
        .map(|fact| match fact.args.as_slice() {
            [_, RawValue::Int(line), RawValue::Int(col), RawValue::Str(option), RawValue::Bool(enabled)] => {
                (*line, *col, option.as_str(), *enabled)
            }
            _ => panic!("unexpected cfg requirement: {fact:?}"),
        })
        .collect();
    assert_eq!(
        rows,
        [
            (4, 14, "a", false),
            (4, 14, "b", true),
            (4, 14, "feature=x,y", true),
            (5, 17, "a", false),
            (5, 17, "b", true),
            (5, 28, "a", false),
            (5, 28, "b", true),
        ]
    );
    assert_needed_facts_match_full_extraction(&ext, &input, &facts);
}

#[test]
fn cfg_guard_propagates_through_match_and_if_expressions() {
    let ext = RustExtractor::new();
    let src = r#"
fn probe(x: u32) -> u32 {
    #[cfg(windows)]
    match win_api::query(x) {
        win_api::Status::Ok => return 1,
        win_api::Status::None => return 0,
    }
    #[cfg(unix)]
    if unix_api::ready(x) {
        return 2;
    }
    0
}
"#;
    let facts = ext
        .extract_all(&ExtractInput {
            rel_path: "src/probe.rs",
            abs_path: Path::new("src/probe.rs"),
            source: src,
            content_hash: "h5",
        })
        .expect("extract");

    let refs: Vec<(String, String)> = facts
        .iter()
        .filter(|f| f.relation == REL_PATH_REF)
        .filter_map(|f| match (f.args.get(3), f.args.get(6)) {
            (Some(RawValue::Str(path)), Some(RawValue::Str(cfg))) => {
                Some((path.clone(), cfg.clone()))
            }
            _ => None,
        })
        .collect();

    assert!(refs.contains(&("win_api::query".to_owned(), "windows".to_owned())));
    assert!(refs.contains(&("unix_api::ready".to_owned(), "unix".to_owned())));
}

#[test]
fn local_block_use_alias_does_not_leak_to_sibling_functions() {
    let ext = RustExtractor::new();
    let src = r#"
use std::process::Command;

#[cfg(windows)]
fn win_only() {
    use windows_spawn::Command;
    let _ = Command::new("x");
}

fn cross_platform() -> Option<Command> {
    None
}
"#;
    let facts = ext
        .extract_all(&ExtractInput {
            rel_path: "src/proc.rs",
            abs_path: Path::new("src/proc.rs"),
            source: src,
            content_hash: "h6",
        })
        .expect("extract");

    let type_refs: Vec<String> = facts
        .iter()
        .filter(|f| f.relation == REL_PATH_REF)
        .filter_map(|f| match (f.args.get(3), f.args.get(4)) {
            (Some(RawValue::Str(path)), Some(RawValue::Str(ctx))) if ctx == "type" => {
                Some(path.clone())
            }
            _ => None,
        })
        .collect();

    assert!(type_refs.contains(&"std::process::Command".to_owned()));
    assert!(!type_refs.contains(&"windows_spawn::Command".to_owned()));
}

#[test]
fn name_value_attribute_emits_string_value() {
    let ext = RustExtractor::new();
    let src = r#"
#[cfg(test)]
#[path = "../other_tests.rs"]
mod tests;
"#;
    let facts = ext
        .extract_all(&ExtractInput {
            rel_path: "src/sample.rs",
            abs_path: Path::new("src/sample.rs"),
            source: src,
            content_hash: "h7",
        })
        .expect("extract");

    let path_attrs: Vec<String> = facts
        .iter()
        .filter(|f| f.relation == REL_ATTR)
        .filter_map(|f| match (f.args.get(3), f.args.get(4)) {
            (Some(RawValue::Str(name)), Some(RawValue::Str(val))) if name == "path" => {
                Some(val.clone())
            }
            _ => None,
        })
        .collect();

    assert_eq!(path_attrs, vec!["../other_tests.rs"]);
}

/// Sources that put each optional leading token in front of each node kind.
const SPAN_SHAPES: &str = r#"
#![allow(dead_code)]
/// doc
pub(crate) unsafe mod m { #![allow(unused)] }
#[derive(Clone)] pub struct S;
pub enum E {}
type T = u8;
pub const C: u8 = 0;
static D: u8 = 0;
unsafe impl Send for S {}
impl S { pub const K: u8 = 0; }
pub unsafe trait Tr { fn d(&self) { loop {} } }
pub(super) use ::std::fmt;
async fn f() {
    'a: for _ in 0..1 {}
    #[allow(unused)] while false {}
    'b: loop { break 'b; }
    let _ = unsafe { g().await };
    x = a.b()?.c[0].d as u8 + <S as Tr>::d(&s).e();
    (a).f(); &a.g(); -a.h(); !a.i(); "s".len(); vec![1].len(); ::m::n().o();
    match a { _ => 0 }.p(); { a }.q(); S { a: 1 }.r(); [1].s(); (1, 2).t();
    #[rustfmt::skip] a.u();
}
"#;

struct SpanCheck {
    checked: usize,
}

impl SpanCheck {
    fn same(&mut self, actual: proc_macro2::Span, node: &dyn Fn() -> proc_macro2::Span) {
        let expected = node().start();
        let actual = actual.start();
        assert_eq!(
            (actual.line, actual.column),
            (expected.line, expected.column)
        );
        self.checked += 1;
    }
}

impl<'ast> Visit<'ast> for SpanCheck {
    fn visit_expr(&mut self, node: &'ast syn::Expr) {
        self.same(spans::expr_start(node), &|| node.span());
        visit::visit_expr(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        self.same(spans::path_start(node), &|| node.span());
        visit::visit_path(self, node);
    }
}

#[test]
fn start_spans_match_syn_spans_on_every_expression_and_path() {
    let mut check = SpanCheck { checked: 0 };
    check.visit_file(&syn::parse_file(SPAN_SHAPES).expect("shapes parse"));
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for name in ["lib.rs", "rust.rs", "shell.rs", "git_index.rs"] {
        let text = std::fs::read_to_string(src.join(name)).expect("read source");
        check.visit_file(&syn::parse_file(&text).expect("source parses"));
    }
    assert!(check.checked > 10_000, "checked {}", check.checked);
}

#[derive(Default)]
struct ItemStarts(std::collections::BTreeSet<(i64, i64)>);

impl ItemStarts {
    fn add(&mut self, span: Span) {
        self.0.insert(RustVisitor::line_col(span));
    }
}

impl<'ast> Visit<'ast> for ItemStarts {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        let emits_position = match node {
            syn::Item::Impl(i) => i.unsafety.is_some(),
            syn::Item::Use(u) => matches!(u.vis, syn::Visibility::Public(_)),
            syn::Item::Fn(_) => false,
            _ => true,
        };
        if emits_position {
            self.add(node.span());
        }
        visit::visit_item(self, node);
    }

    fn visit_impl_item_const(&mut self, node: &'ast syn::ImplItemConst) {
        self.add(node.span());
    }

    fn visit_expr(&mut self, node: &'ast syn::Expr) {
        use syn::Expr;
        if matches!(
            node,
            Expr::ForLoop(_) | Expr::While(_) | Expr::Loop(_) | Expr::Unsafe(_)
        ) {
            self.add(node.span());
        }
        visit::visit_expr(self, node);
    }
}

#[test]
fn item_and_loop_facts_start_where_syn_spans_start() {
    let source = format!("{SPAN_SHAPES}\npub use std::fs;\n");
    let mut expected = ItemStarts::default();
    expected.visit_file(&syn::parse_file(&source).expect("shapes parse"));

    let facts = RustExtractor::new()
        .extract_all(&ExtractInput {
            rel_path: "src/lib.rs",
            abs_path: Path::new("src/lib.rs"),
            source: &source,
            content_hash: "h",
        })
        .expect("extract");
    let actual: std::collections::BTreeSet<(i64, i64)> = facts
        .iter()
        .filter(|f| {
            [
                REL_SYMBOL_DECL,
                REL_MODULE_DECL,
                REL_CONST_DEF,
                REL_UNSAFE_SITE,
                REL_LOOP_STMT,
                REL_EXPORT,
            ]
            .contains(&f.relation.as_str())
                && !matches!(f.args.get(4), Some(RawValue::Str(kind)) if kind == "fn" || kind == "method")
        })
        .map(|f| match (&f.args[1], &f.args[2]) {
            (RawValue::Int(line), RawValue::Int(col)) => (*line, *col),
            other => panic!("position expected, got {other:?}"),
        })
        .collect();
    assert_eq!(actual, expected.0);
    assert!(actual.len() >= 14, "covered {}", actual.len());
}
