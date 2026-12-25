use super::*;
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
        .extract(&ExtractInput {
            rel_path: "src/lib.rs",
            abs_path: Path::new("src/lib.rs"),
            source: src,
            content_hash: "h",
        })
        .expect("extract");

    let has_rel = |rel: &str| facts.iter().any(|f| f.relation == rel);
    assert!(has_rel(REL_SUPPRESSION));
    assert!(has_rel(REL_IGNORED_TEST));
    assert!(has_rel(REL_RUST_UNSAFE));
    assert!(has_rel(REL_RUST_UNIT_RETURN));
    assert!(has_rel(REL_RUST_MACRO_CALL));
    assert!(facts.iter().any(|f| {
        f.relation == REL_RUST_CONST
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
        f.relation == REL_RUST_DEF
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
        f.relation == REL_RUST_DEF
            && matches!(
                (f.args.get(3), f.args.get(6)),
                (Some(RawValue::Str(name)), Some(RawValue::Bool(true))) if name == "skipped_test"
            )
    }));
    assert!(facts.iter().any(|f| {
        f.relation == REL_RUST_CALL_ARG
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
        .extract(&ExtractInput {
            rel_path: "src/engine.rs",
            abs_path: Path::new("src/engine.rs"),
            source: src,
            content_hash: "h2",
        })
        .expect("extract");

    assert!(facts.iter().any(|f| {
        f.relation == REL_RUST_MOD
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
        f.relation == REL_RUST_MOD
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
        f.relation == REL_RUST_DEF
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
        f.relation == REL_RUST_DEF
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
        f.relation == REL_RUST_METHOD_CHAIN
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
        f.relation == REL_RUST_CALL_ARG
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
        .extract(&ExtractInput {
            rel_path: "src/platform.rs",
            abs_path: Path::new("src/platform.rs"),
            source: src,
            content_hash: "h3",
        })
        .expect("extract");

    let has_path_ref = |path: &str, ctx: &str, borrowed: bool, cfg: &str| {
        facts.iter().any(|f| {
            f.relation == REL_RUST_PATH_REF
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
        .extract(&ExtractInput {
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
        .extract(&ExtractInput {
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
        .extract(&ExtractInput {
            rel_path: "src/probe.rs",
            abs_path: Path::new("src/probe.rs"),
            source: src,
            content_hash: "h5",
        })
        .expect("extract");

    let refs: Vec<(String, String)> = facts
        .iter()
        .filter(|f| f.relation == REL_RUST_PATH_REF)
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
        .extract(&ExtractInput {
            rel_path: "src/proc.rs",
            abs_path: Path::new("src/proc.rs"),
            source: src,
            content_hash: "h6",
        })
        .expect("extract");

    let type_refs: Vec<String> = facts
        .iter()
        .filter(|f| f.relation == REL_RUST_PATH_REF)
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
        .extract(&ExtractInput {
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
        .extract(&ExtractInput {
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
                REL_RUST_DEF,
                REL_RUST_MOD,
                REL_RUST_CONST,
                REL_RUST_UNSAFE,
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

#[test]
fn needed_relations_match_the_full_extraction() {
    let source = format!("{SPAN_SHAPES}\n{}", include_str!("../rust.rs").replace("mod tests;", ""));
    let input = ExtractInput {
        rel_path: "src/lib.rs",
        abs_path: Path::new("src/lib.rs"),
        source: &source,
        content_hash: "h",
    };
    let extractor = RustExtractor::new();
    let full = extractor.extract(&input).expect("full extract");
    let only = |facts: &[RawFact], relation: &str| -> Vec<RawFact> {
        facts.iter().filter(|f| f.relation == relation).cloned().collect()
    };

    let mut covered = 0;
    for relation in extractor.emits() {
        let needed = extractor
            .extract_needed(&input, &|rel| rel == relation.as_str())
            .expect("needed extract");
        let expected = only(&full, relation);
        covered += usize::from(!expected.is_empty());
        assert_eq!(only(&needed, relation), expected, "{relation}");
    }
    assert!(covered >= 20, "covered {covered}");

    let defs = extractor
        .extract_needed(&input, &|rel| rel == REL_RUST_DEF)
        .expect("needed extract");
    assert!(defs.len() * 4 < full.len(), "{} of {}", defs.len(), full.len());
}
