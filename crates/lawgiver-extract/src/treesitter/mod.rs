#[cfg(any(feature = "c", feature = "cpp"))]
mod c_cpp;
#[cfg(feature = "csharp")]
mod csharp;
#[cfg(feature = "scala")]
mod scala;
#[cfg(any(feature = "c", feature = "cpp", feature = "csharp", feature = "scala"))]
mod source;

#[cfg(feature = "c")]
pub use c_cpp::CExtractor;
#[cfg(feature = "cpp")]
pub use c_cpp::CppExtractor;
#[cfg(feature = "csharp")]
pub use csharp::CSharpExtractor;
#[cfg(feature = "scala")]
pub use scala::ScalaExtractor;

use lawgiver_core::extractor::{FactSink, TestContextSites as Sites};
use lawgiver_core::facts::{
    RawValue, REL_ATTR, REL_AWAIT_IN_LOOP, REL_CALL, REL_CALL_EDGE, REL_CALL_SITE, REL_COMMENT,
    REL_DEF, REL_EXPORT, REL_FILE, REL_FN_META, REL_IGNORED_TEST, REL_IMPORT, REL_IMPORT_SYMBOL,
    REL_LINE_COUNT, REL_LOOP_CALL, REL_LOOP_STMT, REL_METHOD_CALL, REL_STRING_LIT, REL_SUPPRESSION,
    REL_TEST_FN,
};
use lawgiver_core::CoreError;
use tree_sitter::{Language, Node, Parser};

pub(super) fn cross_language_code_emits(with_await: bool) -> Vec<String> {
    let mut emits = vec![
        REL_FILE.into(),
        REL_LINE_COUNT.into(),
        REL_DEF.into(),
        REL_CALL.into(),
        REL_METHOD_CALL.into(),
        REL_CALL_EDGE.into(),
        REL_CALL_SITE.into(),
        REL_IMPORT.into(),
        REL_IMPORT_SYMBOL.into(),
        REL_EXPORT.into(),
        REL_FN_META.into(),
        REL_LOOP_STMT.into(),
        REL_LOOP_CALL.into(),
        REL_ATTR.into(),
        REL_COMMENT.into(),
        REL_STRING_LIT.into(),
        REL_TEST_FN.into(),
        REL_SUPPRESSION.into(),
        REL_IGNORED_TEST.into(),
    ];
    if with_await {
        emits.push(REL_AWAIT_IN_LOOP.into());
    }
    crate::source::with_relations(emits)
}

pub(super) struct WalkCtx<'a, 'n> {
    pub(super) rel_path: &'a str,
    pub(super) source: &'a str,
    pub(super) facts: &'a mut FactSink<'n>,
    pub(super) in_test: bool,
    pub(super) current_fn: Option<String>,
    sites: crate::source::CallSites,
    contexts: crate::source::TestContexts<'a>,
    pub(super) loop_depth: i64,
}

impl<'a, 'n> WalkCtx<'a, 'n> {
    pub(super) fn text(&self, node: Node<'_>) -> &'a str {
        node.utf8_text(self.source.as_bytes()).unwrap_or("")
    }

    pub(super) fn push_def(&mut self, node: Node<'_>, name: &str) {
        let (line, col) = pos(node);
        self.contexts
            .push(self.facts, Sites::DEFINITIONS, (line, col), self.in_test);
        self.facts.push(REL_DEF, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(name),
            ]
        });
    }

    pub(super) fn push_export(&mut self, node: Node<'_>, name: &str, kind: &str) {
        let (line, col) = pos(node);
        self.facts.push(REL_EXPORT, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(name),
                RawValue::str(kind),
            ]
        });
    }

    pub(super) fn push_fn_meta(
        &mut self,
        node: Node<'_>,
        name: &str,
        is_async: bool,
        is_exported: bool,
        param_count: i64,
        body_lines: i64,
    ) {
        let (line, col) = pos(node);
        self.facts.push(REL_FN_META, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(name),
                RawValue::bool(is_async),
                RawValue::bool(is_exported),
                RawValue::int(param_count),
                RawValue::int(body_lines),
            ]
        });
    }

    pub(super) fn push_loop_stmt(&mut self, node: Node<'_>, kind: &str) {
        let (line, col) = pos(node);
        self.facts.push(REL_LOOP_STMT, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::int(self.loop_depth),
                RawValue::str(kind),
            ]
        });
    }

    #[cfg(any(feature = "c", feature = "cpp", feature = "csharp"))]
    pub(super) fn push_await_in_loop(&mut self, node: Node<'_>) {
        if self.loop_depth > 0 {
            let (line, col) = pos(node);
            self.facts.push(REL_AWAIT_IN_LOOP, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::int(self.loop_depth),
                ]
            });
        }
    }

    pub(super) fn push_call(&mut self, node: Node<'_>, callee: &str) {
        let (line, col) = pos(node);
        self.contexts
            .push(self.facts, Sites::CALLS, (line, col), self.in_test);
        self.facts.push_call(callee, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(callee),
                RawValue::bool(self.in_test),
            ]
        });
        self.sites
            .push(self.facts, self.rel_path, (line, col), callee);
        if let Some(caller) = &self.current_fn {
            self.facts.push(REL_CALL_EDGE, || {
                vec![RawValue::str(caller), RawValue::str(callee)]
            });
        }
        if self.loop_depth > 0 {
            self.facts.push(REL_LOOP_CALL, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(callee),
                    RawValue::int(self.loop_depth),
                    RawValue::bool(self.in_test),
                ]
            });
        }
    }

    pub(super) fn push_method_call(&mut self, node: Node<'_>, method: &str, receiver: &str) {
        let (line, col) = pos(node);
        self.contexts.push(
            self.facts,
            Sites::CALLS.union(Sites::METHODS),
            (line, col),
            self.in_test,
        );
        self.facts.push(REL_METHOD_CALL, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(method),
                RawValue::str(receiver),
                RawValue::bool(self.in_test),
            ]
        });
        self.facts.push_call(method, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(method),
                RawValue::bool(self.in_test),
            ]
        });
        self.sites
            .push(self.facts, self.rel_path, (line, col), method);
        if let Some(caller) = &self.current_fn {
            self.facts.push(REL_CALL_EDGE, || {
                vec![RawValue::str(caller), RawValue::str(method)]
            });
        }
        if self.loop_depth > 0 {
            self.facts.push(REL_LOOP_CALL, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(method),
                    RawValue::int(self.loop_depth),
                    RawValue::bool(self.in_test),
                ]
            });
        }
    }

    pub(super) fn push_import(&mut self, spec: &str) {
        let trimmed = spec.trim();
        if !trimmed.is_empty() {
            self.facts.push(REL_IMPORT, || {
                vec![RawValue::str(self.rel_path), RawValue::str(trimmed)]
            });
        }
    }

    pub(super) fn push_import_symbol(&mut self, spec: &str, symbol: &str) {
        let trimmed_spec = spec.trim();
        let trimmed_sym = symbol.trim();
        if !trimmed_spec.is_empty() && !trimmed_sym.is_empty() {
            self.facts.push(REL_IMPORT_SYMBOL, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::str(trimmed_spec),
                    RawValue::str(trimmed_sym),
                ]
            });
        }
    }

    pub(super) fn push_attr(&mut self, node: Node<'_>, name: &str, args: &str) {
        let (line, col) = pos(node);
        self.facts.push(REL_ATTR, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(name.trim()),
                RawValue::str(args.trim()),
            ]
        });
    }

    pub(super) fn push_comment(&mut self, node: Node<'_>, raw: &str) {
        let (line, col) = pos(node);
        self.facts.push(REL_COMMENT, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(raw.trim()),
            ]
        });
    }

    pub(super) fn push_string_lit(&mut self, node: Node<'_>, value: &str) {
        let (line, col) = pos(node);
        self.contexts
            .push(self.facts, Sites::STRINGS, (line, col), self.in_test);
        self.facts.push(REL_STRING_LIT, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(value),
            ]
        });
    }

    pub(super) fn push_test_fn(&mut self, node: Node<'_>, name: &str) {
        let (line, col) = pos(node);
        self.facts.push(REL_TEST_FN, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(name),
            ]
        });
    }

    pub(super) fn push_suppression(&mut self, node: Node<'_>, text: &str) {
        let (line, col) = pos(node);
        self.facts.push(REL_SUPPRESSION, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(text.trim()),
            ]
        });
    }

    pub(super) fn push_ignored_test(&mut self, node: Node<'_>, name: &str) {
        let (line, col) = pos(node);
        self.facts.push(REL_IGNORED_TEST, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(name),
            ]
        });
    }
}

pub(super) fn base_file_facts(
    rel_path: &str,
    primary_lang: &str,
    source: &str,
    also_emit_c: bool,
    facts: &mut FactSink<'_>,
) {
    facts.push(REL_FILE, || {
        vec![RawValue::str(rel_path), RawValue::str(primary_lang)]
    });
    if also_emit_c && primary_lang != "c" {
        facts.push(REL_FILE, || {
            vec![RawValue::str(rel_path), RawValue::str("c")]
        });
    }
    facts.push(REL_LINE_COUNT, || {
        let line_count = source.lines().count() as i64;
        vec![RawValue::str(rel_path), RawValue::int(line_count)]
    });
}

/// Parses `source`, or returns `None` when no law needs a fact that comes from the syntax tree.
pub(super) fn parse_source(
    language: Language,
    source: &str,
    rel_path: &str,
    emits: &[String],
    facts: &mut FactSink<'_>,
) -> Result<Option<tree_sitter::Tree>, CoreError> {
    if !facts.wants_beyond(emits, &[REL_FILE, REL_LINE_COUNT]) {
        return Ok(None);
    }
    let mut parser = Parser::new();
    parser
        .set_language(&language)
        .map_err(|err| CoreError::Extract {
            path: rel_path.to_owned(),
            message: format!("failed to configure tree-sitter language: {err}"),
        })?;
    Ok(parser.parse(source, None))
}

pub(super) fn pos(node: Node<'_>) -> (i64, i64) {
    let p = node.start_position();
    ((p.row + 1) as i64, (p.column + 1) as i64)
}

pub(super) fn node_lines(node: Node<'_>) -> i64 {
    let start = node.start_position().row;
    let end = node.end_position().row;
    (end.saturating_sub(start) + 1) as i64
}

pub(super) fn is_generic_test_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.contains("/test/")
        || lower.contains("/tests/")
        || lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.contains("test.")
        || lower.contains("tests.")
        || lower.contains("spec.")
        || lower.contains("_test.")
}

pub(super) fn unquote_string(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix("@\"")
        .and_then(|s| s.strip_suffix('"'))
    {
        return inner.replace("\"\"", "\"");
    }
    if let Some(inner) = trimmed
        .strip_prefix("$\"")
        .and_then(|s| s.strip_suffix('"'))
    {
        return inner.to_owned();
    }
    if let Some(inner) = trimmed
        .strip_prefix("\"\"\"")
        .and_then(|s| s.strip_suffix("\"\"\""))
    {
        return inner.to_owned();
    }
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner.to_owned();
    }
    trimmed.to_owned()
}

pub(super) fn short_ident(name: &str) -> &str {
    name.rsplit(['.', ':']).next().unwrap_or(name).trim()
}

#[cfg(any(feature = "c", feature = "cpp", feature = "scala"))]
pub(super) fn split_name_args(raw: &str) -> (&str, &str) {
    if let Some(open) = raw.find('(') {
        let name = raw[..open].trim();
        let rest = raw[open + 1..].trim();
        let args = rest.strip_suffix(')').unwrap_or(rest).trim();
        (name, args)
    } else {
        (raw.trim(), "")
    }
}

fn immediately_invoked(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "parenthesized_expression" | "cast_expression" => node = parent,
            "call_expression" | "invocation_expression" => {
                return parent.child_by_field_name("function") == Some(node);
            }
            _ => break,
        }
    }
    false
}

fn walk_lambda(
    node: Node<'_>,
    ctx: &mut WalkCtx<'_, '_>,
    visit: fn(Node<'_>, &mut WalkCtx<'_, '_>),
) {
    let previous = ctx.sites.owner.take();
    if ctx.loop_depth == 0 || immediately_invoked(node) {
        walk_children(node, ctx, visit);
    } else {
        // C++ evaluates capture initializers when creating the lambda, not when calling it.
        let outer = ctx.loop_depth;
        walk_children(node, ctx, |child, ctx| {
            ctx.loop_depth = if child.kind() == "lambda_capture_specifier" {
                outer
            } else {
                0
            };
            visit(child, ctx);
        });
        ctx.loop_depth = outer;
    }
    ctx.sites.owner = previous;
}

fn walk_function(
    node: Node<'_>,
    ctx: &mut WalkCtx<'_, '_>,
    visit: fn(Node<'_>, &mut WalkCtx<'_, '_>),
) {
    let outer = std::mem::take(&mut ctx.loop_depth);
    walk_children(node, ctx, visit);
    ctx.loop_depth = outer;
}

pub(super) fn walk_children<F>(node: Node<'_>, ctx: &mut WalkCtx<'_, '_>, visit: F)
where
    F: Fn(Node<'_>, &mut WalkCtx<'_, '_>),
{
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        visit(child, ctx);
    }
}
