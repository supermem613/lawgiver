use lawgiver_core::extractor::{ExtractInput, Extractor, FactSink};
use lawgiver_core::facts::RelationDomain;
use lawgiver_core::CoreError;
use tree_sitter::Node;

use super::{
    base_file_facts, cross_language_code_emits, is_generic_test_path, node_lines, parse_source,
    short_ident, unquote_string, walk_children, WalkCtx,
};

pub struct CSharpExtractor {
    extensions: Vec<String>,
    emits: Vec<String>,
}

impl CSharpExtractor {
    pub fn new() -> Self {
        Self {
            extensions: vec![".cs".into()],
            emits: cross_language_code_emits(true),
        }
    }
}

impl Default for CSharpExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl Extractor for CSharpExtractor {
    fn id(&self) -> &str {
        "csharp-ts"
    }

    fn version(&self) -> &str {
        "7"
    }

    fn domain(&self) -> RelationDomain {
        RelationDomain::Code
    }

    fn language(&self) -> &str {
        "csharp"
    }

    fn extensions(&self) -> &[String] {
        &self.extensions
    }

    fn emits(&self) -> &[String] {
        &self.emits
    }

    fn extract(&self, input: &ExtractInput<'_>, facts: &mut FactSink<'_>) -> Result<(), CoreError> {
        base_file_facts(input.rel_path, "csharp", input.source, false, facts);
        let Some(tree) = parse_source(
            tree_sitter_c_sharp::LANGUAGE.into(),
            input.source,
            input.rel_path,
            &self.emits,
            facts,
        )?
        else {
            return Ok(());
        };
        if crate::source::produce_only(input.rel_path, "csharp", facts, &self.emits, |demand| {
            super::source::collect(tree.root_node(), input.source, demand, "csharp")
        }) {
            return Ok(());
        }
        let mut ctx = WalkCtx {
            sites: crate::source::CallSites::new(facts),
            contexts: crate::source::TestContexts::new(input.rel_path, facts),
            rel_path: input.rel_path,
            source: input.source,
            facts,
            in_test: is_generic_test_path(input.rel_path),
            current_fn: None,
            loop_depth: 0,
        };
        walk_csharp(tree.root_node(), &mut ctx);
        Ok(())
    }
}

// ---------- C# Walker ----------

fn walk_csharp(node: Node<'_>, ctx: &mut WalkCtx<'_, '_>) {
    match node.kind() {
        "lambda_expression" | "anonymous_method_expression" => {
            let previous = ctx.sites.owner.take();
            walk_children(node, ctx, walk_csharp);
            ctx.sites.owner = previous;
            return;
        }
        "using_directive" => {
            let raw = ctx.text(node).trim();
            let spec = raw
                .strip_prefix("global ")
                .unwrap_or(raw)
                .trim_start_matches("using")
                .trim()
                .strip_prefix("static ")
                .unwrap_or_else(|| {
                    raw.strip_prefix("global ")
                        .unwrap_or(raw)
                        .trim_start_matches("using")
                        .trim()
                })
                .trim_end_matches(';')
                .trim();
            ctx.push_import(spec);
            if let Some((_, rhs)) = spec.split_once('=') {
                let target = rhs.trim();
                if let Some((ns, sym)) = target.rsplit_once('.') {
                    ctx.push_import_symbol(ns, sym);
                } else {
                    ctx.push_import_symbol(target, "*");
                }
            } else {
                ctx.push_import_symbol(spec, "*");
            }
            return;
        }
        "preproc_pragma" | "pragma_warning_directive" | "preproc_directive" => {
            let raw = ctx.text(node).trim();
            if raw.to_ascii_lowercase().contains("warning disable") {
                ctx.push_suppression(node, raw);
            }
            return;
        }
        "comment" => {
            let raw = ctx.text(node);
            ctx.push_comment(node, raw);
            if raw.contains("ReSharper disable") {
                ctx.push_suppression(node, raw);
            }
            return;
        }
        "string_literal"
        | "verbatim_string_literal"
        | "raw_string_literal"
        | "interpolated_string_expression" => {
            let val = unquote_string(ctx.text(node));
            ctx.push_string_lit(node, &val);
            return;
        }
        "attribute" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| ctx.text(n).trim().to_owned())
                .unwrap_or_default();
            let mut args = String::new();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "attribute_argument_list" {
                    args = ctx
                        .text(child)
                        .trim()
                        .trim_start_matches('(')
                        .trim_end_matches(')')
                        .trim()
                        .to_owned();
                    break;
                }
            }
            if !name.is_empty() {
                ctx.push_attr(node, &name, &args);
                let short = short_ident(&name);
                if matches!(short, "SuppressMessage" | "SuppressMessageAttribute") {
                    ctx.push_suppression(node, ctx.text(node));
                }
            }
            return;
        }
        "class_declaration"
        | "struct_declaration"
        | "record_declaration"
        | "interface_declaration" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = ctx.text(name_node).trim().to_owned();
                if !name.is_empty() {
                    ctx.push_def(name_node, &name);
                    if has_csharp_modifier(node, ctx.source, "public") {
                        ctx.push_export(name_node, &name, "type");
                    }
                }
            }
        }
        "method_declaration" | "local_function_statement" | "constructor_declaration" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = ctx.text(name_node).trim().to_owned();
                if !name.is_empty() {
                    let is_async = has_csharp_modifier(node, ctx.source, "async");
                    let is_public = has_csharp_modifier(node, ctx.source, "public");
                    let param_count = count_csharp_params(node);
                    let body_lines = node_lines(node);
                    let (is_test, is_ignored) = inspect_csharp_method_attrs(node, ctx.source);
                    let prev_in_test = ctx.in_test;
                    ctx.in_test |= is_test;
                    ctx.push_def(name_node, &name);
                    ctx.push_fn_meta(
                        name_node,
                        &name,
                        is_async,
                        is_public,
                        param_count,
                        body_lines,
                    );
                    if is_public {
                        ctx.push_export(name_node, &name, "fn");
                    }
                    if is_test {
                        ctx.push_test_fn(name_node, &name);
                    }
                    if is_ignored {
                        ctx.push_ignored_test(name_node, &name);
                    }
                    let prev_fn = ctx.current_fn.replace(name);
                    let prev_owner = ctx.sites.owner.replace(super::pos(name_node));
                    walk_children(node, ctx, walk_csharp);
                    ctx.in_test = prev_in_test;
                    ctx.current_fn = prev_fn;
                    ctx.sites.owner = prev_owner;
                    return;
                }
            }
        }
        "for_statement" => {
            ctx.loop_depth += 1;
            ctx.push_loop_stmt(node, "for");
            walk_children(node, ctx, walk_csharp);
            ctx.loop_depth -= 1;
            return;
        }
        "foreach_statement" => {
            ctx.loop_depth += 1;
            ctx.push_loop_stmt(node, "foreach");
            walk_children(node, ctx, walk_csharp);
            ctx.loop_depth -= 1;
            return;
        }
        "while_statement" => {
            ctx.loop_depth += 1;
            ctx.push_loop_stmt(node, "while");
            walk_children(node, ctx, walk_csharp);
            ctx.loop_depth -= 1;
            return;
        }
        "do_statement" => {
            ctx.loop_depth += 1;
            ctx.push_loop_stmt(node, "do_while");
            walk_children(node, ctx, walk_csharp);
            ctx.loop_depth -= 1;
            return;
        }
        "await_expression" => {
            ctx.push_await_in_loop(node);
        }
        "invocation_expression" => {
            if let Some(func_node) = node.child_by_field_name("function") {
                if func_node.kind() == "member_access_expression" {
                    let receiver = func_node
                        .child_by_field_name("expression")
                        .map(|n| ctx.text(n).trim().to_owned())
                        .unwrap_or_default();
                    let method = func_node
                        .child_by_field_name("name")
                        .map(|n| ctx.text(n).trim().to_owned())
                        .unwrap_or_default();
                    if !method.is_empty() {
                        ctx.push_method_call(node, &method, &receiver);
                    }
                } else {
                    let callee = ctx.text(func_node).trim().to_owned();
                    if !callee.is_empty() {
                        ctx.push_call(node, &callee);
                    }
                }
            }
        }
        _ => {}
    }

    walk_children(node, ctx, walk_csharp);
}

fn inspect_csharp_method_attrs(method_node: Node<'_>, source: &str) -> (bool, bool) {
    let mut is_test = false;
    let mut is_ignored = false;
    let mut cursor = method_node.walk();
    for child in method_node.named_children(&mut cursor) {
        if child.kind() != "attribute_list" {
            continue;
        }
        let mut attr_cursor = child.walk();
        for attr in child.named_children(&mut attr_cursor) {
            if attr.kind() != "attribute" {
                continue;
            }
            let raw = attr.utf8_text(source.as_bytes()).unwrap_or("");
            let name = attr
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                .unwrap_or("");
            let short = short_ident(name);
            if matches!(
                short,
                "Fact"
                    | "FactAttribute"
                    | "Theory"
                    | "TheoryAttribute"
                    | "Test"
                    | "TestAttribute"
                    | "TestMethod"
                    | "TestMethodAttribute"
                    | "TestCase"
                    | "TestCaseAttribute"
            ) {
                is_test = true;
                if raw.contains("Skip") && raw.contains('=') {
                    is_ignored = true;
                }
            }
            if matches!(
                short,
                "Ignore" | "IgnoreAttribute" | "Skip" | "SkipAttribute"
            ) {
                is_ignored = true;
            }
        }
    }
    (is_test, is_ignored)
}

fn has_csharp_modifier(node: Node<'_>, source: &str, keyword: &str) -> bool {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "modifier"
            && child
                .utf8_text(source.as_bytes())
                .map(|t| t.trim() == keyword)
                .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

fn count_csharp_params(node: Node<'_>) -> i64 {
    let Some(params) = node.child_by_field_name("parameters") else {
        return 0;
    };
    let mut count = 0i64;
    let mut cursor = params.walk();
    for child in params.named_children(&mut cursor) {
        if child.kind() == "parameter" {
            count += 1;
        }
    }
    count
}
