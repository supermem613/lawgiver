use lawgiver_core::extractor::{ExtractInput, Extractor, FactSink};
use lawgiver_core::facts::RelationDomain;
use lawgiver_core::CoreError;
use tree_sitter::Node;

use super::{
    base_file_facts, cross_language_code_emits, is_generic_test_path, node_lines, parse_source,
    short_ident, split_name_args, unquote_string, walk_children, WalkCtx,
};

pub struct ScalaExtractor {
    extensions: Vec<String>,
    emits: Vec<String>,
}

impl ScalaExtractor {
    pub fn new() -> Self {
        Self {
            extensions: vec![".scala".into(), ".sc".into()],
            emits: cross_language_code_emits(false),
        }
    }
}

impl Default for ScalaExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl Extractor for ScalaExtractor {
    fn id(&self) -> &str {
        "scala-ts"
    }

    fn version(&self) -> &str {
        "7"
    }

    fn domain(&self) -> RelationDomain {
        RelationDomain::Code
    }

    fn language(&self) -> &str {
        "scala"
    }

    fn extensions(&self) -> &[String] {
        &self.extensions
    }

    fn emits(&self) -> &[String] {
        &self.emits
    }

    fn extract(&self, input: &ExtractInput<'_>, facts: &mut FactSink<'_>) -> Result<(), CoreError> {
        base_file_facts(input.rel_path, "scala", input.source, false, facts);
        let Some(tree) = parse_source(
            tree_sitter_scala::LANGUAGE.into(),
            input.source,
            input.rel_path,
            &self.emits,
            facts,
        )?
        else {
            return Ok(());
        };
        if crate::source::produce_only(input.rel_path, "scala", facts, &self.emits, |demand| {
            super::source::collect(tree.root_node(), input.source, demand, "scala")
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
        walk_scala(tree.root_node(), &mut ctx);
        Ok(())
    }
}

// ---------- Scala Walker ----------

fn walk_scala(node: Node<'_>, ctx: &mut WalkCtx<'_, '_>) {
    match node.kind() {
        "lambda_expression" => {
            let previous = ctx.sites.owner.take();
            walk_children(node, ctx, walk_scala);
            ctx.sites.owner = previous;
            return;
        }
        "import_declaration" => {
            let raw = ctx.text(node).trim();
            let spec = raw.strip_prefix("import").unwrap_or(raw).trim();
            ctx.push_import(spec);
            emit_scala_import_symbols(spec, ctx);
            return;
        }
        "comment" | "block_comment" => {
            let raw = ctx.text(node);
            ctx.push_comment(node, raw);
            if raw.contains("wartremover:Suppress")
                || raw.contains("scalafix:ok")
                || raw.contains("scalastyle:off")
            {
                ctx.push_suppression(node, raw);
            }
            return;
        }
        "string" | "interpolated_string_expression" => {
            let val = unquote_string(ctx.text(node));
            ctx.push_string_lit(node, &val);
            return;
        }
        "annotation" => {
            let raw = ctx.text(node).trim();
            let stripped = raw.strip_prefix('@').unwrap_or(raw).trim();
            let (name, args) = split_name_args(stripped);
            if !name.is_empty() {
                ctx.push_attr(node, name, args);
                let short = short_ident(name);
                if matches!(short, "nowarn" | "SuppressWarnings") {
                    ctx.push_suppression(node, raw);
                }
            }
            return;
        }
        "class_definition" | "object_definition" | "trait_definition" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = ctx.text(name_node).trim().to_owned();
                if !name.is_empty() {
                    ctx.push_def(name_node, &name);
                    if !has_scala_private(node, ctx.source) {
                        ctx.push_export(name_node, &name, "type");
                    }
                }
            }
        }
        "function_definition" | "function_declaration" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = ctx.text(name_node).trim().to_owned();
                if !name.is_empty() {
                    let is_exported = !has_scala_private(node, ctx.source);
                    let param_count = count_scala_params(node);
                    let body_lines = node_lines(node);
                    let (is_test, is_ignored) = inspect_scala_annotations(node, ctx.source);
                    let prev_in_test = ctx.in_test;
                    ctx.in_test |= is_test;
                    ctx.push_def(name_node, &name);
                    ctx.push_fn_meta(
                        name_node,
                        &name,
                        false,
                        is_exported,
                        param_count,
                        body_lines,
                    );
                    if is_exported {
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
                    walk_children(node, ctx, walk_scala);
                    ctx.in_test = prev_in_test;
                    ctx.current_fn = prev_fn;
                    ctx.sites.owner = prev_owner;
                    return;
                }
            }
        }
        "for_expression" => {
            ctx.loop_depth += 1;
            ctx.push_loop_stmt(node, "for");
            walk_children(node, ctx, walk_scala);
            ctx.loop_depth -= 1;
            return;
        }
        "while_expression" => {
            ctx.loop_depth += 1;
            ctx.push_loop_stmt(node, "while");
            walk_children(node, ctx, walk_scala);
            ctx.loop_depth -= 1;
            return;
        }
        "do_while_expression" => {
            ctx.loop_depth += 1;
            ctx.push_loop_stmt(node, "do_while");
            walk_children(node, ctx, walk_scala);
            ctx.loop_depth -= 1;
            return;
        }
        "call_expression" => {
            if let Some(func_node) = node.child_by_field_name("function") {
                if func_node.kind() == "field_expression" {
                    let receiver = func_node
                        .child_by_field_name("value")
                        .map(|n| ctx.text(n).trim().to_owned())
                        .unwrap_or_default();
                    let method = func_node
                        .child_by_field_name("field")
                        .map(|n| ctx.text(n).trim().to_owned())
                        .unwrap_or_default();
                    if !method.is_empty() {
                        ctx.push_method_call(node, &method, &receiver);
                    }
                } else {
                    let callee = ctx.text(func_node).trim().to_owned();
                    if !callee.is_empty() {
                        let first_arg = first_scala_string_arg(node, ctx.source);
                        let enters_test =
                            matches!(callee.as_str(), "test" | "it" | "property" | "ignore");
                        if matches!(callee.as_str(), "test" | "it" | "property") {
                            let label = first_arg.clone().unwrap_or_else(|| callee.clone());
                            ctx.push_test_fn(node, &label);
                        } else if callee == "ignore" {
                            let label = first_arg.clone().unwrap_or_else(|| callee.clone());
                            ctx.push_ignored_test(node, &label);
                        }
                        ctx.push_call(node, &callee);
                        if enters_test {
                            let prev_in_test = ctx.in_test;
                            ctx.in_test = true;
                            walk_children(node, ctx, walk_scala);
                            ctx.in_test = prev_in_test;
                            return;
                        }
                    }
                }
            }
        }
        _ => {}
    }

    walk_children(node, ctx, walk_scala);
}

fn has_scala_private(node: Node<'_>, source: &str) -> bool {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "modifiers" {
            let text = child.utf8_text(source.as_bytes()).unwrap_or("");
            if text.contains("private") || text.contains("protected") {
                return true;
            }
        }
    }
    false
}

fn count_scala_params(node: Node<'_>) -> i64 {
    let mut count = 0i64;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "parameters" {
            let mut p_cursor = child.walk();
            for param in child.named_children(&mut p_cursor) {
                if param.kind() == "parameter" {
                    count += 1;
                }
            }
        }
    }
    count
}

fn emit_scala_import_symbols(spec: &str, ctx: &mut WalkCtx<'_, '_>) {
    if let (Some(open), Some(close)) = (spec.find('{'), spec.rfind('}')) {
        let prefix = spec[..open].trim().trim_end_matches('.');
        let inner = &spec[open + 1..close];
        for item in inner.split(',') {
            let cleaned = item.trim();
            if cleaned.is_empty() {
                continue;
            }
            let raw_sym = cleaned
                .split("=>")
                .next()
                .and_then(|s| s.split(" as ").next())
                .unwrap_or(cleaned)
                .trim();
            let sym = if raw_sym == "_" || raw_sym == "*" {
                "*"
            } else {
                raw_sym
            };
            ctx.push_import_symbol(prefix, sym);
        }
    } else if let Some((prefix, last)) = spec.rsplit_once('.') {
        let sym = if last.trim() == "_" || last.trim() == "*" {
            "*"
        } else {
            last.trim()
        };
        ctx.push_import_symbol(prefix.trim(), sym);
    } else {
        ctx.push_import_symbol(spec, "*");
    }
}

fn inspect_scala_annotations(fn_node: Node<'_>, source: &str) -> (bool, bool) {
    let mut is_test = false;
    let mut is_ignored = false;
    let mut cursor = fn_node.walk();
    for child in fn_node.named_children(&mut cursor) {
        if child.kind() != "annotation" {
            continue;
        }
        let raw = child.utf8_text(source.as_bytes()).unwrap_or("").trim();
        let stripped = raw.strip_prefix('@').unwrap_or(raw).trim();
        let (name, _) = split_name_args(stripped);
        let short = short_ident(name);
        if short == "Test" {
            is_test = true;
        }
        if short == "Ignore" {
            is_ignored = true;
        }
    }
    (is_test, is_ignored)
}

fn first_scala_string_arg(call_node: Node<'_>, source: &str) -> Option<String> {
    let args = call_node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    for child in args.named_children(&mut cursor) {
        if child.kind() == "string" {
            let raw = child.utf8_text(source.as_bytes()).ok()?;
            return Some(unquote_string(raw));
        }
    }
    None
}
