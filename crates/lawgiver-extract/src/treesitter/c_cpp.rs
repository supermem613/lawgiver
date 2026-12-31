use lawgiver_core::extractor::{ExtractInput, Extractor, FactSink};
use lawgiver_core::facts::RelationDomain;
use lawgiver_core::CoreError;
use tree_sitter::{Language, Node};

use super::{
    base_file_facts, cross_language_code_emits, is_generic_test_path, node_lines, parse_source,
    short_ident, split_name_args, unquote_string, walk_children, WalkCtx,
};

#[cfg(feature = "c")]
pub struct CExtractor {
    extensions: Vec<String>,
    emits: Vec<String>,
}

#[cfg(feature = "c")]
impl CExtractor {
    pub fn new() -> Self {
        Self {
            extensions: vec![".c".into()],
            emits: cross_language_code_emits(false),
        }
    }
}

#[cfg(feature = "c")]
impl Default for CExtractor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "c")]
impl Extractor for CExtractor {
    fn id(&self) -> &str {
        "c-ts"
    }

    fn version(&self) -> &str {
        "8"
    }

    fn domain(&self) -> RelationDomain {
        RelationDomain::Code
    }

    fn language(&self) -> &str {
        "c"
    }

    fn extensions(&self) -> &[String] {
        &self.extensions
    }

    fn emits(&self) -> &[String] {
        &self.emits
    }

    fn extract(&self, input: &ExtractInput<'_>, facts: &mut FactSink<'_>) -> Result<(), CoreError> {
        extract_c_like(
            input,
            tree_sitter_c::LANGUAGE.into(),
            "c",
            false,
            &self.emits,
            facts,
        )
    }
}

#[cfg(feature = "cpp")]
pub struct CppExtractor {
    extensions: Vec<String>,
    emits: Vec<String>,
}

#[cfg(feature = "cpp")]
impl CppExtractor {
    pub fn new() -> Self {
        Self {
            extensions: vec![
                ".cpp".into(),
                ".cxx".into(),
                ".cc".into(),
                ".hpp".into(),
                ".hxx".into(),
                ".hh".into(),
                ".h".into(),
            ],
            emits: cross_language_code_emits(true),
        }
    }
}

#[cfg(feature = "cpp")]
impl Default for CppExtractor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "cpp")]
fn is_c_cpp_shared_header(rel_path: &str) -> bool {
    rel_path.to_ascii_lowercase().ends_with(".h")
}

#[cfg(feature = "cpp")]
impl Extractor for CppExtractor {
    fn id(&self) -> &str {
        "cpp-ts"
    }

    fn version(&self) -> &str {
        "8"
    }

    fn domain(&self) -> RelationDomain {
        RelationDomain::Code
    }

    fn language(&self) -> &str {
        "cpp"
    }

    fn extensions(&self) -> &[String] {
        &self.extensions
    }

    fn emits(&self) -> &[String] {
        &self.emits
    }

    fn language_tags(&self) -> Vec<&str> {
        vec![self.language(), "c"]
    }

    fn languages_for_path(&self, rel_path: &str) -> Vec<&str> {
        if is_c_cpp_shared_header(rel_path) {
            self.language_tags()
        } else {
            vec![self.language()]
        }
    }

    fn extract(&self, input: &ExtractInput<'_>, facts: &mut FactSink<'_>) -> Result<(), CoreError> {
        let shared_header = is_c_cpp_shared_header(input.rel_path);
        extract_c_like(
            input,
            tree_sitter_cpp::LANGUAGE.into(),
            "cpp",
            shared_header,
            &self.emits,
            facts,
        )
    }
}

// ---------- C / C++ Walker ----------

fn extract_c_like(
    input: &ExtractInput<'_>,
    language: Language,
    lang_tag: &str,
    shared_header: bool,
    emits: &[String],
    facts: &mut FactSink<'_>,
) -> Result<(), CoreError> {
    base_file_facts(input.rel_path, lang_tag, input.source, shared_header, facts);
    let Some(tree) = parse_source(language, input.source, input.rel_path, emits, facts)? else {
        return Ok(());
    };
    if crate::source::produce_only(input.rel_path, lang_tag, facts, emits, |demand| {
        let mut unit = super::source::collect(tree.root_node(), input.source, demand, lang_tag);
        // A header can supply a separate internal-linkage definition to each including unit.
        if demand.symbols
            && input.rel_path.rsplit('.').next().is_some_and(|ext| {
                matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "h" | "hh" | "hpp" | "hxx"
                )
            })
        {
            for symbol in &mut unit.symbols {
                if symbol.receiver.is_empty() && symbol.access == "private" {
                    symbol.access = "unknown";
                }
            }
        }
        unit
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
    walk_c_like(tree.root_node(), &mut ctx);
    Ok(())
}

fn walk_c_like(node: Node<'_>, ctx: &mut WalkCtx<'_, '_>) {
    match node.kind() {
        "lambda_expression" => {
            super::walk_lambda(node, ctx, walk_c_like);
            return;
        }
        "preproc_include" => {
            if let Some(path_node) = node.child_by_field_name("path") {
                let raw = ctx.text(path_node).trim();
                let stripped = raw
                    .trim_start_matches(['"', '<'])
                    .trim_end_matches(['"', '>']);
                ctx.push_import(stripped);
                ctx.push_import_symbol(stripped, "*");
            }
            return;
        }
        "preproc_call" => {
            let full = ctx.text(node).trim();
            let lower = full.to_ascii_lowercase();
            if lower.contains("pragma")
                && (lower.contains("warning") && lower.contains("disable")
                    || lower.contains("diagnostic") && lower.contains("ignored"))
            {
                ctx.push_suppression(node, full);
            }
            return;
        }
        "comment" => {
            let raw = ctx.text(node);
            ctx.push_comment(node, raw);
            if raw.contains("NOLINT") {
                ctx.push_suppression(node, raw);
            }
            return;
        }
        "string_literal" | "raw_string_literal" => {
            let val = unquote_string(ctx.text(node));
            ctx.push_string_lit(node, &val);
            return;
        }
        "attribute_specifier" => {
            let raw = ctx.text(node).trim();
            let inner = raw
                .trim_start_matches("__attribute__")
                .trim()
                .trim_start_matches("((")
                .trim_end_matches("))")
                .trim();
            let (name, args) = split_name_args(inner);
            if !name.is_empty() {
                ctx.push_attr(node, name, args);
            }
            return;
        }
        "attribute_declaration" => {
            let mut cursor = node.walk();
            let mut found = false;
            for child in node.named_children(&mut cursor) {
                if child.kind() == "attribute" {
                    let raw = ctx.text(child).trim();
                    let (name, args) = split_name_args(raw);
                    if !name.is_empty() {
                        ctx.push_attr(child, name, args);
                        found = true;
                    }
                }
            }
            if !found {
                let raw = ctx
                    .text(node)
                    .trim()
                    .trim_start_matches("[[")
                    .trim_end_matches("]]")
                    .trim();
                let (name, args) = split_name_args(raw);
                if !name.is_empty() {
                    ctx.push_attr(node, name, args);
                }
            }
            return;
        }
        "struct_specifier" | "class_specifier" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = ctx.text(name_node).trim().to_owned();
                if !name.is_empty() {
                    ctx.push_def(name_node, &name);
                    if node.child_by_field_name("body").is_some() {
                        ctx.push_export(name_node, &name, "type");
                    }
                }
            }
        }
        "function_definition" => {
            let fn_name = node
                .child_by_field_name("declarator")
                .and_then(|d| extract_c_declarator_name(d, ctx.source));
            if let Some(name) = fn_name {
                // GoogleTest macros (`TEST(Suite, Case) { ... }`) parse as function_definition
                // with declarator `TEST(...)` or identifier `TEST`.
                if let Some((test_name, disabled)) = detect_gtest_macro_def(node, &name, ctx.source)
                {
                    let prev_in_test = ctx.in_test;
                    ctx.in_test = true;
                    ctx.push_def(node, &test_name);
                    ctx.push_test_fn(node, &test_name);
                    if disabled {
                        ctx.push_ignored_test(node, &test_name);
                    }
                    let prev_fn = ctx.current_fn.replace(test_name);
                    let prev_owner = ctx.sites.owner.replace(super::pos(node));
                    super::walk_function(node, ctx, walk_c_like);
                    ctx.in_test = prev_in_test;
                    ctx.current_fn = prev_fn;
                    ctx.sites.owner = prev_owner;
                    return;
                }

                let is_exported = !has_c_static_storage(node, ctx.source);
                let param_count = count_c_params(node, ctx.source);
                let body_lines = node_lines(node);
                let short = short_ident(&name);
                let is_test = short.starts_with("test_") || short.starts_with("DISABLED_");
                let prev_in_test = ctx.in_test;
                ctx.in_test |= is_test;
                ctx.push_def(node, &name);
                ctx.push_fn_meta(node, &name, false, is_exported, param_count, body_lines);
                if is_exported {
                    ctx.push_export(node, &name, "fn");
                }
                if is_test {
                    ctx.push_test_fn(node, &name);
                }
                if short.starts_with("DISABLED_") {
                    ctx.push_ignored_test(node, &name);
                }
                let prev_fn = ctx.current_fn.replace(name);
                let prev_owner = ctx.sites.owner.replace(super::pos(node));
                super::walk_function(node, ctx, walk_c_like);
                ctx.in_test = prev_in_test;
                ctx.current_fn = prev_fn;
                ctx.sites.owner = prev_owner;
                return;
            }
        }
        "for_statement" | "for_range_loop" => {
            ctx.loop_depth += 1;
            ctx.push_loop_stmt(node, "for");
            walk_children(node, ctx, walk_c_like);
            ctx.loop_depth -= 1;
            return;
        }
        "while_statement" => {
            ctx.loop_depth += 1;
            ctx.push_loop_stmt(node, "while");
            walk_children(node, ctx, walk_c_like);
            ctx.loop_depth -= 1;
            return;
        }
        "do_statement" => {
            ctx.loop_depth += 1;
            ctx.push_loop_stmt(node, "do_while");
            walk_children(node, ctx, walk_c_like);
            ctx.loop_depth -= 1;
            return;
        }
        "co_await_expression" => {
            ctx.push_await_in_loop(node);
        }
        "call_expression" => {
            if let Some(func_node) = node.child_by_field_name("function") {
                match func_node.kind() {
                    "field_expression" => {
                        let receiver = func_node
                            .child_by_field_name("argument")
                            .map(|n| ctx.text(n).trim().to_owned())
                            .unwrap_or_default();
                        let method = func_node
                            .child_by_field_name("field")
                            .map(|n| ctx.text(n).trim().to_owned())
                            .unwrap_or_default();
                        if !method.is_empty() {
                            ctx.push_method_call(node, &method, &receiver);
                        }
                    }
                    _ => {
                        let callee = ctx.text(func_node).trim().to_owned();
                        if !callee.is_empty() {
                            if is_gtest_macro_name(&callee) {
                                let test_name = extract_gtest_args_name(node, ctx.source)
                                    .unwrap_or_else(|| callee.clone());
                                ctx.push_test_fn(node, &test_name);
                                if test_name.contains("DISABLED_") {
                                    ctx.push_ignored_test(node, &test_name);
                                }
                            }
                            ctx.push_call(node, &callee);
                        }
                    }
                }
            }
        }
        _ => {}
    }

    walk_children(node, ctx, walk_c_like);
}

fn extract_c_declarator_name(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "identifier" | "field_identifier" | "qualified_identifier" | "destructor_name" => {
            let text = node.utf8_text(source.as_bytes()).ok()?.trim();
            if text.is_empty() {
                None
            } else {
                Some(text.to_owned())
            }
        }
        _ => {
            if let Some(inner) = node.child_by_field_name("declarator") {
                if let Some(name) = extract_c_declarator_name(inner, source) {
                    return Some(name);
                }
            }
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if let Some(name) = extract_c_declarator_name(child, source) {
                    return Some(name);
                }
            }
            None
        }
    }
}

fn is_gtest_macro_name(name: &str) -> bool {
    matches!(
        name,
        "TEST" | "TEST_F" | "TEST_P" | "TYPED_TEST" | "TYPED_TEST_P"
    )
}

fn detect_gtest_macro_def(node: Node<'_>, name: &str, source: &str) -> Option<(String, bool)> {
    if !is_gtest_macro_name(name) {
        return None;
    }
    let decl = node.child_by_field_name("declarator")?;
    let params = decl.child_by_field_name("parameters")?;
    let mut parts = Vec::new();
    let mut cursor = params.walk();
    for child in params.named_children(&mut cursor) {
        let text = child.utf8_text(source.as_bytes()).unwrap_or("").trim();
        if !text.is_empty() {
            parts.push(text.to_owned());
        }
    }
    let joined = if parts.is_empty() {
        name.to_owned()
    } else {
        parts.join(".")
    };
    let disabled = joined.contains("DISABLED_");
    Some((joined, disabled))
}

fn extract_gtest_args_name(call_node: Node<'_>, source: &str) -> Option<String> {
    let args = call_node.child_by_field_name("arguments")?;
    let mut parts = Vec::new();
    let mut cursor = args.walk();
    for child in args.named_children(&mut cursor) {
        let text = child.utf8_text(source.as_bytes()).unwrap_or("").trim();
        if !text.is_empty() {
            parts.push(text.to_owned());
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("."))
    }
}

fn has_c_static_storage(fn_node: Node<'_>, source: &str) -> bool {
    let mut cursor = fn_node.walk();
    for child in fn_node.named_children(&mut cursor) {
        if child.kind() == "storage_class_specifier"
            && child
                .utf8_text(source.as_bytes())
                .map(|t| t.trim() == "static")
                .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

fn count_c_params(fn_node: Node<'_>, source: &str) -> i64 {
    let Some(decl) = fn_node.child_by_field_name("declarator") else {
        return 0;
    };
    let Some(params) = find_first_kind(decl, "parameter_list") else {
        return 0;
    };
    let mut count = 0i64;
    let mut cursor = params.walk();
    for child in params.named_children(&mut cursor) {
        if matches!(
            child.kind(),
            "parameter_declaration" | "optional_parameter_declaration" | "variadic_parameter"
        ) {
            let text = child.utf8_text(source.as_bytes()).unwrap_or("").trim();
            if text != "void" {
                count += 1;
            }
        }
    }
    count
}

fn find_first_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    if node.kind() == kind {
        return Some(node);
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if let Some(found) = find_first_kind(child, kind) {
            return Some(found);
        }
    }
    None
}

#[cfg(all(test, feature = "cpp"))]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::tests::ExtractAll;
    use lawgiver_core::facts::{RawValue, REL_FILE};

    #[test]
    fn cpp_extractor_treats_dot_h_as_superset_of_c_and_cpp() {
        let ext = CppExtractor::new();
        assert_eq!(ext.languages_for_path("include/api.h"), vec!["cpp", "c"]);
        assert_eq!(ext.languages_for_path("include/api.hpp"), vec!["cpp"]);
        assert_eq!(ext.languages_for_path("include/api.hxx"), vec!["cpp"]);
        assert_eq!(ext.languages_for_path("src/impl.cxx"), vec!["cpp"]);
        assert_eq!(ext.languages_for_path("src/impl.cpp"), vec!["cpp"]);

        let header_facts = ext
            .extract_all(&ExtractInput {
                rel_path: "include/api.h",
                abs_path: Path::new("include/api.h"),
                source: "#include <stdint.h>\nint add(int a, int b) { return a + b; }\n",
                content_hash: "h",
            })
            .expect("extract header");
        assert!(header_facts.iter().any(|f| {
            f.relation == REL_FILE
                && f.args == vec![RawValue::str("include/api.h"), RawValue::str("cpp")]
        }));
        assert!(header_facts.iter().any(|f| {
            f.relation == REL_FILE
                && f.args == vec![RawValue::str("include/api.h"), RawValue::str("c")]
        }));

        let hpp_facts = ext
            .extract_all(&ExtractInput {
                rel_path: "include/api.hpp",
                abs_path: Path::new("include/api.hpp"),
                source: "class Box {};\n",
                content_hash: "hpp",
            })
            .expect("extract hpp");
        assert!(hpp_facts.iter().any(|f| {
            f.relation == REL_FILE
                && f.args == vec![RawValue::str("include/api.hpp"), RawValue::str("cpp")]
        }));
        assert!(!hpp_facts.iter().any(|f| {
            f.relation == REL_FILE
                && f.args == vec![RawValue::str("include/api.hpp"), RawValue::str("c")]
        }));
    }
}
