use lawgiver_core::extractor::{ExtractInput, Extractor, FactSink};
use lawgiver_core::facts::{
    RawValue, RelationDomain, REL_AWAIT_IN_LOOP, REL_CALL, REL_CALL_EDGE, REL_CALL_SITE,
    REL_COMMENT, REL_DEF, REL_EXPORT, REL_FILE, REL_FN_META, REL_IGNORED_TEST, REL_IMPORT,
    REL_IMPORT_SYMBOL, REL_IMPORT_TYPE, REL_LINE_COUNT, REL_LOOP_CALL, REL_LOOP_STMT,
    REL_METHOD_CALL, REL_PROCESS_SPAWN, REL_STRING_LIT, REL_SUPPRESSION, REL_TS_CALL_ARG,
    REL_TS_GLOBAL_ACCESS, REL_TS_JSX_ATTR,
};
use lawgiver_core::CoreError;

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrowFunctionExpression, AwaitExpression, BindingPatternKind, CallExpression,
    Declaration, DoWhileStatement, ExportAllDeclaration, ExportDefaultDeclaration,
    ExportDefaultDeclarationKind, ExportNamedDeclaration, Expression, ForInStatement,
    ForOfStatement, ForStatement, Function, ImportDeclaration, ImportDeclarationSpecifier,
    ImportExpression, ImportOrExportKind, JSXAttributeItem, JSXAttributeValue, JSXElementName,
    JSXOpeningElement, MemberExpression, MethodDefinition, NewExpression, PropertyDefinition,
    Statement, StringLiteral, UnaryOperator, VariableDeclarator, WhileStatement,
};
use oxc_ast_visit::{walk, Visit};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use std::collections::{BTreeMap, BTreeSet};

mod source;

pub struct TsExtractor {
    extensions: Vec<String>,
    emits: Vec<String>,
}

impl TsExtractor {
    pub fn new() -> Self {
        Self {
            extensions: vec![
                ".ts".into(),
                ".tsx".into(),
                ".js".into(),
                ".jsx".into(),
                ".mjs".into(),
                ".cjs".into(),
            ],
            emits: crate::source::with_relations(vec![
                REL_FILE.into(),
                REL_LINE_COUNT.into(),
                REL_DEF.into(),
                REL_CALL.into(),
                REL_METHOD_CALL.into(),
                REL_CALL_EDGE.into(),
                REL_CALL_SITE.into(),
                REL_IMPORT.into(),
                REL_IMPORT_TYPE.into(),
                REL_IMPORT_SYMBOL.into(),
                REL_EXPORT.into(),
                REL_FN_META.into(),
                REL_LOOP_STMT.into(),
                REL_LOOP_CALL.into(),
                REL_AWAIT_IN_LOOP.into(),
                REL_COMMENT.into(),
                REL_STRING_LIT.into(),
                REL_SUPPRESSION.into(),
                REL_IGNORED_TEST.into(),
                REL_TS_JSX_ATTR.into(),
                REL_TS_GLOBAL_ACCESS.into(),
                REL_TS_CALL_ARG.into(),
                REL_PROCESS_SPAWN.into(),
            ]),
        }
    }
}

impl Default for TsExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl Extractor for TsExtractor {
    fn id(&self) -> &str {
        "ts-oxc"
    }

    fn version(&self) -> &str {
        "12"
    }

    fn domain(&self) -> RelationDomain {
        RelationDomain::Code
    }

    fn language(&self) -> &str {
        "ts"
    }

    fn extensions(&self) -> &[String] {
        &self.extensions
    }

    fn emits(&self) -> &[String] {
        &self.emits
    }

    fn extract(&self, input: &ExtractInput<'_>, facts: &mut FactSink<'_>) -> Result<(), CoreError> {
        facts.push(REL_FILE, || {
            vec![RawValue::str(input.rel_path), RawValue::str("ts")]
        });
        facts.push(REL_LINE_COUNT, || {
            let line_count = input.source.lines().count() as i64;
            vec![RawValue::str(input.rel_path), RawValue::int(line_count)]
        });

        if facts.wants(REL_COMMENT) || facts.wants(REL_SUPPRESSION) {
            extract_ts_comments_and_suppressions(input.rel_path, input.source, facts);
        }
        let text_only = [REL_FILE, REL_LINE_COUNT, REL_COMMENT, REL_SUPPRESSION];
        if !facts.wants_beyond(&self.emits, &text_only) {
            return Ok(());
        }

        let line_starts = compute_line_starts(input.source);
        let allocator = Allocator::default();
        let source_type = SourceType::from_path(input.rel_path).unwrap_or_default();
        let parsed = Parser::new(&allocator, input.source, source_type).parse();
        if crate::source::produce_only(input.rel_path, "ts", facts, &self.emits, |demand| {
            if parsed.errors.is_empty() {
                source::collect(&parsed.program, input.rel_path, &line_starts, demand)
            } else {
                crate::source::Unit {
                    incomplete: true,
                    ..Default::default()
                }
            }
        }) {
            return Ok(());
        }

        let process_calls = if parsed.errors.is_empty() && facts.wants(REL_PROCESS_SPAWN) {
            collect_process_spawn_calls(&parsed.program)
        } else {
            BTreeMap::new()
        };

        let sites = crate::source::CallSites::new(facts);
        let needs_calls = sites.enabled
            || [
                REL_CALL,
                REL_METHOD_CALL,
                REL_CALL_EDGE,
                REL_LOOP_CALL,
                REL_TS_CALL_ARG,
                REL_IGNORED_TEST,
            ]
            .into_iter()
            .any(|relation| facts.wants(relation));
        let needs_members = facts.wants(REL_TS_GLOBAL_ACCESS) || facts.wants(REL_IGNORED_TEST);
        let mut visitor = TsVisitor {
            rel_path: input.rel_path,
            source: input.source,
            line_starts: &line_starts,
            facts,
            in_test: is_ts_test_path(input.rel_path),
            current_fn: None,
            sites,
            bound_site: None,
            loop_depth: 0,
            callback_loop_depth: 0,
            in_export: false,
            process_calls,
            value_imports: BTreeSet::new(),
            type_only_imports: BTreeSet::new(),
            needs_calls,
            needs_members,
        };
        visitor.visit_program(&parsed.program);
        for spec in visitor.type_only_imports {
            if !visitor.value_imports.contains(&spec) {
                visitor.facts.push(REL_IMPORT_TYPE, || {
                    vec![RawValue::str(input.rel_path), RawValue::str(&spec)]
                });
            }
        }

        Ok(())
    }
}

struct TsVisitor<'a, 'n> {
    rel_path: &'a str,
    source: &'a str,
    line_starts: &'a [usize],
    facts: &'a mut FactSink<'n>,
    in_test: bool,
    current_fn: Option<String>,
    sites: crate::source::CallSites,
    bound_site: Option<(u32, crate::source::Pos)>,
    loop_depth: i64,
    callback_loop_depth: i64,
    in_export: bool,
    process_calls: BTreeMap<u32, (String, String)>,
    value_imports: BTreeSet<String>,
    type_only_imports: BTreeSet<String>,
    // Building callee and receiver names allocates for every call and member expression.
    needs_calls: bool,
    needs_members: bool,
}

impl<'a, 'n> TsVisitor<'a, 'n> {
    fn offset_line_col(&self, offset: u32) -> (i64, i64) {
        let off = offset as usize;
        let idx = match self.line_starts.binary_search(&off) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let line = (idx + 1) as i64;
        let col = (off.saturating_sub(self.line_starts[idx]) + 1) as i64;
        (line, col)
    }

    fn span_lines(&self, start: u32, end: u32) -> i64 {
        let (s_line, _) = self.offset_line_col(start);
        let (e_line, _) = self.offset_line_col(end);
        (e_line - s_line + 1).max(1)
    }

    fn member_function(
        &mut self,
        key: &oxc_ast::ast::PropertyKey<'_>,
        span: oxc_span::Span,
        params: &oxc_ast::ast::FormalParameters<'_>,
        is_async: bool,
    ) {
        let Some(name) = key.static_name() else {
            return;
        };
        let (line, col) = self.offset_line_col(key.span().start);
        self.facts.push(REL_DEF, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(name.as_ref()),
            ]
        });
        if self.facts.wants(REL_FN_META) {
            let lines = self.span_lines(span.start, span.end);
            self.facts.push(REL_FN_META, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(name.as_ref()),
                    RawValue::bool(is_async),
                    RawValue::bool(false),
                    RawValue::int((params.items.len() + usize::from(params.rest.is_some())) as i64),
                    RawValue::int(lines),
                ]
            });
        }
        self.bound_site = Some((span.start, (line, col)));
    }

    // Bind only the initializer itself, not anonymous callbacks nested inside it.
    fn bound_owner(&self, start: u32) -> Option<crate::source::Pos> {
        self.bound_site
            .filter(|(offset, _)| *offset == start)
            .map(|(_, at)| at)
    }

    fn push_process_spawn(&mut self, offset: u32) {
        if let Some((module, api)) = self.process_calls.remove(&offset) {
            let (line, col) = self.offset_line_col(offset);
            self.facts.push(REL_PROCESS_SPAWN, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(module),
                    RawValue::str(api),
                ]
            });
        }
    }

    fn push_export(&mut self, offset: u32, name: &str, kind: &str) {
        let (line, col) = self.offset_line_col(offset);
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

    fn push_loop_stmt(&mut self, offset: u32, kind: &str) {
        let (line, col) = self.offset_line_col(offset);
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

    fn push_loop_call(&mut self, line: i64, col: i64, callee: &str) {
        let depth = self.loop_depth + self.callback_loop_depth;
        if depth > 0 {
            self.facts.push(REL_LOOP_CALL, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(callee),
                    RawValue::int(depth),
                    RawValue::bool(self.in_test),
                ]
            });
        }
    }

    fn push_call_args(&mut self, line: i64, col: i64, callee: &str, args: &[Argument<'_>]) {
        if !self.facts.wants(REL_TS_CALL_ARG) {
            return;
        }
        for (idx, arg) in args.iter().enumerate() {
            let (kind, text) = classify_ts_call_arg(arg, self.source);
            self.facts.push(REL_TS_CALL_ARG, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(callee),
                    RawValue::int(idx as i64),
                    RawValue::str(kind),
                    RawValue::str(text),
                    RawValue::bool(self.in_test),
                ]
            });
        }
    }
}

fn static_string_expr(expr: &Expression<'_>) -> Option<String> {
    match expr {
        Expression::StringLiteral(s) => Some(s.value.as_str().to_owned()),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() && t.quasis.len() == 1 => {
            let q = &t.quasis[0].value;
            Some(
                q.cooked
                    .as_ref()
                    .map(|c| c.as_str())
                    .unwrap_or_else(|| q.raw.as_str())
                    .to_owned(),
            )
        }
        Expression::ParenthesizedExpression(p) => static_string_expr(&p.expression),
        _ => None,
    }
}

// Measured across real TS/JS desktop and web call sites: path.join(...) and
// template-literal path arguments are under 140 bytes; 256 bytes keeps
// complex call-arg expressions matchable without bloating fact tables.
const MAX_CALL_ARG_EXPR_BYTES: usize = 256;

fn slice_expr_text(expr: &Expression<'_>, source: &str) -> String {
    let span = expr.span();
    let start = (span.start as usize).min(source.len());
    let end = (span.end as usize).min(source.len());
    if start >= end || !source.is_char_boundary(start) || !source.is_char_boundary(end) {
        return "<expr>".to_owned();
    }
    let raw = &source[start..end];
    let mut clipped_end = raw.len().min(MAX_CALL_ARG_EXPR_BYTES);
    while clipped_end > 0 && !raw.is_char_boundary(clipped_end) {
        clipped_end -= 1;
    }
    let single_line: String = raw[..clipped_end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if single_line.is_empty() {
        "<expr>".to_owned()
    } else {
        single_line
    }
}

fn classify_ts_call_arg(arg: &Argument<'_>, source: &str) -> (&'static str, String) {
    let Some(expr) = arg.as_expression() else {
        return ("expr", "<spread>".to_owned());
    };
    classify_ts_expr_arg(expr, source)
}

fn classify_ts_expr_arg(expr: &Expression<'_>, source: &str) -> (&'static str, String) {
    match expr {
        Expression::ParenthesizedExpression(p) => classify_ts_expr_arg(&p.expression, source),
        Expression::StringLiteral(s) => ("string", s.value.as_str().to_owned()),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() && t.quasis.len() == 1 => {
            let q = &t.quasis[0].value;
            let text = q
                .cooked
                .as_ref()
                .map(|c| c.as_str())
                .unwrap_or_else(|| q.raw.as_str());
            ("string", text.to_owned())
        }
        Expression::NumericLiteral(n) => {
            let text = n
                .raw
                .as_ref()
                .map(|r| r.as_str().to_owned())
                .unwrap_or_else(|| n.value.to_string());
            ("int", text)
        }
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::UnaryNegation => {
            if let Expression::NumericLiteral(n) = &u.argument {
                let raw = n
                    .raw
                    .as_ref()
                    .map(|r| r.as_str().to_owned())
                    .unwrap_or_else(|| n.value.to_string());
                ("int", format!("-{raw}"))
            } else {
                ("expr", slice_expr_text(expr, source))
            }
        }
        Expression::BooleanLiteral(b) => {
            ("bool", if b.value { "true" } else { "false" }.to_owned())
        }
        Expression::Identifier(id) => ("ident", id.name.as_str().to_owned()),
        Expression::StaticMemberExpression(m) => (
            "path",
            format!("{}.{}", expr_chain(&m.object), m.property.name.as_str()),
        ),
        _ => ("expr", slice_expr_text(expr, source)),
    }
}

impl<'a, 'b, 'n> Visit<'b> for TsVisitor<'a, 'n> {
    fn visit_import_declaration(&mut self, node: &ImportDeclaration<'b>) {
        let spec = node.source.value.as_str();
        let is_type_only = node.import_kind == ImportOrExportKind::Type
            || matches!(
                &node.specifiers,
                Some(specs)
                    if !specs.is_empty()
                        && specs.iter().all(|item| matches!(
                            item,
                            ImportDeclarationSpecifier::ImportSpecifier(s)
                                if s.import_kind == ImportOrExportKind::Type
                        ))
            );
        if is_type_only {
            self.type_only_imports.insert(spec.to_owned());
        } else {
            self.value_imports.insert(spec.to_owned());
        }
        self.facts.push(REL_IMPORT, || {
            vec![RawValue::str(self.rel_path), RawValue::str(spec)]
        });
        match &node.specifiers {
            Some(specs) if !specs.is_empty() => {
                for item in specs {
                    let sym = match item {
                        ImportDeclarationSpecifier::ImportSpecifier(s) => {
                            s.imported.name().as_str()
                        }
                        ImportDeclarationSpecifier::ImportDefaultSpecifier(_) => "default",
                        ImportDeclarationSpecifier::ImportNamespaceSpecifier(_) => "*",
                    };
                    self.facts.push(REL_IMPORT_SYMBOL, || {
                        vec![
                            RawValue::str(self.rel_path),
                            RawValue::str(spec),
                            RawValue::str(sym),
                        ]
                    });
                }
            }
            _ => {
                self.facts.push(REL_IMPORT_SYMBOL, || {
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::str(spec),
                        RawValue::str("*"),
                    ]
                });
            }
        }
        walk::walk_import_declaration(self, node);
    }

    fn visit_import_expression(&mut self, node: &ImportExpression<'b>) {
        if let Some(spec) = static_string_expr(&node.source) {
            self.value_imports.insert(spec.clone());
            self.facts.push(REL_IMPORT, || {
                vec![RawValue::str(self.rel_path), RawValue::str(spec)]
            });
        }
        walk::walk_import_expression(self, node);
    }

    fn visit_export_named_declaration(&mut self, node: &ExportNamedDeclaration<'b>) {
        if let Some(src) = &node.source {
            let spec = src.value.as_str();
            let is_type_only = node.export_kind == ImportOrExportKind::Type
                || (!node.specifiers.is_empty()
                    && node
                        .specifiers
                        .iter()
                        .all(|s| s.export_kind == ImportOrExportKind::Type));
            if is_type_only {
                self.type_only_imports.insert(spec.to_owned());
            } else {
                self.value_imports.insert(spec.to_owned());
            }
            self.facts.push(REL_IMPORT, || {
                vec![RawValue::str(self.rel_path), RawValue::str(spec)]
            });
            for s in &node.specifiers {
                let imported = s.local.name().as_str();
                self.facts.push(REL_IMPORT_SYMBOL, || {
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::str(spec),
                        RawValue::str(imported),
                    ]
                });
            }
        }
        for s in &node.specifiers {
            let exported = s.exported.name().as_str();
            self.push_export(s.span.start, exported, "reexport");
        }
        if let Some(decl) = &node.declaration {
            match decl {
                Declaration::FunctionDeclaration(f) => {
                    if let Some(id) = &f.id {
                        self.push_export(id.span.start, id.name.as_str(), "fn");
                    }
                }
                Declaration::ClassDeclaration(c) => {
                    if let Some(id) = &c.id {
                        self.push_export(id.span.start, id.name.as_str(), "type");
                    }
                }
                Declaration::TSInterfaceDeclaration(i) => {
                    self.push_export(i.id.span.start, i.id.name.as_str(), "type");
                }
                Declaration::TSTypeAliasDeclaration(t) => {
                    self.push_export(t.id.span.start, t.id.name.as_str(), "type");
                }
                Declaration::TSEnumDeclaration(e) => {
                    self.push_export(e.id.span.start, e.id.name.as_str(), "type");
                }
                Declaration::VariableDeclaration(v) => {
                    for d in &v.declarations {
                        if let BindingPatternKind::BindingIdentifier(id) = &d.id.kind {
                            let kind = if matches!(
                                d.init,
                                Some(
                                    Expression::ArrowFunctionExpression(_)
                                        | Expression::FunctionExpression(_)
                                )
                            ) {
                                "fn"
                            } else {
                                "const"
                            };
                            self.push_export(id.span.start, id.name.as_str(), kind);
                        }
                    }
                }
                _ => {}
            }
        }
        let prev = self.in_export;
        self.in_export = true;
        walk::walk_export_named_declaration(self, node);
        self.in_export = prev;
    }

    fn visit_export_default_declaration(&mut self, node: &ExportDefaultDeclaration<'b>) {
        let name = match &node.declaration {
            ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                f.id.as_ref()
                    .map(|id| id.name.as_str())
                    .unwrap_or("default")
            }
            ExportDefaultDeclarationKind::ClassDeclaration(c) => {
                c.id.as_ref()
                    .map(|id| id.name.as_str())
                    .unwrap_or("default")
            }
            _ => "default",
        };
        self.push_export(node.span.start, name, "default");
        let prev = self.in_export;
        self.in_export = true;
        walk::walk_export_default_declaration(self, node);
        self.in_export = prev;
    }

    fn visit_export_all_declaration(&mut self, node: &ExportAllDeclaration<'b>) {
        let spec = node.source.value.as_str();
        if node.export_kind == ImportOrExportKind::Type {
            self.type_only_imports.insert(spec.to_owned());
        } else {
            self.value_imports.insert(spec.to_owned());
        }
        self.facts.push(REL_IMPORT, || {
            vec![RawValue::str(self.rel_path), RawValue::str(spec)]
        });
        self.facts.push(REL_IMPORT_SYMBOL, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::str(spec),
                RawValue::str("*"),
            ]
        });
        let name = node
            .exported
            .as_ref()
            .map(|e| e.name().as_str())
            .unwrap_or("*");
        self.push_export(node.span.start, name, "reexport");
        walk::walk_export_all_declaration(self, node);
    }

    fn visit_function(&mut self, node: &Function<'b>, flags: oxc_syntax::scope::ScopeFlags) {
        let prev = self.current_fn.clone();
        let prev_owner = self.sites.owner;
        self.sites.owner = self.bound_owner(node.span.start);
        let prev_export = self.in_export;
        if let Some(id) = &node.id {
            let (line, col) = self.offset_line_col(id.span.start);
            let name = id.name.as_str().to_owned();
            let param_count =
                (node.params.items.len() + usize::from(node.params.rest.is_some())) as i64;
            let body_lines = self.span_lines(node.span.start, node.span.end);
            self.facts.push(REL_DEF, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(&name),
                ]
            });
            self.facts.push(REL_FN_META, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(&name),
                    RawValue::bool(node.r#async),
                    RawValue::bool(self.in_export),
                    RawValue::int(param_count),
                    RawValue::int(body_lines),
                ]
            });
            self.current_fn = Some(name);
            self.sites.owner = Some((line, col));
        }
        // Nested functions inside an exported function are not themselves exported.
        self.in_export = false;
        walk::walk_function(self, node, flags);
        self.in_export = prev_export;
        self.current_fn = prev;
        self.sites.owner = prev_owner;
    }

    fn visit_arrow_function_expression(&mut self, node: &ArrowFunctionExpression<'b>) {
        let previous = self.sites.owner;
        self.sites.owner = self.bound_owner(node.span.start);
        walk::walk_arrow_function_expression(self, node);
        self.sites.owner = previous;
    }

    fn visit_variable_declarator(&mut self, node: &VariableDeclarator<'b>) {
        let prev = self.current_fn.clone();
        let prev_bound = self.bound_site;
        let prev_export = self.in_export;
        if let BindingPatternKind::BindingIdentifier(id) = &node.id.kind {
            if let Some(init) = &node.init {
                match init {
                    Expression::ArrowFunctionExpression(arrow) => {
                        let (line, col) = self.offset_line_col(id.span.start);
                        let name = id.name.as_str().to_owned();
                        let param_count = (arrow.params.items.len()
                            + usize::from(arrow.params.rest.is_some()))
                            as i64;
                        let body_lines = self.span_lines(arrow.span.start, arrow.span.end);
                        self.facts.push(REL_DEF, || {
                            vec![
                                RawValue::str(self.rel_path),
                                RawValue::int(line),
                                RawValue::int(col),
                                RawValue::str(&name),
                            ]
                        });
                        self.facts.push(REL_FN_META, || {
                            vec![
                                RawValue::str(self.rel_path),
                                RawValue::int(line),
                                RawValue::int(col),
                                RawValue::str(&name),
                                RawValue::bool(arrow.r#async),
                                RawValue::bool(self.in_export),
                                RawValue::int(param_count),
                                RawValue::int(body_lines),
                            ]
                        });
                        self.current_fn = Some(name);
                        self.bound_site = Some((arrow.span.start, (line, col)));
                    }
                    Expression::FunctionExpression(func) => {
                        let (line, col) = self.offset_line_col(id.span.start);
                        let name = id.name.as_str().to_owned();
                        let param_count = (func.params.items.len()
                            + usize::from(func.params.rest.is_some()))
                            as i64;
                        let body_lines = self.span_lines(func.span.start, func.span.end);
                        self.facts.push(REL_DEF, || {
                            vec![
                                RawValue::str(self.rel_path),
                                RawValue::int(line),
                                RawValue::int(col),
                                RawValue::str(&name),
                            ]
                        });
                        self.facts.push(REL_FN_META, || {
                            vec![
                                RawValue::str(self.rel_path),
                                RawValue::int(line),
                                RawValue::int(col),
                                RawValue::str(&name),
                                RawValue::bool(func.r#async),
                                RawValue::bool(self.in_export),
                                RawValue::int(param_count),
                                RawValue::int(body_lines),
                            ]
                        });
                        self.current_fn = Some(name);
                        self.bound_site = Some((func.span.start, (line, col)));
                    }
                    _ => {}
                }
            }
        }
        self.in_export = false;
        walk::walk_variable_declarator(self, node);
        self.bound_site = prev_bound;
        self.in_export = prev_export;
        self.current_fn = prev;
    }

    fn visit_for_statement(&mut self, node: &ForStatement<'b>) {
        self.loop_depth += 1;
        self.push_loop_stmt(node.span.start, "for");
        walk::walk_for_statement(self, node);
        self.loop_depth -= 1;
    }

    fn visit_for_in_statement(&mut self, node: &ForInStatement<'b>) {
        self.loop_depth += 1;
        self.push_loop_stmt(node.span.start, "for");
        walk::walk_for_in_statement(self, node);
        self.loop_depth -= 1;
    }

    fn visit_for_of_statement(&mut self, node: &ForOfStatement<'b>) {
        self.loop_depth += 1;
        self.push_loop_stmt(node.span.start, "for");
        walk::walk_for_of_statement(self, node);
        self.loop_depth -= 1;
    }

    fn visit_while_statement(&mut self, node: &WhileStatement<'b>) {
        self.loop_depth += 1;
        self.push_loop_stmt(node.span.start, "while");
        walk::walk_while_statement(self, node);
        self.loop_depth -= 1;
    }

    fn visit_do_while_statement(&mut self, node: &DoWhileStatement<'b>) {
        self.loop_depth += 1;
        self.push_loop_stmt(node.span.start, "do_while");
        walk::walk_do_while_statement(self, node);
        self.loop_depth -= 1;
    }

    fn visit_await_expression(&mut self, node: &AwaitExpression<'b>) {
        if self.loop_depth > 0 {
            let (line, col) = self.offset_line_col(node.span.start);
            self.facts.push(REL_AWAIT_IN_LOOP, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::int(self.loop_depth),
                ]
            });
        }
        walk::walk_await_expression(self, node);
    }

    fn visit_new_expression(&mut self, node: &NewExpression<'b>) {
        if let Expression::Identifier(id) = &node.callee {
            let (line, col) = self.offset_line_col(node.span.start);
            let callee = format!("new {}", id.name.as_str());
            self.facts.push_call(&callee, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(&callee),
                    RawValue::bool(self.in_test),
                ]
            });
            self.push_loop_call(line, col, &callee);
        }
        walk::walk_new_expression(self, node);
    }

    fn visit_call_expression(&mut self, node: &CallExpression<'b>) {
        let (line, col) = self.offset_line_col(node.span.start);
        self.push_process_spawn(node.span.start);
        match &node.callee {
            _ if !self.needs_calls => {}
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                self.facts.push_call(name, || {
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::str(name),
                        RawValue::bool(self.in_test),
                    ]
                });
                self.sites
                    .push(self.facts, self.rel_path, (line, col), name);
                if let Some(caller) = &self.current_fn {
                    self.facts.push(REL_CALL_EDGE, || {
                        vec![RawValue::str(caller), RawValue::str(name)]
                    });
                }
                self.push_loop_call(line, col, name);
                if name == "xit" || name == "xdescribe" || name == "xtest" {
                    self.facts.push(REL_IGNORED_TEST, || {
                        vec![
                            RawValue::str(self.rel_path),
                            RawValue::int(line),
                            RawValue::int(col),
                            RawValue::str(name),
                        ]
                    });
                }
                self.push_call_args(line, col, name, &node.arguments);
            }
            Expression::StaticMemberExpression(member) => {
                let receiver = expr_chain(&member.object);
                let method = member.property.name.as_str();
                let full = format!("{receiver}.{method}");
                self.facts.push(REL_METHOD_CALL, || {
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::str(method),
                        RawValue::str(&receiver),
                        RawValue::bool(self.in_test),
                    ]
                });
                self.facts.push_call(&full, || {
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::str(&full),
                        RawValue::bool(self.in_test),
                    ]
                });
                self.sites
                    .push(self.facts, self.rel_path, (line, col), &full);
                if let Some(caller) = &self.current_fn {
                    self.facts.push(REL_CALL_EDGE, || {
                        vec![RawValue::str(caller), RawValue::str(&full)]
                    });
                }
                self.push_loop_call(line, col, &full);
                self.push_call_args(line, col, &full, &node.arguments);
            }
            _ => {}
        }
        let is_iterator_call = matches!(
            &node.callee,
            Expression::StaticMemberExpression(member)
                if is_ts_iterator_method(member.property.name.as_str())
        );
        if is_iterator_call {
            self.visit_expression(&node.callee);
            if let Some(type_params) = &node.type_parameters {
                self.visit_ts_type_parameter_instantiation(type_params);
            }
            for arg in &node.arguments {
                if let Some((start, is_async)) = arg.as_expression().and_then(ts_callback) {
                    let previous = self.bound_site;
                    if !is_async {
                        self.bound_site = self.sites.owner.map(|at| (start, at));
                    }
                    self.callback_loop_depth += 1;
                    self.visit_argument(arg);
                    self.callback_loop_depth -= 1;
                    self.bound_site = previous;
                } else {
                    self.visit_argument(arg);
                }
            }
        } else {
            walk::walk_call_expression(self, node);
        }
    }

    fn visit_method_definition(&mut self, node: &MethodDefinition<'b>) {
        let previous = self.bound_site;
        if node.key.static_name().as_deref() != Some("constructor") {
            let func = &node.value;
            self.member_function(&node.key, func.span, &func.params, func.r#async);
        }
        walk::walk_method_definition(self, node);
        self.bound_site = previous;
    }

    fn visit_property_definition(&mut self, node: &PropertyDefinition<'b>) {
        let previous = self.bound_site;
        match &node.value {
            Some(Expression::ArrowFunctionExpression(arrow)) => {
                self.member_function(&node.key, arrow.span, &arrow.params, arrow.r#async);
            }
            Some(Expression::FunctionExpression(func)) => {
                self.member_function(&node.key, func.span, &func.params, func.r#async);
            }
            _ => {}
        }
        walk::walk_property_definition(self, node);
        self.bound_site = previous;
    }

    fn visit_member_expression(&mut self, node: &MemberExpression<'b>) {
        match node {
            _ if !self.needs_members => {}
            MemberExpression::StaticMemberExpression(member) => {
                let receiver = expr_chain(&member.object);
                let prop = member.property.name.as_str();
                if receiver == "window" || receiver == "globalThis" {
                    let (line, col) = self.offset_line_col(member.span.start);
                    self.facts.push(REL_TS_GLOBAL_ACCESS, || {
                        vec![
                            RawValue::str(self.rel_path),
                            RawValue::int(line),
                            RawValue::int(col),
                            RawValue::str(format!("{receiver}.{prop}")),
                        ]
                    });
                }
                if is_ignored_test_member(&receiver, prop) {
                    let (line, col) = self.offset_line_col(member.span.start);
                    self.facts.push(REL_IGNORED_TEST, || {
                        vec![
                            RawValue::str(self.rel_path),
                            RawValue::int(line),
                            RawValue::int(col),
                            RawValue::str(format!("{receiver}.{prop}")),
                        ]
                    });
                }
            }
            MemberExpression::ComputedMemberExpression(member) => {
                if let Some(prop) = static_string_expr(&member.expression) {
                    let receiver = expr_chain(&member.object);
                    if is_ignored_test_member(&receiver, &prop) {
                        let (line, col) = self.offset_line_col(member.span.start);
                        self.facts.push(REL_IGNORED_TEST, || {
                            vec![
                                RawValue::str(self.rel_path),
                                RawValue::int(line),
                                RawValue::int(col),
                                RawValue::str(format!("{receiver}.{prop}")),
                            ]
                        });
                    }
                }
            }
            MemberExpression::PrivateFieldExpression(_) => {}
        }
        walk::walk_member_expression(self, node);
    }

    fn visit_jsx_opening_element(&mut self, node: &JSXOpeningElement<'b>) {
        let tag = jsx_tag_name(&node.name);
        for attr in &node.attributes {
            if let JSXAttributeItem::Attribute(a) = attr {
                let attr_name = match &a.name {
                    oxc_ast::ast::JSXAttributeName::Identifier(id) => id.name.as_str().to_owned(),
                    oxc_ast::ast::JSXAttributeName::NamespacedName(ns) => {
                        format!("{}:{}", ns.namespace.name, ns.property.name)
                    }
                };
                let value = match &a.value {
                    Some(JSXAttributeValue::StringLiteral(s)) => s.value.as_str().to_owned(),
                    Some(JSXAttributeValue::ExpressionContainer(_)) => "<expr>".into(),
                    _ => String::new(),
                };
                let (line, col) = self.offset_line_col(a.span.start);
                self.facts.push(REL_TS_JSX_ATTR, || {
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::str(&tag),
                        RawValue::str(&attr_name),
                        RawValue::str(value),
                    ]
                });
            }
        }
        walk::walk_jsx_opening_element(self, node);
    }

    fn visit_string_literal(&mut self, node: &StringLiteral<'b>) {
        if !self.facts.wants(REL_STRING_LIT) {
            return;
        }
        let (line, col) = self.offset_line_col(node.span.start);
        self.facts.push(REL_STRING_LIT, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(node.value.as_str()),
            ]
        });
    }

    fn visit_statement(&mut self, node: &Statement<'b>) {
        walk::walk_statement(self, node);
    }
}

mod process_spawn;
use process_spawn::collect_process_spawn_calls;

fn expr_chain(expr: &Expression<'_>) -> String {
    match expr {
        Expression::Identifier(id) => id.name.as_str().to_owned(),
        Expression::StaticMemberExpression(m) => {
            format!("{}.{}", expr_chain(&m.object), m.property.name)
        }
        Expression::ThisExpression(_) => "this".into(),
        _ => "<expr>".into(),
    }
}

fn jsx_tag_name(name: &JSXElementName<'_>) -> String {
    match name {
        JSXElementName::Identifier(id) => id.name.as_str().to_owned(),
        JSXElementName::IdentifierReference(id) => id.name.as_str().to_owned(),
        JSXElementName::NamespacedName(ns) => format!("{}:{}", ns.namespace.name, ns.property.name),
        JSXElementName::MemberExpression(m) => format!("{:?}", m.span()),
        JSXElementName::ThisExpression(_) => "this".into(),
    }
}

fn compute_line_starts(source: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (i, b) in source.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

fn is_ts_iterator_method(method: &str) -> bool {
    matches!(
        method,
        "forEach"
            | "map"
            | "flatMap"
            | "filter"
            | "reduce"
            | "reduceRight"
            | "some"
            | "every"
            | "find"
            | "findIndex"
            | "findLast"
            | "findLastIndex"
    )
}

fn ts_callback(expr: &Expression<'_>) -> Option<(u32, bool)> {
    match expr {
        Expression::ArrowFunctionExpression(f) => Some((f.span.start, f.r#async)),
        Expression::FunctionExpression(f) => Some((f.span.start, f.r#async)),
        Expression::ParenthesizedExpression(paren) => ts_callback(&paren.expression),
        _ => None,
    }
}

fn is_ts_test_path(rel_path: &str) -> bool {
    rel_path.contains(".test.")
        || rel_path.contains(".spec.")
        || rel_path.starts_with("tests/")
        || rel_path.contains("/tests/")
        || rel_path.contains("/__tests__/")
}

fn is_ignored_test_member(receiver: &str, prop: &str) -> bool {
    let root = receiver.split('.').next().unwrap_or(receiver);
    matches!(prop, "skip" | "fixme" | "todo")
        && matches!(
            root,
            "test" | "it" | "describe" | "suite" | "sharedTest" | "bench" | "context"
        )
}

fn extract_ts_comments_and_suppressions(rel_path: &str, source: &str, facts: &mut FactSink<'_>) {
    for (idx, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        let is_comment =
            trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*');
        if !is_comment {
            continue;
        }
        let line_no = (idx + 1) as i64;
        let col = (line.len() - line.trim_start().len() + 1) as i64;
        facts.push(REL_COMMENT, || {
            vec![
                RawValue::str(rel_path),
                RawValue::int(line_no),
                RawValue::int(col),
                RawValue::str(trimmed),
            ]
        });
        if trimmed.contains("eslint-disable")
            || trimmed.contains("oxlint-disable")
            || trimmed.contains("@ts-ignore")
            || trimmed.contains("@ts-expect-error")
            || trimmed.contains("@ts-nocheck")
        {
            facts.push(REL_SUPPRESSION, || {
                vec![
                    RawValue::str(rel_path),
                    RawValue::int(line_no),
                    RawValue::int(col),
                    RawValue::str(trimmed),
                ]
            });
        }
    }
}

#[cfg(test)]
mod tests;
