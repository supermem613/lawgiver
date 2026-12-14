use lawgiver_core::extractor::{ExtractInput, Extractor};
use lawgiver_core::facts::{
    RawFact, RawValue, RelationDomain, REL_AWAIT_IN_LOOP, REL_CALL, REL_CALL_EDGE, REL_COMMENT,
    REL_DEF, REL_EXPORT, REL_FILE, REL_FN_META, REL_IGNORED_TEST, REL_IMPORT, REL_IMPORT_SYMBOL,
    REL_LINE_COUNT, REL_LOOP_CALL, REL_LOOP_STMT, REL_METHOD_CALL, REL_PROCESS_SPAWN,
    REL_STRING_LIT, REL_SUPPRESSION, REL_TS_GLOBAL_ACCESS, REL_TS_JSX_ATTR,
};
use lawgiver_core::CoreError;
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    ArrowFunctionExpression, AssignmentExpression, AssignmentTarget, AwaitExpression,
    BindingPattern, BindingPatternKind, BlockStatement, CallExpression, Declaration,
    DoWhileStatement, ExportAllDeclaration, ExportDefaultDeclaration, ExportDefaultDeclarationKind,
    ExportNamedDeclaration, Expression, ForInStatement, ForOfStatement, ForStatement, Function,
    ImportDeclaration, ImportDeclarationSpecifier, ImportOrExportKind, JSXAttributeItem,
    JSXAttributeValue, JSXElementName, JSXOpeningElement, MemberExpression, NewExpression, Program,
    SimpleAssignmentTarget, Statement, StringLiteral, UpdateExpression, VariableDeclarator,
    WhileStatement,
};
use oxc_ast_visit::{walk, Visit};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use std::collections::{BTreeMap, BTreeSet};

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
            emits: vec![
                REL_FILE.into(),
                REL_LINE_COUNT.into(),
                REL_DEF.into(),
                REL_CALL.into(),
                REL_METHOD_CALL.into(),
                REL_CALL_EDGE.into(),
                REL_IMPORT.into(),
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
                REL_PROCESS_SPAWN.into(),
            ],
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
        "4"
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

    fn extract(&self, input: &ExtractInput<'_>) -> Result<Vec<RawFact>, CoreError> {
        let mut facts = Vec::new();
        let line_count = input.source.lines().count() as i64;
        facts.push(RawFact::new(
            REL_FILE,
            vec![RawValue::str(input.rel_path), RawValue::str("ts")],
        ));
        facts.push(RawFact::new(
            REL_LINE_COUNT,
            vec![RawValue::str(input.rel_path), RawValue::int(line_count)],
        ));

        let line_starts = compute_line_starts(input.source);
        extract_ts_comments_and_suppressions(input.rel_path, input.source, &mut facts);

        let allocator = Allocator::default();
        let source_type = SourceType::from_path(input.rel_path).unwrap_or_default();
        let parsed = Parser::new(&allocator, input.source, source_type).parse();

        let process_calls = if parsed.errors.is_empty() {
            collect_process_spawn_calls(&parsed.program)
        } else {
            BTreeMap::new()
        };

        let mut visitor = TsVisitor {
            rel_path: input.rel_path,
            line_starts: &line_starts,
            facts: &mut facts,
            in_test: is_ts_test_path(input.rel_path),
            current_fn: None,
            loop_depth: 0,
            in_export: false,
            process_calls,
            process_spawn_offsets: BTreeSet::new(),
        };
        visitor.visit_program(&parsed.program);

        Ok(facts)
    }
}

struct TsVisitor<'a> {
    rel_path: &'a str,
    line_starts: &'a [usize],
    facts: &'a mut Vec<RawFact>,
    in_test: bool,
    current_fn: Option<String>,
    loop_depth: i64,
    in_export: bool,
    process_calls: BTreeMap<u32, (String, String)>,
    process_spawn_offsets: BTreeSet<u32>,
}

impl<'a> TsVisitor<'a> {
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

    fn push_process_spawn(&mut self, offset: u32) {
        if !self.process_spawn_offsets.insert(offset) {
            return;
        }
        if let Some((module, api)) = self.process_calls.get(&offset).cloned() {
            let (line, col) = self.offset_line_col(offset);
            self.facts.push(RawFact::new(
                REL_PROCESS_SPAWN,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(&module),
                    RawValue::str(&api),
                ],
            ));
        }
    }

    fn push_export(&mut self, offset: u32, name: &str, kind: &str) {
        let (line, col) = self.offset_line_col(offset);
        self.facts.push(RawFact::new(
            REL_EXPORT,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(name),
                RawValue::str(kind),
            ],
        ));
    }

    fn push_loop_stmt(&mut self, offset: u32, kind: &str) {
        let (line, col) = self.offset_line_col(offset);
        self.facts.push(RawFact::new(
            REL_LOOP_STMT,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::int(self.loop_depth),
                RawValue::str(kind),
            ],
        ));
    }

    fn push_loop_call(&mut self, line: i64, col: i64, callee: &str) {
        if self.loop_depth > 0 {
            self.facts.push(RawFact::new(
                REL_LOOP_CALL,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(callee),
                    RawValue::int(self.loop_depth),
                    RawValue::bool(self.in_test),
                ],
            ));
        }
    }
}

impl<'a, 'b> Visit<'b> for TsVisitor<'a> {
    fn visit_import_declaration(&mut self, node: &ImportDeclaration<'b>) {
        let spec = node.source.value.as_str();
        self.facts.push(RawFact::new(
            REL_IMPORT,
            vec![RawValue::str(self.rel_path), RawValue::str(spec)],
        ));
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
                    self.facts.push(RawFact::new(
                        REL_IMPORT_SYMBOL,
                        vec![
                            RawValue::str(self.rel_path),
                            RawValue::str(spec),
                            RawValue::str(sym),
                        ],
                    ));
                }
            }
            _ => {
                self.facts.push(RawFact::new(
                    REL_IMPORT_SYMBOL,
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::str(spec),
                        RawValue::str("*"),
                    ],
                ));
            }
        }
        walk::walk_import_declaration(self, node);
    }

    fn visit_export_named_declaration(&mut self, node: &ExportNamedDeclaration<'b>) {
        if let Some(src) = &node.source {
            let spec = src.value.as_str();
            self.facts.push(RawFact::new(
                REL_IMPORT,
                vec![RawValue::str(self.rel_path), RawValue::str(spec)],
            ));
            for s in &node.specifiers {
                let imported = s.local.name().as_str();
                self.facts.push(RawFact::new(
                    REL_IMPORT_SYMBOL,
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::str(spec),
                        RawValue::str(imported),
                    ],
                ));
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
        self.facts.push(RawFact::new(
            REL_IMPORT,
            vec![RawValue::str(self.rel_path), RawValue::str(spec)],
        ));
        self.facts.push(RawFact::new(
            REL_IMPORT_SYMBOL,
            vec![
                RawValue::str(self.rel_path),
                RawValue::str(spec),
                RawValue::str("*"),
            ],
        ));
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
        let prev_export = self.in_export;
        if let Some(id) = &node.id {
            let (line, col) = self.offset_line_col(id.span.start);
            let name = id.name.as_str().to_owned();
            let param_count =
                (node.params.items.len() + usize::from(node.params.rest.is_some())) as i64;
            let body_lines = self.span_lines(node.span.start, node.span.end);
            self.facts.push(RawFact::new(
                REL_DEF,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(&name),
                ],
            ));
            self.facts.push(RawFact::new(
                REL_FN_META,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(&name),
                    RawValue::bool(node.r#async),
                    RawValue::bool(self.in_export),
                    RawValue::int(param_count),
                    RawValue::int(body_lines),
                ],
            ));
            self.current_fn = Some(name);
        }
        // Nested functions inside an exported function are not themselves exported.
        self.in_export = false;
        walk::walk_function(self, node, flags);
        self.in_export = prev_export;
        self.current_fn = prev;
    }

    fn visit_variable_declarator(&mut self, node: &VariableDeclarator<'b>) {
        let prev = self.current_fn.clone();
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
                        self.facts.push(RawFact::new(
                            REL_DEF,
                            vec![
                                RawValue::str(self.rel_path),
                                RawValue::int(line),
                                RawValue::int(col),
                                RawValue::str(&name),
                            ],
                        ));
                        self.facts.push(RawFact::new(
                            REL_FN_META,
                            vec![
                                RawValue::str(self.rel_path),
                                RawValue::int(line),
                                RawValue::int(col),
                                RawValue::str(&name),
                                RawValue::bool(arrow.r#async),
                                RawValue::bool(self.in_export),
                                RawValue::int(param_count),
                                RawValue::int(body_lines),
                            ],
                        ));
                        self.current_fn = Some(name);
                    }
                    Expression::FunctionExpression(func) => {
                        let (line, col) = self.offset_line_col(id.span.start);
                        let name = id.name.as_str().to_owned();
                        let param_count = (func.params.items.len()
                            + usize::from(func.params.rest.is_some()))
                            as i64;
                        let body_lines = self.span_lines(func.span.start, func.span.end);
                        self.facts.push(RawFact::new(
                            REL_DEF,
                            vec![
                                RawValue::str(self.rel_path),
                                RawValue::int(line),
                                RawValue::int(col),
                                RawValue::str(&name),
                            ],
                        ));
                        self.facts.push(RawFact::new(
                            REL_FN_META,
                            vec![
                                RawValue::str(self.rel_path),
                                RawValue::int(line),
                                RawValue::int(col),
                                RawValue::str(&name),
                                RawValue::bool(func.r#async),
                                RawValue::bool(self.in_export),
                                RawValue::int(param_count),
                                RawValue::int(body_lines),
                            ],
                        ));
                        self.current_fn = Some(name);
                    }
                    _ => {}
                }
            }
        }
        self.in_export = false;
        walk::walk_variable_declarator(self, node);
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
            self.facts.push(RawFact::new(
                REL_AWAIT_IN_LOOP,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::int(self.loop_depth),
                ],
            ));
        }
        walk::walk_await_expression(self, node);
    }

    fn visit_new_expression(&mut self, node: &NewExpression<'b>) {
        if let Expression::Identifier(id) = &node.callee {
            let (line, col) = self.offset_line_col(node.span.start);
            let callee = format!("new {}", id.name.as_str());
            self.facts.push(RawFact::new(
                REL_CALL,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(&callee),
                    RawValue::bool(self.in_test),
                ],
            ));
            self.push_loop_call(line, col, &callee);
        }
        walk::walk_new_expression(self, node);
    }

    fn visit_call_expression(&mut self, node: &CallExpression<'b>) {
        let (line, col) = self.offset_line_col(node.span.start);
        self.push_process_spawn(node.span.start);
        match &node.callee {
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                self.facts.push(RawFact::new(
                    REL_CALL,
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::str(name),
                        RawValue::bool(self.in_test),
                    ],
                ));
                if let Some(caller) = &self.current_fn {
                    self.facts.push(RawFact::new(
                        REL_CALL_EDGE,
                        vec![RawValue::str(caller), RawValue::str(name)],
                    ));
                }
                self.push_loop_call(line, col, name);
                if name == "xit" || name == "xdescribe" || name == "xtest" {
                    self.facts.push(RawFact::new(
                        REL_IGNORED_TEST,
                        vec![
                            RawValue::str(self.rel_path),
                            RawValue::int(line),
                            RawValue::int(col),
                            RawValue::str(name),
                        ],
                    ));
                }
            }
            Expression::StaticMemberExpression(member) => {
                let receiver = expr_chain(&member.object);
                let method = member.property.name.as_str();
                let full = format!("{receiver}.{method}");
                self.facts.push(RawFact::new(
                    REL_METHOD_CALL,
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::str(method),
                        RawValue::str(&receiver),
                        RawValue::bool(self.in_test),
                    ],
                ));
                self.facts.push(RawFact::new(
                    REL_CALL,
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::str(&full),
                        RawValue::bool(self.in_test),
                    ],
                ));
                if let Some(caller) = &self.current_fn {
                    self.facts.push(RawFact::new(
                        REL_CALL_EDGE,
                        vec![RawValue::str(caller), RawValue::str(&full)],
                    ));
                }
                self.push_loop_call(line, col, &full);
                if matches!(method, "skip" | "fixme" | "todo")
                    && matches!(receiver.as_str(), "test" | "it" | "describe" | "suite")
                {
                    self.facts.push(RawFact::new(
                        REL_IGNORED_TEST,
                        vec![
                            RawValue::str(self.rel_path),
                            RawValue::int(line),
                            RawValue::int(col),
                            RawValue::str(&full),
                        ],
                    ));
                }
            }
            _ => {}
        }
        walk::walk_call_expression(self, node);
    }

    fn visit_member_expression(&mut self, node: &MemberExpression<'b>) {
        if let MemberExpression::StaticMemberExpression(member) = node {
            let receiver = expr_chain(&member.object);
            let prop = member.property.name.as_str();
            if receiver == "window" || receiver == "globalThis" {
                let (line, col) = self.offset_line_col(member.span.start);
                self.facts.push(RawFact::new(
                    REL_TS_GLOBAL_ACCESS,
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::str(format!("{receiver}.{prop}")),
                    ],
                ));
            }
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
                self.facts.push(RawFact::new(
                    REL_TS_JSX_ATTR,
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::str(&tag),
                        RawValue::str(&attr_name),
                        RawValue::str(value),
                    ],
                ));
            }
        }
        walk::walk_jsx_opening_element(self, node);
    }

    fn visit_string_literal(&mut self, node: &StringLiteral<'b>) {
        let (line, col) = self.offset_line_col(node.span.start);
        self.facts.push(RawFact::new(
            REL_STRING_LIT,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(node.value.as_str()),
            ],
        ));
    }

    fn visit_statement(&mut self, node: &Statement<'b>) {
        walk::walk_statement(self, node);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProcessBinding {
    Namespace { invalid_apis: BTreeSet<String> },
    Api(String),
    Shadow,
    Ambiguous,
}

#[derive(Debug, Default)]
struct ProcessScope {
    bindings: BTreeMap<String, ProcessBinding>,
}

impl ProcessScope {
    fn bind(&mut self, name: &str, binding: ProcessBinding) {
        match self.bindings.get(name).cloned() {
            None => {
                self.bindings.insert(name.to_owned(), binding);
            }
            Some(existing) => {
                if existing != binding {
                    self.bindings
                        .insert(name.to_owned(), ProcessBinding::Ambiguous);
                }
            }
        }
    }
}

struct ProcessSpawnCollector {
    scopes: Vec<ProcessScope>,
    calls: BTreeMap<u32, (String, String)>,
    require_reassigned: bool,
}

impl ProcessSpawnCollector {
    fn new() -> Self {
        Self {
            scopes: vec![ProcessScope::default()],
            calls: BTreeMap::new(),
            require_reassigned: false,
        }
    }

    fn push_scope(&mut self) {
        self.scopes.push(ProcessScope::default());
    }

    fn pop_scope(&mut self) {
        if self.scopes.len() > 1 {
            self.scopes.pop();
        }
    }

    fn bind(&mut self, name: &str, binding: ProcessBinding) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.bind(name, binding);
        }
    }

    fn lookup(&self, name: &str) -> Option<ProcessBinding> {
        for scope in self.scopes.iter().rev() {
            if let Some(binding) = scope.bindings.get(name) {
                return Some(binding.clone());
            }
        }
        None
    }

    fn reassign(&mut self, name: &str) {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(binding) = scope.bindings.get_mut(name) {
                *binding = ProcessBinding::Ambiguous;
                return;
            }
        }
    }

    fn reassign_member(&mut self, object: &str, api: &str) {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(binding) = scope.bindings.get_mut(object) {
                if let ProcessBinding::Namespace { invalid_apis } = binding {
                    invalid_apis.insert(api.to_owned());
                }
                return;
            }
        }
    }

    fn reassign_assignment_target(&mut self, target: &AssignmentTarget<'_>) {
        match target {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                if id.name.as_str() == "require" {
                    self.require_reassigned = true;
                } else {
                    self.reassign(id.name.as_str());
                }
            }
            AssignmentTarget::StaticMemberExpression(member) => {
                if let Expression::Identifier(object) = member.object.without_parentheses() {
                    let api = member.property.name.as_str();
                    if is_process_api(api) {
                        self.reassign_member(object.name.as_str(), api);
                    }
                }
            }
            AssignmentTarget::ComputedMemberExpression(member) => {
                if let Expression::Identifier(object) = member.object.without_parentheses() {
                    if let Some(api) = member.static_property_name() {
                        if is_process_api(api.as_ref()) {
                            self.reassign_member(object.name.as_str(), api.as_ref());
                        }
                    } else {
                        self.reassign(object.name.as_str());
                    }
                }
            }
            AssignmentTarget::ArrayAssignmentTarget(array) => {
                for element in (&array.elements).into_iter().flatten() {
                    if let Some(id) = element.identifier() {
                        if id.name.as_str() == "require" {
                            self.require_reassigned = true;
                        } else {
                            self.reassign(id.name.as_str());
                        }
                    }
                }
                if let Some(rest) = &array.rest {
                    self.reassign_assignment_target(&rest.target);
                }
            }
            AssignmentTarget::ObjectAssignmentTarget(object) => {
                for prop in &object.properties {
                    match prop {
                        oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(
                            prop,
                        ) => {
                            if prop.binding.name.as_str() == "require" {
                                self.require_reassigned = true;
                            } else {
                                self.reassign(prop.binding.name.as_str());
                            }
                        }
                        oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyProperty(
                            prop,
                        ) => {
                            if let Some(id) = prop.binding.identifier() {
                                if id.name.as_str() == "require" {
                                    self.require_reassigned = true;
                                } else {
                                    self.reassign(id.name.as_str());
                                }
                            }
                        }
                    }
                }
                if let Some(rest) = &object.rest {
                    self.reassign_assignment_target(&rest.target);
                }
            }
            _ => {}
        }
    }

    fn require_resolved(&self) -> bool {
        if self.require_reassigned {
            return false;
        }
        self.lookup("require").is_none()
    }

    fn exact_require_module(&self, expr: &Expression<'_>) -> Option<&'static str> {
        match expr.without_parentheses() {
            Expression::CallExpression(call) => {
                let literal = call.common_js_require()?;
                canonical_child_process_module(literal.value.as_str())
            }
            _ => None,
        }
    }

    fn import_is_type_only(&self, node: &ImportDeclaration<'_>) -> bool {
        node.import_kind == ImportOrExportKind::Type
    }

    fn binding_names_from_formal_parameters(&mut self, node: &Function<'_>) {
        if let Some(id) = &node.id {
            self.bind(id.name.as_str(), ProcessBinding::Shadow);
        }
        for param in &node.params.items {
            self.bind_names_shadow(&param.pattern);
        }
        if let Some(rest) = &node.params.rest {
            self.bind_names_shadow(&rest.argument);
        }
    }

    fn binding_names_from_arrow_parameters(&mut self, node: &ArrowFunctionExpression<'_>) {
        for param in &node.params.items {
            self.bind_names_shadow(&param.pattern);
        }
        if let Some(rest) = &node.params.rest {
            self.bind_names_shadow(&rest.argument);
        }
    }

    fn bind_names_shadow(&mut self, pattern: &BindingPattern<'_>) {
        match &pattern.kind {
            BindingPatternKind::BindingIdentifier(id) => {
                self.bind(id.name.as_str(), ProcessBinding::Shadow);
            }
            BindingPatternKind::AssignmentPattern(assignment) => {
                self.bind_names_shadow(&assignment.left);
            }
            BindingPatternKind::ObjectPattern(object) => {
                for prop in &object.properties {
                    self.bind_names_shadow(&prop.value);
                }
                if let Some(rest) = &object.rest {
                    self.bind_names_shadow(&rest.argument);
                }
            }
            BindingPatternKind::ArrayPattern(array) => {
                for element in (&array.elements).into_iter().flatten() {
                    self.bind_names_shadow(element);
                }
                if let Some(rest) = &array.rest {
                    self.bind_names_shadow(&rest.argument);
                }
            }
        }
    }

    fn bind_names_from_require_object_pattern(
        &mut self,
        pattern: &oxc_ast::ast::ObjectPattern<'_>,
    ) {
        for prop in &pattern.properties {
            if let Some(key) = prop.key.static_name() {
                if is_process_api(key.as_ref()) {
                    match &prop.value.kind {
                        BindingPatternKind::BindingIdentifier(id) => {
                            self.bind(
                                id.name.as_str(),
                                ProcessBinding::Api(key.as_ref().to_owned()),
                            );
                        }
                        BindingPatternKind::AssignmentPattern(assignment) => {
                            if let BindingPatternKind::BindingIdentifier(id) = &assignment.left.kind
                            {
                                self.bind(
                                    id.name.as_str(),
                                    ProcessBinding::Api(key.as_ref().to_owned()),
                                );
                            } else {
                                self.bind_names_shadow(&assignment.left);
                            }
                        }
                        _ => self.bind_names_shadow(&prop.value),
                    }
                } else {
                    self.bind_names_shadow(&prop.value);
                }
            } else {
                self.bind_names_shadow(&prop.value);
            }
        }
        if let Some(rest) = &pattern.rest {
            self.bind_names_shadow(&rest.argument);
        }
    }
}

fn canonical_child_process_module(text: &str) -> Option<&'static str> {
    match text {
        "child_process" | "node:child_process" => Some("child_process"),
        _ => None,
    }
}

fn is_process_api(name: &str) -> bool {
    matches!(
        name,
        "spawn" | "spawnSync" | "exec" | "execSync" | "execFile" | "execFileSync" | "fork"
    )
}

impl<'b> Visit<'b> for ProcessSpawnCollector {
    fn visit_program(&mut self, node: &Program<'b>) {
        walk::walk_program(self, node);
    }

    fn visit_import_declaration(&mut self, node: &ImportDeclaration<'b>) {
        let spec = node.source.value.as_str();
        let canonical = canonical_child_process_module(spec);
        if !self.import_is_type_only(node) {
            if let Some(specs) = &node.specifiers {
                for item in specs {
                    match item {
                        ImportDeclarationSpecifier::ImportSpecifier(s) => {
                            let local = s.local.name.as_str();
                            let imported = s.imported.name().as_str();
                            if canonical.is_some()
                                && s.import_kind == ImportOrExportKind::Value
                                && is_process_api(imported)
                            {
                                self.bind(local, ProcessBinding::Api(imported.to_owned()));
                            } else {
                                self.bind(local, ProcessBinding::Shadow);
                            }
                        }
                        ImportDeclarationSpecifier::ImportDefaultSpecifier(s) => {
                            let local = s.local.name.as_str();
                            if canonical.is_some() {
                                self.bind(
                                    local,
                                    ProcessBinding::Namespace {
                                        invalid_apis: BTreeSet::new(),
                                    },
                                );
                            } else {
                                self.bind(local, ProcessBinding::Shadow);
                            }
                        }
                        ImportDeclarationSpecifier::ImportNamespaceSpecifier(s) => {
                            let local = s.local.name.as_str();
                            if canonical.is_some() {
                                self.bind(
                                    local,
                                    ProcessBinding::Namespace {
                                        invalid_apis: BTreeSet::new(),
                                    },
                                );
                            } else {
                                self.bind(local, ProcessBinding::Shadow);
                            }
                        }
                    }
                }
            }
        }
        walk::walk_import_declaration(self, node);
    }

    fn visit_function(&mut self, node: &Function<'b>, flags: oxc_syntax::scope::ScopeFlags) {
        self.push_scope();
        self.binding_names_from_formal_parameters(node);
        walk::walk_function(self, node, flags);
        self.pop_scope();
    }

    fn visit_arrow_function_expression(&mut self, node: &ArrowFunctionExpression<'b>) {
        self.push_scope();
        self.binding_names_from_arrow_parameters(node);
        walk::walk_arrow_function_expression(self, node);
        self.pop_scope();
    }

    fn visit_block_statement(&mut self, node: &BlockStatement<'b>) {
        self.push_scope();
        walk::walk_block_statement(self, node);
        self.pop_scope();
    }

    fn visit_variable_declarator(&mut self, node: &VariableDeclarator<'b>) {
        match &node.id.kind {
            BindingPatternKind::BindingIdentifier(id) => {
                let name = id.name.as_str();
                if let Some(init) = &node.init {
                    if self.exact_require_module(init).is_some() {
                        if self.require_resolved() {
                            self.bind(
                                name,
                                ProcessBinding::Namespace {
                                    invalid_apis: BTreeSet::new(),
                                },
                            );
                        } else {
                            self.bind(name, ProcessBinding::Shadow);
                        }
                    } else {
                        self.bind(name, ProcessBinding::Shadow);
                    }
                } else {
                    self.bind(name, ProcessBinding::Shadow);
                }
            }
            BindingPatternKind::ObjectPattern(object) => {
                if let Some(init) = &node.init {
                    if self.exact_require_module(init).is_some() && self.require_resolved() {
                        self.bind_names_from_require_object_pattern(object);
                    } else {
                        self.bind_names_shadow(&node.id);
                    }
                } else {
                    self.bind_names_shadow(&node.id);
                }
            }
            BindingPatternKind::ArrayPattern(_) => {
                self.bind_names_shadow(&node.id);
            }
            BindingPatternKind::AssignmentPattern(_) => {
                self.bind_names_shadow(&node.id);
            }
        }
        walk::walk_variable_declarator(self, node);
    }

    fn visit_assignment_expression(&mut self, node: &AssignmentExpression<'b>) {
        self.reassign_assignment_target(&node.left);
        walk::walk_assignment_expression(self, node);
    }

    fn visit_update_expression(&mut self, node: &UpdateExpression<'b>) {
        match &node.argument {
            SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                if id.name.as_str() == "require" {
                    self.require_reassigned = true;
                } else {
                    self.reassign(id.name.as_str());
                }
            }
            SimpleAssignmentTarget::StaticMemberExpression(member) => {
                if let Expression::Identifier(object) = member.object.without_parentheses() {
                    let api = member.property.name.as_str();
                    if is_process_api(api) {
                        self.reassign_member(object.name.as_str(), api);
                    }
                }
            }
            SimpleAssignmentTarget::ComputedMemberExpression(member) => {
                if let Expression::Identifier(object) = member.object.without_parentheses() {
                    if let Some(api) = member.static_property_name() {
                        if is_process_api(api.as_ref()) {
                            self.reassign_member(object.name.as_str(), api.as_ref());
                        }
                    } else {
                        self.reassign(object.name.as_str());
                    }
                }
            }
            _ => {}
        }
        walk::walk_update_expression(self, node);
    }

    fn visit_call_expression(&mut self, node: &CallExpression<'b>) {
        match &node.callee {
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                if let Some(ProcessBinding::Api(api)) = self.lookup(name) {
                    self.calls
                        .insert(node.span.start, ("child_process".to_owned(), api));
                }
            }
            Expression::StaticMemberExpression(member) => {
                let api = member.property.name.as_str();
                if !is_process_api(api) {
                    walk::walk_call_expression(self, node);
                    return;
                }
                match &member.object {
                    Expression::Identifier(id) => {
                        let name = id.name.as_str();
                        if let Some(ProcessBinding::Namespace { invalid_apis }) = self.lookup(name)
                        {
                            if !invalid_apis.contains(api) {
                                self.calls.insert(
                                    node.span.start,
                                    ("child_process".to_owned(), api.to_owned()),
                                );
                            }
                        }
                    }
                    Expression::CallExpression(require_call) => {
                        if let Some(literal) = require_call.common_js_require() {
                            if let Some(module) =
                                canonical_child_process_module(literal.value.as_str())
                            {
                                if self.require_resolved() {
                                    self.calls.insert(
                                        node.span.start,
                                        (module.to_owned(), api.to_owned()),
                                    );
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        walk::walk_call_expression(self, node);
    }
}

fn collect_process_spawn_calls(program: &Program<'_>) -> BTreeMap<u32, (String, String)> {
    let mut collector = ProcessSpawnCollector::new();
    collector.visit_program(program);
    collector.calls
}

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

fn is_ts_test_path(rel_path: &str) -> bool {
    rel_path.contains(".test.")
        || rel_path.contains(".spec.")
        || rel_path.starts_with("tests/")
        || rel_path.contains("/tests/")
        || rel_path.contains("/__tests__/")
}

fn extract_ts_comments_and_suppressions(rel_path: &str, source: &str, facts: &mut Vec<RawFact>) {
    for (idx, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        let is_comment =
            trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*');
        if !is_comment {
            continue;
        }
        let line_no = (idx + 1) as i64;
        let col = (line.len() - line.trim_start().len() + 1) as i64;
        facts.push(RawFact::new(
            REL_COMMENT,
            vec![
                RawValue::str(rel_path),
                RawValue::int(line_no),
                RawValue::int(col),
                RawValue::str(trimmed),
            ],
        ));
        if trimmed.contains("eslint-disable")
            || trimmed.contains("oxlint-disable")
            || trimmed.contains("@ts-ignore")
            || trimmed.contains("@ts-expect-error")
            || trimmed.contains("@ts-nocheck")
        {
            facts.push(RawFact::new(
                REL_SUPPRESSION,
                vec![
                    RawValue::str(rel_path),
                    RawValue::int(line_no),
                    RawValue::int(col),
                    RawValue::str(trimmed),
                ],
            ));
        }
    }
}

#[cfg(test)]
mod tests;
