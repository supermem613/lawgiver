use lawgiver_core::extractor::{ExtractInput, Extractor};
use lawgiver_core::facts::{
    RawFact, RawValue, RelationDomain, REL_AWAIT_IN_LOOP, REL_CALL, REL_CALL_EDGE, REL_COMMENT,
    REL_DEF, REL_EXPORT, REL_FILE, REL_FN_META, REL_IGNORED_TEST, REL_IMPORT, REL_IMPORT_SYMBOL,
    REL_LINE_COUNT, REL_LOOP_CALL, REL_LOOP_STMT, REL_METHOD_CALL, REL_STRING_LIT,
    REL_SUPPRESSION, REL_TS_GLOBAL_ACCESS, REL_TS_JSX_ATTR,
};
use lawgiver_core::CoreError;
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    AwaitExpression, BindingPatternKind, CallExpression, Declaration, DoWhileStatement,
    ExportAllDeclaration, ExportDefaultDeclaration, ExportDefaultDeclarationKind,
    ExportNamedDeclaration, Expression, ForInStatement, ForOfStatement, ForStatement, Function,
    ImportDeclaration, ImportDeclarationSpecifier, JSXAttributeItem, JSXAttributeValue,
    JSXElementName, JSXOpeningElement, MemberExpression, NewExpression, Statement, StringLiteral,
    VariableDeclarator, WhileStatement,
};
use oxc_ast_visit::{walk, Visit};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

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
        "3"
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

        let mut visitor = TsVisitor {
            rel_path: input.rel_path,
            line_starts: &line_starts,
            facts: &mut facts,
            in_test: is_ts_test_path(input.rel_path),
            current_fn: None,
            loop_depth: 0,
            in_export: false,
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
                        ImportDeclarationSpecifier::ImportSpecifier(s) => s.imported.name().as_str(),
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
            ExportDefaultDeclarationKind::FunctionDeclaration(f) => f
                .id
                .as_ref()
                .map(|id| id.name.as_str())
                .unwrap_or("default"),
            ExportDefaultDeclarationKind::ClassDeclaration(c) => c
                .id
                .as_ref()
                .map(|id| id.name.as_str())
                .unwrap_or("default"),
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
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn extracts_ts_imports_suppressions_skips_globals_and_jsx() {
        let ext = TsExtractor::new();
        let src = r#"
import fs from "node:fs";
// eslint-disable-next-line no-console
export function View() {
  const api = window.api;
  fetch("https://example.com");
  return <Button className="bg-red-500 px-4">Click</Button>;
}
test.skip("broken", () => {});
"#;
        let facts = ext
            .extract(&ExtractInput {
                rel_path: "src/renderer/View.tsx",
                abs_path: Path::new("src/renderer/View.tsx"),
                source: src,
                content_hash: "h",
            })
            .expect("extract");

        let has_rel = |rel: &str| facts.iter().any(|f| f.relation == rel);
        assert!(has_rel(REL_IMPORT));
        assert!(has_rel(REL_SUPPRESSION));
        assert!(has_rel(REL_TS_GLOBAL_ACCESS));
        assert!(has_rel(REL_TS_JSX_ATTR));
        assert!(has_rel(REL_IGNORED_TEST));
        assert!(facts.iter().any(|f| {
            f.relation == REL_CALL
                && matches!(f.args.get(3), Some(RawValue::Str(s)) if s == "fetch")
        }));
    }
}
