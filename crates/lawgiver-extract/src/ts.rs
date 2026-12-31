use lawgiver_core::extractor::{ExtractInput, Extractor, FactSink, TestContextSites as Sites};
use lawgiver_core::facts::{
    RawValue, RelationDomain, REL_AWAIT_IN_LOOP, REL_CALL, REL_CALL_ARG, REL_CALL_EDGE,
    REL_CALL_SITE, REL_COMMENT, REL_DEF, REL_EXPORT, REL_FILE, REL_FN_META,
    REL_GLOBAL_OBJECT_MEMBER, REL_IGNORED_TEST, REL_IMPORT, REL_IMPORTED_CALL, REL_IMPORT_SITE,
    REL_IMPORT_SYMBOL, REL_IMPORT_TYPE, REL_JSX_ATTR, REL_JSX_SPREAD, REL_LINE_COUNT,
    REL_LITERAL_CONTEXT, REL_LOOP_CALL, REL_LOOP_STMT, REL_METHOD_CALL, REL_PROCESS_SPAWN,
    REL_STRING_LIT, REL_SUPPRESSION,
};
use lawgiver_core::CoreError;

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrowFunctionExpression, AssignmentExpression, AssignmentTarget,
    AssignmentTargetPropertyIdentifier, AwaitExpression, BindingIdentifier, BindingPatternKind,
    CallExpression, Class, Declaration, DoWhileStatement, ExportAllDeclaration,
    ExportDefaultDeclaration, ExportDefaultDeclarationKind, ExportNamedDeclaration, Expression,
    ForInStatement, ForOfStatement, ForStatement, ForStatementLeft, FormalParameters, Function,
    FunctionBody, ImportDeclaration, ImportDeclarationSpecifier, ImportExpression,
    ImportOrExportKind, JSXAttributeItem, JSXAttributeValue, JSXElementName, JSXOpeningElement,
    MemberExpression, MethodDefinition, NewExpression, ObjectProperty, PropertyDefinition,
    PropertyKind, SimpleAssignmentTarget, Statement, StringLiteral, TSEnumMemberName,
    TSImportEqualsDeclaration, TSImportType, TSInterfaceDeclaration, TSLiteral, TSModuleReference,
    TSType, TSTypeAliasDeclaration, TSTypeParameter, TemplateLiteral, UnaryOperator,
    VariableDeclarator, WhileStatement,
};
use oxc_ast_visit::{walk, Visit};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use oxc_syntax::number::NumberBase;
use oxc_syntax::scope::{ScopeFlags, ScopeId};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

mod imported_call;
mod source;
use imported_call::ImportedCalls;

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
                ".mts".into(),
                ".cts".into(),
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
                REL_IMPORT_SITE.into(),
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
                REL_JSX_ATTR.into(),
                REL_LITERAL_CONTEXT.into(),
                REL_JSX_SPREAD.into(),
                REL_GLOBAL_OBJECT_MEMBER.into(),
                REL_CALL_ARG.into(),
                REL_PROCESS_SPAWN.into(),
                REL_IMPORTED_CALL.into(),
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
        "24"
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

        let named = facts.wants(REL_IMPORTED_CALL);
        let dependencies = facts.wants_any(&[REL_IMPORT, REL_IMPORT_TYPE, REL_IMPORT_SITE]);
        let commonjs = dependencies && may_contain_require(input.source);
        // Traversal order must not depend on whether a law requests import facts.
        let node_factory = ImportedCalls::has_node_factory(&parsed.module_record);
        let created = dependencies && node_factory;
        let imports = if parsed.errors.is_empty() && (named || commonjs || created) {
            ImportedCalls::new(&parsed.module_record, named, commonjs, created)
        } else {
            None
        };
        let sites = crate::source::CallSites::new(facts);
        let contexts = crate::source::TestContexts::new(input.rel_path, facts);
        let needs_calls = sites.enabled
            || contexts.wants(Sites::CALLS.union(Sites::METHODS))
            || [
                REL_CALL,
                REL_METHOD_CALL,
                REL_CALL_EDGE,
                REL_LOOP_CALL,
                REL_CALL_ARG,
                REL_IGNORED_TEST,
            ]
            .into_iter()
            .any(|relation| facts.wants(relation));
        let needs_members = facts.wants(REL_GLOBAL_OBJECT_MEMBER) || facts.wants(REL_IGNORED_TEST);
        let needs_literal_context = facts.wants(REL_LITERAL_CONTEXT);
        let needs_jsx_spread = facts.wants(REL_JSX_SPREAD);
        let mut visitor = TsVisitor {
            rel_path: input.rel_path,
            source: input.source,
            line_starts: &line_starts,
            facts,
            in_test: is_ts_test_path(input.rel_path),
            current_fn: None,
            sites,
            contexts,
            bound_site: None,
            immediate_function: None,
            loop_depth: 0,
            callback_loop_depth: 0,
            in_export: false,
            process_calls,
            imports,
            node_factory,
            value_imports: BTreeSet::new(),
            type_only_imports: BTreeSet::new(),
            needs_calls,
            needs_members,
            needs_literal_context,
            needs_jsx_spread,
            literal_context_owner: BTreeMap::new(),
        };
        visitor.visit_program(&parsed.program);
        if let Some(imports) = visitor.imports.take() {
            imports.emit(&mut visitor);
        }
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
    contexts: crate::source::TestContexts<'a>,
    bound_site: Option<(u32, crate::source::Pos)>,
    immediate_function: Option<u32>,
    loop_depth: i64,
    callback_loop_depth: i64,
    in_export: bool,
    process_calls: BTreeMap<u32, (String, String)>,
    imports: Option<ImportedCalls<'a>>,
    node_factory: bool,
    value_imports: BTreeSet<String>,
    type_only_imports: BTreeSet<String>,
    // Building callee and receiver names allocates for every call and member expression.
    needs_calls: bool,
    needs_members: bool,
    needs_literal_context: bool,
    needs_jsx_spread: bool,
    literal_context_owner: BTreeMap<u32, (&'static str, String)>,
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

    fn map_direct_literal_expression(
        &mut self,
        expr: &Expression<'_>,
        owner: &'static str,
        name: &str,
    ) {
        let expr = expr.without_parentheses();
        if matches!(
            expr,
            Expression::StringLiteral(_) | Expression::TemplateLiteral(_)
        ) {
            self.literal_context_owner
                .insert(expr.span().start, (owner, name.to_owned()));
        }
    }

    fn take_literal_owner(&mut self, start: u32) -> (&'static str, String) {
        self.literal_context_owner
            .remove(&start)
            .unwrap_or_else(|| ("other", String::new()))
    }

    fn push_literal_context_at(
        &mut self,
        start: u32,
        kind: &str,
        owner: &str,
        name: &str,
        value: &str,
    ) {
        let (line, col) = self.offset_line_col(start);
        self.facts.push(REL_LITERAL_CONTEXT, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(kind),
                RawValue::str(owner),
                RawValue::str(name),
                RawValue::str(value),
            ]
        });
    }

    fn literal_call_name(&self, callee: &Expression<'_>) -> String {
        match callee.without_parentheses() {
            Expression::Identifier(id) => id.name.as_str().to_owned(),
            callee => {
                let Some((object, method)) = named_member(callee) else {
                    return String::new();
                };
                let mut full = expr_chain(object);
                full.push('.');
                full.push_str(method);
                full
            }
        }
    }

    fn push_def(&mut self, (line, col): crate::source::Pos, name: &str) {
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
        self.push_def((line, col), name.as_ref());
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

    fn with_function_loops(&mut self, immediate: bool, walk: impl FnOnce(&mut Self)) {
        let outer = (self.loop_depth, self.callback_loop_depth);
        // Only the callee or iterator argument runs here, not functions it returns.
        if !immediate {
            (self.loop_depth, self.callback_loop_depth) = (0, 0);
        }
        walk(self);
        (self.loop_depth, self.callback_loop_depth) = outer;
    }

    fn with_callee(&mut self, callee: &Expression<'_>, walk: impl FnOnce(&mut Self)) {
        let previous = self.immediate_function;
        if self.loop_depth != 0 || self.callback_loop_depth != 0 {
            self.immediate_function = ts_callback(callee).map(|(start, _)| start);
        }
        walk(self);
        self.immediate_function = previous;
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

    fn visit_loader_iteration<'b: 'a>(
        &mut self,
        scope: &Cell<Option<ScopeId>>,
        left: &ForStatementLeft<'b>,
        right: &Expression<'b>,
        body: &Statement<'b>,
    ) {
        // Oxc walks the target first. The iterable is read before the loop writes it.
        self.enter_scope(ScopeFlags::empty(), scope);
        self.visit_expression(right);
        self.visit_for_statement_left(left);
        if let (Some(imports), ForStatementLeft::VariableDeclaration(decl)) =
            (&mut self.imports, left)
        {
            if decl.kind.is_var() {
                for item in &decl.declarations {
                    for id in item.id.get_binding_identifiers() {
                        imports.write(id.name.as_str());
                    }
                }
            }
        }
        self.visit_statement(body);
        self.leave_scope();
    }

    fn push_import(&mut self, spec: &str, type_only: bool, offset: u32) {
        if self.facts.wants(REL_IMPORT_TYPE) {
            if type_only {
                self.type_only_imports.insert(spec.to_owned());
            } else {
                self.value_imports.insert(spec.to_owned());
            }
        }
        self.facts.push(REL_IMPORT, || {
            vec![RawValue::str(self.rel_path), RawValue::str(spec)]
        });
        if self.facts.wants(REL_IMPORT_SITE) {
            let (line, col) = self.offset_line_col(offset);
            self.facts.push(REL_IMPORT_SITE, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(spec),
                    RawValue::str(if type_only { "type" } else { "value" }),
                ]
            });
        }
    }

    fn push_namespace_import(&mut self, spec: &str, kind: ImportOrExportKind, offset: u32) {
        self.push_import(spec, kind == ImportOrExportKind::Type, offset);
        self.facts.push(REL_IMPORT_SYMBOL, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::str(spec),
                RawValue::str("*"),
            ]
        });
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
        if !self.facts.wants(REL_CALL_ARG) {
            return;
        }
        for (idx, arg) in args.iter().enumerate() {
            let (kind, text) = classify_ts_call_arg(arg, self.source);
            self.facts.push(REL_CALL_ARG, || {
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

    fn push_member(&mut self, node: &MemberExpression<'_>) {
        let Some(prop) = member_name(node) else {
            return;
        };
        let (relation, receiver) = match node.object() {
            Expression::Identifier(id) if matches!(id.name.as_str(), "window" | "globalThis") => (
                REL_GLOBAL_OBJECT_MEMBER,
                std::borrow::Cow::Borrowed(id.name.as_str()),
            ),
            object
                if matches!(prop, "skip" | "fixme" | "todo")
                    && self.facts.wants(REL_IGNORED_TEST) =>
            {
                let receiver = expr_chain(object);
                if !is_test_receiver(&receiver) {
                    return;
                }
                (REL_IGNORED_TEST, std::borrow::Cow::Owned(receiver))
            }
            _ => return,
        };
        let (line, col) = self.offset_line_col(node.span().start);
        self.facts.push(relation, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(format!("{receiver}.{prop}")),
            ]
        });
    }
}

fn may_contain_require(source: &str) -> bool {
    // Oxc decodes Unicode escapes in identifiers.
    source.contains("require") || source.contains("\\u")
}

fn static_string_expr<'a>(expr: &Expression<'a>) -> Option<&'a str> {
    match expr.without_parentheses() {
        Expression::StringLiteral(s) => Some(s.value.as_str()),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() && t.quasis.len() == 1 => {
            let q = &t.quasis[0].value;
            Some(q.cooked.unwrap_or(q.raw).as_str())
        }
        _ => None,
    }
}

fn member_name<'a>(member: &MemberExpression<'a>) -> Option<&'a str> {
    match member {
        MemberExpression::StaticMemberExpression(m) => Some(m.property.name.as_str()),
        // A single key such as "ipcMain.handle" must not become two path segments.
        MemberExpression::ComputedMemberExpression(m) => static_string_expr(&m.expression)
            .filter(|name| oxc_syntax::identifier::is_identifier_name(name)),
        MemberExpression::PrivateFieldExpression(_) => None,
    }
}

fn named_member<'e, 'a>(expr: &'e Expression<'a>) -> Option<(&'e Expression<'a>, &'a str)> {
    let member = expr.as_member_expression()?;
    Some((member.object(), member_name(member)?))
}

fn arg_path(expr: &Expression<'_>) -> Option<String> {
    match expr.without_parentheses() {
        Expression::Identifier(id) => Some(id.name.to_string()),
        Expression::ThisExpression(_) => Some("this".into()),
        expr => {
            let (object, name) = named_member(expr)?;
            let mut path = arg_path(object)?;
            path.push('.');
            path.push_str(name);
            Some(path)
        }
    }
}

fn classify_ts_call_arg(arg: &Argument<'_>, source: &str) -> (&'static str, String) {
    let Some(expr) = arg.as_expression() else {
        return crate::source::call_arg_expr(arg.span().source_text(source));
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
            // Oxc also uses Decimal for exponent literals with no decimal point.
            if n.base == NumberBase::Float
                || (n.base == NumberBase::Decimal && text.contains(['e', 'E']))
            {
                crate::source::call_arg_expr(&text)
            } else {
                ("int", text)
            }
        }
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::UnaryNegation => {
            let arg = u.argument.without_parentheses();
            if matches!(arg, Expression::NumericLiteral(_)) {
                if let ("int", text) = classify_ts_expr_arg(arg, source) {
                    return ("int", format!("-{text}"));
                }
            }
            crate::source::call_arg_expr(expr.span().source_text(source))
        }
        Expression::BooleanLiteral(b) => {
            ("bool", if b.value { "true" } else { "false" }.to_owned())
        }
        Expression::Identifier(id) => ("ident", id.name.as_str().to_owned()),
        Expression::ThisExpression(_) => ("ident", "this".into()),
        _ => match arg_path(expr) {
            Some(path) => ("path", path),
            None => crate::source::call_arg_expr(expr.span().source_text(source)),
        },
    }
}

impl<'a, 'b: 'a, 'n> Visit<'b> for TsVisitor<'a, 'n> {
    fn enter_scope(&mut self, flags: ScopeFlags, _: &Cell<Option<ScopeId>>) {
        if let Some(imports) = &mut self.imports {
            imports.enter(flags);
        }
    }

    fn leave_scope(&mut self) {
        if let Some(imports) = &mut self.imports {
            imports.leave();
        }
    }

    fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'b>) {
        if let Some(imports) = &mut self.imports {
            imports.bind(id, false);
        }
    }

    fn visit_assignment_expression(&mut self, node: &AssignmentExpression<'b>) {
        // The value is read before writing an identifier or unpacking a pattern.
        let writes_loader = match &node.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                self.node_factory || id.name == "require"
            }
            AssignmentTarget::ObjectAssignmentTarget(_)
            | AssignmentTarget::ArrayAssignmentTarget(_) => {
                self.node_factory || may_contain_require(node.left.span().source_text(self.source))
            }
            _ => false,
        };
        if writes_loader {
            self.visit_expression(&node.right);
            self.visit_assignment_target(&node.left);
        } else {
            walk::walk_assignment_expression(self, node);
        }
    }

    fn visit_simple_assignment_target(&mut self, node: &SimpleAssignmentTarget<'b>) {
        if let Some(imports) = &mut self.imports {
            if let SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = node {
                imports.write(id.name.as_str());
            }
        }
        walk::walk_simple_assignment_target(self, node);
    }

    fn visit_assignment_target_property_identifier(
        &mut self,
        node: &AssignmentTargetPropertyIdentifier<'b>,
    ) {
        if let Some(imports) = &mut self.imports {
            imports.write(node.binding.name.as_str());
        }
        walk::walk_assignment_target_property_identifier(self, node);
    }

    fn visit_ts_type_parameter(&mut self, node: &TSTypeParameter<'b>) {
        if let Some(imports) = &mut self.imports {
            imports.type_name(&node.name);
        }
        walk::walk_ts_type_parameter(self, node);
    }

    fn visit_ts_type_alias_declaration(&mut self, node: &TSTypeAliasDeclaration<'b>) {
        if let Some(imports) = &mut self.imports {
            imports.type_name(&node.id);
        }
        walk::walk_ts_type_alias_declaration(self, node);
    }

    fn visit_ts_interface_declaration(&mut self, node: &TSInterfaceDeclaration<'b>) {
        if let Some(imports) = &mut self.imports {
            imports.type_name(&node.id);
        }
        walk::walk_ts_interface_declaration(self, node);
    }

    fn visit_ts_enum_member_name(&mut self, node: &TSEnumMemberName<'b>) {
        if let Some(imports) = &mut self.imports {
            imports.shadow(node.static_name().as_str(), false);
        }
        walk::walk_ts_enum_member_name(self, node);
    }

    fn visit_class(&mut self, node: &Class<'b>) {
        // Oxc visits the name before entering the class. Expression names are private.
        if self.imports.is_some() && node.is_expression() && node.id.is_some() {
            self.enter_scope(ScopeFlags::empty(), &node.scope_id);
            walk::walk_class(self, node);
            self.leave_scope();
        } else {
            walk::walk_class(self, node);
        }
    }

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
        self.push_import(spec, is_type_only, node.span.start);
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
        // ModuleRecord already distinguishes value imports from type-only aliases.
        let imports = self.imports.take();
        walk::walk_import_declaration(self, node);
        self.imports = imports;
    }

    fn visit_ts_import_equals_declaration(&mut self, node: &TSImportEqualsDeclaration<'b>) {
        if let TSModuleReference::ExternalModuleReference(module) = &node.module_reference {
            self.push_namespace_import(
                module.expression.value.as_str(),
                node.import_kind,
                node.span.start,
            );
        }
        if node.import_kind == ImportOrExportKind::Type {
            if let Some(imports) = &mut self.imports {
                imports.type_name(&node.id);
            }
        }
        walk::walk_ts_import_equals_declaration(self, node);
    }

    fn visit_ts_import_type(&mut self, node: &TSImportType<'b>) {
        if let TSType::TSLiteralType(literal) = &node.parameter {
            let spec = match &literal.literal {
                TSLiteral::StringLiteral(s) => Some(s.value),
                TSLiteral::TemplateLiteral(t) if t.is_no_substitution_template() => t.quasi(),
                _ => None,
            };
            if let Some(spec) = spec {
                self.push_import(spec.as_str(), true, node.span.start);
            }
        }
        walk::walk_ts_import_type(self, node);
    }

    fn visit_import_expression(&mut self, node: &ImportExpression<'b>) {
        if let Some(spec) = static_string_expr(&node.source) {
            self.push_import(spec, false, node.span.start);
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
            self.push_import(spec, is_type_only, node.span.start);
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
        self.push_namespace_import(
            node.source.value.as_str(),
            node.export_kind,
            node.span.start,
        );
        let name = node
            .exported
            .as_ref()
            .map(|e| e.name().as_str())
            .unwrap_or("*");
        self.push_export(node.span.start, name, "reexport");
        walk::walk_export_all_declaration(self, node);
    }

    fn visit_function(&mut self, node: &Function<'b>, flags: ScopeFlags) {
        let prev = self.current_fn.clone();
        let prev_owner = self.sites.owner;
        self.sites.owner = self.bound_owner(node.span.start);
        let prev_export = self.in_export;
        if let Some(id) = &node.id {
            // Oxc visits the name inside the function, but a declaration also binds outside it.
            if node.is_declaration() {
                if let Some(imports) = &mut self.imports {
                    imports.bind(id, false);
                }
            }
            let (line, col) = self.offset_line_col(id.span.start);
            let name = id.name.as_str().to_owned();
            let param_count =
                (node.params.items.len() + usize::from(node.params.rest.is_some())) as i64;
            let body_lines = self.span_lines(node.span.start, node.span.end);
            self.push_def((line, col), &name);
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
        let immediate = !node.generator && self.immediate_function == Some(node.span.start);
        self.with_function_loops(immediate, |v| walk::walk_function(v, node, flags));
        self.in_export = prev_export;
        self.current_fn = prev;
        self.sites.owner = prev_owner;
    }

    fn visit_formal_parameters(&mut self, node: &FormalParameters<'b>) {
        // A type signature names parameters but does not bind them in the enclosing scope.
        if node.kind.is_signature() {
            let imports = self.imports.take();
            walk::walk_formal_parameters(self, node);
            self.imports = imports;
        } else {
            walk::walk_formal_parameters(self, node);
        }
    }

    fn visit_function_body(&mut self, node: &FunctionBody<'b>) {
        // Body declarations, including hoisted var, cannot shadow parameter defaults.
        if let Some(imports) = &mut self.imports {
            imports.enter(ScopeFlags::Function);
        }
        walk::walk_function_body(self, node);
        if let Some(imports) = &mut self.imports {
            imports.leave();
        }
    }

    fn visit_arrow_function_expression(&mut self, node: &ArrowFunctionExpression<'b>) {
        let previous = self.sites.owner;
        self.sites.owner = self.bound_owner(node.span.start);
        let immediate = self.immediate_function == Some(node.span.start);
        self.with_function_loops(immediate, |v| walk::walk_arrow_function_expression(v, node));
        self.sites.owner = previous;
    }

    fn visit_variable_declarator(&mut self, node: &VariableDeclarator<'b>) {
        if let Some(imports) = &mut self.imports {
            if node.kind.is_var() {
                for id in node.id.get_binding_identifiers() {
                    imports.bind(id, true);
                }
            }
        }
        let prev = self.current_fn.clone();
        let prev_bound = self.bound_site;
        let prev_export = self.in_export;
        if let BindingPatternKind::BindingIdentifier(id) = &node.id.kind {
            if let Some(init) = &node.init {
                if self.needs_literal_context {
                    self.map_direct_literal_expression(init, "variable", id.name.as_str());
                }
                match init {
                    Expression::ArrowFunctionExpression(arrow) => {
                        let (line, col) = self.offset_line_col(id.span.start);
                        let name = id.name.as_str().to_owned();
                        let param_count = (arrow.params.items.len()
                            + usize::from(arrow.params.rest.is_some()))
                            as i64;
                        let body_lines = self.span_lines(arrow.span.start, arrow.span.end);
                        self.push_def((line, col), &name);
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
                        self.push_def((line, col), &name);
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
        if let Some(imports) = &mut self.imports {
            imports.declare_loader(node);
        }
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
        if self.node_factory {
            self.visit_loader_iteration(&node.scope_id, &node.left, &node.right, &node.body);
        } else {
            walk::walk_for_in_statement(self, node);
        }
        self.loop_depth -= 1;
    }

    fn visit_for_of_statement(&mut self, node: &ForOfStatement<'b>) {
        self.loop_depth += 1;
        self.push_loop_stmt(node.span.start, "for");
        if self.node_factory {
            self.visit_loader_iteration(&node.scope_id, &node.left, &node.right, &node.body);
        } else {
            walk::walk_for_of_statement(self, node);
        }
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
            self.contexts
                .push(self.facts, Sites::CALLS, (line, col), self.in_test);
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
        self.with_callee(&node.callee, |v| walk::walk_new_expression(v, node));
    }

    fn visit_call_expression(&mut self, node: &CallExpression<'b>) {
        let (line, col) = self.offset_line_col(node.span.start);
        if self.needs_literal_context {
            let call_name = self.literal_call_name(&node.callee);
            for argument in &node.arguments {
                if let Some(expression) = argument.as_expression() {
                    self.map_direct_literal_expression(expression, "call", &call_name);
                }
            }
        }
        if let Some(imports) = &mut self.imports {
            imports.call(node, (line, col));
        }
        self.push_process_spawn(node.span.start);
        let mut is_iterator_call = false;
        match &node.callee {
            callee if !self.needs_calls => {
                // Statement depth must not depend on whether a law also requests calls.
                is_iterator_call = self.loop_depth != 0
                    && named_member(callee)
                        .is_some_and(|(_, method)| is_ts_iterator_method(method));
            }
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                self.contexts
                    .push(self.facts, Sites::CALLS, (line, col), self.in_test);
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
            callee => {
                let Some((object, method)) = named_member(callee) else {
                    return self.with_callee(callee, |v| walk::walk_call_expression(v, node));
                };
                is_iterator_call = is_ts_iterator_method(method);
                let mut full = expr_chain(object);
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
                        RawValue::str(&full),
                        RawValue::bool(self.in_test),
                    ]
                });
                full.push('.');
                full.push_str(method);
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
        }
        if is_iterator_call {
            self.visit_expression(&node.callee);
            if let Some(type_params) = &node.type_parameters {
                self.visit_ts_type_parameter_instantiation(type_params);
            }
            for arg in &node.arguments {
                if let Some((start, inherit_owner)) = arg.as_expression().and_then(ts_callback) {
                    let previous = self.bound_site;
                    if inherit_owner {
                        self.bound_site = self.sites.owner.map(|at| (start, at));
                    }
                    let outer = self.immediate_function.replace(start);
                    self.callback_loop_depth += 1;
                    self.visit_argument(arg);
                    self.callback_loop_depth -= 1;
                    self.immediate_function = outer;
                    self.bound_site = previous;
                } else {
                    self.visit_argument(arg);
                }
            }
        } else {
            self.with_callee(&node.callee, |v| walk::walk_call_expression(v, node));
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
        if self.needs_literal_context {
            if let Some(value) = &node.value {
                let name = node.key.static_name();
                self.map_direct_literal_expression(
                    value,
                    "property",
                    name.as_deref().unwrap_or_default(),
                );
            }
        }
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
        if self.needs_members {
            self.push_member(node);
        }
        walk::walk_member_expression(self, node);
    }

    fn visit_object_property(&mut self, node: &ObjectProperty<'b>) {
        if self.needs_literal_context && node.kind == PropertyKind::Init {
            let name = node.key.static_name();
            self.map_direct_literal_expression(
                &node.value,
                "property",
                name.as_deref().unwrap_or_default(),
            );
        }
        walk::walk_object_property(self, node);
    }

    fn visit_jsx_opening_element(&mut self, node: &JSXOpeningElement<'b>) {
        if !self.facts.wants(REL_JSX_ATTR) && !self.needs_literal_context && !self.needs_jsx_spread
        {
            return walk::walk_jsx_opening_element(self, node);
        }
        let tag = jsx_tag_name(&node.name);
        for attr in &node.attributes {
            match attr {
                JSXAttributeItem::Attribute(a) => {
                    let attr_name = match &a.name {
                        oxc_ast::ast::JSXAttributeName::Identifier(id) => {
                            id.name.as_str().to_owned()
                        }
                        oxc_ast::ast::JSXAttributeName::NamespacedName(ns) => {
                            format!("{}:{}", ns.namespace.name, ns.property.name)
                        }
                    };
                    if self.needs_literal_context {
                        match &a.value {
                            Some(JSXAttributeValue::StringLiteral(s)) => {
                                self.literal_context_owner
                                    .insert(s.span.start, ("jsx_attr", attr_name.clone()));
                            }
                            Some(JSXAttributeValue::ExpressionContainer(container)) => {
                                if let Some(expression) = container.expression.as_expression() {
                                    self.map_direct_literal_expression(
                                        expression, "jsx_attr", &attr_name,
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                    if self.facts.wants(REL_JSX_ATTR) {
                        let value = match &a.value {
                            Some(JSXAttributeValue::StringLiteral(s)) => s.value.as_str(),
                            Some(JSXAttributeValue::ExpressionContainer(container)) => container
                                .expression
                                .as_expression()
                                .and_then(static_string_expr)
                                .unwrap_or("<expr>"),
                            _ => "",
                        };
                        let (line, col) = self.offset_line_col(a.span.start);
                        self.facts.push(REL_JSX_ATTR, || {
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
                JSXAttributeItem::SpreadAttribute(spread) => {
                    if self.needs_jsx_spread {
                        let (line, col) = self.offset_line_col(spread.span.start);
                        let component = node.name.span().source_text(self.source);
                        self.facts.push(REL_JSX_SPREAD, || {
                            vec![
                                RawValue::str(self.rel_path),
                                RawValue::int(line),
                                RawValue::int(col),
                                RawValue::str(component),
                            ]
                        });
                    }
                }
            }
        }
        walk::walk_jsx_opening_element(self, node);
    }

    fn visit_template_literal(&mut self, node: &TemplateLiteral<'b>) {
        if self.needs_literal_context {
            let (owner, name) = self.take_literal_owner(node.span.start);
            for quasi in &node.quasis {
                let value = quasi.value.cooked.unwrap_or(quasi.value.raw);
                if node.expressions.is_empty() {
                    self.push_literal_context_at(
                        node.span.start,
                        "template",
                        owner,
                        &name,
                        value.as_str(),
                    );
                } else if !value.is_empty() {
                    self.push_literal_context_at(
                        quasi.span.start,
                        "fragment",
                        owner,
                        &name,
                        value.as_str(),
                    );
                }
            }
        }
        walk::walk_template_literal(self, node);
    }

    fn visit_string_literal(&mut self, node: &StringLiteral<'b>) {
        if !self.contexts.wants(Sites::STRINGS)
            && !self.facts.wants(REL_STRING_LIT)
            && !self.needs_literal_context
        {
            return;
        }
        let (line, col) = self.offset_line_col(node.span.start);
        if self.needs_literal_context {
            let (owner, name) = self.take_literal_owner(node.span.start);
            self.push_literal_context_at(
                node.span.start,
                "string",
                owner,
                &name,
                node.value.as_str(),
            );
        }
        self.contexts
            .push(self.facts, Sites::STRINGS, (line, col), self.in_test);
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
        Expression::ThisExpression(_) => "this".into(),
        _ => {
            let Some((object, name)) = named_member(expr) else {
                return "<expr>".into();
            };
            let mut path = expr_chain(object);
            path.push('.');
            path.push_str(name);
            path
        }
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
    let (start, is_async) = match expr.get_inner_expression() {
        Expression::ArrowFunctionExpression(f) => (f.span.start, f.r#async),
        Expression::FunctionExpression(f) => (f.span.start, f.r#async),
        _ => return None,
    };
    // Type assertions do not defer execution. Keep call-site ownership limited to bare callbacks.
    let bare = matches!(
        expr.without_parentheses(),
        Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_)
    );
    Some((start, bare && !is_async))
}

fn is_ts_test_path(rel_path: &str) -> bool {
    rel_path.contains(".test.")
        || rel_path.contains(".spec.")
        || rel_path.starts_with("tests/")
        || rel_path.contains("/tests/")
        || rel_path.contains("/__tests__/")
}

fn is_test_receiver(receiver: &str) -> bool {
    let root = receiver.split('.').next().unwrap_or(receiver);
    matches!(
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
