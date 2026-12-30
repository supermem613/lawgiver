use std::collections::HashSet;

use oxc_ast::ast::*;
use oxc_ast_visit::{walk, Visit};
use oxc_span::GetSpan;
use oxc_syntax::scope::ScopeFlags;

use crate::source::{Body, Control, Demand, Pos, Reference, Step, Symbol, Unit};

pub(super) fn collect(program: &Program<'_>, file: &str, lines: &[usize], demand: Demand) -> Unit {
    let mut syntax = Syntax {
        lines,
        demand,
        unit: Unit::default(),
        owner: None,
        in_body: false,
        module: matches!(
            file.rsplit_once('.'),
            Some((_, "mjs" | "cjs" | "mts" | "cts"))
        ),
        exporting: false,
        aliases: HashSet::new(),
        eval_count: 0,
        receiver: String::new(),
    };
    // A later export list can expose an earlier declaration under another name.
    if demand.symbols {
        for stmt in &program.body {
            match stmt {
                Statement::ExportNamedDeclaration(export) => {
                    syntax.module = true;
                    if export.source.is_none() {
                        for spec in &export.specifiers {
                            syntax.aliases.insert(spec.local.name().to_string());
                        }
                    }
                }
                Statement::ExportDefaultDeclaration(export) => {
                    syntax.module = true;
                    if let ExportDefaultDeclarationKind::Identifier(id) = &export.declaration {
                        syntax.aliases.insert(id.name.to_string());
                    }
                }
                Statement::ImportDeclaration(_) | Statement::ExportAllDeclaration(_) => {
                    syntax.module = true
                }
                _ => {}
            }
        }
    }
    syntax.visit_program(program);
    syntax.unit
}

struct Syntax<'a> {
    lines: &'a [usize],
    demand: Demand,
    unit: Unit,
    owner: Option<Pos>,
    in_body: bool,
    module: bool,
    exporting: bool,
    aliases: HashSet<String>,
    eval_count: usize,
    receiver: String,
}

fn pos(lines: &[usize], offset: u32) -> Pos {
    let offset = offset as usize;
    let line = lines.partition_point(|&start| start <= offset);
    (line as i64, (offset - lines[line - 1] + 1) as i64)
}

impl Syntax<'_> {
    fn declare(&mut self, id: &BindingIdentifier<'_>, kind: &'static str) {
        let at = pos(self.lines, id.span.start);
        let exported =
            self.exporting || (self.owner.is_none() && self.aliases.contains(id.name.as_str()));
        let access = if exported {
            "public"
        } else if self.module || self.in_body || self.owner.is_some() {
            "private"
        } else {
            "unknown"
        };
        if self.demand.symbols {
            self.unit.symbols.push(Symbol {
                at,
                name: id.name.to_string(),
                receiver: String::new(),
                kind,
                access,
                exported,
            });
        }
        self.owner = Some(at);
    }

    fn body(&mut self, body: &FunctionBody<'_>, prior_eval_count: usize) {
        if self.demand.bodies() {
            let mut lower = Lower {
                lines: self.lines,
                locals: self.demand.locals,
                incomplete: self.eval_count != prior_eval_count,
            };
            let steps = lower.sequence(&body.statements);
            self.unit.bodies.push(Body {
                at: pos(self.lines, body.span.start),
                steps,
                incomplete: lower.incomplete,
            });
        }
    }

    fn reference(&mut self, offset: u32, name: &str) {
        self.member(offset, name, false);
    }

    fn member(&mut self, offset: u32, name: &str, current: bool) {
        if self.demand.references {
            self.unit.references.push(Reference {
                owner: self.owner,
                at: pos(self.lines, offset),
                name: name.into(),
                receiver: if current {
                    self.receiver.clone()
                } else {
                    String::new()
                },
            });
        }
    }
}

impl<'a> Visit<'a> for Syntax<'_> {
    fn visit_export_named_declaration(&mut self, node: &ExportNamedDeclaration<'a>) {
        self.exporting = true;
        walk::walk_export_named_declaration(self, node);
        self.exporting = false;
    }

    fn visit_export_default_declaration(&mut self, node: &ExportDefaultDeclaration<'a>) {
        self.exporting = true;
        walk::walk_export_default_declaration(self, node);
        self.exporting = false;
    }

    fn visit_function(&mut self, node: &Function<'a>, flags: ScopeFlags) {
        let saved = (self.owner, self.exporting);
        let prior_eval_count = self.eval_count;
        if node.body.is_some() {
            if let Some(id) = &node.id {
                if node.r#type == FunctionType::FunctionDeclaration {
                    self.declare(id, "fn");
                }
            }
            self.exporting = false;
        }
        walk::walk_function(self, node, flags);
        if let Some(body) = &node.body {
            self.body(body, prior_eval_count);
        }
        (self.owner, self.exporting) = saved;
    }

    fn visit_arrow_function_expression(&mut self, node: &ArrowFunctionExpression<'a>) {
        let saved = std::mem::take(&mut self.exporting);
        let prior_eval_count = self.eval_count;
        walk::walk_arrow_function_expression(self, node);
        self.body(&node.body, prior_eval_count);
        self.exporting = saved;
    }

    fn visit_function_body(&mut self, body: &FunctionBody<'a>) {
        let saved = std::mem::replace(&mut self.in_body, true);
        walk::walk_function_body(self, body);
        self.in_body = saved;
    }

    fn visit_binding_property(&mut self, node: &BindingProperty<'a>) {
        if let Some(key) = node.key.static_name() {
            self.reference(node.key.span().start, &key);
        } else {
            self.unit.incomplete = true;
        }
        walk::walk_binding_property(self, node);
    }

    fn visit_variable_declarator(&mut self, node: &VariableDeclarator<'a>) {
        let saved = self.owner;
        if !self.in_body
            && saved.is_none()
            && matches!(
                node.init,
                Some(Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_))
            )
        {
            if let BindingPatternKind::BindingIdentifier(id) = &node.id.kind {
                self.declare(id, "fn");
            }
        }
        walk::walk_variable_declarator(self, node);
        self.owner = saved;
    }

    fn visit_class(&mut self, node: &Class<'a>) {
        let saved = (self.owner, self.exporting);
        let receiver = std::mem::take(&mut self.receiver);
        if let Some(id) = &node.id {
            if self.demand.symbols || self.demand.references {
                self.receiver = id.name.to_string();
            }
            if node.r#type == ClassType::ClassDeclaration
                && !node.declare
                && node.decorators.is_empty()
            {
                self.declare(id, "type");
            }
        }
        self.exporting = false;
        walk::walk_class(self, node);
        self.receiver = receiver;
        (self.owner, self.exporting) = saved;
    }

    fn visit_method_definition(&mut self, node: &MethodDefinition<'a>) {
        let saved = self.owner;
        if (self.demand.symbols || self.demand.references)
            && node.kind == MethodDefinitionKind::Method
            && !node.computed
            && node.decorators.is_empty()
            && node.value.body.is_some()
        {
            let private = matches!(node.key, PropertyKey::PrivateIdentifier(_))
                || node.accessibility == Some(TSAccessibility::Private);
            let name = match &node.key {
                PropertyKey::PrivateIdentifier(id) => Some(id.name.to_string()),
                _ => node.key.static_name().map(|n| n.into_owned()),
            };
            if let Some(name) = name {
                let at = pos(self.lines, node.key.span().start);
                if self.demand.symbols {
                    self.unit.symbols.push(Symbol {
                        at,
                        name,
                        receiver: self.receiver.clone(),
                        kind: "fn",
                        access: if private { "private" } else { "public" },
                        exported: false,
                    });
                }
                self.owner = Some(at);
            }
        }
        walk::walk_method_definition(self, node);
        self.owner = saved;
    }

    fn visit_identifier_reference(&mut self, node: &IdentifierReference<'a>) {
        self.reference(node.span.start, node.name.as_str());
        if node.name == "eval" {
            self.unit.incomplete = true;
            self.eval_count += 1;
        }
    }

    fn visit_member_expression(&mut self, node: &MemberExpression<'a>) {
        let current = matches!(node.object(), Expression::ThisExpression(_));
        match node {
            MemberExpression::StaticMemberExpression(m) => {
                self.member(m.property.span.start, m.property.name.as_str(), current)
            }
            MemberExpression::PrivateFieldExpression(m) => {
                self.member(m.field.span.start, m.field.name.as_str(), current)
            }
            MemberExpression::ComputedMemberExpression(m) => match &m.expression {
                Expression::StringLiteral(s) => {
                    self.member(s.span.start, s.value.as_str(), current)
                }
                _ => self.unit.incomplete = true,
            },
        }
        walk::walk_member_expression(self, node);
    }

    fn visit_argument(&mut self, node: &Argument<'a>) {
        if let Argument::StringLiteral(s) = node {
            self.reference(s.span.start, s.value.as_str());
        }
        walk::walk_argument(self, node);
    }
}

struct Lower<'a> {
    lines: &'a [usize],
    locals: bool,
    incomplete: bool,
}

fn condition(expr: &Expression<'_>) -> Option<bool> {
    match expr.without_parentheses() {
        Expression::BooleanLiteral(b) => Some(b.value),
        _ => None,
    }
}

impl Lower<'_> {
    fn sequence(&mut self, statements: &[Statement<'_>]) -> Vec<Step> {
        // Hoisted functions can capture a binding before its declaration in source order.
        self.incomplete |= statements
            .iter()
            .any(|s| matches!(s, Statement::FunctionDeclaration(_)));
        statements
            .iter()
            .filter(|s| {
                !matches!(
                    s,
                    Statement::EmptyStatement(_) | Statement::FunctionDeclaration(_)
                )
            })
            .map(|s| self.statement(s))
            .collect()
    }

    fn branch(&mut self, stmt: &Statement<'_>) -> Vec<Step> {
        match stmt {
            Statement::BlockStatement(b) => self.sequence(&b.body),
            _ => vec![self.statement(stmt)],
        }
    }

    fn iteration(
        &mut self,
        left: &ForStatementLeft<'_>,
        right: &Expression<'_>,
        body: &Statement<'_>,
        uses: &mut Uses<'_>,
    ) {
        let ForStatementLeft::VariableDeclaration(decl) = left else {
            self.incomplete = true;
            return;
        };
        if !matches!(
            decl.kind,
            VariableDeclarationKind::Let | VariableDeclarationKind::Const
        ) || decl.declarations.len() != 1
        {
            self.incomplete = true;
            return;
        }
        let BindingPatternKind::BindingIdentifier(id) = &decl.declarations[0].id.kind else {
            self.incomplete = true;
            return;
        };
        if self.locals {
            uses.visit_expression(right);
            uses.step
                .binds
                .push((id.name.to_string(), pos(self.lines, id.span.start), true));
        }
        uses.step.control = Control::Loop(None, self.branch(body));
    }

    fn statement(&mut self, stmt: &Statement<'_>) -> Step {
        let mut step = Step {
            at: pos(self.lines, stmt.span().start),
            ..Default::default()
        };
        let mut uses = Uses {
            step: &mut step,
            capture: false,
        };
        match stmt {
            Statement::VariableDeclaration(v) => {
                if !matches!(
                    v.kind,
                    VariableDeclarationKind::Let | VariableDeclarationKind::Const
                ) || v.declarations.len() != 1
                {
                    self.incomplete = true;
                } else if self.locals {
                    for decl in &v.declarations {
                        for id in decl.id.get_binding_identifiers() {
                            uses.step.binds.push((
                                id.name.to_string(),
                                pos(self.lines, id.span.start),
                                decl.init.is_some(),
                            ));
                        }
                        uses.visit_binding_pattern(&decl.id);
                        if let Some(init) = &decl.init {
                            uses.visit_expression(init);
                        }
                    }
                }
            }
            Statement::ExpressionStatement(s) if self.locals => {
                if let Expression::AssignmentExpression(a) = &s.expression {
                    if let AssignmentTarget::AssignmentTargetIdentifier(id) = &a.left {
                        if a.operator == oxc_syntax::operator::AssignmentOperator::Assign {
                            uses.step
                                .writes
                                .push((id.name.to_string(), pos(self.lines, id.span.start)));
                            uses.visit_expression(&a.right);
                        } else {
                            uses.visit_expression(&s.expression);
                        }
                    } else {
                        uses.visit_expression(&s.expression);
                    }
                } else {
                    uses.visit_expression(&s.expression);
                }
            }
            Statement::ExpressionStatement(_) => {}
            Statement::ReturnStatement(_) | Statement::ThrowStatement(_) => {
                if self.locals {
                    uses.visit_statement(stmt);
                }
                uses.step.control = Control::Exit;
            }
            Statement::IfStatement(s) => {
                if self.locals {
                    uses.visit_expression(&s.test);
                }
                uses.step.control = Control::Branch(
                    condition(&s.test),
                    self.branch(&s.consequent),
                    s.alternate
                        .as_ref()
                        .map(|a| self.branch(a))
                        .unwrap_or_default(),
                );
            }
            Statement::WhileStatement(s) => {
                if self.locals {
                    uses.visit_expression(&s.test);
                }
                uses.step.control = Control::Loop(condition(&s.test), self.branch(&s.body));
            }
            Statement::ForOfStatement(s) => {
                self.iteration(&s.left, &s.right, &s.body, &mut uses);
            }
            Statement::ForInStatement(s) => {
                self.iteration(&s.left, &s.right, &s.body, &mut uses);
            }
            Statement::ForStatement(s) => {
                self.incomplete |= matches!(s.init, Some(ForStatementInit::VariableDeclaration(_)));
                if self.locals {
                    if let Some(init) = &s.init {
                        uses.visit_for_statement_init(init);
                    }
                    if let Some(test) = &s.test {
                        uses.visit_expression(test);
                    }
                    if let Some(update) = &s.update {
                        uses.visit_expression(update);
                    }
                }
                uses.step.control = Control::Loop(
                    s.test.as_ref().map_or(Some(true), condition),
                    self.branch(&s.body),
                );
            }
            Statement::BlockStatement(b) => {
                uses.step.control = Control::Block(self.sequence(&b.body))
            }
            Statement::ContinueStatement(s) if s.label.is_none() => {
                uses.step.control = Control::Continue
            }
            Statement::BreakStatement(s) if s.label.is_none() => uses.step.control = Control::Break,
            _ => self.incomplete = true,
        }
        step
    }
}

struct Uses<'a> {
    step: &'a mut Step,
    capture: bool,
}

impl<'a> Visit<'a> for Uses<'_> {
    fn visit_identifier_reference(&mut self, node: &IdentifierReference<'a>) {
        if self.capture {
            self.step.escapes.push(node.name.to_string());
        } else {
            self.step.reads.push(node.name.to_string());
        }
    }

    fn visit_function(&mut self, node: &Function<'a>, flags: ScopeFlags) {
        let saved = std::mem::replace(&mut self.capture, true);
        walk::walk_function(self, node, flags);
        self.capture = saved;
    }

    fn visit_arrow_function_expression(&mut self, node: &ArrowFunctionExpression<'a>) {
        let saved = std::mem::replace(&mut self.capture, true);
        walk::walk_arrow_function_expression(self, node);
        self.capture = saved;
    }
}
