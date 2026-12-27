use tree_sitter::Node;

use super::pos;
use crate::source::{Body, Control, Demand, Pos, Reference, Step, Symbol, Unit};

pub(super) fn collect(root: Node<'_>, source: &str, demand: Demand, lang: &str) -> Unit {
    let mut unit = Unit::default();
    if root.has_error() {
        unit.incomplete = true;
    } else {
        Syntax {
            source,
            lang,
            demand,
        }
        .walk(root, None, "public", "", &mut unit);
    }
    unit
}

struct Syntax<'a> {
    source: &'a str,
    lang: &'a str,
    demand: Demand,
}

fn identifier(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "identifier" | "field_identifier" | "type_identifier" | "operator_identifier"
    )
}

fn declarator(mut node: Node<'_>) -> Option<Node<'_>> {
    while !identifier(node) {
        node = node.child_by_field_name("declarator")?;
    }
    Some(node)
}

fn block(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "block" | "compound_statement" | "indented_block"
    )
}

impl<'a> Syntax<'a> {
    fn text(&self, node: Node<'_>) -> &'a str {
        &self.source[node.byte_range()]
    }

    fn name(&self, node: Node<'_>) -> &'a str {
        let raw = self.text(node);
        match self.lang {
            "csharp" => raw.strip_prefix('@').unwrap_or(raw),
            "scala" => raw
                .strip_prefix('`')
                .and_then(|s| s.strip_suffix('`'))
                .unwrap_or(raw),
            _ => raw,
        }
    }

    fn access(&self, node: Node<'_>, inherited: &'static str) -> &'static str {
        let mut access = inherited;
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            match child.kind() {
                "attribute_list"
                | "attribute_specifier"
                | "annotation"
                | "virtual"
                | "explicit_interface_specifier" => return "unknown",
                "modifier" | "modifiers" | "storage_class_specifier" | "access_modifier" => {
                    for word in self.text(child).split_whitespace() {
                        match word {
                            "private" => access = "private",
                            "public" => access = "public",
                            "protected" | "internal" => return "restricted",
                            "implicit" | "override" | "virtual" | "extern" | "partial" => {
                                return "unknown"
                            }
                            "static"
                                if matches!(self.lang, "c" | "cpp")
                                    && node
                                        .parent()
                                        .is_some_and(|p| p.kind() != "field_declaration_list") =>
                            {
                                access = "private"
                            }
                            _ if word.starts_with("private[") => return "restricted",
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        access
    }

    fn walk(
        &self,
        node: Node<'_>,
        mut owner: Option<Pos>,
        inherited: &'static str,
        receiver: &'a str,
        unit: &mut Unit,
    ) {
        let kind = match node.kind() {
            "function_definition" | "method_declaration" | "local_function_statement" => Some("fn"),
            "class_specifier" | "struct_specifier" | "union_specifier" | "enum_specifier"
                if node.child_by_field_name("body").is_some() =>
            {
                Some("type")
            }
            "class_declaration" | "record_declaration" | "struct_declaration"
            | "enum_declaration" | "class_definition" | "object_definition"
            | "trait_definition" | "enum_definition" => Some("type"),
            "preproc_if" | "preproc_ifdef" | "preproc_def" | "preproc_function_def" => {
                unit.incomplete = true;
                return;
            }
            _ => None,
        };
        let mut name = None;
        let mut container = receiver;
        if let Some(kind) = kind {
            name = node
                .child_by_field_name("name")
                .or_else(|| declarator(node));
            if let Some(ident) = name {
                let at = pos(ident);
                owner = Some(at);
                if kind == "type" {
                    container = self.name(ident);
                }
                if self.demand.symbols {
                    let access = match (self.lang, kind) {
                        ("c", "type") => "private",
                        ("cpp", "fn") if self.name(ident) == receiver => "unknown",
                        _ => self.access(node, inherited),
                    };
                    unit.symbols.push(Symbol {
                        at,
                        name: self.name(ident).into(),
                        receiver: receiver.into(),
                        kind,
                        access,
                        exported: access == "public",
                    });
                }
                if kind == "fn" && self.demand.bodies() {
                    if let Some(body) = node.child_by_field_name("body").filter(|n| block(*n)) {
                        let mut incomplete = false;
                        let steps = self.sequence(body, &mut incomplete);
                        unit.bodies.push(Body {
                            at,
                            steps,
                            incomplete,
                        });
                    }
                }
            }
        }
        if self.demand.references && identifier(node) && owner != Some(pos(node)) {
            let current = node.parent().is_some_and(|p| {
                ["expression", "argument", "value"].iter().any(|field| {
                    p.child_by_field_name(field)
                        .is_some_and(|n| n.kind() == "this")
                })
            });
            unit.references.push(Reference {
                owner,
                at: pos(node),
                name: self.name(node).into(),
                receiver: if current {
                    receiver.into()
                } else {
                    String::new()
                },
            });
        }
        if self.demand.references
            && node.kind() == "string_literal"
            && node
                .parent()
                .is_some_and(|p| matches!(p.kind(), "argument" | "arguments" | "argument_list"))
        {
            unit.references.push(Reference {
                owner,
                at: pos(node),
                name: super::unquote_string(self.text(node)),
                receiver: String::new(),
            });
        }
        let mut access = match node.kind() {
            "class_specifier" => "private",
            "struct_specifier" | "interface_declaration" => "public",
            "class_declaration" | "struct_declaration" | "record_declaration" => "private",
            "template_declaration" | "linkage_specification" => "unknown",
            _ => inherited,
        };
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.kind() == "access_specifier" {
                access = match self.text(child) {
                    "private" => "private",
                    "public" => "public",
                    _ => "restricted",
                };
            } else if Some(child) != name {
                self.walk(child, owner, access, container, unit);
            }
        }
    }

    fn reads(&self, node: Node<'_>, step: &mut Step, escape: bool, incomplete: &mut bool) {
        // A jump inside an opaque expression or wrapper can bypass the modeled successor.
        if matches!(
            node.kind(),
            "break_statement" | "continue_statement" | "goto_statement"
        ) {
            *incomplete = true;
            return;
        }
        if node.kind() == "identifier" {
            if !self.demand.locals {
                return;
            }
            let names = if escape {
                &mut step.escapes
            } else {
                &mut step.reads
            };
            names.push(self.name(node).into());
            return;
        }
        let escape = escape
            || matches!(
                node.kind(),
                "lambda_expression"
                    | "lambda"
                    | "pointer_expression"
                    | "ref_expression"
                    | "address_of_expression"
                    | "anonymous_method_expression"
            );
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.reads(child, step, escape, incomplete);
        }
    }

    fn sequence(&self, node: Node<'_>, incomplete: &mut bool) -> Vec<Step> {
        if !block(node) {
            return vec![self.statement(node, incomplete)];
        }
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .filter(|n| {
                !matches!(
                    n.kind(),
                    "comment" | "line_comment" | "block_comment" | "empty_statement"
                )
            })
            .map(|n| self.statement(n, incomplete))
            .collect()
    }

    fn condition(&self, node: Node<'_>) -> Option<bool> {
        let Some(mut test) = node.child_by_field_name("condition") else {
            return (node.kind() == "for_statement").then_some(true);
        };
        while matches!(test.kind(), "parenthesized_expression" | "condition_clause")
            && test.named_child_count() == 1
        {
            test = test.named_child(0)?;
        }
        match (test.kind(), self.text(test)) {
            ("true" | "boolean_literal", "true") => Some(true),
            ("false" | "boolean_literal", "false") => Some(false),
            ("number_literal", "0") if matches!(self.lang, "c" | "cpp") => Some(false),
            ("number_literal", "1") if matches!(self.lang, "c" | "cpp") => Some(true),
            _ => None,
        }
    }

    fn iteration<'n>(&self, node: Node<'n>) -> Option<(Node<'n>, Node<'n>)> {
        let (name, range) = match node.kind() {
            "foreach_statement" => (
                node.child_by_field_name("left")?,
                node.child_by_field_name("right")?,
            ),
            "for_range_loop" if node.child_by_field_name("initializer").is_none() => (
                node.child_by_field_name("declarator")?,
                node.child_by_field_name("right")?,
            ),
            "for_expression" => {
                let mut cursor = node.walk();
                let list = node
                    .named_children(&mut cursor)
                    .find(|n| n.kind() == "enumerators")?;
                let item = list.named_child(0)?;
                if list.named_child_count() != 1
                    || item.kind() != "enumerator"
                    || item.named_child_count() != 2
                {
                    return None;
                }
                (item.named_child(0)?, item.named_child(1)?)
            }
            _ => return None,
        };
        (name.kind() == "identifier").then_some((name, range))
    }

    fn statement(&self, node: Node<'_>, incomplete: &mut bool) -> Step {
        let mut step = Step {
            at: pos(node),
            ..Step::default()
        };
        let expr = if node.kind() == "expression_statement" {
            node.named_child(0).unwrap_or(node)
        } else {
            node
        };
        match expr.kind() {
            "return_statement" | "return_expression" | "throw_statement" | "throw_expression" => {
                self.reads(expr, &mut step, false, incomplete);
                step.control = Control::Exit;
            }
            "break_statement" => step.control = Control::Break,
            "continue_statement" => step.control = Control::Continue,
            "if_statement" | "if_expression" => {
                if let Some(cond) = expr.child_by_field_name("condition") {
                    self.reads(cond, &mut step, false, incomplete);
                }
                let branch = |field: &str, incomplete: &mut bool| {
                    expr.child_by_field_name(field)
                        .map(|n| {
                            let n = if n.kind() == "else_clause" {
                                n.named_child(0).unwrap_or(n)
                            } else {
                                n
                            };
                            self.sequence(n, incomplete)
                        })
                        .unwrap_or_default()
                };
                step.control = Control::Branch(
                    self.condition(expr),
                    branch("consequence", incomplete),
                    branch("alternative", incomplete),
                );
            }
            "for_range_loop" | "foreach_statement" | "for_expression" => {
                if let (Some((name, range)), Some(body)) =
                    (self.iteration(expr), expr.child_by_field_name("body"))
                {
                    self.reads(range, &mut step, false, incomplete);
                    if self.demand.locals {
                        step.binds.push((self.name(name).into(), pos(name), true));
                    }
                    step.control = Control::Loop(None, self.sequence(body, incomplete));
                } else {
                    *incomplete = true;
                }
            }
            "while_statement" | "while_expression" | "for_statement" => {
                let body = expr.child_by_field_name("body");
                let init = expr
                    .child_by_field_name("initializer")
                    .filter(|n| matches!(n.kind(), "declaration" | "variable_declaration"));
                let mut cursor = expr.walk();
                for child in expr.named_children(&mut cursor) {
                    if Some(child) != body && Some(child) != init {
                        self.reads(child, &mut step, false, incomplete);
                    }
                }
                if let Some(body) = body {
                    step.control =
                        Control::Loop(self.condition(expr), self.sequence(body, incomplete));
                    if let Some(init) = init {
                        // The initializer runs once. The condition and body share its scope.
                        let mut declaration = Step {
                            at: pos(init),
                            ..Step::default()
                        };
                        self.declaration(init, &mut declaration, incomplete);
                        let Some(test) = expr
                            .child_by_field_name("condition")
                            .or_else(|| expr.child_by_field_name("update"))
                        else {
                            *incomplete = true;
                            return step;
                        };
                        step.at = pos(test);
                        return Step {
                            at: pos(node),
                            control: Control::Block(vec![declaration, step]),
                            ..Step::default()
                        };
                    }
                } else {
                    *incomplete = true;
                }
            }
            "declaration" | "local_declaration_statement" | "val_definition" | "var_definition" => {
                self.declaration(expr, &mut step, incomplete);
            }
            "assignment_expression"
                if expr
                    .child_by_field_name("left")
                    .is_some_and(|n| n.kind() == "identifier") =>
            {
                if let (Some(lhs), Some(rhs)) = (
                    expr.child_by_field_name("left"),
                    expr.child_by_field_name("right"),
                ) {
                    if self.demand.locals {
                        step.writes.push((self.name(lhs).into(), pos(lhs)));
                        if self.source[lhs.end_byte()..rhs.start_byte()].trim() != "=" {
                            self.reads(lhs, &mut step, false, incomplete);
                        }
                    }
                    self.reads(rhs, &mut step, false, incomplete);
                } else {
                    *incomplete = true;
                }
            }
            "goto_statement"
            | "labeled_statement"
            | "switch_statement"
            | "try_statement"
            | "try_expression"
            | "do_statement"
            | "local_function_statement"
            | "preproc_if"
            | "preproc_ifdef"
            | "preproc_def"
            | "preproc_function_def"
            | "yield_statement" => *incomplete = true,
            _ if block(expr) => step.control = Control::Block(self.sequence(expr, incomplete)),
            _ => self.reads(expr, &mut step, false, incomplete),
        }
        step
    }

    fn declaration(&self, node: Node<'_>, step: &mut Step, incomplete: &mut bool) {
        let (name, value) = match node.kind() {
            "declaration" => {
                // An access can be observable outside this invocation, even without a later read.
                let mut cursor = node.walk();
                if node.named_children(&mut cursor).any(|n| {
                    n.kind() == "storage_class_specifier"
                        || (n.kind() == "type_qualifier" && self.text(n) == "volatile")
                }) {
                    *incomplete = true;
                }
                let mut cursor = node.walk();
                let mut variables = node.children_by_field_name("declarator", &mut cursor);
                let variable = variables.next();
                if variables.next().is_some()
                    || node
                        .child_by_field_name("type")
                        .is_none_or(|t| t.kind() != "primitive_type")
                {
                    *incomplete = true;
                }
                (
                    variable.and_then(declarator),
                    variable.and_then(|n| n.child_by_field_name("value")),
                )
            }
            "local_declaration_statement" | "variable_declaration" => {
                let mut cursor = node.walk();
                let variable = if node.kind() == "variable_declaration" {
                    Some(node)
                } else {
                    node.named_children(&mut cursor)
                        .find(|n| n.kind() == "variable_declaration")
                };
                let item = variable.and_then(|n| n.named_child(1));
                if variable.is_some_and(|n| n.named_child_count() != 2)
                    || self.text(node).starts_with("using ")
                {
                    *incomplete = true;
                }
                (
                    item.and_then(|n| n.child_by_field_name("name")),
                    item.and_then(|n| n.named_child(1)),
                )
            }
            _ => (
                node.child_by_field_name("pattern"),
                node.child_by_field_name("value"),
            ),
        };
        if let Some(name) = name.filter(|n| n.kind() == "identifier") {
            if self.demand.locals {
                step.binds
                    .push((self.name(name).into(), pos(name), value.is_some()));
            }
            if let Some(value) = value {
                self.reads(value, step, false, incomplete);
            }
        } else {
            *incomplete = true;
        }
    }
}
