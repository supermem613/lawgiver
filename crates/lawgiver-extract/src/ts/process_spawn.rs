use oxc_ast::ast::{
    ArrowFunctionExpression, AssignmentExpression, AssignmentTarget, BindingPattern,
    BindingPatternKind, BlockStatement, CallExpression, Expression, Function, ImportDeclaration,
    ImportDeclarationSpecifier, ImportOrExportKind, Program, SimpleAssignmentTarget,
    UpdateExpression, VariableDeclarator,
};
use oxc_ast_visit::{walk, Visit};
use std::collections::{BTreeMap, BTreeSet};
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

pub(super) fn collect_process_spawn_calls(
    program: &Program<'_>,
) -> BTreeMap<u32, (String, String)> {
    let mut collector = ProcessSpawnCollector::new();
    collector.visit_program(program);
    collector.calls
}
