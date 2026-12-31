use super::{
    named_member, static_string_expr, CallExpression, Expression, RawValue, TsVisitor,
    REL_IMPORTED_CALL,
};
use crate::source::Pos;
use oxc_ast::ast::{BindingIdentifier, BindingPatternKind, VariableDeclarator};
use oxc_syntax::module_record::{ImportEntry, ImportImportName, ModuleRecord};
use oxc_syntax::scope::ScopeFlags;
use std::collections::{HashMap, HashSet};

struct NamedImport<'a> {
    spec: &'a str,
    imported: &'a str,
    sites: Vec<usize>,
}

struct Scope<'a> {
    first_call: usize,
    first_require: usize,
    node_scope: usize,
    var_scope: usize,
    shadows: Vec<&'a str>,
}

enum Require<'a> {
    Load(&'a str, u32),
    Write,
}

#[derive(Clone, Copy, PartialEq)]
enum Binding {
    Factory,
    Module,
    Loader,
    Other,
}

fn node_binding(entry: &ImportEntry<'_>) -> Option<Binding> {
    if entry.is_type || !matches!(entry.module_request.name.as_str(), "module" | "node:module") {
        return None;
    }
    match &entry.import_name {
        ImportImportName::Name(symbol) => match symbol.name.as_str() {
            "createRequire" => Some(Binding::Factory),
            "default" => Some(Binding::Module),
            _ => None,
        },
        ImportImportName::Default(_) | ImportImportName::NamespaceObject => Some(Binding::Module),
    }
}

enum NodeEvent<'a> {
    Enter(Vec<&'a str>),
    Leave(usize),
    Create(&'a str, &'a str, Binding),
    Load(&'a str, Binding, &'a str, u32),
    Write(&'a str),
}

#[derive(Default)]
struct NodeLoaders<'a> {
    bindings: HashMap<&'a str, Vec<Binding>>,
    hoisted: HashSet<u32>,
    events: Vec<NodeEvent<'a>>,
}

impl<'a> NodeLoaders<'a> {
    fn declare(&mut self, node: &VariableDeclarator<'a>) {
        if node.kind.is_var() && node.init.is_some() {
            for id in node.id.get_binding_identifiers() {
                self.events.push(NodeEvent::Write(id.name.as_str()));
            }
        }
        let BindingPatternKind::BindingIdentifier(id) = &node.id.kind else {
            return;
        };
        if let Some((factory, kind)) = node.init.as_ref().and_then(Self::factory) {
            self.events
                .push(NodeEvent::Create(id.name.as_str(), factory, kind));
        }
    }

    fn factory(expr: &Expression<'a>) -> Option<(&'a str, Binding)> {
        let Expression::CallExpression(call) = expr.without_parentheses() else {
            return None;
        };
        let [base] = call.arguments.as_slice() else {
            return None;
        };
        // Only a loader based at this file uses the workspace resolver's source directory.
        let (object, "url") = named_member(base.as_expression()?.without_parentheses())? else {
            return None;
        };
        if !matches!(object.without_parentheses(), Expression::MetaProperty(m) if m.meta.name == "import" && m.property.name == "meta")
        {
            return None;
        }
        let callee = call.callee.without_parentheses();
        let (factory, kind) = match named_member(callee) {
            Some((module, "createRequire")) => (module.without_parentheses(), Binding::Module),
            _ => (callee, Binding::Factory),
        };
        let Expression::Identifier(factory) = factory else {
            return None;
        };
        Some((factory.name.as_str(), kind))
    }

    fn load(&mut self, callee: &Expression<'a>, spec: &'a str, offset: u32) {
        if let Expression::Identifier(id) = callee {
            self.events.push(NodeEvent::Load(
                id.name.as_str(),
                Binding::Loader,
                spec,
                offset,
            ));
        } else if let Some((factory, kind)) = Self::factory(callee) {
            self.events
                .push(NodeEvent::Load(factory, kind, spec, offset));
        }
    }

    // Scope exit supplies the complete list of shadows, including later declarations.
    // Replay just the binding events so a write affects only the nearest binding.
    fn emit(mut self, visitor: &mut TsVisitor<'_, '_>) {
        for event in &self.events {
            match *event {
                NodeEvent::Enter(ref names) => {
                    for &name in names {
                        self.bindings.entry(name).or_default().push(Binding::Other);
                    }
                }
                NodeEvent::Leave(start) => {
                    if let NodeEvent::Enter(names) = &self.events[start] {
                        for name in names {
                            if let Some(stack) = self.bindings.get_mut(name) {
                                stack.pop();
                            }
                        }
                    }
                }
                NodeEvent::Create(local, factory, kind) => {
                    if self.bindings.get(factory).and_then(|s| s.last()) == Some(&kind) {
                        if let Some(slot) = self.bindings.get_mut(local).and_then(|s| s.last_mut())
                        {
                            *slot = Binding::Loader;
                        }
                    }
                }
                NodeEvent::Write(local) => {
                    if let Some(slot) = self.bindings.get_mut(local).and_then(|s| s.last_mut()) {
                        *slot = Binding::Other;
                    }
                }
                NodeEvent::Load(local, kind, spec, offset) => {
                    if self.bindings.get(local).and_then(|s| s.last()) == Some(&kind) {
                        visitor.push_import(spec, false, offset);
                    }
                }
            }
        }
    }
}

struct Call<'a> {
    site: Pos,
    local: &'a str,
    member: &'a str,
}

pub(super) struct ImportedCalls<'a> {
    names: HashMap<&'a str, NamedImport<'a>>,
    calls: Vec<Option<Call<'a>>>,
    commonjs: bool,
    node: Option<Box<NodeLoaders<'a>>>,
    requires: Vec<Require<'a>>,
    scopes: Vec<Scope<'a>>,
    type_binding: Option<u32>,
}

impl<'a> ImportedCalls<'a> {
    pub(super) fn has_node_factory(module: &ModuleRecord<'a>) -> bool {
        let modules = &module.requested_modules;
        (modules.contains_key("node:module") || modules.contains_key("module"))
            && module
                .import_entries
                .iter()
                .any(|entry| node_binding(entry).is_some())
    }

    pub(super) fn new(
        module: &ModuleRecord<'a>,
        named: bool,
        mut commonjs: bool,
        created: bool,
    ) -> Option<Self> {
        let mut names = HashMap::new();
        let mut node: Option<Box<NodeLoaders<'a>>> = None;
        for entry in &module.import_entries {
            if entry.is_type {
                continue;
            }
            if entry.local_name.name == "require" {
                commonjs = false;
            }
            if created {
                if let Some(kind) = node_binding(entry) {
                    node.get_or_insert_with(Default::default)
                        .bindings
                        .insert(entry.local_name.name.as_str(), vec![kind]);
                }
            }
            if !named {
                continue;
            }
            let ImportImportName::Name(symbol) = &entry.import_name else {
                continue;
            };
            names.insert(
                entry.local_name.name.as_str(),
                NamedImport {
                    spec: entry.module_request.name.as_str(),
                    imported: symbol.name.as_str(),
                    sites: Vec::new(),
                },
            );
        }
        (commonjs || node.is_some() || !names.is_empty()).then(|| Self {
            names,
            node,
            calls: Vec::new(),
            commonjs,
            requires: Vec::new(),
            scopes: Vec::new(),
            type_binding: None,
        })
    }

    pub(super) fn enter(&mut self, flags: ScopeFlags) {
        let var_scope = if flags.is_var() {
            self.scopes.len()
        } else {
            self.scopes.last().map_or(0, |scope| scope.var_scope)
        };
        self.scopes.push(Scope {
            first_call: self.calls.len(),
            first_require: self.requires.len(),
            node_scope: self.node.as_mut().map_or(0, |node| {
                let start = node.events.len();
                node.events.push(NodeEvent::Enter(Vec::new()));
                start
            }),
            var_scope,
            shadows: Vec::new(),
        });
    }

    // Oxc also visits type declarations as binding identifiers. They do not bind values.
    pub(super) fn type_name(&mut self, id: &BindingIdentifier<'a>) {
        self.type_binding = Some(id.span.start);
    }

    pub(super) fn bind(&mut self, id: &BindingIdentifier<'a>, hoisted: bool) {
        if self.type_binding.take() == Some(id.span.start) {
            return;
        }
        // A var is registered in its owner before Oxc walks the binding pattern.
        if let Some(node) = &mut self.node {
            if hoisted {
                node.hoisted.insert(id.span.start);
            } else if node.hoisted.remove(&id.span.start) {
                return;
            }
        }
        let local = id.name.as_str();
        if self.node.is_some()
            || (self.commonjs && local == "require")
            || self.names.contains_key(local)
        {
            self.shadow(local, hoisted);
        }
    }

    pub(super) fn shadow(&mut self, local: &'a str, hoisted: bool) {
        if let Some(scope) = self.scopes.last_mut() {
            if hoisted {
                let owner = scope.var_scope;
                self.scopes[owner].shadows.push(local);
            } else {
                scope.shadows.push(local);
            }
        }
    }

    pub(super) fn leave(&mut self) {
        // A later declaration hides earlier uses, including uses in nested closures.
        // Remove each hidden site once without rescanning the subtree at every scope.
        let Some(scope) = self.scopes.pop() else {
            return;
        };
        for &local in &scope.shadows {
            if self.commonjs && local == "require" {
                self.requires.truncate(scope.first_require);
            }
            if let Some(import) = self.names.get_mut(local) {
                while let Some(&index) = import.sites.last() {
                    if index < scope.first_call {
                        break;
                    }
                    self.calls[index] = None;
                    import.sites.pop();
                }
            }
        }
        if let Some(node) = &mut self.node {
            node.events[scope.node_scope] = NodeEvent::Enter(scope.shadows);
            node.events.push(NodeEvent::Leave(scope.node_scope));
        }
    }

    pub(super) fn declare_loader(&mut self, declarator: &VariableDeclarator<'a>) {
        if let Some(node) = &mut self.node {
            node.declare(declarator);
        }
    }

    pub(super) fn write(&mut self, local: &'a str) {
        if self.commonjs && local == "require" {
            self.requires.push(Require::Write);
        }
        if let Some(node) = &mut self.node {
            node.events.push(NodeEvent::Write(local));
        }
    }

    pub(super) fn call(&mut self, node: &CallExpression<'a>, site: Pos) {
        let callee = node.callee.without_parentheses();
        let direct =
            self.commonjs && matches!(callee, Expression::Identifier(id) if id.name == "require");
        if direct || self.node.is_some() {
            if let [arg] = node.arguments.as_slice() {
                if let Some(spec) = arg.as_expression().and_then(static_string_expr) {
                    if direct {
                        self.requires.push(Require::Load(spec, node.span.start));
                    }
                    if let Some(loaders) = &mut self.node {
                        loaders.load(callee, spec, node.span.start);
                    }
                }
            }
        }
        if self.names.is_empty() {
            return;
        }
        let (root, member) = named_member(callee).unwrap_or((callee, ""));
        if let Expression::Identifier(id) = root.without_parentheses() {
            let local = id.name.as_str();
            if let Some(import) = self.names.get_mut(local) {
                import.sites.push(self.calls.len());
                self.calls.push(Some(Call {
                    site,
                    local,
                    member,
                }));
            }
        }
    }

    pub(super) fn emit(self, visitor: &mut TsVisitor<'_, '_>) {
        if let Some(node) = self.node {
            node.emit(visitor);
        }
        // Scope exit has removed writes to local bindings as well as their calls.
        for event in self.requires {
            match event {
                Require::Load(spec, offset) => visitor.push_import(spec, false, offset),
                Require::Write => break,
            }
        }
        let file = visitor.rel_path;
        let in_test = visitor.in_test;
        for Call {
            site: (line, col),
            local,
            member,
        } in self.calls.into_iter().flatten()
        {
            let import = &self.names[local];
            visitor.facts.push(REL_IMPORTED_CALL, || {
                vec![
                    RawValue::str(file),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(import.spec),
                    RawValue::str(import.imported),
                    RawValue::str(local),
                    RawValue::str(member),
                    RawValue::bool(in_test),
                ]
            });
        }
    }
}
