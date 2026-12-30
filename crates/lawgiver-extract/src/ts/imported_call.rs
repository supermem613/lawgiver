use super::{
    named_member, static_string_expr, CallExpression, Expression, RawValue, TsVisitor,
    REL_IMPORTED_CALL,
};
use crate::source::Pos;
use oxc_ast::ast::BindingIdentifier;
use oxc_syntax::module_record::{ImportImportName, ModuleRecord};
use oxc_syntax::scope::ScopeFlags;
use std::collections::HashMap;

struct NamedImport<'a> {
    spec: &'a str,
    imported: &'a str,
    sites: Vec<usize>,
}

struct Scope<'a> {
    first_call: usize,
    first_require: usize,
    var_scope: usize,
    shadows: Vec<&'a str>,
}

enum Require<'a> {
    Load(&'a str),
    Write,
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
    requires: Vec<Require<'a>>,
    scopes: Vec<Scope<'a>>,
    type_binding: Option<u32>,
}

impl<'a> ImportedCalls<'a> {
    pub(super) fn new(module: &ModuleRecord<'a>, named: bool, mut commonjs: bool) -> Option<Self> {
        let mut names = HashMap::new();
        for entry in &module.import_entries {
            if entry.is_type {
                continue;
            }
            if entry.local_name.name == "require" {
                commonjs = false;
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
        (commonjs || !names.is_empty()).then(|| Self {
            names,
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
        let local = id.name.as_str();
        if (self.commonjs && local == "require") || self.names.contains_key(local) {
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
        for local in scope.shadows {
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
    }

    pub(super) fn write_require(&mut self) {
        if self.commonjs {
            self.requires.push(Require::Write);
        }
    }

    pub(super) fn call(&mut self, node: &CallExpression<'a>, site: Pos) {
        let callee = node.callee.without_parentheses();
        if self.commonjs && matches!(callee, Expression::Identifier(id) if id.name == "require") {
            if let [arg] = node.arguments.as_slice() {
                if let Some(spec) = arg.as_expression().and_then(static_string_expr) {
                    self.requires.push(Require::Load(spec));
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
        // Scope exit has removed writes to local bindings as well as their calls.
        for event in self.requires {
            match event {
                Require::Load(spec) => visitor.push_runtime_import(spec),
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
