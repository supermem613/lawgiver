use super::{named_member, Expression, FactSink, RawValue, REL_IMPORTED_CALL};
use crate::source::Pos;
use oxc_ast::ast::BindingIdentifier;
use oxc_syntax::module_record::{ImportImportName, ModuleRecord};
use oxc_syntax::scope::ScopeFlags;
use std::collections::HashMap;

struct NamedImport<'a> {
    spec: &'a str,
    imported: &'a str,
    binding_start: u32,
    sites: Vec<usize>,
}

struct Scope<'a> {
    first_call: usize,
    var_scope: usize,
    shadows: Vec<&'a str>,
}

struct Call<'a> {
    site: Pos,
    local: &'a str,
    member: &'a str,
}

pub(super) struct ImportedCalls<'a> {
    names: HashMap<&'a str, NamedImport<'a>>,
    calls: Vec<Option<Call<'a>>>,
    scopes: Vec<Scope<'a>>,
    type_binding: Option<u32>,
}

impl<'a> ImportedCalls<'a> {
    pub(super) fn new(module: &ModuleRecord<'a>) -> Option<Self> {
        let mut names = HashMap::new();
        for entry in &module.import_entries {
            let ImportImportName::Name(symbol) = &entry.import_name else {
                continue;
            };
            if entry.is_type {
                continue;
            }
            names.insert(
                entry.local_name.name.as_str(),
                NamedImport {
                    spec: entry.module_request.name.as_str(),
                    imported: symbol.name.as_str(),
                    binding_start: entry.local_name.span.start,
                    sites: Vec::new(),
                },
            );
        }
        (!names.is_empty()).then(|| Self {
            names,
            calls: Vec::new(),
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
        let Some(import) = self.names.get(local) else {
            return;
        };
        // Only the original specifier can introduce this name without shadowing it.
        if id.span.start == import.binding_start {
            return;
        }
        self.shadow(local, hoisted);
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

    pub(super) fn call(&mut self, callee: &Expression<'a>, site: Pos) {
        let callee = callee.without_parentheses();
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

    pub(super) fn emit(self, facts: &mut FactSink<'_>, file: &str, in_test: bool) {
        for Call {
            site: (line, col),
            local,
            member,
        } in self.calls.into_iter().flatten()
        {
            let import = &self.names[local];
            facts.push(REL_IMPORTED_CALL, || {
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
