use proc_macro2::{Span, TokenStream, TokenTree};
use syn::ext::IdentExt;
use syn::visit::{self, Visit};
use syn::{Expr, Ident, Item, Stmt, Visibility};

use crate::source::{Body, Control, Demand, Pos, Reference, Step, Symbol, Unit};

pub(super) fn collect(file: &syn::File, demand: Demand) -> Unit {
    let mut syntax = Syntax {
        unit: Unit::default(),
        demand,
        owner: None,
        trait_impl: false,
        receiver: String::new(),
    };
    syntax.visit_file(file);
    syntax.unit
}

fn pos(span: Span) -> Pos {
    let start = span.start();
    (start.line as i64, start.column as i64 + 1)
}

struct Syntax {
    unit: Unit,
    demand: Demand,
    owner: Option<Pos>,
    trait_impl: bool,
    receiver: String,
}

impl Syntax {
    fn declare(&mut self, name: &Ident, vis: &Visibility, kind: &'static str, implicit: bool) {
        let at = pos(name.span());
        self.owner = Some(at);
        if self.demand.symbols {
            let access = match vis {
                Visibility::Public(_) => "public",
                Visibility::Restricted(_) => "restricted",
                Visibility::Inherited if implicit => "unknown",
                Visibility::Inherited => "private",
            };
            self.unit.symbols.push(Symbol {
                at,
                name: name.unraw().to_string(),
                receiver: self.receiver.clone(),
                kind,
                access,
                exported: matches!(vis, Visibility::Public(_)),
            });
        }
    }

    fn body(&mut self, name: &Ident, block: &syn::Block) {
        if self.demand.bodies() {
            let mut lower = Lower {
                locals: self.demand.locals,
                incomplete: false,
            };
            let steps = lower.block(block);
            self.unit.bodies.push(Body {
                at: pos(name.span()),
                steps,
                incomplete: lower.incomplete,
            });
        }
    }

    fn mention(&mut self, name: &Ident) {
        if self.demand.references {
            self.unit.references.push(Reference {
                at: pos(name.span()),
                name: name.unraw().to_string(),
                receiver: String::new(),
                owner: self.owner,
            });
        }
    }

    fn tokens(&mut self, tokens: TokenStream, attribute: bool) {
        for token in tokens {
            match token {
                TokenTree::Ident(name) => self.mention(&name),
                TokenTree::Group(group) => self.tokens(group.stream(), attribute),
                // Attribute arguments may name a callback by a quoted path.
                TokenTree::Literal(lit) if attribute => {
                    let at = pos(lit.span());
                    if let Ok(s) = syn::parse2::<syn::LitStr>(TokenTree::Literal(lit).into()) {
                        if let Ok(path) = s.parse::<syn::Path>() {
                            for segment in path.segments {
                                self.unit.references.push(Reference {
                                    at,
                                    name: segment.ident.unraw().to_string(),
                                    receiver: String::new(),
                                    owner: None,
                                });
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

impl<'a> Visit<'a> for Syntax {
    fn visit_item(&mut self, item: &'a Item) {
        let saved = self.owner;
        let receiver = std::mem::take(&mut self.receiver);
        match item {
            Item::Fn(f) => {
                self.declare(
                    &f.sig.ident,
                    &f.vis,
                    "fn",
                    f.sig.abi.is_some() || !f.attrs.is_empty(),
                );
                self.body(&f.sig.ident, &f.block);
            }
            Item::Struct(t) => self.declare(&t.ident, &t.vis, "type", !t.attrs.is_empty()),
            Item::Enum(t) => self.declare(&t.ident, &t.vis, "type", !t.attrs.is_empty()),
            Item::Union(t) => self.declare(&t.ident, &t.vis, "type", !t.attrs.is_empty()),
            Item::Type(t) => self.declare(&t.ident, &t.vis, "type", !t.attrs.is_empty()),
            _ => {}
        }
        visit::visit_item(self, item);
        self.owner = saved;
        self.receiver = receiver;
    }

    fn visit_item_impl(&mut self, item: &'a syn::ItemImpl) {
        let saved = std::mem::replace(&mut self.trait_impl, item.trait_.is_some());
        if self.demand.symbols || self.demand.references {
            if let syn::Type::Path(ty) = &*item.self_ty {
                if let Some(segment) = ty.path.segments.last() {
                    self.receiver = segment.ident.unraw().to_string();
                }
            }
        }
        visit::visit_item_impl(self, item);
        self.trait_impl = saved;
    }

    fn visit_impl_item_fn(&mut self, f: &'a syn::ImplItemFn) {
        let saved = self.owner;
        self.declare(
            &f.sig.ident,
            &f.vis,
            "fn",
            self.trait_impl || f.sig.abi.is_some() || !f.attrs.is_empty(),
        );
        self.body(&f.sig.ident, &f.block);
        visit::visit_impl_item_fn(self, f);
        self.owner = saved;
    }

    fn visit_trait_item_fn(&mut self, f: &'a syn::TraitItemFn) {
        if let Some(block) = &f.default {
            self.body(&f.sig.ident, block);
        }
        visit::visit_trait_item_fn(self, f);
    }

    fn visit_path_segment(&mut self, segment: &'a syn::PathSegment) {
        self.mention(&segment.ident);
        visit::visit_path_segment(self, segment);
    }

    fn visit_expr_method_call(&mut self, call: &'a syn::ExprMethodCall) {
        if self.demand.references {
            let is_self = matches!(&*call.receiver, Expr::Path(p) if p.path.is_ident("self"));
            self.unit.references.push(Reference {
                at: pos(call.method.span()),
                name: call.method.unraw().to_string(),
                receiver: if is_self {
                    self.receiver.clone()
                } else {
                    String::new()
                },
                owner: self.owner,
            });
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_use_name(&mut self, name: &'a syn::UseName) {
        self.mention(&name.ident);
    }

    fn visit_use_rename(&mut self, name: &'a syn::UseRename) {
        self.mention(&name.ident);
    }

    fn visit_macro(&mut self, mac: &'a syn::Macro) {
        if self.demand.references {
            self.visit_path(&mac.path);
            self.tokens(mac.tokens.clone(), false);
        }
    }

    fn visit_meta_list(&mut self, list: &'a syn::MetaList) {
        if self.demand.references {
            self.visit_path(&list.path);
            self.tokens(list.tokens.clone(), true);
        }
    }
}

struct Lower {
    locals: bool,
    incomplete: bool,
}

fn condition(expr: &Expr) -> Option<bool> {
    match expr {
        Expr::Paren(p) => condition(&p.expr),
        Expr::Group(g) => condition(&g.expr),
        Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Bool(b),
            ..
        }) => Some(b.value),
        _ => None,
    }
}

impl Lower {
    fn block(&mut self, block: &syn::Block) -> Vec<Step> {
        let mut steps = Vec::new();
        for stmt in &block.stmts {
            match stmt {
                Stmt::Item(_) => {}
                Stmt::Macro(_) => self.incomplete = true,
                Stmt::Local(local) => {
                    let mut step = Step {
                        at: pos(local.let_token.span),
                        ..Default::default()
                    };
                    self.incomplete |= !local.attrs.is_empty();
                    if let Some(init) = &local.init {
                        self.incomplete |= init.diverge.is_some();
                        self.reads(&init.expr, &mut step);
                    }
                    if self.locals {
                        Bindings {
                            step: &mut step,
                            initialized: local.init.is_some(),
                        }
                        .visit_pat(&local.pat);
                    }
                    steps.push(step);
                }
                Stmt::Expr(expr, _) => steps.push(self.expression(expr)),
            }
        }
        steps
    }

    fn reads(&mut self, expr: &Expr, step: &mut Step) {
        let mut uses = Uses {
            step,
            escape: false,
            locals: self.locals,
            incomplete: false,
        };
        uses.visit_expr(expr);
        self.incomplete |= uses.incomplete;
    }

    fn expression(&mut self, expr: &Expr) -> Step {
        let mut step = Step {
            at: pos(super::expr_start(expr)),
            ..Default::default()
        };
        self.incomplete |= super::expr_attrs(expr).is_some_and(|attrs| !attrs.is_empty());
        step.control = match expr {
            Expr::Return(ret) => {
                if let Some(value) = &ret.expr {
                    self.reads(value, &mut step);
                }
                Control::Exit
            }
            Expr::Break(b) => {
                self.incomplete |= b.label.is_some();
                if let Some(value) = &b.expr {
                    self.reads(value, &mut step);
                }
                Control::Break
            }
            Expr::Continue(c) => {
                self.incomplete |= c.label.is_some();
                Control::Continue
            }
            Expr::Block(b) => Control::Block(self.block(&b.block)),
            Expr::Unsafe(b) => Control::Block(self.block(&b.block)),
            Expr::If(i) => {
                self.reads(&i.cond, &mut step);
                let yes = self.block(&i.then_branch);
                let no = match &i.else_branch {
                    Some((_, e)) => match &**e {
                        Expr::Block(b) => self.block(&b.block),
                        _ => vec![self.expression(e)],
                    },
                    None => Vec::new(),
                };
                Control::Branch(condition(&i.cond), yes, no)
            }
            Expr::While(w) => {
                self.reads(&w.cond, &mut step);
                Control::Loop(condition(&w.cond), self.block(&w.body))
            }
            Expr::ForLoop(f) => {
                self.reads(&f.expr, &mut step);
                match &*f.pat {
                    syn::Pat::Ident(p) if p.subpat.is_none() => {
                        if self.locals {
                            step.binds.push((
                                p.ident.unraw().to_string(),
                                pos(p.ident.span()),
                                true,
                            ));
                        }
                    }
                    syn::Pat::Wild(_) => {}
                    _ => self.incomplete = true,
                }
                Control::Loop(None, self.block(&f.body))
            }
            Expr::Loop(l) => Control::Loop(Some(true), self.block(&l.body)),
            Expr::Assign(a) => {
                if let Expr::Path(p) = &*a.left {
                    if let Some(name) = p.path.get_ident().filter(|_| self.locals) {
                        step.writes
                            .push((name.unraw().to_string(), pos(name.span())));
                    }
                } else {
                    self.reads(&a.left, &mut step);
                }
                self.reads(&a.right, &mut step);
                Control::Next
            }
            _ => {
                self.reads(expr, &mut step);
                Control::Next
            }
        };
        step
    }
}

struct Bindings<'a> {
    step: &'a mut Step,
    initialized: bool,
}

impl<'a> Visit<'a> for Bindings<'_> {
    fn visit_pat_ident(&mut self, pat: &'a syn::PatIdent) {
        self.step.binds.push((
            pat.ident.unraw().to_string(),
            pos(pat.ident.span()),
            self.initialized,
        ));
        visit::visit_pat_ident(self, pat);
    }
}

struct Uses<'a> {
    step: &'a mut Step,
    escape: bool,
    locals: bool,
    incomplete: bool,
}

impl<'a> Visit<'a> for Uses<'_> {
    fn visit_expr(&mut self, expr: &'a Expr) {
        let saved = self.escape;
        match expr {
            Expr::Closure(_) | Expr::Async(_) | Expr::Reference(_) | Expr::RawAddr(_) => {
                self.escape = true
            }
            Expr::Macro(_)
            | Expr::Assign(_)
            | Expr::Break(_)
            | Expr::Continue(_)
            | Expr::Let(_)
            | Expr::Match(_)
            | Expr::TryBlock(_) => {
                self.incomplete = true;
            }
            Expr::Path(p) if self.locals => {
                if let Some(name) = p.path.get_ident() {
                    let uses = if self.escape {
                        &mut self.step.escapes
                    } else {
                        &mut self.step.reads
                    };
                    uses.push(name.unraw().to_string());
                }
            }
            _ => {}
        }
        visit::visit_expr(self, expr);
        self.escape = saved;
    }
}
