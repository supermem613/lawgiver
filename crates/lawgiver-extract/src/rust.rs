mod cfg;
mod comments;
mod source;
mod spans;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::fmt::Write;

use lawgiver_core::extractor::{ExtractInput, Extractor, FactSink, TestContextSites as Sites};
use lawgiver_core::facts::{
    RawValue, RelationDomain, REL_ATTR, REL_ATTR_OWNER, REL_AWAIT_IN_LOOP, REL_CALL, REL_CALL_ARG,
    REL_CALL_EDGE, REL_CALL_SITE, REL_CFG_REQUIREMENT, REL_COMMENT, REL_CONDITIONAL_ATTR,
    REL_CONST_DEF, REL_DEF, REL_EXPORT, REL_FILE, REL_FN_META, REL_GLOB_EXPORT, REL_IGNORED_TEST,
    REL_IMPORT, REL_IMPORT_SYMBOL, REL_IMPORT_TYPE, REL_LINE_COUNT, REL_LOOP_CALL, REL_LOOP_STMT,
    REL_MACRO_CALL, REL_METHOD_CALL, REL_METHOD_CHAIN, REL_METHOD_CHAIN_LINK, REL_MODULE_DECL,
    REL_MODULE_STEM, REL_PATH_REF, REL_STRING_LIT, REL_STRUCT_DEF, REL_SUPPRESSION,
    REL_SYMBOL_DECL, REL_TEST_FN, REL_UNIT_RETURN, REL_UNSAFE_SITE,
};
use lawgiver_core::CoreError;
use proc_macro2::{Span, TokenStream, TokenTree};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};

use spans::{expr_start, item_start, path_start};

pub struct RustExtractor {
    extensions: Vec<String>,
    emits: Vec<String>,
}

impl RustExtractor {
    pub fn new() -> Self {
        Self {
            extensions: vec![".rs".into()],
            emits: crate::source::with_relations(vec![
                REL_FILE.into(),
                REL_LINE_COUNT.into(),
                REL_DEF.into(),
                REL_CALL.into(),
                REL_METHOD_CALL.into(),
                REL_CALL_EDGE.into(),
                REL_CALL_SITE.into(),
                REL_IMPORT.into(),
                REL_IMPORT_SYMBOL.into(),
                REL_IMPORT_TYPE.into(),
                REL_EXPORT.into(),
                REL_FN_META.into(),
                REL_LOOP_STMT.into(),
                REL_LOOP_CALL.into(),
                REL_AWAIT_IN_LOOP.into(),
                REL_ATTR.into(),
                REL_COMMENT.into(),
                REL_STRING_LIT.into(),
                REL_TEST_FN.into(),
                REL_SUPPRESSION.into(),
                REL_IGNORED_TEST.into(),
                REL_UNSAFE_SITE.into(),
                REL_GLOB_EXPORT.into(),
                REL_UNIT_RETURN.into(),
                REL_MACRO_CALL.into(),
                REL_STRUCT_DEF.into(),
                REL_CONST_DEF.into(),
                REL_SYMBOL_DECL.into(),
                REL_MODULE_DECL.into(),
                REL_MODULE_STEM.into(),
                REL_ATTR_OWNER.into(),
                REL_CONDITIONAL_ATTR.into(),
                REL_CALL_ARG.into(),
                REL_METHOD_CHAIN.into(),
                REL_METHOD_CHAIN_LINK.into(),
                REL_PATH_REF.into(),
                REL_CFG_REQUIREMENT.into(),
            ]),
        }
    }
}

impl Default for RustExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl Extractor for RustExtractor {
    fn id(&self) -> &str {
        "rust-syn"
    }

    fn version(&self) -> &str {
        "23"
    }

    fn domain(&self) -> RelationDomain {
        RelationDomain::Code
    }

    fn language(&self) -> &str {
        "rust"
    }

    fn extensions(&self) -> &[String] {
        &self.extensions
    }

    fn emits(&self) -> &[String] {
        &self.emits
    }

    fn extract(&self, input: &ExtractInput<'_>, facts: &mut FactSink<'_>) -> Result<(), CoreError> {
        facts.push(REL_FILE, || {
            vec![RawValue::str(input.rel_path), RawValue::str("rust")]
        });
        facts.push(REL_LINE_COUNT, || {
            let line_count = input.source.lines().count() as i64;
            vec![RawValue::str(input.rel_path), RawValue::int(line_count)]
        });

        if facts.wants(REL_COMMENT) {
            comments::extract_rust_comments(input.rel_path, input.source, facts);
        }

        if !facts.wants_beyond(&self.emits, &[REL_FILE, REL_LINE_COUNT, REL_COMMENT]) {
            return Ok(());
        }

        let Ok(syntax) = syn::parse_file(input.source) else {
            facts.push("source_unit", || {
                vec![
                    RawValue::str(input.rel_path),
                    RawValue::str("rust"),
                    RawValue::bool(false),
                ]
            });
            return Ok(());
        };

        if crate::source::produce_only(input.rel_path, "rust", facts, &self.emits, |demand| {
            source::collect(&syntax, demand)
        }) {
            return Ok(());
        }

        let test_path = is_test_path(input.rel_path);
        let contexts = crate::source::TestContexts::new(input.rel_path, facts);
        // syn::parse_file removes the BOM and shebang before tokenizing.
        let source = input
            .source
            .strip_prefix('\u{feff}')
            .unwrap_or(input.source);
        let mut visitor = RustVisitor {
            rel_path: input.rel_path,
            source: &source[syntax.shebang.as_ref().map_or(0, String::len)..],
            sites: crate::source::CallSites::new(facts),
            needs_method_receiver: facts.wants_any(&[REL_METHOD_CHAIN_LINK]),
            needs_attr_owner: facts.wants_any(&[REL_ATTR_OWNER]),
            needs_conditional_attr: facts.wants_any(&[REL_CONDITIONAL_ATTR]),
            needs_path_ref: facts.wants_any(&[REL_PATH_REF]),
            cfg_requirements: facts.wants_any(&[REL_CFG_REQUIREMENT]).then(Vec::new),
            needs_attr_details: facts.wants_any(&[REL_ATTR, REL_SUPPRESSION]),
            needs_ignored_test: facts.wants_any(&[REL_IGNORED_TEST]),
            inline_mod_dir: facts.wants_any(&[REL_MODULE_STEM]).then(String::new),
            needs_test_context: contexts.wants(Sites::ALL)
                || facts.wants_any(&[
                    REL_CALL,
                    REL_METHOD_CALL,
                    REL_LOOP_CALL,
                    REL_IMPORT_TYPE,
                    REL_MACRO_CALL,
                    REL_CONST_DEF,
                    REL_SYMBOL_DECL,
                    REL_MODULE_DECL,
                    REL_CALL_ARG,
                    REL_METHOD_CHAIN,
                ]),
            contexts,
            imports: (!test_path && facts.wants(REL_IMPORT_TYPE)).then(ImportContexts::default),
            facts,
            context: cfg::Context::new(test_path),
            current_fn: None,
            loop_depth: 0,
            callback_loop_depth: 0,
            iterator_callback: false,
            immediate_body: false,
            use_aliases: HashMap::new(),
            cfg_guards: Vec::new(),
            borrowed_depth: 0,
            in_fn_param: false,
            inline_mod_depth: 0,
        };

        visitor.record_attrs(&syntax.attrs, None, None);
        let _file_cfg = visitor.push_cfg_guards(&syntax.attrs);
        visitor.visit_file(&syntax);
        // The graph keys an edge by file and spec, not by use site. One production
        // use keeps the edge at runtime regardless of declaration order.
        if let Some(imports) = visitor.imports {
            for spec in imports.test {
                if !imports.runtime.contains(&spec) {
                    visitor.facts.push(REL_IMPORT_TYPE, || {
                        vec![RawValue::str(input.rel_path), RawValue::str(spec)]
                    });
                }
            }
        }

        Ok(())
    }
}

#[derive(Default)]
struct ImportContexts {
    runtime: HashSet<String>,
    test: Vec<String>,
}

struct RustVisitor<'a, 'n> {
    rel_path: &'a str,
    source: &'a str,
    facts: &'a mut FactSink<'n>,
    needs_method_receiver: bool,
    needs_attr_owner: bool,
    needs_conditional_attr: bool,
    needs_path_ref: bool,
    needs_attr_details: bool,
    needs_ignored_test: bool,
    needs_test_context: bool,
    contexts: crate::source::TestContexts<'a>,
    context: cfg::Context,
    imports: Option<ImportContexts>,
    current_fn: Option<String>,
    sites: crate::source::CallSites,
    loop_depth: i64,
    callback_loop_depth: i64,
    iterator_callback: bool,
    immediate_body: bool,
    use_aliases: HashMap<String, String>,
    cfg_guards: Vec<String>,
    cfg_requirements: Option<Vec<cfg::Requirement>>,
    borrowed_depth: usize,
    in_fn_param: bool,
    inline_mod_depth: usize,
    inline_mod_dir: Option<String>,
}

impl<'a, 'n> RustVisitor<'a, 'n> {
    fn without_outer_loops(&mut self, walk: impl FnOnce(&mut Self)) {
        let outer = (self.loop_depth, self.callback_loop_depth);
        (self.loop_depth, self.callback_loop_depth) = (0, 0);
        walk(self);
        (self.loop_depth, self.callback_loop_depth) = outer;
    }

    fn line_col(span: Span) -> (i64, i64) {
        let start = span.start();
        (start.line as i64, (start.column + 1) as i64)
    }

    // Only item visitors know the owner coordinates and the ignored function's name.
    fn record_attrs(
        &mut self,
        attrs: &[syn::Attribute],
        owner: Option<Span>,
        fn_name: Option<&str>,
    ) {
        if attrs.is_empty() || !(self.needs_attr_owner || self.needs_ignored_test) {
            return;
        }
        let owner = owner.filter(|_| self.needs_attr_owner).map(Self::line_col);
        for attr in attrs {
            let (line, col) = Self::line_col(attr.pound_token.span);
            if let Some((owner_line, owner_col)) = owner {
                self.facts.push(REL_ATTR_OWNER, || {
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::int(owner_line),
                        RawValue::int(owner_col),
                    ]
                });
            }
            if self.needs_ignored_test && attr.path().is_ident("ignore") {
                self.facts.push(REL_IGNORED_TEST, || {
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::str(fn_name.unwrap_or("unknown")),
                    ]
                });
            }
        }
    }

    fn record_attr_details(&mut self, attr: &syn::Attribute) {
        if !(self.needs_attr_details || self.needs_conditional_attr) {
            return;
        }
        let (line, col) = Self::line_col(attr.pound_token.span);
        if self.needs_conditional_attr {
            for (span, name) in cfg::conditional_paths(attr) {
                let (inner_line, inner_col) = Self::line_col(span);
                self.facts.push(REL_CONDITIONAL_ATTR, || {
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(inner_line),
                        RawValue::int(inner_col),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::str(name),
                    ]
                });
            }
        }
        if !self.needs_attr_details {
            return;
        }
        let suppression = attr.path().is_ident("allow") || attr.path().is_ident("expect");
        if !suppression && !self.facts.wants(REL_ATTR) {
            return;
        }
        let name = path_to_string(attr.path());
        let raw = quote_attr_tokens(attr);
        self.facts.push(REL_ATTR, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(&name),
                RawValue::str(&raw),
            ]
        });
        if suppression {
            self.facts.push(REL_SUPPRESSION, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(format!("#[{name}({raw})]")),
                ]
            });
        }
    }

    fn resolve_path(&self, path: &syn::Path) -> String {
        self.resolve_path_with_flag(path).0
    }

    fn resolve_path_with_flag(&self, path: &syn::Path) -> (String, bool) {
        let mut segments = path.segments.iter();
        let Some(first) = segments.next() else {
            return (String::new(), false);
        };
        let name = first.ident.to_string();
        let alias = self.use_aliases.get(&name);
        let mut resolved = alias.cloned().unwrap_or(name);
        for segment in segments {
            write!(resolved, "::{}", segment.ident).expect("writing to a String cannot fail");
        }
        (resolved, alias.is_some())
    }

    fn push_cfg_guards(&mut self, attrs: &[syn::Attribute]) -> (usize, usize, cfg::Context) {
        let saved = (
            self.cfg_guards.len(),
            self.cfg_requirements.as_ref().map_or(0, Vec::len),
            self.context,
        );
        if attrs.is_empty() {
            return saved;
        }
        if self.needs_test_context || self.cfg_requirements.is_some() {
            self.context.restrict(attrs, self.cfg_requirements.as_mut());
        }
        if !self.needs_path_ref {
            return saved;
        }
        for attr in attrs {
            if attr.path().is_ident("cfg") {
                if let syn::Meta::List(list) = &attr.meta {
                    collect_cfg_tokens(list.tokens.clone(), &mut self.cfg_guards);
                }
            }
        }
        saved
    }

    fn restore_cfg(&mut self, (len, required, context): (usize, usize, cfg::Context)) {
        self.cfg_guards.truncate(len);
        if let Some(terms) = &mut self.cfg_requirements {
            terms.truncate(required);
        }
        self.context = context;
    }

    fn needs_path_site(&self) -> bool {
        self.needs_path_ref
            || self
                .cfg_requirements
                .as_ref()
                .is_some_and(|terms| !terms.is_empty())
    }

    fn push_path_ref(
        &mut self,
        span: Span,
        path: impl Into<String>,
        context: &str,
        is_borrowed: bool,
    ) {
        if !self.needs_path_site() {
            return;
        }
        let (line, col) = Self::line_col(span);
        if let Some(terms) = &self.cfg_requirements {
            for (option, enabled) in terms {
                self.facts.push(REL_CFG_REQUIREMENT, || {
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::str(option),
                        RawValue::bool(*enabled),
                    ]
                });
            }
        }
        self.facts.push(REL_PATH_REF, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(path),
                RawValue::str(context),
                RawValue::bool(is_borrowed),
                RawValue::str(self.cfg_guards.join(",")),
            ]
        });
    }

    fn emit_import(&mut self, raw_target: &str) {
        let adjusted = adjust_inline_mod_super(raw_target, self.inline_mod_depth);
        self.facts.push(REL_IMPORT, || {
            vec![RawValue::str(self.rel_path), RawValue::str(&adjusted)]
        });
        if let Some(imports) = &mut self.imports {
            if self.context.in_test() {
                imports.test.push(adjusted);
            } else {
                imports.runtime.insert(adjusted);
            }
        }
    }

    fn span_lines(span: Span) -> i64 {
        let start = span.start().line;
        let end = span.end().line;
        (end.saturating_sub(start) + 1) as i64
    }

    fn push_export(&mut self, span: Span, name: &str, kind: &str) {
        let (line, col) = Self::line_col(span);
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

    fn push_symbol_decl(&mut self, span: Span, name: &str, kind: &str, vis: &syn::Visibility) {
        let (line, col) = Self::line_col(span);
        self.facts.push(REL_SYMBOL_DECL, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(name),
                RawValue::str(kind),
                RawValue::str(visibility_to_string(vis)),
                RawValue::bool(self.context.in_test()),
            ]
        });
    }

    fn arg_path(expr: &syn::Expr) -> Option<String> {
        match expr {
            syn::Expr::Paren(p) => Self::arg_path(&p.expr),
            syn::Expr::Group(g) => Self::arg_path(&g.expr),
            syn::Expr::Path(p) if p.qself.is_none() => Some(path_to_string(&p.path)),
            syn::Expr::Field(f) => {
                let syn::Member::Named(member) = &f.member else {
                    return None;
                };
                let mut path = Self::arg_path(&f.base)?;
                path.push('.');
                path.push_str(&member.to_string());
                Some(path)
            }
            _ => None,
        }
    }

    fn classify_arg(expr: &syn::Expr) -> Option<(&'static str, String)> {
        match expr {
            syn::Expr::Paren(p) => Self::classify_arg(&p.expr),
            syn::Expr::Group(g) => Self::classify_arg(&g.expr),
            syn::Expr::Lit(lit) => match &lit.lit {
                syn::Lit::Str(s) => Some(("string", s.value())),
                syn::Lit::Bool(b) => Some(("bool", b.value.to_string())),
                syn::Lit::Int(i) if !matches!(i.suffix(), "f32" | "f64") => {
                    let mut text = i.to_string();
                    text.truncate(text.len() - i.suffix().len());
                    Some(("int", text))
                }
                _ => None,
            },
            syn::Expr::Path(p) if p.qself.is_none() && p.path.get_ident().is_some() => {
                Some(("ident", p.path.segments[0].ident.to_string()))
            }
            syn::Expr::Reference(r) => {
                Self::classify_arg(&r.expr).filter(|(kind, _)| *kind == "string")
            }
            syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => {
                let ("int", text) = Self::classify_arg(&u.expr)? else {
                    return None;
                };
                (!text.starts_with('-')).then(|| ("int", format!("-{text}")))
            }
            _ => Self::arg_path(expr).map(|path| ("path", path)),
        }
    }

    fn resolve_method_chain(&self, expr: &syn::Expr, method: &str) -> (String, String) {
        let mut methods = vec![method.to_owned()];
        let mut cursor = chain_receiver(expr);
        while let syn::Expr::MethodCall(m) = cursor {
            methods.push(m.method.to_string());
            cursor = chain_receiver(&m.receiver);
        }
        methods.reverse();
        let root = match cursor {
            syn::Expr::Call(c) => {
                if let syn::Expr::Path(p) = c.func.as_ref() {
                    self.resolve_path(&p.path)
                } else {
                    "<call>".into()
                }
            }
            syn::Expr::Path(p) => self.resolve_path(&p.path),
            syn::Expr::Field(f) => match &f.member {
                syn::Member::Named(id) => id.to_string(),
                syn::Member::Unnamed(idx) => idx.index.to_string(),
            },
            _ => "<expr>".into(),
        };
        let full_chain = format!("{root}.{}", methods.join("."));
        (root, full_chain)
    }

    fn emit_call_args(
        &mut self,
        line: i64,
        col: i64,
        callee: &str,
        args: &syn::punctuated::Punctuated<syn::Expr, syn::Token![,]>,
        parens: &syn::token::Paren,
    ) {
        if !self.facts.wants(REL_CALL_ARG) {
            return;
        }
        for (idx, pair) in args.pairs().enumerate() {
            let arg = *pair.value();
            let (kind, text) = Self::classify_arg(arg).unwrap_or_else(|| {
                // Use the next delimiter instead of rebuilding every nested argument's tokens.
                let start = expr_start(arg).byte_range().start;
                let end = pair
                    .punct()
                    .map_or_else(|| parens.span.close(), |p| p.span)
                    .byte_range()
                    .start;
                crate::source::call_arg_expr(self.source.get(start..end).unwrap_or_default())
            });
            // Argument rows are emitted before the expression visitor enters the argument.
            let mut context = self.context;
            context.restrict(expr_attrs(arg).unwrap_or_default(), None);
            self.facts.push(REL_CALL_ARG, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(callee),
                    RawValue::int(idx as i64),
                    RawValue::str(kind),
                    RawValue::str(text),
                    RawValue::bool(context.in_test()),
                ]
            });
        }
    }

    fn push_string_lit(&mut self, span: Span, value: &syn::LitStr) {
        let (line, col) = Self::line_col(span);
        self.contexts.push(
            self.facts,
            Sites::STRINGS,
            (line, col),
            self.context.in_test(),
        );
        self.facts.push(REL_STRING_LIT, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(value.value()),
            ]
        });
    }

    fn extract_macro_string_lits(&mut self, tokens: TokenStream) {
        for tree in tokens {
            match tree {
                TokenTree::Group(group) => self.extract_macro_string_lits(group.stream()),
                TokenTree::Literal(lit) => {
                    let raw = lit.to_string();
                    if raw.starts_with('"') || raw.starts_with("r\"") || raw.starts_with("r#") {
                        if let Ok(parsed) = syn::parse_str::<syn::LitStr>(&raw) {
                            self.push_string_lit(lit.span(), &parsed);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn collect_use_tree(
        &mut self,
        tree: &syn::UseTree,
        prefix: &mut Vec<String>,
        is_pub: bool,
        span: Span,
    ) {
        match tree {
            syn::UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.collect_use_tree(&p.tree, prefix, is_pub, span);
                prefix.pop();
            }
            syn::UseTree::Name(n) => {
                let ident = n.ident.to_string();
                let spec = prefix.join("::");
                let mut full = prefix.clone();
                full.push(ident.clone());
                let joined = full.join("::");
                self.use_aliases.insert(ident.clone(), joined.clone());
                self.emit_import(&joined);
                self.push_path_ref(n.span(), &joined, "use", false);
                self.facts.push(REL_IMPORT_SYMBOL, || {
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::str(if spec.is_empty() {
                            joined.as_str()
                        } else {
                            spec.as_str()
                        }),
                        RawValue::str(&ident),
                    ]
                });
                if is_pub {
                    self.push_export(span, &ident, "reexport");
                }
            }
            syn::UseTree::Rename(r) => {
                let ident = r.ident.to_string();
                let rename = r.rename.to_string();
                let spec = prefix.join("::");
                let mut full = prefix.clone();
                full.push(ident.clone());
                let joined = full.join("::");
                self.use_aliases.insert(rename.clone(), joined.clone());
                self.emit_import(&joined);
                self.push_path_ref(r.span(), &joined, "use", false);
                self.facts.push(REL_IMPORT_SYMBOL, || {
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::str(if spec.is_empty() {
                            joined.as_str()
                        } else {
                            spec.as_str()
                        }),
                        RawValue::str(&ident),
                    ]
                });
                if is_pub {
                    self.push_export(span, &rename, "reexport");
                }
            }
            syn::UseTree::Glob(glob) => {
                let spec = prefix.join("::");
                let target = format!("{spec}::*");
                self.emit_import(&target);
                self.push_path_ref(glob.span(), &target, "use", false);
                self.facts.push(REL_IMPORT_SYMBOL, || {
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::str(&spec),
                        RawValue::str("*"),
                    ]
                });
                if is_pub {
                    let (line, col) = Self::line_col(span);
                    self.facts.push(REL_GLOB_EXPORT, || {
                        vec![
                            RawValue::str(self.rel_path),
                            RawValue::int(line),
                            RawValue::int(col),
                            RawValue::str(&target),
                        ]
                    });
                    self.push_export(span, &target, "reexport");
                }
            }
            syn::UseTree::Group(g) => {
                for item in &g.items {
                    self.collect_use_tree(item, prefix, is_pub, span);
                }
            }
        }
    }

    fn record_fn_signature(
        &mut self,
        sig: &syn::Signature,
        attrs: &[syn::Attribute],
        span: Span,
        definition: Option<(&syn::Visibility, &str)>,
        body_lines: i64,
    ) -> (Option<String>, Option<crate::source::Pos>) {
        let name = sig.ident.to_string();
        let (line, col) = Self::line_col(span);
        let is_test_fn = has_test_attr(attrs);
        self.context.explicit_test |= is_test_fn;
        if let Some((vis, kind)) = definition {
            self.push_symbol_decl(span, &name, kind, vis);
        }
        let is_exported = matches!(definition, Some((syn::Visibility::Public(_), _)));

        self.record_attrs(attrs, Some(span), Some(&name));
        // Inputs and return types use the normal visitor below. Walk the remaining
        // signature for attributes only, without emitting new type or call facts.
        if self.needs_attr_details || self.needs_conditional_attr {
            struct SignatureAttrs<'v, 'a, 'n>(&'v mut RustVisitor<'a, 'n>);
            impl<'ast> Visit<'ast> for SignatureAttrs<'_, '_, '_> {
                fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
                    self.0.record_attr_details(attr);
                }
            }
            let mut visitor = SignatureAttrs(self);
            for attr in attrs {
                visitor.visit_attribute(attr);
            }
            visitor.visit_generics(&sig.generics);
            if let Some(variadic) = &sig.variadic {
                visitor.visit_variadic(variadic);
            }
        }

        self.contexts.push(
            self.facts,
            Sites::DEFINITIONS,
            (line, col),
            self.context.in_test(),
        );
        self.facts.push(REL_DEF, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(&name),
            ]
        });
        self.facts.push(REL_FN_META, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(&name),
                RawValue::bool(sig.asyncness.is_some()),
                RawValue::bool(is_exported),
                RawValue::int(sig.inputs.len() as i64),
                RawValue::int(body_lines),
            ]
        });
        if is_exported {
            self.push_export(span, &name, "fn");
        }

        if is_test_fn {
            self.facts.push(REL_TEST_FN, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(&name),
                ]
            });
        }

        if sig.unsafety.is_some() {
            self.facts.push(REL_UNSAFE_SITE, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str("fn"),
                ]
            });
        }

        if let syn::ReturnType::Type(_, ty) = &sig.output {
            if let syn::Type::Tuple(tuple) = ty.as_ref() {
                if tuple.elems.is_empty() {
                    self.facts.push(REL_UNIT_RETURN, || {
                        vec![
                            RawValue::str(self.rel_path),
                            RawValue::int(line),
                            RawValue::int(col),
                            RawValue::str(&name),
                        ]
                    });
                }
            }
        }

        let prev_in_param = self.in_fn_param;
        self.in_fn_param = true;
        for arg in &sig.inputs {
            visit::visit_fn_arg(self, arg);
        }
        self.in_fn_param = false;
        visit::visit_return_type(self, &sig.output);
        self.in_fn_param = prev_in_param;

        let prev_fn = self.current_fn.replace(name);
        (prev_fn, self.sites.owner.replace((line, col)))
    }
}

// These nodes only pass their guards to descendants. Keep entry and exit paired.
macro_rules! cfg_scopes {
    ($($visit:ident: $node:ident),+ $(,)?) => {
        $(
            fn $visit(&mut self, node: &'ast syn::$node) {
                let saved = self.push_cfg_guards(&node.attrs);
                visit::$visit(self, node);
                self.restore_cfg(saved);
            }
        )+
    };
}

impl<'ast, 'a, 'n> Visit<'ast> for RustVisitor<'a, 'n> {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        self.record_attr_details(attr);
        visit::visit_attribute(self, attr);
    }

    cfg_scopes! {
        visit_item_foreign_mod: ItemForeignMod,
        visit_item_macro: ItemMacro,
        visit_item_trait_alias: ItemTraitAlias,
        visit_item_union: ItemUnion,
        visit_foreign_item_fn: ForeignItemFn,
        visit_foreign_item_macro: ForeignItemMacro,
        visit_foreign_item_static: ForeignItemStatic,
        visit_impl_item_macro: ImplItemMacro,
        visit_impl_item_type: ImplItemType,
        visit_trait_item_const: TraitItemConst,
        visit_trait_item_macro: TraitItemMacro,
        visit_trait_item_type: TraitItemType,
        visit_const_param: ConstParam,
        visit_type_param: TypeParam,
        visit_pat_type: PatType,
        visit_receiver: Receiver,
        visit_bare_fn_arg: BareFnArg,
        visit_stmt_macro: StmtMacro,
        visit_field_value: FieldValue,
        visit_field_pat: FieldPat,
        visit_variant: Variant,
        visit_field: Field,
        visit_local: Local,
        visit_arm: Arm,
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let start = item_start(&node.attrs, Some(&node.vis), &[], node.use_token.span);
        self.record_attrs(&node.attrs, Some(start), None);
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let is_pub = matches!(node.vis, syn::Visibility::Public(_));
        self.collect_use_tree(&node.tree, &mut Vec::new(), is_pub, start);
        visit::visit_item_use(self, node);
        self.restore_cfg(saved_cfg);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let start = item_start(
            &node.attrs,
            Some(&node.vis),
            &[node.unsafety.map(|t| t.span)],
            node.mod_token.span,
        );
        self.record_attrs(&node.attrs, Some(start), None);
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let is_inline = node.content.is_some();
        self.context.explicit_test |= node.ident == "tests";
        let (line, col) = Self::line_col(start);
        self.facts.push(REL_MODULE_DECL, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(node.ident.to_string()),
                RawValue::bool(is_inline),
                RawValue::bool(self.context.in_test()),
            ]
        });
        let mut saved_len = 0;
        if let Some(dir) = &mut self.inline_mod_dir {
            let ident = node.ident.to_string();
            let name = ident.strip_prefix("r#").unwrap_or(&ident);
            if is_inline {
                saved_len = dir.len();
                if let Some(path) = node.attrs.iter().find(|attr| attr.path().is_ident("path")) {
                    dir.push_str(&quote_attr_tokens(path));
                } else {
                    dir.push_str(name);
                }
                dir.push('/');
            } else {
                self.facts.push(REL_MODULE_STEM, || {
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::str(format!("{dir}{name}")),
                    ]
                });
            }
        }
        let saved_aliases = is_inline.then(|| self.use_aliases.clone());
        if is_inline {
            self.inline_mod_depth += 1;
        }
        visit::visit_item_mod(self, node);
        if is_inline {
            self.inline_mod_depth -= 1;
            if let Some(dir) = &mut self.inline_mod_dir {
                dir.truncate(saved_len);
            }
        }
        if let Some(aliases) = saved_aliases {
            self.use_aliases = aliases;
        }
        self.restore_cfg(saved_cfg);
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        // Only a direct `use` item can add aliases that outlive the visit of its statement.
        // Nested blocks and inline modules restore their own aliases.
        let has_use = node
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, syn::Stmt::Item(syn::Item::Use(_))));
        let saved_aliases = has_use.then(|| self.use_aliases.clone());
        visit::visit_block(self, node);
        if let Some(aliases) = saved_aliases {
            self.use_aliases = aliases;
        }
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        let start = item_start(&node.attrs, Some(&node.vis), &[], node.struct_token.span);
        self.record_attrs(&node.attrs, Some(start), None);
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let (line, col) = Self::line_col(start);
        let name = node.ident.to_string();
        self.facts.push(REL_STRUCT_DEF, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(&name),
            ]
        });
        self.push_symbol_decl(start, &name, "struct", &node.vis);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(start, &name, "type");
        }
        visit::visit_item_struct(self, node);
        self.restore_cfg(saved_cfg);
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        let start = item_start(&node.attrs, Some(&node.vis), &[], node.enum_token.span);
        self.record_attrs(&node.attrs, Some(start), None);
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let name = node.ident.to_string();
        self.push_symbol_decl(start, &name, "enum", &node.vis);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(start, &name, "type");
        }
        visit::visit_item_enum(self, node);
        self.restore_cfg(saved_cfg);
    }

    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        let start = item_start(&node.attrs, Some(&node.vis), &[], node.type_token.span);
        self.record_attrs(&node.attrs, Some(start), None);
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let name = node.ident.to_string();
        self.push_symbol_decl(start, &name, "type", &node.vis);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(start, &name, "type");
        }
        visit::visit_item_type(self, node);
        self.restore_cfg(saved_cfg);
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        let start = item_start(&node.attrs, Some(&node.vis), &[], node.const_token.span);
        self.record_attrs(&node.attrs, Some(start), None);
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let (line, col) = Self::line_col(start);
        let name = node.ident.to_string();
        self.facts.push(REL_CONST_DEF, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(&name),
                RawValue::str(type_to_string(&node.ty)),
                RawValue::bool(self.context.in_test()),
            ]
        });
        self.push_symbol_decl(start, &name, "const", &node.vis);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(start, &name, "const");
        }
        visit::visit_item_const(self, node);
        self.restore_cfg(saved_cfg);
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        let start = item_start(&node.attrs, Some(&node.vis), &[], node.static_token.span);
        self.record_attrs(&node.attrs, Some(start), None);
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let (line, col) = Self::line_col(start);
        let name = node.ident.to_string();
        self.facts.push(REL_CONST_DEF, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(&name),
                RawValue::str(type_to_string(&node.ty)),
                RawValue::bool(self.context.in_test()),
            ]
        });
        self.push_symbol_decl(start, &name, "static", &node.vis);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(start, &name, "const");
        }
        visit::visit_item_static(self, node);
        self.restore_cfg(saved_cfg);
    }

    fn visit_impl_item_const(&mut self, node: &'ast syn::ImplItemConst) {
        let start = item_start(
            &node.attrs,
            Some(&node.vis),
            &[node.defaultness.map(|t| t.span)],
            node.const_token.span,
        );
        self.record_attrs(&node.attrs, Some(start), None);
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let (line, col) = Self::line_col(start);
        self.facts.push(REL_CONST_DEF, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(node.ident.to_string()),
                RawValue::str(type_to_string(&node.ty)),
                RawValue::bool(self.context.in_test()),
            ]
        });
        visit::visit_impl_item_const(self, node);
        self.restore_cfg(saved_cfg);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        let start = item_start(
            &node.attrs,
            None,
            &[
                node.defaultness.map(|t| t.span),
                node.unsafety.map(|t| t.span),
            ],
            node.impl_token.span,
        );
        self.record_attrs(&node.attrs, Some(start), None);
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        if node.unsafety.is_some() {
            let (line, col) = Self::line_col(start);
            self.facts.push(REL_UNSAFE_SITE, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str("impl"),
                ]
            });
        }
        visit::visit_item_impl(self, node);
        self.restore_cfg(saved_cfg);
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        let start = item_start(
            &node.attrs,
            Some(&node.vis),
            &[
                node.unsafety.map(|t| t.span),
                node.auto_token.map(|t| t.span),
            ],
            node.trait_token.span,
        );
        self.record_attrs(&node.attrs, Some(start), None);
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let name = node.ident.to_string();
        if node.unsafety.is_some() {
            let (line, col) = Self::line_col(start);
            self.facts.push(REL_UNSAFE_SITE, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str("trait"),
                ]
            });
        }
        self.push_symbol_decl(start, &name, "trait", &node.vis);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(start, &name, "type");
        }
        visit::visit_item_trait(self, node);
        self.restore_cfg(saved_cfg);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let body_lines = Self::span_lines(node.block.brace_token.span.join());
        let (prev_fn, prev_owner) = self.record_fn_signature(
            &node.sig,
            &node.attrs,
            node.sig.span(),
            Some((&node.vis, "fn")),
            body_lines,
        );
        self.without_outer_loops(|v| v.visit_block(&node.block));
        self.current_fn = prev_fn;
        self.sites.owner = prev_owner;
        self.restore_cfg(saved_cfg);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let body_lines = Self::span_lines(node.block.brace_token.span.join());
        let (prev_fn, prev_owner) = self.record_fn_signature(
            &node.sig,
            &node.attrs,
            node.sig.span(),
            Some((&node.vis, "method")),
            body_lines,
        );
        self.without_outer_loops(|v| v.visit_block(&node.block));
        self.current_fn = prev_fn;
        self.sites.owner = prev_owner;
        self.restore_cfg(saved_cfg);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let body_lines = node
            .default
            .as_ref()
            .map(|b| Self::span_lines(b.brace_token.span.join()))
            .unwrap_or(1);
        let (prev_fn, prev_owner) =
            self.record_fn_signature(&node.sig, &node.attrs, node.sig.span(), None, body_lines);
        if let Some(block) = &node.default {
            self.without_outer_loops(|v| v.visit_block(block));
        }
        self.current_fn = prev_fn;
        self.sites.owner = prev_owner;
        self.restore_cfg(saved_cfg);
    }

    fn visit_type_reference(&mut self, node: &'ast syn::TypeReference) {
        self.borrowed_depth += 1;
        visit::visit_type_reference(self, node);
        self.borrowed_depth -= 1;
    }

    fn visit_type_path(&mut self, node: &'ast syn::TypePath) {
        if self.needs_path_site() {
            let context = if self.in_fn_param { "fn_param" } else { "type" };
            self.push_path_ref(
                path_start(&node.path),
                self.resolve_path(&node.path),
                context,
                self.borrowed_depth > 0,
            );
        }
        visit::visit_type_path(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if self.needs_path_site() {
            let (resolved, was_expanded) = self.resolve_path_with_flag(&node.path);
            if was_expanded || node.path.segments.len() > 1 {
                self.push_path_ref(path_start(&node.path), resolved, "expr_path", false);
            }
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_expr(&mut self, node: &'ast syn::Expr) {
        if let Some(attrs) = expr_attrs(node).filter(|attrs| !attrs.is_empty()) {
            let saved_cfg = self.push_cfg_guards(attrs);
            visit::visit_expr(self, node);
            self.restore_cfg(saved_cfg);
        } else {
            visit::visit_expr(self, node);
        }
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        let start = item_start(
            &node.attrs,
            None,
            &[node.label.as_ref().map(|l| l.name.apostrophe)],
            node.for_token.span,
        );
        self.loop_depth += 1;
        let (line, col) = Self::line_col(start);
        self.facts.push(REL_LOOP_STMT, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::int(self.loop_depth),
                RawValue::str("for"),
            ]
        });
        visit::visit_expr_for_loop(self, node);
        self.loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        let start = item_start(
            &node.attrs,
            None,
            &[node.label.as_ref().map(|l| l.name.apostrophe)],
            node.while_token.span,
        );
        self.loop_depth += 1;
        let (line, col) = Self::line_col(start);
        self.facts.push(REL_LOOP_STMT, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::int(self.loop_depth),
                RawValue::str("while"),
            ]
        });
        visit::visit_expr_while(self, node);
        self.loop_depth -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast syn::ExprLoop) {
        let start = item_start(
            &node.attrs,
            None,
            &[node.label.as_ref().map(|l| l.name.apostrophe)],
            node.loop_token.span,
        );
        self.loop_depth += 1;
        let (line, col) = Self::line_col(start);
        self.facts.push(REL_LOOP_STMT, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::int(self.loop_depth),
                RawValue::str("loop"),
            ]
        });
        visit::visit_expr_loop(self, node);
        self.loop_depth -= 1;
    }

    fn visit_expr_await(&mut self, node: &'ast syn::ExprAwait) {
        let start = item_start(&node.attrs, None, &[], expr_start(&node.base));
        if self.loop_depth > 0 {
            let (line, col) = Self::line_col(start);
            self.facts.push(REL_AWAIT_IN_LOOP, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::int(self.loop_depth),
                ]
            });
        }
        // Creating a future does not run it. Only a direct await enters its body here.
        self.immediate_body = matches!(
            ungroup_expr(&node.base),
            syn::Expr::Async(_) | syn::Expr::Call(_)
        );
        visit::visit_expr_await(self, node);
    }

    fn visit_expr_async(&mut self, node: &'ast syn::ExprAsync) {
        if std::mem::take(&mut self.immediate_body) {
            visit::visit_expr_async(self, node);
        } else {
            self.without_outer_loops(|v| visit::visit_expr_async(v, node));
        }
    }

    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        let start = item_start(&node.attrs, None, &[], node.unsafe_token.span);
        let (line, col) = Self::line_col(start);
        self.facts.push(REL_UNSAFE_SITE, || {
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str("block"),
            ]
        });
        visit::visit_expr_unsafe(self, node);
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        let previous = self.sites.owner;
        // Only the direct iterator argument inherits the owner, not a closure it creates.
        let iterator = std::mem::take(&mut self.iterator_callback);
        if !iterator || node.asyncness.is_some() {
            self.sites.owner = None;
        }
        if std::mem::take(&mut self.immediate_body) || (iterator && node.asyncness.is_none()) {
            visit::visit_expr_closure(self, node);
        } else {
            self.without_outer_loops(|v| visit::visit_expr_closure(v, node));
        }
        self.sites.owner = previous;
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        let any_needed = self.sites.enabled
            || self.contexts.wants(Sites::CALLS)
            || [REL_CALL, REL_CALL_EDGE, REL_LOOP_CALL, REL_CALL_ARG]
                .into_iter()
                .any(|rel| self.facts.wants(rel));
        if let (true, syn::Expr::Path(expr_path)) = (any_needed, node.func.as_ref()) {
            let start = item_start(&node.attrs, None, &[], expr_start(&node.func));
            let callee = self.resolve_path(&expr_path.path);
            let (line, col) = Self::line_col(start);
            self.contexts.push(
                self.facts,
                Sites::CALLS,
                (line, col),
                self.context.in_test(),
            );
            self.facts.push_call(&callee, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(&callee),
                    RawValue::bool(self.context.in_test()),
                ]
            });
            if self.sites.enabled {
                let adjusted;
                let target = if self.inline_mod_depth != 0 && callee.starts_with("super::") {
                    adjusted = adjust_inline_mod_super(&callee, self.inline_mod_depth);
                    &adjusted
                } else {
                    &callee
                };
                self.sites
                    .push(self.facts, self.rel_path, (line, col), target);
            }
            if let Some(caller) = &self.current_fn {
                self.facts.push(REL_CALL_EDGE, || {
                    vec![RawValue::str(caller), RawValue::str(&callee)]
                });
            }
            let effective_loop_depth = self.loop_depth + self.callback_loop_depth;
            if effective_loop_depth > 0 {
                self.facts.push(REL_LOOP_CALL, || {
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::str(&callee),
                        RawValue::int(effective_loop_depth),
                        RawValue::bool(self.context.in_test()),
                    ]
                });
            }
            self.emit_call_args(line, col, &callee, &node.args, &node.paren_token);
        }
        let awaited = self.immediate_body;
        self.immediate_body = (self.loop_depth != 0 || self.callback_loop_depth != 0)
            && matches!(ungroup_expr(&node.func), syn::Expr::Closure(f) if f.asyncness.is_none() || awaited);
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let start = item_start(&node.attrs, None, &[], expr_start(&node.receiver));
        let method = node.method.to_string();
        let (line, col) = Self::line_col(start);
        let (method_line, method_col) = Self::line_col(node.method.span());
        self.contexts.push(
            self.facts,
            Sites::METHODS,
            (line, col),
            self.context.in_test(),
        );
        if self.facts.wants(REL_METHOD_CALL) {
            let receiver = receiver_hint(&node.receiver);
            self.facts.push(REL_METHOD_CALL, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(&method),
                    RawValue::str(&receiver),
                    RawValue::bool(self.context.in_test()),
                ]
            });
        }
        if self.facts.wants(REL_METHOD_CHAIN) {
            let (root, full_chain) = self.resolve_method_chain(&node.receiver, &method);
            self.facts.push(REL_METHOD_CHAIN, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(method_line),
                    RawValue::int(method_col),
                    RawValue::str(&root),
                    RawValue::str(&method),
                    RawValue::str(&full_chain),
                    RawValue::bool(self.context.in_test()),
                ]
            });
        }
        if self.needs_method_receiver {
            if let syn::Expr::MethodCall(receiver) = chain_receiver(&node.receiver) {
                let (line, col) = Self::line_col(receiver.method.span());
                self.facts.push(REL_METHOD_CHAIN_LINK, || {
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(method_line),
                        RawValue::int(method_col),
                        RawValue::int(line),
                        RawValue::int(col),
                    ]
                });
            }
        }
        self.emit_call_args(
            method_line,
            method_col,
            &method,
            &node.args,
            &node.paren_token,
        );
        self.sites
            .push(self.facts, self.rel_path, (line, col), &method);
        if let Some(caller) = &self.current_fn {
            self.facts.push(REL_CALL_EDGE, || {
                vec![RawValue::str(caller), RawValue::str(&method)]
            });
        }
        let effective_loop_depth = self.loop_depth + self.callback_loop_depth;
        if effective_loop_depth > 0 {
            self.facts.push(REL_LOOP_CALL, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(&method),
                    RawValue::int(effective_loop_depth),
                    RawValue::bool(self.context.in_test()),
                ]
            });
        }
        if is_rust_iterator_method(&method) {
            for attr in &node.attrs {
                self.visit_attribute(attr);
            }
            self.visit_expr(&node.receiver);
            if let Some(turbofish) = &node.turbofish {
                self.visit_angle_bracketed_generic_arguments(turbofish);
            }
            for arg in &node.args {
                if matches!(ungroup_expr(arg), syn::Expr::Closure(_)) {
                    self.callback_loop_depth += 1;
                    self.iterator_callback = true;
                    self.visit_expr(arg);
                    self.callback_loop_depth -= 1;
                } else {
                    self.visit_expr(arg);
                }
            }
        } else {
            visit::visit_expr_method_call(self, node);
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if self.facts.wants(REL_MACRO_CALL) {
            let name = path_to_string(&node.path);
            let (line, col) = Self::line_col(path_start(&node.path));
            self.facts.push(REL_MACRO_CALL, || {
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(name),
                    RawValue::bool(self.context.in_test()),
                ]
            });
        }
        if self.contexts.wants(Sites::STRINGS) || self.facts.wants(REL_STRING_LIT) {
            self.extract_macro_string_lits(node.tokens.clone());
        }
        visit::visit_macro(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        if self.contexts.wants(Sites::STRINGS) || self.facts.wants(REL_STRING_LIT) {
            self.push_string_lit(node.span(), node);
        }
    }
}

fn visibility_to_string(vis: &syn::Visibility) -> String {
    match vis {
        syn::Visibility::Public(_) => "pub".into(),
        syn::Visibility::Restricted(r) => format!("pub({})", path_to_string(&r.path)),
        syn::Visibility::Inherited => "private".into(),
    }
}

fn path_to_string(path: &syn::Path) -> String {
    if path.segments.len() == 1 {
        return path.segments[0].ident.to_string();
    }
    path.segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn type_to_string(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(p) => {
            let base = path_to_string(&p.path);
            if let Some(last) = p.path.segments.last() {
                if let syn::PathArguments::AngleBracketed(args) = &last.arguments {
                    let inner: Vec<String> = args
                        .args
                        .iter()
                        .filter_map(|arg| match arg {
                            syn::GenericArgument::Type(t) => Some(type_to_string(t)),
                            _ => None,
                        })
                        .collect();
                    if !inner.is_empty() {
                        return format!("{base}<{}>", inner.join(","));
                    }
                }
            }
            base
        }
        syn::Type::Reference(r) => {
            let mut_prefix = if r.mutability.is_some() { "mut " } else { "" };
            format!("&{mut_prefix}{}", type_to_string(&r.elem))
        }
        syn::Type::Slice(s) => format!("[{}]", type_to_string(&s.elem)),
        syn::Type::Array(a) => format!("[{};_]", type_to_string(&a.elem)),
        syn::Type::Tuple(t) => {
            let elems: Vec<String> = t.elems.iter().map(type_to_string).collect();
            format!("({})", elems.join(","))
        }
        syn::Type::Ptr(p) => {
            let kw = if p.mutability.is_some() {
                "mut"
            } else {
                "const"
            };
            format!("*{kw} {}", type_to_string(&p.elem))
        }
        syn::Type::Paren(p) => type_to_string(&p.elem),
        syn::Type::Group(g) => type_to_string(&g.elem),
        _ => "<type>".into(),
    }
}

fn quote_attr_tokens(attr: &syn::Attribute) -> String {
    match &attr.meta {
        syn::Meta::Path(_) => String::new(),
        syn::Meta::List(list) => list.tokens.to_string(),
        syn::Meta::NameValue(nv) => match &nv.value {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) => s.value(),
            other => {
                let mut buf = String::new();
                if let syn::Expr::Lit(syn::ExprLit { lit, .. }) = other {
                    match lit {
                        syn::Lit::Bool(b) => buf.push_str(if b.value { "true" } else { "false" }),
                        syn::Lit::Int(i) => buf.push_str(i.base10_digits()),
                        _ => {}
                    }
                }
                buf
            }
        },
    }
}

fn has_test_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let name = path_to_string(attr.path());
        name == "test" || name.ends_with("::test")
    })
}

fn is_test_path(rel_path: &str) -> bool {
    rel_path.starts_with("tests/")
        || rel_path.contains("/tests/")
        || rel_path.ends_with("_test.rs")
        || rel_path.ends_with("_tests.rs")
}

fn is_rust_iterator_method(method: &str) -> bool {
    matches!(
        method,
        "for_each"
            | "try_for_each"
            | "map"
            | "filter"
            | "filter_map"
            | "flat_map"
            | "fold"
            | "try_fold"
            | "reduce"
            | "any"
            | "all"
            | "find"
            | "find_map"
            | "position"
            | "rposition"
            | "inspect"
            | "retain"
            | "retain_mut"
            | "scan"
            | "take_while"
            | "skip_while"
            | "partition"
    )
}

fn ungroup_expr(mut expr: &syn::Expr) -> &syn::Expr {
    loop {
        expr = match expr {
            syn::Expr::Paren(p) => &p.expr,
            syn::Expr::Group(g) => &g.expr,
            _ => return expr,
        };
    }
}

fn chain_receiver(mut expr: &syn::Expr) -> &syn::Expr {
    loop {
        expr = match expr {
            syn::Expr::Try(t) => &t.expr,
            syn::Expr::Paren(p) => &p.expr,
            syn::Expr::Group(g) => &g.expr,
            syn::Expr::Reference(r) => &r.expr,
            syn::Expr::Await(a) => &a.base,
            _ => return expr,
        };
    }
}

fn receiver_hint(expr: &syn::Expr) -> String {
    match expr {
        syn::Expr::Path(p) => path_to_string(&p.path),
        syn::Expr::Field(f) => match &f.member {
            syn::Member::Named(id) => id.to_string(),
            syn::Member::Unnamed(idx) => idx.index.to_string(),
        },
        syn::Expr::Call(c) => {
            if let syn::Expr::Path(p) = c.func.as_ref() {
                path_to_string(&p.path)
            } else {
                "<call>".into()
            }
        }
        syn::Expr::MethodCall(m) => m.method.to_string(),
        _ => "<expr>".into(),
    }
}

/// Adjusts leading `super::` segments for `use` statements inside inline `mod foo { ... }`
/// blocks so `mod tests { use super::*; }` resolves to the current file (`self::*`) rather than
/// falsely pointing at the parent module directory.
fn adjust_inline_mod_super(spec: &str, inline_mod_depth: usize) -> String {
    if inline_mod_depth == 0 || !spec.starts_with("super::") {
        return spec.to_owned();
    }
    let segs: Vec<&str> = spec.split("::").collect();
    let leading_supers = segs.iter().take_while(|&&s| s == "super").count();
    if leading_supers <= inline_mod_depth {
        let rest = &segs[leading_supers..];
        if rest.is_empty() {
            "self".to_owned()
        } else {
            format!("self::{}", rest.join("::"))
        }
    } else {
        segs[inline_mod_depth..].join("::")
    }
}

/// Returns the outer attributes attached to any `syn::Expr` variant that supports attributes.
fn expr_attrs(expr: &syn::Expr) -> Option<&[syn::Attribute]> {
    match expr {
        syn::Expr::Array(e) => Some(&e.attrs),
        syn::Expr::Assign(e) => Some(&e.attrs),
        syn::Expr::Async(e) => Some(&e.attrs),
        syn::Expr::Await(e) => Some(&e.attrs),
        syn::Expr::Binary(e) => Some(&e.attrs),
        syn::Expr::Block(e) => Some(&e.attrs),
        syn::Expr::Break(e) => Some(&e.attrs),
        syn::Expr::Call(e) => Some(&e.attrs),
        syn::Expr::Cast(e) => Some(&e.attrs),
        syn::Expr::Closure(e) => Some(&e.attrs),
        syn::Expr::Const(e) => Some(&e.attrs),
        syn::Expr::Continue(e) => Some(&e.attrs),
        syn::Expr::Field(e) => Some(&e.attrs),
        syn::Expr::ForLoop(e) => Some(&e.attrs),
        syn::Expr::Group(e) => Some(&e.attrs),
        syn::Expr::If(e) => Some(&e.attrs),
        syn::Expr::Index(e) => Some(&e.attrs),
        syn::Expr::Let(e) => Some(&e.attrs),
        syn::Expr::Lit(e) => Some(&e.attrs),
        syn::Expr::Loop(e) => Some(&e.attrs),
        syn::Expr::Macro(e) => Some(&e.attrs),
        syn::Expr::Match(e) => Some(&e.attrs),
        syn::Expr::MethodCall(e) => Some(&e.attrs),
        syn::Expr::Paren(e) => Some(&e.attrs),
        syn::Expr::Path(e) => Some(&e.attrs),
        syn::Expr::Range(e) => Some(&e.attrs),
        syn::Expr::RawAddr(e) => Some(&e.attrs),
        syn::Expr::Reference(e) => Some(&e.attrs),
        syn::Expr::Repeat(e) => Some(&e.attrs),
        syn::Expr::Return(e) => Some(&e.attrs),
        syn::Expr::Struct(e) => Some(&e.attrs),
        syn::Expr::Try(e) => Some(&e.attrs),
        syn::Expr::TryBlock(e) => Some(&e.attrs),
        syn::Expr::Tuple(e) => Some(&e.attrs),
        syn::Expr::Unary(e) => Some(&e.attrs),
        syn::Expr::Unsafe(e) => Some(&e.attrs),
        syn::Expr::While(e) => Some(&e.attrs),
        syn::Expr::Yield(e) => Some(&e.attrs),
        _ => None,
    }
}

/// Parses a `#[cfg(...)]` token stream into normalized predicate tokens.
/// `all(a, b)` flattens into `a` and `b`; `not(a)` wraps as `not(a)`; `any(a, b)` preserves
/// disjunction as `any(a|b)` so disjunctive guards never impersonate unconditional guards.
fn collect_cfg_tokens(tokens: TokenStream, out: &mut Vec<String>) {
    let items: Vec<TokenTree> = tokens.into_iter().collect();
    let mut idx = 0usize;
    while idx < items.len() {
        match &items[idx] {
            TokenTree::Punct(p) if p.as_char() == ',' => {
                idx += 1;
            }
            TokenTree::Ident(id) => {
                let name = id.to_string();
                if idx + 1 < items.len() {
                    if let TokenTree::Group(group) = &items[idx + 1] {
                        if name == "all" {
                            collect_cfg_tokens(group.stream(), out);
                        } else if name == "not" {
                            let mut inner = Vec::new();
                            collect_cfg_tokens(group.stream(), &mut inner);
                            if !inner.is_empty() {
                                out.push(format!("not({})", inner.join(",")));
                            }
                        } else if name == "any" {
                            let mut inner = Vec::new();
                            collect_cfg_tokens(group.stream(), &mut inner);
                            if !inner.is_empty() {
                                out.push(format!("any({})", inner.join("|")));
                            }
                        } else {
                            out.push(format!("{name}({})", group.stream()));
                        }
                        idx += 2;
                        continue;
                    }
                }
                if idx + 2 < items.len() {
                    if let TokenTree::Punct(p) = &items[idx + 1] {
                        if p.as_char() == '=' {
                            let val = items[idx + 2].to_string().trim_matches('"').to_owned();
                            out.push(format!("{name}={val}"));
                            idx += 3;
                            continue;
                        }
                    }
                }
                out.push(name);
                idx += 1;
            }
            _ => {
                idx += 1;
            }
        }
    }
}
