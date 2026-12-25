mod comments;
mod spans;
#[cfg(test)]
mod tests;

use std::collections::HashMap;

use lawgiver_core::extractor::{ExtractInput, Extractor};
use lawgiver_core::facts::{
    RawFact, RawValue, RelationDomain, REL_ATTR, REL_AWAIT_IN_LOOP, REL_CALL, REL_CALL_EDGE,
    REL_COMMENT, REL_DEF, REL_EXPORT, REL_FILE, REL_FN_META, REL_IGNORED_TEST, REL_IMPORT,
    REL_IMPORT_SYMBOL, REL_IMPORT_TYPE, REL_LINE_COUNT, REL_LOOP_CALL, REL_LOOP_STMT,
    REL_METHOD_CALL, REL_RUST_CALL_ARG, REL_RUST_CONST, REL_RUST_DEF, REL_RUST_GLOB_EXPORT,
    REL_RUST_MACRO_CALL, REL_RUST_METHOD_CHAIN, REL_RUST_MOD, REL_RUST_PATH_REF,
    REL_RUST_STRUCT_DEF, REL_RUST_UNIT_RETURN, REL_RUST_UNSAFE, REL_STRING_LIT, REL_SUPPRESSION,
    REL_TEST_FN,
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
            emits: vec![
                REL_FILE.into(),
                REL_LINE_COUNT.into(),
                REL_DEF.into(),
                REL_CALL.into(),
                REL_METHOD_CALL.into(),
                REL_CALL_EDGE.into(),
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
                REL_RUST_UNSAFE.into(),
                REL_RUST_GLOB_EXPORT.into(),
                REL_RUST_UNIT_RETURN.into(),
                REL_RUST_MACRO_CALL.into(),
                REL_RUST_STRUCT_DEF.into(),
                REL_RUST_CONST.into(),
                REL_RUST_DEF.into(),
                REL_RUST_MOD.into(),
                REL_RUST_CALL_ARG.into(),
                REL_RUST_METHOD_CHAIN.into(),
                REL_RUST_PATH_REF.into(),
            ],
        }
    }
}

impl Default for RustExtractor {
    fn default() -> Self {
        Self::new()
    }
}

/// Selects the high-volume relations to build. Rare relations are always built.
struct RustNeeds {
    comment: bool,
    attr: bool,
    string_lit: bool,
    path_ref: bool,
    call: bool,
    call_edge: bool,
    loop_call: bool,
    call_arg: bool,
    method_call: bool,
    method_chain: bool,
    macro_call: bool,
}

impl RustNeeds {
    fn new(needed: &dyn Fn(&str) -> bool) -> Self {
        Self {
            comment: needed(REL_COMMENT),
            attr: needed(REL_ATTR) || needed(REL_SUPPRESSION) || needed(REL_IGNORED_TEST),
            string_lit: needed(REL_STRING_LIT),
            path_ref: needed(REL_RUST_PATH_REF),
            call: needed(REL_CALL),
            call_edge: needed(REL_CALL_EDGE),
            loop_call: needed(REL_LOOP_CALL),
            call_arg: needed(REL_RUST_CALL_ARG),
            method_call: needed(REL_METHOD_CALL),
            method_chain: needed(REL_RUST_METHOD_CHAIN),
            macro_call: needed(REL_RUST_MACRO_CALL),
        }
    }
}

impl Extractor for RustExtractor {
    fn id(&self) -> &str {
        "rust-syn"
    }

    fn version(&self) -> &str {
        "10"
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

    fn extract(&self, input: &ExtractInput<'_>) -> Result<Vec<RawFact>, CoreError> {
        self.extract_needed(input, &|_| true)
    }

    fn extract_needed(
        &self,
        input: &ExtractInput<'_>,
        needed: &dyn Fn(&str) -> bool,
    ) -> Result<Vec<RawFact>, CoreError> {
        let needs = RustNeeds::new(needed);
        let mut facts = Vec::new();
        let line_count = input.source.lines().count() as i64;
        facts.push(RawFact::new(
            REL_FILE,
            vec![RawValue::str(input.rel_path), RawValue::str("rust")],
        ));
        facts.push(RawFact::new(
            REL_LINE_COUNT,
            vec![RawValue::str(input.rel_path), RawValue::int(line_count)],
        ));

        if needs.comment {
            comments::extract_rust_comments(input.rel_path, input.source, &mut facts);
        }

        let Ok(syntax) = syn::parse_file(input.source) else {
            return Ok(facts);
        };

        let in_test_path = is_test_path(input.rel_path) || has_cfg_test(&syntax.attrs);
        let mut visitor = RustVisitor {
            rel_path: input.rel_path,
            facts: &mut facts,
            needs,
            in_test: in_test_path,
            current_fn: None,
            loop_depth: 0,
            callback_loop_depth: 0,
            use_aliases: HashMap::new(),
            cfg_guards: Vec::new(),
            borrowed_depth: 0,
            in_fn_param: false,
            inline_mod_depth: 0,
        };

        for attr in &syntax.attrs {
            visitor.record_attr(attr, None);
        }
        let _file_cfg = visitor.push_cfg_guards(&syntax.attrs);
        visitor.visit_file(&syntax);

        Ok(facts)
    }
}

struct RustVisitor<'a> {
    rel_path: &'a str,
    facts: &'a mut Vec<RawFact>,
    needs: RustNeeds,
    in_test: bool,
    current_fn: Option<String>,
    loop_depth: i64,
    callback_loop_depth: i64,
    use_aliases: HashMap<String, String>,
    cfg_guards: Vec<String>,
    borrowed_depth: usize,
    in_fn_param: bool,
    inline_mod_depth: usize,
}

impl<'a> RustVisitor<'a> {
    fn line_col(span: Span) -> (i64, i64) {
        let start = span.start();
        (start.line as i64, (start.column + 1) as i64)
    }

    fn record_attr(&mut self, attr: &syn::Attribute, fn_name: Option<&str>) {
        if !self.needs.attr {
            return;
        }
        let (line, col) = Self::line_col(attr.pound_token.span);
        let name = path_to_string(attr.path());
        let raw = quote_attr_tokens(attr);
        self.facts.push(RawFact::new(
            REL_ATTR,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(&name),
                RawValue::str(&raw),
            ],
        ));
        if name == "allow" || name == "expect" {
            self.facts.push(RawFact::new(
                REL_SUPPRESSION,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(format!("#[{name}({raw})]")),
                ],
            ));
        }
        if name == "ignore" {
            self.facts.push(RawFact::new(
                REL_IGNORED_TEST,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(fn_name.unwrap_or("unknown")),
                ],
            ));
        }
    }

    fn resolve_path(&self, path: &syn::Path) -> String {
        self.resolve_path_with_flag(path).0
    }

    fn resolve_path_with_flag(&self, path: &syn::Path) -> (String, bool) {
        let raw = path_to_string(path);
        let segments: Vec<&str> = raw.split("::").collect();
        if let Some((first, rest)) = segments.split_first() {
            if let Some(expanded) = self.use_aliases.get(*first) {
                let full = if rest.is_empty() {
                    expanded.clone()
                } else {
                    format!("{expanded}::{}", rest.join("::"))
                };
                return (full, true);
            }
        }
        (raw, false)
    }

    fn push_cfg_guards(&mut self, attrs: &[syn::Attribute]) -> usize {
        let saved = self.cfg_guards.len();
        // Only path references report cfg guards.
        if !self.needs.path_ref {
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

    fn cfg_guard_string(&self) -> String {
        self.cfg_guards.join(",")
    }

    fn push_path_ref(&mut self, span: Span, path: &str, context: &str, is_borrowed: bool) {
        if !self.needs.path_ref {
            return;
        }
        let (line, col) = Self::line_col(span);
        let cfg = self.cfg_guard_string();
        self.facts.push(RawFact::new(
            REL_RUST_PATH_REF,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(path),
                RawValue::str(context),
                RawValue::bool(is_borrowed),
                RawValue::str(cfg),
            ],
        ));
    }

    fn emit_import(&mut self, raw_target: &str) {
        let adjusted = adjust_inline_mod_super(raw_target, self.inline_mod_depth);
        self.facts.push(RawFact::new(
            REL_IMPORT,
            vec![RawValue::str(self.rel_path), RawValue::str(&adjusted)],
        ));
        if self.in_test && !is_test_path(self.rel_path) {
            self.facts.push(RawFact::new(
                REL_IMPORT_TYPE,
                vec![RawValue::str(self.rel_path), RawValue::str(&adjusted)],
            ));
        }
    }

    fn span_lines(span: Span) -> i64 {
        let start = span.start().line;
        let end = span.end().line;
        (end.saturating_sub(start) + 1) as i64
    }

    fn push_export(&mut self, span: Span, name: &str, kind: &str) {
        let (line, col) = Self::line_col(span);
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

    fn push_rust_def(
        &mut self,
        span: Span,
        name: &str,
        kind: &str,
        vis: &syn::Visibility,
        in_test: bool,
    ) {
        let (line, col) = Self::line_col(span);
        self.facts.push(RawFact::new(
            REL_RUST_DEF,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(name),
                RawValue::str(kind),
                RawValue::str(visibility_to_string(vis)),
                RawValue::bool(in_test),
            ],
        ));
    }

    fn classify_arg(&self, expr: &syn::Expr) -> (&'static str, String) {
        match expr {
            syn::Expr::Paren(p) => self.classify_arg(&p.expr),
            syn::Expr::Group(g) => self.classify_arg(&g.expr),
            syn::Expr::Lit(expr_lit) => match &expr_lit.lit {
                syn::Lit::Str(s) => ("string", s.value()),
                syn::Lit::Int(i) => ("int", i.base10_digits().to_owned()),
                syn::Lit::Bool(b) => ("bool", if b.value { "true" } else { "false" }.to_owned()),
                syn::Lit::Float(f) => ("expr", f.base10_digits().to_owned()),
                syn::Lit::Char(c) => ("string", c.value().to_string()),
                _ => ("expr", "<lit>".to_owned()),
            },
            syn::Expr::Path(p) => {
                if p.path.segments.len() == 1 && p.path.leading_colon.is_none() {
                    let ident = p.path.segments[0].ident.to_string();
                    if let Some(expanded) = self.use_aliases.get(&ident) {
                        ("path", expanded.clone())
                    } else {
                        ("ident", ident)
                    }
                } else {
                    ("path", self.resolve_path(&p.path))
                }
            }
            syn::Expr::Reference(r) => {
                let (kind, text) = self.classify_arg(&r.expr);
                if kind == "string" {
                    ("string", text)
                } else {
                    let mut_kw = if r.mutability.is_some() { "mut " } else { "" };
                    ("expr", format!("&{mut_kw}{text}"))
                }
            }
            syn::Expr::Field(f) => {
                let base = self.classify_arg(&f.base).1;
                let member = match &f.member {
                    syn::Member::Named(id) => id.to_string(),
                    syn::Member::Unnamed(idx) => idx.index.to_string(),
                };
                ("expr", format!("{base}.{member}"))
            }
            syn::Expr::Call(c) => {
                let callee = if let syn::Expr::Path(p) = c.func.as_ref() {
                    self.resolve_path(&p.path)
                } else {
                    "<call>".to_owned()
                };
                ("expr", format!("{callee}(...)"))
            }
            syn::Expr::MethodCall(m) => (
                "expr",
                format!("{}.{}()", receiver_hint(&m.receiver), m.method),
            ),
            syn::Expr::Macro(m) => ("expr", format!("{}!(...)", path_to_string(&m.mac.path))),
            syn::Expr::Array(a) => {
                let elems: Vec<String> = a.elems.iter().map(|e| self.classify_arg(e).1).collect();
                ("expr", format!("[{}]", elems.join(", ")))
            }
            syn::Expr::Unary(u) => {
                let inner = self.classify_arg(&u.expr).1;
                let op = match u.op {
                    syn::UnOp::Not(_) => "!",
                    syn::UnOp::Neg(_) => "-",
                    syn::UnOp::Deref(_) => "*",
                    _ => "",
                };
                ("expr", format!("{op}{inner}"))
            }
            _ => ("expr", "<expr>".to_owned()),
        }
    }

    fn resolve_method_chain(&self, expr: &syn::Expr, method: &str) -> (String, String) {
        let mut methods = vec![method.to_owned()];
        let mut cursor = expr;
        loop {
            match cursor {
                syn::Expr::MethodCall(m) => {
                    methods.push(m.method.to_string());
                    cursor = &m.receiver;
                }
                syn::Expr::Try(t) => cursor = &t.expr,
                syn::Expr::Paren(p) => cursor = &p.expr,
                syn::Expr::Group(g) => cursor = &g.expr,
                syn::Expr::Reference(r) => cursor = &r.expr,
                syn::Expr::Await(a) => cursor = &a.base,
                _ => break,
            }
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

    fn emit_call_args<'b>(
        &mut self,
        line: i64,
        col: i64,
        callee: &str,
        args: impl Iterator<Item = &'b syn::Expr>,
    ) {
        if !self.needs.call_arg {
            return;
        }
        for (idx, arg) in args.enumerate() {
            let (kind, text) = self.classify_arg(arg);
            self.facts.push(RawFact::new(
                REL_RUST_CALL_ARG,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(callee),
                    RawValue::int(idx as i64),
                    RawValue::str(kind),
                    RawValue::str(text),
                    RawValue::bool(self.in_test),
                ],
            ));
        }
    }

    fn extract_macro_string_lits(&mut self, tokens: TokenStream) {
        for tree in tokens {
            match tree {
                TokenTree::Group(group) => self.extract_macro_string_lits(group.stream()),
                TokenTree::Literal(lit) => {
                    let raw = lit.to_string();
                    if raw.starts_with('"') || raw.starts_with("r\"") || raw.starts_with("r#") {
                        if let Ok(parsed) = syn::parse_str::<syn::LitStr>(&raw) {
                            let (line, col) = Self::line_col(lit.span());
                            self.facts.push(RawFact::new(
                                REL_STRING_LIT,
                                vec![
                                    RawValue::str(self.rel_path),
                                    RawValue::int(line),
                                    RawValue::int(col),
                                    RawValue::str(parsed.value()),
                                ],
                            ));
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
                self.facts.push(RawFact::new(
                    REL_IMPORT_SYMBOL,
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::str(if spec.is_empty() {
                            joined.as_str()
                        } else {
                            spec.as_str()
                        }),
                        RawValue::str(&ident),
                    ],
                ));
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
                self.facts.push(RawFact::new(
                    REL_IMPORT_SYMBOL,
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::str(if spec.is_empty() {
                            joined.as_str()
                        } else {
                            spec.as_str()
                        }),
                        RawValue::str(&ident),
                    ],
                ));
                if is_pub {
                    self.push_export(span, &rename, "reexport");
                }
            }
            syn::UseTree::Glob(glob) => {
                let spec = prefix.join("::");
                let target = format!("{spec}::*");
                self.emit_import(&target);
                self.push_path_ref(glob.span(), &target, "use", false);
                self.facts.push(RawFact::new(
                    REL_IMPORT_SYMBOL,
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::str(&spec),
                        RawValue::str("*"),
                    ],
                ));
                if is_pub {
                    let (line, col) = Self::line_col(span);
                    self.facts.push(RawFact::new(
                        REL_RUST_GLOB_EXPORT,
                        vec![
                            RawValue::str(self.rel_path),
                            RawValue::int(line),
                            RawValue::int(col),
                            RawValue::str(&target),
                        ],
                    ));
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
        is_exported: bool,
        body_lines: i64,
    ) -> (bool, Option<String>) {
        let name = sig.ident.to_string();
        let (line, col) = Self::line_col(span);
        let is_test_fn = has_test_attr(attrs);

        for attr in attrs {
            self.record_attr(attr, Some(&name));
        }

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
                RawValue::bool(sig.asyncness.is_some()),
                RawValue::bool(is_exported),
                RawValue::int(sig.inputs.len() as i64),
                RawValue::int(body_lines),
            ],
        ));
        if is_exported {
            self.push_export(span, &name, "fn");
        }

        if is_test_fn {
            self.facts.push(RawFact::new(
                REL_TEST_FN,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(&name),
                ],
            ));
        }

        if sig.unsafety.is_some() {
            self.facts.push(RawFact::new(
                REL_RUST_UNSAFE,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str("fn"),
                ],
            ));
        }

        if let syn::ReturnType::Type(_, ty) = &sig.output {
            if let syn::Type::Tuple(tuple) = ty.as_ref() {
                if tuple.elems.is_empty() {
                    self.facts.push(RawFact::new(
                        REL_RUST_UNIT_RETURN,
                        vec![
                            RawValue::str(self.rel_path),
                            RawValue::int(line),
                            RawValue::int(col),
                            RawValue::str(&name),
                        ],
                    ));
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

        let prev_in_test = self.in_test;
        let prev_fn = self.current_fn.replace(name);
        if is_test_fn || has_cfg_test(attrs) {
            self.in_test = true;
        }
        (prev_in_test, prev_fn)
    }
}

impl<'ast, 'a> Visit<'ast> for RustVisitor<'a> {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let start = item_start(&node.attrs, Some(&node.vis), &[], node.use_token.span);
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let is_pub = matches!(node.vis, syn::Visibility::Public(_));
        self.collect_use_tree(&node.tree, &mut Vec::new(), is_pub, start);
        visit::visit_item_use(self, node);
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let start = item_start(
            &node.attrs,
            Some(&node.vis),
            &[node.unsafety.map(|t| t.span)],
            node.mod_token.span,
        );
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let is_inline = node.content.is_some();
        let is_test_mod = self.in_test || has_cfg_test(&node.attrs) || node.ident == "tests";
        let (line, col) = Self::line_col(start);
        self.facts.push(RawFact::new(
            REL_RUST_MOD,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(node.ident.to_string()),
                RawValue::bool(is_inline),
                RawValue::bool(is_test_mod),
            ],
        ));
        let prev = self.in_test;
        let saved_aliases = is_inline.then(|| self.use_aliases.clone());
        if is_test_mod {
            self.in_test = true;
        }
        if is_inline {
            self.inline_mod_depth += 1;
        }
        visit::visit_item_mod(self, node);
        if is_inline {
            self.inline_mod_depth -= 1;
        }
        if let Some(aliases) = saved_aliases {
            self.use_aliases = aliases;
        }
        self.in_test = prev;
        self.cfg_guards.truncate(saved_cfg);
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
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let (line, col) = Self::line_col(start);
        let name = node.ident.to_string();
        let in_test = self.in_test || has_cfg_test(&node.attrs);
        self.facts.push(RawFact::new(
            REL_RUST_STRUCT_DEF,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(&name),
            ],
        ));
        self.push_rust_def(start, &name, "struct", &node.vis, in_test);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(start, &name, "type");
        }
        visit::visit_item_struct(self, node);
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        let start = item_start(&node.attrs, Some(&node.vis), &[], node.enum_token.span);
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let name = node.ident.to_string();
        let in_test = self.in_test || has_cfg_test(&node.attrs);
        self.push_rust_def(start, &name, "enum", &node.vis, in_test);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(start, &name, "type");
        }
        visit::visit_item_enum(self, node);
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        let start = item_start(&node.attrs, Some(&node.vis), &[], node.type_token.span);
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let name = node.ident.to_string();
        let in_test = self.in_test || has_cfg_test(&node.attrs);
        self.push_rust_def(start, &name, "type", &node.vis, in_test);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(start, &name, "type");
        }
        visit::visit_item_type(self, node);
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        let start = item_start(&node.attrs, Some(&node.vis), &[], node.const_token.span);
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let (line, col) = Self::line_col(start);
        let name = node.ident.to_string();
        let in_test = self.in_test || has_cfg_test(&node.attrs);
        self.facts.push(RawFact::new(
            REL_RUST_CONST,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(&name),
                RawValue::str(type_to_string(&node.ty)),
                RawValue::bool(in_test),
            ],
        ));
        self.push_rust_def(start, &name, "const", &node.vis, in_test);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(start, &name, "const");
        }
        visit::visit_item_const(self, node);
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        let start = item_start(&node.attrs, Some(&node.vis), &[], node.static_token.span);
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let (line, col) = Self::line_col(start);
        let name = node.ident.to_string();
        let in_test = self.in_test || has_cfg_test(&node.attrs);
        self.facts.push(RawFact::new(
            REL_RUST_CONST,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(&name),
                RawValue::str(type_to_string(&node.ty)),
                RawValue::bool(in_test),
            ],
        ));
        self.push_rust_def(start, &name, "static", &node.vis, in_test);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(start, &name, "const");
        }
        visit::visit_item_static(self, node);
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_impl_item_const(&mut self, node: &'ast syn::ImplItemConst) {
        let start = item_start(
            &node.attrs,
            Some(&node.vis),
            &[node.defaultness.map(|t| t.span)],
            node.const_token.span,
        );
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let (line, col) = Self::line_col(start);
        self.facts.push(RawFact::new(
            REL_RUST_CONST,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(node.ident.to_string()),
                RawValue::str(type_to_string(&node.ty)),
                RawValue::bool(self.in_test || has_cfg_test(&node.attrs)),
            ],
        ));
        visit::visit_impl_item_const(self, node);
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        let start = item_start(
            &node.attrs,
            None,
            &[node.defaultness.map(|t| t.span), node.unsafety.map(|t| t.span)],
            node.impl_token.span,
        );
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        if node.unsafety.is_some() {
            let (line, col) = Self::line_col(start);
            self.facts.push(RawFact::new(
                REL_RUST_UNSAFE,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str("impl"),
                ],
            ));
        }
        let prev = self.in_test;
        if has_cfg_test(&node.attrs) {
            self.in_test = true;
        }
        visit::visit_item_impl(self, node);
        self.in_test = prev;
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        let start = item_start(
            &node.attrs,
            Some(&node.vis),
            &[node.unsafety.map(|t| t.span), node.auto_token.map(|t| t.span)],
            node.trait_token.span,
        );
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let name = node.ident.to_string();
        let in_test = self.in_test || has_cfg_test(&node.attrs);
        if node.unsafety.is_some() {
            let (line, col) = Self::line_col(start);
            self.facts.push(RawFact::new(
                REL_RUST_UNSAFE,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str("trait"),
                ],
            ));
        }
        self.push_rust_def(start, &name, "trait", &node.vis, in_test);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(start, &name, "type");
        }
        visit::visit_item_trait(self, node);
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let is_exported = matches!(node.vis, syn::Visibility::Public(_));
        let body_lines = Self::span_lines(node.block.brace_token.span.join());
        let fn_in_test = self.in_test || has_test_attr(&node.attrs) || has_cfg_test(&node.attrs);
        self.push_rust_def(
            node.sig.span(),
            &node.sig.ident.to_string(),
            "fn",
            &node.vis,
            fn_in_test,
        );
        let (prev_in_test, prev_fn) = self.record_fn_signature(
            &node.sig,
            &node.attrs,
            node.sig.span(),
            is_exported,
            body_lines,
        );
        self.visit_block(&node.block);
        self.in_test = prev_in_test;
        self.current_fn = prev_fn;
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let is_exported = matches!(node.vis, syn::Visibility::Public(_));
        let body_lines = Self::span_lines(node.block.brace_token.span.join());
        let fn_in_test = self.in_test || has_test_attr(&node.attrs) || has_cfg_test(&node.attrs);
        self.push_rust_def(
            node.sig.span(),
            &node.sig.ident.to_string(),
            "method",
            &node.vis,
            fn_in_test,
        );
        let (prev_in_test, prev_fn) = self.record_fn_signature(
            &node.sig,
            &node.attrs,
            node.sig.span(),
            is_exported,
            body_lines,
        );
        self.visit_block(&node.block);
        self.in_test = prev_in_test;
        self.current_fn = prev_fn;
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        let body_lines = node
            .default
            .as_ref()
            .map(|b| Self::span_lines(b.brace_token.span.join()))
            .unwrap_or(1);
        let (prev_in_test, prev_fn) = self.record_fn_signature(
            &node.sig,
            &node.attrs,
            node.sig.span(),
            false,
            body_lines,
        );
        if let Some(block) = &node.default {
            self.visit_block(block);
        }
        self.in_test = prev_in_test;
        self.current_fn = prev_fn;
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_type_reference(&mut self, node: &'ast syn::TypeReference) {
        self.borrowed_depth += 1;
        visit::visit_type_reference(self, node);
        self.borrowed_depth -= 1;
    }

    fn visit_type_path(&mut self, node: &'ast syn::TypePath) {
        if self.needs.path_ref {
            let (resolved, _) = self.resolve_path_with_flag(&node.path);
            let context = if self.in_fn_param { "fn_param" } else { "type" };
            self.push_path_ref(path_start(&node.path), &resolved, context, self.borrowed_depth > 0);
        }
        visit::visit_type_path(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if self.needs.path_ref {
            let raw = path_to_string(&node.path);
            let (resolved, was_expanded) = self.resolve_path_with_flag(&node.path);
            if raw.contains("::") || was_expanded {
                self.push_path_ref(path_start(&node.path), &resolved, "expr_path", false);
            }
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_expr(&mut self, node: &'ast syn::Expr) {
        let saved_cfg = expr_attrs(node)
            .map(|attrs| self.push_cfg_guards(attrs))
            .unwrap_or(self.cfg_guards.len());
        visit::visit_expr(self, node);
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        visit::visit_stmt_macro(self, node);
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_field_value(&mut self, node: &'ast syn::FieldValue) {
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        visit::visit_field_value(self, node);
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_variant(&mut self, node: &'ast syn::Variant) {
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        visit::visit_variant(self, node);
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_field(&mut self, node: &'ast syn::Field) {
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        visit::visit_field(self, node);
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        visit::visit_local(self, node);
        self.cfg_guards.truncate(saved_cfg);
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        let saved_cfg = self.push_cfg_guards(&node.attrs);
        visit::visit_arm(self, node);
        self.cfg_guards.truncate(saved_cfg);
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
        self.facts.push(RawFact::new(
            REL_LOOP_STMT,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::int(self.loop_depth),
                RawValue::str("for"),
            ],
        ));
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
        self.facts.push(RawFact::new(
            REL_LOOP_STMT,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::int(self.loop_depth),
                RawValue::str("while"),
            ],
        ));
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
        self.facts.push(RawFact::new(
            REL_LOOP_STMT,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::int(self.loop_depth),
                RawValue::str("loop"),
            ],
        ));
        visit::visit_expr_loop(self, node);
        self.loop_depth -= 1;
    }

    fn visit_expr_await(&mut self, node: &'ast syn::ExprAwait) {
        let start = item_start(&node.attrs, None, &[], expr_start(&node.base));
        if self.loop_depth > 0 {
            let (line, col) = Self::line_col(start);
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
        visit::visit_expr_await(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        let start = item_start(&node.attrs, None, &[], node.unsafe_token.span);
        let (line, col) = Self::line_col(start);
        self.facts.push(RawFact::new(
            REL_RUST_UNSAFE,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str("block"),
            ],
        ));
        visit::visit_expr_unsafe(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        let needs = &self.needs;
        let any_needed = needs.call || needs.call_edge || needs.loop_call || needs.call_arg;
        if let (true, syn::Expr::Path(expr_path)) = (any_needed, node.func.as_ref()) {
            let start = item_start(&node.attrs, None, &[], expr_start(&node.func));
            let callee = self.resolve_path(&expr_path.path);
            let (line, col) = Self::line_col(start);
            if self.needs.call {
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
            }
            if let (true, Some(caller)) = (self.needs.call_edge, &self.current_fn) {
                self.facts.push(RawFact::new(
                    REL_CALL_EDGE,
                    vec![RawValue::str(caller), RawValue::str(&callee)],
                ));
            }
            let effective_loop_depth = self.loop_depth + self.callback_loop_depth;
            if self.needs.loop_call && effective_loop_depth > 0 {
                self.facts.push(RawFact::new(
                    REL_LOOP_CALL,
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::str(&callee),
                        RawValue::int(effective_loop_depth),
                        RawValue::bool(self.in_test),
                    ],
                ));
            }
            self.emit_call_args(line, col, &callee, node.args.iter());
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let start = item_start(&node.attrs, None, &[], expr_start(&node.receiver));
        let method = node.method.to_string();
        let (line, col) = Self::line_col(start);
        let (method_line, method_col) = Self::line_col(node.method.span());
        if self.needs.method_call {
            let receiver = receiver_hint(&node.receiver);
            self.facts.push(RawFact::new(
                REL_METHOD_CALL,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(&method),
                    RawValue::str(&receiver),
                    RawValue::bool(self.in_test),
                ],
            ));
        }
        if self.needs.method_chain {
            let (root, full_chain) = self.resolve_method_chain(&node.receiver, &method);
            self.facts.push(RawFact::new(
                REL_RUST_METHOD_CHAIN,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(method_line),
                    RawValue::int(method_col),
                    RawValue::str(&root),
                    RawValue::str(&method),
                    RawValue::str(&full_chain),
                    RawValue::bool(self.in_test),
                ],
            ));
        }
        self.emit_call_args(method_line, method_col, &method, node.args.iter());
        if let (true, Some(caller)) = (self.needs.call_edge, &self.current_fn) {
            self.facts.push(RawFact::new(
                REL_CALL_EDGE,
                vec![RawValue::str(caller), RawValue::str(&method)],
            ));
        }
        let effective_loop_depth = self.loop_depth + self.callback_loop_depth;
        if self.needs.loop_call && effective_loop_depth > 0 {
            self.facts.push(RawFact::new(
                REL_LOOP_CALL,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(&method),
                    RawValue::int(effective_loop_depth),
                    RawValue::bool(self.in_test),
                ],
            ));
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
                if is_rust_closure_expr(arg) {
                    self.callback_loop_depth += 1;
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
        if self.needs.macro_call {
            let name = path_to_string(&node.path);
            let (line, col) = Self::line_col(path_start(&node.path));
            self.facts.push(RawFact::new(
                REL_RUST_MACRO_CALL,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(name),
                    RawValue::bool(self.in_test),
                ],
            ));
        }
        if self.needs.string_lit {
            self.extract_macro_string_lits(node.tokens.clone());
        }
        visit::visit_macro(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        if !self.needs.string_lit {
            return;
        }
        let (line, col) = Self::line_col(node.span());
        self.facts.push(RawFact::new(
            REL_STRING_LIT,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(node.value()),
            ],
        ));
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

fn has_cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        matches!(&attr.meta, syn::Meta::List(list) if list.tokens.to_string().contains("test"))
    })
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

fn is_rust_closure_expr(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Closure(_) => true,
        syn::Expr::Paren(p) => is_rust_closure_expr(&p.expr),
        syn::Expr::Group(g) => is_rust_closure_expr(&g.expr),
        _ => false,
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
                            let val = items[idx + 2]
                                .to_string()
                                .trim_matches('"')
                                .to_owned();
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
