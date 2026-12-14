use std::collections::HashMap;

use lawgiver_core::extractor::{ExtractInput, Extractor};
use lawgiver_core::facts::{
    RawFact, RawValue, RelationDomain, REL_ATTR, REL_AWAIT_IN_LOOP, REL_CALL, REL_CALL_EDGE,
    REL_COMMENT, REL_DEF, REL_EXPORT, REL_FILE, REL_FN_META, REL_IGNORED_TEST, REL_IMPORT,
    REL_IMPORT_SYMBOL, REL_LINE_COUNT, REL_LOOP_CALL, REL_LOOP_STMT, REL_METHOD_CALL,
    REL_RUST_CALL_ARG, REL_RUST_CONST, REL_RUST_DEF, REL_RUST_GLOB_EXPORT, REL_RUST_MACRO_CALL,
    REL_RUST_METHOD_CHAIN, REL_RUST_MOD, REL_RUST_STRUCT_DEF, REL_RUST_UNIT_RETURN,
    REL_RUST_UNSAFE, REL_STRING_LIT, REL_SUPPRESSION, REL_TEST_FN,
};
use lawgiver_core::CoreError;
use proc_macro2::{Span, TokenStream, TokenTree};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};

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
            ],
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
        "4"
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

        extract_line_comments(input.rel_path, input.source, &mut facts);

        let Ok(syntax) = syn::parse_file(input.source) else {
            return Ok(facts);
        };

        let in_test_path = is_test_path(input.rel_path) || has_cfg_test(&syntax.attrs);
        let mut visitor = RustVisitor {
            rel_path: input.rel_path,
            facts: &mut facts,
            in_test: in_test_path,
            current_fn: None,
            loop_depth: 0,
            use_aliases: HashMap::new(),
        };

        for attr in &syntax.attrs {
            visitor.record_attr(attr, None);
        }
        visitor.visit_file(&syntax);

        Ok(facts)
    }
}

struct RustVisitor<'a> {
    rel_path: &'a str,
    facts: &'a mut Vec<RawFact>,
    in_test: bool,
    current_fn: Option<String>,
    loop_depth: i64,
    use_aliases: HashMap<String, String>,
}

impl<'a> RustVisitor<'a> {
    fn line_col(span: Span) -> (i64, i64) {
        let start = span.start();
        (start.line as i64, (start.column + 1) as i64)
    }

    fn record_attr(&mut self, attr: &syn::Attribute, fn_name: Option<&str>) {
        let (line, col) = Self::line_col(attr.span());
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
        let raw = path_to_string(path);
        let segments: Vec<&str> = raw.split("::").collect();
        if let Some((first, rest)) = segments.split_first() {
            if let Some(expanded) = self.use_aliases.get(*first) {
                if rest.is_empty() {
                    return expanded.clone();
                }
                return format!("{expanded}::{}", rest.join("::"));
            }
        }
        raw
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
                self.facts.push(RawFact::new(
                    REL_IMPORT,
                    vec![RawValue::str(self.rel_path), RawValue::str(&joined)],
                ));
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
                self.facts.push(RawFact::new(
                    REL_IMPORT,
                    vec![RawValue::str(self.rel_path), RawValue::str(&joined)],
                ));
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
            syn::UseTree::Glob(_) => {
                let spec = prefix.join("::");
                let target = format!("{spec}::*");
                self.facts.push(RawFact::new(
                    REL_IMPORT,
                    vec![RawValue::str(self.rel_path), RawValue::str(&target)],
                ));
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
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let is_pub = matches!(node.vis, syn::Visibility::Public(_));
        self.collect_use_tree(&node.tree, &mut Vec::new(), is_pub, node.span());
        visit::visit_item_use(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let is_test_mod = self.in_test || has_cfg_test(&node.attrs) || node.ident == "tests";
        let (line, col) = Self::line_col(node.span());
        self.facts.push(RawFact::new(
            REL_RUST_MOD,
            vec![
                RawValue::str(self.rel_path),
                RawValue::int(line),
                RawValue::int(col),
                RawValue::str(node.ident.to_string()),
                RawValue::bool(node.content.is_some()),
                RawValue::bool(is_test_mod),
            ],
        ));
        let prev = self.in_test;
        if is_test_mod {
            self.in_test = true;
        }
        visit::visit_item_mod(self, node);
        self.in_test = prev;
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let (line, col) = Self::line_col(node.span());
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
        self.push_rust_def(node.span(), &name, "struct", &node.vis, in_test);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(node.span(), &name, "type");
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let name = node.ident.to_string();
        let in_test = self.in_test || has_cfg_test(&node.attrs);
        self.push_rust_def(node.span(), &name, "enum", &node.vis, in_test);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(node.span(), &name, "type");
        }
        visit::visit_item_enum(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let name = node.ident.to_string();
        let in_test = self.in_test || has_cfg_test(&node.attrs);
        self.push_rust_def(node.span(), &name, "type", &node.vis, in_test);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(node.span(), &name, "type");
        }
        visit::visit_item_type(self, node);
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let (line, col) = Self::line_col(node.span());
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
        self.push_rust_def(node.span(), &name, "const", &node.vis, in_test);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(node.span(), &name, "const");
        }
        visit::visit_item_const(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let (line, col) = Self::line_col(node.span());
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
        self.push_rust_def(node.span(), &name, "static", &node.vis, in_test);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(node.span(), &name, "const");
        }
        visit::visit_item_static(self, node);
    }

    fn visit_impl_item_const(&mut self, node: &'ast syn::ImplItemConst) {
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let (line, col) = Self::line_col(node.span());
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
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        if node.unsafety.is_some() {
            let (line, col) = Self::line_col(node.span());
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
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        for attr in &node.attrs {
            self.record_attr(attr, None);
        }
        let name = node.ident.to_string();
        let in_test = self.in_test || has_cfg_test(&node.attrs);
        if node.unsafety.is_some() {
            let (line, col) = Self::line_col(node.span());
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
        self.push_rust_def(node.span(), &name, "trait", &node.vis, in_test);
        if matches!(node.vis, syn::Visibility::Public(_)) {
            self.push_export(node.span(), &name, "type");
        }
        visit::visit_item_trait(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let is_exported = matches!(node.vis, syn::Visibility::Public(_));
        let body_lines = Self::span_lines(node.block.span());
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
        visit::visit_block(self, &node.block);
        self.in_test = prev_in_test;
        self.current_fn = prev_fn;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let is_exported = matches!(node.vis, syn::Visibility::Public(_));
        let body_lines = Self::span_lines(node.block.span());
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
        visit::visit_block(self, &node.block);
        self.in_test = prev_in_test;
        self.current_fn = prev_fn;
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.loop_depth += 1;
        let (line, col) = Self::line_col(node.span());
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
        self.loop_depth += 1;
        let (line, col) = Self::line_col(node.span());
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
        self.loop_depth += 1;
        let (line, col) = Self::line_col(node.span());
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
        if self.loop_depth > 0 {
            let (line, col) = Self::line_col(node.span());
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
        let (line, col) = Self::line_col(node.span());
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
        if let syn::Expr::Path(expr_path) = node.func.as_ref() {
            let callee = self.resolve_path(&expr_path.path);
            let (line, col) = Self::line_col(node.span());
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
            if let Some(caller) = &self.current_fn {
                self.facts.push(RawFact::new(
                    REL_CALL_EDGE,
                    vec![RawValue::str(caller), RawValue::str(&callee)],
                ));
            }
            if self.loop_depth > 0 {
                self.facts.push(RawFact::new(
                    REL_LOOP_CALL,
                    vec![
                        RawValue::str(self.rel_path),
                        RawValue::int(line),
                        RawValue::int(col),
                        RawValue::str(&callee),
                        RawValue::int(self.loop_depth),
                        RawValue::bool(self.in_test),
                    ],
                ));
            }
            self.emit_call_args(line, col, &callee, node.args.iter());
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        let receiver = receiver_hint(&node.receiver);
        let (root, full_chain) = self.resolve_method_chain(&node.receiver, &method);
        let (line, col) = Self::line_col(node.span());
        let (method_line, method_col) = Self::line_col(node.method.span());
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
        self.emit_call_args(method_line, method_col, &method, node.args.iter());
        if let Some(caller) = &self.current_fn {
            self.facts.push(RawFact::new(
                REL_CALL_EDGE,
                vec![RawValue::str(caller), RawValue::str(&method)],
            ));
        }
        if self.loop_depth > 0 {
            self.facts.push(RawFact::new(
                REL_LOOP_CALL,
                vec![
                    RawValue::str(self.rel_path),
                    RawValue::int(line),
                    RawValue::int(col),
                    RawValue::str(&method),
                    RawValue::int(self.loop_depth),
                    RawValue::bool(self.in_test),
                ],
            ));
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let name = path_to_string(&node.path);
        let (line, col) = Self::line_col(node.span());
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
        self.extract_macro_string_lits(node.tokens.clone());
        visit::visit_macro(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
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
        syn::Meta::NameValue(nv) => format!("= {:?}", nv.path.get_ident()),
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

fn extract_line_comments(rel_path: &str, source: &str, facts: &mut Vec<RawFact>) {
    for (idx, line) in source.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            let col = line.len() - trimmed.len() + 1;
            facts.push(RawFact::new(
                REL_COMMENT,
                vec![
                    RawValue::str(rel_path),
                    RawValue::int((idx + 1) as i64),
                    RawValue::int(col as i64),
                    RawValue::str(trimmed),
                ],
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn extracts_suppressions_unsafe_calls_and_macros() {
        let ext = RustExtractor::new();
        let src = r#"
use std::process::Command;

const SAMPLE_WORDS: &[&str] = &["alpha", "beta"];

#[allow(dead_code)]
fn run() -> () {
    println!("hi");
    let _ = Command::new("echo");
    unsafe { }
}

#[test]
#[ignore]
fn skipped_test() {
    std::thread::sleep(std::time::Duration::from_millis(5));
}
"#;
        let facts = ext
            .extract(&ExtractInput {
                rel_path: "src/lib.rs",
                abs_path: Path::new("src/lib.rs"),
                source: src,
                content_hash: "h",
            })
            .expect("extract");

        let has_rel = |rel: &str| facts.iter().any(|f| f.relation == rel);
        assert!(has_rel(REL_SUPPRESSION));
        assert!(has_rel(REL_IGNORED_TEST));
        assert!(has_rel(REL_RUST_UNSAFE));
        assert!(has_rel(REL_RUST_UNIT_RETURN));
        assert!(has_rel(REL_RUST_MACRO_CALL));
        assert!(facts.iter().any(|f| {
            f.relation == REL_RUST_CONST
                && matches!(
                    (f.args.get(3), f.args.get(4), f.args.get(5)),
                    (
                        Some(RawValue::Str(name)),
                        Some(RawValue::Str(ty)),
                        Some(RawValue::Bool(false)),
                    ) if name == "SAMPLE_WORDS" && ty == "&[&str]"
                )
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_CALL
                && matches!(f.args.get(3), Some(RawValue::Str(s)) if s == "std::process::Command::new")
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_RUST_DEF
                && matches!(
                    (f.args.get(3), f.args.get(4), f.args.get(5), f.args.get(6)),
                    (
                        Some(RawValue::Str(name)),
                        Some(RawValue::Str(kind)),
                        Some(RawValue::Str(vis)),
                        Some(RawValue::Bool(false)),
                    ) if name == "run" && kind == "fn" && vis == "private"
                )
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_RUST_DEF
                && matches!(
                    (f.args.get(3), f.args.get(6)),
                    (Some(RawValue::Str(name)), Some(RawValue::Bool(true))) if name == "skipped_test"
                )
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_RUST_CALL_ARG
                && matches!(
                    (f.args.get(3), f.args.get(4), f.args.get(5), f.args.get(6), f.args.get(7)),
                    (
                        Some(RawValue::Str(callee)),
                        Some(RawValue::Int(0)),
                        Some(RawValue::Str(kind)),
                        Some(RawValue::Str(text)),
                        Some(RawValue::Bool(false)),
                    ) if callee == "std::process::Command::new" && kind == "string" && text == "echo"
                )
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_STRING_LIT
                && matches!(f.args.get(3), Some(RawValue::Str(s)) if s == "hi")
        }));
    }

    #[test]
    fn extracts_rust_mod_method_chains_and_visibility() {
        let ext = RustExtractor::new();
        let src = r#"
use std::process::Command;

mod external_owner;

pub(crate) struct Engine;

impl Engine {
    pub fn run_git(&self) {
        let _ = Command::new("git").arg("commit").arg("--no-verify").output();
        let _ = format!("forbidden {}", "git push");
    }
}

#[cfg(test)]
mod tests {
    pub fn helper_in_test() {}
}
"#;
        let facts = ext
            .extract(&ExtractInput {
                rel_path: "src/engine.rs",
                abs_path: Path::new("src/engine.rs"),
                source: src,
                content_hash: "h2",
            })
            .expect("extract");

        assert!(facts.iter().any(|f| {
            f.relation == REL_RUST_MOD
                && matches!(
                    (f.args.get(3), f.args.get(4), f.args.get(5)),
                    (
                        Some(RawValue::Str(name)),
                        Some(RawValue::Bool(false)),
                        Some(RawValue::Bool(false)),
                    ) if name == "external_owner"
                )
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_RUST_MOD
                && matches!(
                    (f.args.get(3), f.args.get(4), f.args.get(5)),
                    (
                        Some(RawValue::Str(name)),
                        Some(RawValue::Bool(true)),
                        Some(RawValue::Bool(true)),
                    ) if name == "tests"
                )
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_RUST_DEF
                && matches!(
                    (f.args.get(3), f.args.get(4), f.args.get(5), f.args.get(6)),
                    (
                        Some(RawValue::Str(name)),
                        Some(RawValue::Str(kind)),
                        Some(RawValue::Str(vis)),
                        Some(RawValue::Bool(false)),
                    ) if name == "Engine" && kind == "struct" && vis == "pub(crate)"
                )
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_RUST_DEF
                && matches!(
                    (f.args.get(3), f.args.get(4), f.args.get(6)),
                    (
                        Some(RawValue::Str(name)),
                        Some(RawValue::Str(kind)),
                        Some(RawValue::Bool(true)),
                    ) if name == "helper_in_test" && kind == "fn"
                )
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_RUST_METHOD_CHAIN
                && matches!(
                    (f.args.get(3), f.args.get(4), f.args.get(5), f.args.get(6)),
                    (
                        Some(RawValue::Str(root)),
                        Some(RawValue::Str(method)),
                        Some(RawValue::Str(chain)),
                        Some(RawValue::Bool(false)),
                    ) if root == "std::process::Command::new"
                        && method == "output"
                        && chain == "std::process::Command::new.arg.arg.output"
                )
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_RUST_CALL_ARG
                && matches!(
                    (f.args.get(3), f.args.get(4), f.args.get(5), f.args.get(6)),
                    (
                        Some(RawValue::Str(callee)),
                        Some(RawValue::Int(0)),
                        Some(RawValue::Str(kind)),
                        Some(RawValue::Str(arg)),
                    ) if callee == "arg" && kind == "string" && arg == "--no-verify"
                )
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_STRING_LIT
                && matches!(f.args.get(3), Some(RawValue::Str(s)) if s == "git push")
        }));
    }
}
