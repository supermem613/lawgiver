//! Start positions read from a node's first token.
//!
//! `Spanned::span` on a syn node rebuilds the token stream of its whole subtree. Calling it on
//! every nested expression makes extraction quadratic in nesting depth.
//!
//! INVARIANT: each function returns the same start as `node.span()`.

use proc_macro2::Span;
use syn::spanned::Spanned;

/// First outer attribute. Inner attributes sit inside the node's braces, so they never start it.
fn outer_attr(attrs: &[syn::Attribute]) -> Option<Span> {
    attrs
        .iter()
        .find(|a| matches!(a.style, syn::AttrStyle::Outer))
        .map(|a| a.pound_token.span)
}

/// Start of an item written as `attrs vis modifiers... keyword`. `tokens` lists the optional
/// modifiers in source order, so the first present one wins.
pub(super) fn item_start(
    attrs: &[syn::Attribute],
    vis: Option<&syn::Visibility>,
    modifiers: &[Option<Span>],
    keyword: Span,
) -> Span {
    outer_attr(attrs)
        .or(match vis {
            Some(syn::Visibility::Public(token)) => Some(token.span),
            Some(syn::Visibility::Restricted(r)) => Some(r.pub_token.span),
            _ => None,
        })
        .or_else(|| modifiers.iter().flatten().next().copied())
        .unwrap_or(keyword)
}

pub(super) fn path_start(path: &syn::Path) -> Span {
    match (&path.leading_colon, path.segments.first()) {
        (Some(colons), _) => colons.spans[0],
        (None, Some(segment)) => segment.ident.span(),
        (None, None) => path.span(),
    }
}

/// Follows the leftmost child of an expression. Variants without an arm fall back to
/// `Spanned::span`, which is correct but walks the subtree.
pub(super) fn expr_start(expr: &syn::Expr) -> Span {
    use syn::Expr;

    let attrs = super::expr_attrs(expr).and_then(outer_attr);
    if let Some(span) = attrs {
        return span;
    }
    match expr {
        Expr::Assign(e) => expr_start(&e.left),
        Expr::Await(e) => expr_start(&e.base),
        Expr::Binary(e) => expr_start(&e.left),
        Expr::Call(e) => expr_start(&e.func),
        Expr::Cast(e) => expr_start(&e.expr),
        Expr::Field(e) => expr_start(&e.base),
        Expr::Index(e) => expr_start(&e.expr),
        Expr::MethodCall(e) => expr_start(&e.receiver),
        Expr::Try(e) => expr_start(&e.expr),
        Expr::Lit(e) => e.lit.span(),
        Expr::Macro(e) => path_start(&e.mac.path),
        Expr::Paren(e) => e.paren_token.span.join(),
        Expr::Path(e) => match &e.qself {
            Some(qself) => qself.lt_token.span,
            None => path_start(&e.path),
        },
        Expr::Reference(e) => e.and_token.span,
        Expr::Unary(e) => e.op.span(),
        _ => expr.span(),
    }
}
