use proc_macro2::Span;
use syn::ext::IdentExt;
use syn::parse::ParseStream;
use syn::{parenthesized, Attribute, Ident, LitStr, Token};

fn is_cfg_attr(name: &Ident) -> bool {
    name == "cfg_attr" || name == "r#cfg_attr"
}

pub(super) fn conditional_paths(attr: &Attribute) -> Vec<(Span, String)> {
    if !attr.path().get_ident().is_some_and(is_cfg_attr) {
        return Vec::new();
    }
    // Do not emit a partial list if a later payload fails to parse.
    attr.parse_args_with(|input: ParseStream<'_>| {
        let mut paths = Vec::new();
        collect_paths(input, &mut paths)?;
        Ok(paths)
    })
    .unwrap_or_default()
}

fn collect_paths(input: ParseStream<'_>, paths: &mut Vec<(Span, String)>) -> syn::Result<()> {
    // The first argument is a condition, not an attribute. Only cfg_attr
    // introduces another list of attributes. Other arguments stay opaque.
    if input.peek(syn::LitBool) {
        input.parse::<syn::LitBool>()?;
    } else {
        input.parse::<syn::Meta>()?;
    }
    input.parse::<Token![,]>()?;
    while !input.is_empty() {
        if input.peek(syn::Ident)
            && input.peek2(syn::token::Paren)
            && is_cfg_attr(&input.fork().parse::<Ident>()?)
        {
            input.parse::<Ident>()?;
            let nested;
            parenthesized!(nested in input);
            collect_paths(&nested, paths)?;
        } else {
            let meta = input.parse::<syn::Meta>()?;
            let path = meta.path();
            let name = path
                .segments
                .iter()
                .map(|s| s.ident.unraw().to_string())
                .collect::<Vec<_>>()
                .join("::");
            paths.push((super::path_start(path), name));
        }
        if !input.is_empty() {
            input.parse::<Token![,]>()?;
        }
    }
    Ok(())
}

// Each mask records which builds can produce that outcome. Unknown options can
// produce either outcome in either build. Negation swaps the two masks.
const PRODUCTION: u8 = 1;
const TEST: u8 = 2;
const BOTH: u8 = PRODUCTION | TEST;

#[derive(Clone, Copy)]
struct Predicate {
    yes: u8,
    no: u8,
}

impl Predicate {
    const TRUE: Self = Self { yes: BOTH, no: 0 };
    const FALSE: Self = Self { yes: 0, no: BOTH };
    const UNKNOWN: Self = Self {
        yes: BOTH,
        no: BOTH,
    };

    fn and(self, other: Self) -> Self {
        Self {
            yes: self.yes & other.yes,
            no: self.no | other.no,
        }
    }

    fn or(self, other: Self) -> Self {
        Self {
            yes: self.yes | other.yes,
            no: self.no & other.no,
        }
    }
}

fn predicate(input: ParseStream<'_>) -> syn::Result<Predicate> {
    let name = input.call(Ident::parse_any)?;
    if input.peek(Token![=]) {
        input.parse::<Token![=]>()?;
        input.parse::<LitStr>()?;
        return Ok(Predicate::UNKNOWN);
    }
    if !input.peek(syn::token::Paren) {
        return Ok(if name == "test" || name == "r#test" {
            Predicate {
                yes: TEST,
                no: PRODUCTION,
            }
        } else if name == "true" {
            Predicate::TRUE
        } else if name == "false" {
            Predicate::FALSE
        } else {
            Predicate::UNKNOWN
        });
    }
    let args;
    parenthesized!(args in input);
    if name == "not" {
        let p = single(&args)?;
        return Ok(Predicate {
            yes: p.no,
            no: p.yes,
        });
    }
    let all = name == "all";
    if !all && name != "any" {
        return Err(args.error("unknown cfg operator"));
    }
    let mut result = if all {
        Predicate::TRUE
    } else {
        Predicate::FALSE
    };
    while !args.is_empty() {
        let next = predicate(&args)?;
        result = if all {
            result.and(next)
        } else {
            result.or(next)
        };
        if !args.is_empty() {
            args.parse::<Token![,]>()?;
        }
    }
    Ok(result)
}

fn single(input: ParseStream<'_>) -> syn::Result<Predicate> {
    let result = predicate(input)?;
    input.parse::<Option<Token![,]>>()?;
    if !input.is_empty() {
        return Err(input.error("expected one cfg predicate"));
    }
    Ok(result)
}

#[derive(Clone, Copy)]
pub(super) struct Context {
    builds: u8,
    pub explicit_test: bool,
}

impl Context {
    pub fn new(test_path: bool) -> Self {
        Self {
            builds: BOTH,
            explicit_test: test_path,
        }
    }

    pub fn in_test(self) -> bool {
        self.explicit_test || self.builds == TEST
    }

    pub fn restrict(&mut self, attrs: &[Attribute]) {
        for attr in attrs {
            if attr.path().is_ident("cfg") {
                if let Ok(value) = attr.parse_args_with(single) {
                    self.builds &= value.yes;
                }
            }
        }
    }
}
