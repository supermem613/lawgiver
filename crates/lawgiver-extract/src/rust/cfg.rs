use std::collections::HashSet;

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

// Builds that can satisfy the predicate. Unknown options allow both builds.
const PRODUCTION: u8 = 1;
const TEST: u8 = 2;
const BOTH: u8 = PRODUCTION | TEST;

pub(super) type Requirement = (String, bool);

fn predicate<const TRACK: bool>(
    input: ParseStream<'_>,
    positive: bool,
    terms: &mut Vec<Requirement>,
) -> syn::Result<u8> {
    let name = input.call(Ident::parse_any)?;
    if input.peek(Token![=]) {
        input.parse::<Token![=]>()?;
        let value = input.parse::<LitStr>()?;
        if TRACK {
            terms.push((format!("{}={}", name.unraw(), value.value()), positive));
        }
        return Ok(BOTH);
    }
    if !input.peek(syn::token::Paren) {
        if name == "true" || name == "false" {
            return Ok(if (name == "true") == positive {
                BOTH
            } else {
                0
            });
        }
        if TRACK {
            terms.push((name.unraw().to_string(), positive));
        }
        if name == "test" || name == "r#test" {
            return Ok(if positive { TEST } else { PRODUCTION });
        }
        return Ok(BOTH);
    }
    let args;
    parenthesized!(args in input);
    let name = name.unraw();
    if name == "not" {
        return single::<TRACK>(&args, !positive, terms);
    }
    // Push negation down to the leaves so that only alternatives need a merge.
    let all = if name == "all" {
        positive
    } else if name == "any" {
        !positive
    } else {
        return Err(args.error("unknown cfg operator"));
    };
    let mut builds = if all { BOTH } else { 0 };
    let mut common: Option<Vec<Requirement>> = None;
    while !args.is_empty() {
        if TRACK && !all {
            let mut branch = Vec::new();
            let next = predicate::<TRACK>(&args, positive, &mut branch)?;
            if next != 0 {
                if let Some(shared) = &mut common {
                    let options: HashSet<_> = branch.into_iter().collect();
                    shared.retain(|term| options.contains(term));
                } else {
                    common = Some(branch);
                }
            }
            builds |= next;
        } else {
            let next = predicate::<TRACK>(&args, positive, terms)?;
            builds = if all { builds & next } else { builds | next };
        }
        if !args.is_empty() {
            args.parse::<Token![,]>()?;
        }
    }
    if let Some(shared) = common {
        terms.extend(shared);
    }
    Ok(builds)
}

fn single<const TRACK: bool>(
    input: ParseStream<'_>,
    positive: bool,
    terms: &mut Vec<Requirement>,
) -> syn::Result<u8> {
    let result = predicate::<TRACK>(input, positive, terms)?;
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

    pub fn restrict(&mut self, attrs: &[Attribute], mut terms: Option<&mut Vec<Requirement>>) {
        for attr in attrs {
            if attr.path().is_ident("cfg") || attr.path().is_ident("r#cfg") {
                let parsed = if let Some(out) = terms.as_deref_mut() {
                    let start = out.len();
                    let parsed = attr
                        .parse_args_with(|input: ParseStream<'_>| single::<true>(input, true, out));
                    if parsed.is_err() {
                        out.truncate(start);
                    }
                    parsed
                } else {
                    attr.parse_args_with(|input: ParseStream<'_>| {
                        single::<false>(input, true, &mut Vec::new())
                    })
                };
                if let Ok(builds) = parsed {
                    self.builds &= builds;
                }
            }
        }
    }
}
