use std::collections::HashMap;

use crate::ast::{Atom, Clause, CompareOp, FileSelector, LawProgram, Literal, StringPredOp, Term};

pub(crate) fn file_fingerprint(files: &[FileSelector]) -> String {
    use std::fmt::Write;
    let mut key = String::from("file:");
    for file in files {
        let (pattern, nocase) = file.key();
        write!(key, "{}:{}:{pattern}", u8::from(nocase), pattern.len()).unwrap();
    }
    key
}

/// Computes a deterministic alpha-renamed semantic BLAKE3 hash for a Datalog law.
///
/// Two laws with different variable names, comments, or formatting produce the
/// exact same hash if their clauses and predicates are logically equivalent.
pub fn semantic_hash(law: &LawProgram) -> String {
    let mut rendered_clauses: Vec<String> = law.clauses.iter().map(canonicalize_clause).collect();
    rendered_clauses.sort();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"lawgiver-dl-ast-v1\0");
    if law.schema_version != 1 {
        hasher.update(b"schema:");
        hasher.update(law.schema_version.to_string().as_bytes());
        hasher.update(b"\0");
    }
    if let Some(lang) = &law.lang {
        hasher.update(b"lang:");
        hasher.update(lang.as_bytes());
        hasher.update(b"\0");
    }
    if !law.files.is_empty() {
        hasher.update(file_fingerprint(&law.files).as_bytes());
        hasher.update(b"\0");
    }
    for clause in rendered_clauses {
        hasher.update(clause.as_bytes());
        hasher.update(b"\n");
    }
    hasher.finalize().to_hex().to_string()
}

fn canonicalize_clause(clause: &Clause) -> String {
    let mut var_map: HashMap<&str, String> = HashMap::new();
    let mut next_id = 0usize;

    let head = canonicalize_atom(&clause.head, &mut var_map, &mut next_id);
    if clause.body.is_empty() {
        return format!("{head}.");
    }
    let body: Vec<String> = clause
        .body
        .iter()
        .map(|lit| canonicalize_literal(lit, &mut var_map, &mut next_id))
        .collect();
    format!("{head} :- {}.", body.join(", "))
}

fn canonicalize_atom<'a>(
    atom: &'a Atom,
    var_map: &mut HashMap<&'a str, String>,
    next_id: &mut usize,
) -> String {
    let args: Vec<String> = atom
        .terms
        .iter()
        .map(|term| canonicalize_term(term, var_map, next_id))
        .collect();
    format!("{}({})", atom.predicate, args.join(", "))
}

fn canonicalize_literal<'a>(
    lit: &'a Literal,
    var_map: &mut HashMap<&'a str, String>,
    next_id: &mut usize,
) -> String {
    match lit {
        Literal::Pos(atom) => canonicalize_atom(atom, var_map, next_id),
        Literal::Neg(atom) => format!("!{}", canonicalize_atom(atom, var_map, next_id)),
        Literal::Compare { op, left, right } => {
            let op_s = match op {
                CompareOp::Eq => "==",
                CompareOp::Ne => "!=",
                CompareOp::Lt => "<",
                CompareOp::Le => "<=",
                CompareOp::Gt => ">",
                CompareOp::Ge => ">=",
            };
            format!(
                "{} {op_s} {}",
                canonicalize_term(left, var_map, next_id),
                canonicalize_term(right, var_map, next_id)
            )
        }
        Literal::StringPred {
            negated,
            op,
            left,
            right,
        } => {
            let op_s = match op {
                StringPredOp::Contains => "contains",
                StringPredOp::ContainsCi => "contains_ci",
                StringPredOp::StartsWith => "starts_with",
                StringPredOp::EndsWith => "ends_with",
                StringPredOp::Matches => "matches",
                StringPredOp::GlobMatch => "glob_match",
                StringPredOp::AncestorHas => "ancestor_has",
            };
            let prefix = if *negated { "!" } else { "" };
            format!(
                "{prefix}{op_s}({}, {})",
                canonicalize_term(left, var_map, next_id),
                canonicalize_term(right, var_map, next_id)
            )
        }
        Literal::Concat { parts, out } => {
            let mut args: Vec<String> = parts
                .iter()
                .map(|p| canonicalize_term(p, var_map, next_id))
                .collect();
            args.push(canonicalize_term(out, var_map, next_id));
            format!("concat({})", args.join(", "))
        }
        Literal::ResolvePath { base, rel, out } => {
            format!(
                "resolve_path({}, {}, {})",
                canonicalize_term(base, var_map, next_id),
                canonicalize_term(rel, var_map, next_id),
                canonicalize_term(out, var_map, next_id)
            )
        }
    }
}

fn canonicalize_term<'a>(
    term: &'a Term,
    var_map: &mut HashMap<&'a str, String>,
    next_id: &mut usize,
) -> String {
    match term {
        Term::Var(name) => {
            if let Some(canon) = var_map.get(name.as_str()) {
                return canon.clone();
            }
            let canon = format!("$v{}", *next_id);
            *next_id += 1;
            var_map.insert(name.as_str(), canon.clone());
            canon
        }
        Term::Wildcard => "_".into(),
        Term::Str(s) => format!("{s:?}"),
        Term::Int(n) => n.to_string(),
        Term::Bool(b) => b.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_laws;

    #[test]
    fn file_selector_hash_is_order_independent_but_scope_sensitive() {
        let hash = |scope: &str| {
            let src = format!("@law test/scope\n{scope}\nviolation(F,1,1) :- repo_file(F).");
            semantic_hash(&parse_laws(&src).unwrap()[0])
        };
        let both = hash("@file \"Makefile\"\n@file \"*.md\" nocase");
        assert_eq!(
            both,
            hash("@file \"*.md\" nocase\n@file \"Makefile\"\n@file \"Makefile\"")
        );
        assert_ne!(both, hash("@file \"Makefile\"\n@file \"*.md\""));
        assert_ne!(hash("@file \"Makefile\""), hash("@file \"makefile.inc\""));
        assert_ne!(hash("@file \"Makefile\""), hash(""));
    }

    #[test]
    fn alpha_renamed_laws_produce_identical_semantic_hash() {
        let a = parse_laws(
            r#"
@law user/suppression-a
@message "No suppressions"
violation(File, Line, Col, Text) :-
    suppression(File, Line, Col, Text),
    !starts_with(File, "vendor/").
"#,
        )
        .expect("parse a");
        let b = parse_laws(
            r#"
@law repo/suppression-b
@message "Different message text"
// Comment ignored
violation(F, L, C, T) :-
    suppression(F, L, C, T),
    not starts_with(F, "vendor/").
"#,
        )
        .expect("parse b");
        assert_eq!(semantic_hash(&a[0]), semantic_hash(&b[0]));
    }
}
