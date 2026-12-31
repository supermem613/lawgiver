use super::*;
use crate::parser::parse_laws;
use lawgiver_core::facts::{RawFact, RawValue};

#[test]
fn cycle_queries_only_materialize_observable_return_paths() {
    let law = |consumer: &str| {
        parse_laws(&format!(
            r#"@law graph/return
@severity error
@message "return path"
edge(A,B) :- arc(A,B).
path(A,B) :- edge(A,B).
path(A,B) :- path(A,M), edge(M,B).
violation("graph", A, B, "edge") :- {consumer}."#
        ))
        .unwrap()
        .remove(0)
    };
    let cycles = law("edge(A,B), path(B,A)");
    let closure = law("path(A,B)");
    // Enumerate all directed three-node graphs, including loops. The oracle
    // computes reachability independently of the evaluator and the SCC pass.
    for mask in 0..512 {
        let mut db = FactDatabase::new();
        let mut reachable = [[false; 3]; 3];
        let mut edges = Vec::new();
        for (i, row) in reachable.iter_mut().enumerate() {
            for (j, cell) in row.iter_mut().enumerate() {
                if mask & (1 << (3 * i + j)) != 0 {
                    *cell = true;
                    edges.push((i, j));
                    db.insert_tuple(
                        "arc",
                        vec![FactValue::Int(i as i64 + 1), FactValue::Int(j as i64 + 1)],
                    );
                }
            }
        }
        for k in 0..3 {
            for i in 0..3 {
                for j in 0..3 {
                    reachable[i][j] |= reachable[i][k] && reachable[k][j];
                }
            }
        }
        let mut cache = EvalCache::new();
        let mut run = |law| {
            evaluate_law_with_cache(law, &db, &mut cache)
                .unwrap()
                .into_iter()
                .map(|v| (v.line as usize - 1, v.column as usize - 1))
                .collect::<Vec<_>>()
        };
        edges.retain(|&(i, j)| reachable[j][i]);
        assert_eq!(run(&cycles), edges, "cycle mask {mask}");
        let all = (0..3)
            .flat_map(|i| (0..3).map(move |j| (i, j)))
            .filter(|&(i, j)| reachable[i][j])
            .collect::<Vec<_>>();
        assert_eq!(run(&closure), all, "closure mask {mask}");
    }
    let mut db = FactDatabase::new();
    for i in 1..8192 {
        db.insert_tuple("arc", vec![FactValue::Int(i), FactValue::Int(i + 1)]);
    }
    let mut cache = EvalCache::new();
    let result = evaluate_law_with_cache(&cycles, &db, &mut cache).unwrap();
    let intermediates: usize = cache
        .clause_rows
        .iter()
        .filter(|(name, _)| name == "path")
        .map(|(_, n)| n)
        .sum();
    assert_eq!((result.len(), intermediates), (0, 0));
}

#[test]
fn ordered_evidence_keeps_one_witness_unless_the_head_needs_each_match() {
    use FactValue::Int;
    let mut db = FactDatabase::new();
    for (name, times) in [("starts", [1, 4, 8]), ("edits", [2, 3, 6])] {
        db.insert_tuples_bulk(name, times.map(|n| vec![Int(1), Int(n)]).to_vec());
    }
    let laws = parse_laws(
        r#"@law test/order
@severity warning
@message "ordered"
start(S, N) :- starts(S, N).
edit(S, E) :- edits(S, E).
later(S, N) :- start(S, N), edit(S, E), E > N.
violation("file", N, E, "edit") :- start(S, N), edit(S, E), E > N.
violation("file", N, 1, "fresh") :- start(S, N), !later(S, N).
"#,
    )
    .unwrap();
    let mut cache = EvalCache::new();
    let rows = evaluate_law_with_cache(&laws[0], &db, &mut cache).unwrap();
    let coords: Vec<_> = rows.iter().map(|v| (v.line, v.column)).collect();
    assert_eq!(coords, [(1, 2), (1, 3), (1, 6), (4, 6), (8, 1)]);
    assert_eq!(
        cache
            .clause_rows
            .iter()
            .find(|(name, _)| name == "later")
            .unwrap()
            .1,
        2
    );
}

#[test]
fn join_selection_uses_one_plan_and_keeps_only_matching_rows() {
    use FactValue::{Bool, Int};
    let mut db = FactDatabase::new();
    db.insert_tuples_bulk(
        "enabled",
        vec![
            vec![Int(1), Bool(true)],
            vec![Int(2), Bool(false)],
            vec![Int(3), Bool(true)],
        ],
    );
    db.insert_tuples_bulk(
        "item",
        (1..=4)
            .flat_map(|k| (1..=2).map(move |n| vec![Int(k), Int(n), Int(0)]))
            .collect(),
    );
    db.insert_tuples_bulk("hidden", vec![vec![Int(1), Int(2)]]);
    let check = |db: &FactDatabase, item: &str| {
        let law = parse_laws(&format!(
            "@law test/selection\n@severity warning\n@message \"visible\"\n\
             violation(\"items\", N, K, \"row\") :- enabled(K, true), {item}, !hidden(K, N)."
        ))
        .unwrap();
        let mut cache = EvalCache::new();
        let found = evaluate_law_with_cache(&law[0], db, &mut cache).unwrap();
        (
            cache.join_plans,
            found
                .into_iter()
                .map(|v| (v.line, v.column))
                .collect::<Vec<_>>(),
        )
    };
    assert_eq!(
        check(&db, "item(K, N, _)"),
        (
            vec![JoinStrategy::SortedMerge],
            vec![(1, 1), (1, 3), (2, 3)]
        )
    );
    assert_eq!(
        check(&db, "item(N, K, _)"),
        (vec![JoinStrategy::General], vec![(1, 1), (3, 1), (4, 1)])
    );
    db.insert_tuples_bulk(
        "item",
        (5..=100).map(|k| vec![Int(k), Int(1), Int(0)]).collect(),
    );
    assert_eq!(
        check(&db, "item(K, N, _)"),
        (vec![JoinStrategy::Indexed], vec![(1, 1), (1, 3), (2, 3)])
    );
    db.insert_tuples_bulk(
        "enabled",
        (4..=100).map(|k| vec![Int(k), Bool(false)]).collect(),
    );
    assert_eq!(
        check(&db, "item(K, N, _)"),
        (vec![JoinStrategy::Indexed], vec![(1, 1), (1, 3), (2, 3)])
    );
}

#[test]
fn join_selection_respects_composite_keys_and_lazy_exclusions() {
    use FactValue::{Bool, Int};
    let mut db = FactDatabase::new();
    db.insert_tuples_bulk(
        "group",
        vec![
            vec![Int(1), Int(1), Bool(true)],
            vec![Int(1), Int(2), Bool(false)],
            vec![Int(1), Int(3), Bool(true)],
            vec![Int(2), Int(1), Bool(true)],
        ],
    );
    db.insert_tuples_bulk(
        "record",
        vec![
            vec![Int(1)],
            vec![Int(1), Int(1), Int(10), Int(0)],
            vec![Int(1), Int(2), Int(11), Int(0)],
            vec![Int(1), Int(3), Int(12), Int(0)],
            vec![Int(1), Int(3), Int(13), Int(0)],
            vec![Int(2), Int(1), Int(14), Int(0)],
        ],
    );
    db.insert_tuples_bulk("skip", vec![vec![Int(1), Int(1), Int(10)]]);
    db.insert_tuples_bulk("blocked", vec![vec![Int(1), Int(3), Int(12)]]);
    let law = parse_laws(
        r#"@law test/composite
@severity warning
omitted(X, Y, Z) :- blocked(X, Y, Z).
violation("items", Z, Y, "row") :-
    record(X, Y, Z, _), group(X, Y, true), !skip(X, Y, Z), !omitted(X, Y, Z)."#,
    )
    .unwrap();
    for plan in [JoinStrategy::SortedMerge, JoinStrategy::Indexed] {
        let mut cache = EvalCache::new();
        let found = evaluate_law_with_cache(&law[0], &db, &mut cache).unwrap();
        assert_eq!(cache.join_plans, [plan]);
        assert_eq!(
            found.iter().map(|v| (v.line, v.column)).collect::<Vec<_>>(),
            [(13, 3), (14, 1)]
        );
        db.insert_tuples_bulk(
            "record",
            (3..=100)
                .map(|k| vec![Int(k), Int(1), Int(1), Int(0)])
                .collect(),
        );
    }
}

#[test]
fn filtered_site_join_keeps_matching_literals_at_the_exact_position() {
    use FactValue::{Bool, Int, Sym};
    let mut db = FactDatabase::new();
    let src = Sym(db.interner.intern("src/main.rs"));
    let other = Sym(db.interner.intern("other.rs"));
    let flag = Sym(db.interner.intern("--flag"));
    let text = Sym(db.interner.intern("text"));
    db.insert_tuples_bulk(
        "test_context",
        vec![
            vec![src, Int(1), Int(1), Bool(true)],
            vec![src, Int(1), Int(2), Bool(false)],
            vec![other, Int(1), Int(2), Bool(false)],
        ],
    );
    db.insert_tuples_bulk(
        "string_lit",
        vec![
            vec![src, Int(1), Int(1), flag],
            vec![src, Int(1), Int(2), text],
            vec![src, Int(1), Int(2), flag],
            vec![src, Int(2), Int(2), flag],
            vec![other, Int(1), Int(2), flag],
        ],
    );
    let law = parse_laws(
        r#"@law test/filtered-sites
@severity error
violation(F, L, C, V) :-
    string_lit(F, L, C, V), test_context(F, L, C, false),
    starts_with(F, "src/"), matches(V, "^--[a-z]+$")."#,
    )
    .unwrap();
    let mut cache = EvalCache::new();
    let hits = evaluate_law_with_cache(&law[0], &db, &mut cache).unwrap();
    assert_eq!(
        (cache.join_plans, hits),
        (
            vec![JoinStrategy::SortedMerge],
            vec![RawViolation {
                file: "src/main.rs".into(),
                line: 1,
                column: 2,
                symbol: "--flag".into(),
                custom_message: None,
            }]
        )
    );
}

#[test]
fn evaluates_transitive_reachability_and_negation() {
    let laws = parse_laws(
        r#"
@law golden/transitive-bypass
@severity error
@message "Transitive bypass of single owner"

reaches(A, B) :- call_edge(A, B).
reaches(A, C) :- call_edge(A, B), reaches(B, C).

violation(File, Line, Col, Caller) :-
def(File, Line, Col, Caller),
reaches(Caller, Target),
protected(Target, Owner),
File != Owner.
"#,
    )
    .expect("parse");

    let mut db = FactDatabase::new();
    db.insert_raw(&RawFact::new(
        "def",
        vec![
            RawValue::str("src/rogue.rs"),
            RawValue::int(12),
            RawValue::int(1),
            RawValue::str("rogue_entry"),
        ],
    ));
    db.insert_raw(&RawFact::new(
        "def",
        vec![
            RawValue::str("src/owner.rs"),
            RawValue::int(5),
            RawValue::int(1),
            RawValue::str("owner_entry"),
        ],
    ));
    db.insert_raw(&RawFact::new(
        "call_edge",
        vec![RawValue::str("rogue_entry"), RawValue::str("mid_helper")],
    ));
    db.insert_raw(&RawFact::new(
        "call_edge",
        vec![RawValue::str("mid_helper"), RawValue::str("write_config")],
    ));
    db.insert_raw(&RawFact::new(
        "call_edge",
        vec![RawValue::str("owner_entry"), RawValue::str("write_config")],
    ));
    db.insert_raw(&RawFact::new(
        "protected",
        vec![RawValue::str("write_config"), RawValue::str("src/owner.rs")],
    ));

    let violations = evaluate_law(&laws[0], &db).expect("eval");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].file, "src/rogue.rs");
    assert_eq!(violations[0].line, 12);
    assert_eq!(violations[0].symbol, "rogue_entry");
}

#[test]
fn evaluates_backward_reachability_on_large_graph() {
    let laws = parse_laws(
        r#"
@law app/single-owner-pending-write
@severity error
@message "Pending state writes must stay inside the canonical pending owner."

reaches_pending(Caller, Target) :-
call_edge(Caller, Target),
matches(Target, "(^|::)(write_pending|save_pending)$").
reaches_pending(Caller, Target) :-
reaches_pending(Mid, Target),
call_edge(Caller, Mid).

violation(File, Line, Col, Name) :-
reaches_pending(Name, _),
def(File, Line, Col, Name),
!contains(File, "pending").
"#,
    )
    .expect("parse");

    let mut db = FactDatabase::new();
    // Build 500 unrelated call edges plus a 10-hop chain into write_pending.
    for i in 0..500 {
        let caller = format!("fn_{i}");
        let callee = format!("fn_{}", (i + 1) % 500);
        db.insert_raw(&RawFact::new(
            "call_edge",
            vec![RawValue::str(&caller), RawValue::str(&callee)],
        ));
        db.insert_raw(&RawFact::new(
            "def",
            vec![
                RawValue::str(format!("src/mod_{}.rs", i % 20)),
                RawValue::int(i + 1),
                RawValue::int(1),
                RawValue::str(&caller),
            ],
        ));
    }
    for i in 0..9 {
        db.insert_raw(&RawFact::new(
            "call_edge",
            vec![
                RawValue::str(format!("hop_{i}")),
                RawValue::str(format!("hop_{}", i + 1)),
            ],
        ));
    }
    db.insert_raw(&RawFact::new(
        "call_edge",
        vec![RawValue::str("hop_9"), RawValue::str("write_pending")],
    ));
    db.insert_raw(&RawFact::new(
        "def",
        vec![
            RawValue::str("src/rogue.rs"),
            RawValue::int(42),
            RawValue::int(1),
            RawValue::str("hop_0"),
        ],
    ));
    db.insert_raw(&RawFact::new(
        "def",
        vec![
            RawValue::str("src/pending.rs"),
            RawValue::int(7),
            RawValue::int(1),
            RawValue::str("hop_9"),
        ],
    ));

    let violations = evaluate_law(&laws[0], &db).expect("eval");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].file, "src/rogue.rs");
    assert_eq!(violations[0].symbol, "hop_0");
}

#[test]
fn false_ground_filter_returns_empty_without_panicking() {
    let laws = parse_laws(
        r#"
@law core/false-ground
@severity error
violation(F, 1, 1, F) :- 1 == 2, file(F, _).
"#,
    )
    .expect("parse");
    let mut db = FactDatabase::new();
    db.insert_raw(&RawFact::new(
        "file",
        vec![RawValue::str("src/a.rs"), RawValue::str("rust")],
    ));
    let violations = evaluate_law(&laws[0], &db).expect("eval");
    assert!(violations.is_empty());
}

#[test]
fn evaluates_concat_binding_equality_and_non_recursive_helpers() {
    let laws = parse_laws(
        r#"
@law data/module-file-check
@severity error
@message "Declared module has no matching file"

expected_path(File, Line, Col, Mod, Path) :-
module_decl(File, Line, Col, Mod, false, false),
concat("src/", Mod, ".rs", Path).

violation(File, Line, Col, Path) :-
expected_path(File, Line, Col, _, Path),
!repo_file(Path).
"#,
    )
    .expect("parse");

    let mut db = FactDatabase::new();
    db.insert_raw(&RawFact::new(
        "module_decl",
        vec![
            RawValue::str("src/lib.rs"),
            RawValue::int(3),
            RawValue::int(1),
            RawValue::str("present"),
            RawValue::bool(false),
            RawValue::bool(false),
        ],
    ));
    db.insert_raw(&RawFact::new(
        "module_decl",
        vec![
            RawValue::str("src/lib.rs"),
            RawValue::int(4),
            RawValue::int(1),
            RawValue::str("missing"),
            RawValue::bool(false),
            RawValue::bool(false),
        ],
    ));
    db.insert_raw(&RawFact::new(
        "repo_file",
        vec![RawValue::str("src/present.rs")],
    ));

    let violations = evaluate_law(&laws[0], &db).expect("eval");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].line, 4);
    assert_eq!(violations[0].symbol, "src/missing.rs");

    // Also test concat when Out is already bound (equality check).
    let eq_laws = parse_laws(
        r#"
@law data/concat-eq
@severity error
violation(F, 1, 1, Out) :-
file(F, _),
concat("src/", "a.rs", Out),
concat("src/", "a.rs", F).
"#,
    )
    .expect("parse eq");
    let mut db2 = FactDatabase::new();
    db2.insert_raw(&RawFact::new(
        "file",
        vec![RawValue::str("src/a.rs"), RawValue::str("rust")],
    ));
    db2.insert_raw(&RawFact::new(
        "file",
        vec![RawValue::str("src/b.rs"), RawValue::str("rust")],
    ));
    let eq_violations = evaluate_law(&eq_laws[0], &db2).expect("eval eq");
    assert_eq!(eq_violations.len(), 1);
    assert_eq!(eq_violations[0].file, "src/a.rs");
}

#[test]
fn rejects_concat_inside_recursive_rule_for_termination() {
    let laws = parse_laws(
        r#"
@law core/recursive-concat
@severity error
grow(S) :- file(S, _).
grow(Next) :- grow(S), concat(S, "x", Next).
violation(S, 1, 1, S) :- grow(S).
"#,
    )
    .expect("parse");

    let db = FactDatabase::new();
    let err = evaluate_law(&laws[0], &db).expect_err("must reject recursive concat");
    assert!(matches!(err, DatalogError::Unstratifiable { .. }));
}

#[test]
fn evaluates_resolve_path_and_rejects_recursive_resolve_path() {
    let laws = parse_laws(
        r#"
@law test/resolve-path
@severity error
violation(File, 1, 1, Out) :-
    data_scalar(File, _, "path", Rel, "string"),
    resolve_path(File, Rel, Out),
    !repo_file(Out).
"#,
    )
    .expect("parse resolve_path");

    let mut db = FactDatabase::new();
    db.insert_raw(&RawFact::new(
        "data_scalar",
        vec![
            RawValue::str("crates/app/Cargo.toml"),
            RawValue::int(1),
            RawValue::str("path"),
            RawValue::str("src/main.rs"),
            RawValue::str("string"),
        ],
    ));
    db.insert_raw(&RawFact::new(
        "data_scalar",
        vec![
            RawValue::str("crates/app/Cargo.toml"),
            RawValue::int(2),
            RawValue::str("path"),
            RawValue::str("../shared/lib.rs"),
            RawValue::str("string"),
        ],
    ));
    db.insert_raw(&RawFact::new(
        "data_scalar",
        vec![
            RawValue::str("Cargo.toml"),
            RawValue::int(3),
            RawValue::str("path"),
            RawValue::str("./src/missing.rs"),
            RawValue::str("string"),
        ],
    ));
    // Outside-root and absolute paths must NOT alias an existing in-repo `src/main.rs`.
    db.insert_raw(&RawFact::new(
        "data_scalar",
        vec![
            RawValue::str("crates/app/Cargo.toml"),
            RawValue::int(4),
            RawValue::str("path"),
            RawValue::str("../../../src/main.rs"),
            RawValue::str("string"),
        ],
    ));
    db.insert_raw(&RawFact::new(
        "data_scalar",
        vec![
            RawValue::str("crates/app/Cargo.toml"),
            RawValue::int(5),
            RawValue::str("path"),
            RawValue::str("/src/main.rs"),
            RawValue::str("string"),
        ],
    ));
    db.insert_raw(&RawFact::new(
        "repo_file",
        vec![RawValue::str("crates/app/src/main.rs")],
    ));
    db.insert_raw(&RawFact::new(
        "repo_file",
        vec![RawValue::str("src/main.rs")],
    ));

    let violations = evaluate_law(&laws[0], &db).expect("eval resolve_path");
    let mut details: Vec<&str> = violations.iter().map(|v| v.symbol.as_str()).collect();
    details.sort();
    assert_eq!(
        details,
        vec![
            "../src/main.rs",
            "/src/main.rs",
            "crates/shared/lib.rs",
            "src/missing.rs",
        ]
    );

    let recursive = parse_laws(
        r#"
@law bad/recursive-resolve
@severity error
p(X) :- file(X, _).
p(Next) :- p(X), resolve_path(X, "a", Next).
violation(X, 1, 1, X) :- p(X).
"#,
    )
    .expect("parse recursive resolve_path");
    let err = evaluate_law(&recursive[0], &FactDatabase::new())
        .expect_err("must reject recursive resolve_path");
    assert!(matches!(err, DatalogError::Unstratifiable { .. }));
}

#[test]
fn enforces_lang_directive_against_file_relation() {
    let laws = parse_laws(
        r#"
@law c/no-gets
@severity error
@lang c
violation(F, L, C, Callee) :- call(F, L, C, Callee, false), Callee == "gets".
"#,
    )
    .expect("parse");

    let mut db = FactDatabase::new();
    db.insert_raw(&RawFact::new(
        "file",
        vec![RawValue::str("src/a.c"), RawValue::str("c")],
    ));
    db.insert_raw(&RawFact::new(
        "file",
        vec![RawValue::str("include/shared.h"), RawValue::str("cpp")],
    ));
    db.insert_raw(&RawFact::new(
        "file",
        vec![RawValue::str("include/shared.h"), RawValue::str("c")],
    ));
    db.insert_raw(&RawFact::new(
        "file",
        vec![RawValue::str("src/b.cpp"), RawValue::str("cpp")],
    ));
    for f in ["src/a.c", "include/shared.h", "src/b.cpp"] {
        db.insert_raw(&RawFact::new(
            "call",
            vec![
                RawValue::str(f),
                RawValue::int(1),
                RawValue::int(1),
                RawValue::str("gets"),
                RawValue::bool(false),
            ],
        ));
    }

    let violations = evaluate_law(&laws[0], &db).expect("eval");
    let mut files: Vec<&str> = violations.iter().map(|v| v.file.as_str()).collect();
    files.sort();
    assert_eq!(files, vec!["include/shared.h", "src/a.c"]);
}

#[test]
fn rejects_unstratifiable_negative_cycle() {
    let laws = parse_laws(
        r#"
@law bad/cycle
a(X) :- file(X, _), !b(X).
b(X) :- file(X, _), !a(X).
violation(X, 1, 1, X) :- a(X).
"#,
    )
    .expect("parse");
    let db = FactDatabase::new();
    let err = evaluate_law(&laws[0], &db).expect_err("must fail stratification");
    assert!(matches!(err, DatalogError::Unstratifiable { .. }));
}

#[test]
fn evaluates_ancestor_has_negation_caching_and_unsafe_markers() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "lawgiver-ancestor-test-{}-{}",
        std::process::id(),
        stamp
    ));
    let managed_sub = root.join("managed").join("crates").join("app");
    let plain_sub = root.join("plain").join("src");
    let marker_dir = root.join("managed").join(".lawgiver-test-marker");
    let marker_file = marker_dir.join("meta.json");
    std::fs::create_dir_all(&managed_sub).expect("mkdir managed");
    std::fs::create_dir_all(&plain_sub).expect("mkdir plain");
    std::fs::create_dir_all(&marker_dir).expect("mkdir marker");
    std::fs::write(&marker_file, "{}").expect("write marker");

    let pos_law = parse_laws(
        r#"
@law hooks/managed-only
@severity error
@message "Managed repo hit."
violation("<hook>", 1, 1, Dir) :-
hook_target_dir(_, Dir),
ancestor_has(Dir, ".lawgiver-test-marker/meta.json").
"#,
    )
    .expect("parse pos");

    let neg_law = parse_laws(
        r#"
@law hooks/plain-only
@severity error
@message "Plain repo hit."
violation("<hook>", 1, 1, Dir) :-
hook_target_dir(_, Dir),
!ancestor_has(Dir, ".lawgiver-test-marker/meta.json").
"#,
    )
    .expect("parse neg");

    let unsafe_law = parse_laws(
        r#"
@law hooks/unsafe-marker
@severity error
@message "Unsafe marker must never match."
violation("<hook>", 1, 1, Dir) :-
hook_target_dir(_, Dir),
ancestor_has(Dir, "../.lawgiver-test-marker/meta.json").
"#,
    )
    .expect("parse unsafe");

    let managed_s = managed_sub.to_string_lossy().replace('\\', "/");
    let plain_s = plain_sub.to_string_lossy().replace('\\', "/");

    let mut db = FactDatabase::new();
    db.insert_raw(&RawFact::new(
        "hook_target_dir",
        vec![RawValue::str("powershell"), RawValue::str(&managed_s)],
    ));
    db.insert_raw(&RawFact::new(
        "hook_target_dir",
        vec![RawValue::str("powershell"), RawValue::str(&plain_s)],
    ));

    let mut cache = EvalCache::new();
    let pos_hits = evaluate_law_with_cache(&pos_law[0], &db, &mut cache).expect("eval pos");
    assert_eq!(pos_hits.len(), 1);
    assert_eq!(pos_hits[0].symbol, managed_s);

    let neg_hits = evaluate_law_with_cache(&neg_law[0], &db, &mut cache).expect("eval neg");
    assert_eq!(neg_hits.len(), 1);
    assert_eq!(neg_hits[0].symbol, plain_s);

    let unsafe_hits =
        evaluate_law_with_cache(&unsafe_law[0], &db, &mut cache).expect("eval unsafe");
    assert!(unsafe_hits.is_empty());

    // Removing the marker on disk proves EvalCache serves the cached result without re-stating.
    std::fs::remove_file(&marker_file).expect("remove marker");
    let cached_hits = evaluate_law_with_cache(&pos_law[0], &db, &mut cache).expect("eval cached");
    assert_eq!(cached_hits.len(), 1);

    // Fresh uncached evaluation sees the removal.
    let fresh_hits = evaluate_law(&pos_law[0], &db).expect("eval fresh");
    assert!(fresh_hits.is_empty());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn file_selectors_match_the_reported_path_and_language_not_other_inputs() {
    let mut db = FactDatabase::new();
    for (path, language) in [
        ("root.MD", "text"),
        ("notes/sub/a.md", "text"),
        ("notes/a.mdx", "text"),
        ("notes/a.md.bak", "text"),
        ("notes/a.md", "custom"),
        ("build/Makefile", "text"),
        ("build/makefile", "text"),
        ("docs/api/V2/x.rst", "text"),
        ("nested/docs/api/v2/x.rst", "text"),
        ("docs/api/v2/sub/x.rst", "text"),
        ("docs\\v1\\x.txt", "text"),
        ("evidence.txt", "text"),
    ] {
        db.insert_raw(&RawFact::new(
            "file",
            vec![RawValue::str(path), RawValue::str(language)],
        ));
    }
    let law = parse_laws(
        r#"@law test/scope
@lang text
@file "*.md" nocase
@file "Makefile"
@file "docs/**/v[12]/?.{rst,txt}" nocase
violation(F, 1, 1, F) :- file(F, _), file("evidence.txt", "text")."#,
    )
    .unwrap();
    let files: Vec<_> = evaluate_law(&law[0], &db)
        .unwrap()
        .into_iter()
        .map(|v| v.file)
        .collect();
    assert_eq!(
        files,
        [
            "build/Makefile",
            "docs/api/V2/x.rst",
            "docs\\v1\\x.txt",
            "notes/sub/a.md",
            "root.MD"
        ]
    );
}

#[test]
fn file_selectors_distinguish_root_paths_from_basenames_and_only_fold_ascii() {
    let laws = parse_laws(
        r#"@law test/names
@file "./Makefile"
@file "tools/makefile.inc"
@file "\u{C9}*.MD" nocase
violation("Makefile",1,1).
violation("nested/Makefile",1,1).
violation("tools/makefile.inc",1,1).
violation("tools/Makefile.inc",1,1).
violation("nested/tools/makefile.inc",1,1).
violation("docs/\u{C9}tude.md",1,1).
violation("docs/\u{E9}tude.md",1,1)."#,
    )
    .unwrap();
    let results: Vec<_> = evaluate_law(&laws[0], &FactDatabase::new())
        .unwrap()
        .into_iter()
        .map(|v| v.file)
        .collect();
    assert_eq!(
        results,
        ["Makefile", "docs/\u{C9}tude.md", "tools/makefile.inc"]
    );
}

#[test]
fn evaluates_glob_match_with_wildcards_braces_and_negation() {
    assert!(glob_matches("src/a/b/foo.tsx", "**/*.{ts,tsx}"));
    assert!(glob_matches("foo.ts", "**/*.{ts,tsx}"));
    assert!(!glob_matches("src/foo.rs", "**/*.{ts,tsx}"));
    assert!(glob_matches("src/v2/api.rs", "src/v[0-9]/*.rs"));
    assert!(!glob_matches("src/v2/sub/api.rs", "src/v[0-9]/*.rs"));
    assert!(glob_matches("docs\\guide.md", "docs/*.md"));

    let law = parse_laws(
        r#"
@law test/dead-glob
@severity warning
has_match(Pat) :- text_frontmatter(_, _, "globs", Pat), repo_file(F), glob_match(F, Pat).
violation(File, Line, 1, Pat) :-
text_frontmatter(File, Line, "globs", Pat),
!has_match(Pat).
"#,
    )
    .expect("parse");

    let mut db = FactDatabase::new();
    db.insert_raw(&RawFact::new(
        "repo_file",
        vec![RawValue::str("src/app.ts")],
    ));
    db.insert_raw(&RawFact::new(
        "text_frontmatter",
        vec![
            RawValue::str("AGENTS.md"),
            RawValue::int(2),
            RawValue::str("globs"),
            RawValue::str("**/*.{ts,tsx}"),
        ],
    ));
    db.insert_raw(&RawFact::new(
        "text_frontmatter",
        vec![
            RawValue::str("AGENTS.md"),
            RawValue::int(3),
            RawValue::str("globs"),
            RawValue::str("legacy/**/*.py"),
        ],
    ));

    let hits = evaluate_law(&law[0], &db).expect("eval");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].line, 3);
    assert_eq!(hits[0].symbol, "legacy/**/*.py");
}

#[test]
fn exact_any_short_circuit_and_sym_in_set_preserve_matches_and_regex_errors() {
    let mut db = FactDatabase::new();
    db.insert_raw(&RawFact::new(
        "call",
        vec![
            RawValue::str("src/a.ts"),
            RawValue::int(10),
            RawValue::int(1),
            RawValue::str("shell.openExternal"),
        ],
    ));
    db.insert_raw(&RawFact::new(
        "call",
        vec![
            RawValue::str("src/b.ts"),
            RawValue::int(20),
            RawValue::int(2),
            RawValue::str("console.log"),
        ],
    ));

    // Positive ExactAny with one interned symbol and one absent symbol matches only the present one.
    let present = parse_laws(
        r#"
@law test/exact-present
@severity error
violation(F, L, C, Callee) :-
    call(F, L, C, Callee),
    matches(Callee, "^(electron\\.)?shell\\.openExternal$").
"#,
    )
    .expect("parse");
    let hits = evaluate_law(&present[0], &db).expect("eval");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].file, "src/a.ts");
    assert_eq!(hits[0].symbol, "shell.openExternal");

    // Positive ExactAny whose literals are all absent from the base interner returns empty.
    let absent = parse_laws(
        r#"
@law test/exact-absent
@severity error
violation(F, L, C, Callee) :-
    call(F, L, C, Callee),
    matches(Callee, "^(test|it|describe)\\.only$").
"#,
    )
    .expect("parse");
    assert!(evaluate_law(&absent[0], &db).expect("eval").is_empty());

    // Negated ExactAny whose literals are all absent keeps every matching row.
    let negated_absent = parse_laws(
        r#"
@law test/exact-negated-absent
@severity error
violation(F, L, C, Callee) :-
    call(F, L, C, Callee),
    !matches(Callee, "^(test|it|describe)\\.only$").
"#,
    )
    .expect("parse");
    assert_eq!(
        evaluate_law(&negated_absent[0], &db).expect("eval").len(),
        2
    );

    // An invalid regex in the same clause must still error even when ExactAny short-circuits.
    let invalid = parse_laws(
        r#"
@law test/exact-invalid-regex
@severity error
violation(F, L, C, Callee) :-
    call(F, L, C, Callee),
    matches(Callee, "^(test|it)\\.only$"),
    matches(F, "[unclosed").
"#,
    )
    .expect("parse");
    assert!(matches!(
        evaluate_law(&invalid[0], &db),
        Err(DatalogError::InvalidRegex { .. })
    ));
}

#[test]
fn rel_index_atom_local_filter_pushdown_matches_multi_env_join() {
    let mut db = FactDatabase::new();
    // Create 6 edges from 3 source files to 2 targets so `envs.len() > zone.len()` triggers the
    // `rel_index` branch with both atom-local (`ToZ`) and cross-atom (`From != Target`) filters.
    for (from, target) in [
        ("a.ts", "t1.ts"),
        ("a.ts", "t2.ts"),
        ("b.ts", "t1.ts"),
        ("b.ts", "t2.ts"),
        ("c.ts", "t1.ts"),
        ("c.ts", "t2.ts"),
    ] {
        db.insert_raw(&RawFact::new(
            "edge",
            vec![RawValue::str(from), RawValue::str(target)],
        ));
    }
    db.insert_raw(&RawFact::new(
        "tag",
        vec![RawValue::str("t1.ts"), RawValue::str("allowed")],
    ));
    db.insert_raw(&RawFact::new(
        "tag",
        vec![RawValue::str("t2.ts"), RawValue::str("blocked")],
    ));

    let law = parse_laws(
        r#"
@law test/rel-index-pushdown
@severity error
z(File, Zone) :- tag(File, Zone).
violation(From, 1, 1, Target) :-
    edge(From, Target),
    z(Target, ToZ),
    matches(ToZ, "^(blocked|forbidden)$"),
    From != Target.
"#,
    )
    .expect("parse");

    let hits = evaluate_law(&law[0], &db).expect("eval");
    let pairs: Vec<(&str, &str)> = hits
        .iter()
        .map(|h| (h.file.as_str(), h.symbol.as_str()))
        .collect();
    assert_eq!(
        pairs,
        vec![("a.ts", "t2.ts"), ("b.ts", "t2.ts"), ("c.ts", "t2.ts")]
    );
}

#[test]
fn lazy_negated_helper_preserves_selective_fallback_and_regex_errors() {
    let mut db = FactDatabase::new();
    for i in 0..40 {
        let file = format!("src/f{i}.ts");
        db.insert_raw(&RawFact::new(
            "call",
            vec![
                RawValue::str(file.as_str()),
                RawValue::int(10),
                RawValue::int(1),
                RawValue::str(if i % 2 == 0 { "sink" } else { "ok" }),
            ],
        ));
        if i % 4 == 0 {
            db.insert_raw(&RawFact::new(
                "guard",
                vec![RawValue::str(file.as_str()), RawValue::str("allow")],
            ));
        }
    }

    // Selective (`<= MAX_LAZY_SEED_KEYS`) negated helper: only 2 candidate files hit `sink`.
    let selective = parse_laws(
        r#"
@law test/lazy-neg-selective
@severity error
guarded(F) :- guard(F, "allow").
violation(F, L, C, Callee) :-
    call(F, L, C, Callee),
    Callee == "sink",
    matches(F, "^src/f(0|2)\\.ts$"),
    !guarded(F).
"#,
    )
    .expect("parse");
    let hits = evaluate_law(&selective[0], &db).expect("eval");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].file, "src/f2.ts");

    // Large candidate set (`> 32` keys) exercises full fallback materialization.
    let broad = parse_laws(
        r#"
@law test/lazy-neg-broad
@severity error
guarded(F) :- guard(F, "allow").
violation(F, L, C, Callee) :-
    call(F, L, C, Callee),
    !guarded(F).
"#,
    )
    .expect("parse");
    let broad_hits = evaluate_law(&broad[0], &db).expect("eval");
    assert_eq!(broad_hits.len(), 30);

    // Invalid regex inside a skipped lazy-neg helper must still surface InvalidRegex.
    let invalid = parse_laws(
        r#"
@law test/lazy-neg-invalid-regex
@severity error
guarded(F) :- guard(F, "allow"), matches(F, "[unclosed").
violation(F, L, C, Callee) :-
    call(F, L, C, Callee),
    Callee == "absent_callee",
    !guarded(F).
"#,
    )
    .expect("parse");
    assert!(matches!(
        evaluate_law(&invalid[0], &db),
        Err(DatalogError::InvalidRegex { .. })
    ));
}

#[test]
fn dead_var_in_place_semi_join_and_sym_memo_reuse_preserve_semantics() {
    let mut db = FactDatabase::new();
    // 600 rows so `allow_memo` (>= 512) activates `SymPredMemo::Dense` and shares positive/negated
    // predicate results across clauses in the same law.
    for i in 0..600 {
        let file = format!("src/mod_{}.ts", i % 10);
        let callee = if i == 5 {
            "writeFileSync"
        } else {
            "readFileSync"
        };
        db.insert_raw(&RawFact::new(
            "call",
            vec![
                RawValue::str(file.as_str()),
                RawValue::int(i + 1),
                RawValue::int(1),
                RawValue::str(callee),
            ],
        ));
    }
    for (from, target) in [
        ("a.ts", "t1.ts"),
        ("a.ts", "t2.ts"),
        ("b.ts", "t1.ts"),
        ("b.ts", "t2.ts"),
        ("c.ts", "t1.ts"),
        ("c.ts", "t2.ts"),
    ] {
        db.insert_raw(&RawFact::new(
            "edge",
            vec![RawValue::str(from), RawValue::str(target)],
        ));
    }
    db.insert_raw(&RawFact::new(
        "tag",
        vec![RawValue::str("t1.ts"), RawValue::str("allowed")],
    ));
    db.insert_raw(&RawFact::new(
        "tag",
        vec![RawValue::str("t2.ts"), RawValue::str("blocked")],
    ));

    // Dead `ToZ` variable triggers the in-place semi-join path (no cross-atom filter).
    let semi = parse_laws(
        r#"
@law test/in-place-semi-join
@severity error
z(File, Zone) :- tag(File, Zone).
violation(From, 1, 1, Target) :-
    edge(From, Target),
    z(Target, ToZ),
    matches(ToZ, "^blocked$").
"#,
    )
    .expect("parse");
    let semi_hits = evaluate_law(&semi[0], &db).expect("eval");
    assert_eq!(semi_hits.len(), 3);
    assert!(semi_hits.iter().all(|h| h.symbol == "t2.ts"));

    // Positive + negated regex on the same needle share `SymPredMemo` across clauses.
    let shared_memo = parse_laws(
        r#"
@law test/shared-sym-memo
@severity error
matched_call(F, L, C, Callee) :-
    call(F, L, C, Callee),
    matches(Callee, "(^|\\.)writeFileSync$").
violation(F, L, C, Callee) :-
    matched_call(F, L, C, Callee),
    !matches(Callee, "(^|\\.)writeFileSync$").
violation(F, L, C, Callee) :-
    call(F, L, C, Callee),
    matches(Callee, "(^|\\.)writeFileSync$"),
    F == "src/mod_5.ts".
"#,
    )
    .expect("parse");
    let memo_hits = evaluate_law(&shared_memo[0], &db).expect("eval");
    assert_eq!(memo_hits.len(), 1);
    assert_eq!(memo_hits[0].line, 6);
    assert_eq!(memo_hits[0].symbol, "writeFileSync");

    // Absent equality literal short-circuits cleanly without false positives.
    let absent_eq = parse_laws(
        r#"
@law test/absent-eq
@severity error
violation(F, L, C, Callee) :-
    call(F, L, C, Callee),
    Callee == "never_interned_symbol".
"#,
    )
    .expect("parse");
    assert!(evaluate_law(&absent_eq[0], &db).expect("eval").is_empty());
}
