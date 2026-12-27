use std::fs;

const LAWS: &str = include_str!("../../../examples/dead-code.dl");

fn check(path: &str, source: &str, expected: &[(&str, i64, i64)]) {
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    fs::create_dir_all(root.join(".lawgiver/laws")).unwrap();
    fs::write(root.join(".lawgiver/laws/dead-code.dl"), LAWS).unwrap();
    fs::write(root.join(path), source).unwrap();
    let findings = lawgiver::enforce_at(root).unwrap();
    let actual: Vec<_> = findings
        .iter()
        .map(|f| {
            assert_eq!(f.file, path);
            (
                f.law_id.strip_prefix("dead-code/").unwrap(),
                f.line,
                f.column,
            )
        })
        .collect();
    assert_eq!(actual, expected, "{path}: {source}");
}

#[test]
fn public_bodies() {
    for (file, head, local, col, tail) in [
        ("api.rs", "pub fn api() {", "let x = 1;", 5, "}"),
        ("api.ts", "export function api() {", "const x = 1;", 7, "}"),
        ("api.js", "export function api() {", "const x = 1;", 7, "}"),
        ("api.c", "void api(void) {", "int x = 1;", 5, "}"),
        ("api.cpp", "void api() {", "int x = 1;", 5, "}"),
        (
            "Api.cs",
            "public class Api { public void Run() {",
            "int x = 1;",
            5,
            "}}",
        ),
        (
            "Api.scala",
            "object Api { def run(): Unit = {",
            "val x = 1",
            5,
            "}}",
        ),
    ] {
        check(
            file,
            &format!("{head}\n{local}\nreturn;\napi();\n{tail}"),
            &[("unused-binding", 2, col), ("unreachable-statement", 4, 1)],
        );
    }
}

#[test]
fn private_declarations_and_cycles() {
    for (file, src, col) in [
        ("lib.rs", "fn spare() {}\npub fn api() {}", 4),
        (
            "lib.ts",
            "function spare() {}\nexport function api() {}",
            10,
        ),
        ("lib.c", "static void spare(void) {}\nvoid api(void) {}", 13),
        ("lib.cpp", "static void spare() {}\nvoid api() {}", 13),
        (
            "Lib.cs",
            "public class Lib {\nprivate void Spare() {}\n}",
            14,
        ),
        (
            "Lib.scala",
            "object Lib {\nprivate def spare(): Unit = {}\n}",
            13,
        ),
    ] {
        let line = if file.starts_with('L') { 2 } else { 1 };
        check(file, src, &[("unused-private-fn", line, col)]);
    }
    check(
        "lib.ts",
        "export function api() {}\nfunction a() { b(); }\nfunction b() { a(); }\nclass Spare {}",
        &[
            ("unreachable-helper", 2, 10),
            ("unreachable-helper", 3, 10),
            ("unused-private-type", 4, 7),
        ],
    );
}

#[test]
fn reads_are_scoped_and_writes_are_path_sensitive() {
    check(
        "lib.rs",
        "pub fn api() -> i32 {\nlet mut x = 1;\nx = 2;\nx\n}",
        &[("unread-write", 2, 9)],
    );
    check(
        "api.ts",
        "export function api(p: boolean) {\nlet x = 0;\nif (p) x = 1;\nreturn x;\n}",
        &[],
    );
    check(
        "api.ts",
        "export function api() {\nconst x = 1;\n{ const x = 2; return x; }\n}",
        &[("unused-binding", 2, 7)],
    );
    check(
        "lib.ts",
        "function cb() {} function api() { return cb; } export {api as run};",
        &[],
    );
    check(
        "lib.rs",
        "pub fn api() -> impl Fn() -> i32 { let value = 2; move || value }",
        &[],
    );
}

#[test]
fn public_or_implicitly_used_declarations_are_not_candidates() {
    for (path, source) in [
        (
            "lib.rs",
            "pub struct Api; impl Api { fn step(&self) {} pub fn run(&self) { self.step(); } }",
        ),
        (
            "lib.rs",
            "pub(crate) fn shared() {} #[no_mangle] pub extern \"C\" fn api() {}",
        ),
        (
            "lib.rs",
            "#[cfg(test)] fn conditional() {} #[tokio::test] async fn check() {}",
        ),
        ("lib.rs", "pub fn api() { let n = 42; println!(\"{n}\"); }"),
        (
            "lib.ts",
            "function keep() {} export default keep; export class Api { public run() {} }",
        ),
        (
            "lib.tsx",
            "function Panel() { return null; } export function Api(){return <Panel />;}",
        ),
        (
            "lib.ts",
            "export function api() { const n = 1; function inner(){return n;} return inner(); }",
        ),
        ("lib.cjs", "function api() {} module.exports = api;"),
        ("lib.js", "function globalFunction() {}"),
        (
            "lib.c",
            "static void cb(void) {} void api(void){ use(cb); }",
        ),
        ("lib.cpp", "class Api { public: static void run() {} };"),
        ("lib.h", "inline void api() {}"),
        (
            "Lib.cs",
            "public class Api { [Test] private void Run() {} }",
        ),
        (
            "Lib.scala",
            "object Api { private[Api] def run(): Int = 1 }",
        ),
    ] {
        check(path, source, &[]);
    }
}

#[test]
fn source_only_type_signature() {
    check(
        "lib.ts",
        "export function run() {\nconst cb = wrap<(opts: string) => void>();\nreturn cb;\n}",
        &[],
    );
}

#[test]
fn source_only_attribute_callback() {
    check(
        "lib.rs",
        "pub struct Config { #[serde(deserialize_with = \"decode\")] v: i32 }\nfn decode() {}",
        &[],
    );
}

#[test]
fn reflection_can_reach_members_and_their_helpers() {
    for (file, source) in [
        ("lib.ts", "export class Api { private step() { help(); } use(key: string) { Reflect.get(this, key)(); } }\nfunction help() {}\nexport function run() {\nlet spare = 0;\n}"),
        ("Lib.cs", "public class Api { private void Step() { Help(); } private void Help() {}\npublic void Use(string key) { GetType().GetMethod(key); }\npublic void Run() {\nint spare = 0;\n} }"),
    ] {
        check(file, source, &[("unused-binding", 4, 5)]);
    }
}

#[test]
fn ts_destructured_members_retain_the_property_not_its_alias() {
    check(
        "lib.ts",
        "export class Api {\nprivate run() {}\nprivate other() {}\nuse() { const {run: go} = this; go(); }\n}",
        &[("unused-private-fn", 3, 9)],
    );
}

#[test]
fn local_arrow_inside_anonymous_body_is_one_binding() {
    check(
        "lib.js",
        "export default () => {\nconst unused = () => 1;\n};",
        &[("unused-binding", 2, 7)],
    );
}

#[test]
fn source_only_forward_capture() {
    check(
            "lib.ts",
            "export function run() { const finish = () => clearTimeout(timer); const timer = setTimeout(finish, 1); }",
            &[],
        );
}

#[test]
fn overwritten_values_across_languages() {
    for (file, head, initial, tail, col) in [
        (
            "lib.rs",
            "pub fn api() -> i32 {",
            "let mut x = 1;",
            "x }",
            9,
        ),
        (
            "lib.ts",
            "export function api() {",
            "let x = 1;",
            "return x; }",
            5,
        ),
        ("lib.c", "int api(void) {", "int x = 1;", "return x; }", 5),
        ("lib.cpp", "int api() {", "int x = 1;", "return x; }", 5),
        (
            "Lib.cs",
            "public class Lib { public int Run() {",
            "int x = 1;",
            "return x; }}",
            5,
        ),
        (
            "Lib.scala",
            "object Lib { def run(): Int = {",
            "var x = 1",
            "x }}",
            5,
        ),
    ] {
        check(
            file,
            &format!("{head}\n{initial}\nx = 2;\n{tail}"),
            &[("unread-write", 2, col)],
        );
    }
}

#[test]
fn private_types_have_to_be_local_to_the_scan() {
    for (file, source, col) in [
        ("lib.rs", "pub struct Api;\nstruct Spare;", 8),
        ("lib.ts", "export class Api {}\nclass Spare {}", 7),
        ("lib.js", "export class Api {}\nclass Spare {}", 7),
        ("lib.c", "void api(void) {}\nstruct Spare { int n; };", 8),
        ("lib.cpp", "class Api {\nclass Spare {};\n};", 7),
        (
            "Lib.cs",
            "public class Api {\nprivate class Spare {}\n}",
            15,
        ),
        ("Lib.scala", "object Api {\nprivate class Spare {}\n}", 15),
    ] {
        check(file, source, &[("unused-private-type", 2, col)]);
    }
}

#[test]
fn uncertain_linkage_or_implicit_execution_is_not_dead() {
    for (file, source) in [
            ("helpers.h", "static inline int helper(void) { return 1; }"),
            ("helpers.hpp", "static inline int helper() { return 1; }"),
            ("lib.cpp", "class Api { Api() {} public: static Api make() { return {}; } };"),
            ("lib.ts", "export function run() { using scope = open(); }"),
            ("Lib.cs", "public class A { private void Step() {} public void Run() { GetType().GetMethod(\"Step\"); } }"),
            ("lib.ts", "export class A { private step() {} run() { Reflect.get(this, 'step')(); } }"),
        ] {
            check(file, source, &[]);
        }
}

#[test]
fn dead_cycles_are_separate_from_public_chains() {
    for (file, source, col) in [
            ("lib.rs", "pub fn api(){ keep(); } fn keep(){}\nfn a(){ b(); }\nfn b(){ a(); }", 4),
            ("lib.js", "export function api(){ keep(); } function keep(){}\nfunction a(){ b(); }\nfunction b(){ a(); }", 10),
            ("lib.c", "static void keep(void) {} void api(void) { keep(); }\nstatic void a(void){ b(); }\nstatic void b(void){ a(); }", 13),
            ("lib.cpp", "static void keep() {} void api() { keep(); }\nstatic void a(){ b(); }\nstatic void b(){ a(); }", 13),
            ("Lib.cs", "public class A { public void Run(){ Keep(); } private void Keep() {}\nprivate void One(){ Two(); }\nprivate void Two(){ One(); } }", 14),
            ("Lib.scala", "object Api { def run(): Unit = keep(); private def keep(): Unit = {}\nprivate def a(): Unit = b()\nprivate def b(): Unit = a() }", 13),
        ] {
            check(file, source, &[("unreachable-helper", 2, col), ("unreachable-helper", 3, col)]);
        }
}

#[test]
fn loop_bindings_do_not_read_or_replace_an_outer_binding() {
    for (file, head, local, loop_stmt, col, tail) in [
        (
            "lib.rs",
            "pub fn run(items: &[i32]) {",
            "let x = 0;",
            "for x in items { consume(x); }",
            5,
            "}",
        ),
        (
            "lib.ts",
            "export function run(items: number[]) {",
            "let x = 0;",
            "for (const x of items) { consume(x); }",
            5,
            "}",
        ),
        (
            "lib.js",
            "export function run(items) {",
            "let x = 0;",
            "for (let x in items) { consume(x); }",
            5,
            "}",
        ),
        (
            "lib.c",
            "void run(int n) {",
            "int x = 0;",
            "for (int x = 0; x < n; x++) { consume(x); }",
            5,
            "}",
        ),
        (
            "lib.cpp",
            "void run(int (&items)[3]) {",
            "int x = 0;",
            "for (int x : items) { consume(x); }",
            5,
            "}",
        ),
        (
            "Lib.scala",
            "object Api { def run(items: List[Int]): Unit = {",
            "val x = 0",
            "for (x <- items) { consume(x) }",
            5,
            "}}",
        ),
    ] {
        check(
            file,
            &format!("{head}\n{local}\n{loop_stmt}\n{tail}"),
            &[("unused-binding", 2, col)],
        );
        check(
            file,
            &format!("{head}\n{local}\n{loop_stmt}\nconsume(x);\n{tail}"),
            &[],
        );
    }
}

#[test]
fn loop_writes_and_unused_iteration_variables_have_their_own_locations() {
    check(
        "lib.rs",
        "pub fn run(items: Vec<i32>) -> i32 {\nlet x = 1;\nlet observed = x;\nfor mut x in items {\nx = 2;\n}\nobserved\n}",
        &[("unused-binding", 4, 9)],
    );
    check(
        "Lib.cs",
        "public class Api { public void Run(int[] items) {\nforeach (int x in items) { Work(); }\n} }",
        &[("unused-binding", 2, 14)],
    );
}

#[test]
fn literal_branches_do_not_create_a_loop_exit() {
    check(
        "lib.ts",
        "export function run() {\nwhile (true) {\nif (false) break;\n}\nafter();\n}",
        &[
            ("unreachable-statement", 3, 12),
            ("unreachable-statement", 5, 1),
        ],
    );
}

#[test]
fn constant_loops_keep_only_possible_paths_including_breaks() {
    for (file, head, never, always, tail) in [
        (
            "lib.rs",
            "pub fn run(b: bool) {",
            "while false",
            "loop",
            "}",
        ),
        (
            "lib.ts",
            "export function run(b: boolean) {",
            "while (false)",
            "while (true)",
            "}",
        ),
        (
            "lib.js",
            "export function run(b) {",
            "while (false)",
            "for (;;)",
            "}",
        ),
        ("lib.c", "void run(int b) {", "while (0)", "while (1)", "}"),
        (
            "lib.cpp",
            "void run(bool b) {",
            "while (false)",
            "for (;;)",
            "}",
        ),
        (
            "Lib.cs",
            "public class Api { public void Run(bool b) {",
            "while (false)",
            "while (true)",
            "}}",
        ),
        (
            "Lib.scala",
            "object Api { def run(b: Boolean): Unit = {",
            "while (false)",
            "while (true)",
            "}}",
        ),
    ] {
        let source =
            format!("{head}\n{never} {{\nwork();\n}}\n{always} {{ work(); }}\nafter();\n{tail}");
        check(
            file,
            &source,
            &[
                ("unreachable-statement", 3, 1),
                ("unreachable-statement", 6, 1),
            ],
        );
        if file != "Lib.scala" {
            let conditional = if file == "lib.rs" {
                "if b { break; }"
            } else {
                "if (b) break;"
            };
            check(
                file,
                &format!("{head}\n{always} {{ {conditional} }}\nafter();\n{tail}"),
                &[],
            );
        }
    }
}

#[test]
fn ambiguous_calls_only_propagate_reachability_from_live_callers() {
    let overloads =
        "public class Api {\nprivate void Step(int n) {}\nprivate void Step(string s) {}";
    check(
        "Api.cs",
        &format!("{overloads}\nprivate void Dead() {{ Step(1); }}\n}}"),
        &[
            ("unreachable-helper", 2, 14),
            ("unreachable-helper", 3, 14),
            ("unused-private-fn", 4, 14),
        ],
    );
    check(
        "Api.cs",
        &format!("{overloads}\nprivate void Dead() {{ Step(1); }}\npublic void Run() {{ Step(\"live\"); }}\n}}"),
        &[("unused-private-fn", 4, 14)],
    );
}

#[test]
fn each_private_member_has_its_own_receiver() {
    check("lib.ts", "export class A { private step() {} run() { this.step(); } }\nexport class B { private step() {} }", &[("unused-private-fn", 2, 26)]);
    check("lib.rs", "pub struct A; impl A { fn step(&self) {} pub fn run(&self){ self.step(); } }\npub struct B; impl B { fn step(&self) {} }", &[("unused-private-fn", 2, 27)]);
}

#[test]
fn escaped_identifiers_share_their_plain_spelling() {
    for (file, source, col) in [
        (
            "lib.rs",
            "fn r#work() {} pub fn run() { let value = 1; work(); drop(r#value); }\nfn spare() {}",
            4,
        ),
        (
            "Lib.cs",
            "public class Lib { private void @Work() {} public void Run() { int value = 1; Work(); Use(@value); }\nprivate void Spare() {} }",
            14,
        ),
        (
            "Lib.scala",
            "object Lib { private def `work`(): Unit = {}; def run(): Unit = { val value = 1; work(); use(`value`) }\nprivate def spare(): Unit = {} }",
            13,
        ),
    ] {
        check(file, source, &[("unused-private-fn", 2, col)]);
    }
}

#[test]
fn c_and_cpp_opaque_uses_do_not_prove_nonuse() {
    for file in ["lib.c", "lib.cpp"] {
        check(
                file,
                "#define HANDLER work\nstatic void work(void) {}\nvoid api(void) { HANDLER(); }\nint sample(void) { volatile int x = 0; x = 1; return x; }\nint next(void) { static int n = 0; int v = n; n = 1; return v; }\nvoid other(void) {\nint spare = 1;\n}",
                &[("unused-binding", 7, 5)],
            );
    }
}
