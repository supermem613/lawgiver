//! Syntax shared by the optional source relation producers. Positions are one-based.
use std::collections::{HashMap, HashSet};

use lawgiver_core::extractor::{FactSink, TestContextSites};
use lawgiver_core::facts::RawValue::{self, Bool, Int};

use lawgiver_core::facts::{REL_CALL_SITE, REL_TEST_CONTEXT, SOURCE_RELATIONS};

pub(crate) fn with_relations(mut emits: Vec<String>) -> Vec<String> {
    emits.push(REL_TEST_CONTEXT.into());
    emits.extend(SOURCE_RELATIONS.iter().map(|&r| r.to_owned()));
    emits
}

pub(crate) type Pos = (i64, i64);

#[cfg(any(feature = "rust", feature = "typescript"))]
pub(crate) fn call_arg_expr(raw: &str) -> (&'static str, String) {
    // Measured TS/JS path and template arguments were under 140 bytes. Keep the
    // same 256-byte source window across producers, including nested calls.
    let mut end = raw.len().min(256);
    while !raw.is_char_boundary(end) {
        end -= 1;
    }
    let text = raw[..end].split_whitespace().collect::<Vec<_>>().join(" ");
    (
        "expr",
        if text.is_empty() {
            "<expr>".into()
        } else {
            text
        },
    )
}

pub(crate) struct TestContexts<'a> {
    file: &'a str,
    sites: TestContextSites,
    seen: Option<HashSet<Pos>>,
}

impl<'a> TestContexts<'a> {
    pub fn new(file: &'a str, facts: &FactSink<'_>) -> Self {
        let sites = facts.test_context_sites();
        Self {
            file,
            sites,
            seen: (sites != TestContextSites::NONE).then(HashSet::new),
        }
    }

    pub fn wants(&self, sites: TestContextSites) -> bool {
        self.sites.intersects(sites)
    }

    pub fn push(
        &mut self,
        facts: &mut FactSink<'_>,
        sites: TestContextSites,
        at: Pos,
        in_test: bool,
    ) {
        // A chained call and its receiver can start at the same token.
        if self.wants(sites) && self.seen.as_mut().is_some_and(|seen| seen.insert(at)) {
            facts.push(REL_TEST_CONTEXT, || {
                vec![
                    RawValue::str(self.file),
                    Int(at.0),
                    Int(at.1),
                    Bool(in_test),
                ]
            });
        }
    }
}

pub(crate) struct CallSites {
    pub enabled: bool,
    pub owner: Option<Pos>,
}

impl CallSites {
    pub fn new(facts: &FactSink<'_>) -> Self {
        Self {
            enabled: facts.wants_any(&[REL_CALL_SITE]),
            owner: None,
        }
    }

    pub fn push(&self, facts: &mut FactSink<'_>, file: &str, (line, col): Pos, callee: &str) {
        if self.enabled {
            if let Some((owner_line, owner_col)) = self.owner {
                facts.push(REL_CALL_SITE, || {
                    vec![
                        RawValue::str(file),
                        Int(line),
                        Int(col),
                        RawValue::str(callee),
                        Int(owner_line),
                        Int(owner_col),
                    ]
                });
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct Unit {
    pub symbols: Vec<Symbol>,
    pub references: Vec<Reference>,
    pub bodies: Vec<Body>,
    pub incomplete: bool,
}

pub(crate) struct Symbol {
    pub at: Pos,
    pub name: String,
    pub receiver: String,
    pub kind: &'static str,
    pub access: &'static str,
    pub exported: bool,
}

pub(crate) struct Reference {
    pub owner: Option<Pos>,
    pub at: Pos,
    pub name: String,
    pub receiver: String,
}

#[derive(Default)]
pub(crate) struct Body {
    pub at: Pos,
    pub steps: Vec<Step>,
    pub incomplete: bool,
}

#[derive(Default)]
pub(crate) struct Step {
    pub at: Pos,
    pub binds: Vec<(String, Pos, bool)>,
    pub reads: Vec<String>,
    pub escapes: Vec<String>,
    pub writes: Vec<(String, Pos)>,
    pub control: Control,
}

#[derive(Default)]
pub(crate) enum Control {
    #[default]
    Next,
    Exit,
    Block(Vec<Step>),
    Branch(Option<bool>, Vec<Step>, Vec<Step>),
    Loop(Option<bool>, Vec<Step>),
    Break,
    Continue,
}

#[derive(Clone, Copy)]
pub(crate) struct Demand {
    pub symbols: bool,
    pub references: bool,
    pub locals: bool,
    pub flow: bool,
    coverage: bool,
}

impl Demand {
    pub fn bodies(self) -> bool {
        self.locals || self.flow || self.coverage
    }
}

/// Returns true when no other syntax visitor is needed for this file.
pub(crate) fn produce_only(
    file: &str,
    language: &str,
    facts: &mut FactSink<'_>,
    emits: &[String],
    collect: impl FnOnce(Demand) -> Unit,
) -> bool {
    if !facts.wants_any(SOURCE_RELATIONS) {
        return false;
    }
    let references = facts.wants("source_mention");
    let demand = Demand {
        symbols: facts.wants("source_symbol"),
        references,
        coverage: facts.wants("source_body"),
        locals: ["source_binding", "source_read", "source_write"]
            .iter()
            .any(|r| facts.wants(r)),
        flow: ["source_statement", "source_entry", "source_successor"]
            .iter()
            .any(|r| facts.wants(r)),
    };
    let unit = collect(demand);
    emit(file, language, facts, unit, demand);
    !emits.iter().any(|r| {
        !matches!(r.as_str(), "file" | "line_count")
            && !SOURCE_RELATIONS.contains(&r.as_str())
            && facts.wants(r)
    })
}

// The file is part of every key. The two coordinates fit in 32 bits each for parser inputs.
fn id((line, column): Pos) -> i64 {
    (line << 32) | column
}

fn emit(file: &str, language: &str, facts: &mut FactSink<'_>, unit: Unit, demand: Demand) {
    facts.push("source_unit", || {
        vec![
            RawValue::str(file),
            RawValue::str(language),
            Bool(!unit.incomplete),
        ]
    });
    for symbol in unit.symbols {
        facts.push("source_symbol", || {
            vec![
                RawValue::str(file),
                Int(id(symbol.at)),
                Int(symbol.at.0),
                Int(symbol.at.1),
                RawValue::str(symbol.name),
                RawValue::str(symbol.kind),
                RawValue::str(symbol.access),
                Bool(symbol.exported),
                RawValue::str(symbol.receiver),
            ]
        });
    }
    for reference in unit.references {
        facts.push("source_mention", || {
            vec![
                RawValue::str(file),
                Int(reference.owner.map_or(0, id)),
                Int(id(reference.at)),
                RawValue::str(reference.name),
                RawValue::str(reference.receiver),
            ]
        });
    }
    for body in unit.bodies {
        let key = id(body.at);
        facts.push("source_body", || {
            vec![RawValue::str(file), Int(key), Bool(!body.incomplete)]
        });
        if !demand.locals && !demand.flow {
            continue;
        }
        if let Some(first) = body.steps.first() {
            facts.push("source_entry", || {
                vec![RawValue::str(file), Int(key), Int(id(first.at))]
            });
        }
        let mut producer = BodyFacts {
            file,
            body: key,
            facts,
            demand,
            block_scoped: language == "ts",
            bindings: HashMap::new(),
        };
        producer.block(&body.steps, None, None);
    }
}

struct BodyFacts<'a, 'n> {
    file: &'a str,
    body: i64,
    facts: &'a mut FactSink<'n>,
    demand: Demand,
    block_scoped: bool,
    bindings: HashMap<&'a str, i64>,
}

#[derive(Clone, Copy)]
struct LoopTargets {
    head: i64,
    after: Option<i64>,
}

impl<'a> BodyFacts<'a, '_> {
    fn edge(&mut self, from: i64, to: Option<i64>) {
        if let Some(to) = to.filter(|_| self.demand.flow) {
            self.facts.push("source_successor", || {
                vec![RawValue::str(self.file), Int(self.body), Int(from), Int(to)]
            });
        }
    }

    fn block(&mut self, steps: &'a [Step], after: Option<i64>, outer: Option<LoopTargets>) {
        let mut shadowed = Vec::new();
        let file = self.file;
        let body = self.body;
        // JS lexical bindings cover the whole block, even in a closure defined earlier.
        if self.block_scoped && self.demand.locals {
            for (name, at, _) in steps
                .iter()
                .filter(|s| !matches!(s.control, Control::Loop(..)))
                .flat_map(|s| &s.binds)
            {
                shadowed.push((name.as_str(), self.bindings.insert(name, id(*at))));
            }
        }
        for (index, step) in steps.iter().enumerate() {
            let point = id(step.at);
            let scope_start = shadowed.len();
            let loop_scope = matches!(step.control, Control::Loop(..));
            if self.demand.locals {
                for (names, escaped) in [(&step.reads, false), (&step.escapes, true)] {
                    for name in names {
                        if let Some(&binding) = self.bindings.get(name.as_str()) {
                            self.facts.push("source_read", || {
                                vec![
                                    RawValue::str(file),
                                    Int(body),
                                    Int(point),
                                    Int(binding),
                                    Bool(escaped),
                                ]
                            });
                        }
                    }
                }
                for (name, at) in &step.writes {
                    if let Some(&binding) = self.bindings.get(name.as_str()) {
                        self.write(point, binding, *at, false);
                    }
                }
                // A declaration's initializer can read the outer binding of the same name.
                for (name, at, initialized) in &step.binds {
                    let binding = id(*at);
                    if !self.block_scoped || loop_scope {
                        shadowed.push((name.as_str(), self.bindings.insert(name, binding)));
                    }
                    self.facts.push("source_binding", || {
                        vec![
                            RawValue::str(file),
                            Int(body),
                            Int(point),
                            Int(binding),
                            Int(at.0),
                            Int(at.1),
                            RawValue::str(name),
                        ]
                    });
                    if *initialized {
                        self.write(point, binding, *at, true);
                    }
                }
            }
            if self.demand.flow {
                self.facts.push("source_statement", || {
                    vec![
                        RawValue::str(file),
                        Int(body),
                        Int(point),
                        Int(step.at.0),
                        Int(step.at.1),
                    ]
                });
            }
            let next = steps.get(index + 1).map(|step| id(step.at)).or(after);
            match &step.control {
                Control::Branch(condition, yes, no) => {
                    for (value, branch) in [(true, yes), (false, no)] {
                        let possible = condition.is_none_or(|v| v == value);
                        self.enter(possible.then_some(point), branch, next, outer);
                    }
                }
                Control::Block(block) => self.enter(Some(point), block, next, outer),
                Control::Loop(condition, block) => {
                    let targets = LoopTargets {
                        head: point,
                        after: next,
                    };
                    self.enter(
                        (*condition != Some(false)).then_some(point),
                        block,
                        Some(point),
                        Some(targets),
                    );
                    if *condition != Some(true) {
                        self.edge(point, next);
                    }
                    self.restore(shadowed.drain(scope_start..));
                }
                Control::Break => self.edge(point, outer.and_then(|t| t.after)),
                Control::Continue => self.edge(point, outer.map(|t| t.head)),
                Control::Next => self.edge(point, next),
                Control::Exit => {}
            }
        }
        self.restore(shadowed.into_iter());
    }

    fn restore(&mut self, shadowed: impl DoubleEndedIterator<Item = (&'a str, Option<i64>)>) {
        for (name, previous) in shadowed.rev() {
            if let Some(previous) = previous {
                self.bindings.insert(name, previous);
            } else {
                self.bindings.remove(name);
            }
        }
    }

    fn enter(
        &mut self,
        from: Option<i64>,
        steps: &'a [Step],
        after: Option<i64>,
        outer: Option<LoopTargets>,
    ) {
        // Keep the statements of a statically excluded arm, but not its incoming edge.
        if let Some(from) = from {
            self.edge(from, steps.first().map(|s| id(s.at)).or(after));
        }
        self.block(steps, after, outer);
    }

    fn write(&mut self, point: i64, binding: i64, at: Pos, initial: bool) {
        self.facts.push("source_write", || {
            vec![
                RawValue::str(self.file),
                Int(self.body),
                Int(point),
                Int(binding),
                Int(at.0),
                Int(at.1),
                Bool(initial),
            ]
        });
    }
}
