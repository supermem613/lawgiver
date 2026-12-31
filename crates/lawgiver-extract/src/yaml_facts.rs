use std::collections::HashMap;

use lawgiver_core::extractor::{ExtractInput, Extractor, FactSink};
use lawgiver_core::facts::{
    RawValue, RelationDomain, REL_ANCHOR_DECL, REL_DATA_ARRAY_ITEM, REL_DATA_DOC, REL_DATA_FIELD,
    REL_DATA_PARSE_ERROR, REL_DATA_SCALAR, REL_DATA_VALUE, REL_FILE, REL_LINE_COUNT,
    REL_YAML_COMMAND, REL_YAML_COMMAND_ARG,
};
use lawgiver_core::CoreError;
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser, Tag};
use yaml_rust2::scanner::{Marker, Scanner, TScalarStyle, TokenType};

use crate::data_common::{emit_data_documents, emit_data_parse_error, DataKind, SpannedNode};
use crate::yaml_facts::run::emit_yaml_commands;

mod run;

/// Maximum alias expansion nesting depth to guard against recursive YAML alias bombs.
const MAX_ALIAS_DEPTH: usize = 32;

/// Maximum total nodes copied across YAML anchor storage, aliases, and merge keys in one file.
/// Measured: real-world CI workflows, K8s manifests, and registries contain 10-2,000 nodes;
/// 65,536 nodes gives >30x headroom while stopping billion-laughs payloads in milliseconds.
const MAX_EXPANDED_NODES: usize = 65_536;

/// Maximum total bytes copied across YAML anchor storage, aliases, and merge keys in one file.
/// Prevents large-scalar amplification payloads (few nodes, huge strings) from exhausting memory.
const MAX_EXPANDED_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
struct ExpansionBudget {
    nodes: usize,
    bytes: usize,
}

impl ExpansionBudget {
    fn new() -> Self {
        Self {
            nodes: MAX_EXPANDED_NODES,
            bytes: MAX_EXPANDED_BYTES,
        }
    }

    fn charge(&mut self, extra_bytes: usize) -> Result<(), String> {
        if self.nodes == 0 {
            return Err(format!(
                "YAML alias expansion exceeded maximum node budget ({MAX_EXPANDED_NODES})"
            ));
        }
        let cost = extra_bytes.saturating_add(64);
        if cost > self.bytes {
            return Err(format!(
                "YAML alias expansion exceeded maximum byte budget ({MAX_EXPANDED_BYTES} bytes)"
            ));
        }
        self.nodes -= 1;
        self.bytes -= cost;
        Ok(())
    }
}

pub struct YamlExtractor {
    extensions: Vec<String>,
    emits: Vec<String>,
}

impl YamlExtractor {
    pub fn new() -> Self {
        Self {
            extensions: vec![".yml".into(), ".yaml".into()],
            emits: vec![
                REL_FILE.into(),
                REL_LINE_COUNT.into(),
                REL_DATA_VALUE.into(),
                REL_DATA_DOC.into(),
                REL_DATA_FIELD.into(),
                REL_DATA_ARRAY_ITEM.into(),
                REL_DATA_SCALAR.into(),
                REL_DATA_PARSE_ERROR.into(),
                REL_ANCHOR_DECL.into(),
                REL_YAML_COMMAND.into(),
                REL_YAML_COMMAND_ARG.into(),
            ],
        }
    }
}

impl Default for YamlExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl Extractor for YamlExtractor {
    fn id(&self) -> &str {
        "yaml-manifest"
    }

    fn version(&self) -> &str {
        "4"
    }

    fn domain(&self) -> RelationDomain {
        RelationDomain::Data
    }

    fn language(&self) -> &str {
        "yaml"
    }

    fn extensions(&self) -> &[String] {
        &self.extensions
    }

    fn emits(&self) -> &[String] {
        &self.emits
    }

    fn extract(&self, input: &ExtractInput<'_>, facts: &mut FactSink<'_>) -> Result<(), CoreError> {
        facts.push(REL_FILE, || {
            vec![RawValue::str(input.rel_path), RawValue::str("yaml")]
        });
        facts.push(REL_LINE_COUNT, || {
            let line_count = input.source.lines().count() as i64;
            vec![RawValue::str(input.rel_path), RawValue::int(line_count)]
        });

        if !facts.wants_beyond(&self.emits, &[REL_FILE, REL_LINE_COUNT]) {
            return Ok(());
        }

        let mut runs = facts
            .wants_any(&[REL_YAML_COMMAND, REL_YAML_COMMAND_ARG])
            .then(Vec::new);
        match parse_yaml_documents(input.source, &mut runs) {
            Ok(docs) => {
                if let Some(origins) = runs {
                    emit_yaml_commands(input.source, input.rel_path, &docs, origins, facts);
                } else {
                    emit_data_documents(input.rel_path, &docs, facts);
                }
            }
            Err((line, msg)) => {
                emit_data_parse_error(input.rel_path, line, &msg, facts);
            }
        }

        Ok(())
    }
}

fn collect_anchor_names(source: &str) -> HashMap<usize, String> {
    let mut map = HashMap::new();
    let mut name_to_id: HashMap<String, usize> = HashMap::new();
    let mut next_id = 1usize;
    let scanner = Scanner::new(source.chars());
    for token in scanner {
        if let TokenType::Anchor(name) = token.1 {
            let id = match name_to_id.get(&name) {
                Some(&existing) => existing,
                None => {
                    let assigned = next_id;
                    next_id += 1;
                    name_to_id.insert(name.clone(), assigned);
                    assigned
                }
            };
            map.insert(id, name);
        }
    }
    map
}

type TaggedEntry = (String, &'static str, i64, YamlNode);

struct YamlNode {
    line: i64,
    origin: run::Origin,
    anchor: Option<String>,
    kind: YamlKind,
}

enum YamlKind {
    Object(Vec<TaggedEntry>),
    Array(Vec<YamlNode>),
    Str(String),
    Int(String),
    Float(String),
    Bool(bool),
    Null,
}

impl YamlNode {
    fn into_spanned(self, runs: &mut Option<Vec<run::Origin>>) -> SpannedNode {
        let kind = match self.kind {
            YamlKind::Object(entries) => DataKind::Object(
                entries
                    .into_iter()
                    .map(|(k, _, l, v)| {
                        // Preserve resolved field order after alias expansion and key overrides.
                        if let Some(origins) = runs {
                            if k == "run" && matches!(v.kind, YamlKind::Str(_)) {
                                origins.push(v.origin);
                            }
                        }
                        (k, l, v.into_spanned(runs))
                    })
                    .collect(),
            ),
            YamlKind::Array(items) => {
                DataKind::Array(items.into_iter().map(|v| v.into_spanned(runs)).collect())
            }
            YamlKind::Str(s) => DataKind::Str(s),
            YamlKind::Int(n) => DataKind::Int(n),
            YamlKind::Float(f) => DataKind::Float(f),
            YamlKind::Bool(b) => DataKind::Bool(b),
            YamlKind::Null => DataKind::Null,
        };
        SpannedNode {
            line: self.line,
            anchor: self.anchor,
            kind,
        }
    }
}

enum BuildFrame {
    Document,
    Sequence {
        line: i64,
        anchor_id: usize,
        items: Vec<YamlNode>,
    },
    Mapping {
        line: i64,
        anchor_id: usize,
        merged_entries: Vec<TaggedEntry>,
        explicit_entries: Vec<TaggedEntry>,
        pending_key: Option<(String, &'static str, i64, bool)>,
    },
}

struct YamlTreeBuilder {
    anchor_names: HashMap<usize, String>,
    anchors: HashMap<usize, YamlNode>,
    frames: Vec<BuildFrame>,
    docs: Vec<YamlNode>,
    budget: ExpansionBudget,
    error: Option<(i64, String)>,
}

impl YamlTreeBuilder {
    fn new(anchor_names: HashMap<usize, String>) -> Self {
        Self {
            anchor_names,
            anchors: HashMap::new(),
            frames: Vec::new(),
            docs: Vec::new(),
            budget: ExpansionBudget::new(),
            error: None,
        }
    }

    fn anchor_name(&self, anchor_id: usize) -> Option<String> {
        if anchor_id == 0 {
            None
        } else {
            self.anchor_names.get(&anchor_id).cloned()
        }
    }

    fn push_value(&mut self, anchor_id: usize, mut node: YamlNode, is_merge_key: bool) {
        if anchor_id > 0 {
            node.anchor = self.anchor_name(anchor_id);
            match clone_node_with_budget(&node, (node.line, 0), 0, &mut self.budget) {
                Ok(mut stored) => {
                    stored.anchor = None;
                    self.anchors.insert(anchor_id, stored);
                }
                Err(msg) => {
                    self.error = Some((node.line, msg));
                    return;
                }
            }
        }

        let Some(top) = self.frames.last_mut() else {
            self.docs.push(node);
            return;
        };

        match top {
            BuildFrame::Document => {
                self.docs.push(node);
            }
            BuildFrame::Sequence { items, .. } => {
                items.push(node);
            }
            BuildFrame::Mapping {
                merged_entries,
                explicit_entries,
                pending_key,
                ..
            } => {
                if let Some((key, key_kind, key_line, pending_is_merge)) = pending_key.take() {
                    if pending_is_merge {
                        if let Err(msg) =
                            apply_merge_value(merged_entries, &node, key_line, &mut self.budget)
                        {
                            self.error = Some((key_line, msg));
                        }
                    } else {
                        explicit_entries.push((key, key_kind, key_line, node));
                    }
                } else {
                    match node_to_scalar_key(&node) {
                        Ok((key_str, key_kind)) => {
                            *pending_key = Some((key_str, key_kind, node.line, is_merge_key));
                        }
                        Err(msg) => {
                            self.error = Some((node.line, msg));
                        }
                    }
                }
            }
        }
    }
}

impl MarkedEventReceiver for YamlTreeBuilder {
    fn on_event(&mut self, ev: Event, mark: Marker) {
        if self.error.is_some() {
            return;
        }
        let line = (mark.line() as i64).max(1);
        match ev {
            Event::StreamStart | Event::StreamEnd | Event::Nothing => {}
            Event::DocumentStart => {
                self.frames.push(BuildFrame::Document);
            }
            Event::DocumentEnd => {
                if matches!(self.frames.last(), Some(BuildFrame::Document)) {
                    self.frames.pop();
                }
            }
            Event::SequenceStart(anchor_id, _) => {
                self.frames.push(BuildFrame::Sequence {
                    line,
                    anchor_id,
                    items: Vec::new(),
                });
            }
            Event::SequenceEnd => {
                if let Some(BuildFrame::Sequence {
                    line,
                    anchor_id,
                    items,
                }) = self.frames.pop()
                {
                    let node = YamlNode {
                        line,
                        origin: run::Origin::Inline(0),
                        anchor: None,
                        kind: YamlKind::Array(items),
                    };
                    self.push_value(anchor_id, node, false);
                }
            }
            Event::MappingStart(anchor_id, _) => {
                self.frames.push(BuildFrame::Mapping {
                    line,
                    anchor_id,
                    merged_entries: Vec::new(),
                    explicit_entries: Vec::new(),
                    pending_key: None,
                });
            }
            Event::MappingEnd => {
                if let Some(BuildFrame::Mapping {
                    line,
                    anchor_id,
                    mut merged_entries,
                    explicit_entries,
                    ..
                }) = self.frames.pop()
                {
                    // Explicit mapping keys always win over `<<` merged keys regardless of order.
                    merged_entries.extend(explicit_entries);
                    match deduplicate_merged_entries(merged_entries) {
                        Ok(resolved) => {
                            let node = YamlNode {
                                line,
                                origin: run::Origin::Inline(0),
                                anchor: None,
                                kind: YamlKind::Object(resolved),
                            };
                            self.push_value(anchor_id, node, false);
                        }
                        Err((err_line, msg)) => {
                            self.error = Some((err_line, msg));
                        }
                    }
                }
            }
            Event::Scalar(val, style, anchor_id, tag) => {
                let is_merge_key = val == "<<"
                    && style == TScalarStyle::Plain
                    && match tag.as_ref() {
                        None => true,
                        Some(t) => {
                            (t.handle == "tag:yaml.org,2002:" || t.handle == "!!")
                                && t.suffix == "merge"
                        }
                    };
                let kind = classify_yaml_scalar(&val, style, tag.as_ref());
                let node = YamlNode {
                    line,
                    origin: match style {
                        TScalarStyle::Literal | TScalarStyle::Folded => run::Origin::Block,
                        TScalarStyle::SingleQuoted | TScalarStyle::DoubleQuoted => {
                            run::Origin::Inline(mark.col() + 1)
                        }
                        _ => run::Origin::Inline(mark.col()),
                    },
                    anchor: None,
                    kind,
                };
                self.push_value(anchor_id, node, is_merge_key);
            }
            Event::Alias(anchor_id) => {
                let Some(target) = self.anchors.get(&anchor_id) else {
                    self.error = Some((
                        line,
                        format!("unknown YAML alias referencing anchor id {anchor_id}"),
                    ));
                    return;
                };
                let expanded =
                    clone_node_with_budget(target, (line, mark.col()), 0, &mut self.budget);
                match expanded {
                    Ok(node) => self.push_value(0, node, false),
                    Err(msg) => self.error = Some((line, msg)),
                }
            }
        }
    }
}

fn clone_node_with_budget(
    node: &YamlNode,
    alias: (i64, usize),
    depth: usize,
    budget: &mut ExpansionBudget,
) -> Result<YamlNode, String> {
    if depth >= MAX_ALIAS_DEPTH {
        return Err(format!(
            "YAML alias expansion exceeded maximum nesting depth ({MAX_ALIAS_DEPTH})"
        ));
    }
    let payload_bytes = match &node.kind {
        YamlKind::Str(s) | YamlKind::Int(s) | YamlKind::Float(s) => s.len(),
        YamlKind::Object(entries) => entries.iter().map(|(k, _, _, _)| k.len()).sum(),
        YamlKind::Array(_) | YamlKind::Bool(_) | YamlKind::Null => 0,
    };
    budget.charge(payload_bytes)?;

    let kind = match &node.kind {
        YamlKind::Object(entries) => {
            let mut cloned = Vec::with_capacity(entries.len());
            for (k, key_kind, _, child) in entries {
                let c = clone_node_with_budget(child, alias, depth + 1, budget)?;
                cloned.push((k.clone(), *key_kind, alias.0, c));
            }
            YamlKind::Object(cloned)
        }
        YamlKind::Array(items) => {
            let mut cloned = Vec::with_capacity(items.len());
            for item in items {
                cloned.push(clone_node_with_budget(item, alias, depth + 1, budget)?);
            }
            YamlKind::Array(cloned)
        }
        YamlKind::Str(s) => YamlKind::Str(s.clone()),
        YamlKind::Int(n) => YamlKind::Int(n.clone()),
        YamlKind::Float(f) => YamlKind::Float(f.clone()),
        YamlKind::Bool(b) => YamlKind::Bool(*b),
        YamlKind::Null => YamlKind::Null,
    };
    Ok(YamlNode {
        line: alias.0,
        origin: run::Origin::Alias(alias.1),
        anchor: None,
        kind,
    })
}

fn apply_merge_value(
    entries: &mut Vec<TaggedEntry>,
    merge_node: &YamlNode,
    merge_line: i64,
    budget: &mut ExpansionBudget,
) -> Result<(), String> {
    match &merge_node.kind {
        YamlKind::Object(src_entries) => {
            for (k, key_kind, _, v) in src_entries {
                budget.charge(k.len())?;
                let cloned =
                    clone_node_with_budget(v, (merge_line, merge_node.origin.column()), 0, budget)?;
                entries.push((k.clone(), *key_kind, merge_line, cloned));
            }
        }
        YamlKind::Array(items) => {
            // In YAML merge sequences (`<<: [*a, *b]`), earlier items take precedence over later items.
            for item in items.iter().rev() {
                if let YamlKind::Object(src_entries) = &item.kind {
                    for (k, key_kind, _, v) in src_entries {
                        budget.charge(k.len())?;
                        let cloned = clone_node_with_budget(
                            v,
                            (merge_line, item.origin.column()),
                            0,
                            budget,
                        )?;
                        entries.push((k.clone(), *key_kind, merge_line, cloned));
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Keeps the last entry for duplicate keys of the same YAML scalar type while preserving
/// first-seen key order so explicit mapping keys override merged `<<` keys cleanly. Emits a
/// parse error if two keys (explicit or merged) collide across distinct YAML scalar types
/// (for example integer `1` and string `"1"`), rather than silently discarding an entry.
fn deduplicate_merged_entries(
    entries: Vec<TaggedEntry>,
) -> Result<Vec<TaggedEntry>, (i64, String)> {
    let mut order: Vec<String> = Vec::with_capacity(entries.len());
    let mut by_key: HashMap<String, (&'static str, i64, YamlNode)> = HashMap::new();
    for (k, kind, line, val) in entries {
        if let Some((prev_kind, _, _)) = by_key.get(&k) {
            if *prev_kind != kind {
                return Err((
                    line,
                    format!(
                        "YAML mapping contains colliding key `{k}` with distinct types ({prev_kind} vs {kind})"
                    ),
                ));
            }
        } else {
            order.push(k.clone());
        }
        by_key.insert(k, (kind, line, val));
    }
    Ok(order
        .into_iter()
        .filter_map(|k| by_key.remove(&k).map(|(kind, l, v)| (k, kind, l, v)))
        .collect())
}

fn node_to_scalar_key(node: &YamlNode) -> Result<(String, &'static str), String> {
    match &node.kind {
        YamlKind::Str(s) => Ok((s.clone(), "string")),
        YamlKind::Int(s) => Ok((s.clone(), "int")),
        YamlKind::Float(s) => Ok((s.clone(), "float")),
        YamlKind::Bool(b) => Ok((if *b { "true" } else { "false" }.into(), "bool")),
        YamlKind::Null => Ok(("null".into(), "null")),
        YamlKind::Object(_) => Err("YAML mapping contains unsupported compound mapping key".into()),
        YamlKind::Array(_) => Err("YAML mapping contains unsupported compound sequence key".into()),
    }
}

fn classify_yaml_scalar(val: &str, style: TScalarStyle, tag: Option<&Tag>) -> YamlKind {
    if let Some(t) = tag {
        if t.handle == "tag:yaml.org,2002:" || t.handle == "!!" {
            match t.suffix.as_str() {
                "str" => return YamlKind::Str(val.to_owned()),
                "bool" => {
                    if let Some(b) = parse_yaml_bool(val) {
                        return YamlKind::Bool(b);
                    }
                }
                "int" => return YamlKind::Int(val.to_owned()),
                "float" => return YamlKind::Float(val.to_owned()),
                "null" => return YamlKind::Null,
                _ => {}
            }
        }
    }

    if style != TScalarStyle::Plain {
        return YamlKind::Str(val.to_owned());
    }

    if val.is_empty() || val == "~" || val == "null" || val == "Null" || val == "NULL" {
        return YamlKind::Null;
    }
    if let Some(b) = parse_yaml_bool(val) {
        return YamlKind::Bool(b);
    }
    if parse_yaml_int(val).is_some() {
        return YamlKind::Int(val.to_owned());
    }
    if parse_yaml_float(val) {
        return YamlKind::Float(val.to_owned());
    }
    YamlKind::Str(val.to_owned())
}

fn parse_yaml_bool(val: &str) -> Option<bool> {
    match val {
        "true" | "True" | "TRUE" => Some(true),
        "false" | "False" | "FALSE" => Some(false),
        _ => None,
    }
}

fn parse_yaml_int(val: &str) -> Option<i64> {
    if let Some(hex) = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")) {
        return i64::from_str_radix(hex, 16).ok();
    }
    if let Some(oct) = val.strip_prefix("0o").or_else(|| val.strip_prefix("0O")) {
        return i64::from_str_radix(oct, 8).ok();
    }
    val.parse::<i64>().ok()
}

fn parse_yaml_float(val: &str) -> bool {
    if matches!(
        val,
        ".inf" | ".Inf" | ".INF" | "+.inf" | "-.inf" | ".nan" | ".NaN" | ".NAN"
    ) {
        return true;
    }
    (val.contains('.') || val.contains('e') || val.contains('E')) && val.parse::<f64>().is_ok()
}

fn parse_yaml_documents(
    source: &str,
    runs: &mut Option<Vec<run::Origin>>,
) -> Result<Vec<SpannedNode>, (i64, String)> {
    let anchor_names = collect_anchor_names(source);
    let mut parser = Parser::new_from_str(source);
    let mut builder = YamlTreeBuilder::new(anchor_names);
    if let Err(err) = parser.load(&mut builder, true) {
        let line = (err.marker().line() as i64).max(1);
        return Err((line, err.to_string()));
    }
    if let Some(err) = builder.error {
        return Err(err);
    }
    Ok(builder
        .docs
        .into_iter()
        .map(|node| node.into_spanned(runs))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::ExtractAll;
    use lawgiver_core::facts::RawFact;
    use std::path::Path;

    fn extract(path: &str, src: &str) -> Vec<RawFact> {
        YamlExtractor::new()
            .extract_all(&ExtractInput {
                rel_path: path,
                abs_path: Path::new(path),
                source: src,
                content_hash: "h",
            })
            .expect("extract yaml")
    }

    #[test]
    fn extracts_workflow_yaml_with_line_numbers_and_indexed_paths() {
        let src = "\
name: CI
on: [push, pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Test
        continue-on-error: true
        run: |
          cargo test --workspace
";
        let facts = extract(".github/workflows/ci.yml", src);

        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_VALUE
                && f.args
                    == vec![
                        RawValue::str(".github/workflows/ci.yml"),
                        RawValue::str("jobs.build.steps[].continue-on-error"),
                        RawValue::str("true"),
                    ]
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_SCALAR
                && f.args
                    == vec![
                        RawValue::str(".github/workflows/ci.yml"),
                        RawValue::int(9),
                        RawValue::str("jobs.build.steps[1].continue-on-error"),
                        RawValue::str("true"),
                        RawValue::str("bool"),
                    ]
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_FIELD
                && f.args
                    == vec![
                        RawValue::str(".github/workflows/ci.yml"),
                        RawValue::int(4),
                        RawValue::str("jobs"),
                        RawValue::str("build"),
                        RawValue::str("jobs.build"),
                        RawValue::str("object"),
                    ]
        }));
    }

    #[test]
    fn yaml_command_emits_actual_run_commands_not_quoted_mentions() {
        let src = "\
steps:
  - description: \"echo hello\"
  - run: echo \"hello world\" && cargo test --workspace
";
        let facts = extract("workflow.yml", src);

        assert!(facts.iter().any(|f| {
            f.relation == REL_YAML_COMMAND
                && f.args
                    == vec![
                        RawValue::str("workflow.yml"),
                        RawValue::str("steps[1].run"),
                        RawValue::int(3),
                        RawValue::int(10),
                        RawValue::int(0),
                        RawValue::str("echo"),
                        RawValue::str("static"),
                    ]
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_YAML_COMMAND_ARG
                && f.args
                    == vec![
                        RawValue::str("workflow.yml"),
                        RawValue::str("steps[1].run"),
                        RawValue::int(0),
                        RawValue::int(0),
                        RawValue::str("hello world"),
                    ]
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_YAML_COMMAND
                && f.args
                    == vec![
                        RawValue::str("workflow.yml"),
                        RawValue::str("steps[1].run"),
                        RawValue::int(3),
                        RawValue::int(32),
                        RawValue::int(1),
                        RawValue::str("cargo"),
                        RawValue::str("static"),
                    ]
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_YAML_COMMAND_ARG
                && f.args
                    == vec![
                        RawValue::str("workflow.yml"),
                        RawValue::str("steps[1].run"),
                        RawValue::int(1),
                        RawValue::int(0),
                        RawValue::str("test"),
                    ]
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_YAML_COMMAND_ARG
                && f.args
                    == vec![
                        RawValue::str("workflow.yml"),
                        RawValue::str("steps[1].run"),
                        RawValue::int(1),
                        RawValue::int(1),
                        RawValue::str("--workspace"),
                    ]
        }));

        let mut sink = FactSink::new(&|rel| rel == REL_YAML_COMMAND || rel == REL_YAML_COMMAND_ARG);
        YamlExtractor::new()
            .extract(
                &ExtractInput {
                    rel_path: "workflow.yml",
                    abs_path: Path::new("workflow.yml"),
                    source: src,
                    content_hash: "h",
                },
                &mut sink,
            )
            .expect("extract yaml");
        let demanded = sink.into_facts();
        assert!(demanded
            .iter()
            .all(|f| { f.relation == REL_YAML_COMMAND || f.relation == REL_YAML_COMMAND_ARG }));
        assert!(demanded.iter().any(|f| f.relation == REL_YAML_COMMAND));
    }

    #[test]
    fn yaml_command_handles_block_locations_comments_and_dynamic_unknown() {
        let src = "\
steps:
  - run: |
      echo \"hello world\"
      # echo comment
      cargo test --workspace
  - run: echo $HOME
  - run: \"# echo quoted text\"
";
        let facts = extract("workflow.yml", src);

        assert!(facts.iter().any(|f| {
            f.relation == REL_YAML_COMMAND
                && f.args
                    == vec![
                        RawValue::str("workflow.yml"),
                        RawValue::str("steps[0].run"),
                        RawValue::int(3),
                        RawValue::int(7),
                        RawValue::int(0),
                        RawValue::str("echo"),
                        RawValue::str("static"),
                    ]
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_YAML_COMMAND
                && f.args
                    == vec![
                        RawValue::str("workflow.yml"),
                        RawValue::str("steps[0].run"),
                        RawValue::int(5),
                        RawValue::int(7),
                        RawValue::int(1),
                        RawValue::str("cargo"),
                        RawValue::str("static"),
                    ]
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_YAML_COMMAND
                && f.args
                    == vec![
                        RawValue::str("workflow.yml"),
                        RawValue::str("steps[1].run"),
                        RawValue::int(6),
                        RawValue::int(10),
                        RawValue::int(0),
                        RawValue::str("echo"),
                        RawValue::str("unknown"),
                    ]
        }));
        assert!(!facts.iter().any(|f| {
            f.relation == REL_YAML_COMMAND && f.args.get(1) == Some(&RawValue::str("steps[2].run"))
        }));
        assert!(!facts.iter().any(|f| {
            f.relation == REL_YAML_COMMAND_ARG && f.args.get(4) == Some(&RawValue::str("comment"))
        }));
    }

    #[test]
    fn yaml_command_folded_line_and_column() {
        let facts = extract("ci.yml", "run: &cmd >-\n  echo ready;\n  cargo test\n");
        assert!(
            facts.iter().any(|f| f.relation == REL_YAML_COMMAND
                && f.args[2..]
                    == [
                        RawValue::int(3),
                        RawValue::int(3),
                        RawValue::int(1),
                        RawValue::str("cargo"),
                        RawValue::str("static")
                    ]),
            "{facts:?}"
        );
    }

    #[test]
    fn yaml_command_parameter_expansion_is_not_a_command_list() {
        let facts = extract("ci.yml", "run: echo ${VALUE:-x; cargo test; y}\n");
        let commands: Vec<_> = facts
            .iter()
            .filter(|f| f.relation == REL_YAML_COMMAND)
            .map(|f| &f.args[5..])
            .collect();
        assert_eq!(
            commands,
            vec![&[RawValue::str("echo"), RawValue::str("unknown")][..]]
        );
    }

    #[test]
    fn yaml_command_inherited_segments_use_the_alias_marker() {
        let facts = extract("ci.yml", "cmd: &x echo ready; cargo test\nrun:\n  *x\n");
        let positions: Vec<_> = facts
            .iter()
            .filter(|f| f.relation == REL_YAML_COMMAND)
            .map(|f| &f.args[2..4])
            .collect();
        assert_eq!(
            positions,
            vec![&[RawValue::int(3), RawValue::int(3)][..]; 2]
        );
    }

    #[test]
    fn yaml_command_resolves_alias_at_reference() {
        let src = "\
cmd: &cmd echo hello
steps:
  - run: *cmd
";
        let facts = extract("workflow.yml", src);

        assert!(facts.iter().any(|f| {
            f.relation == REL_YAML_COMMAND
                && f.args
                    == vec![
                        RawValue::str("workflow.yml"),
                        RawValue::str("steps[0].run"),
                        RawValue::int(3),
                        RawValue::int(10),
                        RawValue::int(0),
                        RawValue::str("echo"),
                        RawValue::str("static"),
                    ]
        }));
    }

    #[test]
    fn extracts_multi_doc_yaml_anchors_and_merge_keys() {
        let src = "\
defaults: &base
  timeout: 30
  retries: 2
service:
  <<: *base
  retries: 5
---
apiVersion: v1
kind: Service
metadata:
  name: api
";
        let facts = extract("deploy.yaml", src);

        assert!(facts.iter().any(|f| {
            f.relation == REL_ANCHOR_DECL && f.args.get(3) == Some(&RawValue::str("base"))
        }));
        // Merged key inherited from *base
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_SCALAR
                && f.args.get(2) == Some(&RawValue::str("service.timeout"))
                && f.args.get(3) == Some(&RawValue::str("30"))
                && f.args.get(4) == Some(&RawValue::str("int"))
        }));
        // Explicit override wins over merged key
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_SCALAR
                && f.args.get(2) == Some(&RawValue::str("service.retries"))
                && f.args.get(3) == Some(&RawValue::str("5"))
        }));
        // Second YAML document indexed as doc[1]
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_DOC
                && f.args.get(2) == Some(&RawValue::int(1))
                && f.args.get(3) == Some(&RawValue::str("doc[1]"))
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_SCALAR
                && f.args.get(2) == Some(&RawValue::str("doc[1].kind"))
                && f.args.get(3) == Some(&RawValue::str("Service"))
        }));
    }

    #[test]
    fn reports_yaml_parse_errors_with_line_number() {
        let facts = extract("broken.yml", "a: [1, 2\nb: 3\n");
        assert!(facts.iter().any(|f| f.relation == REL_DATA_PARSE_ERROR));
    }

    #[test]
    fn yaml_merge_respects_explicit_precedence_and_preserves_quoted_literal_merge_key() {
        let src = "\
defaults: &base
  retries: 2
  timeout: 30
service:
  retries: 9
  <<: *base
literal:
  \"<<\": not-a-merge
";
        let facts = extract("merge.yaml", src);

        // Explicit key declared BEFORE `<<: *base` must still win over merged value.
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_SCALAR
                && f.args.get(2) == Some(&RawValue::str("service.retries"))
                && f.args.get(3) == Some(&RawValue::str("9"))
        }));
        assert!(!facts.iter().any(|f| {
            f.relation == REL_DATA_SCALAR
                && f.args.get(2) == Some(&RawValue::str("service.retries"))
                && f.args.get(3) == Some(&RawValue::str("2"))
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_SCALAR
                && f.args.get(2) == Some(&RawValue::str("service.timeout"))
                && f.args.get(3) == Some(&RawValue::str("30"))
        }));
        // Quoted `"<<"` is kept as an ordinary field, not interpreted as YAML merge key.
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_FIELD
                && f.args.get(2) == Some(&RawValue::str("literal"))
                && f.args.get(3) == Some(&RawValue::str("<<"))
        }));
    }

    #[test]
    fn yaml_alias_bomb_fails_bounded_with_parse_error() {
        let bomb = "\
a: &a [\"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d]
f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e]
";
        let facts = extract("bomb.yml", bomb);
        assert!(facts.iter().any(|f| f.relation == REL_DATA_PARSE_ERROR));
    }

    #[test]
    fn yaml_large_scalar_alias_hits_byte_budget_and_typed_key_collision_reports_parse_error() {
        // Few nodes, large scalar repeated via aliases -> must exceed MAX_EXPANDED_BYTES cleanly.
        let chunk = "A".repeat(512 * 1024);
        let aliases = std::iter::repeat_n("*big", 40)
            .collect::<Vec<_>>()
            .join(", ");
        let big_yaml = format!("seed: &big \"{chunk}\"\nexpanded: [{aliases}]\n");
        let big_facts = extract("big.yml", &big_yaml);
        assert!(big_facts.iter().any(|f| f.relation == REL_DATA_PARSE_ERROR));

        // Distinct YAML key types (`1` int vs `"1"` string) that stringify identically must
        // emit a parse error rather than silently discarding an entry, both directly and across `<<` merges.
        let collide = "1: int-val\n\"1\": str-val\n";
        let collide_facts = extract("collide.yml", collide);
        assert!(collide_facts
            .iter()
            .any(|f| f.relation == REL_DATA_PARSE_ERROR));

        let merge_collide = "base: &b\n  1: int-val\ntarget:\n  <<: *b\n  \"1\": str-val\n";
        let merge_collide_facts = extract("merge_collide.yml", merge_collide);
        assert!(merge_collide_facts
            .iter()
            .any(|f| f.relation == REL_DATA_PARSE_ERROR));

        // Compound YAML mapping keys (sequences or mappings) cannot be represented unambiguously
        // in string-keyed data paths and must report a line-specific parse error.
        let seq_key_facts = extract("seq_key.yml", "[1, 2]: a\n[3, 4]: b\n");
        assert!(seq_key_facts.iter().any(|f| {
            f.relation == REL_DATA_PARSE_ERROR && f.args.get(1) == Some(&RawValue::Int(1))
        }));

        let map_key_facts = extract("map_key.yml", "ok: 1\n{a: 1}: x\n{b: 2}: y\n");
        assert!(map_key_facts.iter().any(|f| {
            f.relation == REL_DATA_PARSE_ERROR && f.args.get(1) == Some(&RawValue::Int(2))
        }));
    }
}
