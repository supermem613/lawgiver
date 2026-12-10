use lawgiver_core::facts::{
    RawFact, RawValue, REL_DATA_ARRAY_ITEM, REL_DATA_DOC, REL_DATA_FIELD, REL_DATA_PARSE_ERROR,
    REL_DATA_SCALAR, REL_DATA_VALUE, REL_YAML_ANCHOR,
};

/// Precomputed byte offsets of line starts for O(log N) byte-offset-to-1-based-line conversion.
pub struct LineIndex {
    line_starts: Vec<usize>,
}

impl LineIndex {
    pub fn new(source: &str) -> Self {
        let mut line_starts = vec![0usize];
        for (idx, b) in source.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(idx + 1);
            }
        }
        Self { line_starts }
    }

    pub fn line_of(&self, byte_offset: usize) -> i64 {
        match self.line_starts.binary_search(&byte_offset) {
            Ok(idx) => (idx + 1) as i64,
            Err(insert_idx) => insert_idx.max(1) as i64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SpannedNode {
    pub line: i64,
    pub anchor: Option<String>,
    pub kind: DataKind,
}

#[derive(Debug, Clone)]
pub enum DataKind {
    Object(Vec<(String, i64, SpannedNode)>),
    Array(Vec<SpannedNode>),
    Str(String),
    Int(String),
    Float(String),
    Bool(bool),
    Null,
    Datetime(String),
}

impl DataKind {
    pub fn kind_tag(&self) -> &'static str {
        match self {
            Self::Object(_) => "object",
            Self::Array(_) => "array",
            Self::Str(_) => "string",
            Self::Int(_) => "int",
            Self::Float(_) => "float",
            Self::Bool(_) => "bool",
            Self::Null => "null",
            Self::Datetime(_) => "datetime",
        }
    }
}

pub fn emit_data_parse_error(
    rel_path: &str,
    format_error_rel: &str,
    line: i64,
    error: &str,
    facts: &mut Vec<RawFact>,
) {
    facts.push(RawFact::new(
        REL_DATA_PARSE_ERROR,
        vec![
            RawValue::str(rel_path),
            RawValue::int(line.max(1)),
            RawValue::str(error),
        ],
    ));
    facts.push(RawFact::new(
        format_error_rel,
        vec![RawValue::str(rel_path), RawValue::str(error)],
    ));
}

pub fn emit_data_documents(
    rel_path: &str,
    format_value_rel: Option<&str>,
    docs: &[SpannedNode],
    facts: &mut Vec<RawFact>,
) {
    for (doc_idx, doc) in docs.iter().enumerate() {
        let (root_node_path, wildcard_prefix) = if doc_idx == 0 {
            ("$".to_owned(), String::new())
        } else {
            let p = format!("doc[{doc_idx}]");
            (p.clone(), p)
        };

        facts.push(RawFact::new(
            REL_DATA_DOC,
            vec![
                RawValue::str(rel_path),
                RawValue::int(doc.line.max(1)),
                RawValue::int(doc_idx as i64),
                RawValue::str(&root_node_path),
                RawValue::str(doc.kind.kind_tag()),
            ],
        ));

        emit_node(
            rel_path,
            format_value_rel,
            &root_node_path,
            &wildcard_prefix,
            doc,
            facts,
        );
    }
}

fn format_child_node_path(parent: &str, key: &str) -> String {
    let is_simple_ident = !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    let collides_with_root_syntax = parent == "$" && (key == "$" || key.starts_with("doc["));
    if is_simple_ident && !collides_with_root_syntax {
        if parent == "$" {
            key.to_owned()
        } else {
            format!("{parent}.{key}")
        }
    } else {
        let escaped = key.replace('\\', "\\\\").replace('"', "\\\"");
        if parent == "$" {
            format!("[\"{escaped}\"]")
        } else {
            format!("{parent}[\"{escaped}\"]")
        }
    }
}

fn emit_node(
    rel_path: &str,
    format_value_rel: Option<&str>,
    node_path: &str,
    wildcard_path: &str,
    node: &SpannedNode,
    facts: &mut Vec<RawFact>,
) {
    if let Some(anchor) = &node.anchor {
        facts.push(RawFact::new(
            REL_YAML_ANCHOR,
            vec![
                RawValue::str(rel_path),
                RawValue::int(node.line.max(1)),
                RawValue::str(node_path),
                RawValue::str(anchor),
            ],
        ));
    }

    match &node.kind {
        DataKind::Object(entries) => {
            for (key, key_line, child) in entries {
                let child_node_path = format_child_node_path(node_path, key);
                let child_wildcard = if wildcard_path.is_empty() {
                    key.clone()
                } else {
                    format!("{wildcard_path}.{key}")
                };

                facts.push(RawFact::new(
                    REL_DATA_FIELD,
                    vec![
                        RawValue::str(rel_path),
                        RawValue::int((*key_line).max(1)),
                        RawValue::str(node_path),
                        RawValue::str(key),
                        RawValue::str(&child_node_path),
                        RawValue::str(child.kind.kind_tag()),
                    ],
                ));

                emit_node(
                    rel_path,
                    format_value_rel,
                    &child_node_path,
                    &child_wildcard,
                    child,
                    facts,
                );
            }
        }
        DataKind::Array(items) => {
            let item_wildcard = format!("{wildcard_path}[]");
            for (idx, item) in items.iter().enumerate() {
                let item_node_path = format!("{node_path}[{idx}]");
                facts.push(RawFact::new(
                    REL_DATA_ARRAY_ITEM,
                    vec![
                        RawValue::str(rel_path),
                        RawValue::int(item.line.max(1)),
                        RawValue::str(node_path),
                        RawValue::int(idx as i64),
                        RawValue::str(&item_node_path),
                        RawValue::str(item.kind.kind_tag()),
                    ],
                ));

                emit_node(
                    rel_path,
                    format_value_rel,
                    &item_node_path,
                    &item_wildcard,
                    item,
                    facts,
                );
            }
        }
        DataKind::Str(s) => {
            emit_scalar_leaf(
                ScalarLeaf {
                    rel_path,
                    format_value_rel,
                    line: node.line,
                    node_path,
                    wildcard_path,
                    value: s,
                    scalar_type: "string",
                    emit_flat_value: true,
                },
                facts,
            );
        }
        DataKind::Int(n) => {
            emit_scalar_leaf(
                ScalarLeaf {
                    rel_path,
                    format_value_rel,
                    line: node.line,
                    node_path,
                    wildcard_path,
                    value: n,
                    scalar_type: "int",
                    emit_flat_value: true,
                },
                facts,
            );
        }
        DataKind::Float(f) => {
            emit_scalar_leaf(
                ScalarLeaf {
                    rel_path,
                    format_value_rel,
                    line: node.line,
                    node_path,
                    wildcard_path,
                    value: f,
                    scalar_type: "float",
                    emit_flat_value: true,
                },
                facts,
            );
        }
        DataKind::Bool(b) => {
            let val = if *b { "true" } else { "false" };
            emit_scalar_leaf(
                ScalarLeaf {
                    rel_path,
                    format_value_rel,
                    line: node.line,
                    node_path,
                    wildcard_path,
                    value: val,
                    scalar_type: "bool",
                    emit_flat_value: true,
                },
                facts,
            );
        }
        DataKind::Null => {
            // Preserve backward compatibility for `<format>_value` and `data_value`
            // (which skip null leaves), while exposing null explicitly via `data_scalar`.
            emit_scalar_leaf(
                ScalarLeaf {
                    rel_path,
                    format_value_rel,
                    line: node.line,
                    node_path,
                    wildcard_path,
                    value: "null",
                    scalar_type: "null",
                    emit_flat_value: false,
                },
                facts,
            );
        }
        DataKind::Datetime(dt) => {
            emit_scalar_leaf(
                ScalarLeaf {
                    rel_path,
                    format_value_rel,
                    line: node.line,
                    node_path,
                    wildcard_path,
                    value: dt,
                    scalar_type: "datetime",
                    emit_flat_value: true,
                },
                facts,
            );
        }
    }
}

struct ScalarLeaf<'a> {
    rel_path: &'a str,
    format_value_rel: Option<&'a str>,
    line: i64,
    node_path: &'a str,
    wildcard_path: &'a str,
    value: &'a str,
    scalar_type: &'a str,
    emit_flat_value: bool,
}

fn emit_scalar_leaf(leaf: ScalarLeaf<'_>, facts: &mut Vec<RawFact>) {
    facts.push(RawFact::new(
        REL_DATA_SCALAR,
        vec![
            RawValue::str(leaf.rel_path),
            RawValue::int(leaf.line.max(1)),
            RawValue::str(leaf.node_path),
            RawValue::str(leaf.value),
            RawValue::str(leaf.scalar_type),
        ],
    ));
    if leaf.emit_flat_value {
        facts.push(RawFact::new(
            REL_DATA_VALUE,
            vec![
                RawValue::str(leaf.rel_path),
                RawValue::str(leaf.wildcard_path),
                RawValue::str(leaf.value),
            ],
        ));
        if let Some(format_rel) = leaf.format_value_rel {
            facts.push(RawFact::new(
                format_rel,
                vec![
                    RawValue::str(leaf.rel_path),
                    RawValue::str(leaf.wildcard_path),
                    RawValue::str(leaf.value),
                ],
            ));
        }
    }
}
