use lawgiver_core::extractor::{ExtractInput, Extractor, FactSink};
use lawgiver_core::facts::{
    RawValue, RelationDomain, REL_DATA_ARRAY_ITEM, REL_DATA_DOC, REL_DATA_FIELD,
    REL_DATA_PARSE_ERROR, REL_DATA_SCALAR, REL_DATA_VALUE, REL_FILE, REL_LINE_COUNT,
    REL_TOML_PARSE_ERROR, REL_TOML_VALUE,
};
use lawgiver_core::CoreError;
use toml_edit::{ImDocument, InlineTable, Item, Table, Value};

use crate::data_common::{
    emit_data_documents, emit_data_parse_error, DataKind, LineIndex, SpannedNode,
};

pub struct TomlExtractor {
    extensions: Vec<String>,
    emits: Vec<String>,
}

impl TomlExtractor {
    pub fn new() -> Self {
        Self {
            extensions: vec![".toml".into()],
            emits: vec![
                REL_FILE.into(),
                REL_LINE_COUNT.into(),
                REL_DATA_VALUE.into(),
                REL_DATA_DOC.into(),
                REL_DATA_FIELD.into(),
                REL_DATA_ARRAY_ITEM.into(),
                REL_DATA_SCALAR.into(),
                REL_DATA_PARSE_ERROR.into(),
                REL_TOML_VALUE.into(),
                REL_TOML_PARSE_ERROR.into(),
            ],
        }
    }
}

impl Default for TomlExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl Extractor for TomlExtractor {
    fn id(&self) -> &str {
        "toml-manifest"
    }

    fn version(&self) -> &str {
        "1"
    }

    fn domain(&self) -> RelationDomain {
        RelationDomain::Data
    }

    fn language(&self) -> &str {
        "toml"
    }

    fn extensions(&self) -> &[String] {
        &self.extensions
    }

    fn emits(&self) -> &[String] {
        &self.emits
    }

    fn extract(&self, input: &ExtractInput<'_>, facts: &mut FactSink<'_>) -> Result<(), CoreError> {
        facts.push(REL_FILE, || {
            vec![RawValue::str(input.rel_path), RawValue::str("toml")]
        });
        facts.push(REL_LINE_COUNT, || {
            let line_count = input.source.lines().count() as i64;
            vec![RawValue::str(input.rel_path), RawValue::int(line_count)]
        });

        if !facts.wants_beyond(&self.emits, &[REL_FILE, REL_LINE_COUNT]) {
            return Ok(());
        }

        let lines = LineIndex::new(input.source);
        match ImDocument::parse(input.source) {
            Ok(doc) => {
                let root = convert_table(doc.as_table(), &lines, 1);
                emit_data_documents(input.rel_path, Some(REL_TOML_VALUE), &[root], facts);
            }
            Err(err) => {
                let line = err
                    .span()
                    .map(|span| lines.line_of(span.start))
                    .unwrap_or(1);
                emit_data_parse_error(
                    input.rel_path,
                    REL_TOML_PARSE_ERROR,
                    line,
                    err.message(),
                    facts,
                );
            }
        }

        Ok(())
    }
}

fn span_line(span: Option<std::ops::Range<usize>>, lines: &LineIndex, fallback: i64) -> i64 {
    span.map(|r| lines.line_of(r.start)).unwrap_or(fallback)
}

fn convert_table(table: &Table, lines: &LineIndex, fallback_line: i64) -> SpannedNode {
    let table_line = span_line(table.span(), lines, fallback_line);
    let mut entries = Vec::new();
    for (key_str, item) in table.iter() {
        let key_line = table
            .key(key_str)
            .and_then(|k| k.span())
            .map(|r| lines.line_of(r.start))
            .unwrap_or_else(|| span_line(item.span(), lines, table_line));
        let child = convert_item(item, lines, key_line);
        entries.push((key_str.to_owned(), key_line, child));
    }
    SpannedNode {
        line: table_line,
        anchor: None,
        kind: DataKind::Object(entries),
    }
}

fn convert_inline_table(table: &InlineTable, lines: &LineIndex, fallback_line: i64) -> SpannedNode {
    let table_line = span_line(table.span(), lines, fallback_line);
    let mut entries = Vec::new();
    for (key_str, val) in table.iter() {
        let key_line = table
            .key(key_str)
            .and_then(|k| k.span())
            .map(|r| lines.line_of(r.start))
            .unwrap_or_else(|| span_line(val.span(), lines, table_line));
        let child = convert_value(val, lines, key_line);
        entries.push((key_str.to_owned(), key_line, child));
    }
    SpannedNode {
        line: table_line,
        anchor: None,
        kind: DataKind::Object(entries),
    }
}

fn convert_item(item: &Item, lines: &LineIndex, fallback_line: i64) -> SpannedNode {
    match item {
        Item::None => SpannedNode {
            line: fallback_line,
            anchor: None,
            kind: DataKind::Null,
        },
        Item::Value(val) => convert_value(val, lines, fallback_line),
        Item::Table(table) => convert_table(table, lines, fallback_line),
        Item::ArrayOfTables(aot) => {
            let line = span_line(aot.span(), lines, fallback_line);
            let items = aot
                .iter()
                .map(|tbl| convert_table(tbl, lines, line))
                .collect();
            SpannedNode {
                line,
                anchor: None,
                kind: DataKind::Array(items),
            }
        }
    }
}

fn convert_value(val: &Value, lines: &LineIndex, fallback_line: i64) -> SpannedNode {
    let line = span_line(val.span(), lines, fallback_line);
    let kind = match val {
        Value::String(s) => DataKind::Str(s.value().clone()),
        Value::Integer(i) => DataKind::Int(i.value().to_string()),
        Value::Float(f) => DataKind::Float(f.value().to_string()),
        Value::Boolean(b) => DataKind::Bool(*b.value()),
        Value::Datetime(dt) => DataKind::Datetime(dt.value().to_string()),
        Value::Array(arr) => {
            let items = arr
                .iter()
                .map(|elem| convert_value(elem, lines, line))
                .collect();
            DataKind::Array(items)
        }
        Value::InlineTable(tbl) => return convert_inline_table(tbl, lines, line),
    };
    SpannedNode {
        line,
        anchor: None,
        kind,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::ExtractAll;
    use lawgiver_core::facts::RawFact;
    use std::path::Path;

    fn extract(path: &str, src: &str) -> Vec<RawFact> {
        TomlExtractor::new()
            .extract_all(&ExtractInput {
                rel_path: path,
                abs_path: Path::new(path),
                source: src,
                content_hash: "h",
            })
            .expect("extract toml")
    }

    #[test]
    fn extracts_cargo_toml_tables_inline_tables_and_arrays_of_tables() {
        let src = "\
[package]
name = \"demo\"
edition = \"2021\"

[dependencies]
serde = { version = \"1.0\", features = [\"derive\"] }
unsafe-dep = \"*\"

[[bin]]
name = \"demo-cli\"
path = \"src/main.rs\"
";
        let facts = extract("Cargo.toml", src);

        assert!(facts.iter().any(|f| {
            f.relation == REL_TOML_VALUE
                && f.args
                    == vec![
                        RawValue::str("Cargo.toml"),
                        RawValue::str("dependencies.serde.features[]"),
                        RawValue::str("derive"),
                    ]
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_SCALAR
                && f.args
                    == vec![
                        RawValue::str("Cargo.toml"),
                        RawValue::int(7),
                        RawValue::str("dependencies.unsafe-dep"),
                        RawValue::str("*"),
                        RawValue::str("string"),
                    ]
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_SCALAR
                && f.args
                    == vec![
                        RawValue::str("Cargo.toml"),
                        RawValue::int(10),
                        RawValue::str("bin[0].name"),
                        RawValue::str("demo-cli"),
                        RawValue::str("string"),
                    ]
        }));
    }

    #[test]
    fn reports_toml_parse_errors_with_line() {
        let facts = extract("Cargo.toml", "[package]\nname = \n");
        assert!(facts.iter().any(|f| f.relation == REL_TOML_PARSE_ERROR));
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_PARSE_ERROR && f.args.get(1) == Some(&RawValue::int(2))
        }));
    }
}
