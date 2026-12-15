use lawgiver_core::extractor::{ExtractInput, Extractor};
use lawgiver_core::facts::{
    RawFact, RawValue, RelationDomain, REL_DATA_ARRAY_ITEM, REL_DATA_DOC, REL_DATA_FIELD,
    REL_DATA_PARSE_ERROR, REL_DATA_SCALAR, REL_DATA_VALUE, REL_FILE, REL_JSON_PARSE_ERROR,
    REL_JSON_VALUE, REL_LINE_COUNT,
};
use lawgiver_core::CoreError;

use crate::data_common::{
    emit_data_documents, emit_data_parse_error, DataKind, LineIndex, SpannedNode,
};

pub struct JsonExtractor {
    extensions: Vec<String>,
    emits: Vec<String>,
}

impl JsonExtractor {
    pub fn new() -> Self {
        Self {
            extensions: vec![".json".into(), ".jsonc".into()],
            emits: vec![
                REL_FILE.into(),
                REL_LINE_COUNT.into(),
                REL_DATA_VALUE.into(),
                REL_DATA_DOC.into(),
                REL_DATA_FIELD.into(),
                REL_DATA_ARRAY_ITEM.into(),
                REL_DATA_SCALAR.into(),
                REL_DATA_PARSE_ERROR.into(),
                REL_JSON_VALUE.into(),
                REL_JSON_PARSE_ERROR.into(),
            ],
        }
    }
}

impl Default for JsonExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl Extractor for JsonExtractor {
    fn id(&self) -> &str {
        "json-manifest"
    }

    fn version(&self) -> &str {
        "5"
    }

    fn domain(&self) -> RelationDomain {
        RelationDomain::Data
    }

    fn language(&self) -> &str {
        "json"
    }

    fn extensions(&self) -> &[String] {
        &self.extensions
    }

    fn emits(&self) -> &[String] {
        &self.emits
    }

    fn extract(&self, input: &ExtractInput<'_>) -> Result<Vec<RawFact>, CoreError> {
        let mut facts = Vec::new();
        let line_count = input.source.lines().count() as i64;
        facts.push(RawFact::new(
            REL_FILE,
            vec![RawValue::str(input.rel_path), RawValue::str("json")],
        ));
        facts.push(RawFact::new(
            REL_LINE_COUNT,
            vec![RawValue::str(input.rel_path), RawValue::int(line_count)],
        ));

        // Strip JSONC comments (`//`, `/* */`) and trailing commas while preserving newlines
        // so strict RFC 8259 validation and spanned line numbers stay exact.
        let cleaned = match strip_jsonc(input.source) {
            Ok(text) => text,
            Err((line, msg)) => {
                emit_data_parse_error(input.rel_path, REL_JSON_PARSE_ERROR, line, &msg, &mut facts);
                return Ok(facts);
            }
        };

        // Validate strictly with serde_json first for full RFC 8259 fidelity and legacy `json_value` projection.
        let validated = match serde_json::from_str::<serde_json::Value>(&cleaned) {
            Ok(val) => val,
            Err(err) => {
                emit_data_parse_error(
                    input.rel_path,
                    REL_JSON_PARSE_ERROR,
                    (err.line() as i64).max(1),
                    &err.to_string(),
                    &mut facts,
                );
                return Ok(facts);
            }
        };

        let lines = LineIndex::new(&cleaned);
        let mut parser = SpannedJsonParser::new(&cleaned, &lines);
        match parser.parse_value() {
            Ok(root) => {
                emit_data_documents(input.rel_path, None, &[root], &mut facts);
                // Emit legacy `json_value` directly from serde_json::Value to preserve exact
                // `serde_json::Number::to_string()` formatting and last-key-wins semantics.
                flatten_legacy_json_value(input.rel_path, "", &validated, &mut facts);
            }
            Err((line, msg)) => {
                emit_data_parse_error(input.rel_path, REL_JSON_PARSE_ERROR, line, &msg, &mut facts);
            }
        }
        Ok(facts)
    }
}

/// Strips JSONC `//` line comments, `/* ... */` block comments, and valid trailing commas
/// before `}` or `]` while preserving every `\n` so 1-based line numbers remain identical.
pub fn strip_jsonc(src: &str) -> Result<String, (i64, String)> {
    let bytes = src.as_bytes();
    let mut i = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut line: i64 = 1;
    let mut in_string = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            no_comments.push(b);
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                let esc = bytes[i];
                if esc == b'\n' {
                    line += 1;
                }
                no_comments.push(esc);
            } else if b == b'"' {
                in_string = false;
            } else if b == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }

        if b == b'"' {
            in_string = true;
            no_comments.push(b);
            i += 1;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            no_comments.push(b' ');
            no_comments.push(b' ');
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                no_comments.push(b' ');
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start_line = line;
            no_comments.push(b' ');
            no_comments.push(b' ');
            i += 2;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    no_comments.push(b' ');
                    no_comments.push(b' ');
                    i += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                    no_comments.push(b'\n');
                } else if bytes[i] == b'\r' {
                    no_comments.push(b'\r');
                } else {
                    no_comments.push(b' ');
                }
                i += 1;
            }
            if !closed {
                return Err((start_line, "unterminated block comment in JSONC".into()));
            }
        } else {
            if b == b'\n' {
                line += 1;
            }
            no_comments.push(b);
            i += 1;
        }
    }

    // Pass 2: replace valid trailing commas (preceded by a value token, followed only by
    // whitespace before `}` or `]`) with spaces so line/column offsets stay unchanged.
    let mut out = no_comments;
    let mut j = 0;
    let mut prev_non_ws: Option<u8> = None;
    in_string = false;
    while j < out.len() {
        let b = out[j];
        if in_string {
            if b == b'\\' && j + 1 < out.len() {
                j += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
                prev_non_ws = Some(b'"');
            }
            j += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            j += 1;
            continue;
        }
        if b == b',' {
            let mut k = j + 1;
            while k < out.len() && matches!(out[k], b' ' | b'\t' | b'\r' | b'\n') {
                k += 1;
            }
            let next_closes = matches!(out.get(k), Some(b'}' | b']'));
            let prev_is_value = !matches!(prev_non_ws, None | Some(b',' | b'{' | b'['));
            if next_closes && prev_is_value {
                out[j] = b' ';
                j += 1;
                continue;
            }
            prev_non_ws = Some(b',');
        } else if !matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            prev_non_ws = Some(b);
        }
        j += 1;
    }

    String::from_utf8(out).map_err(|err| (1, format!("invalid UTF-8 in JSONC: {err}")))
}

fn flatten_legacy_json_value(
    rel_path: &str,
    prefix: &str,
    val: &serde_json::Value,
    facts: &mut Vec<RawFact>,
) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten_legacy_json_value(rel_path, &next, v, facts);
            }
        }
        serde_json::Value::Array(items) => {
            let next = format!("{prefix}[]");
            for item in items {
                flatten_legacy_json_value(rel_path, &next, item, facts);
            }
        }
        serde_json::Value::String(s) => {
            facts.push(RawFact::new(
                REL_JSON_VALUE,
                vec![
                    RawValue::str(rel_path),
                    RawValue::str(prefix),
                    RawValue::str(s),
                ],
            ));
        }
        serde_json::Value::Number(n) => {
            facts.push(RawFact::new(
                REL_JSON_VALUE,
                vec![
                    RawValue::str(rel_path),
                    RawValue::str(prefix),
                    RawValue::str(n.to_string()),
                ],
            ));
        }
        serde_json::Value::Bool(b) => {
            facts.push(RawFact::new(
                REL_JSON_VALUE,
                vec![
                    RawValue::str(rel_path),
                    RawValue::str(prefix),
                    RawValue::str(if *b { "true" } else { "false" }),
                ],
            ));
        }
        serde_json::Value::Null => {}
    }
}

struct SpannedJsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    lines: &'a LineIndex,
}

impl<'a> SpannedJsonParser<'a> {
    fn new(src: &'a str, lines: &'a LineIndex) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            lines,
        }
    }

    fn skip_ws(&mut self) {
        // Skip optional UTF-8 BOM at offset 0.
        if self.pos == 0 && self.bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            self.pos = 3;
        }
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<SpannedNode, (i64, String)> {
        self.skip_ws();
        let start = self.pos;
        let line = self.lines.line_of(start);
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err((line, "unexpected end of JSON input".into()));
        };
        let kind = match b {
            b'{' => self.parse_object()?,
            b'[' => self.parse_array()?,
            b'"' => DataKind::Str(self.parse_string()?),
            b't' => {
                self.pos += 4;
                DataKind::Bool(true)
            }
            b'f' => {
                self.pos += 5;
                DataKind::Bool(false)
            }
            b'n' => {
                self.pos += 4;
                DataKind::Null
            }
            b'-' | b'0'..=b'9' => self.parse_number()?,
            other => {
                return Err((line, format!("unexpected byte 0x{other:02x} in JSON")));
            }
        };
        Ok(SpannedNode {
            line,
            anchor: None,
            kind,
        })
    }

    fn parse_object(&mut self) -> Result<DataKind, (i64, String)> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(DataKind::Object(entries));
        }
        loop {
            self.skip_ws();
            let key_line = self.lines.line_of(self.pos);
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) == Some(&b':') {
                self.pos += 1;
            }
            let val = self.parse_value()?;
            entries.push((key, key_line, val));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err((
                        self.lines.line_of(self.pos),
                        "expected `,` or `}` in JSON object".into(),
                    ));
                }
            }
        }
        Ok(DataKind::Object(entries))
    }

    fn parse_array(&mut self) -> Result<DataKind, (i64, String)> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(DataKind::Array(items));
        }
        loop {
            let item = self.parse_value()?;
            items.push(item);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err((
                        self.lines.line_of(self.pos),
                        "expected `,` or `]` in JSON array".into(),
                    ));
                }
            }
        }
        Ok(DataKind::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, (i64, String)> {
        let start = self.pos;
        let line = self.lines.line_of(start);
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err((line, "expected JSON string".into()));
        }
        self.pos += 1;
        let mut escaped = false;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                let raw = &self.src[start..self.pos];
                return serde_json::from_str::<String>(raw).map_err(|e| (line, e.to_string()));
            }
        }
        Err((line, "unterminated JSON string".into()))
    }

    fn parse_number(&mut self) -> Result<DataKind, (i64, String)> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && matches!(
                self.bytes[self.pos],
                b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
            )
        {
            self.pos += 1;
        }
        let raw = &self.src[start..self.pos];
        if raw.contains('.') || raw.contains('e') || raw.contains('E') {
            Ok(DataKind::Float(raw.to_owned()))
        } else {
            Ok(DataKind::Int(raw.to_owned()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn extracts_recursive_json_values_indexed_nodes_and_parse_errors() {
        let ext = JsonExtractor::new();
        let src = "{\n  \"name\": \"demo\",\n  \"items\": [\"a\", \"b\"],\n  \"nested\": [\n    {\"id\": \"p1\", \"refs\": [\"x.rs\"]}\n  ]\n}\n";
        let facts = ext
            .extract(&ExtractInput {
                rel_path: "manifest.json",
                abs_path: Path::new("manifest.json"),
                source: src,
                content_hash: "h",
            })
            .expect("extract valid json");

        let pairs: Vec<(&str, &str)> = facts
            .iter()
            .filter(|f| f.relation == REL_JSON_VALUE)
            .filter_map(|f| match (f.args.get(1), f.args.get(2)) {
                (Some(RawValue::Str(k)), Some(RawValue::Str(v))) => Some((k.as_str(), v.as_str())),
                _ => None,
            })
            .collect();
        assert!(pairs.contains(&("name", "demo")));
        assert!(pairs.contains(&("items[]", "a")));
        assert!(pairs.contains(&("nested[].id", "p1")));
        assert!(pairs.contains(&("nested[].refs[]", "x.rs")));

        // Verify exact line numbers and indexed array element paths via data_* relations.
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_SCALAR
                && f.args
                    == vec![
                        RawValue::str("manifest.json"),
                        RawValue::int(5),
                        RawValue::str("nested[0].id"),
                        RawValue::str("p1"),
                        RawValue::str("string"),
                    ]
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_ARRAY_ITEM
                && f.args
                    == vec![
                        RawValue::str("manifest.json"),
                        RawValue::int(5),
                        RawValue::str("nested"),
                        RawValue::int(0),
                        RawValue::str("nested[0]"),
                        RawValue::str("object"),
                    ]
        }));

        let bad = ext
            .extract(&ExtractInput {
                rel_path: "broken.json",
                abs_path: Path::new("broken.json"),
                source: "{ bad json",
                content_hash: "h2",
            })
            .expect("extract invalid json");
        assert!(bad.iter().any(|f| f.relation == REL_JSON_PARSE_ERROR));
        assert!(bad.iter().any(|f| f.relation == REL_DATA_PARSE_ERROR));
    }

    #[test]
    fn disambiguates_dotted_keys_and_preserves_legacy_json_value_semantics() {
        let ext = JsonExtractor::new();
        let src = "{\n  \"a.b\": 1,\n  \"a\": { \"b\": 2 },\n  \"n1\": 1.00,\n  \"n2\": 1e2,\n  \"dup\": \"first\",\n  \"dup\": \"second\"\n}\n";
        let facts = ext
            .extract(&ExtractInput {
                rel_path: "edge.json",
                abs_path: Path::new("edge.json"),
                source: src,
                content_hash: "h3",
            })
            .expect("extract edge json");

        // Key `"a.b"` uses quoted bracket notation so it never collides with nested `a.b`.
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_SCALAR
                && f.args.get(2) == Some(&RawValue::str("[\"a.b\"]"))
                && f.args.get(3) == Some(&RawValue::str("1"))
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_SCALAR
                && f.args.get(2) == Some(&RawValue::str("a.b"))
                && f.args.get(3) == Some(&RawValue::str("2"))
        }));

        // Legacy `json_value` preserves `serde_json::Number::to_string()` and last-key-wins duplicates.
        let legacy: Vec<(&str, &str)> = facts
            .iter()
            .filter(|f| f.relation == REL_JSON_VALUE)
            .filter_map(|f| match (f.args.get(1), f.args.get(2)) {
                (Some(RawValue::Str(k)), Some(RawValue::Str(v))) => Some((k.as_str(), v.as_str())),
                _ => None,
            })
            .collect();
        assert!(legacy.contains(&("n1", "1.0")));
        assert!(legacy.contains(&("n2", "100.0")));
        assert!(legacy.contains(&("dup", "second")));
        assert!(!legacy.contains(&("dup", "first")));
    }

    #[test]
    fn parses_jsonc_comments_and_trailing_commas_with_exact_lines() {
        let ext = JsonExtractor::new();
        assert!(ext.extensions().contains(&".jsonc".to_string()));
        let src = concat!(
            "{\n",
            "  // line comment before key\n",
            "  \"url\": \"https://example.com/*not-comment*/\",\n",
            "  /* multi-line\n",
            "     block comment */\n",
            "  \"rules\": {\n",
            "    \"no-eval\": \"error\",\n",
            "  },\n",
            "  \"items\": [\n",
            "    \"a\", // inline comment\n",
            "  ],\n",
            "}\n"
        );
        let facts = ext
            .extract(&ExtractInput {
                rel_path: ".oxlintrc.json",
                abs_path: Path::new(".oxlintrc.json"),
                source: src,
                content_hash: "h4",
            })
            .expect("extract jsonc");

        assert!(!facts.iter().any(|f| f.relation == REL_DATA_PARSE_ERROR));
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_VALUE
                && f.args
                    == vec![
                        RawValue::str(".oxlintrc.json"),
                        RawValue::str("url"),
                        RawValue::str("https://example.com/*not-comment*/"),
                    ]
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_SCALAR
                && f.args
                    == vec![
                        RawValue::str(".oxlintrc.json"),
                        RawValue::int(7),
                        RawValue::str("rules.no-eval"),
                        RawValue::str("error"),
                        RawValue::str("string"),
                    ]
        }));
        assert!(facts.iter().any(|f| {
            f.relation == REL_DATA_VALUE
                && f.args
                    == vec![
                        RawValue::str(".oxlintrc.json"),
                        RawValue::str("items[]"),
                        RawValue::str("a"),
                    ]
        }));

        // Unterminated block comment must fail closed with parse error on its start line.
        let unterminated = ext
            .extract(&ExtractInput {
                rel_path: "broken.jsonc",
                abs_path: Path::new("broken.jsonc"),
                source: "{\n  /* never closed\n  \"a\": 1\n}\n",
                content_hash: "h5",
            })
            .expect("extract unterminated jsonc");
        assert!(unterminated.iter().any(|f| {
            f.relation == REL_DATA_PARSE_ERROR && f.args.get(1) == Some(&RawValue::int(2))
        }));

        // Double comma must still fail closed.
        let double_comma = ext
            .extract(&ExtractInput {
                rel_path: "double.jsonc",
                abs_path: Path::new("double.jsonc"),
                source: "{\"a\": 1, ,}",
                content_hash: "h6",
            })
            .expect("extract double comma");
        assert!(double_comma
            .iter()
            .any(|f| f.relation == REL_DATA_PARSE_ERROR));
    }
}
