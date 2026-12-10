use lawgiver_core::extractor::{ExtractInput, Extractor};
use lawgiver_core::facts::{
    RawFact, RawValue, RelationDomain, REL_FILE, REL_JSON_PARSE_ERROR, REL_JSON_VALUE,
    REL_LINE_COUNT,
};
use lawgiver_core::CoreError;
use serde_json::Value;

pub struct JsonExtractor {
    extensions: Vec<String>,
    emits: Vec<String>,
}

impl JsonExtractor {
    pub fn new() -> Self {
        Self {
            extensions: vec![".json".into()],
            emits: vec![
                REL_FILE.into(),
                REL_LINE_COUNT.into(),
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
        "2"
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

        let parsed = match serde_json::from_str::<Value>(input.source) {
            Ok(v) => v,
            Err(err) => {
                facts.push(RawFact::new(
                    REL_JSON_PARSE_ERROR,
                    vec![
                        RawValue::str(input.rel_path),
                        RawValue::str(err.to_string()),
                    ],
                ));
                return Ok(facts);
            }
        };

        walk_json(input.rel_path, "", &parsed, &mut facts);
        Ok(facts)
    }
}

fn walk_json(rel_path: &str, prefix: &str, value: &Value, facts: &mut Vec<RawFact>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                walk_json(rel_path, &path, child, facts);
            }
        }
        Value::Array(items) => {
            let path = format!("{prefix}[]");
            for item in items {
                walk_json(rel_path, &path, item, facts);
            }
        }
        Value::String(s) => {
            facts.push(RawFact::new(
                REL_JSON_VALUE,
                vec![
                    RawValue::str(rel_path),
                    RawValue::str(prefix),
                    RawValue::str(s),
                ],
            ));
        }
        Value::Number(n) => {
            facts.push(RawFact::new(
                REL_JSON_VALUE,
                vec![
                    RawValue::str(rel_path),
                    RawValue::str(prefix),
                    RawValue::str(n.to_string()),
                ],
            ));
        }
        Value::Bool(b) => {
            facts.push(RawFact::new(
                REL_JSON_VALUE,
                vec![
                    RawValue::str(rel_path),
                    RawValue::str(prefix),
                    RawValue::str(b.to_string()),
                ],
            ));
        }
        Value::Null => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn extracts_recursive_json_values_and_parse_errors() {
        let ext = JsonExtractor::new();
        let src = r#"{"name":"demo","items":["a","b"],"nested":[{"id":"p1","refs":["x.rs"]}]}"#;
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

        let bad = ext
            .extract(&ExtractInput {
                rel_path: "broken.json",
                abs_path: Path::new("broken.json"),
                source: "{ bad json",
                content_hash: "h2",
            })
            .expect("extract invalid json");
        assert!(bad.iter().any(|f| f.relation == REL_JSON_PARSE_ERROR));
    }
}
