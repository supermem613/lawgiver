use lawgiver_core::extractor::{ExtractInput, Extractor};
use lawgiver_core::facts::{
    RawFact, RawValue, RelationDomain, REL_FILE, REL_LINE_COUNT, REL_TEXT_LINE,
};
use lawgiver_core::CoreError;

pub struct TextExtractor {
    extensions: Vec<String>,
    emits: Vec<String>,
}

impl TextExtractor {
    pub fn new() -> Self {
        Self {
            extensions: vec![
                ".md".into(),
                ".mdx".into(),
                ".txt".into(),
                ".rst".into(),
            ],
            emits: vec![
                REL_FILE.into(),
                REL_LINE_COUNT.into(),
                REL_TEXT_LINE.into(),
            ],
        }
    }
}

impl Default for TextExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl Extractor for TextExtractor {
    fn id(&self) -> &str {
        "text-markdown"
    }

    fn version(&self) -> &str {
        "2"
    }

    fn domain(&self) -> RelationDomain {
        RelationDomain::Text
    }

    fn language(&self) -> &str {
        "text"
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
            vec![RawValue::str(input.rel_path), RawValue::str("text")],
        ));
        facts.push(RawFact::new(
            REL_LINE_COUNT,
            vec![RawValue::str(input.rel_path), RawValue::int(line_count)],
        ));

        let mut in_fenced_code = false;
        for (idx, line) in input.source.lines().enumerate() {
            let line_no = (idx + 1) as i64;
            let trimmed = line.trim_start();
            if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                in_fenced_code = !in_fenced_code;
                continue;
            }
            if in_fenced_code {
                continue;
            }

            if trimmed.starts_with('#') {
                let heading = strip_inline_code(trimmed.trim_start_matches('#').trim());
                let heading = heading.trim();
                if !heading.is_empty() {
                    facts.push(RawFact::new(
                        REL_TEXT_LINE,
                        vec![
                            RawValue::str(input.rel_path),
                            RawValue::int(line_no),
                            RawValue::str("heading"),
                            RawValue::str(heading),
                        ],
                    ));
                }
                continue;
            }

            // Strip inline code spans so technical tokens inside backticks are excluded from prose facts.
            let prose = strip_inline_code(line);
            let prose = prose.trim();
            if !prose.is_empty() {
                facts.push(RawFact::new(
                    REL_TEXT_LINE,
                    vec![
                        RawValue::str(input.rel_path),
                        RawValue::int(line_no),
                        RawValue::str("prose"),
                        RawValue::str(prose),
                    ],
                ));
            }
        }

        Ok(facts)
    }
}

fn strip_inline_code(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_tick = false;
    for ch in line.chars() {
        if ch == '`' {
            in_tick = !in_tick;
            out.push(' ');
        } else if in_tick {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn extracts_neutral_headings_and_prose_outside_code_fences() {
        let extractor = TextExtractor::new();
        let src = "# Title\nPlain prose line.\n```\ncode fence line\n```\nInline `code_token` stays stripped.\n";
        let facts = extractor
            .extract(&ExtractInput {
                rel_path: "README.md",
                abs_path: Path::new("README.md"),
                source: src,
                content_hash: "h",
            })
            .expect("extract");
        let lines: Vec<(&str, &str)> = facts
            .iter()
            .filter(|f| f.relation == REL_TEXT_LINE)
            .filter_map(|f| match (f.args.get(2), f.args.get(3)) {
                (Some(RawValue::Str(kind)), Some(RawValue::Str(text))) => {
                    Some((kind.as_str(), text.as_str()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], ("heading", "Title"));
        assert_eq!(lines[1], ("prose", "Plain prose line."));
        assert_eq!(lines[2].0, "prose");
        assert!(!lines[2].1.contains("code_token"));
        assert!(lines.iter().all(|(_, text)| !text.contains("code fence line")));
    }
}
