use lawgiver_core::extractor::{ExtractInput, Extractor, FactSink};
use lawgiver_core::facts::{
    RawValue, RelationDomain, REL_FILE, REL_LINE_COUNT, REL_TEXT_CODE_SPAN, REL_TEXT_FENCE,
    REL_TEXT_FRONTMATTER, REL_TEXT_FRONTMATTER_ERROR, REL_TEXT_LINE, REL_TEXT_LINK,
    REL_TEXT_PARAGRAPH, REL_TEXT_PROSE, REL_TEXT_SECTION,
};
use lawgiver_core::CoreError;
use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::Range;

pub struct TextExtractor {
    extensions: Vec<String>,
    emits: Vec<String>,
}

impl TextExtractor {
    pub fn new() -> Self {
        Self {
            extensions: vec![".md".into(), ".mdx".into(), ".txt".into(), ".rst".into()],
            emits: vec![
                REL_FILE.into(),
                REL_LINE_COUNT.into(),
                REL_TEXT_LINE.into(),
                REL_TEXT_PROSE.into(),
                REL_TEXT_FRONTMATTER.into(),
                REL_TEXT_FRONTMATTER_ERROR.into(),
                REL_TEXT_LINK.into(),
                REL_TEXT_CODE_SPAN.into(),
                REL_TEXT_FENCE.into(),
                REL_TEXT_SECTION.into(),
                REL_TEXT_PARAGRAPH.into(),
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
        "6"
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

    fn extract(&self, input: &ExtractInput<'_>, facts: &mut FactSink<'_>) -> Result<(), CoreError> {
        let source = input
            .source
            .strip_prefix('\u{feff}')
            .unwrap_or(input.source);
        facts.push(REL_FILE, || {
            vec![RawValue::str(input.rel_path), RawValue::str("text")]
        });
        let parse = facts.wants_beyond(&self.emits, &[REL_FILE, REL_LINE_COUNT]);
        let lines = parse.then(|| source.lines().collect::<Vec<_>>());
        facts.push(REL_LINE_COUNT, || {
            let line_count = lines
                .as_ref()
                .map_or_else(|| source.lines().count(), Vec::len)
                as i64;
            vec![RawValue::str(input.rel_path), RawValue::int(line_count)]
        });

        let Some(lines) = lines else {
            return Ok(());
        };

        let body_start = parse_frontmatter(input.rel_path, &lines, facts);
        let wants_links = facts.wants(REL_TEXT_LINK);
        let mut prose = facts.wants(REL_TEXT_PROSE).then(ProseMask::default);
        let mut quoted_fence = None;

        let mut current_heading = String::new();
        let mut fence_state: Option<FenceState> = None;
        let mut para_start_line: Option<i64> = None;
        let mut para_buf = String::new();

        let flush_paragraph = |rel_path: &str,
                               start_line: &mut Option<i64>,
                               buf: &mut String,
                               facts: &mut FactSink<'_>| {
            if let Some(line_no) = start_line.take() {
                if !facts.wants(REL_TEXT_PARAGRAPH) {
                    buf.clear();
                    return;
                }
                let normalized = collapse_whitespace(buf);
                if !normalized.is_empty() {
                    let hash = fnv1a_hex(&normalized);
                    facts.push(REL_TEXT_PARAGRAPH, || {
                        vec![
                            RawValue::str(rel_path),
                            RawValue::int(line_no),
                            RawValue::str(&hash),
                            RawValue::str(&normalized),
                        ]
                    });
                }
                buf.clear();
            }
        };

        for (idx, &raw_line) in lines.iter().enumerate().skip(body_start) {
            let line_no = (idx + 1) as i64;
            let indent = leading_spaces(raw_line);
            let trimmed = raw_line.trim_start();

            if let Some(mut state) = fence_state.take() {
                if is_closing_fence(trimmed, state.marker, state.marker_len) {
                    facts.push(REL_TEXT_FENCE, || {
                        vec![
                            RawValue::str(input.rel_path),
                            RawValue::int(state.start_line),
                            RawValue::int(state.indent as i64),
                            RawValue::str(&state.lang),
                            RawValue::str(&state.content),
                        ]
                    });
                } else {
                    if !state.content.is_empty() {
                        state.content.push('\n');
                    }
                    state.content.push_str(raw_line);
                    fence_state = Some(state);
                }
                continue;
            }

            if let Some((marker, marker_len, lang)) = parse_opening_fence(trimmed) {
                quoted_fence = None;
                flush_paragraph(input.rel_path, &mut para_start_line, &mut para_buf, facts);
                fence_state = Some(FenceState {
                    start_line: line_no,
                    indent,
                    marker,
                    marker_len,
                    lang,
                    content: String::new(),
                });
                continue;
            }

            if trimmed.is_empty() {
                quoted_fence = None;
                flush_paragraph(input.rel_path, &mut para_start_line, &mut para_buf, facts);
                continue;
            }

            if wants_links && raw_line.contains(['[', '@']) {
                for (label, target, resolved) in extract_local_links(input.rel_path, raw_line) {
                    facts.push(REL_TEXT_LINK, || {
                        vec![
                            RawValue::str(input.rel_path),
                            RawValue::int(line_no),
                            RawValue::str(&label),
                            RawValue::str(&target),
                            RawValue::str(&resolved),
                        ]
                    });
                }
            }

            let hidden = prose.is_some() && in_quoted_fence(trimmed, &mut quoted_fence);
            if let Some(prose) = prose.as_mut().filter(|_| !hidden) {
                let mask = prose.next_line(&lines[idx..]);
                for (column, text) in extract_text_prose_spans(raw_line, mask) {
                    facts.push(REL_TEXT_PROSE, || {
                        vec![
                            RawValue::str(input.rel_path),
                            RawValue::int(line_no),
                            RawValue::int(column as i64),
                            RawValue::str(text),
                        ]
                    });
                }
            }
            emit_text_inline_facts(input.rel_path, line_no, raw_line, facts);
            if trimmed.starts_with('#') {
                flush_paragraph(input.rel_path, &mut para_start_line, &mut para_buf, facts);
                let heading = strip_inline_code(trimmed.trim_start_matches('#').trim());
                let heading = heading.trim().to_owned();
                if !heading.is_empty() {
                    current_heading = heading.clone();
                    facts.push(REL_TEXT_LINE, || {
                        vec![
                            RawValue::str(input.rel_path),
                            RawValue::int(line_no),
                            RawValue::str("heading"),
                            RawValue::str(&heading),
                        ]
                    });
                    facts.push(REL_TEXT_SECTION, || {
                        vec![
                            RawValue::str(input.rel_path),
                            RawValue::int(line_no),
                            RawValue::str(&current_heading),
                        ]
                    });
                }
                continue;
            }

            facts.push(REL_TEXT_SECTION, || {
                vec![
                    RawValue::str(input.rel_path),
                    RawValue::int(line_no),
                    RawValue::str(&current_heading),
                ]
            });

            // Strip inline code spans so technical tokens inside backticks are excluded from prose facts.
            if facts.wants(REL_TEXT_LINE) {
                let prose = strip_inline_code(raw_line);
                let prose = prose.trim();
                if !prose.is_empty() {
                    facts.push(REL_TEXT_LINE, || {
                        vec![
                            RawValue::str(input.rel_path),
                            RawValue::int(line_no),
                            RawValue::str("prose"),
                            RawValue::str(prose),
                        ]
                    });
                }
            }

            if is_structural_break(trimmed) {
                flush_paragraph(input.rel_path, &mut para_start_line, &mut para_buf, facts);
            } else {
                if para_start_line.is_none() {
                    para_start_line = Some(line_no);
                } else {
                    para_buf.push(' ');
                }
                para_buf.push_str(trimmed);
            }
        }

        if let Some(state) = fence_state {
            facts.push(REL_TEXT_FENCE, || {
                vec![
                    RawValue::str(input.rel_path),
                    RawValue::int(state.start_line),
                    RawValue::int(state.indent as i64),
                    RawValue::str(&state.lang),
                    RawValue::str(&state.content),
                ]
            });
        }
        flush_paragraph(input.rel_path, &mut para_start_line, &mut para_buf, facts);

        Ok(())
    }
}

struct FenceState {
    start_line: i64,
    indent: usize,
    marker: char,
    marker_len: usize,
    lang: String,
    content: String,
}

fn leading_spaces(line: &str) -> usize {
    let mut spaces = 0usize;
    for ch in line.chars() {
        match ch {
            ' ' => spaces += 1,
            '\t' => spaces += 4,
            _ => break,
        }
    }
    spaces
}

fn parse_opening_fence(trimmed: &str) -> Option<(char, usize, String)> {
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return None;
    }
    let rest = trimmed[count..].trim();
    if first == '`' && rest.contains('`') {
        return None;
    }
    let lang = rest.split_whitespace().next().unwrap_or("").to_owned();
    Some((first, count, lang))
}

fn is_closing_fence(trimmed: &str, marker: char, min_len: usize) -> bool {
    let count = trimmed.chars().take_while(|&c| c == marker).count();
    count >= min_len && trimmed[count..].trim().is_empty()
}

fn is_structural_break(trimmed: &str) -> bool {
    if trimmed.starts_with('|') {
        return true;
    }
    let is_rule = trimmed.len() >= 3
        && (trimmed.chars().all(|c| c == '-' || c == ' ')
            || trimmed.chars().all(|c| c == '*' || c == ' ')
            || trimmed.chars().all(|c| c == '_' || c == ' '));
    is_rule
}

fn parse_frontmatter(rel_path: &str, lines: &[&str], facts: &mut FactSink<'_>) -> usize {
    if lines.first().map(|l| l.trim()) != Some("---") {
        return 0;
    }
    let mut end_idx = None;
    for (i, line) in lines.iter().enumerate().skip(1) {
        let t = line.trim();
        if t == "---" || t == "..." {
            end_idx = Some(i);
            break;
        }
    }
    let Some(close_idx) = end_idx else {
        facts.push(REL_TEXT_FRONTMATTER_ERROR, || {
            vec![
                RawValue::str(rel_path),
                RawValue::int(1),
                RawValue::str("unclosed YAML frontmatter"),
            ]
        });
        return 0;
    };

    let mut active_list_key: Option<String> = None;
    let mut active_block_key: Option<(String, i64, String)> = None;

    let flush_block_scalar =
        |rel_path: &str, block: &mut Option<(String, i64, String)>, facts: &mut FactSink<'_>| {
            if let Some((key, line_no, val)) = block.take() {
                facts.push(REL_TEXT_FRONTMATTER, || {
                    vec![
                        RawValue::str(rel_path),
                        RawValue::int(line_no),
                        RawValue::str(&key),
                        RawValue::str(val.trim()),
                    ]
                });
            }
        };

    for (idx, &raw_line) in lines.iter().enumerate().take(close_idx).skip(1) {
        let line_no = (idx + 1) as i64;
        if raw_line.starts_with('\t') {
            flush_block_scalar(rel_path, &mut active_block_key, facts);
            facts.push(REL_TEXT_FRONTMATTER_ERROR, || {
                vec![
                    RawValue::str(rel_path),
                    RawValue::int(line_no),
                    RawValue::str("tab indentation is invalid in YAML frontmatter"),
                ]
            });
            continue;
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if let Some((_, _, ref mut val)) = active_block_key {
            if raw_line.starts_with(' ') {
                if !val.is_empty() {
                    val.push(' ');
                }
                val.push_str(trimmed);
                continue;
            } else {
                flush_block_scalar(rel_path, &mut active_block_key, facts);
            }
        }

        if let Some(item_rest) = trimmed.strip_prefix("- ") {
            if let Some(ref key) = active_list_key {
                match parse_yaml_scalar(item_rest) {
                    Ok(v) => facts.push(REL_TEXT_FRONTMATTER, || {
                        vec![
                            RawValue::str(rel_path),
                            RawValue::int(line_no),
                            RawValue::str(key),
                            RawValue::str(&v),
                        ]
                    }),
                    Err(msg) => facts.push(REL_TEXT_FRONTMATTER_ERROR, || {
                        vec![
                            RawValue::str(rel_path),
                            RawValue::int(line_no),
                            RawValue::str(&msg),
                        ]
                    }),
                }
            } else {
                facts.push(REL_TEXT_FRONTMATTER_ERROR, || {
                    vec![
                        RawValue::str(rel_path),
                        RawValue::int(line_no),
                        RawValue::str("list item appeared before any YAML key"),
                    ]
                });
            }
            continue;
        }

        active_list_key = None;
        let Some((raw_key, raw_val)) = raw_line.split_once(':') else {
            facts.push(REL_TEXT_FRONTMATTER_ERROR, || {
                vec![
                    RawValue::str(rel_path),
                    RawValue::int(line_no),
                    RawValue::str("expected `key: value` in YAML frontmatter"),
                ]
            });
            continue;
        };

        let key = raw_key.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
        {
            facts.push(REL_TEXT_FRONTMATTER_ERROR, || {
                vec![
                    RawValue::str(rel_path),
                    RawValue::int(line_no),
                    RawValue::str("invalid YAML frontmatter key"),
                ]
            });
            continue;
        }

        let val_trimmed = raw_val.trim();
        if val_trimmed.is_empty() {
            active_list_key = Some(key.to_owned());
            continue;
        }
        if val_trimmed == "|" || val_trimmed == ">" || val_trimmed == "|-" || val_trimmed == ">-" {
            active_block_key = Some((key.to_owned(), line_no, String::new()));
            continue;
        }
        if val_trimmed.starts_with('[') {
            match parse_yaml_inline_list(val_trimmed) {
                Ok(items) => {
                    for item in items {
                        facts.push(REL_TEXT_FRONTMATTER, || {
                            vec![
                                RawValue::str(rel_path),
                                RawValue::int(line_no),
                                RawValue::str(key),
                                RawValue::str(&item),
                            ]
                        });
                    }
                }
                Err(msg) => facts.push(REL_TEXT_FRONTMATTER_ERROR, || {
                    vec![
                        RawValue::str(rel_path),
                        RawValue::int(line_no),
                        RawValue::str(&msg),
                    ]
                }),
            }
            continue;
        }

        match parse_yaml_scalar(val_trimmed) {
            Ok(v) => facts.push(REL_TEXT_FRONTMATTER, || {
                vec![
                    RawValue::str(rel_path),
                    RawValue::int(line_no),
                    RawValue::str(key),
                    RawValue::str(&v),
                ]
            }),
            Err(msg) => facts.push(REL_TEXT_FRONTMATTER_ERROR, || {
                vec![
                    RawValue::str(rel_path),
                    RawValue::int(line_no),
                    RawValue::str(&msg),
                ]
            }),
        }
    }

    flush_block_scalar(rel_path, &mut active_block_key, facts);
    close_idx + 1
}

fn parse_yaml_scalar(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        let mut closed = false;
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(esc) = chars.next() {
                    match esc {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        other => {
                            out.push('\\');
                            out.push(other);
                        }
                    }
                }
            } else if c == '"' {
                closed = true;
                break;
            } else {
                out.push(c);
            }
        }
        if !closed {
            return Err("unclosed double-quoted YAML string".into());
        }
        return Ok(out);
    }
    if let Some(rest) = s.strip_prefix('\'') {
        if let Some(end) = rest.find('\'') {
            return Ok(rest[..end].to_owned());
        }
        return Err("unclosed single-quoted YAML string".into());
    }
    // Strip trailing inline comment preceded by whitespace.
    let val = if let Some(pos) = s.find(" #") {
        s[..pos].trim_end()
    } else {
        s
    };
    Ok(val.to_owned())
}

fn parse_yaml_inline_list(raw: &str) -> Result<Vec<String>, String> {
    let s = raw.trim();
    let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')) else {
        return Err("unclosed inline YAML list".into());
    };
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quote == Some('"') {
            current.push(ch);
            escaped = true;
            continue;
        }
        if let Some(q) = in_quote {
            current.push(ch);
            if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_quote = Some(ch);
                current.push(ch);
            }
            ',' => {
                let item = current.trim();
                if !item.is_empty() {
                    items.push(parse_yaml_scalar(item)?);
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if in_quote.is_some() {
        return Err("unclosed quote inside inline YAML list".into());
    }
    let tail = current.trim();
    if !tail.is_empty() {
        items.push(parse_yaml_scalar(tail)?);
    }
    Ok(items)
}

fn extract_inline_code_spans(line: &str) -> impl Iterator<Item = &str> {
    let mut runs = backtick_runs(line);
    std::iter::from_fn(move || {
        let open = runs.next()?;
        let close = runs.find(|run| run.len() == open.len())?;
        Some(line[open.end..close.start].trim())
    })
    .filter(|span| !span.is_empty())
}

fn backtick_runs(line: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let mut end = 0;
    std::iter::from_fn(move || {
        let start = end + line[end..].find('`')?;
        end = line.len() - line[start..].trim_start_matches('`').len();
        Some(start..end)
    })
}

fn mask_link_code(line: &str) -> Cow<'_, [u8]> {
    let mut masked = Cow::Borrowed(line.as_bytes());
    for_code_span(line, false, |range| masked.to_mut()[range].fill(b' '));
    masked
}

fn for_code_span(line: &str, honor_escapes: bool, mut visit: impl FnMut(Range<usize>)) {
    if !line.contains('`') {
        return;
    }

    // Skip unmatched openers without rescanning the rest of the line for each one.
    let mut last = HashMap::new();
    for run in backtick_runs(line) {
        last.insert(run.len(), run.start);
    }
    let mut runs = backtick_runs(line);
    while let Some(open) = runs.find(|run| {
        run.start != last[&run.len()] && (!honor_escapes || !is_escaped(line, run.start))
    }) {
        if let Some(close) = runs.find(|run| run.len() == open.len()) {
            visit(open.start..close.end);
        }
    }
}

fn extract_local_links(source_rel_path: &str, line: &str) -> Vec<(String, String, String)> {
    let masked = mask_link_code(line);
    let bytes = masked.as_ref();
    let mut out = Vec::new();

    // 1. Standard Markdown links: [label](target)
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            if let Some(close_bracket) = find_byte(bytes, b']', i + 1) {
                if close_bracket + 1 < bytes.len() && bytes[close_bracket + 1] == b'(' {
                    if let Some(close_paren) = find_link_paren_end(bytes, close_bracket + 2) {
                        let label = line[i + 1..close_bracket].trim();
                        let raw_target = line[close_bracket + 2..close_paren].trim();
                        if let Some((clean_target, resolved)) =
                            normalize_local_target(source_rel_path, raw_target)
                        {
                            out.push((label.to_owned(), clean_target, resolved));
                        }
                        i = close_paren + 1;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    // 2. `@path` includes (for example `@docs/guide.md` or `@./rules.md`).
    for (idx, b) in bytes.iter().enumerate() {
        if *b != b'@' {
            continue;
        }
        let preceded_ok = idx == 0
            || matches!(
                bytes[idx - 1],
                b' ' | b'\t' | b'(' | b'[' | b'"' | b'\'' | b':'
            );
        if !preceded_ok {
            continue;
        }
        let mut end = idx + 1;
        while end < bytes.len()
            && !matches!(
                bytes[end],
                b' ' | b'\t' | b')' | b']' | b',' | b';' | b'"' | b'\'' | b'`'
            )
        {
            end += 1;
        }
        let raw = &line[idx + 1..end];
        let trimmed = raw.trim_end_matches('.');
        if trimmed.contains('/') && !trimmed.contains('@') {
            let base = if trimmed.starts_with("./") || trimmed.starts_with("../") {
                source_rel_path
            } else {
                ""
            };
            if let Some((clean_target, resolved)) = normalize_local_target(base, trimmed) {
                out.push((format!("@{clean_target}"), clean_target, resolved));
            }
        }
    }

    out
}

fn find_byte(bytes: &[u8], needle: u8, start: usize) -> Option<usize> {
    bytes
        .iter()
        .enumerate()
        .skip(start)
        .find_map(|(i, &b)| if b == needle { Some(i) } else { None })
}

fn find_link_paren_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return Some(i);
                }
                depth -= 1;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn normalize_local_target(source_rel_path: &str, raw_target: &str) -> Option<(String, String)> {
    let mut target = raw_target.trim();
    if target.is_empty() {
        return None;
    }
    if let Some(inner) = target.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
        target = inner.trim();
    } else if let Some((first, _)) = target.split_once(char::is_whitespace) {
        target = first;
    }
    if target.is_empty()
        || target.starts_with('#')
        || target.starts_with("http://")
        || target.starts_with("https://")
        || target.starts_with("mailto:")
        || target.starts_with("tel:")
        || target.starts_with("data:")
        || target.starts_with("javascript:")
    {
        return None;
    }
    let clean = target
        .split('#')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("")
        .trim();
    if clean.is_empty() {
        return None;
    }

    let resolved = resolve_repo_path(source_rel_path, clean);
    Some((clean.to_owned(), resolved))
}

fn resolve_repo_path(source_rel_path: &str, target: &str) -> String {
    let normalized_target = target.replace('\\', "/");
    let norm_src = source_rel_path.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    if let Some(stripped) = normalized_target.strip_prefix('/') {
        for seg in stripped.split('/') {
            apply_path_segment(&mut parts, seg);
        }
    } else {
        if let Some((dir, _)) = norm_src.rsplit_once('/') {
            for seg in dir.split('/') {
                apply_path_segment(&mut parts, seg);
            }
        }
        for seg in normalized_target.split('/') {
            apply_path_segment(&mut parts, seg);
        }
    }
    parts.join("/")
}

fn apply_path_segment<'a>(parts: &mut Vec<&'a str>, seg: &'a str) {
    match seg {
        "" | "." => {}
        ".." => {
            parts.pop();
        }
        other => parts.push(other),
    }
}

fn emit_text_inline_facts(rel_path: &str, line_no: i64, raw_line: &str, facts: &mut FactSink<'_>) {
    if facts.wants(REL_TEXT_CODE_SPAN) {
        for span in extract_inline_code_spans(raw_line) {
            facts.push(REL_TEXT_CODE_SPAN, || {
                vec![
                    RawValue::str(rel_path),
                    RawValue::int(line_no),
                    RawValue::str(span),
                ]
            });
        }
    }
}

#[derive(Default)]
struct ProseMask {
    bytes: Vec<bool>,
    offset: usize,
}

impl ProseMask {
    fn next_line(&mut self, lines: &[&str]) -> &mut [bool] {
        let line = lines[0];
        if self.offset >= self.bytes.len() {
            self.offset = 0;
            self.bytes.clear();
            let (depth, trimmed) = quote_content(line);
            // Backticks can close after a soft break, but never in the next block.
            let mut block = Cow::Borrowed(line);
            if line.contains('`') && !trimmed.starts_with('#') && !is_structural_break(trimmed) {
                let more = lines[1..]
                    .iter()
                    .take_while(|next| is_soft_break(next, depth))
                    .count();
                if more > 0 {
                    block = Cow::Owned(lines[..=more].join("\n"));
                }
            }
            self.bytes.resize(block.len(), false);
            for_code_span(&block, true, |range| self.bytes[range].fill(true));
        }
        let start = self.offset;
        self.offset += line.len() + 1;
        &mut self.bytes[start..start + line.len()]
    }
}

fn quote_content(line: &str) -> (usize, &str) {
    let mut depth = 0;
    let mut text = line.trim_start();
    while let Some(rest) = text.strip_prefix('>') {
        depth += 1;
        text = rest.trim_start();
    }
    (depth, text)
}

fn in_quoted_fence(line: &str, fence: &mut Option<(usize, char, usize)>) -> bool {
    if !line.starts_with('>') {
        *fence = None;
        return false;
    }
    let (depth, text) = quote_content(line);
    if let Some((level, marker, length)) = *fence {
        if depth >= level {
            if depth == level && is_closing_fence(text, marker, length) {
                *fence = None;
            }
            return true;
        }
        *fence = None;
    }
    *fence = parse_opening_fence(text).map(|(marker, len, _)| (depth, marker, len));
    fence.is_some()
}

fn is_soft_break(line: &str, depth: usize) -> bool {
    let (next_depth, t) = quote_content(line);
    let digits = t.trim_start_matches(|c: char| c.is_ascii_digit());
    let after_marker = if digits.len() < t.len() {
        digits.strip_prefix(['.', ')'])
    } else {
        t.strip_prefix(['-', '+', '*'])
    };
    !t.is_empty()
        && next_depth == depth
        && !t.starts_with('#')
        && !after_marker.is_some_and(|s| s.starts_with([' ', '\t']))
        && !is_structural_break(t)
        && !is_reference_definition(t)
        && parse_opening_fence(t).is_none()
}

fn extract_text_prose_spans<'a>(line: &'a str, mask: &mut [bool]) -> Vec<(usize, &'a str)> {
    let (_, trimmed) = quote_content(line);
    if trimmed.is_empty() || is_reference_definition(trimmed) || is_thematic_break(trimmed) {
        return Vec::new();
    }

    let prefix = line.len() - trimmed.len();
    mask[..prefix].fill(true);
    mask_markdown_structure(trimmed, &mut mask[prefix..]);
    mask_markdown_links(line, mask);
    mask_html_markup(line, mask);
    mask_markdown_emphasis(line, mask);

    let mut spans = Vec::new();
    let mut start: Option<(usize, usize)> = None;
    // Masks use byte offsets. Report columns in source characters, including hidden markup.
    for (column, (i, ch)) in line.char_indices().enumerate() {
        let escape = !mask[i]
            && ch == '\\'
            && line
                .as_bytes()
                .get(i + 1)
                .is_some_and(u8::is_ascii_punctuation);
        if escape {
            mask[i..i + 2].fill(true);
        } else if !mask[i] && ch == '&' {
            if let Some(end) = find_html_entity_end(line, i) {
                mask[i..end].fill(true);
            }
        }
        if mask[i] {
            if let Some((col, offset)) = start.take() {
                spans.push((col, line[offset..i].trim_end()));
            }
            if escape {
                // Escaped punctuation is visible, unlike its escape character.
                spans.push((column + 2, &line[i + 1..i + 2]));
            }
        } else if start.is_none() && !ch.is_whitespace() {
            start = Some((column + 1, i));
        }
    }
    if let Some((col, offset)) = start {
        spans.push((col, line[offset..].trim_end()));
    }
    spans
}

fn is_reference_definition(trimmed: &str) -> bool {
    trimmed
        .strip_prefix('[')
        .and_then(|tail| tail.split_once("]:"))
        .is_some_and(|(label, _)| !label.is_empty() && !label.contains(['[', ']']))
}

fn is_thematic_break(trimmed: &str) -> bool {
    let Some(marker @ ('-' | '*' | '_')) = trimmed.chars().next() else {
        return false;
    };
    let mut count = 0;
    for ch in trimmed.chars().filter(|ch| !ch.is_whitespace()) {
        if ch != marker {
            return false;
        }
        count += 1;
    }
    count >= 3
}

fn is_escaped(line: &str, byte_index: usize) -> bool {
    let mut backslashes = 0usize;
    let mut i = byte_index;
    while i > 0 && line.as_bytes()[i - 1] == b'\\' {
        backslashes += 1;
        i -= 1;
    }
    backslashes % 2 == 1
}

fn mask_markdown_structure(line: &str, mask: &mut [bool]) {
    let rest = if line.starts_with('#') {
        let rest = line.trim_start_matches('#');
        (line.len() - rest.len() <= 6).then_some(rest)
    } else if line.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        line.trim_start_matches(|c: char| c.is_ascii_digit())
            .strip_prefix(['.', ')'])
    } else {
        line.strip_prefix(['-', '+', '*'])
    };
    if let Some(rest) = rest.filter(|s| s.is_empty() || s.starts_with([' ', '\t'])) {
        mask[..line.len() - rest.len()].fill(true);
    }
}

fn mask_markdown_links(line: &str, syntax_mask: &mut [bool]) {
    let bytes = line.as_bytes();
    let mut stack: Vec<(usize, bool)> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if syntax_mask[i] || !matches!(bytes[i], b'[' | b']') || is_escaped(line, i) {
            i += 1;
            continue;
        }

        if bytes[i] == b'[' {
            let image = i > 0 && bytes[i - 1] == b'!' && !is_escaped(line, i - 1);
            stack.push((i, image));
            i += 1;
            continue;
        }

        if bytes[i] == b']' {
            let Some((open, image)) = stack.pop() else {
                i += 1;
                continue;
            };
            syntax_mask[open] = true;
            syntax_mask[i] = true;
            if image {
                if open > 0 {
                    syntax_mask[open - 1] = true;
                }
                syntax_mask[open..=i].fill(true);
            }

            if i + 1 < bytes.len() && bytes[i + 1] == b'(' {
                if let Some(paren_end) = find_link_paren_end(bytes, i + 2) {
                    syntax_mask[i + 1..=paren_end].fill(true);
                    i = paren_end + 1;
                    continue;
                }
            }

            if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                let mut ref_close = i + 2;
                while ref_close < bytes.len() {
                    if bytes[ref_close] == b']'
                        && !is_escaped(line, ref_close)
                        && !syntax_mask[ref_close]
                    {
                        break;
                    }
                    ref_close += 1;
                }
                if ref_close < bytes.len() {
                    syntax_mask[i + 1..=ref_close].fill(true);
                    i = ref_close + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
}

fn mask_html_markup(line: &str, mask: &mut [bool]) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' && !mask[i] && !is_escaped(line, i) {
            if let Some(end) = line[i + 1..].find('>').map(|offset| i + 1 + offset) {
                let inner = &line[i + 1..end];
                let is_html = inner.starts_with('/')
                    || inner.starts_with('!')
                    || inner
                        .chars()
                        .next()
                        .is_some_and(|ch| ch.is_ascii_alphabetic());
                if is_html {
                    mask[i..=end].fill(true);
                }
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
}

fn mask_markdown_emphasis(line: &str, mask: &mut [bool]) {
    let bytes = line.as_bytes();
    for marker in *b"*_~" {
        let mut pending: Option<(usize, usize)> = None;
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] != marker || mask[i] || is_escaped(line, i) {
                i += 1;
                continue;
            }
            let mut end = i;
            while end < bytes.len() && bytes[end] == marker {
                end += 1;
            }
            if marker == b'_'
                && i > 0
                && end < bytes.len()
                && bytes[i - 1].is_ascii_alphanumeric()
                && bytes[end].is_ascii_alphanumeric()
            {
                i = end;
                continue;
            }
            let before = i.checked_sub(1).map_or(b' ', |pos| bytes[pos]);
            let after = bytes.get(end).copied().unwrap_or(b' ');
            let can_close = !before.is_ascii_whitespace()
                && (!before.is_ascii_punctuation()
                    || after.is_ascii_whitespace()
                    || after.is_ascii_punctuation());
            let can_open = !after.is_ascii_whitespace()
                && (!after.is_ascii_punctuation()
                    || before.is_ascii_whitespace()
                    || before.is_ascii_punctuation());
            if let Some((open, open_end)) = pending.filter(|_| can_close) {
                mask[open..open_end].fill(true);
                mask[i..end].fill(true);
                pending = None;
            } else if can_open {
                pending = Some((i, end));
            }
            i = end;
        }
    }
}

fn find_html_entity_end(line: &str, start: usize) -> Option<usize> {
    let tail = &line[start + 1..];
    let rest = tail
        .strip_prefix('#')
        .unwrap_or(tail)
        .trim_start_matches(|c: char| c.is_ascii_alphanumeric());
    let name = &tail[..tail.len() - rest.len()];
    if !rest.starts_with(';') || name.is_empty() {
        return None;
    }
    let valid = if let Some(number) = name.strip_prefix('#') {
        // CommonMark permits up to six hexadecimal or seven decimal digits.
        if let Some(hex) = number.strip_prefix(['x', 'X']) {
            (1..=6).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            (1..=7).contains(&number.len()) && number.bytes().all(|b| b.is_ascii_digit())
        }
    } else {
        // Sorted semicolon-terminated keys from Python's html.entities.html5, without the terminator.
        static ENTITIES: std::sync::LazyLock<std::collections::HashSet<&str>> =
            std::sync::LazyLock::new(|| {
                include_str!("html-entities.txt")
                    .split_ascii_whitespace()
                    .collect()
            });
        ENTITIES.contains(name)
    };
    valid.then_some(start + name.len() + 2)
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

fn collapse_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn fnv1a_hex(s: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::ExtractAll;
    use lawgiver_core::facts::RawFact;
    use std::path::Path;

    fn extract(rel_path: &str, src: &str) -> Vec<RawFact> {
        let extractor = TextExtractor::new();
        extractor
            .extract_all(&ExtractInput {
                rel_path,
                abs_path: Path::new(rel_path),
                source: src,
                content_hash: "h",
            })
            .expect("extract")
    }

    #[test]
    fn extracts_neutral_headings_and_prose_outside_code_fences() {
        let src = "# Title\nPlain prose line.\n```\ncode fence line\n```\nInline `code_token` stays stripped.\n";
        let facts = extract("README.md", src);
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
        assert!(lines
            .iter()
            .all(|(_, text)| !text.contains("code fence line")));
    }

    #[test]
    fn visible_prose_starts_after_nested_quotes_and_block_markers() {
        let facts = extract(
            "guide.md",
            "> # Title\n> - item\n>> text\n> > 1. numbered\n> [ref]: hidden;target",
        );
        let spans: Vec<_> = facts
            .iter()
            .filter(|f| f.relation == REL_TEXT_PROSE)
            .map(|f| &f.args[1..])
            .collect();
        let span =
            |line, col, text: &str| [RawValue::int(line), RawValue::int(col), RawValue::str(text)];
        assert_eq!(
            spans,
            [
                span(1, 5, "Title"),
                span(2, 5, "item"),
                span(3, 4, "text"),
                span(4, 8, "numbered"),
            ]
        );
    }

    #[test]
    fn visible_prose_resumes_after_quoted_fences() {
        let facts = extract(
            "guide.md",
            "> ~~~\n> TODO;\n> ~~~\n> Visible;\n> ```text\n> FIXME;\nOutside.",
        );
        let spans: Vec<_> = facts
            .iter()
            .filter(|f| f.relation == REL_TEXT_PROSE)
            .map(|f| &f.args[1..])
            .collect();
        assert_eq!(
            spans,
            [
                [
                    RawValue::int(4),
                    RawValue::int(3),
                    RawValue::str("Visible;")
                ],
                [
                    RawValue::int(7),
                    RawValue::int(1),
                    RawValue::str("Outside.")
                ],
            ]
        );
    }

    #[test]
    fn visible_prose_matches_backticks_within_a_block() {
        let facts = extract(
            "guide.md",
            "Start ``TODO;\r\n`middle`\r\nend`` visible;\r\n\r\nUnmatched `TODO;\n\nKeep `this` too.\n> Start `TODO;\n> end` visible;",
        );
        let spans: Vec<_> = facts
            .iter()
            .filter(|f| f.relation == REL_TEXT_PROSE)
            .map(|f| &f.args[1..])
            .collect();
        let span =
            |line, col, text: &str| [RawValue::int(line), RawValue::int(col), RawValue::str(text)];
        assert_eq!(
            spans,
            [
                span(1, 1, "Start"),
                span(3, 7, "visible;"),
                span(5, 1, "Unmatched `TODO;"),
                span(7, 1, "Keep"),
                span(7, 13, "too."),
                span(8, 3, "Start"),
                span(9, 8, "visible;"),
            ]
        );
    }

    #[test]
    fn visible_prose_keeps_unknown_entities_and_approximation_marks() {
        let cases = [
            (
                "&CounterClockwiseContourIntegral; &notAnEntity;",
                "&notAnEntity;",
            ),
            ("&#x3b; &#00000059;", "&#00000059;"),
            ("~55 ms or ~60 ms", "~55 ms or ~60 ms"),
            ("~55/~60", "~55/~60"),
        ];
        let actual: Vec<_> = cases
            .iter()
            .map(|(src, _)| {
                extract("page.md", src)
                    .into_iter()
                    .filter(|f| f.relation == REL_TEXT_PROSE)
                    .map(|f| f.args[3].clone())
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(
            actual,
            cases.map(|(_, expected)| vec![RawValue::str(expected)])
        );
    }

    #[test]
    fn extracts_visible_source_prose_spans_at_original_columns() {
        let src = "Entity &amp; and &#59; stay; clean.\n[label; detail](https://example.com/a;b)\n[outer [inner] label](https://example.com/a;b)\nInline `code; TODO` and plain; TODO.\n[ref]: https://example.com/FIXME\nEscaped \\; punctuation.\n```\nlet x = 1;\n```\n";
        let facts = extract("docs/guide.md", src);
        let spans: Vec<(i64, i64, &str)> = facts
            .iter()
            .filter(|f| f.relation == REL_TEXT_PROSE)
            .filter_map(|f| match (f.args.get(1), f.args.get(2), f.args.get(3)) {
                (
                    Some(RawValue::Int(line)),
                    Some(RawValue::Int(column)),
                    Some(RawValue::Str(text)),
                ) => Some((*line, *column, text.as_str())),
                _ => None,
            })
            .collect();

        assert_eq!(
            spans,
            vec![
                (1, 1, "Entity"),
                (1, 14, "and"),
                (1, 24, "stay; clean."),
                (2, 2, "label; detail"),
                (3, 2, "outer"),
                (3, 9, "inner"),
                (3, 16, "label"),
                (4, 1, "Inline"),
                (4, 21, "and plain; TODO."),
                (6, 1, "Escaped"),
                (6, 10, ";"),
                (6, 12, "punctuation."),
            ]
        );
    }

    #[test]
    fn heading_links_keep_source_offsets_and_skip_inline_examples() {
        let facts = extract(
            "docs/guide.md",
            "## `\u{03bb}` [use `\u{03bb}`](./api.md#usage) and `` `x` [sample](skip.md) ``\n",
        );
        let links: Vec<_> = facts
            .iter()
            .filter(|f| f.relation == REL_TEXT_LINK)
            .collect();
        assert_eq!(links.len(), 1);
        assert_eq!(
            links[0].args,
            vec![
                RawValue::str("docs/guide.md"),
                RawValue::int(1),
                RawValue::str("use `\u{03bb}`"),
                RawValue::str("./api.md"),
                RawValue::str("docs/api.md"),
            ]
        );
    }

    #[test]
    fn extracts_frontmatter_links_code_spans_fences_sections_and_paragraphs() {
        let src = "---\nname: my-skill\nglobs:\n  - \"**/*.ts\"\n  - \"src/*.rs\"\ntags: [lint, docs]\n---\n# Setup\nSee [guide](../docs/guide.md#intro) and @scripts/check.mjs.\nRun `pnpm test` now.\n\n    ```sh\n    npm publish\n    ```\n";
        let facts = extract("skills/my-skill/SKILL.md", src);

        let fm: Vec<(&str, &str)> = facts
            .iter()
            .filter(|f| f.relation == REL_TEXT_FRONTMATTER)
            .filter_map(|f| match (f.args.get(2), f.args.get(3)) {
                (Some(RawValue::Str(k)), Some(RawValue::Str(v))) => Some((k.as_str(), v.as_str())),
                _ => None,
            })
            .collect();
        assert!(fm.contains(&("name", "my-skill")));
        assert!(fm.contains(&("globs", "**/*.ts")));
        assert!(fm.contains(&("globs", "src/*.rs")));
        assert!(fm.contains(&("tags", "lint")));
        assert!(fm.contains(&("tags", "docs")));

        let links: Vec<(&str, &str)> = facts
            .iter()
            .filter(|f| f.relation == REL_TEXT_LINK)
            .filter_map(|f| match (f.args.get(3), f.args.get(4)) {
                (Some(RawValue::Str(t)), Some(RawValue::Str(r))) => Some((t.as_str(), r.as_str())),
                _ => None,
            })
            .collect();
        assert!(links.contains(&("../docs/guide.md", "skills/docs/guide.md")));
        assert!(links.contains(&("scripts/check.mjs", "scripts/check.mjs")));

        let spans: Vec<&str> = facts
            .iter()
            .filter(|f| f.relation == REL_TEXT_CODE_SPAN)
            .filter_map(|f| match f.args.get(2) {
                Some(RawValue::Str(s)) => Some(s.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(spans, vec!["pnpm test"]);

        let fences: Vec<(i64, &str)> = facts
            .iter()
            .filter(|f| f.relation == REL_TEXT_FENCE)
            .filter_map(|f| match (f.args.get(2), f.args.get(3)) {
                (Some(RawValue::Int(indent)), Some(RawValue::Str(lang))) => {
                    Some((*indent, lang.as_str()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(fences, vec![(4, "sh")]);

        let paras: Vec<&str> = facts
            .iter()
            .filter(|f| f.relation == REL_TEXT_PARAGRAPH)
            .filter_map(|f| match f.args.get(3) {
                Some(RawValue::Str(t)) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(paras.len(), 1);
        assert!(paras[0].contains("Run `pnpm test` now."));
    }

    #[test]
    fn reports_unclosed_and_malformed_yaml_frontmatter() {
        let unclosed = "---\nname: broken\n# Heading\n";
        let facts = extract("SKILL.md", unclosed);
        assert!(facts
            .iter()
            .any(|f| f.relation == REL_TEXT_FRONTMATTER_ERROR));

        let bad_syntax = "---\n\tbad: tab\nnot a key\n---\n# Ok\n";
        let facts2 = extract("SKILL.md", bad_syntax);
        let errs: Vec<_> = facts2
            .iter()
            .filter(|f| f.relation == REL_TEXT_FRONTMATTER_ERROR)
            .collect();
        assert_eq!(errs.len(), 2);
    }
}
