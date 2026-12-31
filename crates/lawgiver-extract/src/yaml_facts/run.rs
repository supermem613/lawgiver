use lawgiver_core::extractor::FactSink;
use lawgiver_core::facts::{RawValue, REL_YAML_COMMAND, REL_YAML_COMMAND_ARG};

use crate::data_common::{emit_documents_with_fields, DataKind, SpannedNode};

#[derive(Clone, Copy)]
pub(super) enum Origin {
    Inline(usize),
    Alias(usize),
    Block,
}

impl Origin {
    pub(super) fn column(self) -> usize {
        match self {
            Self::Inline(col) | Self::Alias(col) => col,
            Self::Block => 0,
        }
    }
}

pub(super) fn emit_yaml_commands(
    source: &str,
    file: &str,
    docs: &[SpannedNode],
    origins: Vec<Origin>,
    facts: &mut FactSink<'_>,
) {
    let lines: Vec<_> = source.lines().collect();
    let mut origins = origins.into_iter();
    emit_documents_with_fields(file, docs, facts, &mut |key, path, _, node, facts| {
        if let ("run", DataKind::Str(value)) = (key, &node.kind) {
            let origin = origins.next().expect("one marker per resolved run string");
            let mut location = Location::new(&lines, node.line, origin);
            let mut segment = 0;
            scan(value, |offset, words, known| {
                let (row, col) = location.position(value, offset);
                facts.push(REL_YAML_COMMAND, || {
                    vec![
                        RawValue::str(file),
                        RawValue::str(path),
                        RawValue::int(row),
                        RawValue::int(col),
                        RawValue::int(segment),
                        RawValue::str(&words[0]),
                        RawValue::str(if known { "static" } else { "unknown" }),
                    ]
                });
                if known {
                    for (i, arg) in words[1..].iter().enumerate() {
                        facts.push(REL_YAML_COMMAND_ARG, || {
                            vec![
                                RawValue::str(file),
                                RawValue::str(path),
                                RawValue::int(segment),
                                RawValue::int(i as i64),
                                RawValue::str(arg),
                            ]
                        });
                    }
                }
                segment += 1;
            });
        }
    });
}

// Parse the resolved scalar, not the surrounding YAML. An alias points to its use site.
struct Location<'a> {
    line: i64,
    col: usize,
    block: Option<&'a [&'a str]>,
    byte: usize,
    offset: usize,
    alias: bool,
}

impl<'a> Location<'a> {
    fn new(lines: &'a [&'a str], line: i64, origin: Origin) -> Self {
        Self {
            line,
            col: origin.column(),
            block: matches!(origin, Origin::Block).then_some(lines),
            byte: 0,
            offset: 0,
            alias: matches!(origin, Origin::Alias(_)),
        }
    }

    fn position(&mut self, value: &str, offset: usize) -> (i64, i64) {
        let prefix = &value[self.offset..offset];
        if let Some(lines) = self.block {
            // YAML folding changes whitespace, but preserves non-whitespace in order.
            let mut remaining = prefix.chars().filter(|c| !c.is_whitespace()).count();
            while let Some(raw) = lines.get(self.line as usize - 1) {
                let Some(c) = raw[self.byte..].chars().next() else {
                    self.line += 1;
                    self.byte = 0;
                    self.col = 0;
                    continue;
                };
                if !c.is_whitespace() {
                    if remaining == 0 {
                        break;
                    }
                    remaining -= 1;
                }
                self.byte += c.len_utf8();
                self.col += 1;
            }
        } else if !self.alias {
            self.col += prefix.chars().count();
        }
        self.offset = offset;
        (self.line, self.col as i64 + 1)
    }
}

// Static shell subset. Stop at unsupported nesting rather than turning its contents
// (for example, a here document) into additional top-level commands.
fn scan(text: &str, mut emit: impl FnMut(usize, &[String], bool)) {
    let mut chars = text.char_indices().peekable();
    let mut words = Vec::new();
    let mut start = 0;
    let mut known = true;
    while let Some((offset, ch)) = chars.peek().copied() {
        if ch == '#' {
            while chars.next_if(|(_, c)| *c != '\n').is_some() {}
            continue;
        }
        if matches!(ch, '\n' | ';') || text[offset..].starts_with("&&") {
            chars.next();
            if ch == '&' {
                chars.next();
            }
            if !words.is_empty() {
                emit(start, &words, known);
                words.clear();
                known = true;
            }
            continue;
        }
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        if words.is_empty() {
            start = offset;
        }
        let mut word = String::new();
        let mut quote = None;
        let mut dynamic = false;
        while let Some((i, c)) = chars.peek().copied() {
            if quote.is_none() && (c.is_whitespace() || c == ';' || text[i..].starts_with("&&")) {
                break;
            }
            chars.next();
            if Some(c) == quote {
                quote = None;
            } else if quote.is_none() && matches!(c, '\'' | '"') {
                quote = Some(c);
            } else if quote != Some('\'') && c == '\\' {
                match chars.next() {
                    Some((_, '\n')) => known = false,
                    Some((_, escaped)) => {
                        if quote.is_some() && !matches!(escaped, '"' | '\\' | '$' | '`') {
                            word.push('\\');
                        }
                        word.push(escaped);
                    }
                    None => known = false,
                }
            } else {
                if (quote.is_none() && matches!(c, '<' | '>' | '(' | ')' | '|' | '&'))
                    || (quote != Some('\'') && (c == '`' || text[i..].starts_with("$(")))
                    || text[i..].starts_with("${")
                {
                    if words.is_empty() {
                        words.push("unknown".to_owned());
                    }
                    emit(start, &words, false);
                    return;
                }
                dynamic |= (quote != Some('\'') && c == '$')
                    || (quote.is_none() && matches!(c, '*' | '?' | '[' | ']' | '{' | '}'));
                word.push(c);
            }
        }
        known &= quote.is_none() && !dynamic;
        words.push(if dynamic { "unknown".into() } else { word });
    }
    if !words.is_empty() {
        emit(start, &words, known);
    }
}
