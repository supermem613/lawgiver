use lawgiver_core::facts::{RawFact, RawValue, REL_COMMENT};

struct PendingLineBlock {
    start_line: i64,
    start_col: i64,
    last_line: i64,
    text: String,
}

fn flush_pending(
    rel_path: &str,
    pending: &mut Option<PendingLineBlock>,
    facts: &mut Vec<RawFact>,
) {
    if let Some(block) = pending.take() {
        facts.push(RawFact::new(
            REL_COMMENT,
            vec![
                RawValue::str(rel_path),
                RawValue::int(block.start_line),
                RawValue::int(block.start_col),
                RawValue::str(block.text),
            ],
        ));
    }
}

fn is_rust_doc_line_comment(text: &str) -> bool {
    text.starts_with("//!") || (text.starts_with("///") && !text.starts_with("////"))
}

/// Single-pass lexical Rust comment scanner.
/// Skips normal, byte, raw (`r#"..."#`, `br#"..."#`, `cr#"..."#`), and char literals
/// without misreading Rust lifetimes (`'a`, `'static`), and emits `comment(File, Line, Col, Text)`
/// for contiguous standalone `//` line-comment blocks, inline/doc `//` comments, and nested
/// `/* ... */` block comments.
pub(crate) fn extract_rust_comments(rel_path: &str, source: &str, facts: &mut Vec<RawFact>) {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line: i64 = 1;
    let mut col: i64 = 1;
    let mut line_has_code = false;
    let mut pending: Option<PendingLineBlock> = None;

    while i < len {
        let b = bytes[i];

        // Track newlines cleanly (including CRLF).
        if b == b'\n' {
            i += 1;
            line += 1;
            col = 1;
            line_has_code = false;
            continue;
        }

        // Line comment: `//...` (covers `//`, `///`, `//!`).
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            let start = i;
            let start_line = line;
            let start_col = col;
            i += 2;
            col += 2;
            while i < len && bytes[i] != b'\n' {
                let ch_len = utf8_char_len(bytes[i]);
                i = (i + ch_len).min(len);
                col += 1;
            }
            let text = source[start..i].trim_end_matches('\r');
            // Merge adjacent standalone non-doc `//` lines into one logical block,
            // matching multi-line `/* ... */` comments so rationale markers cover the whole block.
            if !line_has_code && !is_rust_doc_line_comment(text) {
                if let Some(block) = pending.as_mut().filter(|b| b.last_line + 1 == start_line) {
                    block.text.push('\n');
                    block.text.push_str(text);
                    block.last_line = start_line;
                } else {
                    flush_pending(rel_path, &mut pending, facts);
                    pending = Some(PendingLineBlock {
                        start_line,
                        start_col,
                        last_line: start_line,
                        text: text.to_owned(),
                    });
                }
            } else {
                flush_pending(rel_path, &mut pending, facts);
                facts.push(RawFact::new(
                    REL_COMMENT,
                    vec![
                        RawValue::str(rel_path),
                        RawValue::int(start_line),
                        RawValue::int(start_col),
                        RawValue::str(text),
                    ],
                ));
            }
            continue;
        }

        // Block comment: `/* ... */` with Rust nested block-comment depth tracking.
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            flush_pending(rel_path, &mut pending, facts);
            let start = i;
            let start_line = line;
            let start_col = col;
            let mut depth = 1usize;
            i += 2;
            col += 2;
            while i < len && depth > 0 {
                if bytes[i] == b'\n' {
                    i += 1;
                    line += 1;
                    col = 1;
                    line_has_code = false;
                } else if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                    col += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                    col += 2;
                } else {
                    let ch_len = utf8_char_len(bytes[i]);
                    i = (i + ch_len).min(len);
                    col += 1;
                }
            }
            let text = source[start..i].trim();
            facts.push(RawFact::new(
                REL_COMMENT,
                vec![
                    RawValue::str(rel_path),
                    RawValue::int(start_line),
                    RawValue::int(start_col),
                    RawValue::str(text),
                ],
            ));
            continue;
        }

        if !matches!(b, b' ' | b'\t' | b'\r') {
            flush_pending(rel_path, &mut pending, facts);
            line_has_code = true;
        }

        // Raw string literal: `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`.
        if let Some((quote_pos, hashes)) = match_raw_string_start(bytes, i) {
            let prefix_chars = quote_pos - i + 1;
            i = quote_pos + 1;
            col += prefix_chars as i64;
            while i < len {
                if bytes[i] == b'\n' {
                    i += 1;
                    line += 1;
                    col = 1;
                    line_has_code = true;
                } else if bytes[i] == b'"' && has_n_hashes(bytes, i + 1, hashes) {
                    i += 1 + hashes;
                    col += (1 + hashes) as i64;
                    break;
                } else {
                    let ch_len = utf8_char_len(bytes[i]);
                    i = (i + ch_len).min(len);
                    col += 1;
                }
            }
            continue;
        }

        // Normal, byte, or C string literal: `"..."`, `b"..."`, `c"..."`.
        if b == b'"'
            || ((b == b'b' || b == b'c')
                && i + 1 < len
                && bytes[i + 1] == b'"'
                && !is_prev_ident_byte(bytes, i))
        {
            if b != b'"' {
                i += 1;
                col += 1;
            }
            i += 1;
            col += 1;
            while i < len {
                if bytes[i] == b'\n' {
                    i += 1;
                    line += 1;
                    col = 1;
                    line_has_code = true;
                } else if bytes[i] == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        i += 2;
                        line += 1;
                        col = 1;
                        line_has_code = true;
                    } else {
                        let next_len = utf8_char_len(bytes[i + 1]);
                        i = (i + 1 + next_len).min(len);
                        col += 2;
                    }
                } else if bytes[i] == b'"' {
                    i += 1;
                    col += 1;
                    break;
                } else {
                    let ch_len = utf8_char_len(bytes[i]);
                    i = (i + ch_len).min(len);
                    col += 1;
                }
            }
            continue;
        }

        // Char or byte literal (`'a'`, `'\''`, `'\u{1234}'`, `b'x'`), avoiding lifetimes (`'a`).
        if b == b'\'' {
            if let Some((end_idx, cols_advanced)) = match_char_literal(bytes, i) {
                i = end_idx;
                col += cols_advanced;
                continue;
            }
        }

        let ch_len = utf8_char_len(b);
        i = (i + ch_len).min(len);
        col += 1;
    }

    flush_pending(rel_path, &mut pending, facts);
}

fn utf8_char_len(first_byte: u8) -> usize {
    if first_byte < 0x80 {
        1
    } else if first_byte & 0xE0 == 0xC0 {
        2
    } else if first_byte & 0xF0 == 0xE0 {
        3
    } else {
        4
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_prev_ident_byte(bytes: &[u8], idx: usize) -> bool {
    idx > 0 && is_ident_byte(bytes[idx - 1])
}

/// Checks for `r"..."`, `r#"..."#`, `br#"..."#`, or `cr#"..."#` starting at `idx`.
/// Returns `Some((quote_index, hash_count))` if matched.
fn match_raw_string_start(bytes: &[u8], idx: usize) -> Option<(usize, usize)> {
    if is_prev_ident_byte(bytes, idx) {
        return None;
    }
    let len = bytes.len();
    let r_pos = match bytes[idx] {
        b'r' => idx,
        b'b' | b'c' if idx + 1 < len && bytes[idx + 1] == b'r' => idx + 1,
        _ => return None,
    };
    let mut j = r_pos + 1;
    let mut hashes = 0usize;
    while j < len && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j < len && bytes[j] == b'"' {
        Some((j, hashes))
    } else {
        None
    }
}

fn has_n_hashes(bytes: &[u8], start: usize, hashes: usize) -> bool {
    if start + hashes > bytes.len() {
        return false;
    }
    bytes[start..start + hashes].iter().all(|&b| b == b'#')
}

/// Matches a Rust character literal starting at `idx` (`bytes[idx] == b'\''`).
/// Returns `Some((end_index_exclusive, columns_advanced))` or `None` when `'` begins a lifetime.
fn match_char_literal(bytes: &[u8], idx: usize) -> Option<(usize, i64)> {
    let len = bytes.len();
    if idx + 2 >= len {
        return None;
    }
    let next = bytes[idx + 1];
    if next == b'\\' {
        // Escape sequence inside char literal: scan up to the closing `'` on the same line.
        let mut j = idx + 2;
        let mut cols: i64 = 2;
        if j >= len || bytes[j] == b'\n' {
            return None;
        }
        // Consume the escaped character itself (handles `'\''` and `'\\'`).
        let first_len = utf8_char_len(bytes[j]);
        j = (j + first_len).min(len);
        cols += 1;
        while j < len && bytes[j] != b'\n' && cols < 16 {
            if bytes[j] == b'\'' {
                return Some((j + 1, cols + 1));
            }
            let ch_len = utf8_char_len(bytes[j]);
            j = (j + ch_len).min(len);
            cols += 1;
        }
        None
    } else if next != b'\'' && next != b'\n' {
        let ch_len = utf8_char_len(next);
        let close = idx + 1 + ch_len;
        if close < len && bytes[close] == b'\'' {
            Some((close + 1, 3))
        } else {
            None
        }
    } else {
        None
    }
}
