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
