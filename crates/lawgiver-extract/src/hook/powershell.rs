use lawgiver_core::facts::{
    FactDatabase, RawFact, RawValue, REL_POWERSHELL_ARG, REL_POWERSHELL_COMMAND,
};

fn is_host(tool: &str) -> bool {
    let name = tool.rsplit(['/', '\\']).next().unwrap_or_default();
    ["pwsh", "powershell", "pwsh.exe", "powershell.exe"]
        .iter()
        .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

pub(super) fn extract_powershell_structured_facts(
    tool: &str,
    executable: &str,
    args: &[String],
    db: &mut FactDatabase,
) {
    if !is_host(executable) {
        return;
    }
    for (i, arg) in args.iter().enumerate() {
        if arg.eq_ignore_ascii_case("-file") || arg.eq_ignore_ascii_case("-f") {
            return;
        }
        if arg.eq_ignore_ascii_case("-command") || arg.eq_ignore_ascii_case("-c") {
            parse(tool, &args[i + 1..].join(" "), db);
            return;
        }
    }
}

pub(super) fn extract_powershell_facts(tool: &str, command: &str, db: &mut FactDatabase) {
    if !is_host(tool) {
        // Generic shell hooks also carry direct Verb-Noun invocations.
        let Some((verb, noun)) = command
            .split_whitespace()
            .next()
            .and_then(|s| s.split_once('-'))
        else {
            return;
        };
        if verb.is_empty()
            || noun.is_empty()
            || !verb.bytes().all(|c| c.is_ascii_alphabetic())
            || !noun.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            || !matches!(
                tool.to_ascii_lowercase().as_str(),
                "bash" | "shell" | "command" | "terminal" | "sh"
            )
        {
            return;
        }
    }
    parse(tool, command, db);
}

#[derive(Default)]
struct Segment {
    executable: Option<String>,
    args: Vec<(&'static str, String)>,
    unknown: bool,
}

impl Segment {
    fn word(&mut self, value: String, quoted: bool) {
        if self.executable.is_none() {
            self.unknown |= quoted || value.starts_with(['.', '&']) || value.is_empty();
            self.executable = Some(if self.unknown {
                "unknown".into()
            } else {
                value.to_ascii_lowercase()
            });
        } else if let Some(param) = value
            .strip_prefix('-')
            .filter(|p| !quoted && p.starts_with(|c: char| c.is_ascii_alphabetic()))
        {
            let (name, attached) = param.split_once(':').unwrap_or((param, ""));
            self.args.push(("parameter", name.to_ascii_lowercase()));
            if !attached.is_empty() {
                self.args.push(("value", attached.to_owned()));
            }
        } else {
            self.args.push(("value", value));
        }
    }

    fn emit(self, tool: &str, index: &mut i64, db: &mut FactDatabase) {
        let Some(name) = self.executable else { return };
        let seg = *index;
        *index += 1;
        db.insert_raw(&RawFact::new(
            REL_POWERSHELL_COMMAND,
            vec![
                RawValue::str(tool),
                RawValue::int(seg),
                RawValue::str(name),
                RawValue::str(if self.unknown { "unknown" } else { "static" }),
            ],
        ));
        if !self.unknown {
            for (i, (kind, value)) in self.args.into_iter().enumerate() {
                db.insert_raw(&RawFact::new(
                    REL_POWERSHELL_ARG,
                    vec![
                        RawValue::str(tool),
                        RawValue::int(seg),
                        RawValue::int(i as i64),
                        RawValue::str(kind),
                        RawValue::str(value),
                    ],
                ));
            }
        }
    }
}

fn parse(tool: &str, command: &str, db: &mut FactDatabase) {
    let mut chars = command.chars().peekable();
    let mut index = 0;
    let mut segment = Segment::default();
    while let Some(c) = chars.peek().copied() {
        if c == '#' {
            while chars.next_if(|c| !matches!(c, '\r' | '\n')).is_some() {}
        } else if c == '<' && chars.clone().nth(1) == Some('#') {
            chars.next();
            chars.next();
            loop {
                match chars.next() {
                    Some('#') if chars.next_if_eq(&'>').is_some() => break,
                    None => {
                        segment.unknown = true;
                        break;
                    }
                    _ => {}
                }
            }
        } else if matches!(c, ';' | '\n' | '\r' | '|')
            || (c == '&' && chars.clone().nth(1) == Some('&'))
        {
            chars.next();
            if matches!(c, '|' | '&') {
                chars.next_if_eq(&c);
                loop {
                    while chars.next_if(|c| c.is_whitespace()).is_some() {}
                    if chars.next_if_eq(&'#').is_none() {
                        break;
                    }
                    while chars.next_if(|c| !matches!(c, '\r' | '\n')).is_some() {}
                }
                segment.unknown |= matches!(chars.peek(), None | Some('|' | ';'));
            }
            std::mem::take(&mut segment).emit(tool, &mut index, db);
        } else if c.is_whitespace() {
            chars.next();
        } else {
            let mut word = String::new();
            let quoted = matches!(c, '\'' | '"');
            let mut quote = None;
            while let Some(ch) = chars.peek().copied() {
                if quote.is_none()
                    && (ch.is_whitespace()
                        || matches!(ch, ';' | '|')
                        || (ch == '&' && chars.clone().nth(1) == Some('&')))
                {
                    break;
                }
                chars.next();
                if Some(ch) == quote {
                    if chars.next_if_eq(&ch).is_some() {
                        word.push(ch);
                    } else {
                        quote = None;
                    }
                } else if quote.is_none() && matches!(ch, '\'' | '"') {
                    if word.starts_with('-') && word.ends_with(':') {
                        segment.word(std::mem::take(&mut word), false);
                    }
                    quote = Some(ch);
                } else if quote != Some('\'') && ch == '`' {
                    segment.unknown = true;
                    chars.next();
                } else if quote.is_none() && matches!(ch, '(' | '{' | '@') {
                    // Nested expressions and here strings can contain command separators.
                    segment.unknown = true;
                    segment.word(word, quoted);
                    segment.emit(tool, &mut index, db);
                    return;
                } else {
                    segment.unknown |= (quote != Some('\'') && ch == '$')
                        || (quote.is_none()
                            && matches!(ch, ')' | '}' | '[' | ']' | '<' | '>' | '&' | ','));
                    word.push(ch);
                }
            }
            segment.unknown |= quote.is_some();
            segment.word(word, quoted);
        }
    }
    segment.emit(tool, &mut index, db);
}
