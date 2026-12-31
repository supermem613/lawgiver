use lawgiver_core::finding::{HookDecision, Severity};
use lawgiver_core::schema::{
    validate_schema_version, LAW_SCHEMA_VERSION, LEGACY_DEFAULT_SCHEMA_VERSION,
};

use crate::ast::{Atom, Clause, CompareOp, FileSelector, LawProgram, Literal, StringPredOp, Term};
use crate::DatalogError;

/// Parses a `.dl` source file containing one or more `@law` blocks into `LawProgram` values.
pub fn parse_laws(source: &str) -> Result<Vec<LawProgram>, DatalogError> {
    let mut laws = Vec::new();
    let mut file_schema_version = LEGACY_DEFAULT_SCHEMA_VERSION;
    let mut current_header: Option<LawBuilder> = None;
    let mut body_lines: Vec<(usize, &str)> = Vec::new();

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('%') {
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix('@') {
            let (directive, value) = split_directive(rest);
            if directive == "schema" {
                let parsed = parse_schema_version_directive(value, line_no)?;
                if let Some(builder) = current_header.as_mut() {
                    builder.schema_version = parsed;
                } else {
                    file_schema_version = parsed;
                }
                continue;
            }
            if directive == "law" {
                if let Some(builder) = current_header.take() {
                    laws.push(builder.finish(&body_lines)?);
                    body_lines.clear();
                }
                if value.is_empty() {
                    return Err(DatalogError::Parse {
                        line: line_no,
                        column: 1,
                        message: "@law requires a non-empty law id".into(),
                    });
                }
                current_header = Some(LawBuilder::new(value.to_owned(), file_schema_version));
                continue;
            }

            let Some(builder) = current_header.as_mut() else {
                return Err(DatalogError::Parse {
                    line: line_no,
                    column: 1,
                    message: format!("directive @{directive} appeared before @law"),
                });
            };

            match directive {
                "severity" => {
                    builder.severity =
                        Severity::parse(value).ok_or_else(|| DatalogError::Parse {
                            line: line_no,
                            column: 1,
                            message: format!(
                            "invalid @severity `{value}`; expected error, warning, info, or shadow"
                        ),
                        })?;
                }
                "decision" => {
                    builder.decision =
                        Some(
                            HookDecision::parse(value).ok_or_else(|| DatalogError::Parse {
                                line: line_no,
                                column: 1,
                                message: format!(
                                "invalid @decision `{value}`; expected deny, ask, warn, or allow"
                            ),
                            })?,
                        );
                }
                "message" => {
                    builder.message = unquote_or_trim(value, line_no)?;
                }
                "fix" => {
                    builder.fix = Some(unquote_or_trim(value, line_no)?);
                }
                "context" => {
                    builder.context = Some(unquote_or_trim(value, line_no)?);
                }
                "lang" => {
                    if builder.lang.is_some() || value.split_whitespace().count() != 1 {
                        return Err(DatalogError::Parse {
                            line: line_no,
                            column: 1,
                            message: "use @lang once with a single language tag or `any`".into(),
                        });
                    }
                    builder.lang = Some(value.to_ascii_lowercase());
                }
                "file" => builder.files.push(parse_file_selector(value, line_no)?),
                "locked" => {
                    builder.locked = match value.trim().to_ascii_lowercase().as_str() {
                        "true" => true,
                        "false" => false,
                        other => {
                            return Err(DatalogError::Parse {
                                line: line_no,
                                column: 1,
                                message: format!(
                                    "invalid @locked `{other}`; expected true or false"
                                ),
                            });
                        }
                    };
                }
                other => {
                    return Err(DatalogError::Parse {
                        line: line_no,
                        column: 1,
                        message: format!("unknown directive @{other}"),
                    });
                }
            }
            continue;
        }

        if current_header.is_none() {
            return Err(DatalogError::Parse {
                line: line_no,
                column: 1,
                message: "expected `@law <id>` header before Datalog clauses".into(),
            });
        }
        body_lines.push((line_no, raw_line));
    }

    if let Some(builder) = current_header.take() {
        laws.push(builder.finish(&body_lines)?);
    }

    Ok(laws)
}

struct LawBuilder {
    id: String,
    schema_version: u32,
    severity: Severity,
    decision: Option<HookDecision>,
    message: String,
    fix: Option<String>,
    context: Option<String>,
    lang: Option<String>,
    files: Vec<FileSelector>,
    locked: bool,
}

impl LawBuilder {
    fn new(id: String, schema_version: u32) -> Self {
        Self {
            id,
            schema_version,
            severity: Severity::Error,
            decision: None,
            message: String::new(),
            fix: None,
            context: None,
            lang: None,
            files: Vec::new(),
            locked: false,
        }
    }

    fn finish(mut self, body_lines: &[(usize, &str)]) -> Result<LawProgram, DatalogError> {
        let joined = body_lines
            .iter()
            .map(|(_, line)| *line)
            .collect::<Vec<_>>()
            .join("\n");
        let start_line = body_lines.first().map_or(1, |(ln, _)| *ln);
        let tokens = tokenize(&joined, start_line)?;
        let clauses = ClauseParser::new(&tokens).parse_all()?;
        if clauses.is_empty() {
            return Err(DatalogError::Parse {
                line: start_line,
                column: 1,
                message: format!("law `{}` contains no Datalog clauses", self.id),
            });
        }
        let message = if self.message.is_empty() {
            format!("Law `{}` violated.", self.id)
        } else {
            self.message
        };
        self.files.sort_unstable_by(|a, b| a.key().cmp(&b.key()));
        self.files.dedup();
        Ok(LawProgram {
            id: self.id,
            schema_version: self.schema_version,
            severity: self.severity,
            decision: self.decision,
            message,
            fix: self.fix,
            context: self.context,
            lang: self.lang.filter(|lang| lang != "any"),
            files: self.files,
            locked: self.locked,
            clauses,
        })
    }
}

fn parse_file_selector(value: &str, line: usize) -> Result<FileSelector, DatalogError> {
    let invalid = |reason: &str| DatalogError::Parse {
        line,
        column: 1,
        message: format!("invalid @file: {reason}"),
    };
    let tokens = tokenize(value, line).map_err(|e| invalid(&e.to_string()))?;
    let mut tokens = tokens.into_iter();
    let Some(TokenKind::Str(pattern)) = tokens.next().map(|t| t.kind) else {
        return Err(invalid(
            "expected a quoted glob followed by optional `nocase`",
        ));
    };
    let nocase = match tokens.next() {
        None => false,
        Some(Token {
            kind: TokenKind::Ident(mode),
            column,
            ..
        }) if mode == "nocase"
            && value.as_bytes()[column - 2].is_ascii_whitespace()
            && tokens.next().is_none() =>
        {
            true
        }
        _ => return Err(invalid("expected only `nocase` after the quoted glob")),
    };
    FileSelector::new(pattern, nocase).map_err(|reason| invalid(&reason))
}

fn parse_schema_version_directive(value: &str, line: usize) -> Result<u32, DatalogError> {
    let trimmed = value.trim();
    let parsed: u32 = trimmed.parse().map_err(|_| DatalogError::Parse {
        line,
        column: 1,
        message: format!(
            "invalid @schema `{trimmed}`; expected a positive integer (e.g. `@schema 1`)"
        ),
    })?;
    validate_schema_version("law", parsed, LAW_SCHEMA_VERSION).map_err(|message| {
        DatalogError::Parse {
            line,
            column: 1,
            message,
        }
    })?;
    Ok(parsed)
}

fn split_directive(rest: &str) -> (&str, &str) {
    match rest.find(char::is_whitespace) {
        Some(pos) => (&rest[..pos], rest[pos..].trim()),
        None => (rest.trim(), ""),
    }
}

fn unquote_or_trim(value: &str, line: usize) -> Result<String, DatalogError> {
    let trimmed = value.trim();
    if let Some(inner) = trimmed.strip_prefix('"') {
        let Some(content) = inner.strip_suffix('"') else {
            return Err(DatalogError::Parse {
                line,
                column: 1,
                message: "unterminated string literal in directive".into(),
            });
        };
        unescape_string(content, line, 1)
    } else {
        Ok(trimmed.to_owned())
    }
}

fn unescape_string(input: &str, line: usize, column: usize) -> Result<String, DatalogError> {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('u') if chars.as_str().starts_with('{') => {
                    chars.next();
                    let rest = chars.as_str();
                    let Some(end) = rest.find('}') else {
                        return Err(DatalogError::Parse {
                            line,
                            column,
                            message: "unterminated \\u{...} unicode escape in string literal"
                                .into(),
                        });
                    };
                    let hex = &rest[..end];
                    let code = u32::from_str_radix(hex, 16)
                        .ok()
                        .and_then(char::from_u32)
                        .ok_or_else(|| DatalogError::Parse {
                            line,
                            column,
                            message: format!("invalid unicode scalar escape \\u{{{hex}}}"),
                        })?;
                    out.push(code);
                    chars = rest[end + 1..].chars();
                }
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => {
                    return Err(DatalogError::Parse {
                        line,
                        column,
                        message: "dangling escape at end of string literal".into(),
                    });
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Ident(String),
    Str(String),
    Int(i64),
    LParen,
    RParen,
    Comma,
    Dot,
    Bang,
    Implies,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    line: usize,
    column: usize,
}

fn tokenize(input: &str, base_line: usize) -> Result<Vec<Token>, DatalogError> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut line = base_line;
    let mut col = 1usize;

    while i < bytes.len() {
        let ch = bytes[i] as char;
        if ch == '\n' {
            i += 1;
            line += 1;
            col = 1;
            continue;
        }
        if ch.is_ascii_whitespace() {
            i += 1;
            col += 1;
            continue;
        }
        if ch == '%' || (ch == '/' && bytes.get(i + 1) == Some(&b'/')) {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        let start_col = col;
        match ch {
            '(' => {
                tokens.push(Token {
                    kind: TokenKind::LParen,
                    line,
                    column: start_col,
                });
                i += 1;
                col += 1;
            }
            ')' => {
                tokens.push(Token {
                    kind: TokenKind::RParen,
                    line,
                    column: start_col,
                });
                i += 1;
                col += 1;
            }
            ',' => {
                tokens.push(Token {
                    kind: TokenKind::Comma,
                    line,
                    column: start_col,
                });
                i += 1;
                col += 1;
            }
            '.' => {
                tokens.push(Token {
                    kind: TokenKind::Dot,
                    line,
                    column: start_col,
                });
                i += 1;
                col += 1;
            }
            ':' if bytes.get(i + 1) == Some(&b'-') => {
                tokens.push(Token {
                    kind: TokenKind::Implies,
                    line,
                    column: start_col,
                });
                i += 2;
                col += 2;
            }
            '!' if bytes.get(i + 1) == Some(&b'=') => {
                tokens.push(Token {
                    kind: TokenKind::Ne,
                    line,
                    column: start_col,
                });
                i += 2;
                col += 2;
            }
            '!' => {
                tokens.push(Token {
                    kind: TokenKind::Bang,
                    line,
                    column: start_col,
                });
                i += 1;
                col += 1;
            }
            '=' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    i += 2;
                    col += 2;
                } else {
                    i += 1;
                    col += 1;
                }
                tokens.push(Token {
                    kind: TokenKind::Eq,
                    line,
                    column: start_col,
                });
            }
            '<' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    tokens.push(Token {
                        kind: TokenKind::Le,
                        line,
                        column: start_col,
                    });
                    i += 2;
                    col += 2;
                } else {
                    tokens.push(Token {
                        kind: TokenKind::Lt,
                        line,
                        column: start_col,
                    });
                    i += 1;
                    col += 1;
                }
            }
            '>' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    tokens.push(Token {
                        kind: TokenKind::Ge,
                        line,
                        column: start_col,
                    });
                    i += 2;
                    col += 2;
                } else {
                    tokens.push(Token {
                        kind: TokenKind::Gt,
                        line,
                        column: start_col,
                    });
                    i += 1;
                    col += 1;
                }
            }
            '"' => {
                i += 1;
                col += 1;
                let start = i;
                let mut escaped = false;
                while i < bytes.len() {
                    let b = bytes[i];
                    if escaped {
                        escaped = false;
                        i += 1;
                        col += 1;
                        continue;
                    }
                    if b == b'\\' {
                        escaped = true;
                        i += 1;
                        col += 1;
                        continue;
                    }
                    if b == b'"' {
                        break;
                    }
                    if b == b'\n' {
                        return Err(DatalogError::Parse {
                            line,
                            column: start_col,
                            message: "unterminated string literal".into(),
                        });
                    }
                    i += 1;
                    col += 1;
                }
                if i >= bytes.len() || bytes[i] != b'"' {
                    return Err(DatalogError::Parse {
                        line,
                        column: start_col,
                        message: "unterminated string literal".into(),
                    });
                }
                let raw = &input[start..i];
                let unescaped = unescape_string(raw, line, start_col)?;
                tokens.push(Token {
                    kind: TokenKind::Str(unescaped),
                    line,
                    column: start_col,
                });
                i += 1;
                col += 1;
            }
            '-' | '0'..='9' => {
                let start = i;
                if ch == '-' {
                    i += 1;
                    col += 1;
                }
                let digits_start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                    col += 1;
                }
                if i == digits_start {
                    return Err(DatalogError::Parse {
                        line,
                        column: start_col,
                        message: "unexpected `-` without digits".into(),
                    });
                }
                let num: i64 = input[start..i].parse().map_err(|err| DatalogError::Parse {
                    line,
                    column: start_col,
                    message: format!("invalid integer literal: {err}"),
                })?;
                tokens.push(Token {
                    kind: TokenKind::Int(num),
                    line,
                    column: start_col,
                });
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
                {
                    i += 1;
                    col += 1;
                }
                tokens.push(Token {
                    kind: TokenKind::Ident(input[start..i].to_owned()),
                    line,
                    column: start_col,
                });
            }
            other => {
                return Err(DatalogError::Parse {
                    line,
                    column: start_col,
                    message: format!("unexpected character `{other}`"),
                });
            }
        }
    }

    Ok(tokens)
}

struct ClauseParser<'a> {
    tokens: &'a [Token],
    pos: usize,
}

impl<'a> ClauseParser<'a> {
    fn new(tokens: &'a [Token]) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn peek_offset(&self, offset: usize) -> Option<&'a Token> {
        self.tokens.get(self.pos + offset)
    }

    fn bump(&mut self) -> Option<&'a Token> {
        let tok = self.tokens.get(self.pos);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn parse_all(&mut self) -> Result<Vec<Clause>, DatalogError> {
        let mut clauses = Vec::new();
        while self.peek().is_some() {
            clauses.push(self.parse_clause()?);
        }
        Ok(clauses)
    }

    fn parse_clause(&mut self) -> Result<Clause, DatalogError> {
        let head = self.parse_atom()?;
        let mut body = Vec::new();
        if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Implies)) {
            self.bump();
            loop {
                body.push(self.parse_literal()?);
                if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
                    self.bump();
                    continue;
                }
                break;
            }
        }
        match self.bump() {
            Some(Token {
                kind: TokenKind::Dot,
                ..
            }) => Ok(Clause { head, body }),
            Some(tok) => Err(DatalogError::Parse {
                line: tok.line,
                column: tok.column,
                message: format!("expected `.` at end of clause, found `{:?}`", tok.kind),
            }),
            None => Err(DatalogError::Parse {
                line: 1,
                column: 1,
                message: "unexpected end of input; expected `.`".into(),
            }),
        }
    }

    fn parse_literal(&mut self) -> Result<Literal, DatalogError> {
        let negated = match self.peek() {
            Some(Token {
                kind: TokenKind::Bang,
                ..
            }) => {
                self.bump();
                true
            }
            Some(Token {
                kind: TokenKind::Ident(s),
                ..
            }) if s == "not" => {
                self.bump();
                true
            }
            _ => false,
        };

        if !negated && self.is_comparison_start() {
            let left = self.parse_term()?;
            let op_tok = self.bump().ok_or_else(|| DatalogError::Parse {
                line: 1,
                column: 1,
                message: "expected comparison operator".into(),
            })?;
            let op = match op_tok.kind {
                TokenKind::Eq => CompareOp::Eq,
                TokenKind::Ne => CompareOp::Ne,
                TokenKind::Lt => CompareOp::Lt,
                TokenKind::Le => CompareOp::Le,
                TokenKind::Gt => CompareOp::Gt,
                TokenKind::Ge => CompareOp::Ge,
                _ => {
                    return Err(DatalogError::Parse {
                        line: op_tok.line,
                        column: op_tok.column,
                        message: "expected comparison operator".into(),
                    });
                }
            };
            let right = self.parse_term()?;
            return Ok(Literal::Compare { op, left, right });
        }

        let atom = self.parse_atom()?;
        if atom.predicate == "concat" {
            if negated {
                return Err(DatalogError::Parse {
                    line: 1,
                    column: 1,
                    message: "built-in predicate `concat` cannot be negated".into(),
                });
            }
            if atom.terms.len() < 3 {
                return Err(DatalogError::Parse {
                    line: 1,
                    column: 1,
                    message: format!(
                        "built-in predicate `concat` expects at least 3 arguments (parts..., out), found {}",
                        atom.terms.len()
                    ),
                });
            }
            let mut terms = atom.terms;
            let out = terms.pop().expect("concat out");
            return Ok(Literal::Concat { parts: terms, out });
        }
        if atom.predicate == "resolve_path" {
            if negated {
                return Err(DatalogError::Parse {
                    line: 1,
                    column: 1,
                    message: "built-in predicate `resolve_path` cannot be negated".into(),
                });
            }
            if atom.terms.len() != 3 {
                return Err(DatalogError::Parse {
                    line: 1,
                    column: 1,
                    message: format!(
                        "built-in predicate `resolve_path` expects 3 arguments (base_file, rel_path, out), found {}",
                        atom.terms.len()
                    ),
                });
            }
            let mut iter = atom.terms.into_iter();
            let base = iter.next().expect("resolve_path base");
            let rel = iter.next().expect("resolve_path rel");
            let out = iter.next().expect("resolve_path out");
            return Ok(Literal::ResolvePath { base, rel, out });
        }
        if let Some(op) = builtin_string_op(&atom.predicate) {
            if atom.terms.len() != 2 {
                return Err(DatalogError::Parse {
                    line: 1,
                    column: 1,
                    message: format!(
                        "built-in predicate `{}` expects 2 arguments, found {}",
                        atom.predicate,
                        atom.terms.len()
                    ),
                });
            }
            let mut iter = atom.terms.into_iter();
            let left = iter.next().expect("left arg");
            let right = iter.next().expect("right arg");
            return Ok(Literal::StringPred {
                negated,
                op,
                left,
                right,
            });
        }

        if negated {
            Ok(Literal::Neg(atom))
        } else {
            Ok(Literal::Pos(atom))
        }
    }

    fn is_comparison_start(&self) -> bool {
        matches!(
            self.peek_offset(1).map(|t| &t.kind),
            Some(
                TokenKind::Eq
                    | TokenKind::Ne
                    | TokenKind::Lt
                    | TokenKind::Le
                    | TokenKind::Gt
                    | TokenKind::Ge
            )
        )
    }

    fn parse_atom(&mut self) -> Result<Atom, DatalogError> {
        let pred_tok = self.bump().ok_or_else(|| DatalogError::Parse {
            line: 1,
            column: 1,
            message: "expected predicate identifier".into(),
        })?;
        let predicate = match &pred_tok.kind {
            TokenKind::Ident(name) => name.clone(),
            other => {
                return Err(DatalogError::Parse {
                    line: pred_tok.line,
                    column: pred_tok.column,
                    message: format!("expected predicate identifier, found `{other:?}`"),
                });
            }
        };

        match self.bump() {
            Some(Token {
                kind: TokenKind::LParen,
                ..
            }) => {}
            Some(tok) => {
                return Err(DatalogError::Parse {
                    line: tok.line,
                    column: tok.column,
                    message: format!("expected `(` after `{predicate}`"),
                });
            }
            None => {
                return Err(DatalogError::Parse {
                    line: pred_tok.line,
                    column: pred_tok.column,
                    message: format!("expected `(` after `{predicate}`"),
                });
            }
        }

        let mut terms = Vec::new();
        if !matches!(self.peek().map(|t| &t.kind), Some(TokenKind::RParen)) {
            loop {
                terms.push(self.parse_term()?);
                if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
                    self.bump();
                    continue;
                }
                break;
            }
        }

        match self.bump() {
            Some(Token {
                kind: TokenKind::RParen,
                ..
            }) => Ok(Atom { predicate, terms }),
            Some(tok) => Err(DatalogError::Parse {
                line: tok.line,
                column: tok.column,
                message: format!("expected `)` closing `{predicate}`"),
            }),
            None => Err(DatalogError::Parse {
                line: pred_tok.line,
                column: pred_tok.column,
                message: format!("unterminated argument list for `{predicate}`"),
            }),
        }
    }

    fn parse_term(&mut self) -> Result<Term, DatalogError> {
        let tok = self.bump().ok_or_else(|| DatalogError::Parse {
            line: 1,
            column: 1,
            message: "expected term".into(),
        })?;
        match &tok.kind {
            TokenKind::Str(s) => Ok(Term::Str(s.clone())),
            TokenKind::Int(n) => Ok(Term::Int(*n)),
            TokenKind::Ident(name) => {
                if name == "_" {
                    Ok(Term::Wildcard)
                } else if name == "true" {
                    Ok(Term::Bool(true))
                } else if name == "false" {
                    Ok(Term::Bool(false))
                } else if name
                    .chars()
                    .next()
                    .is_some_and(|ch| ch.is_ascii_uppercase() || ch == '_')
                {
                    Ok(Term::Var(name.clone()))
                } else {
                    Ok(Term::Str(name.clone()))
                }
            }
            other => Err(DatalogError::Parse {
                line: tok.line,
                column: tok.column,
                message: format!("expected term, found `{other:?}`"),
            }),
        }
    }
}

fn builtin_string_op(predicate: &str) -> Option<StringPredOp> {
    match predicate {
        "contains" => Some(StringPredOp::Contains),
        "contains_ci" => Some(StringPredOp::ContainsCi),
        "starts_with" => Some(StringPredOp::StartsWith),
        "ends_with" => Some(StringPredOp::EndsWith),
        "matches" => Some(StringPredOp::Matches),
        "glob_match" => Some(StringPredOp::GlobMatch),
        "ancestor_has" => Some(StringPredOp::AncestorHas),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_file_selectors_and_missing_or_repeated_language() {
        for directive in [
            "@lang",
            "@lang typo\n@lang any",
            "@file *.md",
            "@file \"\"",
            "@file \"*.md\" insensitive",
            "@file \"*.md\" nocase nocase",
            "@file \"*.md\"nocase",
            "@file \"[abc\"",
            "@file \"{a,b\"",
            "@file \"/absolute\"",
            "@file \"../outside\"",
            "@file \"docs/\"",
        ] {
            let src = format!("@law test/bad\n{directive}\nviolation(F,1,1) :- repo_file(F).");
            let err = parse_laws(&src).expect_err(directive).to_string();
            assert!(
                err.contains(directive.split_whitespace().next().unwrap()) && err.contains("line "),
                "{err}"
            );
        }
    }

    #[test]
    fn parses_multi_law_file_with_directives_and_builtins() {
        let src = r#"
@law core/no-lint-suppression
@severity error
@message "Inline lint suppression is not allowed."
@fix "Remove suppression."
@lang any
@locked true

violation(File, Line, Col, Text) :-
    suppression(File, Line, Col, Text),
    !starts_with(File, "vendor/").

@law text/no-todo
@severity warning
@message "No TODO markers."

violation(File, Line, Col, Text) :-
    comment(File, Line, Col, Text),
    contains_ci(Text, "todo").
"#;
        let laws = parse_laws(src).expect("parse laws");
        assert_eq!(laws.len(), 2);
        assert_eq!(laws[0].id, "core/no-lint-suppression");
        assert!(laws[0].locked);
        assert_eq!(laws[0].clauses.len(), 1);
        assert_eq!(laws[1].id, "text/no-todo");
        assert_eq!(laws[1].severity, Severity::Warning);
    }

    #[test]
    fn decodes_unicode_escapes_and_rejects_removed_inline_test_directives() {
        let src = r#"
@law text/no-dash
@severity warning
@message "No em-dash \u{2014} or rocket \u{1F680}."

violation(F, L, 1, Text) :-
    text_line(F, L, _, Text),
    contains(Text, "\u{2014}").
"#;
        let laws = parse_laws(src).expect("parse unicode escapes");
        assert_eq!(laws[0].message, "No em-dash \u{2014} or rocket \u{1F680}.");

        let legacy = r#"
@law demo/legacy
@fail src/a.rs "bad()"
violation(F, L, C, Callee) :- call(F, L, C, Callee, false).
"#;
        let err = parse_laws(legacy).expect_err("removed @fail directive must fail parse");
        assert!(err.to_string().contains("unknown directive @fail"));
    }

    #[test]
    fn parses_context_directive_and_ancestor_has_without_breaking_semantic_hash() {
        let base = r#"
@law hooks/marker-gate
@severity error
@message "Blocked in marker repo."
@lang hook

violation("<hook>", 1, 1, Dir) :-
    hook_target_dir(_, Dir),
    ancestor_has(Dir, ".sd/meta.json").
"#;
        let with_ctx = r#"
@law hooks/marker-gate
@severity error
@message "Blocked in marker repo."
@fix "Use the wrapper CLI."
@context "Hidden model guidance for retry."
@lang hook

violation("<hook>", 1, 1, Dir) :-
    hook_target_dir(_, Dir),
    ancestor_has(Dir, ".sd/meta.json").
"#;
        let l1 = parse_laws(base).expect("parse base");
        let l2 = parse_laws(with_ctx).expect("parse context");
        assert_eq!(l1[0].context, None);
        assert_eq!(
            l2[0].context.as_deref(),
            Some("Hidden model guidance for retry.")
        );
        assert_eq!(
            crate::canonical::semantic_hash(&l1[0]),
            crate::canonical::semantic_hash(&l2[0]),
            "@context must not alter canonical semantic hash"
        );
    }

    #[test]
    fn parses_file_and_law_schema_directives_and_rejects_unsupported_versions() {
        let omitted = r#"
@law demo/omitted
violation(F, L, C, Callee) :- call(F, L, C, Callee, false).
"#;
        let file_level = r#"
@schema 1
@law demo/omitted
violation(F, L, C, Callee) :- call(F, L, C, Callee, false).
@law demo/second
violation(F, L, C, Callee) :- call(F, L, C, Callee, false).
"#;
        let per_law = r#"
@law demo/omitted
@schema 1
violation(F, L, C, Callee) :- call(F, L, C, Callee, false).
"#;
        let a = parse_laws(omitted).expect("parse omitted");
        let b = parse_laws(file_level).expect("parse file-level");
        let c = parse_laws(per_law).expect("parse per-law");
        assert_eq!(a[0].schema_version, 1);
        assert_eq!(b[0].schema_version, 1);
        assert_eq!(b[1].schema_version, 1);
        assert_eq!(c[0].schema_version, 1);
        assert_eq!(
            crate::canonical::semantic_hash(&a[0]),
            crate::canonical::semantic_hash(&b[0]),
            "explicit @schema 1 must preserve canonical semantic hash"
        );
        assert_eq!(
            crate::canonical::semantic_hash(&a[0]),
            crate::canonical::semantic_hash(&c[0])
        );

        let zero = "@schema 0\n@law demo/z\nviolation(F, L, C, X) :- call(F, L, C, X, false).\n";
        let err_zero = parse_laws(zero).expect_err("@schema 0 must fail");
        assert!(err_zero.to_string().contains("version 0"));

        let future = "@schema 2\n@law demo/f\nviolation(F, L, C, X) :- call(F, L, C, X, false).\n";
        let err_future = parse_laws(future).expect_err("@schema 2 must fail");
        assert!(err_future.to_string().contains("upgrade lawgiver"));

        let bad_val =
            "@law demo/b\n@schema v1\nviolation(F, L, C, X) :- call(F, L, C, X, false).\n";
        let err_bad = parse_laws(bad_val).expect_err("non-numeric @schema must fail");
        assert!(err_bad.to_string().contains("invalid @schema"));
    }
}
