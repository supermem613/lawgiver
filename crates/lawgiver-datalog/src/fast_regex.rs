use std::sync::{Arc, OnceLock};

use regex::Regex;

use crate::DatalogError;

/// Maximum expanded literal branches allowed for fast-path matching before falling back to
/// `regex::Regex` to prevent combinatorial blowup on deeply nested alternations.
const MAX_EXPANDED_BRANCHES: usize = 64;

/// Longest pattern whose build may wait for its first match. Without counted repetition, 256 bytes
/// of `\w`, the largest class, still built inside the 10 MiB limit of `Regex::new`, and 512 bytes
/// did not. Longer patterns build at once so that a law reports the size error when it loads.
const MAX_DEFERRED_PATTERN_LEN: usize = 160;

/// Compiled matcher for Datalog `matches(Text, Pattern)` predicates.
///
/// Recognizes strictly well-formed literal exact, prefix, suffix, contains, and delimited
/// alternation patterns and evaluates them directly with slice operations, avoiding both
/// `Regex::new` compilation cost and regex engine overhead while falling back to `regex::Regex`
/// for any general or invalid pattern.
#[derive(Debug, Clone)]
pub(crate) enum CompiledRegex {
    ExactAny(Vec<String>),
    PrefixAny(Vec<String>),
    SuffixAny(Vec<String>),
    ContainsAny(Vec<String>),
    PrefixOrDelim {
        prefixes: Vec<String>,
        delims: Vec<String>,
    },
    SuffixOrDelim {
        suffixes: Vec<String>,
        delims: Vec<String>,
        disallow_newline_prefix: bool,
    },
    StartsOrAfterDelim {
        needles: Vec<String>,
        delim_prefixed: Vec<String>,
    },
    DelimTokenAny {
        tokens: Vec<String>,
        delim: String,
    },
    AnyOf(Vec<CompiledRegex>),
    Full(Arc<LazyRegex>),
}

/// A valid pattern whose regex is built on first use. Building costs about ten times a syntax check,
/// and a hook call reaches only some of the patterns in its laws.
#[derive(Debug)]
pub(crate) struct LazyRegex {
    pattern: String,
    built: OnceLock<Regex>,
}

impl LazyRegex {
    fn new(pattern: &str) -> Result<Self, regex::Error> {
        let deferred = pattern.len() <= MAX_DEFERRED_PATTERN_LEN
            && !pattern.contains('{')
            && regex_syntax::parse(pattern).is_ok();
        let built = if deferred {
            OnceLock::new()
        } else {
            OnceLock::from(Regex::new(pattern)?)
        };
        Ok(Self {
            pattern: pattern.to_owned(),
            built,
        })
    }

    fn get(&self) -> &Regex {
        self.built.get_or_init(|| {
            Regex::new(&self.pattern).expect("syntax and size were checked when the law loaded")
        })
    }
}

impl CompiledRegex {
    pub(crate) fn compile(pattern: &str) -> Result<Self, DatalogError> {
        if let Some(fast) = try_compile_fast(pattern) {
            return Ok(fast);
        }
        let compiled = LazyRegex::new(pattern).map_err(|err| DatalogError::InvalidRegex {
            pattern: pattern.to_owned(),
            message: err.to_string(),
        })?;
        Ok(Self::Full(Arc::new(compiled)))
    }

    #[inline]
    pub(crate) fn is_match(&self, haystack: &str) -> bool {
        match self {
            Self::ExactAny(lits) => lits.iter().any(|l| haystack == l),
            Self::PrefixAny(lits) => lits.iter().any(|l| haystack.starts_with(l.as_str())),
            Self::SuffixAny(lits) => lits.iter().any(|l| haystack.ends_with(l.as_str())),
            Self::ContainsAny(lits) => lits.iter().any(|l| haystack.contains(l.as_str())),
            Self::PrefixOrDelim { prefixes, delims } => prefixes.iter().any(|p| {
                haystack.strip_prefix(p.as_str()).is_some_and(|rest| {
                    rest.is_empty() || delims.iter().any(|d| rest.starts_with(d.as_str()))
                })
            }),
            Self::SuffixOrDelim {
                suffixes,
                delims,
                disallow_newline_prefix,
            } => suffixes.iter().any(|s| {
                haystack.strip_suffix(s.as_str()).is_some_and(|left| {
                    if *disallow_newline_prefix && left.contains('\n') {
                        return false;
                    }
                    left.is_empty() || delims.iter().any(|d| left.ends_with(d.as_str()))
                })
            }),
            Self::StartsOrAfterDelim {
                needles,
                delim_prefixed,
            } => {
                needles.iter().any(|n| haystack.starts_with(n.as_str()))
                    || delim_prefixed
                        .iter()
                        .any(|dn| haystack.contains(dn.as_str()))
            }
            Self::DelimTokenAny { tokens, delim } => haystack
                .split(delim.as_str())
                .any(|tok| tokens.iter().any(|t| tok == t)),
            Self::AnyOf(branches) => branches.iter().any(|b| b.is_match(haystack)),
            Self::Full(re) => re.get().is_match(haystack),
        }
    }
}

fn try_compile_fast(pattern: &str) -> Option<CompiledRegex> {
    if pattern.is_empty() {
        return Some(CompiledRegex::ContainsAny(vec![String::new()]));
    }

    if let Some(parts) = split_top_level_pipes(pattern) {
        if let Some(lits) = parse_literal_union(pattern) {
            return Some(CompiledRegex::ContainsAny(lits));
        }
        let mut branches = Vec::with_capacity(parts.len());
        for part in parts {
            branches.push(try_compile_fast(part)?);
        }
        return Some(CompiledRegex::AnyOf(branches));
    }

    // 1. `^(.*\.)?<U>$` — common JS/TS member-call callee pattern (`^(.*\.)?ipcMain\.handle$`).
    if let Some(rest) = pattern.strip_prefix(r"^(.*\.)?") {
        if let Some(inner) = rest.strip_suffix('$') {
            if !has_top_level_pipe(inner) {
                if let Some(suffixes) = parse_literal_union(inner) {
                    return Some(CompiledRegex::SuffixOrDelim {
                        suffixes,
                        delims: vec![".".to_owned()],
                        disallow_newline_prefix: true,
                    });
                }
            }
        }
    }

    // 2. `^<U>(<D>|$)` — anchored prefix terminated by delimiter or end of string.
    if let Some(rest) = pattern.strip_prefix('^') {
        if let Some((prefix_part, delims)) = split_trailing_delim_or_end(rest) {
            if !has_top_level_pipe(prefix_part) {
                if let Some(prefixes) = parse_literal_union(prefix_part) {
                    return Some(CompiledRegex::PrefixOrDelim { prefixes, delims });
                }
            }
        }
    }

    // 3. `(^|<D>)<U>(<D>|$)` — single-delimiter token match (e.g. `(^|,)test(,|$)`).
    if let Some((start_delims, after_start)) = split_leading_start_or_delim(pattern) {
        if !has_top_level_pipe(after_start) {
            if start_delims.len() == 1 {
                let delim = &start_delims[0];
                if !delim.is_empty() {
                    if let Some((mid, end_delims)) = split_trailing_delim_or_end(after_start) {
                        if end_delims.len() == 1
                            && end_delims[0] == *delim
                            && !has_top_level_pipe(mid)
                        {
                            if let Some(tokens) = parse_literal_union(mid) {
                                if tokens.iter().all(|t| !t.contains(delim.as_str())) {
                                    return Some(CompiledRegex::DelimTokenAny {
                                        tokens,
                                        delim: delim.clone(),
                                    });
                                }
                            }
                        }
                    }
                }
            }

            // 4. `(^|<D>)<U>$` — suffix preceded by start of string or delimiter.
            if let Some(inner) = after_start.strip_suffix('$') {
                if !has_top_level_pipe(inner) {
                    if let Some(suffixes) = parse_literal_union(inner) {
                        return Some(CompiledRegex::SuffixOrDelim {
                            suffixes,
                            delims: start_delims,
                            disallow_newline_prefix: false,
                        });
                    }
                }
            }

            // 5. `(^|<D>)<U>` — needle at start of string or immediately after delimiter.
            if let Some(needles) = parse_literal_union(after_start) {
                if needles.len().saturating_mul(start_delims.len()) <= MAX_EXPANDED_BRANCHES {
                    let mut delim_prefixed = Vec::with_capacity(needles.len() * start_delims.len());
                    for d in &start_delims {
                        for n in &needles {
                            delim_prefixed.push(format!("{d}{n}"));
                        }
                    }
                    return Some(CompiledRegex::StartsOrAfterDelim {
                        needles,
                        delim_prefixed,
                    });
                }
            }
        }
    }

    // 6. `^<U>$`, `^<U>`, `<U>$`, `<U>`.
    // Anchors bind tighter than top-level `|`, so only strip `^`/`$` when no top-level `|` exists.
    if !has_top_level_pipe(pattern) {
        let has_start = pattern.starts_with('^');
        let has_end = ends_with_unescaped_dollar(pattern);
        let core = pattern.strip_prefix('^').unwrap_or(pattern);
        let core = if has_end {
            &core[..core.len() - 1]
        } else {
            core
        };
        if let Some(lits) = parse_literal_union(core) {
            return Some(match (has_start, has_end) {
                (true, true) => CompiledRegex::ExactAny(lits),
                (true, false) => CompiledRegex::PrefixAny(lits),
                (false, true) => CompiledRegex::SuffixAny(lits),
                (false, false) => CompiledRegex::ContainsAny(lits),
            });
        }
    } else if let Some(lits) = parse_literal_union(pattern) {
        return Some(CompiledRegex::ContainsAny(lits));
    }

    None
}

fn has_top_level_pipe(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut in_class = false;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 2;
                continue;
            }
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'(' if !in_class => depth += 1,
            b')' if !in_class => depth = depth.saturating_sub(1),
            b'|' if depth == 0 && !in_class => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

/// Splits `s` on unescaped top-level `|` tokens outside `(...)` and `[...]`.
/// Returns `None` if `s` has no top-level `|` or has unbalanced parens/brackets.
fn split_top_level_pipes(s: &str) -> Option<Vec<&str>> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut in_class = false;
    let mut start = 0usize;
    let mut parts = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if i + 1 >= bytes.len() {
                    return None;
                }
                i += 2;
                continue;
            }
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'(' if !in_class => depth += 1,
            b')' if !in_class => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
            }
            b'|' if depth == 0 && !in_class => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if depth != 0 || in_class || parts.is_empty() {
        return None;
    }
    parts.push(&s[start..]);
    Some(parts)
}

fn ends_with_unescaped_dollar(s: &str) -> bool {
    if !s.ends_with('$') {
        return false;
    }
    let bs = s.as_bytes();
    let mut backslashes = 0usize;
    let mut i = bs.len().saturating_sub(1);
    while i > 0 && bs[i - 1] == b'\\' {
        backslashes += 1;
        i -= 1;
    }
    backslashes.is_multiple_of(2)
}

/// Splits a leading `(^|<d1>|<d2>...)` group, returning non-empty delimiter literals and remainder.
fn split_leading_start_or_delim(s: &str) -> Option<(Vec<String>, &str)> {
    let rest = s.strip_prefix("(^|")?;
    let close = find_matching_paren(rest)?;
    let inside = &rest[..close];
    let after = &rest[close + 1..];
    if inside.is_empty() || after.is_empty() {
        return None;
    }
    let delims = parse_literal_union(inside)?;
    if delims.is_empty() || delims.iter().any(String::is_empty) {
        return None;
    }
    Some((delims, after))
}

/// Splits a trailing `(<d1>|<d2>...|$)` group, returning the prefix expression and delimiter literals.
fn split_trailing_delim_or_end(s: &str) -> Option<(&str, Vec<String>)> {
    let before_suffix = s.strip_suffix("|$)")?;
    // Scan backwards for the matching unescaped `(` of this trailing group.
    let bytes = before_suffix.as_bytes();
    let mut depth = 0usize;
    let mut open_idx = None;
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        let b = bytes[i];
        if (b == b'(' || b == b')') && is_escaped_at(bytes, i) {
            continue;
        }
        if b == b')' {
            depth += 1;
        } else if b == b'(' {
            if depth == 0 {
                open_idx = Some(i);
                break;
            }
            depth -= 1;
        }
    }
    let open = open_idx?;
    let prefix_part = &before_suffix[..open];
    let delim_part = &before_suffix[open + 1..];
    if prefix_part.is_empty() || delim_part.is_empty() {
        return None;
    }
    let delims = parse_literal_union(delim_part)?;
    if delims.is_empty() || delims.iter().any(String::is_empty) {
        return None;
    }
    Some((prefix_part, delims))
}

fn is_escaped_at(bytes: &[u8], idx: usize) -> bool {
    let mut backslashes = 0usize;
    let mut j = idx;
    while j > 0 && bytes[j - 1] == b'\\' {
        backslashes += 1;
        j -= 1;
    }
    backslashes % 2 == 1
}

fn find_matching_paren(after_open: &str) -> Option<usize> {
    let bytes = after_open.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if i + 1 >= bytes.len() {
                    return None;
                }
                i += 2;
                continue;
            }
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

/// Parses a pure literal regular expression (supporting concatenation, parenthesized alternations,
/// escaped punctuation, and optional literal groups `(foo)?`) into its exact finite set of matched
/// strings. Returns `None` on any non-literal regex syntax or branch count exceeding the cap.
fn parse_literal_union(input: &str) -> Option<Vec<String>> {
    let mut parser = LitParser { src: input, pos: 0 };
    let out = parser.parse_alt()?;
    if parser.pos != parser.src.len() {
        return None;
    }
    Some(out)
}

struct LitParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> LitParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn parse_alt(&mut self) -> Option<Vec<String>> {
        let mut branches = self.parse_concat()?;
        while self.peek() == Some(b'|') {
            self.pos += 1;
            let rhs = self.parse_concat()?;
            if branches.len() + rhs.len() > MAX_EXPANDED_BRANCHES {
                return None;
            }
            branches.extend(rhs);
        }
        Some(branches)
    }

    fn parse_concat(&mut self) -> Option<Vec<String>> {
        let mut acc = vec![String::new()];
        let mut saw_atom = false;
        while let Some(b) = self.peek() {
            match b {
                b'|' | b')' => break,
                b'(' => {
                    self.pos += 1;
                    // Reject inline flags / non-capturing / lookaround syntax `(?...)`.
                    if self.peek() == Some(b'?') {
                        return None;
                    }
                    let mut group = self.parse_alt()?;
                    if self.peek() != Some(b')') {
                        return None;
                    }
                    self.pos += 1;
                    if self.peek() == Some(b'?') {
                        self.pos += 1;
                        if group.len() + 1 > MAX_EXPANDED_BRANCHES {
                            return None;
                        }
                        group.push(String::new());
                    } else if matches!(self.peek(), Some(b'*' | b'+' | b'{')) {
                        return None;
                    }
                    acc = cartesian_concat(&acc, &group)?;
                    saw_atom = true;
                }
                b'\\' => {
                    self.pos += 1;
                    let esc_char = self.src[self.pos..].chars().next()?;
                    // Only accept escaped ASCII punctuation as pure literals; reject character
                    // classes (`\d`, `\s`, `\w`), word boundaries (`\b`), hex/unicode escapes, etc.
                    if !matches!(
                        esc_char,
                        '.' | '/'
                            | '\\'
                            | '['
                            | ']'
                            | '('
                            | ')'
                            | '$'
                            | '^'
                            | '*'
                            | '+'
                            | '?'
                            | '|'
                            | '{'
                            | '}'
                            | '-'
                            | '_'
                    ) {
                        return None;
                    }
                    self.pos += esc_char.len_utf8();
                    acc = append_atom_with_opt(self, acc, esc_char)?;
                    saw_atom = true;
                }
                b'[' => {
                    self.pos += 1;
                    let mut chars: Vec<String> = Vec::new();
                    let mut closed = false;
                    while let Some(cb) = self.peek() {
                        if cb == b']' {
                            self.pos += 1;
                            closed = true;
                            break;
                        }
                        // Reject negated classes, ranges, escapes, or nested brackets.
                        if (chars.is_empty() && cb == b'^') || matches!(cb, b'-' | b'\\' | b'[') {
                            return None;
                        }
                        let ch = self.src[self.pos..].chars().next()?;
                        self.pos += ch.len_utf8();
                        let s = ch.to_string();
                        if !chars.contains(&s) {
                            if chars.len() >= MAX_EXPANDED_BRANCHES {
                                return None;
                            }
                            chars.push(s);
                        }
                    }
                    if !closed || chars.is_empty() {
                        return None;
                    }
                    if self.peek() == Some(b'?') {
                        self.pos += 1;
                        if chars.len() + 1 > MAX_EXPANDED_BRANCHES {
                            return None;
                        }
                        chars.push(String::new());
                    } else if matches!(self.peek(), Some(b'*' | b'+' | b'{')) {
                        return None;
                    }
                    acc = cartesian_concat(&acc, &chars)?;
                    saw_atom = true;
                }
                b'.' | b'*' | b'+' | b'?' | b']' | b'{' | b'}' | b'^' | b'$' => {
                    return None;
                }
                _ => {
                    let ch = self.src[self.pos..].chars().next()?;
                    self.pos += ch.len_utf8();
                    acc = append_atom_with_opt(self, acc, ch)?;
                    saw_atom = true;
                }
            }
        }
        if !saw_atom {
            return None;
        }
        Some(acc)
    }
}

fn append_atom_with_opt(
    parser: &mut LitParser<'_>,
    mut acc: Vec<String>,
    ch: char,
) -> Option<Vec<String>> {
    match parser.peek() {
        Some(b'?') => {
            parser.pos += 1;
            if acc.len().saturating_mul(2) > MAX_EXPANDED_BRANCHES {
                return None;
            }
            let mut next = Vec::with_capacity(acc.len() * 2);
            for s in acc {
                let mut with_ch = s.clone();
                with_ch.push(ch);
                next.push(with_ch);
                next.push(s);
            }
            Some(next)
        }
        Some(b'*' | b'+' | b'{') => None,
        _ => {
            for s in &mut acc {
                s.push(ch);
            }
            Some(acc)
        }
    }
}

fn cartesian_concat(lhs: &[String], rhs: &[String]) -> Option<Vec<String>> {
    let total = lhs.len().checked_mul(rhs.len())?;
    if total > MAX_EXPANDED_BRANCHES {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    for a in lhs {
        for b in rhs {
            let mut combined = String::with_capacity(a.len() + b.len());
            combined.push_str(a);
            combined.push_str(b);
            out.push(combined);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_regex_matches_std_regex_identically() {
        let patterns = [
            r"^(common|electron-runtime|electron-mock-net-guard)$",
            r"^std::env::(var|var_os|vars|vars_os|set_var|remove_var)$",
            r"^(src|tests|windows|ui-contract|xtask|tools)/",
            r"^(windows_sys|std::os::windows)(::|$)",
            r"^(std::process::(Command|Stdio|Child)|windows_spawn::Command)(::|$)",
            r"(^|,)test(,|$)",
            r"(^|,)(unix|target_family=unix|target_os=(linux|macos|freebsd))(,|$)",
            r"(^|::)CredentialHelper(::|$)",
            r"(^|::)(Command|windows_spawn::Command)::new$",
            r"(^|/)golden_paths\.json$",
            r"(^|/)(__mocks__|test-helpers|tests|e2e)/",
            r"^(.*\.)?ipcMain\.handle$",
            r"^(electron\.)?shell\.openExternal$",
            r"(^|::|\.)(readFileSync|writeFileSync|sleep)$",
            r"(\.test\.|\.spec\.|__tests__)",
            r"/(main|mod)\.rs$",
        ];
        let samples = [
            "",
            "common",
            "common/foo",
            "std::env::var",
            "std::env::var_os",
            "std::env::var2",
            "src/main.rs",
            "xsrc/main.rs",
            "windows_sys",
            "windows_sys::Win32",
            "windows_sys_extra",
            "std::process::Command::new",
            "windows_spawn::Command",
            "test",
            "windows,test,unix",
            "mytest",
            "target_os=linux,unix",
            "target_os=windows",
            "CredentialHelper",
            "foo::CredentialHelper::bar",
            "MyCredentialHelper",
            "Command::new",
            "std::process::Command::new",
            "golden_paths.json",
            "dir/golden_paths.json",
            "not_golden_paths.json",
            "tests/foo.ts",
            "a/tests/foo.ts",
            "mytests/foo.ts",
            "ipcMain.handle",
            "electron.ipcMain.handle",
            "a\nb.ipcMain.handle",
            "shell.openExternal",
            "electron.shell.openExternal",
            "fs.readFileSync",
            "std::thread::sleep",
            "foo.test.ts",
            "src/main.rs",
            "src/mod.rs",
            "src/main_rs",
        ];

        for pat in patterns {
            let fast = CompiledRegex::compile(pat).expect("valid pattern");
            assert!(
                !matches!(fast, CompiledRegex::Full(_)),
                "expected fast path for pattern: {pat}"
            );
            let std_re = Regex::new(pat).expect("std regex");
            for sample in samples {
                assert_eq!(
                    fast.is_match(sample),
                    std_re.is_match(sample),
                    "mismatch for pattern `{pat}` on sample `{sample:?}`"
                );
            }
        }
    }

    #[test]
    fn mixed_anchor_top_level_alternation_and_char_classes_match_std_regex() {
        let patterns = [
            r"(^|/)oracles/|\.oracle\.(ts|tsx|js)$",
            r"\.(test|spec|stories)\.[cm]?[jt]sx?$|\.d\.ts$",
            r"^foo|bar$",
            r"^foo|bar",
            r"foo|bar$",
            r"[a|b]x$",
        ];
        let samples = [
            "oracles/model.ts",
            "src/oracles/model.ts",
            "src/foo.oracle.ts",
            "src/app.test.tsx",
            "src/app.spec.mjs",
            "src/app.stories.cjs",
            "src/types.d.ts",
            "src/app.ts",
            "foo_tail",
            "head_bar",
            "bar_tail",
            "head_foo",
            "ax",
            "|x",
            "bx",
            "cx",
        ];
        for pat in patterns {
            let compiled = CompiledRegex::compile(pat).expect("valid pattern");
            assert!(
                !matches!(compiled, CompiledRegex::Full(_)),
                "expected fast path for pattern: {pat}"
            );
            let std_re = Regex::new(pat).expect("std regex");
            for sample in samples {
                assert_eq!(
                    compiled.is_match(sample),
                    std_re.is_match(sample),
                    "mismatch for `{pat}` on `{sample}`"
                );
            }
        }
    }

    #[test]
    fn general_regex_is_built_on_first_match() {
        let pattern = r"(?i)^(.*\.)?git(\.exe)?$";
        let compiled = CompiledRegex::compile(pattern).expect("valid pattern");
        let CompiledRegex::Full(re) = &compiled else {
            panic!("expected the general path for {pattern}");
        };
        assert!(re.built.get().is_none(), "an unused regex was built");
        let shared = compiled.clone();
        assert!(shared.is_match("tools.GIT.exe"));
        assert!(!shared.is_match("digit"));
        assert!(
            re.built.get().is_some(),
            "a clone must share the built regex"
        );
    }

    #[test]
    fn deferred_regexes_fit_the_size_limit_and_larger_ones_fail_early() {
        // Unicode word classes are the largest programs per pattern byte.
        for class in [
            r"\w", r"\W", r"\pL", r"\PL", r"\pC", r"\w|", r"\W*", r"\B\w",
        ] {
            let pattern = class.repeat(MAX_DEFERRED_PATTERN_LEN / class.len());
            regex::RegexBuilder::new(&pattern)
                .size_limit(8 << 20)
                .build()
                .unwrap_or_else(|err| panic!("{class}: {err}"));
        }
        for oversized in [r"\w{1000}".to_owned(), r"\w".repeat(512)] {
            let err = CompiledRegex::compile(&oversized).expect_err("size limit");
            let DatalogError::InvalidRegex { message, .. } = err else {
                panic!("expected InvalidRegex, got {err:?}");
            };
            assert!(message.contains("size limit"), "{message}");
        }
    }

    #[test]
    fn invalid_regex_still_errors() {
        for bad in ["[unclosed", "(unclosed", r"trailing\", "(a|b", "a{2,1}"] {
            assert!(
                CompiledRegex::compile(bad).is_err(),
                "expected InvalidRegex error for `{bad}`"
            );
        }
    }
}
