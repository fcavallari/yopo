// Literal reconstruction only. No Apple events, interpreters or network access.
use super::{LIMIT, Scan, literal, report::Position};
use base64::Engine;
use std::{collections::HashMap, time::Instant};

#[derive(Clone)]
enum Value {
    Text(String),
    List(Vec<String>),
}
impl Value {
    fn text(self) -> Option<String> {
        match self {
            Self::Text(s) => Some(s),
            _ => None,
        }
    }
    fn size(&self) -> usize {
        match self {
            Self::Text(s) => s.len() + 1,
            Self::List(v) => v.iter().map(|s| s.len() + 1).sum(),
        }
    }
    fn display(&self) -> String {
        match self {
            Self::Text(s) => format!("{s:?}"),
            Self::List(v) => format!(
                "{{{}}}",
                v.iter()
                    .map(|s| format!("{s:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}

struct Parser<'a, 'b> {
    rest: &'a str,
    vars: &'b HashMap<String, Value>,
    budget: &'b mut usize,
}
impl<'a> Parser<'a, '_> {
    fn take(&mut self, token: &str) -> bool {
        self.rest = self.rest.trim_start();
        if let Some(s) = self.rest.strip_prefix(token) {
            self.rest = s;
            true
        } else {
            false
        }
    }
    fn word(&mut self) -> &'a str {
        self.rest = self.rest.trim_start();
        let end = self
            .rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(self.rest.len());
        let (w, s) = self.rest.split_at(end);
        self.rest = s;
        w
    }
    fn words(&mut self, words: &[&str]) -> bool {
        let saved = self.rest;
        if words.iter().all(|w| self.word().eq_ignore_ascii_case(w)) {
            true
        } else {
            self.rest = saved;
            false
        }
    }
    fn expr(&mut self, d: usize) -> Option<Value> {
        let mut value = self.atom(d)?;
        while self.take("&") {
            let Value::Text(ref mut s) = value else {
                return None;
            };
            s.push_str(&self.atom(d)?.text()?);
        }
        Some(value)
    }
    fn atom(&mut self, d: usize) -> Option<Value> {
        if d >= 24 {
            return None;
        }
        if self.take("(") {
            let v = self.expr(d + 1)?;
            return self.take(")").then_some(v);
        }
        if self.take("{") {
            let mut list = Vec::new();
            loop {
                if list.len() >= 256 {
                    return None;
                }
                list.push(self.expr(d + 1)?.text()?);
                if self.take("}") {
                    return Some(Value::List(list));
                }
                if !self.take(",") {
                    return None;
                }
            }
        }
        if self.take("\"") {
            let mut s = String::new();
            let mut chars = self.rest.chars();
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => s.push(match chars.next()? {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        c @ ('\\' | '"') => c,
                        _ => return None,
                    }),
                    c => s.push(c),
                }
            }
            self.rest = chars.as_str();
            if self.words(&["as", "hex"]) {
                let (pairs, remainder) = s.as_bytes().as_chunks::<2>();
                if !remainder.is_empty() {
                    return None;
                }
                let data = pairs
                    .iter()
                    .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
                    .collect::<Option<Vec<_>>>()?;
                s = String::from_utf8(data).ok()?;
                if s.contains('\0') {
                    return None;
                }
            }
            return Some(Value::Text(s));
        }
        let key = self.word().to_ascii_lowercase();
        match key.as_str() {
            "base64" if self.rest.trim_start().starts_with('"') => {
                let data = super::STANDARD.decode(self.atom(d + 1)?.text()?).ok()?;
                let text = String::from_utf8(data).ok()?;
                (!text.contains('\0')).then_some(Value::Text(text))
            }
            "quoted" if self.words(&["form", "of"]) => {
                let text = self.atom(d + 1)?.text()?;
                let size = text.len() + 2 + 3 * text.matches('\'').count();
                *self.budget = self.budget.checked_sub(size)?;
                Some(Value::Text(format!("'{}'", text.replace('\'', "'\\''"))))
            }
            "item" => {
                let negative = self.take("-");
                let index = self.word().parse::<usize>().ok()?;
                if index == 0 || !self.word().eq_ignore_ascii_case("of") {
                    return None;
                }
                let Value::List(mut list) = self.atom(d + 1)? else {
                    return None;
                };
                if index > list.len() {
                    return None;
                }
                Some(Value::Text(list.swap_remove(if negative {
                    list.len() - index
                } else {
                    index - 1
                })))
            }
            "character" | "ascii" | "string" => {
                let ascii = key == "ascii";
                if !self
                    .word()
                    .eq_ignore_ascii_case(if ascii { "character" } else { "id" })
                {
                    return None;
                }
                let many = key == "string" && self.take("{");
                let mut s = String::new();
                loop {
                    let id = self.word().parse::<u32>().ok()?;
                    if id == 0 || (ascii && id > 127) {
                        return None;
                    }
                    s.push(char::from_u32(id)?);
                    if !many || self.take("}") {
                        break;
                    }
                    if !self.take(",") {
                        return None;
                    }
                }
                Some(Value::Text(s))
            }
            _ => {
                let value = self.vars.get(&key)?;
                *self.budget = self.budget.checked_sub(value.size())?;
                Some(value.clone())
            }
        }
    }
}

// Ignore comments outside quoted strings, including nested block comments.
fn code(line: &str, blocks: &mut usize) -> String {
    let mut chars = line.chars().peekable();
    let mut out = String::new();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        if quoted {
            out.push(c);
            if c == '\\' {
                out.extend(chars.next())
            } else if c == '"' {
                quoted = false
            }
        } else if c == '(' && chars.next_if_eq(&'*').is_some() {
            *blocks += 1;
            out.push(' ');
        } else if *blocks > 0 {
            if c == '*' && chars.next_if_eq(&')').is_some() {
                *blocks -= 1
            }
        } else if c == '#' || (c == '-' && chars.peek() == Some(&'-')) {
            break;
        } else {
            quoted = c == '"';
            out.push(c)
        }
    }
    out
}
impl Scan {
    /// Read the AppleScript that `osascript` is given: the texts after `-e`
    /// among its words `raw`, or, with none, each script in `typed`, which a
    /// here-string or a here-document sets on its standard input.
    pub(super) fn applescript(
        &mut self,
        raw: &[&str],
        typed: &[String],
        line: usize,
        depth: usize,
    ) {
        self.report.add(
            line,
            0,
            "automation",
            "The command invokes macOS automation.",
        );
        if raw.len() > 128 || depth >= 3 {
            self.unread(line);
            return;
        }
        // The lines of the script: each static text that follows `-e`.
        let mut parts = Vec::new();
        // Whether every word is one of those, or the `-e` in front of it.
        let mut whole = !raw.is_empty();
        // Whether a `-l` names AppleScript, or a language that exists only at
        // run time, and whether one names another language.
        let (mut apple, mut other) = (false, false);
        let mut at = 0;
        while let Some(word) = raw.get(at) {
            at += match literal(word) {
                Some("-e") => {
                    match raw.get(at + 1).and_then(|text| literal(text)) {
                        Some(text) => parts.push(text),
                        None => whole = false,
                    }
                    2
                }
                // The language of the texts, apart from `-l` or attached to
                // it. AppleScript is the one that `osascript` reads without
                // the option, in any letter case as for JavaScript. Another
                // language is not read here.
                Some(option) if option.starts_with("-l") => {
                    let attached = &option[2..];
                    let (language, words) = match attached {
                        "" => (raw.get(at + 1).map(|value| literal(value)), 2),
                        _ => (Some(Some(attached)), 1),
                    };
                    match language {
                        Some(Some("AppleScript")) => apple = true,
                        // In another letter case, or one that exists only at
                        // run time, which may be AppleScript.
                        Some(Some(name)) if name.eq_ignore_ascii_case("AppleScript") => {
                            (apple, whole) = (true, false);
                        }
                        Some(None) => (apple, whole) = (true, false),
                        _ => other = true,
                    }
                    words
                }
                Some("-s") => {
                    whole = false;
                    2
                }
                // The options end, or a file or an argument is named: the
                // words after it are handed to the script.
                Some(other) if other == "--" || !other.starts_with('-') => {
                    whole = false;
                    break;
                }
                // Another option, or a word that exists only at run time,
                // which can be an option or nothing at all. The texts after
                // it are still read.
                _ => {
                    whole = false;
                    1
                }
            };
        }
        // Another language is not read here. The manual of `osascript` does
        // not say which `-l` it honours when several are given, so where they
        // disagree the texts are read as AppleScript too, with partial
        // coverage.
        if other && !apple {
            self.report.partial(line);
            return;
        }
        whole &= !other;
        // With no text to read, the script comes from somewhere else, such as
        // standard input after `-l AppleScript` alone.
        if !whole || parts.is_empty() {
            self.report.partial(line);
        }
        if parts.is_empty() {
            for source in typed {
                self.written_script(source, line, depth);
            }
            return;
        }
        self.written_script(&parts.join("\n"), line, depth);
    }

    /// Read `source`, an AppleScript that is written out, as a layer of its
    /// own.
    fn written_script(&mut self, source: &str, line: usize, depth: usize) {
        if source.len() > self.remaining {
            self.unread(line);
            return;
        }
        self.remaining -= source.len();
        let parent = self.report.evidence.position;
        let Some(layer) = self.report.preview(line, "Inline AppleScript", source) else {
            self.unshown(line, |scan| scan.script(source, Some(line), depth + 1));
            return;
        };
        self.report.evidence.position.layer = layer;
        self.script(source, Some(line), depth + 1);
        self.report.evidence.position = parent;
    }

    pub(super) fn script(&mut self, source: &str, origin: Option<usize>, depth: usize) {
        let mut vars = HashMap::new();
        let mut budget = LIMIT.min(self.remaining);
        let mut decoded = String::new();
        let mut blocks = 0;
        let mut found = false;
        let mut offset = 0;
        let mut statements = 0;
        for (row, raw) in source.split_inclusive('\n').enumerate() {
            let line = origin.unwrap_or(row + 1);
            let raw = raw.trim_end_matches('\n');
            if origin.is_none() {
                self.report.evidence.position = Position {
                    row: line,
                    layer: 0,
                    span: Some((offset, offset + raw.len())),
                };
            } else {
                self.report.evidence.position.row = row + 1
            }
            offset += raw.len() + 1;
            if Instant::now() > self.deadline || statements >= 2048 || decoded.len() > LIMIT {
                self.unread(line);
                decoded.push_str("[truncated]");
                break;
            }
            if raw.chars().any(super::invisible) {
                self.report.add(
                    line,
                    10,
                    "invisible",
                    "The text contains invisible or control characters.",
                );
            }
            let clean = code(raw, &mut blocks);
            let statement = clean.trim();
            if statement.is_empty() {
                decoded.push('\n');
                continue;
            }
            statements += 1;
            let lower = statement.to_ascii_lowercase();
            let mut parser = Parser {
                rest: statement,
                vars: &vars,
                budget: &mut budget,
            };
            let first = parser.word().to_ascii_lowercase();
            let mut assignment = None;

            let mut prefix = "";
            match first.as_str() {
                "set" => {
                    let key = parser.word();
                    if key.len() <= 64
                        && key.starts_with(|c: char| c.is_ascii_alphabetic())
                        && parser.word().eq_ignore_ascii_case("to")
                    {
                        assignment = Some(key.to_ascii_lowercase());
                        prefix = &statement[..statement.len() - parser.rest.len()];
                    } else {
                        parser.rest = ""
                    }
                }
                "return" => prefix = "return",
                _ => parser.rest = statement,
            }
            let shell = parser.words(&["do", "shell", "script"]);
            if shell {
                prefix = &statement[..statement.len() - parser.rest.len()];
            }
            if lower.starts_with("display dialog ") && lower.contains("hidden answer") {
                self.report.add(
                    line,
                    10,
                    "hidden-answer",
                    "A dialog mentions masked input. It may request sensitive information.",
                );
            }
            if lower.starts_with("run script ") {
                self.report.add(
                    line,
                    10,
                    "run-script",
                    "The script references dynamic AppleScript execution.",
                );
            }
            let value = parser.expr(0);
            let suffix = parser.rest.trim();
            let elevated = shell && suffix.eq_ignore_ascii_case("with administrator privileges");
            if elevated {
                self.report.add(
                    line,
                    10,
                    "sudo",
                    "The shell request includes administrator privileges.",
                );
            }
            if let Some(v) = value.filter(|v| {
                (suffix.is_empty() || elevated) && (!shell || matches!(v, Value::Text(_)))
            }) {
                if !prefix.is_empty() {
                    decoded.push_str(prefix);
                    decoded.push(' ')
                }
                let shown = v.display();
                let path = shown.to_ascii_lowercase();
                if [
                    "application support/google/chrome",
                    "application support/firefox",
                    "library/safari",
                ]
                .iter()
                .any(|p| path.contains(p))
                {
                    self.report.add(
                        line,
                        10,
                        "browser-data",
                        "A string resembles a browser profile path. Access is unconfirmed.",
                    );
                }
                decoded.push_str(&shown);
                if elevated {
                    decoded.push_str(" with administrator privileges")
                }
                if shell && let Value::Text(command) = v {
                    // The argument can be literal even though stdout is unknown.
                    if let Some(key) = assignment {
                        vars.remove(&key);
                    }
                    found = true;
                    self.report.add(line,10,"apple-shell","A literal AppleScript expression passes text to a shell. Execution is unknown.");
                    self.nested(line, "AppleScript shell argument", &command, depth);
                } else if let Some(key) = assignment {
                    vars.insert(key, v);
                }
            } else {
                if shell {
                    self.report.add(line,10,"apple-shell-unknown","The shell argument could not be fully reconstructed. Execution is unknown.");
                }
                self.report.partial(line);
                vars.clear();
                for c in statement.chars() {
                    if super::invisible(c) {
                        decoded.extend(c.escape_unicode())
                    } else {
                        decoded.push(c)
                    }
                }
            }
            decoded.push('\n');
            if first == "return" {
                vars.clear()
            }
        }
        if blocks != 0 || statements == 0 || (origin.is_some() && !found) {
            self.report.partial(origin.unwrap_or(1))
        }
        if origin.is_none() {
            self.report.decoded = Some(super::report::safe_decoded(&decoded));
        }
    }
}
