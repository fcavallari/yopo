// A bounded, literal-only evaluator for inline AppleScript. Stop at unknown
// statements so that aliases, mutations and control flow never imply constants.
use super::{LIMIT, Scan, literal};
use std::collections::HashMap;

fn expression(
    mut rest: &str,
    vars: &HashMap<String, String>,
    budget: &mut usize,
) -> Option<String> {
    let mut out = String::new();
    loop {
        rest = rest.trim_start();
        if let Some(string) = rest.strip_prefix('"') {
            let mut chars = string.chars();
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => match chars.next()? {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'r' => out.push('\r'),
                        c @ ('\\' | '"') => out.push(c),
                        _ => return None,
                    },
                    c => out.push(c),
                }
            }
            rest = chars.as_str();
        } else {
            let end = rest.find('&').unwrap_or(rest.len());
            let token = rest[..end].trim().to_ascii_lowercase();
            if let Some(id) = token
                .strip_prefix("character id ")
                .or_else(|| token.strip_prefix("ascii character "))
            {
                let value = id.trim().parse::<u32>().ok()?;
                if value == 0 || (token.starts_with("ascii") && value > 127) {
                    return None;
                }
                out.push(char::from_u32(value)?);
            } else {
                let value = vars.get(&token)?;
                if value.len() > budget.saturating_sub(out.len()) {
                    return None;
                }
                out.push_str(value);
            }
            rest = &rest[end..];
        }
        if out.len() > *budget {
            return None;
        }
        rest = rest.trim_start();
        if rest.is_empty() {
            *budget -= out.len();
            return Some(out);
        }
        rest = rest.strip_prefix('&')?;
    }
}

impl Scan {
    pub(super) fn applescript(&mut self, raw: &[&str], line: usize, depth: usize) {
        self.report.add(
            line,
            0,
            "automation",
            "The command invokes macOS automation.",
        );
        if raw.is_empty() || raw.len() > 128 || !raw.len().is_multiple_of(2) || depth >= 3 {
            self.report.partial(line);
            return;
        }
        let mut parts = Vec::new();
        for pair in raw.as_chunks::<2>().0 {
            let Some(text) = literal(pair[1]).filter(|_| pair[0] == "-e") else {
                self.report.partial(line);
                return;
            };
            parts.push(text);
        }
        let source = parts.join("\n");
        if source.len() > self.remaining {
            self.report.partial(line);
            return;
        }
        self.remaining -= source.len();
        let parent = self.report.evidence.position;
        let Some(layer) = self.report.preview(line, "Inline AppleScript", &source) else {
            self.report.partial(line);
            return;
        };
        self.report.evidence.position.layer = layer;
        let mut vars = HashMap::new();
        let mut budget = LIMIT.min(self.remaining);
        let mut found = false;
        for (row, statement) in source.lines().enumerate() {
            self.report.evidence.position.row = row + 1;
            let statement = statement.trim();
            if statement.is_empty() || statement.starts_with("--") {
                continue;
            }
            let lower = statement.to_ascii_lowercase();
            if let Some(assign) = lower.strip_prefix("set ")
                && let Some((key, _)) = assign.split_once(" to ")
                && !key.is_empty()
                && key.len() <= 64
                && key.starts_with(|c: char| c.is_ascii_alphabetic())
                && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && let Some(value) = expression(&statement[8 + key.len()..], &vars, &mut budget)
            {
                vars.insert(key.to_string(), value);
            } else if lower.starts_with("do shell script ")
                && let Some(shell) =
                    expression(&statement["do shell script ".len()..], &vars, &mut budget)
            {
                found = true;
                self.report.add(line,10,"apple-shell","A literal AppleScript expression passes text to a shell. Execution is unknown.");
                self.nested(line, "AppleScript shell argument", &shell, depth + 1);
            } else {
                self.report.partial(line);
                break;
            }
        }
        if !found {
            self.report.partial(line);
        }
        self.report.evidence.position = parent;
    }
}
