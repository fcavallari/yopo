//! A lexical look at static one-liners written for an interpreter. It finds
//! names from a fixed table that fetch, decode or execute. It does not parse
//! the language, so a name inside a string or a comment counts too, and a name
//! that the code builds from pieces does not.
//!
//! The table is `tokens/inline.tsv`: language, class, form, name.

use super::explain::command_name;
use super::rules::Feeds;
use super::sinks::{self, Lang, Stdin};
use super::{Scan, literal};
use std::collections::HashMap;
use std::ops::Range;
use std::sync::LazyLock;
use std::time::Instant;
use tree_sitter::Node;

/// Where a decoding name stands relative to the calls that execute.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Decode {
    /// One of the two classes is missing.
    None,
    Beside,
    Nested,
}

pub(crate) struct Tokens {
    pub fetch: bool,
    pub execute: bool,
    pub decode: Decode,
    /// Where the code holds plain text that it hands to a shell. These are
    /// places, not copies, because nested calls can share most of their text.
    pub shell: Vec<Range<usize>>,
}

#[derive(Clone, Copy)]
enum Class {
    /// Hands text to a shell, which also executes it.
    Shell,
    Execute,
    Fetch,
    Decode,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// The name as a call, also as a method.
    Call,
    /// The name as a call, but not as a method or a variable.
    Bare,
    /// The name anywhere.
    Mark,
    /// A pair of backticks.
    Tick,
    /// The name ends with the delimiter that opens the text.
    Raw,
}

struct Token {
    class: Class,
    form: Form,
    name: &'static str,
}

/// The tokens of each language, by the first byte of their name. A row that
/// cannot be read is left out, which the test of every row reports.
static TOKENS: LazyLock<HashMap<&str, [Vec<Token>; 256]>> = LazyLock::new(|| {
    let mut tokens = HashMap::new();
    for row in include_str!("../tokens/inline.tsv").lines() {
        let mut fields = row.splitn(4, '|');
        let (Some(language), Some(class), Some(form), Some(name)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let class = match class {
            "shell" => Class::Shell,
            "execute" => Class::Execute,
            "fetch" => Class::Fetch,
            "decode" => Class::Decode,
            _ => continue,
        };
        let form = match form {
            "call" => Form::Call,
            "bare" => Form::Bare,
            "mark" => Form::Mark,
            "tick" => Form::Tick,
            "raw" => Form::Raw,
            _ => continue,
        };
        let Some(&first) = name.as_bytes().first() else {
            continue;
        };
        tokens
            .entry(language)
            .or_insert_with(|| std::array::from_fn(|_| Vec::new()))[usize::from(first)]
        .push(Token { class, form, name });
    }
    tokens
});

const QUOTES: [u8; 3] = *b"'\"`";

/// For every position: where the first `)` stands that closes a parenthesis
/// opened before it, when reading starts there, outside quoted text. The end of
/// the code when there is none. Read backwards, each position needs only the
/// answers for later ones, so nested and unclosed calls cost one pass in all.
fn closing(code: &[u8], deadline: Instant) -> Option<Vec<usize>> {
    let end = code.len();
    let mut closing = vec![end; end + 1];
    let after = |closing: &[usize], at: usize| closing.get(at + 1).copied().unwrap_or(end);
    // For each quote: where text in it ends, read from the next position and
    // from the one after that, which is where a backslash continues.
    let mut quoted = [(end, end); QUOTES.len()];
    for (at, &byte) in code.iter().enumerate().rev() {
        if at.is_multiple_of(4096) && Instant::now() > deadline {
            return None;
        }
        closing[at] = match byte {
            b')' => at,
            b'(' => after(&closing, closing[at + 1]),
            _ => match QUOTES.iter().position(|&quote| quote == byte) {
                Some(quote) => after(&closing, quoted[quote].0),
                None => closing[at + 1],
            },
        };
        for (&quote, (next, later)) in QUOTES.iter().zip(&mut quoted) {
            let ends = match byte {
                b'\\' => *later,
                _ if byte == quote => at,
                _ => *next,
            };
            (*next, *later) = (ends, *next);
        }
    }
    Some(closing)
}

/// How many bytes at the start of `code` pass the test.
fn run(code: &[u8], test: impl Fn(u8) -> bool) -> usize {
    code.iter().take_while(|byte| test(**byte)).count()
}

/// The next place some text appears. Positions are asked for in rising order,
/// so all searches together read the code once.
struct Next<'a> {
    code: &'a [u8],
    text: &'static [u8],
    at: usize,
}

impl<'a> Next<'a> {
    fn new(code: &'a [u8], text: &'static [u8]) -> Self {
        Self { code, text, at: 0 }
    }

    /// The end of the code when the text does not appear again.
    fn from(&mut self, at: usize) -> usize {
        self.at = self.at.max(at);
        while self.at < self.code.len() && !self.code[self.at..].starts_with(self.text) {
            self.at += 1;
        }
        self.at
    }
}

/// Finds text that the language hands over exactly as it is written. Like
/// `Next`, it is asked about places in rising order.
struct Plain<'a> {
    code: &'a [u8],
    single: Next<'a>,
    double: Next<'a>,
    escape: Next<'a>,
    /// What starts an interpolation, except in single quotes.
    signs: Vec<Next<'a>>,
}

impl<'a> Plain<'a> {
    fn new(lang: Lang, code: &'a [u8]) -> Self {
        let signs: &[&[u8]] = match lang {
            Lang::Perl => &[b"$", b"@"],
            Lang::Ruby => &[b"#{", b"#$", b"#@"],
            Lang::Php => &[b"$"],
            Lang::Python | Lang::Node | Lang::Osascript => &[],
        };
        Self {
            code,
            single: Next::new(code, b"'"),
            double: Next::new(code, b"\""),
            escape: Next::new(code, b"\\"),
            signs: signs.iter().map(|sign| Next::new(code, sign)).collect(),
        }
    }

    /// The text, unless the language would change it first.
    fn text(&mut self, text: Range<usize>, interpolates: bool) -> Option<Range<usize>> {
        let absent = |next: &mut Next<'_>| next.from(text.start) >= text.end;
        let plain =
            absent(&mut self.escape) && (!interpolates || self.signs.iter_mut().all(absent));
        plain.then_some(text)
    }

    /// The text of the quoted string that opens at `open`.
    fn quoted(&mut self, open: usize) -> Option<Range<usize>> {
        let (next, interpolates) = match self.code.get(open)? {
            b'\'' => (&mut self.single, false),
            b'"' => (&mut self.double, true),
            _ => return None,
        };
        let close = next.from(open + 1);
        if close == self.code.len() {
            return None;
        }
        self.text(open + 1..close, interpolates)
    }
}

/// Whether a Perl or Ruby argument is complete when `rest` follows it, after
/// any blanks. Only what surely ends it counts: anything else can join more
/// text to the argument.
fn ends_argument(lang: Lang, rest: &[u8]) -> bool {
    match rest.first() {
        None | Some(b';' | b')' | b'}' | b'#') => true,
        Some(b'\n') => lang == Lang::Ruby,
        Some(_) if rest.starts_with(b"||") || rest.starts_with(b"&&") => true,
        Some(_) => [b"if" as &[u8], b"unless", b"while", b"until", b"or", b"and"]
            .iter()
            .filter_map(|word| rest.strip_prefix(*word))
            .any(|rest| {
                rest.first()
                    .is_some_and(|b| !b.is_ascii_alphanumeric() && *b != b'_')
            }),
    }
}

/// Find the names of `lang` in `code`. `None` when the deadline passes first.
pub(crate) fn scan(lang: Lang, code: &str, deadline: Instant) -> Option<Tokens> {
    let tokens = &TOKENS[match lang {
        Lang::Python => "python",
        Lang::Perl => "perl",
        Lang::Ruby => "ruby",
        // The caller asks about `osascript` only when it runs JavaScript.
        Lang::Node | Lang::Osascript => "node",
        Lang::Php => "php",
    }];
    // These languages call without parentheses.
    let open_calls = matches!(lang, Lang::Perl | Lang::Ruby);
    // What can stand between a name and its argument. In Python and Ruby a
    // newline ends the statement.
    let gap: &[u8] = match lang {
        Lang::Python | Lang::Ruby => b" \t",
        Lang::Perl | Lang::Node | Lang::Osascript | Lang::Php => b" \t\n\r",
    };
    let code = code.as_bytes();
    let past_gap = |at: usize| at + run(&code[at..], |b| gap.contains(&b));
    let closing = closing(code, deadline)?;
    let mut plain = Plain::new(lang, code);
    let mut shell = Vec::new();
    let mut brace = Next::new(code, b"}");
    let mut tick = Next::new(code, b"`");
    let mut address = Next::new(code, b"http");
    // Backticks pair up from the left; the next pair starts here or later.
    let mut unpaired = 0;
    // The furthest end of the executing calls seen so far.
    let mut reach = 0;
    let (mut fetch, mut execute, mut decode, mut nested) = (false, false, false, false);
    for (at, &byte) in code.iter().enumerate() {
        if at.is_multiple_of(4096) && Instant::now() > deadline {
            return None;
        }
        for token in &tokens[usize::from(byte)] {
            let name = token.name.as_bytes();
            if !code[at..].starts_with(name) {
                continue;
            }
            let after = at + name.len();
            // Where the call or the delimited text that starts here ends, and
            // the plain text it is given.
            let (end, text) = match token.form {
                Form::Mark => (at, None),
                Form::Tick => {
                    let close = tick.from(at + 1);
                    if at < unpaired || close == code.len() {
                        continue;
                    }
                    unpaired = close + 1;
                    (close, plain.text(after..close, true))
                }
                Form::Raw => {
                    let close = if name.ends_with(b"(") {
                        closing[after]
                    } else {
                        brace.from(at)
                    };
                    let text = (close < code.len())
                        .then(|| plain.text(after..close, true))
                        .flatten();
                    (close, text)
                }
                Form::Call | Form::Bare => {
                    let before = &code[..at];
                    let last = before.last().copied().unwrap_or_default();
                    let method = last == b'.' || before.ends_with(b"->");
                    // PHP writes `@` in front of real calls.
                    let variable = open_calls && matches!(last, b'$' | b'@' | b'%');
                    if last.is_ascii_alphanumeric()
                        || last == b'_'
                        || (token.form == Form::Bare && (method || variable))
                    {
                        continue;
                    }
                    let argument = past_gap(after);
                    match code.get(argument) {
                        Some(b'(') => {
                            let text = plain.quoted(past_gap(argument + 1)).filter(|text| {
                                let next = code.get(past_gap(text.end + 1));
                                matches!(next, Some(b')' | b','))
                            });
                            (closing[argument + 1], text)
                        }
                        // A block or a hash key is not an argument.
                        Some(b'{' | b'=') | None => continue,
                        // Where the argument ends is not known, so the call
                        // holds only the name that the argument starts with.
                        // A quote can follow the name without a space, but the
                        // same quote on both sides makes a quoted word.
                        Some(first)
                            if open_calls
                                && (argument > after
                                    || (token.form == Form::Bare
                                        && matches!(first, b'\'' | b'"')
                                        && last != *first)) =>
                        {
                            let end = argument
                                + run(&code[argument..], |b| {
                                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.')
                                });
                            let text = plain.quoted(argument).filter(|text| {
                                ends_argument(lang, &code[past_gap(text.end + 1)..])
                            });
                            (end, text)
                        }
                        Some(_) => continue,
                    }
                }
            };
            if matches!(token.class, Class::Shell) {
                shell.extend(text);
            }
            match token.class {
                Class::Shell | Class::Execute => {
                    execute = true;
                    reach = reach.max(end);
                }
                // This function also reads local files.
                Class::Fetch if token.name == "file_get_contents" => {
                    fetch |= address.from(at) < end;
                }
                Class::Fetch => fetch = true,
                Class::Decode => {
                    decode = true;
                    nested |= at < reach;
                }
            }
        }
    }
    Some(Tokens {
        fetch,
        execute,
        decode: match (execute && decode, nested) {
            (false, _) => Decode::None,
            (true, false) => Decode::Beside,
            (true, true) => Decode::Nested,
        },
        shell,
    })
}

/// The positions of the code words when `osascript` is asked for JavaScript.
pub(super) fn javascript_words(words: &[&str]) -> Option<Vec<usize>> {
    let (mut javascript, mut code) = (false, Vec::new());
    let mut at = 0;
    while let Some(option) = words.get(at).and_then(|word| command_name(word)) {
        let value = words.get(at + 1);
        at += match option.as_str() {
            "-l" => {
                javascript |= value
                    .and_then(|word| command_name(word))
                    .is_some_and(|name| name.eq_ignore_ascii_case("JavaScript"));
                2
            }
            // The name of the language attached to its option.
            attached if attached.starts_with("-l") => {
                javascript |= attached[2..].eq_ignore_ascii_case("JavaScript");
                1
            }
            "-e" => {
                code.extend(value.map(|_| at + 1));
                2
            }
            "-s" => 2,
            "-i" => 1,
            _ => break,
        };
    }
    javascript.then_some(code)
}

impl Scan {
    /// Report what the names in static code suggest it does, and analyze the
    /// plain text it hands to a shell. The caller also records partial
    /// coverage, because the language is not parsed.
    pub(super) fn inline(&mut self, lang: Lang, code: &str, line: usize, depth: usize) {
        let Some(tokens) = scan(lang, code, self.deadline) else {
            self.unread(line);
            return;
        };
        if tokens.fetch && tokens.execute {
            self.report.add(
                line,
                10,
                "inline-fetch-run",
                "Inline code appears to fetch remote content and execute it. Yopo does not parse this language.",
            );
        }
        if tokens.decode != Decode::None {
            self.report.add(
                line,
                if tokens.decode == Decode::Nested {
                    11
                } else {
                    10
                },
                "inline-decode-run",
                "Inline code appears to decode text and execute it. Yopo does not parse this language.",
            );
        }
        for text in tokens.shell {
            self.unobserved(line, "Shell text in inline code", &code[text], depth);
        }
    }

    /// Note and read the JavaScript that `osascript` is given as `-e` words.
    pub(super) fn javascript(&mut self, raw: &[&str], line: usize, depth: usize) {
        let Some(words) = javascript_words(raw).filter(|words| !words.is_empty()) else {
            return;
        };
        self.inline_code(line);
        let code: Option<Vec<_>> = words
            .into_iter()
            .map(|at| raw[at])
            // An empty line is static, though it resolves to no text.
            .filter(|word| literal(word) != Some(""))
            .map(command_name)
            .collect();
        if let Some(code) = code {
            self.inline(Lang::Osascript, &code.join("\n"), line, depth);
        }
    }

    /// The program an interpreter reads from standard input, when the stage
    /// before it prints one static argument.
    pub(super) fn piped_program(
        &mut self,
        n: Node<'_>,
        s: &str,
        lang: Lang,
        args: &[&str],
        line: usize,
        feeds: &mut Feeds,
    ) -> Option<String> {
        if sinks::stdin(lang, args) != Stdin::Program
            || (lang == Lang::Osascript && javascript_words(args).is_none())
        {
            return None;
        }
        match feeds.printed(n, s, self.deadline) {
            Some(word) => command_name(&s[word?]),
            None => {
                self.report.partial(line);
                None
            }
        }
    }
}
