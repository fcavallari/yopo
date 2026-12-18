//! Candidate install commands from a fetched page. Local-only and untrusted.
use std::ffi::c_void;

pub const PAGE_LIMIT: usize = 2 * 1024 * 1024;
pub const MAX_COMMANDS: usize = 12;
const MAX_COMMAND: usize = 4096;

unsafe extern "C" {
    fn static_snippets(
        input: *const u8,
        length: i32,
        receive: unsafe extern "C" fn(*const u8, usize, *mut c_void),
        out: *mut c_void,
    );
}

// Called synchronously with the parser's borrowed text. Keep the entire block
// including any shell suffixes. Never turn a partial snippet into a command.
unsafe extern "C" fn collect(ptr: *const u8, len: usize, out: *mut c_void) {
    let commands = unsafe { &mut *out.cast::<Vec<String>>() };
    if commands.len() >= MAX_COMMANDS || len > MAX_COMMAND {
        return;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    if !bytes
        .iter()
        .all(|b| matches!(b, b' '..=b'~' | b'\n' | b'\t'))
    {
        return;
    }
    let text = std::str::from_utf8(bytes).unwrap().trim();
    let text = text.strip_prefix("$ ").unwrap_or(text);
    if command(text) && !commands.iter().any(|s| s == text) {
        commands.push(text.to_owned());
    }
}

/// One whole single-line download command in printable ASCII.
fn command(text: &str) -> bool {
    // Reject entire transcripts and multi-line blocks. Taking just the first
    // line could conceal additional shell operations or a continuation.
    text.len() <= MAX_COMMAND
        && text.bytes().all(|b| matches!(b, b' '..=b'~'))
        && !text.ends_with('\\')
        && matches!(
            text.split_ascii_whitespace().next(),
            Some(
                "curl" | "wget" | "bash" | "sh" | "zsh" | "/bin/bash" | "/bin/sh" | "sudo" | "env"
            )
        )
        && text.contains("https://")
        && (text.contains("curl ") || text.contains("wget "))
}

/// The page as text when it is small enough, has no NUL and looks like markup.
/// Checked by the app before it asks, and again by whichever process parses.
fn readable(page: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(page).ok()?;
    (page.len() <= PAGE_LIMIT && !page.contains(&0) && text.trim_start().starts_with('<'))
        .then_some(text)
}

/// Run the HTML parser in this process: the helper, and builds with no route.
pub(crate) fn extract_local(page: &[u8]) -> Vec<String> {
    let mut commands = Vec::<String>::new();
    if readable(page).is_some() {
        unsafe {
            static_snippets(
                page.as_ptr(),
                page.len() as i32,
                collect,
                std::ptr::from_mut(&mut commands).cast(),
            );
        }
    }
    commands
}

/// One character reference at the start of `text`, and how many bytes it takes.
fn reference(text: &str) -> Option<(char, usize)> {
    let end = text.bytes().take(12).position(|b| b == b';')?;
    let decoded = match &text[1..end] {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => ' ',
        name => {
            let number = name.strip_prefix('#')?;
            let code = match number.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => number.parse().ok()?,
            };
            char::from_u32(code)?
        }
    };
    Some((decoded, end + 1))
}

/// The page as a reader sees it, roughly: tags removed and character
/// references decoded. A highlighted code block splits one word across
/// several elements, so the source alone cannot back it.
fn visible(page: &str) -> String {
    let mut text = String::with_capacity(page.len());
    let mut rest = page;
    while let Some(c) = rest.chars().next() {
        let tag = c == '<'
            && rest[1..].starts_with(|n: char| n.is_ascii_alphabetic() || n == '/' || n == '!');
        if let Some(end) = rest.find('>').filter(|_| tag) {
            rest = &rest[end + 1..];
        } else if let Some((decoded, len)) = reference(rest).filter(|_| c == '&') {
            text.push(decoded);
            rest = &rest[len..];
        } else {
            text.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    text
}

/// Whether the page the app itself fetched backs the whole command, so the
/// parser cannot introduce a destination or a payload:
/// - HTTPS is the only scheme;
/// - every address appears in the page and ends where it ends there, because a
///   prefix of a longer address names a different host;
/// - every other word appears in the page.
///
/// The page counts in two forms: its source, and the text a reader sees.
fn grounded(command: &str, page: &str) -> bool {
    if command.matches("://").count() != command.matches("https://").count() {
        return false;
    }
    let shown = visible(page);
    let forms = [page, shown.as_str()];
    let ends = |rest: &str| {
        !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || "._~%/?#=+:@-".contains(c))
    };
    let addresses = command.match_indices("https://").all(|(start, _)| {
        let address = command[start..]
            .split([' ', '"', '\'', ')', '<', '>', '|', ';', '&'])
            .next()
            .unwrap_or_default();
        forms.iter().any(|form| {
            form.match_indices(address)
                .any(|(at, found)| ends(&form[at + found.len()..]))
        })
    });
    addresses
        && command
            .split_ascii_whitespace()
            .all(|word| forms.iter().any(|form| form.contains(word)))
}

/// Candidate commands on a page, or `None` when the page could not be read.
/// The list is checked here whichever process parsed the page.
pub fn extract(page: &[u8]) -> Option<Vec<String>> {
    let text = readable(page)?;
    let found: Vec<String> = match super::route::current() {
        Some(route) => serde_json::from_slice(&route(super::route::SNIPPETS, page)?).ok()?,
        None => extract_local(page),
    };
    if found.len() > MAX_COMMANDS || found.iter().any(|c| c.len() > MAX_COMMAND) {
        return None;
    }
    let mut commands = Vec::<String>::new();
    for candidate in found {
        if command(&candidate) && grounded(&candidate, text) && !commands.contains(&candidate) {
            commands.push(candidate);
        }
    }
    Some(commands)
}
