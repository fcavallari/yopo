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

/// Run the HTML parser in this process. Only the helper and tests get here.
pub(crate) fn extract_local(page: &[u8]) -> Vec<String> {
    let mut commands = Vec::<String>::new();
    if page.len() <= PAGE_LIMIT
        && !page.contains(&0)
        && std::str::from_utf8(page).is_ok_and(|s| s.trim_start().starts_with('<'))
    {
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

/// Every HTTPS address in the command must appear, character for character, in
/// the page the app itself fetched. The parser cannot introduce a destination.
fn grounded(command: &str, page: &str) -> bool {
    command.match_indices("https://").all(|(start, _)| {
        let address = command[start..]
            .split([' ', '"', '\'', ')', '<', '>', '|', ';', '&'])
            .next()
            .unwrap_or_default();
        page.contains(address)
    })
}

/// Candidate commands on a page, or `None` when the page could not be read.
/// The list is checked here whichever process parsed the page.
pub fn extract(page: &[u8]) -> Option<Vec<String>> {
    let text = std::str::from_utf8(page).ok()?;
    if page.len() > PAGE_LIMIT || page.contains(&0) || !text.trim_start().starts_with('<') {
        return None;
    }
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
