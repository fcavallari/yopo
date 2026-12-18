//! Where untrusted text gets parsed. The signed app installs a route to its
//! parser helper once at startup. The helper, tests and debug builds parse in
//! process.
use super::Input;
use std::sync::OnceLock;

/// Send one operation with its input and return the raw reply, or nothing.
pub type Route = fn(operation: i32, input: &[u8]) -> Option<Vec<u8>>;

const SHELL: i32 = 1;
const APPLESCRIPT: i32 = 2;
const INSTALLER: i32 = 3;
/// Extract candidate commands from a fetched page.
pub const SNIPPETS: i32 = 4;

static ROUTE: OnceLock<Route> = OnceLock::new();

/// Install the route. Only the first call has any effect.
pub fn install(route: Route) {
    let _ = ROUTE.set(route);
}

pub(crate) fn current() -> Option<Route> {
    ROUTE.get().copied()
}

pub(crate) fn operation(kind: Input) -> i32 {
    match kind {
        Input::Shell => SHELL,
        Input::AppleScript => APPLESCRIPT,
        Input::Installer => INSTALLER,
    }
}

/// The helper's side: run one operation in this process and serialize the
/// result. An empty reply means the request was not understood.
pub fn serve(operation: i32, input: &[u8]) -> Vec<u8> {
    if operation == SNIPPETS {
        return serde_json::to_vec(&super::snippets::extract_local(input)).unwrap_or_default();
    }
    let kind = match operation {
        SHELL => Input::Shell,
        APPLESCRIPT => Input::AppleScript,
        INSTALLER => Input::Installer,
        _ => return Vec::new(),
    };
    match std::str::from_utf8(input) {
        Ok(text) => super::wire::encode(&super::analyze_local(text, kind)),
        Err(_) => Vec::new(),
    }
}
