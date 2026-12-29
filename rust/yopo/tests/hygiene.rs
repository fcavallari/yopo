//! A tripwire for the rules in SECURITY.md. Yopo runs nothing, opens nothing,
//! logs nothing, and writes only where the user points it. Each count below was
//! reviewed by hand. A change here means a new place where untrusted text could
//! be stored, shown to another program, or acted on: review it, then update
//! the count and SECURITY.md together.
const SOURCES: &[(&str, &str)] = &[
    ("actions.rs", include_str!("../src/actions.rs")),
    ("applescript.rs", include_str!("../src/applescript.rs")),
    ("bin/parser.rs", include_str!("../src/bin/parser.rs")),
    ("discovery.rs", include_str!("../src/discovery.rs")),
    ("explain.rs", include_str!("../src/explain.rs")),
    ("icon.h", include_str!("../src/icon.h")),
    ("inline.rs", include_str!("../src/inline.rs")),
    ("inspection.rs", include_str!("../src/inspection.rs")),
    ("lib.rs", include_str!("../src/lib.rs")),
    ("macos.m", include_str!("../src/macos.m")),
    ("main.rs", include_str!("../src/main.rs")),
    ("monitor.h", include_str!("../src/monitor.h")),
    ("monitor.rs", include_str!("../src/monitor.rs")),
    (
        "monitor_notifications.h",
        include_str!("../src/monitor_notifications.h"),
    ),
    ("monitor_popup.h", include_str!("../src/monitor_popup.h")),
    (
        "monitor_session.h",
        include_str!("../src/monitor_session.h"),
    ),
    ("observation.h", include_str!("../src/observation.h")),
    ("public_keys.rs", include_str!("../src/public_keys.rs")),
    ("reference.rs", include_str!("../src/reference.rs")),
    ("remote.rs", include_str!("../src/remote.rs")),
    ("report.rs", include_str!("../src/report.rs")),
    ("route.rs", include_str!("../src/route.rs")),
    ("rules.rs", include_str!("../src/rules.rs")),
    ("sinks.rs", include_str!("../src/sinks.rs")),
    ("slack.h", include_str!("../src/slack.h")),
    ("snippets.rs", include_str!("../src/snippets.rs")),
    ("static_html.c", include_str!("../src/static_html.c")),
    ("wire.rs", include_str!("../src/wire.rs")),
    ("workspace.h", include_str!("../src/workspace.h")),
    ("xpc.c", include_str!("../src/xpc.c")),
];

/// The call, and every reviewed place it appears.
const REVIEWED: &[(&str, &[(&str, usize)])] = &[
    // Running or opening anything: never.
    ("NSTask", &[]),
    ("NSAppleScript", &[]),
    ("OSAScript", &[]),
    ("system(", &[]),
    ("popen(", &[]),
    ("posix_spawn", &[]),
    ("execv", &[]),
    ("fork(", &[]),
    ("openURL", &[]),
    ("openFile", &[]),
    ("launchApplication", &[]),
    ("process::Command", &[]),
    ("Command::new", &[]),
    ("execl", &[]),
    ("LSOpen", &[]),
    ("NSUserScriptTask", &[]),
    ("NSUserUnixTask", &[]),
    ("NSUserAppleScriptTask", &[]),
    ("openApplication", &[]),
    ("dlopen(", &[]),
    // Sockets of our own: never. The network goes through libcurl only.
    ("TcpStream", &[]),
    ("UdpSocket", &[]),
    ("socket(", &[]),
    // Other processes: the one connection to the bundled parser helper.
    ("xpc_connection_create", &[("xpc.c", 1)]),
    ("WKWebView", &[]),
    // Logs: never.
    ("NSLog(", &[]),
    ("os_log", &[]),
    ("syslog(", &[]),
    ("dbg!", &[]),
    // Terminal output: the command-line modes only. The one line in
    // inspection.rs is an ignored test that replays saved installers.
    ("println!", &[("inspection.rs", 1), ("main.rs", 12)]),
    ("print!(", &[("main.rs", 1)]),
    ("fprintf(", &[]),
    // Files: one user-driven save panel, one selected Ficus descriptor, and
    // two ignored tests that read saved pages.
    ("writeToURL", &[("workspace.h", 1)]),
    ("writeToFile", &[]),
    ("NSFileManager", &[]),
    ("NSFileHandle", &[("observation.h", 2)]),
    ("fopen(", &[]),
    ("std::fs", &[("discovery.rs", 1), ("inspection.rs", 1)]),
    ("File::", &[]),
    // Preferences: one on/off switch, read and written. Never sample text.
    ("NSUserDefaults", &[("workspace.h", 2)]),
    // Pasteboard: the general one is read in two places and never written.
    // The single write goes to a private pasteboard used by a test fixture.
    ("generalPasteboard", &[("macos.m", 1), ("workspace.h", 1)]),
    ("setString:", &[("macos.m", 1)]),
    ("writeObjects:", &[]),
    ("setData:", &[]),
    // Keychain: the Slack webhook address, in slack.h only. Read, add, update,
    // delete, and one error constant.
    ("SecItem", &[("slack.h", 5)]),
    // Network: two HTTPS handles and one authenticated loopback client.
    (
        "curl_easy_init",
        &[("macos.m", 1), ("slack.h", 1), ("observation.h", 1)],
    ),
    ("CURLOPT_PROTOCOLS_STR, \"https\"", &[("macos.m", 1)]),
    ("CURLOPT_PROTOCOLS_STR,\"https\"", &[("slack.h", 1)]),
    ("CURLOPT_PROTOCOLS_STR,\"http\"", &[("observation.h", 1)]),
    ("NSURLSession", &[]),
    ("NSURLConnection", &[]),
    ("socket(", &[]),
];

#[test]
fn sensitive_calls_match_the_reviewed_list() {
    let mut changed = Vec::new();
    for (call, reviewed) in REVIEWED {
        for (file, source) in SOURCES {
            let found = source.matches(call).count();
            let expected = reviewed
                .iter()
                .find(|(name, _)| name == file)
                .map_or(0, |(_, count)| *count);
            if found != expected {
                changed.push(format!(
                    "{call} in {file}: reviewed {expected}, found {found}"
                ));
            }
        }
    }
    assert!(changed.is_empty(), "review these:\n{}", changed.join("\n"));
}

#[test]
fn every_source_file_is_covered() {
    let mut listed: Vec<String> = SOURCES.iter().map(|(name, _)| (*name).to_owned()).collect();
    let mut present = Vec::new();
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    for directory in [root.to_owned(), format!("{root}/bin")] {
        for entry in std::fs::read_dir(&directory).unwrap().flatten() {
            if entry.path().is_file() {
                let name = entry.file_name().into_string().unwrap();
                present.push(if directory.ends_with("/bin") {
                    format!("bin/{name}")
                } else {
                    name
                });
            }
        }
    }
    listed.sort();
    present.sort();
    assert_eq!(listed, present, "add new source files to SOURCES");
}
