//! Stateless, offline policy. Only a fixed category crosses the AppKit boundary.
use super::{LIMIT, Verdict, check, check_applescript};

#[repr(i32)]
enum Alert {
    Silent = 0,
    SuspiciousShell = 1,
    HighRiskShell = 2,
    DownloadRun = 3,
    SuspiciousScript = 4,
    HighRiskScript = 5,
    Unavailable = 6,
}

enum Language {
    Shell,
    AppleScript,
}

// Choose a single analyzer for the whole text. The first line that is clearly
// shell or AppleScript decides. A command name that also starts ordinary
// sentences selects the shell only when no line decides. An osascript command
// still belongs to the shell, including its quoted script.
pub fn selection_is_applescript(input: &str) -> bool {
    matches!(language(input), Some(Language::AppleScript))
}

fn language(input: &str) -> Option<Language> {
    let mut fallback = None;
    for line in input.lines().map(str::trim) {
        if line.starts_with("#!") {
            return Some(if line.contains("osascript") {
                Language::AppleScript
            } else {
                Language::Shell
            });
        }
        if line.starts_with('#') || line.starts_with("--") || line.starts_with("(*") {
            continue;
        }
        let mut words = line.split_whitespace();
        let Some(first) = words.next() else { continue };
        let second = words.next().unwrap_or_default();
        let third = words.next().unwrap_or_default();
        let starts = |verb: &str, noun: &str| {
            first.eq_ignore_ascii_case(verb) && second.eq_ignore_ascii_case(noun)
        };
        if (starts("do", "shell") && third.eq_ignore_ascii_case("script"))
            || (first.eq_ignore_ascii_case("set") && third.eq_ignore_ascii_case("to"))
            || (starts("return", "do") && third.eq_ignore_ascii_case("shell"))
            || starts("display", "dialog")
            || starts("run", "script")
            || starts("tell", "application")
        {
            return Some(Language::AppleScript);
        }
        if line.contains(['|', ';', '&', '`'])
            || line.contains("$(")
            || first.contains('=')
            || matches!(
                super::basename(first),
                "curl"
                    | "wget"
                    | "git"
                    | "osascript"
                    | "launchctl"
                    | "cp"
                    | "mv"
                    | "install"
                    | "chmod"
                    | "pbpaste"
                    | "xattr"
                    | "security"
                    | "spctl"
                    | "csrutil"
                    | "socketfilterfw"
                    | "diskutil"
                    | "rm"
                    | "base64"
                    | "sudo"
                    | "env"
                    | "sh"
                    | "bash"
                    | "zsh"
                    | "echo"
                    | "printf"
                    | "cat"
                    | "exec"
                    | "command"
            )
        {
            return Some(Language::Shell);
        }
        // `find` starts ordinary sentences too, but not with an option that
        // runs a command.
        let runs = super::basename(first) == "find"
            && ["-exec", "-ok"].iter().any(|option| line.contains(option));
        if runs || fallback_word(super::basename(first)) {
            fallback = Some(Language::Shell);
        }
    }
    fallback
}

/// Command names that also start ordinary sentences ("source code below").
/// They select the shell only when no other line selects an analyzer.
fn fallback_word(name: &str) -> bool {
    super::sinks::sink(name).is_some()
        || super::wrapper(name)
        || matches!(
            name,
            "dscl"
                | "su"
                | "tccutil"
                | "crontab"
                | "nc"
                | "ncat"
                | "netcat"
                | "tee"
                | "scp"
                | "rsync"
                | "ssh"
                | "sftp"
                | "sqlite3"
                | "system_profiler"
                | "ioreg"
        )
}

fn classify(bytes: &[u8]) -> Alert {
    if bytes.len() > LIMIT || bytes.contains(&0) {
        return Alert::Silent;
    }
    let Ok(input) = std::str::from_utf8(bytes) else {
        return Alert::Silent;
    };
    let Some(language) = language(input) else {
        return Alert::Silent;
    };
    let report = match language {
        Language::AppleScript => check_applescript(input),
        Language::Shell => check(input),
    };
    if report.unavailable {
        return Alert::Unavailable;
    }
    match (language, report.classification()) {
        (Language::AppleScript, Verdict::Suspicious) => Alert::SuspiciousScript,
        (Language::AppleScript, Verdict::HighRisk) => Alert::HighRiskScript,
        (Language::Shell, Verdict::Suspicious) => Alert::SuspiciousShell,
        (Language::Shell, Verdict::HighRisk) => {
            if report.findings.iter().any(|f| {
                f.level == 11 && matches!(f.id, "download-run-insecure" | "download-run-obfuscated")
            }) {
                Alert::DownloadRun
            } else {
                Alert::HighRiskShell
            }
        }
        (_, Verdict::Clear | Verdict::Invalid | Verdict::Inconclusive) => Alert::Silent,
    }
}

/// Return the native alert category, or zero when no alert should be shown.
pub fn monitor_classify(bytes: &[u8]) -> i32 {
    classify(bytes) as i32
}

// AppKit keeps the buffer alive for this synchronous call.
#[unsafe(no_mangle)]
unsafe extern "C" fn yopo_monitor_classify(bytes: *const u8, len: usize) -> i32 {
    if bytes.is_null() || len == 0 || len > super::LIMIT {
        return 0;
    }
    monitor_classify(unsafe { std::slice::from_raw_parts(bytes, len) })
}
