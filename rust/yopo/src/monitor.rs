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
}

enum Language {
    Shell,
    AppleScript,
}

// Choose a single analyzer from the first recognizable statement. In particular,
// an osascript command still belongs to the shell, including its quoted script.
fn language(input: &str) -> Option<Language> {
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
        if matches!(
            (
                first.to_ascii_lowercase().as_str(),
                second.to_ascii_lowercase().as_str(),
                third.to_ascii_lowercase().as_str()
            ),
            ("do", "shell", "script")
                | ("set", _, "to")
                | ("return", "do", "shell")
                | ("display", "dialog", _)
                | ("run", "script", _)
                | ("tell", "application", _)
        ) {
            return Some(Language::AppleScript);
        }
        if line.contains(['|', ';', '&', '`'])
            || line.contains("$(")
            || first.contains('=')
            || matches!(
                first.rsplit('/').next().unwrap_or_default(),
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
    }
    None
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
