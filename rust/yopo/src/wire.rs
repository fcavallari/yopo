//! The parser helper's reply. The helper is treated as compromised: the app
//! rebuilds a report from this data and keeps only what it can check itself.
//! Text that leaves the machine (exports, Slack) comes from fixed tables here,
//! never from the reply.
use super::report::{Evidence, Indicator, Position, Preview};
use super::{Finding, LIMIT, Report, actions, explain, remote};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

/// Every finding the scanner can emit, except the one generated message. A
/// test reads the scanner's source and fails when this list falls behind.
#[rustfmt::skip]
pub const MESSAGES: &[(&str, &str)] = &[
    ("partial", "Some of the text is dynamic, invalid or unsupported."),
    ("url-unchecked", "Recognized installer URL. Inspection requires confirmation."),
    ("url-unchecked", "Unlisted URL. Check the destination before confirming inspection."),
    ("invisible", "The text contains invisible or control characters."),
    ("quarantine-removal-download", "The command combines a download with removal of quarantine attributes."),
    ("protection-weakened", "The command removes attributes that may include the macOS quarantine flag."),
    ("sudo", "The command requests elevated privileges."),
    ("password-validation", "The command requests a password check against the local account directory."),
    ("reverse-shell", "The command requests a connection that can attach a shell or program to a network address."),
    ("privacy-permissions", "The command requests a reset of macOS privacy permissions (TCC) or references their database."),
    ("scheduled-task", "The command requests installation of scheduled tasks (crontab)."),
    ("blockchain-lookup", "A request references a smart-contract call (eth_call). Check why the command needs it."),
    ("host-profile", "The command requests details that identify this Mac."),
    ("background", "The command requests that a program keep running after the terminal closes."),
    ("browser-data", "A file argument resembles a browser credential or cookie store. Access is unconfirmed."),
    ("wallet-data", "A file argument references a possible cryptocurrency wallet."),
    ("credential-files", "A file argument resembles a credential or key store. Access is unconfirmed."),
    ("startup-file", "The command references a shell startup file as a write destination."),
    ("zsh-pipe", "The | zsh pipeline sends the output to the Zsh interpreter."),
    ("download-listed", "Known installation source. The response may run in a shell. Yopo hasn't checked the remote content."),
    ("download-listed", "Known installation source. The command requests a download. Yopo hasn't checked the remote content."),
    ("download-run-insecure", "The command links an unencrypted HTTP download to a shell."),
    ("download-run-unlisted", "The command links a download from an unfamiliar source to a shell. Yopo hasn't checked the remote content."),
    ("download-run-insecure", "The command links an unencrypted HTTP download to an interpreter."),
    ("download-run-unlisted", "The command links a download from an unfamiliar source to an interpreter. Yopo hasn't checked the remote content."),
    ("download-unlisted", "The command downloads content from an unfamiliar source."),
    ("upload", "The command requests sending data to an unfamiliar destination."),
    ("upload-sensitive", "The command names a credential or key store as data to send to a network address."),
    ("launch-service", "The command requests that macOS load or enable a service. Check whether it can start automatically."),
    ("launch-path", "A file operation references a macOS startup folder."),
    ("executable", "The +x option requests permission to execute a file."),
    ("read-clipboard", "The command requests access to the clipboard."),
    ("archive", "An archive or copy utility appears in the command. Check which files it references."),
    ("keychain-access", "The command requests data from the macOS Keychain."),
    ("protection-weakened", "The command includes an instruction to weaken system protections."),
    ("destructive", "The command requests erasure of a disk or volume."),
    ("destructive", "The command requests forced recursive deletion of a sensitive directory."),
    ("delete", "The command includes an instruction to delete files."),
    ("decode-run", "The command links a decoding step to a shell."),
    ("decode-run", "The command links a decoding step to an interpreter."),
    ("pipe-shell", "A shell receives the output of another command as input."),
    ("inline-code", "The command passes code to an interpreter. Yopo does not parse this language."),
    ("inline-code", "The command pipes text to an interpreter as its program. Yopo cannot see that text."),
    ("inline-fetch-run", "Inline code appears to fetch remote content and execute it. Yopo does not parse this language."),
    ("inline-decode-run", "Inline code appears to decode text and execute it. Yopo does not parse this language."),
    ("dynamic-shell", "The command asks the shell to run text that exists only at run time (eval or source). Yopo cannot see that text."),
    ("automation", "The command invokes macOS automation."),
    ("hidden-answer", "A dialog mentions masked input. It may request sensitive information."),
    ("run-script", "The script references dynamic AppleScript execution."),
    ("sudo", "The shell request includes administrator privileges."),
    ("browser-data", "A string resembles a browser profile path. Access is unconfirmed."),
    ("apple-shell", "A literal AppleScript expression passes text to a shell. Execution is unknown."),
    ("apple-shell-unknown", "The shell argument could not be fully reconstructed. Execution is unknown."),
    ("download-run-obfuscated", "The command name fragments spell curl."),
    ("download-run-obfuscated", "The command name fragments spell wget."),
    ("download-run-obfuscated", "The downloader's name is split into fragments."),
    ("download-run-insecure", "The -k or --insecure option disables TLS certificate verification in curl."),
    ("remote-shell", "The command feeds downloaded content to a shell. Yopo hasn't checked the remote content."),
    ("remote-shell", "The command feeds downloaded content to an interpreter. Yopo hasn't checked the remote content."),
    ("redirects", "The -L option allows redirects to another destination."),
    ("masked-url", "The address contains masking or escape characters. Yopo did not reconstruct or contact the destination."),
];

const LAYERS: &[&str] = &[
    "Inline AppleScript",
    "AppleScript shell argument",
    "Decoded Base64",
    "Reconstructed flow · arguments omitted",
    "Text passed to the shell",
    "Piped shell input",
    "Shell text in inline code",
    "Line after an escaped line ending",
    "Command after the start of a here-document",
    "Command after an assignment and a redirect",
    "Command run by find",
];
const INDICATORS: &[&str] = &["Host", "URL", "Possible SHA-256", "Path"];
const HEADINGS: &[&str] = &[
    "Shell startup",
    "Sensitive data",
    "Upload",
    "Save download",
    "Run download",
    "Download",
    "Extract archive",
    "Run file",
    "Elevated privileges",
];
const VERSION_ID: &str = "download-vulnerable-version";
const TRUNCATED: &str = "… [truncated]";
/// `Report::add` stops repeating a finding after 64, but still records the
/// first of each identifier and level.
const MAX_FINDINGS: usize = super::FINDING_LIMIT + 3 * (MESSAGES.len() + 1);
const MAX_LAYERS: usize = super::report::LAYER_LIMIT;
const MAX_INDICATORS: usize = super::report::INDICATOR_LIMIT;
// Five bounded fields may expand to six bytes per byte in JSON; this
// generous multiplier also leaves room for fixed labels and structure.
const MAX_KEY: usize = actions::KEY_FIELD_LIMIT * 64;
/// `report::escaped` stops once it holds 4096 bytes, so the last character can
/// add its whole escape (at most `\u{10ffff}`, 10 bytes) before the marker.
const MAX_PREVIEW: usize = super::report::PREVIEW_LIMIT - 1 + 10 + TRUNCATED.len();
// Wire-only bound: action text uses fixed templates and is not a source preview.
const MAX_ACTION_TEXT: usize = 4096;
/// Decoded AppleScript stops after the input limit, plus one escaped statement.
const MAX_DECODED: usize = super::report::DECODED_LIMIT;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Place {
    layer: usize,
    row: usize,
    span: Option<(usize, usize)>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Found {
    id: String,
    message: String,
    level: i32,
    line: usize,
    order: usize,
    at: Place,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Layer {
    name: String,
    origin: usize,
    text: String,
    at: Place,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sign {
    kind: String,
    value: String,
    line: usize,
    at: Place,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    /// Unmasked comparison key. Compared with the reference catalog, never shown.
    key: String,
    heading: String,
    text: String,
    line: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    invalid: bool,
    truncated: bool,
    decoded: Option<String>,
    findings: Vec<Found>,
    layers: Vec<Layer>,
    indicators: Vec<Sign>,
    targets: usize,
    target: Option<String>,
    wget: bool,
    actions: Vec<Row>,
    actions_partial: bool,
    transfer: bool,
}

fn place(p: Position) -> Place {
    Place {
        layer: p.layer,
        row: p.row,
        span: p.span,
    }
}

pub fn encode(report: &Report) -> Vec<u8> {
    let reply = Reply {
        invalid: report.invalid,
        truncated: report.evidence.truncated,
        decoded: report.decoded.clone(),
        findings: report
            .findings
            .iter()
            .map(|f| Found {
                id: f.id.to_owned(),
                message: f.message.to_string(),
                level: f.level,
                line: f.line,
                order: f.order,
                at: place(f.position),
            })
            .collect(),
        layers: report
            .evidence
            .layers
            .iter()
            .map(|l| Layer {
                name: l.name.to_owned(),
                origin: l.origin,
                text: l.text.clone(),
                at: place(l.parent),
            })
            .collect(),
        indicators: report
            .evidence
            .indicators
            .iter()
            .map(|i| Sign {
                kind: i.kind.to_owned(),
                value: i.value.clone(),
                line: i.line,
                at: place(i.position),
            })
            .collect(),
        targets: report.targets.count,
        target: report.targets.single.clone(),
        wget: report.targets.wget,
        actions: report
            .observations
            .rows
            .iter()
            .map(|a| Row {
                key: a.identity.clone(),
                heading: a.heading.to_owned(),
                text: a.text.clone(),
                line: a.line,
            })
            .collect(),
        actions_partial: report.observations.partial,
        transfer: report.observations.transfer,
    };
    serde_json::to_vec(&reply).unwrap_or_default()
}

fn fixed(list: &'static [&'static str], value: &str) -> Option<&'static str> {
    list.iter().copied().find(|known| *known == value)
}

/// What `report::escaped` produces: printable ASCII, then at most the marker.
fn preview(text: &str) -> bool {
    let body = text.strip_suffix(TRUNCATED).unwrap_or(text);
    text.len() <= MAX_PREVIEW && body.bytes().all(|b| matches!(b, b' '..=b'~'))
}

/// Whether the sample has `url` as a whole word, bare or quoted. A prefix of a
/// longer address names a different host, so containing it is not enough.
fn names(sample: &str, url: &str) -> bool {
    sample.match_indices(url).any(|(start, _)| {
        let before = sample[..start].chars().next_back();
        let after = sample[start + url.len()..].chars().next();
        before.is_none_or(|c| c.is_whitespace() || matches!(c, '"' | '\''))
            && after.is_none_or(|c| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '|' | ';' | '&' | ')' | '<' | '>')
            })
    })
}

fn masked_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 1024
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_[]:".contains(&b))
}

fn indicator(kind: &str, value: &str) -> bool {
    match kind {
        "Host" => masked_host(value),
        "URL" => value
            .strip_prefix("hxxps://")
            .or_else(|| value.strip_prefix("hxxp://"))
            .and_then(|rest| rest.strip_suffix("/…"))
            .is_some_and(masked_host),
        "Possible SHA-256" => {
            value.len() == 64
                && value
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        }
        _ => preview(value),
    }
}

/// The identifier and message as fixed text, or the generated message rebuilt
/// from its three numbers.
fn message(id: &str, text: &str) -> Option<(&'static str, Cow<'static, str>)> {
    if let Some((id, text)) = MESSAGES.iter().find(|(i, m)| *i == id && *m == text) {
        return Some((id, Cow::Borrowed(text)));
    }
    if id != VERSION_ID {
        return None;
    }
    let mut numbers = text
        .strip_prefix("nvm v")?
        .split_once(' ')?
        .0
        .split('.')
        .map(|n| n.parse::<u32>().ok());
    let version = [numbers.next()??, numbers.next()??, numbers.next()??];
    let rebuilt = explain::version_message(version);
    (numbers.next().is_none() && rebuilt == text).then_some((VERSION_ID, Cow::Owned(rebuilt)))
}

/// Rebuild a report from the helper's reply for `sample`. Anything unknown,
/// out of range, or not checkable against the sample rejects the whole reply.
pub fn decode(reply: &[u8], sample: &str) -> Option<Report> {
    let reply: Reply = serde_json::from_slice(reply).ok()?;
    let lines = sample.split('\n').count();
    let layers = reply.layers.len();
    if reply.findings.len() > MAX_FINDINGS
        || layers > MAX_LAYERS
        || reply.indicators.len() > MAX_INDICATORS
        || reply.actions.len() > actions::MAX_ACTIONS
        || reply.targets > LIMIT
        || reply
            .decoded
            .as_ref()
            .is_some_and(|d| d.len() > MAX_DECODED)
    {
        return None;
    }
    // A position names a layer that exists, and a line and span inside the text.
    let position = |at: &Place| {
        let rows = if at.layer == 0 { lines } else { LIMIT };
        let span = at.span.is_none_or(|(start, end)| {
            start <= end
                && end <= sample.len()
                && (at.layer != 0 || sample.get(start..end).is_some())
        });
        (at.layer <= layers && at.row <= rows && span).then_some(Position {
            layer: at.layer,
            row: at.row,
            span: at.span,
        })
    };
    let line = |line: usize, at: &Place| line <= if at.layer == 0 { lines } else { LIMIT };

    // The preview is not evidence of what the input says. Make formatting
    // controls visible so a hostile helper cannot disguise the local display.
    let decoded = reply.decoded.map(|text| super::report::safe_decoded(&text));
    let mut report = Report {
        invalid: reply.invalid,
        decoded,
        ..Default::default()
    };
    report.evidence = Evidence {
        truncated: reply.truncated,
        ..Default::default()
    };
    let mut orders = vec![false; reply.findings.len()];
    for found in &reply.findings {
        let (id, text) = message(&found.id, &found.message)?;
        if !matches!(found.level, 0 | 10 | 11)
            || !line(found.line, &found.at)
            || std::mem::replace(orders.get_mut(found.order)?, true)
        {
            return None;
        }
        report.findings.push(Finding {
            id,
            line: found.line,
            position: position(&found.at)?,
            order: found.order,
            level: found.level,
            message: text,
        });
    }
    for layer in reply.layers {
        if !preview(&layer.text) || layer.origin > LIMIT {
            return None;
        }
        report.evidence.layers.push(Preview {
            name: fixed(LAYERS, &layer.name)?,
            parent: position(&layer.at)?,
            origin: layer.origin,
            text: layer.text,
        });
    }
    for sign in reply.indicators {
        if !indicator(&sign.kind, &sign.value) || sign.line > LIMIT {
            return None;
        }
        report.evidence.indicators.push(Indicator {
            kind: fixed(INDICATORS, &sign.kind)?,
            position: position(&sign.at)?,
            value: sign.value,
            line: sign.line,
        });
    }
    for row in reply.actions {
        if row.key.len() > MAX_KEY
            || row.text.len() > MAX_ACTION_TEXT
            || !row.text.bytes().all(|b| matches!(b, b' '..=b'~'))
            || row.line > LIMIT
        {
            return None;
        }
        report.observations.rows.push(actions::Action {
            identity: row.key,
            heading: fixed(HEADINGS, &row.heading)?,
            text: row.text,
            line: row.line,
            saved: None,
            producer: 0,
            layer: 0,
        });
    }
    report.observations.partial = reply.actions_partial;
    report.observations.transfer = reply.transfer;
    // The app may contact this address, so it must be one the user's own text
    // contains and the narrow URL grammar accepts. Otherwise there is no target.
    let target = reply
        .target
        .filter(|url| reply.targets == 1 && remote::host(url).is_some() && names(sample, url));
    report.targets = remote::Targets {
        count: reply.targets,
        wget: reply.wget && target.is_some(),
        single: target,
    };
    Some(report)
}
