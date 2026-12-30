//! Static observations, distinct from offline command verdicts and shared reports.
use super::{Report, basename, literal, report::Position, shell};
use serde_json::{Value, json};
use tree_sitter::Node;

#[derive(Default)]
pub(super) struct Observations {
    pub rows: Vec<Action>,
    pub partial: bool,
    pub transfer: bool,
}

impl Report {
    pub fn actions(&self) -> &[Action] {
        &self.observations.rows
    }

    pub fn actions_partial(&self) -> bool {
        self.observations.partial || matches!(self.coverage(), "Partial" | "Not analyzed")
    }

    pub fn sensitive_transfer(&self) -> bool {
        self.observations.transfer
    }
}

pub(super) struct Command<'a> {
    pub node: Node<'a>,
    pub source: &'a str,
    pub line: usize,
    pub position: Position,
    pub executable: &'a str,
    pub args: &'a [&'a str],
    pub elevated: bool,
    pub run: bool,
}

pub struct Action {
    pub(super) identity: String,
    pub(super) heading: &'static str,
    pub(super) text: String,
    pub(super) line: usize,
    // The last three only link rows while scanning.
    pub(super) saved: Option<String>,
    pub(super) producer: usize,
    pub(super) layer: usize,
}

impl Action {
    /// Contains unmasked values. Only use for local comparison, never presentation.
    pub fn key(&self) -> &str {
        &self.identity
    }

    pub fn row(&self) -> Value {
        json!({"heading": self.heading, "line": self.line, "text": self.text})
    }
}

pub(crate) const MAX_ACTIONS: usize = 64;
// Maximum input bytes per field retained in an action comparison key.
pub(crate) const KEY_FIELD_LIMIT: usize = 512;

fn startup_file(name: &str) -> bool {
    matches!(
        name,
        ".bashrc" | ".zshrc" | ".profile" | ".bash_profile" | ".zprofile"
    )
}

fn filename(path: &str) -> &str {
    let file = basename(path);
    if file.len() <= 64
        && !matches!(file, "" | "." | "..")
        && file
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-+".contains(&c))
        && (file.ends_with(".sh")
            || file.ends_with(".zip")
            || file.ends_with(".pkg")
            || file.ends_with(".tar.gz")
            || file.ends_with(".tgz")
            || file.ends_with(".tar.xz")
            || startup_file(file))
    {
        file
    } else {
        "[file hidden]"
    }
}

/// The archive that `tar` unpacks with the words `args`, if it unpacks one. It
/// is empty where no `f` names it. The letters can stand in one word, as in
/// `-zxf`, and the first word needs no dash.
fn unpacked<'a>(args: &[&'a str]) -> Option<&'a str> {
    // The letters that take a value, as the `tar` of macOS reads them.
    const VALUED: &[char] = &['b', 'C', 'f', 'I', 's', 'T', 'X'];
    let (mut extracts, mut archive) = (false, "");
    let mut words = args.iter().copied().enumerate();
    while let Some((at, word)) = words.next() {
        if word == "--" {
            break;
        } else if let Some(long) = word.strip_prefix("--") {
            let (option, value) = match long.split_once('=') {
                Some((option, value)) => (option, Some(value)),
                None => (long, None),
            };
            // An option can be cut short to what stands for no other one.
            let short = |name: &str, least| option.len() >= least && name.starts_with(option);
            extracts |= short("extract", 3) || option == "get";
            if short("file", 2) {
                archive = value
                    .or_else(|| words.next().map(|(_, value)| value))
                    .unwrap_or("");
            }
            continue;
        }
        let dashed = word.strip_prefix('-');
        // With no dash, only the first word holds options.
        let Some(letters) = dashed.or((at == 0).then_some(word)) else {
            continue;
        };
        for (at, letter) in letters.char_indices() {
            extracts |= letter == 'x';
            if !VALUED.contains(&letter) {
                continue;
            }
            // Behind a dash the rest of the word is the value, if there is
            // any. With none, each letter takes one of the next words.
            let rest = &letters[at + letter.len_utf8()..];
            let attached = dashed.is_some() && !rest.is_empty();
            let value = if attached {
                rest
            } else {
                words.next().map_or("", |(_, value)| value)
            };
            if letter == 'f' {
                archive = value;
            }
            if attached {
                break;
            }
        }
    }
    extracts.then_some(archive)
}

fn endpoint(url: &str) -> String {
    let clean = url.split(['?', '#']).next().unwrap_or_default();
    let Some((_, rest)) = clean.split_once("://") else {
        return "unresolved destination".into();
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = authority.rsplit('@').next().unwrap_or_default();
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
    {
        return "unresolved destination".into();
    }
    format!("{}/{}", host.replace('.', "[.]"), filename(path))
}

fn guard<'a>(mut node: Node<'_>, source: &'a str) -> (&'static str, &'a str) {
    while let Some(parent) = node.parent() {
        let field = match parent.kind() {
            "case_item" => "value",
            "if_statement" => "condition",
            "else_clause" => return ("alternative branch", ""),
            "elif_clause"
            | "list"
            | "while_statement"
            | "for_statement"
            | "function_definition" => return ("conditional or deferred", ""),
            _ => {
                node = parent;
                continue;
            }
        };
        let raw = parent
            .child_by_field_name(field)
            .map(|test| &source[test.byte_range()])
            .unwrap_or_default();
        let label = if raw
            .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
            .any(|s| matches!(s, "arm64" | "aarch64"))
        {
            "conditional branch referencing ARM64"
        } else if raw
            .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
            .any(|s| matches!(s, "x86_64" | "amd64"))
        {
            "conditional branch referencing x86_64"
        } else {
            "conditional branch"
        };
        return (label, raw);
    }
    ("", "")
}

// Only classify a direct pipe as a sensitive transfer when the network
// operation explicitly reads stdin. Never put the upload argument in a label.
pub(crate) fn upload_argument<'a>(name: &str, args: &[&'a str]) -> Option<(&'a str, bool)> {
    let options: &[&str] = match name {
        "curl" => &[
            "--upload-file",
            "-T",
            "--data",
            "--data-binary",
            "--data-raw",
            "--data-urlencode",
            "--data-ascii",
            "-d",
            "--form",
            "-F",
            "--json",
        ],
        "wget" => &["--post-file", "--post-data", "--body-file", "--body-data"],
        _ => return None,
    };
    for (index, arg) in args.iter().enumerate() {
        if *arg == "--" {
            break;
        }
        for opt in options {
            let Some(suffix) = arg.strip_prefix(opt) else {
                continue;
            };
            let value = if suffix.is_empty() {
                args.get(index + 1).copied().unwrap_or_default()
            } else if opt.len() == 2 {
                suffix
            } else if let Some(value) = suffix.strip_prefix('=') {
                value
            } else {
                continue;
            };
            let stdin = match *opt {
                "-T" | "--upload-file" => value == "-",
                "--data" | "-d" | "--data-binary" | "--data-ascii" | "--json" => value == "@-",
                _ => false,
            };
            return Some((value, stdin));
        }
    }
    None
}

fn sensitive(name: &str, args: &[&str]) -> bool {
    match name {
        "security" => args.iter().any(|a| {
            matches!(
                *a,
                "find-generic-password" | "find-internet-password" | "dump-keychain"
            )
        }),
        "pbpaste" => true,
        "cat" | "cp" | "mv" | "sqlite3" | "tar" | "zip" | "scp" | "rsync" | "ditto" | "find"
        // A name of the list counts wherever it stands, also where it is only
        // looked for. A name in another case counts where it is a file.
        | "curl" => args
            .iter()
            .zip(super::rules::pattern_words(name, args))
            .any(|(word, looked_for)| {
                matches!(
                    basename(word),
                    "Login Data"
                        | "Cookies"
                        | "logins.json"
                        | "key4.db"
                        | "Cookies.binarycookies"
                        | "wallet.dat"
                ) || word.contains("/Electrum/wallets/")
                    || word.contains("/Exodus/exodus.wallet/")
                    || (!looked_for
                        && (super::rules::browser_file(word) || super::rules::wallet_file(word)))
            }),
        _ => false,
    }
}

impl Command<'_> {
    fn output(&self) -> Option<&str> {
        let parent = self
            .node
            .parent()
            .filter(|p| p.kind() == "redirected_statement")?;
        let redirect = parent.child_by_field_name("redirect")?;
        if redirect.kind() != "file_redirect"
            || !self.source[redirect.byte_range()].starts_with('>')
        {
            return None;
        }
        let dest = redirect.child_by_field_name("destination")?;
        Some(&self.source[dest.byte_range()])
    }

    // Direct stdin linkage only. Adjacency in unrelated statements is insufficient.
    fn sensitive_input(&self) -> Option<usize> {
        if !self.node.parent().is_some_and(|p| p.kind() == "pipeline") {
            return None;
        }
        // Behind `xargs`, the command takes the stage before as arguments.
        if super::unwrapped_stage(self.node, self.source).is_some_and(|stage| stage.reads_pipe) {
            return None;
        }
        let prev = self
            .node
            .prev_named_sibling()
            .filter(|p| p.kind() == "command")?;
        let name = literal(&self.source[prev.child_by_field_name("name")?.byte_range()])?;
        let args: Vec<_> = prev
            .children_by_field_name("argument", &mut prev.walk())
            .filter_map(|a| literal(&self.source[a.byte_range()]))
            .collect();
        sensitive(basename(name), &args).then_some(prev.start_position().row + 1)
    }
}

impl Observations {
    pub(super) fn observe(&mut self, c: Command<'_>) {
        let name = basename(c.executable);
        let args = c.args;
        let network = matches!(name, "curl" | "wget") || (name == "git" && args.contains(&"clone"));
        let mut urls = args
            .iter()
            .copied()
            .filter(|a| a.starts_with("https://") || a.starts_with("http://"));
        let url = urls.next().unwrap_or_default();
        let upload = upload_argument(name, args);
        let linked = if matches!(upload, Some((_, true))) && !url.is_empty() {
            c.sensitive_input()
        } else {
            None
        };
        self.transfer |= linked.is_some();
        let redirect = c.output();
        let startup = redirect
            .map(|p| p.trim_matches(['\'', '"']))
            .filter(|p| startup_file(basename(p)));
        let (condition, guard_text) = guard(c.node, c.source);
        self.partial |= !condition.is_empty()
            || upload.is_some_and(|(input, _)| input.is_empty() || input.len() > KEY_FIELD_LIMIT);
        let mut add = |heading: &'static str,
                       description: String,
                       destination: &str,
                       file: &str,
                       save: bool| {
            if self.rows.len() >= MAX_ACTIONS {
                self.partial = true;
                return;
            }
            let mut text = format!("Script line {}. ", c.line);
            if c.position.layer != 0 {
                text.push_str(&format!(
                    "Layer {}, line {}. ",
                    c.position.layer, c.position.row
                ));
            }
            if !condition.is_empty() {
                text.push_str(condition);
                text.push_str(". ");
            }
            if c.elevated {
                text.push_str("Requests elevated privileges, allowing system-wide changes. ");
            }
            text.push_str(&description);
            // A file link must survive no intervening statement, scope or layer change.
            let straight = c.node.parent().is_some_and(|p| p.kind() == "program");
            if !save
                && straight
                && !file.is_empty()
                && let Some(prev) = self.rows.last()
                && prev.layer == c.position.layer
                && prev.saved.as_deref() == Some(file)
                && c.node
                    .prev_named_sibling()
                    .is_some_and(|n| n.id() == prev.producer)
            {
                text.push_str(&format!(" Refers to the output on line {}.", prev.line));
            }
            let bounded = file.len() <= KEY_FIELD_LIMIT
                && destination.len() <= KEY_FIELD_LIMIT
                && c.executable.len() <= KEY_FIELD_LIMIT
                && guard_text.len() <= KEY_FIELD_LIMIT
                && upload.is_none_or(|(input, _)| input.len() <= KEY_FIELD_LIMIT);
            self.partial |= !bounded;
            let identity = if bounded {
                json!([
                    heading,
                    c.executable,
                    destination,
                    file,
                    condition,
                    c.elevated,
                    guard_text,
                    upload,
                    linked.is_some()
                ])
                .to_string()
            } else {
                String::new()
            };
            self.rows.push(Action {
                identity,
                heading,
                text,
                line: c.line,
                layer: c.position.layer,
                producer: c.node.id(),
                saved: (save && straight && bounded && literal(file).is_some())
                    .then(|| file.to_string()),
            });
        };
        if let Some(path) = startup {
            add(
                "Shell startup",
                format!(
                    "May write {}. Future shells may run changed commands.",
                    filename(path)
                ),
                "",
                path,
                false,
            );
        }
        if sensitive(name, args) {
            add(
                "Sensitive data",
                "May access private data or credentials. Review whether this access is expected."
                    .into(),
                "",
                "",
                false,
            );
        }
        if network {
            let output = args
                .windows(2)
                .find(|pair| {
                    matches!(
                        (name, pair[0]),
                        ("curl", "-o" | "--output") | ("wget", "-O" | "--output-document")
                    )
                })
                .map(|p| p[1])
                .or(redirect)
                .unwrap_or("");
            let dest = endpoint(url);
            let (kind, message) = if upload.is_some() {
                let origin = linked
                    .map(|row| format!(" Sensitive input from line {row} could be disclosed."))
                    .unwrap_or_default();
                (
                    "Upload",
                    format!("May send input to {dest}.{origin} Verify the recipient."),
                )
            } else if !output.is_empty() && output != "-" {
                (
                    "Save download",
                    format!(
                        "May download from {dest} and write {}. Existing files could be replaced.",
                        filename(output)
                    ),
                )
            } else if c.run && (name != "wget" || output == "-" || args.contains(&"-O-")) {
                (
                    "Run download",
                    format!("May send content from {dest} to a shell. Unchecked code could run."),
                )
            } else {
                (
                    "Download",
                    format!(
                        "May retrieve content from {dest}. The downloaded bytes remain unchecked."
                    ),
                )
            };
            add(kind, message, url, output, kind == "Save download");
            if dest.starts_with("unresolved") || urls.next().is_some() || url.contains('$') {
                self.partial = true;
            }
        } else if let Some(path) = match name {
            "unzip" => Some(args.iter().find(|v| !v.starts_with('-')).map_or("", |v| *v)),
            "tar" => unpacked(args),
            _ => None,
        } {
            add(
                "Extract archive",
                format!(
                    "May unpack {}. Archive entries can overwrite files.",
                    filename(path)
                ),
                "",
                path,
                false,
            );
        } else if shell(name) && args.first().is_some_and(|p| !p.starts_with('-'))
            || c.executable.starts_with("./")
        {
            let file = if shell(name) && !args.is_empty() {
                args[0]
            } else {
                c.executable
            };
            add(
                "Run file",
                format!(
                    "May run {} with the current permissions. Verify its origin.",
                    filename(file)
                ),
                "",
                file,
                false,
            );
        } else if c.elevated {
            add(
                "Elevated privileges",
                "Check whether administrator access is necessary.".into(),
                "",
                "",
                false,
            );
        }
    }
}
