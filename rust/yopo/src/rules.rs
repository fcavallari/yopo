//! Findings that need only a command's name and words, or a redirect's destination.

use super::Scan;
use std::borrow::Cow;
use std::time::Instant;
use tree_sitter::Node;

/// How much of the word after `<>` is read. Only its start matters, and a
/// fixed bound keeps a line of many operators linear to read.
const SOCKET_PREFIX: usize = 64;

/// Netcat's option letters that take no value. `-e` is not listed.
const NETCAT_FLAGS: &str = "46AaCcDdFklnrStUuvz";

/// Whether netcat's words ask it to hand the connection to a program. Each
/// cluster is read as `getopt` reads it: the first letter that is not a flag
/// takes the rest of the word as its value.
fn attaches_program(name: &str, args: &[&str]) -> bool {
    // Only `ncat` runs a command after `-c`. Elsewhere `-c` is a plain flag.
    let ncat = name == "ncat";
    args.iter().any(|word| {
        if ncat
            && matches!(
                word.split_once('=').map_or(*word, |(option, _)| option),
                "--exec" | "--sh-exec"
            )
        {
            return true;
        }
        word.strip_prefix('-')
            .and_then(|letters| {
                letters
                    .chars()
                    .find(|&c| (ncat && c == 'c') || !NETCAT_FLAGS.contains(c))
            })
            .is_some_and(|c| c == 'e' || (ncat && c == 'c'))
    })
}

/// Whether `crontab` is given a table to install: `-`, or the one file it
/// takes. More operands than that read as a sentence about `crontab`.
fn installs_table(args: &[&str]) -> bool {
    let mut words = args.iter();
    let mut operands = 0;
    while let Some(word) = words.next() {
        if *word == "-" {
            return true;
        }
        if !word.starts_with('-') {
            operands += 1;
        } else if !word.starts_with("--") && word.find('u') == Some(word.len() - 1) {
            // The user's name is the next word when `u` ends the cluster.
            // Otherwise it is attached, as in `-uubuntu`.
            words.next();
        }
    }
    operands == 1
}

/// A word as a path: quote characters removed, backslash escapes resolved, `$…` kept as written.
pub(crate) fn path_text(word: &str) -> String {
    let mut text = String::with_capacity(word.len());
    let mut quote = None;
    let mut chars = word.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (None, '\'' | '"') => quote = Some(c),
            (Some(open), _) if c == open => quote = None,
            (None, '\\') => text.extend(chars.next().filter(|&next| next != '\n')),
            // Between double quotes a backslash escapes only these.
            (Some('"'), '\\') => match chars.peek() {
                Some('$' | '`' | '"' | '\\') => text.extend(chars.next()),
                Some('\n') => {
                    chars.next();
                }
                _ => text.push(c),
            },
            _ => text.push(c),
        }
    }
    text
}

pub(crate) fn credential_file(path: &str) -> bool {
    // A relative path names the same store as one below a folder.
    let path = if path.starts_with('/') {
        Cow::Borrowed(path)
    } else {
        Cow::Owned(format!("/{path}"))
    };
    let ends = |suffixes: &[&str]| suffixes.iter().any(|suffix| path.ends_with(suffix));
    (path.contains("/.ssh/id_") && !path.ends_with(".pub"))
        || ends(&[
            "/.aws/credentials",
            "/.kube/config",
            "/.netrc",
            "/.gnupg/secring.gpg",
        ])
        || path.contains("/.gnupg/private-keys-v1.d")
        || (path.contains("/.config/gcloud/")
            && ends(&[
                "credentials.db",
                "access_tokens.db",
                "application_default_credentials.json",
            ]))
        || (path.contains("/Keychains/") && ends(&[".keychain-db", ".keychain"]))
}

pub(crate) fn browser_file(path: &str) -> bool {
    [
        "/Login Data",
        "/Cookies",
        "/logins.json",
        "/key4.db",
        "/Cookies.binarycookies",
    ]
    .iter()
    .any(|file| path.ends_with(file))
}

pub(crate) fn wallet_file(path: &str) -> bool {
    path.ends_with("/wallet.dat")
        || path.contains("/Electrum/wallets/")
        || path.contains("/Exodus/exodus.wallet/")
}

pub(crate) fn launch_folder(path: &str) -> bool {
    path.contains("/LaunchAgents/") || path.contains("/LaunchDaemons/")
}

fn shell_startup_file(path: &str) -> bool {
    matches!(
        path.rsplit('/').next(),
        Some(".zshrc" | ".zprofile" | ".zshenv" | ".bashrc" | ".bash_profile" | ".profile")
    )
}

/// Whether the path is one of the shell's network connections.
fn socket_path(path: &str) -> bool {
    path.starts_with("/dev/tcp/") || path.starts_with("/dev/udp/")
}

/// Whether the word after this option names how the command proves who it is,
/// not a file it reads to send: a key, a certificate, a login file, or the
/// remote shell of `rsync`, which carries its own key.
pub(crate) fn takes_identity(name: &str, option: &str) -> bool {
    match name {
        // `-i`, alone or after letters that take no value.
        "scp" => option
            .strip_prefix('-')
            .and_then(|letters| letters.strip_suffix('i'))
            .is_some_and(|flags| flags.chars().all(|c| "346ABCOpqRrsTv".contains(c))),
        // The first letter that takes a value takes the rest of the word as
        // that value, so `e` reads the next word only when it ends the word.
        "rsync" => {
            option == "--rsh"
                || (!option.starts_with("--")
                    && option.strip_prefix('-').is_some_and(|letters| {
                        letters
                            .find(|c| "BefMT@".contains(c))
                            .is_some_and(|at| &letters[at..] == "e")
                    }))
        }
        "curl" => matches!(option, "--key" | "--cert" | "-E" | "--netrc-file"),
        _ => false,
    }
}

impl Scan {
    /// `n` is a `file_redirect` node.
    pub(super) fn redirect(&mut self, n: Node<'_>, s: &str, line: usize) {
        let mut cursor = n.walk();
        // The operator is the unnamed child: `>`, `>>`, `&>`, `>&` and `>|` write.
        let output = n
            .children(&mut cursor)
            .any(|child| !child.is_named() && child.kind().contains('>'));
        // A redirect has one target. The grammar hangs the words after it on the
        // same node, but the shell hands those to the command.
        let Some(destination) = n.child_by_field_name("destination") else {
            return;
        };
        let path = path_text(&s[destination.byte_range()]);
        if socket_path(&path) {
            self.reverse_shell(line);
        }
        if output {
            self.write_destination(&path, line);
        }
    }

    /// The grammar has no `<>`, so a connection opened both ways is read from
    /// the text of a layer that did not parse.
    pub(super) fn read_write_redirects(&mut self, s: &str, origin: Option<usize>) {
        let mut start = 0;
        for (row, text) in s.split('\n').enumerate() {
            let offset = start;
            start += text.len() + 1;
            let line = origin.unwrap_or(row + 1);
            let mut found = None;
            for (at, operator) in text.match_indices("<>") {
                if Instant::now() > self.deadline {
                    self.report.partial(line);
                    return;
                }
                let word: String = text[at + operator.len()..]
                    .trim_start()
                    .chars()
                    .take(SOCKET_PREFIX)
                    .take_while(|c| !c.is_whitespace())
                    .collect();
                if socket_path(&path_text(&word)) {
                    found = Some(at);
                    break;
                }
            }
            let Some(at) = found else {
                continue;
            };
            // A redirect that did parse may have reported this line already.
            if self
                .report
                .findings
                .iter()
                .any(|f| f.id == "reverse-shell" && f.line == line)
            {
                continue;
            }
            self.report.evidence.position.row = row + 1;
            // A nested layer keeps the span of the text that holds it.
            if origin.is_none() {
                self.report.evidence.position.span = Some((offset + at, offset + text.len()));
            }
            self.reverse_shell(line);
        }
    }

    /// Findings for a path that `tee` or an output redirect writes to.
    fn write_destination(&mut self, path: &str, line: usize) {
        if launch_folder(path) {
            self.launch_path(line);
        }
        if shell_startup_file(path) {
            self.startup_write(line);
        }
    }

    pub(super) fn launch_path(&mut self, line: usize) {
        self.report.add(
            line,
            10,
            "launch-path",
            "A file operation references a macOS startup folder.",
        );
    }

    fn startup_write(&mut self, line: usize) {
        self.report.add(
            line,
            0,
            "startup-file",
            "The command references a shell startup file as a write destination.",
        );
    }

    /// Findings that depend only on the resolved command and its words.
    /// Adds no `partial` and removes none: the arms in `Scan::command` still decide that.
    pub(super) fn command_rules(&mut self, name: &str, args: &[&str], line: usize) {
        match name {
            "dscl" if args.iter().any(|a| matches!(*a, "-authonly" | "authonly")) => {
                self.report.add(
                    line,
                    11,
                    "password-validation",
                    "The command requests a password check against the local account directory.",
                );
            }
            "nc" | "netcat" | "ncat" if attaches_program(name, args) => self.reverse_shell(line),
            "tccutil" if args.first() == Some(&"reset") => self.privacy_permissions(line),
            "tee" => {
                for word in args.iter().filter(|a| !a.starts_with('-')) {
                    self.write_destination(&path_text(word), line);
                }
            }
            "crontab" if installs_table(args) => {
                self.report.add(
                    line,
                    10,
                    "scheduled-task",
                    "The command requests installation of scheduled tasks (crontab).",
                );
            }
            "curl" | "wget" if args.iter().any(|a| a.contains("eth_call")) => {
                self.report.add(
                    line,
                    10,
                    "blockchain-lookup",
                    "A request references a smart-contract call (eth_call). Check why the command needs it.",
                );
            }
            "system_profiler" | "ioreg" => {
                self.report.add(
                    line,
                    0,
                    "host-profile",
                    "The command requests details that identify this Mac.",
                );
            }
            _ => (),
        }
    }

    pub(super) fn reverse_shell(&mut self, line: usize) {
        self.report.add(
            line,
            11,
            "reverse-shell",
            "The command requests a connection that can attach a shell or program to a network address.",
        );
    }

    pub(super) fn privacy_permissions(&mut self, line: usize) {
        self.report.add(
            line,
            10,
            "privacy-permissions",
            "The command requests a reset of macOS privacy permissions (TCC) or references their database.",
        );
    }

    /// Note a command under `nohup` that is also sent to the background.
    pub(super) fn background(&mut self, line: usize) {
        self.report.add(
            line,
            0,
            "background",
            "The command requests that a program keep running after the terminal closes.",
        );
    }
}
