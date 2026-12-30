//! Findings that need only a command's name and words, or a redirect's destination.

use super::actions::upload_argument;
use super::explain::command_name;
use super::sinks::standard_input;
use super::{
    Scan, Stage, input_files, input_substitutions, last_stage, literal, owner, unwrapped_stage,
};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ops::Range;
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

/// A path, or a part of one, as it is compared: as it is written, or with
/// `any_case` with the case of its letters folded as the file system of macOS
/// folds it, where `ſ` opens a name with `s` and `ß` one with `ss`.
fn compared(text: &str, any_case: bool) -> Cow<'_, str> {
    if !any_case {
        Cow::Borrowed(text)
    } else if text.is_ascii() {
        // Not `to_ascii_lowercase`, which is inlined and so slow without
        // optimization, on every name of a long list.
        Cow::Owned(text.to_lowercase())
    } else {
        // Down first, as `ẞ` has no other upper case, and up and down again
        // for the letters that have no other lower case.
        Cow::Owned(text.to_lowercase().to_uppercase().to_lowercase())
    }
}

/// The names among the stores that macOS writes with capitals. All the others
/// are written in lower case.
struct Capitals {
    keychains: &'static str,
    electrum: &'static str,
    exodus: &'static str,
    login_data: &'static str,
    binary_cookies: &'static str,
}

/// Those names as they are written, or folded to compare them in any case.
fn capitals(any_case: bool) -> &'static Capitals {
    if any_case {
        &Capitals {
            keychains: "/keychains/",
            electrum: "/electrum/wallets/",
            exodus: "/exodus/exodus.wallet/",
            login_data: "/login data",
            binary_cookies: "/cookies.binarycookies",
        }
    } else {
        &Capitals {
            keychains: "/Keychains/",
            electrum: "/Electrum/wallets/",
            exodus: "/Exodus/exodus.wallet/",
            login_data: "/Login Data",
            binary_cookies: "/Cookies.binarycookies",
        }
    }
}

/// Whether `path` ends in `name`, which starts with `/`, or is that name with
/// no folder in front of it.
fn ends_in(path: &str, name: &str) -> bool {
    path.ends_with(name) || path == &name[1..]
}

/// Whether `part`, which starts with `/`, stands in `path`, or the path starts
/// with it with no folder in front.
fn holds(path: &str, part: &str) -> bool {
    path.contains(part) || path.starts_with(&part[1..])
}

pub(crate) fn credential_file(path: &str) -> bool {
    credential(path, true)
}

fn credential(path: &str, any_case: bool) -> bool {
    let seen = compared(path, any_case);
    let ends = |names: &[&str]| names.iter().any(|name| ends_in(&seen, name));
    // A key is asked whether it is a public one as the name is written too,
    // so `id_rsa.PUB` is not let through.
    let key = |path: &str| holds(path, "/.ssh/id_") && !path.ends_with(".pub");
    key(path)
        || (*seen != *path && key(&seen))
        || ends(&[
            "/.aws/credentials",
            "/.kube/config",
            "/.netrc",
            "/.gnupg/secring.gpg",
        ])
        || holds(&seen, "/.gnupg/private-keys-v1.d")
        || (holds(&seen, "/.config/gcloud/")
            && (seen.ends_with("credentials.db")
                || seen.ends_with("access_tokens.db")
                || seen.ends_with("application_default_credentials.json")))
        || (holds(&seen, capitals(any_case).keychains)
            && (seen.ends_with(".keychain-db") || seen.ends_with(".keychain")))
}

pub(crate) fn browser_file(path: &str) -> bool {
    browser(path, true)
}

fn browser(path: &str, any_case: bool) -> bool {
    let seen = compared(path, any_case);
    let names = capitals(any_case);
    [
        names.login_data,
        "/logins.json",
        "/key4.db",
        names.binary_cookies,
    ]
    .iter()
    .any(|file| ends_in(&seen, file))
        || ends_in(path, "/Cookies")
        // `cookies` is a word for code and folders, so in any case it is a
        // store only below a `Library` folder, where macOS keeps what
        // browsers hold.
        || (any_case && seen.ends_with("/cookies") && holds(&seen, "/library/"))
}

pub(crate) fn wallet_file(path: &str) -> bool {
    wallet(path, true)
}

fn wallet(path: &str, any_case: bool) -> bool {
    let seen = compared(path, any_case);
    let names = capitals(any_case);
    ends_in(&seen, "/wallet.dat") || holds(&seen, names.electrum) || holds(&seen, names.exodus)
}

/// Whether the path is a credential, browser or wallet store.
fn store_file(path: &str) -> bool {
    credential_file(path) || browser_file(path) || wallet_file(path)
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

/// How many parts of one statement are read to tell a port check. A fixed bound
/// keeps a statement with many redirects linear to read. A longer statement is
/// not a port check.
const PORT_CHECK_PARTS: usize = 32;

/// Whether the shell passes the word on without expanding anything in it.
fn literal_word(word: &str) -> bool {
    literal(word) == Some("")
        || (command_name(word).is_some() && !word.contains("<(") && !word.contains(">("))
}

/// Whether the shell's own command of this name reads no input and, given
/// literal arguments, at most prints them. For `printf` that holds only with
/// the format alone: a shell can evaluate the name after `-v`, or an argument
/// that the format reads as a number, and that can run a command.
fn only_prints(name: &str) -> bool {
    matches!(name, "echo" | "printf" | ":" | "true")
}

/// Whether `n`, a redirect to or from a socket, only checks that a port
/// answers: it opens the connection for nothing, or for a command that at most
/// prints literal text, and no other stream leaves the statement. `own_shell`
/// is `Scan::own_shell` for the layer that holds `n`.
fn port_check(n: Node<'_>, s: &str, own_shell: bool) -> bool {
    // A redirect can also hang on a function, whose body it then feeds, or on
    // a substitution, which takes what it reads.
    if !n
        .parent()
        .is_some_and(|p| matches!(p.kind(), "command" | "redirected_statement"))
    {
        return false;
    }
    let plain = n
        .child(0)
        .is_some_and(|operator| matches!(operator.kind(), "<" | ">"));
    // The grammar reads some descriptor numbers as a word in front.
    if !plain || s[..n.start_byte()].ends_with(|c: char| c.is_ascii_digit()) {
        return false;
    }
    // The nodes that make up one statement. `!` changes only its result.
    let whole = |kind| matches!(kind, "command" | "redirected_statement" | "negated_command");
    let mut statement = n;
    while let Some(parent) = statement.parent().filter(|p| whole(p.kind())) {
        statement = parent;
    }
    if statement.parent().is_some_and(|p| p.kind() == "pipeline") {
        return false;
    }
    // The command's name and arguments, in the order they are written.
    let mut words = Vec::new();
    let mut parts = vec![statement];
    while let Some(part) = parts.pop() {
        if part.named_child_count() > PORT_CHECK_PARTS {
            return false;
        }
        match part.kind() {
            kind if whole(kind) => {
                let inside: Vec<_> = super::children(part).collect();
                parts.extend(inside.into_iter().rev());
            }
            "file_redirect" => {
                let mut cursor = part.walk();
                let mut destinations = part.children_by_field_name("destination", &mut cursor);
                let target = destinations.next().map(|d| path_text(&s[d.byte_range()]));
                if part.id() != n.id() && target.as_deref() != Some("/dev/null") {
                    return false;
                }
                // The grammar hangs the words after the target here.
                words.extend(destinations);
            }
            "command_name" | "word" | "string" | "raw_string" | "number" | "concatenation" => {
                words.push(part);
            }
            // Another sort of statement, a substitution, a here-document, or an
            // assignment, which can run a command that reads the socket.
            _ => return false,
        }
    }
    let mut words = words.iter().map(|word| &s[word.byte_range()]);
    let Some(name) = words.next() else {
        // With no command to take the input, a substitution takes it. One around
        // an `eval` is not in the tree of the text that `eval` runs.
        return own_shell
            && !statement.parent().is_some_and(|p| {
                matches!(p.kind(), "command_substitution" | "process_substitution")
            });
    };
    // Only the bare name is the shell's own command. With a folder in front it
    // names a program, which can read the socket.
    let Some(name) = command_name(name).filter(|name| only_prints(name)) else {
        return false;
    };
    let args: Vec<_> = words.collect();
    let format_alone = match args.as_slice() {
        [format] => !path_text(format).starts_with('-'),
        [end, _] => path_text(end) == "--",
        _ => false,
    };
    (name != "printf" || format_alone) && args.into_iter().all(literal_word)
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

/// Whether the option of `scp` or `rsync` takes the next word as its value,
/// where that value can be taken for a file to copy or for a place on another
/// host: the key or the remote shell, an option of `ssh`, or a pattern, a
/// path, a format or a pair of names of `rsync`.
fn takes_path_or_pattern(name: &str, option: &str) -> bool {
    // The letters before the one that takes a value, where it ends the word.
    let ends = |takes_value: &str| {
        option.strip_prefix('-').and_then(|letters| {
            let at = letters.find(|c| takes_value.contains(c))?;
            (at + 1 == letters.len()).then_some(&letters[..at])
        })
    };
    takes_identity(name, option)
        || match name {
            "scp" => ends("cDFiJloPSX")
                .is_some_and(|flags| flags.chars().all(|c| "346ABCOpqRrsTv".contains(c))),
            "rsync" => {
                matches!(
                    option,
                    "--exclude"
                        | "--include"
                        | "--filter"
                        | "--exclude-from"
                        | "--include-from"
                        | "--files-from"
                        | "--password-file"
                        | "--log-file"
                        | "--backup-dir"
                        | "--compare-dest"
                        | "--copy-dest"
                        | "--link-dest"
                        | "--partial-dir"
                        | "--temp-dir"
                        | "--rsync-path"
                        | "--suffix"
                        | "--out-format"
                        | "--log-file-format"
                        | "--chown"
                        | "--usermap"
                        | "--groupmap"
                ) || (!option.starts_with("--") && ends("BefMT@").is_some())
            }
            _ => false,
        }
}

/// Whether `scp` or `rsync` copies a file or a folder of a store from this
/// machine to another host. The place to copy to is not always the last word,
/// for the value of an option can follow it, so any place on another host
/// behind the store is one.
fn copies_a_store(name: &str, words: &[String]) -> bool {
    let mut operands = Vec::new();
    let (mut options, mut value) = (true, false);
    for word in words.iter().map(String::as_str) {
        if std::mem::take(&mut value) {
        } else if options && word == "--" {
            options = false;
        } else if options && word.starts_with('-') {
            value = takes_path_or_pattern(name, word);
        } else {
            operands.push(word);
        }
    }
    operands
        .iter()
        .position(|file| {
            !remote_place(file) && (store_file(file) || store_folder(file.trim_end_matches("/.")))
        })
        .is_some_and(|at| operands[at..].iter().any(|place| remote_place(place)))
}

/// Whether `scp` and `rsync` read the operand as a place on another host: a
/// colon stands before any slash, with a name in front of it, as in `host:`,
/// `user@host:/tmp/` and `rsync://host/module/`.
fn remote_place(operand: &str) -> bool {
    operand
        .split_once(':')
        .is_some_and(|(host, _)| !host.is_empty() && !host.contains('/'))
}

/// A sort of sensitive file that a command's words name.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Named {
    Browser,
    Wallet,
    Credential,
    /// The database of macOS privacy permissions.
    Privacy,
}

/// Which of the words are names that the command looks for or leaves out, as
/// behind `find -name` and `--exclude`, and so no files that it reads.
pub(crate) fn pattern_words(name: &str, args: &[&str]) -> Vec<bool> {
    let mut before = "";
    // `zip` takes every name behind `-x` or `-i`, up to the next option.
    let mut listed = false;
    args.iter()
        .map(|&word| {
            let looked_for = match name {
                "find" => matches!(
                    before,
                    "-name"
                        | "-iname"
                        | "-path"
                        | "-ipath"
                        | "-wholename"
                        | "-iwholename"
                        | "-regex"
                        | "-iregex"
                ),
                "tar" | "rsync" | "ditto" => {
                    matches!(before, "--exclude" | "--include" | "--filter")
                }
                "zip" => listed && !word.starts_with('-'),
                _ => false,
            };
            if word.starts_with('-') {
                listed = matches!(word, "-x" | "-i" | "--exclude" | "--include");
            }
            before = word;
            looked_for
        })
        .collect()
}

/// Whether a command names a browser or wallet file with a word, where
/// `looked_for` says that it is one of `pattern_words`. A name with no folder
/// in front of it is one only where the command takes it for a file: behind
/// `grep` it can be what is searched for, and behind `find -name` what is
/// looked for.
fn names_browser_or_wallet(name: &str, looked_for: bool, path: &str) -> bool {
    let read = path.contains('/')
        || (!looked_for
            && matches!(
                name,
                "" | "cat"
                    | "cp"
                    | "mv"
                    | "tar"
                    | "zip"
                    | "ditto"
                    | "rsync"
                    | "sqlite3"
                    | "scp"
                    | "curl"
                    | "find"
                    | "ls"
                    | "echo"
                    | "printf"
            ));
    read && (browser(path, !looked_for) || wallet(path, !looked_for))
}

/// The sorts of sensitive file named by a command that reads or copies files,
/// each once, in the order the words name them. `args` and `raw` are the same
/// words, with and without their surrounding quotes removed.
pub(crate) fn sensitive_files(name: &str, args: &[&str], raw: &[&str]) -> Vec<Named> {
    let mut found = Vec::new();
    if !matches!(
        name,
        "cat"
            | "cp"
            | "mv"
            | "tar"
            | "zip"
            | "ditto"
            | "rsync"
            | "sqlite3"
            | "scp"
            | "curl"
            | "find"
    ) {
        return found;
    }
    let mut note = |sort| {
        if !found.contains(&sort) {
            found.push(sort);
        }
    };
    let identity = |i: usize| i > 0 && takes_identity(name, args[i - 1]);
    // The last operand of a copy is written to, not read.
    let destination = if matches!(name, "cp" | "mv" | "scp" | "rsync" | "ditto") {
        let operands: Vec<_> = (0..args.len())
            .filter(|&i| !args[i].starts_with('-') && !identity(i))
            .collect();
        operands.get(1..).and_then(|others| others.last()).copied()
    } else {
        None
    };
    let patterns = pattern_words(name, args);
    for (i, (arg, word)) in args.iter().zip(raw).enumerate() {
        let path = path_text(word);
        // A name that is only looked for or left out is compared with its
        // case, and with no folder in front of it is no file.
        let looked_for = patterns[i];
        let read = |path: &str| path.contains('/') || !looked_for;
        let browser_at = |path: &str| read(path) && browser(path, !looked_for);
        let wallet_at = |path: &str| read(path) && wallet(path, !looked_for);
        if browser_at(arg) || browser_at(&path) {
            note(Named::Browser);
        }
        if wallet_at(arg) || wallet_at(&path) {
            note(Named::Wallet);
        }
        // A file argument is written as a path, which leaves out options
        // and command strings such as `rsync -e "ssh -i …"`.
        if !path.starts_with(['/', '~', '.', '$']) {
            continue;
        }
        if destination != Some(i) && !identity(i) && credential(&path, !looked_for) {
            note(Named::Credential);
        }
        if path.ends_with("/TCC.db") {
            note(Named::Privacy);
        }
    }
    found
}

/// `curl`'s short options that take no value.
const CURL_FLAGS: &str = "012346:#aBfgGiIjJklLMnNOpqRsSvVZ";

/// `wget`'s short options that take a value.
const WGET_VALUED: &str = "aeiloABDIOPQRTUXtw";

/// A cluster of short options such as `-sTfile`, from the first letter in it
/// that takes a value: `Tfile`. The cluster is read as `getopt` reads it, so
/// that letter ends it. `None` where the word is no cluster, or no flag stands
/// in front of the letter.
fn after_flags(word: &str, takes_value: impl Fn(char) -> bool) -> Option<&str> {
    let letters = word.strip_prefix('-').filter(|l| !l.starts_with('-'))?;
    let (at, _) = letters.char_indices().find(|&(_, c)| takes_value(c))?;
    (at > 0).then(|| &letters[at..])
}

/// A cluster of `curl` options such as `-sTfile` as the upload option in it,
/// with what follows attached: `-Tfile`. Any other word is unchanged.
fn upload_option(word: String) -> String {
    match after_flags(&word, |c| !CURL_FLAGS.contains(c)) {
        Some(rest) if rest.starts_with(['T', 'd', 'F', 'H']) => format!("-{rest}"),
        _ => word,
    }
}

/// A `curl` option written with `--expand-` in front sends what the plain one
/// does, with variables put in: the word without it. `--expand-variable` sends
/// nothing itself.
fn unexpanded(word: &str) -> Cow<'_, str> {
    match word.strip_prefix("--expand-") {
        Some(option) if option != "variable" => Cow::Owned(format!("--{option}")),
        _ => Cow::Borrowed(word),
    }
}

/// The words of a `curl` or `wget` command, in their places, with each word
/// that sends data spelled as an option that `upload_argument` knows: a
/// `curl` option taken out of its cluster, and another option or setting that
/// sends a file written as the upload option that reads its value alike. Also
/// the places of the words that name a list of addresses: `wget` reads that to
/// fetch them, so it is reported only where the file is a store.
fn upload_words(name: &str, words: &[&str]) -> (Vec<String>, HashSet<usize>) {
    let mut spelled: Vec<_> = words.iter().map(|word| (*word).to_owned()).collect();
    let mut lists = HashSet::new();
    match name {
        "curl" => {
            let sent = sent_variables(words);
            for (at, word) in words.iter().enumerate() {
                let next = words.get(at + 1).copied().unwrap_or_default();
                let word = upload_option(unexpanded(word).into_owned());
                spelled[at] = if sent.contains(&(at + 1)) {
                    // `--variable` takes `name@file` and `name=text` as
                    // `--data-urlencode` does.
                    "--data-urlencode".to_owned()
                } else if word == "--url-query" {
                    // It takes what `--data-urlencode` takes, and after a `+`
                    // it sends the rest as written.
                    match next.starts_with('+') {
                        true => "--data-raw".to_owned(),
                        false => "--data-urlencode".to_owned(),
                    }
                } else {
                    header_file(&word, next).unwrap_or(word)
                };
            }
        }
        "wget" => {
            // Whether the word is the command that `-e` before it runs.
            let mut runs = false;
            for (at, word) in words.iter().enumerate() {
                let command = if std::mem::take(&mut runs) {
                    *word
                } else {
                    match wget_option(word) {
                        Some(('i', file)) => {
                            spelled[at] = match file {
                                "" => "--post-file".to_owned(),
                                _ => format!("--post-file={file}"),
                            };
                            lists.insert(at);
                            continue;
                        }
                        Some(('e', command)) => {
                            runs = command.is_empty();
                            command
                        }
                        _ => continue,
                    }
                };
                if let Some((option, list)) = wgetrc_upload(command) {
                    spelled[at] = option;
                    if list {
                        lists.insert(at);
                    }
                }
            }
        }
        _ => (),
    }
    (spelled, lists)
}

/// The upload option that a header option of `curl` stands for where it sends
/// the lines of a file as headers, as `-H @file` and `--proxy-header @file` do.
/// `curl` leaves out a line that has no colon.
fn header_file(option: &str, next: &str) -> Option<String> {
    if matches!(option, "-H" | "--header" | "--proxy-header") {
        return next.starts_with('@').then(|| "--data-binary".to_owned());
    }
    let file = option.strip_prefix("-H").filter(|f| f.starts_with('@'))?;
    Some(format!("--data-binary={file}"))
}

/// The `--expand-` options of `curl` whose value names what stays on this
/// machine.
const CURL_LOCAL_EXPANSIONS: &[&str] = &[
    "output",
    "output-dir",
    "dump-header",
    "cookie-jar",
    "trace",
    "trace-ascii",
    "stderr",
    "write-out",
    "etag-save",
    "libcurl",
];

/// The places of the words that set a `curl` variable which something that
/// `curl` sends expands. An option written with `--expand-` in front puts a
/// variable where `{{name}}` stands. The words are read from the last to the
/// first, so that a variable made from another is followed back, and one that
/// is set after its use, which expands to nothing, is not. A configuration
/// file that expands a variable is not read.
fn sent_variables(words: &[&str]) -> HashSet<usize> {
    let mut names = HashSet::new();
    let mut places = HashSet::new();
    let end = words.iter().position(|word| *word == "--");
    for at in (0..end.unwrap_or(words.len())).rev() {
        let Some(value) = words.get(at + 1) else {
            continue;
        };
        match words[at] {
            "--variable" | "--expand-variable" => {
                let name = leading_name(value.strip_prefix('%').unwrap_or(value));
                if names.contains(name) {
                    places.insert(at + 1);
                    // The text or the path can itself be made from variables.
                    if words[at] == "--expand-variable" {
                        names.extend(expansions(value));
                    }
                }
            }
            word => {
                if word
                    .strip_prefix("--expand-")
                    .is_some_and(|option| !CURL_LOCAL_EXPANSIONS.contains(&option))
                {
                    names.extend(expansions(value));
                }
            }
        }
    }
    places
}

/// The name of a `curl` variable at the start of `text`.
fn leading_name(text: &str) -> &str {
    let end = text.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    &text[..end.unwrap_or(text.len())]
}

/// The variables that `value` expands, as `k` in `{{k}}` and `{{k:b64}}`.
fn expansions(value: &str) -> impl Iterator<Item = &str> {
    value.match_indices("{{").filter_map(|(at, open)| {
        let rest = &value[at + open.len()..];
        let name = leading_name(rest);
        rest[name.len()..].starts_with(['}', ':']).then_some(name)
    })
}

/// The option of `wget` in the word that runs a command or names a list of
/// addresses, as `e` or `i`, with what the word holds of its value. The value
/// is empty where it is the next word.
fn wget_option(word: &str) -> Option<(char, &str)> {
    if let Some(long) = word.strip_prefix("--") {
        let (option, value) = long.split_once('=').unwrap_or((long, ""));
        // Three letters of either name stand for no other.
        let starts = |name: &str| option.len() >= 3 && name.starts_with(option);
        return match () {
            _ if starts("execute") => Some(('e', value)),
            _ if starts("input-file") => Some(('i', value)),
            _ => None,
        };
    }
    let letters = word.strip_prefix('-')?;
    // The first letter that takes a value takes the rest of the word.
    let at = letters.find(|c| WGET_VALUED.contains(c))?;
    let mut rest = letters[at..].chars();
    let option = rest.next().filter(|option| matches!(option, 'e' | 'i'))?;
    Some((option, rest.as_str()))
}

/// The name of a command of `.wgetrc` as `wget` reads it: case, `_` and `-`
/// are ignored.
fn wgetrc_name(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '_' | '-') && !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Whether the word `at` of a `wget` command is a command of `.wgetrc`, given
/// by `-e`, whose value `wget` sends: a header, the user agent, the referer or
/// the credentials.
fn sent_setting(words: &[&str], at: usize) -> bool {
    let command = match wget_option(words[at]) {
        Some(('e', command)) => command,
        _ => {
            let before = at
                .checked_sub(1)
                .and_then(|before| wget_option(words[before]));
            if before != Some(('e', "")) {
                return false;
            }
            words[at]
        }
    };
    command.split_once('=').is_some_and(|(name, _)| {
        matches!(
            wgetrc_name(name).as_str(),
            "header"
                | "useragent"
                | "referer"
                | "user"
                | "password"
                | "httpuser"
                | "httppassword"
                | "httppasswd"
        )
    })
}

/// The upload option that a command of `.wgetrc` stands for, and whether the
/// file it names is a list of addresses.
fn wgetrc_upload(command: &str) -> Option<(String, bool)> {
    let (name, value) = command.split_once('=')?;
    let name = wgetrc_name(name);
    let option = match name.as_str() {
        "postfile" | "input" => "--post-file",
        "bodyfile" => "--body-file",
        "postdata" => "--post-data",
        "bodydata" => "--body-data",
        _ => return None,
    };
    Some((format!("{option}={}", value.trim_start()), name == "input"))
}

/// The commands that `rsync`, `ssh`, `scp` or `sftp` is told to run on this
/// machine to make its connection: the remote shell of `rsync`, and the
/// settings of `ssh` that run one.
pub(crate) fn connection_commands(name: &str, raw: &[&str]) -> Vec<String> {
    if !matches!(name, "rsync" | "ssh" | "scp" | "sftp") {
        return Vec::new();
    }
    let words: Vec<_> = raw.iter().map(|word| path_text(word)).collect();
    let commands: Vec<&str> = if name == "rsync" {
        words
            .iter()
            .take_while(|word| *word != "--")
            .enumerate()
            .filter_map(|(at, word)| remote_shell(word, words.get(at + 1).map(String::as_str)))
            .collect()
    } else {
        let settings: Vec<_> = ssh_settings(name, &words)
            .into_iter()
            .filter_map(setting_parts)
            .collect();
        let is = |key: &str, name: &str| key.eq_ignore_ascii_case(name);
        // `scp` and `sftp` turn `LocalCommand` off before they read what they
        // are given.
        let local = name == "ssh"
            && settings.iter().any(|(key, value)| {
                is(key, "PermitLocalCommand") && (is(value, "yes") || is(value, "true"))
            });
        settings
            .into_iter()
            .filter(|(key, _)| {
                is(key, "ProxyCommand")
                    || is(key, "KnownHostsCommand")
                    || local && is(key, "LocalCommand")
            })
            .map(|(_, command)| command)
            .collect()
    };
    commands
        .into_iter()
        .filter(|command| worth_reading(command))
        .map(str::to_owned)
        .collect()
}

/// The command that `word` gives `rsync` where it sets `RSYNC_RSH`, the remote
/// shell that `rsync` takes without `-e`.
pub(crate) fn rsync_shell(word: &str) -> Option<String> {
    // The quotes can be around the whole word, as in `env "RSYNC_RSH=…"`.
    let text = path_text(word);
    let command = text.strip_prefix("RSYNC_RSH=")?;
    worth_reading(command).then(|| command.to_owned())
}

/// The remote shell that the word of `rsync` gives: `-e`, alone or after
/// other letters, or `--rsh`.
fn remote_shell<'a>(word: &'a str, next: Option<&'a str>) -> Option<&'a str> {
    if let Some(command) = word.strip_prefix("--rsh=") {
        return Some(command);
    }
    if takes_identity("rsync", word) {
        return next;
    }
    let letters = word.strip_prefix('-').filter(|l| !l.starts_with('-'))?;
    let at = letters.find(|c| "BefMT@".contains(c))?;
    letters[at..].strip_prefix('e')
}

/// The settings that `-o` gives `ssh`, or gives `scp` or `sftp` to hand on to
/// it. `ssh` takes options after the host too, up to the command to run there.
fn ssh_settings<'a>(name: &str, words: &'a [String]) -> Vec<&'a str> {
    // The options of each that take no value.
    let flags = match name {
        "scp" => "346ABCOpqRrsTv",
        "sftp" => "46AaCfNpqrv",
        _ => "46AaCfGgKkMNnqsTtVvXxYyZ",
    };
    let (mut settings, mut operands) = (Vec::new(), 0);
    let mut words = words.iter().map(String::as_str);
    while let Some(word) = words.next() {
        if word == "--" {
            break;
        }
        let Some(letters) = word.strip_prefix('-') else {
            operands += 1;
            // The host, and then what runs on it.
            if name == "ssh" && operands == 2 {
                break;
            }
            continue;
        };
        let Some(at) = letters.find(|c| !flags.contains(c)) else {
            continue;
        };
        let mut rest = letters[at..].chars();
        let option = rest.next();
        let value = match rest.as_str() {
            "" => words.next(),
            attached => Some(attached),
        };
        if option == Some('o') {
            settings.extend(value);
        }
    }
    settings
}

/// The name and the value of a setting of `ssh`, as in `Name=value` and
/// `Name value`.
fn setting_parts(setting: &str) -> Option<(&str, &str)> {
    let setting = setting.trim_start();
    let at = setting.find(|c: char| c == '=' || c.is_whitespace())?;
    let (key, value) = setting.split_at(at);
    let value = value.trim_start();
    Some((key, value.strip_prefix('=').unwrap_or(value).trim_start()))
}

/// Whether the command can hold something to report. A program's name alone
/// cannot, and neither can a plain `ssh`, of whose words only a setting that
/// runs a command is read.
fn worth_reading(command: &str) -> bool {
    let mut words = command.split_whitespace();
    command.contains([';', '&', '|', '<', '>', '$', '`', '(', ')', '\n'])
        || words.next().is_some_and(|program| {
            program.rsplit('/').next() != Some("ssh")
                || command.to_ascii_lowercase().contains("command")
        }) && words.next().is_some()
}

/// A word of `curl` or `wget` as the option it gives: without the `--expand-`
/// of `curl`, and without the flags in front of it in a cluster such as `-sH`
/// or `-qU`.
fn given_option<'a>(name: &str, word: &'a str) -> Cow<'a, str> {
    let curl = name == "curl";
    let word = if curl {
        unexpanded(word)
    } else {
        Cow::Borrowed(word)
    };
    let alone = after_flags(&word, |c| match curl {
        true => !CURL_FLAGS.contains(c),
        false => WGET_VALUED.contains(c),
    })
    .map(|rest| format!("-{rest}"));
    alone.map_or(word, Cow::Owned)
}

/// Whether `curl` or `wget` sends the word `at` of `words` to the server as
/// it is written: the address, or the value of an option that sets a header,
/// the user agent, the referer, the credentials or a cookie, also as a command
/// that `wget -e` runs. A word that follows any other option that may take a
/// value counts only where it is written with a scheme.
fn sent_word(name: &str, words: &[&str], at: usize) -> bool {
    let sends: &[&str] = if name == "curl" {
        &[
            "-H",
            "--header",
            "--proxy-header",
            "-A",
            "--user-agent",
            "-e",
            "--referer",
            "-u",
            "--user",
            "--oauth2-bearer",
            "-b",
            "--cookie",
        ]
    } else {
        &[
            "--header",
            "-U",
            "--user-agent",
            "--referer",
            "--user",
            "--password",
            "--http-user",
            "--http-password",
        ]
    };
    if name == "wget" && sent_setting(words, at) {
        return true;
    }
    let word = given_option(name, words[at]);
    if word.starts_with('-') {
        // The value is attached to its option.
        return sends.iter().any(|option| {
            word.strip_prefix(option).is_some_and(|value| {
                if option.starts_with("--") {
                    value.starts_with('=')
                } else {
                    !value.is_empty()
                }
            })
        });
    }
    let before = at
        .checked_sub(1)
        .map(|before| given_option(name, words[before]));
    let Some(before) = before else {
        return true;
    };
    if !before.starts_with('-') || sends.contains(&&*before) || word.contains("://") {
        return true;
    }
    // After a cluster of `curl` options that take no value.
    name == "curl"
        && !before.starts_with("--")
        && before[1..].chars().all(|c| CURL_FLAGS.contains(c))
}

fn is_form(option: &str) -> bool {
    option.starts_with("-F") || option.starts_with("--form")
}

/// The file that the value of an upload option names, if it names one. Some
/// options take a path. `--data-raw` sends its value as written. In any other
/// value the path follows `@`, or `<` in a form field, up to the settings that
/// follow a `;`.
fn named_file<'a>(option: &str, value: &'a str) -> Option<&'a str> {
    if ["-T", "--upload-file", "--post-file", "--body-file"]
        .iter()
        .any(|takes_path| option.starts_with(takes_path))
    {
        return Some(value);
    }
    if option.starts_with("--data-raw") {
        return None;
    }
    let marks: &[char] = if is_form(option) { &['@', '<'] } else { &['@'] };
    let (_, named) = value.split_once(marks)?;
    named.split(';').next()
}

/// The files that the value of an upload option names: the one that
/// `named_file` reads, and for a form field those that `curl` reads: the one
/// behind `<`, those of the list behind `@` and those that hold its headers.
/// The first comes first and stays, so the others can only add to a reading.
fn named_files<'a>(option: &str, value: &'a str) -> Vec<&'a str> {
    let mut files: Vec<_> = named_file(option, value).into_iter().collect();
    if is_form(option) {
        // Behind `<` stands one name, and there is no list.
        files.extend(
            value
                .split_once('=')
                .and_then(|(_, content)| content.strip_prefix('<'))
                .map(|rest| form_word(rest, &[';']).0),
        );
        files.extend(listed_files(value));
        files.extend(header_files(value));
    }
    files
}

/// The files whose lines a form field of `curl` sends as its headers, as in
/// `f=@a;headers=@b` and `f=text;headers=<b`. Where the whole setting is in
/// quotes, as in `headers="@b"`, it is a header as it is written, and `-` is
/// not standard input here. A `;` or a `,` in quotes is not told apart, which
/// can only name more.
fn header_files(value: &str) -> impl Iterator<Item = &str> {
    const SETTING: &str = "headers=";
    value.match_indices([';', ',']).filter_map(|(at, _)| {
        let setting = value[at + 1..].trim_start();
        let name = setting.get(..SETTING.len())?;
        let held = setting[SETTING.len()..].strip_prefix(['@', '<'])?;
        let file = form_word(held, &[';', ',']).0;
        (name.eq_ignore_ascii_case(SETTING) && file != "-").then_some(file)
    })
}

/// The files of the list that a form field of `curl` names behind `@`, as in
/// `f=@a,b;type=text/plain,c`. A `;` starts a setting of the file in front of
/// it.
fn listed_files(value: &str) -> Vec<&str> {
    let Some(mut rest) = value
        .split_once('=')
        .and_then(|(_, content)| content.strip_prefix('@'))
    else {
        return Vec::new();
    };
    let (mut files, mut is_file) = (Vec::new(), true);
    loop {
        let (word, left) = form_word(rest, &[',', ';']);
        if is_file {
            files.push(word);
        }
        let Some(separator) = left.chars().next() else {
            return files;
        };
        is_file = separator == ',';
        rest = &left[1..];
    }
}

/// The word that `curl` reads at the start of a part of a form value, and what
/// is left from the separator that ends it. Blanks in front of it are skipped.
/// A word that a quote opens ends at the quote that closes it, and what
/// follows that is dropped. A quote that nothing closes is part of the word.
fn form_word<'a>(text: &'a str, separators: &[char]) -> (&'a str, &'a str) {
    let text = text.trim_start();
    let quoted = text
        .strip_prefix('"')
        .and_then(|held| closing_quote(held).map(|at| (&held[..at], &held[at + 1..])));
    let behind = quoted.map_or(text, |(_, behind)| behind);
    let end = behind.find(separators).unwrap_or(behind.len());
    let word = quoted.map_or_else(|| behind[..end].trim_end(), |(word, _)| word);
    (word, &behind[end..])
}

/// The place of the first quote that no backslash escapes.
fn closing_quote(text: &str) -> Option<usize> {
    let mut escaped = false;
    text.char_indices()
        .find(|&(_, c)| {
            let closes = c == '"' && !escaped;
            escaped = c == '\\' && !escaped;
            closes
        })
        .map(|(at, _)| at)
}

/// The most names that are made of the globs of files to upload, over one
/// text, beside those of the small ones.
pub(crate) const GLOBBED_NAMES: usize = 10_000;

/// A glob that makes no more names than this is made however many were made
/// before it, so that large ones in front of it do not hide it.
const SMALL_GLOB: usize = 16;

/// No system opens a longer path, or a file with a longer name.
const PATH_LIMIT: usize = 4096;
const NAME_LIMIT: usize = 255;

/// What a set in braces or a range in brackets at the start of `text` stands
/// for, and the length of what is written for it.
fn glob(text: &str) -> Option<(Glob, usize)> {
    if text.starts_with('{') {
        return set_items(text);
    }
    let inner = text.strip_prefix('[')?;
    // The search ends at what no range holds, the next `[` among it, so that
    // many brackets that nothing closes are each read once.
    let end = inner
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | ' ' | '\t')))?;
    if !inner[end..].starts_with(']') {
        return None;
    }
    let inner = &inner[..end];
    let (ends, step) = match inner.split_once(':') {
        Some((ends, step)) => (ends, step.parse().ok().filter(|&step| step > 0)?),
        None => (inner, 1u64),
    };
    let (from, to) = ends.split_once('-')?;
    let letter = |end: &str| match end.as_bytes() {
        [byte] if byte.is_ascii_alphabetic() => Some(u64::from(*byte)),
        _ => None,
    };
    let number = |end: &str| {
        let digits = !end.is_empty() && end.bytes().all(|byte| byte.is_ascii_digit());
        digits.then(|| end.parse::<u64>().ok()).flatten()
    };
    let (first, last, width) = match (letter(from), letter(to)) {
        (Some(first), Some(last)) => (first, last, None),
        _ => {
            // A number that is written with a zero keeps its width. One
            // that is padded further than a name can be long names no file.
            let width = if from.starts_with('0') { from.len() } else { 0 };
            if width > NAME_LIMIT {
                return None;
            }
            // `curl` skips blanks behind the `-` of a range of numbers.
            let to = to.trim_start_matches([' ', '\t']);
            (number(from)?, number(to)?, Some(width))
        }
    };
    (first <= last).then_some((
        Glob::Range {
            first,
            last,
            step,
            width,
        },
        end + 2,
    ))
}

/// The items of the set in braces that starts `text`, and the length of what
/// is written for it. Inside it a `\` leaves the character behind it as it is.
/// `curl` refuses a set inside another and an empty one. The shell fills
/// `${…}`, and `xargs` fills `{}`, before `curl` reads the set around them, so
/// those are kept as written.
fn set_items(text: &str) -> Option<(Glob, usize)> {
    let mut items = vec![String::new()];
    let mut chars = text.char_indices().skip(1);
    while let Some((at, c)) = chars.next() {
        match c {
            ',' => items.push(String::new()),
            '$' if text[at + 1..].starts_with('{') => {
                let item = items.last_mut()?;
                item.push(c);
                for (_, c) in chars.by_ref() {
                    item.push(c);
                    if c == '}' {
                        break;
                    }
                }
            }
            '{' if text[at + 1..].starts_with('}') => {
                items.last_mut()?.push_str("{}");
                chars.next();
            }
            '{' | '[' => return None,
            '}' => {
                let holds = items.len() > 1 || !items[0].is_empty();
                return holds.then_some((Glob::Set(items), at + 1));
            }
            _ => {
                let c = if c == '\\' { chars.next()?.1 } else { c };
                items.last_mut()?.push(c);
            }
        }
    }
    None
}

enum Glob {
    /// The items between braces.
    Set(Vec<String>),
    /// The numbers or, where there is no width, the letters of a range.
    Range {
        first: u64,
        last: u64,
        step: u64,
        width: Option<usize>,
    },
}

impl Glob {
    fn count(&self) -> usize {
        match self {
            Glob::Set(items) => items.len(),
            Glob::Range {
                first, last, step, ..
            } => usize::try_from((last - first) / step)
                .map_or(usize::MAX, |count| count.saturating_add(1)),
        }
    }

    /// Ask it only of a glob whose count is within the limits.
    fn choices(self) -> Vec<String> {
        let count = self.count() as u64;
        match self {
            Glob::Set(items) => items,
            Glob::Range {
                first,
                last,
                step,
                width,
            } => (0..count)
                .map(|at| first + at * step)
                .filter(|&value| value <= last)
                .map(|value| match width {
                    Some(width) => format!("{value:0width$}"),
                    None => char::from(value as u8).to_string(),
                })
                .collect(),
        }
    }
}

/// The names that `curl -T` makes of one that holds sets or ranges, as
/// `{a,b}` and `report[1-3].pdf` do: none where the option is another or the
/// name holds neither. `None` where they are more than `SMALL_GLOB` and more
/// than `left`, which is what remains for the whole text. Outside braces a `\`
/// keeps a brace or a bracket as written, and `${…}` is a variable of the
/// shell. `-g`, which turns this off, is not asked.
fn globbed_names(option: &str, value: &str, left: &mut usize) -> Option<Vec<String>> {
    if !(option.starts_with("-T") || option.starts_with("--upload-file"))
        || !value.contains(['{', '['])
    {
        return Some(Vec::new());
    }
    fn append(names: &mut Vec<String>, text: &str) {
        names.retain(|name| name.len() + text.len() <= PATH_LIMIT);
        for name in names {
            name.push_str(text);
        }
    }
    // The globs that make more than one name, each behind what is written in
    // front of it. The names are counted before any is made.
    let mut globs = Vec::new();
    let mut count = 1usize;
    let mut literal = String::new();
    let mut rest = value;
    while let Some(c) = rest.chars().next() {
        if let Some(escaped) = rest.strip_prefix('\\').and_then(|after| {
            after
                .chars()
                .next()
                .filter(|&next| matches!(next, '{' | '}' | '[' | ']'))
        }) {
            literal.push(escaped);
            rest = &rest[2..];
        } else if rest.starts_with("${") {
            let end = rest.find('}').map_or(rest.len(), |at| at + 1);
            literal.push_str(&rest[..end]);
            rest = &rest[end..];
        } else if let Some((glob, length)) = glob(rest) {
            let many = glob.count();
            if many == 1 {
                // One choice is as good as written, and the names are not
                // gone through for it.
                literal.extend(glob.choices());
            } else {
                count = count.saturating_mul(many);
                globs.push((std::mem::take(&mut literal), glob));
            }
            rest = &rest[length..];
        } else {
            literal.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    if count > SMALL_GLOB && count > *left {
        return None;
    }
    *left = left.saturating_sub(count);
    let mut names = vec![String::new()];
    for (before, glob) in globs {
        append(&mut names, &before);
        let choices = glob.choices();
        names = names
            .iter()
            .flat_map(|name| {
                choices
                    .iter()
                    .filter(|choice| name.len() + choice.len() <= PATH_LIMIT)
                    .map(move |choice| format!("{name}{choice}"))
            })
            .collect();
    }
    append(&mut names, &literal);
    Some(names)
}

/// Whether the value of an upload option reads standard input in a way that
/// `upload_argument` does not report: a file that the option names is a path
/// of standard input, is `-` in a form field or in a file option of `wget`, or
/// is `.`, which `curl -T` reads as it reads `-`.
fn reads_stdin(option: &str, value: &str) -> bool {
    // `wget` sends the data of these as written, so an `@` there names no file.
    if option.starts_with("--post-data") || option.starts_with("--body-data") {
        return false;
    }
    let files = named_files(option, value);
    if files.iter().any(|file| standard_input(file)) {
        return true;
    }
    if option.starts_with("--data-urlencode") {
        return value.ends_with("@-");
    }
    if option.starts_with("-T") || option.starts_with("--upload-file") {
        return value == ".";
    }
    (is_form(option) || option.starts_with("--post-file") || option.starts_with("--body-file"))
        && files.contains(&"-")
}

/// What a `curl` or `wget` command sends.
pub(crate) enum Upload {
    Nothing,
    Data,
    Sensitive,
}

/// Whether `n` is a redirected statement whose redirects leave standard output
/// where it goes: they set an input, or a descriptor other than 1. What the
/// statement prints then still goes to the next stage. False when the deadline
/// passes; the walk of the layer records that.
pub(crate) fn keeps_output(n: Node<'_>, s: &str, deadline: Instant) -> bool {
    let mut cursor = n.walk();
    n.kind() == "redirected_statement"
        && n.children_by_field_name("redirect", &mut cursor)
            .all(|redirect| Instant::now() <= deadline && leaves_output(redirect, s))
}

/// Whether the redirect `n` leaves standard output where it goes. A here-string
/// and a here-document are read, so they do unless they name standard output.
/// The grammar hangs a redirect that follows the start of a here-document on
/// that here-document, and it counts too.
fn leaves_output(n: Node<'_>, s: &str) -> bool {
    let descriptor = n
        .child_by_field_name("descriptor")
        .map(|descriptor| &s[descriptor.byte_range()]);
    match (n.kind(), descriptor) {
        // `3>&1` gives descriptor 3 a copy of standard output, and standard
        // output stays where it was.
        ("file_redirect", Some(descriptor)) => descriptor != "1",
        // Without a number, `<` means standard input. The other operators
        // mean standard output.
        ("file_redirect", None) => s[n.byte_range()].starts_with('<'),
        ("herestring_redirect", descriptor) => descriptor != Some("1"),
        ("heredoc_redirect", descriptor) => {
            let mut cursor = n.walk();
            descriptor != Some("1")
                && n.children(&mut cursor)
                    .filter(|part| part.kind().ends_with("_redirect"))
                    .all(|part| leaves_output(part, s))
        }
        _ => false,
    }
}

/// The command that a pipeline stage runs: the one whose output goes to the
/// next stage.
fn stage_command<'t>(stage: Node<'t>, s: &str) -> Option<Stage<'t>> {
    stage_node(stage).and_then(|command| unwrapped_stage(command, s))
}

/// Whether `xargs` hands the command `command` of the stage `stage` what the
/// stage before prints, as words. A shell is taken as the command wherever
/// its name stands after a wrapper such as `sudo`, which leaves out an `xargs`
/// between the two, as in `sudo xargs -I{} sh -c '…'`. So the words in front
/// of a shell are read again as they are written. Only a shell is asked
/// twice, so that every other stage costs what it did.
fn takes_words(stage: Node<'_>, command: Option<&Stage<'_>>, s: &str) -> bool {
    command.is_some_and(|command| {
        command.reads_pipe
            || super::shell(&command.name)
                && stage_node(stage)
                    .and_then(|node| super::staged(node, s, false))
                    .is_some_and(|written| written.reads_pipe)
    })
}

/// The command that the pipeline stage `stage` runs, if it is one.
fn stage_node(stage: Node<'_>) -> Option<Node<'_>> {
    let mut command = stage;
    // A redirect wraps the command it belongs to. In `a | b 2>/dev/null | c`
    // the grammar wraps it around `a | b`, and `b` is the stage before `c`.
    // Which stream the redirect names is not asked, here as for `b 2>x | c`.
    if stage.kind() == "redirected_statement" {
        command = stage.child_by_field_name("body").unwrap_or(stage);
        if command.kind() == "pipeline" {
            command = last_stage(command)?;
        }
    }
    // `!` turns the status of a pipeline around, and the grammar reads it
    // with the first stage alone: the stage runs the command behind it.
    Some(super::positive(command)).filter(|p| p.kind() == "command")
}

/// The command that prints into the pipe after the stage `stage`, where the
/// grammar wraps a redirect that follows `a && b` around the two together:
/// `b`, or the last stage of the pipeline that `b` is, and then that pipeline
/// with it. A shell gives the redirect to `b`, and the pipe carries what `b`
/// prints.
fn listed_stage<'t>(stage: Node<'t>, s: &str) -> Option<(Node<'t>, Option<Node<'t>>, Stage<'t>)> {
    let mut part = Some(stage)
        .filter(|stage| stage.kind() == "redirected_statement")?
        .child_by_field_name("body")
        .filter(|body| body.kind() == "list")?;
    while part.kind() == "list" {
        part = last_stage(part)?;
    }
    let inner = Some(part).filter(|part| part.kind() == "pipeline");
    let command = stage_node(match inner {
        Some(pipeline) => last_stage(pipeline)?,
        None => part,
    })?;
    unwrapped_stage(command, s).map(|stage| (command, inner, stage))
}

/// Whether the options of `grep` ask for a count.
fn grep_counts<'a>(words: impl Iterator<Item = &'a str>) -> bool {
    grep_asks(words, &['c'], &["--count"])
}

/// Whether the options of `grep` include one of the letters `asked` or of the
/// long options `long`, as `getopt` reads them: a cluster ends at the first
/// letter that takes a value, which is the rest of the word or the word after
/// it. The options end at `--` or at the first word that is none, which is the
/// pattern. A word that is not read, such as a long option that may take the
/// next word, ends them too.
fn grep_asks<'a>(
    mut words: impl Iterator<Item = &'a str>,
    asked: &[char],
    long_asked: &[&str],
) -> bool {
    while let Some(word) = words.next() {
        if long_asked.contains(&word) {
            return true;
        }
        if let Some(long) = word.strip_prefix("--") {
            // A long option can take the word after it as its value, and it
            // can be cut short, so only one that is joined to its value by a
            // `=` is read past.
            let joined = long
                .split_once('=')
                .is_some_and(|(name, _)| name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'));
            if !joined {
                return false;
            }
            continue;
        }
        let Some(letters) = word.strip_prefix('-').filter(|letters| !letters.is_empty()) else {
            return false;
        };
        for (at, letter) in letters.char_indices() {
            match letter {
                _ if asked.contains(&letter) => return true,
                'e' | 'f' | 'm' | 'A' | 'B' | 'C' | 'd' | 'D' => {
                    if at + 1 == letters.len() {
                        words.next();
                    }
                    break;
                }
                _ if letter.is_ascii_alphanumeric() => (),
                _ => return false,
            }
        }
    }
    false
}

/// Whether a stage prints what it is fed. Behind `xargs` a command is given
/// that as words, and is fed none of it.
fn relays(stage: &Stage<'_>, s: &str) -> bool {
    !stage.reads_pipe && prints_content(stage, s)
}

/// Whether `xargs` hands the command of `stage` names of files that it prints
/// what they hold: appended behind its words, or where its placeholder stands
/// for a file that is read. A file behind `-o` is written, what stands where
/// `grep` takes the pattern is searched for, and `grep` that lists or is
/// quiet prints names or nothing.
fn prints_handed(stage: &Stage<'_>, s: &str) -> bool {
    // `dd` reads no file that is a word of its own, so none is appended to it.
    if !stage.reads_pipe
        || matches!(stage.name.as_str(), "tee" | "tr")
        || stage.name == "dd" && stage.placeholder.is_none()
        || !prints_content(stage, s)
        || lists_files(stage, s)
    {
        return false;
    }
    let Some(placeholder) = &stage.placeholder else {
        return true;
    };
    file_words(stage, s).any(|(_, text)| {
        if placeholder.whole {
            text == placeholder.text
        } else {
            text.contains(&placeholder.text)
        }
    })
}

/// Whether the command is a `grep` that prints the names of the files it
/// reads, or nothing.
fn lists_files(stage: &Stage<'_>, s: &str) -> bool {
    let listed = [
        "--files-with-matches",
        "--files-without-match",
        "--quiet",
        "--silent",
    ];
    matches!(stage.name.as_str(), "grep" | "egrep" | "fgrep")
        && grep_asks(
            stage.words.iter().map(|word| &s[word.byte_range()]),
            &['l', 'L', 'q'],
            &listed,
        )
}

/// Which of the words of `sed`, `awk` or `dd` name a file that the command
/// reads, by its own syntax, and `None` for another command. The script of
/// `sed` and the program of `awk` are not files, nor is a variable that `awk`
/// is given, and `dd` names its file behind `if=`.
fn read_operands(name: &str, words: &[Node<'_>], s: &str) -> Option<Vec<bool>> {
    if !matches!(name, "sed" | "awk" | "gawk" | "mawk" | "nawk" | "dd") {
        return None;
    }
    let sed = name == "sed";
    let mut read = vec![false; words.len()];
    // Whether the script is given, by an option or as the first operand, and
    // whether an option can still follow: on macOS none does an operand.
    let (mut script, mut options) = (false, true);
    let mut at = 0;
    while let Some(word) = words.get(at) {
        let text = path_text(&s[word.byte_range()]);
        if name == "dd" {
            read[at] = text.starts_with("if=");
        } else if options && text == "--" {
            options = false;
        } else if options && text.len() > 1 && text.starts_with('-') {
            let (given, next) = script_option(sed, &text);
            script |= given;
            at += usize::from(next);
        } else {
            options = false;
            read[at] = script && (sed || !assigns_variable(&text));
            script = true;
        }
        at += 1;
    }
    Some(read)
}

/// What an option of `sed` or `awk` says: whether it gives the script, and
/// whether the word after it is its value.
fn script_option(sed: bool, option: &str) -> (bool, bool) {
    if let Some(long) = option.strip_prefix("--") {
        let (name, joined) = match long.split_once('=') {
            Some((name, _)) => (name, true),
            None => (long, false),
        };
        let gives =
            matches!(name, "expression" | "file") || !sed && matches!(name, "source" | "exec");
        let valued = gives || !sed && matches!(name, "field-separator" | "assign");
        return (gives, valued && !joined);
    }
    for (at, letter) in option.char_indices().skip(1) {
        let gives = matches!(letter, 'e' | 'f') || !sed && letter == 'E';
        if gives || !sed && matches!(letter, 'F' | 'v') {
            return (gives, at + letter.len_utf8() == option.len());
        }
    }
    (false, false)
}

/// Whether `awk` takes the word as a variable that it sets, as `n=1`.
fn assigns_variable(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.starts_with(|c: char| c.is_ascii_digit())
            && !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// Whether the options of `sed` tell it to edit its files in place, so that
/// it prints nothing of them. On macOS its options end at the first operand.
fn edits_in_place(mut words: impl Iterator<Item = String>) -> bool {
    while let Some(word) = words.next() {
        if word == "--" || word.len() < 2 || !word.starts_with('-') {
            return false;
        }
        if word == "--in-place" || word.starts_with("--in-place=") {
            return true;
        }
        let letters = word.chars().skip(1).take_while(|c| !matches!(c, 'e' | 'f'));
        if !word.starts_with("--") && letters.clone().any(|c| matches!(c, 'i' | 'I')) {
            return true;
        }
        if script_option(true, &word).1 {
            words.next();
        }
    }
    false
}

/// Whether `dd` writes to a file in place of printing what it reads. A file
/// that is only a variable can be the standard output, so it does not count.
fn writes_file(words: impl Iterator<Item = String>) -> bool {
    words
        .filter_map(|word| word.strip_prefix("of=").map(str::to_owned))
        .last()
        .is_some_and(|file| {
            !matches!(
                file.as_str(),
                "/dev/stdout" | "/dev/fd/1" | "/proc/self/fd/1"
            ) && (file.contains('/') || !file.contains('$'))
        })
}

/// The words of a command that can name a file it reads, each with its text
/// out of its quotes: not the file behind `-o`, which is written, and not
/// what stands where `grep` takes the pattern. `sed`, `awk` and `dd` are read
/// by their own syntax.
fn file_words<'a, 't>(
    stage: &'a Stage<'t>,
    s: &'a str,
) -> impl Iterator<Item = (Node<'t>, &'a str)> {
    let searches = matches!(stage.name.as_str(), "grep" | "egrep" | "fgrep");
    let (mut before, mut pattern) = ("", searches);
    let operands = read_operands(&stage.name, &stage.words, s);
    stage
        .words
        .iter()
        .enumerate()
        .filter_map(move |(at, word)| {
            let written = &s[word.byte_range()];
            let text = literal(written).unwrap_or(written);
            if let Some(read) = &operands {
                let file = text.strip_prefix("if=").unwrap_or(text);
                return read[at].then_some((*word, file));
            }
            let option = text.starts_with('-');
            let sought = searches && (matches!(before, "-e" | "--regexp") || pattern && !option);
            let output = matches!(before, "-o" | "--output" | "-out");
            pattern &= option;
            before = text;
            (!sought && !output).then_some((*word, text))
        })
}

/// The loops of a layer, as the walks meet them: a loop is met before what
/// stands in its body.
#[derive(Default)]
pub(crate) struct Loops {
    /// The loops that are taken in.
    taken: HashSet<usize>,
    /// The bodies of those loops, by each variable that they set, and whether
    /// the loop hands on the names of a store.
    bodies: HashMap<String, Vec<(Range<usize>, bool)>>,
    /// Whether one of them does.
    any: bool,
    /// How many loops are being taken in, each inside the walk of the one
    /// before: asking what a loop is handed can walk what stands in front of
    /// it, which can hold a loop of its own.
    entering: usize,
}

impl Loops {
    /// Whether the path at byte `at` stands for a file of a store: it names a
    /// variable that the nearest loop around it that sets the variable sets to
    /// the names of one, and it is not that of a public key.
    fn holds(&self, path: &str, at: usize) -> bool {
        self.any
            && !path.ends_with(".pub")
            && variables(path).into_iter().any(|variable| {
                self.bodies.get(variable).is_some_and(|bodies| {
                    bodies
                        .iter()
                        .filter(|(body, _)| body.contains(&at))
                        .max_by_key(|(body, _)| body.start)
                        .is_some_and(|(_, holds)| *holds)
                })
            })
    }
}

/// Whether the command `command`, which `stage` describes and which prints
/// what it reads, reads a file that a loop around it names: in one of its
/// words, as in `cat "$f"`, or as its standard input.
fn reads_looped(command: Node<'_>, stage: &Stage<'_>, s: &str, loops: &Loops) -> bool {
    if !loops.any || matches!(stage.name.as_str(), "tee" | "tr") || lists_files(stage, s) {
        return false;
    }
    file_words(stage, s)
        .any(|(word, _)| loops.holds(&path_text(&s[word.byte_range()]), word.start_byte()))
        || !stage.reads_pipe
            && super::input_files(command, s)
                .iter()
                .any(|file| loops.holds(&path_text(&s[file.byte_range()]), file.start_byte()))
}

/// Whether the names of a store reach the command of the last of the stages
/// `stages`. A redirect wraps the stages in front of it in the grammar, so
/// the stages before that command can lie inside that last stage.
fn names_reach(stages: &[Node<'_>], s: &str) -> bool {
    let Some((&last, before)) = stages.split_last() else {
        return false;
    };
    match wrapped_stages(last, s) {
        Some(inner) => {
            let inner = pipeline_stages(inner);
            inner
                .split_last()
                .is_some_and(|(_, before)| names_before(before, s, 0))
        }
        None => names_before(before, s, 0),
    }
}

/// Whether the last of the stages `stages` prints the names of a store, or
/// passes on the lines of one before it that does. The pipelines that
/// redirects wrap are followed `depth` deep.
fn names_before(stages: &[Node<'_>], s: &str, depth: usize) -> bool {
    for &stage in stages.iter().rev() {
        let Some(command) = stage_command(stage, s) else {
            return false;
        };
        if names_store(&command.name, &command.words, s) {
            return true;
        }
        if !passes_lines(&command, s) {
            return false;
        }
        // The stages that feed this one are inside it, and it is the first of
        // its own pipeline.
        if let Some(inner) = wrapped_stages(stage, s) {
            let inner = pipeline_stages(inner);
            return depth < WRAPPED
                && inner
                    .split_last()
                    .is_some_and(|(_, before)| names_before(before, s, depth + 1));
        }
    }
    false
}

/// The stages of the pipeline `pipeline`.
fn pipeline_stages(pipeline: Node<'_>) -> Vec<Node<'_>> {
    super::children(pipeline)
        .filter(|stage| stage.kind() != "comment")
        .collect()
}

/// Whether a command prints what it reads, as it is or in another form: it
/// passes it on, puts it in order, takes a part of it, encodes it or
/// compresses it. What a store holds is then still what leaves it, as in `cat
/// ~/.ssh/id_rsa | base64 | curl -d @- …`. Which options it is given is not
/// asked, nor what the script of `sed` or `awk` does, nor whether it reads a
/// file of its own in place of the pipe, with four exceptions: `openssl` that
/// makes a digest and `grep` that counts print something else, and `sed` that
/// edits in place and `dd` that writes a file print nothing of it. The digest
/// is the subcommand, which is the first word, and the count is an option
/// that is written before the pattern.
fn prints_content(stage: &Stage<'_>, s: &str) -> bool {
    let mut words = stage.words.iter().map(|word| &s[word.byte_range()]);
    let other = match stage.name.as_str() {
        "openssl" => words.next().is_some_and(|word| {
            matches!(
                word,
                "dgst" | "md5" | "sha1" | "sha224" | "sha256" | "sha384" | "sha512"
            )
        }),
        "grep" | "egrep" | "fgrep" => grep_counts(words),
        "sed" => edits_in_place(words.map(path_text)),
        "dd" => writes_file(words.map(path_text)),
        _ => false,
    };
    !other
        && matches!(
            stage.name.as_str(),
            "cat"
                | "tee"
                | "sort"
                | "uniq"
                | "head"
                | "tail"
                | "tac"
                | "rev"
                | "tr"
                | "grep"
                | "egrep"
                | "fgrep"
                | "base64"
                | "base32"
                | "xxd"
                | "od"
                | "hexdump"
                | "openssl"
                | "uuencode"
                | "gzip"
                | "bzip2"
                | "xz"
                | "zstd"
                | "lz4"
                | "compress"
                | "sed"
                | "awk"
                | "gawk"
                | "mawk"
                | "nawk"
                | "dd"
        )
}

/// Whether the command `command`, which `stage` describes, reads a store: as
/// `reads_store` says, or as a command that prints what it reads and is given
/// a file of a store, among its words (`base64 ~/.ssh/id_rsa`) or as its
/// standard input (`cat < ~/.ssh/id_rsa`). `tee` writes the files it names,
/// and the words of `tr` are no files.
fn command_reads_store(
    command: Node<'_>,
    stage: &Stage<'_>,
    s: &str,
    deadline: Instant,
    feeds: &mut Feeds,
) -> bool {
    if reads_store(&stage.name, &stage.words, s) {
        return true;
    }
    // A shell prints what the commands of its code print, as in `bash -c
    // 'cat ~/.ssh/id_rsa' | curl -d @- …`. The code is the word as the shell
    // passes it on, with its quotes and backslashes taken out; what the outer
    // shell would expand stays as written. It is read only where it names a
    // store, and `CODE_LAYERS` deep.
    if super::shell(&stage.name) && !stage.reads_pipe {
        let words: Vec<_> = stage
            .words
            .iter()
            .map(|word| &s[word.byte_range()])
            .collect();
        let alone = words.iter().position(|word| *word == "-c");
        let at = super::shell_code(&words)
            .flatten()
            .or(alone.map(|at| at + 1));
        let code = at
            .and_then(|at| words.get(at))
            .map(|word| path_text(word))
            .filter(|code| code.contains(['~', '/', '$']) || code.contains("security"));
        if let Some(code) = code
            && feeds.layers < CODE_LAYERS
            && let Some(parsed) = super::parse(&code, deadline)
        {
            let text = parsed.text.as_deref().unwrap_or(&code);
            // The code is a text of its own, with loops of its own.
            let mut own = Feeds {
                layers: feeds.layers + 1,
                ..Feeds::default()
            };
            return any_prints_store(vec![parsed.tree.root_node()], text, deadline, &mut own);
        }
        return false;
    }
    let looped = |word: &Node<'_>| {
        feeds
            .held
            .holds(&path_text(&s[word.byte_range()]), word.start_byte())
    };
    // A `find` in a store that runs a command which prints each file it is
    // given, as in `find ~/.ssh -type f -exec cat {} +`. A loop can name where
    // it starts, in the words in front of the first test.
    if stage.name == "find"
        && !stage.reads_pipe
        && (names_store("find", &stage.words, s)
            || stage
                .words
                .iter()
                .take_while(|word| !s[word.byte_range()].starts_with(['-', '(', '!', '\\']))
                .any(looped))
    {
        let text = |word: &Node<'_>| path_text(&s[word.byte_range()]);
        return super::exec_runs(&stage.words, |word| &s[word.byte_range()])
            .into_iter()
            .any(|run| {
                let Some((first, rest)) = run.split_first() else {
                    return false;
                };
                let words = || rest.iter().map(&text);
                // `dd` names the file behind `if=`.
                let file = match text(first).as_str() {
                    "cat" | "head" | "tail" | "base64" | "xxd" | "gzip" | "bzip2" | "xz"
                    | "zstd" | "awk" | "gawk" | "mawk" | "nawk" => "{}",
                    "sed" if !edits_in_place(words()) => "{}",
                    "dd" if !writes_file(words()) => "if={}",
                    _ => return false,
                };
                run.iter().any(|word| text(word) == file)
            });
    }
    // An archiver sends what the files and folders that a loop names hold, as
    // it does with those of a store that are written out.
    if matches!(stage.name.as_str(), "tar" | "zip" | "ditto") && stage.words.iter().any(looped) {
        return true;
    }
    // Behind `xargs` too, a command reads the files that its words name.
    if !prints_content(stage, s) {
        return false;
    }
    if reads_looped(command, stage, s, &feeds.held) {
        return true;
    }
    // The words of an encoder, a compressor, `head`, `sort` and the like are
    // files that the command reads, except the one behind `-o`, which it
    // writes. A word of `grep` can be what is searched for, so there a file
    // of a store is one that is written as a path.
    let searches = matches!(stage.name.as_str(), "grep" | "egrep" | "fgrep");
    let mut before = "";
    let reads_word = |word: &Node<'_>| {
        let path = path_text(&s[word.byte_range()]);
        let written = matches!(before, "-o" | "--output" | "-out");
        before = literal(&s[word.byte_range()]).unwrap_or_default();
        (path.starts_with(['/', '~', '.', '$']) || !(searches || written)) && store_file(&path)
    };
    // `sed`, `awk` and `dd` say by their own syntax which words are files.
    let reads = match read_operands(&stage.name, &stage.words, s) {
        Some(read) => stage.words.iter().zip(read).any(|(word, read)| {
            read && {
                let path = path_text(&s[word.byte_range()]);
                store_file(path.strip_prefix("if=").unwrap_or(&path))
            }
        }),
        None => !matches!(stage.name.as_str(), "tee" | "tr") && stage.words.iter().any(reads_word),
    };
    if reads {
        return true;
    }
    // A redirect names a file, however the name is written. What is redirected
    // to `xargs` holds the names it hands over, and none of it is printed.
    !stage.reads_pipe
        && super::input_files(command, s)
            .iter()
            .any(|file| store_file(&path_text(&s[file.byte_range()])))
}

/// The statements of the command substitutions among the parts of `word`,
/// added to `nodes`: `echo` and `printf` print what those print. Returns
/// whether one of the substitutions reads a store with `$(< file)`. A process
/// substitution stands for a path and is not among them.
fn printed_substitutions<'t>(
    word: Node<'t>,
    s: &str,
    nodes: &mut Vec<Node<'t>>,
    loops: &Loops,
) -> bool {
    let mut parts = vec![word];
    while let Some(part) = parts.pop() {
        let mut cursor = part.walk();
        match part.kind() {
            "command_substitution" => {
                let reads = part
                    .children_by_field_name("redirect", &mut cursor)
                    .any(|redirect| {
                        redirect.child(0).is_some_and(|sign| sign.kind() == "<")
                            && redirect
                                .child_by_field_name("destination")
                                .is_some_and(|file| {
                                    let path = path_text(&s[file.byte_range()]);
                                    store_file(&path) || loops.holds(&path, file.start_byte())
                                })
                    });
                if reads {
                    return true;
                }
                nodes.extend(part.named_children(&mut cursor));
            }
            "string" | "concatenation" => parts.extend(part.named_children(&mut cursor)),
            _ => (),
        }
    }
    false
}

/// Whether `n` prints what a store holds. `n` is a statement, such as the
/// group that is a stage of a pipeline, or a process substitution, whose
/// statements are then asked: a command that reads a store, or a pipeline that
/// ends in such a command. The statements of a list, a group, a branch and a
/// loop are asked too, and so are the body of a function that the walk meets
/// and finds called, and the command substitutions among the words of an
/// `echo` or a `printf`. Any other substitution is not, nor is a function
/// that is defined outside `n`. False when the deadline passes; the walk of
/// the layer records that.
fn prints_store(n: Node<'_>, s: &str, deadline: Instant, feeds: &mut Feeds) -> bool {
    let nodes = if n.kind() == "process_substitution" {
        let mut cursor = n.walk();
        n.named_children(&mut cursor).collect()
    } else {
        vec![n]
    };
    any_prints_store(nodes, s, deadline, feeds)
}

/// As `prints_store`, for statements that print to the same place: one of
/// them can define the function that another calls.
fn any_prints_store(
    mut nodes: Vec<Node<'_>>,
    s: &str,
    deadline: Instant,
    feeds: &mut Feeds,
) -> bool {
    // The bodies of the functions that are defined and not yet called, and
    // the names that are called and not yet defined. The walk meets the two
    // in no fixed order, and it reads each body once.
    let mut defined: HashMap<String, Node<'_>> = HashMap::new();
    let mut called: HashSet<String> = HashSet::new();
    // How many stages that print what they read the walk has gone back
    // through, and how many it goes back through at most: each one costs as
    // much as it lies deep in groups.
    const RELAYS: usize = 64;
    let mut relayed = 0;
    while let Some(n) = nodes.pop() {
        if Instant::now() > deadline {
            return false;
        }
        match n.kind() {
            "command" => {
                let Some(stage) = unwrapped_stage(n, s) else {
                    continue;
                };
                if command_reads_store(n, &stage, s, deadline, feeds) {
                    return true;
                }
                if matches!(stage.name.as_str(), "echo" | "printf") {
                    for word in &stage.words {
                        if printed_substitutions(*word, s, &mut nodes, &feeds.held) {
                            return true;
                        }
                    }
                } else if let Some(body) = defined.remove(&stage.name) {
                    nodes.push(body);
                } else {
                    called.insert(stage.name);
                }
            }
            "function_definition" => {
                let name = n
                    .child_by_field_name("name")
                    .and_then(|name| command_name(&s[name.byte_range()]));
                if let (Some(name), Some(body)) = (name, n.child_by_field_name("body")) {
                    if called.contains(&name) {
                        nodes.push(body);
                    } else {
                        defined.insert(name, body);
                    }
                }
            }
            "command_substitution" | "process_substitution" => (),
            // The last stage prints what the pipeline prints, and so does
            // the stage before one that prints what it reads.
            "pipeline" => {
                let stages = pipeline_stages(n);
                for (at, &stage) in stages.iter().enumerate().rev() {
                    let command = stage_command(stage, s);
                    if command
                        .as_ref()
                        .is_some_and(|command| prints_handed(command, s))
                        && names_reach(&stages[..=at], s)
                    {
                        return true;
                    }
                    nodes.push(stage);
                    if relayed >= RELAYS || !command.is_some_and(|command| relays(&command, s)) {
                        break;
                    }
                    relayed += 1;
                }
            }
            // Around a command, a group, or a pipeline, whose last stage it
            // then belongs to. Which stream the redirect names is not asked.
            "redirected_statement" => nodes.extend(n.child_by_field_name("body")),
            // The names that a loop hands on are those of the files that the
            // commands in its body read.
            "for_statement" | "while_statement" => {
                feeds.enter_loop(n, s, deadline);
                let mut cursor = n.walk();
                nodes.extend(n.named_children(&mut cursor));
            }
            _ if n.named_child_count() > 0 => {
                let mut cursor = n.walk();
                nodes.extend(n.named_children(&mut cursor));
            }
            _ => (),
        }
    }
    false
}

/// Whether the value of an upload option is what a store holds. The word
/// `held` of `words` holds the value: the option's own word where the value
/// is attached, else the word after it. An option that takes data sends what
/// a command substitution in its value prints, as in `-d "$(cat
/// ~/.ssh/id_rsa)"`. A process substitution stands for a file, so it is read
/// where the option names one: as the whole value of an option that takes a
/// path, as in `-T <(…)`, or right after the mark of a file, as in `-d
/// @<(…)`, where the grammar gives it as a word of its own. What a
/// substitution prints for an option that takes a path is a name, and is not
/// asked.
fn value_holds_store(
    option: &str,
    value: &str,
    words: &[Node<'_>],
    held: usize,
    s: &str,
    deadline: Instant,
    feeds: &mut Feeds,
) -> bool {
    let Some(word) = words.get(held) else {
        return false;
    };
    let file = named_file(option, value);
    let stands = |node: &Node<'_>| node.kind() == "process_substitution";
    let read = if stands(word) {
        (file == Some(value)).then_some(*word)
    } else {
        // The name is still to come where the value ends at the mark of a
        // file, or at the `,` in front of the next one of a list.
        words
            .get(held + 1)
            .filter(|next| {
                named_files(option, value).contains(&"")
                    && stands(next)
                    && next.start_byte() == word.end_byte()
            })
            .copied()
    };
    if read.is_some_and(|inner| prints_store(inner, s, deadline, feeds)) {
        return true;
    }
    // Only an option that takes a path names the whole of its value.
    if file == Some(value) {
        return false;
    }
    let mut printed = Vec::new();
    printed_substitutions(*word, s, &mut printed, &feeds.held)
        || any_prints_store(printed, s, deadline, feeds)
}

/// Whether the command `n` takes the standard input of the text that it
/// stands in: no stage feeds it, and no redirect, here-string or
/// here-document sets its input. Whether a command before it has read that
/// input is not asked.
pub(super) fn takes_outer_input(n: Node<'_>, s: &str, deadline: Instant) -> bool {
    if super::stage_before(n, s, deadline).is_some()
        || s[n.byte_range()].contains("<<")
        || !super::input_files(n, s).is_empty()
        || !super::input_substitutions(n, s).is_empty()
    {
        return false;
    }
    // The same for each group, loop or branch around the command: a stage
    // before it feeds what it holds, and so does a redirect after it. A
    // command that lies deeper than this is not asked.
    let mut node = n;
    for _ in 0..32 {
        let Some(parent) = node.parent() else {
            return true;
        };
        match parent.kind() {
            "pipeline" if node.prev_named_sibling().is_some() => return false,
            "redirected_statement" => {
                let set = parent
                    .child_by_field_name("body")
                    .is_some_and(|body| s[body.end_byte()..parent.end_byte()].contains('<'));
                if set {
                    return false;
                }
            }
            _ => (),
        }
        node = parent;
    }
    false
}

/// Whether a file of a store is set as the standard input of the command `n`,
/// as in `bash -c '…' < ~/.ssh/id_rsa`.
pub(super) fn input_is_store(n: Node<'_>, s: &str) -> bool {
    super::input_files(n, s)
        .iter()
        .any(|file| store_file(&path_text(&s[file.byte_range()])))
}

/// Whether a here-string or a here-document that is the standard input of
/// the command `n` holds what a store holds: a command substitution in its
/// text prints one, as in `<<< "$(cat ~/.ssh/id_rsa)"`. Text that is written
/// out holds at most the name of a store. Under a quoted delimiter a
/// here-document is not expanded, and the grammar then gives no substitution.
fn here_text_holds_store(n: Node<'_>, s: &str, deadline: Instant, feeds: &mut Feeds) -> bool {
    let here =
        |redirect: &Node<'_>| matches!(redirect.kind(), "herestring_redirect" | "heredoc_redirect");
    let standard_input = |redirect: &Node<'_>| {
        let descriptor = match redirect.child_by_field_name("descriptor") {
            Some(descriptor) => Some(descriptor),
            // The grammar reads the `0` of `0<<<` as an argument in front.
            None => redirect
                .prev_sibling()
                .filter(|word| word.kind() == "number" && word.end_byte() == redirect.start_byte()),
        };
        descriptor.is_none_or(|descriptor| &s[descriptor.byte_range()] == "0")
    };
    // The grammar reads a here-string as a part of the command.
    let mut cursor = n.walk();
    let mut found: Vec<_> = n
        .children(&mut cursor)
        .filter(|part| here(part) && standard_input(part))
        .collect();
    // A here-document, and a here-string before another redirect, hang on a
    // statement around the command.
    let mut stage = n;
    while let Some(parent) = stage.parent() {
        match parent.kind() {
            "redirected_statement" => {
                let mut cursor = parent.walk();
                found.extend(
                    parent
                        .children_by_field_name("redirect", &mut cursor)
                        .filter(|redirect| here(redirect) && standard_input(redirect))
                        .filter(|redirect| owner(*redirect).is_some_and(|c| c.id() == n.id())),
                );
            }
            "pipeline" | "negated_command" | "list" => (),
            _ => break,
        }
        stage = parent;
    }
    let mut printed = Vec::new();
    for redirect in found {
        let mut cursor = redirect.walk();
        // The word of a here-string, or the body of a here-document, whose
        // parts are then the substitutions and the text between them.
        let parts: Vec<_> = match redirect.kind() {
            "herestring_redirect" => redirect.named_child(0).into_iter().collect(),
            _ => redirect
                .children(&mut cursor)
                .filter(|part| part.kind() == "heredoc_body")
                .flat_map(|body| super::children(body).collect::<Vec<_>>())
                .collect(),
        };
        for part in parts {
            if Instant::now() > deadline {
                return false;
            }
            if printed_substitutions(part, s, &mut printed, &feeds.held) {
                return true;
            }
        }
    }
    any_prints_store(printed, s, deadline, feeds)
}

/// Whether the path is a folder that holds credentials or wallets, or every
/// file in one, as in `~/.ssh` and `~/.ssh/*`.
fn store_folder(path: &str) -> bool {
    folder(path, true)
}

fn folder(path: &str, any_case: bool) -> bool {
    let written = path.trim_end_matches('*').trim_end_matches('/');
    let path = compared(written, any_case);
    // `keychains` too is a word for code, so in another case than macOS
    // writes it, it is a store only below a `Library` folder.
    let worded = path.ends_with("keychains")
        && !written.ends_with("Keychains")
        && !holds(&path, "/library/");
    let names = capitals(any_case);
    !worded
        && [
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".config/gcloud",
            names.keychains.trim_matches('/'),
            names.electrum.trim_matches('/'),
            names.exodus.trim_matches('/'),
        ]
        .iter()
        .any(|folder| {
            path.strip_suffix(folder)
                .is_some_and(|before| before.is_empty() || before.ends_with('/'))
        })
}

/// Whether a file name alone, as `find` is given it to look for, is that of a
/// credential, browser or wallet file wherever the file lies: `id_rsa`,
/// `.netrc`, `wallet.dat`. A `*` at either end stands for the rest of such a
/// name. A private key of `ssh` is known by the kind of key in its name, so
/// `id_card.png` is none, and the configuration of `kubectl` is not among
/// them: many files are called `config`. With `fold` the case of the letters
/// is not asked, as for `-iname`.
fn store_name(name: &str, fold: bool) -> bool {
    let name = name.trim_matches('*');
    // No file name holds a slash, and a name that is expanded is not known.
    if name.contains(['/', '$', '`']) {
        return false;
    }
    let key = |name: &str| {
        let kind = name == "id_"
            || ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_xmss"]
                .iter()
                .any(|key| name.starts_with(key));
        kind && !name.ends_with(".pub")
    };
    // As in `credential`, a public key is asked of the name as written too.
    key(name)
        || (fold && key(&compared(name, true)))
        || ["/", "/.aws/", "/.gnupg/", "/.config/gcloud/", "/Keychains/"]
            .iter()
            .any(|folder| {
                let path = format!("{folder}{name}");
                credential(&path, fold) || browser(&path, fold) || wallet(&path, fold)
            })
        || (fold
            && ["Login Data", "Cookies", "Cookies.binarycookies"]
                .iter()
                .any(|file| compared(file, true) == compared(name, true)))
}

/// Whether a word of a command names a store: a credential, browser or wallet
/// file, or a folder that holds credentials or wallets. What the command
/// prints is then taken as the names of such files, as for `find ~/.ssh -type
/// f`, `ls ~/.ssh/id_rsa` and `echo ~/.ssh/id_rsa`. So is what `find` prints
/// when it looks for a store by the name of its file, as in `find ~ -name
/// id_rsa`, unless `!` or `-not` in front of the test leaves those files out.
fn names_store(name: &str, words: &[Node<'_>], s: &str) -> bool {
    let mut before = String::new();
    let mut test = String::new();
    let raw: Vec<_> = words.iter().map(|word| &s[word.byte_range()]).collect();
    let args: Vec<_> = raw.iter().map(|a| literal(a).unwrap_or(a)).collect();
    let patterns = pattern_words(name, &args);
    raw.iter().zip(patterns).any(|(word, looked_for)| {
        let path = path_text(word);
        // What `find -name` looks for is compared with its case, and
        // `store_name` below folds it for `-iname`.
        let named = credential(&path, !looked_for)
            || names_browser_or_wallet(name, looked_for, &path)
            || folder(&path, !looked_for)
            || (name == "find"
                && matches!(test.as_str(), "-name" | "-iname")
                && !matches!(before.as_str(), "!" | "-not")
                && store_name(&path, test == "-iname"));
        before = std::mem::replace(&mut test, path);
        named
    })
}

/// Whether a stage prints lines that it is fed and nothing else: it puts them
/// in order or selects among them. The names of a store that reach it are
/// then the names that leave it, as in `find ~/.ssh -type f | sort`. Behind
/// `xargs` it takes them as arguments and prints what the files hold. Which
/// options it is given is not asked, nor whether it reads a file of its own
/// in place of the pipe.
///
/// `awk` and `tr` can change a name, so they count only where their words
/// leave each line as it is: `awk '{print}'` or `awk '{print $0}'`, and `tr`
/// that turns line breaks into the separator of `xargs -0`.
fn passes_lines(stage: &Stage<'_>, s: &str) -> bool {
    if stage.reads_pipe {
        return false;
    }
    let words = || {
        stage
            .words
            .iter()
            .map(|word| &s[word.byte_range()])
            .map(|word| literal(word).unwrap_or(word))
    };
    match stage.name.as_str() {
        "sort" | "uniq" | "grep" | "egrep" | "fgrep" | "head" | "tail" | "tee" | "cat" | "tac"
        | "shuf" => true,
        "awk" => words().eq(["{print}"]) || words().eq(["{print $0}"]),
        "tr" => words().eq(["\\n", "\\0"]),
        _ => false,
    }
}

/// The `while` loop that is all that the group `group` holds, in braces or
/// in parentheses, with or without a redirect around the loop.
fn only_loop(group: Node<'_>) -> Option<Node<'_>> {
    if !matches!(group.kind(), "compound_statement" | "subshell") || group.named_child_count() != 1
    {
        return None;
    }
    let mut inner = group.named_child(0)?;
    if inner.kind() == "redirected_statement" {
        inner = inner.child_by_field_name("body")?;
    }
    (inner.kind() == "while_statement").then_some(inner)
}

/// Whether a command reads a credential, browser or wallet store, or the
/// Keychain. An archiver reads every file of a folder it is given, and `cat`
/// every file that a glob names, so for them a folder that holds credentials
/// or wallets is a store too, as in `tar czf - ~/.ssh` and `cat ~/.ssh/*`.
/// A command that prints the names of the files in it, such as `find`, reads
/// none of them.
fn reads_store(name: &str, words: &[Node<'_>], s: &str) -> bool {
    let raw: Vec<_> = words.iter().map(|w| &s[w.byte_range()]).collect();
    let args: Vec<_> = raw.iter().map(|a| literal(a).unwrap_or(a)).collect();
    let keychain = name == "security"
        && args.iter().any(|a| {
            matches!(
                *a,
                "find-generic-password" | "find-internet-password" | "dump-keychain"
            )
        });
    keychain
        || sensitive_files(name, &args, &raw)
            .iter()
            .any(|sort| *sort != Named::Privacy)
        || (matches!(name, "cat" | "tar" | "zip" | "ditto")
            && raw.iter().any(|word| store_folder(&path_text(word))))
}

/// How many shells, each in the code of the one before, are followed to what
/// their code prints. Each layer is walked inside the walk of the one around
/// it, with loops of its own. A thread of the app can have 512 KB of stack: in
/// a debug build the deepest text overflowed 384 KB with four layers, and runs
/// on 256 KB with two.
const CODE_LAYERS: usize = 2;

/// What the pipeline stages of one parsed layer are fed by the stage before.
#[derive(Default)]
pub(crate) struct Feeds {
    /// How many shells' code this layer of text stands in.
    layers: usize,
    read: HashSet<usize>,
    /// Stages fed by a command reading a store.
    fed: HashSet<usize>,
    /// Stages behind `xargs` that follow a command reading a store. `xargs`
    /// hands them what that command prints as arguments.
    handed: HashSet<usize>,
    /// Stages behind `xargs` that follow a command naming a store. `xargs`
    /// hands them the names that the command prints. A loop that such a
    /// command is piped into is among them: it can read the names.
    named: HashSet<usize>,
    /// Pipelines that a redirect wraps, and whether the names of a store
    /// leave their last stage.
    leaves: HashMap<usize, bool>,
    /// Pipelines, and whether their last stage is fed what a store holds and
    /// prints what it is fed.
    relayed: HashMap<usize, bool>,
    /// Loops, and the variables that each sets for the commands in its body.
    sets: HashMap<usize, Vec<String>>,
    /// Loops, and whether what each hands to its body is the names of a store.
    loops: HashMap<usize, bool>,
    /// The loops that are taken in, for the commands in their bodies.
    held: Loops,
}

/// Whether the path names the file that the text `named` stands for: `named`
/// is in the path, and what follows it does not make the file a public key.
/// The `.pub` of a placeholder such as `x.pub` goes when the name replaces it.
fn stands_for_file(path: &str, named: &str) -> bool {
    path.rsplit_once(named)
        .is_some_and(|(_, after)| !after.ends_with(".pub"))
}

/// The variables that the path names, as `f` in `$f` and in `${f}`. Only the
/// first few are given: a path names one or two.
fn variables(path: &str) -> Vec<&str> {
    const VARIABLES: usize = 8;
    let named = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut found = Vec::new();
    for (at, _) in path.match_indices('$') {
        let rest = &path[at + 1..];
        let (rest, braced) = match rest.strip_prefix('{') {
            Some(inside) => (inside, true),
            None => (rest, false),
        };
        let end = rest.find(|c| !named(c)).unwrap_or(rest.len());
        let name = &rest[..end];
        if name.is_empty() || (braced && !rest[end..].starts_with('}')) || found.contains(&name) {
            continue;
        }
        found.push(name);
        if found.len() == VARIABLES {
            break;
        }
    }
    found
}

/// The variables that the loop `looped` sets for the commands in its body:
/// the one that a `for` names, or those that a `read` in the condition of a
/// `while` reads a line into, `REPLY` when it names none. A word of `read`
/// that reads as a name is taken as one, also where it is the value of an
/// option. Only the start of a long condition is read.
fn loop_variables(looped: Node<'_>, s: &str) -> Vec<String> {
    /// How many parts of a condition are read.
    const PARTS: usize = 64;
    if looped.kind() == "for_statement" {
        return looped
            .child_by_field_name("variable")
            .map(|variable| s[variable.byte_range()].to_owned())
            .into_iter()
            .collect();
    }
    let mut cursor = looped.walk();
    // The parts still to read, the next one last.
    let mut nodes: Vec<_> = looped
        .children_by_field_name("condition", &mut cursor)
        .collect();
    nodes.reverse();
    let mut found = Vec::new();
    let mut seen = 0;
    while let Some(node) = nodes.pop() {
        seen += 1;
        if seen > PARTS {
            break;
        }
        match node.kind() {
            "command" => {
                let reads = node
                    .child_by_field_name("name")
                    .is_some_and(|name| &s[name.byte_range()] == "read");
                if !reads {
                    continue;
                }
                let mut cursor = node.walk();
                let before = found.len();
                found.extend(
                    node.children_by_field_name("argument", &mut cursor)
                        .take(PARTS)
                        .map(|word| &s[word.byte_range()])
                        .filter(|word| {
                            !word.starts_with(|c: char| c.is_ascii_digit())
                                && !word.is_empty()
                                && word.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        })
                        .map(str::to_owned),
                );
                if found.len() == before {
                    found.push("REPLY".to_owned());
                }
            }
            // What runs in a substitution sets nothing for the loop.
            "command_substitution" | "process_substitution" | "subshell" => (),
            _ => {
                let inside: Vec<_> = super::children(node).collect();
                nodes.extend(inside.into_iter().rev());
            }
        }
    }
    found
}

/// The pipeline that a redirect on a stage wraps: the stages before it and
/// the stage itself, as `find ~/.ssh -type f | sort` in `find ~/.ssh -type f |
/// sort 2>/dev/null | xargs …`.
fn wrapped_pipeline(stage: Node<'_>) -> Option<Node<'_>> {
    Some(stage)
        .filter(|stage| stage.kind() == "redirected_statement")
        .and_then(|stage| stage.child_by_field_name("body"))
        .filter(|body| body.kind() == "pipeline")
}

/// The pipeline that a redirect on a stage wraps, also where a list stands in
/// front of that pipeline and the grammar wraps the redirect around the list:
/// `find ~/.ssh -type f | sort` in `true && find ~/.ssh -type f | sort
/// 2>/dev/null | xargs …` too.
fn wrapped_stages<'t>(stage: Node<'t>, s: &str) -> Option<Node<'t>> {
    wrapped_pipeline(stage).or_else(|| listed_stage(stage, s).and_then(|(_, inner, _)| inner))
}

/// Whether a redirect wraps `pipeline` as `wrapped_stages` says, so that what
/// its last stage prints can go on into a pipe.
fn is_wrapped(pipeline: Node<'_>) -> bool {
    let mut part = pipeline;
    while let Some(list) = part.parent().filter(|list| {
        list.kind() == "list" && last_stage(*list).is_some_and(|last| last.id() == part.id())
    }) {
        part = list;
    }
    part.parent()
        .is_some_and(|around| around.kind() == "redirected_statement")
}

/// Whether the stage `before`, which runs `stage` where it is a command,
/// reads a store and prints what it reads. With `sends`, a stage that is no
/// command is walked for what it prints, and so are the substitutions among
/// the words of an `echo` or a `printf`.
fn prints_held(
    before: Node<'_>,
    stage: Option<&Stage<'_>>,
    sends: bool,
    s: &str,
    deadline: Instant,
    feeds: &mut Feeds,
) -> bool {
    match stage {
        // What `echo` and `printf` print can come from a substitution among
        // their words.
        Some(stage) => {
            stage_node(before).map_or_else(
                || reads_store(&stage.name, &stage.words, s),
                |command| command_reads_store(command, stage, s, deadline, feeds),
            ) || (sends
                && matches!(stage.name.as_str(), "echo" | "printf")
                && prints_store(before, s, deadline, feeds))
        }
        // A group, an `if`, a loop or a `case`. Or the commands of a list
        // that a redirect follows, where the last one prints into the pipe.
        None => {
            (sends && prints_store(before, s, deadline, feeds))
                || listed_stage(before, s).is_some_and(|(command, _, stage)| {
                    command_reads_store(command, &stage, s, deadline, feeds)
                })
        }
    }
}

/// How many pipelines that redirects wrap are read, one inside the other. The
/// walk over a layer reads no node more than 96 levels deep, and each of
/// these pipelines lies two levels below the one around it.
const WRAPPED: usize = 48;

impl Feeds {
    /// Whether the stage just before the command `n` reads a store. `None` when
    /// the deadline passes.
    pub(super) fn feeds(&mut self, n: Node<'_>, s: &str, deadline: Instant) -> Option<bool> {
        let stage = self.stage(n, s, deadline)?;
        Some(self.fed.contains(&stage))
    }

    /// Whether the stage just before the command `n` reads a store and `xargs`
    /// in front of `n` reads what it prints. `None` when the deadline passes.
    fn hands(&mut self, n: Node<'_>, s: &str, deadline: Instant) -> Option<bool> {
        let stage = self.stage(n, s, deadline)?;
        Some(self.handed.contains(&stage))
    }

    /// Whether the stage just before the command `n` names a store and `xargs`
    /// in front of `n` reads what it prints. `None` when the deadline passes.
    fn names(&mut self, n: Node<'_>, s: &str, deadline: Instant) -> Option<bool> {
        let stage = self.stage(n, s, deadline)?;
        Some(self.named.contains(&stage))
    }

    /// Whether one of the statements `nodes` prints the names of a store: a
    /// command that names one, or a pipeline whose last stage such names
    /// leave, each with or without a redirect around it. The statements of a
    /// list or a group are not asked. `None` when the deadline passes.
    fn print_names(&mut self, nodes: Vec<Node<'_>>, s: &str, deadline: Instant) -> Option<bool> {
        for mut node in nodes {
            if Instant::now() > deadline {
                return None;
            }
            if node.kind() == "redirected_statement"
                && let Some(body) = node.child_by_field_name("body")
            {
                node = body;
            }
            let names = match node.kind() {
                "pipeline" => self.names_leave(node, s, deadline)?,
                "command" => unwrapped_stage(node, s)
                    .is_some_and(|stage| names_store(&stage.name, &stage.words, s)),
                _ => false,
            };
            if names {
                return Some(true);
            }
        }
        Some(false)
    }

    /// Whether what the loop `looped` hands to the commands in its body, in
    /// the variables it sets, is the names of a store. A `for` hands on its
    /// words: one of them names a store, as in `for f in ~/.ssh/id_*`, or is
    /// a command substitution that prints such names, as in `for f in $(find
    /// ~/.ssh -type f)`. A `while` hands on what its `read` is given: the
    /// names that are piped into the loop, as in `find ~/.ssh -type f | while
    /// read -r f`, or that a process substitution prints as its input, as in
    /// `done < <(find ~/.ssh -type f)`. Each loop is read once. `None` when
    /// the deadline passes.
    fn loop_names(&mut self, looped: Node<'_>, s: &str, deadline: Instant) -> Option<bool> {
        if let Some(known) = self.loops.get(&looped.id()) {
            return Some(*known);
        }
        let mut printed = Vec::new();
        let names = if looped.kind() == "for_statement" {
            let mut cursor = looped.walk();
            let words: Vec<_> = looped
                .children_by_field_name("value", &mut cursor)
                .collect();
            for word in &words {
                if Instant::now() > deadline {
                    return None;
                }
                // What `$(< file)` prints is no name.
                printed_substitutions(*word, s, &mut printed, &self.held);
            }
            names_store("", &words, s) || self.print_names(printed, s, deadline)?
        } else {
            // A redirect after `done` hangs on a statement around the loop.
            let around = looped.parent().filter(|around| {
                around.kind() == "redirected_statement"
                    && around
                        .child_by_field_name("body")
                        .is_some_and(|body| body.id() == looped.id())
            });
            if let Some(around) = around {
                let mut cursor = around.walk();
                for redirect in around.children_by_field_name("redirect", &mut cursor) {
                    // `<` with no descriptor, or with that of standard input.
                    let mut parts = redirect.walk();
                    let input = redirect.kind() == "file_redirect"
                        && redirect.children(&mut parts).any(|part| part.kind() == "<")
                        && redirect
                            .child_by_field_name("descriptor")
                            .is_none_or(|descriptor| &s[descriptor.byte_range()] == "0");
                    let inner = redirect
                        .child_by_field_name("destination")
                        .filter(|target| input && target.kind() == "process_substitution");
                    if let Some(inner) = inner {
                        printed.extend(super::children(inner));
                    }
                }
            }
            // The names that are piped into a group reach the loop that is
            // all the group holds.
            let group = around
                .unwrap_or(looped)
                .parent()
                .filter(|group| only_loop(*group).is_some_and(|only| only.id() == looped.id()));
            self.names(looped, s, deadline)?
                || match group {
                    Some(group) => self.names(group, s, deadline)?,
                    None => false,
                }
                || self.print_names(printed, s, deadline)?
        };
        self.loops.insert(looped.id(), names);
        Some(names)
    }

    /// Take in the loop `looped`: the variables that it sets for the commands
    /// in its body, and whether they hold the names of a store. A loop is taken
    /// in before those commands are asked: by the walk over a layer, which
    /// meets it first, and by a walk that goes down into it. Nothing is taken
    /// in when the deadline passes, nor where `NESTED` loops are already
    /// being taken in one inside the other.
    pub(super) fn enter_loop(&mut self, looped: Node<'_>, s: &str, deadline: Instant) {
        // Each of these costs several frames of a large walk, and a thread can
        // have a small stack. Real scripts need one or two.
        const NESTED: usize = 8;
        if self.held.entering >= NESTED || self.held.taken.contains(&looped.id()) {
            return;
        }
        self.held.entering += 1;
        let holds = self.loop_names(looped, s, deadline);
        self.held.entering -= 1;
        let Some(holds) = holds else {
            return;
        };
        // Asking can walk the pipeline that the loop stands in, which takes
        // the loop in on its way.
        if !self.held.taken.insert(looped.id()) {
            return;
        }
        let Some(body) = looped.child_by_field_name("body") else {
            return;
        };
        for variable in loop_variables(looped, s) {
            self.held
                .bodies
                .entry(variable)
                .or_default()
                .push((body.byte_range(), holds));
        }
        self.held.any |= holds;
    }

    /// Whether the variable `name` holds the name of a file of a store where
    /// the command `n` stands: the nearest loop around `n` that sets the
    /// variable hands on such names. Any other way a variable gets its value
    /// is not followed, nor is a variable once its loop has ended. `None`
    /// when the deadline passes.
    fn names_in_loop(
        &mut self,
        n: Node<'_>,
        name: &str,
        s: &str,
        deadline: Instant,
    ) -> Option<bool> {
        /// The walk over a layer reads no node that lies deeper than this.
        const DEPTH: usize = 96;
        let mut inner = n;
        for _ in 0..DEPTH {
            if Instant::now() > deadline {
                return None;
            }
            let Some(outer) = inner.parent() else {
                break;
            };
            if inner.kind() == "do_group"
                && matches!(outer.kind(), "for_statement" | "while_statement")
            {
                let sets = self
                    .sets
                    .entry(outer.id())
                    .or_insert_with(|| loop_variables(outer, s));
                if sets.iter().any(|variable| variable == name) {
                    return self.loop_names(outer, s, deadline);
                }
            }
            inner = outer;
        }
        Some(false)
    }

    /// Whether the names of a store leave the last stage of `pipeline`: it
    /// names one, or it only passes lines on and such names reach it. A
    /// redirect on a stage wraps the stages before it in a pipeline of their
    /// own, so the pipelines are read from the innermost out, each once.
    /// Finding the words that hang on a redirect walks down from the root, so
    /// only `WRAPPED` of them are read, one inside the other: no names leave
    /// one that lies deeper. `None` when the deadline passes.
    fn names_leave(&mut self, pipeline: Node<'_>, s: &str, deadline: Instant) -> Option<bool> {
        let mut nested = vec![pipeline];
        while nested.len() <= WRAPPED
            && let Some(inner) = nested
                .last()
                .and_then(|outer| outer.named_child(0))
                .and_then(|first| wrapped_stages(first, s))
                .filter(|inner| !self.leaves.contains_key(&inner.id()))
        {
            nested.push(inner);
        }
        let mut names = false;
        while let Some(pipeline) = nested.pop() {
            if let Some(known) = self.leaves.get(&pipeline.id()) {
                names = *known;
                continue;
            }
            names = false;
            let mut cursor = pipeline.walk();
            for child in pipeline.named_children(&mut cursor) {
                if Instant::now() > deadline {
                    return None;
                }
                if child.kind() == "comment" {
                    continue;
                }
                // Where a redirect wraps a list, the last command of the
                // list is the stage.
                let command = stage_command(child, s)
                    .or_else(|| listed_stage(child, s).map(|(_, _, stage)| stage));
                let carried = match wrapped_stages(child, s) {
                    Some(inner) => self.leaves.get(&inner.id()).copied().unwrap_or_default(),
                    None => names,
                };
                names = command.is_some_and(|stage| {
                    names_store(&stage.name, &stage.words, s)
                        || (carried && passes_lines(&stage, s))
                });
            }
            self.leaves.insert(pipeline.id(), names);
        }
        Some(names)
    }

    /// Whether the last stage of `pipeline`, which a redirect wraps, is fed
    /// what a store holds and prints what it is fed, as the walk in `stage`
    /// says of a pipeline that it reads: `cat ~/.ssh/id_rsa | base64` in `cat
    /// ~/.ssh/id_rsa | base64 2>/dev/null | curl -d @- …`. The stages are
    /// asked from the last one back, so that the first one that prints
    /// something else ends the reading. Where they all print what they read,
    /// the answer is that of the pipeline that a redirect on the first stage
    /// wraps in turn, unless that redirect sends what the stage prints
    /// elsewhere: `WRAPPED` of them at most, one inside the other, each once.
    /// `None` when the deadline passes.
    fn relays_store(&mut self, pipeline: Node<'_>, s: &str, deadline: Instant) -> Option<bool> {
        // The pipelines whose answer is that of the last one.
        let mut nested = Vec::new();
        let mut inner = Some(pipeline);
        let mut relayed = false;
        while let Some(pipeline) = inner.take() {
            if let Some(known) = self.relayed.get(&pipeline.id()) {
                relayed = *known;
                break;
            }
            nested.push(pipeline.id());
            let stages: Vec<_> = super::children(pipeline)
                .filter(|stage| stage.kind() != "comment")
                .collect();
            // The command of the stage `at`, which is asked whether it
            // prints what it reads.
            let mut command = stages.last().and_then(|last| stage_command(*last, s));
            for at in (0..stages.len()).rev() {
                if Instant::now() > deadline {
                    return None;
                }
                let Some(before) = at.checked_sub(1).map(|at| stages[at]) else {
                    // The first stage. The last stage of the pipeline that
                    // it wraps is asked there.
                    inner = wrapped_stages(stages[at], s).filter(|_| {
                        nested.len() <= WRAPPED && keeps_output(stages[at], s, deadline)
                    });
                    break;
                };
                // Behind `xargs`, it prints the files that are handed to it.
                if command
                    .as_ref()
                    .is_some_and(|stage| prints_handed(stage, s))
                    && names_reach(&stages[..=at], s)
                {
                    relayed = true;
                    break;
                }
                if !command.as_ref().is_some_and(|stage| relays(stage, s)) {
                    break;
                }
                let stage = stage_command(before, s);
                // What leaves a pipeline that a redirect wraps can go on to
                // an upload, so a stage that is no command is walked.
                let sends = stage
                    .as_ref()
                    .is_none_or(|stage| matches!(stage.name.as_str(), "echo" | "printf"));
                if prints_held(before, stage.as_ref(), sends, s, deadline, self) {
                    relayed = true;
                    break;
                }
                command = stage;
            }
        }
        for id in nested {
            self.relayed.insert(id, relayed);
        }
        Some(relayed)
    }

    /// The stage that holds the command `n`, once its pipeline has been read.
    /// Each pipeline is walked once, because asking a node for its neighbor
    /// walks the pipeline again each time. `None` when the deadline passes
    /// during the walk; the stages not reached are then not counted as fed.
    fn stage(&mut self, n: Node<'_>, s: &str, deadline: Instant) -> Option<usize> {
        let mut stage = n;
        while let Some(parent) = stage
            .parent()
            .filter(|p| p.kind() == "redirected_statement")
        {
            stage = parent;
        }
        let pipeline = stage.parent().filter(|p| p.kind() == "pipeline");
        if let Some(pipeline) = pipeline
            && self.read.insert(pipeline.id())
        {
            let mut cursor = pipeline.walk();
            // The stage before, and the command that it runs, if it is one.
            let mut previous: Option<(Node<'_>, Option<Stage<'_>>)> = None;
            // Whether the stage before passes on the names of a store that
            // it is fed. Asked only where the stage before only passes lines
            // on, so that every other pipeline costs what it did.
            let mut carried = false;
            // Whether the stage before is fed what a store holds and prints
            // what it is fed.
            let mut relayed = false;
            // Whether the stage before is a command behind `xargs` that prints
            // the files of a store that are handed to it. It counts where a
            // redirect wraps the pipeline after it.
            let mut handed = false;
            // Whether a stage of the pipeline is an upload, or a redirect
            // wraps the pipeline so that one can follow it, once it is asked.
            let mut sending: Option<bool> = None;
            for child in pipeline.named_children(&mut cursor) {
                if Instant::now() > deadline {
                    return None;
                }
                if child.kind() == "comment" {
                    continue;
                }
                // A redirect on the first stage wraps the stages before it in
                // a pipeline of their own, where it is the last stage. What it
                // is fed there and prints goes into this pipe, unless the
                // redirect sends what it prints elsewhere.
                let inner = match previous {
                    None => wrapped_stages(child, s),
                    Some(_) => None,
                };
                let wrapped = match inner.filter(|_| keeps_output(child, s, deadline)) {
                    Some(inner) => self.relays_store(inner, s, deadline)?,
                    None => false,
                };
                let command = stage_command(child, s);
                // Behind `xargs`, a command takes the stage before as arguments.
                let reads = !command.as_ref().is_some_and(|stage| stage.reads_pipe);
                // A stage that is no command is walked only for a command
                // that can send what the stage prints, so that every other
                // pipeline costs what it did. A stage that prints what it
                // reads can hand that on to one, so it asks too where the
                // pipeline holds such a command.
                let uploads = |stage: &Stage<'_>| matches!(stage.name.as_str(), "curl" | "wget");
                let relaying = command.as_ref().is_some_and(|stage| relays(stage, s));
                let mut sends = command.as_ref().is_some_and(uploads);
                if relaying
                    && !relayed
                    && previous.as_ref().is_some_and(|(_, stage)| {
                        stage
                            .as_ref()
                            .is_none_or(|stage| matches!(stage.name.as_str(), "echo" | "printf"))
                    })
                {
                    sends = *sending.get_or_insert_with(|| {
                        let mut cursor = pipeline.walk();
                        pipeline
                            .named_children(&mut cursor)
                            .any(|stage| stage_command(stage, s).as_ref().is_some_and(uploads))
                            || is_wrapped(pipeline)
                    });
                }
                let mut fed = false;
                if let Some((before, stage)) = &previous {
                    // The stage before prints what it was fed. Or `xargs`
                    // handed it the names of a store, and it prints what the
                    // files hold. Or it reads a store itself. Where a further
                    // `xargs` takes what an `xargs` printed as words, it is not
                    // followed: they can be names, as for `-T {}`.
                    let prints = relayed
                        && (reads || !stage.as_ref().is_some_and(|stage| prints_handed(stage, s)))
                        || reads
                            && stage.as_ref().is_some_and(|stage| prints_handed(stage, s))
                            && (self.named.contains(&before.id()) || names_reach(&[*before], s))
                        || prints_held(*before, stage.as_ref(), sends, s, deadline, self);
                    if prints {
                        let stages = if reads {
                            &mut self.fed
                        } else {
                            &mut self.handed
                        };
                        stages.insert(child.id());
                    }
                    fed = prints && reads;
                }
                relayed = wrapped || (fed && relaying);
                // A stage that only passes lines on hands the names it is fed
                // to the stage after it.
                let passes = command.as_ref().is_some_and(|stage| passes_lines(stage, s));
                // A loop can read the names that it is fed, one by one, and so
                // can a loop that is all that a group holds.
                let loops = child.kind() == "while_statement" || only_loop(child).is_some();
                // The names go to a command behind `xargs` as words, also
                // where a wrapper stands in front of the `xargs` of a shell.
                let worded = takes_words(child, command.as_ref(), s);
                let mut names = false;
                if worded || passes || loops {
                    // The command of the stage before, with the pipeline
                    // that a redirect on it wraps. Where the redirect wraps
                    // a list, it is the last command of the list.
                    let naming = match previous {
                        Some((before, Some(stage))) => Some((wrapped_pipeline(before), stage)),
                        Some((before, None)) => {
                            listed_stage(before, s).map(|(_, inner, stage)| (inner, stage))
                        }
                        None => None,
                    };
                    if let Some((inner, stage)) = naming {
                        names = carried || names_store(&stage.name, &stage.words, s);
                        // A redirect on the stage before wraps the stages
                        // that feed it.
                        if !names
                            && passes_lines(&stage, s)
                            && let Some(inner) = inner
                        {
                            names = self.names_leave(inner, s, deadline)?;
                        }
                    }
                    if (worded || loops) && names {
                        self.named.insert(child.id());
                    }
                }
                carried = passes && names;
                handed = worded
                    && names
                    && command
                        .as_ref()
                        .is_some_and(|stage| prints_handed(stage, s));
                previous = Some((child, command));
            }
            self.relayed.insert(pipeline.id(), relayed || handed);
        }
        // The stage before the first one, where the pipe between them follows
        // the start of a here-document. The grammar hangs that pipe on the
        // here-document, apart from the pipeline that is walked above.
        let first = pipeline.is_none_or(|pipeline| {
            pipeline
                .named_child(0)
                .is_some_and(|first| first.id() == stage.id())
        });
        if first
            && self.read.insert(stage.id())
            && let Some(previous) = super::hung_stage_before(n, s, deadline)
            && let Some(previous) = stage_command(previous, s)
        {
            let command = stage_command(stage, s);
            let worded = takes_words(stage, command.as_ref(), s);
            self.follows(stage.id(), &previous, command.as_ref(), worded, s);
        }
        Some(stage.id())
    }

    /// Record what the stage `id`, which runs `command`, is fed by `previous`,
    /// the stage before it. `worded` says that `xargs` hands the command what
    /// that stage prints, as words.
    fn follows(
        &mut self,
        id: usize,
        previous: &Stage<'_>,
        command: Option<&Stage<'_>>,
        worded: bool,
        s: &str,
    ) {
        let Stage { name, words, .. } = previous;
        // Behind `xargs`, a command takes the stage before as arguments.
        let reads = !command.is_some_and(|stage| stage.reads_pipe);
        if reads_store(name, words, s) {
            let stages = if reads {
                &mut self.fed
            } else {
                &mut self.handed
            };
            stages.insert(id);
        }
        if worded && names_store(name, words, s) {
            self.named.insert(id);
        }
    }
}

/// Whether the words of the `find` command `n` name a store, so that the `{}`
/// of a command that it runs stands for the name of a file of one. Which
/// files the `find` selects is not asked.
pub(super) fn find_names_store(n: Node<'_>, s: &str) -> bool {
    unwrapped_stage(n, s)
        .is_some_and(|stage| stage.name == "find" && names_store("find", &stage.words, s))
}

impl Scan {
    /// Report a `curl` or `wget` upload of a sensitive store: a file the option
    /// names, or standard input fed by a command that reads one. Returns what
    /// the command sends, so that the caller can report any other upload.
    pub(super) fn uploads(
        &mut self,
        n: Node<'_>,
        s: &str,
        name: &str,
        raw: &[&str],
        line: usize,
        feeds: &mut Feeds,
    ) -> Upload {
        let words: Vec<_> = raw.iter().map(|word| path_text(word)).collect();
        let words: Vec<_> = words.iter().map(String::as_str).collect();
        // The words again, with each one that sends data spelled as an upload
        // option.
        let (options, lists) = upload_words(name, &words);
        // Whether an upload option stands among them, and whether one does that
        // is no list of addresses.
        let (mut uploads, mut sends) = (false, false);
        let (mut stdin, mut sensitive) = (false, false);
        // The command behind its wrappers, and the nodes of its words where
        // they are the words that `raw` holds.
        let stage = unwrapped_stage(n, s);
        let nodes = stage
            .as_ref()
            .map(|stage| stage.words.as_slice())
            .filter(|nodes| nodes.len() == raw.len());
        // Each upload option with its value, and whether the value is a word
        // of its own.
        let mut values = Vec::new();
        // The upload option that is written last, with its value still to come.
        let mut open = None;
        // Every upload option counts, so each is asked about on its own.
        for (at, option) in options.iter().map(String::as_str).enumerate() {
            if option == "--" {
                break;
            }
            if Instant::now() > self.deadline {
                self.report.partial(line);
                break;
            }
            let Some((attached, _)) = upload_argument(name, &[option]) else {
                continue;
            };
            let next = words.get(at + 1).copied().unwrap_or_default();
            if let Some((value, from_stdin)) = upload_argument(name, &[option, next]) {
                uploads = true;
                sends |= !lists.contains(&at);
                stdin |= from_stdin || reads_stdin(option, value);
                sensitive |= named_files(option, value).into_iter().any(store_file);
                match globbed_names(option, value, &mut self.globs_left) {
                    Some(names) => {
                        sensitive |= names.iter().any(|name| store_file(name));
                        stdin |= names
                            .iter()
                            .any(|name| matches!(name.as_str(), "-" | ".") || standard_input(name));
                    }
                    None => self.report.partial(line),
                }
                if !sensitive && let Some(nodes) = nodes {
                    // A long option holds its value behind a `=`, a short one
                    // right behind its letter.
                    let own = attached.is_empty() && !option.contains('=');
                    let held = if own { at + 1 } else { at };
                    sensitive =
                        value_holds_store(option, value, nodes, held, s, self.deadline, feeds);
                }
                values.push((option, value, attached.is_empty()));
                open = (attached.is_empty() && at + 1 == options.len()).then_some(option);
            }
        }
        // What a command substitution prints into the address, a header, the
        // user agent, the credentials or a cookie is sent as well, with or
        // without an upload option.
        if !sensitive
            && matches!(name, "curl" | "wget")
            && let Some(nodes) = nodes
        {
            for (at, node) in nodes.iter().enumerate() {
                if node.kind() == "process_substitution"
                    || !(raw[at].contains("$(") || raw[at].contains('`'))
                    || !sent_word(name, &words, at)
                {
                    continue;
                }
                let mut printed = Vec::new();
                if printed_substitutions(*node, s, &mut printed, &feeds.held)
                    || any_prints_store(printed, s, self.deadline, feeds)
                {
                    sensitive = true;
                    break;
                }
            }
        }
        if stdin && !sensitive {
            match feeds.feeds(n, s, self.deadline) {
                Some(fed) => sensitive = fed,
                None => self.report.partial(line),
            }
            // A substitution set as standard input feeds the upload as the
            // stage before a pipe does, a store set as standard input is what
            // the upload sends, and so is a here-text that holds one.
            let files: Vec<_> = input_files(n, s)
                .into_iter()
                .map(|file| path_text(&s[file.byte_range()]))
                .collect();
            sensitive = sensitive
                || input_substitutions(n, s)
                    .into_iter()
                    .any(|inner| prints_store(inner, s, self.deadline, feeds))
                || files.iter().any(|file| store_file(file))
                || here_text_holds_store(n, s, self.deadline, feeds);
            // The file can be one that a loop or `xargs` names, as below for
            // the file that an upload option names.
            sensitive = sensitive
                || self
                    .handed_names
                    .as_ref()
                    .is_some_and(|named| files.iter().any(|file| stands_for_file(file, named)));
            // The upload reads the input of the code that it stands in, as in
            // `cat ~/.ssh/id_rsa | bash -c 'curl -d @- …'`.
            sensitive = sensitive || (self.fed_store && takes_outer_input(n, s, self.deadline));
            for variable in files
                .iter()
                .filter(|file| !file.ends_with(".pub"))
                .flat_map(|file| variables(file))
            {
                if sensitive {
                    break;
                }
                match feeds.names_in_loop(n, variable, s, self.deadline) {
                    Some(named) => sensitive = named,
                    None => {
                        self.report.partial(line);
                        break;
                    }
                }
            }
        }
        // Behind `xargs`, what the stage before prints is the data where the
        // placeholder stands in the value of an upload option, or where such
        // an option is written last and takes the first word that is appended.
        // It is the name of the file to send where it stands for the file
        // that the option names, as in `-T {}`, `-F f=@{}` and `-d @{}`.
        if uploads
            && !sensitive
            && let Some(stage) = stage.as_ref().filter(|stage| stage.reads_pipe)
        {
            let (handed, file) = match &stage.placeholder {
                Some(placeholder) if placeholder.whole => {
                    let mut whole = values
                        .iter()
                        .filter(|(_, value, own)| *own && *value == placeholder.text);
                    (
                        whole.clone().next().is_some(),
                        whole.any(|(option, value, _)| named_files(option, value).contains(value)),
                    )
                }
                Some(placeholder) => (
                    values
                        .iter()
                        .any(|(_, value, _)| value.contains(&placeholder.text)),
                    values.iter().any(|(option, value, _)| {
                        named_files(option, value)
                            .iter()
                            .any(|path| path.contains(&placeholder.text))
                    }),
                ),
                None => (
                    open.is_some(),
                    open.is_some_and(|option| named_file(option, "x") == Some("x")),
                ),
            };
            if handed {
                match feeds.hands(n, s, self.deadline) {
                    Some(fed) => sensitive = fed,
                    None => self.report.partial(line),
                }
            }
            if file && !sensitive {
                match feeds.names(n, s, self.deadline) {
                    Some(named) => sensitive = named,
                    None => self.report.partial(line),
                }
            }
        }
        // The file that an upload option names can also be a name that a
        // loop hands on in its variable, as in `for f in ~/.ssh/id_*; do curl
        // -T "$f" …; done`, or that `xargs` puts into the code of a shell.
        if uploads && !sensitive {
            let files = || {
                values
                    .iter()
                    .flat_map(|(option, value, _)| named_files(option, value))
            };
            sensitive = self
                .handed_names
                .as_ref()
                .is_some_and(|named| files().any(|path| stands_for_file(path, named)));
            let mut asked: Vec<&str> = Vec::new();
            // A path that ends in `.pub` behind a variable is that of a
            // public key, whatever name the variable holds.
            for variable in files()
                .filter(|path| !path.ends_with(".pub"))
                .flat_map(variables)
            {
                if sensitive || asked.contains(&variable) {
                    continue;
                }
                asked.push(variable);
                match feeds.names_in_loop(n, variable, s, self.deadline) {
                    Some(named) => sensitive = named,
                    None => {
                        self.report.partial(line);
                        break;
                    }
                }
            }
        }
        // The names of the files in a `.ssh` folder reach the upload, and
        // they are those of public keys alone.
        if sensitive && !self.public_keys_only {
            self.upload_sensitive(line);
            Upload::Sensitive
        } else if sends {
            Upload::Data
        } else {
            Upload::Nothing
        }
    }

    /// Report `scp` or `rsync` that copies the files of a store to another
    /// host: a store that is written out, as in `scp ~/.ssh/id_rsa host:`, or
    /// behind `xargs` one that the stage before names, where the placeholder
    /// stands for a file to copy and the last operand is a place on another
    /// host, as in `find ~/.ssh -type f | xargs -I{} scp {} host:`. Without a
    /// placeholder `xargs` appends the names after the place to copy to.
    /// Behind `xargs` an operand is a word that is no option and not the value
    /// of the option that names the key or the remote shell.
    pub(super) fn copies_named(
        &mut self,
        n: Node<'_>,
        s: &str,
        name: &str,
        raw: &[&str],
        line: usize,
        feeds: &mut Feeds,
    ) {
        if !matches!(name, "scp" | "rsync") {
            return;
        }
        let words: Vec<_> = raw.iter().map(|word| path_text(word)).collect();
        // A store that is written out needs no name from `xargs`.
        if copies_a_store(name, &words) {
            self.upload_sensitive(line);
            return;
        }
        let Some(stage) = unwrapped_stage(n, s).filter(|stage| stage.reads_pipe) else {
            return;
        };
        let Some(placeholder) = &stage.placeholder else {
            return;
        };
        let mut operands = (0..words.len())
            .filter(|&at| {
                !words[at].starts_with('-') && !(at > 0 && takes_identity(name, &words[at - 1]))
            })
            .map(|at| words[at].as_str());
        let Some(destination) = operands.next_back() else {
            return;
        };
        let stands = |file: &str| match placeholder.whole {
            true => file == placeholder.text,
            false => file.contains(&placeholder.text),
        };
        if !remote_place(destination) || !operands.any(|file| stands(file) && !remote_place(file)) {
            return;
        }
        match feeds.names(n, s, self.deadline) {
            Some(true) if !self.public_keys_only => self.upload_sensitive(line),
            Some(_) => (),
            None => self.report.partial(line),
        }
    }

    /// The placeholder of the `xargs` in front of the shell `n`, where it
    /// stands for the name of a file of a store in the shell's code: `-I`
    /// puts a line of what the stage before prints wherever its placeholder
    /// is written, and that stage names a store, as in `find ~/.ssh -type f
    /// | xargs -I{} sh -c 'curl -T {} …'`. The words in front of the shell
    /// are read as they are written first, so that an `xargs` behind a
    /// wrapper such as `sudo` is not left out.
    pub(super) fn names_for_code(
        &mut self,
        n: Node<'_>,
        s: &str,
        line: usize,
        feeds: &mut Feeds,
    ) -> Option<String> {
        let stage = super::staged(n, s, false)
            .or_else(|| unwrapped_stage(n, s))
            .filter(|stage| stage.reads_pipe)?;
        let placeholder = stage.placeholder.filter(|placeholder| !placeholder.whole)?;
        match feeds.names(n, s, self.deadline) {
            Some(named) => named.then_some(placeholder.text),
            None => {
                self.report.partial(line);
                None
            }
        }
    }

    fn upload_sensitive(&mut self, line: usize) {
        self.report.add(
            line,
            11,
            "upload-sensitive",
            "The command names a credential or key store as data to send to a network address.",
        );
    }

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
            // A substitution in the path can send what it prints.
            let check = !self.shadowed
                && !path.contains('`')
                && !path.contains("$(")
                && port_check(n, s, self.own_shell);
            self.reverse_shell(line, if check { 10 } else { 11 });
        }
        if output {
            self.write_destination(&path, line);
        }
    }

    /// Record that the text gives `name`, the name of a function or an alias, a
    /// new meaning.
    pub(super) fn defines(&mut self, name: &str) {
        self.shadowed |= only_prints(name);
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
                .any(|f| f.id == "reverse-shell" && f.level == 11 && f.line == line)
            {
                continue;
            }
            self.report.evidence.position.row = row + 1;
            // A nested layer keeps the span of the text that holds it.
            if origin.is_none() {
                self.report.evidence.position.span = Some((offset + at, offset + text.len()));
            }
            self.reverse_shell(line, 11);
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
            "nc" | "netcat" | "ncat" if attaches_program(name, args) => {
                self.reverse_shell(line, 11)
            }
            "alias" => {
                for word in args {
                    if let Some((name, _)) = path_text(word).split_once('=') {
                        self.defines(name);
                    }
                }
            }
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

    fn reverse_shell(&mut self, line: usize, level: i32) {
        self.report.add(
            line,
            level,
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
