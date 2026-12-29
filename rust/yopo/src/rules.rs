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
    for (i, (arg, word)) in args.iter().zip(raw).enumerate() {
        let path = path_text(word);
        if browser_file(arg) || browser_file(&path) {
            note(Named::Browser);
        }
        if wallet_file(arg) || wallet_file(&path) {
            note(Named::Wallet);
        }
        // A file argument is written as a path, which leaves out options
        // and command strings such as `rsync -e "ssh -i …"`.
        if !path.starts_with(['/', '~', '.', '$']) {
            continue;
        }
        if destination != Some(i) && !identity(i) && credential_file(&path) {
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

/// A cluster of `curl` options such as `-sTfile` as the upload option in it,
/// with what follows attached: `-Tfile`. The cluster is read as `getopt` reads
/// it, so a letter that takes a value ends it. Any other word is unchanged.
fn upload_option(word: String) -> String {
    let Some(letters) = word.strip_prefix('-').filter(|l| !l.starts_with('-')) else {
        return word;
    };
    match letters
        .char_indices()
        .find(|&(_, c)| !CURL_FLAGS.contains(c))
    {
        Some((at, 'T' | 'd' | 'F')) if at > 0 => format!("-{}", &letters[at..]),
        _ => word,
    }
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

/// Whether the value of an upload option reads standard input in a way that
/// `upload_argument` does not report: the file that the option names is a path
/// of standard input, is `-` in a form field or in a file option of `wget`, or
/// is `.`, which `curl -T` reads as it reads `-`.
fn reads_stdin(option: &str, value: &str) -> bool {
    // `wget` sends the data of these as written, so an `@` there names no file.
    if option.starts_with("--post-data") || option.starts_with("--body-data") {
        return false;
    }
    let file = named_file(option, value);
    if file.is_some_and(standard_input) {
        return true;
    }
    if option.starts_with("--data-urlencode") {
        return value.ends_with("@-");
    }
    if option.starts_with("-T") || option.starts_with("--upload-file") {
        return value == ".";
    }
    (is_form(option) || option.starts_with("--post-file") || option.starts_with("--body-file"))
        && file == Some("-")
}

/// What a `curl` or `wget` command sends.
pub(crate) enum Upload {
    Nothing,
    Data,
    Sensitive,
}

/// Whether `n` is a redirected statement whose redirects touch only standard
/// input or standard error, so what the statement prints still goes to the next
/// stage. False when the deadline passes; the walk of the layer records that.
pub(crate) fn keeps_output(n: Node<'_>, s: &str, deadline: Instant) -> bool {
    let mut cursor = n.walk();
    n.kind() == "redirected_statement"
        && n.children_by_field_name("redirect", &mut cursor)
            .all(|redirect| {
                Instant::now() <= deadline
                    && redirect.kind() == "file_redirect"
                    && match redirect.child_by_field_name("descriptor") {
                        Some(descriptor) => matches!(&s[descriptor.byte_range()], "0" | "2"),
                        // Without a number, `<` means standard input. The other
                        // operators mean standard output.
                        None => s[redirect.byte_range()].starts_with('<'),
                    }
            })
}

/// The command that a pipeline stage runs: the one whose output goes to the
/// next stage.
fn stage_command<'t>(stage: Node<'t>, s: &str) -> Option<Stage<'t>> {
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
    Some(command)
        .filter(|p| p.kind() == "command")
        .and_then(|command| unwrapped_stage(command, s))
}

/// The statements of the command substitutions among the parts of `word`,
/// added to `nodes`: `echo` and `printf` print what those print. Returns
/// whether one of the substitutions reads a store with `$(< file)`. A process
/// substitution stands for a path and is not among them.
fn printed_substitutions<'t>(word: Node<'t>, s: &str, nodes: &mut Vec<Node<'t>>) -> bool {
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
                                .is_some_and(|file| store_file(&path_text(&s[file.byte_range()])))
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
fn prints_store(n: Node<'_>, s: &str, deadline: Instant) -> bool {
    let nodes = if n.kind() == "process_substitution" {
        let mut cursor = n.walk();
        n.named_children(&mut cursor).collect()
    } else {
        vec![n]
    };
    any_prints_store(nodes, s, deadline)
}

/// As `prints_store`, for statements that print to the same place: one of
/// them can define the function that another calls.
fn any_prints_store(mut nodes: Vec<Node<'_>>, s: &str, deadline: Instant) -> bool {
    // The bodies of the functions that are defined and not yet called, and
    // the names that are called and not yet defined. The walk meets the two
    // in no fixed order, and it reads each body once.
    let mut defined: HashMap<String, Node<'_>> = HashMap::new();
    let mut called: HashSet<String> = HashSet::new();
    while let Some(n) = nodes.pop() {
        if Instant::now() > deadline {
            return false;
        }
        match n.kind() {
            "command" => {
                let Some(stage) = unwrapped_stage(n, s) else {
                    continue;
                };
                if reads_store(&stage.name, &stage.words, s) {
                    return true;
                }
                if matches!(stage.name.as_str(), "echo" | "printf") {
                    for word in &stage.words {
                        if printed_substitutions(*word, s, &mut nodes) {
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
            // The last stage prints what the pipeline prints.
            "pipeline" => nodes.extend(last_stage(n)),
            // Around a command, a group, or a pipeline, whose last stage it
            // then belongs to. Which stream the redirect names is not asked.
            "redirected_statement" => nodes.extend(n.child_by_field_name("body")),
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
) -> bool {
    let Some(word) = words.get(held) else {
        return false;
    };
    let file = named_file(option, value);
    let stands = |node: &Node<'_>| node.kind() == "process_substitution";
    let read = if stands(word) {
        (file == Some(value)).then_some(*word)
    } else {
        words
            .get(held + 1)
            .filter(|next| file == Some("") && stands(next) && next.start_byte() == word.end_byte())
            .copied()
    };
    if read.is_some_and(|inner| prints_store(inner, s, deadline)) {
        return true;
    }
    // Only an option that takes a path names the whole of its value.
    if file == Some(value) {
        return false;
    }
    let mut printed = Vec::new();
    printed_substitutions(*word, s, &mut printed) || any_prints_store(printed, s, deadline)
}

/// Whether a here-string or a here-document that is the standard input of
/// the command `n` holds what a store holds: a command substitution in its
/// text prints one, as in `<<< "$(cat ~/.ssh/id_rsa)"`. Text that is written
/// out holds at most the name of a store. Under a quoted delimiter a
/// here-document is not expanded, and the grammar then gives no substitution.
fn here_text_holds_store(n: Node<'_>, s: &str, deadline: Instant) -> bool {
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
            if printed_substitutions(part, s, &mut printed) {
                return true;
            }
        }
    }
    any_prints_store(printed, s, deadline)
}

/// Whether the path is a folder that holds credentials or wallets, or every
/// file in one, as in `~/.ssh` and `~/.ssh/*`.
fn store_folder(path: &str) -> bool {
    held_folder(path).is_some()
}

/// The folder that holds credentials or wallets, when the path is one, or
/// every file in one.
fn held_folder(path: &str) -> Option<&'static str> {
    let path = path.trim_end_matches('*').trim_end_matches('/');
    [
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".config/gcloud",
        "Keychains",
        "Electrum/wallets",
        "Exodus/exodus.wallet",
    ]
    .into_iter()
    .find(|folder| {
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
    let named = |name: &str| {
        let key = name == "id_"
            || ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_xmss"]
                .iter()
                .any(|key| name.starts_with(key));
        (key && !name.ends_with(".pub"))
            || ["/", "/.aws/", "/.gnupg/", "/.config/gcloud/", "/Keychains/"]
                .iter()
                .any(|folder| store_file(&format!("{folder}{name}")))
    };
    named(name)
        || (fold
            && (named(&name.to_lowercase())
                || ["Login Data", "Cookies", "Cookies.binarycookies"]
                    .iter()
                    .any(|file| file.eq_ignore_ascii_case(name))))
}

/// What the names are that a command prints. Where several kinds reach one
/// place, the one that is listed further down counts.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Names {
    /// The names of no store.
    #[default]
    Plain,
    /// The names of the public keys in a folder of `ssh`, selected from the
    /// names of its files. An upload of them is that of no store, where each
    /// name reaches it as it was selected.
    Public,
    /// The names of the files in a folder of `ssh`, one to a line, as `find`
    /// and `ls` print them. The lines that end in `.pub` name public keys. In
    /// another store the end of a name says nothing.
    Listed,
    /// What a command prints that names a folder of `ssh`, and is not read
    /// well enough to say that each line holds one name.
    Keys,
    /// The names of a store.
    Store,
}

/// What a command names by its words. It names a store when a word is a
/// credential, browser or wallet file, or a folder that holds credentials or
/// wallets. What the command prints is then taken as the names of such files,
/// as for `find ~/.ssh -type f`, `ls ~/.ssh/id_rsa` and `echo ~/.ssh/id_rsa`.
/// So is what `find` prints when it looks for a store by the name of its file,
/// as in `find ~ -name id_rsa`, unless `!` or `-not` in front of the test
/// leaves those files out.
fn names_store(name: &str, words: &[Node<'_>], s: &str) -> Names {
    let mut before = String::new();
    let mut test = String::new();
    let mut names = Names::Plain;
    for word in words {
        let path = path_text(&s[word.byte_range()]);
        let looked_for = name == "find"
            && matches!(test.as_str(), "-name" | "-iname")
            && !matches!(before.as_str(), "!" | "-not")
            && store_name(&path, test == "-iname");
        if looked_for || store_file(&path) {
            return Names::Store;
        }
        match held_folder(&path) {
            Some(".ssh") => names = Names::Keys,
            Some(_) => return Names::Store,
            None => (),
        }
        before = std::mem::replace(&mut test, path);
    }
    names
}

/// As `names_store`, for the command of a stage or a statement, which can
/// select the public keys among the files of a folder of `ssh`, or list its
/// files one to a line.
fn stage_names(stage: &Stage<'_>, s: &str) -> Names {
    match names_store(&stage.name, &stage.words, s) {
        Names::Keys if finds_public_keys(stage, s) => Names::Public,
        Names::Keys if lists_names(stage, s) => Names::Listed,
        names => names,
    }
}

/// The text of a word that is written out, with nothing in it for the shell
/// to expand: a bare word, or one between quotes.
fn written(word: &str) -> Option<&str> {
    if let Some(text) = word.strip_prefix('\'').and_then(|w| w.strip_suffix('\'')) {
        return (!text.contains('\'')).then_some(text);
    }
    if let Some(text) = word.strip_prefix('"').and_then(|w| w.strip_suffix('"')) {
        return (!text.contains(['$', '`', '\\', '"'])).then_some(text);
    }
    (!word.contains([
        '$', '`', '\\', '"', '\'', '*', '?', '[', ']', '{', '}', '(', ')', '<', '>',
    ]))
    .then_some(word)
}

/// The words of a stage, when every one is written out.
fn written_words<'s>(stage: &Stage<'_>, s: &'s str) -> Option<Vec<&'s str>> {
    stage
        .words
        .iter()
        .map(|word| written(&s[word.byte_range()]))
        .collect()
}

/// What the words of a `find` that Yopo reads in full say of the names that it
/// prints: every word is written out, the words after the places to look in
/// are tests that Yopo reads and that all have to hold, and nothing but a
/// `-print` or `-print0` written last says how they are printed. A test that
/// is turned around, one of several of which any may hold, a group, another
/// action and a test that is not listed here are not read. Behind `xargs` more
/// words follow. `None` for a `find` that is not read.
fn finds<'s>(stage: &Stage<'_>, s: &'s str) -> Option<Found<'s>> {
    if stage.name != "find" || !stage.system || stage.reads_pipe {
        return None;
    }
    let words = written_words(stage, s)?;
    if words
        .iter()
        .any(|word| matches!(*word, "!" | "(" | ")" | ","))
    {
        return None;
    }
    let mut at = words.iter().take_while(|w| !w.starts_with('-')).count();
    let mut found = Found::default();
    while let Some(test) = words.get(at) {
        let value = words.get(at + 1);
        at += match *test {
            "-name" if value.is_some() => {
                found.pattern = value
                    .copied()
                    .filter(|name| name.ends_with(".pub"))
                    .or(found.pattern);
                2
            }
            "-iname" | "-path" | "-ipath" | "-regex" | "-iregex" | "-type" | "-maxdepth"
            | "-mindepth" | "-size" | "-mtime" | "-mmin" | "-newer" | "-user" | "-group"
            | "-perm"
                if value.is_some() =>
            {
                2
            }
            "-a" | "-and" => 1,
            "-print" if value.is_none() => 1,
            "-print0" if value.is_none() => {
                found.zeros = true;
                1
            }
            _ => return None,
        };
    }
    Some(found)
}

#[derive(Default)]
struct Found<'s> {
    /// The pattern of a `-name` that ends in `.pub`.
    pattern: Option<&'s str>,
    /// Whether a zero byte ends each name, in place of a line break.
    zeros: bool,
}

/// Whether `find` prints only names that end in `.pub`.
fn finds_public_keys(stage: &Stage<'_>, s: &str) -> bool {
    finds(stage, s).is_some_and(|found| found.pattern.is_some())
}

/// Whether a command prints the names of files one to a line: a `find` that is
/// read in full, or `ls` with no option but `-1`, `-a` and `-A`, which writes
/// that way into a pipe. A word that starts with a pattern or that holds a
/// variable can turn into another option.
fn lists_names(stage: &Stage<'_>, s: &str) -> bool {
    if stage.name != "ls" {
        return finds(stage, s).is_some_and(|found| !found.zeros);
    }
    stage.system
        && stage.words.iter().all(|word| {
            let word = &s[word.byte_range()];
            match word.strip_prefix('-') {
                Some(flags) => !flags.is_empty() && flags.chars().all(|c| "1aA".contains(c)),
                None => {
                    !word.starts_with(['*', '?', '['])
                        && !word.contains(['$', '`', '\\', '"', '\'', '{', '}', '(', ')', '<', '>'])
                }
            }
        })
}

/// Whether a stage is a `grep` for `\.pub$` and for nothing else, which passes
/// on only lines that name a public key.
fn selects_public_keys(stage: &Stage<'_>, s: &str) -> bool {
    stage.system
        && matches!(stage.name.as_str(), "grep" | "egrep")
        && written_words(stage, s).is_some_and(|words| {
            matches!(
                words.as_slice(),
                ["\\.pub$" | "[.]pub$"] | ["-E", "\\.pub$" | "[.]pub$"]
            )
        })
}

/// Whether a stage that passes lines on keeps every line whole and adds none
/// of its own: it is given no file to read and no option that cuts or marks a
/// line. What `tee` is given are files that it writes to.
fn keeps_lines(stage: &Stage<'_>, s: &str) -> bool {
    let Some(words) = written_words(stage, s).filter(|_| stage.system) else {
        return false;
    };
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let count = |text: &str| digits(text.strip_prefix('+').unwrap_or(text));
    match stage.name.as_str() {
        "sort" => words.iter().all(|word| {
            word.strip_prefix('-').is_some_and(|flags| {
                !flags.is_empty() && flags.chars().all(|flag| "urnfVz".contains(flag))
            })
        }),
        "uniq" => words.is_empty(),
        "head" | "tail" => match words.as_slice() {
            [] => true,
            [short] => short
                .strip_prefix("-n")
                .or_else(|| short.strip_prefix('-'))
                .is_some_and(count),
            ["-n", lines] => count(lines),
            _ => false,
        },
        "tee" => true,
        _ => false,
    }
}

/// What leaves a stage that only passes lines on, given what reaches it. With
/// `elsewhere`, its input is set to something other than the stage before. A
/// selection of public keys, and a list with one name to a line, stay what
/// they are only as long as every stage behind them keeps the names whole and
/// adds none. A `grep` for `\.pub$` selects the public keys from such a list.
fn passed_on(stage: &Stage<'_>, names: Names, elsewhere: bool, s: &str) -> Names {
    match names {
        Names::Public | Names::Listed if elsewhere => Names::Keys,
        Names::Public | Names::Listed if selects_public_keys(stage, s) => Names::Public,
        Names::Public | Names::Listed if !keeps_lines(stage, s) => Names::Keys,
        names => names,
    }
}

/// Whether the redirect `n`, or the here-string or here-document that it is,
/// sets an input.
fn sets_any_input(n: Node<'_>) -> bool {
    let mut cursor = n.walk();
    match n.kind() {
        "herestring_redirect" | "heredoc_redirect" => true,
        "file_redirect" => n
            .children(&mut cursor)
            .any(|part| !part.is_named() && part.kind().starts_with('<')),
        _ => false,
    }
}

/// How many redirects and here-texts written in `n`, or on the statement that
/// `n` is, set an input.
fn inputs_in(n: Node<'_>) -> usize {
    let mut cursor = n.walk();
    n.children(&mut cursor)
        .filter(|part| sets_any_input(*part))
        .count()
}

/// Whether a redirect or a here-text in the pipeline stage `stage` sets the
/// input of the command that reads the stage before.
fn reads_elsewhere(mut stage: Node<'_>) -> bool {
    loop {
        if inputs_in(stage) > 0 {
            return true;
        }
        let inner = match stage.kind() {
            "redirected_statement" => stage.child_by_field_name("body"),
            "pipeline" => last_stage(stage),
            _ => None,
        };
        let Some(inner) = inner else {
            return false;
        };
        stage = inner;
    }
}

/// Whether a redirect on a statement around the whole of `pipeline` sets the
/// input of its last stage.
fn last_reads_elsewhere(pipeline: Node<'_>) -> bool {
    let mut inner = pipeline;
    while let Some(around) = inner.parent().filter(|around| {
        matches!(
            around.kind(),
            "redirected_statement" | "negated_command" | "list"
        )
    }) {
        if around.kind() == "redirected_statement" && inputs_in(around) > 0 {
            return true;
        }
        inner = around;
    }
    false
}

/// Whether the word is a command substitution and nothing else, with or
/// without double quotes.
fn only_substitution(word: Node<'_>) -> bool {
    match word.kind() {
        "command_substitution" => true,
        "string" => {
            word.named_child_count() == 1
                && word.named_child(0).is_some_and(|inner| {
                    inner.kind() == "command_substitution"
                        && inner.start_byte() == word.start_byte() + 1
                        && inner.end_byte() + 1 == word.end_byte()
                })
        }
        _ => false,
    }
}

/// Whether the condition of the `while` loop `looped` is one plain `read` of a
/// whole line into one variable, so that the variable holds a line of the
/// input as it is.
fn reads_whole_lines(looped: Node<'_>, s: &str) -> bool {
    if looped.child(0).is_none_or(|word| word.kind() != "while") {
        return false;
    }
    let mut cursor = looped.walk();
    let mut conditions = looped
        .children_by_field_name("condition", &mut cursor)
        .filter(Node::is_named);
    let (Some(read), None) = (conditions.next(), conditions.next()) else {
        return false;
    };
    if read.kind() != "command" {
        return false;
    }
    let mut words = Vec::new();
    let mut cursor = read.walk();
    for part in read.named_children(&mut cursor) {
        let text = &s[part.byte_range()];
        match part.kind() {
            "command_name" if text == "read" => (),
            "variable_assignment" if matches!(text, "IFS=" | "IFS=''" | "IFS=\"\"") => (),
            "command_name" | "variable_assignment" | "file_redirect" | "herestring_redirect" => {
                return false;
            }
            _ if words.len() < 4 => words.push(text),
            _ => return false,
        }
    }
    let mut words = words.as_slice();
    loop {
        match words {
            ["-r", rest @ ..] => words = rest,
            ["-d" | "-rd", "''" | "\"\"" | "$'\\0'", rest @ ..] => words = rest,
            [] => return true,
            [name] => {
                return !name.starts_with('-')
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            }
            _ => return false,
        }
    }
}

/// Whether the body of a loop is the command `n` and nothing else, with or
/// without redirects, so that no other command there can change a variable or
/// what is sent.
fn alone_in(body: Node<'_>, n: Node<'_>) -> bool {
    body.named_child_count() == 1
        && body.named_child(0).is_some_and(|only| {
            only.id() == n.id()
                || (only.kind() == "redirected_statement"
                    && only
                        .child_by_field_name("body")
                        .is_some_and(|inner| inner.id() == n.id()))
        })
}

/// Whether the text holds a substitution of a command or of a process, which
/// runs more than the command that it stands in.
fn substitutes(code: &str) -> bool {
    code.contains('`') || ["$(", "<(", ">("].iter().any(|mark| code.contains(mark))
}

/// Whether the text holds an expansion that can turn one name into another:
/// `${…}` with more than a name in it, as `${f%.pub}`, or a name that `zsh`
/// changes by what follows it, as `$f:r`, `$f[1,-5]` and `$f(:r)` do.
fn rewrites(code: &str) -> bool {
    code.match_indices('$').any(|(at, _)| {
        let rest = &code[at + 1..];
        let (rest, braced) = match rest.strip_prefix('{') {
            Some(inside) => (inside, true),
            None => (rest, false),
        };
        let mut after = rest.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
        if braced {
            match after.strip_prefix('}') {
                Some(left) => after = left,
                None => return true,
            }
        }
        after.starts_with(['[', '('])
            || after.strip_prefix(':').is_some_and(|modifier| {
                modifier.starts_with(|c: char| c.is_ascii_alphabetic() || c == '&')
            })
    })
}

/// Whether the code of a shell is one command and nothing else, with or
/// without redirects, and reads no parameter: no other command there can send
/// more, and no other word of this one can take the name from where `xargs`
/// put it and change it.
pub(crate) fn is_one_command(root: Node<'_>, code: &str) -> bool {
    let only = root
        .named_child(0)
        .filter(|_| root.named_child_count() == 1);
    let command = only.and_then(|only| match only.kind() {
        "redirected_statement" => only.child_by_field_name("body"),
        _ => Some(only),
    });
    command.is_some_and(|command| command.kind() == "command")
        && !code.contains('$')
        && !substitutes(code)
}

/// Whether the path is the variable `name` and nothing else, as `$f` and
/// `${f}` are.
fn is_variable(path: &str, name: &str) -> bool {
    path.strip_prefix('$').is_some_and(|rest| {
        rest == name
            || rest
                .strip_prefix('{')
                .and_then(|rest| rest.strip_suffix('}'))
                == Some(name)
    })
}

/// Whether the text changes what a selection is read from: it sets
/// `GREP_OPTIONS`, which `grep` obeys, or `PATH` or `FPATH`, or a file that a
/// shell reads as it starts, a function that it takes from its environment or
/// a command that it runs before a prompt, or `IFS` to something, which splits
/// what a substitution prints, or it writes into the tables of functions and
/// aliases of a shell. Quotes and backslashes are taken out first. A name that
/// is put together as the text runs is not seen, and the list is one of the
/// ways that are known: it cannot hold all of them.
pub(crate) fn changes_selections(text: &str) -> bool {
    let plain: String = text
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect();
    [
        "GREP_OPTIONS",
        "PATH=",
        "PATH+=",
        "path=(",
        "path+=(",
        "functions[",
        "aliases[",
        "IFS+=",
        "BASH_ENV",
        "BASH_FUNC_",
        "ZDOTDIR",
        "BASH_ALIASES",
        "BASH_CMDS",
        "PROMPT_COMMAND",
    ]
    .iter()
    .any(|mark| plain.contains(mark))
        // `ENV`, not a name that ends in it, such as `NODE_ENV`.
        || plain.match_indices("ENV=").any(|(at, _)| {
            !plain[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        })
        || plain.match_indices("IFS=").any(|(at, mark)| {
            plain[at + mark.len()..]
                .chars()
                .next()
                .is_some_and(|next| !next.is_whitespace() && next != ';')
        })
}

/// Whether a stage prints lines that it is fed and nothing else: it puts them
/// in order or selects among them. The names of a store that reach it are
/// then the names that leave it, as in `find ~/.ssh -type f | sort`. Behind
/// `xargs` it takes them as arguments and prints what the files hold. Which
/// options it is given is not asked, nor whether it reads a file of its own
/// in place of the pipe.
fn passes_lines(stage: &Stage<'_>) -> bool {
    !stage.reads_pipe
        && matches!(
            stage.name.as_str(),
            "sort" | "uniq" | "grep" | "egrep" | "fgrep" | "head" | "tail" | "tee"
        )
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

/// What the pipeline stages of one parsed layer are fed by the stage before.
#[derive(Default)]
pub(crate) struct Feeds {
    read: HashSet<usize>,
    /// Stages fed by a command reading a store.
    fed: HashSet<usize>,
    /// Stages behind `xargs` that follow a command reading a store. `xargs`
    /// hands them what that command prints as arguments.
    handed: HashSet<usize>,
    /// Stages behind `xargs` that follow a command naming a store or its
    /// public keys, and which of the two. `xargs` hands them the names that
    /// the command prints. A loop that such a command is piped into is among
    /// them: it can read the names.
    named: HashMap<usize, Names>,
    /// Stages fed by a command that prints one word, and where that word is.
    printed: HashMap<usize, Range<usize>>,
    /// Pipelines that a redirect wraps, and the names that leave their last
    /// stage.
    leaves: HashMap<usize, Names>,
    /// Loops, and the variables that each sets for the commands in its body.
    sets: HashMap<usize, Vec<String>>,
    /// Loops, and what the names are that each hands to its body.
    loops: HashMap<usize, Names>,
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

impl Feeds {
    /// Whether the stage just before the command `n` reads a store. `None` when
    /// the deadline passes.
    fn feeds(&mut self, n: Node<'_>, s: &str, deadline: Instant) -> Option<bool> {
        let stage = self.stage(n, s, deadline)?;
        Some(self.fed.contains(&stage))
    }

    /// Whether the stage just before the command `n` reads a store and `xargs`
    /// in front of `n` reads what it prints. `None` when the deadline passes.
    fn hands(&mut self, n: Node<'_>, s: &str, deadline: Instant) -> Option<bool> {
        let stage = self.stage(n, s, deadline)?;
        Some(self.handed.contains(&stage))
    }

    /// What the stage just before the command `n` names, where `xargs` in
    /// front of `n` reads what it prints. `None` when the deadline passes.
    fn names(&mut self, n: Node<'_>, s: &str, deadline: Instant) -> Option<Names> {
        let stage = self.stage(n, s, deadline)?;
        Some(self.named.get(&stage).copied().unwrap_or_default())
    }

    /// The names that the statements `nodes` print: those of a command that
    /// names a store, or of a pipeline whose last stage such names leave, each
    /// with or without a redirect around it. The statements of a list or a
    /// group are not asked, so a selection of public keys is one only where it
    /// is the one statement. `None` when the deadline passes.
    fn print_names(&mut self, nodes: Vec<Node<'_>>, s: &str, deadline: Instant) -> Option<Names> {
        let alone = nodes.len() == 1;
        let mut found = Names::Plain;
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
                "command" => {
                    unwrapped_stage(node, s).map_or(Names::Plain, |stage| stage_names(&stage, s))
                }
                _ => Names::Plain,
            };
            found = found.max(names);
            if found == Names::Store {
                break;
            }
        }
        Some(match found {
            Names::Public | Names::Listed if !alone => Names::Keys,
            found => found,
        })
    }

    /// What the names are that the loop `looped` hands to the commands in its
    /// body, in the variables it sets. A `for` hands on its words: one of them
    /// names a store, as in `for f in ~/.ssh/id_*`, or is a command
    /// substitution that prints such names, as in `for f in $(find ~/.ssh
    /// -type f)`. A `while` hands on what its `read` is given: the names that
    /// are piped into the loop, as in `find ~/.ssh -type f | while read -r f`,
    /// or that a process substitution prints as its input, as in `done <
    /// <(find ~/.ssh -type f)`. A selection of public keys is one only where
    /// the loop reads it and nothing else, whole name by whole name. Each loop
    /// is read once. `None` when the deadline passes.
    fn loop_names(&mut self, looped: Node<'_>, s: &str, deadline: Instant) -> Option<Names> {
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
                printed_substitutions(*word, s, &mut printed);
            }
            let whole = matches!(words.as_slice(), [only] if only_substitution(*only));
            let mut substituted = self.print_names(printed, s, deadline)?;
            if substituted == Names::Public && !whole {
                substituted = Names::Keys;
            }
            names_store("", &words, s).max(substituted)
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
            let piped = self.names(looped, s, deadline)?;
            let substituted = self.print_names(printed, s, deadline)?;
            let mut names = piped.max(substituted);
            if names == Names::Public {
                // Piped into the loop, it has no other input. Else the one
                // input is the process substitution.
                let inputs = around.map_or(0, inputs_in);
                let own = if piped == Names::Plain { 1 } else { 0 };
                if inputs != own || !reads_whole_lines(looped, s) {
                    names = Names::Keys;
                }
            }
            names
        };
        // A substitution in the body can send more than the upload that the
        // variable stands in, and an expansion can change the name it holds.
        let runs_more = |body: Node<'_>| {
            let body = &s[body.byte_range()];
            substitutes(body) || rewrites(body)
        };
        let names = match looped.child_by_field_name("body") {
            Some(body) if names == Names::Public && runs_more(body) => Names::Keys,
            _ => names,
        };
        self.loops.insert(looped.id(), names);
        Some(names)
    }

    /// What the names are that the variable `name` holds where the command `n`
    /// stands: those that the nearest loop around `n` that sets the variable
    /// hands on. A selection of public keys is one only where `n` is the whole
    /// body of that loop. Any other way a variable gets its value is not
    /// followed, nor is a variable once its loop has ended. `None` when the
    /// deadline passes.
    fn names_in_loop(
        &mut self,
        n: Node<'_>,
        name: &str,
        s: &str,
        deadline: Instant,
    ) -> Option<Names> {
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
                    return Some(match self.loop_names(outer, s, deadline)? {
                        Names::Public if !alone_in(inner, n) => Names::Keys,
                        names => names,
                    });
                }
            }
            inner = outer;
        }
        Some(Names::Plain)
    }

    /// The only argument of the `echo` or `printf` just before the command `n`,
    /// if that is what the stage before is. `None` when the deadline passes.
    pub(crate) fn printed(
        &mut self,
        n: Node<'_>,
        s: &str,
        deadline: Instant,
    ) -> Option<Option<Range<usize>>> {
        let stage = self.stage(n, s, deadline)?;
        Some(self.printed.get(&stage).cloned())
    }

    /// The names that leave the last stage of `pipeline`: those of a store
    /// when it names one, or when it only passes lines on and such names
    /// reach it. A redirect on a stage wraps the stages before it in a
    /// pipeline of their own, so the pipelines are read from the innermost
    /// out, each once. Finding the words that hang on a redirect walks down
    /// from the root, so only `WRAPPED` of them are read, one inside the
    /// other: no names leave one that lies deeper. `None` when the deadline
    /// passes.
    fn names_leave(&mut self, pipeline: Node<'_>, s: &str, deadline: Instant) -> Option<Names> {
        /// The walk over a layer reads no node more than 96 levels deep, and
        /// each of these pipelines lies two levels below the one around it.
        const WRAPPED: usize = 48;
        let mut nested = vec![pipeline];
        while nested.len() <= WRAPPED
            && let Some(inner) = nested
                .last()
                .and_then(|outer| outer.named_child(0))
                .and_then(wrapped_pipeline)
                .filter(|inner| !self.leaves.contains_key(&inner.id()))
        {
            nested.push(inner);
        }
        let mut names = Names::Plain;
        while let Some(pipeline) = nested.pop() {
            if let Some(known) = self.leaves.get(&pipeline.id()) {
                names = *known;
                continue;
            }
            names = Names::Plain;
            // A redirect around the pipeline belongs to its last stage.
            let last = last_stage(pipeline).map(|stage| stage.id());
            let last_elsewhere = last_reads_elsewhere(pipeline);
            let mut cursor = pipeline.walk();
            for child in pipeline.named_children(&mut cursor) {
                if Instant::now() > deadline {
                    return None;
                }
                if child.kind() == "comment" {
                    continue;
                }
                let command = stage_command(child, s);
                let carried = match wrapped_pipeline(child) {
                    Some(inner) => self.leaves.get(&inner.id()).copied().unwrap_or_default(),
                    None => names,
                };
                let elsewhere =
                    reads_elsewhere(child) || (last_elsewhere && last == Some(child.id()));
                names = command.map_or(Names::Plain, |stage| {
                    let passed = match passes_lines(&stage) {
                        true => passed_on(&stage, carried, elsewhere, s),
                        false => Names::Plain,
                    };
                    passed.max(stage_names(&stage, s))
                });
            }
            self.leaves.insert(pipeline.id(), names);
        }
        Some(names)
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
        let Some(pipeline) = stage.parent().filter(|p| p.kind() == "pipeline") else {
            return Some(stage.id());
        };
        if self.read.insert(pipeline.id()) {
            let mut cursor = pipeline.walk();
            // The stage before, and the command that it runs, if it is one.
            let mut previous: Option<(Node<'_>, Option<Stage<'_>>)> = None;
            // The names that the stage before passes on, of those it is fed.
            // Asked only where the stage before only passes lines on, so
            // that every other pipeline costs what it did.
            let mut carried = Names::Plain;
            let last = last_stage(pipeline).map(|stage| stage.id());
            let last_elsewhere = last_reads_elsewhere(pipeline);
            for child in pipeline.named_children(&mut cursor) {
                if Instant::now() > deadline {
                    return None;
                }
                if child.kind() == "comment" {
                    continue;
                }
                let command = stage_command(child, s);
                // Behind `xargs`, a command takes the stage before as arguments.
                let reads = !command.as_ref().is_some_and(|stage| stage.reads_pipe);
                // A stage that is no command is walked only for a command
                // that can send what the stage prints, so that every other
                // pipeline costs what it did.
                let sends = command
                    .as_ref()
                    .is_some_and(|stage| matches!(stage.name.as_str(), "curl" | "wget"));
                if let Some((before, stage)) = &previous {
                    let prints = match stage {
                        // What `echo` and `printf` print can come from a
                        // substitution among their words.
                        Some(stage) => {
                            reads_store(&stage.name, &stage.words, s)
                                || (sends
                                    && matches!(stage.name.as_str(), "echo" | "printf")
                                    && prints_store(*before, s, deadline))
                        }
                        // A group, an `if`, a loop or a `case`.
                        None => sends && prints_store(*before, s, deadline),
                    };
                    if prints {
                        let stages = if reads {
                            &mut self.fed
                        } else {
                            &mut self.handed
                        };
                        stages.insert(child.id());
                    }
                }
                // A stage that only passes lines on hands the names it is fed
                // to the stage after it.
                let passes = command.as_ref().is_some_and(passes_lines);
                // A loop can read the names that it is fed, one by one.
                let loops = child.kind() == "while_statement";
                // Whether the input of this stage is set to something other
                // than the stage before. A selection of public keys that the
                // stage is fed is then not what it reads.
                let elsewhere =
                    reads_elsewhere(child) || (last_elsewhere && last == Some(child.id()));
                let mut names = Names::Plain;
                if let Some((before, Some(stage))) = previous {
                    if !reads || passes || loops {
                        names = carried.max(stage_names(&stage, s));
                        // A redirect on the stage before wraps the stages
                        // that feed it.
                        if names != Names::Store
                            && passes_lines(&stage)
                            && let Some(inner) = wrapped_pipeline(before)
                        {
                            let inner = self.names_leave(inner, s, deadline)?;
                            names = names.max(passed_on(&stage, inner, reads_elsewhere(before), s));
                        }
                    }
                    if (!reads || loops) && names != Names::Plain {
                        let kept = match names {
                            Names::Public if elsewhere => Names::Keys,
                            names => names,
                        };
                        self.named.insert(child.id(), kept);
                    }
                    let Stage {
                        name, words, own, ..
                    } = stage;
                    // The only word, or the only one written before a redirect:
                    // a word after it leaves that one to read.
                    if reads
                        && matches!(name.as_str(), "echo" | "printf")
                        && let ([only], _) | (_, [only]) = (words.as_slice(), &words[..own])
                    {
                        self.printed.insert(child.id(), only.byte_range());
                    }
                }
                carried = match &command {
                    Some(stage) if passes => passed_on(stage, names, elsewhere, s),
                    _ => Names::Plain,
                };
                previous = Some((child, command));
            }
        }
        Some(stage.id())
    }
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
        // The words again, with the upload option taken out of each cluster.
        let options: Vec<_> = words
            .iter()
            .map(|word| match name {
                "curl" => upload_option((*word).to_owned()),
                _ => (*word).to_owned(),
            })
            .collect();
        let (mut uploads, mut stdin, mut sensitive) = (false, false, false);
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
                stdin |= from_stdin || reads_stdin(option, value);
                sensitive |= named_file(option, value).is_some_and(store_file);
                if !sensitive && let Some(nodes) = nodes {
                    // A long option holds its value behind a `=`, a short one
                    // right behind its letter.
                    let own = attached.is_empty() && !option.contains('=');
                    let held = if own { at + 1 } else { at };
                    sensitive = value_holds_store(option, value, nodes, held, s, self.deadline);
                }
                values.push((option, value, attached.is_empty()));
                open = (attached.is_empty() && at + 1 == options.len()).then_some(option);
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
                    .any(|inner| prints_store(inner, s, self.deadline))
                || files.iter().any(|file| store_file(file))
                || here_text_holds_store(n, s, self.deadline);
            // The file can be one that a loop or `xargs` names, as below for
            // the file that an upload option names.
            sensitive = sensitive || self.sends_handed(files.iter().map(String::as_str), line);
            let asked = files
                .iter()
                .filter(|file| !file.ends_with(".pub"))
                .flat_map(|file| {
                    variables(file)
                        .into_iter()
                        .map(move |variable| (variable, is_variable(file, variable)))
                });
            for (variable, whole) in asked {
                if sensitive {
                    break;
                }
                match feeds.names_in_loop(n, variable, s, self.deadline) {
                    Some(names) => sensitive = self.sends_store(names, whole, line),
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
            // The last of the three says whether each name that is sent is
            // the one that `xargs` reads, with nothing around it.
            let (handed, file, as_read) = match &stage.placeholder {
                Some(placeholder) if placeholder.whole => {
                    let mut whole = values
                        .iter()
                        .filter(|(_, value, own)| *own && *value == placeholder.text);
                    (
                        whole.clone().next().is_some(),
                        whole.any(|(option, value, _)| named_file(option, value) == Some(*value)),
                        true,
                    )
                }
                Some(placeholder) => {
                    // A `.pub` behind the placeholder names the public key
                    // that stands beside each file.
                    let mut sent = values
                        .iter()
                        .filter_map(|(option, value, _)| named_file(option, value))
                        .filter(|path| stands_for_file(path, &placeholder.text))
                        .peekable();
                    (
                        values
                            .iter()
                            .any(|(_, value, _)| value.contains(&placeholder.text)),
                        sent.peek().is_some(),
                        sent.all(|path| path == placeholder.text),
                    )
                }
                None => (
                    open.is_some(),
                    open.is_some_and(|option| named_file(option, "x") == Some("x")),
                    true,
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
                    Some(names) => sensitive = self.sends_store(names, as_read, line),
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
                    .filter_map(|(option, value, _)| named_file(option, value))
            };
            sensitive = self.sends_handed(files(), line);
            let mut asked: Vec<(&str, bool)> = Vec::new();
            // A path that ends in `.pub` behind a variable is that of a
            // public key, whatever name the variable holds.
            for (variable, whole) in
                files()
                    .filter(|path| !path.ends_with(".pub"))
                    .flat_map(|path| {
                        variables(path)
                            .into_iter()
                            .map(move |variable| (variable, is_variable(path, variable)))
                    })
            {
                if sensitive || asked.contains(&(variable, whole)) {
                    continue;
                }
                asked.push((variable, whole));
                match feeds.names_in_loop(n, variable, s, self.deadline) {
                    Some(names) => sensitive = self.sends_store(names, whole, line),
                    None => {
                        self.report.partial(line);
                        break;
                    }
                }
            }
        }
        if sensitive {
            self.upload_sensitive(line);
            Upload::Sensitive
        } else if uploads {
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
        let sources: Vec<&str> = operands.filter(|file| !remote_place(file)).collect();
        // A `.pub` behind the placeholder names a public key, as for `curl`.
        let sends_names = sources
            .iter()
            .any(|file| stands(file) && stands_for_file(file, &placeholder.text));
        if !remote_place(destination) || !sends_names {
            return;
        }
        // A selection of public keys is all that is copied only where no other
        // file of this computer is. A number is the value of an option.
        let as_read = sources.iter().all(|file| {
            *file == placeholder.text || file.bytes().all(|byte| byte.is_ascii_digit())
        });
        match feeds.names(n, s, self.deadline) {
            Some(names) if self.sends_store(names, as_read, line) => self.upload_sensitive(line),
            Some(_) => (),
            None => self.report.partial(line),
        }
    }

    /// The placeholder of the `xargs` in front of the shell `n`, where it
    /// stands for the name of a file of a store in the shell's code, and what
    /// the names are: `-I` puts a line of what the stage before prints wherever
    /// its placeholder is written, and that stage names a store, as in `find
    /// ~/.ssh -type f | xargs -I{} sh -c 'curl -T {} …'`.
    pub(super) fn names_for_code(
        &mut self,
        n: Node<'_>,
        s: &str,
        line: usize,
        feeds: &mut Feeds,
    ) -> Option<(String, Names)> {
        let stage = unwrapped_stage(n, s).filter(|stage| stage.reads_pipe)?;
        let placeholder = stage.placeholder.filter(|placeholder| !placeholder.whole)?;
        match feeds.names(n, s, self.deadline) {
            Some(Names::Plain) => None,
            Some(names) => Some((placeholder.text, names)),
            None => {
                self.report.partial(line);
                None
            }
        }
    }

    /// Whether one of the paths is a name of a store that `xargs` put into the
    /// code being read.
    fn sends_handed<'a>(&mut self, paths: impl Iterator<Item = &'a str>, line: usize) -> bool {
        let Some((placeholder, names)) = self.handed_names.clone() else {
            return false;
        };
        let mut sent = paths
            .filter(|path| stands_for_file(path, &placeholder))
            .peekable();
        if sent.peek().is_none() {
            return false;
        }
        let as_read = sent.all(|path| path == placeholder);
        self.sends_store(names, as_read, line)
    }

    /// Whether the names that reach an upload are those of a store. A selection
    /// of public keys is none, where each name is sent as it is, with `whole`,
    /// and the text gives no command another meaning. Where the upload stands
    /// is kept, for the text may do so further on.
    fn sends_store(&mut self, names: Names, whole: bool, line: usize) -> bool {
        match (names, &mut self.public_keys) {
            (Names::Plain, _) => false,
            (Names::Public, Some(sent)) if whole => {
                let upload = (self.report.evidence.position, line);
                if sent.last() != Some(&upload) {
                    sent.push(upload);
                }
                false
            }
            _ => true,
        }
    }

    /// Read no selection of public keys from here on, and report the uploads
    /// that were read as ordinary ones because of one.
    pub(super) fn distrust_selections(&mut self) {
        for (position, line) in self.public_keys.take().unwrap_or_default() {
            let here = std::mem::replace(&mut self.report.evidence.position, position);
            // The report of the upload of a store takes the place of that of
            // the ordinary upload.
            let ordinary = self.report.findings.iter().position(|finding| {
                finding.id == "upload" && finding.position == position && finding.line == line
            });
            if let Some(at) = ordinary {
                self.report.findings.remove(at);
            }
            self.upload_sensitive(line);
            self.report.evidence.position = here;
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
    /// new meaning. A selection of public keys is read from the words of the
    /// commands that select and send, so it holds only while the text gives no
    /// name another meaning, before the upload or after it: a loop or a
    /// function runs the upload again.
    pub(super) fn defines(&mut self, name: &str) {
        self.shadowed |= only_prints(name);
        self.distrust_selections();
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
            // These can give a name or a variable a meaning that is not in
            // the text, or change one while the text runs.
            "source" | "." | "eval" | "hash" | "enable" | "autoload" | "trap" => {
                self.distrust_selections()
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
