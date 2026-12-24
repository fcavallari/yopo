//! Findings that need only a command's name and its words.

use super::Scan;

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

impl Scan {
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
