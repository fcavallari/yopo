//! Commands that run the text they are given, and where each interpreter reads
//! its program from. Lexical tables only: nothing here starts a program.
//!
//! The option tables hold what the manual pages on macOS document. Entries
//! marked "not in the manual page" are long-standing spellings it leaves out.
//! Any other word is `Unknown`: the caller records partial coverage and does
//! not raise the verdict.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Lang {
    Python,
    Perl,
    Ruby,
    Node,
    Php,
    Osascript,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Sink {
    Shell,
    Interpreter(Lang),
    Eval,
    Source,
}

/// Which sentence variant a finding uses. `eval` and `source` are the shell.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Target {
    Shell,
    Interpreter,
}

/// What an interpreter does with its standard input.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Stdin {
    Program,
    Data,
    Unknown,
}

/// `name` is a basename. Python is `python`, `python2`, `python3`, or `python`
/// followed by digits and dots.
pub(crate) fn sink(name: &str) -> Option<Sink> {
    Some(match name {
        _ if super::shell(name) => Sink::Shell,
        "eval" => Sink::Eval,
        "source" | "." => Sink::Source,
        "perl" => Sink::Interpreter(Lang::Perl),
        "ruby" => Sink::Interpreter(Lang::Ruby),
        "node" => Sink::Interpreter(Lang::Node),
        "php" => Sink::Interpreter(Lang::Php),
        "osascript" => Sink::Interpreter(Lang::Osascript),
        _ => {
            let version = name.strip_prefix("python")?;
            if !version.chars().all(|c| c.is_ascii_digit() || c == '.') {
                return None;
            }
            Sink::Interpreter(Lang::Python)
        }
    })
}

/// What one word before the script name means to an interpreter.
enum Word {
    /// The next word is code.
    Code,
    /// The program is elsewhere, and no word holds only its code: a module, a
    /// file or an address comes next, or code is attached to this option.
    Elsewhere,
    /// The next word is this option's value.
    Valued,
    /// The option stands alone.
    Alone,
    /// Every later word is an argument for the program on standard input.
    End,
    Unknown,
}

/// Whether `word` is one dash and then only letters from `set`.
fn cluster(word: &str, set: &str) -> bool {
    word.strip_prefix('-')
        .is_some_and(|letters| !letters.is_empty() && letters.chars().all(|c| set.contains(c)))
}

fn option(lang: Lang, word: &str) -> Word {
    let attached = |option| word.strip_prefix(option).is_some_and(|v| !v.is_empty());
    // Whether `word` is a cluster from `set` with `last` added at its end.
    let ending = |set, last: char| word.strip_suffix(last).is_some_and(|w| cluster(w, set));
    match lang {
        Lang::Python => {
            // Clusters and attached values: accepted, not in the manual page.
            let alone = "bBdEiIOPqRsSuvx";
            match word {
                "-c" => Word::Code,
                "-m" => Word::Elsewhere,
                "-W" | "-X" => Word::Valued,
                _ if ending(alone, 'c') => Word::Code,
                _ if ending(alone, 'm') => Word::Elsewhere,
                _ if cluster(word, alone) || attached("-W") || attached("-X") => Word::Alone,
                _ => Word::Unknown,
            }
        }
        Lang::Perl => {
            let octal = |digits: &str| digits.bytes().all(|b| matches!(b, b'0'..=b'7'));
            let code = "acnplswtTuUWX01234567";
            match word {
                "-e" | "-E" => Word::Code,
                _ if ending(code, 'e') || ending(code, 'E') => Word::Code,
                _ if cluster(word, "acnplswtTuUWX")
                    || word.strip_prefix("-0").is_some_and(octal)
                    || word.starts_with("-i")
                    || ["-I", "-M", "-m", "-F"].into_iter().any(attached) =>
                {
                    Word::Alone
                }
                _ => Word::Unknown,
            }
        }
        Lang::Ruby => match word {
            "-e" => Word::Code,
            "-r" | "-I" | "-C" | "-E" => Word::Valued,
            "-W" | "-W0" | "-W1" | "-W2" => Word::Alone,
            // Accepted, not in the manual page.
            _ if ending("anplw", 'e') => Word::Code,
            _ if attached("-r") || attached("-I") => Word::Alone,
            // Not `-v`: on its own it prints the version and quits.
            _ if cluster(word, "anplwd") => Word::Alone,
            _ => Word::Unknown,
        },
        Lang::Node => match word {
            "-e" | "--eval" | "-p" | "--print" => Word::Code,
            "-r" | "--require" | "-C" | "--conditions" => Word::Valued,
            "-i" | "--interactive" => Word::Alone,
            // Accepted, not in the manual page, up to the documented names.
            "-pe" => Word::Code,
            "--import" => Word::Valued,
            _ if word.starts_with("--import=") => Word::Alone,
            _ if word.starts_with("--eval=") || word.starts_with("--print=") => Word::Elsewhere,
            _ if word
                .split_once('=')
                .is_some_and(|(name, _)| NODE_SETTINGS.contains(&name)) =>
            {
                Word::Alone
            }
            _ => Word::Unknown,
        },
        Lang::Php => match word {
            "-r" | "-B" | "-R" | "-E" => Word::Code,
            "-f" | "-F" | "-S" | "-t" => Word::Elsewhere,
            "-d" | "-c" => Word::Valued,
            "-n" | "-q" | "-a" => Word::Alone,
            "--" => Word::End,
            // Accepted, not in the manual page.
            "-z" => Word::Valued,
            _ if attached("-d") => Word::Alone,
            _ => Word::Unknown,
        },
        Lang::Osascript => match word {
            "-e" => Word::Code,
            "-l" | "-s" => Word::Valued,
            "-i" => Word::Alone,
            _ => Word::Unknown,
        },
    }
}

/// Node options the manual documents as `--name=value`. Any other name stays
/// unknown, because it may change where the program comes from.
const NODE_SETTINGS: &[&str] = &[
    "--disable-proto",
    "--disable-wasm-trap-handler",
    "--experimental-loader",
    "--heapsnapshot-near-heap-limit",
    "--heapsnapshot-signal",
    "--icu-data-dir",
    "--input-type",
    "--inspect",
    "--inspect-brk",
    "--inspect-port",
    "--inspect-publish-uid",
    "--inspect-wait",
    "--localstorage-file",
    "--max-http-header-size",
    "--max-old-space-size-percentage",
    "--openssl-config",
    "--redirect-warnings",
    "--secure-heap",
    "--secure-heap-min",
    "--title",
    "--tls-cipher-list",
    "--tls-keylog",
    "--unhandled-rejections",
    "--use-largepages",
    "--v8-pool-size",
];

/// Where an interpreter's words say its program is.
struct Program {
    stdin: Stdin,
    /// Index of the word that holds code.
    code: Option<usize>,
    /// Index of the word that names the script file.
    script: Option<usize>,
}

/// Read the words in order until one settles where the program comes from.
fn walk(lang: Lang, args: &[&str]) -> Program {
    let settled = |stdin| Program {
        stdin,
        code: None,
        script: None,
    };
    let mut at = 0;
    while let Some(word) = args.get(at) {
        if matches!(*word, "-" | "/dev/stdin") {
            return settled(Stdin::Program);
        }
        if !word.starts_with('-') {
            return Program {
                script: Some(at),
                ..settled(Stdin::Data)
            };
        }
        let next = Some(at + 1).filter(|i| *i < args.len());
        at += match option(lang, word) {
            Word::Code => {
                return Program {
                    code: next,
                    ..settled(Stdin::Data)
                };
            }
            Word::Elsewhere => {
                let file = lang == Lang::Php && matches!(*word, "-f" | "-F");
                return Program {
                    script: next.filter(|_| file),
                    ..settled(Stdin::Data)
                };
            }
            Word::End => return settled(Stdin::Program),
            Word::Unknown => return settled(Stdin::Unknown),
            Word::Valued => 2,
            Word::Alone => 1,
        };
    }
    settled(Stdin::Program)
}

/// Whether a shell runs the file named by word `at`: its script, or the value
/// of `--rcfile` or `--init-file`.
fn shell_file(args: &[&str], at: usize) -> bool {
    let mut i = 0;
    while i < at {
        let word = args[i];
        i += match word {
            "--rcfile" | "--init-file" if i + 1 == at => return true,
            "--rcfile" | "--init-file" => 2,
            // The options end here, so the next word is the script.
            "-" | "--" => return i + 1 == at,
            _ if word.starts_with("--") => 1,
            _ if word.starts_with(['-', '+']) => {
                // After `-c` or `-s` the program is not in a file.
                if word.starts_with('-') && word.contains(['c', 's']) {
                    return false;
                }
                // Each `o` or `O` takes one of the next words as its value.
                1 + word.matches(['o', 'O']).count()
            }
            _ => return false,
        };
    }
    i == at
}

/// Whether the sink runs the file named by word `at`.
pub(crate) fn runs_file(sink: Sink, args: &[&str], at: usize) -> bool {
    match sink {
        Sink::Shell => shell_file(args, at),
        Sink::Interpreter(lang) => walk(lang, args).script == Some(at),
        Sink::Source => at == 0,
        Sink::Eval => false,
    }
}

/// Whether an interpreter reads its program from standard input.
pub(crate) fn stdin(lang: Lang, args: &[&str]) -> Stdin {
    walk(lang, args).stdin
}

/// Index of the word that holds code after `-c`, `-e` and the like. None when
/// an unknown option comes first. Also None, though `stdin` is `Data`:
/// - after an option that names a module, a file or an address (python `-m`;
///   php `-f`, `-F`, `-S`, `-t`), because that word is not code;
/// - for node's `--eval=…` and `--print=…`, where the code is attached to the
///   option word and is not inspected.
pub(crate) fn code_word(lang: Lang, args: &[&str]) -> Option<usize> {
    walk(lang, args).code
}
