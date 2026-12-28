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
    /// The rest of this word from this byte on is code. When the word ends
    /// there, the next word is code.
    Code(usize),
    /// The program is elsewhere: a module, a file or an address comes next, or
    /// the code attached to this option is empty.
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
    // Where the code starts when, after any letters from `set`, the next letter
    // is `option`. Any other letter may take the rest of the word as its value.
    let code_after = |set: &str, option: char| {
        let letters = word.strip_prefix('-')?;
        let at = letters.find(|c| !set.contains(c))?;
        letters[at..]
            .starts_with(option)
            .then_some(Word::Code(1 + at + option.len_utf8()))
    };
    match lang {
        Lang::Python => {
            // Clusters and attached values: accepted, not in the manual page.
            let alone = "bBdEiIOPqRsSuvx";
            if let Some(code) = code_after(alone, 'c') {
                return code;
            }
            match word {
                "-m" => Word::Elsewhere,
                "-W" | "-X" => Word::Valued,
                _ if word.strip_suffix('m').is_some_and(|w| cluster(w, alone)) => Word::Elsewhere,
                _ if cluster(word, alone) || attached("-W") || attached("-X") => Word::Alone,
                _ => Word::Unknown,
            }
        }
        Lang::Perl => {
            let octal = |digits: &str| digits.bytes().all(|b| matches!(b, b'0'..=b'7'));
            let alone = "acnplswtTuUWX01234567";
            if let Some(code) = code_after(alone, 'e').or_else(|| code_after(alone, 'E')) {
                return code;
            }
            match word {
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
        // Clusters that hold the code option: accepted, not in the manual page.
        Lang::Ruby => code_after("anplw", 'e').unwrap_or_else(|| match word {
            "-r" | "-I" | "-C" | "-E" => Word::Valued,
            "-W" | "-W0" | "-W1" | "-W2" => Word::Alone,
            // Accepted, not in the manual page.
            _ if attached("-r") || attached("-I") => Word::Alone,
            // Not `-v`: on its own it prints the version and quits.
            _ if cluster(word, "anplwd") => Word::Alone,
            _ => Word::Unknown,
        }),
        Lang::Node => match word {
            "--eval" | "--print" => Word::Code(word.len()),
            "-r" | "--require" | "-C" | "--conditions" => Word::Valued,
            "-i" | "--interactive" => Word::Alone,
            // Accepted, not in the manual page, up to the documented names.
            "--import" => Word::Valued,
            _ if word.starts_with("--import=") => Word::Alone,
            "--eval=" | "--print=" => Word::Elsewhere,
            _ if attached("--eval=") => Word::Code("--eval=".len()),
            _ if attached("--print=") => Word::Code("--print=".len()),
            _ if word.starts_with("-pe") => Word::Code(3),
            _ if word.starts_with("-e") || word.starts_with("-p") => Word::Code(2),
            _ if word
                .split_once('=')
                .is_some_and(|(name, _)| NODE_SETTINGS.contains(&name)) =>
            {
                Word::Alone
            }
            _ => Word::Unknown,
        },
        Lang::Php => match word {
            _ if ["-r", "-B", "-R", "-E"].iter().any(|o| word.starts_with(o)) => Word::Code(2),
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
            "-e" => Word::Code(2),
            "-l" | "-s" => Word::Valued,
            "-i" => Word::Alone,
            // The language or the flags attached to their option.
            _ if attached("-l") || attached("-s") => Word::Alone,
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
    /// Index of the word that holds code, and the byte where the code starts.
    /// The byte is 0 unless the code is attached to its option.
    code: Option<(usize, usize)>,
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
        if *word == "-" || standard_input(word) {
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
            Word::Code(from) => {
                return Program {
                    code: if from < word.len() {
                        Some((at, from))
                    } else {
                        next.map(|next| (next, 0))
                    },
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

/// Where the words that name a file a shell runs stand: its script, and the
/// value of each `--rcfile` or `--init-file`. A place can lie past the last
/// word.
fn shell_files(args: &[&str]) -> Vec<usize> {
    let mut files = Vec::new();
    let mut i = 0;
    while let Some(word) = args.get(i) {
        i += match *word {
            "--rcfile" | "--init-file" => {
                files.push(i + 1);
                2
            }
            // The options end here, so the next word is the script.
            "-" | "--" => {
                files.push(i + 1);
                break;
            }
            _ if word.starts_with("--") => 1,
            _ if word.starts_with(['-', '+']) => {
                // After `-c` or `-s` the program is not in a file.
                if word.starts_with('-') && word.contains(['c', 's']) {
                    break;
                }
                // Each `o` or `O` takes one of the next words as its value.
                1 + word.matches(['o', 'O']).count()
            }
            _ => {
                files.push(i);
                break;
            }
        };
    }
    files
}

/// The descriptor that `path` names as a file that a command is given: the
/// `3` of `/dev/fd/3`, and `0` for `/dev/stdin`. A slash written twice and a
/// `.` between two slashes change nothing in a path, so `/dev//stdin` and
/// `/dev/./fd/0` name what the plain spellings name.
pub(crate) fn descriptor(path: &str) -> Option<&str> {
    if !path.starts_with('/') {
        return None;
    }
    let mut parts = path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".");
    match (parts.next()?, parts.next()?, parts.next(), parts.next()) {
        ("dev", "stdin", None, None) => Some("0"),
        ("dev", "fd", Some(number), None)
            if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) =>
        {
            Some(number)
        }
        _ => None,
    }
}

/// Whether `path` names standard input, as a file that a command is given.
pub(crate) fn standard_input(path: &str) -> bool {
    descriptor(path) == Some("0")
}

/// What a shell given `args` does with its standard input. It reads its
/// program there when no `-c` stands among its options and no script is named.
/// It also does after `-s`, or when the script named is standard input itself.
/// With code or a script, standard input is data for that program.
///
/// A word that is `None` exists only at run time. Where an option or the
/// script can stand, it may be `-s` or name standard input, and it may be a
/// script, so the answer is then `Unknown`. As the value of an option, or
/// after the script, it changes nothing.
pub(crate) fn shell_stdin(args: &[Option<&str>]) -> Stdin {
    let program = |reads: bool| if reads { Stdin::Program } else { Stdin::Data };
    // Whether `-s` stands among the options: the words after them are then
    // arguments, not a script.
    let mut forced = false;
    let mut words = args.iter().copied();
    while let Some(word) = words.next() {
        let Some(word) = word else {
            return if forced {
                Stdin::Program
            } else {
                Stdin::Unknown
            };
        };
        match word {
            // The options end here, so the next word is the script.
            "-" | "--" => {
                return match words.next() {
                    Some(None) if !forced => Stdin::Unknown,
                    script => program(forced || script.flatten().is_none_or(standard_input)),
                };
            }
            "--rcfile" | "--init-file" => {
                words.next();
            }
            _ if word.starts_with("--") => (),
            _ if word.starts_with(['-', '+']) => {
                if word.starts_with('-') {
                    if word.contains('c') {
                        return Stdin::Data;
                    }
                    forced |= word.contains('s');
                }
                // Each `o` or `O` takes one of the next words as its value.
                for _ in word.matches(['o', 'O']) {
                    words.next();
                }
            }
            _ => return program(forced || standard_input(word)),
        }
    }
    Stdin::Program
}

/// Where the words that name a file the sink runs stand. A place can lie past
/// the last word.
pub(crate) fn files(sink: Sink, args: &[&str]) -> Vec<usize> {
    match sink {
        Sink::Shell => shell_files(args),
        Sink::Interpreter(lang) => walk(lang, args).script.into_iter().collect(),
        Sink::Source => vec![0],
        Sink::Eval => Vec::new(),
    }
}

/// Whether an interpreter reads its program from standard input.
pub(crate) fn stdin(lang: Lang, args: &[&str]) -> Stdin {
    walk(lang, args).stdin
}

/// Index of the word that holds the code of `-c`, `-e` and the like, and the
/// byte in it where the code starts: 0 when the code has a word of its own, and
/// otherwise where the option it is attached to ends. None when an unknown
/// option comes first. Also None, though `stdin` is `Data`, after an option that
/// names a module, a file or an address (python `-m`; php `-f`, `-F`, `-S`,
/// `-t`), because that word is not code.
pub(crate) fn code_word(lang: Lang, args: &[&str]) -> Option<(usize, usize)> {
    walk(lang, args).code
}
