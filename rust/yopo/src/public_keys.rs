//! The one upload of public keys of `ssh` that is read as no upload of a
//! store. Every other way of writing it names a folder of `ssh` as the source
//! of what is sent, and stays **High risk**.
//!
//! The rule lists what may stand in the text, and it asks about the whole of
//! the pasted text, not about one command in it: a statement beside the upload
//! can give any word of it another meaning, so there must be none. The text is
//! split by hand, at its one pipe and at spaces, and holds nothing that this
//! would misread.

/// One word of a command. `quote` is the quote that stands around the whole of
/// it, and `text` is what is between.
#[derive(Clone, Copy)]
struct Word<'a> {
    text: &'a str,
    quote: Option<char>,
}

impl Word<'_> {
    /// Whether the word is written as `text`, without quotes.
    fn is(&self, text: &str) -> bool {
        self.quote.is_none() && self.text == text
    }

    fn is_one_of(&self, texts: &[&str]) -> bool {
        texts.iter().any(|text| self.is(text))
    }
}

/// Whether the whole of the text is a `find` in a `.ssh` folder for names that
/// end in `.pub`, piped into an `xargs` that sends each with `curl` or `scp`.
pub(crate) fn sends_only_public_keys(input: &str) -> bool {
    let text = input.trim_ascii();
    // No line break, tab or character outside ASCII, and nothing that a shell
    // reads as more than the words that stand here.
    if !text.bytes().all(|byte| matches!(byte, b' '..=b'~'))
        || text.contains(['\\', '`', '!', ';', '(', ')', '<', '#', '^'])
    {
        return false;
    }
    let Some((search, upload)) = text.split_once('|') else {
        return false;
    };
    matches!(
        (words(search), words(upload)),
        (Some(search), Some(upload)) if searches_public_keys(&search) && sends_each_name(&upload)
    )
}

/// The words of one side of the pipe, without `2>/dev/null`, which changes
/// nothing that is sent. `None` where a quote stands inside a word, as it does
/// when a space stands inside quotes.
fn words(side: &str) -> Option<Vec<Word<'_>>> {
    side.split_ascii_whitespace()
        .filter(|&word| word != "2>/dev/null")
        .map(|word| {
            let quoted = ['\'', '"'].into_iter().find_map(|quote| {
                let text = word.strip_prefix(quote)?.strip_suffix(quote)?;
                Some(Word {
                    text,
                    quote: Some(quote),
                })
            });
            let word = quoted.unwrap_or(Word {
                text: word,
                quote: None,
            });
            (!word.text.contains(['\'', '"'])).then_some(word)
        })
        .collect()
}

/// Whether the text is one or more of the characters of `also`, or of ASCII
/// letters and digits.
fn made_of(text: &str, also: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || also.contains(c))
}

/// `find` in folders of `ssh`, with tests that all have to hold, one of which
/// asks for a name that ends in `.pub`.
fn searches_public_keys(words: &[Word<'_>]) -> bool {
    let [find, words @ ..] = words else {
        return false;
    };
    let starts = words
        .iter()
        .take_while(|word| !word.text.starts_with('-'))
        .count();
    let (starts, mut tests) = words.split_at(starts);
    if !find.is_one_of(&["find", "/usr/bin/find"])
        || starts.is_empty()
        || !starts.iter().all(is_ssh_folder)
    {
        return false;
    }
    let mut public = false;
    while let [test, after @ ..] = tests {
        tests = match (test.text, after) {
            _ if test.quote.is_some() => return false,
            ("-name", [pattern, after @ ..])
                if pattern.quote.is_some() && made_of(pattern.text, "_.*-") =>
            {
                public |= pattern.text.ends_with(".pub");
                after
            }
            ("-type", [kind, after @ ..]) if kind.is("f") => after,
            ("-maxdepth" | "-mindepth", [depth, after @ ..]) if made_of(depth.text, "") => after,
            ("-print" | "-print0", []) => after,
            _ => return false,
        };
    }
    public
}

/// `~/.ssh`, `$HOME/.ssh` or a `.ssh` folder by its whole path, as the shell
/// reads it.
fn is_ssh_folder(word: &Word<'_>) -> bool {
    match word.text.trim_end_matches('/') {
        "~/.ssh" => word.quote.is_none(),
        "$HOME/.ssh" | "${HOME}/.ssh" => word.quote != Some('\''),
        path => path.starts_with('/') && path.ends_with("/.ssh") && made_of(path, "/._-"),
    }
}

/// `xargs` that puts each line into a `curl` or an `scp`, which sends the file
/// of that name and nothing else.
fn sends_each_name(words: &[Word<'_>]) -> bool {
    let [xargs, words @ ..] = words else {
        return false;
    };
    let mut words = words;
    let mut placeholder = false;
    loop {
        words = match words {
            [flag, after @ ..] if flag.is("-0") => after,
            [flag, after @ ..] if flag.is("-I{}") && !placeholder => {
                placeholder = true;
                after
            }
            [flag, value, after @ ..] if flag.is("-I") && value.text == "{}" && !placeholder => {
                placeholder = true;
                after
            }
            _ => break,
        };
    }
    let [command, arguments @ ..] = words else {
        return false;
    };
    placeholder
        && xargs.is_one_of(&["xargs", "/usr/bin/xargs"])
        && if command.is_one_of(&["curl", "/usr/bin/curl"]) {
            uploads_the_name(arguments)
        } else {
            command.is_one_of(&["scp", "/usr/bin/scp"]) && copies_the_name(arguments)
        }
}

/// The arguments of a `curl` that sends the named file to one address: the
/// option that names it, the address and flags that take no value.
fn uploads_the_name(mut words: &[Word<'_>]) -> bool {
    const FLAGS: [&str; 14] = [
        "-s",
        "-S",
        "-f",
        "-L",
        "-sS",
        "-sf",
        "-fs",
        "-fsS",
        "-sSf",
        "-fsSL",
        "--silent",
        "--show-error",
        "--fail",
        "--location",
    ];
    let (mut uploads, mut addresses) = (0, 0);
    while let [word, after @ ..] = words {
        words = match after {
            [value, after @ ..]
                if word.is_one_of(&["-T", "--upload-file"]) && value.text == "{}" =>
            {
                uploads += 1;
                after
            }
            [value, after @ ..]
                if word.is("-F")
                    && value
                        .text
                        .strip_suffix("=@{}")
                        .is_some_and(|field| made_of(field, "_")) =>
            {
                uploads += 1;
                after
            }
            _ if word.is_one_of(&FLAGS) => after,
            _ if is_address(word) => {
                addresses += 1;
                after
            }
            _ => return false,
        };
    }
    uploads == 1 && addresses == 1
}

/// A web address. A `?` or a `&` in it has to be inside quotes.
fn is_address(word: &Word<'_>) -> bool {
    let plain = match word.quote {
        Some(_) => "./_-:=%+?&",
        None => "./_-:=%+",
    };
    ["https://", "http://"].iter().any(|scheme| {
        word.text
            .strip_prefix(scheme)
            .is_some_and(|rest| made_of(rest, plain))
    })
}

/// The arguments of an `scp` that copies the named file to a place on another
/// host.
fn copies_the_name(mut words: &[Word<'_>]) -> bool {
    loop {
        words = match words {
            [flag, after @ ..] if flag.is_one_of(&["-q", "-p"]) => after,
            [flag, port, after @ ..] if flag.is("-P") && made_of(port.text, "") => after,
            _ => break,
        };
    }
    let [name, place] = words else {
        return false;
    };
    name.text == "{}"
        && !place.text.starts_with('-')
        && place.text.split_once(':').is_some_and(|(host, path)| {
            made_of(host, "._-@") && (path.is_empty() || made_of(path, "/._-"))
        })
}
