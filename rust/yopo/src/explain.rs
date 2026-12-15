use super::{Report, basename};

// Only fold literal command fragments. Never expand variables or substitutions.
pub(super) fn command_name(word: &str) -> Option<String> {
    let mut value = String::new();
    let mut chars = word.chars();
    let mut quote = None;
    while let Some(c) = chars.next() {
        match c {
            '\'' | '"' if quote == Some(c) => quote = None,
            '\'' | '"' if quote.is_none() => quote = Some(c),
            '\\' if quote != Some('\'') => {
                let next = chars.next()?;
                if quote == Some('"') && !matches!(next, '$' | '\\' | '"' | '\u{60}' | '\n') {
                    value.push('\\');
                }
                if next != '\n' {
                    value.push(next);
                }
            }
            '$' | '\u{60}' if quote != Some('\'') => return None,
            '*' | '?' | '[' | '{' | '}' | '~' if quote.is_none() => return None,
            _ => value.push(c),
        }
    }
    (quote.is_none() && !value.is_empty()).then_some(value)
}

pub(super) fn normalized_name(word: &str) -> Option<String> {
    command_name(word).map(|s| basename(&s).to_owned())
}

fn curl_flags(args: &[&str]) -> (bool, bool) {
    let (mut insecure, mut redirects) = (false, false);
    let mut iter = args.iter().copied();
    while let Some(arg) = iter.next() {
        match arg {
            "--" => break,
            "--insecure" => insecure = true,
            "--no-insecure" => insecure = false,
            "--location" | "--location-trusted" => redirects = true,
            "--no-location" => redirects = false,
            "--output" | "--header" | "--user-agent" | "--data" | "--url" | "--user" => {
                iter.next();
            }
            a if a.starts_with('-') && !a.starts_with("--") => {
                let mut flags = a[1..].chars();
                while let Some(c) = flags.next() {
                    match c {
                        'k' => insecure = true,
                        'L' => redirects = true,
                        'o' | 'H' | 'A' | 'd' | 'u' | 'e' | 'x' | 'K' | 'F' => {
                            if flags.as_str().is_empty() {
                                iter.next();
                            }
                            break;
                        }
                        _ => (),
                    }
                }
            }
            _ => (),
        }
    }
    (insecure, redirects)
}

impl Report {
    pub(super) fn explain_download(
        &mut self,
        line: usize,
        name: &str,
        disguised: bool,
        args: &[&str],
        run: bool,
    ) -> bool {
        let (insecure, redirects) = if name == "curl" {
            curl_flags(args)
        } else {
            (false, false)
        };
        if disguised {
            self.add(
                line,
                if run { 11 } else { 10 },
                "download-run-obfuscated",
                match name {
                    "curl" => "The command name fragments spell curl.",
                    "wget" => "The command name fragments spell wget.",
                    _ => "The downloader's name is split into fragments.",
                },
            );
        }
        if insecure {
            self.add(
                line,
                if run { 11 } else { 10 },
                "download-run-insecure",
                "The -k or --insecure option disables TLS certificate verification in curl.",
            );
        }
        if run && (disguised || insecure) {
            self.add(line,11,"remote-shell","The command feeds downloaded content to a shell. Yopo hasn't checked the remote content.");
        }
        if redirects && (disguised || insecure) {
            self.add(
                line,
                0,
                "redirects",
                "The -L option allows redirects to another destination.",
            );
        }
        if args
            .iter()
            .any(|a| a.contains("[.]") || a.contains("[hash]") || a.contains(r"https\://"))
        {
            self.add(line,0,"masked-url","The address contains masking or escape characters. Yopo did not reconstruct or contact the destination.");
        }
        disguised || insecure
    }

    pub(super) fn preview(
        &mut self,
        line: usize,
        name: &'static str,
        source: &str,
    ) -> Option<usize> {
        if self.evidence.layers.len() >= 32 {
            self.evidence.truncated = true;
            return None;
        }
        self.evidence.layers.push(super::report::Preview {
            name,
            parent: self.evidence.position,
            origin: line,
            text: super::report::escaped(source),
        });
        Some(self.evidence.layers.len())
    }
}
