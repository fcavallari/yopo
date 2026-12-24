use super::{Report, basename, sinks::Target};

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

// https://github.com/nvm-sh/nvm/security/advisories/GHSA-m832-vhw2-3vrr
// Only canonical version numbers can enter a shareable finding. Never echo the URL.
pub(super) fn affected_nvm(url: &str) -> Option<[u32; 3]> {
    let path = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?
        .strip_prefix("raw.githubusercontent.com/nvm-sh/nvm/")?;
    let tag = path
        .strip_prefix("refs/tags/")
        .unwrap_or(path)
        .strip_suffix("/install.sh")?
        .strip_prefix('v')?;
    let mut parts = tag.split('.');
    let mut version = [0; 3];
    for number in &mut version {
        let part = parts.next()?;
        if (part.len() > 1 && part.starts_with('0')) || !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        *number = part.parse().ok()?;
    }
    (parts.next().is_none() && ([0, 2, 0]..=[0, 41, 0]).contains(&version)).then_some(version)
}

#[derive(Default)]
struct DownloadOptions {
    insecure: bool,
    redirects: bool,
    vulnerable_nvm: Option<[u32; 3]>,
}

fn download_options(name: &str, args: &[&str]) -> DownloadOptions {
    let mut options = DownloadOptions::default();
    if !matches!(name, "curl" | "wget") {
        return options;
    }
    let curl = name == "curl";
    let mut positional = false;
    let mut iter = args.iter().copied();
    while let Some(arg) = iter.next() {
        let target = match arg {
            _ if positional => arg,
            "--" => {
                positional = true;
                continue;
            }
            "--url" if curl => iter.next().unwrap_or_default(),
            _ if curl && arg.starts_with("--url=") => &arg[6..],
            "--insecure" if curl => {
                options.insecure = true;
                continue;
            }
            "--no-insecure" if curl => {
                options.insecure = false;
                continue;
            }
            "--location" | "--location-trusted" if curl => {
                options.redirects = true;
                continue;
            }
            "--no-location" if curl => {
                options.redirects = false;
                continue;
            }
            "--header" | "--user-agent" | "--user" | "--referer" => {
                iter.next();
                continue;
            }
            "--output" | "--data" | "--data-raw" | "--data-binary" | "--form" | "--proxy"
            | "--upload-file" | "--config"
                if curl =>
            {
                iter.next();
                continue;
            }
            "--output-document" | "--output-file" | "--post-data" | "--post-file"
            | "--input-file"
                if !curl =>
            {
                iter.next();
                continue;
            }
            a if a.starts_with('-') && !a.starts_with("--") => {
                let takes_value = if curl { "oHAduexKFTbcrXwD" } else { "OoUiP" };
                let mut flags = a[1..].chars();
                while let Some(c) = flags.next() {
                    match c {
                        'k' if curl => options.insecure = true,
                        'L' if curl => options.redirects = true,
                        _ if takes_value.contains(c) => {
                            if flags.as_str().is_empty() {
                                iter.next();
                            }
                            break;
                        }
                        _ => (),
                    }
                }
                continue;
            }
            _ => arg,
        };
        if options.vulnerable_nvm.is_none() {
            options.vulnerable_nvm = affected_nvm(target);
        }
    }
    options
}

/// The one finding message built from data. Only three numbers vary.
pub(super) fn version_message([major, minor, patch]: [u32; 3]) -> String {
    format!(
        "nvm v{major}.{minor}.{patch} installer · GHSA-m832-vhw2-3vrr. A fresh Git install from an untrusted directory can load unintended local code. Do not run this installer. Use nvm v0.42.0 or later."
    )
}

impl Report {
    pub(super) fn version_warning(&mut self, line: usize, version: Option<[u32; 3]>) {
        if let Some(version) = version {
            self.add(
                line,
                11,
                "download-vulnerable-version",
                version_message(version),
            );
        }
    }

    pub(super) fn explain_download(
        &mut self,
        line: usize,
        name: &str,
        disguised: bool,
        args: &[&str],
        target: Option<Target>,
    ) -> bool {
        let run = target.is_some();
        let DownloadOptions {
            insecure,
            redirects,
            vulnerable_nvm,
        } = download_options(name, args);
        self.version_warning(line, vulnerable_nvm);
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
        if disguised || insecure {
            match target {
                Some(Target::Shell) => self.add(line,11,"remote-shell","The command feeds downloaded content to a shell. Yopo hasn't checked the remote content."),
                Some(Target::Interpreter) => self.add(line,11,"remote-shell","The command feeds downloaded content to an interpreter. Yopo hasn't checked the remote content."),
                None => (),
            }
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
        if self.evidence.layers.len() >= super::report::LAYER_LIMIT {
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
