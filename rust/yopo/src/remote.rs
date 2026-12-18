// Narrow URL grammar shared by the confirmation and the transport. No URL rewriting.
#[derive(Default)]
pub(super) struct Targets {
    pub count: usize,
    pub single: Option<String>,
    /// The downloader the command names, so inspection can present itself the same way.
    pub wget: bool,
}

impl Targets {
    pub(super) fn direct(url: &str) -> Self {
        Self {
            count: 1,
            single: Some(url.to_owned()),
            wget: false,
        }
    }

    pub(super) fn consider(&mut self, name: &str, args: &[&str], depth: usize) {
        self.count += 1;
        if self.count != 1 || depth != 0 || !matches!(name, "curl" | "wget") {
            self.single = None;
            self.wget = false;
            return;
        }
        // Accept rustup's literal HTTPS restrictions. No options are forwarded.
        let args = match (name, args) {
            ("curl", ["--proto", "=https", "--tlsv1.2", rest @ ..]) => rest,
            _ => args,
        };
        let mut urls = args.iter().filter(|arg| !arg.starts_with('-'));
        if let Some(&url) = urls.next()
            && urls.next().is_none()
            && host(url).is_some()
            && args.iter().all(|a| {
                *a == url
                    || matches!((name, *a), ("curl", "-o-") | ("wget", "-qO-" | "-O-"))
                    || matches!(
                        *a,
                        "--compressed"
                            | "--insecure"
                            | "--location"
                            | "--silent"
                            | "--fail"
                            | "--show-error"
                    )
                    || (a.starts_with('-')
                        && a.len() > 1
                        && a[1..].chars().all(|c| "sSLkfOq".contains(c)))
            })
        {
            self.single = Some(url.to_owned());
            self.wget = name == "wget";
        }
    }
}

pub fn host(url: &str) -> Option<&str> {
    if url.len() > 512 {
        return None;
    }
    let address = url.strip_prefix("https://")?;
    let (host, path) = address.split_once('/').unwrap_or((address, ""));
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_./~".contains(&b))
        || path.split('/').any(|p| matches!(p, "." | ".."))
        || host.len() > 253
        || !host.contains('.')
        || host.ends_with(".local")
        || host.ends_with(".localhost")
        || host.ends_with(".internal")
        || host.ends_with(".home.arpa")
        || !host
            .rsplit('.')
            .next()?
            .bytes()
            .all(|b| b.is_ascii_lowercase())
        || !host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with("xn--")
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return None;
    }
    Some(host)
}
impl super::Report {
    pub fn target(&self) -> Option<&str> {
        if self.invalid
            || self
                .findings
                .iter()
                .any(|f| matches!(f.id, "partial" | "invisible" | "masked-url"))
        {
            return None;
        }
        self.targets.single.as_deref()
    }

    /// Whether the command that names the target uses wget and not curl.
    pub fn target_uses_wget(&self) -> bool {
        self.targets.wget
    }
}
