use super::{Finding, Report};
use serde_json::{Value, json};
use std::fmt::Write;

pub(super) const PREVIEW_LIMIT: usize = 4096;
pub(super) const LAYER_LIMIT: usize = 32;
pub(super) const INDICATOR_LIMIT: usize = 64;
pub(super) const DECODED_LIMIT: usize = 12 * super::LIMIT;

pub(super) fn safe_decoded(text: &str) -> String {
    let mut visible = String::with_capacity(text.len());
    for c in text.chars() {
        let escaped = c != '\n' && c != '\t' && (super::invisible(c) || c == '\r');
        let len = if escaped {
            c.escape_unicode().count()
        } else {
            c.len_utf8()
        };
        if visible.len().saturating_add(len) > DECODED_LIMIT - "[truncated]".len() {
            visible.push_str("[truncated]");
            break;
        }
        if escaped {
            visible.extend(c.escape_unicode());
        } else {
            visible.push(c);
        }
    }
    visible
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(super) struct Position {
    pub layer: usize,
    pub row: usize,
    pub span: Option<(usize, usize)>,
}
pub(super) struct Preview {
    pub name: &'static str,
    pub parent: Position,
    pub origin: usize,
    pub text: String,
}
pub(super) struct Indicator {
    pub kind: &'static str,
    pub value: String,
    pub line: usize,
    pub position: Position,
}
#[derive(Default)]
pub(super) struct Evidence {
    pub position: Position,
    pub layers: Vec<Preview>,
    pub indicators: Vec<Indicator>,
    pub truncated: bool,
}

fn category(id: &str) -> &'static str {
    match id {
        "url-unchecked" => "Installer URL",
        "partial" => "Analysis limit",
        "invisible" | "download-run-obfuscated" | "masked-url" => "Obfuscation",
        "decode-run" => "Decode and run",
        "inline-code" | "inline-fetch-run" | "inline-decode-run" => "Inline code",
        "zsh-pipe" => "Zsh input",
        "download-vulnerable-version" => "Known vulnerable version",
        "download-run-insecure" => "Insecure download",
        "redirects" => "Redirects",
        "pipe-shell" | "remote-shell" | "apple-shell" | "apple-shell-unknown" | "dynamic-shell" => {
            "Shell execution"
        }
        "launch-path" | "launch-service" | "startup-file" => "Persistence",
        "browser-data" | "wallet-data" | "credential-files" | "keychain-access"
        | "read-clipboard" => "Sensitive data",
        "automation" | "hidden-answer" | "run-script" => "AppleScript",
        "delete" | "destructive" => "File deletion",
        "executable" | "sudo" => "Permissions",
        "quarantine-removal-download" | "protection-weakened" => "System protection",
        "archive" | "host-profile" => "Data collection",
        "password-validation" => "Password check",
        "reverse-shell" => "Remote access",
        "privacy-permissions" => "System protection",
        "scheduled-task" => "Persistence",
        "blockchain-lookup" => "Network request",
        "background" => "Background run",
        "upload" | "upload-sensitive" => "Upload",
        _ => "Download",
    }
}
impl Finding {
    fn record(&self) -> Value {
        json!({"id":self.id,"category":category(self.id),"line":self.line,
            "layer":self.position.layer,"layerLine":self.position.row,
            "severity":match self.level{11=>"High risk",10 if !matches!(self.id,"partial"|"url-unchecked")=>"Suspicious",_=>"Note"},
            "message":self.message})
    }
}

pub fn escaped(source: &str) -> String {
    let mut text = String::new();
    for c in source.chars() {
        if text.len() >= PREVIEW_LIMIT {
            text.push_str("… [truncated]");
            break;
        }
        if matches!(c, ' '..='~') {
            text.push(c);
        } else {
            text.extend(c.escape_default());
        }
    }
    text
}
impl Evidence {
    fn record(&mut self, kind: &'static str, value: String, line: usize) {
        if self.indicators.len() >= INDICATOR_LIMIT {
            self.truncated = true;
            return;
        }
        if !self.indicators.iter().any(|i| {
            i.kind == kind && i.value == value && i.line == line && i.position == self.position
        }) {
            self.indicators.push(Indicator {
                kind,
                value,
                line,
                position: self.position,
            });
        }
    }
    pub fn indicators(&mut self, name: &str, args: &[&str], line: usize) {
        for arg in args {
            if arg.len() > 2048 {
                continue;
            }
            let arg = arg.trim_matches(['"', '\'']);
            let address = arg.split_once(r"\://").or_else(|| arg.split_once("://"));
            if let Some((scheme, rest)) = address
                && matches!(scheme, "http" | "https")
            {
                let host = rest
                    .split(['/', '?', '#'])
                    .next()
                    .unwrap_or("")
                    .rsplit('@')
                    .next()
                    .unwrap_or("");
                if !host.is_empty()
                    && host.len() <= 253
                    && host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-_[]:".contains(&b))
                {
                    let masked = host.replace("[.]", ".").replace('.', "[.]");
                    self.record("Host", masked.clone(), line);
                    self.record(
                        "URL",
                        format!(
                            "hxxp{}://{masked}/…",
                            if scheme == "https" { "s" } else { "" }
                        ),
                        line,
                    );
                }
            } else if arg.len() == 64 && arg.bytes().all(|b| b.is_ascii_hexdigit()) {
                self.record("Possible SHA-256", arg.to_ascii_lowercase(), line);
            } else if !matches!(name, "echo" | "printf")
                && (arg.starts_with("/") || arg.starts_with("~/"))
            {
                self.record("Path", escaped(arg), line);
            }
        }
    }
}

impl Report {
    pub fn coverage(&self) -> &'static str {
        if self.invalid {
            "Not analyzed"
        } else if self
            .findings
            .iter()
            // Hidden characters mean the text shown is not the text analyzed.
            .any(|f| matches!(f.id, "partial" | "invisible"))
            || self.evidence.truncated
        {
            "Partial"
        } else if self.is_url()
            || self.findings.iter().any(|f| {
                f.id.starts_with("download-")
                    || matches!(f.id, "remote-shell" | "upload" | "upload-sensitive")
            })
        {
            "Limited"
        } else {
            "Complete within supported syntax"
        }
    }
    pub fn export(&self) -> Value {
        let layers:Vec<_>=self.evidence.layers.iter().enumerate().map(|(i,l)|json!({
            "id":i+1,"kind":l.name,"parent":l.parent.layer,"parentLine":l.parent.row,"line":l.origin
        })).collect();
        let mut steps = self.findings.iter().collect::<Vec<_>>();
        steps.sort_by_key(|f| f.order);
        let mut data = json!({"schemaVersion":1,"risk":self.verdict().0,"recommendation":self.verdict().1,
            "coverage":self.coverage(),"execution":"unknown","truncated":self.evidence.truncated,
            "steps":steps.iter().map(|f|f.record()).collect::<Vec<_>>(),"layers":layers,
            "indicatorCount":self.evidence.indicators.len()});
        if self.decoded.is_some() {
            data["language"] = json!("AppleScript");
        } else if self.is_url() {
            data["language"] = json!("URL");
        }
        data
    }
    pub fn markdown(&self) -> String {
        let mut text = format!(
            "# Yopo{} · {}\n\n{}\n\nCoverage: {}  \nExecution: unknown\n\n## Findings\n",
            if self.decoded.is_some() {
                " · AppleScript"
            } else if self.is_url() {
                " · URL"
            } else {
                ""
            },
            self.verdict().0,
            self.verdict().1,
            self.coverage()
        );
        for f in &self.findings {
            let _ = writeln!(
                text,
                "- Line {} · Layer {} · {} — {}",
                f.line,
                f.position.layer,
                category(f.id),
                f.message
            );
        }
        if self.findings.is_empty() {
            text.push_str("\nNo findings recorded.\n");
        }
        if !self.evidence.layers.is_empty() {
            text.push_str("\n## Layers\n\n");
            for (i, l) in self.evidence.layers.iter().enumerate() {
                let _ = writeln!(
                    text,
                    "- {}. {} · From layer {}, line {}",
                    i + 1,
                    l.name,
                    l.parent.layer,
                    l.parent.row
                );
            }
        }
        let _ = writeln!(
            text,
            "\n{} indicators recorded. Values and source text omitted.",
            self.evidence.indicators.len()
        );
        if self.evidence.truncated {
            text.push_str("\nEvidence list truncated.\n");
        }
        text
    }
    // This object is for the local view only. Never serialize it for sharing.
    pub fn local_view(&self) -> Value {
        let mut report = self.export();
        for f in &self.findings {
            if let Some(span) = f.position.span {
                report["steps"][f.order]["span"] = json!(span);
            }
        }
        for (i, layer) in self.evidence.layers.iter().enumerate() {
            if let Some(span) = layer.parent.span {
                report["layers"][i]["span"] = json!(span);
            }
        }
        if let Some(decoded) = &self.decoded {
            report["decoded"] = json!(decoded);
        }
        report["previews"] = json!(
            self.evidence
                .layers
                .iter()
                .map(|l| &l.text)
                .collect::<Vec<_>>()
        );
        report["indicators"]=json!(self.evidence.indicators.iter().map(|i|json!({
            "span":i.position.span,"kind":i.kind,"value":i.value,"line":i.line,"layer":i.position.layer,"layerLine":i.position.row
        })).collect::<Vec<_>>());
        report
    }
    pub fn render_details(&self) -> Option<String> {
        if self.evidence.layers.is_empty() {
            return None;
        }
        let mut text="Untrusted text · do not run\nControl and non-ASCII characters appear as escape sequences.".to_owned();
        for (i, l) in self.evidence.layers.iter().enumerate() {
            let _ = write!(
                text,
                "\n\nLine {} · Layer {} · {}\n{}",
                l.origin,
                i + 1,
                l.name,
                l.text
            );
            if text.len() > 4220 {
                text.truncate(text.floor_char_boundary(4200));
                text.push_str("… [truncated]");
                break;
            }
        }
        Some(text)
    }
}
