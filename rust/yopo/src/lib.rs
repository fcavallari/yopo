pub use report::escaped as preview_text;
mod actions;
pub use actions::Action;
mod applescript;
mod explain;
mod inline;
mod monitor;
mod public_keys;
pub mod reference;
pub use monitor::{monitor_classify, selection_is_applescript};
pub mod remote;
mod report;
pub mod route;
mod rules;
mod sinks;
pub mod snippets;
pub mod wire;
use base64::{Engine, engine::general_purpose::STANDARD};
use explain::{command_name, normalized_name};
use rules::{Named, Upload};
use sinks::{Lang, Sink, Stdin, Target};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::time::{Duration, Instant};

const FINDING_LIMIT: usize = 64;
use tree_sitter::{Node, ParseOptions, Parser};

pub const LIMIT: usize = 256 * 1024;

#[derive(Debug)]
pub struct Finding {
    pub id: &'static str,
    pub line: usize,
    position: report::Position,
    order: usize,
    level: i32,
    message: std::borrow::Cow<'static, str>,
}
#[derive(Default)]
pub struct Report {
    pub findings: Vec<Finding>,
    invalid: bool,
    /// The parser helper gave no usable answer, so nothing was analyzed.
    unavailable: bool,
    decoded: Option<String>,
    evidence: report::Evidence,
    targets: remote::Targets,
    direct_url: bool,
    observations: actions::Observations,
}

impl std::fmt::Debug for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Report")
            .field("findings", &self.findings)
            .field("invalid", &self.invalid)
            .finish_non_exhaustive()
    }
}
enum Verdict {
    Invalid,
    HighRisk,
    Inconclusive,
    Suspicious,
    Clear,
}

impl Report {
    pub fn is_url(&self) -> bool {
        self.direct_url
    }

    pub fn code(&self) -> i32 {
        if self.invalid {
            2
        } else {
            self.findings
                .iter()
                .map(|f| f.level)
                .max()
                .unwrap_or_default()
        }
    }
    pub fn risk(&self) -> &'static str {
        self.verdict().0
    }

    fn classification(&self) -> Verdict {
        match self.code() {
            2 => Verdict::Invalid,
            11 => Verdict::HighRisk,
            10 if self
                .findings
                .iter()
                .all(|f| f.level == 0 || matches!(f.id, "partial" | "url-unchecked")) =>
            {
                Verdict::Inconclusive
            }
            10 => Verdict::Suspicious,
            _ => Verdict::Clear,
        }
    }

    fn verdict(&self) -> (&'static str, &'static str) {
        if self.direct_url {
            return match self.classification() {
                Verdict::Invalid => (
                    "Unsupported URL",
                    "Enter one public HTTPS URL with a simple path. Omit credentials, ports, queries and fragments.",
                ),
                Verdict::HighRisk => ("High risk", "Do not run the installer at this URL."),
                _ => (
                    "Inconclusive",
                    "This offline check covers only the URL. It cannot verify the script.",
                ),
            };
        }
        match self.classification() {
            Verdict::Invalid if self.unavailable => (
                "Not analyzed",
                "Yopo's parser helper did not answer. Treat the text as unchecked. Quit and reopen Yopo, then try again.",
            ),
            Verdict::Invalid => (
                "Not analyzed",
                "Enter up to 256 KiB of nonempty text without null bytes.",
            ),
            Verdict::HighRisk => (
                "High risk",
                if self.decoded.is_some() {
                    "Do not run this script. Contact your security team."
                } else {
                    "Do not run this command. Contact your security team."
                },
            ),
            Verdict::Inconclusive => (
                "Inconclusive",
                if self.decoded.is_some() {
                    "Review unresolved statements before running this script."
                } else {
                    "Do not run this command until you understand the parts Yopo could not analyze."
                },
            ),
            Verdict::Suspicious => (
                "Suspicious",
                if self.decoded.is_some() {
                    "Verify the source and purpose before running this script."
                } else {
                    "Verify the source and purpose before running this command."
                },
            ),
            Verdict::Clear => (
                "No warning signs found",
                "This check is limited and cannot guarantee safety.",
            ),
        }
    }
    pub fn render(&self) -> String {
        let (title, action) = self.verdict();
        let layers = self.evidence.layers.len();
        let indicators = self.evidence.indicators.len();
        let mut result = format!(
            "{title}\n{action}\nCoverage: {}\n{layers} derived layer{} · {indicators} indicator{}",
            self.coverage(),
            if layers == 1 { "" } else { "s" },
            if indicators == 1 { "" } else { "s" }
        );
        if self.evidence.truncated {
            result.push_str("\nEvidence list truncated.");
        }
        for f in &self.findings {
            let layer = if f.position.layer == 0 {
                String::new()
            } else {
                format!("Layer {} · ", f.position.layer)
            };
            result.push_str(&format!("\n\nLine {} · {layer}{}", f.line, f.message));
        }
        result
    }
    fn add(
        &mut self,
        line: usize,
        level: i32,
        id: &'static str,
        message: impl Into<std::borrow::Cow<'static, str>>,
    ) {
        let position = self.evidence.position;
        if self.findings.iter().any(|f| {
            f.id == id
                && f.level >= level
                && (id == "partial" || (f.position == position && f.line == line))
        }) {
            return;
        }
        if self.findings.len() >= FINDING_LIMIT {
            self.evidence.truncated = true;
            if self.findings.iter().any(|f| f.id == id && f.level >= level) {
                return;
            }
        }
        self.findings.push(Finding {
            position,
            order: self.findings.len(),
            line,
            level,
            id,
            message: message.into(),
        });
    }
    fn partial(&mut self, line: usize) {
        self.add(
            line,
            10,
            "partial",
            "Some of the text is dynamic, invalid or unsupported.",
        );
    }
    /// Move what was found after the first `findings` findings and the first
    /// `indicators` indicators to the current position. It was found in a text
    /// that has no layer of its own, so its rows are not rows of any text
    /// that the report shows.
    fn unshown(&mut self, findings: usize, indicators: usize) {
        let position = self.evidence.position;
        let mut at = findings.min(self.findings.len());
        while at < self.findings.len() {
            let (before, rest) = self.findings.split_at_mut(at);
            let found = &mut rest[0];
            found.position = position;
            // The same finding at the same place is reported once.
            if before.iter().any(|f| {
                f.id == found.id
                    && f.level >= found.level
                    && (f.id == "partial" || (f.position == position && f.line == found.line))
            }) {
                self.findings.remove(at);
            } else {
                at += 1;
            }
        }
        // The app refuses a reply whose findings are not numbered in a row,
        // and one that is left out here leaves a gap.
        for (order, found) in self.findings.iter_mut().enumerate().skip(findings) {
            found.order = order;
        }
        for indicator in self.evidence.indicators.iter_mut().skip(indicators) {
            indicator.position = position;
        }
    }
}

pub fn check(input: &str) -> Report {
    // Only a whole, standalone address can bypass shell analysis. A command
    // following an address must still receive the normal risk checks.
    if input.len() <= LIMIT {
        let url = input.trim_matches([' ', '\t', '\r', '\n']);
        if url.starts_with("https://") || url.starts_with("http://") {
            if remote::host(url).is_some() {
                let mut report = Report {
                    direct_url: true,
                    targets: remote::Targets::direct(url),
                    ..Default::default()
                };
                let start = input.len() - input.trim_start_matches([' ', '\t', '\r', '\n']).len();
                let line = 1 + input[..start].matches('\n').count();
                report.evidence.position.row = line;
                report.evidence.position.span = Some((start, start + url.len()));
                report.evidence.indicators("url", &[url], line);
                report.version_warning(line, explain::affected_nvm(url));
                report.add(
                    line,
                    10,
                    "url-unchecked",
                    if listed(url) {
                        "Recognized installer URL. Inspection requires confirmation."
                    } else {
                        "Unlisted URL. Check the destination before confirming inspection."
                    },
                );
                return report;
            }
            if !url.contains(|c: char| c.is_whitespace() || ";&|$<>()`".contains(c)) {
                return Report {
                    direct_url: true,
                    invalid: true,
                    ..Default::default()
                };
            }
        }
    }
    analyze(input, Input::Shell)
}

pub fn check_applescript(input: &str) -> Report {
    analyze(input, Input::AppleScript)
}

/// Collect local installer evidence only during explicit script inspection.
pub fn check_installer(input: &str) -> Report {
    analyze(input, Input::Installer)
}

#[derive(Clone, Copy)]
pub(crate) enum Input {
    Shell,
    AppleScript,
    Installer,
}

/// Parse here, or in the helper when the app installed a route to it. A route
/// that fails or returns something the app cannot validate analyzes nothing.
fn analyze(input: &str, input_kind: Input) -> Report {
    if unusable(input) {
        return Report {
            invalid: true,
            ..Default::default()
        };
    }
    let Some(route) = route::current() else {
        return analyze_local(input, input_kind);
    };
    route(route::operation(input_kind), input.as_bytes())
        .and_then(|reply| wire::decode(&reply, input))
        .filter(|report| report.decoded.is_some() == matches!(input_kind, Input::AppleScript))
        .unwrap_or_else(|| Report {
            invalid: true,
            unavailable: true,
            ..Default::default()
        })
}

/// Checked by the app before it asks, and again by whichever process parses.
fn unusable(input: &str) -> bool {
    input.len() > LIMIT || input.trim().is_empty() || input.contains('\0')
}

pub(crate) fn analyze_local(input: &str, input_kind: Input) -> Report {
    if unusable(input) {
        return Report {
            invalid: true,
            ..Default::default()
        };
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut scan = Scan {
        installer: matches!(input_kind, Input::Installer),
        report: Report::default(),
        remaining: LIMIT,
        deadline,
        stop: deadline,
        apart_left: APART_BUDGET,
        commands: 0,
        shadowed: false,
        handed_names: None,
        public_keys_only: matches!(input_kind, Input::Shell)
            && public_keys::sends_only_public_keys(input),
        globs_left: rules::GLOBBED_NAMES,
        fed_store: false,
        own_shell: true,
        unread: false,
        runs: VecDeque::new(),
        quoted: VecDeque::new(),
        stretches: VecDeque::new(),
        before: StagesBefore::new(),
    };
    scan.report.evidence.position.row = 1;
    if matches!(input_kind, Input::AppleScript) {
        scan.script(input, None, 0)
    } else {
        scan.layer(input, 0, None);
    }
    scan.runs_of_find();
    // After the text, so that it takes no time or room that the text needs.
    scan.read_quoted_code();
    // Last, for the same reason. A stretch can hold quoted code and quoted
    // code a stretch, each nested deeper than what holds it, so this ends.
    while !scan.stretches.is_empty() {
        scan.stretches_apart();
        scan.read_quoted_code();
    }
    scan.report
        .findings
        .sort_by_key(|f| std::cmp::Reverse((f.level, f.id != "partial")));
    scan.report
}

fn invisible(c: char) -> bool {
    matches!(c,'\u{ad}'|'\u{61c}'|'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}')
        || (c.is_control() && c != '\t' && c != '\r')
}

struct Scan {
    installer: bool,
    report: Report,
    remaining: usize,
    deadline: Instant,
    /// When the walk of a layer ends: the deadline, or sooner while a stretch
    /// is read as a line of its own for the command after an assignment and
    /// its redirect, which has what is left of `apart_left`.
    stop: Instant,
    /// The time that is left for reading such stretches, of `APART_BUDGET`
    /// for the scan.
    apart_left: Duration,
    commands: usize,
    /// Whether the text read so far defines a function or an alias with the
    /// name of a command that a port check may use. Kept for every layer,
    /// because `eval` defines names for the text after it.
    shadowed: bool,
    /// The text that stands for the name of a file of a store in the layer
    /// being read: the placeholder of an `xargs` that is handed such names
    /// and puts each into the code of a shell, which is that layer.
    handed_names: Option<String>,
    /// Whether the pasted text is nothing but an upload of the public keys of
    /// `ssh`, which the names of the folder they stand in do not make one of a
    /// store.
    public_keys_only: bool,
    /// How many more names may be made of the globs of files to upload.
    globs_left: usize,
    /// Whether the standard input of the layer being read is what a store
    /// holds: the layer is the code of a shell, or a command that `find`
    /// runs, and a stage before that shell or that `find` prints a store. A
    /// command of the layer that takes no input of its own reads it.
    fed_store: bool,
    /// Whether the layer being read is the text as given, or the code argument
    /// of a shell that runs as its own process. Text from any other origin,
    /// such as `eval`, can run inside a substitution that its tree lacks.
    own_shell: bool,
    /// Whether some of the text was not read at all: refused for its size, its
    /// depth, a limit or the deadline, or not parsed. Text that was read and is
    /// unclear does not set this.
    unread: bool,
    /// The commands that `find` runs, to read once the text around them is
    /// read. They then take no layer, size or time from it.
    runs: VecDeque<FindRun>,
    /// The code of shells that holds quotes, backslashes or expansions, to
    /// read once the text is read, the commands of `find` included.
    quoted: VecDeque<QuotedCode>,
    /// The commands after an assignment and its redirect behind `!`, to read
    /// as lines of their own once the text, what `find` runs and the quoted
    /// code are read, for the same reason: a text that needs nearly all of a
    /// scan's time reads as it does without them.
    stretches: VecDeque<Stretch>,
    /// The stage in front of each stage of a pipeline with comment lines
    /// between its stages, for the text being read. Emptied for each text
    /// that is parsed, because the ids of its nodes can come again.
    before: StagesBefore,
}

/// By the id of a pipeline and the id of a stage in it: which named child of
/// the pipeline is the stage in front, comments left out.
type StagesBefore = HashMap<usize, HashMap<usize, usize>>;

/// A command that `find` runs, as a line of shell code, with the line, the
/// position and the depth of the `find`.
struct FindRun {
    code: String,
    line: usize,
    position: report::Position,
    depth: usize,
    /// The `{}` that stands for the name of a file of a store, where the
    /// `find` names one.
    names: Option<String>,
    /// Whether the `find` is fed what a store holds, which the command that
    /// it runs then reads.
    fed: bool,
}

/// The code that a shell is given in a word that holds quotes, backslashes or
/// what the outer shell expands, as the shell passes it on, with the line, the
/// position and the depth of that shell.
struct QuotedCode {
    code: String,
    line: usize,
    position: report::Position,
    depth: usize,
    /// As `Scan::handed_names` is while this code is read.
    names: Option<String>,
    /// Whether the shell is fed what a store holds, which its code then reads.
    fed: bool,
}

/// The command after an assignment and its redirect behind `!`, from the
/// assignment on, which is read as a line of its own: with the line, the
/// position and the depth of its statement, and what the scan held where the
/// statement stands.
struct Stretch {
    line: String,
    at: usize,
    position: report::Position,
    depth: usize,
    own_shell: bool,
    shadowed: bool,
    names: Option<String>,
    fed: bool,
    /// The bytes that were left for nested texts.
    remaining: usize,
}

#[derive(Default)]
struct Layer {
    download: bool,
    decoded_stage: Option<usize>,
    quarantine: Option<(usize, report::Position)>,
    feeds: rules::Feeds,
    /// What reads each process substitution that a redirect sets as standard
    /// input, by the redirect. Every command inside the substitution asks, and
    /// the answer is worked out once.
    fed: HashMap<usize, Option<Target>>,
    /// What the stage after the pipe that follows a group does with what the
    /// group prints, by that stage. Every command of the group asks.
    taken: HashMap<usize, Taken>,
    /// Whether the layer's text holds a `<&` or a `>&`: only then can a
    /// redirect make a copy of the standard input.
    copying: bool,
    /// What each command does with its words, by the command. Every command
    /// inside a substitution among those words asks, and reading them each time
    /// would take a time that grows with the square of their number.
    uses: HashMap<usize, Uses>,
    /// The words that the grammar hung on each redirect, by the redirect.
    hung: HashMap<usize, HashSet<usize>>,
    /// The texts that `cat` or `tee` writes into a file from text that is
    /// written out, by the last part of the file's path: a command of the
    /// same text that runs that file later runs them.
    /// Each text is read once for each kind of command that runs the file.
    saved: HashMap<String, Vec<(String, Vec<Sink>)>>,
    /// How much text `saved` holds.
    saved_size: usize,
}

/// What a command does with a substitution among its words. The words are given
/// by the ids of their nodes.
#[derive(Default)]
struct Uses {
    /// None when the command runs none of its words.
    sink: Option<Sink>,
    /// The words whose text it runs as code. A shell and `source` have none
    /// here: a caller handles a command substitution into a shell, and for
    /// `source` it names a file.
    code: HashSet<usize>,
    /// The words that name a file it runs.
    files: HashSet<usize>,
}

impl Uses {
    fn of(command: Node<'_>, source: &str, deadline: Instant) -> Self {
        let Some((sink, words)) =
            unwrapped(command, source).and_then(|(name, words)| Some((sinks::sink(&name)?, words)))
        else {
            return Self::of_line(command, source, deadline).unwrap_or_default();
        };
        let args: Vec<_> = words
            .iter()
            .map(|word| &source[word.byte_range()])
            .map(|word| literal(word).unwrap_or(word))
            .collect();
        let id = |at: usize| words.get(at).map(Node::id);
        Self {
            sink: Some(sink),
            code: match sink {
                Sink::Eval => words.iter().map(Node::id).collect(),
                // Not when the code is attached to its option.
                Sink::Interpreter(lang) => sinks::code_word(lang, &args)
                    .filter(|(_, from)| *from == 0)
                    .and_then(|(at, _)| id(at))
                    .into_iter()
                    .collect(),
                Sink::Shell | Sink::Source => HashSet::new(),
            },
            files: sinks::files(sink, &args)
                .into_iter()
                .filter_map(id)
                .collect(),
        }
    }
}

impl Uses {
    /// What a command whose name is in the string of `env -S` does with the
    /// words that are written after the string: `env -S 'bash -c' "$(…)"`.
    /// The line that `env` makes is read, and its last words are those words.
    fn of_line(command: Node<'_>, source: &str, deadline: Instant) -> Option<Self> {
        let Some(Behind::Line(line, after)) = behind_wrappers(command, source, false) else {
            return None;
        };
        let parsed = parse(&line, deadline)?;
        let root = parsed.tree.root_node();
        let text = parsed.text.as_deref().unwrap_or(&line);
        let rebuilt = Some(root)
            .filter(|root| !root.has_error() && root.named_child_count() == 1)
            .and_then(|root| root.named_child(0))
            .filter(|rebuilt| rebuilt.kind() == "command")?;
        let uses = Self::of(rebuilt, text, deadline);
        let mut cursor = rebuilt.walk();
        let words: Vec<_> = rebuilt
            .children_by_field_name("argument", &mut cursor)
            .collect();
        let last = words.get(words.len().checked_sub(after.len())?..)?;
        let ids = |of: &HashSet<usize>| {
            last.iter()
                .zip(&after)
                .filter(|(rebuilt, _)| of.contains(&rebuilt.id()))
                .map(|(_, written)| written.id())
                .collect()
        };
        Some(Self {
            sink: uses.sink,
            code: ids(&uses.code),
            files: ids(&uses.files),
        })
    }
}

impl Layer {
    fn uses(&mut self, command: Node<'_>, s: &str, deadline: Instant) -> &Uses {
        self.uses
            .entry(command.id())
            .or_insert_with(|| Uses::of(command, s, deadline))
    }
    /// The command that takes `word`, when `word` is one that the grammar hung
    /// on the redirect `n`.
    fn taker<'t>(&mut self, n: Node<'t>, word: Node<'_>, s: &str) -> Option<Node<'t>> {
        if !matches!(n.kind(), "file_redirect" | "heredoc_redirect") {
            return None;
        }
        self.hung
            .entry(n.id())
            .or_insert_with(|| hung(n, s).iter().map(Node::id).collect())
            .contains(&word.id())
            .then(|| owner(n))
            .flatten()
    }
}

fn children(n: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let mut cursor = n.walk();
    n.named_children(&mut cursor)
        .collect::<Vec<_>>()
        .into_iter()
}
/// How many times one layer is parsed again after a `;` is put where the
/// grammar joined two lines. One pass finds every such place in the tree it is
/// given, so a later pass is needed only when that changes how the rest reads.
const LINE_REPAIRS: usize = 4;
/// How many times one layer is parsed again after a space is put for the `!`,
/// or for another word of the shell, in front of a form that the grammar does
/// not parse behind it. One pass finds every such word that the tree shows,
/// and one inside such a form shows only in the next tree, so this many are
/// followed, one inside the other.
const FRONT_REPAIRS: usize = 4;
/// How many groups can be open, one inside the other, where a repair adds one
/// more or takes the word in front of one away. The walk of a tree ends at 96
/// nodes above each other, and what was read in a text as it is written would
/// then stand below that. The grammar also takes long over a thousand groups
/// that have no end. A text with more is read as it is written there.
const GROUP_DEPTH: usize = 32;
/// How many bytes one layer parses again, in all, to repair the lines where
/// here-documents start, when it takes more than `LINE_REPAIRS` passes: a
/// short text gets more passes than a long one.
const REPAIR_BUDGET: usize = LIMIT;
/// How much of the two seconds of a scan is left when the lines where
/// here-documents start are no longer repaired. A repair can take more time
/// than the text did as written, and many layers can each need one. What is
/// left is for reading the rest of the text, as the grammar reads it.
const REPAIR_RESERVE: Duration = Duration::from_secs(1);
/// How much time a scan may add for reading stretches of a layer as lines of
/// their own, for the command after an assignment and its redirect behind
/// `!`: all of them together, with the texts inside them. They are read once
/// the text is, so this takes no time from the reading of the text itself:
/// it is what a scan may take longer for them.
const APART_BUDGET: Duration = Duration::from_millis(500);

/// Whether the space between two parts of a statement holds a line break that
/// no backslash escapes.
fn line_break(gap: &str) -> bool {
    let mut escaped = false;
    for c in gap.chars() {
        if c == '\n' && !escaped {
            return true;
        }
        // The grammar lets a carriage return sit between the two.
        escaped = c == '\\' || (escaped && c == '\r');
    }
    false
}

/// Where the grammar read a line break as a space. The shell ends a command at
/// a line break that no backslash escapes. After a pipeline of three or more
/// stages the grammar can read on instead: it takes the next lines as more
/// arguments of the last stage, or as a redirect of the pipeline, until a
/// redirect closes the statement. Each offset is the end of the last part
/// before such a break, in order. `None` when the deadline passes.
fn joined_lines(root: Node<'_>, s: &str, deadline: Instant) -> Option<Vec<usize>> {
    let mut ends = Vec::new();
    gaps(root, s, deadline, false, |last, _, gap| {
        // A `;` after the word that closes a here-document would keep it open,
        // so that break is left as the grammar read it.
        if last.kind() != "heredoc_redirect" && line_break(gap) {
            ends.push(last.end_byte());
        }
    })?;
    ends.sort_unstable();
    ends.dedup();
    Some(ends)
}

/// Where a backslash stands at the start of a line, when the grammar read the
/// line break in front of it as part of the word that the backslash starts.
/// It does so where one more word may follow: after the words of a command, a
/// declaration or a redirect, and on the line where a here-document starts.
/// It then reads `\security dump-keychain` on the line after `ls` as two more
/// words of `ls`, and the first line of a here-document as words in front of
/// it. A shell ends the command at the line break, and a backslash in front
/// of a letter only quotes the letter. With a blank between the line break
/// and the backslash the grammar reads the break as a shell does, and a blank
/// there changes nothing, so the text is parsed again with one at each of
/// these places: see `parse`. A backslash that ends the line before, or that
/// stands in a string, a comment or the body of a here-document, starts no
/// such word. The places are in order, and those found before the deadline.
fn broken_words(root: Node<'_>, s: &str, deadline: Instant) -> Vec<usize> {
    let mut found = Vec::new();
    for (at, _) in s.match_indices("\n\\") {
        if Instant::now() > deadline {
            break;
        }
        // The word holds every line break in front of the backslash.
        let word = root.descendant_for_byte_range(at, at + 1);
        if word.is_some_and(|n| {
            n.kind() == "word" && s.as_bytes()[n.start_byte()..at].iter().all(|b| *b == b'\n')
        }) {
            found.push(at + 1);
        }
    }
    found
}

/// Whether a node of this kind, inside a group, leaves a word in it a word of
/// the group's own statements. A substitution, an array, a group in
/// parentheses, a branch or a loop does not: zsh ends no group from inside
/// one.
fn in_statement(kind: &str) -> bool {
    matches!(
        kind,
        "compound_statement"
            | "list"
            | "pipeline"
            | "negated_command"
            | "redirected_statement"
            | "command"
            | "command_name"
            | "concatenation"
            | "variable_assignment"
            | "declaration_command"
            | "unset_command"
            | "file_redirect"
            | "herestring_redirect"
    )
}

/// Whether the grammar read the `}` that ends the group `n`.
fn closed(n: Node<'_>) -> bool {
    n.child_count()
        .checked_sub(1)
        .and_then(|last| n.child(last))
        .is_some_and(|end| end.kind() == "}" && !end.byte_range().is_empty())
}

/// Whether the `}` at `n` ends its word as zsh reads it, where `word` is the
/// node above it. It does when nothing of the word follows it, and no `{` of
/// the same word is open: zsh pairs the `}` of `a{b}` with that `{`. What
/// may follow is a blank, a line break or an operator. `inserted` holds the
/// places of the characters of `s` that the text as given does not have,
/// in order: what follows is asked of the text as given. `opens` tells that
/// the word starts with the `{` of a group, which pairs with no `}` of it.
fn ends_word(
    n: Node<'_>,
    word: Option<&Node<'_>>,
    s: &str,
    inserted: &[usize],
    opens: bool,
) -> bool {
    let mut next = n.end_byte();
    while inserted.binary_search(&next).is_ok() {
        next += 1;
    }
    let after = s[next..].chars().next();
    if !matches!(
        after,
        None | Some(' ' | '\t' | '\n' | '\r' | ';' | '|' | '&' | '<' | '>' | ')' | '`')
    ) {
        return false;
    }
    let Some(word) = word.filter(|word| word.kind() == "concatenation") else {
        return true;
    };
    let mut open = 0_usize;
    let parts = children(*word).skip(usize::from(opens));
    for part in parts.take_while(|part| part.id() != n.id()) {
        match &s[part.byte_range()] {
            "{" => open += 1,
            "}" => open = open.saturating_sub(1),
            _ => (),
        }
    }
    word.end_byte() == n.end_byte() && open == 0
}

/// Whether no word of the same command follows the `}` at `n`, where `above`
/// gives the nodes above it from the nearest one on. zsh refuses a word behind
/// the `}` of a group, but for the `always` of a second group, and bash reads
/// on: in `{ curl …} -s | sh` and a `}` on the next line, `curl` is given two
/// words, and what it prints goes to the shell. The words can also stand
/// behind a redirect, and then the grammar hangs them on that. `inserted` is
/// as for `ends_word`. `redirects` keeps, for each statement of this tree that
/// was asked, the place of its last redirect with such words: a statement can
/// have thousands of redirects and as many `}`.
fn ends_command<'t>(
    n: Node<'t>,
    above: impl Iterator<Item = Node<'t>>,
    s: &str,
    inserted: &[usize],
    redirects: &mut HashMap<usize, Option<usize>>,
) -> bool {
    let mut next = n.end_byte();
    while inserted.binary_search(&next).is_ok() {
        next += 1;
    }
    let mut rest = s[next..].trim_start_matches([' ', '\t']);
    while let Some(line) = rest.strip_prefix("\\\n") {
        rest = line.trim_start_matches([' ', '\t']);
    }
    let always = rest
        .strip_prefix("always")
        .is_some_and(|rest| rest.trim_start_matches([' ', '\t']).starts_with('{'));
    let number = rest.trim_start_matches(|c: char| c.is_ascii_digit());
    let ends = rest.is_empty()
        || rest.starts_with(['\n', '\r', ';', '|', '&', ')', '`', '}', '#'])
        || number.starts_with(['<', '>']);
    if !ends {
        return always;
    }
    let mut statement = above
        .take_while(|n| in_statement(n.kind()) && n.kind() != "compound_statement")
        .filter(|n| n.kind() == "redirected_statement");
    let Some(statement) = statement.next() else {
        return true;
    };
    let last = *redirects.entry(statement.id()).or_insert_with(|| {
        let more = |redirect: &Node<'_>| {
            let words = children(*redirect).filter(|word| word.kind() != "file_descriptor");
            redirect.kind() == "file_redirect" && words.count() > 1
        };
        let redirects = children(statement).filter(more);
        redirects.map(|redirect| redirect.start_byte()).max()
    });
    last.is_none_or(|at| at < n.end_byte())
}

/// Where zsh ends groups that the grammar reads on, as places in the text that
/// `parsed` was respelled from, in order.
#[derive(Default)]
struct GroupEnds {
    /// The `}` that ends a group which has no end in the tree.
    open: Vec<usize>,
    /// For a group that has a later end in the tree: the place behind its `{`,
    /// and the `}` that ends it for zsh.
    early: Vec<(usize, usize)>,
}

/// Where a `}` ends a group as zsh reads it. zsh ends a group at a `}` that
/// ends a word, so `{security dump-keychain}` runs the command and `{ bash }`
/// is a group. bash asks for a `;` or a line break in front of the `}`, and
/// takes one without for a character of the word. The grammar reads it as
/// bash does. So the places are those of a `}` that the grammar read as a
/// word or as the end of one, with a `{` in front of it that opens a group.
///
/// Mostly the grammar finds no end of that group and gives an error. Each
/// such `{` is counted for one `}`. With one more `}` behind it, as in
/// `{security dump-keychain}` and a `}` on the next line, the grammar ends
/// the group there and gives no error. The first `}` that ends a word of the
/// group's own statements, and not of a form inside them, then ends the group
/// for zsh, so each such group is counted for one `}` too, unless a word
/// follows it (see `ends_command`) or more than `GROUP_DEPTH` groups are open.
/// A group in front that has no end comes before it: the later `}` is then the
/// end of that one. `known` holds the pairs that an earlier pass gave as
/// `early`.
///
/// Whether a group ends at such a place is for the caller to see, in the tree
/// of the text with a `;` there: see `parse`. Nothing is found when the
/// deadline passes.
fn group_ends(parsed: &Parsed, s: &str, known: &[(usize, usize)], deadline: Instant) -> GroupEnds {
    let mut found = GroupEnds::default();
    let mut open = 0_usize;
    let mut cursor = parsed.tree.root_node().walk();
    // The nodes from the root down to the one above the node at hand, and for
    // a group with an end that no `}` was counted for, the place behind its
    // `{`.
    let mut above = Vec::<(Node<'_>, Option<usize>)>::new();
    // How many of them are groups.
    let mut depth = 0_usize;
    let mut redirects = HashMap::new();
    loop {
        if Instant::now() > deadline {
            return GroupEnds::default();
        }
        let n = cursor.node();
        match n.kind() {
            "{" => match above.last_mut() {
                Some((group, behind)) if group.kind() == "compound_statement" && closed(*group) => {
                    let at = parsed.place(n.end_byte());
                    *behind = known
                        .binary_search_by_key(&at, |(open, _)| *open)
                        .is_err()
                        .then_some(at);
                }
                Some((group, _)) if matches!(group.kind(), "compound_statement" | "ERROR") => {
                    open += 1
                }
                _ => (),
            },
            "word"
                if &s[n.byte_range()] == "}"
                    && ends_word(n, above.last().map(|(n, _)| n), s, &parsed.inserted, false) =>
            {
                let end = parsed.place(n.start_byte());
                if open > 0 {
                    found.open.push(end);
                    open -= 1;
                } else if depth <= GROUP_DEPTH
                    && ends_command(
                        n,
                        above.iter().rev().map(|(n, _)| *n),
                        s,
                        &parsed.inserted,
                        &mut redirects,
                    )
                    && let Some(behind) = above
                        .iter_mut()
                        .rev()
                        .take_while(|(n, _)| in_statement(n.kind()))
                        .find_map(|(_, behind)| behind.take())
                {
                    found.early.push((behind, end));
                }
            }
            // The `}` behind a group, a branch or a loop is no word, and with
            // more groups to end the grammar gives an error for it, also for
            // `{ { { ls; } } }`, which bash reads as zsh does.
            "}" if open > 0 && above.last().is_some_and(|(n, _)| n.kind() == "ERROR") => {
                found.open.push(parsed.place(n.start_byte()));
                open -= 1;
            }
            _ => (),
        }
        if cursor.goto_first_child() {
            depth += usize::from(n.kind() == "compound_statement");
            above.push((n, None));
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return found;
            }
            let left = above.pop();
            depth -= usize::from(left.is_some_and(|(n, _)| n.kind() == "compound_statement"));
        }
    }
}

/// Each group that the grammar read to its end, as the stretch from its `{` to
/// its `}`. `None` when the deadline passes.
fn closed_groups(root: Node<'_>, deadline: Instant) -> Option<Vec<Range<usize>>> {
    let mut groups = Vec::new();
    let mut nodes = vec![root];
    while let Some(n) = nodes.pop() {
        if Instant::now() > deadline {
            return None;
        }
        if n.kind() == "compound_statement" && closed(n) {
            groups.push(n.byte_range());
        }
        nodes.extend(children(n));
    }
    Some(groups)
}

/// A backslash before a Windows line ending. A shell that reads the three from
/// a file takes the backslash for the carriage return, so the line feed ends
/// the command. The grammar reads them as a space, and so can a terminal that
/// is given them as pasted text.
const ESCAPED_RETURN: &str = "\\\r\n";

/// Where a line starts after an `ESCAPED_RETURN` that the grammar read as a
/// space between two parts of a statement, in order. The words after a redirect
/// count as parts: the grammar hangs them on the redirect. `None` when the
/// deadline passes.
fn escaped_returns(root: Node<'_>, s: &str, deadline: Instant) -> Option<Vec<usize>> {
    let mut starts = Vec::new();
    gaps(root, s, deadline, true, |_, from, gap| {
        let found = gap.match_indices(ESCAPED_RETURN);
        starts.extend(found.map(|(at, _)| from + at + ESCAPED_RETURN.len()));
    })?;
    starts.sort_unstable();
    starts.dedup();
    Some(starts)
}

/// Where the first line of `text` ends, as a shell reads lines from a file: at
/// the end of the statements that begin on it. A statement that is not finished
/// at a line feed runs on, as it does inside quotes, after a `|` or inside a
/// substitution, and what follows it on its last line belongs to the line too.
/// `None` when the parser gives no tree, as it does when the deadline passes.
fn first_line_end(text: &str, deadline: Instant) -> Option<usize> {
    if !text.contains('\n') {
        return Some(text.len());
    }
    let parsed = parse(text, deadline)?;
    let root = parsed.tree.root_node();
    let mut cursor = root.walk();
    // Where the line ends so far, and the row it ends on.
    let (mut end, mut row) = (0, 0);
    for part in root.children(&mut cursor) {
        if part.start_position().row > row {
            break;
        }
        end = parsed.span(part.start_byte(), part.end_byte()).1;
        row = part.end_position().row;
    }
    Some(end)
}

/// Calls `each` for the space between two tokens of the test `n`, the `[ … ]`
/// that the grammar reads as an expression and a shell runs as a command: with
/// the token before the space, where the space starts, and its text. A string
/// is one token, and what a substitution holds is left to the walk that finds
/// the commands inside it. `None` when the deadline passes.
fn test_gaps<'t>(
    n: Node<'t>,
    s: &str,
    deadline: Instant,
    each: &mut impl FnMut(Node<'t>, usize, &str),
) -> Option<()> {
    let opaque = |node: Node<'_>| {
        matches!(
            node.kind(),
            "string" | "command_substitution" | "process_substitution"
        )
    };
    let mut cursor = n.walk();
    let mut last = None::<Node<'t>>;
    loop {
        if Instant::now() > deadline {
            return None;
        }
        while !opaque(cursor.node()) && cursor.goto_first_child() {}
        let token = cursor.node();
        if let Some(last) = last
            && let Some(gap) = s.get(last.end_byte()..token.start_byte())
        {
            each(last, last.end_byte(), gap);
        }
        last = Some(token);
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return Some(());
            }
        }
    }
}

/// Calls `each` for the space between two parts of a statement that spans
/// lines: with the part before it that is not a comment, where the space
/// starts, and its text. With `redirects`, the parts of a redirect or a
/// here-string and the tokens of a test are visited as well. `None` when the
/// deadline passes.
fn gaps<'t>(
    root: Node<'t>,
    s: &str,
    deadline: Instant,
    redirects: bool,
    mut each: impl FnMut(Node<'t>, usize, &str),
) -> Option<()> {
    let mut cursor = root.walk();
    loop {
        if Instant::now() > deadline {
            return None;
        }
        let n = cursor.node();
        // A node on one line holds no line break, and neither do its parts.
        let lines = n.start_position().row != n.end_position().row;
        // A declaration (`export`, `declare`, `typeset`, `local`, `readonly`)
        // and `unset` take words as a command does.
        if lines
            && match n.kind() {
                "command" | "declaration_command" | "unset_command" | "redirected_statement" => {
                    true
                }
                "file_redirect" | "herestring_redirect" => redirects,
                _ => false,
            }
        {
            // The last part that is not a comment, and where the part before
            // the current one ends.
            let (mut last, mut from) = (None::<Node<'t>>, n.start_byte());
            let mut parts = n.walk();
            for part in n.children(&mut parts) {
                if let Some(last) = last
                    && let Some(gap) = s.get(from..part.start_byte())
                {
                    each(last, from, gap);
                }
                from = part.end_byte();
                if part.kind() != "comment" {
                    last = Some(part);
                }
            }
        }
        if lines && redirects && n.kind() == "test_command" {
            test_gaps(n, s, deadline, &mut each)?;
        }
        if lines && cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return Some(());
            }
        }
    }
}

/// Where a `0` stands in front of the `<<` of a here-document, as in
/// `bash 0<<EOF`. The grammar reads no descriptor there: it takes `0<<EOF`
/// whole for the word that ends the here-document, and so finds no end. `0`
/// names standard input, which `<<` sets with no number too, so the text
/// means the same with a space in its place. Only a `0` that the grammar read
/// in that way is one: in a quoted string, a comment, the body of a
/// here-document or arithmetic it reads something else, as it does for the
/// here-string `0<<<` and for the end of a word, `a0<<EOF`.
fn zero_descriptors(root: Node<'_>, s: &str) -> Vec<usize> {
    s.match_indices("0<<")
        .map(|(at, _)| at)
        .filter(|&at| {
            root.descendant_for_byte_range(at, at + 1)
                .is_some_and(|n| n.kind() == "heredoc_start" && n.start_byte() == at)
        })
        .collect()
}

/// Where a `0` stands in front of the `<<` of a here-document, told from the
/// text alone: after a blank, an operator or the start of the text, and in
/// front of a delimiter that is no number, which leaves out `0<<3` in
/// arithmetic and the here-string `0<<<`. The text may be a string, a
/// comment or the body of a here-document, so each is checked against the
/// tree once the text is parsed without it.
fn zero_candidates(s: &str) -> Vec<usize> {
    let bytes = s.as_bytes();
    s.match_indices("0<<")
        .map(|(at, _)| at)
        .filter(|&at| {
            let mut word = at + 3;
            if bytes.get(word) == Some(&b'-') {
                word += 1;
            }
            (at == 0 || b" \t\n;|&(){}<>`".contains(&bytes[at - 1]))
                && bytes
                    .get(word)
                    .is_some_and(|b| b.is_ascii_alphabetic() || b"_'\"\\".contains(b))
        })
        .collect()
}

/// The start of a here-document that an operator follows on its line, told
/// from the text alone.
struct HereStart {
    /// Where the delimiter starts.
    word: usize,
    /// Where the operator stands.
    operator: usize,
    /// Whether the operator follows a delimiter that is not quoted with no
    /// space between, as in `cat <<EOF;` and `$(cat <<EOF)`. The shell ends
    /// the delimiter at the operator. The grammar takes the operator, and
    /// every character up to the next blank, for a part of the delimiter,
    /// and so finds no closing line.
    glued: bool,
}

/// Each `HereStart` of `s`: a delimiter with one of `;&|<>)` right after it,
/// or with a `;` or a `&` after it on the line. The text may be a string, a
/// comment or the body of a here-document, so each is checked against the
/// tree.
fn here_starts(s: &str) -> Vec<HereStart> {
    let bytes = s.as_bytes();
    let mut found = Vec::new();
    for (at, _) in s.match_indices("<<") {
        // `<<<` starts a here-string.
        if (at > 0 && bytes[at - 1] == b'<') || bytes.get(at + 2) == Some(&b'<') {
            continue;
        }
        let mut word = at + 2;
        if bytes.get(word) == Some(&b'-') {
            word += 1;
        }
        while matches!(bytes.get(word), Some(b' ' | b'\t')) {
            word += 1;
        }
        let (end, quoted) = match bytes.get(word) {
            Some(&quote @ (b'\'' | b'"')) => {
                let close = bytes[word + 1..]
                    .iter()
                    .position(|&b| b == quote || b == b'\n')
                    .map(|close| word + 1 + close);
                match close {
                    Some(close) if bytes[close] == quote => (close + 1, true),
                    _ => continue,
                }
            }
            _ => {
                let mut end = word;
                while let Some(b) = bytes.get(end) {
                    if b.is_ascii_whitespace() || b"'\"\\$`;&|<>()".contains(b) {
                        break;
                    }
                    end += 1;
                }
                (end, false)
            }
        };
        if end == word {
            continue;
        }
        let mut operator = end;
        while matches!(bytes.get(operator), Some(b' ' | b'\t')) {
            operator += 1;
        }
        let glued = operator == end && !quoted;
        let follows: &[u8] = if glued { b";&|<>)" } else { b";&" };
        if bytes.get(operator).is_some_and(|b| follows.contains(b)) {
            found.push(HereStart {
                word,
                operator,
                glued,
            });
        }
    }
    found
}

/// What the grammar does not read on the line where a here-document starts,
/// as places in the text that was parsed, and how the text is respelled so
/// that the grammar reads what the shell does.
#[derive(Default)]
struct HereRepairs {
    /// Text that reads the same with spaces in its place.
    blanks: Vec<std::ops::Range<usize>>,
    /// The zeros among `blanks` that only the text shows: `zero_candidates`.
    guessed: Vec<usize>,
    /// Two neighbouring stretches that read the same the other way round:
    /// `.0..(.1)` and `.1..(.2)`.
    swaps: Vec<(usize, usize, usize)>,
    /// Where a space is missing: after the delimiter of a `HereStart` that
    /// is `glued`.
    spaces: Vec<usize>,
    /// Those of `spaces` that only the text shows.
    unsure: Vec<usize>,
    /// From a `;` or a `&` to the end of the line. It is the next command,
    /// and it is read as a line of its own.
    tails: Vec<std::ops::Range<usize>>,
    /// More such tails, which only the text shows, each with the place of
    /// the delimiter in front of it.
    tentative: Vec<(usize, std::ops::Range<usize>)>,
}

impl HereRepairs {
    fn is_empty(&self) -> bool {
        self.blanks.is_empty()
            && self.swaps.is_empty()
            && self.spaces.is_empty()
            && self.tails.is_empty()
            && self.tentative.is_empty()
    }
}

/// Whether `tail`, which runs from a `;` or a `&` to the end of a line, can be
/// taken out of the line and read as a line of its own. It cannot where it
/// closes or opens what other lines hold: a group, a substitution, a string,
/// a compound command or another here-document. A word such as `done` counts
/// where a command starts, and a bracket where the line does not close it.
fn separable(tail: &str) -> bool {
    let rest = &tail[1..];
    // Whether each `open` has its `close` after it.
    let balanced = |open: char, close: char| {
        let mut depth = 0usize;
        for c in rest.chars() {
            if c == open {
                depth += 1;
            } else if c == close {
                match depth.checked_sub(1) {
                    Some(less) => depth = less,
                    None => return false,
                }
            }
        }
        depth == 0
    };
    !rest.starts_with([';', '&', '|', '>'])
        && !rest.ends_with('\\')
        && balanced('(', ')')
        && balanced('{', '}')
        && !["<<", ";;", ";&"].iter().any(|pair| rest.contains(pair))
        && ['\'', '"', '`']
            .iter()
            .all(|&quote| rest.matches(quote).count().is_multiple_of(2))
        && !rest.split([';', '&', '|', '(', '{']).any(|command| {
            let word = command
                .trim_start()
                .split(|c: char| c.is_ascii_whitespace() || "<>)}".contains(c))
                .next();
            matches!(
                word,
                Some(
                    "if" | "then"
                        | "else"
                        | "elif"
                        | "fi"
                        | "for"
                        | "while"
                        | "until"
                        | "select"
                        | "do"
                        | "done"
                        | "case"
                        | "esac"
                        | "function"
                )
            )
        })
}

/// Whether the redirect `n` sets or closes an input: `<`, `<&` or `<&-`.
fn input_redirect(n: Node<'_>) -> bool {
    let mut cursor = n.walk();
    n.children(&mut cursor)
        .any(|part| matches!(part.kind(), "<" | "<&" | "<&-"))
}

/// The `HereRepairs` of the tree `root` of the text `s`.
///
/// A `0` in front of `<<` and an operator right after the delimiter make the
/// grammar find no closing line, so it takes the rest of the text for the
/// body. It does the same after some seventy errors in one text, and it
/// gives an error for each `;` after the start of a here-document. The first
/// here-document that the tree shows as read in that way hides every one
/// after it, and those are then told from the text alone, so that one pass
/// finds them all however many there are.
///
/// A redirect between the start of a here-document and a `|`, as in
/// `cat <<EOF 2>err.txt | bash`: the grammar reads a pipe after the start of
/// a here-document, and not one that follows a redirect there. It gives an
/// error for the `|` and takes the next stage for more targets of the
/// redirect. `2>&1` and `2>/dev/null` name no file that is written, so the
/// pipeline reads the same with spaces in their place. Any other redirect
/// that sets no input reads the same in front of the `<<`, where the grammar
/// reads it, and so it changes places with the start of the here-document.
///
/// A `;` or a `&` after a pipe on that line, as in
/// `cat <<EOF | tee log.txt; true`: the grammar gives an error for it and
/// takes the words after it for words of the last stage.
///
/// Past the deadline what the tree holds is left out, and the walk of the
/// layer records partial coverage.
fn here_repairs(root: Node<'_>, s: &str, deadline: Instant) -> HereRepairs {
    let mut found = HereRepairs::default();
    let zeros = zero_descriptors(root, s);
    found.blanks.extend(zeros.iter().map(|&at| at..at + 1));
    let swallowed = if root.has_error() {
        shown_repairs(root, s, deadline, &mut found)
    } else {
        None
    };
    // The tree of a text that ends in a here-document with no closing line
    // holds no error, so the text is searched whether or not it holds one.
    let starts = here_starts(s);
    // A delimiter that the grammar read together with the operator after it.
    let shown = |start: &HereStart| {
        start.glued
            && root
                .descendant_for_byte_range(start.word, start.word + 1)
                .is_some_and(|n| {
                    n.kind() == "heredoc_start"
                        && n.start_byte() == start.word
                        && n.end_byte() > start.operator
                })
    };
    // Where the first here-document starts that hides the ones after it.
    let Some(first) = zeros
        .first()
        .copied()
        .into_iter()
        .chain(swallowed)
        .chain(
            starts
                .iter()
                .find(|&start| shown(start))
                .map(|start| start.word),
        )
        .min()
    else {
        return found;
    };
    for at in zero_candidates(s) {
        if at > first && zeros.binary_search(&at).is_err() {
            found.blanks.push(at..at + 1);
            found.guessed.push(at);
        }
    }
    let bytes = s.as_bytes();
    for start in starts.iter().filter(|start| start.word >= first) {
        let line = s[start.operator..]
            .find('\n')
            .map_or(s.len(), |end| start.operator + end);
        if matches!(bytes[start.operator], b';' | b'&') && separable(&s[start.operator..line]) {
            found.tentative.push((start.word, start.operator..line));
        } else if start.glued {
            found.spaces.push(start.operator);
            if !shown(start) {
                found.unsure.push(start.operator);
            }
        }
    }
    found
}

/// The repairs that the tree `root` of `s` shows, added to `found`, and where
/// the first here-document starts that the grammar gave as an error with the
/// rest of the text for its body. Past the deadline what the tree holds is
/// left out.
fn shown_repairs(
    root: Node<'_>,
    s: &str,
    deadline: Instant,
    found: &mut HereRepairs,
) -> Option<usize> {
    let text = |n: Node<'_>| &s[n.byte_range()];
    let mut swallowed = None;
    let mut cursor = root.walk();
    loop {
        if Instant::now() > deadline {
            return swallowed;
        }
        let n = cursor.node();
        if n.is_error() && swallowed.is_none() {
            let mut parts = n.walk();
            let starts = n
                .child(0)
                .is_some_and(|first| matches!(first.kind(), "<<" | "<<-"));
            if starts
                && n.children(&mut parts)
                    .any(|part| part.kind() == "heredoc_body")
            {
                swallowed = Some(n.start_byte());
            }
        }
        if n.kind() == "heredoc_redirect" {
            let mut parts = n.walk();
            let body = n
                .children(&mut parts)
                .find(|part| part.kind() == "heredoc_body")
                .map_or(s.len(), |body| body.start_byte());
            // From the `;` or the `&` at `operator` to the end of the line.
            let tail = |operator: usize| {
                let line = s[..body].trim_end_matches('\n').len().max(operator);
                separable(&s[operator..line]).then_some(operator..line)
            };
            // The first redirect after the start, and whether one so far
            // sets an input.
            let (mut first, mut input) = (None, false);
            for part in n.children(&mut parts) {
                match part.kind() {
                    "heredoc_body" => break,
                    "file_redirect" => {
                        let redirect = part;
                        first.get_or_insert(redirect.start_byte());
                        input |= input_redirect(redirect);
                        let mut inner = redirect.walk();
                        // With no space in front of it, the operator is a
                        // part of the target: `2>err.txt|bash`.
                        let Some(pipe) = redirect.children(&mut inner).find_map(|part| {
                            if error_operator(part, s) {
                                return Some(part);
                            }
                            let mut joined = part.walk();
                            (part.kind() == "concatenation")
                                .then(|| {
                                    part.children(&mut joined)
                                        .find(|inner| error_operator(*inner, s))
                                })
                                .flatten()
                        }) else {
                            continue;
                        };
                        if matches!(text(pipe), ";" | "&") {
                            found.tails.extend(tail(pipe.start_byte()));
                            break;
                        }
                        let descriptor = redirect.child_by_field_name("descriptor").map(text);
                        let target = redirect.child_by_field_name("destination").map(|target| {
                            let end = target.end_byte().min(pipe.start_byte());
                            s.get(target.start_byte()..end).unwrap_or_default()
                        });
                        let to = redirect
                            .children(&mut inner)
                            .find(|p| !p.is_named() && !p.is_error())
                            .map(text);
                        if descriptor == Some("2")
                            && matches!(
                                (to, target),
                                (Some(">&"), Some("1")) | (Some(">" | ">>"), Some("/dev/null"))
                            )
                        {
                            found.blanks.push(redirect.start_byte()..pipe.start_byte());
                        } else if let Some(first) = first
                            && !input
                        {
                            found.swaps.push((n.start_byte(), first, pipe.start_byte()));
                        }
                        break;
                    }
                    // The pipe that the grammar reads there, with the stages
                    // after it.
                    "pipeline" if part.has_error() => {
                        let mut stage = part.walk();
                        let mut operator = None;
                        loop {
                            let inner = stage.node();
                            // The error is the `;` or holds it, with a word
                            // on either side: `bash;` or `; !`.
                            if inner.start_byte() < body && inner.is_error() {
                                let mut tokens = inner.walk();
                                operator = inner
                                    .children(&mut tokens)
                                    .find(|token| matches!(token.kind(), ";" | "&"))
                                    .map(|token| token.start_byte())
                                    .or_else(|| {
                                        matches!(text(inner), ";" | "&")
                                            .then_some(inner.start_byte())
                                    });
                                if operator.is_some() {
                                    break;
                                }
                            }
                            if inner.has_error() && stage.goto_first_child() {
                                continue;
                            }
                            let mut more = true;
                            while !stage.goto_next_sibling() {
                                if !stage.goto_parent() || stage.node() == part {
                                    more = false;
                                    break;
                                }
                            }
                            if !more {
                                break;
                            }
                        }
                        found.tails.extend(operator.and_then(tail));
                    }
                    _ if error_operator(part, s) => {
                        if matches!(text(part), ";" | "&") {
                            found.tails.extend(tail(part.start_byte()));
                        }
                        break;
                    }
                    _ => (),
                }
            }
        }
        // Only a part of the tree that holds an error can hold one.
        if n.has_error() && cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return swallowed;
            }
        }
    }
}

/// Whether the character at `at` is in a string, a comment or the body of a
/// here-document of the tree `root`, where the text is not shell syntax.
fn in_quoted_text(root: Node<'_>, at: usize) -> bool {
    let mut cursor = root.walk();
    loop {
        let n = cursor.node();
        if n.start_byte() > at {
            return false;
        }
        if matches!(
            n.kind(),
            "string"
                | "raw_string"
                | "ansi_c_string"
                | "translated_string"
                | "comment"
                | "heredoc_body"
        ) {
            return true;
        }
        if cursor.goto_first_child_for_byte(at).is_none() {
            return false;
        }
    }
}

/// `s` with a space put in at each place of `spaces`, a ` {` at each place of
/// `opens` and a `;` at each place of `breaks`, each in order, and where each
/// added character is in the result, in order. At one place they stand in
/// that order.
fn with_added(
    s: &str,
    spaces: &[usize],
    opens: &[usize],
    breaks: &[usize],
) -> (String, Vec<usize>) {
    let count = spaces.len() + 2 * opens.len() + breaks.len();
    let mut text = String::with_capacity(s.len() + count);
    let mut added = Vec::with_capacity(count);
    let mut lists = [(" ", spaces), (" {", opens), (";", breaks)];
    let mut from = 0;
    while let Some((what, places)) = lists
        .iter_mut()
        .filter(|(_, places)| !places.is_empty())
        .min_by_key(|(_, places)| places[0])
    {
        let at = places[0];
        *places = &places[1..];
        text.push_str(&s[from..at]);
        added.extend(text.len()..text.len() + what.len());
        text.push_str(what);
        from = at;
    }
    text.push_str(&s[from..]);
    (text, added)
}

/// `s` with a blank for each byte of the stretches in `places`, which are in
/// order, and the line of each stretch, counted from one. Every line break
/// stays, so each place in `s` is the same place on the same line there.
fn blanked(s: &str, places: &[Range<usize>]) -> Option<(String, Vec<usize>)> {
    let mut bytes = s.as_bytes().to_vec();
    // The lines are counted in one pass over the text.
    let (mut row, mut counted) = (1, 0);
    let mut rows = Vec::with_capacity(places.len());
    for place in places {
        row += bytes[counted..place.start]
            .iter()
            .filter(|b| **b == b'\n')
            .count();
        counted = place.start;
        rows.push(row);
        for byte in &mut bytes[place.clone()] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    }
    Some((String::from_utf8(bytes).ok()?, rows))
}

/// Whether the last here-document in the tree has no closing line, so that
/// its body runs to the end of the text.
fn open_here_document(root: Node<'_>) -> bool {
    let mut n = root;
    while n.kind() != "heredoc_redirect" {
        match n
            .child_count()
            .checked_sub(1)
            .and_then(|last| n.child(last))
        {
            Some(last) => n = last,
            None => return false,
        }
    }
    n.child(n.child_count() - 1)
        .is_some_and(|end| end.kind() == "heredoc_end" && end.byte_range().is_empty())
}

/// A layer as parsed. Where the grammar joined two lines, the text is parsed
/// again with a `;` at the end of the first, which is how the shell reads it.
struct Parsed {
    tree: tree_sitter::Tree,
    /// The text the tree was parsed from, when it is not the text as given.
    text: Option<String>,
    /// Where each added `;`, `{` or space is in `text`, in order.
    inserted: Vec<usize>,
    /// The first line with a `|` that was parsed as a `;`, counted from one.
    unpiped: Option<usize>,
    /// The first line that the grammar joined to the next, counted from one.
    joined: Option<usize>,
    /// The lines, counted from one, with a `!`, `time`, `coproc` or `repeat`
    /// that the tree holds spaces for: one in front of a form that the
    /// grammar does not parse behind it.
    fronts: Vec<usize>,
    /// Where each group starts, in the text as given, that `unparsed_fronts`
    /// gave a place for with such a word.
    groups: Vec<usize>,
    /// How long the text as given is. The parsed text can end in a line
    /// break that it lacks.
    len: usize,
    /// What follows a `;` or a `&` on the line where a here-document starts,
    /// in order: where it starts and ends in the text as given, and the
    /// words. It is the next command. The tree holds spaces in its place.
    apart: Vec<(usize, usize, String)>,
    /// The stretches of a line that changed places with each other, in the
    /// order they did: `.0..(.1)` now stands after `.1..(.2)`, and `.3` is
    /// where the blanks start that end the second stretch. The places are
    /// those of the text when it was changed, which is as long as the text
    /// as given.
    swaps: Vec<(usize, usize, usize, usize)>,
    /// Whether `swaps` is in the order of the text and no two of them hold
    /// the same place, so that those of a stretch are found without going
    /// through them all.
    sorted: bool,
}

impl Parsed {
    /// A place in the parsed text, as a place in the text it was respelled
    /// from, which is as long as the text as given. Where no stretch
    /// changed places that is the place in the text as given.
    fn place(&self, at: usize) -> usize {
        (at - self.inserted.partition_point(|&before| before < at)).min(self.len)
    }

    /// Those of `groups` that have no end in the tree, in order. Nothing is
    /// found when the deadline passes.
    fn open_groups(&self, deadline: Instant) -> Vec<usize> {
        if self.groups.is_empty() {
            return Vec::new();
        }
        let Some(closed) = closed_groups(self.tree.root_node(), deadline) else {
            return Vec::new();
        };
        let closed: HashSet<_> = closed.iter().map(|g| self.place(g.start)).collect();
        let mut open = self.groups.clone();
        open.retain(|at| !closed.contains(at));
        open.sort_unstable();
        open.dedup();
        open
    }

    /// The place in the text as given of the character at `at`, a place
    /// that `place` gives.
    fn given(&self, at: usize) -> usize {
        self.swaps
            .iter()
            .rev()
            .fold(at, |at, &(from, middle, to, _)| {
                if at < from || at >= to {
                    at
                } else if at < from + (to - middle) {
                    at + (middle - from)
                } else {
                    at - (to - middle)
                }
            })
    }

    /// The stretch `start..end` of the parsed text, as a stretch of the text
    /// as given: the shortest one that holds each character of it. Where
    /// two parts of a line changed places and the stretch holds some of
    /// both, that is more than the stretch.
    fn span(&self, start: usize, end: usize) -> (usize, usize) {
        let (start, end) = (self.place(start), self.place(end));
        if self.swaps.is_empty() {
            return (start, end);
        }
        if start >= end {
            let at = self.given(start);
            return (at, at);
        }
        // Where the parts of `a..b` stood in the text as given, when the
        // one swap changed places: before the stretch, in the part that now
        // stands first, in the other part, and after the stretch.
        let stood = |&(from, middle, to, _): &(usize, usize, usize, usize), a: usize, b: usize| {
            let cut = from + (to - middle);
            [
                (a, b.min(from)),
                (a.max(from) + (middle - from), b.min(cut) + (middle - from)),
                (
                    (a.max(cut) + middle).saturating_sub(to),
                    (b.min(to) + middle).saturating_sub(to),
                ),
                (a.max(to), b),
            ]
            .into_iter()
            .zip([
                a < from,
                a.max(from) < b.min(cut),
                a.max(cut) < b.min(to),
                b > to,
            ])
            .filter_map(|(part, holds)| holds.then_some(part))
        };
        let (mut low, mut high) = (start, end);
        // The swap that the end of the stretch is in, if it is in one.
        let last;
        if self.sorted {
            // No two swaps hold the same place, so one that the stretch
            // holds whole leaves its ends where they are. Only the swap that
            // holds its start and the one that holds its end move them.
            let first = self
                .swaps
                .get(self.swaps.partition_point(|swap| swap.2 <= start))
                .filter(|swap| swap.0 <= start);
            last = self
                .swaps
                .get(self.swaps.partition_point(|swap| swap.2 < end))
                .filter(|swap| swap.0 < end);
            if let Some(swap) = first {
                let parts = stood(swap, start, end.min(swap.2));
                low = parts.map(|part| part.0).min().unwrap_or(start);
            }
            if let Some(swap) = last {
                let parts = stood(swap, start.max(swap.0), end);
                high = parts.map(|part| part.1).max().unwrap_or(end);
            }
        } else {
            // Swaps of one line, undone in turn.
            let mut parts = vec![(start, end)];
            for swap in self.swaps.iter().rev() {
                parts = parts
                    .into_iter()
                    .flat_map(|(a, b)| stood(swap, a, b))
                    .collect();
            }
            low = parts.iter().map(|part| part.0).min().unwrap_or(start);
            high = parts.iter().map(|part| part.1).max().unwrap_or(end);
            last = self
                .swaps
                .iter()
                .find(|swap| swap.3 < high && high <= swap.2);
        }
        // The blanks that end the second stretch stood inside the stretch
        // in the parsed text, and stand at its end in the text as given.
        let ended = last.or_else(|| {
            let at = self.swaps.partition_point(|swap| swap.2 < high);
            self.swaps.get(at).filter(|_| self.sorted)
        });
        if let Some(swap) = ended
            && swap.3 < high
            && high <= swap.2
            && swap.3 > low
        {
            high = swap.3;
        }
        (low, high)
    }
}

/// How many `|` a text can hold and still be parsed as it is written. The
/// grammar can keep a second reading of the pipelines to the end of the text.
/// The parser then copies all that it read once for each stage, which takes
/// time and memory that grow with the square of the stages, and it does not
/// ask in between whether the deadline has passed. The stages of one line add
/// to those of the next, so all in the text are counted, wherever they are.
/// This many plain stages take up to 0.2 seconds and 170 MB. Behind a
/// here-document they can take two seconds and a gigabyte, and the parser
/// helper ends at 256 MB. A lower limit would no longer follow what is piped
/// through 4,000 stages into a shell.
const PIPE_LIMIT: usize = 4096;
/// How many `|` are left in a text that holds more than `PIPE_LIMIT`.
const PIPES_KEPT: usize = 1024;

/// `s` with a `;` for all but `PIPES_KEPT` of its `|`, and the first line that
/// has one, counted from one. `None` when `s` holds no more than `PIPE_LIMIT`.
/// Each command is still read, at the place where it is, but not what the
/// stage before a `;` hands to the one after it. The lines with the fewest `|`
/// keep theirs, so a short pipeline next to a long one is read as a whole.
fn fewer_pipes(s: &str) -> Option<(String, usize)> {
    s.match_indices('|').nth(PIPE_LIMIT)?;
    let mut bytes = s.as_bytes().to_vec();
    // Where the `|` of each line are. A line goes on after a `|` or a
    // backslash at its end, but not after one that ends a comment. `last` is
    // the last character that is not a blank or in a comment.
    let mut lines = vec![Vec::new()];
    let (mut at, mut last, mut comment) = (0, b'\n', false);
    while let Some(&byte) = bytes.get(at) {
        let next = bytes.get(at + 1);
        comment |= byte == b'#' && (at == 0 || bytes[at - 1].is_ascii_whitespace());
        if !comment && !byte.is_ascii_whitespace() {
            last = byte;
        }
        match byte {
            b'\n' => {
                comment = false;
                if last != b'|' {
                    lines.push(Vec::new());
                }
            }
            b'|' if next != Some(&b'|') => lines.last_mut()?.push(at),
            // The second `|` of a `||`, and the character after a backslash.
            b'|' => at += 1,
            b'\\' if !comment => at += 1,
            _ => (),
        }
        at += 1;
    }
    if lines.iter().map(Vec::len).sum::<usize>() <= PIPE_LIMIT {
        return None;
    }
    lines.sort_by_key(Vec::len);
    let cut = lines.concat().split_off(PIPES_KEPT);
    for &at in &cut {
        // `>|` is a redirect, and `|&` is a pipe of two characters.
        let redirect = at > 0 && bytes[at - 1] == b'>';
        bytes[at] = if redirect { b' ' } else { b';' };
        if bytes.get(at + 1) == Some(&b'&') {
            bytes[at + 1] = b' ';
        }
    }
    let first = cut.into_iter().min()?;
    let line = 1 + s[..first].matches('\n').count();
    Some((String::from_utf8(bytes).ok()?, line))
}

/// Where each word stands that a shell reads in front of a form as a whole and
/// that the grammar reads with a form that it does not parse behind it.
/// Mostly that word is `!`. The grammar takes only a command, an assignment,
/// a test or a group in parentheses after `!`. So it reads `{`, `if`, a loop's
/// first word, `case`, `select`, `function` or a second `!` as the name of a
/// command, and the words after it as that command's arguments: the `!` of
/// `! { curl … ; } | sh`. Of a row of `!`, all but the last are given, and the
/// last one is then read with what follows it. A `!` that a word follows with
/// no blank between is no `!` of a shell. None when the deadline passes; the
/// walk of the layer records that.
///
/// The `!` in front of an assignment that a redirect follows is not given,
/// though the grammar wraps the redirect around the two together (`! x=$(bash)
/// < <(curl …)`). With no `!` the grammar reads such an assignment with what
/// stands around it: it takes what follows into the assignment's command, and
/// hangs the redirect on a pipeline or a list in front. A space for that `!`
/// would change how those read. The assignment is asked what it runs with
/// that input where the tree is walked instead: see `fed_reader` and
/// `worded`. A command that follows the redirect is read as a line of its
/// own: see `after_assignment`.
///
/// The grammar joins a line that starts with `!` to an assignment with a
/// redirect on the line before, so such a `!` shows only in the tree that
/// `parse` makes once the two lines are parted.
///
/// `time`, `coproc` and zsh's `repeat` with its count stand in front of a
/// group as `!` does, and a shell runs the group behind them. To the grammar
/// each is the name of a command, and the group is its words. These are given
/// where a group in braces follows, and for no other form: see
/// `words_in_front`. So is a `!` with the name of a command joined to the `{`
/// behind it, as zsh reads one. Only the end of the group tells that it is
/// one: bash reads `time {ls` as a command and runs the next line. So these
/// are given only where a `}` that can end the group follows, with the place
/// of the `{`, for `parse` to see whether the group does end. None is given
/// where `skip` holds for that place.
///
/// The stretches are in order, and no two hold the same place. `inserted` is
/// as for `ends_word`.
fn unparsed_fronts(
    root: Node<'_>,
    s: &str,
    inserted: &[usize],
    skip: impl Fn(usize) -> bool,
    deadline: Instant,
) -> Vec<(Range<usize>, Option<usize>)> {
    let mut found = Vec::new();
    let mut nodes = vec![root];
    while let Some(n) = nodes.pop() {
        if Instant::now() > deadline {
            return Vec::new();
        }
        nodes.extend(children(n));
        let (mark, command) = match n.kind() {
            "command" => (None, n),
            "negated_command" => match (n.child(0), n.named_child(0)) {
                (Some(mark), Some(inner))
                    if mark.kind() == "!"
                        && mark.end_byte() != inner.start_byte()
                        && inner.kind() == "command" =>
                {
                    (Some(mark.byte_range()), inner)
                }
                _ => continue,
            },
            _ => continue,
        };
        let Some(name) = command.child_by_field_name("name") else {
            continue;
        };
        let front = &s[name.byte_range()];
        if mark.is_none() && !matches!(front, "time" | "coproc" | "repeat") {
            continue;
        }
        let mut cursor = command.walk();
        let mut words: Vec<_> = command.named_children(&mut cursor).collect();
        // An assignment or a redirect in front of the name leaves it no word
        // of the shell, except where a line break ends that statement: the
        // grammar joins the line after such an assignment to it, also with a
        // `;` between the two.
        let Some(at) = words.iter().position(|word| word.id() == name.id()) else {
            continue;
        };
        if at > 0
            && (mark.is_some() || !line_break(&s[words[at - 1].end_byte()..name.start_byte()]))
        {
            continue;
        }
        words.drain(..at);
        let front = match words_in_front(&words, s) {
            // The `!` alone in front of a `{` with nothing joined to it.
            Some(0) if opens_only(&s[words[0].byte_range()]) => Some((0, None)),
            Some(count) if !skip(words[count].start_byte()) => {
                Some((count, Some(words[count].start_byte())))
            }
            _ if mark.is_none() => None,
            _ => match front {
                "if" | "for" | "while" | "until" | "case" | "select" | "function" => {
                    Some((0, None))
                }
                "!" => {
                    let marks = words.iter().map(|word| &s[word.byte_range()]);
                    Some((marks.take_while(|word| *word == "!").count() - 1, None))
                }
                _ => None,
            },
        };
        if let Some((count, group)) = front {
            let words = words[..count].iter().map(Node::byte_range);
            found.extend(mark.into_iter().chain(words).map(|place| (place, group)));
        }
    }
    // The command behind a `!` is met again on its own.
    found.sort_unstable_by_key(|(place, _)| place.start);
    found.dedup();
    let mut starts: Vec<_> = found.iter().filter_map(|(_, group)| *group).collect();
    if !starts.is_empty() {
        starts.sort_unstable();
        starts.dedup();
        let ending = may_end(root, s, inserted, &starts, deadline);
        found.retain(|(_, group)| group.is_none_or(|at| ending.contains(&at)));
    }
    found
}

/// Which of the groups that start at the places `starts` of `s`, in order, a
/// later `}` can end, in no order. The grammar reads each `{` as a word, and
/// so mostly its `}`. With a `;` that `parse` added in front of it, that `}`
/// can end a group around the two instead, and behind a form such as a branch
/// it is an error. Such a `}` ends a word and stands in the same form as the
/// `{`: not in an array, a substitution or a branch behind it. Each is counted
/// for one `{`, the last one that is still open, and that can be one behind
/// those of `starts`. This is asked before a text is parsed for a group,
/// because the grammar takes long over many that have no end. Whether the
/// group does end there, only that tree tells. `inserted` is as for
/// `ends_word`. Nothing is found when more than `GROUP_DEPTH` groups are open
/// at one of `starts`, or when the deadline passes.
fn may_end(
    root: Node<'_>,
    s: &str,
    inserted: &[usize],
    starts: &[usize],
    deadline: Instant,
) -> HashSet<usize> {
    let mut found = HashSet::new();
    let starts_group = |n: Node<'_>| starts.binary_search(&n.start_byte()).is_ok();
    // The groups that are open, by the form that they stand in: the place for
    // one of `starts`, and none for another one behind it.
    let mut open = HashMap::<Option<usize>, Vec<Option<usize>>>::new();
    let mut cursor = root.walk();
    // The nodes from the root down to the one above the node at hand.
    let mut above = Vec::<Node<'_>>::new();
    // How many groups are open: those of `open`, and those above the node.
    let mut depth = 0_usize;
    let mut redirects = HashMap::new();
    loop {
        if depth > GROUP_DEPTH && starts_group(cursor.node()) || Instant::now() > deadline {
            return HashSet::new();
        }
        let n = cursor.node();
        let form = || {
            let through = |kind| in_statement(kind) || matches!(kind, "program" | "ERROR");
            let form = above.iter().rev().find(|n| !through(n.kind()));
            form.map(Node::id)
        };
        let word = above.last();
        let count = |brace: char| s[n.byte_range()].matches(brace).count();
        // How many groups end at this node.
        let ends = match n.kind() {
            // The `{` of groups that start together are one word.
            "word" if starts_group(n) => {
                let open = open.entry(form()).or_default();
                let more = count('{').saturating_sub(1);
                open.push(Some(n.start_byte()));
                open.extend(std::iter::repeat_n(None, more));
                depth += 1 + more;
                0
            }
            _ if open.is_empty() => 0,
            // A group with no end in the tree.
            "{" if word.is_some_and(|n| !(n.kind() == "compound_statement" && closed(*n))) => {
                open.entry(form()).or_default().push(None);
                depth += 1;
                0
            }
            // The `}` of groups that end together are one word too.
            "word"
                if s[n.byte_range()].split_whitespace().all(|part| part == "}")
                    && ends_word(n, word, s, inserted, word.is_some_and(|n| starts_group(*n)))
                    && ends_command(
                        n,
                        above.iter().rev().copied(),
                        s,
                        inserted,
                        &mut redirects,
                    ) =>
            {
                count('}')
            }
            "}" if word.is_some_and(|n| n.kind() == "ERROR")
                || (n.start_byte().checked_sub(1))
                    .is_some_and(|at| inserted.binary_search(&at).is_ok()) =>
            {
                1
            }
            // Behind a group, a branch, a loop or a here-document the grammar
            // takes no word, and leaves the `}` out of the tree.
            "ERROR" if n.child_count() == 0 => count('}'),
            _ => 0,
        };
        if ends > 0
            && let Some(open) = open.get_mut(&form())
        {
            let left = open.len().saturating_sub(ends);
            depth -= open.len() - left;
            found.extend(open.drain(left..).flatten());
        }
        let is_group = |n: Node<'_>| n.kind() == "compound_statement" && closed(n);
        if cursor.goto_first_child() {
            depth += usize::from(is_group(n));
            above.push(n);
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return found;
            }
            depth -= usize::from(above.pop().is_some_and(is_group));
        }
    }
}

/// Whether `s` may hold a word that `unparsed_fronts` gives.
fn may_hold_front(s: &str) -> bool {
    let spaced = |word: &str| {
        s.match_indices(word)
            .any(|(at, _)| s[at + word.len()..].starts_with([' ', '\t']))
    };
    spaced("!") || s.contains('{') && ["time", "coproc", "repeat"].into_iter().any(spaced)
}

/// How many of the first words of a command are words of the shell that stand
/// in front of a group in braces: `!`, `time`, `coproc`, and `repeat` with its
/// count, in any order. `None` when no group follows them. A count that runs
/// a command is not taken for one, since the command would not be read.
fn words_in_front(words: &[Node<'_>], s: &str) -> Option<usize> {
    let mut at = 0;
    loop {
        match &s[words.get(at)?.byte_range()] {
            "!" | "time" | "coproc" => at += 1,
            "repeat"
                if words
                    .get(at + 1)
                    .is_some_and(|count| !runs_commands(*count)) =>
            {
                at += 2
            }
            word => return opens_group(word).then_some(at),
        }
    }
}

/// Whether the word `n` holds a substitution, whose commands a shell runs.
fn runs_commands(n: Node<'_>) -> bool {
    let mut nodes = vec![n];
    while let Some(n) = nodes.pop() {
        if matches!(n.kind(), "command_substitution" | "process_substitution") {
            return true;
        }
        nodes.extend(children(n));
    }
    false
}

/// Whether the word `word` starts a group in braces where a command can start:
/// a `{`, or for zsh one with the name of the command joined to it. The braces
/// of groups that start together are one word to the grammar: the `{ {` of
/// `! { { curl …; }; } | sh`. A word that bash expands, as `{a,b}` or `{1..3}`,
/// starts none, and neither does `{}`.
fn opens_group(word: &str) -> bool {
    let name = behind_braces(word);
    let expands = name.contains('}') && (name.contains(',') || name.contains(".."));
    word.starts_with('{') && name != "}" && !expands
}

/// Whether the word `word` is the `{` of a group, or of groups that start
/// together, with no name joined to it.
fn opens_only(word: &str) -> bool {
    word.starts_with('{') && behind_braces(word).is_empty()
}

/// What stands in `word` behind the braces that it starts with.
fn behind_braces(word: &str) -> &str {
    word.trim_start_matches(|c: char| c == '{' || c.is_ascii_whitespace())
}

/// Parse a layer. `None` when the parser gives no tree, as it does when the
/// deadline passes.
///
/// A word such as `time` is read as spaces in front of a group, and what
/// looks like a group can have no end: bash reads `time {ls` as a command and
/// runs the next line. The text is then parsed again with that word as it is
/// written, unless `REPAIR_RESERVE` of the scan's time is all that is left.
fn parse(s: &str, deadline: Instant) -> Option<Parsed> {
    let parsed = parse_with(s, &[], deadline)?;
    let until = deadline.checked_sub(REPAIR_RESERVE);
    let open = until.map_or_else(Vec::new, |until| parsed.open_groups(until));
    if open.is_empty() {
        return Some(parsed);
    }
    parse_with(s, &open, deadline).or(Some(parsed))
}

/// As `parse`, where no word is taken for one in front of a group that starts
/// at a place of `open`, which are in order.
fn parse_with(s: &str, open: &[usize], deadline: Instant) -> Option<Parsed> {
    let (fewer, unpiped) = fewer_pipes(s).unzip();
    let s = fewer.as_deref().unwrap_or(s);
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .ok()?;
    // The tree of `text`, or `None` when it is not parsed by `until`.
    let mut tree_until = |text: &str, until: Instant| {
        let mut expired = |_: &tree_sitter::ParseState| Instant::now() > until;
        parser.parse_with_options(
            &mut |i, _| &text.as_bytes()[i..],
            None,
            Some(ParseOptions::new().progress_callback(&mut expired)),
        )
    };
    let mut parsed = Parsed {
        tree: tree_until(s, deadline)?,
        text: fewer.clone(),
        inserted: Vec::new(),
        unpiped,
        joined: None,
        fronts: Vec::new(),
        groups: Vec::new(),
        len: s.len(),
        apart: Vec::new(),
        swaps: Vec::new(),
        sorted: false,
    };
    // The same text with a space for each `!` that stands in front of a form
    // that the grammar does not parse behind one, and for each `time`,
    // `coproc` and `repeat` in front of a group: see `unparsed_fronts`. The
    // shell runs that form as it runs it with no such word, and only turns
    // its status around, times it, runs it on the side or runs it again, so
    // the form is read as it is written. The text stays as long as it was, so
    // every place in it is the same place there. A form inside another one
    // shows only once the outer one is parsed, so a later pass finds it. A
    // pass that is not parsed before the deadline changes nothing.
    let mut plain = None::<String>;
    if may_hold_front(s) {
        for _ in 0..FRONT_REPAIRS {
            let text = plain.as_deref().unwrap_or(s);
            let skip = |at: usize| open.binary_search(&at).is_ok();
            let found = unparsed_fronts(parsed.tree.root_node(), text, &[], skip, deadline);
            if found.is_empty() {
                break;
            }
            let (places, groups): (Vec<_>, Vec<_>) = found.into_iter().unzip();
            let Some((next, rows)) = blanked(text, &places) else {
                break;
            };
            let Some(tree) = tree_until(&next, deadline) else {
                break;
            };
            parsed.tree = tree;
            parsed.text = Some(next.clone());
            parsed.fronts.extend(rows);
            parsed.groups.extend(groups.into_iter().flatten());
            plain = Some(next);
        }
        parsed.fronts.sort_unstable();
        parsed.fronts.dedup();
    }
    let s = plain.as_deref().unwrap_or(s);
    // The same text with a space in front of each backslash that starts a
    // line, where the grammar read the line break and the backslash as one
    // word: see `broken_words`. This comes before a here-document is looked
    // for, since the first line of one can be such a line. `spaces` holds
    // the places in the text where the parsed text has a space more, in
    // order. A text that is not parsed before the deadline changes nothing.
    let mut spaces = Vec::<usize>::new();
    if s.contains("\n\\") {
        let broken = broken_words(parsed.tree.root_node(), s, deadline);
        if !broken.is_empty() {
            let (text, inserted) = with_added(s, &broken, &[], &[]);
            if let Some(tree) = tree_until(&text, deadline) {
                parsed.tree = tree;
                parsed.inserted = inserted;
                parsed.text = Some(text);
                spaces = broken;
            }
        }
    }
    // A here-document with no closing line runs to the end of the text. The
    // grammar reads its body when the text ends in a line break. Without
    // one it reads the last line as words and gives an error, so the text is
    // parsed with the line break added, and that tree is kept where it ends
    // in such a here-document. Every place in the text as given stays where
    // it is.
    let mut respelled = None::<String>;
    if !s.ends_with('\n') && s.contains("<<") && parsed.tree.root_node().has_error() {
        let text = format!("{s}\n");
        let (spaced, inserted) = with_added(&text, &spaces, &[], &[]);
        let tree = tree_until(&spaced, deadline)?;
        if open_here_document(tree.root_node()) {
            parsed.tree = tree;
            parsed.inserted = inserted;
            parsed.text = Some(spaced);
            respelled = Some(text);
        }
    }
    let s = respelled.as_deref().unwrap_or(s);
    // The same text, respelled where the grammar does not read the line
    // where a here-document starts: see `here_repairs`. `respelled` is as
    // long as the text was, so every place in it is the same place there,
    // and `spaces` gains the places in it where the parsed text has a space
    // more. A repair can show what the grammar did not read before, so a
    // later pass finds that. What the last pass leaves is read as the
    // grammar reads it.
    let mut respelled = None::<String>;
    if s.contains("<<") {
        // The grammar gives up on a text after some seventy errors, and takes
        // the rest of it for one. So a pass repairs that many of the lines
        // that only the tree shows, and a text with more of them takes more
        // passes: `LINE_REPAIRS` of them, and more while they have parsed
        // less than `REPAIR_BUDGET` bytes. They end when `REPAIR_RESERVE` of
        // the scan's time is left, and a pass that is not parsed by then
        // changes nothing.
        let until = deadline.checked_sub(REPAIR_RESERVE);
        let (mut passes, mut budget) = (0, REPAIR_BUDGET);
        while let Some(until) = until
            && (passes < LINE_REPAIRS || budget > 0)
            && Instant::now() <= until
        {
            let base = respelled.as_deref().unwrap_or(s);
            let text = parsed.text.as_deref().unwrap_or(base);
            passes += 1;
            budget = budget.saturating_sub(text.len().max(1));
            let found = here_repairs(parsed.tree.root_node(), text, until);
            if found.is_empty() {
                break;
            }
            // What this pass adds, which is kept when its text is parsed:
            // the spaces with those of the passes before, the lines to read
            // apart and the stretches that changed places.
            let mut placed = spaces.clone();
            let (mut apart, mut swaps) = (Vec::new(), Vec::new());
            let mut bytes = base.as_bytes().to_vec();
            // The words after the `;` or the `&` at `from`, which is one
            // byte, with their places in the text as given.
            let line_after = |parsed: &Parsed, from: usize, to: usize| {
                let rest = base.get(from + 1..to)?;
                let line = rest.trim();
                let start = from + 1 + (rest.len() - rest.trim_start().len());
                (!line.is_empty()).then(|| {
                    (
                        parsed.given(start),
                        parsed.given(start + line.len() - 1) + 1,
                        line.to_owned(),
                    )
                })
            };
            for tail in &found.tails {
                let (from, to) = (parsed.place(tail.start), parsed.place(tail.end));
                apart.extend(line_after(&parsed, from, to));
                bytes[from..to].fill(b' ');
            }
            // Those that only the text shows: where the delimiter is, and
            // the tail.
            let mut tentative = Vec::new();
            for (word, tail) in &found.tentative {
                let (from, to) = (parsed.place(tail.start), parsed.place(tail.end));
                if bytes[from] != b' ' {
                    bytes[from..to].fill(b' ');
                    tentative.push((parsed.place(*word), from, to));
                }
            }
            for blank in &found.blanks {
                bytes[parsed.place(blank.start)..parsed.place(blank.end)].fill(b' ');
            }
            placed.extend(found.spaces.iter().map(|&at| parsed.place(at)));
            placed.sort_unstable();
            // The spaces that the swaps add, in the order of the text.
            let mut added = Vec::<usize>::new();
            let mut moves: Vec<_> = found
                .swaps
                .iter()
                .map(|&(from, middle, to)| {
                    (parsed.place(from), parsed.place(middle), parsed.place(to))
                })
                .collect();
            moves.sort_unstable();
            for (from, middle, to) in moves {
                // Only on one line, so that no line starts in another place.
                if bytes[from..to].contains(&b'\n') {
                    continue;
                }
                // Where the blanks in front of the pipe start. They change
                // places with the redirect, and then stand between it and
                // the `<<`.
                let mut blank = to;
                while blank > middle + 1
                    && matches!(bytes[blank - 1], b' ' | b'\t')
                    && bytes[blank - 2] != b'\\'
                {
                    blank -= 1;
                }
                swaps.push((from, middle, to, blank));
                bytes[from..to].rotate_left(middle - from);
                // A space stays behind the character that it follows. Those
                // of the stretch are found in the two lists, which are in
                // the order of the text.
                let moved = |space: &mut usize| {
                    *space = if *space <= middle {
                        *space + (to - middle)
                    } else {
                        *space - (middle - from)
                    };
                };
                let first = placed.partition_point(|&space| space <= from);
                let last = placed.partition_point(|&space| space <= to);
                placed[first..last].iter_mut().for_each(moved);
                placed[first..last].sort_unstable();
                added
                    .iter_mut()
                    .rev()
                    .take_while(|space| **space > from)
                    .filter(|space| **space <= to)
                    .for_each(moved);
                // The redirect now ends where the `<<` starts. A number at
                // its end would name the descriptor of the here-document,
                // as in `2>&1<<EOF`.
                let start = from + (to - middle);
                if start > from && !bytes[start - 1].is_ascii_whitespace() {
                    added.push(start);
                }
            }
            placed.extend(added);
            placed.sort_unstable();
            placed.dedup();
            let guessed: Vec<_> = found.guessed.iter().map(|&at| parsed.place(at)).collect();
            let unsure: Vec<_> = found.unsure.iter().map(|&at| parsed.place(at)).collect();
            let Ok(mut next) = String::from_utf8(bytes) else {
                break;
            };
            let (mut text, mut inserted) = with_added(&next, &placed, &[], &[]);
            let Some(mut tree) = tree_until(&text, until) else {
                break;
            };
            // What was told from the text alone is a repair only where the
            // grammar now reads shell syntax. A `0` is put back in a string,
            // a comment, the body of a here-document and arithmetic, a
            // space is taken out of the first three, and a tail is put back
            // where the grammar reads no here-document in front of it.
            let root = tree.root_node();
            let mut undone = false;
            for at in guessed {
                let now = at + placed.partition_point(|&space| space <= at);
                let reads = root
                    .descendant_for_byte_range(now + 1, now + 3)
                    .is_some_and(|n| {
                        matches!(n.kind(), "<<" | "<<-")
                            && n.parent().is_none_or(|p| p.kind() != "binary_expression")
                    });
                if !reads {
                    next.replace_range(at..at + 1, "0");
                    undone = true;
                }
            }
            for (word, from, to) in tentative {
                let now = word + placed.partition_point(|&space| space <= word);
                let reads = root
                    .descendant_for_byte_range(now, now + 1)
                    .is_some_and(|n| n.kind() == "heredoc_start" && n.start_byte() == now);
                if reads {
                    apart.extend(line_after(&parsed, from, to));
                } else {
                    next.replace_range(from..to, &base[from..to]);
                    undone = true;
                }
            }
            let mut dropped = Vec::new();
            for at in unsure {
                // The character in front of the space, in the parsed text.
                let now = at + placed.partition_point(|&space| space < at);
                if now > 0 && in_quoted_text(root, now - 1) {
                    dropped.push(at);
                }
            }
            if !dropped.is_empty() {
                placed.retain(|space| dropped.binary_search(space).is_err());
                undone = true;
            }
            if undone {
                (text, inserted) = with_added(&next, &placed, &[], &[]);
                tree = match tree_until(&text, until) {
                    Some(tree) => tree,
                    None => break,
                };
            }
            // A pass that undid all it tried would find the same again.
            let changed = next != base || placed != spaces || !apart.is_empty();
            parsed.tree = tree;
            parsed.inserted = inserted;
            parsed.text = Some(text);
            parsed.apart.extend(apart);
            parsed.swaps.extend(swaps);
            spaces = placed;
            respelled = Some(next);
            if !changed {
                break;
            }
        }
        parsed.apart.sort_unstable();
        // Swaps on different lines hold no place in common, and the order in
        // which they are undone makes no difference.
        let mut swaps = parsed.swaps.clone();
        swaps.sort_unstable();
        if swaps.windows(2).all(|pair| pair[0].2 <= pair[1].0) {
            (parsed.swaps, parsed.sorted) = (swaps, true);
        }
    }
    let s = respelled.as_deref().unwrap_or(s);
    // Two repairs take turns from here on, since each can show what the
    // other one mends: a `;` where zsh ends a group, and one where the
    // grammar joined lines. `closes` and `breaks` hold their places in the
    // text as given, in order.
    let lines = s.contains('\n');
    // Not the `{` of `${x}` alone, which opens no group.
    let braces = s.contains('}') && s.match_indices('{').any(|(at, _)| !s[..at].ends_with('$'));
    if !lines && !braces {
        return Some(parsed);
    }
    let backslashes = s.contains("\n\\");
    let (mut closes, mut breaks) = (Vec::<usize>::new(), Vec::<usize>::new());
    // Where zsh ends a group before the grammar does, as in `{ curl …}; } |
    // sh`, each shell reads a group of its own: bash the longer one. The
    // text then gets a ` {` behind the `{`, which goes with the `;` in front
    // of the `}`, and holds both groups, one inside the other: `{ { curl …;};
    // } | sh`. Each pair is the place of the one and of the other.
    let mut nested = Vec::<(usize, usize)>::new();
    let opens = |pairs: &[(usize, usize)]| pairs.iter().map(|(at, _)| *at).collect::<Vec<_>>();
    let both = |one: &[usize], other: &[usize]| {
        let mut all = [one, other].concat();
        all.sort_unstable();
        all.dedup();
        all
    };
    // The same text with spaces for each `!`, or other word that
    // `unparsed_fronts` gives, that only a tree with the lines parted shows,
    // and how many passes found one. Where the grammar joins a line that
    // starts with `!` to the line before, the `!` is a word of that line's
    // command, and the form behind it is words too: `x=1 < /dev/null` and
    // then `! { … }`. The pass over the first tree, above, has no `!` to find
    // there. With a `;` between the lines the `!` stands in front of a form
    // that the grammar does not parse behind one, and is taken as a space, as
    // it is in a text that the grammar parted itself.
    let mut unmarked = None::<String>;
    let mut front_passes = 0;
    let fronts = may_hold_front(s);
    // Each of these passes parses the whole text once more, which takes time
    // that the walk of the layer then lacks. So together they parse no more
    // than `REPAIR_BUDGET` bytes, which is one pass over a long text and
    // `FRONT_REPAIRS` of them over a short one, and none starts or ends after
    // `REPAIR_RESERVE` of the scan's time is all that is left. A `!` that
    // they leave is read as the grammar reads it.
    let until = deadline.checked_sub(REPAIR_RESERVE);
    let mut budget = REPAIR_BUDGET;
    for pass in 0..=LINE_REPAIRS {
        let mut repaired = false;
        // The same text with a `;` in front of each `}` where zsh ends a
        // group and the grammar reads on: see `group_ends`. `{name …}` is
        // then read as `{ name …; }` is. A `;` stays only where the grammar
        // ends a group at its `}` once it is there. The others are taken
        // out and the text is parsed again, so a `}` that ends no group
        // reads as it did. A group can show only once the one around it or
        // in front of it is closed, so a later pass finds it. This ends
        // when `REPAIR_RESERVE` of the scan's time is left, and a text that
        // is not parsed by then changes nothing.
        if braces && let Some(until) = until {
            let text = parsed.text.as_deref().unwrap_or(s);
            let found = group_ends(&parsed, text, &nested, until);
            let mut pairs = [nested.as_slice(), &found.early].concat();
            pairs.sort_unstable();
            let early: Vec<_> = found.early.iter().map(|(_, end)| *end).collect();
            let mut tried = both(&closes, &both(&found.open, &early));
            for _ in 0..LINE_REPAIRS {
                if tried == closes {
                    break;
                }
                let added = both(&breaks, &tried);
                let opened = opens(&pairs);
                let base = unmarked.as_deref().unwrap_or(s);
                let (text, inserted) = with_added(base, &spaces, &opened, &added);
                let Some(tree) = tree_until(&text, until) else {
                    break;
                };
                let Some(groups) = closed_groups(tree.root_node(), until) else {
                    break;
                };
                let mut ends: Vec<_> = groups.iter().map(|group| group.end - 1).collect();
                ends.sort_unstable();
                // Where the `}` at a place of the text is in the parsed one.
                let now = |at: usize| {
                    at + spaces.partition_point(|&space| space <= at)
                        + 2 * opened.partition_point(|&open| open <= at)
                        + added.partition_point(|&end| end <= at)
                };
                let closing: Vec<_> = tried
                    .iter()
                    .copied()
                    .filter(|&at| ends.binary_search(&now(at)).is_ok())
                    .collect();
                if closing.len() == tried.len() {
                    // A line where a here-document starts was respelled
                    // above, in the tree as it was then. One that shows
                    // only with the group closed is not, and its words
                    // would be read as the grammar hangs them. The text is
                    // then read as it was.
                    if s.contains("<<") && !here_repairs(tree.root_node(), &text, until).is_empty()
                    {
                        break;
                    }
                    parsed.tree = tree;
                    parsed.inserted = inserted;
                    parsed.text = Some(text);
                    closes = closing;
                    nested = pairs;
                    repaired = true;
                    break;
                }
                pairs.retain(|(_, end)| closing.binary_search(end).is_ok());
                tried = closing;
            }
        }
        // Where the grammar joined lines. A repair can show a line that
        // starts with a backslash and that the grammar joins to the line
        // before: see `broken_words`. That takes a space, and the line is
        // then read as it is written, so it is not counted as a line that
        // the grammar joined.
        if lines {
            let text = parsed.text.as_deref().unwrap_or(s);
            let root = parsed.tree.root_node();
            // Past the deadline, the walk of the layer records partial
            // coverage.
            let Some(joined) = joined_lines(root, text, deadline) else {
                break;
            };
            let broken = if backslashes {
                broken_words(root, text, deadline)
            } else {
                Vec::new()
            };
            if let Some(&first) = joined.first() {
                parsed
                    .joined
                    .get_or_insert(1 + text[..first].matches('\n').count());
            }
            let known = (breaks.len(), spaces.len());
            breaks.extend(joined.into_iter().map(|at| parsed.place(at)));
            breaks.sort_unstable();
            breaks.dedup();
            spaces.extend(broken.into_iter().map(|at| parsed.place(at)));
            spaces.sort_unstable();
            spaces.dedup();
            // A last pass that finds more leaves the tree as it is.
            if pass < LINE_REPAIRS && (breaks.len(), spaces.len()) != known {
                let added = both(&breaks, &closes);
                let opened = opens(&nested);
                let base = unmarked.as_deref().unwrap_or(s);
                let (text, inserted) = with_added(base, &spaces, &opened, &added);
                parsed.inserted = inserted;
                parsed.tree = tree_until(&text, deadline)?;
                parsed.text = Some(text);
                repaired = true;
                // A form inside another one shows only once the outer one is
                // parsed, so this many are followed in all, as they are
                // above. A pass that is not parsed in time changes nothing.
                while let Some(until) = until
                    && fronts
                    && front_passes < FRONT_REPAIRS
                    && Instant::now() <= until
                {
                    let text = parsed.text.as_deref().unwrap_or(s);
                    if budget < text.len() {
                        break;
                    }
                    let skip = |at: usize| open.binary_search(&parsed.place(at)).is_ok();
                    let root = parsed.tree.root_node();
                    let found = unparsed_fronts(root, text, &parsed.inserted, skip, until);
                    if found.is_empty() {
                        break;
                    }
                    // Each as a stretch of the text that the `;` were added
                    // to.
                    let (places, groups): (Vec<_>, Vec<_>) = found
                        .into_iter()
                        .map(|(place, group)| {
                            (
                                parsed.place(place.start)..parsed.place(place.end),
                                group.map(|at| parsed.place(at)),
                            )
                        })
                        .unzip();
                    front_passes += 1;
                    budget -= text.len();
                    let base = unmarked.as_deref().unwrap_or(s);
                    let Some((next, rows)) = blanked(base, &places) else {
                        break;
                    };
                    let (text, inserted) = with_added(&next, &spaces, &opened, &added);
                    let Some(tree) = tree_until(&text, until) else {
                        break;
                    };
                    parsed.tree = tree;
                    parsed.inserted = inserted;
                    parsed.text = Some(text);
                    parsed.fronts.extend(rows);
                    parsed.groups.extend(groups.into_iter().flatten());
                    unmarked = Some(next);
                }
            }
        }
        // Give up when a pass finds nothing new. The tree stays as it is.
        if !repaired {
            break;
        }
    }
    if front_passes > 0 {
        parsed.fronts.sort_unstable();
        parsed.fronts.dedup();
    }
    Some(parsed)
}

/// Whether the word `word`, which a shell is given as its code and `literal`
/// does not read, holds that code as text. What a `$'…'` or `$"…"` part stands
/// for is not what its quotes enclose. A word that is one expansion or
/// substitution holds no code: the outer shell puts it there, and what that
/// runs is read where it stands.
fn written_code(word: Node<'_>) -> bool {
    let spelled = |part: Node<'_>| matches!(part.kind(), "ansi_c_string" | "translated_string");
    let expansion = |part: Node<'_>| {
        matches!(
            part.kind(),
            "simple_expansion" | "expansion" | "command_substitution"
        )
    };
    let quoted_alone = word.kind() == "string"
        && word.named_child_count() == 1
        && word.named_child(0).is_some_and(|part| {
            expansion(part)
                && part.start_byte() == word.start_byte() + 1
                && part.end_byte() + 1 == word.end_byte()
        });
    !quoted_alone && !expansion(word) && !spelled(word) && !children(word).any(spelled)
}

fn literal(s: &str) -> Option<&str> {
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') && !s[1..s.len() - 1].contains('\'')
    {
        return Some(&s[1..s.len() - 1]);
    }
    let value = s
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .unwrap_or(s);
    (!value.contains(['$', '\\', '\u{60}', '"', '\'', '*', '?', '[', '{', '}'])).then_some(value)
}
fn shell(name: &str) -> bool {
    matches!(name, "sh" | "bash" | "zsh" | "dash" | "ksh") || other_grammar(name)
}
/// Shells whose grammar is not the one that Yopo reads. They are linked as
/// the others are, and their text is read as shell text, but what is read of
/// it is a part: a word may mean something else to them.
fn other_grammar(name: &str) -> bool {
    matches!(name, "csh" | "tcsh" | "fish")
}
/// Commands that run the command named after them.
fn wrapper(name: &str) -> bool {
    matches!(name, "sudo" | "doas" | "env" | "command" | "exec" | "nohup")
        || prefix(name)
        || sets_run(name)
}
/// Whether `word` is an option that makes `command` say what a name stands
/// for and run nothing: `-v` or `-V`, alone or in a cluster such as `-pv`.
fn only_describes(wrapper: &str, word: &str) -> bool {
    wrapper == "command"
        && !word.starts_with("--")
        && word
            .strip_prefix('-')
            .is_some_and(|cluster| cluster.contains(['v', 'V']))
}
/// The text of `word` without its quotes and backslashes where it is written
/// out, and as it is written otherwise. A wrapper's option keeps its meaning
/// in quotes, as in `sudo '-E' bash`.
fn folded(word: &str) -> std::borrow::Cow<'_, str> {
    command_name(word).map_or(std::borrow::Cow::Borrowed(word), std::borrow::Cow::Owned)
}
/// The shell's own words in front of a command: zsh's `noglob` and `nocorrect`,
/// and `builtin`, which runs a command that the shell has built in. They take
/// no options, so the word after one is the command.
fn prefix(name: &str) -> bool {
    matches!(name, "noglob" | "nocorrect" | "builtin")
}
/// Wrappers that also set how the command runs: a time limit, a priority, an
/// architecture, whether the Mac may sleep, arguments read from standard
/// input, how its streams are buffered, a session of its own, another root
/// folder, or a terminal, which may be recorded. Yopo does not describe that,
/// so the command keeps partial coverage.
fn sets_run(name: &str) -> bool {
    matches!(
        name,
        "timeout"
            | "time"
            | "nice"
            | "caffeinate"
            | "arch"
            | "xargs"
            | "stdbuf"
            | "setsid"
            | "script"
            | "ionice"
            | "chroot"
            | "unbuffer"
    )
}
/// How many words a wrapper takes after its options and before the command it
/// runs: the duration of `timeout`, the file that `script` records to, and the
/// new root of `chroot`.
fn wrapper_operands(name: &str) -> usize {
    usize::from(matches!(name, "timeout" | "script" | "chroot"))
}
/// How many words a wrapper's own setting takes up: one for an option or a
/// `NAME=value` (`sudo -E`, `env X=1`), two for an option with a separate value
/// (`sudo -u root`), none when the word is the command to run. The tables hold
/// what the manual pages on macOS document. `ionice` and `unbuffer` are not
/// part of macOS, and `chroot` has long options only on Linux: theirs hold what
/// the pages of util-linux, expect and GNU document.
fn wrapper_setting(wrapper: &str, word: &str) -> usize {
    // The callers take the quotes off a word that is written out. One with a
    // value that exists only at run time comes as it is, and how it starts
    // still tells an option or a setting from a command, as in
    // `env "PATH=$HOME/bin"`. A first word is the name of what runs.
    let unquoted =
        (!wrapper.is_empty() && command_name(word).is_none()).then(|| rules::path_text(word));
    let word = unquoted.as_deref().unwrap_or(word);
    // The options of `arch` are whole words, and an architecture is one too.
    if wrapper == "arch" {
        return match word {
            "-arch" | "-d" | "-e" => 2,
            "-32" | "-64" | "-c" | "-h" | "-i386" | "-x86_64" | "-x86_64h" | "-arm64"
            | "-arm64e" => 1,
            _ if word.starts_with('-') => usize::MAX,
            _ => 0,
        };
    }
    let (short, long) = valued_options(wrapper);
    let valued = match word.strip_prefix('-') {
        Some(_) if word.starts_with("--") => long.contains(&word),
        Some(cluster) => {
            !cluster.is_empty()
                && cluster.find(|c| short.contains(c)) == cluster.len().checked_sub(1)
        }
        None => false,
    };
    // Unknown options may take a separate value. Do not mistake that value
    // for the wrapped command; the caller records partial coverage instead.
    let unknown = if let Some(long_word) = word.strip_prefix("--") {
        !long_word.is_empty()
            && !long.iter().any(|known| {
                word == *known
                    || word
                        .strip_prefix(known)
                        .is_some_and(|suffix| suffix.starts_with('='))
            })
            && !(wrapper == "sudo" && word.starts_with("--preserve-env="))
            && !matches!(
                (wrapper, word),
                (
                    "sudo",
                    "--preserve-env"
                        | "--non-interactive"
                        | "--login"
                        | "--shell"
                        | "--background"
                        | "--stdin"
                        | "--reset-timestamp"
                        | "--validate"
                        | "--version"
                        | "--help"
                ) | (
                    "env",
                    "--ignore-environment" | "--null" | "--help" | "--version"
                ) | (
                    "timeout",
                    "--foreground" | "--preserve-status" | "--verbose"
                ) | ("setsid", "--ctty" | "--fork" | "--wait")
                    | ("ionice", "--ignore")
                    | ("chroot", "--skip-chdir")
            )
    } else if let Some(cluster) = word.strip_prefix('-') {
        let known = match wrapper {
            "sudo" => "ABEHKnPSVbklmnsviughpCDRTUrt",
            "env" => "i0vuCP",
            "command" => "pVv",
            "exec" => "cla",
            "nohup" => "",
            "timeout" => "fpvks",
            "time" => "alhpo",
            // `-5` is the older way to write `-n 5`.
            "nice" => "n0123456789",
            "caffeinate" => "dimsutw",
            "xargs" => "0oprtxEIJLnPRSs",
            "stdbuf" => "eio",
            "setsid" => "cfw",
            "script" => "adeFkpqrtT",
            "doas" => "LnsaCu",
            "ionice" => "cnpt",
            "chroot" => "Ggu",
            "unbuffer" => "p",
            _ => "",
        };
        cluster
            .chars()
            .take_while(|c| !short.contains(*c))
            .any(|c| !known.contains(c))
    } else {
        false
    };
    // `env` takes any word with a `=` as a setting; the others want a name.
    let assignment = word.split_once('=').is_some_and(|(name, _)| {
        wrapper == "env"
            || !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    });
    match () {
        _ if unknown && !wrapper.is_empty() => usize::MAX,
        _ if valued => 2,
        _ if word.starts_with('-') || assignment => 1,
        _ => 0,
    }
}
/// Whether `n` is a `;`, a `&` or a `|` that the grammar read as an error.
/// It does so on the line where a here-document starts: after a `;` or a `&`
/// that words follow, and after a redirect that a `|` or a `;` follows. The
/// shell ends the command there, or pipes it on, and reads the words after it
/// as the next command.
fn error_operator(n: Node<'_>, s: &str) -> bool {
    n.is_error() && matches!(&s[n.byte_range()], ";" | "&" | "|" | "|&")
}
/// The `error_operator` among the words after the start of the here-document
/// `n`, on the here-document itself or on a redirect that is written there.
fn here_operator<'t>(n: Node<'t>, s: &str) -> Option<Node<'t>> {
    let mut cursor = n.walk();
    for part in n.children(&mut cursor) {
        match part.kind() {
            "heredoc_body" => break,
            "file_redirect" => {
                let mut inner = part.walk();
                let found = part.children(&mut inner).find(|p| error_operator(*p, s));
                if found.is_some() {
                    return found;
                }
            }
            _ if error_operator(part, s) => return Some(part),
            _ => (),
        }
    }
    None
}
/// The short options of a wrapper that take a value, and the long forms that
/// take one as a separate word. Short options can be bundled (`-Eu root`); a
/// value can also be attached (`-uroot`), which is then a single word.
fn valued_options(wrapper: &str) -> (&'static str, &'static [&'static str]) {
    match wrapper {
        "sudo" => (
            "ughpCDRTUrt",
            &[
                "--user",
                "--group",
                "--host",
                "--prompt",
                "--close-from",
                "--chdir",
                "--chroot",
                "--command-timeout",
                "--other-user",
                "--role",
                "--type",
            ],
        ),
        "env" => ("uCP", &["--unset", "--chdir"]),
        "exec" => ("a", &[]),
        "timeout" => ("ks", &["--kill-after", "--signal"]),
        "time" => ("o", &[]),
        "nice" => ("n", &[]),
        "caffeinate" => ("tw", &[]),
        "xargs" => ("EIJLnPRSs", &[]),
        "stdbuf" => ("eio", &["--error", "--input", "--output"]),
        "script" => ("tT", &[]),
        "doas" => ("aCu", &[]),
        "ionice" => ("cnp", &["--class", "--classdata", "--pid"]),
        "chroot" => ("Ggu", &["--groups", "--userspec"]),
        _ => ("", &[]),
    }
}
/// Whether `word` is an option that makes a wrapper start a shell where no
/// command is written after it: `-s` or `-i` of `sudo`, alone or in a cluster
/// such as `-Es`, their long forms, and `-s` of `doas`. That shell reads its
/// program from standard input.
fn starts_shell(wrapper: &str, word: &str) -> bool {
    let letters = match wrapper {
        "sudo" if matches!(word, "--shell" | "--login") => return true,
        "sudo" => "si",
        "doas" => "s",
        _ => return false,
    };
    let (valued, _) = valued_options(wrapper);
    // The letters after one that takes a value are that value.
    !word.starts_with("--")
        && word.strip_prefix('-').is_some_and(|cluster| {
            cluster
                .chars()
                .take_while(|c| !valued.contains(*c))
                .any(|c| letters.contains(c))
        })
}
/// The words that `env` makes of the string of `-S`, where `word` is that
/// option as it is written: alone or last in a cluster, with the string as
/// the `next` word, or with the string attached, as in `-S'ls -l'`. `env`
/// reads those words as its own: options, assignments, then the command.
/// Each is returned as it is written in the string, with its quotes, so it
/// reads as a word of the shell does. The second value says that the string
/// was the next word.
///
/// The string is followed only where it is plain or in one pair of quotes and
/// holds nothing that `env` or the shell replaces: no backslash, `$`,
/// backquote, `#` or line break. `None` is the answer otherwise, and where
/// `word` is not that option.
fn split_string<'a>(word: &'a str, next: Option<&'a str>) -> Option<(Vec<&'a str>, bool)> {
    let (string, separate) = split_option(word, next)?;
    let content = quoted_once(string, '\'')
        .or_else(|| quoted_once(string, '"'))
        .or_else(|| literal(string).filter(|plain| *plain == string))?;
    if content.contains(['\\', '$', '\u{60}', '#', '\n', '\r']) {
        return None;
    }
    let mut pieces = Vec::new();
    let (mut start, mut quote) = (None, None);
    for (at, c) in content.char_indices() {
        match quote {
            Some(open) if c == open => quote = None,
            Some(_) => (),
            None if matches!(c, ' ' | '\t') => {
                if let Some(from) = start.take() {
                    pieces.push(&content[from..at]);
                }
            }
            None => {
                start.get_or_insert(at);
                if matches!(c, '\'' | '"') {
                    quote = Some(c);
                }
            }
        }
    }
    // A quote that is left open is an error to `env`.
    if quote.is_some() {
        return None;
    }
    if let Some(from) = start {
        pieces.push(&content[from..]);
    }
    Some((pieces, separate))
}
/// The string that `word`, the `-S` or `--split-string` option of `env`, is
/// given, as it is written: attached to the option, or `next`, the word after
/// it, which the second value then says.
fn split_option<'a>(word: &'a str, next: Option<&'a str>) -> Option<(&'a str, bool)> {
    // The option with nothing attached, also in quotes.
    let alone = |option: &str| {
        option == "--split-string"
            || option
                .strip_prefix('-')
                .and_then(|cluster| cluster.strip_suffix('S'))
                .is_some_and(|before| before.chars().all(|c| "i0v".contains(c)))
    };
    if alone(&folded(word)) {
        Some((next?, true))
    } else if let Some(attached) = word.strip_prefix("--split-string=") {
        Some((attached, false))
    } else {
        let cluster = word.strip_prefix('-')?;
        let (before, attached) = cluster.split_once('S')?;
        before
            .chars()
            .all(|c| "i0v".contains(c))
            .then_some((attached, false))
    }
}
/// What the shell hands on for `string` where it is the text between one pair
/// of `quote`.
fn quoted_once(string: &str, quote: char) -> Option<&str> {
    string
        .strip_prefix(quote)
        .and_then(|rest| rest.strip_suffix(quote))
        .filter(|inner| !inner.contains(quote))
}
/// The string of `env -S` as shell text, for a string that `split_string`
/// does not follow: one with a backslash, a `$`, a `#` or the like. `env`
/// reads those much as a shell does, so the text is read as a shell would
/// read it, and is not all that `env` makes of it. What `env` reads in its
/// own way is put as the shell writes it: `\_` and the escapes for blanks
/// are a blank, and `\c` ends the string. `None` where the string is not one
/// plain word or the text between one pair of quotes.
fn unsplit_text(word: &str, next: Option<&str>) -> Option<String> {
    let (string, _) = split_option(word, next)?;
    let content = match quoted_once(string, '\'').or_else(|| quoted_once(string, '"')) {
        Some(inner) => inner.to_owned(),
        // The shell takes the backslashes of a plain word away.
        None if !string.contains(['\'', '"', '$', '\u{60}']) => {
            let mut plain = String::new();
            let mut chars = string.chars();
            while let Some(c) = chars.next() {
                plain.push(if c == '\\' { chars.next()? } else { c });
            }
            plain
        }
        None => return None,
    };
    let mut text = String::new();
    let mut chars = content.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            text.push(c);
            continue;
        }
        match chars.next() {
            Some('c') | None => break,
            Some('_' | 'f' | 'n' | 'r' | 't' | 'v') => text.push(' '),
            Some(other) => text.extend(['\\', other]),
        }
    }
    Some(text)
}
/// The command that `env` runs for the string of `-S`, as a line of shell
/// code: `env`, the words it makes of the string, and `after`, the words
/// written after the string. A character that the shell would read in its own
/// way is put in quotes, because `env` hands it on as it stands.
fn split_line(pieces: &[&str], after: impl Iterator<Item = String>) -> Option<String> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-./=:,@%+".contains(c);
    let mut line = "env".to_owned();
    for piece in pieces {
        line.push(' ');
        if !piece.contains(['\'', '"']) {
            let quote = if piece.chars().all(plain) { "" } else { "'" };
            line.extend([quote, piece, quote]);
            continue;
        }
        let mut quote = None;
        for c in piece.chars() {
            match quote {
                Some(open) if c == open => quote = None,
                Some(_) => (),
                None if matches!(c, '\'' | '"') => quote = Some(c),
                None if plain(c) => (),
                None => return None,
            }
        }
        line.push_str(piece);
    }
    for word in after {
        line.push(' ');
        line.push_str(&word);
    }
    Some(line)
}
/// Whether `word` is an option that makes `script` play a recorded session
/// back: `-p`, or `-T`, which implies it. It then starts no shell.
fn plays_back(wrapper: &str, word: &str) -> bool {
    wrapper == "script"
        && !word.starts_with("--")
        && word.strip_prefix('-').is_some_and(|cluster| {
            // The letters after `-t` are its value.
            cluster
                .chars()
                .take_while(|c| *c != 't')
                .any(|c| matches!(c, 'p' | 'T'))
        })
}
/// Whether `word` is the descriptor of the redirect that follows it, which
/// the grammar reads as a word: the `0` of `0<`. It is not a word of the
/// command.
fn descriptor(word: &Node<'_>, s: &str) -> bool {
    word.kind() == "number" && s[word.end_byte()..].starts_with(['<', '>'])
}
/// The words that the grammar hangs on the redirect `n` and that the shell
/// hands to the command: `dump-keychain` in `security 2>/dev/null dump-keychain`.
/// A redirect has one target, which is not among them. Nor are the words
/// after an `error_operator`: they are the next command.
fn hung<'t>(n: Node<'t>, s: &str) -> Vec<Node<'t>> {
    match n.kind() {
        "file_redirect" => {
            let mut cursor = n.walk();
            // `2>&-` closes a descriptor and has no target. The grammar takes
            // one word after it and reads any others as errors.
            if n.children(&mut cursor)
                .any(|part| matches!(part.kind(), "<&-" | ">&-"))
            {
                return n
                    .named_children(&mut cursor)
                    .filter(|part| part.kind() != "file_descriptor")
                    .collect();
            }
            let end = n
                .children(&mut cursor)
                .find(|part| error_operator(*part, s))
                .map_or(usize::MAX, |operator| operator.start_byte());
            let mut words: Vec<_> = n
                .children_by_field_name("destination", &mut cursor)
                .skip(1)
                .filter(|word| word.start_byte() < end)
                .collect();
            // The grammar reads the descriptor number of the redirect that
            // follows as a word here: the `0` in `>& /dev/tcp/… 0>&1`.
            if words.last().is_some_and(|word| descriptor(word, s)) {
                words.pop();
            }
            words
        }
        // The words after the opening of a here-document, and those hung on a
        // redirect written there.
        "heredoc_redirect" => {
            let end = here_operator(n, s).map_or(usize::MAX, |operator| operator.start_byte());
            let mut cursor = n.walk();
            let mut words = Vec::new();
            let mut more = cursor.goto_first_child();
            while more && cursor.node().start_byte() < end {
                let part = cursor.node();
                if part.kind() == "file_redirect" {
                    words.extend(hung(part, s));
                } else if cursor.field_name() == Some("argument") {
                    words.push(part);
                }
                more = cursor.goto_next_sibling();
            }
            words
        }
        _ => Vec::new(),
    }
}
/// Whether a pipe comes next after the command `n`. Its output then goes to
/// the next stage, and no redirect starts where the command ends, so the
/// grammar hangs no words on it. `||` is not a pipe.
fn piped_on(n: Node<'_>, s: &str) -> bool {
    let rest = s[n.end_byte()..].trim_start_matches([' ', '\t']);
    rest.starts_with('|') && !rest.starts_with("||")
}
/// Whether a redirect is written next after the command `n`, by the text
/// alone: `<`, `>` or `&>`, with or without a descriptor number in front, on
/// the same line or after a backslash that joins the next one.
fn redirect_follows(n: Node<'_>, s: &str) -> bool {
    let blank = [' ', '\t'];
    let mut rest = s[n.end_byte()..].trim_start_matches(blank);
    while let Some(joined) = rest.strip_prefix("\\\n") {
        rest = joined.trim_start_matches(blank);
    }
    let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
    rest.starts_with(['<', '>']) || rest.starts_with("&>")
}
/// The words of the command `n` that the grammar hangs on the redirects after
/// it, in the order they are written. `around` is as for `statements_around`.
fn hung_words<'t>(n: Node<'t>, around: Option<Node<'t>>, s: &str) -> Vec<Node<'t>> {
    let mut words = Vec::new();
    // A word hangs on a redirect that follows the command, so with none
    // there no statement around it is looked up.
    if piped_on(n, s) || !redirect_follows(n, s) {
        return words;
    }
    for statement in statements_around(n, around, s) {
        let mut cursor = statement.walk();
        for redirect in statement.children_by_field_name("redirect", &mut cursor) {
            words.extend(hung(redirect, s));
        }
    }
    words
}
/// The statements that the grammar wraps around the command `n` for the
/// redirects that are written after it, the nearest first. A redirect around
/// a pipeline belongs to its last stage. The grammar hangs a redirect that
/// follows `a && b` on the two together, and a shell gives it to `b`, so one
/// around a list belongs to its last part. One around `! a` belongs to `a`.
///
/// Finding a node's parent or sibling walks the tree from its root: the
/// stages before it in a long pipeline, and each statement around it in a
/// long chain of `&&`. That is slow when done for every command, so a caller
/// asks the text first, with `redirect_follows`. A walk that came down to the
/// command through such a statement names the outermost one that it came
/// through as `around`, and the statements are then read from there down to
/// the command, with no lookup. A statement further out holds redirects that
/// are written after that one, and is looked up only where the text has one.
fn statements_around<'t>(n: Node<'t>, around: Option<Node<'t>>, s: &str) -> Vec<Node<'t>> {
    let mut found = Vec::new();
    let mut stage = n;
    if let Some(top) = around {
        let mut part = Some(top);
        while let Some(inner) = part.filter(|inner| inner.id() != n.id()) {
            part = match inner.kind() {
                "redirected_statement" => {
                    found.push(inner);
                    inner.child_by_field_name("body")
                }
                "pipeline" | "list" => last_stage(inner),
                "negated_command" => inner.named_child(0),
                _ => None,
            };
        }
        if part.is_none() {
            // The redirects of `around` do not belong to the command.
            found.clear();
        } else {
            found.reverse();
            if !redirect_follows(top, s) {
                return found;
            }
            stage = top;
        }
    }
    while let Some(parent) = stage.parent() {
        match parent.kind() {
            "redirected_statement" => found.push(parent),
            "pipeline" | "list" if stage.next_named_sibling().is_none() => (),
            "negated_command" => (),
            _ => break,
        }
        stage = parent;
    }
    found
}
/// The last stage of a pipeline, which prints what the pipeline prints.
fn last_stage(pipeline: Node<'_>) -> Option<Node<'_>> {
    pipeline.named_child(pipeline.named_child_count().checked_sub(1)?)
}
/// The command that `!` stands in front of, where `stage` is a command with
/// one, and otherwise the stage. `!` turns the status of a whole pipeline
/// around, and the grammar reads it with the first stage alone: the pipe after
/// that stage still carries what its command prints.
fn positive(stage: Node<'_>) -> Node<'_> {
    match stage.kind() {
        "negated_command" => stage.named_child(0).unwrap_or(stage),
        _ => stage,
    }
}
/// The part of `body`, which the grammar wraps a redirect around, that the
/// redirect belongs to, and that prints what the whole prints: of a pipeline
/// the last stage. The grammar wraps a redirect that follows `a && b` around
/// the two together, and a shell gives it to `b`, so of a list it is the last
/// part. Of a command behind `!` it is the command.
fn redirected_part(body: Node<'_>) -> Option<Node<'_>> {
    let mut part = body;
    while matches!(part.kind(), "pipeline" | "list") {
        part = last_stage(part)?;
    }
    Some(positive(part))
}
/// The command that the redirect `n` belongs to. A redirect around a pipeline
/// belongs to the last stage.
fn owner(n: Node<'_>) -> Option<Node<'_>> {
    redirected(n).filter(|part| part.kind() == "command")
}
/// Whether a statement of this kind hands the standard input that is set for
/// it to the commands inside it: a group in braces or in parentheses, an `if`,
/// a loop, or a `case`.
fn holds_commands(kind: &str) -> bool {
    matches!(
        kind,
        "compound_statement"
            | "subshell"
            | "if_statement"
            | "while_statement"
            | "for_statement"
            | "c_style_for_statement"
            | "case_statement"
    )
}
/// Where what a command, or a statement that holds commands, prints goes on
/// through a pipe.
struct Onward<'t> {
    /// The statement around it, or around the lists that it ends.
    around: Option<Node<'t>>,
    /// That statement, where the grammar wraps it around for a redirect that
    /// leaves what is printed in the pipe after it.
    redirected: Option<Node<'t>>,
    /// The stage after that pipe.
    next: Option<Node<'t>>,
}
/// Where what `n` prints goes on through a pipe: `n` is a command, or a
/// statement that holds commands, such as a group. The grammar wraps a
/// redirect around its command and the stages before it. That wrapper is then
/// the stage whose output `n` prints. After `a && b` the grammar wraps the
/// redirect around the two together, and hangs a here-document on them. A
/// shell gives either to `b`, so the statement around a list is asked for its
/// last part, at each list around it: `n`, or the pipeline that it ends. `!`
/// turns the status of a whole pipeline around, and the grammar reads it with
/// the first stage alone, which is then the stage that the pipe follows.
fn onward<'t>(n: Node<'t>, s: &str, deadline: Instant) -> Onward<'t> {
    let piped = |stage: Node<'_>| stage.parent().is_some_and(|p| p.kind() == "pipeline");
    // A step to a parent or to a sibling takes long among thousands of
    // statements, and every command and every group asks. So each step is
    // taken once, and only where its answer is used.
    let above = n.parent();
    let (sender, above) = match above {
        Some(negation) if negation.kind() == "negated_command" => (negation, negation.parent()),
        _ => (n, above),
    };
    // The pipeline that `sender` is a stage of, and the stage after it.
    let pipeline = above.filter(|p| p.kind() == "pipeline");
    let after = pipeline.and_then(|_| sender.next_named_sibling());
    let ending = pipeline.filter(|_| after.is_none());
    let mut part = ending.unwrap_or(sender);
    let mut around = match ending {
        Some(pipeline) => pipeline.parent(),
        None => above,
    };
    while let Some(list) = around.filter(|list| {
        list.kind() == "list" && last_stage(*list).is_some_and(|last| last.id() == part.id())
    }) {
        (part, around) = (list, list.parent());
    }
    let redirected = around.filter(|p| {
        p.kind() == "redirected_statement" && piped(*p) && rules::keeps_output(*p, s, deadline)
    });
    let next = match redirected {
        Some(stage) => stage.next_named_sibling(),
        None => after,
    };
    Onward {
        around,
        redirected,
        next,
    }
}
/// Note `next` as the stage that reads what each command of `group` prints,
/// where a pipe in front of `next` follows the group: the `sh` of `{ curl …;
/// } | sh`. Every statement of a group, a branch or a loop prints into that
/// pipe, each part of a list does, and of a pipeline the last stage. A
/// command whose redirect sends what it prints elsewhere is left out: the
/// grammar wraps a redirect that follows `a && b` around the two, and a shell
/// gives it to `b`, so `a` still prints there. What a substitution or a
/// function holds is left out too. The walk stops when the deadline passes;
/// the walk of the layer records that.
fn group_senders<'t>(
    group: Node<'t>,
    next: Node<'t>,
    s: &str,
    deadline: Instant,
    readers: &mut HashMap<usize, Node<'t>>,
) {
    let mut nodes = vec![group];
    while let Some(n) = nodes.pop() {
        if Instant::now() > deadline {
            return;
        }
        match n.kind() {
            "command" => {
                readers.insert(n.id(), next);
            }
            "pipeline" => {
                nodes.extend(children(n).filter(|stage| stage.kind() != "comment").last())
            }
            "redirected_statement" => {
                let Some(body) = n.child_by_field_name("body") else {
                    continue;
                };
                if rules::keeps_output(n, s, deadline) {
                    nodes.push(body);
                    continue;
                }
                let mut part = body;
                while part.kind() == "list" {
                    let Some(last) = last_stage(part) else {
                        break;
                    };
                    nodes.extend(children(part).filter(|before| before.id() != last.id()));
                    part = last;
                }
            }
            "list" | "negated_command" | "do_group" | "elif_clause" | "else_clause"
            | "case_item" => nodes.extend(children(n)),
            kind if holds_commands(kind) => nodes.extend(children(n)),
            _ => (),
        }
    }
}
/// What the stage after a pipe does with what the command in front of that
/// pipe prints.
#[derive(Clone, Default)]
struct Taken {
    /// The stage's name and what it runs that output as, when it runs it.
    destination: Option<(String, Target)>,
    /// Whether the code that the stage is given could not be read whole.
    open: bool,
    /// What the output is run as where the stage is a group, an `if`, a loop
    /// or a `case`, which hands what is piped to it to the commands inside
    /// it: they are asked as they are for a redirect. So does a substitution
    /// among the words of the stage, which runs its commands with that
    /// stage's input, and a `>(…)` that the stage writes into.
    grouped: Option<Target>,
}

impl Taken {
    /// `copying` says whether the layer's text holds a `<&` or a `>&` at
    /// all. Without one no redirect makes a copy of the standard input, and
    /// the walk up from the stage that looks for one is left out: it takes
    /// long among thousands of statements.
    fn by(
        next: Node<'_>,
        s: &str,
        deadline: Instant,
        fed: &mut HashMap<usize, Option<Target>>,
        copying: bool,
    ) -> Self {
        let mut taken = Self::default();
        let own = |next| {
            if copying {
                own_copies(next, None, s)
            } else {
                Vec::new()
            }
        };
        // Behind `xargs`, the stage takes the output as arguments.
        match behind_wrappers(next, s, true) {
            // The commands that `find` runs read what is piped to it.
            Some(Behind::Command(stage)) if stage.name == "find" && !stage.reads_pipe => {
                let copies = own(next);
                taken.destination = find_target(&stage, s, deadline, 0, None, &copies)
                    .map(|target| (stage.name, target));
            }
            Some(Behind::Command(stage)) => {
                let copies = own(next);
                let (target, open) = fed_target(&stage, s, false, deadline, &copies);
                taken.open = open;
                taken.destination = target.map(|target| (stage.name, target));
            }
            // What the command prints is run as a command.
            Some(Behind::Input) => taken.destination = Some(("xargs".to_owned(), Target::Shell)),
            // The shell that the stage starts runs it as its program.
            Some(Behind::Shell(name)) => taken.destination = Some((name, Target::Shell)),
            Some(Behind::Line(line, _)) => {
                taken.destination =
                    read_target(&line, deadline, 0, None).map(|target| ("env".to_owned(), target));
            }
            Some(Behind::Streams) | None => (),
        }
        taken.grouped = if holds_commands(next.kind()) {
            reader_target(next, s, deadline, fed)
        } else if taken.destination.is_none() && expands_words(next) {
            worded_target(next, s, deadline).or_else(|| poured_target(next, s, deadline))
        } else {
            None
        };
        taken
    }
}
/// The command that the redirect `n` belongs to, or the statement that holds
/// commands: a group, an `if`, a loop, or a `case`. The grammar hangs a
/// redirect that follows `a && b` on the two together. A shell gives it to
/// `b` alone, so the last command of such a list is its owner.
fn redirected(n: Node<'_>) -> Option<Node<'_>> {
    wrapped(n).filter(|part| part.kind() == "command" || holds_commands(part.kind()))
}
/// The part of a statement that the redirect `n` belongs to, where the
/// grammar wraps the statement around that part for the redirect: of a
/// pipeline or a list the last part, and of a part behind `!` what the `!`
/// stands in front of. Whatever that part is: a command, a statement that
/// holds commands, or an assignment.
fn wrapped(n: Node<'_>) -> Option<Node<'_>> {
    let mut statement = n.parent()?;
    if statement.kind() == "heredoc_redirect" {
        statement = statement.parent()?;
    }
    if statement.kind() != "redirected_statement" {
        return None;
    }
    trailing(statement)
}
/// The part of the statement `statement`, which the grammar wraps around its
/// body for the redirects that are written after it, that those redirects
/// belong to: of a pipeline or a list the last part, and of a part behind `!`
/// what the `!` stands in front of.
fn trailing(statement: Node<'_>) -> Option<Node<'_>> {
    let mut stage = statement.child_by_field_name("body")?;
    loop {
        stage = match stage.kind() {
            "redirected_statement" => stage.child_by_field_name("body")?,
            "pipeline" | "list" => last_stage(stage)?,
            "negated_command" => stage.named_child(0)?,
            _ => return Some(stage),
        };
    }
}
/// Whether `n` is an assignment, or assignments, with no command: `x=1`, and
/// `x=1 y=2`. The grammar reads one such assignment with a redirect as a
/// command with no name, which holds the redirect. It wraps the redirect
/// around two or more of them, and around one that stands behind `!` or at
/// the end of a list behind `!`.
fn assigns(n: Node<'_>) -> bool {
    matches!(n.kind(), "variable_assignment" | "variable_assignments")
}
/// The stretch of text that a shell reads as one command, where the grammar
/// wraps `statement` around an assignment for the redirect after it and hangs
/// the command that follows on that redirect. Behind `!`, `! VAR=1 2>/dev/null
/// bash …` is a `!`, an assignment and a redirect whose targets are
/// `/dev/null`, `bash` and the words after it: no command is left in the
/// tree. The stretch runs from the assignment to the end of the statement, or
/// of the pipeline that the statement is a stage of, where what the command
/// prints goes into the pipe. A redirect on a later stage wraps the stages up
/// to it, and the pipeline goes on around that: the stretch runs to the end
/// of the outermost of these. None where no word hangs on a redirect of the
/// statement, as in `! x=1 > /dev/null`.
fn after_assignment(statement: Node<'_>, s: &str) -> Option<(usize, usize)> {
    // Asked first: a command may have thousands of redirects, or of words
    // after one, and they are looked through only for an assignment.
    let part = trailing(statement).filter(|part| assigns(*part))?;
    let mut cursor = statement.walk();
    statement
        .children_by_field_name("redirect", &mut cursor)
        .find(|redirect| !hung(*redirect, s).is_empty())?;
    // The parents are looked up only for the few statements that reach here.
    let mut whole = statement;
    while let Some(parent) = whole.parent() {
        let stage = parent.kind() == "pipeline";
        let wrapped = whole.kind() == "pipeline" && parent.kind() == "redirected_statement";
        if !stage && !wrapped {
            break;
        }
        whole = parent;
    }
    Some((part.start_byte(), whole.end_byte()))
}
/// The first stage of `statement`, which reads what a pipe in front of the
/// statement carries: the `bash` of `bash | tee log.txt`, of `bash 2>/dev/null`
/// and of `bash && echo done`.
fn first_stage(statement: Node<'_>) -> Node<'_> {
    let mut stage = statement;
    loop {
        let inner = match stage.kind() {
            "pipeline" | "list" => stage.named_child(0),
            "redirected_statement" => stage.child_by_field_name("body"),
            _ => None,
        };
        match inner {
            Some(inner) => stage = inner,
            None => return stage,
        }
    }
}
/// The statement after a pipe that follows the start of the here-document
/// `redirect`: the `bash` of `cat <<EOF | bash`. The shell reads that pipe as
/// it reads one anywhere else on the line, but the grammar hangs it, with the
/// statement after it, on the here-document. Where the pipe ends its line, the
/// grammar takes the first line of the body for that statement, so one that
/// starts on a later line is not given.
fn hung_pipe(redirect: Node<'_>) -> Option<Node<'_>> {
    if redirect.kind() != "heredoc_redirect" {
        return None;
    }
    let mut cursor = redirect.walk();
    let pipeline = redirect
        .children(&mut cursor)
        .find(|part| part.kind() == "pipeline")?;
    // Unlike a pipeline that the grammar reads as one, this node starts with
    // the pipe: `|` or `|&`.
    let pipe = pipeline.child(0).filter(|pipe| !pipe.is_named())?;
    let statement = pipeline.named_child(0)?;
    (pipe.end_position().row == statement.start_position().row).then_some(statement)
}
/// The stage that reads what `statement` prints, where the pipe between them
/// follows the start of a here-document of the statement: the `bash` of
/// `curl … <<EOF | bash`. None where a redirect of the statement sends what it
/// prints elsewhere.
fn hung_stage_after<'t>(statement: Node<'t>, s: &str, deadline: Instant) -> Option<Node<'t>> {
    if statement.kind() != "redirected_statement" {
        return None;
    }
    let mut cursor = statement.walk();
    let after = statement
        .children_by_field_name("redirect", &mut cursor)
        .find_map(hung_pipe)?;
    rules::keeps_output(statement, s, deadline).then(|| first_stage(after))
}
/// The stage whose output `n` reads, where the pipe between them follows the
/// start of a here-document of that stage: the `curl` of `curl … <<EOF | bash`
/// for its `bash`. `n` is the first stage of the statement after that pipe.
fn hung_stage_before<'t>(n: Node<'t>, s: &str, deadline: Instant) -> Option<Node<'t>> {
    let mut stage = n;
    loop {
        let parent = stage.parent()?;
        let first = match parent.kind() {
            "pipeline" if parent.child(0).is_some_and(|pipe| !pipe.is_named()) => {
                let redirect = parent.parent()?;
                hung_pipe(redirect)?;
                let statement = redirect
                    .parent()
                    .filter(|statement| rules::keeps_output(*statement, s, deadline))?;
                // The grammar hangs a here-document that follows `a && b` on
                // the two together. A shell gives it to `b`, with the pipe
                // after its start, and of a pipeline to the last stage.
                return redirected_part(statement.child_by_field_name("body")?);
            }
            "pipeline" | "list" => parent.named_child(0),
            "redirected_statement" => parent.child_by_field_name("body"),
            _ => None,
        };
        if first?.id() != stage.id() {
            return None;
        }
        stage = parent;
    }
}
/// The stage whose output the command `n` reads through a pipe. Of a stage
/// behind `!` it is the command.
fn stage_before<'t>(n: Node<'t>, s: &str, deadline: Instant) -> Option<Node<'t>> {
    n.prev_named_sibling()
        .filter(|_| n.parent().is_some_and(|p| p.kind() == "pipeline"))
        .map(positive)
        .or_else(|| hung_stage_before(n, s, deadline))
}
/// The commands of the list `list` in the order they are written, where
/// `a && b || c` holds `a && b` as a list of its own.
fn list_parts(list: Node<'_>) -> Vec<Node<'_>> {
    let mut parts = Vec::new();
    let mut nodes = vec![list];
    while let Some(n) = nodes.pop() {
        if n.kind() == "list" {
            let mut cursor = n.walk();
            let inner: Vec<_> = n.named_children(&mut cursor).collect();
            nodes.extend(inner.into_iter().rev());
        } else {
            parts.push(n);
        }
    }
    parts
}
/// A command's name and arguments with wrappers skipped, so `curl … | sudo sh`
/// still reads as a shell.
fn unwrapped<'t>(command: Node<'t>, source: &str) -> Option<(String, Vec<Node<'t>>)> {
    unwrapped_stage(command, source).map(|stage| (stage.name, stage.words))
}
/// A command with the wrappers in front of it skipped.
pub(crate) struct Stage<'t> {
    pub(crate) name: String,
    /// The words after the name.
    pub(crate) words: Vec<Node<'t>>,
    /// Whether a wrapper in front reads the pipe itself. `xargs` does: it hands
    /// the words it reads to its command as arguments, so that command does not
    /// read the stage before as its program.
    pub(crate) reads_pipe: bool,
    /// The text that `xargs` replaces with what it reads, when `-I` or `-J`
    /// sets one. Without one, `xargs` appends what it reads after `words`.
    placeholder: Option<Placeholder>,
    /// Whether `xargs` splits what it reads only at NUL bytes, as `-0` asks.
    null: bool,
    /// How much of what it reads `xargs` hands to one run of the command,
    /// when `-n` or `-L` says so. Without one, a single run takes all of it.
    runs: Option<Run>,
    /// How many of `words` are written before any redirect. All of them when
    /// the name is itself written after one: the command then reads as it does
    /// written first.
    pub(crate) own: usize,
}
/// The letters of a cluster of options of `xargs`, up to the first one that
/// takes a value, as `getopt` reads it.
fn xargs_flags(option: &str) -> &str {
    let letters = option
        .strip_prefix('-')
        .filter(|letters| !letters.starts_with('-'))
        .unwrap_or_default();
    letters
        .find(|c| "EIJLnPRSs".contains(c))
        .map_or(letters, |at| &letters[..at])
}
/// The replacement text that an option of `xargs` sets: the `{}` of `-I{}`,
/// `-I {}` or `-0I {}`. `next` is the word after the option.
fn xargs_placeholder(option: &str, next: Option<&str>) -> Option<Placeholder> {
    let letters = option.strip_prefix('-').filter(|l| !l.starts_with('-'))?;
    // The first letter that takes a value ends the cluster, as `getopt` reads it.
    let (at, letter) = letters
        .char_indices()
        .find(|(_, c)| "EIJLnPRSs".contains(*c))?;
    if !matches!(letter, 'I' | 'J') {
        return None;
    }
    let attached = &letters[at + 1..];
    let value = if attached.is_empty() { next? } else { attached };
    let text = literal(value).unwrap_or(value).to_owned();
    (!text.is_empty()).then_some(Placeholder {
        text,
        whole: letter == 'J',
    })
}
/// What `xargs` hands to one run of its command.
#[derive(Clone, Copy)]
enum Run {
    /// This many of the words it reads, as `-n` asks.
    Words(usize),
    /// This many of the lines it reads, as `-L` asks.
    Lines(usize),
}
/// What an option of `xargs` makes one run of the command take: `-n1`,
/// `-n 1`, `-L1` or `-L 1`, alone or at the end of a cluster. `next` is the
/// word after the option.
fn xargs_run(option: &str, next: Option<&str>) -> Option<Run> {
    let letters = option.strip_prefix('-').filter(|l| !l.starts_with('-'))?;
    // The first letter that takes a value ends the cluster, as `getopt` reads it.
    let (at, letter) = letters
        .char_indices()
        .find(|(_, c)| "EIJLnPRSs".contains(*c))?;
    let attached = &letters[at + 1..];
    let value = if attached.is_empty() { next? } else { attached };
    let count = literal(value)?.parse().ok().filter(|count| *count > 0)?;
    match letter {
        'n' => Some(Run::Words(count)),
        'L' => Some(Run::Lines(count)),
        _ => None,
    }
}
/// The text that `xargs` replaces with what it reads.
struct Placeholder {
    text: String,
    /// Whether it is replaced only where it is a whole argument, as `-J` does.
    /// `-I` replaces it inside an argument too.
    whole: bool,
}
/// Where the word is that the shell `name` given `words` reads as its code, if
/// any is written: the first word that is not an option, once `-c` stands
/// among the options, alone or in a cluster such as `-ec`. A shell reads
/// options after `-c` too, as in `sh -c -e code`. The outer value is `None`
/// when no `-c` stands before the first word that is not an option.
///
/// `zsh` and `ksh` take the rest of a word behind `o` as the name of an
/// option, as in `-onotify`. The others take one of the next words for each
/// `o` or `O`. Any of them can be installed as `sh`, so where that gives
/// nothing, the words are read the other way too.
fn shell_code(name: &str, words: &[&str]) -> Option<Option<usize>> {
    let next = match name {
        "zsh" | "ksh" => None,
        _ => option_code(words, false),
    };
    next.or_else(|| option_code(words, true))
}
/// As `shell_code`, for a shell that takes the name of an option from the rest
/// of the word behind `o` where there is one, which `attached` says, or else
/// from the next words. The words are not read that second way where one of
/// them can be no name: it starts with a sign or holds a blank, as `-f` does
/// in `-onotify -f`.
fn option_code(words: &[&str], attached: bool) -> Option<Option<usize>> {
    let mut coded = false;
    let mut at = 0;
    while let Some(word) = words.get(at) {
        match *word {
            "-" | "--" => return coded.then(|| (at + 1 < words.len()).then_some(at + 1)),
            // These two long options of `bash` take a file as the next word.
            "--rcfile" | "--init-file" => at += 1,
            _ if word.starts_with("--") => (),
            _ if word.starts_with(['-', '+']) => {
                // Quotes can stand inside the word, as in `-e"o"`.
                let word = rules::path_text(word);
                // A `c` in the name of an option counts too. The word that is
                // then read can name a script, but `ksh` runs a word that
                // names no file as code, with no `-c` either.
                coded |= word.starts_with('-') && word.contains('c');
                let plain = word
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '+' | '_'));
                let names = match word.find('o') {
                    // What the shell makes of `-eo$x` or `-{e,o}` is not
                    // known: an `o` in it is taken to need one name.
                    _ if !plain => usize::from(word.contains(['o', 'O'])),
                    Some(o) if attached => usize::from(o + 1 == word.len()),
                    // As in `-eo pipefail` or `-oO pipefail extglob`.
                    _ => word.matches(['o', 'O']).count(),
                };
                if !attached
                    && words.iter().skip(at + 1).take(names).any(|name| {
                        let name = rules::path_text(name);
                        // A blank inside `$(echo pipefail)` is not in the name.
                        name.starts_with(['-', '+'])
                            || name.contains(char::is_whitespace) && !name.contains(['$', '`'])
                    })
                {
                    return None;
                }
                at += names;
            }
            _ => return coded.then_some(Some(at)),
        }
        at += 1;
    }
    coded.then_some(None)
}
/// The words of `stage` as text, each without the quotes around it where it is
/// written out.
fn stage_words<'a>(stage: &Stage<'_>, s: &'a str) -> Vec<&'a str> {
    stage
        .words
        .iter()
        .map(|word| &s[word.byte_range()])
        .map(|word| literal(word).unwrap_or(word))
        .collect()
}
/// The kind of sink that runs what `xargs` hands `stage` as an argument: as
/// its code, which `code_target` says, or as a positional parameter that the
/// code written for a shell runs.
fn argument_target(stage: &Stage<'_>, s: &str, deadline: Instant) -> Option<Target> {
    code_target(stage, s).or_else(|| runs_argument(stage, s, deadline).then_some(Target::Shell))
}
/// Whether the code written for the shell `stage` runs or evaluates a
/// positional parameter that `xargs` fills with what it reads: a word after
/// the code that it appends, or one where its placeholder stands. The code is
/// read where it is written out in single quotes.
fn runs_argument(stage: &Stage<'_>, s: &str, deadline: Instant) -> bool {
    if !sinks::sink(&stage.name).is_some_and(|sink| sink == Sink::Shell) {
        return false;
    }
    let words = stage_words(stage, s);
    let Some(Some(at)) = shell_code(&stage.name, &words) else {
        return false;
    };
    // One word in single quotes and nothing else: in any other word, the
    // shell that runs `xargs` fills the parameters.
    let written = &s[stage.words[at].byte_range()];
    let Some(code) =
        literal(written).filter(|code| written.starts_with('\'') && code.contains('$'))
    else {
        return false;
    };
    // The words after the code are `$0`, `$1` and so on.
    let after = &words[at + 1..];
    let filled = |parameter: &str| {
        let number = parameter.parse::<usize>().ok();
        match (&stage.placeholder, number) {
            // `xargs` appends what it reads after the words that are written.
            (None, Some(number)) => number >= after.len(),
            (None, None) => true,
            // `-J` puts all that it reads where the placeholder is a word.
            (Some(placeholder), number) if placeholder.whole => after
                .iter()
                .position(|word| *word == placeholder.text)
                .is_some_and(|from| number.is_none_or(|number| number >= from)),
            // `-I` puts a line of it wherever the placeholder stands.
            (Some(placeholder), Some(number)) => after
                .get(number)
                .is_some_and(|word| word.contains(&placeholder.text)),
            (Some(placeholder), None) => after
                .iter()
                .skip(1)
                .any(|word| word.contains(&placeholder.text)),
        }
    };
    // Past the deadline, the walk of the layer records partial coverage.
    runs_parameter(code, &filled, deadline).unwrap_or(false)
}
/// Whether the shell code `code` runs or evaluates a positional parameter that
/// `filled` holds for: `$1` or `"$@"` where a command's name stands, as a word
/// of `eval`, or as the code of a shell or an interpreter. `filled` is asked
/// with the parameter's number, or with `@` or `*`. A parameter that the code
/// only prints, or hands to a command as an argument, does not count. `None`
/// when the deadline passes.
fn runs_parameter(code: &str, filled: &dyn Fn(&str) -> bool, deadline: Instant) -> Option<bool> {
    let parsed = parse(code, deadline)?;
    let text = parsed.text.as_deref().unwrap_or(code);
    // Whether a word holds such a parameter. What a substitution inside the
    // word prints is not followed.
    let holds = |word: &Node<'_>| {
        let mut parts = vec![*word];
        while let Some(part) = parts.pop() {
            // `${#1}` is a length, and `${!1}` names another variable.
            let other = matches!(
                text.as_bytes().get(part.start_byte() + 2),
                Some(b'#' | b'!')
            );
            let simple = part.kind() == "simple_expansion";
            match part.kind() {
                "command_substitution" | "process_substitution" => continue,
                "simple_expansion" | "expansion" if simple || !other => {
                    let name = part.named_child(0).map(|name| &text[name.byte_range()]);
                    // `$10` is `$1` and a `0`. In braces the number is whole.
                    let name = name.map(|name| match name.chars().next() {
                        Some(first) if simple => &name[..first.len_utf8()],
                        _ => name,
                    });
                    let positional = |name: &str| {
                        matches!(name, "@" | "*")
                            || !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit())
                    };
                    if name.is_some_and(|name| positional(name) && filled(name)) {
                        return true;
                    }
                }
                _ => (),
            }
            let mut cursor = part.walk();
            parts.extend(part.children(&mut cursor));
        }
        false
    };
    let mut nodes = vec![parsed.tree.root_node()];
    while let Some(n) = nodes.pop() {
        if Instant::now() > deadline {
            return None;
        }
        if n.kind() == "command" && runs_word(n, text, &holds) {
            return Some(true);
        }
        let mut cursor = n.walk();
        nodes.extend(n.children(&mut cursor));
    }
    Some(false)
}
/// Whether the command `n` runs a word that `holds` is true for: its name, the
/// command behind its wrappers, a word of `eval`, or the code of a shell or an
/// interpreter.
fn runs_word(n: Node<'_>, s: &str, holds: &dyn Fn(&Node<'_>) -> bool) -> bool {
    let mut cursor = n.walk();
    let arguments = n.children_by_field_name("argument", &mut cursor);
    let words: Vec<_> = n
        .child_by_field_name("name")
        .into_iter()
        .chain(arguments.filter(|word| !descriptor(word, s)))
        .chain(hung_words(n, None, s))
        .collect();
    let mut at = 0;
    // The command behind the wrappers in front of it.
    let name = loop {
        let Some(word) = words.get(at) else {
            return false;
        };
        if holds(word) {
            return true;
        }
        let Some(name) = normalized_name(&s[word.byte_range()]) else {
            return false;
        };
        if !wrapper(&name) {
            break name;
        }
        let mut operands = wrapper_operands(&name);
        at += 1;
        while let Some(word) = words.get(at) {
            let text = folded(&s[word.byte_range()]);
            if only_describes(&name, &text) {
                return false;
            }
            match wrapper_setting(&name, &text) {
                // An option that Yopo does not know: any word after it can be
                // the command.
                usize::MAX => return words[at..].iter().any(holds),
                0 if operands > 0 => {
                    operands -= 1;
                    at += 1;
                }
                0 => break,
                skipped => at += skipped,
            }
        }
    };
    let rest = &words[(at + 1).min(words.len())..];
    let texts: Vec<_> = rest
        .iter()
        .map(|word| &s[word.byte_range()])
        .map(|word| literal(word).unwrap_or(word))
        .collect();
    match sinks::sink(&name) {
        Some(Sink::Eval) => rest.iter().any(holds),
        Some(Sink::Shell) => shell_code(&name, &texts)
            .flatten()
            .is_some_and(|code| holds(&rest[code])),
        Some(Sink::Interpreter(lang)) => {
            sinks::code_word(lang, &texts).is_some_and(|(code, _)| holds(&rest[code]))
        }
        Some(Sink::Source) | None => false,
    }
}
/// The kind of sink that runs what `xargs` hands `stage` as an argument, if
/// that argument is its code: `sh -c` with nothing after it, which takes the
/// first word that `xargs` appends, or code that holds the placeholder.
fn code_target(stage: &Stage<'_>, s: &str) -> Option<Target> {
    let words = stage_words(stage, s);
    // Whether `xargs` puts what it reads into `code`, which starts at `from` in
    // its argument.
    let placed = |code: &str, from: usize| {
        stage.placeholder.as_ref().is_some_and(|placeholder| {
            if placeholder.whole {
                from == 0 && code == placeholder.text
            } else {
                code.contains(&placeholder.text)
            }
        })
    };
    // With a placeholder set, `xargs` appends nothing.
    let appends = stage.placeholder.is_none();
    match sinks::sink(&stage.name)? {
        Sink::Shell => shell_code(&stage.name, &words)?
            .map_or(appends, |code| placed(words[code], 0))
            .then_some(Target::Shell),
        Sink::Interpreter(lang) => match sinks::code_word(lang, &words) {
            Some((at, from)) => placed(&words[at][from..], from),
            // Whether one more word would be the code.
            None => {
                let mut more = words.clone();
                more.push("x");
                appends && sinks::code_word(lang, &more) == Some((words.len(), 0))
            }
        }
        .then_some(Target::Interpreter),
        Sink::Eval | Sink::Source => None,
    }
}
/// The code that the shell `stage` is given when the `xargs` in front of it
/// reads `text`, where `code_target` says that the shell takes its code from
/// what `xargs` reads. `None` when Yopo cannot tell what `xargs` makes of
/// the text: it reads quotes and backslashes, which Yopo does not follow.
fn handed_code(stage: &Stage<'_>, s: &str, text: &str) -> Option<String> {
    let words = stage_words(stage, s);
    let code = shell_code(&stage.name, &words)?;
    if !stage.null && text.contains(['\'', '"', '\\']) {
        return None;
    }
    // With `-I`, the placeholder stands for a line of the text, and the code
    // runs once for each line. So every line is read, in order: a harmless
    // first line does not hide the ones after it. `xargs` skips a line that is
    // blank and drops the blanks around the others. With `-0`, all of the
    // text is one item.
    let lines = || text.lines().map(str::trim).filter(|line| !line.is_empty());
    match (code, &stage.placeholder) {
        (Some(code), Some(placeholder)) if !placeholder.whole => {
            let filled = |item: &str| words[code].replace(&placeholder.text, item);
            if stage.null {
                return Some(filled(text));
            }
            let runs: Vec<_> = lines().map(filled).collect();
            (!runs.is_empty()).then(|| runs.join("\n"))
        }
        // What `xargs` hands on first: all of the text, or its first word.
        _ if stage.null => Some(text.to_owned()),
        // The code of a run is the first word it takes, and the words after
        // it are parameters. `-n` and `-L` start a run for every so many
        // words or lines, so each run's first word is read, in order.
        _ => {
            let first: Vec<&str> = match stage.runs {
                Some(Run::Words(count)) => text.split_whitespace().step_by(count).collect(),
                Some(Run::Lines(count)) => lines()
                    .step_by(count)
                    .filter_map(|line| line.split_whitespace().next())
                    .collect(),
                None => text.split_whitespace().take(1).collect(),
            };
            (!first.is_empty()).then(|| first.join("\n"))
        }
    }
}
/// The text of the word `word` where it is written out: what stands between
/// its quotes, what the shell makes of its quotes and backslashes, or what
/// ANSI-C quotes (`$'…'`) spell.
fn written_word(word: &str) -> Option<String> {
    literal(word)
        .map(str::to_owned)
        .or_else(|| command_name(word))
        .or_else(|| {
            let inner = word.strip_prefix("$'")?.strip_suffix('\'')?;
            // One pair of quotes: a `'` inside it follows a backslash.
            let mut after_backslash = false;
            for c in inner.chars() {
                if c == '\'' && !after_backslash {
                    return None;
                }
                after_backslash = c == '\\' && !after_backslash;
            }
            let spelled = escaped(inner, Escapes::Quoted)?;
            spelled.exact().then_some(spelled.text)
        })
}
/// Who reads the backslashes of a text: an `echo` that is told to (`\0` and
/// up to three digits is a character), the format of a `printf` (`\` and up
/// to three digits), or ANSI-C quotes (as the format, and `\'`, `\"` and
/// `\?` too). `\c` ends what an `echo` or a `printf` prints.
#[derive(Clone, Copy, PartialEq)]
enum Escapes {
    Echo,
    Format,
    Quoted,
}
/// The text that backslashes spell.
struct Spelled {
    text: String,
    /// `\c` ended it: the text is what stands before that.
    ended: bool,
    /// A character number 0 was left out of it, as a shell that reads the
    /// text leaves it out.
    dropped: bool,
}

impl Spelled {
    /// Whether the text is all of what is written, character for character.
    fn exact(&self) -> bool {
        !self.ended && !self.dropped
    }
}
/// The text that `text` spells with its backslashes. `None` for an escape
/// that is not read here, such as `\u`, and for one that spells no character
/// of its own in UTF-8.
fn escaped(text: &str, escapes: Escapes) -> Option<Spelled> {
    let mut out = Vec::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut at = 0;
    let mut dropped = false;
    let mut ended = false;
    // A number of up to `most` digits in `base`, and where it ends.
    let number = |from: usize, most: usize, base: u32| {
        let digits = bytes[from..]
            .iter()
            .take(most)
            .take_while(|b| (**b as char).is_digit(base))
            .count();
        let value = u32::from_str_radix(&text[from..from + digits], base).ok()?;
        (digits > 0).then_some((value, from + digits))
    };
    while at < bytes.len() {
        if bytes[at] != b'\\' {
            out.push(bytes[at]);
            at += 1;
            continue;
        }
        let code = *bytes.get(at + 1)?;
        at += 2;
        let byte = match code {
            b'n' => b'\n',
            b't' => b'\t',
            b'\\' => b'\\',
            b'a' => 7,
            b'b' => 8,
            b'e' | b'E' => 27,
            b'f' => 12,
            b'r' => b'\r',
            b'v' => 11,
            b'\'' | b'"' | b'?' if escapes == Escapes::Quoted => code,
            b'c' if escapes != Escapes::Quoted => {
                ended = true;
                break;
            }
            b'x' => {
                let (value, end) = number(at, 2, 16)?;
                at = end;
                value as u8
            }
            b'0' if escapes == Escapes::Echo => match number(at, 3, 8) {
                Some((value, end)) => {
                    at = end;
                    u8::try_from(value).ok()?
                }
                None => 0,
            },
            b'0'..=b'7' if escapes != Escapes::Echo => {
                let (value, end) = number(at - 1, 3, 8)?;
                at = end;
                u8::try_from(value).ok()?
            }
            _ => return None,
        };
        if byte == 0 {
            dropped = true;
            continue;
        }
        out.push(byte);
    }
    let text = String::from_utf8(out).ok()?;
    Some(Spelled {
        text,
        ended,
        dropped,
    })
}
/// Text that a command prints, as Yopo reads it.
struct Printed {
    /// The texts that it may print: one, or two where the shell that runs
    /// the command decides what a backslash stands for.
    texts: Vec<String>,
    /// Whether one of them is exactly what is printed.
    exact: bool,
}

impl Printed {
    fn one(text: String) -> Option<Self> {
        (!text.is_empty()).then(|| Printed {
            texts: vec![text],
            exact: true,
        })
    }
}
/// The texts that an `echo` of `words` may print, where every word is
/// written out: the words with one blank between them, without the `-n`,
/// `-e` and `-E` in front, which are options. The shell that runs the `echo`
/// decides what a backslash stands for: `bash` prints it as it is unless it
/// is given `-e`, and `zsh`, and `sh` on macOS, which does not know `-E`,
/// print the character that it spells. So the text is given as it is
/// written, and after it the text that its backslashes spell, where that is
/// another. Where they spell something that is not read here, what is
/// printed is not exactly either.
fn echoed(words: &[Node<'_>], s: &str) -> Option<Printed> {
    let words = words
        .iter()
        .map(|word| written_word(&s[word.byte_range()]))
        .collect::<Option<Vec<_>>>()?;
    let options = words
        .iter()
        .take_while(|word| {
            word.strip_prefix('-').is_some_and(|letters| {
                !letters.is_empty() && letters.chars().all(|c| "neE".contains(c))
            })
        })
        .count();
    let text = words[options..].join(" ");
    if text.is_empty() {
        return None;
    }
    let spelled = escaped(&text, Escapes::Echo);
    let exact = spelled.as_ref().is_some_and(Spelled::exact);
    let spelled = spelled
        .map(|spelled| spelled.text)
        .filter(|spelled| *spelled != text && !spelled.is_empty());
    Some(Printed {
        texts: std::iter::once(text).chain(spelled).collect(),
        exact,
    })
}
/// The text that the `print` of `zsh` prints for `words`, where every word
/// is written out: as an `echo` that reads the backslashes, or with `-r` one
/// that does not, and with `-l` one word to a line. Another option leaves it
/// unread.
fn zsh_printed(words: &[Node<'_>], s: &str) -> Option<Printed> {
    let words = words
        .iter()
        .map(|word| written_word(&s[word.byte_range()]))
        .collect::<Option<Vec<_>>>()?;
    // `-` or `--` ends the options.
    let ends = |word: &String| matches!(word.as_str(), "-" | "--");
    let options = words
        .iter()
        .take_while(|word| word.starts_with('-') && !ends(word))
        .count();
    let letters: String = words[..options].iter().map(|word| &word[1..]).collect();
    if !letters.chars().all(|c| "nrl".contains(c)) {
        return None;
    }
    let from = options + usize::from(words.get(options).is_some_and(ends));
    let text = words[from..].join(if letters.contains('l') { "\n" } else { " " });
    if letters.contains('r') {
        return Printed::one(text);
    }
    let spelled = escaped(&text, Escapes::Echo)?;
    let exact = spelled.exact();
    Printed::one(spelled.text).map(|printed| Printed { exact, ..printed })
}
/// The text that a `printf` of `words` prints, where every word is written
/// out: the format, in which the backslashes spell characters, `%%` is a
/// `%`, and `%s` and `%b` stand for the next argument, `%b` with its
/// backslashes read as an `echo` reads them. The format is used again while
/// arguments are left, and an argument that is missing is empty. An option,
/// any other `%`, or a text longer than Yopo reads, leaves it unread.
fn formatted(words: &[Node<'_>], s: &str) -> Option<Printed> {
    let words = words
        .iter()
        .map(|word| written_word(&s[word.byte_range()]))
        .collect::<Option<Vec<_>>>()?;
    let words = match words.first().map(String::as_str) {
        Some("--") => &words[1..],
        _ => &words[..],
    };
    let (format, arguments) = words.split_first()?;
    if format.starts_with('-') {
        return None;
    }
    let mut arguments = arguments.iter();
    let mut text = String::new();
    let mut exact = true;
    // Add the text that a part spells, and say whether `\c` ended it there,
    // which ends all that the `printf` prints.
    let mut spelled = |part: &str, escapes: Escapes, text: &mut String| {
        let part = escaped(part, escapes)?;
        exact &= part.exact();
        text.push_str(&part.text);
        Some(part.ended)
    };
    'printed: loop {
        let mut parts = format.split('%');
        if spelled(parts.next()?, Escapes::Format, &mut text)? {
            break;
        }
        let mut took = false;
        // After a `%%` the next part is text and not a conversion.
        let mut plain = false;
        for part in parts {
            if plain {
                if spelled(part, Escapes::Format, &mut text)? {
                    break 'printed;
                }
                plain = false;
                continue;
            }
            let Some(conversion) = part.chars().next() else {
                text.push('%');
                plain = true;
                continue;
            };
            let argument = arguments.next();
            took |= argument.is_some();
            let argument = argument.map_or("", String::as_str);
            let ended = match conversion {
                's' => {
                    text.push_str(argument);
                    false
                }
                'b' => spelled(argument, Escapes::Echo, &mut text)?,
                _ => return None,
            };
            if ended || spelled(&part[1..], Escapes::Format, &mut text)? {
                break 'printed;
            }
        }
        if text.len() > LIMIT {
            return None;
        }
        if !took || arguments.len() == 0 {
            break;
        }
    }
    Printed::one(text).map(|printed| Printed { exact, ..printed })
}
/// What the command `command` prints, where that is text that is written
/// out: the words of an `echo` or a `print`, or the format of a `printf`
/// with its arguments.
fn printed_words(name: &str, words: &[Node<'_>], s: &str) -> Option<Printed> {
    match name {
        "echo" => echoed(words, s),
        "print" => zsh_printed(words, s),
        "printf" => formatted(words, s),
        _ => None,
    }
}
/// The text that the stage `prev` prints into a pipe or into a substitution,
/// where that is written out: what an `echo`, a `print` or a `printf` prints
/// for its words, and what a `cat` that is given no file, or a `tee`, hands
/// on: the here-string or here-document that is set as its input, or else
/// what the stage before it prints, read the same way. A file or a process
/// substitution that is set as the input of a `cat` or a `tee` is not read.
/// With `kept`, a stage whose redirects send what it prints elsewhere prints
/// nothing that is read; a redirect of its errors or of its input leaves it.
/// Without `kept`, which stream a redirect names is not asked. Where a word
/// that follows a redirect is not written out, the words before the redirect
/// are the text, and are not all of it.
fn stage_text(
    prev: Node<'_>,
    s: &str,
    deadline: Instant,
    kept: bool,
    before: &mut StagesBefore,
) -> Option<Printed> {
    /// How many stages that hand their input on are followed.
    const HANDED: usize = 4;
    let mut stage = prev;
    for _ in 0..=HANDED {
        // The grammar wraps a redirect around the stages before the command
        // too, and around the commands of a list before it.
        let command = Some(stage)
            .filter(|p| match kept {
                true => rules::keeps_output(*p, s, deadline),
                false => p.kind() == "redirected_statement",
            })
            .and_then(|p| p.child_by_field_name("body"))
            .and_then(redirected_part)
            .unwrap_or(stage);
        // A group in braces or in parentheses that holds one statement prints
        // what that statement prints. Several statements all print there, so
        // their text is not read.
        if matches!(command.kind(), "compound_statement" | "subshell") {
            stage = substitution_stage(command)?;
            continue;
        }
        let Stage {
            name, words, own, ..
        } = unwrapped_stage(command, s)?;
        let input = |file: &Node<'_>| {
            literal(&s[file.byte_range()]).is_some_and(|f| f == "-" || sinks::standard_input(f))
        };
        match name.as_str() {
            "echo" | "print" | "printf" => {
                return printed_words(&name, &words, s).or_else(|| {
                    let before = words
                        .get(..own)
                        .filter(|before| before.len() < words.len())?;
                    printed_words(&name, before, s).map(|printed| Printed {
                        exact: false,
                        ..printed
                    })
                });
            }
            // With an option or a file, `cat` prints something else.
            "cat" if !words.iter().all(input) => return None,
            // `tee` prints its input whatever files it also writes.
            "cat" | "tee" => (),
            _ => return None,
        }
        let mut texts = here_texts(command, s);
        if let Some(text) = texts.pop() {
            return texts.is_empty().then(|| text.printed()).flatten();
        }
        if !input_files(command, s).is_empty() || !input_substitutions(command, s).is_empty() {
            return None;
        }
        stage = printing_stage_before(command, s, deadline, before)?;
    }
    None
}
/// The stage whose output the command `n` reads through a pipe, past the
/// comments that stand between them.
fn printing_stage_before<'t>(
    n: Node<'t>,
    s: &str,
    deadline: Instant,
    before: &mut StagesBefore,
) -> Option<Node<'t>> {
    let stage = stage_before(n, s, deadline)?;
    if stage.kind() != "comment" {
        return Some(stage);
    }
    // One walk over the pipeline, however many comments and stages it has:
    // asking each comment for the one before it walks them all again, and
    // so does a walk for each stage.
    let pipeline = n.parent()?;
    let stages = before.entry(pipeline.id()).or_insert_with(|| {
        let mut stages = HashMap::new();
        let mut cursor = pipeline.walk();
        let mut last = None;
        for (at, child) in pipeline.named_children(&mut cursor).enumerate() {
            // A stage that the walk does not reach has no stage in front,
            // and its text stays unread.
            if at % 1024 == 0 && Instant::now() > deadline {
                break;
            }
            if child.kind() == "comment" {
                continue;
            }
            if let Some(last) = last {
                stages.insert(child.id(), last);
            }
            last = Some(at);
        }
        stages
    });
    stages
        .get(&n.id())
        .and_then(|at| pipeline.named_child(*at))
        .map(positive)
}
/// The stage that prints what the substitution `substitution` stands for:
/// its one statement, or the last stage of its one pipeline. Several
/// statements all print there, so none is given.
fn substitution_stage(substitution: Node<'_>) -> Option<Node<'_>> {
    Some(substitution)
        .filter(|inner| inner.named_child_count() == 1)
        .and_then(|inner| inner.named_child(0))
        .and_then(|inner| match inner.kind() {
            "pipeline" => last_stage(inner),
            _ => Some(inner),
        })
}
/// The process substitutions that redirects set as the standard input of `n`:
/// a command, or a statement that holds commands, such as a group.
pub(crate) fn input_substitutions<'t>(n: Node<'t>, s: &str) -> Vec<Node<'t>> {
    input_targets(n, s, &|redirect, target| {
        sets_standard_input(redirect, target, s)
    })
}
/// The files that redirects set as the standard input of the command `n`, as
/// in `< file` or `0< file`. A word that the grammar hung on the redirect is
/// not among them: the shell hands it to the command.
pub(crate) fn input_files<'t>(n: Node<'t>, s: &str) -> Vec<Node<'t>> {
    input_targets(n, s, &|redirect, target| {
        let mut cursor = redirect.walk();
        target.kind() != "process_substitution"
            && redirect
                .children(&mut cursor)
                .any(|part| part.kind() == "<")
            && redirect
                .child_by_field_name("descriptor")
                .is_none_or(|descriptor| &s[descriptor.byte_range()] == "0")
    })
}
/// The targets of the redirects of the command `n` for which `sets` holds.
/// `sets` is given a redirect and its target.
fn input_targets<'t>(
    n: Node<'t>,
    s: &str,
    sets: &dyn Fn(Node<'t>, Node<'t>) -> bool,
) -> Vec<Node<'t>> {
    let linked = |redirect: Node<'t>| {
        redirect
            .child_by_field_name("destination")
            .filter(|target| sets(redirect, *target))
    };
    // A redirect written before the name is part of the command.
    let mut cursor = n.walk();
    let mut found: Vec<_> = n
        .children(&mut cursor)
        .filter(|part| part.kind() == "file_redirect")
        .filter_map(linked)
        .collect();
    // One written after it hangs on a statement around the command. Finding
    // a node's parent walks down to it from the root, which is slow when done
    // for every stage of pipelines that lie deep, so the text is asked first:
    // no redirect is written after a command that a pipe follows.
    if n.kind() == "command" && piped_on(n, s) {
        return found;
    }
    let mut stage = n;
    while let Some(parent) = stage.parent() {
        match parent.kind() {
            "redirected_statement" => {
                let mut cursor = parent.walk();
                found.extend(
                    parent
                        .children_by_field_name("redirect", &mut cursor)
                        .filter(|redirect| redirect.kind() == "file_redirect")
                        .filter(|redirect| redirected(*redirect).is_some_and(|c| c.id() == n.id()))
                        .filter_map(linked),
                );
            }
            "pipeline" | "negated_command" | "list" => (),
            _ => break,
        }
        stage = parent;
    }
    found
}
/// The text of a here-string or a here-document, as the command that it is
/// given to reads it.
enum Here {
    /// The text is written out: the command reads these characters.
    Written(String),
    /// The shell expands the text first. This is the text as it is written:
    /// each variable stands where it is written, and each command
    /// substitution holds `:` in place of its commands, which are read where
    /// they are written. The command reads something else in those places.
    Expanded(String),
    /// The text exists only at run time.
    Unknown,
}

impl Here {
    /// The text to read as code, whether the shell expands it first or not.
    fn code(&self) -> Option<&str> {
        match self {
            Here::Written(text) | Here::Expanded(text) => Some(text),
            Here::Unknown => None,
        }
    }
    /// The text, where the command reads exactly these characters.
    fn exact(&self) -> Option<&str> {
        match self {
            Here::Written(text) => Some(text),
            Here::Expanded(_) | Here::Unknown => None,
        }
    }
    /// The text as what a command that is given it prints. What the shell
    /// puts where an expansion stands is not read, so that text is not
    /// exactly what is printed.
    fn printed(self) -> Option<Printed> {
        let exact = self.exact().is_some();
        match self {
            Here::Written(text) | Here::Expanded(text) => {
                Printed::one(text).map(|printed| Printed { exact, ..printed })
            }
            Here::Unknown => None,
        }
    }
}

/// The text of `n` between `from` and `to` as it is written, for text that
/// the shell expands before a command reads it: the body of a here-document
/// under a delimiter that is not quoted, or what stands between double
/// quotes. A command substitution keeps its place and its length and holds
/// `:` for its commands. `None` when nothing but expansions is written, so
/// that the text exists only at run time.
fn expanded(n: Node<'_>, (from, to): (usize, usize), s: &str) -> Option<String> {
    let mut text = s.as_bytes()[from..to].to_vec();
    // Whether something is written outside the expansions.
    let (mut written, mut last) = (false, from);
    let mut cursor = n.walk();
    for part in n.children(&mut cursor) {
        let expansion = matches!(
            part.kind(),
            "simple_expansion" | "expansion" | "command_substitution" | "arithmetic_expansion"
        );
        if !expansion || part.start_byte() < last || part.end_byte() > to {
            continue;
        }
        written |= !s[last..part.start_byte()].trim().is_empty();
        last = part.end_byte();
        // The outermost substitutions at this place, and inside an expansion
        // such as `${x:-$(…)}`.
        let mut inner = part.walk();
        loop {
            let node = inner.node();
            if node.kind() == "command_substitution" {
                let open = if s[node.byte_range()].starts_with('`') {
                    1
                } else {
                    2
                };
                let commands = node.start_byte() + open..node.end_byte().saturating_sub(1);
                for (i, at) in commands.enumerate() {
                    let byte = &mut text[at - from];
                    if *byte != b'\n' {
                        *byte = if i == 0 { b':' } else { b' ' };
                    }
                }
            } else if inner.goto_first_child() {
                continue;
            }
            let mut up = true;
            while up && inner.node().id() != part.id() {
                if inner.goto_next_sibling() {
                    up = false;
                } else {
                    inner.goto_parent();
                }
            }
            if up {
                break;
            }
        }
    }
    written |= !s[last..to].trim().is_empty();
    String::from_utf8(text).ok().filter(|_| written)
}

/// `text` with the backslashes taken out that the shell takes out where it
/// expands text: before a line break, which it drops too, before another
/// backslash, and before each of `also`.
fn unescaped(text: &str, also: &[char]) -> String {
    let mut read = String::with_capacity(text.len());
    let mut rest = text.chars().peekable();
    while let Some(c) = rest.next() {
        match (c, rest.peek()) {
            ('\\', Some('\n')) => {
                rest.next();
            }
            ('\\', Some(&next)) if next == '\\' || also.contains(&next) => {
                rest.next();
                read.push(next);
            }
            _ => read.push(c),
        }
    }
    read
}

/// The body of the here-document `n` as the command reads it. It is written
/// out where the delimiter is quoted, or where the body holds nothing that
/// the shell expands. `<<-` drops the tabs in front of each line. Under a
/// delimiter that is not quoted, a backslash joins its line to the next one
/// and two backslashes stand for one.
fn here_document(n: Node<'_>, s: &str) -> Here {
    let mut cursor = n.walk();
    let (mut tabs, mut start, mut body, mut end) = (false, None, None, None);
    for part in n.children(&mut cursor) {
        match part.kind() {
            "<<-" => tabs = true,
            "heredoc_start" => start = Some(part),
            "heredoc_body" => body = Some(part),
            "heredoc_end" => end = Some(part),
            _ => (),
        }
    }
    let (Some(start), Some(body), Some(end)) = (start, body, end) else {
        return Here::Unknown;
    };
    // Without its closing line the body runs to the end of the text: a shell
    // that reads such text from a file warns and hands the body on. Where the
    // grammar gives no closing line and stops the body earlier, it did not
    // find where the body ends.
    if end.byte_range().is_empty() && !s[body.end_byte()..].trim().is_empty() {
        return Here::Unknown;
    }
    let quoted = s[start.byte_range()].contains(['\'', '"', '\\']);
    let expands = !quoted && s[body.byte_range()].contains(['$', '`']);
    let body = if expands {
        match expanded(body, (body.start_byte(), body.end_byte()), s) {
            Some(text) => text,
            None => return Here::Unknown,
        }
    } else {
        s[body.byte_range()].to_owned()
    };
    let mut text = if tabs {
        let lines: Vec<_> = body
            .split('\n')
            .map(|line| line.trim_start_matches('\t'))
            .collect();
        lines.join("\n")
    } else {
        body
    };
    if expands {
        return Here::Expanded(unescaped(&text, &['$', '`']));
    }
    if !quoted && text.contains('\\') {
        text = unescaped(&text, &[]);
    }
    Here::Written(text)
}
/// The word that holds the text of a here-string, where the grammar did not
/// read `n` as one. After another redirect it reads the `<<` of `<<<` as an
/// error and the rest as the file redirect `n`: `< 'text'`. The shell reads a
/// here-string there as it does anywhere else. A number in front names the
/// descriptor, and the text is given for standard input only. The grammar
/// reads `3<<<` another way, and that is not taken for one either.
fn misread_here_string<'t>(n: Node<'t>, s: &str) -> Option<Node<'t>> {
    if n.kind() != "file_redirect" || n.child_by_field_name("descriptor").is_some() {
        return None;
    }
    n.child(0).filter(|operator| operator.kind() == "<")?;
    let error = n.prev_sibling().filter(|error| {
        error.is_error() && error.end_byte() == n.start_byte() && &s[error.byte_range()] == "<<"
    })?;
    // The grammar hangs the `0` of `0<<<` on the redirect before.
    let before = &s[..error.start_byte()];
    let word = before.trim_end_matches(|c: char| c.is_ascii_digit());
    let descriptor = &before[word.len()..];
    let own = word.is_empty() || word.ends_with([' ', '\t']);
    if own && !descriptor.is_empty() && descriptor != "0" {
        return None;
    }
    n.child_by_field_name("destination")
}
/// The text that each here-string and each here-document sets as the standard
/// input of `n`, a command or a statement that holds commands, such as a
/// group.
fn here_texts(n: Node<'_>, s: &str) -> Vec<Here> {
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
    // The text of a here-string. Between double quotes the shell expands it,
    // and takes out the backslash before `$`, a backtick, `"` and another
    // backslash.
    let written = |word: Node<'_>| {
        let text = &s[word.byte_range()];
        if let Some(text) = literal(text)
            .map(str::to_owned)
            .or_else(|| command_name(text))
        {
            return Here::Written(text);
        }
        // Behind some commands the grammar gives a string whose closing quote
        // is missing, and not an error. That string runs to its end.
        let closing = word
            .child(word.child_count().saturating_sub(1))
            .filter(|quote| quote.kind() == "\"" && !quote.is_missing());
        let quotes = (
            word.start_byte() + 1,
            closing.map_or(word.end_byte(), |quote| quote.start_byte()),
        );
        Some(word)
            .filter(|word| word.kind() == "string" && quotes.0 <= quotes.1)
            .and_then(|word| expanded(word, quotes, s))
            .map_or(Here::Unknown, |text| {
                Here::Expanded(unescaped(&text, &['$', '`', '"']))
            })
    };
    // The text of the redirect, when it is a here-string or a here-document
    // on standard input.
    let text = |redirect: Node<'_>| match redirect.kind() {
        "herestring_redirect" if standard_input(&redirect) => {
            Some(redirect.named_child(0).map_or(Here::Unknown, written))
        }
        "heredoc_redirect" if standard_input(&redirect) => Some(here_document(redirect, s)),
        _ => misread_here_string(redirect, s).map(written),
    };
    // The grammar reads a here-string as a part of the command.
    let mut cursor = n.walk();
    let mut found: Vec<_> = n.children(&mut cursor).filter_map(text).collect();
    // A here-document, and a here-string before or after another redirect,
    // hang on a statement around the command.
    let mut stage = n;
    while let Some(parent) = stage.parent() {
        match parent.kind() {
            "redirected_statement" => {
                let mut cursor = parent.walk();
                found.extend(
                    parent
                        .children(&mut cursor)
                        .filter(|redirect| redirect.kind().ends_with("_redirect"))
                        .filter(|redirect| redirected(*redirect).is_some_and(|c| c.id() == n.id()))
                        .filter_map(text),
                );
            }
            "pipeline" | "negated_command" => (),
            // The grammar hangs a redirect that follows `a && b` on the two
            // together, and the shell gives it to `b`.
            "list" if stage.next_named_sibling().is_none() => (),
            _ => break,
        }
        stage = parent;
    }
    found
}
/// The text that the command `n` prints, where it is a `cat` that is given
/// one here-string or here-document and no file to print in its place: no
/// file at all, or `-`, `/dev/stdin` or `/dev/fd/0`. With an option, or with
/// another command in front that prints its input, the text is not followed.
fn cat_text(n: Node<'_>, s: &str) -> Option<Here> {
    let (name, files) = unwrapped(n, s)?;
    let input = |file: &Node<'_>| {
        literal(&s[file.byte_range()]).is_some_and(|f| f == "-" || sinks::standard_input(f))
    };
    if name != "cat" || !files.iter().all(input) {
        return None;
    }
    let mut texts = here_texts(n, s);
    texts.pop().filter(|_| texts.is_empty())
}
/// The text that the word `word` stands for, where it is one substitution in
/// double quotes that holds one command that prints text that is written
/// out: an `echo`, a `print` or a `printf` of its words, or one `cat` as
/// `cat_text` reads it, as in `"$(echo …)"` and `"$(cat <<'EOF' … EOF)"`.
/// The shell takes the line breaks at its end out, which changes nothing for
/// code. Without the quotes it splits the text into words, so that is not
/// read, and neither is a word that holds more.
fn printed_word(word: Node<'_>, s: &str) -> Option<Printed> {
    if word.kind() != "string" || word.named_child_count() != 1 {
        return None;
    }
    let substitution = word.named_child(0).filter(|inner| {
        inner.kind() == "command_substitution"
            && inner.start_byte() == word.start_byte() + 1
            && inner.end_byte() + 1 == word.end_byte()
    })?;
    if substitution.named_child_count() != 1 {
        return None;
    }
    let statement = substitution.named_child(0)?;
    let command = match statement.kind() {
        "redirected_statement" => {
            // The here-document alone: the grammar hangs a pipe or a list
            // that follows its start on it, and another redirect can send
            // what `cat` prints elsewhere.
            let mut cursor = statement.walk();
            let alone = statement
                .children_by_field_name("redirect", &mut cursor)
                .all(|redirect| {
                    let mut parts = redirect.walk();
                    redirect.kind() == "heredoc_redirect"
                        && redirect.children(&mut parts).all(|part| {
                            matches!(
                                part.kind(),
                                "<<" | "<<-" | "heredoc_start" | "heredoc_body" | "heredoc_end"
                            )
                        })
                });
            statement.child_by_field_name("body").filter(|_| alone)?
        }
        _ => statement,
    };
    if command.kind() != "command" {
        return None;
    }
    let (name, words) = unwrapped(command, s)?;
    match name.as_str() {
        "echo" | "print" | "printf" => printed_words(&name, &words, s),
        _ => cat_text(command, s)?.printed(),
    }
}
/// The words that say where an interpreter's program comes from. `own` counts
/// those written before any redirect. A word after a redirect can leave that
/// open: an option that Yopo does not know, or a word that exists only at run
/// time, which may name a script or be `-`. The words before the redirect then
/// decide, as they did before the words after a redirect were read.
fn placed<'a, 'b>(lang: Lang, words: &'a [&'b str], own: usize) -> &'a [&'b str] {
    if own >= words.len() {
        return words;
    }
    let dynamic = |word: &&str| word.contains(['$', '`']);
    let open = match words[own..].iter().position(dynamic) {
        // Unless the words before it already name the program.
        Some(at) => sinks::stdin(lang, &words[..own + at]) != Stdin::Data,
        None => sinks::stdin(lang, words) == Stdin::Unknown,
    };
    if open { &words[..own] } else { words }
}
/// Whether a shell may expand the word `n` to no word at all: an expansion or
/// a substitution that stands alone outside quotes, or quotes that hold only
/// `$@`, `${@}` or an array's `${x[@]}`, which leave nothing when there are no
/// elements.
fn vanishes(n: Node<'_>, s: &str) -> bool {
    let bare = |n: Node<'_>| {
        matches!(
            n.kind(),
            "simple_expansion" | "expansion" | "command_substitution"
        )
    };
    match n.kind() {
        "concatenation" => {
            let mut cursor = n.walk();
            n.children(&mut cursor).all(bare)
        }
        // The one expansion between the quotes, when it fills them.
        "string" => n
            .named_child(0)
            .filter(|inner| {
                n.named_child_count() == 1
                    && inner.start_byte() == n.start_byte() + 1
                    && inner.end_byte() + 1 == n.end_byte()
            })
            .is_some_and(|inner| {
                let text = &s[inner.byte_range()];
                text == "$@" || text.starts_with("${@") || text.contains("[@]")
            }),
        _ => bare(n),
    }
}
/// Whether the word `n` is or holds a process substitution. It stands for a
/// file that exists only at run time and holds what its commands print.
fn substitutes(n: Node<'_>) -> bool {
    let mut cursor = n.walk();
    n.kind() == "process_substitution"
        || n.kind() == "concatenation"
            && n.children(&mut cursor)
                .any(|part| part.kind() == "process_substitution")
}
/// Whether `text` may hold a substitution whose commands run with the
/// standard input of the command around it: `$(…)`, backticks or `<(…)`.
fn may_substitute(text: &str) -> bool {
    text.contains("$(") || text.contains('`') || text.contains("<(")
}
/// The kind of sink that runs what `stage` reads on standard input, if it runs
/// that. With `exact`, a shell counts only when its words leave its program on
/// standard input. Without, any shell counts, whatever its words: a pipe into
/// a shell has always read that way. The second value says whether an option
/// that Yopo does not know leaves that open. The descriptors in `copies` hold
/// a copy of the standard input: `/dev/fd/3` then names that input, as
/// `/dev/stdin` does.
fn stdin_target(
    stage: &Stage<'_>,
    s: &str,
    exact: bool,
    copies: &[&str],
) -> (Option<Target>, bool) {
    let input = |word: &str| {
        sinks::descriptor(word).is_some_and(|number| number == "0" || copies.contains(&number))
    };
    let text = |word: &Node<'_>| {
        let word = &s[word.byte_range()];
        let word = literal(word).unwrap_or(word);
        if input(word) { "/dev/stdin" } else { word }
    };
    match sinks::sink(&stage.name) {
        Some(Sink::Shell) => {
            // A word that is not written out exists only at run time. Where an
            // option or the script stands, it may be `-s` or name standard
            // input, so Yopo cannot tell and the shell counts. A process
            // substitution is such a word: the file that `<(…)` stands for
            // holds what its commands print, which may be the input.
            let written = |word: &Node<'_>| {
                if substitutes(*word) {
                    return None;
                }
                let word = &s[word.byte_range()];
                let word = literal(word)
                    .map(str::to_owned)
                    .or_else(|| command_name(word))?;
                Some(if input(&word) {
                    "/dev/stdin".to_owned()
                } else {
                    word
                })
            };
            let open = |words: Vec<Option<String>>| {
                let words: Vec<_> = words.iter().map(Option::as_deref).collect();
                sinks::shell_stdin(&words) != Stdin::Data
            };
            // A word that may expand to nothing may leave the shell no
            // script: with `x` not set, `bash -o $x tool.sh` gives `-o` the
            // script as its value. So the words are read as they are written
            // and without such words, and the shell counts when either way
            // may leave its program on standard input.
            let stays = |word: &&Node<'_>| !vanishes(**word, s);
            let reads = !exact
                || open(stage.words.iter().map(written).collect())
                || open(stage.words.iter().filter(stays).map(written).collect());
            (reads.then_some(Target::Shell), false)
        }
        // The file of `source` is standard input, or a process substitution,
        // whose commands may print the input. With no file, `source` reads
        // standard input in `fish`.
        Some(Sink::Source)
            if stage
                .words
                .first()
                .is_none_or(|word| substitutes(*word) || sinks::standard_input(text(word))) =>
        {
            (Some(Target::Shell), false)
        }
        Some(Sink::Interpreter(lang)) => {
            let words: Vec<_> = stage.words.iter().map(text).collect();
            match sinks::stdin(lang, placed(lang, &words, stage.own)) {
                Stdin::Program => (Some(Target::Interpreter), false),
                Stdin::Data => (None, false),
                Stdin::Unknown => (None, true),
            }
        }
        _ => (None, false),
    }
}
/// The code of `fish` with its substitutions written as the grammar here
/// reads them: `fish` writes a command substitution as `(…)`, which becomes
/// `$(…)`, and a process substitution as `(… | psub)`, which becomes `<(…)`.
/// A parenthesis in quotes or behind a backslash stays as it is.
fn fish_code(code: &str) -> String {
    let mut out = String::with_capacity(code.len() + 8);
    // Where each open parenthesis stands in `out`, if it was rewritten.
    let mut opens: Vec<Option<usize>> = Vec::new();
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut before = None;
    for c in code.chars() {
        if escaped {
            escaped = false;
            out.push(c);
            before = Some(c);
            continue;
        }
        match c {
            '\\' if !single => {
                escaped = true;
                out.push(c);
            }
            '\'' if !double => {
                single = !single;
                out.push(c);
            }
            '"' if !single => {
                double = !double;
                out.push(c);
            }
            '(' if !single && !double => {
                if before == Some('$') {
                    opens.push(None);
                    out.push(c);
                } else {
                    opens.push(Some(out.len()));
                    out.push_str("$(");
                }
            }
            ')' if !single && !double => {
                let file = opens.pop().flatten().and_then(|at| {
                    let inner = out[at + 2..].trim_end();
                    let stages = inner.strip_suffix("psub")?.trim_end().strip_suffix('|')?;
                    Some((at, stages.trim_end().to_owned()))
                });
                if let Some((at, stages)) = file {
                    out.truncate(at);
                    out.push_str("<(");
                    out.push_str(&stages);
                }
                out.push(c);
            }
            _ => out.push(c),
        }
        before = Some(c);
    }
    out
}
/// The kind of sink that runs what `stage` is fed on standard input: read by
/// the command itself, or by `xargs` in front of it. `exact`, `copies` and the
/// second value are as for `stdin_target`.
fn fed_target(
    stage: &Stage<'_>,
    s: &str,
    exact: bool,
    deadline: Instant,
    copies: &[&str],
) -> (Option<Target>, bool) {
    if stage.reads_pipe {
        (argument_target(stage, s, deadline), false)
    } else {
        stdin_target(stage, s, exact, copies)
    }
}
/// The descriptor that the redirect `n` makes a copy of standard input: the
/// `3` of `3<&0`, or of `3>&0`, which names the same open file.
fn copied<'a>(n: Node<'_>, s: &'a str) -> Option<&'a str> {
    if n.kind() != "file_redirect" {
        return None;
    }
    let mut cursor = n.walk();
    let copies = n
        .children(&mut cursor)
        .any(|part| matches!(part.kind(), "<&" | ">&"));
    let from = n.child_by_field_name("destination")?;
    let to = n.child_by_field_name("descriptor")?;
    let to = &s[to.byte_range()];
    (copies && &s[from.byte_range()] == "0" && to != "0").then_some(to)
}
/// The descriptors that a redirect of the command `command` makes copies of
/// its standard input, as the `3` in `bash /dev/fd/3 3<&0`. The order of the
/// redirects is not read. With `3<&0 < file`, descriptor 3 holds the input
/// from before the second redirect, and Yopo does not tell the two apart.
/// `around` is as for `statements_around`.
fn own_copies<'a, 't>(command: Node<'t>, around: Option<Node<'t>>, s: &'a str) -> Vec<&'a str> {
    // A redirect written before the name is part of the command.
    let mut cursor = command.walk();
    let mut found: Vec<_> = command
        .children_by_field_name("redirect", &mut cursor)
        .filter_map(|redirect| copied(redirect, s))
        .collect();
    // One written after it hangs on a statement around the command, so with
    // none there no statement around it is looked up.
    if !redirect_follows(command, s) {
        return found;
    }
    for statement in statements_around(command, around, s) {
        let mut cursor = statement.walk();
        let redirects = statement.children_by_field_name("redirect", &mut cursor);
        found.extend(redirects.filter_map(|redirect| copied(redirect, s)));
    }
    found
}
/// The descriptors that an `exec` with no command, somewhere under `n`, makes
/// copies of the standard input, as the `3` in `exec 3<&0`. A command under
/// `n` that reads descriptor 3 then reads the input that `n` is given.
fn exec_copies<'a>(n: Node<'_>, s: &'a str, deadline: Instant) -> Vec<&'a str> {
    let mut found = Vec::new();
    let text = &s[n.byte_range()];
    if !text.contains("<&") && !text.contains(">&") {
        return found;
    }
    let mut nodes = vec![n];
    while let Some(n) = nodes.pop() {
        if Instant::now() > deadline {
            break;
        }
        if let Some(number) = copied(n, s) {
            let command = match n.parent() {
                Some(command) if command.kind() == "command" => Some(command),
                _ => owner(n),
            };
            let streams = command
                .is_some_and(|c| matches!(behind_wrappers(c, s, true), Some(Behind::Streams)));
            if streams {
                found.push(number);
            }
        } else if n.named_child_count() > 0 {
            let mut cursor = n.walk();
            nodes.extend(n.named_children(&mut cursor));
        }
    }
    found
}
/// Whether the redirect `n` sets the process substitution `target` as the
/// standard input of its command, as in `< <(…)` or `0< <(…)`.
fn sets_standard_input(n: Node<'_>, target: Node<'_>, s: &str) -> bool {
    let mut cursor = n.walk();
    let reads = n.children(&mut cursor).any(|part| part.kind() == "<");
    let standard_input = n
        .child_by_field_name("descriptor")
        .is_none_or(|descriptor| &s[descriptor.byte_range()] == "0");
    // Not a word that the grammar hung on the redirect, and not `>(…)`.
    let is_target = n
        .child_by_field_name("destination")
        .is_some_and(|first| first.id() == target.id())
        && target.kind() == "process_substitution"
        && s[target.byte_range()].starts_with("<(");
    reads && standard_input && is_target
}
/// Whether the redirect `n` sets the standard input of its command: from a
/// file, a descriptor, a here-string or a here-document. A copy of standard
/// input sets nothing: `<&0`, `< /dev/stdin` and `< /dev/fd/0` hand on the
/// input that the command has already. So does a descriptor in `copies`, which
/// holds a copy of that input: `<&3` and `< /dev/fd/3` after `exec 3<&0`.
fn sets_input(n: Node<'_>, s: &str, copies: &[&str]) -> bool {
    let mut cursor = n.walk();
    let copy = |number: &str| number == "0" || copies.contains(&number);
    let reads = match n.kind() {
        "herestring_redirect" | "heredoc_redirect" => true,
        "file_redirect" => {
            let operator = n
                .children(&mut cursor)
                .find(|part| !part.is_named() && part.kind().starts_with('<'));
            let from = n
                .child_by_field_name("destination")
                .map(|from| &s[from.byte_range()]);
            match (operator.map(|operator| operator.kind()), from) {
                (Some("<&"), Some(from)) if copy(from) => false,
                (Some("<"), Some(from)) => {
                    !literal(from).and_then(sinks::descriptor).is_some_and(copy)
                }
                (operator, _) => operator.is_some(),
            }
        }
        _ => false,
    };
    reads
        && n.child_by_field_name("descriptor")
            .is_none_or(|descriptor| &s[descriptor.byte_range()] == "0")
}
/// Whether a redirect that stands on `n`, a command or a statement around
/// one, sets its standard input. A descriptor that another redirect on `n`
/// makes a copy of that input counts with `copies`, in whichever order the two
/// are written: Yopo does not read the order, so `bash <&3 3<&0` still reads
/// the input it was given.
fn sets_own_input(n: Node<'_>, s: &str, copies: &[&str]) -> bool {
    let mut cursor = n.walk();
    if !n
        .children(&mut cursor)
        .any(|part| sets_input(part, s, copies))
    {
        return false;
    }
    let mut all: Vec<_> = n
        .children(&mut cursor)
        .filter_map(|part| copied(part, s))
        .collect();
    if all.is_empty() {
        return true;
    }
    all.extend_from_slice(copies);
    n.children(&mut cursor)
        .any(|part| sets_input(part, s, &all))
}
/// The command or the group whose standard input the redirect `n` sets to the
/// process substitution `target`, or the assignment that the grammar wraps
/// the redirect around: the `x=$(bash)` of `! x=$(bash) < <(…)`.
fn fed_reader<'t>(n: Node<'t>, target: Node<'_>, s: &str) -> Option<Node<'t>> {
    if !sets_standard_input(n, target, s) {
        return None;
    }
    // A redirect written before the command's name is part of the command.
    match n.parent() {
        Some(command) if command.kind() == "command" => Some(command),
        _ => wrapped(n).filter(|part| {
            part.kind() == "command" || holds_commands(part.kind()) || assigns(*part)
        }),
    }
}
/// The kind of sink that runs what the process substitution `target` prints,
/// where the redirect `n` opens it on a descriptor other than standard input
/// and the command that the redirect stands on names that descriptor as its
/// program: as its standard input (`bash <&3 3< <(…)`, `bash < /dev/fd/3 3<
/// <(…)`), or as its file (`bash /dev/fd/3 3< <(…)`, `source /dev/fd/3 3<
/// <(…)`). A command that does not name the descriptor does not read it, as
/// in `bash 3< <(…)`. Only a redirect on a command is asked: not one on a
/// group, and not one of `exec`, which opens the descriptor for the commands
/// that follow.
fn numbered_target(n: Node<'_>, target: Node<'_>, s: &str, deadline: Instant) -> Option<Target> {
    let number = n
        .child_by_field_name("descriptor")
        .map(|descriptor| &s[descriptor.byte_range()])
        .filter(|number| *number != "0")?;
    let mut cursor = n.walk();
    let opens = n.children(&mut cursor).any(|part| part.kind() == "<")
        && n.child_by_field_name("destination")
            .is_some_and(|first| first.id() == target.id())
        && s[target.byte_range()].starts_with("<(");
    if !opens {
        return None;
    }
    let statement = n.parent()?;
    let reader = match statement.kind() {
        "command" => statement,
        _ => redirected(n).filter(|reader| reader.kind() == "command")?,
    };
    if matches!(behind_wrappers(reader, s, true), Some(Behind::Streams)) {
        return None;
    }
    // Another redirect makes the descriptor the standard input.
    let mut cursor = statement.walk();
    let input = statement.children(&mut cursor).any(|part| {
        if part.kind() != "file_redirect"
            || part
                .child_by_field_name("descriptor")
                .is_some_and(|descriptor| &s[descriptor.byte_range()] != "0")
        {
            return false;
        }
        let mut cursor = part.walk();
        let operator = part
            .children(&mut cursor)
            .find(|sign| !sign.is_named() && sign.kind().starts_with('<'))
            .map(|sign| sign.kind());
        let from = part
            .child_by_field_name("destination")
            .map(|from| &s[from.byte_range()]);
        match (operator, from) {
            (Some("<&"), Some(from)) => from == number,
            (Some("<"), Some(from)) => literal(from).and_then(sinks::descriptor) == Some(number),
            _ => false,
        }
    });
    if input {
        return command_target(reader, s, deadline, 0, &[]);
    }
    // The descriptor is named as the file to run: with it the command runs
    // its input, and without it the command is given a file.
    let named = command_target(reader, s, deadline, 0, &[number]);
    let plain = command_target(reader, s, deadline, 0, &[]);
    named.filter(|_| plain.is_none())
}
/// The kind of sink that runs the standard input of `reader`, where a redirect
/// or a pipe sets that: a command, a group whose commands read it, or `exec`
/// with no command, which sets it for the commands that follow. `fed` keeps the
/// answers, so that each reader is asked once.
fn reader_target(
    reader: Node<'_>,
    s: &str,
    deadline: Instant,
    fed: &mut HashMap<usize, Option<Target>>,
) -> Option<Target> {
    if let Some(known) = fed.get(&reader.id()) {
        return *known;
    }
    let alone = reader.kind() == "command"
        && matches!(behind_wrappers(reader, s, true), Some(Behind::Streams));
    // The grammar reads an assignment with a redirect as a command with no
    // name, and wraps the redirect around one that stands behind `!`, or
    // around two of them. Shells differ on whether its substitutions read
    // what the redirect sets, so they are asked.
    let unnamed = assigns(reader)
        || reader.kind() == "command"
            && reader
                .child_by_field_name("name")
                .is_none_or(|name| name.byte_range().is_empty());
    if alone {
        following_targets(reader, s, deadline, fed);
    } else if unnamed {
        fed.insert(reader.id(), worded_target(reader, s, deadline));
    } else if reader.kind() == "command" {
        // The command runs its input, or writes it into a `>(…)` that does,
        // or an assignment in front of it holds a substitution that does.
        let found = command_target(reader, s, deadline, 0, &[])
            .or_else(|| poured_target(reader, s, deadline))
            .or_else(|| assigned_target(reader, s, deadline));
        fed.insert(reader.id(), found);
    } else {
        let copies = exec_copies(reader, s, deadline);
        let mut ask =
            |command, around| command_target_under(command, around, s, deadline, 0, &copies);
        let found = among_readers(reader, s, deadline, false, &copies, &mut ask);
        fed.insert(reader.id(), found);
    }
    *fed.entry(reader.id()).or_insert(None)
}
/// The kind of sink that runs what the command `command` reads on a standard
/// input that is set for it: the `bash` in `bash < <(…)`, which reads what
/// `… | bash` does. A shell that is given a script reads that input as data, as
/// in `bash tool.sh < <(…)`, and one that is given code hands it to the
/// commands of that code. `depth` counts the code that this is asked inside.
/// `copies` names the descriptors that hold a copy of that input, to which
/// the command's own redirects add: the `3` in `bash /dev/fd/3 3<&0`.
fn command_target(
    command: Node<'_>,
    s: &str,
    deadline: Instant,
    depth: usize,
    copies: &[&str],
) -> Option<Target> {
    command_target_under(command, None, s, deadline, depth, copies)
}
/// As `command_target`, for a command that a walk over the readers of an
/// input came down to. `around` is the outermost statement that the walk came
/// through whose redirects are written after the command, where there is
/// one. It saves looking up what is around the command: see
/// `statements_around`.
fn command_target_under<'t>(
    command: Node<'t>,
    around: Option<Node<'t>>,
    s: &str,
    deadline: Instant,
    depth: usize,
    copies: &[&str],
) -> Option<Target> {
    let mut own = own_copies(command, around, s);
    let copies = if own.is_empty() {
        copies
    } else {
        own.extend_from_slice(copies);
        &own[..]
    };
    // The words are read as they are written first, so that a shell's name
    // among the arguments of another command is not the command: the `bash`
    // in `sudo grep bash`. Where an option that Yopo does not know leaves the
    // command open, any shell after the wrapper counts.
    let behind = |any_shell| behind_wrappers_under(command, around, s, any_shell);
    match behind(false).or_else(|| behind(true))? {
        // The commands that `find` runs read its input.
        Behind::Command(stage) if stage.name == "find" && !stage.reads_pipe => {
            find_target(&stage, s, deadline, depth, None, copies)
        }
        Behind::Command(stage) => fed_target(&stage, s, true, deadline, copies)
            .0
            .or_else(|| coded_target(&stage, s, deadline, depth)),
        Behind::Input | Behind::Shell(_) => Some(Target::Shell),
        Behind::Line(line, _) => read_target(&line, deadline, depth, None),
        Behind::Streams => None,
    }
}
/// The kind of sink that runs the standard input of the shell `stage`, where
/// the shell is given code. The commands of code that is written out read
/// that input as the commands of a group do. Code that is not one static text
/// may run it, so the shell is then linked.
fn coded_target(stage: &Stage<'_>, s: &str, deadline: Instant, depth: usize) -> Option<Target> {
    if stage.reads_pipe || sinks::sink(&stage.name) != Some(Sink::Shell) {
        return None;
    }
    let words = stage_words(stage, s);
    let at = shell_code(&stage.name, &words)??;
    match literal(&s[stage.words[at].byte_range()]) {
        Some(code) => read_target(code, deadline, depth, None),
        None => Some(Target::Shell),
    }
}
/// The names of the functions that a shell's code defines, and those of the
/// code around it.
struct Functions<'a> {
    names: HashSet<String>,
    around: Option<&'a Functions<'a>>,
}
impl Functions<'_> {
    fn defines(&self, name: &str) -> bool {
        self.names.contains(name) || self.around.is_some_and(|around| around.defines(name))
    }
}
/// The kind of sink, among the commands of the shell code `code`, that runs
/// the standard input of the shell that runs the code. The answer is a shell
/// where Yopo cannot read the code and so cannot tell: it does not parse, it
/// is nested too deep, or the deadline passes. `around` names the functions
/// of the code around this one.
fn read_target(
    code: &str,
    deadline: Instant,
    depth: usize,
    around: Option<&Functions<'_>>,
) -> Option<Target> {
    let open = Some(Target::Shell);
    if depth >= 3 {
        return open;
    }
    let Some(parsed) = parse(code, deadline) else {
        return open;
    };
    let root = parsed.tree.root_node();
    if root.has_error() {
        return open;
    }
    let text = parsed.text.as_deref().unwrap_or(code);
    let mut functions = Functions {
        names: HashSet::new(),
        around,
    };
    // A definition is written with parentheses or with the word `function`.
    let mut nodes = Vec::new();
    if text.contains('(') || text.contains("function") {
        nodes.push(root);
    }
    while let Some(n) = nodes.pop() {
        if Instant::now() > deadline {
            return open;
        }
        if n.kind() == "function_definition" {
            let name = n.child_by_field_name("name");
            let name = name.and_then(|name| command_name(&text[name.byte_range()]));
            functions.names.extend(name);
        }
        if n.named_child_count() > 0 {
            let mut cursor = n.walk();
            nodes.extend(n.named_children(&mut cursor));
        }
    }
    let copies = exec_copies(root, text, deadline);
    // The commands that read the input and run none of it.
    let mut takers = Vec::new();
    let mut ask = |command, around| {
        let depth = depth + 1;
        let found = coded_command(command, around, text, deadline, depth, &functions, &copies);
        if found.is_none() {
            takers.push(command);
        }
        found
    };
    among_readers(root, text, deadline, true, &copies, &mut ask)
        .or_else(|| saved_and_run(root, text, &takers, deadline))
}
/// The files that the command `taker` may save its input in: the target of a
/// redirect of its output, the files that `tee` or `sponge` is given, the
/// `of=` of `dd`, and the words of `cp`, `mv`, `ln` or `install` when one of
/// them is standard input. Each is the last part of its path.
fn saved_files<'a>(taker: Node<'_>, s: &'a str) -> Vec<&'a str> {
    let Some(Behind::Command(stage)) = behind_wrappers(taker, s, false) else {
        return Vec::new();
    };
    if sinks::sink(&stage.name).is_some() || reads_nothing(&stage.name) {
        return Vec::new();
    }
    fn file(word: &str) -> Option<&str> {
        let name = basename(literal(word)?);
        (!name.is_empty() && name != "null" && !word.starts_with('-')).then_some(name)
    }
    let words = stage.words.iter().map(|word| &s[word.byte_range()]);
    let mut found: Vec<_> = match stage.name.as_str() {
        "tee" | "sponge" => words.filter_map(file).collect(),
        "dd" => words
            .filter_map(|word| word.strip_prefix("of="))
            .filter_map(file)
            .collect(),
        "cp" | "mv" | "ln" | "install" => {
            let words: Vec<_> = words.collect();
            let copies = words
                .iter()
                .any(|word| literal(word).is_some_and(sinks::standard_input));
            let files = words.into_iter().filter_map(file);
            files.filter(|_| copies).collect()
        }
        _ => Vec::new(),
    };
    // The redirects of its output: those written before the name, and those
    // that hang on the statements around the command.
    let written = |redirect: Node<'_>| {
        let mut cursor = redirect.walk();
        let writes = redirect.kind() == "file_redirect"
            && redirect
                .children(&mut cursor)
                .any(|part| !part.is_named() && part.kind().contains('>'));
        let to = redirect.child_by_field_name("destination")?;
        writes.then(|| file(&s[to.byte_range()])).flatten()
    };
    let mut cursor = taker.walk();
    found.extend(
        taker
            .children_by_field_name("redirect", &mut cursor)
            .filter_map(written),
    );
    let mut statement = taker;
    while let Some(parent) = statement
        .parent()
        .filter(|parent| parent.kind() == "redirected_statement")
    {
        let mut cursor = parent.walk();
        let redirects = parent.children_by_field_name("redirect", &mut cursor);
        found.extend(redirects.filter_map(written));
        statement = parent;
    }
    found
}
/// A shell, where the code under `root` saves its input in a file and then
/// runs that file: `cat > /tmp/x; bash /tmp/x`. `takers` are the commands
/// that read the input, and `saved_files` names the files they may save it
/// in. A file is run when a shell, an interpreter or `source` is given it as
/// a word, or when it is the name of a command, written with a slash. The
/// order of the commands is not read.
fn saved_and_run(
    root: Node<'_>,
    s: &str,
    takers: &[Node<'_>],
    deadline: Instant,
) -> Option<Target> {
    let mut saved = HashSet::new();
    for taker in takers {
        if Instant::now() > deadline {
            return None;
        }
        saved.extend(saved_files(*taker, s));
    }
    if saved.is_empty() {
        return None;
    }
    let is_saved = |word: &str| literal(word).is_some_and(|word| saved.contains(basename(word)));
    let mut nodes = vec![root];
    while let Some(n) = nodes.pop() {
        if Instant::now() > deadline {
            return None;
        }
        if n.kind() == "command" {
            let name = n.child_by_field_name("name");
            let name = name.map_or("", |name| &s[name.byte_range()]);
            if name.contains('/') && is_saved(name) {
                return Some(Target::Shell);
            }
            if let Some(Behind::Command(stage)) = behind_wrappers(n, s, false)
                && sinks::sink(&stage.name).is_some_and(|sink| sink != Sink::Eval)
                && stage
                    .words
                    .iter()
                    .any(|word| is_saved(&s[word.byte_range()]))
            {
                return Some(Target::Shell);
            }
        }
        if n.named_child_count() > 0 {
            let mut cursor = n.walk();
            nodes.extend(n.named_children(&mut cursor));
        }
    }
    None
}
/// The kind of sink, among the commands that the `find` of `stage` runs after
/// `-exec`, `-execdir`, `-ok` or `-okdir`, that runs the standard input of
/// `find`, which those commands read: the `bash` of `find . -exec bash \;`.
fn find_target(
    stage: &Stage<'_>,
    s: &str,
    deadline: Instant,
    depth: usize,
    functions: Option<&Functions<'_>>,
    copies: &[&str],
) -> Option<Target> {
    // One that starts with a wrapper, or with `su`, is read as a line of
    // code, which finds the shell that `sudo -s` or `env -S` starts.
    let line = |run: &[Node<'_>]| {
        let words: Vec<_> = run.iter().map(|word| &s[word.byte_range()]).collect();
        let first = normalized_name(words.first()?)?;
        if depth >= 3 || !wrapper(&first) && first != "su" {
            return None;
        }
        read_target(&words.join(" "), deadline, depth, functions)
    };
    exec_runs(&stage.words, |word| &s[word.byte_range()])
        .into_iter()
        .find_map(|run| {
            run_stage(run, s)
                .and_then(|run| {
                    fed_target(&run, s, true, deadline, copies)
                        .0
                        .or_else(|| coded_target(&run, s, deadline, depth))
                })
                .or_else(|| line(run))
        })
}
/// As `command_target`, for a command of the code that is written out for a
/// shell. A shell is linked unless its words show that its input is data, so
/// the answer is also a shell where Yopo cannot tell what the command runs:
/// its name, the command behind its wrappers, a word of `eval`, the file of
/// `source` or the code of a shell or an interpreter exists only at run time,
/// or it calls one of `functions`, which the code defines. The words of an
/// `eval` that are written out are read as code. `around` is as for
/// `command_target_under`.
fn coded_command<'t>(
    command: Node<'t>,
    around: Option<Node<'t>>,
    s: &str,
    deadline: Instant,
    depth: usize,
    functions: &Functions<'_>,
    copies: &[&str],
) -> Option<Target> {
    let unseen =
        |word: &Node<'_>| substitutes(*word) || command_name(&s[word.byte_range()]).is_none();
    // Most commands have a name that is written out and is neither a wrapper
    // nor a sink. Their other words are not read, which keeps long code fast.
    let name = command.child_by_field_name("name")?;
    let Some(name) = command_name(&s[name.byte_range()]) else {
        return Some(Target::Shell);
    };
    if functions.defines(&name) {
        return Some(Target::Shell);
    }
    let base = basename(&name);
    if !wrapper(base) && sinks::sink(base).is_none() && !matches!(base, "trap" | "find" | "su") {
        return None;
    }
    if let Some(found) = command_target_under(command, around, s, deadline, depth, copies) {
        return Some(found);
    }
    if runs_word(command, s, &unseen) {
        return Some(Target::Shell);
    }
    let Some(Behind::Command(stage)) = behind_wrappers_under(command, around, s, false) else {
        return None;
    };
    // The code that `trap` keeps runs later in the same shell, with its input.
    if stage.name == "trap" {
        let mut words = stage.words.iter().map(|word| &s[word.byte_range()]);
        let action = words.find(|word| !matches!(*word, "--" | "-p" | "-l"))?;
        // With no signal after it, the word names a signal. `-` and an empty
        // word set no code.
        words.next()?;
        if matches!(action, "-" | "''" | "\"\"") {
            return None;
        }
        return match command_name(action) {
            Some(code) => read_target(&code, deadline, depth, Some(functions)),
            None => Some(Target::Shell),
        };
    }
    if stage.name == "find" {
        return find_target(&stage, s, deadline, depth, Some(functions), copies);
    }
    match sinks::sink(&stage.name)? {
        Sink::Eval => {
            let words: Option<Vec<_>> = stage
                .words
                .iter()
                .map(|word| command_name(&s[word.byte_range()]))
                .collect();
            match words {
                Some(words) => read_target(&words.join(" "), deadline, depth, Some(functions)),
                None => Some(Target::Shell),
            }
        }
        Sink::Source => stage
            .words
            .first()
            .is_some_and(unseen)
            .then_some(Target::Shell),
        Sink::Interpreter(lang) => {
            // An option that Yopo does not know leaves open where the
            // program is.
            if fed_target(&stage, s, true, deadline, copies).1 {
                return Some(Target::Interpreter);
            }
            // Code written for the interpreter may start a shell or run text,
            // which Yopo does not follow: the `exec` in `perl -e "exec
            // q(bash)"`. What it starts reads the input of the code around
            // it. `osascript` starts its commands with no input.
            if lang == Lang::Osascript {
                return None;
            }
            let words = stage_words(&stage, s);
            let (at, from) = sinks::code_word(lang, &words)?;
            let runs = inline::scan(lang, &words[at][from..], deadline)
                .is_none_or(|tokens| tokens.execute);
            runs.then_some(Target::Interpreter)
        }
        Sink::Shell => None,
    }
}
/// The commands that `find` runs, among its `words`: for each `-exec`,
/// `-execdir`, `-ok` or `-okdir`, the words up to the `;` or the `+` that
/// closes it, or to the end where none does. `{}` stands for a file's name.
/// `written` gives a word as it is written.
fn exec_runs<W>(words: &[W], written: impl Fn(&W) -> &str) -> Vec<&[W]> {
    let text = |word: &W| command_name(written(word));
    let mut runs = Vec::new();
    let mut at = 0;
    while at < words.len() {
        let opens = text(&words[at])
            .is_some_and(|word| matches!(word.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir"));
        at += 1;
        if !opens {
            continue;
        }
        let closes = |word: &W| text(word).is_some_and(|word| word == ";" || word == "+");
        let end = words[at..]
            .iter()
            .position(closes)
            .map_or(words.len(), |end| at + end);
        runs.push(&words[at..end]);
        at = end + 1;
    }
    runs
}
/// The words that `find` runs, from `exec_runs`, as a command. A shell's name
/// after a wrapper is taken as the command, as it is behind `sudo`.
fn run_stage<'t>(run: &[Node<'t>], s: &str) -> Option<Stage<'t>> {
    let name = |word: &Node<'_>| normalized_name(&s[word.byte_range()]);
    let first = name(run.first()?)?;
    let at = if wrapper(&first) {
        run.iter()
            .position(|word| name(word).is_some_and(|name| sinks::sink(&name).is_some()))?
    } else {
        0
    };
    let words = run[at + 1..].to_vec();
    Some(Stage {
        name: name(&run[at])?,
        own: words.len(),
        words,
        reads_pipe: false,
        placeholder: None,
        null: false,
        runs: None,
    })
}
/// The process substitutions that the command `n`, or the statement around
/// one, writes into: a `>(…)` among its words, or as the target of a redirect
/// of its standard output.
fn poured<'t>(n: Node<'t>, s: &str) -> Vec<Node<'t>> {
    let writes = |inner: &Node<'t>| {
        inner.kind() == "process_substitution" && s[inner.byte_range()].starts_with(">(")
    };
    let mut found = Vec::new();
    let mut cursor = n.walk();
    for part in n.children(&mut cursor) {
        match part.kind() {
            "process_substitution" if writes(&part) => found.push(part),
            "concatenation" => {
                let mut cursor = part.walk();
                found.extend(part.children(&mut cursor).filter(writes));
            }
            "file_redirect" => {
                let output = part
                    .child_by_field_name("descriptor")
                    .is_none_or(|descriptor| &s[descriptor.byte_range()] == "1");
                let to = part.child_by_field_name("destination");
                found.extend(to.filter(|to| output && writes(to)));
            }
            _ => (),
        }
    }
    found
}
/// The kind of sink, among the commands inside a `>(…)` that `command` writes
/// into, that runs what `command` is given or downloads: the `bash` in
/// `tee >(bash)` and in `curl … > >(bash)`. A command that is known to print
/// none of its input hands none on.
fn poured_target(command: Node<'_>, s: &str, deadline: Instant) -> Option<Target> {
    // The statements around the command whose redirects are its own. One
    // around a pipeline belongs to the last stage. The grammar hangs a
    // redirect that follows `a && b` on the two together, and a shell gives
    // it to `b`: a list is asked for its last part only where a redirect
    // comes next, so that a long list with none costs what it did. One that
    // follows `! b` belongs to `b`.
    let listed = redirect_follows(command, s);
    let mut statement = command;
    while let Some(parent) = statement.parent().filter(|parent| match parent.kind() {
        "redirected_statement" | "negated_command" => true,
        "pipeline" => statement.next_named_sibling().is_none(),
        "list" => listed && statement.next_named_sibling().is_none(),
        _ => false,
    }) {
        statement = parent;
    }
    if !s[statement.byte_range()].contains(">(") || !hands_on(command, s) {
        return None;
    }
    let mut inner = poured(command, s);
    let mut around = command;
    while around.id() != statement.id() {
        around = around.parent()?;
        inner.extend(poured(around, s));
    }
    let mut ask = |command, around| command_target_under(command, around, s, deadline, 0, &[]);
    inner.into_iter().find_map(|inner| {
        let mut cursor = inner.walk();
        inner
            .named_children(&mut cursor)
            .find_map(|statement| among_readers(statement, s, deadline, false, &[], &mut ask))
    })
}
/// Whether the pipeline stage `stage` may print the input that it is given,
/// as the `cat` in `cat | bash` does. Yopo cannot tell for most commands, so
/// any stage may, but a command that is known to read no input.
fn hands_on(stage: Node<'_>, s: &str) -> bool {
    let mut command = stage;
    while command.kind() == "redirected_statement" {
        match command.child_by_field_name("body") {
            Some(body) => command = body,
            None => return true,
        }
    }
    let name = Some(command)
        .filter(|command| command.kind() == "command")
        .and_then(|command| command.child_by_field_name("name"))
        .and_then(|name| command_name(&s[name.byte_range()]));
    match name.as_deref() {
        // These print their words, which may hold the input: the `"$x"` in
        // `x=$(cat); echo "$x" | bash`, or `echo "$(cat)" | bash`.
        Some("echo" | "printf") => expands(command),
        Some(name) => !reads_nothing(name),
        None => true,
    }
}
/// Whether the command `name` is known to read no input and to print none of
/// it. `echo` and `printf` print their words, which `hands_on` reads.
fn reads_nothing(name: &str) -> bool {
    matches!(
        name,
        "echo"
            | "printf"
            | ":"
            | "true"
            | "false"
            | "ls"
            | "pwd"
            | "date"
            | "whoami"
            | "id"
            | "uname"
    )
}
/// Whether `n` is or holds an expansion or a substitution, which the shell
/// fills in at run time.
fn expands(n: Node<'_>) -> bool {
    let mut nodes = vec![n];
    while let Some(n) = nodes.pop() {
        if matches!(
            n.kind(),
            "simple_expansion" | "expansion" | "command_substitution" | "process_substitution"
        ) {
            return true;
        }
        let mut cursor = n.walk();
        nodes.extend(n.named_children(&mut cursor));
    }
    false
}
/// Whether the commands of the process substitution `n` may print the input
/// they are given, as the `cat` in `<(cat)` does: any command may, but one
/// that is known to read none, and a pipeline that such a command cuts.
fn prints_input(n: Node<'_>, s: &str) -> bool {
    let mut cursor = n.walk();
    n.named_children(&mut cursor)
        .any(|statement| match statement.kind() {
            "pipeline" => {
                let mut cursor = statement.walk();
                statement
                    .named_children(&mut cursor)
                    .filter(|stage| stage.kind() != "comment")
                    .all(|stage| hands_on(stage, s))
            }
            _ => hands_on(statement, s),
        })
}
/// Whether a redirect on `n`, a command or a statement around one, sets a
/// standard input that is not written out: a here-string or a here-document
/// that the shell expands, or `< <(…)` whose commands may print the input they
/// are given. In code, such an input may hold the input of the code: the
/// `"$x"` in `x=$(cat); bash <<< "$x"`.
fn unwritten_input(n: Node<'_>, s: &str) -> bool {
    let mut cursor = n.walk();
    n.children(&mut cursor).any(|part| {
        if !sets_input(part, s, &[]) {
            return false;
        }
        match part.kind() {
            "herestring_redirect" => expands(part),
            // The words that the grammar hangs on the redirect are not its text.
            "heredoc_redirect" => {
                let mut cursor = part.walk();
                part.children(&mut cursor)
                    .any(|body| body.kind() == "heredoc_body" && expands(body))
            }
            _ => part
                .child_by_field_name("destination")
                .filter(|from| from.kind() == "process_substitution")
                .is_some_and(|from| prints_input(from, s)),
        }
    })
}
/// The first answer that `ask` gives for a command under `n` that reads the
/// standard input `n` is given: a command of a group, the first stage of a
/// pipeline, a branch, or the body of a loop. A command that sets its own
/// input does not read it, nor does the body of a function. The commands of a
/// substitution are asked too: `$(…)`, backticks and `<(…)` run them with the
/// input of the command they are a word of, and a shell expands the words of
/// a command before it applies the command's redirects, so they read it even
/// where the command sets its own input. Whether that holds for an assignment
/// with a redirect differs between shells, so there they are asked as well.
/// A later stage of a pipeline reads what the stage before it prints. With
/// `through`, it is asked as long as every stage before it may hand the input
/// on. Without, it is not asked. `None` also when the deadline passes.
/// `copies` names the descriptors that hold a copy of the input `n` is given:
/// a command that takes its input from one of them still reads that input.
/// `ask` is given the command, and the outermost statement that this walk
/// came through whose redirects are written after the command, where there
/// is one: `statements_around` says what that saves.
fn among_readers<'t, T>(
    n: Node<'t>,
    s: &str,
    deadline: Instant,
    through: bool,
    copies: &[&str],
    ask: &mut dyn FnMut(Node<'t>, Option<Node<'t>>) -> Option<T>,
) -> Option<T> {
    // The words of a command are read only where one may hold a substitution,
    // which keeps long code fast.
    let deep = may_substitute(&s[n.byte_range()]);
    // In code, what a command writes into `>(…)` may be its input, as what
    // it prints to the next stage of a pipeline may be.
    let pours = through && s[n.byte_range()].contains(">(");
    // By the command that the redirects of a statement belong to, the
    // statement. A statement is walked before the commands inside it, so the
    // outermost one is kept.
    let mut around: HashMap<usize, Node<'t>> = HashMap::new();
    let mut nodes = vec![n];
    while let Some(n) = nodes.pop() {
        if Instant::now() > deadline {
            return None;
        }
        // A word holds no command, unless it holds a substitution.
        if n.named_child_count() == 0 {
            continue;
        }
        let mut cursor = n.walk();
        match n.kind() {
            "command" => {
                let own = own_input(n, s, through, copies);
                if !own && let Some(found) = ask(n, around.get(&n.id()).copied()) {
                    return Some(found);
                }
                if deep {
                    nodes.extend(n.named_children(&mut cursor));
                }
                if pours && !own && hands_on(n, s) {
                    for inner in poured(n, s) {
                        nodes.extend(inner.named_children(&mut cursor));
                    }
                }
            }
            "pipeline" => nodes.extend(reading_stages(n, s, through, false)),
            "redirected_statement" => {
                let body = n.child_by_field_name("body");
                if let Some(last) = trailing(n).filter(|last| last.kind() == "command") {
                    around.entry(last.id()).or_insert(n);
                }
                let own = own_input(n, s, through, copies);
                if pours && !own && hands_on(n, s) {
                    for inner in poured(n, s) {
                        nodes.extend(inner.named_children(&mut cursor));
                    }
                }
                // The targets of the redirects may be substitutions.
                if deep {
                    nodes.extend(n.children_by_field_name("redirect", &mut cursor));
                }
                match body {
                    // A redirect around a pipeline belongs to its last stage.
                    Some(body) if body.kind() == "pipeline" => {
                        nodes.extend(reading_stages(body, s, through, own));
                    }
                    Some(body) if !own => nodes.push(body),
                    // A redirect that follows a list belongs to its last
                    // command. The others read the input around them.
                    Some(body) if body.kind() == "list" => {
                        let mut parts = list_parts(body);
                        match parts.pop() {
                            // Of a pipeline at its end, the last stage alone.
                            Some(last) if last.kind() == "pipeline" => {
                                nodes.extend(reading_stages(last, s, through, true));
                            }
                            // Its words are expanded with the input around it.
                            Some(last) if deep => {
                                if let Some(last) = worded(last) {
                                    let mut cursor = last.walk();
                                    nodes.extend(last.named_children(&mut cursor));
                                }
                            }
                            _ => (),
                        }
                        nodes.extend(parts);
                    }
                    // The words of the command that sets its own input.
                    Some(body) if deep => {
                        if let Some(body) = worded(body) {
                            let mut cursor = body.walk();
                            nodes.extend(body.named_children(&mut cursor));
                        }
                    }
                    _ => (),
                }
            }
            "function_definition" => (),
            // `>(…)` reads what is written to it, which is not this input.
            "process_substitution" if !s[n.byte_range()].starts_with("<(") => (),
            _ => nodes.extend(n.named_children(&mut cursor)),
        }
    }
    None
}
/// The command or the assignment that `part` is, alone or behind `!`: one
/// whose words a shell expands with the input around it. The grammar wraps a
/// redirect that follows `! x=$(…)` or `! echo $(…)` around the `!` as well.
fn worded(part: Node<'_>) -> Option<Node<'_>> {
    let part = positive(part);
    (part.kind() == "command" || assigns(part)).then_some(part)
}
/// Whether a redirect on `n` sets a standard input of its own, so that `n`
/// does not read the input around it. In code, which `coded` says, an input
/// that is not written out does not count: it may hold the input of the code.
fn own_input(n: Node<'_>, s: &str, coded: bool, copies: &[&str]) -> bool {
    sets_own_input(n, s, copies) && !(coded && unwritten_input(n, s))
}
/// Whether the stage `stage` is one command whose words a shell expands with
/// the input of the stage, under a redirect or a `!`. A statement that holds
/// commands is asked as a reader instead, and a function that is defined
/// there does not run.
fn expands_words(stage: Node<'_>) -> bool {
    let mut n = stage;
    loop {
        let inner = match n.kind() {
            "redirected_statement" => n.child_by_field_name("body"),
            "negated_command" => n.named_child(0),
            "function_definition" | "pipeline" | "list" => return false,
            kind => return !holds_commands(kind),
        };
        match inner {
            Some(inner) => n = inner,
            None => return false,
        }
    }
}
/// The kind of sink, among the commands of a substitution in the words of
/// `stage`, that runs the input `stage` is given: the `bash` in
/// `… | echo $(bash)`. The stage itself is not asked.
fn worded_target(stage: Node<'_>, s: &str, deadline: Instant) -> Option<Target> {
    if !may_substitute(&s[stage.byte_range()]) {
        return None;
    }
    let mut ask = |command, around| command_target_under(command, around, s, deadline, 0, &[]);
    let mut cursor = stage.walk();
    stage
        .named_children(&mut cursor)
        .find_map(|word| among_readers(word, s, deadline, false, &[], &mut ask))
}
/// The kind of sink, among the commands of a substitution in an assignment
/// that stands in front of the name of `command`, that runs the input a
/// redirect sets for `command`: the `bash` in `x=$(bash) cat < <(…)`. Shells
/// differ on whether such a substitution reads what the redirect sets, so it
/// is asked, as it is for an assignment with no command: see `reader_target`.
/// With no `!` the grammar also takes what follows an assignment and its
/// redirect into one command with them, whose name is then the `cat` of
/// `x=$(bash) < <(…) | cat`, the `true` of `… && true`, or the first word of
/// the next line. The arguments of the command are not asked: a shell expands
/// them with the input around the command, before the redirect sets its own.
///
/// The grammar reads the `0` of `x=$(bash) 0< <(…)` as the name of a command
/// too. That is an assignment whose redirect has a number, and it is left as
/// it was read before: its substitutions are not asked here.
fn assigned_target(command: Node<'_>, s: &str, deadline: Instant) -> Option<Target> {
    let numbered = command
        .child_by_field_name("name")
        .and_then(|name| name.named_child(0))
        .is_some_and(|word| descriptor(&word, s));
    if numbered {
        return None;
    }
    let mut ask = |command, around| command_target_under(command, around, s, deadline, 0, &[]);
    let mut cursor = command.walk();
    command
        .named_children(&mut cursor)
        .filter(|part| part.kind() == "variable_assignment")
        .filter(|part| may_substitute(&s[part.byte_range()]))
        .find_map(|part| among_readers(part, s, deadline, false, &[], &mut ask))
}
/// The stages of `pipeline` that may read the input that the pipeline is
/// given: the first, and with `through` each later one as long as every stage
/// before it may hand the input on. `own_last` says that a redirect around the
/// pipeline sets the input of its last stage, which then reads that instead.
fn reading_stages<'t>(pipeline: Node<'t>, s: &str, through: bool, own_last: bool) -> Vec<Node<'t>> {
    let mut cursor = pipeline.walk();
    let mut stages: Vec<_> = pipeline
        .named_children(&mut cursor)
        .filter(|stage| stage.kind() != "comment")
        .collect();
    let all = stages.len();
    let reads = if through {
        let stops = stages.iter().position(|stage| !hands_on(*stage, s));
        stops.map_or(all, |stops| stops + 1)
    } else {
        1
    };
    stages.truncate(reads);
    if own_last && reads == all && all > 1 {
        stages.pop();
    }
    stages
}
/// The `exec` with no command that `statement` is, when a redirect sets its
/// standard input, and whether the input that an earlier `exec` set is still
/// counted after it. The grammar hangs a redirect that follows `a && exec` on
/// the two together, and a shell gives it to the `exec`, which then runs only
/// if the list reaches it: the earlier input may still hold. One that follows
/// `! exec` belongs to the `exec`, which always runs. The earlier input is
/// counted after that one too, which errs towards a warning.
fn input_exec<'t>(statement: Node<'t>, s: &str) -> Option<(Node<'t>, bool)> {
    let mut command = statement;
    let (mut input, mut keeps) = (false, false);
    loop {
        command = match command.kind() {
            "redirected_statement" => {
                let mut cursor = command.walk();
                input |= command
                    .children_by_field_name("redirect", &mut cursor)
                    .any(|redirect| sets_input(redirect, s, &[]));
                command.child_by_field_name("body")?
            }
            "list" => {
                keeps = true;
                last_stage(command)?
            }
            "negated_command" => {
                keeps = true;
                command.named_child(0)?
            }
            _ => break,
        };
    }
    if command.kind() != "command" {
        return None;
    }
    let mut cursor = command.walk();
    input |= command
        .children(&mut cursor)
        .any(|part| sets_input(part, s, &[]));
    (input && matches!(behind_wrappers(command, s, true), Some(Behind::Streams)))
        .then_some((command, keeps))
}
/// Record in `fed` the kind of sink that runs the standard input that each
/// `exec` with no command sets, for every such `exec` among the statements
/// that `command` stands with. The input holds for the statements that follow,
/// up to the next `exec` that sets it again. The statements are read once for
/// all of them.
fn following_targets(
    command: Node<'_>,
    s: &str,
    deadline: Instant,
    fed: &mut HashMap<usize, Option<Target>>,
) {
    // The statement with its redirects. `a && b` holds its commands as one,
    // and `! b` holds `b`.
    let mut statement = command;
    while let Some(parent) = statement.parent().filter(|parent| {
        matches!(
            parent.kind(),
            "redirected_statement" | "list" | "negated_command"
        )
    }) {
        statement = parent;
    }
    // In a pipeline, `exec` runs apart from the commands that follow.
    let Some(parent) = statement.parent().filter(|p| p.kind() != "pipeline") else {
        return;
    };
    let mut cursor = parent.walk();
    let mut statements: Vec<_> = parent.named_children(&mut cursor).collect();
    statements.reverse();
    // Each `exec` whose input no command has been found to run yet. One that
    // ends a list or stands behind `!` leaves the earlier ones open.
    let mut open: Vec<usize> = Vec::new();
    while let Some(next) = statements.pop() {
        if Instant::now() > deadline {
            return;
        }
        if next.kind() == "list" {
            let mut cursor = next.walk();
            let parts: Vec<_> = next.named_children(&mut cursor).collect();
            statements.extend(parts.into_iter().rev());
            continue;
        }
        let exec = input_exec(next, s);
        // The commands of a list in front of its `exec` read the input that
        // was set before the list.
        if !open.is_empty() && exec.is_none_or(|(_, keeps)| keeps) {
            let mut ask =
                |command, around| command_target_under(command, around, s, deadline, 0, &[]);
            if let Some(target) = among_readers(next, s, deadline, false, &[], &mut ask) {
                for earlier in open.drain(..) {
                    fed.insert(earlier, Some(target));
                }
            }
        }
        if let Some((exec, keeps)) = exec {
            if !keeps {
                open.clear();
            }
            fed.insert(exec.id(), None);
            open.push(exec.id());
        }
    }
}
/// As `unwrapped`, with what a reader of the stage needs to know about it.
fn unwrapped_stage<'t>(command: Node<'t>, source: &str) -> Option<Stage<'t>> {
    staged(command, source, true)
}
/// The command with the wrappers in front of it skipped. With `any_shell`, a
/// shell's name anywhere after a wrapper such as `sudo` is taken as the
/// command, without reading the wrapper's words.
fn staged<'t>(command: Node<'t>, source: &str, any_shell: bool) -> Option<Stage<'t>> {
    match behind_wrappers(command, source, any_shell)? {
        Behind::Command(stage) => Some(stage),
        Behind::Input | Behind::Shell(_) | Behind::Line(..) | Behind::Streams => None,
    }
}
/// How a shell takes what the stage before it prints.
#[derive(Clone, Copy)]
enum Reader<'a, 't> {
    /// On its standard input, where it is known to read its program.
    Program,
    /// On its standard input. Whether the words of this shell leave its
    /// program there is asked only where the answer decides what is read.
    Shell(Node<'t>),
    /// As its code, which `xargs` builds from the text for this stage.
    Code(&'a Stage<'t>),
}
/// What stands behind the wrappers in front of a command.
enum Behind<'t> {
    Command(Stage<'t>),
    /// No command is written: `xargs` runs what it reads as one. The words
    /// behind it end at a wrapper, as in `xargs sudo`, so the first word it
    /// appends is the command, or its placeholder stands where the command's
    /// name does, as in `xargs -I{} {}`.
    Input,
    /// No command is written, and the command that is named here starts a
    /// shell, which reads its program from standard input: `sudo -s`, `sudo
    /// -i`, `doas -s`, `script` with at most a file, and `su` with at most a
    /// login.
    Shell(String),
    /// The command is in the string of `env -S`. This is the line of shell
    /// code that does what `env` does with it, and the words that are written
    /// after the string, which end that line.
    Line(String, Vec<Node<'t>>),
    /// No command is written: `exec` stands alone, or behind `builtin`,
    /// `command` or one of zsh's prefixes, and its redirects set the streams
    /// of the commands that follow.
    Streams,
}
/// As `staged`, and also says when `xargs` runs what it reads as the command.
fn behind_wrappers<'t>(command: Node<'t>, source: &str, any_shell: bool) -> Option<Behind<'t>> {
    behind_wrappers_under(command, None, source, any_shell)
}
/// As `behind_wrappers`, for a command that a walk came down to. `around` is
/// as for `statements_around`.
fn behind_wrappers_under<'t>(
    command: Node<'t>,
    around: Option<Node<'t>>,
    source: &str,
    any_shell: bool,
) -> Option<Behind<'t>> {
    let mut cursor = command.walk();
    let arguments = command.children_by_field_name("argument", &mut cursor);
    let words: Vec<_> = std::iter::once(command.child_by_field_name("name")?)
        .chain(arguments.filter(|word| !descriptor(word, source)))
        .chain(hung_words(command, around, source))
        .collect();
    let name = |word: &Node| normalized_name(&source[word.byte_range()]);
    // The command is the word `at`. The words that the grammar hung on a
    // redirect start where the command's node ends.
    let stage = |name: String, at: usize| {
        let before = |word: &&Node<'_>| word.start_byte() < command.end_byte();
        let rest = &words[at + 1..];
        Stage {
            name,
            own: if before(&&words[at]) {
                rest.iter().take_while(before).count()
            } else {
                rest.len()
            },
            words: rest.to_vec(),
            reads_pipe: false,
            placeholder: None,
            null: false,
            runs: None,
        }
    };
    // Whether the words after the `su` that is the word `at` are its own
    // options and at most a login. It then starts the login's shell with no
    // command. The words after a login go to that shell, and are not read.
    let logs_in = |at: usize| {
        let mut login = false;
        words[at + 1..].iter().all(|word| {
            match folded(&source[word.byte_range()]).strip_prefix('-') {
                Some(cluster) => !login && cluster.chars().all(|c| "flm".contains(c)),
                None => !std::mem::replace(&mut login, true),
            }
        })
    };
    let mut current = name(&words[0])?;
    if !wrapper(&current) {
        if current == "su" && logs_in(0) {
            return Some(Behind::Shell(current));
        }
        return Some(Behind::Command(stage(current, 0)));
    }
    // An option may take a value (`sudo -u root sh`), so which word the wrapper
    // runs is not always knowable. Any shell after a wrapper counts as the
    // command: that can only raise a verdict. A wrapper that sets how the
    // command runs is read word by word instead, so `timeout 5 grep bash` stays
    // a `grep`. So is one of the shell's own prefixes, which takes no options.
    // The rule holds from the first wrapper that is neither, so behind
    // `noglob` or `timeout 5` a `sudo` reads as it does alone.
    let loose = |wrapper: &str| any_shell && !sets_run(wrapper) && !prefix(wrapper);
    // The first shell's name after the word `at`.
    let shell_after = |at: usize| {
        let found = words[at + 1..]
            .iter()
            .position(|word| name(word).is_some_and(|n| shell(&n)))?;
        Some(at + 1 + found)
    };
    // Whether the options of the `command` that is the word `at` make it say
    // what a name stands for. It then runs nothing, whatever word follows.
    let describes = |at: usize| {
        words[at + 1..]
            .iter()
            .map(|word| folded(&source[word.byte_range()]))
            .take_while(|word| word.starts_with('-') && word != "--")
            .any(|word| only_describes("command", &word))
    };
    if current == "command" && describes(0) {
        return None;
    }
    if loose(&current)
        && let Some(at) = shell_after(0)
    {
        return Some(Behind::Command(stage(name(&words[at])?, at)));
    }
    let mut reads_pipe = current == "xargs";
    let mut placeholder: Option<Placeholder> = None;
    let mut null = false;
    let mut runs = None;
    // Whether an option of the wrapper starts a shell where no command
    // follows, and whether one makes `script` play a session back.
    let (mut starts, mut plays) = (false, false);
    // The words the wrapper takes before the command it runs.
    let mut operands = wrapper_operands(&current);
    let mut at = 1;
    while let Some(word) = words.get(at) {
        let text = folded(&source[word.byte_range()]);
        let text = text.as_ref();
        let skipped = wrapper_setting(&current, text);
        if skipped == usize::MAX {
            // The string of `env -S` holds the command. Where a shell is named
            // after the option as a word of its own, the line is left to the
            // looser reading, which takes that shell as the command.
            let next = words.get(at + 1).map(|next| &source[next.byte_range()]);
            if current == "env"
                && !reads_pipe
                && shell_after(at - 1).is_none()
                && let Some((pieces, separate)) = split_string(&source[word.byte_range()], next)
            {
                let after = words[at + 1 + usize::from(separate)..].to_vec();
                let written = after
                    .iter()
                    .map(|word| source[word.byte_range()].to_owned());
                let line = split_line(&pieces, written)?;
                return Some(Behind::Line(line, after));
            }
            // An option that Yopo does not know. Written last, it leaves what
            // `xargs` appends as the command, or as its value and the command.
            let appended = reads_pipe && current != "xargs" && placeholder.is_none();
            return (appended && at + 1 == words.len()).then_some(Behind::Input);
        }
        starts |= starts_shell(&current, text);
        plays |= plays_back(&current, text);
        if current == "xargs" && skipped > 0 {
            let next = words
                .get(at + 1)
                .map(|next| folded(&source[next.byte_range()]));
            placeholder = xargs_placeholder(text, next.as_deref()).or(placeholder);
            null |= xargs_flags(text).contains('0');
            // The last of `-n` and `-L` is the one in force.
            runs = xargs_run(text, next.as_deref()).or(runs);
        }
        if skipped == 0 && operands > 0 {
            operands -= 1;
        } else if skipped == 0 {
            // The word that names the command. `xargs` puts what it reads there.
            let written = literal(text).unwrap_or(text);
            if placeholder.as_ref().is_some_and(|placeholder| {
                if placeholder.whole {
                    written == placeholder.text
                } else {
                    written.contains(&placeholder.text)
                }
            }) {
                return Some(Behind::Input);
            }
            current = name(word)?;
            if !wrapper(&current) {
                if current == "su" && !reads_pipe && logs_in(at) {
                    return Some(Behind::Shell(current));
                }
                return Some(Behind::Command(Stage {
                    reads_pipe,
                    placeholder,
                    null,
                    runs,
                    ..stage(current, at)
                }));
            }
            if current == "command" && describes(at) {
                return None;
            }
            reads_pipe |= current == "xargs";
            operands = wrapper_operands(&current);
            (starts, plays) = (false, false);
            if loose(&current)
                && let Some(at) = shell_after(at)
            {
                return Some(Behind::Command(Stage {
                    reads_pipe,
                    placeholder,
                    null,
                    runs,
                    ..stage(name(&words[at])?, at)
                }));
            }
        }
        at += skipped.max(1);
    }
    // The words end at a wrapper. With a placeholder set, `xargs` appends
    // nothing, and alone it runs its own `echo`.
    if reads_pipe && current != "xargs" && placeholder.is_none() {
        return Some(Behind::Input);
    }
    // The words end at a wrapper that starts a shell with no command. Behind
    // `xargs`, that shell is given no input to read.
    let shell = match current.as_str() {
        "sudo" | "doas" => starts,
        "script" => !plays,
        _ => false,
    };
    if shell && !reads_pipe {
        return Some(Behind::Shell(current));
    }
    // `exec` alone, or behind words that leave it the shell's own: `builtin
    // exec` and `command exec` set the shell's streams as `exec` does.
    let own = |word: &Node<'_>| {
        name(word).is_some_and(|name| prefix(&name) || matches!(name.as_str(), "command" | "exec"))
    };
    (current == "exec" && words.iter().all(own)).then_some(Behind::Streams)
}
/// The sink that runs what `n` prints, when a substitution around `n` stands
/// where the enclosing command takes its code. `layer` keeps what that command
/// does with its words, and what reads each substitution that a redirect sets
/// as standard input.
fn substituted(n: Node<'_>, source: &str, deadline: Instant, layer: &mut Layer) -> Option<Target> {
    // `word` ends as the enclosing command's own argument.
    let (mut word, mut enclosing) = (n, n.parent()?);
    let mut printed = false;
    while enclosing.kind() != "command" {
        // A word that the grammar hung on a redirect is the command's argument.
        if let Some(command) = layer.taker(enclosing, word, source) {
            enclosing = command;
            break;
        }
        // The target of a redirect feeds a stream. It is not an argument. The
        // stream can be the standard input of a sink.
        if word.kind() == "process_substitution" && enclosing.kind() == "file_redirect" {
            // Every command inside the substitution asks, and the answer is
            // worked out once, by the redirect.
            let numbered = match layer.fed.get(&enclosing.id()) {
                Some(known) => *known,
                None => {
                    let found = numbered_target(enclosing, word, source, deadline);
                    layer.fed.insert(enclosing.id(), found);
                    found
                }
            };
            if numbered.is_some() {
                return numbered;
            }
            let reader = fed_reader(enclosing, word, source)?;
            return reader_target(reader, source, deadline, &mut layer.fed);
        }
        printed |= enclosing.kind() == "command_substitution";
        (word, enclosing) = (enclosing, enclosing.parent()?);
    }
    let uses = layer.uses(enclosing, source, deadline);
    let sink = uses.sink?;
    let runs = if word.kind() == "process_substitution" {
        // `>(…)` takes the sink's output and hands it nothing.
        source[word.byte_range()].starts_with("<(") && uses.files.contains(&word.id())
    } else {
        printed && uses.code.contains(&word.id())
    };
    runs.then_some(match sink {
        Sink::Interpreter(_) => Target::Interpreter,
        Sink::Shell | Sink::Eval | Sink::Source => Target::Shell,
    })
}
/// Whether `&` directly follows the command, or the pipeline or redirected
/// statement that contains it.
fn backgrounded(mut n: Node<'_>) -> bool {
    while let Some(parent) = n
        .parent()
        .filter(|p| matches!(p.kind(), "pipeline" | "redirected_statement"))
    {
        n = parent;
    }
    n.next_sibling().is_some_and(|next| next.kind() == "&")
}
fn basename(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s).trim_start_matches('=')
}
pub fn listed(s: &str) -> bool {
    matches!(
        s,
        "https://sh.rustup.rs"
            | "https://sh.rustup.rs/"
            | "https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh"
    ) || s
        .strip_prefix("https://raw.githubusercontent.com/nvm-sh/nvm/")
        .and_then(|t| t.strip_suffix("/install.sh"))
        .is_some_and(|v| {
            !v.is_empty()
                && v.split('.')
                    .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric()))
        })
}

impl Scan {
    /// Record that text at `line` was not read.
    fn unread(&mut self, line: usize) {
        self.unread = true;
        self.report.partial(line);
    }
    fn nested(&mut self, line: usize, kind: &'static str, text: &str, depth: usize) {
        self.derived(line, kind, text, depth, false);
    }
    /// Read the command that `word` gives a later `rsync` to run, where it
    /// sets `RSYNC_RSH`.
    fn rsync_shell(&mut self, line: usize, word: &str, depth: usize) {
        if let Some(run) = rules::rsync_shell(word) {
            self.nested(line, "Text passed to the shell", &run, depth);
        }
    }
    /// Analyze `text` as a layer of its own. `own_shell` is the value of
    /// `Scan::own_shell` while that layer is read.
    fn derived(
        &mut self,
        line: usize,
        kind: &'static str,
        text: &str,
        depth: usize,
        own_shell: bool,
    ) {
        self.derived_as(line, kind, text, text, depth, own_shell);
    }
    /// As `derived`, where the report shows `shown` for the layer and `text`
    /// is what is read.
    fn derived_as(
        &mut self,
        line: usize,
        kind: &'static str,
        shown: &str,
        text: &str,
        depth: usize,
        own_shell: bool,
    ) {
        let outer = std::mem::replace(&mut self.own_shell, own_shell);
        // Text read out of another text is not the upload that was asked about.
        let public_keys_only = std::mem::replace(&mut self.public_keys_only, false);
        let parent = self.report.evidence.position;
        if let Some(layer) = self.report.preview(line, kind, shown) {
            self.report.evidence.position = report::Position {
                layer,
                row: 1,
                span: parent.span,
            };
            self.layer(text, depth + 1, Some(line));
            self.report.evidence.position = parent;
        } else {
            self.unshown(line, |scan| scan.layer(text, depth + 1, Some(line)));
        }
        self.own_shell = outer;
        self.public_keys_only = public_keys_only;
    }
    /// Read a nested text at `line` that the report has no layer left to
    /// show, and the report says so. The text is still read for what it does:
    /// texts that find nothing must not use up the layers and hide a later one
    /// that does. What `read` finds is reported at the place of the text.
    fn unshown(&mut self, line: usize, read: impl FnOnce(&mut Self)) {
        let parent = self.report.evidence.position;
        self.unread(line);
        let findings = self.report.findings.len();
        let indicators = self.report.evidence.indicators.len();
        let runs = self.runs.len();
        let quoted = self.quoted.len();
        let stretches = self.stretches.len();
        read(self);
        self.report.evidence.position = parent;
        self.report.unshown(findings, indicators);
        // A command that a `find` in this text runs is read later, and it is
        // reported at the place of the text too, as quoted code in it is. So
        // is a stretch of the text that was put aside.
        for run in self.runs.iter_mut().skip(runs) {
            run.position = parent;
        }
        for code in self.quoted.iter_mut().skip(quoted) {
            code.position = parent;
        }
        for stretch in self.stretches.iter_mut().skip(stretches) {
            stretch.position = parent;
        }
    }
    fn layer(&mut self, s: &str, depth: usize, origin: Option<usize>) {
        let line = origin.unwrap_or(1);
        if depth > 3 || (depth > 0 && s.len() > self.remaining) || Instant::now() > self.stop {
            self.unread(line);
            return;
        }
        if s.trim().is_empty() {
            self.report.partial(line);
            return;
        }
        if depth > 0 {
            self.remaining -= s.len();
        }
        if let Some((i, _)) = s
            .split('\n')
            .enumerate()
            .find(|(_, l)| l.chars().any(invisible))
        {
            self.report.evidence.position.row = i + 1;
            self.report.add(
                origin.unwrap_or(i + 1),
                10,
                "invisible",
                "The text contains invisible or control characters.",
            );
        }
        self.report.evidence.position.row = 1;
        let Some(parsed) = parse(s, self.deadline) else {
            self.unread(line);
            return;
        };
        // A tree that was dropped may have had nodes with the ids of this
        // one's.
        self.before.clear();
        // What one stage hands to the next was not read here.
        if let Some(row) = parsed.unpiped {
            self.report.evidence.position.row = row;
            self.unread(origin.unwrap_or(row));
            self.report.evidence.position.row = 1;
        }
        // The grammar misread this text, so its reading stays partial.
        if let Some(row) = parsed.joined {
            self.report.evidence.position.row = row;
            self.report.partial(origin.unwrap_or(row));
            self.report.evidence.position.row = 1;
        }
        // The tree holds no `!`, `time`, `coproc` or `repeat` for a form on
        // these lines, and each keeps the reading of its line partial.
        for &row in &parsed.fronts {
            self.report.evidence.position.row = row;
            self.report.partial(origin.unwrap_or(row));
        }
        self.report.evidence.position.row = 1;
        let given = s;
        let s = parsed.text.as_deref().unwrap_or(given);
        let root = parsed.tree.root_node();
        let before = self.commands;
        if root.has_error() {
            self.unread(line);
        }
        let mut layer = Layer {
            copying: s.contains("<&") || s.contains(">&"),
            ..Layer::default()
        };
        // The stage after the pipe that follows a group, by each command of
        // the group that prints into that pipe. The walk meets a group
        // before the commands that it holds.
        let mut readers = HashMap::new();
        // Where the last stretch ends that was read as a line of its own for
        // the command after an assignment and its redirect.
        let mut apart_until = 0;
        // Without a variable, no command reads a file that a loop names.
        let variables = s.contains('$');
        let mut stack = vec![(root, 0)];
        while let Some((n, d)) = stack.pop() {
            self.report.evidence.position.row = n.start_position().row + 1;
            if depth == 0 {
                self.report.evidence.position.span =
                    Some(parsed.span(n.start_byte(), n.end_byte()));
            }
            let at = origin.unwrap_or(n.start_position().row + 1);
            if Instant::now() > self.stop {
                self.unread(at);
                break;
            }
            // A node this deep is not read, and neither is what it holds. The
            // walk goes on with what comes after it.
            if d > 96 {
                self.unread(at);
                continue;
            }
            // The walk meets a loop before the commands in its body, which
            // can read the files that the loop names.
            if variables && matches!(n.kind(), "for_statement" | "while_statement") {
                layer.feeds.enter_loop(n, s, self.deadline);
            }
            match n.kind() {
                "command" => {
                    self.commands += 1;
                    // `security 2>/dev/null dump-keychain`: the grammar hangs
                    // the argument on the redirect. The evidence runs to it.
                    let hung = hung_words(n, None, s);
                    if depth == 0
                        && let Some(last) = hung.last()
                    {
                        self.report.evidence.position.span =
                            Some(parsed.span(n.start_byte(), last.end_byte()));
                    }
                    let reader = readers.get(&n.id()).copied();
                    self.command(n, &hung, s, (at, depth), &mut layer, reader);
                }
                "concatenation"
                    if n.parent().is_some_and(|p| p.kind() == "command_name")
                        && command_name(&s[n.byte_range()]).is_some() => {}
                "program"
                | "list"
                | "pipeline"
                | "comment"
                | "command_name"
                | "word"
                | "string"
                | "string_content"
                | "raw_string"
                | "number"
                | "command_substitution" => (),
                // Every redirect is read, wherever it hangs.
                "file_redirect" => {
                    self.redirect(n, s, at);
                    self.report.partial(at);
                }
                // Set before a command, by `export` or on its own, the
                // variable gives a later `rsync` a command to run.
                "variable_assignment" => {
                    self.report.partial(at);
                    self.rsync_shell(at, &s[n.byte_range()], depth);
                }
                // `export "NAME=value"` sets it too, as a word.
                "declaration_command" => {
                    self.report.partial(at);
                    for word in children(n).filter(|c| c.kind() != "variable_assignment") {
                        self.rsync_shell(at, &s[word.byte_range()], depth);
                    }
                }
                "function_definition" => {
                    if let Some(name) = n.child_by_field_name("name") {
                        self.defines(&rules::path_text(&s[name.byte_range()]));
                    }
                    self.report.partial(at);
                }
                // A group, an `if`, a loop or a `case` hands the input that
                // is set for it to the commands inside.
                kind if holds_commands(kind) => {
                    self.group_input(n, s, (at, depth), &mut layer);
                    if let Some(next) = onward(n, s, self.deadline).next {
                        group_senders(n, next, s, self.deadline, &mut readers);
                    }
                    self.report.partial(at);
                }
                // The command after a `;` or a `|` on the line where a
                // here-document starts is read where the grammar lost it.
                "heredoc_redirect" => {
                    self.after_here_start(n, s, at, depth);
                    self.report.partial(at);
                }
                // The command after the redirect that follows an assignment
                // behind `!` is read where the grammar lost it: as a line of
                // its own, from the assignment on. This adds to the grammar's
                // reading, so the stretch is put aside here and read once the
                // text is, by `stretches_apart`. A statement inside a stretch
                // that is put aside is not put aside again.
                "redirected_statement" => {
                    if n.end_byte() > apart_until
                        && let Some((start, end)) = after_assignment(n, s)
                        && end > apart_until
                    {
                        apart_until = end;
                        let line = s.get(start..end).unwrap_or_default().trim();
                        if !line.is_empty() {
                            self.stretches.push_back(Stretch {
                                line: line.to_owned(),
                                at,
                                position: self.report.evidence.position,
                                depth,
                                own_shell: self.own_shell,
                                shadowed: self.shadowed,
                                names: self.handed_names.clone(),
                                fed: self.fed_store,
                                remaining: self.remaining,
                            });
                        }
                    }
                    self.report.partial(at);
                }
                _ => self.report.partial(at),
            }
            let nodes = children(n).collect::<Vec<_>>();
            stack.extend(nodes.into_iter().rev().map(|child| (child, d + 1)));
        }
        if self.commands == before {
            self.report.partial(line);
        }
        if root.has_error() {
            self.read_write_redirects(given, origin);
        }
        if let Some((at, position)) = layer.quarantine {
            self.report.evidence.position = position;
            if layer.download {
                self.report.add(
                    at,
                    11,
                    "quarantine-removal-download",
                    "The command combines a download with removal of quarantine attributes.",
                );
            } else {
                self.report.add(
                    at,
                    10,
                    "protection-weakened",
                    "The command removes attributes that may include the macOS quarantine flag.",
                );
            }
        }
        if s.contains(ESCAPED_RETURN) {
            self.lines_after_escaped_returns(&parsed, given, depth, origin);
        }
        self.commands_after_piped_starts(&parsed, given, depth, origin);
    }

    /// Read what follows a `;` or a `&` after a pipe on the line where a
    /// here-document starts as a line of its own: `Parsed::apart`. The shell
    /// reads it as the next command.
    fn commands_after_piped_starts(
        &mut self,
        parsed: &Parsed,
        given: &str,
        depth: usize,
        origin: Option<usize>,
    ) {
        // The row of `counted`, a place in `given`.
        let (mut row, mut counted) = (1, 0);
        for (start, end, line) in &parsed.apart {
            let (start, end) = ((*start).min(given.len()), (*end).min(given.len()));
            row += given
                .get(counted..start)
                .map_or(0, |before| before.matches('\n').count());
            counted = start;
            let at = origin.unwrap_or(row);
            if Instant::now() > self.deadline {
                self.unread(at);
                return;
            }
            self.report.evidence.position.row = row;
            if depth == 0 {
                self.report.evidence.position.span = Some((start, end.max(start)));
            }
            self.line_apart(
                at,
                "Command after the start of a here-document",
                line,
                depth,
            );
        }
    }

    /// Read each line that follows an `ESCAPED_RETURN` as a line of its own, as
    /// a shell reads it from a file. This adds to the grammar's reading, which
    /// joins that line to the one before. A line with no finding of its own
    /// adds no layer, so a command that is only wrapped over lines is reported
    /// as it was.
    fn lines_after_escaped_returns(
        &mut self,
        parsed: &Parsed,
        given: &str,
        depth: usize,
        origin: Option<usize>,
    ) {
        let text = parsed.text.as_deref().unwrap_or(given);
        let Some(starts) = escaped_returns(parsed.tree.root_node(), text, self.deadline) else {
            self.unread(origin.unwrap_or(1));
            return;
        };
        let starts: Vec<_> = starts.into_iter().map(|at| parsed.place(at)).collect();
        // The row of `counted`, a place in `given`.
        let (mut row, mut counted) = (1, 0);
        for (nth, &start) in starts.iter().enumerate() {
            row += given[counted..start].matches('\n').count();
            counted = start;
            let at = origin.unwrap_or(row);
            if Instant::now() > self.deadline {
                self.unread(at);
                return;
            }
            // A shell that reads a file ends the command at the next of these
            // breaks, so the line is looked for only up to its backslash. That
            // also keeps the work linear in the text.
            let limit = starts
                .get(nth + 1)
                .map_or(given.len(), |next| next - ESCAPED_RETURN.len());
            let Some(length) = first_line_end(&given[start..limit], self.deadline) else {
                self.unread(at);
                return;
            };
            let end = start + length;
            let line = given[start..end].trim();
            if line.is_empty() {
                continue;
            }
            // The words after a break are most often the options of the command
            // before it, which do not read as a command. That alone says
            // nothing about the text.
            self.report.evidence.position.row = row;
            if depth == 0 {
                self.report.evidence.position.span = Some((start, end));
            }
            self.line_apart(at, "Line after an escaped line ending", line, depth);
        }
    }

    /// Read `line` as a line of its own, where the grammar read its words as
    /// part of something else. This adds to the grammar's reading. A line with
    /// no finding of its own adds no layer. A line that was refused or did
    /// not parse is another matter: it was not read, and coverage stays
    /// partial.
    fn line_apart(&mut self, at: usize, kind: &'static str, line: &str, depth: usize) {
        self.line_apart_as(at, kind, line, line, depth);
    }
    /// As `line_apart`, where the report shows `shown` for the line and `line`
    /// is what is read.
    fn line_apart_as(
        &mut self,
        at: usize,
        kind: &'static str,
        shown: &str,
        line: &str,
        depth: usize,
    ) {
        // Read apart first, to learn whether the line has a finding.
        let mut apart = Scan {
            installer: self.installer,
            report: Report::default(),
            remaining: self.remaining,
            deadline: self.deadline,
            stop: self.stop,
            apart_left: self.apart_left,
            commands: 0,
            shadowed: self.shadowed,
            handed_names: self.handed_names.clone(),
            // A text with more than one line is more than that upload.
            public_keys_only: false,
            globs_left: self.globs_left,
            fed_store: self.fed_store,
            own_shell: self.own_shell,
            unread: false,
            runs: VecDeque::new(),
            quoted: VecDeque::new(),
            stretches: VecDeque::new(),
            before: StagesBefore::new(),
        };
        apart.layer(line, depth + 1, Some(at));
        apart.runs_of_find();
        if apart.report.findings.iter().all(|f| f.id == "partial") {
            // The line is not read again, so what it took is spent. Where it
            // is read again below, that reading spends it.
            self.globs_left = apart.globs_left;
            if apart.unread {
                self.unread(at);
            }
            // Its quoted code was not read here, and is read with the rest.
            let position = self.report.evidence.position;
            self.quoted.extend(
                apart
                    .quoted
                    .into_iter()
                    .map(|code| QuotedCode { position, ..code }),
            );
            // A stretch that the line holds is read later too, for the scan
            // itself, and is reported at the place of the line, which adds
            // no layer.
            self.stretches
                .extend(apart.stretches.into_iter().map(|stretch| Stretch {
                    position,
                    ..stretch
                }));
            return;
        }
        let own_shell = self.own_shell;
        self.derived_as(at, kind, shown, line, depth, own_shell);
    }

    /// Read the words that follow a `;`, a `&` or a `|` on the line where the
    /// here-document `n` starts as a line of their own, where the grammar
    /// read that operator as an error and the words as words of the
    /// here-document. The shell reads them as the next command.
    fn after_here_start(&mut self, n: Node<'_>, s: &str, at: usize, depth: usize) {
        let Some(operator) = here_operator(n, s) else {
            return;
        };
        let mut cursor = n.walk();
        let end = n
            .children(&mut cursor)
            .find(|part| part.kind() == "heredoc_body")
            .map_or(n.end_byte(), |body| body.start_byte());
        let line = s.get(operator.end_byte()..end).unwrap_or_default().trim();
        if !line.is_empty() {
            self.line_apart(
                at,
                "Command after the start of a here-document",
                line,
                depth,
            );
        }
    }

    /// `hung` holds the words of the command `n` that the grammar hung on the
    /// redirects after it. `at` is its line and its depth. `reader` is the
    /// stage after the pipe that follows a group around the command, where
    /// what the command prints goes into that pipe.
    fn command(
        &mut self,
        n: Node<'_>,
        hung: &[Node<'_>],
        s: &str,
        at: (usize, usize),
        layer: &mut Layer,
        reader: Option<Node<'_>>,
    ) {
        let (line, depth) = at;
        let text = |node: Node<'_>| &s[node.byte_range()];
        let Some(cmd) = n.child_by_field_name("name") else {
            self.report.partial(line);
            return;
        };
        let mut cursor = n.walk();
        // The descriptor of a redirect is left out, as the sinks leave it out.
        let arguments = n
            .children_by_field_name("argument", &mut cursor)
            .filter(|word| !descriptor(word, s));
        let mut words: VecDeque<_> = std::iter::once(text(cmd))
            .chain(arguments.map(text))
            .chain(hung.iter().map(|word| text(*word)))
            .collect();
        let mut resolved = String::new();
        let mut elevated = false;
        let mut nohup = false;
        let mut disguised = false;
        let mut value = false;
        // Whether `xargs` is in front. It reads the pipe itself and hands the
        // words to its command as arguments.
        let mut xargs = false;
        // Words the wrapper takes before its command, such as a duration.
        let mut operands = 0;
        // How many strings of `env -S` were split.
        let mut splits = 0;
        while let Some(word) = words.pop_front() {
            if std::mem::take(&mut value) {
                // `arch -e` takes a variable as the value of its option.
                self.rsync_shell(line, word, depth);
                continue;
            }
            // The wrapper that this word stands behind, if any.
            let front = basename(&resolved);
            // `env -S` splits its string into words and reads them as its
            // own, so they take the place of the option and the string. One
            // string can hold another. A few are followed, so that a long word
            // is not split again for each of its letters.
            if front == "env"
                && splits < 4
                && let Some((pieces, separate)) = split_string(word, words.front().copied())
            {
                splits += 1;
                self.report.partial(line);
                if separate {
                    words.pop_front();
                }
                for piece in pieces.into_iter().rev() {
                    words.push_front(piece);
                }
                continue;
            }
            // A string that is not split is read as the shell text it is
            // closest to. The words after it are not read with it.
            if front == "env"
                && let Some(text) = unsplit_text(word, words.front().copied())
            {
                self.report.partial(line);
                // The report has a fixed set of names for its layers.
                self.nested(line, "Text passed to the shell", &text, depth);
                return;
            }
            // Behind a wrapper, an option or an assignment keeps its meaning
            // in quotes or behind a backslash, as in `sudo '-E' rm`. The first
            // word is a command's name and is read as it is written.
            let written = if front.is_empty() {
                std::borrow::Cow::Borrowed(word)
            } else {
                folded(word)
            };
            // `command -v` says what a name stands for and runs nothing, so
            // the words after it are names, not a command to read.
            if only_describes(front, &written) {
                self.report.partial(line);
                return;
            }
            let setting = wrapper_setting(front, &written);
            if setting > 0 {
                // A setting can change what the command does.
                self.report.partial(line);
                // `env` and `sudo` set it for what they run.
                self.rsync_shell(line, word, depth);
                if setting == usize::MAX {
                    return;
                }
                value = setting == 2;
                continue;
            }
            if operands > 0 {
                operands -= 1;
                continue;
            }
            let Some(v) = command_name(word) else {
                self.report.partial(line);
                return;
            };
            disguised = literal(word).is_none() && word != v;
            resolved = v;
            let v = resolved.as_str();
            let name = basename(v);
            if v.contains('/')
                && !["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"]
                    .iter()
                    .any(|prefix| v.strip_prefix(prefix) == Some(name))
            {
                self.report.partial(line);
            }
            if matches!(name, "sudo" | "doas") {
                elevated = true;
                self.report
                    .add(line, 0, "sudo", "The command requests elevated privileges.");
            }
            nohup |= name == "nohup";
            xargs |= name == "xargs";
            if !wrapper(name) {
                break;
            }
            if sets_run(name) {
                self.report.partial(line);
            }
            operands = wrapper_operands(name);
        }
        let name = basename(&resolved);
        let raw = Vec::from(words);
        let args: Vec<_> = raw.iter().map(|a| literal(a).unwrap_or(a)).collect();
        let args = args.as_slice();
        // The node of each word in `raw`, which has no descriptor of a
        // redirect among its words either.
        let mut cursor = n.walk();
        let nodes: Vec<_> = n
            .children_by_field_name("argument", &mut cursor)
            .filter(|word| !descriptor(word, s))
            .chain(hung.iter().copied())
            .collect();
        let nodes = &nodes[nodes.len().saturating_sub(raw.len())..];
        // The text of a word that is what `cat` prints from its here-document
        // or its here-string: `"$(cat <<'EOF' … EOF)"`.
        let printed = |at: usize| nodes.get(at).and_then(|word| printed_word(*word, s));
        // The text that a process substitution prints, where the command
        // runs the file that the word names and the text is written out, as
        // in `bash <(echo …)`.
        let mut run_files = Vec::new();
        for word in nodes.iter().filter(|word| {
            !xargs
                && word.kind() == "process_substitution"
                && s[word.byte_range()].starts_with("<(")
        }) {
            if !layer.uses(n, s, self.deadline).files.contains(&word.id()) {
                continue;
            }
            let text = substitution_stage(*word)
                .and_then(|stage| stage_text(stage, s, self.deadline, true, &mut self.before));
            if let Some(text) = text {
                // What the shell puts where an expansion stands is not read.
                if !text.exact {
                    self.report.partial(line);
                }
                run_files.extend(text.texts);
            }
        }
        // The text that an earlier `cat` or `tee` of this text wrote into the
        // file that the command runs, as in `cat > /tmp/x.sh <<'EOF' && bash
        // /tmp/x.sh`.
        if !xargs && !layer.saved.is_empty() {
            for word in nodes {
                let Some(file) = literal(&s[word.byte_range()])
                    .map(basename)
                    .filter(|file| layer.saved.contains_key(*file))
                else {
                    continue;
                };
                let uses = layer.uses(n, s, self.deadline);
                let Some(sink) = uses.sink.filter(|_| uses.files.contains(&word.id())) else {
                    continue;
                };
                for (text, read) in layer.saved.get_mut(file).into_iter().flatten() {
                    if !read.contains(&sink) {
                        read.push(sink);
                        run_files.push(text.clone());
                    }
                }
            }
        }
        if !xargs && matches!(basename(&resolved), "cat" | "tee") {
            let files = saved_files(n, s);
            if !files.is_empty() {
                let mut statement = n;
                while let Some(parent) = statement
                    .parent()
                    .filter(|parent| parent.kind() == "redirected_statement")
                {
                    statement = parent;
                }
                let text = stage_text(statement, s, self.deadline, false, &mut self.before);
                // The last few texts are kept for each file, and no more
                // text in all than Yopo reads as input.
                const KEPT: usize = 4;
                'files: for file in files {
                    for text in text.iter().flat_map(|text| &text.texts) {
                        let saved = layer.saved.entry(file.to_owned()).or_default();
                        if saved.iter().any(|(kept, _)| kept == text) {
                            continue;
                        }
                        if layer.saved_size + text.len() > LIMIT {
                            self.report.partial(line);
                            break 'files;
                        }
                        // The file holds what was written last, so the
                        // oldest text gives way.
                        if saved.len() >= KEPT {
                            layer.saved_size -= saved.remove(0).0.len();
                            self.report.partial(line);
                        }
                        layer.saved_size += text.len();
                        saved.push((text.clone(), Vec::new()));
                    }
                }
            }
        }
        // How many of the arguments are written before any redirect. The words
        // after one come last. Fewer are left than there are when the name is
        // itself among them, and the command then reads as it does written
        // first.
        let own = raw.len().checked_sub(hung.len()).unwrap_or(raw.len());
        if raw
            .iter()
            .any(|a| literal(a).is_none() && !a.contains("$("))
        {
            self.report.partial(line);
        }
        self.report.evidence.indicators(name, args, line);
        self.command_rules(name, args, line);
        if name == "find" {
            let position = self.report.evidence.position;
            // In a store, `{}` stands for the name of one of its files.
            let names = rules::find_names_store(n, s).then(|| "{}".to_owned());
            let fed = self.reads_store_input(n, s, layer);
            self.runs.extend(
                exec_runs(&raw, |word| word)
                    .into_iter()
                    .map(|words| FindRun {
                        code: words.join(" "),
                        line,
                        position,
                        depth,
                        names: names.clone(),
                        fed,
                    }),
            );
        }
        if nohup && backgrounded(n) {
            self.background(line);
        }
        for sort in rules::sensitive_files(name, args, &raw) {
            match sort {
                Named::Browser => self.report.add(line,10,"browser-data","A file argument resembles a browser credential or cookie store. Access is unconfirmed."),
                Named::Wallet => self.report.add(
                    line,
                    10,
                    "wallet-data",
                    "A file argument references a possible cryptocurrency wallet.",
                ),
                Named::Credential => self.report.add(
                    line,
                    10,
                    "credential-files",
                    "A file argument resembles a credential or key store. Access is unconfirmed.",
                ),
                Named::Privacy => self.privacy_permissions(line),
            }
        }
        let has = |v: &str| args.contains(&v);
        let Onward {
            around,
            redirected,
            next,
        } = onward(n, s, self.deadline);
        // A pipe that follows the start of a here-document hangs on that
        // here-document, with the stage after it.
        let hung_next = match next {
            None => around.and_then(|around| hung_stage_after(around, s, self.deadline)),
            Some(_) => None,
        };
        let next = next.or(hung_next);
        // A group, an `if`, a loop or a `case` that a pipe follows hands what
        // its commands print to the stage after that pipe.
        let group_next = match next {
            None => reader,
            Some(_) => None,
        };
        let next = next.or(group_next);
        let taken = match (next, group_next) {
            (None, _) => Taken::default(),
            // Every command of a piped group asks about the one stage after
            // that pipe, and the answer is worked out once.
            (Some(next), Some(_)) => match layer.taken.get(&next.id()) {
                Some(taken) => taken.clone(),
                None => {
                    let taken = Taken::by(next, s, self.deadline, &mut layer.fed, layer.copying);
                    layer.taken.insert(next.id(), taken.clone());
                    taken
                }
            },
            (Some(next), None) => Taken::by(next, s, self.deadline, &mut layer.fed, layer.copying),
        };
        if taken.open {
            self.report.partial(line);
        }
        let Taken {
            destination,
            grouped,
            ..
        } = taken;
        // The installer preview does not look through a redirect, nor out of
        // a group.
        let to_shell = redirected.is_none()
            && hung_next.is_none()
            && group_next.is_none()
            && destination.as_ref().is_some_and(|(name, _)| shell(name));
        let (mut inner, mut ancestor) = (n, n.parent());
        let mut substitution = false;
        // The here-document whose body holds this command in a substitution.
        let mut here = None;
        while let Some(p) = ancestor {
            if p.kind() == "command_substitution" {
                substitution = true;
            }
            if p.kind() == "command" {
                break;
            }
            if p.kind() == "heredoc_redirect" && inner.kind() == "heredoc_body" {
                here = substitution.then_some(p);
                ancestor = None;
                break;
            }
            // A word hung on a redirect belongs to the command before it.
            if let Some(command) = layer.taker(p, inner, s) {
                ancestor = Some(command);
                break;
            }
            (inner, ancestor) = (p, p.parent());
        }
        // What a substitution prints into the body of a here-document is a
        // part of the text that a shell reads as its program there, as it is
        // in a here-string: `bash <<EOF` with `$(curl …)` in its body.
        let here_sub = here.is_some_and(|redirect| {
            let standard_input = redirect
                .child_by_field_name("descriptor")
                .is_none_or(|descriptor| &s[descriptor.byte_range()] == "0");
            let target = match self::redirected(redirect) {
                Some(reader) if reader.kind() == "command" => {
                    command_target(reader, s, self.deadline, 0, &[])
                }
                Some(reader) => reader_target(reader, s, self.deadline, &mut layer.fed),
                None => None,
            };
            standard_input && target == Some(Target::Shell)
        });
        let shell_sub = here_sub
            || substitution
                && ancestor
                    .is_some_and(|x| layer.uses(x, s, self.deadline).sink == Some(Sink::Shell));
        // The installer preview describes pipes and command substitutions into
        // shells only. Findings use `target`, which names the closest sink: the
        // pipe before the command around it.
        let shell_run = to_shell || shell_sub;
        let target = match &destination {
            Some((_, target)) => Some(*target),
            None if shell_run => Some(Target::Shell),
            // The command itself may write what it prints into `>(…)`.
            None => grouped
                .or_else(|| substituted(n, s, self.deadline, layer))
                .or_else(|| poured_target(n, s, self.deadline)),
        };
        // rustup probes TLS backends with version-only commands. Keep checking
        // invocations with additional arguments or output sent to a shell.
        if self.installer
            && !shell_run
            && !elevated
            && !disguised
            && matches!(name, "curl" | "wget")
            && matches!(args, ["-V" | "--version"])
        {
            return;
        }
        if self.installer {
            self.report.observations.observe(actions::Command {
                node: n,
                source: s,
                line,
                position: self.report.evidence.position,
                executable: &resolved,
                args,
                elevated,
                run: shell_run,
            });
        }
        self.copies_named(n, s, name, &raw, line, &mut layer.feeds);
        for run in rules::connection_commands(name, &raw) {
            self.nested(line, "Text passed to the shell", &run, depth);
        }
        match name {
            "curl" | "wget" | "git" if name != "git" || has("clone") => {
                layer.download = true;
                self.report.targets.consider(name, args, depth);
                let upload = self.uploads(n, s, name, &raw, line, &mut layer.feeds);
                let risky = self
                    .report
                    .explain_download(line, name, disguised, args, target);
                if risky && target.is_some() {
                    if let Some((dest, _)) = destination {
                        self.report.preview(
                            line,
                            "Reconstructed flow · arguments omitted",
                            &format!("{name} [source omitted] -> {dest}"),
                        );
                        if dest == "zsh" {
                            self.report.add(
                                line,
                                0,
                                "zsh-pipe",
                                "The | zsh pipeline sends the output to the Zsh interpreter.",
                            );
                        }
                    }
                    return;
                }
                // The listed sources are shell scripts.
                let known = !risky
                    && target != Some(Target::Interpreter)
                    && name == "curl"
                    && args.iter().filter(|a| listed(a)).count() == 1
                    && args.iter().all(|a| {
                        listed(a)
                            || (a.starts_with('-') && a[1..].chars().all(|c| "fsSLq".contains(c)))
                    });
                if known {
                    self.report.add(
                        line,
                        0,
                        "download-listed",
                        if target.is_some() {
                            "Known installation source. The response may run in a shell. Yopo hasn't checked the remote content."
                        } else {
                            "Known installation source. The command requests a download. Yopo hasn't checked the remote content."
                        },
                    );
                } else if let Some(target) = target {
                    let http = args.iter().any(|v| v.starts_with("http://"));
                    match (target, http) {
                        (Target::Shell, true) => self.report.add(
                            line,
                            11,
                            "download-run-insecure",
                            "The command links an unencrypted HTTP download to a shell.",
                        ),
                        (Target::Interpreter, true) => self.report.add(
                            line,
                            11,
                            "download-run-insecure",
                            "The command links an unencrypted HTTP download to an interpreter.",
                        ),
                        (Target::Shell, false) => self.report.add(line,10,"download-run-unlisted","The command links a download from an unfamiliar source to a shell. Yopo hasn't checked the remote content."),
                        (Target::Interpreter, false) => self.report.add(line,10,"download-run-unlisted","The command links a download from an unfamiliar source to an interpreter. Yopo hasn't checked the remote content."),
                    }
                } else {
                    match upload {
                        Upload::Nothing => self.report.add(
                            line,
                            10,
                            "download-unlisted",
                            "The command downloads content from an unfamiliar source.",
                        ),
                        Upload::Data => self.report.add(
                            line,
                            10,
                            "upload",
                            "The command requests sending data to an unfamiliar destination.",
                        ),
                        // Already reported: the data goes to a network address.
                        Upload::Sensitive => (),
                    }
                }
            }
            "launchctl" if has("load") || has("bootstrap") || has("enable") => {
                self.report.add(line,10,"launch-service","The command requests that macOS load or enable a service. Check whether it can start automatically.");
            }
            "cp" | "mv" | "install"
                if args.iter().any(|a| rules::launch_folder(a))
                    || raw
                        .iter()
                        .any(|a| rules::launch_folder(&rules::path_text(a))) =>
            {
                self.launch_path(line);
            }
            "chmod" if args.iter().any(|a| a.contains("+x")) => {
                self.report.add(
                    line,
                    0,
                    "executable",
                    "The +x option requests permission to execute a file.",
                );
                self.report.partial(line);
            }
            "pbpaste" => {
                self.report.add(
                    line,
                    10,
                    "read-clipboard",
                    "The command requests access to the clipboard.",
                );
            }
            "osascript" => {
                let lang = Lang::Osascript;
                // The programs that reach standard input and are written
                // out, in the language that the words name: what the stage
                // before a pipe or a process substitution prints, and the
                // texts of here-strings and here-documents.
                let typed = if xargs {
                    Vec::new()
                } else {
                    let mut typed = self.piped(n, s, lang, (args, own), line);
                    typed.extend(self.here_programs(n, s, lang, (args, own), line));
                    typed
                };
                if inline::javascript_words(args).is_some() {
                    for code in &typed {
                        self.inline(lang, code, line, depth);
                    }
                }
                self.javascript(&raw, line, depth);
                self.applescript(&raw, &typed, line, depth);
            }
            "zip" | "tar" | "ditto" => {
                self.report.add(line,0,"archive","An archive or copy utility appears in the command. Check which files it references.");
                self.report.partial(line);
            }
            "xattr"
                if (has("com.apple.quarantine")
                    && args.iter().any(|a| a.starts_with('-') && a.contains('d')))
                    || args.iter().any(|a| a.starts_with('-') && a.contains('c')) =>
            {
                layer.quarantine = Some((line, self.report.evidence.position))
            }
            "security"
                if args.iter().any(|a| {
                    matches!(
                        *a,
                        "find-generic-password" | "find-internet-password" | "dump-keychain"
                    )
                }) =>
            {
                self.report.add(
                    line,
                    11,
                    "keychain-access",
                    "The command requests data from the macOS Keychain.",
                )
            }
            "spctl" | "csrutil" | "socketfilterfw"
                if has("disable")
                    || has("--master-disable")
                    || has("--global-disable")
                    || has("off") =>
            {
                self.report.add(
                    line,
                    10,
                    "protection-weakened",
                    "The command includes an instruction to weaken system protections.",
                )
            }
            "diskutil"
                if args
                    .iter()
                    .any(|a| matches!(*a, "eraseDisk" | "zeroDisk" | "eraseVolume")) =>
            {
                self.report.add(
                    line,
                    11,
                    "destructive",
                    "The command requests erasure of a disk or volume.",
                );
            }
            "rm" => {
                let flag = |c| {
                    args.iter()
                        .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains(c))
                };
                if (flag('r') || flag('R') || has("--recursive"))
                    && (flag('f') || has("--force"))
                    && args.iter().any(|a| {
                        matches!(
                            a.trim_matches('"').trim_end_matches('/'),
                            "" | "~"
                                | "$HOME"
                                | "\u{24}{HOME}"
                                | "/Users"
                                | "/Library"
                                | "/System"
                                | "/*"
                        )
                    })
                {
                    self.report.add(
                        line,
                        11,
                        "destructive",
                        "The command requests forced recursive deletion of a sensitive directory.",
                    );
                } else {
                    self.report.add(
                        line,
                        10,
                        "delete",
                        "The command includes an instruction to delete files.",
                    );
                }
            }
            "base64" | "rev" | "xxd" | "openssl"
                if (target.is_some() || name == "base64")
                    && (name == "rev"
                        || has("-d")
                        || has("-D")
                        || has("--decode")
                        || has("-r")) =>
            {
                match target {
                    Some(Target::Shell) => self.report.add(
                        line,
                        11,
                        "decode-run",
                        "The command links a decoding step to a shell.",
                    ),
                    Some(Target::Interpreter) => self.report.add(
                        line,
                        11,
                        "decode-run",
                        "The command links a decoding step to an interpreter.",
                    ),
                    None => (),
                }
                let encoded = stage_before(n, s, self.deadline)
                    .filter(|p| {
                        name == "base64"
                            && !xargs
                            && p.children_by_field_name("argument", &mut p.walk()).count() == 1
                            && p.child_by_field_name("name")
                                .is_some_and(|x| text(x) == "echo")
                    })
                    .and_then(|p| p.child_by_field_name("argument"))
                    .and_then(|a| literal(text(a)))
                    .map(str::to_owned);
                // The text of a here-string or a here-document, which `base64`
                // reads when it is given no file. The line breaks in it are
                // not part of what is encoded.
                let here = || {
                    let decodes = name == "base64"
                        && !xargs
                        && args
                            .iter()
                            .all(|a| matches!(*a, "-d" | "-D" | "--decode" | "-"));
                    let mut texts = if decodes {
                        here_texts(n, s)
                    } else {
                        Vec::new()
                    };
                    // Text that the shell expands first is not what is decoded.
                    let text = texts.pop().filter(|_| texts.is_empty())?;
                    Some(text.exact()?.split_ascii_whitespace().collect::<String>())
                };
                if let Some(inner) = encoded
                    .or_else(here)
                    .and_then(|a| STANDARD.decode(a).ok())
                    .and_then(|b| String::from_utf8(b).ok())
                {
                    if target == Some(Target::Shell) {
                        layer.decoded_stage = Some(n.id());
                        if shell_run {
                            self.nested(line, "Decoded Base64", &inner, depth);
                        } else {
                            self.unobserved(line, "Decoded Base64", &inner, depth);
                        }
                    } else {
                        // Another language, or text that nothing runs.
                        self.report.preview(line, "Decoded Base64", &inner);
                    }
                } else if target.is_some() {
                    self.report.partial(line);
                }
            }
            // A shell that is started with no command reads its program from
            // standard input, as a shell that is named with no script does.
            // Which shell it is, and what it reads first, is not known.
            "sudo" | "doas" | "su" | "script"
                if matches!(behind_wrappers(n, s, false), Some(Behind::Shell(_))) =>
            {
                if let Some(prev) = stage_before(n, s, self.deadline) {
                    let decoded = layer.decoded_stage == Some(prev.id());
                    self.shell_input(prev, s, (line, depth), decoded, Reader::Program);
                }
                self.set_input(n, s, (line, depth), layer.decoded_stage);
                self.report.partial(line);
            }
            v if shell(v) => {
                // The text of `csh`, `tcsh` or `fish` is read with a grammar
                // that is not theirs.
                if other_grammar(v) {
                    self.report.partial(line);
                }
                // The script is what a process substitution prints.
                for text in &run_files {
                    self.derived(line, "Text passed to the shell", text, depth, true);
                }
                // Whether the shell is fed what a store holds, which its
                // code then reads.
                let fed_store = self.reads_store_input(n, s, layer);
                let decoded = |stage: Node<'_>| layer.decoded_stage == Some(stage.id());
                // Behind `xargs`, the stage before can print what the shell
                // takes as its code. The words in front of the shell are
                // read as they are written first: taking any shell after
                // `sudo` as the command leaves out an `xargs` that stands
                // between the two, as in `sudo xargs sh -c`.
                let handed = xargs
                    .then(|| stage_before(n, s, self.deadline))
                    .flatten()
                    .zip(staged(n, s, false).or_else(|| unwrapped_stage(n, s)))
                    .filter(|(_, stage)| {
                        stage.reads_pipe && code_target(stage, s) == Some(Target::Shell)
                    });
                let built = handed.is_some_and(|(prev, stage)| {
                    self.shell_input(prev, s, (line, depth), decoded(prev), Reader::Code(&stage))
                });
                // The word that holds the code: the first that is not an
                // option, once `-c` stands among the options, alone or in a
                // cluster such as `-ec`. Where the options do not read that
                // way, it is the word after a `-c` written alone, as before.
                let alone = args.iter().position(|a| *a == "-c");
                let code = shell_code(v, args).flatten().or(alone.map(|at| at + 1));
                if built {
                    // The written code is part of what was read.
                    self.report.partial(line);
                } else if let Some(code) = code {
                    // Other options change how the code runs.
                    if alone != Some(0) || args.len() != 2 {
                        self.report.partial(line);
                    }
                    // A pipe into a shell whose `-c` stands in a cluster was
                    // read as that shell's program before its code was read,
                    // and still is.
                    let piped = (alone.is_none() && !xargs)
                        .then(|| stage_before(n, s, self.deadline))
                        .flatten();
                    if let Some(prev) = piped {
                        self.shell_input(prev, s, (line, depth), decoded(prev), Reader::Shell(n));
                    }
                    match raw.get(code) {
                        Some(a) if literal(a).is_some() => {
                            // Behind `xargs`, the placeholder in the code can
                            // stand for the names of a store.
                            let named = self.names_for_code(n, s, line, &mut layer.feeds);
                            let outer = match named {
                                Some(named) => self.handed_names.replace(named),
                                None => self.handed_names.clone(),
                            };
                            // `fish` writes its substitutions another way.
                            let written = literal(a).unwrap();
                            let code = if v == "fish" {
                                fish_code(written)
                            } else {
                                written.to_owned()
                            };
                            // The code reads what the shell is fed.
                            let fed = std::mem::replace(&mut self.fed_store, fed_store);
                            self.derived(line, "Text passed to the shell", &code, depth, true);
                            self.fed_store = fed;
                            self.handed_names = outer;
                        }
                        // The nested curl is analyzed independently by the AST walk.
                        Some(
                            &r#""$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)""#,
                        ) => {}
                        _ => {
                            // What `cat`, `echo` or `printf` prints into the
                            // word is the code.
                            let from_substitution = printed(code);
                            for code in from_substitution.iter().flat_map(|code| &code.texts) {
                                self.derived(line, "Text passed to the shell", code, depth, true);
                            }
                            // Any other word holds the code among its quotes,
                            // backslashes and expansions. It is put aside as
                            // the shell passes it on, with what the outer
                            // shell would expand as written.
                            if from_substitution.is_none()
                                && let Some(&word) = raw.get(code)
                                // A word that `env -S` split off a string has
                                // no node of its own.
                                && nodes
                                    .get(code)
                                    .filter(|node| text(**node) == word)
                                    .is_none_or(|node| written_code(*node))
                            {
                                let named = xargs
                                    .then(|| self.names_for_code(n, s, line, &mut layer.feeds))
                                    .flatten();
                                let unquoted = rules::path_text(word);
                                self.quoted.push_back(QuotedCode {
                                    code: match v {
                                        "fish" => fish_code(&unquoted),
                                        _ => unquoted,
                                    },
                                    line,
                                    position: self.report.evidence.position,
                                    depth,
                                    names: named.or_else(|| self.handed_names.clone()),
                                    fed: fed_store,
                                });
                            }
                            self.report.partial(line);
                        }
                    }
                    // A shell that the code starts reads the input that is set
                    // for this one, and what the stage before a pipe prints,
                    // unless that was read above for a cluster of options.
                    if !xargs {
                        self.set_input(n, s, (line, depth), layer.decoded_stage);
                    }
                    if !xargs
                        && piped.is_none()
                        && let Some(prev) = stage_before(n, s, self.deadline)
                        && command_target(n, s, self.deadline, 0, &[]) == Some(Target::Shell)
                    {
                        self.shell_input(prev, s, (line, depth), decoded(prev), Reader::Program);
                    }
                } else {
                    let prev = (!xargs)
                        .then(|| stage_before(n, s, self.deadline))
                        .flatten();
                    if let Some(prev) = prev {
                        self.shell_input(prev, s, (line, depth), decoded(prev), Reader::Shell(n));
                    }
                    let set = !xargs && self.set_input(n, s, (line, depth), layer.decoded_stage);
                    if prev.is_none() && !set || !args.is_empty() {
                        self.report.partial(line);
                    }
                }
            }
            "eval" => {
                // Whether a word holds text that the shell expands first, so
                // that some of it exists only at run time.
                let expands = std::cell::Cell::new(false);
                // Whether a word may print one of two texts: an `echo` whose
                // backslashes the shell that runs it reads or leaves.
                let twofold = std::cell::Cell::new(false);
                // The words, with the text that each prints: the text as it
                // is written, or with `spelled` what its backslashes spell.
                let resolved = |words: &[&str], spelled: bool| -> Option<Vec<String>> {
                    words
                        .iter()
                        .enumerate()
                        // An empty word is static, though it resolves to no text.
                        .filter(|(_, a)| literal(a) != Some(""))
                        .map(|(at, a)| {
                            command_name(a).or_else(|| {
                                // What `cat`, `echo` or `printf` prints into
                                // the word.
                                let mut text = printed(at)?;
                                expands.set(expands.get() || !text.exact);
                                twofold.set(twofold.get() || text.texts.len() > 1);
                                match spelled {
                                    true => text.texts.pop(),
                                    false => Some(text.texts.swap_remove(0)),
                                }
                            })
                        })
                        .collect()
                };
                let all = resolved(&raw, false);
                if all.is_none() || expands.get() {
                    self.dynamic_shell(line);
                }
                // A word after a redirect that exists only at run time leaves
                // the words before the redirect to read.
                let whole = all.is_some();
                let read =
                    all.or_else(|| resolved(&raw[..own], false).filter(|words| !words.is_empty()));
                if let Some(words) = read {
                    self.unobserved(line, "Text passed to the shell", &words.join(" "), depth);
                    let words = match whole {
                        true => &raw[..],
                        false => &raw[..own],
                    };
                    if twofold.get()
                        && let Some(words) = resolved(words, true)
                    {
                        self.unobserved(line, "Text passed to the shell", &words.join(" "), depth);
                    }
                }
                self.report.partial(line);
            }
            "source" | "." => {
                // Given standard input as its file, `source` runs in this
                // shell what it reads there: the text of a here-string or a
                // here-document, read as `eval` reads its words, and what a
                // pipe or a substitution prints, read as it is for a shell.
                let reads =
                    !xargs && command_target(n, s, self.deadline, 0, &[]) == Some(Target::Shell);
                let texts = if reads { here_texts(n, s) } else { Vec::new() };
                // The file is what a process substitution prints, where that
                // is written out.
                for text in &run_files {
                    self.unobserved(line, "Text passed to the shell", text, depth);
                }
                let mut written = !texts.is_empty() || !run_files.is_empty();
                for text in &texts {
                    // What the shell puts where an expansion stands exists
                    // only at run time.
                    written &= text.exact().is_some();
                    match text.code() {
                        Some(text) if !text.trim().is_empty() => {
                            self.unobserved(line, "Text passed to the shell", text, depth);
                        }
                        _ => written = false,
                    }
                }
                if reads {
                    if let Some(prev) = stage_before(n, s, self.deadline) {
                        let decoded = layer.decoded_stage == Some(prev.id());
                        self.shell_input(prev, s, (line, depth), decoded, Reader::Program);
                    }
                    let substitutions = input_substitutions(n, s);
                    self.read_input(&substitutions, &[], s, (line, depth), layer.decoded_stage);
                }
                if !written {
                    self.dynamic_shell(line);
                }
                self.report.partial(line);
            }
            "echo" | "printf" | "ls" | "pwd" | "whoami" | "date" | "id" | "uname" | "base64"
            | "cat" | "true" | "false" => (),
            _ => {
                if let Some(Sink::Interpreter(lang)) = sinks::sink(name) {
                    if let Some((at, from)) = sinks::code_word(lang, args) {
                        self.inline_code(line);
                        let code = if from > 0 && args[at] != raw[at] {
                            // One pair of quotes holds the option and the code.
                            Some(args[at][from..].to_owned())
                        } else {
                            command_name(&raw[at][from..])
                        };
                        // What `cat`, `echo` or `printf` prints into the word
                        // is the code.
                        let printed = match code {
                            None if from == 0 => printed(at).map(|text| text.texts),
                            _ => None,
                        };
                        for code in code.iter().chain(printed.iter().flatten()) {
                            self.inline(lang, code, line, depth);
                        }
                    }
                    // The script is what a process substitution prints.
                    for code in &run_files {
                        self.inline(lang, code, line, depth);
                    }
                    if !xargs {
                        for code in self.piped(n, s, lang, (args, own), line) {
                            self.inline(lang, &code, line, depth);
                        }
                        for code in self.here_programs(n, s, lang, (args, own), line) {
                            self.inline(lang, &code, line, depth);
                        }
                    }
                }
                self.report.partial(line);
            }
        }
    }

    /// Read what a redirect sets as the standard input of the shell `n`, where
    /// the shell, or a shell that its code starts, reads its program there: a
    /// process substitution, as the stage before a pipe is read, and the text
    /// of a here-string or a here-document. `at` is the shell's line and
    /// depth, and `decoded` the decoder stage of the layer. Returns whether
    /// such an input is set.
    fn set_input(
        &mut self,
        n: Node<'_>,
        s: &str,
        at: (usize, usize),
        decoded: Option<usize>,
    ) -> bool {
        let substitutions = input_substitutions(n, s);
        let texts = here_texts(n, s);
        if substitutions.is_empty() && texts.is_empty()
            || command_target(n, s, self.deadline, 0, &[]) != Some(Target::Shell)
        {
            return false;
        }
        self.read_input(&substitutions, &texts, s, at, decoded);
        true
    }

    /// Read what is set as the standard input of `n`, a group in braces or in
    /// parentheses, an `if`, a loop or a `case`, where the first command
    /// inside that runs that input is a shell: what the stage before a pipe
    /// prints, a process substitution, and the text of a here-string or a
    /// here-document. Each is read as it is for the shell itself. `at` is the
    /// line of the group and its depth.
    fn group_input(&mut self, n: Node<'_>, s: &str, at: (usize, usize), layer: &mut Layer) {
        let prev = stage_before(n, s, self.deadline);
        let substitutions = input_substitutions(n, s);
        let texts = here_texts(n, s);
        if prev.is_none() && substitutions.is_empty() && texts.is_empty()
            || reader_target(n, s, self.deadline, &mut layer.fed) != Some(Target::Shell)
        {
            return;
        }
        if let Some(prev) = prev {
            let decoded = layer.decoded_stage == Some(prev.id());
            self.shell_input(prev, s, at, decoded, Reader::Program);
        }
        self.read_input(&substitutions, &texts, s, at, layer.decoded_stage);
    }

    /// Read the process substitutions and the texts of here-strings and
    /// here-documents that are set as the standard input of a shell, or of a
    /// group whose shell reads it. `at` and `decoded` are as for `set_input`.
    fn read_input(
        &mut self,
        substitutions: &[Node<'_>],
        texts: &[Here],
        s: &str,
        at: (usize, usize),
        decoded: Option<usize>,
    ) {
        let (line, depth) = at;
        for substitution in substitutions {
            // The output of one statement, or of the last stage of one
            // pipeline. Several statements all print there.
            match substitution_stage(*substitution) {
                Some(prev) => {
                    let decoded = decoded == Some(prev.id());
                    self.shell_input(prev, s, at, decoded, Reader::Program);
                }
                None => {
                    self.pipe_shell(line);
                    self.report.partial(line);
                }
            }
        }
        for text in texts {
            // What the shell puts where an expansion stands is not read.
            if text.exact().is_none() {
                self.report.partial(line);
            }
            match text.code() {
                // The shell runs as its own process, as one given code does.
                Some(text) if !text.trim().is_empty() => {
                    self.derived(line, "Text passed to the shell", text, depth, true);
                }
                _ => self.report.partial(line),
            }
        }
    }

    fn pipe_shell(&mut self, line: usize) {
        self.report.add(
            line,
            10,
            "pipe-shell",
            "A shell receives the output of another command as input.",
        );
    }

    /// Report that a shell runs what the stage `prev` prints, and read that
    /// text when `prev` is an `echo` of one static word, or a `cat` that
    /// prints the static text of its here-string or here-document. `at` is
    /// the shell's line and depth. `decoded` says that a decoder stage has
    /// read its own input already. `reader` says how the shell takes the
    /// text. Returns whether code that `xargs` builds was read. A download is
    /// left to its own finding.
    fn shell_input(
        &mut self,
        prev: Node<'_>,
        s: &str,
        at: (usize, usize),
        decoded: bool,
        reader: Reader<'_, '_>,
    ) -> bool {
        let (line, depth) = at;
        let (source, _) = unwrapped(prev, s).unwrap_or_default();
        if matches!(source.as_str(), "curl" | "wget") {
            return false;
        }
        // An `echo` that redirects only its errors or its input still prints to
        // the pipe. The grammar wraps such a redirect around the stages before
        // the `echo` too, and around the commands of a list before it.
        let body = Some(prev)
            .filter(|p| rules::keeps_output(*p, s, self.deadline))
            .and_then(|p| p.child_by_field_name("body"))
            .and_then(redirected_part);
        let source = body
            .and_then(|body| unwrapped(body, s))
            .map_or(source, |(source, _)| source);
        self.pipe_shell(line);
        // The words of an `echo` and the format of a `printf` that are
        // written out are the text that is printed. With no file to print,
        // `cat` prints its standard input, and `tee` hands its own on. A
        // shell that is given a script reads that as data, as it reads any
        // input that is set for it.
        let words = matches!(source.as_str(), "echo" | "print" | "printf");
        let text = stage_text(prev, s, self.deadline, true, &mut self.before);
        // Text that is not exactly what is printed is read, and is not all:
        // what the shell puts where an expansion stands is not read.
        if text.as_ref().is_some_and(|text| !text.exact) {
            self.report.partial(line);
        }
        let reads = |shell| command_target(shell, s, self.deadline, 0, &[]);
        let printed = text.filter(|_| match reader {
            Reader::Shell(shell) => words || reads(shell) == Some(Target::Shell),
            Reader::Program | Reader::Code(_) => true,
        });
        match (printed, reader) {
            // The decoder stage already analyzed its literal input.
            _ if decoded => (),
            (Some(printed), Reader::Code(stage)) => {
                let mut read = false;
                for inner in &printed.texts {
                    if let Some(code) = handed_code(stage, s, inner) {
                        self.nested(line, "Text passed to the shell", &code, depth);
                        read = true;
                    }
                }
                if read {
                    return true;
                }
                self.report.partial(line);
            }
            (Some(printed), _) => {
                for inner in &printed.texts {
                    self.nested(line, "Piped shell input", inner, depth);
                }
            }
            (None, _) => self.report.partial(line),
        }
        false
    }

    /// Analyze a nested layer for its findings only. The installer preview does
    /// not list the commands inside it.
    fn unobserved(&mut self, line: usize, kind: &'static str, text: &str, depth: usize) {
        let seen = std::mem::take(&mut self.report.observations);
        self.nested(line, kind, text, depth);
        self.report.observations = seen;
    }

    /// Read the code that was put aside for its quotes, backslashes or
    /// expansions. A `find` in it adds commands, which are read before the
    /// next of these, and code in it is added to these. Each is nested deeper
    /// than the text that holds it, so this ends. The installer preview lists
    /// commands as they are read, so it does not list these, which would
    /// stand behind those of later lines.
    fn read_quoted_code(&mut self) {
        let listed = std::mem::take(&mut self.report.observations);
        while let Some(quoted) = self.quoted.pop_front() {
            let position = std::mem::replace(&mut self.report.evidence.position, quoted.position);
            let names = std::mem::replace(&mut self.handed_names, quoted.names);
            let fed = std::mem::replace(&mut self.fed_store, quoted.fed);
            let kind = "Text passed to the shell";
            self.derived(quoted.line, kind, &quoted.code, quoted.depth, true);
            self.fed_store = fed;
            self.handed_names = names;
            self.report.evidence.position = position;
            self.runs_of_find();
        }
        self.report.observations = listed;
    }

    /// Whether the standard input of the command `n` is what a store holds:
    /// the stage before it prints one, or the layer is fed one and `n` takes
    /// no input of its own. Behind `xargs` a command is handed words, and its
    /// input is not asked.
    fn reads_store_input(&mut self, n: Node<'_>, s: &str, layer: &mut Layer) -> bool {
        if unwrapped_stage(n, s).is_some_and(|stage| stage.reads_pipe) {
            return false;
        }
        match layer.feeds.feeds(n, s, self.deadline) {
            Some(true) => true,
            Some(false) => {
                rules::input_is_store(n, s)
                    || (self.fed_store && rules::takes_outer_input(n, s, self.deadline))
            }
            None => false,
        }
    }

    /// Read the commands that `find` runs, which `command` has put aside. One
    /// that itself runs a `find` adds to them. Its layers are nested deeper
    /// each time, so this ends.
    fn runs_of_find(&mut self) {
        while let Some(run) = self.runs.pop_front() {
            let position = std::mem::replace(&mut self.report.evidence.position, run.position);
            let outer = std::mem::replace(&mut self.handed_names, run.names);
            let fed = std::mem::replace(&mut self.fed_store, run.fed);
            self.unobserved(run.line, "Command run by find", &run.code, run.depth);
            self.fed_store = fed;
            self.handed_names = outer;
            self.report.evidence.position = position;
        }
    }

    /// Read the stretches that `layer` has put aside, each as a line of its
    /// own, with what the scan held at its place. This comes after the text
    /// and the commands of `find` are read, so that it takes no time from
    /// them, and it may take `APART_BUDGET` for all stretches together. One
    /// that is not read, or not to its end, stays as the grammar has it: its
    /// statement has partial coverage. A stretch inside a stretch is put
    /// aside in turn, so this ends as `runs_of_find` does.
    fn stretches_apart(&mut self) {
        // A name that an earlier stretch defines holds for the later ones.
        let mut defined = false;
        while let Some(stretch) = self.stretches.pop_front() {
            let started = Instant::now();
            let budget = self.apart_left;
            if budget.is_zero() || started >= self.stop {
                self.stretches.clear();
                break;
            }
            // The grammar takes several times as long over a long pipeline
            // that no line ending follows, so the stretch is read with one.
            let read = format!("{}\n", stretch.line);
            let position = std::mem::replace(&mut self.report.evidence.position, stretch.position);
            let own_shell = std::mem::replace(&mut self.own_shell, stretch.own_shell);
            let before = stretch.shadowed || defined;
            let shadowed = std::mem::replace(&mut self.shadowed, before);
            let names = std::mem::replace(&mut self.handed_names, stretch.names);
            let fed = std::mem::replace(&mut self.fed_store, stretch.fed);
            // The stretch is a part of its layer's own text, which the
            // grammar's reading left out. It does not draw on the bytes that
            // are left for nested texts: a text inside it has as many as it
            // has with no `!`.
            let bytes = stretch.remaining.saturating_add(read.len());
            let left = std::mem::replace(&mut self.remaining, bytes);
            let stop = self.stop;
            self.stop = stop.min(started + budget);
            self.line_apart_as(
                stretch.at,
                "Command after an assignment and a redirect",
                &stretch.line,
                &read,
                stretch.depth,
            );
            // What a `find` in the stretch runs is read with it.
            self.runs_of_find();
            self.stop = stop;
            self.remaining = left;
            self.fed_store = fed;
            self.handed_names = names;
            defined |= self.shadowed && !before;
            self.shadowed = shadowed;
            self.own_shell = own_shell;
            self.report.evidence.position = position;
            self.apart_left = budget.saturating_sub(started.elapsed());
        }
    }

    /// Note shell text that Yopo cannot read.
    fn dynamic_shell(&mut self, line: usize) {
        self.report.add(
            line,
            0,
            "dynamic-shell",
            "The command asks the shell to run text that exists only at run time (eval or source). Yopo cannot see that text.",
        );
    }

    /// Note an interpreter that is given code as an argument.
    fn inline_code(&mut self, line: usize) {
        self.report.add(
            line,
            0,
            "inline-code",
            "The command passes code to an interpreter. Yopo does not parse this language.",
        );
    }

    /// Note an interpreter `n` that reads its program from the stage before,
    /// and return the programs that reach its standard input that way and
    /// are written out: what the stage before a pipe prints, and what a
    /// process substitution that a redirect sets as its input prints, each
    /// as `stage_text` reads it. An `echo` that the shell may read in two
    /// ways gives both. `own` counts the arguments written before any
    /// redirect.
    fn piped(
        &mut self,
        n: Node<'_>,
        s: &str,
        lang: Lang,
        (args, own): (&[&str], usize),
        line: usize,
    ) -> Vec<String> {
        let placed = placed(lang, args, own);
        if placed.len() < args.len() {
            self.report.partial(line);
        }
        self.piped_code(n, s, lang, placed, line);
        if sinks::stdin(lang, placed) != Stdin::Program {
            return Vec::new();
        }
        // Which stream a redirect on the stage before names is not asked, as
        // it is not where a store is read.
        let stages: Vec<_> = printing_stage_before(n, s, self.deadline, &mut self.before)
            .into_iter()
            .chain(
                input_substitutions(n, s)
                    .into_iter()
                    .filter_map(substitution_stage),
            )
            .collect();
        let mut programs = Vec::new();
        for stage in stages {
            match stage_text(stage, s, self.deadline, false, &mut self.before) {
                Some(text) => {
                    // What the shell puts where an expansion stands is not
                    // read.
                    if !text.exact {
                        self.report.partial(line);
                    }
                    programs.extend(text.texts);
                }
                None => self.report.partial(line),
            }
        }
        programs
    }

    /// Note an interpreter `n` that reads its program from a here-string or a
    /// here-document set as its standard input, and return each such program
    /// that is static. `own` counts the arguments written before any
    /// redirect. A program that exists only at run time keeps coverage
    /// partial.
    fn here_programs(
        &mut self,
        n: Node<'_>,
        s: &str,
        lang: Lang,
        (args, own): (&[&str], usize),
        line: usize,
    ) -> Vec<String> {
        if sinks::stdin(lang, placed(lang, args, own)) != Stdin::Program {
            return Vec::new();
        }
        let texts = here_texts(n, s);
        if texts.is_empty() {
            return Vec::new();
        }
        // An AppleScript is noted as one after `-e` is, by its own findings.
        if lang != Lang::Osascript || inline::javascript_words(args).is_some() {
            self.inline_code(line);
        }
        if texts.iter().any(|text| text.exact().is_none()) {
            self.report.partial(line);
        }
        texts
            .iter()
            .filter_map(|text| text.code().map(str::to_owned))
            .collect()
    }

    /// Note an interpreter that reads its program from the previous pipeline stage.
    fn piped_code(&mut self, n: Node<'_>, s: &str, lang: Lang, args: &[&str], line: usize) {
        if sinks::stdin(lang, args) == Stdin::Program && stage_before(n, s, self.deadline).is_some()
        {
            self.report.add(
                line,
                0,
                "inline-code",
                "The command pipes text to an interpreter as its program. Yopo cannot see that text.",
            );
        }
    }
}
