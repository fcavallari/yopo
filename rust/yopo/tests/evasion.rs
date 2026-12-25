//! Yopo's promise is narrow: text it cannot follow never gets the clean
//! verdict, and wrapping a high-risk command does not lower its verdict.
use yopo_rs::{check, check_applescript};

const COMPLETE: &str = "Complete within supported syntax";

fn constructs() -> Vec<String> {
    include_str!("../../../fixtures/evasion/cases.txt")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| line.replace("\\n", "\n"))
        .collect()
}

/// Constructs Yopo currently reads as fully understood. Each entry is a gap
/// to close, listed here so the rest of the corpus stays enforced.
const KNOWN_GAPS: &[&str] = &[];

fn enforced() -> Vec<String> {
    constructs()
        .into_iter()
        .filter(|c| !KNOWN_GAPS.contains(&c.as_str()))
        .collect()
}

#[test]
fn unsupported_constructs_never_look_clean() {
    let mut clean = Vec::new();
    for construct in enforced() {
        let report = check(&construct);
        if report.code() < 10 || report.coverage() == COMPLETE {
            clean.push(format!(
                "{construct:?}: code {} · {}",
                report.code(),
                report.coverage()
            ));
        }
    }
    assert!(
        clean.is_empty(),
        "read as understood:\n{}",
        clean.join("\n")
    );
    for gap in KNOWN_GAPS {
        assert!(
            constructs().iter().any(|c| c == gap),
            "stale known gap: {gap}"
        );
    }
}

/// Small fixed-seed generator, so a failure reproduces.
struct Random(u64);
impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

#[test]
fn splicing_a_construct_into_benign_text_never_looks_clean() {
    let bases = ["ls -la", "echo hello", "pwd", "ls -la; echo done", "true"];
    let joins = ["\n", "; ", " && ", " | "];
    let constructs = enforced();
    let mut random = Random(0x59_4f_50_4f);
    for _ in 0..2000 {
        let mut text = bases[random.below(bases.len())].to_owned();
        for _ in 0..=random.below(3) {
            let construct = &constructs[random.below(constructs.len())];
            let join = joins[random.below(joins.len())];
            text = if random.below(2) == 0 {
                format!("{text}{join}{construct}")
            } else {
                format!("{construct}{join}{text}")
            };
        }
        assert_ne!(check(&text).code(), 0, "{text:?}");
    }
    for base in bases {
        assert_eq!(check(base).code(), 0, "{base}");
    }
}

#[test]
fn constructs_inside_applescript_shell_text_are_reported() {
    let wrap = |shell: &str| format!("do shell script \"{shell}\"");
    let benign = check_applescript(&wrap("ls -la"));
    assert!(benign.findings.iter().all(|f| f.id != "partial"));
    assert_eq!(benign.coverage(), COMPLETE);
    // AppleScript string syntax limits which constructs can be embedded as is.
    let mut tried = 0;
    for construct in enforced() {
        if construct.contains(['"', '\\', '\n']) {
            continue;
        }
        tried += 1;
        let report = check_applescript(&wrap(&construct));
        assert!(
            report.findings.iter().any(|f| f.id == "partial") && report.coverage() != COMPLETE,
            "{construct:?}: {report:?}"
        );
    }
    assert!(tried > 40);
}

#[test]
fn wrapping_a_high_risk_command_keeps_it_high_risk() {
    let mut lowered = Vec::new();
    for row in include_str!("../../../fixtures/command-check/cases.tsv")
        .lines()
        .filter(|row| row.starts_with("11|"))
    {
        let input = row
            .splitn(4, '|')
            .nth(3)
            .unwrap()
            .replace("\\n", "\n")
            .replace("\\u200b", "\u{200b}");
        let mut variants = vec![
            format!("{input}\necho $HOME"),
            format!("ls *\n{input}"),
            format!("{input}\nfrobnicate --now\ncat <<< x"),
            // After a pipeline of three stages, the grammar reads the line
            // break before a line with a redirect as a space.
            format!("ls | sort | cat\n{input}"),
            format!("ls | sort | cat # note\necho hi\n{input}"),
        ];
        let silenced = format!("{input} 2>/dev/null");
        if check(&silenced).code() == 11 {
            variants.push(format!("ls | sort | cat\n{silenced}"));
            variants.push(format!("ls | sort | cat\n{silenced}\necho done"));
        }
        for wrapper in [
            "sudo",
            "env",
            "command",
            "exec",
            "nohup",
            // The same wrappers with their own options and settings.
            "sudo -E",
            "sudo -u root",
            "sudo -uroot",
            "sudo -Eu root",
            "sudo --user root",
            "sudo --user=root",
            "env --unset X",
            "env -u X",
            "sudo --",
            "env -i",
            "env X=1",
            "command -p",
            "exec -a x",
            "sudo env X=1",
        ] {
            if !input.contains('\n') {
                variants.push(format!("{wrapper} {input}"));
            }
            // The same wrapper in front of a sink that receives a pipe.
            for sink in [
                "sh",
                "bash",
                "zsh",
                "python3",
                "perl",
                "ruby",
                "node",
                "php",
                "osascript",
            ] {
                let stage = format!("| {sink}");
                if input.ends_with(&stage) {
                    variants.push(format!(
                        "{} | {wrapper} {sink}",
                        input.strip_suffix(&stage).unwrap().trim_end()
                    ));
                }
            }
        }
        for variant in variants {
            if check(&variant).code() != 11 {
                lowered.push(format!("{variant:?} -> {}", check(&variant).code()));
            }
        }
    }
    assert!(
        lowered.is_empty(),
        "verdict lowered:\n{}",
        lowered.join("\n")
    );
}

#[test]
fn hidden_characters_are_not_complete_coverage() {
    for mark in ['\u{200b}', '\u{202e}', '\u{2028}', '\u{61c}'] {
        let report = check(&format!("echo a{mark}b"));
        assert_eq!(report.code(), 10);
        assert_eq!(report.coverage(), "Partial", "{mark:?}");
    }
}

#[test]
fn unknown_wrapper_option_does_not_turn_its_value_into_a_command() {
    for sample in [
        "sudo --unknown security dump-keychain",
        "env --mystery security dump-keychain",
        "sudo -Z security dump-keychain",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}");
        assert!(
            report.findings.iter().any(|f| f.id == "partial"),
            "{sample}"
        );
        assert!(
            !report.findings.iter().any(|f| f.id == "keychain-access"),
            "{sample}"
        );
    }
}

#[test]
fn wrapper_options_preserve_keychain_detection() {
    for input in [
        "sudo --preserve-env=LANG security dump-keychain",
        "sudo --preserve-env security dump-keychain",
        "env - security dump-keychain",
        "env -P/usr/bin security dump-keychain",
        "env -P /usr/bin security dump-keychain",
    ] {
        let report = check(input);
        assert_eq!(report.code(), 11, "{input}: {report:?}");
        assert!(
            report.findings.iter().any(|f| f.id == "keychain-access"),
            "{input}"
        );
    }
}
