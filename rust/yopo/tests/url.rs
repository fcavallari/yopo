use yopo_rs::{check, check_applescript, check_installer, monitor_classify};

#[test]
fn a_link_is_not_an_install_command() {
    for source in [
        "https://sh.rustup.rs",
        "https://sh.rustup.rs/",
        "https://example.invalid/private-path.sh",
    ] {
        let report = check(&format!("  {source}\r\n"));
        assert_eq!(report.target(), Some(source));
        assert_eq!(report.code(), 10);
        assert_eq!(report.risk(), "Inconclusive");
        assert_eq!(report.coverage(), "Limited");
        assert_eq!(report.export()["language"], "URL");
        for text in [
            report.render(),
            report.markdown(),
            report.export().to_string(),
        ] {
            assert!(!text.contains("private-path") && !text.contains("example.invalid"));
            assert!(!text.contains("this command") && !text.contains("shell"));
        }
        assert_eq!(monitor_classify(source.as_bytes()), 0);
        assert!(check_applescript(source).target().is_none());
        assert!(check_installer(source).target().is_none());
    }
}

#[test]
fn a_link_retains_its_advisory() {
    let url = "https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh";
    let report = check(url);
    assert_eq!(report.code(), 11);
    assert_eq!(report.target(), Some(url));
    assert!(report.render().contains("GHSA-m832-vhw2-3vrr"));
    assert_eq!(check(&url.replace("0.40.3", "0.42.0")).code(), 10);
}

#[test]
fn malformed_addresses_do_not_become_inspection_targets() {
    for url in [
        "http://example.invalid/a",
        "https://user@example.invalid/q",
        "https://127.0.0.1/a",
        "https://example.invalid/a?token=SECRET",
        "https://example.invalid/a#SECRET",
        "https://example.invalid:443/a",
        "https://example.invalid/../a",
        "https://example.invalid/%20",
        "https://example.invalid/a\u{200b}",
        "https://example.invalid/a\nhttps://example.invalid/b",
        "https://example.invalid/a | bash",
        "https://example.invalid/a\0",
    ] {
        let r = check(url);
        assert_eq!(r.target(), None, "{url}");
        assert_ne!(r.code(), 0, "{url}");
        assert!(!r.render().contains("SECRET"));
    }
    assert!(
        check(&format!("https://example.invalid/{}", "x".repeat(512)))
            .target()
            .is_none()
    );
    assert_eq!(
        check("https://example.invalid/a; security dump-keychain").code(),
        11
    );
    assert_eq!(
        check("https://example.invalid/a\nsecurity dump-keychain").code(),
        11
    );
}
