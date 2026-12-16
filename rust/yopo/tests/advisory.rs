use yopo_rs::{check, check_applescript, check_installer, monitor_classify};

const ROOT: &str = "https://raw.githubusercontent.com/nvm-sh/nvm";
const ID: &str = "download-vulnerable-version";
const GHSA: &str = "GHSA-m832-vhw2-3vrr";

#[test]
fn offline_warning_reaches_every_report_without_exporting_the_url() {
    let url = format!("{ROOT}/v0.40.3/install.sh");
    let input = format!("curl -fsSL {url} | bash");
    let report = check(&input);
    assert_eq!(report.code(), 11);
    assert_eq!(report.target(), Some(url.as_str()));
    assert_eq!(monitor_classify(input.as_bytes()), 2);
    assert_eq!(check_installer(&input).code(), 11);
    let nested = check_applescript(&format!("do shell script \"{input}\""));
    assert!(nested.render().contains(GHSA));
    for text in [
        report.render(),
        report.markdown(),
        report.export().to_string(),
        report.local_view()["steps"].to_string(),
    ] {
        for item in [GHSA, "v0.40.3", "v0.42.0", "High risk"] {
            assert!(text.contains(item), "{text}");
        }
        assert!(!text.contains("githubusercontent"));
    }
    assert_eq!(
        report.export()["steps"][0]["category"],
        "Known vulnerable version"
    );
}

#[test]
fn advisory_uses_numeric_inclusive_boundaries() {
    for version in ["v0.2.0", "v0.9.1", "v0.40.3", "v0.40.10", "v0.41.0"] {
        let report = check(&format!("curl {ROOT}/{version}/install.sh"));
        assert!(report.findings.iter().any(|f| f.id == ID), "{version}");
    }
    for version in [
        "v0.1.99",
        "v0.41.1",
        "v0.42.0",
        "v0.100.0",
        "v1.0.0",
        "v0.40",
        "v0.40.03",
        "v0.40.3.1",
        "v0.40.3rc1",
        "v0.40.3-beta",
        "master",
        "$version",
    ] {
        let report = check(&format!("curl {ROOT}/{version}/install.sh | bash"));
        assert!(!report.findings.iter().any(|f| f.id == ID), "{version}");
    }
    assert_eq!(
        check(&format!("curl -fsSL {ROOT}/v0.42.0/install.sh | bash")).code(),
        0
    );
}

#[test]
fn only_actual_download_targets_trigger_the_advisory() {
    let url = format!("{ROOT}/v0.40.3/install.sh");
    for input in [
        format!("wget -qO- '{url}' | bash"),
        format!("curl --url={url}"),
        format!("curl --url '{url}'"),
        format!("curl -kL {url} | bash"),
        format!("curl {ROOT}/refs/tags/v0.40.3/install.sh"),
        format!("curl -o output {url}"),
    ] {
        assert!(check(&input).findings.iter().any(|f| f.id == ID), "{input}");
    }
    for input in [
        format!("echo 'curl {url} | bash'"),
        format!("# curl {url}"),
        format!("curl -H '{url}' https://example.invalid/file"),
        format!("curl -sLo {url} https://example.invalid/file"),
        format!("wget -O {url} https://example.invalid/file"),
        format!("curl {url}.bak"),
        format!("curl {}", url.replace("nvm-sh", "example")),
        format!("curl {}", url.replace(".com/", ".com.invalid/")),
    ] {
        assert!(
            !check(&input).findings.iter().any(|f| f.id == ID),
            "{input}"
        );
    }
}
