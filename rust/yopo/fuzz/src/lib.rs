//! Checks every analysis target shares.
use yopo_rs::{Report, wire};

/// A report must render without panicking, carry a known exit code, and
/// survive the trip from the parser helper to the app unchanged.
pub fn sound(report: &Report, sample: &str) {
    assert!(matches!(report.code(), 0 | 2 | 10 | 11));
    let exported = (report.export(), report.markdown(), report.render());
    let _ = (report.local_view(), report.render_details());
    if report.is_url() {
        return;
    }
    let rebuilt = wire::decode(&wire::encode(report), sample)
        .expect("the app rejected a report the scanner produced");
    assert_eq!(
        (rebuilt.export(), rebuilt.markdown(), rebuilt.render()),
        exported
    );
    assert_eq!(rebuilt.local_view(), report.local_view());
    assert_eq!(rebuilt.target(), report.target());
}
