#![no_main]
//! The app's side of the boundary: arbitrary bytes from a hostile helper.
use libfuzzer_sys::fuzz_target;

const SAMPLE: &str = "curl -fsSL https://get.invalid/install.sh | sh\necho done";

fuzz_target!(|data: &[u8]| {
    let Some(report) = yopo_rs::wire::decode(data, SAMPLE) else {
        return;
    };
    // Whatever was accepted must render, and may only name an address the
    // sample itself contains.
    let _ = (report.export(), report.markdown(), report.render());
    let _ = (report.local_view(), report.render_details());
    assert!(report.target().is_none_or(|url| url == "https://get.invalid/install.sh"));
});
