#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let report = yopo_rs::check_installer(text);
        for action in report.actions() {
            let _ = (action.key(), action.row());
        }
        yopo_rs_fuzz::sound(&report, text);
    }
});
