#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        yopo_rs_fuzz::sound(&yopo_rs::check_applescript(text), text);
    }
});
