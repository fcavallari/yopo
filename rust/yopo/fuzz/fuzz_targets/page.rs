#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for command in yopo_rs::snippets::extract(data).unwrap_or_default() {
        assert!(command.len() <= 4096 && command.bytes().all(|b| matches!(b, b' '..=b'~')));
    }
});
