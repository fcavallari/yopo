//! The parser helper. It runs as an XPC service inside Yopo.app with only the
//! App Sandbox entitlement: no network, no files, no Keychain group.
use std::ffi::c_void;

type Emit = unsafe extern "C" fn(*const u8, usize, *mut c_void);
type Handler = unsafe extern "C" fn(i32, *const u8, usize, Emit, *mut c_void);

unsafe extern "C" {
    fn yopo_parser_serve(handler: Handler) -> !;
}

// XPC keeps the request bytes alive for the duration of this call.
unsafe extern "C" fn handle(
    operation: i32,
    bytes: *const u8,
    len: usize,
    emit: Emit,
    reply: *mut c_void,
) {
    let input = unsafe { std::slice::from_raw_parts(bytes, len) };
    // A panic must not unwind into C. An empty reply makes the app fail closed.
    let answer =
        std::panic::catch_unwind(|| yopo_rs::route::serve(operation, input)).unwrap_or_default();
    unsafe { emit(answer.as_ptr(), answer.len(), reply) };
}

fn main() {
    unsafe { yopo_parser_serve(handle) }
}
