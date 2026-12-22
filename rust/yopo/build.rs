fn main() {
    println!("cargo:rerun-if-changed=Info.plist");
    println!("cargo:rustc-link-arg-bin=yopo-rs=-Wl,-sectcreate,__TEXT,__info_plist,Info.plist");
    println!("cargo:rustc-link-lib=framework=Security");
    println!("cargo:rustc-link-lib=curl");
    println!("cargo:rerun-if-changed=src/macos.m");
    println!("cargo:rerun-if-changed=src/workspace.h");
    println!("cargo:rerun-if-changed=src/observation.h");
    println!("cargo:rustc-link-lib=framework=QuartzCore");
    println!("cargo:rerun-if-changed=src/icon.h");
    println!("cargo:rerun-if-changed=src/slack.h");
    for header in [
        "monitor.h",
        "monitor_popup.h",
        "monitor_session.h",
        "monitor_notifications.h",
    ] {
        println!("cargo:rerun-if-changed=src/{header}");
    }
    println!("cargo:rustc-link-lib=framework=UserNotifications");
    println!("cargo:rustc-link-lib=framework=UniformTypeIdentifiers");
    println!("cargo:rerun-if-changed=src/static_html.c");
    println!("cargo:rustc-link-lib=xml2");
    let sdk = std::process::Command::new("xcrun")
        .arg("--show-sdk-path")
        .output()
        .expect("macOS SDK");
    assert!(sdk.status.success());
    cc::Build::new()
        .include(format!(
            "{}/usr/include/libxml2",
            String::from_utf8(sdk.stdout).unwrap().trim()
        ))
        .file("src/static_html.c")
        .compile("static_html");
    // Its own archive, so the parser helper can link it without the AppKit code.
    println!("cargo:rerun-if-changed=src/xpc.c");
    cc::Build::new().file("src/xpc.c").compile("yopo_xpc");
    // The helper must not load the network or UI libraries the app needs.
    println!("cargo:rustc-link-arg-bin=parser=-Wl,-dead_strip_dylibs");
    // The Ficus observation panel is compiled in only when this is 1.
    println!("cargo:rerun-if-env-changed=YOPO_FICUS_OBSERVATION");
    let mut app = cc::Build::new();
    app.file("src/macos.m").flag("-fobjc-arc");
    if std::env::var("YOPO_FICUS_OBSERVATION").as_deref() == Ok("1") {
        app.define("YOPO_FICUS_OBSERVATION", None);
    }
    app.compile("macos");
    println!("cargo:rustc-link-lib=framework=AppKit");
    println!("cargo:rustc-link-lib=framework=Foundation");
}
