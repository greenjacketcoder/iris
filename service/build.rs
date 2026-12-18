// emit a `has_platform` cfg for the targets that have a native engine backend
// (Windows via iris-platform-win), so the shared engine code gates the real
// integration on one predicate. any other target compiles the no-op fallbacks
// and still builds.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_platform)");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if os == "windows" {
        println!("cargo::rustc-cfg=has_platform");
    }
}
