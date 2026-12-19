// emit a `has_platform` cfg on Windows, where iris-platform-win provides the
// native engine backend; the engine code gates that integration on it
fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_platform)");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if os == "windows" {
        println!("cargo::rustc-cfg=has_platform");
    }
}
