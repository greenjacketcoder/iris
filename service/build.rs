use std::path::Path;

// emit a `has_platform` cfg on Windows, where iris-platform-win provides the
// native engine backend; the engine code gates that integration on it
fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_platform)");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if os == "windows" {
        println!("cargo::rustc-cfg=has_platform");
    }
    ceri_build::resources(ceri_build::Resources {
        icon: Some(Path::new("../app/src-ceri/icons/icon.ico")),
        product_name: Some("Iris"),
        description: Some("Iris Engine"),
        company: Some("greenjacketcoder"),
        // both holders, as LICENSE names them
        copyright: Some("Copyright (c) 2026 rot (original project), Copyright (c) 2026 greenjacketcoder (Windows-only fork)"),
    });
}
