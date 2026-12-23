use std::path::Path;

fn main() {
    ceri_build::embed("../dist");
    ceri_build::resources(ceri_build::Resources {
        icon: Some(Path::new("icons/icon.ico")),
        product_name: Some("Iris"),
        description: Some("Iris"),
        company: Some("greenjacketcoder"),
        // both holders, as LICENSE names them
        copyright: Some("Copyright (c) 2026 rot (original project), Copyright (c) 2026 greenjacketcoder (Windows-only fork)"),
    });
}
