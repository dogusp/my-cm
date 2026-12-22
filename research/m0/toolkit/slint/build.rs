// SPDX-License-Identifier: GPL-3.0-or-later
fn main() {
    // See tools/link-shim.sh: development symlinks for Skia's freetype and fontconfig link
    // when freetype-devel and fontconfig-devel are not installed.
    println!("cargo:rerun-if-changed=link-shim");
    let shim = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("link-shim");
    if shim.is_dir() {
        println!("cargo:rustc-link-search=native={}", shim.display());
    }

    slint_build::compile("ui/app.slint").expect("compiling ui/app.slint");

    // Record the Slint version actually locked, for the measurements' output.
    println!("cargo:rerun-if-changed=Cargo.lock");
    let lock = std::fs::read_to_string("Cargo.lock").unwrap_or_default();
    let version = lock
        .split("[[package]]")
        .find(|p| p.contains("name = \"slint\"\n"))
        .and_then(|p| p.lines().find(|l| l.starts_with("version = ")))
        .map(|l| {
            l.trim_start_matches("version = ")
                .trim_matches('"')
                .to_string()
        })
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=SLINT_VERSION={version}");
}
