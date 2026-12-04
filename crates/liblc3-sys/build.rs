//! Build script for liblc3-sys: compiles Google's liblc3 C library with LC3_PLUS=1.
//!
//! Compiles all 12 source files from vendor/liblc3/src/ into a static library.
//! The LC3_PLUS=1 define enables LC3plus High Resolution mode, required for
//! the B&O Mozart speaker protocol (48kHz, 10ms frames, 156-byte output).
//!
//! The vendor/liblc3 directory is a git submodule pointing to google/liblc3
//! (Apache 2.0 license). Supply-chain mitigation: the
//! submodule is pinned to a specific commit.

fn main() {
    let workspace_dir = std::env::var("CARGO_WORKSPACE_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."));
    let liblc3_dir = workspace_dir.join("vendor/liblc3");
    let src_dir = liblc3_dir.join("src");
    let include_dir = liblc3_dir.join("include");

    // All 12 C source files in liblc3/src/
    let sources: Vec<std::path::PathBuf> = [
        "attdet", "bits", "bwdet", "energy", "lc3", "ltpf", "mdct", "plc", "sns", "spec", "tables",
        "tns",
    ]
    .iter()
    .map(|name| src_dir.join(format!("{name}.c")))
    .collect();

    // Verify all source files exist before attempting compilation
    for src in &sources {
        if !src.exists() {
            panic!(
                "liblc3 source file not found: {}. \
                 Run `git submodule update --init vendor/liblc3` to clone the C library.",
                src.display()
            );
        }
    }

    cc::Build::new()
        .files(&sources)
        .include(&include_dir)
        .include(&src_dir) // Internal headers (attdet.h, bits.h, etc.) are in src/
        .define("LC3_PLUS", "1") // REQUIRED: enables LC3plus HR mode (lc3_hr_* functions)
        .opt_level(2)
        .warnings(false) // Suppress upstream compiler warnings
        .compile("lc3");

    // Tell cargo to link the compiled static library
    println!("cargo:rustc-link-lib=static=lc3");

    // Rebuild if source changes
    println!("cargo:rerun-if-changed={}", src_dir.display());
    println!("cargo:rerun-if-changed={}", include_dir.display());
}
