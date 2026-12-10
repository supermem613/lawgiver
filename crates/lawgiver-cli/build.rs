fn main() {
    println!("cargo:rerun-if-env-changed=CI");
    let is_ci = std::env::var_os("CI").is_some_and(|value| {
        let text = value.to_string_lossy();
        !text.is_empty() && !text.eq_ignore_ascii_case("false") && text != "0"
    });
    if !is_ci {
        // Local builds embed their workspace root so `lawgiver update` detects a
        // local checkout and updates via pull + cargo install. CI release builds
        // omit this marker so release binaries self-update from GitHub Releases.
        if let Some(workspace_root) = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|parent| parent.parent())
        {
            println!(
                "cargo:rustc-env=LAWGIVER_BUILD_SOURCE_ROOT={}",
                workspace_root.display()
            );
        }
    }
}
