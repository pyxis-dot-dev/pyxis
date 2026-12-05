// Tauri's build step: reads tauri.conf.json and prepares the app's resources.
// Also records the short git commit for Diagnostics and About.
fn main() {
    println!("cargo:rustc-env=PYXIS_GIT_SHA={}", git_sha());
    // tauri_build lists its own inputs, so cargo would not rerun this after
    // a commit and the build would keep naming the old one.
    for path in [
        "../../.git/HEAD",
        "../../.git/refs/heads",
        "../../.git/packed-refs",
    ] {
        if std::path::Path::new(path).exists() {
            println!("cargo:rerun-if-changed={path}");
        }
    }
    tauri_build::build();
}

fn git_sha() -> String {
    std::process::Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}
