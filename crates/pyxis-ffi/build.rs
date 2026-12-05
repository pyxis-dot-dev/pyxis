use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=PYXIS_GIT_SHA");
    let sha = std::env::var("PYXIS_GIT_SHA")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            Command::new("git")
                .args(["rev-parse", "--short=7", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_owned())
        })
        .unwrap_or_else(|| "dev".to_owned());
    println!("cargo:rustc-env=PYXIS_GIT_SHA={sha}");
}
