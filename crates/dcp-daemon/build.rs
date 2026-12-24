fn main() {
    println!("cargo:rerun-if-env-changed=DCP_BUILD_SHA");
    let sha = std::env::var("DCP_BUILD_SHA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            let out = std::process::Command::new("git")
                .args(["rev-parse", "--short=7", "HEAD"])
                .output()
                .ok()?;
            if out.status.success() {
                Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_default();

    let short: String = sha.chars().take(7).collect();
    println!("cargo:rustc-env=DCP_BUILD_SHA={short}");
}
