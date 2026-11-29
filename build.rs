// The commit this binary is built from, so Windows `pazz claude` can build the matching Linux pazz
// for its container. Empty outside a git checkout.
fn main() {
    let commit = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    println!("cargo:rustc-env=PAZZ_COMMIT={commit}");
}
