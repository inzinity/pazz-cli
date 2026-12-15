# Releasing

pazz follows [semantic versioning](https://semver.org). Before 1.0, a minor version (0.**x**.0) may change formats or commands; the CHANGELOG says how to move across it.

## Cut a release

1. **Version and notes.** Set `version` in `Cargo.toml` and `devcontainer-features/src/pazz/devcontainer-feature.json`, and rename `## Unreleased` in `CHANGELOG.md` to `## X.Y.Z (YYYY-MM-DD)`, keeping an empty `## Unreleased` above it.
2. **Local checks.** All must pass:
   ```sh
   scripts/ci.sh
   cargo build && scripts/e2e-agents.sh && scripts/e2e-container.sh && scripts/e2e-deploy.sh && scripts/e2e-sync.sh && scripts/e2e-backend.sh && scripts/e2e-postgres.sh
   ```
   The e2e scripts refuse in an account with a vault: run them from another user account, or run the `e2e` workflow by hand for container, deploy and sync ([CONTRIBUTING](../CONTRIBUTING.md#development)).
3. **Dry run.** Run the `release` workflow by hand (Actions → release → Run workflow) on `main`: it runs the tests and builds every archive, Windows included, as workflow artifacts, and publishes nothing. Download one and run `pazz --version`.
4. **Release pull request.** Open a pull request with the version and notes (`chore: release vX.Y.Z`) and squash-merge it.
5. **Tag the merged commit:**
   ```sh
   git switch main && git pull
   git tag -s vX.Y.Z -m "pazz vX.Y.Z"
   git push origin vX.Y.Z
   ```

The `release` workflow then:
- checks that the tag, `Cargo.toml` and the CHANGELOG agree;
- builds `pazz` for macOS (Apple Silicon and Intel), Linux (x86_64 and arm64, static) as `.tar.gz`, and Windows (x86_64) as a `.zip` holding `pazz.exe`;
- attests each archive's build provenance;
- publishes a GitHub pre-release with the archives, `.sha256` files, `SHA256SUMS`, and the CHANGELOG section as notes;
- publishes the dev container Feature to `ghcr.io/inzinity/pazz-cli/pazz`.

pazz is not published on crates.io, where a release can never be deleted; `Cargo.toml` sets `publish = false`. The Homebrew tap is your own repository, so it can be changed or removed at any time.

## Going public

When the repository becomes public, switch on the two rules (GitHub enforces them free on public repositories):
- `main`: a pull request with one approval, the CI checks passing (tests on Linux and macOS, the Windows build, `cargo deny`, the OSV-Scanner and zizmor pull request scans), squash merges only, no force pushes and no deletion. Organisation owners may merge their own pull request without a second approval, but still only through a pull request.
- Release tags (`v*`): only organisation owners may create, move or delete them. The release workflow also refuses a tag whose commit isn't on `main`, and runs the tests and `cargo deny` before building.

```sh
gh api -X POST repos/inzinity/pazz-cli/rulesets --input .github/rulesets/main.json
gh api -X POST repos/inzinity/pazz-cli/rulesets --input .github/rulesets/tags.json
```

Repository settings already allow squash merges only and delete merged branches. Also turn on private vulnerability reporting (Settings → Code security), which SECURITY.md points to.

## Homebrew

The tap is the repository `inzinity/homebrew-tap`. After each release run:

```sh
scripts/homebrew-formula.sh vX.Y.Z > ../homebrew-tap/Formula/pazz.rb
```

Commit and push that file in the tap. Users install with `brew install inzinity/tap/pazz`.

## Verifying a download

Every archive has a checksum and a build-provenance attestation, which ties it to this repository's release workflow. The binary is built with `cargo auditable`, so `cargo audit bin pazz` (or Trivy, Syft) can list its dependencies and check them against the RustSec advisories.

To check the download itself:

```sh
shasum -a 256 -c pazz-aarch64-apple-darwin.tar.gz.sha256
# Windows (PowerShell): compare with the .sha256 file
(Get-FileHash pazz-x86_64-pc-windows-msvc.zip).Hash
gh attestation verify pazz-aarch64-apple-darwin.tar.gz -R inzinity/pazz-cli
```

`scripts/install.sh` checks the checksum automatically.

## Notes

- **The binaries are not code-signed or notarized** by Apple. They run from a terminal, but a binary downloaded through a browser may need `xattr -d com.apple.quarantine pazz`.
- **Windows**: the release has `pazz-x86_64-pc-windows-msvc.zip`; unzip `pazz.exe` into a folder on your `PATH`. It isn't code-signed, so SmartScreen may warn on first run. `scripts/install.sh` and the Homebrew tap don't cover it. Inside WSL2, use the Linux build.
- **Releases need GitHub Actions minutes,** mostly on macOS runners. Day-to-day CI runs locally (`scripts/ci.sh`).
