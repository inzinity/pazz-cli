# Releasing

pazz follows [semantic versioning](https://semver.org). Before 1.0, a minor version (0.**x**.0) may change formats or commands; the CHANGELOG says how to move across it.

## Cut a release

1. **Version and notes.** Set `version` in `Cargo.toml`, and rename `## Unreleased` in `CHANGELOG.md` to `## X.Y.Z (YYYY-MM-DD)`, keeping an empty `## Unreleased` above it.
2. **Local checks.** All must pass:
   ```sh
   scripts/ci.sh
   cargo build && scripts/e2e-agents.sh && scripts/e2e-container.sh && scripts/e2e-deploy.sh && scripts/e2e-sync.sh
   ```
3. **Windows build.** Run the `ci` workflow by hand (Actions → ci → Run workflow).
4. **Tag and push:**
   ```sh
   git commit -am "chore: release vX.Y.Z"
   git tag -s vX.Y.Z -m "pazz vX.Y.Z"
   git push && git push origin vX.Y.Z
   ```

The `release` workflow then:
- checks that the tag, `Cargo.toml` and the CHANGELOG agree;
- builds `pazz` for macOS (Apple Silicon and Intel) and Linux (x86_64 and arm64, static);
- attests each archive's build provenance;
- publishes a GitHub release with the archives, `.sha256` files, `SHA256SUMS`, and the CHANGELOG section as notes;
- publishes the dev container Feature to `ghcr.io/<owner>/pazz-cli/pazz`.

Releases are marked as pre-releases. While pazz is a research project it is not published on crates.io, where a release can never be deleted; `Cargo.toml` sets `publish = false`. The Homebrew tap is your own repository, so it can be changed or removed at any time.

## Homebrew

Keep a tap repository named `homebrew-tap`, and after each release run:

```sh
scripts/homebrew-formula.sh vX.Y.Z > ../homebrew-tap/Formula/pazz.rb
```

Commit and push that file in the tap. Users then install with `brew install <owner>/tap/pazz`.

## Verifying a download

Every archive has a checksum and a build-provenance attestation, which ties it to this repository's release workflow:

```sh
shasum -a 256 -c pazz-aarch64-apple-darwin.tar.gz.sha256
gh attestation verify pazz-aarch64-apple-darwin.tar.gz -R inzinity/pazz-cli
```

`scripts/install.sh` checks the checksum automatically.

## Notes

- **The binaries are not code-signed or notarized** by Apple. They run from a terminal, but a binary downloaded through a browser may need `xattr -d com.apple.quarantine pazz`.
- **Windows** has no release build. On Windows, install the Linux build inside WSL2.
- **Releases need GitHub Actions minutes,** mostly on macOS runners. Day-to-day CI runs locally (`scripts/ci.sh`).
