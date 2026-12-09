# Contributing

Thanks for helping. pazz handles secrets, so the bar for changes is correctness first, small diffs second.

## Before you start

- **Conduct:** everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).
- **Security issues:** report them privately, as described in [SECURITY.md](SECURITY.md). Don't open a public issue.
- **Larger changes:** open an issue first, especially anything that touches the formats, protocols or threat model in [docs/spec/](docs/spec/README.md).
- **Every change goes through a pull request** to `main`, needs the maintainer's approval as code owner ([.github/CODEOWNERS](.github/CODEOWNERS); no one approves their own pull request, and an approval is dismissed by later pushes), and is squash-merged: one commit per change, titled as a [conventional commit](https://www.conventionalcommits.org) (`fix: …`, `feat: …`). Branches are deleted after merging.

## Development

CI runs on your machine. One command runs everything GitHub would run, apart from the Windows build:

```sh
scripts/ci.sh            # this OS natively, then Linux in a podman/docker container
scripts/ci.sh native     # this OS only: about 3 minutes
```

Run it before every push automatically (once per clone):

```sh
git config core.hooksPath .githooks       # pre-push runs scripts/ci.sh; skip once with --no-verify
```

You need:
- `cargo-deny`;
- `age` (and `expect`, which macOS already has), so the interop tests run instead of skipping;
- podman or docker for the Linux leg.

On macOS: `brew install cargo-deny age podman`.

Run the tests with `cargo t` (an alias in `.cargo/config.toml` for `cargo test --workspace --locked --features fast-kdf`). They need `fast-kdf`: a cheap scrypt work factor, so the suite runs in minutes rather than hours. A normal build never has it. `release_builds_use_the_full_work_factor` checks that, and a `fast-kdf` binary warns on every key it wraps.

Tests create their own HOME, sockets, git remotes and vaults, and never touch your real ones. If `codex` is installed, `tests/launch.rs` also runs the generated config through Codex's real sandbox.

GitHub CI (`.github/workflows/ci.yml`) runs on every pull request to `main` and adds the Windows build. A first-time contributor's run waits for a maintainer to approve it.

Changes that touch agents, placeholders, containers, deployments, syncing or backends also need the matching end-to-end check. Each one creates a throwaway vault and refuses to run if you already have one. Run them from a normal terminal, not from inside an agent:

```sh
cargo build
scripts/e2e-agents.sh       # real Claude Code and Codex sessions
scripts/e2e-container.sh    # a real dev container (podman or docker)
scripts/e2e-deploy.sh       # a real sidecar + agent pair, and the Kubernetes pod (podman kube play)
scripts/e2e-sync.sh         # several machines: fingerprints, sync summary, autosync with the real scheduler
scripts/e2e-backend.sh      # a vault in a real OpenBao dev server (brew install openbao), with placeholders (scripts\e2e-backend.ps1 on native Windows)
scripts/e2e-himitsu.sh      # the Himitsu helper against a stand-in for its API (scripts\e2e-himitsu.ps1 on native Windows)
scripts/e2e-postgres.sh     # database placeholders against a real Postgres (podman), and the HTTPS proxy
```

If you use pazz yourself, your account already has a vault and the scripts refuse. Two ways round that:

- **Another user account** on the same machine, with no vault, logged in to Claude Code and Codex for `e2e-agents.sh`.
- **A fresh GitHub runner:** Actions → e2e → Run workflow runs `e2e-container.sh` and `e2e-deploy.sh` on Linux, and `e2e-sync.sh` on Linux and macOS. Its `e2e-agents.sh` job runs only when the repository has `ANTHROPIC_API_KEY` and `OPENAI_API_KEY` secrets.

Don't move your real vault aside to run them in your own account unless you also stop `pazz autosync` first and put everything back afterwards.

When a change alters what the README demo shows, re-record it with `docs/demo/record.sh` (needs `vhs` and a logged-in Claude Code); it uses a throwaway vault the same way.

Add tests to the file that matches the area you changed:

| Area | File |
|---|---|
| General commands | `tests/cli.rs` |
| Vaults | `tests/vaults.rs` |
| Environments | `tests/envs.rs` |
| Agent guards | `tests/guards.rs` |
| Sync and integrity | `tests/rollback.rs` |
| Broker, placeholders | `tests/broker.rs` |
| `pazz claude` / `pazz codex` | `tests/launch.rs`; what each agent is given, byte for byte, in the golden tests of `crates/pazz-agents` (a change to the generated settings or `-c` overrides updates its `golden/` files on purpose) |
| `pazz deploy` | `tests/deploy.rs` |
| Backend vaults, helper protocol | `tests/backend.rs` (and `scripts/e2e-backend.sh` with a real OpenBao) |
| `pazz container`, relay | `tests/container.rs` (and `scripts/e2e-container.sh` with a real engine; `scripts/e2e-container.ps1` on native Windows) |
| import, request, scan, prompt guard, needs, expiry and exposure, doctor, history | `tests/features.rs` |
| Security regressions | `tests/audit.rs` |
| Policy core: callers, the command table, protected environments, the store guard | unit tests in `crates/pazz-core` (a new command needs a row in `pazz_core::policy::COMMANDS` and in `Cmd::policy_name`) |
| Plugin seams and the broker protocol: what any store, sandbox, relay or agent must do | `tests/conformance_{store,sandbox,relay,agent,broker}.rs`, mapped to the spec items in [tests/CONFORMANCE.md](tests/CONFORMANCE.md) |
| The vault format: signing key, manifest signature, trust digest; reading a vault made by the previous release | unit tests in `crates/pazz-store-age` against `tests/vectors/`; `tests/rollback.rs` and `tests/deploy.rs` against `tests/fixtures/format1/` |
| Compatibility with the reference `age` tool | `tests/interop.rs` |

### Fuzzing

The hand-written parsers that read untrusted bytes (the HTTP placeholder's request head, request body framing and response masking, and the Postgres startup and message reads) have [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets in `fuzz/`, a crate outside the workspace. They need nightly Rust:

```sh
cargo install cargo-fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run parse_head -- -max_total_time=60
```

Run the matching target after changing one of those parsers. A crash found this way gets fixed with a unit test next to the parser that reproduces it. The targets reach the private parsers through each crate's `fuzzing` feature, which nothing else enables.

## Guidelines

- **Security-relevant changes come with a test that fails without them.** That covers anything touching crypto, the manifest, sync, the agent or broker sockets, path handling, or the agent guards.
- **Keep [SECURITY.md](SECURITY.md) and the [threat model](docs/spec/threat-model.md) honest.** If a change alters what is or isn't protected, update them in the same pull request.
- **Specs change with the code.** A change to the broker protocol, the vault format, the plugin protocol or the core's policy updates the matching spec in [docs/spec/](docs/spec/README.md) in the same pull request.
- **Every pull request updates the docs it affects, in the same change.** A change to behaviour, commands, flags, limits or output updates the README or [docs/usage.md](docs/usage.md), and the guide that describes it. A change to what works on a platform also updates its row and date in [docs/compatibility.md](docs/compatibility.md), with the check that supports it. A change that needs neither says so in the pull request description on a line `No doc change: <reason>`. The `docs` check fails a pull request that changes `src/` or `crates/` without touching `docs/`, `README.md` or `SECURITY.md` and has no such line; it cannot tell whether the docs it sees are the right ones, so a reviewer does not approve until they match the code.
- **Never print, log or embed secret values,** including in error messages and test output.
- **Nothing from real use goes into the repository.** Code, tests, fixtures, docs, commit messages, branch names, pull requests and issues use placeholders (`myapp`, `API_KEY`, `example.com`), never real project or vault names, keys, values, hosts, paths, usernames or emails. Describe a bug found in real use generically.
- **Prefer small, direct code.** Comments explain *why*, not *what*.
- **Use conventional commit messages** (`feat:`, `fix:`, `docs:` and so on), with a first line under 72 characters.

## License

By contributing, you agree that your contributions are dual-licensed under MIT OR Apache-2.0, as described in the README.

Sign off every commit (`git commit -s`) to certify the [Developer Certificate of Origin](https://developercertificate.org): that you wrote the change or otherwise have the right to submit it under these licences.
