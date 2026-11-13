# Contributing

Thanks for helping. pazz handles secrets, so the bar for changes is correctness first, small diffs second.

## Before you start

- **Security issues:** report them privately, as described in [SECURITY.md](SECURITY.md). Don't open a public issue.
- **Larger changes:** open an issue first, especially anything that touches the formats or threat model in [docs/AUDIT.md](docs/AUDIT.md).

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
```

Install `age` (and `expect`, which macOS already has) so the interop tests run instead of skipping: `brew install age` or `apt-get install age expect`.

Tests create their own HOME, sockets, git remotes and vaults, and never touch your real ones. If `codex` is installed, `tests/launch.rs` also runs the generated config through Codex's real sandbox.

Changes to `pazz claude` or `pazz codex` also need the end-to-end check against the real agents. Run it from a normal terminal, not from inside an agent:

```sh
cargo build && scripts/e2e-agents.sh       # throwaway vault; refuses if you already have one
``` Add tests to the file that matches the area you changed:

| Area | File |
|---|---|
| General commands | `tests/cli.rs` |
| Vaults | `tests/vaults.rs` |
| Environments | `tests/envs.rs` |
| Agent guards | `tests/guards.rs` |
| Sync and integrity | `tests/rollback.rs` |
| Broker | `tests/broker.rs` |
| `pazz claude` / `pazz codex` | `tests/launch.rs` |
| Security regressions | `tests/audit.rs` |
| Compatibility with the reference `age` tool | `tests/interop.rs` |

## Guidelines

- **Security-relevant changes come with a test that fails without them.** That covers anything touching crypto, the manifest, sync, the agent or broker sockets, path handling, or the agent guards.
- **Keep [SECURITY.md](SECURITY.md) honest.** If a change alters what is or isn't protected, update it in the same pull request.
- **Never print, log or embed secret values,** including in error messages and test output.
- **Prefer small, direct code.** Comments explain *why*, not *what*.
- **Use conventional commit messages** (`feat:`, `fix:`, `docs:` and so on), with a first line under 72 characters.

## License

By contributing, you agree that your contributions are dual-licensed under MIT OR Apache-2.0, as described in the README.
