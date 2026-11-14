# Changelog

Notable changes, newest first. pazz follows [semantic versioning](https://semver.org); releases are cut as described in [docs/RELEASING.md](docs/RELEASING.md).

## Unreleased

### Added
- `pazz import`: moves `.env` files into the vault; `.env.<env>` files go to that environment. Works from sandboxed sessions, where the values never enter the agent's context.
- `pazz request NAME`: an agent asks for a value only you have; you type it into a pazz dialog outside the sandbox, and it goes straight to the vault. Your vault passphrase is refused.
- `pazz scan [--staged] [--agents]`: finds actual stored values (and their encodings) in project files, what you're about to commit, and agent transcripts. Names and places only; a hit exits non-zero, for pre-commit hooks.
- Prompt guard: `pazz claude` and `pazz guard claude` add a `UserPromptSubmit` hook that stops a message containing a credential.
- `pazz run --only NAME…`: release just the named secrets; enforced by the broker in sessions.
- `pazz doctor`, `pazz history`, `pazz restore` (signed versions only), `pazz log`.
- `--confirm` for `pazz claude`, `pazz codex` and `pazz container`: approve each release in a dialog, once or for the session, before anything is decrypted.
- `pazz tag --expires DATE` and `--exposed WHERE`: `pazz run` and the broker warn about expired, expiring and exposed secrets; storing a new value clears the exposure, and `pazz scan --agents` records it.
- `pazz fingerprint` and `pazz init --remote URL --fingerprint CODE`: a new machine refuses a vault whose readers or signers differ from your other machines'.
- A machine with no git identity (a fresh server or container) commits and rebases as "pazz" (set in the vault repository only) instead of failing every commit and sync.
- A per-vault lock: a sync and a write at the same moment take turns, so a scheduled sync can't reset away a change made during it.
- The fingerprint also covers the vault's public key, and ignores line endings, so a Windows checkout matches.
- A failed `init --remote` leaves nothing behind, so it can be retried.
- autosync schedules the binary you ran (through a stable link on PATH where there is one), escapes paths in the systemd unit, keeps its log under 1 MiB, and `pazz doctor` warns when it hasn't run for a day.
- `scripts/e2e-sync.sh`: fingerprints, the sync summary and autosync across several machines, with the real scheduler.
- `pazz sync` lists what arrived from other machines: added, changed and removed entries, by name.
- `pazz autosync on|off|status`: every vault synced in the background by launchd or a systemd timer; it stops at anything that needs you, and `pazz doctor` says so.
- `--allow-protected ENV` for `pazz claude`, `pazz codex`, `pazz container` and `pazz broker`: opens a protected environment such as `prod` for that session only, to run with and never change, with each release approved.
- Deployment tokens expire (`pazz deploy add --days N`, 90 by default), and a deployment refuses a vault checkout older than the vault was when its token was made.
- `.pazz-needs` and `pazz needs`: a project names the secrets it needs; pazz says which are missing.
- `pazz codex` adds the prompt guard too, and refuses `--dangerously-bypass-hook-trust`. Codex runs pazz's hooks once you trust them in Codex.
- Deployed agents and CI: `pazz deploy add` creates a machine key that can read exactly one folder and writes its token once. `pazz deploy serve` serves that folder to an agent from a sidecar; `pazz deploy run` runs a CI step with it. Deployments are read-only, trust only the signers pinned in their token, and are revoked by `pazz deploy rm`, which re-encrypts.
- Dev containers: `pazz container` serves a project's secrets to its dev container over the container engine's `exec` pipe; `pazz relay` runs inside. The vault and key never enter the container.
  - Works on macOS (Docker Desktop, podman), Linux, and Windows through WSL2.
  - A dev container Feature installs the client, and `initializeCommand: pazz container --background` starts serving with the container.
  - Inside, `pazz claude` / `pazz codex` start the agent with the hook and pre-approved `pazz` commands.
- `scripts/e2e-container.sh`: an end-to-end check with a real container engine.
- Release workflow (version tags only): static Linux binaries and the dev container Feature.
- `pazz claude` and `pazz codex` start the agent in its own OS sandbox, with a per-session broker as the only way to secrets. The sandbox denies the vault, the key, the config and the unlock sockets. Claude Code settings are passed with `--settings`; Codex gets a permission profile.
- `pazz tag NAME --host HOST`: Claude Code sessions receive a host-tagged secret as a placeholder, which the sandbox proxy replaces only on requests to those hosts. The broker withholds such secrets (`--no-hosted`).
- Through the broker, agents can now `find`, `info`, `generate`, `insert`, `tag` and `rm` within their directory and allowed environments, in addition to `run` and `ls`. No operation returns a value.
- `pazz codex` puts its overrides after `exec`/`review`/`resume`/`fork`. Codex drops every top-level `-c` once a subcommand has a `-c` of its own, which would leave the agent in Codex's default sandbox.
- `docs/agents-and-credentials-2026.md`: the practices that have become the norm, a comparison with 1Password's and Infisical's agent integrations, and where pazz stands on each.
- The launchers print exactly what a session can reach before the agent starts.
- Local CI: `scripts/ci.sh` runs format, lint, `cargo deny` and every test natively and in a Linux container; `.githooks/pre-push` runs it before each push. GitHub CI now runs only on approved pull requests to `main` or by hand, and adds the Windows build.
- Tests use `--features fast-kdf`, a test-only scrypt work factor: the suite takes minutes instead of hours. Normal builds never have it, and a test checks that.
- The Linux sandbox check compares the caller with the unlock agent itself, so pazz works in containers that set `no-new-privileges` for every process.
- Verified end to end against Claude Code 2.1.322 and Codex 0.159.1 (see `docs/sandboxed-agents.md`, "Last verified").
- `tests/interop.rs`: the reference `age` tool decrypts the wrapped key and the entries, so a vault can always be recovered without pazz. The README documents the steps.
- `cargo deny` in CI, configured in `deny.toml`, replaces `cargo audit`: it checks advisories, licences (permissive only) and sources (crates.io only).
- `scripts/e2e-agents.sh`: an end-to-end check against the real agents, including a scan of their transcripts for secret values.

### Fixed
- `mv` onto itself deleted the secret; `mv` and `cp` silently replaced an existing destination (now needs `-f`).
- `rm` and `mv` from a project could remove a parent scope's secret that other projects inherit; they now act on this scope only, and name the parent's path to use instead.
- `sync` could discard a change whose git commit had failed (e.g. commit signing that couldn't run); failed commits are reported and committed at the next sync.
- `deploy add --out` to an unwritable path left a deployment with no token; the file is now created first.
- `ls` and `find` showed an untrusted or tampered vault as empty instead of saying why.
- `import`, `init -p` and `deploy add --path` put entries under the directory's default environment without saying so; `.env` files now hold shared values.
- Imports through a session stopped at the first existing secret; they now keep it and carry on, like local imports.
- `run --only` a host-tagged secret in a Claude Code session ran without it instead of failing.
- `pazz --vault NAME claude` served the directory's bound vault; a session broker whose launcher was killed early could keep running.
- `.pazz-needs` accepts variable names (`DB_URL`); `needs` works with `PAZZ_ENV=none` in sessions; an empty `insert` stores nothing; `sync` says when a vault isn't a git repository.

### Security
- Hardening of the new features:
  - Changing an entry's metadata (`tag`, including by an agent) or storing a new value no longer re-signs content the vault never signed: a planted value or planted `hosts` stays rejected.
  - `pazz scan` runs git with the scanned repository's command hooks (`core.fsmonitor`) disabled, and keeps going past a damaged entry.
  - `pazz import` never echoes a malformed line, refuses base64-looking lines, and no longer panics on a multi-byte character after a quoted value.
  - Dialogs: "Allow for session" covers exact entries (environment and scope), not names; no new dialog for a minute after a "no"; agent-supplied text is shown without markup or invisible formatting and labelled as the agent's; `request` checks its metadata before asking and never answers based on the value.
  - `.pazz-needs` is looked up only up to the git root or $HOME, and only if you own it.
  - The prompt guard catches tokens after `:` or inside markdown, JWTs, webhook secrets and Slack webhooks, and no longer blocks identifiers such as `npm_config_x` or local development URLs.
- Deployments, dev containers and agent sessions:
  - A deployment's key reads only the entries directly in its folder, never its environments or subfolders, and the folder keeps following its parent's members. `init -p` keeps a folder's deployments.
  - A deployment stops on a checkout missing a signed entry of its folder or its manifest, instead of running without them. `pazz deploy run` keeps the token out of the command's environment.
  - Scope names, vault bindings and directory defaults are matched against the paths stored when you set them, never re-resolved: a project can't take over another scope by turning a directory into a symlink.
  - Agents can't create, change or remove shared values that a protected environment inherits; they write environment values instead.
  - `pazz claude` no longer hands Claude Code host-tagged tokens of a protected environment or a parent scope.
  - `--allow-env` refuses protected environments.
  - `pazz container` refuses ambiguous containers and mounts of a parent of the project, always locks again if it unlocked (even on garbage from the container or an early error), and tells a container nothing about host paths.
  - More environment names are never exported: `NODE_TLS_REJECT_UNAUTHORIZED`, `SSLKEYLOGFILE`, `AWS_CA_BUNDLE`, `AWS_ENDPOINT_URL*`, `GLIBC_TUNABLES`, `LOCPATH`, `NLSPATH`.
  - Recipients, signers and signature files from the remote are size-capped.
- Signed vault manifest with per-device version clocks. It replaces per-entry signatures and adds rollback and deletion detection. `pazz verify` checks disk against the manifest.
- `pazz broker`: run coding agents as a separate OS user. The agent account receives only the scopes of allowed directories, and peers are authenticated by the uid the kernel reports.
- Hardening:
  - env-name injection into `pazz run`;
  - unauthenticated ciphertext;
  - agent scope escape;
  - `rm -rf /`;
  - project files selecting the scope;
  - trust pin failing open;
  - hook bypasses;
  - symlinks;
  - unbounded inputs;
  - control characters in output;
  - `git clone` option injection;
  - wall-clock TTL;
  - process hardening.

- Sync and broker:
  - sync is now a verified three-way merge against the merge-base manifest; it had accepted a missing remote manifest, mixed old and new files, and per-entry rollback;
  - the broker resolves the request path once and checks the peer uid before reading, closing a symlink-swap race and a slow-client stall;
  - pazz directories are kept 0700;
  - the broker releases only the allowed trees by default;
  - a symlinked HOME no longer collapses scopes;
  - `trust` shows a sanitised diff and asks for confirmation;
  - manifest size and paths are checked;
  - the key only signs manifests;
  - `.gitattributes` is pinned;
  - the env-name denylist is wider, and more buffers are zeroised.

- Environments and agent docs:
  - a directory named `@prod` no longer selects that environment: `pazz run` and the broker refuse scopes containing an `@env` level, which had released protected values without `--env` or `--allow-env`;
  - agents cannot move or copy protected-environment entries by moving their parent directory;
  - `agent-docs` never writes through symlinks (a cloned project's `AGENTS.md` could point at a shell profile) and replaces files atomically;
  - the broker's `--confirm` prompt shows the environment.
- Sandboxed sessions:
  - Every broker operation stays inside the served directory's scope. Previously:
    - a directory named `@prod` let an agent write to and delete from prod;
    - a project outside `$HOME` (or `$HOME` itself) exposed the whole vault.
  - Each session's broker answers only processes of that session. A Codex agent could otherwise use, or replace the socket of, another session's broker. The socket directory is now denied to sandboxed writes.
  - The PreToolUse hook works in brokered sessions and fails closed. It used to exit with a non-blocking error whenever `PAZZ_BROKER` was set.
  - `pazz claude` requires Claude Code ≥ 2.1.221 when it would mask secrets, and denies the agent's file tools access to `/proc`.
  - The launchers refuse flags and settings files that would open the sandbox: `excludedCommands`, `--dangerously-skip-permissions`, `--yolo`, sandbox `-c` overrides and others.
  - The broker stops, cleans up and re-locks when its session ends, even if the launcher is killed.
  - More variables that make tools load code (`YARN_YARN_PATH`, `PHPRC`, `AWS_CONFIG_FILE`, …) are never exported.
  - On macOS, the unlock agent identifies callers by audit token instead of pid.
- The broker client reads the broker's refusal reason even when its request couldn't be sent in full. A refused client used to report "Broken pipe".
- `pazz lock` removes the unlock socket before it answers, so a command started right after `lock` can no longer reach the key (found by the faster test suite).
- No standing access from sessions: if `pazz claude` or `pazz codex` had to unlock the vault, it locks it again when the session ends.
- age's error-message translations are embedded in every build. A debug build used to panic, rather than report an error, on machines without the build's source tree, such as a deployment sidecar answering a revoked token.
- An untrusted or tampered manifest now stops `pazz run` and the broker with an error. Before, it made the scope look empty and ran the command with no secrets (found by the deployment tests).
- `pazz run` fails with "cannot read the vault" instead of running with no secrets when the store is unreadable, as it is inside an agent sandbox without the broker.
- The unlock agent refuses sandboxed callers. An agent sandbox with networking enabled could otherwise reach the unlock socket, even inside a directory it may not read.
- The scrypt work factor for the wrapped key is fixed at 18. age's calibration could choose more than pazz's unwrap limit of 20, which would make the key impossible to unlock, and its memory use killed init on a 2 GiB machine.
- Environments: `@env` levels inside scopes, `--env`/`PAZZ_ENV`/`pazz env set`, per-environment recipients, protected environments refused for agents, `--allow-env` on the broker.
- `pazz agent-docs` writes agent instructions into AGENTS.md and links CLAUDE.md.

### Changed
- `trust` and `resign` ask for confirmation (`--yes` skips it). `sync --prefer local|remote` settles real conflicts.
- Writes (`insert`, `generate`, `tag`, `rm`, `mv`, `cp`) need an unlocked vault, because they sign the manifest.
- The `.pazz` marker file was removed. Use `pazz scope set`.
- Licensed under MIT OR Apache-2.0.
