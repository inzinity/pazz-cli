# Audit package

Material for an external security review. [architecture.md](architecture.md) gives the overview, with diagrams and the best-practice sources. Read [SECURITY.md](../SECURITY.md) first: it defines assets, trust boundaries and known limitations. Findings that contradict SECURITY.md are the most valuable.

## Scope

In scope: everything under `src/`, the on-disk and on-wire formats below, the CLI's behaviour as a security boundary, and the claims in `README.md`, `SECURITY.md` and `docs/agent-isolation.md`.

Out of scope: the `age`, `ed25519-dalek`, `sha2` and `interprocess` crates themselves (but not how pazz uses them), Windows (not supported for security purposes), and the user's git host.

## Build and test

```
cargo build --locked
cargo test --locked          # isolated HOME, sockets and git per test; never touches the real user's files
cargo clippy --all-targets -- -D warnings
cargo deny check             # advisories (accepted ones are justified in deny.toml), licences, sources
scripts/e2e-agents.sh        # real Claude Code and Codex sessions; run from a normal terminal
scripts/e2e-container.sh     # a real dev container
scripts/e2e-deploy.sh        # a real deployment sidecar and agent
```

Toolchain: Rust ≥ 1.88 (edition 2024). Unix only for the agent socket and broker.

## Architecture

| Module | Responsibility | Security-relevant |
|---|---|---|
| `crypto.rs` | age encrypt/decrypt, scrypt-wrapped identity, Ed25519 derived signing key | key derivation, work-factor cap |
| `manifest.rs` | signed vault manifest, per-device clocks, rollback check | authenticity, rollback, deletion |
| `store.rs` | paths, name validation, symlink refusal, trust pin, metadata, writes | path traversal, TOCTOU, pin |
| `agent.rs` | `pazz unlock` daemon holding the identity; decrypt/sign over a unix socket | socket perms, process hardening |
| `broker.rs` | serves an agent running as another OS user | peer uid check, allow-list, cwd canonicalisation |
| `launch.rs` | `pazz claude` / `pazz codex`: sandbox settings, per-session broker, masked credentials, refusal of unsafe flags and settings | what the sandbox denies, socket allowance, cleanup |
| `container.rs` | `pazz container` (host) and `pazz relay` (container): exec-pipe transport, mount mapping, lifecycle | path mapping, untrusted frames, cleanup |
| `deploy.rs` | machine keys for one folder, token format, pinned signers, sidecar and CI runner | key scope, trust pinning, revocation |
| `peer.rs` | who is on the other end of a socket: sandboxed or not (audit token / namespaces), process ancestry | sandbox detection, session binding |
| `runner.rs` | `pazz run`: env injection, env-name denylist, output masking | injection, masking |
| `guard.rs` | agent-session detection, reveal gate, PreToolUse hook, installers | best-effort controls |
| `vault.rs` | config, directory to vault bindings, scope aliases | vault selection |
| `admin.rs` | init/clone, sync and manifest merge, verify | merge logic, TOFU |
| `ops.rs` | user commands | agent scope confinement |

## Formats

**Entry**: `<scope>/<name>.age` (binary age, X25519 recipients: members from the nearest `.age-recipients` listing any, plus deployment keys from its own folder's file) and an optional `<name>.meta` (JSON `{keywords, description}`, plaintext).

**Manifest**: `.pazz-manifest` is JSON `{"clock": {device_id: u64}, "entries": {path: hex(SHA-256(ct)) ‖ hex(SHA-256(meta))}}`. `.pazz-manifest.sig` is base64 Ed25519 over `"pazz-manifest-v1\0" ‖ json_bytes`, verified with the keys in the root `.pazz-signers`.

**Signing key**: `SigningKey::from_bytes(SHA-256("pazz-sign-v1\0" ‖ age_identity_bech32))`.

**Local state** (config dir, never synced), all files 0600:
- `identity.age`, the wrapped identity;
- `recipients.pin`, a SHA-256 over every recipients and signers file;
- `manifest.acked`, the highest clock this machine has confirmed on the remote;
- `device.id`.

**Agent socket**: `$XDG_RUNTIME_DIR` or `/tmp/pazz-<uid>`, then `/pazz/<vault>.sock`. It carries line-delimited JSON with these ops:
- `ping` returns seconds left;
- `decrypt` takes b64 ciphertext and returns b64 plaintext;
- `sign` takes a b64 message and returns a b64 signature;
- `signer` returns the public signer key;
- `lock` stops the agent.

**Broker socket**: default `/tmp/pazz-broker-<uid>/broker.sock`, mode 0666 in a 0711 directory. Requests are `{op: env|ls, cwd, argv}`. The peer uid comes from `getpeereid`/`SO_PEERCRED`.

## Questions we would like answered

1. Can a party with push access to the remote get a machine to accept content, metadata, a deletion or an older state that the vault key did not sign for that machine's current state? Look closely at `admin::sync_one` (merge of local and remote manifests) and the TOFU in `init --remote`.
2. Can a process running as a *different* user obtain any secret, or influence which secret is released, through the agent socket, the broker, `/tmp` paths or files in the store?
3. Can a cloned project directory, or a hostile `.gitattributes`, `.age-recipients`, `.pazz-signers` or metadata in the remote, change which vault, scope or recipients are used?
4. Is the signing-key derivation from the age identity sound (domain separation, no cross-protocol use)?
5. Are there panics, unbounded allocations or blocking behaviours reachable from remote content or another local user?
6. Does any message, log line or error include secret values? The broker log must contain names only.
7. Is anything claimed in the documentation not actually enforced?
8. In a sandboxed session, can the agent reach the vault, the key, the unlock agent, another directory's scope or a protected environment? Can it get a host-tagged secret's value inside the sandbox? See `docs/sandboxed-agents.md` and `scripts/e2e-agents.sh`.
9. Can a process inside a dev container, which controls everything the relay sends, reach secrets outside its project, a protected environment, or the host's key, through `pazz container`? See `docs/dev-containers.md` and `scripts/e2e-container.sh`.
10. Can a deployment (holding its token and a checkout it doesn't control) read outside its folder, change the vault, or be made to trust content its pinned signers didn't sign? Can anyone without the token get anything from its sidecar beyond what the socket's reach allows? See `docs/deployed-agents.md` and `tests/deploy.rs`.

## Prior reviews

| Date | Reviewer | Result |
|---|---|---|
| 2026-11 | AI-assisted adversarial review (not independent) | 12 findings, all fixed; each has a regression test in `tests/audit.rs` |
| 2026-11 | AI-assisted adversarial review, round 2 | 12 findings, including 2 critical in the sync merge and 1 high broker race; all fixed, with regression tests in `tests/rollback.rs`, `tests/broker.rs` and `tests/audit.rs` |
| 2026-11 | AI-assisted adversarial review, round 3 (environments, sync merge, broker, agent-docs) | 4 findings, 1 high (protected environment released via a directory named `@env`); all fixed, with regression tests in `tests/envs.rs`, `tests/broker.rs` and `tests/audit.rs`. Sync merge: no findings |
| 2026-11 | AI-assisted adversarial review, round 4 (sandboxed sessions, broker operations, unlock-agent peer check) | 9 findings, 3 high: a directory named `@prod` allowed writes to prod; a project outside `$HOME` exposed the whole vault; one Codex session could use another session's broker. All fixed, with regression tests in `tests/broker.rs`, `tests/launch.rs` and `tests/audit.rs` |
| 2026-11 | AI-assisted adversarial review, round 5 (deployments, dev containers, panics, leaks, docs) | 18 findings, 2 high: a symlink in a project could select another scope or vault; `pazz claude` passed prod host-tagged tokens to Claude Code. Also: deployment keys reached subfolders, a missing entry looked like an unset value, agents could change shared values that prod inherits, the deploy token reached CI commands. Fixed, with regression tests in `tests/audit.rs`, `tests/deploy.rs`, `tests/container.rs` and `tests/launch.rs`; end-to-end runs pass for both agents, containers and deployments. Documented, not fixed: tokens keep trusting removed signers (re-issue them); a writer with a stale copy can encrypt to a just-revoked key |
| 2026-11 | Multi-user end-to-end run (Linux container: owner, second device, broker client, attacker with push access) | 106 checks. Found that age's scrypt calibration could produce a key pazz itself refuses to unwrap, and a confusing error before `init`; both fixed |
| 2026-11 | End-to-end run of `pazz deploy` with real containers (`scripts/e2e-deploy.sh`) | All checks pass. Found that a debug build's sidecar crashed on a request it couldn't serve: age loads its error-message translations from the build machine's disk in debug builds. Now they're always embedded |
| 2026-11 | End-to-end runs after round 4: `scripts/e2e-agents.sh` (Claude Code 2.1.323, Codex 0.159.1) and `scripts/e2e-container.sh` (podman on macOS) | All checks pass. Fixed two test bugs: a value placed on a logged command line, and state shared between agent runs. Closed agent stdin so unattended `codex exec` can't hang |
| 2026-11 | End-to-end runs of `pazz claude` / `pazz codex` against Claude Code 2.1.322 and Codex 0.159.1 (`scripts/e2e-agents.sh`) | Found that Codex silently drops top-level `-c` when a subcommand has its own (agent ran in Codex's default sandbox), a Codex hook-config error, the unlock agent failing closed on macOS (no peer pid from the socket library), and `pazz run` running with no secrets on an unreadable store. All fixed; the final runs pass for both agents |

No independent third-party audit has been performed yet.
