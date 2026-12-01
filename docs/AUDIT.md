# Audit package

Material for an external security review. [architecture.md](architecture.md) gives the overview, with diagrams and the best-practice sources. Read [SECURITY.md](../SECURITY.md) first: it defines assets, trust boundaries and known limitations. Findings that contradict SECURITY.md are the most valuable. [security-reviews.md](security-reviews.md) lists what earlier self-reviews looked at and fixed.

## Scope

In scope: everything under `src/`, the helpers in `contrib/backends/`, the on-disk and on-wire formats below, the CLI's behaviour as a security boundary, and the claims in `README.md`, `SECURITY.md` and `docs/` (especially `sandboxed-agents.md`, `backends.md`, `dev-containers.md`, `deployed-agents.md` and `agent-isolation.md`).

Out of scope: the `age`, `ed25519-dalek`, `sha2`, `interprocess`, `rustls` and `webpki-roots` crates themselves (but not how pazz uses them), Windows (not supported for security purposes), and the user's git host.

## Build and test

```
cargo build --locked
cargo test --locked          # isolated HOME, sockets and git per test; never touches the real user's files
cargo clippy --all-targets -- -D warnings
cargo deny check             # advisories (accepted ones are justified in deny.toml), licences, sources
scripts/e2e-agents.sh        # real Claude Code and Codex sessions; run from a normal terminal
scripts/e2e-container.sh     # a real dev container
scripts/e2e-deploy.sh        # a real deployment sidecar and agent
scripts/e2e-sync.sh          # several machines: fingerprint trust, sync summary, autosync
scripts/e2e-backend.sh       # a vault in a real OpenBao dev server, with placeholders
scripts/e2e-himitsu.sh       # the Himitsu helper against a stand-in for its API (scripts\e2e-himitsu.ps1 on native Windows)
```

Toolchain: Rust ≥ 1.88 (edition 2024). Unix only for the broker's socket, the agent launchers and deployments; on Windows the broker's rules serve dev containers only.

## Architecture

| Module | Responsibility | Security-relevant |
|---|---|---|
| `crypto.rs` | age encrypt/decrypt, scrypt-wrapped identity, Ed25519 derived signing key | key derivation, work-factor cap |
| `manifest.rs` | signed vault manifest, format check, per-device clocks, rollback check, vault id, expiry | authenticity, rollback, deletion, freshness, downgrade to format 1 |
| `store/mod.rs` | reads and writes of entries, symlink refusal, backend routing | path traversal, TOCTOU |
| `store/names.rs` | scopes from directories, name validation, environments, what an agent may reach | path traversal, scope confinement |
| `store/trust.rs` | recipients, signers, the trust pin and the fingerprint | pin, TOFU |
| `store/meta.rs` | keywords, descriptions, hosts and dates next to each secret | credentials in plaintext metadata |
| `store/git.rs` | the vault's git repo: setup, commits, identity | external program invocation |
| `agent.rs` | `pazz unlock` daemon holding the identity; decrypt/sign over a unix socket | socket perms, process hardening |
| `broker.rs` | one request protocol for agent sessions, separate OS users, dev containers (path map) and deployments (one folder, read-only); approval dialogs | peer uid and session check, scope confinement, cwd canonicalisation |
| `launch.rs` | `pazz claude` / `pazz codex`: sandbox settings, per-session broker, masked credentials, refusal of unsafe flags and settings | what the sandbox denies, socket allowance, cleanup |
| `container.rs` | `pazz container` (host, also native Windows) and `pazz relay` (container): exec-pipe transport, mount mapping, lifecycle | path mapping, untrusted frames, cleanup; on Windows, the key held in-process instead of an unlock agent |
| `agent_container.rs` | Windows `pazz claude` / `pazz codex`: builds the agent image, starts a container that mounts only the project, serves it, runs the agent | the container's mounts (the project and its own home volume only), image provenance (same commit as the host), cleanup |
| `session.rs` | what a session or container may be served: project scope, allowed and protected environments | no whole-vault or `@env` scope, protected environments refused |
| `deploy.rs` | machine keys for one folder, token format, pinned signers, sidecar and CI runner | key scope, trust pinning, revocation, vault binding, starting from an expired state |
| `peer.rs` | who is on the other end of a socket: sandboxed or not (audit token / namespaces), process ancestry | sandbox detection, session binding |
| `backend.rs` | vaults in another store: helper protocol, per-process cache, built-in Vault/OpenBao KV v2 client | name validation of listed paths, helper invocation, plain-http restriction, cache across vaults |
| `proxy/mod.rs` | placeholders: token registry, the command's environment | token checks, revocation |
| `proxy/local.rs` | `pazz run`'s loopback port tunnelled to the broker: base URLs and an HTTPS proxy with a per-run CA | the per-run CA, who may use the port |
| `proxy/gateway.rs` | the broker's side: request checks, token swap, TLS to the tagged host, echo masking | header injection, host pinning, request smuggling |
| `proxy/http.rs` | small HTTP/1.1 client and TLS connections (gateway and built-in store client) | certificate checks, response parsing |
| `pg.rs` | Postgres placeholders: the client's startup and token, the real login (SCRAM-SHA-256, cleartext; TLS per sslmode), the relay | wire parsing, login, what the client may choose |
| `runner.rs` | `pazz run`: env injection, env-name denylist, output masking | injection, masking |
| `guard.rs` | agent-session detection, reveal gate, PreToolUse hook, `AGENTS.md` text | best-effort controls |
| `vault.rs` | config, directory to vault bindings, scope aliases | vault selection |
| `envs.rs` | environments, protected environments, shared values a protected one inherits | agent reach into prod |
| `dotenv.rs` | `pazz import` parser | errors never echo values |
| `scan.rs` | `pazz scan`: stored values in files, staged changes, transcripts | git in untrusted repos, human-only |
| `push.rs` | `pazz push github`: values to `gh secret set` on stdin | human-only, never an argument, repo and environment names checked before they reach `gh` |
| `settings.rs`, `needs.rs`, `doctor.rs` | `pazz.toml` (settings, `[needs]`), `pazz doctor` | untrusted project file; a secret written into a committed file (`looks_secret`, the checks in `run`); settings named like `PATH` or `LD_PRELOAD`; settings a direct run or a container uses only after review (`settings.reviewed` pin) |
| `autosync.rs` | scheduled unattended sync (launchd, systemd user timer) | runs without a person; must never prompt, pick a side or accept trust changes |
| `admin.rs` | init/clone, sync and manifest merge, `trust` (verify, resign), history and `--restore` | merge logic, TOFU, restoring only signed versions |
| `grants.rs` | per-project sandbox grants (`allow`, `request-access`): hosts and weaker TLS isolation, kept in the user's config, approved in a dialog | an agent granting itself access, over-wide hosts, dialog text |
| `ops.rs` | secret commands (insert, generate, request, tag, rm, mv, cp, …), dialogs | agent scope confinement, dialog text |
| `main.rs`, `cli.rs` | dispatch, argument definitions | which commands require a human |

## Formats

**Entry**: `<scope>/<name>.age` (binary age, X25519 recipients: members from the nearest `.age-recipients` listing any, plus deployment keys from its own folder's file) and an optional `<name>.meta` (JSON `{keywords, description, hosts, expires, exposed}`, plaintext, signed with the entry).

**Manifest**: `.pazz-manifest` is JSON `{"format": 2, "vault": hex32, "expires": "YYYY-MM-DDTHH:MM:SSZ", "window": days, "trust": {path: hex(SHA-256(item))}, "clock": {device_id: u64}, "entries": {path: hex(SHA-256(ct)) ‖ hex(SHA-256(meta))}}`; format 1 has only `clock` and `entries`. `.pazz-manifest.sig` is base64 Ed25519 over `"pazz-manifest-v1\0" ‖ json_bytes`, verified with the keys in the root `.pazz-signers`. `trust` covers every trust file and `.identity.age`; `item` is the tagged, length-prefixed encoding of the trust digest. The full format, its weaknesses and test vectors (`tests/vectors/`) are in the vault format spec.

**Signing key**: `SigningKey::from_bytes(SHA-256("pazz-sign-v1\0" ‖ age_identity_bech32))`.

**Local state** (the pazz config dir, `vaults/<name>/` within it for other vaults; never synced), all files 0600:
- `identity.age`, the wrapped identity, and `identity.pub`;
- `recipients.pin`, `v2:` and a SHA-256 over `"pazz-trust-v2\0"` then, per trust file (every recipients and signers file, the root `.gitattributes`, `.pazz-protected` and `.identity.pub`), `u64be(len(path)) ‖ path ‖ tag ‖ u64be(len(body)) ‖ body`; a bare digest is a pin from an earlier release, replaced when it still matches;
- `vault.id`, the vault id first seen in a signed manifest;
- `manifest.acked`, the highest clock this machine has confirmed on the remote;
- `device.id`;
- `settings.reviewed` (config dir only), one SHA-256 of `path ‖ 0 ‖ content` per `pazz.toml` a direct run may use.

**Agent socket**: `$XDG_RUNTIME_DIR` or `/tmp/pazz-<uid>`, then `/pazz/<vault>.sock`. It carries line-delimited JSON with these ops:
- `ping` returns seconds left;
- `decrypt` takes b64 ciphertext and returns b64 plaintext;
- `sign` takes a b64 message and returns a b64 signature;
- `signer` returns the public signer key;
- `lock` stops the agent.

**Broker socket**: default `/tmp/pazz-broker-<uid>/broker.sock`, mode 0666 in a 0711 directory. A request is one JSON line: `op` (`env`, `names`, `ls`, `find`, `info`, `request`, `access`, `generate`, `insert`, `tag`, `rm`), `cwd`, `argv`, and optionally `env`, `name`, `value`, `keywords`, `description`, `length`, `no_symbols`, `force`, `only`. The peer uid comes from `getpeereid`/`SO_PEERCRED`; a session broker also checks that the peer descends from its session (`--session`).

## Questions we would like answered

1. Can a party with push access to the remote get a machine to accept content, metadata, a deletion or an older state that the vault key did not sign for that machine's current state? Look closely at `admin::sync_one` (merge of local and remote manifests) and `init --remote` (trust on first use, or `--fingerprint`, which compares `store::fingerprint` in `store/trust.rs`). Can an unattended `sync --unattended` (autosync) be made to do anything a manual sync wouldn't?
2. Can a process running as a *different* user obtain any secret, or influence which secret is released, through the agent socket, the broker, `/tmp` paths or files in the store?
3. Can a cloned project directory, or a hostile `.gitattributes`, `.age-recipients`, `.pazz-signers` or metadata in the remote, change which vault, scope or recipients are used?
4. Is the signing-key derivation from the age identity sound (domain separation, no cross-protocol use)?
5. Are there panics, unbounded allocations or blocking behaviours reachable from remote content or another local user?
6. Does any message, log line or error include secret values? The broker log must contain names only.
7. Is anything claimed in the documentation not actually enforced?
8. In a sandboxed session, can the agent reach the vault, the key, the unlock agent, another directory's scope or a protected environment? Can it get a host-tagged secret's value inside the sandbox? See `docs/sandboxed-agents.md` and `scripts/e2e-agents.sh`.
9. Can a process inside a dev container, which controls everything the relay sends, reach secrets outside its project, a protected environment, or the host's key, through `pazz container`? See `docs/dev-containers.md` and `scripts/e2e-container.sh`.
10. Can a deployment (holding its token and a checkout it doesn't control) read outside its folder, change the vault, or be made to trust content its pinned signers didn't sign? Can anyone without the token get anything from its sidecar beyond what the socket's reach allows? See `docs/deployed-agents.md` and `tests/deploy.rs`.
11. Through pazz's placeholder proxy (`proxy/`), can a sandboxed command get the value, send it to a host other than the tagged one (request smuggling, absolute or odd request targets, header injection, redirects, DNS tricks), or use the loopback port without a token the broker issued? Can another local user's process use it?
12. Through a Postgres placeholder (`pg.rs`), can the command learn the database password, log in elsewhere or as another user or database, or keep using the database after its run ended?
13. For a backend vault (`backend.rs`), can a store or helper that lists hostile names, returns oversized or malformed responses, or fails mid-request make pazz release something outside the scope, treat an error as an empty vault, or leak values or the store's credentials into logs or the sandbox? Is the plain-`http://` restriction of the built-in client sound? See `docs/backends.md`, `tests/backend.rs` and `scripts/e2e-backend.sh`.

## Status

No independent third-party audit has been performed yet.
