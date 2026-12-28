# Audit package

Material for an external security review. [architecture.md](architecture.md) gives the overview: the principles, the core and its plugin crates, how a request flows, with diagrams and the best-practice sources. Read [threat-model.md](spec/threat-model.md) first: it defines assets, actors, trust boundaries and every control; [SECURITY.md](../SECURITY.md) lists the known limitations. Findings that contradict either are the most valuable. [security-reviews.md](security-reviews.md) lists what earlier self-reviews looked at and fixed.

## Scope

In scope: everything under `src/` and `crates/`, the helpers in `contrib/backends/`, the on-disk and on-wire formats ([below](#formats)), the CLI's behaviour as a security boundary, and the claims in `README.md`, `SECURITY.md` and `docs/` (especially `sandboxed-agents.md`, `backends.md`, `dev-containers.md`, `deployed-agents.md` and `agent-isolation.md`). The specs in [`docs/spec/`](spec/README.md) are normative: where code and spec disagree, that is a finding, unless the spec already lists it as an open item ([core-policy.md](spec/core-policy.md#refactor-targets) and each spec's open questions).

The core of the audit is `crates/pazz-core` (every decision) and `crates/pazz-broker` (the one place agents' requests are answered); the other crates are first-party plugins that answer narrow questions and are in scope with them, because a plugin that renders a sandbox wrongly or relays to the wrong host breaks a boundary as surely as a wrong rule.

Out of scope: the `age`, `ed25519-dalek`, `sha2`, `interprocess`, `rustls` and `webpki-roots` crates themselves (but not how pazz uses them), Windows (not supported for security purposes), the agents' own sandboxes (Claude Code, Codex: pazz configures them, they enforce), third-party backend helpers, and the user's git host.

## Build and test

```
scripts/ci.sh                # what CI runs: fmt, clippy, cargo deny, the tests (native, then Linux in a container)
cargo test --workspace --locked  # isolated HOME, sockets and git per test; never touches the real user's files
cargo test --test 'conformance_*'  # the conformance suites (tests/CONFORMANCE.md)
cargo deny check             # advisories (accepted ones are justified in deny.toml), licences, sources
scripts/e2e-agents.sh        # real Claude Code and Codex sessions; run from a normal terminal
scripts/e2e-container.sh     # a real dev container
scripts/e2e-deploy.sh        # a real deployment sidecar and agent
scripts/e2e-sync.sh          # several machines: fingerprint trust, sync summary, autosync
scripts/e2e-backend.sh       # a vault in a real OpenBao dev server, with placeholders (scripts\e2e-backend.ps1 on native Windows)
scripts/e2e-postgres.sh      # Postgres placeholders against a real server
scripts/e2e-1password.sh     # the 1Password helper (against a stub, or the real op with OP_REAL=1)
scripts/e2e-himitsu.sh       # the Himitsu helper against a stand-in for its API (scripts\e2e-himitsu.ps1 on native Windows)
```

Toolchain: Rust ≥ 1.88 (edition 2024). Unix only for the broker's socket, the agent launchers and deployments; on Windows the broker's rules serve dev containers only.

## Architecture

Ten crates (dependency graph in [architecture.md](architecture.md#crates)): `crates/pazz-core` holds what pazz decides and needs no git, sockets, crypto or CLI; `crates/pazz-proxy` and `crates/pazz-pg` the placeholder relays (they depend on `pazz-core` and `pazz-http`, `pazz-pg` also on `pazz-proxy`, and never read a store: the broker hands them values through the token registry); `crates/pazz-http` the small HTTP/1.1 and TLS client (no pazz dependencies); `crates/pazz-store-age` the git vault and `crates/pazz-store-helper` vaults in another store (they depend on `pazz-core`, `pazz-store-helper` also on `pazz-http` for its HTTPS client; the git vault gets its key from the root package through `Keys` and never prompts); `crates/pazz-broker` the broker's rules and socket server (it depends on `pazz-core` and the relays, not on a store or the root package: it reaches the vault, the user's config and the person's dialogs only through the `Host` and `Vault` traits the root package implements); `crates/pazz-agents` the two agents, Claude Code and Codex, each with its own sandbox's config (it depends on `pazz-core` only: the root package builds one `Plan` for a session, what to deny, the socket, held credentials, hosts and grants, and they render it; they report what an agent's flags and config files set, and the root package refuses or asks); `crates/pazz-sandbox-container` containers as the boundary: the engine, a dev container's mounts, the relay over the exec pipe and Windows' agent container (it depends on `pazz-core` and `pazz-broker`, whose rules it serves the container by); the root package (`src/`) everything else.

| Module | Responsibility | Security-relevant |
|---|---|---|
| `pazz-core` `policy.rs` | the caller classes (`Caller`), the command table (who may run what: gate, agents, broker op, deployment), the gate, the protected-environment check, the ops allowed in an opened protected environment (`opened_allows`), reach and run floor | every allow/deny on who and what; a row missing or wrong widens access |
| `pazz-core` `envs.rs` | environments: the protected list (yours or the defaults, plus the vault's), the directory default, selecting one, the protected heir of a shared entry and the refusal of an agent's write to it | agent reach into prod |
| `pazz-core` `session.rs` | what a session or container may be served: a project's scope (never the whole vault or an `@env` level), `--allow` only for protected environments, allowed environments; which host-tagged entries a broker withholds or refuses (`withheld`, `is_held`) | no whole-vault or `@env` scope, protected environments refused, a tagged key released as a value |
| `pazz-core` `approval.rs` | when a person must say yes before a broker acts (`Approvals`): releases, "for this session", new entries in an opened protected environment, refusal where nobody is asked, the quiet period after a no | a protected release or entry without a yes; approval fatigue |
| `pazz-core` `write.rs` | one function per write (`insert`, `generate`, `request`, `tag`, `rm`) called by direct commands and the broker, through the `Vault` trait: shared entries a protected environment inherits, overwrites, metadata, a new entry in an opened protected environment (`still_free`, approval); agent refusals for `rm -r`, `mv`/`cp` | the same write checked differently by path; agent writes into prod |
| `pazz-core` `grants.rs` | per-project sandbox grants: kinds, parsing, host checks (no local names, IPs or shared suffixes), expiry, which apply to a project | an agent granting itself access, over-wide hosts |
| `pazz-core` `store.rs` | the `Store` trait and `Guarded`: name checks, only what was asked for, metadata hosts, capabilities, agent write limits, the per-request cache | a store's answers reaching pazz unchecked; agents replacing or removing where no history can undo it |
| `pazz-core` `name.rs`, `meta.rs` | name grammar, `clean`, text safe for a dialog, variable names, metadata type, host and date checks, no secrets in metadata (`check_meta`) | path traversal, terminal escapes, over-wide hosts |
| `pazz-core` `mask.rs` | needles for every value and its encodings; the streaming masker | values in output |
| `pazz-core` `wire.rs` | broker requests and answers, placeholders | what crosses the broker socket |
| `pazz-core` `agent.rs` | the `Agent` and `Sandbox` traits, the `Plan` a sandbox renders, what an adapter may report (`Finding`), and the refusal of flags that would open the sandbox (`check_args`) | an adapter deciding for the core; a flag the refusal misses |
| `pazz-store-age` `lib.rs` | pazz's own vault as a `Store` (`AgeGit`): values and metadata only as the signed manifest vouches for them; entry files, symlink refusal, the vault lock; the `Keys` seam | unsigned or tampered entries and metadata, path traversal, TOCTOU |
| `pazz-store-age` `crypto.rs` | age encrypt/decrypt, scrypt-wrapped identity, Ed25519 derived signing key | key derivation, work-factor cap |
| `pazz-store-age` `manifest.rs` | signed vault manifest, format check, per-device clocks, rollback check, vault id, expiry | authenticity, rollback, deletion, freshness, downgrade to format 1 |
| `pazz-store-age` `trust.rs` | recipients, signers, the trust pin and the fingerprint; signing only manifests | pin, TOFU |
| `pazz-store-age` `git.rs` | the vault's git repo: setup, commits, identity | external program invocation |
| `store/mod.rs` | picking the vault's store and wrapping it in `Guarded`; the git vault's key (local, unlock agent, passphrase prompt); where a git vault and a store differ | an agent feeding a passphrase, a backend vault treated as a git one |
| `store/names.rs` | scopes from directories, where a name is written or read | path traversal, scope confinement |
| `store/meta.rs` | metadata reads and writes through `Guarded` | credentials in plaintext metadata |
| `agent.rs` | `pazz unlock` daemon holding the identity; decrypt/sign over a unix socket | socket perms, process hardening |
| `pazz-broker` `lib.rs` | one request protocol for agent sessions, separate OS users, dev containers (path map) and deployments (one folder, read-only); asking for approvals (terminal or the host's dialog) as `pazz-core` decides them, and calling `pazz_core::write` for writes; each request in its own view of the vault, answered concurrently; which relay carries a tagged value, and tunnels dispatched by the relay's op; the request log | peer uid and session check, scope confinement, cwd canonicalisation |
| `pazz-broker` `host.rs` | what the broker asks of the program around it: `Host` (open a request's vault, scope of a directory, deployment still valid, `pazz.toml` reviewed, the person's dialogs, the grant dialog) and `Vault` (one request's vault: its name, environment and a folder's entries, on top of `pazz_core::write::Vault`: its store through `Guarded`, the protected list, the entries a run takes, and writes that commit) | a host answering for the wrong vault, scope or caller |
| `pazz-broker` `ops.rs` | one function per request op (`env`, `names`, `ls`, `envs`, `find`, `info`, `request`, `access`, `generate`, `insert`, `tag`, `rm`), each given the request as `answer` checked it (`Asked`: caller, vault, directory, scope, environment) | an op reaching outside the scope or environment `answer` settled |
| `pazz-broker` `answer_tests.rs` | unit tests of `answer` against a fake host: each caller's policy and each refusal's code | — |
| `pazz-broker` `peer.rs` | who is on the other end of a socket: sandboxed or not (audit token / namespaces), process ancestry | sandbox detection, session binding |
| `broker.rs` | the CLI as the broker's host (`Cli`), how `pazz broker` starts (flags to `Policy`, the session watchdog), and the client every brokered command uses (`client_cmd`: which commands become which request when `PAZZ_BROKER` is set) | the vault and environment each request is answered from |
| `launch.rs` | `pazz claude` / `pazz codex`: the session's `Plan` (private paths, git paths, the socket, held secrets, allowed hosts, grants), the per-session broker, refusing unsafe flags and asking about project settings the adapters report, the resume after new grants | what the sandbox denies, socket allowance, cleanup |
| `agents.rs` | the agents pazz knows, and the markers any of them sets | a marker missing from the guard or the caller check |
| `pazz-agents` `claude.rs` | Claude Code: its flags, markers, transcripts and resume; the settings file rendered from the `Plan` (sandbox, deny rules, hooks, the proxy's credentials); which settings files apply and what they set | what the sandbox denies, faithfully rendered; a settings key that opens or widens the sandbox and isn't reported |
| `pazz-agents` `codex.rs` | Codex: its flags, markers and transcripts; the `-c` overrides rendered from the `Plan` (permissions profile, environment, instructions, hooks); what a project's `.codex/config.toml` sets | as for Claude Code |
| `container.rs` | `pazz container` (host, also native Windows): unlocking, the container's `Policy`, the start-up summary, background serving | what the container is served; on Windows, the key held in-process instead of an unlock agent |
| `pazz-sandbox-container` `lib.rs` | the engine, finding a dev container and its project mounts, the host's side of the exec pipe (`serve`) and `pazz relay` inside the container | path mapping, untrusted frames |
| `agent_container.rs` | Windows `pazz claude` / `pazz codex`: refuses a project that holds home, the config or a store; serves the agent's container, copies in the plain `claude` conversation you resume by id, and runs the agent in it | a container that can see private files |
| `pazz-sandbox-container` `agent.rs` | Windows' agent container: the image (built from the host's commit), a container that mounts only the project, its own home volume, removal | the container's mounts (the project and its own home volume only), image provenance (same commit as the host), cleanup |
| `session.rs` | a session's or container's project scope and environments from this machine's vault and config (rules in `pazz-core` `session.rs`) | the data the core decides on |
| `deploy.rs` | machine keys for one folder, token format, pinned signers, sidecar and CI runner | key scope, trust pinning, revocation, vault binding, starting from an expired state |
| `pazz-store-helper` `lib.rs` | vaults in another store: `Helper`, the `Store` that runs a helper (absolute path, one request per process, output caps, deadline, process group or job object, stderr kept from answers) or the built-in Vault/OpenBao KV v2 client | helper invocation, plain-http restriction |
| `pazz-proxy` `lib.rs` | the `Relay` trait, the token registry (issue all or none, bind to the run, revoke), the broker's pools, the HTTP relay and its command environment | token checks, revocation, which relay a token is good for |
| `pazz-proxy` `local.rs` | `pazz run`'s loopback port tunnelled to the broker: base URLs and an HTTPS proxy with a per-run CA | the per-run CA, who may use the port |
| `pazz-proxy` `gateway.rs` | the broker's side: request checks, token swap, TLS to the tagged host, echo masking | header injection, host pinning, request smuggling |
| `pazz-http` `lib.rs` | small HTTP/1.1 client and TLS connections (gateway, Postgres and built-in store client) | certificate checks, response parsing |
| `pazz-pg` `lib.rs` | Postgres placeholders as a `Relay`: the client's startup and token, the real login (SCRAM-SHA-256, cleartext; TLS per sslmode), the relay | wire parsing, login, what the client may choose |
| `runner.rs` | `pazz run`: env injection, env-name denylist, masked output | injection, masking |
| `guard.rs` | PreToolUse hook and prompt guard, `AGENTS.md` text, env-name denylist | best-effort controls |
| `vault.rs` | config, directory to vault bindings, scope aliases | vault selection |
| `ctx.rs` | what one command or one broker request works on: its caller (decided once: from markers at the start of a command, by the broker from how it was started), its vault, environment, what it read from the store, what holds the vault (`Backing`: the git vault's `AgeGit`, holding the manifest and vault lock, handed out only for a git vault, or a store helper); built in `main` and per request by the broker's host (`broker::Cli`), passed down, nothing process-wide | one request's vault, environment or cached values reaching another |
| `envs.rs` | environments from the user's config and the vault (rules in `pazz-core` `envs.rs`) | the protected list failing closed |
| `dotenv.rs` | `pazz import` parser | errors never echo values |
| `scan.rs` | `pazz scan`: stored values in files, staged changes, transcripts (where each agent adapter says it keeps them) | git in untrusted repos, human-only |
| `push.rs` | `pazz push github`: values to `gh secret set` on stdin | human-only, never an argument, repo and environment names checked before they reach `gh` |
| `settings.rs`, `needs.rs`, `doctor.rs` | `pazz.toml` (settings, `[needs]`), `pazz doctor` | untrusted project file; a secret written into a committed file (`looks_secret`, the checks in `run`); settings named like `PATH` or `LD_PRELOAD`; settings a direct run or a container uses only after review (`settings.reviewed` pin) |
| `autosync.rs` | scheduled unattended sync (launchd, systemd user timer, Windows Task Scheduler) | runs without a person; must never prompt, pick a side or accept trust changes |
| `admin/vaults.rs` | `init` (and clone), `vault` (add, pin, rm), `status` | TOFU, the helper's hash pin and environment |
| `admin/sync.rs` | sync and manifest merge, history and `--restore`, session logs | merge logic, restoring only signed versions |
| `admin/trust.rs` | `trust` (review, verify, window, resign) | signing only what was reviewed |
| `admin/scope.rs` | `scope` and `env` (defaults, protect for this machine or the team) | the protected list |
| `grants.rs` | `pazz allow` and the `request-access` dialog: grants kept in the user's config (rules in `pazz-core` `grants.rs`) | dialog text, what is saved after the dialog |
| `ops.rs` | secret commands (insert, generate, request, tag, rm, mv, cp, …), with the checks of each write in `pazz-core` `write.rs`; the vault as a write sees it (`impl pazz_core::write::Vault for Ctx`); dialogs | agent scope confinement, dialog text |
| `main.rs`, `cli.rs` | dispatch, argument definitions; each command's row in the policy table (`Cmd::policy_name`), gated once before it runs | the one gate for human-only and value-printing commands |

## Formats

| Format | Spec |
|---|---|
| Git vault on disk: entries, metadata, recipients, signers, manifest, signing key, trust pin and fingerprint, local state, sync | [age-git-format.md](spec/age-git-format.md) |
| Broker socket, container relay, placeholder tunnels, unlock agent socket | [broker-protocol.md](spec/broker-protocol.md) |
| Backend helper protocol (store protocol v1) | [backends.md](backends.md#writing-a-helper), [plugin-protocol.md](spec/plugin-protocol.md#13-out-of-process-store-protocol-v1) |

Not vault format, so not in those specs (both in the pazz config dir, 0600, one hex SHA-256 per line): `settings.reviewed` holds `path ‖ 0 ‖ content` per `pazz.toml` a direct run or a container may use; `settings.forced` holds `name ‖ 0 ‖ value` per setting a person kept with `pazz set --force`.

## Questions we would like answered

1. Can a party with push access to the remote get a machine to accept content, metadata, a deletion or an older state that the vault key did not sign for that machine's current state? Look closely at `admin::sync::sync_one` (merge of local and remote manifests, `pazz_store_age::manifest`) and `init --remote` (trust on first use, or `--fingerprint`, which compares `pazz_store_age::trust::fingerprint`). Can an unattended `sync --unattended` (autosync) be made to do anything a manual sync wouldn't?
2. Can a process running as a *different* user obtain any secret, or influence which secret is released, through the agent socket, the broker, `/tmp` paths or files in the store?
3. Can a cloned project directory, or a hostile `.gitattributes`, `.age-recipients`, `.pazz-signers` or metadata in the remote, change which vault, scope or recipients are used?
4. Is the signing-key derivation from the age identity sound (domain separation, no cross-protocol use)?
5. Are there panics, unbounded allocations or blocking behaviours reachable from remote content or another local user?
6. Does any message, log line or error include secret values? The broker log must contain names only.
7. Is anything claimed in the documentation not actually enforced?
8. In a sandboxed session, can the agent reach the vault, the key, the unlock agent, another directory's scope or a protected environment? Can it get a host-tagged secret's value inside the sandbox? See `docs/sandboxed-agents.md` and `scripts/e2e-agents.sh`.
9. Can a process inside a dev container, which controls everything the relay sends, reach secrets outside its project, a protected environment, or the host's key, through `pazz container`? See `docs/dev-containers.md` and `scripts/e2e-container.sh`.
10. Can a deployment (holding its token and a checkout it doesn't control) read outside its folder, change the vault, or be made to trust content its pinned signers didn't sign? Can anyone without the token get anything from its sidecar beyond what the socket's reach allows? See `docs/deployed-agents.md` and `tests/deploy.rs`.
11. Through pazz's placeholder proxy (`crates/pazz-proxy`), can a sandboxed command get the value, send it to a host other than the tagged one (request smuggling, absolute or odd request targets, header injection, redirects, DNS tricks), or use the loopback port without a token the broker issued? Can another local user's process use it?
12. Through a Postgres placeholder (`crates/pazz-pg`), can the command learn the database password, log in elsewhere or as another user or database, or keep using the database after its run ended?
13. For a backend vault (`crates/pazz-store-helper`), can a store or helper that lists hostile names, returns oversized or malformed responses, or fails mid-request make pazz release something outside the scope, treat an error as an empty vault, or leak values or the store's credentials into logs or the sandbox? Is the plain-`http://` restriction of the built-in client sound? See `docs/backends.md`, `tests/backend.rs` and `scripts/e2e-backend.sh`.

## Status

No independent third-party audit has been performed yet.
