# Architecture

How pazz is put together, how secrets move, and where each security decision comes from. For the threat model and the exact list of controls, see [threat-model.md](spec/threat-model.md); for known limitations, [SECURITY.md](../SECURITY.md#known-limitations). For the agent launchers in detail, see [sandboxed-agents.md](sandboxed-agents.md).

- [Goals, and how they're met](#goals-and-how-theyre-met)
- [Components](#components)
- [Secrets at rest](#secrets-at-rest)
- [Keys](#keys)
- [Using a secret](#using-a-secret)
- [Agent sessions](#agent-sessions)
- [Placeholders](#placeholders)
- [Deployments](#deployments)
- [Backend vaults](#backend-vaults)
- [Sync](#sync)
- [Trust boundaries](#trust-boundaries)
- [Target architecture](#target-architecture)
- [Best practice, and where it comes from](#best-practice-and-where-it-comes-from) (and [the 2026 norm](agents-and-credentials-2026.md))
- [References](#references)

## Goals, and how they're met

1. **An agent can use a secret without seeing it.** Values reach the commands that need them, never the conversation, which goes to the model provider.
2. **The key stays out of the agent's reach, wherever it runs:** on your machine the agent's OS sandbox keeps the vault and key out; in a dev container they stay on the host; in a deployment a sidecar holds a machine key, never the agent.
3. **Reach follows the work.** An agent gets one project's secrets, in the environments you allow, for as long as its session lasts. A deployment gets one folder, read-only.
4. **No standing access.** Sessions lock the vault again when they end, session and container brokers stop with them, and deployments expire and are revoked by re-encrypting.
5. **The safe path is the convenient one.** Finding, using, creating and storing secrets needs no approval prompts. Only access rules and protected environments need you.
6. **Enforced, not requested.** Boundaries come from the OS sandbox, the container and the broker, not from asking the model to behave.
7. **Your data, your format.** By default a git repo you own, standard age files, recoverable without pazz, with tampering, rollback and deletion detected; or the secrets store you already run.
8. **Following the vendors, honest about limits.** Where Anthropic and OpenAI document how agents should handle credentials, pazz uses their mechanisms ([sources](agents-and-credentials-2026.md)). Every limitation is written down ([SECURITY.md](../SECURITY.md#known-limitations)).

Where each one is enforced:

| Goal | Enforced by | See |
|---|---|---|
| 1. An agent uses a secret without seeing it | `pazz run` puts values into one command's environment and masks its output; no other broker operation returns a value; host-tagged API keys and Postgres URLs reach agents only as placeholders, swapped in by Claude Code's proxy or pazz's broker | [Using a secret](#using-a-secret), [Placeholders](#placeholders) |
| 2. The key stays out of the agent's reach | Your machine: the agent's OS sandbox denies the vault, config and sockets, and the unlock agent refuses sandboxed callers. Dev container: the key stays on the host. Deployment: a sidecar holds a machine key | [Trust boundaries](#trust-boundaries) |
| 3. Reach follows the work | The broker serves one directory's scope and allowed environments, and only its own session's processes. A deployment gets one folder, read-only | [Agent sessions](#agent-sessions), [Deployments](#deployments) |
| 4. No standing access | Sessions re-lock the vault they unlocked; session and container brokers stop with them; deployment tokens expire and are revoked by re-encryption | [Agent sessions](#agent-sessions), [Deployments](#deployments) |
| 5. The safe path is convenient | `pazz` commands are pre-approved in agent sessions; the agent can find, create, store and import secrets without prompts, and `pazz request` asks you for a value through a dialog instead of the chat | [sandboxed-agents.md](sandboxed-agents.md) |
| 6. Enforced, not requested | Every boundary above is the OS, a container or the broker; the hook and `AGENTS.md` text are conveniences on top | [Trust boundaries](#trust-boundaries) |
| 7. Your data, your format | Git vault: standard age files, a signed manifest with rollback detection, recovery without pazz tested in CI. Backend vault: values stay in your store | [Secrets at rest](#secrets-at-rest), [Sync](#sync), [Backend vaults](#backend-vaults) |
| 8. Following the vendors, honest about limits | Anthropic's and OpenAI's own sandbox, permission and credential mechanisms; limitations listed in SECURITY.md | [Best practice](#best-practice-and-where-it-comes-from) |

## Components

```mermaid
flowchart LR
    subgraph you["Your machine, your user"]
        cli["pazz CLI"]
        unlock["Unlock agent<br/>(holds the key in memory)"]
        broker["Broker<br/>(per agent session)"]
        store[("Git vault<br/>~/.pazz-store<br/>age files + signed manifest")]
        subgraph sandbox["Agent sandbox (Claude Code / Codex)"]
            agent["Coding agent"]
            cmd["Commands it runs<br/>pazz run -- npm test"]
        end
    end
    remote[("Git remote<br/>(e.g. private GitHub repo)")]
    backend[("Or a backend store<br/>Vault, OpenBao, helper")]

    cli -- "decrypt / sign" --> unlock
    cli -- "read / write" --> store
    broker -- "decrypt" --> unlock
    broker -- "read / write" --> store
    agent --> cmd
    cmd -- "only route to secrets<br/>(unix socket)" --> broker
    store <-- "pazz sync<br/>(verified)" --> remote
    broker -. "backend vault" .-> backend

    cmd -. "denied by the sandbox" .-x store
    cmd -. "refused: sandboxed caller" .-x unlock
```

| Component | Source | Role |
|---|---|---|
| CLI | `main.rs`, `cli.rs`, `ops.rs`, `admin.rs` | every command |
| Store | `store/` (`mod`, `names`, `meta`) | picks the vault's store and wraps it in `Guarded`; scopes and names, metadata reads and writes; the git vault's key (`VaultKeys`: this process's key, the unlock agent or the passphrase prompt) |
| Git vault | `crates/pazz-store-age` (`lib`, `manifest`, `trust`, `git`, `crypto`) | `AgeGit` as a `Store`: entries and metadata on disk, the vault lock, the signed manifest, the trust pin and fingerprint, the vault's git repo; age encryption, the passphrase-wrapped key, the Ed25519 signing key |
| Backends | `crates/pazz-store-helper` | vaults in another store, as `Helper`: the JSON helper protocol and its process rules, the built-in HashiCorp Vault / OpenBao KV v2 client |
| Unlock agent | `agent.rs` | holds the decrypted key for a TTL; decrypts and signs over a unix socket; refuses sandboxed callers |
| Runner | `runner.rs` | `pazz run`: secrets as environment variables, output masked as it streams |
| Broker | `crates/pazz-broker` (`lib`, `host`), `broker.rs` | serves an agent that must not touch the vault: releases and stores secrets by policy, asks the person where policy says so, issues placeholders for host-tagged secrets and logs every request (`pazz-broker`); the CLI as its host, `pazz broker`'s start and the client (`broker.rs`) |
| Placeholder proxy | `crates/pazz-proxy` (`lib`, `local`, `gateway`, `http`) | the `Relay` trait, token registry and the HTTP relay (`lib`); `pazz run`'s loopback port, tunnelled to the broker, serving `NAME_BASE_URL` and acting as an HTTPS proxy with a per-run CA for tagged hosts (`local`); request rewrite, TLS to the tagged host, echo masking (`gateway`); HTTP/1.1 and TLS client (`http`) |
| Database placeholders | `crates/pazz-pg` | Postgres, as a `Relay`: the client's startup and token, the broker's own login to the real server (SCRAM-SHA-256, TLS per sslmode), the relay |
| Launchers | `launch.rs`, `agents.rs`, `crates/pazz-agent-claude`, `crates/pazz-agent-codex` | `pazz claude` / `pazz codex`: the session's `Plan`, a per-session broker, refusal of unsafe flags and settings (`launch.rs`); each agent's flags, markers, transcripts and resume, and its sandbox's config rendered from the plan (the agent crates) |
| Containers | `container.rs`, `agent_container.rs`, `crates/pazz-sandbox-container` | `pazz container` serves a dev container over the engine's exec pipe; `pazz relay` inside it; on Windows `pazz claude` / `pazz codex` start such a container for the agent. The engine, mounts, pipe, relay and agent container are the crate's; unlocking, the container's `Policy` and what may be mounted are the root package's |
| Deployments | `deploy.rs` | machine keys for one folder (`deploy add/rm`); the sidecar and CI runner (`deploy serve/run`) with pinned signers |
| Peer checks | `crates/pazz-broker` (`peer`) | whether a socket peer is sandboxed (audit token, namespaces) and which session it belongs to |
| Guards | `guard.rs`, `envs.rs`, `crates/pazz-core` (`envs`) | agent detection, protected environments (rules in `pazz_core::envs`, the user's config and vault read by `envs.rs`), the PreToolUse hook (best effort) |
| Vaults | `vault.rs` | config, directory bindings, scope names |
| Project tools | `dotenv.rs`, `scan.rs`, `settings.rs`, `needs.rs`, `doctor.rs`, `push.rs` | `pazz import`, `pazz scan`, `pazz.toml` (`set`, `unset`, `settings`, `[needs]`), `pazz doctor`, `pazz push github` |
| Background sync | `autosync.rs` | `pazz autosync`: a launchd job or systemd user timer running an unattended `sync --all` |

## Secrets at rest

This is the default git vault. A backend vault keeps values elsewhere ([Backend vaults](#backend-vaults)).

```
~/.pazz-store/                       a git repo
├── .age-recipients                  who can decrypt (public keys); nearest one listing members applies
├── .pazz-signers                    who can sign the manifest (Ed25519 public keys)
├── .pazz-manifest                   every entry's hash and per-device version clocks
├── .pazz-manifest.sig               Ed25519 signature over the manifest
├── .identity.age                    your key, encrypted with your passphrase (scrypt)
└── Projects/myapp/
    ├── db-url.age                   the secret: an age file
    ├── db-url.meta                  keywords, description, hosts (plaintext, signed)
    └── @prod/
        ├── .age-recipients          optional: prod readable by other keys only
        └── db-url.age
```

- **Confidentiality** comes from age: X25519 recipients, ChaCha20-Poly1305.
- **Integrity** comes from the manifest. It lists the SHA-256 of every entry and its metadata, of every file that decides who can read or sign and of the wrapped key, plus a version clock per device, the vault's id and an expiry, and is signed with a key derived from your age key.
- **Trust changes are pinned.** Each machine pins a digest of the recipients and signers files and the root `.gitattributes`, `.identity.pub` and `.pazz-protected`. A change from outside stops pazz until you review it with `pazz trust`.
- **What's visible:** names, directory layout, keywords, descriptions and sizes are plaintext to anyone with the repo. Values are not.

## Keys

```mermaid
flowchart TD
    pass["Your passphrase"] -- "scrypt (work factor 18)" --> wrapped[".identity.age"]
    wrapped -- "pazz unlock" --> key["age X25519 identity<br/>(in the unlock agent's memory only)"]
    key -- "decrypts" --> entries["*.age entries"]
    key -- "SHA-256('pazz-sign-v1' ‖ 0x00 ‖ key)" --> sign["Ed25519 signing key"]
    sign -- "signs" --> manifest[".pazz-manifest.sig"]
```

- The unlock agent receives the key over stdin, never through arguments, environment or disk.
- It blocks core dumps and debugger attach, and expires on wall-clock time.
- It only signs messages with the manifest's domain prefix.
- It refuses callers inside an OS sandbox (`sandbox_check_by_audit_token` on macOS; `no_new_privs` or foreign namespaces on Linux).

## Using a secret

```mermaid
sequenceDiagram
    participant U as You or the agent
    participant P as pazz run
    participant A as Unlock agent
    participant C as Your command
    U->>P: pazz run -- npm test (in ~/Projects/myapp)
    P->>P: scope = Projects/myapp, plus parents, with the environment overlaid
    P->>P: verify each entry against the signed manifest
    P->>A: decrypt
    A-->>P: plaintext (in memory)
    P->>C: start with DB_URL=… in its environment
    C-->>P: output
    P-->>U: output, streamed, with every value (and its base64, hex, URL and JSON forms) replaced by ***
```

The secret is exported as an environment variable named after it (`db-url` becomes `DB_URL`). Names that would change how programs run, such as `PATH`, `LD_*`, `NODE_OPTIONS` or proxy and CA variables, are never exported.

## Agent sessions

`pazz claude` and `pazz codex` start the agent inside the vendor's own OS sandbox. pazz configures that sandbox so that a per-session broker is the only way to secrets.

```mermaid
sequenceDiagram
    participant H as You
    participant L as pazz claude
    participant B as Broker (outside sandbox)
    participant S as Claude Code (sandboxed commands)
    participant X as Sandbox proxy
    participant API as api.stripe.com
    H->>L: pazz claude (in ~/Projects/myapp)
    L->>L: unlock if needed (asks once, before the agent starts)
    L->>B: start: --allow ~/Projects/myapp, unprotected environments, --no-hosted
    L->>S: start with --settings: deny vault/config/key, allow broker socket only,<br/>mask STRIPE_KEY for api.stripe.com, PAZZ_BROKER=socket
    S->>B: pazz run -- npm test
    B-->>S: this scope's values (never prod, never other projects)
    S->>B: pazz generate -q session-secret
    B-->>S: "stored Projects/myapp/session-secret" (no value)
    S->>X: curl -H "Authorization: Bearer $STRIPE_KEY" (a placeholder)
    X->>API: same request, real key swapped in
    S--xB: pazz show db-url: not available through the broker
    H->>L: quit the agent
    L->>B: stop, then remove socket and settings
```

Settings (`pazz.toml`) aren't secrets and never pass through the broker: `pazz set`, `unset` and `settings` work on the project file directly, and a brokered `run` reads it itself. For a container, whose commands get tagged values as values, the host first checks that you accepted the file with a direct run. What the agent can do through the broker: `run` (optionally `--only` some names), `ls`, `find`, `info`, `needs`, `generate`, `insert`, `request`, `import`, `tag` (keywords and description) and `rm` (single entries). These work only for its directory's scope and allowed environments, and only for processes of its own session. Only `run` returns values, to the command it runs.

When the session ends, the broker stops. If the session unlocked the vault, the vault is locked again, so no access is left standing.

Inside another agent sandbox, such as nono, `pazz broker` serves the same way: the sandbox allows its socket and nothing else of pazz's ([sandboxed-agents.md](sandboxed-agents.md#inside-another-agent-sandbox)). In a dev container, `pazz container` serves the same broker over the container engine's `exec` pipe, with container paths mapped to the host ([dev-containers.md](dev-containers.md)). For agents without a sandbox, or for kernel-level separation, the same broker can serve an agent running as a separate OS user ([agent-isolation.md](agent-isolation.md)). If you start an agent directly, pazz still detects the session and applies best-effort guards: a reveal gate, scope confinement, protected environments and masked output. Those are guards against accidents and prompt injection, not a boundary; only a sandboxed session keeps the vault out of the agent's reach.

## Placeholders

A secret tagged with `pazz tag NAME --host H` never enters an agent's sandbox. There are two ways it is swapped for the value on requests to `H`:

- **Claude Code** (`pazz claude`): the broker withholds the secret (`--no-hosted`), and pazz passes it to Claude Code as a `mask` credential with `H` as its inject host. Claude Code's TLS-terminating sandbox proxy does the swap, as in the diagram above.
- **Everyone else behind a broker** (Codex, `pazz broker`, deployment sidecars): the broker releases a random token instead of the value.

```mermaid
sequenceDiagram
    participant C as Command (sandboxed)
    participant R as pazz run (loopback port)
    participant B as Broker (outside sandbox)
    participant API as api.stripe.com
    C->>R: GET $STRIPE_KEY_BASE_URL/v1/charges, Authorization: token
    R->>B: tunnel over the broker socket
    B->>B: token issued to this run? strict HTTP parse, no smuggling
    B->>API: TLS to the tagged host only, token replaced by the value
    API-->>B: response
    B-->>C: response, any echo of the value masked
```

`OPENAI_BASE_URL` and `ANTHROPIC_BASE_URL` are set when those keys are placeholders, so the SDKs work unchanged. Programs that honour `HTTPS_PROXY` don't need a base URL at all: `pazz run`'s port is also an HTTPS proxy that opens connections to tagged hosts with a certificate authority made for that run (its key stays in that process), sends the request to the broker as above, and passes every other host straight through. Claude Code's proxy re-signs a tagged AWS key pair; pazz's broker refuses tagged AWS keys.

**Databases.** A tagged Postgres URL becomes `postgres://pazz:<token>@127.0.0.1:<port>/<db>`. `pazz run`'s port recognises a Postgres client and tunnels it to the broker, which takes the token as the password, logs in to the real server with the real user and password (SCRAM-SHA-256 with the server's proof checked; TLS as the URL's `sslmode` says; the password in clear only to a verified server), and relays the session until its run ends. In Claude Code sessions too: Claude Code's proxy only speaks HTTP, so pazz allows the sandbox local ports (always, so a dev server can listen too).

Tokens end with their `pazz run`. Dev containers get values: the relay carries one request per line, not a stream. Limits are in [SECURITY.md](../SECURITY.md#known-limitations).

## Deployments

A deployment is a machine key that is a recipient of exactly one folder. Nothing else is encrypted to it, it can't sign, and it trusts only the signer keys pinned in its token.

```mermaid
sequenceDiagram
    participant H as You (pazz deploy add)
    participant R as Vault repo
    participant S as Sidecar (pazz deploy serve)
    participant A as Agent container
    H->>H: new machine key, added to Projects/myapp/@prod/.age-recipients
    H->>H: re-encrypt that folder, sign the manifest, write the token once
    H->>R: pazz sync
    R->>S: read-only checkout (PAZZ_DIR), with the token from the platform's secret store
    S->>S: verify the manifest with the pinned signers, not the repo's list
    A->>S: pazz run -- ./job   (PAZZ_BROKER)
    S-->>A: that folder's values, into ./job only
    A--xS: generate / insert / rm / show: refused, a deployment is read-only
```

Revoking (`pazz deploy rm`) removes the key and re-encrypts the folder. Details and examples: [deployed-agents.md](deployed-agents.md).

## Backend vaults

`pazz vault add NAME --backend vault|HELPER` makes a vault whose values live in another store: HashiCorp Vault or OpenBao through the built-in KV v2 client, or anything a helper program reaches through a JSON protocol on stdin and stdout. Everything above the store is unchanged: scopes, environments, protected environments, the broker, placeholders, masking and approvals. The store replaces what the git vault provides: values, versions, access control, audit, sign-in. There is nothing to unlock and nothing to sync, and the manifest, recipients and trust pin don't apply.

The helper or built-in client runs in your account or in the broker, always outside the agent's sandbox, which denies pazz's config naming the backend. Protocol and setup: [backends.md](backends.md).

## Sync

```mermaid
sequenceDiagram
    participant L as This machine
    participant R as Git remote
    L->>R: git fetch
    L->>L: verify the remote manifest's signature (current signers)
    L->>L: refuse if its clocks are older than what this machine already acknowledged (rollback)
    L->>L: expected = three-way merge of base, local, remote manifests
    L->>R: git rebase
    L->>L: refuse if recipients, signers or .gitattributes changed (trust pin), or the wrapped key without a signature
    L->>L: hash every file on disk, which must equal expected exactly
    alt anything differs
        L->>L: reset to the state before the sync, nothing changed
    else all match
        L->>L: sign the merged manifest
        L->>R: git push
    end
```

The same secret changed differently on two machines is reported, never merged silently. `pazz sync --prefer local|remote` settles it.

## Trust boundaries

| Boundary | Enforced by | Holds against |
|---|---|---|
| Vault contents vs. anyone with the repo | age encryption | reading values |
| Vault state vs. whoever controls the git remote | signed manifest, version clocks, trust pin, verified sync | changing, rolling back or deleting secrets; adding recipients or signers |
| Key vs. other local users | 0700 directories, 0600 socket, peer checks | using your unlocked key |
| Key and vault vs. a sandboxed agent | the agent's OS sandbox (deny-read, socket allow-list) and the unlock agent's sandbox check | reading the vault, the key or other projects; protected environments |
| Host-tagged token vs. a sandboxed agent (Claude Code) | Claude Code's credential masking and TLS-terminating proxy | the token entering the sandbox at all |
| Host-tagged token vs. an agent behind a broker (Codex, other sandboxes, sidecars) | pazz's placeholder proxy in the broker: issued tokens only, strict parsing, TLS to the tagged host only | the token entering the sandbox; sending it to another host |
| Backend vault vs. a sandboxed agent | the helper or client runs outside the sandbox; pazz's config is denied | reaching the store or its credentials directly |
| A folder vs. a deployment | age recipients per folder; no signing key; signers pinned in the token | reading other folders; changing the vault; a repo that signs in its own key |
| Agent vs. other users' files | a separate OS user, with the broker (optional) | everything the kernel separates |
| Values vs. an agent running unsandboxed as you | best-effort guards only | accidents and prompt injection, **not** a determined agent |

## Target architecture

pazz is being restructured, one step at a time, into a small audited core plus plugins. The core makes every decision; plugins answer narrow questions, and an answer is input the core validates, never a verdict. A plugin that fails, times out or answers out of turn stops the operation.

```mermaid
flowchart LR
    subgraph core["Core (audited)"]
        policy["Policy<br/>caller, scope, environments,<br/>protection, approvals, audit"]
        broker["Broker<br/>pazz broker protocol v1"]
    end
    stores[("Stores<br/>age-git, Vault/OpenBao,<br/>helpers")]
    sandboxes["Sandboxes<br/>Claude Code, Codex,<br/>container"]
    injectors["Injectors<br/>env, HTTP and<br/>Postgres placeholders"]
    agents["Agents<br/>claude, codex,<br/>any via PAZZ_BROKER"]
    broker --> policy
    policy -- "names, values" --> stores
    policy -- "deny and allow sets" --> sandboxes
    policy -- "released entries" --> injectors
    policy -- "flags and settings to refuse" --> agents
```

| Spec | Covers |
|---|---|
| [threat-model.md](spec/threat-model.md) | assets, actors, boundaries, controls, the new core/plugin boundary |
| [core-policy.md](spec/core-policy.md) | every decision the core owns, as tables |
| [broker-protocol.md](spec/broker-protocol.md) | pazz broker protocol v1, the broker's wire protocol |
| [plugin-protocol.md](spec/plugin-protocol.md) | the four seams, their traits and failure rules, and the step order |
| [age-git-format.md](spec/age-git-format.md) | the git vault format, exactly |

Status and step order: [spec/README.md](spec/README.md). Until a step lands, the sections above describe the code.

What exists now:

- **`crates/pazz-core`**, a workspace crate with no git, sockets, crypto or CLI: names and metadata checks, masking, the broker's wire types, the `Store` trait and `Guarded`, the policy (`Caller`, the command table, the gate, the protected-environment check, reach and the run floor), environments (`envs`: the protected list, defaults, selection, the protected heir of a shared write), what a session is served (`session`) and sandbox grants (`grants`). The root package reads the user's config and the vault for those rules and asks the person; the core decides. The root package (`src/`) depends on it and holds what isn't in one of the crates below.
- **Relays behind `Relay`** (`crates/pazz-proxy`, `crates/pazz-pg`): HTTP and Postgres placeholders, first-party and in-process only. The broker picks the relay that claims a tagged value, issues its tokens through the `Registry` (all or none), and serves each tunnel with the relay whose op the request names. A relay gets a value only by its token from the registry, never from a store. Both crates depend on `pazz-core`, not on the root package.
- **Stores as crates** (`crates/pazz-store-age`, `crates/pazz-store-helper`): the git vault and the helper/Vault KV stores. Both depend on `pazz-core`, `pazz-store-helper` also on `pazz-proxy` for its HTTPS client, and neither on the root package. The git vault never prompts: the root package hands it the key through `Keys`. The unlock agent and autosync stay in the root package: the agent re-runs the `pazz` binary and checks its callers with the broker's peer checks, and autosync only schedules `pazz sync`.
- **The broker as a crate** (`crates/pazz-broker`): the rules every brokered caller is answered by (paths, scope, environments, approvals and the quiet period, release, placeholders, the deployment's one folder), the unix-socket server with its peer checks, and tunnel dispatch to the relays. It depends on `pazz-core`, `pazz-proxy` and `pazz-pg`, not on a store or the root package: it opens each request's vault, reads the user's config and shows dialogs through `Host` and `Vault`, which the root package implements (`broker::Cli`, and `Vault` for `Ctx`). `pazz broker`'s start-up, the client, `pazz container`'s start-up and the deployment sidecar stay in the root package: they are transports and launchers that call into it (`pazz container`'s exec pipe and relay are `pazz-sandbox-container`'s since step 10).
- **Agents and sandboxes behind `Agent` and `Sandbox`** (`pazz_core::agent`; `crates/pazz-agent-claude`, `crates/pazz-agent-codex`). The root package decides everything about a session and puts it in one `Plan`: the paths to deny (every vault's store, the config, the unlock sockets, what a store names), what git runs, the broker socket, the default environment, the secrets the agent's own proxy holds, the allowed hosts, local binding and weaker isolation from grants, the instructions and the hook. The agent's crate renders that plan into its one config (Claude Code's settings file, Codex's `-c` overrides; sandbox, hooks and credentials share it, so adapter and sandbox are one crate each), and answers narrow questions: which flags open the sandbox, its markers, where its transcripts are, how to resume, and what its config files set. Refusing a flag or a project's settings, and asking about them, stays in the root package (`pazz_core::agent::check_args`, `launch::check_config`). Golden files in each agent crate pin the rendered config byte for byte. Agents behind `PAZZ_BROKER` (nono, another account, a container) need no adapter. `crates/pazz-sandbox-container` holds the container boundary (engine, mounts, exec pipe, relay, Windows' agent container) and depends on `pazz-core` and `pazz-broker` only.
- **Caller, decided once.** A command's caller comes from the agent markers at its start (`ctx::caller`: person or agent running pazz itself); a broker's from how it was started (`pazz_broker::Policy::caller`: session, broker client, container, deployment). Each `Ctx` carries it.
- **One command table** (`pazz_core::policy::COMMANDS`): each command or flag that changes access, with its gate (none, a person, a person at a terminal), whether an agent may run it itself, its broker op, and whether a deployment answers it. The dispatch gate, the hook and its message, the `PAZZ_BROKER` client, the broker's ops and the agent instructions all read it.
- **Stores behind `Store` + `Guarded`.** `pazz_store_age::AgeGit` and `pazz_store_helper::Helper` (a helper program or the built-in Vault/OpenBao client) only answer list, get, put, delete and metadata; `Guarded` checks names, metadata hosts and capabilities, keeps a request's answers, and applies the agent write limits by caller. Sync, history and trust stay plain functions on the git vault.

## Best practice, and where it comes from

| Practice | Recommended by | How pazz applies it | What remains |
|---|---|---|---|
| Keep credentials outside the agent's security boundary; inject them through a proxy | Anthropic, [Securely deploying AI agents](https://code.claude.com/docs/en/agent-sdk/secure-deployment) (credential management, "the proxy pattern") | The broker runs outside the sandbox. Host-tagged tokens reach Claude Code only as `mask` credentials, which its proxy injects per host, and every other broker client only as placeholders that pazz's proxy swaps. | Values used through `pazz run` are inside the commands the agent starts. That is inherent to letting code use them. |
| Run agent commands in an OS sandbox with filesystem and network restrictions | Anthropic, [Sandboxing](https://code.claude.com/docs/en/sandboxing); OpenAI, [Codex agent approvals & security](https://developers.openai.com/codex/agent-approvals-security) | `pazz claude` and `pazz codex` always start the agent sandboxed (`failIfUnavailable`, no unsandboxed retries; a Codex permission profile). | Codex needs sandbox networking enabled to reach the broker socket. |
| Deny reads of credential files, not only through tools but at the OS level | Anthropic, Sandboxing (`filesystem.denyRead`, `credentials.files`); OpenAI, [Codex config reference](https://developers.openai.com/codex/config-reference) (permission profiles, `"deny"`) | The vault, the config and the unlock sockets are denied in the sandbox. For Claude, `permissions.deny` also covers its file tools, which run outside the sandbox. | Only pazz's own paths. Other credential files in the home folder (`~/.aws`, `~/.ssh`, CLI login tokens) were readable in a test with Claude Code on macOS; a deny-by-default sandbox such as nono hid them. See [How the pieces fit](sandboxed-agents.md#how-the-pieces-fit). |
| Keep secrets out of the agent's subprocess environment | Anthropic, Sandboxing (`credentials.envVars`, `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`); OpenAI, config reference (`shell_environment_policy`) | Secrets are injected per command by `pazz run`, never into the agent's session. Codex sessions set `ignore_default_excludes = false`. | |
| Least privilege: only what the task needs | Anthropic, Securely deploying AI agents ("least privilege"); [OWASP Top 10 for LLM applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/) (excessive agency) | Scope by directory; environments with `prod` protected; the broker serves one directory. | Within its scope, an agent can overwrite and remove unprotected secrets (git history keeps them); never shared values a protected environment inherits. |
| Assume prompt injection; don't rely on the model to refuse | Anthropic, Securely deploying AI agents (threat model); Simon Willison, [The lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/) | The boundaries are enforced by the OS and by pazz's broker, not by instructions. The guards and `AGENTS.md` text are a convenience on top. | An agent with network access can still send the values its commands use to allowed hosts. |
| Short-lived and least-privileged machine credentials | the [2026 norm](agents-and-credentials-2026.md) (workload identity, just-in-time credentials) | A deployment's key reads one folder, read-only, and is revoked by re-encryption. | Token expiry is enforced by pazz, not the key; revoke with `deploy rm`. |
| No standing access: access ends with the session | 1Password's per-session approval; the [2026 norm](agents-and-credentials-2026.md) | A session that unlocked the vault locks it again. Its broker stops when the session ends, even if the launcher is killed. | No biometric approval per session yet. |
| Log access without logging secrets | Anthropic, Securely deploying AI agents (proxy logging) | The broker logs every release and change, by name only. | |
| Never print secrets into the conversation | Both vendors' guidance on transcripts and telemetry ("treat tool arguments and outputs as sensitive") | Only `run` returns values, to its command; its output is masked, including common encodings. | Masking can't catch arbitrary transformations; the sandbox, not masking, is the boundary. |
| Use a standard, reviewed encryption format; don't invent crypto | [age specification](https://age-encryption.org/v1) | Every entry is an age file. `tests/interop.rs` proves the reference tool decrypts the vault. | The Rust `age` crate is 0.x and brings in a large dependency tree (see SECURITY.md). |
| Treat the sync remote as untrusted | Standard supply-chain practice | Signed manifest (entries, trust files, wrapped key, vault id, expiry), rollback detection, trust pin, verify-before-accept sync. | Trust on first use of the signers for `init --remote`, unless you give `--fingerprint` from a machine you trust. A fresh deployment can be served any unexpired state since its token. |

## References

**Anthropic**
- [Claude Code: Sandboxing](https://code.claude.com/docs/en/sandboxing): `sandbox.filesystem`, `sandbox.network.allowUnixSockets`, `sandbox.credentials` (deny and mask), `tlsTerminate`, what runs outside the sandbox.
- [Securely deploying AI agents](https://code.claude.com/docs/en/agent-sdk/secure-deployment): threat model, security boundaries, least privilege, the proxy pattern for credentials.
- [Claude Code security](https://code.claude.com/docs/en/security) and [permissions](https://code.claude.com/docs/en/permissions).

**OpenAI**
- [Codex: agent approvals & security](https://developers.openai.com/codex/agent-approvals-security): sandbox modes, network access, approval policies.
- [Codex configuration reference](https://developers.openai.com/codex/config-reference): permission profiles (`permissions.<name>.filesystem`, `"deny"`), `shell_environment_policy`, unix sockets, `-c` overrides.
- [Codex hooks](https://developers.openai.com/codex/hooks): `PreToolUse`.

**General**
- [age v1 specification](https://age-encryption.org/v1).
- [OWASP Top 10 for LLM applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/).
- Simon Willison, [The lethal trifecta for AI agents](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/).

These documents change as the agents change. pazz was last checked against them, and end to end against Claude Code 2.1.325 and Codex 0.159.1, in November 2026 ([sandboxed-agents.md](sandboxed-agents.md#last-verified)).
