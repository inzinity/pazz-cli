# Architecture

How pazz is put together, how a secret moves, and where each security decision is made. The exact rules are in the [specs](spec/README.md): [threat-model.md](spec/threat-model.md) for every control and what it doesn't cover, [core-policy.md](spec/core-policy.md) for who may do what. Known limitations: [SECURITY.md](../SECURITY.md#known-limitations). The agent launchers in detail: [sandboxed-agents.md](sandboxed-agents.md).

- [Principles](#principles)
- [The core and its plugins](#the-core-and-its-plugins)
- [Crates](#crates)
- [A request, end to end](#a-request-end-to-end)
- [Secrets at rest](#secrets-at-rest)
- [Keys](#keys)
- [Using a secret](#using-a-secret)
- [Agent sessions](#agent-sessions)
- [Placeholders](#placeholders)
- [Deployments](#deployments)
- [Backend vaults](#backend-vaults)
- [Sync](#sync)
- [Trust boundaries](#trust-boundaries)
- [Specs](#specs)
- [Best practice, and where it comes from](#best-practice-and-where-it-comes-from) (and [the 2026 norm](agents-and-credentials-2026.md))
- [References](#references)

## Principles

1. **Agents use secrets, never see them.** A value reaches the command that needs it, never the conversation, which goes to the model provider. Only `run` carries values, into one command's environment; a host-tagged API key or Postgres URL reaches the agent's side only as a placeholder, swapped for the value outside the sandbox on the way to its host.
2. **The core decides, plugins answer.** Policy lives in the core: who is calling, scope, environments, protection, approvals, what is released and what is logged. Stores, sandboxes, injectors and agent adapters answer narrow questions (which names exist, render this sandbox config, relay this connection, which flags open the sandbox), and an answer is input the core checks, never a verdict.
3. **Fail closed.** A store that errors is an error, never an empty vault; metadata that doesn't parse stops a release rather than reading as untagged; a dialog with no answer is a no; a sandbox that can't start stops the session; anything pazz can't verify (a signature, a trust file, a peer) is refused.
4. **Convenient by default.** `pazz claude` and `pazz codex` need nothing configured beyond a vault: the directory picks the scope, dev and test environments are open, and finding, using, creating and storing secrets needs no prompts. Production is protected: a person opens it for one session, and every release from it is approved.
5. **Build on what exists.** The agent's own OS sandbox (Claude Code's, Codex's), your existing secrets store (HashiCorp Vault, OpenBao, 1Password, Himitsu, or any through a helper), and plain age files in git. Boundaries come from the OS, a container or the broker, not from asking the model to behave.
6. **Your data stays yours.** The git vault is a repo you own of standard age files, recoverable without pazz (`tests/interop.rs` decrypts it with the reference `age` tool); or the values stay in your store, which pazz reads and writes only through it.
7. **Least privilege, time-bound.** An agent gets one directory's scope, for its session; a deployment one folder, read-only. Sandbox grants expire (30 days by default), signed vault states expire (14 days by default, renewed by any sync that can sign), placeholders work only at their tagged hosts and only for the run they were issued to, and a session that unlocked the vault locks it again.
8. **Open, versioned formats and protocols.** [Vault format 3](spec/age-git-format.md), [store helper protocol v1](spec/plugin-protocol.md#13-out-of-process-store-protocol-v1) and [pazz broker protocol v1](spec/broker-protocol.md) are specified, versioned, and refuse a version they don't know.

Every limitation is written down ([SECURITY.md](../SECURITY.md#known-limitations)), and where Anthropic and OpenAI document how agents should handle credentials, pazz uses their mechanisms ([below](#best-practice-and-where-it-comes-from)).

| Principle | Enforced by | See |
|---|---|---|
| 1. Use, never see | `pazz run` puts values into one command's environment and masks its output; no other broker op returns a value; tagged keys reach agents only as placeholders, swapped by Claude Code's proxy or pazz's broker | [Using a secret](#using-a-secret), [Placeholders](#placeholders) |
| 2. Core decides | `pazz_core::policy` (caller, command table, environments, reach, run floor), `pazz_core::envs`, `session`, `grants`, `approval`, `write` (every write's checks), `Guarded` around every store; `ops` and `pazz_broker::answer` apply them | [The core and its plugins](#the-core-and-its-plugins) |
| 3. Fail closed | `Guarded` (store errors, metadata, names), the signed manifest and trust pin, approvals that time out to no, `failIfUnavailable` sandboxes and a Codex sandbox probed before launch, peer checks that refuse what they can't identify | [threat-model.md](spec/threat-model.md) |
| 4. Convenient by default | sessions take scope and unprotected environments from the directory; `pazz` commands pre-approved in sessions; `pazz request` asks you for a value in a dialog | [Agent sessions](#agent-sessions) |
| 5. Build on what exists | Claude Code's and Codex's sandboxes, configured by pazz; stores behind `Store`; age and git | [Agent sessions](#agent-sessions), [Backend vaults](#backend-vaults) |
| 6. Your data stays yours | standard age files, a signed manifest, recovery without pazz tested in CI; or values only in your store | [Secrets at rest](#secrets-at-rest), [Backend vaults](#backend-vaults) |
| 7. Least privilege, time-bound | served scope and environments per broker; grant expiry; manifest `expires`; tokens bound to host and run; re-lock at session end; deployments one folder, revoked by re-encryption | [Agent sessions](#agent-sessions), [Deployments](#deployments), [Sync](#sync) |
| 8. Open formats | `"format": 2` in the manifest, `version` in a helper's `hello` and in every broker request | [Specs](#specs) |

## The core and its plugins

```mermaid
flowchart TB
    agent["Agent's command<br/>in its sandbox"]
    subgraph core["Core: decides"]
        direction LR
        broker["pazz-broker<br/>applies the rules"]
        policy["pazz-core<br/>the rules"]
    end
    cli["pazz CLI<br/>config, dialogs, launch"]
    subgraph plugins["Plugins: answer"]
        direction LR
        stores[("Stores")]
        agents["Agent adapters"]
        relays["Relays"]
    end
    agent -- "broker protocol v1" --> broker
    broker --> policy
    broker -- "Host, Vault" --> cli
    broker -- "tokens" --> relays
    cli -- "Store, via Guarded" --> stores
    cli -- "Plan" --> agents
```

The core is `pazz-core`, which decides, and `pazz-broker`, which applies those decisions to every request an agent makes. The plugins:

| Seam | Question it answers | Implementations | Trait |
|---|---|---|---|
| Store | which names exist; these values, this metadata; put, delete | `pazz-store-age` (git vault), `pazz-store-helper` (built-in Vault/OpenBao client, helper programs) | `pazz_core::Store`, always wrapped in `Guarded` |
| Sandbox and agent | render this `Plan` into the agent's config; which flags and project settings open or widen the sandbox; markers, transcripts, resume | `pazz-agents`; `pazz-sandbox-container` for containers | `pazz_core::agent::{Agent, Sandbox}` |
| Injector | carry a released placeholder to its host | `pazz-proxy` (HTTP), `pazz-pg` (Postgres); env injection and masking are `pazz run`'s own | `pazz_proxy::Relay` |

What keeps them answering, not deciding:

- **A store never sees who asks.** `Guarded` validates every name a store lists, keeps only the values asked for, re-checks metadata hosts as `pazz tag --host` would, and applies the agent write limits by caller. A store never learns the caller, the scope rules or the environment allow-list.
- **A sandbox gets one `Plan`.** The root package decides what to deny (every vault's store, the config, the unlock sockets, a store's private paths), what git may run, the broker socket, the held credentials, allowed hosts and grants; the agent crate renders that into Claude Code's settings file or Codex's `-c` overrides, pinned byte for byte by golden files. An adapter reports what flags and config files set (`Finding`); `pazz_core::agent::check_args` and `launch::check_config` refuse or ask.
- **A relay gets a value only by token.** The broker decides which entries become placeholders and issues their tokens through `pazz_proxy::Registry` (all or none); a relay looks a token up, talks only to its tagged host, and never reads a store.
- **Helpers are the only out-of-process plugins.** They are named by absolute path in the user's config, pinned by sha256 (`pazz vault pin` after an upgrade), run one request per process outside any sandbox, and speak store protocol v1. Everything else is first-party Rust in the audited workspace; pazz loads no dynamic libraries.

Rules that still live in the root package rather than `pazz-core`: the env-name denylist (`guard::env_allowed`), the PreToolUse hook's text rules (`guard::check_text`), the `pazz.toml` review pin (`settings`), and what goes into a session's `Plan` (`launch`). The root package also reads the user's config and the vault for the core's rules, and shows the dialogs.

## Crates

```mermaid
flowchart BT
    cli["pazz<br/>the CLI"]
    container["pazz-sandbox-container"]
    broker["pazz-broker"]
    helper["pazz-store-helper"]
    pg["pazz-pg"]
    proxy["pazz-proxy"]
    http["pazz-http"]
    age["pazz-store-age"]
    agents["pazz-agents"]
    core["pazz-core"]
    cli --> container & broker & helper & age & agents
    container --> broker
    broker --> pg & proxy
    helper --> http
    pg --> proxy & http
    proxy --> http
    proxy & age & agents --> core
```

Arrows point at what a crate depends on. Every crate but `pazz-http` depends on `pazz-core`; only the arrows from crates that depend on nothing else are drawn. Nothing depends on the root package, and `pazz-core` depends on none of the others (nor on git, sockets, crypto or the CLI). `pazz-broker` reaches stores, the user's config and dialogs only through its `Host` and `Vault` traits, which the root package implements (`broker::Cli`, `ctx::Ctx`); `Vault` extends `pazz_core::write::Vault`, the same view of a vault a direct command's writes use.

| Crate | Holds | Depends on |
|---|---|---|
| `pazz-core` | `Caller` and the command table (`policy::COMMANDS`: gate, whether agents may run it, broker op, whether a deployment answers); environments (`envs`), what a session is served (`session`), approvals (`approval`), every write's checks (`write`), sandbox grants (`grants`), reach and run floor; names, metadata, masking; the `Store` trait and `Guarded`; the `Agent` and `Sandbox` traits and `Plan`; the broker's wire types (`Req`, `Resp`, `Code`) | — |
| `pazz-broker` | `Policy`, `answer` (and the deployment's `answer_fixed`), release, approvals with the quiet period and session allow-list, the unix-socket server with peer uid and session checks (`peer`), tunnel dispatch to the relays, the request log | core, proxy, pg |
| `pazz-store-age` | the git vault as `AgeGit`: entries, metadata, the signed manifest, trust pin and fingerprint, the vault's git, age and Ed25519 crypto; its key through `Keys`, so it never prompts | core |
| `pazz-store-helper` | `Helper`: the store protocol v1 runner (absolute path, sha256 pin, one request per process, output caps, deadline, process group or job object) and the built-in Vault/OpenBao KV v2 client | core, http |
| `pazz-proxy` | the `Relay` trait, the token `Registry`, the broker's pools; the HTTP relay (`gateway`), `pazz run`'s loopback port and HTTPS proxy (`local`) | core, http |
| `pazz-http` | a small HTTP/1.1 and TLS client: the gateway's and Postgres' connections, the built-in store client | — |
| `pazz-pg` | the Postgres relay: the client's startup and token, the broker's own login (SCRAM-SHA-256, TLS per `sslmode`), the relay | core, proxy, http |
| `pazz-agents` | Claude Code (`claude`): flags, markers, transcripts, resume; the settings file rendered from a `Plan`; which settings files apply and what they set. Codex (`codex`): flags, markers, transcripts; the `-c` overrides rendered from a `Plan`; what `.codex/config.toml` sets | core |
| `pazz-sandbox-container` | containers as the boundary: the engine, a dev container's mounts, the exec pipe (`serve`) and `pazz relay`, Windows' agent container | core, broker |
| `pazz` (root, `src/`) | the CLI: dispatch and the one gate (`main`), each command's context (`ctx::Ctx`), commands (`ops`, `admin`), `pazz run` (`runner`), launchers (`launch`, `agent_container`), the broker's host and client (`broker`), `pazz container`, deployments, the unlock agent (`agent`), autosync, project tools | all |

Every module, with what to look at in it: [AUDIT.md](AUDIT.md#architecture).

## A request, end to end

An agent in a sandboxed session runs `pazz run -- npm test`:

```mermaid
sequenceDiagram
    autonumber
    participant C as pazz run<br/>(in the sandbox)
    participant B as pazz-broker
    participant P as pazz-core
    participant S as Store
    participant I as Relay
    C->>B: env request
    B->>B: who is calling?
    B->>P: scope, environment, rules
    B->>S: names and metadata
    B->>B: approval, if needed
    B->>S: values to release
    B-->>C: values and placeholders
    C->>I: placeholder traffic
```

- **1.** `{"version":1,"op":"env","cwd":…}` on the session's socket.
- **2.** The kernel gives the peer's uid and session ancestry before the request is read.
- **3.** The caller's class; the canonical `cwd` must be inside `--allow`; the served scope; the environment must be allowed, and not protected unless opened.
- **4.** Through the root package's `Vault`, every answer checked by `Guarded`.
- **5.** A dialog if `--confirm` is set or the environment is protected: names, environment, scope.
- **6.** Only the values being released are read.
- **7.** Tagged keys are withheld (Claude Code holds them) or issued as placeholders, all or none; the names are logged. The connection stays open as the tokens' lease. `pazz run` starts the command with the values and masks its output.
- **8.** The relay checks the token is this run's and connects only to its tagged host.

Who, where, which environment and whether a person approved are all decided before any value is read. A direct `pazz run` decides in-process with the same core functions, for its own caller class.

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

- **Confidentiality** comes from age: hybrid post-quantum recipients (ML-KEM-768 + X25519; X25519 alone in a vault not yet upgraded), ChaCha20-Poly1305.
- **Integrity** comes from the manifest. It lists the SHA-256 of every entry and its metadata, of every file that decides who can read or sign and of the wrapped key, plus a version clock per device, the vault's id and an expiry, and is signed with a key derived from your age key.
- **Trust changes are pinned.** Each machine pins a digest of the recipients and signers files and the root `.gitattributes`, `.identity.pub` and `.pazz-protected`. A change from outside stops pazz until you review it with `pazz trust`.
- **What's visible:** names, directory layout, keywords, descriptions and sizes are plaintext to anyone with the repo. Values are not.

## Keys

```mermaid
flowchart LR
    pass["Your passphrase"] -- "scrypt" --> wrapped[".identity.age"]
    wrapped -- "pazz unlock" --> key["age identity<br/>in memory only"]
    key -- "decrypts" --> entries["*.age entries"]
    key -- "derives" --> sign["Ed25519 key"]
    sign -- "signs" --> manifest[".pazz-manifest.sig"]
```

The passphrase is stretched with scrypt (work factor 18). The signing key is `SHA-256("pazz-sign-v1" ‖ 0x00 ‖ key)`, so whoever can decrypt can sign, and nobody else.

- The unlock agent receives the key over stdin, never through arguments, environment or disk.
- It blocks core dumps and debugger attach, and expires on wall-clock time.
- It only signs messages with the manifest's domain prefix.
- It refuses callers inside an OS sandbox (`sandbox_check_by_audit_token` on macOS; `no_new_privs` or foreign namespaces on Linux).

## Using a secret

```mermaid
sequenceDiagram
    autonumber
    participant U as You or the agent
    participant P as pazz run
    participant A as Unlock agent
    participant C as Your command
    U->>P: pazz run -- npm test
    P->>P: scope from the directory
    P->>P: verify against the manifest
    P->>A: decrypt
    A-->>P: plaintext, in memory
    P->>C: values in its environment
    C-->>P: output
    P-->>U: output, values masked
```

- **2.** In `~/Projects/myapp` the scope is `Projects/myapp` plus its parents, with the environment overlaid.
- **8.** Every value, and its base64, hex, URL and JSON forms, is replaced by `***` as the output streams.

The secret is exported as an environment variable named after it (`db-url` becomes `DB_URL`). Names that would change how programs run, such as `PATH`, `LD_*`, `NODE_OPTIONS` or proxy and CA variables, are never exported.

## Agent sessions

`pazz claude` and `pazz codex` start the agent inside the vendor's own OS sandbox. pazz configures that sandbox so that a per-session broker is the only way to secrets.

```mermaid
sequenceDiagram
    autonumber
    participant H as You
    participant L as pazz claude
    participant B as Broker
    participant S as Claude Code<br/>(sandboxed)
    participant X as Sandbox proxy
    participant API as api.stripe.com
    H->>L: pazz claude
    L->>B: start, for this project
    L->>S: start, with pazz's settings
    S->>B: pazz run -- npm test
    B-->>S: this scope's values
    S->>X: request with a placeholder
    X->>API: real key swapped in
    S--xB: pazz show db-url
    H->>L: quit
    L->>B: stop, re-lock
```

- **1.** In `~/Projects/myapp`. pazz unlocks the vault first if needed, asking once, before the agent starts.
- **2.** `--dir ~/Projects/myapp --session`, the unprotected environments, and `--held` for what Claude Code holds itself.
- **3.** `--settings` denies the vault, config and key, allows only the broker's socket, masks `STRIPE_KEY` for `api.stripe.com`, and sets `PAZZ_BROKER`.
- **5.** Never prod, never other projects.
- **6.** `curl -H "Authorization: Bearer $STRIPE_KEY"`: the agent only ever has the placeholder.
- **8.** Refused: no broker op returns a value to the agent.
- **10.** The socket and settings file are removed, and the vault is locked again if this session unlocked it.

Settings (`pazz.toml`) aren't secrets and never pass through the broker: `pazz set`, `unset` and `settings` work on the project file directly, and a brokered `run` reads it itself. For a container, whose commands get tagged values as values, the host first checks that you accepted the file with a direct run. What the agent can do through the broker: `run` (optionally `--only` some names), `ls`, `find`, `info`, `needs`, `env ls`, `generate`, `insert`, `request`, `import`, `tag` (keywords and description) and `rm` (single entries); in `pazz claude` sessions also `request-access`, which asks you to widen the sandbox. These work only for its directory's scope and allowed environments, and only for processes of its own session. Only `run` returns values, to the command it runs.

When the session ends, the broker stops. If the session unlocked the vault, the vault is locked again, so no access is left standing.

Inside another agent sandbox, such as nono, `pazz broker` serves the same way: the sandbox allows its socket and nothing else of pazz's ([sandboxed-agents.md](sandboxed-agents.md#inside-another-agent-sandbox)). In a dev container, `pazz container` serves the same broker over the container engine's `exec` pipe, with container paths mapped to the host ([dev-containers.md](dev-containers.md)). For agents without a sandbox, or for kernel-level separation, the same broker can serve an agent running as a separate OS user ([agent-isolation.md](agent-isolation.md)). If you start an agent directly, pazz still detects the session and applies best-effort guards: a reveal gate, scope confinement, protected environments and masked output. Those are guards against accidents and prompt injection, not a boundary; only a sandboxed session keeps the vault out of the agent's reach.

## Placeholders

A secret tagged with `pazz tag NAME --host H` never enters an agent's sandbox. There are two ways it is swapped for the value on requests to `H`:

- **Claude Code** (`pazz claude`): pazz passes the secret to Claude Code as a `mask` credential with `H` as its inject host, and the session broker withholds it (`--held`) and refuses any other host-tagged API key. Claude Code's TLS-terminating sandbox proxy does the swap, as in the diagram above.
- **Everyone else behind a broker** (Codex, `pazz broker`, deployment sidecars): the broker releases a random token instead of the value.

```mermaid
sequenceDiagram
    autonumber
    participant C as Command<br/>(sandboxed)
    participant R as pazz run<br/>loopback port
    participant B as Broker
    participant API as api.stripe.com
    C->>R: request with a token
    R->>B: tunnel
    B->>B: this run's token?
    B->>API: real key, over TLS
    API-->>B: response
    B-->>C: response, masked
```

- **1.** `GET $STRIPE_KEY_BASE_URL/v1/charges` with the token in `Authorization`.
- **2.** Over the broker's socket.
- **3.** Only a token issued to this run counts; the HTTP is parsed strictly, so nothing can be smuggled after it.
- **4.** TLS to the tagged host only, with the token replaced by the value.
- **6.** Any echo of the value is masked.

`OPENAI_BASE_URL` and `ANTHROPIC_BASE_URL` are set when those keys are placeholders, so the SDKs work unchanged. Programs that honour `HTTPS_PROXY` don't need a base URL at all: `pazz run`'s port is also an HTTPS proxy that opens connections to tagged hosts with a certificate authority made for that run (its key stays in that process), sends the request to the broker as above, and passes every other host straight through. Claude Code's proxy re-signs a tagged AWS key pair; pazz's broker refuses tagged AWS keys.

**Databases.** A tagged Postgres URL becomes `postgres://pazz:<token>@127.0.0.1:<port>/<db>`. `pazz run`'s port recognises a Postgres client and tunnels it to the broker, which takes the token as the password, logs in to the real server with the real user and password (SCRAM-SHA-256 with the server's proof checked; TLS as the URL's `sslmode` says; the password in clear only to a verified server), and relays the session until its run ends. In Claude Code sessions too: Claude Code's proxy only speaks HTTP, so pazz allows the sandbox local ports (always, so a dev server can listen too).

Tokens end with their `pazz run`. Dev containers get values: the relay carries one request per line, not a stream. Limits are in [SECURITY.md](../SECURITY.md#known-limitations).

## Deployments

A deployment is a machine key that is a recipient of exactly one folder. Nothing else is encrypted to it, it can't sign, and it trusts only the signer keys pinned in its token.

```mermaid
sequenceDiagram
    autonumber
    participant H as You
    participant R as Vault repo
    participant S as Sidecar
    participant A as Agent container
    H->>H: pazz deploy add
    H->>R: pazz sync
    R->>S: read-only checkout
    S->>S: verify with pinned signers
    A->>S: pazz run -- ./job
    S-->>A: that folder's values
    A--xS: pazz generate
```

- **1.** A new machine key is added to `Projects/myapp/@prod/.age-recipients`, the folder is re-encrypted, the manifest signed, and the token written once.
- **3.** `PAZZ_DIR`, with the token from the platform's secret store.
- **4.** Against the signers pinned in the token, not the repo's own list.
- **5.** Over `PAZZ_BROKER`. The values go into `./job` only.
- **7.** Refused, like `insert`, `rm` and `show`: a deployment is read-only.

Revoking (`pazz deploy rm`) removes the key and re-encrypts the folder. Details and examples: [deployed-agents.md](deployed-agents.md).

## Backend vaults

`pazz vault add NAME --backend vault|HELPER` makes a vault whose values live in another store: HashiCorp Vault or OpenBao through the built-in KV v2 client, or anything a helper program reaches through a JSON protocol on stdin and stdout. Everything above the store is unchanged: scopes, environments, protected environments, the broker, placeholders, masking and approvals. The store replaces what the git vault provides: values, versions, access control, audit, sign-in. There is nothing to unlock and nothing to sync, and the manifest, recipients and trust pin don't apply.

The helper or built-in client runs in your account or in the broker, always outside the agent's sandbox, which denies pazz's config naming the backend. Protocol and setup: [backends.md](backends.md).

## Sync

```mermaid
flowchart TD
    fetch["1. git fetch"] --> verify{"2. remote manifest<br/>signed, not older?"}
    verify -- no --> stop["refuse"]
    verify -- yes --> merge["3. merge the manifests"]
    merge --> rebase["4. git rebase"]
    rebase --> trust{"5. trust files<br/>unchanged or signed?"}
    trust -- no --> undo["undo the sync,<br/>nothing changed"]
    trust -- yes --> hash{"6. every file matches<br/>the merged manifest?"}
    hash -- no --> undo
    hash -- yes --> push["7. sign and git push"]
```

- **2.** Signed by a current signer, and its clocks not older than what this machine has already seen (no rollback).
- **3.** Three-way: base, local and remote manifests give the expected state.
- **5.** A change to recipients, signers or `.gitattributes` stops for review (`pazz trust`), as does a wrapped key without a signature or a signed trust file that is gone.
- **6.** Every file on disk must hash to exactly the expected state.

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

## Specs

| Spec | Covers |
|---|---|
| [threat-model.md](spec/threat-model.md) | assets, actors, trust boundaries, every control and what it doesn't cover, invariants, the core/plugin boundary |
| [core-policy.md](spec/core-policy.md) | every decision the core owns, as tables per operation and caller |
| [broker-protocol.md](spec/broker-protocol.md) | pazz broker protocol v1, the container relay, the unlock agent's socket |
| [plugin-protocol.md](spec/plugin-protocol.md) | the seams (store, sandbox, injector, agent), their traits, store protocol v1, failure rules, conformance |
| [age-git-format.md](spec/age-git-format.md) | vault format 3, exactly enough to verify a vault without pazz |

Which tests check each seam: [tests/CONFORMANCE.md](../tests/CONFORMANCE.md).

## Best practice, and where it comes from

| Practice | Recommended by | How pazz applies it | What remains |
|---|---|---|---|
| Keep credentials outside the agent's security boundary; inject them through a proxy | Anthropic, [Securely deploying AI agents](https://code.claude.com/docs/en/agent-sdk/secure-deployment) (credential management, "the proxy pattern") | The broker runs outside the sandbox. Host-tagged tokens reach Claude Code only as `mask` credentials, which its proxy injects per host, and every other broker client only as placeholders that pazz's proxy swaps. | Values used through `pazz run` are inside the commands the agent starts. That is inherent to letting code use them. |
| Run agent commands in an OS sandbox with filesystem and network restrictions | Anthropic, [Sandboxing](https://code.claude.com/docs/en/sandboxing); OpenAI, [Codex agent approvals & security](https://developers.openai.com/codex/agent-approvals-security) | `pazz claude` and `pazz codex` always start the agent sandboxed (`failIfUnavailable`, no unsandboxed retries; a Codex permission profile, tested with `codex sandbox` before launch). | Codex needs sandbox networking enabled to reach the broker socket. |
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

These documents change as the agents change. pazz was last checked against them, and end to end against Claude Code 2.1.334 and Codex 0.159.1, in December 2026 ([sandboxed-agents.md](sandboxed-agents.md#last-verified)).
