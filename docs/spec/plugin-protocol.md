# Plugin protocol (draft)

Status: draft for review. Target: incremental refactor of pazz into a small audited core plus plugins. No behaviour change unless a row says "fix".

Key words MUST, MUST NOT, SHOULD as in RFC 2119. Citations are `file:line` on `main` at `ddf0de0`; items fixed since then are marked *Fixed* or *Done*, citing the current code by function.

- [Principles](#principles)
- [Seams at a glance](#seams-at-a-glance)
- [1. Stores](#1-stores)
- [2. Sandboxes](#2-sandboxes)
- [3. Injectors](#3-injectors)
- [4. Agents](#4-agents)
- [5. Issuers (reserved)](#5-issuers-reserved)
- [6. Discovery, pinning, selection](#6-discovery-pinning-selection)
- [7. Trust tiers and conformance](#7-trust-tiers-and-conformance)
- [8. Migration map](#8-migration-map)
- [9. Deliberately not done (YAGNI)](#9-deliberately-not-done-yagni)
- [10. Open questions](#10-open-questions)

## Principles

1. **Core owns policy.** Deny by default, agents never get values, protected environments, scope from directory, approvals, audit (broker log). A plugin MUST NOT be asked a policy question ("may this caller have X?").
2. **Plugins answer narrow questions**: "what names exist", "give these values", "render this boundary", "relay this connection". Every answer is input the core validates.
3. **Fail closed.** A plugin that errors, times out, answers malformed, or answers something not asked for stops the operation. It never degrades to "no metadata", "no sandbox", "release as plain env".
4. **A seam exists only where 2+ implementations exist today.** Everything else stays plain code in its crate.
5. **Zero config stays.** `pazz claude` picks everything itself and refuses with a fix-it message when it can't hold the line.

## Seams at a glance

| Seam | Implementations today | Trait (in-process) | Out-of-process protocol |
|---|---|---|---|
| Store | age-git, Vault/OpenBao KV v2 (built-in), helpers: 1Password, Himitsu, dir | `Store` | **yes**: store protocol v1 (frozen, = today's backend helper protocol) |
| Sandbox | Claude Code native, Codex native, container (Windows agent container) | `Sandbox` | no (none exists out of process; nono needs none, see 2.1) |
| Injector (placeholder relay) | pazz HTTP gateway, pazz Postgres login; plus Claude Code's own proxy as a sandbox capability | `Relay` + `Sandbox::native_credentials` | no (would hand values to a plugin) |
| Agent | claude, codex; generic = any agent with `PAZZ_BROKER` | `Agent` | no |
| Issuer | none | reserved | reserved |

Not seams (one implementation, stays core or CLI): env injection and output masking (`pazz run`), unlock agent, manifest/signing, deployments, `push github`.

---

## 1. Stores

### 1.1 Inventory

| Implementation | Where | Notes |
|---|---|---|
| age-git (default) | `crates/pazz-store-age` (`lib.rs`, `crypto.rs`, `manifest.rs`, `trust.rs`, `git.rs`); its key through `Keys` from `src/store/mod.rs` (`VaultKeys`), the unlock agent `src/agent.rs` | in-process; values bytes; signed manifest, trust pin, history, sync |
| Routing to a backend | `src/store/mod.rs` (`guarded`, and `exists`, `is_dir`, `disk_entries`, `manifest`, `pin_matches`, `check_pin`, `vault_protected`, `remove_dir`) | `guarded` picks the `Store`; the rest branch on `on_backend` where a git vault has something a store doesn't |
| Helper runner | `crates/pazz-store-helper/src/lib.rs:142-223` (`call_with`) | one process per request, process group / job object `:57-140`, Windows `py.exe` `:93-115` |
| Protocol v1 handshake | `crates/pazz-store-helper/src/lib.rs` (`hello`), `Caps` `crates/pazz-core/src/store.rs:11-28` | `version != 1` is an error; so is a `kind` other than `store` |
| Per-request cache | `crates/pazz-core/src/store.rs:66-76` (`Cache`), held by the context (`src/ctx.rs`) | |
| Name validation of `list` | `crates/pazz-core/src/store.rs:111-130` (`Guarded::names`) | invalid names dropped |
| Only-asked-for values | `crates/pazz-core/src/store.rs:184-191` | |
| Meta fails closed | `crates/pazz-store-helper/src/lib.rs:297-312`, `src/store/meta.rs:42-47` | |
| Agent write limits | `crates/pazz-core/src/store.rs:250-285` (no replace, no delete), `:131` case-insensitive `taken` | in core since step 5 |
| Built-in Vault/OpenBao | `crates/pazz-store-helper/src/lib.rs:324-578` (`vault_kv::handle` `:462`) | speaks the same JSON in-process: `handle(args, &req) -> Value` |
| Helpers | `contrib/backends/pazz-backend-{1password,himitsu,dir}` | Python, stdlib only |
| Config | `src/vault.rs:64-68` (`VaultCfg.backend`), `crates/pazz-store-helper/src/lib.rs:25-31` (`Backend{command,args}`) | `command = "vault"` means built-in |
| Path resolution | `crates/pazz-store-helper/src/lib.rs:33-54` | absolute, canonicalised at `vault add`; never a `PATH` lookup at call time `:146-151` |
| Hash pin | `crates/pazz-store-helper/src/lib.rs` (`Backend.sha256`, `sha256`, checked in `call_with`); `vault add` and `vault pin` in `src/admin.rs` | step 11, see 6.2 |
| Sandbox denies | `crates/pazz-store-helper/src/lib.rs:233-248` (`private`), used `src/launch.rs:74-104,1041-1047` | |

### 1.2 Trait

```rust
// pazz-core
pub struct Name(String);                    // only constructible via names::check_name

pub struct Caps {
    pub write: bool,
    pub meta: bool,
    pub history: bool,                      // internal: true only for age-git; helpers are always false
    pub private_paths: Vec<PathBuf>,        // absolute, ~ expanded by core
    pub private_env: Vec<String>,
}

pub trait Store: Send + Sync {
    fn caps(&self) -> Result<Caps>;
    /// Raw names; core validates, sorts, dedups, and checks case collisions.
    fn list(&self) -> Result<Vec<String>>;
    /// Missing names are absent from the map. Extra keys are a protocol error.
    fn get(&self, names: &[Name]) -> Result<BTreeMap<Name, Zeroizing<Vec<u8>>>>;
    fn put(&self, name: &Name, value: &[u8]) -> Result<()>;
    fn delete(&self, name: &Name) -> Result<()>;
    /// Absent = no metadata. Present but unparsable = error (never "empty").
    fn meta_get(&self, names: &[Name]) -> Result<BTreeMap<Name, Meta>>;
    fn meta_put(&self, name: &Name, meta: &Meta) -> Result<()>;
}
```

Core wraps every `Store` in `Guarded<S>` which owns: the cache and its per-request invalidation, name validation, "only what was asked for", case-collision check, agent write limits (no replace/delete when `!caps.history`), `write`/`meta` capability errors, and re-validation of `Meta.hosts`/`reach` with the `pazz tag` rules (`src/ops.rs:150`) (**fix**, see 10).

*Done (step 5): `crates/pazz-core/src/store.rs` as above, except that `Caps.private_paths` stays the helper's strings (`pazz_store_helper::private` expands `~`), `history` is never read from a helper's answer, and `Guarded` keeps answers only for stores without history: pazz's own vault is read from disk each time, since a sync or re-sign changes it outside the trait. The write limits key on the caller the context carries, so they hold for brokered callers too.*

Git-only operations (`sync`, `history`, `trust`, `deploy`, `fingerprint`) stay inherent methods of `AgeGit`. The trait MUST NOT grow them: only one implementation has them. The CLI matches on the concrete type, replacing `store::refuse` (`src/store/mod.rs:294-302`).

### 1.3 Out-of-process: store protocol v1

Frozen as documented in `docs/backends.md#writing-a-helper`. Existing helpers MUST keep working unchanged.

**Process contract** (normative, from `crates/pazz-store-helper/src/lib.rs:142-223`):

| Rule | Value |
|---|---|
| Invocation | absolute path from config; `args` from config; never resolved on `PATH` at call time |
| Environment | the invoking user's environment, with the broker's served directories removed from `PATH` (`src/broker.rs:209`), minus every `PAZZ_*` variable and every agent marker (`AI_AGENT` and each adapter's `session_markers`), plus `PAZZ_BACKEND_PROTOCOL=1`. *Fixed: the helper used to inherit them, so it could tell an agent from a person (1.4). Not an allow-list: signing in is the helper's job and may use any variable (`OP_*`, a cloud's workload identity)* |
| Working directory | the user's home directory, whatever pazz's own. *Fixed: it used to be the caller's (1.4)* |
| Windows non-`.exe` | `%SystemRoot%\py.exe` or per-user launcher by absolute path, never `PATH` |
| Requests per process | exactly one |
| stdin | one JSON object + `\n`, then closed |
| stdout | one JSON object, max 64 MiB |
| stderr | max 64 KiB; last line only, passed through `guard::clean`, shown to the human or broker log, **never** in a response to an agent |
| Deadline | 120 s, then the whole group is killed |
| Leftover children | 2 s grace after exit, then group killed |
| Pin | the helper file's sha256 must match `sha256` in config before each run (6.2) |
| Failure | non-zero exit, or stdout not JSON, or required field missing; a `private_paths` entry that is neither absolute nor `~/…` (*fixed*: it used to be dropped silently, leaving that path readable in sessions) |

**Messages** (JSON Schema-ish; `?` = optional, unknown fields MUST be ignored by both sides):

```text
hello      → {op:"hello"}
           ← {version:1, write?:bool=false, meta?:bool=false,
              private_paths?:[string], private_env?:[string],
              kind?:"store"}                        # v1 addition, optional, default "store"
list       → {op:"list"}
           ← {paths:[string]}
get        → {op:"get", paths:[string]}             # batched: pazz run sends all in one
           ← {values:{<path>:string}}               # omit missing; text only
put        → {op:"put", path:string, value:string}  ← {}
delete     → {op:"delete", path:string}             ← {}
meta-get   → {op:"meta-get", paths:[string]}
           ← {meta:{<path>:Meta}}                   # omit paths with no metadata
meta-put   → {op:"meta-put", path:string, meta:Meta} ← {}

Meta = {keywords?:[string], description?:string, hosts?:[string],
        reach?:[string], expires?:"YYYY-MM-DD", exposed?:string}
```

Versioning:

- `version` stays `1` while changes are additive and optional. A breaking change bumps to `2`; pazz then sends `PAZZ_BACKEND_PROTOCOL=2` only to helpers whose `hello` said `version:2`, and keeps speaking 1 to the rest.
- `kind` is the only generalisation adopted now: it reserves the envelope for other plugin kinds (`issuer`, later). A helper answering a `kind` pazz didn't ask for is refused. *Done (step 11): absent or `"store"` is accepted, anything else (including a non-string) refused: "the backend is a … plugin, not a store".*

### 1.4 MUST NOT

| A store plugin MUST NOT be given | Why |
|---|---|
| the age identity, unlock socket, other vaults' config | not its vault |
| caller identity, agent/human flag, cwd, argv, scope, environment allow-list, protected-env list | policy is core's; a store that knows "this is an agent" could be built to treat it differently. *Fixed: a helper used to inherit the caller's agent markers, `PAZZ_*` variables and working directory (1.3)* |
| values of other vaults or other names than requested | |

| A store plugin MUST NOT be able to | Enforced by |
|---|---|
| expose a name outside pazz's grammar | `list` filter `crates/pazz-core/src/store.rs:119` |
| inject values for names not requested | `crates/pazz-core/src/store.rs:184-191` |
| make a tagged secret look untagged | meta fail-closed `crates/pazz-store-helper/src/lib.rs:304-309` |
| widen a sandbox | `private_paths`/`private_env` only add denies |
| set an arbitrary host/reach (e.g. `*`) | **fix**: re-validate hosts on read (10). *Fixed (PR #39): hosts and reach a store gives pass the `pazz tag --host` check (`backend::prefetch_meta` → `store::check_hosts`)* |
| reach an agent | runs outside the sandbox, in the CLI or broker process; `vault add` is human-only |
| put its own words in an agent's answer | stderr goes to human/broker log only `crates/pazz-store-helper/src/lib.rs:212-221` |

Accepted trust (documented in `docs/backends.md#what-changes-in-the-security-model`): the store is trusted for values and metadata integrity, including where a tagged key is sent.

### 1.5 Failure semantics

| Failure | Result |
|---|---|
| `hello` fails, wrong version or kind, helper hash mismatch or no pin | every command on that vault errors; `pazz claude`/`codex` refuse to start (private paths unknown) `src/launch.rs:81-86` |
| `list` fails | error, never "empty vault" (`tests/backend.rs:128`) |
| `get` fails | operation stops; no partial release |
| `meta-get` fails / malformed | release, tag, write-back stop |
| `put` on `write:false` | error with "change values in the store itself" |
| `meta-put` on `meta:false` | `pazz tag` fails; placeholders unavailable for that vault |
| timeout | group killed, error |

---

## 2. Sandboxes

### 2.1 Inventory

| Implementation | Where | Selected when |
|---|---|---|
| Claude Code native (settings JSON) | `src/launch.rs:576-671` `claude_settings`; checks `:232` `check_claude_settings`, `:299` `check_project_code`, `:166` `check_args` | `pazz claude` on macOS/Linux |
| Codex native (`-c` overrides) | `src/launch.rs:673-725` `codex_args`; `:382` `check_codex_config` | `pazz codex` on macOS/Linux |
| Container (agent container) | `src/agent_container.rs:308-368` `run`, `:199` `run_args`, `:89` `image`, `:278` `check_project`; engine `src/container.rs:46-75` (podman first) | `pazz claude`/`codex` on Windows `src/main.rs:582-605` |
| External boundary, broker only | `pazz broker` `src/broker.rs:226`, `pazz container` `src/container.rs:256`, `pazz relay` `:513`; inside: `src/launch.rs:730` `run_brokered`, `src/main.rs:234-235` | nono, dev containers, separate OS user: the boundary is someone else's; pazz serves one socket |

nono has **no code** in pazz (`docs/sandboxed-agents.md:283-310`): it is the external-boundary case. No `Sandbox` impl for nono is needed or proposed.

Shared, sandbox-independent inputs computed by core today inside `launch.rs`: private paths `:74-104`, broker start `:457-524`, grants `src/grants.rs:130`, hosted secrets `:137-164`, session cleanup `:50-71`.

### 2.2 Trait

Core computes one `Plan`; a sandbox only renders it and reports what it can't do.

```rust
// pazz-core
pub struct Plan<'a> {
    pub project: &'a Path,
    pub deny: &'a [PathBuf],              // every vault store, config root, unlock socket dir, store private_paths
    pub deny_env: &'a [String],           // store private_env
    pub readonly: &'a [PathBuf],          // .git and git hook paths
    pub broker_socket: &'a Path,          // the only pazz path reachable
    pub env: &'a [(String, String)],      // PAZZ_BROKER, PAZZ_ENV, PAZZ_AGENT
    pub held: &'a [Held],                 // values the sandbox's own proxy will hold (empty unless native_credentials)
    pub allowed_domains: &'a [String],
    pub local_binding: bool,              // tagged DB placeholder or local-ports grant
    pub tls_compat: bool,
    pub instructions: &'a str,            // guard::AGENT_DOC
    pub hook_command: &'a str,            // `pazz hook`
}

pub struct NativeCredentials { pub min_version: (u32,u32,u32), pub http_mask_inject: bool, pub aws_sigv4: bool }

pub trait Sandbox {
    fn id(&self) -> &'static str;                               // "claude-native" | "codex-native" | "container"
    fn supports(&self, agent: &dyn Agent) -> bool;              // native ones: their own agent only
    /// Err = refuse with a fix-it message. Never "run without".
    fn available(&self, agent: &dyn Agent) -> Result<()>;
    /// Project files that would widen the boundary (.claude/settings.json, .codex/config.toml).
    fn check_project(&self, project: &Path, plan: &Plan) -> Result<()>;
    fn native_credentials(&self) -> Option<NativeCredentials>;  // Some only for claude-native
    /// Command to exec plus files/containers removed when the guard drops.
    fn launch(&self, agent: &dyn Agent, plan: &Plan, args: &[String]) -> Result<(Command, Cleanup)>;
}
```

*Done (step 10): `crates/pazz-core/src/agent.rs` (`Plan`, `Held`, `Launch`, `NativeCredentials`, `Finding`, `Sandbox`), implemented by `pazz_agent_claude::Claude` (`claude-native`) and `pazz_agent_codex::Codex` (`codex-native`); `launch::run` builds the plan. Differences from the draft: `Plan` has no `deny_env` (the root removes a store's private variables from the returned command, as before), `env` is the default environment only (`PAZZ_BROKER` comes from `broker_socket`, `PAZZ_AGENT` is set by the root on every launch), `allowed_domains` is an `Option` (`None` leaves the network alone) and `config_file` says where the root writes the config the sandbox returns, with private permissions; `launch` returns `Launch { command, config }` and the root's `Session` removes the file, so there is no `Cleanup`. `check_project` reports `Finding`s (opens, allows these paths, runs, widens) to a callback in file order and the root refuses or asks (`launch::check_config`), so no sandbox decides. `supports`/`available` were left out (one sandbox per agent, picked by platform in `main`); `takes_grants` (only Claude Code's renders grants) and `note` (Claude Code's Linux socket warning) were added. The container sandbox (`crates/pazz-sandbox-container`) does not implement `Sandbox`: it never takes a plan, as it mounts only the project and runs `pazz <agent>` inside, which ends in `run_brokered`; its own check (the project must not hold home, the config or a store) stays in the root (`agent_container::check_project`).*

### 2.3 MUST / MUST NOT

- A sandbox MUST deny read and write of every `plan.deny` path, deny write of `plan.readonly` and the socket directory, and allow exactly one pazz socket.
- A sandbox MUST be configured to fail if it can't start (`failIfUnavailable: true`, `allowUnsandboxedCommands: false` `src/launch.rs:636-637`); an impl that can't guarantee this MUST NOT be selectable. *Open: codex-native can't; Codex 0.159 has no counterpart to `failIfUnavailable`, so it relies on Codex's own behaviour when its sandbox can't start (threat-model Q11, SECURITY.md known limitations).*
- A sandbox MUST NOT receive values, except `held` values for `native_credentials` (they go into the agent's own process, outside its command sandbox, `src/launch.rs:1018-1022`).
- A sandbox MUST NOT decide scope, environments, approvals or which secrets are held; it gets the `Plan`.
- Project files MUST NOT widen a sandbox without a terminal prompt (`check_project`).

### 2.4 Failure semantics

| Failure | Result |
|---|---|
| sandbox binary/engine missing, too old | refuse with fix-it (`claude update`, install podman) |
| project config widens boundary, human says no | refuse |
| unsafe agent flags (`--dangerously-*`, `-s danger-full-access`) | refuse `src/launch.rs:166` |
| broker didn't start | refuse, last log line shown `src/launch.rs:516-522` |
| any error after unlock | vault re-locked (`Relock`, `src/launch.rs:942`) |

---

## 3. Injectors

### 3.1 Inventory

| Mechanism | Where | Value location |
|---|---|---|
| Env + masking (`pazz run`) | `src/runner.rs:155` `run_with_secrets`, `:192` `exec`, `:240` `mask_needles`, `:292` `Masker` | in the command's env, output masked. **Core, not a seam** (one impl) |
| HTTP placeholder via Claude Code proxy | `src/launch.rs:137-164` (hosted), `:612-617` (`credentials.envVars`), `:604-645` (AWS pairs); broker withholds `held` `crates/pazz-broker/src/lib.rs:813-825` | Claude Code's process, outside its command sandbox |
| HTTP placeholder via pazz gateway | registry `crates/pazz-proxy/src/lib.rs:166-254`, relay `Http` `:121`, local side `crates/pazz-proxy/src/local.rs:61`, broker side `crates/pazz-proxy/src/gateway.rs:88`, echo masking `:408` | broker |
| Postgres placeholder login | relay `Postgres` `crates/pazz-pg/src/lib.rs:107`, `:484` `serve`, `:398` `login` (SCRAM, TLS), `:34` `is_url` | broker |
| Dispatch | `crates/pazz-broker/src/lib.rs:285-286` (the relay whose `op()` the request names), `:357-395`; issue decisions `crates/pazz-broker/src/lib.rs:800-873` | |

Two seams fall out: **relays** (gateway, pg: same shape, both broker-side) and the **native proxy** (a `Sandbox` capability, 2.2). Which one carries a secret is decided by core in `release()` (`crates/pazz-broker/src/lib.rs:800`).

### 3.2 Trait

```rust
// pazz-core
pub struct Placeholder { pub var: String, pub token: String, pub host: String, pub pg_database: Option<String> }

// pazz-proxy
/// Token -> (value, host, relay op, owning run). "A token goes only to its host" is policy.
pub struct Registry { /* crates/pazz-proxy/src/lib.rs:166 */ }

pub trait Relay: Send + Sync {
    fn op(&self) -> &'static str;                         // broker wire op: "proxy" | "pg"
    fn claims(&self, value: &str) -> bool;                // pg: is_url; http: anything (asked last)
    /// The host the value itself names (pg: the URL's); the broker refuses a tag that disagrees.
    fn value_host(&self, value: &str) -> Result<Option<String>>;
    fn extra(&self, value: &str) -> Result<Option<String>>;   // pg: database name for the local URL
    fn pool(&self) -> &'static Pool;                      // the broker's slots for its tunnels
    /// Broker side: authenticate by token for this run, talk to `host` only, relay. Never returns the value.
    fn serve(&self, conn: UnixStream, reg: &Registry, owner: Owner) -> Result<()>;
    /// Command side: env for one placeholder given `pazz run`'s local port.
    fn command_env(&self, p: &Placeholder, port: u16) -> Vec<(String, Zeroizing<String>)>;
}
```

*Done (step 7): `crates/pazz-proxy/src/lib.rs:93-109` as above, with impls `pazz_proxy::Http` and `pazz_pg::Postgres`. Differences from the draft: `Registry` lives in `pazz-proxy`, not core (it is relay plumbing, holds values and needs randomness; core stays without either); `check` became `value_host`, and the AWS refusal stays in the broker since it keys on the variable, not the value; `pool` and `owner` were added for what dispatch already did; `Placeholder` keeps the wire field `pg_database` rather than `extra`, so the broker protocol is unchanged, and the client picks a placeholder's relay by it (`crates/pazz-broker/src/lib.rs:346`). The broker keeps its relays in one list (`crates/pazz-broker/src/lib.rs:341`).*

Core order in `release()`: hosts from meta → held by native proxy? withhold : refuse-if-other-held → AWS? refuse → wildcard-only? refuse → first relay that `claims` → `value_host` ≠ tag? refuse → all checks pass → issue tokens (`Registry::issue_all` revokes all on any failure, `crates/pazz-proxy/src/lib.rs:197-209`).

### 3.3 MUST / MUST NOT

- A relay MUST connect only to the token's host, verify TLS against Mozilla roots (pg: per `sslmode`), and mask echoes of the value in responses (`crates/pazz-proxy/src/gateway.rs:408`).
- A relay MUST NOT be out-of-process or third-party: it holds values by design. No relay protocol is defined.
- A relay MUST NOT choose which secrets become placeholders, nor fall back to releasing a value when it can't relay.
- Tokens MUST be random (≥128 bit), bound to one host, revoked when the `pazz run` ends.

### 3.4 Failure semantics

| Failure | Result |
|---|---|
| no relay claims a tagged value | refuse release (not plain env) |
| wildcard-only tag | refuse `crates/pazz-broker/src/lib.rs:832-839` |
| tagged AWS key outside Claude | refuse `crates/pazz-broker/src/lib.rs:828-831` |
| Claude Code older than `CLAUDE_MASKING` with hosted secrets | refuse `src/launch.rs:962-968` |
| issuing token N fails | tokens 1..N-1 revoked |
| pool full | refused, agent retries (`crates/pazz-broker/src/lib.rs:384-386`, `crates/pazz-proxy/src/lib.rs:181-183`) |

---

## 4. Agents

### 4.1 Inventory

| Concern | claude | codex | Where |
|---|---|---|---|
| program, subcommand | `claude` | `codex`, `-c` after subcommand | `src/launch.rs:1008-1037` |
| session markers | `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT` | `CODEX_SANDBOX*` | `src/guard.rs:5-12` |
| instructions | `--append-system-prompt` | `developer_instructions` | `src/launch.rs:1014`, `:712`; text `src/guard.rs:565`. *Since PR #49 brokered launches (nono, another OS user, containers) pass the same text (`launch::run_brokered`)* |
| hooks | settings `hooks` | `-c hooks.*` | `src/launch.rs:666-669`, `:713-720`; one parser `src/guard.rs:514` (same JSON shape for both) |
| unsafe flags | yes | yes | `src/launch.rs:166-230` |
| project config that widens | `.claude/settings*.json` | `.codex/config.toml` | `:232`, `:382` |
| transcripts (`pazz scan`) | `~/.claude/projects` | `~/.codex/sessions` | `src/scan.rs:115` |
| resume hint | yes | no | `src/launch.rs:828-910` |
| generic | any agent with `PAZZ_BROKER` set: no adapter | | `src/main.rs:109-239`, `src/broker.rs:283` |

### 4.2 Trait

```rust
// pazz-core
pub trait Agent {
    fn name(&self) -> &'static str;                         // "claude" | "codex"
    fn program(&self) -> &'static str;
    fn session_markers(&self) -> &'static [&'static str];   // feeds guard::agent_session (best effort only)
    fn transcript_dirs(&self) -> &'static [&'static str];   // relative to $HOME
    fn check_args(&self, args: &[String]) -> Result<()>;
    fn after_exit(&self, args: &[String]) -> Option<String>; // resume hint; codex: None
}
```

Instructions and hook wiring are rendered by the agent's native sandbox (`launch`), because the format is the sandbox's config file. The container sandbox runs `pazz <agent>` inside, which ends in `run_brokered`.

*Done (step 10): `pazz_core::agent::Agent`, implemented by `pazz_agent_claude::Claude` and `pazz_agent_codex::Codex`; `src/agents.rs` lists them. Differences from the draft: `check_args` became `refused_flags` and `refused_value` (what the agent's flags mean), and the core's `pazz_core::agent::check_args` parses the args and refuses; `after_exit` became `pin` (a new conversation gets an id so the resume names it), `one_shot`, `resume_args` and `saved`, as the root's resume after new grants needs them too; `product` names the agent in messages, `version` reads `--version` (default method, checked against `NativeCredentials::min_version`), and `brokered` renders the hook, instructions and pre-approved commands where the boundary is someone else's (`launch::run_brokered`). Markers: the core keeps only `GENERIC_MARKERS` (`AI_AGENT`, `PAZZ_AGENT`); `Caller::direct` and the hook's `unset` check take the union with every adapter's `session_markers` (`agents::markers`). `pazz scan --agents` reads `transcript_dirs` (A4).*

### 4.3 MUST / MUST NOT

- Session markers MUST be treated as hints; no boundary may depend on them (an agent can unset env).
- The hook MUST block when it can't parse its input (exit 2, `src/guard.rs:516-526`).
- An adapter MUST NOT relax core checks (`check_text`, protected envs) per agent.

---

## 5. Issuers (reserved)

Minting short-lived credentials (AWS STS, Vault dynamic DB creds) is a **later** seam. Reserved now, nothing implemented:

- `hello.kind = "issuer"` and plugin kind `issuer` in config are reserved names.
- Constraints already fixed: an issuer runs outside the sandbox like a store; core decides when to issue, for whom, and for how long; issued creds go through the same injectors; the issuer never learns caller identity.
- Do not design the messages until one real issuer is being built.

---

## 6. Discovery, pinning, selection

### 6.1 Discovery

- Stores: **explicit only.** `pazz vault add NAME --backend CMD --backend-arg …` (human-only). `CMD` may be a bare name resolved on `PATH` **once** at add time, then stored absolute and canonical (`crates/pazz-store-helper/src/lib.rs:33-54`). No scanning for `pazz-backend-*`.
- Sandboxes, relays, agents: compiled in. No discovery.

### 6.2 Pinning (new)

```toml
[vaults.team.backend]
command = "/opt/pazz/pazz-backend-1password"   # absolute, as today
args    = ["map=acme/api=Engineering"]
sha256  = "9f2c…"                              # NEW: set by `vault add`, renewed by `vault pin`
```

- `vault add` MUST record `sha256` of the helper file. Before each spawn pazz MUST hash the file and refuse on mismatch: `backend helper /opt/pazz/pazz-backend-1password for vault team changed since it was pinned; review it, then run pazz vault pin team`.
- `pazz vault pin NAME` (human-only, like `vault add`) re-hashes the configured helper and records it; command and args are unchanged. This is the step after a deliberate upgrade, so `vault rm` + `vault add` (which drops the vault's bindings) is never needed for it.
- Missing `sha256` (configs from before this change) is refused like a mismatch, with the same `vault pin` fix: nothing is recorded silently, so no command, human or agent, pins a helper nobody looked at. *Decided (step 11): simpler than the drafted "record on the next human-run command and warn once", and pazz has no released configs to migrate.*
- `command = "vault"` (built-in) has no hash.
- The file is hashed, then run by path: a swap between the two isn't caught. Whoever can write the helper file can already change what it does before `vault add`; the pin catches a change after review (an upgrade, a tampered install), not a race by a local writer.
- Limitation: the hash covers the helper file, not its interpreter (`#!/usr/bin/env python3`) or what it imports. See open questions.

### 6.3 Selection

| What | Selected by |
|---|---|
| Store | per vault (`[vaults.X]`), vault per directory (`[[bind]]`, `src/vault.rs:246`) or `--vault` |
| Sandbox | platform × agent (6.4); `PAZZ_CONTAINER_ENGINE` overrides engine only |
| Relay | per secret, by value shape (`claims`) |
| Native proxy vs relay | core: Claude native if available and secret is HTTP/AWS; else relay |
| Agent | subcommand (`pazz claude` / `pazz codex`) |

No per-project sandbox choice and no `[plugins]` config section (see 9).

### 6.4 Auto-selection for `pazz claude` / `pazz codex`

| Condition | Selection | Refusal (fix-it) |
|---|---|---|
| `PAZZ_BROKER` set | none: boundary is outside; `run_brokered` (hook + pre-approved commands) | broker unreachable → "Is `pazz container` (or `pazz broker`) running on the host?" |
| Windows | `container`, podman then docker | neither answers → install one / set `PAZZ_CONTAINER_ENGINE` |
| macOS/Linux, `claude` | `claude-native` | `claude` is a Windows program under WSL → install Linux build |
| macOS/Linux, `codex` | `codex-native` | |
| any store's `hello` fails | — | refuse: its private paths are unknown |
| hosted HTTP secrets, claude | Claude proxy holds them | Claude Code < 2.1.224 → `claude update` |
| hosted HTTP secrets, codex | pazz gateway placeholders | |
| tagged Postgres URL | pg relay, `local_binding` on | URL host ≠ tag → refuse |
| tagged AWS pair | claude: native re-sign | codex: refuse, untag |
| Linux, claude | `claude-native` | warning, by decision (`src/launch.rs:922-926`): the session keeps its sandbox rules and placeholders, only the broker is unreachable; refusing would push users to plain `claude` |

---

## 7. Trust tiers and conformance

### 7.1 Tiers

| Tier | What | Seams allowed | Requirements |
|---|---|---|---|
| T0 first-party, in-process | age-git, vault-kv, claude/codex native, container, gateway, pg, agent adapters | all | in the audited workspace; covered by `docs/security-reviews.md` and `AUDIT.md` scope; pass conformance |
| T1 first-party, out-of-process | `contrib/backends/*` | store only | same protocol and limits as T2; e2e against a stub in CI (`scripts/e2e-1password.sh`, `e2e-himitsu.sh`); stdlib only |
| T2 third-party | any helper | store only | hash-pinned; `vault add` prints that the helper sees every value of the vault; pass the store conformance suite (author-run) |

Rules: in-process plugins are T0 only; pazz MUST NOT load dynamic libraries. A T1/T2 helper is trusted with its own store's values and metadata, nothing else.

### 7.2 Conformance suites

Each suite is a parametrised test target in the workspace (`pazz-conformance`, dev-only), run in CI against every T0/T1 implementation, runnable by T2 authors as `cargo test -p pazz-conformance -- --helper /abs/path --arg …`.

*Done (PR #46): every item below has tests over today's code, mapped in [tests/CONFORMANCE.md](../../tests/CONFORMANCE.md); the "Existing coverage" columns show `ddf0de0`.*

**Store** (protocol-level unless noted):

| # | Test | Existing coverage |
|---|---|---|
| S1 | `hello` returns `version:1`; unknown fields ignored; wrong version refused | partial |
| S2 | put → list → get round trip; value with newline, Unicode, 64 KiB | `tests/backend.rs:42` |
| S3 | `get` of a missing name omits it, doesn't fail | |
| S4 | `get` batch of 500 names in one request | |
| S5 | extra keys in `get` answer are dropped (core) | |
| S6 | invalid names in `list` ignored (core) | `tests/backend.rs:118` |
| S7 | one name ↔ one item: a name differing only in case is reported as taken | `tests/backend.rs:237` |
| S8 | delete removes from `list` and `get` | |
| S9 | meta round trip of **all six** `Meta` fields incl. `reach` | **fails for vault-kv today** (`crates/pazz-store-helper/src/lib.rs:460`). *Fixed (PR #39): vault-kv keeps all six (`pazz-store-helper` `META`); a refused `pazz tag` writes nothing since PR #47 (`ops::tag`)* |
| S10 | meta absent vs malformed: absent = default, malformed = error | `tests/backend.rs:283` |
| S11 | `write:false` → put/delete/meta-put refused by core | |
| S12 | `meta:false` → `pazz tag` fails, no placeholders | |
| S13 | non-zero exit → error, never empty vault | `tests/backend.rs:128` |
| S14 | non-JSON stdout → error | |
| S15 | > 120 s → killed, children too | `crates/pazz-store-helper/src/lib.rs:612-625` (windows_tests) |
| S16 | stderr containing a value never reaches a broker response | |
| S17 | `private_paths`/`private_env` denied in a session | `tests/backend.rs:192` |
| S18 | agent cannot delete, move, or overwrite (incl. other case) | `tests/backend.rs:154,225,237` |
| S19 | invalid `hosts`/`reach` from the store refused (core, after fix) | *fixed (PR #39)*, `tests/backend.rs` |
| S20 | helper path not absolute / hash mismatch refused | `tests/backend.rs:163` (path); *hash: done (step 11)* |

**Sandbox** (end to end with a fake agent binary, as `tests/launch.rs` does):

| # | Test | Existing coverage |
|---|---|---|
| X1 | every vault store, config root, unlock socket dir unreadable from inside | `tests/launch.rs:533,756` |
| X2 | unlock agent refuses sandboxed peer | `tests/launch.rs:445,911` |
| X3 | broker socket reachable; socket dir not writable | `tests/launch.rs:806` |
| X4 | `.git` and git-run paths not writable | `tests/launch.rs:822` |
| X5 | store `private_paths`/`private_env` denied | `tests/backend.rs:192` |
| X6 | unsafe flags/settings refused | `tests/launch.rs:574` |
| X7 | project config widening asks first | `tests/launch.rs:651,684,710` |
| X8 | sandbox unavailable → refuse, never unsandboxed | |
| X9 | session end: broker, socket, settings gone; vault re-locked if it was locked | `tests/launch.rs:867,884,1469` |
| X10 | protected env never in session | `tests/launch.rs:739` |
| X11 | network limited to allowed domains when secrets are held | `tests/launch.rs:394` |

**Relay**:

| # | Test |
|---|---|
| R1 | value never in the command's env or output; only token |
| R2 | token to another host refused |
| R3 | echoed value masked in the response |
| R4 | token unusable after its `pazz run` ends |
| R5 | wildcard-only tag refused; pg host mismatch refused; AWS outside claude refused |
| R6 | failed issue revokes earlier tokens |
| R7 | upstream TLS verified (pg: per `sslmode`) |

Covered today by `tests/broker.rs`, `tests/launch.rs:347,946,1452`, `scripts/e2e-postgres.sh`.

**Agent**:

| # | Test |
|---|---|
| A1 | hook blocks reading the vault / dumping env; unparsable input blocked (`tests/guards.rs`) |
| A2 | `UserPromptSubmit` with a pasted credential blocked |
| A3 | instructions delivered (append-system-prompt / developer_instructions) |
| A4 | `pazz scan` reads the adapter's transcript dirs and marks found secrets exposed |
| A5 | session markers make value-revealing commands refuse (`src/guard.rs:24-47`) |

---

## 8. Migration map

### 8.1 Target workspace

| Crate | Contains | Depends on |
|---|---|---|
| `pazz-core` | `Name`, `Meta`, `Store`/`Sandbox`/`Agent` traits, `Guarded<S>`, `Placeholder`, policy (scope, envs, grants, guard rules), masking, config types, broker wire types `Req`/`Resp` | none of the below |
| `pazz-store-age` | age-git store, crypto, manifest, trust pin, git; the `Keys` seam for whoever holds the key. *Done (step 8): the unlock agent and autosync stayed in `pazz`, see 8.3* | core |
| `pazz-store-helper` | protocol v1 runner, process groups/jobs, built-in vault-kv. *Done (step 8)* | core, proxy (`http`) |
| `pazz-proxy` | `Relay` trait, `Registry`, pools, HTTP/TLS client, gateway relay (`Http`), `pazz run` local port | core |
| `pazz-pg` | Postgres relay | core, proxy (`Relay`, `Registry`, `tcp_connect`) |
| `pazz-broker` | server, peer checks, `answer`, `release`, approvals, audit log. *Done (step 9): stores, the user's config and dialogs come through `Host`/`Vault`, implemented by the bin; the relays are linked in (one list, as in step 7), not injected; `pazz broker`'s start-up and the client stay in the bin, see 8.3* | core, proxy, pg |
| `pazz-agent-claude` | `Agent` + `claude-native` `Sandbox` (settings JSON, native credentials). *Done (step 10)* | core |
| `pazz-agent-codex` | `Agent` + `codex-native` `Sandbox`. *Done (step 10)* | core |
| `pazz-sandbox-container` | engine pick, agent container, `pazz container`, `pazz relay`. *Done (step 10): the engine, finding a dev container and its mounts, the exec pipe (`serve`), `pazz relay`, and Windows' agent container (image, mounts, run, removal); `pazz container`'s start-up (unlocking, its `Policy`, the summary, background serving) and the agent container's project check stay in the bin* | core, broker |
| `pazz` (bin) | CLI, commands, wiring/selection, launch orchestration, deploy, project tools | all |

Claude/Codex sandbox and agent stay in one crate each: both render into one config (settings JSON / `-c` list). A separate `pazz-sandbox-claude` would split one file across crates.

### 8.2 Module → crate

| Module | Target | Seam | Notes |
|---|---|---|---|
| `store/names.rs` | core | — | |
| `store/meta.rs` | core (type), store-age (sidecar I/O) | Store | *done:* the sidecar's path and bytes are in store-age; warnings and the `Guarded` reads stay in bin |
| `store/mod.rs` | core (facade `Guarded`), store-age (disk, identity, decrypt) | Store | *done:* disk, lock, writes and the `Store` impl in store-age; picking the store, the remaining `on_backend()` branches, the key (`VaultKeys`) and the passphrase prompt stay in bin |
| `store/trust.rs`, `store/git.rs`, `manifest.rs`, `crypto.rs` | *done:* store-age | — | `set_folder_recipients` stays in bin: it re-encrypts through `Guarded` |
| `agent.rs` (unlock agent) | store-age | — | *kept in bin (step 8):* it re-execs the `pazz` binary (`__agent`), reads requests with the broker's reader and refuses sandboxed peers with `peer.rs`; it reaches the store only through `Keys` |
| `autosync.rs` | store-age | — | *kept in bin (step 8):* it only schedules `pazz sync --all` with launchd or systemd and reads its log under the user's config dir; nothing in it touches the vault |
| `backend.rs` | *done:* store-helper; agent write rules → core (step 5) | Store | `refuse` stays in bin (`store::refuse`) |
| `vault.rs` | core (config types, bind, scope), bin (load/save) | — | `CURRENT` global removed (step 4) |
| `envs.rs`, `session.rs`, `grants.rs` | core | — | *done (step 6):* the rules in `pazz_core::envs`, `session`, `grants`; reading the user config and the vault, the shared-write question, the grant dialog and `pazz allow` stay in bin |
| `guard.rs` | core (rules, `clean`, `check_text`, `hook`), agent crates (`AGENT_ENV` entries) | Agent | `AGENT_DOC` stays core: one text. *Done (step 10) for the markers: `AGENT_ENV` is gone, each adapter has its own (`session_markers`), the core the generic ones; the rules and hook are still in the bin, the text reaches the sandbox through `Plan::instructions`* |
| `runner.rs` | core (masking, scope entries), bin (`exec`) | — | env injection is not a seam |
| `proxy/mod.rs` | *done:* proxy (`Relay`, `Registry`, pools, `Http`); `Placeholder` was already core | Relay | `Registry::issue` lost its `pg::is_url` call: relay `extra()` |
| `proxy/gateway.rs`, `local.rs`, `http.rs` | *done:* proxy | Relay | |
| `pg.rs` | *done:* pg | Relay | |
| `broker.rs` | *done:* broker; `Req`/`Resp` → core; `client*` → bin | Host | the bin keeps `broker::Cli` (the `Host`, and `Vault` for `Ctx`), `pazz broker`'s start-up (flags to `Policy`, the session watchdog that locks the vault) and `worktree_homes` |
| `peer.rs` | *done:* broker | — | the unlock agent uses `pazz_broker::peer::sandboxed` |
| `launch.rs` | bin (orchestration, `Plan`, broker start, `Session`); `claude_settings`, `check_claude_settings`, `CLAUDE_MASKING`, resume → agent-claude; `codex_args`, `check_codex_config` → agent-codex | Sandbox, Agent | *Done (step 10): `launch.rs` keeps the plan, the broker start, `Session`, the refusals (`check_config`) and the resume loop; the settings, `MASKING`, conversation pinning and the settings-file walk are in `pazz-agent-claude`, the `-c` overrides and the `.codex/config.toml` walk in `pazz-agent-codex`* |
| `agent_container.rs`, `container.rs` | sandbox-container | Sandbox | *Done (step 10), see 8.1* |
| `scan.rs` | bin, dirs from `Agent::transcript_dirs` | Agent | *Done (step 10)* |
| `deploy.rs` | bin | Host | age-only; sidecar = broker fixed mode; its checkout lock is `pazz_broker::CHECKOUT`, its token check `Host::still_serving` |
| `cli.rs`, `main.rs`, `ops.rs`, `admin.rs`, `doctor.rs`, `dotenv.rs`, `settings.rs`, `needs.rs`, `push.rs` | bin | — | |

### 8.3 Step order

Each step is one PR; `scripts/ci.sh` and the e2e scripts touching that area stay green; no behaviour change unless marked.

| # | Step | Gate |
|---|---|---|
| 1 | *Done (PR #39).* **fix** vault-kv drops `reach` (S9); **fix** re-validate store hosts/reach on read (S19) | new tests |
| 2 | *Done (PR #46).* Add conformance suites as parametrised tests over today's code (dir helper, op/himitsu stubs, vault-kv via `e2e-backend.sh`, age-git) | all pass except known gaps |
| 3 | *Done in part with steps 5 and 6: the root `Cargo.toml` is a workspace with members `crates/*`; the root package stays where it is (moving it to `crates/pazz` is left for when concurrent branches allow).* Workspace skeleton: root `[workspace]`, move crate to `crates/pazz` unchanged | CI green; coordinate with concurrent branches (large move) |
| 4 | *Done.* Replace ambient globals on the store path (`vault::current()`, backend `CACHE`, `envs::set`) with an explicit context: `ctx::Ctx` (vault, environment, backend and manifest cache, vault lock), built per command in `main` and per request in `pazz_broker::answer`; the broker's `ANSWER` lock is gone | full suite |
| 5 | *Done: `pazz_core::Store` and `Guarded` (names, only what was asked for, metadata hosts, capabilities, the per-request cache, agent write limits by caller); impls `store::AgeGit` and `backend::Helper`, which also covers the built-in Vault/OpenBao client (it speaks the same requests in-process, so no separate `VaultKv`). The broker's repeated write checks are gone (RT12).* `Store` trait in-tree; `AgeGit`, `Helper`, `VaultKv` impls; `Guarded` takes agent write rules from `backend.rs:400-446` | S*, `tests/backend.rs`, `tests/vaults.rs`, `tests/rollback.rs` |
| 6 | *Done in part: `crates/pazz-core` holds names, meta, masking, wire types (`Req`, `Resp`, `Placeholder`), the `Store` trait and `Guarded`, and the policy (`Caller`, the command table, the gate, the protected-environment check, reach, run floor). Since then the rules of envs, session and grants are in core too (`pazz_core::envs`: the protected list, the directory default, selecting an environment, the protected heir of a shared write; `pazz_core::session`: a session's scope, `--allow-protected`, allowed environments; `pazz_core::grants`: `Grant`, parsing, host checks, expiry, what applies to a project); the root crate reads the user config and the vault for them, asks the person and runs `pazz allow`. Still in the root crate: guard's text rules and hook. `Registry` went to `pazz-proxy` in step 7.* Extract `pazz-core` (names, meta, envs, session, grants, guard rules, masking, `Registry`, wire types, traits) | full suite |
| 7 | *Done: `crates/pazz-proxy` and `crates/pazz-pg`, the `Relay` trait (3.2), broker dispatch by `op()`; R6 now has unit tests on `Registry::issue_all`. Two crates, not one (open question 8).* Extract `pazz-proxy`, then `pazz-pg`; introduce `Relay`; broker dispatch by `op()` | R*, `e2e-postgres.sh` |
| 8 | *Done: `crates/pazz-store-helper` (the protocol v1 runner with its process rules and the built-in Vault/OpenBao client, as `Helper`) and `crates/pazz-store-age` (crypto, manifest, trust, the vault's git, `AgeGit` as a `Store`). `AgeGit` owns the manifest cache and vault lock that were on the context; it gets its key through a `Keys` trait the bin implements (local key, unlock agent, passphrase), so the crate never prompts. Sync, history and trust stay functions on `AgeGit`, not the trait. The unlock agent and autosync stay in the bin (8.2). `pazz-store-helper` depends on `pazz-proxy` for its HTTP client (open question 8). `fast-kdf` is forwarded to `pazz-store-age`; the bin keeps its own `release_builds_use_the_full_work_factor` test against the store it links.* Extract `pazz-store-helper`, then `pazz-store-age` | S*, `e2e-backend.sh`, `e2e-sync.sh`, `interop.rs` |
| 9 | *Done: `crates/pazz-broker` holds `Policy`, `answer` (and the deployment's `answer_fixed`), `release`, approvals with the quiet period and session allow-list, the socket server (`serve_connections`, request framing, peer uid, session binding, `peer.rs`), tunnel dispatch to the relays and the request log. It depends on core, proxy and pg only; what it needs from the bin is two traits: `Host` (open a request's vault, a directory's scope, the deployment still valid, `pazz.toml` reviewed, the value and approval dialogs, grants) and `Vault` (one request's reads and writes, as the CLI does them). The bin implements both (`broker::Cli`, `Ctx`). *Since narrowed: `Vault` has 11 methods, not 15 (listing and reading values go through `Vault::guarded`, the shared-write and protected checks through `pazz_core::envs` on `Vault::protected`, one `write` for a given and a typed value), and `Host` lost `check_grants` to `pazz_core::grants::parse_all`.* Pure helpers both sides use moved to core (`env_name`, `select`, `dialog_text`, `random_value`, `check_meta`, `Meta::warnings`/`describe`/`matches`). `pazz broker`'s start-up, the client, `pazz container`/`pazz relay` and the deployment sidecar stay in the bin: they are transports and launchers that call into the crate. No protocol change.* Extract `pazz-broker` | `tests/broker.rs`, `tests/audit.rs` |
| 10 | *Done: `pazz_core::agent` (`Agent`, `Sandbox`, `Plan`, `Finding`, `check_args`), `crates/pazz-agent-claude` and `crates/pazz-agent-codex` (each the adapter and its native sandbox, as 8.1 says: one config per agent), `crates/pazz-sandbox-container` (engine, mounts, exec pipe, relay, Windows' agent container). Policy stays in core and bin: what goes into the plan, refusing flags and project settings, asking. Golden files in each agent crate pin the rendered Claude Code settings and Codex overrides byte for byte against what the bin produced before the move. Differences from the traits drafted in 2.2 and 4.2 are noted there.* `Agent` + `Sandbox` traits in `launch.rs`; then `pazz-agent-claude`, `pazz-agent-codex`, `pazz-sandbox-container` | X*, A*, `e2e-agents.sh`, `e2e-container.sh/.ps1` |
| 11 | *Done: `Backend.sha256`, recorded by `vault add`, checked before every run of a helper, renewed by `vault pin` (6.2); a configuration without a pin is refused, not pinned silently. `hello.kind` absent or `store` accepted, any other refused (1.3).* Helper `sha256` pinning; `hello.kind` accepted | S20, docs/backends.md update |

Steps 7–9 are independent of 10 once 6 lands.

---

## 9. Deliberately not done (YAGNI)

| Tempting | Why not now |
|---|---|
| Out-of-process sandbox protocol (for nono) | nono needs only `pazz broker` + one allowed socket; no adapter code exists or is needed |
| Out-of-process relay/injector protocol | hands values to a plugin; 0 third-party relays exist |
| Out-of-process / declarative agent adapters | two agents, both in-tree; any other agent works via `PAZZ_BROKER` |
| Persistent helper (many requests per process) | no measured need; see open question on rate limits |
| Structured error codes in protocol | stderr line + exit code covers every current case |
| Dynamic library plugins | breaks the audit boundary |
| `[plugins]` config section, plugin registry, `PATH` discovery | one config key (`backend`) covers the only out-of-process seam |
| Per-project sandbox override | no second sandbox per platform × agent to choose between |
| Separate `pazz-sandbox-claude` / `pazz-agent-claude` | one settings file |
| Exporter seam for `push github` | one target |
| Issuer messages | no issuer yet (5) |
| Signed third-party helpers / allow-lists | hash pin first; revisit with real third-party helpers |
| Env injection as a seam | one implementation; it is core policy (masking) |

## 10. Open questions

1. *Fixed (PR #39): invalid hosts or reach from a store fail closed.* **Store hosts are not re-validated today.** `hosts`/`reach` from a backend flow into Claude's `allowedDomains`/`injectHosts` (`src/launch.rs:541-555,616`) without the `pazz tag` check (`src/ops.rs:150`). A store writer can already redirect a key (documented), but `*` or a bare TLD in `reach` would open the network. Fix in step 1: invalid → fail closed?
2. *Fixed (PR #39): it was a bug.* **vault-kv drops `reach`** (`crates/pazz-store-helper/src/lib.rs:460`, `META` had 5 of 6 fields). Confirm it's a bug, not a 512-byte budget decision.
3. ~~Linux + Claude Code only warns~~ Decided (2026-12-01): keep the warning. Nothing is released less safely; the broker is just unreachable, and refusing would push users to plain `claude`. "Refuse rather than degrade" applies when a protection would be lost, not when a feature is.
4. **Hash pinning vs interpreters.** Pinning `pazz-backend-1password` doesn't pin `python3` or `op`. Pin the resolved interpreter path too, or accept and document? Also: should brew/contrib upgrades re-prompt every time (friction) — maybe ship known hashes for T1 helpers in the release?
5. **Persistent helpers.** Himitsu's 120 req/min limit and 1Password's per-process prompts may push for a long-lived helper per broker. If adopted: `hello.persistent:true`, newline-delimited requests, same limits per request. Wait for a measured problem?
6. **Where does `AGENT_DOC` live** once `Agent` exists — one core text (current) or per-agent? Today the text is identical for both. *Step 10 kept one text: the bin passes it in `Plan::instructions` and to `Agent::brokered`.*
7. **`Caps.history`**: agents may overwrite in a git vault but not in a store. Is "has history" the right predicate, or should overwrite be refused for agents everywhere for uniformity?
8. *Decided (step 7): two crates. `pazz-pg` uses only `tcp_connect`, `Registry`, `Pool` and `Relay` from `pazz-proxy`; everything else in it (startup parsing, SCRAM, its own TLS policy per `sslmode`) is its own, so one crate would join two protocols that share nothing else. The local port's first-byte sniff names the `pg` op, which is wire, not code.* **Crate count.** `pazz-proxy` + `pazz-pg` could be one `pazz-relay` crate; `pazz-store-helper` pulls `pazz-proxy` only for the HTTP client used by vault-kv. Split HTTP client into core-free `pazz-http`, or accept the edge?
9. ~~**Global state (step 4)**: before or after the workspace move?~~ Done before it: `ctx::Ctx`.
10. **Deployments and backend vaults.** Deployments are age-only (`#35`). Should the `Store` trait be usable by the sidecar, or does deploy stay explicitly `AgeGit`?
