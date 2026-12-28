# Plugin protocol

Status: normative. Describes the plugin seams as the code on `main` implements them; where this document and the code disagree, that is a bug in one of them.

Key words MUST, MUST NOT, SHOULD as in RFC 2119. Code is cited as `crate::module::item`; the root package (the `pazz` binary, `src/`) is cited as `root module::item`.

- [Principles](#principles)
- [Seams at a glance](#seams-at-a-glance)
- [1. Stores](#1-stores)
- [2. Sandboxes](#2-sandboxes)
- [3. Injectors](#3-injectors)
- [4. Agents](#4-agents)
- [5. Issuers (reserved)](#5-issuers-reserved)
- [6. Discovery, pinning, selection](#6-discovery-pinning-selection)
- [7. Trust tiers and conformance](#7-trust-tiers-and-conformance)
- [8. Workspace](#8-workspace)
- [9. Deliberately not done (YAGNI)](#9-deliberately-not-done-yagni)
- [10. Open questions](#10-open-questions)

## Principles

1. **Core owns policy.** Deny by default, agents never get values, protected environments, scope from directory, approvals, audit (broker log). A plugin MUST NOT be asked a policy question ("may this caller have X?").
2. **Plugins answer narrow questions**: "what names exist", "give these values", "render this boundary", "relay this connection". Every answer is input the core validates.
3. **Fail closed.** A plugin that errors, times out, answers malformed, or answers something not asked for stops the operation. It never degrades to "no metadata", "no sandbox", "release as plain env".
4. **A seam exists only where 2+ implementations exist.** Everything else is plain code in its crate.
5. **Zero config.** `pazz claude` picks everything itself and refuses with a fix-it message when it can't hold the line.

## Seams at a glance

| Seam | Implementations | Trait (in-process) | Out-of-process protocol |
|---|---|---|---|
| Store | age-git, Vault/OpenBao KV v2 (built-in), helpers: 1Password, Himitsu, dir | `pazz_core::store::Store` | **yes**: store protocol v1 (1.3) |
| Sandbox | Claude Code native, Codex native | `pazz_core::agent::Sandbox` | no |
| Injector (placeholder relay) | pazz HTTP gateway, pazz Postgres login; plus Claude Code's own proxy as a sandbox capability | `pazz_proxy::Relay` + `Sandbox::native_credentials` | no (would hand values to a plugin) |
| Agent | claude, codex; generic = any agent with `PAZZ_BROKER` | `pazz_core::agent::Agent` | no |
| Issuer | none | reserved | reserved |

Not seams (one implementation): env injection and output masking (`pazz run`), the unlock agent, manifest and signing, deployments, `push github`, the Windows agent container (2.1).

---

## 1. Stores

### 1.1 Inventory

| Part | Where | Notes |
|---|---|---|
| age-git (default) | `pazz_store_age::AgeGit` (`impl Store for &AgeGit`), modules `crypto`, `manifest`, `trust`, `git` | values are bytes; signed manifest, trust pin, history, sync. Gets its key through `pazz_store_age::Keys`, implemented by root `store::VaultKeys` (local key, unlock agent, passphrase), so the crate never prompts |
| Picking the store | root `store::guarded` | `Helper` when the vault has a `backend`, else `AgeGit`; always wrapped in `Guarded` |
| Helper runner | `pazz_store_helper::call_with` | one process per request; process group (Unix) or job object (Windows) |
| Handshake | `pazz_store_helper::hello` → `pazz_core::store::Caps` | |
| Helper as a `Store` | `pazz_store_helper::Helper` | also covers the built-in Vault/OpenBao client, which answers the same requests in-process (`vault_kv::handle`) |
| Guard layer | `pazz_core::store::Guarded`, `Cache` | 1.2 |
| Host check on store metadata | `pazz_core::check_hosts` (called by `Guarded::meta`, `prefetch_meta`) | same rule as `pazz tag --host/--reach` (`pazz_core::check_host`) |
| Helpers | `contrib/backends/pazz-backend-{1password,himitsu,dir}` | Python, stdlib only |
| Config | root `vault::VaultCfg.backend: Option<pazz_store_helper::Backend>` | `command = "vault"` means built-in |
| Path resolution | `pazz_store_helper::resolve_command` | at `vault add` only |
| Hash pin | `pazz_store_helper::sha256`, `Backend.sha256`; `vault add`/`vault pin` in root `admin::vaults::vault_cmd` | 6.2 |
| Helper environment | `pazz_store_helper::BASE_ENV`, `Backend.env`; root `admin::vaults::helper_env` | 1.4 |
| Sandbox denies | `pazz_store_helper::private`, used by root `launch::private_paths` and `launch::run` | |
| Git-only commands on a backend vault | root `store::refuse` | `init`, `sync`, `history`, `trust`, `git`, `deploy` refuse |

### 1.2 Trait

```rust
// pazz_core::store
#[derive(Deserialize, Default, Clone)]
pub struct Caps {
    #[serde(default)] pub write: bool,
    #[serde(default)] pub meta: bool,
    /// pazz's own git vault only; never read from a helper's answer
    #[serde(skip)]    pub history: bool,
    /// read afresh instead of cached per request: pazz's own git vault only; never from a helper
    #[serde(skip)]    pub uncached: bool,
    /// as the store gives them; `~/` is the user's home
    #[serde(default)] pub private_paths: Vec<String>,
    #[serde(default)] pub private_env: Vec<String>,
    /// further variables the helper reads (`NAME_*` for a prefix); pinned with the helper
    #[serde(default)] pub env: Vec<String>,
}

pub trait Store {
    fn caps(&self) -> Result<Caps>;
    /// Raw names; `Guarded` validates, sorts and dedups them.
    fn list(&self) -> Result<Vec<String>>;
    /// Missing names are absent from the map.
    fn get(&self, names: &[Name]) -> Result<BTreeMap<Name, Zeroizing<Vec<u8>>>>;
    fn put(&self, name: &Name, value: &[u8]) -> Result<()>;
    fn delete(&self, name: &Name) -> Result<()>;
    /// Absent = no metadata. Present but unparsable = error (never "empty").
    fn meta_get(&self, names: &[Name]) -> Result<BTreeMap<Name, Meta>>;
    fn meta_put(&self, name: &Name, meta: &Meta) -> Result<()>;
}

pub struct Guarded<'a, S> { store: S, caller: Caller, cache: &'a Mutex<Cache> }

impl<'a, S: Store> Guarded<'a, S> {
    pub fn new(store: S, caller: Caller, cache: &'a Mutex<Cache>) -> Self;
    pub fn caps(&self) -> Result<Caps>;
    pub fn names(&self) -> Result<Vec<String>>;
    pub fn taken(&self, name: &str) -> Result<bool>;
    pub fn prefetch(&self, names: &[&str]) -> Result<()>;
    pub fn prefetch_meta(&self, names: &[&str]) -> Result<()>;
    pub fn readable(&self, name: &str) -> Result<bool>;
    pub fn get(&self, name: &str) -> Result<Zeroizing<Vec<u8>>>;
    pub fn text(&self, name: &str) -> Result<Option<Zeroizing<String>>>;
    pub fn meta(&self, name: &str) -> Result<Meta>;
    pub fn may_delete(&self) -> Result<()>;
    pub fn put(&self, name: &str, value: &[u8]) -> Result<()>;
    pub fn delete(&self, name: &str) -> Result<()>;
    pub fn meta_put(&self, name: &str, meta: &Meta) -> Result<()>;
}
```

`Name` (`pazz_core::Name`) is constructible only through `Name::new`, which applies `check_name`.

Every read and write goes through `Guarded`. It owns:

- **Names**: `names` drops anything `Name::new` rejects, sorts and dedups. `taken` is case-insensitive.
- **Only what was asked for**: values and metadata are taken from the store's answer by the names requested; anything else in the answer is dropped.
- **Metadata hosts**: `hosts` and `reach` from the store pass `check_hosts` or the read fails.
- **Capabilities**: `put`, `delete`, `meta_put` refuse on `write: false` ("this vault's backend is read-only; change values in the store itself"); `meta_put` also refuses on `meta: false`; `meta` returns empty metadata on `meta: false`.
- **Agent write limits**: when the caller is an agent and `caps.history` is false, `put` refuses if the name is `taken` (no replace, in any case), and `delete` refuses outright. The caller comes from the context, so the limits hold for brokered callers too.
- **Cache**: answers are kept in `Cache` for the rest of one command or broker request, unless the store's `caps.uncached` is set, which only pazz's own vault sets (never a helper): it is read from disk each time, as a sync or re-sign changes it outside this layer.

Git-only operations (sync, history, trust, deploy, fingerprint) are functions on `AgeGit` in `pazz-store-age` and the root crate, not trait methods; the CLI refuses them on a backend vault with root `store::refuse`. The trait MUST NOT grow them: only one implementation has them.

### 1.3 Out-of-process: store protocol v1

User-facing description: [backends.md#writing-a-helper](../backends.md#writing-a-helper). Existing helpers MUST keep working unchanged.

**Process contract** (`pazz_store_helper::call_with`):

| Rule | Value |
|---|---|
| Invocation | absolute path from config, `args` from config; a non-absolute `command` is refused, never looked up on `PATH` at call time |
| Pin | the file's sha256 MUST equal `Backend.sha256` before each run; a mismatch or a missing pin is refused (6.2) |
| Environment | the invoking process's environment minus every `PAZZ_*` variable and every agent marker (`GENERIC_MARKERS` and each adapter's `session_markers`, from `agents::markers`), plus `PAZZ_BACKEND_PROTOCOL=1`. Not an allow-list: signing in is the helper's job and may use any variable (`OP_*`, a cloud's workload identity). In a broker (`pazz broker`, a session's broker, `pazz container`), `pazz_broker::trust_path_only` first trims the process's `PATH` to absolute, existing entries outside the directories it serves, so a helper's `#!/usr/bin/env python3` can't resolve into the project |
| Working directory | the user's home directory, whatever the invoking process's |
| Windows, non-`.exe` | run through `py.exe` by absolute path: `%SystemRoot%\py.exe`, else `%LOCALAPPDATA%\Programs\Python\Launcher\py.exe`; never from `PATH` |
| Requests per process | exactly one |
| stdin | one JSON object + `\n`, then closed |
| stdout | one JSON object; read up to 64 MiB (more is cut off, so the answer fails to parse) |
| stderr | read up to 64 KiB; on failure its last line, passed through `pazz_core::clean`, goes to pazz's stderr (the human, or the broker log), **never** into a response to an agent. Discarded on success |
| Deadline | 120 s, then the whole group is killed and the request fails |
| Leftover children | once the helper exits, 2 s for its output to close, then the group is killed |
| Failure | non-zero exit, stdout not JSON, or a required field missing (`paths` in `list`, `values` in `get`, `version` in `hello`); in `pazz_store_helper::private`, a `private_paths` entry that isn't absolute |

**Messages** (`?` = optional; unknown fields MUST be ignored by both sides):

```text
hello      → {op:"hello"}
           ← {version:1, write?:bool=false, meta?:bool=false,
              private_paths?:[string], private_env?:[string],
              env?:[string],                        # what it reads beyond the base list
              kind?:"store"}                        # absent or "store"; anything else refused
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

`private_paths` entries starting with `~/` are expanded to the user's home; an entry that is not absolute after that is an error naming it (`pazz_store_helper::private`), so a path pazz can't place is never left readable in a session.

Versioning:

- `version` stays `1` while changes are additive and optional. A breaking change bumps it to `2`; pazz then sends `PAZZ_BACKEND_PROTOCOL=2` only to helpers whose `hello` said `version:2`, and keeps speaking 1 to the rest. Today any `version` other than `1` is refused: "the backend speaks protocol N, pazz speaks 1".
- `kind` reserves the envelope for other plugin kinds (`issuer`, 5). Absent or `"store"` is accepted; anything else, including a non-string, is refused: "the backend is a … plugin, not a store".

### 1.4 MUST NOT

| A store plugin MUST NOT be given | Why |
|---|---|
| the age identity, unlock socket, other vaults' config | not its vault |
| caller identity, agent/human flag, cwd, argv, scope, environment allow-list, protected-env list | policy is core's; a store that knows "this is an agent" could be built to treat it differently |
| values of other vaults or other names than requested | |

No request carries any of these. `call_with` runs the helper in the home directory (1.3) with an allow-listed environment: the base list (`BASE_ENV`: `PATH`, `HOME`, user and locale, `TMPDIR`, `TERM`, `XDG_*`, proxies, CA certificate files, Windows' own variables) and the vault's pinned `Backend.env`, never a `PAZZ_*` variable or an agent marker even when a pattern names it. `Backend.env` is set by `vault add` and `vault pin`: the helper's `hello` `env` and `private_env`, asked with the base list only, plus what the person adds with `--pass-env`. Names match exactly, or by prefix with a trailing `*`; on Windows case is ignored.

| A store plugin MUST NOT be able to | Enforced by |
|---|---|
| expose a name outside pazz's grammar | `Guarded::names` |
| inject values or metadata for names not requested | `Helper::get`/`meta_get` read only the asked names; `Guarded::prefetch_values`/`prefetch_meta` keep only those |
| make a tagged secret look untagged | `Helper::meta_get` fails on malformed metadata; `Guarded::prefetch_meta` fails if `meta-get` fails |
| set an arbitrary host or reach (e.g. `*`, a bare TLD) | `pazz_core::check_hosts` on every metadata read |
| widen a sandbox | `private_paths`/`private_env` only add denies |
| reach an agent | runs outside the sandbox, in the CLI or broker process; `vault add` and `vault pin` are human-only |
| put its own words in an agent's answer | stderr goes to pazz's stderr only; the error returned is a fixed message |

Accepted trust ([backends.md#what-changes-in-the-security-model](../backends.md#what-changes-in-the-security-model)): the store is trusted for values and metadata integrity, including which (valid) host a tagged key is sent to.

### 1.5 Failure semantics

| Failure | Result |
|---|---|
| `hello` fails, wrong version or kind, helper not pinned or changed | every command on that vault errors; `pazz claude`/`codex` refuse to start if **any** configured vault's helper fails, since its private paths are unknown (`launch::private_paths`) |
| `list` fails | error, never "empty vault" |
| `get` fails | operation stops; no partial release |
| `meta-get` fails or malformed | release, tag and write-back stop |
| `put`/`delete`/`meta-put` on `write:false` | refused: "change values in the store itself" |
| `meta-put` on `meta:false` | `pazz tag` fails; placeholders unavailable for that vault |
| `pazz tag --reach` on any backend vault | refused ("this vault's backend keeps no reach hosts", root `ops::tag`); `reach` a store already keeps is still read |
| timeout | group killed, error |

---

## 2. Sandboxes

### 2.1 Inventory

| Implementation | Where | Selected when |
|---|---|---|
| Claude Code native (settings JSON) | `impl Sandbox for pazz_agents::claude::Claude` (`id` `claude-native`) | `pazz claude` on macOS/Linux |
| Codex native (`-c` overrides) | `impl Sandbox for pazz_agents::codex::Codex` (`id` `codex-native`) | `pazz codex` on macOS/Linux |
| Windows agent container | `pazz_sandbox_container::agent` (`image`, `Container`), engine `pazz_sandbox_container::engine_from(["podman","docker"])`; root `agent_container::run`, `agent_container::check_project` | `pazz claude`/`codex` on Windows |
| External boundary, broker only | `pazz broker`, `pazz container` (`pazz_sandbox_container::serve`), `pazz relay` (`pazz_sandbox_container::relay`); inside: root `launch::run_brokered` | nono, dev containers, a separate OS user: the boundary is someone else's; pazz serves one socket |

The container does not implement `Sandbox`: it takes no plan, mounts only the project and runs `pazz <agent>` inside, which ends in `run_brokered`. Its own check (the project must not contain the home folder, pazz's config or a vault's store) is root `agent_container::check_project`. A conversation resumed by id that only the host has is copied into the home volume first (`agent_container::bring_conversation`): this project's, and only the one named. nono has no code in pazz: it is the external-boundary case.

Sandbox-independent inputs the root computes in `launch::run`: private paths (`launch::private_paths`), git paths (`launch::git_paths`), the broker (`launch::start_broker`), grants (`pazz_core::grants`, root `grants::for_project`), hosted secrets (`launch::hosted_secrets`), session cleanup (`launch::Session`'s `Drop`).

### 2.2 Trait

The core computes one `Plan`; a sandbox only renders it and reports what it finds in the project.

```rust
// pazz_core::agent
pub struct Held { pub var: String, pub value: Zeroizing<String>, pub hosts: Vec<String> }

pub struct Plan<'a> {
    pub project: &'a Path,
    pub deny: &'a [PathBuf],                  // every vault's store, pazz's config, unlock sockets, store private_paths
    pub readonly: &'a [PathBuf],              // what git runs outside the session (.git hooks, config)
    pub broker_socket: &'a Path,              // the only pazz path reachable; its directory not writable
    pub env: Option<&'a str>,                 // the session's default environment (PAZZ_ENV)
    pub held: &'a [Held],                     // empty unless the sandbox has native credentials
    pub allowed_domains: Option<&'a [String]>,// None: network left as the sandbox has it
    pub local_binding: bool,                  // tagged database, or a local-ports grant
    pub tls_compat: bool,                     // tls-compat grant
    pub instructions: &'a str,                // root guard::agent_doc
    pub hook_command: &'a str,                // `pazz hook`
    pub config_file: &'a Path,                // where the root writes the sandbox's config
}

pub struct Launch { pub command: Command, pub config: Option<Vec<u8>> }

pub struct NativeCredentials { pub min_version: (u32, u32, u32) }

pub enum Finding {
    Opens { file: PathBuf, why: &'static str },                      // refused
    Allows { file: PathBuf, paths: Vec<PathBuf> },                   // refused if a path meets `deny`
    Runs { file: PathBuf, keys: Vec<String>, env: Vec<String> },     // asked
    Widens { file: PathBuf, keys: Vec<String> },                     // asked
    RunsOrWidens { file: PathBuf, keys: Vec<String> },               // asked
}

pub trait Sandbox: Sync {
    fn id(&self) -> &'static str;
    /// Each config file the agent would load for `project`, in the agent's order; first error ends the walk.
    fn check_project(&self, project: &Path, found: &mut dyn FnMut(Finding) -> Result<()>) -> Result<()>;
    fn native_credentials(&self) -> Option<NativeCredentials>;
    /// Renders allowed domains, local binding and weaker isolation, so `pazz allow` grants apply
    fn takes_grants(&self) -> bool;
    /// What the person should know before it starts, on this platform
    fn note(&self) -> Option<&'static str>;
    fn launch(&self, plan: &Plan, args: &[String]) -> Result<Launch>;
    fn probe(&self, plan: &Plan) -> Result<Option<Command>>;
}
```

How the root uses it (`launch::run`, generic over `T: Agent + Sandbox`, so each native sandbox comes with its own agent):

- `check_project` findings go to root `launch::check_config`, which refuses or asks on the terminal. No sandbox decides.
- `probe`, when a sandbox has one, runs before every launch with the same `Plan`; anything but exit 0 refuses the session.
- `launch` returns the command and optional config bytes; the root writes the config privately at `Plan::config_file`, sets `PAZZ_AGENT=1`, removes every backend's `private_env` from the command's environment, and `launch::Session` removes the file and stops the broker when the session ends.
- `PAZZ_BROKER` is rendered from `broker_socket`; `PAZZ_ENV` from `env`.
- `native_credentials` is `Some` only for `claude-native` (`min_version` = `pazz_agents::claude::MASKING`, 2.1.224). `takes_grants` is true only for `claude-native`. `note` is Claude Code's Linux socket warning.

### 2.3 MUST / MUST NOT

- A sandbox MUST deny read and write of every `plan.deny` path, deny write of `plan.readonly` and the broker socket's directory, and allow exactly one pazz socket.
- A sandbox MUST fail rather than run unsandboxed. `claude-native` renders `sandbox.enabled: true`, `failIfUnavailable: true`, `allowUnsandboxedCommands: false`. `codex-native` renders a named permission profile (`default_permissions="pazz"`). Codex has no counterpart to `failIfUnavailable` (checked in 0.159), so before every launch pazz runs a test command with `codex sandbox` under the same overrides and starts Codex only if the sandbox started and kept the command from reading a denied path. That shows the sandbox works on this machine at launch; whether Codex later runs one command without it stays Codex's behaviour. A sandbox whose agent can't refuse by itself MUST provide such a probe (`Sandbox::probe`); the core runs it and refuses the session when it doesn't exit 0.
- A sandbox MUST NOT receive values, except `plan.held` for native credentials; `claude-native` puts them in Claude Code's own process environment, outside its command sandbox.
- A sandbox MUST NOT decide scope, environments, approvals or which secrets are held; it gets the `Plan`.
- Project files MUST NOT widen a sandbox without a terminal prompt (`check_project` → `check_config`).

### 2.4 Failure semantics

| Failure | Result |
|---|---|
| agent binary missing | error: "could not start … (is it installed and on PATH?)"; session cleaned up |
| agent too old for held secrets | refuse: "… or newer is needed …; update (`claude update`)" |
| container engine missing (Windows) | none answers: `podman machine start` if podman is installed (`agent_container::start_podman_machine`); still none: refuse: install podman or docker, or set `PAZZ_CONTAINER_ENGINE` |
| agent is a Windows program under WSL | refuse: install the Linux build |
| project config opens the boundary, or allows a denied path | refuse |
| project config runs code or widens, human says no | refuse |
| unsafe agent flags (claude: `--dangerously-*`, `--settings`, `--setting-sources`, `--permission-mode bypassPermissions`, `--add-dir`; codex: `--yolo`, `--dangerously-*`, `-s`/`--sandbox`, `-p`/`--profile`, `--add-dir`, `-C`/`--cd`, `-c` on sandbox, permissions, environment, hook or profile (`profile`, `profiles.*`) keys) | refuse (`pazz_core::agent::check_args`) |
| broker didn't start | refuse (`launch::start_broker`) |
| any error after unlock | vault locked again if this session unlocked it (root `container::Relock`) |

---

## 3. Injectors

### 3.1 Inventory

| Mechanism | Where | Value location |
|---|---|---|
| Env + masking (`pazz run`) | root `runner::run_with_secrets`, `runner::exec`; `pazz_core::mask_needles`, `pazz_core::Masker` | in the command's env, output masked. **Core, not a seam** |
| HTTP placeholder via Claude Code's proxy | root `launch::hosted_secrets` → `Plan::held`; rendered as `credentials.envVars` / `awsPairs` by `pazz_agents::claude`; the broker withholds held names (`pazz_broker::release`) | Claude Code's process, outside its command sandbox |
| HTTP placeholder via pazz gateway | `pazz_proxy::Http` (`Relay`), broker side `pazz_proxy::gateway::serve` with `EchoMask`, `pazz run`'s port `pazz_proxy::listen` | broker |
| Postgres placeholder login | `pazz_pg::Postgres` (`Relay`), SCRAM and TLS per `sslmode`, `pazz_pg::is_url` | broker |
| Dispatch | `pazz_broker::RELAYS` (`[Postgres, Http]`): a tunnel request goes to the relay whose `op()` it names; `pazz_broker::relay_of` picks a placeholder's relay by `pg_database` | |

Which mechanism carries a secret is decided by the core in `pazz_broker::release`.

### 3.2 Trait

```rust
// pazz_core::wire
pub struct Placeholder { pub var: String, pub token: String, pub host: String, pub pg_database: Option<String> }

// pazz_proxy
pub type Owner = (u32, Option<i32>);          // uid, and pid where the kernel names it, of the `pazz run`

pub struct Pool { /* bounded slots */ }
impl Pool { pub const fn new(max: usize) -> Pool; }

pub trait Relay: Send + Sync {
    /// The broker request op that opens one of its tunnels ("proxy" | "pg").
    fn op(&self) -> &'static str;
    /// Whether this relay carries the value; the broker asks each in turn, HTTP last.
    fn claims(&self, value: &str) -> bool;
    /// The host the value itself names, if any: the broker refuses a tag that disagrees.
    fn value_host(&self, value: &str) -> Result<Option<String>>;
    /// What the command side needs besides the token (Postgres: the database name).
    fn extra(&self, value: &str) -> Result<Option<String>>;
    /// The broker's slots for its tunnels.
    fn pool(&self) -> &'static Pool;
    /// Broker side of one tunnel: find the value by token for this run, talk to its host only.
    #[cfg(unix)]
    fn serve(&self, conn: UnixStream, reg: &Registry, owner: Owner) -> Result<()>;
    /// The command's environment for one placeholder, given `pazz run`'s local port.
    fn command_env(&self, p: &Placeholder, port: u16) -> Vec<(String, Zeroizing<String>)>;
}

/// Token -> (value, host, relay op, owning run).
pub struct Registry(/* Mutex<HashMap<String, Issued>> */);
impl Registry {
    pub fn issue(&self, var: &str, value: Zeroizing<String>, host: &str, relay: &dyn Relay) -> Result<Placeholder>;
    pub fn issue_all(&self, items: Vec<(String, Zeroizing<String>, String, &dyn Relay)>) -> Result<Vec<Placeholder>>;
    pub fn bind(&self, tokens: &[String], owner: Owner);
    pub fn lookup(&self, token: &str, owner: Owner) -> Option<(Zeroizing<String>, String)>;
    pub fn revoke(&self, tokens: &[String]);
}
```

`Registry` lives in `pazz-proxy`, not core: it holds values and needs randomness, and core has neither. `Placeholder.pg_database` is the broker wire field that carries `extra()`. Pools: HTTP 64, Postgres 32, `pazz run`'s local port 256. A token is `pazz_` + 32 random bytes in hex, unusable until `bind` ties it to the `Owner` that asked; at most 10,000 tokens are live per broker.

Core order in `pazz_broker::release`: read all metadata first (`prefetch_meta`) → for each tagged secret: held by the native proxy? withhold (a Postgres URL still goes to the relay; a tagged secret outside what the proxy holds is refused) → `AWS_*` with placeholders? refuse → only wildcard hosts? refuse → first relay that `claims` the value → `value_host` ≠ the first exact tagged host? refuse → once every check passed, `Registry::issue_all` (revokes all on any failure).

### 3.3 MUST / MUST NOT

- A relay MUST connect only to the token's host, verify TLS against Mozilla roots (Postgres: per `sslmode`, as libpq does), and mask echoes of the value in responses (HTTP: `EchoMask`).
- A relay MUST NOT be out-of-process or third-party: it holds values by design. No relay protocol is defined.
- A relay MUST NOT read a store, choose which secrets become placeholders, or fall back to releasing a value when it can't relay.
- Tokens MUST be random (≥128 bit; 256 today), bound to one host and one run, and revoked when that `pazz run` ends.

### 3.4 Failure semantics

| Failure | Result |
|---|---|
| no relay claims a tagged value | refuse release (not plain env); cannot happen today, `Http` claims everything |
| wildcard-only tag | refuse |
| tagged AWS key outside Claude Code | refuse |
| Claude Code older than `MASKING` with held secrets | refuse (`launch::run`) |
| issuing token N fails | tokens 1..N-1 revoked |
| pool full | refused with code `busy`; the agent retries |

---

## 4. Agents

### 4.1 Inventory

| Concern | claude | codex | Where |
|---|---|---|---|
| program, subcommand | `claude` | `codex`, `-c` after a subcommand | `Agent::program`; `pazz_agents::codex` `command` |
| session markers | `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT` | `CODEX_SANDBOX`, `CODEX_SANDBOX_NETWORK_DISABLED` | `Agent::session_markers`; core keeps `pazz_core::policy::GENERIC_MARKERS` (`AI_AGENT`, `PAZZ_AGENT`); root `agents::markers` is the union |
| instructions | `--append-system-prompt` | `developer_instructions` | rendered by `Sandbox::launch` and `Agent::brokered`; text root `guard::agent_doc` |
| hooks | settings `hooks` | `-c hooks.*` | same; one handler root `guard::hook` (same JSON shape for both) |
| unsafe flags | yes | yes | `Agent::refused_flags`, `refused_value`; `pazz_core::agent::check_args` |
| project config that widens | `.claude/settings*.json` and parents | `.codex/config.toml` | `Sandbox::check_project` |
| transcripts (`pazz scan`) | `~/.claude/projects` | `~/.codex/sessions` | `Agent::transcript_dirs`; root `scan::scan` |
| resume | conversation pinned to an id | none | `Agent::pin`, `one_shot`, `resume_args`, `saved` |
| generic | any agent with `PAZZ_BROKER` set: no adapter | | `pazz broker` |

Adapters are listed in root `agents::ALL`.

### 4.2 Trait

```rust
// pazz_core::agent
pub struct Conversation { pub rest: Vec<String>, pub id: Option<String> }

pub trait Agent: Sync {
    fn name(&self) -> &'static str;                          // "claude" | "codex"
    fn product(&self) -> &'static str;                       // "Claude Code", for messages
    fn program(&self) -> &'static str;
    /// Hints only: an agent can unset them
    fn session_markers(&self) -> &'static [&'static str];
    /// Relative to the home folder
    fn transcript_dirs(&self) -> &'static [&'static str];
    /// Flags that replace or switch off the sandbox whatever their value
    fn refused_flags(&self) -> &'static [&'static str];
    /// Why `flag` with `value` would change the sandbox, if it would
    fn refused_value(&self, flag: &str, value: &str) -> Option<String>;
    /// First word of `--version` (default method)
    fn version(&self) -> Result<(u32, u32, u32)>;
    fn pin(&self, _args: &[String]) -> Option<(Vec<String>, Conversation)> { None }
    fn one_shot(&self, _args: &[String]) -> bool { false }
    fn resume_args(&self, c: &Conversation) -> Vec<String> { c.rest.clone() }
    fn saved(&self, _id: &str) -> bool { false }
    /// The id of the conversation `args` ask to resume, when they name one
    fn resumed(&self, _args: &[String]) -> Option<String> { None }
    /// The file that holds conversation `id` of the project at `dir`, relative to the home folder where nothing moved it
    fn transcript(&self, _id: &str, _dir: &str) -> Option<String> { None }
    /// The same file on this machine, where the person may have moved the agent's folder
    fn local_transcript(&self, _id: &str, _dir: &str) -> Option<PathBuf> { None }
    /// Where the boundary is someone else's: the hook, the instructions and pazz's commands pre-approved
    fn brokered(&self, instructions: &str, hook_command: &str, config_file: &Path, args: &[String]) -> Result<Launch>;
}

pub fn check_args(agent: &dyn Agent, args: &[String]) -> Result<()>;
```

`check_args` parses `--flag=value`, `--flag value` and attached short values (`-sdanger-full-access`) as clap does, and refuses on `refused_flags` or a `refused_value`. Refusing is the core's: an adapter only says what a flag means.

Instructions and hook wiring are rendered by the agent's native sandbox (`Sandbox::launch`), because the format is that sandbox's config; behind an external boundary, by `Agent::brokered` (root `launch::run_brokered`). Both get the same `guard::agent_doc` text.

### 4.3 MUST / MUST NOT

- Session markers MUST be treated as hints; no boundary may depend on them (an agent can unset env).
- The hook MUST block when it can't parse its input (exit 2, root `guard::hook`).
- An adapter MUST NOT relax core checks (`guard::check_text`, protected environments) per agent.

---

## 5. Issuers (reserved)

Minting short-lived credentials (AWS STS, Vault dynamic DB creds) is a **later** seam. Reserved, nothing implemented:

- `hello.kind = "issuer"` and plugin kind `issuer` in config are reserved names; a store helper answering `kind:"issuer"` is refused today.
- Constraints already fixed: an issuer runs outside the sandbox like a store; core decides when to issue, for whom, and for how long; issued creds go through the same injectors; the issuer never learns caller identity.
- Do not design the messages until one real issuer is being built.

---

## 6. Discovery, pinning, selection

### 6.1 Discovery

- Stores: **explicit only.** `pazz vault add NAME --backend CMD --backend-arg …` (human-only). `CMD` may be a bare name, resolved on the absolute entries of `PATH` **once** at add time, then stored absolute and canonical (`pazz_store_helper::resolve_command`). No scanning for `pazz-backend-*`.
- Sandboxes, relays, agents: compiled in. No discovery.

### 6.2 Pinning

```toml
[vaults.team.backend]
command = "/opt/pazz/pazz-backend-1password"   # absolute
args    = ["map=acme/api=Engineering"]
sha256  = "9f2c…"                              # set by `vault add`, renewed by `vault pin`
env     = ["OP_*", "OP_SERVICE_ACCOUNT_TOKEN"]   # what the helper may read beyond the base list; same
```

- `vault add` MUST record the helper file's `sha256`. Before each spawn pazz MUST hash the file and refuse on mismatch: `backend helper /opt/pazz/pazz-backend-1password for vault team changed since it was pinned; review it, then run `pazz vault pin team``.
- `pazz vault pin NAME` (human-only) re-hashes the configured helper and records it; command and args are unchanged, so an upgrade never needs `vault rm` + `vault add`.
- A missing `sha256` is refused like a mismatch ("is not pinned"), with the same fix. Nothing is pinned silently, so no command, human or agent, pins a helper nobody looked at.
- `command = "vault"` (built-in) has no hash.
- The file is hashed, then run by path: a swap between the two isn't caught. The pin catches a change after review (an upgrade, a tampered install), not a race by a local writer who could already change the helper before `vault add`.
- The hash covers the helper file, not its interpreter (`#!/usr/bin/env python3`) or what it imports (open question 4).

### 6.3 Selection

| What | Selected by |
|---|---|
| Store | per vault (`[vaults.X]`), vault per directory (`[[bind]]`) or `--vault` |
| Sandbox | platform × agent (6.4); `PAZZ_CONTAINER_ENGINE` overrides the engine only |
| Relay | per secret, by value shape (`claims`) |
| Native proxy vs relay | core: Claude Code's proxy for HTTP and AWS secrets in `pazz claude`; else a relay |
| Agent | subcommand (`pazz claude` / `pazz codex`) |

No per-project sandbox choice and no `[plugins]` config section (9).

### 6.4 Auto-selection for `pazz claude` / `pazz codex`

| Condition | Selection | Refusal (fix-it) |
|---|---|---|
| `PAZZ_BROKER` set | none: boundary is outside; `run_brokered` (hook, instructions, pre-approved commands) | broker unreachable → "Is `pazz container` (or `pazz broker`) running on the host for this project?" |
| Windows | agent container, podman then docker | neither answers → start podman machine; still neither → install one / set `PAZZ_CONTAINER_ENGINE` |
| macOS/Linux, `claude` | `claude-native` | `claude` is a Windows program under WSL → install the Linux build |
| macOS/Linux, `codex` | `codex-native` | |
| any vault's `hello` fails | — | refuse: its private paths are unknown |
| hosted HTTP secrets, claude | Claude Code's proxy holds them | Claude Code < 2.1.224 → `claude update` |
| hosted HTTP secrets, codex | pazz gateway placeholders | |
| tagged Postgres URL | pg relay, `local_binding` on | URL host ≠ tag → refuse |
| tagged AWS pair | claude: re-signed by Claude Code's proxy | codex: refuse, untag |
| Linux, claude | `claude-native`, with a warning (`Sandbox::note`) | none, by decision: the session keeps its sandbox rules and placeholders, only `pazz run` may not reach the broker; refusing would push users to plain `claude` |

---

## 7. Trust tiers and conformance

### 7.1 Tiers

| Tier | What | Seams allowed | Requirements |
|---|---|---|---|
| T0 first-party, in-process | age-git, vault-kv, claude/codex native, Windows agent container, gateway, pg, agent adapters | all | in the audited workspace; covered by `docs/security-reviews.md` and `docs/AUDIT.md`; pass conformance |
| T1 first-party, out-of-process | `contrib/backends/*` | store only | same protocol and limits as T2; e2e against a stub in CI (`scripts/e2e-1password.sh`, `e2e-himitsu.sh`); stdlib only |
| T2 third-party | any helper | store only | hash-pinned; `vault add` says the helper sees every value of the vault; pass the store conformance suite (author-run) |

In-process plugins are T0 only; pazz MUST NOT load dynamic libraries. A T1/T2 helper is trusted with its own store's values and metadata, nothing else.

### 7.2 Conformance suites

The items below define conformance. Their tests are `tests/conformance_{store,sandbox,relay,agent}.rs` plus area and unit tests; [tests/CONFORMANCE.md](../../tests/CONFORMANCE.md) maps each id to its tests.

The store suite runs each check once per store pazz ships (`Kind` in `tests/conformance_store.rs`: age-git, the dir helper, the 1Password and Himitsu helpers against their stubs, the built-in Vault client against its stub): `cargo test --features fast-kdf --test conformance_store`. There is no switch to point it at another helper. A T2 author runs it from a pazz checkout by adding a `Kind` for their helper (how to start it and its store) to `Store::open` and the `conformance!` macro.

**Store** (protocol-level unless noted):

| # | Test |
|---|---|
| S1 | `hello` returns `version:1`; unknown fields ignored; wrong version or kind refused |
| S2 | put → list → get round trip; value with newline, Unicode, 64 KiB |
| S3 | `get` of a missing name omits it, doesn't fail |
| S4 | `get` batch of 500 names in one request |
| S5 | extra keys in `get` answer are dropped (core) |
| S6 | invalid names in `list` ignored (core) |
| S7 | one name ↔ one item: a name differing only in case is reported as taken |
| S8 | delete removes from `list` and `get` |
| S9 | meta round trip of **all six** `Meta` fields incl. `reach` |
| S10 | meta absent vs malformed: absent = default, malformed = error |
| S11 | `write:false` → put/delete/meta-put refused by core |
| S12 | `meta:false` → `pazz tag` fails, no placeholders |
| S13 | non-zero exit → error, never empty vault |
| S14 | non-JSON stdout → error |
| S15 | > 120 s → killed, children too |
| S16 | stderr containing a value never reaches a broker response |
| S17 | `private_paths`/`private_env` denied in a session |
| S18 | agent cannot delete, move, or overwrite (incl. other case) |
| S19 | invalid `hosts`/`reach` from the store refused (core) |
| S20 | helper path not absolute, hash mismatch, or no pin refused |

**Sandbox** (end to end with a fake agent binary; real sandboxes in `scripts/e2e-agents.sh`):

| # | Test |
|---|---|
| X1 | every vault store, config root, unlock socket dir unreadable from inside |
| X2 | unlock agent refuses sandboxed peer |
| X3 | broker socket reachable; socket dir not writable |
| X4 | `.git` and git-run paths not writable |
| X5 | store `private_paths`/`private_env` denied |
| X6 | unsafe flags/settings refused |
| X7 | project config widening asks first |
| X8 | sandbox unavailable → refuse, never unsandboxed |
| X9 | session end: broker, socket, settings gone; vault re-locked if it was locked |
| X10 | protected env never in session |
| X11 | network limited to allowed domains when secrets are held |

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

**Agent**:

| # | Test |
|---|---|
| A1 | hook blocks reading the vault / dumping env; unparsable input blocked |
| A2 | `UserPromptSubmit` with a pasted credential blocked |
| A3 | instructions delivered (append-system-prompt / developer_instructions), brokered sessions too |
| A4 | `pazz scan` reads the adapters' transcript dirs and marks found secrets exposed |
| A5 | session markers make value-revealing commands refuse |

---

## 8. Workspace

| Crate | Holds | Depends on (workspace) |
|---|---|---|
| `pazz-core` | names, `Meta`, masking, wire types (`Req`, `Resp`, `Placeholder`), policy (`Caller`, command table, envs, session, grants, reach), the `Store`/`Agent`/`Sandbox` traits, `Guarded`, `Plan` | none |
| `pazz-proxy` | `Relay`, `Registry`, `Pool`, `Http` and the gateway, `pazz run`'s local port | core, http |
| `pazz-http` | the HTTPS client | — |
| `pazz-pg` | `Postgres` relay | core, proxy |
| `pazz-store-helper` | store protocol v1 runner (`Helper`), the built-in Vault/OpenBao client | core, proxy (HTTPS client) |
| `pazz-store-age` | `AgeGit`: crypto, manifest, trust pin, the vault's git; `Keys` | core |
| `pazz-broker` | `Policy`, `answer`, `release`, approvals, the socket server, peer checks, relay dispatch, the request log; `Host`/`Vault` traits the root implements (`broker::Cli`, `Ctx`) | core, proxy, pg |
| `pazz-agents` | `claude::Claude`: `Agent` + `claude-native` `Sandbox`; `codex::Codex`: `Agent` + `codex-native` `Sandbox` | core |
| `pazz-sandbox-container` | engine, dev container mounts, the exec pipe (`serve`), `pazz relay`, the Windows agent container | core, broker |
| `pazz` (root, `src/`) | CLI, commands, selection, launch orchestration (`launch`), guard rules and hook, the unlock agent, autosync, deploy, `pazz run` | all of the above |

Each agent and its native sandbox share one crate: both render into one config (settings JSON, `-c` list). For how the pieces fit at run time see [architecture.md](../architecture.md).

History: the split was done in eleven steps, one PR each, from PR #39 (fixes to vault-kv metadata and store hosts) to PR #62 (envs, session and grant rules into core), with no behaviour change beyond the marked fixes. Golden files in each agent crate pin the rendered config against what the root produced before the move.

---

## 9. Deliberately not done (YAGNI)

| Tempting | Why not now |
|---|---|
| Out-of-process sandbox protocol (for nono) | nono needs only `pazz broker` + one allowed socket; no adapter code exists or is needed |
| Out-of-process relay/injector protocol | hands values to a plugin; 0 third-party relays exist |
| Out-of-process / declarative agent adapters | two agents, both in-tree; any other agent works via `PAZZ_BROKER` |
| Persistent helper (many requests per process) | no measured need (open question 5) |
| Structured error codes in store protocol v1 | a helper's stderr line + exit code covers every current case (the broker protocol has its own codes) |
| Dynamic library plugins | breaks the audit boundary |
| `[plugins]` config section, plugin registry, `PATH` discovery | one config key (`backend`) covers the only out-of-process seam |
| Per-project sandbox override | no second sandbox per platform × agent to choose between |
| Separate `pazz-sandbox-claude` / `pazz-agent-claude` | one settings file |
| `Sandbox` impl for the Windows agent container | it takes no plan: it runs `pazz <agent>` inside, which ends in `run_brokered` |
| Exporter seam for `push github` | one target |
| Issuer messages | no issuer yet (5) |
| Signed third-party helpers / allow-lists | hash pin first; revisit with real third-party helpers |
| Env injection as a seam | one implementation; it is core policy (masking) |

## 10. Open questions

Numbers are kept from the review; resolved ones (1 store hosts re-validated, 2 vault-kv dropped `reach`: a bug, fixed in PR #39; 3 Linux + Claude Code warns; 6 one `AGENT_DOC`; 8 two relay crates; 9 global state; 11 Codex probed before launch) are closed.

4. **Hash pinning vs interpreters.** Pinning `pazz-backend-1password` doesn't pin `python3` or `op`. Pin the resolved interpreter path too, or accept and document? Should brew/contrib upgrades re-prompt every time (friction), or should the release ship known hashes for T1 helpers?
5. **Persistent helpers.** Himitsu's 120 req/min limit and 1Password's per-process prompts may push for a long-lived helper per broker. If adopted: `hello.persistent:true`, newline-delimited requests, same limits per request. Wait for a measured problem?
7. **`Caps.history`**: agents may overwrite and delete in a git vault but not in a store. Is "has history" the right predicate, or should overwrite be refused for agents everywhere for uniformity?
10. **Deployments and backend vaults.** Deployments are age-only (#35). Should the deployment sidecar read through the `Store` trait, or does deploy stay explicitly `AgeGit`?
