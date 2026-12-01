# Broker protocol

Status: **pazz broker protocol v1, implemented.** Part 1 is the protocol, normative: what a client or another broker implementation must do. Part 2 records the unversioned protocol ("v0") as it was reviewed at `ddf0de0`, Part 3 the changes that review proposed and what became of each. Part 4 documents the separate unlock-agent protocol, which is internal and not frozen.

Keywords MUST / MUST NOT / SHOULD / MAY are used as in RFC 2119. In Part 2 they describe what the code enforced then; anything not enforced is called out as such.

Part 1 cites code by function: `pazz_broker::answer` (the rules), `pazz_broker::handle` (the unix socket server), `pazz_core::wire` (`Req`, `Resp`, `Code`), `pazz_sandbox_container::{serve, relay}` (the container's exec pipe) and `src/broker.rs` (the CLI's client). Parts 2 and 3 cite `file:line` against `ddf0de0`, except those into the broker itself: when it moved into its own crate (plugin-protocol step 9) they were re-pointed at the code as it was then. Weaknesses fixed since the review (mostly by PRs #40–#44) are marked *Fixed* in place, citing the code by function; the rest of Part 2 still describes `ddf0de0`.

---

## Part 1. pazz broker protocol v1

A client asks a broker, over a local socket, for what a directory's scope holds: names, metadata, and (`env`) values to run a command with. The broker decides on its own: who is asking comes from the kernel, never from the request, and what may be released comes from how the broker was started. The protocol carries requests and answers; the rules behind them are [core-policy.md](core-policy.md)'s.

### 1.1 Brokers and transports

| Broker | Started by | Transport | Who may connect |
|---|---|---|---|
| Session broker | `pazz claude` / `pazz codex` | unix socket `/tmp/pazz-broker-<uid>/agent-<launcher pid>.sock` | the same uid, and only processes descending from the session's launcher |
| Account broker | `pazz broker --for <user> --allow <dir>…` | unix socket, `--socket` or `/tmp/pazz-broker-<uid>/broker.sock` | the uids named by `--for` |
| Deploy sidecar | `pazz deploy serve --socket <path> [--for <user>]` | unix socket at `--socket` | its own uid, or those named by `--for` |
| Container host | `pazz container` (and `pazz claude`/`codex` on Windows) | the relay's socket inside the container (`/tmp/pazz-relay/broker.sock`), carried to the host over the container engine's `exec` pipe (§1.9) | any process in the container: the container is the boundary |

A client finds its broker in `PAZZ_BROKER` (a socket path). Every broker answers with the same rules (`pazz_broker::answer`); they differ only in the policy they were started with (which directories, environments, approvals, whether host-tagged secrets become placeholders). There is no native Windows broker: on Windows the protocol is spoken only through a container's relay.

A unix-socket broker MUST check the peer's uid (and, for a session broker, its ancestry) with the kernel **before reading the request**; a refused peer gets an error answer (`refused`) without its request being read, so a client MUST read the answer even when writing its request failed. The socket's directory MUST be owned by the broker's user and not writable by others.

### 1.2 Framing

- One request per connection. The client writes one UTF-8 JSON object terminated by `\n` and sends nothing more until it has read the answer; the broker writes one JSON object terminated by `\n`.
- Request: at most 64 KiB, read within 5 s of connecting. A request ended by EOF instead of `\n` is accepted. A line that is not UTF-8, not a JSON object of the shape below, or followed by more bytes before the answer, is answered `bad_request`.
- Answer: at most 1 MiB. A broker whose answer would be larger answers `too_large` instead (and revokes any placeholders it issued for it). A client MUST bound its read at 1 MiB.
- The broker gives up writing after 5 s.
- After the answer, the connection is closed, except: an answer carrying placeholders makes it a **lease** (§1.7), and an accepted `proxy` or `pg` request turns it into a **tunnel** (§1.8).

### 1.3 Requests

Every field but `op` may be omitted; omitted fields take the default shown. Fields a broker doesn't know MUST be ignored (§1.10).

| Field | Type | Default | Meaning |
|---|---|---|---|
| `op` | string | required | the operation (§1.5) |
| `version` | integer | absent | the protocol version the client speaks: `1`. Absent means a client from before v1, answered as v1 |
| `cwd` | path string | `""` | the directory the client works in; decides scope and project. Ignored by `hello`, `proxy`, `pg` |
| `env` | string or null | null | the environment; null is the shared values only |
| `argv` | string[] | `[]` | `env`: the command the values are for, shown to the person and logged, **not verified**. `access`: the grant words |
| `name` | string | `""` | a secret's name relative to `cwd`'s scope (no leading `/`, no `@env` part); `find`: the search pattern |
| `value` | string or null | null | `insert`: the value. Never sent back |
| `keywords` | string[] | `[]` | `request`, `generate`, `insert`, `tag` |
| `description` | string or null | null | the same; `access`: the reason shown to the person |
| `length` | integer or null | null (25) | `generate`: 1 to 1024 |
| `no_symbols` | bool | `false` | `generate` |
| `force` | bool | `false` | `request`, `generate`, `insert`: replace an existing entry |
| `only` | string[] | `[]` | `env`: release only these (names or variables) |

A first-party client sends `version: 1` on every request.

### 1.4 Answers

| Field | Type | Present | Meaning |
|---|---|---|---|
| `ok` | bool | always | success |
| `version` | integer | `hello` only | the version this broker speaks |
| `code` | string | every failure | why it failed, from the closed set of §1.6 |
| `err` | string | always (`""` on success) | why it failed, for a person; never parsed |
| `env` | `[[variable, value], …]` | `env` | the values released |
| `names` | string[] | per op (§1.5) | names, or lines of text for a person |
| `notes` | string[] | `env` | exposure and expiry warnings for what was released: names and dates, never values |
| `placeholders` | `[{var, token, host, pg_database?}]` | `env` | host-tagged secrets as tokens (§1.7) |

`code` and `version` are omitted when absent, so a success reads exactly as it did before v1.

### 1.5 Operations

What each broker serves is the policy table's ([core-policy.md](core-policy.md), `pazz_core::policy::COMMANDS`): an op a broker doesn't serve is answered `unsupported`. All ops but `hello`, `proxy` and `pg` first check, in order: `cwd` lies in a served directory (canonicalised once; for a container, mapped through its mounts first, §1.9); `env` is allowed by the broker and, if protected, opened to it; the served scope is not the whole vault; `cwd`'s scope lies within it.

| `op` | Purpose | Uses | Success | Served by |
|---|---|---|---|---|
| `hello` | version handshake | `version` | `version` | every broker, to any accepted peer |
| `env` | values to run a command with | `cwd, env, argv, only` | `env`, `notes`, `placeholders` | all |
| `names` | the variables `env` would release, no values | `cwd, env` | `names` = variables | all |
| `ls` | entries in scope | `cwd, env` | `names` = store paths | all |
| `envs` | environments | `cwd, env` | `names` = lines `current X`, `allowed Y[ note]`, `refused Z` | all but the sidecar |
| `find` | search names, keywords, descriptions | `cwd, env, name` | `names` = lines `path[ metadata]` | all but the sidecar |
| `info` | one entry and its other-environment siblings | `cwd, env, name` | `names` = lines | all but the sidecar |
| `request` | ask the person to type a value | `cwd, env, name, keywords, description, force` | `names = ["stored <path>"]` | all but the sidecar |
| `generate` | store a random value | `cwd, env, name, length, no_symbols, keywords, description, force` | `names = ["stored <path>"]` | all but the sidecar |
| `insert` | store the client's value | `cwd, env, name, value, keywords, description, force` | `names = ["stored <path>"]` | all but the sidecar |
| `tag` | set keywords and description | `cwd, env, name, keywords, description` | — | all but the sidecar |
| `rm` | remove one entry | `cwd, env, name` | — | all but the sidecar |
| `access` | ask the person to widen the sandbox | `cwd, argv, description` | `names = [what was granted]` | `pazz claude`'s session broker only |
| `proxy`, `pg` | open a placeholder tunnel | — | `{"ok":true}`, then raw bytes (§1.8) | brokers that issue placeholders (not the container host) |

`names` lines other than variables, store paths and `stored <path>` are for a person and may change within v1. The sidecar serves exactly one folder: `env`, `names` and `ls` take no `env`, and `ls` lists the folder's direct entries.

Rules every broker enforces (the invariants an auditor checks):

1. Who is asking is decided before the request is read (§1.1).
2. Approval (`--confirm`, a protected environment) is decided before any value is decrypted. After a "no", no new dialog for 60 s (`declined`); a dialog unanswered for 5 minutes is `no_answer`, not a "no". "For this session" is never offered in a protected environment.
3. Values leave only through `env` (and, as tokens, `placeholders`).
4. Every operation stays within the served scope; the environment comes only from `env` and the broker's allow-list, never from `name` or the directory.
5. Nothing in a protected environment is replaced or removed; it gains only new entries the person approves one by one.
6. `cwd` is canonicalised once, and everything after works on that result.

### 1.6 Error codes

Every failure answers `ok: false` with one of these codes. The set is closed for v1: a broker MUST NOT send another, and a client MUST read a code it doesn't know (or none, from a broker before v1) as `internal`. Clients branch on `code`, never on `err`.

| `code` | Meaning | Examples | A client may |
|---|---|---|---|
| `bad_request` | the request is malformed | not JSON, too large, too slow, not UTF-8; a name that isn't relative or holds `@env`; `length` out of range; `insert` without `value`; malformed keywords or grant words | fix the request |
| `unsupported_version` | the client speaks another major version | `version` other than 1 | use a pazz of the broker's major version |
| `unsupported` | this broker doesn't serve this op | unknown op; `find` at a sidecar; any write at a sidecar; `access` outside `pazz claude`; `proxy`/`pg` where no placeholders are issued | not retry |
| `refused` | the request is outside this broker's policy | peer uid or session; `cwd` outside the served directories; environment not allowed or protected; a change in a protected environment; a host-tagged secret that can't be served here; settings not yet reviewed; an expired or rolled-back deployment; a store refusing an agent's change | not retry |
| `not_found` | no such entry | `info`/`tag`/`rm` of a missing name; `only` naming a variable the scope doesn't have | — |
| `exists` | the entry exists and `force` wasn't given | `insert`, `generate`, `request`; a new protected-environment entry whose name was taken meanwhile | keep it, or retry with `force` |
| `declined` | the person said no | denied or cancelled a dialog, or within a minute of a "no" | not retry soon |
| `no_answer` | the dialog closed unanswered | 5 minutes passed | ask again later |
| `busy` | too many tunnels in flight | the relay's pool is full | retry |
| `too_large` | the answer would exceed 1 MiB | many large values | ask for fewer (`only`) |
| `internal` | anything else | a store, git or file error | report it |

`err` is the human reason (`format!("{e:#}")` of the error chain); for a container it never names host paths.

### 1.7 Placeholders and leases

Where a broker issues placeholders (every broker but the container host), each host-tagged secret `env` releases is answered as a `placeholder` instead of a value: `token` is `pazz_` + 64 hex characters, usable only at `host`, and only through tunnels (§1.8) opened by the uid and, where the kernel reports it, the process that received it. A Postgres URL also carries `pg_database`. Every check runs before any token is issued.

An answer with placeholders is a **lease**: the client keeps the connection open while the tokens are in use and closes it when the run ends; the broker revokes the tokens when the connection closes or fails. Bytes the client sends on a lease are discarded.

### 1.8 Tunnels

`{"op":"proxy"}` (HTTP) or `{"op":"pg"}` (Postgres) ask for a tunnel. The broker answers `{"ok":true}\n` and from then on the connection carries the injector's own protocol, raw bytes both ways ([Part 2 §2.9](#29-placeholders-and-tunnelling) describes the two injectors). Refusals (`unsupported`, `refused` for an expired deployment, `busy`) are answers as in §1.4. A tunnel is authorised only by the token it carries; `cwd` is not checked.

### 1.9 The container relay

`pazz relay` inside the container listens on its socket with the framing of §1.2 and forwards each request to the host over the `exec` pipe, one JSON line each way, at most 1 MiB per line:

```
relay → host   {"id":<u64>,"req":<request>}\n
host  → relay  {"id":<u64>,"resp":<answer>}\n
```

One request is in flight at a time; ids increase. The relay answers its client with `resp` as is, and skips lines carrying another id. The host answers a line it can't parse with `bad_request` (id 0 if it has none) and keeps serving; an answer over the frame limit becomes `too_large`. A request the relay can't read is answered `bad_request` by the relay itself; when the host stops, the relay answers `internal` and exits. The host maps `cwd` through the container's bind mounts of the project (`..` refused) and gives a missing path and one outside the project the same answer, so the container can't probe the host.

The envelope is not versioned: the relay forwards the client's `version` in `req`, and the host checks it as any broker does.

### 1.10 Versioning and compatibility

- This is version 1. A broker MUST answer a request whose `version` is absent or `1`, and MUST answer any other `version` with `unsupported_version`, on every op (`proxy` and `pg` included), before doing anything else.
- `hello` is **optional** and stateless: it fits one request per connection, and no first-party client needs it, since every request carries its version. A client MAY send `hello` to learn whether a broker speaks v1 before relying on `code`: a v1 broker answers `{"ok":true,"version":1}`, a broker before v1 answers `ok:false` with no `code` (unsupported request). A success without `version` comes through a relay from before v1 (below) to a v1 host.
- Within v1 only additions an older peer may ignore without harm are allowed: new optional request fields (a broker that ignores one must still answer correctly, so a field a client needs honoured, such as a new restriction, is not one), new answer fields, and new ops (an older broker answers `unsupported`). Anything that changes what an existing field or op means, removes one, or adds an error code needs version 2. A broker speaking several versions answers each request in the version it carries.
- There are no capabilities in v1: whether a broker serves an op is learnt by asking it (`unsupported`), and its role is the client's own configuration.

Mixed versions (pazz before v1 is the release before this one):

| Client | Broker | Result |
|---|---|---|
| before v1 | v1 | works unchanged: no `version` is answered as v1; it ignores `code` |
| v1 | before v1 | works: the broker ignores `version`, but sends no `code`, which the client reads as `internal`. So `pazz import` through it stops at the first name that exists, instead of keeping it and going on |
| any | relay before v1, v1 host | the old relay rewrites requests and answers through its own types: it drops `version` (answered as v1) and `code`, as in the row above |
| any | v1 relay, host before v1 | as "v1 client, broker before v1" |

A previous-release `pazz` in a deployed agent's container can therefore keep using an upgraded sidecar, and an upgraded `pazz` can use a sidecar not yet upgraded, losing only the codes. Windows' agent image is built from the host's own commit, so its relay always matches.

### 1.11 Limits

| Item | Limit |
|---|---|
| Request | 64 KiB, within 5 s |
| Answer | 1 MiB; write timeout 5 s |
| Relay ↔ host line | 1 MiB |
| `generate` length | 1–1024 |
| Live placeholder tokens | 10 000 per broker |
| Concurrent tunnels | HTTP 64, Postgres 32 |
| Dialogs | 5 minutes; 60 s quiet after a "no" |

### 1.12 Conformance

Suite B (`tests/conformance_broker.rs`, mapped in [tests/CONFORMANCE.md](../../tests/CONFORMANCE.md)) checks a running broker with raw lines, as a third-party client sends them: B1 `hello`, B2 another major version refused on every op, B3 a client from before v1 answered as before, B4 unknown fields ignored, B5 a code from the closed set on every failure, B6 `pazz` branching on the code. Unit tests of `answer` with a fake host (`pazz-broker` `answer_tests`) pin each decision's code.

---

## Part 2. v0 as reviewed (`ddf0de0`)

### 2.1 Roles

| Role | Process | Who connects | Policy constructed at |
|---|---|---|---|
| **Session broker** | `pazz broker --for <own uid> --allow <project> --session <launcher pid> [--held …] [--confirm-dialog]`, spawned by `pazz claude` / `pazz codex` | Processes of that agent session (same uid, descendants of launcher) | `src/launch.rs:456-500`, `src/broker.rs:230-248` |
| **Account broker** | `pazz broker --for <user> --allow <dir>… [--confirm]` run by the human | Processes of another OS account | `src/broker.rs:169-269` |
| **Container host** | `pazz container` (also Windows `pazz claude`/`codex` via `src/agent_container.rs:315-338`) | `pazz relay` inside the container, over the engine's exec pipe | `src/container.rs:301-325` |
| **Relay** | `pazz relay` inside the container | Any process in the container (socket 0666) | `src/container.rs:513-556` |
| **Deploy sidecar** | `pazz deploy serve --socket <p> [--for <user>]` | Agent container sharing the socket (e.g. pod volume) | `src/deploy.rs:352-412` |
| **Client** | `pazz` with `PAZZ_BROKER=<socket>` | — | `src/main.rs:109-239` |

All four servers share one decision function, `pazz_broker::answer` (`crates/pazz-broker/src/lib.rs:399`), so the rules are the same on every transport. The unix-socket servers share `handle` (`crates/pazz-broker/src/lib.rs:262`); the container host calls `answer` directly (`src/container.rs:418`).

There is **no native Windows broker**: `pazz broker` bails on non-unix (`src/main.rs:635`). On Windows the broker protocol is only spoken by the container host over the exec pipe. The only Windows named pipe is the unlock agent (Part 4).

### 2.2 Transports

| Transport | Endpoint | Perms / checks | Concurrency |
|---|---|---|---|
| Unix socket, session broker | `/tmp/pazz-broker-<uid>/agent-<launcher pid>.sock` (`src/launch.rs:971`) | dir 0711, owned by user, not group/world-writable (`crates/pazz-broker/src/lib.rs:163-176`, `secure_dir`); socket 0666 (`src/broker.rs:254`); kernel peer uid + session ancestry | thread per connection (`serve_connections`, `crates/pazz-broker/src/lib.rs:201-211`); each answer opens its own view of the vault (`Host::open`, a `ctx::Ctx` in the CLI), so answers run concurrently; writes to one vault take turns on its file lock (`store::vault_lock`) |
| Unix socket, account broker | default `/tmp/pazz-broker-<uid>/broker.sock` (`default_socket`, `crates/pazz-broker/src/lib.rs:35-37`) or `--socket` | same as above, minus session ancestry | same |
| Unix socket, deploy sidecar | `--socket` path (`src/deploy.rs:387-399`) | dir created with `create_dir_all`, **not** checked; existing non-socket at path refused; socket 0666; peer uid only if `--for` given. *Fixed (PR #41): the directory must pass `pazz_broker::secure_dir`, and without `--for` only the sidecar's own uid is answered (`deploy::serve`)* | same |
| Unix socket, relay | `/tmp/pazz-relay/broker.sock` in container (`src/container.rs:19`) | dir created, not checked; socket 0666 (`src/container.rs:522`); **no peer check** (container is the boundary) | **one connection at a time**, sequential (`src/container.rs:526-553`) |
| Exec pipe, relay ↔ host | stdin/stdout of `<engine> exec -i <id> pazz relay` (`src/container.rs:328-334`) | trust = container engine CLI | sequential, one outstanding request |
| Loopback TCP, `pazz run` | `127.0.0.1:<ephemeral>` (`crates/pazz-proxy/src/local.rs:61`) | Linux: peer must be same uid via `/proc/net/tcp` (`crates/pazz-proxy/src/local.rs:176-192`); elsewhere token/secret only | thread per connection, pool 256 (`crates/pazz-proxy/src/lib.rs:59`) |

### 2.3 Framing and encoding (control channel)

- One request per connection. Client writes **one** UTF-8 JSON object terminated by `\n`; server writes **one** JSON object terminated by `\n` (`crates/pazz-broker/src/lib.rs:316-320`, `src/broker.rs:290-317`).
- Server read: chunks of 4096 B until a `\n` is seen or EOF, overall deadline 5 s (`read_request`, `crates/pazz-broker/src/lib.rs:223-253`, deadline at `:282`). Size check happens after the newline check, so the effective cap is 64 KiB + up to 4 KiB.
  - A request terminated by EOF instead of `\n` is accepted.
  - Bytes after the `\n` in the same read are kept in the buffer and make `serde_json::from_str` fail ("trailing characters"). Clients MUST NOT send anything after the request line until they have read the answer (`crates/pazz-proxy/src/local.rs:203`).
- Server write timeout 5 s (`crates/pazz-broker/src/lib.rs:263`).
- Encoding: serde_json. Unknown fields are **ignored** (no `deny_unknown_fields` anywhere). `PathBuf` is a JSON string. `Vec<(String, String)>` is an array of 2-element arrays.
- After the response the connection is either closed, kept as a **placeholder lease** (§2.8), or switched to a **raw byte tunnel** (`proxy`/`pg`, §2.9).
- A refused peer (uid / session) gets the error response **without** the server reading the request (`crates/pazz-broker/src/lib.rs:276-294`); the client tolerates the resulting write failure (`src/broker.rs:297-311`).

### 2.4 Messages

#### Request `Req` (`crates/pazz-core/src/wire.rs:7-33`)

| Field | Type | Default | Used by |
|---|---|---|---|
| `op` | string | **required** | all |
| `cwd` | path string | **required** (no `serde(default)`) | all except `proxy`/`pg` (sent, ignored) |
| `argv` | string[] | `[]` | `env` (shown in dialog/log only, *not verified*), `access` (grant words) |
| `env` | string \| null | `null` | environment selection; `"none"` filtered by client (`src/broker.rs:330`, `:380`) |
| `name` | string | `""` | `find` (pattern), `info`, `request`, `generate`, `insert`, `tag`, `rm` |
| `value` | string \| null | `null` | `insert` only; never echoed |
| `keywords` | string[] | `[]` | `request`, `generate`, `insert`, `tag` |
| `description` | string \| null | `null` | same, and `access` (reason text) |
| `length` | uint \| null | `null` → 25 | `generate`, 1..=1024 (`crates/pazz-broker/src/lib.rs:684-687`) |
| `no_symbols` | bool | `false` | `generate` |
| `force` | bool | `false` | `request`, `generate`, `insert` |
| `only` | string[] | `[]` | `env` (`run --only`) |

#### Response `Resp` (`crates/pazz-core/src/wire.rs:36-50`)

| Field | Type | Meaning |
|---|---|---|
| `ok` | bool | required |
| `err` | string | human text, `format!("{e:#}")` of the error chain (`crates/pazz-broker/src/lib.rs:295-299`) |
| `env` | `[[name, value], …]` | secret values; only `env` op |
| `names` | string[] | op-specific, often **pre-formatted human text** (see table) |
| `notes` | string[] | exposure/expiry warnings, names and dates only (`crates/pazz-broker/src/lib.rs:521-524`, `Meta::warnings`) |
| `placeholders` | `Placeholder[]` | host-tagged secrets as tokens (§2.8) |

`Placeholder` (`crates/pazz-core/src/wire.rs:52-61`): `{var, token, host, pg_database?}`; `pg_database` omitted when null. Token = `"pazz_" + 64 hex` (32 random bytes) (`crates/pazz-proxy/src/lib.rs:173-178`).

#### Operations

| `op` | Purpose | Request fields | Success response | Notes |
|---|---|---|---|---|
| `env` | values for `pazz run` | `cwd, env, argv, only` | `env`, `notes`, `placeholders` | approval checked **before** decrypt (`crates/pazz-broker/src/lib.rs:516-519`); host-tagged handling §2.8 |
| `names` | variable names `env` would give (`pazz needs`) | `cwd, env` | `names` = var names | in held/no-hosted mode decrypts tagged entries to test for Postgres URL (`crates/pazz-broker/src/lib.rs:539-552`). *Fixed (PR #40): filters by the held list of paths, decrypts nothing; a sidecar's `names` is exactly what its `env` releases (PR #44)* |
| `ls` | entries in scope | `cwd, env` | `names` = store paths | |
| `envs` | allowed/refused environments | `cwd, env` | `names` = `"current  X"`, `"allowed  Y[ note]"`, `"refused  Z"` | formatted text (`crates/pazz-broker/src/lib.rs:559-585`) |
| `find` | search | `cwd, env, name`=pattern | `names` = `path + describe()` text | |
| `info` | one entry + same-leaf siblings | `cwd, env, name` | `names` = text lines | |
| `request` | ask the human to type a value | `cwd, env, name, keywords, description, force` | `names = ["stored <path>"]` | dialog via `ops::ask_human` (`src/ops.rs:371`); quiet period applies |
| `access` | ask the human to widen the sandbox | `cwd, argv`=grant words, `description` | `names = [msg]` | **only** if `held` set, session-bound and not a container (`crates/pazz-broker/src/lib.rs:641-650`); malformed words refused by `pazz_core::grants::parse_all` |
| `generate` | store a random value | `cwd, env, name, length, no_symbols, keywords, description, force` | `names = ["stored <path>"]` | |
| `insert` | store an agent-supplied value | `cwd, env, name, value, keywords, description, force` | `names = ["stored <path>"]` | |
| `tag` | keywords/description only | `cwd, env, name, keywords, description` | `{ok:true}` | hosts/reach/expiry not settable (`src/main.rs:186-203`) |
| `rm` | remove one entry | `cwd, env, name` | `{ok:true}` | refused for backend vaults (`crates/pazz-broker/src/lib.rs:716-725`) |
| `proxy` | switch to HTTP placeholder tunnel | (`cwd` ignored) | line `{"ok":true}` then raw bytes | §2.9; dispatched in `handle` only (`crates/pazz-broker/src/lib.rs:285-286`) |
| `pg` | switch to Postgres placeholder tunnel | (`cwd` ignored) | line `{"ok":true}` then raw bytes | §2.9 |
| other | — | — | `err: "unsupported request"` | `crates/pazz-broker/src/lib.rs:726` |

Name rules for write ops (`target`, `crates/pazz-broker/src/lib.rs:932-945`): relative, no leading `/`, no `@env` component; environment comes only from `env`; then `store::check_name`. `existing` falls back from the selected environment to shared (`crates/pazz-broker/src/lib.rs:948-960`).

### 2.5 Request processing order (`answer`, `crates/pazz-broker/src/lib.rs:399-728`)

1. Invalidate backend and manifest caches (`:500-501`).
2. Deployment (`fixed`) → `answer_fixed` (§2.11).
3. Map `cwd` through container mounts if `map` non-empty (§2.10), then canonicalise **once** (`:521-528`).
4. `cwd` MUST lie under an `allow` root (`:529-535`); container callers get one uniform "not inside the project" error for missing/outside paths (`:515-520`, `:523-526`, `:531-533`).
5. Vault = broker's `--vault` or the one bound to the (worktree-resolved) project (`crates/pazz-broker/src/lib.rs:452-457`, `Host::open`). Worktree homes are fixed at broker start (`worktree_homes`, `src/broker.rs:144-149`).
6. `env` MUST be in `policy.envs` or null (`:543-546`).
7. Protected environment (opened via `--allow-protected`): `generate`, `tag`, `rm` refused; `insert`/`request` with `force` refused (`:550-558`).
8. Served scope MUST NOT be empty (whole vault) (`:560-566`); request scope MUST NOT contain `@env` (`:568-573`) and MUST be the served scope or below (`:574-580`).
9. Parent scopes included only with `--include-parents` (`:581-585`).
10. Dispatch on `op`.

### 2.6 Peer authentication and session binding

| Check | How | Where | Applies to |
|---|---|---|---|
| Kernel uid | macOS `getpeereid`, Linux `SO_PEERCRED` | `crates/pazz-broker/src/lib.rs:52-80` | all unix-socket servers; allowed if `policy.uids` empty **or** contains uid (`crates/pazz-broker/src/lib.rs:281`) |
| Session ancestry | peer pid (macOS `LOCAL_PEERPID`, Linux `SO_PEERCRED.pid`) walked up parent chain ≤256 steps to the launcher pid; reparented (detached) processes fail. *Fixed (PR #44): the peer is pinned before the walk (macOS: audit token pid + pid version; Linux: `SO_PEERPIDFD` on 6.5+, else `pidfd_open`; no pidfd, as before Linux 5.3, refuses) and must still be that process afterwards (`pazz_broker::peer::peer`, `Peer::still_running`, `pazz_broker::handle`)* | `crates/pazz-broker/src/peer.rs:64-147`, `:199-213`; used `crates/pazz-broker/src/lib.rs:266-275` | session broker only (`policy.session` set) |
| Sandbox detection | macOS `LOCAL_PEERTOKEN` + `sandbox_check_by_audit_token`; Linux `NoNewPrivs` gained or `mnt/net/user` ns differ | `crates/pazz-broker/src/peer.rs:24-60`, `:152-172` | **unlock agent only** (Part 4), not the broker |
| Socket dir integrity | owned by us, not group/world writable | `crates/pazz-broker/src/lib.rs:163-176` | session/account broker only |
| Container boundary | none at the relay; host trusts what arrives over the exec pipe as "container" | `src/container.rs:521-522`, `:404` | relay |
| Deploy token | **not a client credential**: the token configures the sidecar (machine key, folder, pinned signers, rollback floor, expiry) (`src/deploy.rs:24-34`, `:216-266`). Clients are authenticated only by peer uid, and only if `--for` is given (*own uid by default since PR #41*) | `src/deploy.rs:371` | sidecar |

`uids` per role: session broker = own uid (`src/launch.rs:470`); account broker = `--for` users (`src/broker.rs:205`); sidecar = `--for` users or **anyone** (`src/deploy.rs:371`; *its own uid since PR #41*); container = empty, not checked (relay path never goes through `handle`).

The broker MUST decide uid and session **before** reading the request (`crates/pazz-broker/src/lib.rs:264-282`).

### 2.7 What each caller may request

| `op` | Session (Claude) | Session (Codex) | Account broker | Container | Deploy sidecar |
|---|---|---|---|---|---|
| `env` | yes; tagged API keys withheld/refused (held by Claude Code's proxy), Postgres URLs as placeholders | yes; tagged → placeholders | yes; tagged → placeholders (or withheld with `--no-hosted`) | yes; tagged released **as values** (`placeholders: None`, `src/container.rs:317`) | yes, folder only, tagged → placeholders |
| `names`, `ls` | yes | yes | yes | yes | yes (direct children of folder) |
| `envs`, `find`, `info` | yes | yes | yes | yes | `find`/`info` refused; `envs` → "read-only" error |
| `request`, `generate`, `insert`, `tag`, `rm` | yes (protected env limits §2.5.7) | yes | yes | yes | refused (read-only) |
| `access` | yes | no | no (unless started with `--held --session`) | no | no |
| `proxy`, `pg` | yes | yes | yes | **no** ("unsupported request": `answer` has no arm) | yes |

### 2.8 Approval (`--confirm`) flow

Modes (`Confirm`, `crates/pazz-broker/src/lib.rs:85-90`): `Off`, `Terminal` (account broker `--confirm`), `Dialog` (`pazz claude --confirm`, `pazz container --confirm`, or any `--allow-protected`, `src/container.rs:305-309`). `--allow-protected` without confirm is refused at start (`src/broker.rs:179-181`).

`env` release (`approved`, `crates/pazz-broker/src/lib.rs:981-1010`):

1. `Off` → allow.
2. `Terminal` → `[y/N]` on `/dev/tty` (`ask`, `crates/pazz-broker/src/lib.rs:1120-1137`). No session memory, **no quiet period after "no"**. *Fixed (PR #44): the terminal follows the dialog's rules, `a` for the session (never in a protected environment) and 60 s quiet after a no (`pazz_broker::approved`).*
3. `Dialog`:
   1. If every store path to release is in `approved` (session allow-list) → allow without asking.
   2. If within the quiet period (60 s after a "no", `crates/pazz-broker/src/lib.rs:963-977`) → error.
   3. Dialog text: secret names (≤400 chars), environment, scope, agent-claimed argv (≤12 args, ≤160 chars, "not verified") (`crates/pazz-broker/src/lib.rs:995-1008`). Text sanitised by `pazz_core::dialog_text`; the dialog itself is the host's (`Host::ask_approval`).
   4. Buttons: Deny / Allow once / Allow for session; "for session" **not offered** for protected environments (`crates/pazz-broker/src/lib.rs:990`, `approve`).
   5. Deny → quiet period; no answer in `DIALOG_SECS`=300 s (`src/ops.rs:464`) → error `ops::NO_ANSWER` (`src/ops.rs:467`), no quiet period.
4. Decided before any value is decrypted.

Writes to a protected environment (`approved_write`, `crates/pazz-broker/src/lib.rs:1048-1078`): asked every time, never remembered; `still_free` checked before and after the dialog (`crates/pazz-broker/src/lib.rs:1084-1104`).

After a dialog the request's context forgets what it read from the store, so it reads the vault again as it is then (`dialog`, `crates/pazz-broker/src/lib.rs:215-219`, `Vault::forget`). The relay host is single-threaded, so a dialog blocks every other container request.

Denial is reported as `err: "the user declined"`; there is no structured code. *Fixed in v1: `declined` and `no_answer` (§1.6).*

### 2.9 Placeholders and tunnelling

**Issue** (`release`, `crates/pazz-broker/src/lib.rs:800-873`), for each selected entry with host tags:

| Condition | Result |
|---|---|
| `no_hosted` or `held` set, value is a Postgres URL | continue to placeholder issue |
| `held` set and entry not in held list | error (Claude Code doesn't hold it) |
| `no_hosted` / `held`, otherwise | withheld silently; error if named in `only` (`:931-940`) |
| registry present, var starts with `AWS_` | error (only Claude Code re-signs) |
| registry present, only wildcard hosts | error |
| registry present, Postgres URL host ≠ tag host | error |
| registry present | `Registry::issue` → `Placeholder` (`crates/pazz-proxy/src/lib.rs:172-193`), max 10 000 live tokens |
| no registry (container) | released as plain value |

All checks run before any token is issued; a failure part-way revokes what was issued (`Registry::issue_all`, `crates/pazz-proxy/src/lib.rs:197-209`).

*Since PR #44 a token is bound to the `pazz run` it was issued to: the broker records the requesting connection's uid and, where the kernel reports it, pid, and a tunnel accepts the token only from that owner (uid alone across pid namespaces, as for a sidecar) (`pazz_proxy::Registry::bind`, `Registry::lookup`).*

**Lease.** A response carrying placeholders makes the connection a lease: the client keeps it open for the life of the run (`src/broker.rs:369-372`); the broker revokes the tokens when it reads EOF or a write fails (`crates/pazz-broker/src/lib.rs:323-334`). Bytes the client sends on a lease are discarded.

**Client side** (`pazz run`, `client_run`, `src/broker.rs:322-374`, `crates/pazz-proxy/src/local.rs`; each placeholder's variables from its relay's `command_env`, `crates/pazz-proxy/src/lib.rs:148-160`, `crates/pazz-pg/src/lib.rs:133-136`; the proxy and CA variables from `Local::env`, `crates/pazz-proxy/src/local.rs:21-56`):

- Loopback listener; env: `VAR=<token>`, `VAR_BASE_URL=http://127.0.0.1:<port>/VAR`, `OPENAI_BASE_URL`/`ANTHROPIC_BASE_URL` for known hosts; Postgres: `VAR=postgres://pazz:<token>@127.0.0.1:<port>/<db>?sslmode=disable` (`crates/pazz-pg/src/lib.rs:97-99`).
- Unless the user has `HTTPS_PROXY`: per-run CA (path constraint 0) and `HTTPS_PROXY=http://pazz:<32-byte hex secret>@127.0.0.1:<port>` plus CA trust vars (`crates/pazz-proxy/src/local.rs:69-79`, `:119-156`).
- Per TCP connection (`tunnel`, `crates/pazz-proxy/src/local.rs:256-309`): first byte `0x00` → `pg`; `CONNECT` with valid proxy auth → MITM for tagged host:443 (`intercept`, `:312-347`) else blind pass-through; otherwise HTTP → `proxy`.

**Upgrade handshake** (`open_broker`, `crates/pazz-proxy/src/local.rs:195-217`; server `proxy`, `crates/pazz-broker/src/lib.rs:357-395`, which finds the relay by the request's `op` and serves it with `Relay::serve`):

```
C → B  {"op":"proxy"|"pg","cwd":"…",…}\n
B → C  {"ok":true}\n                      # or Resp{ok:false,err}
       … raw bytes both ways, broker owns the protocol from here …
```

Broker refuses with a `Resp` if it has no registry, the deployment is no longer valid, or the relay's pool is full (HTTP 64, `crates/pazz-proxy/src/lib.rs:57`; DATABASE 32, `crates/pazz-pg/src/lib.rs:102`). Accepted tunnels run on their own thread. `cwd` is not checked: a tunnel is authorised solely by the token it carries.

**HTTP tunnel** (`crates/pazz-proxy/src/gateway.rs`): one request per connection.

1. Head ≤64 KiB within 30 s (`:250-272`); strict parse (`parse_head`, `:27-85`): ASCII, CRLF only, origin-form target, no `CONNECT`, HTTP/1.0/1.1, token-char header names, single CL xor `TE: chunked`.
2. Token search in target, every header value, and Basic-decoded `Authorization` (`crates/pazz-proxy/src/lib.rs:236-253`); only tokens issued for the HTTP relay. None → `401` (`:98-105`).
3. `rewrite` (`:277-336`): refuse if any other `Authorization` without the token; drop first path segment (`/VAR`); token → value (percent-encoded in path); `Host:` = tagged host; hop-by-hop, `Accept-Encoding`, `Expect`, `Upgrade`, `TE`, `Trailer`, `Proxy-Authorization` dropped; `Accept-Encoding: identity`, `Connection: close`. Value with control chars refused.
4. TLS to `host:443`, webpki roots (`crates/pazz-proxy/src/http.rs:147-171`); body copied by CL or re-framed chunks, ≤64 MiB (`copy_body`, `:340-379`).
5. Response: interim 1xx passed; TE other than `chunked` → 502; `Content-Encoding` ≠ identity → 502; de-chunked; every byte through `EchoMask` (`:403-459`); `Connection: close`.

**Postgres tunnel** (`crates/pazz-pg/src/lib.rs:484-552`):

1. Client startup within 30 s: SSL/GSS requests answered `N`; startup length 8..=10 000; cancel requests refused (`:195-217`).
2. Broker sends `AuthenticationCleartextPassword`; the client's password message is the token (`:488-491`). Token must exist, be a Postgres URL, and URL host = tag host (`:492-504`).
3. Upstream per `sslmode` (`:302-332`); login: SCRAM-SHA-256 with server-signature check and 4096..=1 000 000 iterations, cleartext password only with `verify-*`, MD5 refused (`:398-480`). Client's `user`, `database`, `replication` params dropped; others forwarded (`:409-414`).
4. Relay both ways on one thread; every 1 s the token must still be live, else session ends (`:520-552`).

Upstream messages ≤1 MiB each (`crates/pazz-pg/src/lib.rs:139-146`).

### 2.10 Container relay (exec pipe)

Envelope (`src/container.rs:24-34`), one JSON line each way, `MAX_FRAME` = 1 MiB (`:22`):

```
relay → host   {"id":<u64>,"req":<Req as received>}\n
host  → relay  {"id":<u64>,"resp":<Resp>}\n
```

- Relay reads the client request with `pazz_broker::read_request` (64 KiB, 5 s) and parses it only as **generic JSON** (`:529-530`); it does not validate `Req`. *Fixed (PR #44): parsed as `Req` into wiped buffers.*
- Relay assigns increasing ids; one request in flight; a reply with another id aborts the relay (`:543-545`). *Fixed (PR #42): frames with another id are skipped.*
- Host parses `Ask<Req>`; **any parse failure stops serving** (`:411-416`). *Fixed (PR #42): a bad request gets an error reply (id 0 if it has none) and serving continues; a reply over 1 MiB becomes an error pointing to `pazz run --only` (`container::connect`).*
- Host answers with `pazz_broker::answer` under `policy.map` (`:418`). Errors become `Resp{ok:false}`.
- Relay forwards `reply.resp` verbatim to the client (`:546`, `:552`).
- Host EOF → relay answers `{"ok":false,"err":"the host stopped serving this container"}` and exits (`:538-541`).

**Path mapping** (`map_path`, `crates/pazz-broker/src/lib.rs:875-904`):

- `map` = bind mounts from `<engine> inspect` whose host source (after Docker Desktop / WSL / podman prefix translation, `src/container.rs:185-207`) canonicalises to a path inside the project (`:210-227`).
- `cwd` with any `..` component refused; on Windows any drive prefix or `:` in a component refused.
- Longest matching mount destination wins; remainder joined component-wise (`host_join`, `crates/pazz-broker/src/lib.rs:906-916`).
- Result then canonicalised on the host (symlinks resolved) and MUST still lie under `allow` (§2.5).
- Missing and outside paths give the same error so the container cannot probe the host.

Version coupling: the image used for Windows agent containers is built from **exactly this binary's commit** because "the relay inside must speak the same protocol as this host" (`src/agent_container.rs:125-126`). Dev containers install a release binary; nothing checks that it matches the host.

### 2.11 Deploy sidecar

- Policy: `fixed = Some(token.folder)`, no `allow`, `confirm Off`, registry present (`src/deploy.rs:370-386`).
- Every `answer_fixed` and every tunnel re-checks token expiry and rollback floor against the checkout (`serving_still_valid`, `src/deploy.rs:294-296`; `Host::still_serving`, `crates/pazz-broker/src/lib.rs:376-383`, `:745`).
- `answer_fixed` holds the `CHECKOUT` read lock (now `pazz_broker::CHECKOUT`) so a refresh (`git reset --hard`, write lock) never interleaves (`src/deploy.rs:307`, `:343`; `crates/pazz-broker/src/lib.rs:744`).
- `env` with an `env` field is refused; `env` releases `folder_entries` (direct children, manifest-complete, `env_allowed` names) (`src/runner.rs:63-96`).

### 2.12 Errors

*Fixed in v1: every failure carries a `code` (§1.6), and `import` branches on `exists`.* There are **no error codes**. `ok:false` plus free-text `err`. Clients that need to branch match on text, e.g. `import` treats any error containing `"exists"` as "skip" (`src/dotenv.rs:223`). Errors are `guard::clean`ed for paths/names (`src/guard.rs:350-355`) but the whole chain (`{e:#}`) is sent, including host paths for non-container callers (e.g. `crates/pazz-broker/src/lib.rs:437`, `:444`).

### 2.13 Versioning

*Fixed in v1: `version` on every request, `hello`, no capabilities by decision (§1.10).* None. No version field, no handshake, no capability list. Compatibility rests on: serde ignoring unknown fields, defaults for missing optional fields, `op`+`cwd` required, and "unsupported request" for unknown ops.

### 2.14 Limits (current)

| Item | Limit | Where |
|---|---|---|
| Request line (unix socket and relay-side) | 64 KiB (+≤4 KiB), 5 s | `crates/pazz-broker/src/lib.rs:256`, `:282` |
| Response write | 5 s timeout | `crates/pazz-broker/src/lib.rs:263` |
| Response | *1 MiB both ends since PR #44: the broker answers a larger reply with an error and revokes its placeholders; the client reads at most 1 MiB (`pazz_broker::MAX_RESPONSE`)* | |
| Client reading response | **unbounded** (`read_line`) | `src/broker.rs:303` |
| Client reading upgrade ack | 64 KiB | `crates/pazz-proxy/src/local.rs:209` |
| Relay ↔ host frame | 1 MiB | `src/container.rs:22` |
| `generate` length | 1..=1024 | `crates/pazz-broker/src/lib.rs:685` |
| Logged argv | first 20 args, each cleaned ≤300 chars | `crates/pazz-broker/src/lib.rs:919-921` |
| Live placeholder tokens | 10 000 | `crates/pazz-proxy/src/lib.rs:181` |
| HTTP head / body | 64 KiB / 64 MiB, head 30 s | `crates/pazz-proxy/src/lib.rs:38-39` |
| Concurrent tunnels | HTTP 64, DB 32, local 256 | `crates/pazz-proxy/src/lib.rs:57-59`, `crates/pazz-pg/src/lib.rs:102` |
| PG startup / message | 10 000 B / 1 MiB, 30 s | `crates/pazz-pg/src/lib.rs:199`, `:140` |
| Dialog | 300 s; quiet 60 s after "no" | `src/ops.rs` `DIALOG_SECS`, `crates/pazz-broker/src/lib.rs:976` |

---

## Part 3. From v0 to v1

Goal: a protocol small enough to audit, versioned so relay/sidecar/third-party clients can be mismatched safely, with plugin-owned extensions clearly separated from core. Everything below keeps today's transports and the one-request-per-connection model.

The review proposed more than v1 took. Each item below says what became of it: *Done* items are in Part 1; *Decided* ones were settled the smaller way, with the reason; what v1 left out can come later only as an addition an older peer may ignore, or as v2 (§1.10).

### 3.1 Core vs plugin ownership

*v1 advertises no capabilities (§3.2 item 3): the names below say who owns what, nothing more.*

| Message / field | Owner | Rationale |
|---|---|---|
| framing, `hello`, `version`, `code`, limits, peer auth, session binding, path mapping, approval | **core** | the audited trust boundary |
| `env` (values, `notes`), `names`, `ls`, `envs`, `find`, `info` | **core** (reads dispatched to the Store plugin; policy in core) | every caller type needs them |
| `request`, `generate`, `insert`, `tag`, `rm` | **core**, gated by capability `store.write` | policy (protected envs, backend refusal) is core; Store plugin executes |
| `Resp.placeholders`, `tunnel` (today `proxy`, `pg`) | **Injector plugins** (`inject.http`, `inject.pg`) | core only needs "issue lease" + "hand raw stream to plugin X" |
| `access` | **Agent plugin** (`agent.claude.grants`) | Claude-sandbox-specific |
| relay envelope `{id, req}/{id, resp}` | **core** (Sandbox plugin "container" uses it) | carries core frames unchanged |

### 3.2 Refactor list (minimal, in order)

1. *Done, as `version` on requests (the store protocol's name for it); absent is answered as v1, which only added to v0, so clients of the release before keep working; anything else is `unsupported_version`, with the version in `err` rather than a `versions` list (§1.10).* **Version field.** Add `v: u32` to `Req` and `Resp`. Absent = v0. Broker MUST answer v0 requests as today during migration and MUST reject `v` > max with `code: "unsupported_version"` and `versions: [..]`. *Why:* relay/sidecar/dev-container binaries drift from the host (`src/agent_container.rs:125`); today a mismatch fails as an arbitrary parse or "unsupported request".
2. *Done, smaller: `{"op":"hello"}` → `{"ok":true,"version":1}`, optional and stateless. Every request carries its version, so no first-party client needs it, and making it mandatory would cost every command a second connection and break clients of the release before. No `caps`, `role` or `limits` (items 3, 7). The exec pipe gets no handshake of its own: the relay forwards each client's `version` and the host checks it (§1.9).* **`hello` op.** `{"v":1,"op":"hello"}` → `{"v":1,"ok":true,"versions":[1],"caps":[…],"role":"session|account|container|deploy","limits":{…}}`. Stateless (fits one-request-per-connection); clients MAY cache per socket. Over the exec pipe the host sends one `hello` to the relay at start and refuses to serve on mismatch. *Why:* capability discovery replaces "try and parse the error"; MCP or third-party clients need it.
3. *Decided: no capabilities in v1.* Every first-party client knows what its broker serves from how it was started, and a third-party client learns it from `unsupported`, which the policy table (`pazz_core::policy::COMMANDS`) already gives every op a broker doesn't serve. A `caps` field can be added to `hello` within v1 if a client needs it. **Capabilities.** Fixed v1 names: `core.read`, `store.write`, `approval.dialog`, `approval.terminal`, `inject.http`, `inject.pg`, `agent.claude.grants`. An op whose capability is not advertised MUST fail with `code: "unsupported_op"`. Table §2.7 becomes the per-role capability set. *Why:* makes §2.7 machine-checkable instead of scattered `if`s (`crates/pazz-broker/src/lib.rs:648`, `:752-757`, `:285`).
4. *Done, with eleven codes (§1.6) instead of the proposal's twenty-two: split only where a client acts differently. The peer, path, environment, scope, protected-environment, held, placeholder, store and deployment refusals are one `refused` (none can be retried); `unsupported_op` and `read_only` are `unsupported`; `name_invalid` is `bad_request`; `rate_limited` is `declined`, with the minute in `err`; `too_large` (item 7) is added.* **Normalised error codes.** Add `code: string` to `Resp` (keep `err` as human text). Closed v1 set:

   | code | Today's source (examples) |
   |---|---|
   | `bad_request` | parse error, `too large`, timeout (`crates/pazz-broker/src/lib.rs:231`, `:243`, `:283`) |
   | `unsupported_version` / `unsupported_op` | new / `crates/pazz-broker/src/lib.rs:726` |
   | `peer_refused` | uid not allowed (`crates/pazz-broker/src/lib.rs:291-293`) |
   | `not_in_session` | `crates/pazz-broker/src/lib.rs:276-280` |
   | `path_outside` | `crates/pazz-broker/src/lib.rs:425-445`, `:875-904` |
   | `env_not_allowed` / `env_protected` | `crates/pazz-broker/src/lib.rs:462-471`, `:472-479` |
   | `scope_invalid` | `crates/pazz-broker/src/lib.rs:481-501` |
   | `name_invalid` / `not_found` / `exists` | `crates/pazz-broker/src/lib.rs:932-960`, `:614`, `:680` |
   | `declined` / `no_answer` / `rate_limited` (+ `retry_after` s) | `crates/pazz-broker/src/lib.rs:518`, `pazz_broker::NO_ANSWER`, `:963-977` |
   | `read_only` / `forbidden_backend` | `crates/pazz-broker/src/lib.rs:752-757`, `:707-725` |
   | `held_by_agent` | `crates/pazz-broker/src/lib.rs:813-825`, `:857-867` |
   | `placeholder_unsupported` | AWS / wildcard / host mismatch (`crates/pazz-broker/src/lib.rs:826-850`) |
   | `busy` | pool full (`crates/pazz-broker/src/lib.rs:384-386`) |
   | `deployment_invalid` | expiry / rollback (`src/deploy.rs:271-289`) |
   | `internal` | everything else |

   Clients MUST branch on `code`, never on `err` text. *Why:* `src/dotenv.rs:223` matches `"exists"` in free text.
5. *Decided: v1 keeps the flat request and ignores unknown fields (open question 3).* Strict decoding would refuse every request of a newer client at an older broker, which mixed-version fleets (a sidecar and the agents beside it) can't afford. The risk it addressed, a security-relevant field an older broker ignores, is ruled out by §1.10: within v1 a new field must be one an older broker may ignore without harm; one a client needs honoured needs version 2, which an older broker refuses. **Op-tagged request schema.** Replace the flat `Req` with `#[serde(tag = "op")]` enum, one variant per op with only its fields; `deny_unknown_fields` for v1 frames. Field names unchanged, so v0 JSON maps 1:1. `cwd` absent from `tunnel`. *Why:* each op's input surface becomes auditable and fuzzable on its own; a newer client can no longer send a security-relevant field an older broker silently ignores.
6. *Decided: not in v1.* `names` keeps its v0 content; §1.5 fixes which entries are data (variables, store paths, `stored <path>`) and says the rest is text for a person, which may change. Structured answers can be added as new fields within v1. **Structured `names` payloads.** `envs` → `{current, allowed:[{name, protected}], refused:[…]}`; `find`/`info` → `[{path, keywords, description, also:[…]}]`; write ops → `stored: path`. Human formatting moves to the client. *Why:* `names` currently mixes data and presentation (`crates/pazz-broker/src/lib.rs:559-585`, `:586-610`, `:701-703`).
7. *Done (§1.2, §1.11), keeping what clients already do: a request ended by EOF is accepted, and limits are documented rather than advertised in `hello`.* **Explicit framing rules and limits, same on every transport.**
   - Request: one LF-terminated UTF-8 JSON object, ≤64 KiB, read within 5 s; EOF without LF = `bad_request`; any byte after LF before the response = `bad_request`.
   - Response: ≤1 MiB; a broker that would exceed it MUST answer `code: "too_large"` instead (today an oversized reply kills the relay, see bugs). *Implemented without the code (PR #42, #44).*
   - Client MUST bound its response read (today unbounded, `src/broker.rs:303`). *Implemented (PR #44).*
   - Limits advertised in `hello.limits`.
8. *Decided: v1 keeps the ops `proxy` and `pg` (§1.8).* Renaming them changes no boundary and would break clients of the release before at an upgraded sidecar. **Tunnel as one injector op.** `{"v":1,"op":"tunnel","kind":"http"|"pg"}` → `{"v":1,"ok":true}` then raw bytes owned by the injector plugin. v0 `proxy`/`pg` accepted as aliases. Core guarantees: peer/session checks done, pool slot held, deployment validity checked; everything after the ack is the plugin's protocol (§2.9 stays the normative description of the two current plugins). *Why:* keeps HTTP/PG parsers out of the core audit scope while keeping their entry point in it.
9. *Done (§1.7), with bytes on a lease discarded as they are today, not a protocol error.* **Lease semantics as a rule.** A response with non-empty `placeholders` MUST be treated as a lease: client keeps the connection open while tokens are in use; broker MUST revoke on EOF/error; bytes from the client on a lease are a protocol error (connection closed, tokens revoked). *Why:* today implicit (`crates/pazz-broker/src/lib.rs:323-334`).
10. *Implemented (PR #42); codes added in v1 (§1.9). The envelope stays unversioned: it carries the request's own `version`.* **Relay robustness.** Host MUST answer an unparsable `Ask` with `{id, resp:{ok:false,code:"bad_request"}}` instead of stopping (`src/container.rs:411-416`); relay MUST validate the request as a v1 frame before forwarding and MUST NOT exit on an oversized or mismatched reply (answer `internal` to that client, resync by closing the pipe only on id mismatch). Envelope gains `v`.
11. *Implemented (PR #44).* **Zeroize request buffers.** `read_request` returns a plain `String` (`crates/pazz-broker/src/lib.rs:246-252`) and the relay builds a plain `ask` `String` (`src/container.rs:533`) though `insert` carries a value. Use `Zeroizing` buffers for every frame that may carry `value` or `env`.
12. *Implemented (PR #44), with a pidfd on Linux too.* **Session binding without pid races (macOS).** Use `LOCAL_PEERTOKEN` (already read for sandbox detection, `crates/pazz-broker/src/peer.rs:46-60`) to take pid + pidversion and check the ancestry against that exact process. Linux: keep `SO_PEERCRED`, document pid-namespace behaviour (peer pid 0 → refused). *Why:* `descends_from` walks by bare pid after the fact (`crates/pazz-broker/src/peer.rs:199-213`).
13. *Implemented (PR #41): `secure_dir`, and own uid unless `--for`.* **Deploy sidecar socket.** Apply `secure_dir` semantics to the socket directory where possible, and log loudly (or require `--for`) when serving any uid (`src/deploy.rs:371`, `:388`). Policy decision → Open questions.
14. *Done: the invariants in §1.5.* **Freeze the semantic rules, not only the bytes.** v1 spec MUST state as invariants: decision before decrypt; values only via `env`; scope ⊆ served scope; environment only from explicit allow-list; protected env never modified; path canonicalised once; uid/session checked before reading. These are what an auditor verifies; the code already implements them (§2.5, §2.8).

Out of scope for v1 (no change): one request per connection, JSON-lines, unix sockets + exec pipe, unlock agent protocol.

### 3.3 Fuzzing targets (every parser of untrusted input)

| Target | Input source | Entry |
|---|---|---|
| Broker request line + `Req` decode | agent / container / sidecar client | `crates/pazz-broker/src/lib.rs:223-253`, `:283` |
| Relay host `Ask<Req>` decode | container | `src/container.rs:408-411` |
| Relay `Reply<Value>` decode | host (semi-trusted) | `src/container.rs:538-542` |
| `map_path` + canonicalise + allow check | container `cwd` | `crates/pazz-broker/src/lib.rs:875-916`, `:431-445` |
| Name validation `target`/`existing`/`store::check_name` | any client | `crates/pazz-broker/src/lib.rs:932-960` |
| `runner::select` (`only`) and `env_name` | any client | `src/runner.rs:7-31` |
| `grants::parse_all` | `access.argv` | `crates/pazz-core/src/grants.rs` (`parse_all`) |
| Dialog/log sanitisers `ops::dialog_text`, `guard::clean` (property tests: no control/bidi chars, length bound) | any client | `src/ops.rs:438`, `src/guard.rs:350` |
| HTTP head parse, `rewrite`, `copy_body`, `chunk_size`, `read_line` | `pazz run` tunnel (agent) | `crates/pazz-proxy/src/gateway.rs:27-85`, `:277-388`, `crates/pazz-proxy/src/lib.rs:256-266` |
| Upstream response `respond` + `EchoMask` (differential: no needle survives any split) | remote API host | `crates/pazz-proxy/src/gateway.rs:133-231`, `:403-459` |
| Local proxy `read_head_from`, `proxy_auth`, CONNECT target | local TCP peer | `crates/pazz-proxy/src/local.rs:266-269`, `:350-385` |
| PG `client_startup`, `read_msg`, `cstrings` | agent | `crates/pazz-pg/src/lib.rs:139-217` |
| PG `login`, `scram_final` | remote DB server | `crates/pazz-pg/src/lib.rs:366-480` |
| PG URL `parse`, `pct_decode` | vault value (semi-trusted) | `crates/pazz-pg/src/lib.rs:38-94` |
| Container mounts JSON, `host_path` | engine output (semi-trusted) | `src/container.rs:185-227` |
| Deploy token decode | sidecar env/file | `src/deploy.rs:216-235` |
| Unlock agent `Req` decode, base64, `crypto::decrypt` | same-user process | `src/agent.rs:525-591` |

### 3.4 Open questions

1. **Placeholders in containers.** Carrying tunnels over the exec pipe needs stream multiplexing (`docs/dev-containers.md:131`, `:155`). Should v1 reserve an envelope field (`stream` id) now so the relay format doesn't need v2? *Not reserved in v1; still open. Tunnels into containers would change what the pipe carries, so they need version 2 or a new op an older host answers `unsupported`.*
2. **MCP exposure.** Which ops, if any, may an MCP server expose? Proposal to decide: never `env` (values) or tunnels; `names/ls/find/info/envs/request/access` only. Is an MCP server a broker client (same peer checks) or a broker role?
3. *Decided (v1): lenient, see item 5 of §3.2.* **Unknown fields.** Strict (`deny_unknown_fields`, item 5) vs lenient forward compat. Strict is easier to audit; it forces capability negotiation for every addition.
4. *Decided (PR #41): own uid only.* **Deploy sidecar without `--for`.** Acceptable default (any uid that can reach the socket, 0666), or require `--for` / an explicit `--any-user`?
5. *Done (PR #44).* **Terminal confirm parity.** Should `--confirm` (terminal) get the same quiet period and session allow-list as dialogs (`crates/pazz-broker/src/lib.rs:1014-1043`)?
6. **Native Windows broker.** Is a named-pipe broker planned? If so, peer auth (client process token / SID, session ancestry by process tree) must be specified before freezing.
7. *Fixed (PR #40): `names` uses the held list, no decrypt.* **`names` decrypts without approval.** In held/no-hosted mode `names` decrypts host-tagged values to test for a Postgres URL (`crates/pazz-broker/src/lib.rs:539-552`). Should "is Postgres URL" become metadata so no decrypt happens before approval?
8. **Error detail to other accounts.** Should `err` text for non-container callers also avoid host paths (`crates/pazz-broker/src/lib.rs:437`, `:444`), or is that acceptable for same-machine accounts?
9. **Relay concurrency.** Keep strictly sequential (a dialog blocks every container request), or allow concurrent ids now that the envelope has them?
10. *Decided (v1): kept, marked not verified (§1.3).* **`argv` in `env`.** It is agent-claimed and only displayed/logged. Keep in core v1, or move to an optional `purpose` string?

---

## Part 4. Unlock agent protocol (internal, not frozen)

Separate process holding the decrypted vault identity for one vault; used by the broker and the human's own `pazz` invocations. Not reachable from sandboxes. Not proposed for freezing: same binary on both ends.

### 4.1 Transport

| Platform | Endpoint | Protection |
|---|---|---|
| unix | `$XDG_RUNTIME_DIR/pazz/<vault>.sock`, else `/tmp/pazz-<uid>/pazz/<vault>.sock` (`src/agent.rs:37-42`) | base dir no group/world write, leaf dir 0700-equivalent, both owned by uid (`src/agent.rs:104-122`); socket 0600 (`src/agent.rs:469`); peers detected as sandboxed refused (`src/agent.rs:517-525`); **no uid check** (file perms only) |
| Windows | named pipe, `interprocess` namespaced name `pazz-agent-<USERNAME>-<vault>` (`src/agent.rs:95-99`) | library default pipe security; **no sandbox/peer check**; no server identity check by clients. *Fixed in code (PR #44), untested on Windows (issue #43): the pipe's DACL admits only the user, who owns it, and clients refuse a pipe owned by anyone else (`agent::pipe`)* |

Spawn: `pazz __agent <ttl secs> <vault>`, identity on stdin, own session/process group (`src/agent.rs:368-394`); hardened against core dumps/ptrace on unix (`src/agent.rs:427-439`). TTL on wall clock (`src/agent.rs:472-480`).

### 4.2 Framing

One JSON line each way, one request per connection (`src/agent.rs:243-256`, `:525-595`). Request ≤16 MiB (`src/agent.rs:494`). **No read timeout**; thread per connection (`src/agent.rs:483-489`). *Fixed (PR #44) on unix: 5 s to send the request (`agent::read_request`).*

### 4.3 Messages

`Req {op: string, data: string = ""}`, `Resp {ok: bool, data: string = "", err: string = ""}` (`src/agent.rs:19-33`).

| `op` | `data` in | `data` out | Notes |
|---|---|---|---|
| `ping` | — | seconds left | used for `is_unlocked`, `remaining`, `refusal` (`src/agent.rs:258-297`) |
| `decrypt` | base64 (standard) age ciphertext | base64 plaintext | any ciphertext for this identity (`src/agent.rs:540-555`) |
| `sign` | base64 message | base64 64-byte signature | message MUST start with `pazz-manifest-v1\0` (`crates/pazz-store-age/src/manifest.rs:19`, `src/agent.rs:556-573`) |
| `signer` | — | public signer key | `src/agent.rs:574-578` |
| `lock` | — | `{"ok":true}` (written raw) | socket removed before reply, then process exits (`src/agent.rs:579-585`) |
| other | — | `err: "unknown op"` | |

Sandboxed peer: request read (to avoid RST), then fixed refusal line (`src/agent.rs:517-524`).
