# Broker protocol

Status: **pazz broker protocol v1, implemented.** Part 1 is the protocol, normative: what a client or another broker implementation must do. Part 2 describes how pazz's brokers behave behind it (peer checks, approvals, placeholders and their tunnels, the container relay, the deploy sidecar). Part 3 records what v1 deliberately left out, the parsers to fuzz, and the open questions. Part 4 documents the separate unlock-agent protocol, which is internal and not frozen.

Keywords MUST / MUST NOT / SHOULD / MAY are used as in RFC 2119.

Code is cited by module and function: `pazz_broker::answer` (the rules), `pazz_broker::handle` (the unix socket server), `pazz_core::wire` (`Req`, `Resp`, `Code`, `VERSION`), `pazz_sandbox_container::{serve, relay}` (the container's exec pipe), `pazz_proxy` and `pazz_pg` (the placeholder tunnels) and `src/broker.rs` (`pazz broker` and the CLI's client).

---

## Part 1. pazz broker protocol v1

A client asks a broker, over a local socket, for what a directory's scope holds: names, metadata, and (`env`) values to run a command with. The broker decides on its own: who is asking comes from the kernel, never from the request, and what may be released comes from how the broker was started. The protocol carries requests and answers; the rules behind them are [core-policy.md](core-policy.md)'s.

### 1.1 Brokers and transports

| Broker | Started by | Transport | Who may connect |
|---|---|---|---|
| Session broker | `pazz claude` / `pazz codex`, which run `pazz broker --for <own uid> --allow <project> --session <launcher pid> …` | unix socket `/tmp/pazz-broker-<uid>/agent-<launcher pid>.sock` | the same uid, and only processes descending from the session's launcher |
| Account broker | `pazz broker --for <user> --allow <dir>…` | unix socket, `--socket` or `/tmp/pazz-broker-<uid>/broker.sock` | the uids named by `--for` |
| Deploy sidecar | `pazz deploy serve --socket <path> [--for <user>]` | unix socket at `--socket` | its own uid, or those named by `--for` |
| Container host | `pazz container` (and `pazz claude`/`codex` on Windows) | the relay's socket inside the container (`/tmp/pazz-relay/broker.sock`, or `pazz relay --socket`), carried to the host over the container engine's `exec` pipe (§1.9) | any process in the container: the container is the boundary |

A client finds its broker in `PAZZ_BROKER` (a socket path). Every broker answers with the same rules (`pazz_broker::answer`); they differ only in the policy they were started with (which directories, environments, approvals, whether host-tagged secrets become placeholders). There is no native Windows broker (`pazz broker` refuses to start there): on Windows the protocol is spoken only through a container's relay.

A unix-socket broker MUST check the peer's uid (and, for a session broker, its ancestry) with the kernel **before reading the request** (§2.1); a refused peer gets an error answer (`refused`) without its request being read, so a client MUST read the answer even when writing its request failed. The socket's directory MUST be owned by the broker's user and not writable by group or others (`pazz_broker::secure_dir`, which creates it `0711` if missing); the socket itself is `0666`, since the kernel-reported uid decides who gets an answer. The relay inside a container creates its directory without checks and makes its socket `0666`.

Each connection to a unix-socket broker is served on its own thread (`pazz_broker::serve_connections`), and each answer opens its own view of the vault, so answers run concurrently; writes to one vault take turns on its file lock. The relay serves one connection at a time (§1.9).

### 1.2 Framing

- One request per connection. The client writes one UTF-8 JSON object terminated by `\n` and sends nothing more until it has read the answer; the broker writes one JSON object terminated by `\n`.
- Request: at most 64 KiB, read within 5 s of connecting. A request ended by EOF instead of `\n` is accepted. A request that is too large, too slow, not UTF-8, or not a JSON object of the shape below is answered `bad_request`; so are bytes that arrive behind the `\n` in the same read.
- Answer: less than 1 MiB. A broker whose answer would be 1 MiB or more answers `too_large` instead (and revokes any placeholders it issued for it). A client MUST bound its read at 1 MiB (`pazz_broker::MAX_RESPONSE`).
- The broker gives up writing after 5 s.
- After the answer, the connection is closed, except: an answer carrying placeholders makes it a **lease** (§1.7), and an accepted `proxy` or `pg` request turns it into a **tunnel** (§1.8).

### 1.3 Requests

Every field but `op` may be omitted; omitted fields take the default shown. Fields a broker doesn't know MUST be ignored (§1.10).

| Field | Type | Default | Meaning |
|---|---|---|---|
| `op` | string | required | the operation (§1.5) |
| `version` | integer | absent | the protocol version the client speaks: `1`. Absent means a client from before v1, answered as v1 |
| `cwd` | path string | `""` | the directory the client works in; decides scope and project. Ignored by `hello`, `proxy`, `pg`, and by the deploy sidecar |
| `env` | string or null | null | the environment; null is the shared values only. A broker gives no string a special meaning: `"none"` is refused like any environment it doesn't allow |
| `argv` | string[] | `[]` | `env`: the command the values are for, shown to the person and logged, **not verified**. `access`: the grant words |
| `name` | string | `""` | a secret's name relative to `cwd`'s scope (no leading `/`, no `@env` part); `find`: the search pattern |
| `value` | string or null | null | `insert`: the value. Never sent back |
| `keywords` | string[] | `[]` | `request`, `generate`, `insert`, `tag` |
| `description` | string or null | null | the same; `access`: the reason shown to the person |
| `length` | integer or null | null (25) | `generate`: 1 to 1024 |
| `no_symbols` | bool | `false` | `generate` |
| `force` | bool | `false` | `request`, `generate`, `insert`: replace an existing entry |
| `only` | string[] | `[]` | `env`: release only these (secret or variable names) |

A first-party client sends `version: 1` on every request.

### 1.4 Answers

| Field | Type | Present | Meaning |
|---|---|---|---|
| `ok` | bool | always | success |
| `version` | integer | `hello` only | the version this broker speaks |
| `code` | string | every failure | why it failed, from the closed set of §1.6 |
| `err` | string | always (`""` on success) | why it failed, for a person; never parsed |
| `env` | `[[variable, value], …]` | always (empty but for `env`) | the values released |
| `names` | string[] | always (empty where §1.5 names none) | names, or lines of text for a person |
| `notes` | string[] | always (empty but for `env`) | exposure and expiry warnings for what was released: names and dates, never values. The sidecar sends none |
| `placeholders` | `[{var, token, host, pg_database?}]` | always (empty but for `env`) | host-tagged secrets as tokens (§1.7); `pg_database` is omitted when null |

`code` and `version` are omitted when absent, so a success reads exactly as it did before v1: `{"ok":true,"err":"","env":[],"names":[],"notes":[],"placeholders":[]}`.

### 1.5 Operations

What each broker serves is the policy table's ([core-policy.md](core-policy.md), `pazz_core::policy::COMMANDS`, looked up with `policy::by_op` and `policy::allows`): an op a broker doesn't serve is answered `unsupported`. All ops but `hello`, `proxy` and `pg` are then checked as §2.2 lists: `cwd` lies in a served directory (canonicalised once; for a container, mapped through its mounts first, §2.8); `env` is allowed by the broker and, if protected, opened to it; the served scope is not the whole vault; `cwd`'s scope lies within it. The sidecar skips these: it serves one folder whatever `cwd` says (§2.9).

| `op` | Purpose | Uses | Success | Served by |
|---|---|---|---|---|
| `hello` | version handshake | `version` | `version` | every broker, to any accepted peer |
| `env` | values to run a command with | `cwd, env, argv, only` | `env`, `notes`, `placeholders` | all |
| `names` | the variables `env` would release, no values | `cwd, env` | `names` = variables | all |
| `ls` | entries in scope | `cwd, env` | `names` = store paths | all |
| `envs` | environments | `cwd, env` | `names` = lines `current  X`, `allowed  Y[ note]`, `refused  Z` | all but the sidecar |
| `find` | search names, keywords, descriptions | `cwd, env, name` | `names` = lines `path[ metadata]` | all but the sidecar |
| `info` | one entry and its other-environment siblings | `cwd, env, name` | `names` = lines | all but the sidecar |
| `request` | ask the person to type a value | `cwd, env, name, keywords, description, force` | `names = ["stored <path>"]` | all but the sidecar |
| `generate` | store a random value | `cwd, env, name, length, no_symbols, keywords, description, force` | `names = ["stored <path>"]` | all but the sidecar |
| `insert` | store the client's value | `cwd, env, name, value, keywords, description, force` | `names = ["stored <path>"]` | all but the sidecar |
| `tag` | set keywords and description | `cwd, env, name, keywords, description` | — | all but the sidecar |
| `rm` | remove one entry | `cwd, env, name` | — | all but the sidecar |
| `access` | ask the person to widen the sandbox | `cwd, argv, description` | `names = [what was granted]` | `pazz claude`'s session broker only (a session broker started with `--held`) |
| `proxy`, `pg` | open a placeholder tunnel | — | `{"ok":true}`, then raw bytes (§1.8) | brokers that issue placeholders (not the container host) |

`names` lines other than variables, store paths and `stored <path>` are for a person and may change within v1. The sidecar serves exactly one folder: `env`, `names` and `ls` take no `env`, and `ls` lists the folder's direct entries.

`info`, `tag` and `rm` find an entry in the selected environment first, then among the shared values. `request`, `generate` and `insert` write to `<scope>[/@<env>]/<name>`, after the name passes `pazz_core::check_name`. `request`, `generate`, `insert` and `rm` refuse a shared entry that a protected environment would inherit (`pazz_core::write::check_shared`); each write is the same function a direct command calls (`pazz_core::write`). `tag` cannot set hosts, reach, expiry or exposure: those are a person's.

Rules every broker enforces (the invariants an auditor checks):

1. Who is asking is decided before the request is read (§1.1).
2. Approval (`--confirm`, a protected environment) is decided before any value is decrypted. After a "no", no new dialog for 60 s (`declined`); a dialog or terminal prompt unanswered for 5 minutes is `no_answer`, not a "no", and starts no quiet period. "For this session" is never offered in a protected environment.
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
| `unsupported` | this broker doesn't serve this op | unknown op; `envs`/`find`/`info` or any write at a sidecar; `access` outside `pazz claude`; `proxy`/`pg` where no placeholders are issued | not retry |
| `refused` | the request is outside this broker's policy | peer uid or session; `cwd` outside the served directories; environment not allowed or protected; a change in a protected environment; a host-tagged secret that can't be served here; settings not yet reviewed; an expired or rolled-back deployment; a store refusing an agent's change | not retry |
| `not_found` | no such entry | `info`/`tag`/`rm` of a missing name; `only` naming a variable the scope doesn't have | — |
| `exists` | the entry exists and `force` wasn't given | `insert`, `generate`, `request`; a new protected-environment entry whose name was taken meanwhile | keep it, or retry with `force` |
| `declined` | the person said no | denied or cancelled a dialog, or within a minute of a "no" | not retry soon |
| `no_answer` | the dialog closed unanswered | 5 minutes passed | ask again later |
| `busy` | too many tunnels or placeholders in flight | the tunnel pool is full; 10 000 placeholder tokens live | retry |
| `too_large` | the answer would exceed 1 MiB | many large values | ask for fewer (`only`) |
| `internal` | anything else | a store, git or file error | report it |

`err` is the human reason (`format!("{e:#}")` of the error chain, names cleaned with `pazz_core::clean`); for a container it never names host paths. A failure is coded where it is raised (`pazz_core::Coded`, `Code::on`); one raised without a code answers `internal` (`Code::of`).

### 1.7 Placeholders and leases

Where a broker issues placeholders (every broker but the container host), each host-tagged secret `env` releases is answered as a `placeholder` instead of a value: `token` is `pazz_` + 64 hex characters (32 random bytes), usable only at `host`, and only through tunnels (§1.8) opened by the uid and, where the kernel reports it, the process that received it. A Postgres URL also carries `pg_database`. Every check runs before any token is issued (§2.4).

An answer with placeholders is a **lease**: the client keeps the connection open while the tokens are in use and closes it when the run ends; the broker revokes the tokens when the connection closes or fails. Bytes the client sends on a lease are discarded.

### 1.8 Tunnels

`{"op":"proxy"}` (HTTP) or `{"op":"pg"}` (Postgres) ask for a tunnel. The broker answers `{"ok":true}\n` and from then on the connection carries the tunnel's own protocol, raw bytes both ways ([§2.6](#26-http-tunnel), [§2.7](#27-postgres-tunnel)). Refusals (`unsupported_version`, `unsupported`, `refused` for an expired deployment, `busy`) are answers as in §1.4. A tunnel is authorised only by the token it carries; `cwd` is not checked. Each accepted tunnel holds a slot of its pool (HTTP 64, Postgres 32) and runs on its own thread.

### 1.9 The container relay

`pazz relay` inside the container listens on its socket with the framing of §1.2 and forwards each request to the host over the `exec` pipe, one JSON line each way, at most 1 MiB per line:

```
relay → host   {"id":<u64>,"req":<request>}\n
host  → relay  {"id":<u64>,"resp":<answer>}\n
```

One request is in flight at a time; ids start at 1 and increase. The relay answers its client with `resp`, and skips lines carrying another id or none it can read. The host answers a line it can't parse with `bad_request` (id 0 if it has none) and keeps serving; an answer of 1 MiB or more becomes `too_large`. A request the relay can't read is answered `bad_request` by the relay itself; when the host stops, the relay answers `internal` and exits. The host maps `cwd` through the container's bind mounts of the project (§2.8) and gives a missing path and one outside the project the same answer, so the container can't probe the host.

The relay decodes the request and the answer into its own `Req` and `Resp` and encodes them again, so it forwards only the fields it knows: a field added within v1 crosses a relay only once the relay knows it. The envelope is not versioned: the relay forwards the client's `version` in `req`, and the host checks it as any broker does.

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

A previous-release `pazz` in a deployed agent's container can therefore keep using an upgraded sidecar, and an upgraded `pazz` can use a sidecar not yet upgraded, losing only the codes. Windows' agent image is built from the host's own commit, so its relay always matches; a dev container installs whatever release it was given, and nothing checks that it matches the host.

### 1.11 Limits

| Item | Limit |
|---|---|
| Request | 64 KiB, within 5 s |
| Answer | under 1 MiB; write timeout 5 s |
| Relay ↔ host line | 1 MiB |
| `generate` length | 1–1024 (default 25) |
| Live placeholder tokens | 10 000 per broker |
| Concurrent tunnels | HTTP 64, Postgres 32 per broker; 256 connections on each `pazz run`'s local port |
| Tunnel acknowledgement read by the client | 64 KiB |
| HTTP tunnel | head 64 KiB within 30 s; body 64 MiB |
| Postgres tunnel | startup 8–10 000 bytes within 30 s; messages from the server 1 MiB |
| Dialogs | 5 minutes; 60 s quiet after a "no" |
| Logged `argv` | first 20 arguments, each cleaned |

### 1.12 Conformance

Suite B (`tests/conformance_broker.rs`, mapped in [tests/CONFORMANCE.md](../../tests/CONFORMANCE.md)) checks a running broker with raw lines, as a third-party client sends them: B1 `hello`, B2 another major version refused on every op, B3 a client from before v1 answered as before, B4 unknown fields ignored, B5 a code from the closed set on every failure, B6 `pazz` branching on the code. Unit tests of `answer` with a fake host (`pazz-broker` `answer_tests`) pin each decision's code.

---

## Part 2. Behaviour in detail

How pazz's brokers carry out Part 1. A second implementation of the protocol needs Part 1; one that must also keep pazz's guarantees needs this part too.

### 2.1 Peer authentication and session binding

All in `pazz_broker::handle`, before the request is read:

| Check | How | Applies to |
|---|---|---|
| Kernel uid | macOS `getpeereid`, Linux `SO_PEERCRED` (`pazz_broker::peer_uid`). Allowed only if the broker's uid list holds it; an empty list answers nobody | every unix-socket broker |
| Session ancestry | the peer is pinned first (`pazz_broker::peer::peer`: macOS the audit token's pid and pid version; Linux `SO_PEERPIDFD` on 6.5+, else `pidfd_open`), its parent chain is walked up to the launcher's pid, at most 256 steps (`peer::descends_from`), and it must still be the same process afterwards (`Peer::still_running`). A process reparented away (`nohup`, `setsid`, a double fork) fails; so does a peer the kernel can't pin (Linux before 5.3) | session broker (`--session`) |
| Container boundary | none at the relay; the host answers whatever arrives over the exec pipe as the container | container host |

Uid lists: a session broker its own uid; an account broker the `--for` users; the sidecar its own uid, or the `--for` users; the container host none (the relay path never reaches `handle`). A peer refused on either check gets `refused` and its request is not read.

The deploy token is not a client credential: it configures the sidecar (machine key, folder, pinned signers, rollback floor, expiry). The sidecar's clients are known only by uid.

### 2.2 Request processing order

`pazz_broker::answer`, for every caller:

1. `version` absent or 1, else `unsupported_version` (`check_version`).
2. `hello` is answered.
3. A deployment goes to `answer_fixed` (§2.9).
4. The op must be one this caller may use (`policy::by_op`, `policy::allows`), else `unsupported`.
5. A container's `cwd` is mapped through its mounts (§2.8); then `cwd` is canonicalised, once.
6. `cwd` must lie under a served directory (`--allow`). A container gets one answer for a missing path and one outside the project.
7. The vault is the broker's `--vault`, or the one bound to the project; a served linked worktree counts as its main project, as settled when the broker started (`src/broker.rs` `worktree_homes`), never re-read.
8. `env` must be in the broker's allowed environments, and a protected one must be opened to it (`--allow-protected`) (`pazz_core::policy::check_env`).
9. In an opened protected environment, `generate`, `tag`, `rm`, and `insert`/`request` with `force` are refused.
10. The served scope must not be the whole vault; `cwd`'s scope must hold no `@env` level and lie within the served scope.
11. Parent scopes are included only with `--include-parents` (`policy::floor`).
12. The op runs.

Each request reads the vault afresh; after a dialog it forgets what it read and reads again (`pazz_broker::dialog`, `Vault::forget`), since the vault may have changed while the dialog was open.

### 2.3 Approvals

Modes (`pazz_broker::Confirm`): `Off`; `Terminal` (`pazz broker --confirm`, `[y/N]` on `/dev/tty`); `Dialog` (`pazz broker --confirm-dialog`, used by `pazz claude --confirm`; `pazz container --confirm`). Opening a protected environment (`--allow-protected`) turns approval on for `pazz claude` and `pazz container`; `pazz broker --allow-protected` without a confirm mode refuses to start.

An `env` release (`approved`, `pazz_core::approval::Approvals::approve`):

1. `Off`: allowed.
2. Outside a protected environment, if every store path to release was allowed for the session, allowed without asking. In a protected environment every release is asked, even of shared entries allowed for the session under another environment.
3. Within 60 s of a "no": `declined` (`Approvals::check_quiet`).
4. Asked: in a dialog (`Host::ask_approval`), the secret names (up to 400 characters), environment, scope and the agent-claimed command (first 12 arguments, up to 160 characters, marked "not verified"), all through `pazz_core::dialog_text`; at the terminal the same on one line. Answers: deny, once, or for the session (`a` at the terminal), the last never offered in a protected environment.
5. Deny or cancel starts the 60 s quiet period; no answer within 5 minutes, in a dialog or at the terminal (`tty_line`), is `no_answer` and starts none.

All of it happens before any value is decrypted. A new entry in an opened protected environment (`Approvals::approve_new`) is asked every time, never for the session, and its name and the variable it would become must be free before and after the dialog (`pazz_core::write::still_free`). Only ops on the allow-list `pazz_core::policy::opened_allows` run in an opened protected environment. `request` asks the person for the value itself (`Host::ask_value`); `access` asks for the grant (`Host::request_grants`). Both observe the quiet period, and only a "no" starts it (`Approvals::quiet_after`): the value dialog closing unanswered after 5 minutes is `no_answer`, and no desktop or an empty value is an error that starts none. Keywords and a description are checked (`bad_request`) before any dialog.

### 2.4 Issuing placeholders

`pazz_broker::release`, for each entry `env` selects, checks everything before a token is issued:

| Condition | Result |
|---|---|
| a Claude session (`--held`) or `--no-hosted`, tagged, and the value is a Postgres URL | goes on to a placeholder |
| a Claude session, tagged, and the entry not among those Claude Code's proxy holds | `refused` |
| otherwise in those modes, tagged | withheld; `not_found` if `only` names it |
| placeholders issued, tagged, the variable starts with `AWS_` | `refused` (only Claude Code's proxy re-signs AWS requests) |
| placeholders issued, tagged only with wildcard hosts | `refused` |
| placeholders issued, a Postgres URL whose host isn't the tagged host | `refused` |
| placeholders issued, tagged | a token from `pazz_proxy::Registry::issue`; the first relay that claims the value (Postgres, then HTTP) carries it |
| no placeholders (container host) | released as a value |

`Registry::issue_all` issues all or none. A token is unusable until bound to its owner, the uid and (where the kernel names it) pid of the connection that asked (`Registry::bind`, just before the answer is written); a tunnel finds it only with that same owner (`Registry::lookup`, `Registry::find`). Across pid namespaces, as for a sidecar, the kernel names no pid and the uid alone decides. The broker revokes the tokens when the lease's connection reads EOF or fails, or when its answer could not be written.

### 2.5 `pazz run`'s local port

The client (`src/broker.rs` `client_run`) keeps the lease open for the run and opens a loopback port (`pazz_proxy::listen`). The command's environment comes from each placeholder's relay (`Relay::command_env`) and from the port (`Local::env`):

- HTTP: `VAR=<token>`, `VAR_BASE_URL=http://127.0.0.1:<port>/VAR`, and `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` for those hosts unless already set.
- Postgres: `VAR=postgres://pazz:<token>@127.0.0.1:<port>/<db>?sslmode=disable`.
- Unless the user has `HTTPS_PROXY` of their own: a per-run CA (path length 0), `HTTPS_PROXY`/`https_proxy=http://pazz:<secret>@127.0.0.1:<port>` with a 32-byte random secret, `NODE_USE_ENV_PROXY=1`, `NO_PROXY`/`no_proxy` with `127.0.0.1,localhost` added, and the CA in `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`, `NODE_EXTRA_CA_CERTS`.

On Linux the port answers only connections whose other end belongs to the same uid (`local::same_user`, from `/proc/net/tcp`); elsewhere the token and the proxy secret decide. Per connection (`local::tunnel`): a first byte `0x00` is Postgres (`pg` tunnel). `CONNECT` without the proxy secret is answered `407`; with it, a tagged host on 443 is opened with the run's CA and sent on as a base-URL request (`local::intercept`), any other target passed through untouched. Anything else is HTTP (`proxy` tunnel). The tunnel request is opened by `local::open_broker`, which sends nothing after its line until the broker has accepted.

### 2.6 HTTP tunnel

`pazz_proxy::gateway::serve`, one request per tunnel:

1. The head within 30 s, at most 64 KiB, parsed strictly (`gateway::parse_head`): ASCII, CRLF only, an origin-form target, no `CONNECT`, HTTP/1.0 or 1.1, token-character header names, one `Content-Length` or `Transfer-Encoding: chunked`, never both. Otherwise `400`.
2. The token is looked for in the target, every header value and Basic-decoded `Authorization`, among this owner's HTTP tokens only (`Registry::find`). None: `401`.
3. `gateway::rewrite`: refused if another `Authorization` without the token is present, or the value holds control characters; the first path segment (`/VAR`) dropped; the token replaced by the value (percent-encoded in the path); `Host:` set to the tagged host; hop-by-hop, `Proxy-Authorization`, `Accept-Encoding`, `Expect`, `Upgrade`, `TE`, `Trailer` dropped; `Accept-Encoding: identity` and `Connection: close` added.
4. TLS to `host:443`, verified against the webpki roots (`pazz_proxy::http::connect`); the body copied by length or re-framed chunk by chunk without extensions or trailers, at most 64 MiB (`gateway::copy_body`).
5. The response (`gateway::respond`): interim `1xx` passed on; a transfer coding other than `chunked`, or a `Content-Encoding` other than `identity`, is `502`; chunked bodies de-chunked; every byte through `EchoMask`, so an echo of the value is masked in any split; `Connection: close`.

### 2.7 Postgres tunnel

`pazz_pg::serve`:

1. The client's startup within 30 s: SSL and GSS requests answered `N`; a startup message of 8 to 10 000 bytes; cancel requests refused (`client_startup`).
2. The broker asks for a cleartext password; the client's password is the token. It must be this owner's, its value a Postgres URL, and the URL's host the tagged host.
3. Upstream as the URL's `sslmode` says (`pazz_pg::upstream`); login with SCRAM-SHA-256, the server's signature checked and 4 096 to 1 000 000 iterations accepted (`scram_final`), a cleartext password sent only with `verify-ca`/`verify-full`, MD5 refused (`pazz_pg::login`). The client's `user`, `database` and `replication` parameters are dropped, its others passed on.
4. Then bytes both ways on one thread (`pazz_pg::relay`); every second the token must still be live, else the session ends with an error to the client.

Messages read from the server are at most 1 MiB each (`read_n`).

### 2.8 Container relay

The mounts (`pazz_sandbox_container::project_mounts`): bind mounts from `<engine> inspect` whose source, after Docker Desktop, WSL and podman-machine prefixes are translated (`host_path`), canonicalises to the project or a path inside it. A container with none is not served.

Path mapping (`pazz_broker::map_path`): a `cwd` with any `..` component is refused, and on Windows one with a drive prefix or a `:` in a component; the longest mount destination it lies under wins, and the rest is joined on (`host_join`). The result is then canonicalised on the host and must still lie under the project (§2.2).

The host (`pazz_sandbox_container::serve`) and the relay (`pazz_sandbox_container::relay`) are sequential: one request at a time, so an open dialog holds every other request from that container. The container host issues no placeholders: tagged values go into the container as values, after the project's settings were reviewed (`Host::settings_reviewed`).

### 2.9 Deploy sidecar

`src/deploy.rs` `serve` starts a broker with one folder (`fixed`), no `--allow`, no approvals, and placeholders. `pazz_broker::answer_fixed`:

- holds `pazz_broker::CHECKOUT` for reading, so a refresh (`git reset --hard` under the write lock, `refresh_checkout`) never interleaves with an answer;
- checks the token's expiry, vault id and rollback floor against the checkout on every request (`Host::still_serving`, `deploy::serving_still_valid`), and so does every tunnel (`pazz_broker::proxy`);
- refuses any `env` field;
- serves `env` and `names` from the folder's direct entries (`runner::folder_entries`) and `ls` from its direct children; everything else is `unsupported`.

### 2.10 History

Before v1 the protocol was unversioned ("v0"): no `version`, no `hello`, no `code`, so clients matched `err` text. v1 added the three, only as additions, so v0 clients keep working (§1.10). The review of v0 that led to v1 also bounded the client's read, typed and wiped the relay's buffers, kept the relay serving after a bad frame, pinned session peers and bound placeholders to their run; see [CHANGELOG.md](../../CHANGELOG.md).

---

## Part 3. Decisions and open questions

### 3.1 Decisions

What v1 deliberately left out. Each can come later only as an addition an older peer may ignore, or as v2 (§1.10).

- **No capabilities.** A first-party client knows what its broker serves from how it was started; a third-party client learns it from `unsupported`, which the policy table already gives every op a broker doesn't serve. A `caps` field can be added to `hello` within v1 if a client needs it.
- **Unknown fields ignored, not refused.** Strict decoding would refuse every request of a newer client at an older broker, which mixed-version fleets (a sidecar and the agents beside it) can't afford. The risk strictness addressed, a security-relevant field an older broker ignores, is ruled out by the rule that a field a client needs honoured needs v2.
- **Flat request.** One `Req` with every field, not one shape per op: per-op shapes would add audit precision but break every older peer for no change in what is enforced.
- **`proxy` and `pg` keep their names.** A single `tunnel` op with a kind changes no boundary and would break clients of the release before at an upgraded sidecar.
- **`names` stays unstructured.** §1.5 fixes which lines are data (variables, store paths, `stored <path>`); the rest is text for a person. Structured answers can be added as new fields.
- **Eleven codes, split only where a client acts differently.** Every policy refusal is `refused` (none can be retried); a read-only sidecar is `unsupported`; a rate limit is `declined`.
- **`hello` optional, no handshake on the exec pipe.** Every request carries its version; a mandatory `hello` would cost every command a second connection.

### 3.2 Fuzzing targets (every parser of untrusted input)

| Target | Input source | Entry |
|---|---|---|
| Request line and `Req` decode | agent / container / sidecar client | `pazz_broker::read_request`, `pazz_broker::handle` |
| Host's `Ask<Req>` decode | container | `pazz_sandbox_container::serve` |
| Relay's request and `Reply<Resp>` decode | container client; host (semi-trusted) | `pazz_sandbox_container::relay` |
| Path mapping, canonicalise, allow check | container `cwd` | `pazz_broker::map_path`, `pazz_broker::answer` |
| Name validation | any client | `pazz_broker::target`, `existing`, `pazz_core::check_name` |
| `only` selection | any client | `pazz_core::select`, `pazz_core::env_name` |
| Grant words | `access` `argv` | `pazz_core::grants::parse_all` |
| Dialog and log sanitisers (property tests: no control or bidi characters, length bound) | any client | `pazz_core::dialog_text`, `pazz_core::clean` |
| HTTP head, token search, rewrite, body | `pazz run` tunnel (agent) | `pazz_proxy::gateway::{parse_head, rewrite, copy_body, chunk_size}`, `pazz_proxy::read_line`, `Registry::find` |
| Upstream response and echo mask (differential: no needle survives any split) | remote API host | `pazz_proxy::gateway::respond`, `EchoMask` |
| Local port head, proxy auth, `CONNECT` target | local TCP peer | `pazz_proxy::local::{read_head_from, proxy_auth, tunnel}` |
| Postgres startup and messages | agent | `pazz_pg::{client_startup, read_msg, cstrings}` |
| Postgres login, SCRAM | remote database server | `pazz_pg::{login, scram_final}` |
| Postgres URL | vault value (semi-trusted) | `pazz_pg::{parse, pct_decode}` |
| Container mounts JSON | engine output (semi-trusted) | `pazz_sandbox_container::{project_mounts, host_path}` |
| Deploy token | sidecar environment or file | `src/deploy.rs` `token` |
| Unlock agent request, base64, decrypt | same-user process | `src/agent.rs` `handle`, `pazz_store_age::crypto::decrypt` |

### 3.3 Open questions

1. **Placeholders in containers.** The relay carries one line per request, not a stream, so the container host releases tagged values as values. Tunnels over the exec pipe need stream multiplexing; that changes what the pipe carries, so it needs v2 or a new op an older host answers `unsupported`.
2. **MCP exposure.** Which ops, if any, may an MCP server expose? Proposal: never `env` or tunnels; `names`, `ls`, `find`, `info`, `envs`, `request`, `access` only. Is an MCP server a broker client (same peer checks) or a broker of its own?
3. **Native Windows broker.** If a named-pipe broker comes, its peer authentication (the client's process token and SID, session ancestry by process tree) must be specified first.
4. **Error detail to other accounts.** `err` for callers other than a container may name host paths (`directory not accessible to the broker: …`, `… is not a directory this broker serves`). Acceptable for same-machine accounts, or should they get the container's uniform answer?
5. **Relay concurrency.** The relay and host are strictly sequential, so a dialog blocks every container request. Allow concurrent ids, which the envelope already carries?

---

## Part 4. Unlock agent protocol (internal, not frozen)

A separate process holding the decrypted vault identity for one vault; used by the broker and the person's own `pazz` invocations. Not reachable from sandboxes. Not proposed for freezing: the same binary is on both ends. All in `src/agent.rs`.

### 4.1 Transport

| Platform | Endpoint | Protection |
|---|---|---|
| unix | `$XDG_RUNTIME_DIR/pazz/<vault>.sock`, else `/tmp/pazz-<uid>/pazz/<vault>.sock` (`sock_path`) | both directories owned by the user, the base not group/world-writable, the leaf with no group/world access, created `0700` (`secure_dirs`, checked by server and client); socket `0600` (`serve`); a peer detected as sandboxed is refused (`handle`, `pazz_broker::peer::sandboxed`: macOS `sandbox_check_by_audit_token`; Linux `NoNewPrivs` gained or another mount, network or user namespace). No uid check: file permissions only |
| Windows | named pipe `pazz-agent-<USERNAME>-<vault>` (`name`) | the pipe's DACL admits only the user, who owns it (`pipe::security`); a client refuses a pipe owned by anyone else (`pipe::check_owner`). No sandbox check. Untested on Windows (issue #43) |

Spawn (`unlock`): `pazz __agent <ttl secs> <vault>`, the identity on stdin, in its own session (unix) or process group (Windows). On unix it refuses core dumps and debuggers (`harden`). The TTL runs on the wall clock (`serve`).

### 4.2 Framing

One JSON line each way, one request per connection, a thread per connection (`serve`, `handle`, `call`). Requests up to 16 MiB (`MAX_REQUEST`, as `sign` carries a whole manifest). On unix the request must arrive within 5 s (`read_request`, through `pazz_broker::read_request`); on Windows there is no read timeout. The client reads at most 16 MiB of the answer: none is larger than its request.

### 4.3 Messages

`Req {op: string, data: string = ""}`, `Resp {ok: bool, data: string = "", err: string = ""}`.

| `op` | `data` in | `data` out | Notes |
|---|---|---|---|
| `ping` | — | seconds left | used by `is_unlocked`, `remaining`, `refusal` |
| `decrypt` | base64 (standard) age ciphertext | base64 plaintext | any ciphertext for this identity |
| `sign` | base64 message | base64 64-byte signature | the message MUST start with `pazz-manifest-v1\0` (`pazz_store_age::manifest::DOMAIN`) |
| `signer` | — | the public signer key | |
| `lock` | — | `{"ok":true}` (written raw) | the socket is removed before the reply, then the process exits |
| other | — | `err: "unknown op"` | |

A sandboxed peer: its request is read (closing with it unread would reset the connection on Linux), then a fixed refusal line is written.
