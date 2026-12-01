# Core policy

Status: draft spec. Describes the policy the core owns, as data: inputs → decision per operation. "Current" columns state behaviour at `ddf0de0` with `file:line` citations. Refactor targets fixed since then say so, citing the current code by function. ⚠ marks a place where behaviour is inconsistent across callers or where the rule lives outside one place; each ⚠ has an entry in [Refactor targets](#refactor-targets). Threats and boundaries: [threat-model.md](threat-model.md).

Normative words (MUST, MUST NOT, SHOULD) describe the restructured core.

## 1. Model

```
decide(caller, op, request) -> Allow(effects) | Ask(approval) -> Allow | Deny(reason)
```

- The core MUST compute every decision from the inputs in §2 alone, in one function (or one table), before any value is decrypted.
- Plugins (store, sandbox, injector, agent) supply facts (§2 "plugin" rows); they MUST NOT return verdicts.
- Default is Deny. An op/caller pair not listed in §4 is denied.

## 2. Inputs

| Input | Values | Source (current) | Trusted? |
|---|---|---|---|
| **Caller class** | `human`, `plain-agent`, `session` (sandboxed `pazz claude`/`codex`), `broker-client` (`pazz broker --for`: other uid or other sandbox), `container`, `deployment`, `unattended` (autosync) | ⚠ three mechanisms: env markers `guard.rs:5-20` (direct CLI); kernel uid + pid ancestry `broker.rs:388-397`, `peer.rs:120`; sandbox check `peer.rs:42`/`peer.rs:74` (unlock agent only). Class for brokered callers is implied by `Policy` fields (`session`, `map`, `fixed`, `held`) `broker.rs:128-168` | markers: **no** (caller-controlled). uid/pid/sandbox: yes (kernel) |
| Session id | launcher pid | `--session` `launch.rs:475`; checked `broker.rs:389-391` | kernel |
| **cwd** | canonical path | direct `vault.rs:322`; brokered: `req.cwd` canonicalised once `broker.rs:521`; container path mapped first `broker.rs:956` | brokered: claimed by caller, then constrained to `--allow` `broker.rs:529` |
| Project | cwd, or main project for a verified linked worktree | `vault.rs:262-314`; broker fixes worktree map at start `broker.rs:488`, `broker.rs:536-540` | yes (bidirectional link) |
| **Vault binding** | vault name | user config only `vault.rs:246`; explicit `--vault` ≠ bound needs terminal and non-agent `vault.rs:340-348`; broker uses `Policy.vault` from launcher `launch.rs:470`, else per-request binding `broker.rs:541` | yes |
| **Scope** | store prefix; `""` = whole vault | `store/names.rs:13` (alias from config, else `$HOME`-relative, else `""`) | yes |
| Served scope (brokered) | scope of the `--allow` root | `broker.rs:560`; `""` refused `broker.rs:561`; launch refuses `session.rs:19-31` | yes |
| **Env** | name or none (shared only) | direct: `--env`/`PAZZ_ENV`, else directory default `envs.rs:75-90`; brokered: `req.env` must be in `Policy.envs`, dir default ignored `broker.rs:542-546`; launcher carries dir default via `PAZZ_ENV` if allowed `launch.rs:948`, `launch.rs:1016` ⚠ | direct: caller-chosen; brokered: allow-listed |
| **Protected set** | env names | local (config or defaults `prod`,`production`,`live`) ∪ vault `.pazz-protected` when a vault is selected `envs.rs:34-54`; `is_protected` fails closed `envs.rs:56-60`; the vault part comes from the caller's `Ctx` | vault list under trust pin |
| Allowed envs | env names | launcher: explicit or all unprotected env names in the vault `session.rs:45-67` + `--allow-protected`; broker `--allow-env` ∪ `--allow-protected` `broker.rs:264` | human-set |
| Opened protected envs | env names | `--allow-protected` (forces approval) `launch.rs:943-946`, `container.rs:305`, `broker.rs:233` | human-set |
| Include parents | bool | `--include-parents` `broker.rs:581-585`; launchers never set it | human-set |
| Confirm mode | off / terminal / dialog | `broker.rs:118-126`; forced on with opened protected envs | human-set |
| **Host tags** (plugin: store) | hosts, reach | entry metadata; set only by human `ops.rs:194-214`; backend: store metadata (`docs/backends.md`) | git: signed manifest; backend: store-trusted |
| Held entries (Claude) | store paths | launcher computes `launch.rs:975`, broker withholds `broker.rs:889-901` | human-side |
| **Grants** | host / tls-compat / local-ports per project | user config `grants.rs`; read at session start `launch.rs:957-961` | human-set or human-approved |
| Settings review pin | digests | `settings.rs:245-290` | user-local |
| Trust pin | digest of trust files | `store/trust.rs` | user-local |
| Private paths/env (plugin: store) | paths, var names | built-in + helper `hello` `launch.rs:74-103`, `launch.rs:1041-1046` | plugin-supplied ⚠ |
| Refusal lists (plugin: agent) | flags, settings keys | `launch.rs:166-230`, `launch.rs:232-420` | in core today |

## 3. Derived values

| Value | Rule (current) | Target rule |
|---|---|---|
| Reach (which entries an op may touch) | plain-agent: parents + children of scope for every op `ops.rs:86-95`, `store/names.rs:153-169`; `ls` scope and below `ops.rs:13`; **whole vault when scope is `""`** `store/names.rs:150` ⚠. Brokered: served scope and below; parents only for `run`/`needs` with `--include-parents` `broker.rs:574-585` | One reach function for all agent classes: served scope and below; parents only by explicit human flag; `""` never served |
| Release set for `run` | human/plain-agent: every level from root to scope, env overlay per level `runner.rs:95-153`, floor `""` `runner.rs:164` ⚠; brokered: floor = served scope `broker.rs:588`; deployment: folder only `broker.rs:838` | same function, floor from caller class |
| Env-name filter | names that become dangerous vars dropped `guard.rs:359-510`, `runner.rs:140` | unchanged; core rule, applies to all injectors |
| Protected env of a request | env selected and in protected set `broker.rs:550` | unchanged |
| Protected heir of a shared write | a protected env exists at/under/over the path's dir `envs.rs:130-153` | unchanged |

## 4. Decision tables

Legend: ✔ allow · ✘ deny · ⓐ allow after approval dialog · ⓒ allow after terminal confirm · — op not reachable for this class. "Brokered" = `session`, `broker-client`, `container` unless a column says otherwise. All brokered decisions run in `pazz_broker::answer` `broker.rs:497`.

### 4.1 Values

| Op | human | plain-agent | session | broker-client | container | deployment |
|---|---|---|---|---|---|---|
| **reveal** (`show`, `edit`, print from `generate`, `run --no-mask`) | ✔ on a terminal or `PAZZ_REVEAL=1` `guard.rs:24-26`; `ops.rs:23`, `ops.rs:309`, `ops.rs:707`, `runner.rs:207` | ✘ (markers) `guard.rs:24` | `show`/`edit`: — (no broker op `broker.rs:820`, refused `main.rs:236`). `--no-mask`: gated by markers only, client side `broker.rs:1290` → `runner.rs:207` ⚠ | as session ⚠ | as session ⚠ | — |
| **run** (release to command env) | ✔ scope + all parents, env overlay; `pazz.toml` settings only if reviewed `runner.rs:155-188` | ✔ same as human; protected env ✘ `envs.rs:84`; tagged secrets as **values**; no approval ⚠ | ✔ served scope, allowed env; tagged API keys withheld (Claude holds them) or ✘ if not held `broker.rs:889-901`; pg URLs as placeholders; ⓐ if `--confirm` or protected `broker.rs:594`, `broker.rs:1066-1107`; settings unreviewed `broker.rs:1274` ⚠ | ✔ as session; tagged as placeholders `broker.rs:909-926`; AWS tagged ✘ `broker.rs:905`; wildcard-only ✘ `broker.rs:911`; ⓒ/ⓐ per `--confirm` | ✔ as broker-client but tagged as **values** (`placeholders: None` `container.rs:317`) ⚠ | ✔ folder entries only; placeholders; `--env` ✘ `broker.rs:830`; token expiry/rollback re-checked `broker.rs:829` |
| run `--only` | ✔ narrows `runner.rs:168` | ✔ | ✔ narrows; a held name ✘ with hint `broker.rs:931-940` | ✔ | ✔ | ✔ `broker.rs:838` |

### 4.2 Read metadata (names only)

| Op | human | plain-agent | session / broker-client / container | deployment |
|---|---|---|---|---|
| `ls` | ✔ any path | ✔ scope and below; `/` ✘ unless scope `""` `ops.rs:13` ⚠ | ✔ scope and below, incl. protected-env names `broker.rs:637-641` | ✔ folder direct entries `broker.rs:863` |
| `find` | ✔ whole vault | ✔ parents + children `main.rs:369` | ✔ scope and below `broker.rs:669-677` | ✘ `broker.rs:871` |
| `info` | ✔ | ✔ reach-checked `main.rs:395`; "also:" lists same name in other envs vault-wide `main.rs:404-414` | ✔ in scope `broker.rs:678-692` | ✘ `broker.rs:871` |
| `needs` | ✔ `main.rs:324` | ✔ | ✔ `names` op; decrypts tagged entries to detect pg URLs, no approval `broker.rs:616-636` | ✔ `broker.rs:852` |
| `env ls` | ✔ `admin.rs` | ✔ | ✔ `envs` op `broker.rs:643-668` | — |
| `history NAME` | ✔ | ✔ ungated, not reach-checked `admin.rs:526` ⚠ | — | — |
| `log` | ✔ | ✔ ungated `admin.rs:574` | — (config dir denied) | — |
| `deploy ls` | ✔ | ✔ ungated | — | — |

Rule: names, keywords, descriptions and host tags are not secret (threat-model §1). Showing protected-env **names** to agents is allowed.

### 4.3 Write entries

| Op | human | plain-agent | session / broker-client / container | deployment |
|---|---|---|---|---|
| `insert` / `generate` new | ✔; shared entry with protected heir → ⓒ `envs.rs:112`, `ops.rs:258`, `ops.rs:686` | ✔ in reach; shared with protected heir ✘ `envs.rs:99`, `ops.rs:255` | ✔ in scope + env `broker.rs:756-792`; shared heir ✘ `broker.rs:758`; protected env: new name only, ⓐ every time, name and variable free before and after `broker.rs:778-784`, `broker.rs:1148-1168` | ✘ `broker.rs:872` |
| overwrite (`-f`) | ✔ ⓒ or `-f` `ops.rs:260` | ✔; backend existing ✘ `backend.rs:403` ⚠ | ✔ unprotected; protected ✘ `broker.rs:552-553`; backend existing ✘ `broker.rs:763` ⚠ | ✘ |
| `request` (human types value in dialog) | ✔ `ops.rs:643` | ✔ dialog; **no quiet period** `ops.rs:626-630` ⚠; passphrase refused `ops.rs:424-431` | ✔ dialog from broker; 60 s quiet after no `broker.rs:702-711`; protected: new name only `broker.rs:699-713` | ✘ |
| `import` (.env) | ✔ ⓒ per file for shared heir `dotenv.rs:162-164` | ✔ reach-checked; shared heir ✘ `dotenv.rs:156-161` | ✔ client reads file, broker `insert` per key `dotenv.rs:199-224` | ✘ |
| `tag` keywords/description | ✔ | ✔ reach-checked `ops.rs:179` | ✔ `broker.rs:793-802`; protected env ✘ `broker.rs:552` | ✘ |
| `tag --expires/--exposed` | ✔ | ✔ `ops.rs:180-193` ⚠ | — not offered `main.rs:186-203` ⚠ | ✘ |
| `tag --host/--reach` | ✔ | ✘ `ops.rs:196`, `ops.rs:203` | — `main.rs:195` | ✘ |
| `rm` single | ✔ ⓒ or `-f` `ops.rs:742` | ✔ this scope only (`here`) `ops.rs:718-738`; shared heir ✘; backend ✘ `backend.rs:425` ⚠ | ✔ `broker.rs:803-819`; backend ✘; shared heir ✘; protected ✘ `broker.rs:552` | ✘ |
| `rm -r` | ✔ | ✘ `ops.rs:751` | — `main.rs:204` | ✘ |
| `mv` / `cp` | ✔; cross-vault ⓒ `ops.rs:801` | ✔ same vault only `ops.rs:790`; reach-checked per entry `ops.rs:913-916`; no dir move `ops.rs:901`; backend move ✘ `ops.rs:905` ⚠ | — not offered ⚠ | ✘ |

### 4.4 Project settings (`pazz.toml`, not secrets)

| Op | All callers except deployment |
|---|---|
| `set` / `unset` / `settings` | ✔ writes the project file directly, before any vault or broker logic `main.rs:81-94`; value that looks secret ✘ `settings.rs:367-373` |
| `set --force` (secret-looking) | human only `settings.rs:374` |
| use in direct `run` | only after human review pin `settings.rs:245-266`; an agent's edit drops the pin `settings.rs:326` |
| use in brokered `run` | ✔ unreviewed `broker.rs:1274` ⚠; *since PR #40 a broker without placeholders (containers) needs the review (`settings::reviewed_at`, RT9)* |

### 4.5 Access rules, trust, sessions (human-only set)

All rows: human ✔, plain-agent ✘ via `require_human` (markers), brokered — (not dispatched, `main.rs:236`), deployment —.

| Op | Gate (current) |
|---|---|
| `init` | `admin.rs:295` |
| `bind` / `unbind` | `main.rs:333`, `main.rs:347` |
| `scope set/rm` | `admin.rs:29`, `admin.rs:39` |
| `env set/unset/protect/unprotect` (local and `--team`) | `admin.rs:101-154` |
| `vault add/rm/...` (all but `ls`) | `admin.rs:207-208` |
| `trust` (accept), `trust resign` | `admin.rs:826`, `admin.rs:845` |
| `sync --prefer` | `admin.rs:462`; unattended refuses `main.rs:491` |
| `history --restore` | `admin.rs:552` |
| `push github` | `push.rs:72` |
| `scan` | own check, not `require_human` `scan.rs:72` ⚠ |
| `autosync on/off` | `autosync.rs:70`, `autosync.rs:137` |
| `allow host/tls-compat/local-ports/rm` | `grants.rs:175-190` |
| `deploy add/rm` | `deploy.rs:84`, `deploy.rs:179` |
| `broker`, `container`, `claude`, `codex` (launch) | `broker.rs:244`, `container.rs:257`, `launch.rs:913`, `agent_container.rs:309` |
| `--vault` other than bound | terminal + non-agent `vault.rs:340-348` |
| passphrase via stdin | non-agent `store/mod.rs:282` |

Not gated (any non-brokered caller) ⚠: `pazz git ARGS` passthrough into the store repo `main.rs:470`, `store/git.rs:54`; `sync` (no `--prefer`); `trust verify`, `trust fingerprint`; `lock`; `unlock` (needs passphrase at terminal); `doctor`; `agent-docs --write`.

### 4.6 Agent-initiated requests for more access

| Op | session (Claude) | session (Codex) | broker-client | container | plain-agent |
|---|---|---|---|---|---|
| `request-access` (grant) | ⓐ dialog; malformed ✘ without quiet; no → 60 s quiet; persists in config until `allow rm` (*since PR #45: for 30 days*); applies on next session `broker.rs:723-755`, `grants.rs:205-236` | ✘ `broker.rs:730` | ✘ | ✘ | ✘ `main.rs:435` |
| Open protected env | ✘ (human at launch only: `--allow-protected`) | ✘ | ✘ | ✘ | ✘ `envs.rs:84` |

### 4.7 Protected environments (consolidated)

| Situation | Current | Target |
|---|---|---|
| Agent selects protected env | plain: ✘ `envs.rs:84`; path with `@prod`: ✘ `envs.rs:157`; brokered: ✘ unless in `Policy.envs` `broker.rs:544` | one check |
| Human opens env E for a session | launcher/container: `--allow-protected E` forces dialog confirm `launch.rs:944`, `container.rs:305`; `pazz broker`: needs `--confirm` `broker.rs:233` | same |
| Release from opened E | ⓐ every release, "Allow once" only `broker.rs:1091-1092` | same |
| Change existing entry in opened E (`generate`, `tag`, `rm`, `insert -f`, `request -f`) | ✘ `broker.rs:551-558` | same |
| Add new entry to opened E | ⓐ every time; name and resulting variable must be free `broker.rs:778-784`, `broker.rs:1148-1168` | same |
| Agent writes shared entry a protected env inherits | ✘ `envs.rs:99-108` (plain: only when markers set; brokered: always) | same, by caller class |
| Tagged secrets of opened E (Claude) | not given to Claude Code; launcher clears protected env before computing held set `launch.rs:951` | same |
| Protected list changed by remote | applies after `pazz trust` (trust pin) | same |
| Vault list unavailable at broker start | start check uses local list only `broker.rs:229-243`, `envs.rs:34-44`; a vault-protected env in `--allow-env` with confirm off would be released without approval ⚠ (suspected; needs a test). *Fixed (PR #40, RT6): checked per request, tested in `tests/broker.rs`* | resolve vault before policy; fail closed |

### 4.8 Peers and transports

| Check | Current | Rule |
|---|---|---|
| Unlock agent peer | sandboxed or unidentifiable → ✘ `agent.rs:351`, `peer.rs:42-90` | MUST stay |
| Broker peer uid | must be in `--for`; **empty list = any uid** `broker.rs:397` ⚠ (container `container.rs:303`, deployment default `deploy.rs:371`; *the sidecar defaults to its own uid since PR #41, RT15*) | explicit allow-list; empty = deny |
| Session binding | peer pid descends from launcher `broker.rs:389-391`, `peer.rs:120`; *since PR #44 the peer is pinned first (macOS audit token pid version, Linux pidfd) and must still be that process after the walk (`pazz_broker::handle`, `peer::Peer::still_running`)* | MUST stay; see threat-model Q10 |
| Request limits | 64 KiB, 5 s deadline `broker.rs:360-382`; relay frames 1 MiB | MUST stay; apply to plugin protocols |
| Placeholder port | issued tokens only; revoked when the run's connection closes `broker.rs:424-437` | MUST stay |

## 5. Rules (normative)

1. R-ID: The core MUST determine caller class from kernel facts (uid, pid ancestry, sandbox state, transport) where a broker is in the path; env markers MAY only *narrow* (never widen) what a direct caller may do.
2. R-VAL: No op except `run` MAY carry a value to an agent-class caller; `run` MAY carry values only into the command's environment (or a placeholder for tagged entries where an injector supports it).
3. R-SCOPE: Scope MUST come from user config + canonical cwd. A whole-vault scope (`""`) MUST NOT be served to any agent-class caller.
4. R-REACH: One reach function MUST serve all agent classes.
5. R-ENV: The env of an agent request MUST be in the caller's allowed set; protected envs only when opened by a human for that session.
6. R-PROT: In an opened protected env, every release and every new entry MUST be approved individually; existing entries MUST NOT change.
7. R-HUMAN: Ops in §4.5 MUST be human-only, checked by one table keyed on op, not by per-command calls.
8. R-ASK: Approvals MUST fail closed on timeout/no desktop, MUST rate-limit after a no for every caller class, and MUST be shown outside the agent's sandbox.
9. R-LOG: Every release and agent write MUST be logged by name with caller class and session.
10. R-PLUGIN: A plugin answer MUST NOT change a Deny into an Allow. Store plugins MUST NOT check caller class (the core does).
11. R-FAIL: Any input that cannot be determined (vault, protected list, metadata, peer) MUST resolve to the more restrictive outcome.

## Refactor targets

Inconsistencies and policy that lives outside one place, found in the current code.

| # | Finding | Where | Target |
|---|---|---|---|
| RT1 | *Done (plugin-protocol steps 5-6): `pazz_core::Caller` (human, plain-agent, session, broker-client, container, deployment), decided once: for a command from the markers at its start (`ctx::caller`), for a broker from how it was started (`pazz_broker::Policy::caller`); each `Ctx` carries it and every check reads it. Markers are still what tells a plain agent apart (OQ1).* Caller identity decided three ways; plain-agent policy hangs on env vars the caller controls; ~59 call sites of `agent_session`/`require_human`/`require_reveal`/`can_reveal` across 19 modules (most in `ops.rs` 18, `admin.rs` 14) | `guard.rs:16-44`; call sites in `ops.rs`, `admin.rs`, `grants.rs`, `envs.rs`, `backend.rs`, `dotenv.rs`, `scan.rs`, `settings.rs`, `vault.rs`, `store/mod.rs`, `main.rs`, `deploy.rs`, `autosync.rs`, `push.rs`, `runner.rs`, launchers | `Caller` type computed once at entry, passed to `decide()` |
| RT2 | *Done: one table, `pazz_core::policy::COMMANDS`, read by the dispatch gate, the hook (`policy::hook_allows`) and its message, the `PAZZ_BROKER` client, `pazz_broker::answer` (`policy::by_op`, `policy::allows`) and the agent instructions (`guard::agent_doc`). Where they disagreed the enforced rule won: the hook now allows `env ls` and `vault ls` rather than any `env`/`vault` subcommand, and says `generate`, not `generate -q`.* Agent-allowed op set defined in 6 places that disagree: hook allows `mv`, `cp`, `sync`, `lock`, `vault`, `status`, `which`; broker has no `mv`/`cp`/`sync`; hook message says `generate -q` but hook allows any `generate` | `guard.rs:165-203`, `guard.rs:332`, `main.rs:116-239`, `broker.rs:586-821`, `guard.rs:580`, SECURITY.md:143 (at `ddf0de0`; now [threat-model.md §4.1](threat-model.md#41-control-details-current)) | one op table; hook, dispatch, docs generated from it |
| RT3 | *Done as one function per rule, rules unchanged: `pazz_core::policy::reach` (and `nearness`, `may_list`) by caller class; narrowing plain-agent reach is OQ3.* Reach differs by path: plain-agent gets parents for every op, whole vault when scope is `""`; brokered gets scope and below | `ops.rs:13`, `ops.rs:86-95`, `store/names.rs:148-169` vs `broker.rs:560-585` | one reach function (§3) |
| RT4 | *Done: `pazz_core::policy::floor` by caller class, used by `pazz run`, `pazz needs` and the broker.* Direct `run` floor is vault root (all parents); brokered floor is served scope | `runner.rs:164` vs `broker.rs:588` | floor by caller class |
| RT5 | *Done: `pazz_core::policy::check_env`, used by `envs::select`, `envs::check_agent_path`, `broker::serve`, `pazz_broker::answer` and `session::allowed_envs`. A broker now serves a protected environment only when a person opened it (`--allow-protected`, `Policy.opened`); before, any protected environment came through whenever approvals were on.* Protected-env checks in four shapes, two keyed on env markers | `envs.rs:84`, `envs.rs:157`, `broker.rs:543-558`, `session.rs:45-67`, `broker.rs:233-243` | one check in `decide()` |
| RT6 | *Fixed (PR #40): the broker checks protection again for each request's own vault and refuses a protected environment unless approval is on (`pazz_broker::answer`, `protected_env`); test in `tests/broker.rs`.* Protected list depends on process-global vault selection; `pazz broker` without a resolvable vault checks `--allow-env` against local list only, and with confirm off may release a vault-protected env without approval (suspected) | `envs.rs:34-44`, `broker.rs:229-243`, `broker.rs:1066-1068` | resolve vault first; protected set as explicit input; test |
| RT7 | *Fixed (plugin-protocol step 4): each command and each broker request works in its own `ctx::Ctx` (vault, environment, store cache, vault lock), passed down; no global vault or environment, and the broker's `ANSWER` lock is gone.* Vault/env are process-global mutable state switched per request under a lock, restored after dialogs | `envs.rs:12`, `broker.rs:334-356` | explicit request context |
| RT8 | Approval quiet period only in broker; direct `request` can repeat dialogs | `broker.rs:1048-1062` vs `ops.rs:626-630` | approval service in core |
| RT9 | *Fixed (PR #40) where values are released as values: a broker without placeholders (`pazz container`, Windows container sessions) releases only once the project's `pazz.toml` was reviewed on the host (`pazz_broker::answer` `env` → `settings::reviewed_at`). Session brokers keep tagged keys as placeholders and don't review; an untagged value the command could send anywhere itself.* Settings review only for direct runs; brokered runs (incl. containers with tagged values, untagged keys everywhere) take unreviewed `pazz.toml` | `runner.rs:181`, `settings.rs:241-244` vs `broker.rs:1274` | decide per release (threat-model Q7) |
| RT10 | Masking and `--no-mask` gate run in the client process; inside a sandbox that is agent-controlled | `broker.rs:1290`, `runner.rs:206-208` | document as accident-only; no policy depends on it |
| RT11 | *Done: a `Gate::Human` or `Gate::Reveal` row in the command table, checked once in `main` before the command runs; `scan` is a row like the rest. `git`, `history` and `log` stay ungated for direct callers and blocked by the hook (OQ4).* Human-only checks are ~30 per-command calls; `scan` uses its own check; `git` passthrough, `history`, `log` ungated | `admin.rs`, `main.rs:333-347`, `scan.rs:72`, `main.rs:470`, `admin.rs:526`, `admin.rs:574` | one human-only table (§4.5) |
| RT12 | *Done: `pazz_core::Guarded` applies them by the context's caller, for direct and brokered callers alike; the broker's own checks are gone. A brokered `request -f` can no longer replace a value in a store without history (the direct path already refused it).* Store layer decides agent policy (backend put/delete refuse agents) and broker repeats it | `backend.rs:403`, `backend.rs:425`; `broker.rs:763`, `broker.rs:804` | core decides; store plugin only answers `taken(path)` |
| RT13 | Store plugin supplies policy inputs: host tags (where a value is sent) and `private_paths`/`private_env` (what the sandbox denies) | `docs/backends.md` (`meta-get`, `hello`), `launch.rs:81-86`, `launch.rs:1041-1046` | bound by core: validate, default deny-sets per built-in, optional local pin (threat-model Q3) |
| RT14 | *Narrowed (PR #45): a grant lasts 30 days unless the human gives `--days N` or `--forever`; an expired one isn't applied (`grants::expired`).* Grants are standing access until `allow rm`, against the "no standing access" goal | `grants.rs:205-236`, architecture.md goal 4 | decide (threat-model Q5) |
| RT15 | *Fixed for the sidecar (PR #41): without `--for` it serves only its own uid, and its socket directory gets `pazz_broker::secure_dir` (`deploy::serve`). The container relay still has no uid check (the container is the boundary).* Empty uid list means "any uid" for container relay and deployment sidecar | `broker.rs:397`, `container.rs:303`, `deploy.rs:371` | explicit allow; empty = deny, or a documented "any" value |
| RT16 | Env selection split: direct uses directory default; broker ignores it; launcher forwards it via `PAZZ_ENV` | `envs.rs:75-90`, `broker.rs:542`, `launch.rs:948`, `launch.rs:1016` | env as `decide()` input with one source rule per caller class |
| RT17 | *Done: the command table states each (`tag --expires`, `tag --exposed`, `tag --remove`, `generate -i`, `rm -r`, `mv`, `cp`: agents running pazz themselves, not through a broker); whether to offer them is OQ2.* Op availability differs by path without a stated reason: `tag --expires/--exposed`, `mv`, `cp` direct only | `ops.rs:180-193`, `ops.rs:785-930` vs `main.rs:186-206` | op table states each |
| RT18 | *Fixed for `names` (PR #40): it filters by the held list of paths and decrypts nothing (`pazz_broker::answer` `names`). The launcher still decrypts tagged values to hand to Claude Code (`launch::hosted_secrets`), a human-started, core-internal decrypt.* Values decrypted without approval for non-release purposes (`names` pg detection, launcher held set) | `broker.rs:624-631`, `launch.rs:148` | allowed, but listed as core-internal decrypts |
| RT19 | `allowed_envs` default lists env names from the whole vault, not the project scope | `session.rs:56-64` | scope-limited |
| RT20 | Doc/code mismatch: SECURITY.md said printing from `generate` is refused in agent sessions; code stores and suppresses printing | SECURITY.md:204 (at `ddf0de0`) vs `ops.rs:706-711` | fixed in docs: [threat-model.md §4.1](threat-model.md#41-control-details-current) |

## Open questions

- OQ1. Should `plain-agent` remain a caller class in the core at all, or be modelled as `human` with advisory guards (moved to the agent plugin)? Today it carries real rules (protected envs, reach) that an agent can bypass by unsetting markers.
- OQ2. Should `mv`/`cp`/`tag --expires/--exposed` be offered to brokered agents, or removed from plain-agent?
- OQ3. Should parents ever be reachable by agents (today: plain-agent always, brokered only with `--include-parents`)?
- OQ4. `pazz git` passthrough: human-only, or removed?
- OQ5. Is showing protected-env names to agents intended (it is today), or should `ls`/`find`/`info` hide them?
- OQ6. Approval scope: "Allow for session" keys on store paths (`broker.rs:1094-1096`). Should it also key on the command (agent-supplied, unverified) or stay names-only?
- OQ7. Deployment class: should it share `decide()` or keep its separate `answer_fixed` (`broker.rs:827`) as a deliberately minimal path?
- OQ8. Unattended class (autosync): treat as human with prompts forbidden (today), or a distinct class in the table?
