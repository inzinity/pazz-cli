# Core policy

Status: normative. Describes the policy the shipped core enforces, as data: inputs → decision per operation. References name functions (`pazz_core::policy::reach`, `pazz_broker::answer`, `ops::tag`); unqualified modules are the CLI's `src/`. Where the code still differs from a rule, the rule says so and points to an open item in [Refactor targets](#refactor-targets). Threats and boundaries: [threat-model.md](threat-model.md).

## 1. Model

```
decide(caller, op, request) -> Allow(effects) | Ask(approval) -> Allow | Deny(reason)
```

- Every decision is computed from the inputs in §2, before any value is decrypted. The decision functions live in `pazz_core::policy` (`allows`, `gate`, `check_env`, `opened_allows`, `reach`, `floor`, `may_list`), `pazz_core::envs`, `pazz_core::session` (including `withheld`, `is_held`), `pazz_core::approval` (`Approvals::approve`, `approve_new`, the quiet period), `pazz_core::write` (one function per write: `insert`, `generate`, `request`, `tag`, `rm`, plus `check_shared`, `check_transfer`), `pazz_core::grants` and `pazz_core::Guarded`. Direct commands call them from `ops`; the broker applies them per request in `pazz_broker::answer` (and `answer_fixed` for deployments), and keeps only how a question is put (terminal or dialog) and the request's scope and names.
- Plugins (store, sandbox, injector, agent) supply facts (§2 "plugin" rows); they do not return verdicts. A store never learns the caller (`pazz_core::Guarded`).
- Default is Deny. A command not in `pazz_core::policy::COMMANDS` is denied to every agent class; an op/caller pair not listed in §4 is denied.

## 2. Inputs

| Input | Values | Source | Trusted? |
|---|---|---|---|
| **Caller class** (`pazz_core::Caller`) | `Human`, `PlainAgent`, `Session` (sandboxed `pazz claude`/`codex`), `BrokerClient` (`pazz broker --for`), `Container` (`pazz container` relay), `Deployment` (`pazz deploy serve`) | Decided once. Direct command: `ctx::caller` → `Caller::direct`, from env markers (`GENERIC_MARKERS` `AI_AGENT`, `PAZZ_AGENT` plus each agent adapter's `session_markers`). Broker: `pazz_broker::Policy::caller`, from how it was started (`fixed` → Deployment, `map` → Container, `session` → Session, else BrokerClient). Every `Ctx` carries it. Unattended autosync is not a class: it runs as Human with prompts forbidden (OQ8) | markers: **no** (caller-controlled, so they only narrow). Broker: yes (fixed at start by a human) |
| Peer identity (brokered) | uid, pid, sandbox state | kernel: `peer_uid`, `peer::peer`, `peer::sandboxed`; checked in `pazz_broker::handle` before the request is read | kernel |
| Session id | launcher pid | `pazz broker --session` (set by `launch::start_broker`); peer must descend from it (`peer::descends_from`, `Peer::still_running`) | kernel |
| **cwd** | canonical path | direct: process cwd; brokered: `req.cwd`, mapped through container mounts first (`map_path`), canonicalised once, then must lie under an `--allow` root (`pazz_broker::answer`) | brokered: caller-claimed, then constrained |
| Project | cwd, or main project for a linked worktree | `vault::project_of`; broker fixes the worktree map at start (`Policy.homes`, `broker::worktree_homes`) | yes |
| **Vault** | vault name | user config binding; `--vault` other than bound needs a terminal and a non-agent caller (`vault::resolve_at`); broker uses `Policy.vault` from the launcher, else the request directory's binding (`Host::open`) | yes |
| **Scope** | store prefix; `""` = whole vault | `store::scope_prefix` / `scope_prefix_at` (alias from config, else `$HOME`-relative, else `""`) | yes |
| Served scope (brokered) | scope of the `--allow` root | `Host::scope_of`; `""` refused per request (`pazz_broker::answer`) and at launch (`pazz_core::session::check_scope`) | yes |
| **Env** | name or none (shared only) | direct: `--env`/`PAZZ_ENV`, else directory default (`pazz_core::envs::select`, `default_for`). Brokered: `req.env` only; directory defaults ignored. Launcher passes the directory default to the session as `PAZZ_ENV` when it is allowed (`launch::run`) — open item RT16 | direct: caller-chosen; brokered: allow-listed |
| **Protected set** | env names | own list from config (defaults `prod`, `production`, `live`) ∪ the vault's `.pazz-protected` (`pazz_core::envs::protected`, `envs::protected`). Vault list: on-disk file ∪ trusted copy (`pazz_store_age::vault_protected`), so an addition applies at once and a removal only after `pazz trust`; backend vaults have none. `envs::is_protected` fails closed when the config can't be read | vault list under trust pin |
| Allowed envs (brokered) | env names | launcher/container: `--allow-env`, else every unprotected env name found in the vault (`pazz_core::session::allowed_envs`, open item RT19), plus `--open`; `pazz broker`: `--allow-env` ∪ `--open` (`broker::serve`) | human-set |
| Opened protected envs | env names | `--allow` on launchers and containers, `--open` on a broker (`Policy.opened`); must be protected (`session::check_opened`); forces approval on (`launch::run`, `container::connect`; `pazz broker` refuses it without `--confirm`) | human-set |
| Include parents | bool | `pazz broker --include-parents`; launchers never set it | human-set |
| Confirm mode | `Off` / `Terminal` / `Dialog` (`pazz_broker::Confirm`) | `--confirm`, `--confirm-dialog`; forced on with opened protected envs | human-set |
| **Host tags** (plugin: store) | hosts, reach | entry metadata; set only by a human (`tag --host`, `tag --reach` are `Gate::Human`); hosts from any store must be host names (`pazz_core::check_hosts` in `Guarded::meta`) | git: signed manifest; backend: store-trusted (RT13) |
| Held entries (Claude) | store paths | `launch::hosted_secrets` → `pazz broker --held` → `Policy.held` | human-side |
| **Grants** | `host`, `tls-compat`, `local-ports` per project, with expiry | user config; `pazz_core::grants::for_project` drops expired ones; read at session start | human-set or human-approved |
| Settings review pin | digests | `settings::reviewed`, `settings::reviewed_at`; forced secret-looking settings: `settings.forced` digests | user-local |
| Trust pin | digest of trust files | `pazz_store_age` trust | user-local |
| Private paths/env (plugin: store) | paths, var names | built-in + helper `hello` (`pazz_store_helper::private`), used by `launch::private_paths` and to strip env vars from the agent | plugin-supplied, only adds denies (RT13) |
| Refusal lists (plugin: agent) | flags, settings keys | `pazz_core::agent::check_args` and each agent crate | agent plugin |

## 3. Derived values

| Value | Rule |
|---|---|
| Reach (which entries an op may touch) | `pazz_core::policy::reach`: Human everything; PlainAgent the scope, its parents and its children (`nearness`), so the whole vault when the scope is `""` (OQ1, OQ3); every other class the scope and below. Listing: `policy::may_list` (agents: scope and below, anything when scope is `""`). The broker enforces reach by construction rather than calling `reach`: names are relative to the request's scope (`target`, `existing`), lists are `listed(cx, scope)`, releases use `floor` |
| Release set for `run` | `runner::scope_entries(scope, floor)`: every level from `floor` to the scope, env overlay per level, deeper wins. `pazz_core::policy::floor`: brokered callers the served scope (vault root with `--include-parents`); direct callers the vault root. Deployment: folder's direct entries only (`runner::folder_entries`) |
| Env-name filter | names that become dangerous variables (`PATH`, `HOME`, `NODE_OPTIONS`, `JAVA_TOOL_OPTIONS`, …) are dropped for every injector (`guard::env_allowed`, in `scope_entries`, `folder_entries`) |
| Protected env of a request | env selected and in the protected set; `check_env` returns `true` for an opened one |
| Protected heir of a shared write | a protected env has an entry at, above or below the shared path's directory (`pazz_core::envs::protected_heir`) |
| Core-internal decrypts | values decrypted without a release approval: `launch::hosted_secrets` (tagged values handed to Claude Code's proxy at session start, by the human's launch) and `pazz_broker::release` reading tagged values to detect database URLs. No other path decrypts outside a release |

## 4. Decision tables

Legend: ✔ allow · ✘ deny · ⓐ allow after approval (dialog or broker terminal, per Confirm mode) · ⓒ allow after terminal confirm · — op not reachable for this class. "Brokered" = `Session`, `BrokerClient`, `Container`. Brokered decisions run in `pazz_broker::answer`; deployment decisions in `pazz_broker::answer_fixed`.

### 4.1 Values

| Op | human | plain-agent | session | broker-client | container | deployment |
|---|---|---|---|---|---|---|
| **reveal** (`show`, `edit`, `run --no-mask`; print from `generate`) | ✔ on a terminal or `PAZZ_REVEAL=1` (`policy::can_reveal`; `Gate::Reveal`, `ops::generate`) | ✘ | ✘ by the same gate, but checked in the client process from markers; `--no-mask` is honoured client-side (`broker::client_run` → `runner::exec`) — RT10 | as session | as session | — |
| **run** (release to command env) | ✔ scope + all parents, env overlay; `pazz.toml` only once reviewed (§4.4) | ✔ as human; protected env ✘ (`check_env`); tagged secrets as **values**; no approval | ✔ served scope, allowed env; tagged API keys held by Claude Code are withheld, other tagged non-database ✘ (`session::withheld`); tagged database URLs as placeholders; ⓐ if confirm on or env protected | ✔ as session but tagged as placeholders (`--no-hosted`: withheld); AWS tagged ✘; wildcard-only tagged ✘; ⓐ per confirm mode | ✔ as broker-client but tagged as **values** (`placeholders: None`, `container::connect`); `pazz.toml` must be reviewed | ✔ folder entries only; placeholders; `--env` ✘; token expiry/rollback re-checked (`Host::still_serving`) |
| run `--only` | ✔ narrows (`pazz_core::select`) | ✔ | ✔ narrows; a held name ✘ with hint | ✔ | ✔ | ✔ |

Codex sessions (`Session` without `held`) get tagged secrets as placeholders like broker-client.

### 4.2 Read metadata (names only)

| Op | human | plain-agent | brokered | deployment |
|---|---|---|---|---|
| `ls` | ✔ any path | ✔ `policy::may_list`: scope and below; `/` ✘ unless scope `""` | ✔ request scope and below, protected-env names included | ✔ folder's direct entries |
| `find` | ✔ whole vault | ✔ within `reach` | ✔ request scope and below | ✘ |
| `info` | ✔; "also:" lists the same name in other envs | ✔ within `reach` (`ops::scoped`) | ✔ in scope; "also:" within scope | ✘ |
| `needs` | ✔ | ✔ | ✔ `names` op: by path, held entries left out (`session::is_held`), nothing decrypted | ✔ |
| `env ls` | ✔ | ✔ | ✔ `envs` op: current, allowed, refused-but-present | — |
| `history NAME`, `log`, `deploy ls`, `scope ls`, `allow ls`, `autosync status`, `doctor`, `git` | ✔ | not refused, not reach-checked; blocked only by the hook (`agent: false`) — OQ4 | — | — |

Rule: names, keywords, descriptions and host tags are not secret (threat-model §1). Showing protected-env **names** to agents is allowed (OQ5).

### 4.3 Write entries

| Op | human | plain-agent | brokered | deployment |
|---|---|---|---|---|
| `insert` / `generate` new | ✔; shared entry with a protected heir → ⓒ unless `--env none` (`write::check_shared`) | ✔ within reach; shared with protected heir ✘ (`write::check_shared`) | ✔ in request scope + env; shared heir ✘; opened protected env: new name only, ⓐ every time, name and resulting variable free before and after (`Approvals::approve_new`, `write::still_free`) | ✘ |
| overwrite (`-f`) | ✔ ⓒ or `-f` | ✔; in a store without history ✘ (`Guarded::put`) | ✔ unprotected env; store without history ✘ (`Guarded::put`); opened protected env ✘ | ✘ |
| `generate -i` (keep other lines) | ✔ | ✔ | — not offered | ✘ |
| `request` (human types value in dialog) | ✔ (`write::request`) | ✔ dialog; **no quiet period** (RT8); passphrase refused (`ops::ask_human`) | ✔ dialog from broker; 60 s quiet after a no; protected: new name only | ✘ |
| `import` (.env) | ✔; ⓒ once per file for shared heir (`dotenv::import`) | ✔ within reach; shared heir ✘ | ✔ client reads the file, broker `insert` per key (`dotenv::import_via`) | ✘ |
| `tag` keywords/description | ✔ | ✔ within reach (`write::tag`) | ✔ in scope; opened protected env ✘ | ✘ |
| `tag --expires/--exposed/--remove` | ✔ | ✔ | — not offered (RT17) | ✘ |
| `tag --host/--reach` | ✔ | ✘ `Gate::Human` | — | ✘ |
| `rm` single | ✔ ⓒ or `-f` | ✔ this scope's entry by name (`ops::here`), others within reach by `/path`; shared heir ✘; store without history ✘ (`Guarded::may_delete`) | ✔ env entry, else shared; shared heir ✘; store without history ✘; opened protected env ✘ | ✘ |
| `rm -r` | ✔ | ✘ (`write::rm`) | — | ✘ |
| `mv` / `cp` | ✔; cross-vault ⓒ | ✔ same vault only; every entry within reach; shared heir ✘ at destination (and source for `mv`); no directory move (`write::check_other_vault`, `check_transfer`); `mv` from a store without history ✘ (`ops::transfer`, `transfer_within`) | — not offered (RT17) | ✘ |

### 4.4 Project settings (`pazz.toml`, not secrets)

| Op | Rule |
|---|---|
| `set` / `unset` / `settings` | any caller; written in the project before any vault or broker logic (`settings::set`); a secret-looking value ✘ |
| `set --force` (secret-looking) | `Gate::Human`; kept as a digest in user config (`settings.forced`) |
| use in direct `run` | only once the exact file content is reviewed at a terminal (`settings::reviewed`; agents can't confirm); an agent's `set` drops the review (`settings::write_keeping_review`) |
| use in brokered `run` | broker without placeholders (container): only once reviewed on the host (`settings::reviewed_at` via `Host::settings_reviewed`). Session and broker-client brokers: used unreviewed, since tagged keys stay placeholders; untagged values reach whatever the settings point at (RT9, accepted per threat-model Q7) |

### 4.5 Gates and availability (`pazz_core::policy::COMMANDS`)

The command table is the source of truth. Each row gives a `Gate` (`None`, `Human`, `Reveal`), `agent` (the hook lets an agent run it and the agent instructions name it), `broker` (its request op; `""` = the client does it itself) and `deployment`. `policy::gate` checks the gate once in `main` before the command runs (skipped only for `claude`/`codex` with `PAZZ_BROKER` set, which start an agent inside an existing boundary). `policy::allows` decides per class: Human everything; PlainAgent `Gate::None`; brokered rows with a broker op and `Gate::None`; Deployment rows marked `deployment`. The hook (`policy::hook_allows`), the `PAZZ_BROKER` client in `main`, `pazz_broker::answer` (`policy::by_op`) and the agent instructions (`guard::agent_doc`) all read it.

| Group | Commands | Gate | plain-agent | brokered | deployment |
|---|---|---|---|---|---|
| Offered through a broker | `run` (`env`), `ls` (`ls`), `needs` (`names`) | None | ✔ | ✔ | ✔ |
| | `env ls` (`envs`), `find`, `info`, `generate`, `insert`, `request`, `tag`, `rm`, `request-access` (`access`) | None | ✔ | ✔ | ✘ |
| | `import`, `set`, `unset`, `settings` (client-side) | None | ✔ | ✔ | — |
| Direct only | `generate -i`, `tag --remove`, `tag --expires`, `tag --exposed`, `mv`, `cp`, `sync`, `status`, `which`, `lock`, `vault ls`, `trust verify`, `trust fingerprint`, `agent-docs`, `completions`, help/version | None | ✔ | ✘ | ✘ |
| Not refused, hook-blocked | `rm -r` (refused to agents in `write::rm`), `unlock`, `doctor`, `git`, `history`, `log`, `scope ls`, `allow ls`, `autosync status`, `deploy ls`, `deploy serve`, `deploy run`, `relay`, `hook`, `__agent` | None | not refused (OQ4) | ✘ | ✘ |
| Values | `show`, `edit`, `run --no-mask` | Reveal | ✘ | ✘ (client-side, RT10) | ✘ |
| Access rules, trust, sessions | `init`, `bind`, `unbind`, `scope set/unset`, `env set/unset/protect/unprotect`, `vault add/pin/rm`, `trust`, `trust resign`, `trust window`, `sync --prefer`, `history --restore`, `push github`, `scan`, `autosync on/off`, `allow host/tls-compat/local-ports/rm`, `deploy add/rm`, `deploy serve --allow-expired`, `broker`, `container`, `claude`, `codex`, `set --force`, `tag --host`, `tag --reach` | Human | ✘ | ✘ | ✘ |

Outside the table, by caller: `--vault` other than bound needs a terminal and a non-agent caller (`vault::resolve_at`); a passphrase via `PAZZ_PASSPHRASE_STDIN` is refused to agents (`store::prompt_passphrase`); `sync --unattended` forbids prompts and refuses `--prefer`.

### 4.6 Agent-initiated requests for more access

| Op | session (Claude) | session (Codex) | broker-client | container | plain-agent |
|---|---|---|---|---|---|
| `request-access` (grant) | ⓐ dialog; malformed ✘ without quiet; no → 60 s quiet; kept in user config for 30 days (`grants::expiry`); applies on next session (`pazz_broker::answer` `access`, `grants::request`) | ✘ | ✘ | ✘ | ✘ (no broker: `main` refuses for everyone) |
| Open protected env | ✘ (human at launch only: `--allow`) | ✘ | ✘ | ✘ | ✘ |

### 4.7 Protected environments

| Situation | Rule |
|---|---|
| Agent selects a protected env | `pazz_core::policy::check_env`: direct agent ✘ (`envs::select`, and `@env` in a path via `envs::check_agent_path`); brokered ✘ unless allowed and opened; deployment: no envs |
| Human opens env E for a session | `--allow E` (`--open E` on a broker); E must be protected (`session::check_opened`); forces approval on (launcher, container); `pazz broker` refuses it without `--confirm` |
| Release from opened E | ⓐ every release, "Allow once" only (`Approvals::approve` with `protected`), also for shared entries allowed "for session" under another env; refused outright by a broker that asks nothing |
| Change existing entry in opened E (`generate`, `tag`, `rm`, `insert -f`, `request -f`) | ✘: only ops on the allow-list `policy::opened_allows` run there (`env`, `names`, `ls`, `envs`, `find`, `info`, `access`, and `insert`/`request` without `-f`); any other op, a new one included, is refused |
| Add new entry to opened E | ⓐ every time (`Approvals::approve_new`); name and resulting variable free before and after the dialog (`write::still_free`). `request` asks the human for the value instead |
| Agent writes a shared entry a protected env inherits | ✘ for every agent class (`write::check_shared`, `envs::check_shared_write`); human: ⓒ unless `--env none` |
| Tagged secrets of opened E (Claude) | not given to Claude Code: the launcher clears a protected env before computing the held set (`launch::run`) |
| Protected list changed by remote | additions apply at once, removals after `pazz trust` (`vault_protected`: on-disk ∪ trusted) |
| Vault list at broker start | the start-up check (`broker::serve`) knows only the vault resolved there; each request checks again against its own vault (`pazz_broker::answer`, `Vault::protected`) |

### 4.8 Peers and transports

| Check | Rule |
|---|---|
| Unlock agent peer | sandboxed or unidentifiable → ✘ (`agent::handle`, `peer::sandboxed`: unknown counts as sandboxed) |
| Broker peer uid | kernel uid must be in `Policy.uids`, checked before the request is read (`pazz_broker::handle`). `pazz broker` requires `--for`; session brokers get the user's uid; the sidecar defaults to its own uid (`deploy::serve`). The container relay has no socket: its requests arrive over the container's pipe and go straight to `answer` (`pazz_sandbox_container`). An empty list answers nobody |
| Session binding | peer pinned first (macOS audit token, Linux pidfd), must descend from the launcher pid and still be that process after the walk (`pazz_broker::handle`, `peer::descends_from`, `Peer::still_running`) |
| Request limits | 64 KiB request, 5 s deadline (`read_request`, `MAX_REQUEST`); 1 MiB reply (`MAX_RESPONSE`); container frames 1 MiB (`MAX_FRAME`) |
| Placeholders | issued only once every check passed; bound to the run that asked; revoked when its connection closes (`pazz_broker::handle`, `pazz_proxy::Registry`) |
| Broker PATH | only absolute PATH entries outside served directories (`pazz_broker::trust_path_only`) |

## 5. Rules (normative)

1. R-ID: Caller class is decided once per command or broker (`ctx::caller`, `Policy::caller`); where a broker is in the path it comes from kernel facts (uid, pid ancestry, sandbox state, transport) and how the broker was started. Env markers MAY only narrow what a direct caller may do; the one exception is `PAZZ_BROKER`, which makes `pazz claude` and `pazz codex` start the agent without a sandbox of their own and without refusing sandbox flags, because the broker's outer boundary (a container, another account, another sandbox) is what holds there and a plain agent gains nothing by setting it. *Known gap:* a plain agent is known only by its markers, so it can drop to Human by unsetting them (OQ1, threat-model Q4).
2. R-VAL: No op except `run` carries a value to an agent-class caller; `run` carries values only into the command's environment (or a placeholder for tagged entries where an injector supports it). Holds; masking is accident-only (RT10).
3. R-SCOPE: Scope comes from user config + canonical cwd. A whole-vault scope (`""`) MUST NOT be served to any agent-class caller. Holds for brokered callers (`session::check_scope`, `pazz_broker::answer`). *Known gap:* a plain agent in a directory whose scope is `""` reaches and lists the whole vault (`reach`, `may_list`; OQ1, OQ3).
4. R-REACH: One reach rule per caller class, in `pazz_core::policy` (`reach`, `may_list`, `floor`). The broker enforces the brokered rule by construction (relative names, scope-prefixed lists, `floor`) rather than by calling `reach`.
5. R-ENV: The env of a brokered request MUST be in the broker's allowed set; protected envs only when a human opened them for that broker (`check_env`). A direct agent may use any unprotected env.
6. R-PROT: In an opened protected env, every release and every new entry MUST be approved individually; existing entries MUST NOT change. Holds (`pazz_core::approval::Approvals::approve`, `approve_new`, `policy::opened_allows`); a broker that asks nothing refuses both rather than relying on its launcher to force approval on.
7. R-HUMAN: Ops in §4.5 marked Human or Reveal are refused to agents by one table and one check (`COMMANDS`, `policy::gate`). Holds.
8. R-ASK: Approvals fail closed on timeout or no desktop (`ops::ask_human`, `ops::ask_choice`, `Approval::NoAnswer`) and are shown outside the agent's sandbox (the broker or launcher runs them). After a no, a broker asks nothing for 60 s (`Approvals::check_quiet`). Only a no starts it; an unanswered dialog or terminal prompt is `no_answer` and starts none (`Approvals::quiet_after`). *Known gap:* a direct `request` has no quiet period (RT8).
9. R-LOG: Every release and agent write MUST be logged by name with caller class and session. *Known gap:* brokers log releases and writes by name to their log (`broker.log`, `container.log`; read with `pazz log`; past 16 MiB each moves to `<name>.1`, replacing the one before) with `uid N`, vault, scope, env and command, but not the caller class or session id; direct runs are not logged; direct writes leave only the git commit message (age-git vaults). Log integrity: threat-model Q9.
10. R-PLUGIN: A plugin answer MUST NOT change a Deny into an Allow. Store plugins don't learn the caller; `Guarded` applies the agent write rules. Holds; store-supplied host tags are still policy input (RT13).
11. R-FAIL: Any input that cannot be determined (vault, protected list, metadata, peer) resolves to the more restrictive outcome. Holds for: unreadable config (`envs::is_protected`), unidentifiable peer, unreadable `pazz.toml` in a container (`reviewed_at`), unverifiable manifest (`runner::scope_entries`), metadata on release (`release` errors). A store that can't be listed lists nothing for `ls`/`find`/`info` (`pazz_broker` `listed`), which only narrows.

## Refactor targets

RT1–RT20 were found by reading the code at `ddf0de0`, before the core/plugin restructure. The restructure and PRs #40–#62 fixed most; ids stay as stable labels.

Fixed or decided:

- RT1 caller decided three ways → `pazz_core::Caller`, decided once (`ctx::caller`, `Policy::caller`); markers remain for plain agents (OQ1).
- RT2 agent op set in six places → `pazz_core::policy::COMMANDS`, read by gate, hook, client, broker and agent docs.
- RT3 reach differed by path → `pazz_core::policy::reach`, `nearness`, `may_list` (plain-agent parents: OQ3).
- RT4 run floor differed → `pazz_core::policy::floor`.
- RT5 protected-env checks in four shapes → `pazz_core::policy::check_env`; a broker serves a protected env only when opened.
- RT6 protected list from process-global vault → checked per request against its own vault (`pazz_broker::answer`; PR #40).
- RT7 process-global vault/env → `ctx::Ctx` per command and per broker request.
- RT11 ~30 per-command human checks, `scan` separate → `Gate::Human` rows, one `policy::gate` (`git`, `history`, `log`: OQ4).
- RT12 store layer decided agent policy → `pazz_core::Guarded` by caller; stores never see it.
- RT14 standing grants → 30 days by default, `--days N`/`--forever` by a human; expired ones not applied (`pazz_core::grants::expired`; PR #45, threat-model Q5).
- RT17 op availability unstated → stated per row in `COMMANDS` (whether to offer them: OQ2).
- RT18 decrypts without approval → `names` decrypts nothing (PR #40); the remaining ones are listed in §3 "Core-internal decrypts".
- RT15 empty uid list meant any uid → it answers nobody (`pazz_broker::handle`); no broker started with one.
- RT20 SECURITY.md vs `generate` printing → fixed in docs ([threat-model.md §4.1](threat-model.md#41-control-details-current)).
- RT21 session approvals skipped the dialog for a protected env's release of shared entries → `Approvals::approve` checks `protected` first.
- RT22 the broker decided approval, the quiet period, held/withheld entries and what may change in an opened protected environment (a forbidden-op list) itself → `pazz_core::approval::Approvals` (`approve`, `approve_new`, `check_quiet`, `quiet_after`), `pazz_core::session::withheld` and `is_held`, `pazz_core::write::still_free`, and the allow-list `pazz_core::policy::opened_allows`; `approve` refuses a protected release when the broker asks nothing.
- RT23 every write implemented twice, with agent checks outside the command table → one function per write in `pazz_core::write` (`insert`, `generate`, `request`, `tag`, `rm`; `check_shared`, `check_transfer`, `check_other_vault` for `edit`, `import`, `mv`, `cp`), called by `ops` (`Via::Direct`) and `pazz_broker::answer` (`Via::Broker`). A test walks `COMMANDS` against the direct path (`tests/guards.rs`).

Still open:

| # | Finding | Where | Target |
|---|---|---|---|
| RT8 | Approval quiet period only in brokers; a direct `request` can repeat dialogs. Brokers start it only after a no (`quiet_after`) | `pazz_core::write::request` with `Via::Direct` vs `Via::Broker` (`Approvals::check_quiet`) | a quiet period for direct dialogs too |
| RT9 | Session and broker-client brokers apply unreviewed `pazz.toml` to runs; untagged values reach whatever settings point at. Containers fixed (PR #40). Accepted per threat-model Q7; listed so auditors see it | `pazz_broker::answer` `env` (`placeholders.is_none()`), `broker::client_run` | review per release, or keep as accepted |
| RT10 | Masking and the `--no-mask` gate run in the client process; inside a sandbox that is agent-controlled | `broker::client_run`, `runner::exec`, `main` gate on markers | documented as accident-only; no policy depends on it |
| RT13 | Store plugins supply policy inputs: host tags (where a value goes; checked to be host names) and `private_paths`/`private_env` (only add denies). Helpers are pinned by sha256 (PR #59) | `Guarded::meta`, `pazz_store_helper::private`, `launch::private_paths` | local pin of backend host tags (threat-model Q3) |
| RT16 | Env selection split: direct uses the directory default; broker ignores it; launcher forwards it via `PAZZ_ENV` | `pazz_core::envs::select`, `pazz_broker::answer`, `launch::run`, `agent_container::run` | one source rule per caller class |
| RT19 | Default allowed envs come from env names anywhere in the vault, not the project's scope | `pazz_core::session::allowed_envs` (`names` = `store::all_secrets(cx, "")` in `session::allowed_envs`) | scope-limited |

## Open questions

- OQ1. Should `PlainAgent` remain a caller class in the core, or be modelled as `Human` with advisory guards in the agent plugin? Today it carries real rules (protected envs, reach, Human gates) that an agent can bypass by unsetting markers. Same as threat-model Q4.
- OQ2. Should `mv`/`cp`/`tag --expires/--exposed/--remove`/`generate -i`/`rm -r` be offered to brokered agents, or removed from plain agents? The table's stated reason for direct-only: a broker's store may have no history to undo them with.
- OQ3. Should parents ever be reachable by agents (today: plain agent always, whole vault at scope `""`; brokered only with `--include-parents`)?
- OQ4. `git`, `history`, `log` (and the other hook-blocked rows): refuse to plain agents (`Gate::Human`), or leave ungated? `history` is not reach-checked.
- OQ5. Is showing protected-env names to agents intended (it is today, including `envs` "refused" lines), or should `ls`/`find`/`info`/`env ls` hide them?
- OQ6. "Allow for session" keys on store paths (`pazz_core::approval::Approvals::approve`). Should it also key on the command (agent-supplied, unverified) or the env?
- OQ7. *Decided:* deployment shares the command table (`policy::allows`, `deployment` column) and keeps its own minimal `answer_fixed`.
- OQ8. *Decided:* unattended autosync is not a caller class; it runs as Human with prompts forbidden (`store::forbid_prompts`) and refuses `--prefer`.
