# Threat model

Status: normative, current. It describes the shipped system: a small audited core (`crates/pazz-core`), first-party plugin crates, and the CLI in the root package ([architecture.md](../architecture.md)). Controls in detail are in [§4.1](#41-control-details-current); SECURITY.md keeps a summary and the known limitations. See also [AUDIT.md](../AUDIT.md) and [sandboxed-agents.md](../sandboxed-agents.md). Code references are `crate::module::function` (root package: `module::function`); the history of each fix is in [CHANGELOG.md](../../CHANGELOG.md). Where this file and the code disagree, it is a bug in one of them: report it.

Normative words (MUST, MUST NOT, SHOULD) apply to the core and its plugins.

## 1. Assets

| ID | Asset | Where it lives | Loss means |
|---|---|---|---|
| A1 | Secret values | `*.age` in the git vault; or a backend store (Vault/OpenBao, helper such as 1Password). Plaintext only in memory: unlock agent, broker, `pazz run` child env, Claude Code's process (tagged keys) | disclosure to model provider, transcript, attacker |
| A2 | age identity (X25519) | `.identity.age` (scrypt-wrapped) in config dir and vault repo; plaintext only in unlock agent memory (`agent::serve`) | every value of every folder it can decrypt; manifest signing (key is derived from it) |
| A3 | Passphrase | typed at a terminal; never read from stdin by an agent caller (`store::prompt_passphrase`) | A2 (offline attack on wrapped key in repo) |
| A4 | Vault integrity | signed `.pazz-manifest`, `.age-recipients`, `.pazz-signers`, `.pazz-protected`, `.gitattributes`, trust pin, `manifest.acked` | injected/replaced/rolled-back values; new readers or signers |
| A5 | Policy state | user config: bindings, scope aliases, env defaults, local protected list, grants, backend helper pins; `settings.reviewed` pin | widening an agent's reach without a human |
| A6 | Placeholder tokens | broker memory (`pazz_proxy::Registry`), run env | use of A1 at the tagged host for the run's lifetime |
| A7 | Deployment token / machine key | platform secret store, sidecar memory | read of one folder until `deploy rm` re-encrypts |
| A8 | Backend store credentials | helper's `private_paths` / `private_env`, `~/.vault-token`, `op` sign-in | everything in that store, bypassing pazz policy |
| A9 | Audit trail | `broker.log`, `container.log` (vault state dir; past 16 MiB each moves to `<name>.1`, deleting the one before), vault git history | undetected misuse |

Not assets: secret **names**, scope layout, keywords, descriptions, host tags, sizes, commit times. They are plaintext in the repo and returned to agents. Specs and code MUST NOT rely on them being secret.

## 2. Actors

| ID | Actor | Capabilities assumed | Goal | Rated |
|---|---|---|---|---|
| T1 | **Sandboxed agent** (`pazz claude`, `pazz codex`, agent under another sandbox such as nono + `pazz broker`, agent as separate OS user) | arbitrary code inside the OS sandbox / other uid; can reach the broker socket; can write the project dir; network as the sandbox allows | obtain values beyond its commands' use; reach other scopes, protected envs, vault, key, config; widen its sandbox | in scope; **boundary** |
| T2 | **Plain agent** (agent started directly, same uid, no sandbox) | everything the user can do without a terminal/passphrase: read files, connect to the unlock socket, unset env markers | same as T1 | **weak by design**: guards stop accidents and injected commands, not intent |
| T3 | **Malicious repo** (cloned project: `pazz.toml`, `.pazz-needs`, `.claude/`, `.codex/`, `.mcp.json`, `.git` file, `.env`) | controls every file under the project dir | choose vault/scope/env; redirect where a command sends credentials; run code outside the sandbox; steer agent into `request` | in scope |
| T4 | **Prompt injection** (content the model reads: issues, web pages, files, tool output) | steers T1/T2 into issuing commands; cannot exceed T1/T2 capabilities | same as T1/T2 via the model | in scope; capped at T1/T2 |
| T5 | **Malicious or buggy plugin** (§6) | code running with the capabilities the core grants it: an in-process plugin crate has the whole process; a backend helper has its own process, as the user | exfiltrate values it is handed; return answers that widen policy; read other stores | in scope: helpers (third-party possible); plugin crates are first-party and reviewed with the core |
| T6 | **Git remote attacker** (host, or anyone with push) | arbitrary commits, force-push, withhold pushes | inject/replace/roll back/delete entries; add recipient or signer; change `.pazz-protected` | in scope except availability and first clone without `--fingerprint` |
| T7 | **Teammate** (recipient and/or signer of the shared vault) | decrypts what it is a recipient of; signs if in `.pazz-signers` | read folders it shouldn't; rewrite entries | recipients: by design reads its folders; **signers are all-powerful** ([SECURITY.md, Known limitations](../../SECURITY.md#known-limitations)) |
| T8 | **Deployed container compromise** (agent container next to a sidecar, or CI job with `deploy run`) | code in the container; the socket; possibly the token if mounted wrongly | read beyond its folder; write; outlive revocation | in scope |
| T9 | Other local OS user | connect to 0666 sockets, read world-readable files, `ps` | use the unlock agent, broker, placeholder port | in scope; **strong** |
| T10 | Malware as the user / root | everything | everything | **out of scope** while unlocked |
| T11 | Backend store writer | write values and metadata in the store | change values, and **host tags** (where a placeholder value is sent) | **trusted by design** |

## 3. Trust boundaries

| # | Boundary | Enforced by | Code |
|---|---|---|---|
| B1 | Repo content vs. vault/scope/env selection | bindings, scope aliases, env defaults read only from user config; a linked worktree maps to its main checkout only on a bidirectional `.git` link | `vault::bound`, `store::names::scope_prefix_at`, `envs::select`, `vault::linked_worktree` |
| B2 | Sandboxed agent vs. vault, key, config, sockets | vendor OS sandbox config rendered from the core's `Plan` (deny-read paths, read-only git paths, socket allow-list); unlock agent refuses sandboxed peers | `launch::private_paths`, `launch::git_paths`, `Sandbox::launch` in `pazz_agents::claude` / `pazz_agents::codex`, `pazz_broker::peer::sandboxed` |
| B3 | Broker client vs. released scope | kernel peer uid, pid ancestry pinned to the connecting process (session), canonical cwd under `--allow`, served scope, allowed envs | `pazz_broker::handle`, `pazz_broker::peer::{peer, descends_from}`, `pazz_broker::answer` |
| B4 | Sandboxed command vs. host-tagged value | Claude Code `mask` credential (value in Claude Code's process); or broker gateway swapping a 256-bit token on TLS to tagged host only | `launch::run` (`Plan::held`), `pazz_broker::release`, `pazz_proxy::gateway::serve`, `pazz_pg` |
| B5 | Agent vs. protected env | session/broker env allow-list; protected envs need `--allow` + per-release approval; no change to existing entries | `pazz_core::session::allowed_envs`, `pazz_core::policy::check_env`, `pazz_core::policy::opened_allows`, `pazz_core::approval::Approvals::approve_new` |
| B6 | Human approval vs. agent | desktop dialog (osascript/zenity) or broker tty, opened by the broker outside the sandbox; agent text sanitised | `ops::ask_human`, `ops::ask_choice`, `pazz_core::approval::Approvals::approve`, `pazz_core::dialog_text` |
| B7 | Remote vs. vault state | signed manifest, version clocks, trust pin, verified 3-way sync | `pazz_store_age::manifest`, `pazz_store_age::trust`, `admin::sync::sync_one` |
| B8 | Other OS users vs. key/broker | 0700 dirs, 0600 unlock socket, socket directory ownership, broker uid check | `agent::secure_dirs`, `pazz_broker::secure_dir`, `pazz_broker::handle` |
| B9 | Deployment vs. rest of vault | per-folder age recipients, no signing key, signers pinned in token, read-only fixed-folder answers | `deploy`, `pazz_broker::answer_fixed` |
| B10 | Container vs. host | engine exec pipe; path map, `..` refused, same `pazz_broker::answer` | `pazz_sandbox_container::{serve, relay}`, `pazz_broker::answer` (`map_path`) |
| B11 | Plain agent vs. values | **guards only** (env markers, hook, reveal gate, masking) | `guard`, `pazz_core::policy::gate` |
| B12 | Core vs. plugins | see §6 | `pazz_core::store::Guarded`, `pazz_core::agent::{Plan, check_args}`, `pazz_store_helper` |

## 4. Controls: what each defends, and what it does NOT

| Control | Defends against | Does NOT defend against | Code |
|---|---|---|---|
| age encryption | T6/T9 reading values at rest | anyone holding A2; metadata disclosure | `pazz_store_age::crypto` |
| Signed manifest + clocks | T6 inject/replace/relabel/rollback (after first sync) | T7 signer rewriting anything; first clone without `--fingerprint`; offline machine during attack; availability | `pazz_store_age::manifest` |
| Trust pin | T6 adding recipients/signers, unprotecting an env via `.pazz-protected` | a human accepting the change in `pazz trust` | `pazz_store_age::trust::check_pin` |
| Unlock agent sandbox check | T1 using an allowed-but-unreadable socket path | T2 (not sandboxed: connects freely); T10 | `pazz_broker::peer::sandboxed` |
| Vendor OS sandbox (configured by pazz) | T1 reading vault/config/key; writing `.git` hooks/config | bugs in the vendor sandbox; home-dir credentials other than SSH keys (`~/.aws`, CLI tokens) under Claude's allow-by-default reads (only reported at start; SSH keys denied, `launch::home_credentials`); data sent to allowed hosts | `launch::run`, agent crates' `Sandbox::launch` |
| Refusal of unsafe agent flags/settings | T1/T3 disabling or widening the sandbox via args, user/project/managed settings | settings/hooks the human confirms at the terminal; vendor changing setting semantics | `pazz_core::agent::check_args`, `launch::check_config`, agent crates' `refused_flags`, `refused_value`, `Sandbox::check_project` |
| Broker (uid, session ancestry, cwd canonicalisation, served scope, env allow-list) | T1/T8 reaching other scopes, envs, vaults; T9; symlink swaps mid-request; pid reuse | values of the allowed scope (inherent: its commands use them); unsandboxed children of the agent that descend from the launcher (MCP servers, hooks) | `pazz_broker::handle`, `pazz_broker::answer` |
| Placeholders (gateway, pg) | T1 holding the real value; sending it to a non-tagged host | T1 making the tagged host store and echo the value elsewhere (bodies not swapped; [SECURITY.md, Known limitations](../../SECURITY.md#known-limitations)); T11 changing the host tag; values < 4 chars in echo masking | `pazz_broker::release`, `pazz_proxy`, `pazz_pg` |
| Protected envs | T1/T2/T4 running with or changing prod | a human opening it with `--allow` and approving; value an agent *adds* (seen by agent); shared values inherited by prod are guarded only against agent writes | `pazz_core::policy::check_env`, `pazz_core::write::check_shared` |
| Approval dialogs (`--confirm`, `request`, `request-access`, protected writes) | T1/T4 silently obtaining values or grants | the human approving names whose command is the agent's claim; T2 driving the desktop (accessibility); approval fatigue (only a 60 s quiet period after a no, dialog and terminal) | `pazz_core::approval::Approvals`, `ops::ask_choice`, `ops::ask_human`, `grants::request` |
| Passphrase check on `request` answers | T4 phrasing a dialog as a passphrase prompt | other passwords the human types | `ops::ask_human` |
| Masking of `run` output | **accidents only**: a value printed into the transcript | any transformation not in the needle set (`${V%?}`, embedding, compression); values < 4 chars; the masking runs in the client process (inside the sandbox), so `--no-mask` is gated only by env markers | `pazz_core::mask` |
| Env-name denylist | secret names that become `PATH`, `LD_*`, `NODE_OPTIONS`, proxy/CA vars | a setting in `pazz.toml` with a benign name that redirects a client (`API_BASE_URL`) in runs through a broker that issues placeholders (session, `pazz broker`, sidecar; not reviewed) | `guard::env_allowed` |
| `pazz.toml` review pin | T3 redirecting values via settings in a direct run or a container's run | runs through a broker that issues placeholders (tagged values can't be redirected; untagged ones the command could send anywhere itself); a human accepting | `settings::reviewed`, `settings::reviewed_at` |
| Agent-session detection (env markers) | marking T2/T1 processes for guards | any process that unsets markers | `pazz_core::policy::GENERIC_MARKERS`, `Agent::session_markers`, `agents` |
| PreToolUse hook | T4/accidents: `pazz show`, store paths, `env -i`, encoders after `pazz run` | anything text matching can't see (scripts written to files, indirection it doesn't parse); Codex until hooks are trusted | `guard::hook`, `guard::check_text`, `pazz_core::policy::hook_allows` |
| Prompt guard (`UserPromptSubmit`) | the human pasting a known-format token into the prompt | unknown formats; values pasted elsewhere | `guard::pasted_credential` |
| `PATH` trimming in broker | T1/T3 planting `python3`/`git` in the project for helpers/git run as the user | `PATH` entries in temp dirs outside served dirs | `pazz_broker::trust_path_only` |
| Container path map | T8/container escaping mount; probing host dirs | any process in the container using the relay (0666); tagged secrets reach containers as **values** | `pazz_broker::answer` (`map_path`), `pazz_sandbox_container` |
| Deployment read-only + pinned signers | T8 writing, reading other folders, trusting a repo-signed-in key | rollback to a signed state newer than the persisted floor; a fresh deployment without persisted state accepts any unexpired state signed after the token was made; expiry is policy, not crypto | `deploy::serve`, `deploy::check_state`, `pazz_broker::answer_fixed` |
| Broker log (names only) | silent agent use | tampering by the user's uid; direct-mode (T2) reads aren't logged; git vault records writes, not reads | `pazz_broker::answer` |
| Grants (`allow`, `request-access`) | silent sandbox widening | standing access while a grant lasts: 30 days by default, longer with `--days N` or `--forever` (a human's choice) | `pazz_core::grants::{expiry, expired}`, `grants` |
| Backend helper pin | a helper file swapped after the human added it | a helper malicious when pinned; what the helper itself runs (`op`, its interpreter) | `pazz_store_helper` (`sha256`, `call_with`) |

### 4.1 Control details (current)

What each control does, in detail. SECURITY.md keeps a summary and the known limitations. Exact formats are in [age-git-format.md](age-git-format.md); the wire protocols in [broker-protocol.md](broker-protocol.md).

#### Cryptography

**Confidentiality**
- Each entry is an age file (X25519 recipients, ChaCha20-Poly1305).
- Recipients come from the nearest `.age-recipients` file that lists any member keys. A deployment's key (marked `# pazz deploy <name>`) applies only to entries directly in its own folder.

**The wrapped identity**
- The identity is wrapped with age's scrypt passphrase mode.
- Wrapping uses work factor 18 (256 MiB). Unwrapping refuses anything above 20, so a wrapped key supplied by a remote cannot demand unbounded memory.
- Passphrases under 12 characters produce a warning, because the wrapped key is in the repo and can be attacked offline.

**Signed manifest**

`.pazz-manifest` maps each entry path to `SHA-256(ciphertext) ‖ SHA-256(metadata)`. It also carries one version counter per device and, since vault format 2, the format, the vault's id, an expiry, the hash of every trust file and of the wrapped key, and the whole document is Ed25519-signed (`.pazz-manifest.sig`). The signing key is derived from the age identity (`SHA-256("pazz-sign-v1\0" ‖ identity)`), so it never has to be stored or synced. Trusted signers are listed in `.pazz-signers`.

What the manifest guarantees:
- **Unsigned entries are never used.** An entry that is not in the manifest, or whose hash differs, is never read, exported by `run`, listed or released by the broker. A remote therefore cannot inject, replace, move or relabel entries.
- **Signed metadata must parse.** Metadata the manifest covers but pazz can't read stops a release, write or sandbox setting rather than reading as untagged, and its hosts must pass the same check as `pazz tag --host`.
- **Rollback is detected.** Each machine records the highest counters it has confirmed on the remote (`manifest.acked`, kept locally). A remote manifest with lower counters is a replay of an older state and is refused, both at sync and at every later read. A damaged `manifest.acked` or `vault.id` is an error, not first use.
- **Deletion is detected.** `pazz trust verify` reports any mismatch between disk and manifest.
- **Who can read and sign is signed too.** Every recipients and signers file, the root `.gitattributes`, `.pazz-protected` and `.identity.pub`, and the wrapped key `.identity.age`, must match the hashes the manifest signs. A fresh clone therefore refuses a reader, signer or wrapped key added by someone without the vault key, and a sync refuses an unsigned change to the wrapped key (which the pin doesn't cover). pazz's own changes to these files (`init -p`, `deploy add/rm`, `env protect --team`) re-sign the manifest; a change by hand is signed once you review it with `pazz trust`.
- **One vault can't stand in for another.** The manifest names its vault (a 32-hex id); a machine records it the first time it sees it and refuses a manifest naming another, and a deployment token carries it. Every machine upgrading an existing vault derives the same id from the vault's first commit.
- **Signed states expire.** Each seal sets `expires` to now plus the vault's window (14 days by default, `pazz trust window`). Any `sync` that can sign (unlocked) re-signs and pushes a state past half its window, so with autosync the vault stays fresh on its own. Deployments refuse to start from an expired state (below); developer machines only warn (`status`, `doctor`, `sync`, under 3 days left).
- **Equal clocks with different entries are concurrent**, not the same state (two machines sharing a `device.id`, e.g. a copied config directory): sync merges them three ways, and a deployment's refresh refuses the other.
- **Formats.** A manifest without `format` is format 1, one with `"format": 2` has all of the fields above, and a later format is refused with a request to upgrade pazz. Format 2 keeps the format-1 signing domain, so the previous release still reads and syncs it.
- **Sync is a verified three-way merge.** Before touching the working tree, `pazz sync` verifies the remote manifest and the manifest at the git merge base.
  - If one side's clock dominates, the result must equal that side exactly.
  - If both moved, entries are merged per entry against the base. A one-sided change wins; conflicting changes stop the sync until you choose `--prefer local` or `--prefer remote`.
  - After the rebase, the files on disk must equal the expected result exactly. Otherwise the vault is reset to its previous commit and nothing changes.
  - Once this machine has synced, a remote without a signed manifest is refused, even one with every entry removed too.

**Trust pin**
- The content of every `.age-recipients` and `.pazz-signers` file, and of the root `.gitattributes`, `.pazz-protected` (the environments protected for everyone using the vault) and `.identity.pub`, is pinned locally ([age-git-format.md §7](age-git-format.md#7-trust-pin-and-fingerprint)). The pin's digest length-prefixes every path and content, so no set of files hashes like another (format 2; the earlier digest was ambiguous for content containing a NUL byte). A pin from an earlier release is moved to the new digest silently when the files still match it.
- If any of them changes, through a pull, a manual edit or a symlink, pazz refuses to encrypt, sign, read or push.
- `pazz trust` shows a line diff of exactly what changed, with control characters neutralised, and asks for confirmation.
- A store without a pin is usable only while it is empty.
- Names are matched as a case-insensitive, Unicode-folding filesystem matches them. A file named like one of these but not exactly (`.Age-Recipients`, `.age-recipientſ`), which macOS or Windows would read in its place, changes the pin and can't be trusted: remove or rename it.

**Narrow signing**
- The agent and the CLI only sign messages that carry the manifest domain prefix.
- Manifest paths are validated like any other name.

#### Agent process (`pazz unlock`)
- Holds the decrypted identity in memory only. The identity reaches the process over stdin, never through argv, environment variables or disk.
- Core dumps are disabled (`RLIMIT_CORE=0`). Debugger attach is blocked with `PR_SET_DUMPABLE=0` on Linux and `PT_DENY_ATTACH` on macOS.
- The TTL uses wall-clock time, so sleep doesn't extend it.
- Each connection gets its own thread, with a 16 MiB request cap (a manifest to sign can be that large) and, on macOS and Linux, 5 seconds to send it.
- On Windows the agent listens on a named pipe that only your user may open and that names your user as its owner; clients refuse a pipe owned by anyone else, since its name is predictable and another user could create it first.
- **Sandboxed callers are refused.** Agent sandboxes can allow connections to sockets whose paths they cannot read. So the agent checks every caller:
  - on macOS, `sandbox_check_by_audit_token` on the connecting process's audit token, which unlike a pid cannot be reused;
  - on Linux, whether the peer has gained `NoNewPrivs`, or is in other mount, network or user namespaces, compared with the unlock agent itself.

  If the caller is sandboxed, or it can't be identified, the request is refused.

#### Sandboxed sessions (`pazz claude`, `pazz codex`)
- The agent's own OS sandbox is the boundary.
- **Claude Code:** pazz passes the sandbox config with `--settings`. It:
  - sets `failIfUnavailable` and `allowUnsandboxedCommands: false`;
  - denies reads and writes of every store, the config, the unlock sockets and the paths a backend names in `private_paths`, and writes to the broker socket directory;
  - denies writes to what git runs as you: the project's `.git` hooks, config, `commondir`, `modules`, `worktrees` (or a `.git` file);
  - allows only this session's broker socket.

  Claude's file tools run outside the sandbox, so `permissions.deny` also covers them, and `/proc`.
- **Refusing to start a session that couldn't stay sandboxed.** The launcher refuses:
  - any starting directory whose scope is the whole vault (`$HOME`, or outside it without a scope name), or an `@env` directory;
  - agent flags that replace, disable or widen the sandbox: Claude `--settings`, `--setting-sources`, `--dangerously-skip-permissions`, `--allow-dangerously-skip-permissions`, `--permission-mode bypassPermissions`, `--add-dir`; Codex `--yolo`, `--dangerously-bypass-approvals-and-sandbox`, `--dangerously-bypass-hook-trust`, `-s`/`--sandbox`, `-p`/`--profile`, `--add-dir`, `-C`/`--cd`, and `-c`/`--config` overrides of `sandbox*`, `default_permissions`, `permissions`, `shell_environment_policy`, `hooks`, `profile` or `profiles` keys;
  - any Claude settings file (user, project or ancestor, managed) that sets `excludedCommands` or `allowAllUnixSockets`, allows access inside the vault or config, or, for managed settings, disables the sandbox;
  - host-tagged secrets with a Claude Code older than 2.1.224, which would not mask them;
  - unless you confirm at the terminal (once per file path and content; a changed file is asked again): a project's own Claude settings or `.mcp.json` (in the starting directory or its parents below your home) that define hooks, a status line, credential helpers or MCP servers, or any `sandbox` setting, `permissions.additionalDirectories`, or an `env` name that changes how programs run (`LD_PRELOAD`, `NODE_OPTIONS`; the hooks get it). Claude Code runs the first outside the sandbox, as you, while the vault is unlocked, and adds the project's sandbox paths, sockets and hosts to pazz's; a cloned repository can ship them. Project files their commands name are read-only in the session (`launch::config_scripts`), so the agent can't rewrite a hook script it would then have run outside the sandbox (a link is locked as well as its target); what those files load isn't followed, and on Linux, where a file rather than its path is made read-only, renaming the folder that holds one and putting a new file in its place isn't stopped (`.claude/` is locked whole).
- **Codex:** pazz passes `-c` overrides with a permission profile that denies the same paths and makes `.git` read-only. Codex has no counterpart to `failIfUnavailable` (checked in 0.159), so before every launch pazz runs a test command with `codex sandbox` under the same overrides and starts Codex only if the sandbox started and kept the command from reading a denied path. That shows the sandbox works on this machine at launch; whether Codex later runs one command without it stays Codex's behaviour. It asks at the terminal before starting if a project's `.codex/config.toml` (in the starting directory or its parents below your home) sets MCP servers or hooks, which Codex runs outside the sandbox, or sandbox, permission, environment or profile settings, which can add to pazz's.
- **The broker** is started per session, for the user's own uid, with `--dir` set to the starting directory. It:
  - releases unprotected environments only, or only those given with `--allow-env` (a protected one is refused);
  - answers only processes descending from the launcher (`--session`), so a session can't use another session's broker. The ancestry is walked by pid, then confirmed to have been about the process that connected (macOS: its audit token's pid version; Linux: a pidfd, from the connection itself on Linux 6.5+, else opened when the connection is taken), so a pid given to another process meanwhile doesn't pass;
  - stops, removes its socket and (if the session unlocked the vault) locks it again, as soon as the launcher is gone.
- **No standing access.** If the vault was locked when the session started, it is locked again when the session ends.
- **Host-tagged secrets (Claude Code):** the tagged API keys of the project's scope and the session's environment are passed to Claude Code itself as `mask` credentials whose `injectHosts` are the tagged hosts, and the session broker is told which (`--held`): it withholds those, refuses any other host-tagged secret, and serves tagged database URLs as placeholders (below). Setting a host requires a human.
- **Host-tagged secrets (Codex, `pazz broker`, deployment sidecars): placeholders.** The broker releases a random 256-bit token instead of the value, and `pazz run` serves `NAME_BASE_URL` on a loopback port that tunnels each connection to the broker socket. The broker:
  - accepts a request only from the `pazz run` the token was issued to (the same uid and, where the kernel reports it, the same process; across pid namespaces, as for a sidecar in another container, the uid alone), so a token that leaks from one run is no good on another run's tunnel;
  - accepts a request only if it carries a token it issued, in a header, the target or Authorization's Basic credentials, and `Authorization` must hold that token as the whole credential (bare, after a scheme, as Basic's password, or as its username with no password), so the value can't be paired with someone else's credentials there and stored under their account on the same host. Other headers and query parameters aren't judged by name, since APIs send a second, public key beside the real one (Supabase's `apikey`): an agent can still pair the value with its own account through them, which is the store-and-read-back limitation in SECURITY.md; tokens are revoked when their `pazz run` ends, however it ends: the run holds its request's connection open, and the broker revokes them when it closes;
  - parses the head strictly and refuses anything two HTTP parsers could read differently: bare CR or LF, folded or malformed header names, absolute or authority-form targets, `CONNECT`, duplicate `Content-Length`, `Content-Length` with `Transfer-Encoding`, codings other than `chunked`; a chunked body goes on with its chunk sizes rewritten and without extensions or trailers;
  - drops the `/NAME` prefix, puts the value in place of the token, removes hop-by-hop, proxy and `Accept-Encoding` headers, sets `Host` to the tagged host and `Connection: close` (one request per connection, each one checked), and refuses values with control characters (no header injection);
  - forwards exactly the request body (64 MiB at most) and nothing after it;
  - connects over TLS to the tagged host on port 443 only, verifying it against Mozilla's root store (rustls with aws-lc-rs, hybrid X25519MLKEM768 key exchange preferred), never to a host named by the request, and follows no redirects;
  - de-chunks the response and masks the value in it, plain and in the encodings `pazz run` masks and inside base64 text, with asterisks of the same length; compressed responses, and transfer codings other than `chunked`, are refused;
  - serves at most 64 requests at once, each head within 30 seconds (`pazz run`'s port and a Postgres login get 30 seconds in all for the head, or the startup and password, so nobody who can reach the port holds a slot by sending slowly); a deployment sidecar also re-checks its token's expiry and rollback floor.
  The value stays in the broker's memory, outside the sandbox. `pazz run`'s port forwards only connections from the same user on Linux (from `/proc/net/tcp`); on macOS any local user who learns a live token (for example from `ps`) could use it while that run lasts.
- **HTTPS at an API's own address.** `pazz run` also sets `HTTPS_PROXY` to its port, and trust variables (`SSL_CERT_FILE` and the like) to a copy of the system's root certificates plus a certificate authority it creates for this run. Its key lives only in that `pazz run` process, inside the sandbox, and signs certificates only for the tagged hosts; connections to other hosts are passed through without being opened, so their TLS is the server's own. The proxy takes connections only with a password made for this run (`HTTPS_PROXY=http://pazz:<password>@127.0.0.1:<port>`; curl, Python, Node and Go send it), so other processes on the machine, including a sandbox that may reach local ports, can't use it to reach hosts their own network rules block. The intercepted request goes to the broker exactly like a base-URL one. A command can trust or ignore the run's CA as it likes: it can only weaken checks on its own connections. If you already use a proxy (`HTTPS_PROXY` set), pazz leaves it in charge and offers base URLs only.
- **Databases (Postgres).** The command gets a URL with the user `pazz`, the token as password and `pazz run`'s port. The broker reads the client's startup, asks for the password (the token), and only for a token it issued connects to the URL's host (which must be the tagged one) with the real credentials: TLS per `sslmode` (`require` encrypts without checking the certificate, as libpq does; `verify-ca`/`verify-full` check it), SCRAM-SHA-256 with 4096 to 1,000,000 iterations and the server's signature checked; the password in clear only to a server whose certificate was verified; MD5 is refused. A sandboxed program can open local ports, so for a database on this machine it could stand in for the server while the real one is down: it then gets neither the password nor a proof cheap to guess from, but use `verify-full` where you can. Each database session ends within a second of its run's placeholders being revoked; database sessions have their own pool of 32, apart from the 64 HTTP requests. The database and user are the URL's; the client's own settings (encoding, application name) pass through, `replication` does not. The session is then relayed as is: the command has the database access the URL grants, never its password.
- **AWS keys** sign each request, so only Claude Code's proxy (`awsPairs`, re-signing) can use them as placeholders; the broker refuses tagged AWS keys rather than hand out a placeholder that can't work.
- **What the agent can do through the broker:** `find`, `info`, `ls`, `env ls` (its allowed environments), `needs`, `generate`, `insert`, `request`, `import` (the client reads the file, the broker stores each value), `tag` (keywords and description only), `rm` (single entries) and `request-access` (a grant, asked in a dialog; Claude Code sessions only). `set`, `unset` and `settings` edit the project's `pazz.toml` in the client. The set is `pazz_core::policy::COMMANDS`. `run --only` narrows what the broker releases.
  - Names are relative to the session's directory and may not carry an `@env` part.
  - The environment comes only from an allowed `--env`.
  - Only `run` returns values, to the command it runs, with output masked (best effort). Every other operation returns names and metadata. Writes are logged by name.
- **`request`:** the broker, outside the sandbox, shows a native dialog (macOS `osascript`, Linux `zenity`) with the entry's name and the agent's description, passed as data, never as script. The value goes to the vault, never back. The agent writes the description, so it could word it as a passphrase prompt: pazz refuses a value that unlocks any of your vaults, and labels the description as the agent's words. Keywords and description are checked before the dialog and never compared with the value, so the answer can't reveal anything about what you typed. After a cancel, no new dialog for a minute. The dialog times out after five minutes, and the session's other requests wait meanwhile.
- **`--confirm`** (`pazz claude`, `pazz codex`, `pazz container`): each release waits for you in a desktop dialog, before anything is decrypted. It shows the secret names, environment and scope, which pazz determines, and the command, which is only what the agent says: the values go to the agent's process, which could run anything with them. So approve names, not commands. "Allow for session" approves those exact entries (environment and scope included) until the session ends; for a protected environment the dialog offers only "Allow once". No desktop, a closed dialog or five minutes without an answer means no, and after a no pazz shows no new dialog for a minute. Text the agent supplies is shown without markup, invisible formatting or line separators, and shortened. A process that can drive your desktop (accessibility permissions) could click it; the sandboxes deny that to agents.
- **`.pazz-needs`** is read from the project, so it is untrusted: it holds names only, which pazz validates. It is used to report what's missing and never selects a vault, scope, environment or value. pazz looks for it up to the git root or $HOME only, and ignores one owned by another user. A hostile repo could still name a secret to steer an agent into `pazz request`ing it: the dialog says who asks and that the agent can use the value.
- **Prompt guard:** a `UserPromptSubmit` hook stops a message containing a known token format, a private key or a URL with a password before it reaches the model. It matches patterns only; it never decrypts or compares with stored values.
- The broker socket and the generated settings are removed when the agent exits.

#### Background sync (`pazz autosync`)
- A launchd job or systemd user timer runs `pazz sync --all --unattended`, as you, outside any agent session; only a human can turn it on or off.
- It is a human caller (`Caller::Human`) with prompts forbidden; there is no separate caller class. An unattended run never prompts (it sets `GIT_TERMINAL_PROMPT=0` itself, and asks for no passphrase), never takes a side in a conflict and never accepts a trust change. Each vault has a lock, held by a sync for its whole run and by every write, so a scheduled sync can't undo a change made at the same moment. It runs the same verification as a manual sync and stops where that would need you. The log holds names and errors only.

#### Finding and undoing exposure
- **`pazz scan`** decrypts every secret of the vault to search files, staged changes or agent transcripts for their values and encodings (8+ characters). It prints names and file paths only, skips the vault itself, and refuses to run in an agent session.
- **Exposure and expiry** are recorded in the entry's metadata (signed, plaintext): a date and your note. pazz warns when such a secret is used, and clears the exposure when a new value is stored. `pazz scan --agents` records values found in transcripts. Keep notes free of secrets; pazz refuses ones that look like one.
- **`pazz history --restore`** accepts a version only if the signed manifest at that commit covers that exact ciphertext, verified with the signers you trust now, and reads the old files only after checking their size. A commit pushed into history with an unsigned value can't be restored. It is human-only.

#### Dev containers (`pazz container`)
- The container is the boundary. The vault, key, config and unlock socket stay on the host; the container gets only a relay socket.
- Requests travel over the container engine's `exec` pipe and are decided on the host by the same broker code (`pazz_broker::answer`) with the same rules.
- Container paths are mapped through the container's bind mounts, and the result is canonicalised and judged on the host. Paths outside the mount, symlinks to other projects, `..` and `@env` directories are refused.
- Only mounts of the project (or inside it) are mapped. If more than one running container claims the project, you name one. Missing and outside paths get the same answer, so the container can't probe the host.
- Frames are capped at 1 MiB, and the relay applies the broker's 64 KiB, 5-second request limits. A malformed request or a reply over the cap gets an error; it never stops serving, and the relay answers each connection only with the reply carrying its id.
- Serving stops when the container stops. If it unlocked the vault, it locks it again.
- Any process in the container may ask (relay socket mode 0666). Host-tagged secrets reach containers as values, not placeholders: the relay carries one request per line, not a stream. So a container's `run` is refused while the project's `pazz.toml` has settings you haven't accepted with a direct `pazz run` on the host, which a setting such as `PGHOST` could otherwise use to send those values elsewhere.

#### Deployments (`pazz deploy`)
- **One folder.** A deployment's machine key is added as a recipient of exactly one folder, and that folder is re-encrypted. No other file is encrypted to it: not the folder's environments or subfolders, and not entries written later anywhere else. The folder keeps following its parent's members.
- **Placeholders.** A sidecar (`deploy serve`) releases host-tagged secrets as placeholders, as described for the broker; the agent container never holds them. `deploy run` (CI) gives the command values.
- **Read-only.** It holds no signing key; its broker refuses every write, and `find`/`info`, and serves only that folder, whatever directory the caller is in.
- **Pinned signers.** It verifies the manifest with the signer keys in its token, not with the checked-out `.pazz-signers`. A checkout it can't verify, with its manifest deleted, or missing a signed entry of its folder stops it with an error; it never looks like an empty or smaller folder. Removing a signer does not reach existing tokens: re-issue them.
- **Made by a human.** `deploy add` and `deploy rm` require a human. The token is written once to a new 0600 file, or printed only to a terminal.
- **Revocation.** `deploy rm` removes the key from every recipients file and re-encrypts, then lists the values to rotate.
- **Refresh.** `deploy serve --refresh` moves its checkout only to a fetched state whose manifest the token's signers signed and that covers the version it serves, under a lock that requests hold while answered, and whose files match that manifest (checked before any request sees them); anything else is logged and the current checkout kept. The fetched manifest's size is checked before it is read.
- **Rollback.** A checkout older than the vault was when the token was made is refused. The deployment records the newest version it has used in its config directory, as a developer's machine does, and refuses older ones from then on, across restarts.
- **Freshness.** `deploy serve` and `deploy run` refuse to start from a state whose signed `expires` has passed, so a fresh container can be served at worst a state signed within the window. A running sidecar keeps serving the state it verified, and its refresh refuses a newer state that has itself expired. It logs a warning when fewer than 3 days are left. In an emergency a person can start `deploy serve --allow-expired` (refused in agent sessions, logged); `deploy run` has no such option.
- **Vault binding.** Tokens from `deploy add` (`pazzdeploy2_`) carry the vault's id and refuse another vault's manifest, and a manifest in format 1 once the vault is in format 2 (a downgrade). Tokens from earlier releases (`pazzdeploy1_`) are still accepted, without these two checks.
- **Who can ask the sidecar.** `deploy serve` answers only the uids given with `--for`, or its own uid without it, by the kernel-reported peer uid. Its socket directory must be owned by it and not writable by others, as for `pazz broker`.

#### Vaults in another store (`pazz vault add --backend`)
- **The store owns values and their integrity.** pazz's manifest, recipients, trust pin and rollback checks apply to its git vaults only; a backend vault relies on the store's access control, versioning and audit log. Anyone who can write to the store's path can change what pazz releases.
- **pazz's rules still apply.** Scopes, protected environments, placeholders, approvals, masking and the reveal gate work on backend vaults as on git vaults. Names the store lists are validated as pazz names; others are ignored. An unreachable or failing store is an error, never an empty vault; metadata it fails to give, or gives malformed, stops a write or release rather than reading as untagged; hosts and reach hosts it gives must pass the same check as `pazz tag --host`. An agent's write is refused when the store lists the name, compared without case.
- **Only a human configures a backend** (`vault add` and `vault pin` are refused to agents; a helper file that changed since it was pinned isn't run). The helper, or the built-in Vault/OpenBao client, runs in your account or in the broker, outside any agent sandbox, and signs in with the store's own credentials, which pazz never reads. The built-in client accepts plain `http://` only for `127.0.0.1`, `localhost` or `[::1]`, and verifies `https://` against Mozilla's root store plus a CA you name with `cacert=` (or `VAULT_CACERT`). A helper names the store's credential files and variables (`private_paths`, `private_env`), which sandboxed sessions deny and remove; a relative `private_paths` entry is an error, not dropped. A helper runs in your home directory with only a base environment (`PATH`, `HOME`, locale, proxies, ...) and the variables pinned for it at `vault add`/`vault pin` (what it declares it reads, and what you add with `--pass-env`), never pazz's `PAZZ_*` variables or an agent marker, so it can't tell who is asking or from where, and another tool's token in your shell doesn't reach it. The broker drops from its `PATH` the directories it serves, so a helper's interpreter (`#!/usr/bin/env python3`) or `git` is never one an agent planted in the project (a `PATH` entry in a temp directory still could be: keep none there).
- See [backends.md](../backends.md).

#### Broker (`pazz broker`)
- **Who can ask:**
  - The peer is identified by the uid the kernel reports, checked before anything is read.
  - Only uids given with `--for` are answered.
- **What can be released or changed:**
  - The requested directory is canonicalised once. Every later decision (vault, scope) is made lexically from that one path, so swapping a directory for a symlink mid-request cannot redirect it.
  - It must lie under an `--allow` directory.
  - **Every operation stays inside the allowed directory's scope.** That holds for release, listing, search and every write. A directory whose scope is the whole vault (`$HOME`, or outside it without a scope name) is never served. A scope containing an `@env` level, or one that leaves the served scope through a scope name, is refused.
  - Only scopes at or below the allowed directory are released; `--include-parents` adds the scopes above it for `run` (and `needs`) only.
  - Only shared values are released unless `--allow-env` lists the requested environment; the user's directory default environment is ignored.
  - Release happens after manifest verification and the env-name denylist.
- **Hardening:**
  - The broker never prompts for passphrases.
  - Requests are capped at 64 KiB, with a 5-second total deadline and a write timeout. Replies are capped at 1 MiB, as through a container's pipe: a larger one is refused with an error (and its placeholders revoked), and clients read no more than that.
  - Every release is logged with the secret names and the command line it was for, never a stored value. A value someone types into a command line does appear there, as it would in shell history.
  - `--confirm` requires approval on the broker's terminal, with the dialog's rules: `a` allows those exact entries for the session (never in a protected environment), and after a no nothing is asked for a minute.

#### Leak guards inside agent sessions (best effort)
- **Reveal gate.** These commands refuse to run inside an agent session: `show`, `edit` and `run --no-mask`. `generate` stores the value and does not print it (in an agent session, or without a terminal unless `PAZZ_REVEAL=1`). Agent sessions are detected through `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `AI_AGENT`, `CODEX_SANDBOX`, `CODEX_SANDBOX_NETWORK_DISABLED` and `PAZZ_AGENT`. Outside an agent session they also refuse without a terminal, unless `PAZZ_REVEAL=1` is set.
- **Protected environments.** Agents cannot select, read, run with or modify entries of protected environments (default `prod`, `production`, `live`), whether they come from `--env`, `PAZZ_ENV`, a directory default or an `@env` path, and `--allow-env` refuses them; a broker checks this again for each request's own vault, so an environment protected only in a vault it didn't know when it started is refused too. The exception is yours to make: `--allow E` on `pazz claude`, `pazz codex`, `pazz container` (with `--confirm` on `pazz broker`) opens E for that session only, forces approval of each release, and refuses every change to what is in it (`generate`, `tag`, `rm`, and `insert`, `request` or `import` with `-f`). A new entry (`insert`, `import`, `request`) is stored only after its own approval, one at a time, never for the session, and only where the name is free; the dialog names the environment and entry. An agent that supplies a value has seen it, so treat a production value added that way as exposed to the agent. Claude Code never holds the host-tagged secrets of an opened protected environment: the session broker refuses them (the launcher leaves protected environments out of what Claude Code holds). Placeholders released by pazz's broker are approved like any other release. Only a human can change the list. A git vault keeps its own list in `.pazz-protected` (new vaults start with the defaults), covered by the trust pin: an environment it lists can't be unprotected on one machine, and an environment the remote adds is protected at once (the list on disk and the last trusted list both count), and one the remote removes stays protected until a human accepts the change with `pazz trust` (`pazz_store_age::trust::vault_protected`). Your machine's list (`pazz env protect` without `--team`) adds to it. Protection keeps agents out; keeping a person out of an environment takes its own recipients (`pazz init -p @prod`). Shared values reach every environment that doesn't override them, so where a protected environment would inherit an entry (any project with `@prod` values), agents create, change and remove only environment values (`--env dev`), never shared ones.
- **Scope confinement.** Paths must be in the current scope, a parent or a child. `ls /`, and removing or moving directories, are refused. Commands that change access rules or need a human are refused (`pazz_core::policy::COMMANDS`, `Gate::Human`): `init`, `bind`, `unbind`, `scope set/unset`, `env set/unset/protect/unprotect`, `vault add/pin/rm`, `trust`, `trust resign`, `trust window`, `tag --host`, `tag --reach`, `set --force`, `sync --prefer`, `history --restore`, `push github`, `scan`, `autosync on/off`, `allow host/tls-compat/local-ports/rm`, `broker`, `container`, `claude`, `codex`, `deploy add/rm`, `deploy serve --allow-expired`. A command not in the table is refused to every agent.
- **Masked `run`.** The command's output is rewritten byte for byte, hiding each value, each line of a multi-line value, and their reversed, base64, URL-encoded, hex and JSON-escaped forms.
- **Env-name denylist.** Secret names that would become variables like `PATH`, `LD_*`, `DYLD_*`, `GIT_*`, `NODE_OPTIONS` or `BASH_ENV` are never exported. Nor are proxy, CA-bundle and toolchain variables, or variables that make a tool load and run code: `YARN_YARN_PATH`, `PHPRC`, `AWS_CONFIG_FILE`, `LESSOPEN`, `SSH_ASKPASS`, `MAKEFLAGS` and others.
- **PreToolUse hook.** In `pazz claude` and `pazz codex` sessions the hook runs for every tool call (under Codex, once you have trusted pazz's hooks in Codex) and blocks anything it can't read or parse. It:
  - removes quoting before matching;
  - refuses indirection: `$VAR` as the command, `eval`, `xargs`, `source`;
  - refuses environment stripping: `env -i`, `env -u`, `unset` of a marker variable;
  - refuses `pazz` subcommands outside an allow-list;
  - refuses encoders after `pazz run`;
  - refuses any path into the store, identity, config or socket.
- **Untrusted text.** Names and metadata from the vault are printed with control characters replaced.

**Every item in this section can be defeated by an agent that sets out to do so.** Use a sandboxed session or the broker for a real boundary.

#### Store hygiene
- **Names:** path components may not be empty, start with `.`, or contain `\`, `:` or NUL.
- **Symlinks:** a symlink anywhere under the store is refused for both reads and writes.
- **Writes:** each write goes to an exclusively created random temp file, which is then renamed into place.
- **Size limits:** entries over 1 MiB and metadata over 64 KiB are refused. `generate` accepts lengths from 1 to 1024.
- **External programs:** `git clone -- <url>` prevents option injection. All external programs run with argument vectors, never through a shell.

## 5. Actor × outcome

| Actor | Holds | Does not hold |
|---|---|---|
| T1 sandboxed agent | vault, key, config, other scopes, protected envs (unless opened), tagged values (Claude: in Claude Code; others: in broker), sandbox widening without a dialog | values of allowed scopes via `pazz run`; exfiltration to allowed hosts; echo/store tricks on tagged hosts; other home-dir credentials (Claude sandbox) |
| T2 plain agent | nothing against intent | everything in an unlocked vault (e.g. connect to unlock socket directly) |
| T3 malicious repo | vault/scope/env choice (B1); git hooks/config writes from the sandbox (`launch::git_paths`); settings reaching a direct or container run unreviewed | settings reaching a direct or container run after the human accepts; project Claude/Codex config after the human confirms; settings in runs through a placeholder-issuing broker (unreviewed); naming a secret in `.pazz-needs` to steer `request` |
| T4 injection | capped at T1 or T2 | as T1 or T2 |
| T6 remote | integrity of synced states, trust files, wrapped key | availability; first clone without fingerprint; offline-machine rollback; metadata |
| T7 teammate | folders it isn't a recipient of | if signer: any entry. Revoked recipient: old values (rotate) |
| T8 deployed compromise | other folders, writes, post-`rm` decryption, states older than its persisted floor | its folder's values; tagged values only as placeholders (sidecar) but values in `deploy run`; for a deployment without persisted state, rollback to any unexpired signed state (14-day window by default) |
| T9 other user | key, broker answers, sidecar answers (own uid unless `--for`) | macOS: a live placeholder token seen in `ps` usable on `pazz run`'s port for the run's lifetime |

## 6. Core and plugins

The core (`crates/pazz-core`) decides; plugins answer narrow questions. Two kinds of plugin exist:

- **Plugin crates**, in-process Rust, first-party, built into the one `pazz` binary and audited with the core ([AUDIT.md](../AUDIT.md)): `pazz-store-age` (git vault), `pazz-store-helper` (helper protocol and the built-in Vault/OpenBao client), `pazz-proxy` and `pazz-pg` (injectors), `pazz-broker`, `pazz-agents`, `pazz-sandbox-container`, and `pazz-http`, the HTTPS client the relays and the store client share. They depend on `pazz-core` traits (`Store`, `Agent`, `Sandbox`, `Plan`) and share the process, so a trait boundary is a review boundary, not an isolation boundary.
- **Backend helpers**, the only out-of-process plugins: any executable speaking the line-delimited JSON store protocol ([plugin-protocol.md](plugin-protocol.md), [backends.md](../backends.md)). They may be third-party. Their answers feed policy (host tags, private paths), so they are the main T5 surface.

The split MUST NOT widen what any actor in §2 can reach.

### 6.1 Principles

- P1. The core and the broker MUST be the only components that decide: caller class, scope, env, protected status, approval, release, audit. `pazz-core` decides, for every path: who may run what, every write's checks (`pazz_core::write`), approvals and the quiet period (`pazz_core::approval`), what is held or withheld (`pazz_core::session`), and what may run in an opened protected environment (an allow-list, `policy::opened_allows`). `pazz-broker` applies those decisions to brokered callers; it puts the questions (terminal or dialog) and builds the request's names within its scope, but decides none of them itself. A plugin answer is **input**, never a verdict. Store answers pass `pazz_core::store::Guarded`, which also decides what an agent may write; a store never learns who is asking.
- P2. A plugin MUST NOT receive anything it does not need for its one question. In particular it MUST NOT receive the age identity, the passphrase, other plugins' data, caller identity, or approval state.
- P3. Plugin failure, timeout, malformed output, or an answer outside its schema MUST fail closed (error, never empty, never "untagged", never "not protected"). A failing helper is an error, never an empty vault; a helper is stopped after 2 minutes; its output is capped at 64 MiB; a `hello` naming another `kind` than `store` is refused.
- P4. Third-party code runs only out of process, through the helper protocol. In-process plugins are first-party crates in the audited workspace.
- P5. Helpers MUST be started by the core outside any agent sandbox. In a broker they run with its trimmed `PATH` (`pazz_broker::trust_path_only`). They run in the user's home directory, with every `PAZZ_*` variable and agent marker removed from their environment (`pazz_store_helper::call_with`), so a helper can't tell who is asking or from where; the rest is inherited, since helpers sign in with the store's own credentials (see Q2).
- P6. A plugin MUST NOT be selectable by anything in the project directory. Which helper runs is user config only (same rule as B1), by absolute path, sha256-pinned at `vault add` and refused once changed until `vault pin`; both are human-only.
- P7. The core MUST treat every string a plugin returns as untrusted text: validated as a pazz name/host where it is one (`pazz_core::check_name`, `pazz_core::check_hosts`), sanitised (`pazz_core::clean`, `pazz_core::dialog_text`) where it is shown. A helper's stderr goes to the user's terminal or broker log, never into an answer for an agent.

### 6.2 Per plugin kind

| Kind | Narrow question it answers | Receives | MUST NOT receive / do | Trust level | Plugin-supplied policy input (bounded by core) |
|---|---|---|---|---|---|
| **Store** (age-git, helper, built-in Vault/OpenBao) | list paths; get values; put/delete; get/put metadata; capabilities | names inside the core-computed scope; values to write | the age identity of other stores; values of other stores; caller identity; whether a caller is an agent; approval outcomes. MUST NOT decide whether a write is allowed (`Guarded` does) | **trusted for confidentiality and integrity of what it stores** (T11) | **host tags** from store metadata (validated as hosts): whoever writes the store decides where a placeholder value is sent. `private_paths`/`private_env` (credentials to deny in sandboxes). `write`/`meta` caps |
| **Sandbox** (Claude Code, Codex, container) | given a `Plan` (deny-set, read-only paths, socket, allowed hosts, grants), produce a launch command and config | the `Plan` the core builds in `launch::run`; for Claude only, host-tagged values as `Plan::held`, handed to Claude Code as `mask` credentials | MUST NOT add paths, sockets, hosts beyond the plan; MUST NOT decide scope or env. MUST make the agent refuse to run unsandboxed (`failIfUnavailable`), or give the core a probe that fails when the sandbox doesn't hold (Codex) | trusted to translate faithfully; enforcement is the vendor's. Golden files pin the rendered config | none, with one exception: Claude Code's process holds **real tagged values** (A1) |
| **Injector** (env, http placeholder, postgres) | given released entries, deliver them to one command (env vars; token + gateway; pg relay) | released values for one run (env); value + tagged host (placeholder/pg) in the broker process | MUST NOT choose which entries are released or for which host; MUST NOT dial a host other than the tagged host; MUST NOT log values | runs in broker (placeholder/pg) or client (env); trusted with the values handed to it | none |
| **Agent** (Claude Code, Codex) | which flags and values disable or widen the sandbox; what project config files set; env markers; transcript dirs | agent args; project dir path | MUST NOT receive values; MUST NOT decide what is refused: it reports, `pazz_core::agent::check_args` and `launch::check_config` refuse or ask | descriptive, first-party | refusal lists (`refused_flags`, `refused_value`) and `Sandbox::check_project` findings. A missing entry widens the sandbox, so these lists are reviewed with the core |

### 6.3 Threats at the boundary

| Threat | Mitigation |
|---|---|
| T5 store plugin exfiltrates values it reads | inherent for the store holding them; a store is asked only for its own vault's names, so a helper for vault X never sees vault Y's values |
| T5 store plugin returns host tags pointing at attacker host | documented trust (T11); core re-validates hosts on every read (`pazz_core::check_hosts` in `Guarded::meta`) and refuses metadata it can't parse; host tags are not pinned locally (Q3) |
| T5 store plugin omits a credential path from `private_paths` | sandbox leaves store credentials readable; built-in client's credentials are known to the core, a helper's are only what it declares |
| T5 sandbox plugin weakens config | first-party crate; golden files per agent crate pin the rendered config; the core passes only the `Plan` |
| T5 agent plugin under-lists dangerous flags | refusal lists live in first-party crates reviewed with the core |
| Plugin process reachable by T1 | helpers are children of pazz over pipes, with no socket of their own; the unlock agent refuses sandboxed peers (`pazz_broker::peer::sandboxed`) |
| Plugin protocol abuse (oversized, slow, malformed) | helper: 2-minute deadline, process group killed, 64 MiB stdout and 64 KiB stderr caps, JSON schema; broker: 64 KiB request, 5 s; relay frames 1 MiB |
| Plugin supply chain (third-party helper) | user-installed only, by absolute path in user config; never discovered from `PATH` or project; sha256-pinned at `vault add`, refused once changed until `vault pin` ([plugin-protocol.md](plugin-protocol.md)) |

## 7. Invariants

These MUST hold.

1. An agent caller (any class except human) MUST NOT receive a secret value in any response. The only path to a value is the environment of the command `run` starts.
2. Vault, scope, and environment MUST be derived from user config and the canonical cwd; nothing inside the project MAY select them.
3. A protected environment MUST NOT be served to an agent unless the human opened it for that session, and then every release MUST be approved individually and no existing entry in it MAY be changed.
4. Changes to recipients, signers, protected list, bindings, grants, host tags, backends, and deployments MUST require a human (core-verified from how the broker was started, not from env markers, where the caller is brokered).
5. Approval prompts MUST be shown by a process outside the agent's sandbox, MUST show core-determined facts (names, env, scope) separately from agent-supplied text, and MUST fail closed on no answer.
6. Every release and every agent write MUST be logged by name, never value.
7. Plugin answers MUST NOT be able to turn a refusal into an allow.
8. Masking MUST be described and treated as accident prevention, never as a boundary.

## 8. Open questions

- Q1. Third-party plugins run only as helpers; first-party ones are in-process crates. Open: should first-party injectors that hold values (`pazz-proxy`, `pazz-pg`) move out of the broker process, and should helpers run under their own sandbox?
- Q2. Helper binaries are authenticated by sha256 pin. Open: the pin covers the helper file only, not its interpreter or the programs it runs (`op`, `python3`); Decided: helpers get an allow-listed environment (the base list and the variables pinned with them), not the user's whole environment.
- Q3. Host tags from non-git stores are store-controlled (T11). Pin them locally on first use and ask on change?
- Q4. Plain agent (T2): env-marker guards stay in the root CLI (`guard`), with the markers in the core (`GENERIC_MARKERS`) and the agent crates (`session_markers`). Keep them, or declare T2 entirely out of the core's model?
- Q5. Decided: grants expire after 30 days unless a human sets `--days N` or `--forever`.
- Q6. Decided: a sidecar answers its own uid unless `--for` names others. The container relay stays open to every process in the container (the container is the boundary).
- Q7. Settings review: decided for containers (reviewed) and placeholder-issuing brokers (not reviewed: tagged values can't be redirected). Open: `pazz broker` serving another account releases untagged values without review; the command could send them anywhere itself, but a setting could do it without the agent's intent.
- Q8. Decided: Claude Code's process may hold real tagged values. It already builds and enforces the sandbox, runs outside it and holds the user's model login, so a compromised Claude Code defeats the sandbox whatever proxy holds the keys. Routing its sessions through pazz's proxy (`sandbox.network.httpProxyPort`) would make pazz the session's network filter for little gain. What remains is documented: hooks, MCP servers and the status line Claude Code starts outside the sandbox inherit the values ([sandboxed-agents.md](../sandboxed-agents.md#limitations)).
- Q9. Audit log integrity: same-uid writable. Out of scope, or append-only/forwarded?
- Q10. Decided: pazz probes Codex's sandbox with `codex sandbox` before every launch and refuses the session if it doesn't start or doesn't deny.
