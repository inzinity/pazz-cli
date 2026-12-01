# Security model

pazz is a local-first password manager whose aim is to let AI coding agents *use* secrets without seeing them: on your machine, in dev containers, and in deployments. This document states what it protects, against whom, how, and where it stops.

> [!WARNING]
> pazz is provided as is, without warranty of any kind, and has not been independently audited. The authors and contributors accept no liability for any loss, breach or disclosure arising from its use; see [No warranty, no liability](README.md#no-warranty-no-liability) and the licences. Do your own security review before using it, and have it independently audited before relying on it for anything that matters.

## Reporting

Please report vulnerabilities privately through [GitHub's private vulnerability reporting](https://github.com/inzinity/pazz-cli/security/advisories/new) on this repository, never in a public issue. Never include real secrets.

Please include:

- what the issue is and which part of pazz it affects (command, module, platform);
- the steps or proof of concept to reproduce it;
- the version or commit, the OS, and the agent and its version (Claude Code, Codex, nono) if one is involved;
- the impact you have established, especially anything in the list below.

**In scope**, roughly in order of priority:

- a secret value, the age identity or the passphrase reaching anyone the [trust boundaries](#trust-boundaries) say it shouldn't: an agent in a sandboxed session, another OS user, a cloned project, the git remote, logs, transcripts, error messages;
- an agent in a sandboxed session reaching another scope, a protected environment, the vault, key or config, or a placeholder's real value, or widening its own sandbox without your answer in a dialog;
- a cloned or untrusted project choosing a vault, scope or environment, or steering where a command sends its credentials;
- a git remote injecting, altering, rolling back or deleting entries, readers or signers without detection on a machine that has synced;
- a deployment token or sidecar reaching beyond its one folder, or working after `pazz deploy rm`;
- anything in [Known limitations](#known-limitations) that turns out to be wider than it says.

**Out of scope:**

- malware or an unsandboxed agent running as your own user while a vault is unlocked ([trust boundaries](#trust-boundaries) rate this "none" and "weak" on purpose);
- bugs in Claude Code's, Codex's or nono's own sandbox, unless pazz configures it wrongly: report those to their vendors;
- a backend store, or whoever can write to it, changing values (it is trusted by design);
- Windows, which builds but is unsupported for security purposes;
- scanner output without a demonstrated path to one of the in-scope outcomes.

**Supported versions:** pazz is pre-1.0. Fixes land on `main` and in the next release; there are no long-term branches.

The maintainer aims to acknowledge reports within 7 days and to publish a fix and advisory within 90 days, sooner when a fix is ready. These are goals, not promises. Reporters are credited in the advisory unless they ask not to be.

**Safe harbour.** Good-faith security research on pazz is welcome. If you test only your own installation and data, report privately, and give a reasonable time to fix before disclosing, the maintainer will not pursue or support legal action against you for that research.

## Assets

- **Secret values.** In a git vault they are stored in `*.age` files and are plaintext only in memory. A backend vault leaves them in its store ([below](#vaults-in-another-store-pazz-vault-add---backend)).
- **The age identity** (an X25519 key). It is wrapped with your passphrase (scrypt) and stored in the config dir and, as `.identity.age`, in the vault repo.
- **The vault's integrity.** This covers which entries exist, what they contain and what they are called, who can read them, and who signs them.

## Trust boundaries

| Boundary | Strength | What remains |
|---|---|---|
| **Another OS user** on the machine | **Strong.** <ul><li>Agent sockets are 0600 in a 0700 directory, and both sides verify ownership and mode.</li><li>The broker authenticates peers by the uid the kernel reports.</li><li>Every pazz directory (store, config, per-vault state) is kept 0700, so files git checks out as 0644 stay unreadable to other users.</li></ul> | Root, and anyone who can act as your user. |
| **The git remote** (GitHub, or anyone with push access) | **Strong** for confidentiality, integrity, deletion and rollback of states this machine has synced. **No protection** for availability. A fresh clone trusts what it receives (trust on first use). | A first clone without `--fingerprint`; a machine offline during an attack has no earlier state to compare with; names, structure and commit times are visible. |
| **A cloned or untrusted project directory** | **Strong.** Nothing inside a project can select a vault or a scope. Bindings and scope aliases live only in your config. | Its `pazz.toml` settings reach a direct `pazz run`, and runs in its dev container, once you accept the content shown; its `.claude` settings reach `pazz claude` once you confirm them. |
| **A coding agent in a sandboxed session** (`pazz claude`, `pazz codex`, or another sandbox reaching `pazz broker`) | **As strong as the agent's sandbox, except for the scopes you allow.** Commands get those scopes' values; host-tagged API keys only as placeholders. The vault, key, config and other scopes stay out of reach. See [docs/sandboxed-agents.md](docs/sandboxed-agents.md). | Bugs in the agent's sandbox; values of the allowed scopes (its commands use them); data sent to granted hosts, and around the allowlist with `tls-compat` or `local-ports`; masking that misses a transformed value. |
| **A coding agent running as a separate OS user through `pazz broker`** | **Strong for everything except the scopes you allow.** It can obtain the values of those scopes, because its code uses them. It cannot obtain anything else. See [docs/agent-isolation.md](docs/agent-isolation.md). | Values of the allowed scopes; anything the other account can reach on its own. |
| **A coding agent running as your own OS user** | **Weak, by design.** Without a sandboxed session, layered guards stop only accidents and prompt-injected commands. An agent that deliberately evades them can read any secret in an unlocked vault, for example by talking to the agent socket directly. | Everything in an unlocked vault. Use a sandboxed session. |
| **Malware running as your OS user** | **None** while a vault is unlocked. | Everything; while locked, the passphrase as you type it. |
| **A backend store and whoever can write to it** | **Trusted** for values and their integrity; pazz's manifest checks don't apply. | Whoever can write to the store can change values, and the hosts a tagged key is sent to. |

## Controls

### Cryptography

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
- **Rollback is detected.** Each machine records the highest counters it has confirmed on the remote (`manifest.acked`, kept locally). A remote manifest with lower counters is a replay of an older state and is refused, both at sync and at every later read.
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
- The content of every `.age-recipients` and `.pazz-signers` file, and of the root `.gitattributes`, `.pazz-protected` (the environments protected for everyone using the vault) and `.identity.pub`, is pinned locally. The pin's digest length-prefixes every path and content, so no set of files hashes like another (format 2; the earlier digest was ambiguous for content containing a NUL byte). A pin from an earlier release is moved to the new digest silently when the files still match it.
- If any of them changes, through a pull, a manual edit or a symlink, pazz refuses to encrypt, sign, read or push.
- `pazz trust` shows a line diff of exactly what changed, with control characters neutralised, and asks for confirmation.
- A store without a pin is usable only while it is empty.
- Names are matched as a case-insensitive, Unicode-folding filesystem matches them. A file named like one of these but not exactly (`.Age-Recipients`, `.age-recipientſ`), which macOS or Windows would read in its place, changes the pin and can't be trusted: remove or rename it.

**Narrow signing**
- The agent and the CLI only sign messages that carry the manifest domain prefix.
- Manifest paths are validated like any other name.

### Agent process (`pazz unlock`)
- Holds the decrypted identity in memory only. The identity reaches the process over stdin, never through argv, environment variables or disk.
- Core dumps are disabled (`RLIMIT_CORE=0`). Debugger attach is blocked with `PR_SET_DUMPABLE=0` on Linux and `PT_DENY_ATTACH` on macOS.
- The TTL uses wall-clock time, so sleep doesn't extend it.
- Each connection gets its own thread, with a 16 MiB request cap (a manifest to sign can be that large) and, on macOS and Linux, 5 seconds to send it.
- On Windows the agent listens on a named pipe that only your user may open and that names your user as its owner; clients refuse a pipe owned by anyone else, since its name is predictable and another user could create it first.
- **Sandboxed callers are refused.** Agent sandboxes can allow connections to sockets whose paths they cannot read. So the agent checks every caller:
  - on macOS, `sandbox_check_by_audit_token` on the connecting process's audit token, which unlike a pid cannot be reused;
  - on Linux, whether the peer has gained `NoNewPrivs`, or is in other mount, network or user namespaces, compared with the unlock agent itself.

  If the caller is sandboxed, or it can't be identified, the request is refused.

### Sandboxed sessions (`pazz claude`, `pazz codex`)
- The agent's own OS sandbox is the boundary.
- **Claude Code:** pazz passes the sandbox config with `--settings`. It:
  - sets `failIfUnavailable` and disables unsandboxed retries;
  - denies reads of every store, the config and the unlock sockets, and writes to the broker socket directory;
  - allows only this session's broker socket.

  Claude's file tools run outside the sandbox, so `permissions.deny` also covers them, and `/proc`.
- **Refusing to start a session that couldn't stay sandboxed.** The launcher refuses:
  - any starting directory whose scope is the whole vault (`$HOME`, or outside it without a scope name), or an `@env` directory;
  - agent flags that replace or disable the sandbox: Claude `--settings`, `--setting-sources`, `--dangerously-skip-permissions`, `--allow-dangerously-skip-permissions`, `--permission-mode bypassPermissions`; Codex `--yolo`, `--dangerously-bypass-approvals-and-sandbox`, `--dangerously-bypass-hook-trust`, `-s`/`--sandbox`, `-p`/`--profile`, and `-c` overrides of sandbox, permission, environment-policy or hook keys;
  - any Claude settings file (user, project or ancestor, managed) that sets `excludedCommands` or `allowAllUnixSockets`, allows access inside the vault or config, or, for managed settings, disables the sandbox;
  - host-tagged secrets with a Claude Code older than 2.1.224, which would not mask them.
  - unless you confirm at the terminal: a project's own Claude settings or `.mcp.json` (in the starting directory or its parents below your home) that define hooks, a status line, credential helpers or MCP servers, or any `sandbox` setting, `permissions.additionalDirectories`, or an `env` name that changes how programs run (`LD_PRELOAD`, `NODE_OPTIONS`; the hooks get it). Claude Code runs the first outside the sandbox, as you, while the vault is unlocked, and adds the project's sandbox paths, sockets and hosts to pazz's; a cloned repository can ship them.
- **Codex:** pazz passes a permission profile that denies the same paths. It asks at the terminal before starting if a project's `.codex/config.toml` (in the starting directory or its parents below your home) sets MCP servers or hooks, which Codex runs outside the sandbox, or sandbox, permission, environment or profile settings, which can add to pazz's.
- **The broker** is started per session, for the user's own uid, with `--allow` set to the starting directory. It:
  - releases unprotected environments only, or only those given with `--allow-env` (a protected one is refused);
  - answers only processes descending from the launcher (`--session`), so a session can't use another session's broker. The ancestry is walked by pid, then confirmed to have been about the process that connected (macOS: its audit token's pid version; Linux: a pidfd, from the connection itself on Linux 6.5+, else opened when the connection is taken), so a pid given to another process meanwhile doesn't pass;
  - stops, removes its socket and (if the session unlocked the vault) locks it again, as soon as the launcher is gone.
- **No standing access.** If the vault was locked when the session started, it is locked again when the session ends.
- **Host-tagged secrets (Claude Code):** the broker withholds them (`--no-hosted`). They are passed to Claude Code itself as `mask` credentials whose `injectHosts` are the tagged hosts. Setting a host requires a human.
- **Host-tagged secrets (Codex, `pazz broker`, deployment sidecars): placeholders.** The broker releases a random 256-bit token instead of the value, and `pazz run` serves `NAME_BASE_URL` on a loopback port that tunnels each connection to the broker socket. The broker:
  - accepts a request only from the `pazz run` the token was issued to (the same uid and, where the kernel reports it, the same process; across pid namespaces, as for a sidecar in another container, the uid alone), so a token that leaks from one run is no good on another run's tunnel;
  - accepts a request only if it carries a token it issued, in a header, the target or Authorization's Basic credentials, and no other credentials in `Authorization` (with someone else's credentials the value could be stored under their account on the same host); tokens are revoked when their `pazz run` ends, however it ends: the run holds its request's connection open, and the broker revokes them when it closes;
  - parses the head strictly and refuses anything two HTTP parsers could read differently: bare CR or LF, folded or malformed header names, absolute or authority-form targets, `CONNECT`, duplicate `Content-Length`, `Content-Length` with `Transfer-Encoding`, codings other than `chunked`; a chunked body goes on with its chunk sizes rewritten and without extensions or trailers;
  - drops the `/NAME` prefix, puts the value in place of the token, removes hop-by-hop, proxy and `Accept-Encoding` headers, sets `Host` to the tagged host and `Connection: close` (one request per connection, each one checked), and refuses values with control characters (no header injection);
  - forwards exactly the request body (64 MiB at most) and nothing after it;
  - connects over TLS to the tagged host on port 443 only, verifying it against Mozilla's root store (rustls, ring), never to a host named by the request, and follows no redirects;
  - de-chunks the response and masks the value in it, plain and in the encodings `pazz run` masks and inside base64 text, with asterisks of the same length; compressed responses, and transfer codings other than `chunked`, are refused;
  - serves at most 64 requests at once, each head within 30 seconds (`pazz run`'s port and a Postgres login get 30 seconds in all for the head, or the startup and password, so nobody who can reach the port holds a slot by sending slowly); a deployment sidecar also re-checks its token's expiry and rollback floor.
  The value stays in the broker's memory, outside the sandbox. `pazz run`'s port forwards only connections from the same user on Linux (from `/proc/net/tcp`); on macOS any local user who learns a live token (for example from `ps`) could use it while that run lasts.
- **HTTPS at an API's own address.** `pazz run` also sets `HTTPS_PROXY` to its port, and trust variables (`SSL_CERT_FILE` and the like) to a copy of the system's root certificates plus a certificate authority it creates for this run. Its key lives only in that `pazz run` process, inside the sandbox, and signs certificates only for the tagged hosts; connections to other hosts are passed through without being opened, so their TLS is the server's own. The proxy takes connections only with a password made for this run (`HTTPS_PROXY=http://pazz:<password>@127.0.0.1:<port>`; curl, Python, Node and Go send it), so other processes on the machine, including a sandbox that may reach local ports, can't use it to reach hosts their own network rules block. The intercepted request goes to the broker exactly like a base-URL one. A command can trust or ignore the run's CA as it likes: it can only weaken checks on its own connections. If you already use a proxy (`HTTPS_PROXY` set), pazz leaves it in charge and offers base URLs only.
- **Databases (Postgres).** The command gets a URL with the user `pazz`, the token as password and `pazz run`'s port. The broker reads the client's startup, asks for the password (the token), and only for a token it issued connects to the URL's host (which must be the tagged one) with the real credentials: TLS per `sslmode` (`require` encrypts without checking the certificate, as libpq does; `verify-ca`/`verify-full` check it), SCRAM-SHA-256 with at least 4096 iterations and the server's signature checked; the password in clear only to a server whose certificate was verified; MD5 is refused. A sandboxed program can open local ports, so for a database on this machine it could stand in for the server while the real one is down: it then gets neither the password nor a proof cheap to guess from, but use `verify-full` where you can. Each database session ends within a second of its run's placeholders being revoked; database sessions have their own pool of 32, apart from the 64 HTTP requests. The database and user are the URL's; the client's own settings (encoding, application name) pass through, `replication` does not. The session is then relayed as is: the command has the database access the URL grants, never its password.
- **AWS keys** sign each request, so only Claude Code's proxy (`awsPairs`, re-signing) can use them as placeholders; the broker refuses tagged AWS keys rather than hand out a placeholder that can't work.
- **What the agent can do through the broker:** `find`, `info`, `ls`, `env ls` (its allowed environments), `needs`, `generate`, `insert`, `request`, `import` (the client reads the file, the broker stores each value), `tag` (keywords and description only) and `rm` (single entries). `run --only` narrows what the broker releases.
  - Names are relative to the session's directory and may not carry an `@env` part.
  - The environment comes only from an allowed `--env`.
  - Only `run` returns values, to the command it runs, with output masked (best effort). Every other operation returns names and metadata. Writes are logged by name.
- **`request`:** the broker, outside the sandbox, shows a native dialog (macOS `osascript`, Linux `zenity`) with the entry's name and the agent's description, passed as data, never as script. The value goes to the vault, never back. The agent writes the description, so it could word it as a passphrase prompt: pazz refuses a value that unlocks any of your vaults, and labels the description as the agent's words. Keywords and description are checked before the dialog and never compared with the value, so the answer can't reveal anything about what you typed. After a cancel, no new dialog for a minute. The dialog times out after five minutes, and the session's other requests wait meanwhile.
- **`--confirm`** (`pazz claude`, `pazz codex`, `pazz container`): each release waits for you in a desktop dialog, before anything is decrypted. It shows the secret names, environment and scope, which pazz determines, and the command, which is only what the agent says: the values go to the agent's process, which could run anything with them. So approve names, not commands. "Allow for session" approves those exact entries (environment and scope included) until the session ends; for a protected environment the dialog offers only "Allow once". No desktop, a closed dialog or two minutes without an answer means no, and after a no pazz shows no new dialog for a minute. Text the agent supplies is shown without markup, invisible formatting or line separators, and shortened. A process that can drive your desktop (accessibility permissions) could click it; the sandboxes deny that to agents.
- **`.pazz-needs`** is read from the project, so it is untrusted: it holds names only, which pazz validates. It is used to report what's missing and never selects a vault, scope, environment or value. pazz looks for it up to the git root or $HOME only, and ignores one owned by another user. A hostile repo could still name a secret to steer an agent into `pazz request`ing it: the dialog says who asks and that the agent can use the value.
- **Prompt guard:** a `UserPromptSubmit` hook stops a message containing a known token format, a private key or a URL with a password before it reaches the model. It matches patterns only; it never decrypts or compares with stored values.
- The broker socket and the generated settings are removed when the agent exits.

### Background sync (`pazz autosync`)
- A launchd job or systemd user timer runs `pazz sync --all --unattended`, as you, outside any agent session; only a human can turn it on or off.
- An unattended run never prompts (it sets `GIT_TERMINAL_PROMPT=0` itself, and asks for no passphrase), never takes a side in a conflict and never accepts a trust change. Each vault has a lock, held by a sync for its whole run and by every write, so a scheduled sync can't undo a change made at the same moment. It runs the same verification as a manual sync and stops where that would need you. The log holds names and errors only.

### Finding and undoing exposure
- **`pazz scan`** decrypts every secret of the vault to search files, staged changes or agent transcripts for their values and encodings (8+ characters). It prints names and file paths only, skips the vault itself, and refuses to run in an agent session.
- **Exposure and expiry** are recorded in the entry's metadata (signed, plaintext): a date and your note. pazz warns when such a secret is used, and clears the exposure when a new value is stored. `pazz scan --agents` records values found in transcripts. Keep notes free of secrets; pazz refuses ones that look like one.
- **`pazz history --restore`** accepts a version only if the signed manifest at that commit covers that exact ciphertext, verified with the signers you trust now. A commit pushed into history with an unsigned value can't be restored. It is human-only.

### Dev containers (`pazz container`)
- The container is the boundary. The vault, key, config and unlock socket stay on the host; the container gets only a relay socket.
- Requests travel over the container engine's `exec` pipe and are decided on the host by the same broker code (`broker::answer`) with the same rules.
- Container paths are mapped through the container's bind mounts, and the result is canonicalised and judged on the host. Paths outside the mount, symlinks to other projects, `..` and `@env` directories are refused.
- Only mounts of the project (or inside it) are mapped. If more than one running container claims the project, you name one. Missing and outside paths get the same answer, so the container can't probe the host.
- Frames are capped at 1 MiB, and the relay applies the broker's 64 KiB, 5-second request limits. A malformed request or a reply over the cap gets an error; it never stops serving, and the relay answers each connection only with the reply carrying its id.
- Serving stops when the container stops. If it unlocked the vault, it locks it again.
- Any process in the container may ask (relay socket mode 0666). Host-tagged secrets reach containers as values, not placeholders: the relay carries one request per line, not a stream. So a container's `run` is refused while the project's `pazz.toml` has settings you haven't accepted with a direct `pazz run` on the host, which a setting such as `PGHOST` could otherwise use to send those values elsewhere.

### Deployments (`pazz deploy`)
- **One folder.** A deployment's machine key is added as a recipient of exactly one folder, and that folder is re-encrypted. No other file is encrypted to it: not the folder's environments or subfolders, and not entries written later anywhere else. The folder keeps following its parent's members.
- **Placeholders.** A sidecar (`deploy serve`) releases host-tagged secrets as placeholders, as described for the broker; the agent container never holds them. `deploy run` (CI) gives the command values.
- **Read-only.** It holds no signing key; its broker refuses every write, and `find`/`info`, and serves only that folder, whatever directory the caller is in.
- **Pinned signers.** It verifies the manifest with the signer keys in its token, not with the checked-out `.pazz-signers`. A checkout it can't verify, with its manifest deleted, or missing a signed entry of its folder stops it with an error; it never looks like an empty or smaller folder. Removing a signer does not reach existing tokens: re-issue them.
- **Made by a human.** `deploy add` and `deploy rm` require a human. The token is written once to a new 0600 file, or printed only to a terminal.
- **Revocation.** `deploy rm` removes the key from every recipients file and re-encrypts, then lists the values to rotate.
- **Refresh.** `deploy serve --refresh` moves its checkout only to a fetched state whose manifest the token's signers signed and that covers the version it serves, under a lock that requests hold while answered; anything else is logged and the current checkout kept. The fetched manifest's size is checked before it is read.
- **Rollback.** A checkout older than the vault was when the token was made is refused. The deployment records the newest version it has used in its config directory, as a developer's machine does, and refuses older ones from then on, across restarts.
- **Freshness.** `deploy serve` and `deploy run` refuse to start from a state whose signed `expires` has passed, so a fresh container can be served at worst a state signed within the window. A running sidecar keeps serving the state it verified, and its refresh refuses a newer state that has itself expired. It logs a warning when fewer than 3 days are left. In an emergency a person can start `deploy serve --allow-expired` (refused in agent sessions, logged); `deploy run` has no such option.
- **Vault binding.** Tokens from `deploy add` (`pazzdeploy2_`) carry the vault's id and refuse another vault's manifest, and a manifest in format 1 once the vault is in format 2 (a downgrade). Tokens from earlier releases (`pazzdeploy1_`) are still accepted, without these two checks.
- **Who can ask the sidecar.** `deploy serve` answers only the uids given with `--for`, or its own uid without it, by the kernel-reported peer uid. Its socket directory must be owned by it and not writable by others, as for `pazz broker`.

### Vaults in another store (`pazz vault add --backend`)
- **The store owns values and their integrity.** pazz's manifest, recipients, trust pin and rollback checks apply to its git vaults only; a backend vault relies on the store's access control, versioning and audit log. Anyone who can write to the store's path can change what pazz releases.
- **pazz's rules still apply.** Scopes, protected environments, placeholders, approvals, masking and the reveal gate work on backend vaults as on git vaults. Names the store lists are validated as pazz names; others are ignored. An unreachable or failing store is an error, never an empty vault; metadata it fails to give, or gives malformed, stops a write or release rather than reading as untagged; hosts and reach hosts it gives must pass the same check as `pazz tag --host`. An agent's write is refused when the store lists the name, compared without case.
- **Only a human configures a backend** (`vault add` is refused to agents). The helper, or the built-in Vault/OpenBao client, runs in your account or in the broker, outside any agent sandbox, and signs in with the store's own credentials, which pazz never reads. The built-in client accepts plain `http://` only for `127.0.0.1`, `localhost` or `[::1]`, and verifies `https://` against Mozilla's root store plus a CA you name with `cacert=` (or `VAULT_CACERT`). A helper names the store's credential files and variables (`private_paths`, `private_env`), which sandboxed sessions deny and remove. The broker drops from its `PATH` the directories it serves, so a helper's interpreter (`#!/usr/bin/env python3`) or `git` is never one an agent planted in the project (a `PATH` entry in a temp directory still could be: keep none there).
- See [docs/backends.md](docs/backends.md).

### Broker (`pazz broker`)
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

### Leak guards inside agent sessions (best effort)
- **Reveal gate.** These commands refuse to run inside an agent session: `show`, `edit`, printing from `generate`, and `run --no-mask`. Agent sessions are detected through `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `AI_AGENT`, `CODEX_SANDBOX`, `CODEX_SANDBOX_NETWORK_DISABLED` and `PAZZ_AGENT`. Outside an agent session they also refuse without a terminal, unless `PAZZ_REVEAL=1` is set.
- **Protected environments.** Agents cannot select, read, run with or modify entries of protected environments (default `prod`, `production`, `live`), whether they come from `--env`, `PAZZ_ENV`, a directory default or an `@env` path, and `--allow-env` refuses them; a broker checks this again for each request's own vault, so an environment protected only in a vault it didn't know when it started is refused too. The exception is yours to make: `--allow-protected E` on `pazz claude`, `pazz codex`, `pazz container` (or with `--confirm` on `pazz broker`) opens E for that session only, forces approval of each release, and refuses every change to what is in it (`generate`, `tag`, `rm`, and `insert`, `request` or `import` with `-f`). A new entry (`insert`, `import`, `request`) is stored only after its own approval, one at a time, never for the session, and only where the name is free; the dialog names the environment and entry. An agent that supplies a value has seen it, so treat a production value added that way as exposed to the agent. Host-tagged secrets of an opened environment reach Claude Code as masked placeholders without a dialog; placeholders released by pazz's broker are approved like any other release. Only a human can change the list. A git vault keeps its own list in `.pazz-protected` (new vaults start with the defaults), covered by the trust pin: an environment it lists can't be unprotected on one machine, and a change to it from the remote applies only after `pazz trust`, the last trusted list counting until then. Your machine's list (`pazz env protect` without `--team`) adds to it. Protection keeps agents out; keeping a person out of an environment takes its own recipients (`pazz init -p @prod`). Shared values reach every environment that doesn't override them, so where a protected environment would inherit an entry (any project with `@prod` values), agents create, change and remove only environment values (`--env dev`), never shared ones.
- **Scope confinement.** Paths must be in the current scope, a parent or a child. `ls /`, and removing or moving directories, are refused. Commands that change access rules or need a human are refused: `init`, `bind`, `unbind`, `scope`, `env set/unset/protect/unprotect`, `vault add/rm`, `trust`, `trust resign`, `tag --host`, `sync --prefer`, `history --restore`, `scan`, `autosync`, `broker`, `container`, `claude`, `codex`, `deploy add/rm`.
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

### Store hygiene
- **Names:** path components may not be empty, start with `.`, or contain `\`, `:` or NUL.
- **Symlinks:** a symlink anywhere under the store is refused for both reads and writes.
- **Writes:** each write goes to an exclusively created random temp file, which is then renamed into place.
- **Size limits:** entries over 1 MiB and metadata over 64 KiB are refused. `generate` accepts lengths from 1 to 1024.
- **External programs:** `git clone -- <url>` prevents option injection. All external programs run with argument vectors, never through a shell.

## Known limitations
- **Trust on first use, unless you give a fingerprint.** The fingerprint (`v2:` and 8 groups of 4 hex digits) covers every `.age-recipients` and `.pazz-signers` file, the root `.gitattributes` and `.pazz-protected`, and the vault's public key, with line endings normalised. `init --remote` trusts the signers and the manifest it clones; in a format 2 vault the manifest then vouches for the recipients and the wrapped key. A fingerprint without `v2:`, from an earlier release, is still checked the old way for this release. With `--fingerprint` (from `pazz trust fingerprint` on a machine you trust) it refuses a vault whose readers or signers differ, so someone who can push to the remote can't add their own first. Without it, compare the fingerprint it prints yourself.
- **Rollback detection needs history.** A machine detects only replays older than the state it last synced. A machine that was offline while the attacker acted has nothing to compare against.
- **Metadata is visible to anyone with the repo.** Names, directory structure, keywords, descriptions, file sizes and commit times are plaintext.
- **Revoking a recipient doesn't hide old secrets** from them. Rotate the values. Until every writer has synced the revocation, a writer with a stale copy can still encrypt a new value to the removed key, and sync accepts it: have writers sync before writing after a revocation, and rotate after.
- **A git vault records changes, not reads.** Values are decrypted on each reader's machine, and `pazz log` covers only agents' requests there. Where reads must be logged, keep those values in a backend store that logs them.
- **Signers are all-powerful.** Anyone listed in `.pazz-signers` can rewrite or delete any entry in the vault, including entries they cannot decrypt. Only add signers you would give full write access.
- **Masking is not complete.** It skips values shorter than 4 characters and cannot catch arbitrary transformations, such as `${VAR%?}` or a value embedded inside other encoded data. The environment variables of a running child process are readable by processes of the same user.
- **Dependencies.** `age` brings in about 70% of pazz's dependency tree, much of it for features pazz never uses.
  - age 0.12 always compiles P-256 support, which pulls in `crypto-bigint` 0.5 (RUSTSEC-2026-0387, timing side channels). pazz never uses P-256 recipients, so that arithmetic is unreachable from pazz.
  - Its build-time translation macro uses the unmaintained `basic-toml` (RUSTSEC-2026-0374).
  - Both advisories are ignored in `deny.toml`, each with its reason, until age updates. CI runs `cargo deny check` for advisories, licences and sources.
  - The vault format is plain age. `tests/interop.rs` proves that the reference `age` tool can decrypt both the wrapped key and the entries, so pazz is never required for recovery.
- **Agents in sandboxed sessions can overwrite (`-f`) and remove this project's unprotected secrets** (environment values only, where a protected environment would inherit shared ones). This is by design, so they can work unattended. Git history keeps earlier versions.
- **Sandboxed sessions inherit the agent's sandbox.** A bug in Claude Code's or Codex's sandbox is a bug in this boundary. Codex must enable sandbox networking to reach the broker socket. A server that reflects request headers returns a token masked by Claude Code's proxy into the sandbox; pazz's own proxy masks such an echo, best effort: a partial or otherwise transformed echo, or a value shorter than 4 characters, can still come back.
- **Placeholders cover HTTP credentials and Postgres logins.** A token is swapped in the URL path and query string, headers and Basic credentials, not in request bodies, for clients that honour `HTTPS_PROXY` or use `NAME_BASE_URL`. So an agent can have the tagged host store the real value where it can read it back unmasked from another host: as a file name in a public repo, say, or as message text sent in a query parameter. Only the tagged host's responses are masked. Tag hosts whose API can't publish what it stores, or don't give such secrets to agents. Other databases, AWS keys outside Claude Code, and other secrets reach the command as values. Cancelling a running Postgres query from the client isn't relayed. A secret tagged only with wildcard hosts can't be a placeholder (the proxy dials one named host), so its `run` is refused until it is tagged with an exact host.
- **Windows** builds in CI but has not been tested or reviewed. Treat it as unsupported for security purposes.
- **Deployments can be rolled back, within limits, by whoever pushes to the vault repo.** Its token records the vault's version when it was made, and it records the newest version it has used in its config directory. A deployment that starts without that record (a fresh container or CI runner) accepts any signed state since the token was made that hasn't expired: in a format 2 vault, one signed within the window (14 days by default), which can still be from before a rotation inside that window. Keep the config directory on persistent storage, shorten the window (`pazz trust window`), restrict push access, or pin the checkout to a commit.
- **Expiry needs someone to sync.** If no unlocked machine syncs the vault for a whole window, deployments stop starting (running sidecars keep serving). Autosync on a machine that is regularly unlocked keeps it fresh.
- **Mixed versions.** A machine on a release before format 2 reads and syncs a format 2 vault, but its own seal writes format 1 (no expiry, id or signed trust files). Upgraded machines accept that state and upgrade it again at their next sync; format 2 deployment tokens refuse it until then. Upgrade every machine that writes to a vault.
- **Token expiry is enforced by pazz, not by cryptography.** A token stops working in `pazz deploy` after its date (90 days by default), but its key still decrypts the folder with the plain `age` tool. Revoking means `pazz deploy rm`, which re-encrypts.
- **AI-assisted development.** pazz was designed and written with substantial help from AI coding agents, directed and checked by a human. This is one more reason for the independent audit that [docs/AUDIT.md](docs/AUDIT.md) prepares.
- **No independent third-party audit has been performed.** The maintainer's own review rounds, and what they fixed, are in [docs/security-reviews.md](docs/security-reviews.md).
