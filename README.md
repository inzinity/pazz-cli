# pazz-cli

A `pass`-style password manager for the terminal, built for people who work with AI coding agents.
Secrets are scoped to working directories, encrypted with [age](https://age-encryption.org), synced through a private git repo you own, and designed so Claude Code, Codex or any local agent can **use** a secret without it ever landing in the chat transcript.

The binary is `pazz`. Runs on macOS, Linux and Windows (Windows is built in CI but not yet tested).

## Goals

1. **Replace `pass`**: same hierarchy, same verbs (`insert`, `show`, `ls`, `generate`, `edit`, `rm`, `mv`, `cp`, `find`, `grep`, `git`), no GPG, no bash.
2. **Safe for agents**: an agent can find a secret by keyword, run a command with it injected, create and store new ones, and never need to print the value. Output is masked.
3. **Scoped by directory**: secrets belong to the project they are used in. Child directories inherit their parents' secrets; siblings and parents never see a child's.
4. **Unlock once**: enter the passphrase once; a background agent keeps the key in memory for a TTL so agents and scripts work without prompting.
5. **Separate worlds**: personal, employer and client secrets live in separate vaults (own repo, own key, own passphrase) and cannot mix by accident.
6. **Your repo, your machines**: the store is an ordinary private git repo of encrypted files. Clone it on another machine, enter the same passphrase, done.
7. **Small and auditable**: one static Rust binary, age for crypto, no network calls except `git`/`gh`.

### Non-goals
- Team permission management, audit logs, cloud service, GUI.
- Defending against a fully hostile agent with shell access (see Threat model).

## Install
```
cargo install --path .
```

## Quick start
```
pazz init --github            # new machine, creates private pazz-store repo (name: --github my-name)
pazz init --remote <url>      # additional machine: clone existing store
pazz unlock --ttl 8h          # passphrase once; key held in memory by a background agent

cd ~/Projects/myapp
pazz insert db-url -k postgres,prod -d "prod database"    # prompts (hidden), or reads stdin
pazz run -- npm run migrate                              # db-url available as $DB_URL, output masked
pazz sync                                                # git pull --rebase && push
pazz lock
```

## Syncing across devices
Each vault is a git repo; `.age` files, `.meta` sidecars and recipient lists all travel through it. The repo is safe to host publicly-accessible-but-private on GitHub: it holds only ciphertext and your passphrase-wrapped key.
```
# first device
pazz init --vault work --github              # creates private repo, pushes

# every other device
pazz init --vault work --remote <repo-url>   # clone; asks nothing, trusts that remote's recipients
pazz unlock                                  # same passphrase

# any device, any time
pazz sync            # this vault: pull --rebase, then push
pazz sync --all      # every vault
```
Every change is committed locally at once; `sync` moves commits. Nothing is pushed automatically, so run `pazz sync` after changes, or from a cron/launchd job on each machine.
- **Conflicts** (the same secret changed on two machines between syncs): `sync` aborts the rebase, lists the files, and leaves your repo clean with your version intact. Re-enter the version you want with `pazz insert -f`, or resolve with `pazz git ...`.
- **Recipient-list changes are trust events.** Secrets are encrypted to whoever is in `.age-recipients`. pazz pins a hash of every recipient file locally; if a pull (or an edit) changes it, `sync` does not push and `insert`/`generate`/`edit` refuse until you review (`pazz git log -p`) and run `pazz trust`. This stops someone with write access to your GitHub repo from quietly adding their own key.
- **Revocation**: removing a key from `.age-recipients` does not hide old secrets from them (they have the old ciphertext). Rotate the secrets themselves.

## Scopes
The scope of a secret is the directory it was created in, relative to `$HOME` (`~/Projects/myapp/db-url` is stored as `Projects/myapp/db-url`).

| You run | In | Resolves to |
|---|---|---|
| `pazz show db-url` | `~/Projects/myapp/api` | `api/db-url`, else `myapp/db-url`, else `Projects/db-url`, else root |
| `pazz show /shared/key` | anywhere | store-absolute path `shared/key` |
| `pazz ls` | `~/Projects/myapp` | this scope and its children |
| `pazz ls /` | anywhere | whole store |

- Nearest scope wins; parents are inherited; children and siblings are never visible upward or sideways.
- Put a `.pazz` file containing a name (e.g. `myapp`) in a project directory to pin its scope name, so the same project in a different path on another machine uses the same secrets.
- Secrets at the store root act as global secrets.

## Keywords
Each secret can carry keywords and a description in a plaintext sidecar (`name.meta`), so an agent can discover a secret without decrypting anything. **Never put secret material in them**; they are visible in the git repo.
```
pazz insert prod/db -k postgres,prod -d "main prod database"
pazz tag prod/db staging          # add; -r to remove; -d to set description
pazz find postgres                # by name, keyword or description; no decryption
pazz info postgres                # path + metadata, never the value
pazz show postgres                # exact name first, then a unique keyword in visible scopes
```
Keyword lookup only considers the current scope, its parents and its children. If several secrets match at the same depth, `pazz` lists them and stops; a deeper match beats a shallower one.

## Vaults (personal vs work vs client)
A vault is its own git repo, age identity, passphrase, unlock agent and TTL. Nothing is shared between vaults.
```
pazz init --vault personal --github my-personal-secrets
pazz init --vault acme --github acme-org/pazz-store      # GitHub org repo
cd ~/Projects/acme && pazz bind acme                      # this directory and everything below
cd ~/personal       && pazz bind personal
pazz which                                                # prints the vault for this directory
pazz unlock                                               # unlocks the vault for this directory
pazz unlock --all                                         # asks each vault's passphrase in turn
pazz status                                               # all vaults, locked/unlocked, which one is "here"
```
Guards:
1. **Bindings live in your own config** (`~/.config/pazz/config.toml`), never in files inside a project, so a cloned repo cannot point your agent at another vault. Longest path wins.
2. **No fall-through**: lookups, `find`, keyword search, `grep` and `run` only ever see the bound vault.
3. **Unbound directory is an error** once more than one vault exists (`no vault bound to this directory; run pazz bind <vault>`). With one vault it just applies.
4. **Without a terminal you can only use the vault bound here.** `--vault other` and `PAZZ_VAULT=other` are refused when stdin is not a TTY, which is the case for agent shells and cron. Naming the bound vault explicitly is fine. `unlock`, `lock` and `status` are exempt: they need the passphrase or only reduce access.
5. **Cross-vault copy is human-only**: `pazz cp personal:aws work:aws` asks for confirmation and refuses without a terminal.
6. **Separate passphrases**: unlocking `work` does not open `personal`.
7. **Visibility**: with several vaults, `pazz run` prints `[pazz] vault: <name>` to stderr.

Existing single-store setups keep working unchanged and become the vault `default` when you add a second one.

Handing a client engagement over: add the client's age key as a recipient (`pazz init -p / -r <key>`), or just hand them that vault's repo and delete it from yours (`pazz vault rm`).

## Scripts and agents
- **Scripts**: run them from inside a bound directory and they just work. `pazz run -- ./deploy.sh` injects the right vault's secrets as env vars. `pazz which` prints the vault name (exit 1 if unbound) for scripts that need to check.
- **Unlocking from a script** (CI, cron): `printf '%s\n' "$PASS" | PAZZ_PASSPHRASE_STDIN=1 pazz unlock --ttl 10m`.
- **Agents** need no setup beyond the snippet below, because the directory they work in already selects the vault. If the vault is locked, the error tells them to ask you to run `pazz unlock`; you can type `! pazz unlock` at the Claude Code prompt.

## Keeping secrets out of the chat
The only way a secret reaches a transcript is if it is printed by a command the agent runs, or typed by the agent. pazz closes the first path in layers:

| Layer | What it does | Strength |
|---|---|---|
| **Reveal gate** (in pazz) | `show`, `grep`, `edit`, `show -c`, `generate` (printing) and `run --no-mask` refuse inside an agent session (`CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `AI_AGENT`, `CODEX_SANDBOX*`, `PAZZ_AGENT` set) and, outside one, without a terminal unless `PAZZ_REVEAL=1`. `generate` in an agent session stores the value and does not print it. `PAZZ_REVEAL` and `PAZZ_PASSPHRASE_STDIN` are ignored inside agent sessions. | Stops accidents and prompt-injected commands. An agent that unsets the marker variables can bypass it. |
| **Masked `run`** | `pazz run -- cmd` injects secrets as env vars and rewrites output byte-for-byte: each value, each line of a multi-line value, and base64 / base64url / URL-encoded / hex / JSON-escaped forms become `***`, on stdout and stderr, binary-safe. | Stops the normal case. Does not stop a command that transforms the value another way, or writes it to a file the agent then reads. |
| **Agent hook** (`pazz guard claude`) | A Claude Code `PreToolUse` hook (`pazz hook`) that blocks any `pazz` subcommand outside an allow-list (so `pazz show`, `pazz db-url`, `grep`, `edit`, `unlock`, `bind`, `init`, `trust` are blocked), `--vault`, `PAZZ_*` overrides, `--no-mask`, `run -- env/printenv/base64/xxd/python...`, and any read of the store, identity or agent socket. Also adds `permissions.deny` read rules. | Strong against normal agent behaviour and prompt injection; text matching, so a determined obfuscator can get past it. |
| **Codex rules** (`pazz guard codex`) | Writes `~/.codex/rules/pazz.rules` marking the same subcommands `forbidden`. | Verified with `codex execpolicy check` for direct `pazz ...` commands. Commands wrapped in `zsh -lc "..."` were not matched in that checker, so treat Codex coverage as partial; the reveal gate still applies if Codex sets one of the marker variables (not verified; set `PAZZ_AGENT=1` in Codex's environment to be sure). |
| **Plaintext metadata check** | Keywords and descriptions are refused if they look like credentials (URL with password, `sk-`/`ghp_`/`AKIA`/JWT/PEM prefixes, long mixed-class tokens) or contain the secret's own value. | Heuristic. |
| **Access rules are human-only** | `bind`, `unbind`, `init`, `trust`, `vault add/rm` refuse in agent sessions, so an agent cannot point its directory at another vault. | Same caveat as the reveal gate. |

Set it up once:
```
pazz guard claude --user        # all projects; or run inside a project for project-only
pazz guard codex
```
What no tool-side guard can fix: an agent that is *given* the secret in its prompt or files, an agent that types a secret into its own command (`echo "$PW" | pazz insert` puts `$PW` in the transcript if the agent knew it; type secrets yourself, or use `generate -q`), and an agent with unrestricted shell access determined to exfiltrate. For that, use the harness sandbox and approval settings, and run `pazz` vaults that hold production credentials under a separate OS user.

## Using with Claude Code, Codex and other agents
Tell the agent (CLAUDE.md / AGENTS.md):
```
Secrets live in pazz. Never print or ask for secret values.
- find: pazz find <keyword>      - inspect: pazz info <keyword>
- use:  pazz run -- <command>    (secrets of this directory are env vars, output is masked)
- add:  printf %s "$VALUE" | pazz insert <name> -k <keywords> -d "<description>"
- new:  pazz generate -q <name> -k <keywords>
If pazz says "locked", ask me to run: pazz unlock
Never pass --vault; the directory selects the vault. If it says no vault is bound, ask me.
```
`pazz show` prints the value and therefore puts it in the transcript if an agent runs it. Prefer `run`.

Because the agent runs as you, it can use the unlocked key. `unlock --ttl` bounds how long that window is open; `pazz lock` closes it.

## Commands
| Command | |
|---|---|
| `init [--vault NAME] [--github [REPO]] [--remote URL] [-p PATH -r KEY...]` | create store / clone store / set recipients for a subfolder (re-encrypts, always keeps your own key) |
| `unlock [--ttl 8h] [--all]`, `lock [--all]`, `status` | manage the in-memory key agents (one per vault) |
| `vault add NAME [--path P]`, `vault ls`, `vault rm NAME` | manage vaults |
| `bind VAULT [PATH]`, `unbind [PATH]`, `which` | directory to vault bindings |
| `ls [PATH]`, `show NAME [-c]`, `NAME` | list / print / copy to clipboard (clears after 45s) |
| `insert NAME [-m] [-e] [-f] [-k KW] [-d DESC]` | add; piped stdin or hidden prompt |
| `generate NAME [LEN] [-n] [-c] [-i] [-f] [-q] [-k] [-d]` | random secret; `-q` doesn't print, `-i` replaces first line only |
| `edit NAME` | `$EDITOR` on a temp file (tmpfs where available) |
| `find`, `grep`, `info`, `tag` | discovery |
| `rm [-r] [-f]`, `mv`, `cp` | manage; metadata follows |
| `run [--no-mask] -- CMD` | run with scope secrets as env vars (name uppercased, non-alphanumerics become `_`) |
| `git ...`, `sync [--all]`, `trust` | git in the store (every change is auto-committed); pull+push; accept a reviewed recipient change |
| `guard claude [--user]`, `guard codex`, `hook` | install leak guards for agents / the hook they call |
| `completions SHELL` | shell completions |

`PAZZ_DIR` overrides the `default` vault's store location (default `~/.pazz-store`). Other vaults live in `~/.pazz-stores/<name>` unless `path` is set in the config.

## Design
- **Crypto**: age X25519. One identity per user, stored passphrase-encrypted (age scrypt) in your config dir and, wrapped, in the store repo as `.identity.age` so a new machine only needs the repo and your passphrase. `.age-recipients` (per directory, nearest wins) lists who can read, like `.gpg-id`.
- **Encrypt needs no key**: inserting only needs public recipients, so it works while locked.
- **Agent**: `unlock` decrypts the identity and hands it over stdin to a detached `pazz __agent` process that serves decrypt requests over a local socket (unix socket mode 0600 in a 0700 directory; named pipe on Windows) until the TTL expires or `lock`. The key never touches argv, env or disk.
- **Storage**: `<scope>/<name>.age` plus optional `<name>.meta`. Plain files, git-friendly, one file per secret so merges rarely conflict.

## Threat model
Protects against: secrets in chat history/logs/shell history, plaintext on disk or in git, a stolen or leaked store repo (needs your passphrase), accidental printing by agent-run commands (masking).

Does not protect against: an agent that deliberately evades the heuristics above; a malicious process running as you with a terminal, or one that knows a vault's passphrase; a malicious process running as you while a vault is unlocked (it can talk to the agent, or `pazz run -- env`); metadata (names, keywords, descriptions, file sizes) being visible to anyone with the repo; a weak passphrase (the wrapped identity is in the repo, so choose a strong one).

## Development
```
cargo test        # 8 unit + 112 integration tests (isolated HOME, sockets and git per test)
```
Integration tests cover init, insert/show round trips, locked vs unlocked behaviour, agent lifecycle and TTL, socket permissions, scope inheritance and isolation, `.pazz` pinning, path traversal, keywords and ambiguity, generate options, rm/mv/cp, `run` env/masking/exit codes, `edit`, git commits, multi-recipient re-encryption and a two-machine clone and sync. `tests/vaults.rs` covers isolation between vaults, bindings, the no-terminal override guard, planted project files, per-vault unlock/lock/sockets, run-only vaults, cross-vault copy refusal and per-vault clone. `tests/guards.rs` covers the reveal gate per agent marker, human-only commands, masking (encodings, multi-line, binary, stderr), plaintext-metadata refusal, name hardening, recipient pinning against a tampered remote, sync conflicts and `--all`, the hook allow/block lists, the Claude/Codex installers, and agent socket hardening. Agent tests are unix-only for now.

## Roadmap
OTP codes, `pazz sync` conflict help, OS-keychain unlock, Windows test coverage, release binaries, licence (undecided; repo is private for now).
