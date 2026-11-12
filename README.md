# pazz-cli

A `pass`-style password manager for the terminal, built for people who work with AI coding agents.
Secrets are scoped to working directories, encrypted with [age](https://age-encryption.org), synced through a private git repo you own, and designed so Claude Code, Codex or any local agent can **use** a secret without it ever landing in the chat transcript.

The binary is `pazz`. Runs on macOS, Linux and Windows (Windows is built in CI but not yet tested).

## Goals

1. **Replace `pass`**: same hierarchy, same verbs (`insert`, `show`, `ls`, `generate`, `edit`, `rm`, `mv`, `cp`, `find`, `grep`, `git`), no GPG, no bash.
2. **Safe for agents**: an agent can find a secret by keyword, run a command with it injected, create and store new ones, and never need to print the value. Output is masked.
3. **Scoped by directory**: secrets belong to the project they are used in. Child directories inherit their parents' secrets; siblings and parents never see a child's.
4. **Unlock once**: enter the passphrase once; a background agent keeps the key in memory for a TTL so agents and scripts work without prompting.
5. **Your repo, your machines**: the store is an ordinary private git repo of encrypted files. Clone it on another machine, enter the same passphrase, done.
6. **Small and auditable**: one static Rust binary, age for crypto, no network calls except `git`/`gh`.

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

## Using with Claude Code, Codex and other agents
Tell the agent (CLAUDE.md / AGENTS.md):
```
Secrets live in pazz. Never print or ask for secret values.
- find: pazz find <keyword>      - inspect: pazz info <keyword>
- use:  pazz run -- <command>    (secrets of this directory are env vars, output is masked)
- add:  printf %s "$VALUE" | pazz insert <name> -k <keywords> -d "<description>"
- new:  pazz generate -q <name> -k <keywords>
If pazz says "locked", ask me to run: pazz unlock
```
`pazz show` prints the value and therefore puts it in the transcript if an agent runs it. Prefer `run`.

Because the agent runs as you, it can use the unlocked key. `unlock --ttl` bounds how long that window is open; `pazz lock` closes it.

## Commands
| Command | |
|---|---|
| `init [--github [NAME]] [--remote URL] [-p PATH -r KEY...]` | create store / clone store / set recipients for a subfolder (re-encrypts, always keeps your own key) |
| `unlock [--ttl 8h]`, `lock`, `status` | manage the in-memory key agent |
| `ls [PATH]`, `show NAME [-c]`, `NAME` | list / print / copy to clipboard (clears after 45s) |
| `insert NAME [-m] [-e] [-f] [-k KW] [-d DESC]` | add; piped stdin or hidden prompt |
| `generate NAME [LEN] [-n] [-c] [-i] [-f] [-q] [-k] [-d]` | random secret; `-q` doesn't print, `-i` replaces first line only |
| `edit NAME` | `$EDITOR` on a temp file (tmpfs where available) |
| `find`, `grep`, `info`, `tag` | discovery |
| `rm [-r] [-f]`, `mv`, `cp` | manage; metadata follows |
| `run [--no-mask] -- CMD` | run with scope secrets as env vars (name uppercased, non-alphanumerics become `_`) |
| `git ...`, `sync` | git in the store; every change is auto-committed |
| `completions SHELL` | shell completions |

`PAZZ_DIR` overrides the store location (default `~/.pazz-store`).

## Design
- **Crypto**: age X25519. One identity per user, stored passphrase-encrypted (age scrypt) in your config dir and, wrapped, in the store repo as `.identity.age` so a new machine only needs the repo and your passphrase. `.age-recipients` (per directory, nearest wins) lists who can read, like `.gpg-id`.
- **Encrypt needs no key**: inserting only needs public recipients, so it works while locked.
- **Agent**: `unlock` decrypts the identity and hands it over stdin to a detached `pazz __agent` process that serves decrypt requests over a local socket (unix socket mode 0600 in a 0700 directory; named pipe on Windows) until the TTL expires or `lock`. The key never touches argv, env or disk.
- **Storage**: `<scope>/<name>.age` plus optional `<name>.meta`. Plain files, git-friendly, one file per secret so merges rarely conflict.

## Threat model
Protects against: secrets in chat history/logs/shell history, plaintext on disk or in git, a stolen or leaked store repo (needs your passphrase), accidental printing by agent-run commands (masking).

Does not protect against: a malicious process running as you while unlocked (it can talk to the agent, or `pazz run -- env`); metadata (names, keywords, descriptions, file sizes) being visible to anyone with the repo; a weak passphrase (the wrapped identity is in the repo, so choose a strong one).

## Development
```
cargo test        # 8 unit + 54 integration tests (isolated HOME, sockets and git per test)
```
Integration tests cover init, insert/show round trips, locked vs unlocked behaviour, agent lifecycle and TTL, socket permissions, scope inheritance and isolation, `.pazz` pinning, path traversal, keywords and ambiguity, generate options, rm/mv/cp, `run` env/masking/exit codes, `edit`, git commits, multi-recipient re-encryption and a two-machine clone and sync. Agent tests are unix-only for now.

## Roadmap
OTP codes, `pazz sync` conflict help, OS-keychain unlock, Windows test coverage, an optional `PAZZ_AGENT=1` mode that refuses `show`, release binaries, licence (undecided; repo is private for now).
