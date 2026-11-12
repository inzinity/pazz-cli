# pazz

A `pass`-style password manager for the terminal, built for people who work with AI coding agents.

- **Encrypted and signed**: each secret is an [age](https://age-encryption.org) file with an Ed25519 signature, in a git repo you own.
- **Scoped by directory**: secrets belong to the project they are used in; children inherit, siblings never see each other.
- **Separate vaults**: personal, employer and client secrets live in separate repos with separate keys and passphrases.
- **Agent-friendly**: Claude Code, Codex and other local agents can *use* secrets through `pazz run` without the values being printed into the chat.
- **Synced via git** across all your machines.

Status: pre-1.0, macOS and Linux. Read [SECURITY.md](SECURITY.md) for exactly what is and is not protected.

## Goals

1. Replace `pass`: same hierarchy and verbs, no GPG, no bash.
2. Keep secrets out of AI transcripts in normal use, and make the safe path (`pazz run`) the easy one.
3. Keep unrelated worlds (personal / work / client) apart, with no accidental crossover.
4. Make a stolen or hostile git remote unable to read, inject, swap or relabel secrets.
5. Stay small and auditable: one Rust binary, age + Ed25519, no network except `git`/`gh`.

Non-goals: containing a deliberately hostile process that runs as your user, team permission management, a cloud service, a GUI.

## Install

```
cargo install --path .
```

## Quick start

```
pazz init --github                 # create a vault and a private GitHub repo (name: --github my-repo)
pazz unlock --ttl 8h               # passphrase once; key held in memory by a background agent

cd ~/Projects/myapp
pazz insert db-url -k postgres -d "prod database"   # hidden prompt, or piped stdin
pazz run -- npm run migrate                         # $DB_URL injected, output masked
pazz sync                                           # pull --rebase, push
pazz lock
```

On another machine: `pazz init --remote <repo-url>`, then `pazz unlock` with the same passphrase.

## Concepts

### Scopes
A secret's scope is the directory it was created in, relative to `$HOME` (`~/Projects/myapp/db-url` is stored as `Projects/myapp/db-url`).

| Command | Run in | Resolves to |
|---|---|---|
| `pazz show db-url` | `~/Projects/myapp/api` | `…/api/db-url`, else `…/myapp/db-url`, else up to the vault root |
| `pazz show /shared/key` | anywhere | vault-absolute path |
| `pazz ls` | `~/Projects/myapp` | this scope and below |
| `pazz run -- cmd` | `~/Projects/myapp` | secrets directly in this scope and each parent, nearest wins |

`pazz scope set myapp` pins the current directory tree to a stable scope name, so the same project at a different path on another machine sees the same secrets. Scope names and vault bindings live in your config (`pazz scope ls`, `pazz vault ls`), never in project files, so a cloned repo cannot choose them.

### Keywords
`-k` and `-d` on `insert`/`generate`, or `pazz tag`, attach keywords and a description. They are plaintext (signed, but readable by anyone with the repo), so pazz refuses text that looks like a credential. `pazz find <word>` and `pazz info <word>` search them without decrypting; `pazz show <keyword>` falls back to a unique keyword match in visible scopes.

### Vaults
A vault is its own repo, age identity, passphrase, unlock agent and TTL.

```
pazz init --vault personal --github my-personal-secrets
pazz init --vault acme --github acme-org/pazz-store
cd ~/Projects/acme && pazz bind acme      # this directory and below
pazz which                                # vault for this directory (script-friendly)
pazz unlock --all                         # asks each vault's passphrase
pazz status
```

With more than one vault, an unbound directory is an error. Without a terminal (agents, cron) you can only use the vault bound to the current directory. Cross-vault copies (`pazz cp personal:aws acme:aws`) need a terminal and confirmation.

## Using with Claude Code and Codex

Install the guards once:

```
pazz guard claude --user     # PreToolUse hook on every tool + deny rules (omit --user for one project)
pazz guard codex             # ~/.codex/rules/pazz.rules
```

Then tell the agent (CLAUDE.md / AGENTS.md):

```
Secrets live in pazz. Never print or ask for secret values.
- find:  pazz find <keyword>        inspect: pazz info <keyword>
- use:   pazz run -- <command>      (this directory's secrets as env vars, output masked)
- new:   pazz generate -q <name> -k <keywords>
Never pass --vault or cd elsewhere to reach other secrets. If pazz says "locked",
ask me to run: pazz unlock
```

Inside an agent session pazz refuses to print values (`show`, `grep`, `edit`, clipboard, printing `generate`, `run --no-mask`), confines the agent to the current scope, its parents and children, and refuses access-rule changes. Values in `run` output are masked, including common encodings. These guards stop accidents and prompt injection; they do **not** contain an agent determined to evade them, because it runs as you. See [SECURITY.md](SECURITY.md).

Don't type secrets into the agent chat. Enter them yourself with `pazz insert` in a terminal, or let the agent create them with `generate -q`.

## Syncing

```
pazz sync            # this vault: pull --rebase, then push
pazz sync --all      # every vault
```

Changes are committed locally at once; nothing is pushed until you sync (schedule it with cron/launchd if you like).
- **Conflicts** (same secret changed on two machines): the rebase is aborted, files are listed, your version stays. Re-enter the one you want with `pazz insert -f`.
- **Trust changes**: if a pull changes who can read (`.age-recipients`) or write (`.pazz-signers`), pazz stops: no push, no reads or writes, until you review `pazz git log -p` and run `pazz trust`.
- **Tampering**: entries not signed by a trusted key are rejected.

## Commands

| Command | |
|---|---|
| `init [--vault N] [--github [REPO]] [--remote URL]` | create a vault, or clone one |
| `init -p PATH -r KEY…` | set recipients for a sub-folder (re-encrypts, keeps your key) |
| `unlock [--ttl 8h] [--all]`, `lock [--all]`, `status` | in-memory key agent per vault |
| `ls [PATH]`, `show NAME [-c]`, `NAME` | list / print / copy (clears after 45s) |
| `insert NAME [-m] [-e] [-f] [-k KW] [-d DESC]` | add from hidden prompt or stdin |
| `generate NAME [LEN] [-n] [-c] [-i] [-f] [-q] [-k] [-d]` | random secret |
| `edit NAME` | `$EDITOR` on a private temp file |
| `find`, `grep`, `info`, `tag` | discovery |
| `rm [-r] [-f]`, `mv`, `cp` | manage (metadata and signatures follow) |
| `run [--no-mask] -- CMD` | run with scope secrets as env vars |
| `git …`, `sync [--all]` | git in the vault; every change auto-commits |
| `trust`, `resign` | accept reviewed recipient/signer changes; re-sign every entry |
| `vault add/ls/rm`, `bind`, `unbind`, `scope set/unset/ls`, `which [--scope]` | vaults, bindings, scope names |
| `guard claude [--user]`, `guard codex`, `hook` | agent guards |
| `completions SHELL` | shell completions |

`PAZZ_DIR` overrides the default vault's store (default `~/.pazz-store`); other vaults live in `~/.pazz-stores/<name>`. Scripts: `PAZZ_PASSPHRASE_STDIN=1` reads the passphrase from stdin, `PAZZ_REVEAL=1` allows printing without a terminal (both ignored inside agent sessions).

## Layout

```
src/
  main.rs     dispatch            cli.rs     argument definitions
  ops.rs      secret commands      runner.rs  `pazz run` and masking
  admin.rs    init, vaults, sync   store.rs   paths, signing, trust pin, metadata
  crypto.rs   age + Ed25519        agent.rs   unlock agent and socket
  vault.rs    config, bindings     guard.rs   agent detection, hook, installers
tests/        integration tests (isolated HOME, sockets and git per test)
```

## Development

```
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

150 tests: 10 unit and 140 integration across `cli` (pass parity, scopes, sync, recipients), `vaults` (isolation and bindings), `guards` (leak guards, masking, hook, installers, sync safety) and `audit` (regressions for every finding of the security review). CI runs fmt, clippy, tests on Linux and macOS, a Windows build, and `cargo audit`.

## License

Not yet chosen.
