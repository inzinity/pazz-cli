# Using pazz

Everything past the [README](../README.md)'s quick start: how to organise secrets and vaults, where settings go, the ways to run an agent, syncing, recovery, and every command. The guides linked from each section go deeper.

- [Where pazz fits](#where-pazz-fits)
- [Organising secrets](#organising-secrets)
- [Secrets and settings](#secrets-and-settings)
- [Two ways to run an agent](#two-ways-to-run-an-agent)
- [Sandboxed sessions and placeholders](#sandboxed-sessions-and-placeholders)
- [Other sandboxes, dev containers, deployments](#other-sandboxes-dev-containers-deployments)
- [Keeping secrets where they belong](#keeping-secrets-where-they-belong)
- [Syncing](#syncing)
- [Recovery without pazz](#recovery-without-pazz)
- [Commands](#commands)
- [Environment variables](#environment-variables)

## Where pazz fits

| Where | How | What the agent gets |
|---|---|---|
| **Your laptop** | `pazz claude`, `pazz codex` | Its OS sandbox; this project's secrets through a per-session broker, never the vault or key |
| **Another agent sandbox** | `pazz broker` + `PAZZ_BROKER` | The same broker, reached through the one socket the sandbox allows |
| **A dev container** | `pazz container` | This project's secrets over the container engine; the vault and key stay on your machine |
| **CI** | `pazz deploy run -- ./deploy.sh` | One folder's values for one job, from an expiring, read-only token |
| **Servers and Kubernetes** | `pazz deploy serve` as a sidecar | One folder through a socket, API keys as placeholders, rotated values picked up with `--refresh`; the sidecar holds the token, the agent never does |
| **A team on pazz's git vault** | one repo, keys per person | Readers chosen per folder or environment; every change signed; sync catches tampering |
| **A team on Vault, OpenBao, 1Password or its own server** | `pazz vault add --backend` | pazz fronts the store for agents; values, access control and audit stay in the store |
| **Many agents** | one session or token each | Each limited to its own project or folder, and revocable on its own |

What works on which platform, and when it was last checked: [compatibility.md](compatibility.md).

## Organising secrets

| Dimension | Answers | Example | How it's set |
|---|---|---|---|
| **Vault** | Whose secrets are these? | `personal`, `acme`, `client-x` | `pazz bind acme` in a directory tree |
| **Scope** | Which project or service uses this? | `Projects/myapp/api` | The directory you're in, or `pazz scope set myapp` |
| **Environment** | Which deployment? | `dev`, `test`, `prod` | `--env`, `PAZZ_ENV`, or `pazz env set dev` per directory |
| **Keywords and description** | How would someone find it? | `postgres`, `stripe`, "billing webhook" | `-k`, `-d`, `pazz tag` |

```
Projects/myapp/
├── db-url                 shared: every environment and agents use it, so dev-grade only
├── stripe-key             (a test-mode key)
├── @test/db-url           overrides db-url when --env test
├── @prod/db-url           overrides db-url when --env prod (protected; readable only by the keys you choose)
├── @prod/stripe-key       a credential lives in the most sensitive environment it can reach
└── api/
    └── jwt-secret         only for ~/Projects/myapp/api and below
```

- **Scopes.** A secret's scope is the directory it was created in, relative to `$HOME`. `pazz run` exports the secrets of the current scope and every parent; the nearest wins. `pazz scope set myapp` pins a tree to a stable name, so the same project at another path sees the same secrets. Scope names and vault bindings live in your config, never in project files, so a cloned repo can't choose them.
- **Git worktrees.** A linked worktree (`git worktree add ../myapp-fix`) uses its main project's vault, scope and default environment, so parallel sessions need no setup. pazz trusts the link only when git's own two-way record agrees (the worktree names the project, and the project's `.git` names the worktree back), so a cloned repo can't point at yours. A binding or scope name you set on the worktree itself wins. `pazz claude` fixes the project when the session starts, so the agent rewriting its `.git` file changes nothing.
- **Environments.** `pazz --env prod insert db-url` writes `myapp/@prod/db-url`; `pazz run --env prod` uses it in place of `myapp/db-url`, and falls back to shared values otherwise. `--env none` forces shared values. `prod`, `production` and `live` are **protected**: agents can't read, run with or modify them unless you open one for a session (`--allow`). Protect any other environment that holds real data (`pazz env protect uat`, `--team` for everyone using the vault). Protection keeps agents out; to keep a person out, give `@prod` its own readers (`pazz init -p @prod -r <key>`). Keep shared values dev-grade. All of this, with examples: [environments.md](environments.md).
- **Keywords and descriptions** are signed but stored in plaintext, so pazz refuses anything that looks like a credential. `pazz find <word>` searches them without decrypting.
- **Vaults.** Each has its own repo, key, passphrase and unlock timeout, or its own backend store ([backends.md](backends.md)). Once you have more than one, an unbound directory is an error, and without a terminal only the vault bound to the current directory is reachable.

```sh
pazz init --vault acme --github                         # a git vault, in a private repo named pazz-vault-acme
pazz vault add team --backend vault --backend-arg addr=https://vault.example.com   # a backend vault
cd ~/Projects/acme && pazz bind acme                    # this directory and below
pazz which                                              # which vault applies here
```

### Organising vaults

Make a vault a **trust boundary**: who may read it, and what you could hand over or revoke on its own. Use scopes, not vaults, to separate projects inside one boundary. A vault per project only multiplies passphrases, and shared values then have to be copied and rotated everywhere.

- One vault for everything one owner holds together: your business or yourself.
- One vault for each client, and for each project you might sell or give away.
- One for a team, only if others need to read it.

Name a vault for its owner (`acme`, `myapp`), and its repo `pazz-vault-<vault>`: private, in the account or organisation that owns it. `pazz init --vault acme --github` creates exactly that. Anyone who can read a repo sees the names and plaintext metadata of its secrets, so a vault shared with someone should hold only what they may know exists. To hand a vault over, transfer its repo and give the new owner a new passphrase; rotate its keys afterwards, since you have seen the old ones.

## Secrets and settings

A project's environment has two kinds of value, and pazz keeps each where it belongs, so no `.env` file is needed:

| | Secrets | Settings |
|---|---|---|
| Examples | API keys, passwords, database URLs | `PORT`, `APP_URL`, `NODE_ENV`, feature flags |
| Kept in | your vault, encrypted | `pazz.toml` in the project, committed with the code |
| Added with | `pazz insert`, `pazz request`, `pazz import` | `pazz set NAME VALUE` (`--env prod` for one environment) |
| In `pazz run` | masked in output; a placeholder for agents | passed as they are |
| Who sees them | you, and commands you run | everyone with the repository, agents included |

```toml
[settings]
PORT = 3000
APP_URL = "http://localhost:3000"

[settings.prod]
APP_URL = "https://example.com"

[needs]
stripe-key = "payments, test mode"
```

`pazz.toml` is safe to commit because pazz keeps secrets out of it: `pazz set` refuses a value that looks like one (a known key format, a private key, a URL with a password, a long random token; a host name is not one, though its labels are checked), `pazz run` refuses to load such a value, or one equal to a secret, or a name that is both, and `pazz scan --staged` finds stored values in it like anywhere else. A value that only looks like a secret takes `pazz set --force`, which agents can't use; `pazz run` then loads that exact name and value, remembered on this machine, and refuses it again if the file is changed by hand. Because a cloned repo or an agent can also write the file, and a setting such as `PGHOST` or `OPENAI_BASE_URL` could send a command's credentials elsewhere, a `pazz run` outside a sandboxed session shows a `pazz.toml` it hasn't seen in this form and asks before using it; what you change with `pazz set` and `unset` stays accepted. `pazz status` and `pazz claude` warn about `.env` files left in a project.

A project can list the secrets it needs under `[needs]` (names only); `pazz needs` and `pazz run` say what's missing.

## Two ways to run an agent

Both keep stored values out of the chat: `pazz run` masks output, and `pazz show` and friends are refused for agents. They differ in what happens when an agent goes wrong or is tricked.

| | **Plain** (`claude`, `codex`) | **Sandboxed** (`pazz claude`, `pazz codex`) |
|---|---|---|
| **Setup** | `pazz unlock`, and `pazz agent-docs --write` once per project | Nothing: pazz starts the agent with its instructions and unlocks for the session only |
| **Values in the chat** | Never shown: reveal gate, masking, tool-call hook | Never shown, same checks |
| **Accidents and prompt injection** | Stopped by the hook, scope confinement and masking | Same, plus the OS refuses what the agent isn't meant to do |
| **An agent set on evading** | Not stopped: it runs as you, and the unlocked vault is within reach | The vault, key and other projects are out of reach |
| **Your other credentials** (`gh`, SSH keys, cloud CLIs) | Readable and usable | SSH keys hidden; others readable, listed by `also readable`; network limited to tagged hosts |
| **Dev servers, tests, ports, file watching** | As normal | Work, but every new tool can need a setting, and tools that call other hosts (`gh`) or check TLS themselves may not |
| **Best for** | Your own repos and everyday work, where the aim is no accidental leaks | Untrusted repos, agents that read web pages or other outside content, anything near production credentials |

Pick per project, and move between them freely: the vault and tags are the same. If you run plain agents, keep the vault locked when you aren't working (`pazz lock`), keep other credentials out of plain files (move `gh` and cloud tokens into the vault), and use a sandboxed session wherever the agent reads content you didn't write.

An agent started directly still meets pazz's reveal gate, scope confinement and masking: pazz refuses to reveal values, keeps it to the current scope, refuses protected environments and changes to access rules, and masks `run` output. These stop accidents and prompt injection, **not** an agent running as you that sets out to evade them. To be told when that happens, set `plain_agents = "warn"` at the top of `config.toml` (pazz prints a line on every such call), or `"refuse"` (pazz refuses it). A new install starts on `"warn"`; a setup from before the setting existed reads as `"allow"`, which says nothing: use it if you start agents directly on purpose and only want `pazz run` to give them values. The check reads the same markers, so it catches a habit, not an agent that unsets them. `pazz agent-docs --write` puts pazz's instructions in `AGENTS.md` and links `CLAUDE.md` to it.

## Sandboxed sessions and placeholders

```sh
cd ~/Projects/myapp
pazz claude                 # or: pazz codex; anything after -- goes to the agent
pazz claude --confirm       # approve each use of a secret in a dialog (and Touch ID on macOS): once, or for the session
pazz claude --allow prod   # prod for this session only: run with it and add new entries, never replace or remove, each approved

pazz tag stripe-key --host api.stripe.com      # API key: real value only on requests to Stripe
pazz tag database-url --host db.internal       # Postgres URL: pazz logs in for the agent
pazz tag image-key --host api.example.com --reach '*.cdn.example.com'  # sandbox may also reach the CDN, which never gets the key
```

Without prompting you, the agent can find, use, create, store, tag and remove this project's secrets, import its `.env` files, set settings in `pazz.toml`, see what `[needs]` lists as missing, and `pazz request` a value you type into a dialog outside the sandbox. It is never shown a stored value. Tagged secrets reach its commands only as placeholders, swapped for the value on requests to the tagged host by Claude Code's own proxy or by pazz's broker; dev containers, and `pazz run` in your own terminal, get values. How it works, what the agent can't do, and the limits: [sandboxed-agents.md](sandboxed-agents.md), [placeholders](sandboxed-agents.md#placeholders).

## Other sandboxes, dev containers, deployments

- **Another sandbox, or a separate OS user.** `pazz broker`, running as you outside the sandbox, serves only the directories and environments you allow; the agent reaches it through `PAZZ_BROKER`. This is how pazz works with [nono](https://nono.sh), and with an agent running as its own OS user (`--for pazzagent`). See [inside another agent sandbox](sandboxed-agents.md#inside-another-agent-sandbox), [with or without nono](sandboxed-agents.md#with-or-without-nono) and [agent-isolation.md](agent-isolation.md).
- **Dev containers.** Add the pazz feature and `"initializeCommand": "pazz container --background"` to `devcontainer.json`; inside, `pazz run`, `pazz claude` and `pazz codex` work as usual, for this project only, and the vault and key stay on your machine. See [dev-containers.md](dev-containers.md).
- **Deployed agents and CI.** A deployment gets a machine key that reads one folder, read-only, for 90 days by default; a sidecar serves it to the agent, and `--refresh` follows rotations across a fleet. `pazz deploy` works with pazz's own git vault only. See [deployed-agents.md](deployed-agents.md), and [examples/chatbot](../examples/chatbot) for a web chatbot whose container never holds its API key.

```sh
pazz deploy add myapp-prod --path @prod --out myapp-prod.token   # a key that reads @prod only
pazz deploy serve --for 1000 --refresh 5m                        # in the deployment: a sidecar for the agent's uid; the agent sets PAZZ_BROKER
pazz deploy run -- ./deploy.sh                                   # or a CI step
```

**GitHub Actions secrets.** To keep CI's own copies in step with the vault, push them from the project directory after a rotation:

```sh
pazz --env prod push github --github-env production --dry-run   # names only, nothing sent
pazz --env prod push github FLY_API_TOKEN --github-env production
```

`pazz push github` sends each value to `gh secret set` on its standard input (never as an argument, never printed) for the repository of the current directory, or `--repo OWNER/REPO`. Without `--github-env` the secrets are set for the whole repository, and every GitHub environment can read them: pass it for production values. It asks first (`--yes` skips that), refuses names GitHub rejects (such as a `GITHUB_` prefix), and only a person can run it, never an agent session or the broker. It needs the GitHub CLI logged in with access to the repository's secrets. pazz cannot read GitHub secrets back, so it cannot tell whether CI already holds the same value.

## Keeping secrets where they belong

```sh
pazz scan                   # this project: files git would see
pazz scan --agents          # Claude Code and Codex transcripts; hits are marked exposed
pazz scan --staged          # what you're about to commit (use it as a pre-commit hook)
pazz tag stripe-key --expires 2027-03-31             # pazz run warns two weeks ahead
pazz tag stripe-key --exposed "pasted in a ticket"   # warns on every use until you store a new value
pazz history db-url         # every change, by commit
pazz history db-url --restore 3f2a9c1   # put back a signed earlier version
pazz log                    # what agent sessions and containers asked for and changed
```

`pazz scan` looks for your actual values and their common encodings, prints names and places only, and only you can run it. `pazz doctor` lists anything exposed, expired or expiring.

## Syncing

`pazz sync` (or `--all`) pulls and pushes a git vault. Before anything touches your working tree it verifies the remote's signed manifest, refuses an older state than this machine has seen, works out the exact three-way merge result and resets if the files don't match. Conflicting changes stop it until you choose `--prefer local|remote`; a change to who can read or sign stops it until you take it with `pazz sync --trust`, which shows the change and asks; it pins exactly the remote state it showed. Scripts, or anyone who reviewed with `pazz git log -p @{u}`, pass that commit's full id: `--trust COMMIT`. `pazz autosync on --every 15` runs it in the background (launchd, a systemd timer or Windows Task Scheduler) and stops at anything that needs you. Vaults in another store (HashiCorp Vault, Himitsu, a helper) have nothing to sync: the store is the source, so `sync --all` and autosync pass them by. The algorithm: [architecture.md](architecture.md#sync), and §10 of [spec/age-git-format.md](spec/age-git-format.md).

## Recovery without pazz

A git vault is plain [age](https://age-encryption.org) files, so you never depend on pazz to get your secrets back:

```sh
age -d -o key.txt ~/.pazz-store/.identity.age    # asks for your vault passphrase
age -d -i key.txt ~/.pazz-store/Projects/myapp/db-url.age
rm key.txt
```

`tests/interop.rs` checks this exact path on every CI run, for a new vault and an upgraded one (age 1.3 or later reads post-quantum keys; the upgraded key file's `# pazz-sign-seed` line is a comment to age).

## Upgrading a vault

A vault made before format 3 uses classic X25519 keys. `pazz vault upgrade` moves it to post-quantum ones (ML-KEM-768 + X25519):

1. Update pazz on every machine and deployment sidecar first: an older pazz refuses a format 3 vault. Then run `pazz sync` on each machine, so none holds changes it hasn't pushed: those conflict with the upgrade's re-encryption (keep them with `--prefer local`).
2. On one machine: `pazz vault upgrade --out ~/tokens`. It asks for the passphrase, then a new one (keeping the same one is simplest: restoring a version from before the upgrade asks for the old one, and nothing else can open those versions), re-encrypts every value and gives each deployment a new key; its new token is written to `~/tokens/NAME.token`. New tokens expire after 90 days, whatever the old ones did (the vault doesn't record that): give `--days 0` to keep a deployment that should never expire running, or another number. Other people's classic keys are dropped (it lists them): add their `age1pq1…` keys back with `pazz init -p FOLDER -r KEY`.
3. `pazz unlock`. The upgrade publishes itself (it syncs); if that failed, `pazz sync`.
4. On each other machine: `pazz sync --trust` shows the trust change, asks, then takes it and the vault's new key (asking for the new passphrase), and re-encrypts any value that machine wrote before it saw the upgrade. Then `pazz unlock`.
5. Replace each deployment's token.
6. Rotate long-lived secrets. Git history still holds every earlier value encrypted to the classic key, and the upgrade can't change that.

Running it again on a current vault does nothing.

## Changing the passphrase

`pazz vault passphrase [NAME]` asks for the current passphrase, then a new one, and syncs. Only the wrapped key (`.identity.age`) changes: the key inside stays the same, so no value is re-encrypted and agents and deployments carry on.

Other machines keep their own copy of the wrapped key, and the old passphrase, until you run `pazz sync --trust` on each: sync, and autosync's log, say a change is waiting. Autosync keeps syncing meanwhile and never switches passphrases on its own.

Copies of the wrapped key from before the change (git history, an old clone) still open with the old passphrase, so a new passphrase doesn't undo a leaked one: for that, rotate the secrets. There is no reset without the current passphrase; keep it in your password manager.

## Commands

| Command | Does |
|---|---|
| `init [--vault N] [--github [REPO]] [--remote URL]` | create a git vault, or clone one |
| `init -p PATH -r KEY…` | set the recipients for a sub-folder or environment (re-encrypts; keeps your key) |
| `unlock [--ttl 8h] [--all]`, `lock [--all]`, `status` | the unlock agent: holds the key in memory, one per vault |
| `ls [PATH]`, `show NAME` | list; print a value (refused to agents) |
| `insert NAME [-m] [-e] [-f] [-k KW] [-d DESC]` | add a secret from a hidden prompt or stdin |
| `import [FILE…] [-f] [--dry-run]` | move `.env` files into the vault (`.env.<env>` to that environment) |
| `request NAME [-f] [-k] [-d]` | ask the person at this machine for a value in a dialog; for agents |
| `allow host NAME…`, `allow tls-compat`, `allow local-ports` (each `[--path DIR] [--days N \| --forever]`), `allow rm KIND [VALUE]`, `allow ls` | what this project's (or DIR's) `pazz claude` sessions may do beyond the defaults: reach a host, use Claude Code's weaker network isolation so `gh` can verify TLS, or listen on local ports for a dev server. Each lasts 30 days unless you give `--days N` or `--forever`; `allow ls` shows until when. Yours to set; an agent can't |
| `request-access [host NAME]… [tls-compat] [local-ports] [-w WHY]` | from a sandboxed session: ask you to allow those in one dialog (for 30 days); when you exit, `pazz claude` offers to resume the conversation with them |
| `generate NAME [LEN] [-n] [-i] [-f] [-q] [-k] [-d]` | random secret (25 characters by default; `-n` no symbols, `-i` replace the first line only); in an agent session or without a terminal it is stored but not printed |
| `edit NAME` | `$EDITOR` on a private temp file |
| `find`, `info`, `tag [-r] [--host H] [--reach H] [--expires D] [--exposed W]` | discovery and metadata; `--host` makes the secret a placeholder for agents, usable only with that host |
| `needs` | the secrets `[needs]` in `pazz.toml` names, and which are missing |
| `set NAME VALUE [--force]`, `unset NAME`, `settings` | settings in `pazz.toml`: plain values `pazz run` passes unmasked; `--env E` for one environment |
| `push github [NAME…] [--repo OWNER/REPO] [--github-env ENV] [--dry-run] [-y]` | set the scope's secrets as GitHub Actions secrets through `gh`; people only |
| `rm [-r] [-f]`, `mv [-f]`, `cp [-f]` | manage (metadata follows) |
| `run [--only NAME…] [--no-mask] -- CMD` | run with the scope's secrets (or only those named) as env vars, output masked |
| `scan [PATH…] [--staged] [--agents]` | find stored values in files, commits about to happen, agent transcripts |
| `history NAME [--restore COMMIT]`, `log [-n N]` | versions of a secret, or put back a signed earlier one; agent and container activity |
| `doctor` | check the vault, this directory and the agents' setup; for protected environments, who besides their own readers can decrypt them and which values are due for rotation |
| `--env ENV` (any command), `env set/unset/ls/protect/unprotect [--team]` | environments; `--team` changes the vault's own protected list |
| `git …`, `sync [--all] [--prefer local\|remote] [--trust [COMMIT]]` | git in the vault; verified sync; `--trust` shows a change to who can read or sign and asks (or takes it as it is at that remote commit) |
| `autosync on [--every MIN]`, `autosync off`, `autosync status` | sync every git vault in the background |
| `trust fingerprint`, `init --remote URL --fingerprint CODE` | compare who can read and sign a vault between machines |
| `trust [-y]`, `trust resign [-y]`, `trust verify`, `trust window [DAYS]` | review trust changes (and sign them); re-sign after review; check integrity; how long each signed state stays valid for deployments (default 14 days) |
| `vault add NAME [--path P]`, `vault ls`, `vault rm NAME` | register git vaults |
| `vault passphrase [NAME]` | change a git vault's passphrase; the key stays, so nothing is re-encrypted. Other machines keep their old passphrase until `pazz sync --trust`. Copies of the key from before (git history, old clones) still open with the old one |
| `vault upgrade [NAME] [--out DIR] [--days N] [-y]` | bring a git vault to the current format: post-quantum keys for a vault made before format 3; prints new deployment tokens ([upgrading](#upgrading-a-vault)) |
| `vault add NAME --backend vault\|HELPER [--backend-arg ARG…]` | a vault in HashiCorp Vault, OpenBao or another store ([backends](backends.md)); a helper is pinned by its sha256 |
| `vault pin NAME` | trust a changed backend helper after reviewing it (an upgrade); `--pass-env VAR` lets it read another variable |
| `bind VAULT [PATH]`, `unbind [PATH]`, `scope set/unset/ls`, `which [--scope]` | bindings and scope names |
| `claude [--allow-env E] [--allow E] [--confirm] [-- ARGS]`, `codex …` | start the agent sandboxed, with a private broker |
| `container [NAME] [--allow-env E] [--allow E] [--confirm] [--background] [--wait]` | serve this project's secrets to its dev container |
| `deploy add NAME --path P [--out F] [--days N]`, `deploy ls`, `deploy rm NAME` | machine keys that read one folder, expiring after 90 days (`--days 0` never); you, on your machine |
| `deploy serve [--socket S] [--for UID] [--refresh 5m] [--allow-expired]`, `deploy run -- CMD` | use one in a deployment (`PAZZ_DEPLOY`, `PAZZ_DIR`); `--for` (repeatable) names the agent's uid; `--refresh` follows rotations; `--allow-expired` (a person, in an emergency) starts from a vault state whose signature has expired |
| `broker --for USER --dir DIR… [--allow-env E] [--allow E --confirm] [--include-parents] [--no-hosted] [--socket S]` | serve an agent in another sandbox or OS account |
| `hook`, `agent-docs [--write]` | tool-call check for sandboxed sessions; agent instructions in `AGENTS.md` |
| `completions SHELL` | shell completions (bash, elvish, fish, powershell, zsh) |

Aliases: `list` (`ls`), `search` (`find`), `add` (`insert`), `remove`/`delete` (`rm`), `rename` (`mv`), `copy` (`cp`).

## Environment variables

- `PAZZ_DIR`: store location of the vault named `default`, which is the only vault until you register one (default `~/.pazz-store`). Once `pazz vault add` has registered vaults, the config file in your user config folder decides which one a command uses, and other vaults live in `~/.pazz-stores/<name>` (or the path given to `vault add`), so `PAZZ_DIR` no longer reaches them. To try pazz without touching a real vault, use a separate user account or machine.
- `PAZZ_ENV`, `PAZZ_VAULT`: the environment and vault to use.
- `PAZZ_PASSPHRASE_STDIN=1`: read the passphrase from stdin, for scripts.
- `PAZZ_REVEAL=1`: allow printing values without a terminal.
- `PAZZ_BROKER`: talk to a broker, dev container host or deployment sidecar instead of a local vault.
- `PAZZ_DEPLOY` / `PAZZ_DEPLOY_FILE`: a deployment's token, for `pazz deploy serve` and `pazz deploy run`.
- `PAZZ_CONTAINER_ENGINE`: `docker` or `podman`. By default `pazz container` looks in every one whose engine answers; `pazz claude` and `pazz codex` on native Windows try `podman` first.
- `PAZZ_AGENT_IMAGE`: on native Windows, an image of your own for the agent container instead of the one pazz builds.
- `PAZZ_AGENT_EXTEND`: on native Windows, a Dockerfile pazz builds on its own agent image, for a project's tools ([details](dev-containers.md#pazz-claude-and-pazz-codex-on-windows)).

`PAZZ_PASSPHRASE_STDIN` and `PAZZ_REVEAL` are ignored inside agent sessions.
