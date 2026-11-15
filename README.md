<p align="center">
  <img src="docs/assets/logo.svg" alt="pazz" width="300">
</p>

<p align="center">
  <b>Secrets your AI agents can use, but never see.</b><br>
  A local-first, git-synced password manager for developers and their coding agents.
</p>

<p align="center">
  <a href="#license"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue"></a>
  <img alt="Platforms: macOS, Linux, WSL2" src="https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20WSL2-555">
  <img alt="Status: pre-1.0" src="https://img.shields.io/badge/status-pre--1.0-orange">
  <a href="https://github.com/inzinity/pazz-cli/releases"><img alt="Release" src="https://img.shields.io/github/v/release/inzinity/pazz-cli?include_prereleases&sort=semver"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#use-cases">Use cases</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#working-with-ai-agents">Agents</a> ·
  <a href="docs/README.md">Docs</a> ·
  <a href="SECURITY.md">Security</a>
</p>

> [!NOTE]
> **Use at your own discretion.** pazz is a best effort to reduce the risk of giving agents access to secrets, not a guarantee. **All secrets are encrypted** with [age](https://age-encryption.org), a modern, widely used standard; only their names and descriptions stay readable, so you can find them without decrypting. It follows Anthropic's and OpenAI's published guidance on agents and credentials. It is pre-1.0 and not yet independently audited, so review it before relying on it. [Feedback is welcome](#feedback).
>
> **What it can't do:** an agent that can use a secret could still misuse it on purpose, for example by sending it to an outside server. pazz keeps values out of the chat and transcripts and masks them in output. API keys tagged with their host go further: the agent only ever holds a placeholder that works with that host ([placeholders](docs/sandboxed-agents.md#placeholders)). Network limits and approval dialogs (`--confirm`) narrow the rest.

More and more agents do real work with real access: coding agents beside you, and deployed agents in CI, containers and servers that need current credentials, as they change, to do their job. Developers need the same access to troubleshoot, debug and analyse real data until a problem is solved. pazz lets both use secrets safely, without them ending up in chat logs, transcripts or the wrong hands.

Your agent needs the database URL to run migrations. It shouldn't see it, print it into the chat log, or wander into your other clients' credentials. pazz makes the safe path the easy one:

```sh
pazz claude                      # Claude Code in its sandbox; pazz is its only way to secrets
pazz run -- npm run migrate      # $DB_URL is injected; any echo of it comes out as ***
```

<p align="center">
  <img src="docs/assets/demo.gif" alt="A terminal session: importing a .env file into pazz, running a migration with masked output, Claude Code running it through pazz and refusing to reveal the password, and pazz scan finding a leaked value in a log" width="800">
</p>

- **Agents use secrets without being shown them, enforced rather than requested.** `pazz claude` and `pazz codex` start your agent in its own OS sandbox, where the vault, the key and the unlock socket are out of reach and a per-session broker is the only way to secrets. Commands get values; the conversation doesn't.
- **Production is off-limits to agents, unless you open it.** `dev`, `test` and `prod` live side by side, and protected environments (`prod` by default) are refused to agents, including the shared values `prod` would inherit. When an agent should use prod, `--allow-protected prod` opens it for that one session: to run with, never to change, and you approve each release.
- **The whole lifecycle, no value in the chat.** The agent finds, uses, generates and stores secrets, moves `.env` files into the vault (`pazz import`), and asks you for a key it needs in a dialog it can't read (`pazz request`). A prompt guard stops you pasting a credential by mistake, and `--confirm` lets you approve each release.
- **Finds real leaks.** `pazz scan` looks for your actual stored values, and their encodings, in project files, staged commits and agent transcripts, not for patterns that merely look secret.
- **Nothing to sign up for.** Your secrets are plain [age](https://age-encryption.org) files in a git repo you own, recoverable without pazz. An Ed25519-signed manifest catches tampering, rollback and silent deletion on every sync.
- **Organised like your code.** Secrets belong to the directory (project) that uses them, with environments and separate vaults per client; sibling projects never see each other's.
- **One model everywhere.** The same rules on your laptop, in dev containers (`pazz container`, the key stays on the host) and in deployments, CI and Kubernetes (`pazz deploy`: a read-only, expiring key for one folder).

## Use cases

- **Let a coding agent run your app with real credentials.** Migrations, tests, seed scripts and local servers get their values through `pazz run`; the agent never sees them and the chat log never holds them.
- **Troubleshoot, debug and analyse with real data.** Query a staging database, call an API or replay a failing job while you and your agent chase a problem; anything echoed back comes out as `***`.
- **Get rid of `.env` files.** `pazz import` moves them into the vault, and `pazz scan` finds values left behind in files, staged commits and agent transcripts.
- **Keep production out of reach.** Agents work in `dev` and `test`; `prod` opens only when you allow it for one session, to run with, never to change, and you approve each use.
- **Give an agent a key it doesn't have yet.** `pazz request` asks you in a dialog; the value goes straight to the vault, never through the conversation.
- **Work for several clients or projects.** Each project sees only its own secrets, with separate vaults per client if you like.
- **Run agents in dev containers, CI and servers.** The key stays on your machine for containers; deployments get an expiring, read-only key for one folder ([where pazz fits](#where-pazz-fits)).
- **Use the same secrets on every machine.** Sync through any git host, check new machines with a fingerprint, and keep them in step in the background with `pazz autosync`.

## Why pazz

Most tools for secrets and agents fall into one of three groups. pazz takes the strong part of each and adds what none of them do:

| | Cloud secret managers (1Password, Infisical, Doppler) | Encrypted files in git | Agent add-ons (hooks, MCP vaults, `.env` maskers) | **pazz** |
|---|---|---|---|---|
| Account or server needed | yes | no | usually no | **no**: a git repo you own |
| Recoverable without the tool | export | yes | varies | **yes**: plain age files |
| Agent can't read the vault or key | relies on the agent's setup | no: the agent can decrypt as you | relies on hooks and instructions | **enforced**: pazz starts the agent in its OS sandbox |
| Agent uses secrets without seeing them | yes (some agents) | no | yes | **yes**, and creates, stores, imports and requests them too |
| Production kept from agents | per vault, by you | no | rarely | **built in**: protected environments, including the shared values they inherit |
| Tamper and rollback detection on sync | vendor-side | no | no | **yes**: signed manifest, verified merge |
| Leak scan | some, by pattern | no | some, by pattern | **actual stored values**, incl. encodings |
| Same model on laptop, dev container, CI, server | yes | partly | no | **yes** |
| Independent audit, SSO, central policy | **yes** | partly | no | not yet |

Where others are ahead, honestly: established managers are audited, have teams, SSO and short-lived credentials, and Infisical's proxy keeps tokens away from any agent, not only Claude Code. pazz is young and unaudited. If you need those things today, use them. If you want agents to work with real secrets on your own machines, with nothing to sign up for and boundaries the agent can't talk its way past, that's what pazz is for. More detail in [docs/agents-and-credentials-2026.md](docs/agents-and-credentials-2026.md).

## Where pazz fits

The same vault and the same rules wherever the agent runs:

| Where | How | What the agent gets |
|---|---|---|
| **Your laptop** | `pazz claude`, `pazz codex` | Its OS sandbox; this project's secrets through a per-session broker, never the vault or key |
| **A dev container** | `pazz container` | This project's secrets over the container engine; the vault and key stay on your machine |
| **CI** | `pazz deploy run -- ./deploy.sh` | One folder's values for one job, from an expiring, read-only token |
| **Servers and Kubernetes** | `pazz deploy serve` as a sidecar | One folder through a socket; the sidecar holds the token, the agent never does |
| **A team** | one git vault, keys per person | Readers chosen per folder or environment; every change signed; sync catches tampering |
| **Many agents** | one session or token each | Each limited to its own project or folder, and revocable on its own |

Guides: [sandboxed agents](docs/sandboxed-agents.md), [dev containers](docs/dev-containers.md), [deployed agents and CI](docs/deployed-agents.md).

## Goals

1. **An agent can use a secret without seeing it.** Values reach the commands that need them, never the conversation, which goes to the model provider.
2. **The key stays out of the agent's reach, wherever it runs:**
   - on your machine, the agent's OS sandbox keeps the vault and key out;
   - in a dev container, they stay on the host;
   - in a deployment, a sidecar holds a machine key, never the agent.
3. **Reach follows the work.** An agent gets one project's secrets, in the environments you allow, for as long as its session lasts. A deployment gets one folder, read-only.
4. **No standing access.** Sessions lock the vault again when they end, session and container brokers stop with them, and deployments expire and are revoked by re-encrypting.
5. **The safe path is the convenient one.** Finding, using, creating and storing secrets needs no approval prompts. Only access rules and protected environments need you.
6. **Enforced, not requested.** Boundaries come from the OS sandbox, the container and the broker, not from asking the model to behave.
7. **Your data, your format.** A git repo you own, standard age files, recoverable without pazz, with tampering, rollback and deletion detected.
8. **Following the vendors, honest about limits.** Where Anthropic and OpenAI document how agents should handle credentials, pazz uses their mechanisms ([sources](docs/agents-and-credentials-2026.md)). Every limitation is written down ([SECURITY.md](SECURITY.md#known-limitations)).

## Who it's for

| Use | Fit | Notes |
|---|:-:|---|
| A developer's own machines (macOS, Linux) | yes | Built for this. |
| Claude Code and Codex on your machine | yes | Sandboxed sessions, verified end to end with both agents. |
| Dev containers on your machine | yes | Verified with podman on macOS; same code on Linux; Windows through WSL2. |
| Deployed agents, CI, cloud dev environments | yes | Verified with real containers (sidecar + agent), and the documented Kubernetes pod runs under `podman kube play`; not yet on a real cluster. |
| Small teams sharing a vault | yes | Through git, with recipients per folder or environment. Anyone who can sign the vault can change it. |
| Enterprise teams | not yet | No SSO, central policy, central audit log, offboarding workflow or independent audit yet. Use an enterprise secrets manager; pazz may later front one for agents. |
| Native Windows (outside WSL2) | no | Builds, but isn't tested or reviewed. |
| Browser logins, autofill, phones | no | Use a full password manager; pazz is for developer and agent secrets. |

## How it works

```mermaid
flowchart LR
    subgraph you["Your machine"]
        unlock["Unlock agent<br/>key in memory"]
        broker["Broker<br/>one per agent session"]
        store[("Vault: age files<br/>+ signed manifest")]
        subgraph sandbox["Agent's OS sandbox"]
            agent["Claude Code / Codex"] --> cmd["pazz run -- npm test"]
        end
    end
    remote[("Your git remote")]
    cmd -- "only route to secrets" --> broker
    broker --> unlock
    broker --> store
    store <-- "verified sync" --> remote
    cmd -. "denied" .-x store
    cmd -. "refused" .-x unlock
```

- **At rest:** every secret is an age file in a git repo you own. A signed manifest makes tampering, rollback and deletion by the remote detectable.
- **In use:** `pazz run` decrypts through an in-memory unlock agent and hands values to the command as environment variables, masking them in its output.
- **With agents:** `pazz claude` / `pazz codex` start the agent in its vendor's OS sandbox, configured so that a per-session broker is the only way to secrets. The broker serves one project and its allowed environments, and never returns a value.
- **In dev containers:** `pazz container` serves the same broker to a container over the container engine's `exec` pipe. The container never holds the vault or key.
- **In deployments:** `pazz deploy serve` serves one folder with a machine key, read-only, to an agent beside it. It trusts only the signers pinned when you created the deployment.

This follows Anthropic's and OpenAI's own guidance for agents and credentials:
- OS sandboxing;
- deny-read on credential files;
- least privilege;
- no standing access;
- credentials kept outside the agent's boundary, with proxy injection.

Further reading:
- [docs/architecture.md](docs/architecture.md): diagrams, data flows and trust boundaries.
- [docs/agents-and-credentials-2026.md](docs/agents-and-credentials-2026.md): the practices that have become the norm, and how pazz compares with 1Password's and Infisical's agent integrations.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/inzinity/pazz-cli/main/scripts/install.sh | sh   # macOS, Linux, WSL2
brew install inzinity/tap/pazz                                                                # Homebrew
cargo install --git https://github.com/inzinity/pazz-cli                                      # from source (Rust 1.88+)
```

The installer picks the right build, checks its SHA-256 and installs to `~/.local/bin` (`PAZZ_INSTALL_DIR` changes that, `PAZZ_VERSION=vX.Y.Z` picks a release). Releases are GitHub pre-releases plus a Homebrew tap; pazz isn't on crates.io. Every archive carries a build-provenance attestation ([verifying a download](docs/RELEASING.md#verifying-a-download)).

You also need `git`. `gh` is optional; `pazz init --github` uses it to create the vault repo.

## Quick start

```sh
pazz init --github          # create a vault and a private GitHub repo for it
pazz unlock --ttl 8h        # enter your passphrase once; a background agent holds the key in memory

cd ~/Projects/myapp
pazz import                                         # .env (and .env.<env>) into the vault; delete the files after
pazz insert db-url -k postgres -d "app database"    # hidden prompt, or piped stdin
pazz --env prod insert db-url                       # a different value for prod
pazz run -- npm test                                # shared value as $DB_URL
pazz run --env prod -- ./deploy.sh                  # prod value
pazz sync                                           # pull, verify, merge, push
pazz doctor                                         # anything to fix?
pazz lock
```

On another machine, run `pazz init --remote <repo-url> --fingerprint "<code>"`, where the code is what `pazz fingerprint` prints on your first machine, then `pazz unlock` with the same passphrase. The fingerprint makes sure nobody who can push to the remote has added a reader or signer of their own before the new machine sees the vault. Run `pazz sync` on the first machine before reading its fingerprint, so both describe the same state.

## Organising secrets

Four dimensions, each with one job:

| Dimension | Answers | Example | How it's set |
|---|---|---|---|
| **Vault** | Whose secrets are these? | `personal`, `acme`, `client-x` | `pazz bind acme` in a directory tree |
| **Scope** | Which project or service uses this? | `Projects/myapp/api` | The directory you're in, or `pazz scope set myapp` |
| **Environment** | Which deployment? | `dev`, `test`, `prod` | `--env`, `PAZZ_ENV`, or `pazz env set dev` per directory |
| **Keywords and description** | How would someone find it? | `postgres`, `stripe`, "billing webhook" | `-k`, `-d`, `pazz tag` |

A typical layout for one vault:

```
Projects/myapp/
├── db-url                 shared default, or the dev value
├── stripe-key
├── @test/db-url           overrides db-url when --env test
├── @prod/db-url           overrides db-url when --env prod (readable only by the keys you choose)
└── api/
    └── jwt-secret         only for ~/Projects/myapp/api and below
```

### Scopes

A secret's scope is the directory it was created in, relative to `$HOME`. `pazz run` exports the secrets directly in the current scope and in every parent scope; the nearest one wins. `pazz show db-url` looks for the name the same way.

`pazz scope set myapp` pins a directory tree to a stable name, so the same project at a different path on another machine sees the same secrets. A store-absolute path such as `/shared/key` reaches anywhere.

Scope names and vault bindings live in your config, never in project files. A cloned repo can't choose them.

### Environments

An environment is an `@name` level inside a scope:
- `pazz --env prod insert db-url` writes `myapp/@prod/db-url`.
- `pazz run --env prod` uses it in place of `myapp/db-url`. Anything without a prod-specific value falls back to the shared one.
- `pazz env set dev` gives a directory tree a default environment.
- `--env none` forces the shared values.

Environments also give you access control:
- Recipients can differ per environment: `pazz init -p @prod -r <ops-team-key>`.
- `prod`, `production` and `live` are **protected** by default. Agents can't read, run with, or modify them. Change the list with `pazz env protect` and `pazz env unprotect`, or open one for a single session with `--allow-protected` (run only, each release approved).
- `pazz info db-url` lists the environments a secret exists in.

### Keywords and descriptions

Keywords and descriptions are signed but stored in plaintext, so pazz refuses anything that looks like a credential. `pazz find <word>` searches names, keywords and descriptions without decrypting anything. `pazz show <keyword>` falls back to a unique keyword match.

### Vaults

```sh
pazz init --vault personal --github my-personal-secrets
pazz init --vault acme --github acme-org/pazz-store     # an org repo works too
cd ~/Projects/acme && pazz bind acme                    # this directory and below
pazz which                                              # which vault applies here
pazz unlock --all
```

Each vault has its own repo, key, passphrase and unlock timeout.

Guards against crossover:
- Once you have more than one vault, an unbound directory is an error.
- Without a terminal, only the vault bound to the current directory is reachable.
- Cross-vault copies need confirmation.

## Working with AI agents

### Sandboxed sessions (recommended)

Start the agent through pazz:

```sh
cd ~/Projects/myapp
pazz claude                 # or: pazz codex; anything after -- goes to the agent
pazz claude --confirm       # approve each release in a dialog: once, or for the rest of the session
pazz claude --allow-protected prod   # prod for this session only: run with it, never change it, each release approved
```

The agent runs inside its OS sandbox. Without prompting you, it can:
- find, use, create, store, tag and remove this project's secrets (`pazz find`, `info`, `run`, `generate -q`, `insert`, `tag`, `rm`);
- move the project's `.env` files into the vault (`pazz import`), without reading them into its context;
- ask you for a value only you have (`pazz request stripe-key -d "test mode key"`): you type it into a pazz dialog outside the sandbox, and it goes straight to the vault. pazz refuses to store your vault passphrase this way, whatever the dialog was made to say;
- see what the project needs and what's missing (`pazz needs`, from a `.pazz-needs` file of names you commit with the code);
- do all of that only for this directory's scope and unprotected environments. Where a protected environment such as `prod` would inherit a shared value, it changes environment values only.

It is never shown a stored value: only `pazz run` receives values, for the command it starts, with output masked.
- A private broker is its only way to secrets. It answers only this session's processes.
- The sandbox denies the vault, the key and the config, and the unlock agent refuses sandboxed callers.
- If the session had to unlock the vault, it locks it again at the end.
- pazz refuses to start a session it can't keep sandboxed: unsafe agent flags, or settings files that would open the sandbox.
- A prompt guard stops a message you're about to send if it contains a credential (a known token format, a private key, a URL with a password).

To keep an API token out of the sandbox entirely, tag the hosts it is meant for:

```sh
pazz tag stripe-key --host api.stripe.com
```

The agent then gets a placeholder in `$STRIPE_KEY`, and the real value is added only on requests to `api.stripe.com`. Claude Code does it in its own sandbox proxy. With Codex, other brokers and deployment sidecars, pazz's broker does it: requests go to `$STRIPE_KEY_BASE_URL`, and `OPENAI_BASE_URL` and `ANTHROPIC_BASE_URL` are set for those SDKs. `pazz insert` and `import` suggest the tag when a value looks like a known API key.

Details, examples and the end-to-end check are in [docs/sandboxed-agents.md](docs/sandboxed-agents.md).

### Dev containers

Working in a dev container? The container gets a connection to `pazz container` on your machine, and never the vault or key. On macOS, Linux, and Windows (through WSL2):

```jsonc
// .devcontainer/devcontainer.json
"features": { "ghcr.io/inzinity/pazz-cli/pazz:0": {} },
"initializeCommand": "pazz container --background"
```

Inside, `pazz run`, `pazz claude` and `pazz codex` work as usual, for this project only. See [docs/dev-containers.md](docs/dev-containers.md).

### Deployed agents and CI

Agents on servers, in Kubernetes, in CI or in cloud dev environments get a machine key for one folder:

```sh
cd ~/Projects/myapp
pazz deploy add myapp-prod --path @prod --out myapp-prod.token   # a key that reads @prod only, for 90 days
pazz sync
```

The deployment needs three things: the token (as the secret `PAZZ_DEPLOY`), a read-only checkout of the vault repo (`PAZZ_DIR`), and pazz. Then either:

```sh
pazz deploy serve --socket /run/pazz/broker.sock    # sidecar; the agent sets PAZZ_BROKER to it
pazz deploy run -- ./deploy.sh                      # a CI step
```

The deployment can't change the vault, or read any other folder. `pazz deploy rm myapp-prod` revokes it. See [docs/deployed-agents.md](docs/deployed-agents.md) for Kubernetes, Compose and CI examples.

### Unsandboxed sessions

If you start the agent directly, set up the project once:

```sh
pazz guard claude --user        # Claude Code hooks (tool calls, prompts) and deny rules; without --user: this project's .claude/settings.json
pazz guard codex                # forbidden-command rules in ~/.codex/rules/pazz.rules
pazz agent-docs --write         # pazz section in AGENTS.md; CLAUDE.md linked to it
```

The agent can then:
- **find** secrets with `pazz find` and `pazz info`;
- **use** them with `pazz run -- <cmd>`, in the right environment;
- **create** new ones with `pazz generate -q`, without ever printing a value.

Inside an agent session pazz:
- refuses to reveal values;
- confines the agent to the current scope, its parents and its children;
- refuses protected environments and any change to access rules;
- masks values in `run` output, including common encodings.

These guards stop accidents and prompt injection. They **cannot** stop an agent that runs as you and sets out to evade them; use a sandboxed session for that.

### Separate OS user

You can also run the agent as its own OS user. `pazz broker`, running as you, releases only the scopes and environments you allow:

```sh
pazz broker --for pazzagent --allow ~/Projects/myapp --allow-env dev [--confirm]
# in the agent's account:
PAZZ_BROKER=/tmp/pazz-broker-<your uid>/broker.sock pazz run -- npm test
```

The kernel identifies the caller, every release is logged by name and never by value, and `--confirm` lets you approve each one. Setup and verification are in [docs/agent-isolation.md](docs/agent-isolation.md).

## Keeping secrets where they belong

```sh
pazz scan                   # this project: files git would see
pazz scan --agents          # Claude Code and Codex transcripts in your home directory
pazz scan --staged          # what you're about to commit; as a pre-commit hook:
printf '#!/bin/sh\nexec pazz scan --staged\n' > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
```

`pazz scan` decrypts your secrets and looks for their actual values and common encodings (base64, URL, hex, JSON, reversed). A hit is real, not a guess. It prints file names and secret names, never values, and only you can run it, never an agent. Rotate whatever it finds in a commit, a shared file or a transcript.

Track the life of a credential:

```sh
pazz tag stripe-key --expires 2027-03-31     # pazz run warns two weeks ahead, and after
pazz tag stripe-key --exposed "pasted in a ticket"   # warns on every use until you store a new value
```

`pazz scan --agents` marks what it finds in a transcript as exposed, since a model has seen it. `pazz doctor` lists everything exposed, expired or expiring within 30 days.

A project can name the secrets it needs in a `.pazz-needs` file (names only, one per line, `# comments` for what each is for). `pazz needs` shows which are missing, `pazz run` says so before a command fails for lack of one, and an agent can `pazz request` them. The file never chooses a vault, scope or value.

When a value was overwritten, by you or an agent:

```sh
pazz history db-url         # every change, by commit
pazz restore db-url 3f2a9c1 # put that version back (only versions the vault's signers vouched for)
pazz log                    # what agent sessions and containers asked for and changed
```

## Syncing

```sh
pazz sync            # this vault
pazz sync --all      # every vault
```

Every change is committed locally at once; `sync` moves the commits and lists what arrived from other machines (added, changed, removed; names only).

Before anything touches your working tree, sync:
- verifies the remote's signed manifest;
- checks it isn't older than one this machine has already seen;
- works out what the result *must* be (a three-way merge against the last shared state);
- resets and changes nothing if the files don't match exactly.

The cases you can hit:
- **The same secret changed differently on two machines.** Nothing changes. Run `pazz sync --prefer local` or `--prefer remote`.
- **Who can read or sign the vault changed.** Sync stops, and `pazz trust` shows exactly what changed.
- **You want to check the vault.** `pazz verify` checks every entry on disk against the signed manifest.

To keep every vault in step in the background:

```sh
pazz autosync on --every 15     # launchd on macOS, a systemd timer on Linux
pazz autosync status            # on or off, and the recent log
pazz autosync off
```

Each run is a `sync --all` without a terminal. It pulls and pushes what verifies and stops at anything that needs you: a conflict, a change to who can read or sign, or a merge to sign while the vault is locked. `pazz doctor` reports when it's waiting for you or hasn't run for over a day. A sync and a write made at the same moment take turns rather than collide.

The scheduled job has no terminal, so its git remote must work without one: an HTTPS credential helper, or an SSH key without a passphrase or in an agent the job can reach (the macOS login keychain works; a Linux systemd user job doesn't see your shell's `SSH_AUTH_SOCK`).

## Recovery without pazz

A vault is a git repo of plain [age](https://age-encryption.org) files, so you never depend on pazz to get your secrets back. With the reference `age` tool:

```sh
age -d -o key.txt ~/.pazz-store/.identity.age    # asks for your vault passphrase
age -d -i key.txt ~/.pazz-store/Projects/myapp/db-url.age
rm key.txt
```

`tests/interop.rs` checks this exact path on every CI run.

## Commands

| Command | Does |
|---|---|
| `init [--vault N] [--github [REPO]] [--remote URL]` | create a vault, or clone one |
| `init -p PATH -r KEY…` | set the recipients for a sub-folder or environment (re-encrypts; keeps your key) |
| `unlock [--ttl 8h] [--all]`, `lock [--all]`, `status` | the unlock agent: holds the key in memory, one per vault |
| `ls [PATH]`, `show NAME [-c]` | list; print, or copy to the clipboard (cleared after 45s) |
| `insert NAME [-m] [-e] [-f] [-k KW] [-d DESC]` | add a secret from a hidden prompt or stdin |
| `import [FILE…] [-f] [--dry-run]` | move `.env` files into the vault (`.env.<env>` to that environment) |
| `request NAME [-f] [-k] [-d]` | ask the person at this machine for a value in a dialog; for agents |
| `generate NAME [LEN] [-n] [-c] [-i] [-f] [-q] [-k] [-d]` | random secret (25 characters by default; `-n` no symbols, `-i` replace the first line only) |
| `edit NAME` | `$EDITOR` on a private temp file |
| `find`, `grep`, `info`, `tag [-r] [--host H] [--expires D] [--exposed W]` | discovery and metadata; `--host` makes the secret a placeholder for agents, usable only with that host |
| `needs` | the secrets `.pazz-needs` names, and which are missing |
| `rm [-r] [-f]`, `mv [-f]`, `cp [-f]` | manage (metadata follows) |
| `run [--only NAME…] [--no-mask] -- CMD` | run with the scope's secrets (or only those named) as env vars |
| `scan [PATH…] [--staged] [--agents]` | find stored values in files, commits about to happen, agent transcripts |
| `history NAME`, `restore NAME COMMIT`, `log [-n N]` | versions of a secret; agent and container activity |
| `doctor` | check the vault, this directory and the agents' setup |
| `--env ENV` (any command), `env set/unset/ls/protect/unprotect` | environments |
| `git …`, `sync [--all] [--prefer local\|remote]` | git in the vault; verified sync |
| `autosync on [--every MIN]`, `autosync off`, `autosync status` | sync every vault in the background |
| `fingerprint`, `init --remote URL --fingerprint CODE` | compare who can read and sign a vault between machines |
| `trust [-y]`, `resign [-y]`, `verify` | review trust changes; re-sign after review; check integrity |
| `vault add NAME [--path P]`, `vault ls`, `vault rm NAME`, `bind VAULT [PATH]`, `unbind [PATH]`, `scope set/unset/ls`, `which [--scope]` | vaults, bindings, scope names |
| `claude [--allow-env E] [--allow-protected E] [--confirm] [-- ARGS]`, `codex …` | start the agent sandboxed, with a private broker |
| `container [NAME] [--allow-env E] [--allow-protected E] [--confirm] [--background] [--wait]` | serve this project's secrets to its dev container |
| `deploy add NAME --path P [--out F] [--days N]`, `deploy ls`, `deploy rm NAME` | machine keys that read one folder (you, on your machine) |
| `deploy serve [--socket S] [--for UID]`, `deploy run -- CMD` | use one in a deployment (`PAZZ_DEPLOY`, `PAZZ_DIR`) |
| `broker --for USER --allow DIR… [--allow-env E] [--allow-protected E --confirm] [--include-parents] [--no-hosted] [--socket S]` | serve an agent running as another OS user |
| `guard claude [--user]`, `guard codex`, `hook`, `agent-docs [--write]` | agent setup |
| `completions SHELL` | shell completions (bash, elvish, fish, powershell, zsh) |

Aliases: `list` (`ls`), `search` (`find`), `add` (`insert`), `remove`/`delete` (`rm`), `rename` (`mv`), `copy` (`cp`).

Environment variables:
- `PAZZ_DIR`: store location of the default vault (default `~/.pazz-store`). Other vaults live in `~/.pazz-stores/<name>`.
- `PAZZ_ENV`: the environment to use.
- `PAZZ_VAULT`: the vault to use.
- `PAZZ_PASSPHRASE_STDIN=1`: read the passphrase from stdin, for scripts.
- `PAZZ_REVEAL=1`: allow printing values without a terminal.
- `PAZZ_BROKER`: talk to a broker, dev container host or deployment sidecar instead of a local vault.
- `PAZZ_DEPLOY` / `PAZZ_DEPLOY_FILE`: a deployment's token, for `pazz deploy serve` and `pazz deploy run`.
- `PAZZ_CONTAINER_ENGINE`: `docker` or `podman` for `pazz container` (default: whichever is found first, in that order).

`PAZZ_PASSPHRASE_STDIN` and `PAZZ_REVEAL` are ignored inside agent sessions.

## Use with care

pazz lowers the risk of using AI agents around credentials. It does not remove it, and no tool can.

- **Agents are not deterministic, and they can be manipulated.** Content they read (code, issues, web pages, tool output) can carry instructions (prompt injection). pazz's boundaries are enforced by the OS and the broker rather than by the model's judgment, but an agent can still misuse whatever it is allowed to reach.
- **Whatever an agent sees leaves your machine.** Prompts, tool output and file contents go to the model provider and may be kept in transcripts and logs, under that provider's policies.
  - Don't paste secrets into a chat. Use `pazz insert` in your own terminal, or let the agent `pazz request` them.
  - If a secret did reach a conversation, treat it as exposed and rotate it.
- **Values used by a command are visible to that command.** Code an agent runs with `pazz run` can read the values it was given, and could send them anywhere its network access allows. Host-tagged tokens under Claude Code are the exception.
- **Keep access small.**
  - Prefer `pazz claude` / `pazz codex` over unsandboxed sessions, and keep production environments protected.
  - Give agents credentials with the least power the task needs: test-mode keys, read-only tokens, short lifetimes, per-project accounts.
- **Review what agents did.** Check their commits, `pazz git log` for vault changes, and `pazz log`. Run `pazz scan --agents` now and then.
- **Re-check after upgrades.** Sandbox settings are vendor configuration and change between releases. Re-run `scripts/e2e-agents.sh` after updating Claude Code or Codex.
- **About pazz itself:**
  - It was designed and written with substantial help from AI coding agents, directed and checked by a human. It has not been independently audited.
  - Do your own internal security review before you use it, and have it independently audited before relying on it for credentials that matter. Check the code, the threat model in [SECURITY.md](SECURITY.md) and the known limitations against your own needs; [docs/AUDIT.md](docs/AUDIT.md) is a starting point.
  - Use your own judgment, and common sense.

### No warranty, no liability

pazz is free, open-source software, provided **"as is", without warranty of any kind**, express or implied. That includes fitness for a particular purpose, security, and freedom from defects. **In no event shall the authors or contributors be liable** for any claim, damages or other liability, including data loss, breaches or disclosure of secrets, arising from the software or its use. The [MIT](LICENSE-MIT) and [Apache-2.0](LICENSE-APACHE) licences (sections 7 and 8) state these terms, and they govern. Nothing in this README or the docs is a promise or warranty. Descriptions of what pazz does, or of the practices it follows, describe its design, not guarantees.

You are responsible for:
- deciding whether pazz fits your use, including your own security review and any audit;
- protecting your passphrase, keys, tokens and devices;
- backing up your vault;
- rotating credentials that may have been exposed.

## Feedback

Feedback is welcome: ideas, questions, bug reports, and especially anything you find in your own review. Open an [issue](https://github.com/inzinity/pazz-cli/issues/new/choose). Report security problems privately (see below), never in a public issue.

## Security

Report vulnerabilities privately through a GitHub security advisory, not a public issue. [SECURITY.md](SECURITY.md) has the threat model, controls and known limitations; [docs/README.md](docs/README.md) indexes the rest of the documentation, including the [audit package](docs/AUDIT.md).

## Development

```sh
scripts/ci.sh                         # format, lint, cargo deny, all tests; this OS plus Linux in a container
git config core.hooksPath .githooks   # run it before every push
```

Tests never touch your real vaults: each gets its own HOME, sockets and git remotes. GitHub CI adds the Windows build and runs when a pull request to `main` is approved, or by hand. [CONTRIBUTING.md](CONTRIBUTING.md) maps tests to areas and lists the end-to-end checks; [docs/AUDIT.md](docs/AUDIT.md#architecture) describes every module.

## License

Created by [Stefan Zvonar](https://github.com/stefanzvonar).

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT), at your option. Unless you state otherwise, any contribution you intentionally submit for inclusion is dual-licensed as above, without additional terms or conditions.

Both licences disclaim all warranties and limit liability; see [No warranty, no liability](#no-warranty-no-liability).
