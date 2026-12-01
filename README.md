<p align="center">
  <img src="docs/assets/logo.svg" alt="pazz" width="300">
</p>

<p align="center">
  <b>Secrets your AI agents can use, but never see.</b><br>
  Guardrails between coding agents and your credentials: no <code>.env</code> files, nothing for the agent to read or leak.<br>
  Over your own git-synced vault, or the secrets store you already use.
</p>

<p align="center">
  <a href="#license"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue"></a>
  <a href="docs/compatibility.md"><img alt="Platforms: macOS, Linux, WSL2, Windows (partial)" src="https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20WSL2%20%7C%20Windows%20(partial)-555"></a>
  <img alt="Status: pre-1.0" src="https://img.shields.io/badge/status-pre--1.0-orange">
  <a href="https://github.com/inzinity/pazz-cli/releases"><img alt="Release" src="https://img.shields.io/github/v/release/inzinity/pazz-cli?include_prereleases&sort=semver"></a>
</p>

<p align="center">
  <a href="#who-its-for">Who it's for</a> ·
  <a href="#install">Install</a> ·
  <a href="#use-cases">Use cases</a> ·
  <a href="#the-commands-youll-use">Commands</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#sandboxed-sessions">Agents</a> ·
  <a href="docs/README.md">Docs</a> ·
  <a href="SECURITY.md">Security</a>
</p>

> [!NOTE]
> Pre-1.0 and not yet audited: a best effort to reduce risk. Use at your own discretion.

More and more agents do real work with real access: coding agents beside you, and deployed agents in CI, containers and servers that need current credentials, as they change, to do their job. Developers need the same access to troubleshoot, debug and analyse real data until a problem is solved. pazz lets both use secrets safely, without them ending up in chat logs, transcripts or the wrong hands.

pazz is opinionated: it is built on Anthropic's and OpenAI's published guidance and best practice for agents and credentials. Sandbox the agent, keep credential files out of its reach, give it the least it needs for no longer than it needs it, and keep credentials outside its boundary, adding them on the way out. An [industry review in September 2026](https://riptides.io/blog/ai-coding-agent-sandboxes-compared/) found that in every coding agent's built-in sandbox the credentials still reach the commands the agent runs. pazz's broker and placeholders address exactly that. They protect what pazz holds: other credential files in your home folder (`~/.aws`, `~/.ssh`, CLI logins) stay readable to an agent in Claude Code's sandbox unless you use a deny-by-default sandbox such as nono ([how the pieces fit](docs/sandboxed-agents.md#how-the-pieces-fit)).

Your agent needs the database URL to run migrations. It shouldn't see it, print it into the chat log, or wander into your other clients' credentials. pazz makes the safe path the easy one:

```sh
pazz claude                      # Claude Code in its sandbox; pazz is its only way to secrets
pazz run -- npm run migrate      # $DB_URL is injected; any echo of it comes out as ***
```

## Why pazz

pazz is the guardrail between an agent and your credentials. It comes with a simple vault of its own, encrypted files in a git repo you own and synced across your machines, so you need nothing else. Already use 1Password or HashiCorp Vault? pazz sits in front of that instead:

- **Agents use credentials without seeing them.** `pazz claude` and `pazz codex` start the agent in its own OS sandbox, where no store, key or login is in reach and pazz is the only way to secrets. Commands get values, output is masked as `***`, and API keys and Postgres URLs reach the agent only as placeholders that work at their own host.
- **No more `.env` files.** Plaintext `.env` files are readable by every agent, script and stray commit. pazz keeps secrets encrypted in your vault and settings (ports, URLs, flags) in a committed `pazz.toml`, and `pazz run` gives a command both; `pazz import` moves your existing files in.
- **Placeholders for API keys and databases.** A key tagged with its host never enters the sandbox: the agent holds a placeholder that is swapped for the value only on requests to that host. A tagged Postgres URL works the same way: pazz logs in for the agent.
- **Production stays out of reach.** Agents get `dev` and `test`; `prod` opens only when you allow it for one session: to run with, and to add new entries you approve one at a time, never to replace or remove what is there.
- **Nothing in the chat log.** Agents ask for missing keys in a dialog they can't read, a prompt guard stops you pasting one by mistake, and `pazz scan` finds your actual values leaked into files, commits and transcripts.
- **Keep the store you have.** On 1Password, HashiCorp Vault or OpenBao, pazz fronts it for agents: values, access control and audit stay where they are. Vault and OpenBao are built in, 1Password and Himitsu come as ready helpers, and any other store connects through a small helper ([backend vaults](docs/backends.md)).
- **Or a vault of your own, synced everywhere.** For your own projects: plain [age](https://age-encryption.org) files in a git repo you own, synced to each machine you develop on and to the agents you deploy, recoverable without pazz, with a signed manifest that catches tampering and rollback. No account or server to run.
- **One tool for the whole path.** Your laptop, dev containers, CI and deployed agents, under the same rules.

<p align="center">
  <img src="docs/assets/demo.gif" alt="A terminal session: moving .env and .env.prod into pazz, tagging a Stripe key so agents get a placeholder, running a migration with masked output, Claude Code in its sandbox running the migration, being refused prod and declining to reveal secrets, and pazz scan finding a leaked value in a log" width="800">
</p>

## Who it's for

| Use | Fit | Notes |
|---|:-:|---|
| A developer's own machines (macOS, Linux) | yes | Built for this. Sandboxed sessions verified end to end with Claude Code and Codex on macOS; on Linux, Claude Code's sandbox [blocks the broker socket](docs/sandboxed-agents.md#limitations); other sandboxes with nono; dev containers with podman on macOS, Windows through WSL2. |
| Deployed agents, CI, cloud dev environments | yes | Verified with real containers (sidecar + agent), and the documented Kubernetes pod runs under `podman kube play`; not yet on a real cluster. |
| Small teams sharing a vault | yes | Through git, with recipients per folder or environment. Anyone who can sign the vault can change it. |
| Teams on an enterprise secrets store | partly | pazz can front the store for agents: HashiCorp Vault and OpenBao built in, others through a helper. SSO, central policy, audit and offboarding remain the store's. pazz itself has no independent audit yet. |
| Native Windows (outside WSL2) | partly | The vault, git sync, `run` and `scan` work; no OS sandbox, so `pazz claude` and `pazz codex` run the agent in a [container](docs/dev-containers.md#pazz-claude-and-pazz-codex-on-windows) that mounts only the project. See [compatibility](docs/compatibility.md). |
| Browser logins, autofill, phones | no | Use a full password manager; pazz is for developer and agent secrets. |

## Use cases

- **Let a coding agent run your app with real credentials.** Migrations, tests, seed scripts and local servers get their values through `pazz run`; the agent never sees them and the chat log never holds them.
- **Give agents API keys and databases they can't read.** Tag a key or a Postgres URL with its host and the agent only ever holds a placeholder that works there: API calls get the real key on the way out, and pazz logs in to the database for it. In Claude Code, Codex or anything else behind pazz's broker.
- **Troubleshoot, debug and analyse with real data.** Query a staging database, call an API or replay a failing job while you and your agent chase a problem; anything echoed back comes out as `***`.
- **Keep production out of reach.** Agents work in `dev` and `test`; `prod` opens only when you allow it for one session, and you approve each use: running with it, or adding a new entry. Nothing in it is replaced or removed.
- **Keep your secrets store.** Keep values in 1Password, HashiCorp Vault, OpenBao or your own server, and let pazz front it for agents.
- **Run your own projects on several machines and deployed agents.** The git vault syncs the same secrets to your laptop, desktop and servers, and deployed agents pick up rotated values on their own, with nothing to host or sign up for.
- **Get rid of `.env` files.** `pazz import` moves them into the vault, and `pazz scan` finds values left behind in files, staged commits and agent transcripts.
- **Give an agent a key it doesn't have yet.** `pazz request` asks you in a dialog; the value goes straight to the vault, never through the conversation.
- **Work for several clients or projects.** Each project sees only its own secrets, with separate vaults per client if you like.
- **Run agents in dev containers, CI and servers.** The key stays on your machine for containers; deployments get an expiring, read-only key for one folder.

## The commands you'll use

| Command | Does |
|---|---|
| `pazz init` | create your vault, once per machine (`--github` makes a private repo for it) |
| `pazz insert NAME` / `pazz import` | add a secret from a hidden prompt; move `.env` files into the vault |
| `pazz set NAME VALUE` | add a setting (not a secret) to the project's committed `pazz.toml` |
| `pazz run -- CMD` | run a command with this project's secrets as env vars, output masked |
| `pazz claude` / `pazz codex` | start the agent in its sandbox, with pazz as its only way to secrets |
| `pazz tag NAME --host HOST` | agents get a placeholder that works only on requests to that host |
| `pazz ls` / `pazz find WORD` | see what's stored, or search names, keywords and descriptions |
| `pazz scan` | find stored values leaked into files, commits or agent transcripts |
| `pazz sync` | pull, verify and push the vault |

Everything else is in [Advanced](#advanced).

## Compared with other tools

| | Password managers with agent access (Bitwarden Agent Access, 1Password) | Credential gateways (Infisical Agent Vault, OneCLI) | Encrypted files in git | **pazz** |
|---|---|---|---|---|
| Where values live | the vendor's vault | your secrets manager | your repo | **your git repo by default, or the store you already run** |
| Agent never holds API keys | 1Password through its integrations; `aac run` hands the command the real value | **yes**: placeholders swapped at a proxy | no | **yes**: placeholders, for any agent, at the API's own address |
| Databases without the password | no | Infisical: yes | no | **yes, Postgres**: pazz logs in for the agent |
| Agent's sandbox set up for you | no | no ("not a sandbox") | no | **yes**: `pazz claude`, `pazz codex`; or inside nono and others |
| Production kept from agents | per vault, by you | per policy | no | **built in**: protected environments |
| Account or server needed | yes | a gateway to run | no | **no**, unless you choose a backend store |
| Tamper and rollback detection on sync | vendor-side | vendor-side | no | **yes** (git vault): signed manifest, verified merge |
| Leak scan of actual values | no | no | no | **yes**, files, commits and agent transcripts |
| Recoverable without the tool | export | export | yes | **yes**: plain age files |
| Independent audit, SSO, central policy | **yes** | **yes** (Infisical) | partly | not for pazz itself; SSO and policy stay with a store pazz fronts |

**Already on 1Password or a similar manager?** Keep it: it is the better place to store, share and audit secrets. What it doesn't do is stand between an agent and the vault. An agent running where `op` works can call it too: the Touch ID prompt doesn't say whether you or the agent asked, a service-account token in the environment is the agent's to read, and nothing ties it to one project or keeps it from production. pazz adds that boundary, with your 1Password vault behind it ([1Password as the store](docs/backends.md)).

The established tools are audited and have teams behind them; some are in preview. pazz is young and unaudited. What it brings together is the boundary around the agent: its sandbox set up for you, a broker as the only route to secrets, production out of reach, and placeholders for API keys and databases that work for any agent, over a vault you own or in front of the store you already have. Details and sources: [docs/agents-and-credentials-2026.md](docs/agents-and-credentials-2026.md).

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

What works on which platform, and when it was last checked: [docs/compatibility.md](docs/compatibility.md).

Guides: [sandboxed agents](docs/sandboxed-agents.md), [backend vaults](docs/backends.md), [dev containers](docs/dev-containers.md), [deployed agents and CI](docs/deployed-agents.md), [separate OS user](docs/agent-isolation.md).

## Install

Check [what works on your platform](docs/compatibility.md) first: macOS, Linux, WSL2 and native Windows differ, most of all for sandboxed agents.

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/inzinity/pazz-cli/main/scripts/install.sh | sh   # macOS, Linux, WSL2
brew install inzinity/tap/pazz                                                                # Homebrew
cargo install --git https://github.com/inzinity/pazz-cli                                      # from source (Rust 1.88+)
```

Native Windows has no installer or Homebrew build: use `cargo install` with the MSVC toolchain. It runs the vault, git sync, `run`, `scan` and `pazz container`, and runs `pazz claude` / `pazz codex` in a container rather than a sandbox ([details](docs/compatibility.md#native-windows-detail)).

The installer picks the right build, checks its SHA-256 and installs to `~/.local/bin` (`PAZZ_INSTALL_DIR` changes that, `PAZZ_VERSION=vX.Y.Z` picks a release). Releases are GitHub pre-releases plus a Homebrew tap; pazz isn't on crates.io. Every archive carries a build-provenance attestation ([verifying a download](docs/RELEASING.md#verifying-a-download)).

You also need `git`. `gh` is optional; `pazz init --github` uses it to create the vault repo.

## Quick start

```sh
pazz init --github          # create a vault and a private GitHub repo for it
pazz unlock --ttl 8h        # enter your passphrase once; a background agent holds the key in memory

cd ~/Projects/myapp
pazz import                                         # .env into the vault (name .env.<env> files to import those); delete the files after
pazz set PORT 3000                                  # a setting, not a secret: goes in pazz.toml, committed
pazz insert db-url -k postgres -d "app database"    # hidden prompt, or piped stdin
pazz --env prod insert db-url                       # a different value for prod
pazz tag stripe-key --host api.stripe.com          # agents get a placeholder, never the key
pazz run -- npm test                                # shared value as $DB_URL
pazz run --env prod -- ./deploy.sh                  # prod value
pazz claude                                         # or pazz codex: the agent in its sandbox
pazz sync                                           # pull, verify, merge, push
pazz doctor                                         # anything to fix?
```

Already running HashiCorp Vault or OpenBao? Skip `init` and `unlock`:

```sh
pazz vault add team --backend vault --backend-arg addr=https://vault.example.com
pazz bind team ~/Projects/myapp
```

On another machine, run `pazz init --remote <repo-url> --fingerprint "<code>"`, where the code is what `pazz trust fingerprint` prints on your first machine (after a `pazz sync` there), then `pazz unlock` with the same passphrase. The fingerprint makes sure nobody who can push to the remote has added a reader or signer of their own.

## How it works

```mermaid
flowchart LR
    subgraph you["Your machine"]
        unlock["Unlock agent<br/>key in memory"]
        broker["Broker<br/>one per agent session"]
        store[("Git vault: age files<br/>+ signed manifest")]
        subgraph sandbox["Agent's OS sandbox"]
            agent["Claude Code / Codex"] --> cmd["pazz run -- npm test"]
        end
    end
    remote[("Your git remote")]
    backend[("Or: a backend store<br/>Vault, OpenBao, 1Password, helper")]
    cmd -- "only route to secrets" --> broker
    broker --> unlock
    broker --> store
    broker -.-> backend
    store <-- "verified sync" --> remote
    cmd -. "denied" .-x store
    cmd -. "refused" .-x unlock
```

- **At rest:** by default every secret is an age file in a git repo you own, under a signed manifest. A backend vault leaves values in your store.
- **In use:** `pazz run` hands values to one command as environment variables and masks them in its output as it streams.
- **With agents:** the agent runs in its OS sandbox, and a per-session broker is the only way to secrets. It serves one project and its allowed environments, and never returns a value except to `pazz run`'s command. Host-tagged API keys and Postgres URLs reach the sandbox only as placeholders.
- **In dev containers and deployments:** the same broker, served over the container engine's `exec` pipe or by a sidecar with a read-only machine key for one folder.

Goals, diagrams and trust boundaries: [docs/architecture.md](docs/architecture.md).

## Advanced

### Organising secrets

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
- **Environments.** `pazz --env prod insert db-url` writes `myapp/@prod/db-url`; `pazz run --env prod` uses it in place of `myapp/db-url`, and falls back to shared values otherwise. `--env none` forces shared values. Recipients can differ per environment (`pazz init -p @prod -r <ops-team-key>`). `prod`, `production` and `live` are **protected**: agents can't read, run with or modify them, unless you open one for a session (`--allow-protected`), and then only to run with it and add approved new entries. Environment names are yours; protect any other that holds real data, such as `uat`. `pazz env protect uat --team` protects it for everyone using the vault (a signed change teammates review); without `--team`, on this machine only. Protection keeps agents out; to keep a teammate out of prod, give `@prod` its own readers (`pazz init -p @prod -r <key>`). Shared values reach agents and every environment, so keep them dev-grade: a credential that can reach production (an Azure service principal with rights on the prod subscription) goes in `@prod`, and pazz asks before storing a shared value beside a protected environment (`--env none` stores it shared on purpose). See [docs/environments.md](docs/environments.md).
- **Keywords and descriptions** are signed but stored in plaintext, so pazz refuses anything that looks like a credential. `pazz find <word>` searches them without decrypting.
- **Vaults.** Each has its own repo, key, passphrase and unlock timeout, or its own backend store. Once you have more than one, an unbound directory is an error, and without a terminal only the vault bound to the current directory is reachable.

```sh
pazz init --vault acme --github                         # a git vault, in a private repo named pazz-acme
pazz vault add team --backend vault --backend-arg addr=https://vault.example.com   # a backend vault
cd ~/Projects/acme && pazz bind acme                    # this directory and below
pazz which                                              # which vault applies here
```

#### Organising vaults

Make a vault a **trust boundary**: who may read it, and what you could hand over or revoke on its own. Use scopes, not vaults, to separate projects inside one boundary. A vault per project only multiplies passphrases, and shared values then have to be copied and rotated everywhere.

- One vault for everything one owner holds together: your business or yourself.
- One vault for each client, and for each project you might sell or give away.
- One for a team, only if others need to read it.

Name a vault for its owner (`inzinity`, `acme`, `myapp`), and its repo `pazz-<vault>`: private, in the account or organisation that owns it. `pazz init --vault acme --github` creates exactly that. Anyone who can read a repo sees the names and plaintext metadata of its secrets, so a vault shared with someone should hold only what they may know exists. To hand a vault over, transfer its repo and give the new owner a new passphrase; rotate its keys afterwards, since you have seen the old ones.

### Sandboxed sessions

```sh
cd ~/Projects/myapp
pazz claude                 # or: pazz codex; anything after -- goes to the agent
pazz claude --confirm       # approve each release in a dialog (and Touch ID on macOS): once, or for the session
pazz claude --allow-protected prod   # prod for this session only: run with it and add new entries, never replace or remove, each approved
```

Without prompting you, the agent can find, use, create, store, tag and remove this project's secrets, import its `.env` files, set settings in `pazz.toml`, see what its `[needs]` lists as missing, and `pazz request` a value you type into a dialog outside the sandbox. It is never shown a stored value: only `pazz run` receives values, for the command it starts, with output masked. The sandbox denies the vault, key and config; the unlock agent refuses sandboxed callers; pazz refuses to start a session it can't keep sandboxed. Details: [docs/sandboxed-agents.md](docs/sandboxed-agents.md).

### Placeholders

```sh
pazz tag stripe-key --host api.stripe.com      # API key: real value only on requests to Stripe
pazz tag database-url --host db.internal       # Postgres URL: pazz logs in for the agent
pazz tag image-key --host api.example.com --reach '*.cdn.example.com'  # sandbox may also reach the CDN, which never gets the key
```

The agent's commands then get placeholders. Requests to `api.stripe.com` carry the real key, added by Claude Code's own proxy or by pazz's broker; programs reach the API at its normal address, or through `$STRIPE_KEY_BASE_URL`. `$DATABASE_URL` points at a local port where pazz logs in to the real Postgres with the real password. Tagged AWS keys work in Claude Code sessions, which re-sign requests. `pazz insert` and `import` suggest `--host` for recognisable keys. Dev containers, and `pazz run` in your own terminal, get values. See [placeholders](docs/sandboxed-agents.md#placeholders).

### Other sandboxes and separate OS users

`pazz broker`, running as you outside the sandbox, serves only the directories and environments you allow; the agent reaches it through `PAZZ_BROKER`:

```sh
mkdir -m 700 -p ~/.pazz-run
pazz broker --for "$(id -u)" --allow ~/Projects/myapp --socket ~/.pazz-run/myapp.sock
# in the agent's sandbox, with only that socket allowed:
PAZZ_BROKER="$HOME/.pazz-run/myapp.sock" pazz run -- npm test
```

This is how pazz works with [nono](https://nono.sh), if you want it: nono sandboxes the agent and every tool it runs, pazz supplies the secrets. `pazz claude` and `pazz codex` alone are simpler and use each agent's own sandbox; nono adds one policy across any agent, per-tool network rules and an audit trail ([with or without nono](docs/sandboxed-agents.md#with-or-without-nono)). For an agent without a sandbox of its own, use nono.

The same works for an agent running as its own OS user (`--for pazzagent`). See [inside another agent sandbox](docs/sandboxed-agents.md#inside-another-agent-sandbox) and [docs/agent-isolation.md](docs/agent-isolation.md).

### Dev containers

```jsonc
// .devcontainer/devcontainer.json
"features": { "ghcr.io/inzinity/pazz-cli/pazz:0": {} },
"initializeCommand": "pazz container --background"
```

Inside, `pazz run`, `pazz claude` and `pazz codex` work as usual, for this project only; the vault and key stay on your machine. See [docs/dev-containers.md](docs/dev-containers.md).

### Deployed agents and CI

```sh
pazz deploy add myapp-prod --path @prod --out myapp-prod.token   # a key that reads @prod only, for 90 days
pazz deploy serve --for 1000 --refresh 5m           # in the deployment: a sidecar for the agent's uid that follows rotations; the agent sets PAZZ_BROKER
pazz deploy run -- ./deploy.sh                      # or a CI step
```

The same works across a fleet: many sites, each running from its own verified copy of one central vault repo. Rotate a secret once, and every site serves the new value within its refresh interval; a site that can't reach the repo keeps serving the last state it verified.

```mermaid
flowchart LR
    you["You: pazz insert -f, pazz sync"] --> repo[("Vault repo<br/>(signed, encrypted)")]
    repo -- "pull every 5m, verify" --> a["Site A: sidecar + agents"]
    repo -- "pull every 5m, verify" --> b["Site B: sidecar + agents"]
    repo -- "pull every 5m, verify" --> c["Site C: sidecar + agents"]
```

What to plan for at scale (restarts, pull load, one token per role or per site, logs) is in [Running a fleet](docs/deployed-agents.md#running-a-fleet).

To keep CI's own copies in step with the vault, push them from the project directory. Rotate a key in the vault, then:

```sh
pazz --env prod push github --github-env production --dry-run   # names only, nothing sent
pazz --env prod push github FLY_API_TOKEN --github-env production
```

`pazz push github` sends each value to `gh secret set` on its standard input (never as an argument, never printed) for the repository of the current directory, or `--repo OWNER/REPO`. Without `--github-env` the secrets are set for the whole repository, and every GitHub environment can read them: pass it for production values. It asks first (`--yes` skips that), refuses names GitHub rejects (such as a `GITHUB_` prefix), and only a person can run it, never an agent session or the broker. It needs the GitHub CLI logged in with access to the repository's secrets. pazz cannot read GitHub secrets back, so it cannot tell whether CI already holds the same value.

The deployment can't change the vault or read any other folder; `pazz deploy rm` revokes it. `pazz deploy` works with pazz's own git vault only; deployments from a vault in another store (Vault, 1Password, …) aren't supported yet. Kubernetes, Compose and CI examples: [docs/deployed-agents.md](docs/deployed-agents.md). To watch it work, [examples/chatbot](examples/chatbot) runs a web chatbot whose container never holds its API key, then plays a compromised bot trying to steal it.

### Two ways to run an agent

Both keep stored values out of the chat: `pazz run` masks output, and `pazz show` and friends are refused for agents. They differ in what happens when an agent goes wrong or is tricked.

| | **Plain** (`claude`, `codex`) | **Sandboxed** (`pazz claude`, `pazz codex`) |
|---|---|---|
| **Setup** | `pazz unlock`, and `pazz agent-docs --write` once per project | Nothing: pazz starts the agent with its instructions and unlocks for the session only |
| **Values in the chat** | Never shown: reveal gate, masking, tool-call hook | Never shown, same checks |
| **Accidents and prompt injection** | Stopped by the hook, scope confinement and masking | Same, plus the OS refuses what the agent isn't meant to do |
| **An agent set on evading** | Not stopped: it runs as you, and the unlocked vault is within reach | The vault, key and other projects are out of reach |
| **Your other credentials** (`gh`, SSH keys, cloud CLIs) | Readable and usable | `also readable` lists what is still readable; network limited to tagged hosts |
| **Dev servers, tests, ports, file watching** | As normal | Work, but every new tool can need a setting, and tools that call other hosts (`gh`) or check TLS themselves may not |
| **Best for** | Your own repos and everyday work, where the aim is no accidental leaks | Untrusted repos, agents that read web pages or other outside content, anything near production credentials |

Pick per project, and move between them freely: the vault and tags are the same. If you run plain agents, keep the vault locked when you aren't working (`pazz lock`), keep other credentials out of plain files (move `gh` and cloud tokens into the vault), and use a sandboxed session wherever the agent reads content you didn't write.

#### Plain agents in detail

An agent started directly, without `pazz claude` or `pazz codex`, still meets pazz's reveal gate, scope confinement and masking: pazz refuses to reveal values, keeps it to the current scope, refuses protected environments and changes to access rules, and masks `run` output. These stop accidents and prompt injection, **not** an agent running as you that sets out to evade them. Only a sandboxed session keeps the vault out of its reach. `pazz agent-docs --write` puts pazz's instructions in `AGENTS.md` and links `CLAUDE.md` to it.

### Keeping secrets where they belong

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

### Secrets and settings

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

`pazz scan` looks for your actual values and their common encodings, prints names and places only, and only you can run it. A project can list the secrets it needs under `[needs]` in `pazz.toml` (names only); `pazz needs` and `pazz run` say what's missing. `pazz doctor` lists anything exposed, expired or expiring.

### Syncing

`pazz sync` (or `--all`) pulls and pushes a git vault. Before anything touches your working tree it verifies the remote's signed manifest, refuses an older state than this machine has seen, works out the exact three-way merge result and resets if the files don't match. Conflicting changes stop it until you choose `--prefer local|remote`; a change to who can read or sign stops it until you review it with `pazz trust`. `pazz autosync on --every 15` runs it in the background (launchd or a systemd timer) and stops at anything that needs you. Backend vaults have nothing to sync: the store is the source.

### Recovery without pazz

A git vault is plain [age](https://age-encryption.org) files, so you never depend on pazz to get your secrets back:

```sh
age -d -o key.txt ~/.pazz-store/.identity.age    # asks for your vault passphrase
age -d -i key.txt ~/.pazz-store/Projects/myapp/db-url.age
rm key.txt
```

`tests/interop.rs` checks this exact path on every CI run.

### Commands

| Command | Does |
|---|---|
| `init [--vault N] [--github [REPO]] [--remote URL]` | create a git vault, or clone one |
| `init -p PATH -r KEY…` | set the recipients for a sub-folder or environment (re-encrypts; keeps your key) |
| `unlock [--ttl 8h] [--all]`, `lock [--all]`, `status` | the unlock agent: holds the key in memory, one per vault |
| `ls [PATH]`, `show NAME` | list; print a value (refused to agents) |
| `insert NAME [-m] [-e] [-f] [-k KW] [-d DESC]` | add a secret from a hidden prompt or stdin |
| `import [FILE…] [-f] [--dry-run]` | move `.env` files into the vault (`.env.<env>` to that environment) |
| `request NAME [-f] [-k] [-d]` | ask the person at this machine for a value in a dialog; for agents |
| `allow host NAME…`, `allow tls-compat`, `allow local-ports`, `allow rm KIND [VALUE]`, `allow ls` | what this project's `pazz claude` sessions may do beyond the defaults: reach a host, use Claude Code's weaker network isolation so `gh` can verify TLS, or listen on local ports for a dev server. Each lasts 30 days unless you give `--days N` or `--forever`; `allow ls` shows until when. Yours to set; an agent can't |
| `request-access [host NAME]… [tls-compat] [local-ports] [-w WHY]` | from a sandboxed session: ask you to allow those in one dialog (for 30 days); when you exit, `pazz claude` offers to resume the conversation with them |
| `generate NAME [LEN] [-n] [-i] [-f] [-q] [-k] [-d]` | random secret (25 characters by default; `-n` no symbols, `-i` replace the first line only) |
| `edit NAME` | `$EDITOR` on a private temp file |
| `find`, `info`, `tag [-r] [--host H] [--expires D] [--exposed W]` | discovery and metadata; `--host` makes the secret a placeholder for agents, usable only with that host |
| `needs` | the secrets `[needs]` in `pazz.toml` names, and which are missing |
| `set NAME VALUE [--force]`, `unset NAME`, `settings` | settings in `pazz.toml`: plain values `pazz run` passes unmasked; `--env E` for one environment |
| `push github [NAME…] [--repo OWNER/REPO] [--github-env ENV] [--dry-run] [-y]` | set the scope's secrets as GitHub Actions secrets through `gh`; people only |
| `rm [-r] [-f]`, `mv [-f]`, `cp [-f]` | manage (metadata follows) |
| `run [--only NAME…] [--no-mask] -- CMD` | run with the scope's secrets (or only those named) as env vars, output masked |
| `scan [PATH…] [--staged] [--agents]` | find stored values in files, commits about to happen, agent transcripts |
| `history NAME [--restore COMMIT]`, `log [-n N]` | versions of a secret, or put back a signed earlier one; agent and container activity |
| `doctor` | check the vault, this directory and the agents' setup; for protected environments, who besides their own readers can decrypt them and which values are due for rotation |
| `--env ENV` (any command), `env set/unset/ls/protect/unprotect [--team]` | environments; `--team` changes the vault's own protected list |
| `git …`, `sync [--all] [--prefer local\|remote]` | git in the vault; verified sync |
| `autosync on [--every MIN]`, `autosync off`, `autosync status` | sync every vault in the background |
| `trust fingerprint`, `init --remote URL --fingerprint CODE` | compare who can read and sign a vault between machines |
| `trust [-y]`, `trust resign [-y]`, `trust verify`, `trust window [DAYS]` | review trust changes (and sign them); re-sign after review; check integrity; how long each signed state stays valid for deployments (default 14 days) |
| `vault add NAME [--path P]`, `vault ls`, `vault rm NAME` | register git vaults |
| `vault add NAME --backend vault\|HELPER [--backend-arg ARG…]` | a vault in HashiCorp Vault, OpenBao or another store ([backends](docs/backends.md)) |
| `bind VAULT [PATH]`, `unbind [PATH]`, `scope set/unset/ls`, `which [--scope]` | bindings and scope names |
| `claude [--allow-env E] [--allow-protected E] [--confirm] [-- ARGS]`, `codex …` | start the agent sandboxed, with a private broker |
| `container [NAME] [--allow-env E] [--allow-protected E] [--confirm] [--background] [--wait]` | serve this project's secrets to its dev container |
| `deploy add NAME --path P [--out F] [--days N]`, `deploy ls`, `deploy rm NAME` | machine keys that read one folder (you, on your machine) |
| `deploy serve [--socket S] [--for UID] [--refresh 5m] [--allow-expired]`, `deploy run -- CMD` | use one in a deployment (`PAZZ_DEPLOY`, `PAZZ_DIR`); `--refresh` follows rotations; `--allow-expired` (a person, in an emergency) starts from a vault state whose signature has expired |
| `broker --for USER --allow DIR… [--allow-env E] [--allow-protected E --confirm] [--include-parents] [--no-hosted] [--socket S]` | serve an agent in another sandbox or OS account |
| `hook`, `agent-docs [--write]` | tool-call check for sandboxed sessions; agent instructions in `AGENTS.md` |
| `completions SHELL` | shell completions (bash, elvish, fish, powershell, zsh) |

Aliases: `list` (`ls`), `search` (`find`), `add` (`insert`), `remove`/`delete` (`rm`), `rename` (`mv`), `copy` (`cp`).

### Environment variables

- `PAZZ_DIR`: store location of the vault named `default`, which is the only vault until you register one (default `~/.pazz-store`). Once `pazz vault add` has registered vaults, the config file in your user config folder decides which one a command uses, and other vaults live in `~/.pazz-stores/<name>` (or the path given to `vault add`), so `PAZZ_DIR` no longer reaches them. To try pazz without touching a real vault, use a separate user account or machine.
- `PAZZ_ENV`, `PAZZ_VAULT`: the environment and vault to use.
- `PAZZ_PASSPHRASE_STDIN=1`: read the passphrase from stdin, for scripts.
- `PAZZ_REVEAL=1`: allow printing values without a terminal.
- `PAZZ_BROKER`: talk to a broker, dev container host or deployment sidecar instead of a local vault.
- `PAZZ_DEPLOY` / `PAZZ_DEPLOY_FILE`: a deployment's token, for `pazz deploy serve` and `pazz deploy run`.
- `PAZZ_CONTAINER_ENGINE`: `docker` or `podman` for `pazz container` (default: whichever is found first, in that order).

`PAZZ_PASSPHRASE_STDIN` and `PAZZ_REVEAL` are ignored inside agent sessions.

## Use with care

pazz lowers the risk of using AI agents around credentials. It does not remove it, and no tool can.

- **An agent that can use a secret could still misuse it on purpose,** for example by sending it to an outside server. pazz keeps values out of the chat and transcripts and masks them in output; host-tagged API keys reach agents only as placeholders. Network limits and `--confirm` narrow the rest.
- **Agents can be manipulated.** Content they read can carry instructions (prompt injection). pazz's boundaries are enforced by the OS and the broker rather than the model's judgment, but an agent can still misuse whatever it is allowed to reach.
- **Whatever an agent sees leaves your machine.** Prompts, tool output and file contents go to the model provider. Don't paste secrets into a chat; use `pazz insert` in your own terminal, or let the agent `pazz request` them. If a secret did reach a conversation, rotate it.
- **Values used by a command are visible to that command.** Code an agent runs with `pazz run` can read the values it was given. Host-tagged API keys and Postgres URLs are the exception: the command holds only a placeholder.
- **Keep access small.** Prefer sandboxed sessions, keep production protected, and give agents the least powerful credentials the task needs: test-mode keys, read-only tokens, short lifetimes.
- **Review what agents did:** their commits, `pazz git log` (or your store's audit log) and `pazz log`. Run `pazz scan --agents` now and then.
- **Re-check after upgrades.** Sandbox settings are vendor configuration and change between releases. Re-run `scripts/e2e-agents.sh` after updating Claude Code or Codex.
- **About pazz itself:** it was designed and written with substantial help from AI coding agents, directed and checked by a human, and has not been independently audited. Do your own security review before you use it, and have it audited before relying on it for credentials that matter. [SECURITY.md](SECURITY.md) and [docs/AUDIT.md](docs/AUDIT.md) are the starting points.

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

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT), at your option. Unless you state otherwise, any contribution you intentionally submit for inclusion is dual-licensed as above, without additional terms or conditions.

Both licences disclaim all warranties and limit liability; see [No warranty, no liability](#no-warranty-no-liability).

Built by [Stefan Zvonar](https://github.com/stefanzvonar).
