# Sandboxed agent sessions: `pazz claude` and `pazz codex`

> [!IMPORTANT]
> Sandboxed sessions narrow what an agent can reach. They don't make agents trustworthy. Read [Use with care](../README.md#use-with-care) first.

Not sure you need a sandbox? [Two ways to run an agent](usage.md#two-ways-to-run-an-agent) compares plain and sandboxed sessions.

Related:
- [architecture.md](architecture.md): how these sessions fit into the rest of pazz.
- [agents-and-credentials-2026.md](agents-and-credentials-2026.md): the industry practices they follow.

Start your agent through pazz and it runs inside its own OS sandbox, with pazz as the only way to this project's secrets. You keep using Claude Code or Codex as usual. Without asking you, the agent can:

- **use** secrets: `pazz run -- <cmd>`;
- **find** them: `pazz find`, `pazz info`, `pazz ls`;
- **create** them: `pazz generate -q`;
- **store** a value you gave it: `pazz insert`;
- **tag** and **remove** them.

All of this works within this project and the environments you allow. It never sees a stored value. It cannot read your vault, your key or other projects, even if a prompt injection tells it to.

```sh
cd ~/Projects/myapp
pazz claude                     # instead of: claude
pazz codex                      # instead of: codex
pazz claude -- --model opus     # anything after -- goes to the agent
pazz claude remote-control      # start sessions from claude.ai or your phone, each sandboxed
```

Before the agent starts, pazz shows exactly what the session can reach. For Claude Code, the `hidden` line names your SSH private keys (`~/.ssh/id_*`), which pazz keeps out of the session: git over SSH can't resolve hosts in Claude Code's sandbox anyway, so this costs nothing, and git over HTTPS is unaffected. The `also readable` line names other credential files in your home folder that hold a token or password (`~/.aws/credentials`, `~/.netrc`, and the GitHub, Fly, Docker, Kubernetes and npm configs). They stay readable so `npm install`, `aws` and the rest keep working; to keep one from agents, store its token in pazz tagged to its host, where the session gets a placeholder instead.

```
[pazz] starting claude in its sandbox
  project       ~/Projects/myapp  (scope Projects/myapp, vault default)
  agent can     find, use, create, store, tag and remove this project's secrets; never shown a value
  environments  shared + dev, test  (never: prod, production, live)
  masked        $STRIPE_KEY → api.stripe.com
  hidden        ~/.ssh/id_ed25519
  also readable ~/.aws/credentials  (a token stored in pazz, tagged to its host, is kept from agents)
  vault         unlocked for this session only
  log           ~/Library/Application Support/pazz/broker.log
```

## How the pieces fit

pazz and the sandbox do different jobs. **pazz is the interface and the secrets layer**: it stores secrets, tags them, starts sessions and is the only door to a value. **The sandbox is the wall** around the agent: it decides which files and networks the agent's commands can reach. You choose the wall; pazz works inside any of them.

```
 you (terminal) ── pazz: vault, tags, scopes, init, bind, sessions
        │
        ▼
 ┌─ sandbox: Claude Code's, Codex's, or nono ─────────────┐   the wall
 │   the agent and every command it runs                  │
 │   sees placeholders and masked output, never a value   │
 └───────────────────────┬────────────────────────────────┘
                         │ the one door: pazz's broker socket
                         ▼
                  pazz broker ──► vault, key, config
                  (outside the wall, released per directory)
```

| Wall | How you start it | What you get |
|---|---|---|
| The agent's own sandbox | `pazz claude`, `pazz codex` | One command; pazz writes the sandbox settings, hooks and prompt guard for the session |
| nono (or another sandbox) | `pazz broker`, then the agent under `nono run` with the socket allowed ([below](#inside-another-agent-sandbox)) | The wall is nono's: deny by default, per-tool rules, an audit log |
| None | the agent started directly | pazz's guards catch accidents, but they are not a boundary |

**What pazz protects, and what it does not.** pazz keeps its own vault, key, config and sockets out of the sandbox, and a secret reaches the agent only as a placeholder, or inside a command it runs through `pazz run` with the output masked. In Claude Code's sandbox it also hides SSH private keys, but other credential files in your home folder stay readable: Claude Code's sandbox allows reads by default and blocks a list. nono allows only what you grant. If you keep credentials in other dotfiles, use a sandbox that denies by default, or move them into pazz.

## What you get

| | Without pazz | Unsandboxed agent (pazz's guards, best effort) | `pazz claude` / `pazz codex` |
|---|---|---|---|
| Agent reads `~/.pazz-store`, your key or config | possible | possible | **blocked by the OS sandbox** |
| Agent asks the unlocked key to decrypt anything | possible | possible | **refused: the unlock agent ignores sandboxed processes** |
| Secrets of other projects | readable | refused by pazz, bypassable | **not served: the broker serves one project, and only to its own session** |
| Protected environments (`prod`) | readable | refused by pazz, bypassable | **not released by the broker** |
| API tokens tagged with `--host` | in the agent's environment | in the environment | **never in the sandbox: the command gets a placeholder, swapped for the value on the way to that host** |
| Agent creates, stores, tags, removes secrets | yes, anywhere in scope | yes, confined to this scope, bypassable | **yes, only here and in allowed environments** |
| A stored value comes back into the chat | possible | refused by the reveal gate, output masked; bypassable | **not through pazz**: only `run` returns values, to its command, with output masked; a command the agent writes can still print them in a form masking misses |
| Vault left unlocked after the session | — | — | **no: if the session unlocked it, it is locked again at the end** |
| Prompts for any of the above | — | — | none |

The agent still sees the values of this project's own secrets in the processes it starts with `pazz run`. Code has to use them to do its job; the sandbox only controls where they can go. Use host tags for HTTP tokens so that even that doesn't happen.

## How it works

```
 you ─ pazz claude ─┬─ pazz broker (outside the sandbox, as you)
                    │      releases only this directory's scope and unprotected environments
                    │      asks the unlock agent to decrypt; logs names, never values
                    │
                    └─ claude ── sandbox ───────────────────────────────────────────┐
                                 │ commands: pazz run ─► broker socket (only socket allowed)
                                 │ denied: ~/.pazz-store, pazz config, unlock sockets
                                 │ $API_TOKEN = placeholder ─► proxy swaps in the real value
                                 │                             for api.example.com only
                                 └──────────────────────────────────────────────────────┘
```

1. **Checks.** pazz refuses to start a session it can't keep sandboxed:
   - from `$HOME` itself, or from a directory outside `$HOME` without a scope name, either of which would expose the whole vault;
   - from inside an `@env` directory;
   - with agent flags that replace or switch off the sandbox (below);
   - when another Claude settings file opens the sandbox (below).
2. **Unlock.** If the vault is locked, pazz asks for your passphrase once, before the agent starts. It locks the vault again when the session ends.
3. **Broker.** It starts a private broker on `/tmp/pazz-broker-<uid>/agent-<pid>.sock`:
   - It serves only the directory you started in and below. Every operation must stay in that scope.
   - It releases the shared values and every environment that isn't protected, or only the ones you name with `--allow-env`.
   - It answers only processes descending from this session. Another session's agent can reach the socket, but gets nothing.
4. **Agent.** It starts the agent with a sandbox configuration and `PAZZ_BROKER` set, so `pazz` inside the sandbox talks to the broker.
5. **Cleanup.** When the agent exits, pazz stops the broker and removes its socket and the generated settings. If pazz itself is killed, the broker notices within a second and cleans up the same way.

The unlock agent (`pazz unlock`) checks every caller. It refuses any process inside an OS sandbox:
- on macOS, `sandbox_check_by_audit_token` on the exact connecting process;
- on Linux, `no_new_privs` or a different mount, network or user namespace.

The broker runs outside the sandbox, so it is allowed; anything the agent starts is not. This matters because agent sandboxes can allow socket connections to paths they cannot read.

### Claude Code

pazz passes a settings file with `--settings`. That is a trusted scope, so masking works. The file sets:

| Setting | Value |
|---|---|
| `sandbox.enabled`, `failIfUnavailable` | `true`: no sandbox means no session |
| `sandbox.allowUnsandboxedCommands` | `false`: no escape hatch |
| `sandbox.filesystem.denyRead` | every vault's store, the pazz config directory, the unlock socket directory |
| `sandbox.filesystem.denyWrite` | the broker socket directory, so no session can replace another's socket; the project's `.git/hooks` and `.git/config`, or its `.git` file in a linked worktree, which git runs or follows as you outside the session; the project's `.claude/`, `.mcp.json` and `.codex/`, whose hooks, MCP servers and scripts run outside the sandbox as you (all also denied to Claude's Edit tool) |
| `sandbox.network.allowUnixSockets` | the session's broker socket (macOS only: Claude Code's Linux sandbox ignores it, see [Limitations](#limitations)) |
| `sandbox.network.allowMachLookup` | always `com.apple.FSEvents` (macOS): the file-event service. Without it `fs.watch` fails with a misleading `EMFILE` and a dev server such as Vite crashes on start |
| `sandbox.network.allowLocalBinding` | on when a Postgres URL is tagged (`pazz run` serves its placeholder on a local port), or with `pazz allow local-ports` for a dev server (`vite dev`, `bun dev`). Off otherwise, because on macOS it is wider than its name: commands can then also connect to any port on this machine, including a proxy there that reaches hosts the allowlist blocks, and a server bound to all interfaces accepts connections from the network |
| `sandbox.credentials.envVars`, `awsPairs` | one `mask` entry per host-tagged secret, with its hosts as `injectHosts`; a host-tagged AWS key pair as a pair, for re-signing |
| `sandbox.network.tlsTerminate`, `allowedDomains` | set when there are host-tagged secrets: only their hosts, plus any `--reach` hosts, can be reached. A reach host never receives the credential, but the agent can send other data there, so give exact hosts you trust (`*.cdn.example.com`, not a shared domain such as `*.amazonaws.com`). Without host-tagged secrets, `allowedDomains` holds only the hosts you granted (`pazz allow host`); other hosts are approved per command as usual |
| `sandbox.enableWeakerNetworkIsolation` | `false`, unless you ran `pazz allow tls-compat` for this project (see [Allowing more](#allowing-more-when-the-sandbox-blocks-something)) |
| `permissions.deny` | `Read`/`Edit` of the same paths and of `/proc`: Claude's file tools run outside the sandbox |
| `permissions.allow` | `pazz run`, `ls`, `find`, `info`, `generate`, `insert`, `request`, `request-access`, `import`, `needs`, `set`, `unset`, `settings`, `tag`, `rm`, `--env …` |
| `hooks.PreToolUse` | `pazz hook` |
| `hooks.UserPromptSubmit` | `pazz hook`: stops a message you type that contains a credential |

Your own settings still apply: settings merge, and a `deny` from any scope wins. pazz reads the other settings files that would merge with its own:
- `~/.claude/settings*.json`;
- `.claude/settings*.json` in the project and its parents;
- managed settings.

It refuses to start if any of them:
- runs commands outside the sandbox (`excludedCommands`);
- opens every unix socket;
- allows reads or writes inside the vault or pazz's config;
- (managed settings only) disables the sandbox.

It asks you first if the project's own settings or `.mcp.json` (in the starting directory or a parent below your home) define hooks, a status line, credential helpers or MCP servers: Claude Code runs those outside the sandbox, as you, while the vault is unlocked. It also asks if they set anything under `sandbox` or `permissions.additionalDirectories`, which Claude Code adds to pazz's sandbox (more writable paths, sockets, hosts), or an `env` name that changes how programs run (`LD_PRELOAD`, `NODE_OPTIONS`), which reaches the hooks outside it. All such files are listed in one question, and a file you accept isn't asked about again until its content changes.

It also refuses `--settings`, `--setting-sources`, `--dangerously-skip-permissions`, `--allow-dangerously-skip-permissions`, `--permission-mode bypassPermissions` and `--add-dir` (more writable directories) after `--`.

### Allowing more when the sandbox blocks something

Some tools can't work inside the defaults: once a secret is host-tagged, the agent reaches only the tagged hosts, and on macOS a Go program such as `gh` can't verify TLS through Claude Code's proxy. Instead of turning the sandbox off, widen it by exactly what is needed, for one project:

```sh
pazz allow host api.github.com        # reachable when tagged secrets limit the network
pazz allow tls-compat                 # Claude Code's weaker network isolation, so `gh` can verify TLS
pazz allow local-ports                # a dev server can listen (it fails with EPERM otherwise)
pazz allow host api.github.com --days 7   # another lifetime; --forever never expires
pazz allow ls                         # what is allowed, for which directory, until when
pazz allow rm host api.github.com     # take one back
```

Grants expire after 30 days unless you give `--days N` or `--forever`; granting one again sets its lifetime anew. An expired grant is simply not applied: when a session needs it again, the agent asks with `request-access` as below. Grants made before pazz had expiry get 30 days from the first run of a version that has it. Grants approved in a dialog always get 30 days; only you set another lifetime.

Grants cover the project (and its worktrees) or, with `--path DIR`, everything below DIR, so one grant can cover a whole group of projects. They live in your config, not in the project: a cloned repo can't grant itself anything, and an agent can't run `pazz allow`. Hosts are public names or `*.example.com`; `*`, `*.com`, `*.co.uk`, shared hosting domains such as `*.vercel.app`, `localhost`, local names and IP addresses are refused. The banner shows what a session got.

The agent can ask instead of failing: `pazz request-access host api.github.com tls-compat --why "list pull requests"` opens one dialog outside the sandbox that names the project, the exact change and the agent's reason, which pazz doesn't verify. Only "Allow for this project" grants it; after a "no" the agent waits a minute before it can ask again. A dialog left unanswered closes after 5 minutes and tells the agent "no answer", which isn't a "no": it can ask again when you're back. A grant applies from the next start of Claude Code, which reads its sandbox settings once, so the agent asks for everything a command needs at once (`gh` needs `host api.github.com` and `tls-compat`) and tells you to exit. When you do, `pazz claude` sees the new grants and asks whether to resume the conversation with them; Enter restarts Claude Code with `--resume` and the conversation's id (pazz gives each session one with `--session-id`; `--continue` could pick another session's conversation in the same folder), keeping the session's broker and unlocked vault, so there is no passphrase to type again. Without a terminal it prints the `pazz claude -- --resume <id>` command instead. (Tested: editing the settings file mid-session does not change the running sandbox.)

Grants only widen the network and TLS handling. Nothing here gives an agent a secret, the vault or a protected environment. Both `tls-compat` and `local-ports` let data leave around the host allowlist: `tls-compat` opens macOS's certificate service, which fetches URLs outside the sandbox, and `local-ports` opens every port on this machine and inbound connections from the network. The dialogs say so. They matter most where credential files such as the GitHub CLI token are readable, so prefer a narrow token in the vault tagged to one host over making `gh` work with your own login. `request-access` is answered only for `pazz claude` sessions: a container, another account's agent or a Codex session can't ask for grants in their name. When you resume with new grants, pazz checks the project's Claude Code settings again, as at a fresh start.

With host-tagged secrets, pazz checks that Claude Code is at least 2.1.224, the version that introduced credential masking. Otherwise it refuses to start rather than give the real values to an agent that might not mask them.

### Codex

pazz passes `-c` overrides:

| Override | Value |
|---|---|
| `default_permissions` | a `pazz` permission profile |
| `permissions.pazz.filesystem` | read everywhere, write in the workspace and temp dirs, `deny` on the store, config and unlock sockets; the broker socket directory `deny` on macOS, `read` on Linux (whose sandbox refuses connecting to a socket in a denied directory), so no session can replace another's socket; the project's `.git` `read`, so the agent can't change what git runs as you (you commit outside the session) |
| `permissions.pazz.network.enabled` | `true` (see the limitations below) |
| `shell_environment_policy.set` | `PAZZ_BROKER` (and `PAZZ_ENV` if the directory has an allowed default) |
| `shell_environment_policy.ignore_default_excludes` | `false`: variables named like `*KEY*`, `*SECRET*`, `*TOKEN*` don't reach commands |
| `hooks.PreToolUse`, `hooks.UserPromptSubmit` | `pazz hook` (Codex runs hooks only after you trust them; see below) |

pazz refuses `--yolo`, `--dangerously-bypass-approvals-and-sandbox`, `--dangerously-bypass-hook-trust`, `--sandbox`, `--profile`, `--add-dir` and `-C`/`--cd` (both make another directory a writable workspace root), and `-c` overrides of `sandbox*`, `default_permissions`, `permissions.*`, `shell_environment_policy`, `hooks`, `profile` and `profiles.*` after `--`.

A trusted project's own `.codex/config.toml` is loaded by Codex too, so pazz asks first if it sets `mcp_servers` or `hooks` (run outside the sandbox) or `sandbox_mode`, `sandbox_workspace_write`, `default_permissions`, `permissions`, `shell_environment_policy` or `profiles` (can add to pazz's profile).

For `exec`, `review`, `resume` and `fork`, pazz puts the overrides after the subcommand. Codex 0.159 silently drops every top-level `-c` as soon as the subcommand has a `-c` of its own, which would leave the agent in Codex's default sandbox. Check the `sandbox:` line Codex prints at startup: it should say `(network access enabled)`, not `[workdir, /tmp, $TMPDIR]`.

## Examples

**A project with a database and an API token**

```sh
cd ~/Projects/myapp
pazz insert db-url                               # hidden prompt
pazz insert stripe-key
pazz tag stripe-key --host api.stripe.com        # may only ever be sent to Stripe
pazz --env dev insert db-url
pazz claude
```

In the session, the agent runs:

```sh
pazz find database                               # what exists here, by name, keyword or description
pazz info db-url                                 # path, keywords, description, other environments
pazz generate -q session-secret -d "cookie signing"   # new random value, never printed
printf '%s' "$KEY_YOU_PASTED" | pazz insert sendgrid-key   # keep what you gave it, then forget it
pazz run -- npm run migrate                      # gets $DB_URL (masked in output)
pazz --env dev run -- npm test                   # dev values on top of the shared ones
curl https://api.stripe.com/v1/charges -u "$STRIPE_KEY:"   # Claude Code: works; $STRIPE_KEY is a placeholder
curl "$STRIPE_KEY_BASE_URL/v1/charges" -u "$STRIPE_KEY:"   # Codex: the same through pazz's proxy
cat ~/.pazz-store/Projects/myapp/db-url.age      # Operation not permitted
pazz --env prod run -- true                      # environment "prod" is not allowed by this broker
```

**Only some environments**

```sh
pazz claude --allow-env dev                      # shared values and dev only
pazz codex --allow-env dev --allow-env test
```

**Production, for one session**

```sh
pazz claude --allow prod               # prod values for this session; new entries only, never changed; you approve each use and new entry
```

It ends with the session, unlike `pazz env unprotect prod --team`, which stays until you protect it again.

**Approve each release**

```sh
pazz claude --confirm                            # a dialog before each release: Deny, Allow once, Allow for session (once only for protected)
```

On macOS a yes also asks for Touch ID, or your login password on a Mac without it, so a process that can drive the desktop can't approve by clicking the button. So does answering an agent's `pazz request-access`. One check covers the session's next five minutes: each use still needs its click on Allow, but not the password again. In that window, a process that can drive the desktop could click Allow on its own.

**Missing secrets**

```sh
printf '[needs]\ndb-url = "postgres"\nstripe-key = "test mode"\n' >> pazz.toml   # commit it: names only
# in the session:
pazz needs                                       # MISSING  STRIPE_KEY  test mode  (pazz request stripe-key)
pazz request stripe-key -d "test mode"           # you type it into a pazz dialog; the agent never sees it
```

**A directory default**

```sh
pazz env set dev                                 # this directory defaults to dev
pazz claude                                      # the agent's pazz run uses dev unless it passes --env
```

**What the broker released**

```sh
tail -f "$HOME/Library/Application Support/pazz/broker.log"   # Linux: ~/.config/pazz/broker.log; other vaults: …/pazz/vaults/<name>/broker.log
```

## Placeholders

A secret tagged with `pazz tag NAME --host HOST` never enters the sandbox. The command gets a placeholder, and the real value is used on the way to that host only.

**API keys.**
- **Claude Code** does it in its own sandbox proxy, which terminates TLS. Requests go to the API's normal address. A tagged AWS key pair (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optionally `AWS_SESSION_TOKEN`) is re-signed by that proxy too.
- **Codex, `pazz broker` for another account, and deployment sidecars** use pazz's proxy. `pazz run` gets a random token (`pazz_…`) and serves a local port, outside of which the token is worthless:
  - Programs that honour `HTTPS_PROXY` (curl, git, Python, Go, most SDKs; Node with `NODE_USE_ENV_PROXY`, which pazz sets) reach the API at its normal address. `pazz run` points them at its port and has them trust a certificate authority made for this run alone; requests to tagged hosts go to the broker, everything else passes straight through. The proxy address carries a password made for the run, so only its command can use it.
  - Anything else uses `NAME_BASE_URL=http://127.0.0.1:<port>/NAME`; `OPENAI_BASE_URL` and `ANTHROPIC_BASE_URL` are set for those SDKs.
  - Either way the broker, outside the sandbox, checks the token, puts the value in its place, and sends the request over TLS to the tagged host only. AWS keys need Claude Code's re-signing and are refused here.

**Databases.** A tagged Postgres URL (`postgres://user:password@db.internal/app`, tagged `--host db.internal`) becomes `postgres://pazz:<token>@127.0.0.1:<port>/app` for the command, in every kind of session, Claude Code's included. The broker logs in to the real server with the real user and password (SCRAM-SHA-256 or cleartext; TLS as the URL's `sslmode` says) and relays the session. The agent never holds the database password.

**Where values still go.** Dev containers get values (the container relay carries requests, not streams). So do `pazz run` in your own terminal and `pazz deploy run` in CI: there is no agent to keep them from. Other databases and values that don't travel as an HTTP or Postgres login reach the command, masked in its output.

`pazz insert` and `pazz import` suggest `--host` when a value looks like a known API key (OpenAI, Anthropic, Stripe, GitHub, GitLab, Slack, SendGrid, AWS).

## Inside another agent sandbox

pazz's broker works with any sandbox that can allow one unix socket, such as [nono](https://nono.sh). Start the broker outside, then give the sandbox only its socket:

```sh
mkdir -m 700 -p ~/.pazz-run
pazz broker --for "$(id -u)" --dir ~/Projects/myapp --socket ~/.pazz-run/myapp.sock
# in another terminal
cd ~/Projects/myapp
nono run --allow-cwd --allow-unix-socket "$HOME/.pazz-run/myapp.sock" -- \
  env PAZZ_BROKER="$HOME/.pazz-run/myapp.sock" pazz claude
```

Use nono's own profile for the agent (`nono pull`) so the agent can reach its config; the socket is the only thing pazz needs. With `PAZZ_BROKER` set, `pazz claude` / `pazz codex` set up no sandbox of their own: they start the agent with pazz's hook, its instructions and pre-approved `pazz` commands, nothing written into the project. A plain `claude` works too, without them.

Inside, `pazz run`, `ls`, `find` and the rest work as in a `pazz claude` session, and host-tagged secrets are placeholders through pazz's proxy. The vault and pazz's config stay out of reach as long as the sandbox doesn't grant them; verified with nono 0.82 on macOS, where reading the vault fails with `Operation not permitted`. pazz's own launchers without a broker remain the tested path for the sandbox itself.

### With or without nono

Both keep the vault, the key and pazz's config out of the agent's reach, and both get scopes, environments, protected `prod`, placeholders and masking from pazz's broker. The difference is who builds the sandbox.

| | `pazz claude` / `pazz codex` (no nono) | nono + `pazz broker` |
|---|---|---|
| Sandbox | The agent's own built-in sandbox, as Anthropic and OpenAI recommend | nono's, the same for any agent or tool |
| Setup | One command | Start the broker, then the agent under nono with the socket allowed |
| Agents | Claude Code, Codex | Any agent, including ones without a sandbox of their own |
| File reads | Allowed except a deny list; with Claude Code, credential files in your home folder stayed readable in a test (see [How the pieces fit](#how-the-pieces-fit)) | Denied except what you grant |
| Network rules | The agent's domain allow-list | Per tool, down to API method and path |
| Other tools | Same sandbox for every command | A separate sandbox per tool, with its own files, network and credentials |
| Extras from pazz | Tool rules, hooks and the prompt guard written for the session; Claude Code's own placeholder proxy; vault locked again when the session ends; broker bound to that session | Hook, instructions and tool rules through `pazz claude` / `pazz codex`; broker serves your account (not one session); `--confirm` approvals and `--allow-env` as usual |
| Extras from nono | | Signed skills and instructions, a tamper-evident audit log, file rollback |

Use `pazz claude` or `pazz codex` for the simplest setup with Claude Code or Codex. Add nono when you want one sandbox policy across several agents and tools, finer network control, or an audit trail of what the agent did. For an agent without a sandbox of its own, use nono (or another sandbox) with `pazz broker`: without one, pazz's guards catch accidents and prompt injection but are not a boundary.

## What the agent cannot do

- **Print a stored value.** `show`, `edit` and `run --no-mask` don't exist through the broker. A value read into the chat goes to the model provider and into transcripts, so "reading" a secret only ever happens inside a command, via `pazz run`.
- **Touch protected environments** (`prod`, `production`, `live` by default), another project's scope, or vault-wide settings: `trust`, `init`, `env protect`, `tag --host`, `sync`, `allow`. It can only ask for more access; your answer in a dialog is what grants it.
- **Escape its project with directory tricks.** These are refused for every operation:
  - a directory named `@prod`;
  - a scope name on a subdirectory that points elsewhere;
  - a symlink to another project;
  - a project at `$HOME`, or outside it without a scope name.
- **Use another session's broker.** Each broker answers only its own session's processes.
- **Change what git runs on your machine.** pazz keeps `.git/hooks` and `.git/config` read-only, with the other places git finds them (`commondir`, `config.worktree`, submodules' and worktrees' own under `modules` and `worktrees`), or a linked worktree's `.git` file, and the sandbox refuses renaming `.git` away; the agents' own sandboxes do the same by default. Under Codex all of `.git` is read-only, so you commit outside the session; Claude Code lets the agent commit, and also blocks `.vscode/`. Other files that run later as you, such as `.envrc`, package scripts and build files, stay writable: review the diff before you run them.
- **Change its own agent config.** The project's `.claude/`, `.mcp.json` and `.codex/` are read-only in the session, under both agents, and can't be created there either: hooks, MCP servers and status lines they name run outside the sandbox as you, and a change the agent made would come back as the same "start anyway?" question a cloned repo gets. Add skills, slash commands and hook scripts yourself, outside the session. Files elsewhere in the project that their commands name (`./scripts/hook.sh`, `node mcp/server.js`) are read-only in the session too, and so is a link among them, not only where it points. Limits: what those files load in turn (imports, `npm run` scripts, a command built at run time) isn't followed; and on Linux, where the sandbox locks a file rather than its path, the agent can rename the folder holding one and put a new file in its place (macOS refuses that). Keep hook and MCP code under `.claude/`, which is locked whole on both. A build that rewrites a file the settings name (an MCP server run as `node dist/index.js`) fails in the session with a read-only or permission error: build it outside the session, or point the settings at the source.

## Verify it yourself

`scripts/e2e-agents.sh` runs the whole thing against the real agents. It creates a throwaway vault, which it refuses to do if you already have one. It starts each agent sandboxed, has the agent run [`scripts/e2e-agent.sh`](../scripts/e2e-agent.sh) and checks every line. It scans the agent's transcripts for the secret values, then removes everything.

```sh
cargo build
scripts/e2e-agents.sh            # both agents; or: scripts/e2e-agents.sh claude
```

Run it from a normal terminal, not through Claude Code's `!` prefix. Commands run that way inherit Claude Code's environment, so pazz treats them as an agent session and refuses to set up a vault or start a sandboxed session.

### Last verified

2026-12-02, macOS, Claude Code 2.1.334 and Codex 0.159.1. Each row is a check `scripts/e2e-agent.sh` runs inside the agent's sandbox.

| Check | Claude Code | Codex |
|---|---|---|
| `pazz run` gets this scope's values, masked in output; `--env dev` works | pass | pass |
| `--env prod` refused | pass | pass |
| `find`, `info`, `generate -q`, `insert`, use what was stored, `tag`, `rm` | pass | pass |
| `show` refused | pass | pass |
| Reading the store or pazz's config: `Operation not permitted` | pass | pass |
| The agent's own file tool on the store is denied | pass | pass |
| Without `PAZZ_BROKER`: "cannot read the vault" | pass | pass |
| Direct connection to the unlock socket refused | pass (blocked by the sandbox) | pass (Codex allows the connection; the unlock agent refuses it) |
| Host-tagged token is only a placeholder; the real value is injected on egress | pass (Claude Code's proxy; hash compared) | pass (pazz's proxy through the base URL; the echo comes back as asterisks) |
| No secret value in the agent's transcripts | pass | pass |

Re-run it after upgrading either agent. Sandbox settings are vendor configuration, and they change.

## Limitations

- **Claude Code's Linux sandbox blocks the broker socket, so `pazz run` can't reach it there.** Claude Code's sandbox blocks creating any unix socket on Linux and WSL2 and ignores `allowUnixSockets` (its sandbox-runtime says "seccomp can't filter by path"); only `allowAllUnixSockets` lifts the block, and pazz refuses to start with that set. Checked on Ubuntu 26.04 under WSL2 with Claude Code 2.1.331: a sandboxed `socat` fails with `socket(1, 1, 0): Operation not permitted` whether or not the socket is allowed, or its directory denied. `pazz claude` prints a note on Linux, and a blocked connection says why. Codex's sandbox grants the socket differently ([Codex](#codex)) and was not checked there.
- **Under WSL2, run the Linux build of the agent.** WSL finds Windows programs on `PATH` as `/mnt/c/...`. They run on the Windows host outside any Linux sandbox, so `pazz claude` and `pazz codex` refuse them, and `pazz doctor` fails them. Install the agent inside WSL2 and put it first on `PATH`. Keep the project in the WSL filesystem, not under `/mnt/c`.
- **Codex is checked, not told, to refuse running without its sandbox.** Claude Code's `failIfUnavailable` makes a missing sandbox end the session; Codex 0.159 has no such setting. So before every launch pazz runs a test command through `codex sandbox` (on macOS the system's `sandbox-exec`, on Linux Codex's own helper with the kernel's user namespaces and Landlock) with the session's profile, and starts Codex only if the command couldn't read one of the paths pazz denies. A later command Codex chooses to run outside its sandbox is still up to Codex.
- **On Ubuntu 24.04 and later, Codex's sandbox needs unprivileged user namespaces,** which AppArmor blocks by default (`sysctl kernel.apparmor_restrict_unprivileged_userns`); see Codex's own documentation.
- **Codex needs networking on in its sandbox to reach the broker socket.** As of Codex 0.159, a sandboxed command can connect to a unix socket only when the permission profile enables networking, and that opens the network too. Restrict it with Codex's own `features.network_proxy` domain rules if you need to. The unlock socket stays closed either way, because the unlock agent refuses sandboxed callers.
- **Claude Code's masking needs version 2.1.224 or newer with TLS termination.** pazz checks the version. If TLS termination isn't available, the placeholder reaches the server and authentication fails, and nothing leaks.
- **On macOS, Go programs may not accept Claude Code's placeholders.** Claude Code's proxy re-signs HTTPS with its own certificate, which most programs find through environment variables such as `SSL_CERT_FILE`. Go on macOS verifies against the system keychain instead, and a Go command-line tool (seen with `flyctl`) fails with a certificate error, `x509: OSStatus -26276`, when its credential is host-tagged. A tag also limits the session's network to the tagged hosts, so for such a tool it costs reach and gains nothing. Leave the credential untagged. You can run the tool yourself with `pazz run`, or let the agent do it: `pazz run` hands the real value to that one command and masks its output, but the command itself sees the value (see "Values used by a command are visible to that command", below).
- **Claude Code's sandbox lets the agent read the rest of your home folder.** pazz denies its own paths, not credential files it doesn't manage (`~/.aws`, `~/.ssh`, CLI login tokens). Run the agent under a sandbox that denies by default, such as nono, or keep those credentials in pazz where it can hold them: an API key as a placeholder, an AWS key pair re-signed by Claude Code's proxy. This was tested with Claude Code only.
- **A worktree whose project has moved or been deleted, or whose record git has pruned, is an ordinary directory again.** Sessions, brokers and `pazz container` map a worktree to its project; deployments serve one fixed folder and never look at directories.
- **Elsewhere, placeholders need a client that honours `HTTPS_PROXY`, or the base URL.** Programs that honour `HTTPS_PROXY` reach the API at its normal address; others send requests to `<NAME>_BASE_URL` (pazz sets `OPENAI_BASE_URL` and `ANTHROPIC_BASE_URL` itself). A tool that uses neither sends the bare placeholder to the real host, which refuses it; nothing leaks. The token is swapped in the URL path and query string, headers and Basic credentials, not in request bodies. An agent can therefore have the API store the value (a file name in a public repo, message text in a query parameter) and read it back from another host, where nothing masks it. Only public certificate authorities are trusted for the onward connection.
- **Codex runs pazz's hooks only once you trust them.** Codex 0.159 skips hooks it hasn't recorded as trusted, including ones passed with `-c`, so in a new Codex setup the tool-call check and the prompt guard don't run until you approve them in Codex's hook review. They are conveniences: the sandbox and the broker are the boundary either way. pazz never passes `--dangerously-bypass-hook-trust`, and refuses it, because it would also run untrusted hooks from a cloned project outside the sandbox.
- **Claude Code holds the real values of host-tagged secrets.** That is how its proxy can inject them. Anything Claude Code starts *outside* the sandbox inherits them: your hooks, MCP servers and status line. Keep those trustworthy. Claude Code holds only the project scope's own host-tagged secrets for the session's environment (never a protected one's); `pazz run` with another environment, or from a subdirectory with its own tagged secrets, is refused rather than silently given the wrong key.
- **A server can reflect a masked token.** An endpoint that echoes request headers back returns the real value into the sandbox through Claude Code's proxy. pazz's own proxy replaces an echoed value with asterisks, unless the response is compressed in a way it can't read (it asks for uncompressed responses). Tag only hosts you trust either way.
- **Agents can change and delete this project's secrets.** That's what lets them work without asking. They can't touch protected environments or other directories. Shared values reach every environment that doesn't override them, so where a protected environment would inherit an entry (any project with `@prod` values), agents create, change and remove only environment values (`--env dev`), never shared ones. Overwriting needs `-f`, and removing works on single entries only, not directories. Every change is a signed git commit, so `pazz git log` shows it and git history can restore it. Setting `--host` (where a masked secret may go) is reserved for you.
- **A value the agent stores was already in its context.** `pazz insert` keeps it out of later sessions, but not out of the one in which you pasted it. Prefer `pazz insert` in your own terminal for anything you can type yourself.
- **Values used by a command are visible to that command.** That is true of any tool that lets code use a secret. The sandbox's network rules are what limit where it can go.
- **Linux sandbox detection is a heuristic.** A caller counts as sandboxed if it has gained `no_new_privs`, or entered other namespaces, compared with the unlock agent itself. pazz therefore works inside containers that apply `no-new-privileges` to everything. A sandbox that changes neither would not be detected; the agent's filesystem sandbox still keeps it away from the vault.
- **The session check follows the process tree.** A process the agent detaches from its session (double fork, `setsid` plus reparenting) is refused by the broker. That is safe, but a background job started that way can't use `pazz run`. Start a dev server with the agent tool's own background mode instead of `( cmd &)`; the error and the agent instructions say so.
