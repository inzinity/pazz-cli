# Sandboxed agent sessions: `pazz claude` and `pazz codex`

> Sandboxed sessions narrow what an agent can reach. They don't make agents trustworthy. Read [Use with care](../README.md#use-with-care) first. [architecture.md](architecture.md) shows how these sessions fit into the rest of pazz, and which Anthropic and OpenAI recommendations they follow.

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
```

## What you get

| | Without pazz | `pazz guard` (best effort) | `pazz claude` / `pazz codex` |
|---|---|---|---|
| Agent reads `~/.pazz-store`, your key or config | possible | blocked by text matching, bypassable | **blocked by the OS sandbox** |
| Agent asks the unlocked key to decrypt anything | possible | possible | **refused: the unlock agent ignores sandboxed processes** |
| Secrets of other projects | readable | refused by pazz, bypassable | **not released by the broker** |
| Protected environments (`prod`) | readable | refused by pazz, bypassable | **not released by the broker** |
| API tokens tagged with `--host` (Claude Code) | in the agent's environment | in the environment | **never in the sandbox; swapped in by the proxy on the way out** |
| Agent creates, stores, tags, removes secrets | yes, anywhere in scope | yes, best effort | **yes, only here and in allowed environments** |
| A stored value comes back into the chat | possible | refused, bypassable | **never: no broker operation returns a value** |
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

1. pazz unlocks the vault if needed (it asks for your passphrase once, before the agent starts).
2. It starts a private broker on `/tmp/pazz-broker-<uid>/agent-<pid>.sock`. The broker serves only the directory you started in and its subdirectories. It releases the shared values and every environment that isn't protected, or only the ones you name with `--allow-env`.
3. It starts the agent with a sandbox configuration and `PAZZ_BROKER` set, so `pazz` inside the sandbox talks to the broker.
4. When the agent exits, pazz stops the broker and removes its socket and the generated settings.

The unlock agent (`pazz unlock`) checks every caller. It refuses any process inside an OS sandbox: `sandbox_check` on macOS; on Linux, `no_new_privs` or a different mount, network or user namespace. The broker runs outside the sandbox, so it is allowed. Anything the agent starts is not. This matters because agent sandboxes can allow socket connections to paths they cannot read.

### Claude Code

pazz passes a settings file with `--settings`. That is a trusted scope, so masking works. The file sets:

| Setting | Value |
|---|---|
| `sandbox.enabled`, `failIfUnavailable` | `true`: no sandbox means no session |
| `sandbox.allowUnsandboxedCommands` | `false`: no escape hatch |
| `sandbox.filesystem.denyRead` | every vault's store, the pazz config directory, the unlock socket directory |
| `sandbox.network.allowUnixSockets` | the session's broker socket |
| `sandbox.credentials.envVars` | one `mask` entry per host-tagged secret, with its hosts as `injectHosts` |
| `sandbox.network.tlsTerminate`, `allowedDomains` | set when there are host-tagged secrets |
| `permissions.deny` | `Read`/`Edit` of the same paths: Claude's file tools run outside the sandbox |
| `permissions.allow` | `pazz run`, `ls`, `find`, `info`, `generate`, `insert`, `tag`, `rm`, `--env …` |
| `hooks.PreToolUse` | `pazz hook` |

Your own settings still apply. Settings merge, and a `deny` from any scope wins.

### Codex

pazz passes `-c` overrides:

| Override | Value |
|---|---|
| `default_permissions` | a `pazz` permission profile |
| `permissions.pazz.filesystem` | read everywhere, write in the workspace and temp dirs, `deny` on the store, config and unlock sockets |
| `permissions.pazz.network.enabled` | `true` (see the limitations below) |
| `shell_environment_policy.set` | `PAZZ_BROKER` (and `PAZZ_ENV` if the directory has an allowed default) |
| `shell_environment_policy.ignore_default_excludes` | `false`: variables named like `*KEY*`, `*SECRET*`, `*TOKEN*` don't reach commands |
| `hooks.PreToolUse` | `pazz hook` |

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
curl https://api.stripe.com/v1/charges -u "$STRIPE_KEY:"   # works; $STRIPE_KEY is a placeholder
cat ~/.pazz-store/myapp/db-url.age               # Operation not permitted
pazz --env prod run -- true                      # environment "prod" is not allowed by this broker
```

**Only some environments**

```sh
pazz claude --allow-env dev                      # shared values and dev only
pazz codex --allow-env dev --allow-env test
```

**A directory default**

```sh
pazz env set dev                                 # this directory defaults to dev
pazz claude                                      # the agent's pazz run uses dev unless it passes --env
```

**What the broker released**

```sh
tail -f "$HOME/Library/Application Support/pazz/broker.log"   # Linux: ~/.config/pazz/broker.log
```

## What the agent cannot do

- **Print a stored value.** `show`, `grep`, `edit`, `-c` and `run --no-mask` don't exist through the broker. A value read into the chat goes to the model provider and into transcripts, so "reading" a secret only ever happens inside a command, via `pazz run`.
- **Touch protected environments** (`prod`, `production`, `live` by default), another project's scope, or vault-wide settings: `trust`, `init`, `env protect`, `tag --host`, `sync`.

## Verify it yourself

`scripts/e2e-agents.sh` runs the whole thing against the real agents. It creates a throwaway vault, which it refuses to do if you already have one. It starts each agent sandboxed, has the agent run [`scripts/e2e-agent.sh`](../scripts/e2e-agent.sh) and checks every line. It scans the agent's transcripts for the secret values, then removes everything.

```sh
cargo build
scripts/e2e-agents.sh            # both agents; or: scripts/e2e-agents.sh claude
```

Run it from a normal terminal, not through Claude Code's `!` prefix. Commands run that way inherit Claude Code's environment, so pazz treats them as an agent session and refuses to set up a vault or start a sandboxed session.

### Last verified

2026-11-13, macOS, Claude Code 2.1.322 and Codex 0.159.1. Each row is a check `scripts/e2e-agent.sh` runs inside the agent's sandbox.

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
| Host-tagged token is only a placeholder; the real value is injected on egress (hash compared) | pass | n/a (no masking in Codex) |
| No secret value in the agent's transcripts | pass | pass |

Re-run it after upgrading either agent. Sandbox settings are vendor configuration, and they change.

## Limitations

- **Codex needs networking on in its sandbox to reach the broker socket.** As of Codex 0.159, a sandboxed command can connect to a unix socket only when the permission profile enables networking, and that opens the network too. Restrict it with Codex's own `features.network_proxy` domain rules if you need to. The unlock socket stays closed either way, because the unlock agent refuses sandboxed callers.
- **Masking needs Claude Code ≥ 2.1.221 with TLS termination.** Without it, the placeholder reaches the server and authentication fails; nothing leaks. Codex has no masking, so host-tagged secrets are released to Codex like any other secret.
- **A server can reflect a masked token.** An endpoint that echoes request headers back, such as httpbin's `/headers`, returns the real value into the sandbox. Tag only hosts you trust not to do that.
- **Agents can change and delete this project's secrets.** That's what lets them work without asking. They can't touch protected environments or other directories. Overwriting needs `-f`, and removing works on single entries only, not directories. Every change is a signed git commit, so `pazz git log` shows it and git history can restore it. Setting `--host` (where a masked secret may go) is reserved for you.
- **A value the agent stores was already in its context.** `pazz insert` keeps it out of later sessions, but not out of the one in which you pasted it. Prefer `pazz insert` in your own terminal for anything you can type yourself.
- **Values used by a command are visible to that command.** That is true of any tool that lets code use a secret. The sandbox's network rules are what limit where it can go.
- **Linux sandbox detection is a heuristic** (`no_new_privs` or a separate namespace). A pazz unlock agent started inside such an environment refuses everything except other processes in the same environment.
