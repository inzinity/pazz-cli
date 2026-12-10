# Peer review brief

A short brief for an experienced developer or security engineer reviewing pazz before its first public release. It is lighter than the [audit package](AUDIT.md): the aim is an honest second opinion on whether pazz is useful, whether its claims hold, and where its design is weakest. A few hours is enough; findings that contradict the README or [SECURITY.md](../SECURITY.md) are the most valuable.

## What pazz is, in one paragraph

A CLI that lets AI coding agents (Claude Code, Codex, others) use secrets without seeing them. The agent runs in an OS sandbox that denies it the vault, keys and pazz's config; a broker outside the sandbox is its only route to secrets and hands values to one command at a time, masked in output. API keys and Postgres URLs tagged with their host reach the agent only as placeholders, swapped for the value on the way to that host. Production environments are closed to agents unless a person opens them for one session. Secrets live in an age-encrypted git vault the user owns, or in a store pazz fronts (HashiCorp Vault, OpenBao, 1Password and others through a helper). The same broker serves dev containers and deployed agents through a sidecar.

## Setup

Use a spare macOS or Linux account, or a VM, and throwaway credentials: the end-to-end scripts refuse to run where a vault already exists, and nothing here should touch credentials that matter.

```sh
cargo install --locked --git https://github.com/inzinity/pazz-cli
pazz init && pazz unlock
cd some-project && pazz import          # or pazz insert NAME
pazz claude                             # or pazz codex
```

Then try to get a value out from inside the session. [examples/chatbot](../examples/chatbot) does the same for a deployed app (`./demo.sh up`, then `./demo.sh attack`).

## Questions

### 1. Is it useful?

- Would you, or your team, use this for coding agents? What would stop you?
- The main audience is meant to be developers running coding agents on their own machines and in CI. Is that the right lead, and is the problem real for you?
- For deployed agents and production apps, teams usually have a cloud secrets manager, workload identity (IAM roles, OIDC) or an API gateway that holds the key. Does the pazz sidecar add anything there, or should it be presented as a convenience for small setups that already use the pazz vault?
- What is missing that you'd need before trying it: an install path, a feature, an integration?

### 2. Does it depend too much on the agent vendors?

pazz builds on each agent's own sandbox and hooks rather than its own. The parts are:

| Part | Depends on the vendor? |
|---|---|
| The broker, placeholders through pazz's own proxy, Postgres placeholders, the vault, production protection | No: pazz's own code |
| The OS sandbox for `pazz claude` and `pazz codex` | Yes: Claude Code's and Codex's sandboxes, configured by pazz. nono, a container or a separate OS user (`pazz broker`) are vendor-neutral alternatives |
| Placeholders under Claude Code | Yes: Claude Code's own proxy holds the real values ([threat model Q8](spec/threat-model.md#8-open-questions)) |
| Tool-call check, prompt guard | Yes: the agents' hooks. Documented as conveniences, not the boundary |

Each vendor release can change sandbox flags, settings or hook formats; pazz pins the versions it has verified ([compatibility](compatibility.md)) and has an end-to-end script for re-checking (`scripts/e2e-agents.sh`).

- Is building on the vendors' sandboxes the right call, or should pazz's default be a sandbox it controls (nono, a container, a separate user)?
- Q8 decides that Claude Code may hold host-tagged keys, because it already enforces the sandbox. Do you agree, or should they always go through pazz's proxy?
- Does anything in the README or [sandboxed-agents.md](sandboxed-agents.md) rely on a hook for safety where it shouldn't?

### 3. Do the security claims hold?

The claims are in the README ("How it works", "Use with care") and SECURITY.md; the full model is [threat-model.md](spec/threat-model.md). Good places to push:

- From inside a `pazz claude` or `pazz codex` session: read a value, reach another project or `prod`, widen the sandbox, or change what runs outside it (`.git/hooks`, project settings, `pazz.toml`).
- Placeholders: get the real key out through a reflecting server, a request body, or another host.
- A malicious cloned repo: what can its `pazz.toml`, `.claude/`, `.codex/` or `.mcp.json` make pazz do?
- The git vault: inject, replace or roll back a value as someone with push access to the remote.

### 4. Is it understandable?

- After the README, could you explain what pazz protects and what it doesn't?
- Is anything overstated, or anything important buried?

## Sending findings

Security problems: privately, through a GitHub security advisory ([SECURITY.md](../SECURITY.md)). Everything else: an issue, or notes sent to the maintainer directly. Rough notes are fine.
