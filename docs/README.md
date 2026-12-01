<p align="center"><img src="assets/logo.svg" alt="pazz" width="220"></p>

# pazz documentation

Start with the [README](../README.md): what pazz does, installing it and the quick start. [Using pazz](usage.md) covers the rest of day-to-day use: organising secrets and vaults, settings, the ways to run an agent, syncing, recovery, every command and environment variable.

## Using pazz with agents

| Guide | Read it when |
|---|---|
| [Environments](environments.md) | You keep dev, test, UAT and prod values apart, or wonder where a credential such as a cloud service principal belongs. |
| [Sandboxed agent sessions](sandboxed-agents.md) | You run Claude Code or Codex on your own machine (`pazz claude`, `pazz codex`), want API keys as [placeholders](sandboxed-agents.md#placeholders), or run the agent in [another sandbox](sandboxed-agents.md#inside-another-agent-sandbox) such as nono. |
| [Vaults in another secrets store](backends.md) | Your values live in 1Password, HashiCorp Vault, OpenBao or another server, and pazz fronts it for agents: `pazz vault add --backend`. |
| [Dev containers](dev-containers.md) | You work inside a dev container on macOS, Linux or Windows (WSL2): `pazz container`. |
| [Deployed agents and CI](deployed-agents.md) | An agent or job runs without you, on a server, in Kubernetes, in CI or in a cloud dev environment: `pazz deploy`. |
| [Separate OS user](agent-isolation.md) | You want kernel-level user separation, or your agent has no sandbox: `pazz broker`. |

## Understanding pazz

| Document | What's in it |
|---|---|
| [Architecture](architecture.md) | Goals, components, data flows (including placeholders and backend vaults) and trust boundaries, with diagrams; the best practices followed, with sources; the target core/plugin architecture. |
| [Agents and credentials: the 2026 norm](agents-and-credentials-2026.md) | What has become standard practice, the full comparison with Bitwarden Agent Access, 1Password, Infisical Agent Vault and OneCLI, and the roadmap. |

## Security

| Document | What's in it |
|---|---|
| [SECURITY.md](../SECURITY.md) | How to report a vulnerability, the model in brief, known limitations. |
| [Threat model](spec/threat-model.md) | Assets, actors, trust boundaries and every control in detail. |
| [Audit package](AUDIT.md) | Material for an external security review: scope, modules and questions. |
| [Security reviews](security-reviews.md) | The maintainer's own review rounds and what they fixed (not an audit). |

## Specifications

Drafts for review, describing the code today and the target core/plugin structure. Index, status and order of work: [spec/README.md](spec/README.md).

| Spec | What's in it |
|---|---|
| [Threat model](spec/threat-model.md) | Assets, actors, trust boundaries, controls, invariants. |
| [Core policy](spec/core-policy.md) | Every decision the core owns, per operation and caller. |
| [Broker protocol](spec/broker-protocol.md) | The broker's wire protocol, and the proposed pazz broker protocol v1. |
| [Plugin protocol](spec/plugin-protocol.md) | Stores, sandboxes, injectors and agents as plugins; the step order. |
| [Git vault format](spec/age-git-format.md) | The age-git vault on disk, exactly. |

## The project

| Document | What's in it |
|---|---|
| [CONTRIBUTING.md](../CONTRIBUTING.md) | Local CI, tests, the end-to-end checks, guidelines. |
| [Releasing](RELEASING.md) | Versioning, cutting a release, Homebrew, verifying downloads. |
| [CHANGELOG.md](../CHANGELOG.md) | What changed, release by release. |

> [!WARNING]
> pazz is provided as is, without warranty, and has not been independently audited. See [No warranty, no liability](../README.md#no-warranty-no-liability).
