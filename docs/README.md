<p align="center"><img src="assets/logo.svg" alt="pazz" width="220"></p>

# pazz documentation

Start with the [README](../README.md). It covers installing pazz, the quick start, organising secrets and the full command list.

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
| [Architecture](architecture.md) | Goals, components, data flows (including placeholders and backend vaults) and trust boundaries, with diagrams; the best practices followed, with sources. |
| [Agents and credentials: the 2026 norm](agents-and-credentials-2026.md) | What has become standard practice, how pazz compares with Bitwarden Agent Access, 1Password, Infisical Agent Vault and OneCLI, and the roadmap. |

## Security

| Document | What's in it |
|---|---|
| [SECURITY.md](../SECURITY.md) | Threat model, controls, known limitations, and how to report a vulnerability. |
| [Audit package](AUDIT.md) | Material for an external security review: formats and questions. |
| [Security reviews](security-reviews.md) | The maintainer's own review rounds and what they fixed (not an audit). |

## The project

| Document | What's in it |
|---|---|
| [CONTRIBUTING.md](../CONTRIBUTING.md) | Local CI, tests, the end-to-end checks, guidelines. |
| [Releasing](RELEASING.md) | Versioning, cutting a release, Homebrew, verifying downloads. |
| [CHANGELOG.md](../CHANGELOG.md) | What changed, release by release. |

> [!WARNING]
> pazz is provided as is, without warranty, and has not been independently audited. See [No warranty, no liability](../README.md#no-warranty-no-liability).
