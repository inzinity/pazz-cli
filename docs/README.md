<p align="center"><img src="assets/logo.svg" alt="pazz" width="220"></p>

# pazz documentation

Start with the [README](../README.md). It covers installing pazz, the quick start, organising secrets and the full command list.

## Using pazz with agents

| Guide | Read it when |
|---|---|
| [Sandboxed agent sessions](sandboxed-agents.md) | You run Claude Code or Codex on your own machine: `pazz claude`, `pazz codex`. |
| [Dev containers](dev-containers.md) | You work inside a dev container on macOS, Linux or Windows (WSL2): `pazz container`. |
| [Deployed agents and CI](deployed-agents.md) | An agent or job runs without you, on a server, in Kubernetes, in CI or in a cloud dev environment: `pazz deploy`. |
| [Separate OS user](agent-isolation.md) | You want kernel-level user separation, or your agent has no sandbox: `pazz broker`. |

## Understanding pazz

| Document | What's in it |
|---|---|
| [Architecture](architecture.md) | Components, data flows and trust boundaries, with diagrams; how each goal is met; the best practices followed, with sources. |
| [Agents and credentials: the 2026 norm](agents-and-credentials-2026.md) | What has become standard practice, how pazz compares with 1Password and Infisical, and the roadmap. |

## Security

| Document | What's in it |
|---|---|
| [SECURITY.md](../SECURITY.md) | Threat model, controls, known limitations, and how to report a vulnerability. |
| [Audit package](AUDIT.md) | Material for an external security review: formats, questions, review history. |

## The project

| Document | What's in it |
|---|---|
| [CONTRIBUTING.md](../CONTRIBUTING.md) | Local CI, tests, the end-to-end checks, guidelines. |
| [Releasing](RELEASING.md) | Versioning, cutting a release, Homebrew, verifying downloads. |
| [CHANGELOG.md](../CHANGELOG.md) | What changed, release by release. |

> [!WARNING]
> pazz is provided as is, without warranty, and has not been independently audited. See [No warranty, no liability](../README.md#no-warranty-no-liability).
