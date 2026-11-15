# Agents and credentials: the 2026 norm

Over 2025 and 2026, coding agents went from autocomplete to processes that run commands, call APIs and change infrastructure. The way credentials are handed to them changed with it. This document records the practices that have become the norm, which tools implement them, and where pazz stands on each. For the design itself, see [architecture.md](architecture.md).

*Last reviewed: November 2026. Products and vendor features move quickly; check the sources.*

## The norm

**1. The agent never holds the secret.** The strongest pattern is for an agent never to see, store or transmit a credential. The real credential is attached outside the agent, at the network boundary or in a process the agent doesn't control:
- a credential proxy (Anthropic's "proxy pattern", Claude Code's credential masking, Infisical Agent Vault);
- a tool or MCP server that makes the authenticated call;
- the vendor's own injection channel (1Password Environments, 1Password for Claude, 1Password's Codex integration).

What the agent holds is a placeholder, a session token for the proxy, or nothing.

**2. Where a value must reach code, inject it per command, never per session.** Some secrets can't go through a proxy, such as database passwords or cloud SDK signing keys. Those are put into the environment of the one command that needs them (`op run`, `doppler run`, `infisical run`), not into the agent's session or a `.env` file the agent can read.

**3. The agent runs in an OS sandbox, and credential files are denied at the OS level.** Tool-level deny rules alone aren't enough, because a script the agent writes can open any file. Both Claude Code and Codex now ship OS sandboxes with filesystem deny rules, network allow-lists and environment scrubbing. The vendors recommend turning them on.

**4. Least privilege, scoped to the task.** Access is limited to what the task needs:
- the project rather than the whole vault;
- `dev` rather than `prod`;
- particular hosts rather than the internet;
- a read-only or test-mode key rather than an admin key.

**5. No standing access.** Access is granted per session or per task and ends with it. Mature tools ask a person to approve each session (1Password's biometric approval per task), or issue short-lived credentials that expire in minutes. Credentials don't stay usable after the work is done.

**6. Short-lived and workload identity where the provider supports it.** Static API keys are being replaced by tokens exchanged at runtime:
- OIDC federation for CI and cloud;
- Anthropic's Workload Identity Federation for API access;
- just-in-time credentials from a broker.

When a short-lived credential leaks, it is worth little.

**7. Assume prompt injection.** Anything an agent reads can carry instructions. Controls are enforced by the OS, a proxy or a broker, never by asking the model to behave. Simon Willison's "lethal trifecta" (private data, untrusted content, and a way to send data out) is the usual test.

**8. Nothing secret in the transcript, and an audit trail of names.** Values never appear in prompts, tool output or logs, because whatever the agent sees goes to the model provider and into transcripts. Access is logged by name, so you can see what was used, when, and by which session.

**9. Recoverable and portable.** Secrets live in standard, documented formats, in stores their owner controls. A tool can be replaced without losing data.

**10. Secrets never typed into the chat.** A person never pastes a credential into a prompt, and an agent that needs one asks through a channel it can't read: a vault prompt, a dialog, a one-time link. Guards on the prompt catch mistakes.

**11. Find what already leaked.** Values that reached a file, a commit or a transcript are found and rotated. Scanners that know the real values beat pattern matching.

## How the main tools compare

| | pazz | 1Password (Environments, Claude, Codex) | Infisical Agent Vault | `op run` / `doppler run` / `infisical run` |
|---|---|---|---|---|
| Where secrets live | by default a git repo you own, age-encrypted, signed manifest; or HashiCorp Vault, OpenBao or another store pazz fronts | 1Password cloud | Infisical (cloud or self-hosted) | the vendor's store |
| Agent never holds HTTP tokens | yes, host-tagged tokens: Claude Code's proxy, or pazz's broker for Codex, other sandboxes and sidecars (not yet in dev containers) | yes (injected by 1Password) | yes, any agent (proxy via `HTTPS_PROXY`) | no |
| Values reach code per command | yes (`pazz run`) | yes (Codex MCP) | not the focus | yes |
| OS sandbox set up for you | yes (`pazz claude`, `pazz codex`) | no (relies on the agent) | no (relies on the agent) | no |
| Dev containers | yes (`pazz container`; key stays on the host) | via the vendor's CLI in the container | yes (proxy) | yes (CLI in the container) |
| Deployed agents and CI | yes (`pazz deploy`: one folder, read-only, pinned signers) | yes (service accounts) | yes | yes (service tokens) |
| Teams and enterprise administration | small teams via git; or front the team's store, whose SSO and policy apply | yes | yes | yes |
| Scope | per directory, per environment; `prod` protected | per item or environment | per service and vault | per project or config |
| Standing access | per session if `pazz` unlocked it; otherwise the unlock TTL | per-session approval (biometric) | per session, expiring token | while the CLI is signed in |
| Agent can create and store secrets | yes, never seeing stored values | yes (Codex MCP) | not the focus | no |
| Tamper and rollback detection | git vault: signed manifest, verified sync; backend vault: the store's | vendor-side | vendor-side | vendor-side |
| Offline, no account | yes (git vault) | no | self-hosted only | no |
| Recover without the tool | yes, plain age files (git vault) | export | export | export |
| Independent audit | **no** | yes (vendor) | yes (vendor) | yes (vendor) |
| Cost | free, open source | subscription | open source; hosted plans | subscription or self-hosted |

### Smaller open-source tools

Since 2025 a crop of small open-source tools for agents and secrets has appeared: hook-based guards that block `.env` reads and mask output, MCP vaults that hand the agent a handle instead of a value, local brokers that inject a key after you approve it in a dialog, and wrappers around the macOS Keychain. Most do one of these things well, and most rely on the agent honouring hooks or instructions. pazz combines their useful ideas (import from `.env`, a human-only dialog for new values, leak scanning, a prompt guard) with what they don't attempt: the agent's OS sandbox set up for it, protected environments, signed and verified git sync, dev containers and deployments.

## Where pazz meets the norm, and where it doesn't

| Norm | pazz | Status |
|---|---|---|
| 1. The agent never holds the secret | Host-tagged HTTP tokens reach agents only as placeholders, swapped for the value on requests to their hosts: by Claude Code's proxy, or by pazz's broker for Codex, other sandboxes and deployment sidecars. Other values return through the broker only to the command `pazz run` starts. | **Met for HTTP tokens**, except in dev containers; database URLs and signing keys reach the command |
| 2. Per-command injection | `pazz run` puts values into one command's environment and masks them in its output. | **Met** |
| 3. OS sandbox, OS-level deny | `pazz claude` / `pazz codex` always start sandboxed: the vault, key, config and sockets are denied; the unlock agent refuses sandboxed callers. pazz refuses flags and settings that would open the sandbox. In dev containers, the container is the boundary, and the key never enters it. | **Met** |
| 4. Least privilege | Directory scopes; environments with `prod` protected; each session's broker serves one project, and only to that session's processes. | **Met** |
| 5. No standing access | A session that had to unlock the vault locks it again when it ends; the broker stops with its session. `--confirm` asks you in a dialog before each release (once, or for the session). No Touch ID yet. | **Partly met** |
| 6. Short-lived credentials | pazz stores what providers issue, so store scoped or short-lived keys where providers offer them. Deployment tokens are scoped to one folder, read-only, and expire (90 days by default), though the expiry is enforced by pazz rather than by the key. | **Partly met** |
| 7. Assume prompt injection | Boundaries are enforced by the OS sandbox and the broker. The hook and `AGENTS.md` text are conveniences, not controls. | **Met** |
| 8. No secrets in transcripts; audit trail | Only `run` returns values, to its command, and its output is masked (best effort); the broker log records names. The real-agent end-to-end check scans transcripts for values. | **Met** |
| 9. Recoverable and portable | By default plain age files in your git repo, with recovery without pazz tested in CI; or values stay in the store you already run. | **Met** |
| 10. Secrets never typed into the chat | `pazz request` lets the agent ask for a value through a dialog it can't read; `pazz import` moves `.env` files without the agent reading them; a prompt guard stops pasted credentials. | **Met**; under Codex the prompt guard runs once you trust pazz's hooks |
| 11. Find what already leaked | `pazz scan` searches files, staged changes and agent transcripts for the actual stored values. | **Met** |

## Roadmap

In the order they'd add most:
1. **An independent security audit.** [AUDIT.md](AUDIT.md) is the package.
2. **Placeholders in dev containers.** Carry the placeholder proxy over the container relay, so containers stop receiving host-tagged values.
3. **Touch ID for approvals.** `--confirm` asks in a dialog today; a biometric check would make an approval impossible to fake from the desktop.

## Sources

**Vendor guidance**
- Anthropic, [Securely deploying AI agents](https://code.claude.com/docs/en/agent-sdk/secure-deployment) and [Claude Code sandboxing](https://code.claude.com/docs/en/sandboxing).
- OpenAI, [Codex agent approvals & security](https://developers.openai.com/codex/agent-approvals-security) and [Codex configuration reference](https://developers.openai.com/codex/config-reference).

**Products**
- 1Password, [Unified Access for AI agents](https://1password.com/press/2026/mar/1password-unified-access) (March 2026).
- 1Password, [Codex integration](https://1password.com/press/2026/may/openai-codex-integration) (May 2026).
- 1Password, [1Password for Claude](https://1password.com/press/2026/july/1password-for-claude) (July 2026).
- Infisical, [Agent Vault](https://infisical.com/platform/agent-vault) and [how it works](https://infisical.com/docs/documentation/platform/agent-vault/how-it-works).

**Analysis**
- Infisical, [Don't give AI agents your .env](https://infisical.com/blog/dont-give-ai-agents-your-env).
- bex.co, [Keep secrets out of your AI agents: credential gateways, short-lived tokens](https://bex.co/blog/2026/09/07/keeping-secrets-out-of-ai-agents).
- NHI Management Group, [AI coding agent credentials management is now an IAM problem](https://nhimg.org/articles/ai-coding-agent-credentials-management-is-now-an-iam-problem).
- The Hacker News, [Secrets sprawl is an identity problem that AI just made impossible to ignore](https://thehackernews.com/2026/09/secrets-sprawl-is-identity-problem-that.html).
- Zylos, [AI agent credential and secret management in production](https://zylos.ai/research/2026-05-07-ai-agent-credential-secret-management-production/).
- Simon Willison, [The lethal trifecta for AI agents](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/).
- [OWASP Top 10 for LLM applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/).
