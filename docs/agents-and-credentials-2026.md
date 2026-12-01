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

**3. The agent runs in an OS sandbox, and credential files are denied at the OS level.** Tool-level deny rules alone aren't enough, because a script the agent writes can open any file. Both Claude Code and Codex now ship OS sandboxes with filesystem deny rules, network allow-lists and environment scrubbing. The vendors recommend turning them on. A sandbox alone doesn't keep credentials from the commands inside it, though: an [industry review in September 2026](https://riptides.io/blog/ai-coding-agent-sandboxes-compared/) compared the built-in sandboxes of Claude Code, Codex, Gemini CLI, GitHub Copilot CLI and Cursor and found that in every one the credentials still reach the commands the agent runs. Norms 1 and 2 are what close that gap.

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

Four kinds of tool answer parts of this. Password managers now hand secrets to agents' commands; credential gateways keep keys out of the agent with placeholders; sandboxes contain the agent; pazz combines the gatekeeper, placeholders and a vault with the agents' own sandboxes.

| | pazz | Bitwarden Agent Access | 1Password (Environments, Claude, Codex) | Infisical Agent Vault | OneCLI |
|---|---|---|---|---|---|
| What it is | vault, gatekeeper and placeholders around the agent's own sandbox | protocol and CLI (`aac run`) handing vault items to a process | password manager with agent integrations | credential proxy, part of Infisical | credential gateway (proxy) |
| Where secrets live | by default a git repo you own (age, signed manifest); or Vault, OpenBao or another store pazz fronts | your Bitwarden vault | 1Password cloud | Infisical (cloud or self-hosted) | your own vault, or 1Password and others |
| Agent never holds API keys | yes: placeholders through Claude Code's proxy, or pazz's broker for Codex, other sandboxes and sidecars, at the API's own address | no: `aac run` gives the command the real value, outside the agent's transcript | yes, through its integrations | yes, any agent behind `HTTPS_PROXY` | yes, any agent behind its proxy |
| Databases without the password | yes, Postgres: the broker logs in | no | no | yes (Postgres, MySQL, SSH) | no |
| OS sandbox set up for you | yes (`pazz claude`, `pazz codex`) | no ("not a sandbox") | no | no ("not a sandbox") | no |
| Production kept from agents | built in: protected environments | by what you pair | per vault or environment | per policy | per policy |
| Dev containers, deployed agents, CI | yes (`pazz container`, `pazz deploy`) | CI via `aac` | service accounts | yes | yes |
| Tamper and rollback detection | git vault: signed manifest, verified sync; backend vault: the store's | vendor-side | vendor-side | vendor-side | n/a |
| Offline, no account | yes (git vault) | no (Bitwarden) | no | self-hosted only | self-hosted |
| Leak scan of actual values | yes: files, commits and agent transcripts | no | no | no | no |
| Recoverable without the tool | yes: plain age files (git vault) | export | export | export | export |
| Maturity | pre-1.0, not audited | early preview | generally available | preview | open source, in use |
| Cost | free, open source | free, open source; Bitwarden vault | subscription | paid | free, open source |

Readings from the vendors' own pages and announcements (November 2026); see sources below. Infisical's open-source `agent-vault` repository is no longer maintained; its product replaces it.

Encrypted files in git (the usual alternative for a vault you own) keep values in your repo and are recoverable without the tool, but the agent's commands get the decrypted value, nothing sets up a sandbox or keeps production from agents, and sync detects no tampering or rollback.

**Already on 1Password or a similar manager?** Keep it: it is the better place to store, share and audit secrets. What it doesn't do is stand between an agent and the vault. An agent running where `op` works can call it too: the Touch ID prompt doesn't say whether you or the agent asked, a service-account token in the environment is the agent's to read, and nothing ties it to one project or keeps it from production. pazz adds that boundary, with your 1Password vault behind it ([1Password as the store](backends.md#set-up)).

**Which is better depends on what you need.** For one person with secrets already in Bitwarden, `aac run` is simple, but the command still gets the real value. For a team that wants placeholders for HTTP APIs and central logs, a gateway (Infisical Agent Vault, OneCLI) is more established than pazz. pazz is the one that sets up the agent's sandbox, keeps production out of reach, gives placeholders for API keys and Postgres for any agent, and works offline with a vault you own or in front of the store you already run. It is also the one without an independent audit yet.

### Smaller open-source tools

Since 2025 a crop of small open-source tools for agents and secrets has appeared: hook-based guards that block `.env` reads and mask output, MCP vaults that hand the agent a handle instead of a value, local brokers that inject a key after you approve it in a dialog, microVM sandboxes with host-side injection, and wrappers around the macOS Keychain. Sandboxes such as nono and AWS's Strands Box also inject credentials at the network boundary; pazz works inside them ([sandboxed-agents.md](sandboxed-agents.md#inside-another-agent-sandbox)).

## Where pazz meets the norm, and where it doesn't

| Norm | pazz | Status |
|---|---|---|
| 1. The agent never holds the secret | Host-tagged API keys reach agents only as placeholders, swapped for the value on requests to their hosts at the API's own address: by Claude Code's proxy (AWS key pairs re-signed), or by pazz's broker for Codex, other sandboxes and deployment sidecars. Tagged Postgres URLs become placeholder URLs; the broker logs in. Other values return through the broker only to the command `pazz run` starts. | **Met for API keys and Postgres**, except in dev containers; other databases, and AWS keys outside Claude Code, reach the command |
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

The guardrails come first: making what exists solid, reviewed and audited before adding more.

Done:
1. **Review the specs.** The draft specs in [spec/](spec/README.md) describe the threat model, the core's policy, the broker protocol, the plugin seams and the vault format.
2. **Fix what the spec review found.** Each spec marks its findings fixed where they are: [refactor targets](spec/core-policy.md#refactor-targets), [vault format weaknesses](spec/age-git-format.md#16-weaknesses-and-ambiguities) (vault format 2), [broker protocol changes](spec/broker-protocol.md#22-refactor-list-minimal-in-order). Conformance tests pin today's behaviour for the split.

Next, in order:
1. **Split the core into a Rust workspace,** in the [step order](spec/plugin-protocol.md#83-step-order) of the plugin protocol: one pull request per step, no behaviour change unless marked.
2. **Public launch.**
3. **An independent audit of the core and the first-party plugins.** [AUDIT.md](AUDIT.md) is the package.

Then:
- **Placeholders in dev containers.** Carry the placeholder proxy over the container relay, so containers stop receiving host-tagged values.
- **AWS everywhere.** AWS requests re-signed by pazz's broker, not only by Claude Code.
- **More databases as placeholders,** on demand: MySQL and MariaDB, then SQL Server ([#7](https://github.com/inzinity/pazz-cli/issues/7)). Until then their connection strings reach commands as values, masked in output.

## Sources

**Vendor guidance**
- Anthropic, [Securely deploying AI agents](https://code.claude.com/docs/en/agent-sdk/secure-deployment) and [Claude Code sandboxing](https://code.claude.com/docs/en/sandboxing).
- OpenAI, [Codex agent approvals & security](https://developers.openai.com/codex/agent-approvals-security) and [Codex configuration reference](https://developers.openai.com/codex/config-reference).

**Products**
- 1Password, [Unified Access for AI agents](https://1password.com/press/2026/mar/1password-unified-access) (March 2026).
- 1Password, [Codex integration](https://1password.com/press/2026/may/openai-codex-integration) (May 2026).
- 1Password, [1Password for Claude](https://1password.com/press/2026/july/1password-for-claude) (July 2026).
- Infisical, [Agent Vault](https://infisical.com/platform/agent-vault) and [how it works](https://infisical.com/docs/documentation/platform/agent-vault/how-it-works).
- Bitwarden, [Agent Access SDK announcement](https://bitwarden.com/blog/introducing-agent-access-sdk/) and [bitwarden/agent-access](https://github.com/bitwarden/agent-access) (March 2026, early preview).
- OneCLI, [why we built OneCLI](https://www.onecli.sh/blog/why-we-built-onecli) and [OneCLI vs Infisical](https://onecli.sh/compare/onecli-vs-infisical).
- nono, [credential injection](https://nono.sh/blog/blog-credential-injection); AWS, [Strands Box](https://aws.amazon.com/blogs/opensource/introducing-strands-box-ai-agent-sandboxes-powered-by-dogwood/).
- HashiCorp, [native AI agent support in Vault](https://www.hashicorp.com/blog/announcing-native-ai-agent-support-in-hashicorp-vault).

**Analysis**
- Riptides, [Every AI coding agent ships a sandbox now. Your credentials still get in.](https://riptides.io/blog/ai-coding-agent-sandboxes-compared/) (September 2026).
- Infisical, [Don't give AI agents your .env](https://infisical.com/blog/dont-give-ai-agents-your-env).
- bex.co, [Keep secrets out of your AI agents: credential gateways, short-lived tokens](https://bex.co/blog/2026/09/07/keeping-secrets-out-of-ai-agents).
- NHI Management Group, [AI coding agent credentials management is now an IAM problem](https://nhimg.org/articles/ai-coding-agent-credentials-management-is-now-an-iam-problem).
- The Hacker News, [Secrets sprawl is an identity problem that AI just made impossible to ignore](https://thehackernews.com/2026/09/secrets-sprawl-is-identity-problem-that.html).
- Zylos, [AI agent credential and secret management in production](https://zylos.ai/research/2026-05-07-ai-agent-credential-secret-management-production/).
- Simon Willison, [The lethal trifecta for AI agents](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/).
- [OWASP Top 10 for LLM applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/).
