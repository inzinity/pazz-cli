# Changelog

Notable changes, newest first. pazz follows [semantic versioning](https://semver.org); releases are cut as described in [docs/RELEASING.md](docs/RELEASING.md).

## Unreleased

No release yet. What exists now:

### Vault
- Secrets as age files in a git repo you own, readable with the reference `age` tool (`tests/interop.rs`); the key is wrapped with your passphrase (scrypt work factor 18).
- Signed manifest (Ed25519, key derived from the age identity) with per-device version clocks: unsigned or altered entries are never used, and rollback and deletion are detected. `pazz trust verify` checks disk against it.
- Trust pin on recipients, signers and the root `.gitattributes`; `pazz trust` reviews a change, `pazz trust resign` re-signs after review.
- `pazz trust fingerprint` and `init --remote URL --fingerprint CODE`: a new machine refuses a vault whose readers or signers differ.
- Multiple vaults (`pazz vault`, `bind`, `unbind`, `which`), scopes per directory (`pazz scope`), environments as `@env` levels (`--env`, `PAZZ_ENV`, `pazz env set`), per-folder recipients (`init -p`).
- Protected environments (`prod`, `production`, `live` by default; `pazz env protect`/`unprotect`), refused to agents, including the shared values they inherit.
- `pazz sync`: a verified three-way merge that lists what arrived, stops on conflicts (`--prefer local|remote`) and trust changes; a per-vault lock so a sync and a write take turns. `pazz autosync` runs it in the background (launchd, systemd user timer).
- Secret commands: `insert`, `generate`, `edit`, `show`, `ls`, `find`, `info`, `tag` (keywords, description, `--host`, `--expires`, `--exposed`), `rm`, `mv`, `cp`, `history` (`--restore` puts back signed versions only), `git`.
- `pazz import` moves `.env` files into the vault (`.env.<env>` to that environment); `pazz request` lets an agent ask you for a value in a dialog; it goes straight to the vault.
- `pazz run [--only NAME…]`: secrets as environment variables for one command, output masked as it streams (prompts show at once), including common encodings; names that change how programs run are never exported.
- `pazz scan [--staged] [--agents]`: finds actual stored values in files, staged changes and agent transcripts; transcript hits are marked exposed.
- `pazz.toml`, committed with a project: settings (`pazz set`, `unset`, `settings`; plain values `pazz run` passes unmasked, shared or per environment, refused if they look like secrets; a direct `pazz run` asks before using a `pazz.toml` you haven't seen in that form, so a cloned repo can't point a command's credentials at another host) and `[needs]` for `pazz needs`. A linked worktree whose git records use relative paths maps to its project, and a look-alike directory can no longer pose as one. `pazz status` and `pazz claude` warn about `.env` files left behind. `pazz doctor`; `pazz log`.

### Agents
- README: "Two ways to run an agent" compares plain and sandboxed sessions and when to choose each.
- `pazz run`'s HTTPS proxy takes connections only with a password made for the run, carried in the `HTTPS_PROXY` it sets: no other process can use it to reach hosts its own network rules block.
- `pazz claude`: a dev server can listen on a local port in the sandbox with `pazz allow local-ports` (or the agent's `request-access local-ports`). It is no longer on for every session: on macOS local binding also lets commands connect to any local port (a proxy there gets around the host allowlist) and accept connections from the network. A tagged database still turns it on. Grants refuse `localhost`, IP addresses and wildcards over shared suffixes (`*.co.uk`, `*.vercel.app`); the `tls-compat` dialog says it can let data around the allowlist; only `pazz claude` sessions can `request-access`; a resume with new grants checks Claude Code's settings again. The hook no longer mistakes a redirect such as `pazz 2>/dev/null ls` for a subcommand.
- `pazz claude` on macOS lets the sandbox use the file-event service, so a file-watching dev server (Vite) starts instead of crashing with `EMFILE`.
- `pazz allow host|tls-compat` (yours to set, per project or directory tree) widens a `pazz claude` sandbox by one host, or by Claude Code's weaker network isolation so `gh` can verify TLS. An agent that is blocked can run `pazz request-access`, which asks you in a dialog ("Allow for this project"); a grant applies from the next session. Grants live in your config, never in the project. One request can ask for several grants in one dialog, and when you exit a session in which you approved some, `pazz claude` offers to resume the conversation with them (no passphrase again), by its id rather than the folder's latest. Every other exit prints `pazz claude -- --resume <id>`, since Claude Code's own `claude --resume` line reopens the conversation outside the sandbox. A granted host is allowed in projects without host-tagged secrets too. `pazz claude` and `pazz codex` give the agent pazz's instructions on every start, so they no longer depend on the project's `CLAUDE.md` or `AGENTS.md`. Approval dialogs wait 5 minutes; one left unanswered tells the agent "no answer" rather than a refusal, so it can ask again.
- A `pazz run` from a process detached from the agent session (`( cmd &)`, `nohup`) is refused with a hint to use the tool's background mode; the agent instructions say it too.
- `pazz claude` and `pazz codex`: the agent in its own OS sandbox, with a per-session broker as the only way to secrets. The sandbox denies the vault, key, config and unlock sockets; unsafe flags and settings files are refused; a vault the session unlocked is locked again when it ends.
- `--allow-env`, `--allow-protected` (one session, run only, each release approved) and `--confirm` (approve each release in a dialog; protected environments once at a time).
- `pazz claude` asks before starting where the project's own settings or `.mcp.json` define hooks, a status line, credential helpers or MCP servers, which run outside the sandbox. Overlapping sessions keep the vault unlocked until the last one ends.
- Host-tagged secrets (`pazz tag --host`) are placeholders for agents. Claude Code's proxy swaps them for the value on requests to those hosts. For Codex, `pazz broker` and deployment sidecars, pazz's broker does it: `pazz run` serves `NAME_BASE_URL` (and `OPENAI_BASE_URL`/`ANTHROPIC_BASE_URL`) on a loopback port tunnelled to the broker, which sends each request over TLS to the tagged host only, and never beside other credentials. `insert` and `import` suggest `--host` for recognisable API keys.
- Placeholders reach APIs at their own address too: `pazz run` is an HTTPS proxy with a per-run CA for tagged hosts (curl, git, Python, Go, Node). Tagged Postgres URLs become placeholders in every session, Claude Code's included: the broker logs in to the real server (SCRAM-SHA-256, TLS per sslmode). Tagged AWS key pairs are re-signed by Claude Code's proxy.
- `pazz info` and `ls` show the hosts a secret is tagged for. Once any secret is host-tagged, Claude Code's proxy lets the agent reach only those domains: the `pazz claude` start-up summary says so, and the prompt guard's refusal of an interpreter near `pazz run` now says to run the command directly, where the placeholder is already in its environment (shipped in #38).
- `pazz push github [NAME…] [--repo OWNER/REPO] [--github-env ENV]` sets the scope's secrets as GitHub Actions secrets through `gh`, so rotating a key is one change in the vault and one command. Values go to `gh` on stdin, never as arguments and never printed; it lists the targets and asks first (`--dry-run`, `--yes`), refuses names GitHub rejects, and is people-only: agent sessions and the broker are refused.
- `pazz tag NAME --reach HOST` (repeatable, wildcards allowed) lets a `pazz claude` sandbox reach a host that a host-tagged secret's API points to, such as the CDN that serves its results, without the credential ever being sent there. Like `--host` it is signed with the entry and only a person can set it; backend vaults refuse it, and Codex sessions do not use it yet.
- `pazz init --vault NAME --github` names the private repo `pazz-NAME` (it was always `pazz-store`), so several vaults can share an account or organisation. The README says how to divide secrets between vaults: one per trust boundary, scopes for projects.
- `pazz claude` lists, in its start-up summary, the credential files in your home folder that the agent can read (`~/.aws/credentials`, SSH private keys, the GitHub and Fly CLI tokens and a few more), because pazz denies only its own files. Information only; nothing is blocked. Not shown for `pazz codex`, which was not tested.
- A linked git worktree uses its main project's vault, scope and default environment (`git worktree add`), with no binding per worktree. The link counts only when git's two-way record agrees; a binding or scope name set on the worktree itself wins; sessions and brokers fix the project at start. `pazz container` works from a worktree too. `pazz doctor` and the `pazz claude` summary say when a directory is a worktree.
- Works inside other agent sandboxes that allow the broker socket: `pazz broker` plus `PAZZ_BROKER` (verified with nono).
- Through the broker an agent can `run`, `ls`, `env ls`, `find`, `info`, `needs`, `generate`, `insert`, `request`, `import`, `tag` and `rm` in its directory's scope; only `run` returns values, to its command.
- The unlock agent refuses sandboxed callers (audit token on macOS, `no_new_privs` and namespaces on Linux).
- Prompt guard: a `UserPromptSubmit` hook stops a message containing a credential.
- `pazz broker`: an agent running as a separate OS user gets only the scopes of `--allow` directories.
- Best-effort guards for agents run without a sandboxed session: a reveal gate, scope confinement and masking; `pazz agent-docs` writes instructions into `AGENTS.md`.

### Vaults in another store
- `pazz vault add NAME --backend vault|HELPER`: a vault whose values live in HashiCorp Vault or OpenBao (built-in KV v2 client) or any store reached by a helper speaking pazz's JSON protocol (`docs/backends.md`, reference helper in `contrib/backends`). Scopes, environments, protected environments, the sandbox and broker, placeholders and approvals work unchanged; the store owns values, versions, access and audit.
- Backend helper for [Himitsu](https://github.com/sirsjg/himitsu) (`contrib/backends/pazz-backend-himitsu`): pazz scopes map to Himitsu projects, `@env` levels to its environments, tags to the secret's notes; checked by `scripts/e2e-himitsu.sh` against a stand-in for its API and run against a real Himitsu server; it waits out Himitsu's per-key rate limit rather than failing.

### Containers and deployments
- `pazz container`: serves a project's secrets to its dev container over the engine's `exec` pipe; the vault and key stay on the host. A dev container Feature installs the client.
- `pazz deploy add|ls|rm|serve|run`: machine keys that read one folder, read-only, trusting only the signers pinned in their token, expiring after 90 days by default, revoked by re-encryption.

### Project
- Releases: GitHub pre-releases (macOS and static Linux binaries with build-provenance attestations) and a Homebrew tap.
- Local CI (`scripts/ci.sh`, `.githooks/pre-push`); GitHub CI on approved pull requests adds the Windows build.
- End-to-end checks: `scripts/e2e-agents.sh`, `e2e-container.sh`, `e2e-deploy.sh`, `e2e-sync.sh`, `e2e-backend.sh`, `e2e-himitsu.sh`, `e2e-postgres.sh`. Last verified against Claude Code 2.1.325, Codex 0.159.1 and nono 0.82.
- Release workflow: per-job permissions, pinned actions, tags only from `main`, tests and `cargo deny` before building; rulesets for `main` and `v*` tags (`.github/rulesets`).
- Dependabot keeps crates and pinned actions current (grouped minor and patch updates, majors one at a time). SECURITY.md says what to include in a report, what is in and out of scope, and what each trust boundary leaves open; [docs/security-reviews.md](docs/security-reviews.md) records the maintainer's own review rounds. Code of Conduct (Contributor Covenant 2.1).
- Licensed under MIT OR Apache-2.0.
