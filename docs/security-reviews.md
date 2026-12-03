# Security reviews

> [!NOTE]
> These are the maintainer's own reviews, carried out with AI review agents and checked by a human. They are not an independent audit, and no third party has reviewed pazz. Read them as a record of what was looked at and fixed, not as assurance. [AUDIT.md](AUDIT.md) prepares the independent audit pazz still needs.

Each round reviewed recent changes against [SECURITY.md](../SECURITY.md), and the last one against the [specs](spec/README.md): a finding counts when it breaks a stated boundary or claim. Every fix in the rounds below came with a regression test. The commit history and [CHANGELOG.md](../CHANGELOG.md) hold the details.

## 2026-12-03: fresh reviewers

Scope: three reviewers that had not seen the maintainers' own view, each given only the code and the specs: the architecture against what the docs claim; the HTTP placeholder proxy, the Postgres relay and the broker socket against a hostile sandbox or server; the policy core against an agent or a cloned repo.

- An agent could write the project's `.claude/`, `.mcp.json` and `.codex/`, whose hooks and MCP servers run outside the sandbox as you (medium).
- The proxy accepted a placeholder anywhere inside `Authorization`, so `Basic <token>:<their token>` paired the value with someone else's account on the tagged host (medium).
- Listing, existence and protected-list reads turned store errors into "nothing there", against the rule that a failing store is an error.
- Anyone who could reach `pazz run`'s port could fill the broker's placeholder slots without a token; a request body had no overall deadline.
- `pazz broker --allow-protected` didn't check its names; a grant asked from a subdirectory was kept for the subdirectory.
- Docs that said more than the code: the core as the only place that decides (the broker decides approvals too; RT22, RT23), Claude Code holding an opened protected environment's tagged keys (it doesn't), nothing process-wide in `ctx`.

Also from this round, separately: fuzz targets for the HTTP and Postgres parsers, and the SCRAM login on the RustCrypto `hmac` and `pbkdf2` crates. Then RT22 and RT23: the broker's decisions and the duplicated writes moved into `pazz-core` (`approval`, `write`).

## 2026-11-30 to 2026-12-01: specs

Scope: writing down, as specs, the threat model, every policy decision, the broker protocol, the plugin seams and the vault format, at the commit before the core/plugin split; every place where the code and the written rule disagreed, or a rule lived in more than one place, was a finding. The split into `pazz-core` and plugin crates followed, behind conformance tests written first.

- A broker served any protected environment whenever approvals were on, not only one a person opened for the session; and checked `--allow-env` against this machine's protected list only, so an environment protected only in the vault could be released without approval.
- A broker's `names` decrypted host-tagged values, without approval, to tell Postgres URLs apart.
- A container's `run` used a project's `pazz.toml` nobody had reviewed, although host-tagged secrets reach containers as values.
- Signed metadata that didn't parse read as empty, so a host-tagged secret went to agents as its value; hosts and reach from a backend store weren't checked like `pazz tag --host`; the built-in Vault client dropped `reach`. A refused `pazz tag` still saved `--expires` and `--exposed`.
- A deployment sidecar without `--for` answered any uid, didn't check its socket directory, and kept its rollback mark in memory only.
- A malformed frame stopped `pazz container` serving; a reply over the frame limit killed the relay.
- Session binding walked the peer's ancestry by bare pid, so a reused pid could pass; a placeholder token worked on any tunnel while its run lasted; terminal `--confirm` had no quiet period after a no; the client read an answer of any size; the unlock agent had no read deadline, and on Windows its pipe kept default security.
- Grants lasted until `pazz allow rm`.
- A brokered `request -f` could replace a value in a store without history.
- Vault format: the trust-pin digest wasn't injective, so a folder's own recipients file could disappear without the pin noticing; the wrapped key wasn't signed; a manifest didn't name its vault; equal clocks with different entries read as tampering; nothing showed a remote withholding newer states. Fixed by vault format 2 (signed trust files and wrapped key, vault id, expiring signed states).
- The broker protocol had no version and no error codes, so `pazz import` matched error text. Fixed by broker protocol v1.

Still open, each listed in its spec: approvals for a direct `pazz request` have no quiet period; settings in a session broker's runs aren't reviewed (tagged keys stay placeholders there); strict JSON and a path profile for the vault format; see [core-policy.md](spec/core-policy.md#refactor-targets) and each spec's open questions.

## 2026-11-26: second pass over the whole repository

Scope: everything on `main`, in four areas (placeholders and broker; sandboxed sessions and project input; vault, git remote and other users; backends and release). Findings were reproduced with the real binary in isolated homes, local bare remotes and a scripted backend helper.

| Finding | Severity | Fix |
|---|---|---|
| A project's `.claude/settings.json` could widen Claude Code's sandbox (writable paths such as where pazz is installed, the Docker socket, extra hosts) without a prompt | high | asked at the terminal, like hooks |
| On macOS a remote-pushed `.Age-Recipients` (or `.age-recipientſ`) was read as `.age-recipients` but unseen by the trust pin and fingerprint, so a remote could add a reader | high | lookalike names change the pin and are never trusted |
| The broker ran a helper's `#!/usr/bin/env` interpreter and `git` from a `PATH` that could include a project's `.venv/bin`, which the agent can write | medium-high | the broker drops the directories it serves from its `PATH` |
| A `pazz.toml` swapped between being read and being checked passed the review with the other content | medium | one read for both |
| A backend store failing `meta-get` read as empty metadata, which an agent's `pazz tag` wrote back, stripping a secret's hosts so later runs released the value instead of a placeholder | medium | metadata reads that feed a write or release fail closed |
| An agent could overwrite a backend value through a second name the store doesn't list (`@development/KEY` in Himitsu, another case on a case-insensitive store) | medium | helper refuses `@<base>`; agent writes compared without case |
| A project's `.codex/config.toml` could add MCP servers, hooks or sandbox settings to `pazz codex` without a prompt | medium | asked at the terminal |
| A project's Claude `env` could set `LD_PRELOAD` or `NODE_OPTIONS` for the hooks Claude Code runs outside the sandbox | medium | asked at the terminal |
| The config directory was readable in the sandbox when no vault is named `default` | low-medium | always denied |
| The broker forwarded request chunk extensions and trailers as sent, so a bare LF in them reached the host | low | chunk sizes rewritten, extensions and trailers dropped |
| A response in `Transfer-Encoding: gzip` (or `gzip, chunked`) passed compressed and unmasked | low | refused |
| `pazz run`'s port and the Postgres login timed out per read only, so a client sending a byte at a time could hold every slot before any credential was checked | low | 30 seconds in all |
| `init` and `init --remote` left the store (and the cloned wrapped key) 0755/0644 until the next command | low | directories created 0700 |
| A pull that removed the manifest and every entry passed `trust verify` | low | refused once this machine has seen a manifest |
| Release workflow ran `cargo build` with attestation permissions; CI ran on anyone's approving review; `install.sh` allowed TLS downgrades and could run half-downloaded | low | separate attest job, reviews gated on association, `--proto '=https' --tlsv1.2` and a `main` wrapper |
| `init --remote` followed a symlinked `.identity.age` or `.identity.pub` | nit | symlinks refused |

Not changed, documented: the token is swapped in the path, query and headers, so an agent can have the API store the value and read it back from an untagged host.

## 2026-11-25: sandbox grants, project settings, worktrees

Scope: changes since the last round: `pazz allow` and `request-access` grants, resuming with grants, local ports and file events in `pazz claude`, settings in `pazz.toml`, linked worktrees, `pazz push github`. Each finding was reproduced with the real binary in an isolated home, and the macOS sandbox rules under `sandbox-exec`.

| Finding | Severity | Fix |
|---|---|---|
| `allowLocalBinding`, on for every `pazz claude` session, also lets sandboxed commands connect to any local port (a proxy there gets around the host allowlist) and accept connections from the network on macOS | medium-high | opt-in `local-ports` grant; still on for a tagged database |
| A look-alike directory could pose as a worktree whose git records use relative paths, and take its project's vault and scope: the back-pointer was resolved against the current directory | medium | resolved against the worktree record |
| A cloned repo's `pazz.toml` could set variables such as `PGHOST` or `OPENAI_BASE_URL` for a direct `pazz run`, sending the real credentials elsewhere | medium | a direct run uses a `pazz.toml` only after you accept the content shown |
| Resuming with new grants restarted Claude Code without checking the project's Claude settings again | medium | checked before every resume |
| The `tls-compat` dialog didn't say it lets data reach hosts the allowlist blocks | medium-low | dialog, banner and docs say so |
| Grants accepted `localhost`, IP addresses and wildcards over shared suffixes (`*.co.uk`, `*.vercel.app`) | low | refused |
| A container or another account's agent could ask for grants that apply to your own `pazz claude` sessions | low | `request-access` answered only for `pazz claude` sessions |

Checked without findings: dialog text injection, config writes from the sandbox, project and directory spoofing for grants, reaching the broker or unlock socket through local ports, file events for denied paths, `tag --reach`, the injected agent instructions, absolute-path worktrees, `pazz push github`.

Fixed afterwards: `pazz run`'s proxy port passed connections to untagged hosts through without a token, so anything that could reach the port (a sandbox with `local-ports` or a tagged database) could use it to get around its host allowlist. The proxy now requires a password made for each run, which the command gets in `HTTPS_PROXY`; checked with curl, Python, Node and Go.

## 2026-11-15: sessions, placeholders, hook

- A project's own Claude settings or `.mcp.json` could run hooks, a status line, credential helpers or MCP servers outside the sandbox while the vault was unlocked: `pazz claude` now asks first.
- Protected environments: host-tagged values were handed to Claude Code at launch; now refused, and approvals are once only.
- A placeholder beside a foreign `Authorization` header could put the value under someone else's account on the same host: refused.
- Host-tagged secrets Claude Code doesn't hold were silently replaced by the wrong key: refused.

## 2026-11-15: backend vaults and placeholders

- Backend vaults: the sandbox now denies the store's credentials and data and removes its token variables; a metadata failure stops a release; agents can't delete from a store; helpers run by absolute path with a timeout.
- Placeholders: strict request-head parsing against smuggling, de-chunked and masked responses, compressed bodies refused, tokens revoked when their run ends, a connection cap and head deadline, a same-user check on Linux.

## 2026-11-14: first round

- Agents could copy or move a sibling project's secrets through a shared parent scope.
- `trust resign` re-pinned changed recipient or signer lists without `pazz trust`.
- `rm -r` of a folder with its own recipients made the vault look tampered with.
- `sync --prefer` couldn't settle a delete against a change.
- A refused `pazz claude` or `codex` start left the vault unlocked for 12 hours.
- A running deploy sidecar didn't re-check token expiry and the rollback floor.
- Claude settings allowing a parent of the vault, or a glob over it, weren't refused; the vault and config are now write-denied in the sandbox.
- Codex flags with attached values (`-sdanger-full-access`) slipped past the check.
- `guard claude` missed the vault's real paths and could write through symlinks.
