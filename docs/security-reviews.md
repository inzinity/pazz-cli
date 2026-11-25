# Security reviews

> [!NOTE]
> These are the maintainer's own reviews, carried out with AI review agents and checked by a human. They are not an independent audit, and no third party has reviewed pazz. Read them as a record of what was looked at and fixed, not as assurance. [AUDIT.md](AUDIT.md) prepares the independent audit pazz still needs.

Each round reviewed recent changes against [SECURITY.md](../SECURITY.md): a finding counts when it breaks a stated boundary or claim. Every fix in the rounds below came with a regression test. Pull requests on GitHub hold the details.

## 2026-11-25: sandbox grants, project settings, worktrees ([#63](https://github.com/inzinity/pazz-cli/pull/63))

Scope: changes since the last round (#41–#62): `pazz allow` and `request-access` grants, resuming with grants, local ports and file events in `pazz claude`, settings in `pazz.toml`, linked worktrees, `pazz push github`. Each finding was reproduced with the real binary in an isolated home, and the macOS sandbox rules under `sandbox-exec`.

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

Fixed afterwards: `pazz run`'s proxy port passed connections to untagged hosts through without a token, so anything that could reach the port (a sandbox with `local-ports` or a tagged database) could use it to get around its host allowlist. The proxy now requires a password made for each run, which the command gets in `HTTPS_PROXY`; checked with curl, Python, Node and Go ([#73](https://github.com/inzinity/pazz-cli/pull/73)).

## 2026-11-15: sessions, placeholders, hook ([#34](https://github.com/inzinity/pazz-cli/pull/34))

- A project's own Claude settings or `.mcp.json` could run hooks, a status line, credential helpers or MCP servers outside the sandbox while the vault was unlocked: `pazz claude` now asks first.
- Protected environments: host-tagged values were handed to Claude Code at launch; now refused, and approvals are once only.
- A placeholder beside a foreign `Authorization` header could put the value under someone else's account on the same host: refused.
- Host-tagged secrets Claude Code doesn't hold were silently replaced by the wrong key: refused.

## 2026-11-15: backend vaults ([#22](https://github.com/inzinity/pazz-cli/pull/22)) and placeholders ([#21](https://github.com/inzinity/pazz-cli/pull/21))

- Backend vaults: the sandbox now denies the store's credentials and data and removes its token variables; a metadata failure stops a release; agents can't delete from a store; helpers run by absolute path with a timeout.
- Placeholders: strict request-head parsing against smuggling, de-chunked and masked responses, compressed bodies refused, tokens revoked when their run ends, a connection cap and head deadline, a same-user check on Linux.

## 2026-11-14: first round ([#18](https://github.com/inzinity/pazz-cli/pull/18))

- Agents could copy or move a sibling project's secrets through a shared parent scope.
- `trust resign` re-pinned changed recipient or signer lists without `pazz trust`.
- `rm -r` of a folder with its own recipients made the vault look tampered with.
- `sync --prefer` couldn't settle a delete against a change.
- A refused `pazz claude` or `codex` start left the vault unlocked for 12 hours.
- A running deploy sidecar didn't re-check token expiry and the rollback floor.
- Claude settings allowing a parent of the vault, or a glob over it, weren't refused; the vault and config are now write-denied in the sandbox.
- Codex flags with attached values (`-sdanger-full-access`) slipped past the check.
- `guard claude` missed the vault's real paths and could write through symlinks.
