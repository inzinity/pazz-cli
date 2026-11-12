# Changelog

## Unreleased

### Security
- Signed vault manifest with per-device version clocks. It replaces per-entry signatures and adds rollback and deletion detection. `pazz verify` checks disk against the manifest.
- `pazz broker`: run coding agents as a separate OS user. The agent account receives only the scopes of allowed directories, and peers are authenticated by the uid the kernel reports.
- Fixes from AI-assisted adversarial review, round 1:
  - env-name injection into `pazz run`;
  - unauthenticated ciphertext;
  - agent scope escape;
  - `rm -rf /`;
  - project files selecting the scope;
  - trust pin failing open;
  - hook bypasses;
  - symlinks;
  - unbounded inputs;
  - control characters in output;
  - `git clone` option injection;
  - wall-clock TTL;
  - process hardening.

- Fixes from AI-assisted adversarial review, round 2:
  - sync is now a verified three-way merge against the merge-base manifest; it had accepted a missing remote manifest, mixed old and new files, and per-entry rollback;
  - the broker resolves the request path once and checks the peer uid before reading, closing a symlink-swap race and a slow-client stall;
  - pazz directories are kept 0700;
  - the broker releases only the allowed trees by default;
  - a symlinked HOME no longer collapses scopes;
  - `trust` shows a sanitised diff and asks for confirmation;
  - manifest size and paths are checked;
  - the key only signs manifests;
  - `.gitattributes` is pinned;
  - the env-name denylist is wider, and more buffers are zeroised.

- Fixes from AI-assisted adversarial review, round 3:
  - a directory named `@prod` no longer selects that environment: `pazz run` and the broker refuse scopes containing an `@env` level, which had released protected values without `--env` or `--allow-env`;
  - agents cannot move or copy protected-environment entries by moving their parent directory;
  - `agent-docs` never writes through symlinks (a cloned project's `AGENTS.md` could point at a shell profile) and replaces files atomically;
  - the broker's `--confirm` prompt shows the environment.
- Environments: `@env` levels inside scopes, `--env`/`PAZZ_ENV`/`pazz env set`, per-environment recipients, protected environments refused for agents, `--allow-env` on the broker.
- `pazz agent-docs` writes agent instructions into AGENTS.md and links CLAUDE.md.

### Changed
- `trust` and `resign` ask for confirmation (`--yes` skips it). `sync --prefer local|remote` settles real conflicts.
- Writes (`insert`, `generate`, `tag`, `rm`, `mv`, `cp`) need an unlocked vault, because they sign the manifest.
- The `.pazz` marker file was removed. Use `pazz scope set`.
- Licensed under MIT OR Apache-2.0.
