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

### Changed
- Writes (`insert`, `generate`, `tag`, `rm`, `mv`, `cp`) need an unlocked vault, because they sign the manifest.
- The `.pazz` marker file was removed. Use `pazz scope set`.
- Licensed under MIT OR Apache-2.0.
