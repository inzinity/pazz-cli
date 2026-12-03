# Compatibility

What works where, and when it was last checked. A pull request that changes behaviour on a platform updates the row and the date in the same change.

Key: **yes** verified by the check named in the cell. **partly** works with the limits stated. **no** does not work, or is refused. **unchecked** nobody has run it.

| Platform | Vault, git sync, `pazz run`, `pazz scan` | `pazz claude` (Claude Code) | `pazz codex` (Codex) | Last checked |
|---|---|---|---|---|
| **macOS** | yes: CI test job; local suite | yes: end-to-end run, Claude Code 2.1.334 | yes: end-to-end run, Codex 0.159.1 | CI 2026-11-25; agents 2026-12-02 |
| **Linux** (Ubuntu) | yes: CI test job | partly: Claude Code's sandbox blocks the broker socket, so `pazz run` can't reach secrets ([limitation](sandboxed-agents.md#limitations)) | unchecked | CI 2026-11-25 |
| **Windows 11 + WSL2** (Ubuntu 26.04) | yes: full local suite passes (`cargo test --features fast-kdf`, 14 targets) | partly: same Linux limit; the Windows `claude` shim is refused by design | unchecked; the Windows `codex` shim is refused | suite 2026-11-26; Claude Code 2.1.331 2026-11-24 |
| **Windows 11, native** | partly: see below | partly: runs Claude Code in a container that mounts only the project ([details](dev-containers.md#pazz-claude-and-pazz-codex-on-windows)); by hand with podman on 2026-11-30 the image built from the local repo and a session started and ended cleanly, and inside it `pazz ls` listed a secret, `pazz run` gave a command its value masked as `***`, and `pazz show` was refused | partly: same, for Codex; unchecked | build in CI 2026-11-25; commands by hand 2026-11-26; dev container with podman 2026-11-29; `pazz claude` with secrets, Himitsu vault and built-in Vault client 2026-11-30; e2e container, Himitsu and Vault client re-run 2026-12-02 |

## Native Windows detail

Built with the MSVC toolchain and run against a throwaway vault and one real vault, not part of the automated tests (CI only builds on Windows).

- Checked by hand: `init`, `doctor`, `insert`, `show`, `run` with masked output, `scan`, `git` commands, `sync` (the commits from `insert` and `rm` on a real vault reached its GitHub remote, read back with `git ls-remote` on 2026-11-26), `lock`, `unlock`.
- Cloning an existing vault (`pazz init --remote`) and syncing it work with `core.autocrlf` set to true, the Windows git default, or a `text` attribute in your own git attributes: pazz turns line-end conversion off in the vault repo (`core.autocrlf=false` and `* -text` in its `.git/info/attributes`) before checking anything out, because the manifest signature covers exact bytes. Checked on Linux with a test that sets both; checked by hand on Windows 2026-11-26 against a real vault cloned from GitHub with the fingerprint check, then `unlock`, `insert`, `run` (output masked as `***`) and `rm`.
- Without isolation: `pazz show` refuses in an agent session and `pazz run` masks output, but both are best effort. An agent on native Windows runs as you, can read the vault's files (the identity stays wrapped by your passphrase), and could read an unlocked agent's memory or print a secret from a command it runs under `pazz run`. Use it for convenience, not as a boundary; the "agent never sees secrets" mode is checked on macOS only.
- `claude` and `codex` run the agent in a container instead of a sandbox. Not available: `broker` and `deploy`; they need unix sockets. `autosync` runs through Task Scheduler: checked by hand on 2026-12-03 (`autosync on`, a run started with `schtasks /Run` synced two real git vaults into `autosync.log`, `status`, `off`). Skills linked into `.claude` by junction, pointing inside the project, were listed in a `pazz claude` session by hand with podman on 2026-12-02.
- Dev containers: `pazz container` serves a container from native Windows, keeping the key in its own process rather than an unlock agent ([details](dev-containers.md#windows)). Checked end to end with podman machine on 2026-11-29 (`scripts/e2e-container.ps1`): values masked, dev allowed, prod refused unless opened and then approved in the dialog, writes stay in scope, no unlock agent while serving. Docker Desktop unchecked. Re-run on 2026-12-02 with `-Dialog` against main at 4474928: all checks passed, prod released only after "Allow once" and never changed.
- Vaults in another store: the built-in HashiCorp Vault/OpenBao client, and helpers, with script helpers run through the Python launcher ([details](backends.md#writing-a-helper)). Checked end to end on 2026-11-30 with `scripts/e2e-himitsu.ps1`, the release build from main against `scripts/himitsu-stub.py`, all 9 checks passed: values in the mapped environments, tags in the notes, `ls`, `run` with and without `--env production`, `info`, `rm`, and a wrong token is an error, not an empty vault. The built-in Vault client checked end to end on 2026-11-30 with `scripts/e2e-backend.ps1` against an OpenBao 2.7.2 dev server in podman, all 15 checks passed: values and metadata in OpenBao, `run` masked and per environment, an agent refused `--env prod` and `show`, values and metadata added with OpenBao's own tools, `rm`, and a wrong token is an error. Both scripts re-run on 2026-12-02 with the release build of main at 25a9054, after helpers got an allow-listed environment: all 9 and all 15 checks passed.
- Known gaps: the vault's unix permission checks have no Windows equivalent. `pazz ls` writes UTF-8 tree characters, which drew correctly in Warp on 2026-11-26; a plain console window has not been checked.

## Keeping this current

- A change that affects one platform edits its row, names the check that supports the cell, and sets the date.
- A cell with no check behind it says **unchecked**, not **yes**.
- Re-check the agent columns after upgrading Claude Code or Codex (`scripts/e2e-agents.sh`); sandbox behaviour changes between releases.
