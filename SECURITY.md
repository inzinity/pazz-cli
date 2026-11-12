# Security model

pazz is a password manager whose secondary goal is to let local AI coding agents (Claude Code, Codex, …) *use* secrets without the values landing in the chat transcript. This document states precisely what it protects, what it does not, and why.

## Reporting

Please report vulnerabilities privately to the maintainer (GitHub security advisory on this repository) rather than in a public issue.

## Assets

- Secret values (`*.age` files, plaintext only ever in memory).
- The age identity (X25519 key), stored passphrase-wrapped (scrypt) in the config dir and in the vault repo as `.identity.age`.
- The integrity of the vault: which values, under which names, readable by whom, written by whom.

## Trust boundaries

| Boundary | Strength |
|---|---|
| **Another OS user** on the machine | Strong. Agent socket is 0600 in a 0700 directory whose ownership and mode are verified by both sides; config and pins are 0600. |
| **The git remote** (GitHub, or anyone with push access to it) | Strong for confidentiality and integrity, see below. Not for availability or rollback. |
| **A cloned / untrusted project directory** | Strong: nothing inside a project can select a vault or a scope. Bindings and scope aliases live only in the user's config. |
| **A coding agent running as the same OS user** | **Weak, by design.** pazz layers guards that stop accidents and prompt-injected commands, but an agent with arbitrary shell access that deliberately evades them can obtain secrets from an unlocked vault (e.g. by talking to the agent socket directly). |
| **Malware running as the same OS user** | None while a vault is unlocked. |

The last two rows are inherent to any same-user design: the agent process and the user's own `pazz` invocations are indistinguishable to the kernel. Hard isolation requires running the agent in a sandbox that cannot reach the pazz socket/store, or under a separate OS user.

## Controls

### Cryptography
- Each secret is an age file (X25519 recipients, ChaCha20-Poly1305). Recipients per directory via `.age-recipients`, nearest file wins.
- The identity is wrapped with age's scrypt passphrase mode. Unwrapping caps the scrypt work factor at 2^20 so a remote-supplied wrapped key cannot demand unbounded memory. Passphrases under 12 characters produce a warning (the wrapped key is in the repo and can be attacked offline).
- **Authenticity:** every entry has a detached Ed25519 signature (`name.sig`) over `path ‖ SHA-256(ciphertext) ‖ SHA-256(metadata)`. The signing key is derived from the age identity (`SHA-256("pazz-sign-v1\0" ‖ identity)`), so it never needs storing or syncing. Allowed signers are listed in `.pazz-signers`. Reads, `run`, keyword lookup and metadata display reject anything unsigned or signed by an untrusted key. This prevents a remote from injecting, replacing, moving or relabelling entries.
- **Trust pin:** a SHA-256 over every `.age-recipients` and `.pazz-signers` file is stored locally (outside the repo). If it changes (pull, manual edit, symlink) pazz refuses to encrypt, sign, read or push until the user reviews and runs `pazz trust`. A store without a pin is only usable while empty.

### Agent process (`pazz unlock`)
- Holds the decrypted identity in memory only; it is passed to the agent over stdin, never argv/env/disk.
- Core dumps disabled (`RLIMIT_CORE=0`), `PR_SET_DUMPABLE=0` on Linux, `PT_DENY_ATTACH` on macOS.
- TTL uses wall-clock time, so sleep does not extend it. `pazz lock` ends it immediately.
- One thread per connection, 16 MiB request cap.

### Leak guards for coding agents (best effort)
- **Reveal gate:** `show`, `grep`, `edit`, clipboard, printing `generate` and `run --no-mask` refuse inside an agent session (detected via `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `AI_AGENT`, `CODEX_SANDBOX*`, `PAZZ_AGENT`), and outside one without a terminal unless `PAZZ_REVEAL=1`. Overrides and `PAZZ_PASSPHRASE_STDIN` are ignored in agent sessions.
- **Scope confinement:** in agent sessions every path must be in the current scope, a parent, or a child; sibling projects are unreachable even with `/absolute` paths; `ls /`, directory removal and access-rule changes (`bind`, `scope`, `init`, `trust`, `resign`, `vault add/rm`) are refused.
- **Masked `run`:** output is rewritten byte-for-byte to hide each value, each line of multi-line values, and their reversed, base64/base64url, URL-encoded, hex and JSON-escaped forms.
- **Env-name denylist:** secret names that would become `PATH`, `LD_*`, `DYLD_*`, `GIT_*`, `NODE_OPTIONS`, `BASH_ENV`, proxy, CA-bundle, toolchain and similar variables are never exported by `run`.
- **Claude Code hook / Codex rules:** `pazz guard claude|codex` installs a PreToolUse hook on every tool (`pazz hook`) and Codex `forbidden` rules. The hook removes quoting before matching, refuses indirection (`$VAR` as a command, `eval`, `xargs`, `source`), environment stripping (`env -i/-u`, `unset <marker>`), any `pazz` subcommand outside an allow-list, encoders after `pazz run`, and any reference to store, identity, config or socket paths.
- **Untrusted text:** names and metadata are printed with control characters replaced, so a hostile remote cannot inject terminal escapes.

**Every item in this section can be defeated by an agent that sets out to do so.** They exist to make the safe path the easy path and to stop accidents and prompt injection, not to contain a hostile process running as you.

### Store hygiene
- Path components may not be empty, start with `.`, or contain `\`, `:` or NUL; symlinks anywhere under the store are refused for reads and writes; writes go through an exclusively created random temp file then rename.
- Secret files over 1 MiB and metadata over 64 KiB are refused; `generate` length is 1–1024.
- `git clone -- <url>` prevents option injection; all external programs are run with argument vectors, never a shell.

## Known limitations
- **Rollback and deletion:** someone with push access can delete entries or restore an older, validly signed version of an entry. Protect the remote with branch protection and review `pazz git log` after pulls.
- **Metadata is public to repo readers:** names, directory structure, keywords, descriptions, file sizes and commit times are plaintext.
- **Revocation** does not hide old secrets from a removed recipient; rotate values.
- **Same-user agents**: see trust boundaries. Masking cannot catch arbitrary transformations (e.g. `${VAR%?}`, embedding inside other encoded data); env vars of a running child are readable by same-user processes.
- **Single signer per vault by default.** Shared sub-folders accept only signatures listed in `.pazz-signers` (yours); multi-writer sharing needs the other party's signer key added and trusted.
- **Windows** builds in CI but has not been tested or reviewed; named-pipe ACLs and pipe-name squatting are unverified. Treat Windows as unsupported for security purposes.
- No third-party audit has been performed.
