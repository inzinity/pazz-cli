# Vaults in another secrets store

By default a pazz vault is a git repo of age-encrypted files that you own. A vault can instead keep its values in a secrets store your organisation already runs: HashiCorp Vault, OpenBao, a commercial password manager or your own server. pazz then fronts that store for agents. The values, access control, versions and audit log stay in the store; pazz adds what agents need:

- the OS sandbox around `pazz claude` and `pazz codex`, with a per-session broker as the only way to secrets;
- scopes per project, environments, and protected environments that agents never get;
- placeholders for host-tagged API keys, masking, approval dialogs;
- `import`, `request`, `needs`, `scan` and the rest of the everyday commands.

You can mix both: your own git vault for personal projects, a store-backed vault for a client or a team.

## Set up

**HashiCorp Vault or OpenBao** (built in, KV version 2):

```sh
vault login                                   # or `bao login`; pazz uses the CLI's token
pazz vault add team --backend vault \
  --backend-arg addr=https://vault.example.com \
  --backend-arg mount=secret \
  --backend-arg prefix=pazz                   # a folder for pazz's secrets inside the mount
pazz bind team ~/Clients/acme
```

The token comes from `VAULT_TOKEN` (or `BAO_TOKEN`), or `~/.vault-token`, exactly as the store's own CLI finds it. `addr` can come from `VAULT_ADDR`; `namespace=` (or `VAULT_NAMESPACE`) selects an enterprise namespace, and `cacert=FILE` (or `VAULT_CACERT`, `BAO_CACERT`) adds your own CA, in PEM, to Mozilla's roots for a server with an internal certificate. `pazz vault add` reaches the store once, so a wrong address or a missing sign-in shows up straight away.

A secret `acme/api/db-url` lives at `secret/pazz/acme/api/db-url` with its value in the field `value`; its production value at `secret/pazz/acme/api/@prod/db-url`. Keywords, description, hosts, reach hosts, expiry and exposure are kept as the secret's `custom_metadata` (`pazz_keywords`, `pazz_hosts`, …), next to any custom metadata other tools keep there. Values written with `vault kv put` show up in pazz like any other; one written with a single other field (`password=…`) reads too. A soft-deleted secret, or one with several fields and no `value`, is skipped with a warning. Point `addr` at the active node: a redirect from a standby is an error, not a silent no-op.

**[Himitsu](https://github.com/sirsjg/himitsu)**, a self-hosted secrets server, through the helper in [`contrib/backends/pazz-backend-himitsu`](../contrib/backends/pazz-backend-himitsu) (Python 3, standard library only):

```sh
export HIMITSU_TOKEN=himi_…                       # a Himitsu API key scoped to the project
pazz vault add team --backend /path/to/pazz-backend-himitsu \
  --backend-arg url=https://himitsu.example.com \
  --backend-arg map=acme/api=PROJECT_UUID         # a pazz scope → a Himitsu project (repeatable)
pazz bind team ~/Clients/acme/api
```

`acme/api/DATABASE_URL` is the key `DATABASE_URL` in the project's `development` environment (`base=SLUG` picks another), and `acme/api/@production/DATABASE_URL` the one in `production`, which pazz keeps from agents by default and Himitsu protects too. Keywords, description, hosts and expiry are one `pazz-meta:` line in the secret's notes, below any notes people wrote; whoever can edit notes in Himitsu can change where a host-tagged key is sent. Use `UPPER_SNAKE_CASE` names: others are stored, but Himitsu's drift check flags them. `write=false` with a read-only key makes the vault read-only in pazz; `token-file=PATH` reads the key from a file instead. Himitsu limits each API key to 120 requests a minute by default, and every pazz command makes a few: when a burst hits the limit, the helper waits out the window (up to a minute) instead of failing. `scripts/e2e-himitsu.sh` runs pazz through the helper against a stand-in for Himitsu's API; the helper has also been run against a real Himitsu server (commit 6df08b8, September 2026).

**[1Password](https://1password.com)**, through the 1Password CLI (`op`) and the helper in [`contrib/backends/pazz-backend-1password`](../contrib/backends/pazz-backend-1password) (Python 3, standard library only):

```sh
brew install 1password-cli                        # then 1Password → Settings → Developer → Integrate with 1Password CLI
pazz vault add team --backend /path/to/pazz-backend-1password \
  --backend-arg map=acme/api=Engineering          # a pazz scope → a 1Password vault (repeatable)
pazz bind team ~/Clients/acme/api
```

`acme/api/db-url` is the item titled `db-url` in the vault `Engineering`, its value the item's password field (`field=credential` reads an API Credential's field instead), and `acme/api/@prod/db-url` the item `@prod/db-url`. Items pazz creates are Passwords; items you made yourself are read as they are, and titles that aren't valid pazz names (spaces, for example) are skipped. Two items with the same title are an error, never a guess. Keywords, description, hosts and expiry are a `pazz-meta` text field on the item: whoever can edit items in that vault can change where a host-tagged key is sent. Values reach `op` only in a private temporary file, never on its command line. Sign-in is whatever `op` uses: the desktop app with Touch ID for a person (expect its prompt when the broker first reads the store in a session), or a service account (`OP_SERVICE_ACCOUNT_TOKEN`) on a server. The broker runs the helper outside the agent's sandbox, and the sandbox denies `op`'s config and the desktop app's CLI integration, so an agent can't use your 1Password sign-in itself. `account=` picks an account, `op=PATH` a binary, and `write=false` makes the vault read-only in pazz. `scripts/e2e-1password.sh` runs pazz through the helper against a stand-in for `op`, or against your own account with `OP_REAL=1 OP_TEST_VAULT=<an empty vault>`.

**Any other store**, through a helper program:

```sh
pazz vault add work --backend /usr/local/bin/pazz-backend-mystore --backend-arg https://secrets.internal
```

`vault add` records the helper file's sha256, and pazz checks it before every run of the helper: a helper that changed since (an upgrade, or someone else's edit) is refused. Review the new version, then trust it with `pazz vault pin work`. The pin covers the helper file only, not its interpreter or what it imports. The built-in `vault` client needs no pin.

## Using it

Nothing changes in day-to-day use. In a directory bound to the vault:

```sh
pazz insert db-url                            # stored in the backend
pazz --env prod insert db-url
pazz tag stripe-key --host api.stripe.com     # agents get a placeholder
pazz run -- npm run migrate
pazz claude                                   # the session's broker reads from the backend
```

There's nothing to unlock: the store handles sign-in. Commands that work on pazz's own git repo explain that they don't apply: `init`, `sync`, `history` (and `--restore`), `trust` (and `fingerprint`, `verify`, `resign`), `git`, `deploy`. Use the store's own versioning, policies and audit log for those.

## Writing a helper

A helper is any executable. For each request pazz runs it with the configured arguments, in your home directory, writes one JSON object to its stdin, and reads one JSON object from its stdout. To fail, exit non-zero with a one-line message on stderr; pazz shows the last line. Anything the helper starts is stopped with it: a process group on macOS and Linux, a job object on Windows.

Its environment is a short allow-list of yours (or the broker's, which drops from `PATH` the project directories it serves), with `PAZZ_BACKEND_PROTOCOL=1` added:

- the base list: `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`, `LC_*`, `TZ`, `TMPDIR`, `TERM`, `XDG_*`, the proxy variables (`HTTPS_PROXY` and friends, either case), `SSL_CERT_FILE`, `SSL_CERT_DIR`, and on Windows `SystemRoot`, `APPDATA`, `TEMP` and the like;
- the variables pinned for the vault: what the helper's `hello` lists in `env` and `private_env` (the 1Password helper `OP_*`, Himitsu's `HIMITSU_*`), recorded by `vault add` and refreshed by `vault pin`, plus any you add with `--pass-env NAME` (repeatable; `NAME_*` for a prefix), for example a cloud's workload-identity variables.

Nothing else reaches it: not another tool's token in your shell, never a `PAZZ_*` variable, and never an agent marker (`AI_AGENT`, `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `CODEX_SANDBOX`, `CODEX_SANDBOX_NETWORK_DISABLED`), so a helper can't tell whether a person or an agent is asking, or from which project. `vault add` and `vault pin` print what the helper gets. If a helper can't sign in because it needs another variable, add it: `pazz vault pin work --pass-env AWS_PROFILE`. A relative path in the helper's arguments is relative to your home directory.

On Windows, a helper that isn't an `.exe` (such as the Python helpers in `contrib/backends`) runs through the Python launcher, `py.exe`, which reads the script's `#!` line the way macOS and Linux do. pazz uses the launcher where the python.org installer puts it (`%SystemRoot%\py.exe`, or `%LOCALAPPDATA%\Programs\Python\Launcher\py.exe` for a per-user install), never one found on `PATH`.

| Request | Response |
|---|---|
| `{"op":"hello"}` | `{"version":1,"write":true,"meta":true,"private_paths":["~/.mystore-token"],"private_env":["MYSTORE_TOKEN"],"env":["MYSTORE_*"],"kind":"store"}` (`kind` is optional; anything but `store` is refused; `env` lists what else the helper reads, `NAME_*` for a prefix, and is asked with the base environment only, at `vault add` and `vault pin`) |
| `{"op":"list"}` | `{"paths":["acme/api/db-url","acme/api/@prod/db-url"]}` |
| `{"op":"get","paths":["acme/api/db-url"]}` | `{"values":{"acme/api/db-url":"postgres://…"}}` (leave out paths that don't exist) |
| `{"op":"put","path":"…","value":"…"}` | `{}` |
| `{"op":"delete","path":"…"}` | `{}` |
| `{"op":"meta-get","paths":[…]}` | `{"meta":{"<path>":{"keywords":[],"description":"","hosts":[],"expires":"","exposed":""}}}` |
| `{"op":"meta-put","path":"…","meta":{…}}` | `{}` |

- **Paths** are pazz names: folders separated by `/`, an environment level as `@env`. Map them to whatever your store uses. pazz ignores any listed path that isn't a valid name. Each pazz name must map to exactly one stored item, and no other name may reach it: pazz decides from `list` whether an agent's write would replace a value. (pazz also treats names differing only in case as the same.)
- **`meta-get` failing, or answering with something that isn't metadata,** stops whatever needed it: pazz never writes back or releases from metadata it couldn't read. Leave out paths that have no metadata.
- **`write: false`** makes the vault read-only in pazz: values are managed in the store, and pazz only reads them.
- **`meta: false`** means the store keeps no keywords, descriptions or hosts. `pazz tag` then fails, and placeholders (`--host`) aren't available for that vault.
- **`private_paths` and `private_env`** name where the helper keeps the store's credentials or data (a token file, a local cache) and the environment variables that hold them. `pazz claude` and `pazz codex` deny those paths in the agent's sandbox and remove those variables from its environment. Paths are absolute or start with `~/`; any other entry is an error, so a path pazz can't place is never left readable. List everything an agent must not read; the reference helper lists its directory, the built-in client `~/.vault-token`, `VAULT_TOKEN` and `BAO_TOKEN`.
- **Batching:** `pazz run` asks for every value it needs in one `get` request, so a helper with network round trips stays fast.
- **Sign-in** is the helper's job: read a token from the environment or a file, call the store's CLI, use the machine's workload identity. pazz never sees the store's credentials, and agents never reach the helper; it runs in your account or in the broker, outside the sandbox.

[`contrib/backends/pazz-backend-dir`](../contrib/backends/pazz-backend-dir) is a complete helper in about 80 lines of Python that keeps secrets as files in a directory. It is the template to start from: replace its file operations with calls to your server. pazz's own tests use it.

## What changes in the security model

- **The store is trusted for values and their integrity.** pazz's signed manifest, recipient lists and rollback checks belong to its git vault; a backend vault relies on the store's access control and versioning instead. Whoever can write to the store's path can change what pazz hands to commands.
- **Agents can read and add, not destroy.** Through pazz an agent can use, create and tag secrets in the store, but not remove, move or overwrite one: the store may keep no earlier version to go back to. Those are yours.
- **Agents still never reach the store.** In a sandboxed session the broker runs the helper or the built-in client outside the sandbox; the sandbox denies pazz's config, which names the backend. Scopes, protected environments, placeholders and approvals are enforced by pazz exactly as for a git vault.
- **The helper runs as you.** It is configured by a human only (`vault add` and `vault pin` are refused to agents) and receives values on stdout; a changed helper file isn't run until you pin it again. Keep it, and the store's token, as private as the store itself.
- **Plain `http://` is only accepted for a dev server on this machine** (`127.0.0.1`, `localhost`, `[::1]`); anything else must be `https://`, verified against Mozilla's root store.

## Verify it yourself

`scripts/e2e-backend.sh` starts an OpenBao dev server (`brew install openbao`), adds a vault through the built-in backend, and checks values, environments, metadata in `custom_metadata`, values written with `bao kv put`, protected environments for agents, placeholders through the broker, and that the broker's log has no values. On native Windows, `scripts\e2e-backend.ps1` runs the same checks except the broker's, with the server in a podman or Docker container. `tests/backend.rs` covers the helper protocol with the reference helper.

On native Windows, `powershell -NoProfile -File scripts\e2e-himitsu.ps1` runs the Himitsu checks of `scripts/e2e-himitsu.sh` with Windows pazz, through the Python launcher, against the same stand-in for Himitsu's API. It registers a vault named `pazz-e2e-himitsu` and removes it at the end. The `windows_tests` in `crates/pazz-store-helper/src/lib.rs` check a script helper through the launcher, and that a process a helper leaves holding its output open is stopped with it.
