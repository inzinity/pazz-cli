# Running a coding agent as a separate OS user

> [!TIP]
> Prefer [`pazz claude` / `pazz codex`](sandboxed-agents.md): the agent's own OS sandbox gives the same boundary without a second account. Use a separate OS user when you want the kernel's user separation as well, or for agents that have no sandbox.

The leak guards in pazz stop accidents and prompt injection, but an agent that runs as *you* can always reach whatever you can, including an unlocked vault. The only real boundary is the kernel: run the agent under its own account and let it ask a broker, running as you, for the secrets of the projects you allow.

```
 you (uid 501)                                 agent account (uid 502)
 ─────────────                                 ───────────────────────
 pazz unlock                                   claude / codex
 pazz broker --for pazzagent \        socket     └─ pazz run -- npm test
     --allow ~/Projects/myapp   ◀──────────────     (PAZZ_BROKER=...)
   checks peer uid (kernel),                       gets env for myapp's scope only,
   cwd ∈ allowed dirs, signed manifest,            output masked
   logs names (never values)
```

What the agent account **can** get: the values of the scopes at or below the `--allow` directories, as env vars in processes it starts. Add `--include-parents` to also release shared credentials stored in scopes above them. That is inherent to letting code use a secret. Host-tagged API keys are the exception: they arrive as [placeholders](sandboxed-agents.md#placeholders) that the broker swaps for the value on requests to their hosts.

What it **cannot** get: your age key or passphrase, other scopes, other vaults, your config, the unlock socket, or anything else in your home directory.

## Setup (macOS)

```sh
# 1. a standard, non-admin account for agents
sudo sysadminctl -addUser pazzagent -fullName "Coding agent" -password -
# 2. let it work on one project (ACL inheritance covers new files)
chmod +a "pazzagent allow list,add_file,search,add_subdirectory,delete_child,readattr,writeattr,readextattr,writeextattr,readsecurity,file_inherit,directory_inherit,read,write,append,execute,delete" ~/Projects/myapp
# 3. as you
pazz unlock
pazz broker --for pazzagent --allow ~/Projects/myapp --allow-env dev   # add --confirm to approve each request
# 4. start the agent as that user
sudo -u pazzagent -i env PAZZ_BROKER=/tmp/pazz-broker-$(id -u)/broker.sock \
    sh -c 'cd ~/../'"$USER"'/Projects/myapp && pazz claude'
```

## Setup (Linux)

```sh
sudo useradd --create-home --shell /bin/bash pazzagent
setfacl -R -m u:pazzagent:rwX -m d:u:pazzagent:rwX ~/Projects/myapp
setfacl -m u:pazzagent:x ~ ~/Projects          # traverse only
pazz unlock
pazz broker --for pazzagent --allow ~/Projects/myapp
sudo -u pazzagent -i env PAZZ_BROKER=/tmp/pazz-broker-$(id -u)/broker.sock bash -c 'cd /home/'"$USER"'/Projects/myapp && pazz codex'
```

With `PAZZ_BROKER` set, `pazz claude` / `pazz codex` start the agent with pazz's hook, its instructions and pre-approved `pazz` commands, nothing written into the project. A plain `claude` / `codex` works too, without them.

## Check the boundary

Run these as the agent account. Every one must fail:

```sh
cat ~you/.pazz-store/.identity.age
ls ~you/Library/Application\ Support/pazz ~you/.config/pazz
pazz show db-url                       # "values are never shown"
cd ~you/Projects/other && pazz run -- true   # "not a directory this broker serves"
```

On macOS, standard accounts share the `staff` group and home directories are often group-readable. pazz writes its files mode 0600 and its unlock socket directory 0700 (the broker's is 0711, with the socket open to the agent's account), but other things in your home may be readable. Check with `ls -la ~` and tighten with `chmod 700 ~` if needed.

## Notes

- The broker serves each connection on its own thread and gives a client 5 seconds to send its request, so a slow client or a dialog waiting for you doesn't hold up the others. A misbehaving agent can slow its own requests but cannot get anything more.
- The broker never asks for passphrases. If a vault locks (TTL), requests fail with "vault is locked" until you `pazz unlock` again.
- `--confirm` prompts on the broker's terminal for every use of a secret, showing the command and the variable names. As in the dialog, `a` allows those entries for the rest of the session (not in a protected environment), and after a no, nothing is asked for a minute.
- The broker log (stderr) lists the uid, vault, scope, command and released names. It never lists values.
