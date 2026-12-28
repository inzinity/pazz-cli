# Dev containers

Work inside a dev container and let the agent in there use this project's secrets. The vault, the key and your passphrase stay on your machine. The container gets a connection to `pazz container`, which serves this project only and never hands out a stored value except to the command that uses it.

> [!IMPORTANT]
> Read [Use with care](../README.md#use-with-care) first. In a dev container the **container is the boundary**: anything running inside it can ask for this project's secrets, and nothing outside it can.

## Set up a project

**1. `.devcontainer/devcontainer.json`:**

```jsonc
{
  "image": "mcr.microsoft.com/devcontainers/base:bookworm",
  "features": {
    // the pazz client only; also sets PAZZ_BROKER=/tmp/pazz-relay/broker.sock
    "ghcr.io/inzinity/pazz-cli/pazz:0": {}
  },
  // runs on your machine when the container starts; serves it until it stops
  "initializeCommand": "pazz container --background"
}
```

**2. Unlock before opening the container.** `initializeCommand` has no terminal to ask in:

```sh
pazz unlock
```

**3. Open the folder in the container** with VS Code, the `devcontainer` CLI, or any tool that follows the dev container spec. Inside, everything works as usual:

```sh
pazz run -- npm test                 # this project's secrets, masked in output
pazz --env dev run -- npm run seed   # an allowed environment
pazz claude                          # Claude Code with pazz's hook and instructions, no prompts for pazz
pazz codex
```

Without the Feature, install the client yourself (a static Linux binary from the releases page) and set `PAZZ_BROKER=/tmp/pazz-relay/broker.sock` in `containerEnv`.

**By hand instead of `initializeCommand`:**

```sh
cd ~/Projects/myapp
pazz container                 # finds the dev container for this folder; Ctrl-C to stop
pazz container my-container    # or name any running container that mounts this folder
pazz container --allow-env dev # only shared values and dev
pazz container --confirm       # approve each use of a secret in a dialog
pazz container --allow prod   # prod while serving: run only, each use approved
```

## How it works

```mermaid
sequenceDiagram
    autonumber
    participant H as pazz container<br/>(your machine)
    participant E as docker / podman
    participant R as pazz relay<br/>(in the container)
    participant A as Agent or command<br/>(in the container)
    H->>E: find the dev container
    H->>E: exec pazz relay
    E->>R: start
    A->>R: pazz run -- npm test
    R->>H: request, over the exec pipe
    H->>H: map paths, apply the rules
    H-->>R: this scope's values
    R-->>A: values, into npm test only
```

- **1.** By its `devcontainer.local_folder` label; its bind mounts give the path mapping (`/workspaces/app` → `~/Projects/myapp`).
- **3.** Listening on `/tmp/pazz-relay/broker.sock` inside the container.
- **6.** `/workspaces/app` becomes `~/Projects/myapp`, then the same broker rules apply as on the host.
- **7.** Never prod, never other projects.

When the container stops, the exec ends, `pazz container` stops, and the vault is locked again if it unlocked it.

- **One transport for every host.** Requests travel over the container engine's own `exec` pipe, so no socket has to cross the VM that Docker Desktop and podman use on macOS and Windows.
- **Same rules as everywhere else.** The host side is the broker used by `pazz claude`, `pazz codex` and `pazz broker`:
  - only the project directory you started in, and its subdirectories;
  - only unprotected environments, or the ones you name with `--allow-env` (never a protected one);
  - writes stay in the project's scope;
  - no operation returns a stored value except `run`, to the command it runs.
- **Path mapping.** The container sends its own paths (`/workspaces/app/api`). The host maps them through the container's bind mounts and then judges the result on the host. A path outside the mount is refused; so are a symlink to another project, and `..`.
- **Nothing to steal in the container.** There is no vault, key, config or unlock socket in there.
- **No standing access.** If `pazz container` had to unlock the vault, it locks it again when the container stops.

## Platforms

| Host | Engine | Status |
|---|---|---|
| macOS | Docker Desktop, podman machine | Supported. Keep the project under your home folder, which the engine's VM shares by default. Tested end to end with podman. |
| Linux | Docker, podman | Supported. Tested in CI with a fake engine. Same code path as macOS. |
| Windows, native | Docker Desktop, podman machine | Supported from PowerShell or any terminal, with the same commands. Tested end to end with podman machine on Windows 11 (`scripts/e2e-container.ps1`, including a prod release approved in the dialog); Docker Desktop unchecked. See [Windows](#windows). |
| Windows, WSL2 | Docker Desktop (WSL2 backend), podman in WSL2 | Supported: install pazz in your WSL distro and keep the project in the WSL filesystem, which is also what VS Code recommends for dev containers. |
| Cloud dev environments (Codespaces, Gitpod, Coder) | — | Through a deployment: `pazz deploy serve` with a token for a dev folder ([deployed-agents.md](deployed-agents.md)). |

`pazz container` looks for the dev container in every engine that answers (`docker` and `podman`); set `PAZZ_CONTAINER_ENGINE` to look in one only. `pazz claude` and `pazz codex` on Windows start their own container and try `podman` first.

### Windows

Native Windows has no sandbox for an agent, so a container is how an agent there uses this project's secrets without being able to read the vault. On Windows, anything running as you can use an unlocked vault, an agent started outside the container included. So:

- **`pazz container` in the foreground keeps the key in its own process.** If the vault is locked when it starts, it asks for the passphrase and never starts an unlock agent, so there is no agent other programs can ask to decrypt, and the key is gone when it stops. A program running as you could still read the memory of `pazz.exe` while it serves: keep agents in the container, not on Windows itself.
- **If the vault is already unlocked, it says so**: other programs can use it while it serves. `pazz lock` first.
- **`--background`** (for `initializeCommand`) has to unlock the vault for the server it starts, as on macOS and Linux; it locks again when the container stops. Prefer the foreground while an agent runs on Windows itself.
- Approval dialogs (`--confirm`, `--allow`) work. `pazz request`, where the agent asks you to type a value into a dialog, is not available on Windows; run `pazz insert` yourself.
- A project on a Windows drive is shared with the engine's VM, which is slower for large repos than the WSL filesystem.

#### `pazz claude` and `pazz codex` on Windows

Without a dev container of your own, the same commands as on macOS and Linux start one for you:

```powershell
cd C:\Users\me\projects\myapp
pazz claude                          # this project's shared values and unprotected environments
pazz claude --allow-env dev
pazz claude --allow prod   # run only, each use approved in a dialog
pazz codex
```

- The container mounts only the project (at `/workspaces/<folder>`) and its home, a volume of that project's own (`pazz-agent-home-<hash>`) that keeps Claude Code's and Codex's logins and transcripts between sessions. Nothing else of this machine, apart from a conversation you resume by id (below): no home folder, no SSH keys, no Docker socket. Log in once per project, in its first session; one project's agent never sees another's home. A folder that holds your home folder, pazz's config or a vault is refused.
- **podman is tried first, then Docker** (`PAZZ_CONTAINER_ENGINE` overrides). podman runs containers rootless, it is the engine these commands are checked with, and Docker Desktop's engine can answer pazz's check and still fail every build. Install podman ([podman.io](https://podman.io/docs/installation#windows), then `podman machine init`) unless you already use Docker Desktop. When neither engine answers, `pazz claude` and `pazz codex` run `podman machine start` first.
- **Resuming a conversation.** Claude Code's own exit line (`claude --settings /tmp/… --resume …`) names a file that is gone once the session ends. pazz prints one that works, `pazz claude -- --resume <id>`, when the conversation has a reply; `pazz claude -- --continue` picks this project's latest. The transcripts are in the project's home volume, so this works in a later session too. A conversation from plain `claude` is in your home folder, which the container can't see, so `--continue` never picks it: resume it by id, `pazz claude -- --resume <id>`, and pazz copies that one conversation of this project into the volume first. The agent can then read all of it, including anything pasted there. The two copies go their own ways from then on, and a copy already in the volume is kept, not replaced. The same holds for `pazz claude` inside a dev container.
- A link under the project's `.claude` to a folder, such as hooks or skills shared between projects, is mounted read-only where the link points (a junction holds an absolute path, so one into the project needs this too), so Claude Code finds the hooks the project's settings name (the image has `python3` for hooks written in Python); otherwise a missing hook is reported and every command runs without it. A link to a folder that holds your home or near pazz's config or a vault is refused, and so is a link git tracks, since a cloned repository could point it at any folder such as `~\.ssh`. Checked with podman machine; Docker Desktop may show such links elsewhere.
- In a git repo, `.git` is a read-only mount of its own: git on this machine finds hooks and settings through more of `.git` than `hooks` and `config` (`commondir`, submodules' and worktrees' own), so the agent can't change any of it, or rename `.git` away and put another in its place. It can read history and diff; you commit on the host, as under Codex. In a linked worktree, whose `.git` is a file pointing at a Windows path, git doesn't work inside the container, and that file is read-only.
- The project's `.claude/`, `.mcp.json` and `.codex/` are read-only mounts of their own too: hooks and MCP servers named there run on this machine, as you, the next time you use the project outside the container. One that doesn't exist is made empty for the session (a mount needs something to mount) and removed again at the end unless something was put in it.
- This host serves it as `pazz container` does, with the key in its own process, and removes the container when the agent exits. A container left behind by a session that was killed (Ctrl-C at the passphrase prompt, a closed window) is removed at the next start.
- The image, `localhost/pazz-agent:<commit>`, is built on first use (a few minutes): Linux pazz from the same commit as this binary, taken from the repo this binary was built from even after that checkout moves on, otherwise from GitHub. The GitHub fetch has no login, so it fails for a private fork: keep the checkout you built pazz from on the machine. A binary built from uncommitted changes needs its checkout still at that commit, and its image is rebuilt every time, never reused; and Node with Claude Code and Codex. `PAZZ_AGENT_IMAGE` names an image of your own instead.
- **The project's own tools.** `PAZZ_AGENT_EXTEND` names a Dockerfile that starts `ARG PAZZ_AGENT_BASE` and `FROM ${PAZZ_AGENT_BASE}`; pazz builds it on its own image, so the pazz inside always matches this binary, and builds it again when the file or that image changes. Its folder is the build context, but files it copies from there are not watched: change the Dockerfile to rebuild after changing one. Unlike `PAZZ_AGENT_IMAGE`, it never goes stale when pazz is upgraded. Whatever it installs runs where the secrets are: keep the file where only you change it.
- Once the agent starts, what serving prints (each release by name, refusals, errors) goes to `container.log` in pazz's config directory instead of over the agent's screen; read it with `pazz log`.
- The directory's default environment (`pazz env set`) is the session's default, as on macOS and Linux, when the agent may use it.
- The agent runs with pazz's hook, its instructions and pre-approved `pazz` commands, without a sandbox of its own: the container is the boundary, and its network is open.
- **Protected environments are weaker here than in a macOS `pazz claude` session.** A container gets real values, not placeholders, and can reach any host. The dialog decides when a prod value is released, not where it goes next: approve only commands you have read, and prefer macOS for risky prod work.

To check it with your engine, from a normal terminal after `cargo build`: `powershell -NoProfile -File scripts\e2e-container.ps1` (add `-Dialog` to also approve a prod release). It registers a throwaway vault named `pazz-e2e` and removes it at the end.

## Security notes

- **The container is the boundary.** Every process in the container can use the relay: the agent, its tools, your build. That's the point, and also the limit. A secret `pazz run` gives a command is visible to that command and could be sent anywhere the container's network allows. Use the container's network policy for that.
- **The agent's own sandbox isn't required in the container.** pazz can't rely on it there, because dev container images often disable the user namespaces it needs. `pazz claude` / `pazz codex` in a container start the agent with the hook, pazz's instructions (given with the session; nothing is written into the project) and pre-approved `pazz` commands. They don't require a sandbox, because the vault isn't there to protect.
- **No placeholders in containers** ([not built](agents-and-credentials-2026.md#not-built-yet)). The relay carries one request per line, not the stream pazz's placeholder proxy needs, and Claude Code's own masking needs its sandbox. Host-tagged tokens (`pazz tag --host`) reach the container like other secrets. So the project's `pazz.toml` settings, which anything in the container can write, apply there only once you have accepted them with a direct `pazz run` (or set them with `pazz set`) on the host; until then the container's `run` is refused.
- **What the agent writes can run later, as you.** Anything in the container can change the project's files, and some of them run on your machine the next time you work there: git hooks and git config (read-only in Windows `pazz claude` containers), editor tasks (`.vscode/tasks.json`), `.envrc`, package scripts, build files. After a session with a protected environment open, review the diff before you run anything in the project.
- **The relay socket is open to every user in the container** (mode 0666), because the container, not the user, is the boundary.
- **The host logs names and command lines, never stored values.** Don't type secret values into commands; a value on a command line is logged like any other argument. Requests appear as `container <id>` in `pazz container`'s output, or in `container.log` in pazz's config directory with `--background`.

## Verify it yourself

`scripts/e2e-container.sh` runs the whole flow with your real container engine. It:
- builds a Linux pazz;
- creates a throwaway vault and project under your home folder, refusing if you already have a vault;
- starts a container labelled like a dev container, and serves it;
- checks from inside: values, environments, prod refused, writes, no vault, paths outside the mount refused, nothing secret in the host's log;
- stops the container, checks that serving ended and the vault is locked again;
- removes everything.

```sh
cargo build && scripts/e2e-container.sh
```

Run it from a normal terminal, not from inside an agent.

