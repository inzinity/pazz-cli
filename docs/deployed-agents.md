# Deployed agents

Agents that run without you (on a server, in Kubernetes, in CI, in a cloud dev environment) can use the secrets of **one folder** of your vault. Nobody types a passphrase and nobody unlocks anything, and the agent itself never holds a key.

> [!IMPORTANT]
> Read [Use with care](../README.md#use-with-care) first. A deployment gets real values for its folder, usually production ones. Give it only the folder it needs.

To see it run, [examples/chatbot](../examples/chatbot) deploys a web chatbot this way in two containers, then tries to steal its key.

## How it works

```mermaid
flowchart LR
    add["You<br/>pazz deploy add"] -- "re-encrypt, sign" --> repo[("Vault repo")]
    repo -- "read-only clone" --> checkout
    subgraph pod["The deployment: pod, VM or CI runner"]
        checkout[("Checkout<br/>PAZZ_DIR")] --> serve["Sidecar<br/>pazz deploy serve"]
        agent["Agent container<br/>no key, no vault"] -- "PAZZ_BROKER socket" --> serve
    end
```

1. **`pazz deploy add`** (on your machine) creates a machine key and adds it as a recipient of **one folder**, then re-encrypts that folder. You sign the change; the machine key never can. You get a **token**: the machine key, the folder, and the signer keys the deployment will trust.
2. **`pazz sync`** publishes the change to the vault repo.
3. **The deployment** gets three things:
   - the token, as a secret (`PAZZ_DEPLOY`, or a file named by `PAZZ_DEPLOY_FILE`);
   - a read-only checkout of the vault repo (`PAZZ_DIR`);
   - pazz.
4. **`pazz deploy serve`** runs next to the agent, as a sidecar, and serves the folder on a socket that the agent's container shares. The agent uses `pazz run` and `pazz ls` with `PAZZ_BROKER` set, exactly as on your machine.
5. **`pazz deploy run -- <command>`** is the same thing without a sidecar, for CI steps and scripts that aren't agents.

## What a deployment can and can't do

| | Deployment |
|---|---|
| Read the folder it was given | **yes**: secrets directly in that folder, as environment variables |
| Read any other folder, a parent's shared values, or another environment | **no**: other files aren't encrypted to its key |
| Change, add or delete secrets | **no**: it has no signing key, and the broker refuses writes |
| Trust a signer the repo adds later | **no**: it trusts only the signers pinned in its token |
| Accept tampered or swapped files | **no**: every entry is checked against the signed manifest |
| Give the agent a stored value except through `run` | **no**: same broker rules as everywhere else |
| Keep working after `pazz deploy rm` | **no**: the folder is re-encrypted without its key |

A deployment reads exactly one folder, with no inheritance from parents and no environment overlay. Put everything a deployment needs into that folder:

```sh
cd ~/Projects/myapp
pazz --env prod insert db-url
pazz --env prod insert stripe-key
pazz deploy add myapp-prod --path @prod --out myapp-prod.token
pazz sync
```

## When to use something else

Production apps and agents are usually built on an SDK and deployed as services, and most platforms already have a way to give them credentials: a cloud secrets manager (AWS Secrets Manager, Google Secret Manager, Azure Key Vault, HashiCorp Vault), Kubernetes secrets, or workload identity (IAM roles, OIDC federation, Anthropic's Workload Identity Federation), where there is no stored key at all. Use those where you have them: they bring the platform's access control, rotation and audit, and are reviewed far more widely than pazz.

A pazz deployment fits when the agent should use the same vault and rules as your own machines, when you want an API key held outside the agent's container as a placeholder, or when you have no secrets manager to hand: a VM, a small server, CI on a personal project.

## Examples

### Kubernetes: agent with a sidecar

```yaml
apiVersion: v1
kind: Pod
metadata: { name: myapp-agent }
spec:
  volumes:
    - { name: vault, emptyDir: {} }
    - { name: pazz-socket, emptyDir: {} }
    - name: pazz-token
      secret: { secretName: myapp-prod-pazz }        # kubectl create secret generic myapp-prod-pazz --from-file=token=myapp-prod.token
  initContainers:
    - name: vault-checkout                           # read-only credentials for the vault repo
      image: alpine/git
      args: ["clone", "--depth=1", "https://github.com/you/pazz-vault-myapp", "/vault"]
      volumeMounts: [{ name: vault, mountPath: /vault }]
  containers:
    - name: pazz
      image: your-registry/pazz:0.1                  # any image with the pazz binary
      args: ["deploy", "serve", "--socket", "/run/shared/pazz/broker.sock", "--for", "1000"]   # add "--refresh", "5m" to follow rotations (and drop readOnly below)
      env:
        - { name: PAZZ_DIR, value: /vault }
        - { name: PAZZ_DEPLOY_FILE, value: /secrets/token }
      volumeMounts:
        - { name: vault, mountPath: /vault, readOnly: true }
        - { name: pazz-socket, mountPath: /run/shared }
        - { name: pazz-token, mountPath: /secrets, readOnly: true }
    - name: agent                                    # never sees the token or the vault
      image: your-registry/myapp-agent
      securityContext: { runAsUser: 1000 }           # the uid named by --for
      env: [{ name: PAZZ_BROKER, value: /run/shared/pazz/broker.sock }]
      volumeMounts: [{ name: pazz-socket, mountPath: /run/shared }]
```

The sidecar answers only its own uid unless `--for` names others, so pass the agent's uid (or user name). It also refuses a socket directory that it doesn't own or that others can write, where someone could swap the socket. An `emptyDir` is writable by everyone, so the sidecar keeps its socket in a directory of its own inside it (`pazz/`, created on start).

### Docker Compose

```yaml
services:
  pazz:
    image: your-registry/pazz:0.1
    command: ["deploy", "serve", "--socket", "/run/pazz/broker.sock", "--for", "1000"]
    environment: { PAZZ_DIR: /vault, PAZZ_DEPLOY_FILE: /run/secrets/pazz_token }
    secrets: [pazz_token]
    volumes: ["./vault:/vault:ro", "pazz-socket:/run/pazz"]
  agent:
    image: your-registry/myapp-agent
    user: "1000"                                     # the uid named by --for
    environment: { PAZZ_BROKER: /run/pazz/broker.sock }
    volumes: ["pazz-socket:/run/pazz"]
secrets:
  pazz_token: { file: ./myapp-prod.token }
volumes:
  pazz-socket: {}
```

### CI (GitHub Actions)

```yaml
- uses: actions/checkout@v4
  with: { repository: you/pazz-vault-myapp, path: vault, token: ${{ secrets.VAULT_READ_TOKEN }} }
- run: pazz deploy run -- ./deploy.sh
  env:
    PAZZ_DIR: vault
    PAZZ_DEPLOY: ${{ secrets.PAZZ_DEPLOY_MYAPP_PROD }}
```

### Cloud dev environments (Codespaces, Gitpod, Coder)

Same as Kubernetes. Run `pazz deploy serve` as a sidecar or companion container with a token for a *dev* folder (`--path @dev`), and set `PAZZ_BROKER` in the dev container. Inside, `pazz run`, `pazz claude` and `pazz codex` work as they do in a local dev container.

## Managing deployments

```sh
pazz deploy ls                       # name, folder, key
pazz deploy rm myapp-prod            # revoke: re-encrypts the folder without its key, lists what to rotate
pazz deploy add myapp-prod-2 --path @prod --out new.token # re-issue under a new name (expired, or after a signer change), then rm the old one
```

After `rm`, run `pazz sync` and rotate the values the deployment could read. Revoking stops it reading the *current* vault, but it may have kept copies of values it already read.

## Keeping a deployment current

When you rotate a secret in the vault, a deployment gets the new value only once two things have happened:

1. **Its checkout has the new state.** A checkout cloned once, when the pod starts, keeps serving what it had. `pazz deploy serve --refresh 5m` pulls the vault repo itself (`90s`, `5m`; a bare number is minutes). It moves to the new state only if the token's signers signed its manifest and it is no older than the state it serves, so whoever can push can't hand a running deployment an earlier state or an unsigned change; a refused update is logged, and the sidecar keeps serving what it had. For this, the checkout must be a git clone that the sidecar can write and fetch with read-only credentials (in the Kubernetes example, drop `readOnly: true` from the sidecar's `vault` mount). Without `--refresh`, restart the deployment, or run Kubernetes' git-sync next to it.
2. **The process asks again.** The sidecar reads its checkout on every request, so each new `pazz run` gets the current value. A long-running process started once with `pazz run -- node server.js` keeps the values it started with until it restarts. Work that runs `pazz run` per task (an order, a batch of records) picks up the new value on its next task.

So rotate with overlap: create the new credential, store it (`pazz --env prod insert -f stripe-key`), `pazz sync`, wait for the refresh interval or restart long-running processes, and only then revoke the old credential at the provider. Most providers allow two active keys for exactly this.

`pazz deploy` works with pazz's own git vault only. A deployment from a vault in another store (HashiCorp Vault, Himitsu) uses the store's own client and credentials.

## Running a fleet

pazz suits many deployments, across sites and regions, running off one central vault repo:

```mermaid
flowchart LR
    you["You: rotate, pazz sync"] --> repo[("Vault repo")]
    repo --> mirror[("Read-only mirror<br/>(optional, near the sites)")]
    mirror -- "deploy serve --refresh" --> s1["Site 1: sidecar → agents"]
    mirror -- "deploy serve --refresh" --> s2["Site 2: sidecar → agents"]
    mirror -- "deploy serve --refresh" --> s3["Site N: sidecar → agents"]
```

What you get:

- **One source of truth.** Change a secret once and `pazz sync`; every sidecar with `--refresh` serves the new value within its interval, without a restart.
- **Each site runs off its own copy.** A site that can't reach the repo keeps serving the last state it verified; a failed refresh changes nothing.
- **The repo isn't trusted.** Each site checks the signed manifest against the signers pinned in its token, so whoever can push can't inject a value, roll a site back, or sign themselves in.
- **Least privilege per site.** A token reads one folder (`@prod`, or a folder per region), can't write, and expires; `pazz deploy rm` cuts one off.

What to plan for:

1. **Restarts.** A long-running process keeps the values it started with. Agents that call `pazz run` per task pick up a rotation by themselves; restart long-running services after one (pazz doesn't signal changes).
2. **Pull load.** Thousands of sites fetching from GitHub every few minutes can hit its rate limits. Use a longer interval, or a read-only mirror near the sites.
3. **Tokens.** One token per role is simple, but one leak means rotating what that role reads. One per site lets you cut off a single site, but each `deploy add` re-encrypts the folder, and the folder's readers grow with the fleet. Tokens expire after 90 days by default: automate renewal, or choose `--days 0` knowingly.
4. **Repo access.** Every site needs read access to the repo. Values stay encrypted, but names and structure are visible to whoever holds that access.
5. **Logs.** Each sidecar logs releases (names, never values) locally; ship them to your logging system for one audit trail.
6. **Maturity.** pazz is pre-1.0 and not yet independently audited, and the deployment path is verified with containers and `podman kube play`, not yet on a real cluster. Pilot it on a few sites of your real infrastructure first.

For very large fleets, or where credentials should be short-lived and issued per session (dynamic database users), a secrets server built for fleets, such as HashiCorp Vault, used with its own client, is the usual choice.

## Security notes

- **The token is a key.** Anyone with the token and a checkout can read that folder. Keep it in your platform's secret store, never in images or repos. If it leaks, `pazz deploy rm` it, issue a new one, and rotate the values.
- **Pinned signers.** A deployment verifies the vault with the signer keys in its token, not with the repo's `.pazz-signers`. Someone who can push to the vault repo can't sign in a key of their own. They can still delete the repo, or stop it updating; a checkout missing a signed entry of the folder stops the deployment with an error. **After removing a signer, re-issue every token**: a token keeps trusting the signers it was issued with.
- **One folder only.** The key reads the entries directly in its folder. The folder's environments and subfolders are never encrypted to it, and the folder keeps following its parent's members as they change.
- **Refresh.** `--refresh` fetches with whatever credentials the checkout's git uses (keep them read-only), and moves the checkout only to a state signed by the token's signers that covers the version it serves, under a lock, so no request sees half of one state and half of another.
- **Rollback.** Its token records the vault's version when it was made, and a checkout older than that is refused. A deployment also records the newest version it has used, in pazz's config directory (`$XDG_CONFIG_HOME/pazz`, else `~/.config/pazz`), and refuses anything older from then on, across restarts. That record lasts only as long as the directory: a fresh container or CI runner starts without one, and someone who can push to the vault repo could then serve it an older signed state from *after* the token was made, for example one holding a value you've since rotated. Keep that directory on storage that survives restarts (set `XDG_CONFIG_HOME` to a persistent volume), restrict who can push to the vault repo, re-issue the token after a rotation that matters, or pin the deployment's checkout to a commit you choose.
- **Freshness.** Every signed state of the vault expires, 14 days after it was signed by default (`pazz trust window <days>` to change it). A deployment refuses to start from an expired state, so a fresh container can at worst be served a state from within that window. Nobody re-signs by hand: any `pazz sync` on an unlocked machine re-signs a state past half its window and pushes it, and autosync runs sync. Keep autosync on a machine that is regularly unlocked; `pazz status`, `pazz doctor` and `pazz sync` warn under 3 days left, and the sidecar logs it. A running sidecar keeps serving what it verified, and `--refresh` won't move to a newer state that has itself expired. In an emergency (no one can sync), a person can start `pazz deploy serve --allow-expired`; it is logged, and `deploy run` never takes it.
- **Which vault.** A token from `deploy add` names the vault it was made for and refuses any other, and refuses a state in the format before vault format 2 once the vault has moved on. Tokens made by earlier releases (`pazzdeploy1_`) keep working, without those checks; re-issue them to get them. A sidecar on an earlier release can't read a new token: upgrade sidecars before issuing tokens with this release. `pazz vault upgrade` gives every deployment a new post-quantum key and token; the old token stops working at the deployment's next refresh or restart.
- **Expiry.** Tokens stop working after 90 days by default (`--days N`, `--days 0` for never). pazz enforces the date; the key itself still decrypts the folder with the plain `age` tool until you `pazz deploy rm` it, so expiry is a reminder to rotate, not a revocation.
- **Who can ask the sidecar.** Only the uids named with `--for`, or without it the sidecar's own uid, checked with the kernel on each connection. Keep the socket in a volume that only the agent's container mounts. The socket's directory must belong to the sidecar's user and be writable by no one else.
- **Values reach the agent's commands, except host-tagged ones.** Code that `pazz run` gives a value to can use it, and could send it anywhere its network allows: use the platform's network policy. API keys tagged with `pazz tag NAME --host H` reach the agent only as placeholders. The sidecar adds the value on requests to `H`, made at `H`'s own address through the `HTTPS_PROXY` that `pazz run` sets, or through `NAME_BASE_URL`; so the sidecar needs egress to `H` and the agent needs none to it. `deploy run` in CI gives the command values.
- **The command never gets the token.** `pazz deploy run` removes `PAZZ_DEPLOY` and `PAZZ_DEPLOY_FILE` from the command's environment. A token *file* stays readable to anything running as the same user, so in CI prefer `PAZZ_DEPLOY` from the platform's secret store.
- **Logs show names, never values.** The sidecar logs each release with the command line and the secret names.

## Verify it yourself

`scripts/e2e-deploy.sh` runs a pod-like pair with podman or docker. The sidecar holds the token and a read-only vault checkout; the agent runs as another user and shares only the socket volume. The script checks from the agent's side: values, masking, the folder only, writes and `show` refused, no token or vault in the agent, no values in the sidecar's log. It also runs the Kubernetes pod above, unchanged except for local images and a vault cloned from your machine, with `podman kube play` (no cluster needed). Then it revokes the deployment and checks that the old token reads nothing while the sidecar keeps running.

```sh
cargo build && scripts/e2e-deploy.sh        # from a normal terminal; throwaway vault
```

`tests/deploy.rs` plays the deployment for real: a fresh `git clone` of the vault, an empty home with no pazz config, no unlock agent, only the token. It covers exact-folder reads, the sidecar with an agent that can run and list but never change or read, pinned signers rejecting tampering and foreign signers, revocation, and the human-only setup.
