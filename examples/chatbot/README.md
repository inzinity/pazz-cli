# Chatbot demo: an app that never holds its API key

A small web chatbot on Claude, deployed the way [deployed agents](../../docs/deployed-agents.md)
are: a pazz sidecar holds the deploy token and a read-only copy of the vault, and the bot runs as
another user in its own container, sharing only a socket with the sidecar.

The bot gets `ANTHROPIC_API_KEY=pazz_…`, a placeholder, and `ANTHROPIC_BASE_URL` pointing at pazz.
pazz swaps in the real key on the way to `api.anthropic.com`, and only there. The bot code is plain
Anthropic API code with nothing pazz-specific in it.

```
 browser ──> bot container (uid 1000)                     sidecar container
             python3 bot/chat.py                          pazz deploy serve
             ANTHROPIC_API_KEY=pazz_…    ── socket ──>    deploy token, vault (read-only)
             ANTHROPIC_BASE_URL=pazz          │
                                              └──> api.anthropic.com, with the real key
```

Production apps more often get their keys from the platform: a cloud secrets manager, Kubernetes secrets, or workload identity with no stored key at all. This demo shows the other shape, a key held outside the app's container; [when to use which](../../docs/deployed-agents.md#when-to-use-something-else).

## Run it

You need pazz installed, podman or docker, and an Anthropic API key. Use a fresh key with a low
spend limit, made for this demo. Run it from a normal terminal, not from inside an agent.

```sh
./demo.sh up       # builds a Linux pazz, asks for the key (hidden), starts both containers
```

Open http://localhost:8088 and chat. The vault is a throwaway one in `.demo/` with a random
passphrase; your own vault is never touched.

## Try to steal the key

Asking the bot for its key proves little, because the model never sees it. Instead, assume the bot
is fully compromised, so an attacker runs code as the bot's user:

```sh
./demo.sh attack
```

It reads the bot's environment and every process in the container. It sends the placeholder
straight to Anthropic, asks the sidecar to show the value, and tries to point pazz's proxy at
another host. Each attempt comes back `held`. The sidecar's log shows names only.

What a compromised bot *can* still do is call `api.anthropic.com` through pazz, just as the bot
itself does. pazz stops the key leaving; it doesn't stop the bot using it. So cap the key's spend,
and on a compromise revoke the deployment (`pazz deploy rm chatbot`) and rotate the key.

## Clean up

```sh
./demo.sh down     # removes the containers and .demo/
```

Then delete the key in the Anthropic Console.
