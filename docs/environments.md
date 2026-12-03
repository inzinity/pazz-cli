# Environments

An environment answers *which deployment?*: `dev`, `test`, `uat`, `prod`. In the vault it is an `@name` level inside a project's scope. Values there override the shared ones when that environment is selected (`--env`, `PAZZ_ENV`, or `pazz env set` per directory).

```
myapp/
├── stripe-key             shared: every environment falls back to it, and agents use it
├── db-url                 shared default (a local database)
├── @dev/azure-client-secret   dev only
├── @test/db-url           overrides db-url with --env test
├── @uat/db-url            protected here with `pazz env protect uat`: agents never get it
└── @prod/                 protected: agents never get it
    ├── db-url
    └── azure-client-secret
```

## Shared means safe for agents

A shared value reaches every environment that doesn't override it, and every agent session in the project. So keep only values you would let an agent use there: local database URLs, test-mode API keys, sandbox accounts.

## A credential belongs in the most sensitive environment it can reach

Put a credential where its *power* is, not where it happens to be used. A service principal that can change production goes in `@prod`, even if dev uses it too. If UAT and prod share one, keep a copy in each (`pazz cp @prod/azure-client-secret @uat/azure-client-secret`). Deployments read only their own environment's folder anyway.

Better still, give each environment its own credential, so the one an agent can use reaches nothing that matters.

When you store a shared value in a project that has protected environments, pazz asks first. `--env prod` puts it in that environment; `--env none` says shared on purpose (and answers the question in scripts, which have no terminal to ask in).

## Protected environments

Names are yours: `dev`, `sit`, `uat`, `staging`, `live`, whatever your team uses. Agents can't select, read, run with or change a protected environment, by any path. pazz's opinion is to protect any environment that holds real data or reaches real systems, and to leave open the ones an agent should work in (`dev`, `test`, often `sit`).

Protection is decided in two places, and an environment is protected if either lists it:

- **The vault, for everyone who uses it.** A git vault keeps its list in `.pazz-protected`, which every new vault starts with `prod`, `production` and `live`. Change it with `pazz env protect uat --team` or `pazz env unprotect uat --team`. It is a trust file like the signers: the change is signed into history, and every other machine stops at its next `pazz sync` until someone there reviews it with `pazz trust`. Until then the last list they trusted still applies, so whoever can push to the remote can't quietly open an environment. No one can unprotect on their own machine what the vault protects.
- **Your machine,** for every vault you use: the defaults (`prod`, `production`, `live`) plus `pazz env protect E` without `--team`. A vault in another store (Vault, Himitsu) keeps no pazz policy, so only this list applies to it.

With a vault in another store, three things are yours to cover:

- **The list is per machine.** Environments other than `prod`, `production` and `live` (a `uat` or `staging` with real data) need `pazz env protect` on every developer's machine; one that forgets leaves it open to agents there.
- **Start agents with `pazz claude` or `pazz codex`.** Only then does the sandbox deny the store's own sign-in (`op` and the 1Password app, a Himitsu or Vault token). An agent you start directly runs as you and can ask the store itself.
- **Let the store's permissions do the real work.** Give developers a key or 1Password access that can't read production at all; pazz's protection is a second layer, not a replacement.

`pazz env ls` shows both lists, each directory's default, and the environments present. A vault created before `.pazz-protected` existed has no list of its own until you run `pazz env protect prod --team`.

For one session you can open a protected environment yourself: `pazz claude --allow-protected prod` (also `pazz codex`, `pazz container`, `pazz broker --confirm`). Every release is then approved in a dialog, and the session can run with it but never change what is in it. It can add a new entry (`insert`, `import`, `request`), each one approved in its own dialog, so credentials get into prod without you typing them; nothing existing is replaced or removed, and a new name is refused when its variable would override one prod runs already use (a new `database-url` beside `DATABASE_URL`, or a prod entry over the shared value prod inherits). The dialog reminds you that a value the agent supplies has been seen by it, and that code reading a new variable will use it: a new `DATABASE_HOST` or `*_BASE_URL` your app prefers over its default would point production where the agent chose, so allow only entries you expect.

## Protected is not the same as private

"Protected" keeps **agents** out. It doesn't stop a **person** who can decrypt the vault: anyone whose key reads the vault reads `@prod` too, unless `@prod` has its own readers. To keep production from teammates, give it its own recipients:

```
pazz init -p @prod -r <ops-key> -r <your-key>    # re-encrypts @prod for these keys only
```

Readers are per folder, signed and pinned like the protected list, so an auditor can see who can read production from the vault itself. `pazz doctor` warns when a protected environment has no readers of its own while more than one key reads the folder above it. A deployment gets a key for one folder only: `pazz deploy add myapp-prod --path @prod`.

## Production for agents, read-only

An agent debugging production doesn't need production's power. Rather than opening `@prod` for a session, create a credential that can only look (a read-only database user, an Azure Reader role, a read-only API key) and keep it in an open environment of its own:

```
pazz --env prod-ro insert db-url        # a read-only database user
pazz run --env prod-ro -- psql "$DB_URL"
```

`prod-ro` is open, so agents use it without a dialog; tag it with `--host` and the agent gets a placeholder, never the password. When something needs writing, `--allow-protected prod` is the deliberate step, with each use approved.

## Dev never holds production data

Everything in an open environment is assumed to reach agents, and through them anywhere the session's network allows. A dev database restored from a production dump, or a test tenant with real customer records, makes "dev" production. Mask or synthesise the data, or protect that environment.

## Rotation

`pazz doctor` lists values in protected environments that haven't changed in 180 days and have no expiry recorded: rotate them, or record when they run out (`pazz --env prod tag NAME --expires 2027-03-01`), and doctor warns 30 days ahead instead.

## Copies across environments

Where one credential is kept in several environments, rotating it means updating each copy. `pazz info NAME` lists the environments a secret exists in; `--expires` on each copy (`pazz --env uat tag NAME --expires 2027-03-01`) makes `pazz doctor` warn before any lapses.

## Audit trail

A git vault records every change (who signed it, when) but not reads: values are decrypted on each person's machine, and `pazz log` covers only agents' requests on that machine. Where an auditor needs a record of every read of production, keep production in a store that logs reads, such as HashiCorp Vault or Himitsu (`pazz vault add --backend`, see [backends.md](backends.md)), and dev and test in the git vault. Agents work the same way with both.

## Example: Azure service principals

1. In Azure, create one service principal per environment. Give dev's a role on `rg-myapp-dev` only, never on the subscription, and a short-lived secret.
2. Store each under the same names in its environment, so the SDKs read the same variables whichever is selected:
   ```
   pazz --env dev insert azure-client-secret      # and azure-client-id, azure-tenant-id
   pazz --env prod insert azure-client-secret
   pazz --env dev tag azure-client-secret --expires 2027-03-01
   ```
3. `pazz run --env dev -- <command>` gives `$AZURE_CLIENT_ID`, `$AZURE_TENANT_ID` and `$AZURE_CLIENT_SECRET`, which Azure SDKs pick up with their environment credential.

Agents in a dev session get the dev secret itself, not a placeholder: an Azure client secret is sent in a request body when signing in, and placeholders cover headers, the URL path and the query string. That is why the dev principal's role matters more than where it is stored. `az login --service-principal` also leaves a token cache in `~/.azure` that later commands reuse without pazz; prefer the SDKs' environment credential, or run `az` through `pazz run` per command.
