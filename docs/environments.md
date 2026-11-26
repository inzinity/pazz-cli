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

Names are yours: `dev`, `sit`, `uat`, `staging`, `live`, whatever your team uses. Only `prod`, `production` and `live` are protected out of the box: agents can't select, read, run with or change them, by any path. pazz's opinion is to protect any other environment that holds real data or reaches real systems (`pazz env protect uat`), and to leave open the ones an agent should work in (`dev`, `test`, often `sit`). `pazz env unprotect` opens one again; `pazz env ls` shows the list, each directory's default, and the environments present. The list is yours and applies to every vault on this machine.

For one session you can open a protected environment yourself: `pazz claude --allow-protected prod` (also `pazz codex`, `pazz container`, `pazz broker --confirm`). Every release is then approved in a dialog, and the session can run with it but never change it.

## Who can read each environment

Recipients can differ per environment, so a teammate who works on dev can't decrypt prod: `pazz init -p @prod -r <ops-key> -r <your-key>`. A deployment gets a key for one folder only: `pazz deploy add myapp-prod --path @prod`.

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
