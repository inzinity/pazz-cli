# pazz-cli

Cross-platform (macOS, Linux, Windows) CLI for directory-scoped secrets, built so local AI agents (Claude Code, Codex, ...) can use secrets without them entering chat history. The binary is `pazz`.

- age-encrypted files in a git repo you own (`pazz-store`); `pazz init --github` creates it, `pazz init --remote <url>` clones it on another machine, `pazz sync` pushes/pulls
- `pass`-style hierarchy: `pazz insert prod/db-url`, `ls`, `show`, `find`, `grep`, `edit`, `generate`, `rm`, `mv`, `cp`, `git`
- scope = working directory; children inherit parent secrets, nearest wins; `/name` is store-absolute; `.pazz` file pins a stable scope name across machines
- keywords + description per secret (`-k`, `-d`, `pazz tag`), plaintext sidecar so agents can find secrets without decrypting
- `pazz unlock --ttl 8h` keeps the key in a background agent (unix socket / named pipe, in-memory only); `pazz lock` clears it

## Agent usage
```
pazz find postgres            # discover by name/keyword/description (no decryption)
pazz info postgres            # path + metadata, no value
pazz run -- npm run migrate   # secrets from this scope as env vars, output masked
echo "$VAL" | pazz insert db-url -k db,postgres -d "prod postgres"
pazz generate -q -n api-key 32 -k stripe   # create without printing
```
`pazz show` prints the value, which lands in the transcript if an agent runs it. Prefer `run`.

## Status
Core working (tested locally). Not yet: OTP, signing, Windows testing, tests, CI.
