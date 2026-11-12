# pazz-cli

Cross-platform CLI for directory-scoped secrets, built so local AI agents (Claude Code, Codex, etc.) can use secrets without them entering chat history.

- age-encrypted secrets in a user-owned git repo
- scope per working directory; children inherit parent secrets
- `pazz run -- <cmd>` injects secrets as env vars and masks output
- `pazz set` reads from TTY/stdin only
- `pazz sync` pulls/pushes the encrypted store to the user's own private `pazz-store` GitHub repo, so all your machines share the same secrets

Status: design phase.
