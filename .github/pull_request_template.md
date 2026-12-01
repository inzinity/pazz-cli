## What and why

## Checklist
- [ ] `scripts/ci.sh` passes (format, lint, `cargo deny`, all tests, macOS/Linux)
- [ ] Security-relevant changes come with a test that fails without them
- [ ] Changes to agents, placeholders, containers, deployments, syncing or backends: the matching `scripts/e2e-*.sh` passes
- [ ] README or `docs/usage.md` and the affected guide are updated, or the description has a line `No doc change: <reason>` (the `docs` check looks for it)
- [ ] Changes to the broker protocol, the vault format, a plugin seam or the core's policy: the matching spec in `docs/spec/` is updated
- [ ] Behaviour on a platform changed: its row and date in `docs/compatibility.md` are updated, or no platform is affected
- [ ] `SECURITY.md` and the docs still say exactly what is and isn't protected
- [ ] No secret values in code, tests, logs or error messages, and no real secrets, keys or tokens anywhere in this change
- [ ] Commits are signed off (`git commit -s`, see CONTRIBUTING.md)
