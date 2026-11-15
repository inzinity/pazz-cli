## What and why

## Checklist
- [ ] `scripts/ci.sh` passes (format, lint, `cargo deny`, all tests, macOS/Linux)
- [ ] Security-relevant changes come with a test that fails without them
- [ ] Changes to agents, containers or deployments: the matching `scripts/e2e-*.sh` passes
- [ ] `SECURITY.md` and the docs still say exactly what is and isn't protected
- [ ] No secret values in code, tests, logs or error messages, and no real secrets, keys or tokens anywhere in this change
- [ ] Commits are signed off (`git commit -s`, see CONTRIBUTING.md)
