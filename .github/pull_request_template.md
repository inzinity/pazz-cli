**What and why**

**Checklist**
- [ ] `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` pass
- [ ] Security-relevant changes have a test that fails without them
- [ ] SECURITY.md / README updated if behaviour or guarantees changed
- [ ] No secret values in code, tests, logs or error messages
