# pazz specifications

**Status: draft, for review. Vault format 2 is implemented** ([age-git-format.md](age-git-format.md)), as are the fixes the spec review found, each marked *Fixed* where the spec records it. Otherwise these documents describe the code as it was at commit `ddf0de0`, and the target for restructuring pazz, step by step, into a small audited core plus plugins (stores, sandboxes, injectors, agents). Where a spec and the code disagree, the code is current behaviour and the spec is the target; each known difference is listed in the spec that found it.

## The specs

| Spec | Covers | Read it for |
|---|---|---|
| [threat-model.md](threat-model.md) | assets, actors, trust boundaries, every control in detail (what it defends and what it doesn't), invariants, and the new boundary between core and plugins | what pazz protects, against whom, and how |
| [core-policy.md](core-policy.md) | every decision the core owns, as tables of inputs and outcomes per operation and caller, with refactor targets where the code is inconsistent | who may do what |
| [broker-protocol.md](broker-protocol.md) | the broker's wire protocol as implemented (v0), the proposed frozen **pazz broker protocol v1**, and the internal unlock agent protocol | talking to pazz from another sandbox or tool |
| [plugin-protocol.md](plugin-protocol.md) | the four seams (Store, Sandbox, Injector, Agent): traits, the out-of-process store protocol, failure rules, trust tiers, conformance suites, the target workspace and the step order | writing or reviewing a plugin |
| [age-git-format.md](age-git-format.md) | the git vault on disk, exactly: entries, metadata, recipients, signers, manifest, signing key, trust pin, sync, deployments, with weaknesses and changes proposed before freezing | reading or verifying a vault without pazz |

Each spec lists its open questions. `file:line` citations, including those to SECURITY.md, refer to commit `ddf0de0`.

## Specs and code

- A spec describes behaviour; the code implements it. A change to the broker protocol, the vault format, a plugin seam or the core's policy updates the matching spec in the same pull request ([CONTRIBUTING.md](../../CONTRIBUTING.md#guidelines)).
- Formats and protocols proposed for freezing (broker protocol v1, store protocol v1, the vault format) are versioned; each spec says how.
- User-facing guides ([docs/](../README.md)) describe how to use pazz and link here for exact rules rather than repeating them.

## Order of work

Done:

1. These specs.
2. The fixes their review found: [refactor targets](core-policy.md#refactor-targets), [vault format weaknesses](age-git-format.md#16-weaknesses-and-ambiguities) (vault format 2), [broker protocol changes](broker-protocol.md#22-refactor-list-minimal-in-order) (the hardening items; versioning, `hello` and error codes are still open).
3. Conformance suites over today's code ([tests/CONFORMANCE.md](../../tests/CONFORMANCE.md)), steps 1 and 2 of the split.

Next:

4. Split the core into a Rust workspace, one pull request per step, with no behaviour change unless a step says so. The remaining steps, in short ([full table with gates](plugin-protocol.md#83-step-order)):
   3. workspace skeleton (done in part: the root package stays where it is, with `crates/pazz-core` beside it);
   4. replace ambient globals on the store path with an explicit context (done: `ctx::Ctx`);
   5. `Store` trait and its implementations (done: `pazz_core::Store`, `Guarded`);
   6. extract `pazz-core` (done for the caller, the command table, the protected-environment check, reach, names, metadata, masking, wire types and the store seam; envs, session and grants still to move; the placeholder registry went to `pazz-proxy` in step 7);
   7. extract the proxy and Postgres relays (done: `pazz-proxy`, `pazz-pg` and the `Relay` trait);
   8. extract the store crates (done: `pazz-store-helper`, `pazz-store-age`; the unlock agent and autosync stay in the root package);
   9. extract the broker (done: `pazz-broker`);
   10. `Agent` and `Sandbox` traits, then the agent and container crates (done: `pazz_core::agent`, `pazz-agent-claude`, `pazz-agent-codex`, `pazz-sandbox-container`);
   11. hash pinning for helpers (done: `vault add` pins, `vault pin` re-pins, `hello.kind` checked).
5. Public launch.
6. An independent audit of the core and the first-party plugins ([AUDIT.md](../AUDIT.md)).
