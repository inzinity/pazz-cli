# pazz specifications

**Status: draft, for review.** Nothing here changes what pazz does today. These documents describe the code as it is at commit `ddf0de0`, and the target for restructuring pazz, step by step, into a small audited core plus plugins (stores, sandboxes, injectors, agents). Where a spec and the code disagree, the code is current behaviour and the spec is the target; each known difference is listed in the spec that found it.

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

1. Review these specs.
2. Fix what the review found: [refactor targets](core-policy.md#refactor-targets), [vault format weaknesses](age-git-format.md#16-weaknesses-and-ambiguities), [broker protocol changes](broker-protocol.md#22-refactor-list-minimal-in-order).
3. Split the core into a Rust workspace, one pull request per step, with no behaviour change unless a step says so. The steps, in short ([full table with gates](plugin-protocol.md#83-step-order)):
   1. fix store hosts and `reach` validation;
   2. conformance suites over today's code;
   3. workspace skeleton;
   4. replace ambient globals on the store path with an explicit context;
   5. `Store` trait and its implementations;
   6. extract `pazz-core`;
   7. extract the proxy and Postgres relays;
   8. extract the store crates;
   9. extract the broker;
   10. `Agent` and `Sandbox` traits, then the agent and container crates;
   11. hash pinning for helpers.
4. Public launch.
5. An independent audit of the core and the first-party plugins ([AUDIT.md](../AUDIT.md)).
