# pazz specifications

The normative description of what pazz does: the rules the core enforces, the formats and protocols other tools can rely on, and the threat model they answer to. The overview, with the principles and the crate map, is [architecture.md](../architecture.md); how to use pazz is in the [guides](../README.md).

| Spec | Covers | Read it for |
|---|---|---|
| [threat-model.md](threat-model.md) | assets, actors, trust boundaries, every control in detail (what it defends and what it doesn't), invariants, the boundary between the core and its plugins | what pazz protects, against whom, and how |
| [core-policy.md](core-policy.md) | every decision the core owns, as tables of inputs and outcomes per operation and caller; the known gaps | who may do what |
| [broker-protocol.md](broker-protocol.md) | pazz broker protocol v1: framing, requests, answers, error codes, placeholders and tunnels, the container relay; the internal unlock agent protocol | talking to pazz from another sandbox or tool |
| [plugin-protocol.md](plugin-protocol.md) | the seams (store, sandbox, injector, agent): traits, store protocol v1 for helpers, failure rules, trust tiers, conformance items | writing or reviewing a plugin |
| [age-git-format.md](age-git-format.md) | vault format 2 on disk, exactly: entries, metadata, recipients, signers, manifest, signing key, trust pin, sync, deployments; known weaknesses | reading or verifying a vault without pazz |

Versioned formats and protocols: vault format 2 (`"format": 2` in the manifest), store protocol v1 (`version` in a helper's `hello`), pazz broker protocol v1 (`version` on every request). Each spec says what may change within a version and what needs the next one.

## Specs and code

- The specs describe the code on `main`. Where they disagree, that is a bug in one or the other; differences already known are listed as open items in the spec that found them, and each spec ends with its open questions.
- Code is cited by crate, module and function (`pazz_broker::answer`, `src/launch.rs` `check_config`), not by line.
- A change to the broker protocol, the vault format, a plugin seam or the core's policy updates the matching spec in the same pull request ([CONTRIBUTING.md](../../CONTRIBUTING.md#guidelines)).
- Conformance tests per seam and for the broker protocol are mapped in [tests/CONFORMANCE.md](../../tests/CONFORMANCE.md); test vectors for the vault format are in `tests/vectors/`.

## History

The specs were first written at commit `ddf0de0` as a review of the code before a restructure. The review's findings were fixed (vault format 2, broker protocol v1, the broker and store fixes listed in [security-reviews.md](../security-reviews.md)), conformance tests were added, and the code was split into `pazz-core` and plugin crates behind them. The specs were then rewritten to describe the result. [CHANGELOG.md](../../CHANGELOG.md) has the details.
