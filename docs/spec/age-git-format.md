# pazz git vault format (age-git), draft for freeze

Status: DRAFT. Describes the format as implemented at `ddf0de0` (main). Section 16 lists weaknesses, section 17 proposes changes to make before the format is frozen. Citations are `file:line` at that commit.

Key words MUST, MUST NOT, SHOULD, MAY are as in RFC 2119. "pazz" means the reference implementation. A **reader** decrypts entries. A **verifier** checks a checkout against signatures, the trust pin and rollback state. A **writer** changes the vault and re-signs it.

## 1. Model

- A vault is a git repository. Each secret ("entry") is one standard age file, plus an optional plaintext metadata file.
- One signed file, the manifest, lists every entry and the hash of its ciphertext and metadata. Anything on disk the manifest doesn't vouch for is never used (`src/store/trust.rs:381-392`).
- Who may read (recipients files) and who may sign (signers file) are not signed. Each machine pins them locally by digest, and a change stops pazz until a human reviews it (`src/store/trust.rs:184-198`).
- Rollback is detected with per-device version counters in the signed manifest, compared against the highest state each machine has acknowledged (`src/manifest.rs:109-121`).
- The remote (git host, anyone with push access) is untrusted. Machines holding the vault identity are trusted.

## 2. Repository layout

Store root: `~/.pazz-store` (default vault, overridable by `PAZZ_DIR`), or `~/.pazz-stores/<vault>` (`src/vault.rs:197-200`). Every path below is relative to the store root, `/`-separated.

| Path | Kind | Signed by manifest | Pinned | Defined at |
|---|---|---|---|---|
| `.identity.age` | vault identity, scrypt-wrapped, armored age | no | **no** | `src/store/mod.rs:30`, `src/admin.rs:405` |
| `.identity.pub` | vault recipient `age1…`, no trailing newline | no | yes (root only) | `src/store/mod.rs:31`, `src/admin.rs:407` |
| `.age-recipients` | recipients file, at root and in any folder | no | yes (any depth) | `src/store/mod.rs:36` |
| `.pazz-signers` | signer public keys; only the root file is used | no | yes (any depth) | `src/store/mod.rs:39`, `src/store/trust.rs:336-354` |
| `.pazz-protected` | environments protected for all users | no | yes (root only) | `src/store/mod.rs:41` |
| `.gitattributes` | manifest merge driver lines | no | yes (root only) | `src/store/git.rs:6-32` |
| `.pazz-manifest` | manifest JSON | n/a | no | `src/manifest.rs:18` |
| `.pazz-manifest.sig` | base64 Ed25519 signature | n/a | no | `src/manifest.rs:19` |
| `<path>.age` | entry ciphertext, binary age | yes | no | `src/store/mod.rs:46-48` |
| `<path>.meta` | entry metadata JSON (optional) | yes, with its entry | no | `src/store/meta.rs:110-112` |

Any other file is ignored by readers. A `.age` file anywhere outside `.git/` whose relative path (minus `.age`) does not start with `.identity` is an **on-disk entry** (`src/store/mod.rs:340-363`) and MUST be listed in the manifest or the vault is inconsistent (`src/manifest.rs:240-259`).

### 2.1 Entry paths

An entry path `P` is a UTF-8 string. Its files are `P + ".age"` and `P + ".meta"`. Examples: `Projects/myapp/db-url`, `Projects/myapp/@prod/db-url`.

`P` MUST satisfy (`src/store/names.rs:129-145`, `src/manifest.rs:52-56`):
1. `P` is non-empty and does not start with `.identity`.
2. Split on `/`, no component is empty (so no leading, trailing or doubled `/`).
3. No component starts with `.` (excludes `.`, `..`, `.git`, `.age-recipients`, …).
4. No component contains `\`, NUL or `:`.
5. A component starting with `@` is an **environment component**; the rest MUST be 1–32 chars of `[a-z0-9_-]` and MUST NOT be `none` (`src/envs.rs:25-30`, `src/vault.rs:163-173`).

Paths are compared byte-for-byte. No Unicode normalisation or case folding is applied. Control characters other than NUL are allowed (pazz escapes them on display). There is no length limit.

**Scopes** are just leading path components: by default the working directory relative to `$HOME`, or a local alias (`src/store/names.rs:13-26`). They are local convention and have no on-disk marker. **Environments**: the environment of `P` is the first `@x` component (`src/envs.rs:92-94`). By convention `@env` is a child of the folder it overrides; lookup order (nearest scope, `@env` before the plain name) is client behaviour, not format (`src/store/names.rs:86-113`).

## 3. Encodings

| Name | Definition |
|---|---|
| hex | lowercase, no separators |
| b64 | RFC 4648 §4 standard alphabet, `=` padding required, canonical (base64 crate `STANDARD`) |
| b64url | RFC 4648 §5 URL-safe alphabet, no padding (`URL_SAFE_NO_PAD`) |
| day | integer days since 1970-01-01 UTC; `today = floor(unix_secs / 86400)` (`src/store/meta.rs:71-77`) |
| date | `YYYY-MM-DD`, exactly 10 bytes, month 1–12, day 1–31, proleptic Gregorian (`src/store/meta.rs:45-57`) |
| JSON | RFC 8259. Readers built on serde ignore unknown object members. Duplicate members: a duplicate struct field is an error; a duplicate map key keeps the last value. |

## 4. Keys and cryptography

### 4.1 Vault identity

- One age X25519 identity per vault, shared by every machine that uses the vault. Its string form is the age Bech32 encoding `AGE-SECRET-KEY-1…` in upper case.
- `.identity.age` is an **armored** age file (`-----BEGIN AGE ENCRYPTED FILE-----`) with exactly one `scrypt` stanza. Its plaintext is the identity string with no trailing newline (`src/crypto.rs:35-48`).
- Writers MUST use scrypt work factor (log2 N) **18** (`src/crypto.rs:30`). A `fast-kdf` test build uses 10 and prints a warning (`src/crypto.rs:31-38`); such files MUST NOT be produced for real vaults.
- Readers MUST refuse a work factor above **20** before running scrypt (`src/crypto.rs:33`, `src/crypto.rs:54`). They MUST trim ASCII whitespace from the plaintext before parsing it (`src/crypto.rs:65`).
- `.identity.pub` is `identity.to_public()` (`age1…`) with no newline (`src/admin.rs:406-408`).

### 4.2 Recipients files (`.age-recipients`)

UTF-8 text, at most 1 MiB (`src/store/mod.rs:38`). Parsing (`src/store/trust.rs:204-217`):
1. Split into lines (`\n`, with an optional preceding `\r`), trim whitespace from each, and drop empty lines.
2. A line starting with `# pazz deploy ` (with the trailing space) is a **deploy marker**; the deployment name is the rest, trimmed. The marker applies to the **next non-empty line**, whatever that line is.
3. Any other line starting with `#` is a comment.
4. Any other line is a recipient: a **deploy key** if the previous non-empty line was a marker, a **member key** otherwise.
5. Every recipient MUST parse as an age X25519 recipient `age1…` (`src/crypto.rs:112-116`). SSH and plugin recipients are not supported.

**Recipient resolution** for entry `P` with directory `D` = dirname(`P`) (`src/store/trust.rs:236-259`):
- Deploy keys come **only** from `D/.age-recipients`.
- Member keys come from the first of `D`, parent(`D`), …, root whose `.age-recipients` lists at least one member key. A file with deploy keys only does not stop the walk.
- No file with members up to the root is an error.
- The recipient set is deploy keys ∪ member keys, in that order. Duplicates are not removed.

### 4.3 Entries

- `P.age` is a **binary** (unarmored) age v1 file encrypted to the resolved recipient set (`src/crypto.rs:9-16`). Plaintext is the secret's raw bytes.
- Readers MUST accept binary age. pazz also accepts an armored entry (`src/crypto.rs:19`). See §18 Q1.
- Entry files MUST NOT be symlinks, and no path component below the store root may be a symlink (`src/store/mod.rs:247-260`). Maximum size is 1 MiB (`src/store/mod.rs:44`).
- An entry stays readable by its original recipients until it is rewritten. Changing a recipients file triggers re-encryption of every entry that resolves through it (`src/store/trust.rs:291-316`).

### 4.4 Signing key (exact derivation)

```
seed  = SHA-256( "pazz-sign-v1" || 0x00 || UTF8(identity_string) )   // identity_string = "AGE-SECRET-KEY-1..." exactly as encoded by age (upper case)
sk    = Ed25519 secret key with RFC 8032 seed `seed`
pub   = sk.verifying_key()                                           // 32 bytes
```
(`src/crypto.rs:69-76`). Because every machine shares the identity, a vault normally has exactly one signer.

**Signer string** (`src/crypto.rs:83-103`): `"pazzsig1:" || b64(pub)`. That is 9 + 44 bytes. Parsers trim whitespace and require exactly 32 decoded bytes that form a valid point.

**Verification** uses `ed25519_dalek::VerifyingKey::verify_strict`, which rejects non-canonical `S` and small-order `A` or `R`. A signature is accepted if **any** trusted key verifies it (1-of-n) (`src/crypto.rs:105-110`). Reimplementations MUST apply the same strictness or vectors will diverge.

**Signing oracle restriction**: pazz and its unlock agent sign only messages that begin with the manifest domain `"pazz-manifest-v1\0"` (`src/store/trust.rs:369-378`, `src/agent.rs:393`).

### 4.5 Signers file (`.pazz-signers`)

UTF-8, at most 1 MiB, lines trimmed, empty lines and lines starting with `#` ignored. Every other line MUST parse as a signer string, and at least one is required (`src/store/trust.rs:336-354`). Only the root file is used for verification.

## 5. Manifest

### 5.1 Data

`.pazz-manifest` is a JSON object (`src/manifest.rs:24-28`):
```
{ "clock":   { <device_id>: <u64>, ... },
  "entries": { <entry path>: <entry hash>, ... } }
```
- `device_id`: written by pazz as 16 hex chars, from 8 random bytes stored locally in `device.id` (`src/manifest.rs:69-80`). Readers accept any string.
- `entry hash` = `hex(SHA-256(ct)) || hex(SHA-256(meta))`, 128 hex chars (`src/manifest.rs:32-36`). `ct` is the exact bytes of `P.age`. `meta` is the exact bytes of `P.meta`, or the empty string if the file is absent (`src/store/meta.rs:4-9`). So an entry without metadata ends in `e3b0c442…b855`.
- Every key MUST be a valid entry path (§2.1), otherwise the manifest is rejected (`src/manifest.rs:52-56`).

### 5.2 Serialisation (as written)

pazz writes `serde_json::to_vec_pretty` (`src/manifest.rs:162`) with these properties:
- 2-space indent, `": "` after keys, `,` + newline between members, and no trailing newline.
- Member order: `clock` then `entries`. Map keys in byte-wise lexicographic order (`BTreeMap<String,_>`).
- An empty map is `{}`. Strings use JSON escapes for `"`, `\` and control characters only. Non-ASCII is raw UTF-8 and `/` is not escaped.

Example (one device, one entry without metadata):
```
{
  "clock": {
    "3f9a0c1d2e4b5a69": 4
  },
  "entries": {
    "Projects/myapp/db-url": "<64 hex><e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855>"
  }
}
```
Serialisation is **not canonical by contract**. The signature covers the exact file bytes. Verifiers MUST verify the bytes as read and MUST NOT re-serialise before verifying. Equality between manifests is decided on parsed values (`src/admin.rs:752-754`).

### 5.3 Signature

```
msg = "pazz-manifest-v1" || 0x00 || manifest_file_bytes          (src/manifest.rs:20, :38-40)
sig = Ed25519(sk, msg)                                            (64 bytes)
.pazz-manifest.sig = b64(sig)                                     (no newline; src/manifest.rs:163)
```
Verification (`src/manifest.rs:43-58`):
1. Manifest at most 16 MiB, `.sig` at most 1024 bytes (`src/manifest.rs:137`, `:144`).
2. Trim ASCII whitespace from `.sig`, then b64-decode it. A decode failure counts as an invalid signature.
3. Verify against the **trusted signer set**: the root `.pazz-signers` (only after the trust pin matches, §7), or the signers pinned in a deploy token (§11).
4. Only then parse the JSON and validate every path.

### 5.4 Version clock and rollback rule

- `covers(a, b)` ⇔ for every `(d, n)` in `b`: `a.get(d, 0) ≥ n` (`src/manifest.rs:109-111`). `merge(a, b)` = pointwise max (`src/manifest.rs:100-107`).
- **Sealing**: a writer increments its own device's counter by 1 (inserting 0 first if absent), serialises, signs, and only then writes the entry files and the manifest (`src/manifest.rs:159-173`).
- **Acked clock** (local, §8): the merge of every manifest clock this machine has seen on the remote or accepted at clone (`src/manifest.rs:87-98`, `src/admin.rs:350`, `:766-768`).
- **Rollback rule**: a manifest whose clock does not `cover` the acked clock MUST be rejected (`src/manifest.rs:113-121`). This applies to the local manifest on every load (`src/manifest.rs:146`) and to the remote one before sync (`src/admin.rs:683`).

### 5.5 Deletion and consistency

- Deleting an entry removes its manifest key and both files under one seal (`src/store/mod.rs:208-220`).
- The checkout is **consistent** iff, after stripping `.age` from every on-disk entry, the set of on-disk entries equals the set of manifest keys and every on-disk hash equals its manifest value (`src/manifest.rs:240-259`).
- A missing manifest is accepted as an empty vault only if there are no on-disk entries **and** the acked clock is empty. Otherwise it is an error (`src/manifest.rs:137-143`).
- Reads verify one entry at a time: `P.age` must hash, together with its `.meta`, to `entries[P]` (`src/store/trust.rs:381-392`). Listing returns manifest keys whose `.age` exists (`src/store/mod.rs:366-381`). A deployment additionally fails if any signed entry under its folder is missing (`src/runner.rs:63-76`).

## 6. Metadata (`P.meta`)

JSON object, at most 64 KiB (`src/store/meta.rs:4-31`):

| Field | Type | Written when | Meaning |
|---|---|---|---|
| `keywords` | string[] | always | lookup aliases, lower-cased and trimmed by the writer (`src/store/meta.rs:160-166`) |
| `description` | string | always | free text |
| `hosts` | string[] | non-empty | hosts the value may be sent to; a non-empty list makes the secret a placeholder for agents |
| `reach` | string[] | non-empty | extra hosts the sandbox may reach; no credential goes to them |
| `expires` | date | non-empty | advisory: warnings at ≤14 days and after (`src/store/meta.rs:80-98`) |
| `exposed` | string | non-empty | free text: where the value leaked; cleared when a new value is stored (`src/store/meta.rs:101-108`) |

- Written with `to_vec_pretty`. Empty metadata means **no file**, not `{}` (`src/store/meta.rs:141-156`).
- Metadata is signed only through the entry hash (§5.1). A metadata change re-seals without touching `P.age`, and is refused if `P.age` is not itself verified (`src/store/meta.rs:146-151`). A value write keeps the metadata only if the entry verified before the write, and otherwise deletes it (`src/store/mod.rs:159-166`).
- Readers: unverified entry → empty metadata. Verified entry with malformed JSON → **empty metadata** (`src/store/meta.rs:122-133`).
- Metadata is **plaintext** and MUST NOT contain secret material.

## 7. Trust pin and fingerprint

### 7.1 Trust files

Walk the store root, skipping any entry named `.git`, without following symlinks. Select every directory entry whose name `n` satisfies `lower(upper(n))` ∈ {`.age-recipients`, `.pazz-signers`} at any depth, or ∈ {`.gitattributes`, `.identity.pub`, `.pazz-protected`} at depth 1. `upper` and `lower` are full Unicode case mappings (`src/store/trust.rs:10-39`).

For each selected entry, key = relative path, `/`-joined. Content =
- `"<symlink>"` if the entry is a symlink;
- `"<" || decimal(size) || " bytes>"` if it is larger than 1 MiB;
- otherwise its bytes, lossily decoded as UTF-8 (invalid sequences become U+FFFD), re-encoded, with every `\r\n` replaced by `\n`. Unreadable entries, including directories, contribute empty content.

A selected name that is not byte-equal to one of the five canonical names (a "lookalike") makes pinning fail, so the vault cannot be trusted until it is removed (`src/store/trust.rs:93-105`).

### 7.2 Digest and fingerprint (exact)

```
digest = hex( SHA-256( concat over keys in byte order of: key || 0x00 || content || 0x00 ) )     (src/store/trust.rs:61-71)
fingerprint = digest[0..32] split into 8 groups of 4 hex chars, joined by " "                  (src/store/trust.rs:43-46)
```
Comparison ignores surrounding whitespace, inner whitespace, a leading `SHA256:` and ASCII case. An empty fingerprint never matches (`src/store/trust.rs:49-59`).

### 7.3 Pin

- `recipients.pin` (local, §8) is JSON `{"digest": <hex>, "files": {<path>: <content as string>}}`. A legacy pin is the bare digest as text (`src/store/trust.rs:73-90`).
- The pin matches iff `pin.digest == digest(now)`. A missing pin matches only when there are no on-disk entries (`src/store/trust.rs:117-125`).
- Any use of recipients or signers MUST first check the pin (`src/store/trust.rs:318-323`, `:340`).
- Pazz's own trust-file edits (`init -p`, `deploy add/rm`, `env protect --team`, `resign`, `git_setup`) re-pin after writing.
- `.pazz-protected` is the union of the lines on disk and the lines in the pinned copy. A remote can therefore add a protected environment but cannot remove one until a human trusts the change (`src/store/trust.rs:129-146`).

### 7.4 `.pazz-protected`

UTF-8 lines, trimmed, ignoring empty lines and `#` comments; each line is an environment name. Created at init as `prod\nproduction\nlive\n` (`src/admin.rs:417-420`, `src/envs.rs:15`).

## 8. Local, never-synced state

Stored in the pazz config dir, or `vaults/<name>/` within it. Every file is 0600 and every directory 0700 (as `docs/AUDIT.md` stated at `ddf0de0`):

| File | Content |
|---|---|
| `identity.age`, `identity.pub` | copies of the store's files, taken at init or clone and never refreshed from the remote |
| `device.id` | device id (§5.1) |
| `manifest.acked` | compact JSON clock (`src/manifest.rs:94-98`); grows monotonically |
| `recipients.pin` | §7.3 |
| `vault.lock` | `flock` held while writing or syncing (`src/store/mod.rs:103-133`) |

A compatible verifier MUST keep equivalents of `manifest.acked` and `recipients.pin`. Without them, rollback and trust-change detection do not exist.

## 9. Git requirements

- Bytes MUST round-trip exactly. pazz writes `.git/info/attributes` = `* -text\n` and sets `core.autocrlf=false` (`src/store/git.rs:38-52`). A clone is made with `--no-checkout` and checked out only after this (`src/admin.rs:300-316`).
- Root `.gitattributes` contains `.pazz-manifest merge=pazz-manifest` and `.pazz-manifest.sig merge=pazz-manifest`. The local config sets `merge.pazz-manifest.driver=true` (keep ours), because sync rebuilds the manifest (`src/store/git.rs:6-32`).
- Git history and commit messages are not part of the format and are not trusted. History is used only to find the merge base (§10) and old versions (§10.1), both re-verified.

## 10. Sync algorithm (`src/admin.rs:658-771`)

Under the vault lock:
1. `L` = local manifest, loaded per §5.3–§5.4 (pin checked, signature checked, rollback checked). Commit any pending changes and abort if they can't be committed.
2. `git fetch`. If there is no upstream, push and ack `L.clock`, then stop.
3. `R` = manifest at `@{u}`, read via `git cat-file`/`git show` **without touching the working tree** and verified with the **local, pinned** signer set (`src/admin.rs:591-612`). If `@{u}` has no manifest: use an empty manifest if the acked clock is empty. Otherwise, if the revision has entries (`*.age` not starting with `.identity`), refuse. If it has no entries and the acked clock is non-empty, refuse (`src/admin.rs:678-682`).
4. Rollback check `R` against the acked clock.
5. `B` = verified manifest at `merge-base(HEAD, @{u})`, or empty if that revision has none. Unrelated histories are an error.
6. `expected` (`src/manifest.rs:225-237`):
   - if `covers(R.clock, L.clock)`, then `R.entries`;
   - else if `covers(L.clock, R.clock)`, then `L.entries`;
   - else the three-way merge of `B`, `L` and `R` per key: `l == r` gives `l`; `l == b` gives `r`; `r == b` gives `l`; anything else is a conflict. Absent counts as a value, so deletion is a change (`src/manifest.rs:190-222`).
   - Conflicts abort with nothing changed, unless `--prefer local|remote` (human only) picks a side.
7. Record `HEAD`. `git rebase @{u}`, with `-X theirs`/`-X ours` under `--prefer`, plus resolution of edit/delete conflicts (`src/admin.rs:616-656`). On failure, abort and `reset --hard` to the recorded `HEAD`.
8. **Trust-change stop**: if the pin no longer matches the rebased tree, restore and abort (`src/admin.rs:726-730`).
9. Hash every on-disk entry. If the result is not exactly `expected`, restore and abort (`src/admin.rs:731-751`).
10. If the on-disk manifest verifies, its entries equal `expected`, and its clock covers `merge(L.clock, R.clock)`: keep it. This fast-forward case needs no key. Otherwise seal `{clock: merge(L,R), entries: expected}` (which increments this device) and commit.
11. Ack `R.clock`, push, then ack the clock of the manifest now on disk.

The working tree changes only at step 7. Steps 8–10 undo it on any failure.

### 10.1 Restoring from history (`src/admin.rs:551-571`)

A past version at revision `rev` is accepted only if the manifest at `rev`, verified with the **current** signers, maps `P` to `hash(ct@rev, meta@rev)`. The value is then re-written as a new version, encrypted to the current recipients and sealed with a new clock.

## 11. Deployments

### 11.1 Grant

`deploy add` (`src/deploy.rs:83-176`):
1. Generate a fresh X25519 identity.
2. Append `# pazz deploy <name>\n<age1…>\n` to the folder's **own** `.age-recipients`. If the folder has no file of its own, create one containing only those two lines, so members still come from the parent.
3. Re-encrypt the folder's entries, re-pin, and commit.

Deployment names follow `[a-z0-9_-]{1,40}` (`src/deploy.rs:36-38`). A deploy key reads only the entries directly in that folder: no subfolders and no `@env` children (§4.2).

### 11.2 Token format

```
token = "pazzdeploy1_" || b64url( JSON )        (src/deploy.rs:21, :131-141; compact serde_json::to_vec)
JSON  = { "name":    string,                    // deployment name
          "folder":  string,                    // entry-path folder, non-empty, valid per §2.1
          "key":     "AGE-SECRET-KEY-1...",     // the deployment's age identity
          "signers": [ "pazzsig1:..." , ... ],  // root .pazz-signers lines at creation (comments/blank removed)
          "floor":   { device_id: u64, ... },   // manifest clock at creation (required)
          "until":   day | null }               // last valid day, inclusive; null = never expires
```
The token is a bearer secret and is not signed or MACed. It is read from `PAZZ_DEPLOY` or from the file named by `PAZZ_DEPLOY_FILE` (at most 64 KiB), with whitespace trimmed (`src/deploy.rs:216-235`).

### 11.3 Deployment verifier (`src/deploy.rs:239-289`, `:312-348`)

1. Use `signers` from the token as the **only** trusted signer set. The repo's `.pazz-signers` and the trust pin are ignored (`src/store/trust.rs:326-339`).
2. Require `.pazz-manifest` to exist, verify it (§5.3), and require `covers(manifest.clock, floor)`.
3. Refuse if `today > until`.
4. Repeat steps 2–3 before every response of a long-running sidecar.
5. Refresh: fetch `origin HEAD` and verify `FETCH_HEAD`'s manifest with the pinned signers. If its clock equals the current clock, do nothing. If it covers the current clock, `reset --hard`. Otherwise refuse.

Deployments are read-only and hold no signing key.

## 12. Limits

| Item | Cap | Where |
|---|---|---|
| entry `.age` | 1 MiB | `src/store/mod.rs:44` |
| `.meta` | 64 KiB | `src/store/meta.rs:6` |
| recipients, signers, protected, wrapped identity | 1 MiB | `src/store/mod.rs:38` |
| manifest | 16 MiB | `src/manifest.rs:137`, `src/admin.rs:600` |
| manifest signature file | 1024 B | `src/manifest.rs:144`, `src/admin.rs:606` |
| deploy token file | 64 KiB | `src/deploy.rs:221` |
| scrypt work factor accepted | ≤ 20 | `src/crypto.rs:33` |

## 13. Versioning (current)

There is **no format version field**. Versioning is implicit in four places:
- the domain strings `pazz-manifest-v1\0` and `pazz-sign-v1\0`;
- the prefixes `pazzsig1:` and `pazzdeploy1_`;
- the file names.

Readers ignore unknown JSON members in the manifest, metadata and token. A field added later is therefore silently ignored by today's readers, so an additive change cannot carry a security meaning that old readers would need to enforce. See proposal P1.

## 14. Minimal compatible verifier

A tool that claims "verifies a pazz vault" MUST:
1. Hold a trusted signer set obtained out of band: a pinned `.pazz-signers` together with a fingerprint check (§7), or a token's signers.
2. Verify the `.sig` over the exact manifest bytes (§5.3) and validate all paths.
3. Enforce the rollback rule against a persisted acked clock or floor (§5.4).
4. Check consistency (§5.5) before trusting any entry.
5. Check the trust pin before using any recipients file to encrypt.

A **reader** additionally needs only age and the identity.

## 15. Doc drift found while writing this

- `docs/AUDIT.md` (Formats) lists metadata as `{keywords, description, hosts, expires, exposed}`; `reach` is missing. Fixed: AUDIT.md now links to this spec.
- `docs/AUDIT.md` says the pin covers "every recipients and signers file and the root `.gitattributes` and `.pazz-protected`"; it also covers root `.identity.pub` (`src/store/trust.rs:22`). Fixed: AUDIT.md links here; architecture.md and threat-model.md §4.1 name it.
- `docs/architecture.md:124` writes the derivation as `SHA-256('pazz-sign-v1' ‖ key)`, without the `0x00` separator. Fixed.

## 16. Weaknesses and ambiguities

Severity is a rough guide: **H** = an attacker with push access can affect confidentiality or integrity; **M** = narrow attack or a dangerous ambiguity for reimplementers; **L** = robustness or spec hygiene.

**W1 (M). The trust-file digest is not injective.** `key || 0 || content || 0` is ambiguous because content may contain `0x00` (`src/store/trust.rs:61-71`; lossy UTF-8 keeps NUL). Take files `A < B` in sort order. Replacing `content(A)` with `content(A) || 0 || B || 0 || content(B)` and deleting `B` gives the same digest and the same fingerprint, so the pin still matches. Effect: a folder's own `.age-recipients` disappears. Its later writes then encrypt to the parent's (possibly wider) members, and its deploy keys are dropped. Meanwhile file `A` gains `B`'s later lines. With pazz-written files the merged first line is not a valid recipient and use fails, so this is practical only when `A` ends in an unterminated `#` comment line (hand-edited files). The same ambiguity also exists between the `"<N bytes>"` and `"<symlink>"` placeholders and real content, but that is only a DoS because such files are refused on read.

**W2 (M). `.identity.age` is neither signed nor pinned nor fingerprinted** (`src/store/trust.rs:4`, `:16-23`). At clone it is copied to local state unverified (`src/admin.rs:331-335`), and nothing checks that it matches `.identity.pub`. A remote can plant a different wrapped key, or one with a weak work factor. This is mostly DoS or confusion, unless the attacker knows the passphrase. It also always enables offline passphrase guessing; that is by design.

**W3 (M). The trust root is TOFU.** `init --remote` without `--fingerprint` pins whatever signers and recipients the remote has, and accepts any manifest they signed (`src/admin.rs:317-340`). The fingerprint is optional and only 128 bits are shown. Recipients and signers are never signed by the manifest. A remote that adds a reader is caught only by machines that already hold a pin (§7.3).

**W4 (M). No vault binding in the signed message.** `msg` does not name the vault. When two vaults share a signer, one vault's manifest and files can be substituted for the other's. Today this is caught only because the device ids in the acked clock differ. It is not caught on a fresh clone (acked empty) or by a deployment whose `floor` is empty.

**W5 (M). Equal clocks are treated as equal states.** `covers` both ways means "the same state", but two machines sharing a `device.id` (copied config dir, VM image, restored backup) can produce the same clock with different entries. Sync then takes `R.entries` (`src/manifest.rs:230`) and fails later at step 9 with a "tampering" error. A deployment refresh ignores the newer state entirely (`src/deploy.rs:337`). The spec needs: device ids MUST be unique, and equal clocks with different entries MUST be treated as a conflict.

**W6 (M). Deployment rollback protection resets on restart.** The sidecar's high-water mark exists only in memory; the deployment never writes `manifest.acked`. After a restart, any signed state at or above `floor` is accepted. A push-capable attacker can therefore serve a restarted deployment a value that was rotated after the token was issued (`src/deploy.rs:271-289`). Expiry (`until`) and the floor live in an unauthenticated token and are enforced by pazz alone. The age key itself never expires: anyone holding the token can run `age -d` on the folder in any past or present commit, until `deploy rm` re-encrypts it and the values are rotated.

**W7 (L/M). The merge base is attacker-influenced.** `B` comes from git history, which the remote controls (`src/admin.rs:684-685`). With concurrent clocks, a forged history whose merge base is the init commit (`B = {}`) turns remote deletions into local additions, so deleted entries are resurrected, and turns identical-base edits into conflicts. No unsigned content can be injected, because every candidate value comes from a signed `L` or `R`.

**W8 (L). Freeze or withholding is undetected.** No timestamp or expiry exists on the manifest. A remote can keep serving the last state a machine acked indefinitely, hiding newer rotations from other machines and deployments.

**W9 (L/M). Malformed metadata fails open.** Signed but malformed `.meta` reads as empty (`src/store/meta.rs:129-132`). Empty `hosts` turns a placeholder secret into a plain value released to agents. Only a signer can cause this, but a divergent reimplementation (wrong type, extra nesting) would silently disable host-tagging.

**W10 (L). Lax JSON.** Unknown members are ignored (§3). Duplicate map keys keep the last value, while other parsers may keep the first. The signature binds bytes, not meaning, so two implementations can disagree about what one signed manifest says. The same applies to metadata and tokens.

**W11 (L). Path rules are underspecified for portability.**
- Control characters and newlines are allowed, and there is no length limit.
- There is no Unicode normalisation, and case-only distinct paths are allowed. On case-insensitive filesystems (macOS, Windows) two manifest keys can map to one file, and NFC/NFD forms differ between platforms.
- The rule "starts with `.identity`" is applied to the whole relative path (`src/store/mod.rs:358`, `src/manifest.rs:53`), but rule 3 already excludes it.
- Multiple `@env` components are allowed (`a/@x/b/@y/c`), but only the first counts as the environment (`src/envs.rs:92-94`).

**W12 (L). Deploy marker binding is fragile.** The marker applies to the next non-empty line even if that line is a comment. A comment inserted between a marker and its key turns the deploy key into a **member**, which reads the folder and all subfolders that resolve through it (`src/store/trust.rs:208-214`). `deploy ls`/`rm` instead pair the marker with the next non-empty line as a key (`src/deploy.rs:59-64`, `:193-199`), so the three parsers disagree. This needs a pinned (human-trusted) edit, so it is not reachable from the remote alone.

**W13 (L). Verification uses only the local signer set.** A legitimate signer rotation fails sync with a signature error, not with a trust-change prompt (`src/admin.rs:678`, `src/manifest.rs:48`). Removing a signer can make an old merge base, and `history --restore` of versions it signed, unverifiable (`src/admin.rs:685`, `:559`). Deploy tokens keep the old signers forever.

**W14 (L). Armor is accepted on read but never written** for entries (`src/crypto.rs:19` vs `:9-16`). Hashing is over file bytes, so the armored and binary forms of one ciphertext are different entries. This is harmless, but it is a second encoding a reimplementation must support or reject explicitly.

**W15 (L). Size-capped reads differ.** `refresh_checkout` reads the whole `git show` output into memory before checking its size (`src/deploy.rs:330-334`). Sync uses `cat-file -s` first (`src/admin.rs:593-610`). A huge blob on the remote can exhaust the sidecar's memory.

**W16 (L). Only the root `.gitattributes` is pinned.** A nested `.gitattributes` can assign attributes to entry files, such as `filter=lfs` (where git-lfs is configured globally) or `merge=pazz-manifest` (keep-ours). The `* -text` override and the step-9 hash check make this fail closed (refuse), not open, but it is an easy DoS.

**W17 (L). Clock arithmetic.** `+= 1` on `u64` has no overflow check (`src/manifest.rs:161`). Unreachable in practice, but the spec should say counters MUST be less than 2^63.

## 17. Proposed changes before freezing

Ordered by value. Each is minimal. Every migration keeps today's vaults readable.

**P1. Explicit format version, fail closed.**
- Add `"format": 1` as the first member of the manifest. Readers MUST reject a manifest whose `format` is absent and not v1-shaped, or is any value they don't implement.
- Any future change that old readers must not misread MUST also change the domain to `pazz-manifest-v2\0`, so that old readers fail signature verification instead of ignoring new fields.
- *Migration*: the next seal adds the field. Readers treat a missing `format` as 1.

**P2. Injective trust digest** (fixes W1).
- Hash `u64be(len(key)) || key || u64be(len(content)) || content` per file, prefixed by a domain string `"pazz-trust-v2\0"`.
- Hash raw bytes, not lossy UTF-8. Normalise CRLF only if P8 is not adopted.
- Encode the symlink and oversize cases as a distinct one-byte tag before the length, not as text.
- *Migration*: fingerprints change. pazz computes both digests for one release. On a match with the old digest it re-pins silently with the new one, then removes v1. Users re-share fingerprints, and the new ones are shown with a `v2:` prefix so old and new can't be compared by mistake.

**P3. Sign the trust state into the manifest** (narrows W2, W3, W16).
- Add `"trust": { <trust-file path>: hex(SHA-256(raw bytes)) }` covering every trust file plus `.identity.age`.
- Verifiers MUST check that it matches the disk, in addition to the local pin.
- Pinning then reduces to pinning the signer set. The fingerprint becomes a hash of the root `.pazz-signers` alone, so a TOFU clone with a fingerprint fully authenticates readers, the protected list and the wrapped key.
- *Migration*: added at the next seal (needs P1, so readers know whether to expect it). Old readers ignore it.

**P4. Bind a vault id** (fixes W4).
- Add `"vault": <32 hex chars, random at init>` to the manifest. Machines record it at clone and in `recipients.pin`, deploy tokens carry it, and a mismatch is an error.
- *Migration*: the first seal after upgrade generates it. A machine that sees it for the first time records it, which is TOFU once.

**P5. Strict JSON** (W9, W10).
- Manifest, metadata and token: reject duplicate keys and unknown members (unknown members only within a `format` the reader implements).
- Malformed metadata on a verified entry MUST be an error, not empty.
- *Migration*: none for pazz-written files. A one-off `pazz trust verify` run before upgrading reports any hand-edited files.

**P6. Path profile** (W11).
- Additionally forbid C0/C1 control characters and DEL. Cap a path at 1024 bytes and a component at 255 bytes.
- Require NFC.
- Reject a manifest that has two keys equal under Unicode case folding.
- At most one `@env` component per path.
- *Migration*: `pazz trust verify` lists offending entries before upgrade. Readers keep accepting old paths for one release with a warning, then reject them.

**P7. Clock rules** (W5, W17).
- Device ids MUST be 16 hex chars, generated randomly, and never copied between machines.
- Equal clocks with different `entries` MUST be treated as concurrent, so sync runs the three-way merge and a deployment refresh refuses.
- Counters are below 2^63.
- *Migration*: behaviour only. A machine that detects a duplicate id regenerates `device.id`.

**P8. Freeze line endings and armor** (W14).
- Entries MUST be binary age and readers MUST reject armored entries.
- Trust files MUST be byte-exact, with no CRLF normalisation, since `* -text` is enforced anyway.
- *Migration*: `pazz trust verify` reports armored entries, and rewriting them re-seals.

**P9. Deploy token v2** (W6, W13).
- Prefix `pazzdeploy2_`, carrying `vault` (P4) and an optional `refresh_floor_file` hint.
- Sidecars SHOULD persist their high-water clock to a writable path when one is available. The spec states that `until` and `floor` are advisory to the token holder and that the age key never expires.
- *Migration*: v1 tokens stay accepted. `deploy add` issues v2.

**P11. Signed freshness window** (W6 on fresh containers, W8). Decided 2026-12-01.
- Why: a persisted high-water mark (P9, PR #41) only protects sidecars whose config folder survives a restart. A fresh container or CI runner remembers nothing, so it accepts any signed state at or above the token's `floor`, including one from before a rotation. Nothing inside an old checkout can say it is old, so freshness has to come from a signature that expires.
- Add `"expires": "<UTC RFC 3339>"` to the manifest, set at each seal to now + the vault's window. The window is a per-vault setting with a default of 14 days, signed as part of the manifest (needs P1).
- **Enforcement.** Deployments (`deploy serve`, `deploy run`) MUST refuse to *start* from an expired state. A running sidecar keeps serving the last state it verified, and refuses a newer fetched state only if that state has itself expired. Developer machines never refuse. They have their acknowledged clock already, so expiry is only a warning there.
- **Convenience: nobody re-signs by hand.**
  - Any `sync` that finds the remote manifest past half its window re-seals and pushes it unchanged: same entries, new `expires`, one small commit. The background `autosync` already runs `sync`, so the vault stays fresh on its own.
  - `pazz status`, `doctor` and `sync` warn when a vault has fewer than 3 days left. A sidecar logs the same warning, so the problem shows up before any outage.
  - For an emergency, `pazz deploy serve --allow-expired` starts from an expired state. Only a person passes it, it is logged, and it never applies to `deploy run` in CI.
- Rollback is then limited to states signed within the window, on top of the token floor and any persisted mark.
- *Migration*: comes with the P1 format bump. Manifests without `expires` stay accepted until the vault's first seal on the new version, after which every manifest carries it. Deploy tokens issued after that set a `requires_expiry` flag, so a sidecar using such a token refuses a manifest without `expires` (a downgrade).

**P10. Deploy marker syntax** (W12).
- The marker MUST be immediately followed by its key line; a marker followed by anything else is a parse error.
- All three parsers share one function.
- *Migration*: `pazz trust` re-shows any recipients file that now fails to parse.

## 18. Open questions

1. Should armored entries be legal (P8), or does any user write them with the `age` CLI and expect them to work?
2. Is a multi-signer vault (different identities per person) intended? If so, the threshold (1-of-n today), signer roles and signer rotation (W13) need specifying.
3. Is a nested `.pazz-signers` meant to mean anything? It is pinned at any depth but never used.
4. Should the manifest cover `.pazz-protected` semantics (P3), given that today a remote can add but not remove protected environments?
5. Must a secret's `expires` metadata ever be enforced (refuse use after expiry), or does it stay advisory? (Not the manifest `expires` of P11, which is enforced for deployments.)
6. Do backend vaults need a format at all? They are out of scope here (`src/manifest.rs:125-130`).
7. Should `history --restore` verify old manifests against the signers pinned **at that time** (needs P3) instead of the current set?

## 19. Test-vector plan

To ship under `tests/vectors/` as JSON, generated once by pazz and checked by `cargo test` and by any reimplementation:

1. **Signing key**: fixed `AGE-SECRET-KEY-1…` → `seed` hex → `pazzsig1:` string.
2. **Manifest signature**: fixed identity, exact manifest bytes (pretty and compact variants of the same data), `msg` hex, and the `.sig` string. Negative cases: trailing newline in `.sig` is accepted; non-canonical `S` and a small-order key are rejected.
3. **Entry hash**: `(ct, meta)` → 128-hex value, including the empty-metadata case.
4. **Recipient resolution**: a directory tree of recipients files → expected recipient list per entry, including a deploy-only folder, a marker followed by a comment, and CRLF line endings.
5. **Trust digest and fingerprint**: a file set → digest and fingerprint. Include the W1 collision pair: it shows the same digest today, and must give different digests under P2.
6. **Clocks**: a `covers`/`merge` table, the three-way-merge table (the cases in `src/manifest.rs:269-316`), and equal-clock-different-entries.
7. **Paths**: accept and reject lists per §2.1 (and P6).
8. **Wrapped identity**: an armored `.identity.age` with work factor 18 and a known passphrase; one with work factor 21 that must be refused before scrypt runs.
9. **Deploy token**: token string → decoded fields; an expired one; a floor not covered by the checkout.
10. **Scenario repos**: tarred git repos for rollback, silent deletion, injection and lookalike trust files (mirroring `tests/rollback.rs`), each with the expected verifier verdict.
