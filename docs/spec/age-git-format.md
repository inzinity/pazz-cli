# pazz git vault format (age-git)

Status: normative, implemented. Describes vault format 3 as pazz writes it, format 2 (the same with classic keys), and how pazz still reads and upgrades format 1 and 2 vaults, trust pins, fingerprints and deploy tokens. Section 16 lists known weaknesses; section 17 the proposals, implemented and open. References name the crate module or function to read (`pazz_store_age::manifest::covers`, `src/admin/sync.rs` `sync_one`).

Key words MUST, MUST NOT, SHOULD, MAY are as in RFC 2119. "pazz" means the reference implementation. A **reader** decrypts entries. A **verifier** checks a checkout against signatures, the trust pin and rollback state. A **writer** changes the vault and re-signs it.

## 1. Model

- A vault is a git repository. Each secret ("entry") is one standard age file, plus an optional plaintext metadata file.
- One signed file, the manifest, lists every entry with the hash of its ciphertext and metadata, and the hash of every trust file and of the wrapped key. Anything on disk the manifest doesn't vouch for is never used (`pazz_store_age::verify_entry`).
- Who may read (recipients files) and who may sign (signers file) are also pinned locally by digest on each machine; a change stops pazz until a human reviews it (`pazz_store_age::check_pin`).
- Rollback is detected with per-device version counters in the signed manifest, compared against the highest state each machine has acknowledged (`manifest::check_not_rolled_back`), and, for machines that remember nothing, with a signed expiry (§5.7).
- The remote (git host, anyone with push access) is untrusted. Machines holding the vault identity are trusted.

## 2. Repository layout

Store root: `~/.pazz-store` for the default vault (overridden by `PAZZ_DIR`), `~/.pazz-stores/<vault>` for a named one, or the vault's `path` in the config (`src/vault.rs` `build`). Every path below is relative to the store root, `/`-separated. Names are the constants in `pazz_store_age` and `pazz_store_age::manifest`.

| Path | Kind | Signed in the manifest | Pinned |
|---|---|---|---|
| `.identity.age` | vault identity, scrypt-wrapped age (§4.1) | `trust` (root only) | no |
| `.identity.pub` | vault recipient `age1…`, no trailing newline | `trust` (root only) | yes (root only) |
| `.age-recipients` | recipients file, at root and in any folder | `trust` (any depth) | yes (any depth) |
| `.pazz-signers` | signer public keys; only the root file is used | `trust` (any depth) | yes (any depth) |
| `.pazz-protected` | environments protected for all users | `trust` (root only) | yes (root only) |
| `.gitattributes` | manifest merge driver lines | `trust` (root only) | yes (root only) |
| `.pazz-manifest` | manifest JSON | n/a | no |
| `.pazz-manifest.sig` | base64 Ed25519 signature | n/a | no |
| `<path>.age` | entry ciphertext, binary age | `entries` | no |
| `<path>.meta` | entry metadata JSON (optional) | `entries`, with its entry | no |

Any other file is ignored by readers. A regular file (not a symlink) ending in `.age`, outside any directory named `.git`, whose relative path minus `.age` does not start with `.identity`, is an **on-disk entry** (`pazz_store_age::disk_entries`). Every on-disk entry MUST be listed in the manifest or the vault is inconsistent (§5.5).

### 2.1 Entry paths

An entry path `P` is a UTF-8 string. Its files are `P + ".age"` and `P + ".meta"`. Examples: `Projects/myapp/db-url`, `Projects/myapp/@prod/db-url`.

`P` MUST satisfy (`pazz_core::check_name`, and `manifest::parse_verified` for manifest keys):
1. `P` is non-empty and does not start with `.identity`.
2. Split on `/`, no component is empty (so no leading, trailing or doubled `/`).
3. No component starts with `.` (excludes `.`, `..`, `.git`, `.age-recipients`, …).
4. No component contains `\`, NUL or `:`.
5. A component starting with `@` is an **environment component**; the rest MUST be 1–32 chars of `[a-z0-9_-]` and MUST NOT be `none` (`pazz_core::check_env`). Every `@` component is checked.

Paths are compared byte-for-byte. No Unicode normalisation or case folding is applied. Control characters other than NUL are allowed (pazz escapes them on display). There is no length limit.

**Scopes** are leading path components: by default the working directory relative to `$HOME`, or a local alias (`src/store/names.rs` `scope_prefix_at`). They are local convention with no on-disk marker. **Environments**: the environment of `P` is its first `@x` component (`pazz_core::env_of`). By convention `@env` is a child of the folder it overrides; lookup order (nearest scope, `@env` before the plain name; `src/store/names.rs` `resolve`) is client behaviour, not format.

## 3. Encodings

| Name | Definition |
|---|---|
| hex | lowercase, no separators |
| b64 | RFC 4648 §4 standard alphabet, `=` padding required, canonical (base64 crate `STANDARD`) |
| b64url | RFC 4648 §5 URL-safe alphabet, no padding (`URL_SAFE_NO_PAD`) |
| day | integer days since 1970-01-01 UTC; `today = floor(unix_secs / 86400)` (`pazz_core::today`) |
| date | `YYYY-MM-DD`, exactly 10 bytes, month 1–12, day 1–31 (not checked against the month), proleptic Gregorian (`pazz_core::parse_date`) |
| time | `YYYY-MM-DDTHH:MM:SSZ`, UTC, exactly 20 bytes: a date, `T`, hour 0–23, minute and second 0–59, `Z` (`manifest::parse_time`, `manifest::time_string`) |
| JSON | RFC 8259. Readers built on serde ignore unknown object members. Duplicate members: a duplicate struct field is an error; a duplicate map key keeps the last value. |

## 4. Keys and cryptography

### 4.1 Vault identity

- One age identity per vault, shared by every machine that uses the vault. In format 3 it is a hybrid post-quantum identity (ML-KEM-768 + X25519, age's `mlkem768x25519` recipient type), string form `AGE-SECRET-KEY-PQ-1…`; in formats 1 and 2 an X25519 identity, `AGE-SECRET-KEY-1…`. Both are age's upper-case Bech32 encoding (`crypto::Identity`). `pazz init` makes format 3 vaults.
- `.identity.age` is an **armored** age file (`-----BEGIN AGE ENCRYPTED FILE-----`) with exactly one `scrypt` stanza. Its plaintext is an age identity file (`crypto::VaultKey::to_text`): the identity string with no trailing newline, preceded, in a vault upgraded to format 3 (§10.2), by the line `# pazz-sign-seed: ` || b64(32-byte Ed25519 seed) || `\n` (§4.4). The age tool reads it as one identity, since identity files ignore `#` lines. Readers trim each line, ignore empty lines and other `#` lines, and require exactly one identity (`crypto::VaultKey::from_text`). Readers also accept the binary form.
- Writers MUST use scrypt work factor (log2 N) **18** (`crypto::WORK_FACTOR`). A `fast-kdf` test build uses 10 and prints a warning; such files MUST NOT be produced for real vaults.
- Readers MUST refuse a work factor above **20** before running scrypt (`crypto::unwrap_identity`). They trim whitespace from the plaintext before parsing it.
- `.identity.pub` is `identity.to_public()` (`age1…`) with no newline (`src/admin/vaults.rs` `init`).
- Each machine keeps local copies of both files, taken at init or clone (§8). Unlocking uses the local `identity.age` and MUST refuse a key whose public key differs from the local `identity.pub` (`src/store/mod.rs` `load_identity`; skipped only if that copy is missing).

### 4.2 Recipients files (`.age-recipients`)

UTF-8 text (invalid UTF-8 is an error), at most 1 MiB (`TRUST_CAP`). Parsing (`pazz_store_age::parse_recipients`):
1. Split into lines (`\n`, with an optional preceding `\r`), trim whitespace from each, and drop empty lines.
2. A line starting with `# pazz deploy ` (with the trailing space) is a **deploy marker**; the deployment name is the rest, trimmed. The marker applies to the **next non-empty line**, whatever that line is.
3. Any other line starting with `#` is a comment.
4. Any other line is a recipient: a **deploy key** if the previous non-empty line was a marker, a **member key** otherwise.
5. Every recipient MUST parse as an age recipient of the vault's kind (`pazz_store_age::parse_recipient_in`): in a format 3 vault, where `.identity.pub` starts with `age1pq1`, a post-quantum recipient `age1pq1…`; otherwise an X25519 recipient `age1…`. age refuses to encrypt one file to both kinds, and a writer refuses the other kind before changing anything (`pazz_store_age::is_pq`). SSH and plugin recipients are not supported.

**Recipient resolution** for entry `P` with directory `D` = dirname(`P`) (`recipient_lines`):
- Deploy keys come **only** from `D/.age-recipients`.
- Member keys come from the first of `D`, parent(`D`), …, root whose `.age-recipients` lists at least one member key. A file with deploy keys only does not stop the walk.
- No file with members up to the root is an error.
- The recipient set is deploy keys then member keys, in file order. Duplicates are not removed.

### 4.3 Entries

- `P.age` is a **binary** (unarmored) age v1 file encrypted to the resolved recipient set (`crypto::encrypt`). Plaintext is the secret's raw bytes.
- Readers MUST accept binary age. pazz also accepts an armored entry (`crypto::decrypt`); see W14 and §18 Q1.
- Entry and metadata files MUST NOT be symlinks, and no path component below the store root may be a symlink (`pazz_store_age::reject_symlinks`). Maximum `.age` size is 1 MiB.
- An entry stays readable by its original recipients until it is rewritten. When pazz changes a folder's recipients file it rewrites every entry under that folder (`src/store/mod.rs` `set_folder_recipients`). A recipients file changed any other way (by hand, or arriving by sync) re-encrypts nothing.

### 4.4 Signing key (exact derivation)

```
seed  = SHA-256( "pazz-sign-v1" || 0x00 || UTF8(identity_string) )   // identity_string = "AGE-SECRET-KEY-1..." exactly as encoded by age (upper case)
sk    = Ed25519 secret key with RFC 8032 seed `seed`
pub   = sk.verifying_key()                                           // 32 bytes
```
(`crypto::signing_key`). If the wrapped key has a `# pazz-sign-seed:` line (§4.1), `seed` is that line's 32 bytes instead, so a vault upgraded to format 3 keeps the signer it had (§10.2). Because every machine shares the identity, a vault normally has exactly one signer.

**Signer string** (`crypto::signer_public`, `crypto::parse_signer`): `"pazzsig1:" || b64(pub)`, 9 + 44 bytes. Parsers trim whitespace and require exactly 32 decoded bytes that decompress to a curve point.

**Verification** uses `ed25519_dalek::VerifyingKey::verify_strict`, which rejects non-canonical `S` and small-order `A` or `R`. A signature is accepted if **any** trusted key verifies it (1-of-n) (`crypto::verify`). Reimplementations MUST apply the same strictness or results will diverge.

**Signing oracle restriction**: pazz and its unlock agent sign only messages that begin with the manifest domain `"pazz-manifest-v1\0"` (`pazz_store_age::sign_msg`; the agent's `sign` request in `src/agent.rs` `handle`).

### 4.5 Signers file (`.pazz-signers`)

UTF-8, at most 1 MiB, lines trimmed, empty lines and lines starting with `#` ignored. Every other line MUST parse as a signer string, and at least one is required (`pazz_store_age::root_signers`). Only the root file is used for verification, and only after the trust pin matches (§7.3).

## 5. Manifest

### 5.1 Data

`.pazz-manifest` is a JSON object (`manifest::Manifest`). Formats 2 and 3 (format 3 has the same members and marks post-quantum keys, §4.1):
```
{ "format":  3,
  "vault":   <32 hex chars>,                           // §5.6
  "expires": <time>,                                   // §3, §5.7
  "window":  <days, 1..365>,                           // §5.7
  "trust":   { <trust file path>: <64 hex>, ... },     // §5.6
  "clock":   { <device_id>: <u64>, ... },
  "entries": { <entry path>: <entry hash>, ... } }
```
Format 1 (written by releases before format 2):
```
{ "clock":   { <device_id>: <u64>, ... },
  "entries": { <entry path>: <entry hash>, ... } }
```
- A manifest without `format` is format 1 and MUST have none of `vault`, `expires`, `window`, `trust`. A manifest with `"format": 2` or `3` MUST have all four, with `expires` a valid time, `window` in 1–365 and `vault` 32 ASCII hex digits (pazz writes lowercase; readers accept either case and compare ids exactly). A reader MUST reject a `format` greater than the highest it implements ("made by a newer pazz; upgrade"), and any other combination as malformed (`manifest::check_shape`).
- `device_id`: written by pazz as 16 hex chars, from 8 random bytes stored locally in `device.id` (`manifest::device_id`). Readers accept any string.
- `entry hash` = `hex(SHA-256(ct)) || hex(SHA-256(meta))`, 128 hex chars (`manifest::entry_hash`). `ct` is the exact bytes of `P.age`. `meta` is the exact bytes of `P.meta`, or the empty string if the file is absent. So an entry without metadata ends in `e3b0c442…b855`.
- Every `entries` key MUST be a valid entry path (§2.1), otherwise the manifest is rejected.

### 5.2 Serialisation (as written)

pazz writes `serde_json::to_vec_pretty` (`manifest::seal`) with these properties:
- 2-space indent, `": "` after keys, `,` + newline between members, and no trailing newline.
- Member order: `format`, `vault`, `expires`, `window`, `trust`, `clock`, `entries`. Map keys in byte-wise lexicographic order.
- An empty map is `{}`. Strings use JSON escapes for `"`, `\` and control characters only. Non-ASCII is raw UTF-8 and `/` is not escaped.

Example (from `tests/vectors/signing.json`; one trust file shown, one device, one entry without metadata):
```
{
  "format": 2,
  "vault": "0123456789abcdef0123456789abcdef",
  "expires": "2026-12-15T00:00:00Z",
  "window": 14,
  "trust": {
    ".age-recipients": "abababababababababababababababababababababababababababababababab"
  },
  "clock": {
    "3f9a0c1d2e4b5a69": 4
  },
  "entries": {
    "Projects/myapp/db-url": "f8dcb34308e5c69f46a33cafa62bd922476b18c78a114eb144e34a5e374f7d60e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  }
}
```
Serialisation is **not canonical by contract**. The signature covers the exact file bytes. Verifiers MUST verify the bytes as read and MUST NOT re-serialise before verifying. Equality between manifests is decided on parsed values.

### 5.3 Signature

```
msg = "pazz-manifest-v1" || 0x00 || manifest_file_bytes          (manifest::DOMAIN)
sig = Ed25519(sk, msg)                                            (64 bytes)
.pazz-manifest.sig = b64(sig)                                     (no newline)
```
Loading the local manifest (`manifest::load`, via `load_checked` and `parse_verified`):
1. Manifest at most 16 MiB, `.sig` at most 1024 bytes. A missing or oversize `.sig` counts as an invalid signature. For a missing manifest see §5.5.
2. Trim ASCII whitespace from `.sig`, then b64-decode it. A decode failure counts as an invalid signature.
3. Verify against the **trusted signer set**: the root `.pazz-signers`, read only after the trust pin matches (§7.3), or, in a deployment, the signers in the token (§11).
4. Only then parse the JSON, check its shape (§5.1) and validate every entry path.
5. Rollback rule against the acked clock (§5.4).
6. Vault id against the recorded one (§5.6).
7. Format 2: `trust` against the disk (§5.6).

Manifests read from git history (the remote, the merge base, a restore) get steps 1–4 only, with sizes checked by `git cat-file -s` before reading (`src/admin/sync.rs` `manifest_at`); the caller applies the rest as §10 says.

### 5.4 Version clock and rollback rule

- `covers(a, b)` ⇔ for every `(d, n)` in `b`: `a.get(d, 0) ≥ n` (`manifest::covers`). `merge(a, b)` = pointwise max (`manifest::merge_clocks`).
- **Sealing** (`manifest::seal`): a writer increments its own device's counter by 1 (inserting 0 first if absent; a counter at `u64::MAX` fails the seal, never wraps), sets `format` (3 if the vault's key is post-quantum, else 2) and the other fields (§5.6, §5.7), serialises, signs, and only then writes the entry files and the manifest (`manifest::store_sealed`).
- **Acked clock** (local, §8): the merge of every manifest clock this machine accepted at clone, saw on the remote during sync, or served as a deployment (`manifest::ack`). It only grows.
- **Rollback rule**: a manifest whose clock does not `cover` the acked clock MUST be rejected (`manifest::check_not_rolled_back`). This applies to the local manifest on every load and to the remote one before sync.
- **Equal clocks**: two manifests with equal clocks are the same state only if their `entries` are equal too. Equal clocks with different entries (two machines sharing a `device.id`) are concurrent: sync three-way merges them (§10 step 6) and a deployment refresh refuses (§11.3).

### 5.5 Deletion and consistency

- Deleting an entry removes its manifest key and both files under one seal (`pazz_store_age::remove_many`).
- The checkout is **consistent** iff the set of on-disk entries equals the set of manifest keys and every on-disk entry hashes to its manifest value (`manifest::audit`, used by clone, `pazz trust verify` and `pazz trust resign`).
- A missing manifest is accepted as an empty vault only if there are no on-disk entries **and** the acked clock is empty. Otherwise it is an error.
- Reads verify one entry at a time: `P.age` must hash, together with its `.meta`, to `entries[P]` (`verify_entry`). Listing returns manifest keys whose `.age` exists as a regular file. A deployment additionally fails if any signed entry under its folder is missing (`src/runner.rs` `folder_entries`).

### 5.6 Signed trust state and vault id

**Trust map** (`pazz_store_age::trust_map`): for every trust file selected as in §7.1, plus root `.identity.age` if present, `trust[path] = hex(SHA-256(item))`, with `item` the tagged encoding of §7.2. A writer computes it from disk at every seal. Every load of a format 2 manifest MUST check that `trust` equals the map computed from disk, or refuse ("review with `pazz trust`"). So a clone with no pin yet still refuses a reader, signer, protected list or wrapped key that no signer signed, and so does a deployment.
- pazz's own trust edits (`init -p`, git setup adding the merge-driver lines to a pinned `.gitattributes`, `deploy add`/`rm`, `env protect --team`, removing a folder that has its own recipients) re-pin and re-seal (`pazz_store_age::trust_and_reseal`). `pazz trust resign` re-pins and re-seals from disk (`reseal_from_disk`).
- `pazz trust` re-pins after confirmation, then, if the signed map differs from disk, lists the differing paths, asks, and re-seals (`src/admin/trust.rs` `trust`).
- Sync, after the rebase and the pin check, whenever at least one of `L` and `R` is format 2, refuses unless every path on disk or in `L.trust` or `R.trust` (including `.identity.age`) is, on disk, as some format 2 side lists it. Absent counts as a value: a deletion passes only if one side signed the file absent (W18).

**Vault id**: `vault` names the vault.
- At a seal, `vault` is carried from the manifest being sealed, else the locally recorded id, else a new one: `hex(SHA-256("pazz-vault-id\0" || root_commit_sha))[0..32]`, where `root_commit_sha` is the lowest line of `git rev-list --max-parents=0 HEAD`, so every machine upgrading the same format 1 vault derives the same id. Without git history (a new vault at `init`) it is 16 random bytes (`manifest::new_vault_id`).
- A machine records the first `vault` it sees in a fully verified local manifest, or seals, in local state `vault.id` (§8). A manifest naming a different vault MUST be refused: on local load, and for the remote before sync (`manifest::check_vault`). A format 1 manifest is not refused for lacking an id: it can only verify and cover the acked clock if a signer made it, which during an upgrade is a writer on the previous release (§13).
- Deploy tokens carry it (§11.2).

**Wrapped key**: §4.1 (unlock checks it against the local `identity.pub`). In a format 2 vault the clone itself refuses an unsigned `.identity.age` through the trust map.

### 5.7 Expiry

- Each seal sets `expires = now + window·86400 s` as a time (§3). `window` is carried from the sealed manifest (default 14) and changed with `pazz trust window <1..365>`, which re-seals (`src/admin/trust.rs` `window`). When sync re-seals a merge, it takes the remote's `window` if `covers(R.clock, L.clock)` (equal clocks included), else the local one; a side without one falls back to the other.
- **Developer machines** never refuse an expired manifest. `pazz status`, `pazz doctor` and `pazz sync` warn when fewer than 3 days are left, or it has expired (`manifest::expiry_warning`).
- **Renewal**: a `sync` re-seals (same entries, merged clock, new `expires`) and pushes when the manifest it would otherwise leave on disk fails to load or needs renewal, **and** the unlock agent is running. A manifest needs renewal if it has no `expires` or less than `window/2` is left (`manifest::needs_renewal`). A locked machine syncs without renewing. Autosync runs `sync`, so an unlocked machine with autosync keeps the vault fresh unattended; the same rule upgrades a format 1 vault.
- **Deployments**: §11.3.

## 6. Metadata (`P.meta`)

JSON object, at most 64 KiB (`pazz_core::Meta`):

| Field | Type | Written when | Meaning |
|---|---|---|---|
| `keywords` | string[] | always | lookup aliases, lower-cased and trimmed by the writer (`pazz_core::split_keywords`) |
| `description` | string | always | free text |
| `hosts` | string[] | non-empty | hosts the value may be sent to; a non-empty list makes the secret a placeholder for agents |
| `reach` | string[] | non-empty | extra hosts the sandbox may reach; no credential goes to them |
| `expires` | date | non-empty | advisory: warnings at ≤ 14 days and after (`Meta::warnings`) |
| `exposed` | string | non-empty | free text: where the value leaked; cleared when a new value is stored (`src/store/meta.rs` `rotated`) |

- Written with `to_vec_pretty`. Empty metadata means **no file**, not `{}` (`Store::meta_put` for `AgeGit`).
- Metadata is signed only through the entry hash (§5.1). A metadata change re-seals without touching `P.age`, and is refused if `P.age` is not itself verified. A value write keeps the metadata only if the entry verified before the write, and otherwise deletes it (`write_age`).
- Readers: unverified entry → no metadata. Verified entry with malformed JSON (`Store::meta_get` for `AgeGit`), or with a `hosts`/`reach` entry that `pazz tag --host` would refuse (`pazz_core::check_hosts`, applied in `Guarded::meta`) → **error** for any release, write or sandbox setting. Display (`src/store/meta.rs` `read_meta`) shows it as empty.
- Metadata is **plaintext** and MUST NOT contain secret material.

## 7. Trust pin and fingerprint

### 7.1 Trust files

Walk the store root, skipping every entry named `.git`, without following symlinks. Select every directory entry whose name `n` satisfies `lower(upper(n))` ∈ {`.age-recipients`, `.pazz-signers`} at any depth, or ∈ {`.gitattributes`, `.identity.pub`, `.pazz-protected`} at depth 1. `upper` and `lower` are full Unicode case mappings (`trust_files`).

For each selected entry, key = relative path, `/`-joined. The entry is (`TrustFile::read`):
- a **symlink**, if it is one;
- **oversize** with its size, if it is larger than 1 MiB;
- otherwise its bytes with every CR LF replaced by LF. Unreadable entries, including directories, give empty bytes.

A selected name that is not byte-equal to one of the five canonical names (a "lookalike") makes pinning fail, so the vault cannot be trusted until it is removed (`set_pin`).

### 7.2 Digest and fingerprint (exact)

Format 2 (`trust::digest`, injective):
```
item(file)  = 0x00 || u64be(len(body)) || body         regular file, body as in §7.1
            | 0x01 || u64be(0)                         symlink
            | 0x02 || u64be(8) || u64be(size)          larger than 1 MiB
digest      = hex( SHA-256( "pazz-trust-v2" || 0x00 || concat over keys in byte order of: u64be(len(key)) || key || item ) )
fingerprint = "v2:" || digest[0..32] split into 8 groups of 4 hex chars, joined by " "
```
Format 1 (legacy, kept for pin migration and old fingerprints only; not injective, W1):
```
text(file)     = body lossily decoded as UTF-8 (invalid sequences become U+FFFD) | "<symlink>" | "<" || decimal(size) || " bytes>"
digest_v1      = hex( SHA-256( concat over keys in byte order of: key || 0x00 || text || 0x00 ) )
fingerprint_v1 = digest_v1[0..32] in 8 groups of 4
```
Comparison ignores surrounding and inner whitespace, a leading `SHA256:` and ASCII case. An empty fingerprint never matches (`same_fingerprint`). `init --remote --fingerprint F` compares F with the format 2 fingerprint if F starts with `v2:`, else with `fingerprint_v1`, so fingerprints shared before the upgrade still work (`fingerprint_matches`).

### 7.3 Pin

- `recipients.pin` (local, §8) is JSON `{"digest": "v2:" || <hex>, "files": {<path>: text(file)}}`; `files` lets `pazz trust` show what changed (`trust_diff`). A pin whose `digest` has no `v2:` prefix is a format 1 pin; a file that isn't JSON is a legacy pin holding the bare digest (`read_pin`).
- A `v2:` pin matches iff its digest equals `digest(now)`. A format 1 pin matches iff it equals `digest_v1(now)`, and on that match pazz silently rewrites it as a `v2:` pin of the same files. A missing pin matches only when there are no on-disk entries, and is then created (`pin_matches`, `check_pin`).
- Any use of recipients or of the root signers MUST first check the pin (`recipients_for`, `root_signers`). Deployments use the token's signers instead and never check a pin.
- pazz's own trust-file edits (`init`, `init -p`, `deploy add`/`rm`, `env protect --team`, `resign`, `pazz trust`) re-pin after writing. `git_setup`, when it adds the merge lines to `.gitattributes`, re-pins only if the pin matched before.
- The effective protected list is the union of the lines in `.pazz-protected` on disk and in the pinned copy. A remote can therefore add a protected environment but cannot remove one until a human trusts the change (`vault_protected`).

### 7.4 `.pazz-protected`

UTF-8 lines (lossily decoded), trimmed, ignoring empty lines and `#` comments; each line is an environment name. Created at init as `prod\nproduction\nlive\n` (`pazz_core::envs::defaults`).

## 8. Local, never-synced state

Stored in the pazz config dir (`<config>/pazz`) for the default vault, or `vaults/<name>/` within it. pazz keeps these directories 0700 and writes each file below through a fresh 0600 temp file renamed into place (`write_private`); `vault.lock` holds no data and is created with the default mode.

| File | Content |
|---|---|
| `identity.age`, `identity.pub` | copies of the store's files, taken at init or clone; refreshed from the remote only by `pazz trust` after an upgrade, as §10.2 says |
| `device.id` | device id (§5.1) |
| `manifest.acked` | compact JSON clock; grows monotonically (§5.4) |
| `recipients.pin` | §7.3 |
| `vault.id` | §5.6 |
| `vault.lock` | `flock` held while writing or syncing (`vault_lock`) |

A compatible verifier MUST keep equivalents of `manifest.acked`, `recipients.pin` and `vault.id`. Without them, rollback, trust-change and vault-swap detection do not exist. pazz reads a missing `manifest.acked` as an empty clock and a missing `vault.id` as no recorded id (first use). One that can't be read or parsed (`vault.id` must be 32 hex chars) is an error, never read as empty; deleting it is the recovery, and accepts the remote's current signed state as on first use.

## 9. Git requirements

- Bytes MUST round-trip exactly. pazz writes `.git/info/attributes` = `* -text\n` and sets `core.autocrlf=false` (`keep_bytes_exact`). A clone is made with `--no-checkout` and checked out only after this (`src/admin/vaults.rs` `init`).
- Root `.gitattributes` contains `.pazz-manifest merge=pazz-manifest` and `.pazz-manifest.sig merge=pazz-manifest`. The local config sets `merge.pazz-manifest.driver=true` (keep ours), because sync rebuilds the manifest (`git_setup`).
- Git history and commit messages are not part of the format and are not trusted. History is used only to find the merge base (§10) and old versions (§10.1), both re-verified.

## 10. Sync algorithm

`src/admin/sync.rs` `sync_one`. A vault without a git remote is an error. Under the vault lock:
1. Run `git_setup`. `L` = local manifest, loaded per §5.3. Commit any pending changes and abort if they can't be committed.
2. `git fetch`. If the branch has no upstream, push with `-u origin HEAD`, ack `L.clock`, and stop.
3. `R` = manifest at `@{u}`, read with `git cat-file`/`git show` **without touching the working tree** and verified with the **local, pinned** signer set (`manifest_at`). If `@{u}` has no manifest: refuse if that revision has entries (`*.age` not starting with `.identity`); otherwise use an empty manifest if the acked clock is empty, and refuse if it isn't.
4. Rollback check `R` against the acked clock, and check its `vault` against the recorded one.
5. `B` = verified manifest at `merge-base(HEAD, @{u})`, or empty if that revision has neither manifest nor entries. Unrelated histories are an error.
6. `expected` (`manifest::expected_after_sync`):
   - if the clocks are equal and the entries too, then `R.entries`;
   - else if the clocks differ and `covers(R.clock, L.clock)`, then `R.entries`;
   - else if the clocks differ and `covers(L.clock, R.clock)`, then `L.entries`;
   - else the three-way merge of `B`, `L` and `R` per key: `l == r` gives `l`; `l == b` gives `r`; `r == b` gives `l`; anything else is a conflict. Absent counts as a value, so deletion is a change (`manifest::merge3_with`).
   - Conflicts abort with nothing changed, unless `--prefer local|remote` (human only) picks a side for them.
7. Record `HEAD`. `git rebase @{u}`, with `-X theirs`/`-X ours` under `--prefer`, plus resolution of edit/delete conflicts (`settle_rebase`). On failure, `rebase --abort` and `reset --hard` to the recorded `HEAD`.
8. **Trust-change stop**: if the pin no longer matches the rebased tree, restore and abort; with `--trust`, print the change and, after a person confirms it (or when `COMMIT` is the full id of `@{u}`), re-pin instead. Then the signed-trust check of §5.6: a trust file neither side signed restores and aborts.
9. Hash every on-disk entry. If the result is not exactly `expected`, restore and abort.
10. Load the on-disk manifest per §5.3. Keep it if it loads, its entries equal `expected`, its clock covers `merge(L.clock, R.clock)`, and it doesn't need renewal or the unlock agent isn't running (§5.7). This fast-forward case needs no key. Otherwise seal `{clock: merge(L,R), entries: expected, vault: R.vault or L.vault, window: §5.7}` (which increments this device and sets the format 2 fields) and commit; a failed seal restores.
11. Ack `R.clock`, push, then ack the clock of the manifest now on disk. Report entries added, changed or removed by other machines (names only), and warn if under 3 days are left.

The working tree changes only at step 7. Steps 8–10 undo it on any failure.

### 10.1 Restoring from history

`pazz history <name> --restore <rev>` (`src/admin/sync.rs` `restore`). `rev` MUST NOT start with `-` or contain `:`. The `.age` and `.meta` blobs at `rev` are size-checked with `git cat-file -s` against the caps of §12 before reading. A past version is accepted only if the manifest at `rev`, verified with the **current** signers (`manifest_at`), maps `P` to `hash(ct@rev, meta@rev)`. The value is then written as a new version: encrypted to the current recipients, with the entry's current metadata, and sealed with a new clock.

### 10.2 Upgrading to format 3

`pazz vault upgrade [NAME] [--out DIR] [--days N] [-y]` (`src/admin/upgrade.rs`), human only. A format 3 vault reports there is nothing to do; a later format would add its own step here. On a format 1 or 2 vault, under the vault lock, with the pin matching and the manifest verified and nothing uncommitted:
1. Lock the unlock agent and ask for the passphrase; refuse a key whose public key isn't `.identity.pub`.
2. Make a new post-quantum identity that keeps the old signing seed (`crypto::VaultKey::upgrade`, §4.4).
3. Plan every recipients file: the vault's old recipient becomes the new one; every deploy key (§4.2, same marker rule) becomes a new post-quantum key; any other member key (classic, another person's) is dropped and listed. A file that had member keys and would keep none is refused, since its folder would fall back to the readers above it.
4. List deployments and dropped keys, confirm, and ask for the new passphrase twice (it may be the same).
5. Refuse unless the checkout is at its upstream after a fetch (when it has a remote), so no machine's pushed value is left on the old key. Decrypt every entry with the old key, then write the recipients files, `.identity.age` and `.identity.pub`, re-pin and re-seal (now format 3), and write every entry again: encrypted to the new keys, metadata unchanged. Any failure resets the checkout to `HEAD`. Commit, then write the local copies (§8).
6. Before step 5 changes anything, create every `--out` token file; issue a `pazzdeploy2_` token (§11.2) per deployment before the commit (a failure resets as above) and write them after it, to `DIR/<name>.token` or a terminal, each with `until` from `--days` (default 90, 0 for none): the vault doesn't record the old tokens' `until`.

**Other machines** keep the old local copies. Their next sync stops at the trust-change check (§10 step 8). `pazz sync --trust [COMMIT]` (human only) shows the change of the `@{u}` it just fetched and, once the person confirms it, or when `COMMIT` is the full id of that `@{u}` (a prefix could be matched by a commit made to match it), re-pins it there and goes on with the sync, so values written there and not yet pushed are merged and signed as usual; a later failure restores the checkout and re-pins it. Before pushing (or, after a manual `pazz git pull`, at `pazz trust`), if `.identity.pub` differs from the local copy and the manifest loads (signature by a **pinned** signer, rollback, vault id, and the trust map equal to disk, which includes `.identity.age`), it copies `.identity.age` and `.identity.pub` into local state and locks the unlock agent (`src/admin/trust.rs` `adopt_key`). First, while this machine still holds the old key, it reads every signed entry whose age header has an `X25519` stanza (`crypto::is_classic`): values written there before it saw the upgrade. Recipients files changed there before it saw the upgrade are converted as step 3 converts them (a deployment added there is dropped and named, since its token can't change). It re-encrypts the values with the new key and commits. A key that changed but that the manifest doesn't vouch for is refused with the reason. `history --restore` of a version from before the upgrade asks for the passphrase of the wrapped key at that commit (§10.1). The unchanged signer is what lets the new manifest verify there.

7. Sync (§10) at once, so other machines' writes on the old key have no time to arrive. Sync warns about any entry of a format 3 vault whose header has an `X25519` stanza: the machine that wrote it re-encrypts it when it takes the new key.

Commits that only re-encrypt (the upgrade, `init -p`, `deploy add`/`rm`) end their message with ` (re-encrypted, values unchanged)`; `pazz doctor` skips them when it dates a value's last rotation.

The upgrade does not reach git history: earlier commits hold every earlier ciphertext, encrypted to classic keys (W20).

### 10.3 Changing the passphrase

`pazz vault passphrase` (human only, format 2 or later) unwraps this machine's copy of the key with the current passphrase, requires it to match `.identity.pub`, wraps the same key (and signing seed) with the new passphrase, writes `.identity.age` and this machine's copy, re-seals (the trust map covers `.identity.age`), commits and syncs. Nothing is re-encrypted and the signer doesn't change.

Another machine keeps its own copy (§8) and its old passphrase. When the store's `.identity.age` differs from its copy while `.identity.pub` doesn't, sync says so, and `pazz sync --trust` (or `pazz trust`) copies the store's, after the same manifest check as for a new key. Copies wrapped earlier (git history, old clones) still open with the old passphrase.

## 11. Deployments

### 11.1 Grant

`pazz deploy add <name> --path <folder>` (`src/deploy.rs` `add`):
1. Refuse the store root, and a name already listed anywhere in the vault.
2. Generate a fresh identity of the vault's kind (§4.2): post-quantum in format 3, X25519 otherwise.
3. Append `# pazz deploy <name>\n<age1…>\n` to the folder's **own** `.age-recipients` (trailing whitespace of the existing text trimmed first). If the folder has no file of its own, create one containing only those two lines, so members still come from the parent.
4. Write the file, re-pin and re-seal, re-encrypt every entry under the folder (`set_folder_recipients`), and commit.
5. Issue the token (§11.2), with `floor`, `vault` and `requires_expiry` from the manifest just sealed.

Deployment names are `[a-z0-9_-]{1,40}` (`deploy::check_name`). A deploy key reads only the entries directly in that folder: no subfolders and no `@env` children (§4.2). `pazz deploy rm <name>` removes every marker naming it together with the next non-empty line, and re-encrypts those folders the same way.

### 11.2 Token format

`deploy add` issues `pazzdeploy2_` tokens. `pazzdeploy1_` tokens (earlier releases) remain accepted (`deploy::Token`).
```
token = "pazzdeploy2_" || b64url( JSON )        (compact serde_json::to_vec)
        | "pazzdeploy1_" || b64url( JSON )        (earlier releases)
JSON  = { "name":    string,                    // deployment name
          "folder":  string,                    // entry-path folder, non-empty, valid per §2.1
          "key":     "AGE-SECRET-KEY-PQ-1...",  // the deployment's age identity (AGE-SECRET-KEY-1... in formats 1 and 2)
          "signers": [ "pazzsig1:..." , ... ],  // root .pazz-signers lines at creation (comments/blank removed)
          "floor":   { device_id: u64, ... },   // manifest clock at creation (required)
          "until":   day | null,                // last valid day, inclusive; null = never expires (--days 0; default 90 days)
          "vault":   hex32,                     // v2: required, the manifest's `vault` at creation; omitted when absent
          "requires_expiry": bool }             // v2: the manifest had `expires` at creation (always, in practice); default false
```
A `pazzdeploy2_` token without `vault` is damaged. A deployment on an earlier release rejects `pazzdeploy2_` ("not a pazz deployment token"); upgrade sidecars before issuing new tokens.
The token is a bearer secret and is not signed or MACed. It is read from `PAZZ_DEPLOY`, else from the file named by `PAZZ_DEPLOY_FILE` (at most 64 KiB), with whitespace trimmed (`deploy::token`).

### 11.3 Deployment verifier

`src/deploy.rs` `machine`, `still_valid`, `check_state`, `refresh_checkout`. The checkout is `PAZZ_DIR`; local state (§8) is the deployment's own config dir.
1. Decode the token. Use its `signers` as the **only** trusted signer set: the repo's `.pazz-signers` and the trust pin are ignored (`pin_signers`). Use `key` as the identity. Check `name` (§11.1) and `folder` (non-empty, §2.1).
2. Require `.pazz-manifest` to exist and load it per §5.3 with those signers: signature, shape and paths, rollback against the deployment's own `manifest.acked`, `vault` against its `vault.id`, and (format 2) the trust map against the checkout.
3. If the token has `vault` or `requires_expiry`, refuse a format 1 manifest (a downgrade: an old state, or one sealed by a writer on an earlier release). If it has `vault`, refuse a manifest whose `vault` differs.
4. Persist the manifest's clock into `manifest.acked`, so a later start on the same storage refuses an older state.
5. Require `covers(manifest.clock, floor)`. Refuse if `today > until`.
6. At **start** only (`deploy run`, `deploy serve`): refuse if `now ≥ expires`. `deploy serve --allow-expired` starts anyway, with a logged warning; it is human-only in the command table (`pazz_core::policy`), so refused in an agent session, and `deploy run` has no such option. Log a warning, at most hourly, if under 3 days are left.
7. A running sidecar repeats steps 2–5 before every answer (`serving_still_valid`, called by the broker).
8. Reading: any signed entry under the folder (at any depth) missing from the checkout is an error; only entries directly in the folder are served, each verified per §5.5 (`src/runner.rs` `folder_entries`).
9. Refresh (`deploy serve --refresh`): `git fetch origin HEAD`; check the sizes of `FETCH_HEAD`'s manifest and signature (§12) with `git cat-file -s`, then verify the manifest with the token signers (steps 1–4 of §5.3). If its clock and entries equal the current ones, do nothing. If the clocks are equal but the entries differ, or it doesn't cover the current clock, refuse. Apply step 3, and refuse it if `now ≥ expires`; then, with requests held, `git reset --hard FETCH_HEAD`, load the manifest per step 2 (including the trust map against the checkout) and require the checkout to be consistent with it (§5.5); if not, `git reset --hard` back to the previous commit and refuse (W19). A failed refresh leaves the checkout as it was, so a sidecar never moves to an expired, older or tampered state.

Deployments are read-only and hold no signing key.

## 12. Limits

| Item | Cap | Where |
|---|---|---|
| entry `.age` | 1 MiB | `MAX_SECRET_FILE` (`pazz_store_age`) |
| `.meta` | 64 KiB | `meta_bytes` |
| recipients, signers, protected, wrapped identity at clone; trust file content hashed | 1 MiB | `TRUST_CAP` |
| manifest | 16 MiB | `manifest::load_checked`, `src/admin/sync.rs` `manifest_at`, `deploy::refresh_checkout` |
| manifest signature file | 1024 B | same |
| deploy token file | 64 KiB | `deploy::token` |
| scrypt work factor accepted | ≤ 20 | `crypto::unwrap_identity` |
| `window` | 1–365 days | `manifest::check_shape` |

## 13. Versioning

Format 1 has no version field. Format 2 adds `"format": 2` (§5.1); readers reject a later format. Format 3 (`"format": 3`) changes no member: it marks a vault whose keys are post-quantum (§4.1), so a release that knows only format 2 refuses it ("made by a newer pazz; upgrade pazz") instead of failing on a key it can't parse. The domain stays `pazz-manifest-v1\0`: such a release can't read the vault anyway, and the signer is unchanged (§10.2). Other version markers: the domain strings `pazz-manifest-v1\0` and `pazz-sign-v1\0`, the prefixes `pazzsig1:`, `pazzdeploy1_` and `pazzdeploy2_`, the trust digest domain `pazz-trust-v2\0`, the vault id domain `pazz-vault-id\0`, and the file names.

**Format 2 keeps the manifest domain `pazz-manifest-v1\0`.** Its fields are additive, so a reader on the previous release still verifies, reads and syncs a format 2 vault and simply doesn't enforce the new fields. The cost is that such a release, when it seals, writes format 1 again (serde drops the members it doesn't know). That downgrade is not exploitable by the remote, since it needs the signing key and must cover the acked clock; it is handled as:
- developer machines on format 2 accept it and renew it to format 2 at their next sync that can sign (§5.7);
- deployments with a `pazzdeploy2_` token refuse it (§11.3 step 3) until then, with an error naming the cause.

Changing the domain would have made previous-release machines and sidecars fail with "not signed by a trusted key" instead, without adding protection against the remote. A future change that old readers must not misread MUST change the domain (P1).

Readers still ignore unknown JSON members within a format they implement (W10, P5 open).

## 14. Minimal compatible verifier

A tool that claims "verifies a pazz vault" MUST:
1. Hold a trusted signer set obtained out of band: a pinned `.pazz-signers` together with a fingerprint check (§7), or a token's signers.
2. Verify the `.sig` over the exact manifest bytes (§5.3), then check the shape (§5.1) and all paths.
3. Enforce the rollback rule against a persisted acked clock or floor (§5.4), and a recorded vault id (§5.6).
4. For format 2, check the trust map against disk (§5.6).
5. Check consistency (§5.5) before trusting any entry.
6. Check the trust pin before using any recipients file to encrypt.
7. If it starts without persisted state (like a fresh deployment), refuse an expired manifest (§5.7).

A **reader** additionally needs only age and the identity.

## 15. History

Format 1 shipped in releases before vault format 2. Format 2 added `format`, `vault`, `expires`, `window` and `trust` (§5.1), the v2 trust digest (§7.2) and `pazzdeploy2_` tokens (§11.2); §17 lists the proposals behind them. Format 3 moved every key to age's hybrid post-quantum type (§4.1, §10.2), against harvest-now-decrypt-later; signatures stay Ed25519.

## 16. Weaknesses and ambiguities

Severity is a rough guide: **H** = an attacker with push access can affect confidentiality or integrity; **M** = narrow attack or a dangerous ambiguity for reimplementers; **L** = robustness or spec hygiene. Entries marked *fixed* are kept for their IDs.

**W1 (M). Trust-file digest not injective.** *Fixed in format 2*: the digest is tagged and length-prefixed (§7.2); `digest_v1` only migrates old pins and fingerprints.

**W2 (M). `.identity.age` unauthenticated.** *Mostly fixed in format 2*: the manifest signs it (clone and sync refuse an unsigned one) and unlocking refuses a key that isn't the vault's (§4.1, any format). Still open: it is not pinned or fingerprinted; a fresh clone of a format 1 state copies it unverified (the unlock check then catches a swapped key). Its deletion is refused at sync (W18, fixed). Offline passphrase guessing against it is by design.

**W3 (M). The trust root is TOFU.** *Narrowed in format 2*: the manifest vouches for recipients, the protected list and the wrapped key, so a clone trusts only the signers (and what they signed) on first use. Still open: `init --remote` without `--fingerprint` pins whatever signers the remote has; the fingerprint is optional, shows 128 bits, and covers every trust file rather than the signers alone (P3 remainder).

**W4 (M). No vault binding in the signed message.** *Fixed in format 2* for machines that have recorded a vault id and for `pazzdeploy2_` tokens. Still open for a fresh clone (it records whatever id the remote's signed manifest names: TOFU once), a format 1 state, and `pazzdeploy1_` tokens. The message itself still doesn't name the vault; two vaults sharing a signer are told apart only by the signed `vault` field.

**W5 (M). Equal clocks treated as equal states.** *Fixed*: equal clocks with different entries are concurrent (§5.4). Device ids are still not validated or regenerated when duplicated (P7 remainder).

**W6 (M). Deployment rollback protection.** *Narrowed*: a sidecar persists its acked clock in its config dir, and a fresh one refuses to start from an expired state, so a push-capable attacker can serve a restarted deployment only states signed within the last `window` days, at or above `floor`. Still open: `until`, `floor`, `vault` and `requires_expiry` live in an unauthenticated token and are enforced by pazz alone. The age key never expires: anyone holding the token can run `age -d` on the folder in any past or present commit, until `deploy rm` re-encrypts it and the values are rotated.

**W7 (L/M). The merge base is attacker-influenced.** `B` comes from git history, which the remote controls (`sync_one`). With concurrent clocks, a forged history whose merge base is the init commit (`B = {}`) turns remote deletions into local additions, so deleted entries are resurrected, and turns identical-base edits into conflicts. No unsigned content can be injected, because every candidate value comes from a signed `L` or `R`.

**W8 (L). Freeze or withholding undetected.** *Fixed in format 2*: detected after `window` days (deployments refuse to start; developer machines warn, §5.7).

**W9 (L/M). Malformed metadata failed open.** *Fixed*: signed metadata that doesn't parse, or names hosts `pazz tag --host` would refuse, is an error (§6). Unknown members and duplicate keys remain W10.

**W10 (L). Lax JSON.** Unknown members are ignored (§3). Duplicate map keys keep the last value, while other parsers may keep the first. The signature binds bytes, not meaning, so two implementations can disagree about what one signed manifest says. The same applies to metadata and tokens. `vault` accepts upper-case hex, though pazz compares ids exactly.

**W11 (L). Path rules are underspecified for portability.**
- Control characters and newlines are allowed, and there is no length limit.
- There is no Unicode normalisation, and case-only distinct paths are allowed. On case-insensitive filesystems (macOS, Windows) two manifest keys can map to one file, and NFC/NFD forms differ between platforms.
- The rule "starts with `.identity`" is applied to the whole relative path (`disk_entries`, `manifest::parse_verified`), but rule 3 already excludes it for manifest keys.
- Multiple `@env` components are allowed (`a/@x/b/@y/c`), but only the first counts as the environment (`pazz_core::env_of`).

**W12 (L). Deploy marker binding is fragile.** The marker applies to the next non-empty line even if that line is a comment. A comment inserted between a marker and its key turns the deploy key into a **member**, which reads the folder and all subfolders that resolve through it (`parse_recipients`). `deploy ls`/`rm` and `own_deploy_lines` instead pair the marker with the next non-empty line as its key (`deploy::list`, `deploy::rm`), so the parsers disagree. This needs a pinned (human-trusted) and, in format 2, signed edit, so it is not reachable from the remote alone.

**W13 (L). Verification uses only the current signer set.** A legitimate signer rotation fails sync with a signature error, not with a trust-change prompt. Removing a signer makes an old merge base, and `history --restore` of versions it signed, unverifiable (`manifest_at`). Deploy tokens keep the old signers forever.

**W14 (L). Armor is accepted on read but never written** for entries (`crypto::decrypt` vs `crypto::encrypt`). Hashing is over file bytes, so the armored and binary forms of one ciphertext are different entries. This is harmless, but it is a second encoding a reimplementation must support or reject explicitly. The wrapped identity is the reverse: written armored, binary accepted.

**W15 (L). Unbounded read on refresh.** *Fixed*: the deployment refresh and `history --restore` check `git cat-file -s` against the caps before reading (§11.3, §10.1).

**W16 (L). Only the root `.gitattributes` is pinned or signed.** A nested `.gitattributes` can assign attributes to entry files, such as `filter=lfs` (where git-lfs is configured globally) or `merge=pazz-manifest` (keep-ours). The `* -text` override and the step-9 hash check make this fail closed (refuse), not open, but it is an easy DoS.

**W17 (L). Clock arithmetic.** *Fixed*: `manifest::seal` uses checked addition and fails instead of wrapping to 0 (§5.4). Still open: the 2^63 cap (P7 remainder).

**W18 (L). Sync's signed-trust check saw only files on disk.** *Fixed*: a signed trust file missing after the rebase must be signed absent by one side (§5.6). It refused a trust file whose hash neither side signed, but not a signed trust file that the rebase deleted. Pinned files are covered by the pin check; `.identity.age` is not. A remote that deletes `.identity.age` makes the on-disk manifest fail its trust check, so sync re-seals (§10 step 10) and signs the deletion whenever it can sign. Effect: new clones fail ("remote store has no identity"); existing machines keep their local copy.

**W19 (L). Refresh moved to a tree it hadn't checked.** *Fixed*: after `reset --hard` and before any request sees it, the checkout must load and be consistent with its manifest, or the refresh resets back (§11.3). `refresh_checkout` verified only the fetched manifest before `reset --hard`. If the fetched tree doesn't match it (tampered entries or trust files), the next answer's checks refuse every request until a later refresh reaches a good state, instead of the sidecar staying on the last good checkout. Fails closed (DoS only).

**W20 (M). Upgrading leaves history classic.** Every ciphertext committed before `pazz vault upgrade`, and every deployment token issued before it, stays readable by whoever breaks X25519, given a copy of the repo (or the token). Only values changed after the upgrade are protected. Rotate long-lived secrets after upgrading; rewriting history would not reach existing clones. The manifest is still signed with Ed25519 (forgery, not disclosure, if it falls).

## 17. Proposed changes

Every migration keeps existing vaults readable.

**Implemented in format 2.** P1 (explicit `format`, fail closed on a later one; the domain stays `pazz-manifest-v1\0` because format 2 is additive, §13). P2 (injective trust digest, §7.2; CRLF still normalised pending P8; format 1 pins re-pinned silently on match; fingerprints without `v2:` still compared with the v1 digest). P3 (signed `trust` map, §5.6). P4 (vault id, §5.6; recorded in local `vault.id`, derived from the root commit on upgrade so concurrent upgrades agree). P7 in part (equal clocks with different entries are concurrent). P9 (deploy token v2 with `vault` and `requires_expiry`; the high-water clock persists in the config dir; no `refresh_floor_file` hint). P11 (signed freshness window: `expires`, `window`, renewal by any unlocked sync, deployments refuse to start from an expired state, `deploy serve --allow-expired` for a person, §5.7, §11.3).

The proposals below are **not implemented**.

**P3 remainder. Signer-only fingerprint** (W3). Now that the manifest signs the other trust files, reduce the pin and fingerprint to the root `.pazz-signers`, so a TOFU clone with a fingerprint fully authenticates readers, the protected list and the wrapped key, and a teammate's signed trust change no longer needs `pazz trust` on each machine.

**P5. Strict JSON** (W10).
- Manifest, metadata and token: reject duplicate keys and unknown members (unknown members only within a `format` the reader implements).
- *Migration*: none for pazz-written files. `pazz trust verify` run before upgrading reports any hand-edited files.

**P6. Path profile** (W11).
- Additionally forbid C0/C1 control characters and DEL. Cap a path at 1024 bytes and a component at 255 bytes.
- Require NFC.
- Reject a manifest that has two keys equal under Unicode case folding.
- At most one `@env` component per path.
- *Migration*: `pazz trust verify` lists offending entries before upgrade. Readers keep accepting old paths for one release with a warning, then reject them.

**P7 remainder. Device ids and counters** (W5, W17).
- Device ids MUST be 16 hex chars, generated randomly, and never copied between machines. A machine that detects a duplicate id regenerates `device.id`.
- Counters are below 2^63; a seal that would exceed it fails. (Overflow of `u64` already fails, W17.)

**P8. Freeze line endings and armor** (W14).
- Entries MUST be binary age and readers MUST reject armored entries.
- Trust files MUST be byte-exact, with no CRLF normalisation, since `* -text` is enforced anyway. This changes the trust digest and the `trust` hashes, so it needs a format bump.
- *Migration*: `pazz trust verify` reports armored entries, and rewriting them re-seals.

**P10. Deploy marker syntax** (W12).
- The marker MUST be immediately followed by its key line; a marker followed by anything else is a parse error.
- All parsers share one function.
- *Migration*: `pazz trust` re-shows any recipients file that now fails to parse.

## 18. Open questions

1. Should armored entries be legal (P8), or does any user write them with the `age` CLI and expect them to work?
2. Is a multi-signer vault (different identities per person) intended? If so, the threshold (1-of-n today), signer roles and signer rotation (W13) need specifying.
3. Is a nested `.pazz-signers` meant to mean anything? It is pinned and signed at any depth but never used.
4. Must a secret's `expires` metadata ever be enforced (refuse use after expiry), or does it stay advisory? (Not the manifest `expires`, which deployments enforce.)
5. Should `history --restore` verify old manifests against the signers trusted **at that time** instead of the current set (W13)? The signed `trust` map of the old manifest names them, but nothing anchors that map to a pin.

Resolved: whether the manifest should cover `.pazz-protected` (it does, through `trust`; the local union rule of §7.3 stays); whether backend vaults need a format (no: they are stores behind the plugin protocol, `docs/spec/plugin-protocol.md`).

## 19. Test vectors

Shipped under `tests/vectors/` as JSON and checked by `cargo test` (unit tests in `pazz_store_age::crypto`, `manifest` and `trust`):
- `signing.json`: vector 1 in full, and vector 2 in part (a format 2 manifest's exact bytes and its `.sig`; a re-serialised form shown not to verify; the shape check).
- `trust-digest.json`: vector 5 (v1 and v2 digests and the v2 fingerprint for the files `init` writes, CRLF, symlink and oversize, and the W1 pair, equal under v1 and distinct under v2; computed independently of pazz).

`tests/fixtures/format1/` holds a format 1 vault made by the previous release (store, local state with a format 1 pin, a v1 fingerprint and a `pazzdeploy1_` token). `tests/rollback.rs` and `tests/deploy.rs` use it to check that such a vault, pin, fingerprint and token keep working and upgrade.

The full plan, with what is still missing:

1. **Signing key**: fixed `AGE-SECRET-KEY-1…` → `seed` hex → `pazzsig1:` string. *Shipped.*
2. **Manifest signature**: *partly shipped.* Missing: `msg` hex, a compact variant, and negative cases (trailing newline in `.sig` accepted; non-canonical `S` and a small-order key rejected).
3. **Entry hash** (not shipped): `(ct, meta)` → 128-hex value, including the empty-metadata case.
4. **Recipient resolution** (not shipped): a directory tree of recipients files → expected recipient list per entry, including a deploy-only folder, a marker followed by a comment, and CRLF line endings.
5. **Trust digest and fingerprint**. *Shipped.*
6. **Clocks** (not shipped): a `covers`/`merge` table, the three-way-merge table (today unit tests in `pazz_store_age::manifest`), and equal-clock-different-entries.
7. **Paths** (not shipped): accept and reject lists per §2.1 (and P6).
8. **Wrapped identity** (not shipped): an armored `.identity.age` with work factor 18 and a known passphrase; one with work factor 21 that must be refused before scrypt runs.
9. **Deploy token** (not shipped): token string → decoded fields; an expired one; a floor not covered by the checkout.
10. **Scenario repos** (not shipped): tarred git repos for rollback, silent deletion, injection and lookalike trust files (mirroring `tests/rollback.rs`), each with the expected verifier verdict.
