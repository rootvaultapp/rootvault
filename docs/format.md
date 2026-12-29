# Rootvault Format Specification (v1)

Status: first milestone, format version `1`. Implements [`design.md`](design.md); where the two differ, `design.md` states the intent and this document the bytes.

---

## 1. Encoding

* **Canonical JSON.** Every file in a vault store and every local state file is a single JSON value encoded as UTF-8 with object keys sorted by their bytes, no insignificant whitespace, no floating point numbers and integers in the range 0 to 2^53 − 1. Strings use the shortest escape form (only `"`, `\` and control characters are escaped). This is the integer-only subset of RFC 8785.
* **Strict reading.** A reader parses the bytes, re-encodes the value canonically and rejects the file unless both byte strings are identical. Unknown fields, duplicate keys and `null` values are rejected. Optional fields are omitted when absent. The one exception is unknown keys in the decrypted vault state (§7.4).
* **Binary values** are base64url without padding (RFC 4648 §5). **Hashes and identifiers** are lowercase hex.
* **Encrypted payloads** are JSON as well. After decryption the JSON value may be followed by ASCII spaces (padding); no canonical check is applied because the AEAD already authenticates the bytes.
* Every top-level object carries `"v": 1`.

## 2. Primitives and Labels

| Name | Definition |
| :--- | :--- |
| `H(x)` | BLAKE3-256 |
| `HKDF(ikm, info)` | HKDF-SHA-256 with an empty salt unless stated |
| `Seal(k, aad, m)` | `nonce ‖ XChaCha20-Poly1305(k, nonce, aad, m)` with a fresh random 24-byte nonce |
| `Argon2id(pw, salt, m, t, p)` | Argon2id v1.3, 32-byte output, `m` in KiB |
| X-Wing | draft-connolly-cfrg-xwing-kem-06; secret key = 32-byte seed, public key 1216 bytes, ciphertext 1120 bytes |
| `Sig` | composite signature: Ed25519 (RFC 8032, pure) and ML-DSA-65 (FIPS 204, hedged, context string `rootvault-block-sig`); valid only if both verify |

All HKDF `info` strings and AEAD associated data start with `rootvault-`. Integers inside binary labels are 8-byte big-endian.

## 3. Identifiers

* **Vault id:** 16 random bytes, hex.
* **Device id:** `H(key file bytes)`, hex. It commits to the device's public key.
* **Block hash, snapshot hash, request id:** `H(file bytes)`, hex. File names repeat the hash; a reader verifies it.
* **Item id, tag id:** 16 random bytes, hex.

## 4. Vault Store Layout

```text
<vault>/
  chain/<height>-<block hash>.blk
  keys/<device id>.key
  snapshots/<snapshot hash>.snap
  pending/<request id>.req
```

Files are created by writing a temporary file `.<name>.<random hex>.tmp` in the same directory and hard-linking it to its name, which never overwrites; on file systems without hard links (FAT32, exFAT) the temporary file is renamed after checking that the name is free. Leftover temporary files are ignored. Readers ignore names that do not match the patterns above. Files whose hash does not match their name, or that fail to parse or verify, are ignored and reported as tampering.

Remote stores use the same names below the locator's base path:

* **WebDAV:** collections `chain/`, `keys/`, `snapshots/`, `pending/` (created with `MKCOL`); files are created with `PUT` and `If-None-Match: *`. A `412` means the name exists; the writer then reads it and treats identical bytes as success.
* **S3:** object keys `<prefix>/chain/<name>` etc.; there are no directory objects. `PUT` sends `If-None-Match: *`; on a provider that rejects the header (`501`) the writer checks with `HEAD` first.
* **SFTP:** like a local folder: a temporary file opened with `CREAT|EXCL`, then `SSH_FXP_RENAME` to the final name (OpenSSH renames by hard link and never overwrites).

A store is recognized by a non-empty `chain/`. `init` requires the base to be empty or missing.

## 5. Device Keys

* **Device Secret** `DS`: 32 random bytes, held in the local keystore.
* **Device Seed** `DSeed`: 32 random bytes.
* `enc_seed = Seal(HKDF(DS, "rootvault-device-seed-key"), "rootvault-device-seed", DSeed)`, 72 bytes.
* X-Wing key pair from seed `HKDF(DSeed, "rootvault-xwing")`.

**Key file** `keys/<device id>.key`:

```json
{"kem":"<b64 X-Wing public key>","seed":"<b64 enc_seed>","v":1}
```

A copy of the key file is also kept locally, so a revoked device keeps its device key after its key file has been deleted from the store.

## 6. Membership Chain

### 6.1 Block Secret Derivation

```text
PRK         = HKDF-Extract(salt = "rootvault-block", ikm = Block Secret)
K_vault     = HKDF-Expand(PRK, "rootvault-vault-key")
Block Pepper= HKDF-Expand(PRK, "rootvault-block-pepper")
K_meta      = HKDF-Expand(K_vault, "rootvault-block-meta" ‖ vault id ‖ height)
```

### 6.2 Signing Key Derivation

```text
seed_N     = Argon2id(master password, kdf.salt ‖ Block Pepper_N, kdf.m, kdf.t, kdf.p)
Ed25519 sk = HKDF(seed_N, "rootvault-sign-ed25519")
ML-DSA ξ   = HKDF(seed_N, "rootvault-sign-mldsa65")
```

`kdf` is stored in block N. The salt is 16 random bytes, created at genesis and replaced on every master password change. Default parameters: `m = 1048576`, `t = 4`, `p = 1`.

### 6.3 Block File

```json
{
  "height": 1,
  "kdf": {"m": 1048576, "p": 1, "salt": "<b64>", "t": 4},
  "meta": "<b64 Seal(K_meta, 'rootvault-block-meta', meta JSON)>",
  "prev": "<hex hash of block height-1>",
  "sig": {"ed25519": "<b64>", "mldsa65": "<b64>"},
  "spk": {"ed25519": "<b64>", "mldsa65": "<b64>"},
  "v": 1,
  "vault": "<hex vault id>",
  "wraps": ["<b64 wrap>", "..."]
}
```

(Shown with whitespace for readability; stored canonically.)

* `spk` is the public signing key of **this** block. `prev` is absent in the genesis block.
* **Signature:** `sig` signs `"rootvault-block-sig" ‖ 0x00 ‖ canonical JSON of the block without "sig"`. The genesis block is signed with its own `spk`; block N > 0 is signed with the `spk` of block N − 1.
* **Wraps:** for every member device, `(ss, ct) = X-Wing.Encaps(device public key)` and
  `wrap = ct ‖ Seal(HKDF(ss, "rootvault-wrap" ‖ vault id ‖ height), "rootvault-wrap", Block Secret)`.
  Wraps carry no device id; a device finds its wrap by trial decryption. The list is sorted.
* **Meta** (encrypted):

  ```json
  {
    "author": "<device id>",
    "kind": "genesis | add | revoke | password | resolve",
    "members": [{"added": 1731150000000, "by": "<device id>", "id": "<device id>", "kem": "<b64>", "name": "Laptop"}],
    "name": "<vault name>",
    "resolves": ["<hex block hash>", "<hex block hash>"],
    "time": 1731150000000,
    "v": 1
  }
  ```

  `resolves` is present only for `kind = resolve`. Times are Unix milliseconds.

### 6.4 Verification

A device verifies forward from a trusted block (its last known block, or the block authenticated during pairing). A block at height h + 1 is valid when its hash matches its name, its `vault` and `height` are as expected, `prev` is the trusted hash and `sig` verifies under the trusted block's `spk`. Two valid blocks at the same height form a **fork**. A valid block whose wraps do not include the device means the device was **revoked**. A store whose highest valid block is below the device's last known height is a **rollback**, and so is a block above the device's height whose predecessor is missing from the store, or a snapshot bound to a block that is not in the store; a block file that does not match its name counts as missing. Blocks that fail to verify are reported as tampering, also at heights the device already knows.

A fork **branch** is the block at the fork height and the blocks that follow it, each the only valid successor of the one before, up to the branch tip. A `resolve` block anywhere on one branch that lists all fork blocks in `resolves` ends the fork; devices follow that branch up to it. Its membership is taken from the branch tips; a block on the kept branch that does not include the device (it was added on another branch and merged) is followed without its Block Secret.

## 7. Snapshots

```json
{
  "block": "<hex block hash>",
  "ct": "<b64 Seal(Snapshot Key, aad, state JSON)>",
  "height": 3,
  "nonce": "<b64 32-byte Snapshot Nonce>",
  "parents": ["<hex snapshot hash>"],
  "v": 1,
  "vault": "<hex vault id>"
}
```

* `Snapshot Key = HKDF-Expand(K_vault, "rootvault-snapshot" ‖ block hash ‖ Snapshot Nonce)` (block hash as 32 raw bytes).
* `aad` is `"rootvault-snapshot" ‖ 0x00 ‖ canonical JSON of the snapshot without ct`, so the header (including `parents`) is authenticated.
* The plaintext is padded with spaces to a multiple of 4096 bytes.
* Acceptance rules are defined in `design.md` §4.

### 7.1 Vault State (plaintext)

```json
{
  "author": "<device id>",
  "history": [{"hlc": "<hlc>", "kind": "password|passphrase|username|email|ssh", "value": "..."}],
  "history_cleared": "<hlc>",
  "hlc": "<hlc>",
  "items": {"<item id>": {"...": "..."}},
  "links": {"<link id>": "<register of link or deleted>"},
  "papers": {"<device id>": "<register of {key, protected, salt, split?, store} or deleted>"},
  "prefs": "<register of {catch_all: domain or \"\", emails: [...]}>",
  "presets": {"<preset id>": "<register of {name, spec: {password: {...}} or {passphrase: {...}}, default?: true} or deleted>"},
  "purged": {"<item id>": "<trash hlc>"},
  "seen": ["<hlc>", "..."],
  "tags": {"<tag id>": "<register of {name, color} or deleted>"},
  "templates": {"t_<hex>": "<register of {name, fields: [{key, kind, label}]} or deleted>"},
  "type_checks": {"t_<hex>": "<register of bool>"},
  "v": 1
}
```

`v` is the lowest state version a reader needs to change the state (§7.4).

* **Tags:** `color` is one of `gray red orange yellow green teal blue purple pink` or `#rrggbb`; names are at most 40 characters without commas and unique ignoring case.
* **Templates** (custom item types): field keys are the slug of the label (`_2`, `_3`, … on collisions); built-in template names cannot be reused.
* **Password checks** (`type_checks`, omitted when empty; design.md §12): `false` leaves the passwords of items of this custom item type out of the health audit; a type without an entry is checked. Readers that do not know the key keep it (§7.4) and check every type.
* **Sub-vault links** (`links`, omitted when empty; design.md §6): `{"anchor":"<hex block hash>","anchor_height":3,"device_key":"<b64 key file of the link device>","device_secret":"<b64 32 bytes>","name":"<sub-vault name>","password":"<sub-vault master password>","store":"<locator>","store_auth":{...},"vault":"<hex vault id>"}`; `store_auth` as in §8, omitted when there is none. Link ids are 32 hex characters.
* **Paper backups** (`papers`, omitted when empty; §12, design.md §16): what the device list shows about a paper backup, by the id of its device: `{"key":"sheet|separate|none","protected":true,"salt":"<hex>","split":{"need":2,"of":3},"store":"<hex>"}`. `salt` is the master password salt at that time (another one now means that the password changed), `split` is omitted for a single sheet, and `store` is `H("rootvault-paper-store" ‖ 0x00 ‖ locator ‖ 0x00 ‖ canonical JSON of the login, or nothing)`. It is display information only: the backup works without it, and an entry whose device is no longer a member is ignored.
* **Purged items** (`purged`, omitted when empty): items deleted from the trash for good, with the hlc of the `trash` register that was purged. Merge: per id the maximum; after merging, an item is dropped when it is in the trash and its `trash` hlc is at or below its `purged` entry.
* **Seen** (`seen`, omitted when empty): for each device that wrote a snapshot whose content the state includes, the highest such snapshot hlc (the state's own `hlc` is always in it), one entry per HLC node, sorted by node. Merge: per node the maximum. A snapshot written at hlc `t` is covered by a state whose `seen` holds an entry with the same node and an hlc ≥ `t`.
* **Generator presets:** a password spec holds `length`, `lower`, `upper`, `digits`, `symbols`, `min_each`, `avoid_ambiguous` and, only when used, `exact: {lower?, upper?, digits?, symbols?}` (the count of an enabled set that must appear exactly that often). `default: true` marks the preset the generator starts with; it is left out when false. Setting a default rewrites the presets whose flag changes; if two devices pick different defaults concurrently, the preset whose register is newest wins. Both fields are omitted when unused, so presets without them keep the form older builds read.
* **Generator history** (README "Generator History"): newest first, at most 50 entries, each identified by its `hlc`. "Clear history" raises `history_cleared` to a fresh hlc. Merge: `history_cleared` takes the maximum; the histories are unioned by `hlc`, entries with `hlc <= history_cleared` are dropped, the rest sorted newest first and truncated to 50.

**Hybrid Logical Clock:** string `"<wall ms, 12 hex>-<counter, 4 hex>-<first 16 hex of device id>"`. Lexicographic order is clock order and gives a total order.

**Register** (last-writer-wins with history):

```json
{"hist": [{"c": true, "hlc": "<hlc>", "val": "..."}], "hlc": "<hlc>", "val": "..."}
```

`c` (present only when true) marks a value that lost a concurrent edit. `hist` is omitted when empty and keeps the 32 newest entries.

**Item:**

```json
{
  "archived": "<register bool>",
  "autofill": "<register of {apps: [package names], match: \"domain|host|never\"}>",
  "conflict": "<hlc of the last auto-resolved conflict>",
  "conflict_ack": "<hlc up to which the user acknowledged conflicts>",
  "created": "<hlc>",
  "fields": {"<field key>": "<register of field or null-deleted>"},
  "page_rule": "<optional register of {match: \"exact|prefix|regex\", pattern: \"...\"}>",
  "tags": "<register of sorted tag id list>",
  "template": "login",
  "title": "<register string>",
  "trash": "<register of {seen: [hlc...]} or absent value>"
}
```

`autofill` (omitted until a rule is set) decides where the item is offered for autofill: `apps` are the Android package names linked to the item, sorted and unique; `match` compares the item's `url` field with the page: `domain` (default: the same registrable domain), `host` (the same host name), `never` (not offered, not even in linked apps). `page_rule` (omitted until set; an optional register, §7.2) compares the page's full address, which browsers report through the extension (design.md §15): `exact` (the same address without the fragment), `prefix` (the address starts with the pattern; a pattern without a path ends in `/`) or `regex` (the pattern matches the whole address; Rust `regex` syntax). An empty `pattern` means the item's `url` field for `exact` and `prefix`. `match: never` in `autofill` still wins. Readers that do not know `page_rule` keep it as an unknown key (§7.4) and use `autofill.match`.

A field value is `{"kind": "text|secret|url|email|totp|multiline|bool|date", "label": "...", "order": 0, "value": "..."}`. Template fields use the template's keys (e.g. `username`, `password`); custom fields use `c_` followed by the lowercased label with non-alphanumeric characters replaced by `_`. Item and tag ids must be 32 lowercase hex characters; readers reject a state that violates this.

### 7.2 Optional Register Values

Registers that can be emptied (fields, tag definitions, trash) store `{"some": <value>}` or the string `"none"` as `val`, because `null` is not allowed.

### 7.3 Merge

For two versions `a` and `b` of the same register:

1. Equal `hlc`: keep one, union the histories.
2. If `b.hlc` is `a.hlc` or appears in `a.hist`, `a` wins (and vice versa).
3. Otherwise the edits were concurrent: the larger `hlc` wins, the loser enters the history with `c = true`, and the item's `conflict` is raised to the winner's `hlc`.

Histories are unioned by `hlc` (marks are OR-ed), sorted newest first and truncated to 32 entries. Items are merged register by register; `conflict` and `conflict_ack` take the maximum. An item is in the trash when `trash` holds a value and every current register `hlc` of the item appears in `trash.seen`; an edit that the deleting device had not seen restores it. The state's `v` takes the maximum.

### 7.4 Compatibility

Readers of different versions share one vault (design.md §4 "Format compatibility").

* **Unknown keys are kept** in the vault state object and in item objects, and nowhere else: every other object of the state, and every file outside the encrypted state, stays strict. A kept value must still follow §1 (no `null`, integers only); the state is rejected otherwise.
* **Merging an unknown key:** present on one side only, it is kept. On both sides with different values: two registers (objects with `hlc` and `val`, optionally `hist`) merge as registers (§7.3, including the item's `conflict`); two other objects merge key by key with these rules; anything else keeps the value with the larger canonical encoding (bytewise). Registers under unknown item keys count as content registers of the item for the trash rule (`trash.seen`).
* **Rule for writers.** A new feature adds a new key whose value is a register, or an object of registers by id. It never removes a key (a deletion is a register value) and never changes the shape of an existing value. A change that an older reader cannot keep correctly through these rules raises `v`.
* **State version.** This document describes `v = 1`. A reader that supports versions up to `n` reads a state with `v > n` when it still fits its types, shows it, and treats the vault as read-only ("update Rootvault"): it writes no snapshot, merges nothing into the store and runs no garbage collection. A state that does not fit its types is neither accepted nor reported as tampering; the reader keeps its last content, raises its own `v` to the one it saw (so it stays read-only) and tries again on the next sync.

## 8. Local State

Located in `$ROOTVAULT_HOME`, else `$XDG_DATA_HOME/rootvault`.

* `keystore.json` (file backend):

  ```json
  {"box":"<b64 Seal(K_unlock, 'rootvault-keystore', contents)>","kdf":{"m":262144,"p":1,"salt":"<b64>","t":3},"slot":"<b64 4096 bytes>","v":1}
  ```

  `K_unlock = Argon2id(unlock secret, salt, m, t, p)`. The contents (padded to 4096 bytes) map local vault ids to `{device secret, cache key}`. The file is rewritten on every launch with unchanged slot bytes.

  **TPM-bound keystore:** the file additionally holds `"tpm":{"private":"<b64 TPM2B_PRIVATE buffer>","public":"<b64 marshalled TPMT_PUBLIC>"}`, a sealed data object (KEYEDHASH, SHA-256 name, `fixedTPM`, `fixedParent`, `userWithAuth`, no `noDA`) holding a random 32-byte `S_tpm`, created under the owner-hierarchy primary key with the fixed template ECC NIST P-256, restricted decryption, AES-128-CFB, SHA-256 name, empty unique field. Then

  ```text
  K_pin    = Argon2id(unlock secret, salt, m, t, p)
  authValue = HKDF(K_pin, "rootvault-tpm-auth")
  S_tpm    = TPM2_Unseal(object, authValue)
  K_unlock = HKDF(K_pin || S_tpm, "rootvault-keystore-tpm")
  ```

  **Android:** the `tpm` field holds the object of the Android Keystore sealer instead (design.md §14): `private` = 12-byte GCM nonce ‖ AES-256-GCM(Keystore key, `S_tpm`, aad = SHA-256(authValue)), `public` = the UTF-8 key alias (`rootvault-sealer-v1`). The derivation of `K_unlock` is the same.

  **Windows:** the `tpm` field holds a key of the Platform Crypto Provider (design.md §7): `public` = the exported key (`BCRYPT_OPAQUE_KEY_BLOB`, starts with `PCPM`; private part included, wrapped for this TPM), an RSA-2048 decryption key with `authValue` as its `PCP_USAGEAUTH`; `private` = RSA-OAEP(that key, `S_tpm`, SHA-256, no label), 256 bytes. The derivation of `K_unlock` is the same. A field made on another system is refused as an unexpected object.

  Changing the unlock secret seals a fresh `S_tpm`. Releasing the binding removes the `tpm` field (`K_unlock = K_pin` again).

  **Master password as unlock secret:** the keystore entry `unlock:master` holds `pending` (setup chose the master password; the next vault created or joined on this device gets linked) or `<local vault id>:<hex KDF salt of the latest block>`. The salt changes exactly when the master password changes, so a link whose salt differs from the vault's latest block means the master password was changed on another device and this device still unlocks with the old one. A master password change on this device rekeys the keystore with the new password and updates the salt. Without the entry the unlock secret is separate.

  **Last vault:** the entry `last:vault` holds the local vault id of the vault an app opened last. After unlocking, the apps open it again when the device holds several vaults. Removing that vault (also for Travel Mode) removes the entry.
* `windows-hello.json` (Windows app, only while Windows Hello unlocks it): `{"key":"<b64, 256 bytes>","keystore":"<hex>","v":1}`. `key` = RSA PKCS #1 v1.5 encryption of `K_pin` for the Windows Hello key `<user's SID>//Rootvault-<id>//unlock`, where `<id>` is the first 16 hex digits of the BLAKE3 hash of the home directory's absolute path in capitals. `keystore` = BLAKE3 of the salt in `keystore.json`: when it differs, the file belongs to an earlier unlock secret or TPM binding and is deleted.
* `settings.json`: answers to one-time questions plus a hint for the unlock prompt, `{"tpm_bind_asked":true,"tpm_group_asked":true,"unlock_is_master":true,"v":1}`; `false` values are omitted. `unlock_is_master` only changes the prompt label ("Master password" instead of "Unlock secret"); the keystore entry is authoritative.
* **Store locator** (the `store` field):

  | Locator | Store |
  | :--- | :--- |
  | `/absolute/path` | local folder (`file:///…` is accepted on input and stored as the path) |
  | `https://host[:port]/path`, `http://` only for loopback hosts | WebDAV collection |
  | `s3://bucket[/prefix][?endpoint=<url>&region=<r>&style=path\|virtual]` | S3-compatible bucket; default endpoint `https://s3.<region>.amazonaws.com`, region `us-east-1`, style `virtual` for AWS and `path` with a custom endpoint |
  | `sftp://[user@]host[:port]/path` | SFTP folder; a path starting with `/~/` is relative to the home directory |
  | `content://…` | A folder the platform opens for the app (an Android Storage Access Framework tree URI, kept verbatim). Only apps that install a platform folder backend can open it; others report that they cannot. |

  An empty `store` means a file-based join that has no store yet.
* **Store credentials** (`store_auth`): `{"basic":{"password":"<s>","user":"<s>"}}` for WebDAV, `{"s3":{"access_key":"<s>","secret_key":"<s>"}}` (optionally `"session_token"`) for S3, `{"ssh":{"host_key":"<OpenSSH public key line>","password":"<s>"}}` for SFTP with a password over the built-in SSH client (design.md §10; the user is in the address, the host key is the pinned one). SFTP over the system's `ssh` has none.
* **Re-entry slot:** 4096 random bytes at first launch. Filled (Travel Mode):

  ```text
  slot  = salt (16) ‖ Seal(K, "rootvault-travel-slot", plaintext padded with spaces to 4040 bytes)
  K     = Argon2id(master password, salt, m = 1048576, t = 4, p = 1)
  plaintext = {"block":"<hex>","device":"<hex device id>","ds":"<b64 device secret>","heads":[{"hlc":"<hlc>","id":"<hex snapshot>"}],"height":7,"v":1,"vault":"<hex vault id>"}
  ```

  At most 16 heads (the newest). A slot that does not open under the given password counts as empty. After a successful return it is refilled with random bytes.
* `vaults/<local id>.box`: `Seal(cache key, 'rootvault-local-vault', state)` holding the store locator (`store`) and its credentials (`store_auth`, omitted when there are none), vault id and name, device id and key file, known blocks with their Block Secrets, accepted snapshots with their parents (and, from 2026-11-15, the writer's `hlc` and the snapshot's `seen` list), last seen heads, own snapshots, the HLC, the cached merged state, alerts and notifications. `"unsynced":true` (omitted when false) marks a cache with edits that have not reached the store yet; `gc_at` (Unix ms, omitted when 0) is the last garbage collection of this device; `head_hlcs` (omitted when empty) holds the hlcs of heads restored from the Travel Mode slot until the first sync has checked them. `wifi` (omitted while unused) holds this device's Wi-Fi sync for the vault (design.md §9): `{"export":true,"ignored":["<system id>"],"import":true,"links":{"<item id>":{"id":"<NetworkManager UUID>","rev":"<hlc>","sys":"<hex BLAKE3 digest>"}},"phone":{…},"skipped":["<item id>"]}`; `false` values, empty lists and an empty `phone` are omitted. `sys` is the digest of the system network as last synced: `BLAKE3("rootvault-wifi-v1" ‖ for each of name, SSID, security label, password, hidden byte: u64 LE length ‖ bytes)`. `phone` (Android only) is `{"asked":{"<item id>":"<digest>"},"saved":{"<item id>":"<digest>"},"saved_ssids":["<SSID>"],"suggest_off":true,"suggested":[["<SSID>","<security label>"]]}`, with the same omissions; its digests are computed like `sys` with an empty name.

## 9. Pairing

**Request** (`pending/<request id>.req`, or `rootvault-new-device.txt` without `block`):

```json
{"block":"<hex latest block hash>","kdf":{"m":65536,"p":1,"salt":"<b64 16 bytes>","t":3},"key":"<b64 key file bytes>","name":"Laptop","v":1}
```

**Verification code:** `code = Argon2id(H(request bytes), salt, m, t, p)`. The first 16 bytes, read as a big-endian integer, give nine base-200 digits that select emojis from the fixed palette (row by row). The last 16 bytes give fifteen base-26 digits shown as `ABCDE-FGHIJ-KLMNO`.

**Vault Store as a Server:** the new device writes the request and shows the code. The old device shows the same code, asks for confirmation and the master password, writes `keys/<device id>.key`, the new block and a re-keyed snapshot, and deletes the request. The new device waits for a valid block extending `block` that contains its wrap.

**File-based:** `rootvault-signin.txt` is

```json
{"ct":"<b64 X-Wing ct ‖ Seal(HKDF(ss, 'rootvault-signin'), 'rootvault-signin', payload)>","v":1}
```

with payload `{"blocks":["<b64 previous block>","<b64 new block>"],"store":"<store locator>","v":1,"vault":"<hex>"}`. The locator never carries credentials. Both devices then show a second code `Argon2id(new block hash ‖ H(request bytes), salt, m, t, p)`, which the user compares before the new device accepts.

**2-way QR codes:** both codes are animated: the payload is split into parts of at most 480 bytes, each shown as one QR code with the text `RV1:<index>:<count>:<id>:<base64url part>`, where `id` is the hex of the first 6 bytes of `H(payload)`. The scanner collects the parts in any order, at most 256 of them, and checks `id` against the joined payload. The first code carries the request bytes (as in `rootvault-new-device.txt`). The old device approves it with the master password, writes the key file and the new block like the other flows, and shows the second code:

```
X-Wing ct ‖ Seal(HKDF(ss, 'rootvault-qr-signin'), 'rootvault-qr-signin', payload)
```

with payload `{"auth":<store credentials, optional>,"block":"<hex new block hash>","height":<new block height>,"prev":"<hex previous block hash>","store":"<store locator>","v":1,"vault":"<hex>"}`. The new device reads both blocks from that store (or from one the user picks, for a folder, whose path belongs to the other device) and checks them as for a sign-in file. The camera is the trusted channel both ways, so no emoji code is compared. Unlike the sign-in file, this payload carries the store credentials, so the new device needs nothing typed; it is shown only on the old device's screen.

## 10. Limits

Readers enforce these bounds on untrusted input:

| Input | Limit |
| :--- | :--- |
| Any file read from the store | 64 MiB |
| Argon2id parameters in blocks, local files and paper backups | `m` ≤ 4 GiB, `t` ≤ 64, `1 ≤ p ≤ 16` |
| Argon2id parameters in pairing requests (unauthenticated) | `m` ≤ 256 MiB, `t` ≤ 10, `p` ≤ 4, 16-byte salt |
| Device and vault names | 1 to 64 bytes |
| HLC adopted from other devices | at most 24 hours ahead of the local clock |
| `history_cleared` and `purged` entries in another device's state | dropped when more than 24 hours ahead of the local clock, before merging |

## 11. Item-Type Files

Item types are shared as plain, unencrypted JSON (UTF-8, a leading BOM is ignored), suggested file name `<name>.rootvault-type.json`. The file holds only names, field labels, kinds and the password-check setting; no items, values, ids or field keys:

```json
{
  "format": "rootvault-item-types",
  "v": 1,
  "types": [
    {
      "name": "Wi-Fi",
      "fields": [
        { "label": "Network", "kind": "text" },
        { "label": "Password", "kind": "secret" }
      ]
    }
  ]
}
```

* `kind` is one of the field kinds of §7.1. Unknown keys, unknown kinds, another `format` or a `v` above the reader's version are rejected.
* A type may hold `"check_passwords": false` (§7.1 Password checks). It is left out when the passwords are checked, so readers from before 2026-12-19 reject only files that use it. The types of a Rootvault JSON export hold the same optional key.
* Readers also accept a single type object (`{"name": …, "fields": […]}`) as the whole file, for files written by hand.
* Import adds each type as a custom template (§7.1, keys derived from the labels). A type whose name matches an existing one (built-in or custom, case-insensitive) with the same labels and kinds in the same order is skipped; a different type with a taken name is added as `Name (2)`, `Name (3)`, … (shortened to fit the 64-character name limit). The same validation as for templates created in the apps applies; one invalid type fails the whole import and changes nothing.

## 12. Paper Backups

A paper backup (design.md §16) is a member of the chain whose key file is in the vault store like any other. The sheet carries its Device Secret twice: in a QR code and, without the store's address, in a code to type.

### 12.1 Characters

* **Base32** is Crockford's: the digits are `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, most significant bit first, without padding; unused trailing bits are zero and are rejected otherwise. Readers ignore case, whitespace, `-`, `–`, `—`, `.`, `_` and `·`, and read `O` as `0`, `I` and `L` as `1` and `U` as `V`.
* **Check character.** Digits are elements of GF(32) = GF(2)[x] / (x^5 + x^2 + 1), bit *i* being the coefficient of x^i. Starting with `c = s`, each digit `d` sets `c = c·x + d`; the check digit is `c·x`. `s` is given below. It detects every single wrong character and every swap of two different characters in a line.
* **Line of the typed code:** 15 bytes as 24 digits and the check digit with `s` = number of the line within its block, starting at 1. Printed as five groups of five.
* **One-time key:** 19 random digits (95 bits) and the check digit with `s = 0`, printed as `XXXX-XXXX-XXXX-XXXX-XXXX`. Its value in §12.2 is the 20 characters in uppercase, without separators.

### 12.2 Header and Keys

`head` is 20 bytes: `type ‖ flags ‖ log2(m) ‖ t ‖ salt`, with `type = 1`, a random 16-byte `salt`, the Argon2id memory `m` in KiB and passes `t`. Flags: 1 = protected with the master password, 2 = with a one-time key, 4 = split. Readers reject other types and flags.

```
base     = Argon2id(one-time key ‖ master password, salt, m, t, 1)
base     = HKDF-Extract(salt, "rootvault-paper-open")     if flags 1 and 2 are both unset (m and t bytes are 0)
ikm      = base                                           or base ‖ share secret (32 bytes) if flag 4 is set
qr key   = HKDF(ikm, "rootvault-paper-qr")
text key = HKDF(ikm, "rootvault-paper-text")
```

A part that its flag leaves out is empty. The master password is the one valid when the sheet was made. The associated data is the HKDF label, a zero byte and `head`.

### 12.3 QR Code and Typed Code

**QR code:** the text `RVP1:<base32 of head ‖ Seal(qr key, aad, contents)>`, for a split backup followed by `:<base32 of the share block>`. All characters are in the alphanumeric mode of QR codes. `contents` is canonical JSON:

```json
{"anchor":"<hex block hash>","auth":{"...":"..."},"ds":"<b64 32 bytes>","height":3,"seed":"<b64 encrypted device seed>","store":"<locator>","v":1,"vault":"<hex vault id>"}
```

`anchor` and `height` name the block that added the backup, `ds` is its Device Secret, `seed` the encrypted device seed of its key file (§5). `auth` is the store login as in §8, omitted when there is none or when the code would get too long with it.

**Typed code:** one block of 90 bytes in 6 lines:

```
head ‖ XChaCha20-Poly1305(text key, nonce = 0, aad, Device Secret (32) ‖ first 22 bytes of the anchor hash)
```

The nonce is constant because the text key, which depends on the random salt, encrypts only this one message. The reader finds the anchor block by the start of its hash and the key file by trying the Device Secret.

**PDF:** Rootvault writes the text of every QR code into the PDF as a comment line starting with `%RVP1:` as well, so that its own files can be read without rendering them. Printing or converting the file may drop these lines.

### 12.4 Split Backups

The share secret is 32 random bytes, split with Shamir's scheme over GF(2^8) with the polynomial x^8 + x^4 + x^3 + x + 1. Every byte has its own random polynomial of degree `need − 1` with the secret byte at x = 0. Sheet number `x` (1 to `of`) gets the values at `x`. The QR code's first part and the first 6 typed lines are the same on all sheets of a set.

**Share block**, 45 bytes, in the QR code and as 3 more typed lines (printed as lines 7 to 9, counted from 1 again for the check character):

```
type = 2 ‖ need ‖ of ‖ x ‖ set id (8) ‖ share (32) ‖ 0x00
```

The set id is the first 8 bytes of `H("rootvault-paper-set" ‖ salt)`. It tells sheets of different sets apart. Readers require 2 ≤ `need` ≤ `of` and 1 ≤ `x` ≤ `of`. From the second sheet on, the share block is enough. A wrong share is not recognized by itself; the decryption then fails.
