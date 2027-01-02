# RFC-0002: Split-key content-addressed vault and two-binary topology

- **Status:** Draft (Checkpoint 2 review)
- **Draft version:** `0.2.0`
- **Crates:** `docket-vault`, `docket-gateway`, `docket-bin`, `docket-daemon`
- **License:** Apache-2.0

This draft describes the separation between archived source bytes and agent-readable data. See [architecture](../docs/architecture.md) for the current layout and [security](../SECURITY.md) for required custody and release checks.

## 1. Security goal

The read interface must have no operation that decrypts raw objects. The workstation owner must keep the raw identity and plaintext staging away from agents and storage servers. The application boundary depends on deployment. A process with the owner's filesystem access may read the key files directly.

No custom cryptography is permitted. The current [implementation](../crates/docket-vault/src/crypto.rs) uses separate `age::pq` identities and BLAKE3 content addresses.

## 2. Key separation

| Identity | Encrypted content | Required custody |
| --- | --- | --- |
| `keys/raw.agekey` | Objects for `raw/*` adapter artifacts | Trusted ingest workstation and offline recovery backup only |
| `keys/sanitized.agekey` | Sanitized events and blobs, distilled cards, the **entire** revision manifest and the optional local evidence projection | Trusted workstation and offline recovery backup. A server may receive this key for replication or read-only MCP. |

The manifest contains the mapping for **both** domains, including raw digests and source paths. Anyone with the sanitized identity and the objects can decrypt sanitized data outside the index permissions. Treat that key as sensitive. Never put private identities or credentials in an application log, manifest field or agent response.

The local read cache accepts `sanitized/` and `distilled/` plaintext only. The index and cache need separate OS protection. Keychain storage remains a proposal. Current identities are files.

## 3. Storage and reads

The [vault layout](../docs/architecture.md#vault-layout) defines the object, reference, proof and recipient metadata paths. The [case format](RFC-0001-open-trajectory-format.md) defines the logical plaintext files.

1. Address a file by the BLAKE3 digest of its plaintext within its key domain. The manifest also stores SHA-256 for file verification.
2. Compress the plaintext with Zstandard and encrypt it to the domain's recipient. Objects and refs are ciphertext. Recipient metadata and verification proofs are visible to the store.
3. Reuse an existing object only after verification. Repeating an HTTP write with different ciphertext at the same object or reference path can return a conflict. Encryption of equal plaintext does not guarantee byte-identical ciphertext.

### Reading a case

The [gateway](../crates/docket-gateway/src/gateway.rs) checks case and revision access before using the cache. It verifies the payload against the indexed digest. On a cache miss the requested view needs a single sanitized object. An outline or event page still uses the events object for that revision. Pagination bounds the response and does not imply a range read from storage.

The gateway frames agent-facing results as untrusted data. A read that passes a digest check does not by itself establish the revision's `RestoredVerified` state. The [exporter](../crates/docket-export/src/exporter.rs) separately requires verified state, timestamp and export authorization.

## 4. Verification and replication

The [primary workflow](../crates/docket-vault-raw/src/workflow.rs) checks existing objects before reuse and reads back newly uploaded objects before publishing the reference. It decrypts and checks the restored bytes against the manifest. It then writes the encrypted manifest reference, checks it on read-back and writes the proof. Only after successful verification does the workstation record `RestoredVerified`. A later `scrub` checks the stored reference and objects again.

[Secondary replication](../docs/self-hosting.md#replicate-a-revision) uses the sanitized identity to read the manifest. The copier transfers ciphertext for both domains and the encrypted reference, then checks the copy. It needs no raw identity. Only the workstation replication command advances its own index to `ReplicatedSecondary`. A server-side report leaves the workstation index unchanged.

This checks the captured artifacts. There is no CLI command to recreate an entire client database. A secondary store cannot replace recovery copies of the keys and a consistent index snapshot.

## 5. Storage interfaces

Use the [Rust traits](../crates/docket-vault/src/lib.rs) for signatures and return types.

- `SanitizedVaultReader` exposes sanitized object reads, references, metadata and backend health. It cannot fetch raw objects or write.
- `VaultBackend` extends it with writes, access to ciphertext in both domains and storage identity checks. Ciphertext access alone does not grant decryption.
- `RawKeyRing` and raw encryption and decryption live in the dedicated `docket-vault-raw` crate ([ADR-0003](../docs/adr/0003-dedicated-raw-custody-crate.md)). Only `docket-bin` depends on it; release workflows also [build each binary separately and verify symbols](../SECURITY.md#release-isolation).

## 6. Deployment and deferred work

The `docket` CLI supports local filesystem storage, a remote HTTP receiver and [configured cloud backends](../crates/docket-bin/src/backend/config.rs) for S3, WebDAV and Google Drive. The `docketd` daemon uses a filesystem primary and can copy to a distinct filesystem secondary. It can serve HTTP MCP with a sanitized key, an authorized read token and a separately supplied SQLite snapshot.

Packed revision uploads, an SFTP backend in the CLI and restic migration are draft proposals. They are unavailable as storage selections in this checkout.
