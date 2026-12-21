# Security model, limitations and findings

[← Back to the README](../README.md) · [Documentation index](README.md)

## 12. Security Model

### 12.1 What Sentinel is designed to guarantee

| Property | Mechanism |
|---|---|
| Secrets at rest are ciphertext | AES-256-GCM envelope encryption under the KEK; the Raft log and every follower's disk see only ciphertext |
| A stored value cannot be moved to another name | Associated data binds each value to its secret name (legacy values excepted, see [§5.1](concepts.md#51-envelope-encryption)) |
| The KEK never touches disk | Held in `mlock`-ed, zeroizing memory; rebuilt from shares at unseal; `init` never writes it |
| No single person can unseal | Shamir K-of-N; each holder submits only their own share |
| A wrong or partial quorum is rejected | The rebuilt key must open the provisioned canary; no trust-on-first-use by default |
| The root key can be replaced without exposing or rewriting the data | A rekey needs a quorum of the current shares and a quorum of the new ones, each checked against its canary; only the keyring is re-sealed |
| Every client is authenticated and authorized | Mandatory mTLS, then a default-deny role policy matching the Common Name, a URI SAN or the exact certificate's fingerprint; revoked certificates refused (config deny-list, a CA-signed CRL reloaded while the node runs, or the CRL the cluster holds), at the handshake and on every request |
| A node certificate cannot read secrets; an admin cannot either; a monitor cannot do anything except observe | Roles are separate by design. `/metrics` carries only numbers: no identity or secret name |
| An acknowledged write is on a majority and survives restarts | Commit-gated writes; fsync'd Raft state; whole-cluster restart tested |
| The audit trail is tamper-evident and durable | Hash chain, fsync per entry, verified at startup; a tampered log stops the node |
| No secret operation without a durable audit record | Fail-closed when the audit log cannot be written |
| An exfiltration burst seals the vault | Rolling z-score on successful reads; the triggering secret is withheld; the seal is replicated |

### 12.2 Threat model

| Threat | Mitigation |
|---|---|
| Stolen disk or backup | Only ciphertext; the KEK is not on disk. Share files are passphrase-protected |
| Write access to storage without the key (swapping values between names) | Bound values fail to decrypt under another name; turn `allow_legacy_envelopes` off once no legacy values remain |
| Rogue application with a valid certificate | Role policy limits it to its role; auto-seal on abnormal read rates |
| A second certificate issued with an existing Common Name | Name roles by `uri:` or `sha256:` and set `allow_cn_identities = false`; a fingerprint entry matches one certificate only |
| A stolen node certificate | Cannot read secrets or unseal; can still act as a Raft peer (see limits). Since phase 46 that includes handing the leader a command through `/raft/forward/propose` (deleting a value, or overwriting it with one it cannot have encrypted), which it could already do by posing as a leader with a higher term; forwarding makes it simpler, not newly possible. Revoke the serial |
| One malicious or coerced key holder | Needs K holders |
| An admin certificate used to take over the root key | A rekey also needs K current holders to submit their shares |
| Leaked shares, or a holder leaving | Rekey to a new set; the old shares no longer open anything once every node has the new canary |
| A client probing for names | 404s are not counted, cannot trigger a seal, and are not recorded as reads |
| Tampering with the audit log | Detected at startup and by `verify`. Truncation of the tail: every node's tip is anchored on every node (phase 47), so a log cut short of its anchor is reported; only entries since the last anchor (at most `audit_anchor_interval_secs`) can be cut unseen |
| A node whose disk fails | Raft actor stops (fail-stop); audit degradation refuses secret operations |
| Network eavesdropping or injection | TLS with mandatory client certificates |

### 12.3 Non-goals (today)

- **Byzantine peers.** Raft tolerates crashes, not malicious nodes. Anyone holding a `peer_cns` certificate is fully trusted by the cluster.
- **Defence against a fully compromised, *unsealed* node.** The KEK is in its memory.
- **Protection of secret *names*.** Names appear in the audit log, and in storage keys.
- **Side channels, core dumps and swap while unsealed** beyond best-effort `mlock` and source-level constant-time field arithmetic in Shamir ([§5.2](concepts.md#52-shamirs-secret-sharing)).


## 13. Known Limitations & Findings

The original list of problems in this project (functional gaps, security findings, housekeeping) was worked through in phases 12-18. Status:

### 13.1 Resolved

| Original problem | Resolution |
|---|---|
| A running node could never be unsealed | `/sys/unseal` with a node-side quorum; `unseal-file` |
| Raft did not replicate or advance `commit_index` | `next_index`/`match_index`, majority commit, apply loop |
| Writes were not gated on majority commit | Handlers propose and wait; only the apply loop writes storage |
| Raft term, vote and log were not persisted | `FileStore` WAL, fsync before replying |
| `SealCommand` was not applied cluster-wide | Replicated `Seal` command; follower anomalies forwarded to the leader |
| Dashboard routes returned 404 | Mounted and tested |
| Audit chain was in memory only; `verify` had no producer | Durable JSON-lines log; `verify` reads it |
| A reconstructed KEK was not verified | Key canary |
| No provisioning tooling | `init`, `pki ca`, `pki issue` |
| Any client certificate could call `/raft/*`; no authorization | Role-based, default-deny policy |
| `list`/`delete` worked while sealed | Refused with 503 |
| 404 reads counted toward the auto-seal rate | Only successful reads count |
| Auto-seal flagged a lone read after idle time (found later, by a flaky test) | Count floor `anomaly_min_burst` ([§5.10](concepts.md#510-rolling-z-score-anomaly-detection)) |
| Unused dependencies, 9 stray lockfiles, mixed editions, config precedence and file-name confusion | Cleaned up; edition 2024 everywhere; environment overrides the file |
| `rustfmt` was not enforced (566 diffs) | The tree is formatted and a CI job fails on any unformatted change |
| `sentinel-cli ... \| head` printed a broken-pipe panic | `outln!` ([§11.4](testing.md#114-bugs-found-by-adversarial-testing-and-real-runs) bug 10) |
| Known vulnerabilities in `rustls`, `rustls-webpki`, `webpki-roots`, `quinn-proto`, `tokio` | Updated; audited by CI from now on ([§11.4](testing.md#114-bugs-found-by-adversarial-testing-and-real-runs) bug 11) |

### 13.2 Remaining

1. **Shares are protected by passphrases only.** Each holder's share file is encrypted under a key derived from their passphrase (Argon2id + AES-256-GCM). Anyone who has both the file and the passphrase has the share; there is no hardware second factor. Until phase 43 there was a YubiKey PIV path, but it was never run on a device and was believed wrong (it asked PIV to *decrypt* with an ECC P-256 key, which PIV cards do not do; ECC keys do ECDH key agreement). It was removed with the `sentinel-hardware` crate and the PC/SC dependency rather than kept as dead, untested code. A hardware path would be a new design, built and tested against a real device.
2. **Snapshots are verified in-process and on one Linux host, not beyond.** The node trims its Raft log (`snapshot_threshold`, default 1000) and catches far-behind followers up by snapshot; this was verified in the simulator, in-process, and with three real `sentinel-node` processes over mTLS ([§11.5](testing.md#115-a-real-process-run-of-snapshots-phase-20b-step-4)), but only with a tiny threshold (10), small values, loopback networking and plain-format shares. Snapshots travel in one message, so state over 64 MiB cannot be snapshotted (chunked transfer is not built), and an upgrade needs every node on the new version ([§5.13](concepts.md#513-log-compaction-and-snapshots-library-level-not-yet-in-the-node)).
3. **Membership changes are verified on one host only.** Nodes can be added and removed while the cluster runs (joint consensus, phases 42a and 42b; [§5.6](concepts.md#56-raft-consensus)), checked in the simulator, in-process and with real processes on one Windows machine. Not run across hosts. A new node's certificate must already be accepted by the others (`peer_cns`). Since phase 44 (PreVote), a removed node that was cut off no longer costs an election when it returns.
4. **Per-node audit logs.** Each node records what it saw; they are not merged or replicated. Since phase 47 each node's tip is anchored in the cluster, so cutting a log back past its last anchor, rewriting it, or deleting it (it then starts over, which every node records) is visible. Entries written since the last anchor can still be cut unseen, and a whole cluster rewritten together is not detected.
5. **Reads are not linearizable by default.** A plain read is served from the node's own storage, so a lagging follower (or a cut-off old leader) can return an older value. `?consistent=true` or `linearizable_reads = true` fixes that at the cost of a round trip to a majority, and only on the leader (phase 36); the node does not forward a consistent read from a follower, the client has to send it to the leader.
6. **Revocation is by CRL.** Since phase 48 a node re-reads a CA-signed CRL (`crl_path`) and applies it to open connections too; it refuses a list that does not verify or that is older than the one in force. Since phase 49 an admin can push the CRL to the cluster instead (`sentinel-cli crl push`): it is committed through Raft, carried in snapshots, and every node verifies and enforces it within seconds, so no node can be missed. There is no OCSP, and a CRL is only as current as its last push, so `--days` should be short and `sentinel_crl_problem` watched. Since phase 50 the cluster holds one list per CA, told apart by key, so it can change its CA ([§5.19](concepts.md#519-one-list-per-ca-phase-50)); taking a CA in or out of `ca_cert_path` still needs a restart.
7. **CN identities are still the default.** Plain entries match the certificate's Common Name, so two certificates with the same CN are one identity to them. Since phase 35 a role can be held by a URI SAN or a fingerprint instead, and `allow_cn_identities = false` enforces that; a URI SAN, like a CN, is whatever the CA wrote, so the CA's issuance is still the root of trust. Fingerprint entries must be updated when a certificate is renewed.
8. **Auto-seal needs a warm-up and a minimum burst.** The detector needs history before it can flag anything, and a bucket needs at least `anomaly_min_burst` reads. A fast attacker on a freshly started node is not caught, and a slow read rate below the floor is never flagged. A reader with a valid certificate can also deliberately trigger a seal by reading fast: that is the defence working, but it is also a lever.
9. **Forwarded seals are best-effort.** If no leader is reachable at that moment, only the detecting node is sealed.
10. **A node holds the whole key in memory while unsealed, and briefly while a quorum assembles.** Anyone who can read that process's memory defeats the scheme.
11. **Unsealing is manual per node.** The key lives only in memory, so every restart needs a new quorum on every node.
12. **Share distribution is out of band.** `init` produces files; getting each to its holder safely is your responsibility.
13. **No dependency advisory is accepted any more** (phase 43). The two that were (`rsa`, RUSTSEC-2023-0071, and `crypto-bigint` 0.5, RUSTSEC-2026-0387) came in only through the `yubikey` crate, and left the lockfile with it; `.cargo/audit.toml` now ignores nothing, and CI fails if any crate in the workspace starts to depend on `yubikey` or PC/SC again. The warnings in item 14 remain.
14. **Unmaintained dependencies** (warnings, not vulnerabilities): none left in `sentinel-node` or `sentinel-cli`. `bincode` 1.x, which encoded everything Sentinel stores in binary, was replaced in phase 52 by `sentinel-codec`, a small crate that writes and reads exactly the same bytes, so nothing stored had to be migrated ([§5.20](concepts.md#520-the-binary-encoding-phase-52)). The `fxhash` and `instant` warnings, which came in through `sled` 0.34 (itself unmaintained), are gone since phase 51, when `sled` was removed. (`rustls-pemfile`, also unmaintained, was replaced by the PEM parser in `rustls-pki-types`, which was already a dependency.) `chrono` (RUSTSEC-2026-0543, unmaintained; it was used only for audit-log timestamps) was replaced in phase 30 by a small `Timestamp` type in `sentinel-audit` built on `time`. It prints and reads exactly the text the log has always had, so existing logs verify unchanged (checked against a log written by the chrono code, and against chrono itself on about 6.7 million instants). One more warning appeared on 2026-12-01: `rustix` (reported unsound for `xattr` calls with a zero-length buffer; it is reached only through `tempfile`, a dev-dependency, so it is in the test builds and not in `sentinel-node` or `sentinel-cli`).
15. **The daily audit can go red with no change in this repository.** On 2026-12-01 it did, on two advisories published since the last green run: `url` 2.5.8 (RUSTSEC-2026-0592, stack overflow in `Url::origin()` on nested `blob:` URLs; `url` is in both binaries through `reqwest` and `tower-http`; whether anything here calls that function with untrusted input was not established, the URLs come from configuration) and `quinn-udp` 0.5.15 (RUSTSEC-2026-0538; it is in `Cargo.lock` only because `reqwest` has an optional HTTP/3 dependency on `quinn`, and neither `sentinel-node` nor `sentinel-cli` builds it). Both were fixed by a lockfile-only update (phase 23): `url` 2.5.9, `form_urlencoded` 1.2.3 (which `url` 2.5.9 needs) and `quinn-udp` 0.5.16, nothing else; no source file changed. Checked in a Linux sandbox: `cargo audit` exits 1 on the old lockfile and 0 on the new one (the five warnings above remain), and build, all 426 tests and clippy pass. Not checked by that run: Windows and macOS builds (CI does that).
16. **Values written before phase 31 are not bound to their names.** They stay readable (and swappable by someone with storage write access) until rewritten or until `allow_legacy_envelopes` is turned off ([§5.1](concepts.md#51-envelope-encryption)). `sentinel-cli rewrap` upgrades them in bulk (phase 33). A cluster must be fully upgraded before an upgraded leader takes writes, because an older node cannot read the bound format, and before a rewrap, because an older node cannot decode the `Replace` command and keeps the old bytes (it records that in its audit log).
17. **Phase 34a changes three formats at once** (v3 values, the `SetKeyring` command, version-2 snapshot images). Every node must run phase 34a or later before any of them is written; there is no mixed-version mode. A version-1 image from an older leader is still installed.
18. **Rekey: every node must run phase 34b or later first.** An older node cannot decode `Command::Rekey`, skips it (visibly, in its audit log) and keeps the old keyring and canary. After a rekey, the nodes other than the leader are sealed and must be unsealed with the new shares, and each node's `canary_file` must point at the new `canary.bin` before its next restart. Keyring terms accumulate (32 bytes each); removing old ones is not built.
19. **The storage backend changed in phase 37, from `sled` to `redb`.** In phases 37 to 50, the first start of an upgraded node copied every key from the sled files in `storage_path` into `data.redb.migrating`, read the copy back and compared it with sled entry by entry, and only then renamed it to `data.redb` (a crash before the rename meant the next start migrated again from the untouched sled data; a mismatch stopped the node). The sled files were left in place as a backup and ignored from then on: remove them once the node is healthy. Phase 51 removed this migration and `sled` with it: the first release, v0.1.0, was built at phase 39, so no release ever wrote a sled store. A directory that holds a sled store and no `data.redb` is now refused, with a message saying to start the node once with a release from phases 37 to 50, which migrates it; it is never taken for an empty directory, which would start the node with no data (checked with a real sled store, and with one migrated by a phase 50 node and then opened by phase 51). Sled files left beside `data.redb` are still ignored. There is no way back to sled; to roll back to an older release, restore the sled files from before the upgrade, keeping the Raft directory and audit log that belong with them. `redb` is pinned to 2.6, the last series that builds with Rust 1.88; moving to `redb` 3 or later needs a newer toolchain and `redb`'s own file-format upgrade.
20. **What a release signature does and does not say** (phase 53). Release files and the container image carry a Sigstore provenance attestation: this repository's release workflow built this file from this tag. There is no signing key to steal; what must be protected instead is the repository. Whoever can push a `v*` tag, or change `release.yml` and then tag, can have their code built and signed, so a tag ruleset and branch protection (GitHub settings, not code) are part of this. The workflow uses only GitHub's own actions, pinned to commits, and no build cache, but it does trust GitHub's runners, the Rust toolchain of the day, crates.io (through `Cargo.lock`'s checksums) and the base images, which are named by tag and not by digest. The builds are not reproducible, so nobody else can confirm a binary by building it again. v0.1.0 is not signed.
21. **Connections and audit checkpoints** (phase 54). A connection has 10 seconds to complete its TLS handshake and at most 512 may be in it at once, so idle connections cannot use up the node's file descriptors; a failed accept no longer ends the node. Past 512, new clients are refused too until some finish or time out: this bounds the damage, it does not tell good clients from bad ones. Audit checkpoints (`sentinel-cli audit checkpoint`) expose a whole cluster's logs rewritten together, but only after a checkpoint and only if the file is kept where the cluster's operators cannot change it ([§5.21](concepts.md#521-audit-checkpoints-outside-the-cluster-and-one-merged-view-phase-54)).
