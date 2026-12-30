# Roadmap

[← Back to the README](../README.md) · [Documentation index](README.md)

## 14. Roadmap

Everything planned is done except OCSP, which was left out on purpose: revocation is by CRL ([§5.17](concepts.md#517-certificate-revocation-without-a-restart-phase-48)).

- [x] Remove the unverified hardware-key (YubiKey PIV) path, the `sentinel-hardware` crate, the PC/SC dependency and the two advisories it brought in (phase 43, [§13.2-1](security.md#132-remaining)). Hardware-protected shares would be a new design, tested on a real device from the start.
- [x] Replace the `sled` backend with `redb`, migrating existing data on the first start (phase 37).
- [x] Drop the sled migration path, and with it `sled`, `fxhash` and `instant` (phase 51; the first release, v0.1.0, was built at phase 39, so no release ever wrote sled data). A directory that still holds only a sled store is refused, not started empty.
- [x] Replace `bincode` 1.x (phase 52). No migration was needed: `sentinel-codec` writes and reads the same bytes ([§5.20](concepts.md#520-the-binary-encoding-phase-52)).
- [x] Snapshot and compaction **logic** in the Raft library, verified in the simulator (phase 20a).
- [x] Durable snapshot file and crash-safe WAL trimming in the Raft store (phase 20b, step 1).
- [x] The Raft actor driving snapshots: compaction on request, `InstallSnapshot` to far-behind followers, durable-before-reply installs (phase 20b, step 2).
- [x] Snapshots in the node: `InstallSnapshot` route and `HttpTransport` method, state machine producing and restoring images (carrying cluster-wide seals), `snapshot_threshold`, metrics (phase 20b, step 3).
- [x] A real multi-node run with the real binaries that kills nodes around a snapshot (phase 20b, step 4; [§11.5](testing.md#115-a-real-process-run-of-snapshots-phase-20b-step-4)).
- [x] The same run with the default threshold and larger state, and a node replaced after losing its disk, on one machine (phase 57, [§11.12](testing.md#1112-large-values-and-a-replaced-node-phase-57)).
- [x] The same across hosts: three EC2 instances in three availability zones, one of them destroyed and replaced (phase 57, [§11.12](testing.md#1112-large-values-and-a-replaced-node-phase-57)).
- [x] A late answer from a removed node no longer counts for the one that replaced it (phase 59, [§11.14](testing.md#1114-a-late-answer-from-a-replaced-node-phase-59)).
- [x] A node that lost its disk and is started again without being removed does not count (phase 60, [§11.15](testing.md#1115-a-node-started-again-without-its-disk-phase-60)).
- [x] A live cluster upgraded from v0.2.1 and v0.2.2 while clients write (phase 61, [§11.16](testing.md#1116-upgrading-a-live-cluster-phase-61)).
- [x] A long run that watches for growth, and only the newest audit entries kept in memory (phase 62, [§11.17](testing.md#1117-a-long-run-phase-62)).
- [x] Old audit entries are archived: compressed, still one chain, so a restart no longer takes longer as the log grows (phase 63, [§5.26](concepts.md#526-archiving-old-audit-entries-phase-63), [§11.18](testing.md#1118-archived-audit-logs-phase-63)).
- [x] The auto-seal watches from the first read after a start (phase 64, [§11.19](testing.md#1119-the-auto-seal-right-after-a-start-phase-64)).
- [ ] A read limit per client, for a thief who reads slowly or speeds up step by step ([§13.2](security.md#132-remaining), item 8).
- [ ] Moving archived audit entries to other storage: nothing is deleted, so the logs still grow, about five times more slowly.
- [x] Bind every stored value to its secret name with AES-GCM associated data (phase 31).
- [x] Shamir hardening: branch-free field arithmetic, no share at `x = 0`, zeroized coefficients (phase 32).
- [x] Bulk upgrade of legacy values: `POST /sys/rewrap` / `sentinel-cli rewrap` with a replicated compare-and-swap (phase 33).
- [x] Data-key keyring and the v3 value format; snapshots (image version 2) carry the keyring and the canary (phase 34a).
- [x] Rekey (a new root key and new shares; the keyring re-sealed) and rotate (a new keyring term) (phase 34b).
- [x] Stronger client identity: roles named by URI SAN or certificate fingerprint, CN optional (phase 35).
- [x] Linearizable reads as an option: a read index confirmed by a heartbeat round to a majority (phase 36).
- [x] Forward consistent reads and writes from a follower to the leader (phase 46, [§5.15](concepts.md#515-forwarding-to-the-leader-phase-46)); maintenance (rotate, rewrap, rekey, membership) stays leader-only.
- [x] Periodic tip anchoring: every node's audit tip is held by every node (phase 47, [§5.16](concepts.md#516-audit-tip-anchoring-phase-47)).
- [x] Anchoring outside the cluster and one merged view of every node's log: checkpoints kept elsewhere, checked by `verify --checkpoints` and `audit merge` (phase 54, [§11.9](testing.md#119-checkpoints-the-merged-view-and-idle-connections-phase-54)).
- [x] Copies of every node's audit log on the other nodes, so a lost log can be put back (phase 55, [§5.23](concepts.md#523-copies-of-every-nodes-audit-log-phase-55)).
- [x] Publishing checkpoints to a public transparency log: `audit publish`, and `audit check-published` offline or against the log (phase 58, [§5.25](concepts.md#525-checkpoints-in-a-public-transparency-log-phase-58)).
- [x] Dynamic membership in the consensus library: joint consensus, configurations in the log and in snapshots, joining nodes that wait, a leader that removes itself, simulator histories with membership changes under faults (phase 42a, [§5.6](concepts.md#56-raft-consensus)).
- [x] Dynamic membership in the node: `POST /sys/members`, `sentinel-cli members`, `join = true`, catching a new node up as a non-voting learner before it votes, peer addresses learned at run time, a real-process scenario (phase 42b, [§5.6](concepts.md#56-raft-consensus)).
- [x] Revocation without a restart: a CA-signed CRL (`sentinel-cli pki crl`), re-read while the node runs, checked on every request, never rolled back (phase 48, [§5.17](concepts.md#517-certificate-revocation-without-a-restart-phase-48)).
- [x] The cluster's CRL: pushed once (`sentinel-cli crl push`), committed through Raft, carried in snapshots, verified and enforced by every node (phase 49).
- [x] One cluster CRL per CA, told apart by key, and nodes and CLI that trust every CA in their CA file, so a running cluster can change its CA (phase 50, [§5.19](concepts.md#519-one-list-per-ca-phase-50)).
- [ ] OCSP (left out on purpose).
- [x] Auto-unseal through AWS KMS for restarts, with its threat model; any cluster-wide seal disarms it (phase 55, [§5.24](concepts.md#524-auto-unseal-through-aws-kms-phase-55)). Checked against a stand-in KMS first.
- [x] The same against real AWS KMS, on three EC2 instances in three availability zones with instance roles: 39 of 39 checks (phase 56, [§11.11](testing.md#1111-three-hosts-on-aws-and-real-kms-phase-56)). The nodes ran the archive the release workflow built for v0.2.0. Once the release was published, its provenance was verified, and its sha256 matches.
- [x] Packaged releases: a tag builds Linux, Windows and macOS binaries with checksums (phase 38).
- [x] First release, v0.1.0: built by the release workflow on its first run, checksums verified, Windows binaries pass the real-process cluster scenarios, Linux binaries checked on Ubuntu 24.04 (phase 39). The macOS archive has not been run.
- [x] Documentation split into `docs/`, with the test count kept in one place and checked by CI (phase 38).
- [x] Signed releases (Sigstore provenance attestations, no key to keep) and a production container image (phase 53, [§11.8](testing.md#118-the-production-image-and-signed-releases-phase-53)). v0.2.0 is the first signed release; its archives verify with `gh attestation verify` (checked for the Linux archive, [§11.11](testing.md#1111-three-hosts-on-aws-and-real-kms-phase-56)).
- [x] Benchmarks: `sentinel-cli bench` and `cluster-test.ps1 -Scenario bench`; results for 1 and 3 nodes in [§17](performance.md#17-performance) (phase 40).
- [x] Multi-container cluster scenarios with real network faults (`tc netem`, `iptables`), in CI as a non-blocking job; configurable Raft timing with safer defaults, and election logging (phase 41, [§11.7](testing.md#117-the-multi-container-scenarios-phase-41)).
- [x] Raft PreVote, so a node coming back from a partition does not force a new election (phase 44, [§5.6](concepts.md#56-raft-consensus)).
- [x] At most four AppendEntries in flight per peer; a held-back send goes out as soon as a slot frees, carrying everything pending (phase 44, [§5.6](concepts.md#56-raft-consensus)).
- [x] Group commit: make many proposals, applies and audit entries durable with one fsync (phase 45, [§5.14](concepts.md#514-group-commit-phase-45), [§17.6](performance.md#176-group-commit-phase-45)).

**Done in phases 12-19:** everything in [§13.1](security.md#131-resolved).
