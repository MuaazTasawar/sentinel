<div align="center">

# 🛡️ SENTINEL

### A zero-trust, quorum-unsealed, distributed secrets vault — written in Rust

Envelope encryption · Shamir quorum unsealing · hand-rolled replicated Raft · mutual TLS + roles ·
durable hash-chained audit log · statistical auto-seal · deterministic simulation testing

![Rust](https://img.shields.io/badge/Rust-2024%20edition-DEA584?logo=rust&logoColor=white)
![Tokio](https://img.shields.io/badge/async-Tokio-1f6feb)
![Axum](https://img.shields.io/badge/HTTP-Axum%200.8-5b21b6)
![TLS](https://img.shields.io/badge/TLS-rustls%20mTLS-2ea043)
![Crypto](https://img.shields.io/badge/AEAD-AES--256--GCM-0f766e)
[![CI](https://github.com/MuaazTasawar/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/MuaazTasawar/sentinel/actions/workflows/ci.yml)
![Crates](https://img.shields.io/badge/workspace-9%20crates-orange)
![License](https://img.shields.io/badge/license-MIT-blue)

</div>

---

## Documentation

| Read this | For |
|---|---|
| [Getting started](docs/getting-started.md) | Build, provision a vault, run one node or a 3-node cluster, health checks |
| [Architecture](docs/architecture.md) | Components, network surface, node lifecycle, request lifecycles, Raft roles |
| [Concept guide](docs/concepts.md) | Envelope encryption, Shamir, Raft, mTLS, the audit chain, anomaly detection, snapshots |
| [HTTP API](docs/api.md) | Routes, roles, the error model, examples |
| [CLI](docs/cli.md) | Every `sentinel-cli` command |
| [Configuration](docs/configuration.md) | Every `.env.toml` setting |
| [Crates and layout](docs/crates.md) | What each crate does, key dependencies, the source tree |
| [Testing](docs/testing.md) | Test inventory and counts, the simulator, real-process runs, bugs found |
| [Security](docs/security.md) | Guarantees, threat model, non-goals, known limitations and findings |
| [Performance](docs/performance.md) | Benchmarking with `sentinel-cli bench`, measured throughput and latency on 1 and 3 nodes |
| [Roadmap](docs/roadmap.md) | What is done and what is next |

Section numbers (§5.1, §13.2, ...) are kept across the files, so a reference such as §11.6 still points at one place.

---

## Overview

### The problem

Small engineering teams routinely keep database passwords and API keys in `.env` files, chat messages, or plaintext config — not out of carelessness, but because the "right" tools (HashiCorp Vault, AWS Secrets Manager) carry real operational weight. Leaked credentials remain a leading cause of breaches precisely because the correct path feels too heavy for a small team's risk profile.

### What Sentinel is

Sentinel is an attempt at a middle ground: a **single static Rust binary** with no JVM and no runtime dependencies, designed around the properties that actually matter:

| Principle | How Sentinel approaches it |
|---|---|
| **Secrets are never stored in plaintext** | Every value is envelope-encrypted (AES-256-GCM, fresh DEK per secret) before it touches storage; the storage trait only ever sees ciphertext. |
| **Unsealing needs a quorum of key holders** | The master key (KEK) is split with Shamir's Secret Sharing; each share is protected by its holder's passphrase (Argon2id + AES-256-GCM) and decrypted only on the holder's machine. No single person can unseal, and a wrong or partial quorum is rejected by a key canary. |
| **Every connection is mutually authenticated and authorized** | One mTLS listener serves clients *and* cluster peers; there is no plaintext port anywhere in the code. A default-deny role policy then decides what each certificate identity may do. |
| **History can't be silently edited** | Every operation is appended to a SHA-256 hash chain, attributed to the caller's certificate CN, written durably, and verified at startup. |
| **Attacks trigger lockdown, not just alerts** | A rolling z-score detector watches read rate and clears the in-memory KEK the moment access looks like exfiltration. |
| **Writes are only acknowledged once a majority holds them** | Raft is hand-written, persists its state before replying, and a deterministic simulator drives the *same* `RaftState` type through partitions, crashes, message loss, duplication and reordering while checking its safety properties. |

It is also a **learning artifact**: the code is heavily commented with the *why* behind each decision, and the [documentation](docs/README.md) explains every primitive and concept used.

---

---

## Project Status — What Works Today

Everything below is implemented, tested, and — for the cluster behaviour — exercised against real `sentinel-node` binaries over real mTLS. Every test passes and clippy reports no warnings, on Linux and Windows in CI and on the author's Windows machine; the number of tests per crate is in [docs/testing.md](docs/testing.md#tests-by-crate), the one place it is kept (CI checks it).

| Layer | Status | Evidence |
|---|:-:|---|
| Envelope encryption, Shamir (GF(256)), HKDF/Argon2id, `mlock` + zeroize | ✅ | 25 unit + 7 property tests |
| Key canary: a reconstructed key is *verified* before it is accepted | ✅ | 5 canary tests + unseal handler tests |
| **Stored values bound to their secret name** (AES-GCM associated data on the DEK wrap and the data; a ciphertext copied to another name does not decrypt) | ✅ | 4 envelope tests, 1 property test, 10 codec tests, 4 handler tests including the copy attack; legacy values still readable, counted and audited, and upgraded in bulk by `POST /sys/rewrap` / `sentinel-cli rewrap` (phase 33) through a replicated compare-and-swap; 5 handler, 2 state-machine, 1 route and 4 CLI tests ([§5.1](docs/concepts.md#51-envelope-encryption)) |
| Raft elections, **log replication, majority commit, apply loop**; opt-in **linearizable reads** by read index (phase 36) | ✅ | 74 consensus tests incl. real multi-node clusters over a cuttable network |
| **Durable Raft state** (term, vote, log; CRC-checked WAL, fsync before replying) | ✅ | Restart-the-whole-cluster test; disk-failure test; torn-tail recovery tests |
| **Writes gated on majority commit**; storage changed only by the apply loop | ✅ | A leader without a majority returns 504 and writes nothing (tested) |
| **Cluster-wide seal** (`Seal` command applied on every node) | ✅ | 3-node test; follower-detected anomalies are forwarded to the leader |
| mTLS listener with mandatory client certificates | ✅ | Real handshakes; no cert / untrusted CA rejected |
| **Role-based authorization** (peer / admin / writer / reader / monitor, default-deny) | ✅ | Policy and router tests; real-cluster run with an intruder certificate |
| **Health, readiness and metrics** for monitoring (`/healthz`, `/readyz`, `/metrics`) behind their own `monitor` role | ✅ | 15 tests, 8 mutation checks, and a real run with real certificates; **not yet tried with an actual Prometheus** |
| **Certificate revocation**: serial deny-list, a CA-signed CRL (`sentinel-cli pki crl`) that every node reloads without a restart (phase 48), and a CRL pushed once to the cluster (`sentinel-cli crl push`), committed through Raft and enforced by every node (phase 49), one list per CA so the CA can be changed (phase 50) | ✅ | Revoked client cannot connect; its open connections are refused on the next request; an older list is refused (11 + 3 tests, real runs) ([§5.17](docs/concepts.md#517-certificate-revocation-without-a-restart-phase-48), [§5.18](docs/concepts.md#518-the-clusters-revocation-list-phase-49), [§5.19](docs/concepts.md#519-one-list-per-ca-phase-50)) |
| Quorum unseal of a **running node** (`/sys/unseal`, node-side quorum) | ✅ | Handler tests; real 3-node unseal with passphrase-protected shares |
| **Provisioning**: `sentinel-cli init`, `pki ca`, `pki issue` | ✅ | 14 CLI tests; whole vault provisioned with no `openssl` |
| **Durable, verified audit log** + `sentinel-cli verify` (`--expect-tip`), tips anchored across the cluster (phase 47) | ✅ | 19 audit + 8 verify tests; tamper / truncate / torn-tail on real files |
| Audit failure is **fail-closed** (secret operations refused if the log can't be written) | ✅ | Handler test with a failing sink |
| Rolling z-score anomaly detector (counts **successful reads only**) | ✅ | 18 detector tests, the 404-flood test and a lone-read-after-idle regression test |
| Web dashboard (`/`, `/api/status`) | ✅ | Router tests; served over mTLS |
| Deterministic simulator: **replication, crashes, loss, duplication** + 4 safety checkers | ✅ | 31 sim tests incl. 200 random fault schedules |
| CI on **Linux and Windows**, with a **rustfmt gate**, clippy `-D warnings` and an **MSRV (1.88) gate** | ✅ | `.github/workflows/ci.yml` |
| **Dependency audit** (RustSec) on every lockfile change and daily | ✅ | `.github/workflows/audit.yml`; accepted advisories are listed with reasons in `.cargo/audit.toml` |
| CLI survives a closed pipe (`sentinel-cli ... \| head`) with unchanged exit codes | ✅ | Unit tests + an integration test that runs the real binary with a reader-less stdout |
| **Hardware-key (YubiKey PIV) shares** | ❌ **Removed in phase 43** | The code was never run on a device and was believed wrong for ECC keys; shares are passphrase-protected ([§13](docs/security.md#13-known-limitations--findings)) |
| **Raft log compaction and snapshots, library level** (log base offset, local compaction, `InstallSnapshot` decisions, crash-safe reconciliation of a log with its snapshot) | ✅ in `sentinel-consensus`, **not yet in the node** | 35 new unit tests; 6 simulator scenarios and 200 random fault schedules with crashes mid-compaction and mid-install; 12 mutation checks ([§11.2](docs/testing.md#112-the-simulator)) |
| **Durable snapshots and WAL trimming in the Raft store** (snapshot file, atomic trimmed WAL, crash-safe load) | ✅ in `sentinel-consensus` (`FileStore`, `MemoryStore`) | 18 new unit tests including a restart from every crash point of a compaction; 25 mutation checks ([§11.2](docs/testing.md#112-the-simulator)) |
| **The Raft actor driving snapshots** (compaction on request, `InstallSnapshot` to far-behind followers, durable-before-reply installs, redelivery after a restart) | ✅ in `sentinel-consensus`, **not yet used by the node** | 16 new actor tests including a 3-node catch-up; 33 mutation checks ([§11.2](docs/testing.md#112-the-simulator)) |
| **Snapshots in the running node** (the state machine takes and restores images, the `InstallSnapshot` HTTP route and `HttpTransport` method, `snapshot_threshold`, metrics) | ✅ in `sentinel-node`, verified in-process **and** on real processes over mTLS (Linux, [§11.5](docs/testing.md#115-a-real-process-run-of-snapshots-phase-20b-step-4); Windows, [§11.6](docs/testing.md#116-the-real-process-scenarios-as-a-script-phase-21a); one host each) | 24 new node tests including a 3-node catch-up that also carries a missed cluster-wide seal; 28 mutation checks ([§11.2](docs/testing.md#112-the-simulator)); a real 3-node run with kills, pauses and a cold restart ([§11.5](docs/testing.md#115-a-real-process-run-of-snapshots-phase-20b-step-4)), and the same scenarios as a script on Linux and on Windows ([§11.6](docs/testing.md#116-the-real-process-scenarios-as-a-script-phase-21a)). Since phase 57 also with the default threshold and 28 MB of secrets ([§11.12](docs/testing.md#1112-large-values-and-a-replaced-node-phase-57)). Sent once between AWS hosts, to a replaced instance |
| **Dynamic membership** by joint consensus (add and remove voters, the leader included; configurations in the log and in snapshots) | ✅ in `sentinel-consensus` and in the node (`POST /sys/members`, `sentinel-cli members`, `join = true`; a new node is caught up as a non-voting learner before it votes) | Unit and actor tests; 3 simulator scenarios and 100 random histories with membership changes under faults ([§5.6](docs/concepts.md#56-raft-consensus)); route tests; real-process scenarios that add a fourth node and remove the leader ([§11.6](docs/testing.md#116-the-real-process-scenarios-as-a-script-phase-21a)), and that replace a node whose disk was lost ([§11.12](docs/testing.md#1112-large-values-and-a-replaced-node-phase-57)). On AWS, one node of three replaced, once |
| **PreVote** and **at most four AppendEntries in flight per peer** (a node back from a partition does not force an election; a slow peer does not collect a pile of requests) | ✅ in `sentinel-consensus`, so in the node too | 3 unit, 2 actor and 2 simulator tests, the simulator one with a control run that shows the disruption without PreVote; 5 mutation checks ([§5.6](docs/concepts.md#56-raft-consensus), [§11.7](docs/testing.md#117-the-multi-container-scenarios-phase-41)) |
| **Group commit**: proposals, applied entries and audit records that arrive together share one fsync; an entry and its applied-index checkpoint are one storage transaction | ✅ in the node | 3-node writes with 8 clients went from 50 to 153 per second on one laptop; 8 tests and 6 mutation checks ([§5.14](docs/concepts.md#514-group-commit-phase-45), [§17.6](docs/performance.md#176-group-commit-phase-45)) |
| **Followers forward writes and consistent reads** to the leader: the follower authorizes, encrypts and audits, and hands the leader only the Raft step (an encoded command, or a read-index request) | ✅ in the node | 8 tests, 7 mutation checks, and a real three-process run writing through a follower ([§5.15](docs/concepts.md#515-forwarding-to-the-leader-phase-46)) |
| **Audit tip anchoring**: every node's audit tip is held by every node, so a log cut short (or rewritten, or deleted) shows up in `/readyz`, a metric and `GET /sys/audit-anchors` | ✅ in the node | 5 tests, 8 mutation checks, and a real run that cuts a stopped node's log and sees it reported ([§5.16](docs/concepts.md#516-audit-tip-anchoring-phase-47)) |
| **One binary encoding written in-house** (`sentinel-codec`, phase 52): byte for byte the format `bincode` 1.x wrote, so nothing stored had to be migrated and a cluster can be upgraded one node at a time; `bincode`, unmaintained, is no longer a dependency | ✅ | 7 codec tests, 13 mutation checks caught; identical to `bincode` 1.3.3 on 160,000 random values; a rolling upgrade from phase 51 on real data (966 secrets, mixed cluster, cold restart) |
| **Signed releases and a production container image** (phase 53): Sigstore provenance for every release file and the image, no signing key to keep; the image holds only the two binaries, is not root and runs on a read-only filesystem | ✅ image; ✅ signing, first in v0.2.0 (the Linux archive verified with `gh attestation verify`) | 14 image checks in CI, shown to fail on a wrong image; verification command checked against another signed project |
| **Audit checkpoints outside the cluster, one merged audit view, bounded handshakes** (phase 54): checkpoints catch every node's log rewritten together; a connection that never finishes its handshake is closed after 10 s, and a failed accept no longer stops the node | ✅ | 9 tests, 11 of 11 mutation checks, 17 real-process checks |
| **Checkpoints in a public transparency log** (phase 58): the newest checkpoint's hash goes into Sigstore's Rekor, signed; a checkpoint file cut back or replaced later no longer matches, checked offline from receipts or by asking the log ([§5.25](docs/concepts.md#525-checkpoints-in-a-public-transparency-log-phase-58)) | ✅ in `sentinel-cli`. Published to the real log once, as a test | 15 tests, one on a real Rekor entry; 21 of 21 mutation checks ([§11.13](docs/testing.md#1113-checkpoints-in-a-public-transparency-log-phase-58)) |
| **Copies of every node's audit log, and auto-unseal through AWS KMS** (phase 55): a node's lost audit log can be put back from another node's copy, and a log cut or rewritten is reported by the nodes holding copies; once an admin arms it, a restarted node unseals itself through KMS, until any cluster-wide seal disarms it | ✅ against a stand-in KMS, and against real AWS KMS on three EC2 instances in three availability zones (phase 56, [§11.11](docs/testing.md#1111-three-hosts-on-aws-and-real-kms-phase-56)) | 21 tests, 16 of 16 mutation checks, 21 real-process checks, 39 of 39 checks on AWS |

> **Bottom line:** you can provision a vault, run a 3-node mTLS cluster, unseal every node with a quorum of passphrase-protected shares, write secrets that are only acknowledged once a majority holds them, kill every node with `kill -9`, restart, and find the data, the audit chain and the cluster intact. What is *not* proven: anything beyond a handful of nodes on a single machine and one short three-host run on AWS ([§11.11](docs/testing.md#1111-three-hosts-on-aws-and-real-kms-phase-56)). See [§13](docs/security.md#13-known-limitations--findings) for the full, honest list.

---

---

## Quick Start

Rust 1.88 or newer. Nothing else: no `openssl`, no system libraries.

```bash
cargo build --workspace
cargo test --workspace --no-fail-fast
```

Prebuilt binaries for Linux, Windows and macOS are attached to each [release](https://github.com/MuaazTasawar/sentinel/releases), with SHA-256 checksums. To provision a vault and run a node or a cluster, follow [Getting started](docs/getting-started.md).

---

## Contributing & License

**Workflow** (CI runs the tests on Linux and Windows, and the formatting and clippy checks on Linux):

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --no-fail-fast
```

The house rule from this project's history: *write it, prove it runs, then ship it*, and never hand over code that was only reviewed. Break the code on purpose to confirm the tests can fail. If something can't be executed here (hardware, nightly tooling, another operating system), say so explicitly in the code and the docs, as this repo does. Platform-specific bugs are real: the audit-log bug in [§11.4](docs/testing.md#114-bugs-found-by-adversarial-testing-and-real-runs) passed on Linux and failed on Windows, which is why CI runs both.

**Releases:** set `version` in the root `Cargo.toml`, merge it, then push a matching tag (`git tag v0.2.0 && git push origin v0.2.0`). `.github/workflows/release.yml` checks that the tag and the version agree, runs the tests, builds `sentinel-node` and `sentinel-cli` for Linux, Windows and macOS, and publishes them, signed, with a `SHA256SUMS.txt`, and a signed container image (`ghcr.io/muaaztasawar/sentinel`). How to check a signature: [Getting started](docs/getting-started.md#or-use-a-prebuilt-release).

**License:** MIT, see [LICENSE](LICENSE). © MuaazTasawar.

---

<div align="center">

*Built across 38 phases, each compiled and tested before being called done.*

</div>
