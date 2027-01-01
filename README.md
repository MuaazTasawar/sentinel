<div align="center">

# 🛡️ SENTINEL

### A zero-trust, quorum-unsealed, distributed secrets vault — written in Rust

Envelope encryption · Shamir quorum unsealing · hand-rolled replicated Raft · mutual TLS + roles ·
tamper-evident audit log · statistical auto-seal · deterministic simulation testing

![Rust](https://img.shields.io/badge/Rust-2024%20edition-DEA584?logo=rust&logoColor=white)
![Tokio](https://img.shields.io/badge/async-Tokio-1f6feb)
![Axum](https://img.shields.io/badge/HTTP-Axum%200.8-5b21b6)
![TLS](https://img.shields.io/badge/TLS-rustls%20mTLS-2ea043)
![Crypto](https://img.shields.io/badge/AEAD-AES--256--GCM-0f766e)
[![CI](https://github.com/MuaazTasawar/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/MuaazTasawar/sentinel/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/MuaazTasawar/sentinel)](https://github.com/MuaazTasawar/sentinel/releases/latest)
![Crates](https://img.shields.io/badge/workspace-9%20crates-orange)
![License](https://img.shields.io/badge/license-MIT-blue)

</div>

---

## See it running

[![A stolen reader certificate sends 300 reads at once. After nine answers, all three nodes lock themselves.](docs/media/auto-seal.gif)](docs/media/walkthrough.mp4)

A stolen reader certificate sends 300 reads at once. Nine are answered, then the vault locks itself on all three nodes.

**[Watch the whole walkthrough](docs/media/walkthrough.mp4)** (1 min 52 s, no sound, captions in the picture): start, unseal, store and read a secret, kill the leader during writes, bring it back, a refused write, the thief, and an edited audit log.

| In normal use | After the thief |
|---|---|
| ![Dashboard: vault unsealed, audit chain verified, a few reads per second](docs/media/dashboard-open.png) | ![Dashboard: vault sealed, a spike in the read rate, AUTO-SEAL in the audit events](docs/media/dashboard-locked.png) |

<details>
<summary>More screenshots: a killed leader, an edited audit log, a sealed node</summary>

**The leader is killed while secrets are being written.** The other two nodes elect a new one and carry on. In this run 37 of 40 writes were acknowledged, and all 37 were there when read back from the restarted node.

![node3 is not running, node2 is the new leader, writes continue](docs/media/leader-killed.png)

**One word is changed in a copy of the audit log.** `sentinel-cli verify` names the entry.

![sentinel-cli verify reports an integrity violation at index 54](docs/media/tamper-detected.png)

**A node that has just started.** It is sealed until two of the three key holders have given their share.

![Dashboard: vault sealed, no secrets can be read or written](docs/media/dashboard-sealed.png)

</details>

These are recordings of a real three-node cluster running v0.2.7 in Docker on one computer, with made-up secrets. Two waits in the video play at four times the speed and say so. The dashboard was opened with an administrator's certificate, which a small local proxy presented. To run the same cluster yourself, see [Quick Start](#quick-start).

---

## Documentation

| Read this | For |
|---|---|
| [Getting started](docs/getting-started.md) | Install or build, provision a vault, run one node or a 3-node cluster (locally or on AWS), health checks |
| [Architecture](docs/architecture.md) | Components, network surface, node lifecycle, request lifecycles, Raft roles |
| [Concept guide](docs/concepts.md) | Envelope encryption, Shamir, Raft, mTLS, the audit chain, anomaly detection, snapshots |
| [HTTP API](docs/api.md) | Routes, roles, the error model, examples |
| [CLI](docs/cli.md) | Every `sentinel-cli` command |
| [Configuration](docs/configuration.md) | Every `.env.toml` setting |
| [Crates and layout](docs/crates.md) | What each crate does, key dependencies, the source tree |
| [Testing](docs/testing.md) | Test inventory and counts, the simulator, real-process runs, bugs found |
| [Security](docs/security.md) | Guarantees, threat model, non-goals, known limitations and findings |
| [Performance](docs/performance.md) | Benchmarking with `sentinel-cli bench`, measured throughput and latency on 1 and 3 nodes (one laptop) |
| [Roadmap](docs/roadmap.md) | What is done and what is next |

Section numbers (§5.1, §13.2, ...) are kept across the files, so a reference such as §11.6 still points at one place.

---

## Overview

### The problem

Small engineering teams routinely keep database passwords and API keys in `.env` files, chat messages, or plaintext config — not out of carelessness, but because the "right" tools (HashiCorp Vault, AWS Secrets Manager) carry real operational weight. Leaked credentials remain a leading cause of breaches precisely because the correct path feels too heavy for a small team's risk profile.

### What Sentinel is

Sentinel is an attempt at a middle ground: **one server binary and one command-line tool**, written in Rust, with no JVM and nothing to install beside them (on Linux they need only glibc), designed around the properties that actually matter:

| Principle | How Sentinel approaches it |
|---|---|
| **Secrets are never stored in plaintext** | Every value is envelope-encrypted (AES-256-GCM, a fresh data key per value) before it touches storage; the storage trait only ever sees ciphertext. |
| **Unsealing needs a quorum of key holders** | The master key (KEK) is split with Shamir's Secret Sharing; each share is protected by its holder's passphrase (Argon2id + AES-256-GCM) and decrypted only on the holder's machine. No single person can unseal, and a wrong or partial quorum is rejected by a key canary. (Auto-unseal through AWS KMS, if you turn it on, adds a second way in.) |
| **Every connection is mutually authenticated and authorized** | One mTLS listener serves clients *and* cluster peers; there is no plaintext port anywhere in the code. A default-deny role policy then decides what each certificate identity may do. |
| **History can't be silently edited** | Every operation is appended to a SHA-256 hash chain, attributed to the caller's certificate, written durably, and verified at startup. The other nodes hold its tip and a copy of it, and checkpoints of it can be kept, or published, outside the cluster. |
| **Attacks trigger lockdown, not just alerts** | A rolling z-score detector watches read rate and clears the in-memory KEK the moment access looks like exfiltration. |
| **Writes are only acknowledged once a majority holds them** | Raft is hand-written, persists its state before replying, and a deterministic simulator drives the *same* `RaftState` type through partitions, crashes, message loss, duplication and reordering while checking its safety properties. |

It is also a **learning artifact**: the code is heavily commented with the *why* behind each decision, and the [documentation](docs/README.md) explains every primitive and concept used.

---

## Project Status — What Works Today

Everything below is implemented and tested, and the cluster behaviour is also exercised with real `sentinel-node` processes over real mTLS: on Windows and in Linux containers in CI, and twice on three AWS hosts in three availability zones. How many tests each crate has is kept in one place, [docs/testing.md](docs/testing.md#tests-by-crate), and CI checks it. Most features also had their code broken on purpose, to confirm that a test notices.

**Keys and secrets**

| What | Where to read more |
|---|---|
| Envelope encryption: AES-256-GCM with a fresh data key per value, every value bound to its name, so a ciphertext copied to another name does not open | [§5.1](docs/concepts.md#51-envelope-encryption) |
| Shamir shares protected by each holder's passphrase; a key canary refuses a wrong or partial quorum | [§5.3](docs/concepts.md#53-holder-shares-and-the-unseal-quorum) |
| Rotate the data key with no downtime (`rotate`), or replace the root key and every share without rewriting the data (`rekey`; the other nodes must then be unsealed with the new shares) | [CLI](docs/cli.md) |
| Optional auto-unseal of restarted nodes through AWS KMS. Off by default; any cluster-wide seal disarms it. Run against real KMS | [§5.24](docs/concepts.md#524-auto-unseal-through-aws-kms-phase-55) |
| Auto-seal when successful reads jump far above their usual rate | [§5.10](docs/concepts.md#510-rolling-z-score-anomaly-detection) |

**The cluster**

| What | Where to read more |
|---|---|
| Hand-written Raft: durable state, majority commit, PreVote, group commit. A write is acknowledged only once a majority holds it | [§5.6](docs/concepts.md#56-raft-consensus), [§5.14](docs/concepts.md#514-group-commit-phase-45) |
| Any node takes writes and consistent reads and passes them to the leader; linearizable reads are opt-in | [§5.15](docs/concepts.md#515-forwarding-to-the-leader-phase-46) |
| Log compaction and snapshots, so a node that is far behind, or empty, catches up | [§5.13](docs/concepts.md#513-log-compaction-and-snapshots) |
| Nodes added, removed and replaced while the cluster runs | [§5.6](docs/concepts.md#56-raft-consensus), [§10.11](docs/getting-started.md#1011-replace-a-node-that-lost-its-disk) |
| A seal applies to every node, including one that was down when it happened | [§5.13](docs/concepts.md#513-log-compaction-and-snapshots) |

**Access**

| What | Where to read more |
|---|---|
| One mTLS listener, mandatory client certificates, default-deny roles (peer, admin, writer, reader, monitor), held by name, URI SAN or fingerprint | [§12](docs/security.md#12-security-model) |
| Revocation without a restart: a CA-signed CRL, per node or pushed once to the whole cluster, and a CA that can be changed one node restart at a time, without stopping the cluster | [§5.17](docs/concepts.md#517-certificate-revocation-without-a-restart-phase-48), [§5.19](docs/concepts.md#519-one-list-per-ca-phase-50) |
| Provisioning with `sentinel-cli` alone: vault, CA, certificates | [§10](docs/getting-started.md#10-getting-started) |
| Health, readiness and Prometheus metrics (not yet scraped by a real Prometheus), and a small web dashboard | [HTTP API](docs/api.md) |

**The audit trail**

| What | Where to read more |
|---|---|
| A hash-chained log on every node, synced to disk; if it cannot be written, secret operations are refused | [§12](docs/security.md#12-security-model) |
| Every node holds every other node's tip and a copy of its log, so a log that is cut or rewritten is reported, and a lost one can be put back | [§5.16](docs/concepts.md#516-audit-tip-anchoring-phase-47), [§5.23](docs/concepts.md#523-copies-of-every-nodes-audit-log-phase-55) |
| Old entries are compressed and put aside, still part of the same chain, so restarts stay quick however long the log is | [§5.26](docs/concepts.md#526-archiving-old-audit-entries-phase-63) |
| Checkpoints kept outside the cluster catch every log rewritten together; one merged view of all logs | [§5.21](docs/concepts.md#521-audit-checkpoints-outside-the-cluster-and-one-merged-view-phase-54) |
| Checkpoints published to a public transparency log (Sigstore's Rekor) catch the checkpoint file itself being cut back. Published to the real log once, as a test | [§5.25](docs/concepts.md#525-checkpoints-in-a-public-transparency-log-phase-58) |

**How it is checked and shipped**

| What | Where to read more |
|---|---|
| A deterministic simulator runs the same Raft code through partitions, crashes, loss, duplication and reordering | [§11.2](docs/testing.md#112-the-simulator) |
| Real-process scenarios with kills, pauses, a cold restart and network faults; the same kind of run on AWS | [§11.6](docs/testing.md#116-the-real-process-scenarios-as-a-script-phase-21a), [§11.7](docs/testing.md#117-the-multi-container-scenarios-phase-41), [§11.12](docs/testing.md#1112-large-values-and-a-replaced-node-phase-57) |
| CI on Linux and Windows, with formatting, clippy and minimum-Rust gates; macOS is built and tested weekly | [`ci.yml`](.github/workflows/ci.yml), [`scheduled.yml`](.github/workflows/scheduled.yml) |
| Dependencies checked against RustSec on every lockfile change and daily, with no advisory ignored; fuzzing weekly | [`audit.yml`](.github/workflows/audit.yml), [`scheduled.yml`](.github/workflows/scheduled.yml) |
| Signed releases for Linux, Windows and macOS, and a signed container image that is not root and has no shell | [§11.8](docs/testing.md#118-the-production-image-and-signed-releases-phase-53) |

> **Bottom line:** you can provision a vault, run a 3-node mTLS cluster, unseal it with a quorum of passphrase-protected shares, kill every node with `kill -9`, restart, and find the data, the audit chain and the cluster intact. You can also destroy one of three AWS machines and have an empty one take its place.
>
> **What is not proven:** weeks of real use, more than five nodes, and anything beyond two runs of under an hour on several hosts. There has been no outside audit of the cryptography or the consensus code. Hardware-key (YubiKey) shares were removed in phase 43. The full list is in [§13](docs/security.md#13-known-limitations--findings) and [§11.3](docs/testing.md#113-what-has-not-been-executed).

---

## Quick Start

**Try it.** With Docker and a copy of this repository, this starts the three-node cluster from the video. It opens no ports, and its passphrases are public, so use made-up secrets only.

```bash
cd deploy/try
docker compose up -d --build
docker compose exec client bash        # then type: vault
docker compose down -v --rmi all       # removes everything again
```

**Use a release.** Binaries for Linux (x86_64), Windows (x86_64) and macOS (Apple silicon) are attached to each [release](https://github.com/MuaazTasawar/sentinel/releases/latest), signed and with SHA-256 checksums. [How to download and check one](docs/getting-started.md#or-use-a-prebuilt-release).

**Or build it.** You need Rust 1.88 or newer and a C compiler (two cryptography libraries contain C); no `openssl` and no other system libraries.

```bash
cargo build --workspace
cargo test --workspace --no-fail-fast
```

Then follow [Getting started](docs/getting-started.md) to provision a vault and run one node, a local 3-node cluster, or [three nodes on AWS](docs/getting-started.md#1010-three-nodes-on-aws-with-auto-unseal-through-kms).

---

## Contributing & License

**Workflow** (CI runs the tests on Linux and Windows, and the formatting and clippy checks on Linux):

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --no-fail-fast
```

The house rule from this project's history: *write it, prove it runs, then ship it*, and never hand over code that was only reviewed. Break the code on purpose to confirm the tests can fail. If something can't be executed here (nightly tooling, another operating system, a real cloud account), say so explicitly in the code and the docs, as this repo does. Platform-specific bugs are real: the audit-log bug in [§11.4](docs/testing.md#114-bugs-found-by-adversarial-testing-and-real-runs) passed on Linux and failed on Windows, which is why CI runs both.

**Releases:** set `version` in the root `Cargo.toml`, merge it, then push a matching tag (`git tag vX.Y.Z && git push origin vX.Y.Z`). `.github/workflows/release.yml` checks that the tag and the version agree, runs the tests, builds `sentinel-node` and `sentinel-cli` for Linux, Windows and macOS, and publishes them, signed, with a `SHA256SUMS.txt`, and a signed container image (`ghcr.io/muaaztasawar/sentinel`). If only the macOS build fails, the release is out anyway; add that archive with `gh run rerun <run id> --failed`. How to check a signature: [Getting started](docs/getting-started.md#or-use-a-prebuilt-release).

**License:** MIT, see [LICENSE](LICENSE). © MuaazTasawar.

---

<div align="center">

*Built across 64 phases, each compiled and tested before being called done.*

</div>
