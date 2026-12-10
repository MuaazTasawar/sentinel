# Crates and project layout

[← Back to the README](../README.md) · [Documentation index](README.md)

## 6. Crate-by-Crate Reference

| Crate (package) | Path | Responsibility | Key public API |
|---|---|---|---|
| `sentinel-crypto` | `crates/crypto` | Cryptographic primitives | `envelope::{encrypt, decrypt, EnvelopeCiphertext}`, `shamir::{split_secret, combine_shares, ShamirShare}`, `canary::{create, verify}`, `kdf::{derive_kek_argon2, derive_key_hkdf, random_salt}`, `SecretBytes` |
| `sentinel-storage` | `crates/storage` | Pluggable ciphertext store | `trait Storage { get, put, delete, list }`, `RedbStorage`, `open` (with the one-time sled migration), `SledStorage` (read by the migration only) |
| `sentinel-audit` | `crates/audit` | Tamper-evident, **durable** log | `AuditChain::{append, verify, tip_hash, is_healthy}`, `open_persistent`, `parse_log`, `AuditSink`, `FileSink` |
| `sentinel-consensus` | `crates/consensus` | Raft: elections, replication, persistence, snapshot/compaction logic | `RaftState`, `spawn_raft_actor{,_with_apply,_persistent,_joining}`, `ApplyItem`, `RaftHandle::{propose, propose_and_wait, read_index, change_membership, catch_up, drop_learner, membership, node_id, inspect, compact, install_snapshot, snapshot_status, shutdown}`, `Membership`, `RaftStore` (`FileStore`, `MemoryStore`), `Transport` |
| `sentinel-hardware` | `crates/hardware` | Quorum + YubiKey (**hardware path unverified**; the `yubikey` feature, on by default, is off for the server) | `QuorumUnseal`, `UnsealFragment`, `YubiKeyUnsealer` |
| `sentinel-anomaly` | `crates/anomaly` | Access-rate detection | `AnomalyDetector::{record_access, snapshot}`, `AnomalyReport`, `SealCommand` |
| `sentinel-node` | `crates/api` | The server binary | mTLS listener, guarded Axum router, `Policy`, replicated state machine (`statemachine`), `HttpTransport`, `NodeConfig` |
| `sentinel-sim` | `crates/sim` | Deterministic chaos harness | `SimWorld::{propose, crash, restart, check_all, ...}`, `NetworkConditions` |
| `sentinel-cli` | `crates/cli` | Admin and provisioning tool | `init`, `pki` (issue, fingerprint), `unseal-file`, `submit-share`, `seal`, `reset-unseal`, `rewrap`, `rotate`, `rekey`, `bench`, `verify`, `unseal` |

Test counts per crate are kept in one place: [Testing, tests by crate](testing.md#tests-by-crate).

Key dependencies (resolved in `Cargo.lock`): `axum 0.8`, `tokio 1.53`, `rustls 0.23`, `tokio-rustls 0.26`, `hyper-util 0.1`, `reqwest 0.12` (rustls), `x509-parser 0.16`, `rcgen 0.13`, `aes-gcm 0.10`, `argon2 0.5`, `hkdf 0.12`, `redb 2.6`, `sled 0.34` (migration only), `yubikey 0.8`, `zeroize 1.9`, `proptest 1.11`, `time 0.3`.


## 15. Project Layout

```
sentinel/
├── Cargo.toml                    # workspace, shared package settings
├── rust-toolchain.toml
├── .env.toml.example             # every setting, commented
├── .github/workflows/
│   ├── ci.yml                    # Linux + Windows build/test, MSRV 1.88 check, rustfmt and clippy gates, server-has-no-PC/SC guard;
│   │                             # non-blocking: macOS, 45 s fuzz smoke,
│   │                             # real 3-node cluster scenarios on Windows (§11.6)
│   │                             # multi-container cluster with network faults on Linux (§11.7)
│   ├── audit.yml                 # cargo audit: on dependency changes and daily
│   ├── release.yml               # on a v* tag: test, build Linux/Windows/macOS binaries, publish with SHA256SUMS
│   └── scheduled.yml             # weekly: 10-minute-per-target fuzzing
├── .cargo/audit.toml             # advisories accepted on purpose, each with its reason
├── README.md                     # overview, status, quick start
├── LICENSE                       # MIT
├── docs/                         # the full documentation, one file per topic (docs/README.md is the index)
├── deploy/docker/                # Dockerfile (node + CLI) and compose.yml: a 3-node cluster in containers (§11.7)
├── scripts/
│   ├── check-test-count.sh       # CI: the documented test total must match cargo test (§11.1)
│   ├── docker-cluster-test.sh    # multi-container scenarios with tc netem / iptables faults (§11.7)
│   └── cluster-test.ps1          # real-process cluster scenarios; Windows PowerShell 5.1 and PowerShell 7 (§11.6);
│                                 # -Scenario bench: throughput and latency on 1 or 3 nodes (§17)
└── crates/
    ├── crypto/       src/{envelope,shamir,kdf,canary,secret}.rs   tests/ (property)   fuzz/ (own workspace)
    ├── storage/      src/{lib,redb_backend,migrate,sled_backend}.rs
    ├── audit/        src/{chain,persist}.rs
    ├── consensus/    src/{state,log,actor,persist,rpc,membership}.rs
    ├── hardware/     src/{quorum,yubikey_piv}.rs                   (hardware path unverified)
    ├── anomaly/      src/{detector,seal}.rs
    ├── sim/          src/{world,mock_clock,mock_network}.rs   tests/{raft_safety,log_matching}_test.rs
    ├── cli/          src/{main,init,pki,unseal,verify,bench}.rs
    └── api/          src/{main,config,state,statemachine,bootstrap,transport,errors,secret_codec,keyring}.rs
                      src/handlers/{secrets,unseal,rewrap,keys,raft,cluster,dashboard,ops}.rs   src/metrics.rs
                      src/middleware/{mtls,authz}.rs   src/routes/mod.rs   dashboard/index.html
```
