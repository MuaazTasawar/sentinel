# Crates and project layout

[← Back to the README](../README.md) · [Documentation index](README.md)

## 6. Crate-by-Crate Reference

| Crate (package) | Path | Responsibility | Key public API |
|---|---|---|---|
| `sentinel-crypto` | `crates/crypto` | Cryptographic primitives | `envelope::{encrypt, decrypt, EnvelopeCiphertext}`, `shamir::{split_secret, combine_shares, ShamirShare}`, `canary::{create, verify}`, `quorum::{QuorumUnseal, UnsealFragment, QuorumError}` (one share per holder, rebuilt at the threshold; moved here from the removed `sentinel-hardware` in phase 43), `kdf::{derive_kek_argon2, derive_key_hkdf, random_salt}`, `SecretBytes` |
| `sentinel-codec` | `crates/codec` | The binary encoding of everything stored or sent in binary (phase 52) | `serialize`, `deserialize`, `Options::{with_limit, reject_trailing_bytes, allow_trailing_bytes}`; byte for byte `bincode` 1.x's format ([§5.20](concepts.md#520-the-binary-encoding-phase-52)) |
| `sentinel-storage` | `crates/storage` | Pluggable ciphertext store | `trait Storage { get, put, delete, list }`, `RedbStorage`, `open` (creates the database, and refuses a directory that holds only a sled store from before phase 37) |
| `sentinel-audit` | `crates/audit` | Tamper-evident, **durable** log | `AuditChain::{append, verify, tip_hash, is_healthy}`, `open_log`, `Archive`, `LogReader`, `LogFile`, `parse_log`, `AuditSink`, `FileSink` |
| `sentinel-consensus` | `crates/consensus` | Raft: elections, replication, persistence, snapshot/compaction logic | `RaftState`, `spawn_raft_actor{,_with_apply,_persistent,_joining}`, `ApplyItem`, `RaftHandle::{propose, propose_and_wait, read_index, change_membership, catch_up, drop_learner, membership, node_id, inspect, compact, install_snapshot, snapshot_status, shutdown}`, `Membership`, `RaftStore` (`FileStore`, `MemoryStore`), `Transport` |
| `sentinel-anomaly` | `crates/anomaly` | Access-rate detection | `AnomalyDetector::{record_access, snapshot}`, `AnomalyReport`, `SealCommand` |
| `sentinel-node` | `crates/api` | The server binary | mTLS listener, guarded Axum router, `Policy`, replicated state machine (`statemachine`), `HttpTransport`, `NodeConfig` |
| `sentinel-sim` | `crates/sim` | Deterministic chaos harness | `SimWorld::{propose, crash, restart, check_all, ...}`, `NetworkConditions` |
| `sentinel-cli` | `crates/cli` | Admin and provisioning tool | `init`, `pki` (issue, fingerprint), `unseal-file`, `submit-share`, `seal`, `reset-unseal`, `rewrap`, `rotate`, `rekey`, `bench`, `verify`, `audit` (checkpoint, log-key, publish, check-published, merge, replicas), `auto-unseal` (arm, disarm, status), `unseal` |

Test counts per crate are kept in one place: [Testing, tests by crate](testing.md#tests-by-crate).

Key dependencies (resolved in `Cargo.lock`): `axum 0.8`, `tokio 1.53`, `rustls 0.23`, `tokio-rustls 0.26`, `hyper-util 0.1`, `reqwest 0.12` (rustls), `x509-parser 0.16`, `rcgen 0.13`, `aes-gcm 0.10`, `argon2 0.5`, `hkdf 0.12`, `redb 2.6`, `zeroize 1.9`, `proptest 1.11`, `time 0.3`.


## 15. Project Layout

```
sentinel/
├── Cargo.toml                    # workspace, shared package settings
├── rust-toolchain.toml
├── .env.toml.example             # every setting, commented
├── .github/workflows/
│   ├── ci.yml                    # Linux + Windows build/test, MSRV 1.88 check, rustfmt and clippy gates, server-has-no-PC/SC guard;
│   │                             # non-blocking: 45 s fuzz smoke,
│   │                             # real 3-node cluster scenarios on Windows (§11.6)
│   │                             # multi-container cluster with network faults on Linux (§11.7)
│   ├── audit.yml                 # cargo audit: on dependency changes and daily
│   ├── release.yml               # on a v* tag: test, build Linux/Windows/macOS binaries and the container image, sign and publish them
│   └── scheduled.yml             # weekly: 10-minute-per-target fuzzing, build and tests on macOS
├── .cargo/audit.toml             # advisories accepted on purpose, each with its reason
├── README.md                     # overview, status, quick start
├── LICENSE                       # MIT
├── docs/                         # the full documentation, one file per topic (docs/README.md is the index)
├── deploy/try/                   # compose.yaml: a throw-away 3-node cluster to try out, from the released image
├── deploy/docker/                # Dockerfile (node + CLI; production and test images) and compose.yml: a 3-node cluster in containers (§11.7)
├── scripts/
│   ├── check-test-count.sh       # CI: the documented test total must match cargo test (§11.1)
│   ├── image-check.sh            # runs the production image the way an operator would (§11.8)
│   ├── docker-cluster-test.sh    # multi-container scenarios with tc netem / iptables faults (§11.7)
│   └── cluster-test.ps1          # real-process cluster scenarios; Windows PowerShell 5.1 and PowerShell 7 (§11.6);
│                                 # -Scenario bench: throughput and latency on 1 or 3 nodes (§17)
└── crates/
    ├── crypto/       src/{envelope,shamir,quorum,kdf,canary,secret}.rs   tests/ (property)   fuzz/ (own workspace)
    ├── codec/        src/lib.rs
    ├── storage/      src/{lib,redb_backend,open}.rs
    ├── audit/        src/{chain,persist,archive}.rs
    ├── consensus/    src/{state,log,actor,persist,rpc,membership}.rs
    ├── anomaly/      src/{detector,seal}.rs
    ├── sim/          src/{world,mock_clock,mock_network}.rs   tests/{raft_safety,log_matching}_test.rs
    ├── cli/          src/{main,init,pki,unseal,verify,bench}.rs
    └── api/          src/{main,config,state,statemachine,bootstrap,transport,errors,secret_codec,keyring}.rs
                      src/handlers/{secrets,unseal,rewrap,keys,raft,cluster,dashboard,ops}.rs   src/metrics.rs
                      src/middleware/{mtls,authz}.rs   src/routes/mod.rs   dashboard/index.html
```
