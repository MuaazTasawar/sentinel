# Architecture and request lifecycles

[← Back to the README](../README.md) · [Documentation index](README.md)

## 3. System Architecture

### 3.1 High-level architecture

```mermaid
flowchart TB
    subgraph CLIENTS["Callers"]
        direction LR
        OP["Operator / client<br/>CA-signed client cert"]
        PEER["Peer sentinel-node<br/>same listener, same CA"]
        CLI["sentinel-cli<br/>init / pki / unseal-file / verify"]
    end

    subgraph NODE["sentinel-node  (Tokio + Axum behind tokio-rustls)"]
        direction TB
        TLS["mTLS acceptor<br/>WebPkiClientVerifier<br/>client cert REQUIRED"]
        ID["CertIdentity<br/>= CN, URI SANs, SHA-256"]
        subgraph ROUTES["Router"]
            direction LR
            SEC["/secrets  /secrets/{key}"]
            CLU["/cluster/status"]
            RAFTR["/raft/vote<br/>/raft/append-entries"]
        end
        subgraph STATE["AppState (shared handles)"]
            direction LR
            KEK[("KEK: Option of SecretBytes<br/>None = sealed")]
            AUD["AuditChain<br/>(durable, fsync per entry)"]
            DET["AnomalyDetector"]
            RH["RaftHandle<br/>(actor mailbox)"]
            ST["Storage trait"]
        end
    end

    subgraph LIBS["Library crates"]
        direction LR
        CR["sentinel-crypto<br/>AES-256-GCM, Shamir,<br/>Argon2id, HKDF, SecretBytes"]
        AU["sentinel-audit<br/>SHA-256 hash chain"]
        AN["sentinel-anomaly<br/>z-score + SealCommand"]
        CO["sentinel-consensus<br/>log, rpc, RaftState, actor"]
        SL[("sentinel-storage<br/>redb on disk")]
    end

    SIM["sentinel-sim<br/>virtual clock + network<br/>drives real RaftState"]

    OP -->|"HTTPS + client cert"| TLS
    PEER -->|"Raft RPC over mTLS"| TLS
    TLS --> ID --> ROUTES
    SEC --> KEK
    SEC --> DET
    SEC --> AUD
    SEC --> ST
    SEC --> RH
    CLU --> RH
    RAFTR --> RH
    KEK -.-> CR
    AUD -.-> AU
    DET -.-> AN
    RH -.-> CO
    ST -.-> SL
    CLI --> HW
    HW --> CR
    SIM -.->|"same RaftState type"| CO
    CLI -.->|"verify reads JSON"| AU
```

### 3.2 ASCII fallback (for viewers without Mermaid)

```
                 ┌──────────────────────────────────────────────┐
                 │  Operator / client   ·   Peer sentinel-node   │
                 └───────────────────────┬──────────────────────┘
                                         │  mutual TLS — client cert REQUIRED
                 ┌───────────────────────▼──────────────────────┐
                 │               sentinel-node                   │
                 │  tokio-rustls acceptor ─► cert → CertIdentity │
                 │                                               │
                 │  /secrets, /secrets/{key}   (CRUD, encrypted) │
                 │  /cluster/status            (Raft status)     │
                 │  /raft/vote, /raft/append-entries (peer RPC)  │
                 └──┬───────┬────────┬─────────┬──────────┬──────┘
                    │       │        │         │          │
              ┌─────▼───┐ ┌─▼─────┐ ┌▼──────┐ ┌▼───────┐ ┌▼────────┐
              │ crypto  │ │storage│ │ audit │ │consen- │ │ anomaly │
              │ AES-GCM │ │ redb  │ │ hash  │ │sus Raft│ │ z-score │
              │ Shamir, │ │       │ │ chain │ │        │ │ + seal  │
              │ quorum, │ │       │ │       │ │        │ │         │
              │ mlock   │ │       │ │       │ │        │ │         │
              └─────────┘ └───────┘ └───────┘ └───▲────┘ └─────────┘
                                                  │ same RaftState type
                                          ┌───────┴─────────┐
                                          │  sentinel-sim   │
                                          │ virtual time +  │
                                          │ chaos network   │
                                          └─────────────────┘
```

### 3.3 Crate dependency graph

The direction is strictly one-way. `crypto` and `consensus` know nothing about HTTP, TLS, or each other, and `api` (the `sentinel-node` binary) is the only crate that assembles everything. That layering is exactly what makes `sentinel-sim` possible: the simulator drives the production `RaftState` through a different scheduler instead of needing a second Raft implementation.

```mermaid
flowchart LR
    CRYPTO["sentinel-crypto"]
    CODEC["sentinel-codec"]
    STORAGE["sentinel-storage"]
    AUDIT["sentinel-audit"]
    CONSENSUS["sentinel-consensus"]
    ANOMALY["sentinel-anomaly"]
    SIM["sentinel-sim"]
    NODE["sentinel-node<br/>(crates/api)"]
    CLIB["sentinel-cli"]

    SIM --> CONSENSUS
    NODE --> CRYPTO
    NODE --> STORAGE
    NODE --> AUDIT
    NODE --> CONSENSUS
    NODE --> ANOMALY
    CLIB --> AUDIT
    CLIB --> CRYPTO
    NODE --> CODEC
    CONSENSUS --> CODEC
    ANOMALY --> CODEC
    CLIB --> CODEC
```

### 3.4 Network surface

| Interface | Default | Notes |
|---|---|---|
| Client + cluster API | `api_bind_addr` (e.g. `127.0.0.1:8443`) | **Only** listener; TLS 1.2/1.3 via rustls with the `ring` provider. Every route is additionally guarded by an authorization role ([§12](security.md#12-security-model)). |
| Peer RPC | Same port, paths `/raft/*` | Peers call each other with a `reqwest` client presenting the node's own cert (5 s timeout). Only identities in `peer_cns` are admitted. |
| Storage | `storage_path` | A directory holding one `redb` database file, `data.redb` (since phase 37; before, a `sled` store, which phases 37 to 50 migrated on the first start and phase 51 refuses: [§13.2-19](security.md#132-remaining)). Only the Raft apply loop writes secrets into it. |
| Raft state | `raft_dir` (default `<storage_path>.raft`) | CRC-checked write-ahead log + atomically replaced vote file; fsync'd before the node replies. |
| Audit log | `audit_path` (default `<storage_path>.audit.jsonl`) | JSON lines, one hash-chained entry per line, fsync'd per entry, verified at startup. |
| Archived audit entries | `<audit_path>.archive/` | gzip files of the oldest entries and an index of them, verified in the background ([§5.26](concepts.md#526-archiving-old-audit-entries-phase-63)). |
| Logging | stdout, JSON lines | `tracing` + `EnvFilter`. The default level is `info` (start-up lines, warnings, errors); `RUST_LOG` overrides it (`RUST_LOG=warn` is quieter, `RUST_LOG=debug` is louder). A `RUST_LOG` that does not parse falls back to `info` with a message on stderr. |

### 3.5 Node lifecycle

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Booting
    Booting --> Sealed: load config, verify audit log, install canary, load Raft state, bind mTLS
    Sealed --> Unsealed: quorum of shares rebuilds a key that opens the canary
    Unsealed --> Sealed: POST /sys/seal, auto-seal on anomalous reads, or a committed cluster Seal command
    Sealed --> Sealed: reads, writes, lists and deletes return 503

    Booting: Booting - KEK is None by design
    Sealed: Sealed - KEK absent, secret operations refused
    Unsealed: Unsealed - KEK held in mlock-ed memory
```

A node **starts sealed** — nothing in the bootstrap path populates the KEK, deliberately, because a node that could unseal itself by starting up would defeat the purpose of the quorum. The one exception is opt-in: auto-unseal through AWS KMS (phase 55), which needs both a node configured with a KMS key and an admin's arming, and which any cluster-wide seal or rekey disarms ([§5.24](concepts.md#524-auto-unseal-through-aws-kms-phase-55)). A node also refuses to start if its audit log fails verification, if its storage holds a different vault's canary than `canary_file`, or if its authorization policy would lock everyone out.


## 4. Request Lifecycles & State Machines

### 4.1 Writing a secret — `PUT /secrets/{key}`

```mermaid
sequenceDiagram
    autonumber
    actor C as Client (cert CN = app-writer)
    participant G as authz guard
    participant H as put_secret
    participant R as Raft (this node)
    participant L as leader, if not this node
    participant F as Followers
    participant SM as apply loop (every node)
    participant A as AuditChain

    C->>G: PUT /secrets/db-password (mTLS)
    G->>G: CN must be in writer_cns, else 403
    G->>H: request + ClientIdentity
    H->>A: is the audit log writable? else 503
    H->>H: sealed? else 503. Encrypt body with the KEK (envelope)
    H->>R: propose_and_wait(Put{key, ciphertext})
    alt not the leader (phase 46)
        R-->>H: NotLeader
        H->>L: POST /raft/forward/propose (encoded command, peer mTLS)
        L-->>H: {"index": N} once a majority committed it
        H->>H: wait until this node has applied N, audit, 200
        H-->>C: 200 (or 421 if no leader is known)
    else leader
        R->>R: append to log, fsync
        R->>F: AppendEntries (from each follower's next_index)
        F->>F: fsync log, reply
        F-->>R: success, match_index advances
        R->>R: majority holds it and it is from the current term: committed
        R-->>SM: committed entry (on the leader and on every follower)
        SM->>SM: storage.put, record applied index
        SM-->>H: applied index reached
        H->>A: append secret written, fsync
        H-->>C: 200 OK
    end
    Note over H,C: No majority within commit_timeout gives 504, and nothing was written
```

The handler never writes storage itself. Only committed log entries do, so "200" means a majority of the cluster holds the ciphertext durably. Followers store ciphertext too and do not need to be unsealed to apply a write.

### 4.2 Reading a secret and the auto-seal path — `GET /secrets/{key}`

```mermaid
sequenceDiagram
    autonumber
    actor C as Client
    participant G as authz guard
    participant H as get_secret
    participant S as Storage
    participant D as AnomalyDetector
    participant R as Raft / peers
    participant A as AuditChain

    C->>G: GET /secrets/db-password
    G->>H: CN in reader_cns or writer_cns
    H->>A: audit log writable? else 503
    H->>H: sealed? else 503
    H->>S: get and decrypt
    alt missing key or failed decryption
        H-->>C: 404 / 500 (NOT counted by the anomaly detector)
    else secret decrypted
        H->>D: record_access(now)
        alt z-score above threshold
            D-->>H: AnomalyReport (count, baseline mean, z)
            H->>H: KEK = None. Plaintext dropped, never returned
            H->>A: append AUTO-SEAL
            alt this node is the leader
                H->>R: propose Seal (applied on every node when committed)
            else follower
                H->>R: forward a seal request to the peers (only the leader accepts)
            end
            H-->>C: 503 vault is sealed
        else normal rate
            H->>A: append secret read
            H-->>C: 200 plaintext
        end
    end
```

Design notes that matter:

- Only **successful** reads count toward the rate. A flood of lookups for names that do not exist can never seal the vault.
- The secret that trips the detector is withheld: it was decrypted but is dropped, not returned.
- The local seal never waits on Raft: a node that sees an attack protects itself even if replication is degraded. If no leader is reachable, only the detecting node is sealed.
- Reads are served from the node's own storage; a follower that is a moment behind the leader can briefly return an older value.

### 4.3 Quorum unseal — `sentinel-cli unseal-file` → `POST /sys/unseal`

```mermaid
sequenceDiagram
    autonumber
    actor Al as Holder alice
    actor Bo as Holder bob
    participant CLI as sentinel-cli unseal-file
    participant N as Node (/sys/unseal)
    participant ST as Storage

    Al->>CLI: share-alice.enc + passphrase
    CLI->>CLI: Argon2id key, decrypt the share locally
    CLI->>N: POST holder_id + share over mTLS (admin_cns only)
    N-->>CLI: pending 1/2
    Bo->>CLI: share-bob.enc + passphrase (separately, any machine)
    CLI->>N: POST holder_id + share
    N->>N: threshold met: Lagrange interpolation in GF(256)
    N->>ST: read the key canary (installed from canary.bin at startup)
    N->>N: does the rebuilt key open the canary?
    alt yes
        N->>N: KEK installed in mlock-ed memory, audit UNSEALED
        N-->>CLI: unsealed
    else no (wrong shares, wrong holders, too few)
        N->>N: session discarded, audit UNSEAL FAILED
        N-->>CLI: 400, node stays sealed
    end
```

Each holder runs the command on their own, from any machine that can reach the node, and submits **only their own share**; no single request ever carries the whole key. The node holds the quorum session in memory for at most five minutes, rejects a second share from the same holder, and discards the session on any failure.

### 4.4 Raft roles (as implemented in `RaftState`)

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Follower
    Follower --> Candidate: election timeout, no valid heartbeat
    Candidate --> Candidate: timeout again, new term, new vote round
    Candidate --> Leader: votes >= cluster_size / 2 + 1
    Candidate --> Follower: sees higher term or AppendEntries from a leader
    Leader --> Follower: sees higher term in any RPC
    Follower --> Follower: heartbeat resets election timer
```

Timings in the production node: **heartbeat 50 ms**, **election timeout 150–300 ms** (randomized per reset).

### 4.5 One election round (3 nodes)

```mermaid
sequenceDiagram
    autonumber
    participant N1 as Node 1 (timer fires)
    participant N2 as Node 2
    participant N3 as Node 3

    N1->>N1: become_candidate: term+1, vote for self
    par RequestVote tasks (spawned, never awaited inline)
        N1->>N2: RequestVote(term, last_log_index, last_log_term)
    and
        N1->>N3: RequestVote(term, last_log_index, last_log_term)
    end
    N2-->>N1: vote_granted = true
    N1->>N1: VoteResult message into own mailbox, 2 of 3 is a majority
    N1->>N1: become_leader
    loop every 50 ms
        N1->>N2: AppendEntries heartbeat (entries empty)
        N1->>N3: AppendEntries heartbeat (entries empty)
    end
```
