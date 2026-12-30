# Concept guide

[← Back to the README](../README.md) · [Documentation index](README.md)

## 5. Concept Guide

Each concept below explains **what it is**, **why Sentinel uses it**, and **where it lives in the code**.

### 5.1 Envelope encryption

Instead of encrypting data directly with one master key, generate a fresh random **Data Encryption Key (DEK)** per secret, encrypt the data with it, then encrypt (wrap) the DEK with a longer-lived **Key Encryption Key (KEK)**. The stored artifact is `{encrypted_DEK, encrypted_data}`.

**Why:** the KEK only ever wraps 32-byte DEKs and never touches secret data directly. Rotating the KEK means re-wrapping DEKs, not re-encrypting every secret; compromising one DEK exposes one secret, not the vault.

**Code:** `crates/crypto/src/envelope.rs` — AES-256-GCM (an AEAD, so tampering is detected, not just hidden).

```
EnvelopeCiphertext  (binary, §5.20; stored at  secrets/<key>)
├── encrypted_dek : Vec<u8>   48 bytes  = 32-byte DEK + 16-byte GCM tag
├── dek_nonce     : [u8; 12]  fresh random nonce for the wrap
├── ciphertext    : Vec<u8>   plaintext length + 16-byte GCM tag
└── data_nonce    : [u8; 12]  fresh random nonce for the data
```

- Random 96-bit nonces from `OsRng`, a new one for *every* encryption.
- Wrong-length KEK (≠ 32 bytes) is rejected up front.
- **Bound to the secret's name (phase 31).** A stored secret is sealed with `encrypt_with_aad`, whose associated data is a fixed domain string followed by the secret's name; both the DEK wrap and the data encryption carry it. A ciphertext only decrypts when read under the name it was written under, so someone who can write to storage (or restore a backup) but has no key cannot copy `prod/db-password`'s value into `test/db-password`'s slot and have it handed to whoever may read the latter.
- The unwrapped DEK lives in a `SecretBytes` and is zeroized when it goes out of scope.
- Tests: round-trip, wrong KEK fails closed, tampered ciphertext fails closed, wrong key length rejected, a different (or missing) AAD fails closed, a DEK wrap lifted from another value fails closed.

**The keyring (phase 34a).** Secrets are no longer sealed directly under the root key. The root key (the KEK the key holders rebuild) seals only a small **keyring** of data keys, stored at `sys/keyring`; each secret's DEK is wrapped under the keyring's active **term** key:

```
root key (memory only) ──seals──▶ keyring { active: 1, terms: {1: key₁, 2: key₂, …} }   (sys/keyring)
                                     └── term key ──wraps──▶ each secret's DEK ──encrypts──▶ value
```

Why: replacing the root key (a rekey with new shares) then means re-sealing one small keyring, not re-encrypting every secret through Raft, which would hit the message size limits; and a write that was in flight while the root key changed is never left unreadable, because its term key is still in the keyring. The keyring is created by the leader on the first write (or rewrap) with a replicated compare-and-swap (`Command::SetKeyring`, so concurrent first writes install exactly one), is carried by snapshots, and is never cached: every operation reads it from storage and opens it with the root key in memory.

**Stored format** (`crates/api/src/secret_codec.rs`):

```
v3 keyed  (written from phase 34a on): "SNTLENV" 0x03 | term u32 | enc(Envelope: DEK under term key, AAD = domain ‖ term ‖ name)
v2 bound  (written in phases 31-33):   "SNTLENV" 0x02 |            enc(Envelope: DEK under root key, AAD = domain ‖ name)
v1 legacy (written before):                                        enc(Envelope: DEK under root key, no AAD)
```

`enc` is the binary encoding of [§5.20](#520-the-binary-encoding-phase-52), byte for byte what `bincode` 1.x wrote. All three are read; only v3 is written. A v1 value starts with the `u64` length 48 of the wrapped DEK, so its first byte is `0x30` and never the `S` of a prefix, and the two prefixes differ in their version byte: the formats are told apart without trial decryption. The term is part of the v3 associated data, so editing it in the header does not redirect a value to another key. Legacy values are **still readable** by default (`allow_legacy_envelopes = true`), so an upgraded vault keeps working, but they are *not* bound to their names. Each legacy read bumps `sentinel_secret_legacy_envelope_reads_total` and is marked `[legacy envelope, not bound to its name]` in the audit log. Rewriting a secret stores it bound. To upgrade every older value at once, run `sentinel-cli rewrap` against the leader (phase 33; `--dry-run` only counts). Since phase 34a it rewrites v1 and v2 values, and v3 values under a term that is no longer active, as v3 under the active term (creating the keyring if there is none yet). For each it decrypts, seals again, and proposes a **compare-and-swap** (`Command::Replace`) that every node applies only if the value is still the one that was read, so a secret a client writes or deletes during the rewrap is left as the client left it. It reports counts (never plaintext), names any value the current key cannot open, is audited, and does not feed the auto-seal detector. Its report counts `current`, `outdated` and, of those, `unbound` (v1). Once it reports no outdated values, set `allow_legacy_envelopes = false`; a rekey will need every value in v3, because v1 and v2 values are tied to the root key.

**Rotate and rekey (phase 34b).** Two different key changes:

* **Rotate** (`sentinel-cli rotate`, `POST /sys/rotate`) adds a fresh data key to the keyring as a new term and makes it active, through the same compare-and-swap as the keyring's creation (it expects the exact keyring bytes it changed, so two concurrent rotations cannot lose a term). New values use the new term at once; older values stay readable under their own terms, and `rewrap` moves them to the new one. Nothing seals. Old terms are kept: removing a term is not built, because a write sealed just before a rotation could still be on its way.
* **Rekey** replaces the **root key** and the shares. The holders generate a new set with `init` (a new key, new share files, a new `canary.bin`), then:

```text
sentinel-cli rekey start --canary new/canary.bin      + node flags (the leader)
sentinel-cli rekey share --file old/share-alice.enc     (each current holder, K times)
sentinel-cli rekey share --file new/share-alice.enc --new   (each new holder, K times)
```

  The leader collects a quorum of **current** shares (the holders consent; the rebuilt key must open the stored canary) and a quorum of **new** shares (they must rebuild the key that opens the new canary, so a mistake in the new set can never lock the vault out, and a new set that rebuilds the current key is refused). It then re-seals the keyring under the new root key and commits one `Command::Rekey`: a compare-and-swap on both the keyring and the canary. Nothing else is re-encrypted, because values are sealed under the keyring's data keys, which do not change. Every node seals when it applies the rekey (the root key it holds no longer opens the keyring) and records it like a seal, so a node that catches up from a snapshot seals too; the leader that ran it already holds the new key and stays unsealed. Unseal the other nodes with the new shares, and point each node's `canary_file` at the new `canary.bin` (a node whose stored canary differs from that file refuses to start). A rekey is refused while any value is still v1 or v2, which would become unreadable: run `rewrap` first. The session lives in the leader's memory, takes the configured `unseal_threshold` for both sets (generate the new shares with the same threshold), is discarded after ten minutes or when the node seals, and can be cancelled (`rekey cancel`). Every step is audited; shares and keys never are.

**Upgrade every node before writing.** A node from before phase 31 cannot read a v2 value, and a node from before phase 34a cannot read a v3 value, decode `SetKeyring`, or install a version-2 snapshot (its state machine stops).

### 5.2 Shamir's Secret Sharing

Split a secret into `N` shares so that any `K` reconstruct it but any `K−1` reveal **nothing** — information-theoretically, not "computationally hard". The secret is the constant term of a random degree-`K−1` polynomial; shares are points `(x, p(x))`; `K` points determine the polynomial via **Lagrange interpolation**.

**Code:** `crates/crypto/src/shamir.rs` — hand-rolled over **GF(2⁸)** (the AES field, reduction constant `0x1B`):

- Each secret byte is an *independent* polynomial; a share is `{ x: u8, y: Vec<u8> }` with `x ∈ 1..=N`.
- `gf_mul` is a shift-and-XOR multiply with **no secret-dependent branches** (phase 32): each conditional step is a mask (`(b & 1).wrapping_neg()`), and the loop always runs 8 times. A test checks it against the textbook branching version on all 65,536 input pairs, plus the FIPS-197 known answers. `gf_inv` is a fixed exponentiation chain (`a²⁵⁴`); a test verifies **all 255** nonzero inverses. This is constant-time in the source, not formally verified in the compiled code.
- The Lagrange coefficients depend only on the (public) x-coordinates, so they are computed once per share set instead of once per byte.
- Validation: threshold ≥ 2, total ≥ threshold, no duplicate `x`, **no `x = 0`**, equal share lengths. A share at `x = 0` is refused because it would not be a share at all: the secret is the polynomial's value at 0, and with 0 in the set every other share's coefficient is 0, so one forged share would *set* the reconstructed key. (The key canary would reject that key, but the input is refused before it gets that far.)
- Memory: the polynomial coefficients (the first is the secret byte) are zeroized after each split, and a `ShamirShare` zeroizes its `y` bytes when dropped, clones included.
- Randomness comes from a caller-supplied `RngCore` (tests use `OsRng`).

**Why hand-rolled:** an earlier attempt with the `vsss-rs` crate pulled in elliptic-curve scalar machinery just to split 32 raw bytes. GF(256) does it in ~150 lines with no extra surface.

> **A property worth understanding:** Shamir has **no integrity check**. Combining too few or wrong shares does not error — it silently returns garbage that looks like a secret. That is why the node verifies every reconstructed KEK against a **key canary** (`sentinel_crypto::canary`: a known plaintext encrypted under the KEK, created by `sentinel-cli init` and installed at startup) before accepting it. `combine_shares` does not know the threshold and `QuorumUnseal` only guards the count, so the canary is what turns "some bytes came out" into "this is the vault's key".

### 5.3 Holder shares and the unseal quorum

Each key holder keeps one Shamir share, in a file that `sentinel-cli init` encrypts under a key derived from that holder's passphrase (Argon2id + AES-256-GCM; the holder's name is authenticated with it, so files cannot be swapped). To unseal, each holder runs `sentinel-cli unseal-file` (alias `unseal`) on their own machine: the share is decrypted there and only that one share goes to the node over mTLS. The node counts the quorum:

| File | Role | Verified how |
|---|---|---|
| `crypto/src/quorum.rs` | `QuorumUnseal`: collect shares in any order, refuse a second share from the same `holder_id`, rebuild the key at the threshold. Used for unseal and for both halves of a rekey. | 5 unit tests, including "one holder submitting twice cannot fake a 2-of-3 quorum" |
| `api/src/handlers/unseal.rs` | The unseal session on the node; the rebuilt key is accepted only if it opens the canary | Route and handler tests; every real-process scenario unseals this way |

**Hardware keys (removed in phase 43).** Earlier versions had a YubiKey PIV path in a `sentinel-hardware` crate. It was never run against a device, and it was believed wrong: it asked PIV to *decrypt* with an ECC P-256 key, but ECC keys on a PIV card perform ECDH key agreement, not decryption. `init` never used it, and it pulled the PC/SC smart-card library and two crates with security advisories into the build. It was removed rather than kept as untested code; the quorum logic moved to `sentinel-crypto`. A hardware second factor would be a new design (an RSA slot, or ECDH with a hybrid scheme), built and tested against a real device.

### 5.4 Memory hygiene: `mlock` and zeroize

| Protection | Defends against | Mechanism |
|---|---|---|
| **Lock pages** | A KEK being swapped to disk and read long after the process exits | `libc::mlock` (Unix) / `VirtualLock` via `windows-sys` (Windows) |
| **Zeroize on drop** | A later allocation reading stale bytes | `zeroize` overwrites the buffer in `Drop`, then unlocks |

**Code:** `crates/crypto/src/secret.rs` — `SecretBytes`, the project's **only hand-written `unsafe`**.

- `shrink_to_fit()` *before* locking, so no later reallocation can silently move the secret to an unlocked page.
- Every `unsafe` block has a `SAFETY:` comment justifying pointer/length validity.
- If locking fails (e.g. low `RLIMIT_MEMLOCK`), it falls back to zeroize-only protection instead of panicking.
- `Debug` prints only the length — a stray `{:?}` in a log line cannot leak key bytes.
- A real Windows compile failure (no `mlock` there) drove the `cfg`-gated split.

### 5.5 Argon2id and HKDF

| KDF | Use when | Property | API |
|---|---|---|---|
| **Argon2id** | Input may be low-entropy | Deliberately slow and memory-hard | `derive_kek_argon2(input, salt)` — crate defaults: **19 MiB memory, t=2, p=1**, 32-byte output |
| **HKDF-SHA256** | Input is already high-entropy | Fast; derives independent per-purpose keys | `derive_key_hkdf(master, info, out_len)` |

Plus `random_salt()` (16 bytes). Tests cover determinism, salt separation, context separation, and no-panic across all lengths. *(Argon2id derives the key that protects each holder's share file in `sentinel-cli init` / `unseal-file`. HKDF is available for context-separated subkeys but is not yet used by the node.)*

### 5.6 Raft consensus

Raft gets a cluster to agree on an ordered log despite crashes and partitions: one **leader** per **term** accepts writes and replicates them; an entry is committed once a **majority** has it.

**Why hand-rolled instead of `raft-rs`/`openraft`:** a portfolio decision (implementing from the paper demonstrates understanding) and consistency with the project's preference for small, fully understood dependencies.

**Files (separated by concern):**

| File | Contents |
|---|---|
| `log.rs` | `ReplicatedLog` — 1-based indices, `append_new` (leader), `append_entries` (follower consistency check §5.3 + delete-conflicting-suffix), `entries_from`, `term_at` |
| `rpc.rs` | `RequestVote{Request,Response}`, `AppendEntries{Request,Response}` — all `serde`-serializable (JSON on the wire) |
| `membership.rs` | `Membership` (voters, and the old voters during a change), `Member`, quorum rules, the encoding of configuration entries |
| `state.rs` | `RaftState` — synchronous, no `async`, no timers, no I/O: vote granting, step-down, `become_candidate`, `record_vote`, `handle_append_entries` |
| `actor.rs` | Tokio actor owning one `RaftState`, driven by a mailbox; election timer, heartbeat ticker, `Transport` trait |

**Safety properties:**

| Property | How it is upheld | How it is tested |
|---|---|---|
| **Election Safety** — ≤ 1 leader per term | One vote per term; candidate's log must be at least as up-to-date | `SimWorld::check_election_safety()` across partition / heal / skew / reordering scenarios |
| **Leader Append-Only** | Leader only ever calls `append_new` (push) | Structural |
| **Log Matching** | `append_entries` rejects a mismatched `prev_log_term` and truncates conflicting suffixes | Log unit tests, and `SimWorld::check_log_matching()` after every step of the chaos runs |
| **State Machine Safety** — no two nodes apply different commands at one index | Only entries committed by a majority are applied; current-term rule for commit | `SimWorld` records the first command applied at each index and flags any later mismatch, including replays after a restart |
| **Leader Completeness** — a new leader already holds every applied entry | Election restriction (a candidate's log must be at least as up-to-date) | Checked at the moment of every election in the simulator (entries a leader has compacted are looked up in its snapshot) |
| **Snapshot consistency** — a snapshot holds exactly the entries the cluster committed, and a node's log, state machine and snapshot agree | A snapshot only ever covers *applied* entries; installs and restarts reconcile the log with the snapshot ([§5.13](#513-log-compaction-and-snapshots)) | `SimWorld::check_snapshot_consistency()` after every simulator step, including after crashes in the middle of a compaction or an install |

> **Scope:** the simulator checks all four Raft properties above, plus snapshot consistency, under partitions, crashes with restart, message loss, duplication and reordering (see [§5.11](#511-deterministic-simulation-testing) and [§11.2](testing.md#112-the-simulator)). One protection is covered by a unit test rather than the simulator: the "commit only entries of the current term" rule (Raft's Figure 8) cannot be reached from outside, because every leader appends a no-op and so an old entry always travels with a current-term one.

**Membership changes (phase 42a in the library, 42b in the node).** The set of voters can change while the cluster runs, by **joint consensus** (Raft paper §6):

1. The leader appends a *joint* configuration `C_old,new` to its log. Every node uses the newest configuration in its log from the moment it has it, committed or not. Under the joint configuration an election and a commit each need a majority of the old voters **and** a majority of the new ones, so neither group can decide alone, and two leaders in one term remain impossible at every step.
2. Once `C_old,new` commits, the leader appends `C_new` by itself. When that commits the change is done. A leader that is not in `C_new` steps down; it does not count its own copy toward a commit while it finishes the change.

Details that matter:

- A configuration entry is a log entry whose command starts with a reserved marker; the leader refuses client commands that start with it, and configuration entries are never handed to the state machine. The write-ahead log format is unchanged.
- A snapshot carries the configuration as of its last entry (snapshot file format `SNP2`; `SNP1` files still load, and an `InstallSnapshot` carries it too), so compacting the entry away loses nothing.
- One change at a time: a change is refused while another is under way, and before a new leader has committed an entry of its own term (until then it may not know the latest committed configuration).
- A node that joins is started with no voters (`spawn_raft_actor_joining`): it never stands for election, only follows, and becomes a voter when the configuration that adds it reaches it. A removed node stops standing for election once it has the entry that removes it; the leader keeps replicating to removed nodes until they hold it. Voters ignore vote requests from candidates outside their configuration, so a removed node that never learned of it cannot keep forcing elections. Since phase 44 (PreVote, below) a removed node that was cut off for a while does not raise its term while it is away, so it costs nothing when it returns.
- `RaftHandle::change_membership(voters, timeout)` returns once the final configuration has committed; `RaftHandle::membership()` reports the configuration in force.
- **Learners** (phase 42b). `RaftHandle::catch_up(node, timeout)` makes the leader replicate its log (or a snapshot) to a node outside the configuration, and returns once that node holds everything the leader had when the call was made. A learner never counts toward an election or a commit. Without this step a far-behind node would join the quorum at once: adding a fourth, empty node to three needs three of four to agree, so the cluster would stall until the new node had copied everything. Learners live only on the leader and are not in the log; a new leader forgets them, and the add has to be retried.

**Membership in the node (phase 42b).** `POST /sys/members` (admins; [§7.1](api.md#71-routes)) and `sentinel-cli members add|remove|list` drive the steps above on the leader:

1. The new node is started with `join = true` and `peers` listing the existing nodes. It has no vote and stands for no election. Its certificate must already be accepted as a peer by the others (`peer_cns`), so name future nodes in advance, or give every node certificate a shared `uri:` SAN and list that.
2. `members add --id 4 --addr https://host4:8443` on the leader records the address, catches the node up as a learner (up to 60 s; if it does not catch up, nothing is changed), then runs the joint-consensus change and answers once `C_new` has committed.
3. Each configuration entry carries the members' addresses, and every node copies them into its transport once a second, so the other nodes reach the new one without a restart or a config edit. A node's own entry carries no address when it was in the starting configuration; the others know it from their `peers`.
4. `members remove --id N` removes any node, the leader included: it steps down when the change commits, and another node takes over. A removed node keeps running but never stands for election again; stop it and delete its data.

**Replacing a node that lost its disk (phase 57).** Never start it again empty while it is still a voter: it has forgotten its log and, worse, whom it voted for, so it could vote twice in one term or help elect a leader that lacks a committed write. Remove it first, then add it back as a new node, under the same id if you like: `members remove --id N`; an empty data directory, `join = true`, and a certificate for its new address if that changed; `members add --id N --addr ...`; unseal it. It is caught up by a snapshot when the log has been trimmed. The other nodes find its new address in the Raft log, even after a restart with the old one in their `peers`. Their audit logs record that its own audit log started over, and they still hold copies of the lost one ([§5.23](#523-copies-of-every-nodes-audit-log-phase-55)). Steps: [§10.11](getting-started.md#1011-replace-a-node-that-lost-its-disk).

**What happens if it is started again anyway (phase 60).** Every node makes a random number, its *instance*, when its Raft directory is first used, and keeps it there (file `instance`), so a node whose directory was lost comes back with another one. Votes and answers between nodes carry it. The leader records the instance of each voter in the Raft log, next to the configuration, as soon as that voter has answered; recording is an ordinary entry, not a membership change. From then on another instance under the same id is not that voter:

- its votes and pre-votes are not counted, and it gets none;
- the leader keeps sending it the log, but does not count it for commits or consistent reads, so the cluster has one node less to lose until this is put right;
- once it has the log and finds another instance recorded for itself, it neither votes nor stands for election;
- the leader logs an error, `sentinel-cli members list` names it under `NOT COUNTED`, and `members add` answers that it must be removed first.

The leader never replaces a recorded instance by itself: only removing the node and adding it back does. If the right disk turns up after all, the node counts again as soon as it answers.

**What this does not cover.**

- A node that lost its directory before its instance was recorded: a cluster that has just been upgraded or started, or a voter that was down since then. The surviving nodes must have received the entry too.
- An old copy of the directory put back, or a copy of it used for a second node: both carry the instance of the original. Never restore a Raft directory from a backup.
- Nodes older than phase 60 check nothing and send no instance. Both versions work together, but the protection needs every node upgraded. If an older node leads a membership change, the recorded instances are dropped, and a newer leader records whatever it finds later.
- Going back to an older version: a node whose snapshot file already holds instances cannot be read by it, and a recorded node that no longer sends its instance is not counted by the others. Remove it and add it back.

Every request and its outcome goes into the audit log of the node that handled it, with the admin's identity. A change is refused with `409` while another is under way, `421` on a follower (membership is leader-only; it is not forwarded), `400` for an invalid set (an empty one, the only voter removed, a bad address).

**PreVote (phase 44).** Without it, a node that cannot reach the others (a partition, a dead link) stands for election on every timeout, alone, raising its term each time. When it comes back, its high term makes the healthy leader step down and a new election run, although nothing was wrong (the multi-container scenarios showed this, [§11.7](testing.md#117-the-multi-container-scenarios-phase-41)). With PreVote (Raft thesis §9.6) a node whose election timer fires first asks the voters whether they *would* vote for it at the next term, without raising its own term or voting for itself:

- A voter says yes only if the asked-for term is above its own, the asker's log is at least as up to date as its own, and it has **not heard from a leader within the minimum election timeout** (a leader never says yes). Answering changes nothing on the voter: no term, no vote, no timer.
- Only with a quorum of yes answers (both majorities during a joint change) does the node become a candidate and hold a real election. A node that is cut off, or whose log is behind, never gets that quorum, so it never raises its term.
- A PreVote is a `RequestVoteRequest` with `pre_vote: true` (`serde(default)`, so the field is ignored by and absent from older nodes). The receiving node answers it through `RaftState::handle_pre_vote`, and even the ordinary entry point never treats it as a vote. **Upgrade every node before relying on it:** a node from before phase 44 reads a PreVote as an ordinary vote request and adopts the higher term, exactly the disruption PreVote is meant to stop.
- An election takes one more round trip (the PreVote round), so a dead leader is replaced a little later.

**At most four AppendEntries in flight per peer (phase 44).** The leader used to send a new AppendEntries to every peer on each proposal and each heartbeat, whatever was still outstanding, so a slow or unreachable peer collected a pile of requests (each its own TLS connection over HTTP). Now each peer has at most `MAX_APPENDS_IN_FLIGHT` (4) outstanding. A send beyond that is held back and goes out as soon as a reply, or a failure, frees a slot; it then carries everything the peer is missing, up to the batch limit. Failed sends are counted too, so a peer that comes back is not left with no slots. Snapshots already went one at a time per peer.

**An append is bounded in bytes, not only in entries (phase 57).** A batch used to be up to 64 entries whatever their size, sent as JSON (up to four characters a byte) to a route that took 2 MiB. So a secret above roughly 500 kB could not be replicated at all, and a follower that had missed a few dozen 100 kB values could never catch up from the log. Because an append is also the heartbeat, a leader holding such an entry lost its followers, and the cluster changed leader every few seconds until one without the entry won ([§11.12](testing.md#1112-large-values-and-a-replaced-node-phase-57)). Now:

- A batch stops before `MAX_BYTES_PER_APPEND` (448 KiB of commands), but always carries at least one entry. Even in the worst case a full batch is under 2 MiB of JSON, so nodes from before phase 57 accept it too.
- One larger entry travels alone. The route accepts the largest command there is (4 MiB) at JSON's worst case, and an append above 2 MiB gets more than the shared client's 5 seconds, in proportion to its size. **An older follower still refuses an entry above its 2 MiB limit: upgrade every node before storing secrets above about 500 kB.**
- From 64 KiB of commands on, one batch at a time travels to a peer, and the heartbeats beside it carry no entries. Before, every heartbeat sent another copy of the outstanding batch, up to four at once, and a follower that needed longer than its election timeout to receive one heard nothing meanwhile and deposed the leader.
- A follower that refuses an append says where its log ends, and the leader continues there. Before, it went back one entry per refusal, sending a whole batch each time.
- **An answer counts only for the node it came from (phase 59).** The leader numbers each tracking of a peer, and starts a new one when a node is added. A request carries that number inside the leader (never on the wire, so mixed versions are unaffected), and an answer to a request from an earlier tracking changes nothing. Before, answers were matched by node id and term only, so a late one from a removed node was credited to the empty node that took its id ([§11.14](testing.md#1114-a-late-answer-from-a-replaced-node-phase-59)).
- An append a peer refuses is logged, with the status and the size. Before, it looked like an unreachable peer and nothing was logged.

**Linearizable reads (phase 36). By default a read is served from the node's own storage, so a follower a moment behind, or an old leader cut off from the majority that still believes it leads, can return a value older than a write the cluster has already acknowledged. A **consistent** read (`?consistent=true`, or every read with `linearizable_reads = true`) first gets a **read index** (Raft §6.4):

1. Only the leader can do this. Since phase 46 a follower asks the leader for the index ([§5.15](#515-forwarding-to-the-leader-phase-46)) and does the waiting in step 4 itself; before, it answered `421`.
2. The leader starts a fresh heartbeat round and waits until a majority (itself included) has answered a message of that round or a later one in its current term. That proves no newer leader existed when the read arrived. A leader cut off from the majority never gets there, and the read fails with `504`.
3. It also waits until it has committed an entry of its own term (the no-op it appends on election); until then its commit index may be behind what the previous leader committed.
4. Its commit index is the read index, less any no-ops and configuration entries at its end; the node waits until its state machine has applied it, then reads. (The state machine is never given those entries. Until phase 55 the read index was the bare commit index, so right after an election, before any write, it was the new leader's no-op, and every consistent read timed out until the next write.)

It costs one round trip to a majority, writes nothing to the log, and is tested with a leader isolated from a three-node cluster after the majority has elected a new leader and committed a write (it gets no read index), and through the HTTP handlers. Lease-based reads (no round trip, but relying on clocks) are not built.

### 5.7 The actor model — and the deadlock that really happened

An **actor** owns its state exclusively; everything else talks to it via a channel. No shared locks, no data races by construction.

**The bug:** an early `actor.rs` sent `RequestVote` RPCs on election timeout and then **awaited the replies inline**, inside the same loop that handles the node's own mailbox. If two nodes campaigned simultaneously, each blocked waiting for the other's vote while neither could answer — a genuine deadlock, reproduced against the buggy code before it was fixed.

**The fix:** vote requests are `tokio::spawn`ed as independent tasks that report back via the actor's *own* mailbox as `RaftMessage::VoteResult`. The loop never blocks on a peer. The regression test (`repeated_elections_do_not_deadlock_under_tight_simultaneous_timeouts`) runs 20 clusters with 30–60 ms election timeouts and requires a leader within 2 s each.

**A second bug, found the same way:** a single-node cluster (`peers: []`) could never elect itself, because the majority check lived only in the vote-*response* path, which never runs with no peers. Fixed (a lone node's own vote is a majority of one) with a regression test.

### 5.8 Mutual TLS (mTLS)

Ordinary TLS authenticates the server; **mTLS makes the server demand a CA-signed client certificate too**, and aborts the handshake otherwise.

- `crates/api/src/middleware/mtls.rs` builds a `rustls::ServerConfig` with `WebPkiClientVerifier` — client certs are **mandatory**; there is no config path that admits an anonymous connection.
- `main.rs` runs a raw `tokio-rustls` accept loop (not `axum-server`, which doesn't expose peer certificates the way this project needs) and bridges each connection into the Axum router via `hyper-util`.
- The client certificate's identity is read once per connection and attached to every request on it: its **Common Name**, its **URI subject alternative names**, and its **SHA-256 fingerprint** (`CertIdentity`), plus a display name (`ClientIdentity`, the CN, else the first URI) used for audit attribution. A certificate with neither a CN nor a URI SAN, or with a malformed SAN extension, is refused.
- **Naming identities (phase 35).** Each entry in a role list (`admin_cns`, `writer_cns`, …; the names are kept for compatibility) is one of:

  | Entry | Matches a certificate whose… |
  |---|---|
  | `name` or `cn:name` | Common Name is `name` |
  | `uri:spiffe://sentinel/app` | URI SANs include that URI (`sentinel-cli pki issue --uri …`) |
  | `sha256:<64 hex digits>` | DER encoding has that SHA-256 (`sentinel-cli pki fingerprint FILE`) |

  The CA can put any Common Name in any certificate, so two certificates with the same CN are the same identity to a CN entry. A URI SAN has the same property but is the usual place for a workload identity (SPIFFE IDs); a fingerprint names exactly one certificate, and has to be updated when that certificate is renewed. `allow_cn_identities = false` refuses plain and `cn:` entries at startup. A policy that mixes CN entries with URI or fingerprint entries logs a warning naming a CN entry.
- `ring` is installed as the process-wide crypto provider (`Once`-guarded) because `reqwest` pulls in `aws-lc-rs` and rustls 0.23 refuses to guess between two compiled-in providers.
- Cluster RPCs use the *same* listener — no weaker internal channel.

**Observed behaviour (real handshakes against generated certs):**

| Client presents | Result |
|---|---|
| Cert signed by the trusted CA | ✅ handshake succeeds, CN extracted |
| No certificate | ❌ `peer sent no certificates` (curl exit 56) |
| Certificate from an untrusted CA | ❌ `invalid peer certificate` (curl exit 56) |

### 5.9 Hash-chained audit log

Each entry's hash covers its own content **plus the previous entry's hash**, so changing, deleting, or forging any entry breaks every link after it.

```
hash = SHA-256( index (u64, big-endian)
              ‖ timestamp (RFC 3339 string)
              ‖ event (UTF-8 bytes)
              ‖ prev_hash (32 bytes) )          genesis prev_hash = 32 zero bytes
```

An explicit byte layout (not `serde_json`) is hashed, so the encoding is unambiguous and stable.

`verify()` walks the chain and reports the first break with its type:

| Error | Meaning |
|---|---|
| `HashMismatch { index }` | An entry's content/timestamp was altered |
| `BrokenLink { index, … }` | `prev_hash` doesn't match the real predecessor (e.g. a spliced forgery) |
| `NonSequentialIndex { expected, found }` | An entry was deleted or reordered |

**What it proves:** *tamper-evidence*, not tamper-prevention — someone who can rewrite the whole file consistently can recompute every hash. It defeats the realistic attack: editing one entry to cover tracks.

> **Persistence.** The node opens `audit_path` at startup, verifies the whole chain, and appends every new entry to it as one JSON line, fsync'd (since phase 45, concurrent secret operations share the fsync: [§5.14](#514-group-commit-phase-45)). A log that fails verification stops the node; a half-written final record from a crash is cut off and reported. If the file ever cannot be written, the chain is marked *degraded* and the secret endpoints refuse to operate until it is restored. `sentinel-cli verify` reads exactly this file. Truncation of the **newest** entries cannot be seen from the file alone; compare the tip hash against a copy recorded elsewhere (`--expect-tip`).

> **In memory (phase 62).** Only the newest entries stay in memory, between 1,024 and 2,048 of them; older ones are read from the file when another node asks for them. What is not archived yet ([§5.26](#526-archiving-old-audit-entries-phase-63)) is verified at startup. The dashboard's "verified" covers the entries in memory; `sentinel-cli verify` checks the whole log.

### 5.10 Rolling z-score anomaly detection

```
time ─► │ bucket │ bucket │ bucket │ … │ current (open) bucket │
         counts feed a rolling window of the last N closed buckets

mean = Σcᵢ / n          stddev = √( Σ(cᵢ − mean)² / n )     (population stddev)
z    = (current_count − mean) / stddev        flag if  z > threshold
```

| Parameter | Node default | Meaning |
|---|---|---|
| Bucket width | 1 s | Resolution of the rate signal |
| `max_history` | 60 buckets | Rolling baseline length |
| `z_threshold` | 3.0 | Std-devs above mean that counts as anomalous |
| `MIN_BASELINE_BUCKETS` | 5 | The baseline covers at least this many buckets; until that many have closed, the missing ones count as silence. **There is no warm-up** (phase 64) |
| `min_burst` (`anomaly_min_burst`) | 10 | Count floor — **a bucket with fewer reads than this is never flagged**, whatever its z-score |

Behaviours worth knowing:

- **Idle gaps count as zero buckets** — silence is part of the baseline. So is the time before the first read: a node that has just started is judged like one after a quiet spell, and a burst is flagged at its 10th read. Until phase 64 nothing was flagged in the first five seconds ([§11.19](testing.md#1119-the-auto-seal-right-after-a-start-phase-64)).
- **Flat baseline (stddev = 0):** *any* count above the mean is flagged (`z = ∞`) — which is exactly why the count floor exists. After a quiet spell the baseline is all zeros, and without a floor a **single ordinary read** scores as an infinite-sigma outlier: with the node's old settings (1 s buckets, 60-bucket window, `z = 3.0`) two reads 20 s apart gave `z = 4.36` and would have sealed the vault. A bucket now needs at least `anomaly_min_burst` reads before it can flag (the library default is 1, i.e. no floor; the node sets 10). An application that reads N secrets in one burst at start-up, or that normally reads N a second, needs a value greater than N, or it will seal its own vault: after a quiet spell, and since phase 64 also right after a node has started or when clients move to a node that has served no reads yet.
- **Worked example:** a baseline alternating 2 and 4 reads/second has mean 3, stddev 1, so with `z = 3.0` the current bucket is flagged once it exceeds `3 + 3×1 = 6` → on the **7th read** within that second.
- Detection fires *during* a burst, not after (tested: flagged well before 40 requests land).
- One detector covers **aggregate** node traffic, so a coordinated multi-identity attack still shows as one spike. Only **successful** reads count: lookups of names that do not exist (404), requests while sealed, and failed decryptions do not, so a client looping over made-up names cannot lock the vault.
- Time is passed in as an `Instant` parameter (never read internally), which makes the detector fully deterministic to test.

**`SealCommand`:** `{ reason, current_count, baseline_mean, z_score }`, encoded as the ASCII tag `SEAL:` + a binary payload ([§5.20](#520-the-binary-encoding-phase-52)) so a log applier can distinguish it from other commands without a shared enum (which would invert the crate layering).

### 5.11 Deterministic simulation testing

Instead of real sockets and real timers, `sentinel-sim` replaces the network and clock with programmer-controlled versions:

- **`SimTime`** — virtual milliseconds; a "30-second partition" costs microseconds of test time.
- **`NetworkConditions`** — symmetric partitions (`partition`, `heal`, `heal_all`), base latency, 0–3 ms random jitter (which naturally reorders in-flight messages), and a configurable percentage of messages **lost** or **delivered twice**.
- **`SimWorld`** — a discrete-event scheduler (binary heap ordered by `(time, seq)`) that drives the **production** `RaftState`: elections, `build_append_entries` / `handle_append_entries_response`, majority commit, `take_newly_committed`, and `RaftState::restore` for crashed nodes. Same seed + same actions ⇒ byte-identical results.

```mermaid
flowchart LR
    Q[("Event queue<br/>(time, seq)")] -->|pop earliest| P["process(event)"]
    P -->|"real RaftState methods"| S["RaftState x N"]
    S -->|"send()"| NET["NetworkConditions<br/>partition? latency + jitter"]
    NET -->|"schedule delivery"| Q
    P --> LOG["leadership_log<br/>(time, node, term)"]
    LOG --> CHK["check_all(): election safety,<br/>log matching, state machine safety,<br/>leader completeness"]
```

**Scenarios tested** (all seeded):

| Test | Asserts |
|---|---|
| Five nodes, no faults | One leader; every node applies the same commands in order |
| 2-node minority partitioned; leader isolated then healed; clock skew; heavy jitter; 4 partition/heal cycles | Election Safety, stepping down, convergence (the original election suite) |
| A deposed leader accepts a write while cut off | The orphaned write never commits, and is gone from the old leader's log after healing |
| A node misses 30 commands, then reconnects | It catches up completely and in order |
| 30% message loss, 25% duplication, reordering | Safety holds at every step; the cluster still commits; one history after the faults stop |
| Every node crashes at once, then restarts | No committed command lost or reordered; the cluster keeps working |
| The leader is crashed and restarted six times | Acknowledged commits survive |
| **200 random fault schedules** (proposals, partitions, heals, crashes, restarts, loss) | All four properties after every step; after recovery the cluster converges and commits a fresh command |
| Same seed twice | Identical commits, leadership history and event count, faults included |
| Each checker, fed a deliberately corrupted node | The checker **fails**, so a silent checker means something |

**Snapshot scenarios** (added in phase 20a, in `crates/sim/tests/snapshot_test.rs`):

| Test | Asserts |
|---|---|
| Periodic snapshots on every node during normal operation | Committed and applied history is identical to a run without snapshots; every node's log stays short |
| A node is cut off while the others compact | It is caught up by a real `InstallSnapshot` and ends with exactly the committed history |
| A node is only slightly behind a compacted leader | It is served from the retained tail; **no** snapshot is sent |
| A node dies after writing a snapshot but before trimming its log | The restart finishes the compaction; nothing is lost |
| A node dies in the middle of installing a snapshot | The snapshot is on its disk, its old log is not yet replaced; the restart repairs it and it converges |
| Every node restarts after compaction | No committed command lost |
| **200 random fault schedules** with snapshots at random moments, random retained tails, nodes dying mid-compaction and mid-install | All five properties after every step; the cluster recovers, commits a fresh command, and every node converges. The test also requires that snapshots were really taken, followers really installed them and nodes really died mid-install, so a run that never exercised the feature cannot pass |

**Membership scenarios** (phase 42a, in `crates/sim/tests/membership_test.rs`):

| Test | Asserts |
|---|---|
| The whole cluster is replaced one change at a time (3 → 5 → 2 → 3, the original leader removed) | Every write survives; the new nodes converge on the full history; the original nodes know they were removed |
| The leader crashes in the middle of a change | The change either completes under the next leader or never happened; never halfway |
| A node is cut off, removed, and comes back unaware | After at most one election the cluster settles and stays settled; the leader is a member |
| **100 random histories** with writes, partitions, loss, crashes and membership changes (adding fresh nodes, removing any node, the leader included) | All five properties after every step; the cluster recovers, commits a fresh write, and every voter of the final configuration agrees on it and on the history. The test requires that at least 200 changes were started across the runs |

*Not modelled:* disk corruption (the Raft storage layer has its own tests), Byzantine behaviour, and snapshots larger than one message.

### 5.12 Property-based testing and fuzzing

- **`proptest`** (stable Rust, runs in every `cargo test`): states a property over generated inputs and shrinks failures. **7 properties** — `decrypt` never panics on arbitrary/garbage bytes (two variants), encrypt→decrypt round-trips for arbitrary plaintext, `combine_shares` never panics on arbitrary shares, HKDF never panics, `split_secret` never panics across the full 0–255 threshold/total space (40 cases), Argon2 never panics across input/salt lengths (20 cases).
- **`cargo-fuzz`/libFuzzer** (nightly, long coverage-guided runs): `crates/crypto/fuzz/fuzz_targets/{decrypt,combine_shares,kdf}.rs` mirror the same boundaries. The fuzz crate is deliberately isolated from the workspace (own empty `[workspace]` table).

Why both: the property tests catch regressions on every commit; the fuzzers find inputs a human or random sampler wouldn't. `decrypt` is the highest-value target — it parses attacker-influenced bytes read back from storage.

### 5.13 Log compaction and snapshots

Without compaction the Raft log grows with every write and a node that was offline for a long time must replay all of it. The fix is the Raft paper's §7: the state machine takes a *snapshot* of itself at some applied index, and the log entries up to there are discarded.

**The library (phase 20a)**, `sentinel-consensus`, exercised by `sentinel-sim`:

- **A log with a base.** `ReplicatedLog` remembers the index and term of the last discarded entry (`snapshot_index`/`snapshot_term`); everything else is addressed as before. With nothing compacted the base is 0 and behaviour is unchanged (all earlier tests pass untouched).
- **Local compaction.** `RaftState::compact(upto)` discards entries up to `upto`, but only entries that have been **applied**: a snapshot is the state machine's state, so it cannot cover what the state machine has not seen.
- **Catching a follower up.** If the entries a follower needs were compacted, the leader's `needs_snapshot(peer)` is true, `build_append_entries` returns `None`, and the leader sends an `InstallSnapshotRequest` instead (one message, carrying the whole state). `handle_install_snapshot` decides what it means for the follower:

| The snapshot is... | Result |
|---|---|
| from a stale term | rejected |
| at or below what the follower has already **applied** | acknowledged and ignored (installing would roll the state machine back) |
| inside a log that agrees with it | installed; the entries after it are kept |
| contradicted by the log, or beyond everything the log holds | installed; the whole log is discarded |

  After an install the commit and applied indices jump to the snapshot's index; if the follower's commit index was already further ahead, the entries between are applied from the log exactly once.
- **Crash safety by reconciliation, not by a new log format.** A compaction is two steps: make the snapshot durable, then trim the stored log. A crash between them leaves a log that overlaps the snapshot. An install has the same gap. Rather than journaling compaction, loading **reconciles** the two (`ReplicatedLog::reconcile_with_snapshot`): the snapshot is authoritative, and stored entries are kept only where they provably agree with it (the log holds the snapshot's last entry with the same term, or already starts right after it). A log that stops short of the snapshot, or contradicts it, is discarded; a log that cannot be joined to the snapshot is reported as damaged. This is pure logic, so the simulator runs the same code after crashes injected at exactly those two moments.

**Persistence (phase 20b, step 1).** The store can now hold a snapshot, and it is the part where a crash costs data if it is done in the wrong order. `RaftStore` gained two calls that must be made in this order: `save_snapshot` (a `snapshot` file, written to a temporary file, fsynced, renamed over the old one, directory fsynced; carries a CRC and the term and index it covers) and then `rewrite_log` (the WAL is rewritten with only the entries after the snapshot, by the same temp-and-rename dance). Properties, each with a test:

- **A crash at any point loses nothing.** One test copies the data directory at five moments of a compaction (before, snapshot temp file half written, snapshot durable but log untouched, trimmed-log temp file half written, log trimmed) and restarts a node from every copy: all of them come back with the same log and the same retained entries.
- **The WAL says where it starts.** A trimmed WAL begins at `snapshot + 1`, an untrimmed one at 1; `load` reads the first record to tell which. No new record format and no migration: a WAL written before this phase loads exactly as before, and a WAL that starts anywhere other than 1 with no snapshot to explain it is refused as corrupt.
- **A damaged snapshot is a refusal to start.** Unlike a torn WAL tail, which is simply cut off, a snapshot that fails its checksum, is truncated, has an unknown format, covers nothing or cannot be read is an error, because the WAL no longer holds what it covered and starting "fresh" would silently drop committed data.
- **Leftover `*.tmp` files are ignored** and removed at startup; the real files are never half-written.
- **A snapshot cannot move backwards**, cannot exceed `MAX_SNAPSHOT_BYTES` (64 MiB, so that it can travel in one message and a corrupt file cannot make a node allocate without bound; larger fails loudly with `SnapshotTooLarge`), and the retained log must continue exactly after it.

**The actor (phase 20b, step 2).** The Raft actor drives all of this:

- **One ordered stream.** The state machine receives `ApplyItem::Entry` and `ApplyItem::Snapshot` on the same channel, so a snapshot arrives exactly between the entries before and after it. A state machine already at or past a snapshot's index ignores it.
- **Compaction is requested from outside.** Only the state machine can serialize itself, so after applying entry N it calls `RaftHandle::compact(N, image)`. Entries up to N are dropped and the image is kept to serve to followers. A request ahead of what was applied, or an image over 64 MiB, is refused and changes nothing; an index at or below the current snapshot is a no-op. If the disk fails the node stops, as for any other write.
- **Durable before visible.** A follower that is sent a snapshot saves it and trims its WAL *before* handing it to the state machine and *before* replying, so a leader never counts a snapshot the follower could lose. A local compaction saves the snapshot before trimming the log.
- **Restart redelivers.** A node with a snapshot on disk hands it to the state machine first, before any entry, because the state machine may not have installed it before the crash.
- **Leaders serve them.** When a follower's next entry has been compacted away, the leader sends the snapshot instead (also from heartbeats). It is one message per peer at a time, a failed send is retried only after a one-second delay (a 64 MiB message at heartbeat speed to a dead peer would be a self-inflicted outage), and a send that never returns is abandoned after 60 seconds. A node that was itself caught up by a snapshot, or restarted with one, can serve it when it leads.
- **A transport must opt in.** `Transport::send_install_snapshot` defaults to "unsupported", so existing transports compile, and a leader whose transport cannot carry snapshots keeps serving the followers that do not need one.

**The node (phase 20b, step 3).** The node uses all of the above:

- **The image.** After applying enough entries the state machine serializes every secret, *still encrypted*, plus `last_seal_index`, and asks Raft to compact (`RaftHandle::compact`). The key-encryption key, the key canary (installed from its file at start-up, not through Raft), the sealed state and the applied-index checkpoint are not in it. A node that is sealed can serve an image. It is bounded at 64 MiB; an image that would be larger is not taken, an error is logged, and the log keeps growing.
- **A seal must survive compaction.** Sealing only changes memory, so a node caught up by an image would skip a cluster-wide seal that replaying the log would have applied, and stay unsealed while the rest of the cluster is sealed. Each applied `Seal` therefore records its log index, the image carries the last one, and a node that installs an image with a seal newer than its own applied index seals itself and says so in the audit log. An in-process 3-node test isolates a node, commits writes, a delete and a seal, lets the others trim their logs, reconnects it, and checks it ends with the same secrets, without the deleted one, and sealed.
- **A tail.** The image is taken at the threshold, but the log is trimmed to it only after `snapshot_threshold / 10` more entries (at most 100) have been applied, so a follower that is only a little behind is served entries and not a whole snapshot.
- **Restoring.** The secrets are made to match the image exactly (stale keys deleted, the rest written) and the applied-index checkpoint is written last. It is not atomic, deliberately: a crash in the middle leaves the old checkpoint, Raft hands the same snapshot over again after the restart, and the restore starts over. Until it finishes, a read on that node can see a mixture of old and new secrets (reads were never linearizable). An image can name only `secrets/` keys: it can never overwrite the checkpoint or the canary, and anything else makes the node stop applying rather than carry on with state it cannot trust.
- **On the wire.** `POST /raft/install-snapshot` takes a binary body ([§5.20](#520-the-binary-encoding-phase-52)), with its own body limit and its own 120-second upload allowance (the shared client gives a request 5 seconds). The reply means "durable on this node's Raft disk and handed to the state machine", not "restored": the state machine installs it a moment later.
- **Metrics.** `sentinel_raft_snapshot_index` (gauge) and `sentinel_raft_snapshots_{taken,installed,sent}_total`, numbers only like the others.

**What does not exist yet, or is not verified:** chunked transfer for state larger than one message (so a vault whose encrypted secrets exceed 64 MiB cannot be snapshotted); more than one snapshot sent between hosts ([§11.12](testing.md#1112-large-values-and-a-replaced-node-phase-57)); and a mixed-version cluster: an old node has no `/raft/install-snapshot` route, so a new leader's snapshot to it would fail and be retried once a second. Upgrade every node before relying on snapshots, or set `snapshot_threshold = 0` meanwhile. Snapshots are **on by default**, a behaviour change for existing deployments.

### 5.14 Group commit (phase 45)

Every acknowledged write was made durable several times over, one fsync at a time: the leader's WAL, each follower's WAL, the storage commit of the value, a second storage commit of the applied-index checkpoint, and the audit record. With all of them done separately for each request, eight clients were barely faster than one ([§17.3](performance.md#173-what-the-numbers-say)). Group commit keeps each step durable but lets requests that arrive together share it. Nothing is acknowledged before it is durable; the change is only in how many requests one fsync covers.

- **The leader's log.** When the Raft actor takes a `ProposeAndWait`, it also takes every other proposal already waiting in its inbox (up to `MAX_PROPOSAL_BATCH`, 128), appends them all, and writes them to the WAL with one fsync, before any peer is sent them and before anyone is answered. Any other message found while gathering is handled next, in order. A follower already wrote everything in one AppendEntries with one fsync, and since phase 44 an AppendEntries carries everything pending.
- **The state machine.** The apply loop takes every committed entry already waiting (up to `MAX_APPLY_BATCH`, 256) and applies them to an in-memory overlay: a later entry in the batch reads what an earlier one wrote, which a compare-and-swap (`Replace`, `SetKeyring`, `Rekey`) depends on. The overlay's writes and the new applied index then go to storage as **one redb transaction** (`Storage::apply_batch`), so after a crash either the whole batch and its checkpoint are there or none of it is, and the batch is applied again from the Raft log. Before, an entry and its checkpoint were two commits. If the commit fails, the loop stops, as a failed apply always did, and nothing of the batch is visible. A batch ends where the next snapshot is due, so snapshots are still taken exactly every `threshold` entries. Waiting writers are told only after the commit.
- **The audit log.** A secret read, write or delete appends its record under the chain's lock but waits for the fsync **outside** it (`AuditChain::append_deferred`, `GroupSync`). One fsync runs at a time, and it covers every entry written before it, so a request whose entry another request's fsync already covered returns without syncing. A read is answered only once its record is durable; if the record cannot be made durable, the read is refused and the chain is marked degraded, so later secret operations are refused too. (Before, the read in flight when the disk failed was still answered.) Other audit events (seal, unseal, rekey, membership) still sync one at a time; they are rare.

No new setting is involved, and a single client sees no difference: its requests never wait together. Measurements are in [§17.6](performance.md#176-group-commit-phase-45).

### 5.15 Forwarding to the leader (phase 46)

Only the leader can append to the Raft log or confirm a read index, so a follower used to answer `421` to a write or a consistent read and leave the client to find the leader. Now the follower does the request itself and forwards only the one Raft step it cannot do:

- **A write.** The follower authorizes the client, encrypts the value under its keyring and encodes the command, exactly as the leader would. It then sends the encoded command to the leader's `POST /raft/forward/propose`, which proposes it, waits for a majority to commit it, and answers with its log index. The follower waits until its own state machine has applied that index, writes the audit record, and answers `200`, so the client reads its own write back from the node it asked.
- **A consistent read.** The follower gets a read index from the leader's `POST /raft/forward/read-index` and waits until it has applied up to it before reading its own storage (Raft §6.4). It costs one extra hop.
- **Who the leader is.** Raft now tracks the leader of the current term (`RaftState::leader_id`, `RaftHandle::leader()`): the node itself once elected, or the sender of a valid AppendEntries or InstallSnapshot. Any change of term forgets it until the new leader is heard from; a PreVote changes nothing. With no known leader (an election is under way), the follower answers `421` as before and forwards nothing.

**Why forward the Raft step and not the HTTP request.** Passing the client's request on would mean the leader acting for an identity it did not authenticate: it would have to trust a node to say "this is from `app-writer`". Here the leader never acts for a client. What it receives is a peer's request, authorized like every `/raft/*` route by the peer certificate allow-list. The client's operation is authorized, encrypted and audited on the follower, which holds the same key and the same policy. A peer could already put any entry in the log by winning an election, so accepting commands from peers gives a node no power it did not have. The leader still refuses bytes that are not a command it understands, and the reserved marker of configuration entries.

**No loops, no double hops.** The two forwarding routes call Raft directly and never forward again: a node that has stopped leading answers `421`, and the client gets `421`.

**Outcomes the follower cannot know.** If the leader cannot be reached once the request may have left, or does not answer in time, the write may or may not have committed. The follower answers `504`, as a leader does when a commit times out, and writes no audit record of a completed write. A leader that answers `421` (it lost the leadership in between) gives `421`, and one that answers `503` (the entry was discarded by a new leader) gives `503`.

**What is not forwarded.** Maintenance that reads this node's state and then proposes a compare-and-swap of it: `/sys/rotate`, `/sys/rewrap` (a real run), `/sys/rekey` and `/sys/members`. On a follower a moment behind, the swap would silently not apply, so these still answer `421` off the leader, and `/sys/rotate` now checks this before changing anything. Plain (non-consistent) reads were never forwarded; they are served from the follower's storage, as before.

**Counters.** `sentinel_forwarded_writes_total` and `sentinel_forwarded_reads_total` on the follower.

### 5.16 Audit tip anchoring (phase 47)

The hash chain ([§5.9](#59-hash-chained-audit-log)) shows any change *inside* a node's audit log, but not that its newest entries were cut off: a shorter chain still verifies. What exposes that is a copy of the tip held somewhere the node's custodian cannot rewrite. Each node already has such a place: the other nodes.

- **Anchoring.** Every `audit_anchor_interval_secs` (60 by default), a node whose log has grown since its last anchor proposes `Command::AnchorAudit` with its chain's first hash (which chain it is), its length and the hash of its last entry. A follower forwards it like any write. An idle node proposes nothing, so an idle cluster adds nothing to the log.
- **Holding.** Every node applies it to `sys/audit-anchor/<node>`, so every node holds every node's latest anchor. Snapshots carry them (image version 3; a version-1 or -2 image leaves them alone). Applying is deterministic: the same chain only moves forward (a shorter anchor of it is kept out and noted in the applying node's audit log), and a different chain replaces the old one, with a note on every node: "audit log of node N started over: its previous log had L entries, tip T".
- **Checking.** Before anchoring, a node compares its own log with the anchor the cluster holds for it. If its log is shorter than the anchored length, or its entry at that position has another hash (the log was cut and rebuilt, which the chain alone would not show), that is a **mismatch**. The node logs an error, `/readyz` turns not-ready with the reason, `sentinel_audit_anchor_mismatch` is 1, and `GET /sys/audit-anchors` says why. It stops anchoring, so the evidence stays as it is. It keeps serving: detecting is the point, not taking a node out, and an operator decides what to do.
- **A new log is not a mismatch.** A node started on a new data directory, or whose log was moved aside, has a new first entry: a new chain. Its next anchor replaces the old one, and every node records the restart with the old chain's length and tip. So deleting a log outright is on the record too, on the other nodes.

**What it cannot show:** entries cut off since the last anchor (at most one interval's worth), and the logs of a whole cluster rewritten together. Since phase 54, checkpoints kept outside the cluster cover a whole cluster rewritten together ([§5.21](#521-audit-checkpoints-outside-the-cluster-and-one-merged-view-phase-54)).

**Upgrading:** a node from before phase 47 cannot decode the anchor command and notes each one in its audit log as undecodable, and cannot read a version-3 snapshot. Upgrade every node, or set `audit_anchor_interval_secs = 0` until the last one is upgraded.

### 5.17 Certificate revocation without a restart (phase 48)

mTLS ([§5.8](#58-mutual-tls-mtls)) accepts any certificate the CA signed until it expires. Taking one back used to mean adding its serial to `revoked_serials` in every node's config and restarting every node. Now a node can be given a **certificate revocation list**, the standard X.509 one, and it re-reads it while it runs.

- **Making one.** `sentinel-cli pki crl --ca pki --out crl.pem --revoke-cert pki/app.crt` (or `--revoke <hex serial>`) writes a CRL signed by the CA key. Run against an existing file, it keeps every certificate that file revokes and raises the CRL number by one. With no `--revoke` at all it writes an empty list, which is what a node is first given.
- **Using one.** Set `crl_path` and copy the file to every node. At startup the CRL must load, or the node does not start. Every `crl_reload_secs` (30) the node reads it again. A newer list takes effect at once: new connections are refused after the handshake, and on connections already open the very next request gets `401`. Every request is checked, not only the first. Each refusal counts in `sentinel_revoked_refusals_total`, and the first per certificate per minute is written to the audit log. `revoked_serials` still works, on the same paths.
- **What a node accepts.** A list whose signature verifies against a CA in `ca_cert_path` with the CRL's issuer name, where that CA may sign CRLs. It must come from the same CA as the list in force, with a higher CRL number (or, without numbers, a later issue date). An older list would un-revoke what was revoked since, so it is refused. Revocation is by issuer and serial, since a serial is unique only within its CA.
- **What it does with a bad one.** If the file cannot be read, does not parse, does not verify, or is older, the list in force **stays in force**. The node logs an error, writes it to its audit log once, and `/readyz` turns not-ready with `sentinel_crl_problem` = 1 until a good file is in place. A list past its own next update is still enforced, because refusing every client would take the cluster down. It is reported the same way, so it gets renewed.
- **Why the check is in the node, not the TLS library.** The handshake and every later request must ask the same question of the same list. A list swapped inside the TLS configuration would leave open connections unchecked.

**Limits.** Nothing fetches the CRL and there is no OCSP. A node that has not been given the new file still accepts the certificate, so copy it everywhere, keep `--days` short, and watch `sentinel_crl_problem`. A new CA needs a restart, because a list from another CA never replaces the one in force while running.

### 5.18 The cluster's revocation list (phase 49)

Copying a file to every node ([§5.17](#517-certificate-revocation-without-a-restart-phase-48)) leaves a gap: a node that was missed, or was down at the time, still accepts the certificate. The cluster can now hold the list itself.

- **Pushing one.** `sentinel-cli crl push --file crl.pem` (or `POST /sys/crl` with `{"crl": "<hex of the file>"}`, admins only) sends a CRL that `pki crl` wrote to any node. That node checks it: the signature must verify against its CAs, and the list must be newer than the cluster's, by the rule a reload follows. It then commits the list through Raft (a follower hands it to the leader, [§5.15](#515-forwarding-to-the-leader-phase-46)), so a majority holds it before the push succeeds.
- **Every node applies it the same way.** The state machine stores the list only if its signature verifies and it is newer than the one the cluster holds for that CA ([§5.19](#519-one-list-per-ca-phase-50)). Otherwise it skips it, and every node's audit log says why. The decision does not depend on a node's own CA file, so it is the same on every node. Snapshots carry the lists, so a node that catches up from a snapshot gets them too. An image from an older leader leaves alone what it does not know about.
- **Every node verifies it before enforcing it.** Each node looks for a new cluster list every 2 seconds (the node that took the push does so at once), and at startup. It checks the signature against its own `ca_cert_path` and enforces the list exactly as it enforces a file: at the handshake and on every request. A stored list that does not verify on a node is refused there. The last good list is kept, and `/readyz`, `sentinel_crl_problem` and `GET /sys/crl` report it.
- **Both lists, kept apart.** A node can have a `crl_path` file and the cluster's list at the same time. A certificate either list revokes is refused. Each list moves forward on its own, so a file with a high number never blocks a push, and the reverse. `GET /sys/crl` and `sentinel-cli crl status` show every list, and any problem.

**Limits.** Nodes from before phase 50 cannot decode the command that carries a list and skip it, so upgrade every node first. There is still no OCSP.

### 5.19 One list per CA (phase 50)

Phase 49 kept one list for the whole cluster, so a cluster could not change its CA: the new CA's list was refused as long as the old one was stored. The cluster now keeps **one list per CA**, and a node can trust several CAs at once.

- **A CA is its key, not its name.** A CA and its replacement often have the same name (`sentinel-cli pki ca` calls every CA "Sentinel CA" unless told otherwise), and a certificate revocation list only names its issuer. A push therefore carries the public key of the CA that signed the list, which the node taking the push found by checking the signature against its `ca_cert_path`. The state machine checks the signature against that key itself, with the same result on every node, and stores the list under the key's SHA-256 (`sys/crl/<id>`). Each CA's list has its own numbers.
- **A list whose CA a node does not trust** is kept but not in force on that node. It is not needed there, since the node accepts no certificate of that CA, and it is not a problem. `crl status` shows it as "not in force".
- **The list phase 49 stored** (`sys/crl`) stays in force. The first newer list its own CA publishes replaces it.
- **Revocation is still by issuer name and serial**, as a certificate does not say which key signed it. If two CAs have the same name, a serial that either one revoked is refused from both. Serials are random, so this matters only if someone chose them by hand.

**Changing the CA.** `ca_cert_path` may hold several CA certificates, one after the other, and so may the CLI's `--ca` file. (Before phase 50, a node checked incoming connections against all of them but used only the first one to check its peers, so a cluster with two CAs could not talk to itself.)

1. Put the old and the new CA in every node's `ca_cert_path`, and restart the nodes one at a time.
2. Issue new certificates from the new CA and put them in use, node by node and client by client. Give every client the file with both CAs first.
3. If certificates were revoked, push a list from each CA (`pki crl`, `crl push`). Neither touches the other.
4. Take the old CA out of every node's `ca_cert_path`, and restart the nodes one at a time. Its list is then no longer in force, and nothing accepts its certificates.

**Limits.** A change of `ca_cert_path` still needs a restart. The `crl_path` file holds one CA's list, and moving it to another CA needs a restart too. The stored list of a CA nobody trusts any more is never removed. It costs its own size, and nothing else.

### 5.20 The binary encoding (phase 52)

Everything Sentinel stores or sends in binary goes through one small crate, `sentinel-codec` (`crates/codec`): Raft log records, membership commands and the hard state, state machine commands, snapshot images and the `InstallSnapshot` body, the sealed keyring, every envelope, the unseal canary, key shares and seal commands. Until phase 51 this was `bincode` 1.x, which is no longer maintained.

**The same bytes.** Replacing an encoding usually means migrating everything already written. Here it does not: the codec writes and reads exactly the bytes `bincode` 1.x did in the one configuration Sentinel ever used (fixed-width integers, little-endian). So data written by any earlier release reads unchanged, and nodes of phase 51 and phase 52 can be in one cluster during a rolling upgrade. The format is short enough to state whole: integers and floats at their fixed width, little-endian; `bool` one byte, 0 or 1; strings, byte strings, sequences and maps as a `u64` length, then their contents; `Option` as a 0 or 1 byte, then the value; structs, tuples and arrays as their fields in order, with no names and no length; an enum variant as its index as a `u32`, then its fields. The format does not describe itself, so serde features that need that (`untagged`, `flatten`) are refused with an error rather than misread.

**Decoding is strict, and bounded by its input.** A byte that is neither 0 nor 1 where a `bool` or an `Option` tag belongs, an unknown enum variant, a string that is not UTF-8, or input that ends in the middle of a value is an error. No length is trusted before the bytes it promises are there, so a hostile length cannot make a node allocate more than it received.

**One change in behaviour: size limits now hold when decoding too.** The node's decoders name a size limit (a command, a log record, a snapshot image, a share, a canary). `bincode` 1.x applied a limit only when encoding: decoding from memory, it ignored the limit, so these limits never did anything on the way in. The codec applies them both ways. Nothing that was written can be refused because of this: each limit is at least as large as anything encoded under the same limit, and at least as large as the input caps that come before it (a record's frame length, a request's body limit, a share's hex length).

How it was checked is in [§11](testing.md#tests-by-crate) (phase 52): byte-for-byte comparisons with `bincode` 1.3.3, and a rolling upgrade from phase 51 on real data.

### 5.21 Audit checkpoints outside the cluster, and one merged view (phase 54)

Anchoring ([§5.16](#516-audit-tip-anchoring-phase-47)) stops one node from cutting its own log, because the other nodes hold its tip. It cannot stop someone who controls every node: they can rewrite every log and every anchor together, and the result is consistent. What exposes that is a copy of the anchors kept where those people cannot write.

- **Taking a checkpoint.** `sentinel-cli audit checkpoint --out checkpoints.jsonl` (with the usual node flags, as an admin) reads `GET /sys/audit-anchors` from one node and appends one line to the file: when it was taken, which node answered, and every node's first hash, length and tip. Each line holds the SHA-256 of the line before it, so a line changed, removed or inserted in the middle shows, and the command prints the new line's hash. A node that reports an anchor mismatch is refused: its log disagrees with the cluster, which is a thing to investigate first. Keep the file outside the cluster and its operators' reach: a git repository other people can see, a write-once bucket, a ticket. Run it on a schedule.
- **Checking a log.** `sentinel-cli verify LOG --checkpoints checkpoints.jsonl [--node-id N]` checks the log against every anchor of its chain in the file: the log must reach that length and hold that entry there. A log cut back below a checkpoint, or cut and rebuilt (it still verifies on its own), fails; so does a log that no checkpoint holds, and with `--node-id` a log passed off as another node's.
- **One view.** `sentinel-cli audit merge --log 1=a.jsonl --log 2=b.jsonl --log 3=c.jsonl [--checkpoints FILE] [--out merged.jsonl]` verifies every log (and checks each against the checkpoints), then writes all entries as JSON lines in time order: node, index, timestamp, event, hash. Each node's own order is kept even where its clock stepped back. Nothing is written unless every log passes.

**What it cannot show:** changes made before the first checkpoint, and entries cut off since the newest one; how often to take one decides that. The file itself can be cut back at the end, or replaced, by whoever holds it; that is why it belongs elsewhere, and why the newest line's hash is worth keeping in a second place. A checkpoint is only as honest as the node it was read from at that moment. The logs themselves are still kept per node, not replicated: a node's log that is lost is lost, though the checkpoints and the other nodes' records say it existed and how long it was.

### 5.22 Connections that never finish their handshake (phase 54)

A node gives a new connection 10 seconds to complete its TLS handshake, and lets at most 512 connections be in their handshake at once; one more is closed at once, with a warning in the log at most once a minute. Before, a client could open connections and say nothing, holding a file descriptor each for as long as it liked. When the process ran out of descriptors, accepting a connection failed, and that error ended the node: any client that could reach the port, certificate or not, could stop it. A failed accept is now logged and retried after a short pause, up to a second.

While 512 idle connections are held, new clients are refused too, for up to 10 seconds: the limit bounds the damage, it does not tell good clients from bad ones before their handshake. Limits per source address, if needed, belong in front of the node (a firewall or load balancer).

### 5.23 Copies of every node's audit log (phase 55)

Anchors and checkpoints show that a node's log was cut or rewritten; they cannot bring back a log whose disk is gone. So every node keeps a copy of every other node's log, in `<audit_path>.replicas/node-<id>.jsonl`, in the same format as the original.

- **Copying.** Every `audit_replication_interval_secs` (30 by default), a node asks each peer for the entries it does not have yet (`GET /raft/audit-log`, peers only, up to 1,000 per request, repeated until it has caught up), starting one entry back, at the last one it already holds.
- **Checking before writing.** That first entry must be the one it holds (otherwise the peer's log was rewritten); the new entries must continue the chain from there, each hash recomputed; the peer must answer as itself; a peer whose log is shorter than the copy has had entries removed; and the copy must agree with the anchor the cluster holds for that peer. On any of these the copy is left exactly as it is, because it is the evidence. The node logs the problem, writes it to its own audit log (once per new problem), and reports it in `GET /sys/audit-replicas`, `sentinel-cli audit replicas` (which then exits non-zero) and `sentinel_audit_replica_problems`. It tries again each round, and the problem clears when the peer's log is in order again.
- **A new log is not a problem.** A peer that starts a new log (another first entry) gets a new copy; the old one is kept as `node-<id>.<n>.jsonl`, and the change is recorded.
- **Recovering a lost log.** Stop the node, put another node's copy of its log in place of its `audit_path` (and the copy's `node-<id>.jsonl.archive` directory, if there is one, in place of `<audit_path>.archive`), and start it. The chain continues from there and is checked against the node's anchor as usual. `sentinel-cli verify` and `audit merge` read copies like originals.

A node keeps positions in each copy, not its entries, and verifies a copy once after a start, in the background (phase 62). A long copy is archived like the original (phase 63).

**What it cannot hold:** the entries a node wrote after the last round before it was lost (at most one interval's worth, unless the peer was unreachable longer). A node whose copies all live on the same machines as the original gains nothing; the copies matter because nodes run on separate disks.

**Upgrading:** a peer from before phase 55 has no `/raft/audit-log` route; until it is upgraded, the others keep no copy of its log and treat it like an unreachable peer: a debug log line each round, not a problem (no gauge, no audit entry). A copy that stops growing therefore does not by itself raise an alarm; compare its length with the anchor in `GET /sys/audit-anchors`.

### 5.24 Auto-unseal through AWS KMS (phase 55)

A node starts sealed and waits for a quorum of key holders. That is the point of the quorum, and also why a restart at 3 a.m. needs people. Auto-unseal is an opt-in alternative for restarts: a restarted node asks AWS KMS to decrypt a copy of the root key that KMS encrypted earlier.

- **Configuring.** `auto_unseal_kms_key_id` (and `aws_region`, or `AWS_REGION`, or the instance's region from the EC2 metadata service). Credentials come from `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`, or from the instance's IAM role (IMDSv2). The node needs `kms:Encrypt` and `kms:Decrypt` on that key and nothing else. `kms_endpoint` names another endpoint (a VPC endpoint, or a stand-in for tests); `http://` is refused except on a loopback address, because the decrypted root key comes back in the answer. The client is written in-house (Signature Version 4, checked against AWS's published test vectors), not the AWS SDK.
- **Arming.** `sentinel-cli auto-unseal arm` (`POST /sys/auto-unseal`, admins) on an unsealed node. The node has KMS encrypt the root key, bound to an encryption context naming the vault's key canary, decrypts the result once to prove the round trip, and commits it through Raft with the log index it is armed at. Every node holds it; snapshots carry it (image version 6). Nothing is armed until an admin does it, even on configured nodes.
- **Unsealing.** A configured node tries at start-up and every 10 seconds until it is unsealed, by this or by shares. Before each try it catches up with the cluster: it gets a read index from the leader, confirmed by a majority, and waits until it has applied it, so it acts on the cluster's current arming, seal marker and canary rather than on what it held when it stopped. Until it can (no leader yet, no majority reachable) it waits and tries again every second; a node cut off from the majority never unseals itself. It decrypts the copy and checks the result against the canary before using it. It never tries again while it keeps running: a node sealed while running (`POST /sys/seal`, or the anomaly detector) stays sealed until it restarts.
- **A seal disarms it.** If a cluster-wide seal or a rekey was committed after the arming, a restarted node does not unseal itself: the key holders unseal with their shares, and an admin arms it again. So a seal cannot be undone by restarting nodes. A rekey also changes the canary, so the old copy no longer matches its encryption context either.
- **Disarming.** `sentinel-cli auto-unseal disarm` (`DELETE /sys/auto-unseal`) removes it from the whole cluster, sealed or not. `sentinel-cli auto-unseal status` shows whether it is armed, whether a seal has disarmed it, and this node's last attempt; `sentinel_auto_unseal_problem` is 1 while a configured node's attempts fail (KMS unreachable, access denied), and `sentinel_auto_unseals_total` counts successes.

**The threat model changes.** Without auto-unseal, unsealing needs K key holders. With it armed, anyone who can both read a node's storage (where the encrypted copy lives) and have KMS decrypt with that key can recover the root key; AWS account administrators, and whoever controls the node's IAM role, are now in a position to unseal. The shares still work and stay the way back. Restrict the key policy to the nodes' roles, require the encryption context in it, log KMS use with CloudTrail, and keep auto-unseal disarmed where that trade is not wanted. See [security.md](security.md) item 22.

**Upgrading:** a node from before phase 55 cannot decode the arming command (it notes it as undecodable) and cannot read a version-6 snapshot. Upgrade every node before arming.

### 5.25 Checkpoints in a public transparency log (phase 58)

A checkpoint file ([§5.21](#521-audit-checkpoints-outside-the-cluster-and-one-merged-view-phase-54)) moves the problem: whoever holds the file can cut its newest lines off, or write a new one. A transparency log takes that away. It is an append-only log run by somebody else, whose every state is signed, so an entry cannot be removed or backdated without the log itself cheating in public. [Rekor](https://docs.sigstore.dev/logging/overview/), Sigstore's log, is the default; it already holds this project's release signatures.

- **Publishing.** `sentinel-cli audit publish --checkpoints checkpoints.jsonl --key log.key` signs the newest line (ECDSA P-256) and sends the log three things: the line's SHA-256, the signature and the public key. **Not the checkpoint**, so no node ids, log lengths or tips. Each line names the one before it, so one entry covers every line up to it.
- **Checking the answer.** The log's answer is not trusted as it comes. The CLI checks the log's signature on the entry and its time, its signature on the tree's head, and the inclusion proof that leads from the entry to that head (RFC 9162), against a key built into the CLI. Only then is the answer kept, in `checkpoints.jsonl.receipts`.
- **Checking later, offline.** `audit check-published --key log.key.pub` repeats all of that from the receipts and requires every published line to still be in the file. A file cut back or replaced fails. So does `audit publish`, which will not continue such a file.
- **Checking later, online.** With `--online` it also searches the log for everything signed with the key. That catches the file **and** the receipts cut back together, and makes up for lost receipts. Whoever checks needs only the checkpoint file and the public key.
- **Another log.** `--log-url` and `--log-key` name any log that speaks Rekor's v1 API, a private one for example.

The signing key belongs with whoever takes the checkpoints, not on a node, and should sign nothing else: `--online` treats anything else signed with it as a missing checkpoint. If it is changed, give `check-published` both public keys.

**What it cannot show:** anything before the first publication or after the newest one. A search comes from the log unsigned, so a log that hides an entry from it is not noticed (the CLI warns when receipts are missing from it, and receipts themselves need no search). The CLI also does not check that the log's tree today extends the tree it saw before; other people monitor Rekor for that. A stolen key lets the thief add entries, never remove any.

**Why Rekor v1.** Version 2 runs beside it, but has no search, and its address changes from time to time. Version 1 is still the default log, and Sigstore has promised a year's notice before it stops taking entries. Receipts stay checkable offline after that.

### 5.26 Archiving old audit entries (phase 63)

An audit log only grows, and a node verifies its log before it answers, so every restart used to take longer than the one before. Now a log file that has `audit_archive_entries` entries (100,000 by default, about 36 MB) is closed, compressed and put aside, and a new one is begun.

- **Where.** In `<audit_path>.archive/`: one `<first entry>.jsonl.gz` for each closed file, and `index.jsonl`, which says for each which entries it has, the hashes at both ends, its size and SHA-256. The copies of other nodes' logs are archived the same way, next to each copy.
- **Still one chain.** Entry numbers go on, and the first entry of the new file names the hash of the last archived one. Anchors, checkpoints and copies name entries by number and hash, so nothing changes for them, and nodes send each other the same messages as before.
- **When it is checked.** Before a node answers, it verifies the live file and that it continues the archived part; if not, the node does not start. The archived entries are verified in the background, after every start and once a day. A part that is missing or changed is an error in the node's log, an entry in its audit log, `sentinel_audit_archive_problem 1`, and `/readyz` not ready until a later check finds it in order.
- **Reading it.** `sentinel-cli verify` and `audit merge` take the path of the live file and read the archived part with it. They read one entry at a time, so memory does not depend on the length. Without Sentinel: `zcat <audit_path>.archive/*.jsonl.gz | cat - <audit_path>` is the whole log as one file.
- **Crashes.** Closing, compressing, listing and deleting the uncompressed file are separate steps, each synced before the next. Stopped anywhere, the next start goes on from there; no entry is ever only in a file that is not synced. (In v0.2.5 a copy loaded again while it was being compressed could be damaged; see [§11.18](testing.md#1118-archived-audit-logs-phase-63). If a node reports that its copy of another node's log cannot be used, stop it, move `node-<id>.jsonl` and `node-<id>.jsonl.archive` out of `<audit_path>.replicas/`, and start it: it makes a new copy.)
- **If it cannot archive** (no space, no permission), entries go on being written to the file as it is. The node logs a warning, sets the same metric, and tries again.

**What changes for you.** An entry changed far back in the log used to stop a node from starting. In the archived part it no longer does: the node starts, and reports it moments later. Back up the directory together with the file; one is not whole without the other. Nothing is ever deleted, so the logs still grow, about five times more slowly. To begin a new log, move both aside.

**Upgrading and going back.** A log from an earlier version becomes the first archived part once it is long enough. Versions up to 0.2.4 refuse to open a log that has an archived part. To keep the way back open during an upgrade, set `audit_archive_entries = 0` until it is over. To go back later, stop the node, put the log together as shown above, and move the directory aside.
