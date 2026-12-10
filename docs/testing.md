# Testing, fuzzing and verification

[← Back to the README](../README.md) · [Documentation index](README.md)

## 11. Testing, Fuzzing & Verification

### 11.1 Test inventory

| Area | What is proven |
|---|---|
| Crypto | Round trips; wrong key, tampered ciphertext and a different associated-data context fail closed; Shamir for every subset; property tests (no panics on arbitrary input; AAD binds the context) |
| Stored values | A value opens only under its own name and key; a copy into another name's slot is refused by the handler; legacy values open only when allowed, are counted and audited; every single-bit flip fails closed; garbage never panics |
| Key canary | Only the right key verifies; wrong lengths and tampering do not panic |
| Key changes | A rotation adds a term, new writes use it, older values still read; a full rekey keeps every value readable and the leader on the new key; wrong current shares, new shares that do not match the new canary, and a rekey to the same key change nothing; refused while v1/v2 values remain; the `Rekey` command applies only when keyring and canary both match, seals the node, and finishes when replayed after a crash between its two writes |
| Raft state machine | Vote rules, log rules, commit only by current-term replicas (Figure 8), one-step back-off per rejection, reordered/duplicated/stale replies |
| Raft membership | Joint configurations need both majorities for votes and commits; a follower uses a configuration as soon as it has it and drops it if the entry is overwritten; a leader that removes itself steps down only when the final configuration commits; unsafe or invalid changes are refused; removed nodes keep getting the log until they hold their removal; the configuration survives compaction, `InstallSnapshot`, restarts and the old snapshot file format; an actor cluster adds a joining node and then removes its leader without losing a write; a learner gets the log but never counts toward a quorum, and a joining node is caught up as one before it is added (phase 42b); the node's `/sys/members` routes are admin-only and refuse an impossible change before doing anything |
| Raft actor | Real multi-node clusters over a network that can be cut: ordering, catch-up, a deposed leader's write never applied, a leader cut off from the majority gets no read index, fail-stop on disk failure, restart of the **whole cluster** loses nothing, a restarted node cannot vote twice |
| Persistence | CRC-checked WAL, torn-tail recovery, a damaged vote file is refused rather than read as zero |
| Authorization | Every role against every route group; an identity with no role; denials audited once; the original `/raft/*` hole |
| Audit | Tampered/deleted/reordered entries detected; torn tail recovered; a failing disk degrades the log; tail truncation shown to be detectable **only** by an external tip |
| Provisioning | Any threshold of holders rebuilds a key that opens the canary, fewer cannot; never overwrites key material; certificates chain to the CA with the right identity and usages |
| Simulator | See below |

### Tests by crate

This table is the only place the test counts are written down. CI (the `build and test (ubuntu-latest)` job) runs `scripts/check-test-count.sh`, which adds up the `passed` counts of `cargo test --workspace` and fails if they do not match the total below, so update this table in the same change that adds or removes tests.

| Crate (package) | Tests (unit + integration files) |
|---|:-:|
| `sentinel-crypto` | 36 + 8 property |
| `sentinel-storage` | 14 |
| `sentinel-audit` | 27 + 5 |
| `sentinel-consensus` | 164 |
| `sentinel-hardware` | 5 |
| `sentinel-anomaly` | 18 |
| `sentinel-node` | 193 |
| `sentinel-sim` | 26 + 8 + 4 + 7 + 8 |
| `sentinel-cli` | 50 + 2 |

<!-- the CI check reads the next line -->
**Total: 575 tests, all passing; `cargo clippy --workspace --all-targets -- -D warnings` is clean.**

### 11.2 The simulator

`sentinel-sim` drives the **same `RaftState`** as the production actor on a discrete-event scheduler with virtual time. It adds replication, node **crashes with restart from persisted state**, message **loss, duplication and reordering**, and checks four Raft properties after every step: election safety, log matching, state machine safety, and leader completeness. 200 random fault schedules run in the suite, each followed by a recovery phase that must converge and commit a fresh command; identical seeds reproduce identical histories. Since phase 42a the cluster's membership can change during a run too: 100 more random histories add and remove nodes (the leader included) while the faults go on ([§5.11](concepts.md#511-deterministic-simulation-testing)).

The checkers are themselves tested: each has a test that deliberately corrupts a node and requires the checker to fail.

**Mutation results** (deliberately breaking the production consensus code):

| Bug introduced | Caught by |
|---|---|
| Followers never truncate conflicting entries | simulator (log matching) |
| Election restriction removed | simulator (leader completeness) |
| A node may vote for several candidates in a term | simulator (election safety) |
| Commit on a minority | simulator (state machine safety) |
| Commit old-term entries by counting replicas (Figure 8) | consensus unit test only: every leader appends a no-op, so a replica of an old entry always travels with a current-term entry, which makes this unreachable from outside |
| A restarted node forgets its vote | consensus unit and actor tests (3 failures); the random fault runs do not reach it |

**Snapshot mutation results (phase 20a).** Twelve deliberate breakages of the snapshot logic, each run against the consensus unit tests *and* the simulator:

| Bug introduced | Caught by |
|---|---|
| A node may compact entries it has not applied | unit test |
| A snapshot from a stale term is accepted | unit test |
| An install keeps a log suffix that contradicts the snapshot | 2 unit tests |
| Reconciliation ignores a term mismatch at the snapshot | 2 unit tests |
| `append_entries` compares entries that lie below the snapshot | 2 unit tests |
| An install does not advance `last_applied` | 3 unit tests |
| The leader still builds `AppendEntries` for a follower behind its snapshot | unit test |
| A snapshot reply does not advance the follower's progress | 2 unit tests **and 3 simulator tests** |
| Off-by-one in `log.get` after compaction | 46 unit tests **and 19 simulator tests** |
| Restore does not start applied/committed at the snapshot | 2 unit tests **and 3 simulator tests** |
| `compact_to` does not check the term | unit test |
| The leader announces the wrong `last_included_term` | unit test **and 4 simulator tests** |

Eight of the twelve are caught only by unit tests. For most that is expected, because the simulator never produces the situation (it never sends a stale-term snapshot, never compacts unapplied entries). One deserves a note: "an install does not advance `last_applied`" is, in the simulator, almost an *equivalent* mutant, because the next apply step skips the compacted entries and `last_applied` catches up within the same event. It is only harmful when a follower already holds the snapshot's last entry in its log but has not applied it, which is exactly what the unit test `a_snapshot_never_moves_the_commit_index_back_and_replays_what_it_does_not_cover` builds deterministically and which 200 random schedules never reached.

**Snapshot persistence mutation results (phase 20b, step 1).** Deliberate breakages of the store's snapshot code, each run against the persistence tests. The first pass ran 26 and caught 21; five survived (four distinct causes), which was informative:

| Survivor of the first pass | What it was | What was done |
|---|---|---|
| The WAL start is inferred even without a snapshot | Equivalent: a later check ("the WAL may not start after the snapshot") rejects the same input | The redundant guard was removed from the code |
| A damaged snapshot is treated as "none" | A real gap: only checksum damage was tested, not a snapshot file that cannot be read | Test added (a directory where the file should be) |
| A snapshot covering index 0 is accepted, on load and on save | A real gap: the test setups were rejected by *other* checks first | Two tests added that isolate it |
| The result of replacing the WAL is ignored | A real gap: no test made the replacement fail | Test added (the temp name is occupied) |

After that, all 25 remaining mutants are caught (the redundant-guard mutant no longer exists, since the code it targeted is gone). The mutants include: no WAL base inference, always the snapshot index as base, checksum or magic not checked, a damaged snapshot ignored, temp files not removed, the contiguity check skipped, a backwards snapshot allowed, the size limit absent or off by one, the reopened WAL not positioned at its end (which would overwrite the log), and the same kind of breakage in `MemoryStore`. They were run against the persistence unit tests only (not the simulator, which does not use these stores).

**Snapshot actor mutation results (phase 20b, step 2).** Thirty-three deliberate breakages of the actor's snapshot code, each run against the actor tests: skipping or reordering the durable steps (log trimmed before the snapshot saved, snapshot delivered before it is durable, a failed save that does not stop the node), forgetting the held image, the startup redelivery, the one-at-a-time and retry-delay rules, the size limits, the counters, and the fallback from entries to snapshot. The first pass caught 27 and left five:

| Survivor | What it was | What was done |
|---|---|---|
| A follower does not reset its election timer on a snapshot | A real gap: a leader sending only snapshots would not keep a follower quiet | Test added; caught |
| The journal is not drained after a snapshot is persisted | Equivalent: the journal is flushed after every message, so it is already empty there. The line stays as a guard | Left, documented here |
| Entries are not drained after an install | Equivalent: the commit index is raised to the snapshot index, so nothing newly committed can be pending | Left, documented here |
| The "held image matches the compacted log" check | Equivalent while the code keeps that invariant; it exists to turn a future bug into a loud log line instead of a wrong snapshot | Left, documented here |
| Peers that need no snapshot are not excluded early | Equivalent: `build_install_snapshot` already returns nothing for them | Left, documented here |

One more mutant (restart redelivery) failed to apply the first time because of an indentation slip in my pattern; it was retargeted and caught. So 29 of 33 are caught and 4 are equivalent. After a later refactor (bundling two arguments into one struct to satisfy clippy's `too_many_arguments`) the four mutants around that code were rerun and are caught. The mutation runs cover the actor tests only, not the simulator.

**Node snapshot mutation results (phase 20b, step 3).** Twenty-eight deliberate breakages of the node's snapshot code, each run against the whole node test suite: stale keys kept on restore, the seal marker not carried or not recorded, a missed seal not sealing the node (and the comparison off by one), keys outside `secrets/` accepted, the image version or exact size limit unchecked, the tail ignored or uncapped, the next snapshot counted from the wrong place, an image rebuilt over a waiting one, a failed restore not stopping the loop, the checkpoint not moved, no audit entry, the wrong path or an HTTP error accepted as success, the upload held to the shared client's 5 seconds, the snapshot route keeping axum's default body limit or having none, garbage not rejected, wrong metric values, and a changed default. All 28 are caught; none survived. Before running them I reviewed which breakages the tests could not tell apart and wrote tests for six (the tail value, where the next image falls after a tail, the seal boundary, the upload timeout, an error status with a success-looking body, and the metric values). One mutant failed to compile the first time (it used a method that does not exist) and was retargeted. Not covered by any test: the retry back-off after a failed snapshot is a rate limit that nothing observable depends on, and the `main.rs` wiring that passes the policy to the apply loop (that needs real processes, step 4).

Two findings from building it, neither a mutation result: a hang in my own HTTP snapshot test (it finished, and deleted its data directory, while the state machine was still restoring the image; fixed by waiting for the state machine, 14 of 14 runs and 8 full-suite runs pass afterwards; the mechanism is inferred, the fix is verified), and clippy's dead-code check, which showed that the node no longer used the original `spawn_apply_loop` (now compiled for tests only).

### 11.3 What has *not* been executed

| Item | Why |
|---|---|
| YubiKey PIV decryption on hardware | No device; the code is believed to be wrong for ECC keys (see [§13](security.md#13-known-limitations--findings)) |
| Long `cargo-fuzz` campaigns | Needs nightly. A **non-blocking** CI job (`continue-on-error`) fuzzes each of the three targets for 45 s. In CI run #8 the individual steps were checked and ticked (the fuzz step took 2 min 46 s) and no crash was reported. 45 s per target is a smoke test, not a campaign: it shows the targets build and survive a short run, not that `decrypt` and friends are robust. Since the job is non-blocking, check its steps (not just the overall tick) after any change to the crypto crate |
| Miri | Needs nightly; the crypto crate calls `mlock`/`VirtualLock`, which Miri cannot execute |
| Clusters larger than 5 nodes, real multi-host networks, sustained load | Only single-machine, loopback runs |
| macOS | The **non-blocking** CI job built and tested phase 20a green, checked step by step on the pull request (not just the overall tick). It has been seen on one change only, and nobody has run the node on a Mac |
| Real power loss and the fsync-before-rename ordering of snapshot and WAL replacement | The crash tests copy the data directory between the steps; they cannot cut power or reorder disk writes. The ordering is correct by construction (and was reviewed), but not something a test here can prove |
| The weekly 10-minute `fuzz-long` workflow | Has never run |
| Snapshots between real `sentinel-node` processes across **several hosts** | The real-process runs ([§11.5](#115-a-real-process-run-of-snapshots-phase-20b-step-4) on Linux, [§11.6](#116-the-real-process-scenarios-as-a-script-phase-21a) on Windows) used three nodes on one machine over loopback. Nothing about snapshots has been run with the real binaries over a real network, with real latency or a firewall, or with the YubiKey share format instead of plain shares |
| A cluster of mixed versions during an upgrade | Not tried; see [§5.13](concepts.md#513-log-compaction-and-snapshots-library-level-not-yet-in-the-node) |


### 11.4 Bugs found by adversarial testing and real runs

1. **Actor deadlock** ([§5.7](concepts.md#57-the-actor-model--and-the-deadlock-that-really-happened)), found by a timing stress test.
2. **Single-node election bug** ([§5.7](concepts.md#57-the-actor-model--and-the-deadlock-that-really-happened)).
3. **Windows build break**: `mlock` does not exist on Windows; led to the `cfg`-gated `VirtualLock`.
4. **Lagging followers started elections**: a follower reset its election timer only when an append *succeeded*, so a merely-behind follower would have disrupted the cluster once real replication began.
5. **Audit file opened append-only**: on Windows an append-only handle cannot be truncated, so recovering from a torn final record failed with "Access is denied". Found by the Windows test run, not by Linux.
6. **Timing assumptions in tests**: a test asserted "exactly one leader" from a single snapshot after a fixed sleep, which is not a Raft guarantee (only one leader *per term* is). Replaced by polling plus the real invariant.
7. **`cargo test` does not rebuild binaries**: stale `sentinel-node`/`sentinel-cli` binaries produced misleading end-to-end failures.
8. **Ubuntu CI failed on a clean machine**: building anything that depends on the `yubikey` crate needs `libpcsclite-dev`, which the development sandbox happened to have installed unnoticed, and the README had wrongly claimed it was not needed on Linux. Fixed by installing it in CI and by making YubiKey support an optional `yubikey` feature of `sentinel-hardware`, so the **server no longer depends on the smart-card stack at all** (a CI guard enforces that). The Ubuntu, Windows and clippy jobs have been green since (CI run #8).
9. **Auto-seal flagged a lone read after idle time**: an unrelated flaky test (a read that should have returned 200 returned 503 on a loaded machine) turned out to be a real bug. With an all-zero baseline (mean 0, stddev 0) the detector flagged *any* single read; with the node's real settings, two reads 20 s apart would have sealed the vault. Existing tests only used bursts, so nobody saw it. Fixed with a count floor (`anomaly_min_burst`); the regression test (`one_ordinary_read_after_a_long_quiet_spell_does_not_seal_the_vault`) fails when the floor is removed.
10. **`sentinel-cli ... | head` panicked**: `println!` panics when the reader of a pipe goes away, so the CLI printed a panic message and exited with status 101. The fix (`outln!`) discards only `BrokenPipe` and keeps running, so exit codes are unchanged: a tampered log still makes `verify` fail even when its report could not be printed. The first version of the integration test passed on broken code about one run in three, because it closed the pipe *after* spawning the child and so raced with the child's first print. It now creates the pipe and drops its reader *before* spawning, which makes the failure deterministic (it fails 5 of 5 runs with the fix removed).
11. **Eleven known vulnerabilities in dependencies**, found by the first run of `cargo audit` (added in phase 19; nothing had checked before). Four in `rustls` (among them TLS 1.3 handshake messages accepted across encryption levels, and an unauthenticated ServerHello that could downgrade key exchange), one in `rustls-webpki` (certificate verification accepting distrusted intermediates), one in `webpki-roots`, three in `quinn-proto`, plus a `tokio` soundness warning. All of these were fixed by a lockfile-only update of five crates (`cargo update -p rustls -p rustls-webpki -p webpki-roots -p quinn-proto -p tokio`); the tests and clippy were re-run on the result. Two advisories remain and are accepted explicitly: see [§13.2](security.md#132-remaining) item 13. How exploitable each one was *in this project* was not assessed. `rustls` and `rustls-webpki` are in the server's TLS path; `quinn-proto` was in the lockfile but not in the normal build graph that was inspected. The point is that nothing was checking: the audit now runs whenever dependencies change and daily, not once.
12. **The anti-deadlock stress test failed on a slow machine**: `repeated_elections_do_not_deadlock_under_tight_simultaneous_timeouts` required exactly one leader within 2 s with 30-60 ms election timeouts. On a machine slowed roughly 20x it failed 8 of 8 runs, with the old and the new `tokio` alike (so it was not caused by the dependency update, which was suspected first): heartbeats later than the election timeout make leadership change continuously, which is not a deadlock. The deadline is now 20 s. A real deadlock never recovers, so it fails at any deadline: with the original bug reintroduced (awaiting vote replies inline) the test fails at exactly 20 s in about 6 of 10 runs, because the deadlock only occurs when two nodes happen to campaign at the same moment. It passes 6 of 6 under the load that failed 8 of 8 before.
13. **A test that listed permissions by hand silently skipped a new one**: `each_role_gets_exactly_its_permissions` iterated a fixed array of permissions, so adding `Observe` would not have been checked by it at all. It was found while adding the monitor role, before it mattered; the array now includes `Observe`, and a mutation that lets readers observe is caught by three tests. Worth remembering for the next permission.

---

### 11.5 A real-process run of snapshots (phase 20b, step 4)

Everything about snapshots had been verified in-process. This run used the real `sentinel-node` and `sentinel-cli` binaries as three separate processes with real certificates from `sentinel-cli pki`, real mTLS, real sled storage and real files, driven with `curl` and `sentinel-cli submit-share`. It ran on Linux, on one machine over loopback, with `snapshot_threshold = 10` so a few dozen writes cross it, plain-format shares (development only), and the anomaly detector's burst floor raised so that the verification reads could not trip an auto-seal.

| What was done | What was observed |
|---|---|
| Started three nodes and read the start-up log | `snapshots on: ... threshold 10, tail 1`: the `main.rs` wiring, which no unit test covers, is live. (This run set `RUST_LOG=info`. Before phase 20c an unset `RUST_LOG` printed errors only, so that line was invisible by default; `info` is now the default.) |
| Wrote 25 secrets through the leader | All 25 acknowledged. Every node took snapshots on its own (index 20 at applied 26); the leader's WAL was 1 KB next to a 2.6 KB snapshot file |
| `kill -9` a follower; wrote 40 more and deleted two while it was down; restarted it | The survivors trimmed to index 60 while it was away. After the restart it caught up in about a second by snapshot (`installed=1`; the leader reported `sent=1`), came back sealed (503) as designed, served the right values after unsealing, and the two deleted keys were 404. Its audit log recorded `state restored from a snapshot at log index 60 (this node had applied up to 26)` and its hash chain verified |
| Paused a follower (`SIGSTOP`) while it was unsealed; asked the leader, as a peer, to seal the whole cluster; re-unsealed the others; wrote 40 more so their logs were trimmed past the seal; resumed it | It caught up by snapshot (index 104) and **became sealed** (503) although it had never seen the seal command. Its audit log: `vault SEALED: the snapshot installed here covers a cluster-wide seal (log index 74) that this node had not applied`. This is the seal-through-snapshot case that had only been tested in-process |
| An 80-second chaos run: a writer recording every acknowledged write, while nodes were killed with `kill -9` and restarted (re-unsealed each time) or paused for 3 s, 9 kills and 6 pauses, leadership term rising to 54 | 1,287 writes acknowledged. The cluster stayed available throughout except while no unsealed leader existed |
| The sandbox VM was snapshotted and restored after the chaos run, killing every process at once (the environment's doing, not an experiment of mine); all three nodes were restarted cold from their data directories | Identical raft directories (1 KB WAL, 191 KB snapshot), a leader elected, applied index 1423 on all three (the value seen before the restore). **Every one of the 1,287 acknowledged writes was present on all three nodes with the right value**; the three key sets were identical (1,390 keys, the exact expected number); no applied-but-unacknowledged chaos writes. All three audit hash chains verified. At least eight snapshot restores are recorded across the audit logs |

A mistake in the harness, for the record: one step used a stale leader address, so a seal request and 40 writes were refused with 421 "not the leader" and changed nothing; they were redone against the real leader. That was the script's fault, not the node's.

What this run does **not** show: Windows ([§11.6](#116-the-real-process-scenarios-as-a-script-phase-21a) is a Windows run); several hosts or a real network; a realistic threshold or state size (values were tiny); a mixed-version cluster; the YubiKey share path; sustained load; recovery from a *torn* write (the cold restart followed a sandbox-level stop, not a crash at a chosen instruction, and what the disk held at that instant is not known). The pauses and kills show that a stopped or killed node recovers, not that every crash point is safe; the crash points of compaction itself are covered by the persistence and simulator tests ([§11.2](#112-the-simulator)).


### 11.6 The real-process scenarios as a script (phase 21a)

`scripts/cluster-test.ps1` repeats the real-process runs of 11.5 as one script, so they can be run again on any machine, Windows included. It starts three real `sentinel-node` processes on loopback with real certificates, drives them with real client certificates, and runs four scenarios: `smoke` (start-up log, nodes start sealed, unseal, write / read / list / delete, a reader certificate cannot write), `restart` (`kill -9` a follower, write past a snapshot, restart it: caught up by snapshot, comes back sealed, right values, audit entry), `pause` (suspend an unsealed follower, seal the cluster, trim the log past the seal, resume: the node must come back sealed, and its audit log must say why) and `chaos` (a timed run of writes with random kills and pauses, then a cold restart of all three nodes and a check that every acknowledged write is on every node with the right value, that the key sets are identical, and that the audit chains verify). Everything is checked by the script and the exit code is 0 only if every check passed.

Run it from the repo root after `cargo build -p sentinel-node -p sentinel-cli`:

```
powershell -ExecutionPolicy Bypass -File .\scripts\cluster-test.ps1
powershell -ExecutionPolicy Bypass -File .\scripts\cluster-test.ps1 -Scenario restart
powershell -ExecutionPolicy Bypass -File .\scripts\cluster-test.ps1 -Scenario chaos -ChaosSeconds 120
```

Windows PowerShell cannot load the PEM keys that `sentinel-cli pki` writes, and the `curl.exe` builds that ship with Windows and with Git for Windows use Schannel, which cannot take separate PEM files either. The script therefore converts each client certificate to a `.pfx` with an `openssl.exe` (the one in Git for Windows is found automatically, or pass `-OpenSsl`) and makes its HTTPS calls through a small embedded C# helper that presents that certificate and accepts only server certificates that chain to the test CA. It uses `NtSuspendProcess` on Windows and `kill -STOP` on Linux to pause a node. All data goes into a fresh `run-<time>` folder (under the temp directory unless `-WorkDir` is given) which the script never deletes.

What has been verified: all scenarios pass against the real binaries on two platforms. On Linux with PowerShell 7 the full run was 44 of 44 checks. On Windows 10 (build 19045) with Windows PowerShell 5.1.19041, three nodes on one machine over loopback, each scenario passed when run on its own (smoke 14, restart 15, pause 16, chaos 11 checks) and then the default run of all four passed 44 of 44. The two Windows chaos runs acknowledged 1,371 of 1,384 writes through 5 kills and 5 pauses (leadership term 33) and 947 of 973 through 2 kills and 7 pauses (term 47). After the cold restart of all three nodes every acknowledged write was present with the right value on all three, the key sets were identical, and all three audit chains verified. That covers PFX loading and client-certificate TLS in Windows PowerShell 5.1, `openssl.exe` from Git for Windows, `Stop-Process -Force` as the kill, process suspension through `NtSuspendProcess`, and Windows paths in the node configuration. The script itself was sabotage-tested on Linux: with snapshots switched off, exactly the four snapshot checks failed; with a node binary in which the seal-from-snapshot code was removed, the pause scenario failed. That second test found a weak check in the first version of the script (it treated `/readyz` returning 503 as "sealed", but 503 also means an unwritable audit log or an unresponsive Raft actor), so every sealed/unsealed claim now reads the `sentinel_sealed` metric. What has **not** been verified: several hosts or a real network, a realistic threshold or state size, a mixed-version cluster, the YubiKey share path, sustained load, a crash at a chosen instruction, and any Windows or PowerShell version other than the one named. The script does not check the server's host name (it is a loopback harness), injects one fault at a time, and writes from a single sequential writer. Only acknowledged writes are checked: a write that was not acknowledged may or may not have been applied, which is why a node can hold more keys than were acknowledged.

**The same script in CI, and a flaw it found (phase 22).** The `cluster-windows` job in `.github/workflows/ci.yml` builds `sentinel-node` and `sentinel-cli` on a GitHub-hosted `windows-latest` machine, runs this script there twice (once under Windows PowerShell 5.1, once under PowerShell 7, on different port ranges) and uploads the harness, node and audit logs as the artifact `cluster-test-logs-windows`. It is **non-blocking** (`continue-on-error`), like the macOS and MSRV jobs, so the overall tick can hide a red step: open the job and read its steps. The chaos fault schedule is random; its seed is printed in the step log and `-Seed <n>` replays it. **Status after two runs on GitHub (PR #11):** the PowerShell 7 step passed 44 of 44 on the runner (Windows NT 10.0.26100, PowerShell 7.6.10, Git's OpenSSL 3.5.9). Its chaos scenario got 2,527 of 2,536 writes acknowledged (5 kills, 4 pauses, term 18); after the cold restart every acknowledged write was present on all three nodes, all three held the same 2,640 keys, and the audit chains verified. The Windows PowerShell 5.1 step (5.1.26100) **failed in both runs**, after 5 s, with "could not unseal node 1", so all four scenarios stopped after their first check (the nodes had started and were confirmed sealed). It ran on the same machine, with the same binaries and OpenSSL as the passing step, so the cause is not the product, the OS build or openssl. The diagnostics added after the first run showed the node answering HTTP 400, "share must be the hex encoding of a Shamir share", to a share file that was clean (82 characters, the first one `0`), and showed the 5.1 console input encoding as UTF-8 **with a 3-byte preamble**. Windows PowerShell 5.1 writes a child process's redirected stdin through that encoding, so the share very probably reached `sentinel-cli` behind a UTF-8 byte-order mark; feeding the real CLI a share with a BOM in front, in a Linux sandbox, gives the identical error message. That 5.1 really does this on the runner has not been demonstrated (it could not be run outside the runner). The same script under 5.1.19041 on the author's Windows 10 machine passed 44 of 44, presumably because that console has no preamble (not checked). The script now sets a BOM-free input encoding before any process that receives stdin is started (`ProcessStartInfo.StandardInputEncoding` under PowerShell 7, `[Console]::InputEncoding` under Windows PowerShell 5.1) and logs the preamble count before and after. **Result after the fix:** a later run of the fixed script on the runner (Windows PowerShell 5.1.26100.33822) logged the console input encoding going from 3 preamble bytes to 0 and passed 44 of 44 checks, chaos scenario included (2,471 of 2,483 writes acknowledged, 6 kills, 5 pauses, term 27; every acknowledged write on all three nodes; audit chains verified). That is consistent with the byte-order-mark explanation, but it is not a controlled before/after on the same code path, so the BOM is the likely cause, not a proven sole cause. A first attempt, writing the bytes straight to the underlying stream, was tested under PowerShell 7 with a simulated preamble-bearing encoding and did not work: the BOM still arrived first. The script also logs the exit code and stderr of a failed `submit-share` (the share itself is replaced by `<share>`) and which of the two ways an unseal can fail; with a stub CLI that fails, or that does nothing, each case is reported and the real share is not in any log. What was also checked in a Linux sandbox: the workflow parses; the PowerShell 7 step, extracted from the YAML and run the way the runner wraps a step, passed 44 of 44 and ended with exit code 1 when a check failed; the artifact patterns match the text logs and not the test keys or the sled data.

**The `members` scenario (phase 42b).** Not part of `all`, because the other scenarios assume three voters. The script also prepares a fourth node with `join = true` (every node lists `node1` to `node4` in `peer_cns`), writes 25 values so the log is trimmed, starts node 4 and checks it waits without a vote (no voters known, term 0). It then runs `sentinel-cli members add` against the leader, which has to send node 4 a snapshot before it can vote, and checks that every node reports voters 1 to 4, that node 4 serves all 25 values once unsealed and gets new writes, and that adding it again is refused. Then it removes the leader with `sentinel-cli members remove` and checks that another node takes over with three voters, that the three serve new writes, that the removed node keeps running but never leads again, and that the audit logs record both changes with the admin's identity. **Result:** on Windows 10 (19045) with Windows PowerShell 5.1.19041, debug builds, it passed 20 of 20 in both runs (and `smoke` still passed 14 of 14 with the changed set-up); in both, node 4, added a moment earlier, became the next leader. CI runs it as a third step of the `cluster-windows` job under PowerShell 7, on its own port range. Not verified: several hosts, a node added while another is down, a leader change in the middle of an add (the add then fails, and has to be retried), or adding a node whose certificate the others do not accept (it would time out after 60 s and nothing would change).

**Known flaky tests (seen in phase 42b, already present before 42a).** Run alone, two actor snapshot tests occasionally fail: `a_leader_that_only_sends_snapshots_still_keeps_its_follower_from_starting_an_election` and `a_node_that_fell_behind_a_compaction_is_caught_up_by_a_snapshot_and_keeps_it_on_disk`. On this machine they failed in 1 of 15 runs on the phase 42b code and in 1 of 30 runs on the commit before phase 42a, and not at all in three runs of the whole crate. They rely on wall-clock timing (a 20 ms heartbeat, sleeps); the cause was not investigated further.

**A wrong assumption in the `pause` scenario (found in phase 42a).** From phase 41 on, the Windows job failed one check in both PowerShell versions: "its audit log explains it: the snapshot covers a cluster-wide seal". The job is non-blocking, so the runs still showed as passing. The node *was* sealed, but its audit log said `vault SEALED by a committed cluster-wide seal command`: it had applied the seal entry itself, about a second after it was paused, followed at once by the snapshot. It had not escaped the pause. The leader's AppendEntries sent while the node was suspended wait unread in its socket buffers, and on resume the node handles them first; when one of them carried the seal entry, the node seals from the log before the snapshot arrives. That is correct Raft behaviour, so the script's premise that a paused node "never sees the seal command" does not hold on a real network. Since phase 41 the victim had been node 1 instead of node 2 (the leader changed because elections became slower), and the timing seems to have tipped the race; that explanation was not confirmed. The script now accepts either audit entry and logs which path the node took. It also waits until the leader's snapshot is past the seal, not only past the paused node, and stops with the NTSTATUS if `NtSuspendProcess` or `NtResumeProcess` fails. The seal-through-snapshot path stays covered by the node's in-process tests.

Running the PowerShell 7 step for the first time on that sandbox (one core, debug builds) failed one check, and repeating the `restart` scenario on its own showed it was intermittent: the check "the leader reports having sent a snapshot" asked the node that was leader when the scenario began, but leadership can change while the follower is down, and in 6 of 14 repeated runs another node had sent the snapshot, so the check failed although the snapshot had been sent and installed. Why leadership changed there was not investigated. The Windows runs recorded above did not hit it, and they used the earlier wording of that one check. The check now reads `sentinel_raft_snapshots_sent_total` on all three nodes and requires at least one to be 1 or more: 10 of 10 repeated runs passed (in two of them the sender was not the remembered leader), a node binary that never counts a sent snapshot fails exactly that check, and with snapshots switched off the same four snapshot checks fail as before. The script still takes one node as "the leader" for other purposes (choosing a follower to kill, comparing applied indexes); those did not fail in any repeated run, but they carry the same assumption.

### 11.7 The multi-container scenarios (phase 41)

`scripts/docker-cluster-test.sh` runs three `sentinel-node` containers (`deploy/docker/`), each with its own IP address, network stack and data volume, plus a client container, on a Docker network. It degrades that network on purpose from inside the containers: `tc netem` for delay and loss, `iptables` for partitions. Unlike 11.6, the nodes really talk over TCP between separate network stacks, so latency, loss and a cut link are real, not simulated by pausing a process. Everything is provisioned inside Docker (the CA key is deleted once the certificates are issued), and every node is configured with `SENTINEL__*` environment variables only.

```bash
scripts/docker-cluster-test.sh                     # builds the image, then runs everything (Linux, or Git Bash + Docker Desktop)
scripts/docker-cluster-test.sh --no-build --keep   # reuse the image; leave the containers up afterwards
```

| Scenario | What is checked |
|---|---|
| smoke | the nodes start sealed; two of three shares unseal each; one leader; 20 writes are on all three nodes; a reader cannot write |
| bench | `sentinel-cli bench` against the leader on the plain network, then with 20 ms of delay on every node's interface: no failed request |
| loss | 10% packet loss on every node: writes are still acknowledged, and every acknowledged one is on all three nodes |
| partition | the leader is cut off from both followers: it cannot commit a write or serve a linearizable read; the majority elects a new leader and takes writes; after healing the old leader follows, the majority's writes reach it, and the write it could not commit exists on no node |
| restart | a follower is killed; the other two keep taking writes; it restarts from its volume, sealed; once unsealed it catches up |
| final | every node's audit chain verifies; no node logged a panic |

It also runs in CI as the non-blocking `cluster-docker` job on `ubuntu-latest`, which uploads the logs and benchmark numbers.

**What it found.** The first runs on the author's machine (Docker Desktop on a 2-core laptop) failed 1-2 checks of 30 each time, a different one each run: only 10 of 20 smoke writes acknowledged, then no single leader right after a partition healed, then only 5 of 30 writes acknowledged after a follower was killed. No safety check ever failed: no acknowledged write was lost, no uncommitted write appeared, the cut-off leader never committed. Election logging (added for this, see below) showed the cause: for seconds at a time all three nodes stood for election over and over with no winner, and a freshly elected leader lost its term within a second because its heartbeats did not reach the followers inside their election timeout. The election timeout was a fixed 150-300 ms. Over HTTPS between containers, with a new TLS connection for many requests and a busy machine, one round of RPCs could take longer than that, so elections split repeatedly. Raft needs the election timeout to be well above the time one round of RPCs takes.

**The fix (phase 41).** The heartbeat interval and the election timeout are now node settings (`heartbeat_interval_ms`, default 100; `election_timeout_ms`, default 1000, so 1-2 s; [§9](configuration.md#9-configuration)), checked at start-up (a heartbeat of at least 10 ms, an election timeout of at least three heartbeats). Leaders are logged at info level (`elected leader`, with the term) and candidacies at debug (`election timeout: standing for election`), so an operator can now see leadership change. With the new defaults, two consecutive full runs passed 30 of 30 checks; the new leader after the partition was elected at term 6 and term 2, against term 53 before. The price is slower failover: a dead leader is replaced after 1-2 s instead of 0.15-0.3 s.

**What it did not fix, and what is still open:**

- *No PreVote.* The cut-off node keeps standing for election (about 20 candidacies during a 15-second partition), raising its term each time; when it rejoins, its higher term forces the healthy leader to step down and a new election to run. Raft's PreVote extension prevents that: a node first asks whether it could win before raising its term.
- *No limit on requests in flight to a peer.* The leader starts a new AppendEntries on every heartbeat and every proposal whatever is still outstanding, so a slow or unreachable peer collects a pile of requests, each wanting its own TCP and TLS connection. The node logs showed thousands of failed peer handshakes in bursts. Sending at most one (or a few) AppendEntries per peer at a time would remove the pile-up and also batch entries, which helps the write throughput finding in [§17.3](performance.md#173-what-the-numbers-say).
- *One machine.* The containers share one CPU and one disk; separate VMs or hosts have not been tried.

Both protocol changes are on the [roadmap](roadmap.md).
