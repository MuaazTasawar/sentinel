# Performance

[← Back to the README](../README.md) · [Documentation index](README.md)

## 17. Performance

### 17.1 What was measured, and how

`sentinel-cli bench` (phase 40) is a closed-loop load generator. Each worker is a separate client with its own mTLS connection: it sends one request, waits for the answer, records the time, and sends the next, for a fixed time per phase. Every latency is the full round trip a real client sees: TLS, authorization, the audit append, and for writes the Raft commit on a majority. Before the first phase every key is written once, so reads never miss.

| Phase | Request |
|---|---|
| `write` | `PUT /secrets/bench-NNNNNN` with a 256-byte value, over a set of 200 keys |
| `read` | `GET /secrets/bench-NNNNNN`, served from the leader's local state |
| `read-consistent` | `GET ...?consistent=true`: the leader first confirms it is still leader with a heartbeat round to a majority ([§5.6](concepts.md#56-raft-consensus)) |

The runs below come from `scripts/cluster-test.ps1 -Scenario bench`, which provisions a fresh vault, starts 1 or 3 real `sentinel-node` processes, unseals them, and runs the benchmark against the leader with a writer certificate:

```powershell
cargo build --release -p sentinel-node -p sentinel-cli
.\scripts\cluster-test.ps1 -Scenario bench -NodeCount 3 -BenchWorkers 8 -BenchSeconds 10 -BinDir .\target\release
```

The numbers are also saved as `bench.json` in the run folder. Against a cluster of your own, run the command directly (point it at the leader; a follower forwards writes and consistent reads to it, which adds a hop):

```bash
sentinel-cli bench --node https://leader:8443 --cert app-writer.crt --key app-writer.key --ca ca.crt \
  --workers 8 --seconds 10 [--value-bytes 256] [--keys 200] [--phases write,read,read-consistent] [--json]
```

The node under test needs a large `anomaly_min_burst` (the script sets 100000): hundreds of reads a second are exactly what the auto-seal is built to stop ([§5.10](concepts.md#510-rolling-z-score-anomaly-detection)), and a sealed node answers 503. The command reports any 503 with that hint.

### 17.2 Results (phase 40)

**Machine:** one laptop, Intel Core i7-7500U (2 cores, 4 threads, 2017), Windows 10, node data on a SATA SSD (Samsung 870 EVO). The client and every node run on this one machine and share its CPU and its disk, over loopback. Release builds of v0.1.0 plus phase 40. All runs: 0 failed requests, no seal, every audit chain verified afterwards.

**8 concurrent clients, 10 s per phase**

| Cluster | Phase | ops/s | p50 | p90 | p99 | max |
|---|---|--:|--:|--:|--:|--:|
| 1 node | write | 217 | 32.3 ms | 53.9 ms | 73.0 ms | 96.3 ms |
| 1 node | read | 502 | 15.3 ms | 21.7 ms | 31.0 ms | 52.4 ms |
| 1 node | read-consistent | 453 | 17.5 ms | 23.3 ms | 31.6 ms | 43.3 ms |
| 3 nodes | write | 57 | 138.6 ms | 163.5 ms | 185.8 ms | 206.1 ms |
| 3 nodes | read | 415 | 16.9 ms | 27.2 ms | 64.2 ms | 179.5 ms |
| 3 nodes | read-consistent | 394 | 19.7 ms | 29.0 ms | 39.0 ms | 51.4 ms |

**1 client, 8 s per phase** (latency without queueing)

| Cluster | Phase | ops/s | p50 | p99 | max |
|---|---|--:|--:|--:|--:|
| 1 node | write | 112 | 8.7 ms | 16.0 ms | 63.0 ms |
| 1 node | read | 427 | 2.2 ms | 5.2 ms | 8.3 ms |
| 1 node | read-consistent | 430 | 2.2 ms | 4.9 ms | 10.8 ms |
| 3 nodes | write | 48 | 21.0 ms | 32.1 ms | 43.1 ms |
| 3 nodes | read | 402 | 2.4 ms | 4.8 ms | 8.1 ms |
| 3 nodes | read-consistent | 355 | 2.7 ms | 5.3 ms | 9.7 ms |

### 17.3 What the numbers say

- **A read costs about 2.3 ms end to end** with one client, including mTLS, the authorization check and a durable audit append. With 8 clients on a 2-core machine that also runs the client, reads saturate the CPU at 400-500 per second and the median rises to 15-20 ms: that is queueing, not the vault getting slower per request.
- **A linearizable read costs about 0.25 ms more on loopback** (2.65 ms against 2.41 ms with one client on 3 nodes): one heartbeat round to a majority. On a real network it costs one network round trip more; it is opt-in for that reason.
- **A write on one node takes about 8.7 ms** with one client: the Raft WAL, the storage commit and the audit log are each made durable (fsync) before the client is answered.
- **Writes on three nodes do not scale with clients** (fixed by group commit in phase 45: [§17.6](#176-group-commit-phase-45)). One client gets 48 writes/s; eight get 57. Each write is made durable separately on every node (the leader's WAL, each follower's WAL, then storage and audit on all three as the entry is applied), and here all three nodes share one disk, so the fsyncs queue behind each other. The code replicates each proposal at once with no limit on requests in flight (checked in `replicate_to`), so the cause is very likely the one-fsync-per-entry design, not a wait in Raft. This is a likely cause, not a measured one: a profile has not been taken.

### 17.4 What these numbers are not

- **Not a multi-host result.** Every node shared one CPU and one disk with the others and with the client; on separate machines each node has its own disk, which removes the contention above and adds a network round trip per write. Phase 41 measures that.
- **Not a tuned result.** These are the phase-40 numbers, before group commit (phase 45, [§17.6](#176-group-commit-phase-45)).
- **Not a comparison.** No other vault was measured on this machine, so nothing here says Sentinel is faster or slower than anything else.
- **Short runs.** 8-10 s per phase, one run each. Expect a few percent of noise between runs; the shape (reads far cheaper than writes, 3-node writes bound by fsyncs) is what to take away, not the exact figures.

### 17.5 In containers (phase 41)

`scripts/docker-cluster-test.sh` also runs `sentinel-cli bench` (8 clients, 8 s per phase) against the leader of the three-container cluster ([§11.7](testing.md#117-the-multi-container-scenarios-phase-41)), once on the plain Docker network and once with 20 ms of delay added on every node's interface. On the author's machine (Docker Desktop, 4 virtual CPUs on the same 2-core laptop as 17.2), two runs gave:

| Network | Phase | Run 1: ops/s, p50 | Run 2: ops/s, p50 |
|---|---|---|---|
| plain | write | 23.7, 307 ms | 20.5, 337 ms |
| plain | read | 49.0, 86 ms | 31.1, 231 ms |
| plain | read-consistent | 23.6, 293 ms | 24.7, 252 ms |
| +20 ms delay | write | 16.3, 473 ms | 25.1, 289 ms |
| +20 ms delay | read | 46.5, 151 ms | 55.2, 134 ms |
| +20 ms delay | read-consistent | 48.0, 133 ms | 32.2, 210 ms |

**These are not performance results.** The same request varies by a factor of 2-3 between two runs, and run 2 was faster *with* the added delay than without it. On this machine the virtual machine Docker Desktop runs in (four containers doing TLS on two real cores, and every fsync going through a virtual disk) sets the numbers, not the network or Sentinel. They show only that the cluster serves every request correctly while degraded. The `cluster-docker` CI job records the same numbers on a GitHub runner in its artifact; numbers worth quoting need nodes on separate machines.

### 17.6 Group commit (phase 45)

Same laptop and method as [§17.2](#172-results-phase-40), release builds, 8 s per phase, `cluster-test.ps1 -Scenario bench`. "Before" is `main` at the end of phase 44, built and run in the same session, so the two columns share the machine's state that day. One run each, so expect noise of 10-20 % on a laptop; the second 1-node run is shown because the first one's read figure (256/s) was far off both other runs.

**8 concurrent clients (ops/s, p50)**

| Cluster | Phase | Before | After (phase 45) |
|---|---|--:|--:|
| 3 nodes | write | 50, 156 ms | **153, 52 ms** |
| 3 nodes | read | 416, 17 ms | 520, 14 ms |
| 3 nodes | read-consistent | 393, 19 ms | 440, 16 ms |
| 1 node | write | 112, 70 ms | **227-270, 26-29 ms** |
| 1 node | read | 369, 19 ms | 522, 15 ms |
| 1 node | read-consistent | 430, 18 ms | 530, 14 ms |

**1 client, 3 nodes (ops/s, p50)**

| Phase | Before | After |
|---|--:|--:|
| write | 47, 21 ms | 69, 14 ms |
| read | 360, 2.5 ms | 370, 2.5 ms |
| read-consistent | 305, 2.9 ms | 336, 2.8 ms |

**What changed and why:**

- **3-node writes with 8 clients tripled** (50 to 153 per second, median 156 ms to 52 ms). That was the finding of §17.3: one fsync per entry per step, on three nodes sharing one disk. Now proposals that wait together share the leader's WAL fsync, entries applied together share one storage commit, and their audit records share one fsync ([§5.14](concepts.md#514-group-commit-phase-45)). Writes now scale with clients; before, 8 clients were barely faster than 1.
- **A single client got faster too** (47 to 69 writes per second), which batching cannot explain: one client never has two requests waiting together. The reason is that applying an entry is now one storage commit instead of two, because the applied-index checkpoint goes into the same transaction as the value.
- **Reads improved by 15-40 %** with 8 clients, from the audit fsync no longer being taken under the chain's lock. Reads remain bound by the CPU of a 2-core machine running the client and every node, so the gain is smaller than for writes.
- Every run: 0 failed requests, no seal, every audit chain verified afterwards.

**Not measured:** separate machines, where each node has its own disk and a write costs a network round trip; and the multi-container numbers of §17.5 (Docker was not running).
