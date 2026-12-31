# Getting started

[← Back to the README](../README.md) · [Documentation index](README.md)

## 10. Getting Started

### 10.1 Prerequisites

Rust 1.88 or newer (edition 2024; `rust-toolchain.toml` selects `stable`). A CI job (`msrv`) checks that 1.88 really builds the workspace; it was non-blocking in phases 24 to 26 and has been a gate since phase 27. The minimum was 1.87 until phase 24: the locked dependencies (`time` 0.3.55 and the `icu_*` 2.3 crates, among others) need 1.88, and an earlier version of that CI job did not test what its name said (see the comment above the `msrv` job in `ci.yml`). Until phase 26 no crate inherited the workspace's `rust-version`, so cargo enforced nothing for this workspace; now every crate (eight since phase 43) declares 1.88 and an older compiler is refused up front, with a list of the packages that need a newer one. No `openssl` is needed: the CLI creates the PKI.

A C compiler is needed (`ring` and `aws-lc-sys` contain C); no system libraries are, on any platform. (Until phase 43 `sentinel-cli` linked the PC/SC smart-card library on Linux for its YubiKey support; that path was removed.) On macOS, a weekly job builds everything and runs the tests, but nobody has run a cluster there.

#### Or use a prebuilt release

Each [release](https://github.com/MuaazTasawar/sentinel/releases) carries `sentinel-node` and `sentinel-cli` for Linux (x86_64, glibc), Windows (x86_64) and macOS (Apple silicon), with the README, the docs, the license and `.env.toml.example`, plus a `SHA256SUMS.txt`. The macOS archive can appear later than the others (GitHub often has no macOS machine free); `SHA256SUMS.txt` and the signatures are then replaced by ones that cover it too. No Rust toolchain is needed.

```bash
# Linux / macOS (any directory)
gh release download v0.2.7 -R MuaazTasawar/sentinel     # or download from the release page
sha256sum -c SHA256SUMS.txt --ignore-missing             # macOS: shasum -a 256 -c SHA256SUMS.txt --ignore-missing
tar -xzf sentinel-v0.2.7-x86_64-unknown-linux-gnu.tar.gz
```

```powershell
# Windows
gh release download v0.2.7 -R MuaazTasawar/sentinel -p "*windows*" -p SHA256SUMS.txt
Get-FileHash .\sentinel-v0.2.7-x86_64-pc-windows-msvc.zip -Algorithm SHA256   # compare with SHA256SUMS.txt
Expand-Archive .\sentinel-v0.2.7-x86_64-pc-windows-msvc.zip -DestinationPath .
```

Then follow 10.3 onwards with `CLI` pointing at the extracted `sentinel-cli`, and start the node with the extracted `sentinel-node` instead of `cargo run`. On Linux both need nothing beyond glibc; release archives built before phase 43 still need `libpcsclite1` for `sentinel-cli`.

**Check who built it.** Releases from v0.2.0 on are signed (phase 53): every archive, and `SHA256SUMS.txt`, has a provenance attestation that says which workflow built it, in which repository, from which tag. The checksums alone only show that a download is intact: whoever could replace an archive on the release page could replace the checksums too. With the [GitHub CLI](https://cli.github.com):

```bash
TAG=v0.2.7        # the release you downloaded
gh attestation verify sentinel-$TAG-x86_64-unknown-linux-gnu.tar.gz --repo MuaazTasawar/sentinel \
  --source-ref refs/tags/$TAG --signer-workflow MuaazTasawar/sentinel/.github/workflows/release.yml
```

It must exit with 0. Add `--bundle sentinel-$TAG.sigstore.jsonl` (a file of the release) to use that copy of the signature instead of asking GitHub for it. v0.1.0 has checksums only, so this command fails for it. For v0.2.0 it was checked on the Linux archive, and a copy with one byte appended is refused ([§11.11](testing.md#1111-three-hosts-on-aws-and-real-kms-phase-56)).

What has been checked for v0.1.0 (phase 39): the checksums of all three archives; the Windows binaries pass every real-process cluster scenario in `scripts/cluster-test.ps1` (44 of 44 checks, including 60 s of kills and pauses, a cold restart and 1,480 acknowledged writes found on all three nodes) (run with `-BinDir` pointing at the extracted release); on Ubuntu 24.04 (WSL) `sentinel-node` loads with no missing libraries and `sentinel-cli` refuses to start without `libpcsclite1`, as documented. The macOS archive has not been run.

### 10.2 Build and test

```bash
cargo build --workspace
cargo test --workspace --no-fail-fast
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check      # CI gate; fix with `cargo fmt --all`
```

The first build compiles `rustls`, `ring` and `redb` and takes a few minutes. The consensus and property tests take around 10-40 s.

### 10.3 Provision a vault (once)

```bash
CLI=target/debug/sentinel-cli

$CLI pki ca --out ca
mkdir pki && cp ca/ca.crt pki/
$CLI pki issue --ca ca --out pki --cn node1       --kind node   --san localhost --san 127.0.0.1
$CLI pki issue --ca ca --out pki --cn alice-admin --kind client
$CLI pki issue --ca ca --out pki --cn app-writer  --kind client

$CLI init --holder alice --holder bob --holder carol --threshold 2 --out vault
# prompts for each holder's passphrase (12+ characters, typed twice); read vault/PROVISIONING.txt next
```

On Windows PowerShell use `.\target\debug\sentinel-cli.exe`. **Run `init` as a single command on its own line**: pasting several lines can feed stray Enter keypresses to the hidden passphrase prompts.

### 10.4 Run a single node

`.env.toml`:

```toml
node_id          = 1
api_bind_addr    = "127.0.0.1:8443"
storage_path     = "data/node1"
tls_cert_path    = "pki/node1.crt"
tls_key_path     = "pki/node1.key"
ca_cert_path     = "pki/ca.crt"
canary_file      = "vault/canary.bin"
unseal_threshold = 2
admin_cns        = ["alice-admin"]
writer_cns       = ["app-writer"]
```

```bash
cargo run -p sentinel-node
```

### 10.5 Unseal and use it

```bash
for h in alice bob; do
  $CLI unseal-file --node https://localhost:8443 \
    --cert pki/alice-admin.crt --key pki/alice-admin.key --ca pki/ca.crt \
    --file vault/share-$h.enc          # each holder is prompted for their own passphrase
done
curl --cacert pki/ca.crt --cert pki/app-writer.crt --key pki/app-writer.key \
  -X PUT -d 'hunter2' https://localhost:8443/secrets/db-password
```

The dashboard is at `https://localhost:8443/` (your browser needs a client certificate whose CN is an admin, reader or writer).

### 10.6 Run a 3-node cluster

Issue one certificate per node (`--cn node1`, `node2`, `node3`, each with its own `--san`) and give every node:

```toml
peers    = ["2=https://host2:8443", "3=https://host3:8443"]   # the others, "<id>=<url>"
peer_cns = ["node1", "node2", "node3"]
```

Start all three; they elect a leader. **Unseal every node** (the key lives only in memory), write and read through any node. A write sent to a follower is forwarded to the leader, and the follower reads it back at once.

**Adding or removing a node later** ([§5.6](concepts.md#56-raft-consensus)): give the new node `join = true`, the existing nodes in `peers`, and a certificate the others already accept (`peer_cns`). Start it, then on the leader:

```bash
$CLI members add --id 4 --addr https://host4:8443 --node https://host1:8443 --cert pki/admin.crt --key pki/admin.key --ca pki/ca.crt
$CLI members list   --node https://host1:8443 ...   # voters 1, 2, 3, 4
$CLI members remove --id 1 --node https://host1:8443 ...   # the leader may remove itself; another takes over
```

Unseal the new node too. The other nodes learn its address from the cluster configuration; nothing else needs a restart.

**Or in containers:** `deploy/docker/` holds a Dockerfile for the node and the CLI and a Compose file for three nodes on one Docker network. `scripts/docker-cluster-test.sh --keep` builds the image, provisions a vault inside Docker, starts and unseals the nodes, runs the fault scenarios ([§11.7](testing.md#117-the-multi-container-scenarios-phase-41)) and leaves the cluster running (`docker compose -f deploy/docker/compose.yml down -v` removes it). That image (`--target harness`) includes a shell, `tc` and `iptables` for those tests; it is not meant for production.

**The production image** is the Dockerfile's default stage: the two binaries on a distroless base, with no shell or package manager, running as user 10001. From v0.2.0 on, it is published for linux/amd64 as `ghcr.io/muaaztasawar/sentinel:<version>` (no `latest`), signed like the archives (`gh attestation verify oci://ghcr.io/muaaztasawar/sentinel:0.2.0 --repo MuaazTasawar/sentinel` accepts it). To build your own:

```bash
docker build -f deploy/docker/Dockerfile -t sentinel:release .

# Check a published image's signature, and use the digest it was checked at
gh attestation verify oci://ghcr.io/muaaztasawar/sentinel:0.2.7 --repo MuaazTasawar/sentinel \
  --source-ref refs/tags/v0.2.7 --signer-workflow MuaazTasawar/sentinel/.github/workflows/release.yml

docker run -d --name node1 --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 8443:8443 -v node1-data:/data -v "$PWD/pki:/pki:ro" \
  -e SENTINEL__NODE_ID=1 -e SENTINEL__API_BIND_ADDR=0.0.0.0:8443 -e SENTINEL__STORAGE_PATH=/data/store \
  -e SENTINEL__TLS_CERT_PATH=/pki/node1.crt ... sentinel:release    # every setting: configuration.md
docker run --rm --entrypoint sentinel-cli sentinel:release --help     # the CLI is in the same image
```

`/data` is the only place the node writes. A new named volume there belongs to user 10001; a directory of the host must be made writable for that user, and the certificate files readable. `docker stop` ends a node at once (SIGTERM, phase 53). A restarted container starts sealed, like any node, unless auto-unseal is configured and armed ([§5.24](concepts.md#524-auto-unseal-through-aws-kms-phase-55)).

### 10.7 Check the audit log

```bash
$CLI verify data/node1.audit.jsonl
$CLI verify data/node1.audit.jsonl --expect-tip <hash shown on the dashboard earlier>
```

Old entries are compressed into `data/node1.audit.jsonl.archive/` ([§5.26](concepts.md#526-archiving-old-audit-entries-phase-63)). `verify` reads them too. Always copy or back up the two together.

To check the logs from outside the cluster, take a checkpoint on a schedule and keep the file elsewhere, then check the logs against it or merge them into one view ([§5.21](concepts.md#521-audit-checkpoints-outside-the-cluster-and-one-merged-view-phase-54)):

```bash
$CLI audit checkpoint --out checkpoints.jsonl --node https://127.0.0.1:8443 --cert pki/alice-admin.crt --key pki/alice-admin.key --ca pki/ca.crt
$CLI verify data/node1.audit.jsonl --checkpoints checkpoints.jsonl --node-id 1
$CLI audit merge --log 1=data/node1.audit.jsonl --log 2=data/node2.audit.jsonl --log 3=data/node3.audit.jsonl --checkpoints checkpoints.jsonl --out merged.jsonl
```

To keep the checkpoint file itself honest, publish each checkpoint to a transparency log (from v0.2.2 on) ([§5.25](concepts.md#525-checkpoints-in-a-public-transparency-log-phase-58)). **This is public and permanent**: a hash, a signature and your public key stay in Sigstore's log for good (not the checkpoint's contents). Run `audit publish` after every `audit checkpoint`; if the log is briefly unavailable, just run it again.

```bash
$CLI audit log-key --out log.key          # once; keep log.key off the cluster
$CLI audit publish --checkpoints checkpoints.jsonl --key log.key
$CLI audit check-published --checkpoints checkpoints.jsonl --key log.key.pub --online
```

### 10.8 Fuzzing and Miri (nightly)

```bash
cargo +nightly install cargo-fuzz
cd crates/crypto && cargo +nightly fuzz run decrypt
```

See [§11.3](testing.md#113-what-has-not-been-executed): these have not been run by the author.

### 10.9 Health checks and metrics

Give the monitoring system its own client certificate (`pki issue ... --kind client --cn prometheus`) and list it:

```toml
monitor_cns = ["prometheus"]
```

It can then call exactly three routes, and nothing else (no secrets, no dashboard):

```bash
curl --cacert pki/ca.crt --cert pki/prometheus.crt --key pki/prometheus.key https://localhost:8443/healthz   # {"status":"ok"}
curl ... https://localhost:8443/readyz     # 200 when unsealed and healthy; 503 with "reasons" otherwise
curl ... https://localhost:8443/metrics    # Prometheus text
```

A Prometheus scrape job looks like this (**written from the documentation; only `curl` was used to test it**):

```yaml
scrape_configs:
  - job_name: sentinel
    scheme: https
    metrics_path: /metrics
    tls_config:
      ca_file: pki/ca.crt
      cert_file: pki/prometheus.crt
      key_file: pki/prometheus.key
      server_name: localhost        # must be one of the node certificate's SANs
    static_configs:
      - targets: ["node1:8443"]
```

Notes: every request needs a client certificate, so a plain HTTP probe (such as a Kubernetes `httpGet`) cannot call these routes; use a probe that can present a certificate. `/readyz` says whether *this node* should receive traffic (unsealed, audit log writable, Raft responding); it does not prove that the cluster has a leader. Useful alerts: `sentinel_sealed == 1`, `sentinel_audit_healthy == 0`, `sentinel_audit_archive_problem == 1` (old audit entries were changed, are missing, or could not be archived), `sentinel_raft_responsive == 0`, an increase in `sentinel_auto_seals_total` or `sentinel_unseal_failures_total`, any increase in `sentinel_secret_legacy_envelope_reads_total` after legacy values were thought gone, a rapid increase in `sentinel_authz_denials_total`, any increase in `sentinel_revoked_refusals_total` (a revoked certificate is still in use), and `sentinel_crl_problem == 1` (a new revocation list was refused, or the one in force needs renewing).

Snapshot metrics (numbers only): `sentinel_raft_snapshot_index` (gauge; the log index the Raft log is trimmed to, 0 = never) and the counters `sentinel_raft_snapshots_taken_total`, `sentinel_raft_snapshots_installed_total` and `sentinel_raft_snapshots_sent_total`.

### 10.10 Three nodes on AWS, with auto-unseal through KMS

`deploy/aws/` is Terraform for a test cluster: three EC2 instances (Ubuntu 24.04, x86-64), one per availability zone, in their own VPC; a KMS key; and an IAM role that lets the instances call `kms:Encrypt` and `kms:Decrypt` on that key only, and only with Sentinel's encryption context. The instances get credentials from that role through the metadata service, IMDSv2 only, so no AWS key is stored on them. Only one address, yours, can reach their API and SSH. On first boot each instance downloads the release named by `release_tag`, checks it against `SHA256SUMS.txt`, and installs it with a systemd unit. `scripts/aws-cluster-test.sh` does the rest from your machine:

```bash
cargo build -p sentinel-cli                 # the CLI the harness uses here, from the same commit as the release
bash scripts/aws-cluster-test.sh up         # terraform apply: shows the plan and asks before creating anything
bash scripts/aws-cluster-test.sh setup      # certificates (naming each node's addresses), vault, configuration; starts the nodes
bash scripts/aws-cluster-test.sh run        # the scenarios of testing.md 11.11 and 11.12 (SCENARIOS="seal lostlog" runs only those)
bash scripts/aws-cluster-test.sh logs       # every node's journal and audit log, into target/aws-cluster-test/logs
bash scripts/aws-cluster-test.sh down       # terraform destroy
```

It needs Terraform, the AWS CLI with credentials for the account, `ssh`, Python and `gh`. AWS CloudShell has all of these except Terraform and `gh`, and it runs on your console session, so you create no access key. Without `gh` the harness skips the provenance check and says so. A new instance waits up to two hours for its release to be published. `setup` can be run again: it wipes and rebuilds the vault. The SSH key, the PKI and the unseal shares stay in `target/aws-cluster-test/` on your machine. The shares are in plain format, so this setup is for tests only. Admin commands run from your machine over the nodes' public addresses; reads and writes of secrets run on node 1 with the application certificates, as they would on an application host.

**What it costs.** Three `t3.small` instances, their disks and their public IPv4 addresses, about $0.09 an hour together in eu-north-1; the KMS key, $1 a month, prorated (after `down` it is scheduled for deletion in 7 days and costs nothing more); no NAT gateway or load balancer. Run `down` when you are done.

**In production**, keep the key policy and the IAM policy as narrow as these, add a condition on `kms:EncryptionContext:sentinel-purpose`, turn on CloudTrail for the key (`scripts/aws-cluster-test.sh cloudtrail` lists the calls it recorded), keep the shares as passphrase-protected files with their holders, and read [§5.24](concepts.md#524-auto-unseal-through-aws-kms-phase-55) and [security.md](security.md) item 22 before arming auto-unseal.

### 10.11 Replace a node that lost its disk

If it was already started again empty, `sentinel-cli members list` shows it under `NOT COUNTED`: it takes the log but completes no majority. Stop it and follow the same steps.

A node whose disk or machine is gone must leave the cluster before an empty one takes its place ([why](concepts.md#56-raft-consensus)). The other nodes must still be a majority. For node 3 of three, with `$A` standing for the admin's `--cert`, `--key` and `--ca` options:

```bash
# 1. On the leader: remove the dead node.
sentinel-cli members remove --id 3 --node https://host1:8443 $A
# 2. If its address changed: a new certificate that names the new one. Move the old
#    pki/node3.crt and pki/node3.key away first: `pki issue` does not overwrite.
sentinel-cli pki issue --ca ca --out pki --cn node3 --kind node --san new-host3
# 3. On the new machine: the same configuration as before, an EMPTY storage_path, and
#        join = true
#    then start it. It has no vote yet.
# 4. On the leader: add it back. This waits until it holds everything.
sentinel-cli members add --id 3 --addr https://new-host3:8443 --node https://host1:8443 $A
# 5. Unseal it with the shares (with auto-unseal armed, it does that itself).
```

Then set the new address in the other nodes' `peers` when convenient; until then they use the one in the Raft log. To keep the lost node's audit log, fetch another node's copy of it ([§5.23](concepts.md#523-copies-of-every-nodes-audit-log-phase-55)): the new node starts a log of its own, and the others record that it started over.

### 10.12 Upgrade a running cluster

From v0.2.1 or later, one node at a time, followers first and the leader last (`sentinel-cli members list` on any node says whether it leads). Clients can keep working ([how this was tested](testing.md#1116-upgrading-a-live-cluster-phase-61)). If your applications read ten or more secrets a second, raise `anomaly_min_burst` above that on every node as you upgrade it: after v0.2.6 a node also watches the first seconds after its start, and a burst there seals the whole cluster. For each node:

1. Take it out of your load balancer, if you use one.
2. Stop it, replace the two binaries, start it with the same configuration **and the same data directories**, and unseal it (with auto-unseal armed, it does that itself).
3. Wait until it has caught up: `applied_index` in `GET /cluster/status` reaches the value the other nodes show. Before that it takes writes, but answers them slowly or with `504`. `GET /readyz` does not wait for this.
4. Only then go on to the next one. With two of three nodes away, nothing can be written.

A `504` on a write means its outcome is unknown: read the value back or repeat the write. If something is wrong with the first upgraded node, put the old binary back before you go on. Once a node of the new version leads, going back may need a node to be removed and added again ([§5.6](concepts.md#56-raft-consensus)). Change members, rotate and rekey before or after the upgrade, not during it.
