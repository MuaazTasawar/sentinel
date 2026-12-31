# Configuration

[← Back to the README](../README.md) · [Documentation index](README.md)

## 9. Configuration

Settings come from an optional **`.env.toml`** in the working directory and from environment variables named `SENTINEL__<KEY>` (note the **double underscore**). **The environment overrides the file.** List values from the environment are comma-separated: `SENTINEL__PEERS="2=https://h2:8443,3=https://h3:8443"`.

| Key | Default | Meaning |
|---|---|---|
| `node_id` | required | This node's Raft id (u64) |
| `api_bind_addr` | required | Address of the mTLS listener |
| `storage_path` | required | Directory for the store: `data.redb` inside it. The database keeps what it reads in memory, up to 1 GiB (its built-in limit, not configurable here), so a large store uses more memory. A directory that still holds only a `sled` store from before phase 37 is refused: migrate it first with a release from phases 37 to 50 ([§13.2-19](security.md#132-remaining)) |
| `tls_cert_path`, `tls_key_path`, `ca_cert_path` | required | This node's certificate and key, and the CA it trusts (several, one after the other, while the cluster changes its CA: [§5.19](concepts.md#519-one-list-per-ca-phase-50)) |
| `peers` | `[]` | `"<node_id>=<base_url>"` entries for the other nodes; empty = single node |
| `unseal_threshold` | `2` | Key holders needed to unseal; must match what `init` used; minimum 2 |
| `raft_dir` | `<storage_path>.raft` | Raft's durable state. Keep it paired with `storage_path`. It also identifies the node: one that comes back without it, or with an empty one, must be removed and added back ([§5.6](concepts.md#56-raft-consensus)); never copy it to another node or restore it from a backup |
| `commit_timeout_ms` | `5000` | How long a write waits for a majority commit |
| `heartbeat_interval_ms` | `100` | How often the leader sends heartbeats; at least 10 |
| `election_timeout_ms` | `1000` | A follower stands for election after a random silence between this and twice this. At least three heartbeats; keep it well above one round of peer RPCs, or elections split repeatedly ([§11.7](testing.md#117-the-multi-container-scenarios-phase-41)). Before phase 41 it was fixed at 150-300 ms |
| `peer_cns` | `[]` | Identities of the other cluster nodes (required whenever `peers` is set). Every `*_cns` entry is a Common Name, `uri:<URI SAN>` or `sha256:<fingerprint>` ([§5.8](concepts.md#58-mutual-tls-mtls)) |
| `admin_cns` | `[]` | Identities allowed to seal/unseal (at least one required) |
| `writer_cns`, `reader_cns` | `[]` | Identities allowed to write/delete+read, or read only (at least one of the two required) |
| `monitor_cns` | `[]` | Monitoring identities: `/healthz`, `/readyz` and `/metrics` only. They cannot read secrets or the dashboard (which shows audit events). A node certificate cannot also be a monitor |
| `revoked_serials` | `[]` | Certificate serial numbers (hex) refused after the handshake and on every request; read at startup |
| `crl_path` | none | A certificate revocation list (PEM or DER) signed by the CA, as `sentinel-cli pki crl` writes it. Certificates it lists are refused, by issuer and serial. Must load at startup ([§5.17](concepts.md#517-certificate-revocation-without-a-restart-phase-48)) |
| `crl_reload_secs` | `30` | How often the CRL file is read again. A newer, valid list takes effect at once; an older or invalid one is refused and the one in force stays. `0`: only at startup. The cluster's own list (`sentinel-cli crl push`, [§5.18](concepts.md#518-the-clusters-revocation-list-phase-49)) needs no setting: every node checks for it every 2 s |
| `join` | `false` | Start as a node joining a running cluster: no vote, no election, until an admin adds it with `sentinel-cli members add` on the leader ([§5.6](concepts.md#56-raft-consensus)). List the existing nodes in `peers`. Once the configuration has reached the node it no longer matters |
| `linearizable_reads` | `false` | Make every secret read and listing linearizable ([§5.6](concepts.md#56-raft-consensus)): served by the leader only, after a heartbeat round to a majority. A request can still choose with `?consistent=true\|false` |
| `allow_cn_identities` | `true` | Whether role entries may match by Common Name (`name`, `cn:name`). Off: every entry must be `uri:` or `sha256:` ([§5.8](concepts.md#58-mutual-tls-mtls)) |
| `audit_path` | `<storage_path>.audit.jsonl` | The durable audit log. Nothing in it is ever deleted: leave room for it and for a copy of every other node's |
| `audit_archive_entries` | `100000` | Once an audit log, the node's own or its copy of another node's, has this many entries, they are compressed into `<audit_path>.archive/` and a new file is begun ([§5.26](concepts.md#526-archiving-old-audit-entries-phase-63)). At least 1000, or `0`: never. A node that has archived entries cannot go back to version 0.2.4 or earlier as it is |
| `audit_anchor_interval_secs` | `60` | How often a node records its audit tip in the cluster, when its log has grown, so that entries cut off the end show up ([§5.16](concepts.md#516-audit-tip-anchoring-phase-47)). `0` turns it off (do so while nodes from before phase 47 run: they cannot decode the anchor and note each one in their audit log) |
| `audit_replication_interval_secs` | `30` | How often a node copies the new entries of every other node's audit log into `<audit_path>.replicas/` ([§5.23](concepts.md#523-copies-of-every-nodes-audit-log-phase-55)). `0` turns it off |
| `auto_unseal_kms_key_id` | none | The AWS KMS key (id, ARN or alias) for auto-unseal ([§5.24](concepts.md#524-auto-unseal-through-aws-kms-phase-55)). Unset: this node never unseals itself. Set: it does once an admin arms it, until a cluster-wide seal or rekey disarms it |
| `aws_region` | none | The key's region. Unset: `AWS_REGION`, then `AWS_DEFAULT_REGION`, then the instance's region from the EC2 metadata service |
| `kms_endpoint` | `https://kms.<region>.amazonaws.com` | Another KMS endpoint: a VPC endpoint, or `scripts/kms-standin.py` for tests. `http://` only on a loopback address |
| `canary_file` | none | The `canary.bin` from `init`, installed into storage at startup |
| `allow_canary_bootstrap` | `false` | **Dev only**: let the first unseal of an empty vault define the canary |
| `allow_legacy_envelopes` | `true` | Read secrets stored before values were bound to their names ([§5.1](concepts.md#51-envelope-encryption)). Turn off once `sentinel_secret_legacy_envelope_reads_total` stays at zero; a legacy value is then refused with 500 until rewritten |
| `snapshot_threshold` | `1000` | Take a snapshot, and let Raft forget the log entries it replaces, after this many applied entries since the last one. `0` turns taking snapshots off (the Raft log then grows without bound and the node warns at start-up); installing a snapshot a leader sends is always on |
| `anomaly_min_burst` | `10` | Auto-seal floor: a one-second bucket with fewer than this many secret reads is never flagged. An app that reads N secrets at start-up, or normally N a second, needs a value above N. After v0.2.6 this also holds for the first seconds after a node starts. Minimum 1, but then a single read after a quiet spell seals the vault |
| `insecure_allow_any_client` | `false` | **Dev only**: any valid certificate may do anything. Logs a warning at startup |

**Startup refuses**: a policy that would lock everyone out (no admins, no secret clients, peers without `peer_cns`, a node certificate that is also listed as a client; a malformed identity entry; a Common Name entry while `allow_cn_identities` is off); an audit log that fails verification; a storage directory whose canary differs from `canary_file`; `unseal_threshold < 2`; `anomaly_min_burst = 0`.

A fully commented example is in [`.env.toml.example`](../.env.toml.example).
