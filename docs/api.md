# HTTP API reference

[← Back to the README](../README.md) · [Documentation index](README.md)

## 7. HTTP API Reference

All routes are served **only** over mTLS, and every route group requires a role (see [§12](security.md#12-security-model)). A valid certificate whose Common Name has no role gets `403`.

### 7.1 Routes

| Method & path | Role | Behaviour |
|---|---|---|
| `GET /` | admin, reader, writer | Dashboard page (polls `/api/status`) |
| `GET /api/status` | admin, reader, writer | JSON: role, term, commit index, sealed, audit (verified, persistent, healthy, tip hash, recent events), anomaly snapshot, revocation (`crl` configured, `revoked_by_crl`, `problem`) |
| `GET /cluster/status` | admin, reader, writer | `{role, term, commit_index, applied_index}` |
| `GET /healthz` | monitor, admin | Liveness: `200 {"status":"ok"}`, or `503` if the Raft actor stops answering (the failure class of an earlier deadlock) |
| `GET /readyz` | monitor, admin | Readiness: `200 {"ready":true,"role":...}`, or `503 {"ready":false,"reasons":[...]}` while the vault is sealed, the audit log cannot be written, Raft is unresponsive, the audit log does not match its anchor, its archived part does not verify, or the certificate revocation list needs attention (a new one was refused, or the one in force is past its next update). It does **not** prove a leader exists; a write sent to a follower still gets `421` |
| `GET /metrics` | monitor, admin | Prometheus text (format 0.0.4): sealed, audit health, size and archive, Raft term/indexes/leadership, and counters for reads, writes, deletes, denials, auto-seals, unseals, legacy-envelope reads, rewraps, keyring rotations and rekeys. Values are numbers only: no identity or secret name appears in it |
| `GET /secrets[?consistent=true\|false]` | reader, writer | List secret names (`503` if sealed) |
| `GET /secrets/{key}[?consistent=true\|false]` | reader, writer | Decrypt and return. Successful reads feed the anomaly detector. `consistent=true` makes the read linearizable ([§5.6](concepts.md#56-raft-consensus)): leader only (`421` elsewhere), `504` if the leader cannot confirm its majority. Without the parameter, the node's `linearizable_reads` setting decides |
| `PUT /secrets/{key}` | writer | Encrypt, replicate, return only after a **majority commit** and local apply. Leader only |
| `DELETE /secrets/{key}` | writer | Same contract as `PUT` |
| `POST /sys/unseal` | admin | Body `{"holder_id": "...", "share": "<hex>"}`; `{"status":"pending",...}` until the threshold, then `{"status":"unsealed"}` |
| `DELETE /sys/unseal` | admin | Discard a half-finished unseal session |
| `POST /sys/seal` | admin | Seal this node now |
| `GET /sys/members` | admin | The configuration in force on this node: `{node_id, role, term, voters: [{id, addr}], joint_old, index, committed, replaced}`. `replaced` lists the voters that came back without their Raft directory and are not counted (the leader knows them all, another node only itself). `joint_old` is non-null during a change ([§5.6](concepts.md#56-raft-consensus)) |
| `GET /sys/audit-anchors` | admin | `{"node":N,"anchors":[{"node","genesis","length","tip"}...],"mismatch":null\|"<why>"}`: every node's audit anchor as this node holds it, and whether this node's own log matches its own ([§5.16](concepts.md#516-audit-tip-anchoring-phase-47)) |
| `GET /sys/audit-replicas` | admin | `{"node":N,"enabled":bool,"dir":"...","copies":[{"node","entries","genesis","tip","archived","problem"}...]}`: this node's copies of the other nodes' audit logs ([§5.23](concepts.md#523-copies-of-every-nodes-audit-log-phase-55)) |
| `POST /sys/auto-unseal` | admin | Arm auto-unseal for the cluster: KMS encrypts the root key, the node decrypts it once to check, and commits it. `409` if this node is not configured for it, `503` if sealed, `502` if KMS fails or refuses ([§5.24](concepts.md#524-auto-unseal-through-aws-kms-phase-55)) |
| `DELETE /sys/auto-unseal` | admin | Disarm it for the cluster (works sealed) |
| `GET /sys/auto-unseal` | admin | `{"node","configured_key_id","armed":null\|{key_id,armed_at,by,disarmed_by_seal},"last_seal_index","problem","unsealed_automatically"}` |
| `POST /sys/crl` | admin | Body `{"crl":"<hex of a CRL file, PEM or DER>"}` (up to 1 MiB). Makes it the cluster's revocation list for the CA that signed it: it must verify against one of this node's CAs (else `400`) and be newer than the cluster's list for that CA (else `409`); it is committed through Raft (a follower forwards it) and every node enforces it within 2 s. Returns `{"crl":"CRL number N from <CA>","ca_key":"<SHA-256 of the CA's public key>","revocation":{...}}` ([§5.18](concepts.md#518-the-clusters-revocation-list-phase-49), [§5.19](concepts.md#519-one-list-per-ca-phase-50)) |
| `GET /sys/crl` | admin | `{"file":null\|{ca_key,issuer,number,revoked,this_update,next_update},"cluster":[{...}...],"untrusted":[{ca_key,list}...],"problem":null\|"<why>"}`: the lists in force on this node, the cluster's one per CA, and those it holds for CAs this node does not trust |
| `POST /sys/members` | admin | Body `{"action":"add","id":N,"addr":"https://host:port"}` or `{"action":"remove","id":N}`. An add catches the node up first (up to 60 s), then changes the voters by joint consensus; both answer `{index, voters}` once the final configuration has committed. `409` while another change is under way, for an existing voter, or if the node did not catch up; `404` to remove a node that is not a voter; `400` for an invalid address, id 0 or the only voter; `421` on a follower; `422` for an unknown action |
| `POST /sys/rotate` | admin | Add a new active term to the keyring ([§5.1](concepts.md#51-envelope-encryption)). Returns `{active_term, terms}`. `409` if the keyring changed meanwhile; leader only |
| `POST /sys/rekey` | admin | Start a rekey: body `{"canary": "<hex of the new canary.bin>"}`. `201 {"status":"started","threshold":K}`; `409` if one is in progress or v1/v2 values remain; leader only |
| `POST /sys/rekey/share` | admin | Body `{"holder_id", "share": "<hex>", "key": "current"\|"new"}`. `{"status":"collecting","current":n,"new":m,...}` until both quorums are in, then `{"status":"rekeyed"}` |
| `GET /sys/rekey` / `DELETE /sys/rekey` | admin | Progress of the rekey in progress (`{"status":"none"}` if none) / cancel it |
| `POST /sys/rewrap[?dry_run=true]` | admin | Re-seal every outdated secret value (v1, v2, or v3 under an inactive term) as v3 under the keyring's active term, one replicated compare-and-swap per value ([§5.1](concepts.md#51-envelope-encryption)). Returns `{dry_run, scanned, current, outdated, unbound, upgraded, changed_meanwhile, failed: [names]}`; never plaintext. `503` if sealed; `421` on a follower once there is something to change. A dry run changes nothing and works on any node |
| `POST /raft/vote` | peer | Raft `RequestVote` |
| `POST /raft/append-entries` | peer | Raft `AppendEntries` |
| `POST /raft/install-snapshot` | peer | A leader sends a follower that fell behind its trimmed log a whole snapshot. Body is binary ([`sentinel-codec`](concepts.md#520-the-binary-encoding-phase-52)), not JSON (JSON would spell every byte of the image as a number, about four times the size); the one route with a body limit above axum's 2 MiB default, capped at the snapshot size limit plus 1 MiB. The header `x-sentinel-raft-instances` (a JSON map) carries the voters' recorded instances; a node older than phase 60 ignores it |
| `POST /raft/seal-request` | peer | A follower asks the leader to seal the cluster; `202` from the leader, `421` otherwise |
| `POST /raft/forward/propose` | peer | A follower hands the leader an encoded command (body: raw bytes, up to 4 MiB) for a client write it has already authorized, encrypted and will audit; the leader proposes it and answers `{"index":N}` once a majority has committed it. `400` for bytes that are not a command, `421` if this node is not the leader (it never forwards again), `504` if the commit timed out ([§5.15](concepts.md#515-forwarding-to-the-leader-phase-46)) |
| `GET /raft/audit-log?from=N&max=M` | peer | Entries `N..N+M` of this node's own audit log (at most 1,000): `{"node","genesis","length","entries":[...]}`, for the other nodes' copies |
| `POST /raft/forward/read-index` | peer | A follower asks the leader for a read index for a consistent read: `{"index":N}`, `421` if not the leader, `504` without a majority |

### 7.2 Error model

Errors are JSON `{"error": "<message>"}`. Internal errors are logged server-side and returned as a generic `internal server error`.

| Status | Meaning |
|---|---|
| `400` | Malformed input (bad share, bad holder id, bad secret name), or the submitted shares did not rebuild the vault key |
| `403` | Authenticated, but the certificate's identity has no permission for this route (audited once per identity and permission per minute) |
| `404` | Secret does not exist |
| `409` | Conflict: already unsealed, duplicate holder in the session, or the vault has no canary and bootstrap is not allowed |
| `421` | This node is not the Raft leader and cannot forward: it knows no leader (an election is under way; retry shortly), or the operation is leader-only maintenance (`/sys/rotate`, `/sys/rewrap`, `/sys/rekey`, `/sys/members`). Since phase 46 a follower forwards ordinary writes and consistent reads to the leader itself |
| `503` | Vault sealed, leadership changed before the write committed (retry), or the **audit log is not writable** (secret operations are refused) |
| `504` | A write was not confirmed by a majority in time. **It may or may not have been applied**: check before retrying. For a consistent read: the leader could not confirm its majority in time, and nothing was returned |

### 7.3 Examples

```bash
# Unseal (each holder runs this themselves, with their own share file)
sentinel-cli unseal-file --node https://localhost:8443 --cert pki/alice-admin.crt \
  --key pki/alice-admin.key --ca pki/ca.crt --file vault/share-alice.enc

# Write and read as an application client
curl --cacert pki/ca.crt --cert pki/app-writer.crt --key pki/app-writer.key \
  -X PUT -d 'hunter2' https://localhost:8443/secrets/db-password        # 200
curl --cacert pki/ca.crt --cert pki/app-writer.crt --key pki/app-writer.key \
  https://localhost:8443/secrets/db-password                             # hunter2
# The same read, guaranteed not to be stale (on any node; a follower asks the leader for a read index)
curl --cacert pki/ca.crt --cert pki/app-writer.crt --key pki/app-writer.key   "https://localhost:8443/secrets/db-password?consistent=true"           # hunter2

# Role separation: an admin cannot read secrets
curl --cacert pki/ca.crt --cert pki/alice-admin.crt --key pki/alice-admin.key \
  https://localhost:8443/secrets/db-password                             # 403
```
