# CLI reference

[← Back to the README](../README.md) · [Documentation index](README.md)

## 8. CLI Reference

`sentinel-cli <COMMAND>` (build it with `cargo build -p sentinel-cli`; **`cargo test` does not rebuild the binary**).

Commands that talk to a node take `--node <URL> --cert <PEM> --key <PEM> --ca <PEM>`: the client certificate to present and the CA that signed the node's certificate.

| Command | Purpose |
|---|---|
| `pki ca --out DIR [--cn NAME] [--days N]` | Create a certificate authority (`ca.crt`, `ca.key`). Refuses to overwrite. |
| `pki issue --ca DIR --out DIR --cn NAME [--kind node\|client] [--san HOST]... [--uri URI]... [--days N]` | Issue `<cn>.crt` / `<cn>.key`. `node` certs (server + client auth) need at least one `--san`; `client` certs are client-auth only. `--uri` adds a URI SAN (for example a SPIFFE ID) that a `uri:` policy entry can name. |
| `pki crl --ca DIR --out FILE [--revoke SERIAL]... [--revoke-cert FILE]... [--days N]` | Write or update the certificate revocation list nodes read from `crl_path`, signed by the CA. What `FILE` already revokes stays revoked, and its CRL number goes up by one (nodes refuse a list whose number does not). `--revoke` takes a hex serial (`0x` and `:` allowed), `--revoke-cert` a certificate this CA issued. `--days` (default 7) sets its next update; publish a new one before then. Push the file with `crl push`, or copy it to every node's `crl_path`. |
| `pki fingerprint FILE` | Print `sha256:<hex>` for a certificate: the policy entry that names exactly that certificate. |
| `init --holder NAME... --threshold K --out DIR [--format passphrase\|plain] [--passphrase-env-prefix P]` | Provision a vault: generate the root key (never written to disk), split it K-of-N, write `canary.bin`, one share file per holder, and `PROVISIONING.txt`. Self-tests by rebuilding the key from the files it wrote. Refuses to write into a non-empty directory. |
| `unseal-file --file share-<name>.enc [--passphrase-env VAR]` + node flags | A holder decrypts their share locally and submits just that share; each holder of a quorum runs it once. Also available as `unseal` (since phase 43; before, `unseal` was the removed YubiKey command). |
| `submit-share --holder NAME` + node flags | Submit one already-decrypted share (hex on stdin). **Scripting and tests only**: it puts a plaintext share in your shell. |
| `seal` / `reset-unseal` + node flags | Seal a node now / discard a half-finished unseal session. |
| `rewrap [--dry-run]` + node flags | Upgrade every secret not yet in the current format (v3, under the keyring's active term) ([§5.1](concepts.md#51-envelope-encryption)). Run against the leader; prints the counts, the names of values that could not be decrypted, and whether `allow_legacy_envelopes` can now be turned off. Waits up to 10 minutes. |
| `members list` / `members add --id N --addr URL` / `members remove --id N` + node flags | Show the voters, or add or remove a node ([§5.6](concepts.md#56-raft-consensus)). Run changes against the leader. A node to add must already run with `join = true`; the command waits while the leader catches it up (up to two minutes in all). Removing the leader is allowed: another node takes over. |
| `crl push --file FILE` / `crl status` + node flags | Make a CRL from `pki crl` the cluster's list for the CA that signed it: committed through Raft, enforced by every node within seconds; refused if it does not verify or is not newer than the cluster's list for that CA. `status` shows the lists in force on a node (the cluster's, one per CA, and the `crl_path` file) and any problem ([§5.18](concepts.md#518-the-clusters-revocation-list-phase-49), [§5.19](concepts.md#519-one-list-per-ca-phase-50)) |
| `rotate` + node flags | Add a new active data-key term ([§5.1](concepts.md#51-envelope-encryption)). Run against the leader, then `rewrap` to move older values to it. |
| `rekey start --canary FILE` / `rekey share --file FILE [--new] [--passphrase-env VAR]` / `rekey status` / `rekey cancel` + node flags | Replace the root key with the one behind a new set of shares from `init` ([§5.1](concepts.md#51-envelope-encryption)). A share is decrypted locally, as with `unseal-file`; `--new` marks one of the new set. |
| `bench [--workers N] [--seconds S] [--value-bytes B] [--keys K] [--prefix P] [--phases write,read,read-consistent] [--json]` + node flags | Measure throughput and latency: N concurrent clients, each with its own mTLS connection, write and read real secrets for S seconds per phase. Run against the leader with a writer certificate, on a node with a large `anomaly_min_burst` ([§17](performance.md#17-performance)). |
| `verify [PATH] [--expect-tip HASH] [--expect-entries N] [--allow-torn-tail] [--checkpoints FILE [--node-id N]]` | Verify an audit log (the node's JSON-lines file or a JSON-array export). With `--checkpoints`, also check it against every checkpoint of its chain. Exit code is non-zero on any failure. |
| `audit checkpoint --out FILE` + node flags | Append every node's audit tip, as the node holds them, to a checkpoint file to keep outside the cluster; each line names the one before it by hash. Refused if the node reports an anchor mismatch ([§5.21](concepts.md#521-audit-checkpoints-outside-the-cluster-and-one-merged-view-phase-54)) |
| `audit merge --log N=PATH... [--checkpoints FILE] [--allow-torn-tail] [--out FILE]` | Verify every node's log (against the checkpoints too, if given) and write all entries as one stream in time order, as JSON lines; nothing is written unless every log passes |

### `verify`: what it can and cannot prove

The hash chain makes any edit, insertion, deletion or reordering **inside** the log detectable. It cannot, by itself, show that the **newest** entries were cut off the end. Record the tip hash somewhere the log's custodian cannot edit (the dashboard shows it, `sentinel-cli verify` prints it) and check it later with `--expect-tip`. Since phase 47 the cluster does this too: every node's tip is anchored on every node ([§5.16](concepts.md#516-audit-tip-anchoring-phase-47)); `GET /sys/audit-anchors` lists the anchors, and a node whose log is shorter than its anchor reports it. Since phase 54, `--checkpoints` checks a log against checkpoints kept outside the cluster, which also covers every node rewritten together ([§5.21](concepts.md#521-audit-checkpoints-outside-the-cluster-and-one-merged-view-phase-54)).
