use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::Args;
use serde_json::{Value, json};

/// Connection details for talking to a running `sentinel-node` over mTLS.
/// The node only accepts clients whose certificate is signed by its CA, so
/// every admin command needs a client identity.
#[derive(Args, Debug, Clone)]
pub struct NodeArgs {
    /// Base URL of the node, e.g. https://127.0.0.1:8443
    #[arg(long)]
    pub node: String,
    /// Client certificate (PEM) presented to the node.
    #[arg(long)]
    pub cert: PathBuf,
    /// Private key (PEM) for the client certificate.
    #[arg(long)]
    pub key: PathBuf,
    /// CA certificate (PEM) that signed the node's server certificate.
    #[arg(long)]
    pub ca: PathBuf,
}

/// What the node said after a share was submitted.
#[derive(Debug, PartialEq, Eq)]
pub enum SubmitOutcome {
    Pending { contributed: u64, threshold: u64 },
    Unsealed,
}

pub struct NodeClient {
    http: reqwest::blocking::Client,
    base: String,
}

impl NodeClient {
    pub fn connect(args: &NodeArgs) -> anyhow::Result<Self> {
        // reqwest's TLS stack and our direct rustls dependency each enable
        // a different crypto provider; rustls 0.23 refuses to guess when
        // both are compiled in, so pick `ring` explicitly (exactly what
        // sentinel-node does at startup). The result is ignored on
        // purpose: `Err` just means a provider was already installed.
        let _ = rustls::crypto::ring::default_provider().install_default();

        let mut identity_pem = std::fs::read(&args.cert)
            .with_context(|| format!("reading {}", args.cert.display()))?;
        identity_pem.extend_from_slice(
            &std::fs::read(&args.key).with_context(|| format!("reading {}", args.key.display()))?,
        );
        let identity = reqwest::Identity::from_pem(&identity_pem)
            .context("client cert/key are not a valid PEM identity")?;
        // Every CA in the file: there are two while a cluster changes its CA.
        let cas = reqwest::Certificate::from_pem_bundle(
            &std::fs::read(&args.ca).with_context(|| format!("reading {}", args.ca.display()))?,
        )
        .context("CA file is not valid PEM")?;
        if cas.is_empty() {
            bail!("{} holds no certificate", args.ca.display());
        }

        let mut http = reqwest::blocking::Client::builder().identity(identity);
        for ca in cas {
            http = http.add_root_certificate(ca);
        }
        let http = http
            .use_rustls_tls()
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self {
            http,
            base: args.node.trim_end_matches('/').to_string(),
        })
    }

    /// Submits one key holder's decrypted share (already hex-encoded).
    pub fn submit_share(&self, holder_id: &str, share_hex: &str) -> anyhow::Result<SubmitOutcome> {
        let resp = self
            .http
            .post(format!("{}/sys/unseal", self.base))
            .json(&json!({ "holder_id": holder_id, "share": share_hex }))
            .send()
            .context("could not reach the node")?;
        let status = resp.status();
        let body: Value = resp.json().unwrap_or(Value::Null);
        parse_submit_response(status.as_u16(), &body)
    }

    pub fn seal(&self) -> anyhow::Result<()> {
        let resp = self
            .http
            .post(format!("{}/sys/seal", self.base))
            .send()
            .context("could not reach the node")?;
        if resp.status().is_success() {
            Ok(())
        } else {
            bail!("node refused to seal: HTTP {}", resp.status())
        }
    }

    /// Asks the node to re-seal every legacy secret value bound to its name
    /// (`POST /sys/rewrap`). Returns the node's JSON report. A rewrap commits
    /// one change per legacy value through Raft, so it can take a while on a
    /// large vault: this request gets ten minutes, not the usual ten seconds.
    pub fn rewrap(&self, dry_run: bool) -> anyhow::Result<Value> {
        let resp = self
            .http
            .post(format!("{}/sys/rewrap?dry_run={dry_run}", self.base))
            .timeout(Duration::from_secs(600))
            .send()
            .context("could not reach the node")?;
        let status = resp.status();
        let body: Value = resp.json().unwrap_or(Value::Null);
        if status.is_success() {
            Ok(body)
        } else {
            let why = body
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("no details");
            if status.as_u16() == 421 {
                bail!("this node is not the leader; run the rewrap against the leader ({why})")
            }
            bail!("node refused the rewrap: HTTP {status}: {why}")
        }
    }

    /// `PUT /secrets/{key}` with a raw value; returns the HTTP status. Used by
    /// `bench`. The body is read to the end so the connection is reused.
    pub fn put_secret(&self, key: &str, value: Vec<u8>) -> anyhow::Result<u16> {
        let resp = self
            .http
            .put(format!("{}/secrets/{key}", self.base))
            .body(value)
            .send()
            .context("could not reach the node")?;
        let status = resp.status().as_u16();
        let _ = resp.bytes();
        Ok(status)
    }

    /// `GET /secrets/{key}`, linearizable when `consistent`; returns the HTTP
    /// status. Used by `bench`.
    pub fn get_secret(&self, key: &str, consistent: bool) -> anyhow::Result<u16> {
        let mut url = format!("{}/secrets/{key}", self.base);
        if consistent {
            url.push_str("?consistent=true");
        }
        let resp = self
            .http
            .get(url)
            .send()
            .context("could not reach the node")?;
        let status = resp.status().as_u16();
        let _ = resp.bytes();
        Ok(status)
    }

    /// Sends one request and returns the status and the JSON body (`Null`
    /// when there is none).
    fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> anyhow::Result<(u16, Value)> {
        let mut req = self.http.request(method, format!("{}{path}", self.base));
        if let Some(body) = body {
            req = req.json(&body);
        }
        let resp = req.send().context("could not reach the node")?;
        let status = resp.status().as_u16();
        Ok((status, resp.json().unwrap_or(Value::Null)))
    }

    /// `POST /sys/rotate`: a new active data-key term.
    pub fn rotate(&self) -> anyhow::Result<Value> {
        let (status, body) = self.send(reqwest::Method::POST, "/sys/rotate", None)?;
        expect_ok(status, &body, "the rotation")
    }

    /// `POST /sys/rekey` with the new canary.bin.
    pub fn rekey_start(&self, canary: &[u8]) -> anyhow::Result<Value> {
        let (status, body) = self.send(
            reqwest::Method::POST,
            "/sys/rekey",
            Some(json!({ "canary": to_hex(canary) })),
        )?;
        expect_ok(status, &body, "the rekey")
    }

    /// `POST /sys/rekey/share`: one holder's `current` or `new` share.
    pub fn rekey_share(
        &self,
        holder_id: &str,
        which: &str,
        share_hex: &str,
    ) -> anyhow::Result<Value> {
        let (status, body) = self.send(
            reqwest::Method::POST,
            "/sys/rekey/share",
            Some(json!({ "holder_id": holder_id, "key": which, "share": share_hex })),
        )?;
        expect_ok(status, &body, "the share")
    }

    pub fn rekey_status(&self) -> anyhow::Result<Value> {
        let (status, body) = self.send(reqwest::Method::GET, "/sys/rekey", None)?;
        expect_ok(status, &body, "the status request")
    }

    pub fn rekey_cancel(&self) -> anyhow::Result<()> {
        let (status, body) = self.send(reqwest::Method::DELETE, "/sys/rekey", None)?;
        expect_ok(status, &body, "the cancellation").map(|_| ())
    }

    /// `POST /sys/crl`: the cluster's new revocation list.
    pub fn push_crl(&self, crl: &[u8]) -> anyhow::Result<Value> {
        let (status, body) = self.send(
            reqwest::Method::POST,
            "/sys/crl",
            Some(json!({ "crl": to_hex(crl) })),
        )?;
        expect_ok(status, &body, "the CRL")
    }

    /// `GET /sys/crl`.
    pub fn crl_status(&self) -> anyhow::Result<Value> {
        let (status, body) = self.send(reqwest::Method::GET, "/sys/crl", None)?;
        expect_ok(status, &body, "the CRL request")
    }

    /// `GET /sys/audit-anchors`: every node's audit tip, as this node holds them.
    pub fn audit_anchors(&self) -> anyhow::Result<Value> {
        let (status, body) = self.send(reqwest::Method::GET, "/sys/audit-anchors", None)?;
        expect_ok(status, &body, "the audit anchor request")
    }

    /// `GET /sys/audit-replicas`: this node's copies of the other nodes' logs.
    pub fn audit_replicas(&self) -> anyhow::Result<Value> {
        let (status, body) = self.send(reqwest::Method::GET, "/sys/audit-replicas", None)?;
        expect_ok(status, &body, "the audit replica request")
    }

    /// `/sys/auto-unseal`: `GET` (status), `POST` (arm) or `DELETE` (disarm).
    pub fn auto_unseal(&self, method: reqwest::Method) -> anyhow::Result<Value> {
        let (status, body) = self.send(method, "/sys/auto-unseal", None)?;
        expect_ok(status, &body, "the auto-unseal request")
    }

    /// `GET /sys/members`.
    pub fn members(&self) -> anyhow::Result<Value> {
        let (status, body) = self.send(reqwest::Method::GET, "/sys/members", None)?;
        expect_ok(status, &body, "the membership request")
    }

    /// `POST /sys/members`. Adding a node can take a minute while the leader
    /// catches it up, so this request gets a longer allowance.
    pub fn change_members(&self, request: Value) -> anyhow::Result<Value> {
        let resp = self
            .http
            .post(format!("{}/sys/members", self.base))
            .timeout(Duration::from_secs(120))
            .json(&request)
            .send()
            .context("could not reach the node")?;
        let status = resp.status().as_u16();
        let body = resp.json().unwrap_or(Value::Null);
        expect_ok(status, &body, "the membership change")
    }

    pub fn reset_session(&self) -> anyhow::Result<()> {
        let resp = self
            .http
            .delete(format!("{}/sys/unseal", self.base))
            .send()
            .context("could not reach the node")?;
        if resp.status().is_success() {
            Ok(())
        } else {
            bail!(
                "node refused to reset the unseal session: HTTP {}",
                resp.status()
            )
        }
    }
}

/// The body of a 2xx answer, or an error carrying the node's message.
pub fn expect_ok(status: u16, body: &Value, what: &str) -> anyhow::Result<Value> {
    if (200..300).contains(&status) {
        return Ok(body.clone());
    }
    let why = body
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("no details");
    if status == 421 {
        bail!("this node is not the leader; run this against the leader ({why})")
    }
    bail!("node refused {what}: HTTP {status}: {why}")
}

/// `1, 2, 4` from a `[{"id": 1, ...}, ...]` list.
pub fn voter_ids(list: &Value) -> String {
    list.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|m| m["id"].as_u64())
                .map(|id| id.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
}

/// The `members list` report.
pub fn members_text(body: &Value) -> String {
    let mut out = format!(
        "node {} ({}, term {}); configuration at log index {}, {}\n",
        body["node_id"],
        body["role"].as_str().unwrap_or("?"),
        body["term"],
        body["index"],
        if body["committed"].as_bool() == Some(true) {
            "committed"
        } else {
            "not yet committed"
        }
    );
    let list = |v: &Value, out: &mut String| {
        for m in v.as_array().into_iter().flatten() {
            let addr = m["addr"].as_str().unwrap_or("");
            out.push_str(&format!(
                "  {:>4}  {}\n",
                m["id"],
                if addr.is_empty() {
                    "(address from config)"
                } else {
                    addr
                }
            ));
        }
    };
    out.push_str("voters:\n");
    list(&body["voters"], &mut out);
    if !body["joint_old"].is_null() {
        out.push_str("changing from (joint consensus; both sets must agree):\n");
        list(&body["joint_old"], &mut out);
    }
    // Absent from a node that predates it.
    let replaced = plain_ids(&body["replaced"]);
    if !replaced.is_empty() {
        out.push_str(&format!(
            "NOT COUNTED, lost their data directory: {replaced}\n  remove each with `members remove`, start it empty with join = true, and add it back\n"
        ));
    }
    out
}

fn plain_ids(ids: &Value) -> String {
    ids.as_array()
        .into_iter()
        .flatten()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The `crl status` report: the cluster's lists, one per CA, and the one
/// from `crl_path`.
pub fn crl_text(body: &Value) -> String {
    let list = |name: &str, v: &Value| -> String {
        let number = v["number"]
            .as_str()
            .map_or_else(|| "without a number".to_string(), |n| format!("number {n}"));
        format!(
            "{name}: CRL {number} from {} (CA key {}), {} certificate(s) revoked\n",
            v["issuer"].as_str().unwrap_or("?"),
            short_key(&v["ca_key"]),
            v["revoked"]
        )
    };
    let items = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let mut out = String::new();
    let cluster = items(&body["cluster"]);
    if cluster.is_empty() {
        out.push_str("cluster: none\n");
    }
    for crl in &cluster {
        out.push_str(&list("cluster", crl));
    }
    if body["file"].is_null() {
        out.push_str("file (crl_path): none\n");
    } else {
        out.push_str(&list("file (crl_path)", &body["file"]));
    }
    for crl in items(&body["untrusted"]) {
        out.push_str(&format!(
            "not in force (this node does not trust that CA): {} (CA key {})\n",
            crl["list"].as_str().unwrap_or("?"),
            short_key(&crl["ca_key"])
        ));
    }
    match body["problem"].as_str() {
        Some(problem) => out.push_str(&format!("PROBLEM: {problem}\n")),
        None => out.push_str("no problem reported\n"),
    }
    out
}

/// Enough of a CA key's id to tell two CAs apart.
pub fn short_key(id: &Value) -> &str {
    let id = id.as_str().unwrap_or("unknown");
    id.get(..16).unwrap_or(id)
}

/// One line for the operator about where a rekey stands.
pub fn rekey_line(body: &Value) -> String {
    let n = |f: &str| body.get(f).and_then(Value::as_u64).unwrap_or(0);
    match body.get("status").and_then(Value::as_str) {
        Some("rekeyed") => "rekeyed: this node runs on the new key. Every other node is now sealed: unseal each with the new shares (sentinel-cli unseal-file), and point canary_file at the new canary.bin".into(),
        Some("started") => format!(
            "rekey started: submit {t} current and {t} new shares (sentinel-cli rekey share)",
            t = n("threshold")
        ),
        Some("collecting") => format!(
            "rekey in progress: current {}/{t}, new {}/{t}",
            n("current"),
            n("new"),
            t = n("threshold")
        ),
        Some("none") => "no rekey in progress".into(),
        _ => format!("unexpected answer from the node: {body}"),
    }
}

/// Pure so it can be unit-tested without a network.
pub fn parse_submit_response(status: u16, body: &Value) -> anyhow::Result<SubmitOutcome> {
    if status != 200 {
        let msg = body["error"].as_str().unwrap_or("no error message");
        bail!("node rejected the share (HTTP {status}): {msg}");
    }
    match body["status"].as_str() {
        Some("unsealed") => Ok(SubmitOutcome::Unsealed),
        Some("pending") => Ok(SubmitOutcome::Pending {
            contributed: body["contributed"].as_u64().unwrap_or(0),
            threshold: body["threshold"].as_u64().unwrap_or(0),
        }),
        other => bail!("unexpected response from node: status = {other:?}"),
    }
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_crl_report_names_every_list_and_a_problem() {
        let body = json!({
            "cluster": [
                {"ca_key": "aaaaaaaaaaaaaaaabbbb", "issuer": "CN=Sentinel CA", "number": "4", "revoked": 2},
                {"ca_key": "cccccccccccccccc0000", "issuer": "CN=Sentinel CA", "number": "1", "revoked": 0}
            ],
            "file": null,
            "untrusted": [{"ca_key": "dddddddddddddddd1111", "list": "CRL number 9 from CN=Old CA"}],
            "problem": null
        });
        assert_eq!(
            crl_text(&body),
            "cluster: CRL number 4 from CN=Sentinel CA (CA key aaaaaaaaaaaaaaaa), 2 certificate(s) revoked\n\
             cluster: CRL number 1 from CN=Sentinel CA (CA key cccccccccccccccc), 0 certificate(s) revoked\n\
             file (crl_path): none\n\
             not in force (this node does not trust that CA): CRL number 9 from CN=Old CA (CA key dddddddddddddddd)\n\
             no problem reported\n"
        );
        let body = json!({
            "cluster": [],
            "file": {"ca_key": "ee", "issuer": "CN=X", "number": null, "revoked": 0},
            "untrusted": [{"ca_key": null, "list": "CRL number 1 from CN=Y"}],
            "problem": "the CRL at crl.pem was refused"
        });
        let text = crl_text(&body);
        assert!(text.contains("cluster: none"), "{text}");
        assert!(
            text.contains("CRL without a number from CN=X (CA key ee)"),
            "{text}"
        );
        assert!(text.contains("(CA key unknown)"), "{text}");
        assert!(
            text.contains("PROBLEM: the CRL at crl.pem was refused"),
            "{text}"
        );
    }

    #[test]
    fn the_members_report_names_every_voter_and_a_change_in_progress() {
        let body = json!({
            "node_id": 1, "role": "leader", "term": 3, "index": 9, "committed": true,
            "voters": [{"id": 1, "addr": ""}, {"id": 4, "addr": "https://n4:8443"}],
            "joint_old": null
        });
        let text = members_text(&body);
        assert!(text.contains("node 1 (leader, term 3)"), "{text}");
        assert!(text.contains("committed"));
        assert!(text.contains("https://n4:8443"));
        assert!(!text.contains("changing from"));
        assert!(!text.contains("NOT COUNTED"), "an older node says nothing");
        let mut wiped = body.clone();
        wiped["replaced"] = json!([]);
        assert!(!members_text(&wiped).contains("NOT COUNTED"));
        wiped["replaced"] = json!([4]);
        let text = members_text(&wiped);
        assert!(text.contains("NOT COUNTED, lost their data directory: 4\n"));
        assert_eq!(voter_ids(&body["voters"]), "1, 4");

        let joint = json!({
            "node_id": 2, "role": "follower", "term": 3, "index": 10, "committed": false,
            "voters": [{"id": 1, "addr": ""}],
            "joint_old": [{"id": 1, "addr": ""}, {"id": 2, "addr": ""}]
        });
        let text = members_text(&joint);
        assert!(text.contains("not yet committed"));
        assert!(text.contains("changing from"));
    }

    #[test]
    fn hex_encoding_is_lowercase_and_padded() {
        assert_eq!(to_hex(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
        assert_eq!(to_hex(&[]), "");
    }

    #[test]
    fn pending_response_is_parsed() {
        let body = json!({ "status": "pending", "contributed": 1, "threshold": 2 });
        assert_eq!(
            parse_submit_response(200, &body).unwrap(),
            SubmitOutcome::Pending {
                contributed: 1,
                threshold: 2
            }
        );
    }

    #[test]
    fn unsealed_response_is_parsed() {
        assert_eq!(
            parse_submit_response(200, &json!({ "status": "unsealed" })).unwrap(),
            SubmitOutcome::Unsealed
        );
    }

    #[test]
    fn rejections_surface_the_nodes_message() {
        let err = parse_submit_response(400, &json!({ "error": "bad request: nope" }))
            .unwrap_err()
            .to_string();
        assert!(err.contains("400") && err.contains("nope"), "got: {err}");
    }

    #[test]
    fn rekey_answers_become_one_line_each() {
        assert_eq!(
            rekey_line(&json!({ "status": "collecting", "current": 2, "new": 1, "threshold": 2 })),
            "rekey in progress: current 2/2, new 1/2"
        );
        assert!(
            rekey_line(&json!({ "status": "started", "threshold": 3 }))
                .contains("submit 3 current and 3 new")
        );
        assert!(
            rekey_line(&json!({ "status": "rekeyed" })).contains("unseal each with the new shares")
        );
        assert_eq!(
            rekey_line(&json!({ "status": "none" })),
            "no rekey in progress"
        );
        assert!(rekey_line(&Value::Null).starts_with("unexpected answer"));
    }

    #[test]
    fn refusals_carry_the_nodes_message_and_421_names_the_leader() {
        assert_eq!(
            expect_ok(201, &json!({"a": 1}), "x").unwrap(),
            json!({"a": 1})
        );
        let err = expect_ok(409, &json!({ "error": "conflict: busy" }), "the rekey")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("409") && err.contains("busy") && err.contains("the rekey"),
            "{err}"
        );
        assert!(
            expect_ok(421, &Value::Null, "x")
                .unwrap_err()
                .to_string()
                .contains("not the leader")
        );
    }

    #[test]
    fn nonsense_responses_are_an_error_not_a_panic() {
        assert!(parse_submit_response(200, &Value::Null).is_err());
        assert!(parse_submit_response(200, &json!({ "status": 7 })).is_err());
        assert!(parse_submit_response(500, &Value::Null).is_err());
    }
}
