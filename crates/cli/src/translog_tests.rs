//! Tests for `translog.rs`, against a stand-in log that keeps a real Merkle
//! tree and signs as Rekor does, and against an entry of the real one.

use std::io::{BufRead, BufReader, Read};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use super::*;
use crate::audit::{Anchor, append_checkpoint};

/// This project's own v0.2.1 release, as Rekor returned it on 2026-12-23.
const REAL_ENTRY: &str = include_str!("../testdata/rekor-entry.json");

fn rekor_key() -> PublicKey {
    PublicKey::from_pem(REKOR_KEY.as_bytes()).unwrap()
}

fn real_entry() -> Entry {
    one_entry(serde_json::from_str(REAL_ENTRY).unwrap()).unwrap()
}

/// The root and one leaf's proof by the recursive definition (RFC 9162, 2.1),
/// written apart from the code under test.
fn tree(leaves: &[[u8; 32]], at: usize) -> ([u8; 32], Vec<[u8; 32]>) {
    if leaves.len() == 1 {
        return (leaves[0], Vec::new());
    }
    let split = leaves.len().next_power_of_two() / 2;
    let (left, right) = leaves.split_at(split);
    let (l, mut lp) = tree(left, at.min(split - 1));
    let (r, mut rp) = tree(right, at.saturating_sub(split));
    let root = node_hash(&l, &r);
    if at < split {
        lp.push(r);
        (root, lp)
    } else {
        rp.push(l);
        (root, rp)
    }
}

#[derive(Default)]
struct Behaviour {
    /// Answers a submission without its proof, as some versions do.
    late_proof: bool,
    /// Answers a submission with the entry before it.
    wrong_entry: bool,
    /// The search finds nothing.
    blind: bool,
    /// Every request fails.
    down: bool,
}

struct FakeLog {
    key: rcgen::KeyPair,
    bodies: Vec<Vec<u8>>,
    behaviour: Behaviour,
    requests: usize,
}

impl FakeLog {
    fn public(&self) -> PublicKey {
        PublicKey::from_pem(self.key.public_key_pem().as_bytes()).unwrap()
    }

    fn sign(&self, text: &str) -> Vec<u8> {
        let rng = SystemRandom::new();
        EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &self.key.serialize_der(),
            &rng,
        )
        .unwrap()
        .sign(&rng, text.as_bytes())
        .unwrap()
        .as_ref()
        .to_vec()
    }

    fn uuid(&self, i: usize) -> String {
        format!("00000000000000aa{}", hex(&leaf_hash(&self.bodies[i])))
    }

    fn entry(&self, i: usize) -> Value {
        let leaves: Vec<_> = self.bodies.iter().map(|b| leaf_hash(b)).collect();
        let (root, proof) = tree(&leaves, i);
        let id = self.public().id();
        let head = format!("test log - 170\n{}\n{}\n", leaves.len(), B64.encode(root));
        let mut signature = id[..4].to_vec();
        signature.extend(self.sign(&head));
        let body = B64.encode(&self.bodies[i]);
        // One second apart; the log's index runs ahead of the tree's, as
        // Rekor's does.
        let (time, index) = (1_800_000_000 + i as i64, 1000 + i as u64);
        let promise = json!({
            "body": body, "integratedTime": time, "logID": hex(&id), "logIndex": index
        });
        json!({ self.uuid(i): {
            "body": body,
            "integratedTime": time,
            "logID": hex(&id),
            "logIndex": index,
            "verification": {
                "signedEntryTimestamp": B64.encode(self.sign(&promise.to_string())),
                "inclusionProof": {
                    "logIndex": i,
                    "treeSize": leaves.len(),
                    "rootHash": hex(&root),
                    "hashes": proof.iter().map(|h| hex(h)).collect::<Vec<_>>(),
                    "checkpoint": format!("{head}\n\u{2014} test {}\n", B64.encode(signature)),
                },
            },
        }})
    }

    fn respond(&mut self, path: &str, body: &[u8]) -> (u16, Value) {
        self.requests += 1;
        if self.behaviour.down {
            return (503, json!({ "message": "try again later" }));
        }
        let body: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        match path {
            "/api/v1/log/entries" => {
                self.bodies.push(body.to_string().into_bytes());
                let i = self.bodies.len() - 1;
                let mut entry = self.entry(i - usize::from(self.behaviour.wrong_entry));
                if self.behaviour.late_proof {
                    entry[self.uuid(i)]["verification"]
                        .as_object_mut()
                        .unwrap()
                        .remove("inclusionProof");
                }
                (201, entry)
            }
            "/api/v1/index/retrieve" => {
                let key = body["publicKey"]["content"].as_str().unwrap();
                let found = (0..self.bodies.len())
                    .filter(|&i| {
                        let b: Value = serde_json::from_slice(&self.bodies[i]).unwrap();
                        !self.behaviour.blind
                            && b.pointer("/spec/signature/publicKey/content") == Some(&json!(key))
                    })
                    .map(|i| json!(self.uuid(i)))
                    .collect();
                (200, Value::Array(found))
            }
            "/api/v1/log/entries/retrieve" => {
                let wanted = body["entryUUIDs"].as_array().unwrap();
                assert!(wanted.len() <= 10, "Rekor refuses more than 10 at once");
                let found = (0..self.bodies.len())
                    .filter(|&i| wanted.contains(&json!(self.uuid(i))))
                    .map(|i| self.entry(i))
                    .collect();
                (200, Value::Array(found))
            }
            _ => {
                let uuid = path.strip_prefix("/api/v1/log/entries/").unwrap();
                let i = (0..self.bodies.len())
                    .find(|&i| self.uuid(i) == uuid)
                    .unwrap();
                (200, self.entry(i))
            }
        }
    }
}

fn serve(stream: TcpStream, log: &Mutex<FakeLog>) {
    let mut reader = BufReader::new(stream);
    let mut first = String::new();
    if reader.read_line(&mut first).unwrap_or(0) == 0 {
        return;
    }
    let path = first.split(' ').nth(1).unwrap().to_string();
    let mut length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if line.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let (status, answer) = log.lock().unwrap().respond(&path, &body);
    let answer = answer.to_string();
    let _ = write!(
        reader.into_inner(),
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
        answer.len()
    );
}

/// A checkpoint file, a key and a running stand-in log.
struct Setup {
    dir: tempfile::TempDir,
    fake: Arc<Mutex<FakeLog>>,
    log: Log,
}

impl Setup {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        create_key(&dir.path().join("log.key")).unwrap();
        let mut fake = FakeLog {
            key: rcgen::KeyPair::generate().unwrap(),
            bodies: Vec::new(),
            behaviour: Behaviour::default(),
            requests: 0,
        };
        // Entries of other people, which must not matter.
        for i in 0..3 {
            fake.bodies
                .push(json!({ "kind": "other", "n": i }).to_string().into_bytes());
        }
        let key = fake.public();
        let fake = Arc::new(Mutex::new(fake));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let shared = fake.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                serve(stream.unwrap(), &shared);
            }
        });
        let log = Log { url, key };
        Self { dir, fake, log }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn checkpoint(&self, length: u64) {
        let anchor = Anchor {
            node: 1,
            genesis: "11".repeat(32),
            length,
            tip: format!("{length:064x}"),
        };
        append_checkpoint(&self.path("cp"), 1, vec![anchor]).unwrap();
    }

    fn publish(&self) -> anyhow::Result<Outcome> {
        publish(
            &self.path("cp"),
            &self.path("log.key"),
            &self.path("cp.receipts"),
            &self.log,
        )
    }

    fn check(&self, online: bool) -> anyhow::Result<PublishedReport> {
        check_published(
            &self.path("cp"),
            &[self.path("log.key.pub")],
            &self.path("cp.receipts"),
            &self.log,
            online,
        )
    }

    /// Keeps only the first `n` lines of a file.
    fn cut(&self, name: &str, n: usize) {
        let text = std::fs::read_to_string(self.path(name)).unwrap();
        let kept: String = text.lines().take(n).map(|l| format!("{l}\n")).collect();
        std::fs::write(self.path(name), kept).unwrap();
    }
}

fn lines_of(report: &PublishedReport) -> Vec<usize> {
    report.found.iter().map(|f| f.line).collect()
}

#[track_caller]
fn fails<T: std::fmt::Debug>(result: anyhow::Result<T>, why: &str) {
    let e = format!("{:#}", result.unwrap_err());
    assert!(e.contains(why), "expected {why:?} in: {e}");
}

#[test]
fn an_entry_of_the_real_rekor_verifies_with_the_built_in_key() {
    let entry = real_entry();
    let body = entry.verify_in_log(&rekor_key()).unwrap();
    assert!(entry.uuid.ends_with(&hex(&leaf_hash(&body))));
    assert_eq!(entry.time(), "2026-12-23T10:23:15+00:00");
    // It is a release attestation, not a signed hash.
    fails(entry.verify(&rekor_key()), "not a signed SHA-256");
}

#[test]
fn a_changed_real_entry_is_refused() {
    type Change = fn(&mut Entry);
    let changes: [(&str, Change); 9] = [
        ("time", |e| e.integrated_time -= 1),
        ("index", |e| e.log_index += 1),
        ("body", |e| e.body = B64.encode("{}")),
        ("log", |e| e.log_id = "00".repeat(32)),
        ("no proof", |e| e.verification.inclusion_proof = None),
        ("proof position", |e| {
            e.verification.inclusion_proof.as_mut().unwrap().log_index ^= 1
        }),
        ("proof hash", |e| {
            e.verification.inclusion_proof.as_mut().unwrap().hashes[3] = "00".repeat(32)
        }),
        ("stated root", |e| {
            e.verification.inclusion_proof.as_mut().unwrap().root_hash = "00".repeat(32)
        }),
        ("tree head", |e| {
            let p = e.verification.inclusion_proof.as_mut().unwrap();
            p.checkpoint =
                p.checkpoint
                    .replacen(&p.tree_size.to_string(), &(p.tree_size + 1).to_string(), 1);
            p.tree_size += 1;
        }),
    ];
    for (what, change) in changes {
        let mut entry = real_entry();
        change(&mut entry);
        assert!(
            entry.verify_in_log(&rekor_key()).is_err(),
            "{what}: accepted"
        );
    }
}

#[test]
fn inclusion_proofs_hold_for_every_leaf_of_every_small_tree_and_no_other_place() {
    let leaves: Vec<_> = (0u8..33).map(|i| leaf_hash(&[i])).collect();
    for size in 1..=leaves.len() {
        for at in 0..size {
            let (root, proof) = tree(&leaves[..size], at);
            for claimed in 0..=size {
                let got = root_from_proof(leaves[at], claimed as u64, size as u64, &proof);
                assert_eq!(got == Some(root), claimed == at, "{size} {at} {claimed}");
            }
            // A proof cut short or made longer leads nowhere.
            let mut longer = proof.clone();
            longer.push([0; 32]);
            assert_eq!(
                root_from_proof(leaves[at], at as u64, size as u64, &longer),
                None
            );
            if !proof.is_empty() {
                let short = &proof[..proof.len() - 1];
                assert_eq!(
                    root_from_proof(leaves[at], at as u64, size as u64, short),
                    None
                );
            }
        }
    }
}

#[test]
fn the_newest_checkpoint_is_published_once_and_checks_offline() {
    let s = Setup::new();
    s.checkpoint(10);
    s.checkpoint(20);
    let Outcome::Published(found) = s.publish().unwrap() else {
        panic!("not published");
    };
    assert_eq!((found.line, found.log_index), (2, 1003));
    let sent: Value = serde_json::from_slice(&s.fake.lock().unwrap().bodies[3]).unwrap();
    let cp = std::fs::read_to_string(s.path("cp")).unwrap();
    assert_eq!(
        sent["spec"]["data"]["hash"]["value"],
        line_hash(cp.lines().last().unwrap())
    );
    assert!(!sent.to_string().contains("tip"), "the checkpoint was sent");

    let requests = s.fake.lock().unwrap().requests;
    assert_eq!(s.publish().unwrap(), Outcome::Already(found));
    s.checkpoint(30);
    let report = s.check(false).unwrap();
    assert_eq!((lines_of(&report), report.checkpoints), (vec![2], 3));
    assert_eq!(s.fake.lock().unwrap().requests, requests, "asked the log");

    s.publish().unwrap();
    assert_eq!(lines_of(&s.check(false).unwrap()), [2, 3]);
}

#[test]
fn a_file_cut_back_or_replaced_after_publishing_is_caught() {
    let s = Setup::new();
    s.checkpoint(10);
    s.checkpoint(20);
    s.publish().unwrap();
    s.cut("cp", 1);
    fails(s.check(false), "cut back or replaced");
    // Nor is the shortened file published on, with a new line or without.
    fails(s.publish(), "cut back or replaced");
    s.checkpoint(21);
    fails(s.publish(), "cut back or replaced");
    fails(s.check(false), "cut back or replaced");
    assert_eq!(s.fake.lock().unwrap().bodies.len(), 4);
}

#[test]
fn only_the_log_shows_a_file_and_receipts_cut_together() {
    let s = Setup::new();
    s.checkpoint(10);
    s.publish().unwrap();
    s.checkpoint(20);
    s.publish().unwrap();
    let report = s.check(true).unwrap();
    assert_eq!((report.searched, report.not_found_by_search), (Some(2), 0));
    s.cut("cp", 1);
    s.cut("cp.receipts", 1);
    assert_eq!(lines_of(&s.check(false).unwrap()), [1]);
    fails(s.check(true), "cut back or replaced");
}

#[test]
fn lost_receipts_are_made_up_for_by_the_search_across_batches() {
    let s = Setup::new();
    for n in 1..=23 {
        s.checkpoint(n);
        s.publish().unwrap();
    }
    std::fs::remove_file(s.path("cp.receipts")).unwrap();
    fails(s.check(false), "nothing published was found");
    let report = s.check(true).unwrap();
    assert_eq!(lines_of(&report), (1..=23).collect::<Vec<_>>());
    assert_eq!(report.searched, Some(23));
}

#[test]
fn a_search_that_finds_nothing_is_reported_but_receipts_still_count() {
    let s = Setup::new();
    s.checkpoint(10);
    s.publish().unwrap();
    s.fake.lock().unwrap().behaviour.blind = true;
    let report = s.check(true).unwrap();
    assert_eq!((report.searched, report.not_found_by_search), (Some(0), 1));
}

#[test]
fn a_proof_that_comes_late_is_asked_for() {
    let s = Setup::new();
    s.fake.lock().unwrap().behaviour.late_proof = true;
    s.checkpoint(10);
    s.publish().unwrap();
    assert_eq!(lines_of(&s.check(false).unwrap()), [1]);
}

#[test]
fn an_answer_that_does_not_verify_leaves_no_receipt() {
    let s = Setup::new();
    s.checkpoint(10);
    s.publish().unwrap();
    s.checkpoint(20);
    let receipts = std::fs::read(s.path("cp.receipts")).unwrap();
    // The entry of the checkpoint before: genuine, but not what was sent.
    s.fake.lock().unwrap().behaviour.wrong_entry = true;
    fails(s.publish(), "not 2; no receipt was kept");
    // A log that signs with another key than the one trusted.
    s.fake.lock().unwrap().behaviour.wrong_entry = false;
    s.fake.lock().unwrap().key = rcgen::KeyPair::generate().unwrap();
    fails(s.publish(), "no receipt was kept");
    s.fake.lock().unwrap().behaviour.down = true;
    fails(s.publish(), "503");
    assert_eq!(std::fs::read(s.path("cp.receipts")).unwrap(), receipts);
}

#[test]
fn the_right_keys_are_needed_and_a_changed_key_can_be_named_too() {
    let s = Setup::new();
    s.checkpoint(10);
    s.publish().unwrap();
    std::fs::rename(s.path("log.key"), s.path("old.key")).unwrap();
    std::fs::rename(s.path("log.key.pub"), s.path("old.key.pub")).unwrap();
    create_key(&s.path("log.key")).unwrap();
    fails(s.check(false), "signed with another key");
    s.checkpoint(20);
    s.publish().unwrap();
    fails(s.check(false), "signed with another key");
    let both = [s.path("old.key.pub"), s.path("log.key.pub")];
    let report =
        check_published(&s.path("cp"), &both, &s.path("cp.receipts"), &s.log, true).unwrap();
    assert_eq!(lines_of(&report), [1, 2]);
    assert_eq!(report.searched, Some(2));
}

#[test]
fn an_entry_whose_signature_is_not_the_keys_is_refused() {
    let s = Setup::new();
    s.checkpoint(10);
    // A log that does not check signatures: right hash, right key, signature
    // of something else.
    let key = PublicKey::read(&s.path("log.key.pub")).unwrap();
    let cp = std::fs::read_to_string(s.path("cp")).unwrap();
    let signature = s.fake.lock().unwrap().sign("something else");
    let entry = s
        .log
        .submit(&line_hash(cp.trim_end()), &signature, &key)
        .unwrap();
    std::fs::write(
        s.path("cp.receipts"),
        format!("{}\n", serde_json::to_string(&entry).unwrap()),
    )
    .unwrap();
    fails(s.check(false), "signature that does not verify");
}

#[test]
fn an_entry_of_another_kind_or_log_is_named_as_such() {
    let s = Setup::new();
    s.checkpoint(10);
    s.publish().unwrap();
    // The same fields under another kind mean something else.
    let mut fake = s.fake.lock().unwrap();
    let mut body: Value = serde_json::from_slice(&fake.bodies[3]).unwrap();
    body["kind"] = json!("rekord");
    fake.bodies.push(body.to_string().into_bytes());
    let entry = one_entry(fake.entry(4)).unwrap();
    drop(fake);
    fails(entry.verify(&s.log.key), "not a signed SHA-256");
    fails(entry.verify(&rekor_key()), "from another log");
}

#[test]
fn a_receipts_file_cut_mid_line_and_an_empty_checkpoint_file_are_refused() {
    let s = Setup::new();
    fails(s.publish(), "holds no checkpoint");
    s.checkpoint(10);
    s.publish().unwrap();
    let text = std::fs::read_to_string(s.path("cp.receipts")).unwrap();
    std::fs::write(s.path("cp.receipts"), text.trim_end()).unwrap();
    fails(s.check(false), "cut short");
    fails(s.publish(), "cut short");
}

#[test]
fn keys_are_not_overwritten_and_another_log_needs_its_key() {
    let s = Setup::new();
    fails(create_key(&s.path("log.key")), "refusing to overwrite");
    fails(
        Log::new(Some("https://log.example"), None).map(|_| ()),
        "--log-key",
    );
    assert!(Log::new(Some("https://rekor.sigstore.dev/"), None).is_ok());
    let key = PublicKey::read(&s.path("log.key.pub")).unwrap();
    assert_eq!(PublicKey::from_pem(key.to_pem().as_bytes()).unwrap(), key);
    fails(PublicKey::read(&s.path("log.key")), "PUBLIC KEY");
}
