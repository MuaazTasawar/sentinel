//! `sentinel-cli bench`: a closed-loop load generator for a running node.
//!
//! Each worker is a separate client with its own mTLS connection. It sends
//! one request, waits for the answer, records how long it took, and sends
//! the next, until the phase's time is up. So throughput is what `workers`
//! concurrent clients get, and every latency includes the full round trip
//! (TLS, authorization, audit append, and for writes the Raft commit).
//!
//! Phases, run in the order given:
//!   write            PUT of a value of `value_bytes` bytes
//!   read             GET (served from the node's local state)
//!   read-consistent  GET ?consistent=true (read index: a heartbeat round to
//!                    a majority first; leader only)
//!
//! Every key is written once before the first phase, so reads never miss.
//!
//! Point it at the LEADER for numbers about the cluster itself: a follower
//! forwards writes and consistent reads to the leader, which adds a hop.
//! A 421 means the node knows no leader (an election is under way). Reads at benchmark rates also look like exfiltration to the
//! auto-seal detector, so the node needs a large `anomaly_min_burst` (the
//! benchmark script sets one); a sealed node answers 503 and the run says so.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use anyhow::bail;
use serde_json::{Value, json};

use crate::unseal::{NodeArgs, NodeClient};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Write,
    Read,
    ReadConsistent,
}

impl Phase {
    pub fn name(self) -> &'static str {
        match self {
            Phase::Write => "write",
            Phase::Read => "read",
            Phase::ReadConsistent => "read-consistent",
        }
    }

    /// Parses a comma-separated list such as `write,read`.
    pub fn parse_list(s: &str) -> anyhow::Result<Vec<Phase>> {
        let mut out = Vec::new();
        for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let p = match part {
                "write" => Phase::Write,
                "read" => Phase::Read,
                "read-consistent" => Phase::ReadConsistent,
                other => bail!("unknown phase {other:?}: expected write, read or read-consistent"),
            };
            out.push(p);
        }
        if out.is_empty() {
            bail!("no phases given");
        }
        Ok(out)
    }
}

#[derive(Debug, Clone)]
pub struct Options {
    pub workers: usize,
    pub duration: Duration,
    pub value_bytes: usize,
    pub keys: usize,
    pub prefix: String,
    pub phases: Vec<Phase>,
}

impl Options {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.workers == 0 || self.workers > 1024 {
            bail!("--workers must be 1-1024");
        }
        if self.keys == 0 {
            bail!("--keys must be at least 1");
        }
        if self.duration.is_zero() {
            bail!("--seconds must be at least 1");
        }
        if self.prefix.is_empty() || self.prefix.contains('/') {
            bail!("--prefix must be non-empty and contain no '/'");
        }
        Ok(())
    }

    /// The name of key number `i` (wrapping around the key set).
    pub fn key(&self, i: usize) -> String {
        format!("{}{:06}", self.prefix, i % self.keys)
    }
}

/// Latency summary in microseconds, and throughput.
#[derive(Debug, Clone, PartialEq)]
pub struct Summary {
    pub ok: u64,
    pub ops_per_sec: f64,
    pub mean_us: u64,
    pub p50_us: u64,
    pub p90_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
}

/// Nearest-rank percentile of an ascending slice (`p` in 0-100); 0 when empty.
pub fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

/// Sorts the latencies of the successful requests and summarizes them.
pub fn summarize(latencies_us: &mut [u64], elapsed: Duration) -> Summary {
    latencies_us.sort_unstable();
    let ok = latencies_us.len() as u64;
    let secs = elapsed.as_secs_f64();
    Summary {
        ok,
        ops_per_sec: if secs > 0.0 { ok as f64 / secs } else { 0.0 },
        mean_us: if ok == 0 {
            0
        } else {
            (latencies_us.iter().map(|&v| v as u128).sum::<u128>() / ok as u128) as u64
        },
        p50_us: percentile(latencies_us, 50.0),
        p90_us: percentile(latencies_us, 90.0),
        p99_us: percentile(latencies_us, 99.0),
        max_us: latencies_us.last().copied().unwrap_or(0),
    }
}

/// `1234` µs -> `1.23 ms`; below a millisecond stays in µs.
pub fn fmt_us(us: u64) -> String {
    if us < 1000 {
        format!("{us} µs")
    } else if us < 1_000_000 {
        format!("{:.2} ms", us as f64 / 1000.0)
    } else {
        format!("{:.2} s", us as f64 / 1_000_000.0)
    }
}

/// What one phase measured.
#[derive(Debug, Clone)]
pub struct PhaseResult {
    pub phase: Phase,
    pub summary: Summary,
    /// Failed requests by cause, e.g. `HTTP 503` or `transport`.
    pub errors: BTreeMap<String, u64>,
}

impl PhaseResult {
    pub fn to_json(&self) -> Value {
        let s = &self.summary;
        json!({
            "phase": self.phase.name(),
            "ok": s.ok,
            "ops_per_sec": (s.ops_per_sec * 10.0).round() / 10.0,
            "mean_us": s.mean_us,
            "p50_us": s.p50_us,
            "p90_us": s.p90_us,
            "p99_us": s.p99_us,
            "max_us": s.max_us,
            "errors": self.errors,
        })
    }
}

/// Tells the operator what an error count most likely means.
pub fn error_hint(cause: &str) -> Option<&'static str> {
    match cause {
        "HTTP 421" => Some(
            "this node knows no leader (an election under way?): wait, or point --node at the leader",
        ),
        "HTTP 503" => Some(
            "the node is sealed or unhealthy; reads at benchmark rates trip the auto-seal unless anomaly_min_burst is large",
        ),
        "HTTP 504" => Some("no majority answered in time (a node down, or the cluster overloaded)"),
        "HTTP 403" => Some("this certificate's identity has no writer/reader role"),
        _ => None,
    }
}

fn record(errors: &mut BTreeMap<String, u64>, r: anyhow::Result<u16>) -> bool {
    match r {
        Ok(s) if (200..300).contains(&s) => true,
        Ok(s) => {
            *errors.entry(format!("HTTP {s}")).or_insert(0) += 1;
            false
        }
        Err(_) => {
            *errors.entry("transport".to_string()).or_insert(0) += 1;
            false
        }
    }
}

/// Writes every key once, `workers` at a time. Not timed.
fn prefill(clients: &[NodeClient], opts: &Options) -> anyhow::Result<()> {
    let value = vec![b'v'; opts.value_bytes];
    let failures: u64 = std::thread::scope(|s| {
        let handles: Vec<_> = clients
            .iter()
            .enumerate()
            .map(|(w, c)| {
                let value = value.clone();
                s.spawn(move || {
                    let mut failed = 0u64;
                    let mut i = w;
                    while i < opts.keys {
                        let mut errs = BTreeMap::new();
                        if !record(&mut errs, c.put_secret(&opts.key(i), value.clone())) {
                            failed += 1;
                        }
                        i += opts.workers;
                    }
                    failed
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or(1)).sum()
    });
    if failures > 0 {
        bail!(
            "{failures} of {} keys could not be written before the run (is --node the leader, unsealed, and the certificate a writer?)",
            opts.keys
        );
    }
    Ok(())
}

fn run_phase(clients: &[NodeClient], opts: &Options, phase: Phase) -> PhaseResult {
    let value = vec![b'w'; opts.value_bytes];
    let started = Instant::now();
    let deadline = started + opts.duration;
    let per_worker: Vec<(Vec<u64>, BTreeMap<String, u64>)> = std::thread::scope(|s| {
        let handles: Vec<_> = clients
            .iter()
            .enumerate()
            .map(|(w, c)| {
                let value = value.clone();
                s.spawn(move || {
                    let mut lat = Vec::new();
                    let mut errors = BTreeMap::new();
                    let mut n = 0usize;
                    while Instant::now() < deadline {
                        let key = opts.key(w + n * opts.workers);
                        n += 1;
                        let t = Instant::now();
                        let r = match phase {
                            Phase::Write => c.put_secret(&key, value.clone()),
                            Phase::Read => c.get_secret(&key, false),
                            Phase::ReadConsistent => c.get_secret(&key, true),
                        };
                        let us = t.elapsed().as_micros() as u64;
                        if record(&mut errors, r) {
                            lat.push(us);
                        }
                    }
                    (lat, errors)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    let elapsed = started.elapsed();
    let mut all = Vec::new();
    let mut errors = BTreeMap::new();
    for (lat, errs) in per_worker {
        all.extend(lat);
        for (k, v) in errs {
            *errors.entry(k).or_insert(0) += v;
        }
    }
    PhaseResult {
        phase,
        summary: summarize(&mut all, elapsed),
        errors,
    }
}

/// Runs the benchmark. Progress goes to stderr; the caller prints results.
pub fn run(node: &NodeArgs, opts: &Options) -> anyhow::Result<Vec<PhaseResult>> {
    opts.validate()?;
    let clients = (0..opts.workers)
        .map(|_| NodeClient::connect(node))
        .collect::<anyhow::Result<Vec<_>>>()?;
    eprintln!(
        "writing {} keys of {} bytes before the run...",
        opts.keys, opts.value_bytes
    );
    prefill(&clients, opts)?;
    let mut results = Vec::new();
    for &phase in &opts.phases {
        eprintln!(
            "{}: {} workers for {} s...",
            phase.name(),
            opts.workers,
            opts.duration.as_secs()
        );
        results.push(run_phase(&clients, opts, phase));
    }
    Ok(results)
}

/// The human-readable table.
pub fn table(results: &[PhaseResult]) -> String {
    let mut s = format!(
        "{:<16} {:>9} {:>10} {:>10} {:>10} {:>10} {:>10} {:>8}\n",
        "phase", "ok", "ops/s", "p50", "p90", "p99", "max", "errors"
    );
    for r in results {
        let m = &r.summary;
        let errs: u64 = r.errors.values().sum();
        s.push_str(&format!(
            "{:<16} {:>9} {:>10.1} {:>10} {:>10} {:>10} {:>10} {:>8}\n",
            r.phase.name(),
            m.ok,
            m.ops_per_sec,
            fmt_us(m.p50_us),
            fmt_us(m.p90_us),
            fmt_us(m.p99_us),
            fmt_us(m.max_us),
            errs
        ));
    }
    for r in results {
        for (cause, n) in &r.errors {
            s.push_str(&format!("  {}: {n} x {cause}", r.phase.name()));
            if let Some(h) = error_hint(cause) {
                s.push_str(&format!(" ({h})"));
            }
            s.push('\n');
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> Options {
        Options {
            workers: 4,
            duration: Duration::from_secs(5),
            value_bytes: 64,
            keys: 10,
            prefix: "bench-".into(),
            phases: vec![Phase::Write],
        }
    }

    #[test]
    fn percentiles_use_the_nearest_rank() {
        let v: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&v, 50.0), 50);
        assert_eq!(percentile(&v, 90.0), 90);
        assert_eq!(percentile(&v, 99.0), 99);
        assert_eq!(percentile(&v, 100.0), 100);
        assert_eq!(percentile(&v, 0.0), 1);
        assert_eq!(percentile(&[7], 99.0), 7);
        assert_eq!(percentile(&[], 50.0), 0);
        // Small samples: p99 of 10 values is the largest, never an index past the end.
        let ten: Vec<u64> = (1..=10).collect();
        assert_eq!(percentile(&ten, 99.0), 10);
        assert_eq!(percentile(&ten, 50.0), 5);
    }

    #[test]
    fn summary_sorts_and_computes_throughput() {
        let mut v = vec![300, 100, 200, 400];
        let s = summarize(&mut v, Duration::from_secs(2));
        assert_eq!(s.ok, 4);
        assert_eq!(s.ops_per_sec, 2.0);
        assert_eq!(s.mean_us, 250);
        assert_eq!(s.p50_us, 200);
        assert_eq!(s.max_us, 400);
        assert_eq!(v, vec![100, 200, 300, 400]);
    }

    #[test]
    fn an_empty_phase_summarizes_to_zeros_not_a_panic() {
        let s = summarize(&mut [], Duration::from_secs(1));
        assert_eq!((s.ok, s.mean_us, s.p99_us, s.max_us), (0, 0, 0, 0));
        assert_eq!(s.ops_per_sec, 0.0);
        let s = summarize(&mut [5], Duration::ZERO);
        assert_eq!(s.ops_per_sec, 0.0);
    }

    #[test]
    fn phases_parse_in_order_and_unknown_ones_are_refused() {
        assert_eq!(
            Phase::parse_list("write, read-consistent,read").unwrap(),
            vec![Phase::Write, Phase::ReadConsistent, Phase::Read]
        );
        assert!(Phase::parse_list("write,delete").is_err());
        assert!(Phase::parse_list(" , ").is_err());
    }

    #[test]
    fn options_are_validated() {
        assert!(opts().validate().is_ok());
        for bad in [
            Options {
                workers: 0,
                ..opts()
            },
            Options { keys: 0, ..opts() },
            Options {
                duration: Duration::ZERO,
                ..opts()
            },
            Options {
                prefix: "a/b".into(),
                ..opts()
            },
            Options {
                prefix: String::new(),
                ..opts()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn keys_wrap_around_the_key_set() {
        let o = opts();
        assert_eq!(o.key(0), "bench-000000");
        assert_eq!(o.key(9), "bench-000009");
        assert_eq!(o.key(10), "bench-000000");
        assert_eq!(o.key(23), "bench-000003");
    }

    #[test]
    fn errors_are_counted_by_cause_with_a_hint() {
        let mut e = BTreeMap::new();
        assert!(record(&mut e, Ok(204)));
        assert!(record(&mut e, Ok(200)));
        assert!(!record(&mut e, Ok(421)));
        assert!(!record(&mut e, Ok(421)));
        assert!(!record(&mut e, Err(anyhow::anyhow!("refused"))));
        assert_eq!(e.get("HTTP 421"), Some(&2));
        assert_eq!(e.get("transport"), Some(&1));
        assert!(error_hint("HTTP 421").unwrap().contains("leader"));
        assert!(
            error_hint("HTTP 503")
                .unwrap()
                .contains("anomaly_min_burst")
        );
        assert!(error_hint("transport").is_none());
    }

    #[test]
    fn durations_are_printed_in_a_readable_unit() {
        assert_eq!(fmt_us(950), "950 µs");
        assert_eq!(fmt_us(1234), "1.23 ms");
        assert_eq!(fmt_us(2_500_000), "2.50 s");
    }

    #[test]
    fn the_table_and_json_carry_every_phase_and_error() {
        let r = PhaseResult {
            phase: Phase::ReadConsistent,
            summary: summarize(&mut [1000, 2000], Duration::from_secs(1)),
            errors: BTreeMap::from([("HTTP 421".to_string(), 3)]),
        };
        let t = table(std::slice::from_ref(&r));
        assert!(t.contains("read-consistent"));
        assert!(t.contains("3 x HTTP 421"));
        assert!(t.contains("point --node at the leader"));
        let j = r.to_json();
        assert_eq!(j["phase"], "read-consistent");
        assert_eq!(j["ok"], 2);
        assert_eq!(j["errors"]["HTTP 421"], 3);
        assert_eq!(j["p50_us"], 1000);
    }
}
