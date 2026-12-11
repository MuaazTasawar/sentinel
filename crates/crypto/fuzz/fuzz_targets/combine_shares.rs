#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use sentinel_crypto::shamir::{self, ShamirShare};

#[derive(Debug, Arbitrary)]
struct FuzzShare {
    x: u8,
    y: Vec<u8>,
}

// `combine_shares` runs on the node with shares that arrive over the
// network (`POST /sys/unseal`, `POST /sys/rekey/share`), whose shape the
// node does not control. It must never panic on a malformed, mismatched-length, or
// duplicate-x share set — only ever return `Err` or an (unverified,
// possibly garbage) reconstructed secret.
fuzz_target!(|shares: Vec<FuzzShare>| {
    let shares: Vec<ShamirShare> = shares.into_iter().map(|s| ShamirShare { x: s.x, y: s.y }).collect();
    let _ = shamir::combine_shares(&shares);
});