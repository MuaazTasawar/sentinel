//! Shamir's Secret Sharing over GF(2^8), one independent polynomial per
//! secret byte.
//!
//! # Side channels
//!
//! The field arithmetic has **no branches and no table lookups that depend
//! on secret data**: [`gf_mul`] selects with masks instead of `if`, and the
//! inverse is a fixed chain of multiplications. The only values that steer
//! control flow are share counts, lengths and x-coordinates, which are
//! public. This is constant-time *in the source*; the compiler is not
//! formally prevented from reintroducing a branch, so treat it as best
//! effort, not a verified guarantee.
//!
//! # Memory hygiene
//!
//! Polynomial coefficients (which include the secret byte itself) are
//! zeroized after use, and a [`ShamirShare`]'s `y` bytes are zeroized when
//! the share is dropped, clones included.

use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// A single Shamir share: an x-coordinate and the y-value for every byte
/// of the split secret (so an N-byte secret produces shares whose `y` is
/// also N bytes - each byte is a separate, independent GF(256) polynomial
/// evaluation).
///
/// `x` is never 0: the secret itself is the polynomial's value at 0, so a
/// "share" at 0 would simply *be* the secret, and [`combine_shares`] refuses
/// one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShamirShare {
    pub x: u8,
    pub y: Vec<u8>,
}

impl Drop for ShamirShare {
    fn drop(&mut self) {
        self.y.zeroize();
    }
}

#[derive(thiserror::Error, Debug)]
pub enum ShamirError {
    #[error("threshold must be at least 2, got {0}")]
    ThresholdTooLow(u8),
    #[error("total shares ({total}) must be >= threshold ({threshold})")]
    NotEnoughShares { total: u8, threshold: u8 },
    #[error("total shares must be between 1 and 255, got {0}")]
    TooManyShares(u16),
    #[error("need at least 2 shares to reconstruct, got {0}")]
    InsufficientSharesToCombine(usize),
    #[error("shares have mismatched secret lengths")]
    MismatchedShareLengths,
    #[error("duplicate x-coordinate in share set: {0}")]
    DuplicateShare(u8),
    #[error("a share has x-coordinate 0, which no valid share can have")]
    ZeroShareIndex,
}

/// Multiplication in GF(2^8) with the AES polynomial x^8 + x^4 + x^3 + x + 1.
///
/// Branch-free: each conditional step is a mask. `(b & 1).wrapping_neg()` is
/// `0xFF` when the low bit of `b` is set and `0x00` otherwise, and
/// `(a >> 7).wrapping_neg()` is the same for the high bit of `a`. The loop
/// always runs 8 times. (The previous version used `if` on those bits,
/// which leaks, through timing, information about the secret bytes and
/// coefficients being multiplied.)
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product: u8 = 0;
    for _ in 0..8 {
        product ^= a & (b & 1).wrapping_neg();
        let carry = (a >> 7).wrapping_neg();
        a = (a << 1) ^ (carry & 0x1B);
        b >>= 1;
    }
    product
}

/// The multiplicative inverse, as a^254 (Fermat: a^255 = 1 for a != 0), by a
/// fixed chain of multiplications. Only ever called on public values
/// (differences of x-coordinates), and never on 0: duplicate and zero
/// x-coordinates are refused before it is reached.
fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0, "zero has no multiplicative inverse in GF(256)");
    let a2 = gf_mul(a, a);
    let a4 = gf_mul(a2, a2);
    let a8 = gf_mul(a4, a4);
    let a16 = gf_mul(a8, a8);
    let a32 = gf_mul(a16, a16);
    let a64 = gf_mul(a32, a32);
    let a128 = gf_mul(a64, a64);
    let mut r = a128;
    r = gf_mul(r, a64);
    r = gf_mul(r, a32);
    r = gf_mul(r, a16);
    r = gf_mul(r, a8);
    r = gf_mul(r, a4);
    r = gf_mul(r, a2);
    r
}

fn split_byte(
    secret_byte: u8,
    threshold: u8,
    total_shares: u8,
    rng: &mut impl RngCore,
) -> Vec<(u8, u8)> {
    let mut coeffs = Vec::with_capacity(threshold as usize);
    coeffs.push(secret_byte);
    let mut rand_byte = [0u8; 1];
    for _ in 1..threshold {
        rng.fill_bytes(&mut rand_byte);
        coeffs.push(rand_byte[0]);
    }
    rand_byte.zeroize();

    let points = (1..=total_shares)
        .map(|x| {
            let mut y = 0u8;
            let mut x_pow = 1u8;
            for &c in &coeffs {
                y ^= gf_mul(c, x_pow);
                x_pow = gf_mul(x_pow, x);
            }
            (x, y)
        })
        .collect();
    // coeffs[0] is the secret byte; the rest determine every other share.
    coeffs.zeroize();
    points
}

/// The Lagrange basis coefficients at x = 0 for the given x-coordinates:
/// `l_i = prod_{j != i} x_j / (x_i - x_j)` (subtraction is XOR in GF(2^8)).
/// They depend only on the x-coordinates, which are public, so they are
/// computed once for the whole share set instead of once per secret byte.
fn lagrange_at_zero(xs: &[u8]) -> Vec<u8> {
    xs.iter()
        .enumerate()
        .map(|(i, &xi)| {
            let mut numerator = 1u8;
            let mut denominator = 1u8;
            for (j, &xj) in xs.iter().enumerate() {
                if i != j {
                    numerator = gf_mul(numerator, xj);
                    denominator = gf_mul(denominator, xi ^ xj);
                }
            }
            gf_mul(numerator, gf_inv(denominator))
        })
        .collect()
}

pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    total_shares: u8,
    rng: &mut impl RngCore,
) -> Result<Vec<ShamirShare>, ShamirError> {
    if threshold < 2 {
        return Err(ShamirError::ThresholdTooLow(threshold));
    }
    if total_shares < threshold {
        return Err(ShamirError::NotEnoughShares {
            total: total_shares,
            threshold,
        });
    }
    if total_shares == 0 {
        return Err(ShamirError::TooManyShares(0));
    }

    let mut per_share_bytes: Vec<Vec<u8>> = (0..total_shares)
        .map(|_| Vec::with_capacity(secret.len()))
        .collect();
    for &byte in secret {
        let points = split_byte(byte, threshold, total_shares, rng);
        for (idx, (_x, y)) in points.into_iter().enumerate() {
            per_share_bytes[idx].push(y);
        }
    }

    Ok((1..=total_shares)
        .zip(per_share_bytes)
        .map(|(x, y)| ShamirShare { x, y })
        .collect())
}

pub fn combine_shares(shares: &[ShamirShare]) -> Result<Vec<u8>, ShamirError> {
    if shares.len() < 2 {
        return Err(ShamirError::InsufficientSharesToCombine(shares.len()));
    }
    let secret_len = shares[0].y.len();
    if shares.iter().any(|s| s.y.len() != secret_len) {
        return Err(ShamirError::MismatchedShareLengths);
    }
    let mut seen = [false; 256];
    for s in shares {
        if s.x == 0 {
            return Err(ShamirError::ZeroShareIndex);
        }
        if std::mem::replace(&mut seen[s.x as usize], true) {
            return Err(ShamirError::DuplicateShare(s.x));
        }
    }

    let xs: Vec<u8> = shares.iter().map(|s| s.x).collect();
    let coefficients = lagrange_at_zero(&xs);

    let mut secret = vec![0u8; secret_len];
    for (byte_idx, out) in secret.iter_mut().enumerate() {
        let mut acc = 0u8;
        for (share, &l) in shares.iter().zip(&coefficients) {
            acc ^= gf_mul(share.y[byte_idx], l);
        }
        *out = acc;
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn round_trips_with_exact_threshold() {
        let secret = b"32-byte-kek-material-goes-here!";
        let shares = split_secret(secret, 2, 3, &mut OsRng).unwrap();
        let recovered = combine_shares(&shares[..2]).unwrap();
        assert_eq!(recovered, secret);
    }

    #[test]
    fn round_trips_with_more_than_threshold() {
        let secret = b"another-secret";
        let shares = split_secret(secret, 3, 5, &mut OsRng).unwrap();
        let recovered = combine_shares(&shares).unwrap();
        assert_eq!(recovered, secret);
    }

    #[test]
    fn any_threshold_subset_works() {
        let secret = b"quorum-independent-of-which-subset";
        let shares = split_secret(secret, 3, 5, &mut OsRng).unwrap();
        let subset_a = vec![shares[0].clone(), shares[1].clone(), shares[2].clone()];
        let subset_b = vec![shares[1].clone(), shares[3].clone(), shares[4].clone()];
        assert_eq!(combine_shares(&subset_a).unwrap(), secret);
        assert_eq!(combine_shares(&subset_b).unwrap(), secret);
    }

    #[test]
    fn below_threshold_does_not_reconstruct_correctly() {
        let secret = b"12345678901234567890123456789012";
        let shares = split_secret(secret, 3, 5, &mut OsRng).unwrap();
        let recovered = combine_shares(&shares[..2]).unwrap();
        assert_ne!(recovered, secret);
    }

    #[test]
    fn rejects_threshold_below_two() {
        assert!(matches!(
            split_secret(b"x", 1, 3, &mut OsRng),
            Err(ShamirError::ThresholdTooLow(1))
        ));
    }

    #[test]
    fn rejects_total_less_than_threshold() {
        assert!(matches!(
            split_secret(b"x", 3, 2, &mut OsRng),
            Err(ShamirError::NotEnoughShares {
                total: 2,
                threshold: 3
            })
        ));
    }

    #[test]
    fn rejects_mismatched_share_lengths() {
        let mut shares = split_secret(b"abcd", 2, 3, &mut OsRng).unwrap();
        shares[0].y.pop();
        assert!(matches!(
            combine_shares(&shares[..2]),
            Err(ShamirError::MismatchedShareLengths)
        ));
    }

    #[test]
    fn rejects_duplicate_shares() {
        let shares = split_secret(b"abcd", 2, 3, &mut OsRng).unwrap();
        let dup = vec![shares[0].clone(), shares[0].clone()];
        assert!(matches!(
            combine_shares(&dup),
            Err(ShamirError::DuplicateShare(_))
        ));
    }

    /// The textbook branching multiplication the branch-free one replaced,
    /// kept only as a reference to check against.
    fn reference_gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut product: u8 = 0;
        for _ in 0..8 {
            if b & 1 != 0 {
                product ^= a;
            }
            let hi_bit_set = a & 0x80 != 0;
            a <<= 1;
            if hi_bit_set {
                a ^= 0x1B;
            }
            b >>= 1;
        }
        product
    }

    #[test]
    fn branch_free_gf_mul_matches_the_reference_on_every_pair() {
        for a in 0u8..=255 {
            for b in 0u8..=255 {
                assert_eq!(gf_mul(a, b), reference_gf_mul(a, b), "a={a} b={b}");
            }
        }
    }

    /// Known AES field products (FIPS-197 section 4.2).
    #[test]
    fn gf_mul_known_answers() {
        assert_eq!(gf_mul(0x57, 0x83), 0xC1);
        assert_eq!(gf_mul(0x57, 0x13), 0xFE);
        assert_eq!(gf_mul(0x57, 0x02), 0xAE);
        assert_eq!(gf_mul(0x00, 0xFF), 0x00);
        assert_eq!(gf_mul(0x01, 0xAB), 0xAB);
    }

    #[test]
    fn a_share_at_x_zero_is_refused() {
        let shares = split_secret(b"abcd", 2, 3, &mut OsRng).unwrap();
        let forged = ShamirShare {
            x: 0,
            y: b"evil".to_vec(),
        };
        assert!(matches!(
            combine_shares(&[forged, shares[0].clone()]),
            Err(ShamirError::ZeroShareIndex)
        ));
    }

    /// Without the x = 0 check, a single forged share at 0 would *set* the
    /// reconstructed secret to its own y (every other share's Lagrange
    /// coefficient at 0 is 0 once x = 0 is in the set). This pins that down
    /// so the check is not removed as redundant.
    #[test]
    fn why_x_zero_matters() {
        let xs = [0u8, 1, 2];
        let l = lagrange_at_zero(&xs);
        assert_eq!(l, vec![1, 0, 0]);
    }

    #[test]
    fn split_never_produces_x_zero_and_x_is_one_to_n() {
        let shares = split_secret(b"k", 2, 255, &mut OsRng).unwrap();
        let xs: Vec<u8> = shares.iter().map(|s| s.x).collect();
        assert_eq!(xs, (1..=255).collect::<Vec<u8>>());
    }

    #[test]
    fn every_threshold_subset_of_a_3_of_6_split_reconstructs() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let shares = split_secret(secret, 3, 6, &mut OsRng).unwrap();
        for i in 0..6 {
            for j in i + 1..6 {
                for k in j + 1..6 {
                    let subset = [shares[i].clone(), shares[j].clone(), shares[k].clone()];
                    assert_eq!(combine_shares(&subset).unwrap(), secret, "{i},{j},{k}");
                }
            }
        }
    }

    /// The order shares are submitted in does not matter.
    #[test]
    fn share_order_does_not_matter() {
        let secret = b"order";
        let shares = split_secret(secret, 3, 5, &mut OsRng).unwrap();
        let reversed: Vec<ShamirShare> = shares.iter().rev().cloned().collect();
        assert_eq!(combine_shares(&reversed).unwrap(), secret);
    }

    #[test]
    fn gf_inv_is_correct_multiplicative_inverse() {
        for a in 1u8..=255 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "failed for a={a}");
        }
    }

    #[test]
    fn empty_secret_round_trips() {
        let shares = split_secret(b"", 2, 3, &mut OsRng).unwrap();
        let recovered = combine_shares(&shares[..2]).unwrap();
        assert_eq!(recovered, b"");
    }
}
