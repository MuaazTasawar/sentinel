//! The on-disk (and in-the-Raft-log) encoding of a stored secret value.
//!
//! A value is envelope-encrypted on the node that receives the write and the
//! resulting bytes are what Raft replicates, what storage holds and what a
//! snapshot carries. This module owns those bytes.
//!
//! # Three formats
//!
//! **Keyed (v3, current, phase 34a).** `MAGIC_V3`, the keyring term as a
//! little-endian `u32`, then an encoded `EnvelopeCiphertext` whose DEK is
//! wrapped under that term's **data key** from the keyring (see
//! [`crate::keyring`]), not under the root key. Both AEAD operations carry
//! the term and the secret's name as associated data ([`aad_v3`]), so the
//! value decrypts only under its own name. Because the root key only seals
//! the keyring, replacing the root key does not touch these values.
//!
//! **Bound (v2, phase 31).** `MAGIC` followed by an encoded
//! `EnvelopeCiphertext` sealed directly under the root key with the secret's
//! name as associated data ([`aad_for`]). Bound to its name like v3, but tied
//! to the root key. Still read; no longer written.
//!
//! **Legacy (v1).** A bare encoded `EnvelopeCiphertext` with no associated
//! data, sealed directly under the root key: what every version before phase
//! 31 wrote. Readable only while `allow_legacy_envelopes` is on. Not bound to
//! its name, so someone who can write to storage could swap two of them; the
//! node counts and audits every legacy read.
//!
//! `sentinel-cli rewrap` rewrites v1 and v2 values (and v3 values under a
//! term that is no longer the active one) as v3 under the active term.
//!
//! # Telling them apart
//!
//! A legacy blob starts with the encoding of `encrypted_dek`'s length:
//! a little-endian `u64`, always 48 (a 32-byte DEK plus a 16-byte GCM tag),
//! so its first byte is `0x30`. Both magics start with `S` (`0x53`) and differ
//! in their last byte. The formats can never be confused, and [`open`] needs
//! no guessing or trial decryption.

use sentinel_crypto::SecretBytes;
use sentinel_crypto::envelope::{self, EnvelopeCiphertext};

use crate::errors::AppError;
use crate::keyring::Keyring;

/// Prefix of a v2 (root-bound) value: 7 ASCII bytes and a version byte.
pub const MAGIC: &[u8; 8] = b"SNTLENV\x02";

/// Prefix of a v3 (keyring) value; the term follows it.
pub const MAGIC_V3: &[u8; 8] = b"SNTLENV\x03";

/// Bytes before the envelope in a v3 value: the magic and the term.
const V3_HEADER: usize = 12;

/// Domain separation for the associated data, so a value sealed by this
/// module can never be accepted by another use of the same key that also
/// binds a context, even one that happens to use the same string.
const AAD_DOMAIN: &[u8] = b"sentinel/secret-value/v2\0";
const AAD_DOMAIN_V3: &[u8] = b"sentinel/secret-value/v3\0";

/// Which encoding a stored value was in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// v3: sealed under keyring term `term`, bound to its name.
    Keyed { term: u32 },
    /// v2: sealed under the root key, bound to its name.
    Bound,
    /// v1: sealed under the root key, not bound to anything.
    Legacy,
}

/// The associated data a v2 value stored under `name` is sealed with.
pub fn aad_for(name: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + name.len());
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(name.as_bytes());
    aad
}

/// The associated data a v3 value stored under `name` with `term` is sealed
/// with. The term is included so that the header cannot be edited to point
/// a value at another term without the decryption failing.
pub fn aad_v3(term: u32, name: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN_V3.len() + 4 + name.len());
    aad.extend_from_slice(AAD_DOMAIN_V3);
    aad.extend_from_slice(&term.to_le_bytes());
    aad.extend_from_slice(name.as_bytes());
    aad
}

/// Encrypts `plaintext` for storage under `name`: format v3, under the
/// keyring's active term. This is what every write stores.
pub fn seal(keyring: &Keyring, name: &str, plaintext: &[u8]) -> Result<Vec<u8>, AppError> {
    let (term, key) = keyring.active();
    let env = envelope::encrypt_with_aad(key, plaintext, &aad_v3(term, name))?;
    let body = sentinel_codec::serialize(&env).map_err(|e| AppError::Internal(e.into()))?;
    let mut out = Vec::with_capacity(V3_HEADER + body.len());
    out.extend_from_slice(MAGIC_V3);
    out.extend_from_slice(&term.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Encrypts in the v2 format (under the root key, bound to the name). No
/// longer written by the node; kept so the older format can be produced in
/// tests and checked to still read.
#[cfg(test)]
pub fn seal_v2(kek: &SecretBytes, name: &str, plaintext: &[u8]) -> Result<Vec<u8>, AppError> {
    let env = envelope::encrypt_with_aad(kek, plaintext, &aad_for(name))?;
    let body = sentinel_codec::serialize(&env).map_err(|e| AppError::Internal(e.into()))?;
    let mut out = Vec::with_capacity(MAGIC.len() + body.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Which format `blob` is in, without decrypting it. A v3 prefix too short
/// to hold a term reports term 0, which no keyring has, so it fails to open.
pub fn format_of(blob: &[u8]) -> Format {
    if blob.starts_with(MAGIC_V3) {
        let term = blob
            .get(MAGIC_V3.len()..V3_HEADER)
            .map(|b| u32::from_le_bytes(b.try_into().expect("4 bytes")))
            .unwrap_or(0);
        Format::Keyed { term }
    } else if blob.starts_with(MAGIC) {
        Format::Bound
    } else {
        Format::Legacy
    }
}

/// Decrypts a value stored under `name`.
///
/// * v3 needs `keyring`, holding the value's term;
/// * v2 and v1 need the root key `kek`; v1 only if `allow_legacy` is true.
///
/// Every failure (wrong key, wrong name, missing term, tampering, garbage) is
/// an error; none of them panics.
pub fn open(
    kek: &SecretBytes,
    keyring: Option<&Keyring>,
    name: &str,
    blob: &[u8],
    allow_legacy: bool,
) -> Result<(Vec<u8>, Format), AppError> {
    let format = format_of(blob);
    let parse = |bytes: &[u8]| -> Result<EnvelopeCiphertext, AppError> {
        sentinel_codec::deserialize(bytes).map_err(|e| AppError::Internal(e.into()))
    };
    let plaintext = match format {
        Format::Keyed { term } => {
            let keyring = keyring.ok_or_else(|| {
                AppError::Internal(anyhow::anyhow!(
                    "secret {name:?} is sealed under the keyring, but this node has no keyring"
                ))
            })?;
            let key = keyring.term(term).ok_or_else(|| {
                AppError::Internal(anyhow::anyhow!(
                    "secret {name:?} is sealed under keyring term {term}, which the keyring does not hold"
                ))
            })?;
            let env = parse(blob.get(V3_HEADER..).unwrap_or_default())?;
            envelope::decrypt_with_aad(key, &env, &aad_v3(term, name))?
        }
        Format::Bound => {
            let env = parse(&blob[MAGIC.len()..])?;
            envelope::decrypt_with_aad(kek, &env, &aad_for(name))?
        }
        Format::Legacy => {
            if !allow_legacy {
                return Err(AppError::Internal(anyhow::anyhow!(
                    "secret {name:?} is stored in the legacy (unbound) envelope format and allow_legacy_envelopes is off; rewrite the secret, or turn legacy reads back on"
                )));
            }
            envelope::decrypt(kek, &parse(blob)?)?
        }
    };
    Ok((plaintext, format))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_crypto::envelope::KEY_LEN;

    fn kek(byte: u8) -> SecretBytes {
        SecretBytes::new(vec![byte; KEY_LEN])
    }

    fn legacy_blob(kek: &SecretBytes, plaintext: &[u8]) -> Vec<u8> {
        sentinel_codec::serialize(&envelope::encrypt(kek, plaintext).unwrap()).unwrap()
    }

    // ---- v3 (keyring) ---------------------------------------------------

    #[test]
    fn a_keyed_value_round_trips_under_its_own_name() {
        let ring = Keyring::generate();
        let blob = seal(&ring, "db/password", b"hunter2").unwrap();
        assert!(blob.starts_with(MAGIC_V3));
        assert_eq!(format_of(&blob), Format::Keyed { term: 1 });
        // The root key is irrelevant to a v3 value.
        let (plain, format) = open(&kek(9), Some(&ring), "db/password", &blob, false).unwrap();
        assert_eq!(plain, b"hunter2");
        assert_eq!(format, Format::Keyed { term: 1 });
    }

    #[test]
    fn a_keyed_value_does_not_open_under_another_name_or_keyring() {
        let ring = Keyring::generate();
        let blob = seal(&ring, "prod/db-password", b"prod-secret").unwrap();
        for other in ["test/db-password", "prod/db-passwor", ""] {
            assert!(
                open(&kek(1), Some(&ring), other, &blob, true).is_err(),
                "{other:?}"
            );
        }
        let other_ring = Keyring::generate();
        assert!(open(&kek(1), Some(&other_ring), "prod/db-password", &blob, true).is_err());
        assert!(
            open(&kek(1), None, "prod/db-password", &blob, true).is_err(),
            "no keyring, no v3 read"
        );
    }

    /// Editing the term in the header does not redirect the value to another
    /// term: the term is part of the associated data.
    #[test]
    fn the_term_in_the_header_cannot_be_edited() {
        let ring = Keyring::generate();
        let mut blob = seal(&ring, "n", b"v").unwrap();
        blob[8] = 2;
        assert_eq!(format_of(&blob), Format::Keyed { term: 2 });
        assert!(open(&kek(1), Some(&ring), "n", &blob, true).is_err());
    }

    #[test]
    fn v3_associated_data_separates_terms_and_names() {
        assert_ne!(aad_v3(1, "a"), aad_v3(2, "a"));
        assert_ne!(aad_v3(1, "a"), aad_v3(1, "b"));
        assert_ne!(aad_v3(1, "a"), aad_for("a"));
    }

    // ---- v2 (bound to the root key) -------------------------------------

    #[test]
    fn a_v2_value_still_round_trips_under_its_own_name() {
        let k = kek(1);
        let blob = seal_v2(&k, "db/password", b"hunter2").unwrap();
        assert!(blob.starts_with(MAGIC));
        let (plain, format) = open(&k, None, "db/password", &blob, false).unwrap();
        assert_eq!(plain, b"hunter2");
        assert_eq!(format, Format::Bound);
    }

    #[test]
    fn a_v2_value_does_not_open_under_another_name_or_key() {
        let k = kek(1);
        let blob = seal_v2(&k, "prod/db-password", b"prod-secret").unwrap();
        for other in [
            "test/db-password",
            "prod/db-passwor",
            "prod/db-password ",
            "",
        ] {
            assert!(open(&k, None, other, &blob, true).is_err(), "{other:?}");
        }
        assert!(open(&kek(2), None, "prod/db-password", &blob, true).is_err());
    }

    #[test]
    fn names_map_to_distinct_associated_data() {
        assert_ne!(aad_for("a"), aad_for("b"));
        assert_ne!(aad_for(""), aad_for("a"));
        assert!(aad_for("x").starts_with(AAD_DOMAIN));
    }

    // ---- v1 (legacy) ----------------------------------------------------

    #[test]
    fn a_legacy_value_opens_only_when_allowed_and_is_reported_as_legacy() {
        let k = kek(1);
        let blob = legacy_blob(&k, b"old");
        let (plain, format) = open(&k, None, "anything", &blob, true).unwrap();
        assert_eq!(plain, b"old");
        assert_eq!(format, Format::Legacy);
        assert!(open(&k, None, "n", &blob, false).is_err());
    }

    // ---- all formats ----------------------------------------------------

    /// A legacy blob always starts with the u64 length 48 of the wrapped DEK,
    /// and the two magics differ in their version byte, so no format can be
    /// mistaken for another.
    #[test]
    fn the_formats_cannot_be_confused() {
        let k = kek(1);
        let ring = Keyring::generate();
        for len in [0usize, 1, 100, 10_000] {
            let p = vec![7u8; len];
            let blob = legacy_blob(&k, &p);
            assert_eq!(&blob[..8], &48u64.to_le_bytes());
            assert_eq!(format_of(&blob), Format::Legacy);
            assert_eq!(format_of(&seal_v2(&k, "n", &p).unwrap()), Format::Bound);
            assert_eq!(
                format_of(&seal(&ring, "n", &p).unwrap()),
                Format::Keyed { term: 1 }
            );
        }
        assert_ne!(MAGIC[0], 48);
        assert_ne!(MAGIC, MAGIC_V3);
    }

    /// Stripping a prefix does not downgrade a value to an older format that
    /// opens with less: the AEADs are still bound.
    #[test]
    fn stripping_a_prefix_does_not_downgrade_a_value() {
        let k = kek(1);
        let v2 = seal_v2(&k, "n", b"v").unwrap();
        assert!(open(&k, None, "n", &v2[MAGIC.len()..], true).is_err());

        let ring = Keyring::generate();
        let v3 = seal(&ring, "n", b"v").unwrap();
        let mut as_v2 = MAGIC.to_vec();
        as_v2.extend_from_slice(&v3[V3_HEADER..]);
        assert!(open(&k, Some(&ring), "n", &as_v2, true).is_err());
        assert!(open(&k, Some(&ring), "n", &v3[V3_HEADER..], true).is_err());
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        let k = kek(1);
        let ring = Keyring::generate();
        let mut truncated_v2 = seal_v2(&k, "n", b"v").unwrap();
        truncated_v2.truncate(20);
        let mut truncated_v3 = seal(&ring, "n", b"v").unwrap();
        truncated_v3.truncate(20);
        for blob in [
            Vec::new(),
            MAGIC.to_vec(),
            MAGIC_V3.to_vec(),
            [MAGIC_V3.as_slice(), &[1, 0]].concat(),
            truncated_v2,
            truncated_v3,
            vec![0xFF; 3],
            vec![0x30, 0, 0, 0, 0, 0, 0, 0],
        ] {
            assert!(open(&k, Some(&ring), "n", &blob, true).is_err());
        }
    }

    #[test]
    fn tampering_anywhere_fails_closed() {
        let k = kek(1);
        let ring = Keyring::generate();
        for blob in [
            seal_v2(&k, "n", b"some secret value").unwrap(),
            seal(&ring, "n", b"some secret value").unwrap(),
        ] {
            for i in 0..blob.len() {
                let mut t = blob.clone();
                t[i] ^= 0x01;
                assert!(
                    open(&k, Some(&ring), "n", &t, true).is_err(),
                    "flip at byte {i}"
                );
            }
        }
    }
}
