//! The on-disk (and in-the-Raft-log) encoding of a stored secret value.
//!
//! A value is envelope-encrypted on the node that receives the write and the
//! resulting bytes are what Raft replicates, what storage holds and what a
//! snapshot carries. This module owns those bytes.
//!
//! # Two formats
//!
//! **Bound (current).** `MAGIC` followed by a bincode `EnvelopeCiphertext`
//! whose two AEAD operations were given the secret's **name** as associated
//! data (see [`aad_for`]). Such a value decrypts only when it is read under
//! the name it was written under. Someone who can write to storage (or to a
//! backup that is later restored) but does not hold the key can no longer
//! copy the ciphertext of `prod/db-password` into the slot of
//! `test/db-password` and have the vault hand it to whoever may read the
//! latter: the read fails instead.
//!
//! **Legacy.** A bare bincode `EnvelopeCiphertext` with no associated data,
//! which is what every version before this one wrote. It is still readable
//! (unless `allow_legacy_envelopes` is turned off), because refusing it would
//! make every existing vault unreadable on upgrade. A legacy value is **not**
//! bound to its name, so the swap above still works against it; the node
//! counts legacy reads (`sentinel_secret_legacy_envelope_reads_total`) and
//! marks them in the audit log, so an operator can see when none are left and
//! then turn legacy reads off. Rewriting a secret stores it in the bound
//! format.
//!
//! # Telling them apart
//!
//! A legacy blob starts with bincode's encoding of `encrypted_dek`'s length:
//! a little-endian `u64`, always 48 (a 32-byte DEK plus a 16-byte GCM tag),
//! so its first byte is `0x30`. `MAGIC` starts with `S` (`0x53`). The two can
//! never be confused, and [`open`] needs no guessing or trial decryption.

use sentinel_crypto::SecretBytes;
use sentinel_crypto::envelope::{self, EnvelopeCiphertext};

use crate::errors::AppError;

/// Prefix of a bound value: 7 ASCII bytes and a format version byte.
pub const MAGIC: &[u8; 8] = b"SNTLENV\x02";

/// Domain separation for the associated data, so a value sealed by this
/// module can never be accepted by another use of the same KEK that also
/// binds a context, even one that happens to use the same string.
const AAD_DOMAIN: &[u8] = b"sentinel/secret-value/v2\0";

/// Which encoding a stored value was in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Bound to its secret name (written by this version or later).
    Bound,
    /// Not bound to anything (written before associated data was used).
    Legacy,
}

/// The associated data a value stored under `name` is sealed with.
pub fn aad_for(name: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + name.len());
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(name.as_bytes());
    aad
}

/// Encrypts `plaintext` for storage under `name`, in the bound format.
pub fn seal(kek: &SecretBytes, name: &str, plaintext: &[u8]) -> Result<Vec<u8>, AppError> {
    let env = envelope::encrypt_with_aad(kek, plaintext, &aad_for(name))?;
    let body = bincode::serialize(&env).map_err(|e| AppError::Internal(e.into()))?;
    let mut out = Vec::with_capacity(MAGIC.len() + body.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Which format `blob` is in, without decrypting it.
pub fn format_of(blob: &[u8]) -> Format {
    if blob.starts_with(MAGIC) {
        Format::Bound
    } else {
        Format::Legacy
    }
}

/// Decrypts a value stored under `name`. A bound value must have been sealed
/// for exactly this name. A legacy value is opened without associated data,
/// and only if `allow_legacy` is true.
///
/// Every failure (wrong key, wrong name, tampering, garbage) is an error;
/// none of them panics.
pub fn open(
    kek: &SecretBytes,
    name: &str,
    blob: &[u8],
    allow_legacy: bool,
) -> Result<(Vec<u8>, Format), AppError> {
    match format_of(blob) {
        Format::Bound => {
            let env: EnvelopeCiphertext = bincode::deserialize(&blob[MAGIC.len()..])
                .map_err(|e| AppError::Internal(e.into()))?;
            let plaintext = envelope::decrypt_with_aad(kek, &env, &aad_for(name))?;
            Ok((plaintext, Format::Bound))
        }
        Format::Legacy => {
            if !allow_legacy {
                return Err(AppError::Internal(anyhow::anyhow!(
                    "secret {name:?} is stored in the legacy (unbound) envelope format and allow_legacy_envelopes is off; rewrite the secret, or turn legacy reads back on"
                )));
            }
            let env: EnvelopeCiphertext =
                bincode::deserialize(blob).map_err(|e| AppError::Internal(e.into()))?;
            let plaintext = envelope::decrypt(kek, &env)?;
            Ok((plaintext, Format::Legacy))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_crypto::envelope::KEY_LEN;

    fn kek(byte: u8) -> SecretBytes {
        SecretBytes::new(vec![byte; KEY_LEN])
    }

    fn legacy_blob(kek: &SecretBytes, plaintext: &[u8]) -> Vec<u8> {
        bincode::serialize(&envelope::encrypt(kek, plaintext).unwrap()).unwrap()
    }

    #[test]
    fn a_bound_value_round_trips_under_its_own_name() {
        let k = kek(1);
        let blob = seal(&k, "db/password", b"hunter2").unwrap();
        assert!(blob.starts_with(MAGIC));
        let (plain, format) = open(&k, "db/password", &blob, false).unwrap();
        assert_eq!(plain, b"hunter2");
        assert_eq!(format, Format::Bound);
    }

    #[test]
    fn a_bound_value_does_not_open_under_another_name() {
        let k = kek(1);
        let blob = seal(&k, "prod/db-password", b"prod-secret").unwrap();
        for other in [
            "test/db-password",
            "prod/db-passwor",
            "prod/db-password ",
            "",
        ] {
            assert!(
                open(&k, other, &blob, true).is_err(),
                "a value sealed for prod/db-password must not open as {other:?}"
            );
        }
    }

    /// The AAD is the name, prefixed by a fixed domain. Two different names
    /// must never produce the same associated data.
    #[test]
    fn names_map_to_distinct_associated_data() {
        assert_ne!(aad_for("a"), aad_for("b"));
        assert_ne!(aad_for(""), aad_for("a"));
        assert!(aad_for("x").starts_with(AAD_DOMAIN));
    }

    #[test]
    fn a_bound_value_does_not_open_under_another_key() {
        let blob = seal(&kek(1), "n", b"v").unwrap();
        assert!(open(&kek(2), "n", &blob, true).is_err());
    }

    #[test]
    fn a_legacy_value_opens_when_allowed_and_is_reported_as_legacy() {
        let k = kek(1);
        let blob = legacy_blob(&k, b"old");
        let (plain, format) = open(&k, "anything", &blob, true).unwrap();
        assert_eq!(plain, b"old");
        assert_eq!(format, Format::Legacy);
    }

    #[test]
    fn a_legacy_value_is_refused_when_legacy_reads_are_off() {
        let k = kek(1);
        let blob = legacy_blob(&k, b"old");
        assert!(open(&k, "n", &blob, false).is_err());
    }

    /// A legacy blob always starts with the u64 length 48 of the wrapped DEK,
    /// so it can never be mistaken for a bound one.
    #[test]
    fn the_two_formats_cannot_be_confused() {
        let k = kek(1);
        for len in [0usize, 1, 100, 10_000] {
            let blob = legacy_blob(&k, &vec![7u8; len]);
            assert_eq!(&blob[..8], &48u64.to_le_bytes());
            assert_eq!(format_of(&blob), Format::Legacy);
            assert_eq!(
                format_of(&seal(&k, "n", &vec![7u8; len]).unwrap()),
                Format::Bound
            );
        }
        assert_ne!(MAGIC[0], 48);
    }

    /// Stripping the prefix off a bound value does not turn it into a legacy
    /// value that opens without the name: the AEADs are still bound.
    #[test]
    fn stripping_the_prefix_does_not_downgrade_a_bound_value() {
        let k = kek(1);
        let blob = seal(&k, "n", b"v").unwrap();
        let stripped = &blob[MAGIC.len()..];
        assert_eq!(format_of(stripped), Format::Legacy);
        assert!(open(&k, "n", stripped, true).is_err());
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        let k = kek(1);
        let mut truncated = seal(&k, "n", b"v").unwrap();
        truncated.truncate(20);
        for blob in [
            Vec::new(),
            MAGIC.to_vec(),
            truncated,
            vec![0xFF; 3],
            vec![0x30, 0, 0, 0, 0, 0, 0, 0],
        ] {
            assert!(open(&k, "n", &blob, true).is_err());
        }
    }

    #[test]
    fn tampering_anywhere_after_the_prefix_fails_closed() {
        let k = kek(1);
        let blob = seal(&k, "n", b"some secret value").unwrap();
        for i in MAGIC.len()..blob.len() {
            let mut t = blob.clone();
            t[i] ^= 0x01;
            assert!(open(&k, "n", &t, true).is_err(), "flip at byte {i}");
        }
    }
}
