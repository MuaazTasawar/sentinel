use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload, rand_core::RngCore},
};

use crate::{CryptoError, secret::SecretBytes};

pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;

/// Result of an envelope-encryption operation: a Data Encryption Key
/// (DEK) that was generated fresh, encrypted under the caller's Key
/// Encryption Key, plus the ciphertext that DEK protects.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct EnvelopeCiphertext {
    pub encrypted_dek: Vec<u8>,
    pub dek_nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
    pub data_nonce: [u8; NONCE_LEN],
}

/// Encrypts `plaintext` under a freshly generated DEK, then wraps that
/// DEK under the supplied KEK. This is the standard envelope-encryption
/// pattern: the KEK (derived from the unseal quorum) never directly
/// touches secret data, and rotating the KEK later only means re-wrapping
/// DEKs, not re-encrypting every stored secret.
///
/// No associated data is bound in. Use [`encrypt_with_aad`] when the
/// ciphertext must only decrypt in one context (for a stored secret, under
/// its own name).
pub fn encrypt(kek: &SecretBytes, plaintext: &[u8]) -> Result<EnvelopeCiphertext, CryptoError> {
    encrypt_with_aad(kek, plaintext, &[])
}

/// Like [`encrypt`], but binds `aad` (associated data) into **both** AEAD
/// operations: the DEK wrap and the data encryption. `aad` is not stored and
/// not secret; the caller must present exactly the same bytes to
/// [`decrypt_with_aad`], or decryption fails.
///
/// This is what stops a ciphertext from being moved: a value written for
/// secret `a` and copied, by someone who can write to storage, into the slot
/// of secret `b` no longer decrypts when `b` is read, because `b`'s name is
/// not the context it was sealed for. Binding the DEK wrap as well (not only
/// the data) means the wrapped DEK cannot be lifted out and reused either.
///
/// An empty `aad` is exactly AES-GCM without associated data, so
/// `encrypt_with_aad(k, m, &[])` produces what [`encrypt`] always has.
pub fn encrypt_with_aad(
    kek: &SecretBytes,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EnvelopeCiphertext, CryptoError> {
    if kek.len() != KEY_LEN {
        return Err(CryptoError::EncryptionFailed);
    }

    let dek = SecretBytes::new(random_bytes(KEY_LEN));
    let data_cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(dek.expose()));
    let data_nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = data_cipher
        .encrypt(
            &data_nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let kek_cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(kek.expose()));
    let dek_nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let encrypted_dek = kek_cipher
        .encrypt(
            &dek_nonce,
            Payload {
                msg: dek.expose(),
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(EnvelopeCiphertext {
        encrypted_dek,
        dek_nonce: dek_nonce.into(),
        ciphertext,
        data_nonce: data_nonce.into(),
    })
}

/// Reverses `encrypt`: unwraps the DEK with the KEK, then decrypts the
/// ciphertext. The unwrapped DEK lives in a `SecretBytes` for its entire
/// lifetime and is zeroized the instant it goes out of scope.
pub fn decrypt(kek: &SecretBytes, env: &EnvelopeCiphertext) -> Result<Vec<u8>, CryptoError> {
    decrypt_with_aad(kek, env, &[])
}

/// Reverses [`encrypt_with_aad`]. Fails, without telling the caller which
/// check failed, if the KEK is wrong, anything was tampered with, or `aad`
/// is not byte-for-byte what the value was encrypted with.
pub fn decrypt_with_aad(
    kek: &SecretBytes,
    env: &EnvelopeCiphertext,
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if kek.len() != KEY_LEN {
        return Err(CryptoError::DecryptionFailed);
    }

    let kek_cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(kek.expose()));
    let dek_nonce = Nonce::from_slice(&env.dek_nonce);
    let dek_bytes = kek_cipher
        .decrypt(
            dek_nonce,
            Payload {
                msg: env.encrypted_dek.as_ref(),
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let dek = SecretBytes::new(dek_bytes);
    if dek.len() != KEY_LEN {
        return Err(CryptoError::DecryptionFailed);
    }

    let data_cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(dek.expose()));
    let data_nonce = Nonce::from_slice(&env.data_nonce);
    data_cipher
        .decrypt(
            data_nonce,
            Payload {
                msg: env.ciphertext.as_ref(),
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// A fresh random 256-bit key, in locked, zeroizing memory.
pub fn generate_key() -> SecretBytes {
    SecretBytes::new(random_bytes(KEY_LEN))
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    OsRng.fill_bytes(&mut buf);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_kek() -> SecretBytes {
        SecretBytes::new(random_bytes(KEY_LEN))
    }

    #[test]
    fn round_trips_plaintext() {
        let kek = test_kek();
        let plaintext = b"db-password-hunter2";
        let env = encrypt(&kek, plaintext).unwrap();
        let decrypted = decrypt(&kek, &env).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn wrong_kek_fails_closed() {
        let kek = test_kek();
        let wrong_kek = test_kek();
        let env = encrypt(&kek, b"secret").unwrap();
        assert!(decrypt(&wrong_kek, &env).is_err());
    }

    #[test]
    fn tampered_ciphertext_fails_closed() {
        let kek = test_kek();
        let mut env = encrypt(&kek, b"secret").unwrap();
        env.ciphertext[0] ^= 0xFF;
        assert!(decrypt(&kek, &env).is_err());
    }

    #[test]
    fn aad_round_trips() {
        let kek = test_kek();
        let env = encrypt_with_aad(&kek, b"secret", b"context-a").unwrap();
        assert_eq!(
            decrypt_with_aad(&kek, &env, b"context-a").unwrap(),
            b"secret"
        );
    }

    #[test]
    fn a_different_aad_fails_closed() {
        let kek = test_kek();
        let env = encrypt_with_aad(&kek, b"secret", b"context-a").unwrap();
        assert!(decrypt_with_aad(&kek, &env, b"context-b").is_err());
        assert!(decrypt_with_aad(&kek, &env, b"").is_err());
        assert!(
            decrypt(&kek, &env).is_err(),
            "no AAD is not the same as some AAD"
        );
    }

    #[test]
    fn a_value_sealed_without_aad_needs_none() {
        let kek = test_kek();
        let env = encrypt(&kek, b"secret").unwrap();
        assert!(decrypt_with_aad(&kek, &env, b"context-a").is_err());
        assert_eq!(decrypt_with_aad(&kek, &env, b"").unwrap(), b"secret");
    }

    /// Binding the DEK wrap too: a wrapped DEK lifted from a value sealed for
    /// one context and paired with that value's data under another context's
    /// claim still fails, because the wrap itself is bound.
    #[test]
    fn the_dek_wrap_is_bound_as_well() {
        let kek = test_kek();
        let a = encrypt_with_aad(&kek, b"secret", b"context-a").unwrap();
        let b = encrypt_with_aad(&kek, b"other", b"context-b").unwrap();
        let mixed = EnvelopeCiphertext {
            encrypted_dek: a.encrypted_dek.clone(),
            dek_nonce: a.dek_nonce,
            ciphertext: b.ciphertext.clone(),
            data_nonce: b.data_nonce,
        };
        assert!(decrypt_with_aad(&kek, &mixed, b"context-a").is_err());
        assert!(decrypt_with_aad(&kek, &mixed, b"context-b").is_err());
    }

    #[test]
    fn wrong_key_length_rejected() {
        let bad_kek = SecretBytes::new(vec![0u8; 16]);
        assert!(encrypt(&bad_kek, b"secret").is_err());
    }
}
