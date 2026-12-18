//! The data-key keyring.
//!
//! Secrets are not sealed directly under the root key (the KEK rebuilt from
//! the key holders' shares). They are sealed under a **data key** from a
//! small keyring, and only the keyring is sealed under the root key:
//!
//! ```text
//! root key (KEK, memory only)
//!   └── keyring  (stored at sys/keyring, sealed under the root key)
//!         ├── term 1 key ─┐
//!         └── term 2 key  ├── wraps each secret's own DEK
//!                         └── (format v3 values record which term)
//! ```
//!
//! Why: replacing the root key (a rekey, with new shares) then only needs the
//! keyring re-sealed, one small value, instead of every secret re-encrypted.
//! A secret sealed under term `t` stays readable for as long as term `t` is
//! in the keyring, so a write that was in flight while the root key changed
//! is never left unreadable.
//!
//! The keyring is replicated like everything else: it is created (and later
//! changed) only by a committed [`Command::SetKeyring`], a compare-and-swap,
//! so every node holds the same bytes, and snapshots carry it.
//!
//! It is created lazily, by the leader, the first time something needs it
//! (the first write, or a rewrap). A vault from before the keyring keeps
//! reading its older values with the root key until they are rewrapped.
//!
//! Nothing caches the decrypted keyring: every operation that needs it reads
//! `sys/keyring` from storage and opens it with the root key in memory. It is
//! one small AES-GCM decryption, and it means a node can never act on a
//! keyring older than the one its storage holds.

use std::collections::BTreeMap;

use sentinel_crypto::SecretBytes;
use sentinel_crypto::envelope::{self, EnvelopeCiphertext, KEY_LEN};
use sentinel_storage::{Storage, StorageError};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::errors::AppError;
use crate::handlers::secrets::commit;
use crate::state::AppState;
use crate::statemachine::Command;

/// Where the sealed keyring lives. Outside `secrets/`, so it is never listed
/// as a secret.
pub const KEYRING_KEY: &str = "sys/keyring";

/// Prefix of a stored keyring: 7 ASCII bytes and a format version byte.
const MAGIC: &[u8; 8] = b"SNTLKRG\x01";

/// Associated data the keyring is sealed with under the root key, so its
/// ciphertext can never be accepted as anything else sealed under that key.
const AAD: &[u8] = b"sentinel/keyring/v1";

/// The decrypted keyring. Every term key lives in locked, zeroizing memory.
pub struct Keyring {
    active: u32,
    terms: BTreeMap<u32, SecretBytes>,
}

/// The serialized form, which exists only briefly while sealing or opening.
#[derive(Serialize, Deserialize)]
struct Plain {
    active: u32,
    terms: Vec<(u32, Vec<u8>)>,
}

impl Drop for Plain {
    fn drop(&mut self) {
        for (_, key) in &mut self.terms {
            key.zeroize();
        }
    }
}

impl Keyring {
    /// A new keyring with one fresh key, term 1, active.
    pub fn generate() -> Self {
        let mut terms = BTreeMap::new();
        terms.insert(1, envelope::generate_key());
        Self { active: 1, terms }
    }

    /// The term new values are sealed under, and its key.
    pub fn active(&self) -> (u32, &SecretBytes) {
        let key = self
            .terms
            .get(&self.active)
            .expect("a keyring always holds its active term (checked when opened)");
        (self.active, key)
    }

    /// The key of `term`, if the keyring still holds it.
    pub fn term(&self, term: u32) -> Option<&SecretBytes> {
        self.terms.get(&term)
    }

    /// Adds a fresh key under a new term (one past the highest) and makes it
    /// the active one. Older terms stay, so values sealed under them remain
    /// readable until a rewrap moves them to the new term. Returns the new term.
    pub fn rotate(&mut self) -> Result<u32, AppError> {
        let next = self
            .terms
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| AppError::Conflict("the keyring has no term numbers left".into()))?;
        self.terms.insert(next, envelope::generate_key());
        self.active = next;
        Ok(next)
    }

    /// Every term the keyring holds, oldest first.
    pub fn terms(&self) -> impl Iterator<Item = u32> + '_ {
        self.terms.keys().copied()
    }

    /// Seals the keyring under the root key, in its stored format.
    pub fn seal(&self, root: &SecretBytes) -> Result<Vec<u8>, AppError> {
        let plain = Plain {
            active: self.active,
            terms: self
                .terms
                .iter()
                .map(|(t, k)| (*t, k.expose().to_vec()))
                .collect(),
        };
        let bytes = SecretBytes::new(
            sentinel_codec::serialize(&plain).map_err(|e| AppError::Internal(e.into()))?,
        );
        let env = envelope::encrypt_with_aad(root, bytes.expose(), AAD)?;
        let mut out = MAGIC.to_vec();
        out.extend(sentinel_codec::serialize(&env).map_err(|e| AppError::Internal(e.into()))?);
        Ok(out)
    }

    /// Opens a stored keyring with the root key. Anything malformed, sealed
    /// under another key, or inconsistent (no active term, a key of the wrong
    /// length) is an error, never a panic.
    pub fn open(root: &SecretBytes, blob: &[u8]) -> Result<Self, AppError> {
        let bad = |why: &str| AppError::Internal(anyhow::anyhow!("the stored keyring {why}"));
        let body = blob
            .strip_prefix(MAGIC.as_slice())
            .ok_or_else(|| bad("has an unknown format"))?;
        let env: EnvelopeCiphertext =
            sentinel_codec::deserialize(body).map_err(|_| bad("is not well formed"))?;
        let bytes = SecretBytes::new(
            envelope::decrypt_with_aad(root, &env, AAD)
                .map_err(|_| bad("does not open with this vault's key"))?,
        );
        let plain: Plain =
            sentinel_codec::deserialize(bytes.expose()).map_err(|_| bad("is not well formed"))?;

        let mut terms = BTreeMap::new();
        for (term, key) in &plain.terms {
            if key.len() != KEY_LEN || *term == 0 {
                return Err(bad("holds a malformed term"));
            }
            if terms.insert(*term, SecretBytes::new(key.clone())).is_some() {
                return Err(bad("holds the same term twice"));
            }
        }
        if !terms.contains_key(&plain.active) {
            return Err(bad("has no key for its active term"));
        }
        Ok(Self {
            active: plain.active,
            terms,
        })
    }
}

/// The stored keyring bytes, if there is a keyring.
pub async fn stored(storage: &dyn Storage) -> Result<Option<Vec<u8>>, StorageError> {
    match storage.get(KEYRING_KEY).await {
        Ok(blob) => Ok(Some(blob)),
        Err(StorageError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Opens this node's keyring with its root key. `None` if no keyring has
/// been created yet; `Sealed` if the node has no root key.
pub async fn load(state: &AppState) -> Result<Option<Keyring>, AppError> {
    Ok(load_with_blob(state).await?.map(|(keyring, _)| keyring))
}

/// [`load`], with the exact stored bytes the keyring was opened from: what a
/// compare-and-swap that changes this keyring must expect.
pub async fn load_with_blob(state: &AppState) -> Result<Option<(Keyring, Vec<u8>)>, AppError> {
    let Some(blob) = stored(&*state.storage).await? else {
        return Ok(None);
    };
    let guard = state.kek.lock().await;
    let root = guard.as_ref().ok_or(AppError::Sealed)?;
    Keyring::open(root, &blob).map(|keyring| Some((keyring, blob)))
}

/// The keyring, creating it first if the vault has none. Creating it is a
/// committed compare-and-swap, so it needs the leader (a follower answers
/// 421), and if two requests race to create it only one keyring is ever
/// installed: the loser's swap does nothing and both then load the winner's.
pub async fn ensure(state: &AppState) -> Result<Keyring, AppError> {
    if let Some(keyring) = load(state).await? {
        return Ok(keyring);
    }
    let blob = {
        let guard = state.kek.lock().await;
        let root = guard.as_ref().ok_or(AppError::Sealed)?;
        Keyring::generate().seal(root)?
    };
    commit(
        state,
        Command::SetKeyring {
            expected: None,
            blob,
        },
    )
    .await?;
    load(state).await?.ok_or_else(|| {
        AppError::Internal(anyhow::anyhow!(
            "the keyring was committed but is not in storage"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(byte: u8) -> SecretBytes {
        SecretBytes::new(vec![byte; KEY_LEN])
    }

    #[test]
    fn a_keyring_round_trips_under_its_root_key() {
        let ring = Keyring::generate();
        let blob = ring.seal(&root(1)).unwrap();
        assert!(blob.starts_with(MAGIC));
        let opened = Keyring::open(&root(1), &blob).unwrap();
        assert_eq!(opened.active().0, 1);
        assert_eq!(opened.active().1.expose(), ring.active().1.expose());
        assert_eq!(opened.terms().collect::<Vec<_>>(), vec![1]);
    }

    #[test]
    fn rotating_adds_a_new_active_term_and_keeps_the_old_ones() {
        let mut ring = Keyring::generate();
        let first = ring.active().1.expose().to_vec();
        assert_eq!(ring.rotate().unwrap(), 2);
        assert_eq!(ring.rotate().unwrap(), 3);
        assert_eq!(ring.active().0, 3);
        assert_eq!(ring.terms().collect::<Vec<_>>(), vec![1, 2, 3]);
        assert_eq!(ring.term(1).unwrap().expose(), first.as_slice());
        assert_ne!(ring.term(2).unwrap().expose(), first.as_slice());

        let reopened = Keyring::open(&root(1), &ring.seal(&root(1)).unwrap()).unwrap();
        assert_eq!(reopened.active().0, 3);
        assert_eq!(reopened.term(1).unwrap().expose(), first.as_slice());
    }

    #[test]
    fn two_generated_keyrings_have_different_keys() {
        let a = Keyring::generate();
        let b = Keyring::generate();
        assert_ne!(a.active().1.expose(), b.active().1.expose());
    }

    #[test]
    fn a_keyring_does_not_open_under_another_root_key() {
        let blob = Keyring::generate().seal(&root(1)).unwrap();
        assert!(Keyring::open(&root(2), &blob).is_err());
    }

    /// The keyring is sealed with its own associated data, so a secret value
    /// sealed under the root key cannot be passed off as a keyring.
    #[test]
    fn something_else_sealed_under_the_root_key_is_not_a_keyring() {
        let env = envelope::encrypt(&root(1), b"not a keyring").unwrap();
        let mut blob = MAGIC.to_vec();
        blob.extend(sentinel_codec::serialize(&env).unwrap());
        assert!(Keyring::open(&root(1), &blob).is_err());
    }

    #[test]
    fn inconsistent_keyrings_are_refused() {
        let seal_plain = |plain: Plain| {
            let env = envelope::encrypt_with_aad(
                &root(1),
                &sentinel_codec::serialize(&plain).unwrap(),
                AAD,
            )
            .unwrap();
            let mut blob = MAGIC.to_vec();
            blob.extend(sentinel_codec::serialize(&env).unwrap());
            blob
        };
        for (why, plain) in [
            (
                "no active key",
                Plain {
                    active: 2,
                    terms: vec![(1, vec![0; KEY_LEN])],
                },
            ),
            (
                "short key",
                Plain {
                    active: 1,
                    terms: vec![(1, vec![0; 16])],
                },
            ),
            (
                "term 0",
                Plain {
                    active: 0,
                    terms: vec![(0, vec![0; KEY_LEN])],
                },
            ),
            (
                "duplicate term",
                Plain {
                    active: 1,
                    terms: vec![(1, vec![0; KEY_LEN]), (1, vec![1; KEY_LEN])],
                },
            ),
        ] {
            assert!(
                Keyring::open(&root(1), &seal_plain(plain)).is_err(),
                "{why}"
            );
        }
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        let mut truncated = Keyring::generate().seal(&root(1)).unwrap();
        truncated.truncate(30);
        for blob in [vec![], MAGIC.to_vec(), truncated, vec![0xFF; 64]] {
            assert!(Keyring::open(&root(1), &blob).is_err());
        }
    }
}
