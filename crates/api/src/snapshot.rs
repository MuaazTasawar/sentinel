//! Snapshots of the replicated state machine.
//!
//! The Raft log is trimmed once the state machine can stand in for it: after
//! applying entry `N`, the node serializes everything the log has built up
//! into an *image* and tells Raft to forget the entries up to `N`. A node that
//! falls behind the trimmed log is sent the image instead of the entries.
//!
//! # What an image holds
//!
//! * every secret, **still encrypted** (the key-encryption key is never in an
//!   image, and an image can be served by a node that is sealed);
//! * `last_seal_index`: the log index of the last committed cluster-wide
//!   `Seal`. Sealing only changes memory, so without this a node caught up by
//!   an image would skip a seal that replaying the log would have applied, and
//!   stay unsealed while the rest of the cluster is sealed;
//! * the data-key **keyring** (`sys/keyring`, sealed under the root key;
//!   since image version 2, phase 34a). It is created and changed through
//!   Raft, so a node caught up by an image must get it too, or it could not
//!   read any v3 value;
//! * the **key canary** (`sys/kek-canary`; since version 2). Today it is
//!   installed on every node from the same file, so restoring it changes
//!   nothing; it is carried so that replacing the root key through Raft (a
//!   rekey) reaches a node that catches up by snapshot.
//! * the **armed auto-unseal copy** (`sys/auto-unseal`; since version 6,
//!   phase 55): the root key as KMS encrypted it, and where it was armed.
//!
//! # What it does not hold
//!
//! The root key (KEK), the sealed state itself and the applied-index
//! checkpoint (set from the snapshot's own index when it is installed).
//!
//! # Versions
//!
//! Version 1 (before phase 34a) has no keyring or canary; restoring one
//! leaves this node's keyring and canary as they are. This version always
//! writes version 2, which a node from before phase 34a refuses (its state
//! machine stops): upgrade every node before relying on snapshots.

use std::collections::HashSet;

use sentinel_consensus::{InstallSnapshotRequest, MAX_SNAPSHOT_BYTES, RaftHandle};
use sentinel_storage::{Storage, StorageError};
use serde::{Deserialize, Serialize};

use crate::handlers::unseal::CANARY_KEY;
use crate::keyring::KEYRING_KEY;
use crate::revocation::{CRL_PREFIX, LEGACY_CRL_KEY};
use crate::statemachine::SECRETS_PREFIX;

/// Storage key holding the log index of the last `Seal` this node applied.
pub const LAST_SEAL_KEY: &str = "sys/last-seal-index";

const IMAGE_VERSION: u8 = 6;
const IMAGE_VERSION_5: u8 = 5;
const IMAGE_VERSION_4: u8 = 4;
const IMAGE_VERSION_3: u8 = 3;
const IMAGE_VERSION_2: u8 = 2;
const IMAGE_VERSION_1: u8 = 1;
/// Room above the size cap for the encoding's own length prefixes.
const DECODE_SLACK: u64 = 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Image {
    /// Log index of the last committed `Seal` applied (0: none ever).
    pub last_seal_index: u64,
    /// `(storage key, encrypted value)` for every secret.
    pub secrets: Vec<(String, Vec<u8>)>,
    /// The stored keyring (sealed under the root key), if there is one.
    pub keyring: Option<Vec<u8>>,
    /// The stored key canary, if there is one.
    pub canary: Option<Vec<u8>>,
    /// `(storage key, value)` of every audit anchor (phase 47, version 3).
    pub anchors: Vec<(String, Vec<u8>)>,
    /// Decoded from a version-1 or version-2 image, which says nothing
    /// about audit anchors. Never encoded.
    #[serde(skip)]
    pub anchors_unknown: bool,
    /// `(storage key, list)` of every certificate revocation list the cluster
    /// holds: one per CA (phase 50, version 5), and the one list of phase 49
    /// until it is replaced (version 4).
    pub crls: Vec<(String, Vec<u8>)>,
    /// Which lists the image speaks for. Never encoded.
    #[serde(skip)]
    pub crls_known: CrlsKnown,
    /// The armed auto-unseal copy, if there is one (phase 55, version 6).
    pub auto_unseal: Option<Vec<u8>>,
    /// Decoded from an image older than version 6, which says nothing about
    /// auto-unseal. Never encoded.
    #[serde(skip)]
    pub auto_unseal_unknown: bool,
    /// Decoded from a version-1 image, which says nothing about the keyring
    /// or the canary (as opposed to saying there are none). Never encoded.
    #[serde(skip)]
    pub from_v1: bool,
}

/// Which revocation lists an image says something about: those it does not
/// are left as they are when it is restored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CrlsKnown {
    /// Every list (version 5).
    #[default]
    All,
    /// Only the one list of phase 49 (version 4).
    LegacyOnly,
    /// None (older).
    None,
}

/// The version-5 layout, kept only to read images from older leaders.
#[derive(Deserialize)]
struct ImageV5 {
    last_seal_index: u64,
    secrets: Vec<(String, Vec<u8>)>,
    keyring: Option<Vec<u8>>,
    canary: Option<Vec<u8>>,
    anchors: Vec<(String, Vec<u8>)>,
    crls: Vec<(String, Vec<u8>)>,
}

/// The version-4 layout, kept only to read images from older leaders.
#[derive(Deserialize)]
struct ImageV4 {
    last_seal_index: u64,
    secrets: Vec<(String, Vec<u8>)>,
    keyring: Option<Vec<u8>>,
    canary: Option<Vec<u8>>,
    anchors: Vec<(String, Vec<u8>)>,
    crl: Option<Vec<u8>>,
}

/// The version-3 layout, kept only to read images from older leaders.
#[derive(Deserialize)]
struct ImageV3 {
    last_seal_index: u64,
    secrets: Vec<(String, Vec<u8>)>,
    keyring: Option<Vec<u8>>,
    canary: Option<Vec<u8>>,
    anchors: Vec<(String, Vec<u8>)>,
}

/// The version-2 layout, kept only to read images from older leaders.
#[derive(Deserialize)]
struct ImageV2 {
    last_seal_index: u64,
    secrets: Vec<(String, Vec<u8>)>,
    keyring: Option<Vec<u8>>,
    canary: Option<Vec<u8>>,
}

/// The version-1 layout, kept only to read images from older leaders.
#[derive(Deserialize)]
struct ImageV1 {
    last_seal_index: u64,
    secrets: Vec<(String, Vec<u8>)>,
}

async fn load_optional(storage: &dyn Storage, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
    match storage.get(key).await {
        Ok(v) => Ok(Some(v)),
        Err(StorageError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ImageError {
    #[error("the state is larger than a snapshot may be ({size} bytes against a limit of {max})")]
    TooLarge { size: usize, max: usize },
    #[error("{0}")]
    Storage(#[from] StorageError),
    #[error("malformed snapshot: {0}")]
    Malformed(String),
}

fn codec(limit: u64) -> sentinel_codec::Options {
    sentinel_codec::Options::new()
        .reject_trailing_bytes()
        .with_limit(limit)
}

/// The HTTP body of an `InstallSnapshot`: binary (`sentinel-codec`), not JSON, because JSON
/// would spell every byte of the image as a decimal number (about four times
/// the size, for something that may be tens of megabytes).
pub fn encode_request(req: &InstallSnapshotRequest) -> Result<Vec<u8>, ImageError> {
    codec(MAX_SNAPSHOT_BYTES as u64 + DECODE_SLACK)
        .serialize(req)
        .map_err(|e| ImageError::Malformed(e.to_string()))
}

pub fn decode_request(bytes: &[u8]) -> Result<InstallSnapshotRequest, ImageError> {
    codec(MAX_SNAPSHOT_BYTES as u64 + DECODE_SLACK)
        .deserialize(bytes)
        .map_err(|e| ImageError::Malformed(e.to_string()))
}

/// The header that carries `InstallSnapshotRequest::instances` (a JSON map).
/// The body has no optional fields and refuses trailing bytes, so anything
/// added to it would stop nodes of different versions from exchanging
/// snapshots; an unknown header is ignored.
pub const INSTANCES_HEADER: &str = "x-sentinel-raft-instances";

/// The most a request body for the snapshot route may be.
pub const MAX_REQUEST_BODY: usize = MAX_SNAPSHOT_BYTES + DECODE_SLACK as usize;

/// Reads a big-endian `u64` stored under `key` (0 if the key does not exist).
pub async fn load_u64(storage: &dyn Storage, key: &str) -> Result<u64, StorageError> {
    match storage.get(key).await {
        Ok(bytes) => {
            let arr: [u8; 8] = bytes
                .try_into()
                .map_err(|_| StorageError::Backend(format!("{key} is not 8 bytes")))?;
            Ok(u64::from_be_bytes(arr))
        }
        Err(StorageError::NotFound(_)) => Ok(0),
        Err(e) => Err(e),
    }
}

fn is_crl_key(key: &str) -> bool {
    key == LEGACY_CRL_KEY || key.starts_with(CRL_PREFIX)
}

/// The stored revocation lists among those `known` covers.
async fn crl_keys(storage: &dyn Storage, known: CrlsKnown) -> Result<Vec<String>, StorageError> {
    if known == CrlsKnown::None {
        return Ok(Vec::new());
    }
    let mut keys = storage.list(LEGACY_CRL_KEY).await?;
    keys.retain(|k| match known {
        CrlsKnown::All => is_crl_key(k),
        _ => k == LEGACY_CRL_KEY,
    });
    Ok(keys)
}

/// Serializes the current secrets into an image no larger than `max_bytes`.
///
/// Must be called from the apply loop (the only writer), so what it reads is
/// the state after exactly the entry just applied.
pub async fn build_image(storage: &dyn Storage, max_bytes: usize) -> Result<Vec<u8>, ImageError> {
    let keys = storage.list(SECRETS_PREFIX).await?;
    let mut secrets = Vec::with_capacity(keys.len());
    let mut total = 0usize;
    for key in keys {
        let value = match storage.get(&key).await {
            Ok(v) => v,
            Err(StorageError::NotFound(_)) => continue,
            Err(e) => return Err(e.into()),
        };
        total += key.len() + value.len() + 16;
        if total > max_bytes {
            return Err(ImageError::TooLarge {
                size: total,
                max: max_bytes,
            });
        }
        secrets.push((key, value));
    }
    let keyring = load_optional(storage, KEYRING_KEY).await?;
    let canary = load_optional(storage, CANARY_KEY).await?;
    for extra in [&keyring, &canary].into_iter().flatten() {
        total += extra.len() + 16;
    }
    let mut anchors = Vec::new();
    for key in storage.list(crate::audit_anchor::ANCHOR_PREFIX).await? {
        match storage.get(&key).await {
            Ok(v) => {
                total += key.len() + v.len() + 16;
                anchors.push((key, v));
            }
            Err(StorageError::NotFound(_)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let mut crls = Vec::new();
    for key in crl_keys(storage, CrlsKnown::All).await? {
        if let Some(crl) = load_optional(storage, &key).await? {
            total += key.len() + crl.len() + 16;
            crls.push((key, crl));
        }
    }
    let auto_unseal = load_optional(storage, crate::auto_unseal::AUTO_UNSEAL_KEY).await?;
    if let Some(a) = &auto_unseal {
        total += a.len() + 16;
    }
    if total > max_bytes {
        return Err(ImageError::TooLarge {
            size: total,
            max: max_bytes,
        });
    }
    let image = Image {
        last_seal_index: load_u64(storage, LAST_SEAL_KEY).await?,
        secrets,
        keyring,
        canary,
        anchors,
        anchors_unknown: false,
        crls,
        crls_known: CrlsKnown::All,
        auto_unseal,
        auto_unseal_unknown: false,
        from_v1: false,
    };
    encode_image(&image, max_bytes)
}

/// The bytes of an image: a version byte, then its binary encoding.
pub fn encode_image(image: &Image, max_bytes: usize) -> Result<Vec<u8>, ImageError> {
    let mut out = vec![IMAGE_VERSION];
    out.extend(
        codec(max_bytes as u64 + DECODE_SLACK)
            .serialize(image)
            .map_err(|e| ImageError::Malformed(e.to_string()))?,
    );
    if out.len() > max_bytes {
        return Err(ImageError::TooLarge {
            size: out.len(),
            max: max_bytes,
        });
    }
    Ok(out)
}

/// Parses an image received from a leader. Nothing in it can name a key
/// outside `secrets/`: an image may replace the secrets, never the
/// checkpoint, the canary or any other system key.
pub fn decode_image(bytes: &[u8]) -> Result<Image, ImageError> {
    let (version, rest) = bytes
        .split_first()
        .ok_or_else(|| ImageError::Malformed("empty".into()))?;
    let codec = codec(MAX_SNAPSHOT_BYTES as u64 + DECODE_SLACK);
    let image: Image = match *version {
        IMAGE_VERSION => codec
            .deserialize(rest)
            .map_err(|e| ImageError::Malformed(e.to_string()))?,
        IMAGE_VERSION_5 => {
            let v5: ImageV5 = codec
                .deserialize(rest)
                .map_err(|e| ImageError::Malformed(e.to_string()))?;
            Image {
                last_seal_index: v5.last_seal_index,
                secrets: v5.secrets,
                keyring: v5.keyring,
                canary: v5.canary,
                anchors: v5.anchors,
                anchors_unknown: false,
                crls: v5.crls,
                crls_known: CrlsKnown::All,
                auto_unseal: None,
                auto_unseal_unknown: true,
                from_v1: false,
            }
        }
        IMAGE_VERSION_4 => {
            let v4: ImageV4 = codec
                .deserialize(rest)
                .map_err(|e| ImageError::Malformed(e.to_string()))?;
            Image {
                last_seal_index: v4.last_seal_index,
                secrets: v4.secrets,
                keyring: v4.keyring,
                canary: v4.canary,
                anchors: v4.anchors,
                anchors_unknown: false,
                crls: v4
                    .crl
                    .map(|crl| (LEGACY_CRL_KEY.to_string(), crl))
                    .into_iter()
                    .collect(),
                crls_known: CrlsKnown::LegacyOnly,
                auto_unseal: None,
                auto_unseal_unknown: true,
                from_v1: false,
            }
        }
        IMAGE_VERSION_3 => {
            let v3: ImageV3 = codec
                .deserialize(rest)
                .map_err(|e| ImageError::Malformed(e.to_string()))?;
            Image {
                last_seal_index: v3.last_seal_index,
                secrets: v3.secrets,
                keyring: v3.keyring,
                canary: v3.canary,
                anchors: v3.anchors,
                anchors_unknown: false,
                crls: Vec::new(),
                crls_known: CrlsKnown::None,
                auto_unseal: None,
                auto_unseal_unknown: true,
                from_v1: false,
            }
        }
        IMAGE_VERSION_2 => {
            let v2: ImageV2 = codec
                .deserialize(rest)
                .map_err(|e| ImageError::Malformed(e.to_string()))?;
            Image {
                last_seal_index: v2.last_seal_index,
                secrets: v2.secrets,
                keyring: v2.keyring,
                canary: v2.canary,
                anchors: Vec::new(),
                anchors_unknown: true,
                crls: Vec::new(),
                crls_known: CrlsKnown::None,
                auto_unseal: None,
                auto_unseal_unknown: true,
                from_v1: false,
            }
        }
        IMAGE_VERSION_1 => {
            let v1: ImageV1 = codec
                .deserialize(rest)
                .map_err(|e| ImageError::Malformed(e.to_string()))?;
            Image {
                last_seal_index: v1.last_seal_index,
                secrets: v1.secrets,
                keyring: None,
                canary: None,
                anchors: Vec::new(),
                anchors_unknown: true,
                crls: Vec::new(),
                crls_known: CrlsKnown::None,
                auto_unseal: None,
                auto_unseal_unknown: true,
                from_v1: true,
            }
        }
        other => {
            return Err(ImageError::Malformed(format!(
                "unsupported version {other}"
            )));
        }
    };
    if let Some((key, _)) = image
        .secrets
        .iter()
        .find(|(k, _)| !k.starts_with(SECRETS_PREFIX))
    {
        return Err(ImageError::Malformed(format!(
            "it names a key outside {SECRETS_PREFIX}: {key:?}"
        )));
    }
    let anchors = crate::audit_anchor::ANCHOR_PREFIX;
    if let Some((key, _)) = image.anchors.iter().find(|(k, _)| !k.starts_with(anchors)) {
        return Err(ImageError::Malformed(format!(
            "it names an anchor key outside {anchors}: {key:?}"
        )));
    }
    if let Some((key, _)) = image.crls.iter().find(|(k, _)| !is_crl_key(k)) {
        return Err(ImageError::Malformed(format!(
            "it names a revocation list key that is not one: {key:?}"
        )));
    }
    Ok(image)
}

/// Makes the secrets in storage exactly those of `image`: keys not in it are
/// deleted, the rest are written, the keyring is made the image's (written,
/// or deleted if the image has none), the canary is replaced if the image
/// has one, and the seal marker is replaced. A version-1 image leaves the
/// keyring and the canary alone.
///
/// Not atomic, and it does not have to be: the caller records the applied
/// index only afterwards, so a crash in the middle leaves the old checkpoint,
/// Raft hands the same snapshot over again after the restart, and this runs
/// again from the start. (Until it finishes, a read on this node can see a
/// mixture of old and new secrets.)
pub async fn restore_image(storage: &dyn Storage, image: &Image) -> Result<(), StorageError> {
    let keep: HashSet<&str> = image.secrets.iter().map(|(k, _)| k.as_str()).collect();
    for key in storage.list(SECRETS_PREFIX).await? {
        if !keep.contains(key.as_str()) {
            match storage.delete(&key).await {
                Ok(()) | Err(StorageError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
    }
    for (key, value) in &image.secrets {
        storage.put(key, value.clone()).await?;
    }
    if !image.from_v1 {
        match &image.keyring {
            Some(keyring) => storage.put(KEYRING_KEY, keyring.clone()).await?,
            None => match storage.delete(KEYRING_KEY).await {
                Ok(()) | Err(StorageError::NotFound(_)) => {}
                Err(e) => return Err(e),
            },
        }
        if let Some(canary) = &image.canary {
            storage.put(CANARY_KEY, canary.clone()).await?;
        }
    }
    if !image.anchors_unknown {
        let keep: HashSet<&str> = image.anchors.iter().map(|(k, _)| k.as_str()).collect();
        for key in storage.list(crate::audit_anchor::ANCHOR_PREFIX).await? {
            if !keep.contains(key.as_str()) {
                match storage.delete(&key).await {
                    Ok(()) | Err(StorageError::NotFound(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        for (key, value) in &image.anchors {
            storage.put(key, value.clone()).await?;
        }
    }
    if !image.auto_unseal_unknown {
        let key = crate::auto_unseal::AUTO_UNSEAL_KEY;
        match &image.auto_unseal {
            Some(armed) => storage.put(key, armed.clone()).await?,
            None => match storage.delete(key).await {
                Ok(()) | Err(StorageError::NotFound(_)) => {}
                Err(e) => return Err(e),
            },
        }
    }
    // Written before the stale ones go: at no point is a list missing.
    for (key, crl) in &image.crls {
        storage.put(key, crl.clone()).await?;
    }
    for key in crl_keys(storage, image.crls_known).await? {
        if !image.crls.iter().any(|(k, _)| *k == key) {
            match storage.delete(&key).await {
                Ok(()) | Err(StorageError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
    }
    storage
        .put(LAST_SEAL_KEY, image.last_seal_index.to_be_bytes().to_vec())
        .await
}

/// When the node snapshots itself.
#[derive(Clone)]
pub struct SnapshotPolicy {
    pub raft: RaftHandle,
    /// Take an image once this many entries have been applied since the last
    /// snapshot.
    pub threshold: u64,
    /// Keep this many entries beyond the image, so a follower that is only a
    /// little behind is served entries and not a whole snapshot.
    pub tail: u64,
    pub max_image_bytes: usize,
}

impl SnapshotPolicy {
    pub fn new(raft: RaftHandle, threshold: u64) -> Self {
        Self {
            raft,
            threshold,
            tail: (threshold / 10).min(100),
            max_image_bytes: MAX_SNAPSHOT_BYTES,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_storage::RedbStorage;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn open() -> (Arc<dyn Storage>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> =
            Arc::new(RedbStorage::open(dir.path().to_str().unwrap()).unwrap());
        (storage, dir)
    }

    async fn secrets_of(storage: &dyn Storage) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        for key in storage.list(SECRETS_PREFIX).await.unwrap() {
            out.push((key.clone(), storage.get(&key).await.unwrap()));
        }
        out.sort();
        out
    }

    async fn filled() -> (Arc<dyn Storage>, tempfile::TempDir) {
        let (s, dir) = open();
        s.put("secrets/a", vec![1, 1]).await.unwrap();
        s.put("secrets/b", vec![2]).await.unwrap();
        s.put("secrets/deep/c", vec![3, 3, 3]).await.unwrap();
        s.put(LAST_SEAL_KEY, 7u64.to_be_bytes().to_vec())
            .await
            .unwrap();
        s.put("sys/kek-canary", vec![0xCA]).await.unwrap();
        s.put(KEYRING_KEY, vec![0x4B]).await.unwrap();
        (s, dir)
    }

    #[tokio::test]
    async fn restoring_an_image_makes_the_secrets_match_exactly_and_touches_nothing_else() {
        let (source, _d1) = filled().await;
        let image =
            decode_image(&build_image(&*source, MAX_SNAPSHOT_BYTES).await.unwrap()).unwrap();
        assert_eq!(image.last_seal_index, 7);
        assert_eq!(image.secrets.len(), 3);

        let (target, _d2) = open();
        target.put("secrets/b", vec![99]).await.unwrap(); // stale value
        target.put("secrets/extra", vec![5]).await.unwrap(); // not in the image
        target.put("sys/kek-canary", vec![0xBE]).await.unwrap();
        target
            .put("sys/applied-index", 4u64.to_be_bytes().to_vec())
            .await
            .unwrap();

        target.put(KEYRING_KEY, vec![0x01]).await.unwrap();
        target.put("sys/other", vec![0x0F]).await.unwrap();

        restore_image(&*target, &image).await.unwrap();

        assert_eq!(secrets_of(&*target).await, secrets_of(&*source).await);
        assert_eq!(load_u64(&*target, LAST_SEAL_KEY).await.unwrap(), 7);
        // The keyring and the canary travel with the image (version 2).
        assert_eq!(target.get(KEYRING_KEY).await.unwrap(), vec![0x4B]);
        assert_eq!(target.get("sys/kek-canary").await.unwrap(), vec![0xCA]);
        // The checkpoint and anything else are not the image's to change.
        assert_eq!(load_u64(&*target, "sys/applied-index").await.unwrap(), 4);
        assert_eq!(target.get("sys/other").await.unwrap(), vec![0x0F]);
    }

    #[tokio::test]
    async fn an_image_of_an_empty_vault_empties_the_target() {
        let (source, _d1) = open();
        let image =
            decode_image(&build_image(&*source, MAX_SNAPSHOT_BYTES).await.unwrap()).unwrap();
        let (target, _d2) = filled().await;
        restore_image(&*target, &image).await.unwrap();
        assert!(secrets_of(&*target).await.is_empty());
        assert_eq!(load_u64(&*target, LAST_SEAL_KEY).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn the_size_limit_is_exact() {
        let (s, _d) = filled().await;
        let len = build_image(&*s, MAX_SNAPSHOT_BYTES).await.unwrap().len();
        assert!(build_image(&*s, len).await.is_ok());
        assert!(matches!(
            build_image(&*s, len - 1).await,
            Err(ImageError::TooLarge { .. })
        ));
        assert!(matches!(
            build_image(&*s, 10).await,
            Err(ImageError::TooLarge { .. })
        ));
    }

    #[tokio::test]
    async fn a_hostile_or_damaged_image_is_refused() {
        let (s, _d) = filled().await;
        let good = build_image(&*s, MAX_SNAPSHOT_BYTES).await.unwrap();
        assert!(decode_image(&good).is_ok());

        let refused = |bytes: &[u8]| matches!(decode_image(bytes), Err(ImageError::Malformed(_)));
        assert!(refused(&[]), "empty");
        let mut other_version = good.clone();
        other_version[0] = 9;
        assert!(refused(&other_version), "unknown version");
        assert!(refused(&good[..good.len() - 3]), "truncated");
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(refused(&trailing), "trailing bytes");

        // A hostile length prefix must not allocate what it claims.
        let mut hostile = vec![IMAGE_VERSION];
        hostile.extend(0u64.to_le_bytes());
        hostile.extend(u64::MAX.to_le_bytes());
        assert!(refused(&hostile), "absurd entry count");

        // An image may only name secrets: never the checkpoint or the canary.
        for key in ["sys/applied-index", "sys/kek-canary", "secrets", "other"] {
            let evil = Image {
                last_seal_index: 0,
                secrets: vec![(key.to_string(), vec![1])],
                ..Default::default()
            };
            let bytes = encode_image(&evil, MAX_SNAPSHOT_BYTES).unwrap();
            assert!(refused(&bytes), "{key}");
        }
    }

    /// Fails every write after `writes_left` have gone through.
    struct FailAfter {
        inner: Arc<dyn Storage>,
        writes_left: AtomicUsize,
    }

    impl FailAfter {
        fn spend(&self) -> Result<(), StorageError> {
            // One task uses this at a time, so load-then-store is enough.
            let left = self.writes_left.load(Ordering::SeqCst);
            if left == 0 {
                return Err(StorageError::Backend("injected failure".into()));
            }
            self.writes_left.store(left - 1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl Storage for FailAfter {
        async fn get(&self, key: &str) -> Result<Vec<u8>, StorageError> {
            self.inner.get(key).await
        }
        async fn put(&self, key: &str, value: Vec<u8>) -> Result<(), StorageError> {
            self.spend()?;
            self.inner.put(key, value).await
        }
        async fn delete(&self, key: &str) -> Result<(), StorageError> {
            self.spend()?;
            self.inner.delete(key).await
        }
        async fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
            self.inner.list(prefix).await
        }
    }

    #[tokio::test]
    async fn a_restore_interrupted_at_any_write_is_finished_by_doing_it_again() {
        let (source, _d1) = filled().await;
        let image =
            decode_image(&build_image(&*source, MAX_SNAPSHOT_BYTES).await.unwrap()).unwrap();
        // Stale target: one key to update, one to delete, others missing.
        // This restore makes 8 writes: one delete, three puts, the keyring,
        // the canary, the auto-unseal copy (removed: the source has none)
        // and the seal marker.
        for writes_allowed in 0..8 {
            let (target, _d2) = open();
            target.put("secrets/b", vec![99]).await.unwrap();
            target.put("secrets/extra", vec![5]).await.unwrap();
            let flaky = FailAfter {
                inner: target.clone(),
                writes_left: AtomicUsize::new(writes_allowed),
            };
            let outcome = restore_image(&flaky, &image).await;
            assert!(
                outcome.is_err(),
                "allowing {writes_allowed} writes should not be enough"
            );
            // The node restarts; Raft hands the same snapshot over again.
            restore_image(&*target, &image).await.unwrap();
            assert_eq!(
                secrets_of(&*target).await,
                secrets_of(&*source).await,
                "after an interruption at write {writes_allowed}"
            );
            assert_eq!(load_u64(&*target, LAST_SEAL_KEY).await.unwrap(), 7);
        }
        // And with exactly enough writes it simply works.
        let (target, _d3) = open();
        target.put("secrets/extra", vec![5]).await.unwrap();
        let enough = FailAfter {
            inner: target.clone(),
            writes_left: AtomicUsize::new(8),
        };
        restore_image(&enough, &image).await.unwrap();
        assert_eq!(secrets_of(&*target).await, secrets_of(&*source).await);
    }

    #[tokio::test]
    async fn an_image_with_no_keyring_removes_a_stale_one() {
        let (source, _d1) = open();
        source.put("secrets/a", vec![1]).await.unwrap();
        let image =
            decode_image(&build_image(&*source, MAX_SNAPSHOT_BYTES).await.unwrap()).unwrap();
        assert_eq!((image.keyring.clone(), image.canary.clone()), (None, None));

        let (target, _d2) = open();
        target.put(KEYRING_KEY, vec![1]).await.unwrap();
        target.put("sys/kek-canary", vec![0xBE]).await.unwrap();
        restore_image(&*target, &image).await.unwrap();
        assert!(target.get(KEYRING_KEY).await.is_err(), "mirrors the leader");
        assert_eq!(
            target.get("sys/kek-canary").await.unwrap(),
            vec![0xBE],
            "an image without a canary never removes one"
        );
    }

    /// An image from a leader older than phase 34a still installs, and
    /// leaves the keyring and canary as they are.
    #[tokio::test]
    async fn a_version_1_image_still_installs_and_leaves_the_keyring_alone() {
        #[derive(Serialize)]
        struct V1 {
            last_seal_index: u64,
            secrets: Vec<(String, Vec<u8>)>,
        }
        let mut bytes = vec![IMAGE_VERSION_1];
        bytes.extend(
            codec(1 << 20)
                .serialize(&V1 {
                    last_seal_index: 3,
                    secrets: vec![("secrets/x".into(), vec![1, 2])],
                })
                .unwrap(),
        );
        let image = decode_image(&bytes).unwrap();
        assert!(image.from_v1);

        let (target, _d) = open();
        target.put(KEYRING_KEY, vec![7]).await.unwrap();
        restore_image(&*target, &image).await.unwrap();
        assert_eq!(target.get("secrets/x").await.unwrap(), vec![1, 2]);
        assert_eq!(target.get(KEYRING_KEY).await.unwrap(), vec![7]);
        assert_eq!(load_u64(&*target, LAST_SEAL_KEY).await.unwrap(), 3);
    }

    /// The cluster's CRLs (phases 49 and 50) travel with the image; what an
    /// image says nothing about, because its leader is older, is left alone.
    #[tokio::test]
    async fn the_clusters_crls_travel_with_the_image_and_an_older_image_leaves_them_alone() {
        #[derive(Serialize)]
        struct V3 {
            last_seal_index: u64,
            secrets: Vec<(String, Vec<u8>)>,
            keyring: Option<Vec<u8>>,
            canary: Option<Vec<u8>>,
            anchors: Vec<(String, Vec<u8>)>,
        }
        #[derive(Serialize)]
        struct V4 {
            v3: V3,
            crl: Option<Vec<u8>>,
        }
        fn v3() -> V3 {
            V3 {
                last_seal_index: 2,
                secrets: vec![("secrets/y".into(), vec![9])],
                keyring: None,
                canary: None,
                anchors: vec![],
            }
        }
        fn old_image(version: u8, body: &impl Serialize) -> Image {
            let mut bytes = vec![version];
            bytes.extend(codec(1 << 20).serialize(body).unwrap());
            decode_image(&bytes).unwrap()
        }
        async fn crls_of(storage: &dyn Storage) -> Vec<(String, Vec<u8>)> {
            let mut out = Vec::new();
            for key in storage.list("sys/crl").await.unwrap() {
                out.push((key.clone(), storage.get(&key).await.unwrap()));
            }
            out.sort();
            out
        }
        let list = |key: &str, v: u8| (key.to_string(), vec![v]);

        let (source, _d1) = filled().await;
        source.put(LEGACY_CRL_KEY, vec![1]).await.unwrap();
        source.put("sys/crl/a", vec![2]).await.unwrap();
        source.put("sys/crl/b", vec![3]).await.unwrap();
        let image =
            decode_image(&build_image(&*source, MAX_SNAPSHOT_BYTES).await.unwrap()).unwrap();
        // Made exactly the source's: a stale value, and a list too many.
        let (target, _d2) = open();
        target.put("sys/crl/a", vec![0]).await.unwrap();
        target.put("sys/crl/stale", vec![0]).await.unwrap();
        target.put("sys/crlx", vec![7]).await.unwrap();
        restore_image(&*target, &image).await.unwrap();
        target
            .delete("sys/crlx")
            .await
            .expect("not a list: left alone");
        let all = vec![
            list("sys/crl", 1),
            list("sys/crl/a", 2),
            list("sys/crl/b", 3),
        ];
        assert_eq!(crls_of(&*target).await, all);

        // Version 3 knows no lists: all are left. Version 4 knows only the
        // one of phase 49: that one follows the image, the others are left.
        restore_image(&*target, &old_image(IMAGE_VERSION_3, &v3()))
            .await
            .unwrap();
        assert_eq!(crls_of(&*target).await, all);
        let v4 = V4 {
            v3: v3(),
            crl: Some(vec![8]),
        };
        restore_image(&*target, &old_image(IMAGE_VERSION_4, &v4))
            .await
            .unwrap();
        assert_eq!(crls_of(&*target).await[0], list("sys/crl", 8));
        let v4 = V4 {
            v3: v3(),
            crl: None,
        };
        restore_image(&*target, &old_image(IMAGE_VERSION_4, &v4))
            .await
            .unwrap();
        assert_eq!(crls_of(&*target).await, all[1..]);

        // An image cannot use the lists to write some other system key.
        let evil = Image {
            crls: vec![("sys/crlx".into(), vec![1])],
            ..Image::default()
        };
        let bytes = encode_image(&evil, MAX_SNAPSHOT_BYTES).unwrap();
        assert!(decode_image(&bytes).is_err());
    }

    /// The armed auto-unseal copy travels in an image (version 6); an older
    /// image says nothing about it and leaves it alone.
    #[tokio::test]
    async fn the_armed_auto_unseal_copy_travels_and_older_images_leave_it() {
        let key = crate::auto_unseal::AUTO_UNSEAL_KEY;
        let (source, _d1) = filled().await;
        source.put(key, vec![1, 2, 3]).await.unwrap();
        let image =
            decode_image(&build_image(&*source, MAX_SNAPSHOT_BYTES).await.unwrap()).unwrap();
        assert_eq!(image.auto_unseal, Some(vec![1, 2, 3]));
        let (target, _d2) = open();
        restore_image(&*target, &image).await.unwrap();
        assert_eq!(target.get(key).await.unwrap(), vec![1, 2, 3]);

        // Disarmed on the leader: the image deletes it here.
        source.delete(key).await.unwrap();
        let image =
            decode_image(&build_image(&*source, MAX_SNAPSHOT_BYTES).await.unwrap()).unwrap();
        restore_image(&*target, &image).await.unwrap();
        assert!(target.get(key).await.is_err());

        // A version-5 image knows nothing of it: left as it is.
        target.put(key, vec![9]).await.unwrap();
        #[derive(Serialize)]
        struct V5 {
            last_seal_index: u64,
            secrets: Vec<(String, Vec<u8>)>,
            keyring: Option<Vec<u8>>,
            canary: Option<Vec<u8>>,
            anchors: Vec<(String, Vec<u8>)>,
            crls: Vec<(String, Vec<u8>)>,
        }
        let mut bytes = vec![IMAGE_VERSION_5];
        bytes.extend(
            codec(1 << 20)
                .serialize(&V5 {
                    last_seal_index: 1,
                    secrets: vec![],
                    keyring: None,
                    canary: None,
                    anchors: vec![],
                    crls: vec![],
                })
                .unwrap(),
        );
        let old = decode_image(&bytes).unwrap();
        assert!(old.auto_unseal_unknown);
        restore_image(&*target, &old).await.unwrap();
        assert_eq!(target.get(key).await.unwrap(), vec![9]);
    }

    #[test]
    fn the_http_body_is_byte_for_byte_what_version_0_2_2_sends_and_reads() {
        type Members = Vec<(u64, String)>;
        #[derive(serde::Serialize)]
        struct Old {
            term: u64,
            leader_id: u64,
            last_included_index: u64,
            last_included_term: u64,
            membership: Option<(Members, Option<Members>)>,
            data: Vec<u8>,
        }
        let old = Old {
            term: 3,
            leader_id: 2,
            last_included_index: 99,
            last_included_term: 2,
            membership: Some((vec![(1, String::new()), (2, String::new())], None)),
            data: vec![1, 2, 3],
        };
        let old = codec(1 << 20).serialize(&old).unwrap();
        let mut membership = sentinel_consensus::Membership::from_ids([1, 2]).unwrap();
        membership.instances = [(1, 11)].into();
        let new = InstallSnapshotRequest {
            term: 3,
            leader_id: 2,
            last_included_index: 99,
            last_included_term: 2,
            instances: membership.instances.clone(),
            membership: Some(membership),
            data: vec![1, 2, 3],
        };
        assert_eq!(encode_request(&new).unwrap(), old);
        assert!(decode_request(&old).unwrap().instances.is_empty());
    }

    #[test]
    fn the_http_body_is_far_smaller_than_json_would_be_and_round_trips() {
        let data: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8 + 4).collect();
        let req = InstallSnapshotRequest {
            instances: Default::default(),
            term: 3,
            leader_id: 2,
            last_included_index: 99,
            last_included_term: 2,
            membership: None,
            data: data.clone(),
        };
        let body = encode_request(&req).unwrap();
        assert!(body.len() < data.len() + 64, "{} bytes", body.len());
        assert!(serde_json::to_vec(&req).unwrap().len() > 2 * data.len());
        let back = decode_request(&body).unwrap();
        assert_eq!(
            (
                back.term,
                back.leader_id,
                back.last_included_index,
                back.last_included_term
            ),
            (3, 2, 99, 2)
        );
        assert_eq!(back.data, data);
        assert!(decode_request(&body[..body.len() / 2]).is_err());
        assert!(decode_request(b"{}").is_err());
    }
}
