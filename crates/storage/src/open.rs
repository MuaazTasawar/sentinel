//! Opening a storage directory.
//!
//! Up to phase 36 a node's `storage_path` was a sled database directory.
//! Phases 37 to 50 migrated such a directory to one redb file, `data.redb`,
//! on the first start. Since phase 51 sled is no longer compiled in: a
//! directory that still holds a sled database and no `data.redb` is refused,
//! with the way out in the message, rather than taken for an empty one (which
//! would start the node with no data). Sled files left beside a `data.redb`,
//! as the migration left them, are ignored, as they were before.

use std::path::Path;

use crate::StorageError;
use crate::redb_backend::{DB_FILE, RedbStorage};

/// What [`open`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    /// The directory already held a redb database.
    Existing,
    /// The directory held nothing; an empty database was created.
    Created,
}

/// A sled database directory always holds a `conf` and a `db` file.
fn holds_sled(dir: &Path) -> bool {
    dir.join("conf").is_file() && dir.join("db").is_file()
}

/// Opens the storage directory `dir`, creating an empty database if it holds
/// none. Refuses a directory that holds only a sled database.
pub fn open(dir: &str) -> Result<(RedbStorage, Opened), StorageError> {
    let path = Path::new(dir);
    // What a migration that stopped before its rename left: never the store.
    let staging = path.join(format!("{DB_FILE}.migrating"));
    if staging.exists() {
        std::fs::remove_file(&staging)
            .map_err(|e| StorageError::Backend(format!("removing {}: {e}", staging.display())))?;
    }
    if RedbStorage::file_in(dir).is_file() {
        return Ok((RedbStorage::open(dir)?, Opened::Existing));
    }
    if holds_sled(path) {
        return Err(StorageError::Backend(format!(
            "{dir} holds a sled database from before phase 37 and no {DB_FILE}; this version can no \
             longer read sled. Start this node once with a release from phases 37 to 50 (v0.1.0, for \
             example), which migrates it to {DB_FILE}, then start this version"
        )));
    }
    Ok((RedbStorage::open(dir)?, Opened::Created))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Storage;

    fn dir() -> (tempfile::TempDir, String) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("store").to_str().unwrap().to_string();
        (d, p)
    }

    /// The two files by which a sled directory is told: their contents do not
    /// matter, since nothing reads them any more.
    fn sled_files(p: &str) {
        std::fs::create_dir_all(p).unwrap();
        std::fs::write(Path::new(p).join("conf"), b"segment_size: 524288").unwrap();
        std::fs::write(Path::new(p).join("db"), b"sled data").unwrap();
    }

    #[tokio::test]
    async fn an_empty_directory_gets_a_new_database() {
        let (_d, p) = dir();
        let (store, opened) = open(&p).unwrap();
        assert_eq!(opened, Opened::Created);
        assert!(store.list("").await.unwrap().is_empty());
        store.put("secrets/a", b"alpha".to_vec()).await.unwrap();
        drop(store);
        let (store, opened) = open(&p).unwrap();
        assert_eq!(opened, Opened::Existing);
        assert_eq!(store.get("secrets/a").await.unwrap(), b"alpha");
    }

    /// A node from before phase 37 must not start empty on its old directory.
    #[tokio::test]
    async fn a_directory_holding_only_a_sled_store_is_refused_and_left_alone() {
        let (_d, p) = dir();
        sled_files(&p);
        let Err(err) = open(&p).map(|_| ()) else {
            panic!("a sled directory must be refused")
        };
        let err = err.to_string();
        assert!(
            err.contains("sled") && err.contains("phases 37 to 50"),
            "{err}"
        );
        assert!(
            !RedbStorage::file_in(&p).exists(),
            "no empty database was created"
        );
        assert_eq!(
            std::fs::read(Path::new(&p).join("db")).unwrap(),
            b"sled data"
        );
        // One file alone is not a sled store.
        let (_d2, p2) = dir();
        std::fs::create_dir_all(&p2).unwrap();
        std::fs::write(Path::new(&p2).join("conf"), b"x").unwrap();
        assert_eq!(open(&p2).unwrap().1, Opened::Created);
    }

    /// What phases 37 to 50 left: the migrated database, the sled files as a
    /// backup, maybe a staging file. The database is the store.
    #[tokio::test]
    async fn a_migrated_directory_opens_and_its_leftovers_are_ignored_or_removed() {
        let (_d, p) = dir();
        let (store, _) = open(&p).unwrap();
        store.put("secrets/a", b"alpha".to_vec()).await.unwrap();
        drop(store);
        sled_files(&p);
        let staging = Path::new(&p).join("data.redb.migrating");
        std::fs::write(&staging, b"half a database").unwrap();
        let (store, opened) = open(&p).unwrap();
        assert_eq!(opened, Opened::Existing);
        assert_eq!(store.get("secrets/a").await.unwrap(), b"alpha");
        assert!(!staging.exists());
        assert!(
            holds_sled(Path::new(&p)),
            "the backup is the operator's to remove"
        );
    }
}
