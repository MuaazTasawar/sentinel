//! Opening a storage directory, upgrading it from sled to redb on the way.
//!
//! Up to phase 36 a node's `storage_path` was a sled database directory.
//! Since phase 37 it holds one redb file, `data.redb`. The first start of an
//! upgraded node finds the sled files and no `data.redb`, and migrates:
//!
//! 1. every key and value is read from sled;
//! 2. they are written, in one transaction, to `data.redb.migrating`;
//! 3. that file is read back and compared with what sled holds, entry by
//!    entry; any difference stops the node with an error, and nothing is used;
//! 4. it is renamed to `data.redb`, which is atomic: a crash before this
//!    point leaves the sled data as the store, and the next start migrates
//!    again from scratch.
//!
//! The sled files are not touched or deleted; they stay as a backup until
//! the operator removes them. Once `data.redb` exists they are ignored.

use std::path::Path;

use crate::redb_backend::{DB_FILE, RedbStorage};
use crate::{SledStorage, StorageError};

/// What [`open`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    /// The directory already held a redb database.
    Existing,
    /// The directory held nothing; an empty database was created.
    Created,
    /// The directory held a sled database; its `entries` were copied into a
    /// new redb database and verified. The sled files are still there.
    MigratedFromSled { entries: usize },
}

/// A sled database directory always holds a `conf` file.
fn holds_sled(dir: &Path) -> bool {
    dir.join("conf").is_file() && dir.join("db").is_file()
}

/// Opens the storage directory `dir`, migrating a sled database in it to
/// redb first if that has not been done yet.
pub fn open(dir: &str) -> Result<(RedbStorage, Opened), StorageError> {
    let path = Path::new(dir);
    let staging = path.join(format!("{DB_FILE}.migrating"));
    if RedbStorage::file_in(dir).is_file() {
        // A leftover from a migration that stopped before its rename; the
        // finished database is the one that counts.
        let _ = std::fs::remove_file(&staging);
        return Ok((RedbStorage::open(dir)?, Opened::Existing));
    }
    if !holds_sled(path) {
        return Ok((RedbStorage::open(dir)?, Opened::Created));
    }

    let entries = {
        let sled = SledStorage::open(dir)?;
        sled.all()?
    };
    // A half-written staging file from an earlier attempt is worthless.
    if staging.exists() {
        std::fs::remove_file(&staging)
            .map_err(|e| StorageError::Backend(format!("removing {}: {e}", staging.display())))?;
    }
    {
        let staged = RedbStorage::open_file(&staging)?;
        staged.put_all(&entries)?;
        let copied = staged.all()?;
        if copied != entries {
            return Err(StorageError::Backend(format!(
                "migration check failed: sled holds {} entries, the new database {} (or their contents differ); the sled data is untouched, {} was not used",
                entries.len(),
                copied.len(),
                staging.display()
            )));
        }
    }
    std::fs::rename(&staging, RedbStorage::file_in(dir))
        .map_err(|e| StorageError::Backend(format!("finishing the migration (rename): {e}")))?;
    sync_dir(path);
    Ok((
        RedbStorage::open(dir)?,
        Opened::MigratedFromSled {
            entries: entries.len(),
        },
    ))
}

/// Makes the rename durable where the platform allows it.
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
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

    async fn fill_sled(path: &str, entries: &[(&str, &[u8])]) {
        let sled = SledStorage::open(path).unwrap();
        for (k, v) in entries {
            sled.put(k, v.to_vec()).await.unwrap();
        }
    }

    #[tokio::test]
    async fn an_empty_directory_gets_a_new_database() {
        let (_d, p) = dir();
        let (store, opened) = open(&p).unwrap();
        assert_eq!(opened, Opened::Created);
        assert!(store.list("").await.unwrap().is_empty());
        drop(store);
        assert_eq!(open(&p).unwrap().1, Opened::Existing);
    }

    #[tokio::test]
    async fn a_sled_store_is_copied_exactly_and_left_in_place() {
        let (_d, p) = dir();
        let big = vec![0xAB; 100_000];
        fill_sled(
            &p,
            &[
                ("secrets/a", b"alpha"),
                ("secrets/b", &big),
                ("sys/keyring", b"ring"),
                ("sys/kek-canary", b"canary"),
                ("sys/applied-index", &7u64.to_be_bytes()),
                ("empty", b""),
            ],
        )
        .await;

        let (store, opened) = open(&p).unwrap();
        assert_eq!(opened, Opened::MigratedFromSled { entries: 6 });
        assert_eq!(store.get("secrets/a").await.unwrap(), b"alpha");
        assert_eq!(store.get("secrets/b").await.unwrap(), big);
        assert_eq!(store.get("empty").await.unwrap(), b"");
        assert_eq!(
            store.list("secrets/").await.unwrap(),
            vec!["secrets/a", "secrets/b"]
        );
        assert!(
            holds_sled(Path::new(&p)),
            "the sled files are kept as a backup"
        );
        assert!(!Path::new(&p).join("data.redb.migrating").exists());

        // Later writes go to redb only, and a restart does not migrate again
        // (which would bring back the sled values).
        store.put("secrets/a", b"newer".to_vec()).await.unwrap();
        drop(store);
        let (store, opened) = open(&p).unwrap();
        assert_eq!(opened, Opened::Existing);
        assert_eq!(store.get("secrets/a").await.unwrap(), b"newer");
    }

    #[tokio::test]
    async fn a_migration_interrupted_before_its_rename_is_simply_done_again() {
        let (_d, p) = dir();
        fill_sled(&p, &[("secrets/a", b"alpha")]).await;
        // What a crash mid-copy leaves: a staging file with partial content.
        std::fs::write(
            Path::new(&p).join("data.redb.migrating"),
            b"half a database",
        )
        .unwrap();
        let (store, opened) = open(&p).unwrap();
        assert_eq!(opened, Opened::MigratedFromSled { entries: 1 });
        assert_eq!(store.get("secrets/a").await.unwrap(), b"alpha");
    }

    #[tokio::test]
    async fn a_leftover_staging_file_next_to_a_finished_database_is_removed() {
        let (_d, p) = dir();
        drop(open(&p).unwrap());
        let staging = Path::new(&p).join("data.redb.migrating");
        std::fs::write(&staging, b"junk").unwrap();
        assert_eq!(open(&p).unwrap().1, Opened::Existing);
        assert!(!staging.exists());
    }
}
