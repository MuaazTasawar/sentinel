use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use redb::{Database, ReadableTable, TableDefinition};

use crate::{Storage, StorageError};

/// The one table: storage key (UTF-8) to value bytes.
const TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("kv");

/// The database file inside a storage directory.
pub const DB_FILE: &str = "data.redb";

fn backend<E: std::fmt::Display>(e: E) -> StorageError {
    StorageError::Backend(e.to_string())
}

/// `redb`-backed implementation of `Storage`: one file, `data.redb`, inside
/// the storage directory. Every put and delete is its own write transaction,
/// committed durably (fsync) before the call returns, the same promise the
/// sled backend made by flushing after each write. redb calls block, so each
/// runs inside `spawn_blocking`.
#[derive(Clone)]
pub struct RedbStorage {
    db: Arc<Database>,
}

impl RedbStorage {
    /// Opens (creating if needed) the database in the directory `dir`.
    pub fn open(dir: &str) -> Result<Self, StorageError> {
        std::fs::create_dir_all(dir).map_err(backend)?;
        Self::open_file(&Path::new(dir).join(DB_FILE))
    }

    /// Opens (creating if needed) the database file at `path`.
    pub(crate) fn open_file(path: &Path) -> Result<Self, StorageError> {
        let db = Database::create(path).map_err(backend)?;
        // Create the table up front, so a read of an empty store is NotFound
        // rather than a missing-table error.
        let txn = db.begin_write().map_err(backend)?;
        txn.open_table(TABLE).map_err(backend)?;
        txn.commit().map_err(backend)?;
        Ok(Self { db: Arc::new(db) })
    }

    /// The path of the database file for the storage directory `dir`.
    pub fn file_in(dir: &str) -> PathBuf {
        Path::new(dir).join(DB_FILE)
    }

    /// Writes many entries in one transaction (used by the migration).
    pub(crate) fn put_all(&self, entries: &[(String, Vec<u8>)]) -> Result<(), StorageError> {
        let txn = self.db.begin_write().map_err(backend)?;
        {
            let mut table = txn.open_table(TABLE).map_err(backend)?;
            for (k, v) in entries {
                table.insert(k.as_str(), v.as_slice()).map_err(backend)?;
            }
        }
        txn.commit().map_err(backend)
    }

    /// Every entry, in key order (used to verify the migration).
    pub(crate) fn all(&self) -> Result<Vec<(String, Vec<u8>)>, StorageError> {
        let txn = self.db.begin_read().map_err(backend)?;
        let table = txn.open_table(TABLE).map_err(backend)?;
        table
            .iter()
            .map_err(backend)?
            .map(|item| {
                let (k, v) = item.map_err(backend)?;
                Ok((k.value().to_string(), v.value().to_vec()))
            })
            .collect()
    }

    async fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Database) -> Result<T, StorageError> + Send + 'static,
    ) -> Result<T, StorageError> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || f(&db))
            .await
            .map_err(backend)?
    }
}

#[async_trait]
impl Storage for RedbStorage {
    async fn get(&self, key: &str) -> Result<Vec<u8>, StorageError> {
        let key = key.to_owned();
        self.blocking(move |db| {
            let txn = db.begin_read().map_err(backend)?;
            let table = txn.open_table(TABLE).map_err(backend)?;
            match table.get(key.as_str()).map_err(backend)? {
                Some(v) => Ok(v.value().to_vec()),
                None => Err(StorageError::NotFound(key)),
            }
        })
        .await
    }

    async fn put(&self, key: &str, value: Vec<u8>) -> Result<(), StorageError> {
        let key = key.to_owned();
        self.blocking(move |db| {
            let txn = db.begin_write().map_err(backend)?;
            {
                let mut table = txn.open_table(TABLE).map_err(backend)?;
                table
                    .insert(key.as_str(), value.as_slice())
                    .map_err(backend)?;
            }
            txn.commit().map_err(backend)
        })
        .await
    }

    async fn delete(&self, key: &str) -> Result<(), StorageError> {
        let key = key.to_owned();
        self.blocking(move |db| {
            let txn = db.begin_write().map_err(backend)?;
            {
                let mut table = txn.open_table(TABLE).map_err(backend)?;
                table.remove(key.as_str()).map_err(backend)?;
            }
            txn.commit().map_err(backend)
        })
        .await
    }

    async fn apply_batch(&self, ops: Vec<(String, Option<Vec<u8>>)>) -> Result<(), StorageError> {
        if ops.is_empty() {
            return Ok(());
        }
        // One write transaction, one commit: all of the batch is durable, or
        // (after a crash) none of it.
        self.blocking(move |db| {
            let txn = db.begin_write().map_err(backend)?;
            {
                let mut table = txn.open_table(TABLE).map_err(backend)?;
                for (key, value) in &ops {
                    match value {
                        Some(v) => {
                            table.insert(key.as_str(), v.as_slice()).map_err(backend)?;
                        }
                        None => {
                            table.remove(key.as_str()).map_err(backend)?;
                        }
                    }
                }
            }
            txn.commit().map_err(backend)
        })
        .await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        let prefix = prefix.to_owned();
        self.blocking(move |db| {
            let txn = db.begin_read().map_err(backend)?;
            let table = txn.open_table(TABLE).map_err(backend)?;
            let mut keys = Vec::new();
            for item in table.range(prefix.as_str()..).map_err(backend)? {
                let (k, _) = item.map_err(backend)?;
                let k = k.value();
                if !k.starts_with(prefix.as_str()) {
                    break;
                }
                keys.push(k.to_string());
            }
            Ok(keys)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_storage() -> (RedbStorage, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let storage = RedbStorage::open(dir.path().to_str().unwrap()).unwrap();
        (storage, dir)
    }

    #[tokio::test]
    async fn put_then_get_round_trips_and_overwrites() {
        let (storage, _dir) = temp_storage();
        storage.put("secrets/db", b"one".to_vec()).await.unwrap();
        assert_eq!(storage.get("secrets/db").await.unwrap(), b"one");
        storage.put("secrets/db", b"two".to_vec()).await.unwrap();
        assert_eq!(storage.get("secrets/db").await.unwrap(), b"two");
        storage.put("empty", vec![]).await.unwrap();
        assert_eq!(storage.get("empty").await.unwrap(), Vec::<u8>::new());
    }

    #[tokio::test]
    async fn a_batch_applies_puts_and_deletes_in_order_and_survives_a_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_str().unwrap().to_string();
        {
            let storage = RedbStorage::open(&path).unwrap();
            storage.put("gone", vec![9]).await.unwrap();
            storage
                .apply_batch(vec![
                    ("a".into(), Some(vec![1])),
                    ("a".into(), Some(vec![2])),
                    ("b".into(), Some(vec![3])),
                    ("b".into(), None),
                    ("gone".into(), None),
                    ("never-there".into(), None),
                ])
                .await
                .unwrap();
            storage.apply_batch(vec![]).await.unwrap();
        }
        let storage = RedbStorage::open(&path).unwrap();
        assert_eq!(
            storage.get("a").await.unwrap(),
            vec![2],
            "the later put wins"
        );
        assert!(
            storage.get("b").await.is_err(),
            "put then delete leaves nothing"
        );
        assert!(storage.get("gone").await.is_err());
    }

    #[tokio::test]
    async fn missing_keys_are_not_found_and_deleting_one_is_not_an_error() {
        let (storage, _dir) = temp_storage();
        assert!(matches!(
            storage.get("nope").await,
            Err(StorageError::NotFound(k)) if k == "nope"
        ));
        storage.delete("nope").await.unwrap();
        storage.put("k", vec![1]).await.unwrap();
        storage.delete("k").await.unwrap();
        assert!(matches!(
            storage.get("k").await,
            Err(StorageError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn list_returns_exactly_the_prefix_in_order() {
        let (storage, _dir) = temp_storage();
        for k in [
            "secrets/b",
            "secrets/a",
            "secretsX",
            "secret",
            "sys/keyring",
            "secrets/",
        ] {
            storage.put(k, vec![1]).await.unwrap();
        }
        assert_eq!(
            storage.list("secrets/").await.unwrap(),
            vec!["secrets/", "secrets/a", "secrets/b"]
        );
        assert_eq!(storage.list("zzz").await.unwrap(), Vec::<String>::new());
        assert_eq!(storage.list("").await.unwrap().len(), 6);
    }

    #[tokio::test]
    async fn data_survives_closing_and_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_str().unwrap().to_string();
        {
            let storage = RedbStorage::open(&path).unwrap();
            storage.put("secrets/a", vec![7, 8]).await.unwrap();
            storage.put("gone", vec![1]).await.unwrap();
            storage.delete("gone").await.unwrap();
        }
        let storage = RedbStorage::open(&path).unwrap();
        assert_eq!(storage.get("secrets/a").await.unwrap(), vec![7, 8]);
        assert!(storage.get("gone").await.is_err());
        assert!(RedbStorage::file_in(&path).is_file());
    }

    #[tokio::test]
    async fn concurrent_writers_all_land() {
        let (storage, _dir) = temp_storage();
        let tasks: Vec<_> = (0..32)
            .map(|i| {
                let s = storage.clone();
                tokio::spawn(async move { s.put(&format!("k/{i:02}"), vec![i]).await })
            })
            .collect();
        for t in tasks {
            t.await.unwrap().unwrap();
        }
        assert_eq!(storage.list("k/").await.unwrap().len(), 32);
    }

    #[tokio::test]
    async fn a_second_open_of_the_same_file_is_refused_not_corrupting() {
        let (_storage, dir) = temp_storage();
        assert!(RedbStorage::open(dir.path().to_str().unwrap()).is_err());
    }
}
