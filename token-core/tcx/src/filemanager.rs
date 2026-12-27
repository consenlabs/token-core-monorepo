use parking_lot::RwLock;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use tcx_keystore::Keystore;

use crate::error_handling::Result;

lazy_static! {
    pub static ref KEYSTORE_MAP: RwLock<HashMap<String, Keystore>> = RwLock::new(HashMap::new());
    pub static ref WALLET_FILE_DIR: RwLock<String> = RwLock::new("../test-data".to_string());
    pub static ref LEGACY_WALLET_FILE_DIR: RwLock<String> = RwLock::new("../test-data".to_string());
    pub static ref KEYSTORE_BASE_DIR: RwLock<String> = RwLock::new("../test-data".to_string());
    pub static ref IS_DEBUG: RwLock<bool> = RwLock::new(false);
}

pub const WALLET_V1_DIR: &str = "wallets";
pub const WALLET_V2_DIR: &str = "walletsV2";
pub const STATUS_NEW: &str = "new";
pub const STATUS_UNMIGRATED: &str = "unmigrated";
pub const STATUS_MIGRATED: &str = "migrated";

pub fn clean_keystore() {
    KEYSTORE_MAP.write().clear()
}

pub fn cache_keystore(keystore: Keystore) {
    let mut map = KEYSTORE_MAP.write();
    map.remove(&keystore.id());
    map.insert(keystore.id(), keystore);
}

pub fn flush_keystore(ks: &Keystore) -> Result<()> {
    let json = ks.to_json();
    let file_dir = WALLET_FILE_DIR.read();
    let ks_path = format!("{}/{}.json", file_dir, ks.id());
    let path = Path::new(&ks_path);
    write_atomic(path, json.as_bytes())
}

static TEMP_FILE_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temporary_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .expect("keystore path must have a file name");
    let suffix = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    path.with_file_name(format!(
        ".{}.{}.{}.tmp",
        name.to_string_lossy(),
        std::process::id(),
        suffix
    ))
}

/// Write a replacement beside the current keystore and rename it only after the
/// complete contents have reached the filesystem.  The old file is never opened
/// for writing, so a write or replacement failure leaves it readable.
pub(crate) fn write_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    write_atomic_with(path, contents, |_| Ok(()))
}

fn write_atomic_with<F>(path: &Path, contents: &[u8], before_rename: F) -> Result<()>
where
    F: FnOnce(&Path) -> Result<()>,
{
    let temporary = temporary_path(path);
    let result = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        before_rename(&temporary)?;
        fs::rename(&temporary, path)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub fn delete_keystore_file(wid: &str) -> Result<()> {
    let file_dir = WALLET_FILE_DIR.read();
    let ks_path = format!("{}/{}.json", file_dir, wid);
    let path = Path::new(&ks_path);
    fs::remove_file(path)?;
    Ok(())
}

pub fn exist_migrated_file(id: &str) -> bool {
    let file_dir = WALLET_FILE_DIR.read();
    let ks_path = format!("{}/{}.json", file_dir, id);
    let path = Path::new(&ks_path);
    path.exists()
}

#[cfg(test)]
mod tests {
    use super::{write_atomic, write_atomic_with};
    use std::fs;
    use std::io::{Error, ErrorKind};

    #[test]
    fn interrupted_replace_preserves_existing_file() {
        let dir = std::env::temp_dir().join(format!(
            "tcx-atomic-keystore-interrupted-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("wallet.json");
        fs::write(&target, b"old-wallet").unwrap();

        let result = write_atomic_with(&target, b"new-wallet", |_| {
            Err(Error::new(ErrorKind::Other, "simulated interruption").into())
        });

        assert!(result.is_err());
        assert_eq!(fs::read(&target).unwrap(), b"old-wallet");
        assert!(fs::read_dir(&dir).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn failed_replace_preserves_existing_target() {
        let dir =
            std::env::temp_dir().join(format!("tcx-atomic-keystore-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("wallet.json");
        fs::create_dir(&target).unwrap();

        assert!(write_atomic(&target, b"replacement").is_err());
        assert!(target.is_dir());
        assert!(fs::read_dir(&dir).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn atomic_write_replaces_complete_file() {
        let dir = std::env::temp_dir().join(format!(
            "tcx-atomic-keystore-success-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("wallet.json");
        fs::write(&target, b"old").unwrap();

        write_atomic(&target, b"new").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");

        fs::remove_dir_all(&dir).unwrap();
    }
}
