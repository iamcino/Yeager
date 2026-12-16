//! Extraction and integrity locking of the embedded WinDivert binaries.
//!
//! Yeager runs elevated, but `%TEMP%` belongs to the (unelevated) user. A file
//! planted or swapped there would be loaded into the elevated process, so the
//! binaries are only used after they have been verified byte-for-byte against
//! the copies embedded in this executable, and they stay open with a
//! read-only, share-read handle until the engine stops. While those handles
//! are open nobody can rewrite, rename or delete the files.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub(crate) const WINDIVERT_DLL: &[u8] = include_bytes!("../../../assets/engine/WinDivert.dll");
pub(crate) const WINDIVERT_SYS: &[u8] = include_bytes!("../../../assets/engine/WinDivert64.sys");

pub(crate) const DLL_NAME: &str = "WinDivert.dll";
pub(crate) const SYS_NAME: &str = "WinDivert64.sys";

const DIR_NAME: &str = "Yeager_bin";
const FALLBACK_PREFIX: &str = "Yeager_bin-";

/// Verified driver files plus the handles that keep them immutable.
pub(crate) struct LockedDriver {
    pub dll_path: PathBuf,
    pub locks: Vec<File>,
}

/// Default extraction directory (`%TEMP%\Yeager_bin`).
pub(crate) fn default_dir() -> PathBuf {
    std::env::temp_dir().join(DIR_NAME)
}

fn files() -> [(&'static str, &'static [u8]); 2] {
    [(DLL_NAME, WINDIVERT_DLL), (SYS_NAME, WINDIVERT_SYS)]
}

/// True when `meta` describes a symlink, junction or other reparse point.
fn is_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// Opens `path` read-only while denying write and delete access to everyone
/// else (Windows). On other hosts this is a plain read-only open.
fn open_locked(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x1;
        // Do not follow reparse points: open the link itself so the
        // attribute check below sees it.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.share_mode(FILE_SHARE_READ);
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

/// Opens and verifies one file. Returns the locked handle when the file is a
/// regular file whose contents equal `expected`.
fn lock_and_verify(path: &Path, expected: &[u8]) -> Result<File, String> {
    let mut file = open_locked(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("{}: {}", path.display(), e))?;
    if is_reparse(&meta) || !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() != expected.len() as u64 {
        return Err(format!("{} has unexpected size", path.display()));
    }
    let mut buf = Vec::with_capacity(expected.len());
    file.read_to_end(&mut buf)
        .map_err(|e| format!("{}: {}", path.display(), e))?;
    if buf != expected {
        return Err(format!("{} does not match the embedded copy", path.display()));
    }
    Ok(file)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("Failed writing {}: {}", path.display(), e))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("Failed writing {}: {}", path.display(), e))
}

/// Makes sure `dir` is a real directory (not a junction or symlink).
fn check_dir(dir: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(dir).map_err(|e| format!("{}: {}", dir.display(), e))?;
    if is_reparse(&meta) || !meta.is_dir() {
        return Err(format!("{} is not a regular directory", dir.display()));
    }
    Ok(())
}

/// Extracts (if needed), verifies and locks both binaries inside `dir`.
fn prepare_in(dir: &Path, create_dir_new: bool) -> Result<LockedDriver, String> {
    if create_dir_new {
        fs::create_dir(dir).map_err(|e| format!("{}: {}", dir.display(), e))?;
    } else {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {}", dir.display(), e))?;
    }
    check_dir(dir)?;

    let mut locks = Vec::with_capacity(2);
    for (name, bytes) in files() {
        let path = dir.join(name);
        match lock_and_verify(&path, bytes) {
            Ok(f) => locks.push(f),
            Err(_) => {
                // Missing, stale (older Yeager), damaged or tampered: replace it.
                if let Ok(meta) = fs::symlink_metadata(&path) {
                    if meta.is_dir() && !is_reparse(&meta) {
                        return Err(format!("{} is a directory", path.display()));
                    }
                    fs::remove_file(&path)
                        .map_err(|e| format!("Failed replacing {}: {}", path.display(), e))?;
                }
                write_new(&path, bytes)?;
                locks.push(lock_and_verify(&path, bytes)?);
            }
        }
    }
    check_dir(dir)?;

    Ok(LockedDriver {
        dll_path: dir.join(DLL_NAME),
        locks,
    })
}

/// Removes leftover fallback directories from earlier runs (best effort;
/// directories whose files are still open are skipped by the OS).
fn cleanup_fallbacks(parent: &Path, keep: Option<&Path>) {
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with(FALLBACK_PREFIX) {
            continue;
        }
        let path = entry.path();
        if keep.is_some_and(|k| k == path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if meta.is_dir() && !is_reparse(&meta) {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

/// Extracts the embedded WinDivert binaries into `%TEMP%\Yeager_bin`, verifies
/// them and keeps them locked. When that directory cannot be trusted or the
/// files cannot be replaced (for example a stale copy still held by another
/// process), a fresh, uniquely named directory is created instead.
pub(crate) fn prepare() -> Result<LockedDriver, String> {
    prepare_at(&std::env::temp_dir())
}

pub(crate) fn prepare_at(parent: &Path) -> Result<LockedDriver, String> {
    let primary = parent.join(DIR_NAME);
    let primary_err = match prepare_in(&primary, false) {
        Ok(locked) => {
            cleanup_fallbacks(parent, None);
            return Ok(locked);
        }
        Err(e) => e,
    };

    let pid = std::process::id();
    for attempt in 0..8u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let dir = parent.join(format!("{}{}-{}-{}", FALLBACK_PREFIX, pid, nanos, attempt));
        if let Ok(locked) = prepare_in(&dir, true) {
            cleanup_fallbacks(parent, Some(&dir));
            return Ok(locked);
        }
    }

    Err(format!(
        "Could not prepare a trusted copy of the WinDivert driver ({})",
        primary_err
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "levi-driver-test-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn extracts_and_verifies_fresh_copy() {
        let parent = scratch("fresh");
        let locked = prepare_at(&parent).unwrap();
        assert_eq!(locked.dll_path, parent.join(DIR_NAME).join(DLL_NAME));
        assert_eq!(locked.locks.len(), 2);
        assert_eq!(fs::read(&locked.dll_path).unwrap(), WINDIVERT_DLL);
        assert_eq!(
            fs::read(parent.join(DIR_NAME).join(SYS_NAME)).unwrap(),
            WINDIVERT_SYS
        );
        drop(locked);
        let _ = fs::remove_dir_all(&parent);
    }

    #[test]
    fn replaces_tampered_file_with_embedded_copy() {
        let parent = scratch("tampered");
        let dir = parent.join(DIR_NAME);
        fs::create_dir_all(&dir).unwrap();
        // Same size, different content: must still be rejected and replaced.
        let mut evil = WINDIVERT_DLL.to_vec();
        evil[100] ^= 0xff;
        fs::write(dir.join(DLL_NAME), &evil).unwrap();
        fs::write(dir.join(SYS_NAME), b"short").unwrap();

        let locked = prepare_at(&parent).unwrap();
        assert_eq!(fs::read(&locked.dll_path).unwrap(), WINDIVERT_DLL);
        assert_eq!(fs::read(dir.join(SYS_NAME)).unwrap(), WINDIVERT_SYS);
        drop(locked);
        let _ = fs::remove_dir_all(&parent);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_directory_is_not_trusted() {
        let parent = scratch("symlink");
        let elsewhere = parent.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, parent.join(DIR_NAME)).unwrap();

        let locked = prepare_at(&parent).unwrap();
        // Falls back to a fresh directory, never writes through the link.
        assert!(locked
            .dll_path
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with(FALLBACK_PREFIX));
        assert!(!elsewhere.join(DLL_NAME).exists());
        drop(locked);
        let _ = fs::remove_dir_all(&parent);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_file_is_replaced_not_followed() {
        let parent = scratch("filelink");
        let dir = parent.join(DIR_NAME);
        fs::create_dir_all(&dir).unwrap();
        let target = parent.join("target.bin");
        fs::write(&target, b"keep me").unwrap();
        std::os::unix::fs::symlink(&target, dir.join(DLL_NAME)).unwrap();

        let locked = prepare_at(&parent).unwrap();
        assert_eq!(fs::read(&locked.dll_path).unwrap(), WINDIVERT_DLL);
        assert_eq!(fs::read(&target).unwrap(), b"keep me");
        drop(locked);
        let _ = fs::remove_dir_all(&parent);
    }
}
