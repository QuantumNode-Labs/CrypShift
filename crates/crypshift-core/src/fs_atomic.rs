//! @title CrypShift Crash-Safe Atomic File Persistence
//! @author CrypShift Contributors
//! @notice Provides power-loss resilient atomic file writes (`0600` permissions, `O_EXCL` symlink defense,
//!         file `fsync`, atomic POSIX `rename`, and parent directory `fsync`).
//! @dev Eliminates torn writes across concurrent threads/processes by staging each write in a unique
//!      sibling temporary file (`.tmp.<pid>.<seq>`) created with `create_new(true)` (`O_CREAT | O_EXCL`)
//!      and mode `0600` on Unix prior to writing any payload bytes.
//! @custom:security Strictly `#![forbid(unsafe_code)]`. Defends against `CWE-59` pre-planted `.tmp` symlink
//!                  attacks, `0644 -> 0600` permission race windows, and Linux page-cache `dentry` loss on power outage.

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// @notice Monotonic per-process counter disambiguating concurrent atomic staging files in the same directory.
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// @notice Maximum collision-retry attempts when creating an exclusive `.tmp.<pid>.<seq>` staging file.
const MAX_STAGE_ATTEMPTS: u32 = 16;

/// @notice Flushes the parent directory entry table to stable storage on Unix (`fsync` on directory fd).
/// @dev Normalizes bare relative filenames (e.g. `"state.json"`, whose `.parent()` is `Some("")`) to `"."`
///      so `File::open` never fails with `ENOENT`. Ignores `ErrorKind::InvalidInput` (`EINVAL`) returned
///      by virtual/non-journaling filesystems that do not implement directory `fsync`, while propagating real I/O errors.
///      No-op on non-Unix platforms (such as Windows, where opening directories via `File::open` returns `ERROR_ACCESS_DENIED`).
/// @param target_path Destination path whose containing directory entry was just modified.
/// @return `Ok(())` once the directory entry is durable on stable storage, or `Err(io::Error)`.
pub fn sync_parent_dir(target_path: &Path) -> io::Result<()> {
    if target_path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target path must not be empty",
        ));
    }
    #[cfg(unix)]
    {
        let dir = match target_path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let dir_file = fs::File::open(dir)?;
        match dir_file.sync_all() {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::InvalidInput => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// @notice Atomically renames `tmp_path` over `target_path` and flushes the parent directory entry to disk.
/// @dev Assumes the caller has already flushed and closed `tmp_path` (`file.sync_all()`).
/// @param tmp_path Staged sibling temporary file path on the same filesystem as `target_path`.
/// @param target_path Final destination file path.
/// @return `Ok(())` once both the rename and parent directory `fsync` succeed, or `Err(io::Error)`.
pub fn atomic_rename_and_sync(tmp_path: &Path, target_path: &Path) -> io::Result<()> {
    if target_path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target path must not be empty",
        ));
    }
    fs::rename(tmp_path, target_path)?;
    sync_parent_dir(target_path)
}

/// @notice Creates an exclusive owner-only (`0600` on Unix) sibling `.tmp.<pid>.<seq>` file, writes `bytes`,
///         and calls `file.sync_all()` without renaming it yet.
/// @dev Enables multi-file two-phase staging (such as staging a KMS envelope before committing a sealed keyset).
///      Automatically removes the staged file if `write_all` or `sync_all` fails.
/// @param target_path Final destination file path (used to locate the sibling directory and filename prefix).
/// @param bytes Complete byte buffer to stage and `fsync`.
/// @return Path to the durable staged temporary file ready for `atomic_rename_and_sync`.
pub fn stage_atomic_0600(target_path: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    if target_path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target path must not be empty",
        ));
    }
    if let Some(parent) = target_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let pid = std::process::id();
    let mut attempt = 0u32;
    let (tmp_path, mut file) = loop {
        attempt += 1;
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut tmp_os = target_path.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{pid}.{seq}"));
        let candidate = PathBuf::from(tmp_os);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(&candidate) {
            Ok(f) => break (candidate, f),
            Err(err)
                if err.kind() == io::ErrorKind::AlreadyExists && attempt < MAX_STAGE_ATTEMPTS =>
            {
                continue;
            }
            Err(err) => return Err(err),
        }
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    }

    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(file);
    Ok(tmp_path)
}

/// @notice Atomically writes `bytes` to `target_path` with `0600` Unix permissions, file `fsync`,
///         atomic `rename`, and parent directory `fsync`.
/// @dev Guarantees no torn reads/writes under concurrency or crash, and removes any staged temporary file on error.
/// @param target_path Final destination file path.
/// @param bytes Complete byte payload to persist atomically.
/// @return `Ok(())` on durable crash-safe persistence, or `Err(io::Error)`.
pub fn atomic_write_0600(target_path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp_path = stage_atomic_0600(target_path, bytes)?;
    if let Err(err) = atomic_rename_and_sync(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    fn unique_test_dir(tag: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        dir.push(format!(
            "crypshift_fs_atomic_{tag}_{}_{}",
            std::process::id(),
            seq
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn atomic_write_0600_creates_nested_dirs_enforces_permissions_and_leaves_no_tmp() {
        let root = unique_test_dir("nested");
        let target = root.join("sub_a").join("sub_b").join("vault.csks");

        atomic_write_0600(&target, b"initial-state-v1").expect("first write");
        assert_eq!(fs::read(&target).expect("read v1"), b"initial-state-v1");

        atomic_write_0600(&target, b"rotated-state-v2").expect("second write");
        assert_eq!(fs::read(&target).expect("read v2"), b"rotated-state-v2");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "persisted file must enforce 0600 owner-only mode");
        }

        let parent = target.parent().expect("parent");
        let entries: Vec<String> = fs::read_dir(parent)
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["vault.csks".to_owned()]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_parent_dir_supports_bare_relative_filenames_and_rejects_empty_path() {
        assert_eq!(
            sync_parent_dir(Path::new("")).expect_err("empty").kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            atomic_write_0600(Path::new(""), b"x")
                .expect_err("empty write")
                .kind(),
            io::ErrorKind::InvalidInput
        );
        // Bare filename without directory separator resolves parent "" -> "." cleanly.
        sync_parent_dir(Path::new("Cargo.toml")).expect("bare relative filename parent fsync");
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_0600_ignores_pre_planted_legacy_tmp_symlink() {
        use std::os::unix::fs::symlink;

        let root = unique_test_dir("symlink_defense");
        let victim = root.join("victim_do_not_clobber.txt");
        fs::write(&victim, b"PROTECTED_CONTENT").expect("write victim");

        let target = root.join("state.json");
        let legacy_tmp = root.join("state.json.tmp");
        symlink(&victim, &legacy_tmp).expect("plant .tmp symlink");

        atomic_write_0600(&target, b"{\"seq\":1}").expect("atomic write");
        assert_eq!(fs::read(&target).expect("read target"), b"{\"seq\":1}");
        assert_eq!(
            fs::read(&victim).expect("victim intact"),
            b"PROTECTED_CONTENT",
            "pre-planted .tmp symlink must never be followed or clobbered"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn concurrent_atomic_writes_never_collide_or_produce_torn_payloads() {
        let root = Arc::new(unique_test_dir("concurrency"));
        let target = Arc::new(root.join("control_plane_state.json"));

        let payload_a = Arc::new(vec![b'A'; 16_384]);
        let payload_b = Arc::new(vec![b'B'; 24_576]);

        let mut handles = Vec::new();
        for tid in 0..8usize {
            let t = Arc::clone(&target);
            let pa = Arc::clone(&payload_a);
            let pb = Arc::clone(&payload_b);
            handles.push(thread::spawn(move || {
                for step in 0..16usize {
                    let chosen = if (tid + step) % 2 == 0 {
                        pa.as_slice()
                    } else {
                        pb.as_slice()
                    };
                    atomic_write_0600(&t, chosen).expect("concurrent atomic write");
                    let observed = fs::read(&*t).expect("concurrent read");
                    assert!(
                        observed == *pa || observed == *pb,
                        "torn file content detected under concurrent atomic writes"
                    );
                }
            }));
        }

        for h in handles {
            h.join().expect("thread join");
        }

        let remaining: Vec<String> = fs::read_dir(&*root)
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(remaining, vec!["control_plane_state.json".to_owned()]);

        let _ = fs::remove_dir_all(&*root);
    }
}
