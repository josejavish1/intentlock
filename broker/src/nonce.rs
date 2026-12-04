//! Atomic filesystem-backed nonce ledger for replay prevention.

use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_epoch_seconds() -> Option<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs() as i64)
}

pub fn nonce_dir_path() -> PathBuf {
    if let Ok(dir) = std::env::var("INTENTLOCK_NONCE_DIR") {
        return PathBuf::from(dir);
    }
    if let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = runtime.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("intentlock_nonces");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(".intentlock").join("nonces");
        }
    }
    #[cfg(unix)]
    {
        // SAFETY: getuid is always safe and has no preconditions or memory invariants.
        let uid = unsafe { libc::getuid() };
        PathBuf::from(format!("/tmp/intentlock_nonces_{}", uid))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from("/tmp/intentlock_nonces")
    }
}

/// Token proving that a single-use intent nonce has been claimed on disk.
#[derive(Debug, PartialEq, Eq)]
pub struct ClaimedNonce {
    intent_id: String,
    expires_at: i64,
}

impl ClaimedNonce {
    pub fn intent_id(&self) -> &str {
        &self.intent_id
    }

    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }
}

pub fn atomic_claim_nonce(intent_id: &str, ttl_seconds: i64) -> Option<ClaimedNonce> {
    let trimmed = intent_id.trim();
    if trimmed.is_empty() {
        return None;
    }

    let dir = nonce_dir_path();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        let _ = builder.create(&dir);

        if let Ok(meta) = std::fs::symlink_metadata(&dir) {
            // SAFETY: geteuid is always safe and has no preconditions or memory invariants.
            let uid = unsafe { libc::geteuid() };
            if meta.file_type().is_symlink() || meta.uid() != uid || (meta.mode() & 0o022) != 0 {
                tracing::error!(
                    target: "intentlock_nonce",
                    dir = %dir.display(),
                    uid = meta.uid(),
                    mode = meta.mode(),
                    "Insecure nonce directory ownership, permissions, or symlink. Failing closed."
                );
                return None;
            }
        } else {
            return None;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = std::fs::create_dir_all(&dir);
    }

    let mut hasher = Sha256::new();
    hasher.update(trimmed.as_bytes());
    let hash_hex = format!("{:x}", hasher.finalize());
    let file_path = dir.join(hash_hex);

    let effective_ttl = if ttl_seconds > 0 { ttl_seconds } else { 300 };
    let now = now_epoch_seconds()?;
    let expires_at = now.saturating_add(effective_ttl);

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }

    match open_opts.open(&file_path) {
        Ok(mut f) => {
            use std::io::Write;
            if writeln!(f, "{}", expires_at).is_err() || f.sync_data().is_err() {
                let _ = std::fs::remove_file(&file_path);
                return None;
            }
            Some(ClaimedNonce {
                intent_id: trimmed.to_string(),
                expires_at,
            })
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => None,
        Err(err) => {
            tracing::error!(
                target: "intentlock_nonce",
                error = %err,
                path = %file_path.display(),
                "I/O error during atomic nonce claim. Failing closed."
            );
            None
        }
    }
}

pub fn purge_expired_nonces() {
    let dir = nonce_dir_path();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    let Some(now) = now_epoch_seconds() else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            if meta.is_file() {
                use std::io::Read;
                let should_remove = if let Ok(mut f) = std::fs::File::open(&path) {
                    let mut content = String::new();
                    if f.by_ref().take(64).read_to_string(&mut content).is_ok() {
                        match content.trim().parse::<i64>() {
                            Ok(exp) => now > exp,
                            Err(_) => meta
                                .modified()
                                .ok()
                                .and_then(|m| m.elapsed().ok())
                                .map(|e| e.as_secs() > 60)
                                .unwrap_or(false),
                        }
                    } else {
                        false
                    }
                } else {
                    false
                };
                if should_remove {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }
}
