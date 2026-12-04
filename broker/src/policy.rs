use arc_swap::ArcSwap;
use mcp_stdio_broker::models;
use notify::{Config, RecommendedWatcher, RecursiveMode, Watcher};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

pub fn load_safe(path: &str) -> Option<models::GateConfig> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        tracing::error!(
            "Security Error: Policy file '{}' is a symlink. Rejecting.",
            path
        );
        return None;
    }
    #[cfg(unix)]
    {
        // SAFETY: geteuid is a POSIX getter without side effects.
        let uid = unsafe { libc::geteuid() };
        if meta.uid() != uid && meta.uid() != 0 {
            tracing::error!(
                "Security Error: Policy file '{}' owned by UID {}, expected {} or 0. Rejecting.",
                path,
                meta.uid(),
                uid
            );
            return None;
        }
        if (meta.mode() & 0o022) != 0 {
            tracing::error!(
                "Security Error: Policy file '{}' has insecure write permissions (mode {:o}). Rejecting.",
                path,
                meta.mode()
            );
            return None;
        }
    }
    let content = fs::read_to_string(path).ok()?;
    let mut config = serde_json::from_str::<models::GateConfig>(&content).ok()?;

    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    config.policy_sha256 = Some(format!("sha256:{:x}", hasher.finalize()));
    config.broker_id = std::env::var("INTENTLOCK_BROKER_ID").ok();

    Some(config)
}

pub fn load_fail_closed(path: &str) -> models::GateConfig {
    if let Some(config) = load_safe(path) {
        return config;
    }
    tracing::error!("Policy unreadable at '{}'. Failing closed.", path);
    models::GateConfig {
        agent_id: "unauthorized".to_string(),
        authorized_targets: Vec::new(),
        allowed_actions: Vec::new(),
        forbidden_actions: vec!["*".to_string()],
        evidence_ttl_seconds: 0,
        require_receipt: true,
        public_key_b64: None,
        pinned_tool_hashes: std::collections::HashMap::new(),
        max_identical_consecutive: None,
        require_dry_run_for: Vec::new(),
        broker_id: None,
        policy_sha256: None,
    }
}

pub fn spawn_watcher(policy_path: String, rcu: Arc<ArcSwap<models::GateConfig>>) {
    let watch_dir = PathBuf::from(&policy_path)
        .parent()
        .map(Path::to_path_buf)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("."));

    let target_file_name = Path::new(&policy_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("intentlock.json")
        .to_string();

    tokio::task::spawn_blocking(move || {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut watcher = match RecommendedWatcher::new(tx, Config::default()) {
            Ok(w) => w,
            Err(e) => {
                tracing::warn!("Failed to initialize file watcher: {}", e);
                return;
            }
        };

        if watch_dir.exists() {
            if let Err(e) = watcher.watch(&watch_dir, RecursiveMode::NonRecursive) {
                tracing::warn!(
                    "Failed to establish inotify watch on {:?}: {}",
                    watch_dir,
                    e
                );
                return;
            }
        }

        for event in rx.into_iter().flatten() {
            let matches_policy = event.paths.iter().any(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|name| name == target_file_name || name == "..data")
                    .unwrap_or(false)
            });

            if matches_policy {
                if let Some(new_config) = load_safe(&policy_path) {
                    rcu.store(Arc::new(new_config));
                    tracing::info!("Policy Hot-Reloaded: Updated configuration constraints.");
                } else {
                    tracing::warn!(
                        "Corrupted policy update rejected. Retaining last valid configuration."
                    );
                }
            }
        }
    });
}
