mod policy;
mod proxy;
mod sandbox;

use arc_swap::ArcSwap;
use mcp_stdio_broker::crypto;
use std::env;
use std::sync::Arc;

#[tokio::main]
async fn main() {
    #[cfg(unix)]
    // SAFETY: Disable core dumps and unauthorized ptrace attachment on the broker process itself.
    unsafe {
        const PR_SET_DUMPABLE: libc::c_int = 4;
        libc::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    }

    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::stderr)
        .init();

    tracing::info!("Initializing IntentLock Stdio Broker");

    let raw_args: Vec<String> = env::args().collect();
    if raw_args.len() < 2 {
        tracing::error!(
            "Usage: mcp_stdio_broker [--policy <path>] [--] <target_command> [args...]"
        );
        std::process::exit(1);
    }

    let mut custom_policy_path: Option<String> = None;
    let mut cmd_idx = 1;

    while cmd_idx < raw_args.len() {
        if raw_args[cmd_idx] == "--policy" || raw_args[cmd_idx] == "-p" {
            if cmd_idx + 1 < raw_args.len() {
                custom_policy_path = Some(raw_args[cmd_idx + 1].clone());
                cmd_idx += 2;
            } else {
                tracing::error!("Error: --policy requires a path argument");
                std::process::exit(1);
            }
        } else if raw_args[cmd_idx] == "--" {
            cmd_idx += 1;
            break;
        } else {
            break;
        }
    }

    if cmd_idx >= raw_args.len() {
        tracing::error!(
            "Usage: mcp_stdio_broker [--policy <path>] [--] <target_command> [args...]"
        );
        std::process::exit(1);
    }

    let policy_path = custom_policy_path
        .or_else(|| env::var("INTENTLOCK_POLICY_PATH").ok())
        .unwrap_or_else(|| {
            if std::path::Path::new("./policy.json").exists() {
                "./policy.json".to_string()
            } else {
                "./out/policy.json".to_string()
            }
        });

    let initial_config = policy::load_fail_closed(&policy_path);
    let rcu = Arc::new(ArcSwap::from_pointee(initial_config));

    let mut secure_cmd = sandbox::SecureCommand::new(&raw_args[cmd_idx]);
    secure_cmd.args(&raw_args[cmd_idx + 1..]);

    let contained_cmd = match secure_cmd.apply_containment() {
        Ok(cmd) => cmd,
        Err(e) => {
            tracing::error!("Fatal: Kernel containment failed to apply: {}", e);
            std::process::exit(1);
        }
    };

    let child = match contained_cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("Failed to spawn sandboxed process: {}", e);
            std::process::exit(1);
        }
    };

    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(60));
        loop {
            interval.tick().await;
            tokio::task::spawn_blocking(crypto::purge_expired_nonces)
                .await
                .ok();
        }
    });

    policy::spawn_watcher(policy_path, rcu.clone());

    let code = proxy::run(child, rcu).await;
    std::process::exit(code);
}
