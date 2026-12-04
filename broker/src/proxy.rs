use arc_swap::ArcSwap;
use futures_util::StreamExt;
use mcp_stdio_broker::{crypto, models};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::process::Child;
use tokio_util::codec::{FramedRead, LinesCodec};

const MAX_INCOMING_FRAME_BYTES: usize = 1024 * 128; // 128 KB frame limit on stdin
const MAX_OUTGOING_FRAME_BYTES: usize = 1024 * 1024 * 16; // 16 MB frame limit on child output

#[cfg(unix)]
fn kill_pgid(pgid: Option<u32>, sig: libc::c_int) {
    if let Some(pid) = pgid {
        // SAFETY: Child calls setsid() in pre_exec hook, becoming the leader of its own process group.
        unsafe {
            let _ = libc::kill(-(pid as libc::pid_t), sig);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum GateVerdict {
    Forward {
        payload: String,
        is_notification: bool,
    },
    Reject(String),
}

fn is_safe_discovery_method(method: &str) -> bool {
    matches!(
        method,
        "initialize"
            | "notifications/initialized"
            | "notifications/cancelled"
            | "notifications/progress"
            | "ping"
            | "tools/list"
            | "resources/list"
            | "resources/templates/list"
            | "prompts/list"
    )
}

fn evaluate_line(line: &str, config: &models::GateConfig) -> GateVerdict {
    if let Ok(fast) = serde_json::from_str::<models::FastPathRequest<'_>>(line) {
        let is_notification = fast
            .id
            .map(|raw| raw.get().trim() == "null")
            .unwrap_or(true);

        if is_safe_discovery_method(&fast.method) {
            return GateVerdict::Forward {
                payload: line.to_string(),
                is_notification,
            };
        }
        if fast.method != "tools/call" {
            let id_val = fast
                .id
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw.get()).ok())
                .unwrap_or(serde_json::Value::Null);
            let err = models::JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id: id_val,
                error: models::JsonRpcError::new(
                    -32000,
                    format!(
                        "IntentLock Blocked: Method '{}' requires execution receipt authorization",
                        fast.method
                    ),
                ),
            };
            return GateVerdict::Reject(
                serde_json::to_string(&err).unwrap_or_else(|_| {
                    "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"Method requires authorization\"}}".to_string()
                }),
            );
        }
    }

    let req: models::JsonRpcRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => {
            let err = models::JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id: serde_json::Value::Null,
                error: models::JsonRpcError::new(-32700, format!("Parse error: {}", e)),
            };
            return GateVerdict::Reject(
                serde_json::to_string(&err).unwrap_or_else(|_| {
                    "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}".to_string()
                }),
            );
        }
    };

    let is_notification = req.id.is_null();

    if req.method != "tools/call" {
        if is_safe_discovery_method(&req.method) {
            return GateVerdict::Forward {
                payload: line.to_string(),
                is_notification,
            };
        }
        let err = models::JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            id: req.id,
            error: models::JsonRpcError::new(
                -32000,
                format!(
                    "IntentLock Blocked: Method '{}' requires execution receipt authorization",
                    req.method
                ),
            ),
        };
        return GateVerdict::Reject(
            serde_json::to_string(&err).unwrap_or_else(|_| {
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"Method requires authorization\"}}".to_string()
            }),
        );
    }

    let Some(params) = &req.params else {
        let err = models::JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            id: req.id,
            error: models::JsonRpcError::new(-32602, "Invalid params: params object required"),
        };
        return GateVerdict::Reject(
            serde_json::to_string(&err).unwrap_or_else(|_| {
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32602,\"message\":\"Invalid params\"}}".to_string()
            }),
        );
    };

    let receipt = match params.get_receipt() {
        Ok(Some(r)) => r,
        Ok(None) => {
            if !config.require_receipt {
                // Enforce safety checks, forbidden/allowed action policies, and credential shield even without receipt
                if config
                    .forbidden_actions
                    .iter()
                    .any(|action| action == "*" || action == &params.name)
                {
                    let err = models::JsonRpcResponse {
                        jsonrpc: "2.0".to_string(),
                        id: req.id,
                        error: models::JsonRpcError::new(
                            -32000,
                            format!("IntentLock Blocked: Forbidden action '{}'", params.name),
                        ),
                    };
                    return GateVerdict::Reject(serde_json::to_string(&err).unwrap_or_default());
                }
                // Fail closed on empty allowed_actions
                if !config
                    .allowed_actions
                    .iter()
                    .any(|action| action == "*" || action == &params.name)
                {
                    let err = models::JsonRpcResponse {
                        jsonrpc: "2.0".to_string(),
                        id: req.id,
                        error: models::JsonRpcError::new(
                            -32000,
                            format!("IntentLock Blocked: Disallowed action '{}'", params.name),
                        ),
                    };
                    return GateVerdict::Reject(serde_json::to_string(&err).unwrap_or_default());
                }
                if crypto::ShieldedValue::try_from_untrusted(&params.arguments).is_err() {
                    let err = models::JsonRpcResponse {
                        jsonrpc: "2.0".to_string(),
                        id: req.id,
                        error: models::JsonRpcError::new(
                            -32000,
                            "IntentLock Blocked: Credential theft detected by shield",
                        ),
                    };
                    return GateVerdict::Reject(serde_json::to_string(&err).unwrap_or_default());
                }
                let _ = mcp_stdio_broker::audit::record_audit_event(
                    "no-receipt",
                    &params.name,
                    mcp_stdio_broker::audit::AuditVerdict::Allow,
                );
                let clean_req = serde_json::json!({
                    "jsonrpc": req.jsonrpc,
                    "id": req.id,
                    "method": req.method,
                    "params": {
                        "name": params.name,
                        "arguments": params.arguments,
                    }
                });
                let forward_line =
                    serde_jcs::to_string(&clean_req).unwrap_or_else(|_| line.to_string());
                return GateVerdict::Forward {
                    payload: forward_line,
                    is_notification,
                };
            }
            let err = models::JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id: req.id,
                error: models::JsonRpcError::new(
                    -32000,
                    "IntentLock Blocked: Missing _receipt in params",
                ),
            };
            return GateVerdict::Reject(
                serde_json::to_string(&err).unwrap_or_else(|_| {
                    "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"Missing _receipt\"}}".to_string()
                }),
            );
        }
        Err(err_msg) => {
            let err = models::JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id: req.id,
                error: models::JsonRpcError::new(
                    -32602,
                    format!("IntentLock Blocked: {}", err_msg),
                ),
            };
            return GateVerdict::Reject(
                serde_json::to_string(&err).unwrap_or_else(|_| {
                    "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32602,\"message\":\"Ambiguous envelope\"}}".to_string()
                }),
            );
        }
    };

    match crypto::verify_receipt(receipt, &params.name, &params.arguments, config) {
        crypto::GateDecision::Allow(_) => {
            let mut clean_params = serde_json::Map::new();
            clean_params.insert(
                "name".to_string(),
                serde_json::Value::String(params.name.clone()),
            );
            clean_params.insert("arguments".to_string(), params.arguments.clone());
            let clean_req = if is_notification {
                serde_json::json!({
                    "jsonrpc": req.jsonrpc,
                    "method": req.method,
                    "params": clean_params
                })
            } else {
                serde_json::json!({
                    "jsonrpc": req.jsonrpc,
                    "id": req.id,
                    "method": req.method,
                    "params": clean_params
                })
            };
            let forward_line = match serde_jcs::to_string(&clean_req) {
                Ok(s) => s,
                Err(e) => {
                    let err = models::JsonRpcResponse {
                        jsonrpc: "2.0".to_string(),
                        id: req.id,
                        error: models::JsonRpcError::new(
                            -32603,
                            format!(
                                "Internal serialization failure during parameter sanitization: {}",
                                e
                            ),
                        ),
                    };
                    return GateVerdict::Reject(
                        serde_json::to_string(&err).unwrap_or_else(|_| {
                            "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Serialization error\"}}".to_string()
                        }),
                    );
                }
            };
            GateVerdict::Forward {
                payload: forward_line,
                is_notification,
            }
        }
        crypto::GateDecision::Block(err) => {
            tracing::warn!(intent_id = %receipt.intent_id, "Verification BLOCKED: {}", err);
            let err_res = models::JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id: req.id,
                error: models::JsonRpcError::new(-32000, format!("IntentLock Blocked: {}", err)),
            };
            GateVerdict::Reject(
                serde_json::to_string(&err_res).unwrap_or_else(|_| {
                    "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"Verification BLOCKED\"}}".to_string()
                }),
            )
        }
        crypto::GateDecision::Suspend(reason) => {
            let err_res = models::JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id: req.id,
                error: models::JsonRpcError::new(
                    -32001,
                    format!("IntentLock Suspended: {}", reason),
                ),
            };
            GateVerdict::Reject(
                serde_json::to_string(&err_res).unwrap_or_else(|_| {
                    "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32001,\"message\":\"IntentLock Suspended\"}}".to_string()
                }),
            )
        }
    }
}

fn decrement_in_flight(counter: &std::sync::atomic::AtomicUsize) {
    let mut current = counter.load(std::sync::atomic::Ordering::SeqCst);
    loop {
        let new_val = current.saturating_sub(1);
        match counter.compare_exchange_weak(
            current,
            new_val,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        ) {
            Ok(_) => break,
            Err(actual) => current = actual,
        }
    }
}

pub async fn run(mut child: Child, rcu: Arc<ArcSwap<models::GateConfig>>) -> i32 {
    let child_pid = child.id();
    let mut child_in = child.stdin.take().expect("Child stdin missing");
    let child_out = child.stdout.take().expect("Child stdout missing");
    let child_err = child.stderr.take().expect("Child stderr missing");

    let _err_task = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut child_err = child_err;
        let mut buf = [0u8; 8192];
        while let Ok(n) = child_err.read(&mut buf).await {
            if n == 0 {
                break;
            }
            let chunk = String::from_utf8_lossy(&buf[..n]);
            tracing::debug!(target: "child_stderr", "{}", chunk);
        }
    });

    let (stdout_tx, mut stdout_rx) = tokio::sync::mpsc::channel::<String>(256);

    let writer_task = tokio::spawn(async move {
        let mut host_out = tokio::io::stdout();
        while let Some(msg) = stdout_rx.recv().await {
            let mut bytes = msg.into_bytes();
            bytes.push(b'\n');
            if host_out.write_all(&bytes).await.is_err() || host_out.flush().await.is_err() {
                break;
            }
        }
    });

    let (child_in_tx, mut child_in_rx) = tokio::sync::mpsc::channel::<String>(256);

    let in_task = tokio::spawn(async move {
        while let Some(payload) = child_in_rx.recv().await {
            let mut bytes = payload.into_bytes();
            bytes.push(b'\n');
            if child_in.write_all(&bytes).await.is_err() || child_in.flush().await.is_err() {
                break;
            }
        }
    });

    let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let in_flight_out = in_flight.clone();
    let in_flight_notify = Arc::new(tokio::sync::Notify::new());
    let in_flight_notify_out = in_flight_notify.clone();

    let tool_timeout = std::env::var("INTENTLOCK_TOOL_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(tokio::time::Duration::from_secs)
        .unwrap_or(tokio::time::Duration::from_secs(60));

    let stdout_tx_out = stdout_tx.clone();
    let rcu_out = rcu.clone();
    let (out_done_tx, mut out_done_rx) = tokio::sync::oneshot::channel::<()>();

    let mut out_task = tokio::spawn(async move {
        let codec = LinesCodec::new_with_max_length(MAX_OUTGOING_FRAME_BYTES);
        let mut framed = FramedRead::new(child_out, codec);

        loop {
            let next_item = if in_flight_out.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                match tokio::time::timeout(tool_timeout, framed.next()).await {
                    Ok(item) => item,
                    Err(_) => {
                        tracing::warn!(
                            "Tool execution timeout ({:?}) exceeded while waiting for output.",
                            tool_timeout
                        );
                        let err = models::JsonRpcResponse {
                            jsonrpc: "2.0".to_string(),
                            id: serde_json::Value::Null,
                            error: models::JsonRpcError::new(
                                -32000,
                                "Tool execution timed out".to_string(),
                            ),
                        };
                        if let Ok(s) = serde_json::to_string(&err) {
                            let _ = tokio::time::timeout(
                                tokio::time::Duration::from_secs(5),
                                stdout_tx_out.send(s),
                            )
                            .await;
                        }
                        decrement_in_flight(&in_flight_out);
                        continue;
                    }
                }
            } else {
                tokio::select! {
                    item = framed.next() => item,
                    _ = in_flight_notify_out.notified() => {
                        continue;
                    }
                }
            };

            match next_item {
                Some(Ok(line)) => {
                    let is_response = serde_json::from_str::<serde_json::Value>(&line)
                        .ok()
                        .map(|v| {
                            (v.get("result").is_some() || v.get("error").is_some())
                                && v.get("method").is_none()
                                && v.get("id").map(|id| !id.is_null()).unwrap_or(false)
                        })
                        .unwrap_or(false);

                    if is_response {
                        decrement_in_flight(&in_flight_out);
                    }

                    let (tainted, sanitized) = crypto::sanitize_response_payload(&line);
                    if tainted {
                        tracing::warn!("Response payload sanitized: stripped prohibited Unicode or injection markers.");
                    }
                    let current_config = rcu_out.load();
                    let (filtered, final_output) = crypto::verify_and_filter_tools_list_response(
                        &sanitized,
                        &current_config.pinned_tool_hashes,
                    );
                    if filtered {
                        tracing::warn!("Tools list response filtered: stripped unpinned or mutated tool definitions.");
                    }
                    if stdout_tx_out.send(final_output).await.is_err() {
                        break;
                    }
                }
                Some(Err(e)) => {
                    tracing::error!("Error reading child output frame: {}", e);
                    break;
                }
                None => break,
            }
        }
        let _ = out_done_tx.send(());
    });

    let codec = LinesCodec::new_with_max_length(MAX_INCOMING_FRAME_BYTES);
    let mut framed_in = FramedRead::new(tokio::io::stdin(), codec);

    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    #[cfg(unix)]
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();
    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();

    let mut signal_exit_code = None;

    loop {
        tokio::select! {
            biased;

            _ = &mut out_done_rx => {
                tracing::debug!("Child stdout completed; draining remaining state.");
                break;
            }

            _ = async {
                if let Some(ref mut sig) = sigterm {
                    sig.recv().await;
                } else {
                    futures_util::future::pending::<()>().await;
                }
            } => {
                tracing::warn!("SIGTERM received: Draining and terminating child process group.");
                signal_exit_code = Some(128 + libc::SIGTERM);
                break;
            }

            _ = async {
                if let Some(ref mut sig) = sigint {
                    sig.recv().await;
                } else {
                    futures_util::future::pending::<()>().await;
                }
            } => {
                tracing::warn!("SIGINT received: Draining and terminating child process group.");
                signal_exit_code = Some(128 + libc::SIGINT);
                break;
            }

            _ = async {
                if let Some(ref mut sig) = sighup {
                    sig.recv().await;
                } else {
                    futures_util::future::pending::<()>().await;
                }
            } => {
                tracing::warn!("SIGHUP received: Draining and terminating child process group.");
                signal_exit_code = Some(128 + libc::SIGHUP);
                break;
            }

            child_exit = child.wait() => {
                #[cfg(unix)]
                kill_pgid(child_pid, libc::SIGTERM);
                match child_exit {
                    Ok(status) => {
                        let _ = tokio::time::timeout(tokio::time::Duration::from_millis(100), &mut out_task).await;
                        out_task.abort();
                        drop(child_in_tx);
                        drop(stdout_tx);
                        let _ = tokio::time::timeout(tokio::time::Duration::from_millis(500), writer_task).await;
                        let _ = tokio::time::timeout(tokio::time::Duration::from_millis(500), in_task).await;
                        return status.code().unwrap_or(0);
                    }
                    Err(e) => {
                        tracing::error!("Error waiting on child process: {}", e);
                        out_task.abort();
                        drop(child_in_tx);
                        drop(stdout_tx);
                        let _ = tokio::time::timeout(tokio::time::Duration::from_millis(500), writer_task).await;
                        let _ = tokio::time::timeout(tokio::time::Duration::from_millis(500), in_task).await;
                        return 1;
                    }
                }
            }

            res = framed_in.next() => {
                match res {
                    Some(Ok(line)) => {
                        match evaluate_line(&line, &rcu.load()) {
                            GateVerdict::Forward { payload, is_notification } => {
                                if !is_notification {
                                    in_flight.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                    in_flight_notify.notify_one();
                                }
                                let send_timeout = tokio::time::Duration::from_secs(5);
                                if !matches!(tokio::time::timeout(send_timeout, child_in_tx.send(payload)).await, Ok(Ok(()))) {
                                    tracing::error!("Child stdin pipe closed or saturated; terminating session.");
                                    break;
                                }
                            }
                            GateVerdict::Reject(err_json) => {
                                let send_timeout = tokio::time::Duration::from_secs(5);
                                if !matches!(tokio::time::timeout(send_timeout, stdout_tx.send(err_json)).await, Ok(Ok(()))) {
                                    tracing::error!("Host stdout closed or saturated; terminating session.");
                                    break;
                                }
                            }
                        }
                    }
                    Some(Err(e)) => {
                        let err = models::JsonRpcResponse {
                            jsonrpc: "2.0".to_string(),
                            id: serde_json::Value::Null,
                            error: models::JsonRpcError::new(-32700, format!("Parse Error: {}", e)),
                        };
                        if let Ok(s) = serde_json::to_string(&err) {
                            let _ = tokio::time::timeout(tokio::time::Duration::from_secs(5), stdout_tx.send(s)).await;
                        }
                        break;
                    }
                    None => {
                        break;
                    }
                }
            }
        }
    }

    drop(child_in_tx);

    if let Some(sig_code) = signal_exit_code {
        #[cfg(unix)]
        kill_pgid(child_pid, libc::SIGTERM);

        let grace_period = tokio::time::Duration::from_millis(500);
        if tokio::time::timeout(grace_period, child.wait())
            .await
            .is_err()
        {
            #[cfg(unix)]
            kill_pgid(child_pid, libc::SIGKILL);
            let _ = child.wait().await;
        }
        out_task.abort();
        drop(stdout_tx);
        let _ = tokio::time::timeout(tokio::time::Duration::from_millis(500), writer_task).await;
        let _ = tokio::time::timeout(tokio::time::Duration::from_millis(500), in_task).await;
        return sig_code;
    }

    let grace_period = tokio::time::Duration::from_secs(2);
    let status = match tokio::time::timeout(grace_period, child.wait()).await {
        Ok(res) => res,
        Err(_) => {
            #[cfg(unix)]
            kill_pgid(child_pid, libc::SIGKILL);
            child.wait().await
        }
    };

    let _ = tokio::time::timeout(tokio::time::Duration::from_millis(100), &mut out_task).await;
    out_task.abort();
    drop(stdout_tx);
    let _ = tokio::time::timeout(tokio::time::Duration::from_millis(500), writer_task).await;
    let _ = tokio::time::timeout(tokio::time::Duration::from_millis(500), in_task).await;

    match status {
        Ok(s) => {
            if let Some(code) = s.code() {
                code
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    if let Some(signal) = s.signal() {
                        return 128 + signal;
                    }
                }
                1
            }
        }
        Err(e) => {
            tracing::error!("Error waiting for child process: {}", e);
            1
        }
    }
}
