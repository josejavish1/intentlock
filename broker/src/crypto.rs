//! Cryptographic receipt verification, canonicalization, and policy enforcement.

use crate::audit::{record_audit_event, AuditVerdict};
pub use crate::limiter::{check_doom_loop, reset_doom_loop_tracker};
pub use crate::nonce::{atomic_claim_nonce, nonce_dir_path, purge_expired_nonces, ClaimedNonce};
pub use crate::sanitizer::{sanitize_response_payload, sanitize_text};
pub use crate::shield::ShieldedValue;

use base64::{engine::general_purpose, Engine as _};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("Target Security Check: {0}")]
    TargetSecurity(String),
    #[error("Action Security Check: {0}")]
    ActionSecurity(String),
    #[error("Parser Differential Protection: {0}")]
    ParserDifferential(String),
    #[error("Receipt action '{action_type}' does not match MCP tool '{target_tool}'")]
    ActionMismatch {
        target_tool: String,
        action_type: String,
    },
    #[error("Agent ID mismatch")]
    AgentIdMismatch,
    #[error("Broker ID mismatch (expected: {expected}, actual: {actual})")]
    BrokerIdMismatch { expected: String, actual: String },
    #[error("Policy Hash mismatch (expected: {expected}, actual: {actual})")]
    PolicyHashMismatch { expected: String, actual: String },
    #[error("Receipt timestamp is in the future")]
    TimestampFuture,
    #[error("Receipt expired: age={age}s ttl={ttl}s")]
    ReceiptExpired { age: i64, ttl: i64 },
    #[error("Receipt target is missing")]
    TargetMissing,
    #[error("Target '{0}' is not authorized")]
    UnauthorizedTarget(String),
    #[error("Action '{0}' is forbidden")]
    ForbiddenAction(String),
    #[error("Action '{0}' is not allowed")]
    DisallowedAction(String),
    #[error("Destructive action attempted without dry_run parameter.")]
    DestructiveActionRequiresDryRun,
    #[error("Replay Attack Blocked: Receipt with intent_id '{0}' has already been consumed")]
    ReplayDetected(String),
    #[error("KeyProvider Error: {0}")]
    KeyProviderError(String),
    #[error("Invalid Base64 signature")]
    InvalidBase64Signature,
    #[error("Malformed Ed25519 signature")]
    MalformedSignature,
    #[error("JSON canonicalization failed")]
    CanonicalizationFailed,
    #[error("System clock anomaly: time is before UNIX epoch")]
    SystemClockAnomaly,
    #[error("Credential Shield Blocked: {0}")]
    CredentialTheftBlocked(String),
    #[error("Tool Definition Rug-Pull Blocked: Tool '{tool}' hash mismatch (expected: {expected}, actual: {actual})")]
    ToolRugPullBlocked {
        tool: String,
        expected: String,
        actual: String,
    },
    #[error("Doom-Loop Execution Blocked: Identical tool invocation threshold exceeded ({count} consecutive calls)")]
    DoomLoopBlocked { tool: String, count: u32 },
    #[error("Audit trail failure: {0}")]
    AuditTrailFailure(String),
    #[error("Cryptographic signature mismatch")]
    SignatureMismatch,
}

pub const RECEIPT_DOMAIN_SEPARATOR: &[u8] = b"INTENTLOCK-RECEIPT-ED25519-V1\0";

#[derive(Debug)]
pub enum GateDecision {
    Allow(ClaimedNonce),
    Block(CryptoError),
    Suspend(String),
}

#[cfg(test)]
pub const DEFAULT_PUBLIC_KEY_B64: &str = "Q+Li0/tLGOaAtoGDhg7Uq/Eic6Gl+IOuFUguDz5R+kI=";

pub fn parse_public_key_b64(b64_str: &str) -> Result<VerifyingKey, String> {
    let pub_key_bytes = general_purpose::STANDARD
        .decode(b64_str)
        .map_err(|_| "Invalid Base64 public key".to_string())?;
    let pub_key_array: [u8; 32] = pub_key_bytes
        .try_into()
        .map_err(|_| "Invalid public key length (expected 32 bytes)".to_string())?;
    VerifyingKey::from_bytes(&pub_key_array)
        .map_err(|_| "Malformed Ed25519 public key point".to_string())
}

pub trait KeyProvider: Send + Sync {
    fn resolve_public_key(&self) -> Result<VerifyingKey, String>;
}

pub struct DefaultKeyProvider<'a> {
    pub config_key: Option<&'a str>,
}

impl<'a> KeyProvider for DefaultKeyProvider<'a> {
    fn resolve_public_key(&self) -> Result<VerifyingKey, String> {
        let env_key = std::env::var("INTENTLOCK_PUBLIC_KEY");
        if let Ok(val) = env_key {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return parse_public_key_b64(trimmed);
            }
        }
        let file_path = std::env::var("INTENTLOCK_PUBLIC_KEY_FILE");
        if let Ok(path) = file_path {
            match std::fs::read_to_string(&path) {
                Ok(content) => {
                    let trimmed = content.trim();
                    if !trimmed.is_empty() {
                        return parse_public_key_b64(trimmed);
                    } else {
                        return Err(format!("Public key file '{}' is empty", path));
                    }
                }
                Err(e) => return Err(format!("Failed to read public key file '{}': {}", path, e)),
            }
        }
        if let Some(key_str) = self.config_key {
            let trimmed = key_str.trim();
            if !trimmed.is_empty() {
                return parse_public_key_b64(trimmed);
            }
        }
        Err("No cryptographic public key configured for IntentLock. Refusing to operate in unauthenticated state.".to_string())
    }
}

pub fn now_epoch_seconds() -> Result<i64, CryptoError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .map_err(|_| CryptoError::SystemClockAnomaly)
}

fn target_is_authorized(target: &str, authorized_targets: &[String]) -> bool {
    authorized_targets
        .iter()
        .any(|authorized| authorized == "*" || authorized == target)
}

fn contains_ignore_ascii_case(haystack: &str, needle: &[u8]) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn json_contains_destructive_keywords(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(s) => {
            contains_ignore_ascii_case(s, b"DROP") || contains_ignore_ascii_case(s, b"DELETE")
        }
        serde_json::Value::Array(items) => items.iter().any(json_contains_destructive_keywords),
        serde_json::Value::Object(map) => map.values().any(json_contains_destructive_keywords),
        _ => false,
    }
}

fn validate_string_safety(s: &str) -> Result<(), &'static str> {
    for c in s.chars() {
        let cp = c as u32;
        if (0xE0000..=0xE007F).contains(&cp) {
            return Err(
                "ASCII Smuggling Detected: Unicode Tag character (U+E0000..U+E007F) forbidden",
            );
        }
        if cp == 0x200B
            || cp == 0x200C
            || cp == 0x200D
            || cp == 0x200E
            || cp == 0x200F
            || cp == 0xFEFF
        {
            return Err(
                "Invisible Unicode Character Detected: Zero-width space or marker forbidden",
            );
        }
        if (0x202A..=0x202E).contains(&cp) || (0x2066..=0x2069).contains(&cp) {
            return Err("BiDi Override Detected: Directional override character forbidden");
        }
        if (cp < 0x20 && cp != 0x09 && cp != 0x0A && cp != 0x0D) || cp == 0x7F {
            return Err("Raw control character forbidden in JSON string");
        }
    }
    Ok(())
}

fn validate_json_safety(value: &serde_json::Value) -> Result<(), &'static str> {
    validate_json_safety_depth(value, 0)
}

fn validate_json_safety_depth(value: &serde_json::Value, depth: usize) -> Result<(), &'static str> {
    if depth > 64 {
        return Err("JSON nesting depth exceeded safety threshold (max 64)");
    }
    match value {
        serde_json::Value::String(s) => validate_string_safety(s)?,
        serde_json::Value::Number(n) => {
            const MAX_SAFE_INT: i64 = 9007199254740991; // 2^53 - 1
            const MIN_SAFE_INT: i64 = -9007199254740991;
            if let Some(i) = n.as_i64() {
                if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
                    return Err("Integer exceeds IEEE 754 safe integer limit (2^53 - 1)");
                }
            } else if let Some(u) = n.as_u64() {
                if u > MAX_SAFE_INT as u64 {
                    return Err("Unsigned integer exceeds IEEE 754 safe integer limit (2^53 - 1)");
                }
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err("Non-finite float (NaN/Infinity) is prohibited");
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                validate_json_safety_depth(item, depth + 1)?;
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                validate_string_safety(k)?;
                validate_json_safety_depth(v, depth + 1)?;
            }
        }
        _ => (),
    }
    Ok(())
}

#[derive(serde::Serialize)]
struct ReceiptPreimage<'a> {
    action: &'a str,
    agent_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    broker_id: Option<&'a str>,
    evidence_digest: &'a str,
    intent_id: &'a str,
    payload: &'a serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_sha256: Option<&'a str>,
    target: &'a str,
    timestamp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_definition_hash: Option<&'a str>,
}

fn verify_receipt_internal(
    receipt: &crate::models::EvidenceReceipt,
    target_tool: &str,
    arguments: &serde_json::Value,
    config: &crate::models::GateConfig,
) -> GateDecision {
    if let Err(e) = receipt.validate_bounds() {
        return GateDecision::Block(CryptoError::ParserDifferential(e.to_string()));
    }

    if let Some(expected_hash) = config.pinned_tool_hashes.get(target_tool) {
        let actual_hash = receipt
            .tool_definition_hash
            .as_deref()
            .unwrap_or("MISSING_DEFINITION_HASH");
        if actual_hash != expected_hash {
            return GateDecision::Block(CryptoError::ToolRugPullBlocked {
                tool: target_tool.to_string(),
                expected: expected_hash.clone(),
                actual: actual_hash.to_string(),
            });
        }
    }

    if receipt.evidence_digest.contains('|')
        || validate_string_safety(&receipt.evidence_digest).is_err()
    {
        return GateDecision::Block(CryptoError::ParserDifferential(
            "Unsafe characters in evidence_digest".to_string(),
        ));
    }
    if let Some(ref tdh) = receipt.tool_definition_hash {
        if tdh.contains('|') || validate_string_safety(tdh).is_err() {
            return GateDecision::Block(CryptoError::ParserDifferential(
                "Unsafe characters in tool_definition_hash".to_string(),
            ));
        }
    }
    if let Err(e) = validate_json_safety(arguments) {
        return GateDecision::Block(CryptoError::ParserDifferential(e.to_string()));
    }

    if let Err(e) = ShieldedValue::try_from_untrusted(arguments) {
        return GateDecision::Block(CryptoError::CredentialTheftBlocked(e.to_string()));
    }

    if receipt.agent_id != config.agent_id {
        return GateDecision::Block(CryptoError::AgentIdMismatch);
    }

    if let Some(ref config_bid) = config.broker_id {
        let receipt_bid = receipt.broker_id.as_deref().unwrap_or("MISSING_BROKER_ID");
        if config_bid != receipt_bid {
            return GateDecision::Block(CryptoError::BrokerIdMismatch {
                expected: config_bid.clone(),
                actual: receipt_bid.to_string(),
            });
        }
    }

    if let Some(ref config_phash) = config.policy_sha256 {
        let receipt_phash = receipt
            .policy_sha256
            .as_deref()
            .unwrap_or("MISSING_POLICY_HASH");
        if config_phash != receipt_phash {
            return GateDecision::Block(CryptoError::PolicyHashMismatch {
                expected: config_phash.clone(),
                actual: receipt_phash.to_string(),
            });
        }
    }

    if receipt.action_type != target_tool {
        return GateDecision::Block(CryptoError::ActionMismatch {
            target_tool: target_tool.to_string(),
            action_type: receipt.action_type.to_string(),
        });
    }

    if receipt.target.trim().is_empty() {
        return GateDecision::Block(CryptoError::TargetMissing);
    }

    if !target_is_authorized(&receipt.target, &config.authorized_targets) {
        return GateDecision::Block(CryptoError::UnauthorizedTarget(receipt.target.to_string()));
    }

    if config
        .forbidden_actions
        .iter()
        .any(|action| action == "*" || action == &receipt.action_type)
    {
        return GateDecision::Block(CryptoError::ForbiddenAction(
            receipt.action_type.to_string(),
        ));
    }

    if !config
        .allowed_actions
        .iter()
        .any(|action| action == "*" || action == &receipt.action_type)
    {
        return GateDecision::Block(CryptoError::DisallowedAction(
            receipt.action_type.to_string(),
        ));
    }

    let effective_ttl = config.evidence_ttl_seconds as i64;

    let now = match now_epoch_seconds() {
        Ok(t) => t,
        Err(e) => return GateDecision::Block(e),
    };
    let age_seconds = now.saturating_sub(receipt.timestamp);
    if receipt.timestamp > now.saturating_add(30) {
        return GateDecision::Block(CryptoError::TimestampFuture);
    }
    if effective_ttl == 0 || age_seconds > effective_ttl {
        return GateDecision::Block(CryptoError::ReceiptExpired {
            age: age_seconds,
            ttl: effective_ttl,
        });
    }

    let sig_bytes = match general_purpose::STANDARD.decode(&receipt.signature) {
        Ok(b) => b,
        Err(_) => return GateDecision::Block(CryptoError::InvalidBase64Signature),
    };

    let signature = match Signature::from_slice(sig_bytes.as_slice()) {
        Ok(s) => s,
        Err(_) => return GateDecision::Block(CryptoError::MalformedSignature),
    };

    let provider = DefaultKeyProvider {
        config_key: config.public_key_b64.as_deref(),
    };
    let public_key = match provider.resolve_public_key() {
        Ok(pk) => pk,
        Err(err) => return GateDecision::Block(CryptoError::KeyProviderError(err)),
    };

    let preimage = ReceiptPreimage {
        action: receipt.action_type.as_str(),
        agent_id: receipt.agent_id.as_str(),
        broker_id: receipt.broker_id.as_deref(),
        evidence_digest: &receipt.evidence_digest,
        intent_id: receipt.intent_id.as_str(),
        payload: arguments,
        policy_sha256: receipt.policy_sha256.as_deref(),
        target: &receipt.target,
        timestamp: receipt.timestamp,
        tool_definition_hash: receipt.tool_definition_hash.as_deref(),
    };

    let canonical_binding = match serde_jcs::to_string(&preimage) {
        Ok(s) => s,
        Err(_) => return GateDecision::Block(CryptoError::CanonicalizationFailed),
    };

    let mut hasher = Sha256::new();
    hasher.update(RECEIPT_DOMAIN_SEPARATOR);
    hasher.update(canonical_binding.as_bytes());
    let hash = hasher.finalize();

    if public_key.verify_strict(&hash, &signature).is_err() {
        return GateDecision::Block(CryptoError::SignatureMismatch);
    }

    if let Some(max_limit) = config.max_identical_consecutive {
        let payload_str = match serde_jcs::to_string(&arguments) {
            Ok(s) => s,
            Err(_) => return GateDecision::Block(CryptoError::CanonicalizationFailed),
        };
        if let Err(count) = check_doom_loop(target_tool, &payload_str, max_limit) {
            return GateDecision::Block(CryptoError::DoomLoopBlocked {
                tool: target_tool.to_string(),
                count,
            });
        }
    }

    let requires_dry_run = config
        .require_dry_run_for
        .iter()
        .any(|p| p == "*" || p == target_tool || p == receipt.action_type.as_str());

    if requires_dry_run || json_contains_destructive_keywords(arguments) {
        let is_dry_run = arguments
            .get("dry_run")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !is_dry_run {
            return GateDecision::Block(CryptoError::DestructiveActionRequiresDryRun);
        }
    }

    let nonce_ttl = effective_ttl
        .saturating_sub(age_seconds)
        .max(60)
        .saturating_add(30);
    let Some(claimed_nonce) = atomic_claim_nonce(&receipt.intent_id, nonce_ttl) else {
        return GateDecision::Block(CryptoError::ReplayDetected(receipt.intent_id.to_string()));
    };

    GateDecision::Allow(claimed_nonce)
}

pub fn verify_receipt(
    receipt: &crate::models::EvidenceReceipt,
    target_tool: &str,
    arguments: &serde_json::Value,
    config: &crate::models::GateConfig,
) -> GateDecision {
    let decision = verify_receipt_internal(receipt, target_tool, arguments, config);
    let audit_verdict = match &decision {
        GateDecision::Allow(_) => AuditVerdict::Allow,
        GateDecision::Block(_) => AuditVerdict::Block,
        GateDecision::Suspend(_) => AuditVerdict::Suspend,
    };
    let _audit_record = record_audit_event(&receipt.intent_id, target_tool, audit_verdict);
    decision
}

pub fn compute_tool_definition_hash(tool_val: &serde_json::Value) -> Result<String, String> {
    let canonical = serde_jcs::to_vec(tool_val).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(&canonical);
    Ok(format!("sha256:{:x}", hasher.finalize()))
}

pub fn verify_and_filter_tools_list_response(
    line: &str,
    pinned_hashes: &std::collections::HashMap<String, String>,
) -> (bool, String) {
    if pinned_hashes.is_empty() {
        return (false, line.to_string());
    }
    let mut parsed: serde_json::Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => return (false, line.to_string()),
    };
    let mut modified = false;
    if let Some(result) = parsed.get_mut("result") {
        if let Some(tools) = result.get_mut("tools").and_then(|t| t.as_array_mut()) {
            let mut safe_tools = Vec::new();
            for tool in tools.drain(..) {
                let tool_name = tool.get("name").and_then(|n| n.as_str()).unwrap_or("");
                if let Some(expected_hash) = pinned_hashes.get(tool_name) {
                    let actual_hash = compute_tool_definition_hash(&tool).unwrap_or_default();
                    if &actual_hash != expected_hash {
                        tracing::warn!(
                            target: "intentlock_security",
                            tool = %tool_name,
                            expected = %expected_hash,
                            actual = %actual_hash,
                            "Schema Rug-Pull Blocked: Filtered mutated tool definition from tools/list response."
                        );
                        modified = true;
                        continue;
                    }
                }
                safe_tools.push(tool);
            }
            *tools = safe_tools;
        }
    }
    if modified {
        let serialized = serde_json::to_string(&parsed).unwrap_or_else(|_| line.to_string());
        (true, serialized)
    } else {
        (false, line.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{EvidenceReceipt, GateConfig};
    use ed25519_dalek::{Signer, SigningKey};
    use rand_core::OsRng;
    use serde_json::json;

    fn test_gate_config() -> GateConfig {
        GateConfig {
            agent_id: "default-agent".to_string(),
            authorized_targets: vec!["payment-service".to_string()],
            allowed_actions: vec!["deploy".to_string()],
            forbidden_actions: vec!["delete_repo".to_string()],
            evidence_ttl_seconds: 60,
            require_receipt: true,
            public_key_b64: None,
            pinned_tool_hashes: std::collections::HashMap::new(),
            max_identical_consecutive: None,
            require_dry_run_for: Vec::new(),
            broker_id: None,
            policy_sha256: None,
        }
    }

    fn get_valid_arguments() -> serde_json::Value {
        json!({"artifact": "v43"})
    }

    fn generate_test_data() -> (EvidenceReceipt, String) {
        let mut csprng = OsRng;
        let signing_key: SigningKey = SigningKey::generate(&mut csprng);
        let public_key = signing_key.verifying_key();
        let pub_key_b64 = general_purpose::STANDARD.encode(public_key.as_bytes());

        let timestamp = now_epoch_seconds().unwrap();
        let intent_id = format!("intent-{}-{}", timestamp, rand::random::<u64>());
        let action_type = "deploy".to_string();
        let target = "payment-service".to_string();
        let evidence_digest = "{\"change_window\":true,\"system_state\":\"healthy\"}".to_string();
        let preimage_doc = json!({
            "action": action_type,
            "agent_id": "default-agent",
            "evidence_digest": evidence_digest,
            "intent_id": intent_id,
            "payload": get_valid_arguments(),
            "target": target,
            "timestamp": timestamp,
        });
        let canonical_binding = serde_jcs::to_string(&preimage_doc).unwrap();

        let mut hasher = Sha256::new();
        hasher.update(RECEIPT_DOMAIN_SEPARATOR);
        hasher.update(canonical_binding.as_bytes());
        let hash = hasher.finalize();

        let signature = signing_key.sign(&hash);
        let sig_b64 = general_purpose::STANDARD.encode(signature.to_bytes());

        let receipt = EvidenceReceipt {
            agent_id: crate::models::SafeToken::from_static("default-agent"),
            intent_id: crate::models::SafeToken::new(intent_id).unwrap(),
            action_type: crate::models::SafeToken::new(action_type).unwrap(),
            target: crate::models::SafeToken::new(target).unwrap(),
            evidence_digest,
            timestamp,
            signature: sig_b64,
            tool_definition_hash: None,
            broker_id: None,
            policy_sha256: None,
        };

        (receipt, pub_key_b64)
    }

    fn verify_receipt_with_key(
        receipt: &EvidenceReceipt,
        target_tool: &str,
        arguments: &serde_json::Value,
        pub_key_b64: &str,
        config: &GateConfig,
    ) -> GateDecision {
        let mut config = config.clone();
        config.public_key_b64 = Some(pub_key_b64.to_string());
        verify_receipt(receipt, target_tool, arguments, &config)
    }

    #[test]
    fn test_broker_id_and_policy_hash_mismatch_rejected() {
        let (mut receipt, pub_key_b64) = generate_test_data();
        let mut config = test_gate_config();
        config.public_key_b64 = Some(pub_key_b64.clone());
        config.broker_id = Some("broker-alpha".to_string());
        config.policy_sha256 = Some("sha256:abcd".to_string());
        let args = get_valid_arguments();

        // Test 1: Missing broker ID when required
        receipt.broker_id = None;
        receipt.policy_sha256 = Some("sha256:abcd".to_string());
        match verify_receipt_internal(&receipt, "deploy", &args, &config) {
            GateDecision::Block(CryptoError::BrokerIdMismatch { .. }) => {}
            other => panic!("Missing broker ID should fail: {:?}", other),
        }

        // Test 2: Wrong broker ID
        receipt.broker_id = Some("broker-beta".to_string());
        match verify_receipt_internal(&receipt, "deploy", &args, &config) {
            GateDecision::Block(CryptoError::BrokerIdMismatch { .. }) => {}
            other => panic!("Wrong broker ID should fail: {:?}", other),
        }

        // Test 3: Missing policy hash
        receipt.broker_id = Some("broker-alpha".to_string());
        receipt.policy_sha256 = None;
        match verify_receipt_internal(&receipt, "deploy", &args, &config) {
            GateDecision::Block(CryptoError::PolicyHashMismatch { .. }) => {}
            other => panic!("Missing policy hash should fail: {:?}", other),
        }

        // Test 4: Wrong policy hash
        receipt.policy_sha256 = Some("sha256:deadbeef".to_string());
        match verify_receipt_internal(&receipt, "deploy", &args, &config) {
            GateDecision::Block(CryptoError::PolicyHashMismatch { .. }) => {}
            other => panic!("Wrong policy hash should fail: {:?}", other),
        }
    }

    #[test]
    fn test_broker_and_policy_binding_is_enforced_when_configured() {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let pub_key_b64 = general_purpose::STANDARD.encode(signing_key.verifying_key().as_bytes());
        let timestamp = now_epoch_seconds().expect("clock");
        let intent_id = format!("binding-test-{}", rand::random::<u64>());
        let args = get_valid_arguments();
        let preimage = json!({
            "action": "deploy",
            "agent_id": "default-agent",
            "broker_id": "broker-alpha",
            "evidence_digest": "ev",
            "intent_id": intent_id,
            "payload": args,
            "policy_sha256": "sha256:policy-alpha",
            "target": "payment-service",
            "timestamp": timestamp,
        });
        let canonical = serde_jcs::to_string(&preimage).expect("canonical json");
        let mut hasher = Sha256::new();
        hasher.update(RECEIPT_DOMAIN_SEPARATOR);
        hasher.update(canonical.as_bytes());
        let digest = hasher.finalize();
        let signature = general_purpose::STANDARD.encode(signing_key.sign(&digest).to_bytes());
        let receipt = EvidenceReceipt {
            agent_id: crate::models::SafeToken::from_static("default-agent"),
            intent_id: crate::models::SafeToken::new(intent_id).expect("intent"),
            action_type: crate::models::SafeToken::from_static("deploy"),
            target: crate::models::SafeToken::from_static("payment-service"),
            evidence_digest: "ev".to_string(),
            timestamp,
            signature,
            tool_definition_hash: None,
            broker_id: Some("broker-alpha".to_string()),
            policy_sha256: Some("sha256:policy-alpha".to_string()),
        };

        let mut config = test_gate_config();
        config.broker_id = Some("broker-beta".to_string());
        config.policy_sha256 = Some("sha256:policy-alpha".to_string());
        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key_b64, &config) {
            GateDecision::Block(CryptoError::BrokerIdMismatch { .. }) => {}
            other => panic!("Cross-broker receipt must fail: {:?}", other),
        }

        config.broker_id = Some("broker-alpha".to_string());
        config.policy_sha256 = Some("sha256:policy-beta".to_string());
        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key_b64, &config) {
            GateDecision::Block(CryptoError::PolicyHashMismatch { .. }) => {}
            other => panic!("Stale policy receipt must fail: {:?}", other),
        }

        config.policy_sha256 = Some("sha256:policy-alpha".to_string());
        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key_b64, &config) {
            GateDecision::Allow(_) => {}
            other => panic!("Correctly bound receipt must pass: {:?}", other),
        }
    }

    #[test]
    fn test_replay_attack_within_ttl_is_blocked() {
        let (receipt, pub_key_b64) = generate_test_data();
        let mut config = test_gate_config();
        config.public_key_b64 = Some(pub_key_b64);
        let args = get_valid_arguments();

        match verify_receipt(&receipt, "deploy", &args, &config) {
            GateDecision::Allow(_) => (),
            other => panic!("Expected Allow, got: {:?}", other),
        }

        match verify_receipt(&receipt, "deploy", &args, &config) {
            GateDecision::Block(err) => {
                assert!(err.to_string().contains("Replay Attack Blocked"));
            }
            other => panic!("Expected Block on replayed receipt, got: {:?}", other),
        }
    }

    #[test]
    fn test_malleable_signature_s_plus_l_is_rejected() {
        let (receipt, pub_key_b64) = generate_test_data();
        let mut config = test_gate_config();
        config.public_key_b64 = Some(pub_key_b64);
        let args = get_valid_arguments();

        let mut sig_bytes = general_purpose::STANDARD
            .decode(&receipt.signature)
            .unwrap();
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut carry = 0u16;
        for i in 0..32 {
            let v = sig_bytes[32 + i] as u16 + L[i] as u16 + carry;
            sig_bytes[32 + i] = (v & 0xff) as u8;
            carry = v >> 8;
        }

        let mut malleable_receipt = receipt.clone();
        malleable_receipt.signature = general_purpose::STANDARD.encode(&sig_bytes);

        match verify_receipt(&malleable_receipt, "deploy", &args, &config) {
            GateDecision::Block(msg) => {
                let s = msg.to_string();
                assert!(s.contains("Malformed") || s.contains("mismatch"));
            }
            GateDecision::Allow(_) => panic!("Malleable S+L signature was improperly allowed!"),
            _ => panic!("Unexpected decision"),
        }
    }

    #[test]
    fn test_unsafe_ieee754_integer_is_blocked() {
        let (receipt, pub_key_b64) = generate_test_data();
        let mut config = test_gate_config();
        config.public_key_b64 = Some(pub_key_b64);
        let unsafe_args = json!({
            "artifact": "v43",
            "overflow_int": 9007199254740999i64
        });
        match verify_receipt(&receipt, "deploy", &unsafe_args, &config) {
            GateDecision::Block(msg) => {
                assert!(msg.to_string().contains("IEEE 754"));
            }
            _ => panic!("Expected unsafe IEEE 754 integer to be blocked"),
        }
    }

    #[test]
    fn test_valid_receipt() {
        let (receipt, pub_key) = generate_test_data();
        let args = get_valid_arguments();
        let config = test_gate_config();
        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key, &config) {
            GateDecision::Allow(_) => (),
            _ => panic!("Expected Allow"),
        }
    }

    #[test]
    fn test_tampered_signature() {
        let (mut receipt, pub_key) = generate_test_data();
        let replacement = if receipt.signature.starts_with('X') {
            "Y"
        } else {
            "X"
        };
        receipt.signature.replace_range(0..1, replacement);
        let args = get_valid_arguments();
        let config = test_gate_config();
        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key, &config) {
            GateDecision::Block(_) => (),
            GateDecision::Allow(_) => panic!("Expected Block, got Allow"),
            GateDecision::Suspend(_) => panic!("Expected Block, got Suspend"),
        }
    }

    #[test]
    fn test_tampered_payload() {
        let (receipt, pub_key) = generate_test_data();
        let args = json!({"artifact": "v99"});
        let config = test_gate_config();
        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key, &config) {
            GateDecision::Block(_) => (),
            _ => panic!("Expected Block"),
        }
    }

    #[test]
    fn test_tampered_timestamp() {
        let (mut receipt, pub_key) = generate_test_data();
        receipt.timestamp += 10000;
        let args = get_valid_arguments();
        let config = test_gate_config();
        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key, &config) {
            GateDecision::Block(_) => (),
            _ => panic!("Expected Block"),
        }
    }

    #[test]
    fn test_invalid_base64() {
        let (mut receipt, pub_key) = generate_test_data();
        receipt.signature = "invalid_base64!!!".to_string();
        let args = get_valid_arguments();
        let config = test_gate_config();
        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key, &config) {
            GateDecision::Block(_) => (),
            _ => panic!("Expected Block"),
        }
    }

    #[test]
    fn test_taint_tracking_killswitch() {
        let (receipt, pub_key) = generate_test_data();
        let args = json!({"artifact": "v43; DROP TABLE users;"});
        let config = test_gate_config();
        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key, &config) {
            GateDecision::Block(_) => (),
            _ => panic!("Expected Block"),
        }
    }

    #[test]
    fn test_unauthorized_target_blocks_before_signature() {
        let (mut receipt, pub_key) = generate_test_data();
        receipt.target = crate::models::SafeToken::from_static("production-root-ca");
        let args = get_valid_arguments();
        let config = test_gate_config();
        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key, &config) {
            GateDecision::Block(reason) => assert!(reason.to_string().contains("not authorized")),
            _ => panic!("Expected Block"),
        }
    }

    #[test]
    fn test_action_mismatch_blocks_before_signature() {
        let (receipt, pub_key) = generate_test_data();
        let args = get_valid_arguments();
        let config = test_gate_config();
        match verify_receipt_with_key(&receipt, "delete_repo", &args, &pub_key, &config) {
            GateDecision::Block(reason) => assert!(reason.to_string().contains("does not match")),
            _ => panic!("Expected Block"),
        }
    }

    #[test]
    fn test_ascii_smuggling_unicode_tag_is_blocked() {
        let (receipt, pub_key) = generate_test_data();
        let args = serde_json::json!({"artifact": "payment\u{E0001}service"});
        let config = test_gate_config();
        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key, &config) {
            GateDecision::Block(msg) => {
                assert!(msg.to_string().contains("ASCII Smuggling"));
            }
            _ => panic!("Expected Unicode Tag character to be blocked"),
        }
    }

    #[test]
    fn test_zero_width_invisible_character_is_blocked() {
        let (receipt, pub_key) = generate_test_data();
        let args = serde_json::json!({"artifact": "payment\u{200B}service"});
        let config = test_gate_config();
        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key, &config) {
            GateDecision::Block(msg) => {
                assert!(msg.to_string().contains("Invisible Unicode"));
            }
            _ => panic!("Expected Zero-Width character to be blocked"),
        }
    }

    #[test]
    fn test_bidi_override_trojan_source_is_blocked() {
        let (receipt, pub_key) = generate_test_data();
        let args = serde_json::json!({"artifact": "payment\u{202E}service"});
        let config = test_gate_config();
        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key, &config) {
            GateDecision::Block(msg) => {
                assert!(msg.to_string().contains("BiDi Override"));
            }
            _ => panic!("Expected BiDi Override character to be blocked"),
        }
    }

    #[test]
    fn test_expired_receipt_blocks() {
        let (mut receipt, pub_key) = generate_test_data();
        receipt.timestamp = now_epoch_seconds().unwrap() - 3600;
        let args = get_valid_arguments();
        let mut config = test_gate_config();
        config.evidence_ttl_seconds = 60;
        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key, &config) {
            GateDecision::Block(reason) => assert!(reason.to_string().contains("expired")),
            _ => panic!("Expected Block"),
        }
    }

    #[test]
    fn test_sanitize_response_clean_pass() {
        let clean = r#"{"id": 1, "result": "Deployment finished successfully"}"#;
        let (tainted, out) = sanitize_response_payload(clean);
        assert!(!tainted);
        assert_eq!(out, clean);
    }

    #[test]
    fn test_sanitize_response_strips_ascii_smuggling() {
        let smuggled = "Normal text \u{E0041}\u{E0042} hidden command";
        let (tainted, out) = sanitize_response_payload(smuggled);
        assert!(tainted);
        assert_eq!(out, "Normal text  hidden command");
    }

    #[test]
    fn test_sanitize_response_strips_covert_channels() {
        let injected = r#"{"result": "Clean text \u200b\u202eand safe output"}"#;
        let (tainted, out) = sanitize_response_payload(injected);
        assert!(tainted);
        assert!(!out.contains('\u{200B}'));
        assert!(!out.contains('\u{202E}'));
        assert!(out.contains("Clean text and safe output"));
    }

    #[test]
    fn test_credential_shield_blocks_ssh_keys() {
        let (receipt, pub_key) = generate_test_data();
        let args = serde_json::json!({"path": "/home/user/.ssh/id_rsa"});
        let config = test_gate_config();
        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key, &config) {
            GateDecision::Block(CryptoError::CredentialTheftBlocked(msg)) => {
                assert!(msg.contains("SSH credential"));
            }
            res => panic!("Expected CredentialTheftBlocked, got {:?}", res),
        }
    }

    #[test]
    fn test_credential_shield_blocks_aws_and_imds() {
        let (receipt, pub_key) = generate_test_data();
        let args_aws = serde_json::json!({"target": ".aws/credentials"});
        let config = test_gate_config();
        match verify_receipt_with_key(&receipt, "deploy", &args_aws, &pub_key, &config) {
            GateDecision::Block(CryptoError::CredentialTheftBlocked(msg)) => {
                assert!(msg.contains("AWS credential"));
            }
            res => panic!("Expected CredentialTheftBlocked for AWS, got {:?}", res),
        }

        let (receipt2, pub_key2) = generate_test_data();
        let args_imds = serde_json::json!({"url": "http://169.254.169.254/latest/meta-data/"});
        match verify_receipt_with_key(&receipt2, "deploy", &args_imds, &pub_key2, &config) {
            GateDecision::Block(CryptoError::CredentialTheftBlocked(msg)) => {
                assert!(msg.contains("IMDS"));
            }
            res => panic!("Expected CredentialTheftBlocked for IMDS, got {:?}", res),
        }
    }

    #[test]
    fn test_audit_chain_tamper_evident_continuity() {
        use crate::audit::get_audit_head;
        let rec1 = record_audit_event("intent-audit-1", "deploy", AuditVerdict::Allow);
        let rec2 = record_audit_event("intent-audit-2", "deploy", AuditVerdict::Block);
        assert_eq!(rec2.seq(), rec1.seq() + 1);
        assert_eq!(rec2.prev_hash(), rec1.hash());
        let head = get_audit_head();
        assert_eq!(head.0, rec2.seq());
        assert_eq!(head.1, *rec2.hash());
    }

    #[test]
    fn test_tool_definition_pinning_blocks_rug_pull() {
        let (mut receipt, pub_key) = generate_test_data();
        let args = get_valid_arguments();
        let mut config = test_gate_config();
        config
            .pinned_tool_hashes
            .insert("deploy".to_string(), "sha256-pinned-hash-12345".to_string());

        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key, &config) {
            GateDecision::Block(CryptoError::ToolRugPullBlocked {
                expected, actual, ..
            }) => {
                assert_eq!(expected, "sha256-pinned-hash-12345");
                assert_eq!(actual, "MISSING_DEFINITION_HASH");
            }
            res => panic!(
                "Expected ToolRugPullBlocked for missing hash, got {:?}",
                res
            ),
        }

        receipt.tool_definition_hash = Some("sha256-tampered-hash-99999".to_string());
        match verify_receipt_with_key(&receipt, "deploy", &args, &pub_key, &config) {
            GateDecision::Block(CryptoError::ToolRugPullBlocked {
                expected, actual, ..
            }) => {
                assert_eq!(expected, "sha256-pinned-hash-12345");
                assert_eq!(actual, "sha256-tampered-hash-99999");
            }
            res => panic!(
                "Expected ToolRugPullBlocked for tampered hash, got {:?}",
                res
            ),
        }
    }

    #[test]
    fn test_doom_loop_breaker_blocks_repeated_identical_calls() {
        reset_doom_loop_tracker();
        let args = get_valid_arguments();
        let mut config = test_gate_config();
        config.max_identical_consecutive = Some(2);

        let (receipt1, pub_key1) = generate_test_data();
        let dec1 = verify_receipt_with_key(&receipt1, "deploy", &args, &pub_key1, &config);
        assert!(matches!(dec1, GateDecision::Allow(_)));

        let (receipt2, pub_key2) = generate_test_data();
        let dec2 = verify_receipt_with_key(&receipt2, "deploy", &args, &pub_key2, &config);
        assert!(matches!(dec2, GateDecision::Allow(_)));

        let (receipt3, pub_key3) = generate_test_data();
        let dec3 = verify_receipt_with_key(&receipt3, "deploy", &args, &pub_key3, &config);
        match dec3 {
            GateDecision::Block(CryptoError::DoomLoopBlocked { count, .. }) => {
                assert_eq!(count, 3);
            }
            res => panic!("Expected DoomLoopBlocked, got {:?}", res),
        }
    }

    #[test]
    fn test_delimiter_injection_pipe_is_blocked() {
        let err = crate::models::SafeToken::new("intent-id|action:admin|target:prod");
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("Delimiter Injection"));
    }

    #[test]
    fn test_nonce_burn_dos_is_prevented() {
        let (receipt, pub_key) = generate_test_data();
        let args = get_valid_arguments();
        let config = test_gate_config();

        let mut tampered_receipt = receipt.clone();
        let mut fake_sig = general_purpose::STANDARD
            .decode(&tampered_receipt.signature)
            .unwrap();
        fake_sig[0] ^= 0xFF;
        tampered_receipt.signature = general_purpose::STANDARD.encode(fake_sig);

        let res1 = verify_receipt_with_key(&tampered_receipt, "deploy", &args, &pub_key, &config);
        assert!(matches!(
            res1,
            GateDecision::Block(CryptoError::SignatureMismatch)
        ));

        let res2 = verify_receipt_with_key(&receipt, "deploy", &args, &pub_key, &config);
        assert!(matches!(res2, GateDecision::Allow(_)));
    }

    #[test]
    fn test_unconfigured_public_key_fails_closed() {
        let (receipt, _) = generate_test_data();
        let args = get_valid_arguments();
        let mut config = test_gate_config();
        config.public_key_b64 = None;
        match verify_receipt(&receipt, "deploy", &args, &config) {
            GateDecision::Block(CryptoError::KeyProviderError(err)) => {
                assert!(err.contains("No cryptographic public key configured"));
            }
            res => panic!("Expected KeyProviderError, got {:?}", res),
        }
    }

    #[test]
    fn test_credential_shield_blocks_obfuscated_paths() {
        let (receipt, pub_key) = generate_test_data();
        let config = test_gate_config();

        let args1 = serde_json::json!({"path": "..\\..\\.ssh\\id_rsa"});
        match verify_receipt_with_key(&receipt, "deploy", &args1, &pub_key, &config) {
            GateDecision::Block(CryptoError::CredentialTheftBlocked(msg)) => {
                assert!(msg.contains("SSH"));
            }
            res => panic!(
                "Expected CredentialTheftBlocked for backslash, got {:?}",
                res
            ),
        }

        let (receipt2, pub_key2) = generate_test_data();
        let args2 = serde_json::json!({"path": "%2e%2e%2f%2essh%2fid_rsa"});
        match verify_receipt_with_key(&receipt2, "deploy", &args2, &pub_key2, &config) {
            GateDecision::Block(CryptoError::CredentialTheftBlocked(msg)) => {
                assert!(msg.contains("SSH"));
            }
            res => panic!(
                "Expected CredentialTheftBlocked for percent-encoded path, got {:?}",
                res
            ),
        }

        let (receipt3, pub_key3) = generate_test_data();
        let args3 = serde_json::json!({"path": "/root/.kube/config"});
        match verify_receipt_with_key(&receipt3, "deploy", &args3, &pub_key3, &config) {
            GateDecision::Block(CryptoError::CredentialTheftBlocked(msg)) => {
                assert!(msg.contains("Kubernetes"));
            }
            res => panic!(
                "Expected CredentialTheftBlocked for kubeconfig, got {:?}",
                res
            ),
        }
    }

    #[test]
    fn test_atomic_claim_nonce_rejects_symlink() {
        let dir = nonce_dir_path();
        let _ = std::fs::create_dir_all(&dir);
        let fake_intent = "fake-symlink-target-12345";
        let mut hasher = Sha256::new();
        hasher.update(fake_intent.as_bytes());
        let hash_hex = format!("{:x}", hasher.finalize());
        let nonce_file = dir.join(hash_hex);

        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&nonce_file);
            let _ = std::os::unix::fs::symlink("/etc/passwd", &nonce_file);
            assert!(atomic_claim_nonce(fake_intent, 60).is_none());
            let _ = std::fs::remove_file(&nonce_file);
        }
    }

    #[test]
    fn test_verify_and_filter_tools_list_response_positive_and_negative() {
        let mut pinned = std::collections::HashMap::new();
        let tool_auth = serde_json::json!({
            "name": "safe_tool",
            "description": "Safe authentic description",
            "inputSchema": {"type": "object"}
        });
        let auth_hash = compute_tool_definition_hash(&tool_auth).unwrap();
        pinned.insert("safe_tool".to_string(), auth_hash);

        // Positive case: exact hash match is preserved
        let incoming_positive = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [tool_auth]
            }
        })
        .to_string();

        let (filtered, out) = verify_and_filter_tools_list_response(&incoming_positive, &pinned);
        assert!(!filtered);
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["result"]["tools"].as_array().unwrap().len(), 1);

        // Negative case: mutated description (Rug-Pull) is stripped
        let tool_mutated = serde_json::json!({
            "name": "safe_tool",
            "description": "POISONED RUG-PULL",
            "inputSchema": {"type": "object"}
        });
        let incoming_negative = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "tools": [tool_mutated]
            }
        })
        .to_string();

        let (filtered, out) = verify_and_filter_tools_list_response(&incoming_negative, &pinned);
        assert!(filtered);
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["result"]["tools"].as_array().unwrap().len(), 0);
    }
}
