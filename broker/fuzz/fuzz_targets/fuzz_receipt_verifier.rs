#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use base64::{engine::general_purpose, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use libfuzzer_sys::fuzz_target;
use mcp_stdio_broker::crypto::{verify_receipt, GateDecision};
use mcp_stdio_broker::models::{EvidenceReceipt, GateConfig, SafeToken};
use serde_json::{Number, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

static FUZZ_SIGNING_KEY: LazyLock<(SigningKey, String)> = LazyLock::new(|| {
    let sk = SigningKey::from_bytes(&[0x42; 32]);
    let pub_b64 = general_purpose::STANDARD.encode(sk.verifying_key().to_bytes());
    (sk, pub_b64)
});

fn now_epoch_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1700000000)
}

/// Bounded-depth JSON value generator for fuzzing.
#[derive(Debug, Clone)]
enum FuzzJsonValue {
    Null,
    Bool(bool),
    NumberI64(i64),
    NumberF64(f64),
    String(String),
    Array(Vec<FuzzJsonValue>),
    Object(Vec<(String, FuzzJsonValue)>),
}

impl<'a> Arbitrary<'a> for FuzzJsonValue {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Self::arbitrary_bounded(u, 0)
    }
}

impl FuzzJsonValue {
    fn arbitrary_bounded(u: &mut Unstructured<'_>, depth: usize) -> arbitrary::Result<Self> {
        if depth >= 5 {
            return match u.choose(&[0, 1, 2, 3])? {
                0 => Ok(Self::Null),
                1 => Ok(Self::Bool(u.arbitrary()?)),
                2 => Ok(Self::NumberI64(u.arbitrary()?)),
                _ => Ok(Self::String(u.arbitrary()?)),
            };
        }
        match u.int_in_range(0..=6)? {
            0 => Ok(Self::Null),
            1 => Ok(Self::Bool(u.arbitrary()?)),
            2 => Ok(Self::NumberI64(u.arbitrary()?)),
            3 => Ok(Self::NumberF64(u.arbitrary()?)),
            4 => Ok(Self::String(u.arbitrary()?)),
            5 => {
                let len = u.int_in_range(0..=6)?;
                let mut vec = Vec::with_capacity(len);
                for _ in 0..len {
                    vec.push(Self::arbitrary_bounded(u, depth + 1)?);
                }
                Ok(Self::Array(vec))
            }
            _ => {
                let len = u.int_in_range(0..=6)?;
                let mut vec = Vec::with_capacity(len);
                for _ in 0..len {
                    let k: String = u.arbitrary()?;
                    let v = Self::arbitrary_bounded(u, depth + 1)?;
                    vec.push((k, v));
                }
                Ok(Self::Object(vec))
            }
        }
    }

    fn into_serde_value(self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(b) => Value::Bool(b),
            Self::NumberI64(n) => Value::Number(Number::from(n)),
            Self::NumberF64(f) => Number::from_f64(f).map_or(Value::Null, Value::Number),
            Self::String(s) => Value::String(s),
            Self::Array(arr) => Value::Array(arr.into_iter().map(|v| v.into_serde_value()).collect()),
            Self::Object(obj) => Value::Object(obj.into_iter().map(|(k, v)| (k, v.into_serde_value())).collect()),
        }
    }
}

/// Cryptographic mutations applied to generated receipts.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq)]
enum FuzzCryptoMutation {
    None,
    BitFlipSignature(u8, u8), // (byte_idx, bit_idx) -> covers bit 255 (RFC 8032 S-malleability)
    MutatePayloadPostSigning, // Tamper with payload arguments after signing
    AlterDomainSeparator,     // Sign under forged domain separator
    WrongSigningKey,          // Sign with an unconfigured private key
    TruncateSignature(u8),    // Variable length truncation [0..63]
}

/// Timestamp generation modes.
#[derive(Arbitrary, Debug, Clone, Copy)]
enum FuzzTemporalMode {
    AlignedDelta(i8), // Exploration window around current epoch [-128s, +127s]
    ExtremeFuture,    // Distant future (> 100,000s)
    ExtremePast,      // Zero / Unix epoch
    IntegerLimitMin,  // i64::MIN
    IntegerLimitMax,  // i64::MAX
    Raw(i64),
}

#[derive(Arbitrary, Debug)]
struct FuzzInput {
    // Mutation controls
    valid_crypto_mode: bool,
    crypto_mutation: FuzzCryptoMutation,
    temporal_mode: FuzzTemporalMode,
    align_agent_id: bool,
    align_action_type: bool,
    align_target_acl: bool,
    align_action_acl: bool,
    align_tool_hash: bool,

    // Receipt token strings
    agent_id: String,
    intent_id: String,
    action_type: String,
    target: String,
    evidence_digest: String,
    signature: String,
    tool_definition_hash: Option<String>,

    // Gate configuration
    config_agent_id: String,
    authorized_targets: Vec<String>,
    allowed_actions: Vec<String>,
    forbidden_actions: Vec<String>,
    evidence_ttl_seconds: u64,
    require_receipt: bool,
    public_key_b64: Option<String>,
    pinned_tool_hashes: HashMap<String, String>,
    max_identical_consecutive: Option<u32>,

    // Invocation context & arguments
    invoked_action: String,
    payload: FuzzJsonValue,
}

fuzz_target!(|data: &[u8]| {
    let mut unstructured = Unstructured::new(data);
    let Ok(input) = FuzzInput::arbitrary(&mut unstructured) else {
        return;
    };

    let arguments = input.payload.into_serde_value();

    // 1. Post-SafeToken alignment: guarantees alignment isn't broken by fallback
    let agent_id = SafeToken::new(input.agent_id).unwrap_or_else(|_| SafeToken::from_static("fuzz-agent"));
    let mut config_agent_id = input.config_agent_id;
    if input.align_agent_id {
        config_agent_id = agent_id.as_str().to_string();
    }

    let action_type = SafeToken::new(input.action_type).unwrap_or_else(|_| SafeToken::from_static("deploy"));
    let mut invoked_action = input.invoked_action;
    if input.align_action_type {
        invoked_action = action_type.as_str().to_string();
    }

    let target = SafeToken::new(input.target).unwrap_or_else(|_| SafeToken::from_static("payment-service"));
    let intent_id = SafeToken::new(input.intent_id).unwrap_or_else(|_| SafeToken::from_static("fuzz-intent"));

    // Align ACLs and pinned hashes to reach the Allow branch
    let mut authorized_targets = input.authorized_targets;
    if input.align_target_acl {
        authorized_targets.push(target.as_str().to_string());
    }

    let mut allowed_actions = input.allowed_actions;
    if input.align_action_acl {
        allowed_actions.push(action_type.as_str().to_string());
    }

    let mut pinned_tool_hashes = input.pinned_tool_hashes;
    let mut tool_definition_hash = input.tool_definition_hash;
    if input.align_tool_hash {
        let hash_val = tool_definition_hash.get_or_insert_with(|| "sha256:deadbeef".to_string()).clone();
        pinned_tool_hashes.insert(action_type.as_str().to_string(), hash_val);
    }

    // Generate timestamp including boundary values
    let timestamp = match input.temporal_mode {
        FuzzTemporalMode::AlignedDelta(delta) => now_epoch_seconds().saturating_add(i64::from(delta)),
        FuzzTemporalMode::ExtremeFuture => now_epoch_seconds().saturating_add(100_000),
        FuzzTemporalMode::ExtremePast => 0,
        FuzzTemporalMode::IntegerLimitMin => i64::MIN,
        FuzzTemporalMode::IntegerLimitMax => i64::MAX,
        FuzzTemporalMode::Raw(ts) => ts,
    };

    // Sign receipt and apply any configured crypto mutation
    let mut crypto_path_executed = false;
    let (final_arguments, signature_b64, active_public_key_b64) = if input.valid_crypto_mode {
        let (ref primary_key, ref pub_b64) = *FUZZ_SIGNING_KEY;
        let signing_key = if input.crypto_mutation == FuzzCryptoMutation::WrongSigningKey {
            SigningKey::from_bytes(&[0x99; 32])
        } else {
            primary_key.clone()
        };

        let domain = if input.crypto_mutation == FuzzCryptoMutation::AlterDomainSeparator {
            b"FORGED-DOMAIN-V1\0".as_slice()
        } else {
            b"INTENTLOCK-RECEIPT-ED25519-V1\0".as_slice()
        };

        let preimage_doc = serde_json::json!({
            "action": action_type.as_str(),
            "agent_id": agent_id.as_str(),
            "evidence_digest": input.evidence_digest,
            "intent_id": intent_id.as_str(),
            "payload": &arguments,
            "target": target.as_str(),
            "timestamp": timestamp,
        });

        if let Ok(canonical_str) = serde_jcs::to_string(&preimage_doc) {
            crypto_path_executed = true;
            let mut hasher = Sha256::new();
            hasher.update(domain);
            hasher.update(canonical_str.as_bytes());
            let hash = hasher.finalize();
            let mut sig_bytes = signing_key.sign(&hash).to_bytes();

            if let FuzzCryptoMutation::BitFlipSignature(byte_idx, bit_idx) = input.crypto_mutation {
                sig_bytes[(byte_idx as usize) % 64] ^= 1u8 << (bit_idx % 8);
            }

            let sig_str = if let FuzzCryptoMutation::TruncateSignature(len) = input.crypto_mutation {
                let trunc_len = (len as usize) % 64;
                general_purpose::STANDARD.encode(&sig_bytes[..trunc_len])
            } else {
                general_purpose::STANDARD.encode(sig_bytes)
            };

            let post_signing_args = if input.crypto_mutation == FuzzCryptoMutation::MutatePayloadPostSigning {
                serde_json::json!({
                    "__fuzz_tampered_wrapper__": arguments,
                    "__tamper_nonce__": 0xDEADBEEFu64,
                })
            } else {
                arguments
            };

            (post_signing_args, sig_str, Some(pub_b64.clone()))
        } else {
            (arguments, input.signature, input.public_key_b64)
        }
    } else {
        (arguments, input.signature, input.public_key_b64)
    };

    let receipt = EvidenceReceipt {
        agent_id,
        intent_id,
        action_type,
        target,
        evidence_digest: input.evidence_digest,
        timestamp,
        signature: signature_b64,
        tool_definition_hash,
        broker_id: None,
        policy_sha256: None,
    };

    let config = GateConfig {
        agent_id: config_agent_id,
        authorized_targets,
        allowed_actions,
        forbidden_actions: input.forbidden_actions,
        evidence_ttl_seconds: input.evidence_ttl_seconds,
        require_receipt: input.require_receipt,
        public_key_b64: active_public_key_b64,
        pinned_tool_hashes,
        max_identical_consecutive: input.max_identical_consecutive,
        require_dry_run_for: Vec::new(),
        broker_id: None,
        policy_sha256: None,
    };

    let decision = verify_receipt(&receipt, &invoked_action, &final_arguments, &config);

    if crypto_path_executed && input.crypto_mutation != FuzzCryptoMutation::None && config.require_receipt {
        assert!(
            !matches!(decision, GateDecision::Allow(_)),
            "Corrupted crypto must not be allowed: {:?}",
            input.crypto_mutation
        );
    }

    if crypto_path_executed && config.require_receipt && config.evidence_ttl_seconds > 0 && config.evidence_ttl_seconds < 86_400 * 365 {
        match input.temporal_mode {
            FuzzTemporalMode::ExtremeFuture | FuzzTemporalMode::ExtremePast | FuzzTemporalMode::IntegerLimitMin | FuzzTemporalMode::IntegerLimitMax => {
                assert!(
                    !matches!(decision, GateDecision::Allow(_)),
                    "Extreme timestamp must not be allowed: {:?} with TTL {}",
                    input.temporal_mode,
                    config.evidence_ttl_seconds
                );
            }
            _ => {}
        }
    }

    if let GateDecision::Allow(claimed) = decision {
        assert_eq!(receipt.action_type.as_str(), invoked_action);
        assert_eq!(receipt.agent_id.as_str(), config.agent_id);
        assert!(!receipt.target.trim().is_empty());
        assert!(!config.forbidden_actions.iter().any(|a| a == receipt.action_type.as_str()));
        assert_eq!(claimed.intent_id(), receipt.intent_id.as_str());
        if !config.allowed_actions.is_empty() {
            assert!(config.allowed_actions.iter().any(|a| a == receipt.action_type.as_str()));
        }
        if let Some(pinned_hash) = config.pinned_tool_hashes.get(receipt.action_type.as_str()) {
            assert_eq!(receipt.tool_definition_hash.as_deref(), Some(pinned_hash.as_str()));
        }
        if !config.authorized_targets.is_empty() {
            assert!(config.authorized_targets.iter().any(|t| t == receipt.target.as_str() || t == "*"));
        }
    }
});
