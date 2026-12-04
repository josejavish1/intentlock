//! Protocol data models and envelope parsing for JSON-RPC 2.0 and MCP.

use serde::{Deserialize, Serialize};
use std::borrow::Cow;

pub const MAX_TOKEN_LEN: usize = 256;

/// Validated non-empty identifier token without leading/trailing whitespace or control characters.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
#[serde(try_from = "String", into = "String")]
pub struct SafeToken(String);

impl SafeToken {
    pub fn new(s: impl Into<String>) -> Result<Self, &'static str> {
        let val = s.into();
        let trimmed = val.trim();
        if trimmed.is_empty() {
            return Err("Identifier token cannot be empty or whitespace-only");
        }
        if trimmed.len() != val.len() {
            return Err("Identifier token cannot contain leading or trailing whitespace");
        }
        if val.len() > MAX_TOKEN_LEN {
            return Err("Identifier token exceeds maximum length of 256 bytes");
        }
        if val.contains('|') {
            return Err(
                "Delimiter Injection Detected: Pipe '|' character forbidden in identifier token",
            );
        }
        for c in val.chars() {
            if c.is_control() {
                return Err("Control character forbidden in identifier token");
            }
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
        }
        Ok(Self(val))
    }

    pub fn from_static(s: &'static str) -> Self {
        Self::new(s).expect("Static token must be valid")
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for SafeToken {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::fmt::Display for SafeToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl TryFrom<String> for SafeToken {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::new(s)
    }
}

impl TryFrom<&str> for SafeToken {
    type Error = &'static str;
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::new(s)
    }
}

impl From<SafeToken> for String {
    fn from(token: SafeToken) -> Self {
        token.0
    }
}

impl AsRef<str> for SafeToken {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::borrow::Borrow<str> for SafeToken {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for SafeToken {
    fn eq(&self, other: &str) -> bool {
        self.0.as_str() == other
    }
}

impl PartialEq<&str> for SafeToken {
    fn eq(&self, other: &&str) -> bool {
        self.0.as_str() == *other
    }
}

impl PartialEq<String> for SafeToken {
    fn eq(&self, other: &String) -> bool {
        &self.0 == other
    }
}

impl PartialEq<SafeToken> for String {
    fn eq(&self, other: &SafeToken) -> bool {
        self.as_str() == other.as_str()
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct EvidenceReceipt {
    pub agent_id: SafeToken,
    pub intent_id: SafeToken,
    pub action_type: SafeToken,
    pub target: SafeToken,
    pub evidence_digest: String,
    pub timestamp: i64,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_definition_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
}

impl EvidenceReceipt {
    pub fn validate_bounds(&self) -> Result<(), &'static str> {
        if self.evidence_digest.len() > 4096 {
            return Err("evidence_digest exceeds maximum limit of 4096 bytes");
        }
        if self.signature.len() > 128 {
            return Err("signature exceeds maximum limit of 128 bytes");
        }
        if let Some(ref tdh) = self.tool_definition_hash {
            if tdh.len() > 128 {
                return Err("tool_definition_hash exceeds maximum limit of 128 bytes");
            }
        }
        if let Some(ref bid) = self.broker_id {
            if bid.len() > 128 {
                return Err("broker_id exceeds maximum limit of 128 bytes");
            }
        }
        if let Some(ref psha) = self.policy_sha256 {
            if psha.len() > 128 {
                return Err("policy_sha256 exceeds maximum limit of 128 bytes");
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq, Eq)]
pub struct ToolCallMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub _receipt: Option<EvidenceReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<EvidenceReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub _signet: Option<EvidenceReceipt>,
    #[serde(flatten)]
    pub extra: std::collections::HashMap<String, serde_json::Value>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ToolCallParams {
    pub name: String,
    pub arguments: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub _receipt: Option<EvidenceReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub _meta: Option<ToolCallMeta>,
}

impl ToolCallParams {
    pub fn get_receipt(&self) -> Result<Option<&EvidenceReceipt>, &'static str> {
        let mut count = 0;
        let mut found = None;

        if let Some(r) = &self._receipt {
            count += 1;
            found = Some(r);
        }
        if let Some(meta) = &self._meta {
            if let Some(r) = &meta._receipt {
                count += 1;
                found = Some(r);
            }
            if let Some(r) = &meta.receipt {
                count += 1;
                found = Some(r);
            }
            if let Some(r) = &meta._signet {
                count += 1;
                found = Some(r);
            }
        }

        if count > 1 {
            return Err("Ambiguous security envelope: multiple conflicting receipts detected");
        }
        Ok(found)
    }
}

/// Zero-copy fast-path request representation supporting escaped and unescaped methods.
#[derive(Deserialize, Debug)]
pub struct FastPathRequest<'a> {
    #[serde(borrow)]
    pub jsonrpc: Cow<'a, str>,
    #[serde(borrow)]
    pub id: Option<&'a serde_json::value::RawValue>,
    #[serde(borrow)]
    pub method: Cow<'a, str>,
    #[serde(default, borrow)]
    pub params: Option<&'a serde_json::value::RawValue>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: serde_json::Value,
    pub method: String,
    #[serde(default)]
    pub params: Option<ToolCallParams>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl JsonRpcError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn with_data(code: i32, message: impl Into<String>, data: serde_json::Value) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(data),
        }
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: serde_json::Value,
    pub error: JsonRpcError,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct GateConfig {
    pub agent_id: String,
    pub authorized_targets: Vec<String>,
    #[serde(default)]
    pub allowed_actions: Vec<String>,
    #[serde(default)]
    pub forbidden_actions: Vec<String>,
    pub evidence_ttl_seconds: u64,
    pub require_receipt: bool,
    #[serde(default)]
    pub public_key_b64: Option<String>,
    #[serde(default)]
    pub pinned_tool_hashes: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub max_identical_consecutive: Option<u32>,
    #[serde(default)]
    pub require_dry_run_for: Vec<String>,
    #[serde(default)]
    pub broker_id: Option<String>,
    #[serde(default, skip_deserializing)]
    pub policy_sha256: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_token_fails_deserialization() {
        let json = r#"{
            "agent_id": "",
            "intent_id": "valid-id",
            "action_type": "deploy",
            "target": "svc",
            "evidence_digest": "dig",
            "timestamp": 1234,
            "signature": "sig"
        }"#;
        assert!(serde_json::from_str::<EvidenceReceipt>(json).is_err());
    }

    #[test]
    fn test_extract_receipt_direct() {
        let json = r#"{
            "name": "deploy",
            "arguments": {"artifact": "v43"},
            "_receipt": {
                "agent_id": "test",
                "intent_id": "id-1",
                "action_type": "deploy",
                "target": "svc",
                "evidence_digest": "dig",
                "timestamp": 1234,
                "signature": "sig"
            }
        }"#;
        let params: ToolCallParams = serde_json::from_str(json).unwrap();
        let receipt = params
            .get_receipt()
            .unwrap()
            .expect("receipt must be found");
        assert_eq!(receipt.intent_id, "id-1");
    }

    #[test]
    fn test_extract_receipt_from_mcp_meta() {
        let json = r#"{
            "name": "deploy",
            "arguments": {"artifact": "v43"},
            "_meta": {
                "client_id": "cursor",
                "_receipt": {
                    "agent_id": "test",
                    "intent_id": "id-meta-1",
                    "action_type": "deploy",
                    "target": "svc",
                    "evidence_digest": "dig",
                    "timestamp": 1234,
                    "signature": "sig"
                }
            }
        }"#;
        let params: ToolCallParams = serde_json::from_str(json).unwrap();
        let receipt = params
            .get_receipt()
            .unwrap()
            .expect("receipt must be found in _meta");
        assert_eq!(receipt.intent_id, "id-meta-1");
    }

    #[test]
    fn test_extract_receipt_from_mcp_meta_unprefixed() {
        let json = r#"{
            "name": "deploy",
            "arguments": {"artifact": "v43"},
            "_meta": {
                "receipt": {
                    "agent_id": "test",
                    "intent_id": "id-meta-2",
                    "action_type": "deploy",
                    "target": "svc",
                    "evidence_digest": "dig",
                    "timestamp": 1234,
                    "signature": "sig"
                }
            }
        }"#;
        let params: ToolCallParams = serde_json::from_str(json).unwrap();
        let receipt = params
            .get_receipt()
            .unwrap()
            .expect("receipt must be found in _meta.receipt");
        assert_eq!(receipt.intent_id, "id-meta-2");
    }

    #[test]
    fn test_extract_receipt_from_signet_meta() {
        let json = r#"{
            "name": "deploy",
            "arguments": {"artifact": "v43"},
            "_meta": {
                "_signet": {
                    "agent_id": "nvidia-nemoclaw",
                    "intent_id": "signet-uuid-99",
                    "action_type": "deploy",
                    "target": "svc",
                    "evidence_digest": "dig",
                    "timestamp": 1234,
                    "signature": "sig"
                }
            }
        }"#;
        let params: ToolCallParams = serde_json::from_str(json).unwrap();
        let receipt = params
            .get_receipt()
            .unwrap()
            .expect("receipt must be found in _meta._signet");
        assert_eq!(receipt.intent_id, "signet-uuid-99");
    }

    #[test]
    fn test_reject_ambiguous_multiple_receipts() {
        let json = r#"{
            "name": "deploy",
            "arguments": {"artifact": "v43"},
            "_receipt": {
                "agent_id": "test1",
                "intent_id": "id-1",
                "action_type": "deploy",
                "target": "svc",
                "evidence_digest": "dig",
                "timestamp": 1234,
                "signature": "sig"
            },
            "_meta": {
                "_receipt": {
                    "agent_id": "test2",
                    "intent_id": "id-2",
                    "action_type": "deploy",
                    "target": "svc",
                    "evidence_digest": "dig",
                    "timestamp": 1234,
                    "signature": "sig"
                }
            }
        }"#;
        let params: ToolCallParams = serde_json::from_str(json).unwrap();
        assert!(params.get_receipt().is_err());
    }
}
