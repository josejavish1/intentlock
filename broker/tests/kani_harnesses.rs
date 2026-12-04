#[cfg(kani)]
mod kani_proofs {
    use mcp_stdio_broker::crypto::{parse_public_key_b64, verify_receipt, GateDecision};
    use mcp_stdio_broker::models::{EvidenceReceipt, GateConfig, SafeToken};
    use std::collections::HashMap;

    #[kani::proof]
    #[kani::unwind(46)]
    fn kani_proof_parse_public_key_safety() {
        let len: usize = kani::any();
        kani::assume(len <= 44);
        let buffer: [u8; 44] = kani::any();
        if let Ok(slice_str) = std::str::from_utf8(&buffer[..len]) {
            let res = parse_public_key_b64(slice_str);
            if let Ok(key) = res {
                assert_eq!(key.as_bytes().len(), 32);
            }
        }
    }

    #[kani::proof]
    fn kani_proof_verify_receipt_fail_closed_on_invalid_sig() {
        let timestamp: i64 = kani::any();
        let evidence_ttl: u64 = kani::any();
        kani::assume(evidence_ttl > 0 && evidence_ttl <= 86400);

        let receipt = EvidenceReceipt {
            agent_id: SafeToken::from_static("kani-agent"),
            intent_id: SafeToken::from_static("kani-intent"),
            action_type: SafeToken::from_static("deploy"),
            target: SafeToken::from_static("payment"),
            evidence_digest: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .to_string(),
            timestamp,
            signature: "invalid-signature-bytes".to_string(),
            tool_definition_hash: None,
            broker_id: None,
            policy_sha256: None,
        };

        let config = GateConfig {
            agent_id: "kani-agent".to_string(),
            authorized_targets: vec!["payment".to_string()],
            allowed_actions: vec!["deploy".to_string()],
            forbidden_actions: vec![],
            evidence_ttl_seconds: evidence_ttl,
            require_receipt: true,
            public_key_b64: Some("Q+Li0/tLGOaAtoGDhg7Uq/Eic6Gl+IOuFUguDz5R+kI=".to_string()),
            pinned_tool_hashes: HashMap::new(),
            max_identical_consecutive: None,
            require_dry_run_for: Vec::new(),
            broker_id: None,
            policy_sha256: None,
        };

        let args = serde_json::json!({"artifact": "test-v1"});
        let decision = verify_receipt(&receipt, "deploy", &args, &config);

        match decision {
            GateDecision::Block(err) => {
                let msg = err.to_string();
                assert!(!msg.is_empty());
            }
            GateDecision::Allow(_) => {
                panic!("CRITICAL: Gate allowed execution with an invalid signature");
            }
            GateDecision::Suspend(_) => {
                panic!("CRITICAL: Gate suspended instead of blocking an invalid signature");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use mcp_stdio_broker::crypto::{parse_public_key_b64, verify_receipt, GateDecision};
    use mcp_stdio_broker::models::{EvidenceReceipt, GateConfig, SafeToken};
    use std::collections::HashMap;

    const TEST_PUBKEY: &str = "Q+Li0/tLGOaAtoGDhg7Uq/Eic6Gl+IOuFUguDz5R+kI=";

    fn fixture(
        timestamp: i64,
        ttl: u64,
        signature: &str,
        target: &str,
    ) -> (EvidenceReceipt, GateConfig, serde_json::Value) {
        let receipt = EvidenceReceipt {
            agent_id: SafeToken::from_static("test-agent"),
            intent_id: SafeToken::from_static("test-intent"),
            action_type: SafeToken::from_static("deploy"),
            target: SafeToken::new(target.to_string()).unwrap(),
            evidence_digest: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .to_string(),
            timestamp,
            signature: signature.to_string(),
            tool_definition_hash: None,
            broker_id: None,
            policy_sha256: None,
        };

        let config = GateConfig {
            agent_id: "test-agent".to_string(),
            authorized_targets: vec!["payment".to_string()],
            allowed_actions: vec!["deploy".to_string()],
            forbidden_actions: vec!["drop_db".to_string()],
            evidence_ttl_seconds: ttl,
            require_receipt: true,
            public_key_b64: Some(TEST_PUBKEY.to_string()),
            pinned_tool_hashes: HashMap::new(),
            max_identical_consecutive: None,
            require_dry_run_for: Vec::new(),
            broker_id: None,
            policy_sha256: None,
        };

        let args = serde_json::json!({"artifact": "test-v1"});
        (receipt, config, args)
    }

    #[test]
    fn test_parse_public_key_validity() {
        let parsed = parse_public_key_b64(TEST_PUBKEY).expect("Valid base64 key must parse");
        assert_eq!(parsed.as_bytes().len(), 32);
    }

    #[test]
    fn test_parse_public_key_malformed_rejected() {
        assert!(parse_public_key_b64("").is_err());
        assert!(parse_public_key_b64("not-base-64!").is_err());
        assert!(parse_public_key_b64("AAAA").is_err());
    }

    #[test]
    fn test_verify_receipt_blocks_invalid_signature() {
        let (receipt, config, args) = fixture(1000, 60, "garbage-signature", "payment");
        let decision = verify_receipt(&receipt, "deploy", &args, &config);
        assert!(matches!(decision, GateDecision::Block(_)));
    }

    #[test]
    fn test_verify_receipt_blocks_unauthorized_target() {
        let (receipt, config, args) = fixture(1000, 60, "garbage-signature", "unauthorized-target");
        let decision = verify_receipt(&receipt, "deploy", &args, &config);
        assert!(matches!(decision, GateDecision::Block(_)));
    }

    #[test]
    fn test_verify_receipt_blocks_unconfigured_public_key() {
        let (receipt, mut config, args) = fixture(1000, 60, "sig", "payment");
        config.public_key_b64 = None;
        let decision = verify_receipt(&receipt, "deploy", &args, &config);
        assert!(matches!(decision, GateDecision::Block(_)));
    }
}
