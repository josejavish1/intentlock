//! In-memory append-only SHA-256 hash chain for decision auditing.

use sha2::{Digest, Sha256};
use std::fmt::Write;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const GENESIS_DIGEST: [u8; 32] = [0u8; 32];

static AUDIT_CHAIN: Mutex<(u64, [u8; 32])> = Mutex::new((0, GENESIS_DIGEST));

#[derive(serde::Serialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditVerdict {
    Allow,
    Block,
    Suspend,
}

impl AuditVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Block => "BLOCK",
            Self::Suspend => "SUSPEND",
        }
    }
}

#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    seq: u64,
    prev_hash: [u8; 32],
    timestamp: u64,
    intent_id: String,
    tool: String,
    verdict: AuditVerdict,
    hash: [u8; 32],
}

impl AuditRecord {
    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn prev_hash(&self) -> &[u8; 32] {
        &self.prev_hash
    }
    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }
    pub fn intent_id(&self) -> &str {
        &self.intent_id
    }
    pub fn tool(&self) -> &str {
        &self.tool
    }
    pub fn verdict(&self) -> AuditVerdict {
        self.verdict
    }
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }
    pub fn hash_hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for byte in &self.hash {
            let _ = write!(s, "{:02x}", byte);
        }
        s
    }
}

pub fn get_audit_head() -> (u64, [u8; 32]) {
    let guard = AUDIT_CHAIN.lock().unwrap_or_else(|e| e.into_inner());
    *guard
}

pub fn record_audit_event(intent_id: &str, tool: &str, verdict: AuditVerdict) -> AuditRecord {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let (seq, prev_digest, current_digest) = {
        let mut guard = AUDIT_CHAIN.lock().unwrap_or_else(|e| e.into_inner());
        let seq = guard.0.saturating_add(1);
        let prev_digest = guard.1;

        let mut hasher = Sha256::new();
        hasher.update(seq.to_be_bytes());
        hasher.update(prev_digest);
        hasher.update(now.to_be_bytes());
        hasher.update((intent_id.len() as u64).to_be_bytes());
        hasher.update(intent_id.as_bytes());
        hasher.update((tool.len() as u64).to_be_bytes());
        hasher.update(tool.as_bytes());
        let verdict_str = verdict.as_str();
        hasher.update((verdict_str.len() as u64).to_be_bytes());
        hasher.update(verdict_str.as_bytes());

        let current_digest: [u8; 32] = hasher.finalize().into();
        *guard = (seq, current_digest);
        (seq, prev_digest, current_digest)
    };

    let record = AuditRecord {
        seq,
        prev_hash: prev_digest,
        timestamp: now,
        intent_id: intent_id.to_string(),
        tool: tool.to_string(),
        verdict,
        hash: current_digest,
    };

    tracing::info!(
        target: "intentlock_audit",
        seq = record.seq,
        intent_id = %record.intent_id,
        tool = %record.tool,
        verdict = record.verdict.as_str(),
        hash = %record.hash_hex(),
        "Audit event recorded"
    );

    record
}
