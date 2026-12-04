//! Ephemeral rate limiter preventing consecutive identical tool calls.

use sha2::{Digest, Sha256};
use std::num::NonZeroU32;
use std::sync::Mutex;

struct DoomLoopState {
    fingerprint: [u8; 32],
    consecutive_count: NonZeroU32,
}

static DOOM_LOOP_TRACKER: Mutex<Option<DoomLoopState>> = Mutex::new(None);

pub fn reset_doom_loop_tracker() {
    let mut guard = DOOM_LOOP_TRACKER.lock().unwrap_or_else(|e| e.into_inner());
    *guard = None;
}

pub fn check_doom_loop(tool: &str, args_str: &str, max_limit: u32) -> Result<(), u32> {
    if max_limit == 0 {
        return Ok(());
    }

    let mut hasher = Sha256::new();
    hasher.update((tool.len() as u64).to_be_bytes());
    hasher.update(tool.as_bytes());
    hasher.update(args_str.as_bytes());
    let current_fingerprint: [u8; 32] = hasher.finalize().into();

    let mut guard = DOOM_LOOP_TRACKER.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_mut() {
        Some(state) if state.fingerprint == current_fingerprint => {
            state.consecutive_count = state.consecutive_count.saturating_add(1);
            if state.consecutive_count.get() > max_limit {
                return Err(state.consecutive_count.get());
            }
        }
        _ => {
            *guard = Some(DoomLoopState {
                fingerprint: current_fingerprint,
                consecutive_count: NonZeroU32::MIN,
            });
        }
    }
    Ok(())
}
