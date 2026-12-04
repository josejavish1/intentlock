//! Outbound response hygiene filter stripping covert-channel Unicode evasions,
//! ASCII smuggling tags, and BiDi directional overrides.

use std::borrow::Cow;

pub fn is_tainted_unicode_char(c: char) -> bool {
    matches!(
        c,
        '\u{E0000}'..='\u{E007F}'       // Unicode Tag characters (ASCII smuggling)
            | '\u{200B}'..='\u{200F}'  // Zero-width spaces & directional marks
            | '\u{202A}'..='\u{202E}'  // BiDi overrides (Trojan Source / visual spoofing)
            | '\u{2060}'..='\u{2069}'  // Word joiners & invisible mathematical operators
            | '\u{FE00}'..='\u{FE0F}'  // Variation selectors 1..16
            | '\u{E0100}'..='\u{E01EF}'// Variation selectors supplement
            | '\u{00AD}'               // Soft Hyphen
            | '\u{034F}'               // Combining Grapheme Joiner
            | '\u{061C}'               // Arabic Letter Mark
            | '\u{115F}'..='\u{1160}'  // Hangul Choseong fillers
            | '\u{3164}' | '\u{FFA0}'  // Hangul fillers
            | '\u{180B}'..='\u{180E}'  // Mongolian variation/vowel separators
            | '\u{FEFF}'               // Zero-width no-break space / BOM
    )
}

pub fn sanitize_text(text: &str) -> (bool, Cow<'_, str>) {
    if !text.chars().any(is_tainted_unicode_char) {
        return (false, Cow::Borrowed(text));
    }

    let mut cleaned = String::with_capacity(text.len());
    for c in text.chars() {
        if !is_tainted_unicode_char(c) {
            cleaned.push(c);
        }
    }

    (true, Cow::Owned(cleaned))
}

fn sanitize_json_value(val: &mut serde_json::Value) -> bool {
    match val {
        serde_json::Value::String(s) => {
            let (tainted, sanitized) = sanitize_text(s);
            if tainted {
                *s = sanitized.into_owned();
                true
            } else {
                false
            }
        }
        serde_json::Value::Array(arr) => {
            let mut changed = false;
            for item in arr {
                if sanitize_json_value(item) {
                    changed = true;
                }
            }
            changed
        }
        serde_json::Value::Object(map) => {
            let mut changed = false;
            let mut keys_to_rename = Vec::new();
            for (k, v) in map.iter_mut() {
                let (k_tainted, k_clean) = sanitize_text(k);
                if k_tainted {
                    keys_to_rename.push((k.clone(), k_clean.into_owned()));
                }
                if sanitize_json_value(v) {
                    changed = true;
                }
            }
            if !keys_to_rename.is_empty() {
                changed = true;
                for (old_k, new_k) in keys_to_rename {
                    if let Some(val) = map.remove(&old_k) {
                        map.insert(new_k, val);
                    }
                }
            }
            changed
        }
        _ => false,
    }
}

pub fn sanitize_response_payload(raw_line: &str) -> (bool, Cow<'_, str>) {
    if let Ok(mut json_val) = serde_json::from_str::<serde_json::Value>(raw_line) {
        if sanitize_json_value(&mut json_val) {
            let serialized = serde_json::to_string(&json_val)
                .unwrap_or_else(|_| sanitize_text(raw_line).1.into_owned());
            return (true, Cow::Owned(serialized));
        }
        return (false, Cow::Borrowed(raw_line));
    }

    sanitize_text(raw_line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clean_pass() {
        let clean = r#"{"jsonrpc":"2.0","id":1,"result":{"status":"ok"}}"#;
        let (tainted, sanitized) = sanitize_response_payload(clean);
        assert!(!tainted);
        assert_eq!(sanitized, clean);
    }

    #[test]
    fn test_escaped_unicode_trojan_source_sanitized() {
        let payload = r#"{"result": "Safe text \u202e reversed text"}"#;
        let (tainted, sanitized) = sanitize_response_payload(payload);
        assert!(tainted);
        assert!(!sanitized.contains('\u{202E}'));
        assert!(!sanitized.contains("\\u202e"));
    }

    #[test]
    fn test_escaped_surrogate_ascii_smuggling_sanitized() {
        let payload = r#"{"command": "run \ud83c\udff4\udb40\udc41\udb40\udc42 hidden"}"#;
        let (tainted, sanitized) = sanitize_response_payload(payload);
        assert!(tainted);
        assert!(!sanitized.contains('\u{E0041}'));
        assert!(!sanitized.contains('\u{E0042}'));
    }

    #[test]
    fn test_covert_channel_zero_width_sanitized() {
        let payload = r#"{"text": "Normal\u200Btext\uFEFFwith\u200Ehidden"}"#;
        let (tainted, sanitized) = sanitize_response_payload(payload);
        assert!(tainted);
        assert!(!sanitized.contains('\u{200B}'));
        assert!(!sanitized.contains('\u{FEFF}'));
        assert!(!sanitized.contains('\u{200E}'));
        assert!(sanitized.contains("Normaltextwithhidden"));
    }

    #[test]
    fn test_object_key_sanitized() {
        let payload = r#"{"\u202bmalicious_key": 123}"#;
        let (tainted, sanitized) = sanitize_response_payload(payload);
        assert!(tainted);
        assert!(!sanitized.contains('\u{202B}'));
        assert!(!sanitized.contains("\\u202b"));
    }
}
