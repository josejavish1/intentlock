//! Lexical credential shield for defense-in-depth inspection of tool arguments.

struct CredentialRule {
    needles: &'static [&'static str],
    message: &'static str,
}

const CREDENTIAL_RULES: &[CredentialRule] = &[
    CredentialRule {
        needles: &[
            "/.ssh",
            "id_rsa",
            "id_ed25519",
            "id_ecdsa",
            "id_dsa",
            "authorized_keys",
        ],
        message: "SSH credential path prohibited",
    },
    CredentialRule {
        needles: &[".aws/credentials", ".aws/config"],
        message: "AWS credential path prohibited",
    },
    CredentialRule {
        needles: &["/.kube"],
        message: "Kubernetes client credentials prohibited",
    },
    CredentialRule {
        needles: &["/.docker"],
        message: "Docker registry credentials prohibited",
    },
    CredentialRule {
        needles: &[".git-credentials", ".netrc", ".pgpass", ".my.cnf"],
        message: "Authentication/database secret file prohibited",
    },
    CredentialRule {
        needles: &["application_default_credentials.json"],
        message: "GCP application default credentials prohibited",
    },
    CredentialRule {
        needles: &[
            "/etc/shadow",
            "/etc/passwd",
            "/etc/sudoers",
            "/etc/master.passwd",
        ],
        message: "System auth credential file prohibited",
    },
    CredentialRule {
        needles: &["169.254.169.254", "metadata.google.internal"],
        message: "Cloud metadata IMDS endpoint prohibited",
    },
    CredentialRule {
        needles: &["/var/run/secrets/kubernetes.io"],
        message: "Kubernetes service account secret path prohibited",
    },
];

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn normalize_lexical_path(s: &str) -> String {
    let mut decoded = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h1), Some(h2)) =
                (from_hex_digit(bytes[i + 1]), from_hex_digit(bytes[i + 2]))
            {
                let d = (h1 << 4) | h2;
                if d < 0x80 {
                    i += 3;
                    decoded.push(if d == b'\\' {
                        b'/'
                    } else {
                        d.to_ascii_lowercase()
                    });
                    continue;
                }
            }
        }
        let b = bytes[i];
        if b == b'\\' {
            decoded.push(b'/');
        } else if b < 0x80 {
            decoded.push(b.to_ascii_lowercase());
        } else {
            decoded.push(b);
        }
        i += 1;
    }

    let decoded_str = String::from_utf8(decoded)
        .expect("ASCII byte transformations preserve UTF-8 validity invariant");

    let mut segments = Vec::new();
    for seg in decoded_str.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(last) = segments.last() {
                    if *last != ".." {
                        segments.pop();
                        continue;
                    }
                }
                segments.push("..");
            }
            other => segments.push(other),
        }
    }

    format!("/{}", segments.join("/"))
}

fn contains_sensitive_credential_pattern(s: &str) -> Option<&'static str> {
    if s.contains('\0') {
        return Some("Null byte injection detected in path");
    }

    let norm = normalize_lexical_path(s);

    for rule in CREDENTIAL_RULES {
        for &needle in rule.needles {
            if norm.contains(needle) {
                return Some(rule.message);
            }
        }
    }

    if norm
        .split('/')
        .any(|seg| seg == ".env" || seg.starts_with(".env."))
    {
        return Some("Environment secret file (.env) prohibited");
    }

    None
}

const MAX_JSON_DEPTH: usize = 64;

fn validate_credential_safety_depth(
    value: &serde_json::Value,
    depth: usize,
) -> Result<(), &'static str> {
    if depth > MAX_JSON_DEPTH {
        return Err("JSON nesting depth exceeded maximum credential shield limit");
    }
    match value {
        serde_json::Value::String(s) => {
            if let Some(err) = contains_sensitive_credential_pattern(s) {
                return Err(err);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                validate_credential_safety_depth(item, depth + 1)?;
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if let Some(err) = contains_sensitive_credential_pattern(k) {
                    return Err(err);
                }
                validate_credential_safety_depth(v, depth + 1)?;
            }
        }
        _ => (),
    }
    Ok(())
}

/// Wrapper around a JSON arguments value that has passed credential-shield validation.
#[derive(Debug, Clone, Copy)]
pub struct ShieldedValue<'a>(&'a serde_json::Value);

impl<'a> ShieldedValue<'a> {
    pub fn try_from_untrusted(value: &'a serde_json::Value) -> Result<Self, &'static str> {
        validate_credential_safety_depth(value, 0)?;
        Ok(Self(value))
    }

    pub fn value(&self) -> &'a serde_json::Value {
        self.0
    }
}
