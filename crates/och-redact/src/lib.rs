use std::fmt::Write as _;
use std::sync::LazyLock;

use och_core::HeaderPair;
use regex::Regex;
use sha2::{Digest, Sha256};

static JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
        .expect("valid JWT regex")
});

static SK_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:sk-proj-|sk-ant-|sk-)[A-Za-z0-9_-]{12,}").expect("valid sk key regex")
});

static GHP_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bghp_[A-Za-z0-9]{20,}").expect("valid ghp regex"));

static AKIA_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bAKIA[0-9A-Z]{16}\b").expect("valid AKIA regex"));

static AIZA_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bAIza[0-9A-Za-z_-]{20,}").expect("valid AIza regex"));

static QUERY_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)([?&](?:api_key|api-key|apikey|key|token|access_token|refresh_token|client_secret|password|secret|sig|signature)=)(\[REDACTED:[^\]\s]+\]|[^&#\s"']+)"#,
    )
    .expect("valid query secret regex")
});

static BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(Bearer\s+)([^\s\x22\x27,;]+)").expect("valid Bearer regex")
});

static JSON_SECRET_FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)("(?:api_key|api-key|apikey|access_token|refresh_token|client_secret|password|secret|authorization)"\s*:\s*")([^"]+)(")"#,
    )
    .expect("valid JSON secret regex")
});

static URL_USERINFO_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)((?:https?|socks5h?)://[^/\s:@]+:)([^@\s/]+)(@)")
        .expect("valid URL userinfo secret regex")
});

/// Deterministic short-hash redactor for headers and text bodies.
///
/// Replaces sensitive values with `[REDACTED:<prefix>#<6hex>]` where `<6hex>` is the first
/// 6 lowercase hex chars of SHA-256 over the secret bytes.
#[derive(Debug, Default, Clone, Copy)]
pub struct Redactor;

impl Redactor {
    pub fn new() -> Self {
        Self
    }

    /// Formats a deterministic redaction token for `secret` using a safe classification `prefix`.
    pub fn redact_secret(prefix: &str, secret: &str) -> String {
        if is_already_redacted(secret) {
            return secret.to_string();
        }
        let digest = Sha256::digest(secret.as_bytes());
        let mut hex6 = String::with_capacity(6);
        for b in &digest[..3] {
            let _ = write!(&mut hex6, "{b:02x}");
        }
        format!("[REDACTED:{prefix}#{hex6}]")
    }

    /// Classifies a secret value (`jwt`, `sk`, `ghp`, `akia`, `aiza`, or `default_prefix`)
    /// and masks it deterministically.
    pub fn redact_secret_auto(&self, secret: &str, default_prefix: &'static str) -> String {
        let trimmed = secret.trim();
        let prefix = classify_secret_prefix(trimmed, default_prefix);
        Self::redact_secret(prefix, trimmed)
    }

    /// Redacts a single HTTP header value based on header name semantics.
    pub fn redact_header_value(&self, name: &str, value: &str) -> String {
        let lower = name.trim().to_ascii_lowercase();
        match lower.as_str() {
            "authorization" | "proxy-authorization" => redact_authorization_value(value),
            "cookie" => redact_cookie_header(value),
            "set-cookie" => redact_set_cookie_header(value),
            "x-api-key" | "api-key" | "api_key" | "x-auth-token" | "x-access-token" => {
                let trimmed = value.trim();
                let prefix = classify_secret_prefix(trimmed, "api-key");
                Self::redact_secret(prefix, trimmed)
            }
            _ => self.redact_text(value),
        }
    }

    /// Redacts a slice of [`HeaderPair`] preserving header order and original header names.
    pub fn redact_headers(&self, headers: &[HeaderPair]) -> Vec<HeaderPair> {
        headers
            .iter()
            .map(|h| HeaderPair {
                name: h.name.clone(),
                value: self.redact_header_value(&h.name, &h.value),
            })
            .collect()
    }

    /// Redacts sensitive query parameters and URL userinfo passwords while preserving parameter names.
    pub fn redact_url(&self, url_or_path: &str) -> String {
        let out = URL_USERINFO_SECRET_RE.replace_all(url_or_path, |caps: &regex::Captures<'_>| {
            let val = &caps[2];
            if is_already_redacted(val) {
                return caps[0].to_string();
            }
            format!("{}{}{}", &caps[1], Self::redact_secret("secret", val), &caps[3])
        });
        let out = QUERY_SECRET_RE.replace_all(&out, |caps: &regex::Captures<'_>| {
            let val = &caps[2];
            if is_already_redacted(val) {
                return caps[0].to_string();
            }
            let prefix = classify_secret_prefix(val, "secret");
            format!("{}{}", &caps[1], Self::redact_secret(prefix, val))
        });
        out.into_owned()
    }

    /// Deterministically redacts secrets embedded in arbitrary text, URLs, or JSON bodies.
    pub fn redact_text(&self, input: &str) -> String {
        let out = URL_USERINFO_SECRET_RE.replace_all(input, |caps: &regex::Captures<'_>| {
            let val = &caps[2];
            if is_already_redacted(val) {
                return caps[0].to_string();
            }
            format!("{}{}{}", &caps[1], Self::redact_secret("secret", val), &caps[3])
        });
        let out = JSON_SECRET_FIELD_RE.replace_all(&out, |caps: &regex::Captures<'_>| {
            let val = &caps[2];
            if is_already_redacted(val) {
                return caps[0].to_string();
            }
            let prefix = classify_secret_prefix(val, "secret");
            format!("{}{}{}", &caps[1], Self::redact_secret(prefix, val), &caps[3])
        });
        let out = QUERY_SECRET_RE.replace_all(&out, |caps: &regex::Captures<'_>| {
            let val = &caps[2];
            if is_already_redacted(val) {
                return caps[0].to_string();
            }
            let prefix = classify_secret_prefix(val, "secret");
            format!("{}{}", &caps[1], Self::redact_secret(prefix, val))
        });
        let out = BEARER_RE.replace_all(&out, |caps: &regex::Captures<'_>| {
            let token = &caps[2];
            if is_already_redacted(token) {
                return caps[0].to_string();
            }
            let prefix = classify_secret_prefix(token, "bearer");
            format!("{}{}", &caps[1], Self::redact_secret(prefix, token))
        });
        let out = JWT_RE.replace_all(&out, |caps: &regex::Captures<'_>| {
            Self::redact_secret("jwt", &caps[0])
        });
        let out = SK_KEY_RE.replace_all(&out, |caps: &regex::Captures<'_>| {
            let token = &caps[0];
            let prefix = classify_sk_prefix(token);
            Self::redact_secret(prefix, token)
        });
        let out = GHP_KEY_RE.replace_all(&out, |caps: &regex::Captures<'_>| {
            Self::redact_secret("ghp", &caps[0])
        });
        let out = AKIA_RE.replace_all(&out, |caps: &regex::Captures<'_>| {
            Self::redact_secret("akia", &caps[0])
        });
        let out = AIZA_RE.replace_all(&out, |caps: &regex::Captures<'_>| {
            Self::redact_secret("aiza", &caps[0])
        });
        out.into_owned()
    }
}

fn is_already_redacted(value: &str) -> bool {
    value.starts_with("[REDACTED:") && value.ends_with(']')
}

fn classify_sk_prefix(token: &str) -> &'static str {
    if token.starts_with("sk-proj-") {
        "sk-proj"
    } else if token.starts_with("sk-ant-") {
        "sk-ant"
    } else {
        "sk"
    }
}

fn classify_secret_prefix(value: &str, default_prefix: &'static str) -> &'static str {
    if JWT_RE.is_match(value) {
        "jwt"
    } else if value.starts_with("sk-proj-") {
        "sk-proj"
    } else if value.starts_with("sk-ant-") {
        "sk-ant"
    } else if value.starts_with("sk-") {
        "sk"
    } else if value.starts_with("ghp_") {
        "ghp"
    } else if value.starts_with("AKIA") && value.len() == 20 {
        "akia"
    } else if value.starts_with("AIza") {
        "aiza"
    } else {
        default_prefix
    }
}

fn redact_authorization_value(value: &str) -> String {
    let trimmed = value.trim();
    if let Some((scheme, credential)) = trimmed.split_once(char::is_whitespace) {
        let cred = credential.trim();
        let scheme_lower = scheme.to_ascii_lowercase();
        let prefix = match scheme_lower.as_str() {
            "bearer" => classify_secret_prefix(cred, "bearer"),
            "basic" => "basic",
            _ => "auth",
        };
        format!("{scheme} {}", Redactor::redact_secret(prefix, cred))
    } else {
        let prefix = classify_secret_prefix(trimmed, "auth");
        Redactor::redact_secret(prefix, trimmed)
    }
}

fn redact_cookie_header(value: &str) -> String {
    value
        .split(';')
        .map(|part| {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                format!("{}={}", k.trim(), Redactor::redact_secret("cookie", v.trim()))
            } else {
                trimmed.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn redact_set_cookie_header(value: &str) -> String {
    let mut parts = value.split(';');
    let first = match parts.next() {
        Some(f) => f.trim(),
        None => return String::new(),
    };
    let redacted_first = if let Some((k, v)) = first.split_once('=') {
        format!("{}={}", k.trim(), Redactor::redact_secret("cookie", v.trim()))
    } else {
        first.to_string()
    };

    let mut out = vec![redacted_first];
    for attr in parts {
        out.push(attr.trim().to_string());
    }
    out.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_auth_cookie_and_api_key_headers_deterministically() {
        let r = Redactor::new();

        let bearer_a1 = r.redact_header_value("Authorization", "Bearer sk-proj-abcdefghijklmnop1234");
        let bearer_a2 = r.redact_header_value("Authorization", "Bearer sk-proj-abcdefghijklmnop1234");
        let bearer_b = r.redact_header_value("Authorization", "Bearer sk-proj-zzzzzzzzzzzzzzzz9999");
        assert_eq!(bearer_a1, bearer_a2);
        assert_ne!(bearer_a1, bearer_b);
        assert!(bearer_a1.starts_with("Bearer [REDACTED:sk-proj#"));
        assert!(!bearer_a1.contains("abcdefghijklmnop"));

        let basic = r.redact_header_value("Authorization", "Basic dXNlcjpwYXNz");
        assert!(basic.starts_with("Basic [REDACTED:basic#"));
        assert!(!basic.contains("dXNlcjpwYXNz"));

        let cookie = r.redact_header_value("Cookie", "sid=supersecret1; theme=dark");
        assert!(cookie.contains("sid=[REDACTED:cookie#"));
        assert!(cookie.contains("theme=[REDACTED:cookie#"));
        assert!(!cookie.contains("supersecret1"));
        assert!(!cookie.contains("dark"));

        let set_cookie = r.redact_header_value(
            "Set-Cookie",
            "session=topsecretvalue; Path=/; HttpOnly; Secure; SameSite=Lax",
        );
        assert!(set_cookie.starts_with("session=[REDACTED:cookie#"));
        assert!(set_cookie.contains("Path=/; HttpOnly; Secure; SameSite=Lax"));
        assert!(!set_cookie.contains("topsecretvalue"));

        let x_api = r.redact_header_value("x-api-key", "sk-ant-1234567890abcdef");
        assert!(x_api.starts_with("[REDACTED:sk-ant#"));
        assert!(!x_api.contains("1234567890"));

        let api_key = r.redact_header_value("api-key", "my-private-gateway-key");
        assert!(api_key.starts_with("[REDACTED:api-key#"));
        assert!(!api_key.contains("my-private-gateway-key"));
    }

    #[test]
    fn redacts_jwt_and_sk_tokens_in_text_body_and_is_idempotent() {
        let r = Redactor::new();
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let sk = "sk-1234567890abcdefghij";
        let body = format!(
            r#"{{"token":"{jwt}","api_key":"{sk}","note":"using {sk} and ghp_0123456789abcdefghij"}}"#
        );

        let redacted = r.redact_text(&body);
        assert!(!redacted.contains(jwt));
        assert!(!redacted.contains(sk));
        assert!(!redacted.contains("ghp_0123456789"));
        assert!(redacted.contains("[REDACTED:jwt#"));
        assert!(redacted.contains("[REDACTED:sk#"));
        assert!(redacted.contains("[REDACTED:ghp#"));

        let redacted_again = r.redact_text(&redacted);
        assert_eq!(redacted, redacted_again);
    }

    #[test]
    fn redact_headers_preserves_order_and_case() {
        let r = Redactor::new();
        let input = vec![
            HeaderPair::new("X-Custom-MixedCase", "safe-value"),
            HeaderPair::new("Authorization", "Bearer my-token-123456"),
        ];
        let out = r.redact_headers(&input);
        assert_eq!(out[0].name, "X-Custom-MixedCase");
        assert_eq!(out[0].value, "safe-value");
        assert_eq!(out[1].name, "Authorization");
        assert!(out[1].value.starts_with("Bearer [REDACTED:bearer#"));
    }

    #[test]
    fn redacts_query_secrets_and_google_api_keys_idempotently() {
        let r = Redactor::new();
        let url = "https://api.example.com/v1/orders?api_key=querysecret999&page=2&token=AIzaSyDummyKey0123456789abcdef";
        let redacted = r.redact_url(url);
        assert!(!redacted.contains("querysecret999"));
        assert!(!redacted.contains("AIzaSyDummyKey"));
        assert!(redacted.contains("api_key=[REDACTED:secret#"));
        assert!(redacted.contains("token=[REDACTED:aiza#"));
        assert!(redacted.contains("page=2"));
        assert_eq!(r.redact_url(&redacted), redacted);

        let proxy_url = "socks5://alice:super-secret-pass@127.0.0.1:1080";
        let redacted_proxy = r.redact_url(proxy_url);
        assert!(!redacted_proxy.contains("super-secret-pass"));
        assert!(redacted_proxy.starts_with("socks5://alice:[REDACTED:secret#"));
        assert!(redacted_proxy.ends_with("@127.0.0.1:1080"));
        assert_eq!(r.redact_url(&redacted_proxy), redacted_proxy);

        let err_msg = "failed via http://bob:hunter2@proxy.corp:8080";
        let redacted_msg = r.redact_text(err_msg);
        assert!(!redacted_msg.contains("hunter2"));
        assert!(redacted_msg.contains("http://bob:[REDACTED:secret#"));
        assert_eq!(r.redact_text(&redacted_msg), redacted_msg);
    }
}
