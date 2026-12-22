//! Shared secret redaction, scope checks, and memory zeroization helpers.

use regex::Regex;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::{sync::Mutex, time::Instant};
use url::Url;

pub const REDACTED_MARKER: &str = "***REDACTED***";

fn header_patterns() -> &'static Vec<Regex> {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            Regex::new(r"(?i)(authorization\s*:\s*bearer\s+)[^\s\r\n]+").unwrap(),
            Regex::new(r"(?i)(authorization\s*:\s*basic\s+)[^\s\r\n]+").unwrap(),
            Regex::new(r"(?i)(cookie\s*:\s*)[^\r\n]+").unwrap(),
            Regex::new(r"(?i)(set-cookie\s*:\s*)[^\r\n]+").unwrap(),
            Regex::new(r"(?i)(x-api-key\s*:\s*)[^\s\r\n]+").unwrap(),
        ]
    })
}

pub fn redact_text(input: &str, secrets: &[String]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = input.to_string();
    let mut sorted_secrets = secrets.to_vec();
    sorted_secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for secret in sorted_secrets {
        if secret.len() >= 3 && out.contains(&secret) {
            out = out.replace(&secret, REDACTED_MARKER);
        }
    }
    for pat in header_patterns() {
        out = pat
            .replace_all(&out, |caps: &regex::Captures| {
                format!("{}{}", &caps[1], REDACTED_MARKER)
            })
            .to_string();
    }
    out
}

pub fn is_url_in_scope(candidate: &str, allowed_scopes: &[String]) -> bool {
    let Ok(parsed) = Url::parse(candidate) else {
        return false;
    };
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_lower = host.to_lowercase();
    let netloc = match parsed.port() {
        Some(p) => format!("{}:{}", host_lower, p),
        None => host_lower.clone(),
    };
    let full_lower = candidate.to_lowercase();

    for scope in allowed_scopes {
        let s = scope.trim().to_lowercase();
        if s.is_empty() {
            continue;
        }
        if s.starts_with("http://") || s.starts_with("https://") {
            let base = s.trim_end_matches('/');
            if full_lower == base
                || full_lower.starts_with(&format!("{base}/"))
                || full_lower.starts_with(&format!("{base}?"))
                || full_lower.starts_with(&format!("{base}#"))
            {
                return true;
            }
        } else if let Some(rest) = s.strip_prefix("*.") {
            if host_lower == rest || host_lower.ends_with(&format!(".{rest}")) {
                return true;
            }
        } else if netloc == s || host_lower == s {
            return true;
        }
    }
    false
}

/// Token bucket with a burst of one: at most `rps` requests per second, evenly spaced.
pub struct RateLimiter {
    interval: Duration,
    next_slot: Mutex<Instant>,
}

impl RateLimiter {
    pub fn new(rps: Option<u32>) -> Option<Arc<Self>> {
        let rps = rps.filter(|r| *r > 0)?;
        Some(Arc::new(Self {
            interval: Duration::from_secs(1) / rps,
            next_slot: Mutex::new(Instant::now()),
        }))
    }

    pub async fn acquire(&self) {
        let mut next_slot = self.next_slot.lock().await;
        tokio::time::sleep_until(*next_slot).await;
        *next_slot = Instant::now() + self.interval;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn limiter_spaces_concurrent_requests() {
        let limiter = RateLimiter::new(Some(20)).unwrap();
        let start = Instant::now();
        let tasks: Vec<_> = (0..5)
            .map(|_| {
                let l = limiter.clone();
                tokio::spawn(async move { l.acquire().await })
            })
            .collect();
        for t in tasks {
            t.await.unwrap();
        }
        assert!(start.elapsed() >= Duration::from_millis(200));
        assert!(RateLimiter::new(None).is_none());
    }
}
