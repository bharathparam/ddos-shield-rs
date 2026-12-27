use dashmap::DashMap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use shield_core::{Action, PolicyMode};
use std::collections::VecDeque;

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    last_refill_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitigationAuditEntry {
    pub timestamp_ms: u64,
    pub source_ip: String,
    pub action: Action,
    pub reason: String,
}

pub struct MitigationEngine {
    allowlist: DashMap<String, ()>,
    denylist: DashMap<String, ()>,
    temp_blocks: DashMap<String, u64>, // ip -> expires_at_ms
    buckets: DashMap<String, TokenBucket>,
    audit_log: Mutex<VecDeque<MitigationAuditEntry>>,
    rate_limit_rps: f64,
    burst_capacity: f64,
    max_buckets: usize,
}

impl Default for MitigationEngine {
    fn default() -> Self {
        Self::new(100.0, 200.0)
    }
}

impl MitigationEngine {
    pub fn new(rate_limit_rps: f64, burst_capacity: f64) -> Self {
        Self {
            allowlist: DashMap::new(),
            denylist: DashMap::new(),
            temp_blocks: DashMap::new(),
            buckets: DashMap::new(),
            audit_log: Mutex::new(VecDeque::with_capacity(1000)),
            rate_limit_rps: rate_limit_rps.max(1.0),
            burst_capacity: burst_capacity.max(1.0),
            max_buckets: 100_000,
        }
    }

    pub fn allowlist_add(&self, ip: impl Into<String>) {
        let ip = ip.into();
        self.denylist.remove(&ip);
        self.temp_blocks.remove(&ip);
        self.allowlist.insert(ip, ());
    }

    pub fn is_allowlisted(&self, ip: &str) -> bool {
        self.allowlist.contains_key(ip)
    }

    pub fn denylist_add(&self, ip: impl Into<String>) {
        let ip = ip.into();
        if self.allowlist.contains_key(&ip) {
            return;
        }
        self.denylist.insert(ip, ());
    }

    pub fn block_ip(&self, ip: impl Into<String>, duration_ms: u64, now_ms: u64, reason: &str) {
        let ip = ip.into();
        if self.allowlist.contains_key(&ip) {
            return;
        }
        self.temp_blocks
            .insert(ip.clone(), now_ms.saturating_add(duration_ms));
        self.record_audit(now_ms, ip, Action::BlockIp, reason);
    }

    pub fn unblock_ip(&self, ip: &str, now_ms: u64) -> bool {
        let removed_temp = self.temp_blocks.remove(ip).is_some();
        let removed_deny = self.denylist.remove(ip).is_some();
        if removed_temp || removed_deny {
            self.record_audit(
                now_ms,
                ip.to_string(),
                Action::Allow,
                "Manual unblock / rollback",
            );
            true
        } else {
            false
        }
    }

    pub fn flush_blocks(&self, now_ms: u64) {
        self.temp_blocks.clear();
        self.denylist.clear();
        self.record_audit(
            now_ms,
            "*".to_string(),
            Action::Allow,
            "Flushed all active blocks",
        );
    }

    pub fn active_blocks(&self, now_ms: u64) -> Vec<String> {
        self.temp_blocks.retain(|_, exp| *exp > now_ms);
        let mut out: Vec<String> = self.temp_blocks.iter().map(|e| e.key().clone()).collect();
        for e in self.denylist.iter() {
            if !out.contains(e.key()) {
                out.push(e.key().clone());
            }
        }
        out
    }

    pub fn evaluate(&self, ip: &str, now_ms: u64, mode: PolicyMode) -> Action {
        if self.allowlist.contains_key(ip) {
            return Action::Allow;
        }
        if mode == PolicyMode::Monitor {
            return Action::Allow;
        }
        if self.denylist.contains_key(ip) {
            return Action::BlockIp;
        }
        if let Some(exp) = self.temp_blocks.get(ip) {
            if *exp > now_ms {
                return Action::BlockIp;
            }
            drop(exp);
            self.temp_blocks.remove(ip);
        }

        // Bounded bucket eviction to prevent unbounded memory growth under IP rotation
        if !self.buckets.contains_key(ip) && self.buckets.len() >= self.max_buckets {
            let evict_key = self.buckets.iter().next().map(|e| e.key().clone());
            if let Some(k) = evict_key {
                self.buckets.remove(&k);
            }
        }
        // Token-bucket rate limit
        let mut bucket = self.buckets.entry(ip.to_string()).or_insert(TokenBucket {
            tokens: self.burst_capacity,
            last_refill_ms: now_ms,
        });
        let elapsed_secs = (now_ms.saturating_sub(bucket.last_refill_ms) as f64) / 1000.0;
        bucket.tokens =
            (bucket.tokens + elapsed_secs * self.rate_limit_rps).min(self.burst_capacity);
        bucket.last_refill_ms = now_ms;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Action::Allow
        } else {
            Action::RateLimit
        }
    }

    pub fn audit_log(&self, limit: usize) -> Vec<MitigationAuditEntry> {
        self.audit_log
            .lock()
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect()
    }

    fn record_audit(&self, timestamp_ms: u64, source_ip: String, action: Action, reason: &str) {
        let mut guard = self.audit_log.lock();
        if guard.len() >= 1000 {
            guard.pop_front();
        }
        guard.push_back(MitigationAuditEntry {
            timestamp_ms,
            source_ip,
            action,
            reason: reason.to_string(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_allowlist_precedence_and_temp_block_expiry() {
        let eng = MitigationEngine::new(10.0, 2.0);
        eng.allowlist_add("10.0.0.1");
        eng.block_ip("10.0.0.1", 5000, 1000, "test");
        assert_eq!(
            eng.evaluate("10.0.0.1", 2000, PolicyMode::Strict),
            Action::Allow
        );

        eng.block_ip("10.0.0.2", 1000, 1000, "flood");
        assert_eq!(
            eng.evaluate("10.0.0.2", 1500, PolicyMode::Adaptive),
            Action::BlockIp
        );
        assert_eq!(
            eng.evaluate("10.0.0.2", 2500, PolicyMode::Adaptive),
            Action::Allow
        );
    }

    #[test]
    fn test_token_bucket_rate_limit() {
        let eng = MitigationEngine::new(1.0, 2.0);
        assert_eq!(
            eng.evaluate("1.2.3.4", 1000, PolicyMode::Adaptive),
            Action::Allow
        );
        assert_eq!(
            eng.evaluate("1.2.3.4", 1000, PolicyMode::Adaptive),
            Action::Allow
        );
        assert_eq!(
            eng.evaluate("1.2.3.4", 1000, PolicyMode::Adaptive),
            Action::RateLimit
        );
    }
}
