use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::ssl::LocationPattern;

/// Standard bandwidth + RTT latency + jitter presets matching the Phase 2 architecture spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThrottlePreset {
    #[serde(alias = "3g")]
    ThreeG,
    #[serde(alias = "slow_4g")]
    SlowFourG,
    #[serde(alias = "fast_4g")]
    FastFourG,
    HighLatency,
    Custom,
}

impl ThrottlePreset {
    /// Expands a named preset into its canonical [`ThrottleProfile`].
    pub fn to_profile(self) -> ThrottleProfile {
        match self {
            Self::ThreeG => ThrottleProfile {
                preset: Self::ThreeG,
                downlink_kbps: Some(750),
                uplink_kbps: Some(250),
                latency_ms: 100,
                jitter_ms: 20,
            },
            Self::SlowFourG => ThrottleProfile {
                preset: Self::SlowFourG,
                downlink_kbps: Some(4_000),
                uplink_kbps: Some(1_500),
                latency_ms: 60,
                jitter_ms: 15,
            },
            Self::FastFourG => ThrottleProfile {
                preset: Self::FastFourG,
                downlink_kbps: Some(18_000),
                uplink_kbps: Some(6_000),
                latency_ms: 25,
                jitter_ms: 5,
            },
            Self::HighLatency => ThrottleProfile {
                preset: Self::HighLatency,
                downlink_kbps: Some(10_000),
                uplink_kbps: Some(5_000),
                latency_ms: 400,
                jitter_ms: 60,
            },
            Self::Custom => ThrottleProfile {
                preset: Self::Custom,
                downlink_kbps: None,
                uplink_kbps: None,
                latency_ms: 0,
                jitter_ms: 0,
            },
        }
    }
}

/// Bandwidth (`kbps`, `1 kbps = 125 B/s`) + RTT latency + jitter parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThrottleProfile {
    pub preset: ThrottlePreset,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downlink_kbps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uplink_kbps: Option<u64>,
    #[serde(default)]
    pub latency_ms: u32,
    #[serde(default)]
    pub jitter_ms: u32,
}

impl Default for ThrottleProfile {
    fn default() -> Self {
        ThrottlePreset::FastFourG.to_profile()
    }
}

impl ThrottleProfile {
    /// Returns the effective normalized profile (expanding built-in presets and clamping bounds).
    pub fn normalized(&self) -> Self {
        let mut p = if self.preset == ThrottlePreset::Custom {
            self.clone()
        } else {
            self.preset.to_profile()
        };
        p.latency_ms = p.latency_ms.min(30_000);
        p.jitter_ms = p.jitter_ms.min(5_000);
        p.downlink_kbps = p.downlink_kbps.filter(|&v| v > 0);
        p.uplink_kbps = p.uplink_kbps.filter(|&v| v > 0);
        p
    }

    pub fn downlink_bytes_per_sec(&self) -> Option<u64> {
        let norm = self.normalized();
        norm.downlink_kbps.map(|k| k.saturating_mul(125).max(1))
    }

    pub fn uplink_bytes_per_sec(&self) -> Option<u64> {
        let norm = self.normalized();
        norm.uplink_kbps.map(|k| k.saturating_mul(125).max(1))
    }
}

/// Per-host Throttle rule binding one or more host patterns to a shared [`ThrottleProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThrottleRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub hosts: Vec<LocationPattern>,
    pub profile: ThrottleProfile,
}

fn default_true() -> bool {
    true
}

/// Global and per-host Throttle configuration stored in [`crate::RuleSetConfig`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThrottleConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub default_profile: ThrottleProfile,
    #[serde(default)]
    pub only_selected_hosts: bool,
    #[serde(default)]
    pub selected_hosts: Vec<LocationPattern>,
    #[serde(default)]
    pub rules: Vec<ThrottleRule>,
}

/// Lock-free shared GCRA token bucket enforcing bandwidth rate limits across concurrent streams.
pub struct TokenBucket {
    epoch: Instant,
    bytes_per_sec: u64,
    burst_us: u64,
    next_free_us: AtomicU64,
}

impl TokenBucket {
    pub fn new(bytes_per_sec: u64) -> Self {
        let bps = bytes_per_sec.max(1);
        let max_burst = (bps / 10).clamp(1_460, 65_536);
        let burst_us = ((max_burst as u128) * 1_000_000 / (bps as u128)) as u64;
        Self {
            epoch: Instant::now(),
            bytes_per_sec: bps,
            burst_us,
            next_free_us: AtomicU64::new(0),
        }
    }

    pub fn bytes_per_sec(&self) -> u64 {
        self.bytes_per_sec
    }

    /// Reserves `bytes` from the shared bucket and returns the duration the caller must wait.
    pub fn reserve(&self, bytes: usize) -> Duration {
        if bytes == 0 {
            return Duration::ZERO;
        }
        let cost_us = ((bytes as u128) * 1_000_000 / (self.bytes_per_sec as u128)) as u64;
        let now_us = self.epoch.elapsed().as_micros() as u64;
        let floor_us = now_us.saturating_sub(self.burst_us);

        loop {
            let prev = self.next_free_us.load(Ordering::Acquire);
            let base = prev.max(floor_us);
            let next = base.saturating_add(cost_us);
            if self
                .next_free_us
                .compare_exchange_weak(prev, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return if base > now_us {
                    Duration::from_micros(base - now_us)
                } else {
                    Duration::ZERO
                };
            }
        }
    }
}

/// Shared compiled throttle handle reused by all concurrent connections matching the same rule.
pub struct CompiledThrottleHandle {
    pub id: String,
    pub downlink: Option<Arc<TokenBucket>>,
    pub uplink: Option<Arc<TokenBucket>>,
    pub latency_ms: u32,
    pub jitter_ms: u32,
}

impl CompiledThrottleHandle {
    pub fn new(
        id: String,
        profile: &ThrottleProfile,
        reuse_down: Option<Arc<TokenBucket>>,
        reuse_up: Option<Arc<TokenBucket>>,
    ) -> Self {
        let norm = profile.normalized();
        let down_bps = norm.downlink_kbps.map(|k| k.saturating_mul(125).max(1));
        let up_bps = norm.uplink_kbps.map(|k| k.saturating_mul(125).max(1));

        let downlink = down_bps.map(|bps| {
            reuse_down
                .filter(|b| b.bytes_per_sec() == bps)
                .unwrap_or_else(|| Arc::new(TokenBucket::new(bps)))
        });
        let uplink = up_bps.map(|bps| {
            reuse_up
                .filter(|b| b.bytes_per_sec() == bps)
                .unwrap_or_else(|| Arc::new(TokenBucket::new(bps)))
        });

        Self {
            id,
            downlink,
            uplink,
            latency_ms: norm.latency_ms,
            jitter_ms: norm.jitter_ms,
        }
    }

    /// Samples a one-way delay `(latency_ms / 2) +/- (jitter_ms / 2)` clamped to `>= 0`.
    pub fn sample_half_rtt_delay(&self, seed: u64) -> Duration {
        if self.latency_ms == 0 && self.jitter_ms == 0 {
            return Duration::ZERO;
        }
        let base_us = (self.latency_ms as i64) * 500;
        let half_jitter_us = (self.jitter_ms as i64) * 500;
        let jitter_us = if half_jitter_us > 0 {
            // Deterministic SplitMix64 mixing so callers stay lock-free and allocation-free.
            let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let span = (half_jitter_us as u64).saturating_mul(2).saturating_add(1);
            (z % span) as i64 - half_jitter_us
        } else {
            0
        };
        let total_us = (base_us + jitter_us).max(0) as u64;
        Duration::from_micros(total_us)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_byte_rates_match_spec() {
        let p3g = ThrottlePreset::ThreeG.to_profile();
        assert_eq!(p3g.downlink_bytes_per_sec(), Some(93_750));
        assert_eq!(p3g.uplink_bytes_per_sec(), Some(31_250));
        assert_eq!(p3g.latency_ms, 100);
        assert_eq!(p3g.jitter_ms, 20);

        let ps4g = ThrottlePreset::SlowFourG.to_profile();
        assert_eq!(ps4g.downlink_bytes_per_sec(), Some(500_000));
        assert_eq!(ps4g.uplink_bytes_per_sec(), Some(187_500));

        let pf4g = ThrottlePreset::FastFourG.to_profile();
        assert_eq!(pf4g.downlink_bytes_per_sec(), Some(2_250_000));
        assert_eq!(pf4g.uplink_bytes_per_sec(), Some(750_000));

        let hl = ThrottlePreset::HighLatency.to_profile();
        assert_eq!(hl.latency_ms, 400);
        assert_eq!(hl.jitter_ms, 60);
    }

    #[test]
    fn token_bucket_paces_concurrent_reservations() {
        let bucket = TokenBucket::new(100_000); // 100 KB/s, burst 10 KB (100 ms)
        assert_eq!(bucket.reserve(5_000), Duration::ZERO);
        let wait1 = bucket.reserve(20_000);
        let wait2 = bucket.reserve(10_000);
        assert!(wait2 > wait1, "subsequent reservation must wait longer");
        assert!(wait2 >= Duration::from_millis(140));
    }

    #[test]
    fn half_rtt_delay_respects_jitter_bounds() {
        let handle = CompiledThrottleHandle::new(
            "test".to_string(),
            &ThrottlePreset::ThreeG.to_profile(),
            None,
            None,
        );
        for seed in 0..64u64 {
            let d = handle.sample_half_rtt_delay(seed);
            assert!(
                d >= Duration::from_millis(40) && d <= Duration::from_millis(60),
                "sampled delay {d:?} outside [40ms, 60ms]"
            );
        }
    }
}
