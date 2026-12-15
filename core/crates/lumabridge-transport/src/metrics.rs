// Copyright 2026 LumaBridge Display Contributors
// SPDX-License-Identifier: Apache-2.0

//! Live transport congestion snapshots and AIMD adaptive bitrate controller (`ADR-0005` §1.3).

/// Live metrics snapshot exposed by active `LumaBridge` transport connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CongestionSnapshot {
    pub rtt_us: u64,
    pub packet_loss_ppm: u32,
    pub cwnd_bytes: u64,
    pub pacing_rate_bps: u64,
    pub effective_lbwp_packet_budget: usize,
    pub tx_queue_frames: usize,
    pub tx_queue_bytes: usize,
    pub dropped_stale_frames: u64,
    pub dropped_broken_gop_frames: u64,
    pub idr_requests_emitted: u64,
    pub protected_blanks_sent: u64,
    pub datagrams_sent: u64,
    pub datagrams_received: u64,
    pub stream_media_records_sent: u64,
    pub stream_media_records_received: u64,
}

/// AIMD congestion-driven target bitrate controller (`min_bps..=max_bps`) with
/// decrease hysteresis and ceiling-aware probing damping to prevent sawtooth collapse.
#[derive(Debug, Clone)]
pub struct BitrateAdvisor {
    min_bps: u64,
    max_bps: u64,
    current_bps: u64,
    last_adjust_us: u64,
    min_adjust_interval_us: u64,
    last_decrease_us: u64,
    last_increase_us: u64,
    last_loss_bps: Option<u64>,
    decrease_cooldown_us: u64,
    increase_cooldown_us: u64,
    clean_intervals: u32,
}

impl BitrateAdvisor {
    /// Construct a bitrate advisor bounded by `[min_bps, max_bps]` starting at `initial_bps`.
    #[must_use]
    pub const fn new(min_bps: u64, initial_bps: u64, max_bps: u64) -> Self {
        let clamped_init = if initial_bps < min_bps {
            min_bps
        } else if initial_bps > max_bps {
            max_bps
        } else {
            initial_bps
        };
        Self {
            min_bps,
            max_bps,
            current_bps: clamped_init,
            last_adjust_us: 0,
            min_adjust_interval_us: 100_000,
            last_decrease_us: 0,
            last_increase_us: 0,
            last_loss_bps: None,
            decrease_cooldown_us: 350_000,
            increase_cooldown_us: 250_000,
            clean_intervals: 0,
        }
    }

    #[must_use]
    pub const fn current_bitrate_bps(&self) -> u64 {
        self.current_bps
    }

    /// Configured cooldown window between consecutive bitrate adjustments.
    #[must_use]
    pub const fn min_adjust_interval_us(&self) -> u64 {
        self.min_adjust_interval_us
    }

    /// Returns `true` when `BitrateAdvisor::update` is within its post-adjustment cooldown
    /// and will return `None` without inspecting congestion snapshots.
    #[must_use]
    pub const fn is_in_cooldown(&self, now_us: u64) -> bool {
        self.last_adjust_us != 0
            && now_us.saturating_sub(self.last_adjust_us) < self.min_adjust_interval_us
    }

    /// Update recommended bitrate from transport telemetry (`packet_loss_ppm`, RTT, TX queue depth,
    /// and any encoder/backpressure drops). Returns `Some(new_bps)` when a significant change occurs.
    pub fn update(&mut self, snap: &CongestionSnapshot, now_us: u64) -> Option<u64> {
        if self.last_adjust_us != 0
            && now_us.saturating_sub(self.last_adjust_us) < self.min_adjust_interval_us
        {
            return None;
        }
        let prev = self.current_bps;
        let heavy_congestion =
            snap.packet_loss_ppm >= 20_000 || snap.tx_queue_frames >= 3 || snap.rtt_us >= 80_000;
        let mild_congestion =
            snap.packet_loss_ppm >= 2_500 || snap.tx_queue_frames >= 2 || snap.rtt_us >= 45_000;

        if heavy_congestion || mild_congestion {
            self.clean_intervals = 0;
            let can_decrease = self.last_decrease_us == 0
                || now_us.saturating_sub(self.last_decrease_us) >= self.decrease_cooldown_us;
            if can_decrease {
                self.last_loss_bps = Some(prev);
                let factor = if heavy_congestion { 75 } else { 90 };
                self.current_bps =
                    (self.current_bps.saturating_mul(factor) / 100).max(self.min_bps);
                self.last_decrease_us = now_us;
            }
        } else {
            self.clean_intervals = self.clean_intervals.saturating_add(1);
            let can_increase = self.last_increase_us == 0
                || now_us.saturating_sub(self.last_increase_us) >= self.increase_cooldown_us;
            if self.clean_intervals >= 3 && can_increase {
                let base_step = (self.current_bps / 40).clamp(150_000, 500_000);
                let step = match self.last_loss_bps {
                    Some(cap)
                        if self.current_bps >= (cap.saturating_mul(85) / 100)
                            && self.current_bps < cap =>
                    {
                        (base_step / 2).max(100_000)
                    }
                    Some(cap) if self.current_bps >= cap && self.clean_intervals >= 12 => {
                        self.last_loss_bps = None;
                        base_step
                    }
                    _ => base_step,
                };
                self.current_bps = self.current_bps.saturating_add(step).min(self.max_bps);
                self.last_increase_us = now_us;
            }
        }

        if self.current_bps == prev {
            None
        } else {
            self.last_adjust_us = now_us;
            Some(self.current_bps)
        }
    }
}
