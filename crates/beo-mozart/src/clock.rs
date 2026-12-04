//! Beolink Multiroom clock module.
//!
//! Provides `BridgeClock`: a monotonic clock anchored to a caller-supplied
//! epoch (nanoseconds). `Session` uses `SessionConfig::epoch_ns` when the
//! caller sets it, and then does not observe the grandmaster. Otherwise it
//! takes the epoch from the current PTP grandmaster
//! ([`ptp_master::observe_grandmaster_on`][crate::ptp_master]) before the
//! session (code-derived) and, when none is seen, uses
//! [`ptp_master::DEFAULT_EPOCH_NS`][crate::ptp_master]
//! (fallback untested on hardware). Whether a speaker accepts a different
//! epoch is not established (docs/ptp-clock.md, "Epoch Adoption").
//!
//! ## Clock domains
//!
//! | Domain | Encoding | Used by |
//! |--------|----------|---------|
//! | PTP nanoseconds | flat `u64` ns | RTP BEDE extension ID=1 |
//! | SPTP packed | `(sec << 32) \| frac_ns` | SPTP Sync/Follow_Up at port 3195 |
//!
//! The SPTP packed format is **not** NTP (which uses 2^32 fractional seconds)
//! and is **not** raw nanoseconds. Reading the packed value as a flat `u64`
//! nanosecond counter produces an apparent `~4.295×` rate — this is a
//! well-known misinterpretation (`2^32 / 10^9 ≈ 4.295`).

use std::time::Instant;

/// Monotonic clock anchored to a session-specific PTP epoch.
///
/// Create with [`BridgeClock::new`], passing the epoch observed with
/// `ptp_master::observe_grandmaster_on` on the sockets from
/// `ptp_master::PtpSockets`. All timestamp methods are pure computation —
/// no I/O, no locking.
pub struct BridgeClock {
    /// Session epoch in nanoseconds (from the observed grandmaster).
    epoch_ns: u64,
    /// Monotonic anchor set at construction time.
    start_mono: Instant,
}

impl BridgeClock {
    /// Create a new clock anchored to the given epoch.
    ///
    /// `Session` passes `SessionConfig::epoch_ns` when the caller sets it
    /// (no grandmaster observation then). Otherwise it passes the current PTP
    /// grandmaster's epoch in nanoseconds, obtained via
    /// [`ptp_master::observe_grandmaster_on`][crate::ptp_master] (on
    /// [`ptp_master::PtpSockets`][crate::ptp_master]), or
    /// [`ptp_master::DEFAULT_EPOCH_NS`][crate::ptp_master] when none is
    /// seen (fallback untested on hardware). Whether a speaker accepts a
    /// different epoch is not established (docs/ptp-clock.md, "Epoch
    /// Adoption"); the capture shows a grandmaster clock of 1,520 s at its
    /// start, and what that value counts is not established.
    pub fn new(epoch_ns: u64) -> Self {
        Self {
            epoch_ns,
            start_mono: Instant::now(),
        }
    }

    /// Current PTP clock value in nanoseconds.
    ///
    /// Returns `epoch_ns + elapsed_since_construction`. This is a 1×
    /// real-time clock from the session epoch.
    pub fn get_ptp_ns(&self) -> u64 {
        let elapsed_ns = self.start_mono.elapsed().as_nanos() as u64;
        self.epoch_ns + elapsed_ns
    }

    /// Current SPTP timestamp in packed `(sec << 32) | frac_ns` format.
    ///
    /// The upper 32 bits contain whole seconds; the lower 32 bits contain
    /// sub-second nanoseconds (0 .. 999_999_999). This is the wire format
    /// expected in bytes 36..44 of SPTP Sync and Follow_Up messages.
    ///
    /// To decode: `sec = value >> 32; frac_ns = value & 0xFFFF_FFFF; wall_ns = sec * 1_000_000_000 + frac_ns`.
    pub fn get_sptp_packed(&self) -> u64 {
        let ptp_ns = self.get_ptp_ns();
        let sec = ptp_ns / 1_000_000_000;
        let frac = ptp_ns % 1_000_000_000;
        (sec << 32) | frac
    }

    /// Encode a PTP nanosecond value as a 10-byte BEDE extension field.
    ///
    /// The first two bytes are the constant `[0x03, 0xF9]` (constant in all
    /// 7,042 RTP packets of the shipped reference capture). The remaining 8
    /// bytes are the nanosecond value as a big-endian `u64`.
    pub fn ns_to_ptp_bytes(ns: u64) -> [u8; 10] {
        let ns_bytes = ns.to_be_bytes();
        [
            0x03,
            0xF9,
            ns_bytes[0],
            ns_bytes[1],
            ns_bytes[2],
            ns_bytes[3],
            ns_bytes[4],
            ns_bytes[5],
            ns_bytes[6],
            ns_bytes[7],
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bridge_clock_new_epoch() {
        // BridgeClock::new(epoch_ns) stores the epoch correctly
        let epoch = 1_500_000_000_000u64;
        let clock = BridgeClock::new(epoch);
        // get_ptp_ns() must be >= epoch immediately after construction
        let ptp = clock.get_ptp_ns();
        assert!(
            ptp >= epoch,
            "get_ptp_ns() must be >= epoch_ns immediately after construction. Got {ptp}, epoch={epoch}"
        );
    }

    #[test]
    fn test_bridge_clock_get_ptp_ns_returns_at_least_epoch() {
        let epoch = 42_000_000_000_000u64;
        let clock = BridgeClock::new(epoch);
        let ptp = clock.get_ptp_ns();
        assert!(
            ptp >= epoch,
            "get_ptp_ns() must return value >= epoch. Got {ptp}, expected >= {epoch}"
        );
    }

    #[test]
    fn test_bridge_clock_get_sptp_packed_format() {
        // SPTP packed: upper 32 bits = seconds, lower 32 bits = sub-second ns
        let epoch = 42_000_500_000_000u64; // 42000.5 seconds
        let clock = BridgeClock::new(epoch);
        let packed = clock.get_sptp_packed();
        let sec = packed >> 32;
        let frac = packed & 0xFFFF_FFFF;
        assert_eq!(sec, 42000, "SPTP upper 32 bits must be whole seconds");
        assert!(
            frac >= 500_000_000,
            "SPTP lower 32 bits must carry sub-second ns. Got {frac}, expected >= 500_000_000"
        );
        assert!(
            frac < 1_000_000_000,
            "SPTP frac_ns must be < 1_000_000_000, got {frac}"
        );
    }

    #[test]
    fn test_bridge_clock_sptp_packed_seconds_match_ptp() {
        let epoch = 42_000_000_000_000u64;
        let clock = BridgeClock::new(epoch);
        let ptp = clock.get_ptp_ns();
        let packed = clock.get_sptp_packed();
        let ptp_sec = ptp / 1_000_000_000;
        let sptp_sec = packed >> 32;
        assert_eq!(
            ptp_sec, sptp_sec,
            "SPTP seconds must match PTP seconds. PTP={ptp_sec}s, SPTP_sec={sptp_sec}"
        );
    }

    #[test]
    fn test_sptp_roundtrip() {
        // Decoding the packed value must recover the original nanosecond clock
        // within 1 ms tolerance (any elapsed time between the two calls).
        let clock = BridgeClock::new(1_467_770_825_500);
        let packed = clock.get_sptp_packed();
        let sec = packed >> 32;
        let frac_ns = packed & 0xFFFF_FFFF;
        let reconstructed = sec * 1_000_000_000 + frac_ns;
        let ptp = clock.get_ptp_ns();
        let diff = reconstructed.abs_diff(ptp);
        assert!(
            diff < 1_000_000,
            "SPTP roundtrip must be within 1 ms. diff={diff}ns"
        );
    }

    #[test]
    fn test_ns_to_ptp_bytes_prefix() {
        // First two bytes must always be 0x03, 0xF9 (verified in session-lifecycle.pcap)
        let bytes = BridgeClock::ns_to_ptp_bytes(42_000_000_000_000);
        assert_eq!(bytes[0], 0x03, "BEDE PTP prefix byte[0] must be 0x03");
        assert_eq!(bytes[1], 0xF9, "BEDE PTP prefix byte[1] must be 0xF9");
    }

    #[test]
    fn test_ns_to_ptp_bytes_length() {
        let bytes = BridgeClock::ns_to_ptp_bytes(0);
        assert_eq!(
            bytes.len(),
            10,
            "ns_to_ptp_bytes must produce exactly 10 bytes"
        );
    }

    #[test]
    fn test_ns_to_ptp_bytes_roundtrip() {
        // The 8 payload bytes (bytes[2..10]) must encode the ns value as big-endian u64
        let ns: u64 = 0xDEAD_BEEF_CAFE_1234;
        let bytes = BridgeClock::ns_to_ptp_bytes(ns);
        let recovered = u64::from_be_bytes([
            bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
        ]);
        assert_eq!(
            recovered, ns,
            "BEDE PTP bytes[2..10] must encode ns as big-endian u64"
        );
    }
}
