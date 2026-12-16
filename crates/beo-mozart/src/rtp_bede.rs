//! RTP/BEDE audio packet assembly.
//!
//! This module assembles the RTP packets used for Beolink Multiroom audio
//! transport. Each packet carries an LC3plus HR payload (PT=97) and a fixed
//! 32-byte BEDE (RFC 5285 one-byte header) extension containing:
//!
//! - Extension ID 1: 10-byte PTP timestamp (`[0x03, 0xF9]` prefix + 8-byte nanoseconds)
//! - Extension ID 2: 1-byte volume level
//! - Extension ID 3: 1-byte flags
//!
//! ## Packet Layout
//!
//! ```text
//! Bytes  0-1:   0x90 0x61  (RTP V=2, X=1 extension, PT=97 LC3plus)
//! Bytes  2-3:   sequence number (big-endian u16)
//! Bytes  4-7:   timestamp (big-endian u32, 1 MHz clock = ptp_ns / 1000)
//! Bytes  8-11:  SSRC (big-endian u32)
//! Bytes 12-15:  0xBEDE 0x0004 (RFC 5285 profile, 4 extension words = 16 bytes)
//! Byte   16:    0x19 (ID=1, L=9 → 10 bytes follow)
//! Bytes 17-26:  10-byte PTP presentation timestamp [0x03, 0xF9, ns_be_u64]
//! Byte   27:    0x20 (ID=2, L=0 → 1 byte follows)
//! Byte   28:    volume
//! Byte   29:    0x30 (ID=3, L=0 → 1 byte follows)
//! Byte   30:    flags
//! Byte   31:    0x00 (padding to 4-byte alignment)
//! Bytes 32..:   LC3plus HR payload
//! ```
//!
//! ## RTP Clock
//!
//! The RTP timestamp runs in the 1 MHz domain: each 10 ms frame increments
//! the timestamp by `RTP_CLOCK_INC = 10_000`. The timestamp value is computed
//! as `ptp_ns / 1000`, truncated to a `u32`.
//!
//! ## BEDE Extension
//!
//! The BEDE prefix `[0x03, 0xF9]` is constant across all 7,042 RTP packets of
//! the shipped reference capture (`captures/session-lifecycle.pcap`); its
//! meaning is not established (see [`BEDE_PREFIX`]). The 8 bytes that follow
//! encode the PTP nanosecond counter as a big-endian `u64`.
//!
//! The async `run_rtp_sender` function (behind the `tokio` feature) drives the
//! UDP send loop at 100 packets/second (10 ms frames).
//!
//! ## Presentation timing
//!
//! The native leader stamps the BEDE ID=1 value at about its own SPTP clock minus
//! about 4 ms (-4.56 ms against the Sync values, -4.14 ms against the Follow_Up
//! values; minimum-delay envelope over the reference capture, constant over the
//! session) and adds no render delay. This crate stamps a counter seeded at the
//! clock plus `lead_ms` (a negative lead seeds it below the clock) and advanced
//! 10 ms per packet (code-derived). Measured
//! with a lead of 0 on 2026-12-04 against a Beosound Level 6476, firmware
//! 6.5.0.26, the stamp is -0.75 ms against the sender's own SPTP replies
//! (envelope) and -1.3 ms (median), with no drift. The crate does not reproduce
//! the native -4 ms, because its cause is unknown.
//!
//! The listener plays at stamp + L. L is the speaker's own value: it is not on the
//! wire and was not measured. The render-delay parameters of this module are
//! deprecated (pass 0); the lead (`SessionConfig::lead_ms` for `Session`, `lead_ms`
//! of `run_rtp_sender_with_lead_signed` or `run_rtp_sender_with_lead`, or
//! `beo-stream --lead-ms`) is the way to shift playout time. `Session` uses
//! `SessionConfig::lead_ms`, default 0. The lead ranges from [`MIN_LEAD_MS`] to
//! [`MAX_LEAD_MS`]; negative leads of -250 and -500 were measured on one Beosound
//! Level 6476 (2026-12-15, see `SessionConfig::lead_ms`), larger magnitudes are
//! untested on hardware.
//!
//! Reproduce the figures with `python3 -I tools/bede_lead.py <capture.pcap>`;
//! details in docs/rtp-bede.md, Render Delay Compensation.

use std::sync::atomic::AtomicU64;

#[cfg(feature = "tokio")]
use std::sync::atomic::Ordering;
#[cfg(feature = "tokio")]
use std::sync::Arc;

#[cfg(feature = "tokio")]
use crate::clock::BridgeClock;

/// Fixed size of the RTP header (12 bytes) + BEDE extension (20 bytes) = 32 bytes.
pub const RTP_HEADER_SIZE: usize = 32;

/// BEDE extension ID=1 prefix: constant `[0x03, 0xF9]` in all 7,042 packets of the
/// shipped capture.
///
/// Bytes 0-1 of the 10-byte PTP timestamp field in the BEDE extension. Its meaning
/// is not established. Dynastrom patent US10979757B2 describes a segmented time (a
/// segment number plus an audio presentation time), a similar structure, but
/// whether this prefix is such a segment number is not shown (README, "The 0x03F9
/// prefix").
pub const BEDE_PREFIX: [u8; 2] = [0x03, 0xF9];

/// RTP clock increment per 10 ms frame (1 MHz clock domain).
///
/// `RTP_CLOCK_INC = PTP_NS_PER_FRAME / 1000 = 10_000_000 / 1000 = 10_000`
pub const RTP_CLOCK_INC: u64 = 10_000;

/// Duration of one LC3plus HR frame in nanoseconds (10 ms).
pub const PTP_NS_PER_FRAME: u64 = 10_000_000;

/// Default volume byte: `0x28` in all 7,042 packets of the shipped capture (the
/// meaning as a volume level is an inference, README "RTP BEDE header extensions").
pub const VOLUME_BYTE: u8 = 0x28;

/// Default flags byte (library default, code-derived). In the shipped capture the
/// flags byte is `0x00` in 5,410 packets and `0x01` in one contiguous run of 1,632
/// packets that covers the pause; the meaning of `0x01` is not established.
pub const FLAGS_BYTE: u8 = 0x00;

/// LC3plus HR payload type (PT=97).
pub const PAYLOAD_TYPE_LC3PLUS: u8 = 97;

/// LC3plus HR silence frame (156 bytes, mono, 48 kHz / 10 ms).
///
/// Generated by encoding 480 zero-valued PCM samples through the LC3plus HR
/// encoder. It equals, byte for byte, each half of the repeated pause payload in
/// the reference capture (docs/rtp-bede.md, Stream Behavior). The frame is mostly
/// zero with 6 nonzero bytes at the tail (LC3plus bitstream structure). With the
/// `codec-lc3plus` feature, `codec::Lc3PlusEncoder` reproduces it on every frame of
/// zero input from a fresh encoder (test in `codec`).
///
/// For stereo (dual mono), concatenate two copies: `[SILENCE_FRAME; 2]` =
/// `codec::STEREO_FRAME_BYTES` (312) bytes.
pub const SILENCE_FRAME: [u8; 156] = {
    let mut frame = [0u8; 156];
    frame[148] = 0x1c;
    frame[149] = 0x12;
    frame[150] = 0x7c;
    frame[151] = 0xa5;
    frame[152] = 0x06;
    frame[153] = 0x80;
    frame
};

/// Default SSRC for the Beolink Multiroom RTP stream.
///
/// Encodes ASCII "MOZ\x52" (MOZ + 'R') as a 32-bit big-endian constant.
pub const SSRC: u32 = 0x4D4F5A52;

/// Encode a PTP nanosecond value as a 10-byte BEDE extension field.
///
/// Format: `[0x03, 0xF9, ns_byte0, ns_byte1, ..., ns_byte7]`
///
/// The first two bytes are the constant `BEDE_PREFIX`. The remaining 8 bytes
/// encode `ns` as a big-endian `u64`. This is the encoding for BEDE extension
/// ID=1 (PTP presentation timestamp) in the RTP packet.
///
/// # Example
///
/// ```
/// use beo_mozart::rtp_bede::ns_to_ptp_bytes;
/// let bytes = ns_to_ptp_bytes(0);
/// assert_eq!(bytes[0], 0x03);
/// assert_eq!(bytes[1], 0xF9);
/// assert_eq!(bytes.len(), 10);
/// ```
pub fn ns_to_ptp_bytes(ns: u64) -> [u8; 10] {
    let ns_bytes = ns.to_be_bytes();
    [
        BEDE_PREFIX[0],
        BEDE_PREFIX[1],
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

/// Compute the RTP timestamp from a PTP nanosecond counter.
///
/// Converts the PTP nanosecond clock domain to the 1 MHz RTP clock by dividing
/// by 1000 and truncating to `u32`. This matches the relationship:
/// `rtp_ts = ptp_counter_ns / 1000`.
///
/// # Example
///
/// ```
/// use beo_mozart::rtp_bede::compute_rtp_ts;
/// assert_eq!(compute_rtp_ts(10_000_000), 10_000);
/// assert_eq!(compute_rtp_ts(0), 0);
/// ```
pub fn compute_rtp_ts(ptp_counter_ns: u64) -> u32 {
    (ptp_counter_ns / 1000) as u32
}

/// Compute the BEDE PTP bytes with an added render delay offset.
///
/// Adds `render_delay_ms * 1_000_000` nanoseconds to `ptp_counter_ns`
/// before encoding as a 10-byte BEDE extension field.
///
/// **Deprecated parameter `render_delay_ms`:** the native leader adds no render
/// delay to the BEDE stamp (docs/rtp-bede.md, Render Delay Compensation), and the
/// sender always passes 0. Callers pass 0; to shift playout time, seed the counter
/// with a lead via [`initial_ptp_counter_ns`].
///
/// # Example
///
/// ```
/// use beo_mozart::rtp_bede::{compute_bede_ptp_bytes, ns_to_ptp_bytes};
/// let without_delay = ns_to_ptp_bytes(10_000_000);
/// let with_delay = compute_bede_ptp_bytes(10_000_000, 10);
/// // 10 ms render delay adds 10_000_000 ns
/// assert_ne!(without_delay, with_delay);
/// // A render delay of 0 (the only value the sender uses) adds nothing
/// assert_eq!(compute_bede_ptp_bytes(10_000_000, 0), without_delay);
/// ```
pub fn compute_bede_ptp_bytes(ptp_counter_ns: u64, render_delay_ms: u32) -> [u8; 10] {
    let offset_ns = ptp_counter_ns + render_delay_ms as u64 * 1_000_000;
    ns_to_ptp_bytes(offset_ns)
}

/// Sanity limit, in milliseconds, for the optional playout lead.
///
/// This matches the `[0, 1000]` range of the legacy render-delay clamp (the
/// render-delay value is deprecated and always 0). It is a guard against typos,
/// **not** a measured hardware limit: how large a lead a speaker's scheduling window
/// accepts has not been measured. `beo-stream --lead-ms` and
/// [`SessionConfig::lead_ms`](crate::session::SessionConfig::lead_ms) accept
/// [`MIN_LEAD_MS`] to `MAX_LEAD_MS` and reject anything outside, never clamped.
pub const MAX_LEAD_MS: u32 = 1000;

/// Lower sanity limit, in milliseconds, for the optional playout lead.
///
/// Symmetric with [`MAX_LEAD_MS`], and like it a guard against typos, **not** a
/// measured hardware limit.
///
/// A lead of -X stamps each packet X ms before its send time (code-derived). The
/// speaker plays at stamp + L. L is the speaker's own value: it is not on the wire
/// and was not measured; if every late packet of the reference session was played,
/// L is at least about 250 ms (docs/rtp-bede.md, Render Delay Compensation). A lead
/// of -X therefore leaves a packet L - X instead of L to arrive.
///
/// A negative lead larger in magnitude than L makes packets arrive after their play
/// time. The expected result is dropouts or silence; that case is **untested**.
/// Leads of -250 and -500 were measured on one Beosound Level 6476 (live test,
/// 2026-12-15, firmware 6.5.0.26): the audible start moved earlier by the lead's
/// magnitude and the tone had no level drop (see
/// [`SessionConfig::lead_ms`](crate::session::SessionConfig::lead_ms)); a lead
/// beyond -500 and a Beosound Emerge are not measured. For comparison, the native
/// leader of the reference capture stamps about 4 ms behind its own SPTP clock.
///
/// `beo-stream --lead-ms` and
/// [`SessionConfig::lead_ms`](crate::session::SessionConfig::lead_ms) reject values
/// below it; they are never clamped.
pub const MIN_LEAD_MS: i32 = -1000;

/// Starting value for the sender's fixed-increment `ptp_counter_ns`, with an optional
/// playout lead.
///
/// The sender derives both the RTP timestamp ([`compute_rtp_ts`]) and the BEDE playout
/// value ([`compute_bede_ptp_bytes`]) from one counter that then advances 10 ms per
/// packet. Seeding that counter `lead_ms` ahead of the live clock therefore shifts the
/// RTP timestamp and the BEDE playout value together, and keeps the relation between
/// them identical to the no-lead case. Each packet is stamped to play `lead_ms` later
/// than the moment it is sent, which gives a receiver that honours the stamps that much
/// extra slack for late or bursty arrival, at the price of the same amount of added
/// latency.
///
/// `lead_ms == 0` returns `now_ns` unchanged, which is the default behaviour.
///
/// The BEDE stamp is therefore the send time plus `lead_ms` while the 10 ms send loop
/// keeps pace (code-derived). A lead of 0 matches the native leader, which does not
/// stamp ahead of its clock: measured with a lead of 0 on 2026-12-04 against a
/// Beosound Level 6476, firmware 6.5.0.26, the stamp is -0.75 ms against the sender's
/// own SPTP replies (envelope), with no drift (docs/rtp-bede.md, Render Delay
/// Compensation).
///
/// **Unverified tunable.** The lead is opt-in. In six alternating 0 ms / 250 ms runs
/// against a Beosound Level on 2026-11-30 it had no clear effect on the onset stutter,
/// so whether it reduces audible stutter on real hardware remains unverified.
///
/// For a negative lead use [`initial_ptp_counter_ns_signed`].
///
/// # Example
///
/// ```
/// use beo_mozart::rtp_bede::initial_ptp_counter_ns;
/// assert_eq!(initial_ptp_counter_ns(5_000_000_000, 0), 5_000_000_000);
/// assert_eq!(initial_ptp_counter_ns(5_000_000_000, 250), 5_250_000_000);
/// ```
pub fn initial_ptp_counter_ns(now_ns: u64, lead_ms: u32) -> u64 {
    seed_ptp_counter_ns(now_ns, i64::from(lead_ms))
}

/// Starting value for the sender's `ptp_counter_ns`, with a signed playout lead.
///
/// Seeds the counter like [`initial_ptp_counter_ns`], but the lead may be negative.
/// For a lead of 0 or more the result equals [`initial_ptp_counter_ns`].
///
/// A negative lead starts the counter `|lead_ms|` ms behind the clock reading, so
/// every BEDE stamp is the send time minus `|lead_ms|` while the 10 ms send loop keeps
/// pace (code-derived). The seed saturates at 0: if the clock reads less than
/// `|lead_ms|`, the seed is 0 and the effective lead is smaller in magnitude than
/// requested.
///
/// `lead_ms` is **not** range-checked here; keep it within [`MIN_LEAD_MS`] to
/// [`MAX_LEAD_MS`].
///
/// **Unverified tunable.** A negative lead has never been sent to a speaker (see
/// [`MIN_LEAD_MS`]).
///
/// # Example
///
/// ```
/// use beo_mozart::rtp_bede::initial_ptp_counter_ns_signed;
/// assert_eq!(initial_ptp_counter_ns_signed(5_000_000_000, 250), 5_250_000_000);
/// assert_eq!(initial_ptp_counter_ns_signed(5_000_000_000, -250), 4_750_000_000);
/// // Saturates at 0 instead of wrapping.
/// assert_eq!(initial_ptp_counter_ns_signed(100_000_000, -250), 0);
/// ```
pub fn initial_ptp_counter_ns_signed(now_ns: u64, lead_ms: i32) -> u64 {
    seed_ptp_counter_ns(now_ns, i64::from(lead_ms))
}

// The single place where the lead arithmetic lives: every public seed and sender
// function, signed or unsigned, goes through it (saturating, never wraps or panics).
fn seed_ptp_counter_ns(now_ns: u64, lead_ms: i64) -> u64 {
    now_ns.saturating_add_signed(lead_ms.saturating_mul(1_000_000))
}

/// Build a complete RTP/BEDE audio packet.
///
/// Constructs the 32-byte fixed header (RTP + BEDE extension) followed by
/// the audio payload. The BEDE extension encodes:
/// - ID=1: 10-byte PTP timestamp (`ptp_ts`)
/// - ID=2: 1-byte volume
/// - ID=3: 1-byte flags
///
/// # Arguments
///
/// - `seq`: RTP sequence number, incremented per packet
/// - `ts`: RTP timestamp in 1 MHz domain (`ptp_counter_ns / 1000 as u32`)
/// - `ssrc`: Synchronization source identifier (constant per session)
/// - `ptp_ts`: 10-byte BEDE PTP timestamp from [`ns_to_ptp_bytes`] or [`compute_bede_ptp_bytes`]
/// - `volume`: Volume byte (`0x28` = 40 in all 7,042 packets of the shipped capture)
/// - `flags`: Flags byte (`0x00` in 5,410 packets of the shipped capture, `0x01` in
///   one run of 1,632 packets that covers the pause)
/// - `payload`: LC3plus HR encoded audio payload
///
/// # Returns
///
/// A `Vec<u8>` of length `RTP_HEADER_SIZE + payload.len()` (32 + N bytes).
pub fn build_rtp_packet(
    seq: u16,
    ts: u32,
    ssrc: u32,
    ptp_ts: &[u8; 10],
    volume: u8,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(RTP_HEADER_SIZE + payload.len());

    // RTP fixed header (12 bytes)
    // Byte 0: V=2 (0b10), P=0, X=1 (extension), CC=0 → 0x90
    // Byte 1: M=0, PT=97 → 0x61
    pkt.push(0x90);
    pkt.push(0x61);
    pkt.extend_from_slice(&seq.to_be_bytes()); // bytes 2-3
    pkt.extend_from_slice(&ts.to_be_bytes()); // bytes 4-7
    pkt.extend_from_slice(&ssrc.to_be_bytes()); // bytes 8-11

    // RFC 5285 one-byte header extension (4 bytes: profile + length)
    // Profile: 0xBEDE (B&O BEDE magic, matches RFC 5285 §4.2)
    // Length:  0x0004 (4 extension words × 4 bytes = 16 bytes of extension data)
    pkt.push(0xBE); // byte 12
    pkt.push(0xDE); // byte 13
    pkt.push(0x00); // byte 14: length high byte
    pkt.push(0x04); // byte 15: 4 words

    // BEDE extension ID=1: PTP timestamp (10 bytes)
    // RFC 5285 one-byte header: upper 4 bits = ID (1), lower 4 bits = L-1 (9)
    // → 0001 1001 = 0x19
    pkt.push(0x19); // byte 16
    pkt.extend_from_slice(ptp_ts); // bytes 17-26

    // BEDE extension ID=2: volume (1 byte)
    // upper 4 bits = ID (2), lower 4 bits = L-1 (0) → 0010 0000 = 0x20
    pkt.push(0x20); // byte 27
    pkt.push(volume); // byte 28

    // BEDE extension ID=3: flags (1 byte)
    // upper 4 bits = ID (3), lower 4 bits = L-1 (0) → 0011 0000 = 0x30
    pkt.push(0x30); // byte 29
    pkt.push(flags); // byte 30

    // Padding to 4-byte alignment
    // Extension data: 1 (ID1 hdr) + 10 (PTP ts) + 1 (ID2 hdr) + 1 (vol) + 1 (ID3 hdr) + 1 (flags) = 15 bytes
    // 4 extension words = 16 bytes → need 1 padding byte
    pkt.push(0x00); // byte 31

    // LC3plus HR payload
    pkt.extend_from_slice(payload);

    pkt
}

/// Live counters of an RTP sender run, shared with a progress reporter.
///
/// `sent` counts RTP packets that the socket accepted (silence preroll included);
/// `send_errors` counts `send_to` calls that failed. Both are measured inside the
/// sender, not at the payload source, so they reflect what actually left the host.
///
/// The struct is `#[non_exhaustive]`: create it with `RtpSenderStats::default()`.
/// Later versions can add counters without a breaking release.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct RtpSenderStats {
    /// RTP packets successfully handed to the socket.
    pub sent: AtomicU64,
    /// Failed `send_to` calls.
    pub send_errors: AtomicU64,
}

/// Number of consecutive failed sends after which the sender gives up.
///
/// At 100 packets/s this is 3 seconds of an unusable network path. Shorter runs
/// of failures (for example a brief `ENOBUFS` or a Wi-Fi roam) are counted in
/// [`RtpSenderStats::send_errors`] and streaming continues.
pub const MAX_CONSECUTIVE_SEND_ERRORS: u32 = 300;

/// Async RTP sender loop (requires `tokio` feature).
///
/// Sends one RTP/BEDE packet every 10 ms using `tokio::time::interval`.
/// Each iteration computes the current PTP timestamp from `clock`, encodes
/// the BEDE extension bytes, and transmits the packet via `socket`.
///
/// Logging is throttled: first 3 packets are logged, then every 100th.
///
/// Equivalent to [`run_rtp_sender_with_lead`] with a playout lead of 0 ms.
/// Like that function it tolerates transient send errors (see
/// [`run_rtp_sender_with_stats`]).
///
/// **Deprecated parameter `render_delay_ms`:** always pass 0. It is kept for API
/// compatibility; the native leader adds no render delay to the BEDE stamp. Use
/// `lead_ms` of [`run_rtp_sender_with_lead`] to shift playout time.
#[cfg(feature = "tokio")]
pub async fn run_rtp_sender<F>(
    socket: &tokio::net::UdpSocket,
    target: std::net::SocketAddr,
    clock: Arc<BridgeClock>,
    render_delay_ms: u32,
    ssrc: u32,
    payload_source: F,
) -> Result<(), crate::BeoMozartError>
where
    F: FnMut() -> Vec<u8>,
{
    run_rtp_sender_with_lead(
        socket,
        target,
        clock,
        render_delay_ms,
        0,
        ssrc,
        payload_source,
    )
    .await
}

/// Async RTP sender loop with an optional playout lead (requires `tokio` feature).
///
/// Identical to [`run_rtp_sender`] except that the fixed-increment counter feeding both
/// the RTP timestamp and the BEDE playout value starts `lead_ms` ahead of the live clock
/// (see [`initial_ptp_counter_ns`]). With `lead_ms == 0` the output is byte-for-byte what
/// [`run_rtp_sender`] produces.
///
/// `lead_ms` is **not** range-checked here; callers should keep it within
/// [`MAX_LEAD_MS`]. It is an unverified tunable: its effect on audible stutter has not
/// been confirmed on hardware. For a negative lead use [`run_rtp_sender_with_lead_signed`].
///
/// **Behaviour change:** a transient `send_to` failure no longer aborts the stream. It is
/// logged and skipped; only [`MAX_CONSECUTIVE_SEND_ERRORS`] failures in a row end the run
/// with an error. Use [`run_rtp_sender_with_stats`] to observe the counts.
///
/// **Deprecated parameter `render_delay_ms`:** always pass 0. It is kept for API
/// compatibility; the native leader adds no render delay to the BEDE stamp. Use
/// `lead_ms` to shift playout time.
#[cfg(feature = "tokio")]
pub async fn run_rtp_sender_with_lead<F>(
    socket: &tokio::net::UdpSocket,
    target: std::net::SocketAddr,
    clock: Arc<BridgeClock>,
    render_delay_ms: u32,
    lead_ms: u32,
    ssrc: u32,
    payload_source: F,
) -> Result<(), crate::BeoMozartError>
where
    F: FnMut() -> Vec<u8>,
{
    let stats = RtpSenderStats::default();
    run_rtp_sender_with_stats(
        socket,
        target,
        clock,
        render_delay_ms,
        lead_ms,
        ssrc,
        payload_source,
        &stats,
    )
    .await
}

/// Async RTP sender loop with a signed playout lead (requires `tokio` feature).
///
/// Identical to [`run_rtp_sender_with_lead`] except that `lead_ms` is signed: the
/// counter feeding both the RTP timestamp and the BEDE playout value starts `lead_ms`
/// away from the live clock (see [`initial_ptp_counter_ns_signed`]). A negative lead
/// stamps each packet before its send time, saturating at 0; what was measured on
/// hardware is described at [`MIN_LEAD_MS`]. For a lead of 0 or more the output is byte-for-byte what
/// [`run_rtp_sender_with_lead`] produces (same core).
///
/// `lead_ms` is **not** range-checked here; callers should keep it within
/// [`MIN_LEAD_MS`] to [`MAX_LEAD_MS`].
///
/// A transient `send_to` failure is logged and skipped; only
/// [`MAX_CONSECUTIVE_SEND_ERRORS`] failures in a row end the run with an error. Use
/// [`run_rtp_sender_with_stats_signed`] to observe the counts.
///
/// **Deprecated parameter `render_delay_ms`:** always pass 0. It is kept for API
/// compatibility; the native leader adds no render delay to the BEDE stamp. Use
/// `lead_ms` to shift playout time.
#[cfg(feature = "tokio")]
pub async fn run_rtp_sender_with_lead_signed<F>(
    socket: &tokio::net::UdpSocket,
    target: std::net::SocketAddr,
    clock: Arc<BridgeClock>,
    render_delay_ms: u32,
    lead_ms: i32,
    ssrc: u32,
    payload_source: F,
) -> Result<(), crate::BeoMozartError>
where
    F: FnMut() -> Vec<u8>,
{
    let stats = RtpSenderStats::default();
    run_rtp_sender_with_stats_signed(
        socket,
        target,
        clock,
        render_delay_ms,
        lead_ms,
        ssrc,
        payload_source,
        &stats,
    )
    .await
}

/// Async RTP sender loop that publishes live counters (requires `tokio` feature).
///
/// Same loop as [`run_rtp_sender_with_lead`], additionally updating `stats`:
/// a successful send increments [`RtpSenderStats::sent`] and resets the consecutive
/// failure counter; a failed send increments [`RtpSenderStats::send_errors`], is logged
/// at `warn` for the first 3 failures and then every 100th, and **consumes its 10 ms
/// slot** (sequence number, RTP timestamp and PTP counter advance exactly as for a sent
/// packet) so the timeline stays regular. After [`MAX_CONSECUTIVE_SEND_ERRORS`]
/// consecutive failures the function returns [`crate::BeoMozartError::Io`] with the last
/// error. For a negative lead use [`run_rtp_sender_with_stats_signed`].
///
/// **Deprecated parameter `render_delay_ms`:** always pass 0. It is kept for API
/// compatibility; the native leader adds no render delay to the BEDE stamp. Use
/// `lead_ms` to shift playout time.
#[cfg(feature = "tokio")]
#[allow(clippy::too_many_arguments)]
pub async fn run_rtp_sender_with_stats<F>(
    socket: &tokio::net::UdpSocket,
    target: std::net::SocketAddr,
    clock: Arc<BridgeClock>,
    render_delay_ms: u32,
    lead_ms: u32,
    ssrc: u32,
    payload_source: F,
    stats: &RtpSenderStats,
) -> Result<(), crate::BeoMozartError>
where
    F: FnMut() -> Vec<u8>,
{
    run_rtp_sender_inner(
        socket,
        target,
        clock,
        render_delay_ms,
        i64::from(lead_ms),
        ssrc,
        payload_source,
        stats,
        MAX_CONSECUTIVE_SEND_ERRORS,
    )
    .await
}

/// Async RTP sender loop with a signed playout lead that publishes live counters
/// (requires `tokio` feature).
///
/// Same loop and counters as [`run_rtp_sender_with_stats`] except that `lead_ms` is
/// signed (see [`initial_ptp_counter_ns_signed`]). A negative lead stamps each packet
/// before its send time, saturating at 0; what was measured on hardware is
/// described at [`MIN_LEAD_MS`]. For a lead of 0 or more the output is byte-for-byte what
/// [`run_rtp_sender_with_stats`] produces (same core).
///
/// A successful send increments [`RtpSenderStats::sent`]; a failed send increments
/// [`RtpSenderStats::send_errors`] and consumes its 10 ms slot. After
/// [`MAX_CONSECUTIVE_SEND_ERRORS`] consecutive failures the function returns
/// [`crate::BeoMozartError::Io`] with the last error.
///
/// `lead_ms` is **not** range-checked here; callers should keep it within
/// [`MIN_LEAD_MS`] to [`MAX_LEAD_MS`].
///
/// **Deprecated parameter `render_delay_ms`:** always pass 0. It is kept for API
/// compatibility; the native leader adds no render delay to the BEDE stamp. Use
/// `lead_ms` to shift playout time.
#[cfg(feature = "tokio")]
#[allow(clippy::too_many_arguments)]
pub async fn run_rtp_sender_with_stats_signed<F>(
    socket: &tokio::net::UdpSocket,
    target: std::net::SocketAddr,
    clock: Arc<BridgeClock>,
    render_delay_ms: u32,
    lead_ms: i32,
    ssrc: u32,
    payload_source: F,
    stats: &RtpSenderStats,
) -> Result<(), crate::BeoMozartError>
where
    F: FnMut() -> Vec<u8>,
{
    run_rtp_sender_inner(
        socket,
        target,
        clock,
        render_delay_ms,
        i64::from(lead_ms),
        ssrc,
        payload_source,
        stats,
        MAX_CONSECUTIVE_SEND_ERRORS,
    )
    .await
}

#[cfg(feature = "tokio")]
#[allow(clippy::too_many_arguments)]
async fn run_rtp_sender_inner<F>(
    socket: &tokio::net::UdpSocket,
    target: std::net::SocketAddr,
    clock: Arc<BridgeClock>,
    render_delay_ms: u32,
    lead_ms: i64,
    ssrc: u32,
    mut payload_source: F,
    stats: &RtpSenderStats,
    max_consecutive_errors: u32,
) -> Result<(), crate::BeoMozartError>
where
    F: FnMut() -> Vec<u8>,
{
    use std::time::Duration;
    use tracing::{info, warn};

    let mut seq: u16 = 0;
    let mut pkt_count: u64 = 0;
    let mut consecutive_errors: u32 = 0;
    // Both RTP timestamp AND BEDE PTP bytes use a fixed-increment counter
    // instead of the live clock. This eliminates jitter from system timer
    // imprecision (code-derived; the library's choice, not shown to be a
    // speaker requirement).
    // The counter is seeded `lead_ms` away from the live clock (ahead for a positive
    // lead, behind for a negative one, saturating at 0) so the RTP timestamp and the
    // BEDE playout value shift together (0 = no lead = default behaviour).
    let mut ptp_counter_ns: u64 = seed_ptp_counter_ns(clock.get_ptp_ns(), lead_ms);
    if lead_ms != 0 {
        info!("RTP: playout lead {} ms (unverified tunable)", lead_ms);
    }
    let mut rtp_ts = compute_rtp_ts(ptp_counter_ns);
    let mut interval = tokio::time::interval(Duration::from_millis(10));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        interval.tick().await;

        let ptp_bytes = compute_bede_ptp_bytes(ptp_counter_ns, render_delay_ms);
        let payload = payload_source();

        // Empty payload signals end-of-stream (e.g. WAV file finished).
        if payload.is_empty() {
            info!("RTP: end-of-stream after {} packets", pkt_count);
            return Ok(());
        }

        let pkt = build_rtp_packet(
            seq,
            rtp_ts,
            ssrc,
            &ptp_bytes,
            VOLUME_BYTE,
            FLAGS_BYTE,
            &payload,
        );
        match socket.send_to(&pkt, target).await {
            Ok(_) => {
                stats.sent.fetch_add(1, Ordering::Relaxed);
                consecutive_errors = 0;
            }
            Err(e) => {
                let total = stats.send_errors.fetch_add(1, Ordering::Relaxed) + 1;
                consecutive_errors += 1;
                if total <= 3 || total.is_multiple_of(100) {
                    warn!("RTP send failed ({} so far): {}", total, e);
                }
                if consecutive_errors >= max_consecutive_errors {
                    return Err(crate::BeoMozartError::Io(e));
                }
            }
        }

        // The 10 ms slot is consumed whether or not the send succeeded.
        seq = seq.wrapping_add(1);
        ptp_counter_ns += 10_000_000; // +10ms in nanoseconds
        rtp_ts = rtp_ts.wrapping_add(10_000); // +10ms in 1MHz clock
        pkt_count += 1;

        if pkt_count <= 3 || pkt_count.is_multiple_of(100) {
            info!(
                "RTP #{}: seq={} ts={} ptp={:.3}s len={}",
                pkt_count,
                seq,
                rtp_ts,
                ptp_counter_ns as f64 / 1e9,
                pkt.len()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Realistic BEDE PTP timestamp: [0x03, 0xF9, ...8-byte ns...]
    const TEST_PTP_TS: [u8; 10] = [0x03, 0xF9, 0x00, 0x00, 0x00, 0x8B, 0xB2, 0xA9, 0x40, 0x00];

    // --- Constants ---

    #[test]
    fn test_bede_prefix_value() {
        assert_eq!(
            BEDE_PREFIX,
            [0x03, 0xF9],
            "BEDE_PREFIX must be [0x03, 0xF9]"
        );
    }

    #[test]
    fn test_rtp_header_size() {
        assert_eq!(RTP_HEADER_SIZE, 32, "RTP_HEADER_SIZE must be 32");
    }

    #[test]
    fn test_rtp_clock_inc() {
        assert_eq!(RTP_CLOCK_INC, 10_000, "RTP_CLOCK_INC must be 10_000");
    }

    #[test]
    fn test_ptp_ns_per_frame() {
        assert_eq!(
            PTP_NS_PER_FRAME, 10_000_000,
            "PTP_NS_PER_FRAME must be 10_000_000"
        );
    }

    // --- ns_to_ptp_bytes ---

    #[test]
    fn test_ns_to_ptp_bytes_prefix() {
        let bytes = ns_to_ptp_bytes(0);
        assert_eq!(bytes[0], 0x03, "BEDE prefix byte[0] must be 0x03");
        assert_eq!(bytes[1], 0xF9, "BEDE prefix byte[1] must be 0xF9");
    }

    #[test]
    fn test_ns_to_ptp_bytes_length() {
        let bytes = ns_to_ptp_bytes(0);
        assert_eq!(
            bytes.len(),
            10,
            "ns_to_ptp_bytes must return exactly 10 bytes"
        );
    }

    #[test]
    fn test_ns_to_ptp_bytes_known_value() {
        let ns: u64 = 1_500_500_000_000;
        let bytes = ns_to_ptp_bytes(ns);
        assert_eq!(&bytes[0..2], &BEDE_PREFIX);
        let recovered = u64::from_be_bytes([
            bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
        ]);
        assert_eq!(
            recovered, ns,
            "bytes[2..10] must encode ns as big-endian u64"
        );
    }

    #[test]
    fn test_ns_to_ptp_bytes_zero() {
        let bytes = ns_to_ptp_bytes(0);
        assert_eq!(
            &bytes[2..],
            &[0u8; 8],
            "ns=0 must give zero bytes after prefix"
        );
    }

    // --- compute_rtp_ts ---

    #[test]
    fn test_compute_rtp_ts_10ms() {
        // 10_000_000 ns / 1000 = 10_000
        assert_eq!(compute_rtp_ts(10_000_000), 10_000);
    }

    #[test]
    fn test_compute_rtp_ts_zero() {
        assert_eq!(compute_rtp_ts(0), 0);
    }

    #[test]
    fn test_compute_rtp_ts_one_second() {
        // 1_000_000_000 ns / 1000 = 1_000_000 (1 MHz clock)
        assert_eq!(compute_rtp_ts(1_000_000_000), 1_000_000);
    }

    // --- compute_bede_ptp_bytes ---

    #[test]
    fn test_compute_bede_ptp_bytes_no_delay() {
        let bytes_no_delay = compute_bede_ptp_bytes(10_000_000, 0);
        let bytes_direct = ns_to_ptp_bytes(10_000_000);
        assert_eq!(
            bytes_no_delay, bytes_direct,
            "zero render delay must match ns_to_ptp_bytes"
        );
    }

    #[test]
    fn test_compute_bede_ptp_bytes_adds_offset() {
        // render_delay_ms=10 adds 10_000_000 ns
        let base_ns: u64 = 100_000_000;
        let bytes = compute_bede_ptp_bytes(base_ns, 10);
        let expected = ns_to_ptp_bytes(base_ns + 10_000_000);
        assert_eq!(
            bytes, expected,
            "render delay must add delay_ms * 1_000_000 ns"
        );
    }

    // --- build_rtp_packet ---

    #[test]
    fn test_build_rtp_packet_total_length() {
        let payload = vec![0u8; 312];
        let pkt = build_rtp_packet(1, 10_000, 0x4D4F5A52, &TEST_PTP_TS, 0x28, 0x00, &payload);
        assert_eq!(
            pkt.len(),
            RTP_HEADER_SIZE + 312,
            "packet must be 32 + 312 = 344 bytes"
        );
    }

    #[test]
    fn test_build_rtp_packet_rtp_flags() {
        let payload = vec![0u8; 4];
        let pkt = build_rtp_packet(0, 0, 0, &TEST_PTP_TS, 0, 0, &payload);
        assert_eq!(pkt[0], 0x90, "byte[0] must be 0x90 (V=2, X=1, CC=0)");
        assert_eq!(pkt[1], 0x61, "byte[1] must be 0x61 (M=0, PT=97)");
    }

    #[test]
    fn test_build_rtp_packet_seq() {
        let payload = vec![0u8; 4];
        let pkt = build_rtp_packet(42, 0, 0, &TEST_PTP_TS, 0, 0, &payload);
        let seq = u16::from_be_bytes([pkt[2], pkt[3]]);
        assert_eq!(seq, 42, "seq at bytes[2..4] must be 42");
    }

    #[test]
    fn test_build_rtp_packet_timestamp() {
        let payload = vec![0u8; 4];
        let pkt = build_rtp_packet(0, 99_999, 0, &TEST_PTP_TS, 0, 0, &payload);
        let ts = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        assert_eq!(ts, 99_999, "timestamp at bytes[4..8] must be 99_999");
    }

    #[test]
    fn test_build_rtp_packet_ssrc() {
        let payload = vec![0u8; 4];
        let pkt = build_rtp_packet(0, 0, 0x4D4F5A52, &TEST_PTP_TS, 0, 0, &payload);
        let ssrc = u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
        assert_eq!(ssrc, 0x4D4F5A52, "SSRC at bytes[8..12] must be 0x4D4F5A52");
    }

    #[test]
    fn test_build_rtp_packet_bede_profile() {
        let payload = vec![0u8; 4];
        let pkt = build_rtp_packet(0, 0, 0, &TEST_PTP_TS, 0, 0, &payload);
        assert_eq!(pkt[12], 0xBE, "byte[12] must be 0xBE (BEDE profile)");
        assert_eq!(pkt[13], 0xDE, "byte[13] must be 0xDE (BEDE profile)");
    }

    #[test]
    fn test_build_rtp_packet_extension_word_count() {
        let payload = vec![0u8; 4];
        let pkt = build_rtp_packet(0, 0, 0, &TEST_PTP_TS, 0, 0, &payload);
        let words = u16::from_be_bytes([pkt[14], pkt[15]]);
        assert_eq!(words, 4, "extension word count at bytes[14..16] must be 4");
    }

    #[test]
    fn test_build_rtp_packet_id1_header() {
        let payload = vec![0u8; 4];
        let pkt = build_rtp_packet(0, 0, 0, &TEST_PTP_TS, 0, 0, &payload);
        assert_eq!(
            pkt[16], 0x19,
            "byte[16] must be 0x19 (ID=1, L=9 → 10 bytes)"
        );
    }

    #[test]
    fn test_build_rtp_packet_ptp_ts() {
        let payload = vec![0u8; 4];
        let pkt = build_rtp_packet(0, 0, 0, &TEST_PTP_TS, 0, 0, &payload);
        assert_eq!(
            &pkt[17..27],
            &TEST_PTP_TS,
            "bytes[17..27] must be the 10-byte PTP timestamp"
        );
    }

    #[test]
    fn test_build_rtp_packet_id2_header() {
        let payload = vec![0u8; 4];
        let pkt = build_rtp_packet(0, 0, 0, &TEST_PTP_TS, 0, 0, &payload);
        assert_eq!(pkt[27], 0x20, "byte[27] must be 0x20 (ID=2, L=0 → 1 byte)");
    }

    #[test]
    fn test_build_rtp_packet_volume() {
        let payload = vec![0u8; 4];
        let pkt = build_rtp_packet(0, 0, 0, &TEST_PTP_TS, 0x28, 0, &payload);
        assert_eq!(pkt[28], 0x28, "byte[28] must be volume=0x28");
    }

    #[test]
    fn test_build_rtp_packet_id3_header() {
        let payload = vec![0u8; 4];
        let pkt = build_rtp_packet(0, 0, 0, &TEST_PTP_TS, 0, 0, &payload);
        assert_eq!(pkt[29], 0x30, "byte[29] must be 0x30 (ID=3, L=0 → 1 byte)");
    }

    #[test]
    fn test_build_rtp_packet_flags() {
        let payload = vec![0u8; 4];
        let pkt = build_rtp_packet(0, 0, 0, &TEST_PTP_TS, 0, 0x00, &payload);
        assert_eq!(pkt[30], 0x00, "byte[30] must be flags=0x00");
    }

    #[test]
    fn test_build_rtp_packet_padding() {
        let payload = vec![0u8; 4];
        let pkt = build_rtp_packet(0, 0, 0, &TEST_PTP_TS, 0, 0, &payload);
        assert_eq!(
            pkt[31], 0x00,
            "byte[31] must be 0x00 (4-byte alignment padding)"
        );
    }

    #[test]
    fn test_build_rtp_packet_payload_appended() {
        let payload: Vec<u8> = (0..312u16).map(|x| (x % 256) as u8).collect();
        let pkt = build_rtp_packet(0, 0, 0, &TEST_PTP_TS, 0, 0, &payload);
        assert_eq!(
            &pkt[32..],
            payload.as_slice(),
            "bytes[32..] must be the payload"
        );
    }

    #[test]
    fn test_build_rtp_packet_volume_customizable() {
        let payload = vec![0u8; 4];
        let pkt = build_rtp_packet(0, 0, 0, &TEST_PTP_TS, 0x50, 0, &payload);
        assert_eq!(pkt[28], 0x50, "volume must be the passed value");
    }

    #[test]
    fn test_build_rtp_packet_flags_customizable() {
        let payload = vec![0u8; 4];
        let pkt = build_rtp_packet(0, 0, 0, &TEST_PTP_TS, 0, 0xFF, &payload);
        assert_eq!(pkt[30], 0xFF, "flags must be the passed value");
    }

    #[test]
    fn test_rtp_clock_relationship() {
        // RTP_CLOCK_INC must equal PTP_NS_PER_FRAME / 1000
        assert_eq!(
            RTP_CLOCK_INC,
            PTP_NS_PER_FRAME / 1000,
            "RTP_CLOCK_INC must equal PTP_NS_PER_FRAME / 1000"
        );
    }

    // ── Optional playout lead (unverified tunable) ───────────────────────────

    #[test]
    fn test_initial_counter_zero_lead_is_identity() {
        // lead 0 is the default and must not change the counter at all.
        for now in [0u64, 1, 5_000_000_000, 170_100_555_876_582, u64::MAX] {
            assert_eq!(initial_ptp_counter_ns(now, 0), now);
        }
    }

    #[test]
    fn test_initial_counter_adds_lead_in_milliseconds() {
        assert_eq!(initial_ptp_counter_ns(5_000_000_000, 1), 5_001_000_000);
        assert_eq!(initial_ptp_counter_ns(5_000_000_000, 250), 5_250_000_000);
        assert_eq!(
            initial_ptp_counter_ns(5_000_000_000, MAX_LEAD_MS),
            6_000_000_000
        );
    }

    #[test]
    fn test_initial_counter_saturates_instead_of_wrapping() {
        assert_eq!(initial_ptp_counter_ns(u64::MAX - 10, 1), u64::MAX);
        // Even the largest u32 lead cannot overflow the u64 multiplication.
        assert_eq!(
            initial_ptp_counter_ns(0, u32::MAX),
            u64::from(u32::MAX) * 1_000_000
        );
    }

    #[test]
    fn test_lead_shifts_rtp_ts_and_bede_together() {
        // Seeding the counter with a lead must move the RTP timestamp and the BEDE
        // playout value by the same amount, so their relation is unchanged.
        let now: u64 = 7_000_000_000;
        let render_delay_ms: u32 = 12;
        let lead_ms: u32 = 250;

        let base = initial_ptp_counter_ns(now, 0);
        let led = initial_ptp_counter_ns(now, lead_ms);

        // RTP timestamp is in microseconds: a 250 ms lead is 250_000 ticks.
        assert_eq!(compute_rtp_ts(led), compute_rtp_ts(base) + 250_000);

        // BEDE value = counter + render delay, so a lead behaves like extra delay there.
        assert_eq!(
            compute_bede_ptp_bytes(led, render_delay_ms),
            compute_bede_ptp_bytes(base, render_delay_ms + lead_ms)
        );
        assert_ne!(
            compute_bede_ptp_bytes(led, render_delay_ms),
            compute_bede_ptp_bytes(base, render_delay_ms)
        );

        // And the lead is preserved as the counter advances 10 ms per packet.
        let step = PTP_NS_PER_FRAME;
        assert_eq!(
            compute_rtp_ts(led + 3 * step) - compute_rtp_ts(base + 3 * step),
            250_000
        );
    }

    // ── Signed playout lead ──────────────────────────────────────────────────

    #[test]
    fn test_lead_bounds_are_symmetric() {
        assert_eq!(MIN_LEAD_MS, -1000);
        assert_eq!(MAX_LEAD_MS, 1000);
        assert_eq!(i64::from(MIN_LEAD_MS), -i64::from(MAX_LEAD_MS));
    }

    #[test]
    fn test_signed_counter_zero_lead_is_identity() {
        for now in [0u64, 1, 5_000_000_000, u64::MAX] {
            assert_eq!(initial_ptp_counter_ns_signed(now, 0), now);
        }
    }

    #[test]
    fn test_signed_counter_matches_unsigned_for_non_negative_leads() {
        for lead in [0u32, 1, 250, 1000] {
            assert_eq!(
                initial_ptp_counter_ns_signed(5_000_000_000, lead as i32),
                initial_ptp_counter_ns(5_000_000_000, lead),
                "lead {lead}"
            );
        }
    }

    #[test]
    fn test_signed_counter_subtracts_negative_lead() {
        assert_eq!(
            initial_ptp_counter_ns_signed(5_000_000_000, -1),
            4_999_000_000
        );
        assert_eq!(
            initial_ptp_counter_ns_signed(5_000_000_000, -250),
            4_750_000_000
        );
        assert_eq!(
            initial_ptp_counter_ns_signed(5_000_000_000, MIN_LEAD_MS),
            4_000_000_000
        );
    }

    #[test]
    fn test_signed_counter_saturates_at_zero_and_max() {
        // A clock reading below |lead| saturates at 0 instead of wrapping.
        assert_eq!(initial_ptp_counter_ns_signed(0, -1), 0);
        assert_eq!(initial_ptp_counter_ns_signed(100_000_000, -250), 0);
        assert_eq!(initial_ptp_counter_ns_signed(250_000_000, -250), 0);
        assert_eq!(initial_ptp_counter_ns_signed(250_000_001, -250), 1);
        assert_eq!(initial_ptp_counter_ns_signed(0, i32::MIN), 0);
        // And a large positive lead saturates at u64::MAX.
        assert_eq!(initial_ptp_counter_ns_signed(u64::MAX - 10, 1), u64::MAX);
        assert_eq!(initial_ptp_counter_ns_signed(u64::MAX, i32::MAX), u64::MAX);
        assert_eq!(
            initial_ptp_counter_ns_signed(0, i32::MAX),
            u64::from(i32::MAX.unsigned_abs()) * 1_000_000
        );
    }

    #[test]
    fn test_negative_lead_shifts_rtp_ts_and_bede_together() {
        let now: u64 = 7_000_000_000;
        let base = initial_ptp_counter_ns_signed(now, 0);
        let led = initial_ptp_counter_ns_signed(now, -250);

        // RTP timestamp is in microseconds: a -250 ms lead is 250_000 ticks earlier.
        assert_eq!(compute_rtp_ts(base) - compute_rtp_ts(led), 250_000);
        assert_eq!(
            compute_bede_ptp_bytes(led, 0),
            ns_to_ptp_bytes(6_750_000_000)
        );

        // The lead is preserved as the counter advances 10 ms per packet.
        let step = PTP_NS_PER_FRAME;
        assert_eq!(
            compute_rtp_ts(base + 3 * step) - compute_rtp_ts(led + 3 * step),
            250_000
        );
    }

    // ── Sender stats (real packet / error counts) ────────────────────────────

    #[cfg(feature = "tokio")]
    fn test_clock() -> Arc<BridgeClock> {
        Arc::new(BridgeClock::new(1_000_000_000))
    }

    #[cfg(feature = "tokio")]
    fn frames_then_end(n: usize) -> impl FnMut() -> Vec<u8> {
        let mut left = n;
        move || {
            if left == 0 {
                Vec::new()
            } else {
                left -= 1;
                vec![0xAB; 8]
            }
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_sender_stats_count_sent_packets() {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = receiver.local_addr().unwrap();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stats = RtpSenderStats::default();

        let result = run_rtp_sender_with_stats(
            &socket,
            target,
            test_clock(),
            0,
            0,
            SSRC,
            frames_then_end(5),
            &stats,
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(stats.sent.load(Ordering::Relaxed), 5);
        assert_eq!(stats.send_errors.load(Ordering::Relaxed), 0);

        let mut buf = [0u8; 256];
        for _ in 0..5 {
            let n =
                tokio::time::timeout(std::time::Duration::from_secs(1), receiver.recv(&mut buf))
                    .await
                    .expect("datagram should arrive")
                    .unwrap();
            assert_eq!(n, RTP_HEADER_SIZE + 8);
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_signed_stats_sender_stamps_negative_lead() {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = receiver.local_addr().unwrap();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stats = RtpSenderStats::default();
        let clock = test_clock();
        let lead_ns: u64 = 250_000_000;

        let t0 = clock.get_ptp_ns();
        let result = run_rtp_sender_with_stats_signed(
            &socket,
            target,
            clock.clone(),
            0,
            -250,
            SSRC,
            frames_then_end(1),
            &stats,
        )
        .await;
        let t1 = clock.get_ptp_ns();

        assert!(result.is_ok(), "{result:?}");
        assert_eq!(stats.sent.load(Ordering::Relaxed), 1);

        let mut buf = [0u8; 256];
        let n = tokio::time::timeout(std::time::Duration::from_secs(1), receiver.recv(&mut buf))
            .await
            .expect("datagram should arrive")
            .unwrap();
        assert!(n >= 27, "datagram too short: {n}");
        assert_eq!(&buf[17..19], &[0x03, 0xF9], "BEDE ID=1 prefix");
        let stamp = u64::from_be_bytes(buf[19..27].try_into().unwrap());
        assert!(
            t0 - lead_ns <= stamp && stamp <= t1 - lead_ns,
            "stamp {stamp} not within [{}, {}]",
            t0 - lead_ns,
            t1 - lead_ns
        );
    }

    #[cfg(all(feature = "tokio", target_os = "linux"))]
    fn broadcast_target() -> std::net::SocketAddr {
        "255.255.255.255:9".parse().unwrap()
    }

    #[cfg(all(feature = "tokio", target_os = "linux"))]
    #[tokio::test]
    async fn test_sender_stats_count_send_errors_and_continue() {
        // Without SO_BROADCAST the kernel refuses every send to a broadcast address.
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stats = RtpSenderStats::default();

        let result = run_rtp_sender_with_stats(
            &socket,
            broadcast_target(),
            test_clock(),
            0,
            0,
            SSRC,
            frames_then_end(5),
            &stats,
        )
        .await;

        assert!(
            result.is_ok(),
            "transient send errors must not abort: {result:?}"
        );
        assert_eq!(stats.send_errors.load(Ordering::Relaxed), 5);
        assert_eq!(stats.sent.load(Ordering::Relaxed), 0);
    }

    #[cfg(all(feature = "tokio", target_os = "linux"))]
    #[tokio::test]
    async fn test_sender_aborts_after_max_consecutive_errors() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stats = RtpSenderStats::default();

        let result = run_rtp_sender_inner(
            &socket,
            broadcast_target(),
            test_clock(),
            0,
            0,
            SSRC,
            frames_then_end(100),
            &stats,
            3,
        )
        .await;

        assert!(
            matches!(result, Err(crate::BeoMozartError::Io(_))),
            "expected Io error, got {result:?}"
        );
        assert_eq!(stats.send_errors.load(Ordering::Relaxed), 3);
        assert_eq!(stats.sent.load(Ordering::Relaxed), 0);
    }
}
