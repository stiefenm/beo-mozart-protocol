//! PTP master clock and grandmaster epoch observation.
//!
//! This module implements the PTP (Precision Time Protocol) master side for
//! Beolink Multiroom sessions. It sends Sync, Follow_Up, and Announce messages
//! to the IEEE 1588 multicast group (224.0.0.107:3319/3320), responds to
//! Delay_Req with Delay_Resp, and observes the current BMCA (Best Master Clock
//! Algorithm) grandmaster's Sync from any sender, adopts its epoch, and then
//! takes over as master.
//!
//! ## PTP message types used
//!
//! | Type | Byte\[0\] | Length | Port | Description |
//! |------|-----------|--------|------|-------------|
//! | Sync       | 0x00 | 44 | 3319 | Clock sync; two-step with Follow_Up |
//! | Follow_Up  | 0x08 | 44 | 3320 | Precise Sync timestamp |
//! | Announce   | 0x0B | 64 | 3320 | BMCA advertisement |
//! | Delay_Resp | 0x09 | 54 | 3320 | Reply to speaker Delay_Req |
//!
//! ## Clock ID
//!
//! `OUR_CLOCK_ID` is a fixed 8-byte EUI-64 that identifies this software as the
//! PTP master. Format: 00:00:00:FF:FE:4D:4F:5A (fake MAC with FF:FE insertion,
//! ASCII "MOZ" at the end).
//!
//! ## IEEE 1588 Timestamp Encoding
//!
//! PTP timestamps use a 10-byte field split into two parts:
//! - bytes \[34..40\]: 6-byte seconds (big-endian, lower 6 bytes of u64)
//! - bytes \[40..44\]: 4-byte sub-second nanoseconds (big-endian u32)
//!
//! This is distinct from the SPTP packed format used by `clock::BridgeClock::get_sptp_packed`.
//!
//! ## Threat Mitigation
//!
//! `run_ptp_master` applies a length guard (`if n < 44 { continue; }`) on every
//! `recv_from` result to prevent out-of-bounds access on malformed Delay_Req packets.

use std::net::Ipv4Addr;

/// Our PTP clock identity (fixed EUI-64, 8 bytes).
///
/// Format: 00:00:00:FF:FE:4D:4F:5A — a synthetic MAC address with the
/// standard FF:FE OUI insertion, followed by 0x4D4F5A ("MOZ" in ASCII).
pub const OUR_CLOCK_ID: [u8; 8] = [0x00, 0x00, 0x00, 0xFF, 0xFE, 0x4D, 0x4F, 0x5A];

/// PTP multicast address for B&O speakers (224.0.0.107).
pub const PTP_MULTICAST: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 107);

/// PTP event port (Sync, Delay_Req).
pub const PTP_EVENT_PORT: u16 = 3319;

/// PTP general port (Follow_Up, Delay_Resp).
pub const PTP_GENERAL_PORT: u16 = 3320;

/// Fallback PTP epoch (nanoseconds): 1500 s. `Session` falls back to this when
/// no grandmaster Sync is seen within its 5 s observe window (the timeout is
/// `Session`'s argument to `observe_grandmaster_on`), so there is no competing
/// clock domain to jump. A caller-set `SessionConfig::epoch_ns` bypasses both
/// the observation and this fallback. This fallback is untested on hardware (README, section 2; docs/ptp-clock.md,
/// "Epoch Adoption"). The grandmaster clock in the reference capture reads 1,520 s
/// at its start; what that value counts is not established.
pub const DEFAULT_EPOCH_NS: u64 = 1_500 * 1_000_000_000;

/// Map a PTP message type nibble (lower 4 bits of byte\[0\]) to its IEEE 1588-2008 name.
pub fn ptp_msg_type_name(msg_type: u8) -> &'static str {
    match msg_type {
        0x0 => "Sync",
        0x1 => "Delay_Req",
        0x2 => "Pdelay_Req",
        0x3 => "Pdelay_Resp",
        0x8 => "Follow_Up",
        0x9 => "Delay_Resp",
        0xA => "Pdelay_Resp_Follow_Up",
        0xB => "Announce",
        0xC => "Signaling",
        0xD => "Management",
        _ => "Unknown",
    }
}

/// Information extracted from a PTP Announce message.
///
/// Returned by `parse_ptp_announce`.
#[derive(Debug, Clone, PartialEq)]
pub struct PtpAnnounceInfo {
    /// Source clock identity from sourcePortIdentity (bytes \[20..28\]).
    pub clock_id: [u8; 8],
    /// Priority1 field (byte 47). The IEEE 1588 default is 128; the Emerge in the
    /// reference capture announces 126.
    pub priority1: u8,
    /// Origin timestamp in whole seconds (6-byte big-endian field at \[34..40\]).
    pub epoch_seconds: u64,
}

/// Split a nanosecond timestamp into `(seconds, sub_second_nanoseconds)`.
///
/// # Example
///
/// ```
/// use beo_mozart::ptp_master::split_timestamp;
/// let (secs, ns) = split_timestamp(1_500_500_000_000);
/// assert_eq!(secs, 1500);
/// assert_eq!(ns, 500_000_000);
/// ```
pub fn split_timestamp(timestamp_ns: u64) -> (u64, u32) {
    let secs = timestamp_ns / 1_000_000_000;
    let ns = (timestamp_ns % 1_000_000_000) as u32;
    (secs, ns)
}

/// Write the common PTP v2 header into a pre-allocated message buffer.
///
/// All PTP message types share a 44-byte header layout. This function fills
/// the invariant fields shared by Sync, Follow_Up, Announce, and Delay_Resp.
///
/// # Field layout written
///
/// | Offset  | Field              | Value |
/// |---------|--------------------|-------|
/// | 0       | messageType        | `msg_type` |
/// | 1       | versionPTP         | 0x02 |
/// | 2..4    | messageLength      | `length` (big-endian) |
/// | 4..8    | flags / reserved   | `flags` (big-endian u32) |
/// | 20..28  | sourcePortIdentity | `OUR_CLOCK_ID` |
/// | 28..30  | portNumber         | 1 (big-endian) |
/// | 30..32  | sequenceId         | `seq` (big-endian) |
/// | 32      | controlField       | `control` |
/// | 33      | logMessageInterval | `log_msg_interval` |
/// | 34..40  | originTimestamp seconds | `secs` lower 6 bytes (big-endian) |
/// | 40..44  | originTimestamp nanoseconds | `ns` (big-endian u32) |
#[allow(clippy::too_many_arguments)]
fn write_ptp_header(
    msg: &mut [u8],
    msg_type: u8,
    length: u16,
    flags: u32,
    seq: u16,
    control: u8,
    log_msg_interval: u8,
    timestamp_ns: u64,
) {
    // Transport-specific nibble 0x8 in upper 4 bits (observed in all native B&O PTP packets).
    msg[0] = 0x80 | msg_type;
    msg[1] = 0x02; // PTP version 2
    msg[2..4].copy_from_slice(&length.to_be_bytes());
    msg[4..8].copy_from_slice(&flags.to_be_bytes());
    msg[20..28].copy_from_slice(&OUR_CLOCK_ID);
    msg[28..30].copy_from_slice(&1u16.to_be_bytes()); // portNumber = 1
    msg[30..32].copy_from_slice(&seq.to_be_bytes());
    msg[32] = control;
    msg[33] = log_msg_interval;

    let (secs, ns) = split_timestamp(timestamp_ns);
    // IEEE 1588: 48-bit seconds field — use lower 6 bytes of u64
    let sec_bytes = secs.to_be_bytes();
    msg[34..40].copy_from_slice(&sec_bytes[2..8]);
    msg[40..44].copy_from_slice(&ns.to_be_bytes());
}

/// Build a 44-byte PTP v2 Sync message.
///
/// Sent every 1 second to 224.0.0.107:3319 and unicast to the speaker.
/// Always followed by a [`build_ptp_follow_up`] with the precise send timestamp.
///
/// | Field | Value |
/// |-------|-------|
/// | byte\[0\] | 0x00 (Sync) |
/// | byte\[1\] | 0x02 (PTP v2) |
/// | bytes\[34..40\] | seconds (6 bytes big-endian) |
/// | bytes\[40..44\] | nanoseconds (4 bytes big-endian) |
pub fn build_ptp_sync(seq: u16, timestamp_ns: u64) -> [u8; 44] {
    let mut msg = [0u8; 44];
    write_ptp_header(
        &mut msg,
        0x00, // messageType = Sync
        44,
        0x00000600, // flags (verified from native B&O session capture)
        seq,
        0x00, // controlField = Sync
        0x00, // logMessageInterval
        timestamp_ns,
    );
    msg
}

/// Build a 44-byte PTP v2 Follow_Up message.
///
/// Sent immediately after [`build_ptp_sync`] to 224.0.0.107:3320 and unicast
/// to the speaker. Carries the precise transmission timestamp of the Sync.
///
/// | Field | Value |
/// |-------|-------|
/// | byte\[0\] | 0x08 (Follow_Up) |
/// | byte\[32\] | 0x02 (controlField) |
pub fn build_ptp_follow_up(seq: u16, timestamp_ns: u64) -> [u8; 44] {
    let mut msg = [0u8; 44];
    write_ptp_header(
        &mut msg,
        0x08, // messageType = Follow_Up
        44,
        0x00000600, // flags (verified from native B&O session capture)
        seq,
        0x02, // controlField = Follow_Up
        0x00,
        timestamp_ns,
    );
    msg
}

/// Build a 64-byte PTP v2 Announce message.
///
/// Sent every 2 seconds to 224.0.0.107:3320 (the general port, as in the
/// reference capture) for BMCA advertisement.
/// The `priority1` field is set to 0, the lowest value (see the comment in the
/// builder for the evidence level).
///
/// The Announce body (bytes 44..64) contains the clockQuality and
/// grandmaster identity fields per IEEE 1588-2008 §13.5.
///
/// | Field | Offset | Value |
/// |-------|--------|-------|
/// | byte\[0\] | 0 | 0x0B (Announce) |
/// | utcOffset | 44..46 | 0 |
/// | priority1 | 47 | 0 |
/// | clockClass | 48 | 248 |
/// | clockAccuracy | 49 | 0xFE |
/// | offsetScaledLogVariance | 50..52 | 0xFFFF |
/// | priority2 | 52 | 128 |
/// | grandmasterIdentity | 53..61 | OUR_CLOCK_ID |
/// | stepsRemoved | 61..63 | 0 |
/// | timeSource | 63 | 0xA0 |
pub fn build_ptp_announce(seq: u16, timestamp_ns: u64) -> [u8; 64] {
    let mut msg = [0u8; 64];
    write_ptp_header(
        &mut msg,
        0x0B, // messageType = Announce
        64,
        0x00000200, // flags (verified from native B&O capture)
        seq,
        0x05, // controlField = Announce
        0x01, // logMessageInterval = 1 (2 s period)
        timestamp_ns,
    );

    // Announce body — IEEE 1588-2008 §13.5
    // bytes 44..46: currentUtcOffset = 0
    msg[44..46].copy_from_slice(&0u16.to_be_bytes());
    // byte 47: grandmasterPriority1
    // The library announces Priority1 0, the lowest value, which wins the IEEE 1588
    // BMCA comparison against any higher Priority1 (spec-derived). The Emerge in the
    // reference capture announces 126; a takeover against a speaker announcing a
    // value below 126 was not tested (docs/ptp-clock.md, "BMCA Takeover").
    msg[47] = 0;
    // byte 48: clockClass = 248 (default, free-running)
    msg[48] = 248;
    // byte 49: clockAccuracy = 0xFE (unknown)
    msg[49] = 0xFE;
    // bytes 50..52: offsetScaledLogVariance = 0xFFFF
    msg[50..52].copy_from_slice(&0xFFFFu16.to_be_bytes());
    // byte 52: grandmasterPriority2 = 128
    msg[52] = 128;
    // bytes 53..61: grandmasterIdentity
    msg[53..61].copy_from_slice(&OUR_CLOCK_ID);
    // bytes 61..63: stepsRemoved = 0
    msg[61..63].copy_from_slice(&0u16.to_be_bytes());
    // byte 63: timeSource = 0xA0 (INTERNAL_OSCILLATOR)
    msg[63] = 0xA0;

    msg
}

/// Build a 54-byte PTP v2 Delay_Resp message.
///
/// Sent in response to a Delay_Req received from the speaker. The requester's
/// clock identity and port number are echoed back in the Delay_Resp body.
///
/// | Field | Offset | Value |
/// |-------|--------|-------|
/// | byte\[0\] | 0 | 0x09 (Delay_Resp) |
/// | requestingPortIdentity.clockId | 44..52 | `requester_clock_id` |
/// | requestingPortIdentity.port | 52..54 | `requester_port` (big-endian) |
pub fn build_ptp_delay_resp(
    seq: u16,
    timestamp_ns: u64,
    requester_clock_id: &[u8; 8],
    requester_port: u16,
) -> [u8; 54] {
    let mut msg = [0u8; 54];
    write_ptp_header(
        &mut msg,
        0x09, // messageType = Delay_Resp
        54,
        0x00000600, // flags (verified from native B&O capture)
        seq,
        0x03, // controlField = Delay_Resp
        0x00,
        timestamp_ns,
    );

    // Delay_Resp body: requestingPortIdentity
    msg[44..52].copy_from_slice(requester_clock_id);
    msg[52..54].copy_from_slice(&requester_port.to_be_bytes());

    msg
}

/// Parse a PTP Announce message and extract identity, priority, and epoch.
///
/// Returns `None` if:
/// - Buffer is shorter than 64 bytes
/// - `buf[0] & 0x0F` is not `0x0B` (Announce message type, masked for transport nibble)
///
/// The returned [`PtpAnnounceInfo`] contains the clock identity from
/// `sourcePortIdentity` (bytes 20..28), the priority1 field (byte 47),
/// and the epoch in seconds from the origin timestamp (bytes 34..40).
pub fn parse_ptp_announce(buf: &[u8]) -> Option<PtpAnnounceInfo> {
    if buf.len() < 64 {
        return None;
    }
    if buf[0] & 0x0F != 0x0B {
        return None;
    }

    let mut clock_id = [0u8; 8];
    clock_id.copy_from_slice(&buf[20..28]);

    let priority1 = buf[47];

    // 6-byte big-endian seconds field — zero-extend to u64
    let mut sec_buf = [0u8; 8];
    sec_buf[2..8].copy_from_slice(&buf[34..40]);
    let epoch_seconds = u64::from_be_bytes(sec_buf);

    Some(PtpAnnounceInfo {
        clock_id,
        priority1,
        epoch_seconds,
    })
}

/// Information extracted from a PTP Sync message.
///
/// Returned by `parse_ptp_sync`, which `observe_grandmaster_on` uses. Sync
/// messages do not carry BMCA fields (no priority1), but do carry the origin
/// timestamp which gives the speaker's current clock epoch.
#[derive(Debug, Clone, PartialEq)]
pub struct PtpSyncInfo {
    /// Source clock identity from sourcePortIdentity (bytes \[20..28\]).
    pub clock_id: [u8; 8],
    /// Origin timestamp in whole seconds (6-byte big-endian field at \[34..40\]).
    pub epoch_seconds: u64,
    /// Origin timestamp sub-second nanoseconds (4-byte big-endian at \[40..44\]).
    pub epoch_nanoseconds: u32,
}

impl PtpSyncInfo {
    /// The origin timestamp as whole nanoseconds, or `None` if it is not a
    /// representable, well-formed timestamp.
    ///
    /// The seconds field is a 48-bit value taken from an unauthenticated LAN
    /// datagram, so the conversion is checked: `None` when the nanoseconds field
    /// is `>= 1_000_000_000`, or when `seconds * 1e9 + nanoseconds` would
    /// overflow `u64` (which would panic in a debug build and wrap in release).
    pub fn epoch_ns(&self) -> Option<u64> {
        if self.epoch_nanoseconds >= 1_000_000_000 {
            return None;
        }
        self.epoch_seconds
            .checked_mul(1_000_000_000)?
            .checked_add(u64::from(self.epoch_nanoseconds))
    }
}

/// Parse a PTP Sync message and extract clock identity and epoch.
///
/// Returns `None` if:
/// - Buffer is shorter than 44 bytes (Sync is exactly 44 bytes)
/// - `buf[0] & 0x0F` is not `0x00` (not a Sync message type)
/// - the versionPTP nibble (`buf[1] & 0x0F`) is not 2
/// - messageLength (bytes 2..4, big-endian) is not 44
///
/// Evidence for the last two checks: in `captures/session-lifecycle.pcap`
/// all 242 PTP Sync messages (UDP 3319) carry version byte `0x02` and
/// messageLength 44, and [`build_ptp_sync`] writes the same values.
///
/// The returned [`PtpSyncInfo`] contains the clock identity from
/// `sourcePortIdentity` (bytes 20..28) and the epoch in seconds from
/// the origin timestamp (bytes 34..40), using the same 6-byte big-endian
/// zero-extend pattern as `parse_ptp_announce`.
pub fn parse_ptp_sync(buf: &[u8]) -> Option<PtpSyncInfo> {
    if buf.len() < 44 {
        return None;
    }
    if buf[0] & 0x0F != 0x00 {
        return None;
    }
    if buf[1] & 0x0F != 2 {
        return None;
    }
    if u16::from_be_bytes([buf[2], buf[3]]) != 44 {
        return None;
    }

    let mut clock_id = [0u8; 8];
    clock_id.copy_from_slice(&buf[20..28]);

    // 6-byte big-endian seconds field — zero-extend to u64
    let mut sec_buf = [0u8; 8];
    sec_buf[2..8].copy_from_slice(&buf[34..40]);
    let epoch_seconds = u64::from_be_bytes(sec_buf);

    // 4-byte big-endian sub-second nanoseconds at [40..44]
    let epoch_nanoseconds = u32::from_be_bytes([buf[40], buf[41], buf[42], buf[43]]);

    Some(PtpSyncInfo {
        clock_id,
        epoch_seconds,
        epoch_nanoseconds,
    })
}

/// The pair of UDP sockets the PTP layer needs, bound up front.
///
/// Binding is separated from running so that a port conflict on UDP 3319 is
/// reported by the caller at the step where it happens, and so that grandmaster
/// observation and the PTP master share the *same* bound event socket (a second
/// bind of 3319 would fail or steal datagrams).
///
/// - `event`: UDP [`PTP_EVENT_PORT`], multicast group [`PTP_MULTICAST`] joined.
/// - `general`: ephemeral port, used to send Follow_Up / Announce / Delay_Resp.
///
/// Requires the `tokio` feature.
#[cfg(feature = "tokio")]
pub struct PtpSockets {
    event: tokio::net::UdpSocket,
    general: tokio::net::UdpSocket,
}

#[cfg(feature = "tokio")]
impl PtpSockets {
    /// Bind the production sockets: `0.0.0.0:3319` joined to `224.0.0.107`.
    ///
    /// Returns [`crate::BeoMozartError::Bind`] naming the port if 3319 is taken.
    pub async fn bind() -> Result<Self, crate::BeoMozartError> {
        Self::bind_with(PTP_EVENT_PORT, true).await
    }

    /// Bind with an explicit event port and optional multicast join.
    ///
    /// `event_port = 0` lets the OS pick a free port (tests). A bind failure
    /// maps to [`crate::BeoMozartError::Bind`]; a multicast join failure maps to
    /// [`crate::BeoMozartError::Io`].
    pub async fn bind_with(
        event_port: u16,
        join_multicast: bool,
    ) -> Result<Self, crate::BeoMozartError> {
        use tokio::net::UdpSocket;

        let event = UdpSocket::bind(("0.0.0.0", event_port))
            .await
            .map_err(|source| crate::BeoMozartError::Bind {
                port: event_port,
                source,
            })?;
        if join_multicast {
            event.join_multicast_v4(PTP_MULTICAST, Ipv4Addr::UNSPECIFIED)?;
        }
        let general = UdpSocket::bind("0.0.0.0:0").await?;
        Ok(Self { event, general })
    }

    /// The local UDP port of the event socket (useful when bound with port 0).
    pub fn event_port(&self) -> u16 {
        self.event.local_addr().map(|a| a.port()).unwrap_or(0)
    }
}

/// Number of consecutive failed datagram operations after which a clock task
/// ([`run_ptp_master_on`], [`crate::sptp::run_sptp_responder_on`]) gives up.
///
/// A single failed `send_to`/`recv_from` (for example `ENETUNREACH` during a Wi-Fi
/// roam, or `ENOBUFS`) is logged and skipped; only this many failures in a row end
/// the task with the last I/O error.
pub const MAX_CONSECUTIVE_CLOCK_IO_ERRORS: u32 = 300;

/// Tracks failed datagram operations of one kind (send or receive) in a clock task.
///
/// `ok` resets the consecutive count; `record` logs the first three failures and
/// every 100th, and returns the I/O error only once `max` failures happened in a row.
#[cfg(feature = "tokio")]
pub(crate) struct IoErrorStreak {
    what: &'static str,
    max: u32,
    consecutive: u32,
    total: u64,
}

#[cfg(feature = "tokio")]
impl IoErrorStreak {
    pub(crate) fn new(what: &'static str, max: u32) -> Self {
        Self {
            what,
            max,
            consecutive: 0,
            total: 0,
        }
    }

    /// Record a successful operation.
    pub(crate) fn ok(&mut self) {
        self.consecutive = 0;
    }

    /// Record a failed operation. Returns `Err` once `max` failures happened in a row.
    pub(crate) fn record(&mut self, e: std::io::Error) -> Result<(), crate::BeoMozartError> {
        self.total += 1;
        self.consecutive += 1;
        if self.total <= 3 || self.total.is_multiple_of(100) {
            tracing::warn!("{} failed ({} so far): {}", self.what, self.total, e);
        }
        if self.consecutive >= self.max {
            Err(crate::BeoMozartError::Io(e))
        } else {
            Ok(())
        }
    }
}

/// `send_to` that treats a failure as non-fatal until `streak` reaches its limit.
#[cfg(feature = "tokio")]
pub(crate) async fn send_tolerant<A: tokio::net::ToSocketAddrs>(
    sock: &tokio::net::UdpSocket,
    msg: &[u8],
    dest: A,
    streak: &mut IoErrorStreak,
) -> Result<(), crate::BeoMozartError> {
    match sock.send_to(msg, dest).await {
        Ok(_) => {
            streak.ok();
            Ok(())
        }
        Err(e) => streak.record(e),
    }
}

/// Async PTP master runner (requires `tokio` feature).
///
/// Convenience wrapper: binds [`PtpSockets::bind`] then runs
/// [`run_ptp_master_on`]. Prefer binding first so a port conflict is surfaced
/// before the caller reports the master as running.
#[cfg(feature = "tokio")]
pub async fn run_ptp_master(
    speaker_ip: String,
    clock: std::sync::Arc<crate::clock::BridgeClock>,
) -> Result<(), crate::BeoMozartError> {
    let sockets = PtpSockets::bind().await?;
    run_ptp_master_on(sockets, speaker_ip, clock).await
}

/// Run the PTP master loop on already-bound [`PtpSockets`].
///
/// Loops:
/// - Sends Sync + Follow_Up every 1 second (to multicast and unicast speaker)
/// - Sends Announce every 2 seconds (to multicast only)
/// - Responds to Delay_Req with Delay_Resp on port 3320
///
/// Length guard: any received datagram shorter than 44 bytes is
/// discarded with `continue` before any header field is accessed.
///
/// ## Logging
///
/// The per-packet lines (`PTP Sync+FU`, `PTP Announce`, `PTP Delay_Resp`) are
/// logged at `debug` level, every packet, none at `info`; `PTP Master: listening`
/// stays at `info`. A [`Session`][crate::session::Session] adds one
/// `clock liveness` info line every 10 minutes with the packet totals.
///
/// ## I/O errors
///
/// A failed send or receive is logged and skipped, so one failed unicast send does
/// not stop the multicast Sync/Announce. The loop returns the I/O error only after
/// [`MAX_CONSECUTIVE_CLOCK_IO_ERRORS`] sends (or receives) failed in a row. The loop
/// otherwise never returns: a caller that spawns it should treat a return as a
/// failure of the clock source.
#[cfg(feature = "tokio")]
pub async fn run_ptp_master_on(
    sockets: PtpSockets,
    speaker_ip: String,
    clock: std::sync::Arc<crate::clock::BridgeClock>,
) -> Result<(), crate::BeoMozartError> {
    run_ptp_master_hooked(sockets, speaker_ip, clock, PtpMasterHooks::default()).await
}

/// Length of the wait a session start used to take after it spawned the PTP
/// master, 2 s.
///
/// Test and tool plumbing, not API. A session start does not wait there any
/// more (see [`BmcaWait`]). The constant is the cap of
/// [`BmcaWait::UntilTargetDelayReq`] and the length of the fixed variant of the
/// A/B switch, so either variant is never slower than the old fixed wait.
#[doc(hidden)]
#[cfg(feature = "tokio")]
pub const BMCA_WAIT_CAP: std::time::Duration = std::time::Duration::from_secs(2);

/// How a session start waits after it spawned the PTP master, before the SPTP
/// responder and the XMPP session start.
///
/// Test and tool plumbing, not API: the variants exist for A/B runs of the
/// session start. A session runs [`BmcaWait::Zero`]. In the live A/B of
/// 2026-12-15 (Beosound Emerge 2738 and Beosound Level 6476, firmware 6.5.0.26;
/// docs/session-flow.md, section 18) the 6 starts without the wait and the 12
/// with one were all judged clean by a microphone recording, and without the
/// wait the session-request came about 3 s earlier. The numbers, and what the
/// result rests on, are at `WaitVariants::default` in the `session` module.
///
/// [`BmcaWait::default`] is the event variant,
/// [`BmcaWait::UntilTargetDelayReq`] with [`BMCA_WAIT_CAP`] as its cap. It is
/// what the text `bmca=event` selects, not what a session runs.
#[doc(hidden)]
#[cfg(feature = "tokio")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BmcaWait {
    /// Sleep for the given time, whatever the speaker does (2 s was the
    /// behaviour before the live A/B).
    Fixed(std::time::Duration),
    /// End on the first PTP Delay_Req from the target speaker's IP, or at `cap`.
    ///
    /// In the live runs of 2026-12-15 this variant ran to its 2 s cap in 12 of
    /// 12 runs: the target's first Delay_Req came 2.0 to 2.1 s (Emerge) and, in
    /// most runs, about 4 s or about 6 s (Level) after the grandmaster
    /// observation.
    UntilTargetDelayReq {
        /// Longest time to wait for the Delay_Req.
        cap: std::time::Duration,
    },
    /// Do not wait (what a session start runs).
    Zero,
}

#[cfg(feature = "tokio")]
impl Default for BmcaWait {
    fn default() -> Self {
        BmcaWait::UntilTargetDelayReq { cap: BMCA_WAIT_CAP }
    }
}

/// What ended a [`BmcaWait`], as [`await_bmca`] reports it.
#[doc(hidden)]
#[cfg(feature = "tokio")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BmcaWaitEnd {
    /// The target speaker's first Delay_Req arrived (possibly before the wait began).
    Event,
    /// The cap was reached without a Delay_Req from the target speaker.
    Cap,
    /// The variant does not wait ([`BmcaWait::Zero`]).
    Skipped,
    /// The fixed sleep of [`BmcaWait::Fixed`] elapsed.
    Fixed,
}

/// Optional hooks of [`run_ptp_master_hooked`].
///
/// Test and tool plumbing, not API. Not `#[non_exhaustive]`: callers
/// write `PtpMasterHooks { field: .., ..Default::default() }`, so a field can be
/// added later without breaking them.
#[doc(hidden)]
#[cfg(feature = "tokio")]
#[derive(Debug, Default)]
pub struct PtpMasterHooks {
    /// Set to `true` (held state, not an edge) on the first Delay_Req whose
    /// source IP is the target speaker's IP.
    pub target_delay_req: Option<tokio::sync::watch::Sender<bool>>,
    /// Receives [`crate::timing::TimingMark::FirstTargetDelayReq`] on that
    /// Delay_Req (first write wins).
    pub timeline: Option<std::sync::Arc<crate::timing::SessionTimeline>>,
    /// Counts the Sync+Follow_Up pairs, Announces and Delay_Resps the master
    /// sends, for the liveness line of [`run_clock_summary`].
    pub stats: Option<std::sync::Arc<ClockStats>>,
}

/// Packet counters of the two clock tasks (PTP master and SPTP responder), shared
/// through an `Arc` so one task ([`run_clock_summary`]) can report both.
///
/// Test and tool plumbing, not API. The counters only grow; they are
/// relaxed atomics because they feed a log line, nothing else.
#[doc(hidden)]
#[cfg(feature = "tokio")]
#[derive(Debug, Default)]
pub struct ClockStats {
    sync: std::sync::atomic::AtomicU64,
    announce: std::sync::atomic::AtomicU64,
    delay_resp: std::sync::atomic::AtomicU64,
    sptp_requests: std::sync::atomic::AtomicU64,
}

/// A reading of [`ClockStats`]: totals since the stats were created.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClockCounts {
    /// Sync+Follow_Up pairs sent by the PTP master.
    pub sync: u64,
    /// Announce messages sent by the PTP master.
    pub announce: u64,
    /// Delay_Resp messages sent by the PTP master.
    pub delay_resp: u64,
    /// Delay_Req messages the SPTP responder accepted (and answered).
    pub sptp_requests: u64,
}

#[cfg(feature = "tokio")]
impl ClockStats {
    /// Read all four counters.
    pub fn snapshot(&self) -> ClockCounts {
        use std::sync::atomic::Ordering::Relaxed;
        ClockCounts {
            sync: self.sync.load(Relaxed),
            announce: self.announce.load(Relaxed),
            delay_resp: self.delay_resp.load(Relaxed),
            sptp_requests: self.sptp_requests.load(Relaxed),
        }
    }

    pub(crate) fn count_sync(&self) {
        self.sync.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn count_announce(&self) {
        self.announce
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn count_delay_resp(&self) {
        self.delay_resp
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn count_sptp_request(&self) {
        self.sptp_requests
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Period of the `clock liveness` info line: 600 s.
#[doc(hidden)]
#[cfg(feature = "tokio")]
pub const CLOCK_SUMMARY_PERIOD: std::time::Duration = std::time::Duration::from_secs(600);

/// Log one `clock liveness:` info line every `period`, first at `period` after
/// the call (never at start), and never return.
///
/// The per-packet PTP and SPTP lines are at debug level; this line is the
/// liveness signal at info. It carries the four totals of `stats` and their
/// increase since the previous line, counts only, no address or identifier.
/// Spawn it and keep the abort handle, so it ends with the session. Test and
/// tool plumbing, not API.
#[doc(hidden)]
#[cfg(feature = "tokio")]
pub async fn run_clock_summary(stats: std::sync::Arc<ClockStats>, period: std::time::Duration) {
    let start = tokio::time::Instant::now() + period;
    let mut ticker = tokio::time::interval_at(start, period);
    // A late tick must not be followed by a burst of catch-up lines.
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last = ClockCounts::default();
    let mut last_at = tokio::time::Instant::now();
    loop {
        ticker.tick().await;
        let now = tokio::time::Instant::now();
        let cur = stats.snapshot();
        tracing::info!(
            "clock liveness: sync={} announce={} delay_resp={} sptp_requests={} \
             (last {} s: sync +{} announce +{} delay_resp +{} sptp_requests +{})",
            cur.sync,
            cur.announce,
            cur.delay_resp,
            cur.sptp_requests,
            now.duration_since(last_at).as_secs(),
            cur.sync - last.sync,
            cur.announce - last.announce,
            cur.delay_resp - last.delay_resp,
            cur.sptp_requests - last.sptp_requests,
        );
        last = cur;
        last_at = now;
    }
}

/// Wait after the PTP master was spawned, as `wait` says.
///
/// Shared by [`crate::session::Session`] and `beo-stream`, so that their timing
/// matches. With [`BmcaWait::Zero`], which both run unless an A/B variant is
/// chosen, it returns at once. `target_delay_req` is the receiving end of
/// [`PtpMasterHooks::target_delay_req`]. The value is held state: a Delay_Req that
/// arrived before this call ends the wait at once. Only a PTP Delay_Req can end
/// the event variant, not an SPTP request: in the 20 timed runs of 2026-12-09
/// (docs/session-flow.md, section 18) the speaker's first SPTP request came
/// after its session-request. Test and tool plumbing, not API. The event variant
/// never lasts longer than its cap ([`BMCA_WAIT_CAP`] in the A/B switch).
#[doc(hidden)]
#[cfg(feature = "tokio")]
pub async fn await_bmca(
    wait: BmcaWait,
    mut target_delay_req: tokio::sync::watch::Receiver<bool>,
) -> BmcaWaitEnd {
    use tracing::info;

    match wait {
        BmcaWait::Zero => {
            info!("BMCA wait skipped (zero)");
            BmcaWaitEnd::Skipped
        }
        BmcaWait::Fixed(d) => {
            tokio::time::sleep(d).await;
            BmcaWaitEnd::Fixed
        }
        BmcaWait::UntilTargetDelayReq { cap } => {
            let began = tokio::time::Instant::now();
            // `Ok(Ok(_))` is the event, `Ok(Err(_))` a master that ended (its
            // sender was dropped) and `Err(_)` the cap. The borrow guard of the
            // watch value is dropped inside the closure, before any later await.
            let outcome = tokio::time::timeout(cap, target_delay_req.wait_for(|v| *v))
                .await
                .map(|r| r.is_ok());
            match outcome {
                Ok(true) => {
                    info!(
                        "BMCA wait ended on the target speaker's first Delay_Req after {} ms",
                        began.elapsed().as_millis()
                    );
                    BmcaWaitEnd::Event
                }
                Ok(false) => {
                    info!(
                        "BMCA wait ended: the PTP master stopped before the target speaker's Delay_Req"
                    );
                    BmcaWaitEnd::Cap
                }
                Err(_) => {
                    info!(
                        "BMCA wait reached its {:?} cap without a Delay_Req from the target speaker",
                        cap
                    );
                    BmcaWaitEnd::Cap
                }
            }
        }
    }
}

/// [`run_ptp_master_on`] with [`PtpMasterHooks`].
///
/// Test and tool plumbing, not API. With the target Delay_Req hooks it
/// reports the first Delay_Req whose source IP is `speaker_ip`; a Delay_Req from
/// any other address never counts (in the timed runs of 2026-12-09 with the
/// Beosound Level as the target, the other speaker, the previous grandmaster,
/// sent its Delay_Req to us before the Level did). A `speaker_ip` that is not an
/// IP address never matches.
#[doc(hidden)]
#[cfg(feature = "tokio")]
pub async fn run_ptp_master_hooked(
    sockets: PtpSockets,
    speaker_ip: String,
    clock: std::sync::Arc<crate::clock::BridgeClock>,
    hooks: PtpMasterHooks,
) -> Result<(), crate::BeoMozartError> {
    use std::time::Duration;
    use tracing::{debug, info};

    let target_ip = speaker_ip.parse::<std::net::IpAddr>().ok();

    let PtpSockets {
        event: sock,
        general: sock_resp,
    } = sockets;

    let mcast_event = format!("{}:{}", PTP_MULTICAST, PTP_EVENT_PORT);
    let mcast_general = format!("{}:{}", PTP_MULTICAST, PTP_GENERAL_PORT);
    let speaker_event = format!("{}:{}", speaker_ip, PTP_EVENT_PORT);
    let speaker_general = format!("{}:{}", speaker_ip, PTP_GENERAL_PORT);

    info!(
        "PTP Master: listening on :3319, multicast {}",
        PTP_MULTICAST
    );

    let mut sync_seq: u16 = 0;
    let mut announce_seq: u16 = 0;

    let mut sends = IoErrorStreak::new("PTP send", MAX_CONSECUTIVE_CLOCK_IO_ERRORS);
    let mut recvs = IoErrorStreak::new("PTP receive", MAX_CONSECUTIVE_CLOCK_IO_ERRORS);

    let mut sync_interval = tokio::time::interval(Duration::from_secs(1));
    let mut announce_interval = tokio::time::interval(Duration::from_secs(2));
    let mut buf = [0u8; 256];

    loop {
        tokio::select! {
            _ = sync_interval.tick() => {
                let ts = clock.get_ptp_ns();
                let sync_msg = build_ptp_sync(sync_seq, ts);
                send_tolerant(&sock, &sync_msg, &mcast_event, &mut sends).await?;
                send_tolerant(&sock, &sync_msg, &speaker_event, &mut sends).await?;

                let fu_ts = clock.get_ptp_ns();
                let fu_msg = build_ptp_follow_up(sync_seq, fu_ts);
                send_tolerant(&sock_resp, &fu_msg, &mcast_general, &mut sends).await?;
                send_tolerant(&sock_resp, &fu_msg, &speaker_general, &mut sends).await?;

                sync_seq = sync_seq.wrapping_add(1);
                if let Some(st) = &hooks.stats {
                    st.count_sync();
                }
                debug!(
                    "PTP Sync+FU #{}: {:.3}s -> {}+{}",
                    sync_seq,
                    ts as f64 / 1e9,
                    PTP_MULTICAST,
                    speaker_ip
                );
            }
            _ = announce_interval.tick() => {
                let ts = clock.get_ptp_ns();
                let announce_msg = build_ptp_announce(announce_seq, ts);
                // Announce goes to general port 3320 (verified from native B&O capture).
                send_tolerant(&sock_resp, &announce_msg, &mcast_general, &mut sends).await?;
                announce_seq = announce_seq.wrapping_add(1);
                if let Some(st) = &hooks.stats {
                    st.count_announce();
                }
                debug!("PTP Announce #{} -> {}", announce_seq, PTP_MULTICAST);
            }
            result = sock.recv_from(&mut buf) => {
                let (n, addr) = match result {
                    Ok(v) => {
                        recvs.ok();
                        v
                    }
                    Err(e) => {
                        // Back off briefly so a persistent receive error cannot spin the loop.
                        recvs.record(e)?;
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                // Length guard — discard any datagram shorter than a full PTP header
                if n < 44 {
                    continue;
                }
                let msg_type = buf[0] & 0x0F;
                if msg_type == 1 {
                    // Delay_Req
                    let mut req_clock_id = [0u8; 8];
                    req_clock_id.copy_from_slice(&buf[20..28]);
                    let req_seq = u16::from_be_bytes([buf[30], buf[31]]);
                    let ts = clock.get_ptp_ns();
                    let resp = build_ptp_delay_resp(req_seq, ts, &req_clock_id, 1);
                    send_tolerant(&sock_resp, &resp, (addr.ip(), PTP_GENERAL_PORT), &mut sends).await?;
                    if let Some(st) = &hooks.stats {
                        st.count_delay_resp();
                    }
                    debug!("PTP Delay_Resp: seq={} -> {}", req_seq, addr.ip());
                    if target_ip == Some(addr.ip()) {
                        if let Some(t) = &hooks.timeline {
                            t.mark(crate::timing::TimingMark::FirstTargetDelayReq);
                        }
                        if let Some(tx) = &hooks.target_delay_req {
                            tx.send_replace(true);
                        }
                    }
                }
            }
        }
    }
}

/// Format an 8-byte clock identity as colon-separated lowercase hex.
#[cfg(feature = "tokio")]
fn format_clock_id(id: &[u8; 8]) -> String {
    id.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// A PTP grandmaster observed on the event socket.
#[cfg(feature = "tokio")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedGrandmaster {
    /// Epoch (nanoseconds) taken from the Sync origin timestamp.
    pub epoch_ns: u64,
    /// Source address of the Sync datagram.
    pub source: std::net::SocketAddr,
    /// Clock identity from the Sync sourcePortIdentity.
    pub clock_id: [u8; 8],
}

/// Observe the current PTP grandmaster's epoch, from *any* sender, on
/// already-bound [`PtpSockets`].
///
/// This does NOT filter by a target IP. In a B&O
/// network the PTP grandmaster is chosen by BMCA election: exactly one device
/// multicasts Sync and all others are silent slaves. The target speaker we
/// want to stream to is often a slave, and a slave emits no Sync, so filtering
/// on the target's IP times out whenever the target is a slave. We instead
/// adopt whichever device currently drives the clock, then take over as
/// grandmaster (Priority1 = 0) at the same epoch, so that the library's clock
/// continues the grandmaster's instead of jumping (code-derived; whether a
/// speaker re-slaves cleanly is not established, docs/ptp-clock.md, "Epoch
/// Adoption").
///
/// Returns:
/// - `Ok(Some(gm))` on the first valid Sync;
/// - `Ok(None)` if none is seen within `timeout_secs` (a genuine timeout, e.g.
///   a fresh network with no active grandmaster); the caller should fall back
///   to [`DEFAULT_EPOCH_NS`];
/// - `Err(_)` if the socket fails (a receive error). A socket failure is never
///   reported as "no grandmaster".
///
/// The event socket is only read, never consumed, so the same sockets can go on
/// to [`run_ptp_master_on`].
///
/// # Security
///
/// PTP has no authentication: any LAN host that sends a well-formed Sync first
/// is adopted as the grandmaster. Mitigation is validation (version 2,
/// messageLength 44, nanoseconds below 1e9, checked arithmetic, see
/// [`parse_ptp_sync`] and [`PtpSyncInfo::epoch_ns`]) plus prominent logging of
/// the adopted source address and clock identity (beo-stream prints it at
/// Step 3). The residual risk is accepted: a home LAN is the deployment target.
#[cfg(feature = "tokio")]
pub async fn observe_grandmaster_on(
    sockets: &PtpSockets,
    timeout_secs: u64,
) -> Result<Option<ObservedGrandmaster>, crate::BeoMozartError> {
    use std::time::Duration;
    use tracing::{debug, info};

    info!(
        "Grandmaster observe: listening on {}:{} for any Sync (timeout {}s)",
        PTP_MULTICAST,
        sockets.event_port(),
        timeout_secs
    );

    let mut buf = [0u8; 256];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);

    loop {
        let recv_fut = sockets.event.recv_from(&mut buf);
        match tokio::time::timeout_at(deadline, recv_fut).await {
            Err(_elapsed) => return Ok(None),
            Ok(Err(e)) => return Err(crate::BeoMozartError::Io(e)),
            Ok(Ok((n, addr))) => {
                if n < 44 {
                    continue;
                }
                if let Some(info) = parse_ptp_sync(&buf[..n]) {
                    let Some(epoch_ns) = info.epoch_ns() else {
                        debug!("ignoring Sync with out-of-range timestamp from {addr}");
                        continue;
                    };
                    info!(
                        "Grandmaster adopted: epoch {}s ({} ns) from {} (clock id {})",
                        info.epoch_seconds,
                        epoch_ns,
                        addr,
                        format_clock_id(&info.clock_id)
                    );
                    return Ok(Some(ObservedGrandmaster {
                        epoch_ns,
                        source: addr,
                        clock_id: info.clock_id,
                    }));
                }
            }
        }
    }
}

/// Observe the grandmaster epoch on freshly bound sockets.
///
/// Thin wrapper over [`observe_grandmaster_on`]: binds its own [`PtpSockets`]
/// (so a port conflict is `Err(Bind)`, not "no grandmaster") and returns only
/// the epoch. The sockets are dropped on return; callers that go on to run the
/// master should bind once and use [`observe_grandmaster_on`] instead.
#[cfg(feature = "tokio")]
pub async fn observe_grandmaster_epoch(
    timeout_secs: u64,
) -> Result<Option<u64>, crate::BeoMozartError> {
    let sockets = PtpSockets::bind().await?;
    Ok(observe_grandmaster_on(&sockets, timeout_secs)
        .await?
        .map(|gm| gm.epoch_ns))
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- Constants ---

    #[test]
    fn test_our_clock_id_value() {
        assert_eq!(
            OUR_CLOCK_ID,
            [0x00, 0x00, 0x00, 0xFF, 0xFE, 0x4D, 0x4F, 0x5A],
            "OUR_CLOCK_ID must be the fixed EUI-64 identity"
        );
    }

    // --- split_timestamp ---

    #[test]
    fn test_split_timestamp_whole_seconds() {
        let (secs, ns) = split_timestamp(1_500_000_000_000);
        assert_eq!(secs, 1500, "seconds must be 1500");
        assert_eq!(ns, 0, "sub-second ns must be 0 for exact seconds");
    }

    #[test]
    fn test_split_timestamp_with_nanoseconds() {
        let (secs, ns) = split_timestamp(1_500_500_000_000);
        assert_eq!(secs, 1500, "seconds must be 1500");
        assert_eq!(ns, 500_000_000, "sub-second ns must be 500_000_000");
    }

    #[test]
    fn test_split_timestamp_zero() {
        let (secs, ns) = split_timestamp(0);
        assert_eq!(secs, 0);
        assert_eq!(ns, 0);
    }

    // --- build_ptp_sync ---

    #[test]
    fn test_build_ptp_sync_length() {
        let msg = build_ptp_sync(1, 1_500_000_000_000);
        assert_eq!(msg.len(), 44, "PTP Sync must be 44 bytes");
    }

    #[test]
    fn test_build_ptp_sync_msg_type() {
        let msg = build_ptp_sync(1, 0);
        assert_eq!(
            msg[0], 0x80,
            "PTP Sync byte[0] must be 0x80 (transport=0x8 | type=0x0)"
        );
    }

    #[test]
    fn test_build_ptp_sync_version() {
        let msg = build_ptp_sync(1, 0);
        assert_eq!(msg[1], 0x02, "PTP Sync version must be 0x02");
    }

    #[test]
    fn test_build_ptp_sync_clock_id() {
        let msg = build_ptp_sync(42, 0);
        assert_eq!(&msg[20..28], &OUR_CLOCK_ID, "clock_id must be OUR_CLOCK_ID");
    }

    #[test]
    fn test_build_ptp_sync_seq() {
        let msg = build_ptp_sync(42, 0);
        let seq = u16::from_be_bytes([msg[30], msg[31]]);
        assert_eq!(seq, 42, "seq must be 42");
    }

    #[test]
    fn test_build_ptp_sync_control() {
        let msg = build_ptp_sync(1, 0);
        assert_eq!(msg[32], 0x00, "Sync control byte must be 0x00");
    }

    #[test]
    fn test_build_ptp_sync_timestamp_seconds() {
        // 1_500_000_000_000 ns = 1500 s exactly
        let msg = build_ptp_sync(0, 1_500_000_000_000);
        let mut sec_buf = [0u8; 8];
        sec_buf[2..8].copy_from_slice(&msg[34..40]);
        let secs = u64::from_be_bytes(sec_buf);
        assert_eq!(secs, 1500, "PTP seconds at [34..40] must be 1500");
    }

    #[test]
    fn test_build_ptp_sync_timestamp_nanoseconds() {
        // 1_500_500_000_000 ns = 1500 s + 500_000_000 ns
        let msg = build_ptp_sync(0, 1_500_500_000_000);
        let nsecs = u32::from_be_bytes([msg[40], msg[41], msg[42], msg[43]]);
        assert_eq!(
            nsecs, 500_000_000,
            "PTP nanoseconds at [40..44] must be 500_000_000"
        );
    }

    // --- build_ptp_follow_up ---

    #[test]
    fn test_build_ptp_follow_up_length() {
        let msg = build_ptp_follow_up(1, 0);
        assert_eq!(msg.len(), 44, "PTP Follow_Up must be 44 bytes");
    }

    #[test]
    fn test_build_ptp_follow_up_msg_type() {
        let msg = build_ptp_follow_up(1, 0);
        assert_eq!(
            msg[0], 0x88,
            "Follow_Up byte[0] must be 0x88 (transport=0x8 | type=0x8)"
        );
    }

    #[test]
    fn test_build_ptp_follow_up_control() {
        let msg = build_ptp_follow_up(1, 0);
        assert_eq!(msg[32], 0x02, "Follow_Up control must be 0x02");
    }

    #[test]
    fn test_build_ptp_follow_up_clock_id() {
        let msg = build_ptp_follow_up(7, 0);
        assert_eq!(&msg[20..28], &OUR_CLOCK_ID);
    }

    // --- build_ptp_announce ---

    #[test]
    fn test_build_ptp_announce_length() {
        let msg = build_ptp_announce(0, 0);
        assert_eq!(msg.len(), 64, "PTP Announce must be 64 bytes");
    }

    #[test]
    fn test_build_ptp_announce_msg_type() {
        let msg = build_ptp_announce(0, 0);
        assert_eq!(
            msg[0], 0x8B,
            "PTP Announce byte[0] must be 0x8B (transport=0x8 | type=0xB)"
        );
    }

    #[test]
    fn test_build_ptp_announce_priority1() {
        let msg = build_ptp_announce(0, 0);
        assert_eq!(
            msg[47], 0,
            "priority1 must be 0 to win BMCA against speakers"
        );
    }

    #[test]
    fn test_build_ptp_announce_clock_class() {
        let msg = build_ptp_announce(0, 0);
        assert_eq!(msg[48], 248, "clockClass must be 248");
    }

    #[test]
    fn test_build_ptp_announce_clock_accuracy() {
        let msg = build_ptp_announce(0, 0);
        assert_eq!(msg[49], 0xFE, "clockAccuracy must be 0xFE");
    }

    #[test]
    fn test_build_ptp_announce_variance() {
        let msg = build_ptp_announce(0, 0);
        let variance = u16::from_be_bytes([msg[50], msg[51]]);
        assert_eq!(variance, 0xFFFF, "offsetScaledLogVariance must be 0xFFFF");
    }

    #[test]
    fn test_build_ptp_announce_grandmaster_id() {
        let msg = build_ptp_announce(0, 0);
        assert_eq!(
            &msg[53..61],
            &OUR_CLOCK_ID,
            "grandmasterIdentity must be OUR_CLOCK_ID"
        );
    }

    #[test]
    fn test_build_ptp_announce_steps_removed() {
        let msg = build_ptp_announce(0, 0);
        let steps = u16::from_be_bytes([msg[61], msg[62]]);
        assert_eq!(steps, 0, "stepsRemoved must be 0");
    }

    #[test]
    fn test_build_ptp_announce_time_source() {
        let msg = build_ptp_announce(0, 0);
        assert_eq!(msg[63], 0xA0, "timeSource must be 0xA0");
    }

    #[test]
    fn test_build_ptp_announce_control() {
        let msg = build_ptp_announce(0, 0);
        assert_eq!(msg[32], 0x05, "Announce control must be 0x05");
    }

    // --- build_ptp_delay_resp ---

    #[test]
    fn test_build_ptp_delay_resp_length() {
        let cid = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
        let msg = build_ptp_delay_resp(5, 0, &cid, 1);
        assert_eq!(msg.len(), 54, "Delay_Resp must be 54 bytes");
    }

    #[test]
    fn test_build_ptp_delay_resp_msg_type() {
        let cid = [0; 8];
        let msg = build_ptp_delay_resp(0, 0, &cid, 1);
        assert_eq!(
            msg[0], 0x89,
            "Delay_Resp byte[0] must be 0x89 (transport=0x8 | type=0x9)"
        );
    }

    #[test]
    fn test_build_ptp_delay_resp_control() {
        let cid = [0; 8];
        let msg = build_ptp_delay_resp(0, 0, &cid, 1);
        assert_eq!(msg[32], 0x03, "Delay_Resp control must be 0x03");
    }

    #[test]
    fn test_build_ptp_delay_resp_requester_clock_id() {
        let cid = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
        let msg = build_ptp_delay_resp(5, 0, &cid, 1);
        assert_eq!(&msg[44..52], &cid, "requester clock_id must be at [44..52]");
    }

    #[test]
    fn test_build_ptp_delay_resp_requester_port() {
        let cid = [0; 8];
        let msg = build_ptp_delay_resp(5, 0, &cid, 42);
        let port = u16::from_be_bytes([msg[52], msg[53]]);
        assert_eq!(port, 42, "requester port must be at [52..54]");
    }

    // --- parse_ptp_announce ---

    fn make_announce_buf(clock_id: [u8; 8], priority1: u8, secs: u64, ns: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0] = 0x8B; // Announce type with transport nibble (matches real PTP packets)
        buf[1] = 0x02; // PTP v2
        buf[20..28].copy_from_slice(&clock_id);
        let sec_bytes = secs.to_be_bytes();
        buf[34..40].copy_from_slice(&sec_bytes[2..8]);
        buf[40..44].copy_from_slice(&ns.to_be_bytes());
        buf[47] = priority1;
        buf
    }

    #[test]
    fn test_parse_ptp_announce_extracts_clock_id() {
        let cid = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22];
        let buf = make_announce_buf(cid, 128, 1000, 0);
        let info = parse_ptp_announce(&buf).expect("should parse valid Announce");
        assert_eq!(info.clock_id, cid);
    }

    #[test]
    fn test_parse_ptp_announce_extracts_priority1() {
        let buf = make_announce_buf([0; 8], 200, 1000, 0);
        let info = parse_ptp_announce(&buf).expect("should parse");
        assert_eq!(info.priority1, 200);
    }

    #[test]
    fn test_parse_ptp_announce_extracts_epoch_seconds() {
        let buf = make_announce_buf([0; 8], 128, 56789, 0);
        let info = parse_ptp_announce(&buf).expect("should parse");
        assert_eq!(info.epoch_seconds, 56789);
    }

    #[test]
    fn test_parse_ptp_announce_too_short_returns_none() {
        let buf = vec![0u8; 40];
        assert!(
            parse_ptp_announce(&buf).is_none(),
            "short packet must return None"
        );
    }

    #[test]
    fn test_parse_ptp_announce_wrong_type_returns_none() {
        let mut buf = make_announce_buf([0; 8], 128, 1000, 0);
        buf[0] = 0x08; // Follow_Up
        assert!(parse_ptp_announce(&buf).is_none());
    }

    #[test]
    fn test_parse_ptp_announce_exact_64_bytes() {
        // Exactly 64 bytes with correct msg type must succeed
        let buf = make_announce_buf([0x01; 8], 128, 999, 500_000_000);
        assert!(parse_ptp_announce(&buf).is_some());
    }

    // --- parse_ptp_sync ---

    fn make_sync_buf(clock_id: [u8; 8], secs: u64, ns: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 44];
        buf[0] = 0x00; // Sync type
        buf[1] = 0x02; // PTP v2
        buf[2..4].copy_from_slice(&44u16.to_be_bytes()); // messageLength
        buf[20..28].copy_from_slice(&clock_id);
        let sec_bytes = secs.to_be_bytes();
        buf[34..40].copy_from_slice(&sec_bytes[2..8]);
        buf[40..44].copy_from_slice(&ns.to_be_bytes());
        buf
    }

    #[test]
    fn test_parse_ptp_sync_extracts_clock_id() {
        let cid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let buf = make_sync_buf(cid, 1000, 0);
        let info = parse_ptp_sync(&buf).expect("should parse valid Sync");
        assert_eq!(info.clock_id, cid);
    }

    #[test]
    fn test_parse_ptp_sync_extracts_epoch_seconds() {
        let buf = make_sync_buf([0; 8], 56789, 0);
        let info = parse_ptp_sync(&buf).expect("should parse valid Sync");
        assert_eq!(info.epoch_seconds, 56789);
    }

    #[test]
    fn test_parse_ptp_sync_too_short_returns_none() {
        let buf = vec![0u8; 40];
        assert!(
            parse_ptp_sync(&buf).is_none(),
            "short packet must return None"
        );
    }

    #[test]
    fn test_parse_ptp_sync_wrong_type_returns_none() {
        let mut buf = make_sync_buf([0; 8], 1000, 0);
        buf[0] = 0x0B; // Announce, not Sync
        assert!(parse_ptp_sync(&buf).is_none());
    }

    #[test]
    fn test_parse_ptp_sync_exact_44_bytes() {
        // Exactly 44 bytes with correct msg type must succeed
        let buf = make_sync_buf([0x01; 8], 999, 500_000_000);
        assert!(parse_ptp_sync(&buf).is_some());
    }

    // ── PtpSockets / observe_grandmaster_on (tokio) ───────────────────────

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_ptp_sockets_bind_conflict_is_bind_error() {
        let blocker = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind blocker");
        let port = blocker.local_addr().unwrap().port();
        match PtpSockets::bind_with(port, false).await {
            Err(crate::BeoMozartError::Bind { port: p, .. }) => assert_eq!(p, port),
            Err(other) => panic!("expected Bind error, got {other:?}"),
            Ok(_) => panic!("expected Bind error, bind unexpectedly succeeded"),
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_observe_grandmaster_on_returns_sync_source() {
        let sockets = PtpSockets::bind_with(0, false).await.expect("bind");
        let port = sockets.event_port();
        let t: u64 = 1_500_000_000_005;
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        sender
            .send_to(&build_ptp_sync(1, t), ("127.0.0.1", port))
            .expect("send");
        let gm = observe_grandmaster_on(&sockets, 2)
            .await
            .expect("no socket error")
            .expect("a Sync was sent");
        assert_eq!(gm.source.ip(), std::net::IpAddr::from([127, 0, 0, 1]));
        assert_eq!(gm.epoch_ns, t);
        assert_eq!(gm.clock_id, OUR_CLOCK_ID);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_observe_grandmaster_on_times_out_with_none() {
        let sockets = PtpSockets::bind_with(0, false).await.expect("bind");
        let res = observe_grandmaster_on(&sockets, 1).await;
        assert!(
            matches!(res, Ok(None)),
            "timeout must be Ok(None), got {res:?}"
        );
    }

    // ── BMCA wait and the target Delay_Req signal (tokio) ─────────────────

    /// A 44-byte PTP Delay_Req (message type 1) with a recognisable clock id.
    #[cfg(feature = "tokio")]
    fn delay_req_buf(seq: u16) -> [u8; 44] {
        let mut b = [0u8; 44];
        b[0] = 0x01;
        b[1] = 0x02;
        b[20..28].copy_from_slice(&[0xAA; 8]);
        b[30..32].copy_from_slice(&seq.to_be_bytes());
        b
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn test_await_bmca_event_ends_at_the_signal() {
        use std::time::Duration;
        let (tx, rx) = tokio::sync::watch::channel(false);
        let began = tokio::time::Instant::now();
        let sender = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            tx.send_replace(true);
            tx
        });
        let end = await_bmca(BmcaWait::default(), rx).await;
        assert_eq!(end, BmcaWaitEnd::Event);
        assert_eq!(began.elapsed(), Duration::from_millis(500));
        let _tx = sender.await.unwrap();
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_master_signals_target_delay_req() {
        use std::sync::Arc;
        use std::time::Duration;

        let sockets = PtpSockets::bind_with(0, false).await.expect("bind");
        let port = sockets.event_port();
        let clock = Arc::new(crate::clock::BridgeClock::new(DEFAULT_EPOCH_NS));
        let timeline = Arc::new(crate::timing::SessionTimeline::new());
        let (tx, mut rx) = tokio::sync::watch::channel(false);
        let hooks = PtpMasterHooks {
            target_delay_req: Some(tx),
            timeline: Some(timeline.clone()),
            ..Default::default()
        };
        let master = tokio::spawn(run_ptp_master_hooked(
            sockets,
            "127.0.0.1".to_string(),
            clock,
            hooks,
        ));
        assert!(!*rx.borrow(), "no signal before a Delay_Req");

        let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        sender
            .send_to(&delay_req_buf(7), ("127.0.0.1", port))
            .expect("send");
        tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|v| *v))
            .await
            .expect("the signal must be set")
            .expect("the master still holds the sender");
        assert!(
            timeline
                .get(crate::timing::TimingMark::FirstTargetDelayReq)
                .is_some(),
            "first_target_delay_req must be marked"
        );
        master.abort();
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn test_await_bmca_cap_ends_the_wait_at_the_cap() {
        use std::time::Duration;
        // The sender stays alive and silent: only the cap can end the wait.
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let began = tokio::time::Instant::now();
        let end = await_bmca(BmcaWait::UntilTargetDelayReq { cap: BMCA_WAIT_CAP }, rx).await;
        assert_eq!(end, BmcaWaitEnd::Cap);
        assert_eq!(began.elapsed(), Duration::from_secs(2));
        assert_eq!(BMCA_WAIT_CAP, Duration::from_secs(2));
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn test_await_bmca_signal_before_the_wait_ends_it_at_once() {
        // Held state, not an edge: the Delay_Req came before the wait began.
        let (_tx, rx) = tokio::sync::watch::channel(true);
        let began = tokio::time::Instant::now();
        let end = await_bmca(BmcaWait::default(), rx).await;
        assert_eq!(end, BmcaWaitEnd::Event);
        assert_eq!(began.elapsed(), std::time::Duration::ZERO);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn test_await_bmca_zero_skips_at_once() {
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let began = tokio::time::Instant::now();
        assert_eq!(await_bmca(BmcaWait::Zero, rx).await, BmcaWaitEnd::Skipped);
        assert_eq!(began.elapsed(), std::time::Duration::ZERO);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn test_await_bmca_fixed_sleeps_even_when_the_signal_is_set() {
        use std::time::Duration;
        let (_tx, rx) = tokio::sync::watch::channel(true);
        let began = tokio::time::Instant::now();
        let end = await_bmca(BmcaWait::Fixed(Duration::from_secs(2)), rx).await;
        assert_eq!(end, BmcaWaitEnd::Fixed);
        assert_eq!(began.elapsed(), Duration::from_secs(2));
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn test_await_bmca_ends_when_the_master_is_gone() {
        // A dropped sender (the master task ended) must not hold the start
        // for the whole cap; the supervisor reports the dead clock task.
        let (tx, rx) = tokio::sync::watch::channel(false);
        drop(tx);
        let began = tokio::time::Instant::now();
        let end = await_bmca(BmcaWait::default(), rx).await;
        assert_eq!(end, BmcaWaitEnd::Cap);
        assert_eq!(began.elapsed(), std::time::Duration::ZERO);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_master_target_delay_req_ignores_other_source() {
        use std::sync::Arc;
        use std::time::Duration;

        let sockets = PtpSockets::bind_with(0, false).await.expect("bind");
        let port = sockets.event_port();
        let clock = Arc::new(crate::clock::BridgeClock::new(DEFAULT_EPOCH_NS));
        let timeline = Arc::new(crate::timing::SessionTimeline::new());
        let (tx, mut rx) = tokio::sync::watch::channel(false);
        let hooks = PtpMasterHooks {
            target_delay_req: Some(tx),
            timeline: Some(timeline.clone()),
            ..Default::default()
        };
        // The target is 127.0.0.2; the Delay_Req comes from 127.0.0.1.
        let master = tokio::spawn(run_ptp_master_hooked(
            sockets,
            "127.0.0.2".to_string(),
            clock,
            hooks,
        ));

        let foreign = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind foreign sender");
        foreign
            .send_to(&delay_req_buf(1), ("127.0.0.1", port))
            .expect("send");
        // The master answers every Delay_Req; give it time to handle this one.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!*rx.borrow(), "a foreign Delay_Req must not set the signal");
        assert!(
            timeline
                .get(crate::timing::TimingMark::FirstTargetDelayReq)
                .is_none(),
            "a foreign Delay_Req must not mark first_target_delay_req"
        );

        // Control: the same master does react to the target's own address, so the
        // silence above is the source check and not a dead master.
        if let Ok(target) = std::net::UdpSocket::bind("127.0.0.2:0") {
            target
                .send_to(&delay_req_buf(2), ("127.0.0.1", port))
                .expect("send");
            tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|v| *v))
                .await
                .expect("the target's Delay_Req must set the signal")
                .expect("the master still holds the sender");
            assert!(timeline
                .get(crate::timing::TimingMark::FirstTargetDelayReq)
                .is_some());
        }
        master.abort();
    }

    // --- ClockStats and the clock liveness line ---

    /// A `tracing_subscriber` writer that collects the log text, so a test can
    /// assert what a level lets through.
    #[cfg(feature = "tokio")]
    #[derive(Clone, Default)]
    struct LogCapture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    #[cfg(feature = "tokio")]
    impl LogCapture {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }

        /// Install a subscriber for `max_level` on this thread until the guard drops.
        fn install(&self, max_level: tracing::Level) -> tracing::subscriber::DefaultGuard {
            let subscriber = tracing_subscriber::fmt()
                .with_writer(self.clone())
                .with_ansi(false)
                .with_max_level(max_level)
                .finish();
            tracing::subscriber::set_default(subscriber)
        }
    }

    #[cfg(feature = "tokio")]
    impl std::io::Write for LogCapture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[cfg(feature = "tokio")]
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
        type Writer = LogCapture;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn clock_summary_logs_one_line_at_600s_with_totals_and_increase() {
        use std::sync::Arc;
        use std::time::Duration;

        let capture = LogCapture::default();
        let _guard = capture.install(tracing::Level::INFO);
        let stats = Arc::new(ClockStats::default());
        for _ in 0..5 {
            stats.count_sync();
        }
        for _ in 0..2 {
            stats.count_announce();
        }
        stats.count_delay_resp();
        stats.count_sptp_request();
        stats.count_sptp_request();
        stats.count_sptp_request();

        let task = tokio::spawn(run_clock_summary(Arc::clone(&stats), CLOCK_SUMMARY_PERIOD));
        // Let the task create its timer before the clock moves.
        tokio::task::yield_now().await;
        assert_eq!(CLOCK_SUMMARY_PERIOD, Duration::from_secs(600));

        tokio::time::advance(Duration::from_secs(599)).await;
        tokio::task::yield_now().await;
        assert!(
            !capture.text().contains("clock liveness:"),
            "no line before 600 s, got: {}",
            capture.text()
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        let first = capture.text();
        assert_eq!(first.matches("clock liveness:").count(), 1, "{first}");
        assert!(
            first.contains(
                "sync=5 announce=2 delay_resp=1 sptp_requests=3 \
                 (last 600 s: sync +5 announce +2 delay_resp +1 sptp_requests +3)"
            ),
            "{first}"
        );

        // The second line carries the increase since the first one.
        stats.count_sync();
        stats.count_sync();
        stats.count_sptp_request();
        tokio::time::advance(Duration::from_secs(600)).await;
        tokio::task::yield_now().await;
        let both = capture.text();
        assert_eq!(both.matches("clock liveness:").count(), 2, "{both}");
        assert!(
            both.contains(
                "sync=7 announce=2 delay_resp=1 sptp_requests=4 \
                 (last 600 s: sync +2 announce +0 delay_resp +0 sptp_requests +1)"
            ),
            "{both}"
        );
        task.abort();
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn clock_stats_master_counts_sync_announce_and_delay_resp() {
        use std::sync::Arc;
        use std::time::Duration;

        let sockets = PtpSockets::bind_with(0, false).await.expect("bind");
        let port = sockets.event_port();
        let clock = Arc::new(crate::clock::BridgeClock::new(DEFAULT_EPOCH_NS));
        let stats = Arc::new(ClockStats::default());
        let hooks = PtpMasterHooks {
            stats: Some(Arc::clone(&stats)),
            ..Default::default()
        };
        let master = tokio::spawn(run_ptp_master_hooked(
            sockets,
            "127.0.0.1".to_string(),
            clock,
            hooks,
        ));

        // Both intervals tick at once, so one Sync pair and one Announce are due.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
        loop {
            let c = stats.snapshot();
            if c.sync >= 1 && c.announce >= 1 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "sync and announce must count within 1.5 s, got {c:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(stats.snapshot().delay_resp, 0, "no Delay_Req sent yet");

        let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        sender
            .send_to(&delay_req_buf(3), ("127.0.0.1", port))
            .expect("send");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while stats.snapshot().delay_resp == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "one Delay_Req must raise delay_resp"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(stats.snapshot().delay_resp, 1);
        master.abort();
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn clock_stats_sptp_counts_accepted_requests_only() {
        use std::sync::Arc;
        use std::time::Duration;

        let socket = crate::sptp::bind_sptp_socket_on(0).await.expect("bind");
        let port = socket.local_addr().expect("addr").port();
        let clock = Arc::new(crate::clock::BridgeClock::new(DEFAULT_EPOCH_NS));
        let stats = Arc::new(ClockStats::default());
        let responder = tokio::spawn(crate::sptp::run_sptp_responder_hooked(
            socket,
            clock,
            None,
            Some(Arc::clone(&stats)),
        ));

        let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        // Too short, and a wrong message type: neither is counted.
        sender
            .send_to(&[0x01; 10], ("127.0.0.1", port))
            .expect("send short");
        let mut wrong_type = delay_req_buf(1);
        wrong_type[0] = 0x02;
        sender
            .send_to(&wrong_type, ("127.0.0.1", port))
            .expect("send wrong type");
        // The accepted request arrives after both on the same socket, so the
        // responder has handled them when this one is counted.
        sender
            .send_to(&delay_req_buf(2), ("127.0.0.1", port))
            .expect("send");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while stats.snapshot().sptp_requests == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the accepted Delay_Req must be counted"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            stats.snapshot().sptp_requests,
            1,
            "a short datagram and a wrong type must not count"
        );
        responder.abort();
    }

    /// Run a real master and a real SPTP responder on loopback for about 1.6 s:
    /// at least two Syncs, one Announce, `requests` Delay_Req to each, and return
    /// what `capture` collected.
    #[cfg(feature = "tokio")]
    async fn clock_stats_log_scenario(requests: u16, capture: &LogCapture) -> String {
        use std::sync::Arc;
        use std::time::Duration;

        let sockets = PtpSockets::bind_with(0, false).await.expect("bind ptp");
        let ptp_port = sockets.event_port();
        let sptp_socket = crate::sptp::bind_sptp_socket_on(0)
            .await
            .expect("bind sptp");
        let sptp_port = sptp_socket.local_addr().expect("addr").port();
        let clock = Arc::new(crate::clock::BridgeClock::new(DEFAULT_EPOCH_NS));
        let master = tokio::spawn(run_ptp_master_on(
            sockets,
            "127.0.0.1".to_string(),
            Arc::clone(&clock),
        ));
        let responder = tokio::spawn(crate::sptp::run_sptp_responder_on(sptp_socket, clock));

        let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        for seq in 0..requests {
            sender
                .send_to(&delay_req_buf(seq), ("127.0.0.1", ptp_port))
                .expect("send ptp");
            sender
                .send_to(&delay_req_buf(seq), ("127.0.0.1", sptp_port))
                .expect("send sptp");
        }
        // The Sync interval is 1 s and ticks at once: 1.3 s covers two Syncs.
        tokio::time::sleep(Duration::from_millis(1300)).await;
        master.abort();
        responder.abort();
        capture.text()
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn clock_stats_log_levels_per_packet_lines_are_debug_only() {
        const PER_PACKET: [&str; 4] =
            ["PTP Sync+FU", "PTP Announce", "PTP Delay_Resp", "SPTP: req"];

        // At info no per-packet success line is written, and the two listening
        // lines stay at info.
        let info = LogCapture::default();
        let text = {
            let _guard = info.install(tracing::Level::INFO);
            clock_stats_log_scenario(5, &info).await
        };
        for what in PER_PACKET {
            assert!(
                !text.contains(what),
                "{what:?} must not be logged at info, got:\n{text}"
            );
        }
        assert!(text.contains("PTP Master: listening"), "{text}");
        assert!(text.contains("SPTP: responder listening"), "{text}");

        // At debug every packet is logged, not only the first three.
        let debug = LogCapture::default();
        let text = {
            let _guard = debug.install(tracing::Level::DEBUG);
            clock_stats_log_scenario(5, &debug).await
        };
        let count = |what: &str| text.lines().filter(|l| l.contains(what)).count();
        assert!(count("PTP Sync+FU") >= 2, "two Syncs sent:\n{text}");
        assert!(count("PTP Announce") >= 1, "one Announce sent:\n{text}");
        assert_eq!(
            count("PTP Delay_Resp"),
            5,
            "every Delay_Req answered:\n{text}"
        );
        assert_eq!(count("SPTP: req"), 5, "every SPTP request logged:\n{text}");
        for line in text
            .lines()
            .filter(|l| PER_PACKET.iter().any(|w| l.contains(w)))
        {
            assert!(
                line.contains("DEBUG"),
                "per-packet line not at debug: {line}"
            );
        }
    }

    // --- PtpSyncInfo::epoch_ns and header validation ---

    fn sync_info(secs: u64, ns: u32) -> PtpSyncInfo {
        PtpSyncInfo {
            clock_id: [0; 8],
            epoch_seconds: secs,
            epoch_nanoseconds: ns,
        }
    }

    #[test]
    fn test_sync_epoch_ns_exact() {
        assert_eq!(sync_info(1500, 5).epoch_ns(), Some(1_500_000_000_005));
    }

    #[test]
    fn test_sync_epoch_ns_rejects_out_of_range_nanoseconds() {
        assert_eq!(sync_info(1500, 1_000_000_000).epoch_ns(), None);
        assert_eq!(
            sync_info(1500, 999_999_999).epoch_ns(),
            Some(1_500_999_999_999)
        );
    }

    #[test]
    fn test_sync_epoch_ns_rejects_overflow() {
        // 2^47 s * 1e9 overflows u64; must be None, not a debug-build panic.
        assert_eq!(sync_info(1u64 << 47, 0).epoch_ns(), None);
        // Largest 48-bit seconds value must also be handled without panic.
        assert_eq!(sync_info((1u64 << 48) - 1, 999_999_999).epoch_ns(), None);
    }

    #[test]
    fn test_parse_ptp_sync_rejects_wrong_version() {
        let mut buf = make_sync_buf([0; 8], 1000, 0);
        buf[1] = 0x01;
        assert!(parse_ptp_sync(&buf).is_none());
    }

    #[test]
    fn test_parse_ptp_sync_rejects_wrong_message_length() {
        let mut buf = make_sync_buf([0; 8], 1000, 0);
        buf[2..4].copy_from_slice(&40u16.to_be_bytes());
        assert!(parse_ptp_sync(&buf).is_none());
    }

    #[test]
    fn test_parse_ptp_sync_accepts_build_ptp_sync_output() {
        let t: u64 = 1_500_500_000_000;
        let msg = build_ptp_sync(7, t);
        let info = parse_ptp_sync(&msg).expect("builder output must parse");
        assert_eq!(info.epoch_ns(), Some(t));
    }

    // --- clock-task I/O error tolerance ---

    #[cfg(feature = "tokio")]
    fn io_err() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::NetworkUnreachable, "unreachable")
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn test_io_error_streak_tolerates_isolated_errors() {
        let mut streak = IoErrorStreak::new("test", 3);
        for _ in 0..10 {
            assert!(streak.record(io_err()).is_ok());
            streak.ok();
        }
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn test_io_error_streak_fails_after_max_consecutive() {
        let mut streak = IoErrorStreak::new("test", 3);
        assert!(streak.record(io_err()).is_ok());
        assert!(streak.record(io_err()).is_ok());
        match streak.record(io_err()) {
            Err(crate::BeoMozartError::Io(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::NetworkUnreachable)
            }
            other => panic!("expected Io error on the third consecutive failure, got {other:?}"),
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_send_tolerant_swallows_one_failed_send() {
        // Port 0 is not a valid UDP destination: the send fails, but one failure is tolerated.
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let mut streak = IoErrorStreak::new("test", 2);
        let r = send_tolerant(&sock, b"x", ("127.0.0.1", 0u16), &mut streak).await;
        assert!(r.is_ok(), "a single failed send must not be fatal: {r:?}");
    }
}
