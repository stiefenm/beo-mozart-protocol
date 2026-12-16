//! SPTP responder on port 3195.
//!
//! Responds to Delay_Req messages (msg_type `0x01`) from B&O Mozart speakers
//! with Sync + Follow_Up packets using the packed `(sec << 32) | frac_ns`
//! timestamp format.
//!
//! ## Packet layout (44 bytes)
//!
//! | Offset | Size | Value | Description |
//! |--------|------|-------|-------------|
//! | 0 | 1 | `0x00` / `0x08` | msg_type (Sync / Follow_Up) |
//! | 1 | 1 | `0x02` | PTP version 2 |
//! | 2..4 | 2 | 44 (BE) | Total message length |
//! | 6..8 | 2 | `0x2600` / `0x0600` (BE) | Subtype (Sync / Follow_Up) |
//! | 30..32 | 2 | seq (BE) | Sequence number echoed from Delay_Req |
//! | 36..44 | 8 | packed timestamp (BE) | `(sec << 32) \| frac_ns` |
//!
//! ## Security
//!
//! The responder loop checks `n >= 44` and `buf[0] == 0x01` before accessing
//! any field — malformed or short packets are silently discarded.

#[cfg(feature = "tokio")]
use crate::BeoMozartError;

/// Build a raw 44-byte SPTP response message.
///
/// This is the shared builder used by [`build_sptp_sync`] and
/// [`build_sptp_follow_up`]. Fields not listed below are zero-padded.
///
/// # Arguments
///
/// - `msg_type` — `0x00` for Sync, `0x08` for Follow_Up
/// - `subtype` — `0x2600` for Sync, `0x0600` for Follow_Up
/// - `seq` — sequence number from the incoming Delay_Req (bytes 30..32)
/// - `timestamp_packed` — SPTP packed clock value from [`BridgeClock::get_sptp_packed`][crate::clock::BridgeClock::get_sptp_packed]
pub fn build_sptp_response(
    msg_type: u8,
    subtype: u16,
    seq: u16,
    timestamp_packed: u64,
) -> [u8; 44] {
    let mut msg = [0u8; 44];
    msg[0] = msg_type;
    msg[1] = 0x02; // PTP version 2
    msg[2..4].copy_from_slice(&44u16.to_be_bytes()); // length = 44
    msg[6..8].copy_from_slice(&subtype.to_be_bytes()); // subtype
    msg[30..32].copy_from_slice(&seq.to_be_bytes()); // sequence number
    msg[36..44].copy_from_slice(&timestamp_packed.to_be_bytes()); // packed timestamp
    msg
}

/// Build an SPTP Sync response (msg_type=`0x00`, subtype=`0x2600`).
///
/// # Example
///
/// ```rust
/// use beo_mozart::sptp::build_sptp_sync;
/// let packet = build_sptp_sync(42, 0x0000_002A_1DCD_6500);
/// assert_eq!(packet.len(), 44);
/// assert_eq!(packet[0], 0x00); // Sync
/// ```
pub fn build_sptp_sync(seq: u16, timestamp_packed: u64) -> [u8; 44] {
    build_sptp_response(0x00, 0x2600, seq, timestamp_packed)
}

/// Build an SPTP Follow_Up response (msg_type=`0x08`, subtype=`0x0600`).
///
/// # Example
///
/// ```rust
/// use beo_mozart::sptp::build_sptp_follow_up;
/// let packet = build_sptp_follow_up(42, 0x0000_002A_1DCD_6500);
/// assert_eq!(packet.len(), 44);
/// assert_eq!(packet[0], 0x08); // Follow_Up
/// ```
pub fn build_sptp_follow_up(seq: u16, timestamp_packed: u64) -> [u8; 44] {
    build_sptp_response(0x08, 0x0600, seq, timestamp_packed)
}

/// SPTP responder port.
pub const SPTP_PORT: u16 = 3195;

/// Bind the SPTP responder socket on `0.0.0.0:{port}`.
///
/// A failure is reported as [`BeoMozartError::Bind`] naming the port, so the
/// caller can stop at the step where the conflict happens instead of reporting
/// the responder as running.
///
/// Requires the `tokio` feature.
#[cfg(feature = "tokio")]
pub async fn bind_sptp_socket_on(port: u16) -> Result<tokio::net::UdpSocket, BeoMozartError> {
    tokio::net::UdpSocket::bind(("0.0.0.0", port))
        .await
        .map_err(|source| BeoMozartError::Bind { port, source })
}

/// Bind the SPTP responder socket on [`SPTP_PORT`] (UDP 3195).
///
/// Requires the `tokio` feature.
#[cfg(feature = "tokio")]
pub async fn bind_sptp_socket() -> Result<tokio::net::UdpSocket, BeoMozartError> {
    bind_sptp_socket_on(SPTP_PORT).await
}

/// Run the SPTP responder on UDP port 3195.
///
/// Convenience wrapper: binds [`bind_sptp_socket`] then runs
/// [`run_sptp_responder_on`]. Prefer binding first so a port conflict is
/// surfaced before the caller reports the responder as running.
///
/// Requires the `tokio` feature.
#[cfg(feature = "tokio")]
pub async fn run_sptp_responder(
    clock: std::sync::Arc<crate::clock::BridgeClock>,
) -> Result<(), BeoMozartError> {
    let socket = bind_sptp_socket().await?;
    run_sptp_responder_on(socket, clock).await
}

/// Run the SPTP responder loop on an already-bound socket.
///
/// Listens for Delay_Req messages and responds with Sync + Follow_Up using
/// SPTP packed timestamps from `clock`.
///
/// ## Filtering
///
/// Packets shorter than 44 bytes or with `buf[0] != 0x01` are discarded.
/// This prevents panics on field access from truncated or mis-addressed
/// datagrams.
///
/// ## Logging
///
/// Every accepted request is logged at `debug` level (`SPTP: req from ... seq=...`),
/// none at `info`; the `listening` line stays at `info`. A
/// [`Session`][crate::session::Session] adds one `clock liveness` info line every
/// 10 minutes with the request total. The listener sets the request rate and it
/// varies; the reference capture holds 75 Delay_Req in 70.8 s (docs/sptp-clock.md).
///
/// ## I/O errors
///
/// A failed receive or send is logged and skipped. The loop returns the I/O error
/// only after [`crate::ptp_master::MAX_CONSECUTIVE_CLOCK_IO_ERRORS`] receives (or
/// sends) failed in a row. The loop otherwise never returns: a caller that spawns it
/// should treat a return as a failure of the clock source.
///
/// Requires the `tokio` feature.
#[cfg(feature = "tokio")]
pub async fn run_sptp_responder_on(
    socket: tokio::net::UdpSocket,
    clock: std::sync::Arc<crate::clock::BridgeClock>,
) -> Result<(), BeoMozartError> {
    run_sptp_responder_inner(socket, clock, None, None).await
}

/// [`run_sptp_responder_on`] that also marks `first_sptp_delay_req` on `timeline`.
///
/// This is the timed variant used by `Session` and by `beo-stream`. The mark is set
/// when the first Delay_Req that passes the length and message-type filter arrives;
/// later requests leave it unchanged.
///
/// Requires the `tokio` feature.
#[doc(hidden)]
#[cfg(feature = "tokio")]
pub async fn run_sptp_responder_timed(
    socket: tokio::net::UdpSocket,
    clock: std::sync::Arc<crate::clock::BridgeClock>,
    timeline: std::sync::Arc<crate::timing::SessionTimeline>,
) -> Result<(), BeoMozartError> {
    run_sptp_responder_inner(socket, clock, Some(timeline), None).await
}

/// [`run_sptp_responder_on`] with the optional hooks of a [`Session`][crate::session::Session]:
/// the timeline that gets `first_sptp_delay_req` and the shared
/// [`ClockStats`][crate::ptp_master::ClockStats] that counts every accepted
/// Delay_Req.
///
/// Test and tool plumbing, not API. The public entry points keep their
/// signatures and pass no stats.
///
/// Requires the `tokio` feature.
#[doc(hidden)]
#[cfg(feature = "tokio")]
pub async fn run_sptp_responder_hooked(
    socket: tokio::net::UdpSocket,
    clock: std::sync::Arc<crate::clock::BridgeClock>,
    timeline: Option<std::sync::Arc<crate::timing::SessionTimeline>>,
    stats: Option<std::sync::Arc<crate::ptp_master::ClockStats>>,
) -> Result<(), BeoMozartError> {
    run_sptp_responder_inner(socket, clock, timeline, stats).await
}

#[cfg(feature = "tokio")]
async fn run_sptp_responder_inner(
    socket: tokio::net::UdpSocket,
    clock: std::sync::Arc<crate::clock::BridgeClock>,
    timeline: Option<std::sync::Arc<crate::timing::SessionTimeline>>,
    stats: Option<std::sync::Arc<crate::ptp_master::ClockStats>>,
) -> Result<(), BeoMozartError> {
    use crate::ptp_master::{send_tolerant, IoErrorStreak, MAX_CONSECUTIVE_CLOCK_IO_ERRORS};
    use crate::timing::TimingMark;
    use tracing::{debug, info};

    info!(
        "SPTP: responder listening on :{}",
        socket.local_addr().map(|a| a.port()).unwrap_or(SPTP_PORT)
    );

    let mut buf = [0u8; 64];
    let mut sends = IoErrorStreak::new("SPTP send", MAX_CONSECUTIVE_CLOCK_IO_ERRORS);
    let mut recvs = IoErrorStreak::new("SPTP receive", MAX_CONSECUTIVE_CLOCK_IO_ERRORS);

    loop {
        let (n, addr) = match socket.recv_from(&mut buf).await {
            Ok(v) => {
                recvs.ok();
                v
            }
            Err(e) => {
                // Back off briefly so a persistent receive error cannot spin the loop.
                recvs.record(e)?;
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                continue;
            }
        };

        // Length guard + msg_type filter — discard non-Delay_Req
        if n < 44 || buf[0] != 0x01 {
            continue;
        }

        if let Some(t) = &timeline {
            t.mark(TimingMark::FirstSptpDelayReq);
        }

        // Extract sequence number from Delay_Req bytes 30..32
        let seq = u16::from_be_bytes([buf[30], buf[31]]);

        // Respond with Sync (fresh SPTP timestamp)
        let sync_ts = clock.get_sptp_packed();
        let sync_msg = build_sptp_sync(seq, sync_ts);
        send_tolerant(&socket, &sync_msg, addr, &mut sends).await?;

        // Respond with Follow_Up (fresh SPTP timestamp)
        let follow_ts = clock.get_sptp_packed();
        let follow_msg = build_sptp_follow_up(seq, follow_ts);
        send_tolerant(&socket, &follow_msg, addr, &mut sends).await?;

        if let Some(st) = &stats {
            st.count_sptp_request();
        }
        debug!("SPTP: req from {} seq={seq}", addr.ip());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_sptp_sync_produces_44_bytes() {
        let msg = build_sptp_sync(42, 42_000_000_000_000);
        assert_eq!(msg.len(), 44, "SPTP Sync must be exactly 44 bytes");
    }

    #[test]
    fn test_build_sptp_sync_msg_type() {
        let msg = build_sptp_sync(42, 42_000_000_000_000);
        assert_eq!(msg[0], 0x00, "SPTP Sync msg_type must be 0x00");
    }

    #[test]
    fn test_build_sptp_sync_version() {
        let msg = build_sptp_sync(42, 42_000_000_000_000);
        assert_eq!(msg[1], 0x02, "SPTP version field must be 0x02 (PTP v2)");
    }

    #[test]
    fn test_build_sptp_sync_length_field() {
        let msg = build_sptp_sync(42, 42_000_000_000_000);
        let length = u16::from_be_bytes([msg[2], msg[3]]);
        assert_eq!(length, 44, "SPTP length field (bytes[2..4]) must be 44");
    }

    #[test]
    fn test_build_sptp_sync_subtype() {
        let msg = build_sptp_sync(42, 42_000_000_000_000);
        let subtype = u16::from_be_bytes([msg[6], msg[7]]);
        assert_eq!(subtype, 0x2600, "SPTP Sync subtype must be 0x2600");
    }

    #[test]
    fn test_build_sptp_sync_seq() {
        let msg = build_sptp_sync(42, 42_000_000_000_000);
        let seq = u16::from_be_bytes([msg[30], msg[31]]);
        assert_eq!(seq, 42, "SPTP Sync seq (bytes[30..32]) must match input");
    }

    #[test]
    fn test_build_sptp_sync_timestamp() {
        let ts: u64 = 42_000_000_000_000;
        let msg = build_sptp_sync(42, ts);
        let timestamp = u64::from_be_bytes([
            msg[36], msg[37], msg[38], msg[39], msg[40], msg[41], msg[42], msg[43],
        ]);
        assert_eq!(
            timestamp, ts,
            "SPTP Sync timestamp (bytes[36..44]) must match input"
        );
    }

    #[test]
    fn test_build_sptp_follow_up_produces_44_bytes() {
        let msg = build_sptp_follow_up(42, 42_000_000_000_000);
        assert_eq!(msg.len(), 44, "SPTP Follow_Up must be exactly 44 bytes");
    }

    #[test]
    fn test_build_sptp_follow_up_msg_type() {
        let msg = build_sptp_follow_up(42, 42_000_000_000_000);
        assert_eq!(msg[0], 0x08, "SPTP Follow_Up msg_type must be 0x08");
    }

    #[test]
    fn test_build_sptp_follow_up_subtype() {
        let msg = build_sptp_follow_up(42, 42_000_000_000_000);
        let subtype = u16::from_be_bytes([msg[6], msg[7]]);
        assert_eq!(subtype, 0x0600, "SPTP Follow_Up subtype must be 0x0600");
    }

    #[test]
    fn test_build_sptp_follow_up_version() {
        let msg = build_sptp_follow_up(42, 42_000_000_000_000);
        assert_eq!(msg[1], 0x02, "SPTP Follow_Up version must be 0x02");
    }

    #[test]
    fn test_build_sptp_response_direct() {
        let msg = build_sptp_response(0x00, 0x2600, 99, 12345678);
        assert_eq!(msg[0], 0x00, "msg_type must match");
        assert_eq!(msg[1], 0x02, "version must be 0x02");
        let seq = u16::from_be_bytes([msg[30], msg[31]]);
        assert_eq!(seq, 99, "seq must match input");
        let ts = u64::from_be_bytes([
            msg[36], msg[37], msg[38], msg[39], msg[40], msg[41], msg[42], msg[43],
        ]);
        assert_eq!(ts, 12345678, "timestamp must match input");
    }

    #[test]
    fn test_build_sptp_sync_zero_padded_bytes() {
        // Bytes not explicitly set must be zero (no garbage from stack)
        let msg = build_sptp_sync(0, 0);
        // bytes[4..6], [8..30], [32..36] must all be zero
        for i in [4usize, 5, 8, 9, 10, 20, 32, 33, 34, 35] {
            assert_eq!(msg[i], 0x00, "byte[{i}] must be zero-padded");
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_run_sptp_responder_timed_marks_first_accepted_delay_req() {
        use crate::clock::BridgeClock;
        use crate::timing::{SessionTimeline, TimingMark};
        use std::sync::Arc;
        use std::time::Duration;

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let timeline = Arc::new(SessionTimeline::new());
        let task = tokio::spawn(run_sptp_responder_timed(
            socket,
            Arc::new(BridgeClock::new(0)),
            Arc::clone(&timeline),
        ));

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 64];

        // A short datagram is dropped by the length guard: no mark, no reply.
        client.send_to(&[0x01u8; 20], addr).await.unwrap();
        let no_reply =
            tokio::time::timeout(Duration::from_millis(200), client.recv_from(&mut buf)).await;
        assert!(no_reply.is_err(), "a 20-byte datagram must get no reply");
        assert!(timeline.get(TimingMark::FirstSptpDelayReq).is_none());

        // A 44-byte datagram with msg_type 0x01 is accepted and answered with a Sync.
        let mut req = [0u8; 44];
        req[0] = 0x01;
        client.send_to(&req, addr).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("timed out waiting for Sync")
            .unwrap();
        assert_eq!(n, 44);
        assert_eq!(buf[0], 0x00, "first reply must be a Sync");
        assert!(timeline.get(TimingMark::FirstSptpDelayReq).is_some());

        task.abort();
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_sptp_bind_conflict_is_bind_error() {
        let blocker = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind blocker");
        let port = blocker.local_addr().unwrap().port();
        match bind_sptp_socket_on(port).await {
            Err(BeoMozartError::Bind { port: p, .. }) => assert_eq!(p, port),
            Err(other) => panic!("expected Bind error, got {other:?}"),
            Ok(_) => panic!("expected Bind error, bind unexpectedly succeeded"),
        }
    }
}
