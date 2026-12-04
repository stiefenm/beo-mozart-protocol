//! SPTP timestamp verification against the ground-truth session-lifecycle.pcap.
//!
//! This integration test replays SPTP Sync and Follow_Up packets from
//! `captures/session-lifecycle.pcap` and verifies that their
//! embedded 8-byte timestamps follow the `(sec << 32) | frac_ns` packed format
//! described in `docs/sptp-clock.md`.
//!
//! ## What this test proves
//!
//! The SPTP timestamp format is `(seconds << 32) | nanoseconds` (rate 1.0x). This test
//! verifies that by replaying session-lifecycle.pcap.
//!
//! Verification criteria:
//! - `frac_ns = packed & 0xFFFF_FFFF < 1_000_000_000` for every packet
//! - Decoded seconds are monotonically non-decreasing
//! - The total captured time span is between 1 s and 3600 s
//!
//! Requires the `pcap-tests` feature and `libpcap` system library.
//!
//! Run with:
//! ```sh
//! cargo test -p beo-mozart --no-default-features --features pcap-tests
//! ```
//!
//! The capture is the anonymized reference capture shipped in the repository
//! (`captures/session-lifecycle.pcap`); the tests fail when it is missing.

#![cfg(feature = "pcap-tests")]

use etherparse::SlicedPacket;
use pcap::Capture;

/// SPTP Sync/Follow_Up packets use UDP source port 3195.
/// `session-lifecycle.pcap` contains a leader-side capture: the leader sends
/// SPTP responses back to the speaker on port 3195. We filter for UDP source
/// port 3195 to find these responses.
const SPTP_PORT: u16 = 3195;

/// Total length of a valid SPTP Sync or Follow_Up packet (44 bytes).
const SPTP_MIN_LEN: usize = 44;

/// Byte offset of the 8-byte packed timestamp within the SPTP UDP payload.
/// Bytes [36..44] carry the `(sec << 32) | frac_ns` value.
const SPTP_TIMESTAMP_OFFSET: usize = 36;

/// Path of the shipped capture, resolved from the workspace root. A missing file is a
/// failure, never a skip: the repository ships it, and a skipped test proves nothing.
fn capture_path() -> String {
    let workspace_root = std::env::var("CARGO_MANIFEST_DIR")
        .map(|d| std::path::PathBuf::from(d).join("../.."))
        .unwrap_or_else(|_| std::path::PathBuf::from("."));
    let pcap_path = workspace_root.join("captures/session-lifecycle.pcap");
    assert!(
        pcap_path.exists(),
        "reference capture missing at {} (it ships in the repository)",
        pcap_path.display()
    );
    pcap_path.to_string_lossy().to_string()
}

#[test]
fn test_sptp_timestamps_are_packed_format() {
    let pcap_path = capture_path();

    let mut cap = Capture::from_file(&pcap_path).expect("Failed to open session-lifecycle.pcap");

    let mut sptp_count: u64 = 0;
    let mut prev_secs: Option<u64> = None;
    let mut first_secs: Option<u64> = None;
    let mut last_secs: Option<u64> = None;

    while let Ok(packet) = cap.next_packet() {
        // Peel Ethernet / IP / UDP headers using etherparse.
        let sliced = match SlicedPacket::from_ethernet(packet.data) {
            Ok(s) => s,
            Err(_) => continue, // non-Ethernet frame, skip
        };

        // We need a UDP transport layer.
        let udp_slice = match &sliced.transport {
            Some(etherparse::TransportSlice::Udp(u)) => u,
            _ => continue,
        };

        // Filter: source port must be 3195 (SPTP responses from the leader).
        if udp_slice.source_port() != SPTP_PORT {
            continue;
        }

        let payload = udp_slice.payload();

        // Length guard: SPTP packets are exactly 44 bytes.
        if payload.len() < SPTP_MIN_LEN {
            continue;
        }

        // Filter: only process Sync (0x00) and Follow_Up (0x08) messages.
        let msg_type = payload[0];
        if msg_type != 0x00 && msg_type != 0x08 {
            continue;
        }

        // Extract the 8-byte packed timestamp at bytes [36..44].
        let ts_bytes: [u8; 8] = payload[SPTP_TIMESTAMP_OFFSET..SPTP_TIMESTAMP_OFFSET + 8]
            .try_into()
            .expect("slice must be 8 bytes");
        let packed = u64::from_be_bytes(ts_bytes);

        // Decode as (sec << 32) | frac_ns.
        let sec = packed >> 32;
        let frac_ns = packed & 0xFFFF_FFFF;

        // Core assertion: frac_ns must be sub-second (< 1,000,000,000).
        assert!(
            frac_ns < 1_000_000_000,
            "SPTP packet #{}: frac_ns = {} is not < 1_000_000_000. \
             This indicates the timestamp is NOT in (sec<<32)|ns packed format. \
             raw packed = {:#018x}",
            sptp_count + 1,
            frac_ns,
            packed,
        );

        // Monotonicity assertion: seconds must not decrease.
        if let Some(prev) = prev_secs {
            assert!(
                sec >= prev,
                "SPTP packet #{}: seconds {} < previous {} — timestamps not monotonic. \
                 raw packed = {:#018x}",
                sptp_count + 1,
                sec,
                prev,
                packed,
            );
        }

        // Track time span.
        if first_secs.is_none() {
            first_secs = Some(sec);
        }
        last_secs = Some(sec);
        prev_secs = Some(sec);
        sptp_count += 1;
    }

    // Require at least one SPTP packet to validate.
    assert!(
        sptp_count > 0,
        "No SPTP Sync/Follow_Up packets found in session-lifecycle.pcap on source port {}",
        SPTP_PORT
    );

    // Session duration sanity check.
    if let (Some(first), Some(last)) = (first_secs, last_secs) {
        let span_secs = last.saturating_sub(first);
        assert!(
            span_secs >= 1,
            "SPTP session span = {} s is implausibly short (expected >= 1 s). \
             first_sec={}, last_sec={}",
            span_secs,
            first,
            last,
        );
        assert!(
            span_secs <= 3600,
            "SPTP session span = {} s is implausibly long (expected <= 3600 s). \
             first_sec={}, last_sec={}",
            span_secs,
            first,
            last,
        );

        eprintln!(
            "SPTP pcap verify: {} packets, span = {} s ({} s .. {} s), frac_ns always < 1e9. \
             Format confirmed: (sec << 32) | frac_ns",
            sptp_count, span_secs, first, last,
        );
    }
}

/// The packet counts quoted in `docs/rtp-bede.md` and the beo-pcap page, on the shipped
/// (anonymized) capture. Counts are of top-level UDP datagrams. A Wireshark display filter
/// such as `udp.dstport==30000` also matches the inner headers quoted by ICMP errors in the
/// original capture, which is why 7048 circulated earlier; the anonymized file has no ICMP.
#[test]
fn test_documented_packet_counts() {
    let mut cap =
        Capture::from_file(capture_path()).expect("Failed to open session-lifecycle.pcap");

    let (mut rtp, mut sptp, mut ptp) = (0u64, 0u64, 0u64);
    while let Ok(packet) = cap.next_packet() {
        let Ok(sliced) = SlicedPacket::from_ethernet(packet.data) else {
            continue;
        };
        let Some(etherparse::TransportSlice::Udp(udp)) = &sliced.transport else {
            continue;
        };
        let (src, dst) = (udp.source_port(), udp.destination_port());
        if dst == 30000 {
            rtp += 1;
        }
        if src == SPTP_PORT || dst == SPTP_PORT {
            sptp += 1;
        }
        if dst == 3319 || dst == 3320 {
            ptp += 1;
        }
    }

    assert_eq!(rtp, 7042, "RTP/BEDE datagrams (UDP destination port 30000)");
    assert_eq!(sptp, 225, "SPTP datagrams (UDP port 3195)");
    assert_eq!(
        ptp, 626,
        "PTP datagrams (UDP destination port 3319 or 3320)"
    );
}
