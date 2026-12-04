//! CI audit of the shipped reference capture.
//!
//! `captures/session-lifecycle.pcap` is the anonymized copy of a real session. These tests
//! run the field-scoped audit of `beo-pcap` over it, so a capture that leaks an identifier
//! (or a foreign mDNS instance name) cannot be committed. The audit never searches RTP,
//! SPTP or PTP payload bytes, so audio data cannot produce a finding.
#![cfg(feature = "pcap-analysis")]

use std::path::PathBuf;

use etherparse::{SlicedPacket, TransportSlice};
use pcap::Capture;

/// Path of the shipped capture; a missing file fails the test.
fn capture_path() -> PathBuf {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("captures/session-lifecycle.pcap");
    assert!(
        path.exists(),
        "reference capture missing at {} (it ships in the repository)",
        path.display()
    );
    path
}

#[test]
fn sanitized_capture_has_only_placeholders() {
    let findings = beo_tools::anonymize::audit_file(&capture_path(), None).expect("audit runs");
    let lines: Vec<String> = findings.iter().map(ToString::to_string).collect();
    assert!(
        findings.is_empty(),
        "the shipped capture contains identifiers:\n{}",
        lines.join("\n")
    );
}

#[test]
fn sanitized_capture_has_no_ssdp_or_icmp() {
    let mut cap = Capture::from_file(capture_path()).expect("open capture");
    let mut frames = 0u64;
    while let Ok(packet) = cap.next_packet() {
        frames += 1;
        let Ok(sliced) = SlicedPacket::from_ethernet(packet.data) else {
            continue;
        };
        if let Some(TransportSlice::Udp(udp)) = &sliced.transport {
            assert!(
                udp.source_port() != 1900 && udp.destination_port() != 1900,
                "SSDP frame #{frames} in the shipped capture"
            );
        }
        assert!(
            !matches!(
                sliced.transport,
                Some(TransportSlice::Icmpv4(_) | TransportSlice::Icmpv6(_))
            ),
            "ICMP frame #{frames} in the shipped capture"
        );
    }
    assert!(frames > 0, "the shipped capture is empty");
}
