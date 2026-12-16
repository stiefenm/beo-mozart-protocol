//! End-to-end tests for `beo-pcap anonymize` on synthetic captures.
//!
//! Every "real" identifier below is assembled at run time from byte arrays so that no
//! source line contains an identifier-shaped literal.
#![cfg(feature = "pcap-analysis")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use beo_tools::anonymize::load_mapping;
use etherparse::PacketBuilder;

// ── Synthetic identities (byte arrays, never text literals) ───────────────────

/// A B&O speaker: hardware address with the B&O OUI.
const MAC_A: [u8; 6] = [0x00, 0x09, 0xa7, 0x3c, 0x5d, 0x7e];
/// A second device whose hardware address sorts below the B&O OUI.
const MAC_B: [u8; 6] = [0x00, 0x01, 0xc8, 0x11, 0x22, 0x33];
/// A bystander on the same network.
const MAC_C: [u8; 6] = [0x3c, 0x22, 0xfb, 0x44, 0x55, 0x66];
const IP_A: [u8; 4] = [192, 168, 50, 21];
const IP_B: [u8; 4] = [192, 168, 50, 7];
const IP_C: [u8; 4] = [192, 168, 50, 99];
const MCAST_MAC: [u8; 6] = [0x01, 0x00, 0x5e, 0x00, 0x01, 0x81];
const MCAST_IP: [u8; 4] = [224, 0, 1, 129];

// ── pcap plumbing ─────────────────────────────────────────────────────────────

struct Rec {
    sec: u32,
    usec: u32,
    orig_len: u32,
    data: Vec<u8>,
}

fn rec(i: u32, data: Vec<u8>) -> Rec {
    Rec {
        sec: 1_700_000_000 + i,
        usec: 1000 * i + 7,
        orig_len: data.len() as u32,
        data,
    }
}

fn write_pcap(path: &Path, recs: &[Rec]) {
    let mut b = Vec::new();
    b.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    b.extend_from_slice(&2u16.to_le_bytes());
    b.extend_from_slice(&4u16.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&65_535u32.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    for r in recs {
        b.extend_from_slice(&r.sec.to_le_bytes());
        b.extend_from_slice(&r.usec.to_le_bytes());
        b.extend_from_slice(&(r.data.len() as u32).to_le_bytes());
        b.extend_from_slice(&r.orig_len.to_le_bytes());
        b.extend_from_slice(&r.data);
    }
    std::fs::write(path, b).unwrap();
}

fn read_pcap(path: &Path) -> Vec<Rec> {
    let b = std::fs::read(path).unwrap();
    assert_eq!(
        &b[0..4],
        &0xa1b2_c3d4u32.to_le_bytes(),
        "output is a classic pcap"
    );
    let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let mut o = 24;
    let mut out = Vec::new();
    while o < b.len() {
        let (sec, usec, incl, orig) = (u32_at(o), u32_at(o + 4), u32_at(o + 8), u32_at(o + 12));
        o += 16;
        out.push(Rec {
            sec,
            usec,
            orig_len: orig,
            data: b[o..o + incl as usize].to_vec(),
        });
        o += incl as usize;
    }
    out
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("beo-anon-{}-{}", std::process::id(), name));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_beo-pcap"))
        .arg("anonymize")
        .args(args)
        .output()
        .unwrap()
}

fn ip_str(a: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
}

// ── frame builders ────────────────────────────────────────────────────────────

fn udp(
    smac: [u8; 6],
    dmac: [u8; 6],
    sip: [u8; 4],
    dip: [u8; 4],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut v = Vec::new();
    PacketBuilder::ethernet2(smac, dmac)
        .ipv4(sip, dip, 64)
        .udp(sport, dport)
        .write(&mut v, payload)
        .unwrap();
    v
}

fn tcp(
    smac: [u8; 6],
    dmac: [u8; 6],
    sip: [u8; 4],
    dip: [u8; 4],
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut v = Vec::new();
    PacketBuilder::ethernet2(smac, dmac)
        .ipv4(sip, dip, 64)
        .tcp(40_000, dport, 1, 4096)
        .write(&mut v, payload)
        .unwrap();
    v
}

fn icmp(smac: [u8; 6], dmac: [u8; 6], sip: [u8; 4], dip: [u8; 4]) -> Vec<u8> {
    let mut v = Vec::new();
    PacketBuilder::ethernet2(smac, dmac)
        .ipv4(sip, dip, 64)
        .icmpv4_echo_request(1, 1)
        .write(&mut v, &[1, 2, 3, 4])
        .unwrap();
    v
}

fn ipv6_udp() -> Vec<u8> {
    let mut v = Vec::new();
    PacketBuilder::ethernet2(MAC_A, MAC_B)
        .ipv6(
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8],
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1],
            64,
        )
        .udp(30_000, 30_000)
        .write(&mut v, &[0u8; 16])
        .unwrap();
    v
}

fn arp(
    op: u16,
    smac: [u8; 6],
    sip: [u8; 4],
    tmac: [u8; 6],
    tip: [u8; 4],
    eth_dst: [u8; 6],
) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&eth_dst);
    v.extend_from_slice(&smac);
    v.extend_from_slice(&0x0806u16.to_be_bytes());
    v.extend_from_slice(&1u16.to_be_bytes());
    v.extend_from_slice(&0x0800u16.to_be_bytes());
    v.extend_from_slice(&[6, 4]);
    v.extend_from_slice(&op.to_be_bytes());
    v.extend_from_slice(&smac);
    v.extend_from_slice(&sip);
    v.extend_from_slice(&tmac);
    v.extend_from_slice(&tip);
    v
}

/// RTP-shaped payload (PT 97) with the B&O OUI planted at several offsets.
fn rtp_payload() -> Vec<u8> {
    let mut p = vec![0x80, 97, 0, 1, 0, 0, 0, 10, 0, 0, 0, 1];
    p.extend_from_slice(&[0x00, 0x09, 0xa7, 0xff, 0xfe, 0x01, 0x02, 0x03]);
    p.extend_from_slice(&MAC_A);
    p.extend_from_slice(&[0xaa; 9]);
    p
}

// ── checksum verification (independent of the implementation) ─────────────────

fn ones_sum(mut acc: u32, b: &[u8]) -> u32 {
    for c in b.chunks(2) {
        acc += if c.len() == 2 {
            u32::from(u16::from_be_bytes([c[0], c[1]]))
        } else {
            u32::from(c[0]) << 8
        };
    }
    acc
}

fn folded(mut acc: u32) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

/// Assert the IPv4 header checksum and, if present, the UDP/TCP checksum are valid.
fn assert_checksums(frame: &[u8]) {
    let ip = &frame[14..];
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    assert_eq!(
        folded(ones_sum(0, &ip[..ihl])),
        0xffff,
        "IPv4 header checksum"
    );
    let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    let seg = &ip[ihl..total];
    let proto = ip[9];
    let cksum_off = match proto {
        17 => 6,
        6 => 16,
        _ => return,
    };
    if proto == 17 && seg[cksum_off] == 0 && seg[cksum_off + 1] == 0 {
        return;
    }
    let acc = ones_sum(0, &ip[12..20]) + u32::from(proto) + seg.len() as u32;
    assert_eq!(
        folded(ones_sum(acc, seg)),
        0xffff,
        "L4 checksum (proto {proto})"
    );
}

/// Offsets of the L4 payload within an Ethernet/IPv4 frame.
fn l4_payload(frame: &[u8]) -> &[u8] {
    let ihl = usize::from(frame[14] & 0x0f) * 4;
    let hdr = if frame[14 + 9] == 17 {
        8
    } else {
        usize::from(frame[14 + ihl + 12] >> 4) * 4
    };
    let total = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
    &frame[14 + ihl + hdr..14 + total]
}

// ── tests ─────────────────────────────────────────────────────────────────────

fn sample_capture() -> Vec<Rec> {
    let payload = rtp_payload();
    // PTP-port frame whose clock identity is all zero: nothing to rewrite in the payload.
    let ptp = vec![0u8; 44];
    let mut frag = udp(MAC_A, MAC_B, IP_A, IP_B, 30_000, 30_000, &payload);
    frag[20] |= 0x20; // more-fragments flag
    let frames = vec![
        udp(MAC_A, MAC_B, IP_A, IP_B, 30_000, 30_000, &payload), // 0 kept
        udp(MAC_B, MAC_A, IP_B, IP_A, 30_000, 30_000, &payload), // 1 kept
        udp(MAC_A, MCAST_MAC, IP_A, MCAST_IP, 3319, 3319, &ptp), // 2 kept (multicast)
        arp(1, MAC_A, IP_A, [0; 6], IP_B, [0xff; 6]),            // 3 kept
        arp(2, MAC_B, IP_B, MAC_A, IP_A, MAC_A),                 // 4 kept
        tcp(MAC_A, MAC_B, IP_A, IP_B, 80, b"GET / HTTP/1.1\r\n\r\n"), // 5 port_not_allowed
        udp(MAC_C, MAC_B, IP_C, IP_B, 30_000, 30_000, &payload), // 6 unrelated_host
        udp(
            MAC_A,
            [0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa],
            IP_A,
            [239, 255, 255, 250],
            40_000,
            1900,
            b"NOTIFY",
        ), // 7 ssdp
        icmp(MAC_A, MAC_B, IP_A, IP_B),                          // 8 icmp
        ipv6_udp(),                                              // 9 non_ipv4
        frag,                                                    // 10 fragment
        tcp(MAC_A, MAC_B, IP_A, IP_B, 5222, b"<stream/>"),       // 11 kept
    ];
    frames
        .into_iter()
        .enumerate()
        .map(|(i, f)| rec(i as u32, f))
        .collect()
}

#[test]
fn keeps_protocol_traffic_rewrites_identifiers_and_drops_the_rest() {
    let d = tmp("main");
    let (inp, out, map) = (d.join("in.pcap"), d.join("out.pcap"), d.join("map.json"));
    let recs = sample_capture();
    write_pcap(&inp, &recs);
    let (ha, hb) = (ip_str(IP_A), ip_str(IP_B));
    let res = run_cli(&[
        inp.to_str().unwrap(),
        out.to_str().unwrap(),
        "--host",
        &ha,
        "--host",
        &hb,
        "--mapping",
        map.to_str().unwrap(),
    ]);
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );

    let kept_idx = [0usize, 1, 2, 3, 4, 11];
    let got = read_pcap(&out);
    assert_eq!(got.len(), kept_idx.len());

    let m = load_mapping(&map).unwrap();
    assert_eq!(m.frames.input, 12);
    assert_eq!(m.frames.output, 6);
    for (reason, n) in [
        ("port_not_allowed", 1u64),
        ("unrelated_host", 1),
        ("ssdp", 1),
        ("icmp", 1),
        ("non_ipv4", 1),
        ("fragment", 1),
    ] {
        assert_eq!(m.dropped.get(reason), Some(&n), "drop reason {reason}");
    }

    // Placeholders: below-OUI device first, B&O device second (order preserved).
    let ph_a = [0x00, 0x09, 0xa7, 0, 0, 1];
    let ph_b = [0x00, 0x00, 0x00, 0, 0, 1];
    assert!(MAC_B < MAC_A && ph_b < ph_a);
    assert_eq!(&got[0].data[6..12], &ph_a); // frame 0 source is A
    assert_eq!(&got[0].data[0..6], &ph_b); // frame 0 destination is B
    assert_eq!(&got[1].data[6..12], &ph_b);
    // Multicast destination MAC and address stay.
    assert_eq!(&got[2].data[0..6], &MCAST_MAC);
    assert_eq!(&got[2].data[14 + 16..14 + 20], &MCAST_IP);
    // IPv4: B (12 chars) -> 192.168.1.10, A (13 chars) -> 192.168.1.100.
    assert_eq!(&got[0].data[26..30], &[192, 168, 1, 100]);
    assert_eq!(&got[0].data[30..34], &[192, 168, 1, 10]);
    // ARP request: zero target hardware address stays zero, broadcast stays.
    assert_eq!(&got[3].data[0..6], &[0xff; 6]);
    assert_eq!(&got[3].data[32..38], &[0u8; 6]);
    assert_eq!(&got[3].data[28..32], &[192, 168, 1, 100]);
    assert_eq!(&got[3].data[38..42], &[192, 168, 1, 10]);
    // ARP reply carries A as target.
    assert_eq!(&got[4].data[32..38], &ph_a);

    // Nothing else changed: lengths, timestamps, L4 payload bytes; checksums valid.
    for (g, idx) in got.iter().zip(kept_idx) {
        let o = &recs[idx];
        assert_eq!((g.sec, g.usec, g.orig_len), (o.sec, o.usec, o.orig_len));
        assert_eq!(g.data.len(), o.data.len());
        if g.data[12..14] == [0x08, 0x00] {
            assert_eq!(
                l4_payload(&g.data),
                l4_payload(&o.data),
                "frame {idx} payload"
            );
            assert_checksums(&g.data);
        }
        // No original identifier survives in the rewritten fields.
        assert!(!g.data[0..14].windows(6).any(|w| w == MAC_A || w == MAC_B));
    }
    // The planted OUI bytes in the RTP payload are untouched.
    assert!(l4_payload(&got[0].data)
        .windows(3)
        .any(|w| w == [0x00, 0x09, 0xa7]));
    // The mapping lists every original.
    assert!(m.originals.contains(&ip_str(IP_A)));
    assert!(m.originals.iter().any(|o| o.eq_ignore_ascii_case(&format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        MAC_A[0], MAC_A[1], MAC_A[2], MAC_A[3], MAC_A[4], MAC_A[5]
    ))));
}

#[test]
fn keep_port_adds_a_port_and_tcp_checksum_is_repaired() {
    let d = tmp("keepport");
    let (inp, out) = (d.join("in.pcap"), d.join("out.pcap"));
    write_pcap(&inp, &sample_capture());
    let (ha, hb) = (ip_str(IP_A), ip_str(IP_B));
    let res = run_cli(&[
        inp.to_str().unwrap(),
        out.to_str().unwrap(),
        "--host",
        &ha,
        "--host",
        &hb,
        "--keep-port",
        "80",
    ]);
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    let got = read_pcap(&out);
    assert_eq!(got.len(), 7);
    let http = got
        .iter()
        .find(|r| l4_payload_is_http(&r.data))
        .expect("port 80 frame kept");
    assert_checksums(&http.data);
}

fn l4_payload_is_http(frame: &[u8]) -> bool {
    frame[12..14] == [0x08, 0x00] && frame[14 + 9] == 6 && l4_payload(frame).starts_with(b"GET ")
}

#[test]
fn auto_detects_bo_hosts_and_drops_others() {
    let d = tmp("auto");
    let (inp, out) = (d.join("in.pcap"), d.join("out.pcap"));
    let payload = rtp_payload();
    // Only A sends from a B&O hardware address, so only A is a host: A -> B is not
    // between selected hosts, A -> multicast is.
    let recs = vec![
        rec(0, udp(MAC_A, MAC_B, IP_A, IP_B, 30_000, 30_000, &payload)),
        rec(
            1,
            udp(MAC_A, MCAST_MAC, IP_A, MCAST_IP, 30_000, 30_000, &payload),
        ),
    ];
    write_pcap(&inp, &recs);
    let res = run_cli(&[inp.to_str().unwrap(), out.to_str().unwrap()]);
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    let got = read_pcap(&out);
    assert_eq!(got.len(), 1);
    assert_eq!(&got[0].data[0..6], &MCAST_MAC);
    assert_eq!(&got[0].data[6..12], &[0x00, 0x09, 0xa7, 0, 0, 1]);
}

#[test]
fn keep_port_1900_is_refused_before_any_file_is_opened() {
    let d = tmp("ssdp");
    let out = d.join("out.pcap");
    let res = run_cli(&[
        "/nonexistent/in.pcap",
        out.to_str().unwrap(),
        "--keep-port",
        "1900",
    ]);
    assert!(!res.status.success());
    let err = String::from_utf8_lossy(&res.stderr).to_lowercase();
    assert!(err.contains("ssdp") && err.contains("1900"), "{err}");
    assert!(!out.exists());
}

#[test]
fn output_equal_to_input_is_refused() {
    let d = tmp("same");
    let inp = d.join("in.pcap");
    write_pcap(&inp, &sample_capture());
    let before = std::fs::read(&inp).unwrap();
    let res = run_cli(&[inp.to_str().unwrap(), inp.to_str().unwrap()]);
    assert!(!res.status.success());
    assert_eq!(std::fs::read(&inp).unwrap(), before);
}

#[test]
fn reverse_dns_and_truncated_frames_are_dropped_and_counted() {
    let d = tmp("task2drops");
    let (inp, out, map) = (d.join("in.pcap"), d.join("out.pcap"), d.join("map.json"));
    // mDNS question for a reverse-DNS name: header (one question) + name + type/class.
    let mut dns = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["21", "50", "168", "192", "in-addr", "arpa"] {
        dns.push(label.len() as u8);
        dns.extend_from_slice(label.as_bytes());
    }
    dns.extend_from_slice(&[0, 0, 12, 0, 1]);
    let reverse = udp(MAC_A, MCAST_MAC, IP_A, MCAST_IP, 5353, 5353, &dns);
    let mut cut = rec(
        1,
        udp(MAC_A, MAC_B, IP_A, IP_B, 30_000, 30_000, &rtp_payload()),
    );
    cut.orig_len += 40; // captured length below the original length
    let kept = rec(
        2,
        udp(MAC_A, MAC_B, IP_A, IP_B, 30_000, 30_000, &rtp_payload()),
    );
    write_pcap(&inp, &[rec(0, reverse), cut, kept]);
    let (ha, hb) = (ip_str(IP_A), ip_str(IP_B));
    let res = run_cli(&[
        inp.to_str().unwrap(),
        out.to_str().unwrap(),
        "--host",
        &ha,
        "--host",
        &hb,
        "--mapping",
        map.to_str().unwrap(),
    ]);
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(read_pcap(&out).len(), 1);
    let m = load_mapping(&map).unwrap();
    assert_eq!(m.dropped.get("reverse_dns"), Some(&1));
    assert_eq!(m.dropped.get("truncated"), Some(&1));
}

// ── audit and self-audit ──────────────────────────────────────────────────────

/// Placeholder identities, as the anonymizer writes them.
const PH_MAC_A: [u8; 6] = [0x00, 0x09, 0xa7, 0, 0, 1];
const PH_MAC_B: [u8; 6] = [0x00, 0x09, 0xa7, 0, 0, 2];
const PH_IP_A: [u8; 4] = [192, 168, 1, 100];
const PH_IP_B: [u8; 4] = [192, 168, 1, 10];

fn run_sub(sub: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_beo-pcap"))
        .arg(sub)
        .args(args)
        .output()
        .unwrap()
}

/// A JID assembled from parts so no source line is identifier-shaped.
fn jid(model: &str, item: &str, serial: &str) -> String {
    format!("{model}.{item}.{serial}@{}", "products.bang-olufsen.com")
}

fn tcp_seq(
    (smac, dmac): ([u8; 6], [u8; 6]),
    (sip, dip): ([u8; 4], [u8; 4]),
    seq: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut v = Vec::new();
    PacketBuilder::ethernet2(smac, dmac)
        .ipv4(sip, dip, 64)
        .tcp(40_000, 5222, seq, 4096)
        .write(&mut v, payload)
        .unwrap();
    v
}

fn write_recs(path: &Path, frames: Vec<Vec<u8>>) {
    let recs: Vec<Rec> = frames
        .into_iter()
        .enumerate()
        .map(|(i, f)| rec(i as u32, f))
        .collect();
    write_pcap(path, &recs);
}

#[test]
fn audit_exits_1_for_a_non_placeholder_jid_and_never_prints_it() {
    let d = tmp("audit-jid");
    let cap = d.join("c.pcap");
    let real = jid("6476", "2000007", "41000007");
    let stanza = format!("<iq to=\"{real}\"/>");
    write_recs(
        &cap,
        vec![tcp_seq(
            (PH_MAC_A, PH_MAC_B),
            (PH_IP_A, PH_IP_B),
            1,
            stanza.as_bytes(),
        )],
    );
    let res = run_sub("audit", &[cap.to_str().unwrap()]);
    assert_eq!(res.status.code(), Some(1));
    let out = String::from_utf8_lossy(&res.stdout);
    assert!(out.starts_with("frame 1: jid at offset "), "{out}");
    assert!(
        !out.contains("41000007") && !String::from_utf8_lossy(&res.stderr).contains("41000007")
    );
}

#[test]
fn audit_exits_0_for_a_clean_capture_and_2_for_an_unreadable_one() {
    let d = tmp("audit-clean");
    let cap = d.join("c.pcap");
    let ok = jid("6476", "0000001", "12345678");
    let stanza = format!("<iq to=\"{ok}\"/>");
    write_recs(
        &cap,
        vec![tcp_seq(
            (PH_MAC_A, PH_MAC_B),
            (PH_IP_A, PH_IP_B),
            1,
            stanza.as_bytes(),
        )],
    );
    let res = run_sub("audit", &[cap.to_str().unwrap()]);
    assert_eq!(
        res.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&res.stdout)
    );
    assert!(res.stdout.is_empty());
    let res = run_sub("audit", &["/nonexistent/c.pcap"]);
    assert_eq!(res.status.code(), Some(2));
}

#[test]
fn anonymize_then_audit_of_the_output_exits_0() {
    let d = tmp("audit-roundtrip");
    let (inp, out, map) = (d.join("in.pcap"), d.join("out.pcap"), d.join("map.json"));
    write_pcap(&inp, &sample_capture());
    let (ha, hb) = (ip_str(IP_A), ip_str(IP_B));
    let res = run_cli(&[
        inp.to_str().unwrap(),
        out.to_str().unwrap(),
        "--host",
        &ha,
        "--host",
        &hb,
        "--mapping",
        map.to_str().unwrap(),
    ]);
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    for extra in [&[][..], &["--mapping", map.to_str().unwrap()][..]] {
        let mut args = vec![out.to_str().unwrap()];
        args.extend_from_slice(extra);
        let res = run_sub("audit", &args);
        assert_eq!(
            res.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&res.stdout)
        );
    }
    // The raw input fails the mapping-based audit: every original is still in it.
    let res = run_sub(
        "audit",
        &[inp.to_str().unwrap(), "--mapping", map.to_str().unwrap()],
    );
    assert_eq!(res.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&res.stdout).contains(": mac at offset "));
}

#[test]
fn oui_bytes_inside_an_rtp_payload_are_not_a_finding() {
    let d = tmp("audit-rtp");
    let cap = d.join("c.pcap");
    let frame = udp(
        PH_MAC_A,
        PH_MAC_B,
        PH_IP_A,
        PH_IP_B,
        30_000,
        30_000,
        &rtp_payload(),
    );
    write_recs(&cap, vec![frame]);
    let res = run_sub("audit", &[cap.to_str().unwrap()]);
    assert_eq!(
        res.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&res.stdout)
    );
}

#[test]
fn a_jid_split_across_two_tcp_segments_makes_anonymize_fail_and_leave_no_output() {
    let d = tmp("straddle");
    let (inp, out, map) = (d.join("in.pcap"), d.join("out.pcap"), d.join("map.json"));
    let stanza = format!("<iq to=\"{}\"/>", jid("6476", "2000007", "41000007"));
    let (head, tail) = stanza.as_bytes().split_at(19);
    write_recs(
        &inp,
        vec![
            tcp_seq((MAC_A, MAC_B), (IP_A, IP_B), 700, head),
            tcp_seq((MAC_A, MAC_B), (IP_A, IP_B), 700 + head.len() as u32, tail),
        ],
    );
    let (ha, hb) = (ip_str(IP_A), ip_str(IP_B));
    let res = run_cli(&[
        inp.to_str().unwrap(),
        out.to_str().unwrap(),
        "--host",
        &ha,
        "--host",
        &hb,
        "--mapping",
        map.to_str().unwrap(),
    ]);
    assert!(!res.status.success());
    let err = String::from_utf8_lossy(&res.stderr);
    assert!(err.contains("straddling"), "{err}");
    assert!(!err.contains("41000007"), "{err}");
    assert!(!out.exists(), "output must be deleted");
    assert!(!map.exists(), "no mapping file for a refused output");
}

#[test]
fn text_identifiers_are_rewritten_end_to_end_and_the_output_passes_both_audits() {
    let d = tmp("text-e2e");
    let (inp, out, map) = (d.join("in.pcap"), d.join("out.pcap"), d.join("map.json"));
    let real = jid("6476", "2000007", "41000007");
    let stanza = format!(
        "<iq to=\"{real}\" a=\"{}\"><p><jid>{real}</jid><friendlyName>Atrium</friendlyName></p></iq>",
        ip_str(IP_A)
    );
    write_recs(
        &inp,
        vec![tcp_seq((MAC_A, MAC_B), (IP_A, IP_B), 1, stanza.as_bytes())],
    );
    let (ha, hb) = (ip_str(IP_A), ip_str(IP_B));
    let res = run_cli(&[
        inp.to_str().unwrap(),
        out.to_str().unwrap(),
        "--host",
        &ha,
        "--host",
        &hb,
        "--mapping",
        map.to_str().unwrap(),
    ]);
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    let got = read_pcap(&out);
    let text = String::from_utf8_lossy(l4_payload(&got[0].data)).into_owned();
    assert!(text.contains(&jid("6476", "0000001", "12345678")), "{text}");
    assert!(
        text.contains("<friendlyName>SpkAxx</friendlyName>"),
        "{text}"
    );
    assert!(!text.contains("41000007") && !text.contains("Atrium") && !text.contains(&ha));
    assert_checksums(&got[0].data);
    for extra in [&[][..], &["--mapping", map.to_str().unwrap()][..]] {
        let mut args = vec![out.to_str().unwrap()];
        args.extend_from_slice(extra);
        assert_eq!(run_sub("audit", &args).status.code(), Some(0));
    }
}

// ── foreign mDNS ──────────────────────────────────────────────────────────────

fn dns_name(labels: &[&str]) -> Vec<u8> {
    let mut v = Vec::new();
    for l in labels {
        v.push(l.len() as u8);
        v.extend_from_slice(l.as_bytes());
    }
    v.push(0);
    v
}

/// An mDNS response with one PTR record that lists `instance` under `_<service>._tcp`.
fn mdns_listing(service: &str, instance: &str) -> Vec<u8> {
    let mut msg = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    msg.extend_from_slice(&dns_name(&[service, "_tcp", "local"]));
    let target = dns_name(&[instance, service, "_tcp", "local"]);
    msg.extend_from_slice(&[0, 12, 0x80, 1, 0, 0, 0, 120]);
    msg.extend_from_slice(&(target.len() as u16).to_be_bytes());
    msg.extend_from_slice(&target);
    msg
}

/// A synthetic Cast UUID: 32 hex digits assembled from parts.
fn cast_uuid() -> String {
    ["a1b2c3d4", "e5f60718", "293a4b5c", "6d7e8f90"].concat()
}

fn dashed_uuid(u: &str) -> String {
    format!(
        "{}-{}-{}-{}-{}",
        &u[0..8],
        &u[8..12],
        &u[12..16],
        &u[16..20],
        &u[20..]
    )
}

#[test]
fn foreign_mdns_frames_are_dropped_and_counted_and_the_output_audits_clean() {
    let d = tmp("foreign-mdns");
    let (inp, out, map) = (d.join("in.pcap"), d.join("out.pcap"), d.join("map.json"));
    let own = cast_uuid();
    let mdns = |service: &str, instance: &str| {
        udp(
            MAC_A,
            MCAST_MAC,
            IP_A,
            MCAST_IP,
            5353,
            5353,
            &mdns_listing(service, instance),
        )
    };
    write_recs(
        &inp,
        vec![
            // Dropped: another vendor's devices on the same network.
            mdns("_acme", "acmebridge-demo"),
            mdns("_http", "plugdemo-17"),
            // Kept: the speaker's own Cast instance and Cast zone, a Mozart service.
            mdns("_googlecast", &format!("Beosound-Level-{own}")),
            mdns("_googlezone", &dashed_uuid(&own)),
            mdns("_bangolufsen", "Beosound-Level-87654321"),
            // Dropped: a zone UUID that belongs to nobody we keep.
            mdns(
                "_googlezone",
                &dashed_uuid(&["0f1e2d3c", "4b5a6978", "8796a5b4", "c3d2e1f0"].concat()),
            ),
        ],
    );
    // No --host: the speaker is found from its hardware address, and its own UUID is
    // learned after that.
    let res = run_cli(&[
        inp.to_str().unwrap(),
        out.to_str().unwrap(),
        "--mapping",
        map.to_str().unwrap(),
    ]);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(res.status.success(), "{stderr}");
    assert!(stderr.contains("foreign_mdns"), "{stderr}");
    let m = load_mapping(&map).unwrap();
    assert_eq!(m.dropped.get("foreign_mdns"), Some(&3));
    let kept = read_pcap(&out);
    assert_eq!(kept.len(), 3);
    for r in &kept {
        for needle in [&b"acmebridge"[..], b"plugdemo"] {
            assert!(!r.data.windows(needle.len()).any(|w| w == needle));
        }
    }
    for extra in [&[][..], &["--mapping", map.to_str().unwrap()][..]] {
        let mut args = vec![out.to_str().unwrap()];
        args.extend_from_slice(extra);
        let res = run_sub("audit", &args);
        assert_eq!(
            res.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&res.stdout)
        );
    }
}

#[test]
fn audit_exits_1_for_a_foreign_mdns_instance_and_never_prints_the_name() {
    let d = tmp("audit-foreign-mdns");
    let cap = d.join("c.pcap");
    write_recs(
        &cap,
        vec![udp(
            PH_MAC_A,
            MCAST_MAC,
            PH_IP_A,
            MCAST_IP,
            5353,
            5353,
            &mdns_listing("_acme", "acmebridge-demo"),
        )],
    );
    let res = run_sub("audit", &[cap.to_str().unwrap()]);
    assert_eq!(res.status.code(), Some(1));
    let out = String::from_utf8_lossy(&res.stdout);
    assert!(out.starts_with("frame 1: foreign_mdns at offset "), "{out}");
    assert!(!out.contains("acmebridge") && !String::from_utf8_lossy(&res.stderr).contains("acme"));

    // The same listing for a B&O product passes.
    let ok = d.join("ok.pcap");
    write_recs(
        &ok,
        vec![udp(
            PH_MAC_A,
            MCAST_MAC,
            PH_IP_A,
            MCAST_IP,
            5353,
            5353,
            &mdns_listing("_googlecast", "Beosound-Level-87654321"),
        )],
    );
    let res = run_sub("audit", &[ok.to_str().unwrap()]);
    assert_eq!(
        res.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&res.stdout)
    );
}

// ── findings report ───────────────────────────────────────────────────────────

fn hex_of(text: &str) -> String {
    text.bytes().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn findings_report_lists_input_frames_privately() {
    let d = tmp("findings-report");
    let (inp, out, map, rep) = (
        d.join("in.pcap"),
        d.join("out.pcap"),
        d.join("map.json"),
        d.join("findings.txt"),
    );
    let secret_serial = "41000007";
    let real = jid("6476", "2000007", secret_serial);
    let stanza = format!("<iq to=\"{real}\"/>");
    let (head, tail) = stanza.as_bytes().split_at(19);
    // Input frame 1 is dropped (ICMP), so the two segments are input frames 2 and 3 but
    // output frames 1 and 2: the report must name the input number.
    write_recs(
        &inp,
        vec![
            icmp(MAC_A, MAC_B, IP_A, IP_B),
            tcp_seq((MAC_A, MAC_B), (IP_A, IP_B), 700, head),
            tcp_seq((MAC_A, MAC_B), (IP_A, IP_B), 700 + head.len() as u32, tail),
        ],
    );
    let (ha, hb) = (ip_str(IP_A), ip_str(IP_B));
    let res = run_cli(&[
        inp.to_str().unwrap(),
        out.to_str().unwrap(),
        "--host",
        &ha,
        "--host",
        &hb,
        "--mapping",
        map.to_str().unwrap(),
        "--findings-report",
        rep.to_str().unwrap(),
    ]);
    assert!(!res.status.success(), "the self-audit must refuse");
    assert!(!out.exists(), "output must be deleted");
    assert!(!map.exists(), "no mapping file for a refused output");
    let (stdout, stderr) = (
        String::from_utf8_lossy(&res.stdout),
        String::from_utf8_lossy(&res.stderr),
    );
    assert!(stderr.contains("self-audit failed"), "wrong failure");
    for text in [&stdout, &stderr] {
        assert!(
            !text.contains(secret_serial) && !text.contains(&hex_of(secret_serial)),
            "stdout or stderr shows a matched value"
        );
    }

    let report = std::fs::read_to_string(&rep).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&rep).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "report is owner-only");
    }
    let rows: Vec<&str> = report
        .lines()
        .filter(|l| l.starts_with("in_frame="))
        .collect();
    assert_eq!(rows.len(), 1, "one row per finding");
    let row = rows[0];
    assert!(
        report.contains("input: in.pcap\n"),
        "header names the input"
    );
    assert!(report.contains("frames_in: 3\n") && report.contains("frames_out: 2\n"));
    assert!(report.contains("findings: 1\n"));
    for want in [
        "in_frame=2 ",
        "out_frame=1 ",
        "proto=tcp 40000->5222 xmpp ",
        "class=straddling ",
    ] {
        assert!(row.contains(want), "row lacks {want:?}");
    }
    assert!(row.contains("offset="), "row has the offset");
    // The matched bytes are the JID without its domain, as hex and as text.
    let matched = real.split('@').next().unwrap();
    assert!(row.contains(&format!("len={} ", matched.len())));
    assert!(row.contains(&format!("hex={} ", hex_of(matched))));
    assert!(row.contains(&format!("text=\"{matched}\"")));
}

#[test]
fn findings_report_is_written_for_a_clean_run_too() {
    let d = tmp("findings-report-clean");
    let (inp, out, rep) = (
        d.join("in.pcap"),
        d.join("out.pcap"),
        d.join("findings.txt"),
    );
    write_pcap(&inp, &sample_capture());
    let (ha, hb) = (ip_str(IP_A), ip_str(IP_B));
    let res = run_cli(&[
        inp.to_str().unwrap(),
        out.to_str().unwrap(),
        "--host",
        &ha,
        "--host",
        &hb,
        "--findings-report",
        rep.to_str().unwrap(),
    ]);
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    let report = std::fs::read_to_string(&rep).unwrap();
    assert!(report.contains("findings: 0\n"));
    assert!(report.contains("frames_in: 12\n") && report.contains("frames_out: 6\n"));
    assert!(!report.lines().any(|l| l.starts_with("in_frame=")));
}

#[test]
fn findings_report_path_equal_to_input_or_output_is_refused() {
    let d = tmp("findings-report-same");
    let (inp, out, map) = (d.join("in.pcap"), d.join("out.pcap"), d.join("map.json"));
    write_pcap(&inp, &sample_capture());
    let before = std::fs::read(&inp).unwrap();
    let (ha, hb) = (ip_str(IP_A), ip_str(IP_B));
    // The report path equals the input, the output, or the mapping path.
    for (name, report) in [("input", &inp), ("output", &out), ("mapping", &map)] {
        let res = run_cli(&[
            inp.to_str().unwrap(),
            out.to_str().unwrap(),
            "--host",
            &ha,
            "--host",
            &hb,
            "--mapping",
            map.to_str().unwrap(),
            "--findings-report",
            report.to_str().unwrap(),
        ]);
        assert!(!res.status.success(), "{name}: must be refused");
        let err = String::from_utf8_lossy(&res.stderr);
        assert!(
            err.contains("--findings-report must differ"),
            "{name}: {err}"
        );
        assert_eq!(std::fs::read(&inp).unwrap(), before, "{name}: input intact");
        assert!(!out.exists(), "{name}: no output file was opened");
        assert!(!map.exists(), "{name}: no mapping file was opened");
    }
}

/// The same file spelled differently (`sub/../out.pcap`) is refused even though the output
/// does not exist yet, so the report cannot overwrite the anonymized capture.
#[test]
fn findings_report_path_spelled_differently_is_refused() {
    let d = tmp("findings-report-spelled");
    let (inp, out) = (d.join("in.pcap"), d.join("out.pcap"));
    std::fs::create_dir_all(d.join("sub")).unwrap();
    let spelled = d.join("sub").join("..").join("out.pcap");
    write_pcap(&inp, &sample_capture());
    let (ha, hb) = (ip_str(IP_A), ip_str(IP_B));
    let res = run_cli(&[
        inp.to_str().unwrap(),
        out.to_str().unwrap(),
        "--host",
        &ha,
        "--host",
        &hb,
        "--findings-report",
        spelled.to_str().unwrap(),
    ]);
    assert!(!res.status.success(), "must be refused");
    let err = String::from_utf8_lossy(&res.stderr);
    assert!(err.contains("--findings-report must differ"), "{err}");
    assert!(!out.exists(), "no output file was opened");
}

/// A findings report that cannot be written does not hide the self-audit failure.
#[test]
fn unwritable_findings_report_does_not_hide_the_self_audit_failure() {
    let d = tmp("findings-report-unwritable");
    let (inp, out) = (d.join("in.pcap"), d.join("out.pcap"));
    let report = d.join("no-such-dir").join("findings.txt");
    let real = jid("6476", "2000007", "41000007");
    let stanza = format!("<iq to=\"{real}\"/>");
    let (head, tail) = stanza.as_bytes().split_at(19);
    write_recs(
        &inp,
        vec![
            tcp_seq((MAC_A, MAC_B), (IP_A, IP_B), 700, head),
            tcp_seq((MAC_A, MAC_B), (IP_A, IP_B), 700 + head.len() as u32, tail),
        ],
    );
    let (ha, hb) = (ip_str(IP_A), ip_str(IP_B));
    let res = run_cli(&[
        inp.to_str().unwrap(),
        out.to_str().unwrap(),
        "--host",
        &ha,
        "--host",
        &hb,
        "--findings-report",
        report.to_str().unwrap(),
    ]);
    assert!(!res.status.success());
    let err = String::from_utf8_lossy(&res.stderr);
    assert!(err.contains("self-audit failed"), "{err}");
    assert!(err.contains("could not be written"), "{err}");
    assert!(!out.exists(), "output must be deleted");
}

// ── publisher-host mDNS identity and RTP payload ──────────────────────────────

/// One mDNS resource record (class IN with the cache-flush bit, TTL 120).
fn mdns_rr(owner: &[&str], rtype: u16, rdata: &[u8]) -> Vec<u8> {
    let mut v = dns_name(owner);
    v.extend_from_slice(&rtype.to_be_bytes());
    v.extend_from_slice(&[0x80, 1, 0, 0, 0, 120]);
    v.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    v.extend_from_slice(rdata);
    v
}

/// An mDNS response made of the given records.
fn mdns_response(records: &[Vec<u8>]) -> Vec<u8> {
    let mut msg = vec![0, 0, 0x84, 0, 0, 0, 0, records.len() as u8, 0, 0, 0, 0];
    for r in records {
        msg.extend_from_slice(r);
    }
    msg
}

/// TXT record data: one length-prefixed string per entry.
fn txt_data(entries: &[String]) -> Vec<u8> {
    let mut v = Vec::new();
    for e in entries {
        v.push(e.len() as u8);
        v.extend_from_slice(e.as_bytes());
    }
    v
}

fn srv_data(port: u16, target: &[&str]) -> Vec<u8> {
    let mut v = vec![0, 0, 0, 0];
    v.extend_from_slice(&port.to_be_bytes());
    v.extend_from_slice(&dns_name(target));
    v
}

/// Link-local IPv6 address with the modified EUI-64 interface ID of `mac`.
fn v6_of_mac(mac: [u8; 6]) -> [u8; 16] {
    [
        0xfe,
        0x80,
        0,
        0,
        0,
        0,
        0,
        0,
        mac[0] ^ 2,
        mac[1],
        mac[2],
        0xff,
        0xfe,
        mac[3],
        mac[4],
        mac[5],
    ]
}

fn positions(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    let lower = |b: &[u8]| b.to_ascii_lowercase();
    let (h, n) = (lower(hay), lower(needle));
    (0..=h.len().saturating_sub(n.len()))
        .filter(|&i| h[i..].starts_with(&n))
        .collect()
}

/// `Spk`, one letter, then `x` padding: the library's friendly-name placeholder.
fn is_name_placeholder(b: &[u8]) -> bool {
    b.len() >= 4
        && b.starts_with(b"Spk")
        && b[3].is_ascii_alphabetic()
        && b[4..].iter().all(|c| *c == b'x')
}

#[test]
fn host_mdns_identity_is_rewritten() {
    let d = tmp("host-mdns");
    let (inp, out, map) = (d.join("in.pcap"), d.join("out.pcap"), d.join("map.json"));
    let host = ["quartz", "node"].concat();
    let friendly = ["Studio", "Hub"].concat();
    let instance = "console-0001";
    let txt = txt_data(&[
        format!("fn={friendly}"),
        "fb=rel".to_string(),
        format!("name={friendly}"),
    ]);
    let publisher = mdns_response(&[
        mdns_rr(&[&host, "local"], 1, &IP_A),
        mdns_rr(&[&host, "local"], 28, &v6_of_mac(MAC_A)),
        mdns_rr(
            &[instance, "_beocore", "_tcp", "local"],
            33,
            &srv_data(5222, &[&host, "local"]),
        ),
        mdns_rr(&[instance, "_beocore", "_tcp", "local"], 16, &txt),
        mdns_rr(
            &["_beocore", "_tcp", "local"],
            12,
            &dns_name(&[instance, "_beocore", "_tcp", "local"]),
        ),
    ]);
    // A speaker's own host record: B&O-prefixed, so it is not the publisher's identity.
    let speaker_host = ["Beosound-Level-", "8765", "4321"].concat();
    let speaker = mdns_response(&[mdns_rr(&[&speaker_host, "local"], 1, &IP_B)]);
    write_recs(
        &inp,
        vec![
            udp(MAC_A, MCAST_MAC, IP_A, MCAST_IP, 5353, 5353, &publisher),
            udp(MAC_B, MCAST_MAC, IP_B, MCAST_IP, 5353, 5353, &speaker),
        ],
    );
    let (ha, hb) = (ip_str(IP_A), ip_str(IP_B));
    let res = run_cli(&[
        inp.to_str().unwrap(),
        out.to_str().unwrap(),
        "--host",
        &ha,
        "--host",
        &hb,
        "--mapping",
        map.to_str().unwrap(),
    ]);
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    let got = read_pcap(&out);
    assert_eq!(got.len(), 2);
    let (before, after) = (
        l4_payload(&udp(
            MAC_A, MCAST_MAC, IP_A, MCAST_IP, 5353, 5353, &publisher,
        ))
        .to_vec(),
        l4_payload(&got[0].data).to_vec(),
    );
    assert_eq!(before.len(), after.len(), "rewrites are in place");

    // The hostname (A and AAAA owner, SRV target) and both TXT values are placeholders.
    let host_at = positions(&before, host.as_bytes());
    let friendly_at = positions(&before, friendly.as_bytes());
    assert_eq!(host_at.len(), 3, "A owner, AAAA owner and SRV target");
    assert_eq!(friendly_at.len(), 2, "fn= and name=");
    for (&at, len) in host_at
        .iter()
        .map(|a| (a, host.len()))
        .chain(friendly_at.iter().map(|a| (a, friendly.len())))
    {
        assert!(
            is_name_placeholder(&after[at..at + len]),
            "a name at offset {at} is not a placeholder"
        );
    }
    assert!(positions(&after, host.as_bytes()).is_empty());
    assert!(positions(&after, friendly.as_bytes()).is_empty());

    // Everything else is unchanged except the two address records.
    let a_at = positions(&before, &IP_A);
    let v6_at = positions(&before, &v6_of_mac(MAC_A));
    assert_eq!((a_at.len(), v6_at.len()), (1, 1));
    let allowed = |i: usize| {
        host_at.iter().any(|&a| (a..a + host.len()).contains(&i))
            || friendly_at
                .iter()
                .any(|&a| (a..a + friendly.len()).contains(&i))
            || (a_at[0]..a_at[0] + 4).contains(&i)
            || (v6_at[0]..v6_at[0] + 16).contains(&i)
    };
    for i in (0..before.len()).filter(|&i| before[i] != after[i]) {
        assert!(allowed(i), "byte {i} changed outside the rewritten fields");
    }

    // The speaker's host record keeps its B&O-prefixed name.
    let spk = l4_payload(&got[1].data);
    assert!(positions(spk, b"Beosound-Level-").len() == 1);
    assert!(positions(spk, b"Spk").is_empty());

    // The mapping lists the names, and both audits of the output pass.
    let m = load_mapping(&map).unwrap();
    for original in [&host, &friendly] {
        assert!(
            m.replacements
                .iter()
                .any(|r| r.class == "name" && r.original.eq_ignore_ascii_case(original)),
            "mapping lacks a name"
        );
    }
    for extra in [&[][..], &["--mapping", map.to_str().unwrap()][..]] {
        let mut args = vec![out.to_str().unwrap()];
        args.extend_from_slice(extra);
        let res = run_sub("audit", &args);
        assert_eq!(res.status.code(), Some(0), "audit of the output");
    }
}

#[test]
fn txt_name_followed_by_an_alphanumeric_length_byte_is_rewritten() {
    let d = tmp("txt-name-digit");
    let (inp, out) = (d.join("in.pcap"), d.join("out.pcap"));
    let friendly = ["Studio", "Hub"].concat();
    // The entry after `name=` is 51 bytes long, and 51 is the ASCII digit `3`: a word
    // search bounded by non-alphanumeric bytes would not end the name there.
    let txt = txt_data(&[format!("name={friendly}"), format!("xx={}", "a".repeat(48))]);
    assert_eq!(txt[txt.len() - 51 - 1], b'3');
    let msg = mdns_response(&[mdns_rr(
        &["console-0001", "_beocore", "_tcp", "local"],
        16,
        &txt,
    )]);
    write_recs(
        &inp,
        vec![udp(MAC_A, MCAST_MAC, IP_A, MCAST_IP, 5353, 5353, &msg)],
    );
    let ha = ip_str(IP_A);
    let res = run_cli(&[inp.to_str().unwrap(), out.to_str().unwrap(), "--host", &ha]);
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    let got = read_pcap(&out);
    assert!(positions(l4_payload(&got[0].data), friendly.as_bytes()).is_empty());
    assert_eq!(
        run_sub("audit", &[out.to_str().unwrap()]).status.code(),
        Some(0)
    );
}

/// RTP version 2 with the RFC 5285 `0xBEDE` extension (4 words), then `audio`.
fn bede_rtp(audio: &[u8]) -> Vec<u8> {
    let mut p = vec![0x90, 97, 0, 1, 0, 0, 0, 10, 0, 0, 0, 1];
    p.extend_from_slice(&[0xbe, 0xde, 0, 4]);
    p.extend_from_slice(&[0u8; 16]);
    p.extend_from_slice(audio);
    p
}

/// A private mapping whose only original is `original`.
fn name_mapping(original: &str) -> String {
    format!(
        "{{\"version\":1,\"hosts\":[],\"keep_ports\":[],\"replacements\":[],\
         \"originals\":[\"{original}\"],\"frames\":{{\"input\":0,\"output\":0}},\"dropped\":{{}}}}"
    )
}

#[test]
fn rtp_payload_is_not_scanned_for_names() {
    let d = tmp("rtp-names");
    let name = ["Studio", "Hub"].concat();
    let map = d.join("map.json");
    std::fs::write(&map, name_mapping(&name)).unwrap();
    // Audio bytes that happen to spell the learned name between spaces, on a port that is not
    // one of the binary ones.
    let audio = format!("\x11\x22 {name} \x33\x44");
    let audit = |name: &str, payload: &[u8]| -> Option<i32> {
        let cap = d.join(name);
        write_recs(
            &cap,
            vec![udp(
                PH_MAC_A, PH_MAC_B, PH_IP_A, PH_IP_B, 40_000, 40_000, payload,
            )],
        );
        run_sub(
            "audit",
            &[cap.to_str().unwrap(), "--mapping", map.to_str().unwrap()],
        )
        .status
        .code()
    };
    // In RTP audio payload: no finding.
    assert_eq!(audit("rtp.pcap", &bede_rtp(audio.as_bytes())), Some(0));
    // The same bytes as plain UDP text on that port: a finding.
    assert_eq!(audit("text.pcap", audio.as_bytes()), Some(1));
    // In the RTP header and extension words the audit still looks.
    let mut header_hit = bede_rtp(b"\x11\x22\x33\x44");
    header_hit[17..17 + name.len()].copy_from_slice(name.as_bytes());
    assert_eq!(audit("header.pcap", &header_hit), Some(1));
}

#[test]
fn rtp_payload_on_a_kept_port_is_not_rewritten() {
    let d = tmp("rtp-kept-port");
    let (inp, out, map) = (d.join("in.pcap"), d.join("out.pcap"), d.join("map.json"));
    let name = ["Studio", "Hub"].concat();
    let audio = format!("\x11\x22 {name} \x33\x44");
    let rtp = bede_rtp(audio.as_bytes());
    // The XMPP stanza teaches the anonymizer the name.
    let stanza = format!("<x name='{name}'/>");
    write_recs(
        &inp,
        vec![
            tcp_seq((MAC_A, MAC_B), (IP_A, IP_B), 1, stanza.as_bytes()),
            udp(MAC_A, MAC_B, IP_A, IP_B, 40_000, 40_000, &rtp),
        ],
    );
    let (ha, hb) = (ip_str(IP_A), ip_str(IP_B));
    let res = run_cli(&[
        inp.to_str().unwrap(),
        out.to_str().unwrap(),
        "--host",
        &ha,
        "--host",
        &hb,
        "--keep-port",
        "40000",
        "--mapping",
        map.to_str().unwrap(),
    ]);
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    let got = read_pcap(&out);
    assert_eq!(got.len(), 2);
    assert!(positions(l4_payload(&got[0].data), name.as_bytes()).is_empty());
    assert_eq!(
        l4_payload(&got[1].data),
        &rtp[..],
        "audio bytes are untouched"
    );
    for extra in [&[][..], &["--mapping", map.to_str().unwrap()][..]] {
        let mut args = vec![out.to_str().unwrap()];
        args.extend_from_slice(extra);
        assert_eq!(run_sub("audit", &args).status.code(), Some(0));
    }
}
