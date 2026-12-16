//! Public capture anonymizer behind `beo-pcap anonymize`.
//!
//! Turns a raw capture of a Beolink Multiroom session into a capture that is safe to
//! attach to a public issue. Two rules decide what survives:
//!
//! 1. **Keep rule.** A frame is kept only if it passes the protocol allowlist (UDP 3319,
//!    3320, 3195, 30000, 5353; TCP 5222, 1234; ARP; IGMP; plus ports added explicitly)
//!    *and* the host rule (between the selected hosts, or from them to multicast or
//!    broadcast). Everything else is dropped and counted by reason. SSDP and ICMP are
//!    always dropped, IPv6 frames, IP fragments, truncated frames and frames the parser
//!    cannot walk are dropped too, never copied. An mDNS frame that names a service
//!    instance of a device that is not B&O (another vendor's bridge, player or plug on the
//!    same network) is dropped as `foreign_mdns`.
//! 2. **Field-scoped rewriting.** Binary identifiers are rewritten only in the fields that
//!    carry them (Ethernet and ARP addresses, IPv4 header addresses). RTP, SPTP and IGMP
//!    payloads are never scanned, so audio bytes stay untouched: RTP is recognised by its
//!    ports (30000, 3195) or, on any other port, by its shape (version 2, X bit, `0xBEDE`
//!    extension), and only its header and extension words are searched. A selected host's
//!    own mDNS hostname (the `<host>.local` of its A, AAAA and SRV records, unless it is
//!    B&O-prefixed) is a friendly name like the `fn=` and `name=` TXT values and is rewritten
//!    to a placeholder the same way.
//!
//! Every rewrite is length-preserving. Hardware addresses and clock identities are mapped
//! to placeholders in an order-preserving way (the comparison order of two originals equals
//! that of their placeholders), so PTP best-master comparisons keep their outcome.
//! IPv4 header and transport checksums are recomputed; frame lengths, timestamps and all
//! other bytes are unchanged.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use pcap::{Capture, Linktype, Offline, Packet, PacketHeader};
use serde::{Deserialize, Serialize};

mod text;
use text::{Hit, Kind};

// ── Public constants and types ────────────────────────────────────────────────

/// UDP ports kept by default: PTP event and general (3319, 3320), SPTP (3195), RTP (30000)
/// and mDNS (5353).
pub const DEFAULT_UDP_KEEP: [u16; 5] = [3319, 3320, 3195, 30000, 5353];

/// TCP ports kept by default: XMPP (5222) and the heartbeat (1234).
pub const DEFAULT_TCP_KEEP: [u16; 2] = [5222, 1234];

/// The Bang & Olufsen organisationally unique identifier.
const BO_OUI: [u8; 3] = [0x00, 0x09, 0xa7];

/// SSDP port. Its UUIDs carry device serial numbers, so it is never kept.
const SSDP_PORT: u16 = 1900;

/// Options for [`anonymize_file`].
#[derive(Debug, Clone, Default)]
pub struct AnonymizeOptions {
    /// Hosts whose traffic is kept. Empty means: every IPv4 source address that sends
    /// from a B&O hardware address.
    pub hosts: Vec<Ipv4Addr>,
    /// Ports kept in addition to the defaults (applied to both UDP and TCP).
    pub keep_ports: Vec<u16>,
    /// Where to write the private mapping file (original to placeholder).
    pub mapping_path: Option<PathBuf>,
    /// Where to write the private findings report of the self-audit. It lists every finding
    /// with its input frame number, protocol and matched bytes, so it holds real identifiers
    /// and must never be published. It must differ from the input, the output and the mapping.
    pub findings_report: Option<PathBuf>,
}

/// Outcome of an anonymization run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnonymizeReport {
    /// Frames read from the input.
    pub frames_in: u64,
    /// Frames written to the output.
    pub frames_out: u64,
    /// Dropped frames by reason (`unrelated_host`, `port_not_allowed`, `ssdp`, `icmp`,
    /// `non_ipv4`, `fragment`, `truncated`, `reverse_dns`, `foreign_mdns`, `unparsed`).
    pub dropped: BTreeMap<String, u64>,
    /// Things the contributor must review by hand (never contains an identifier value).
    pub warnings: Vec<String>,
}

/// One original-to-placeholder pair of the mapping file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Replacement {
    /// Identifier class: `mac`, `eui64`, `ipv4`, `ipv6`, `jid`, `item`, `serial`, `mac_text`,
    /// `ipv4_text`, `token`, `name` or `timestamp`.
    pub class: String,
    /// The original value in canonical text form.
    pub original: String,
    /// The placeholder it was replaced with.
    pub placeholder: String,
}

/// Frame counts recorded in the mapping file.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FrameCounts {
    /// Frames read.
    pub input: u64,
    /// Frames written.
    pub output: u64,
}

/// The private mapping file. It lists every original identifier, so it must never be
/// published; the later audit reads it to prove that none of them survived.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Mapping {
    /// Mapping format version.
    pub version: u32,
    /// Hosts whose traffic was kept (original IPv4 text).
    pub hosts: Vec<String>,
    /// Ports added with `--keep-port`.
    pub keep_ports: Vec<u16>,
    /// Every original-to-placeholder pair.
    pub replacements: Vec<Replacement>,
    /// Every original in all its text forms (case and separator variants).
    pub originals: Vec<String>,
    /// Frame counts.
    pub frames: FrameCounts,
    /// Dropped frames by reason.
    pub dropped: BTreeMap<String, u64>,
}

/// Read a mapping file written by [`anonymize_file`].
pub fn load_mapping(path: &Path) -> Result<Mapping> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read mapping {:?}", path))?;
    serde_json::from_str(&text).with_context(|| format!("Invalid mapping file {:?}", path))
}

// ── Drop reasons ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DropReason {
    UnrelatedHost,
    PortNotAllowed,
    Ssdp,
    Icmp,
    NonIpv4,
    Fragment,
    Truncated,
    ReverseDns,
    ForeignMdns,
    Unparsed,
}

impl DropReason {
    fn as_str(self) -> &'static str {
        match self {
            DropReason::UnrelatedHost => "unrelated_host",
            DropReason::PortNotAllowed => "port_not_allowed",
            DropReason::Ssdp => "ssdp",
            DropReason::Icmp => "icmp",
            DropReason::NonIpv4 => "non_ipv4",
            DropReason::Fragment => "fragment",
            DropReason::Truncated => "truncated",
            DropReason::ReverseDns => "reverse_dns",
            DropReason::ForeignMdns => "foreign_mdns",
            DropReason::Unparsed => "unparsed",
        }
    }
}

/// A replacement must have the length of its original: every rewrite is in place.
fn same_length(original: &str, placeholder: &str) -> Result<()> {
    if original.len() != placeholder.len() {
        bail!(
            "no placeholder of the original's length ({} bytes) for an identifier",
            original.len()
        );
    }
    Ok(())
}

// ── Frame parsing ─────────────────────────────────────────────────────────────

const ETH_LEN: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;
const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_IGMP: u8 = 2;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;

/// A field that carries a binary identifier, as a byte offset into the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    /// Six-byte hardware address.
    Mac(usize),
    /// Four-byte IPv4 address.
    Ipv4(usize),
    /// Eight-byte PTP clockIdentity.
    ClockId(usize),
    /// Sixteen-byte IPv6 address (mDNS AAAA record data).
    V6(usize),
}

/// What the parser learned about the IPv4 packet of a kept frame.
#[derive(Debug, Clone, Copy)]
struct IpInfo {
    hdr_len: usize,
    total_len: usize,
    proto: u8,
}

/// Where the text of a frame lives: a byte range of the frame and, for mDNS, the TXT record
/// data inside it (relative to the range).
#[derive(Debug)]
struct TextPlan {
    range: Range<usize>,
    txt: Vec<Range<usize>>,
}

/// The UDP or TCP segment of a frame.
#[derive(Debug, Clone)]
struct Transport {
    tcp: bool,
    sport: u16,
    dport: u16,
    src: [u8; 4],
    dst: [u8; 4],
    seq: u32,
    payload: Range<usize>,
}

/// The parse result of a kept frame.
#[derive(Debug)]
struct Plan {
    edits: Vec<Field>,
    ip: Option<IpInfo>,
    text: Option<TextPlan>,
    transport: Option<Transport>,
    /// An mDNS message that names a service instance of a device that is not B&O. Only an
    /// audit sees a plan with this set; the anonymizer drops such a frame.
    foreign_mdns: bool,
    /// Host labels (lower case) of the mDNS host records of this frame, see [`DnsWalk::hosts`].
    host_names: Vec<String>,
}

fn be16(d: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([d[o], d[o + 1]])
}

fn arr<const N: usize>(d: &[u8], o: usize) -> [u8; N] {
    let mut a = [0u8; N];
    a.copy_from_slice(&d[o..o + N]);
    a
}

fn is_multicast_v4(a: [u8; 4]) -> bool {
    a[0] >> 4 == 0xe
}

fn is_broadcast_v4(a: [u8; 4]) -> bool {
    a == [255, 255, 255, 255]
}

/// IPv4 addresses that carry no identity and stay as they are.
fn ipv4_is_special(a: [u8; 4]) -> bool {
    a == [0, 0, 0, 0] || is_multicast_v4(a) || is_broadcast_v4(a)
}

/// Private and link-local IPv4 addresses (RFC 1918 and 169.254/16): local network identifiers.
fn is_private_v4(a: [u8; 4]) -> bool {
    a[0] == 10
        || (a[0] == 172 && (16..=31).contains(&a[1]))
        || (a[0] == 192 && a[1] == 168)
        || (a[0] == 169 && a[1] == 254)
}

/// Hardware addresses that carry no identity (zero, broadcast, any multicast).
fn mac_is_special(m: [u8; 6]) -> bool {
    m == [0; 6] || m[0] & 1 == 1
}

/// Clock identities that carry no identity: all zero and the all-ones wildcard.
fn clock_is_special(id: [u8; 8]) -> bool {
    id == [0; 8] || id == [0xff; 8]
}

const LINK_LOCAL_PREFIX: [u8; 8] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0];

/// IPv6 addresses that carry no identity: unspecified, loopback and multicast.
fn v6_is_special(a: [u8; 16]) -> bool {
    a == [0; 16] || a == Ipv6Addr::LOCALHOST.octets() || a[0] == 0xff
}

/// Modified EUI-64 interface ID (universal/local bit flipped, `ff fe` in the middle) of a
/// hardware address.
fn modified_eui64_of_mac(m: [u8; 6]) -> [u8; 8] {
    [m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]]
}

/// The hardware address behind a modified EUI-64 interface ID, if it is one.
fn mac_of_modified_eui64(iid: [u8; 8]) -> Option<[u8; 6]> {
    (iid[3] == 0xff && iid[4] == 0xfe).then(|| [iid[0] ^ 2, iid[1], iid[2], iid[5], iid[6], iid[7]])
}

// ── PTP and mDNS payloads ─────────────────────────────────────────────────────

const PTP_PORTS: [u16; 2] = [3319, 3320];
const MDNS_PORT: u16 = 5353;
/// UDP ports whose payloads are binary formats and never searched as text: RTP, SPTP, PTP.
const BINARY_UDP_PORTS: [u16; 4] = [30000, 3195, 3319, 3320];
/// RTP fixed header length (RFC 3550 section 5.1).
const RTP_HEADER_LEN: usize = 12;
/// RFC 5285 one-byte header extension profile, the "BEDE" of Beolink Multiroom RTP.
const RTP_PROFILE_BEDE: u16 = 0xbede;

/// Length of the header of an RTP datagram with the BEDE extension: the fixed header, the
/// CSRC list, the extension profile and length words and the extension words. That is the
/// offset of the audio payload, which is binary and never searched as text.
///
/// `None` unless the datagram is RTP version 2 with the X bit set and the profile `0xBEDE`
/// right after the CSRC list, and the extension fits: a datagram of any other shape is
/// still searched whole (docs/rtp-bede.md, byte layout).
fn rtp_bede_header_len(p: &[u8]) -> Option<usize> {
    if p.len() < RTP_HEADER_LEN || p[0] >> 6 != 2 || p[0] & 0x10 == 0 {
        return None;
    }
    let ext = RTP_HEADER_LEN + 4 * usize::from(p[0] & 0x0f);
    if p.len() < ext + 4 || be16(p, ext) != RTP_PROFILE_BEDE {
        return None;
    }
    let end = ext + 4 + 4 * usize::from(be16(p, ext + 2));
    (end <= p.len()).then_some(end)
}

/// PTP common header length (IEEE 1588-2008 section 13.3).
const PTP_HEADER_LEN: usize = 34;
const PTP_TLV_PATH_TRACE: u16 = 0x0008;

/// Locate every clockIdentity of a PTP message. `base` is the payload's offset in the frame.
///
/// Fields (IEEE 1588-2008): sourcePortIdentity at 20; Announce grandmasterIdentity at 53 and
/// PATH_TRACE TLV entries from 64; requestingPortIdentity at 44 of Delay_Resp, Pdelay_Resp and
/// Pdelay_Resp_Follow_Up; targetPortIdentity at 34 of Signaling and Management. A message
/// shorter than its type requires is unparsed: nothing of it is rewritten.
fn plan_ptp(payload: &[u8], base: usize, edits: &mut Vec<Field>) -> Result<(), DropReason> {
    if payload.len() < PTP_HEADER_LEN {
        return Err(DropReason::Unparsed);
    }
    let msg_type = payload[0] & 0x0f;
    let required = match msg_type {
        0x0b => 64,
        0x09 | 0x03 | 0x0a => 54,
        0x0c | 0x0d => 44,
        _ => PTP_HEADER_LEN,
    };
    if payload.len() < required {
        return Err(DropReason::Unparsed);
    }
    edits.push(Field::ClockId(base + 20));
    match msg_type {
        0x0b => {
            edits.push(Field::ClockId(base + 53));
            let mut pos = 64;
            while payload.len() - pos >= 4 {
                let tlv_type = be16(payload, pos);
                let tlv_len = usize::from(be16(payload, pos + 2));
                if pos + 4 + tlv_len > payload.len() {
                    return Err(DropReason::Unparsed);
                }
                if tlv_type == PTP_TLV_PATH_TRACE {
                    if tlv_len % 8 != 0 {
                        return Err(DropReason::Unparsed);
                    }
                    for i in 0..tlv_len / 8 {
                        edits.push(Field::ClockId(base + pos + 4 + i * 8));
                    }
                }
                pos += 4 + tlv_len;
            }
        }
        0x09 | 0x03 | 0x0a => edits.push(Field::ClockId(base + 44)),
        0x0c | 0x0d => edits.push(Field::ClockId(base + 34)),
        _ => {}
    }
    Ok(())
}

/// A DNS message that cannot be walked within the bounds.
#[derive(Debug)]
struct Malformed;

/// Maximum compression-pointer jumps while decoding one name.
const DNS_MAX_JUMPS: usize = 10;
/// Maximum length of a name on the wire.
const DNS_MAX_NAME: usize = 255;

/// Decode the name at `start`; returns its labels (lower case) and the offset just past its
/// first encoding.
fn dns_read_labels(msg: &[u8], start: usize) -> Result<(Vec<String>, usize), Malformed> {
    let mut pos = start;
    let mut end = None;
    let mut jumps = 0;
    let mut wire_len = 0;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let b = *msg.get(pos).ok_or(Malformed)?;
        match b & 0xc0 {
            0x00 => {
                let len = usize::from(b);
                if len == 0 {
                    end.get_or_insert(pos + 1);
                    break;
                }
                let label = msg.get(pos + 1..pos + 1 + len).ok_or(Malformed)?;
                wire_len += len + 1;
                if wire_len > DNS_MAX_NAME {
                    return Err(Malformed);
                }
                labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
                pos += 1 + len;
            }
            0xc0 => {
                let low = *msg.get(pos + 1).ok_or(Malformed)?;
                jumps += 1;
                if jumps > DNS_MAX_JUMPS {
                    return Err(Malformed);
                }
                end.get_or_insert(pos + 2);
                pos = usize::from(b & 0x3f) << 8 | usize::from(low);
            }
            _ => return Err(Malformed),
        }
    }
    Ok((labels, end.ok_or(Malformed)?))
}

fn is_reverse_dns(labels: &[String]) -> bool {
    labels
        .windows(2)
        .any(|w| w[1] == "arpa" && (w[0] == "in-addr" || w[0] == "ip6"))
}

/// Service types of the Mozart platform: XMPP control (`_beocore`), REST (`_bangolufsen`) and
/// stereo pairing (`_speakerlink`). Every instance of these is a B&O device.
const MOZART_SERVICES: [&str; 3] = ["_beocore", "_bangolufsen", "_speakerlink"];

/// Product-family prefixes of B&O instance names (lower case, with the dash that separates
/// the model from the unique part, as in `<family>-<model>-<id>`).
const BO_NAME_PREFIXES: [&str; 7] = [
    "beosound-",
    "beolab-",
    "beoplay-",
    "beovision-",
    "beoconnect-",
    "beocenter-",
    "beosystem-",
];

/// A DNS-SD service instance name, `<instance>._<service>._tcp.<domain>`, taken apart.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Instance {
    /// The service label, such as `_googlecast` (lower case).
    service: String,
    /// The instance label(s) in front of it (lower case).
    label: String,
}

/// Split a name into a service instance; `None` for names that are not instances, such as
/// the service type `_http._tcp.local`, `_services._dns-sd._udp.local`, sub-type names and
/// host names.
fn service_instance(labels: &[String]) -> Option<Instance> {
    if labels.first().is_none_or(|l| l.starts_with('_')) {
        return None;
    }
    for i in 1..labels.len().saturating_sub(1) {
        let is_type =
            labels[i].starts_with('_') && matches!(labels[i + 1].as_str(), "_tcp" | "_udp");
        if is_type && labels[i - 1] != "_sub" {
            return Some(Instance {
                service: labels[i].clone(),
                label: labels[..i].join("."),
            });
        }
    }
    None
}

fn is_bo_prefixed(label: &str) -> bool {
    BO_NAME_PREFIXES.iter().any(|p| label.starts_with(p))
}

/// The 32 hex digits of a UUID written as 8-4-4-4-12 or as one run of 32, lower case.
fn hex_run(s: &str) -> Option<String> {
    let digits: String = s.chars().filter(|c| *c != '-').collect();
    let dashes = s.len() - digits.len();
    let shaped = match dashes {
        0 => s.len() == 32,
        4 => s.len() == 36 && [8, 13, 18, 23].iter().all(|&i| s.as_bytes()[i] == b'-'),
        _ => false,
    };
    (shaped && digits.bytes().all(|b| b.is_ascii_hexdigit())).then(|| digits.to_ascii_lowercase())
}

/// A UUID label (the whole label), as its 32 hex digits.
fn uuid_key(label: &str) -> Option<String> {
    hex_run(label)
}

/// The UUID a label ends with, after a dash: `<family>-<model>-<uuid>`.
fn uuid_suffix(label: &str) -> Option<String> {
    [36, 32].iter().find_map(|&n| {
        let start = label.len().checked_sub(n)?;
        let tail = label.get(start..)?;
        let boundary = start == 0 || label.as_bytes()[start - 1] == b'-';
        boundary.then(|| hex_run(tail)).flatten()
    })
}

/// Byte ranges of A and AAAA record data, the names of service instances, and whether a
/// reverse-DNS name occurs.
#[derive(Debug, Default)]
struct DnsWalk {
    a_data: Vec<usize>,
    aaaa_data: Vec<usize>,
    /// Record data of TXT records.
    txt: Vec<Range<usize>>,
    reverse: bool,
    /// Every service instance named in a question, a record name or a record target.
    instances: Vec<Instance>,
    /// Host labels of `<host>.local` names that own an A or AAAA record or are an SRV
    /// target (lower case).
    hosts: Vec<String>,
}

impl DnsWalk {
    /// Note the host label of a `<host>.local` name.
    fn note_host(&mut self, labels: &[String]) {
        if let [host, domain] = labels {
            if domain == "local" && !host.is_empty() {
                self.hosts.push(host.clone());
            }
        }
    }

    fn note_name(&mut self, labels: &[String]) {
        self.reverse |= is_reverse_dns(labels);
        if let Some(instance) = service_instance(labels) {
            self.instances.push(instance);
        }
    }
}

/// Walk a DNS message: header, questions, then answer, authority and additional records.
fn walk_dns(msg: &[u8]) -> Result<DnsWalk, Malformed> {
    if msg.len() < 12 {
        return Err(Malformed);
    }
    let qd = usize::from(be16(msg, 4));
    let records =
        usize::from(be16(msg, 6)) + usize::from(be16(msg, 8)) + usize::from(be16(msg, 10));
    let mut walk = DnsWalk::default();
    let mut pos = 12;
    for _ in 0..qd {
        let (labels, next) = dns_read_labels(msg, pos)?;
        walk.note_name(&labels);
        if next + 4 > msg.len() {
            return Err(Malformed);
        }
        pos = next + 4;
    }
    for _ in 0..records {
        let (labels, next) = dns_read_labels(msg, pos)?;
        walk.note_name(&labels);
        if next + 10 > msg.len() {
            return Err(Malformed);
        }
        let rtype = be16(msg, next);
        let rdlen = usize::from(be16(msg, next + 8));
        let rdata = next + 10;
        if rdata + rdlen > msg.len() {
            return Err(Malformed);
        }
        match rtype {
            1 => {
                if rdlen != 4 {
                    return Err(Malformed);
                }
                walk.a_data.push(rdata);
                walk.note_host(&labels);
            }
            28 => {
                if rdlen != 16 {
                    return Err(Malformed);
                }
                walk.aaaa_data.push(rdata);
                walk.note_host(&labels);
            }
            16 => walk.txt.push(rdata..rdata + rdlen),
            // NS, CNAME, PTR: a name. SRV: priority, weight, port, then a name.
            2 | 5 | 12 | 33 => {
                let skip = if rtype == 33 { 6 } else { 0 };
                if rdlen < skip {
                    return Err(Malformed);
                }
                let (target, _) = dns_read_labels(msg, rdata + skip)?;
                walk.note_name(&target);
                if rtype == 33 {
                    walk.note_host(&target);
                }
            }
            _ => {}
        }
        pos = rdata + rdlen;
    }
    Ok(walk)
}

/// What the planner learned about an mDNS message.
#[derive(Debug, Default)]
struct MdnsPlan {
    /// TXT record data, relative to the payload.
    txt: Vec<Range<usize>>,
    /// The message names a service instance that does not belong to a B&O device.
    foreign: bool,
    /// Host labels (lower case) of the message's own host records, see [`DnsWalk::hosts`].
    hosts: Vec<String>,
}

// ── Checksums ─────────────────────────────────────────────────────────────────

fn sum16(mut acc: u32, bytes: &[u8]) -> u32 {
    let (pairs, rest) = bytes.as_chunks::<2>();
    for pair in pairs {
        acc += u32::from(u16::from_be_bytes(*pair));
    }
    if let [last] = rest {
        acc += u32::from(*last) << 8;
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// Checksum of an IPv4 header whose checksum field is zero.
fn ipv4_header_checksum(header: &[u8]) -> u16 {
    fold(sum16(0, header))
}

/// UDP or TCP checksum over the IPv4 pseudo header and a segment whose checksum field is zero.
fn l4_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, segment: &[u8]) -> u16 {
    let mut acc = sum16(0, &src) + sum16(0, &dst) + u32::from(proto) + segment.len() as u32;
    acc = sum16(acc, segment);
    fold(acc)
}

// ── The anonymizer ────────────────────────────────────────────────────────────

/// Kinds under which an identity was seen.
#[derive(Debug, Clone, Copy, Default)]
struct Kinds {
    mac: bool,
    clock: bool,
    /// Seen as text (`ba=00:09:...`).
    text: bool,
}

/// Text identifiers learned from kept payloads.
#[derive(Debug, Default)]
struct TextSeen {
    /// 8-digit serial and the model it belongs to, when known.
    serials: BTreeMap<String, Option<String>>,
    /// 7-digit item numbers.
    items: BTreeSet<String>,
    /// `model.item.serial` of every JID.
    jids: BTreeSet<String>,
    /// Dotted-quad IPv4 addresses seen as text.
    ipv4: BTreeSet<[u8; 4]>,
    /// Tokens as (length, lower-case hex without dashes), and every exact form seen.
    tokens: BTreeSet<(usize, String)>,
    token_forms: BTreeSet<String>,
    /// Friendly names of at least four bytes: lower case to as seen.
    names: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Friendly names shorter than four bytes (lower case); these are not rewritten.
    short_names: BTreeSet<Vec<u8>>,
    /// Provisioning timestamps as seen.
    timestamps: BTreeSet<String>,
}

impl TextSeen {
    /// Record a serial; a model learned later fills in an unknown one.
    fn note_serial(&mut self, serial: String, model: Option<String>) {
        let entry = self.serials.entry(serial).or_insert(None);
        if entry.is_none() {
            *entry = model;
        }
    }
}

fn dash_count(b: &[u8]) -> usize {
    b.iter().filter(|c| **c == b'-').count()
}

/// Text placeholders.
#[derive(Debug, Default)]
struct TextTables {
    serials: BTreeMap<String, String>,
    /// Normalized token to its placeholder (zeros ending in a counter, no dashes).
    tokens: BTreeMap<String, String>,
    /// Lower-case name to its `Spk` placeholder.
    names: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// Identifiers seen in kept frames, keyed by their EUI-64 form so a hardware address and
/// the clock identity derived from it are one identity.
#[derive(Debug, Default)]
struct Seen {
    identities: BTreeMap<[u8; 8], Kinds>,
    ipv4: BTreeSet<[u8; 4]>,
    /// IPv6 addresses (full), their /64 prefixes (link-local excluded) and the interface IDs
    /// that are not a modified EUI-64.
    v6: BTreeSet<[u8; 16]>,
    prefixes: BTreeSet<[u8; 8]>,
    iids: BTreeSet<[u8; 8]>,
    text: TextSeen,
}

/// The finished original-to-placeholder tables.
#[derive(Debug, Default)]
struct Tables {
    identities: BTreeMap<[u8; 8], [u8; 8]>,
    ipv4: BTreeMap<[u8; 4], [u8; 4]>,
    prefixes: BTreeMap<[u8; 8], [u8; 8]>,
    iids: BTreeMap<[u8; 8], [u8; 8]>,
    v6: BTreeMap<[u8; 16], [u8; 16]>,
    text: TextTables,
}

struct Anonymizer {
    hosts: BTreeSet<[u8; 4]>,
    explicit_hosts: bool,
    udp_keep: BTreeSet<u16>,
    tcp_keep: BTreeSet<u16>,
    /// Ports added with `--keep-port`: their UDP payloads are searched as text.
    extra_ports: BTreeSet<u16>,
    /// Audit mode: no keep rule (host rule, allowlist, SSDP), only field location.
    lenient: bool,
    /// UUIDs (32 lower-case hex digits) that end the name of a B&O instance seen in a frame
    /// of a selected host: a Cast zone of one of the kept speakers is theirs, any other
    /// UUID-named instance is not.
    own_uuids: BTreeSet<String>,
    seen: Seen,
    tables: Tables,
    /// Review notes for the contributor; never contain an identifier value.
    warnings: Vec<String>,
}

fn eui_of_mac(m: [u8; 6]) -> [u8; 8] {
    [m[0], m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]]
}

fn mac_of_eui(e: [u8; 8]) -> [u8; 6] {
    [e[0], e[1], e[2], e[5], e[6], e[7]]
}

/// Family of an identity: 0 below the B&O OUI, 1 equal to it, 2 above it.
fn family(id: &[u8]) -> usize {
    match id[0..3].cmp(&BO_OUI[..]) {
        std::cmp::Ordering::Less => 0,
        std::cmp::Ordering::Equal => 1,
        std::cmp::Ordering::Greater => 2,
    }
}

const FAMILY_PREFIX: [[u8; 3]; 3] = [[0x00, 0x00, 0x00], BO_OUI, [0x02, 0x00, 0x00]];

/// Placeholder (as EUI-64) for the `k`-th identity of a family.
fn placeholder_eui(fam: usize, k: u32) -> [u8; 8] {
    let p = FAMILY_PREFIX[fam];
    [p[0], p[1], p[2], 0xff, 0xfe, 0, (k >> 8) as u8, k as u8]
}

/// Candidate prefix for an IPv4 placeholder of the given dotted-text length.
fn ipv4_family(text_len: usize) -> Option<[u8; 3]> {
    match text_len {
        8..=10 => Some([10, 0, 0]),
        11..=13 => Some([192, 168, 1]),
        14 => Some([192, 168, 10]),
        15 => Some([192, 168, 100]),
        _ => None,
    }
}

impl Anonymizer {
    fn new(opts: &AnonymizeOptions) -> Self {
        let mut udp_keep: BTreeSet<u16> = DEFAULT_UDP_KEEP.into_iter().collect();
        let mut tcp_keep: BTreeSet<u16> = DEFAULT_TCP_KEEP.into_iter().collect();
        udp_keep.extend(opts.keep_ports.iter().copied());
        tcp_keep.extend(opts.keep_ports.iter().copied());
        Anonymizer {
            hosts: opts.hosts.iter().map(|h| h.octets()).collect(),
            explicit_hosts: !opts.hosts.is_empty(),
            udp_keep,
            tcp_keep,
            extra_ports: opts.keep_ports.iter().copied().collect(),
            lenient: false,
            own_uuids: BTreeSet::new(),
            seen: Seen::default(),
            tables: Tables::default(),
            warnings: Vec::new(),
        }
    }

    /// An instance that only locates identifier fields and text, for the audit.
    fn for_audit() -> Self {
        let mut an = Anonymizer::new(&AnonymizeOptions::default());
        an.lenient = true;
        an
    }

    /// Whether the UDP payload of a segment is searched as text: mDNS, and any port added
    /// with `--keep-port` (an audit searches every port). RTP, SPTP and PTP are binary.
    fn udp_is_text(&self, s: u16, d: u16) -> bool {
        if BINARY_UDP_PORTS.contains(&s) || BINARY_UDP_PORTS.contains(&d) {
            return false;
        }
        s == MDNS_PORT
            || d == MDNS_PORT
            || self.lenient
            || self.extra_ports.contains(&s)
            || self.extra_ports.contains(&d)
    }

    /// Pass A: collect the IPv4 sources of frames sent from a B&O hardware address.
    fn detect_host(&mut self, data: &[u8]) {
        if self.explicit_hosts || data.len() < ETH_LEN + 20 {
            return;
        }
        if be16(data, 12) == ETHERTYPE_IPV4 && data[6..9] == BO_OUI && data[ETH_LEN] >> 4 == 4 {
            let src: [u8; 4] = arr(data, ETH_LEN + 12);
            if src != [0, 0, 0, 0] {
                self.hosts.insert(src);
            }
        }
    }

    /// Decide whether a frame is kept and which fields carry identifiers.
    fn plan_frame(&self, data: &[u8], caplen: u32, len: u32) -> Result<Plan, DropReason> {
        if data.len() < ETH_LEN {
            return Err(if caplen < len {
                DropReason::Truncated
            } else {
                DropReason::Unparsed
            });
        }
        let ethertype = be16(data, 12);
        if ethertype != ETHERTYPE_IPV4 && ethertype != ETHERTYPE_ARP {
            return Err(DropReason::NonIpv4);
        }
        if caplen < len {
            return Err(DropReason::Truncated);
        }
        if ethertype == ETHERTYPE_ARP {
            return self.plan_arp(data);
        }
        self.plan_ipv4(data)
    }

    fn plan_arp(&self, data: &[u8]) -> Result<Plan, DropReason> {
        if data.len() < ETH_LEN + 28 {
            return Err(DropReason::Unparsed);
        }
        // Ethernet hardware (1), IPv4 protocol (0x0800), 6-byte hardware and 4-byte
        // protocol addresses.
        if be16(data, 14) != 1 || be16(data, 16) != ETHERTYPE_IPV4 || data[18] != 6 || data[19] != 4
        {
            return Err(DropReason::Unparsed);
        }
        let spa: [u8; 4] = arr(data, 28);
        let tpa: [u8; 4] = arr(data, 38);
        if !self.lenient && (!self.hosts.contains(&spa) || !self.hosts.contains(&tpa)) {
            return Err(DropReason::UnrelatedHost);
        }
        Ok(Plan {
            edits: vec![
                Field::Mac(0),
                Field::Mac(6),
                Field::Mac(22),
                Field::Ipv4(28),
                Field::Mac(32),
                Field::Ipv4(38),
            ],
            ip: None,
            text: None,
            transport: None,
            foreign_mdns: false,
            host_names: Vec::new(),
        })
    }

    fn plan_ipv4(&self, data: &[u8]) -> Result<Plan, DropReason> {
        let ip = &data[ETH_LEN..];
        if ip.len() < 20 {
            return Err(DropReason::Unparsed);
        }
        let hdr_len = usize::from(ip[0] & 0x0f) * 4;
        if ip[0] >> 4 != 4 || hdr_len < 20 || ip.len() < hdr_len {
            return Err(DropReason::Unparsed);
        }
        let total_len = usize::from(be16(ip, 2));
        if total_len < hdr_len || total_len > ip.len() {
            return Err(DropReason::Unparsed);
        }
        let frag = be16(ip, 6);
        if frag & 0x2000 != 0 || frag & 0x1fff != 0 {
            return Err(DropReason::Fragment);
        }
        let proto = ip[9];
        if proto == IP_PROTO_ICMP {
            return Err(DropReason::Icmp);
        }
        let src: [u8; 4] = arr(ip, 12);
        let dst: [u8; 4] = arr(ip, 16);
        let seg = &ip[hdr_len..total_len];
        let seg_base = ETH_LEN + hdr_len;
        let mut ports: Option<(u16, u16)> = None;
        let mut transport: Option<Transport> = None;
        match proto {
            IP_PROTO_UDP => {
                if seg.len() < 8 || usize::from(be16(seg, 4)) != seg.len() {
                    return Err(DropReason::Unparsed);
                }
                let (s, d) = (be16(seg, 0), be16(seg, 2));
                ports = Some((s, d));
                transport = Some(Transport {
                    tcp: false,
                    sport: s,
                    dport: d,
                    src,
                    dst,
                    seq: 0,
                    payload: seg_base + 8..ETH_LEN + total_len,
                });
            }
            IP_PROTO_TCP => {
                if seg.len() < 20 {
                    return Err(DropReason::Unparsed);
                }
                let data_offset = usize::from(seg[12] >> 4) * 4;
                if data_offset < 20 || data_offset > seg.len() {
                    return Err(DropReason::Unparsed);
                }
                let (s, d) = (be16(seg, 0), be16(seg, 2));
                ports = Some((s, d));
                transport = Some(Transport {
                    tcp: true,
                    sport: s,
                    dport: d,
                    src,
                    dst,
                    seq: u32::from_be_bytes(arr(seg, 4)),
                    payload: seg_base + data_offset..ETH_LEN + total_len,
                });
            }
            _ => {}
        }
        if !self.lenient {
            if let (IP_PROTO_UDP, Some((s, d))) = (proto, ports) {
                if s == SSDP_PORT || d == SSDP_PORT {
                    return Err(DropReason::Ssdp);
                }
            }
            // Host rule.
            let dst_ok = self.hosts.contains(&dst) || is_multicast_v4(dst) || is_broadcast_v4(dst);
            if !self.hosts.contains(&src) || !dst_ok {
                return Err(DropReason::UnrelatedHost);
            }
            // Protocol allowlist.
            match (proto, ports) {
                (IP_PROTO_UDP, Some((s, d))) => {
                    if !self.udp_keep.contains(&s) && !self.udp_keep.contains(&d) {
                        return Err(DropReason::PortNotAllowed);
                    }
                }
                (IP_PROTO_TCP, Some((s, d))) => {
                    if !self.tcp_keep.contains(&s) && !self.tcp_keep.contains(&d) {
                        return Err(DropReason::PortNotAllowed);
                    }
                }
                (IP_PROTO_IGMP, _) => {}
                _ => return Err(DropReason::PortNotAllowed),
            }
        }
        let mut edits = vec![
            Field::Mac(0),
            Field::Mac(6),
            Field::Ipv4(ETH_LEN + 12),
            Field::Ipv4(ETH_LEN + 16),
        ];
        // Payload-level identifiers, only in the protocols that carry them. RTP, SPTP and
        // IGMP payloads are never scanned.
        let mut text: Option<TextPlan> = None;
        let mut foreign_mdns = false;
        let mut host_names = Vec::new();
        if let (IP_PROTO_UDP, Some((s, d)), Some(t)) = (proto, ports, &transport) {
            let base = t.payload.start;
            let payload = &data[t.payload.clone()];
            let mut txt = Vec::new();
            if PTP_PORTS.contains(&s) || PTP_PORTS.contains(&d) {
                match plan_ptp(payload, base, &mut edits) {
                    Err(_) if self.lenient => {}
                    other => other?,
                }
            }
            if s == MDNS_PORT || d == MDNS_PORT {
                let mdns = self.plan_mdns(payload, base, &mut edits)?;
                txt = mdns.txt;
                foreign_mdns = mdns.foreign;
                host_names = mdns.hosts;
            }
            if self.udp_is_text(s, d) && !payload.is_empty() {
                // RTP audio on any port is binary after its header and extension words.
                let audio_from = (s != MDNS_PORT && d != MDNS_PORT)
                    .then(|| rtp_bede_header_len(payload))
                    .flatten();
                text = Some(TextPlan {
                    range: t.payload.start..audio_from.map_or(t.payload.end, |n| base + n),
                    txt,
                });
            }
        }
        if let Some(t) = transport.as_ref().filter(|t| t.tcp) {
            if !t.payload.is_empty() {
                text = Some(TextPlan {
                    range: t.payload.clone(),
                    txt: Vec::new(),
                });
            }
        }
        Ok(Plan {
            edits,
            ip: Some(IpInfo {
                hdr_len,
                total_len,
                proto,
            }),
            text,
            transport,
            foreign_mdns,
            host_names,
        })
    }

    /// Locate the A and AAAA record data of an mDNS message, return its TXT record data
    /// (relative to the payload) and whether it names a foreign service instance. Reverse-DNS
    /// names and foreign instances drop the frame. An audit (`lenient`) never drops: a message
    /// it cannot walk is still searched as text.
    fn plan_mdns(
        &self,
        payload: &[u8],
        base: usize,
        edits: &mut Vec<Field>,
    ) -> Result<MdnsPlan, DropReason> {
        let walk = match walk_dns(payload) {
            Ok(w) => w,
            Err(_) if self.lenient => return Ok(MdnsPlan::default()),
            Err(_) => return Err(DropReason::Unparsed),
        };
        if walk.reverse && !self.lenient {
            return Err(DropReason::ReverseDns);
        }
        let foreign = walk.instances.iter().any(|i| self.is_foreign_instance(i));
        if foreign && !self.lenient {
            return Err(DropReason::ForeignMdns);
        }
        edits.extend(walk.a_data.iter().map(|o| Field::Ipv4(base + o)));
        edits.extend(walk.aaaa_data.iter().map(|o| Field::V6(base + o)));
        Ok(MdnsPlan {
            txt: walk.txt,
            foreign,
            hosts: walk.hosts,
        })
    }

    /// Whether a service instance belongs to a device that is not B&O: any instance outside
    /// the Mozart services whose name is neither `<family>-<model>-...` of a B&O product
    /// nor the Cast-zone UUID of a kept speaker. An audit cannot tell which UUID is whose
    /// (the anonymizer has turned every UUID into a placeholder), so it leaves UUID-named
    /// instances to the `token` check.
    fn is_foreign_instance(&self, instance: &Instance) -> bool {
        if MOZART_SERVICES.contains(&instance.service.as_str()) || is_bo_prefixed(&instance.label) {
            return false;
        }
        match uuid_key(&instance.label) {
            Some(key) => !self.lenient && !self.own_uuids.contains(&key),
            None => true,
        }
    }

    /// The UDP payload of an mDNS frame sent by a selected host (best effort, never
    /// panics): the only frames whose instance names say whose a UUID is.
    fn own_mdns_payload<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        if data.len() < ETH_LEN + 28 || be16(data, 12) != ETHERTYPE_IPV4 {
            return None;
        }
        let ip = &data[ETH_LEN..];
        let hdr_len = usize::from(ip[0] & 0x0f) * 4;
        let total_len = usize::from(be16(ip, 2));
        if ip[0] >> 4 != 4
            || ip[9] != IP_PROTO_UDP
            || hdr_len < 20
            || total_len < hdr_len + 8
            || total_len > ip.len()
            || !self.hosts.contains(&arr(ip, 12))
        {
            return None;
        }
        let seg = &ip[hdr_len..total_len];
        (be16(seg, 0) == MDNS_PORT || be16(seg, 2) == MDNS_PORT).then(|| &seg[8..])
    }

    /// Pass A2 (after the hosts are known): learn the UUIDs of the kept speakers from the
    /// names of their B&O instances, so their own Cast-zone announcements are kept.
    fn learn_owned(&mut self, data: &[u8]) {
        let Some(payload) = self.own_mdns_payload(data) else {
            return;
        };
        let Ok(walk) = walk_dns(payload) else {
            return;
        };
        for instance in walk.instances.iter().filter(|i| is_bo_prefixed(&i.label)) {
            if let Some(key) = uuid_suffix(&instance.label) {
                self.own_uuids.insert(key);
            }
        }
    }

    /// Pass B: record every identifier of a kept frame.
    fn scan(&mut self, data: &[u8], caplen: u32, len: u32) -> Result<(), DropReason> {
        let plan = self.plan_frame(data, caplen, len)?;
        for edit in &plan.edits {
            match *edit {
                Field::Mac(o) => {
                    let m: [u8; 6] = arr(data, o);
                    if !mac_is_special(m) {
                        self.seen.identities.entry(eui_of_mac(m)).or_default().mac = true;
                    }
                }
                Field::Ipv4(o) => {
                    let a: [u8; 4] = arr(data, o);
                    if !ipv4_is_special(a) {
                        self.seen.ipv4.insert(a);
                    }
                }
                Field::ClockId(o) => {
                    let id: [u8; 8] = arr(data, o);
                    if !clock_is_special(id) {
                        self.seen.identities.entry(id).or_default().clock = true;
                    }
                }
                Field::V6(o) => self.collect_v6(arr(data, o)),
            }
        }
        if let Some(t) = &plan.text {
            self.learn_text(&data[t.range.clone()], &t.txt);
        }
        for host in &plan.host_names {
            self.learn_host_name(host);
        }
        Ok(())
    }

    /// Learn the host label of a `<host>.local` name that a kept frame of a selected host
    /// publishes: the machine's own hostname, which names the machine as much as a friendly
    /// name does. B&O-prefixed labels (a speaker's own host name, whose serial is a text
    /// identifier already) and UUID labels (tokens) are not names, and neither is a label
    /// that is already a placeholder.
    fn learn_host_name(&mut self, label: &str) {
        let bytes = label.as_bytes();
        if is_bo_prefixed(label)
            || uuid_key(label).is_some()
            || label.starts_with('_')
            || name_is_placeholder(&bytes_with_capital(bytes))
        {
            return;
        }
        let seen = &mut self.seen.text;
        if bytes.len() >= 4 {
            seen.names
                .entry(bytes.to_ascii_lowercase())
                .or_insert_with(|| bytes.to_vec());
        } else {
            seen.short_names.insert(bytes.to_ascii_lowercase());
        }
    }

    /// Pass B for text: learn every text identifier of a payload.
    fn learn_text(&mut self, payload: &[u8], txt: &[Range<usize>]) {
        for hit in text::find_hits(payload, txt) {
            let bytes = &payload[hit.start..hit.end];
            let as_string = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            let model = hit.model.map(|m| as_string(&m));
            let seen = &mut self.seen.text;
            match hit.kind {
                // The synthetic bridge identity (model 9999) is not a device identifier.
                Kind::Jid if bytes[..4] != *b"9999" => {
                    seen.items.insert(as_string(&bytes[5..12]));
                    seen.jids.insert(as_string(bytes));
                    seen.note_serial(as_string(&bytes[13..21]), model);
                }
                Kind::Serial(_) if bytes.len() == 8 && bytes.iter().all(u8::is_ascii_digit) => {
                    seen.note_serial(as_string(bytes), model);
                }
                Kind::Item if bytes.len() == 7 && bytes.iter().all(u8::is_ascii_digit) => {
                    seen.items.insert(as_string(bytes));
                }
                Kind::Mac => {
                    if let Some(m) = text::parse_mac(bytes) {
                        if !mac_is_special(m) {
                            self.seen.identities.entry(eui_of_mac(m)).or_default().text = true;
                        }
                    }
                }
                Kind::Ipv4 => {
                    if let Some(a) = text::parse_ipv4(bytes) {
                        seen.ipv4.insert(a);
                    }
                }
                Kind::Token => {
                    seen.tokens.insert((
                        bytes.len() - dash_count(bytes),
                        text::normalize_token(bytes),
                    ));
                    seen.token_forms.insert(as_string(bytes));
                }
                Kind::Timestamp => {
                    seen.timestamps.insert(as_string(bytes));
                }
                // A placeholder from an earlier run stays as it is.
                Kind::Name if name_is_placeholder(bytes) => {}
                Kind::Name if bytes.len() >= 4 => {
                    seen.names
                        .entry(bytes.to_ascii_lowercase())
                        .or_insert_with(|| bytes.to_vec());
                }
                Kind::Name => {
                    seen.short_names.insert(bytes.to_ascii_lowercase());
                }
                _ => {}
            }
        }
    }

    fn collect_v6(&mut self, a: [u8; 16]) {
        if v6_is_special(a) {
            return;
        }
        self.seen.v6.insert(a);
        let prefix: [u8; 8] = arr(&a, 0);
        let iid: [u8; 8] = arr(&a, 8);
        if prefix != LINK_LOCAL_PREFIX {
            self.seen.prefixes.insert(prefix);
        }
        if iid == [0; 8] {
            return;
        }
        match mac_of_modified_eui64(iid) {
            // The interface ID is derived from a hardware address: that address is an
            // identity of its own.
            Some(mac) => {
                self.seen.identities.entry(eui_of_mac(mac)).or_default();
            }
            None => {
                self.seen.iids.insert(iid);
            }
        }
    }

    /// Turn the collected identifiers into placeholder tables.
    fn build_tables(&mut self) -> Result<()> {
        // Identities: ascending order, numbered within their family, so the order of any
        // two originals equals the order of their placeholders.
        let mut counters = [0u32; 3];
        let mut identities = BTreeMap::new();
        for id in self.seen.identities.keys() {
            let fam = family(id);
            counters[fam] += 1;
            let limit = if fam == 1 { 255 } else { 65_535 };
            if counters[fam] > limit {
                bail!(
                    "more than {limit} distinct identifiers in one placeholder family; \
                     the capture is not a single Beolink session"
                );
            }
            identities.insert(*id, placeholder_eui(fam, counters[fam]));
        }
        // IPv4: smallest unused N whose placeholder has the original's text length. Header
        // and record addresses are joined by the private addresses seen as text; a
        // placeholder is never equal to an original, so the audit cannot mistake one for the
        // other.
        let mut addrs = self.seen.ipv4.clone();
        addrs.extend(
            self.seen
                .text
                .ipv4
                .iter()
                .copied()
                .filter(|a| is_private_v4(*a) && !ipv4_is_special(*a)),
        );
        let mut used: BTreeSet<[u8; 4]> = addrs.clone();
        let mut ipv4 = BTreeMap::new();
        for &addr in &addrs {
            let text_len = Ipv4Addr::from(addr).to_string().len();
            let prefix = ipv4_family(text_len)
                .with_context(|| format!("no IPv4 placeholder of text length {text_len}"))?;
            let found = (1u8..=255)
                .map(|n| [prefix[0], prefix[1], prefix[2], n])
                .find(|cand| {
                    !used.contains(cand) && Ipv4Addr::from(*cand).to_string().len() == text_len
                })
                .with_context(|| {
                    format!(
                        "no unused IPv4 placeholder of text length {text_len} for {}",
                        Ipv4Addr::from(addr)
                    )
                })?;
            used.insert(found);
            same_length(
                &Ipv4Addr::from(addr).to_string(),
                &Ipv4Addr::from(found).to_string(),
            )?;
            ipv4.insert(addr, found);
        }
        // IPv6: /64 prefixes (except link-local) become 2001:db8:0:N::/64, interface IDs that
        // are not a modified EUI-64 become ::k, both in ascending order.
        let mut prefixes = BTreeMap::new();
        for (i, p) in self.seen.prefixes.iter().enumerate() {
            let n = u16::try_from(i + 1).context("too many distinct IPv6 prefixes")?;
            prefixes.insert(*p, [0x20, 0x01, 0x0d, 0xb8, 0, 0, (n >> 8) as u8, n as u8]);
        }
        let mut iids = BTreeMap::new();
        for (i, x) in self.seen.iids.iter().enumerate() {
            iids.insert(*x, (i as u64 + 1).to_be_bytes());
        }
        self.tables = Tables {
            identities,
            ipv4,
            prefixes,
            iids,
            v6: BTreeMap::new(),
            text: TextTables::default(),
        };
        let mut v6 = BTreeMap::new();
        for a in &self.seen.v6 {
            let ph = self
                .map_v6(*a)
                .context("IPv6 address without a placeholder")?;
            v6.insert(*a, ph);
        }
        self.tables.v6 = v6;
        self.build_text_tables()
    }

    /// Placeholders for the text identifiers: serials (injective, model-specific for the first
    /// device of a model), tokens (zeros ending in a counter) and friendly names.
    fn build_text_tables(&mut self) -> Result<()> {
        let t = &self.seen.text;
        // Serials with a known model first, each group in ascending order: the first 6476
        // takes 12345678, the first 2738 takes 87654321, everything else the next unused
        // 00000001, 00000002, ... that is not an original itself.
        let mut order: Vec<(&String, Option<&String>)> = Vec::new();
        order.extend(
            t.serials
                .iter()
                .filter_map(|(s, m)| m.as_ref().map(|m| (s, Some(m)))),
        );
        order.extend(
            t.serials
                .iter()
                .filter(|(_, m)| m.is_none())
                .map(|(s, _)| (s, None)),
        );
        let (mut level_taken, mut emerge_taken, mut counter) = (false, false, 0u32);
        let mut serials = BTreeMap::new();
        for (serial, model) in order {
            let ph = match model.map(String::as_str) {
                Some("6476") if !level_taken => {
                    level_taken = true;
                    "12345678".to_string()
                }
                Some("2738") if !emerge_taken => {
                    emerge_taken = true;
                    "87654321".to_string()
                }
                _ => loop {
                    counter += 1;
                    if counter > 99_999_999 {
                        bail!("no unused serial placeholder left");
                    }
                    let cand = format!("{counter:08}");
                    if !t.serials.contains_key(&cand) {
                        break cand;
                    }
                },
            };
            same_length(serial, &ph)?;
            serials.insert(serial.clone(), ph);
        }
        let mut tokens = BTreeMap::new();
        for (i, (len, norm)) in t.tokens.iter().enumerate() {
            let digits = (i + 1).to_string();
            if digits.len() > *len {
                bail!(
                    "no token placeholder of {len} characters for counter {}",
                    i + 1
                );
            }
            let ph = format!("{}{digits}", "0".repeat(len - digits.len()));
            same_length(norm, &ph)?;
            tokens.insert(norm.clone(), ph);
        }
        let mut names = BTreeMap::new();
        for (i, (lower, original)) in t.names.iter().enumerate() {
            let letter = match i {
                0..=25 => b'A' + i as u8,
                26..=51 => b'a' + (i - 26) as u8,
                _ => bail!(
                    "more than 52 distinct friendly names; the capture is not one Beolink session"
                ),
            };
            let mut ph = b"Spk".to_vec();
            ph.push(letter);
            ph.resize(original.len(), b'x');
            if ph.len() != original.len() {
                bail!("no friendly-name placeholder of {} bytes", original.len());
            }
            names.insert(lower.clone(), ph);
        }
        if !t.short_names.is_empty() {
            self.warnings.push(format!(
                "{} friendly name(s) shorter than 4 characters were not rewritten; \
                 search the output for them before sharing",
                t.short_names.len()
            ));
        }
        self.tables.text = TextTables {
            serials,
            tokens,
            names,
        };
        Ok(())
    }

    fn map_clock(&self, id: [u8; 8]) -> Option<[u8; 8]> {
        if clock_is_special(id) {
            return Some(id);
        }
        self.tables.identities.get(&id).copied()
    }

    fn map_v6(&self, a: [u8; 16]) -> Option<[u8; 16]> {
        if v6_is_special(a) {
            return Some(a);
        }
        let prefix: [u8; 8] = arr(&a, 0);
        let iid: [u8; 8] = arr(&a, 8);
        let new_prefix = if prefix == LINK_LOCAL_PREFIX {
            prefix
        } else {
            *self.tables.prefixes.get(&prefix)?
        };
        let new_iid = if iid == [0; 8] {
            iid
        } else if let Some(mac) = mac_of_modified_eui64(iid) {
            let ph = mac_of_eui(*self.tables.identities.get(&eui_of_mac(mac))?);
            modified_eui64_of_mac(ph)
        } else {
            *self.tables.iids.get(&iid)?
        };
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&new_prefix);
        out[8..].copy_from_slice(&new_iid);
        Some(out)
    }

    fn map_mac(&self, m: [u8; 6]) -> Option<[u8; 6]> {
        if mac_is_special(m) {
            return Some(m);
        }
        self.tables
            .identities
            .get(&eui_of_mac(m))
            .map(|e| mac_of_eui(*e))
    }

    fn map_ipv4(&self, a: [u8; 4]) -> Option<[u8; 4]> {
        if ipv4_is_special(a) {
            return Some(a);
        }
        self.tables.ipv4.get(&a).copied()
    }

    /// Pass C: produce the rewritten frame, or the reason it is dropped.
    fn rewrite(&self, data: &[u8], caplen: u32, len: u32) -> Result<Vec<u8>, DropReason> {
        let plan = self.plan_frame(data, caplen, len)?;
        let mut out = data.to_vec();
        for edit in &plan.edits {
            match *edit {
                Field::Mac(o) => {
                    let m = self.map_mac(arr(data, o)).ok_or(DropReason::Unparsed)?;
                    out[o..o + 6].copy_from_slice(&m);
                }
                Field::Ipv4(o) => {
                    let a = self.map_ipv4(arr(data, o)).ok_or(DropReason::Unparsed)?;
                    out[o..o + 4].copy_from_slice(&a);
                }
                Field::ClockId(o) => {
                    let id = self.map_clock(arr(data, o)).ok_or(DropReason::Unparsed)?;
                    out[o..o + 8].copy_from_slice(&id);
                }
                Field::V6(o) => {
                    let a = self.map_v6(arr(data, o)).ok_or(DropReason::Unparsed)?;
                    out[o..o + 16].copy_from_slice(&a);
                }
            }
        }
        if let Some(t) = &plan.text {
            for edit in self.text_edits(&data[t.range.clone()], &t.txt) {
                if edit.bytes.len() != edit.end - edit.start {
                    return Err(DropReason::Unparsed);
                }
                let at = t.range.start + edit.start;
                out[at..at + edit.bytes.len()].copy_from_slice(&edit.bytes);
            }
        }
        if let Some(ip) = plan.ip {
            fix_checksums(&mut out, data, ip);
        }
        Ok(out)
    }

    /// Pass C for text: the in-place replacements of one payload, relative to its start.
    ///
    /// Structured identifiers (hardware addresses, IPv4 text, tokens, timestamps) come first;
    /// then every occurrence of a learned serial, item number and friendly name. An edit that
    /// overlaps an earlier one is skipped.
    fn text_edits(&self, p: &[u8], txt: &[Range<usize>]) -> Vec<TextEdit> {
        let mut edits: Vec<TextEdit> = Vec::new();
        let mut push = |start: usize, end: usize, bytes: Vec<u8>| {
            if !edits.iter().any(|e| start < e.end && e.start < end) {
                edits.push(TextEdit { start, end, bytes });
            }
        };
        for hit in text::find_hits(p, txt) {
            let b = &p[hit.start..hit.end];
            match hit.kind {
                Kind::Mac => {
                    let ph = text::parse_mac(b).and_then(|m| self.map_mac(m));
                    if let Some(ph) = ph {
                        let upper = b.iter().any(u8::is_ascii_uppercase);
                        push(
                            hit.start,
                            hit.end,
                            octets_text(&ph, char::from(b[2]), upper).into_bytes(),
                        );
                    }
                }
                Kind::Ipv4 => {
                    let ph = text::parse_ipv4(b).and_then(|a| self.tables.ipv4.get(&a));
                    if let Some(ph) = ph {
                        push(
                            hit.start,
                            hit.end,
                            Ipv4Addr::from(*ph).to_string().into_bytes(),
                        );
                    }
                }
                Kind::Token => {
                    let ph = self.tables.text.tokens.get(&text::normalize_token(b));
                    if let Some(ph) = ph {
                        let mut digits = ph.bytes();
                        let bytes = b
                            .iter()
                            .map(|c| {
                                if *c == b'-' {
                                    *c
                                } else {
                                    digits.next().unwrap_or(*c)
                                }
                            })
                            .collect();
                        push(hit.start, hit.end, bytes);
                    }
                }
                Kind::Timestamp => push(hit.start, hit.end, timestamp_placeholder(b)),
                // A name found by its structure (a TXT `fn=`, `pn=` or `name=` value, an XMPP
                // `name=` attribute, a `friendlyName` element) is replaced at its own range.
                // The word sweep below cannot be the only way: the byte after a TXT value is
                // the length byte of the next string, which can be a letter or a digit.
                Kind::Name => {
                    if let Some(ph) = self.tables.text.names.get(&b.to_ascii_lowercase()) {
                        push(hit.start, hit.end, ph.clone());
                    }
                }
                _ => {}
            }
        }
        let text_tables = &self.tables.text;
        for (serial, ph) in &text_tables.serials {
            for at in text::find_digit_runs(p, serial.as_bytes()) {
                push(at, at + serial.len(), ph.clone().into_bytes());
            }
        }
        for item in &self.seen.text.items {
            for at in text::find_digit_runs(p, item.as_bytes()) {
                push(at, at + item.len(), ITEM_PLACEHOLDER.to_vec());
            }
        }
        // Longer names first, so a name inside a longer one does not split it.
        let mut names: Vec<(&Vec<u8>, &Vec<u8>)> = text_tables.names.iter().collect();
        names.sort_by_key(|(lower, _)| std::cmp::Reverse(lower.len()));
        for (lower, ph) in names {
            for at in text::find_words(p, lower) {
                push(at, at + lower.len(), ph.clone());
            }
        }
        edits
    }
}

/// One in-place replacement inside a payload.
#[derive(Debug)]
struct TextEdit {
    start: usize,
    end: usize,
    bytes: Vec<u8>,
}

/// A 20-byte provisioning timestamp becomes a fixed one; any other length has every digit
/// set to zero.
fn timestamp_placeholder(original: &[u8]) -> Vec<u8> {
    if original.len() == 20 {
        return b"2000-01-01T00:00:00Z".to_vec();
    }
    original
        .iter()
        .map(|c| if c.is_ascii_digit() { b'0' } else { *c })
        .collect()
}

/// Recompute the IPv4 header checksum and, where present, the UDP or TCP checksum.
fn fix_checksums(out: &mut [u8], original: &[u8], ip: IpInfo) {
    let start = ETH_LEN;
    let hdr_end = start + ip.hdr_len;
    let end = start + ip.total_len;
    out[start + 10] = 0;
    out[start + 11] = 0;
    let c = ipv4_header_checksum(&out[start..hdr_end]);
    out[start + 10..start + 12].copy_from_slice(&c.to_be_bytes());
    let src: [u8; 4] = arr(out, start + 12);
    let dst: [u8; 4] = arr(out, start + 16);
    let (field, zero_stays) = match ip.proto {
        IP_PROTO_UDP => (hdr_end + 6, true),
        IP_PROTO_TCP => (hdr_end + 16, false),
        _ => return,
    };
    if zero_stays && original[field] == 0 && original[field + 1] == 0 {
        return;
    }
    out[field] = 0;
    out[field + 1] = 0;
    let mut c = l4_checksum(src, dst, ip.proto, &out[hdr_end..end]);
    if ip.proto == IP_PROTO_UDP && c == 0 {
        c = 0xffff;
    }
    out[field..field + 2].copy_from_slice(&c.to_be_bytes());
}

// ── Text forms for the mapping file ───────────────────────────────────────────

fn octets_text(bytes: &[u8], sep: char, upper: bool) -> String {
    let mut s = String::new();
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(sep);
        }
        if upper {
            s.push_str(&format!("{b:02X}"));
        } else {
            s.push_str(&format!("{b:02x}"));
        }
    }
    s
}

fn all_octet_forms(bytes: &[u8]) -> Vec<String> {
    let mut v = Vec::new();
    for sep in [':', '-'] {
        for upper in [false, true] {
            v.push(octets_text(bytes, sep, upper));
        }
    }
    v
}

/// Text forms of an IPv6 address: compressed, zero-padded and unpadded groups, both cases.
fn v6_forms(a: [u8; 16]) -> Vec<String> {
    let seg = Ipv6Addr::from(a).segments();
    let join = |f: &dyn Fn(u16) -> String| seg.iter().map(|g| f(*g)).collect::<Vec<_>>().join(":");
    let lower = [
        Ipv6Addr::from(a).to_string(),
        join(&|g| format!("{g:04x}")),
        join(&|g| format!("{g:x}")),
    ];
    let mut v: Vec<String> = lower.iter().map(|s| s.to_uppercase()).collect();
    v.extend(lower);
    v
}

fn add(
    replacements: &mut Vec<Replacement>,
    originals: &mut BTreeSet<String>,
    class: &str,
    original: &str,
    placeholder: &str,
) {
    replacements.push(Replacement {
        class: class.into(),
        original: original.into(),
        placeholder: placeholder.into(),
    });
    originals.insert(original.to_string());
}

/// A dotted name as it is written in a DNS message: every label behind its length byte.
fn dns_label_form(dotted: &str) -> String {
    dotted
        .split('.')
        .flat_map(|l| std::iter::once(char::from(l.len() as u8)).chain(l.chars()))
        .collect()
}

fn build_mapping(an: &Anonymizer, opts: &AnonymizeOptions, report: &AnonymizeReport) -> Mapping {
    let mut replacements = Vec::new();
    let mut originals: BTreeSet<String> = BTreeSet::new();
    for (id, ph) in &an.tables.identities {
        let kinds = an.seen.identities.get(id).copied().unwrap_or_default();
        if kinds.clock {
            replacements.push(Replacement {
                class: "eui64".into(),
                original: octets_text(id, ':', false),
                placeholder: octets_text(ph, ':', false),
            });
            originals.extend(all_octet_forms(id));
        }
        for (wanted, class) in [(kinds.mac, "mac"), (kinds.text, "mac_text")] {
            if !wanted {
                continue;
            }
            let (o, p) = (mac_of_eui(*id), mac_of_eui(*ph));
            replacements.push(Replacement {
                class: class.into(),
                original: octets_text(&o, ':', false),
                placeholder: octets_text(&p, ':', false),
            });
            originals.extend(all_octet_forms(&o));
        }
    }
    for (a, p) in &an.tables.ipv4 {
        let (o, p) = (
            Ipv4Addr::from(*a).to_string(),
            Ipv4Addr::from(*p).to_string(),
        );
        originals.insert(dns_label_form(&o));
        originals.insert(o.clone());
        if an.seen.text.ipv4.contains(a) {
            replacements.push(Replacement {
                class: "ipv4_text".into(),
                original: o.clone(),
                placeholder: p.clone(),
            });
        }
        if an.seen.ipv4.contains(a) {
            replacements.push(Replacement {
                class: "ipv4".into(),
                original: o,
                placeholder: p,
            });
        }
    }
    let (t, tt) = (&an.seen.text, &an.tables.text);
    for jid in &t.jids {
        let parts: Vec<&str> = jid.split('.').collect();
        if let (Some(model), Some(serial)) = (parts.first(), parts.get(2)) {
            if let Some(ph) = tt.serials.get(*serial) {
                add(
                    &mut replacements,
                    &mut originals,
                    "jid",
                    jid,
                    &format!("{model}.0000001.{ph}"),
                );
                originals.insert(dns_label_form(jid));
            }
        }
    }
    for item in &t.items {
        add(
            &mut replacements,
            &mut originals,
            "item",
            item,
            std::str::from_utf8(ITEM_PLACEHOLDER).unwrap_or_default(),
        );
    }
    for (serial, ph) in &tt.serials {
        add(&mut replacements, &mut originals, "serial", serial, ph);
    }
    for (_, norm) in &t.tokens {
        if let Some(ph) = tt.tokens.get(norm) {
            add(&mut replacements, &mut originals, "token", norm, ph);
        }
    }
    originals.extend(t.token_forms.iter().cloned());
    for (lower, original) in &t.names {
        if let Some(ph) = tt.names.get(lower) {
            add(
                &mut replacements,
                &mut originals,
                "name",
                &String::from_utf8_lossy(original),
                &String::from_utf8_lossy(ph),
            );
        }
    }
    for ts in &t.timestamps {
        let ph = String::from_utf8_lossy(&timestamp_placeholder(ts.as_bytes())).into_owned();
        add(&mut replacements, &mut originals, "timestamp", ts, &ph);
    }
    for (a, p) in &an.tables.v6 {
        let (o, p) = (Ipv6Addr::from(*a), Ipv6Addr::from(*p));
        originals.extend(v6_forms(*a));
        replacements.push(Replacement {
            class: "ipv6".into(),
            original: o.to_string(),
            placeholder: p.to_string(),
        });
    }
    Mapping {
        version: 1,
        hosts: an
            .hosts
            .iter()
            .map(|h| Ipv4Addr::from(*h).to_string())
            .collect(),
        keep_ports: opts.keep_ports.clone(),
        replacements,
        originals: originals.into_iter().collect(),
        frames: FrameCounts {
            input: report.frames_in,
            output: report.frames_out,
        },
        dropped: report.dropped.clone(),
    }
}

fn write_private(path: &Path, text: &str) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // The mapping lists every original identifier: owner-only.
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("Failed to create {:?}", path))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // `mode` above applies only to a file this call creates; tighten an existing one too.
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("Failed to restrict {:?} to its owner", path))?;
    }
    f.write_all(text.as_bytes())
        .with_context(|| format!("Failed to write {:?}", path))
}

// ── File driver ───────────────────────────────────────────────────────────────

fn validate_options(opts: &AnonymizeOptions) -> Result<()> {
    if opts.keep_ports.contains(&SSDP_PORT) {
        bail!(
            "--keep-port {SSDP_PORT} is refused: SSDP (port {SSDP_PORT}) announcements carry \
             device serial numbers inside their UUIDs and are always dropped"
        );
    }
    Ok(())
}

fn open_ethernet(path: &Path) -> Result<Capture<Offline>> {
    let cap = Capture::from_file(path)
        .map_err(|e| anyhow::anyhow!("Failed to open {:?}: {}", path, e))?;
    if cap.get_datalink() != Linktype::ETHERNET {
        bail!(
            "{:?}: link type {} is not Ethernet; only Ethernet captures are supported",
            path,
            cap.get_datalink().0
        );
    }
    Ok(cap)
}

/// Run `f` for every packet of a capture; a read error other than end of file is fatal.
fn for_each_packet(path: &Path, mut f: impl FnMut(&Packet<'_>) -> Result<()>) -> Result<()> {
    let mut cap = open_ethernet(path)?;
    loop {
        match cap.next_packet() {
            Ok(p) => f(&p)?,
            Err(pcap::Error::NoMorePackets) => return Ok(()),
            Err(e) => bail!("Failed to read {:?}: {}", path, e),
        }
    }
}

/// The path with symlinks and `..` resolved. A file that does not exist yet (the output is
/// created only after the input was analysed) is resolved through its parent directory, so
/// `out.pcap` and `./sub/../out.pcap` compare equal before either exists.
fn resolve_path(path: &Path) -> Option<PathBuf> {
    if let Ok(resolved) = std::fs::canonicalize(path) {
        return Some(resolved);
    }
    let name = path.file_name()?;
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    Some(std::fs::canonicalize(parent).ok()?.join(name))
}

fn same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (resolve_path(a), resolve_path(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Anonymize `input` into `output` and, if requested, write the private mapping file.
///
/// Options are validated before any file is opened. The output file is created only after
/// the whole input has been analysed.
pub fn anonymize_file(
    input: &Path,
    output: &Path,
    opts: &AnonymizeOptions,
) -> Result<AnonymizeReport> {
    validate_options(opts)?;
    if same_file(input, output) {
        bail!("OUTPUT must differ from INPUT ({:?})", input);
    }
    if let Some(report) = &opts.findings_report {
        let mut others = vec![(input, "INPUT"), (output, "OUTPUT")];
        if let Some(mapping) = &opts.mapping_path {
            others.push((mapping.as_path(), "--mapping"));
        }
        for (other, what) in others {
            if same_file(report, other) {
                bail!("--findings-report must differ from {what} ({:?})", report);
            }
        }
    }
    let mut an = Anonymizer::new(opts);

    // Pass A: hosts.
    if !an.explicit_hosts {
        for_each_packet(input, |p| {
            an.detect_host(p.data);
            Ok(())
        })?;
        if an.hosts.is_empty() {
            bail!(
                "no B&O hosts found in {:?} (no IPv4 frame sent from a 00:09:a7 hardware \
                 address); pass --host <IPV4>",
                input
            );
        }
    }

    // Pass A2: the UUIDs of the selected speakers (their own Cast zones are kept).
    for_each_packet(input, |p| {
        an.learn_owned(p.data);
        Ok(())
    })?;

    // Pass B: identifiers of kept frames.
    for_each_packet(input, |p| {
        // Dropped frames are counted in pass C.
        let _ = an.scan(p.data, p.header.caplen, p.header.len);
        Ok(())
    })?;
    an.build_tables()?;

    // Pass C: rewrite and write.
    let dead = Capture::dead(Linktype::ETHERNET)
        .map_err(|e| anyhow::anyhow!("Failed to prepare the output capture: {}", e))?;
    let mut save = dead
        .savefile(output)
        .map_err(|e| anyhow::anyhow!("Failed to create {:?}: {}", output, e))?;
    let mut report = AnonymizeReport::default();
    // Input frame number (1-based) of every output frame, in output order.
    let mut input_frame_of: Vec<u64> = Vec::new();
    for_each_packet(input, |p| {
        report.frames_in += 1;
        match an.rewrite(p.data, p.header.caplen, p.header.len) {
            Ok(bytes) => {
                let header: PacketHeader = *p.header;
                save.write(&Packet {
                    header: &header,
                    data: &bytes,
                });
                report.frames_out += 1;
                input_frame_of.push(report.frames_in);
            }
            Err(reason) => {
                *report
                    .dropped
                    .entry(reason.as_str().to_string())
                    .or_insert(0) += 1;
            }
        }
        Ok(())
    })?;
    save.flush()
        .map_err(|e| anyhow::anyhow!("Failed to flush {:?}: {}", output, e))?;
    drop(save);

    // Self-audit: the output must pass its own audit, with the mapping in memory. On any
    // finding the output is deleted and no mapping file is written.
    let mapping = build_mapping(&an, opts, &report);
    let findings = audit_file(output, Some(&mapping))?;
    if !findings.is_empty() {
        let _ = std::fs::remove_file(output);
    }
    // A failed report write must not hide the self-audit failure below: keep the error,
    // report it with the findings, and fail on it only when the audit was clean.
    let report_error = match &opts.findings_report {
        Some(path) => {
            let text = render_findings_report(input, &report, &findings, &input_frame_of);
            write_private(path, &text).err()
        }
        None => None,
    };
    if !findings.is_empty() {
        let hint = match (&opts.findings_report, &report_error) {
            (Some(p), None) => {
                format!(" The private findings report is at {p:?}; never publish it.")
            }
            (Some(p), Some(e)) => {
                format!(" The findings report {p:?} could not be written: {e:#}.")
            }
            (None, _) => String::new(),
        };
        bail!(
            "self-audit failed with {} finding(s); the output {:?} was deleted. Findings:\n{}\n\
             Check the capture for traffic this tool does not handle.{hint}",
            findings.len(),
            output,
            describe_findings(&findings)
        );
    }
    if let Some(e) = report_error {
        return Err(e);
    }
    if let Some(path) = &opts.mapping_path {
        write_private(path, &serde_json::to_string_pretty(&mapping)?)?;
    }
    report.warnings = an.warnings.clone();
    Ok(report)
}

// ── Audit ─────────────────────────────────────────────────────────────────────

/// An identifier that survived anonymization (or an identifier-shaped value that is not a
/// placeholder). A finding never carries the matched value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// 1-based frame number in the audited capture.
    pub frame: u64,
    /// `mac`, `eui64`, `ipv6`, `ipv4`, `jid`, `serial`, `item`, `name`, `token`, `timestamp`,
    /// `foreign_mdns`, `mapped_original` or `straddling`.
    pub class: &'static str,
    /// Byte offset of the match in the frame.
    pub offset: usize,
    /// For `straddling`: the TCP stream, as a 4-tuple of placeholder addresses.
    pub stream: Option<String>,
    /// The transport of the frame: `arp`, `ip` or `<udp|tcp> <sport>-><dport>`, plus `mdns`,
    /// `xmpp` or `rtp` when classified. Ports only, never an identifier.
    pub proto: String,
    /// The bytes that matched. Only the private findings report prints them.
    pub matched: Matched,
}

/// The bytes a finding matched. A finding is printed and formatted into error messages, and
/// those must never show a value, so `Debug` prints only the length; [`Matched::bytes`] is
/// the one way to read the value.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Matched(Vec<u8>);

impl Matched {
    /// The matched bytes. Real identifiers: only for the private findings report.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Matched {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "frame {}: {} at offset {}",
            self.frame, self.class, self.offset
        )?;
        if let Some(stream) = &self.stream {
            write!(f, " (stream {stream})")?;
        }
        Ok(())
    }
}

const ITEM_PLACEHOLDER: &[u8] = b"0000001";

/// Serial placeholders: `12345678` and `87654321` (the first device of model 6476 and 2738)
/// and `000000NN` (any other device).
fn serial_is_placeholder(s: &[u8]) -> bool {
    s == b"12345678"
        || s == b"87654321"
        || (s.len() == 8 && s[..6] == *b"000000" && s[6..].iter().all(u8::is_ascii_digit))
}

/// A B&O-OUI hardware address that is not `00:09:a7:00:00:xx`.
fn mac_is_leftover(m: [u8; 6]) -> bool {
    m[..3] == BO_OUI && !(m[3] == 0 && m[4] == 0)
}

/// A B&O-OUI clock identity that is not `00 09 a7 ff fe 00 00 xx`.
fn clock_is_leftover(id: [u8; 8]) -> bool {
    id[..3] == BO_OUI && !(id[3] == 0xff && id[4] == 0xfe && id[5] == 0 && id[6] == 0)
}

/// An AAAA address that is not a placeholder: its prefix is neither fe80::/64 nor inside
/// 2001:db8::/32, or its interface ID is the modified EUI-64 of a B&O hardware address other
/// than a placeholder one. Unspecified, loopback and multicast addresses are fine.
fn v6_is_leftover(a: [u8; 16]) -> bool {
    if v6_is_special(a) {
        return false;
    }
    let prefix: [u8; 8] = arr(&a, 0);
    let iid: [u8; 8] = arr(&a, 8);
    if prefix != LINK_LOCAL_PREFIX && a[..4] != [0x20, 0x01, 0x0d, 0xb8] {
        return true;
    }
    mac_of_modified_eui64(iid).is_some_and(mac_is_leftover)
}

/// Judge a text hit; `Some(class)` when it is not a placeholder.
fn classify_hit(hit: &Hit, bytes: &[u8]) -> Option<&'static str> {
    match hit.kind {
        Kind::Jid => {
            let ok = bytes[..4] == *b"9999"
                || (&bytes[5..12] == ITEM_PLACEHOLDER && serial_is_placeholder(&bytes[13..21]));
            (!ok).then_some("jid")
        }
        Kind::Serial(_) => (!serial_is_placeholder(bytes)).then_some("serial"),
        Kind::Item => (bytes != ITEM_PLACEHOLDER).then_some("item"),
        Kind::Mac => text::parse_mac(bytes)
            .is_some_and(mac_is_leftover)
            .then_some("mac"),
        Kind::Ipv4 => text::parse_ipv4(bytes)
            .is_some_and(|a| is_private_v4(a) && !ipv4_is_special(a) && !placeholder_ipv4(a))
            .then_some("ipv4"),
        Kind::Token => {
            let norm = text::normalize_token(bytes);
            let zeros = norm.len().saturating_sub(4);
            (!norm.bytes().take(zeros).all(|c| c == b'0')).then_some("token")
        }
        Kind::Timestamp => {
            let ok = bytes == b"2000-01-01T00:00:00Z"
                || bytes
                    .iter()
                    .filter(|c| c.is_ascii_digit())
                    .all(|c| *c == b'0');
            (!ok).then_some("timestamp")
        }
        Kind::Name => (bytes.len() >= 4 && !name_is_placeholder(bytes)).then_some("name"),
    }
}

/// A lower-cased label with its first letter capitalised, the form of a name placeholder
/// (`Spk`) as `name_is_placeholder` reads it: DNS labels are kept in lower case.
fn bytes_with_capital(label: &[u8]) -> Vec<u8> {
    let mut v = label.to_vec();
    if let Some(first) = v.first_mut() {
        *first = first.to_ascii_uppercase();
    }
    v
}

/// `Spk`, one letter, then `x` padding.
fn name_is_placeholder(b: &[u8]) -> bool {
    b.len() >= 4
        && b.starts_with(b"Spk")
        && b[3].is_ascii_alphabetic()
        && b[4..].iter().all(|c| *c == b'x')
}

fn parse_hex_bytes<const N: usize>(text: &str) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    let mut parts = text.split(':');
    for byte in out.iter_mut() {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// Binary identifiers of a mapping, by size.
#[derive(Debug, Default)]
struct BinSets {
    macs: BTreeSet<[u8; 6]>,
    euis: BTreeSet<[u8; 8]>,
    v4: BTreeSet<[u8; 4]>,
    v6: BTreeSet<[u8; 16]>,
}

impl BinSets {
    fn add(&mut self, class: &str, text: &str) -> Result<()> {
        let bad = || anyhow::anyhow!("invalid {class} value in the mapping file");
        match class {
            "mac" => {
                self.macs.insert(parse_hex_bytes(text).ok_or_else(bad)?);
            }
            "eui64" => {
                self.euis.insert(parse_hex_bytes(text).ok_or_else(bad)?);
            }
            "ipv4" => {
                let a: Ipv4Addr = text.parse().map_err(|_| bad())?;
                self.v4.insert(a.octets());
            }
            "ipv6" => {
                let a: Ipv6Addr = text.parse().map_err(|_| bad())?;
                self.v6.insert(a.octets());
            }
            _ => {}
        }
        Ok(())
    }
}

/// What the audit knows from the mapping: binary originals (placeholders excluded, so an
/// original that equals another device's placeholder is not a false alarm) and text originals.
#[derive(Debug, Default)]
struct AuditCtx {
    bin: BinSets,
    text: Vec<Vec<u8>>,
}

impl AuditCtx {
    fn from_mapping(m: &Mapping) -> Result<AuditCtx> {
        let mut originals = BinSets::default();
        let mut placeholders = BinSets::default();
        let mut placeholder_text: BTreeSet<Vec<u8>> = BTreeSet::new();
        for r in &m.replacements {
            originals.add(&r.class, &r.original)?;
            placeholders.add(&r.class, &r.placeholder)?;
            placeholder_text.insert(r.placeholder.to_ascii_lowercase().into_bytes());
        }
        for h in &m.hosts {
            originals.add("ipv4", h)?;
        }
        let bin = BinSets {
            macs: originals
                .macs
                .difference(&placeholders.macs)
                .copied()
                .collect(),
            euis: originals
                .euis
                .difference(&placeholders.euis)
                .copied()
                .collect(),
            v4: originals.v4.difference(&placeholders.v4).copied().collect(),
            v6: originals.v6.difference(&placeholders.v6).copied().collect(),
        };
        let text = m
            .originals
            .iter()
            .map(|o| o.to_ascii_lowercase().into_bytes())
            .filter(|o| o.len() >= 4 && !placeholder_text.contains(o))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        Ok(AuditCtx { bin, text })
    }
}

/// One TCP segment with payload.
#[derive(Debug)]
struct Seg {
    frame: u64,
    seq: u32,
    /// Offset of the payload in its frame.
    payload_off: usize,
    bytes: Vec<u8>,
}

/// Where a segment sits in a reassembled stream.
#[derive(Debug)]
struct SegSpan {
    frame: u64,
    payload_off: usize,
    /// Offset of the segment's first kept byte in the stream.
    stream_start: usize,
    /// Leading bytes of the segment that were already present (a partial retransmission).
    trim: usize,
    len: usize,
}

type StreamKey = ([u8; 4], u16, [u8; 4], u16);

/// Order the segments of one direction by sequence number, drop retransmitted bytes and join
/// the rest. A gap in the sequence numbers is bridged by one zero byte, so no identifier can
/// match across missing data.
fn reassemble(segs: &[Seg]) -> (Vec<u8>, Vec<SegSpan>) {
    let mut out = Vec::new();
    let mut spans = Vec::new();
    let Some(base) = segs.first().map(|s| s.seq) else {
        return (out, spans);
    };
    let mut order: Vec<&Seg> = segs.iter().collect();
    order.sort_by_key(|s| s.seq.wrapping_sub(base) as i32);
    let mut next: Option<i64> = None;
    for seg in order {
        let rel = i64::from(seg.seq.wrapping_sub(base) as i32);
        let end = rel + seg.bytes.len() as i64;
        let cursor = *next.get_or_insert(rel);
        if end <= cursor {
            continue;
        }
        if rel > cursor {
            out.push(0);
        }
        let trim = (cursor - rel).max(0) as usize;
        spans.push(SegSpan {
            frame: seg.frame,
            payload_off: seg.payload_off,
            stream_start: out.len(),
            trim,
            len: seg.bytes.len() - trim,
        });
        out.extend_from_slice(&seg.bytes[trim..]);
        next = Some(end);
    }
    (out, spans)
}

/// An address as it may be printed: a placeholder as is, any other one as `host<N>`.
fn placeholder_ipv4(a: [u8; 4]) -> bool {
    matches!(
        a,
        [10, 0, 0, _] | [192, 168, 1, _] | [192, 168, 10, _] | [192, 168, 100, _]
    )
}

fn stream_label(key: &StreamKey, hosts: &mut Vec<[u8; 4]>) -> String {
    let mut name = |a: [u8; 4]| {
        if placeholder_ipv4(a) {
            Ipv4Addr::from(a).to_string()
        } else {
            let idx = hosts.iter().position(|h| *h == a).unwrap_or_else(|| {
                hosts.push(a);
                hosts.len() - 1
            });
            format!("host{}", idx + 1)
        }
    };
    let (src, dst) = (name(key.0), name(key.2));
    format!("{src}:{} -> {dst}:{}", key.1, key.3)
}

/// The transport of a frame as the findings report prints it: `<udp|tcp> <sport>-><dport>`,
/// plus `mdns`, `xmpp` or `rtp` when the ports or, for RTP, the payload say so.
fn transport_label(tcp: bool, sport: u16, dport: u16, payload: &[u8]) -> String {
    let ports = |p: u16| sport == p || dport == p;
    let class = if ports(MDNS_PORT) && !tcp {
        " mdns"
    } else if tcp && ports(5222) {
        " xmpp"
    } else if !tcp && (ports(30_000) || rtp_bede_header_len(payload).is_some()) {
        " rtp"
    } else {
        ""
    };
    format!(
        "{} {sport}->{dport}{class}",
        if tcp { "tcp" } else { "udp" }
    )
}

/// The label of a planned frame: its transport, or `arp` or `ip` for a frame without one.
fn proto_label(plan: &Plan, data: &[u8]) -> String {
    match &plan.transport {
        Some(t) => transport_label(t.tcp, t.sport, t.dport, &data[t.payload.clone()]),
        None if plan.ip.is_none() => "arp".to_string(),
        None => "ip".to_string(),
    }
}

/// Streaming auditor: feed frames in capture order, then collect the findings.
struct Auditor {
    an: Anonymizer,
    ctx: AuditCtx,
    frame_no: u64,
    findings: Vec<Finding>,
    streams: BTreeMap<StreamKey, Vec<Seg>>,
    /// Transport label of the frame being checked (see [`Finding::proto`]).
    proto: String,
}

impl Auditor {
    fn new(ctx: AuditCtx) -> Self {
        Auditor {
            an: Anonymizer::for_audit(),
            ctx,
            frame_no: 0,
            findings: Vec::new(),
            streams: BTreeMap::new(),
            proto: String::new(),
        }
    }

    fn flag(&mut self, class: &'static str, offset: usize, matched: &[u8]) {
        self.findings.push(Finding {
            frame: self.frame_no,
            class,
            offset,
            stream: None,
            proto: self.proto.clone(),
            matched: Matched(matched.to_vec()),
        });
    }

    /// Text and mapping checks on one byte string; every finding with its range.
    fn text_findings(
        &self,
        bytes: &[u8],
        txt: &[Range<usize>],
    ) -> Vec<(Range<usize>, &'static str)> {
        let mut out = Vec::new();
        for hit in text::find_hits(bytes, txt) {
            if let Some(class) = classify_hit(&hit, &bytes[hit.start..hit.end]) {
                out.push((hit.start..hit.end, class));
            }
        }
        for original in &self.ctx.text {
            for r in text::find_original(bytes, original) {
                out.push((r, "mapped_original"));
            }
        }
        out
    }

    fn check_field(&mut self, data: &[u8], field: Field) {
        let (class, offset, len) = match field {
            Field::Mac(o) => {
                let m: [u8; 6] = arr(data, o);
                if mac_is_leftover(m) {
                    ("mac", o, 6)
                } else if self.ctx.bin.macs.contains(&m) {
                    ("mapped_original", o, 6)
                } else {
                    return;
                }
            }
            Field::Ipv4(o) => {
                if self.ctx.bin.v4.contains(&arr(data, o)) {
                    ("mapped_original", o, 4)
                } else {
                    return;
                }
            }
            Field::ClockId(o) => {
                let id: [u8; 8] = arr(data, o);
                if clock_is_leftover(id) {
                    ("eui64", o, 8)
                } else if self.ctx.bin.euis.contains(&id) {
                    ("mapped_original", o, 8)
                } else {
                    return;
                }
            }
            Field::V6(o) => {
                let a: [u8; 16] = arr(data, o);
                if v6_is_leftover(a) {
                    ("ipv6", o, 16)
                } else if self.ctx.bin.v6.contains(&a) {
                    ("mapped_original", o, 16)
                } else {
                    return;
                }
            }
        };
        self.flag(class, offset, &data[offset..offset + len]);
    }

    fn push(&mut self, data: &[u8], caplen: u32, len: u32) {
        self.frame_no += 1;
        let Ok(plan) = self.an.plan_frame(data, caplen, len) else {
            return;
        };
        self.proto = proto_label(&plan, data);
        for edit in &plan.edits {
            self.check_field(data, *edit);
        }
        if plan.foreign_mdns {
            let at = plan.transport.as_ref().map_or(0, |t| t.payload.start);
            self.flag("foreign_mdns", at, &[]);
        }
        if let Some(t) = &plan.text {
            let payload = &data[t.range.clone()];
            let found = self.text_findings(payload, &t.txt);
            for (range, class) in found {
                self.flag(class, t.range.start + range.start, &payload[range]);
            }
        }
        if let Some(t) = plan.transport.filter(|t| t.tcp && !t.payload.is_empty()) {
            self.streams
                .entry((t.src, t.sport, t.dst, t.dport))
                .or_default()
                .push(Seg {
                    frame: self.frame_no,
                    seq: t.seq,
                    payload_off: t.payload.start,
                    bytes: data[t.payload].to_vec(),
                });
        }
    }

    /// Scan every reassembled stream; a match that is not inside one segment straddles two.
    fn finish(mut self) -> Vec<Finding> {
        let streams = std::mem::take(&mut self.streams);
        let mut hosts = Vec::new();
        for (key, segs) in &streams {
            let (bytes, spans) = reassemble(segs);
            let label = stream_label(key, &mut hosts);
            for (range, _class) in self.text_findings(&bytes, &[]) {
                let seg_of = |pos: usize| {
                    let idx = spans
                        .partition_point(|s| s.stream_start <= pos)
                        .checked_sub(1)?;
                    (pos < spans[idx].stream_start + spans[idx].len).then_some(idx)
                };
                let (first, last) = (seg_of(range.start), seg_of(range.end - 1));
                if first.is_some() && first == last {
                    continue; // inside one segment: already reported frame by frame
                }
                // Anchor the finding at the segment that holds the first byte.
                let anchor = first.or_else(|| {
                    spans
                        .partition_point(|s| s.stream_start <= range.start)
                        .checked_sub(1)
                });
                let Some(span) = anchor.map(|i| &spans[i]) else {
                    continue;
                };
                self.findings.push(Finding {
                    frame: span.frame,
                    class: "straddling",
                    offset: span.payload_off
                        + span.trim
                        + range.start.saturating_sub(span.stream_start),
                    stream: Some(label.clone()),
                    proto: transport_label(true, key.1, key.3, &[]),
                    matched: Matched(bytes[range].to_vec()),
                });
            }
        }
        let mut findings = self.findings;
        findings.sort_by(|a, b| (a.frame, a.offset, a.class).cmp(&(b.frame, b.offset, b.class)));
        findings.dedup();
        findings
    }
}

/// Audit a capture for identifiers that should not be there.
///
/// Binary identifiers are checked only in the fields that carry them (Ethernet and ARP
/// addresses, the IPv4 header, PTP clockIdentity fields, mDNS A and AAAA data), never in RTP,
/// SPTP or PTP payload bytes at large. Text identifiers are searched in UDP and TCP payloads
/// except those three protocols, per frame and in each reassembled TCP stream. With a mapping,
/// every original it lists is looked for as well.
pub fn audit_file(path: &Path, mapping: Option<&Mapping>) -> Result<Vec<Finding>> {
    let ctx = match mapping {
        Some(m) => AuditCtx::from_mapping(m)?,
        None => AuditCtx::default(),
    };
    let mut auditor = Auditor::new(ctx);
    for_each_packet(path, |p| {
        auditor.push(p.data, p.header.caplen, p.header.len);
        Ok(())
    })?;
    Ok(auditor.finish())
}

/// Bytes as printable ASCII with `\xNN` escapes for everything else (and for `\` and `"`).
fn escape_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| match b {
            b'\\' | b'"' => format!("\\x{b:02x}"),
            0x20..=0x7e => char::from(b).to_string(),
            _ => format!("\\x{b:02x}"),
        })
        .collect()
}

/// The private findings report: one header, then one line per finding with the input frame
/// number, the output frame number, the transport, the class, the offset and the matched
/// bytes as hex and as escaped text. It holds real identifiers.
fn render_findings_report(
    input: &Path,
    report: &AnonymizeReport,
    findings: &[Finding],
    input_frame_of: &[u64],
) -> String {
    let name = input
        .file_name()
        .map_or_else(|| "?".to_string(), |n| n.to_string_lossy().into_owned());
    let mut text = format!(
        "# beo-pcap anonymize findings report (PRIVATE: real identifiers, never publish)\n\
         input: {name}\nframes_in: {}\nframes_out: {}\nfindings: {}\n",
        report.frames_in,
        report.frames_out,
        findings.len()
    );
    for f in findings {
        let in_frame = usize::try_from(f.frame)
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|i| input_frame_of.get(i))
            .map_or_else(|| "?".to_string(), u64::to_string);
        let bytes = f.matched.bytes();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        text.push_str(&format!(
            "in_frame={in_frame} out_frame={} proto={} class={} offset={} len={} hex={hex} text=\"{}\"\n",
            f.frame,
            f.proto,
            f.class,
            f.offset,
            bytes.len(),
            escape_bytes(bytes)
        ));
    }
    text
}

fn describe_findings(findings: &[Finding]) -> String {
    const SHOWN: usize = 20;
    let mut lines: Vec<String> = findings
        .iter()
        .take(SHOWN)
        .map(|f| format!("  {f}"))
        .collect();
    if findings.len() > SHOWN {
        lines.push(format!("  ... and {} more", findings.len() - SHOWN));
    }
    lines.join("\n")
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn checksum_matches_known_ipv4_header() {
        // Textbook header (checksum field zeroed); the checksum is 0xb861.
        let hdr = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(ipv4_header_checksum(&hdr), 0xb861);
    }

    #[test]
    fn ipv4_placeholder_family_follows_text_length() {
        assert_eq!(ipv4_family(7), None);
        assert_eq!(ipv4_family(9), Some([10, 0, 0]));
        assert_eq!(ipv4_family(12), Some([192, 168, 1]));
        assert_eq!(ipv4_family(14), Some([192, 168, 10]));
        assert_eq!(ipv4_family(15), Some([192, 168, 100]));
        assert_eq!(ipv4_family(16), None);
    }

    #[test]
    fn identity_placeholders_keep_family_order() {
        let mut an = Anonymizer::new(&AnonymizeOptions::default());
        let below = eui_of_mac([0x00, 0x01, 0x02, 0x03, 0x04, 0x05]);
        let equal_a = eui_of_mac([0x00, 0x09, 0xa7, 0x00, 0x00, 0x09]);
        let equal_b = eui_of_mac([0x00, 0x09, 0xa7, 0x01, 0x00, 0x01]);
        let above = eui_of_mac([0x10, 0x00, 0x00, 0x00, 0x00, 0x01]);
        for id in [above, equal_b, below, equal_a] {
            an.seen.identities.insert(
                id,
                Kinds {
                    mac: true,
                    ..Default::default()
                },
            );
        }
        an.build_tables().unwrap();
        let t = &an.tables.identities;
        let order: Vec<_> = [below, equal_a, equal_b, above]
            .iter()
            .map(|k| t[k])
            .collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]), "{order:?}");
        assert_eq!(mac_of_eui(t[&equal_a]), [0x00, 0x09, 0xa7, 0, 0, 1]);
        assert_eq!(mac_of_eui(t[&equal_b]), [0x00, 0x09, 0xa7, 0, 0, 2]);
        assert_eq!(mac_of_eui(t[&below]), [0, 0, 0, 0, 0, 1]);
        assert_eq!(mac_of_eui(t[&above]), [0x02, 0, 0, 0, 0, 1]);
    }

    // ── Task 2: field-scoped identifiers ──────────────────────────────────────

    const MAC_A: [u8; 6] = [0x00, 0x09, 0xa7, 0x3c, 0x5d, 0x7e];
    const MAC_B: [u8; 6] = [0x00, 0x09, 0xa7, 0x3c, 0x5d, 0x7f];
    const IP_A: [u8; 4] = [192, 168, 50, 21];
    const IP_B: [u8; 4] = [192, 168, 50, 7];
    const IP_X: [u8; 4] = [192, 168, 50, 77];
    const MCAST_MAC: [u8; 6] = [0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb];
    const MCAST_IP: [u8; 4] = [224, 0, 0, 251];

    fn udp_frame(
        smac: [u8; 6],
        dmac: [u8; 6],
        sip: [u8; 4],
        dip: [u8; 4],
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total = 20 + udp_len;
        let mut f = Vec::new();
        f.extend_from_slice(&dmac);
        f.extend_from_slice(&smac);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        f.extend_from_slice(&[0x45, 0]);
        f.extend_from_slice(&(total as u16).to_be_bytes());
        f.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
        f.extend_from_slice(&sip);
        f.extend_from_slice(&dip);
        f.extend_from_slice(&sport.to_be_bytes());
        f.extend_from_slice(&dport.to_be_bytes());
        f.extend_from_slice(&(udp_len as u16).to_be_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(payload);
        f
    }

    /// Anonymize in-memory frames with the given hosts; one result per frame.
    fn run(frames: &[Vec<u8>], hosts: &[[u8; 4]]) -> Vec<Result<Vec<u8>, DropReason>> {
        let opts = AnonymizeOptions {
            hosts: hosts.iter().map(|h| Ipv4Addr::from(*h)).collect(),
            ..Default::default()
        };
        let mut an = Anonymizer::new(&opts);
        for f in frames {
            an.learn_owned(f);
        }
        for f in frames {
            let n = f.len() as u32;
            let _ = an.scan(f, n, n);
        }
        an.build_tables().unwrap();
        frames
            .iter()
            .map(|f| an.rewrite(f, f.len() as u32, f.len() as u32))
            .collect()
    }

    fn ptp_msg(msg_type: u8, len: usize, clock: [u8; 8]) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = msg_type;
        p[1] = 2;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[20..28].copy_from_slice(&clock);
        p
    }

    fn ptp_frame(payload: &[u8]) -> Vec<u8> {
        udp_frame(MAC_A, MCAST_MAC, IP_A, MCAST_IP, 3320, 3320, payload)
    }

    /// The UDP payload of a frame built by `udp_frame`.
    fn payload_of(frame: &[u8]) -> &[u8] {
        &frame[ETH_LEN + 20 + 8..]
    }

    #[test]
    fn rtp_and_sptp_payloads_with_planted_oui_stay_byte_identical() {
        let mut body = vec![0x80, 97, 0, 1, 0, 0, 0, 1];
        body.extend_from_slice(&[0x00, 0x09, 0xa7]);
        body.extend_from_slice(&eui_of_mac(MAC_A));
        body.extend_from_slice(&MAC_A);
        body.extend_from_slice(&[0x00, 0x09, 0xa7, 0xff, 0xfe]);
        let rtp = udp_frame(MAC_A, MAC_B, IP_A, IP_B, 30_000, 30_000, &body);
        let sptp = udp_frame(MAC_B, MAC_A, IP_B, IP_A, 3195, 3195, &body);
        let out = run(&[rtp.clone(), sptp.clone()], &[IP_A, IP_B]);
        for (o, original) in out.iter().zip([&rtp, &sptp]) {
            let o = o.as_ref().expect("kept");
            assert_eq!(payload_of(o), payload_of(original));
            assert_ne!(
                &o[0..12],
                &original[0..12],
                "Ethernet addresses are rewritten"
            );
        }
    }

    #[test]
    fn ptp_clock_identities_are_rewritten_in_every_field() {
        let id_src = eui_of_mac(MAC_A);
        let id_gm = eui_of_mac(MAC_B);
        let id_path = [0x00, 0x11, 0x22, 0xff, 0xfe, 0x33, 0x44, 0x55];
        // Announce: header id, grandmaster id, PATH_TRACE TLV with two entries.
        let mut ann = ptp_msg(0x0b, 64, id_src);
        ann[53..61].copy_from_slice(&id_gm);
        ann.extend_from_slice(&[0x00, 0x08, 0x00, 0x10]);
        ann.extend_from_slice(&id_src);
        ann.extend_from_slice(&id_path);
        // Delay_Resp: requestingPortIdentity at 44..52.
        let mut dr = ptp_msg(0x09, 54, id_gm);
        dr[44..52].copy_from_slice(&id_src);
        let out = run(&[ptp_frame(&ann), ptp_frame(&dr)], &[IP_A]);
        let a = payload_of(out[0].as_ref().unwrap()).to_vec();
        let d = payload_of(out[1].as_ref().unwrap()).to_vec();
        // Same length, bytes outside the identities untouched.
        assert_eq!(a.len(), ann.len());
        assert_eq!(&a[0..20], &ann[0..20]);
        assert_eq!(&a[28..53], &ann[28..53]);
        assert_eq!(&a[61..68], &ann[61..68], "TLV header untouched");
        // Header id, grandmaster id and both PATH_TRACE entries are rewritten.
        let (ph_src, ph_gm) = (&a[20..28], &a[53..61]);
        assert_ne!(ph_src, id_src);
        assert_ne!(ph_gm, id_gm);
        assert_eq!(&a[68..76], ph_src, "same original, same placeholder");
        assert_ne!(&a[76..84], id_path);
        assert_ne!(&a[76..84], ph_src);
        assert_eq!(&d[20..28], ph_gm);
        assert_eq!(&d[44..52], ph_src);
    }

    #[test]
    fn clock_identity_of_a_known_mac_maps_to_the_eui64_of_its_placeholder_mac() {
        let frame = ptp_frame(&ptp_msg(0x00, 44, eui_of_mac(MAC_A)));
        let out = run(&[frame], &[IP_A]);
        let o = out[0].as_ref().unwrap();
        let placeholder_mac: [u8; 6] = o[6..12].try_into().unwrap();
        assert_eq!(&payload_of(o)[20..28], &eui_of_mac(placeholder_mac));
        assert_eq!(placeholder_mac, [0x00, 0x09, 0xa7, 0, 0, 1]);
    }

    #[test]
    fn clock_identity_order_is_preserved_across_the_oui_families() {
        let below = [0x00, 0x01, 0x02, 0xff, 0xfe, 0x03, 0x04, 0x05];
        let equal = eui_of_mac(MAC_A);
        let above = [0x40, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x00, 0x09];
        // Feed them in scrambled order, one frame each.
        let frames: Vec<Vec<u8>> = [above, below, equal]
            .iter()
            .map(|id| ptp_frame(&ptp_msg(0x00, 44, *id)))
            .collect();
        let out = run(&frames, &[IP_A]);
        let id_of = |i: usize| -> [u8; 8] {
            payload_of(out[i].as_ref().unwrap())[20..28]
                .try_into()
                .unwrap()
        };
        let (p_above, p_below, p_equal) = (id_of(0), id_of(1), id_of(2));
        assert!(below < equal && equal < above);
        assert!(
            p_below < p_equal && p_equal < p_above,
            "{p_below:?} {p_equal:?} {p_above:?}"
        );
        assert_eq!(&p_below[0..3], &[0, 0, 0]);
        assert_eq!(&p_equal[0..3], &BO_OUI);
        assert_eq!(&p_above[0..3], &[0x02, 0, 0]);
    }

    #[test]
    fn ptp_message_shorter_than_its_type_requires_is_dropped_as_unparsed() {
        let short_announce = ptp_frame(&ptp_msg(0x0b, 50, eui_of_mac(MAC_A)));
        let short_header = ptp_frame(&[0x00, 0x02, 0x00, 0x20]);
        let short_resp = ptp_frame(&ptp_msg(0x09, 48, eui_of_mac(MAC_A)));
        for f in [short_announce, short_header, short_resp] {
            let out = run(&[f], &[IP_A]);
            assert_eq!(out[0].as_ref().err(), Some(&DropReason::Unparsed));
        }
    }

    // ── mDNS helpers ──────────────────────────────────────────────────────────

    fn dns_name(labels: &[&str]) -> Vec<u8> {
        let mut v = Vec::new();
        for l in labels {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v
    }

    fn dns_rr(name: &[u8], rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut v = name.to_vec();
        v.extend_from_slice(&rtype.to_be_bytes());
        v.extend_from_slice(&0x8001u16.to_be_bytes());
        v.extend_from_slice(&120u32.to_be_bytes());
        v.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        v.extend_from_slice(rdata);
        v
    }

    fn dns_msg(questions: &[Vec<u8>], answers: &[Vec<u8>]) -> Vec<u8> {
        let mut v = vec![0, 0, 0x84, 0];
        v.extend_from_slice(&(questions.len() as u16).to_be_bytes());
        v.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        v.extend_from_slice(&[0, 0, 0, 0]);
        for q in questions {
            v.extend_from_slice(q);
        }
        for a in answers {
            v.extend_from_slice(a);
        }
        v
    }

    fn mdns_frame(msg: &[u8]) -> Vec<u8> {
        udp_frame(MAC_A, MCAST_MAC, IP_A, MCAST_IP, 5353, 5353, msg)
    }

    fn modified_eui64(mac: [u8; 6]) -> [u8; 8] {
        [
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

    #[test]
    fn mdns_a_record_data_becomes_the_ipv4_placeholder() {
        // A B&O-prefixed host name is a speaker's own record, not a publisher identity.
        let host = dns_name(&["Beosound-Lab", "local"]);
        let msg = dns_msg(
            &[],
            &[
                dns_rr(&host, 1, &IP_A),
                dns_rr(&host, 1, &IP_X),
                dns_rr(&host, 16, b"\x03a=b"),
            ],
        );
        let frame = mdns_frame(&msg);
        let out = run(std::slice::from_ref(&frame), &[IP_A]);
        let o = out[0].as_ref().unwrap();
        let header_src: [u8; 4] = o[ETH_LEN + 12..ETH_LEN + 16].try_into().unwrap();
        let p = payload_of(o);
        let a1 = 12 + host.len() + 10;
        let a2 = a1 + 4 + host.len() + 10;
        assert_ne!(&p[a1..a1 + 4], &IP_A);
        assert_eq!(
            &p[a1..a1 + 4],
            &header_src,
            "host address maps like its header address"
        );
        assert_ne!(&p[a2..a2 + 4], &IP_X);
        assert_ne!(&p[a2..a2 + 4], &p[a1..a1 + 4]);
        // Everything else in the message is untouched (TXT data, names, headers).
        let orig = payload_of(&frame);
        assert_eq!(&p[..a1], &orig[..a1]);
        assert_eq!(&p[a1 + 4..a2], &orig[a1 + 4..a2]);
        assert_eq!(&p[a2 + 4..], &orig[a2 + 4..]);
    }

    #[test]
    fn mdns_aaaa_record_data_becomes_documentation_prefix_plus_placeholder_interface_id() {
        // A B&O-prefixed host name is a speaker's own record, not a publisher identity.
        let host = dns_name(&["Beosound-Lab", "local"]);
        let global_prefix = [0x2a, 0x02, 0x0a, 0x0b, 0x0c, 0x0d, 0x00, 0x01];
        let iid = modified_eui64(MAC_A);
        let mut global = global_prefix.to_vec();
        global.extend_from_slice(&iid);
        let mut link_local = vec![0xfe, 0x80, 0, 0, 0, 0, 0, 0];
        link_local.extend_from_slice(&iid);
        let msg = dns_msg(
            &[],
            &[dns_rr(&host, 28, &global), dns_rr(&host, 28, &link_local)],
        );
        let out = run(&[mdns_frame(&msg)], &[IP_A]);
        let p = payload_of(out[0].as_ref().unwrap());
        let g = 12 + host.len() + 10;
        let l = g + 16 + host.len() + 10;
        let ph_iid = modified_eui64([0x00, 0x09, 0xa7, 0, 0, 1]);
        assert_eq!(&p[g..g + 8], &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1]);
        assert_eq!(&p[g + 8..g + 16], &ph_iid);
        assert_eq!(
            &p[l..l + 8],
            &[0xfe, 0x80, 0, 0, 0, 0, 0, 0],
            "link-local prefix is kept"
        );
        assert_eq!(&p[l + 8..l + 16], &ph_iid);
    }

    #[test]
    fn reverse_dns_names_drop_the_frame() {
        let rev = dns_name(&["21", "50", "168", "192", "in-addr", "arpa"]);
        let rev6 = dns_name(&["e", "7", "ip6", "arpa"]);
        let q = [&rev[..], &[0, 12, 0, 1][..]].concat();
        let by_question = mdns_frame(&dns_msg(&[q], &[]));
        let by_record = mdns_frame(&dns_msg(
            &[],
            &[dns_rr(&rev6, 12, &dns_name(&["x", "local"]))],
        ));
        let by_ptr_data = mdns_frame(&dns_msg(
            &[],
            &[dns_rr(&dns_name(&["y", "local"]), 12, &rev)],
        ));
        for f in [by_question, by_record, by_ptr_data] {
            let out = run(&[f], &[IP_A]);
            assert_eq!(out[0].as_ref().err(), Some(&DropReason::ReverseDns));
            assert_eq!(DropReason::ReverseDns.as_str(), "reverse_dns");
        }
    }

    #[test]
    fn unwalkable_mdns_is_dropped_as_unparsed_and_never_panics() {
        // A B&O-prefixed host name is a speaker's own record, not a publisher identity.
        let host = dns_name(&["Beosound-Lab", "local"]);
        let good = dns_msg(
            &[],
            &[dns_rr(&host, 1, &IP_A), dns_rr(&host, 28, &[0u8; 16])],
        );
        // Counts beyond the data.
        let mut counts = good.clone();
        counts[6..8].copy_from_slice(&900u16.to_be_bytes());
        // Compression loop: the name at 12 points to itself.
        let mut looped = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xc0, 12];
        looped.extend_from_slice(&[0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 1, 2, 3, 4]);
        // Name longer than 255 bytes (five 63-byte labels).
        let long_label = "a".repeat(63);
        let long = dns_msg(
            &[],
            &[dns_rr(&dns_name(&[long_label.as_str(); 5]), 1, &IP_A)],
        );
        // rdlength past the end.
        let mut past = good.clone();
        past.truncate(past.len() - 3);
        // A record whose rdlength is not four.
        let bad_len = dns_msg(&[], &[dns_rr(&host, 1, &[1, 2, 3])]);
        for msg in [counts, looped, long, past, bad_len, vec![0u8; 5]] {
            let out = run(&[mdns_frame(&msg)], &[IP_A]);
            assert_eq!(
                out[0].as_ref().err(),
                Some(&DropReason::Unparsed),
                "{msg:?}"
            );
        }
        // No truncation or single-byte corruption of a valid message may panic.
        for cut in 0..good.len() {
            let _ = run(&[mdns_frame(&good[..cut])], &[IP_A]);
        }
        for i in 0..good.len() {
            for v in [0x00u8, 0x3f, 0x40, 0xc0, 0xff] {
                let mut m = good.clone();
                m[i] = v;
                let _ = run(&[mdns_frame(&m)], &[IP_A]);
            }
        }
    }

    #[test]
    fn truncated_frame_is_dropped_as_truncated() {
        let f = udp_frame(MAC_A, MAC_B, IP_A, IP_B, 30_000, 30_000, &[0u8; 20]);
        let opts = AnonymizeOptions {
            hosts: vec![Ipv4Addr::from(IP_A), Ipv4Addr::from(IP_B)],
            ..Default::default()
        };
        let an = Anonymizer::new(&opts);
        let res = an.rewrite(&f, f.len() as u32, f.len() as u32 + 100);
        assert_eq!(res.err(), Some(DropReason::Truncated));
    }

    #[test]
    fn mapping_records_clock_identity_a_and_aaaa_pairs() {
        // A B&O-prefixed host name is a speaker's own record, not a publisher identity.
        let host = dns_name(&["Beosound-Lab", "local"]);
        let mut global = vec![0x2a, 0x02, 0x0a, 0x0b, 0x0c, 0x0d, 0x00, 0x01];
        global.extend_from_slice(&modified_eui64(MAC_A));
        let msg = dns_msg(&[], &[dns_rr(&host, 1, &IP_X), dns_rr(&host, 28, &global)]);
        let frames = [
            mdns_frame(&msg),
            ptp_frame(&ptp_msg(0x00, 44, eui_of_mac(MAC_A))),
        ];
        let opts = AnonymizeOptions {
            hosts: vec![Ipv4Addr::from(IP_A)],
            ..Default::default()
        };
        let mut an = Anonymizer::new(&opts);
        for f in &frames {
            an.scan(f, f.len() as u32, f.len() as u32).unwrap();
        }
        an.build_tables().unwrap();
        let m = build_mapping(&an, &opts, &AnonymizeReport::default());
        let classes: BTreeSet<&str> = m.replacements.iter().map(|r| r.class.as_str()).collect();
        assert_eq!(
            classes,
            ["eui64", "ipv4", "ipv6", "mac"].into_iter().collect()
        );
        let v6 = Ipv6Addr::from(<[u8; 16]>::try_from([&global[..]].concat().as_slice()).unwrap());
        assert!(m.originals.contains(&v6.to_string()));
        assert!(m
            .originals
            .iter()
            .any(|o| o.eq_ignore_ascii_case(&octets_text(&eui_of_mac(MAC_A), '-', false))));
        let eui = m.replacements.iter().find(|r| r.class == "eui64").unwrap();
        let prefix = octets_text(&[0x00, 0x09, 0xa7, 0xff, 0xfe, 0x00, 0x00], ':', false);
        assert!(eui.placeholder.starts_with(&prefix));
    }

    // ── Audit ─────────────────────────────────────────────────────────────────

    const PH_MAC_A: [u8; 6] = [0x00, 0x09, 0xa7, 0, 0, 1];
    const PH_MAC_B: [u8; 6] = [0x00, 0x09, 0xa7, 0, 0, 2];
    const PH_IP_A: [u8; 4] = [192, 168, 1, 100];
    const PH_IP_B: [u8; 4] = [192, 168, 1, 10];

    /// Identifiers are assembled at run time so no source line matches the privacy gate.
    fn jid(model: &str, item: &str, serial: &str) -> String {
        format!("{model}.{item}.{serial}@{}", "products.bang-olufsen.com")
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp_frame(
        smac: [u8; 6],
        dmac: [u8; 6],
        sip: [u8; 4],
        dip: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut f = Vec::new();
        f.extend_from_slice(&dmac);
        f.extend_from_slice(&smac);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        f.extend_from_slice(&[0x45, 0]);
        f.extend_from_slice(&(total as u16).to_be_bytes());
        f.extend_from_slice(&[0, 0, 0x40, 0, 64, 6, 0, 0]);
        f.extend_from_slice(&sip);
        f.extend_from_slice(&dip);
        f.extend_from_slice(&sport.to_be_bytes());
        f.extend_from_slice(&dport.to_be_bytes());
        f.extend_from_slice(&seq.to_be_bytes());
        f.extend_from_slice(&[0, 0, 0, 0, 0x50, 0x18, 0x10, 0, 0, 0, 0, 0]);
        f.extend_from_slice(payload);
        f
    }

    fn arp_request(smac: [u8; 6], sip: [u8; 4], tip: [u8; 4]) -> Vec<u8> {
        let mut v = vec![0xff; 6];
        v.extend_from_slice(&smac);
        v.extend_from_slice(&0x0806u16.to_be_bytes());
        v.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        v.extend_from_slice(&smac);
        v.extend_from_slice(&sip);
        v.extend_from_slice(&[0; 6]);
        v.extend_from_slice(&tip);
        v
    }

    fn xmpp(seq: u32, payload: &[u8]) -> Vec<u8> {
        tcp_frame(
            PH_MAC_A, PH_MAC_B, PH_IP_A, PH_IP_B, 40_000, 5222, seq, payload,
        )
    }

    fn audit_frames(frames: &[Vec<u8>], mapping: Option<&Mapping>) -> Vec<Finding> {
        let ctx = mapping.map_or_else(AuditCtx::default, |m| AuditCtx::from_mapping(m).unwrap());
        let mut a = Auditor::new(ctx);
        for f in frames {
            a.push(f, f.len() as u32, f.len() as u32);
        }
        a.finish()
    }

    fn classes(findings: &[Finding]) -> Vec<&'static str> {
        findings.iter().map(|f| f.class).collect()
    }

    #[test]
    fn audit_finds_binary_leftovers_only_in_their_fields() {
        // Leftover B&O hardware address in the Ethernet header.
        let eth = udp_frame(
            MAC_A, PH_MAC_B, PH_IP_A, PH_IP_B, 30_000, 30_000, &[0u8; 20],
        );
        assert_eq!(classes(&audit_frames(&[eth], None)), ["mac"]);
        // Leftover clock identity in a PTP header, placeholder one is fine.
        let clean_id = [0x00, 0x09, 0xa7, 0xff, 0xfe, 0, 0, 3];
        let ptp_ok = udp_frame(
            PH_MAC_A,
            PH_MAC_B,
            PH_IP_A,
            PH_IP_B,
            3319,
            3319,
            &ptp_msg(0, 44, clean_id),
        );
        let ptp_bad = udp_frame(
            PH_MAC_A,
            PH_MAC_B,
            PH_IP_A,
            PH_IP_B,
            3319,
            3319,
            &ptp_msg(0, 44, eui_of_mac(MAC_A)),
        );
        let found = audit_frames(&[ptp_ok, ptp_bad], None);
        assert_eq!(classes(&found), ["eui64"]);
        assert_eq!(
            (found[0].frame, found[0].offset),
            (2, ETH_LEN + 20 + 8 + 20)
        );
        // AAAA data: leftover global prefix, MAC-derived interface ID in the documentation
        // prefix, and clean placeholders.
        // A B&O-prefixed host name is a speaker's own record, not a publisher identity.
        let host = dns_name(&["Beosound-Lab", "local"]);
        let mut doc_prefix = vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1];
        let mut global = vec![0x2a, 0x02, 0x0a, 0x0b, 0x0c, 0x0d, 0, 1];
        let mut link_ok = LINK_LOCAL_PREFIX.to_vec();
        global.extend_from_slice(&[0u8; 7]);
        global.push(5);
        doc_prefix.extend_from_slice(&modified_eui64(MAC_A));
        link_ok.extend_from_slice(&modified_eui64(PH_MAC_A));
        let msg = dns_msg(
            &[],
            &[
                dns_rr(&host, 28, &global),
                dns_rr(&host, 28, &doc_prefix),
                dns_rr(&host, 28, &link_ok),
            ],
        );
        let m = udp_frame(PH_MAC_A, MCAST_MAC, PH_IP_A, MCAST_IP, 5353, 5353, &msg);
        assert_eq!(classes(&audit_frames(&[m], None)), ["ipv6", "ipv6"]);
    }

    #[test]
    fn audit_never_looks_for_identifiers_in_rtp_sptp_or_ptp_payload_bytes() {
        let mut body = vec![0x80, 97, 0, 1, 0, 0, 0, 1];
        body.extend_from_slice(&MAC_A);
        body.extend_from_slice(&eui_of_mac(MAC_A));
        body.extend_from_slice(&[0x00, 0x09, 0xa7, 0xff, 0xfe]);
        body.extend_from_slice(jid("6476", "2000007", "41000007").as_bytes());
        let frames: Vec<Vec<u8>> = [30_000u16, 3195]
            .iter()
            .map(|p| udp_frame(PH_MAC_A, PH_MAC_B, PH_IP_A, PH_IP_B, *p, *p, &body))
            .collect();
        assert!(audit_frames(&frames, None).is_empty());
        // The same bytes at a PTP clock identity field would be a finding; elsewhere in the PTP
        // payload they are not.
        let mut msg = ptp_msg(0, 64, [0u8; 8]);
        msg[40..46].copy_from_slice(&MAC_A);
        let ptp = udp_frame(PH_MAC_A, PH_MAC_B, PH_IP_A, PH_IP_B, 3320, 3320, &msg);
        assert!(audit_frames(&[ptp], None).is_empty());
    }

    #[test]
    fn audit_flags_text_identifiers_that_are_not_placeholders() {
        let real = jid("6476", "2000007", "41000007");
        let ph_a = jid("6476", "0000001", "12345678");
        let ph_b = jid("2738", "0000001", "87654321");
        let synthetic = jid("9999", "0000001", "41000009");
        let stanza = |a: &str| format!("<iq to=\"{a}\" from=\"{ph_b}\"/>");
        let frames = [
            xmpp(1, stanza(&real).as_bytes()),
            xmpp(1000, stanza(&ph_a).as_bytes()),
            xmpp(2000, stanza(&synthetic).as_bytes()),
        ];
        let found = audit_frames(&frames, None);
        assert_eq!(classes(&found), ["jid"]);
        assert_eq!(found[0].frame, 1);
        // Serial labels, the wire-encoded serial label and sn=, in= values.
        let host_label = dns_name(&["Beosound-Level-41000007", "local"]);
        let wire = dns_name(&["41000007", "_speakerlink", "_tcp", "local"]);
        let wire_ok = dns_name(&["12345678", "_speakerlink", "_tcp", "local"]);
        let txt_bad = dns_rr(&host_label, 16, b"\x0bsn=41000007\x0ain=2000007");
        let host_ok = dns_name(&["Beosound-Level-12345678", "local"]);
        let txt_ok = dns_rr(&host_ok, 16, b"\x0bsn=87654321\x0ain=0000001");
        let bad = mdns_frame_ph(&dns_msg(&[], &[dns_rr(&wire, 12, &host_label), txt_bad]));
        let ok = mdns_frame_ph(&dns_msg(&[], &[dns_rr(&wire_ok, 12, &[0]), txt_ok]));
        let found = audit_frames(&[bad], None);
        let mut got = classes(&found);
        got.sort_unstable();
        assert_eq!(
            got,
            ["item", "serial", "serial", "serial", "serial"],
            "{found:?}"
        );
        assert!(audit_frames(&[ok], None).is_empty());
    }

    fn mdns_frame_ph(msg: &[u8]) -> Vec<u8> {
        udp_frame(PH_MAC_A, MCAST_MAC, PH_IP_A, MCAST_IP, 5353, 5353, msg)
    }

    #[test]
    fn audit_with_a_mapping_finds_binary_and_text_originals() {
        let mut m = Mapping::default();
        let mac_text = octets_text(&MAC_A, ':', false);
        for (class, original, placeholder) in [
            ("mac", mac_text.as_str(), "00:09:a7:00:00:01"),
            ("ipv4", "192.168.50.21", "192.168.1.100"),
        ] {
            m.replacements.push(Replacement {
                class: class.into(),
                original: original.into(),
                placeholder: placeholder.into(),
            });
        }
        m.hosts.push("192.168.50.21".into());
        m.originals = vec!["192.168.50.21".into(), "KitchenName".into()];
        // IPv4 original in an ARP field, text original in an XMPP payload.
        let arp_frame = arp_request(PH_MAC_A, IP_A, PH_IP_B);
        let text = xmpp(1, b"<x>kitchenname and 192.168.50.21</x>");
        let found = audit_frames(&[arp_frame, text], Some(&m));
        let got: Vec<_> = found.iter().map(|f| (f.frame, f.class)).collect();
        assert_eq!(
            got,
            [
                (1, "mapped_original"),
                (2, "mapped_original"),
                (2, "ipv4"),
                (2, "mapped_original")
            ]
        );
        // An original that equals another device's placeholder is not a finding.
        let mut m2 = Mapping::default();
        m2.replacements.push(Replacement {
            class: "ipv4".into(),
            original: "192.168.1.10".into(),
            placeholder: "192.168.1.11".into(),
        });
        m2.replacements.push(Replacement {
            class: "ipv4".into(),
            original: "192.168.1.5".into(),
            placeholder: "192.168.1.10".into(),
        });
        m2.originals = vec!["192.168.1.10".into(), "192.168.1.5".into()];
        let f = xmpp(1, b"<x>192.168.1.10</x>");
        assert!(audit_frames(&[f], Some(&m2)).is_empty());
    }

    #[test]
    fn identifier_split_across_tcp_segments_is_reported_as_straddling() {
        let real = jid("6476", "2000007", "41000007");
        let bytes = real.as_bytes();
        let (head, tail) = bytes.split_at(10);
        let first = xmpp(5000, head);
        let second = xmpp(5000 + head.len() as u32, tail);
        // Neither segment alone contains an identifier.
        assert!(audit_frames(std::slice::from_ref(&first), None).is_empty());
        let found = audit_frames(&[first.clone(), second.clone()], None);
        assert_eq!(classes(&found), ["straddling"]);
        assert_eq!(found[0].frame, 1);
        assert_eq!(found[0].offset, ETH_LEN + 20 + 20);
        assert_eq!(
            found[0].stream.as_deref(),
            Some("192.168.1.100:40000 -> 192.168.1.10:5222")
        );
        // Out of order, with a retransmission: still one finding.
        let found = audit_frames(&[second.clone(), first.clone(), second], None);
        assert_eq!(classes(&found), ["straddling"]);
        // Addresses that are not placeholders are never printed.
        let mut other = first.clone();
        other[26..30].copy_from_slice(&IP_A);
        assert_eq!(
            audit_frames(&[other], None)
                .first()
                .map(|f| f.stream.clone()),
            None
        );
    }

    #[test]
    fn reassembly_orders_segments_drops_duplicates_and_marks_gaps() {
        let seg = |seq: u32, b: &[u8]| Seg {
            frame: u64::from(seq),
            seq,
            payload_off: 54,
            bytes: b.to_vec(),
        };
        let (bytes, spans) = reassemble(&[
            seg(10, b"cd"),
            seg(8, b"ab"),
            seg(10, b"cd"),
            seg(11, b"de"),
        ]);
        assert_eq!(bytes, b"abcde");
        assert_eq!(spans.len(), 3);
        assert_eq!((spans[2].trim, spans[2].len), (1, 1));
        let (gap, _) = reassemble(&[seg(1, b"ab"), seg(9, b"cd")]);
        assert_eq!(gap, b"ab\0cd");
        let wrapped = reassemble(&[seg(u32::MAX - 1, b"ab"), seg(0, b"cd")]).0;
        assert_eq!(wrapped, b"abcd");
    }

    #[test]
    fn findings_print_without_the_matched_value() {
        let real = jid("6476", "2000007", "41000007");
        let f = audit_frames(&[xmpp(1, real.as_bytes())], None);
        let line = f[0].to_string();
        assert_eq!(line, format!("frame 1: jid at offset {}", ETH_LEN + 40));
        assert!(!line.contains("41000007"));
    }

    #[test]
    fn anonymize_file_deletes_its_output_when_the_self_audit_finds_something() {
        let dir = std::env::temp_dir().join(format!("beo-anon-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (inp, out, map) = (
            dir.join("in.pcap"),
            dir.join("out.pcap"),
            dir.join("map.json"),
        );
        let real = jid("6476", "2000007", "41000007");
        let (head, tail) = real.as_bytes().split_at(12);
        let frames = [
            tcp_frame(MAC_A, MAC_B, IP_A, IP_B, 40_000, 5222, 100, head),
            tcp_frame(
                MAC_A,
                MAC_B,
                IP_A,
                IP_B,
                40_000,
                5222,
                100 + head.len() as u32,
                tail,
            ),
        ];
        let mut b = Vec::new();
        b.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        b.extend_from_slice(&[2, 0, 4, 0]);
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(&65_535u32.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        for (i, f) in frames.iter().enumerate() {
            b.extend_from_slice(&(1_700_000_000u32 + i as u32).to_le_bytes());
            b.extend_from_slice(&[0; 4]);
            b.extend_from_slice(&(f.len() as u32).to_le_bytes());
            b.extend_from_slice(&(f.len() as u32).to_le_bytes());
            b.extend_from_slice(f);
        }
        std::fs::write(&inp, b).unwrap();
        let opts = AnonymizeOptions {
            hosts: vec![Ipv4Addr::from(IP_A), Ipv4Addr::from(IP_B)],
            mapping_path: Some(map.clone()),
            ..Default::default()
        };
        let err = anonymize_file(&inp, &out, &opts).unwrap_err().to_string();
        assert!(err.contains("straddling"), "{err}");
        assert!(!err.contains("41000007"), "{err}");
        assert!(!out.exists());
        assert!(!map.exists());
    }

    // ── Text identifiers ──────────────────────────────────────────────────────

    /// Anonymize in-memory frames and keep the anonymizer for inspection.
    fn run_an(
        frames: &[Vec<u8>],
        hosts: &[[u8; 4]],
    ) -> (Anonymizer, Vec<Result<Vec<u8>, DropReason>>) {
        let opts = AnonymizeOptions {
            hosts: hosts.iter().map(|h| Ipv4Addr::from(*h)).collect(),
            ..Default::default()
        };
        let mut an = Anonymizer::new(&opts);
        for f in frames {
            an.learn_owned(f);
        }
        for f in frames {
            let n = f.len() as u32;
            let _ = an.scan(f, n, n);
        }
        an.build_tables().unwrap();
        let out = frames
            .iter()
            .map(|f| an.rewrite(f, f.len() as u32, f.len() as u32))
            .collect();
        (an, out)
    }

    /// A kept XMPP frame between the two real test hosts.
    fn xmpp_real(payload: &[u8]) -> Vec<u8> {
        tcp_frame(MAC_A, MAC_B, IP_A, IP_B, 40_000, 5222, 1, payload)
    }

    fn tcp_text(frame: &[u8]) -> String {
        String::from_utf8_lossy(&frame[ETH_LEN + 40..]).into_owned()
    }

    fn txt_rdata(strings: &[&str]) -> Vec<u8> {
        strings
            .iter()
            .flat_map(|s| std::iter::once(s.len() as u8).chain(s.bytes()))
            .collect()
    }

    fn txt_frame(owner: &str, strings: &[&str]) -> Vec<u8> {
        let name = dns_name(&[owner, "local"]);
        mdns_frame(&dns_msg(&[], &[dns_rr(&name, 16, &txt_rdata(strings))]))
    }

    /// The text of the TXT strings of an mDNS frame built by `txt_frame`.
    fn txt_strings(frame: &[u8]) -> Vec<String> {
        let walk = walk_dns(payload_of(frame)).unwrap();
        let p = payload_of(frame);
        let r = walk.txt[0].clone();
        let mut out = Vec::new();
        let mut pos = r.start;
        while pos < r.end {
            let len = usize::from(p[pos]);
            out.push(String::from_utf8_lossy(&p[pos + 1..pos + 1 + len]).into_owned());
            pos += 1 + len;
        }
        out
    }

    #[test]
    fn jid_item_and_serial_are_rewritten_with_model_placeholders() {
        let level = jid("6476", "2000007", "41000007");
        let emerge = jid("2738", "2000008", "42000008");
        let stanza = format!("<iq to=\"{level}\" from=\"{emerge}\" id=\"7\"/>");
        let (_, out) = run_an(&[xmpp_real(stanza.as_bytes())], &[IP_A, IP_B]);
        let got = tcp_text(out[0].as_ref().unwrap());
        let want = format!(
            "<iq to=\"{}\" from=\"{}\" id=\"7\"/>",
            jid("6476", "0000001", "12345678"),
            jid("2738", "0000001", "87654321")
        );
        assert_eq!(got, want);
    }

    #[test]
    fn two_devices_of_one_model_get_distinct_serial_placeholders() {
        let first = jid("6476", "2000007", "41000007");
        let second = jid("6476", "2000009", "41000009");
        let stanza = format!("<m a=\"{second}\" b=\"{first}\" c=\"{second}\"/>");
        let (_, out) = run_an(&[xmpp_real(stanza.as_bytes())], &[IP_A, IP_B]);
        let got = tcp_text(out[0].as_ref().unwrap());
        let a = jid("6476", "0000001", "12345678");
        let b = jid("6476", "0000001", "00000001");
        assert_eq!(got, format!("<m a=\"{b}\" b=\"{a}\" c=\"{b}\"/>"));
    }

    #[test]
    fn wire_encoded_speakerlink_serial_label_is_rewritten() {
        let name = dns_name(&["41000007", "_speakerlink", "_tcp", "local"]);
        let msg = dns_msg(&[], &[dns_rr(&name, 12, &dns_name(&["x", "local"]))]);
        let frame = mdns_frame(&msg);
        let (_, out) = run_an(&[frame], &[IP_A]);
        let p = payload_of(out[0].as_ref().unwrap()).to_vec();
        let want = dns_name(&["00000001", "_speakerlink", "_tcp", "local"]);
        assert!(p.windows(want.len()).any(|w| w == want.as_slice()));
        assert!(!p.windows(8).any(|w| w == b"41000007"));
    }

    #[test]
    fn near_variant_serial_gets_its_own_placeholder() {
        let real = jid("6476", "2000007", "41000007");
        let xmpp = xmpp_real(format!("<a to=\"{real}\"/>").as_bytes());
        let host = dns_name(&["Beosound-Level-41000007", "local"]);
        let near = dns_name(&["Beosound-Level-41000008", "local"]);
        let m = mdns_frame(&dns_msg(
            &[],
            &[dns_rr(&host, 1, &IP_A), dns_rr(&near, 1, &IP_A)],
        ));
        let (_, out) = run_an(&[xmpp, m], &[IP_A, IP_B]);
        let p = payload_of(out[1].as_ref().unwrap()).to_vec();
        let has = |label: &str| {
            let n = dns_name(&[label, "local"]);
            p.windows(n.len()).any(|w| w == n.as_slice())
        };
        assert!(has("Beosound-Level-12345678"));
        assert!(has("Beosound-Level-00000001"));
    }

    #[test]
    fn txt_sn_in_hn_values_follow_the_tables() {
        let frame = txt_frame(
            "Beosound-Level-41000007",
            &[
                "hn=Beosound-Level-41000007",
                "sn=41000007",
                "in=2000007",
                "tn=6476",
            ],
        );
        let (_, out) = run_an(&[frame], &[IP_A]);
        assert_eq!(
            txt_strings(out[0].as_ref().unwrap()),
            [
                "hn=Beosound-Level-12345678",
                "sn=12345678",
                "in=0000001",
                "tn=6476"
            ]
        );
    }

    #[test]
    fn txt_mac_text_values_map_like_binary_macs_keeping_case_and_separator() {
        let upper_colon = octets_text(&MAC_A, ':', true);
        let lower_dash = octets_text(&MAC_B, '-', false);
        let ba = format!("ba={upper_colon}");
        let ea = format!("ea={lower_dash}");
        let frame = txt_frame("speaker", &[&ba, &ea, "bu=/api/v1/"]);
        let (_, out) = run_an(&[frame], &[IP_A]);
        let o = out[0].as_ref().unwrap();
        // The Ethernet source is the binary MAC_A: its placeholder is the first one.
        assert_eq!(&o[6..12], &[0x00, 0x09, 0xa7, 0, 0, 1]);
        assert_eq!(
            txt_strings(o),
            [
                "ba=00:09:A7:00:00:01".to_string(),
                "ea=00-09-a7-00-00-02".to_string(),
                "bu=/api/v1/".to_string()
            ]
        );
    }

    #[test]
    fn ipv4_text_maps_to_the_same_placeholder_as_the_binary_address() {
        let ip = ip_text(IP_A);
        let other = ip_text(IP_X);
        let ip_kv = format!("ip={ip}");
        let txt = txt_frame("speaker", &[&ip_kv, "fv=6.2.0.44"]);
        let stanza = format!("<s receiverAddress=\"{ip}\" b=\"{other}\" c=\"8.8.8.8\"/>");
        let (_, out) = run_an(&[txt, xmpp_real(stanza.as_bytes())], &[IP_A, IP_B]);
        let o0 = out[0].as_ref().unwrap();
        let header_src = ip_text(o0[ETH_LEN + 12..ETH_LEN + 16].try_into().unwrap());
        assert_eq!(
            txt_strings(o0),
            [format!("ip={header_src}"), "fv=6.2.0.44".to_string()]
        );
        let text = tcp_text(out[1].as_ref().unwrap());
        assert!(text.contains(&format!("receiverAddress=\"{header_src}\"")));
        assert!(!text.contains(&other) && !text.contains(&ip));
        assert!(text.contains("c=\"8.8.8.8\""), "public addresses stay");
    }

    fn ip_text(a: [u8; 4]) -> String {
        Ipv4Addr::from(a).to_string()
    }

    #[test]
    fn googlecast_tokens_and_uuid_labels_become_zero_strings_with_a_counter() {
        let id = "9f8e7d6c5b4a39281706f5e4d3c2b1a0";
        let cd = id.to_uppercase().replace('9', "7");
        let uuid = format!(
            "{}-{}-{}-{}-{}",
            &id[0..8],
            &id[8..12],
            &id[12..16],
            &id[16..20],
            &id[20..]
        );
        let inst = format!("Beosound-Level-{id}");
        let strings = [
            format!("id={id}"),
            format!("cd={cd}"),
            "rm=0a1b2c3d4e5f6071".to_string(),
            "bs=a1b2c3d4e5f6".to_string(),
        ];
        let refs: Vec<&str> = strings.iter().map(String::as_str).collect();
        let txt = txt_frame(&inst, &refs);
        let uuid_frame = mdns_frame(&dns_msg(
            &[],
            &[dns_rr(&dns_name(&[&uuid, "local"]), 1, &IP_A)],
        ));
        let (_, out) = run_an(&[txt, uuid_frame], &[IP_A]);
        let got = txt_strings(out[0].as_ref().unwrap());
        // 12-hex first, 16-hex second, then the two 32-hex values in ascending order.
        assert_eq!(got[3], "bs=000000000001");
        assert_eq!(got[2], "rm=0000000000000002");
        let ph_id = got[0].strip_prefix("id=").unwrap().to_string();
        let ph_cd = got[1].strip_prefix("cd=").unwrap().to_string();
        assert_eq!(ph_id.len(), 32);
        assert_ne!(ph_id, ph_cd);
        let mut counters =
            [ph_id.as_str(), ph_cd.as_str()].map(|t| t.trim_start_matches('0').to_string());
        counters.sort();
        assert_eq!(counters, ["3", "4"]);
        // The UUID label and the instance name carry the same token as id=, dashes kept.
        let want_uuid = format!(
            "{}-{}-{}-{}-{}",
            &ph_id[0..8],
            &ph_id[8..12],
            &ph_id[12..16],
            &ph_id[16..20],
            &ph_id[20..]
        );
        let p = payload_of(out[1].as_ref().unwrap()).to_vec();
        let n = dns_name(&[&want_uuid, "local"]);
        assert!(p.windows(n.len()).any(|w| w == n.as_slice()));
        let walk_txt = payload_of(out[0].as_ref().unwrap()).to_vec();
        let want_inst = format!("Beosound-Level-{ph_id}");
        assert!(walk_txt
            .windows(want_inst.len())
            .any(|w| w == want_inst.as_bytes()));
    }

    #[test]
    fn friendly_names_become_spk_placeholders_and_short_names_warn() {
        let real = jid("6476", "2000007", "41000007");
        let fn_kv = "fn=Atrium".to_string();
        let pn_kv = "pn=Pantry Two".to_string();
        let txt = txt_frame("speaker", &[&fn_kv, &pn_kv, "fn=Den"]);
        let stanza = format!(
            "<p><jid>{real}</jid><friendlyName>Hallway</friendlyName></p><n name='atrium'/>\
             <t>Pantry Two and ATRIUM, Dennis, Den</t>"
        );
        let (an, out) = run_an(&[txt, xmpp_real(stanza.as_bytes())], &[IP_A, IP_B]);
        assert_eq!(
            txt_strings(out[0].as_ref().unwrap()),
            ["fn=SpkAxx", "pn=SpkCxxxxxx", "fn=Den"]
        );
        let text = tcp_text(out[1].as_ref().unwrap());
        assert!(
            text.contains("<friendlyName>SpkBxxx</friendlyName>"),
            "{text}"
        );
        assert!(text.contains("name='SpkAxx'"), "{text}");
        assert!(
            text.contains("SpkCxxxxxx and SpkAxx, Dennis, Den"),
            "{text}"
        );
        assert_eq!(an.warnings.len(), 1);
        assert!(!an.warnings[0].contains("Den"), "warnings carry no value");
    }

    #[test]
    fn provisioning_timestamps_become_a_fixed_string_or_zero_digits() {
        let frame = txt_frame("speaker", &["pt=2031-04-05T06:07:08Z", "pt=1234567"]);
        let (_, out) = run_an(&[frame], &[IP_A]);
        assert_eq!(
            txt_strings(out[0].as_ref().unwrap()),
            ["pt=2000-01-01T00:00:00Z", "pt=0000000"]
        );
    }

    #[test]
    fn the_synthetic_model_9999_jid_is_left_alone() {
        let synthetic = jid("9999", "0000001", "41000009");
        let stanza = format!("<iq from=\"{synthetic}\"/>");
        let (_, out) = run_an(&[xmpp_real(stanza.as_bytes())], &[IP_A, IP_B]);
        assert_eq!(tcp_text(out[0].as_ref().unwrap()), stanza);
    }

    #[test]
    fn text_rewriting_keeps_every_frame_length_and_never_touches_rtp() {
        let real = jid("6476", "2000007", "41000007");
        let stanza = format!("<iq to=\"{real}\" a=\"{}\"/>", ip_text(IP_A));
        let xmpp = xmpp_real(stanza.as_bytes());
        let mut rtp_body = vec![0x80, 97, 0, 1, 0, 0, 0, 1];
        rtp_body.extend_from_slice(real.as_bytes());
        let rtp = udp_frame(MAC_A, MAC_B, IP_A, IP_B, 30_000, 30_000, &rtp_body);
        let (_, out) = run_an(&[xmpp.clone(), rtp.clone()], &[IP_A, IP_B]);
        assert_eq!(out[0].as_ref().unwrap().len(), xmpp.len());
        assert_eq!(payload_of(out[1].as_ref().unwrap()), payload_of(&rtp));
    }

    /// Write a classic pcap of the given frames.
    fn write_test_pcap(path: &Path, frames: &[Vec<u8>]) {
        let mut b = Vec::new();
        b.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        b.extend_from_slice(&[2, 0, 4, 0]);
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(&65_535u32.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        for (i, f) in frames.iter().enumerate() {
            b.extend_from_slice(&(1_700_000_000u32 + i as u32).to_le_bytes());
            b.extend_from_slice(&[0; 4]);
            b.extend_from_slice(&(f.len() as u32).to_le_bytes());
            b.extend_from_slice(&(f.len() as u32).to_le_bytes());
            b.extend_from_slice(f);
        }
        std::fs::write(path, b).unwrap();
    }

    #[test]
    fn a_replacement_that_cannot_keep_the_length_is_an_error_and_leaves_no_output() {
        let dir = std::env::temp_dir().join(format!("beo-anon-len-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (inp, out) = (dir.join("in.pcap"), dir.join("out.pcap"));
        // 1.2.3.4 is seven characters: no placeholder address has that text length.
        let short = [1, 2, 3, 4];
        let frame = udp_frame(MAC_A, MAC_B, short, IP_B, 30_000, 30_000, &[0u8; 20]);
        write_test_pcap(&inp, &[frame]);
        let opts = AnonymizeOptions {
            hosts: vec![Ipv4Addr::from(short), Ipv4Addr::from(IP_B)],
            ..Default::default()
        };
        let err = anonymize_file(&inp, &out, &opts).unwrap_err().to_string();
        assert!(err.contains("text length"), "{err}");
        assert!(!out.exists());
        assert!(same_length("abc", "abd").is_ok());
        assert!(same_length("abc", "ab").is_err());
    }

    #[test]
    fn the_mapping_records_every_text_class_and_the_dns_label_forms() {
        let real = jid("6476", "2000007", "41000007");
        let ip = ip_text(IP_X);
        let strings = [
            "fn=Atrium".to_string(),
            format!("ba={}", octets_text(&MAC_B, ':', true)),
            format!("ip={ip}"),
            "id=9f8e7d6c5b4a39281706f5e4d3c2b1a0".to_string(),
            "pt=2031-04-05T06:07:08Z".to_string(),
        ];
        let refs: Vec<&str> = strings.iter().map(String::as_str).collect();
        let frames = [
            txt_frame("speaker", &refs),
            xmpp_real(format!("<a to=\"{real}\"/>").as_bytes()),
        ];
        let opts = AnonymizeOptions {
            hosts: vec![Ipv4Addr::from(IP_A), Ipv4Addr::from(IP_B)],
            ..Default::default()
        };
        let mut an = Anonymizer::new(&opts);
        for f in &frames {
            let _ = an.scan(f, f.len() as u32, f.len() as u32);
        }
        an.build_tables().unwrap();
        let m = build_mapping(&an, &opts, &AnonymizeReport::default());
        let classes: BTreeSet<&str> = m.replacements.iter().map(|r| r.class.as_str()).collect();
        for want in [
            "jid",
            "item",
            "serial",
            "mac_text",
            "ipv4_text",
            "token",
            "name",
            "timestamp",
        ] {
            assert!(classes.contains(want), "{want} in {classes:?}");
        }
        for r in &m.replacements {
            assert_eq!(r.original.len(), r.placeholder.len(), "{}", r.class);
        }
        let label_form: String = ip
            .split('.')
            .flat_map(|l| std::iter::once(char::from(l.len() as u8)).chain(l.chars()))
            .collect();
        assert!(m.originals.contains(&label_form));
        assert!(m.originals.contains(&ip));
    }

    // ── Foreign mDNS ──────────────────────────────────────────────────────────

    /// A PTR record that lists `instance` under a service type, as a browse answer does.
    fn ptr_to(service: &str, instance: &[&str]) -> Vec<u8> {
        let owner = dns_name(&[service, "_tcp", "local"]);
        dns_rr(&owner, 12, &dns_name(instance))
    }

    fn drops_as_foreign(frame: Vec<u8>) -> bool {
        let out = run(&[frame], &[IP_A]);
        out[0].as_ref().err() == Some(&DropReason::ForeignMdns)
    }

    /// 32 hex digits for a synthetic Cast UUID, assembled from parts.
    fn synthetic_uuid() -> String {
        ["a1b2c3d4", "e5f60718", "293a4b5c", "6d7e8f90"].concat()
    }

    fn dashed(uuid: &str) -> String {
        format!(
            "{}-{}-{}-{}-{}",
            &uuid[0..8],
            &uuid[8..12],
            &uuid[12..16],
            &uuid[16..20],
            &uuid[20..]
        )
    }

    #[test]
    fn foreign_instance_in_a_ptr_target_a_record_name_or_a_question_drops_the_frame() {
        assert_eq!(DropReason::ForeignMdns.as_str(), "foreign_mdns");
        let target = mdns_frame(&dns_msg(
            &[],
            &[ptr_to(
                "_acme",
                &["acmebridge-demo", "_acme", "_tcp", "local"],
            )],
        ));
        let owner = mdns_frame(&dns_msg(
            &[],
            &[dns_rr(
                &dns_name(&["plugdemo-17", "_http", "_tcp", "local"]),
                16,
                &txt_rdata(&["a=b"]),
            )],
        ));
        let mut question = dns_name(&["Demo Player [Test]", "_acme", "_tcp", "local"]);
        question.extend_from_slice(&[0, 12, 0, 1]);
        let question = mdns_frame(&dns_msg(&[question], &[]));
        for frame in [target, owner, question] {
            assert!(drops_as_foreign(frame));
        }
    }

    #[test]
    fn a_label_with_a_dot_is_one_instance_label() {
        let frame = mdns_frame(&dns_msg(
            &[],
            &[ptr_to("_acme", &["demo. player", "_acme", "_tcp", "local"])],
        ));
        assert!(drops_as_foreign(frame));
    }

    #[test]
    fn one_foreign_instance_among_b_and_o_ones_drops_the_whole_frame() {
        let frame = mdns_frame(&dns_msg(
            &[],
            &[
                ptr_to(
                    "_bangolufsen",
                    &["Beosound-Level-12345678", "_bangolufsen", "_tcp", "local"],
                ),
                ptr_to("_http", &["plugdemo-17", "_http", "_tcp", "local"]),
            ],
        ));
        assert!(drops_as_foreign(frame));
    }

    #[test]
    fn b_and_o_instances_service_types_and_hosts_are_kept() {
        let mut frames = vec![
            // The Mozart services: any instance name is a B&O device.
            mdns_frame(&dns_msg(
                &[],
                &[
                    ptr_to("_beocore", &["anything", "_beocore", "_tcp", "local"]),
                    ptr_to(
                        "_speakerlink",
                        &["87654321", "_speakerlink", "_tcp", "local"],
                    ),
                ],
            )),
            // Service types and the DNS-SD meta query are not instances.
            mdns_frame(&dns_msg(
                &[],
                &[
                    dns_rr(
                        &dns_name(&["_services", "_dns-sd", "_udp", "local"]),
                        12,
                        &dns_name(&["_acme", "_tcp", "local"]),
                    ),
                    dns_rr(
                        &dns_name(&["_acme", "_sub", "_http", "_tcp", "local"]),
                        12,
                        &dns_name(&["_other", "_tcp", "local"]),
                    ),
                ],
            )),
            // A host name is not an instance.
            mdns_frame(&dns_msg(
                &[],
                &[dns_rr(&dns_name(&["demohost", "local"]), 1, &IP_A)],
            )),
        ];
        for family in ["Beosound", "Beolab", "Beoplay", "Beovision", "BeoConnect"] {
            let inst = format!("{family}-Model-87654321");
            frames.push(mdns_frame(&dns_msg(
                &[],
                &[ptr_to(
                    "_googlecast",
                    &[&inst, "_googlecast", "_tcp", "local"],
                )],
            )));
        }
        for out in run(&frames, &[IP_A]) {
            assert!(out.is_ok(), "{:?}", out.err());
        }
    }

    #[test]
    fn a_kept_speakers_own_uuid_zone_is_kept_and_another_uuid_is_dropped() {
        let own = synthetic_uuid();
        let other = ["0f1e2d3c", "4b5a6978", "8796a5b4", "c3d2e1f0"].concat();
        let cast = mdns_frame(&dns_msg(
            &[],
            &[ptr_to(
                "_googlecast",
                &[
                    &format!("Beosound-Level-{own}"),
                    "_googlecast",
                    "_tcp",
                    "local",
                ],
            )],
        ));
        let zone = |uuid: &str| {
            mdns_frame(&dns_msg(
                &[],
                &[ptr_to(
                    "_googlezone",
                    &[&dashed(uuid), "_googlezone", "_tcp", "local"],
                )],
            ))
        };
        let out = run(&[cast, zone(&own), zone(&other)], &[IP_A]);
        assert!(out[0].is_ok());
        assert!(out[1].is_ok(), "{:?}", out[1].as_ref().err());
        assert_eq!(out[2].as_ref().err(), Some(&DropReason::ForeignMdns));
    }

    #[test]
    fn a_uuid_zone_without_a_matching_b_and_o_instance_is_dropped() {
        let frame = mdns_frame(&dns_msg(
            &[],
            &[ptr_to(
                "_googlezone",
                &[&dashed(&synthetic_uuid()), "_googlezone", "_tcp", "local"],
            )],
        ));
        assert!(drops_as_foreign(frame));
    }

    #[test]
    fn a_uuid_named_by_a_frame_of_an_unselected_host_is_not_owned() {
        let own = synthetic_uuid();
        let announce = udp_frame(
            MAC_B,
            MCAST_MAC,
            IP_X,
            MCAST_IP,
            5353,
            5353,
            &dns_msg(
                &[],
                &[ptr_to(
                    "_googlecast",
                    &[
                        &format!("Beosound-Level-{own}"),
                        "_googlecast",
                        "_tcp",
                        "local",
                    ],
                )],
            ),
        );
        let zone = mdns_frame(&dns_msg(
            &[],
            &[ptr_to(
                "_googlezone",
                &[&dashed(&own), "_googlezone", "_tcp", "local"],
            )],
        ));
        let out = run(&[announce, zone], &[IP_A]);
        assert_eq!(out[1].as_ref().err(), Some(&DropReason::ForeignMdns));
    }

    #[test]
    fn audit_flags_a_foreign_instance_name_without_printing_it() {
        let foreign = mdns_frame_ph(&dns_msg(
            &[],
            &[ptr_to(
                "_acme",
                &["acmebridge-demo", "_acme", "_tcp", "local"],
            )],
        ));
        let bo = mdns_frame_ph(&dns_msg(
            &[],
            &[ptr_to(
                "_googlecast",
                &[
                    "Beosound-Level-00000000000000000000000000000001",
                    "_googlecast",
                    "_tcp",
                    "local",
                ],
            )],
        ));
        // A UUID instance is left to the token check: placeholders pass.
        let uuid = mdns_frame_ph(&dns_msg(
            &[],
            &[ptr_to(
                "_googlezone",
                &[
                    "00000000-0000-0000-0000-000000000001",
                    "_googlezone",
                    "_tcp",
                    "local",
                ],
            )],
        ));
        let found = audit_frames(&[bo.clone(), uuid, foreign, bo], None);
        assert_eq!(classes(&found), ["foreign_mdns"]);
        assert_eq!(found[0].frame, 3);
        assert_eq!(found[0].offset, ETH_LEN + 20 + 8);
        assert!(!found[0].to_string().contains("acmebridge"));
    }
}
