//! beo-discover — Discover B&O Mozart speakers on the local network.
//!
//! Subcommands:
//! - `scan` — Scan via mDNS and list discovered speakers
//! - `info` — Query a specific speaker's REST API for details
//! - `probe` — Check, without audio or a session, whether speakers answer a multicast mDNS query

use std::collections::hash_map::RandomState;
use std::collections::HashSet;
use std::hash::{BuildHasher, Hasher};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use mdns_sd::{ServiceDaemon, ServiceEvent};
use serde::Serialize;

use beo_tools::{
    attach_firmware, avahi_browse, avahi_browse_beocore, firmware_from_records,
    is_self_advertisement, resolve_speaker_ip, DiscoveredSpeaker, FirmwareInfo,
};

// ── CLI types ─────────────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(
    name = "beo-discover",
    about = "Discover B&O Mozart speakers on the local network"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan for B&O Mozart speakers via mDNS
    Scan {
        /// Output structured JSON instead of human-readable text
        #[arg(long)]
        json: bool,
        /// Scan timeout in seconds
        #[arg(long, default_value = "10")]
        timeout: u64,
    },
    /// Query a specific speaker's REST API for details
    Info {
        /// Speaker IP address
        #[arg(long)]
        ip: Option<String>,
        /// Speaker name for mDNS lookup
        #[arg(long)]
        name: Option<String>,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Check whether speakers answer a multicast mDNS query (no audio, no session)
    ///
    /// Exit codes: 0 responders found, 1 socket or send error, 3 no responder within
    /// the timeout (2 is clap's usage-error code).
    Probe {
        /// Seconds to wait for replies
        #[arg(long, default_value = "3")]
        timeout: u64,
        /// Local IPv4 address of the interface that sends the query (multi-homed hosts)
        #[arg(long)]
        interface: Option<Ipv4Addr>,
        /// Output structured JSON instead of human-readable text
        #[arg(long)]
        json: bool,
    },
}

// ── Data structures ───────────────────────────────────────────────────────────

/// Basic speaker information returned by the `scan` subcommand.
///
/// JSON keys: exactly `hostname`, `ip`, `jid`, `firmware`. `firmware` is the `fv`
/// TXT value of the speaker's `_bangolufsen._tcp` record and is always serialised
/// (`null` when the device does not advertise it).
#[derive(Serialize, serde::Deserialize)]
struct SpeakerInfo {
    hostname: String,
    ip: String,
    jid: String,
    firmware: Option<String>,
}

impl From<DiscoveredSpeaker> for SpeakerInfo {
    fn from(s: DiscoveredSpeaker) -> Self {
        SpeakerInfo {
            hostname: s.hostname,
            ip: s.ip,
            jid: s.jid,
            firmware: s.firmware,
        }
    }
}

/// Extended speaker information returned by the `info` subcommand.
///
/// Populated from the speaker's `GET /api/v1/beolink/self` REST endpoint.
#[derive(Serialize)]
struct SpeakerDetail {
    hostname: String,
    ip: String,
    jid: String,
    friendly_name: String,
    /// Full raw REST response (included in JSON mode only)
    #[serde(skip_serializing_if = "Option::is_none")]
    raw: Option<serde_json::Value>,
}

// ── scan subcommand ───────────────────────────────────────────────────────────

/// Scan the local network for B&O Mozart speakers via mDNS.
///
/// Browses `_beocore._tcp.local.` (identity) and `_bangolufsen._tcp.local.`
/// (firmware, TXT `fv`) for `timeout` seconds. Status messages go to stderr; data
/// output (human-readable or JSON) goes to stdout.
async fn scan(json: bool, timeout: u64) -> anyhow::Result<()> {
    eprintln!("Scanning for speakers ({}s timeout)...", timeout);

    let daemon =
        ServiceDaemon::new().map_err(|e| anyhow::anyhow!("Failed to create mDNS daemon: {}", e))?;
    let core_rx = daemon
        .browse("_beocore._tcp.local.")
        .map_err(|e| anyhow::anyhow!("Failed to browse _beocore._tcp: {}", e))?;
    let bo_rx = daemon
        .browse("_bangolufsen._tcp.local.")
        .map_err(|e| anyhow::anyhow!("Failed to browse _bangolufsen._tcp: {}", e))?;

    let deadline = std::time::Instant::now() + Duration::from_secs(timeout);
    let mut seen = HashSet::new();
    let mut speakers: Vec<DiscoveredSpeaker> = Vec::new();
    let mut firmware: Vec<FirmwareInfo> = Vec::new();

    // Both receivers are drained within the same deadline, alternating short waits.
    while std::time::Instant::now() < deadline {
        if let Ok(ServiceEvent::ServiceResolved(info)) =
            core_rx.recv_timeout(Duration::from_millis(500))
        {
            let fullname = info.get_fullname().to_string();
            if seen.insert(fullname) {
                let ip = pick_ip(&info).unwrap_or_else(|| "?".to_string());
                let prop = |key: &str| {
                    info.get_properties()
                        .iter()
                        .find(|p| p.key() == key)
                        .map(|p| p.val_str().to_string())
                };
                speakers.push(DiscoveredSpeaker {
                    hostname: info.get_hostname().trim_end_matches('.').to_string(),
                    ip,
                    jid: prop("jid").unwrap_or_else(|| "?".to_string()),
                    name: prop("name"),
                    firmware: None,
                });
            }
        }
        if let Ok(ServiceEvent::ServiceResolved(info)) =
            bo_rx.recv_timeout(Duration::from_millis(500))
        {
            let fv = info
                .get_properties()
                .iter()
                .find(|p| p.key() == "fv")
                .map(|p| p.val_str().to_string())
                .filter(|v| !v.is_empty());
            if let (Some(firmware_version), Some(ip)) = (fv, pick_ip(&info)) {
                firmware.push(FirmwareInfo {
                    hostname: info.get_hostname().trim_end_matches('.').to_string(),
                    ip,
                    firmware: firmware_version,
                });
            }
        }
    }

    // Shut down daemon before printing results — prevents process hang (Pitfall 4).
    daemon.shutdown().ok();

    // Always merge avahi-browse results. Observed on 2026-11-29: on a Linux host
    // running avahi-daemon the in-process mdns-sd browse reported no speakers while
    // avahi-browse listed every B&O device; the cause was not investigated (see
    // docs/mdns-services.md, "Platform Limitation"). avahi-browse asks the running
    // daemon. We merge (union by JID) rather than only falling back on empty, so a
    // partial mdns-sd result does not hide the speakers avahi can see. No-op on
    // hosts without avahi-browse (e.g. macOS), where mdns-sd is the working path.
    let mut have: HashSet<String> = speakers.iter().map(|s| s.jid.clone()).collect();
    let mut added_via_avahi = 0usize;
    for s in avahi_browse_beocore() {
        if have.insert(s.jid.clone()) {
            speakers.push(s);
            added_via_avahi += 1;
        }
    }
    if added_via_avahi > 0 {
        eprintln!(
            "avahi-browse contributed {} speaker(s) that mdns-sd missed.",
            added_via_avahi
        );
    }
    firmware.extend(firmware_from_records(&avahi_browse(
        "_bangolufsen._tcp",
        Duration::from_secs(5),
    )));

    // Drop our own advertised leader service (see `is_self_advertisement`): a
    // discovery tool must not list itself as a speaker.
    speakers.retain(|s| !is_self_advertisement(&s.jid, &s.ip));

    // Firmware comes from the speaker's `_bangolufsen._tcp` record, joined to the
    // `_beocore._tcp` speaker by hostname, then IP. Advertised by the device, not verified.
    attach_firmware(&mut speakers, &firmware);

    let speakers: Vec<SpeakerInfo> = speakers.into_iter().map(SpeakerInfo::from).collect();

    // Lock stdout only now: never held across an `.await`.
    write_scan(&mut std::io::stdout().lock(), &speakers, json)
}

/// Write the scan result (JSON for `--json`, otherwise the human-readable list) to `out`.
fn write_scan(
    out: &mut impl std::io::Write,
    speakers: &[SpeakerInfo],
    json: bool,
) -> anyhow::Result<()> {
    if json {
        // JSON to stdout — enables: beo-discover scan --json | jq .
        writeln!(out, "{}", serde_json::to_string_pretty(speakers)?)?;
    } else if speakers.is_empty() {
        writeln!(
            out,
            "No speakers found. Are your B&O devices on the same network?\n\
             On Linux, discovery uses avahi-browse when avahi-daemon is running — \
             install avahi-utils if `avahi-browse` is missing."
        )?;
    } else {
        writeln!(out, "Found {} speaker(s):\n", speakers.len())?;
        for s in speakers {
            writeln!(out, "  {} ({})", s.hostname, s.ip)?;
            writeln!(out, "  JID: {}", s.jid)?;
            writeln!(
                out,
                "  Firmware: {}",
                s.firmware.as_deref().unwrap_or("unknown")
            )?;
            writeln!(out)?;
        }
    }
    Ok(())
}

/// IPv4-preferring address selection for a resolved mdns-sd service.
fn pick_ip(info: &mdns_sd::ResolvedService) -> Option<String> {
    let addrs: Vec<_> = info.get_addresses().iter().collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .map(|a| a.to_string())
}

// ── info subcommand ───────────────────────────────────────────────────────────

/// Query a specific speaker's REST API for details.
///
/// Uses `--ip` directly or resolves `--name` via mDNS. Queries
/// `GET http://{ip}/api/v1/beolink/self` with a 3-second timeout.
/// Status messages go to stderr; data output goes to stdout.
async fn info_cmd(ip: Option<String>, name: Option<String>, json: bool) -> anyhow::Result<()> {
    let speaker_ip = resolve_speaker_ip(ip.as_deref(), name.as_deref()).await?;

    let url = format!("http://{}/api/v1/beolink/self", speaker_ip);
    // 3-second timeout prevents hanging on unresponsive speakers.
    let resp = reqwest::Client::new()
        .get(&url)
        .timeout(Duration::from_secs(3))
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to connect to {}: {}", url, e))?
        .json::<serde_json::Value>()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to parse speaker response: {}", e))?;

    let jid = resp["jid"].as_str().unwrap_or("?").to_string();
    let friendly_name = resp["friendlyName"].as_str().unwrap_or("?").to_string();

    let hostname = resp["hostname"]
        .as_str()
        .or_else(|| resp["name"].as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{}.local", speaker_ip.replace('.', "-")));

    let detail = SpeakerDetail {
        hostname,
        ip: speaker_ip.clone(),
        jid: jid.clone(),
        friendly_name: friendly_name.clone(),
        raw: if json { Some(resp) } else { None },
    };

    write_info(&mut std::io::stdout().lock(), &detail, json)
}

/// Write the info result (JSON for `--json`, otherwise two lines) to `out`.
fn write_info(
    out: &mut impl std::io::Write,
    detail: &SpeakerDetail,
    json: bool,
) -> anyhow::Result<()> {
    if json {
        writeln!(out, "{}", serde_json::to_string_pretty(detail)?)?;
    } else {
        writeln!(out, "Speaker: {} ({})", detail.friendly_name, detail.ip)?;
        writeln!(out, "JID: {}", detail.jid)?;
    }
    Ok(())
}

// ── probe subcommand ──────────────────────────────────────────────────────────

/// mDNS multicast group and port (RFC 6762).
const MDNS_TARGET: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353);
/// Service name the probe asks for; every Mozart speaker advertises it.
const PROBE_QNAME: &str = "_beocore._tcp.local";
/// Upper bound for pointer jumps while decoding a name (guards against loops).
const MAX_NAME_JUMPS: usize = 10;
/// DNS names are at most 255 bytes on the wire.
const MAX_NAME_LEN: usize = 255;

/// One host that answered the probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ProbeReply {
    ip: Ipv4Addr,
    /// ANCOUNT of the reply
    answers: u16,
    /// PTR targets decoded from the answer section (empty when decoding failed)
    instances: Vec<String>,
}

/// Result of one probe run.
#[derive(Debug, Default)]
struct ProbeOutcome {
    responders: Vec<ProbeReply>,
    /// Local address the query was sent from (for the human-readable line)
    local_addr: Option<SocketAddr>,
}

/// Build a legacy-unicast mDNS PTR query (QU bit clear, one question).
fn build_ptr_query(id: u16, qname: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(18 + qname.len());
    q.extend_from_slice(&id.to_be_bytes());
    // flags = 0 (standard query), QDCOUNT = 1, ANCOUNT = NSCOUNT = ARCOUNT = 0
    q.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in qname.split('.').filter(|l| !l.is_empty()) {
        // Labels are at most 63 bytes; the fixed probe name is far below that.
        q.push(label.len().min(63) as u8);
        q.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    q.push(0);
    // QTYPE = PTR (12), QCLASS = IN (1) with the unicast-response bit clear
    q.extend_from_slice(&[0x00, 0x0c, 0x00, 0x01]);
    q
}

/// Per-run query ID without a random-number dependency: the standard library's
/// randomly keyed hasher fed with the clock and the process id.
fn probe_query_id() -> u16 {
    let mut h = RandomState::new().build_hasher();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.write_u128(nanos);
    h.write_u32(std::process::id());
    (h.finish() & 0xffff) as u16
}

/// Decode a DNS name starting at `start`, following compression pointers.
///
/// Returns the dotted name and the offset just after the name in the original
/// (non-pointer) position. Bounded: at most `MAX_NAME_JUMPS` jumps, `MAX_NAME_LEN`
/// bytes, every read checked. `None` on any problem.
fn read_name(d: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut end_after: Option<usize> = None;
    let mut jumps = 0usize;
    let mut name = String::new();
    loop {
        let len = *d.get(pos)? as usize;
        if len == 0 {
            if end_after.is_none() {
                end_after = Some(pos + 1);
            }
            break;
        }
        match len & 0xc0 {
            0xc0 => {
                let lo = *d.get(pos + 1)? as usize;
                if end_after.is_none() {
                    end_after = Some(pos + 2);
                }
                jumps += 1;
                if jumps > MAX_NAME_JUMPS {
                    return None;
                }
                pos = ((len & 0x3f) << 8) | lo;
            }
            0x00 => {
                let label = d.get(pos + 1..pos + 1 + len)?;
                if name.len() + len + 1 > MAX_NAME_LEN {
                    return None;
                }
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&String::from_utf8_lossy(label));
                pos += 1 + len;
            }
            _ => return None,
        }
    }
    Some((name, end_after?))
}

/// Skip the question section; returns the offset of the first answer record.
fn skip_questions(d: &[u8], qdcount: u16) -> Option<usize> {
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_name(d, pos)?;
        pos = next.checked_add(4)?;
        if pos > d.len() {
            return None;
        }
    }
    Some(pos)
}

/// Collect PTR targets from the answer section; any decoding problem stops early.
fn read_ptr_instances(d: &[u8], qdcount: u16, ancount: u16) -> Vec<String> {
    let mut out = Vec::new();
    let Some(mut pos) = skip_questions(d, qdcount) else {
        return out;
    };
    for _ in 0..ancount {
        let Some((_, after_name)) = read_name(d, pos) else {
            break;
        };
        let Some(fixed) = d.get(after_name..after_name + 10) else {
            break;
        };
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let rdlen = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        let rdata = after_name + 10;
        if rdata + rdlen > d.len() {
            break;
        }
        if rtype == 12 {
            if let Some((target, _)) = read_name(d, rdata) {
                out.push(target);
            }
        }
        pos = rdata + rdlen;
    }
    out
}

/// Parse a datagram received by the probe. `None` unless it is a response (QR set)
/// carrying `id`. The source IP is filled in by the caller. Never panics.
fn parse_probe_reply(id: u16, datagram: &[u8]) -> Option<ProbeReply> {
    if datagram.len() < 12 {
        return None;
    }
    if u16::from_be_bytes([datagram[0], datagram[1]]) != id || datagram[2] & 0x80 == 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([datagram[4], datagram[5]]);
    let ancount = u16::from_be_bytes([datagram[6], datagram[7]]);
    Some(ProbeReply {
        ip: Ipv4Addr::UNSPECIFIED,
        answers: ancount,
        instances: read_ptr_instances(datagram, qdcount, ancount),
    })
}

/// Send one legacy-unicast PTR query to `target` and collect replies until `timeout`.
///
/// The socket binds an ephemeral port (never 5353), so responders reply by unicast
/// (RFC 6762 section 6.7). Blocking; call from `spawn_blocking`.
fn run_probe(
    target: SocketAddrV4,
    interface: Option<Ipv4Addr>,
    timeout: Duration,
) -> anyhow::Result<ProbeOutcome> {
    use socket2::{Domain, Protocol, Socket, Type};

    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| anyhow::anyhow!("create UDP socket: {e}"))?;
    sock.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())
        .map_err(|e| anyhow::anyhow!("bind ephemeral UDP port: {e}"))?;
    sock.set_multicast_ttl_v4(255)
        .map_err(|e| anyhow::anyhow!("set multicast TTL: {e}"))?;
    if let Some(ifc) = interface {
        sock.set_multicast_if_v4(&ifc)
            .map_err(|e| anyhow::anyhow!("set outgoing multicast interface {ifc}: {e}"))?;
    }
    let sock: UdpSocket = sock.into();
    let local_addr = sock.local_addr().ok();

    let id = probe_query_id();
    sock.send_to(&build_ptr_query(id, PROBE_QNAME), target)
        .map_err(|e| anyhow::anyhow!("send query to {target}: {e}"))?;

    let deadline = Instant::now() + timeout;
    let mut responders: Vec<ProbeReply> = Vec::new();
    let mut buf = [0u8; 9000];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        sock.set_read_timeout(Some(remaining))
            .map_err(|e| anyhow::anyhow!("set read timeout: {e}"))?;
        match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(src))) => {
                if let Some(mut reply) = parse_probe_reply(id, &buf[..n]) {
                    reply.ip = *src.ip();
                    if !responders.iter().any(|r| r.ip == reply.ip) {
                        responders.push(reply);
                    }
                }
            }
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break
            }
            Err(e) => return Err(anyhow::anyhow!("receive reply: {e}")),
        }
    }
    Ok(ProbeOutcome {
        responders,
        local_addr,
    })
}

/// JSON shape printed by `probe --json`.
#[derive(Serialize)]
struct ProbeReport<'a> {
    query: &'a str,
    timeout_s: u64,
    responders: &'a [ProbeReply],
}

/// Run the probe and print the result. Exits 3 when no responder answered.
///
/// Status goes to stderr in JSON mode so stdout stays machine-readable.
async fn probe_cmd(timeout: u64, interface: Option<Ipv4Addr>, json: bool) -> anyhow::Result<()> {
    let outcome = tokio::task::spawn_blocking(move || {
        run_probe(MDNS_TARGET, interface, Duration::from_secs(timeout))
    })
    .await
    .map_err(|e| anyhow::anyhow!("probe task failed: {e}"))??;

    // A reader that closes the pipe early is not an error; the exit code below still applies.
    beo_tools::quiet_on_broken_pipe(write_probe(
        &mut std::io::stdout().lock(),
        &outcome,
        timeout,
        json,
    ))?;

    if outcome.responders.is_empty() {
        // clap uses exit code 2 for usage errors, so "no responder" is 3.
        std::process::exit(3);
    }
    Ok(())
}

/// Write the probe result (JSON for `--json`, otherwise the report lines) to `out`.
fn write_probe(
    out: &mut impl std::io::Write,
    outcome: &ProbeOutcome,
    timeout: u64,
    json: bool,
) -> anyhow::Result<()> {
    if json {
        let report = ProbeReport {
            query: PROBE_QNAME,
            timeout_s: timeout,
            responders: &outcome.responders,
        };
        writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        let from = outcome
            .local_addr
            .map(|a| a.to_string())
            .unwrap_or_else(|| "?".to_string());
        writeln!(
            out,
            "Sent PTR query for {PROBE_QNAME} to {MDNS_TARGET} from {from}"
        )?;
        if outcome.responders.is_empty() {
            writeln!(out, "No responder within {timeout} s")?;
        } else {
            for r in &outcome.responders {
                let inst = if r.instances.is_empty() {
                    "-".to_string()
                } else {
                    r.instances.join(", ")
                };
                writeln!(
                    out,
                    "  {}  answers: {}  instances: {}",
                    r.ip, r.answers, inst
                )?;
            }
        }
    }
    Ok(())
}

// ── main ──────────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Tracing goes to stderr so stdout stays clean for JSON output.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Scan { json, timeout } => {
            beo_tools::quiet_on_broken_pipe(scan(json, timeout).await)?
        }
        Commands::Info { ip, name, json } => {
            beo_tools::quiet_on_broken_pipe(info_cmd(ip, name, json).await)?
        }
        Commands::Probe {
            timeout,
            interface,
            json,
        } => beo_tools::quiet_on_broken_pipe(probe_cmd(timeout, interface, json).await)?,
    }
    Ok(())
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Writer that always fails as a closed pipe would.
    struct ClosedPipe;

    impl std::io::Write for ClosedPipe {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
    }

    #[test]
    fn output_quiet_on_closed_pipe() {
        let speakers = vec![SpeakerInfo {
            hostname: "beosound-level.local".to_string(),
            ip: "192.168.1.10".to_string(),
            jid: "6476.0000001.12345678@products.bang-olufsen.com".to_string(),
            firmware: None,
        }];
        let raw = write_scan(&mut ClosedPipe, &speakers, false);
        assert!(raw.is_err(), "a closed pipe must surface as an error");
        assert!(
            beo_tools::quiet_on_broken_pipe(raw).is_ok(),
            "BrokenPipe must end the command quietly"
        );

        let mut buf: Vec<u8> = Vec::new();
        write_scan(&mut buf, &speakers, false).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(
            text.starts_with("Found 1 speaker(s):\n\n  beosound-level.local (192.168.1.10)\n"),
            "unexpected scan text: {text:?}"
        );
        assert!(text.contains("  Firmware: unknown\n"));
    }

    #[test]
    fn test_speaker_info_json_has_required_fields() {
        let speaker = SpeakerInfo {
            hostname: "beosound-level.local".to_string(),
            ip: "192.168.1.10".to_string(),
            jid: "6476.0000001.12345678@products.bang-olufsen.com".to_string(),
            firmware: Some("6.5.0.26".to_string()),
        };
        let json = serde_json::to_string(&speaker).unwrap();
        assert!(
            json.contains("\"hostname\""),
            "JSON must contain 'hostname' field"
        );
        assert!(json.contains("\"ip\""), "JSON must contain 'ip' field");
        assert!(json.contains("\"jid\""), "JSON must contain 'jid' field");
        assert!(
            json.contains("\"firmware\":\"6.5.0.26\""),
            "JSON must contain 'firmware' field"
        );
    }

    #[test]
    fn test_speaker_info_json_has_firmware_key_even_when_unknown() {
        let speaker = SpeakerInfo {
            hostname: "beosound-level.local".to_string(),
            ip: "192.168.1.10".to_string(),
            jid: "6476.0000001.12345678@products.bang-olufsen.com".to_string(),
            firmware: None,
        };
        let v: serde_json::Value = serde_json::to_value(&speaker).unwrap();
        let obj = v.as_object().unwrap();
        assert_eq!(obj.len(), 4, "exactly hostname, ip, jid, firmware: {obj:?}");
        assert!(
            obj.contains_key("firmware"),
            "firmware key must always be present"
        );
        assert!(
            obj["firmware"].is_null(),
            "unknown firmware serialises as null"
        );
    }

    #[test]
    fn test_speaker_info_serialization_roundtrip() {
        let original = SpeakerInfo {
            hostname: "beosound-emerge.local".to_string(),
            ip: "192.168.1.20".to_string(),
            jid: "2738.0000001.87654321@products.bang-olufsen.com".to_string(),
            firmware: None,
        };
        let json = serde_json::to_string(&original).unwrap();
        let deserialized: SpeakerInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(original.hostname, deserialized.hostname);
        assert_eq!(original.ip, deserialized.ip);
        assert_eq!(original.jid, deserialized.jid);
        assert_eq!(original.firmware, deserialized.firmware);
    }

    // ── probe tests ───────────────────────────────────────────────────────────

    /// Reply with one PTR answer; the answer owner and the PTR target use
    /// compression pointers into the question name / a label sequence.
    fn probe_sample_reply(id: u16) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&id.to_be_bytes());
        d.extend_from_slice(&[0x84, 0x00, 0, 1, 0, 1, 0, 0, 0, 0]);
        // question at offset 12: _beocore._tcp.local PTR IN
        d.extend_from_slice(b"\x08_beocore\x04_tcp\x05local\x00");
        d.extend_from_slice(&[0x00, 0x0c, 0x00, 0x01]);
        // answer: owner = pointer to offset 12, PTR IN, ttl, rdlength, rdata
        d.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x0c, 0x00, 0x01, 0, 0, 0x11, 0x94]);
        let rdata: &[u8] = b"\x05unit1\xc0\x0c"; // unit1 + pointer to _beocore._tcp.local
        d.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        d.extend_from_slice(rdata);
        d
    }

    #[test]
    fn probe_query_bytes_match_documented_packet() {
        let expected = "424200000001000000000000085f62656f636f7265045f746370056c6f63616c00000c0001";
        let got: String = build_ptr_query(0x4242, "_beocore._tcp.local")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn probe_parse_reply_with_compressed_ptr() {
        let r = parse_probe_reply(0x1234, &probe_sample_reply(0x1234)).expect("valid reply");
        assert_eq!(r.answers, 1);
        assert_eq!(r.instances, vec!["unit1._beocore._tcp.local".to_string()]);
    }

    #[test]
    fn probe_rejects_wrong_id_query_and_short_datagram() {
        let reply = probe_sample_reply(0x1234);
        assert!(parse_probe_reply(0x9999, &reply).is_none(), "wrong ID");
        let mut query = reply.clone();
        query[2] &= 0x7f;
        assert!(parse_probe_reply(0x1234, &query).is_none(), "QR clear");
        assert!(parse_probe_reply(0x1234, &[0x12, 0x34, 0x80, 0, 0]).is_none());
        assert!(parse_probe_reply(0x1234, &[]).is_none());
    }

    #[test]
    fn probe_pointer_loop_keeps_responder_without_instances() {
        let mut d = Vec::new();
        d.extend_from_slice(&0x1234u16.to_be_bytes());
        d.extend_from_slice(&[0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]);
        // answer owner at offset 12 points to itself
        d.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x0c, 0x00, 0x01, 0, 0, 0, 1, 0, 0]);
        let r = parse_probe_reply(0x1234, &d).expect("QR+ID are valid");
        assert_eq!(r.answers, 1);
        assert!(r.instances.is_empty());
        assert!(read_name(&d, 12).is_none(), "loop must be rejected");
    }

    #[test]
    fn probe_truncated_and_garbage_never_panic() {
        let reply = probe_sample_reply(0x1234);
        for cut in 0..reply.len() {
            let _ = parse_probe_reply(0x1234, &reply[..cut]);
        }
        let mut junk = vec![0xffu8; 64];
        junk[0] = 0x12;
        junk[1] = 0x34;
        let _ = parse_probe_reply(0x1234, &junk);
    }

    #[test]
    fn probe_query_id_does_not_panic() {
        let _ = probe_query_id();
        let _ = probe_query_id();
    }

    #[test]
    fn probe_loopback_end_to_end() {
        let responder = UdpSocket::bind("127.0.0.1:0").unwrap();
        responder
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let target = match responder.local_addr().unwrap() {
            SocketAddr::V4(a) => a,
            SocketAddr::V6(_) => unreachable!(),
        };
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, src) = responder.recv_from(&mut buf).unwrap();
            assert!(n >= 12);
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            // a reply with the wrong ID must be ignored by the probe
            responder
                .send_to(&probe_sample_reply(id.wrapping_add(1)), src)
                .unwrap();
            responder.send_to(&probe_sample_reply(id), src).unwrap();
        });
        let outcome = run_probe(target, None, Duration::from_millis(800)).unwrap();
        handle.join().unwrap();
        assert_eq!(outcome.responders.len(), 1);
        assert_eq!(outcome.responders[0].ip, Ipv4Addr::LOCALHOST);
        assert_eq!(outcome.responders[0].answers, 1);
    }

    #[test]
    fn probe_loopback_no_responder_is_empty() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = match silent.local_addr().unwrap() {
            SocketAddr::V4(a) => a,
            SocketAddr::V6(_) => unreachable!(),
        };
        let outcome = run_probe(target, None, Duration::from_millis(200)).unwrap();
        assert!(outcome.responders.is_empty());
    }
}
