//! beo-pcap — Analyze B&O Mozart protocol pcap files.
//!
//! Subcommands:
//! - `decode` — Print one line per packet with protocol, ports, and key fields
//! - `stats`  — Print session statistics: duration, packet counts, RTP jitter
//! - `anonymize` — Reduce a capture to Mozart protocol traffic with placeholder identifiers
//! - `audit` — Look for identifiers that should not be in a capture (exit 0 clean, 1 findings)
//!
//! Requires the `pcap-analysis` feature flag and libpcap-dev at build time.

use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use etherparse::SlicedPacket;
use pcap::Capture;
use serde::Serialize;

// ── Port and protocol constants (imported from beo-mozart) ───────────────────

use beo_mozart::ptp_master::{
    ptp_msg_type_name, PTP_EVENT_PORT as PORT_PTP_EVENT, PTP_GENERAL_PORT as PORT_PTP_GENERAL,
};
use beo_mozart::sptp::SPTP_PORT as PORT_SPTP;

/// Nominal inter-packet interval for RTP/BEDE at 100 pps (10 ms = 10_000 us).
const RTP_FRAME_US: i64 = 10_000;

// ── CLI types ─────────────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(name = "beo-pcap", about = "Analyze B&O Mozart protocol pcap files")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Print one line per packet: protocol, ports, sequence, and key fields
    Decode {
        /// Path to the .pcap file
        file: PathBuf,
        /// Output each packet as a JSON object (NDJSON, one per line)
        #[arg(long)]
        json: bool,
    },
    /// Print session statistics: duration, packet counts, protocol breakdown, RTP jitter
    Stats {
        /// Path to the .pcap file
        file: PathBuf,
    },
    /// Write a shareable copy of a capture: only Mozart protocol traffic, placeholder identifiers
    Anonymize {
        /// Path to the raw .pcap file
        input: PathBuf,
        /// Path of the anonymized .pcap file to create
        output: PathBuf,
        /// Host whose traffic is kept (repeatable; default: every host sending from a B&O hardware address)
        #[arg(long = "host")]
        hosts: Vec<Ipv4Addr>,
        /// Also keep this UDP/TCP port (repeatable; 1900 is refused because SSDP carries serial numbers)
        #[arg(long = "keep-port")]
        keep_ports: Vec<u16>,
        /// Write the private original-to-placeholder mapping here (never publish it)
        #[arg(long)]
        mapping: Option<PathBuf>,
        /// Write every self-audit finding here with its input frame number, protocol, class,
        /// offset and matched bytes (private, mode 0600: it holds real identifiers, never publish it)
        #[arg(long = "findings-report")]
        findings_report: Option<PathBuf>,
    },
    /// Look for identifiers that should not be in a shared capture; exit 0 when clean, 1 with findings
    Audit {
        /// Path to the .pcap file to audit
        file: PathBuf,
        /// Also look for every original value listed in this private mapping (from `anonymize --mapping`)
        #[arg(long)]
        mapping: Option<PathBuf>,
    },
}

// ── Packet classification ─────────────────────────────────────────────────────

/// Classify a UDP packet by port and payload bytes.
///
/// Priority: port-based classification first (SPTP, PTP-Event, PTP-General),
/// then payload inspection for RTP/BEDE (PT=97).
fn classify_packet(src_port: u16, dst_port: u16, payload: &[u8]) -> &'static str {
    if src_port == PORT_SPTP || dst_port == PORT_SPTP {
        return "SPTP";
    }
    if src_port == PORT_PTP_EVENT || dst_port == PORT_PTP_EVENT {
        return "PTP-Event";
    }
    if src_port == PORT_PTP_GENERAL || dst_port == PORT_PTP_GENERAL {
        return "PTP-General";
    }
    // RTP/BEDE: payload type field is byte[1] & 0x7F.
    if payload.len() >= 2 && payload[1] & 0x7F == 97 {
        return "RTP/BEDE";
    }
    "Unknown"
}

// ── Detail extraction ─────────────────────────────────────────────────────────

/// Human-readable detail string for a packet based on its protocol class.
fn packet_detail(protocol: &str, payload: &[u8]) -> String {
    match protocol {
        "SPTP" => {
            // Sequence number at bytes [30..32] big-endian u16.
            if payload.len() >= 32 {
                let seq = u16::from_be_bytes([payload[30], payload[31]]);
                format!("seq={}", seq)
            } else {
                format!("len_too_short={}", payload.len())
            }
        }
        "PTP-Event" | "PTP-General" => {
            // Message type in lower nibble of byte[0].
            if payload.is_empty() {
                "empty".to_string()
            } else {
                let msg_type = payload[0] & 0x0F;
                let name = ptp_msg_type_name(msg_type);
                format!("msg_type=0x{:02X}({})", msg_type, name)
            }
        }
        "RTP/BEDE" => {
            // seq at bytes [2..4], timestamp at bytes [4..8].
            if payload.len() >= 8 {
                let seq = u16::from_be_bytes([payload[2], payload[3]]);
                let ts = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                format!("seq={} ts={}", seq, ts)
            } else {
                format!("len_too_short={}", payload.len())
            }
        }
        _ => {
            // Unknown: show first 8 bytes as hex.
            let n = payload.len().min(8);
            let hex: Vec<String> = payload[..n].iter().map(|b| format!("{:02x}", b)).collect();
            format!("first8=[{}]", hex.join(" "))
        }
    }
}

// ── NDJSON record ─────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct PacketRecord<'a> {
    pkt: u64,
    protocol: &'a str,
    src_port: u16,
    dst_port: u16,
    len: usize,
    detail: String,
}

// ── decode subcommand ─────────────────────────────────────────────────────────

fn run_decode(file: PathBuf, json: bool) -> anyhow::Result<()> {
    let mut cap = Capture::from_file(&file)
        .map_err(|e| anyhow::anyhow!("Failed to open {:?}: {}", file, e))?;

    let mut pkt_num: u64 = 0;
    let mut out = io::BufWriter::new(io::stdout().lock());

    while let Ok(packet) = cap.next_packet() {
        // Peel Ethernet / IP / UDP headers. Skip malformed frames.
        let sliced = match SlicedPacket::from_ethernet(packet.data) {
            Ok(s) => s,
            Err(_) => continue,
        };

        let udp = match &sliced.transport {
            Some(etherparse::TransportSlice::Udp(u)) => u,
            _ => continue,
        };

        pkt_num += 1;
        let src_port = udp.source_port();
        let dst_port = udp.destination_port();
        let payload = udp.payload();
        let protocol = classify_packet(src_port, dst_port, payload);
        let detail = packet_detail(protocol, payload);

        if json {
            let record = PacketRecord {
                pkt: pkt_num,
                protocol,
                src_port,
                dst_port,
                len: payload.len(),
                detail,
            };
            writeln!(out, "{}", serde_json::to_string(&record)?)?;
        } else {
            writeln!(
                out,
                "#{:<6}  {:<12}  src={:<5}  dst={:<5}  len={:<5}  {}",
                pkt_num,
                protocol,
                src_port,
                dst_port,
                payload.len(),
                detail
            )?;
        }
    }

    out.flush()?;
    eprintln!("decode: {} UDP packets processed", pkt_num);
    Ok(())
}

// ── stats subcommand ──────────────────────────────────────────────────────────

struct SessionStats {
    total_packets: u64,
    ptp_count: u64,
    sptp_count: u64,
    rtp_count: u64,
    unknown_count: u64,
    first_ts_us: Option<i64>,
    last_ts_us: Option<i64>,
    rtp_seq_gaps: u64,
    rtp_prev_seq: Option<u16>,
    rtp_inter_packet_us: Vec<i64>,
    rtp_prev_ts_us: Option<i64>,
}

impl SessionStats {
    fn new() -> Self {
        Self {
            total_packets: 0,
            ptp_count: 0,
            sptp_count: 0,
            rtp_count: 0,
            unknown_count: 0,
            first_ts_us: None,
            last_ts_us: None,
            rtp_seq_gaps: 0,
            rtp_prev_seq: None,
            rtp_inter_packet_us: Vec::new(),
            rtp_prev_ts_us: None,
        }
    }
}

fn run_stats(file: PathBuf) -> anyhow::Result<()> {
    let mut cap = Capture::from_file(&file)
        .map_err(|e| anyhow::anyhow!("Failed to open {:?}: {}", file, e))?;

    let mut s = SessionStats::new();

    while let Ok(packet) = cap.next_packet() {
        // pcap timestamp in microseconds.
        let pkt_ts_us = {
            let ts = packet.header.ts;
            // The timeval field widths differ per platform (32-bit on Windows and macOS,
            // 64-bit on Linux), so the widening casts are needed off Linux.
            #[allow(clippy::unnecessary_cast)]
            {
                (ts.tv_sec as i64) * 1_000_000 + (ts.tv_usec as i64)
            }
        };

        // Parse Ethernet/IP/UDP — skip non-UDP frames.
        let sliced = match SlicedPacket::from_ethernet(packet.data) {
            Ok(s) => s,
            Err(_) => continue,
        };

        let udp = match &sliced.transport {
            Some(etherparse::TransportSlice::Udp(u)) => u,
            _ => continue,
        };

        // Track timestamps only for protocol-relevant (UDP) packets.
        if s.first_ts_us.is_none() {
            s.first_ts_us = Some(pkt_ts_us);
        }
        s.last_ts_us = Some(pkt_ts_us);

        let payload = udp.payload();
        let src_port = udp.source_port();
        let dst_port = udp.destination_port();
        let protocol = classify_packet(src_port, dst_port, payload);

        s.total_packets += 1;

        match protocol {
            "PTP-Event" | "PTP-General" => s.ptp_count += 1,
            "SPTP" => s.sptp_count += 1,
            "RTP/BEDE" => {
                s.rtp_count += 1;

                // Sequence gap tracking.
                if payload.len() >= 4 {
                    let seq = u16::from_be_bytes([payload[2], payload[3]]);
                    if let Some(prev_seq) = s.rtp_prev_seq {
                        let expected = prev_seq.wrapping_add(1);
                        if seq != expected {
                            s.rtp_seq_gaps += 1;
                        }
                    }
                    s.rtp_prev_seq = Some(seq);
                }

                // Inter-packet timing for jitter calculation.
                if let Some(prev_ts) = s.rtp_prev_ts_us {
                    s.rtp_inter_packet_us.push(pkt_ts_us - prev_ts);
                }
                s.rtp_prev_ts_us = Some(pkt_ts_us);
            }
            _ => s.unknown_count += 1,
        }
    }

    // ── Print summary ─────────────────────────────────────────────────────────

    let duration_us = match (s.first_ts_us, s.last_ts_us) {
        (Some(first), Some(last)) => last - first,
        _ => 0,
    };
    let duration_secs = duration_us as f64 / 1_000_000.0;

    let total = s.total_packets.max(1) as f64; // avoid div-by-zero in pct
    let ptp_total = s.ptp_count;
    let sptp_total = s.sptp_count;
    let rtp_total = s.rtp_count;
    let unknown_total = s.unknown_count;

    // Jitter: average absolute deviation from nominal 10 ms inter-packet time.
    let (avg_inter_us, jitter_us) = if s.rtp_inter_packet_us.is_empty() {
        (0.0_f64, 0.0_f64)
    } else {
        let n = s.rtp_inter_packet_us.len() as f64;
        let avg = s.rtp_inter_packet_us.iter().sum::<i64>() as f64 / n;
        let jitter = s
            .rtp_inter_packet_us
            .iter()
            .map(|&d| (d as f64 - RTP_FRAME_US as f64).abs())
            .sum::<f64>()
            / n;
        (avg, jitter)
    };

    let mut out = io::BufWriter::new(io::stdout().lock());
    writeln!(out, "Session Duration:   {:.3}s", duration_secs)?;
    writeln!(out, "Total Packets:      {}", s.total_packets)?;
    writeln!(out, "Protocol Breakdown:")?;
    writeln!(
        out,
        "  PTP:              {} ({:.1}%)",
        ptp_total,
        ptp_total as f64 / total * 100.0
    )?;
    writeln!(
        out,
        "  SPTP:             {} ({:.1}%)",
        sptp_total,
        sptp_total as f64 / total * 100.0
    )?;
    writeln!(
        out,
        "  RTP/BEDE:         {} ({:.1}%)",
        rtp_total,
        rtp_total as f64 / total * 100.0
    )?;
    writeln!(
        out,
        "  Unknown:          {} ({:.1}%)",
        unknown_total,
        unknown_total as f64 / total * 100.0
    )?;
    writeln!(out, "RTP Statistics:")?;
    writeln!(out, "  Sequence gaps:    {}", s.rtp_seq_gaps)?;
    writeln!(out, "  Avg inter-packet: {:.2}ms", avg_inter_us / 1000.0)?;
    writeln!(out, "  Jitter (avg):     {:.1}us", jitter_us)?;
    out.flush()?;

    Ok(())
}

// ── anonymize subcommand ──────────────────────────────────────────────────────

fn run_anonymize(
    input: PathBuf,
    output: PathBuf,
    hosts: Vec<Ipv4Addr>,
    keep_ports: Vec<u16>,
    mapping: Option<PathBuf>,
    findings_report: Option<PathBuf>,
) -> anyhow::Result<()> {
    let opts = beo_tools::anonymize::AnonymizeOptions {
        hosts,
        keep_ports,
        mapping_path: mapping,
        findings_report,
    };
    let report = beo_tools::anonymize::anonymize_file(&input, &output, &opts)?;
    eprintln!(
        "anonymize: {} frames in, {} frames out",
        report.frames_in, report.frames_out
    );
    for (reason, count) in &report.dropped {
        eprintln!("anonymize: dropped {:<18} {}", reason, count);
    }
    Ok(())
}

// ── audit subcommand ──────────────────────────────────────────────────────────

/// Print the findings as `frame <N>: <class> at offset <X>` (never the matched value) and
/// return the process exit code: 0 when clean, 1 when findings were printed.
fn run_audit(file: PathBuf, mapping: Option<PathBuf>) -> anyhow::Result<i32> {
    let mapping = mapping
        .as_deref()
        .map(beo_tools::anonymize::load_mapping)
        .transpose()?;
    let findings = beo_tools::anonymize::audit_file(&file, mapping.as_ref())?;
    // A reader that stops early is not an error: stop printing, keep the findings-based exit code.
    let printed = (|| -> anyhow::Result<()> {
        let mut out = io::stdout().lock();
        for finding in &findings {
            writeln!(out, "{finding}")?;
        }
        Ok(())
    })();
    beo_tools::quiet_on_broken_pipe(printed)?;
    if findings.is_empty() {
        eprintln!("audit: no findings");
        Ok(0)
    } else {
        eprintln!(
            "audit: {} finding(s); do not share this capture",
            findings.len()
        );
        Ok(1)
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Audit { file, mapping } => match run_audit(file, mapping) {
            Ok(0) => Ok(()),
            Ok(code) => std::process::exit(code),
            Err(e) => {
                eprintln!("Error: {e:#}");
                std::process::exit(2);
            }
        },
        Commands::Decode { file, json } => beo_tools::quiet_on_broken_pipe(run_decode(file, json)),
        Commands::Stats { file } => beo_tools::quiet_on_broken_pipe(run_stats(file)),
        Commands::Anonymize {
            input,
            output,
            hosts,
            keep_ports,
            mapping,
            findings_report,
        } => run_anonymize(input, output, hosts, keep_ports, mapping, findings_report),
    }
}
