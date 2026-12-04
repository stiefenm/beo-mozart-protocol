//! beo-sniff — Sniff live B&O Mozart protocol traffic.
//!
//! Subcommands:
//! - `ptp`  — Listen for PTP multicast on 224.0.0.107:3319
//! - `sptp` — Listen for SPTP unicast on port 3195
//! - `rtp`  — Listen for RTP/BEDE on a configurable port (default 30000)
//!
//! All subcommands use standard UDP sockets — no root/CAP_NET_RAW required.

use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::Instant;

use clap::{Parser, Subcommand};

use beo_tools::progress_line;

// ── Protocol constants (imported from beo-mozart) ────────────────────────────

use beo_mozart::ptp_master::{ptp_msg_type_name, PTP_EVENT_PORT, PTP_MULTICAST};
use beo_mozart::sptp::SPTP_PORT;

/// Receive buffer size — must be large enough for any Mozart UDP payload.
const RECV_BUF: usize = 65535;

// ── CLI types ─────────────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(name = "beo-sniff", about = "Sniff live B&O Mozart protocol traffic")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Listen for PTP messages on 224.0.0.107:3319 (multicast)
    Ptp,
    /// Listen for SPTP messages on port 3195
    Sptp,
    /// Listen for RTP/BEDE messages on a configurable port
    Rtp {
        /// UDP port to listen on
        #[arg(long, default_value_t = 30000)]
        port: u16,
    },
}

// ── Progress updater ──────────────────────────────────────────────────────────

/// Spawn a background thread that writes a progress line to stderr every second.
///
/// The thread runs until the process exits (all sniff subcommands are infinite loops).
///
/// When packets are arriving (a packet was received within the last 2 seconds),
/// the progress line is suppressed to avoid interleaving with packet output on
/// stdout. Any stale progress text is cleared with a blank carriage-return line.
/// During idle periods (no packets for 2+ seconds), the progress counter resumes.
fn spawn_progress_thread(
    label: &'static str,
    pkt_count: Arc<AtomicU64>,
    err_count: Arc<AtomicU64>,
    last_pkt_ms: Arc<AtomicU64>,
    start: Instant,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
        let elapsed_ms = start.elapsed().as_millis() as u64;
        let last_ms = last_pkt_ms.load(Ordering::Relaxed);
        // Suppress progress line when packets have arrived in the last 2 seconds.
        // This prevents interleaving of the carriage-return progress line with
        // stdout packet lines on the terminal.
        if elapsed_ms.saturating_sub(last_ms) < 2000 {
            // Clear any stale progress text from before packets started flowing.
            eprint!("\r{:width$}\r", "", width = 80);
            continue;
        }
        let pkts = pkt_count.load(Ordering::Relaxed);
        let errs = err_count.load(Ordering::Relaxed);
        progress_line(label, start.elapsed(), pkts, errs);
    })
}

// ── ptp subcommand ────────────────────────────────────────────────────────────

fn run_ptp() -> anyhow::Result<()> {
    let socket = UdpSocket::bind(("0.0.0.0", PTP_EVENT_PORT)).map_err(|e| {
        anyhow::anyhow!(
            "Error: Could not bind to port {}. Another process may be using it.\n\
             If using beo-sniff ptp, ensure no other PTP listener is running.\n\
             ({})",
            PTP_EVENT_PORT,
            e
        )
    })?;

    // Join PTP multicast group (interface = INADDR_ANY).
    socket
        .join_multicast_v4(&PTP_MULTICAST, &Ipv4Addr::UNSPECIFIED)
        .map_err(|e| anyhow::anyhow!("Failed to join multicast {}: {}", PTP_MULTICAST, e))?;

    eprintln!(
        "Listening for PTP on {}:{}... ^C to stop",
        PTP_MULTICAST, PTP_EVENT_PORT
    );

    let pkt_count = Arc::new(AtomicU64::new(0));
    let err_count = Arc::new(AtomicU64::new(0));
    let last_pkt_ms = Arc::new(AtomicU64::new(0));
    let start = Instant::now();

    let _progress = spawn_progress_thread(
        "PTP",
        Arc::clone(&pkt_count),
        Arc::clone(&err_count),
        Arc::clone(&last_pkt_ms),
        start,
    );

    let mut buf = [0u8; RECV_BUF];
    // StdoutLock is line-buffered, so each packet line still appears at once.
    let mut out = io::stdout().lock();

    loop {
        let (len, addr) = match socket.recv_from(&mut buf) {
            Ok(r) => r,
            Err(e) => {
                err_count.fetch_add(1, Ordering::Relaxed);
                tracing::warn!("recv_from error: {}", e);
                continue;
            }
        };

        // Record packet arrival time before printing, so the progress thread
        // can suppress the progress line while packets are flowing.
        last_pkt_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);

        let payload = &buf[..len];
        let msg_type = if payload.is_empty() {
            0xFF
        } else {
            payload[0] & 0x0F
        };
        let type_name = ptp_msg_type_name(msg_type);
        let elapsed_ms = start.elapsed().as_millis();
        writeln!(
            out,
            "+{:.3}s  PTP  {}  from {}  len={}",
            elapsed_ms as f64 / 1000.0,
            type_name,
            addr,
            len
        )?;

        pkt_count.fetch_add(1, Ordering::Relaxed);
    }
}

// ── sptp subcommand ───────────────────────────────────────────────────────────

fn run_sptp() -> anyhow::Result<()> {
    let socket = UdpSocket::bind(("0.0.0.0", SPTP_PORT)).map_err(|e| {
        anyhow::anyhow!(
            "Error: Could not bind to port {}. Another process may be using it.\n\
             If using beo-sniff sptp, ensure no other SPTP listener is running.\n\
             ({})",
            SPTP_PORT,
            e
        )
    })?;

    eprintln!("Listening for SPTP on port {}... ^C to stop", SPTP_PORT);

    let pkt_count = Arc::new(AtomicU64::new(0));
    let err_count = Arc::new(AtomicU64::new(0));
    let last_pkt_ms = Arc::new(AtomicU64::new(0));
    let start = Instant::now();

    let _progress = spawn_progress_thread(
        "SPTP",
        Arc::clone(&pkt_count),
        Arc::clone(&err_count),
        Arc::clone(&last_pkt_ms),
        start,
    );

    let mut buf = [0u8; RECV_BUF];
    // StdoutLock is line-buffered, so each packet line still appears at once.
    let mut out = io::stdout().lock();

    loop {
        let (len, addr) = match socket.recv_from(&mut buf) {
            Ok(r) => r,
            Err(e) => {
                err_count.fetch_add(1, Ordering::Relaxed);
                tracing::warn!("recv_from error: {}", e);
                continue;
            }
        };

        // Record packet arrival time before printing, so the progress thread
        // can suppress the progress line while packets are flowing.
        last_pkt_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);

        let payload = &buf[..len];
        // SPTP sequence number at bytes [30..32] big-endian u16.
        let seq = if payload.len() >= 32 {
            u16::from_be_bytes([payload[30], payload[31]])
        } else {
            0
        };
        let elapsed_ms = start.elapsed().as_millis();
        writeln!(
            out,
            "+{:.3}s  SPTP  seq={}  from {}  len={}",
            elapsed_ms as f64 / 1000.0,
            seq,
            addr,
            len
        )?;

        pkt_count.fetch_add(1, Ordering::Relaxed);
    }
}

// ── rtp subcommand ────────────────────────────────────────────────────────────

fn run_rtp(port: u16) -> anyhow::Result<()> {
    let bind_addr: SocketAddr = format!("0.0.0.0:{}", port).parse()?;
    let socket = UdpSocket::bind(bind_addr).map_err(|e| {
        anyhow::anyhow!(
            "Error: Could not bind to port {}. Another process may be using it.\n\
             ({})",
            port,
            e
        )
    })?;

    eprintln!("Listening for RTP/BEDE on port {}... ^C to stop", port);

    let pkt_count = Arc::new(AtomicU64::new(0));
    let err_count = Arc::new(AtomicU64::new(0));
    let last_pkt_ms = Arc::new(AtomicU64::new(0));
    let start = Instant::now();

    let _progress = spawn_progress_thread(
        "RTP",
        Arc::clone(&pkt_count),
        Arc::clone(&err_count),
        Arc::clone(&last_pkt_ms),
        start,
    );

    let mut buf = [0u8; RECV_BUF];
    // StdoutLock is line-buffered, so each packet line still appears at once.
    let mut out = io::stdout().lock();

    loop {
        let (len, addr) = match socket.recv_from(&mut buf) {
            Ok(r) => r,
            Err(e) => {
                err_count.fetch_add(1, Ordering::Relaxed);
                tracing::warn!("recv_from error: {}", e);
                continue;
            }
        };

        // Record packet arrival time before printing, so the progress thread
        // can suppress the progress line while packets are flowing.
        last_pkt_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);

        let payload = &buf[..len];

        // RTP header: seq at [2..4], timestamp at [4..8], PT at byte[1] & 0x7F.
        let (seq, rtp_ts, pt) = if payload.len() >= 8 {
            let seq = u16::from_be_bytes([payload[2], payload[3]]);
            let ts = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
            let pt = payload[1] & 0x7F;
            (seq, ts, pt)
        } else {
            (0, 0, 0)
        };

        let elapsed_ms = start.elapsed().as_millis();
        writeln!(
            out,
            "+{:.3}s  RTP  seq={}  ts={}  PT={}  from {}  len={}",
            elapsed_ms as f64 / 1000.0,
            seq,
            rtp_ts,
            pt,
            addr,
            len
        )?;

        pkt_count.fetch_add(1, Ordering::Relaxed);
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    beo_tools::quiet_on_broken_pipe(match cli.command {
        Commands::Ptp => run_ptp(),
        Commands::Sptp => run_sptp(),
        Commands::Rtp { port } => run_rtp(port),
    })
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use beo_mozart::ptp_master::ptp_msg_type_name;

    #[test]
    fn test_ptp_message_type_decode() {
        assert_eq!(ptp_msg_type_name(0x00), "Sync");
        assert_eq!(ptp_msg_type_name(0x0B), "Announce");
        assert_eq!(ptp_msg_type_name(0x01), "Delay_Req");
        assert_eq!(ptp_msg_type_name(0x08), "Follow_Up");
    }
}
