//! Run a full Beolink Multiroom session against one speaker.
//!
//! This drives [`beo_mozart::session::Session::run_with_source`] end to end: the
//! library's own mDNS advertisement, PTP master, SPTP responder, bidirectional
//! XMPP handshake, heartbeat and RTP/BEDE sender. It is the runnable
//! demonstration of `run_with_source` for library users. It was used for the
//! Beosound Level run of 2026-12-01 recorded in docs/mdns-services.md (the
//! session completed, with one Disconnect at the end of the source).
//!
//! # Usage
//!
//! ```text
//! cargo run --release -p beo-mozart --features tokio --example session -- \
//!     <speaker_ip> <speaker_jid> <seconds>
//! ```
//!
//! The speaker JID comes from `GET http://<speaker_ip>/api/v1/beolink/self`
//! (field `jid`), or from `beo-discover info --ip <speaker_ip> --json`.
//!
//! # Behaviour
//!
//! - Only dual-mono silence is streamed (the library has no encoder): `seconds`
//!   times 100 frames of 312 bytes (two copies of `SILENCE_FRAME`), then the
//!   source ends and the session closes with a Disconnect.
//! - If the speaker sends a Disconnect first, the run ends early and no
//!   Disconnect is sent from our side.
//! - The example uses UDP 3319, 3320 and 3195 and TCP 5222. It binds UDP 3319
//!   (`PTP_EVENT_PORT`), UDP 3195 (`SPTP_PORT`) and TCP 5222, and sends PTP
//!   general messages to port 3320 (`PTP_GENERAL_PORT`) from an ephemeral port;
//!   the RTP sender also uses an ephemeral local port. `beo-stream` must not run
//!   at the same time.
//!
//! # Output
//!
//! Four lines on stdout: `result:`, `elapsed_s:`, `frames:` and `ended_by:`.
//! Logs go to stderr.
//!
//! # Exit codes
//!
//! - `0`: the session ended with `Ok`
//! - `1`: the session ended with an error
//! - `2`: usage error (nothing was bound or sent)

use std::net::IpAddr;
use std::process::exit;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use beo_mozart::rtp_bede::SILENCE_FRAME;
use beo_mozart::session::{Session, SessionConfig};

const USAGE: &str = "usage: session <speaker_ip> <speaker_jid> <seconds (1..=86400)>";

/// Frames per second of audio (one 10 ms frame each).
const FRAMES_PER_SECOND: usize = 100;

fn usage_error(reason: &str) -> ! {
    eprintln!("error: {reason}");
    eprintln!("{USAGE}");
    exit(2);
}

/// Validate argv before any logging setup or network activity.
fn parse_args() -> (IpAddr, String, usize) {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        usage_error("expected exactly three arguments");
    }
    let ip: IpAddr = args[0]
        .parse()
        .unwrap_or_else(|_| usage_error("speaker_ip is not an IP address"));
    let jid = args[1].clone();
    if jid.is_empty() {
        usage_error("speaker_jid must not be empty");
    }
    let seconds: usize = match args[2].parse() {
        Ok(s) if (1..=86_400).contains(&s) => s,
        _ => usage_error("seconds must be an integer from 1 to 86400"),
    };
    (ip, jid, seconds)
}

#[tokio::main]
async fn main() {
    let (ip, jid, seconds) = parse_args();

    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();

    let total = seconds * FRAMES_PER_SECOND;
    let delivered = Arc::new(AtomicUsize::new(0));

    let config = SessionConfig::new(ip.to_string(), "beo-mozart-example", jid);
    let session = Session::new(config);

    let counter = Arc::clone(&delivered);
    let source = move || {
        if counter.load(Ordering::Relaxed) >= total {
            return Vec::new();
        }
        counter.fetch_add(1, Ordering::Relaxed);
        let mut frame = Vec::with_capacity(312);
        frame.extend_from_slice(&SILENCE_FRAME);
        frame.extend_from_slice(&SILENCE_FRAME);
        frame
    };

    let started = Instant::now();
    let result = session.run_with_source(source).await;
    let elapsed = started.elapsed().as_secs_f64();
    let frames = delivered.load(Ordering::Relaxed);

    match &result {
        Ok(()) => println!("result: ok"),
        Err(e) => println!("result: error: {e}"),
    }
    println!("elapsed_s: {elapsed:.1}");
    println!("frames: {frames}/{total}");
    if frames == total {
        println!("ended_by: end of source");
    } else {
        println!("ended_by: before end of source");
    }

    exit(if result.is_ok() { 0 } else { 1 });
}
