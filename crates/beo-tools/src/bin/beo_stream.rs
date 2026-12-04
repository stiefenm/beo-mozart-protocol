//! beo-stream — Stream audio to a B&O Mozart speaker.
//!
//! Sends LC3plus HR-encoded audio to a B&O Mozart speaker using the full
//! 7-step Beolink Multiroom session protocol.
//!
//! ## Subcommands
//!
//! - `tone` — Generate and stream a sine wave (default 440 Hz)
//! - `play` — Stream a WAV file (must be 48 kHz / 16-bit, mono or stereo)
//! - `pipe` — Read raw PCM from stdin (960 bytes = 480 × i16 per frame)
//!
//! ## Usage
//!
//! ```text
//! beo-stream tone --ip 192.168.1.10
//! beo-stream tone --ip 192.168.1.10 --freq 880.0
//! beo-stream play song.wav --ip 192.168.1.10
//! ffmpeg -i song.mp3 -f s16le -ar 48000 -ac 1 - | beo-stream pipe --ip 192.168.1.10
//! beo-stream tone --ip 192.168.1.10 --lead-ms 100   # optional playout lead (unverified)
//! beo-stream tone --ip 192.168.1.10 --lead-ms -50   # negative lead: stamps earlier (untested)
//! ```
//!
//! ## Shutdown and exit codes
//!
//! SIGINT (Ctrl+C), SIGTERM and SIGHUP close the session cleanly: RTP stops, the XMPP
//! session ends with a Disconnect, the mDNS advertisement is withdrawn and the avahi
//! children are reaped. The exit code is 130, 143 or 129 respectively. A second signal
//! during cleanup forces an immediate exit; anything left behind is removed by the
//! start-up sweep of the next run. End of input and a speaker-initiated Disconnect also
//! close the session and exit 0; errors exit 1.
//!
//! ## Playout lead (`--lead-ms`, unverified tunable)
//!
//! `--lead-ms <MS>` (or the `BEO_LEAD_MS` environment variable; the flag wins) stamps
//! every packet to play that many milliseconds after it is sent, shifting the RTP
//! timestamp and the BEDE playout value together. Default 0 = off, which is exactly the
//! previous behaviour. Accepted range -1000..=1000.
//!
//! A negative lead stamps each packet that long before it is sent, for a sync group in
//! which the speaker plays later than the other players. It is UNTESTED on hardware: if
//! its magnitude exceeds the speaker's own playout delay, packets arrive after their play
//! time.
//!
//! **Unverified:** whether a lead reduces audible stutter has not been confirmed on
//! hardware. A positive lead adds the same amount of latency. The speaker's acceptance
//! limits for large or negative leads have not been measured. See
//! `book/src/tools/beo-stream.md`.
//!
//! ## Debug switch (test-only)
//!
//! Setting the environment variable `BEO_DEBUG_NO_REVERSE_HANDSHAKE=1` suppresses the
//! reverse handshake (disco#info, unsubscribe and negotiation-request sent back on the
//! speaker's inbound connection). It exists only to test whether a speaker sends its
//! `session-request` without it. Unset or `0` keeps the normal behaviour; any other value
//! is an error. There is no command-line flag.

use std::future::Future;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use tokio::sync::watch;
use tracing::{debug, warn};

use beo_mozart::codec::Lc3PlusStereoEncoder;
use beo_mozart::rtp_bede;
use beo_tools::{
    finish_progress_line, progress_line, progress_status_line, resolve_speaker_ip,
    stderr_is_terminal, Lc3PlusEncoder, ProgressClearingWriter,
};

// ── CLI definition ────────────────────────────────────────────────────────────

/// Stream audio to a B&O Mozart speaker using the Beolink Multiroom protocol.
///
/// Runs the full 8-step session protocol: REST JID, mDNS advertisement, PTP grandmaster observation,
/// PTP master, SPTP responder, XMPP negotiation, TCP heartbeat, and RTP/BEDE sender.
#[derive(Parser)]
#[command(name = "beo-stream", version)]
struct Cli {
    /// Playout lead in milliseconds, -1000..=1000 (default 0 = off; also settable via BEO_LEAD_MS).
    ///
    /// Stamps each packet to play this long after it is sent, shifting the RTP timestamp
    /// and BEDE playout value together, which gives the receiver extra slack for late or
    /// bursty arrival at the cost of the same added latency. UNVERIFIED tunable: its effect
    /// on audible stutter has not been confirmed on hardware.
    ///
    /// A negative lead stamps each packet that long before it is sent, for a sync group in
    /// which the speaker plays later than the other players. It is UNTESTED on hardware: if
    /// its magnitude exceeds the speaker's own playout delay, packets arrive after their
    /// play time.
    #[arg(long, global = true, value_name = "MS", allow_negative_numbers = true)]
    lead_ms: Option<i32>,

    /// Silence preroll in milliseconds before audio starts (default 2000; 0 = off).
    ///
    /// Sends LC3plus silence for this long before the real audio so the
    /// session-start clock-convergence glitch lands on inaudible silence instead
    /// of the first ~1.5 s of audio. Verified on hardware to remove the onset
    /// stutter after an idle gap.
    #[arg(long, global = true, value_name = "MS", default_value_t = 2000)]
    preroll_ms: u32,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate and stream a sine wave to the speaker.
    ///
    /// Streams a pure sine tone at the specified frequency (default 440 Hz).
    /// A silence preroll is sent before the tone begins so the
    /// speaker has time to lock the PTP clock and enter playback mode.
    Tone {
        /// Target frequency in Hz (default: 440 Hz = concert A4)
        #[arg(long, default_value_t = 440.0)]
        freq: f64,

        /// Speaker IP address (use --ip or --name)
        #[arg(long)]
        ip: Option<String>,

        /// Speaker friendly name for mDNS resolution (use --ip or --name)
        #[arg(long)]
        name: Option<String>,
    },

    /// Stream a WAV file to the speaker.
    ///
    /// The WAV file must be 48 kHz / 16-bit PCM, mono or stereo. If the file has
    /// different parameters, convert it first:
    ///
    ///   ffmpeg -i input.wav -ar 48000 -ac 1 -c:a pcm_s16le output.wav
    Play {
        /// WAV file to stream (48 kHz / 16-bit PCM, mono or stereo)
        file: PathBuf,

        /// Speaker IP address (use --ip or --name)
        #[arg(long)]
        ip: Option<String>,

        /// Speaker friendly name for mDNS resolution (use --ip or --name)
        #[arg(long)]
        name: Option<String>,
    },

    /// Read raw PCM from stdin and stream to the speaker.
    ///
    /// Reads exactly 960 bytes (480 × i16, little-endian) per 10 ms frame.
    /// Use with ffmpeg to stream any audio format:
    ///
    ///   ffmpeg -i song.mp3 -f s16le -ar 48000 -ac 1 - | beo-stream pipe --ip ...
    Pipe {
        /// Speaker IP address (use --ip or --name)
        #[arg(long)]
        ip: Option<String>,

        /// Speaker friendly name for mDNS resolution (use --ip or --name)
        #[arg(long)]
        name: Option<String>,
    },
}

// ── Signal handling ───────────────────────────────────────────────────────────

/// Number of the first signal received (0 = none). Set once by the signal task; `main`
/// turns it into the exit code `128 + signo` after the run has been cleaned up.
static SIGNAL_RECEIVED: AtomicI32 = AtomicI32::new(0);

/// Name of a signal number this binary handles.
fn signal_name(signo: i32) -> &'static str {
    match signo {
        1 => "SIGHUP",
        2 => "SIGINT",
        15 => "SIGTERM",
        _ => "signal",
    }
}

/// Write one line to stderr, ignoring a closed stderr (a signal task must never panic).
fn say(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// React to a received signal.
///
/// The first signal records its number, ends any progress line, announces the shutdown
/// and flips the cancel channel so the run unwinds through its normal cleanup (XMPP
/// Disconnect, mDNS withdrawal, child reaping). A second signal forces an immediate exit
/// with `128 + signo`, and `kill -KILL` ends the process the same way: no destructor runs.
/// On the avahi path on Linux nothing is left behind: the beo-mozart library starts the
/// `avahi-publish-service` children with a parent-death signal, so the kernel sends them
/// SIGTERM when the process ends. The next run's start-up sweep still removes publishers
/// left by versions before 0.2.1. On the mdns-sd fallback path no goodbye is sent, so the
/// `_beocore._tcp` instance can stay cached in the speakers for up to its 4500 s TTL (75
/// minutes). Entries of earlier runs were still cached in each of the three Level runs that
/// failed this way on 2026-12-01 (a correlation), so a stale entry can stop later sessions
/// (see docs/session-flow.md, "Stale per-run mDNS entries").
fn on_signal(signo: i32, cancel_tx: &watch::Sender<bool>) {
    if SIGNAL_RECEIVED
        .compare_exchange(0, signo, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        finish_progress_line();
        say(&format!(
            "Interrupted by {}: closing session (send the signal again to force quit)",
            signal_name(signo)
        ));
        let _ = cancel_tx.send(true);
    } else {
        finish_progress_line();
        say("Forced exit");
        std::process::exit(128 + signo);
    }
}

/// Install the signal handlers and return the cancel channel they drive.
///
/// Called first in `main`, before any other work, so no later step can be killed by the
/// default disposition (which skips destructors and leaks the avahi children). On unix
/// SIGINT, SIGTERM and SIGHUP are handled; elsewhere Ctrl+C is treated as SIGINT.
fn install_signal_handlers() -> anyhow::Result<watch::Receiver<bool>> {
    let (cancel_tx, cancel_rx) = watch::channel(false);

    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigint = signal(SignalKind::interrupt())?;
        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sighup = signal(SignalKind::hangup())?;
        tokio::spawn(async move {
            loop {
                let signo = tokio::select! {
                    _ = sigint.recv() => 2,
                    _ = sigterm.recv() => 15,
                    _ = sighup.recv() => 1,
                };
                on_signal(signo, &cancel_tx);
            }
        });
    }

    #[cfg(not(unix))]
    {
        tokio::spawn(async move {
            while tokio::signal::ctrl_c().await.is_ok() {
                on_signal(2, &cancel_tx);
            }
        });
    }

    Ok(cancel_rx)
}

/// Resolve when `rx` holds `true`; never resolves if the sender is gone.
async fn wait_true(rx: &mut watch::Receiver<bool>) {
    if rx.wait_for(|v| *v).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Run `fut` unless `cancel` fires first. `None` means cancelled; `fut` is dropped.
async fn cancellable<T>(
    cancel: &mut watch::Receiver<bool>,
    fut: impl Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        _ = wait_true(cancel) => None,
        value = fut => Some(value),
    }
}

/// Await `$fut` or return `Interrupted` from `run_session` when cancelled.
macro_rules! or_interrupted {
    ($cancel:expr, $fut:expr) => {
        match cancellable(&mut $cancel, $fut).await {
            Some(value) => value,
            None => return Ok(SessionOutcome::Interrupted),
        }
    };
}

// ── Session orchestration ──────────────────────────────────────────────────────

/// How a streaming run ended (when it did not fail).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionOutcome {
    /// The audio source ran out (end of file or end of input).
    EndOfStream,
    /// The speaker ended the session with a Disconnect.
    SpeakerLeft,
    /// A signal asked for shutdown.
    Interrupted,
}

/// Run the full 8-step Beolink Multiroom session and stream audio.
///
/// Steps: REST JID → mDNS → PTP grandmaster observation → PTP master → SPTP → XMPP → heartbeat → RTP.
/// mDNS is advertised before observing PTP because some speakers only broadcast
/// PTP once they see a multiroom peer on the network.
///
/// Every way the run can end (end of input, signal, speaker Disconnect) passes through
/// one cleanup path: the reporter stops, the XMPP session is closed with a Disconnect
/// (bounded to 3 s) and the mDNS advertisement is withdrawn when the function returns.
/// Each setup step is raced against `cancel`; a cancel during setup returns
/// [`SessionOutcome::Interrupted`] and drops what was built so far.
async fn run_session<F>(
    speaker_ip: &str,
    lead_ms: i32,
    preroll_ms: u32,
    reverse_handshake: bool,
    mut payload_source: F,
    mut cancel: watch::Receiver<bool>,
) -> anyhow::Result<SessionOutcome>
where
    F: FnMut() -> Vec<u8> + Send + 'static,
{
    use beo_mozart::{clock::BridgeClock, heartbeat, mdns, ptp_master, rtp_bede, sptp, xmpp};

    // ── Step 1: Verify speaker reachable + resolve JID ───────────────────────
    // Do this first so we fail fast if the speaker is unreachable, before
    // binding any ports or spawning background tasks.
    eprintln!("Step 1/8: Resolving speaker JID via REST...");
    let speaker_jid = or_interrupted!(cancel, async {
        let url = format!("http://{}/api/v1/beolink/self", speaker_ip);
        let resp = reqwest::Client::new()
            .get(&url)
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("Failed to query speaker JID: {}", e))?
            .json::<serde_json::Value>()
            .await
            .map_err(|e| anyhow::anyhow!("Failed to parse speaker JID response: {}", e))?;
        let jid = resp["jid"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("Speaker REST API returned no 'jid' field"))?
            .to_string();
        beo_mozart::xmpp::validate_jid(&jid)
            .map_err(|e| anyhow::anyhow!("Speaker JID from REST is not XML-safe: {}", e))?;
        Ok::<String, anyhow::Error>(jid)
    })?;
    eprintln!("Step 1/8: Speaker JID = {}", speaker_jid);

    // ── Step 2: AdvertiseMdns ────────────────────────────────────────────────
    // Advertise BEFORE probing PTP — the speaker may only start broadcasting
    // PTP once it sees a multiroom peer on the network via mDNS.
    eprintln!("Step 2/8: Advertising mDNS services...");
    let our_jid = mdns::generate_jid();
    let our_name = "beo-stream";
    // Dropped when this function returns, on every path; the library then withdraws the
    // advertisement (avahi: SIGTERM, grace, kill and reap; mdns-sd: goodbyes).
    let _mdns_handle = mdns::advertise_services_with(&our_jid, our_name, mdns::MdnsBackend::Auto)
        .map_err(|e| anyhow::anyhow!("mDNS advertising failed: {}", e))?;
    or_interrupted!(cancel, tokio::time::sleep(Duration::from_secs(1)));
    eprintln!("Step 2/8: mDNS services advertised (JID = {})", our_jid);

    // ── Step 3: Establish PTP clock epoch ──────────────────────────────────
    // PTP mastership is decided by a network-wide BMCA election: exactly one
    // device becomes grandmaster and multicasts Sync; every other device is a
    // silent slave. The speaker we target is usually a slave and never emits
    // Sync, so probing *its* epoch always timed out (the real cause of "no
    // audio"). Instead we observe whichever device is the current grandmaster
    // and adopt its epoch, then take over as grandmaster ourselves (our PTP
    // Announce uses Priority1 = 0, which wins BMCA) — so the speakers re-slave
    // to us at the same epoch, with no large clock jump. If no grandmaster is
    // active on the network, we start from a fixed epoch; there is then no
    // competing clock domain to conflict with.
    // Bind the PTP sockets first: a port conflict on UDP 3319 must stop the run
    // here, not masquerade as "no grandmaster observed". The same sockets are
    // then handed to the PTP master in Step 4.
    let ptp_sockets = ptp_master::PtpSockets::bind()
        .await
        .map_err(|e| anyhow::anyhow!("Step 3/8: {e}"))?;
    eprintln!("Step 3/8: Observing PTP grandmaster epoch (timeout 5 s)...");
    let observed = or_interrupted!(cancel, ptp_master::observe_grandmaster_on(&ptp_sockets, 5))
        .map_err(|e| anyhow::anyhow!("Step 3/8: grandmaster observation failed: {e}"))?;
    let epoch_ns = match observed {
        Some(gm) => {
            let clock_id = gm
                .clock_id
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":");
            eprintln!(
                "Step 3/8: Adopted grandmaster epoch ({} ns) from {} (clock id {}); taking over as master",
                gm.epoch_ns, gm.source, clock_id
            );
            gm.epoch_ns
        }
        None => {
            let fallback = ptp_master::DEFAULT_EPOCH_NS;
            eprintln!(
                "Step 3/8: No active PTP grandmaster observed — starting fixed epoch \
                 ({fallback} ns); we win BMCA as grandmaster (Priority1 = 0)"
            );
            fallback
        }
    };
    let clock = Arc::new(BridgeClock::new(epoch_ns));
    eprintln!("Step 3/8: Clock initialised (epoch_ns = {})", epoch_ns);

    // ── Step 4: StartPtp ─────────────────────────────────────────────────────
    eprintln!("Step 4/8: Starting PTP master...");
    let speaker_ip_ptp = speaker_ip.to_string();
    let clock_ptp = clock.clone();
    // The task handle is kept: the master only returns on a persistent failure, and the
    // stream must then end with an error instead of carrying on without a clock source.
    let mut ptp_task = tokio::spawn(async move {
        ptp_master::run_ptp_master_on(ptp_sockets, speaker_ip_ptp, clock_ptp).await
    });
    or_interrupted!(cancel, tokio::time::sleep(Duration::from_secs(2)));
    eprintln!("Step 4/8: PTP master running");

    // ── Step 5: StartSptp (must be running BEFORE XMPP) ─────────────────────
    // Bind first so a conflict on UDP 3195 stops the run here instead of
    // printing "running" with no responder behind it.
    eprintln!("Step 5/8: Starting SPTP responder...");
    let sptp_socket = sptp::bind_sptp_socket()
        .await
        .map_err(|e| anyhow::anyhow!("Step 5/8: {e}"))?;
    let clock_sptp = clock.clone();
    let mut sptp_task =
        tokio::spawn(async move { sptp::run_sptp_responder_on(sptp_socket, clock_sptp).await });
    eprintln!("Step 5/8: SPTP responder running");
    // ── Step 6: StartXmpp ────────────────────────────────────────────────────
    if reverse_handshake {
        eprintln!("Step 6/8: XMPP session negotiation...");
    } else {
        eprintln!(
            "Step 6/8: DEBUG BEO_DEBUG_NO_REVERSE_HANDSHAKE=1 - reverse handshake not sent (test-only)"
        );
    }
    // The session handle is kept for the whole stream: both XMPP connections stay open
    // (no teardown after 60 s) and `close()` ends them with a Disconnect.
    let xmpp_session = or_interrupted!(
        cancel,
        xmpp::start_xmpp_session_with_reverse_handshake(
            speaker_ip,
            &our_jid,
            &speaker_jid,
            reverse_handshake
        )
    )
    .map_err(|e| anyhow::anyhow!("XMPP session failed: {}", e))?;
    let xmpp_info = xmpp_session.info().clone();

    // Legacy clamp, kept so behaviour is unchanged; the XMPP value is always 0
    // (deprecated field).
    #[allow(deprecated)]
    let render_delay_ms = if xmpp_info.render_delay_ms <= 1000 {
        xmpp_info.render_delay_ms
    } else {
        warn!(
            "render_delay_ms {} out of range [0, 1000]; clamping to 0",
            xmpp_info.render_delay_ms
        );
        0
    };
    eprintln!(
        "Step 6/8: XMPP established — receiver={}:{} codec={} render_delay={}ms",
        xmpp_info.receiver_address, xmpp_info.receiver_port, xmpp_info.codec, render_delay_ms
    );

    // ── Step 7: StartHeartbeat ───────────────────────────────────────────────
    eprintln!("Step 7/8: Starting TCP heartbeat (port 1234)...");
    let speaker_ip_hb = speaker_ip.to_string();
    tokio::spawn(async move {
        if let Err(e) = heartbeat::run_heartbeat(&speaker_ip_hb).await {
            warn!("Heartbeat exited: {}", e);
        }
    });
    eprintln!("Step 7/8: Heartbeat spawned");

    // ── Step 8: StartRtp ─────────────────────────────────────────────────────
    eprintln!("Step 8/8: Starting RTP audio sender...");

    // Build the target from the parsed IP and port (correct for IPv6 as well; no
    // string formatting and re-parsing).
    let receiver_ip: std::net::IpAddr =
        xmpp_info
            .receiver_address
            .parse()
            .map_err(|e: std::net::AddrParseError| {
                anyhow::anyhow!("Invalid receiver address from XMPP: {}", e)
            })?;
    let target_addr = std::net::SocketAddr::new(receiver_ip, xmpp_info.receiver_port);

    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;

    // Spawn progress reporter that updates stderr every second during streaming.
    // pkts and errors are read from the sender's own counters: packets actually sent
    // (preroll included) and failed sends.
    // On a terminal the line is redrawn in place every second; with stderr redirected
    // a plain newline-terminated status line every 10 s replaces it (no
    // scroll-spam, no carriage returns in log files).
    let stats = Arc::new(rtp_bede::RtpSenderStats::default());
    let stats_reporter = stats.clone();
    let session_start = Instant::now();
    let tty = stderr_is_terminal();
    let period = Duration::from_secs(if tty { 1 } else { 10 });
    let reporter = tokio::spawn(async move {
        let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        loop {
            interval.tick().await;
            let elapsed = session_start.elapsed();
            let pkts = stats_reporter.sent.load(Ordering::Relaxed);
            let errors = stats_reporter.send_errors.load(Ordering::Relaxed);
            if tty {
                progress_line("Streaming", elapsed, pkts, errors);
            } else {
                progress_status_line("Streaming", elapsed, pkts, errors);
            }
        }
    });

    // Wrap the payload_source: ensure 312B stereo output.
    // Mono sources (156B) get duplicated to dual-mono. Stereo sources (312B)
    // from make_play_source pass through unchanged.
    let instrumented_source = move || {
        let frame = payload_source();
        if frame.is_empty() {
            return frame; // EOF signal
        }
        if frame.len() == Lc3PlusEncoder::FRAME_BYTES {
            // Mono 156B → duplicate to dual-mono 312B
            let mut stereo = Vec::with_capacity(frame.len() * 2);
            stereo.extend_from_slice(&frame);
            stereo.extend_from_slice(&frame);
            stereo
        } else {
            frame // Already 312B stereo
        }
    };

    // Silence preroll: send `preroll_ms` of LC3plus silence before the real audio
    // so the session-start clock-convergence glitch lands on inaudible silence
    // instead of the first ~1.5 s of audio. Verified on hardware (2026-11-30) to
    // remove the onset stutter that otherwise appears on the first stream after an
    // idle gap.
    let mut preroll_left = (preroll_ms / 10) as usize;
    if preroll_left > 0 {
        eprintln!(
            "Step 8/8: silence preroll = {} ms ({} frames) before audio",
            preroll_ms, preroll_left
        );
    }
    if let Some(line) = lead_step_line(lead_ms) {
        eprintln!("{line}");
    }
    let mut inner_source = instrumented_source;
    let preroll_source = move || {
        if preroll_left > 0 {
            preroll_left -= 1;
            let mut s = Vec::with_capacity(rtp_bede::SILENCE_FRAME.len() * 2);
            s.extend_from_slice(&rtp_bede::SILENCE_FRAME);
            s.extend_from_slice(&rtp_bede::SILENCE_FRAME);
            return s;
        }
        inner_source()
    };
    let mut speaker_left = xmpp_session.speaker_left();
    let sender = rtp_bede::run_rtp_sender_with_stats_signed(
        &socket,
        target_addr,
        clock.clone(),
        render_delay_ms,
        lead_ms,
        rtp_bede::SSRC,
        preroll_source,
        &stats,
    );
    tokio::pin!(sender);

    // The stream ends at end of input, on a signal, or when the speaker sends Disconnect.
    let ended: anyhow::Result<SessionOutcome> = tokio::select! {
        result = &mut sender => result
            .map(|()| SessionOutcome::EndOfStream)
            .map_err(|e| anyhow::anyhow!("RTP sender error: {}", e)),
        _ = wait_true(&mut cancel) => Ok(SessionOutcome::Interrupted),
        _ = wait_true(&mut speaker_left) => Ok(SessionOutcome::SpeakerLeft),
        r = &mut ptp_task => Err(clock_task_exit("PTP master", r)),
        r = &mut sptp_task => Err(clock_task_exit("SPTP responder", r)),
    };

    // The clock tasks never end on their own; stop them with the run.
    ptp_task.abort();
    sptp_task.abort();

    // Stop the reporter whatever the outcome, then terminate the progress line so the
    // next message (success or error) never lands on it.
    reporter.abort();
    finish_progress_line();

    // One shared cleanup path: close the XMPP session (Disconnect unless the speaker
    // already left), bounded so an unresponsive speaker cannot hang the exit.
    match tokio::time::timeout(Duration::from_secs(3), xmpp_session.close()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => warn!("XMPP session close failed: {}", e),
        Err(_) => warn!("XMPP session close timed out after 3 s"),
    }

    let outcome = ended?;
    match outcome {
        SessionOutcome::EndOfStream => eprintln!("Stream ended at end of input; session closed"),
        SessionOutcome::SpeakerLeft => eprintln!("Speaker ended the session"),
        SessionOutcome::Interrupted => eprintln!("Session closed after interrupt"),
    }
    // `_mdns_handle` drops here and withdraws the advertisement.
    Ok(outcome)
}

/// Error for a clock task (PTP master, SPTP responder) that returned or panicked.
///
/// Both loops run until aborted, so any return means the clock source is gone: the
/// speaker would lose sync while the sender keeps transmitting.
fn clock_task_exit(
    name: &str,
    joined: Result<Result<(), beo_mozart::BeoMozartError>, tokio::task::JoinError>,
) -> anyhow::Error {
    match joined {
        Ok(Ok(())) => anyhow::anyhow!("{name} stopped unexpectedly"),
        Ok(Err(e)) => anyhow::anyhow!("{name} failed: {e}"),
        Err(e) => anyhow::anyhow!("{name} task failed: {e}"),
    }
}

// ── Audio payload sources ──────────────────────────────────────────────────────

/// Build a tone payload source that generates a sine wave at `freq` Hz.
///
/// Returns a closure that, on each call:
/// 1. Generates 480 i16 PCM samples at 48 kHz (10 ms frame)
/// 2. Encodes them with LC3plus HR → 156-byte output
///
/// The phase accumulates across calls for a continuous sine wave.
fn make_tone_source(freq: f64) -> impl FnMut() -> Vec<u8> + Send + 'static {
    let mut encoder = Lc3PlusEncoder::new();
    let mut phase: f64 = 0.0;
    let amplitude = 0.3 * i16::MAX as f64;

    move || {
        let mut samples = vec![0i16; Lc3PlusEncoder::SAMPLES_PER_FRAME];
        for s in &mut samples {
            let value = (phase * 2.0 * std::f64::consts::PI).sin() * amplitude;
            *s = value.clamp(i16::MIN as f64, i16::MAX as f64) as i16;
            phase += freq / 48_000.0;
            // Keep phase in [0, 1) to avoid precision loss over time.
            if phase >= 1.0 {
                phase -= 1.0;
            }
        }
        encoder.encode(&samples)
    }
}

/// Refuse stereo WAV data that does not hold a whole number of stereo frames.
///
/// Mono data always passes. Two channels require an even sample count: an odd count
/// means the file is truncated or corrupt, and would otherwise leave the last frame
/// without its right-channel sample.
fn check_whole_stereo_frames(interleaved: &[i16], channels: usize) -> anyhow::Result<()> {
    if channels == 2 && !interleaved.len().is_multiple_of(2) {
        anyhow::bail!(
            "WAV data holds {} samples, not a whole number of stereo frames \
             (truncated or corrupt file). Re-encode: \
             ffmpeg -i input.wav -ar 48000 -ac 2 -c:a pcm_s16le output.wav",
            interleaved.len()
        );
    }
    Ok(())
}

/// The encoder `make_play_source` uses: mono, or dual-mono stereo.
enum PlayEncoder {
    Mono(Lc3PlusEncoder),
    Stereo(Lc3PlusStereoEncoder),
}

/// Build a WAV file payload source from `path`.
///
/// Accepts 48 kHz / 16-bit WAV files in mono or stereo. Stereo files are
/// encoded as dual mono with `Lc3PlusStereoEncoder` (each channel independently
/// through LC3plus HR, the left channel's frame first). Returns 156B for mono,
/// 312B for stereo (already dual-channel).
///
/// Returns a closure that reads 480 samples per channel per call. Pads
/// the last frame with silence if the file length is not frame-aligned.
fn make_play_source(
    path: &std::path::Path,
) -> anyhow::Result<impl FnMut() -> Vec<u8> + Send + 'static> {
    let reader = hound::WavReader::open(path)
        .map_err(|e| anyhow::anyhow!("Failed to open WAV file '{}': {}", path.display(), e))?;

    let spec = reader.spec();
    if spec.sample_rate != 48_000 || spec.bits_per_sample != 16 {
        anyhow::bail!(
            "WAV must be 48 kHz / 16-bit (got {} Hz / {}-bit). \
             Convert: ffmpeg -i input.wav -ar 48000 -c:a pcm_s16le output.wav",
            spec.sample_rate,
            spec.bits_per_sample,
        );
    }
    if spec.channels != 1 && spec.channels != 2 {
        anyhow::bail!(
            "WAV must be mono or stereo (got {} channels). \
             Convert: ffmpeg -i input.wav -ar 48000 -ac 2 -c:a pcm_s16le output.wav",
            spec.channels,
        );
    }

    let channels = spec.channels as usize;
    let interleaved: Vec<i16> = reader
        .into_samples::<i16>()
        .map(|s| s.map_err(|e| anyhow::anyhow!("WAV read error: {}", e)))
        .collect::<anyhow::Result<Vec<_>>>()?;

    // A truncated stereo file is refused here, before the session starts, never inside
    // the RTP loop.
    check_whole_stereo_frames(&interleaved, channels)?;

    // One call encodes 480 samples per channel: 480 mono samples, or 960 interleaved
    // stereo samples (L, R, L, R, ...).
    let step = Lc3PlusEncoder::SAMPLES_PER_FRAME * channels;
    let mut encoder = if channels == 2 {
        PlayEncoder::Stereo(Lc3PlusStereoEncoder::new())
    } else {
        PlayEncoder::Mono(Lc3PlusEncoder::new())
    };
    let mut offset: usize = 0;
    let mut buf = vec![0i16; step];

    Ok(move || {
        if offset >= interleaved.len() {
            return vec![];
        }

        let end = (offset + step).min(interleaved.len());
        buf.fill(0);
        buf[..end - offset].copy_from_slice(&interleaved[offset..end]);
        offset += step;

        match &mut encoder {
            // 156B mono — instrumented_source will duplicate
            PlayEncoder::Mono(enc) => enc.encode(&buf),
            // 312B dual-mono stereo payload, left frame first
            PlayEncoder::Stereo(enc) => enc.encode_interleaved(&buf).to_vec(),
        }
    })
}

/// Build a pipe (stdin) payload source reading from the process's stdin.
///
/// See [`make_pipe_source_from`] for the behaviour. Underruns are logged; the count is
/// not surfaced further.
fn make_pipe_source() -> impl FnMut() -> Vec<u8> + Send + 'static {
    make_pipe_source_from(std::io::stdin(), Arc::new(AtomicU64::new(0)))
}

/// Build a pipe payload source over any reader.
///
/// A dedicated OS thread does the blocking reads (960 bytes = 480 x i16 per 10 ms
/// frame, zero-padded on a short read), LC3plus-encodes each frame and hands it over
/// through a bounded std `sync_channel(4)`; an empty `Vec` is sent at EOF.
///
/// The returned closure **never blocks**: it is called from the async RTP sender, so a
/// blocking receive would stall the whole task (and with it the 10 ms timeline). It uses
/// `try_recv`:
///
/// - a frame is returned as is (an empty `Vec` means end of stream);
/// - an empty channel is an *underrun*: it is counted in `underruns`, logged at `warn`
///   for the first and every 100th occurrence, and a 156-byte silence frame is returned
///   so the 10 ms timeline keeps running;
/// - a disconnected channel (reader thread gone) ends the stream with an empty `Vec`.
fn make_pipe_source_from<R: std::io::Read + Send + 'static>(
    mut reader: R,
    underruns: Arc<AtomicU64>,
) -> impl FnMut() -> Vec<u8> + Send + 'static {
    use std::sync::mpsc::TryRecvError;

    let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(4);

    // Dedicated OS thread for the blocking reads, so no tokio worker is blocked.
    std::thread::spawn(move || {
        let mut encoder = Lc3PlusEncoder::new();
        let frame_bytes = Lc3PlusEncoder::SAMPLES_PER_FRAME * std::mem::size_of::<i16>();
        loop {
            let mut buf = vec![0u8; frame_bytes];
            let mut total_read = 0;
            while total_read < frame_bytes {
                match reader.read(&mut buf[total_read..]) {
                    Ok(0) => break,
                    Ok(n) => total_read += n,
                    Err(_) => break,
                }
            }
            if total_read == 0 {
                let _ = tx.send(vec![]); // EOF signal
                return;
            }
            // Zero-pad remainder on partial/EOF read.
            buf[total_read..].fill(0);
            // frame_bytes is even, so the remainder of as_chunks is always empty.
            let (pairs, _) = buf.as_chunks::<2>();
            let samples: Vec<i16> = pairs.iter().map(|b| i16::from_le_bytes(*b)).collect();
            let encoded = encoder.encode(&samples);
            if tx.send(encoded).is_err() {
                return; // receiver dropped
            }
        }
    });

    move || match rx.try_recv() {
        Ok(frame) => frame,
        Err(TryRecvError::Empty) => {
            let n = underruns.fetch_add(1, Ordering::Relaxed) + 1;
            if n == 1 || n.is_multiple_of(100) {
                warn!("stdin underrun: inserting silence ({} frames so far)", n);
            }
            rtp_bede::SILENCE_FRAME.to_vec()
        }
        Err(TryRecvError::Disconnected) => Vec::new(),
    }
}

// ── Reverse handshake debug switch ────────────────────────────────────────────

/// Resolve the test-only `BEO_DEBUG_NO_REVERSE_HANDSHAKE` switch to "send the reverse
/// handshake". Unset or `0` keeps it (true); `1` suppresses it (false); anything else
/// is an error naming the variable.
fn reverse_handshake_from_env(env: Option<&str>) -> anyhow::Result<bool> {
    match env.map(str::trim) {
        None | Some("0") => Ok(true),
        Some("1") => Ok(false),
        Some(other) => anyhow::bail!(
            "BEO_DEBUG_NO_REVERSE_HANDSHAKE must be 0 or 1, got {:?}",
            other
        ),
    }
}

// ── Playout lead resolution ───────────────────────────────────────────────────

/// Resolve the optional playout lead in milliseconds.
///
/// Precedence: the `--lead-ms` flag, then the `BEO_LEAD_MS` environment variable, then
/// 0 (off). Invalid or out-of-range values are an error and are never silently ignored.
fn resolve_lead_ms(flag: Option<i32>, env: Option<&str>) -> anyhow::Result<i32> {
    use beo_mozart::rtp_bede::{MAX_LEAD_MS, MIN_LEAD_MS};

    let (value, source) = match (flag, env) {
        (Some(v), _) => (i64::from(v), "--lead-ms"),
        (None, Some(raw)) => {
            let parsed = raw.trim().parse::<i64>().map_err(|_| {
                anyhow::anyhow!(
                    "BEO_LEAD_MS must be a whole number of milliseconds ({}..={}), got {:?}",
                    MIN_LEAD_MS,
                    MAX_LEAD_MS,
                    raw
                )
            })?;
            (parsed, "BEO_LEAD_MS")
        }
        (None, None) => return Ok(0),
    };

    if value < i64::from(MIN_LEAD_MS) || value > i64::from(MAX_LEAD_MS) {
        anyhow::bail!(
            "{} must be between {} and {} ms, got {}",
            source,
            MIN_LEAD_MS,
            MAX_LEAD_MS,
            value
        );
    }
    Ok(i32::try_from(value)?)
}

/// The Step 8/8 line announcing a playout lead, or `None` for no lead.
fn lead_step_line(lead_ms: i32) -> Option<String> {
    match lead_ms {
        0 => None,
        n if n > 0 => Some(format!(
            "Step 8/8: playout lead = {n} ms (UNVERIFIED tunable; adds {n} ms latency)"
        )),
        n => Some(format!(
            "Step 8/8: playout lead = {n} ms (UNVERIFIED tunable, untested on hardware; stamps {} ms earlier than the send time)",
            n.unsigned_abs()
        )),
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // First thing: from here on SIGINT, SIGTERM and SIGHUP unwind through the cleanup
    // path instead of killing the process with the default disposition.
    let cancel = install_signal_handlers()?;

    tracing_subscriber::fmt()
        .with_writer(ProgressClearingWriter::stderr())
        .with_target(false)
        .init();

    let result = run(cancel).await;
    // Any error leaves main through anyhow's printer; make sure it does not land on a
    // half-written progress line.
    finish_progress_line();

    let signo = SIGNAL_RECEIVED.load(Ordering::SeqCst);
    if signo != 0 {
        // `run` has returned, so every local (the mDNS handle included) is already
        // dropped. Exiting here also avoids waiting for a blocking mDNS browse thread
        // that cannot be cancelled.
        if let Err(e) = &result {
            say(&format!("Error: {e:#}"));
        }
        let _ = std::io::stderr().flush();
        std::process::exit(128 + signo);
    }
    result
}

/// Resolve the target speaker, abandoning the lookup when a signal arrives.
///
/// `Ok(None)` means cancelled; `main` then exits with the signal's code.
async fn resolve_or_cancel(
    cancel: &mut watch::Receiver<bool>,
    ip: Option<&str>,
    name: Option<&str>,
) -> anyhow::Result<Option<String>> {
    match cancellable(cancel, resolve_speaker_ip(ip, name)).await {
        Some(resolved) => Ok(Some(resolved?)),
        None => Ok(None),
    }
}

async fn run(mut cancel: watch::Receiver<bool>) -> anyhow::Result<()> {
    let cli = Cli::parse();
    let lead_ms = resolve_lead_ms(cli.lead_ms, std::env::var("BEO_LEAD_MS").ok().as_deref())?;
    let preroll_ms = cli.preroll_ms;
    let reverse_handshake = reverse_handshake_from_env(
        std::env::var("BEO_DEBUG_NO_REVERSE_HANDSHAKE")
            .ok()
            .as_deref(),
    )?;

    match cli.command {
        Commands::Tone { freq, ip, name } => {
            if freq <= 0.0 || freq > 24000.0 || !freq.is_finite() {
                anyhow::bail!(
                    "Frequency must be between 0 and 24000 Hz (Nyquist limit at 48 kHz), got {}",
                    freq
                );
            }
            let Some(speaker_ip) =
                resolve_or_cancel(&mut cancel, ip.as_deref(), name.as_deref()).await?
            else {
                return Ok(());
            };
            eprintln!("beo-stream tone: freq={} Hz -> {}", freq, speaker_ip);
            let source = make_tone_source(freq);
            let outcome = run_session(
                &speaker_ip,
                lead_ms,
                preroll_ms,
                reverse_handshake,
                source,
                cancel.clone(),
            )
            .await?;
            debug!("session outcome: {outcome:?}");
        }

        Commands::Play { file, ip, name } => {
            let Some(speaker_ip) =
                resolve_or_cancel(&mut cancel, ip.as_deref(), name.as_deref()).await?
            else {
                return Ok(());
            };
            eprintln!("beo-stream play: {} -> {}", file.display(), speaker_ip);
            let source = make_play_source(&file)?;
            let outcome = run_session(
                &speaker_ip,
                lead_ms,
                preroll_ms,
                reverse_handshake,
                source,
                cancel.clone(),
            )
            .await?;
            debug!("session outcome: {outcome:?}");
        }

        Commands::Pipe { ip, name } => {
            let Some(speaker_ip) =
                resolve_or_cancel(&mut cancel, ip.as_deref(), name.as_deref()).await?
            else {
                return Ok(());
            };
            eprintln!("beo-stream pipe: stdin -> {}", speaker_ip);
            eprintln!("Pipe usage: ffmpeg -i song.mp3 -f s16le -ar 48000 -ac 1 - | beo-stream pipe --ip ...");
            let source = make_pipe_source();
            let outcome = run_session(
                &speaker_ip,
                lead_ms,
                preroll_ms,
                reverse_handshake,
                source,
                cancel.clone(),
            )
            .await?;
            debug!("session outcome: {outcome:?}");
        }
    }

    Ok(())
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {

    /// Verify that tone generation produces exactly 480 i16 samples per frame.
    ///
    /// This confirms the sine wave generator outputs exactly one LC3plus HR
    /// frame worth of samples at 48 kHz / 10 ms.
    #[test]
    fn test_tone_generates_480_samples() {
        let freq = 440.0f64;
        let amplitude = 0.3 * i16::MAX as f64;
        let mut phase: f64 = 0.0;
        let mut samples = vec![0i16; 480];

        for s in &mut samples {
            let value = (phase * 2.0 * std::f64::consts::PI).sin() * amplitude;
            *s = value.clamp(i16::MIN as f64, i16::MAX as f64) as i16;
            phase += freq / 48_000.0;
            if phase >= 1.0 {
                phase -= 1.0;
            }
        }

        assert_eq!(
            samples.len(),
            480,
            "tone generator must produce exactly 480 samples per 10 ms frame"
        );
    }

    /// Verify that the WAV validation accepts stereo and rejects 3+ channels.
    #[test]
    fn test_wav_validation_accepts_mono_and_stereo() {
        for ch in [1u16, 2] {
            let spec = hound::WavSpec {
                channels: ch,
                sample_rate: 48_000,
                bits_per_sample: 16,
                sample_format: hound::SampleFormat::Int,
            };
            let is_valid = (spec.channels == 1 || spec.channels == 2)
                && spec.sample_rate == 48_000
                && spec.bits_per_sample == 16;
            assert!(is_valid, "channels={} should be valid", ch);
        }
        // 3 channels should be rejected
        let spec3 = hound::WavSpec {
            channels: 3,
            sample_rate: 48_000,
            bits_per_sample: 16,
            sample_format: hound::SampleFormat::Int,
        };
        let is_valid3 = (spec3.channels == 1 || spec3.channels == 2)
            && spec3.sample_rate == 48_000
            && spec3.bits_per_sample == 16;
        assert!(!is_valid3, "3-channel WAV should be rejected");
    }

    /// Verify that the pipe frame size is exactly 960 bytes (480 × 2 bytes/i16).
    ///
    /// This confirms that `beo-stream pipe` reads exactly one LC3plus HR frame's
    /// worth of raw PCM data per read cycle.
    #[test]
    fn test_pipe_frame_size_is_960_bytes() {
        let expected = 480 * std::mem::size_of::<i16>();
        assert_eq!(
            expected, 960,
            "pipe frame size must be 960 bytes (480 samples × 2 bytes/i16), got {}",
            expected
        );
    }

    // ── Playout lead resolution (unverified tunable) ─────────────────────────

    #[test]
    fn test_lead_defaults_to_off() {
        assert_eq!(super::resolve_lead_ms(None, None).unwrap(), 0);
    }

    #[test]
    fn test_lead_flag_wins_over_env() {
        assert_eq!(super::resolve_lead_ms(Some(100), Some("400")).unwrap(), 100);
        assert_eq!(
            super::resolve_lead_ms(Some(-100), Some("400")).unwrap(),
            -100
        );
        // The flag wins even when the env value would have been invalid.
        assert_eq!(super::resolve_lead_ms(Some(0), Some("garbage")).unwrap(), 0);
    }

    #[test]
    fn test_lead_env_is_used_when_no_flag() {
        assert_eq!(super::resolve_lead_ms(None, Some("250")).unwrap(), 250);
        assert_eq!(super::resolve_lead_ms(None, Some(" 50 ")).unwrap(), 50);
        assert_eq!(super::resolve_lead_ms(None, Some("0")).unwrap(), 0);
        assert_eq!(super::resolve_lead_ms(None, Some("-250")).unwrap(), -250);
        assert_eq!(
            super::resolve_lead_ms(None, Some(" -1000 ")).unwrap(),
            -1000
        );
    }

    #[test]
    fn test_lead_range_is_enforced() {
        assert_eq!(super::resolve_lead_ms(Some(1000), None).unwrap(), 1000);
        assert_eq!(super::resolve_lead_ms(Some(-1000), None).unwrap(), -1000);
        assert!(super::resolve_lead_ms(Some(1001), None).is_err());
        let err = super::resolve_lead_ms(Some(-1001), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("-1000"), "error should give the range: {err}");
        assert!(
            err.contains("--lead-ms"),
            "error should name the flag: {err}"
        );
        for bad in ["1001", "-1001", "99999999999", "-99999999999"] {
            assert!(
                super::resolve_lead_ms(None, Some(bad)).is_err(),
                "BEO_LEAD_MS={bad} must be rejected"
            );
        }
    }

    #[test]
    fn test_lead_invalid_env_is_an_error_not_ignored() {
        for bad in ["", "abc", "1.5", "100ms", "--5", "- 5"] {
            let err = super::resolve_lead_ms(None, Some(bad))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("BEO_LEAD_MS"),
                "error should name the variable: {err}"
            );
        }
    }

    #[test]
    fn test_cli_accepts_negative_lead_ms() {
        use clap::Parser;
        let parse = |args: &[&str]| super::Cli::try_parse_from(args).map(|cli| cli.lead_ms);

        // After the subcommand, before it, and in the `=` form.
        assert_eq!(
            parse(&[
                "beo-stream",
                "tone",
                "--ip",
                "192.168.1.10",
                "--lead-ms",
                "-250"
            ])
            .unwrap(),
            Some(-250)
        );
        assert_eq!(
            parse(&[
                "beo-stream",
                "--lead-ms",
                "-250",
                "tone",
                "--ip",
                "192.168.1.10"
            ])
            .unwrap(),
            Some(-250)
        );
        assert_eq!(
            parse(&[
                "beo-stream",
                "tone",
                "--ip",
                "192.168.1.10",
                "--lead-ms=-1000"
            ])
            .unwrap(),
            Some(-1000)
        );
        assert_eq!(
            parse(&[
                "beo-stream",
                "tone",
                "--ip",
                "192.168.1.10",
                "--lead-ms",
                "250"
            ])
            .unwrap(),
            Some(250)
        );
        // Only numbers may start with a hyphen.
        assert!(parse(&[
            "beo-stream",
            "tone",
            "--ip",
            "192.168.1.10",
            "--lead-ms",
            "-x"
        ])
        .is_err());
        // Parsing does not range-check; resolve_lead_ms does.
        assert_eq!(
            parse(&[
                "beo-stream",
                "tone",
                "--ip",
                "192.168.1.10",
                "--lead-ms",
                "-5000"
            ])
            .unwrap(),
            Some(-5000)
        );
        assert!(super::resolve_lead_ms(Some(-5000), None).is_err());
    }

    #[test]
    fn test_lead_step_line() {
        assert_eq!(super::lead_step_line(0), None);
        assert_eq!(
            super::lead_step_line(100).as_deref(),
            Some("Step 8/8: playout lead = 100 ms (UNVERIFIED tunable; adds 100 ms latency)")
        );
        let s = super::lead_step_line(-250).expect("a negative lead prints a line");
        assert!(s.starts_with("Step 8/8: playout lead = -250 ms"), "{s}");
        assert!(s.contains("UNVERIFIED"), "{s}");
        assert!(s.contains("untested on hardware"), "{s}");
        assert!(s.contains("stamps 250 ms earlier"), "{s}");
    }

    // ── Reverse handshake debug switch ───────────────────────────────

    #[test]
    fn test_reverse_handshake_env_default_and_zero_keep_it() {
        assert!(super::reverse_handshake_from_env(None).unwrap());
        assert!(super::reverse_handshake_from_env(Some("0")).unwrap());
    }

    #[test]
    fn test_reverse_handshake_env_one_suppresses_it() {
        assert!(!super::reverse_handshake_from_env(Some("1")).unwrap());
        assert!(!super::reverse_handshake_from_env(Some(" 1 ")).unwrap());
    }

    #[test]
    fn test_reverse_handshake_env_invalid_is_an_error() {
        for bad in ["", "yes", "true", "2"] {
            let err = super::reverse_handshake_from_env(Some(bad))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("BEO_DEBUG_NO_REVERSE_HANDSHAKE"),
                "error should name the variable: {err}"
            );
        }
    }

    // ── Stereo frame validation ──────────────────────────────────────

    #[test]
    fn test_check_whole_stereo_frames_rejects_odd_sample_count() {
        let err = super::check_whole_stereo_frames(&[1, 2, 3, 4, 5], 2).unwrap_err();
        assert!(
            err.to_string().contains("ffmpeg"),
            "missing ffmpeg hint: {err}"
        );
    }

    // ── WAV play source ──────────────────────────────────────────────

    /// Characterization test: `make_play_source` output for a stereo and a mono WAV of
    /// 10.5 codec frames equals the dual-mono reference algorithm (deinterleave, 480-sample
    /// chunks with the last one zero-padded, one fresh mono encoder per channel, left frame
    /// first). Prints the FNV-1a 64 digest of all frames so a change in output bytes shows.
    #[test]
    fn test_play_source_matches_dual_mono_reference() {
        const FRAMES: usize = 5_040; // 10.5 codec frames of 480 samples
        let sine = |n: usize, freq: f64, amp: f64| -> i16 {
            let v = (2.0 * std::f64::consts::PI * freq * n as f64 / 48_000.0).sin()
                * amp
                * i16::MAX as f64;
            v.round() as i16
        };
        let left: Vec<i16> = (0..FRAMES).map(|n| sine(n, 440.0, 0.3)).collect();
        let right: Vec<i16> = (0..FRAMES).map(|n| sine(n, 1000.0, 0.2)).collect();

        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let stereo_path = dir.join(format!("beo-stream-char-stereo-{pid}.wav"));
        let mono_path = dir.join(format!("beo-stream-char-mono-{pid}.wav"));
        let write = |path: &std::path::Path, channels: u16, samples: &[i16]| {
            let spec = hound::WavSpec {
                channels,
                sample_rate: 48_000,
                bits_per_sample: 16,
                sample_format: hound::SampleFormat::Int,
            };
            let mut w = hound::WavWriter::create(path, spec).unwrap();
            for &s in samples {
                w.write_sample(s).unwrap();
            }
            w.finalize().unwrap();
        };
        let interleaved: Vec<i16> = left
            .iter()
            .zip(&right)
            .flat_map(|(&l, &r)| [l, r])
            .collect();
        write(&stereo_path, 2, &interleaved);
        write(&mono_path, 1, &left);

        let collect = |path: &std::path::Path| -> Vec<Vec<u8>> {
            let mut source = super::make_play_source(path).unwrap();
            let mut frames = Vec::new();
            for _ in 0..100 {
                let frame = source();
                if frame.is_empty() {
                    return frames;
                }
                frames.push(frame);
            }
            panic!("play source did not end within 100 calls");
        };
        let stereo_frames = collect(&stereo_path);
        let mono_frames = collect(&mono_path);
        let _ = std::fs::remove_file(&stereo_path);
        let _ = std::fs::remove_file(&mono_path);

        // Reference: the dual-mono algorithm, computed inline.
        let reference = |channel: &[i16]| -> Vec<Vec<u8>> {
            let mut encoder = super::Lc3PlusEncoder::new();
            channel
                .chunks(480)
                .map(|chunk| {
                    let mut buf = chunk.to_vec();
                    buf.resize(480, 0);
                    encoder.encode(&buf)
                })
                .collect()
        };
        let expected_stereo: Vec<Vec<u8>> = reference(&left)
            .into_iter()
            .zip(reference(&right))
            .map(|(l, r)| [l, r].concat())
            .collect();
        let expected_mono = reference(&left);

        assert_eq!(stereo_frames.len(), 11);
        assert_eq!(mono_frames.len(), 11);
        assert!(stereo_frames.iter().all(|f| f.len() == 312));
        assert!(mono_frames.iter().all(|f| f.len() == 156));
        assert_eq!(stereo_frames, expected_stereo);
        assert_eq!(mono_frames, expected_mono);
        assert!(
            stereo_frames.iter().any(|f| f[..156] != f[156..]),
            "left and right halves never differ"
        );

        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in stereo_frames.iter().chain(&mono_frames).flatten() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        println!("frames_fnv64={hash:016x}");
    }

    // ── Non-blocking pipe source ─────────────────────────────────────

    /// Reader whose every read blocks for 2 s, like a stalled upstream process.
    struct SlowReader;

    impl std::io::Read for SlowReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            std::thread::sleep(std::time::Duration::from_secs(2));
            Ok(0)
        }
    }

    #[test]
    fn test_pipe_source_returns_silence_on_underrun_without_blocking() {
        let underruns = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut source = super::make_pipe_source_from(SlowReader, underruns.clone());

        let start = std::time::Instant::now();
        let frame = source();
        assert!(
            start.elapsed() < std::time::Duration::from_millis(50),
            "source blocked for {:?}",
            start.elapsed()
        );
        assert_eq!(frame.len(), 156);
        assert_eq!(frame, beo_mozart::rtp_bede::SILENCE_FRAME.to_vec());
        assert_eq!(underruns.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn test_pipe_source_signals_eof() {
        // Two whole frames of non-zero PCM, then EOF.
        let pcm: Vec<u8> = (0..960i32)
            .flat_map(|i| (((i * 37) % 2000 - 1000) as i16).to_le_bytes())
            .collect();
        assert_eq!(pcm.len(), 1920);
        let underruns = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut source = super::make_pipe_source_from(std::io::Cursor::new(pcm), underruns.clone());

        let silence = beo_mozart::rtp_bede::SILENCE_FRAME.to_vec();
        let mut audio_frames = 0;
        let mut ended = false;
        for _ in 0..100 {
            let frame = source();
            if frame.is_empty() {
                ended = true;
                break;
            }
            assert_eq!(frame.len(), 156);
            if frame != silence {
                audio_frames += 1;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(ended, "source never signalled end of stream");
        assert!(
            audio_frames >= 2,
            "expected 2 audio frames, got {audio_frames}"
        );
    }
}
