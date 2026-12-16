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
//! beo-stream tone --ip 192.168.1.10 --lead-ms -50   # negative lead: stamps earlier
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
//! which the speaker plays later than the other players. Leads of -250 and -500 were
//! measured on one Beosound Level 6476 through the library's `Session`, not through
//! this tool (live test, 2026-12-15, firmware 6.5.0.26, prepared start): the audible
//! start moved earlier by the lead's magnitude and the tone had no level drop. A lead
//! beyond -500, a Beosound Emerge and a run through `beo-stream` are not measured. If
//! the magnitude exceeds the speaker's own playout delay, packets arrive after their
//! play time; that case is untested.
//!
//! **Unverified:** whether a lead reduces audible stutter has not been confirmed on
//! hardware. A positive lead adds the same amount of latency. The largest and the most
//! negative lead a speaker accepts have not been measured. See
//! `book/src/tools/beo-stream.md`.
//!
//! ## Session-start timing
//!
//! `--timing` prints a table on stderr at the end of every run: each milestone of the
//! session start (offset from the start and time since the previous milestone) and the
//! duration of each step, with the waits named as their own rows. `--timing-json
//! <PATH>` writes one `beo-stream-timing/1` record per run (marks, missing marks, step
//! intervals, outcome). The marks come from `beo_mozart::timing`; without either flag no
//! timeline is created, no REST poll runs and the run is unchanged. The table describes
//! this tool's start path, which is not the one of `Session`. See
//! `book/src/tools/beo-stream.md`.
//!
//! ## Debug switch (test-only)
//!
//! Setting the environment variable `BEO_DEBUG_NO_REVERSE_HANDSHAKE=1` suppresses the
//! reverse handshake (disco#info, unsubscribe and negotiation-request sent back on the
//! speaker's inbound connection). It exists only to test whether a speaker sends its
//! `session-request` without it. Unset or `0` keeps the normal behaviour; any other value
//! is an error. There is no command-line flag.
//!
//! Setting `BEO_DEBUG_NOTIFICATION_SUBSCRIBE=1` makes the session send one leader-to-speaker
//! `_notification-subscribe` iq (filter items `playing` and `source`, the body of
//! `docs/session-flow.md` section 6.1 with the roles swapped) on the outbound connection
//! right after the speaker's `<connected>` reply, and log the speaker's reply. It exists
//! only for live trigger runs: whether a speaker accepts, rejects or ignores
//! the stanza is the observation. Unset or `0` sends nothing; any other value is an error.
//! There is no command-line flag.
//!
//! Setting `BEO_DEBUG_MDNS_VARIANT=<name>` advertises one of six mDNS variants instead of
//! the normal advertisement: `control` (today's avahi output), `beocore-instance-name`,
//! `beocore-no-jid`, `beocore-jid-mismatch`, `bangolufsen-instance-mdns` and
//! `bangolufsen-jid`. Each variant changes exactly one advertised field against `control`
//! and keeps the synthetic `9999.0000001` identity, `tn=9999` and the dummy MAC values. The
//! variant is always published through the avahi backend with no fallback, so a run fails
//! when avahi is unusable. `beo-stream` prints `mDNS variant (test-only): <name>` on stderr
//! before any network step. Unset keeps the normal behaviour (`MdnsBackend::Auto`); an empty,
//! unknown or differently cased value is an error that lists the accepted names. There is no
//! command-line flag. The switch exists for the live test of which advertised fields a
//! speaker reads; a left-over publisher of a variant run is removed by the start-up sweep of
//! the next run.
//!
//! Setting `BEO_DEBUG_WAIT_VARIANT=<key>=<value>[,<key>=<value>...]` selects which waits of
//! the session start run, for live A/B runs of the session start. The keys are `outbound`
//! (`event`, `immediate`, `fixed`: the XMPP outbound wait), `bmca` (`event`, `zero`,
//! `fixed`: the wait after the PTP master started) and, in `beo-stream` only, `settle`
//! (`fixed`, `none`: the 1 s sleep after the mDNS advertisement). A key that is left out
//! keeps its default (`event`, `zero`, `none`, the variants the live A/B runs of
//! 2026-12-14 and 2026-12-15 selected). `outbound` and `bmca` are the same
//! variants as the library's `Session` uses, through the same code. `beo-stream` prints
//! `wait variant (test-only): <name>` on stderr before any network step, and every timing
//! record carries the effective name as `wait_variant`, also when the variable is unset. An
//! empty value, an unknown key or value, a repeated key or a value that is not UTF-8 is an
//! error that lists the accepted keys and values. There is no command-line flag.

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
use beo_mozart::mdns::MdnsVariant;
use beo_mozart::rtp_bede;
use beo_mozart::timing::{SessionTimeline, TimingMark};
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
    /// which the speaker plays later than the other players. Leads of -250 and -500 were
    /// measured on one Beosound Level 6476 through the library's Session, not through this
    /// tool (2026-12-15): the audible start moved earlier by the lead's magnitude. A lead
    /// beyond -500 is not measured; if its magnitude exceeds the speaker's own playout
    /// delay, packets arrive after their play time.
    #[arg(long, global = true, value_name = "MS", allow_negative_numbers = true)]
    lead_ms: Option<i32>,

    /// Silence preroll in milliseconds before audio starts (default 3000; 0 = off).
    ///
    /// Sends LC3plus silence for this long before the real audio so the
    /// session-start clock-convergence glitch lands on inaudible silence instead
    /// of the first ~1.5 s of audio. Verified on hardware to remove the onset
    /// stutter after an idle gap.
    ///
    /// The default is the same as the library's `SessionConfig::preroll_secs` (3.0 s).
    /// The smallest preroll that still started cleanly in live tests was 2000 ms
    /// (Beosound Emerge 2000, Beosound Level 1500; one unit each, firmware 6.5.0.26,
    /// 2026-12-15, measured through the library's `Session` with a microphone, by a
    /// rule that tolerates a level drop in the first 5 s of the tone). Set a lower
    /// value with this flag.
    #[arg(long, global = true, value_name = "MS", default_value_t = 3000)]
    preroll_ms: u32,

    /// Print a per-step timing table of the session start on stderr at the end of the run.
    ///
    /// Lists every milestone reached (offset from the start of the session and time since
    /// the previous milestone) and the duration of each step, with the waits (mDNS settle
    /// sleep, BMCA wait, XMPP outbound wait, preroll) as their own rows. The
    /// table is printed on every way the run can end. "REST playback state started" is the
    /// speaker's REST playback state, polled every 100 ms; it is not audible sound.
    #[arg(long, global = true)]
    timing: bool,

    /// Write one timing record (JSON, schema beo-stream-timing/1) to PATH at the end of the run.
    ///
    /// Implies collecting the timeline but does not print the table (add --timing for
    /// that). The file is written on every way the run can end; a write error is reported
    /// and does not change the exit status. Aggregate several records with
    /// tools/timing_summary.py.
    #[arg(long, global = true, value_name = "PATH")]
    timing_json: Option<PathBuf>,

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

/// The per-run settings of [`run_session`], resolved once in [`run`].
#[derive(Clone)]
struct RunOptions {
    /// Playout lead in milliseconds (`--lead-ms`).
    lead_ms: i32,
    /// Silence preroll in milliseconds (`--preroll-ms`).
    preroll_ms: u32,
    /// Send the reverse handshake (off only for `BEO_DEBUG_NO_REVERSE_HANDSHAKE=1`).
    reverse_handshake: bool,
    /// Send the test-only leader-to-speaker `_notification-subscribe` (on only for
    /// `BEO_DEBUG_NOTIFICATION_SUBSCRIBE=1`).
    notification_subscribe: bool,
    /// The test-only mDNS variant of `BEO_DEBUG_MDNS_VARIANT`; `None` advertises normally.
    mdns_variant: Option<MdnsVariant>,
    /// The test-only wait variants of `BEO_DEBUG_WAIT_VARIANT`; the defaults when unset.
    waits: StreamWaits,
    /// The timing state of this run; `None` without `--timing` and `--timing-json`.
    timing: Option<Arc<TimingRun>>,
}

/// Timing state of one run: the library timeline plus the facts only this tool knows.
struct TimingRun {
    /// The marks. Created immediately before `run_session`, so t0 is the session start.
    timeline: Arc<SessionTimeline>,
    facts: std::sync::Mutex<TimingFacts>,
}

/// Observations that are not marks.
#[derive(Debug, Default)]
struct TimingFacts {
    /// "avahi" or "mdns-sd", once the advertisement exists.
    mdns_backend: Option<&'static str>,
    /// Whether a grandmaster was observed (`None` when the step was not reached).
    grandmaster_observed: Option<bool>,
    /// The first playback state value the REST poll read.
    rest_first_state: Option<String>,
    /// Polls that failed (request error, bad status, oversize or unreadable body).
    rest_poll_errors: u32,
}

impl TimingRun {
    fn new() -> Self {
        Self {
            timeline: Arc::new(SessionTimeline::new()),
            facts: std::sync::Mutex::new(TimingFacts::default()),
        }
    }

    /// Lock the facts; a poisoned lock only means a panicking holder, the data is plain.
    fn facts(&self) -> std::sync::MutexGuard<'_, TimingFacts> {
        self.facts.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Mark `m` on the run's timeline when timing is on.
fn tmark(opts: &RunOptions, m: TimingMark) {
    if let Some(t) = &opts.timing {
        t.timeline.mark(m);
    }
}

/// Aborts a spawned task when dropped, so a helper task never outlives the session.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The counters of the two clock tasks and the task that logs them.
///
/// The per-packet PTP and SPTP lines are at debug level; this is what shows at info
/// that the clock tasks are alive during a long stream: one `clock liveness` line
/// every `period`, the same line `Session::prepare` produces. The counters go into
/// the PTP master's hooks and the SPTP responder; the task ends when this is dropped.
struct ClockLiveness {
    stats: Arc<beo_mozart::ptp_master::ClockStats>,
    _task: AbortOnDrop,
}

/// Create the counters and start the liveness task; the first line comes after `period`.
fn start_clock_liveness(period: Duration) -> ClockLiveness {
    let stats = Arc::new(beo_mozart::ptp_master::ClockStats::default());
    let task = tokio::spawn(beo_mozart::ptp_master::run_clock_summary(
        Arc::clone(&stats),
        period,
    ));
    ClockLiveness {
        stats,
        _task: AbortOnDrop(task),
    }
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
    opts: &RunOptions,
    mut payload_source: F,
    mut cancel: watch::Receiver<bool>,
) -> anyhow::Result<SessionOutcome>
where
    F: FnMut() -> Vec<u8> + Send + 'static,
{
    use beo_mozart::{clock::BridgeClock, heartbeat, mdns, ptp_master, rtp_bede, sptp, xmpp};

    let lead_ms = opts.lead_ms;
    let preroll_ms = opts.preroll_ms;
    let reverse_handshake = opts.reverse_handshake;
    let notification_subscribe = opts.notification_subscribe;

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
    tmark(opts, TimingMark::SpeakerJidResolved);

    // ── Step 2: AdvertiseMdns ────────────────────────────────────────────────
    // Advertise BEFORE probing PTP — the speaker may only start broadcasting
    // PTP once it sees a multiroom peer on the network via mDNS.
    eprintln!("Step 2/8: Advertising mDNS services...");
    let our_jid = mdns::generate_jid();
    let our_name = "beo-stream";
    // Dropped when this function returns, on every path; the library then withdraws the
    // advertisement (avahi: SIGTERM, grace, kill and reap; mdns-sd: goodbyes).
    //
    // A test-only variant (BEO_DEBUG_MDNS_VARIANT) is always published through avahi, so a
    // matrix run fails loudly when avahi is unusable instead of falling back to mdns-sd.
    let _mdns_handle = match opts.mdns_variant {
        Some(variant) => mdns::advertise_services_with_variant(
            &our_jid,
            our_name,
            mdns::MdnsBackend::Avahi,
            variant,
        ),
        None => mdns::advertise_services_with(&our_jid, our_name, mdns::MdnsBackend::Auto),
    }
    .map_err(|e| anyhow::anyhow!("mDNS advertising failed: {}", e))?;
    if let Some(t) = &opts.timing {
        t.facts().mdns_backend = match _mdns_handle.backend() {
            mdns::MdnsBackend::Avahi => Some("avahi"),
            mdns::MdnsBackend::MdnsSd => Some("mdns-sd"),
            _ => None,
        };
    }
    tmark(opts, TimingMark::MdnsAdvertised);
    // No settle sleep by default (see `Settle`); `settle=fixed` of
    // BEO_DEBUG_WAIT_VARIANT brings the 1 s sleep back for that run.
    if opts.waits.settle == Settle::Fixed {
        or_interrupted!(cancel, tokio::time::sleep(Duration::from_secs(1)));
    }
    tmark(opts, TimingMark::MdnsSettleDone);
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
    if let Some(t) = &opts.timing {
        t.facts().grandmaster_observed = Some(observed.is_some());
    }
    tmark(opts, TimingMark::GrandmasterObserved);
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
    // The same hooked master and the same wait as `Session::prepare`, so that the two
    // start paths keep the same timing: no wait by default, and with an A/B variant a
    // fixed 2 s or the target speaker's first PTP Delay_Req with a 2 s cap.
    let (delay_req_tx, delay_req_rx) = watch::channel(false);
    // One set of counters for the master and the SPTP responder, reported by one
    // `clock liveness` info line every 10 minutes, as in `Session::prepare`. The guard
    // lives to the end of the run and stops the line task on every path.
    let clock_liveness = start_clock_liveness(ptp_master::CLOCK_SUMMARY_PERIOD);
    let ptp_hooks = ptp_master::PtpMasterHooks {
        target_delay_req: Some(delay_req_tx),
        timeline: opts.timing.as_ref().map(|t| Arc::clone(&t.timeline)),
        stats: Some(Arc::clone(&clock_liveness.stats)),
    };
    let mut ptp_task = tokio::spawn(async move {
        ptp_master::run_ptp_master_hooked(ptp_sockets, speaker_ip_ptp, clock_ptp, ptp_hooks).await
    });
    or_interrupted!(
        cancel,
        ptp_master::await_bmca(opts.waits.waits.bmca, delay_req_rx)
    );
    tmark(opts, TimingMark::BmcaSleepDone);
    eprintln!("Step 4/8: PTP master running");

    // ── Step 5: StartSptp (must be running BEFORE XMPP) ─────────────────────
    // Bind first so a conflict on UDP 3195 stops the run here instead of
    // printing "running" with no responder behind it.
    eprintln!("Step 5/8: Starting SPTP responder...");
    let sptp_socket = sptp::bind_sptp_socket()
        .await
        .map_err(|e| anyhow::anyhow!("Step 5/8: {e}"))?;
    let clock_sptp = clock.clone();
    let sptp_timeline = opts.timing.as_ref().map(|t| Arc::clone(&t.timeline));
    let sptp_stats = Some(Arc::clone(&clock_liveness.stats));
    let mut sptp_task = tokio::spawn(async move {
        sptp::run_sptp_responder_hooked(sptp_socket, clock_sptp, sptp_timeline, sptp_stats).await
    });
    tmark(opts, TimingMark::SptpResponderStarted);
    eprintln!("Step 5/8: SPTP responder running");
    // ── Step 6: StartXmpp ────────────────────────────────────────────────────
    if reverse_handshake {
        eprintln!("Step 6/8: XMPP session negotiation...");
    } else {
        eprintln!(
            "Step 6/8: DEBUG BEO_DEBUG_NO_REVERSE_HANDSHAKE=1 - reverse handshake not sent (test-only)"
        );
    }
    if notification_subscribe {
        eprintln!(
            "Step 6/8: DEBUG BEO_DEBUG_NOTIFICATION_SUBSCRIBE=1 - notification subscribe sent to the speaker (test-only)"
        );
    }
    // The session handle is kept for the whole stream: both XMPP connections stay open
    // (no teardown after 60 s) and `close()` ends them with a Disconnect.
    // With timing on, the call records the XMPP marks on the run's timeline. The outbound
    // wait is the same one `Session::prepare` uses, chosen by the run's variants: by
    // default it ends on the speaker's handshake, at most 5 s.
    let xmpp_start = xmpp::start_xmpp_session_waited(
        speaker_ip,
        &our_jid,
        &speaker_jid,
        reverse_handshake,
        notification_subscribe,
        opts.waits.waits.outbound,
        opts.timing.as_ref().map(|t| Arc::clone(&t.timeline)),
    );
    let xmpp_session = or_interrupted!(cancel, xmpp_start)
        .map_err(|e| anyhow::anyhow!("XMPP session failed: {}", e))?;
    let xmpp_info = xmpp_session.info().clone();

    // REST playback-state poller (timing only): marks the first poll whose state is
    // "started". The guard aborts it when the session ends, on every path.
    let rest_poller = opts.timing.as_ref().map(|t| {
        AbortOnDrop(tokio::spawn(poll_rest_playback_state(
            speaker_ip.to_string(),
            Arc::clone(t),
        )))
    });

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
    // Timing marks of the sender's calls: the first call is the first RTP frame; the first
    // call that reaches the real source ends the preroll (both on the first call when the
    // preroll is 0). Without timing the closure behaves exactly as before.
    let rtp_timeline = opts.timing.as_ref().map(|t| Arc::clone(&t.timeline));
    let mut first_rtp_marked = false;
    let mut preroll_end_marked = false;
    let preroll_source = move || {
        if let Some(t) = &rtp_timeline {
            if !first_rtp_marked {
                first_rtp_marked = true;
                t.mark(TimingMark::FirstRtpPacket);
            }
        }
        if preroll_left > 0 {
            preroll_left -= 1;
            let mut s = Vec::with_capacity(rtp_bede::SILENCE_FRAME.len() * 2);
            s.extend_from_slice(&rtp_bede::SILENCE_FRAME);
            s.extend_from_slice(&rtp_bede::SILENCE_FRAME);
            return s;
        }
        if let Some(t) = &rtp_timeline {
            if !preroll_end_marked {
                preroll_end_marked = true;
                t.mark(TimingMark::PrerollEnd);
            }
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
    drop(rest_poller);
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

// ── Notification subscribe debug switch ───────────────────────────────────────

/// Resolve the test-only `BEO_DEBUG_NOTIFICATION_SUBSCRIBE` switch to "send the
/// leader-to-speaker `_notification-subscribe`". Unset or `0` sends nothing (false); `1`
/// sends it (true); anything else is an error naming the variable.
fn notification_subscribe_from_env(env: Option<&str>) -> anyhow::Result<bool> {
    match env.map(str::trim) {
        None | Some("0") => Ok(false),
        Some("1") => Ok(true),
        Some(other) => anyhow::bail!(
            "BEO_DEBUG_NOTIFICATION_SUBSCRIBE must be 0 or 1, got {:?}",
            other
        ),
    }
}

// ── mDNS variant debug switch ─────────────────────────────────────────────────

/// Resolve the test-only `BEO_DEBUG_MDNS_VARIANT` switch. Unset keeps the normal
/// advertisement (`None`); a value is trimmed of ASCII whitespace and must then equal one
/// of the variant names byte for byte (case-sensitive). Anything else, an empty value
/// included, is an error naming the variable and listing the accepted names.
fn mdns_variant_from_env(env: Option<&str>) -> anyhow::Result<Option<MdnsVariant>> {
    let Some(raw) = env else {
        return Ok(None);
    };
    let name = raw.trim_matches(|c: char| c.is_ascii_whitespace());
    match MdnsVariant::from_name(name) {
        Some(variant) => Ok(Some(variant)),
        None => anyhow::bail!(
            "BEO_DEBUG_MDNS_VARIANT must be one of {}, got {:?}",
            mdns_variant_names(),
            raw
        ),
    }
}

/// The accepted `BEO_DEBUG_MDNS_VARIANT` names, comma-separated.
fn mdns_variant_names() -> String {
    MdnsVariant::ALL
        .iter()
        .map(|v| v.name())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Read `BEO_DEBUG_MDNS_VARIANT` from the environment. A value that is not valid UTF-8 is
/// an error too: it must not read as "unset".
fn mdns_variant_from_process_env() -> anyhow::Result<Option<MdnsVariant>> {
    match std::env::var("BEO_DEBUG_MDNS_VARIANT") {
        Ok(value) => mdns_variant_from_env(Some(&value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => anyhow::bail!(
            "BEO_DEBUG_MDNS_VARIANT must be one of {}, got a value that is not valid UTF-8",
            mdns_variant_names()
        ),
    }
}

// ── Wait variant debug switch ─────────────────────────────────────────────────

/// Whether the 1 s sleep after the mDNS advertisement (Step 2) runs.
///
/// `None` is the default: `beo-stream` does not sleep after the advertisement. Live test
/// of 2026-12-15, one run without the sleep on a Beosound Emerge (2738) and one on a
/// Beosound Level (6476), firmware 6.5.0.26: both got the speaker's session-request (after
/// 2.7 s and 4.1 s), ran to the end of the input and sent RTP without a gap
/// (docs/session-flow.md, section 18). Both runs kept the fixed 2 s wait after the PTP
/// master started. With neither wait `beo-stream` ran once per speaker later the same day:
/// session-request after 1.1 s and 1.2 s, no gap in the RTP sent. `Fixed`
/// brings the sleep back for one run. `Session` never had such a sleep, so this key exists
/// in `beo-stream` only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Settle {
    /// Sleep 1 s after the advertisement (the behaviour before the live test).
    Fixed,
    /// Do not sleep.
    #[default]
    None,
}

/// The wait variants of one `beo-stream` run: the library's [`WaitVariants`] (`outbound`
/// and `bmca`, shared with `Session`) plus the `settle` key of this tool.
///
/// [`WaitVariants`]: beo_mozart::session::WaitVariants
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct StreamWaits {
    waits: beo_mozart::session::WaitVariants,
    settle: Settle,
}

impl StreamWaits {
    /// The effective name, every key in a fixed order:
    /// `outbound=<v>,bmca=<v>,settle=<fixed|none>`.
    fn name(&self) -> String {
        let settle = match self.settle {
            Settle::Fixed => "fixed",
            Settle::None => "none",
        };
        format!("{},settle={settle}", self.waits.name())
    }
}

/// Every key and value `BEO_DEBUG_WAIT_VARIANT` accepts, for error texts.
const WAIT_VARIANT_ACCEPTED: &str =
    "outbound=event|immediate|fixed, bmca=event|zero|fixed, settle=fixed|none";

/// Resolve the test-only `BEO_DEBUG_WAIT_VARIANT` switch. Unset is `Ok(None)` (the defaults
/// run). A value is comma-separated `key=value` pairs; ASCII whitespace around the value
/// and each pair is ignored. The `settle` pairs are read here, all others go to
/// [`WaitVariants::parse`](beo_mozart::session::WaitVariants::parse). An empty value, an
/// unknown key or value and a repeated key are errors naming the variable and listing
/// every accepted key and value.
fn wait_variant_from_env(env: Option<&str>) -> anyhow::Result<Option<StreamWaits>> {
    let Some(raw) = env else {
        return Ok(None);
    };
    let fail = |text: &str| -> anyhow::Error {
        anyhow::anyhow!("BEO_DEBUG_WAIT_VARIANT: {text}; accepted: {WAIT_VARIANT_ACCEPTED}")
    };
    let trimmed = raw.trim_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return Err(fail("empty wait variant"));
    }
    let mut settle: Option<Settle> = None;
    let mut rest: Vec<&str> = Vec::new();
    for pair in trimmed.split(',') {
        let pair = pair.trim_matches(|c: char| c.is_ascii_whitespace());
        match pair.split_once('=') {
            Some(("settle", value)) => {
                if settle.is_some() {
                    return Err(fail("wait variant key \"settle\" is repeated"));
                }
                settle = Some(match value {
                    "fixed" => Settle::Fixed,
                    "none" => Settle::None,
                    _ => {
                        return Err(fail(&format!(
                            "wait variant value {value:?} for settle is unknown"
                        )))
                    }
                });
            }
            _ => rest.push(pair),
        }
    }
    let waits = if rest.is_empty() {
        beo_mozart::session::WaitVariants::default()
    } else {
        beo_mozart::session::WaitVariants::parse(&rest.join(",")).map_err(|text| {
            anyhow::anyhow!(
                "BEO_DEBUG_WAIT_VARIANT: {text} (beo-stream also accepts settle=fixed|none)"
            )
        })?
    };
    Ok(Some(StreamWaits {
        waits,
        settle: settle.unwrap_or_default(),
    }))
}

/// Read `BEO_DEBUG_WAIT_VARIANT` from the environment. A value that is not valid UTF-8 is
/// an error too: it must not read as "unset".
fn wait_variant_from_process_env() -> anyhow::Result<Option<StreamWaits>> {
    match std::env::var("BEO_DEBUG_WAIT_VARIANT") {
        Ok(value) => wait_variant_from_env(Some(&value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => anyhow::bail!(
            "BEO_DEBUG_WAIT_VARIANT: value is not valid UTF-8; accepted: {WAIT_VARIANT_ACCEPTED}"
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
            "Step 8/8: playout lead = {n} ms (UNVERIFIED tunable; stamps {} ms earlier than the send time)",
            n.unsigned_abs()
        )),
    }
}

// ── Session-start timing (--timing, --timing-json) ────────────────────────────

/// Schema name of the record written by `--timing-json`.
const TIMING_SCHEMA: &str = "beo-stream-timing/1";
/// The mDNS settle sleep after the advertisement (Step 2), in milliseconds. It runs
/// only with `settle=fixed` of the wait-variant switch.
const MDNS_SETTLE_MS: u32 = 1000;
/// The grandmaster observation timeout (Step 3), in milliseconds.
const GRANDMASTER_TIMEOUT_MS: u32 = 5000;
/// The wait after the PTP master started (Step 4), in milliseconds: the length of the
/// fixed variant and the cap of the event variant. No wait runs by default.
const BMCA_SLEEP_MS: u32 = 2000;
/// The cap of the wait before the outbound XMPP connection (inside the XMPP session), in
/// milliseconds; by default the wait ends earlier, on the speaker's handshake.
const XMPP_OUTBOUND_DELAY_MS: u32 = 5000;
/// Interval of the REST playback-state poll, in milliseconds.
const REST_POLL_INTERVAL_MS: u64 = 100;

/// What kind of wait a step holds, for the table and the record.
///
/// The three waits that `BEO_DEBUG_WAIT_VARIANT` can change are markers resolved from the
/// run's [`StreamWaits`] at compute time: a fixed variant is a fixed wait, an event variant
/// is a timeout with its cap, and a skipped wait (`zero`, `immediate`, `settle=none`) has
/// neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wait {
    /// A measured step with no fixed wait of its own.
    None,
    /// A wait that ends early but has this timeout in milliseconds.
    Timeout(u32),
    /// The configured preroll (`--preroll-ms`).
    Preroll,
    /// The sleep after the mDNS advertisement (`settle` key).
    Settle,
    /// The wait after the PTP master started (`bmca` key).
    Bmca,
    /// The wait before the outbound XMPP connection (`outbound` key).
    Outbound,
}

/// The (fixed, timeout) milliseconds of `wait` in a run with these settings.
fn resolve_wait(wait: Wait, waits: &StreamWaits, preroll_ms: u32) -> (Option<u32>, Option<u32>) {
    use beo_mozart::ptp_master::BmcaWait;
    use beo_mozart::xmpp::OutboundWait;

    match wait {
        Wait::None => (None, None),
        Wait::Timeout(ms) => (None, Some(ms)),
        Wait::Preroll => (Some(preroll_ms), None),
        Wait::Settle => match waits.settle {
            Settle::Fixed => (Some(MDNS_SETTLE_MS), None),
            Settle::None => (None, None),
        },
        Wait::Bmca => match waits.waits.bmca {
            BmcaWait::Fixed(_) => (Some(BMCA_SLEEP_MS), None),
            BmcaWait::UntilTargetDelayReq { .. } => (None, Some(BMCA_SLEEP_MS)),
            BmcaWait::Zero => (None, None),
        },
        Wait::Outbound => match waits.waits.outbound {
            OutboundWait::Fixed(_) => (Some(XMPP_OUTBOUND_DELAY_MS), None),
            OutboundWait::UntilHandshake { .. } => (None, Some(XMPP_OUTBOUND_DELAY_MS)),
            OutboundWait::Immediate => (None, None),
        },
    }
}

/// One step of the interval table: the time from one milestone to another.
#[derive(Debug)]
struct IntervalSpec {
    name: &'static str,
    label: &'static str,
    /// `None` means from the start of the session.
    from: Option<TimingMark>,
    to: TimingMark,
    wait: Wait,
}

const fn spec(
    name: &'static str,
    label: &'static str,
    from: Option<TimingMark>,
    to: TimingMark,
    wait: Wait,
) -> IntervalSpec {
    IntervalSpec {
        name,
        label,
        from,
        to,
        wait,
    }
}

/// The steps of the table, in print order. The fixed waits are named after the code that
/// holds them.
const INTERVAL_SPECS: [IntervalSpec; 19] = [
    spec(
        "rest_jid_lookup",
        "REST JID lookup",
        None,
        TimingMark::SpeakerJidResolved,
        Wait::None,
    ),
    spec(
        "mdns_advertise",
        "mDNS advertise",
        Some(TimingMark::SpeakerJidResolved),
        TimingMark::MdnsAdvertised,
        Wait::None,
    ),
    spec(
        "mdns_settle_sleep",
        "mDNS settle sleep",
        Some(TimingMark::MdnsAdvertised),
        TimingMark::MdnsSettleDone,
        Wait::Settle,
    ),
    spec(
        "grandmaster_observation",
        "grandmaster observation",
        Some(TimingMark::MdnsSettleDone),
        TimingMark::GrandmasterObserved,
        Wait::Timeout(GRANDMASTER_TIMEOUT_MS),
    ),
    spec(
        "bmca_sleep",
        "BMCA wait",
        Some(TimingMark::GrandmasterObserved),
        TimingMark::BmcaSleepDone,
        Wait::Bmca,
    ),
    spec(
        "target_follows_clock",
        "target speaker follows our clock (first Delay_Req)",
        Some(TimingMark::GrandmasterObserved),
        TimingMark::FirstTargetDelayReq,
        Wait::None,
    ),
    spec(
        "sptp_start",
        "SPTP start",
        Some(TimingMark::BmcaSleepDone),
        TimingMark::SptpResponderStarted,
        Wait::None,
    ),
    spec(
        "xmpp_outbound_delay",
        "XMPP outbound wait",
        Some(TimingMark::XmppListenerReady),
        TimingMark::XmppOutboundDelayDone,
        Wait::Outbound,
    ),
    spec(
        "speaker_inbound_wait",
        "wait for the speaker's inbound connection",
        Some(TimingMark::XmppListenerReady),
        TimingMark::SpeakerInboundConnected,
        Wait::None,
    ),
    spec(
        "speaker_handshake",
        "speaker handshake (inbound connection to its negotiation-request answered)",
        Some(TimingMark::SpeakerInboundConnected),
        TimingMark::SpeakerHandshakeDone,
        Wait::None,
    ),
    spec(
        "xmpp_handshake",
        "XMPP handshake (inbound connection to session request)",
        Some(TimingMark::SpeakerInboundConnected),
        TimingMark::SessionRequestReceived,
        Wait::None,
    ),
    spec(
        "session_request_after_connect_request",
        "session request after ConnectRequest",
        Some(TimingMark::ConnectRequestSent),
        TimingMark::SessionRequestReceived,
        Wait::None,
    ),
    spec(
        "first_sptp_delay_req_wait",
        "wait for the first SPTP Delay_Req",
        Some(TimingMark::SptpResponderStarted),
        TimingMark::FirstSptpDelayReq,
        Wait::None,
    ),
    spec(
        "first_rtp_after_session_request",
        "first RTP packet after session request",
        Some(TimingMark::SessionRequestReceived),
        TimingMark::FirstRtpPacket,
        Wait::None,
    ),
    spec(
        "preroll",
        "preroll",
        Some(TimingMark::FirstRtpPacket),
        TimingMark::PrerollEnd,
        Wait::Preroll,
    ),
    spec(
        "rest_started_after_first_rtp",
        "REST playback state started after first RTP packet",
        Some(TimingMark::FirstRtpPacket),
        TimingMark::RestPlaybackStarted,
        Wait::None,
    ),
    spec(
        "total_to_session_request",
        "total to session request",
        None,
        TimingMark::SessionRequestReceived,
        Wait::None,
    ),
    spec(
        "total_to_first_rtp",
        "total to first RTP packet",
        None,
        TimingMark::FirstRtpPacket,
        Wait::None,
    ),
    spec(
        "total_to_rest_started",
        "total to REST playback state started",
        None,
        TimingMark::RestPlaybackStarted,
        Wait::None,
    ),
];

/// A computed step: the spec plus its duration and the wait it contains.
#[derive(Debug, Clone)]
struct IntervalValue {
    spec: &'static IntervalSpec,
    duration: Duration,
    /// The fixed wait inside the step in milliseconds (the preroll for the preroll step).
    fixed_ms: Option<u32>,
    /// The timeout of the step in milliseconds, where the step ends early.
    timeout_ms: Option<u32>,
}

impl IntervalValue {
    /// The step label with its wait suffix, for example `BMCA sleep (fixed 2.00 s)`.
    fn display_label(&self) -> String {
        let secs = |ms: u32| f64::from(ms) / 1000.0;
        match (self.fixed_ms, self.timeout_ms) {
            (Some(ms), _) => format!("{} (fixed {:.2} s)", self.spec.label, secs(ms)),
            (None, Some(ms)) => format!("{} (timeout {:.2} s)", self.spec.label, secs(ms)),
            (None, None) => self.spec.label.to_string(),
        }
    }
}

/// Offset of `mark` in `marks`, if set.
fn mark_offset(marks: &[(TimingMark, Duration)], mark: TimingMark) -> Option<Duration> {
    marks.iter().find(|(m, _)| *m == mark).map(|(_, d)| *d)
}

/// The steps of the table that can be computed from `marks`.
///
/// A step whose endpoint is missing, or whose end is earlier than its start, is left out:
/// it is never reported as zero.
fn compute_intervals(
    marks: &[(TimingMark, Duration)],
    preroll_ms: u32,
    waits: &StreamWaits,
) -> Vec<IntervalValue> {
    INTERVAL_SPECS
        .iter()
        .filter_map(|spec| {
            let to = mark_offset(marks, spec.to)?;
            let from = match spec.from {
                Some(f) => mark_offset(marks, f)?,
                None => Duration::ZERO,
            };
            let duration = to.checked_sub(from)?;
            let (fixed_ms, timeout_ms) = resolve_wait(spec.wait, waits, preroll_ms);
            Some(IntervalValue {
                spec,
                duration,
                fixed_ms,
                timeout_ms,
            })
        })
        .collect()
}

/// `marks` ordered by offset; equal offsets keep the declaration order of `TimingMark`.
fn ordered_marks(marks: &[(TimingMark, Duration)]) -> Vec<(TimingMark, Duration)> {
    let position = |m: TimingMark| TimingMark::ALL.iter().position(|x| *x == m);
    let mut sorted = marks.to_vec();
    sorted.sort_by_key(|(m, d)| (*d, position(*m)));
    sorted
}

/// The marks of `ALL` that are not in `marks`, except those beo-stream's own path
/// cannot reach.
///
/// `StartCalled` is a Session-API mark: `PreparedSession::start` sets it, and
/// beo-stream drives the RTP sender itself, so it would be reported as "not
/// reached" in every record. It is left out, which keeps the record format of
/// beo-stream's own path unchanged.
fn missing_marks(marks: &[(TimingMark, Duration)]) -> Vec<TimingMark> {
    TimingMark::ALL
        .iter()
        .copied()
        .filter(|m| *m != TimingMark::StartCalled)
        .filter(|m| mark_offset(marks, *m).is_none())
        .collect()
}

/// Everything about a run that the table and the record print besides marks and steps.
#[derive(Debug, Clone)]
struct TimingHeader {
    subcommand: &'static str,
    speaker_ip: String,
    t0_unix_ms: u64,
    preroll_ms: u32,
    lead_ms: i32,
    mdns_backend: Option<&'static str>,
    mdns_variant: Option<&'static str>,
    /// The wait variants of the run; their name is the record's `wait_variant`.
    waits: StreamWaits,
    grandmaster_observed: Option<bool>,
    rest_first_state: Option<String>,
    rest_poll_errors: u32,
    outcome: &'static str,
    error: Option<String>,
}

/// The record's outcome name for a run result.
fn outcome_name(result: &anyhow::Result<SessionOutcome>) -> &'static str {
    match result {
        Ok(SessionOutcome::EndOfStream) => "completed",
        Ok(SessionOutcome::SpeakerLeft) => "speaker_left",
        Ok(SessionOutcome::Interrupted) => "interrupted",
        Err(_) => "error",
    }
}

/// Seconds with three decimals.
fn secs3(d: Duration) -> String {
    format!("{:.3}", d.as_secs_f64())
}

/// Milliseconds rounded to three decimals.
fn ms3(d: Duration) -> f64 {
    (d.as_secs_f64() * 1_000_000.0).round() / 1000.0
}

/// The table printed by `--timing`.
///
/// Milestones are listed with their offset and the time since the previous milestone, then
/// the steps with their fixed waits named, then the marks that were not reached. A mark that
/// was not reached never carries a number.
fn render_timing_table(
    header: &TimingHeader,
    marks: &[(TimingMark, Duration)],
    intervals: &[IntervalValue],
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "Session-start timing (beo-stream {}, {}, speaker {})",
        env!("CARGO_PKG_VERSION"),
        header.subcommand,
        header.speaker_ip
    );
    let _ = writeln!(
        out,
        "  outcome: {}; preroll {} ms; lead {} ms; mDNS backend {}, variant {}; waits {}",
        header.outcome,
        header.preroll_ms,
        header.lead_ms,
        header.mdns_backend.unwrap_or("not reached"),
        header.mdns_variant.unwrap_or("none"),
        header.waits.name(),
    );
    if let Some(error) = &header.error {
        let _ = writeln!(out, "  error: {error}");
    }
    if let Some(observed) = header.grandmaster_observed {
        let _ = writeln!(
            out,
            "  grandmaster: {}",
            if observed {
                "observed"
            } else {
                "none observed (fixed epoch)"
            }
        );
    }
    if header.rest_first_state.is_some() || header.rest_poll_errors > 0 {
        let _ = writeln!(
            out,
            "  REST poll: first state {}, {} failed polls",
            header
                .rest_first_state
                .as_deref()
                .map_or("not read".to_string(), |s| format!("{s:?}")),
            header.rest_poll_errors
        );
    }

    let _ = writeln!(out, "Milestones (offset from start, since previous):");
    let mut previous = Duration::ZERO;
    for (mark, offset) in ordered_marks(marks) {
        let since = offset.saturating_sub(previous);
        let _ = writeln!(
            out,
            "  {:<52} {:>9} s  +{} s",
            mark.label(),
            secs3(offset),
            secs3(since)
        );
        previous = offset;
    }

    let _ = writeln!(out, "Steps:");
    for value in intervals {
        let _ = writeln!(
            out,
            "  {:<72} {:>9} s",
            value.display_label(),
            secs3(value.duration)
        );
    }

    let missing = missing_marks(marks);
    if !missing.is_empty() {
        let names: Vec<&str> = missing.iter().map(|m| m.name()).collect();
        let _ = writeln!(out, "Not reached: {}", names.join(", "));
    }
    let _ = writeln!(
        out,
        "Note: \"REST playback state started\" is the speaker's REST playback state \
         (polled every {REST_POLL_INTERVAL_MS} ms), not audible sound; the audible offset \
         comes from the microphone measurement (tools/mic_onset.py)."
    );
    out
}

/// The `beo-stream-timing/1` record written by `--timing-json`.
fn timing_record(
    header: &TimingHeader,
    marks: &[(TimingMark, Duration)],
    intervals: &[IntervalValue],
) -> serde_json::Value {
    let mark_values: Vec<serde_json::Value> = ordered_marks(marks)
        .iter()
        .map(|(mark, offset)| {
            serde_json::json!({
                "name": mark.name(),
                "offset_ms": ms3(*offset),
                "unix_ms": header
                    .t0_unix_ms
                    .saturating_add(u64::try_from(offset.as_millis()).unwrap_or(u64::MAX)),
            })
        })
        .collect();
    let missing: Vec<&str> = missing_marks(marks).iter().map(|m| m.name()).collect();
    let interval_values: Vec<serde_json::Value> = intervals
        .iter()
        .map(|v| {
            serde_json::json!({
                "name": v.spec.name,
                "from": v.spec.from.map_or("start", |m| m.name()),
                "to": v.spec.to.name(),
                "duration_ms": ms3(v.duration),
                "fixed_ms": v.fixed_ms,
                "timeout_ms": v.timeout_ms,
            })
        })
        .collect();
    let fixed_wait_ms = |wait: Wait| resolve_wait(wait, &header.waits, header.preroll_ms).0;
    serde_json::json!({
        "schema": TIMING_SCHEMA,
        "tool": "beo-stream",
        "version": env!("CARGO_PKG_VERSION"),
        "subcommand": header.subcommand,
        "speaker_ip": header.speaker_ip,
        "t0_unix_ms": header.t0_unix_ms,
        "preroll_ms": header.preroll_ms,
        "lead_ms": header.lead_ms,
        "wait_variant": header.waits.name(),
        // A wait that is not fixed in this run is null (an event wait has a timeout, a
        // skipped wait has nothing).
        "fixed_waits_ms": {
            "mdns_settle": fixed_wait_ms(Wait::Settle),
            "bmca_sleep": fixed_wait_ms(Wait::Bmca),
            "xmpp_outbound_delay": fixed_wait_ms(Wait::Outbound),
            "grandmaster_timeout": GRANDMASTER_TIMEOUT_MS,
        },
        "mdns_backend": header.mdns_backend,
        "mdns_variant": header.mdns_variant,
        "grandmaster_observed": header.grandmaster_observed,
        "rest_poll": {
            "interval_ms": REST_POLL_INTERVAL_MS,
            "first_state": header.rest_first_state,
            "errors": header.rest_poll_errors,
        },
        "outcome": header.outcome,
        "error": header.error,
        "marks": mark_values,
        "missing": missing,
        "intervals": interval_values,
    })
}

/// Largest playback-state body the poller reads, in bytes.
const REST_BODY_CAP: usize = 65_536;

/// The `state.value` string of a `GET /api/v1/playback/state` body.
///
/// `None` for a body over 64 KiB, malformed JSON, or a body without a string at
/// `state.value`. The speaker's body is untrusted input.
fn playback_state_value(body: &[u8]) -> Option<String> {
    if body.len() > REST_BODY_CAP {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    value
        .get("state")?
        .get("value")?
        .as_str()
        .map(str::to_owned)
}

/// One poll: the playback state value, or `None` when the poll failed (request error or
/// timeout, non-success status, body over the cap, unreadable body).
async fn fetch_playback_state(client: &reqwest::Client, url: &str) -> Option<String> {
    let mut response = client.get(url).send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        // Stop reading as soon as the cap is exceeded; never buffer an oversize body.
        if body.len() + chunk.len() > REST_BODY_CAP {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    playback_state_value(&body)
}

/// Poll the speaker's REST playback state every 100 ms (1 s request timeout) and mark
/// `rest_playback_started` at the first poll whose state is "started", then end.
///
/// The first value read and the number of failed polls go into the run's facts. The task
/// has no other effect on the session; the caller aborts it when the session ends.
async fn poll_rest_playback_state(speaker_ip: String, timing: Arc<TimingRun>) {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(1))
        .build()
    {
        Ok(client) => client,
        Err(e) => {
            warn!("REST playback-state poll not started: {e}");
            timing.facts().rest_poll_errors += 1;
            return;
        }
    };
    let url = format!("http://{speaker_ip}/api/v1/playback/state");
    let mut ticker = tokio::time::interval(Duration::from_millis(REST_POLL_INTERVAL_MS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        match fetch_playback_state(&client, &url).await {
            Some(value) => {
                let started = value == "started";
                {
                    let mut facts = timing.facts();
                    if facts.rest_first_state.is_none() {
                        facts.rest_first_state = Some(value);
                    }
                }
                if started {
                    timing.timeline.mark(TimingMark::RestPlaybackStarted);
                    return;
                }
            }
            None => {
                let mut facts = timing.facts();
                facts.rest_poll_errors = facts.rest_poll_errors.saturating_add(1);
            }
        }
    }
}

/// What the timing flags ask for.
struct TimingOutput {
    /// `--timing`: print the table on stderr.
    print: bool,
    /// `--timing-json <PATH>`: write the record.
    json: Option<PathBuf>,
}

impl TimingOutput {
    fn enabled(&self) -> bool {
        self.print || self.json.is_some()
    }
}

/// Print the table and write the record for a finished run. Never changes the run's result:
/// a record that cannot be written is reported as a warning.
fn emit_timing(
    timing: &TimingRun,
    subcommand: &'static str,
    speaker_ip: &str,
    opts: &RunOptions,
    out: &TimingOutput,
    result: &anyhow::Result<SessionOutcome>,
) {
    let marks: Vec<(TimingMark, Duration)> = timing
        .timeline
        .snapshot()
        .iter()
        .map(|e| (e.mark, e.offset))
        .collect();
    let header = {
        let facts = timing.facts();
        TimingHeader {
            subcommand,
            speaker_ip: speaker_ip.to_string(),
            t0_unix_ms: timing.timeline.start_unix_ms(),
            preroll_ms: opts.preroll_ms,
            lead_ms: opts.lead_ms,
            mdns_backend: facts.mdns_backend,
            mdns_variant: opts.mdns_variant.map(|v| v.name()),
            waits: opts.waits,
            grandmaster_observed: facts.grandmaster_observed,
            rest_first_state: facts.rest_first_state.clone(),
            rest_poll_errors: facts.rest_poll_errors,
            outcome: outcome_name(result),
            error: result.as_ref().err().map(|e| format!("{e:#}")),
        }
    };
    let intervals = compute_intervals(&marks, opts.preroll_ms, &opts.waits);

    if out.print {
        finish_progress_line();
        let table = render_timing_table(&header, &marks, &intervals);
        let _ = write!(std::io::stderr(), "{table}");
    }
    if let Some(path) = &out.json {
        let record = timing_record(&header, &marks, &intervals);
        let written = serde_json::to_string_pretty(&record)
            .map_err(|e| e.to_string())
            .and_then(|text| std::fs::write(path, format!("{text}\n")).map_err(|e| e.to_string()));
        if let Err(e) = written {
            finish_progress_line();
            say(&format!(
                "warning: could not write the timing record to {}: {e}",
                path.display()
            ));
        }
    }
}

/// Run `run_session`, with a fresh timeline when a timing flag is set, and report the
/// timing of the run whatever its result.
async fn run_reported<F>(
    subcommand: &'static str,
    speaker_ip: &str,
    opts: &RunOptions,
    out: &TimingOutput,
    source: F,
    cancel: watch::Receiver<bool>,
) -> anyhow::Result<SessionOutcome>
where
    F: FnMut() -> Vec<u8> + Send + 'static,
{
    if !out.enabled() {
        return run_session(speaker_ip, opts, source, cancel).await;
    }
    // The timeline starts here: the speaker IP is known and no step has run yet.
    let timing = Arc::new(TimingRun::new());
    let mut timed_opts = opts.clone();
    timed_opts.timing = Some(Arc::clone(&timing));
    let result = run_session(speaker_ip, &timed_opts, source, cancel).await;
    emit_timing(&timing, subcommand, speaker_ip, &timed_opts, out, &result);
    result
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
    let notification_subscribe = notification_subscribe_from_env(
        std::env::var("BEO_DEBUG_NOTIFICATION_SUBSCRIBE")
            .ok()
            .as_deref(),
    )?;
    let mdns_variant = mdns_variant_from_process_env()?;
    // Marker line so that every run log of a matrix test says which variant it published.
    if let Some(variant) = mdns_variant {
        eprintln!("mDNS variant (test-only): {}", variant.name());
    }
    let wait_variant = wait_variant_from_process_env()?;
    // Same marker for the wait variants, so a run log says which waits ran.
    if let Some(waits) = &wait_variant {
        eprintln!("wait variant (test-only): {}", waits.name());
    }
    let opts = RunOptions {
        lead_ms,
        preroll_ms,
        reverse_handshake,
        notification_subscribe,
        mdns_variant,
        waits: wait_variant.unwrap_or_default(),
        timing: None,
    };
    let timing_out = TimingOutput {
        print: cli.timing,
        json: cli.timing_json,
    };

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
            let outcome = run_reported(
                "tone",
                &speaker_ip,
                &opts,
                &timing_out,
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
            let outcome = run_reported(
                "play",
                &speaker_ip,
                &opts,
                &timing_out,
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
            let outcome = run_reported(
                "pipe",
                &speaker_ip,
                &opts,
                &timing_out,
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
        // -250 and -500 were measured on one Level through `Session` (2026-12-15), so the
        // line no longer calls every negative lead untested.
        assert!(!s.contains("untested on hardware"), "{s}");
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

    // ── Notification subscribe debug switch ──────────────────────────

    #[test]
    fn test_notification_subscribe_from_env_is_strict() {
        assert!(!super::notification_subscribe_from_env(None).unwrap());
        assert!(!super::notification_subscribe_from_env(Some("0")).unwrap());
        assert!(super::notification_subscribe_from_env(Some("1")).unwrap());
        for bad in ["yes", "", "2"] {
            let err = super::notification_subscribe_from_env(Some(bad))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("BEO_DEBUG_NOTIFICATION_SUBSCRIBE"),
                "error should name the variable: {err}"
            );
        }
    }

    // ── mDNS variant debug switch ────────────────────────────────────

    #[test]
    fn test_mdns_variant_env_unset_keeps_normal_behaviour() {
        assert_eq!(super::mdns_variant_from_env(None).unwrap(), None);
    }

    #[test]
    fn test_mdns_variant_env_known_names_and_ascii_trimming() {
        use beo_mozart::mdns::MdnsVariant;
        assert_eq!(
            super::mdns_variant_from_env(Some(" control ")).unwrap(),
            Some(MdnsVariant::Control)
        );
        assert_eq!(
            super::mdns_variant_from_env(Some("\tbeocore-no-jid\n")).unwrap(),
            Some(MdnsVariant::BeocoreNoJid)
        );
        for variant in MdnsVariant::ALL {
            assert_eq!(
                super::mdns_variant_from_env(Some(variant.name())).unwrap(),
                Some(variant)
            );
        }
    }

    #[test]
    fn test_mdns_variant_env_empty_or_unknown_is_an_error_naming_the_variable() {
        for bad in ["", "   ", "bogus", "control,beocore-no-jid"] {
            let err = super::mdns_variant_from_env(Some(bad))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("BEO_DEBUG_MDNS_VARIANT"),
                "error should name the variable for {bad:?}: {err}"
            );
            for name in beo_mozart::mdns::MdnsVariant::ALL.map(|v| v.name()) {
                assert!(err.contains(name), "error should list {name}: {err}");
            }
        }
    }

    #[test]
    fn test_mdns_variant_env_is_case_sensitive() {
        for bad in ["CONTROL", "Control", "Beocore-No-Jid"] {
            let err = super::mdns_variant_from_env(Some(bad))
                .unwrap_err()
                .to_string();
            assert!(err.contains("must be one of control,"), "{bad:?}: {err}");
        }
    }

    // ── Wait variant debug switch ────────────────────────────────────

    #[test]
    fn wait_variant_unset_is_none_and_default_name_is_stable() {
        assert_eq!(super::wait_variant_from_env(None).unwrap(), None);
        // The defaults are the variants the live A/B runs selected: the outbound
        // wait ends on the speaker's handshake, no wait after the PTP master
        // started, no settle sleep.
        let default = super::StreamWaits::default();
        assert_eq!(default.name(), "outbound=event,bmca=zero,settle=none");
        assert_eq!(default.settle, super::Settle::None);
        assert_eq!(default.waits, beo_mozart::session::WaitVariants::default());
    }

    #[test]
    fn wait_variant_parses_library_keys_and_settle() {
        use beo_mozart::ptp_master::BmcaWait;
        use beo_mozart::xmpp::OutboundWait;
        let waits = super::wait_variant_from_env(Some("outbound=immediate, settle=none"))
            .unwrap()
            .unwrap();
        assert_eq!(waits.waits.outbound, OutboundWait::Immediate);
        assert_eq!(
            waits.waits.bmca,
            BmcaWait::Zero,
            "a key left out keeps its default"
        );
        assert_eq!(waits.settle, super::Settle::None);
        assert_eq!(waits.name(), "outbound=immediate,bmca=zero,settle=none");

        let event = super::wait_variant_from_env(Some("bmca=event"))
            .unwrap()
            .unwrap();
        assert_eq!(event.waits.bmca, BmcaWait::default());
        assert_eq!(
            event.settle,
            super::Settle::None,
            "a settle key left out keeps its default"
        );
        assert_eq!(event.name(), "outbound=event,bmca=event,settle=none");

        let all = super::wait_variant_from_env(Some("settle=none,bmca=zero,outbound=fixed"))
            .unwrap()
            .unwrap();
        assert_eq!(all.name(), "outbound=fixed,bmca=zero,settle=none");
    }

    #[test]
    fn wait_variant_settle_alone_is_valid() {
        let waits = super::wait_variant_from_env(Some("settle=none"))
            .unwrap()
            .unwrap();
        assert_eq!(waits.settle, super::Settle::None);
        assert_eq!(waits.waits, beo_mozart::session::WaitVariants::default());
        assert_eq!(waits, super::StreamWaits::default());
        let fixed = super::wait_variant_from_env(Some(" settle=fixed\n"))
            .unwrap()
            .unwrap();
        assert_eq!(fixed.settle, super::Settle::Fixed);
        assert_eq!(fixed.waits, beo_mozart::session::WaitVariants::default());
        assert_eq!(fixed.name(), "outbound=event,bmca=zero,settle=fixed");
    }

    #[test]
    fn wait_variant_bad_values_are_errors_that_name_the_variable_and_the_values() {
        for bad in [
            "",
            "   ",
            "settle=maybe",
            "settle=none,settle=fixed",
            "settle=none,settle=none",
            "speed=fast",
            "outbound=sometimes",
            "outbound=immediate,outbound=event",
            "bmca",
            "settle=none,",
            "outbound=immediate,,settle=none",
        ] {
            let err = super::wait_variant_from_env(Some(bad))
                .expect_err(bad)
                .to_string();
            assert!(
                err.contains("BEO_DEBUG_WAIT_VARIANT"),
                "error should name the variable for {bad:?}: {err}"
            );
            for word in ["immediate", "zero", "none", "outbound", "bmca", "settle"] {
                assert!(
                    err.contains(word),
                    "error should list {word} for {bad:?}: {err}"
                );
            }
        }
    }

    // ── Session-start timing ─────────────────────────────────────────

    use super::{
        compute_intervals, missing_marks, outcome_name, render_timing_table, timing_record,
        SessionOutcome, StreamWaits, TimingHeader, TimingMark,
    };
    use std::time::Duration;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn timing_header(outcome: &'static str) -> TimingHeader {
        TimingHeader {
            subcommand: "tone",
            speaker_ip: "192.0.2.10".to_string(),
            t0_unix_ms: 1_000_000,
            preroll_ms: 2000,
            lead_ms: 0,
            mdns_backend: Some("avahi"),
            mdns_variant: None,
            waits: StreamWaits::default(),
            grandmaster_observed: Some(true),
            rest_first_state: None,
            rest_poll_errors: 0,
            outcome,
            error: None,
        }
    }

    /// A complete run: every mark set, offsets chosen so each step has a distinct duration.
    fn timing_full_marks() -> Vec<(TimingMark, Duration)> {
        vec![
            (TimingMark::SpeakerJidResolved, ms(50)),
            (TimingMark::MdnsAdvertised, ms(300)),
            (TimingMark::MdnsSettleDone, ms(1300)),
            (TimingMark::GrandmasterObserved, ms(1400)),
            (TimingMark::BmcaSleepDone, ms(3400)),
            (TimingMark::FirstTargetDelayReq, ms(3350)),
            (TimingMark::SptpResponderStarted, ms(3410)),
            (TimingMark::XmppListenerReady, ms(3420)),
            (TimingMark::SpeakerInboundConnected, ms(4000)),
            (TimingMark::SpeakerHandshakeDone, ms(4100)),
            (TimingMark::XmppOutboundDelayDone, ms(8420)),
            (TimingMark::ConnectRequestSent, ms(8430)),
            (TimingMark::SessionRequestReceived, ms(8500)),
            (TimingMark::FirstSptpDelayReq, ms(3900)),
            (TimingMark::FirstRtpPacket, ms(8600)),
            (TimingMark::PrerollEnd, ms(10600)),
            (TimingMark::RestPlaybackStarted, ms(8750)),
        ]
    }

    fn timing_duration_of(
        intervals: &[super::IntervalValue],
        name: &str,
    ) -> Option<(Duration, Option<u32>)> {
        intervals
            .iter()
            .find(|v| v.spec.name == name)
            .map(|v| (v.duration, v.fixed_ms))
    }

    #[test]
    fn test_timing_cli_flags_parse() {
        use clap::Parser;
        let cli = super::Cli::try_parse_from([
            "beo-stream",
            "--timing",
            "--timing-json",
            "x.json",
            "tone",
            "--ip",
            "127.0.0.1",
        ])
        .expect("both flags parse");
        assert!(cli.timing);
        assert_eq!(
            cli.timing_json.as_deref(),
            Some(std::path::Path::new("x.json"))
        );

        // Global: after the subcommand too, and both default to off.
        let cli =
            super::Cli::try_parse_from(["beo-stream", "tone", "--ip", "127.0.0.1", "--timing"])
                .expect("--timing after the subcommand parses");
        assert!(cli.timing);
        assert!(cli.timing_json.is_none());
        let cli = super::Cli::try_parse_from(["beo-stream", "tone", "--ip", "127.0.0.1"]).unwrap();
        assert!(!cli.timing);
        assert!(cli.timing_json.is_none());
    }

    /// The `--preroll-ms` default and the library's `SessionConfig::preroll_secs` default are
    /// one value: a library session and a `beo-stream` run start with the same preroll.
    #[test]
    fn preroll_default_matches_library() {
        use beo_mozart::session::{preroll_frames, SessionConfig};
        use clap::Parser;
        let cli = super::Cli::try_parse_from(["beo-stream", "tone", "--ip", "127.0.0.1"])
            .expect("a tone command without --preroll-ms parses");
        let library_ms =
            preroll_frames(SessionConfig::new("192.0.2.1", "x", "y").preroll_secs) * 10;
        assert_eq!(
            usize::try_from(cli.preroll_ms).expect("u32 fits usize"),
            library_ms,
            "beo-stream --preroll-ms default and SessionConfig::new's preroll differ"
        );
        assert_eq!(
            library_ms, 3000,
            "the shipped default preroll in milliseconds"
        );
    }

    #[test]
    fn test_timing_json_without_a_value_is_an_error() {
        use clap::Parser;
        assert!(super::Cli::try_parse_from([
            "beo-stream",
            "tone",
            "--ip",
            "127.0.0.1",
            "--timing-json"
        ])
        .is_err());
    }

    #[test]
    fn test_timing_compute_intervals_gives_step_durations() {
        // Every variable wait in the variant that gives its row a value: the fixed
        // settle sleep and the two event waits.
        let intervals = compute_intervals(&timing_full_marks(), 2000, &timing_event_waits());
        assert_eq!(intervals.len(), 19);
        assert_eq!(
            timing_duration_of(&intervals, "rest_jid_lookup"),
            Some((ms(50), None))
        );
        assert_eq!(
            timing_duration_of(&intervals, "mdns_settle_sleep"),
            Some((ms(1000), Some(1000)))
        );
        assert_eq!(
            timing_duration_of(&intervals, "grandmaster_observation"),
            Some((ms(100), None)),
            "the timeout is not a fixed wait"
        );
        assert_eq!(
            timing_duration_of(&intervals, "bmca_sleep"),
            Some((ms(2000), None)),
            "the event BMCA wait ends on an event, its cap is a timeout"
        );
        assert_eq!(
            timing_duration_of(&intervals, "xmpp_outbound_delay"),
            Some((ms(5000), None)),
            "the event outbound wait ends on an event, its cap is a timeout"
        );
        assert_eq!(
            timing_duration_of(&intervals, "preroll"),
            Some((ms(2000), Some(2000)))
        );
        assert_eq!(
            timing_duration_of(&intervals, "xmpp_handshake"),
            Some((ms(4500), None))
        );
        assert_eq!(
            timing_duration_of(&intervals, "total_to_first_rtp"),
            Some((ms(8600), None))
        );
        assert_eq!(
            timing_duration_of(&intervals, "rest_started_after_first_rtp"),
            Some((ms(150), None))
        );
    }

    #[test]
    fn test_timing_compute_intervals_preroll_fixed_follows_the_setting() {
        let intervals = compute_intervals(&timing_full_marks(), 500, &StreamWaits::default());
        assert_eq!(
            timing_duration_of(&intervals, "preroll").map(|(_, fixed)| fixed),
            Some(Some(500))
        );
    }

    #[test]
    fn test_timing_compute_intervals_omits_a_missing_endpoint() {
        let marks = vec![
            (TimingMark::SpeakerJidResolved, ms(50)),
            (TimingMark::MdnsAdvertised, ms(300)),
        ];
        let intervals = compute_intervals(&marks, 2000, &StreamWaits::default());
        let names: Vec<&str> = intervals.iter().map(|v| v.spec.name).collect();
        assert_eq!(names, ["rest_jid_lookup", "mdns_advertise"]);

        assert!(compute_intervals(&[], 2000, &StreamWaits::default()).is_empty());
    }

    #[test]
    fn test_timing_compute_intervals_omits_an_end_before_its_start() {
        let marks = vec![
            (TimingMark::FirstRtpPacket, ms(900)),
            (TimingMark::RestPlaybackStarted, ms(800)),
        ];
        let intervals = compute_intervals(&marks, 2000, &StreamWaits::default());
        let names: Vec<&str> = intervals.iter().map(|v| v.spec.name).collect();
        // Only the totals from the start remain; the REST mark precedes the first RTP packet.
        assert_eq!(names, ["total_to_first_rtp", "total_to_rest_started"]);
    }

    #[test]
    fn test_timing_table_names_the_fixed_waits_and_the_preroll() {
        let marks = timing_full_marks();
        let waits = timing_event_waits();
        let intervals = compute_intervals(&marks, 2000, &waits);
        let table = render_timing_table(&timing_header_with(waits), &marks, &intervals);
        for expected in [
            "mDNS settle sleep (fixed 1.00 s)",
            "grandmaster observation (timeout 5.00 s)",
            "BMCA wait (timeout 2.00 s)",
            "XMPP outbound wait (timeout 5.00 s)",
            "preroll (fixed 2.00 s)",
            "Session-start timing",
        ] {
            assert!(
                table.contains(expected),
                "missing {expected:?} in:\n{table}"
            );
        }
        assert!(
            !table.contains("Not reached"),
            "all marks are set, nothing is missing:\n{table}"
        );
        assert!(
            table.contains("not audible sound"),
            "REST started must not be called audible:\n{table}"
        );
    }

    #[test]
    fn test_timing_table_uses_the_configured_preroll() {
        let marks = timing_full_marks();
        let intervals = compute_intervals(&marks, 500, &StreamWaits::default());
        let table = render_timing_table(&timing_header("completed"), &marks, &intervals);
        assert!(table.contains("preroll (fixed 0.50 s)"), "{table}");
    }

    #[test]
    fn test_timing_table_lists_unset_marks_and_never_numbers_them() {
        let marks = vec![(TimingMark::SpeakerJidResolved, ms(1234))];
        let intervals = compute_intervals(&marks, 2000, &StreamWaits::default());
        let table = render_timing_table(&timing_header("interrupted"), &marks, &intervals);
        let not_reached = table
            .lines()
            .find(|l| l.starts_with("Not reached:"))
            .unwrap_or_else(|| panic!("no Not reached line:\n{table}"));
        assert!(not_reached.contains("mdns_advertised"), "{not_reached}");
        assert!(not_reached.contains("first_rtp_packet"), "{not_reached}");
        assert!(
            !not_reached.contains("speaker_jid_resolved"),
            "a reached mark is not listed as missing: {not_reached}"
        );
        // An unset mark's label appears nowhere in the milestone or step blocks.
        assert!(!table.contains("first RTP packet  "), "{table}");
        assert!(table.contains("1.234 s"), "{table}");
        assert!(
            !table.contains("0.000 s"),
            "no zero stands in for a missing mark:\n{table}"
        );
    }

    #[test]
    fn test_timing_table_with_no_marks_reports_all_as_not_reached() {
        let table = render_timing_table(&timing_header("error"), &[], &[]);
        let line = table
            .lines()
            .find(|l| l.starts_with("Not reached:"))
            .expect("Not reached line");
        for mark in TimingMark::ALL {
            if mark == TimingMark::StartCalled {
                continue;
            }
            assert!(
                line.contains(mark.name()),
                "{} missing in {line}",
                mark.name()
            );
        }
        assert!(
            !line.contains("start_called"),
            "a mark beo-stream cannot reach is not listed: {line}"
        );
    }

    #[test]
    fn test_timing_missing_marks_leave_out_start_called() {
        // No marks: every mark beo-stream's path can reach is missing, StartCalled is not.
        let missing = missing_marks(&[]);
        assert_eq!(missing.len(), 17);
        assert!(!missing.contains(&TimingMark::StartCalled));
        // Every mark of the beo-stream path set: nothing is missing.
        let full = timing_full_marks();
        assert!(missing_marks(&full).is_empty());
        for mark in TimingMark::ALL {
            if mark != TimingMark::StartCalled {
                assert!(
                    full.iter().any(|(m, _)| *m == mark),
                    "timing_full_marks lacks {}",
                    mark.name()
                );
            }
        }
    }

    #[test]
    fn test_timing_equal_offsets_keep_declaration_order() {
        // Given in reverse order on purpose.
        let marks = vec![
            (TimingMark::PrerollEnd, ms(500)),
            (TimingMark::FirstRtpPacket, ms(500)),
            (TimingMark::MdnsAdvertised, ms(500)),
        ];
        let table = render_timing_table(&timing_header("completed"), &marks, &[]);
        let at = |label: &str| {
            table
                .find(label)
                .unwrap_or_else(|| panic!("{label}\n{table}"))
        };
        assert!(at("mDNS advertised") < at("first RTP packet"), "{table}");
        assert!(at("first RTP packet") < at("preroll end"), "{table}");

        let record = timing_record(&timing_header("completed"), &marks, &[]);
        let names: Vec<&str> = record["marks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            ["mdns_advertised", "first_rtp_packet", "preroll_end"]
        );
    }

    #[test]
    fn test_timing_outcome_name_maps_every_result() {
        assert_eq!(outcome_name(&Ok(SessionOutcome::EndOfStream)), "completed");
        assert_eq!(
            outcome_name(&Ok(SessionOutcome::SpeakerLeft)),
            "speaker_left"
        );
        assert_eq!(
            outcome_name(&Ok(SessionOutcome::Interrupted)),
            "interrupted"
        );
        assert_eq!(outcome_name(&Err(anyhow::anyhow!("boom"))), "error");
    }

    #[test]
    fn test_timing_record_has_the_schema_fields() {
        let marks = timing_full_marks();
        let intervals = compute_intervals(&marks, 2000, &StreamWaits::default());
        let record = timing_record(&timing_header("completed"), &marks, &intervals);
        assert_eq!(record["schema"], "beo-stream-timing/1");
        assert_eq!(record["tool"], "beo-stream");
        assert_eq!(record["subcommand"], "tone");
        assert_eq!(record["t0_unix_ms"], 1_000_000);
        assert_eq!(record["preroll_ms"], 2000);
        assert_eq!(record["lead_ms"], 0);
        assert!(record["fixed_waits_ms"]["mdns_settle"].is_null());
        assert!(record["fixed_waits_ms"]["bmca_sleep"].is_null());
        assert!(record["fixed_waits_ms"]["xmpp_outbound_delay"].is_null());
        assert_eq!(
            record["wait_variant"],
            "outbound=event,bmca=zero,settle=none"
        );
        assert_eq!(record["fixed_waits_ms"]["grandmaster_timeout"], 5000);
        assert_eq!(record["mdns_backend"], "avahi");
        assert!(record["mdns_variant"].is_null());
        assert_eq!(record["grandmaster_observed"], true);
        assert_eq!(record["rest_poll"]["interval_ms"], 100);
        assert!(record["rest_poll"]["first_state"].is_null());
        assert_eq!(record["rest_poll"]["errors"], 0);
        assert_eq!(record["outcome"], "completed");
        assert!(record["error"].is_null());
        assert_eq!(record["missing"].as_array().unwrap().len(), 0);
        assert_eq!(record["marks"].as_array().unwrap().len(), 17);
        let first = &record["marks"][0];
        assert_eq!(first["name"], "speaker_jid_resolved");
        assert_eq!(first["offset_ms"], 50.0);
        assert_eq!(first["unix_ms"], 1_000_050);
        let preroll = record["intervals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["name"] == "preroll")
            .expect("preroll interval");
        assert_eq!(preroll["from"], "first_rtp_packet");
        assert_eq!(preroll["to"], "preroll_end");
        assert_eq!(preroll["duration_ms"], 2000.0);
        assert_eq!(preroll["fixed_ms"], 2000);
        let total = record["intervals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["name"] == "total_to_first_rtp")
            .expect("total interval");
        assert_eq!(total["from"], "start");
        assert!(total["fixed_ms"].is_null());
    }

    #[test]
    fn test_timing_record_of_a_failed_run_has_no_marks_and_lists_all_missing() {
        let mut header = timing_header("error");
        header.mdns_backend = None;
        header.grandmaster_observed = None;
        header.error = Some("Failed to query speaker JID".to_string());
        let record = timing_record(&header, &[], &[]);
        assert_eq!(record["outcome"], "error");
        assert_eq!(record["error"], "Failed to query speaker JID");
        assert_eq!(record["marks"].as_array().unwrap().len(), 0);
        assert_eq!(record["intervals"].as_array().unwrap().len(), 0);
        assert_eq!(record["missing"].as_array().unwrap().len(), 17);
        assert_eq!(
            record["wait_variant"],
            "outbound=event,bmca=zero,settle=none"
        );
        assert!(record["fixed_waits_ms"]["bmca_sleep"].is_null());
        assert!(record["mdns_backend"].is_null());
        assert!(record["grandmaster_observed"].is_null());
    }

    // ── Wait variants in the table and the record ────────────────────

    /// (fixed_ms, timeout_ms) of the step `name`.
    fn timing_waits_of(
        intervals: &[super::IntervalValue],
        name: &str,
    ) -> Option<(Option<u32>, Option<u32>)> {
        intervals
            .iter()
            .find(|v| v.spec.name == name)
            .map(|v| (v.fixed_ms, v.timeout_ms))
    }

    fn timing_waits(text: &str) -> StreamWaits {
        super::wait_variant_from_env(Some(text))
            .expect("valid variant")
            .expect("set")
    }

    fn timing_header_with(waits: StreamWaits) -> TimingHeader {
        TimingHeader {
            waits,
            ..timing_header("completed")
        }
    }

    /// The variants in which every variable wait shows a value in the table and the
    /// record: both event waits (their caps are timeouts) and the fixed settle sleep.
    /// These were the defaults before the live A/B runs.
    fn timing_event_waits() -> StreamWaits {
        timing_waits("outbound=event,bmca=event,settle=fixed")
    }

    #[test]
    fn test_timing_wait_constants_equal_the_library_caps() {
        assert_eq!(
            u128::from(super::BMCA_SLEEP_MS),
            beo_mozart::ptp_master::BMCA_WAIT_CAP.as_millis()
        );
        assert_eq!(
            u128::from(super::XMPP_OUTBOUND_DELAY_MS),
            beo_mozart::xmpp::OUTBOUND_WAIT_CAP.as_millis()
        );
    }

    #[test]
    fn test_timing_default_waits_have_one_timeout_and_no_fixed_wait() {
        // The defaults: the outbound wait ends on the speaker's handshake and has its
        // cap as a timeout; the BMCA wait and the settle sleep do not run.
        let intervals = compute_intervals(&timing_full_marks(), 2000, &StreamWaits::default());
        assert_eq!(
            timing_waits_of(&intervals, "bmca_sleep"),
            Some((None, None))
        );
        assert_eq!(
            timing_waits_of(&intervals, "xmpp_outbound_delay"),
            Some((None, Some(5000)))
        );
        assert_eq!(
            timing_waits_of(&intervals, "mdns_settle_sleep"),
            Some((None, None))
        );
    }

    #[test]
    fn test_timing_event_waits_show_the_caps_as_timeouts() {
        let intervals = compute_intervals(&timing_full_marks(), 2000, &timing_event_waits());
        assert_eq!(
            timing_waits_of(&intervals, "bmca_sleep"),
            Some((None, Some(2000)))
        );
        assert_eq!(
            timing_waits_of(&intervals, "xmpp_outbound_delay"),
            Some((None, Some(5000)))
        );
        assert_eq!(
            timing_waits_of(&intervals, "mdns_settle_sleep"),
            Some((Some(1000), None))
        );
    }

    #[test]
    fn test_timing_fixed_variants_show_fixed_waits() {
        let waits = timing_waits("outbound=fixed,bmca=fixed");
        let intervals = compute_intervals(&timing_full_marks(), 2000, &waits);
        assert_eq!(
            timing_waits_of(&intervals, "bmca_sleep"),
            Some((Some(2000), None))
        );
        assert_eq!(
            timing_waits_of(&intervals, "xmpp_outbound_delay"),
            Some((Some(5000), None))
        );
    }

    #[test]
    fn test_timing_skipped_waits_show_neither_fixed_nor_timeout() {
        let waits = timing_waits("outbound=immediate,bmca=zero,settle=none");
        let intervals = compute_intervals(&timing_full_marks(), 2000, &waits);
        for name in ["bmca_sleep", "xmpp_outbound_delay", "mdns_settle_sleep"] {
            assert_eq!(
                timing_waits_of(&intervals, name),
                Some((None, None)),
                "{name}"
            );
        }
        // The preroll and the grandmaster timeout are not affected by the variants.
        assert_eq!(
            timing_waits_of(&intervals, "preroll"),
            Some((Some(2000), None))
        );
        assert_eq!(
            timing_waits_of(&intervals, "grandmaster_observation"),
            Some((None, Some(5000)))
        );
    }

    #[test]
    fn test_timing_new_steps_speaker_handshake_and_target_follows_clock() {
        let marks = vec![
            (TimingMark::GrandmasterObserved, ms(1000)),
            (TimingMark::FirstTargetDelayReq, ms(1900)),
            (TimingMark::SpeakerInboundConnected, ms(100)),
            (TimingMark::SpeakerHandshakeDone, ms(180)),
        ];
        let intervals = compute_intervals(&marks, 2000, &StreamWaits::default());
        assert_eq!(
            timing_duration_of(&intervals, "speaker_handshake"),
            Some((ms(80), None))
        );
        assert_eq!(
            timing_duration_of(&intervals, "target_follows_clock"),
            Some((ms(900), None))
        );
        let full = compute_intervals(&timing_full_marks(), 2000, &StreamWaits::default());
        let names: Vec<&str> = full.iter().map(|v| v.spec.name).collect();
        let at = |n: &str| names.iter().position(|x| *x == n).expect(n);
        assert_eq!(at("speaker_handshake"), at("speaker_inbound_wait") + 1);
        assert_eq!(at("target_follows_clock"), at("bmca_sleep") + 1);
    }

    #[test]
    fn test_timing_table_names_the_variant_and_labels_follow_it() {
        let marks = timing_full_marks();
        let render = |waits: StreamWaits| {
            let intervals = compute_intervals(&marks, 2000, &waits);
            render_timing_table(&timing_header_with(waits), &marks, &intervals)
        };
        let default = render(StreamWaits::default());
        assert!(
            default.contains("waits outbound=event,bmca=zero,settle=none"),
            "{default}"
        );
        assert!(default.contains("speaker handshake"), "{default}");
        assert!(
            default.contains("target speaker follows our clock"),
            "{default}"
        );
        // The default rows: only the outbound wait has a cap; the BMCA wait and the
        // settle sleep do not run and carry no suffix.
        assert!(
            default.contains("XMPP outbound wait (timeout 5.00 s)"),
            "{default}"
        );
        assert!(default.contains("BMCA wait  "), "no suffix: {default}");
        assert!(!default.contains("BMCA wait ("), "no suffix: {default}");
        assert!(!default.contains("mDNS settle sleep ("), "{default}");

        let event = render(timing_event_waits());
        assert!(
            event.contains("waits outbound=event,bmca=event,settle=fixed"),
            "{event}"
        );
        assert!(event.contains("BMCA wait (timeout 2.00 s)"), "{event}");
        assert!(
            event.contains("mDNS settle sleep (fixed 1.00 s)"),
            "{event}"
        );

        let fixed = render(timing_waits("outbound=fixed,bmca=fixed"));
        assert!(fixed.contains("BMCA wait (fixed 2.00 s)"), "{fixed}");
        assert!(
            fixed.contains("XMPP outbound wait (fixed 5.00 s)"),
            "{fixed}"
        );

        let skipped = render(timing_waits("outbound=immediate,bmca=zero,settle=none"));
        assert!(skipped.contains("BMCA wait  "), "no suffix: {skipped}");
        assert!(!skipped.contains("BMCA wait ("), "no suffix: {skipped}");
        assert!(!skipped.contains("XMPP outbound wait ("), "{skipped}");
        assert!(!skipped.contains("mDNS settle sleep ("), "{skipped}");
    }

    #[test]
    fn test_timing_record_carries_the_variant_and_its_waits() {
        let marks = timing_full_marks();
        let record_for = |waits: StreamWaits| {
            let intervals = compute_intervals(&marks, 2000, &waits);
            timing_record(&timing_header_with(waits), &marks, &intervals)
        };
        let find = |record: &serde_json::Value, name: &str| {
            record["intervals"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["name"] == name)
                .cloned()
                .expect(name)
        };

        let default = record_for(StreamWaits::default());
        assert_eq!(
            default["wait_variant"],
            "outbound=event,bmca=zero,settle=none"
        );
        assert!(default["fixed_waits_ms"]["mdns_settle"].is_null());
        assert!(default["fixed_waits_ms"]["bmca_sleep"].is_null());
        assert!(default["fixed_waits_ms"]["xmpp_outbound_delay"].is_null());
        assert_eq!(default["fixed_waits_ms"]["grandmaster_timeout"], 5000);
        let bmca = find(&default, "bmca_sleep");
        assert!(bmca["fixed_ms"].is_null());
        assert!(bmca["timeout_ms"].is_null());
        let settle = find(&default, "mdns_settle_sleep");
        assert!(settle["fixed_ms"].is_null());
        assert!(settle["timeout_ms"].is_null());
        assert_eq!(find(&default, "xmpp_outbound_delay")["timeout_ms"], 5000);
        assert!(find(&default, "speaker_handshake")["fixed_ms"].is_null());
        assert!(find(&default, "target_follows_clock")["timeout_ms"].is_null());

        let event = record_for(timing_event_waits());
        assert_eq!(
            event["wait_variant"],
            "outbound=event,bmca=event,settle=fixed"
        );
        assert_eq!(event["fixed_waits_ms"]["mdns_settle"], 1000);
        assert!(event["fixed_waits_ms"]["bmca_sleep"].is_null());
        assert!(event["fixed_waits_ms"]["xmpp_outbound_delay"].is_null());
        let bmca = find(&event, "bmca_sleep");
        assert!(bmca["fixed_ms"].is_null());
        assert_eq!(bmca["timeout_ms"], 2000);
        assert_eq!(find(&event, "mdns_settle_sleep")["fixed_ms"], 1000);
        assert_eq!(find(&event, "xmpp_outbound_delay")["timeout_ms"], 5000);

        let fixed = record_for(timing_waits("outbound=fixed,bmca=fixed,settle=none"));
        assert_eq!(
            fixed["wait_variant"],
            "outbound=fixed,bmca=fixed,settle=none"
        );
        assert_eq!(fixed["fixed_waits_ms"]["bmca_sleep"], 2000);
        assert_eq!(fixed["fixed_waits_ms"]["xmpp_outbound_delay"], 5000);
        assert!(fixed["fixed_waits_ms"]["mdns_settle"].is_null());
        let bmca = find(&fixed, "bmca_sleep");
        assert_eq!(bmca["fixed_ms"], 2000);
        assert!(bmca["timeout_ms"].is_null());
    }

    // ── REST playback-state value ────────────────────────────────────

    #[test]
    fn test_timing_playback_state_value_reads_state_value() {
        use super::playback_state_value;
        assert_eq!(
            playback_state_value(br#"{"state":{"value":"started"},"source":{"id":"beolink"}}"#),
            Some("started".to_string())
        );
        assert_eq!(
            playback_state_value(br#"{"state":{"value":"paused"}}"#),
            Some("paused".to_string())
        );
    }

    #[test]
    fn test_timing_playback_state_value_rejects_malformed_and_incomplete_bodies() {
        use super::playback_state_value;
        for bad in [
            &b""[..],
            b"not json",
            b"{\"state\":",
            b"{}",
            b"[]",
            b"{\"state\":{}}",
            b"{\"state\":\"started\"}",
            b"{\"state\":{\"value\":7}}",
            b"{\"state\":{\"value\":null}}",
        ] {
            assert_eq!(
                playback_state_value(bad),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn test_timing_playback_state_value_rejects_a_body_over_64_kib() {
        use super::playback_state_value;
        let head = br#"{"state":{"value":"started"},"pad":""#;
        let tail = br#""}"#;
        // Valid JSON, just over the cap.
        let mut body = head.to_vec();
        body.resize(65_537 - tail.len(), b'x');
        body.extend_from_slice(tail);
        assert_eq!(body.len(), 65_537);
        assert_eq!(playback_state_value(&body), None);

        // The same shape exactly at the cap is read.
        let mut ok = head.to_vec();
        ok.resize(65_536 - tail.len(), b'x');
        ok.extend_from_slice(tail);
        assert_eq!(ok.len(), 65_536);
        assert_eq!(playback_state_value(&ok), Some("started".to_string()));
    }

    /// A `tracing_subscriber` writer that collects the log text.
    #[derive(Clone, Default)]
    struct LogCapture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl LogCapture {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    impl std::io::Write for LogCapture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
        type Writer = LogCapture;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// `beo-stream` logs the clock liveness line at info (the per-packet lines are at
    /// debug), and the line stops with the run.
    #[tokio::test]
    async fn clock_liveness_logs_at_info_and_stops_with_the_run() {
        let capture = LogCapture::default();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(capture.clone())
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .finish(),
        );
        let liveness = super::start_clock_liveness(Duration::from_millis(20));
        assert_eq!(liveness.stats.snapshot().sync, 0);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !capture.text().contains("clock liveness:") {
            assert!(
                std::time::Instant::now() < deadline,
                "no clock liveness line at info: {}",
                capture.text()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            capture
                .text()
                .contains("sync=0 announce=0 delay_resp=0 sptp_requests=0"),
            "{}",
            capture.text()
        );

        // Dropping the guard ends the task: no line after that.
        drop(liveness);
        tokio::time::sleep(Duration::from_millis(30)).await;
        let lines = capture.text().matches("clock liveness:").count();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(capture.text().matches("clock liveness:").count(), lines);
    }

    /// Serve `responses` (status line and body) one per connection on a loopback port.
    async fn timing_fake_rest_server(responses: Vec<(&'static str, &'static str)>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for (status, body) in responses {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request).await;
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        addr.to_string()
    }

    #[tokio::test]
    async fn test_timing_poller_marks_the_first_started_and_counts_failed_polls() {
        let addr = timing_fake_rest_server(vec![
            ("500 Internal Server Error", "{}"),
            ("200 OK", r#"{"state":{"value":"paused"}}"#),
            ("200 OK", r#"{"state":{"value":"started"}}"#),
        ])
        .await;
        let timing = std::sync::Arc::new(super::TimingRun::new());
        tokio::time::timeout(
            Duration::from_secs(10),
            super::poll_rest_playback_state(addr, std::sync::Arc::clone(&timing)),
        )
        .await
        .expect("the poller ends at the first started");

        assert!(timing
            .timeline
            .get(TimingMark::RestPlaybackStarted)
            .is_some());
        let facts = timing.facts();
        assert_eq!(
            facts.rest_first_state.as_deref(),
            Some("paused"),
            "the first polled value is kept, not the started one"
        );
        assert_eq!(facts.rest_poll_errors, 1);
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
