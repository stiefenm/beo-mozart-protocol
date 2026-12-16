//! Run a full Beolink Multiroom session against one speaker, as prepare, hold,
//! start and an optional stop.
//!
//! This drives [`beo_mozart::session::Session::prepare`] and
//! [`beo_mozart::session::PreparedSession::start`] end to end: the library's
//! own mDNS advertisement, PTP master, SPTP responder, bidirectional XMPP
//! handshake, heartbeat and RTP/BEDE sender. It is the runnable demonstration
//! of the prepared-session API for library users, and the live harness of the
//! hold, stop and event runs (docs/session-flow.md, section 20), which
//! align its `event:` lines with packet captures. Before the prepared-session
//! API it drove `run_with_source`; it was used for the Beosound Level run of
//! 2026-12-01 recorded in docs/mdns-services.md (the session completed, with one
//! Disconnect at the end of the source).
//!
//! # Usage
//!
//! ```text
//! cargo run --release -p beo-mozart --features tokio --example session -- \
//!     <speaker_ip> <speaker_jid> <seconds> [--hold <secs>] [--stop-at <secs>] [--watch]
//!     [--tone <hz>] [--tone-marker] [--tone-marker-at-ms <ms (multiple of 10, from 100)>] [--preroll <secs>] [--lead-ms <ms>] [--timing-json <path>]
//! ```
//!
//! The speaker JID comes from `GET http://<speaker_ip>/api/v1/beolink/self`
//! (field `jid`), or from `beo-discover info --ip <speaker_ip> --json`.
//!
//! Options (each a number of seconds from 0 to 86400, fractions allowed):
//!
//! - `--hold <secs>`: after `prepare()` returned, wait this long before calling
//!   `start()`. Default 0 (start at once). During the hold no RTP is sent.
//! - `--stop-at <secs>`: call `SessionHandle::stop` this long after `prepare()`
//!   returned. Below `--hold` it stops the session during the hold; above it,
//!   while streaming. Default: no stop.
//! - `--watch`: set `SessionConfig::watch_playback`, so the session watches the
//!   speaker's playback state from `prepare()` on and reports `PausedBySpeaker`,
//!   `ResumedBySpeaker`, `Standby` and `SourceSwitch`. This needs the crate
//!   feature `watcher` (add `--features tokio,watcher`). Without it `prepare()`
//!   fails with an `InvalidInput` error before anything is advertised or bound,
//!   the `result:` line shows it and the exit code is 1.
//! - `--tone <hz>`: stream a sine tone of this frequency (20 to 20000 Hz, at 0.3
//!   of full scale, LC3plus-encoded with `beo_mozart::codec::Lc3PlusEncoder` and
//!   sent as dual mono) instead of silence, so a listener can tell when the
//!   speaker starts to play. It needs the crate feature `codec-lc3plus` (on by
//!   default). The first tone frame is reported as `first_tone_frame_ms:`.
//! - `--tone-marker`: with `--tone`, start the content with three 100 ms tone
//!   pulses separated by 100 ms of silence, and play the tone continuously from
//!   600 ms on (the oscillator keeps its phase through the gaps). The speaker's own
//!   burst before our audio has no such pattern, so a microphone analysis can tell
//!   our content from it. Without `--tone` it is a usage error.
//! - `--tone-marker-at-ms <ms>`: with `--tone`, a late marker. The content
//!   starts with the steady tone (frames 0 up to the marker), then, with `A = ms / 10`
//!   the marker frame: silence in frames `A` to `A+9`, tone `A+10` to `A+19`, silence
//!   `A+20` to `A+29`, tone `A+30` to `A+39`, silence `A+40` to `A+49`, and the steady
//!   tone again from `A+50` on (the oscillator keeps its phase). `ms` is a multiple of
//!   10 from 100 up and the marker must fit in the content. It is exclusive with
//!   `--tone-marker` and needs `--tone`. The source call of frame `A+10` (the first
//!   pulse) is reported as `late_marker_frame_ms:` and in the record. Used to measure
//!   the speaker's delay D when the head of the content is not audible.
//! - `--preroll <secs>`: `SessionConfig::preroll_secs`, from 0 to 10 seconds
//!   (fractions allowed). Absent keeps the library default. The library sends
//!   `preroll_frames(secs)` frames of silence first, so the effective preroll is a
//!   whole number of 10 ms frames; `preroll_ms:` shows it.
//! - `--lead-ms <ms>`: `SessionConfig::lead_ms`, an integer from
//!   `rtp_bede::MIN_LEAD_MS` to `rtp_bede::MAX_LEAD_MS` (-1000 to 1000); anything
//!   else is a usage error. Absent keeps the library default.
//! - `--timing-json <path>`: when the run is over, write a timing record
//!   (`beo-stream-timing/1`, `"tool": "session-example"`) to `<path>`, the same
//!   schema `beo-stream --timing-json` writes, so `tools/timing_summary.py` and
//!   `tools/mic_onset.py` read it. See "Timing record" below.
//!
//! # Environment
//!
//! `BEO_DEBUG_WAIT_VARIANT=<key>=<value>[,<key>=<value>...]` selects test-only
//! variants of the session start's waits, the same switch `beo-stream` reads
//! (`outbound=event|immediate|fixed`, `bmca=event|zero|fixed`; `beo-stream` also
//! accepts `settle`, which `Session` has no equivalent of, so it is an error here).
//! An empty, unknown, repeated or non-UTF-8 value is a usage error that names the
//! variable. When it is set the example prints `wait variant (test-only): <name>` on
//! stderr. It is passed to the library through `Session::with_wait_variants`; unset,
//! the library defaults apply.
//!
//! # Interrupt
//!
//! Ctrl-C (SIGINT) after `prepare()` returned calls `SessionHandle::stop`, so the
//! session ends with `ConsumerStop`, the Disconnect goes out, the mDNS
//! advertisement is withdrawn and the run prints its `result:` lines (exit code
//! 0). A second Ctrl-C exits at once with code 130, without a Disconnect. Ctrl-C
//! while `prepare()` is still running exits with code 130. A hold that is still
//! running ends early when the session ends during it (for example a speaker
//! Disconnect), and `start()` then returns that end.
//!
//! # Behaviour
//!
//! - Without `--tone`, dual-mono silence is streamed: `seconds` times 100 frames
//!   of 312 bytes (two copies of `SILENCE_FRAME`), then the source ends and the
//!   session closes with a Disconnect. With `--tone` the frames carry the tone,
//!   with the same count and size.
//! - If the speaker sends a Disconnect first, or every XMPP connection closes
//!   without one, the run ends early. After a speaker Disconnect no Disconnect is
//!   sent from our side.
//! - The example uses UDP 3319, 3320 and 3195 and TCP 5222. It binds UDP 3319
//!   (`PTP_EVENT_PORT`), UDP 3195 (`SPTP_PORT`) and TCP 5222, and sends PTP
//!   general messages to port 3320 (`PTP_GENERAL_PORT`) from an ephemeral port;
//!   the RTP sender also uses an ephemeral local port. `beo-stream` must not run
//!   at the same time.
//!
//! # Output
//!
//! On stdout, in this order:
//!
//! - `wait_variant: <name>`, `preroll_ms: <n>` and `lead_ms: <n>`: the wait
//!   variants (`outbound=...,bmca=...`), the preroll in milliseconds (the frame
//!   count the library uses times 10) and the lead of this run, always printed,
//!   before anything is bound;
//! - `prepared_ms: <ms>`: when `prepare()` returned, in milliseconds from the
//!   start of `main` (three decimals);
//! - with `--tone`, `first_tone_frame_ms: <host unix ms> <ms from the start of
//!   main>`: when the session took the first tone frame from the source (printed
//!   from the source, so it can come before or after nearby `event:` lines);
//! - with `--tone-marker-at-ms`, `late_marker_frame_ms: <host unix ms> <ms from the
//!   start of main>`: the same for the first pulse frame of the late marker;
//! - `event: <host unix ms> <offset ms> <event>`: one line per `SessionEvent` as it
//!   arrives. The host Unix time is in milliseconds (three decimals), the offset
//!   is in milliseconds from just before `Session::new` (the same origin as the
//!   `timing:` lines), `<event>` is the `Debug` text of the event;
//! - `result:`, `elapsed_s:`, `frames:`, `ended_by:`, then `end_reason:` (the
//!   `Debug` text of the `EndReason`, or of the error);
//! - one `timing: <name> <offset_ms>` line per session-start mark that was reached
//!   (see `beo_mozart::timing::TimingMark::name`; offsets are in milliseconds from
//!   just before `Session::new`, with three decimals, earliest first). A mark
//!   that was not reached has no line.
//!
//! All `event:` lines are printed before the `result:` line: the event channel
//! closes after `Ended`, and the example waits for it. Logs go to stderr.
//!
//! # Timing record
//!
//! `--timing-json <path>` writes one JSON object after the `timing:` lines:
//! `schema` (`beo-stream-timing/1`), `tool` (`session-example`), `outcome`
//! (`completed` when `start()` returned `Ok`, `error` when it returned an error,
//! `prepare_error` when `prepare()` failed), `error` (text or null), `speaker_ip`,
//! `t0_unix_ms` (host Unix time of the timeline origin, the instant the `event:` and
//! `timing:` offsets count from), `start_type` (`cold` without `--hold`,
//! `prepared` with it), `hold_s`, `preroll_ms`, `lead_ms`, `wait_variant`,
//! `prepared_unix_ms` (when `prepare()` returned, null if it did not),
//! `first_tone_frame_unix_ms` (null without `--tone`), `late_marker_frame_unix_ms`
//! (null without `--tone-marker-at-ms`), `marks` (`name` and
//! `offset_ms` of every reached mark, earliest first) and `missing_marks` (the marks
//! `Session` can set that were not reached). The record has no speaker JID; the
//! JID is also cut out of the error text. A write failure is reported on stderr and
//! does not change the exit code.
//!
//! # Exit codes
//!
//! - `0`: the session ended with `Ok`
//! - `1`: `prepare()` or the session ended with an error
//! - `2`: usage error (nothing was bound or sent)

use std::net::IpAddr;
use std::path::PathBuf;
use std::process::exit;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use beo_mozart::codec::Lc3PlusEncoder;
use beo_mozart::rtp_bede::{MAX_LEAD_MS, MIN_LEAD_MS, SILENCE_FRAME};
use beo_mozart::session::{preroll_frames, Session, SessionConfig, WaitVariants};
use beo_mozart::timing::{SessionTimeline, TimingMark};

const USAGE: &str = "usage: session <speaker_ip> <speaker_jid> <seconds (1..=86400)> \
[--hold <secs (0..=86400)>] [--stop-at <secs (0..=86400)>] [--watch] [--tone <hz (20..=20000)>] \
[--tone-marker] [--tone-marker-at-ms <ms (multiple of 10, from 100)>] \
[--preroll <secs (0..=10)>] [--lead-ms <ms (-1000..=1000)>] [--timing-json <path>]";

/// Frames per second of audio (one 10 ms frame each).
const FRAMES_PER_SECOND: usize = 100;

/// Upper bound of `--hold` and `--stop-at`, in seconds.
const MAX_SECS: f64 = 86_400.0;

/// Upper bound of `--preroll`, in seconds.
const MAX_PREROLL_SECS: f64 = 10.0;

/// The environment variable that selects the test-only wait variants.
const WAIT_VARIANT_ENV: &str = "BEO_DEBUG_WAIT_VARIANT";

/// How long the example waits for the event channel to close after `start()`.
const EVENTS_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

fn usage_error(reason: &str) -> ! {
    eprintln!("error: {reason}");
    eprintln!("{USAGE}");
    exit(2);
}

/// The validated command line.
#[derive(Debug, Clone, PartialEq)]
struct Args {
    ip: IpAddr,
    jid: String,
    seconds: usize,
    /// Seconds to wait between `prepare()` and `start()`.
    hold: f64,
    /// Seconds after `prepare()` at which the handle stops the session.
    stop_at: Option<f64>,
    /// Watch the speaker's playback state (`SessionConfig::watch_playback`).
    watch: bool,
    /// Stream a sine tone of this frequency instead of silence.
    tone: Option<f64>,
    /// Where to write the timing record (`--timing-json`).
    timing_json: Option<PathBuf>,
    /// `SessionConfig::preroll_secs` (`--preroll`); `None` keeps the library default.
    preroll: Option<f64>,
    /// `SessionConfig::lead_ms` (`--lead-ms`); `None` keeps the library default.
    lead_ms: Option<i32>,
    /// Start the tone with the marker pattern (`--tone-marker`).
    tone_marker: bool,
    /// Put the marker pattern at this content offset instead (`--tone-marker-at-ms`).
    tone_marker_at_ms: Option<u32>,
}

/// A number of seconds from 0 to 86400. `NaN` and infinity are rejected.
fn parse_secs(flag: &str, value: Option<&String>) -> Result<f64, String> {
    let Some(value) = value else {
        return Err(format!("{flag} needs a value"));
    };
    match value.parse::<f64>() {
        Ok(v) if (0.0..=MAX_SECS).contains(&v) => Ok(v),
        _ => Err(format!("{flag} must be a number from 0 to 86400")),
    }
}

/// Validate argv (without the program name). An `Err` is the usage-error reason.
fn parse_args_from(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let args: Vec<String> = args.into_iter().collect();
    if args.len() < 3 {
        return Err("expected three arguments: speaker_ip, speaker_jid and seconds".to_string());
    }
    let ip: IpAddr = args[0]
        .parse()
        .map_err(|_| "speaker_ip is not an IP address".to_string())?;
    let jid = args[1].clone();
    if jid.is_empty() {
        return Err("speaker_jid must not be empty".to_string());
    }
    let seconds: usize = match args[2].parse() {
        Ok(s) if (1..=86_400).contains(&s) => s,
        _ => return Err("seconds must be an integer from 1 to 86400".to_string()),
    };

    let mut hold = None;
    let mut stop_at = None;
    let mut watch = false;
    let mut tone = None;
    let mut timing_json = None;
    let mut preroll = None;
    let mut lead_ms = None;
    let mut tone_marker = false;
    let mut tone_marker_at_ms: Option<u32> = None;
    let mut rest = args[3..].iter();
    while let Some(flag) = rest.next() {
        match flag.as_str() {
            "--hold" => {
                if hold.is_some() {
                    return Err("--hold given twice".to_string());
                }
                hold = Some(parse_secs("--hold", rest.next())?);
            }
            "--stop-at" => {
                if stop_at.is_some() {
                    return Err("--stop-at given twice".to_string());
                }
                stop_at = Some(parse_secs("--stop-at", rest.next())?);
            }
            "--watch" => {
                if watch {
                    return Err("--watch given twice".to_string());
                }
                watch = true;
            }
            "--tone" => {
                if tone.is_some() {
                    return Err("--tone given twice".to_string());
                }
                let Some(value) = rest.next() else {
                    return Err("--tone needs a value".to_string());
                };
                match value.parse::<f64>() {
                    Ok(v) if (20.0..=20_000.0).contains(&v) => tone = Some(v),
                    _ => return Err("--tone must be a number from 20 to 20000".to_string()),
                }
            }
            "--preroll" => {
                if preroll.is_some() {
                    return Err("--preroll given twice".to_string());
                }
                let Some(value) = rest.next() else {
                    return Err("--preroll needs a value".to_string());
                };
                match value.parse::<f64>() {
                    Ok(v) if (0.0..=MAX_PREROLL_SECS).contains(&v) => preroll = Some(v),
                    _ => return Err("--preroll must be a number from 0 to 10".to_string()),
                }
            }
            "--lead-ms" => {
                if lead_ms.is_some() {
                    return Err("--lead-ms given twice".to_string());
                }
                let Some(value) = rest.next() else {
                    return Err("--lead-ms needs a value".to_string());
                };
                match value.parse::<i32>() {
                    Ok(v) if (MIN_LEAD_MS..=MAX_LEAD_MS as i32).contains(&v) => lead_ms = Some(v),
                    _ => {
                        return Err(format!(
                            "--lead-ms must be an integer from {MIN_LEAD_MS} to {MAX_LEAD_MS}"
                        ))
                    }
                }
            }
            "--tone-marker" => {
                if tone_marker {
                    return Err("--tone-marker given twice".to_string());
                }
                tone_marker = true;
            }
            "--tone-marker-at-ms" => {
                if tone_marker_at_ms.is_some() {
                    return Err("--tone-marker-at-ms given twice".to_string());
                }
                let Some(value) = rest.next() else {
                    return Err("--tone-marker-at-ms needs a value".to_string());
                };
                match value.parse::<u32>() {
                    Ok(v) if v >= 100 && v % 10 == 0 => tone_marker_at_ms = Some(v),
                    _ => {
                        return Err(
                            "--tone-marker-at-ms must be an integer multiple of 10 from 100"
                                .to_string(),
                        )
                    }
                }
            }
            "--timing-json" => {
                if timing_json.is_some() {
                    return Err("--timing-json given twice".to_string());
                }
                let Some(value) = rest.next() else {
                    return Err("--timing-json needs a path".to_string());
                };
                if value.is_empty() {
                    return Err("--timing-json needs a path".to_string());
                }
                timing_json = Some(PathBuf::from(value));
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    if tone_marker && tone.is_none() {
        return Err("--tone-marker needs --tone".to_string());
    }
    if let Some(ms) = tone_marker_at_ms {
        if tone.is_none() {
            return Err("--tone-marker-at-ms needs --tone".to_string());
        }
        if tone_marker {
            return Err("--tone-marker and --tone-marker-at-ms are exclusive".to_string());
        }
        // the marker takes 50 frames and must fit in the content
        if (ms / 10) as usize + LATE_MARKER_FRAMES > seconds * FRAMES_PER_SECOND {
            return Err("--tone-marker-at-ms is past the end of the content".to_string());
        }
    }
    Ok(Args {
        ip,
        jid,
        seconds,
        hold: hold.unwrap_or(0.0),
        stop_at,
        watch,
        tone,
        timing_json,
        preroll,
        lead_ms,
        tone_marker,
        tone_marker_at_ms,
    })
}

/// Validate argv before any logging setup or network activity; a bad command line
/// exits with status 2.
fn parse_args() -> Args {
    parse_args_from(std::env::args().skip(1)).unwrap_or_else(|reason| usage_error(&reason))
}

/// A continuous sine tone at `freq` Hz, one LC3plus frame (480 samples at
/// 48 kHz, 10 ms) per call, at 0.3 of full scale, as `beo-stream tone` makes it.
/// With `marker` the content starts with the `--tone-marker` pattern (see
/// [`marker_gate`]).
///
/// `late_marker_frame` (`--tone-marker-at-ms`, as a frame number) puts the late marker
/// of [`late_marker_gate`] there instead; it is used only when `marker` is false.
fn make_tone_source(
    freq: f64,
    marker: bool,
    late_marker_frame: Option<usize>,
) -> impl FnMut() -> Vec<u8> + Send + 'static {
    let mut encoder = Lc3PlusEncoder::new();
    let mut phase: f64 = 0.0;
    let mut frame_index: usize = 0;
    move || {
        let audible = match late_marker_frame {
            Some(at) if !marker => late_marker_gate(frame_index, at),
            _ => !marker || marker_gate(frame_index),
        };
        frame_index = frame_index.saturating_add(1);
        let samples = tone_samples(&mut phase, freq, audible);
        encoder.encode(&samples)
    }
}

/// The samples of one 10 ms frame of the tone, at 0.3 of full scale; `phase` (in
/// cycles, 0 to 1) carries from frame to frame. With `audible` false the samples
/// are zero, but the phase advances as if the tone had been played, so the tone
/// after a gap continues the waveform.
fn tone_samples(phase: &mut f64, freq: f64, audible: bool) -> Vec<i16> {
    let amplitude = 0.3 * f64::from(i16::MAX);
    let mut samples = vec![0i16; Lc3PlusEncoder::SAMPLES_PER_FRAME];
    for s in &mut samples {
        if audible {
            let value = (*phase * 2.0 * std::f64::consts::PI).sin() * amplitude;
            *s = value.clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
        }
        *phase += freq / 48_000.0;
        if *phase >= 1.0 {
            *phase -= 1.0;
        }
    }
    samples
}

/// Whether frame `frame_index` (10 ms each) of the content carries the tone under
/// `--tone-marker`.
///
/// The content starts with three 100 ms tone pulses separated by 100 ms of silence
/// (frames 0 to 9, 20 to 29 and 40 to 49), and the tone is continuous from 600 ms
/// (frame 60). The speaker's own burst before our audio is one decaying burst
/// without this pattern, so the analysis can tell our audio from it
/// (docs/session-flow.md section 18, The burst before our audio).
fn marker_gate(frame_index: usize) -> bool {
    frame_index >= 60 || matches!(frame_index / 10, 0 | 2 | 4)
}

/// Frames of the late marker: three gaps and two pulses of 10 frames each.
const LATE_MARKER_FRAMES: usize = 50;

/// Whether frame `frame_index` carries the tone under `--tone-marker-at-ms`, with the
/// marker starting at content frame `at`.
///
/// The tone is steady before the marker. Then: silence in frames `at` to `at + 9`, tone
/// in `at + 10` to `at + 19`, silence in `at + 20` to `at + 29`, tone in `at + 30` to
/// `at + 39`, silence in `at + 40` to `at + 49`, and the steady tone again from
/// `at + 50`. Seen from the 100 ms before the marker this is the pattern of
/// `marker_match` in `tools/mic_onset.py` (loud, gap, loud, gap, loud, gap, tone).
fn late_marker_gate(frame_index: usize, at: usize) -> bool {
    if frame_index < at || frame_index >= at + LATE_MARKER_FRAMES {
        return true;
    }
    matches!((frame_index - at) / 10, 1 | 3)
}

/// The frame whose source call is reported as `late_marker_frame_ms`: the first pulse,
/// ten frames after the start of the marker.
fn late_marker_pulse_frame(at: usize) -> usize {
    at + 10
}

/// The wait variants for a value of `BEO_DEBUG_WAIT_VARIANT` (`None`: unset, the
/// defaults). Session has no settle sleep, so `settle` is an unknown key here; an
/// error text starts with the variable's name.
fn wait_variants_from_env(env: Option<&str>) -> Result<WaitVariants, String> {
    match env {
        None => Ok(WaitVariants::default()),
        Some(value) => {
            WaitVariants::parse(value).map_err(|reason| format!("{WAIT_VARIANT_ENV}: {reason}"))
        }
    }
}

/// The wait variants of this process: from `BEO_DEBUG_WAIT_VARIANT`, and whether it
/// was set. A value that is not UTF-8 is an error.
fn wait_variants_from_process_env() -> Result<(WaitVariants, bool), String> {
    match std::env::var(WAIT_VARIANT_ENV) {
        Ok(value) => wait_variants_from_env(Some(&value)).map(|waits| (waits, true)),
        Err(std::env::VarError::NotPresent) => Ok((WaitVariants::default(), false)),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{WAIT_VARIANT_ENV}: the value is not valid UTF-8"))
        }
    }
}

/// The preroll the library uses for `secs` seconds, in milliseconds: its frame
/// count (rounded half away from zero) times 10.
fn preroll_ms_of(secs: f64) -> u64 {
    u64::try_from(preroll_frames(secs).saturating_mul(10)).unwrap_or(u64::MAX)
}

/// Host Unix time in milliseconds, with three decimals' worth of precision.
fn unix_ms() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64() * 1000.0)
}

/// Milliseconds with three decimals.
fn round3(ms: f64) -> f64 {
    (ms * 1000.0).round() / 1000.0
}

/// The marks `Session` never sets: the caller sets them (`speaker_jid_resolved`,
/// `mdns_settle_done`, `rest_playback_started`), and this example resolves no JID
/// over REST, takes no settle sleep and polls no playback state. They would be
/// "not reached" in every record, so the record leaves them out of `missing_marks`.
const PROGRAM_SET_MARKS: [TimingMark; 3] = [
    TimingMark::SpeakerJidResolved,
    TimingMark::MdnsSettleDone,
    TimingMark::RestPlaybackStarted,
];

/// What the record states about a run besides its marks.
struct RecordMeta {
    /// `completed`, `error` or `prepare_error`.
    outcome: &'static str,
    /// The error text of a failed run, with the speaker JID cut out.
    error: Option<String>,
    speaker_ip: String,
    /// Host Unix time of the timeline origin, in milliseconds.
    t0_unix_ms: f64,
    /// Seconds between `prepare()` and `start()`; `0` is a cold start.
    hold_s: f64,
    /// The preroll the library uses, in milliseconds (frames times 10).
    preroll_ms: u64,
    lead_ms: i32,
    wait_variant: String,
    /// Host Unix time at which `prepare()` returned.
    prepared_unix_ms: Option<f64>,
    /// Host Unix time at which the session took the first tone frame.
    first_tone_frame_unix_ms: Option<f64>,
    /// Host Unix time at which the session took the first pulse frame of the late
    /// marker (`--tone-marker-at-ms`).
    late_marker_frame_unix_ms: Option<f64>,
}

/// `cold` when there is no hold between `prepare()` and `start()`, else `prepared`.
fn start_type_of(hold_s: f64) -> &'static str {
    if hold_s > 0.0 {
        "prepared"
    } else {
        "cold"
    }
}

/// `text` with every occurrence of `secret` replaced by `<speaker-jid>`.
fn redact(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_string()
    } else {
        text.replace(secret, "<speaker-jid>")
    }
}

/// The `beo-stream-timing/1` record of a run. `entries` are the reached marks,
/// earliest first (`SessionTimeline::snapshot`, as `(mark, offset)` pairs).
fn timing_record(meta: &RecordMeta, entries: &[(TimingMark, Duration)]) -> serde_json::Value {
    let marks: Vec<serde_json::Value> = entries
        .iter()
        .map(|(mark, offset)| {
            serde_json::json!({
                "name": mark.name(),
                "offset_ms": round3(offset.as_secs_f64() * 1000.0),
            })
        })
        .collect();
    let missing: Vec<&str> = TimingMark::ALL
        .iter()
        .filter(|m| !PROGRAM_SET_MARKS.contains(m))
        .filter(|m| !entries.iter().any(|(reached, _)| reached == *m))
        .map(|m| m.name())
        .collect();
    serde_json::json!({
        "schema": "beo-stream-timing/1",
        "tool": "session-example",
        "outcome": meta.outcome,
        "error": meta.error,
        "speaker_ip": meta.speaker_ip,
        "t0_unix_ms": round3(meta.t0_unix_ms),
        "start_type": start_type_of(meta.hold_s),
        "hold_s": meta.hold_s,
        "preroll_ms": meta.preroll_ms,
        "lead_ms": meta.lead_ms,
        "wait_variant": meta.wait_variant,
        "prepared_unix_ms": meta.prepared_unix_ms.map(round3),
        "first_tone_frame_unix_ms": meta.first_tone_frame_unix_ms.map(round3),
        "late_marker_frame_unix_ms": meta.late_marker_frame_unix_ms.map(round3),
        "marks": marks,
        "missing_marks": missing,
    })
}

#[tokio::main]
async fn main() {
    let process_start = Instant::now();
    let Args {
        ip,
        jid,
        seconds,
        hold,
        stop_at,
        watch,
        tone,
        timing_json,
        preroll,
        lead_ms,
        tone_marker,
        tone_marker_at_ms,
    } = parse_args();
    let (waits, waits_set) = wait_variants_from_process_env().unwrap_or_else(|e| usage_error(&e));

    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    if waits_set {
        eprintln!("wait variant (test-only): {}", waits.name());
    }

    let total = seconds * FRAMES_PER_SECOND;
    let delivered = Arc::new(AtomicUsize::new(0));

    let timeline = Arc::new(SessionTimeline::new());
    // The origin of the timeline and of the `event:` offsets.
    let timeline_origin = Instant::now();
    // Host Unix time of that origin, for the timing record.
    let t0_unix_ms = unix_ms();
    let speaker_jid = jid.clone();
    let mut config = SessionConfig::new(ip.to_string(), "beo-mozart-example", jid);
    config.timeline = Some(Arc::clone(&timeline));
    config.watch_playback = watch;
    if let Some(secs) = preroll {
        config.preroll_secs = secs;
    }
    if let Some(ms) = lead_ms {
        config.lead_ms = ms;
    }
    // The values the run uses, as stdout lines and for the timing record.
    let record_preroll_ms = preroll_ms_of(config.preroll_secs);
    let record_lead_ms = config.lead_ms;
    let record_wait_variant = waits.name();
    println!("wait_variant: {record_wait_variant}");
    println!("preroll_ms: {record_preroll_ms}");
    println!("lead_ms: {record_lead_ms}");
    let session = Session::new(config).with_wait_variants(waits);

    // Host Unix time of the first tone frame as f64 bits; 0 means not taken yet.
    let first_tone_bits = Arc::new(AtomicU64::new(0));
    let first_tone_slot = Arc::clone(&first_tone_bits);
    // Host Unix time of the late marker's first pulse frame as f64 bits; 0 means not taken.
    let late_marker_bits = Arc::new(AtomicU64::new(0));
    let late_marker_slot = Arc::clone(&late_marker_bits);
    let late_marker_frame = tone_marker_at_ms.map(|ms| (ms / 10) as usize);
    let counter = Arc::clone(&delivered);
    let mut tone_source = tone.map(|freq| make_tone_source(freq, tone_marker, late_marker_frame));
    let source = move || {
        if counter.load(Ordering::Relaxed) >= total {
            return Vec::new();
        }
        let index = counter.fetch_add(1, Ordering::Relaxed);
        let mono = match tone_source.as_mut() {
            Some(next) => {
                if index == 0 {
                    let now = unix_ms();
                    first_tone_slot.store(now.to_bits(), Ordering::Relaxed);
                    println!(
                        "first_tone_frame_ms: {:.3} {:.3}",
                        now,
                        process_start.elapsed().as_secs_f64() * 1000.0
                    );
                }
                if late_marker_frame.map(late_marker_pulse_frame) == Some(index) {
                    let now = unix_ms();
                    late_marker_slot.store(now.to_bits(), Ordering::Relaxed);
                    println!(
                        "late_marker_frame_ms: {:.3} {:.3}",
                        now,
                        process_start.elapsed().as_secs_f64() * 1000.0
                    );
                }
                next()
            }
            None => SILENCE_FRAME.to_vec(),
        };
        let mut frame = Vec::with_capacity(2 * mono.len());
        frame.extend_from_slice(&mono);
        frame.extend_from_slice(&mono);
        frame
    };

    let started = Instant::now();
    // Ctrl-C while preparing: nothing is ready to stop yet, so leave at once.
    let prepare_outcome = tokio::select! {
        r = session.prepare() => Some(r),
        _ = tokio::signal::ctrl_c() => None,
    };
    let Some(prepare_outcome) = prepare_outcome else {
        eprintln!("interrupted while preparing");
        exit(130);
    };
    let mut prepare_failed = false;
    let mut prepared_unix_ms = None;
    let result = match prepare_outcome {
        Err(e) => {
            prepare_failed = true;
            Err(e)
        }
        Ok((prepared, mut events)) => {
            prepared_unix_ms = Some(unix_ms());
            println!(
                "prepared_ms: {:.3}",
                process_start.elapsed().as_secs_f64() * 1000.0
            );

            // Every event is printed as it arrives, with the host clock. `ended_tx`
            // fires when the channel has closed, that is, after `Ended`.
            let (ended_tx, mut ended_rx) = tokio::sync::oneshot::channel::<()>();
            let events_task = tokio::spawn(async move {
                while let Some(event) = events.recv().await {
                    println!(
                        "event: {:.3} {:.3} {:?}",
                        unix_ms(),
                        timeline_origin.elapsed().as_secs_f64() * 1000.0,
                        event
                    );
                }
                let _ = ended_tx.send(());
            });

            // Ctrl-C ends the session through `stop()`; a second one exits at once.
            let interrupt_handle = prepared.handle();
            let interrupt_task = tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    eprintln!("interrupt: stopping the session (Ctrl-C again to exit at once)");
                    interrupt_handle.stop();
                    if tokio::signal::ctrl_c().await.is_ok() {
                        exit(130);
                    }
                }
            });

            let stop_task = stop_at.map(|secs| {
                let handle = prepared.handle();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs_f64(secs)).await;
                    handle.stop();
                })
            });

            if hold > 0.0 {
                // The hold ends early when the session ends during it.
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs_f64(hold)) => {}
                    _ = &mut ended_rx => {
                        eprintln!("the session ended during the hold");
                    }
                }
            }
            let result = prepared.start(source).await;

            interrupt_task.abort();
            if let Some(task) = stop_task {
                task.abort();
            }
            // The channel closes after `Ended`, so waiting for it prints every
            // event line before the result lines.
            if tokio::time::timeout(EVENTS_DRAIN_TIMEOUT, events_task)
                .await
                .is_err()
            {
                eprintln!("warning: the event channel did not close within 5 s");
            }
            result
        }
    };
    let elapsed = started.elapsed().as_secs_f64();
    let frames = delivered.load(Ordering::Relaxed);

    match &result {
        Ok(_) => println!("result: ok"),
        Err(e) => println!("result: error: {e}"),
    }
    println!("elapsed_s: {elapsed:.1}");
    println!("frames: {frames}/{total}");
    if frames == total {
        println!("ended_by: end of source");
    } else {
        println!("ended_by: before end of source");
    }
    match &result {
        Ok(reason) => println!("end_reason: {reason:?}"),
        Err(e) => println!("end_reason: {e:?}"),
    }
    let entries: Vec<(TimingMark, Duration)> = timeline
        .snapshot()
        .iter()
        .map(|entry| (entry.mark, entry.offset))
        .collect();
    for (mark, offset) in &entries {
        println!(
            "timing: {} {:.3}",
            mark.name(),
            offset.as_secs_f64() * 1000.0
        );
    }

    if let Some(path) = &timing_json {
        let first_tone_bits = first_tone_bits.load(Ordering::Relaxed);
        let late_marker_bits = late_marker_bits.load(Ordering::Relaxed);
        let meta = RecordMeta {
            outcome: match (&result, prepare_failed) {
                (Ok(_), _) => "completed",
                (Err(_), true) => "prepare_error",
                (Err(_), false) => "error",
            },
            error: result
                .as_ref()
                .err()
                .map(|e| redact(&e.to_string(), &speaker_jid)),
            speaker_ip: ip.to_string(),
            t0_unix_ms,
            hold_s: hold,
            preroll_ms: record_preroll_ms,
            lead_ms: record_lead_ms,
            wait_variant: record_wait_variant,
            prepared_unix_ms,
            first_tone_frame_unix_ms: (first_tone_bits != 0)
                .then(|| f64::from_bits(first_tone_bits)),
            late_marker_frame_unix_ms: (late_marker_bits != 0)
                .then(|| f64::from_bits(late_marker_bits)),
        };
        let record = timing_record(&meta, &entries);
        match serde_json::to_vec_pretty(&record) {
            Ok(bytes) => {
                if let Err(e) = std::fs::write(path, bytes) {
                    eprintln!(
                        "error: cannot write the timing record {}: {e}",
                        path.display()
                    );
                }
            }
            Err(e) => eprintln!("error: cannot encode the timing record: {e}"),
        }
    }

    exit(if result.is_ok() { 0 } else { 1 });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(extra: &[&str]) -> Vec<String> {
        ["1.2.3.4", "speaker@example.invalid/x", "5"]
            .iter()
            .chain(extra.iter())
            .map(|s| (*s).to_string())
            .collect()
    }

    fn meta() -> RecordMeta {
        RecordMeta {
            outcome: "completed",
            error: None,
            speaker_ip: "1.2.3.4".to_string(),
            t0_unix_ms: 1_765_432_100_123.456,
            hold_s: 0.0,
            preroll_ms: 250,
            lead_ms: 0,
            wait_variant: "outbound=event,bmca=event".to_string(),
            prepared_unix_ms: Some(1_765_432_100_999.5),
            first_tone_frame_unix_ms: None,
            late_marker_frame_unix_ms: None,
        }
    }

    fn two_marks() -> Vec<(TimingMark, Duration)> {
        vec![
            (TimingMark::MdnsAdvertised, Duration::from_micros(12_500)),
            (TimingMark::FirstRtpPacket, Duration::from_millis(4100)),
        ]
    }

    /// Every option the parser accepts is named in the usage text printed on a usage error.
    #[test]
    fn usage_names_every_option_the_parser_accepts() {
        let source = include_str!("session.rs");
        let mut options = Vec::new();
        for line in source.lines() {
            let arm = line.trim_start();
            if let Some(rest) = arm.strip_prefix("\"--") {
                if let Some((name, tail)) = rest.split_once('"') {
                    if tail.trim_start().starts_with("=>") {
                        options.push(format!("--{name}"));
                    }
                }
            }
        }
        assert!(
            options.len() >= 9,
            "the parser arms were not found: {options:?}"
        );
        for option in &options {
            assert!(
                USAGE.contains(&format!("[{option} ")) || USAGE.contains(&format!("[{option}]")),
                "USAGE does not name {option}: {USAGE}"
            );
        }
    }

    #[test]
    fn args_timing_json_is_taken() {
        let args = parse_args_from(argv(&["--timing-json", "/x/rec.json"])).unwrap();
        assert_eq!(args.timing_json, Some(PathBuf::from("/x/rec.json")));
        assert_eq!(parse_args_from(argv(&[])).unwrap().timing_json, None);
    }

    #[test]
    fn args_timing_json_twice_is_an_error() {
        let err = parse_args_from(argv(&["--timing-json", "a", "--timing-json", "b"])).unwrap_err();
        assert!(err.contains("--timing-json"), "{err}");
    }

    #[test]
    fn args_timing_json_without_a_value_is_an_error() {
        let err = parse_args_from(argv(&["--timing-json"])).unwrap_err();
        assert!(err.contains("--timing-json"), "{err}");
        assert!(parse_args_from(argv(&["--timing-json", ""])).is_err());
    }

    #[test]
    fn args_positional_errors_stay_errors() {
        assert!(parse_args_from(Vec::<String>::new()).is_err());
        assert!(parse_args_from(["nope", "jid", "5"].map(String::from)).is_err());
        assert!(parse_args_from(["1.2.3.4", "", "5"].map(String::from)).is_err());
        assert!(parse_args_from(["1.2.3.4", "jid", "0"].map(String::from)).is_err());
        assert!(parse_args_from(argv(&["--bogus"])).is_err());
    }

    #[test]
    fn record_completed_cold_run_has_the_beo_stream_schema() {
        let record = timing_record(&meta(), &two_marks());
        assert_eq!(record["schema"], "beo-stream-timing/1");
        assert_eq!(record["tool"], "session-example");
        assert_eq!(record["outcome"], "completed");
        assert_eq!(record["start_type"], "cold");
        assert_eq!(record["error"], serde_json::Value::Null);
        assert_eq!(record["first_tone_frame_unix_ms"], serde_json::Value::Null);
        assert_eq!(record["preroll_ms"], 250);
        assert_eq!(record["lead_ms"], 0);
        assert_eq!(record["wait_variant"], "outbound=event,bmca=event");
        assert_eq!(record["t0_unix_ms"], 1_765_432_100_123.456);
        let marks = record["marks"].as_array().unwrap();
        assert_eq!(marks.len(), 2);
        assert_eq!(marks[0]["name"], "mdns_advertised");
        assert_eq!(marks[0]["offset_ms"], 12.5);
        assert_eq!(marks[1]["name"], "first_rtp_packet");
        assert_eq!(marks[1]["offset_ms"], 4100.0);
    }

    #[test]
    fn record_missing_marks_leave_out_the_program_set_marks() {
        let record = timing_record(&meta(), &two_marks());
        let missing: Vec<&str> = record["missing_marks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for name in [
            "speaker_jid_resolved",
            "mdns_settle_done",
            "rest_playback_started",
        ] {
            assert!(!missing.contains(&name), "{name} listed");
        }
        assert!(!missing.contains(&"mdns_advertised"));
        assert!(!missing.contains(&"first_rtp_packet"));
        assert!(missing.contains(&"preroll_end"));
        assert!(missing.contains(&"start_called"));
        assert_eq!(missing.len(), TimingMark::ALL.len() - 3 - 2);
    }

    #[test]
    fn record_hold_makes_a_prepared_start() {
        let mut m = meta();
        m.hold_s = 5.0;
        assert_eq!(timing_record(&m, &[])["start_type"], "prepared");
        assert_eq!(timing_record(&m, &[])["hold_s"], 5.0);
    }

    #[test]
    fn record_failed_runs_carry_their_outcome_and_error() {
        let mut m = meta();
        m.outcome = "prepare_error";
        m.error = Some("boom".to_string());
        m.prepared_unix_ms = None;
        let record = timing_record(&m, &[]);
        assert_eq!(record["outcome"], "prepare_error");
        assert_eq!(record["error"], "boom");
        assert_eq!(record["prepared_unix_ms"], serde_json::Value::Null);
        assert_eq!(record["marks"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn record_has_no_speaker_jid() {
        assert_eq!(
            redact(
                "no session with speaker@example.invalid/x",
                "speaker@example.invalid/x"
            ),
            "no session with <speaker-jid>"
        );
        assert_eq!(redact("text", ""), "text");
        let text = serde_json::to_string(&timing_record(&meta(), &two_marks())).unwrap();
        assert!(!text.contains("example.invalid"));
    }

    // ---- Task 2: --preroll, --lead-ms, --tone-marker, wait variants ----

    #[test]
    fn args_preroll_is_taken() {
        let preroll = |extra: &[&str]| parse_args_from(argv(extra)).map(|a| a.preroll);
        assert_eq!(preroll(&["--preroll", "0.25"]), Ok(Some(0.25)));
        assert_eq!(preroll(&["--preroll", "0"]), Ok(Some(0.0)));
        assert_eq!(preroll(&["--preroll", "10"]), Ok(Some(10.0)));
        assert_eq!(preroll(&[]), Ok(None));
    }

    #[test]
    fn args_preroll_outside_0_to_10_or_malformed_is_an_error() {
        for bad in ["-1", "10.5", "nan", "inf", "abc", ""] {
            let err = parse_args_from(argv(&["--preroll", bad])).unwrap_err();
            assert!(err.contains("--preroll must be"), "{bad:?}: {err}");
        }
        let err = parse_args_from(argv(&["--preroll"])).unwrap_err();
        assert!(err.contains("--preroll needs a value"), "{err}");
        let err = parse_args_from(argv(&["--preroll", "1", "--preroll", "2"])).unwrap_err();
        assert!(err.contains("--preroll given twice"), "{err}");
    }

    #[test]
    fn args_lead_ms_is_taken_within_the_library_range() {
        let lead = |extra: &[&str]| parse_args_from(argv(extra)).map(|a| a.lead_ms);
        assert_eq!(lead(&["--lead-ms", "-500"]), Ok(Some(-500)));
        assert_eq!(lead(&["--lead-ms", "0"]), Ok(Some(0)));
        assert_eq!(lead(&["--lead-ms", "-1000"]), Ok(Some(-1000)));
        assert_eq!(lead(&["--lead-ms", "1000"]), Ok(Some(1000)));
        assert_eq!(lead(&[]), Ok(None));
    }

    #[test]
    fn args_lead_ms_outside_the_range_or_malformed_is_an_error() {
        for bad in ["-1001", "1001", "1.5", "abc", ""] {
            let err = parse_args_from(argv(&["--lead-ms", bad])).unwrap_err();
            assert!(err.contains("--lead-ms must be"), "{bad:?}: {err}");
        }
        let err = parse_args_from(argv(&["--lead-ms"])).unwrap_err();
        assert!(err.contains("--lead-ms needs a value"), "{err}");
        let err = parse_args_from(argv(&["--lead-ms", "1", "--lead-ms", "2"])).unwrap_err();
        assert!(err.contains("--lead-ms given twice"), "{err}");
    }

    #[test]
    fn args_tone_marker_needs_tone() {
        let with = parse_args_from(argv(&["--tone", "4000", "--tone-marker"])).unwrap();
        assert!(with.tone_marker);
        let order = parse_args_from(argv(&["--tone-marker", "--tone", "4000"])).unwrap();
        assert!(order.tone_marker);
        assert!(!parse_args_from(argv(&[])).unwrap().tone_marker);
        let err = parse_args_from(argv(&["--tone-marker"])).unwrap_err();
        assert!(err.contains("--tone-marker needs --tone"), "{err}");
        let err = parse_args_from(argv(&["--tone", "4000", "--tone-marker", "--tone-marker"]))
            .unwrap_err();
        assert!(err.contains("--tone-marker given twice"), "{err}");
    }

    #[test]
    fn marker_gate_has_three_pulses_then_continuous_tone() {
        for i in (0..10).chain(20..30).chain(40..50) {
            assert!(marker_gate(i), "frame {i} is in a pulse");
        }
        for i in (10..20).chain(30..40).chain(50..60) {
            assert!(!marker_gate(i), "frame {i} is in a gap");
        }
        for i in [60, 61, 100, 599, 1_000_000] {
            assert!(marker_gate(i), "frame {i} is in the continuous tone");
        }
    }

    #[test]
    fn args_tone_marker_at_ms_parses_and_is_checked() {
        let late =
            parse_args_from(argv(&["--tone", "4000", "--tone-marker-at-ms", "400"])).unwrap();
        assert_eq!(late.tone_marker_at_ms, Some(400));
        assert!(!late.tone_marker);
        assert_eq!(parse_args_from(argv(&[])).unwrap().tone_marker_at_ms, None);
        let err = parse_args_from(argv(&["--tone-marker-at-ms", "400"])).unwrap_err();
        assert!(err.contains("--tone-marker-at-ms needs --tone"), "{err}");
        let err = parse_args_from(argv(&[
            "--tone",
            "4000",
            "--tone-marker",
            "--tone-marker-at-ms",
            "400",
        ]))
        .unwrap_err();
        assert!(err.contains("exclusive"), "{err}");
        for bad in ["", "abc", "95", "-10", "90", "1.5"] {
            let err =
                parse_args_from(argv(&["--tone", "4000", "--tone-marker-at-ms", bad])).unwrap_err();
            assert!(
                err.contains("--tone-marker-at-ms must be"),
                "{bad:?}: {err}"
            );
        }
        // the marker (50 frames) must fit in the content: 5 s are 500 frames, so 4500 ms is the last
        assert!(parse_args_from(argv(&["--tone", "4000", "--tone-marker-at-ms", "4500"])).is_ok());
        let err =
            parse_args_from(argv(&["--tone", "4000", "--tone-marker-at-ms", "4510"])).unwrap_err();
        assert!(err.contains("past the end"), "{err}");
        let err = parse_args_from(argv(&["--tone", "4000", "--tone-marker-at-ms"])).unwrap_err();
        assert!(err.contains("--tone-marker-at-ms needs a value"), "{err}");
        let err = parse_args_from(argv(&[
            "--tone",
            "4000",
            "--tone-marker-at-ms",
            "100",
            "--tone-marker-at-ms",
            "200",
        ]))
        .unwrap_err();
        assert!(err.contains("given twice"), "{err}");
    }

    #[test]
    fn late_marker_gate_layout_is_tone_gap_pulse_gap_pulse_gap_tone() {
        let at = 400;
        for i in [0, 1, 200, 399] {
            assert!(late_marker_gate(i, at), "frame {i} is head tone");
        }
        for i in (400..410).chain(420..430).chain(440..450) {
            assert!(!late_marker_gate(i, at), "frame {i} is a gap");
        }
        for i in (410..420).chain(430..440) {
            assert!(late_marker_gate(i, at), "frame {i} is a pulse");
        }
        for i in [450, 451, 600, 1499, 1_000_000] {
            assert!(late_marker_gate(i, at), "frame {i} is the steady tone");
        }
        // a different position moves the whole layout
        assert!(!late_marker_gate(100, 100));
        assert!(late_marker_gate(110, 100));
        assert!(!late_marker_gate(140, 100));
        assert!(late_marker_gate(150, 100));
        assert!(late_marker_gate(99, 100));
    }

    #[test]
    fn late_marker_pulse_frame_is_ten_frames_after_the_marker_start() {
        assert_eq!(late_marker_pulse_frame(400), 410);
        assert_eq!(late_marker_pulse_frame(100), 110);
    }

    #[test]
    fn record_has_the_late_marker_frame_time_or_null() {
        let record = timing_record(&meta(), &two_marks());
        assert_eq!(record["late_marker_frame_unix_ms"], serde_json::Value::Null);
        let mut m = meta();
        m.late_marker_frame_unix_ms = Some(1_765_432_110_000.1234);
        let record = timing_record(&m, &two_marks());
        assert_eq!(record["late_marker_frame_unix_ms"], 1_765_432_110_000.123);
    }

    #[test]
    fn marker_gate_off_frames_are_silent_and_the_phase_keeps_running() {
        let (mut gated, mut free) = (0.0_f64, 0.0_f64);
        let silent = tone_samples(&mut gated, 4000.0, false);
        let tone = tone_samples(&mut free, 4000.0, true);
        assert!(silent.iter().all(|&s| s == 0));
        assert!(tone.iter().any(|&s| s != 0));
        assert_eq!(
            gated, free,
            "the oscillator advances through a gated-off frame"
        );
        // The next audible frame continues the same waveform.
        let after_gap = tone_samples(&mut gated, 4000.0, true);
        let continued = tone_samples(&mut free, 4000.0, true);
        assert_eq!(after_gap, continued);
    }

    #[test]
    fn wait_variants_unset_gives_the_default() {
        assert_eq!(wait_variants_from_env(None), Ok(WaitVariants::default()));
    }

    #[test]
    fn wait_variants_bmca_zero_is_parsed() {
        let waits = wait_variants_from_env(Some("bmca=zero")).unwrap();
        assert_eq!(waits.bmca, beo_mozart::ptp_master::BmcaWait::Zero);
        assert_eq!(waits.outbound, WaitVariants::default().outbound);
        assert_eq!(waits.name(), "outbound=event,bmca=zero");
    }

    #[test]
    fn wait_variants_bad_values_are_errors_that_name_the_variable() {
        // Session has no settle sleep, so `settle` is not a key here (beo-stream has it).
        for bad in [
            "settle=none",
            "",
            "bmca=sometimes",
            "outbound",
            "bmca=zero,bmca=event",
        ] {
            let err = wait_variants_from_env(Some(bad)).unwrap_err();
            assert!(
                err.starts_with("BEO_DEBUG_WAIT_VARIANT: "),
                "{bad:?}: {err}"
            );
        }
    }

    #[test]
    fn preroll_ms_is_frames_times_ten() {
        assert_eq!(preroll_ms_of(0.25), 250);
        assert_eq!(preroll_ms_of(0.0), 0);
        assert_eq!(preroll_ms_of(3.0), 3000);
        // Between two frames the library rounds (half away from zero) and the record
        // shows the rounded value.
        assert_eq!(preroll_ms_of(0.014), 10);
        assert_eq!(preroll_ms_of(0.015), 20);
    }

    /// Writes a sample record for `timing_summary.py` (run with `--ignored`; the path
    /// comes from `BEO_EXAMPLE_SAMPLE_OUT`).
    #[test]
    #[ignore = "writes the file named by BEO_EXAMPLE_SAMPLE_OUT"]
    fn write_sample_record() {
        let path = std::env::var("BEO_EXAMPLE_SAMPLE_OUT")
            .expect("set BEO_EXAMPLE_SAMPLE_OUT to the path of the sample record to write");
        let timeline = SessionTimeline::new();
        timeline.mark(TimingMark::MdnsAdvertised);
        timeline.mark(TimingMark::StartCalled);
        timeline.mark(TimingMark::FirstRtpPacket);
        let entries: Vec<(TimingMark, Duration)> = timeline
            .snapshot()
            .iter()
            .map(|e| (e.mark, e.offset))
            .collect();
        let record = timing_record(&meta(), &entries);
        std::fs::write(&path, serde_json::to_vec_pretty(&record).unwrap()).unwrap();
    }
}
