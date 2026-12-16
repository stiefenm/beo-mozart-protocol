//! Session orchestrator coordinating all protocol modules.
//!
//! `Session` drives the full Beolink Multiroom session lifecycle in the
//! order of `beo-stream` (the `beo-tools` binary), which completed sessions
//! against a Beosound Level between 2026-11-29 and 2026-12-01 (README, "Tested
//! devices"):
//!
//! 1. `AdvertiseMdns`: advertise the mDNS services
//!    (`mdns::advertise_services_with` with `SessionConfig::mdns_backend`,
//!    default `MdnsBackend::Auto`: avahi-daemon when it is reachable, mdns-sd
//!    otherwise)
//! 2. `InitClock`: bind the PTP sockets and establish the epoch by observing
//!    the current grandmaster from any sender, or use the caller-supplied
//!    epoch (`ptp_master::PtpSockets::bind` plus
//!    `ptp_master::observe_grandmaster_on`, falling back to
//!    `ptp_master::DEFAULT_EPOCH_NS`)
//! 3. `StartPtp`: run the PTP master clock (`ptp_master::run_ptp_master_on`)
//! 4. `StartSptp`: run the SPTP responder (`sptp::bind_sptp_socket` plus
//!    `sptp::run_sptp_responder_on`); the library starts it before XMPP
//!    (code-derived). Whether a speaker needs it running first is not shown: in
//!    a successful run on 2026-12-01 the Level sent its `session-request` 68 ms
//!    before its first SPTP Delay_Req (docs/session-flow.md, subsection "SPTP
//!    Responder")
//! 5. `StartXmpp`: run the XMPP session negotiation
//!    (`xmpp::start_xmpp_session`)
//! 6. `StartHeartbeat`: run the heartbeat (`heartbeat::run_heartbeat`)
//! 7. `StartRtp`: run the RTP audio sender (`rtp_bede::run_rtp_sender_with_lead_signed`
//!    with `SessionConfig::lead_ms` as the playout lead, default 0), fed by
//!    `with_preroll` so `SessionConfig::preroll_secs` of silence goes first
//!
//! `Session` mirrors the step order and APIs of `beo-stream`. Resolving the speaker's
//! JID over REST is left to the caller: pass it as
//! `SessionConfig::speaker_jid`.
//!
//! # Prepare, then start
//!
//! `Session::prepare` runs steps 0 to 5 (up to the speaker's `session-request`
//! and the heartbeat) and returns a `PreparedSession` with a `SessionEvents`
//! receiver. Nothing is sent as RTP while the session is only prepared, and the
//! library puts no timeout on it. `PreparedSession::start` runs step 6, the RTP
//! sender. A supervisor task owns the session from the end of `prepare()`: it
//! reports the end of the session as a final [`SessionEvent::Ended`] with an
//! [`EndReason`]. `Session::run` and `Session::run_with_source` are thin
//! wrappers over the two calls.
//!
//! All networking functions are behind the `tokio` feature.

mod events;
#[cfg(feature = "tokio")]
mod supervisor;

#[cfg(feature = "tokio")]
pub use events::SessionEvents;
pub use events::{EndReason, SessionEvent};

// ── Configuration ─────────────────────────────────────────────────────────

/// Configuration for a Beolink Multiroom session.
///
/// Pass to `Session::new` to create a session orchestrator (requires `tokio` feature).
///
/// # Construction
///
/// The struct is `#[non_exhaustive]`. Outside this crate, create it with
/// [`SessionConfig::new`] and then assign the public fields you want to change.
/// A struct literal, or `..` update syntax on the result of `new`, does not
/// compile there. This lets later versions add fields without a breaking release.
///
/// This does not compile outside the crate:
///
/// ```compile_fail
/// use beo_mozart::session::SessionConfig;
/// #[allow(deprecated)]
/// let config = SessionConfig {
///     speaker_ip: String::from("192.168.1.10"),
///     speaker_name: String::from("BeoBridge"),
///     speaker_jid: String::from("6476.0000001.12345678@products.bang-olufsen.com"),
///     epoch_ns: None,
///     preroll_secs: 3.0,
///     render_delay_ms: 0,
///     lead_ms: 0,
///     mdns_backend: beo_mozart::mdns::MdnsBackend::Auto,
///     timeline: None,
/// };
/// # let _ = config;
/// ```
///
/// # Example
///
/// ```rust
/// use beo_mozart::session::SessionConfig;
/// let config = SessionConfig::new("192.168.1.10", "BeoBridge", "6476.0000001.12345678@products.bang-olufsen.com");
/// assert_eq!(config.speaker_ip, "192.168.1.10");
/// assert_eq!(config.speaker_name, "BeoBridge");
/// assert!((config.preroll_secs - 3.0).abs() < f64::EPSILON);
/// ```
#[non_exhaustive]
pub struct SessionConfig {
    /// IP address of the target speaker.
    pub speaker_ip: String,
    /// Human-readable name for this library instance (used in mDNS and XMPP).
    pub speaker_name: String,
    /// Speaker's JID (resolve via REST: `GET http://{ip}/api/v1/beolink/self` → `jid` field).
    ///
    /// Required for the XMPP ConnectRequest. Example:
    /// `"6476.0000001.12345678@products.bang-olufsen.com"`
    pub speaker_jid: String,
    /// PTP epoch in nanoseconds.
    ///
    /// `None` means: observe the current PTP grandmaster from any sender on the
    /// network and adopt its epoch, or use `DEFAULT_EPOCH_NS` when no
    /// grandmaster is seen within 5 s.
    pub epoch_ns: Option<u64>,
    /// Silence preroll duration in seconds before audio content starts.
    ///
    /// Default: 3.0 s (code), the same value as `beo-stream --preroll-ms`
    /// (3000). [`Session::run_with_source`] and `PreparedSession::start` send
    /// this much dual-mono silence before the caller's audio, in whole 10 ms
    /// frames ([`preroll_frames`]). The native leader in the reference capture
    /// sends no preroll. Without one, the first 1 to 1.5 s of the first stream
    /// after an idle gap was chopped on a Beosound Level on 2026-11-30.
    ///
    /// Documented minimum (live test, 2026-12-15, one Beosound Emerge 2738 and
    /// one Beosound Level 6476, firmware 6.5.0.26, speaker on and idle,
    /// microphone recordings of a 4000 Hz tone): the smallest preroll at which
    /// every run started cleanly was
    ///
    /// - 2.0 s for a start right after the session is set up (Emerge 2.0 s,
    ///   Level 1.5 s), and
    /// - 0.37 s for a prepared session started 30 s after `prepare()` returned
    ///   (Emerge 0.37 s, Level 0).
    ///
    /// Each of the four values had 8 clean runs of 8. The default is the next
    /// value above 2.0 s in the list of values (0, 0.25, 0.5, 1, 2, 3 s), and
    /// it is used for both kinds of start. Set this field to go lower, for
    /// example `config.preroll_secs = 2.0;`.
    ///
    /// What "cleanly" means here: from 5 s to 15 s after the tone became
    /// audible the recorded level had no drop, the RTP that was sent had no gap,
    /// and the run completed. A level drop in the first 5 s of the tone does
    /// not count against a run under this rule. The rule was chosen as the one
    /// that counts after the runs had been made, so these are not values of a
    /// rule fixed in advance, and they hold for one unit per model, one
    /// firmware and one room.
    /// The rule in full, the rule that was fixed in advance and the limits are
    /// in docs/sptp-clock.md, "Convergence Behavior".
    ///
    /// ```rust
    /// use beo_mozart::session::SessionConfig;
    /// let mut config = SessionConfig::new("192.168.1.10", "BeoBridge", "6476.0000001.12345678@products.bang-olufsen.com");
    /// assert!((config.preroll_secs - 3.0).abs() < f64::EPSILON);
    /// // The documented minimum for a start right after the session is set up.
    /// config.preroll_secs = 2.0;
    /// assert_eq!(beo_mozart::session::preroll_frames(config.preroll_secs), 200);
    /// ```
    pub preroll_secs: f64,
    /// Render delay in milliseconds for the BEDE PTP timestamp (deprecated).
    ///
    /// Default: 0. [`Session::run_with_source`] does not read this field: it
    /// uses the render delay of the XMPP session result, which is always 0
    /// (README, "Prerequisites and Caveats"). `Session` sends with
    /// [`SessionConfig::lead_ms`] (default 0) through
    /// `rtp_bede::run_rtp_sender_with_lead_signed`; set that field to shift playout.
    /// The native leader in the reference capture adds no render delay to the
    /// BEDE stamp (docs/rtp-bede.md, Render Delay Compensation).
    #[deprecated(
        note = "never read by Session; the native leader adds no render delay to the BEDE stamp; shift playout with a lead instead (SessionConfig::lead_ms, or rtp_bede::run_rtp_sender_with_lead, beo-stream --lead-ms)"
    )]
    pub render_delay_ms: u32,
    /// Playout lead in milliseconds, [`crate::rtp_bede::MIN_LEAD_MS`] to
    /// [`crate::rtp_bede::MAX_LEAD_MS`] (-1000 to 1000). Default: 0 (no lead).
    ///
    /// `Session::run_with_source` passes it to
    /// `rtp_bede::run_rtp_sender_with_lead_signed`, which seeds the send counter at
    /// the clock plus the lead ([`crate::rtp_bede::initial_ptp_counter_ns_signed`]).
    /// A positive value stamps every packet (RTP timestamp and BEDE ID=1 stamp) that
    /// many ms after its send time, and a negative value stamps it that many ms
    /// before, saturating at 0, while the 10 ms send loop keeps pace (code-derived).
    /// A negative lead is meant for a sync group in which the speaker plays later
    /// than the other players.
    ///
    /// Same knob and same range as `beo-stream --lead-ms` / `BEO_LEAD_MS`. A value
    /// outside the range makes `run_with_source` return an error before anything
    /// is advertised, bound or sent; it is never clamped.
    ///
    /// The speaker plays at stamp + L; L is the speaker's own value and was not
    /// measured directly (at least about 250 ms if every late packet of the
    /// reference session was played; docs/rtp-bede.md, Render Delay Compensation).
    /// A negative lead larger in magnitude than L makes packets arrive after their
    /// play time, with dropouts or silence as the expected result; that case is
    /// untested.
    ///
    /// Measured for a negative lead (live test, 2026-12-15, one Beosound Level
    /// 6476, firmware 6.5.0.26, a prepared session started 30 s after `prepare()`
    /// returned, 0.5 s preroll, microphone recordings of a 4000 Hz tone, 3 runs
    /// per value and 1 control run with lead 0): a lead of -250 moved the audible
    /// start 261.5 ms earlier and a lead of -500 moved it 505.1 ms earlier
    /// (medians against the control), so the sound moved by the lead's magnitude
    /// within about 13 ms, and the recorded tone had no level drop in any of the
    /// six runs apart from the test tone's own marker gaps. The time from the send of a frame to its sound at the microphone
    /// was 954.5 ms at lead 0, 698.3 ms at -250 and 445.0 ms at -500 (medians).
    /// Not measured: the Beosound Emerge (one run at -250, whose recording was too
    /// weak to judge), a start right after the session is set up, and a lead
    /// beyond -500. The default stays 0.
    ///
    /// Whether the audible output moves by a positive `lead_ms`, and whether a lead
    /// reduces stutter, has not been measured: six alternating 0 / 250 ms runs on a
    /// Beosound Level on 2026-11-30 showed no clear effect on onset stutter.
    ///
    /// ```rust
    /// use beo_mozart::session::SessionConfig;
    /// let mut config = SessionConfig::new("192.168.1.10", "BeoBridge", "6476.0000001.12345678@products.bang-olufsen.com");
    /// // Stamp every packet 120 ms after its send time.
    /// config.lead_ms = 120;
    /// // Or 120 ms before it (-250 and -500 were measured on one Level, see above).
    /// config.lead_ms = -120;
    /// assert!(config.lead_ms >= beo_mozart::rtp_bede::MIN_LEAD_MS);
    /// ```
    pub lead_ms: i32,
    /// The mDNS backend `Session::run_with_source` advertises with. Default:
    /// [`MdnsBackend::Auto`](crate::mdns::MdnsBackend::Auto).
    ///
    /// `Auto` uses `avahi-publish-service` when it is on `PATH` and
    /// avahi-daemon's socket accepts a connection, and the in-process mdns-sd
    /// responder otherwise or when the publishers exit right after their start
    /// (see [`crate::mdns::MdnsBackend`]).
    /// [`MdnsBackend::MdnsSd`](crate::mdns::MdnsBackend::MdnsSd) gives the
    /// behaviour of version 0.2.0 and earlier, whose `Session` always
    /// advertised through mdns-sd.
    /// [`MdnsBackend::Avahi`](crate::mdns::MdnsBackend::Avahi) makes
    /// `run_with_source` return an error instead of falling back.
    ///
    /// ```rust
    /// use beo_mozart::mdns::MdnsBackend;
    /// use beo_mozart::session::SessionConfig;
    /// let mut config = SessionConfig::new("192.168.1.10", "BeoBridge", "6476.0000001.12345678@products.bang-olufsen.com");
    /// assert_eq!(config.mdns_backend, MdnsBackend::Auto);
    /// // Advertise through mdns-sd, as version 0.2.0 did.
    /// config.mdns_backend = MdnsBackend::MdnsSd;
    /// ```
    pub mdns_backend: crate::mdns::MdnsBackend,
    /// Optional timing marks of the session start. Default: `None` (no timing).
    ///
    /// Create the [`SessionTimeline`](crate::timing::SessionTimeline) at the moment
    /// that counts as the start (for example when the user presses Play), clone the
    /// `Arc` into this field, and read the timeline after the run. With `Some`,
    /// `Session::run_with_source` sets `mdns_advertised`, `grandmaster_observed`,
    /// `bmca_sleep_done` (right after the PTP master was spawned; a session start
    /// does not wait there), `sptp_responder_started`, the five
    /// XMPP marks (`xmpp_listener_ready`, `speaker_inbound_connected`,
    /// `xmpp_outbound_delay_done`, `connect_request_sent`,
    /// `session_request_received`), `first_sptp_delay_req`, `first_rtp_packet` and
    /// `preroll_end`. The caller may set `speaker_jid_resolved` and
    /// `rest_playback_started` itself; `Session` never sets them. With `None`, a
    /// session behaves exactly as without this field.
    ///
    /// ```rust
    /// use std::sync::Arc;
    /// use beo_mozart::session::SessionConfig;
    /// use beo_mozart::timing::SessionTimeline;
    /// let timeline = Arc::new(SessionTimeline::new());
    /// let mut config = SessionConfig::new("192.168.1.10", "BeoBridge", "6476.0000001.12345678@products.bang-olufsen.com");
    /// config.timeline = Some(Arc::clone(&timeline));
    /// assert!(timeline.snapshot().is_empty());
    /// ```
    pub timeline: Option<std::sync::Arc<crate::timing::SessionTimeline>>,
    /// Watch the speaker's playback state from `prepare()` on. Default: `false`.
    ///
    /// With `true` the session starts the playback watcher as the first thing
    /// `prepare()` does and keeps it until the session has ended. The watcher
    /// reads the speaker's notification WebSocket (port 9339) and falls back to
    /// polling `GET /api/v1/playback/state` every 500 ms while the WebSocket
    /// is down. It adds the events [`SessionEvent::PausedBySpeaker`] and
    /// [`SessionEvent::ResumedBySpeaker`], and it lets the session name the end
    /// reasons [`EndReason::Standby`] and [`EndReason::SourceSwitch`]. Without
    /// it the library reports no pause or resume at all: in live runs on a
    /// Beosound Level 6476 (firmware 6.5.0.26, 2026-12-10) a pause did not come
    /// with an XMPP stanza on a session that does not send
    /// `_notification-subscribe`, which this library does not. Every Disconnect
    /// from the speaker then ends the session with
    /// [`EndReason::SpeakerDisconnect`].
    ///
    /// The feature is opt-in twice: it needs the crate feature `watcher` at
    /// build time and this switch at run time. With the switch set and the
    /// feature missing, `prepare()` returns [`crate::BeoMozartError::Io`] of
    /// kind `InvalidInput` before anything is advertised or bound. It does the
    /// same when `speaker_ip` is not an IP address, which the watcher needs.
    /// The watcher never makes `prepare()` fail otherwise: when the WebSocket
    /// cannot connect, the REST polling still delivers the events.
    ///
    /// Latency: an event arrives with the speaker's WebSocket notification plus
    /// the library's processing, or, while only the REST fallback is up, after up
    /// to 500 ms of polling plus the HTTP time. The events and reasons it adds
    /// are advisory: the WebSocket and the REST API are plain, unauthenticated
    /// protocols on the local network, so any host on it can forge them. A
    /// pause never ends the session.
    ///
    /// ```rust
    /// use beo_mozart::session::SessionConfig;
    /// let mut config = SessionConfig::new("192.168.1.10", "BeoBridge", "6476.0000001.12345678@products.bang-olufsen.com");
    /// assert!(!config.watch_playback);
    /// // Needs the `watcher` feature, otherwise prepare() returns InvalidInput.
    /// config.watch_playback = true;
    /// ```
    pub watch_playback: bool,
}

impl SessionConfig {
    /// Create a new `SessionConfig` with sensible defaults.
    ///
    /// - `epoch_ns`: `None` (observe the current grandmaster)
    /// - `preroll_secs`: 3.0 (3 seconds silence preroll, the same default as
    ///   `beo-stream --preroll-ms`; the documented minimum is in the field's
    ///   description)
    /// - `render_delay_ms`: 0 (deprecated)
    /// - `lead_ms`: 0 (no playout lead)
    /// - `mdns_backend`: `MdnsBackend::Auto` (avahi-daemon when reachable,
    ///   mdns-sd otherwise)
    /// - `timeline`: `None` (no timing marks)
    /// - `watch_playback`: `false` (no playback watcher)
    ///
    /// The `speaker_jid` must be resolved by the caller beforehand via REST:
    /// `GET http://{speaker_ip}/api/v1/beolink/self` → JSON `jid` field.
    ///
    /// # Example
    ///
    /// ```rust
    /// use beo_mozart::session::SessionConfig;
    /// let config = SessionConfig::new("192.168.1.10", "TestSpeaker", "6476.0000001.12345678@products.bang-olufsen.com");
    /// assert_eq!(config.speaker_ip, "192.168.1.10");
    /// assert_eq!(config.speaker_name, "TestSpeaker");
    /// assert_eq!(config.speaker_jid, "6476.0000001.12345678@products.bang-olufsen.com");
    /// assert!(config.epoch_ns.is_none());
    /// assert!((config.preroll_secs - 3.0).abs() < f64::EPSILON);
    /// #[allow(deprecated)]
    /// assert_eq!(config.render_delay_ms, 0);
    /// assert_eq!(config.lead_ms, 0);
    /// assert!(config.timeline.is_none());
    /// ```
    pub fn new(
        speaker_ip: impl Into<String>,
        speaker_name: impl Into<String>,
        speaker_jid: impl Into<String>,
    ) -> Self {
        #[allow(deprecated)]
        Self {
            speaker_ip: speaker_ip.into(),
            speaker_name: speaker_name.into(),
            speaker_jid: speaker_jid.into(),
            epoch_ns: None,
            preroll_secs: 3.0,
            render_delay_ms: 0,
            lead_ms: 0,
            mdns_backend: crate::mdns::MdnsBackend::Auto,
            timeline: None,
            watch_playback: false,
        }
    }

    /// The address the playback watcher connects to: `None` when
    /// `watch_playback` is off, an `InvalidInput` error when it is on and cannot
    /// be served (no `watcher` feature, or `speaker_ip` is not an IP address).
    #[cfg_attr(not(feature = "tokio"), allow(dead_code))]
    fn checked_watch_ip(&self) -> Result<Option<std::net::IpAddr>, crate::BeoMozartError> {
        if !self.watch_playback {
            return Ok(None);
        }
        #[cfg(not(feature = "watcher"))]
        {
            Err(invalid_input(
                "SessionConfig::watch_playback needs the `watcher` feature of beo-mozart, \
                 which this build does not have",
            ))
        }
        #[cfg(feature = "watcher")]
        {
            self.speaker_ip.parse().map(Some).map_err(|_| {
                invalid_input(format!(
                    "SessionConfig::watch_playback needs speaker_ip to be an IP address, got {:?}",
                    self.speaker_ip
                ))
            })
        }
    }

    /// `lead_ms` if it lies within [`crate::rtp_bede::MIN_LEAD_MS`] to
    /// [`crate::rtp_bede::MAX_LEAD_MS`], otherwise an `InvalidInput` error (never
    /// clamped; same rule as `beo-stream --lead-ms`).
    #[cfg_attr(not(feature = "tokio"), allow(dead_code))]
    fn checked_lead_ms(&self) -> Result<i32, crate::BeoMozartError> {
        check_lead_ms(self.lead_ms)
    }
}

/// An `InvalidInput` I/O error with `message`.
#[cfg_attr(not(feature = "tokio"), allow(dead_code))]
fn invalid_input(message: impl Into<String>) -> crate::BeoMozartError {
    crate::BeoMozartError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        message.into(),
    ))
}

/// `lead_ms` if it lies within [`crate::rtp_bede::MIN_LEAD_MS`] to
/// [`crate::rtp_bede::MAX_LEAD_MS`], otherwise an `InvalidInput` error.
#[cfg_attr(not(feature = "tokio"), allow(dead_code))]
fn check_lead_ms(lead_ms: i32) -> Result<i32, crate::BeoMozartError> {
    use crate::rtp_bede::{MAX_LEAD_MS, MIN_LEAD_MS};
    if MIN_LEAD_MS <= lead_ms && i64::from(lead_ms) <= i64::from(MAX_LEAD_MS) {
        Ok(lead_ms)
    } else {
        Err(crate::BeoMozartError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("SessionConfig::lead_ms must be between {MIN_LEAD_MS} and {MAX_LEAD_MS} ms, got {lead_ms}"),
        )))
    }
}

// ── Step enumeration ──────────────────────────────────────────────────────

/// Protocol step sequence for a Beolink Multiroom session.
///
/// Variants are ordered as the steps run (the `beo-stream` order): each step
/// completes before the next begins in `Session`. The
/// `#[repr(u8)]` ensures that `AdvertiseMdns < InitClock < ... < StartRtp`
/// holds under integer comparison.
///
/// # Ordering
///
/// ```rust
/// use beo_mozart::session::SessionStep;
/// assert!(SessionStep::InitClock < SessionStep::StartPtp);
/// assert!(SessionStep::StartPtp < SessionStep::StartSptp);
/// assert!(SessionStep::StartSptp < SessionStep::StartRtp);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum SessionStep {
    /// Step 0: Advertise `_beocore._tcp` and `_bangolufsen._tcp` via mDNS.
    AdvertiseMdns = 0,
    /// Step 1: Bind the PTP sockets and establish the clock epoch (observe the
    /// current grandmaster, or use the caller-supplied epoch).
    InitClock = 1,
    /// Step 2: Start the PTP master advertising Sync/Announce packets.
    StartPtp = 2,
    /// Step 3: Start the SPTP Delay_Req responder on port 3195.
    StartSptp = 3,
    /// Step 4: Run the XMPP bidirectional handshake.
    StartXmpp = 4,
    /// Step 5: Start the TCP heartbeat (port 1234) to the speaker.
    StartHeartbeat = 5,
    /// Step 6: Run the RTP/BEDE audio sender loop.
    StartRtp = 6,
}

// ── Preroll helpers ───────────────────────────────────────────────────────

/// Number of 10 ms frames in `preroll_secs` seconds of preroll.
///
/// Rounds half away from zero. A negative or non-finite duration gives 0.
///
/// ```rust
/// use beo_mozart::session::preroll_frames;
/// assert_eq!(preroll_frames(3.0), 300);
/// assert_eq!(preroll_frames(0.0), 0);
/// assert_eq!(preroll_frames(-1.0), 0);
/// assert_eq!(preroll_frames(f64::NAN), 0);
/// ```
pub fn preroll_frames(preroll_secs: f64) -> usize {
    if !preroll_secs.is_finite() || preroll_secs <= 0.0 {
        return 0;
    }
    // `f64::round` rounds half away from zero; the cast saturates.
    (preroll_secs * 100.0).round() as usize
}

/// Wrap `source` so that `frames` frames of dual-mono silence come first.
///
/// Each silence frame is 312 bytes: two copies of
/// [`SILENCE_FRAME`](crate::rtp_bede::SILENCE_FRAME). Once the preroll is
/// used up every call delegates to `source`, and its empty `Vec` (end of
/// stream) is passed through unchanged.
///
/// ```rust
/// use beo_mozart::session::with_preroll;
/// let mut source = with_preroll(1, || Vec::new());
/// assert_eq!(source().len(), 312); // preroll silence
/// assert!(source().is_empty());    // then the source's end of stream
/// ```
pub fn with_preroll<F>(frames: usize, source: F) -> impl FnMut() -> Vec<u8>
where
    F: FnMut() -> Vec<u8>,
{
    with_preroll_timed(frames, None, source)
}

/// [`with_preroll`] that marks the RTP milestones of a timeline.
///
/// Marks `first_rtp_packet` on the first call (the sender asks for its first
/// frame) and `preroll_end` on the first call that delegates to `source`, which
/// is the first call when `frames` is 0. Both marks are set before `source` runs.
/// With `None` the output is identical to [`with_preroll`].
pub(crate) fn with_preroll_timed<F>(
    frames: usize,
    timeline: Option<std::sync::Arc<crate::timing::SessionTimeline>>,
    source: F,
) -> impl FnMut() -> Vec<u8>
where
    F: FnMut() -> Vec<u8>,
{
    with_preroll_hooked(frames, timeline, None, source)
}

/// [`with_preroll_timed`] with a hook for the first frame.
///
/// `on_first_frame` runs once, on the first call and right after the
/// `first_rtp_packet` mark, before the frame is produced. `Session` uses it to
/// emit [`SessionEvent::Started`] at the same instant as that mark.
pub(crate) fn with_preroll_hooked<F>(
    frames: usize,
    timeline: Option<std::sync::Arc<crate::timing::SessionTimeline>>,
    mut on_first_frame: Option<Box<dyn FnOnce() + Send>>,
    mut source: F,
) -> impl FnMut() -> Vec<u8>
where
    F: FnMut() -> Vec<u8>,
{
    use crate::timing::TimingMark;
    let mut remaining = frames;
    move || {
        if let Some(t) = &timeline {
            t.mark(TimingMark::FirstRtpPacket);
        }
        if let Some(hook) = on_first_frame.take() {
            hook();
        }
        if remaining > 0 {
            remaining -= 1;
            let mut stereo = Vec::with_capacity(2 * crate::rtp_bede::SILENCE_FRAME.len());
            stereo.extend_from_slice(&crate::rtp_bede::SILENCE_FRAME);
            stereo.extend_from_slice(&crate::rtp_bede::SILENCE_FRAME);
            stereo
        } else {
            if let Some(t) = &timeline {
                t.mark(TimingMark::PrerollEnd);
            }
            source()
        }
    }
}

// ── Session orchestrator (tokio feature) ─────────────────────────────────

/// Aborts the background tasks of a session when the run ends or is dropped.
#[cfg(feature = "tokio")]
struct AbortOnDrop(Vec<tokio::task::AbortHandle>);

#[cfg(feature = "tokio")]
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort();
        }
    }
}

/// Error for a clock task (PTP master, SPTP responder) that returned or panicked.
///
/// Both loops run until aborted, so any return means the clock source is gone.
#[cfg(feature = "tokio")]
fn clock_task_exit(
    name: &str,
    joined: Result<Result<(), crate::BeoMozartError>, tokio::task::JoinError>,
) -> crate::BeoMozartError {
    match joined {
        Ok(Ok(())) => crate::BeoMozartError::Io(std::io::Error::other(format!(
            "{name} stopped unexpectedly"
        ))),
        Ok(Err(e)) => e,
        Err(e) => {
            crate::BeoMozartError::Io(std::io::Error::other(format!("{name} task failed: {e}")))
        }
    }
}

/// The RTP parameters `PreparedSession::start` needs, copied out of the
/// `SessionConfig` and the XMPP session result so the prepared session does not
/// borrow the `Session`.
#[cfg(feature = "tokio")]
struct RtpParams {
    target: std::net::SocketAddr,
    clock: std::sync::Arc<crate::clock::BridgeClock>,
    render_delay_ms: u32,
    lead_ms: i32,
    preroll_secs: f64,
    timeline: Option<std::sync::Arc<crate::timing::SessionTimeline>>,
}

/// Step 6 of a session: send `rtp.preroll_secs` of silence, then `payload_source`,
/// with `rtp.lead_ms` as the playout lead.
///
/// Returns `InvalidInput` before sending anything when the lead is out of range.
/// With a lead of 0 the output is byte-identical to `rtp_bede::run_rtp_sender`:
/// that is `run_rtp_sender_with_lead` with a lead of 0, and it runs the same core
/// as `run_rtp_sender_with_lead_signed`. `on_first_frame` runs once when the
/// sender asks for its first frame, at the instant `TimingMark::FirstRtpPacket`
/// is marked.
#[cfg(feature = "tokio")]
async fn stream_rtp<F: FnMut() -> Vec<u8>>(
    rtp: &RtpParams,
    socket: &tokio::net::UdpSocket,
    on_first_frame: Option<Box<dyn FnOnce() + Send>>,
    payload_source: F,
) -> Result<(), crate::BeoMozartError> {
    let lead_ms = check_lead_ms(rtp.lead_ms)?;
    // Silence preroll: `preroll_secs` of dual-mono silence (10 ms frames)
    // before the caller's audio.
    let preroll = preroll_frames(rtp.preroll_secs);
    tracing::info!(
        step = ?SessionStep::StartRtp,
        preroll_frames = preroll,
        lead_ms,
        "Session: sending silence preroll"
    );
    crate::rtp_bede::run_rtp_sender_with_lead_signed(
        socket,
        rtp.target,
        rtp.clock.clone(),
        rtp.render_delay_ms,
        lead_ms,
        crate::rtp_bede::SSRC,
        with_preroll_hooked(
            preroll,
            rtp.timeline.clone(),
            on_first_frame,
            payload_source,
        ),
    )
    .await
}

/// Capacity of the channel the watcher reports pause and resume on.
#[cfg(feature = "watcher")]
const WATCH_EVENT_CAPACITY: usize = 16;

/// Start the playback watcher for `ip`, when there is one to start.
#[cfg(feature = "watcher")]
fn start_watcher(ip: Option<std::net::IpAddr>) -> Option<supervisor::WatchInput> {
    use crate::watcher::{spawn_watcher, WatchTarget};

    let ip = ip?;
    let (event_tx, event_rx) = tokio::sync::mpsc::channel(WATCH_EVENT_CAPACITY);
    let target = WatchTarget::for_speaker(ip);
    let handle = spawn_watcher(target, event_tx);
    Some(supervisor::WatchInput {
        facts: handle.facts(),
        guard: Some(handle),
        events: event_rx,
        rest: target.rest,
    })
}

/// Without the `watcher` feature `checked_watch_ip` never yields an address.
#[cfg(all(feature = "tokio", not(feature = "watcher")))]
fn start_watcher(_ip: Option<std::net::IpAddr>) -> Option<supervisor::WatchInput> {
    None
}

/// Keys and values [`WaitVariants::parse`] accepts, for its error texts.
#[cfg(feature = "tokio")]
const WAIT_VARIANTS_ACCEPTED: &str = "outbound=event|immediate|fixed, bmca=event|zero|fixed";

/// The wait variants of a session start, for the A/B runs of the session start.
///
/// Test and tool plumbing, not API: a [`Session`] gets it through
/// [`Session::with_wait_variants`], never through [`SessionConfig`], and the
/// library reads no environment variable for it. The example and `beo-stream`
/// fill it from their own test-only environment switch and print its
/// [`name`](WaitVariants::name) with their results. [`WaitVariants::default`]
/// is what a session runs without that switch: the XMPP outbound wait ends on
/// the speaker's handshake (at most [`crate::xmpp::OUTBOUND_WAIT_CAP`]) and there
/// is no wait after the PTP master was spawned; its documentation names the live
/// tests behind both choices.
///
/// The text form is a comma-separated list of `key=value` pairs; a key that is
/// left out keeps its default. Keys: `outbound` with the values `event` (the
/// default; ends on the speaker's handshake, at most [`crate::xmpp::OUTBOUND_WAIT_CAP`]),
/// `immediate` (no wait) and `fixed` (sleep [`crate::xmpp::OUTBOUND_WAIT_CAP`], the
/// behaviour before the event wait); `bmca` with the values `zero` (the default;
/// no wait), `event` (ends on the target speaker's first PTP Delay_Req, at most
/// [`crate::ptp_master::BMCA_WAIT_CAP`]) and `fixed` (sleep
/// [`crate::ptp_master::BMCA_WAIT_CAP`], the behaviour before the A/B runs).
#[doc(hidden)]
#[cfg(feature = "tokio")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitVariants {
    /// How long the XMPP start waits before it connects outbound.
    pub outbound: crate::xmpp::OutboundWait,
    /// How long the start waits after it spawned the PTP master.
    pub bmca: crate::ptp_master::BmcaWait,
}

#[cfg(feature = "tokio")]
impl Default for WaitVariants {
    /// The waits of a session start when no variant is chosen: `outbound=event`,
    /// `bmca=zero`.
    ///
    /// Both values come from live A/B runs against a Beosound Emerge (2738) and a
    /// Beosound Level (6476), firmware 6.5.0.26 (docs/session-flow.md, section 18).
    /// Other models and firmware versions were not tested.
    ///
    /// - `outbound`: the wait before our outbound XMPP connection ends on the
    ///   speaker's handshake and is capped at [`crate::xmpp::OUTBOUND_WAIT_CAP`],
    ///   the fixed 5 s it replaces. A/B of 2026-12-14: in its 10 completed runs
    ///   (5 per speaker) the wait ended on the handshake every time and the
    ///   session-request came after 4.2 s (Emerge) and 4.1 s (Level) in the
    ///   medians, against 7.7 s and 7.6 s with the fixed wait. One further run
    ///   with it on the Level got no session-request, and so did one run with the
    ///   fixed wait: in both the speaker opened no stream addressed to our JID.
    ///   Those two runs were set aside after the results were known; counted, no
    ///   variant qualified and the fixed wait would have stayed. Connecting with
    ///   no wait at all got no session-request in 8 of 8 runs.
    /// - `bmca`: no wait after the PTP master was spawned (it was a fixed 2 s).
    ///   A/B of 2026-12-15, 3 cold starts per variant per speaker with a 3 s
    ///   preroll, recorded with a microphone: in none of the 18 runs, the 6 without the wait included,
    ///   was the tone 10 dB down (20 ms window) or 6 dB down (0.5 s median)
    ///   between 0.8 s and 15 s after the audible start, and without the wait the
    ///   session-request came about 3 s earlier (medians 1.1 s against 4.1 s and
    ///   4.0 s). The wait that ends on the target speaker's first PTP Delay_Req
    ///   ran to its 2 s cap in all its runs. An earlier series of the same day
    ///   had four starts on the Emerge that were judged unclean, in all three
    ///   variants including the fixed wait; their cause is not established, and
    ///   the rule that judges a clean start was changed after that series.
    fn default() -> Self {
        Self {
            outbound: crate::xmpp::OutboundWait::UntilHandshake {
                cap: crate::xmpp::OUTBOUND_WAIT_CAP,
            },
            bmca: crate::ptp_master::BmcaWait::Zero,
        }
    }
}

#[cfg(feature = "tokio")]
impl WaitVariants {
    /// Parse the text form (see [`WaitVariants`]).
    ///
    /// ASCII whitespace around the whole value and around each pair is ignored.
    /// An empty value, an unknown key, an unknown value, a pair without `=` and a
    /// repeated key are errors; the error text lists every accepted key and value
    /// and quotes the offending input with `{:?}`. The text carries no variable
    /// name: the tool that reads its switch from the environment adds it.
    pub fn parse(s: &str) -> Result<Self, String> {
        let trimmed = s.trim_matches(|c: char| c.is_ascii_whitespace());
        if trimmed.is_empty() {
            return Err(format!(
                "empty wait variant; accepted: {WAIT_VARIANTS_ACCEPTED}"
            ));
        }
        let mut out = Self::default();
        let mut seen: Vec<&str> = Vec::new();
        for pair in trimmed.split(',') {
            let pair = pair.trim_matches(|c: char| c.is_ascii_whitespace());
            let Some((key, value)) = pair.split_once('=') else {
                return Err(format!(
                    "wait variant pair {pair:?} is not key=value; accepted: {WAIT_VARIANTS_ACCEPTED}"
                ));
            };
            if seen.contains(&key) {
                return Err(format!(
                    "wait variant key {key:?} is repeated; accepted: {WAIT_VARIANTS_ACCEPTED}"
                ));
            }
            seen.push(key);
            match key {
                "outbound" => {
                    out.outbound = match value {
                        "event" => crate::xmpp::OutboundWait::default(),
                        "immediate" => crate::xmpp::OutboundWait::Immediate,
                        "fixed" => crate::xmpp::OutboundWait::Fixed(crate::xmpp::OUTBOUND_WAIT_CAP),
                        _ => {
                            return Err(format!(
                                "wait variant value {value:?} for outbound is unknown; \
                                 accepted: {WAIT_VARIANTS_ACCEPTED}"
                            ))
                        }
                    };
                }
                "bmca" => {
                    out.bmca = match value {
                        "event" => crate::ptp_master::BmcaWait::default(),
                        "zero" => crate::ptp_master::BmcaWait::Zero,
                        "fixed" => {
                            crate::ptp_master::BmcaWait::Fixed(crate::ptp_master::BMCA_WAIT_CAP)
                        }
                        _ => {
                            return Err(format!(
                                "wait variant value {value:?} for bmca is unknown; \
                                 accepted: {WAIT_VARIANTS_ACCEPTED}"
                            ))
                        }
                    };
                }
                _ => {
                    return Err(format!(
                        "wait variant key {key:?} is unknown; accepted: {WAIT_VARIANTS_ACCEPTED}"
                    ))
                }
            }
        }
        Ok(out)
    }

    /// The text form of the variants, every key in a fixed order
    /// (`outbound=<value>,bmca=<value>`), for log lines and timing records.
    pub fn name(&self) -> String {
        let outbound = match self.outbound {
            crate::xmpp::OutboundWait::UntilHandshake { .. } => "event",
            crate::xmpp::OutboundWait::Immediate => "immediate",
            crate::xmpp::OutboundWait::Fixed(_) => "fixed",
        };
        let bmca = match self.bmca {
            crate::ptp_master::BmcaWait::UntilTargetDelayReq { .. } => "event",
            crate::ptp_master::BmcaWait::Zero => "zero",
            crate::ptp_master::BmcaWait::Fixed(_) => "fixed",
        };
        format!("outbound={outbound},bmca={bmca}")
    }
}

/// Session orchestrator that runs the Beolink Multiroom steps in order
/// (see [`SessionStep`]).
///
/// Create with [`Session::new`], then either call [`Session::prepare`] and
/// [`PreparedSession::start`] to control when the audio starts and to receive
/// events, or call [`Session::run_with_source`] to stream your own audio, or
/// [`Session::run`] to stream silence, in one call. `run` and
/// `run_with_source` are wrappers over `prepare` and `start`: they return when
/// the source signals end of stream or the speaker sends a Disconnect, and then
/// close the XMPP session with a Disconnect. Requires the `tokio` feature.
///
/// # Example
///
/// ```rust,no_run
/// # #[cfg(feature = "tokio")]
/// # async fn example() -> Result<(), beo_mozart::BeoMozartError> {
/// use beo_mozart::session::{Session, SessionConfig};
/// let config = SessionConfig::new("192.168.1.10", "beo-mozart", "6476.0000001.12345678@products.bang-olufsen.com");
/// let session = Session::new(config);
/// session.run().await?;
/// # Ok(())
/// # }
/// ```
///
/// Prepare first, start later, and read the events:
///
/// ```rust,no_run
/// # #[cfg(feature = "tokio")]
/// # async fn example() -> Result<(), beo_mozart::BeoMozartError> {
/// use beo_mozart::session::{Session, SessionConfig, SessionEvent};
/// let config = SessionConfig::new("192.168.1.10", "beo-mozart", "6476.0000001.12345678@products.bang-olufsen.com");
/// let session = Session::new(config);
/// let (prepared, mut events) = session.prepare().await?;
/// let handle = prepared.handle();
/// tokio::spawn(async move {
///     while let Some(event) = events.recv().await {
///         if let SessionEvent::Ended { reason } = event {
///             println!("session ended: {reason:?}");
///         }
///     }
/// });
/// // Later, when the audio is ready:
/// let reason = prepared.start(|| Vec::new()).await?;
/// # let _ = (handle, reason);
/// # Ok(())
/// # }
/// ```
#[cfg(feature = "tokio")]
pub struct Session {
    config: SessionConfig,
    waits: WaitVariants,
}

#[cfg(feature = "tokio")]
impl Session {
    /// Create a new session with the given configuration.
    pub fn new(config: SessionConfig) -> Self {
        Self {
            config,
            waits: WaitVariants::default(),
        }
    }

    /// Choose the wait variants of the session start.
    ///
    /// Test and tool plumbing, not API: the entry for the A/B runs of the
    /// session start. Without it the session uses [`WaitVariants::default`].
    #[doc(hidden)]
    pub fn with_wait_variants(mut self, waits: WaitVariants) -> Self {
        self.waits = waits;
        self
    }

    /// Run the session, streaming endless dual-mono silence.
    ///
    /// Equivalent to [`Session::run_with_source`] with a source that never
    /// ends, so it returns only when the speaker sends a Disconnect (after
    /// which the XMPP session is closed) or when a step fails. Dropping the
    /// future ends the session too: drop means stop, best effort. The
    /// supervisor task sends the Disconnect, which needs a running tokio
    /// runtime; when the runtime is shutting down the XMPP connections are
    /// shut down and the background tasks are aborted without one. This is a
    /// change from 0.2.x, where dropping the future never sent the Disconnect.
    pub async fn run(&self) -> Result<(), crate::BeoMozartError> {
        self.run_with_source(|| {
            // 312-byte dual-mono silence: two copies of the LC3plus HR silence frame.
            let mut stereo = Vec::with_capacity(312);
            stereo.extend_from_slice(&crate::rtp_bede::SILENCE_FRAME);
            stereo.extend_from_slice(&crate::rtp_bede::SILENCE_FRAME);
            stereo
        })
        .await
    }

    /// Run the complete Beolink Multiroom session protocol, streaming the
    /// frames produced by `payload_source`.
    ///
    /// A thin wrapper over [`Session::prepare`] and [`PreparedSession::start`]:
    /// it prepares, drops the event receiver, starts, and maps every non-error
    /// end to `Ok(())`. Use `prepare` and `start` directly to receive events,
    /// to stop the session from outside, or to start the audio later.
    ///
    /// Each call of `payload_source` returns one 312-byte dual-mono LC3plus
    /// frame (10 ms); an empty `Vec` ends the stream. `config.preroll_secs` of
    /// silence is sent before the first call. Each step is logged with
    /// [`tracing::info`]. The PTP master, SPTP responder and heartbeat tasks
    /// run in the background and are aborted when the session ends. The PTP
    /// master and SPTP responder end the session with their error if they fail
    /// (they tolerate transient I/O errors and give up only after a long run of
    /// consecutive failures); a heartbeat failure is logged and the session
    /// continues.
    ///
    /// # Step order
    ///
    /// See [`Session::prepare`] for steps 1 to 6 and [`PreparedSession::start`]
    /// for step 7 (`StartRtp`: `rtp_bede::run_rtp_sender_with_lead_signed` with
    /// `config.lead_ms` as the playout lead, `config.preroll_secs` of silence
    /// first).
    ///
    /// Before any step runs, the method returns [`crate::BeoMozartError::Io`] of
    /// kind `InvalidInput` when `config.lead_ms` lies outside
    /// [`crate::rtp_bede::MIN_LEAD_MS`] to [`crate::rtp_bede::MAX_LEAD_MS`].
    ///
    /// The method returns when the source ends or the speaker sends a
    /// Disconnect, after closing the XMPP session. When the source ended
    /// first, the close sends a Disconnect to the speaker; when the speaker
    /// already disconnected, none is sent.
    ///
    /// # Dropping the future
    ///
    /// Drop means stop, best effort: dropping the future ends the session and
    /// the supervisor task sends the Disconnect (unless the speaker already
    /// left). That needs a running tokio runtime; while the runtime is shutting
    /// down the XMPP connections are shut down and the background tasks are
    /// aborted without a Disconnect. In 0.2.x dropping the future never sent
    /// the Disconnect.
    ///
    /// # Signals
    ///
    /// The library installs no signal handler. To end a stream on SIGINT or
    /// SIGTERM, handle the signal in your program and make `payload_source`
    /// return an empty `Vec`: the method then closes the XMPP session (sending
    /// the Disconnect) and drops the mDNS advertisement before it returns,
    /// which withdraws it. A process that a signal ends without a handler runs
    /// no destructor and sends no Disconnect; on Linux the avahi publishers
    /// still get SIGTERM from the kernel and withdraw (see
    /// [`crate::mdns::MdnsAdvertisement`]), while the mdns-sd backend sends no
    /// goodbye.
    pub async fn run_with_source<F>(&self, payload_source: F) -> Result<(), crate::BeoMozartError>
    where
        F: FnMut() -> Vec<u8> + Send,
    {
        let (prepared, events) = self.prepare().await?;
        // The wrapper has no use for events; a closed receiver is not an error.
        drop(events);
        prepared.start(payload_source).await.map(|_| ())
    }

    /// Run steps 1 to 6 up to the speaker's `session-request` and the
    /// heartbeat, and return a [`PreparedSession`] with its event receiver.
    ///
    /// No RTP packet is sent until [`PreparedSession::start`] is called, and the
    /// library puts no timeout on the prepared session (it ends when the
    /// speaker leaves, the consumer stops it, or something fails, including
    /// the XMPP connections to a vanished speaker being dropped by the kernel
    /// after about 25 s and a 2 s debounce; see `XmppSession::connections_lost`). From the
    /// moment `prepare` returns, a supervisor task owns the session: it keeps
    /// the PTP master, SPTP responder, heartbeat and XMPP session running,
    /// reports the end as a [`SessionEvent::Ended`], and sends the Disconnect.
    /// The mDNS advertisement stays up for the life of the session.
    ///
    /// Each step is logged with [`tracing::info`].
    ///
    /// # Step order
    ///
    /// 1. `AdvertiseMdns`: advertise `_beocore._tcp` / `_bangolufsen._tcp`
    ///    with `config.mdns_backend` (`mdns::advertise_services_with`, run on
    ///    tokio's blocking pool because it blocks for up to about one second)
    /// 2. `InitClock`: bind the PTP sockets, then use `config.epoch_ns` or
    ///    observe the current grandmaster (5 s, falling back to
    ///    `DEFAULT_EPOCH_NS`)
    /// 3. `StartPtp`: spawn the PTP master. The next step follows at once (up
    ///    to 0.2.1 a fixed 2 s wait stood here)
    /// 4. `StartSptp`: spawn the SPTP Delay_Req responder
    /// 5. `StartXmpp`: bidirectional XMPP handshake, up to the speaker's
    ///    `session-request`. Our outbound connection waits for the speaker's own
    ///    handshake on its inbound connection, at most 5 s (up to 0.2.1 it
    ///    always waited 5 s)
    /// 6. `StartHeartbeat`: spawn the TCP heartbeat (port 1234)
    ///
    /// The waits of steps 3 and 5 follow live A/B runs of 2026-12-14 and
    /// 2026-12-15 against a Beosound Emerge (2738) and a Beosound Level (6476),
    /// firmware 6.5.0.26, with a 3 s preroll (docs/session-flow.md, section 18).
    /// Other models and firmware versions were not tested. A speaker whose
    /// handshake does not come is connected to after 5 s, as before.
    ///
    /// Before any step runs, the method returns [`crate::BeoMozartError::Io`] of
    /// kind `InvalidInput` when `config.lead_ms` lies outside
    /// [`crate::rtp_bede::MIN_LEAD_MS`] to [`crate::rtp_bede::MAX_LEAD_MS`], and
    /// when `config.watch_playback` is set but the crate was built without the
    /// `watcher` feature or `config.speaker_ip` is not an IP address.
    ///
    /// With `config.watch_playback` the playback watcher starts before step 0 and
    /// runs until the session has ended (see [`SessionConfig::watch_playback`]).
    ///
    /// # Events
    ///
    /// The receiver is a bounded tokio `mpsc` receiver (capacity 64). One slot
    /// is reserved for [`SessionEvent::Ended`], so a consumer that never reads
    /// cannot block the teardown; other events that do not fit are dropped
    /// with a warning. `Ended` is always the last event and the channel closes
    /// after it. Events are advisory: [`SessionEvent::PausedBySpeaker`] never
    /// ends the session, and it is reported only when `config.watch_playback`
    /// is set. Dropping the receiver does not end the session.
    ///
    /// # Dropping
    ///
    /// Drop means stop, best effort: dropping the [`PreparedSession`] ends the
    /// session. The Disconnect is sent by the
    /// supervisor task, which needs a running tokio runtime; while the runtime
    /// is shutting down, the XMPP connections are shut down and the background
    /// tasks aborted without one.
    ///
    /// One prepared or running session per host: the fixed ports (UDP 3319,
    /// 3320 and 3195, TCP 5222) fail with [`crate::BeoMozartError::Bind`] for a
    /// second one.
    pub async fn prepare(&self) -> Result<(PreparedSession, SessionEvents), crate::BeoMozartError> {
        use std::sync::Arc;
        use tracing::{info, warn};

        use crate::clock::BridgeClock;
        use crate::heartbeat;
        use crate::mdns;
        use crate::ptp_master;
        use crate::sptp;
        use crate::timing::TimingMark;
        use crate::xmpp;
        use crate::BeoMozartError;

        // No-op without a timeline, so a session without one is unchanged.
        let mark = |m: TimingMark| {
            if let Some(t) = &self.config.timeline {
                t.mark(m);
            }
        };

        // The playback watcher is opt-in twice. Asking for it without the
        // feature (or with an address it cannot watch) stops the run before
        // anything is advertised, bound or sent.
        let watch_ip = self.config.checked_watch_ip()?;

        // An out-of-range lead stops the run before anything is advertised,
        // bound or sent.
        self.config.checked_lead_ms()?;

        // The watcher starts first, so its facts hold the state from before
        // this session touched the speaker. Dropping it (an error return below)
        // stops it.
        let watch = start_watcher(watch_ip);

        // ── Step 0: AdvertiseMdns ─────────────────────────────────────────
        info!(step = ?SessionStep::AdvertiseMdns, "Session: advertising mDNS services");
        let our_jid = mdns::generate_jid();
        // Held until the supervisor drops it, last: dropping it withdraws the
        // advertisement (avahi publishers terminated, or the mdns-sd goodbyes).
        // On an error return of this function it is a local like the others,
        // declared first so it is dropped last. Once the supervisor owns it, it
        // is dropped explicitly after the XMPP session has sent the
        // Disconnect, so the speaker does not see this run's service vanish
        // before the session has ended. Without the withdrawal the speaker
        // keeps this run's JID cached and keeps connecting to it.
        //
        // The call blocks (avahi probe, publisher settle time), so it runs on
        // the blocking pool. The avahi publishers are owned by a thread of
        // their own, not by the pool thread.
        let mdns_backend = self.config.mdns_backend;
        let (advertise_jid, advertise_name) = (our_jid.clone(), self.config.speaker_name.clone());
        let mdns_advertisement = tokio::task::spawn_blocking(move || {
            mdns::advertise_services_with(&advertise_jid, &advertise_name, mdns_backend)
        })
        .await
        .map_err(|e| BeoMozartError::Mdns(format!("mDNS advertising task failed: {e}")))??;
        mark(TimingMark::MdnsAdvertised);
        info!(
            step = ?SessionStep::AdvertiseMdns,
            jid = %our_jid,
            backend = ?mdns_advertisement.backend(),
            "Session: mDNS services advertised"
        );

        // ── Step 1: InitClock ─────────────────────────────────────────────
        // Bind the PTP sockets first, whether or not an epoch is supplied:
        // StartPtp needs them either way, and a bind error must stop the run
        // here rather than masquerade as "no grandmaster observed".
        info!(step = ?SessionStep::InitClock, "Session: establishing PTP epoch");
        let ptp_sockets = ptp_master::PtpSockets::bind().await?;
        let epoch_ns = match self.config.epoch_ns {
            Some(ns) => {
                info!("Session: using caller-supplied epoch_ns = {}", ns);
                ns
            }
            None => {
                info!("Session: observing PTP grandmaster (timeout 5 s)");
                match ptp_master::observe_grandmaster_on(&ptp_sockets, 5).await? {
                    Some(gm) => {
                        let clock_id = gm
                            .clock_id
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<Vec<_>>()
                            .join(":");
                        info!(
                            source = %gm.source,
                            clock_id = %clock_id,
                            epoch_ns = gm.epoch_ns,
                            "Session: adopted grandmaster epoch"
                        );
                        gm.epoch_ns
                    }
                    None => {
                        info!(
                            epoch_ns = ptp_master::DEFAULT_EPOCH_NS,
                            "Session: no PTP grandmaster observed, using the default epoch"
                        );
                        ptp_master::DEFAULT_EPOCH_NS
                    }
                }
            }
        };
        mark(TimingMark::GrandmasterObserved);
        let clock = Arc::new(BridgeClock::new(epoch_ns));
        info!(step = ?SessionStep::InitClock, epoch_ns, "Session: clock initialised");

        // Background tasks (PTP master, SPTP responder, heartbeat) end with the session.
        let mut background = AbortOnDrop(Vec::new());

        // ── Step 2: StartPtp ─────────────────────────────────────────────
        info!(step = ?SessionStep::StartPtp, "Session: spawning PTP master");
        let speaker_ip_ptp = self.config.speaker_ip.clone();
        let clock_ptp = clock.clone();
        // The handle goes to the supervisor, so an unexpected exit of the clock task
        // ends the session with an error (the abort handle in `background` still
        // stops it when the session ends).
        let (delay_req_tx, delay_req_rx) = tokio::sync::watch::channel(false);
        // One set of counters for the master and the SPTP responder, reported by one
        // `clock liveness` info line every 10 minutes.
        let clock_stats = Arc::new(ptp_master::ClockStats::default());
        let ptp_hooks = ptp_master::PtpMasterHooks {
            target_delay_req: Some(delay_req_tx),
            timeline: self.config.timeline.clone(),
            stats: Some(Arc::clone(&clock_stats)),
        };
        let ptp_task = tokio::spawn(async move {
            ptp_master::run_ptp_master_hooked(ptp_sockets, speaker_ip_ptp, clock_ptp, ptp_hooks)
                .await
        });
        background.0.push(ptp_task.abort_handle());
        // No wait here unless an A/B variant asks for one: `self.waits.bmca` is
        // `BmcaWait::Zero` by default and `await_bmca` returns at once. A speaker
        // does not have to follow our clock before it sends its session-request:
        // in the live A/B of 2026-12-15 (Beosound Emerge 2738, Beosound Level
        // 6476, firmware 6.5.0.26) the session-request came about 1.1 s after the
        // start without the wait, while the target's first PTP Delay_Req came 2 s
        // (Emerge) and about 6 s (Level) after the grandmaster observation, and
        // the audio started cleanly in all 6 runs (preroll 3 s). See
        // `WaitVariants::default` and docs/session-flow.md, section 18.
        ptp_master::await_bmca(self.waits.bmca, delay_req_rx).await;
        mark(TimingMark::BmcaSleepDone);
        info!(step = ?SessionStep::StartPtp, "Session: PTP master running");

        // ── Step 3: StartSptp (the library starts it BEFORE XMPP) ──────────
        // Bind first so a conflict on UDP 3195 stops the run here.
        info!(step = ?SessionStep::StartSptp, "Session: spawning SPTP responder");
        let sptp_socket = sptp::bind_sptp_socket().await?;
        let clock_sptp = clock.clone();
        let sptp_timeline = self.config.timeline.clone();
        let sptp_stats = Some(Arc::clone(&clock_stats));
        let sptp_task = tokio::spawn(async move {
            sptp::run_sptp_responder_hooked(sptp_socket, clock_sptp, sptp_timeline, sptp_stats)
                .await
        });
        background.0.push(sptp_task.abort_handle());
        background.0.push(
            tokio::spawn(ptp_master::run_clock_summary(
                clock_stats,
                ptp_master::CLOCK_SUMMARY_PERIOD,
            ))
            .abort_handle(),
        );
        mark(TimingMark::SptpResponderStarted);
        info!(step = ?SessionStep::StartSptp, "Session: SPTP responder spawned");

        // ── Step 4: StartXmpp ─────────────────────────────────────────────
        // The outbound connection waits for the speaker's handshake on its inbound
        // connection, at most `xmpp::OUTBOUND_WAIT_CAP` (`self.waits.outbound`,
        // `OutboundWait::UntilHandshake` by default; see `WaitVariants::default`).
        info!(step = ?SessionStep::StartXmpp, "Session: starting XMPP session");
        let xmpp_session = xmpp::start_xmpp_session_waited(
            &self.config.speaker_ip,
            &our_jid,
            &self.config.speaker_jid,
            true,
            false,
            self.waits.outbound,
            self.config.timeline.clone(),
        )
        .await?;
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
        info!(
            step = ?SessionStep::StartXmpp,
            receiver = %xmpp_info.receiver_address,
            port = xmpp_info.receiver_port,
            render_delay_ms,
            codec = %xmpp_info.codec,
            "Session: XMPP session established"
        );

        // ── Step 5: StartHeartbeat ────────────────────────────────────────
        info!(step = ?SessionStep::StartHeartbeat, "Session: spawning heartbeat");
        let speaker_ip_hb = self.config.speaker_ip.clone();
        background.0.push(
            tokio::spawn(async move {
                if let Err(e) = heartbeat::run_heartbeat(&speaker_ip_hb).await {
                    warn!("Heartbeat exited: {}", e);
                }
            })
            .abort_handle(),
        );
        info!(step = ?SessionStep::StartHeartbeat, "Session: heartbeat spawned");

        // Build the target from the parsed IP and port (correct for IPv6 as well).
        let receiver_ip: std::net::IpAddr =
            xmpp_info
                .receiver_address
                .parse()
                .map_err(|e: std::net::AddrParseError| {
                    BeoMozartError::XmppSession(format!("invalid receiver address: {}", e))
                })?;
        let target = std::net::SocketAddr::new(receiver_ip, xmpp_info.receiver_port);

        let speaker_left = xmpp_session.speaker_left();
        let connections_lost = xmpp_session.connections_lost();
        info!("Session: prepared, no RTP is sent until start()");
        Ok(PreparedSession::assemble(
            RtpParams {
                target,
                clock,
                render_delay_ms,
                lead_ms: self.config.lead_ms,
                preroll_secs: self.config.preroll_secs,
                timeline: self.config.timeline.clone(),
            },
            supervisor::SupervisorParts {
                speaker_left,
                connections_lost,
                clock_tasks: vec![("PTP master", ptp_task), ("SPTP responder", sptp_task)],
                advisory_rx: None,
                watch,
                teardown: Box::new(xmpp_session),
                background,
                mdns: Some(mdns_advertisement),
            },
        ))
    }
}

/// A cloneable handle that ends a session from outside.
///
/// Get it from [`PreparedSession::handle`]. It works before `start()` (the
/// session is held), during `start()` and after the session ended, and from any
/// task.
///
/// ```rust,no_run
/// # #[cfg(feature = "tokio")]
/// # async fn example(prepared: beo_mozart::session::PreparedSession) {
/// let handle = prepared.handle();
/// // From another task, at any time:
/// handle.stop();
/// handle.stop(); // idempotent
/// # }
/// ```
#[cfg(feature = "tokio")]
#[derive(Clone, Debug)]
pub struct SessionHandle {
    stop: std::sync::Arc<tokio::sync::watch::Sender<bool>>,
}

#[cfg(feature = "tokio")]
impl SessionHandle {
    /// Request the end of the session.
    ///
    /// Returns immediately and is idempotent: any number of calls, from any
    /// number of clones, give one teardown. Completion is signalled by
    /// [`SessionEvent::Ended`] with [`EndReason::ConsumerStop`] on the event
    /// receiver. The teardown sends a Disconnect to the speaker unless the
    /// speaker already left. When a `start()` is running it returns
    /// `Ok(EndReason::ConsumerStop)`; a `start()` called afterwards sends no RTP
    /// and returns the same. When the session already ended, the call does
    /// nothing, and the original reason stays the reason.
    ///
    /// A simultaneous stop and Disconnect from the speaker give one `Ended`,
    /// and the stop wins the tie.
    pub fn stop(&self) {
        self.stop.send_replace(true);
    }
}

/// A prepared session: everything up to the speaker's `session-request` is
/// done, and nothing has been sent as RTP.
///
/// Created by [`Session::prepare`]. [`PreparedSession::start`] runs the RTP
/// sender. While the session is only prepared, no RTP packet is sent and the
/// library applies no timeout. Get a cloneable [`SessionHandle`] from
/// [`PreparedSession::handle`] to end the session from another task.
///
/// # Dropping
///
/// Drop means stop, best effort: dropping a `PreparedSession` that was never
/// started ends the session like [`SessionHandle::stop`], with
/// [`EndReason::ConsumerStop`]. The Disconnect is sent by the supervisor task,
/// which needs a running tokio runtime; while the runtime is shutting down,
/// the XMPP connections are shut down and the background tasks aborted without
/// one. To end a session cleanly, call [`SessionHandle::stop`] and wait for
/// the [`SessionEvent::Ended`] event.
#[cfg(feature = "tokio")]
pub struct PreparedSession {
    /// `None` once `start()` has taken it.
    parts: Option<StartParts>,
    handle: SessionHandle,
}

/// What `PreparedSession::start` needs.
#[cfg(feature = "tokio")]
struct StartParts {
    rtp: RtpParams,
    start_tx: tokio::sync::mpsc::UnboundedSender<supervisor::StartSignal>,
    link: supervisor::SupervisorLink,
}

#[cfg(feature = "tokio")]
impl Drop for PreparedSession {
    fn drop(&mut self) {
        // `start()` takes the parts; a PreparedSession that still holds them
        // was never started, so the session ends with it.
        if self.parts.is_some() {
            self.handle.stop();
        }
    }
}

#[cfg(feature = "tokio")]
impl std::fmt::Debug for PreparedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedSession").finish_non_exhaustive()
    }
}

#[cfg(feature = "tokio")]
impl PreparedSession {
    /// Build the channels, spawn the supervisor and return the consumer's side.
    ///
    /// Shared by `prepare()` and the unit tests, which inject the parts.
    fn assemble(rtp: RtpParams, parts: supervisor::SupervisorParts) -> (Self, SessionEvents) {
        use tokio::sync::{mpsc, watch};

        let (event_tx, event_rx) = mpsc::channel(supervisor::EVENT_CHANNEL_CAPACITY);
        let (stop_tx, stop_rx) = watch::channel(false);
        let (start_tx, start_rx) = mpsc::unbounded_channel();
        let link = supervisor::spawn(
            supervisor::SupervisorInputs {
                stop_rx,
                speaker_left: parts.speaker_left,
                connections_lost: parts.connections_lost,
                start_rx,
                clock_tasks: parts.clock_tasks,
                advisory_rx: parts.advisory_rx,
                watch: parts.watch,
                teardown: parts.teardown,
                background: parts.background,
                mdns: parts.mdns,
            },
            event_tx,
        );
        (
            Self {
                parts: Some(StartParts {
                    rtp,
                    start_tx,
                    link,
                }),
                handle: SessionHandle {
                    stop: std::sync::Arc::new(stop_tx),
                },
            },
            event_rx,
        )
    }

    /// A cloneable [`SessionHandle`] that ends this session from another task.
    pub fn handle(&self) -> SessionHandle {
        self.handle.clone()
    }

    /// Run step 6 (`StartRtp`): send `config.preroll_secs` of silence, then the
    /// frames of `payload_source`, until the session ends.
    ///
    /// With a timeline attached (`SessionConfig::timeline`), the first thing the
    /// call does is mark `TimingMark::StartCalled`, so a prepared start can be
    /// measured from the call to the first RTP frame. As with any `async fn`,
    /// that is when the future is first polled.
    ///
    /// Each call of `payload_source` returns one 312-byte dual-mono LC3plus
    /// frame (10 ms); an empty `Vec` ends the stream. The sender runs in the
    /// caller's future. [`SessionEvent::Started`] is emitted when the first
    /// frame is taken for sending.
    ///
    /// Returns `Ok(reason)` for every end that is not an error, including
    /// [`EndReason::SourceEnded`], and `Err` when the session ended with
    /// [`EndReason::Error`]. When the session had already ended before this
    /// call (the speaker left or the consumer stopped it during the hold), no
    /// RTP is sent and the call returns that end at once; that is not an error.
    /// The final [`SessionEvent::Ended`] is already queued when the call
    /// returns.
    ///
    /// # Dropping the future
    ///
    /// Drop means stop, best effort: dropping the future before it finishes
    /// ends the session like [`SessionHandle::stop`], with
    /// [`EndReason::ConsumerStop`]. The supervisor task sends the Disconnect,
    /// which needs a running tokio runtime; while the runtime is shutting
    /// down, the XMPP connections are shut down and the background tasks
    /// aborted without one.
    pub async fn start<F>(mut self, payload_source: F) -> Result<EndReason, crate::BeoMozartError>
    where
        F: FnMut() -> Vec<u8> + Send,
    {
        use tracing::info;

        let StartParts {
            rtp,
            start_tx,
            link,
        } = self
            .parts
            .take()
            .expect("a PreparedSession holds its parts until start() takes them");
        // The reference instant of a prepared start: the first thing start() does.
        if let Some(t) = &rtp.timeline {
            t.mark(crate::timing::TimingMark::StartCalled);
        }
        let supervisor::SupervisorLink {
            mut halt_rx,
            outcome_rx,
        } = link;
        let mut guard = StartGuard {
            tx: start_tx,
            handle: self.handle.clone(),
            finished: false,
        };
        guard.send(supervisor::StartSignal::Begun);

        let result = if *halt_rx.borrow() {
            info!("Session: already ended before start(), sending no RTP");
            Ok(())
        } else {
            info!(step = ?SessionStep::StartRtp, "Session: starting RTP sender");
            let first_frame = {
                let tx = guard.tx.clone();
                Box::new(move || {
                    let _ = tx.send(supervisor::StartSignal::FirstFrame);
                }) as Box<dyn FnOnce() + Send>
            };
            // The sender and its socket are dropped at the end of this block,
            // before the supervisor is told the sender is gone.
            let sender = async {
                let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
                stream_rtp(&rtp, &socket, Some(first_frame), payload_source).await
            };
            tokio::pin!(sender);
            tokio::select! {
                biased;
                _ = supervisor::flag_set(&mut halt_rx) => Ok(()),
                r = &mut sender => r,
            }
        };
        guard.finish(result);

        match outcome_rx.await {
            Ok(outcome) => outcome,
            Err(_) => Err(crate::BeoMozartError::Io(std::io::Error::other(
                "session supervisor stopped without an outcome (is the tokio runtime shutting down?)",
            ))),
        }
    }
}

/// Tells the supervisor about the sender of `start()`, also when the future is
/// dropped.
#[cfg(feature = "tokio")]
struct StartGuard {
    tx: tokio::sync::mpsc::UnboundedSender<supervisor::StartSignal>,
    handle: SessionHandle,
    finished: bool,
}

#[cfg(feature = "tokio")]
impl StartGuard {
    fn send(&self, signal: supervisor::StartSignal) {
        // A closed channel means the supervisor is gone; nothing to tell.
        let _ = self.tx.send(signal);
    }

    /// The sender is gone; report how it ended.
    fn finish(&mut self, result: Result<(), crate::BeoMozartError>) {
        self.finished = true;
        self.send(supervisor::StartSignal::Finished(result));
    }
}

#[cfg(feature = "tokio")]
impl Drop for StartGuard {
    fn drop(&mut self) {
        if !self.finished {
            // The future was dropped mid-start: stop the session, then tell the
            // supervisor the sender is gone (the stop is set first, so it wins).
            self.handle.stop();
            self.send(supervisor::StartSignal::Dropped);
        }
    }
}

// ── Test harness for prepared sessions ────────────────────────────────────

/// Builds a [`PreparedSession`] and its supervisor from injected parts: a
/// loopback UDP target, a test clock, a teardown double that counts `close`
/// calls and dummy clock tasks. Shared by the tests of this module and of
/// `session::supervisor`.
#[cfg(all(test, feature = "tokio"))]
pub(crate) mod harness {
    use super::supervisor::{BoxFuture, ClockTask, SupervisorParts, Teardown};
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::{mpsc, watch};

    /// Counts how often the session was closed.
    pub(crate) struct CountingTeardown {
        pub(crate) closed: Arc<AtomicUsize>,
    }

    impl Teardown for CountingTeardown {
        fn close(self: Box<Self>) -> BoxFuture {
            Box::pin(async move {
                self.closed.fetch_add(1, Ordering::SeqCst);
            })
        }
    }

    pub(crate) struct Options {
        pub(crate) preroll_secs: f64,
        pub(crate) timeline: Option<Arc<crate::timing::SessionTimeline>>,
        /// Create an advisory event input (`Harness::advisory_tx`).
        pub(crate) advisory: bool,
        /// Clock tasks to inject; two tasks that never end when `None`.
        pub(crate) clock_tasks: Option<Vec<ClockTask>>,
        /// The playback watcher input; none when `None`.
        pub(crate) watch: Option<supervisor::WatchInput>,
    }

    impl Default for Options {
        fn default() -> Self {
            Self {
                preroll_secs: 0.0,
                timeline: None,
                advisory: false,
                clock_tasks: None,
                watch: None,
            }
        }
    }

    pub(crate) struct Harness {
        pub(crate) prepared: PreparedSession,
        pub(crate) events: SessionEvents,
        /// The RTP target: a loopback socket.
        pub(crate) receiver: tokio::net::UdpSocket,
        /// Set to `true` to simulate a Disconnect from the speaker.
        pub(crate) left_tx: watch::Sender<bool>,
        /// Set to `true` to simulate every XMPP connection closing silently.
        pub(crate) lost_tx: watch::Sender<bool>,
        /// Number of `close` calls of the teardown double.
        pub(crate) closed: Arc<AtomicUsize>,
        /// The advisory event input, when `Options::advisory` was set.
        pub(crate) advisory_tx: Option<mpsc::Sender<SessionEvent>>,
    }

    /// A clock task that never ends.
    pub(crate) fn pending_clock_task() -> tokio::task::JoinHandle<Result<(), crate::BeoMozartError>>
    {
        tokio::spawn(std::future::pending())
    }

    pub(crate) async fn build(options: Options) -> Harness {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = receiver.local_addr().unwrap();
        let (left_tx, speaker_left) = watch::channel(false);
        let (lost_tx, connections_lost) = watch::channel(false);
        let closed = Arc::new(AtomicUsize::new(0));
        let clock_tasks = options.clock_tasks.unwrap_or_else(|| {
            vec![
                ("PTP master", pending_clock_task()),
                ("SPTP responder", pending_clock_task()),
            ]
        });
        let background = AbortOnDrop(clock_tasks.iter().map(|(_, h)| h.abort_handle()).collect());
        let (advisory_tx, advisory_rx) = if options.advisory {
            let (tx, rx) = mpsc::channel(256);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let (prepared, events) = PreparedSession::assemble(
            RtpParams {
                target,
                // A 1 s epoch keeps the clock plus a negative lead positive.
                clock: Arc::new(crate::clock::BridgeClock::new(1_000_000_000)),
                render_delay_ms: 0,
                lead_ms: 0,
                preroll_secs: options.preroll_secs,
                timeline: options.timeline,
            },
            SupervisorParts {
                speaker_left,
                connections_lost,
                clock_tasks,
                advisory_rx,
                watch: options.watch,
                teardown: Box::new(CountingTeardown {
                    closed: Arc::clone(&closed),
                }),
                background,
                mdns: None,
            },
        );
        Harness {
            prepared,
            events,
            receiver,
            left_tx,
            lost_tx,
            closed,
            advisory_tx,
        }
    }

    /// A prepared session over a real loopback `XmppSession`: the supervisor
    /// reads `speaker_left` and `connections_lost` from it and closes it for real.
    /// The fake speaker keeps both of its connection ends.
    pub(crate) struct XmppHarness {
        pub(crate) prepared: PreparedSession,
        pub(crate) events: SessionEvents,
        /// The RTP target, a loopback socket; held so the target stays bound.
        pub(crate) _receiver: tokio::net::UdpSocket,
        /// The fake speaker's end of the connection it opened to us.
        pub(crate) inbound: tokio::net::TcpStream,
        /// The fake speaker's end of the connection we opened to it.
        pub(crate) outbound: tokio::net::TcpStream,
    }

    pub(crate) async fn build_over_xmpp() -> XmppHarness {
        let crate::xmpp::loopback::Loopback {
            inbound,
            outbound,
            session,
        } = crate::xmpp::loopback::establish_loopback().await;
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = receiver.local_addr().unwrap();
        let clock_tasks = vec![
            ("PTP master", pending_clock_task()),
            ("SPTP responder", pending_clock_task()),
        ];
        let background = AbortOnDrop(clock_tasks.iter().map(|(_, h)| h.abort_handle()).collect());
        let (prepared, events) = PreparedSession::assemble(
            RtpParams {
                target,
                clock: Arc::new(crate::clock::BridgeClock::new(1_000_000_000)),
                render_delay_ms: 0,
                lead_ms: 0,
                preroll_secs: 0.0,
                timeline: None,
            },
            SupervisorParts {
                speaker_left: session.speaker_left(),
                connections_lost: session.connections_lost(),
                clock_tasks,
                advisory_rx: None,
                watch: None,
                teardown: Box::new(session),
                background,
                mdns: None,
            },
        );
        XmppHarness {
            prepared,
            events,
            _receiver: receiver,
            inbound,
            outbound,
        }
    }

    /// `frames` 312-byte frames, then end of stream.
    pub(crate) fn frames_then_end(frames: usize) -> impl FnMut() -> Vec<u8> + Send {
        let mut left = frames;
        move || {
            if left == 0 {
                Vec::new()
            } else {
                left -= 1;
                vec![0x01u8; 312]
            }
        }
    }

    /// An endless 312-byte frame source.
    pub(crate) fn endless() -> impl FnMut() -> Vec<u8> + Send {
        || vec![0x01u8; 312]
    }

    /// Receive the next event, failing the test after one second.
    pub(crate) async fn next_event(events: &mut SessionEvents) -> Option<SessionEvent> {
        tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .expect("an event or the end of the channel within 1 s")
    }

    /// Number of datagrams that reach `receiver` within `window`.
    pub(crate) async fn datagrams_within(
        receiver: &tokio::net::UdpSocket,
        window: Duration,
    ) -> usize {
        let mut count = 0;
        let mut buf = [0u8; 512];
        let deadline = tokio::time::Instant::now() + window;
        while let Ok(Ok(_)) = tokio::time::timeout_at(deadline, receiver.recv(&mut buf)).await {
            count += 1;
        }
        count
    }
}

// ── Unit tests ────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── SessionConfig tests ───────────────────────────────────────────────

    const TEST_JID: &str = "6476.0000001.12345678@products.bang-olufsen.com";

    #[test]
    fn test_session_config_new_speaker_ip() {
        let config = SessionConfig::new("192.168.1.10", "TestSpeaker", TEST_JID);
        assert_eq!(
            config.speaker_ip, "192.168.1.10",
            "SessionConfig::new must set speaker_ip"
        );
    }

    #[test]
    fn test_session_config_new_speaker_name() {
        let config = SessionConfig::new("192.168.1.10", "TestSpeaker", TEST_JID);
        assert_eq!(
            config.speaker_name, "TestSpeaker",
            "SessionConfig::new must set speaker_name"
        );
    }

    #[test]
    fn test_session_config_new_speaker_jid() {
        let config = SessionConfig::new("192.168.1.10", "TestSpeaker", TEST_JID);
        assert_eq!(
            config.speaker_jid, TEST_JID,
            "SessionConfig::new must set speaker_jid"
        );
    }

    // ── WaitVariants tests ────────────────────────────────────────────────

    #[cfg(feature = "tokio")]
    #[test]
    fn test_wait_variants_parse_bmca_key_and_keeps_outbound_default() {
        use crate::ptp_master::{BmcaWait, BMCA_WAIT_CAP};
        use crate::xmpp::OutboundWait;
        let w = WaitVariants::parse("bmca=zero").unwrap();
        assert_eq!(w.bmca, BmcaWait::Zero);
        assert_eq!(w.outbound, OutboundWait::default());
        let w = WaitVariants::parse("bmca=fixed").unwrap();
        assert_eq!(w.bmca, BmcaWait::Fixed(BMCA_WAIT_CAP));
        let w = WaitVariants::parse("outbound=immediate, bmca=event").unwrap();
        assert_eq!(w.bmca, BmcaWait::UntilTargetDelayReq { cap: BMCA_WAIT_CAP });
        assert_eq!(w.outbound, OutboundWait::Immediate);
        // A key that is left out keeps the default of `WaitVariants`, which for
        // `bmca` is not the enum's own default.
        let w = WaitVariants::parse("outbound=fixed").unwrap();
        assert_eq!(w.bmca, BmcaWait::Zero);
        assert_eq!(WaitVariants::default().bmca, BmcaWait::Zero);
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn test_wait_variants_parse_trims_and_reads_each_value() {
        use crate::xmpp::{OutboundWait, OUTBOUND_WAIT_CAP};
        let w = WaitVariants::parse(" outbound=immediate ").unwrap();
        assert_eq!(w.outbound, OutboundWait::Immediate);
        let w = WaitVariants::parse("\toutbound=fixed\n").unwrap();
        assert_eq!(w.outbound, OutboundWait::Fixed(OUTBOUND_WAIT_CAP));
        let w = WaitVariants::parse("outbound=event").unwrap();
        assert_eq!(
            w.outbound,
            OutboundWait::UntilHandshake {
                cap: OUTBOUND_WAIT_CAP
            }
        );
        assert_eq!(w, WaitVariants::default());
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn test_wait_variants_default_is_the_live_verdict_and_names_it() {
        use crate::ptp_master::BmcaWait;
        use crate::xmpp::{OutboundWait, OUTBOUND_WAIT_CAP};
        // The default is pinned field by field and by name: outbound ends on the
        // speaker's handshake with the old 5 s as its cap, and there is no wait
        // after the PTP master was spawned.
        let default = WaitVariants::default();
        assert_eq!(
            default.outbound,
            OutboundWait::UntilHandshake {
                cap: OUTBOUND_WAIT_CAP
            }
        );
        assert_eq!(default.bmca, BmcaWait::Zero);
        assert_eq!(default.name(), "outbound=event,bmca=zero");
        assert_eq!(WaitVariants::parse(&default.name()).unwrap(), default);
        for text in [
            "outbound=event,bmca=event",
            "outbound=immediate,bmca=zero",
            "outbound=fixed,bmca=fixed",
        ] {
            let parsed = WaitVariants::parse(text).unwrap();
            assert_eq!(parsed.name(), text, "name must round-trip");
            assert_eq!(WaitVariants::parse(&parsed.name()).unwrap(), parsed);
        }
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn test_wait_variants_parse_rejects_empty_unknown_and_repeated() {
        for bad in [
            "",
            "   ",
            "outbound=fast",
            "mode=event",
            "outbound",
            "outbound=event,",
        ] {
            let err = WaitVariants::parse(bad).unwrap_err();
            assert!(
                err.contains("outbound=event|immediate|fixed")
                    && err.contains("bmca=event|zero|fixed"),
                "error for {bad:?} must name the accepted keys and values, got: {err}"
            );
        }
        let err = WaitVariants::parse("outbound=event,outbound=immediate").unwrap_err();
        assert!(err.contains("repeated"), "got: {err}");
        // The error quotes the offending text with {:?}: no raw control characters.
        let err = WaitVariants::parse("outbound=a\nb").unwrap_err();
        assert!(!err.contains('\n'), "got: {err:?}");
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn test_wait_variants_parse_bmca_errors_name_the_values() {
        for bad in ["bmca=slow", "bmca=zero,bmca=fixed"] {
            let err = WaitVariants::parse(bad).unwrap_err();
            for accepted in ["event", "zero", "fixed"] {
                assert!(
                    err.contains(accepted),
                    "error for {bad:?} must name {accepted}, got: {err}"
                );
            }
            assert!(err.contains("bmca=event|zero|fixed"), "got: {err}");
        }
        let err = WaitVariants::parse("bmca=zero,bmca=fixed").unwrap_err();
        assert!(err.contains("repeated"), "got: {err}");
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn test_wait_variants_parse_error_does_not_name_a_variable() {
        let err = WaitVariants::parse("outbound=fast").unwrap_err();
        assert!(!err.contains("BEO_"), "got: {err}");
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn test_session_with_wait_variants_keeps_the_variants() {
        let session = Session::new(SessionConfig::new("192.168.1.10", "TestSpeaker", TEST_JID));
        assert_eq!(session.waits, WaitVariants::default());
        let chosen = WaitVariants::parse("outbound=immediate").unwrap();
        let session = Session::new(SessionConfig::new("192.168.1.10", "TestSpeaker", TEST_JID))
            .with_wait_variants(chosen);
        assert_eq!(session.waits, chosen);
    }

    #[test]
    fn test_session_config_default_preroll_secs() {
        let config = SessionConfig::new("192.168.1.10", "TestSpeaker", TEST_JID);
        assert!(
            (config.preroll_secs - 3.0).abs() < f64::EPSILON,
            "Default preroll_secs must be 3.0 (3000 ms, the same as beo-stream --preroll-ms), got {}",
            config.preroll_secs
        );
    }

    #[test]
    #[allow(deprecated)]
    fn test_session_config_default_render_delay_ms() {
        let config = SessionConfig::new("192.168.1.10", "TestSpeaker", TEST_JID);
        assert_eq!(
            config.render_delay_ms, 0,
            "Default render_delay_ms must be 0"
        );
    }

    #[test]
    fn test_session_config_default_mdns_backend_is_auto() {
        let config = SessionConfig::new("192.168.1.10", "TestSpeaker", "jid@test");
        assert_eq!(config.mdns_backend, crate::mdns::MdnsBackend::Auto);
    }

    #[test]
    fn test_session_config_default_lead_ms() {
        let config = SessionConfig::new("192.168.1.10", "TestSpeaker", TEST_JID);
        assert_eq!(config.lead_ms, 0, "Default lead_ms must be 0 (no lead)");
    }

    #[test]
    fn watch_playback_defaults_false() {
        let config = SessionConfig::new("192.168.1.10", "TestSpeaker", TEST_JID);
        assert!(!config.watch_playback);
        assert_eq!(config.checked_watch_ip().unwrap(), None);
    }

    #[cfg(all(feature = "tokio", not(feature = "watcher")))]
    #[tokio::test]
    async fn watch_playback_without_feature_is_invalid_input() {
        let mut config = SessionConfig::new("192.168.1.10", "TestSpeaker", TEST_JID);
        config.watch_playback = true;
        // The check comes before the advertisement and every bind, so this
        // returns at once and leaves the fixed ports free.
        match Session::new(config).prepare().await {
            Err(crate::BeoMozartError::Io(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
                assert!(e.to_string().contains("watcher"), "message: {e}");
            }
            other => panic!("expected Io(InvalidInput), got {:?}", other.map(|_| ())),
        }
    }

    #[cfg(feature = "watcher")]
    #[test]
    fn watch_playback_needs_an_ip_address() {
        let mut config = SessionConfig::new("speaker.local", "TestSpeaker", TEST_JID);
        config.watch_playback = true;
        match config.checked_watch_ip() {
            Err(crate::BeoMozartError::Io(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
                assert!(e.to_string().contains("IP address"), "message: {e}");
            }
            other => panic!("expected Io(InvalidInput), got {other:?}"),
        }
        config.speaker_ip = "192.168.1.10".into();
        assert_eq!(
            config.checked_watch_ip().unwrap(),
            Some("192.168.1.10".parse().unwrap())
        );
    }

    #[test]
    fn test_checked_lead_ms_bounds() {
        use crate::rtp_bede::MIN_LEAD_MS;
        let mut config = SessionConfig::new("192.168.1.10", "TestSpeaker", TEST_JID);
        for lead in [MIN_LEAD_MS, -250, -1, 0, 1, 250, 1000] {
            config.lead_ms = lead;
            assert_eq!(
                config.checked_lead_ms().unwrap(),
                lead,
                "lead {lead} is in range"
            );
        }
        for lead in [MIN_LEAD_MS - 1, 1001, i32::MIN, i32::MAX] {
            config.lead_ms = lead;
            match config.checked_lead_ms() {
                Err(crate::BeoMozartError::Io(e)) => {
                    assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
                    assert!(e.to_string().contains("lead_ms"), "message: {e}");
                    assert!(e.to_string().contains("-1000"), "message: {e}");
                }
                other => panic!("lead {lead} must be rejected with Io, got {other:?}"),
            }
        }
    }

    #[test]
    fn test_configured_lead_seeds_bede_counter() {
        use crate::rtp_bede::{
            compute_bede_ptp_bytes, initial_ptp_counter_ns_signed, ns_to_ptp_bytes, MIN_LEAD_MS,
        };
        let now: u64 = 7_000_000_000;
        let mut config = SessionConfig::new("192.168.1.10", "TestSpeaker", TEST_JID);
        for lead in [MIN_LEAD_MS, -250, -1, 0, 1, 250, 1000] {
            config.lead_ms = lead;
            let seed = initial_ptp_counter_ns_signed(now, config.checked_lead_ms().unwrap());
            assert_eq!(
                compute_bede_ptp_bytes(seed, 0),
                ns_to_ptp_bytes(now.checked_add_signed(i64::from(lead) * 1_000_000).unwrap()),
                "lead {lead} must shift the first BEDE stamp by lead ms"
            );
        }
    }

    /// One 312-byte frame, then end of stream.
    #[cfg(feature = "tokio")]
    fn one_frame_then_end() -> impl FnMut() -> Vec<u8> {
        let mut frames = vec![vec![0x01u8; 312]];
        move || frames.pop().unwrap_or_default()
    }

    /// The RTP parameters of a test session: no render delay, the config's lead and preroll.
    #[cfg(feature = "tokio")]
    fn rtp_params(
        config: &SessionConfig,
        target: std::net::SocketAddr,
        clock: std::sync::Arc<crate::clock::BridgeClock>,
    ) -> RtpParams {
        RtpParams {
            target,
            clock,
            render_delay_ms: 0,
            lead_ms: config.lead_ms,
            preroll_secs: config.preroll_secs,
            timeline: config.timeline.clone(),
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_configured_lead_reaches_first_bede_stamp() {
        use crate::clock::BridgeClock;
        use std::sync::Arc;

        // The 1 s clock epoch keeps t0 - 250 ms positive.
        for lead in [0i32, 250, -250] {
            let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let receiver_addr = receiver.local_addr().unwrap();
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

            let mut config = SessionConfig::new("192.168.1.10", "TestSpeaker", TEST_JID);
            config.preroll_secs = 0.0;
            config.lead_ms = lead;
            let clock = Arc::new(BridgeClock::new(1_000_000_000));

            let t0 = clock.get_ptp_ns();
            let result = stream_rtp(
                &rtp_params(&config, receiver_addr, clock.clone()),
                &socket,
                None,
                one_frame_then_end(),
            )
            .await;
            let t1 = clock.get_ptp_ns();
            assert!(result.is_ok(), "lead {lead}: {result:?}");

            let mut buf = [0u8; 512];
            let n =
                tokio::time::timeout(std::time::Duration::from_secs(1), receiver.recv(&mut buf))
                    .await
                    .expect("datagram should arrive")
                    .unwrap();
            assert!(n >= 27, "datagram too short: {n}");
            assert_eq!(&buf[17..19], &[0x03, 0xF9], "BEDE ID=1 prefix");
            let stamp = u64::from_be_bytes(buf[19..27].try_into().unwrap());
            let lead_ns = i64::from(lead) * 1_000_000;
            let lo = t0.checked_add_signed(lead_ns).unwrap();
            let hi = t1.checked_add_signed(lead_ns).unwrap();
            assert!(
                lo <= stamp && stamp <= hi,
                "lead {lead}: stamp {stamp} not within [{lo}, {hi}]"
            );
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_out_of_range_lead_sends_nothing() {
        use crate::clock::BridgeClock;
        use std::sync::Arc;

        for lead in [1001, crate::rtp_bede::MIN_LEAD_MS - 1] {
            let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let receiver_addr = receiver.local_addr().unwrap();
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

            let mut config = SessionConfig::new("192.168.1.10", "TestSpeaker", TEST_JID);
            config.preroll_secs = 0.0;
            config.lead_ms = lead;

            let result = stream_rtp(
                &rtp_params(
                    &config,
                    receiver_addr,
                    Arc::new(BridgeClock::new(1_000_000_000)),
                ),
                &socket,
                None,
                one_frame_then_end(),
            )
            .await;
            match result {
                Err(crate::BeoMozartError::Io(e)) => {
                    assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput)
                }
                other => panic!("lead {lead} must be rejected with Io, got {other:?}"),
            }

            let mut buf = [0u8; 512];
            let err = receiver
                .try_recv(&mut buf)
                .expect_err("no datagram may be sent for an out-of-range lead");
            assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock, "lead {lead}");
        }
    }

    #[test]
    fn test_session_config_default_epoch_ns_is_none() {
        let config = SessionConfig::new("192.168.1.10", "TestSpeaker", TEST_JID);
        assert!(
            config.epoch_ns.is_none(),
            "Default epoch_ns must be None (observe grandmaster)"
        );
    }

    #[test]
    fn test_session_config_accepts_string_types() {
        let ip = String::from("10.0.0.1");
        let name = String::from("MySpeaker");
        let jid = String::from(TEST_JID);
        let config = SessionConfig::new(ip.as_str(), name.clone(), jid);
        assert_eq!(config.speaker_ip, "10.0.0.1");
        assert_eq!(config.speaker_name, "MySpeaker");
        assert_eq!(config.speaker_jid, TEST_JID);
    }

    // ── SessionStep ordering tests ────────────────────────────────────────

    #[test]
    fn test_session_step_advertise_mdns_lt_init_clock() {
        assert!(
            SessionStep::AdvertiseMdns < SessionStep::InitClock,
            "AdvertiseMdns must be < InitClock"
        );
    }

    #[test]
    fn test_session_step_init_clock_lt_start_ptp() {
        assert!(
            SessionStep::InitClock < SessionStep::StartPtp,
            "InitClock must be < StartPtp"
        );
    }

    #[test]
    fn test_session_step_start_ptp_lt_start_sptp() {
        assert!(
            SessionStep::StartPtp < SessionStep::StartSptp,
            "StartPtp must be < StartSptp"
        );
    }

    #[test]
    fn test_session_step_start_sptp_lt_start_xmpp() {
        assert!(
            SessionStep::StartSptp < SessionStep::StartXmpp,
            "StartSptp must be < StartXmpp (the library's order)"
        );
    }

    #[test]
    fn test_session_step_start_xmpp_lt_start_heartbeat() {
        assert!(
            SessionStep::StartXmpp < SessionStep::StartHeartbeat,
            "StartXmpp must be < StartHeartbeat"
        );
    }

    #[test]
    fn test_session_step_start_heartbeat_lt_start_rtp() {
        assert!(
            SessionStep::StartHeartbeat < SessionStep::StartRtp,
            "StartHeartbeat must be < StartRtp"
        );
    }

    #[test]
    fn test_session_step_order_matches_beo_stream() {
        // All 7 variants in the hardware-verified beo-stream order, with
        // discriminants 0..=6 in that order.
        let steps = [
            SessionStep::AdvertiseMdns,
            SessionStep::InitClock,
            SessionStep::StartPtp,
            SessionStep::StartSptp,
            SessionStep::StartXmpp,
            SessionStep::StartHeartbeat,
            SessionStep::StartRtp,
        ];
        for i in 0..steps.len() - 1 {
            assert!(
                steps[i] < steps[i + 1],
                "SessionStep ordering violated at index {}: {:?} >= {:?}",
                i,
                steps[i],
                steps[i + 1]
            );
        }
        for (i, step) in steps.iter().enumerate() {
            assert_eq!(*step as u8, i as u8, "discriminant of {:?}", step);
        }
    }

    #[test]
    fn test_session_step_discriminants_match_repr() {
        // The #[repr(u8)] discriminants must match the documented values.
        assert_eq!(SessionStep::AdvertiseMdns as u8, 0);
        assert_eq!(SessionStep::InitClock as u8, 1);
        assert_eq!(SessionStep::StartPtp as u8, 2);
        assert_eq!(SessionStep::StartSptp as u8, 3);
        assert_eq!(SessionStep::StartXmpp as u8, 4);
        assert_eq!(SessionStep::StartHeartbeat as u8, 5);
        assert_eq!(SessionStep::StartRtp as u8, 6);
    }

    // ── Preroll tests ─────────────────────────────────────────────────────

    #[test]
    fn test_preroll_frames_from_secs() {
        assert_eq!(preroll_frames(3.0), 300);
        assert_eq!(preroll_frames(0.0), 0);
        assert_eq!(preroll_frames(-1.0), 0);
        assert_eq!(preroll_frames(f64::NAN), 0);
        assert_eq!(preroll_frames(f64::INFINITY), 0);
        assert_eq!(preroll_frames(f64::NEG_INFINITY), 0);
        // 1.5 frames rounds half away from zero.
        assert_eq!(preroll_frames(0.015), 2);
    }

    #[test]
    fn test_with_preroll_emits_silence_then_source_then_eof() {
        let mut frames = vec![vec![0x01u8; 312]];
        frames.reverse();
        let mut source = with_preroll(2, move || frames.pop().unwrap_or_default());

        let mut silence = Vec::new();
        silence.extend_from_slice(&crate::rtp_bede::SILENCE_FRAME);
        silence.extend_from_slice(&crate::rtp_bede::SILENCE_FRAME);

        let first = source();
        assert_eq!(first.len(), 312);
        assert_eq!(first, silence);
        assert_eq!(source(), silence);
        assert_eq!(source(), vec![0x01u8; 312]);
        assert!(source().is_empty(), "end of stream must pass through");
    }

    #[test]
    fn test_with_preroll_zero_frames_delegates_immediately() {
        let mut source = with_preroll(0, || vec![0x02u8; 312]);
        assert_eq!(source(), vec![0x02u8; 312]);
    }

    #[test]
    fn test_session_config_default_timeline_is_none() {
        let config = SessionConfig::new("192.168.1.10", "TestSpeaker", "jid@test");
        assert!(config.timeline.is_none());
    }

    #[test]
    fn test_with_preroll_timed_marks_rtp_milestones() {
        use crate::timing::{SessionTimeline, TimingMark};
        use std::sync::Arc;

        let timeline = Arc::new(SessionTimeline::new());
        let mut source = with_preroll_timed(2, Some(Arc::clone(&timeline)), || vec![0x03u8; 312]);

        assert!(timeline.get(TimingMark::FirstRtpPacket).is_none());
        source(); // preroll frame 1
        assert!(timeline.get(TimingMark::FirstRtpPacket).is_some());
        assert!(timeline.get(TimingMark::PrerollEnd).is_none());
        source(); // preroll frame 2
        assert!(timeline.get(TimingMark::PrerollEnd).is_none());
        assert_eq!(source(), vec![0x03u8; 312]); // first caller frame
        assert!(timeline.get(TimingMark::PrerollEnd).is_some());
        let first = timeline.get(TimingMark::FirstRtpPacket).unwrap();
        let end = timeline.get(TimingMark::PrerollEnd).unwrap();
        assert!(first <= end);
    }

    #[test]
    fn test_with_preroll_timed_zero_frames_marks_both_on_first_call() {
        use crate::timing::{SessionTimeline, TimingMark};
        use std::sync::Arc;

        let timeline = Arc::new(SessionTimeline::new());
        let mut source = with_preroll_timed(0, Some(Arc::clone(&timeline)), || vec![0x04u8; 312]);
        assert_eq!(source(), vec![0x04u8; 312]);
        assert!(timeline.get(TimingMark::FirstRtpPacket).is_some());
        assert!(timeline.get(TimingMark::PrerollEnd).is_some());
    }

    #[test]
    fn test_with_preroll_timed_without_timeline_matches_with_preroll() {
        let mut plain = with_preroll(1, || vec![0x05u8; 312]);
        let mut timed = with_preroll_timed(1, None, || vec![0x05u8; 312]);
        assert_eq!(plain(), timed());
        assert_eq!(plain(), timed());
    }

    // ── Prepared session tests ────────────────────────────────────────────

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn prepared_sends_no_rtp_before_start() {
        use harness::{build, datagrams_within, Options};

        let h = build(Options::default()).await;
        // A held session: no RTP, whatever the library does in the background.
        let received = datagrams_within(&h.receiver, std::time::Duration::from_millis(300)).await;
        assert_eq!(received, 0, "no datagram may be sent before start()");
        drop(h.prepared);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn prepared_start_emits_started_then_source_ended() {
        use harness::{build, datagrams_within, frames_then_end, next_event, Options};
        use std::sync::atomic::Ordering;

        let mut h = build(Options::default()).await;
        let reason = h.prepared.start(frames_then_end(1)).await;
        assert!(matches!(reason, Ok(EndReason::SourceEnded)), "{reason:?}");

        assert_eq!(next_event(&mut h.events).await, Some(SessionEvent::Started));
        assert_eq!(
            next_event(&mut h.events).await,
            Some(SessionEvent::Ended {
                reason: EndReason::SourceEnded
            })
        );
        assert_eq!(
            next_event(&mut h.events).await,
            None,
            "the channel closes after Ended"
        );
        assert_eq!(h.closed.load(Ordering::SeqCst), 1, "closed exactly once");
        let received = datagrams_within(&h.receiver, std::time::Duration::from_millis(100)).await;
        assert_eq!(received, 1, "one frame was sent");
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn prepared_started_comes_from_first_frame() {
        use crate::timing::{SessionTimeline, TimingMark};
        use harness::{build, frames_then_end, next_event, Options};
        use std::sync::Arc;

        let timeline = Arc::new(SessionTimeline::new());
        let mut h = build(Options {
            timeline: Some(Arc::clone(&timeline)),
            ..Options::default()
        })
        .await;
        assert!(
            h.events.try_recv().is_err(),
            "no event while the session is only prepared"
        );
        assert!(timeline.get(TimingMark::FirstRtpPacket).is_none());

        let result = h.prepared.start(frames_then_end(2)).await;
        assert!(matches!(result, Ok(EndReason::SourceEnded)), "{result:?}");
        assert_eq!(next_event(&mut h.events).await, Some(SessionEvent::Started));
        assert!(
            timeline.get(TimingMark::FirstRtpPacket).is_some(),
            "Started and FirstRtpPacket come from the same hook"
        );
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn prepared_start_marks_start_called_before_first_rtp() {
        use crate::timing::{SessionTimeline, TimingMark};
        use harness::{build, frames_then_end, Options};
        use std::sync::Arc;

        let timeline = Arc::new(SessionTimeline::new());
        let h = build(Options {
            timeline: Some(Arc::clone(&timeline)),
            ..Options::default()
        })
        .await;
        // Held for a while: the mark belongs to start(), not to prepare.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(timeline.get(TimingMark::StartCalled).is_none());

        let result = h.prepared.start(frames_then_end(2)).await;
        assert!(matches!(result, Ok(EndReason::SourceEnded)), "{result:?}");

        let called = timeline
            .get(TimingMark::StartCalled)
            .expect("StartCalled is set by start()");
        let first = timeline
            .get(TimingMark::FirstRtpPacket)
            .expect("FirstRtpPacket is set");
        assert!(called <= first, "{called:?} must not be after {first:?}");
        assert!(
            called >= std::time::Duration::from_millis(50),
            "StartCalled marks the call, not the end of prepare: {called:?}"
        );
    }
}
