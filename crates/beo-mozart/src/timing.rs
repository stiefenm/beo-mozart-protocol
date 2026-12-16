//! Session-start timing marks.
//!
//! A [`SessionTimeline`] records *when* each step of a session start happens, as
//! an offset from the moment the timeline was created. The caller creates the
//! timeline at the instant it treats as the start (for example when the user
//! presses Play), hands a clone of the [`Arc`](std::sync::Arc) to the code that
//! runs the session (`SessionConfig::timeline` in the `session` module), and reads
//! it after the run.
//!
//! The steps of a session start overlap: the speaker can connect to the XMPP
//! listener while the outbound wait is still running. The timeline therefore
//! records named milestones ([`TimingMark`]), not exclusive intervals. Use
//! [`SessionTimeline::interval`] to read the time between two milestones.
//!
//! A mark is first-write-wins: setting a mark that is already set keeps the first
//! instant. A mark that was never reached is left out of
//! [`SessionTimeline::snapshot`] and gives `None` from [`SessionTimeline::get`];
//! it is never reported as zero.
//!
//! This module uses the standard library only. It does not depend on an async
//! runtime, so a caller that does not use the `tokio` feature can use it too.
//!
//! ```
//! use beo_mozart::timing::{SessionTimeline, TimingMark};
//!
//! let timeline = SessionTimeline::new();
//! timeline.mark(TimingMark::MdnsAdvertised);
//! let entries = timeline.snapshot();
//! assert_eq!(entries.len(), 1);
//! assert_eq!(entries[0].mark, TimingMark::MdnsAdvertised);
//! assert!(timeline.get(TimingMark::PrerollEnd).is_none());
//! ```

use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Number of [`TimingMark`] variants.
const MARK_COUNT: usize = 18;

/// A named milestone of a session start.
///
/// The library sets the session marks. [`SpeakerJidResolved`](Self::SpeakerJidResolved),
/// [`MdnsSettleDone`](Self::MdnsSettleDone) and
/// [`RestPlaybackStarted`](Self::RestPlaybackStarted) are set by the caller
/// (`beo-stream` sets them); `Session` never does.
///
/// The enum is `#[non_exhaustive]`: later versions can add marks without a
/// breaking release. The declaration order is the order used by
/// [`TimingMark::ALL`] and as the tie-break in [`SessionTimeline::snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TimingMark {
    /// The caller resolved the speaker's XMPP JID (caller-set).
    SpeakerJidResolved,
    /// The mDNS advertisement was published (set by `Session`).
    MdnsAdvertised,
    /// The caller's settle sleep after the advertisement is over, or was skipped
    /// (caller-set). `beo-stream` sets it right after
    /// [`MdnsAdvertised`](Self::MdnsAdvertised) unless its 1 s sleep is switched
    /// back on for a test run.
    MdnsSettleDone,
    /// The grandmaster epoch is known, observed or caller-supplied (set by `Session`).
    GrandmasterObserved,
    /// The step after the PTP master was spawned is over (set by `Session`).
    ///
    /// A session start does not wait there, so the mark follows the spawn at
    /// once. Only an A/B variant of the start waits: for a fixed time, or for
    /// the target's first Delay_Req with a cap. The name dates from the fixed
    /// 2 s sleep the step once was.
    BmcaSleepDone,
    /// The first PTP Delay_Req from the target speaker's IP arrived at our PTP
    /// master (set by the PTP master).
    ///
    /// It shows that the speaker follows our clock. It stays unset when the
    /// speaker sends none before the run ends. Nothing in a session start waits
    /// for it. In the live runs of 2026-12-15 it came 2.0 to 2.1 s (Beosound
    /// Emerge 2738) and, in most runs, about 4 s or about 6 s (Beosound Level
    /// 6476) after [`GrandmasterObserved`](Self::GrandmasterObserved).
    FirstTargetDelayReq,
    /// The SPTP responder task was spawned (set by `Session`).
    SptpResponderStarted,
    /// The XMPP listener is bound and the session task runs (set by the XMPP code).
    XmppListenerReady,
    /// A target speaker connected inbound and passed JID validation (set by the XMPP code).
    SpeakerInboundConnected,
    /// Our negotiation-result answering the target speaker's own
    /// negotiation-request was written on an inbound connection whose stream
    /// header is addressed to our JID: the end of the speaker's handshake burst
    /// (set by the XMPP code).
    SpeakerHandshakeDone,
    /// The wait before our outbound connection is over (set by the XMPP code).
    ///
    /// A session start ends it on the speaker's handshake
    /// ([`SpeakerHandshakeDone`](Self::SpeakerHandshakeDone)), or after 5 s when
    /// the handshake does not come. An A/B variant of the start can skip the
    /// wait or make it a fixed time.
    XmppOutboundDelayDone,
    /// Our ConnectRequest was sent to the speaker (set by the XMPP code).
    ConnectRequestSent,
    /// The speaker's session request arrived and the session is established (set by the XMPP code).
    SessionRequestReceived,
    /// The first SPTP Delay_Req from a peer was accepted (set by the SPTP responder).
    FirstSptpDelayReq,
    /// `PreparedSession::start` was called (set by `Session`).
    ///
    /// Declared directly before [`FirstRtpPacket`](Self::FirstRtpPacket), so that
    /// [`TimingMark::ALL`] stays in pipeline order and, when both marks share an
    /// offset, the snapshot lists the call before the first frame. It is the
    /// reference instant for a prepared start: prepare and hold happen before
    /// it, the time to the first RTP frame happens after it. A caller that does
    /// not use `start()` (`beo-stream` drives the RTP sender itself) never sets it.
    StartCalled,
    /// The first RTP frame was requested from the audio source (set by `Session`).
    FirstRtpPacket,
    /// The preroll frames are sent and the caller's source is called (set by `Session`).
    PrerollEnd,
    /// The REST playback state reached playing (caller-set).
    RestPlaybackStarted,
}

impl TimingMark {
    /// Every mark, in declaration order.
    pub const ALL: [TimingMark; MARK_COUNT] = [
        TimingMark::SpeakerJidResolved,
        TimingMark::MdnsAdvertised,
        TimingMark::MdnsSettleDone,
        TimingMark::GrandmasterObserved,
        TimingMark::BmcaSleepDone,
        TimingMark::FirstTargetDelayReq,
        TimingMark::SptpResponderStarted,
        TimingMark::XmppListenerReady,
        TimingMark::SpeakerInboundConnected,
        TimingMark::SpeakerHandshakeDone,
        TimingMark::XmppOutboundDelayDone,
        TimingMark::ConnectRequestSent,
        TimingMark::SessionRequestReceived,
        TimingMark::FirstSptpDelayReq,
        TimingMark::StartCalled,
        TimingMark::FirstRtpPacket,
        TimingMark::PrerollEnd,
        TimingMark::RestPlaybackStarted,
    ];

    /// Stable snake_case name, used as a key in machine-readable output.
    pub fn name(self) -> &'static str {
        match self {
            TimingMark::SpeakerJidResolved => "speaker_jid_resolved",
            TimingMark::MdnsAdvertised => "mdns_advertised",
            TimingMark::MdnsSettleDone => "mdns_settle_done",
            TimingMark::GrandmasterObserved => "grandmaster_observed",
            TimingMark::BmcaSleepDone => "bmca_sleep_done",
            TimingMark::FirstTargetDelayReq => "first_target_delay_req",
            TimingMark::SptpResponderStarted => "sptp_responder_started",
            TimingMark::XmppListenerReady => "xmpp_listener_ready",
            TimingMark::SpeakerInboundConnected => "speaker_inbound_connected",
            TimingMark::SpeakerHandshakeDone => "speaker_handshake_done",
            TimingMark::XmppOutboundDelayDone => "xmpp_outbound_delay_done",
            TimingMark::ConnectRequestSent => "connect_request_sent",
            TimingMark::SessionRequestReceived => "session_request_received",
            TimingMark::FirstSptpDelayReq => "first_sptp_delay_req",
            TimingMark::StartCalled => "start_called",
            TimingMark::FirstRtpPacket => "first_rtp_packet",
            TimingMark::PrerollEnd => "preroll_end",
            TimingMark::RestPlaybackStarted => "rest_playback_started",
        }
    }

    /// Short human-readable label.
    pub fn label(self) -> &'static str {
        match self {
            TimingMark::SpeakerJidResolved => "speaker JID resolved",
            TimingMark::MdnsAdvertised => "mDNS advertised",
            TimingMark::MdnsSettleDone => "mDNS settle step done (beo-stream)",
            TimingMark::GrandmasterObserved => "grandmaster observation done (timeout 5 s)",
            TimingMark::BmcaSleepDone => "BMCA wait done",
            TimingMark::FirstTargetDelayReq => "first target PTP Delay_Req",
            TimingMark::SptpResponderStarted => "SPTP responder started",
            TimingMark::XmppListenerReady => "XMPP listener ready",
            TimingMark::SpeakerInboundConnected => "speaker connected inbound",
            TimingMark::SpeakerHandshakeDone => "speaker handshake done",
            TimingMark::XmppOutboundDelayDone => "XMPP outbound wait done",
            TimingMark::ConnectRequestSent => "ConnectRequest sent",
            TimingMark::SessionRequestReceived => "session request received",
            TimingMark::FirstSptpDelayReq => "first SPTP Delay_Req",
            TimingMark::StartCalled => "start() called",
            TimingMark::FirstRtpPacket => "first RTP packet",
            TimingMark::PrerollEnd => "preroll end",
            TimingMark::RestPlaybackStarted => "REST playback state started",
        }
    }

    /// Index into the slot array (equals the position in [`TimingMark::ALL`]).
    fn index(self) -> usize {
        // The match is exhaustive inside the crate, so adding a variant without
        // an index is a compile error here.
        match self {
            TimingMark::SpeakerJidResolved => 0,
            TimingMark::MdnsAdvertised => 1,
            TimingMark::MdnsSettleDone => 2,
            TimingMark::GrandmasterObserved => 3,
            TimingMark::BmcaSleepDone => 4,
            TimingMark::FirstTargetDelayReq => 5,
            TimingMark::SptpResponderStarted => 6,
            TimingMark::XmppListenerReady => 7,
            TimingMark::SpeakerInboundConnected => 8,
            TimingMark::SpeakerHandshakeDone => 9,
            TimingMark::XmppOutboundDelayDone => 10,
            TimingMark::ConnectRequestSent => 11,
            TimingMark::SessionRequestReceived => 12,
            TimingMark::FirstSptpDelayReq => 13,
            TimingMark::StartCalled => 14,
            TimingMark::FirstRtpPacket => 15,
            TimingMark::PrerollEnd => 16,
            TimingMark::RestPlaybackStarted => 17,
        }
    }
}

/// One reached mark and its offset from the start of the timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TimingEntry {
    /// The mark.
    pub mark: TimingMark,
    /// Time from the creation of the timeline to the mark.
    pub offset: Duration,
}

/// First-write-wins marks of one session start, shared through an `Arc`.
///
/// See the [module documentation](self).
#[derive(Debug)]
pub struct SessionTimeline {
    start: Instant,
    start_unix_ms: u64,
    marks: [OnceLock<Instant>; MARK_COUNT],
}

impl SessionTimeline {
    /// Create a timeline whose start is now.
    pub fn new() -> Self {
        let start_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Self {
            start: Instant::now(),
            start_unix_ms,
            marks: std::array::from_fn(|_| OnceLock::new()),
        }
    }

    /// Record `m` now. A mark that is already set keeps its first instant.
    pub fn mark(&self, m: TimingMark) {
        self.mark_at(m, Instant::now());
    }

    /// Record `m` at a given instant (first write wins). Used by tests.
    pub(crate) fn mark_at(&self, m: TimingMark, at: Instant) {
        let _ = self.marks[m.index()].set(at);
    }

    /// Offset of `m` from the start, or `None` if it was never set.
    pub fn get(&self, m: TimingMark) -> Option<Duration> {
        self.marks[m.index()]
            .get()
            .map(|at| at.saturating_duration_since(self.start))
    }

    /// Time from `from` to `to`; `from == None` means from the start.
    ///
    /// Returns `None` when an endpoint is not set or when `to` is earlier than
    /// `from`.
    pub fn interval(&self, from: Option<TimingMark>, to: TimingMark) -> Option<Duration> {
        let to_offset = self.get(to)?;
        let from_offset = match from {
            Some(f) => self.get(f)?,
            None => Duration::ZERO,
        };
        to_offset.checked_sub(from_offset)
    }

    /// The marks that are set, sorted by offset ascending. Marks with equal
    /// offsets keep the order of [`TimingMark::ALL`].
    pub fn snapshot(&self) -> Vec<TimingEntry> {
        let mut entries: Vec<TimingEntry> = TimingMark::ALL
            .iter()
            .filter_map(|&mark| self.get(mark).map(|offset| TimingEntry { mark, offset }))
            .collect();
        // `sort_by_key` is stable, so equal offsets keep declaration order.
        entries.sort_by_key(|e| e.offset);
        entries
    }

    /// Wall-clock time of the start in milliseconds since the Unix epoch
    /// (0 if the system clock is before the epoch).
    pub fn start_unix_ms(&self) -> u64 {
        self.start_unix_ms
    }
}

impl Default for SessionTimeline {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Arc;

    #[test]
    fn test_timing_mark_twice_keeps_first() {
        let t = SessionTimeline::new();
        let base = Instant::now();
        t.mark_at(TimingMark::MdnsAdvertised, base + Duration::from_millis(10));
        let first = t.get(TimingMark::MdnsAdvertised).unwrap();
        t.mark_at(
            TimingMark::MdnsAdvertised,
            base + Duration::from_millis(500),
        );
        t.mark(TimingMark::MdnsAdvertised);
        assert_eq!(t.get(TimingMark::MdnsAdvertised), Some(first));
        assert_eq!(t.snapshot().len(), 1);
    }

    #[test]
    fn test_timing_concurrent_mark_first_write_wins() {
        let t = Arc::new(SessionTimeline::new());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let t = Arc::clone(&t);
                std::thread::spawn(move || {
                    t.mark(TimingMark::FirstRtpPacket);
                    // An Instant taken after our call returned is not earlier
                    // than the stored winner: the winner was set before this
                    // call returned.
                    Instant::now()
                })
            })
            .collect();
        let afters: Vec<Instant> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let stored = t.marks[TimingMark::FirstRtpPacket.index()]
            .get()
            .copied()
            .expect("one thread won");
        assert!(afters.iter().all(|a| *a >= stored));
        let entries = t.snapshot();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].mark, TimingMark::FirstRtpPacket);
    }

    #[test]
    fn test_timing_empty_timeline() {
        let t = SessionTimeline::new();
        assert!(t.snapshot().is_empty());
        assert_eq!(t.get(TimingMark::BmcaSleepDone), None);
        assert_eq!(t.interval(None, TimingMark::BmcaSleepDone), None);
        t.mark(TimingMark::BmcaSleepDone);
        // An unset start endpoint is None, not zero.
        assert_eq!(
            t.interval(Some(TimingMark::MdnsAdvertised), TimingMark::BmcaSleepDone),
            None
        );
        assert!(t.interval(None, TimingMark::BmcaSleepDone).is_some());
    }

    #[test]
    fn test_timing_same_instant_marks_keep_declaration_order() {
        let t = SessionTimeline::new();
        let at = Instant::now() + Duration::from_millis(5);
        // Set in reverse declaration order at the same instant.
        t.mark_at(TimingMark::PrerollEnd, at);
        t.mark_at(TimingMark::FirstRtpPacket, at);
        t.mark_at(TimingMark::MdnsAdvertised, at);
        let entries = t.snapshot();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].offset, entries[1].offset);
        assert_eq!(entries[1].offset, entries[2].offset);
        let order: Vec<TimingMark> = entries.iter().map(|e| e.mark).collect();
        assert_eq!(
            order,
            vec![
                TimingMark::MdnsAdvertised,
                TimingMark::FirstRtpPacket,
                TimingMark::PrerollEnd
            ]
        );
    }

    #[test]
    fn test_timing_snapshot_sorted_by_offset() {
        let t = SessionTimeline::new();
        let base = Instant::now();
        // Declaration order is the opposite of time order.
        t.mark_at(TimingMark::PrerollEnd, base + Duration::from_millis(10));
        t.mark_at(TimingMark::BmcaSleepDone, base + Duration::from_millis(30));
        t.mark_at(TimingMark::MdnsAdvertised, base + Duration::from_millis(50));
        let order: Vec<TimingMark> = t.snapshot().iter().map(|e| e.mark).collect();
        assert_eq!(
            order,
            vec![
                TimingMark::PrerollEnd,
                TimingMark::BmcaSleepDone,
                TimingMark::MdnsAdvertised
            ]
        );
    }

    #[test]
    fn test_timing_interval_none_when_to_precedes_from() {
        let t = SessionTimeline::new();
        let base = Instant::now();
        t.mark_at(TimingMark::MdnsAdvertised, base + Duration::from_millis(20));
        t.mark_at(TimingMark::BmcaSleepDone, base + Duration::from_millis(80));
        assert_eq!(
            t.interval(Some(TimingMark::BmcaSleepDone), TimingMark::MdnsAdvertised),
            None
        );
        let forward = t
            .interval(Some(TimingMark::MdnsAdvertised), TimingMark::BmcaSleepDone)
            .unwrap();
        assert_eq!(forward, Duration::from_millis(60));
    }

    #[test]
    fn test_timing_mark_all_names_unique_snake_case() {
        assert_eq!(TimingMark::ALL.len(), 18);
        assert!(TimingMark::ALL
            .iter()
            .any(|m| m.name() == "start_called" && *m == TimingMark::StartCalled));
        let mut seen = HashSet::new();
        for (i, m) in TimingMark::ALL.iter().enumerate() {
            let n = m.name();
            assert!(!n.is_empty());
            assert!(
                n.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "not snake_case: {n}"
            );
            assert!(seen.insert(n), "duplicate name {n}");
            assert!(!m.label().is_empty());
            assert_eq!(m.index(), i, "index differs from ALL position for {n}");
        }
    }

    #[test]
    fn test_timing_start_unix_ms_is_plausible() {
        let t = SessionTimeline::default();
        // After 2020-01-01.
        assert!(t.start_unix_ms() > 1_577_836_800_000);
    }
}
