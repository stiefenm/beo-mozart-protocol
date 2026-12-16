//! Session events and end reasons.
//!
//! These types describe what a `Session` reports to its
//! consumer after `prepare()`: events arrive on a bounded tokio receiver
//! (`SessionEvents`, behind the `tokio` feature), and the last event of every
//! session is `SessionEvent::Ended` with an [`EndReason`]. The types themselves
//! compile without the `tokio` feature.

/// An event of a prepared session.
///
/// Delivered on the `SessionEvents` receiver returned by `Session::prepare`.
/// The enum is `#[non_exhaustive]`: later versions may add variants, so a
/// `match` outside this crate needs a wildcard arm.
///
/// Delivery contract: the channel is bounded (capacity 64, one slot of it
/// reserved for `Ended`). `Started`, `PausedBySpeaker` and `ResumedBySpeaker`
/// are advisory: when the consumer does not read and the channel is full they
/// are dropped with a warning. `Ended` is never dropped while the receiver is
/// alive, it is always the last event, and the channel closes after it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionEvent {
    /// The first RTP frame was taken for sending.
    ///
    /// Emitted once per session, from the same hook that sets the timeline
    /// mark `TimingMark::FirstRtpPacket`. That hook runs when the sender asks
    /// for its first frame, a moment before the packet is handed to the socket,
    /// so "first RTP packet sent" holds to within one loop iteration of the
    /// sender. A prepared session that is ended before `start()` never emits it.
    Started,
    /// The speaker paused playback of this stream.
    ///
    /// Advisory only. The session keeps running and RTP keeps flowing; the
    /// pause policy belongs to the consumer.
    ///
    /// Emitted only when the session was prepared with
    /// `SessionConfig::watch_playback` and the `watcher` feature: the event
    /// comes from the speaker's notification WebSocket (or from the REST
    /// playback state while the WebSocket is down), not from the XMPP session.
    /// In live runs on a Beosound Level 6476 (firmware 6.5.0.26, 2026-12-10) a
    /// pause by the speaker's button, by the app or by REST was not announced by
    /// an XMPP stanza on a session that does not send
    /// `_notification-subscribe`, which this library does not, so without the
    /// watcher the library has no pause signal. The Beosound Emerge 2738 was not
    /// tested for this. The event arrives after the speaker's notification plus
    /// the library's processing, or after up to 500 ms of polling plus the HTTP
    /// time while only the REST fallback is up.
    PausedBySpeaker,
    /// The speaker resumed playback of this stream after a pause.
    ///
    /// Advisory only, like [`SessionEvent::PausedBySpeaker`], and emitted under
    /// the same condition: `SessionConfig::watch_playback` with the `watcher`
    /// feature.
    ResumedBySpeaker,
    /// The session ended. This is always the last event; the channel closes
    /// after it.
    Ended {
        /// Why the session ended.
        reason: EndReason,
    },
}

/// Why a session ended.
///
/// Carried by `SessionEvent::Ended` and returned by `PreparedSession::start`.
/// The enum is `#[non_exhaustive]`: later versions may add variants, so a
/// `match` outside this crate needs a wildcard arm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndReason {
    /// The speaker ended the session by sending a Disconnect, for a cause the
    /// library could not name. No Disconnect is sent back.
    SpeakerDisconnect,
    /// The speaker ended the session because it went to standby.
    ///
    /// Reported only when the session was prepared with
    /// `SessionConfig::watch_playback` (and the `watcher` feature): the library
    /// then waits after the speaker's Disconnect for the speaker's power state
    /// (`networkStandby`) and reports the end as `Standby`. Without the watcher
    /// a standby shows up as `SpeakerDisconnect`.
    ///
    /// Reporting the reason delays `Ended` by at most 750 ms after the
    /// Disconnect, plus one second when the library reads the power state over
    /// REST because no notification came. The reason is advisory: it comes from
    /// plain, unauthenticated messages on the local network. In live runs on a
    /// Beosound Level 6476 and a Beosound Emerge 2738 (firmware 6.5.0.26,
    /// 2026-12-10, standby entered by `PUT /api/v1/state/standby`, 2 runs per
    /// phase and speaker) the speaker always sent the Disconnect first and the
    /// power state followed 442 to 460 ms later. Other ways into standby (a
    /// button, the remote, a timer), other firmware and other models were not
    /// tested.
    Standby,
    /// The speaker ended the session because the user switched it to another
    /// source.
    ///
    /// Reported only when the session was prepared with
    /// `SessionConfig::watch_playback` (and the `watcher` feature): a change of
    /// the speaker's source to anything but `beolink` after `prepare()` returned
    /// is a source switch. Without the watcher a source switch shows up as
    /// `SpeakerDisconnect`.
    ///
    /// The source change arrives before the speaker's Disconnect (51 to 73 ms
    /// before it in the live runs below), so the library uses a change that
    /// arrived before the Disconnect; the delay of `Ended` is the same as for
    /// [`EndReason::Standby`] at most, and none when the change was already
    /// seen. Live runs on a Beosound Level 6476 and a Beosound Emerge 2738
    /// (firmware 6.5.0.26, 2026-12-10, a switch to a network radio preset, 2
    /// runs per phase and speaker) showed this on both. A switch to a source
    /// other than a network radio, other triggers, other firmware and other
    /// models were not tested. Advisory, like `Standby`.
    SourceSwitch,
    /// The consumer ended the session through `SessionHandle::stop`, or by
    /// dropping the `PreparedSession` or the `start()` future. The library
    /// sent a Disconnect unless the speaker had already left.
    ConsumerStop,
    /// The payload source passed to `start()` returned an empty `Vec`, which
    /// is its end-of-stream signal. Distinct from `ConsumerStop`: the consumer
    /// did not ask for the end through the handle.
    SourceEnded,
    /// The session ended because something failed: a clock task (PTP master,
    /// SPTP responder) stopped, the RTP sender gave up, or every XMPP
    /// connection ended without a Disconnect (the speaker closed or reset them,
    /// or the kernel dropped them as dead: TCP keepalive and `TCP_USER_TIMEOUT`
    /// are designed to detect a speaker that lost power or Wi-Fi within about
    /// 27 s of its last packet (25 s in the kernel, 2 s debounce); in one power
    /// cut of an Emerge during a held session this event came 15.0 s after the
    /// speaker's last packet; before
    /// they were set, a power cut produced no event in 300 s). The text is the
    /// `Display` of the error (the error itself is not `Clone`);
    /// `PreparedSession::start` returns the error itself.
    Error(String),
}

/// Receiver of the events of a prepared session.
///
/// A bounded tokio `mpsc` receiver (capacity 64). Read it with `recv().await`;
/// it yields `None` after the final `SessionEvent::Ended`. Events are advisory
/// and a pause never ends the session. A consumer that never reads cannot
/// block the teardown: one slot is reserved for `Ended`, and other events that
/// do not fit are dropped with a warning. Dropping the receiver does not end
/// the session.
#[cfg(feature = "tokio")]
pub type SessionEvents = tokio::sync::mpsc::Receiver<SessionEvent>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_compare_and_clone() {
        let ended = SessionEvent::Ended {
            reason: EndReason::Error("boom".into()),
        };
        assert_eq!(ended.clone(), ended);
        assert_ne!(SessionEvent::Started, SessionEvent::PausedBySpeaker);
        assert_ne!(EndReason::SourceEnded, EndReason::ConsumerStop);
    }
}
