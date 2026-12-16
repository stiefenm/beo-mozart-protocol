//! Supervisor task of a prepared session (crate-private, `tokio` feature).
//!
//! `Session::prepare` builds the session parts and hands them to [`spawn`]. From
//! then on the supervisor owns the session: it is the only place that decides
//! how the session ends, it runs the teardown in one fixed order, and it is the
//! only holder of the event sender, so `SessionEvent::Ended` is delivered once
//! and last.
//!
//! Every input of the supervisor is a plain channel or handle ([`SupervisorInputs`]),
//! so the rules in this module are unit-tested without a speaker.
//!
//! The inputs that end a session, in priority order: a consumer stop, a Disconnect
//! from the speaker, every XMPP connection closed without a Disconnect,
//! the exit of a clock task, the end of the payload source.
//!
//! Teardown order (load-bearing, see the mDNS comment in `Session::prepare`):
//!
//! 1. ask the RTP sender of `start()` to halt and wait for it to be gone
//!    (bounded at [`SENDER_HALT_TIMEOUT`]; no wait when `start()` was not called);
//! 2. deliver a pending `Started` event;
//! 3. close the XMPP session (a Disconnect unless the speaker already left);
//! 4. stop the playback watcher, when there is one, and wait until its
//!    connections are closed, then drop the background tasks;
//! 5. deliver `Ended` through the slot reserved at spawn, then close the channel;
//! 6. drop the mDNS advertisement on the blocking pool, explicitly, and wait
//!    for the withdrawal;
//! 7. hand the outcome to `start()`, so `start()` returns after the withdrawal.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use super::events::{EndReason, SessionEvent};
use super::{clock_task_exit, AbortOnDrop};
use crate::mdns::MdnsAdvertisement;
use crate::BeoMozartError;

/// Capacity of the event channel. One slot of it is reserved for `Ended`.
pub(crate) const EVENT_CHANNEL_CAPACITY: usize = 64;

/// The error text of a session that ended because every XMPP connection closed
/// without a Disconnect. The same text is the `EndReason::Error` payload
/// and the payload of the `BeoMozartError::XmppSession` that `start()` returns.
pub(crate) const CONNECTIONS_LOST_TEXT: &str = "XMPP connections closed without Disconnect";

/// How long the supervisor waits for the RTP sender of `start()` to be gone.
const SENDER_HALT_TIMEOUT: Duration = Duration::from_secs(2);

/// A boxed future, so the teardown trait needs no futures crate.
pub(crate) type BoxFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// What the supervisor hands to `start()` when the session is over: the end
/// reason for every non-error end, the original error otherwise.
pub(crate) type Outcome = Result<EndReason, BeoMozartError>;

/// A clock task (PTP master, SPTP responder) with the name used in its error text.
pub(crate) type ClockTask = (&'static str, JoinHandle<Result<(), BeoMozartError>>);

/// Ends the XMPP session. One boxed `close` future, no futures crate.
pub(crate) trait Teardown: Send + 'static {
    /// Close the session: a Disconnect unless the speaker already left. A close
    /// error is logged and not returned.
    fn close(self: Box<Self>) -> BoxFuture;
}

impl Teardown for crate::xmpp::XmppSession {
    fn close(self: Box<Self>) -> BoxFuture {
        Box::pin(async move {
            if let Err(e) = (*self).close().await {
                warn!("XMPP session close failed: {}", e);
            }
        })
    }
}

/// Signals from the `start()` side to the supervisor, on one ordered channel so
/// `FirstFrame` always arrives before `Finished`.
pub(crate) enum StartSignal {
    /// `start()` was entered.
    Begun,
    /// The RTP sender asked for its first frame.
    FirstFrame,
    /// The RTP sender is gone. `Ok` for end of stream or a halt, `Err` for a failure.
    Finished(Result<(), BeoMozartError>),
    /// The `start()` future was dropped before it finished.
    Dropped,
}

/// What the supervisor reads from the playback watcher.
///
/// Without the `watcher` feature the type is empty, so no value of it exists and
/// the `watch` fields are always `None`.
#[cfg(feature = "watcher")]
pub(crate) struct WatchInput {
    /// The running watcher, when there is one. The supervisor stops it in the
    /// teardown and waits until its connections are closed. Tests that inject
    /// their own facts leave it `None`.
    pub(crate) guard: Option<crate::watcher::WatcherHandle>,
    /// Pause and resume of the stream, as the watcher saw them.
    pub(crate) events: mpsc::Receiver<crate::watcher::WatchEvent>,
    /// What the watcher currently knows about the speaker. Kept up to date for
    /// the whole session, so a fact that arrived before a Disconnect is still
    /// there when the Disconnect is classified.
    pub(crate) facts: watch::Receiver<crate::watcher::WatchFacts>,
    /// The speaker's REST address, for the one power reading of the classifier.
    pub(crate) rest: std::net::SocketAddr,
}

/// What the supervisor reads from the playback watcher (empty without the
/// `watcher` feature).
#[cfg(not(feature = "watcher"))]
pub(crate) enum WatchInput {}

/// Everything the supervisor reads or owns. All inputs are plain channels or handles.
pub(crate) struct SupervisorInputs {
    /// Set to `true` by `SessionHandle::stop` and the drop guards.
    pub(crate) stop_rx: watch::Receiver<bool>,
    /// Turns `true` when the speaker sent a Disconnect.
    pub(crate) speaker_left: watch::Receiver<bool>,
    /// Turns `true` when every XMPP connection closed with no Disconnect.
    pub(crate) connections_lost: watch::Receiver<bool>,
    /// Signals from `start()`.
    pub(crate) start_rx: mpsc::UnboundedReceiver<StartSignal>,
    /// The PTP master and SPTP responder tasks; an exit ends the session with an error.
    pub(crate) clock_tasks: Vec<ClockTask>,
    /// Advisory events from other tasks.
    pub(crate) advisory_rx: Option<mpsc::Receiver<SessionEvent>>,
    /// The playback watcher, when the session was prepared with `watch_playback`.
    pub(crate) watch: Option<WatchInput>,
    /// Closes the XMPP session.
    pub(crate) teardown: Box<dyn Teardown>,
    /// The background tasks (PTP, SPTP, heartbeat), aborted when dropped.
    pub(crate) background: AbortOnDrop,
    /// The mDNS advertisement, dropped explicitly after `Ended` and before the
    /// outcome is handed to `start()`.
    pub(crate) mdns: Option<MdnsAdvertisement>,
}

/// The parts `Session::prepare` (or a test) supplies; `PreparedSession::assemble`
/// adds the channels and builds the [`SupervisorInputs`].
pub(crate) struct SupervisorParts {
    pub(crate) speaker_left: watch::Receiver<bool>,
    pub(crate) connections_lost: watch::Receiver<bool>,
    pub(crate) clock_tasks: Vec<ClockTask>,
    pub(crate) advisory_rx: Option<mpsc::Receiver<SessionEvent>>,
    pub(crate) watch: Option<WatchInput>,
    pub(crate) teardown: Box<dyn Teardown>,
    pub(crate) background: AbortOnDrop,
    pub(crate) mdns: Option<MdnsAdvertisement>,
}

/// What `start()` keeps of the supervisor.
pub(crate) struct SupervisorLink {
    /// Turns `true` when the supervisor wants the RTP sender gone.
    pub(crate) halt_rx: watch::Receiver<bool>,
    /// Delivers the outcome once the session is over.
    pub(crate) outcome_rx: oneshot::Receiver<Outcome>,
}

/// Where the RTP sender of `start()` stands, as far as the supervisor knows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SenderState {
    NotStarted,
    Running,
    Gone,
}

/// The event sender plus the slot reserved for `Ended`.
struct Events {
    tx: mpsc::Sender<SessionEvent>,
    ended: Option<mpsc::OwnedPermit<SessionEvent>>,
    started_sent: bool,
}

impl Events {
    /// Deliver an ordinary event without ever blocking.
    fn ordinary(&mut self, event: SessionEvent) {
        match self.tx.try_send(event) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(event)) => {
                warn!(
                    ?event,
                    "event dropped: the consumer is not reading (channel full)"
                );
            }
            Err(mpsc::error::TrySendError::Closed(event)) => {
                debug!(?event, "event not delivered: the receiver was dropped");
            }
        }
    }

    /// Deliver `Started`, once.
    fn started(&mut self) {
        if !self.started_sent {
            self.started_sent = true;
            self.ordinary(SessionEvent::Started);
        }
    }

    /// Deliver `Ended` through the reserved slot and close the channel.
    fn end(self, reason: EndReason) {
        let Events { tx, ended, .. } = self;
        if let Some(permit) = ended {
            drop(permit.send(SessionEvent::Ended { reason }));
        } else {
            debug!(?reason, "Ended not delivered: the receiver was dropped");
        }
        // The last sender: dropping it closes the channel after `Ended`.
        drop(tx);
    }
}

/// Resolves once the flag is `true`; never resolves when its sender is gone.
pub(crate) async fn flag_set(rx: &mut watch::Receiver<bool>) {
    if rx.wait_for(|set| *set).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Resolves when one of the clock tasks has ended, with its name; never
/// resolves when there are none.
async fn clock_task_exited(
    tasks: &mut [ClockTask],
) -> (
    &'static str,
    Result<Result<(), BeoMozartError>, tokio::task::JoinError>,
) {
    if tasks.is_empty() {
        std::future::pending::<()>().await;
    }
    std::future::poll_fn(|cx| {
        for (name, handle) in tasks.iter_mut() {
            if let std::task::Poll::Ready(joined) = Pin::new(handle).poll(cx) {
                return std::task::Poll::Ready((*name, joined));
            }
        }
        std::task::Poll::Pending
    })
    .await
}

/// The next advisory event; never resolves when there is no advisory input.
async fn recv_advisory(rx: &mut Option<mpsc::Receiver<SessionEvent>>) -> Option<SessionEvent> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// The supervisor's view of the playback watcher. Without the `watcher` feature
/// it holds nothing and every method is inert.
struct Watch {
    input: Option<WatchInput>,
    /// The instant the supervisor took over, that is, the end of `prepare()`.
    /// The source of the speaker from then on is `beolink`, so only a source
    /// change after this instant can be a source switch.
    #[cfg(feature = "watcher")]
    baseline: tokio::time::Instant,
}

#[cfg(feature = "watcher")]
impl Watch {
    fn new(input: Option<WatchInput>) -> Self {
        Self {
            input,
            baseline: tokio::time::Instant::now(),
        }
    }

    /// The next pause or resume as a session event; `None` once the watcher's
    /// channel is closed. Never resolves when there is no watcher.
    async fn next_event(&mut self) -> Option<SessionEvent> {
        use crate::watcher::WatchEvent;
        let Some(input) = self.input.as_mut() else {
            return std::future::pending().await;
        };
        match input.events.recv().await? {
            WatchEvent::Paused => Some(SessionEvent::PausedBySpeaker),
            WatchEvent::Resumed => Some(SessionEvent::ResumedBySpeaker),
        }
    }

    /// The end reason for a Disconnect from the speaker.
    async fn classify_disconnect(&mut self) -> EndReason {
        match self.input.as_mut() {
            Some(input) => classify_disconnect(&mut input.facts, self.baseline, input.rest).await,
            None => EndReason::SpeakerDisconnect,
        }
    }

    /// Stop the watcher and wait until its connections are closed.
    async fn stop(self) {
        if let Some(guard) = self.input.and_then(|input| input.guard) {
            guard.stop().await;
        }
    }
}

#[cfg(not(feature = "watcher"))]
impl Watch {
    fn new(input: Option<WatchInput>) -> Self {
        Self { input }
    }

    async fn next_event(&mut self) -> Option<SessionEvent> {
        std::future::pending().await
    }

    /// Without the watcher a Disconnect is a plain `SpeakerDisconnect`.
    async fn classify_disconnect(&mut self) -> EndReason {
        EndReason::SpeakerDisconnect
    }

    async fn stop(self) {
        // `WatchInput` is empty here, so there is nothing to stop.
        if let Some(never) = self.input {
            match never {}
        }
    }
}

/// How long the classifier waits after a Disconnect for a fact that names the
/// cause. Live runs on 2026-12-10 against a Beosound Level 6476 and a Beosound
/// Emerge 2738 (firmware 6.5.0.26, standby by `PUT /api/v1/state/standby`, source
/// switch by starting a radio preset, 2 runs per cell and phase, a held and a
/// streaming session): after a standby entry the WebSocket power value came 442
/// to 460 ms after the speaker's Disconnect, and the slowest REST reading of it
/// 659 ms after. 460 ms rounded up to the next 50 ms, plus 250 ms, gives 750 ms.
/// It is not capped.
#[cfg(feature = "watcher")]
pub(crate) const SETTLE_WINDOW: Duration = Duration::from_millis(750);

/// Power values that mean the speaker went to standby, as the notification
/// WebSocket reports them. Both speakers sent only `networkStandby` in the live
/// runs of 2026-12-10, in all 8 standby runs of each.
#[cfg(feature = "watcher")]
const STANDBY_WS_POWER_VALUES: &[&str] = &["networkStandby"];

/// Power values that mean standby in the answer of `GET /api/v1/state/power`
/// (`networkStandby` on both speakers, 8 of 8 standby runs each).
#[cfg(feature = "watcher")]
const STANDBY_REST_POWER_VALUES: &[&str] = &["networkStandby"];

/// The source of the speaker once a session is prepared. A source change to any
/// other id after the end of `prepare()` is a source switch. The speaker
/// changes its source to `beolink` about 0.6 to 0.7 s after its
/// `session-request`, whatever it played before (live runs of 2026-12-10, both
/// speakers, coming from `lineIn`), which is before `prepare()` returns.
#[cfg(feature = "watcher")]
const SESSION_SOURCE_ID: &str = "beolink";

/// The cause of the speaker's Disconnect, from the facts the watcher holds.
///
/// A power value in [`STANDBY_WS_POWER_VALUES`] that the speaker reported after
/// `baseline` is a standby; one that was already there before `baseline` says
/// nothing about this Disconnect. A source other than [`SESSION_SOURCE_ID`]
/// that the speaker took after `baseline` is a source switch; a source that
/// was already there before `baseline` is the source the speaker had before
/// the session and says nothing about this Disconnect.
#[cfg(feature = "watcher")]
fn decide_from_facts(
    facts: &crate::watcher::WatchFacts,
    baseline: tokio::time::Instant,
) -> Option<EndReason> {
    // Like the source, a power value only counts when it came after `baseline`.
    // A `networkStandby` that was already in the connect-time snapshot (the
    // speaker woken by the session and not reporting `on`, or an `on` event
    // that was lost) says nothing about this Disconnect; it falls through to
    // the one REST reading, which is the authoritative check.
    let standby = match (facts.power.as_deref(), facts.power_changed_at) {
        (Some(power), Some(changed_at)) => {
            STANDBY_WS_POWER_VALUES.contains(&power) && changed_at >= baseline
        }
        _ => false,
    };
    if standby {
        return Some(EndReason::Standby);
    }
    let switched = match (facts.source_id.as_deref(), facts.source_changed_at) {
        (Some(id), Some(changed_at)) => id != SESSION_SOURCE_ID && changed_at >= baseline,
        _ => false,
    };
    switched.then_some(EndReason::SourceSwitch)
}

/// Names the end of a session after the speaker sent its Disconnect.
///
/// Live runs of 2026-12-10 (both speakers, held and streaming sessions) showed
/// that the speaker always sends a Disconnect for a standby entry and for a
/// source switch, and in which order the facts come:
///
/// - a source switch shows as a WebSocket source change 51 to 73 ms BEFORE the
///   Disconnect, with the power staying `on`;
/// - a standby shows as the WebSocket power value `networkStandby` 442 to 460 ms
///   AFTER the Disconnect, with no source change.
///
/// So the facts held at the Disconnect are looked at first (the source change of
/// a switch is already there), then the classifier waits at most
/// [`SETTLE_WINDOW`] for a deciding fact. If none comes it reads the power state
/// over REST once (the reading was `networkStandby` after a standby entry and
/// `on` after a switch in all 16 runs, with this window). The REST reading
/// needs at most one second. Without a deciding fact the end stays
/// `SpeakerDisconnect`.
///
/// The delay of the end reason is therefore bounded by [`SETTLE_WINDOW`] plus
/// one second.
#[cfg(feature = "watcher")]
pub(crate) async fn classify_disconnect(
    facts: &mut watch::Receiver<crate::watcher::WatchFacts>,
    baseline: tokio::time::Instant,
    rest: std::net::SocketAddr,
) -> EndReason {
    let deadline = tokio::time::Instant::now() + SETTLE_WINDOW;
    loop {
        if let Some(reason) = decide_from_facts(&facts.borrow_and_update(), baseline) {
            return reason;
        }
        match tokio::time::timeout_at(deadline, facts.changed()).await {
            Ok(Ok(())) => {}
            // The window is over, or the watcher is gone.
            Ok(Err(_)) | Err(_) => break,
        }
    }
    rest_power_reason(rest).await
}

/// One REST power reading: standby when the value is in
/// [`STANDBY_REST_POWER_VALUES`], otherwise `SpeakerDisconnect`.
#[cfg(feature = "watcher")]
async fn rest_power_reason(rest: std::net::SocketAddr) -> EndReason {
    use crate::watcher::{observation_from_rest_power, rest_get_json, RestPath};

    match rest_get_json(rest, RestPath::PowerState).await {
        Ok(body) => match observation_from_rest_power(&body).and_then(|obs| obs.power) {
            Some(power) if STANDBY_REST_POWER_VALUES.contains(&power.as_str()) => {
                EndReason::Standby
            }
            _ => EndReason::SpeakerDisconnect,
        },
        Err(error) => {
            debug!(%error, "power reading after the Disconnect failed");
            EndReason::SpeakerDisconnect
        }
    }
}

/// Spawn the supervisor and return the link for `start()`.
///
/// Reserves the `Ended` slot first, so delivering `Ended` can never block. The
/// supervisor becomes the only holder of `event_tx`.
pub(crate) fn spawn(
    inputs: SupervisorInputs,
    event_tx: mpsc::Sender<SessionEvent>,
) -> SupervisorLink {
    let ended = event_tx.clone().try_reserve_owned().ok();
    let events = Events {
        tx: event_tx,
        ended,
        started_sent: false,
    };
    let (halt_tx, halt_rx) = watch::channel(false);
    let (outcome_tx, outcome_rx) = oneshot::channel();
    tokio::spawn(run(inputs, events, halt_tx, outcome_tx));
    SupervisorLink {
        halt_rx,
        outcome_rx,
    }
}

/// How the select loop ends: the reason, plus the original error when there is one.
struct Decision {
    reason: EndReason,
    error: Option<BeoMozartError>,
}

impl Decision {
    fn reason(reason: EndReason) -> Self {
        Self {
            reason,
            error: None,
        }
    }

    /// Every XMPP connection closed without a Disconnect.
    fn connections_lost() -> Self {
        Self {
            reason: EndReason::Error(CONNECTIONS_LOST_TEXT.into()),
            error: Some(BeoMozartError::XmppSession(CONNECTIONS_LOST_TEXT.into())),
        }
    }

    fn error(error: BeoMozartError) -> Self {
        Self {
            reason: EndReason::Error(error.to_string()),
            error: Some(error),
        }
    }
}

async fn run(
    inputs: SupervisorInputs,
    mut events: Events,
    halt_tx: watch::Sender<bool>,
    outcome_tx: oneshot::Sender<Outcome>,
) {
    let SupervisorInputs {
        mut stop_rx,
        mut speaker_left,
        mut connections_lost,
        mut start_rx,
        mut clock_tasks,
        advisory_rx,
        watch,
        teardown,
        background,
        mdns,
    } = inputs;

    let mut sender = SenderState::NotStarted;
    let mut start_open = true;
    let mut advisory_rx = advisory_rx;
    let mut advisory_open = advisory_rx.is_some();
    let mut watch = Watch::new(watch);
    let mut watch_open = true;

    let decision = loop {
        tokio::select! {
            biased;
            // Stop is first: it wins a tie with a simultaneous Disconnect.
            _ = flag_set(&mut stop_rx) => break Decision::reason(EndReason::ConsumerStop),
            _ = flag_set(&mut speaker_left) => {
                // The session is over. Stop the RTP sender now, so that it does
                // not keep sending while the cause is being looked up.
                halt_tx.send_replace(true);
                break Decision::reason(watch.classify_disconnect().await);
            }
            // A Disconnect above wins; a silent close of every connection
            // is an error. During our own teardown the signal stays false.
            _ = flag_set(&mut connections_lost) => break Decision::connections_lost(),
            signal = start_rx.recv(), if start_open => match signal {
                None => start_open = false,
                Some(StartSignal::Begun) => sender = SenderState::Running,
                Some(StartSignal::FirstFrame) => events.started(),
                Some(StartSignal::Finished(result)) => {
                    sender = SenderState::Gone;
                    break match result {
                        Ok(()) => Decision::reason(EndReason::SourceEnded),
                        Err(e) => Decision::error(e),
                    };
                }
                Some(StartSignal::Dropped) => {
                    sender = SenderState::Gone;
                    break Decision::reason(EndReason::ConsumerStop);
                }
            },
            (name, joined) = clock_task_exited(&mut clock_tasks) => {
                break Decision::error(clock_task_exit(name, joined));
            }
            // Only the pause and resume events are forwarded, and they never
            // end the session: the pause policy belongs to the consumer.
            event = recv_advisory(&mut advisory_rx), if advisory_open => match event {
                None => advisory_open = false,
                Some(event @ (SessionEvent::PausedBySpeaker | SessionEvent::ResumedBySpeaker)) => {
                    events.ordinary(event);
                }
                Some(other) => debug!(?other, "advisory event ignored"),
            },
            // The watcher's pause and resume. Like the advisory events they
            // never end the session.
            event = watch.next_event(), if watch_open => match event {
                None => watch_open = false,
                Some(event) => events.ordinary(event),
            },
        }
    };

    // (1) Ask the sender of `start()` to halt and wait for it to be gone.
    halt_tx.send_replace(true);
    drain_start_signals(&mut start_rx, &mut sender, &mut events);
    if sender == SenderState::Running {
        let waited = tokio::time::timeout(SENDER_HALT_TIMEOUT, async {
            while let Some(signal) = start_rx.recv().await {
                match signal {
                    StartSignal::FirstFrame => events.started(),
                    StartSignal::Finished(_) | StartSignal::Dropped => return,
                    StartSignal::Begun => {}
                }
            }
        })
        .await;
        if waited.is_err() {
            warn!(
                "RTP sender did not stop within {:?}, continuing the teardown",
                SENDER_HALT_TIMEOUT
            );
        }
    }

    // (2) A first-frame signal that raced the end decision still gets its `Started`.
    drain_start_signals(&mut start_rx, &mut sender, &mut events);

    // (3) Disconnect unless the speaker already left.
    teardown.close().await;

    // (4) The watcher and the background tasks end here, after the Disconnect.
    // The watcher's connections are closed before `Ended` is delivered.
    watch.stop().await;
    drop(background);

    let Decision { reason, error } = decision;
    info!(?reason, "Session: ended");

    // (5) `Ended` last, then the channel closes.
    events.end(reason.clone());

    // (6) The mDNS advertisement is withdrawn after `Ended` (the speaker has
    // seen the end, so it does not see this session's service vanish first) and
    // before `start()` returns, so a caller that exits right after `start()` does
    // not lose the goodbye packets. Dropping it blocks for up to about a second
    // (the mdns-sd backend waits for its daemon to confirm), so it runs on the
    // blocking pool and not on a runtime worker. Dropped explicitly: struct
    // field order is not relied on.
    if let Some(mdns) = mdns {
        if let Err(e) = tokio::task::spawn_blocking(move || drop(mdns)).await {
            warn!("withdrawing the mDNS advertisement did not complete: {e}");
        }
    }

    // (7) The outcome for `start()`.
    let outcome = match error {
        Some(e) => Err(e),
        None => Ok(reason),
    };
    let _ = outcome_tx.send(outcome);
}

/// Process the signals already queued, without waiting.
fn drain_start_signals(
    start_rx: &mut mpsc::UnboundedReceiver<StartSignal>,
    sender: &mut SenderState,
    events: &mut Events,
) {
    while let Ok(signal) = start_rx.try_recv() {
        match signal {
            StartSignal::Begun => {
                if *sender == SenderState::NotStarted {
                    *sender = SenderState::Running;
                }
            }
            StartSignal::FirstFrame => events.started(),
            StartSignal::Finished(_) | StartSignal::Dropped => *sender = SenderState::Gone,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::harness::{
        build, datagrams_within, endless, frames_then_end, next_event, Harness, Options,
    };
    use super::*;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    fn ended(reason: EndReason) -> Option<SessionEvent> {
        Some(SessionEvent::Ended { reason })
    }

    /// Discard datagrams that are already queued on the target socket.
    fn drain(receiver: &tokio::net::UdpSocket) {
        let mut buf = [0u8; 512];
        while receiver.try_recv(&mut buf).is_ok() {}
    }

    #[tokio::test]
    async fn stop_before_start_ends_consumer_stop() {
        let Harness {
            prepared,
            mut events,
            receiver,
            closed,
            ..
        } = build(Options::default()).await;
        let handle = prepared.handle();
        handle.stop();

        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::ConsumerStop)
        );
        assert_eq!(next_event(&mut events).await, None);
        assert_eq!(closed.load(Ordering::SeqCst), 1, "closed exactly once");

        // A later start() returns that end and sends nothing.
        let result = prepared.start(endless()).await;
        assert!(matches!(result, Ok(EndReason::ConsumerStop)), "{result:?}");
        let received = datagrams_within(&receiver, Duration::from_millis(200)).await;
        assert_eq!(received, 0, "no datagram after a stop during the hold");
        assert_eq!(closed.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn stop_during_start_ends_consumer_stop() {
        let Harness {
            prepared,
            mut events,
            receiver,
            closed,
            ..
        } = build(Options::default()).await;
        let handle = prepared.handle();
        let running = tokio::spawn(prepared.start(endless()));

        // Frames are arriving.
        let mut buf = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(1), receiver.recv(&mut buf))
            .await
            .expect("a datagram within 1 s")
            .unwrap();
        handle.stop();

        let result = tokio::time::timeout(Duration::from_secs(3), running)
            .await
            .expect("start returns after stop")
            .unwrap();
        assert!(matches!(result, Ok(EndReason::ConsumerStop)), "{result:?}");
        assert_eq!(next_event(&mut events).await, Some(SessionEvent::Started));
        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::ConsumerStop)
        );
        assert_eq!(next_event(&mut events).await, None);
        assert_eq!(closed.load(Ordering::SeqCst), 1, "closed exactly once");

        drain(&receiver);
        let received = datagrams_within(&receiver, Duration::from_millis(200)).await;
        assert_eq!(received, 0, "no datagram after start() returned");
    }

    #[tokio::test]
    async fn stop_from_clones_is_idempotent() {
        let Harness {
            prepared,
            mut events,
            closed,
            ..
        } = build(Options::default()).await;
        let first = prepared.handle();
        let second = first.clone();
        for handle in [&first, &second] {
            handle.stop();
            handle.stop();
        }

        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::ConsumerStop)
        );
        assert_eq!(next_event(&mut events).await, None);
        assert_eq!(closed.load(Ordering::SeqCst), 1, "one close for four stops");
        drop(prepared);
    }

    #[tokio::test]
    async fn stop_on_drop_of_prepared_session() {
        let Harness {
            prepared,
            mut events,
            closed,
            ..
        } = build(Options::default()).await;
        drop(prepared);

        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::ConsumerStop)
        );
        assert_eq!(next_event(&mut events).await, None);
        assert_eq!(closed.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn stop_on_drop_of_start_future() {
        let Harness {
            prepared,
            mut events,
            receiver,
            closed,
            ..
        } = build(Options::default()).await;
        {
            let start = prepared.start(endless());
            tokio::pin!(start);
            tokio::select! {
                _ = &mut start => panic!("an endless source must not end"),
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
            // `start` is dropped here, mid-stream.
        }

        assert_eq!(next_event(&mut events).await, Some(SessionEvent::Started));
        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::ConsumerStop)
        );
        assert_eq!(next_event(&mut events).await, None);
        assert_eq!(closed.load(Ordering::SeqCst), 1, "closed exactly once");

        drain(&receiver);
        let received = datagrams_within(&receiver, Duration::from_millis(200)).await;
        assert_eq!(received, 0, "no datagram after the future was dropped");
    }

    #[tokio::test]
    async fn stop_after_end_is_noop() {
        let Harness {
            prepared,
            mut events,
            closed,
            ..
        } = build(Options::default()).await;
        let handle = prepared.handle();
        let result = prepared.start(frames_then_end(1)).await;
        assert!(matches!(result, Ok(EndReason::SourceEnded)), "{result:?}");
        assert_eq!(next_event(&mut events).await, Some(SessionEvent::Started));
        assert_eq!(next_event(&mut events).await, ended(EndReason::SourceEnded));
        assert_eq!(next_event(&mut events).await, None);

        handle.stop();
        handle.stop();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            events.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected),
            "no second Ended"
        );
        assert_eq!(closed.load(Ordering::SeqCst), 1);
    }

    // ── Reason priority, hold, clock tasks, advisory events ──────────────

    #[tokio::test]
    async fn reason_speaker_disconnect_during_hold() {
        let Harness {
            prepared,
            mut events,
            receiver,
            left_tx,
            closed,
            ..
        } = build(Options::default()).await;
        left_tx.send_replace(true);

        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::SpeakerDisconnect)
        );
        assert_eq!(next_event(&mut events).await, None);
        assert_eq!(closed.load(Ordering::SeqCst), 1, "closed exactly once");

        let result = prepared.start(endless()).await;
        assert!(
            matches!(result, Ok(EndReason::SpeakerDisconnect)),
            "{result:?}"
        );
        let received = datagrams_within(&receiver, Duration::from_millis(200)).await;
        assert_eq!(
            received, 0,
            "no datagram after a Disconnect during the hold"
        );
    }

    #[tokio::test]
    async fn reason_speaker_disconnect_while_streaming() {
        let Harness {
            prepared,
            mut events,
            receiver,
            left_tx,
            closed,
            ..
        } = build(Options::default()).await;
        let running = tokio::spawn(prepared.start(endless()));
        let mut buf = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(1), receiver.recv(&mut buf))
            .await
            .expect("a datagram within 1 s")
            .unwrap();
        left_tx.send_replace(true);

        let result = tokio::time::timeout(Duration::from_secs(3), running)
            .await
            .expect("start returns after the Disconnect")
            .unwrap();
        assert!(
            matches!(result, Ok(EndReason::SpeakerDisconnect)),
            "{result:?}"
        );
        assert_eq!(next_event(&mut events).await, Some(SessionEvent::Started));
        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::SpeakerDisconnect)
        );
        assert_eq!(next_event(&mut events).await, None);
        assert_eq!(closed.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn reason_clock_task_exit_is_error() {
        let ended_ptp: ClockTask = ("PTP master", tokio::spawn(async { Ok(()) }));
        let Harness {
            prepared,
            mut events,
            closed,
            ..
        } = build(Options {
            clock_tasks: Some(vec![
                ended_ptp,
                (
                    "SPTP responder",
                    super::super::harness::pending_clock_task(),
                ),
            ]),
            ..Options::default()
        })
        .await;

        match next_event(&mut events).await {
            Some(SessionEvent::Ended {
                reason: EndReason::Error(text),
            }) => assert!(text.contains("PTP master"), "text: {text}"),
            other => panic!("expected Ended with an error naming the PTP master, got {other:?}"),
        }
        assert_eq!(next_event(&mut events).await, None);
        assert_eq!(closed.load(Ordering::SeqCst), 1);

        let result = prepared.start(endless()).await;
        match result {
            Err(e) => assert!(e.to_string().contains("PTP master"), "error: {e}"),
            Ok(reason) => panic!("start must return the error, got Ok({reason:?})"),
        }
    }

    #[tokio::test]
    async fn reason_stop_and_disconnect_together_single_ended() {
        let Harness {
            prepared,
            mut events,
            left_tx,
            closed,
            ..
        } = build(Options::default()).await;
        // Both are set before the supervisor task gets to run.
        left_tx.send_replace(true);
        prepared.handle().stop();

        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::ConsumerStop),
            "stop wins the tie"
        );
        assert_eq!(next_event(&mut events).await, None, "exactly one Ended");
        assert_eq!(closed.load(Ordering::SeqCst), 1);
        drop(prepared);
    }

    #[tokio::test]
    async fn reason_pause_never_ends_session() {
        let Harness {
            prepared,
            mut events,
            receiver,
            closed,
            advisory_tx,
            ..
        } = build(Options {
            advisory: true,
            ..Options::default()
        })
        .await;
        let advisory_tx = advisory_tx.expect("advisory input");
        let handle = prepared.handle();
        let running = tokio::spawn(prepared.start(endless()));
        let mut buf = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(1), receiver.recv(&mut buf))
            .await
            .expect("a datagram within 1 s")
            .unwrap();

        advisory_tx
            .send(SessionEvent::PausedBySpeaker)
            .await
            .unwrap();
        advisory_tx
            .send(SessionEvent::ResumedBySpeaker)
            .await
            .unwrap();
        assert_eq!(next_event(&mut events).await, Some(SessionEvent::Started));
        assert_eq!(
            next_event(&mut events).await,
            Some(SessionEvent::PausedBySpeaker)
        );
        assert_eq!(
            next_event(&mut events).await,
            Some(SessionEvent::ResumedBySpeaker)
        );

        // No Ended, and RTP keeps flowing.
        assert!(
            tokio::time::timeout(Duration::from_millis(300), events.recv())
                .await
                .is_err(),
            "a pause must not end the session"
        );
        drain(&receiver);
        let received = datagrams_within(&receiver, Duration::from_millis(200)).await;
        assert!(received >= 5, "RTP keeps flowing, got {received} datagrams");
        assert_eq!(closed.load(Ordering::SeqCst), 0, "not closed");

        handle.stop();
        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::ConsumerStop)
        );
        let result = running.await.unwrap();
        assert!(matches!(result, Ok(EndReason::ConsumerStop)), "{result:?}");
    }

    #[tokio::test]
    async fn reason_full_channel_still_delivers_ended() {
        let Harness {
            prepared,
            mut events,
            closed,
            advisory_tx,
            ..
        } = build(Options {
            advisory: true,
            ..Options::default()
        })
        .await;
        let advisory_tx = advisory_tx.expect("advisory input");
        // The consumer reads nothing while 100 advisory events are pushed.
        for _ in 0..100 {
            advisory_tx
                .send(SessionEvent::PausedBySpeaker)
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        prepared.handle().stop();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(closed.load(Ordering::SeqCst), 1, "teardown was not blocked");

        let mut ordinary = 0;
        let mut last = None;
        while let Some(event) = next_event(&mut events).await {
            if !matches!(event, SessionEvent::Ended { .. }) {
                ordinary += 1;
            }
            last = Some(event);
        }
        assert_eq!(
            ordinary, 63,
            "capacity 64 minus the slot reserved for Ended"
        );
        assert_eq!(
            last,
            ended(EndReason::ConsumerStop),
            "Ended is the last item"
        );
        drop(prepared);
    }

    #[tokio::test]
    async fn reason_advisory_other_variants_ignored() {
        let Harness {
            prepared,
            mut events,
            advisory_tx,
            closed,
            ..
        } = build(Options {
            advisory: true,
            ..Options::default()
        })
        .await;
        let advisory_tx = advisory_tx.expect("advisory input");
        advisory_tx.send(SessionEvent::Started).await.unwrap();
        advisory_tx
            .send(SessionEvent::Ended {
                reason: EndReason::SourceEnded,
            })
            .await
            .unwrap();
        advisory_tx
            .send(SessionEvent::PausedBySpeaker)
            .await
            .unwrap();

        // The marker is the first event: the other two were not forwarded.
        assert_eq!(
            next_event(&mut events).await,
            Some(SessionEvent::PausedBySpeaker)
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), events.recv())
                .await
                .is_err(),
            "an advisory Ended must not end the session"
        );
        assert_eq!(closed.load(Ordering::SeqCst), 0);
        drop(prepared);
    }

    // ── Every XMPP connection closed without a Disconnect ────────────────

    fn lost_reason() -> EndReason {
        EndReason::Error("XMPP connections closed without Disconnect".into())
    }

    #[tokio::test]
    async fn reason_connections_lost_during_hold_is_error() {
        let Harness {
            prepared,
            mut events,
            receiver,
            lost_tx,
            closed,
            ..
        } = build(Options::default()).await;
        lost_tx.send_replace(true);

        assert_eq!(next_event(&mut events).await, ended(lost_reason()));
        assert_eq!(next_event(&mut events).await, None);
        assert_eq!(closed.load(Ordering::SeqCst), 1, "closed exactly once");

        let result = prepared.start(endless()).await;
        match result {
            Err(BeoMozartError::XmppSession(text)) => {
                assert_eq!(text, "XMPP connections closed without Disconnect")
            }
            other => panic!("expected Err(XmppSession), got {other:?}"),
        }
        let received = datagrams_within(&receiver, Duration::from_millis(200)).await;
        assert_eq!(received, 0, "no datagram after the connections were lost");
    }

    #[tokio::test]
    async fn reason_connections_lost_while_streaming_is_error() {
        let Harness {
            prepared,
            mut events,
            receiver,
            lost_tx,
            closed,
            ..
        } = build(Options::default()).await;
        let running = tokio::spawn(prepared.start(endless()));
        let mut buf = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(1), receiver.recv(&mut buf))
            .await
            .expect("a datagram within 1 s")
            .unwrap();
        lost_tx.send_replace(true);

        let result = tokio::time::timeout(Duration::from_secs(3), running)
            .await
            .expect("start returns after the connections were lost")
            .unwrap();
        assert!(
            matches!(&result, Err(BeoMozartError::XmppSession(t)) if t == "XMPP connections closed without Disconnect"),
            "{result:?}"
        );
        assert_eq!(next_event(&mut events).await, Some(SessionEvent::Started));
        assert_eq!(next_event(&mut events).await, ended(lost_reason()));
        assert_eq!(next_event(&mut events).await, None);
        assert_eq!(closed.load(Ordering::SeqCst), 1);

        drain(&receiver);
        let received = datagrams_within(&receiver, Duration::from_millis(200)).await;
        assert_eq!(received, 0, "the sender halted");
    }

    #[tokio::test]
    async fn reason_disconnect_beats_connections_lost() {
        let Harness {
            prepared,
            mut events,
            left_tx,
            lost_tx,
            closed,
            ..
        } = build(Options::default()).await;
        // Both are set before the supervisor task gets to run.
        left_tx.send_replace(true);
        lost_tx.send_replace(true);

        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::SpeakerDisconnect)
        );
        assert_eq!(next_event(&mut events).await, None, "exactly one Ended");
        assert_eq!(closed.load(Ordering::SeqCst), 1);
        drop(prepared);
    }

    // ── The same rules on a real loopback XmppSession ────────────────────

    use super::super::harness::{build_over_xmpp, XmppHarness};
    use crate::xmpp::loopback::{disconnect_iq, read_to_eof};
    use tokio::io::AsyncWriteExt;

    /// Our own Disconnect (a `set` carrying a connectionId), as opposed to the
    /// `result` reply to the speaker's Disconnect.
    fn own_disconnects(wire: &str) -> usize {
        wire.matches(r#"type="set"><Disconnect "#).count()
    }

    #[tokio::test]
    async fn loopback_stop_sends_one_disconnect() {
        let XmppHarness {
            prepared,
            mut events,
            mut inbound,
            mut outbound,
            ..
        } = build_over_xmpp().await;
        prepared.handle().stop();

        // The Disconnect goes out on the inbound connection, then both streams end.
        let inbound_wire = read_to_eof(&mut inbound).await;
        let outbound_wire = read_to_eof(&mut outbound).await;
        assert_eq!(
            own_disconnects(&inbound_wire) + own_disconnects(&outbound_wire),
            1,
            "inbound: {inbound_wire}\noutbound: {outbound_wire}"
        );
        assert_eq!(own_disconnects(&inbound_wire), 1, "got: {inbound_wire}");
        assert!(
            inbound_wire.contains("<connectionId>"),
            "got: {inbound_wire}"
        );

        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::ConsumerStop)
        );
        assert_eq!(next_event(&mut events).await, None);
        drop(prepared);
    }

    #[tokio::test]
    async fn loopback_speaker_disconnect_sends_none() {
        let XmppHarness {
            prepared,
            mut events,
            mut inbound,
            mut outbound,
            ..
        } = build_over_xmpp().await;
        inbound
            .write_all(disconnect_iq("77").as_bytes())
            .await
            .unwrap();

        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::SpeakerDisconnect)
        );
        assert_eq!(next_event(&mut events).await, None);

        // Everything we sent: the result to the speaker's Disconnect, the stream
        // end tags, and no Disconnect of our own.
        let inbound_wire = read_to_eof(&mut inbound).await;
        let outbound_wire = read_to_eof(&mut outbound).await;
        assert_eq!(own_disconnects(&inbound_wire), 0, "got: {inbound_wire}");
        assert_eq!(own_disconnects(&outbound_wire), 0, "got: {outbound_wire}");
        assert!(
            !inbound_wire.contains("<connectionId>") && !outbound_wire.contains("<connectionId>"),
            "inbound: {inbound_wire}\noutbound: {outbound_wire}"
        );
        drop(prepared);
    }

    #[tokio::test]
    async fn loopback_silent_close_is_error() {
        let XmppHarness {
            prepared,
            mut events,
            inbound,
            outbound,
            ..
        } = build_over_xmpp().await;
        drop(inbound);
        drop(outbound);

        // The 2 s debounce of `connections_lost` plus margin.
        let ended_event = tokio::time::timeout(Duration::from_secs(6), events.recv())
            .await
            .expect("Ended within 6 s of the silent close");
        assert_eq!(ended_event, ended(lost_reason()));
        assert_eq!(next_event(&mut events).await, None);

        let result = prepared.start(endless()).await;
        assert!(
            matches!(&result, Err(BeoMozartError::XmppSession(t)) if t == "XMPP connections closed without Disconnect"),
            "{result:?}"
        );
    }

    /// The path a dead peer takes once the kernel gives up on it (keepalive or
    /// `TCP_USER_TIMEOUT` failure, or an RST): the blocked reads of both XMPP
    /// connections fail, the link counts as lost, and the session ends with the
    /// connections-lost error. An RST stands in for the kernel's timeout here; a peer that
    /// really goes silent cannot be produced on loopback (see the XMPP tests).
    #[tokio::test]
    async fn loopback_connection_error_ends_session_with_error() {
        let XmppHarness {
            prepared,
            mut events,
            inbound,
            outbound,
            ..
        } = build_over_xmpp().await;
        for s in [&inbound, &outbound] {
            socket2::SockRef::from(s)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
        }
        drop(inbound);
        drop(outbound);

        let ended_event = tokio::time::timeout(Duration::from_secs(6), events.recv())
            .await
            .expect("Ended within 6 s of the connection errors");
        assert_eq!(ended_event, ended(lost_reason()));
        assert_eq!(next_event(&mut events).await, None);

        let result = prepared.start(endless()).await;
        assert!(
            matches!(&result, Err(BeoMozartError::XmppSession(t)) if t == "XMPP connections closed without Disconnect"),
            "{result:?}"
        );
    }

    // ── The playback watcher ─────────────────────────────────────────────

    #[cfg(feature = "watcher")]
    use watcher_support::ws_server;

    /// A loopback notification WebSocket and the inputs that connect a real
    /// watcher to it.
    #[cfg(feature = "watcher")]
    mod watcher_support {
        use crate::session::supervisor::WatchInput;
        use crate::watcher::{spawn_watcher, WatchEvent, WatchFacts, WatchTarget};
        use futures_util::{SinkExt, StreamExt};
        use std::net::SocketAddr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::{mpsc, oneshot, watch};
        use tokio::time::Instant;
        use tokio_tungstenite::tungstenite::Message;

        pub(crate) fn playback_frame(value: &str) -> String {
            format!(
                r#"{{"eventData":{{"value":"{value}"}},"eventType":"WebSocketEventPlaybackState"}}"#
            )
        }

        /// The fake speaker's WebSocket end.
        pub(crate) struct WsServer {
            pub(crate) addr: SocketAddr,
            /// Frames to push after the snapshot.
            pub(crate) frames: mpsc::UnboundedSender<String>,
            /// Resolves when the watcher's connection is closed.
            pub(crate) closed: oneshot::Receiver<()>,
        }

        /// Accepts one WebSocket connection, pushes `snapshot`, then every frame
        /// sent through `WsServer::frames`, and reports when the client is gone.
        pub(crate) async fn ws_server(snapshot: Vec<String>) -> WsServer {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (frames, mut frame_rx) = mpsc::unbounded_channel::<String>();
            let (closed_tx, closed) = oneshot::channel();
            tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                for frame in snapshot {
                    ws.send(Message::text(frame)).await.unwrap();
                }
                loop {
                    tokio::select! {
                        frame = frame_rx.recv() => match frame {
                            Some(frame) => {
                                if ws.send(Message::text(frame)).await.is_err() {
                                    break;
                                }
                            }
                            None => std::future::pending().await,
                        },
                        message = ws.next() => {
                            if matches!(message, None | Some(Err(_)) | Some(Ok(Message::Close(_)))) {
                                break;
                            }
                        }
                    }
                }
                let _ = closed_tx.send(());
            });
            WsServer {
                addr,
                frames,
                closed,
            }
        }

        /// An address nothing listens on.
        pub(crate) async fn closed_addr() -> SocketAddr {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap()
        }

        /// A real watcher against `ws`, with REST pointed at a closed port.
        pub(crate) async fn real_watcher(ws: SocketAddr) -> WatchInput {
            let (event_tx, events) = mpsc::channel(16);
            let target = WatchTarget {
                ws,
                rest: closed_addr().await,
            };
            let guard = spawn_watcher(target, event_tx);
            WatchInput {
                facts: guard.facts(),
                guard: Some(guard),
                events,
                rest: target.rest,
            }
        }

        /// A watcher input without a watcher: the test publishes the facts itself.
        pub(crate) struct Injected {
            pub(crate) input: WatchInput,
            pub(crate) facts: watch::Sender<WatchFacts>,
            /// Keeps the event channel open.
            pub(crate) _events: mpsc::Sender<WatchEvent>,
        }

        pub(crate) fn injected(initial: WatchFacts, rest: SocketAddr) -> Injected {
            let (facts_tx, facts) = watch::channel(initial);
            let (events_tx, events) = mpsc::channel(16);
            Injected {
                input: WatchInput {
                    guard: None,
                    events,
                    facts,
                    rest,
                },
                facts: facts_tx,
                _events: events_tx,
            }
        }

        /// Facts of a speaker that is on and plays the session source.
        pub(crate) fn idle_facts() -> WatchFacts {
            WatchFacts {
                power: Some("on".into()),
                source_id: Some("beolink".into()),
                power_changed_at: Some(Instant::now()),
                source_changed_at: Some(Instant::now()),
                ..WatchFacts::default()
            }
        }

        /// `facts` with the power value `power`, changed now.
        pub(crate) fn with_power(mut facts: WatchFacts, power: &str) -> WatchFacts {
            facts.power = Some(power.into());
            facts.power_changed_at = Some(Instant::now());
            facts
        }

        /// `facts` with the source `source`, changed now.
        pub(crate) fn with_source(mut facts: WatchFacts, source: &str) -> WatchFacts {
            facts.source_id = Some(source.into());
            facts.source_changed_at = Some(Instant::now());
            facts
        }

        /// A REST server on loopback that answers every request with `body` and
        /// counts the requests.
        pub(crate) async fn rest_server(body: &'static str) -> (SocketAddr, Arc<AtomicUsize>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&hits);
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        return;
                    };
                    counter.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let mut request = Vec::new();
                        let mut chunk = [0u8; 512];
                        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                            match stream.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(read) => request.extend_from_slice(&chunk[..read]),
                            }
                        }
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
            });
            (addr, hits)
        }
    }

    #[cfg(feature = "watcher")]
    #[tokio::test]
    async fn watcher_pause_reaches_consumer() {
        use watcher_support::{playback_frame, real_watcher};
        let server = ws_server(vec![playback_frame("started")]).await;
        let Harness {
            prepared,
            mut events,
            closed,
            ..
        } = build(Options {
            watch: Some(real_watcher(server.addr).await),
            ..Options::default()
        })
        .await;

        server.frames.send(playback_frame("paused")).unwrap();
        assert_eq!(
            next_event(&mut events).await,
            Some(SessionEvent::PausedBySpeaker)
        );
        server.frames.send(playback_frame("started")).unwrap();
        assert_eq!(
            next_event(&mut events).await,
            Some(SessionEvent::ResumedBySpeaker)
        );

        // A pause never ends the session.
        assert!(
            tokio::time::timeout(Duration::from_millis(300), events.recv())
                .await
                .is_err(),
            "no Ended before the stop"
        );
        assert_eq!(closed.load(Ordering::SeqCst), 0, "not closed");

        prepared.handle().stop();
        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::ConsumerStop)
        );
        assert_eq!(next_event(&mut events).await, None);
        drop(prepared);
    }

    #[cfg(feature = "watcher")]
    #[tokio::test]
    async fn watcher_stopped_in_teardown() {
        use watcher_support::{playback_frame, real_watcher};
        let server = ws_server(vec![playback_frame("started")]).await;
        let Harness {
            prepared,
            mut events,
            closed,
            ..
        } = build(Options {
            watch: Some(real_watcher(server.addr).await),
            ..Options::default()
        })
        .await;
        // The watcher is connected once a frame it forwards has come through.
        server.frames.send(playback_frame("paused")).unwrap();
        assert_eq!(
            next_event(&mut events).await,
            Some(SessionEvent::PausedBySpeaker)
        );

        prepared.handle().stop();
        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::ConsumerStop)
        );
        assert_eq!(closed.load(Ordering::SeqCst), 1, "closed exactly once");
        // The teardown waited for the watcher's task to be gone, so its
        // connection is already closed when `Ended` is delivered.
        tokio::time::timeout(Duration::from_secs(1), server.closed)
            .await
            .expect("the watcher's connection closed")
            .unwrap();
        drop(prepared);
    }

    // ── Disconnect classification (Standby, SourceSwitch) ────────────────

    #[tokio::test(start_paused = true)]
    async fn classify_without_watcher_is_speaker_disconnect() {
        let Harness {
            prepared,
            mut events,
            left_tx,
            closed,
            ..
        } = build(Options::default()).await;
        let before = tokio::time::Instant::now();
        left_tx.send_replace(true);

        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::SpeakerDisconnect)
        );
        assert_eq!(
            before.elapsed(),
            Duration::ZERO,
            "no settle window without a watcher"
        );
        assert_eq!(closed.load(Ordering::SeqCst), 1);
        drop(prepared);
    }

    #[cfg(feature = "watcher")]
    use tokio::time::Instant;

    #[cfg(feature = "watcher")]
    use watcher_support::{
        closed_addr, idle_facts, injected, rest_server, with_power, with_source,
    };

    /// The classifier called directly: `facts` as the watcher holds them at the
    /// Disconnect, and a baseline of now.
    #[cfg(feature = "watcher")]
    async fn classify_now(
        facts: &mut watch::Receiver<crate::watcher::WatchFacts>,
        rest: std::net::SocketAddr,
    ) -> (EndReason, Duration) {
        let start = Instant::now();
        let reason = classify_disconnect(facts, start, rest).await;
        (reason, start.elapsed())
    }

    #[cfg(feature = "watcher")]
    #[tokio::test(start_paused = true)]
    async fn classify_standby_from_ws_power() {
        let rest = closed_addr().await;
        let (tx, mut rx) = watch::channel(idle_facts());
        let power = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(450)).await;
            tx.send_replace(with_power(idle_facts(), "networkStandby"));
            tx
        });
        let (reason, elapsed) = classify_now(&mut rx, rest).await;
        assert_eq!(reason, EndReason::Standby);
        assert!(
            elapsed >= Duration::from_millis(450) && elapsed < SETTLE_WINDOW,
            "decided when the fact arrived, got {elapsed:?}"
        );
        drop(power.await.unwrap());

        // Any other power value is no standby.
        let (tx, mut rx) = watch::channel(with_power(idle_facts(), "booting"));
        let (reason, _) = classify_now(&mut rx, rest).await;
        assert_eq!(reason, EndReason::SpeakerDisconnect);
        drop(tx);
    }

    #[cfg(feature = "watcher")]
    #[tokio::test(start_paused = true)]
    async fn classify_switch_against_baseline() {
        let rest = closed_addr().await;
        // The source change came BEFORE the Disconnect, after the baseline: it
        // is already in the facts, and no waiting is needed.
        let baseline = Instant::now();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (tx, mut rx) = watch::channel(with_source(idle_facts(), "netRadio"));
        let reason = classify_disconnect(&mut rx, baseline, rest).await;
        assert_eq!(reason, EndReason::SourceSwitch);
        assert_eq!(baseline.elapsed(), Duration::from_millis(100), "no wait");
        drop(tx);

        // The change arrives inside the window.
        let (tx, mut rx) = watch::channel(idle_facts());
        let change = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            tx.send_replace(with_source(idle_facts(), "netRadio"));
            tx
        });
        let (reason, elapsed) = classify_now(&mut rx, rest).await;
        assert_eq!(reason, EndReason::SourceSwitch);
        assert_eq!(elapsed, Duration::from_millis(40));
        drop(change.await.unwrap());

        // `beolink` after the baseline is the session source, never a switch.
        let (tx, mut rx) = watch::channel(idle_facts());
        let (reason, elapsed) = classify_now(&mut rx, rest).await;
        assert_eq!(reason, EndReason::SpeakerDisconnect);
        assert!(elapsed >= SETTLE_WINDOW, "waited the window: {elapsed:?}");
        drop(tx);
    }

    #[cfg(feature = "watcher")]
    #[tokio::test(start_paused = true)]
    async fn classify_prepare_time_source_is_no_switch() {
        let rest = closed_addr().await;
        // The speaker played a radio before the session: that source was in the
        // facts before `prepare()` returned, so it says nothing about the
        // Disconnect.
        let (tx, mut rx) = watch::channel(with_source(idle_facts(), "netRadio"));
        tokio::time::sleep(Duration::from_millis(10)).await;
        let (reason, _) = classify_now(&mut rx, rest).await;
        assert_eq!(reason, EndReason::SpeakerDisconnect);
        drop(tx);
    }

    #[cfg(feature = "watcher")]
    #[tokio::test]
    async fn classify_falls_back_to_rest_read() {
        let (rest, hits) = rest_server(r#"{"value":"networkStandby"}"#).await;
        let (tx, mut rx) = watch::channel(idle_facts());
        let (reason, elapsed) = classify_now(&mut rx, rest).await;
        assert_eq!(reason, EndReason::Standby);
        assert!(elapsed >= SETTLE_WINDOW, "waited the window: {elapsed:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "exactly one REST read");
        drop(tx);
    }

    #[cfg(feature = "watcher")]
    #[tokio::test]
    async fn classify_rest_read_on_is_speaker_disconnect() {
        let (rest, hits) = rest_server(r#"{"value":"on"}"#).await;
        let (tx, mut rx) = watch::channel(idle_facts());
        let (reason, _) = classify_now(&mut rx, rest).await;
        assert_eq!(reason, EndReason::SpeakerDisconnect);
        assert_eq!(hits.load(Ordering::SeqCst), 1, "exactly one REST read");
        drop(tx);
    }

    #[cfg(feature = "watcher")]
    #[tokio::test]
    async fn classify_makes_no_rest_read_when_a_fact_decides() {
        let (rest, hits) = rest_server(r#"{"value":"networkStandby"}"#).await;
        // The power value came after the baseline, so it decides on its own.
        let baseline = Instant::now();
        let (tx, mut rx) = watch::channel(with_power(idle_facts(), "networkStandby"));
        let reason = classify_disconnect(&mut rx, baseline, rest).await;
        assert_eq!(reason, EndReason::Standby);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 0, "no REST request");
        drop(tx);
    }

    /// A `networkStandby` that was already in the facts before the baseline (the
    /// connect-time snapshot) does not decide: the one REST reading does.
    #[cfg(feature = "watcher")]
    #[tokio::test]
    async fn classify_prepare_time_standby_power_is_not_trusted() {
        // REST says the speaker is on: a stale standby fact must not win.
        let (rest, hits) = rest_server(r#"{"value":"on"}"#).await;
        let (tx, mut rx) = watch::channel(with_power(idle_facts(), "networkStandby"));
        tokio::time::sleep(Duration::from_millis(10)).await;
        let (reason, elapsed) = classify_now(&mut rx, rest).await;
        assert_eq!(reason, EndReason::SpeakerDisconnect);
        assert!(elapsed >= SETTLE_WINDOW, "waited the window: {elapsed:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "exactly one REST read");
        drop(tx);

        // REST confirms standby: the end is still named Standby, from REST.
        let (rest, hits) = rest_server(r#"{"value":"networkStandby"}"#).await;
        let (tx, mut rx) = watch::channel(with_power(idle_facts(), "networkStandby"));
        tokio::time::sleep(Duration::from_millis(10)).await;
        let (reason, _) = classify_now(&mut rx, rest).await;
        assert_eq!(reason, EndReason::Standby);
        assert_eq!(hits.load(Ordering::SeqCst), 1, "exactly one REST read");
        drop(tx);
    }

    #[cfg(feature = "watcher")]
    #[tokio::test(start_paused = true)]
    async fn classify_window_is_bounded() {
        let source = injected(idle_facts(), closed_addr().await);
        let Harness {
            prepared,
            mut events,
            left_tx,
            closed,
            ..
        } = build(Options {
            watch: Some(source.input),
            ..Options::default()
        })
        .await;
        let before = Instant::now();
        left_tx.send_replace(true);

        // Nothing decides: the window, then one REST read that fails.
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), events.recv())
                .await
                .expect("Ended within 5 s"),
            ended(EndReason::SpeakerDisconnect)
        );
        let elapsed = before.elapsed();
        assert!(elapsed >= SETTLE_WINDOW, "waited the window: {elapsed:?}");
        assert!(
            elapsed <= SETTLE_WINDOW + Duration::from_secs(1),
            "at most the window plus the REST timeout, got {elapsed:?}"
        );
        assert_eq!(next_event(&mut events).await, None);
        assert_eq!(closed.load(Ordering::SeqCst), 1);
        drop(prepared);
    }

    #[cfg(feature = "watcher")]
    #[tokio::test(start_paused = true)]
    async fn classify_standby_through_supervisor() {
        let source = injected(idle_facts(), closed_addr().await);
        let Harness {
            prepared,
            mut events,
            left_tx,
            closed,
            ..
        } = build(Options {
            watch: Some(source.input),
            ..Options::default()
        })
        .await;
        let before = Instant::now();
        left_tx.send_replace(true);
        tokio::time::sleep(Duration::from_millis(450)).await;
        source
            .facts
            .send_replace(with_power(idle_facts(), "networkStandby"));

        assert_eq!(next_event(&mut events).await, ended(EndReason::Standby));
        assert!(before.elapsed() < SETTLE_WINDOW, "{:?}", before.elapsed());
        assert_eq!(next_event(&mut events).await, None);
        assert_eq!(closed.load(Ordering::SeqCst), 1, "closed exactly once");
        drop(prepared);
    }

    #[cfg(feature = "watcher")]
    #[tokio::test(start_paused = true)]
    async fn classify_uses_a_switch_fact_from_before_the_disconnect() {
        let source = injected(idle_facts(), closed_addr().await);
        let Harness {
            prepared,
            mut events,
            left_tx,
            closed,
            ..
        } = build(Options {
            watch: Some(source.input),
            ..Options::default()
        })
        .await;
        // The source change comes first, then the Disconnect 60 ms later.
        tokio::time::sleep(Duration::from_millis(20)).await;
        source
            .facts
            .send_replace(with_source(idle_facts(), "netRadio"));
        tokio::time::sleep(Duration::from_millis(60)).await;
        let before = Instant::now();
        left_tx.send_replace(true);

        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::SourceSwitch)
        );
        assert_eq!(before.elapsed(), Duration::ZERO, "decided at once");
        assert_eq!(closed.load(Ordering::SeqCst), 1);
        drop(prepared);
    }

    #[cfg(feature = "watcher")]
    #[tokio::test]
    async fn classify_stops_rtp_during_the_window() {
        let source = injected(idle_facts(), closed_addr().await);
        let Harness {
            prepared,
            mut events,
            receiver,
            left_tx,
            ..
        } = build(Options {
            watch: Some(source.input),
            ..Options::default()
        })
        .await;
        let running = tokio::spawn(prepared.start(endless()));
        let mut buf = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(1), receiver.recv(&mut buf))
            .await
            .expect("a datagram within 1 s")
            .unwrap();
        left_tx.send_replace(true);

        // The settle window is still running; the sender is already gone.
        tokio::time::sleep(Duration::from_millis(100)).await;
        drain(&receiver);
        let received = datagrams_within(&receiver, Duration::from_millis(200)).await;
        assert_eq!(received, 0, "no RTP while the cause is looked up");

        let result = tokio::time::timeout(Duration::from_secs(3), running)
            .await
            .expect("start returns")
            .unwrap();
        assert!(
            matches!(result, Ok(EndReason::SpeakerDisconnect)),
            "{result:?}"
        );
        assert_eq!(next_event(&mut events).await, Some(SessionEvent::Started));
    }

    /// A fact from the watcher alone, with no Disconnect from the speaker, never
    /// ends the session: the speaker's Disconnect is the end, and the watcher
    /// only names its cause.
    #[cfg(feature = "watcher")]
    #[tokio::test(start_paused = true)]
    async fn watcher_detected_end() {
        let source = injected(idle_facts(), closed_addr().await);
        let Harness {
            prepared,
            mut events,
            closed,
            ..
        } = build(Options {
            watch: Some(source.input),
            ..Options::default()
        })
        .await;
        source
            .facts
            .send_replace(with_power(idle_facts(), "networkStandby"));
        source
            .facts
            .send_replace(with_source(idle_facts(), "netRadio"));

        assert!(
            tokio::time::timeout(Duration::from_secs(30), events.recv())
                .await
                .is_err(),
            "a watcher fact alone must not end the session"
        );
        assert_eq!(closed.load(Ordering::SeqCst), 0, "not closed");

        prepared.handle().stop();
        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::ConsumerStop)
        );
        drop(prepared);
    }

    /// Pause and resume events come from the watcher only: a session that was
    /// not prepared with `watch_playback` never emits them.
    #[tokio::test]
    async fn pause_events_absent_without_watch_playback() {
        let Harness {
            prepared,
            mut events,
            receiver,
            ..
        } = build(Options::default()).await;
        let handle = prepared.handle();
        let running = tokio::spawn(prepared.start(endless()));
        let mut buf = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(1), receiver.recv(&mut buf))
            .await
            .expect("a datagram within 1 s")
            .unwrap();
        assert_eq!(next_event(&mut events).await, Some(SessionEvent::Started));

        // One second of streaming: no pause or resume event, nothing at all.
        assert!(
            tokio::time::timeout(Duration::from_secs(1), events.recv())
                .await
                .is_err(),
            "no event without watch_playback"
        );

        handle.stop();
        assert_eq!(
            next_event(&mut events).await,
            ended(EndReason::ConsumerStop)
        );
        let result = running.await.unwrap();
        assert!(matches!(result, Ok(EndReason::ConsumerStop)), "{result:?}");
    }
}
