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
//! All networking functions are behind the `tokio` feature.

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
    /// Default: 3.0 s (code). Live tests on a Beosound Level on 2026-11-30 and
    /// 2026-12-01 started cleanly with a 2 s or 3 s preroll, and without one the
    /// first 1 to 1.5 s of the first stream after an idle gap was chopped
    /// (docs/sptp-clock.md, "Convergence Behavior"). The native leader in the
    /// reference capture sends no preroll. How short a preroll can be is not
    /// established. [`Session::run_with_source`] sends this much dual-mono
    /// silence before the caller's audio.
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
    /// measured (at least about 250 ms if every late packet of the reference
    /// session was played; docs/rtp-bede.md, Render Delay Compensation). A negative
    /// lead larger in magnitude than L makes packets arrive after their play time,
    /// with dropouts or silence as the expected result. No negative lead has been
    /// sent to a speaker, so this is untested. Whether the audible output moves by
    /// `lead_ms`, and whether a lead reduces stutter, has not been measured: six
    /// alternating 0 / 250 ms runs on a Beosound Level on 2026-11-30 showed no clear
    /// effect on onset stutter.
    ///
    /// ```rust
    /// use beo_mozart::session::SessionConfig;
    /// let mut config = SessionConfig::new("192.168.1.10", "BeoBridge", "6476.0000001.12345678@products.bang-olufsen.com");
    /// // Stamp every packet 120 ms after its send time.
    /// config.lead_ms = 120;
    /// // Or 120 ms before it (untested on hardware).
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
}

impl SessionConfig {
    /// Create a new `SessionConfig` with sensible defaults.
    ///
    /// - `epoch_ns`: `None` (observe the current grandmaster)
    /// - `preroll_secs`: 3.0 (3 seconds silence preroll)
    /// - `render_delay_ms`: 0 (deprecated)
    /// - `lead_ms`: 0 (no playout lead)
    /// - `mdns_backend`: `MdnsBackend::Auto` (avahi-daemon when reachable,
    ///   mdns-sd otherwise)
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
        }
    }

    /// `lead_ms` if it lies within [`crate::rtp_bede::MIN_LEAD_MS`] to
    /// [`crate::rtp_bede::MAX_LEAD_MS`], otherwise an `InvalidInput` error (never
    /// clamped; same rule as `beo-stream --lead-ms`).
    #[cfg_attr(not(feature = "tokio"), allow(dead_code))]
    fn checked_lead_ms(&self) -> Result<i32, crate::BeoMozartError> {
        use crate::rtp_bede::{MAX_LEAD_MS, MIN_LEAD_MS};
        if MIN_LEAD_MS <= self.lead_ms && i64::from(self.lead_ms) <= i64::from(MAX_LEAD_MS) {
            Ok(self.lead_ms)
        } else {
            Err(crate::BeoMozartError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "SessionConfig::lead_ms must be between {MIN_LEAD_MS} and {MAX_LEAD_MS} ms, got {}",
                    self.lead_ms
                ),
            )))
        }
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
pub fn with_preroll<F>(frames: usize, mut source: F) -> impl FnMut() -> Vec<u8>
where
    F: FnMut() -> Vec<u8>,
{
    let mut remaining = frames;
    move || {
        if remaining > 0 {
            remaining -= 1;
            let mut stereo = Vec::with_capacity(2 * crate::rtp_bede::SILENCE_FRAME.len());
            stereo.extend_from_slice(&crate::rtp_bede::SILENCE_FRAME);
            stereo.extend_from_slice(&crate::rtp_bede::SILENCE_FRAME);
            stereo
        } else {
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

/// Resolves when the speaker has sent a Disconnect; never resolves otherwise.
#[cfg(feature = "tokio")]
async fn speaker_disconnected(mut left: tokio::sync::watch::Receiver<bool>) {
    if left.wait_for(|left| *left).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Step 6 of `Session::run_with_source`: send `config.preroll_secs` of silence,
/// then `payload_source`, with `config.lead_ms` as the playout lead.
///
/// Returns `InvalidInput` before sending anything when the lead is out of range.
/// With a lead of 0 the output is byte-identical to `rtp_bede::run_rtp_sender`:
/// that is `run_rtp_sender_with_lead` with a lead of 0, and it runs the same core
/// as `run_rtp_sender_with_lead_signed`.
#[cfg(feature = "tokio")]
async fn stream_rtp<F: FnMut() -> Vec<u8>>(
    config: &SessionConfig,
    socket: &tokio::net::UdpSocket,
    target: std::net::SocketAddr,
    clock: std::sync::Arc<crate::clock::BridgeClock>,
    render_delay_ms: u32,
    payload_source: F,
) -> Result<(), crate::BeoMozartError> {
    let lead_ms = config.checked_lead_ms()?;
    // Silence preroll: `preroll_secs` of dual-mono silence (10 ms frames)
    // before the caller's audio.
    let preroll = preroll_frames(config.preroll_secs);
    tracing::info!(
        step = ?SessionStep::StartRtp,
        preroll_frames = preroll,
        lead_ms,
        "Session: sending silence preroll"
    );
    crate::rtp_bede::run_rtp_sender_with_lead_signed(
        socket,
        target,
        clock,
        render_delay_ms,
        lead_ms,
        crate::rtp_bede::SSRC,
        with_preroll(preroll, payload_source),
    )
    .await
}

/// Session orchestrator that runs the Beolink Multiroom steps in order
/// (see [`SessionStep`]).
///
/// Create with [`Session::new`], then call [`Session::run_with_source`] to
/// stream your own audio, or [`Session::run`] to stream silence. Both end the
/// session the same way: [`Session::run_with_source`] returns when the source
/// signals end of stream or the speaker sends a Disconnect, and then closes
/// the XMPP session with a Disconnect. Requires the `tokio` feature.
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
#[cfg(feature = "tokio")]
pub struct Session {
    config: SessionConfig,
}

#[cfg(feature = "tokio")]
impl Session {
    /// Create a new session with the given configuration.
    pub fn new(config: SessionConfig) -> Self {
        Self { config }
    }

    /// Run the session, streaming endless dual-mono silence.
    ///
    /// Equivalent to [`Session::run_with_source`] with a source that never
    /// ends, so it returns only when the speaker sends a Disconnect (after
    /// which the XMPP session is closed) or when a step fails. Dropping the
    /// future also ends the session, but without a Disconnect: the XMPP
    /// connections are shut down and the background tasks are aborted.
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
    /// Each call of `payload_source` returns one 312-byte dual-mono LC3plus
    /// frame (10 ms); an empty `Vec` ends the stream. `config.preroll_secs` of
    /// silence is sent before the first call. Each step is logged with
    /// [`tracing::info`]. The PTP master, SPTP responder and heartbeat tasks
    /// run in the background and are aborted when the method returns. The PTP
    /// master and SPTP responder end the run with their error if they fail (they
    /// tolerate transient I/O errors and give up only after a long run of
    /// consecutive failures); a heartbeat failure is logged and the session
    /// continues.
    ///
    /// # Step order
    ///
    /// 1. `AdvertiseMdns`: advertise `_beocore._tcp` / `_bangolufsen._tcp`
    ///    with `config.mdns_backend` (`mdns::advertise_services_with`, run on
    ///    tokio's blocking pool because it blocks for up to about one second)
    /// 2. `InitClock`: bind the PTP sockets, then use `config.epoch_ns` or
    ///    observe the current grandmaster (5 s, falling back to
    ///    `DEFAULT_EPOCH_NS`)
    /// 3. `StartPtp`: spawn the PTP master, wait 2 s for BMCA propagation
    /// 4. `StartSptp`: spawn the SPTP Delay_Req responder
    /// 5. `StartXmpp`: bidirectional XMPP handshake
    /// 6. `StartHeartbeat`: spawn the TCP heartbeat (port 1234)
    /// 7. `StartRtp`: RTP/BEDE sender
    ///    (`rtp_bede::run_rtp_sender_with_lead_signed`) with `config.lead_ms` as
    ///    the playout lead, `config.preroll_secs` of silence first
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
    /// # Signals
    ///
    /// The library installs no signal handler. To end a stream on SIGINT or
    /// SIGTERM, handle the signal in your program and make `payload_source`
    /// return an empty `Vec`: the method then closes the XMPP session (sending
    /// the Disconnect) and drops the mDNS advertisement last, which withdraws
    /// it. A process that a signal ends without a handler runs no destructor
    /// and sends no Disconnect; on Linux the avahi publishers still get
    /// SIGTERM from the kernel and withdraw (see
    /// [`crate::mdns::MdnsAdvertisement`]), while the mdns-sd backend sends no
    /// goodbye.
    pub async fn run_with_source<F>(&self, payload_source: F) -> Result<(), crate::BeoMozartError>
    where
        F: FnMut() -> Vec<u8> + Send,
    {
        use std::sync::Arc;
        use std::time::Duration;
        use tracing::{info, warn};

        use crate::clock::BridgeClock;
        use crate::heartbeat;
        use crate::mdns;
        use crate::ptp_master;
        use crate::sptp;
        use crate::xmpp;
        use crate::BeoMozartError;

        // An out-of-range lead stops the run before anything is advertised,
        // bound or sent.
        self.config.checked_lead_ms()?;

        // ── Step 0: AdvertiseMdns ─────────────────────────────────────────
        info!(step = ?SessionStep::AdvertiseMdns, "Session: advertising mDNS services");
        let our_jid = mdns::generate_jid();
        // Held to the end of the run: dropping it withdraws the advertisement
        // (avahi publishers terminated, or the mdns-sd goodbyes). It is declared
        // first so it is dropped last, after `xmpp_session.close()` has sent the
        // Disconnect, and the speaker does not see this run's service vanish
        // before the session has ended. Without the withdrawal the speaker keeps
        // this run's JID cached and keeps connecting to it.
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
        let clock = Arc::new(BridgeClock::new(epoch_ns));
        info!(step = ?SessionStep::InitClock, epoch_ns, "Session: clock initialised");

        // Background tasks (PTP master, SPTP responder, heartbeat) end with the run.
        let mut background = AbortOnDrop(Vec::new());

        // ── Step 2: StartPtp ─────────────────────────────────────────────
        info!(step = ?SessionStep::StartPtp, "Session: spawning PTP master");
        let speaker_ip_ptp = self.config.speaker_ip.clone();
        let clock_ptp = clock.clone();
        // The handle is kept so an unexpected exit of the clock task ends the run with an
        // error (the abort handle in `background` still stops it when the run ends).
        let mut ptp_task = tokio::spawn(async move {
            ptp_master::run_ptp_master_on(ptp_sockets, speaker_ip_ptp, clock_ptp).await
        });
        background.0.push(ptp_task.abort_handle());
        // Wait 2 s for BMCA propagation. This is the library's choice (code-derived):
        // that a speaker must see us as master before it accepts the XMPP session
        // is not shown.
        tokio::time::sleep(Duration::from_secs(2)).await;
        info!(step = ?SessionStep::StartPtp, "Session: PTP master running");

        // ── Step 3: StartSptp (the library starts it BEFORE XMPP) ──────────
        // Bind first so a conflict on UDP 3195 stops the run here.
        info!(step = ?SessionStep::StartSptp, "Session: spawning SPTP responder");
        let sptp_socket = sptp::bind_sptp_socket().await?;
        let clock_sptp = clock.clone();
        let mut sptp_task =
            tokio::spawn(async move { sptp::run_sptp_responder_on(sptp_socket, clock_sptp).await });
        background.0.push(sptp_task.abort_handle());
        info!(step = ?SessionStep::StartSptp, "Session: SPTP responder spawned");

        // ── Step 4: StartXmpp ─────────────────────────────────────────────
        info!(step = ?SessionStep::StartXmpp, "Session: starting XMPP session");
        let xmpp_session =
            xmpp::start_xmpp_session(&self.config.speaker_ip, &our_jid, &self.config.speaker_jid)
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

        // ── Step 6: StartRtp ──────────────────────────────────────────────
        info!(step = ?SessionStep::StartRtp, "Session: starting RTP sender");

        // Build the target from the parsed IP and port (correct for IPv6 as well).
        let receiver_ip: std::net::IpAddr =
            xmpp_info
                .receiver_address
                .parse()
                .map_err(|e: std::net::AddrParseError| {
                    BeoMozartError::XmppSession(format!("invalid receiver address: {}", e))
                })?;
        let target_addr = std::net::SocketAddr::new(receiver_ip, xmpp_info.receiver_port);

        let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;

        // With lead 0 this is byte-identical to `rtp_bede::run_rtp_sender` (same
        // core as `rtp_bede::run_rtp_sender_with_lead_signed`).
        let sender = stream_rtp(
            &self.config,
            &socket,
            target_addr,
            clock.clone(),
            render_delay_ms,
            payload_source,
        );
        let result = tokio::select! {
            r = sender => r,
            _ = speaker_disconnected(xmpp_session.speaker_left()) => {
                info!(step = ?SessionStep::StartRtp, "Session: speaker sent Disconnect, ending stream");
                Ok(())
            }
            r = &mut ptp_task => Err(clock_task_exit("PTP master", r)),
            r = &mut sptp_task => Err(clock_task_exit("SPTP responder", r)),
        };

        // End the XMPP session (Disconnect unless the speaker already left);
        // a close error must not mask the sender result.
        if let Err(e) = xmpp_session.close().await {
            warn!("XMPP session close failed: {}", e);
        }

        info!(step = ?SessionStep::StartRtp, "Session: RTP sender finished");
        result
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

    #[test]
    fn test_session_config_default_preroll_secs() {
        let config = SessionConfig::new("192.168.1.10", "TestSpeaker", TEST_JID);
        assert!(
            (config.preroll_secs - 3.0).abs() < f64::EPSILON,
            "Default preroll_secs must be 3.0, got {}",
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
                &config,
                &socket,
                receiver_addr,
                clock.clone(),
                0,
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
                &config,
                &socket,
                receiver_addr,
                Arc::new(BridgeClock::new(1_000_000_000)),
                0,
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
}
