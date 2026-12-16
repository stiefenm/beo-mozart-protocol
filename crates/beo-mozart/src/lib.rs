//! `beo-mozart` — Beolink Multiroom protocol library.
//!
//! This crate provides protocol-level builders and async runners for all
//! Beolink Multiroom wire formats used by Bang & Olufsen Mozart platform
//! speakers. It covers SPTP clock synchronisation, PTP master behaviour,
//! XMPP session establishment, RTP/BEDE audio transport, mDNS advertisement,
//! and the one-byte heartbeat stream on TCP port 1234 (its purpose is
//! undetermined).
//!
//! ## Modules
//!
//! - [`clock`] — `BridgeClock`: monotonic PTP clock with SPTP packed-timestamp encoding
//! - [`sptp`] — SPTP packet builders (`build_sptp_sync`, `build_sptp_follow_up`) and async responder
//! - [`ptp_master`] — PTP master clock, grandmaster epoch observation, announce/sync/delay-resp builders
//! - [`xmpp`] — XMPP/Beocore stanza builders and async session runner
//! - [`rtp_bede`] — RTP/BEDE audio packet assembly and async sender
//! - `codec` — LC3plus HR encoders, mono and dual-mono stereo (feature `codec-lc3plus`)
//! - [`mdns`] — mDNS service advertisement and discovery
//! - [`heartbeat`] — One-byte TCP heartbeat stream on port 1234 (purpose undetermined)
//! - [`session`] — Session orchestrator coordinating all protocol modules
//! - [`timing`] — `SessionTimeline`: first-write-wins marks of the session-start steps (std only)
//!
//! ## Feature flags
//!
//! | Feature | Default | Description |
//! |---------|---------|-------------|
//! | `codec-lc3plus` | yes | Builds the `liblc3-sys` FFI crate (a C build of google/liblc3 with LC3plus; needs a C compiler) and enables the `codec` module: `Lc3PlusEncoder` (mono) and `Lc3PlusStereoEncoder` (312-byte stereo payload). If you bring your own encoder, set `default-features = false`. |
//! | `tokio` | no | Enables async `run_*` networking functions (requires tokio runtime) |
//! | `watcher` | no | Requires `tokio`. Adds tokio-tungstenite, futures-util and serde_json and compiles in the opt-in playback-state watcher, which a session switches on per session. Without it the crate gains no new dependency. |
//! | `pcap-tests` | no | Enables pcap + etherparse for pcap replay integration tests |
//!
//! ## Getting started
//!
//! The crate is not on crates.io. Depend on it as a git dependency pinned to the
//! release tag (`session::Session` needs the `tokio` feature, and your own code
//! needs a tokio runtime):
//!
//! ```toml
//! [dependencies]
//! beo-mozart = { git = "https://github.com/stiefenm/beo-mozart-protocol", tag = "v0.3.0", default-features = false, features = ["tokio"] }
//! ```
//!
//! `session::SessionConfig` is `#[non_exhaustive]`, so build it with
//! `SessionConfig::new` and then set its fields.
//!
//! `session::Session::run_with_source` takes a closure that returns one 312-byte
//! dual-mono LC3plus frame (two 156-byte halves, 10 ms of audio) per call; an
//! empty `Vec` ends the stream. With the `codec-lc3plus` feature,
//! `codec::Lc3PlusStereoEncoder` produces that frame from 960 interleaved 16-bit
//! samples; add `"codec-lc3plus"` to `features` to use it, or produce the frames
//! with your own LC3plus encoder.
//!
//! ## Prepare, events and stop
//!
//! `Session::run_with_source` does everything in one call. To separate the setup
//! from the first audio, to watch what the speaker does and to end the session
//! from another task, use `Session::prepare`:
//!
//! - `prepare()` runs the session steps up to the speaker's `session-request`
//!   and returns a `PreparedSession` and a `SessionEvents` receiver. No RTP
//!   packet is sent yet, and the library puts no timeout on the prepared
//!   session.
//! - `PreparedSession::handle()` returns a cloneable `SessionHandle`;
//!   `SessionHandle::stop()` ends the session from any task.
//! - `PreparedSession::start(source)` sends the audio and returns the
//!   `EndReason` when the session ends.
//! - The event receiver is a bounded channel of 64. `SessionEvent::Ended` is
//!   always the last event and the channel closes after it. Events are
//!   advisory: a pause by the speaker never ends the session. Dropping the
//!   `PreparedSession` or the `start()` future means stop, best effort.
//! - `PausedBySpeaker`, `ResumedBySpeaker` and the end reasons `Standby` and
//!   `SourceSwitch` need the opt-in watcher: the crate feature `watcher` plus
//!   `SessionConfig::watch_playback`. Without the feature, `prepare()` returns
//!   an `InvalidInput` error when `watch_playback` is set.
//!
//! ```rust,no_run
//! # #[cfg(feature = "tokio")]
//! # async fn example() -> Result<(), beo_mozart::BeoMozartError> {
//! use beo_mozart::rtp_bede::SILENCE_FRAME;
//! use beo_mozart::session::{EndReason, Session, SessionConfig, SessionEvent};
//!
//! let mut config = SessionConfig::new(
//!     "192.168.1.20",
//!     "my-bridge",
//!     "2738.0000001.87654321@products.bang-olufsen.com",
//! );
//! // Needs the `watcher` feature; without it prepare() fails with InvalidInput.
//! config.watch_playback = false;
//! let session = Session::new(config);
//!
//! // Runs the session steps up to the speaker's session-request. No RTP yet.
//! let (prepared, mut events) = session.prepare().await?;
//!
//! // A clone of the handle can end the session from any task.
//! let handle = prepared.handle();
//! let on_stop_button = move || handle.stop();
//! # let _ = &on_stop_button;
//!
//! // Read the events in their own task. SessionEvent is #[non_exhaustive],
//! // so the match needs a wildcard arm.
//! tokio::spawn(async move {
//!     while let Some(event) = events.recv().await {
//!         match event {
//!             SessionEvent::Started => println!("first RTP packet taken for sending"),
//!             SessionEvent::PausedBySpeaker => println!("speaker paused (advisory)"),
//!             SessionEvent::ResumedBySpeaker => println!("speaker resumed"),
//!             SessionEvent::Ended { reason } => println!("ended: {reason:?}"),
//!             _ => {}
//!         }
//!     }
//! });
//!
//! // Later, when the audio is ready: 10 s of dual-mono silence, then the
//! // source ends with an empty Vec.
//! let mut frames_left = 1000;
//! let source = move || {
//!     if frames_left == 0 {
//!         return Vec::new();
//!     }
//!     frames_left -= 1;
//!     let mut frame = Vec::with_capacity(312);
//!     frame.extend_from_slice(&SILENCE_FRAME);
//!     frame.extend_from_slice(&SILENCE_FRAME);
//!     frame
//! };
//! match prepared.start(source).await? {
//!     EndReason::ConsumerStop => println!("stopped through the handle"),
//!     EndReason::SourceEnded => println!("the source ended"),
//!     other => println!("the speaker ended the session: {other:?}"),
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Two examples live in `crates/beo-mozart/examples/`:
//!
//! - `cargo run --release -p beo-mozart --features tokio --example session -- <speaker_ip> <speaker_jid> <seconds> [--hold <secs>] [--stop-at <secs>] [--watch]`
//!   prepares and starts a full session and streams silence. `--hold` waits
//!   before `start()`, `--stop-at` calls `SessionHandle::stop`, and `--watch`
//!   sets `watch_playback` (build with `--features tokio,watcher`). It prints
//!   one `event:` line per session event and an `end_reason:` line.
//! - `cargo run -p beo-mozart --example discover` browses mDNS for
//!   `_beocore._tcp` for 10 seconds.
//!
//! The protocol documentation is in `docs/` of the repository; the live
//! evidence for hold, takeover, end reasons and event timing is in section 20 of
//! `docs/session-flow.md`.
//!
//! ## Quick start
//!
//! ```rust
//! use beo_mozart::clock::BridgeClock;
//! // Create a clock anchored to epoch 0 (for demonstration).
//! let clock = BridgeClock::new(0);
//! let ptp_ns = clock.get_ptp_ns();
//! assert!(ptp_ns >= 0);
//! ```
//!
//! ```rust
//! use beo_mozart::sptp::build_sptp_sync;
//! let pkt = build_sptp_sync(0, 0);
//! assert_eq!(pkt.len(), 44);
//! ```

use thiserror::Error;

pub mod clock;
#[cfg(feature = "codec-lc3plus")]
pub mod codec;
pub mod heartbeat;
pub mod mdns;
pub mod ptp_master;
pub mod rtp_bede;
pub mod session;
pub mod sptp;
pub mod timing;
#[cfg(feature = "watcher")]
pub(crate) mod watcher;
pub mod xmpp;

/// Crate-level error type for `beo-mozart`.
///
/// All public `run_*` functions and protocol operations return
/// `Result<_, BeoMozartError>`. Use `thiserror`'s `#[from]` derives
/// to convert lower-level errors without losing source context.
///
/// The enum is `#[non_exhaustive]`: a `match` on it outside this crate needs a
/// wildcard arm (`_ => ...`). Later versions can add variants without a breaking
/// release.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BeoMozartError {
    /// I/O error from the operating system (socket bind, send, recv, etc.).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// A required UDP port could not be bound (typically already in use).
    ///
    /// Kept separate from [`BeoMozartError::Io`] so callers can name the port
    /// and the likely culprits instead of showing a bare "address in use".
    #[error(
        "cannot bind UDP port {port}: {source} (is another PTP/SPTP process such as ptp4l, beo-sniff or a second beo-stream running?)"
    )]
    Bind {
        /// The UDP port that could not be bound.
        port: u16,
        /// The underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// XMPP session negotiation failed.
    #[error("XMPP session failed: {0}")]
    XmppSession(String),

    /// Codec error (LC3plus encoding/decoding failure).
    #[error("codec error: {0}")]
    Codec(String),

    /// mDNS daemon error.
    #[error("mDNS error: {0}")]
    Mdns(String),
}
