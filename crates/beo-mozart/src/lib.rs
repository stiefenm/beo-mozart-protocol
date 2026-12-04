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
//!
//! ## Feature flags
//!
//! | Feature | Default | Description |
//! |---------|---------|-------------|
//! | `codec-lc3plus` | yes | Builds the `liblc3-sys` FFI crate (a C build of google/liblc3 with LC3plus; needs a C compiler) and enables the `codec` module: `Lc3PlusEncoder` (mono) and `Lc3PlusStereoEncoder` (312-byte stereo payload). If you bring your own encoder, set `default-features = false`. |
//! | `tokio` | no | Enables async `run_*` networking functions (requires tokio runtime) |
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
//! beo-mozart = { git = "https://github.com/stiefenm/beo-mozart-protocol", tag = "v0.2.1", default-features = false, features = ["tokio"] }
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
//! Two examples live in `crates/beo-mozart/examples/`:
//!
//! - `cargo run --release -p beo-mozart --features tokio --example session -- <speaker_ip> <speaker_jid> <seconds>`
//!   runs a full session and streams silence.
//! - `cargo run -p beo-mozart --example discover` browses mDNS for
//!   `_beocore._tcp` for 10 seconds.
//!
//! The protocol documentation is in `docs/` of the repository.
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
