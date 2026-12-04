//! `beo-mozart` — Beolink Multiroom protocol library.
//!
//! This crate provides protocol-level builders and async runners for all
//! Beolink Multiroom wire formats used by Bang & Olufsen Mozart platform
//! speakers. It covers SPTP clock synchronisation, PTP master behaviour,
//! XMPP session establishment, RTP/BEDE audio transport, mDNS advertisement,
//! and heartbeat keepalive.
//!
//! ## Modules
//!
//! - [`clock`] — `BridgeClock`: monotonic PTP clock with SPTP packed-timestamp encoding
//! - [`sptp`] — SPTP packet builders (`build_sptp_sync`, `build_sptp_follow_up`) and async responder
//! - [`ptp_master`] — PTP master clock, grandmaster epoch observation, announce/sync/delay-resp builders
//! - [`xmpp`] — XMPP/Beocore stanza builders and async session runner
//! - [`rtp_bede`] — RTP/BEDE audio packet assembly and async sender
//! - [`mdns`] — mDNS service advertisement and discovery
//! - [`heartbeat`] — Heartbeat TCP keepalive
//! - [`session`] — Session orchestrator coordinating all protocol modules
//!
//! ## Feature flags
//!
//! | Feature | Default | Description |
//! |---------|---------|-------------|
//! | `codec-lc3plus` | yes | Enables LC3plus HR codec via `liblc3-sys` FFI crate |
//! | `tokio` | no | Enables async `run_*` networking functions (requires tokio runtime) |
//! | `pcap-tests` | no | Enables pcap + etherparse for pcap replay integration tests |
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
#[derive(Debug, Error)]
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
