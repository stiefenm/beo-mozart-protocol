//! Heartbeat TCP keepalive for Beolink Multiroom sessions.
//!
//! After a Beolink session is established (speaker sends `session-request`),
//! the leader must maintain a TCP keepalive connection to the speaker.
//! A single byte `0x0A` is sent every 5 seconds to signal session health.
//!
//! ## Connection
//!
//! Connect to `speaker_ip:1234`. The speaker accepts the connection without
//! any protocol negotiation. Send one `0x0A` byte immediately, then one
//! `0x0A` every 5 seconds.
//!
//! ## FIN behavior (critical)
//!
//! After receiving the initial `0x0A`, the speaker **sends a TCP FIN** to
//! close its write direction. This is **normal** — it does not indicate an
//! error or that the connection should be closed. The connection remains in a
//! half-closed state (speaker write-closed, leader write-open) and continues
//! to function for outgoing heartbeat writes.
//!
//! **Do NOT** read from the socket after the initial write. A `read()` call
//! would return 0 (EOF from the speaker FIN) and incorrectly appear as a
//! connection error. The implementation only drives writes and only exits on
//! a **write error**.
//!
//! ## Lifecycle
//!
//! The heartbeat runs from `session-request` until the session ends or the
//! write fails. If the initial connection is refused, the session may
//! continue without a heartbeat.

use std::time::Duration;

// ── Constants ─────────────────────────────────────────────────────────────

/// The heartbeat byte value sent every [`HEARTBEAT_INTERVAL`].
pub const HEARTBEAT_BYTE: u8 = 0x0A;

/// TCP port on the speaker that accepts heartbeat connections.
pub const HEARTBEAT_PORT: u16 = 1234;

/// Interval between successive heartbeat writes.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);

// ── Async runner (tokio feature) ──────────────────────────────────────────

#[cfg(feature = "tokio")]
pub use tokio_impl::run_heartbeat;

#[cfg(feature = "tokio")]
mod tokio_impl {
    use super::*;
    use crate::BeoMozartError;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;
    use tracing::{info, warn};

    /// Maintain a heartbeat TCP connection to `speaker_ip:1234`.
    ///
    /// Connects to the speaker, sends the initial [`HEARTBEAT_BYTE`], then
    /// sends [`HEARTBEAT_BYTE`] every [`HEARTBEAT_INTERVAL`] until a write
    /// error occurs.
    ///
    /// # FIN behavior
    ///
    /// The speaker sends a TCP FIN after receiving the first byte. This is
    /// **expected and normal**. The function does **not** read from the socket
    /// at any point — reading would see EOF (from the FIN) and incorrectly
    /// terminate the heartbeat. The function exits only on a **write error**.
    ///
    /// # Errors
    ///
    /// Returns [`BeoMozartError::Io`] if the initial TCP connection fails.
    /// Write errors after the initial connection cause the function to return
    /// `Ok(())` (heartbeat terminated gracefully — session should be torn down
    /// by the caller).
    pub async fn run_heartbeat(speaker_ip: &str) -> Result<(), BeoMozartError> {
        let target = format!("{}:{}", speaker_ip, HEARTBEAT_PORT);
        let mut stream = TcpStream::connect(&target)
            .await
            .map_err(BeoMozartError::Io)?;
        info!("heartbeat connected to {}", target);

        // Send initial heartbeat byte.
        if stream.write_all(&[HEARTBEAT_BYTE]).await.is_err() {
            // Initial write failed; return without error — caller may continue session.
            warn!("heartbeat: initial write to {} failed", target);
            return Ok(());
        }

        // Loop: sleep, then write. Exit on write error only.
        // NOTE: do NOT call read() — the speaker sends TCP FIN after the first
        // byte, so any read() would return 0 (EOF) and falsely signal connection
        // loss. We deliberately ignore the speaker's FIN and continue writing.
        loop {
            tokio::time::sleep(HEARTBEAT_INTERVAL).await;
            if stream.write_all(&[HEARTBEAT_BYTE]).await.is_err() {
                // Write error means the connection is truly gone.
                break;
            }
        }

        Ok(())
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_heartbeat_byte_is_0x0a() {
        assert_eq!(
            HEARTBEAT_BYTE, 0x0A,
            "HEARTBEAT_BYTE must be 0x0A. Got: {:#04x}",
            HEARTBEAT_BYTE
        );
    }

    #[test]
    fn test_heartbeat_port_is_1234() {
        assert_eq!(
            HEARTBEAT_PORT, 1234,
            "HEARTBEAT_PORT must be 1234. Got: {}",
            HEARTBEAT_PORT
        );
    }

    #[test]
    fn test_heartbeat_interval_is_5_seconds() {
        assert_eq!(
            HEARTBEAT_INTERVAL,
            Duration::from_secs(5),
            "HEARTBEAT_INTERVAL must be 5 seconds. Got: {:?}",
            HEARTBEAT_INTERVAL
        );
    }
}
