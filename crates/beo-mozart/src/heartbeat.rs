//! Heartbeat TCP stream for Beolink Multiroom sessions.
//!
//! After the speaker's `session-request`, the library opens a TCP connection to
//! speaker port 1234, sends one `0x0A` byte at once and then one every 5
//! seconds. The reference capture shows the same traffic from the native leader
//! (15 bytes, intervals of 4.98 to 5.02 s). What the speaker does with the
//! heartbeat is not determined (docs/heartbeat.md, "Purpose"); live sessions
//! also worked without it, so the library's heartbeat is not shown to be
//! required.
//!
//! ## Connection
//!
//! Connect to `speaker_ip:1234`. In the capture the listener accepts the
//! connection and sends no data on it. Send one `0x0A` byte immediately, then
//! one `0x0A` every 5 seconds.
//!
//! ## FIN behavior
//!
//! An undated development note in this source says the speaker sends a TCP FIN
//! after the first byte and that this is normal (docs/heartbeat.md, "FIN
//! Behavior", quotes it). The reference capture shows no FIN from the listener
//! on the heartbeat connection. The library never reads from the socket after
//! the initial write, so it does not see a FIN, and it stops only on a **write
//! error** (code-derived).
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
    /// An undated development note says the speaker sends a TCP FIN after the
    /// first byte; the reference capture does not show this on the heartbeat
    /// connection (docs/heartbeat.md, "FIN Behavior"). The function does **not**
    /// read from the socket at any point, so it never sees a FIN, and it exits
    /// only on a **write error** (code-derived).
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
        // NOTE: the library never calls read(). An undated development note says
        // the speaker sends a TCP FIN after the first byte, which a read() would
        // report as EOF; not reading means a FIN is not seen and writing continues.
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
