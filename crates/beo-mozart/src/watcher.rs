//! Opt-in playback-state watcher (feature `watcher`).
//!
//! The speaker announces playback, power and source changes on a plain
//! notification WebSocket at `ws://<speaker>:9339/`. Right after the connection
//! opens it pushes a snapshot of its whole state as ordinary events, and live
//! changes follow in the same shape. This module reads that channel and turns
//! pause and resume of the stream into [`WatchEvent`]s.
//!
//! The design is a pure state machine with thin I/O adapters:
//!
//! - [`WatchState::observe`] is the single decision point. It takes an
//!   [`Observation`] and says whether it is a pause or a resume.
//! - The WebSocket adapter turns every text frame, the connect-time snapshot
//!   included, into an [`Observation`]. The REST adapter does the same with the
//!   body of `GET /api/v1/playback/state`. No adapter emits events itself.
//!
//! While the WebSocket is down or cannot connect, the watcher polls the REST
//! playback state every 500 ms and reconnects the WebSocket with a backoff of
//! 0.5 s, doubling to 5 s and reset by the first frame of a connection. It
//! stops polling once the WebSocket is up again. A ping every 15 s with a 10 s
//! answer window catches a half-open socket.
//!
//! The REST adapter is a minimal HTTP/1.1 GET on a plain TCP stream: one of
//! two fixed paths, `Connection: close`, a 64 KiB cap, a 1 s timeout, status
//! 200 only. There is no HTTP client crate.
//!
//! The module is crate-private. It opens connections only to the speaker
//! address it was given and enables no TLS. All network access goes through the
//! [`Connect`] trait so that tests can run the whole watcher on in-memory
//! streams under a paused clock.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Bytes, Message};
use tokio_tungstenite::WebSocketStream;

/// TCP port of the speaker's notification WebSocket.
const WS_PORT: u16 = 9339;
/// TCP port of the speaker's REST API.
const REST_PORT: u16 = 80;
/// Time allowed for the TCP connect and the WebSocket handshake together.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Cap on one WebSocket message and one frame. The peer is untrusted and the
/// library default is 64 MiB.
const WS_MAX_BYTES: usize = 1 << 20;
/// REST poll cadence while the WebSocket is down.
const REST_POLL_INTERVAL: Duration = Duration::from_millis(500);
/// Total time allowed for one REST request, connect included.
const REST_TIMEOUT: Duration = Duration::from_secs(1);
/// Cap on a whole REST response, headers and body.
const REST_RESPONSE_CAP: usize = 65_536;
/// First reconnect delay of the WebSocket.
const BACKOFF_MIN: Duration = Duration::from_millis(500);
/// Largest reconnect delay of the WebSocket.
const BACKOFF_MAX: Duration = Duration::from_secs(5);
/// How often a connected WebSocket is pinged.
const PING_INTERVAL: Duration = Duration::from_secs(15);
/// Time a connected WebSocket has to answer after a ping, with any frame.
const PONG_TIMEOUT: Duration = Duration::from_secs(10);

/// A playback state as the speaker reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PlaybackValue {
    Started,
    Paused,
    Stopped,
    /// Any other value the speaker reports.
    Other(String),
}

impl PlaybackValue {
    fn parse(value: &str) -> Self {
        match value {
            "started" => Self::Started,
            "paused" => Self::Paused,
            "stopped" => Self::Stopped,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// One playback, power or source observation, whatever channel produced it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Observation {
    /// The playback state, when the observation carries one.
    pub(crate) playback: Option<PlaybackValue>,
    /// The raw power state (for example `on` or `networkStandby`).
    pub(crate) power: Option<String>,
    /// The id of the active source.
    pub(crate) source_id: Option<String>,
}

/// A pause or resume of the stream, as seen by the speaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WatchEvent {
    Paused,
    Resumed,
}

/// What the watcher currently knows about the speaker.
///
/// Published through a `watch` channel (see [`WatcherHandle::facts`]). The
/// `*_changed_at` instants are the time the stored value last differed from the
/// one before it, the first value included. They use the tokio clock.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct WatchFacts {
    /// The last playback value seen.
    pub(crate) playback: Option<PlaybackValue>,
    /// The last raw power value seen. Only recorded here, never mapped.
    pub(crate) power: Option<String>,
    /// The last active source id seen.
    pub(crate) source_id: Option<String>,
    pub(crate) power_changed_at: Option<Instant>,
    pub(crate) source_changed_at: Option<Instant>,
    /// Whether the notification WebSocket is connected.
    pub(crate) ws_up: bool,
}

/// The state machine behind the watcher.
#[derive(Debug, Default)]
pub(crate) struct WatchState {
    facts: WatchFacts,
}

impl WatchState {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn facts(&self) -> &WatchFacts {
        &self.facts
    }

    fn set_ws_up(&mut self, up: bool) {
        self.facts.ws_up = up;
    }

    /// Takes one observation, updates the facts and says whether it is a pause
    /// or a resume.
    ///
    /// `Paused` only on started to paused and `Resumed` only on paused to
    /// started. The first playback value, a repeated value and everything that
    /// involves `stopped` or an unknown value never emit. Power and source
    /// values update the facts and never emit.
    pub(crate) fn observe(&mut self, obs: Observation) -> Option<WatchEvent> {
        if let Some(power) = obs.power {
            if self.facts.power.as_deref() != Some(power.as_str()) {
                self.facts.power_changed_at = Some(Instant::now());
                self.facts.power = Some(power);
            }
        }
        if let Some(source_id) = obs.source_id {
            if self.facts.source_id.as_deref() != Some(source_id.as_str()) {
                self.facts.source_changed_at = Some(Instant::now());
                self.facts.source_id = Some(source_id);
            }
        }
        let current = obs.playback?;
        let previous = self.facts.playback.replace(current.clone());
        match (previous, current) {
            (Some(PlaybackValue::Started), PlaybackValue::Paused) => Some(WatchEvent::Paused),
            (Some(PlaybackValue::Paused), PlaybackValue::Started) => Some(WatchEvent::Resumed),
            _ => None,
        }
    }
}

/// How one WebSocket text frame was read.
#[derive(Debug, PartialEq, Eq)]
enum WsFrame {
    Observation(Observation),
    /// A well-formed frame of an event type the watcher does not use.
    Ignored,
    /// Invalid JSON, or a known event type without the expected field.
    Malformed,
}

fn classify_ws_frame(text: &str) -> WsFrame {
    let Ok(json) = serde_json::from_str::<Value>(text) else {
        return WsFrame::Malformed;
    };
    let (Some(kind), Some(data)) = (
        json.get("eventType").and_then(Value::as_str),
        json.get("eventData"),
    ) else {
        return WsFrame::Malformed;
    };
    let str_at = |key: &str| data.get(key).and_then(Value::as_str);
    let observation = match kind {
        "WebSocketEventPlaybackState" => str_at("value").map(|v| Observation {
            playback: Some(PlaybackValue::parse(v)),
            ..Observation::default()
        }),
        "WebSocketEventPowerState" => str_at("value").map(|v| Observation {
            power: Some(v.to_owned()),
            ..Observation::default()
        }),
        "WebSocketEventSourceChange" => str_at("id").map(|v| Observation {
            source_id: Some(v.to_owned()),
            ..Observation::default()
        }),
        _ => return WsFrame::Ignored,
    };
    observation.map_or(WsFrame::Malformed, WsFrame::Observation)
}

/// Reads one notification WebSocket text frame.
///
/// Only the tests call this; the watcher itself matches on [`classify_ws_frame`].
///
/// Understands `WebSocketEventPlaybackState` (`eventData.value`),
/// `WebSocketEventPowerState` (`eventData.value`) and
/// `WebSocketEventSourceChange` (`eventData.id`). Any other event type and any
/// malformed JSON give `None`; this never panics.
#[cfg(test)]
pub(crate) fn parse_ws_frame(text: &str) -> Option<Observation> {
    match classify_ws_frame(text) {
        WsFrame::Observation(obs) => Some(obs),
        WsFrame::Ignored | WsFrame::Malformed => None,
    }
}

/// Reads the body of `GET /api/v1/playback/state`: `state.value` and
/// `source.id`.
pub(crate) fn observation_from_rest_playback(body: &Value) -> Option<Observation> {
    let playback = body.get("state")?.get("value")?.as_str()?;
    let source_id = body
        .get("source")
        .and_then(|source| source.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some(Observation {
        playback: Some(PlaybackValue::parse(playback)),
        power: None,
        source_id,
    })
}

/// Reads the body of `GET /api/v1/state/power`: `value`.
pub(crate) fn observation_from_rest_power(body: &Value) -> Option<Observation> {
    let power = body.get("value")?.as_str()?;
    Some(Observation {
        power: Some(power.to_owned()),
        ..Observation::default()
    })
}

/// Where the watcher connects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WatchTarget {
    /// The notification WebSocket (port 9339).
    pub(crate) ws: SocketAddr,
    /// The REST API (port 80).
    pub(crate) rest: SocketAddr,
}

impl WatchTarget {
    pub(crate) fn for_speaker(ip: IpAddr) -> Self {
        Self {
            ws: SocketAddr::new(ip, WS_PORT),
            rest: SocketAddr::new(ip, REST_PORT),
        }
    }
}

/// Opens a byte stream to an address. The only way the watcher reaches the
/// network, so tests can replace TCP with in-memory streams.
pub(crate) trait Connect: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    fn connect(&self, addr: SocketAddr) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

/// Plain TCP, the production connector.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TcpConnect;

impl Connect for TcpConnect {
    type Stream = TcpStream;

    async fn connect(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        TcpStream::connect(addr).await
    }
}

/// A failed REST request.
#[derive(Debug, Error)]
pub(crate) enum RestError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("no complete answer within 1 s")]
    Timeout,
    #[error("HTTP status {0}, only 200 is accepted")]
    Status(u16),
    #[error("response larger than 64 KiB")]
    TooLarge,
    #[error("chunked transfer encoding is not supported")]
    Chunked,
    #[error("malformed HTTP response: {0}")]
    Malformed(&'static str),
    #[error("response body is not valid JSON: {0}")]
    Json(serde_json::Error),
}

/// The two REST paths the watcher reads. Fixed on purpose: no caller-supplied
/// path ever reaches the request line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestPath {
    PlaybackState,
    PowerState,
}

impl RestPath {
    fn as_str(self) -> &'static str {
        match self {
            Self::PlaybackState => "/api/v1/playback/state",
            Self::PowerState => "/api/v1/state/power",
        }
    }
}

/// `GET <path>` on the speaker's REST API over plain TCP, parsed as JSON.
pub(crate) async fn rest_get_json(addr: SocketAddr, path: RestPath) -> Result<Value, RestError> {
    rest_get_json_via(&TcpConnect, addr, path).await
}

async fn rest_get_json_via<C: Connect>(
    connector: &C,
    addr: SocketAddr,
    path: RestPath,
) -> Result<Value, RestError> {
    match tokio::time::timeout(REST_TIMEOUT, rest_exchange(connector, addr, path)).await {
        Ok(result) => result,
        Err(_elapsed) => Err(RestError::Timeout),
    }
}

async fn rest_exchange<C: Connect>(
    connector: &C,
    addr: SocketAddr,
    path: RestPath,
) -> Result<Value, RestError> {
    let mut stream = connector.connect(addr).await?;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {addr}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        path.as_str()
    );
    stream.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    // One byte past the cap tells "exactly at the cap" from "over it".
    (&mut stream)
        .take(REST_RESPONSE_CAP as u64 + 1)
        .read_to_end(&mut response)
        .await?;
    if response.len() > REST_RESPONSE_CAP {
        return Err(RestError::TooLarge);
    }
    parse_http_response(&response)
}

/// Checks the status line and headers of a complete HTTP/1.1 response and
/// parses the body as JSON.
fn parse_http_response(response: &[u8]) -> Result<Value, RestError> {
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or(RestError::Malformed("no end of headers"))?;
    let head = std::str::from_utf8(&response[..split])
        .map_err(|_| RestError::Malformed("headers are not UTF-8"))?;
    let body = &response[split + 4..];

    let mut lines = head.split("\r\n");
    let mut status_line = lines.next().unwrap_or_default().split(' ');
    if !status_line
        .next()
        .is_some_and(|version| version.starts_with("HTTP/1."))
    {
        return Err(RestError::Malformed("bad status line"));
    }
    let status: u16 = status_line
        .next()
        .and_then(|code| code.parse().ok())
        .ok_or(RestError::Malformed("bad status code"))?;
    if status != 200 {
        return Err(RestError::Status(status));
    }

    let mut content_length = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "transfer-encoding" if value.to_ascii_lowercase().contains("chunked") => {
                return Err(RestError::Chunked);
            }
            "content-length" => content_length = value.trim().parse::<usize>().ok(),
            _ => {}
        }
    }
    let body = match content_length {
        Some(length) => body
            .get(..length)
            .ok_or(RestError::Malformed("body shorter than Content-Length"))?,
        None => body,
    };
    serde_json::from_slice(body).map_err(RestError::Json)
}

/// A failed WebSocket connect.
#[derive(Debug, Error)]
enum WsConnectError {
    #[error("connect failed: {0}")]
    Io(#[from] io::Error),
    #[error("WebSocket handshake failed: {0}")]
    Handshake(#[from] tokio_tungstenite::tungstenite::Error),
    #[error("no WebSocket within 3 s")]
    Timeout,
}

impl WsConnectError {
    /// A short, stable name of the failure kind, for the smoke test output.
    #[cfg(test)]
    fn kind(&self) -> String {
        match self {
            Self::Io(error) => format!("io:{:?}", error.kind()),
            Self::Handshake(_) => "handshake".to_owned(),
            Self::Timeout => "timeout".to_owned(),
        }
    }
}

/// Connects to the notification WebSocket of `addr`.
async fn connect_ws<C: Connect>(
    connector: &C,
    addr: SocketAddr,
) -> Result<WebSocketStream<C::Stream>, WsConnectError> {
    let attempt = async {
        let stream = connector.connect(addr).await?;
        let config = WebSocketConfig::default()
            .max_message_size(Some(WS_MAX_BYTES))
            .max_frame_size(Some(WS_MAX_BYTES));
        // The SocketAddr Display form puts IPv6 literals in brackets.
        let url = format!("ws://{addr}/");
        let (ws, _response) =
            tokio_tungstenite::client_async_with_config(url, stream, Some(config)).await?;
        Ok::<_, WsConnectError>(ws)
    };
    match tokio::time::timeout(CONNECT_TIMEOUT, attempt).await {
        Ok(result) => result,
        Err(_elapsed) => Err(WsConnectError::Timeout),
    }
}

/// Owns the watcher task and aborts it on drop.
pub(crate) struct WatcherHandle {
    task: JoinHandle<()>,
    facts: watch::Receiver<WatchFacts>,
}

impl WatcherHandle {
    /// A receiver for what the watcher currently knows.
    pub(crate) fn facts(&self) -> watch::Receiver<WatchFacts> {
        self.facts.clone()
    }
}

impl WatcherHandle {
    /// Stops the watcher and waits until its task is gone, so its WebSocket and
    /// REST connections are closed when this returns.
    pub(crate) async fn stop(mut self) {
        self.task.abort();
        // A cancelled task reports an error; that is the expected result.
        let _ = (&mut self.task).await;
    }
}

impl Drop for WatcherHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Starts the watcher. Needs a running tokio runtime.
///
/// Events go to `out` with `try_send`: when the consumer does not keep up, the
/// event is dropped and logged.
pub(crate) fn spawn_watcher(target: WatchTarget, out: mpsc::Sender<WatchEvent>) -> WatcherHandle {
    spawn_watcher_with(TcpConnect, target, out)
}

fn spawn_watcher_with<C: Connect>(
    connector: C,
    target: WatchTarget,
    out: mpsc::Sender<WatchEvent>,
) -> WatcherHandle {
    let (facts_tx, facts_rx) = watch::channel(WatchFacts::default());
    let watcher = Watcher {
        target,
        state: WatchState::new(),
        out,
        facts_tx,
        rest_errors: 0,
        parse_errors: 0,
    };
    let task = tokio::spawn(run(connector, watcher));
    WatcherHandle {
        task,
        facts: facts_rx,
    }
}

/// The mutable part of the watcher task. Every adapter calls [`Watcher::feed`].
struct Watcher {
    target: WatchTarget,
    state: WatchState,
    out: mpsc::Sender<WatchEvent>,
    facts_tx: watch::Sender<WatchFacts>,
    rest_errors: u64,
    parse_errors: u64,
}

impl Watcher {
    fn feed(&mut self, obs: Observation) {
        if let Some(event) = self.state.observe(obs) {
            if self.out.try_send(event).is_err() {
                tracing::debug!(?event, "watcher event dropped: channel full or closed");
            }
        }
        self.publish();
    }

    fn publish(&self) {
        self.facts_tx.send_if_modified(|published| {
            let current = self.state.facts();
            if published == current {
                false
            } else {
                *published = current.clone();
                true
            }
        });
    }

    fn set_ws_up(&mut self, up: bool) {
        self.state.set_ws_up(up);
        self.publish();
    }

    fn handle_text(&mut self, text: &str) {
        match classify_ws_frame(text) {
            WsFrame::Observation(obs) => self.feed(obs),
            WsFrame::Ignored => {}
            WsFrame::Malformed => {
                self.parse_errors += 1;
                tracing::debug!(
                    count = self.parse_errors,
                    "watcher: malformed WebSocket frame"
                );
            }
        }
    }

    async fn poll_rest<C: Connect>(&mut self, connector: &C) {
        match rest_get_json_via(connector, self.target.rest, RestPath::PlaybackState).await {
            Ok(body) => match observation_from_rest_playback(&body) {
                Some(obs) => self.feed(obs),
                None => {
                    self.parse_errors += 1;
                    tracing::debug!(
                        count = self.parse_errors,
                        "watcher: REST playback body without state.value"
                    );
                }
            },
            Err(error) => {
                self.rest_errors += 1;
                tracing::debug!(%error, count = self.rest_errors, "watcher: REST poll failed");
            }
        }
    }
}

fn next_backoff(backoff: Duration) -> Duration {
    (backoff * 2).min(BACKOFF_MAX)
}

/// The watcher loop: down phase (REST poll plus WebSocket reconnect), then
/// connected phase (frames plus ping liveness), forever.
async fn run<C: Connect>(connector: C, mut w: Watcher) {
    let mut backoff = BACKOFF_MIN;
    let mut retry_at = Instant::now();
    let mut poll = tokio::time::interval(REST_POLL_INTERVAL);
    poll.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        // Down phase: poll REST every 500 ms until a WebSocket is connected.
        w.set_ws_up(false);
        poll.reset_immediately();
        let mut ws = loop {
            tokio::select! {
                _ = tokio::time::sleep_until(retry_at) => {
                    let connect = connect_ws(&connector, w.target.ws);
                    tokio::pin!(connect);
                    let result = loop {
                        tokio::select! {
                            result = &mut connect => break result,
                            _ = poll.tick() => w.poll_rest(&connector).await,
                        }
                    };
                    match result {
                        Ok(ws) => break ws,
                        Err(error) => {
                            tracing::debug!(%error, "watcher: WebSocket connect failed");
                            retry_at = Instant::now() + backoff;
                            backoff = next_backoff(backoff);
                        }
                    }
                }
                _ = poll.tick() => w.poll_rest(&connector).await,
            }
        };

        // Connected phase: every frame, the snapshot first, goes through observe.
        w.set_ws_up(true);
        let mut got_frame = false;
        let mut ping = tokio::time::interval_at(Instant::now() + PING_INTERVAL, PING_INTERVAL);
        ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut pong_deadline: Option<Instant> = None;
        let ended = loop {
            tokio::select! {
                message = ws.next() => {
                    pong_deadline = None;
                    match message {
                        None => break "connection closed",
                        Some(Err(error)) => {
                            tracing::debug!(%error, "watcher: WebSocket read failed");
                            break "read error";
                        }
                        Some(Ok(Message::Text(text))) => {
                            if !got_frame {
                                got_frame = true;
                                backoff = BACKOFF_MIN;
                            }
                            w.handle_text(text.as_str());
                        }
                        Some(Ok(Message::Close(_))) => break "close frame",
                        Some(Ok(_)) => {}
                    }
                }
                _ = ping.tick() => {
                    if pong_deadline.is_none() {
                        pong_deadline = Some(Instant::now() + PONG_TIMEOUT);
                        let sent = tokio::time::timeout(
                            PONG_TIMEOUT,
                            ws.send(Message::Ping(Bytes::new())),
                        )
                        .await;
                        if !matches!(sent, Ok(Ok(()))) {
                            break "ping not sent";
                        }
                    }
                }
                _ = tokio::time::sleep_until(
                    pong_deadline.unwrap_or_else(|| Instant::now() + PING_INTERVAL)
                ), if pong_deadline.is_some() => break "no answer to ping",
            }
        };
        tracing::debug!(reason = ended, "watcher: WebSocket down");
        drop(ws);
        retry_at = Instant::now() + backoff;
        backoff = next_backoff(backoff);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::io::{duplex, DuplexStream};
    use tokio::net::TcpListener;

    fn playback_frame(value: &str) -> String {
        format!(
            r#"{{"eventData":{{"value":"{value}"}},"eventType":"WebSocketEventPlaybackState"}}"#
        )
    }

    fn power_frame(value: &str) -> String {
        format!(r#"{{"eventData":{{"value":"{value}"}},"eventType":"WebSocketEventPowerState"}}"#)
    }

    fn source_frame(id: &str) -> String {
        format!(r#"{{"eventData":{{"id":"{id}"}},"eventType":"WebSocketEventSourceChange"}}"#)
    }

    /// The ten frames a speaker pushes on connect, with `playback` as the
    /// playback state (shapes captured from a live speaker).
    fn snapshot(playback: &str) -> Vec<String> {
        vec![
            r#"{"eventData":{"default":{"level":40},"level":{"level":3},"maximum":{"level":100},"muted":{"muted":false}},"eventType":"WebSocketEventVolume"}"#.to_owned(),
            r#"{"eventData":{"adjustments":{"bass":0,"treble":0}},"eventType":"WebSocketEventSoundSettings"}"#.to_owned(),
            power_frame("on"),
            r#"{"eventData":{"value":"standalone"},"eventType":"WebSocketEventRole"}"#.to_owned(),
            r#"{"eventData":{"moving":false,"position":"unknown"},"eventType":"WebSocketEventCurtains"}"#.to_owned(),
            r#"{"eventData":{"id":"beolink","isEnabled":true,"isSeekable":false,"name":"Networklink","type":{"value":"beolink"}},"eventType":"WebSocketEventSourceChange"}"#.to_owned(),
            playback_frame(playback),
            r#"{"eventData":{"id":0,"source":"beolink"},"eventType":"WebSocketEventPlaybackMetadata"}"#.to_owned(),
            r#"{"eventData":{"batteryLevel":0,"isCharging":false,"state":"BatteryNotPresent"},"eventType":"WebSocketEventBattery"}"#.to_owned(),
            r#"{"eventData":{"secondsRemaining":0,"value":"noUpdatesAvailable"},"eventType":"WebSocketEventSoftwareUpdateState"}"#.to_owned(),
        ]
    }

    /// The `GET /api/v1/playback/state` body of a live speaker, with `state` as
    /// the playback value.
    fn rest_body(state: &str) -> String {
        format!(
            r#"{{"metadata":{{"id":0,"source":"beolink"}},"progress":{{"progress":0}},"source":{{"id":"beolink","isEnabled":true,"isSeekable":false,"name":"Networklink","type":{{"value":"beolink"}}}},"state":{{"value":"{state}"}}}}"#
        )
    }

    fn http_200(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn obs_playback(value: PlaybackValue) -> Observation {
        Observation {
            playback: Some(value),
            ..Observation::default()
        }
    }

    /// An address nothing listens on.
    async fn closed_addr() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    }

    // ---- in-memory network, so paused-clock tests never touch real sockets ----
    //
    // A paused tokio clock jumps to the next timer whenever the runtime is idle,
    // even while a real socket still has data in flight, so a timeout would fire
    // too early. Duplex streams wake tasks directly and have no such gap.

    #[derive(Clone, Default)]
    struct FakeNet {
        inner: Arc<Mutex<FakeNetInner>>,
    }

    #[derive(Default)]
    struct FakeNetInner {
        listeners: HashMap<SocketAddr, mpsc::UnboundedSender<DuplexStream>>,
        attempts: Vec<(SocketAddr, Instant)>,
    }

    impl FakeNet {
        fn listen(&self, addr: SocketAddr) -> mpsc::UnboundedReceiver<DuplexStream> {
            let (tx, rx) = mpsc::unbounded_channel();
            self.inner.lock().unwrap().listeners.insert(addr, tx);
            rx
        }

        fn attempts(&self, addr: SocketAddr) -> Vec<Instant> {
            self.inner
                .lock()
                .unwrap()
                .attempts
                .iter()
                .filter(|(a, _)| *a == addr)
                .map(|(_, t)| *t)
                .collect()
        }
    }

    impl Connect for FakeNet {
        type Stream = DuplexStream;

        async fn connect(&self, addr: SocketAddr) -> io::Result<DuplexStream> {
            let mut inner = self.inner.lock().unwrap();
            inner.attempts.push((addr, Instant::now()));
            let refused = || io::Error::from(io::ErrorKind::ConnectionRefused);
            let tx = inner.listeners.get(&addr).ok_or_else(refused)?;
            let (client, server) = duplex(1 << 18);
            tx.send(server).map_err(|_| refused())?;
            Ok(client)
        }
    }

    fn fake_target() -> WatchTarget {
        WatchTarget::for_speaker("192.0.2.1".parse().unwrap())
    }

    enum Reply {
        Body(Vec<u8>),
        /// Accept, read the request, never answer.
        Silent,
    }

    struct RestServer {
        hits: Arc<AtomicUsize>,
        requests: Arc<Mutex<Vec<String>>>,
    }

    impl RestServer {
        fn hits(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }
    }

    /// A fake REST server on `addr`; `reply(n)` answers the n-th connection.
    fn serve_rest(
        net: &FakeNet,
        addr: SocketAddr,
        reply: impl Fn(usize) -> Reply + Send + Sync + 'static,
    ) -> RestServer {
        let mut incoming = net.listen(addr);
        let hits = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reply = Arc::new(reply);
        let server = RestServer {
            hits: hits.clone(),
            requests: requests.clone(),
        };
        tokio::spawn(async move {
            while let Some(mut stream) = incoming.recv().await {
                let n = hits.fetch_add(1, Ordering::SeqCst);
                let reply = reply.clone();
                let requests = requests.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut chunk = [0u8; 512];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => request.extend_from_slice(&chunk[..read]),
                        }
                    }
                    requests
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&request).into_owned());
                    match reply(n) {
                        Reply::Body(bytes) => {
                            let _ = stream.write_all(&bytes).await;
                            let _ = stream.shutdown().await;
                        }
                        Reply::Silent => std::future::pending::<()>().await,
                    }
                });
            }
        });
        server
    }

    async fn accept_ws(stream: DuplexStream) -> WebSocketStream<DuplexStream> {
        tokio_tungstenite::accept_async(stream).await.unwrap()
    }

    async fn send_frames<S>(ws: &mut WebSocketStream<S>, frames: Vec<String>)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        for frame in frames {
            if ws.send(Message::text(frame)).await.is_err() {
                return;
            }
        }
    }

    async fn sleep_ms(ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    fn assert_close(actual: Duration, expected_ms: u64) {
        let expected = Duration::from_millis(expected_ms);
        let diff = actual.abs_diff(expected);
        assert!(
            diff <= Duration::from_millis(10),
            "{actual:?} is not close to {expected:?}"
        );
    }

    // ---- pure state machine ----

    #[test]
    fn observe_started_to_paused_and_back() {
        let mut state = WatchState::new();
        assert_eq!(state.observe(obs_playback(PlaybackValue::Started)), None);
        assert_eq!(
            state.observe(obs_playback(PlaybackValue::Paused)),
            Some(WatchEvent::Paused)
        );
        assert_eq!(
            state.observe(obs_playback(PlaybackValue::Started)),
            Some(WatchEvent::Resumed)
        );
    }

    #[test]
    fn observe_never_emits_on_first_duplicate_or_stopped() {
        use PlaybackValue::{Paused, Started, Stopped};
        // The first value, even `paused`, only sets the baseline.
        let mut first = WatchState::new();
        assert_eq!(first.observe(obs_playback(Paused)), None);
        // Duplicates.
        assert_eq!(first.observe(obs_playback(Paused)), None);
        assert_eq!(first.observe(obs_playback(Paused)), None);
        // started -> stopped, stopped -> started, stopped -> paused.
        let mut state = WatchState::new();
        assert_eq!(state.observe(obs_playback(Started)), None);
        assert_eq!(state.observe(obs_playback(Started)), None);
        assert_eq!(state.observe(obs_playback(Stopped)), None);
        assert_eq!(state.observe(obs_playback(Started)), None);
        assert_eq!(state.observe(obs_playback(Stopped)), None);
        assert_eq!(state.observe(obs_playback(Paused)), None);
        // An unknown value breaks the chain: started -> other -> paused is not a pause.
        let mut other = WatchState::new();
        assert_eq!(other.observe(obs_playback(Started)), None);
        assert_eq!(
            other.observe(obs_playback(PlaybackValue::Other("buffering".into()))),
            None
        );
        assert_eq!(other.observe(obs_playback(Paused)), None);
        // An observation without a playback value never emits.
        assert_eq!(state.observe(Observation::default()), None);
    }

    #[test]
    fn facts_track_power_and_source() {
        let mut state = WatchState::new();
        assert_eq!(state.facts().power, None);
        let obs = |frame: String| parse_ws_frame(&frame).unwrap();

        assert_eq!(state.observe(obs(power_frame("on"))), None);
        assert_eq!(state.observe(obs(source_frame("beolink"))), None);
        let facts = state.facts().clone();
        assert_eq!(facts.power.as_deref(), Some("on"));
        assert_eq!(facts.source_id.as_deref(), Some("beolink"));
        let power_at = facts.power_changed_at.expect("power instant");
        let source_at = facts.source_changed_at.expect("source instant");

        // A repeated value keeps its instant, a new one moves it.
        assert_eq!(state.observe(obs(power_frame("on"))), None);
        assert_eq!(state.facts().power_changed_at, Some(power_at));
        assert_eq!(state.observe(obs(power_frame("networkStandby"))), None);
        assert_eq!(state.facts().power.as_deref(), Some("networkStandby"));
        assert!(state.facts().power_changed_at.unwrap() >= power_at);
        assert_eq!(state.observe(obs(source_frame("radio"))), None);
        assert_eq!(state.facts().source_id.as_deref(), Some("radio"));
        assert!(state.facts().source_changed_at.unwrap() >= source_at);
        // None of this touched the playback value.
        assert_eq!(state.facts().playback, None);
    }

    #[test]
    fn parse_ws_frame_reads_the_three_event_types_and_ignores_the_rest() {
        let playback = parse_ws_frame(&playback_frame("paused")).unwrap();
        assert_eq!(playback.playback, Some(PlaybackValue::Paused));
        let power = parse_ws_frame(&power_frame("networkStandby")).unwrap();
        assert_eq!(power.power.as_deref(), Some("networkStandby"));
        let source = parse_ws_frame(&source_frame("radio")).unwrap();
        assert_eq!(source.source_id.as_deref(), Some("radio"));
        assert_eq!(
            classify_ws_frame(r#"{"eventData":{},"eventType":"WebSocketEventRole"}"#),
            WsFrame::Ignored
        );
        for bad in [
            "",
            "not json",
            "[]",
            "{}",
            r#"{"eventType":"WebSocketEventPlaybackState"}"#,
        ] {
            assert_eq!(parse_ws_frame(bad), None, "{bad:?}");
            assert_eq!(classify_ws_frame(bad), WsFrame::Malformed, "{bad:?}");
        }
        // A known type with a wrong-typed field is malformed, not a panic.
        assert_eq!(
            classify_ws_frame(
                r#"{"eventData":{"value":3},"eventType":"WebSocketEventPlaybackState"}"#
            ),
            WsFrame::Malformed
        );
    }

    #[test]
    fn adapters_feed_one_state_machine() {
        // The same speaker state as a WebSocket frame and as a REST body.
        let ws = parse_ws_frame(&playback_frame("paused")).unwrap();
        let rest_playback_only =
            observation_from_rest_playback(&serde_json::json!({"state": {"value": "paused"}}))
                .unwrap();
        assert_eq!(ws, rest_playback_only);

        // A fuller REST body adds the source id, like the WebSocket source frame.
        let body: Value = serde_json::from_str(&rest_body("paused")).unwrap();
        let rest_full = observation_from_rest_playback(&body).unwrap();
        assert_eq!(rest_full.playback, ws.playback);
        assert_eq!(rest_full.source_id.as_deref(), Some("beolink"));

        // Same sequence through both adapters, same events and same facts.
        let mut via_ws = WatchState::new();
        let mut via_rest = WatchState::new();
        let ws_events: Vec<_> = ["started", "paused", "started", "started"]
            .iter()
            .map(|v| via_ws.observe(parse_ws_frame(&playback_frame(v)).unwrap()))
            .collect();
        let rest_events: Vec<_> = ["started", "paused", "started", "started"]
            .iter()
            .map(|v| {
                let body: Value = serde_json::from_str(&rest_body(v)).unwrap();
                via_rest.observe(observation_from_rest_playback(&body).unwrap())
            })
            .collect();
        assert_eq!(ws_events, rest_events);
        assert_eq!(
            ws_events,
            vec![
                None,
                Some(WatchEvent::Paused),
                Some(WatchEvent::Resumed),
                None
            ]
        );
        assert_eq!(via_ws.facts().playback, via_rest.facts().playback);

        // The REST power body feeds the same facts as the WebSocket power frame.
        let power =
            observation_from_rest_power(&serde_json::json!({"value": "networkStandby"})).unwrap();
        assert_eq!(
            power,
            parse_ws_frame(&power_frame("networkStandby")).unwrap()
        );
    }

    #[test]
    fn target_for_speaker_uses_the_speaker_ports() {
        let t = WatchTarget::for_speaker("192.0.2.7".parse().unwrap());
        assert_eq!(t.ws.port(), 9339);
        assert_eq!(t.rest.port(), 80);
    }

    // ---- REST adapter ----

    #[tokio::test(start_paused = true)]
    async fn rest_get_parses_200_json() {
        let net = FakeNet::default();
        let addr = fake_target().rest;
        let server = serve_rest(&net, addr, |_| Reply::Body(http_200(&rest_body("stopped"))));
        let value = rest_get_json_via(&net, addr, RestPath::PlaybackState)
            .await
            .unwrap();
        assert_eq!(value["state"]["value"], "stopped");
        assert_eq!(value["source"]["id"], "beolink");

        let requests = server.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].starts_with("GET /api/v1/playback/state HTTP/1.1\r\n"),
            "{requests:?}"
        );
        assert!(
            requests[0].contains("\r\nHost: 192.0.2.1:80\r\n"),
            "{requests:?}"
        );
        assert!(
            requests[0].contains("\r\nAccept: application/json\r\n"),
            "{requests:?}"
        );
        assert!(
            requests[0].contains("\r\nConnection: close\r\n"),
            "{requests:?}"
        );

        let power_server = serve_rest(&net, addr, |_| {
            Reply::Body(http_200(r#"{"value":"networkStandby"}"#))
        });
        let power = rest_get_json_via(&net, addr, RestPath::PowerState)
            .await
            .unwrap();
        assert_eq!(power["value"], "networkStandby");
        assert!(power_server.requests.lock().unwrap()[0]
            .starts_with("GET /api/v1/state/power HTTP/1.1\r\n"));
    }

    #[tokio::test]
    async fn rest_get_works_over_real_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let read = stream.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..read])
                .starts_with("GET /api/v1/playback/state HTTP/1.1"));
            stream
                .write_all(&http_200(&rest_body("started")))
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });
        let value = rest_get_json(addr, RestPath::PlaybackState).await.unwrap();
        assert_eq!(value["state"]["value"], "started");
    }

    #[tokio::test(start_paused = true)]
    async fn rest_get_rejects_bad_responses() {
        let net = FakeNet::default();
        let addr = fake_target().rest;
        let oversize_body = "x".repeat(70 * 1024);
        let cases: Vec<(&str, Reply)> = vec![
            (
                "status",
                Reply::Body(b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}".to_vec()),
            ),
            ("oversize", Reply::Body(http_200(&oversize_body))),
            (
                "chunked",
                Reply::Body(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
                        .to_vec(),
                ),
            ),
            ("silent", Reply::Silent),
            ("json", Reply::Body(http_200("{oops"))),
            (
                "truncated",
                Reply::Body(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{}".to_vec()),
            ),
            (
                "no headers end",
                Reply::Body(b"HTTP/1.1 200 OK\r\n".to_vec()),
            ),
            ("not http", Reply::Body(b"SSH-2.0-nope\r\n\r\n{}".to_vec())),
        ];
        let replies = Arc::new(Mutex::new(
            cases.into_iter().map(|(_, r)| r).collect::<Vec<_>>(),
        ));
        let queue = replies.clone();
        serve_rest(&net, addr, move |n| match &queue.lock().unwrap()[n] {
            Reply::Body(b) => Reply::Body(b.clone()),
            Reply::Silent => Reply::Silent,
        });

        let started = Instant::now();
        let run = || async { rest_get_json_via(&net, addr, RestPath::PlaybackState).await };
        assert!(matches!(run().await, Err(RestError::Status(404))));
        assert!(matches!(run().await, Err(RestError::TooLarge)));
        assert!(matches!(run().await, Err(RestError::Chunked)));
        let before_silent = Instant::now();
        assert!(matches!(run().await, Err(RestError::Timeout)));
        assert_close(before_silent.elapsed(), 1000);
        assert!(matches!(run().await, Err(RestError::Json(_))));
        assert!(matches!(run().await, Err(RestError::Malformed(_))));
        assert!(matches!(run().await, Err(RestError::Malformed(_))));
        assert!(matches!(run().await, Err(RestError::Malformed(_))));
        // A refused connection is an I/O error, not a panic.
        let nothing = "192.0.2.9:80".parse().unwrap();
        assert!(matches!(
            rest_get_json_via(&net, nothing, RestPath::PlaybackState).await,
            Err(RestError::Io(_))
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    // ---- WebSocket adapter over real TCP (Task 1 slice) ----

    #[tokio::test]
    async fn ws_snapshot_then_pause_emits_paused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            send_frames(&mut ws, snapshot("started")).await;
            send_frames(&mut ws, vec![playback_frame("paused")]).await;
            // Keep the connection open until the watcher goes away.
            while ws.next().await.is_some() {}
        });

        let (tx, mut rx) = mpsc::channel(8);
        let target = WatchTarget {
            ws: ws_addr,
            rest: closed_addr().await,
        };
        let _watcher = spawn_watcher(target, tx);

        let first = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("no event within 5 s");
        assert_eq!(first, Some(WatchEvent::Paused));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(rx.try_recv().is_err(), "the snapshot must not emit");
        server.abort();
    }

    // ---- watcher loop under a paused clock ----

    #[tokio::test(start_paused = true)]
    async fn reconnect_after_gap_reports_missed_pause() {
        let net = FakeNet::default();
        let target = fake_target();
        let mut incoming = net.listen(target.ws);
        tokio::spawn(async move {
            let mut n = 0;
            while let Some(stream) = incoming.recv().await {
                let mut ws = accept_ws(stream).await;
                if n == 0 {
                    // The pause happens while the watcher has no socket.
                    send_frames(&mut ws, snapshot("started")).await;
                    let _ = ws.close(None).await;
                } else {
                    send_frames(&mut ws, snapshot("paused")).await;
                    while ws.next().await.is_some() {}
                }
                n += 1;
            }
        });
        let (tx, mut rx) = mpsc::channel(8);
        let watcher = spawn_watcher_with(net.clone(), target, tx);

        let event = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap();
        assert_eq!(event, Some(WatchEvent::Paused));
        sleep_ms(1000).await;
        assert!(rx.try_recv().is_err(), "exactly one event");
        assert_eq!(
            watcher.facts().borrow().playback,
            Some(PlaybackValue::Paused)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn ws_down_polls_rest_every_500ms() {
        let net = FakeNet::default();
        let target = fake_target();
        let rest = serve_rest(&net, target.rest, |n| {
            Reply::Body(http_200(&rest_body(if n == 0 {
                "started"
            } else {
                "paused"
            })))
        });
        let (tx, mut rx) = mpsc::channel(8);
        let watcher = spawn_watcher_with(net.clone(), target, tx);

        sleep_ms(2600).await;
        let hits = rest.hits();
        assert!((5..=6).contains(&hits), "{hits} polls in 2.6 s");
        assert_eq!(rx.try_recv(), Ok(WatchEvent::Paused));
        assert!(
            rx.try_recv().is_err(),
            "a repeated paused body must not emit again"
        );
        let facts = watcher.facts().borrow().clone();
        assert!(!facts.ws_up);
        assert_eq!(facts.source_id.as_deref(), Some("beolink"));
    }

    #[tokio::test(start_paused = true)]
    async fn ws_reconnect_backoff_doubles_to_cap() {
        let net = FakeNet::default();
        let target = fake_target();
        let mut incoming = net.listen(target.ws);
        tokio::spawn(async move {
            let mut n = 0;
            while let Some(stream) = incoming.recv().await {
                // Connections 0 to 5 are dropped during the handshake. Connection
                // 6 is a good one that sends a snapshot and closes. Later ones
                // are dropped again.
                if n == 6 {
                    let mut ws = accept_ws(stream).await;
                    send_frames(&mut ws, snapshot("started")).await;
                    let _ = ws.close(None).await;
                }
                n += 1;
            }
        });
        let (tx, _rx) = mpsc::channel(8);
        let _watcher = spawn_watcher_with(net.clone(), target, tx);

        sleep_ms(20_500).await;
        let attempts = net.attempts(target.ws);
        let first = attempts[0];
        let offsets: Vec<Duration> = attempts.iter().map(|t| t.duration_since(first)).collect();
        // Attempts 0..=6: gaps 0.5, 1, 2, 4, 5, 5. Then the good connection resets
        // the backoff: gaps 0.5 and 1.
        let expected_ms = [0, 500, 1500, 3500, 7500, 12500, 17500, 18000, 19000];
        assert!(offsets.len() >= expected_ms.len(), "{offsets:?}");
        for (offset, expected) in offsets.iter().zip(expected_ms) {
            assert_close(*offset, expected);
        }
        // The next gap after 19 s is 2 s (the backoff doubled again after the reset).
        assert_eq!(offsets.len(), expected_ms.len(), "{offsets:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn ws_up_again_stops_polling() {
        let net = FakeNet::default();
        let target = fake_target();
        let rest = serve_rest(&net, target.rest, |_| {
            Reply::Body(http_200(&rest_body("started")))
        });
        let (tx, _rx) = mpsc::channel(8);
        let watcher = spawn_watcher_with(net.clone(), target, tx);

        sleep_ms(2000).await;
        assert!(
            rest.hits() >= 3,
            "{} polls while the socket is down",
            rest.hits()
        );

        // The WebSocket listener comes back.
        let mut incoming = net.listen(target.ws);
        tokio::spawn(async move {
            while let Some(stream) = incoming.recv().await {
                let mut ws = accept_ws(stream).await;
                send_frames(&mut ws, snapshot("started")).await;
                while ws.next().await.is_some() {}
            }
        });
        let mut facts = watcher.facts();
        tokio::time::timeout(Duration::from_secs(10), facts.wait_for(|f| f.ws_up))
            .await
            .expect("no reconnect within 10 s")
            .unwrap();
        let after_up = rest.hits();
        sleep_ms(5000).await;
        assert_eq!(
            rest.hits(),
            after_up,
            "no polling while the WebSocket is up"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn ws_no_pong_counts_as_down() {
        let net = FakeNet::default();
        let target = fake_target();
        let rest = serve_rest(&net, target.rest, |_| {
            Reply::Body(http_200(&rest_body("started")))
        });
        let mut incoming = net.listen(target.ws);
        tokio::spawn(async move {
            // Completes the handshake, then never reads again, so it never
            // answers a ping.
            let stream = incoming.recv().await.unwrap();
            let _ws = accept_ws(stream).await;
            std::future::pending::<()>().await;
        });
        let (tx, _rx) = mpsc::channel(8);
        let watcher = spawn_watcher_with(net.clone(), target, tx);

        // The first poll can run in the instant before the socket connects.
        sleep_ms(1000).await;
        let polls_while_down = rest.hits();
        sleep_ms(23_000).await;
        assert!(
            watcher.facts().borrow().ws_up,
            "still up before the answer window ends"
        );
        assert_eq!(rest.hits(), polls_while_down, "no polling while up");
        sleep_ms(2000).await;
        assert!(!watcher.facts().borrow().ws_up, "down within 25 s");
        assert!(rest.hits() > polls_while_down, "polling started");
    }

    #[tokio::test(start_paused = true)]
    async fn ws_oversize_frame_is_rejected() {
        let net = FakeNet::default();
        let target = fake_target();
        let rest = serve_rest(&net, target.rest, |_| {
            Reply::Body(http_200(&rest_body("started")))
        });
        let mut incoming = net.listen(target.ws);
        tokio::spawn(async move {
            while let Some(stream) = incoming.recv().await {
                let mut ws = accept_ws(stream).await;
                // The frame is over the client's 1 MiB cap.
                let _ = ws.send(Message::text("x".repeat(2 << 20))).await;
                let _ = ws.close(None).await;
            }
        });
        let (tx, mut rx) = mpsc::channel(8);
        let watcher = spawn_watcher_with(net.clone(), target, tx);

        sleep_ms(700).await;
        assert!(
            rest.hits() >= 1,
            "the closed connection started fallback polling"
        );
        assert!(!watcher.facts().borrow().ws_up);
        assert!(rx.try_recv().is_err());
    }

    // ---- live smoke test (needs a speaker; ignored by default) ----

    /// Connects to a real speaker's notification WebSocket through the
    /// production adapter, lists the snapshot, sends one ping and waits up to
    /// 5 s for the pong. Reads `BEO_WATCHER_SMOKE_IP`; without it the test
    /// returns at once. It sends no other frame and makes no REST write.
    ///
    /// Run: `BEO_WATCHER_SMOKE_IP=<ip> cargo test -p beo-mozart --features
    /// watcher --lib watcher::tests::live_smoke -- --ignored --nocapture`.
    /// Prints `ws_handshake=ok` or `ws_handshake=failed <kind>`, and
    /// `ws_pong=yes` or `ws_pong=no`. It reports, it does not assert.
    #[tokio::test]
    #[ignore = "needs a speaker: set BEO_WATCHER_SMOKE_IP"]
    async fn live_smoke() {
        let Ok(ip) = std::env::var("BEO_WATCHER_SMOKE_IP") else {
            println!("live_smoke: BEO_WATCHER_SMOKE_IP is not set, nothing to do");
            return;
        };
        let ip: IpAddr = ip
            .parse()
            .expect("BEO_WATCHER_SMOKE_IP is not an IP address");
        let target = WatchTarget::for_speaker(ip);
        let mut ws = match connect_ws(&TcpConnect, target.ws).await {
            Ok(ws) => {
                println!("ws_handshake=ok");
                ws
            }
            Err(error) => {
                println!("ws_handshake=failed {}", error.kind());
                println!("ws_pong=no");
                return;
            }
        };

        // The snapshot arrives in a burst; stop at the first 500 ms of silence.
        let mut snapshot_frames = 0;
        while let Ok(Some(Ok(message))) =
            tokio::time::timeout(Duration::from_millis(500), ws.next()).await
        {
            if let Message::Text(text) = message {
                snapshot_frames += 1;
                let kind = serde_json::from_str::<Value>(text.as_str())
                    .ok()
                    .and_then(|v| {
                        v.get("eventType")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .unwrap_or_else(|| "<unparsed>".to_owned());
                println!("snapshot eventType={kind}");
            }
        }
        println!("snapshot frames={snapshot_frames}");

        let pong = async {
            ws.send(Message::Ping(Bytes::new())).await.ok()?;
            loop {
                match ws.next().await? {
                    Ok(Message::Pong(_)) => return Some(()),
                    Ok(_) => {}
                    Err(_) => return None,
                }
            }
        };
        let got = tokio::time::timeout(Duration::from_secs(5), pong).await;
        println!(
            "ws_pong={}",
            if matches!(got, Ok(Some(()))) {
                "yes"
            } else {
                "no"
            }
        );
    }
}
