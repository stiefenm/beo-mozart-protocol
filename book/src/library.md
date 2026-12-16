# Using the beo-mozart library

The `beo-mozart` crate is a Rust implementation of the Beolink Multiroom session steps documented in this book: mDNS advertisement, PTP master, SPTP responder, XMPP handshake, heartbeat and RTP/BEDE sender. The `beo-stream` tool is built on it. This page tells you how to depend on the crate, how to run its example session, and how to encode audio for it.

Evidence labels used on this page follow the project convention: **observed** (seen on hardware, with date), **code-derived** (follows from a specification or from the code, not seen on hardware), **hypothesis** and **untested**.

## What the crate covers

Each module implements one protocol page of this book (all statements code-derived):

| Module | Implements |
|--------|------------|
| `clock` | [SPTP Virtual Clock](protocols/sptp-clock.md) (packed timestamps) |
| `sptp` | [SPTP Virtual Clock](protocols/sptp-clock.md) (Sync and Follow_Up builders, responder) |
| `ptp_master` | [PTP Clock Synchronization](protocols/ptp-clock.md) |
| `xmpp` | [Session Flow](protocols/session-flow.md) (stanza builders and session runner) |
| `rtp_bede` | [RTP Audio Transport (BEDE)](protocols/rtp-bede.md) |
| `codec` | [Codec Details](protocols/codecs.md) (LC3plus HR encoders; needs the `codec-lc3plus` feature) |
| `mdns` | [mDNS Service Advertising](protocols/mdns-services.md) |
| `heartbeat` | [TCP Heartbeat](protocols/heartbeat.md) |
| `session` | [Session Flow](protocols/session-flow.md) (runs all of the above in order; can be prepared ahead of the first audio, reports events and is stopped through a handle, see [Prepare, events and stop](#prepare-events-and-stop)) |

The crate is async only behind the `tokio` feature: `Session` and the `run_*` functions need it, the packet builders and parsers do not.

## Add it as a dependency

The crate is version 0.3.0, needs Rust 1.88 or newer, and is not published on crates.io (code-derived: `crates/beo-mozart/Cargo.toml`). Depend on it as a git dependency pinned to the release tag, not to a branch:

```toml
[dependencies]
beo-mozart = { git = "https://github.com/stiefenm/beo-mozart-protocol", tag = "v0.3.0", default-features = false, features = ["tokio"] }
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

`default-features = false` skips the default `codec-lc3plus` feature. That feature compiles the C library liblc3 (through the `liblc3-sys` crate, so it needs a C compiler) and enables the `codec` module, the crate's LC3plus encoder (code-derived). Leave it off if you bring your own encoder; to use `codec`, write `features = ["tokio", "codec-lc3plus"]`. The `tokio` feature enables `Session` and the async `run_*` functions; without it they are not compiled in (code-derived: they sit behind `#[cfg(feature = "tokio")]`).

Changes between versions, including breaking ones, are listed in [CHANGELOG.md](https://github.com/stiefenm/beo-mozart-protocol/blob/main/CHANGELOG.md).

## Run a session

The repository contains a runnable example that drives `Session::prepare` and `PreparedSession::start` end to end against one speaker. In a clone of the repository:

```sh
cargo run --release -p beo-mozart --features tokio --example session -- \
    192.168.1.20 2738.0000001.87654321@products.bang-olufsen.com 10
```

The three arguments are the speaker's IP address, the speaker's JID and the number of seconds to stream. The JID comes from `GET http://<speaker_ip>/api/v1/beolink/self` (field `jid`) or from `beo-discover info --ip <speaker_ip> --json`. The example streams dual-mono silence for the given seconds, then closes the session. Optional flags follow the arguments: `--hold <secs>` waits that long between `prepare()` and `start()`, `--stop-at <secs>` calls `SessionHandle::stop` that long after `prepare()` returned, and `--watch` sets `SessionConfig::watch_playback` (build it with `--features tokio,watcher`; without the feature `prepare()` fails with an `InvalidInput` error and the exit code is 1). For measurements there are `--tone <hz>` (a sine tone instead of silence), `--tone-marker` and `--tone-marker-at-ms <ms>` (a pulse pattern at the start of the tone or at an offset into it, so a microphone analysis can find one known frame), `--preroll <secs>` (`SessionConfig::preroll_secs`, 0 to 10), `--lead-ms <ms>` (`SessionConfig::lead_ms`, -1000 to 1000) and `--timing-json <path>` (one `beo-stream-timing/1` record with `"tool": "session-example"`). On stdout it prints `wait_variant`, `preroll_ms` and `lead_ms` (the settings of the run), then `prepared_ms`, then one `event: <host unix ms> <offset ms> <event>` line per session event as it arrives, then `result`, `elapsed_s`, `frames`, `ended_by` and `end_reason` (the `Debug` text of the `EndReason`, or of the error), then the `timing:` lines. The exit code is 0 when the session ended with `Ok`, 1 when it ended with an error and 2 for a usage error (code-derived: `examples/session.rs`).

The example uses UDP ports 3319, 3320 and 3195 and TCP port 5222: it binds UDP 3319 (`PTP_EVENT_PORT`), UDP 3195 (`SPTP_PORT`) and TCP 5222, and sends PTP general messages to port 3320 (`PTP_GENERAL_PORT`) from an ephemeral port (code-derived). `beo-stream` uses the same ports, so the two must not run at the same time.

Evidence (live test, 2026-12-01, Beosound Level): a session run with `Session::run_with_source` was discovered by the speaker, completed, and sent exactly one `Disconnect` at the end of the source. It used the mdns-sd advertisement, the only backend of `Session` at the time. The record, with its limits, is in [mDNS Services](protocols/mdns-services.md#platform-limitation-avahi-daemon-and-userspace-mdns). On 2026-12-09 the example, then written against `Session::run_with_source`, ran 2 times each against a Beosound Emerge 2738 and a Beosound Level 6476 (firmware 6.5.0.26, avahi backend, 15 s of silence): all four runs ended with `result: ok` and exit code 0 (observed; [Session Flow, section 18](protocols/session-flow.md#session-path)). These are the hardware records of `Session::run_with_source` itself. The prepared-session form of the example is the harness of the runs of [Session Flow, section 20](protocols/session-flow.md#20-prepared-sessions-and-session-events). Runs of `beo-stream`, which drives the same modules, are recorded for a Beosound Emerge (2026-12-02) and a Beosound Level (2026-12-03) in [Session Flow](protocols/session-flow.md#4-bidirectional-handshake).

The one-call form, copied by hand (the example above uses the prepared form of the next section instead; `run` and `run_with_source` are wrappers over `prepare` and `start`):

```rust
use beo_mozart::session::{Session, SessionConfig};

let config = SessionConfig::new(
    "192.168.1.20",
    "beo-mozart-example",
    "2738.0000001.87654321@products.bang-olufsen.com",
);
let session = Session::new(config);
// `source` returns one 312-byte frame per call and an empty Vec at the end.
let result = session.run_with_source(source).await;
```

**Building `SessionConfig`.** `SessionConfig` is `#[non_exhaustive]`. Outside the crate, create it with `SessionConfig::new` and then assign the public fields you want to change, on a `let mut` binding (for example `config.lead_ms = 120;`). A struct literal or `..` update syntax does not compile, so later versions can add fields without breaking your code (code-derived). `XmppSessionInfo` and `rtp_bede::RtpSenderStats` are `#[non_exhaustive]` too: read their fields as before, create `RtpSenderStats` with `RtpSenderStats::default()`, and write `..` in patterns that destructure them. The error enum `BeoMozartError` is `#[non_exhaustive]` as well, so a `match` on it needs a wildcard arm (code-derived).

**Preroll.** `SessionConfig::new` sets `preroll_secs` to 3.0, and `Session` sends that much silence before your audio, in `run_with_source` and in `PreparedSession::start` alike (code-derived); `beo-stream --preroll-ms` has the same default (3000). To start sooner, set `config.preroll_secs` before `Session::new(config)`. The smallest values that still started cleanly in live tests (2026-12-15, one Beosound Emerge 2738 and one Beosound Level 6476, firmware 6.5.0.26, each on and idle before a run, microphone recordings of a 4000 Hz tone) are 2.0 s for a start right after the session is set up (Emerge 2.0 s, Level 1.5 s) and 0.37 s for a prepared session started 30 s after `prepare()` returned (Emerge 0.37 s, Level 0), with 8 clean runs of 8 at each of the four values. The library has one preroll value for both kinds of start, so a program that holds a prepared session and wants the shorter preroll sets the field itself. "Cleanly" is judged by a rule that tolerates a level drop in the first 5 s of the tone and that was chosen as the one that counts after the runs had been made; the values hold for one unit per model, one firmware and one room. The runs, the rule in full and the limits are in [SPTP Clock, Convergence Behavior](protocols/sptp-clock.md#convergence-behavior).

**Playout lead.** `SessionConfig::new` sets `lead_ms` to 0, and the example does not change it unless you pass `--lead-ms`. To stamp every packet N ms after its send time, set `config.lead_ms` to N (-1000 to 1000, `rtp_bede::MIN_LEAD_MS` to `rtp_bede::MAX_LEAD_MS`) before `Session::new(config)`; when N is outside that range, `run_with_source` returns an error before anything is advertised or sent (code-derived). A negative N stamps every packet that many ms before its send time, for a sync group in which the speaker plays later than the other players (code-derived). If the magnitude of N exceeds the speaker's playout offset L, packets arrive after their play time. The expected result is dropouts or silence; this is untested. It is the same knob as `beo-stream --lead-ms` ([beo-stream](tools/beo-stream.md)). The speaker plays at stamp + L. L is the speaker's own value and was not measured directly ([RTP/BEDE, Render Delay Compensation](protocols/rtp-bede.md#render-delay-compensation)). A negative N was measured on one speaker (live test, 2026-12-15, one Beosound Level 6476, firmware 6.5.0.26, a prepared session started 30 s after `prepare()` returned, 0.5 s preroll, microphone recordings of a tone, 3 runs per value and 1 control run): -250 moved the audible start 261.5 ms earlier and -500 moved it 505.1 ms earlier, with no level drop in the recorded tone in any of the six runs apart from the test tone's own marker gaps, and the time from the send of a frame to its sound at the microphone was 954.5 ms with N = 0 and 445.0 ms with N = -500 (medians). On a Beosound Emerge 2738 one run at -250 started about 268 ms earlier than two control runs, but its recording was too weak to judge whether the start was clean. A start right after the session is set up and values beyond -500 were not measured, and whether the audible output moves by a positive N has not been measured. The default stays 0. The field was added in version 0.2.0 and does not exist in 0.1.0 (code-derived).

**mDNS backend.** `SessionConfig::mdns_backend` (added in version 0.2.1) selects how `run_with_source` advertises; `SessionConfig::new` sets it to `MdnsBackend::Auto` (code-derived). `Auto` uses `avahi-publish-service` child processes, which register the services with the host's avahi-daemon, when the program is on `PATH` and avahi-daemon's socket (`/run/avahi-daemon/socket` or `/var/run/avahi-daemon/socket`) accepts a connection. Otherwise, or when the publishers exit within 300 ms of their start, it uses the in-process mdns-sd responder. `MdnsBackend::MdnsSd` always uses mdns-sd, as 0.2.0 did (the records it publishes changed in 0.3.0, see below), and `MdnsBackend::Avahi` makes `run_with_source` return an error instead of falling back. Both backends publish the same records: the `_bangolufsen._tcp` instance is `<speaker_name>-<run id>` and its fifteen TXT keys come in the same order with no `jid` key, and the `_beocore._tcp` instance is the JID. Each tested speaker (Beosound Level 6476 and Beosound Emerge 2738, firmware 6.5.0.26, 2026-12-09) connected and sent `session-request` in 2 of 2 runs with each backend; what still differs between the two (SRV host, address records, announcement count, withdrawal mechanics) and why is in [mDNS Service Advertising](protocols/mdns-services.md#which-advertised-fields-a-speaker-reads). The avahi path of `Session` was run against speakers on 2026-12-09 (observed): `examples/session.rs` used the avahi backend on a Linux laptop with avahi-daemon, and the speaker sent `session-request` in 2 of 2 runs on a Beosound Emerge 2738 and 2 of 2 runs on a Beosound Level 6476 (firmware 6.5.0.26), each run ending with exit code 0 ([Session Flow, section 18](protocols/session-flow.md#session-path)). Untested: other hosts (for example Raspberry Pi OS on aarch64) and the mdns-sd fallback of `Auto` on a host without avahi-daemon.

**Timing.** `SessionConfig::timeline` (`Option<Arc<SessionTimeline>>`, default `None`, from `beo_mozart::timing`) records when each step of a session start happens. Create the `SessionTimeline` at the instant you treat as the start (for example when the user presses Play), set `config.timeline = Some(Arc::clone(&timeline))` before `Session::new(config)`, and call `timeline.snapshot()` after the run: it returns the marks that were reached, earliest first, as `TimingEntry` values (`mark`, `offset`). `Session` sets `mdns_advertised`, `grandmaster_observed`, `bmca_sleep_done`, `first_target_delay_req`, `sptp_responder_started`, `xmpp_listener_ready`, `speaker_inbound_connected`, `speaker_handshake_done`, `xmpp_outbound_delay_done`, `connect_request_sent`, `session_request_received`, `first_sptp_delay_req`, `start_called`, `first_rtp_packet` and `preroll_end`. Two of them are newer than the measurement of 2026-12-09: `speaker_handshake_done` is set when the library has answered the target speaker's own negotiation-request on an inbound connection addressed to our JID, and it is the event that ends the wait before the outbound XMPP connection (at most 5 s); `first_target_delay_req` is set when the first PTP Delay_Req from the target speaker reaches the library's PTP master, which shows that the speaker follows our clock, and nothing waits for it. `bmca_sleep_done` keeps its name from the fixed 2 s sleep that step once was; a session start no longer waits there, so the mark follows the start of the PTP master at once. `start_called` is set when `PreparedSession::start` is called (the first thing it does), so it is the reference instant of a prepared start: prepare and hold happen before it, the time to the first RTP packet after it. `beo-stream` drives the RTP sender itself and never sets it. Your program may set `speaker_jid_resolved`, `mdns_settle_done` and `rest_playback_started` with `timeline.mark(..)`; `Session` never does. A mark is first-write-wins, a mark that was not reached is absent from `snapshot()` and gives `None` from `get`, never zero, and `interval(from, to)` gives the time between two marks. The steps overlap, so the marks are milestones, not exclusive intervals. With no timeline the session behaves exactly as without the field. `examples/session.rs` creates a timeline and prints one `timing: <name> <offset_ms>` line per mark after its result lines. The command-line view of the same data is `beo-stream --timing` ([beo-stream](tools/beo-stream.md#session-start-timing---timing)). The module was added after 0.2.1 and the marks are code-derived. Measured values (Beosound Emerge 2738 and Beosound Level 6476, firmware 6.5.0.26) are in [Session Flow, section 18](protocols/session-flow.md#18-session-start-timing): for `beo-stream` and for this example with the fixed waits of 2026-12-09, and for this example with the waits as they are now in [Shorter start](protocols/session-flow.md#shorter-start-2026-12-14-and-2026-12-15) (2026-12-14 and 2026-12-15). In the 32 runs of 2026-12-15 with the defaults a cold start sent its first RTP packet 0.95 to 1.37 s after the timeline was created, and a prepared start 1.1 to 2.0 ms after `start()` was called; the time to audible sound with the 3000 ms default preroll was not measured in those runs and is estimated there at about 5.8 s (Emerge) and 5.9 s (Level) for a cold start and 4.7 s for a prepared start, above the targets of 5 s and 2 s.

**Clock log lines.** The per-packet lines of the PTP master and the SPTP responder (`PTP Sync+FU`, `PTP Announce`, `PTP Delay_Resp`, `SPTP: req from`) are logged at `debug` level. At `info` a `Session` logs one `clock liveness:` line every 10 minutes, first 10 minutes after the clock started, with the totals of Sync, Announce, Delay_Resp and SPTP requests and their increase since the previous line (counts only, no address). A session that logs at `info` therefore shows that its clock is alive without one line per packet (code-derived: `ptp_master.rs`, `sptp.rs`, `session.rs`).

**Signals.** The library installs no signal handler. To end a stream on Ctrl+C or SIGTERM, handle the signal in your program and return an empty `Vec` from the source when it fires: `run_with_source` then sends the Disconnect and withdraws the advertisement (code-derived). With the prepared form, call `SessionHandle::stop` instead (see the next section); it ends the session with the same Disconnect and withdrawal. Without a handler the process ends without either. On Linux the avahi publishers still get SIGTERM from the kernel when the process ends (`PR_SET_PDEATHSIG`), so they withdraw; a local test on 2026-12-04 (no speaker involved) found no publisher left after `kill -TERM` and `kill -KILL` of a program using the library ([beo-stream, Stopping a stream](tools/beo-stream.md#stopping-a-stream)). The mdns-sd backend cannot send goodbyes then, and the entry can stay cached in the speakers.

The full example is [examples/session.rs](https://github.com/stiefenm/beo-mozart-protocol/blob/main/crates/beo-mozart/examples/session.rs). A second example, [examples/discover.rs](https://github.com/stiefenm/beo-mozart-protocol/blob/main/crates/beo-mozart/examples/discover.rs), browses mDNS for `_beocore._tcp` for 10 seconds (`cargo run -p beo-mozart --example discover`). No hardware record exists for it.

## Prepare, events and stop

`Session::prepare` splits the session start from the first audio. It runs the session steps up to the speaker's `session-request` (mDNS advertisement, clock, XMPP handshake, heartbeat) and returns a `PreparedSession` and an event receiver. No RTP packet is sent until you call `start()`. `PreparedSession::handle()` gives a cloneable `SessionHandle` whose `stop()` ends the session from any task. `run` and `run_with_source` are wrappers over `prepare` plus `start`.

Upgrading from 0.2.1 is described in the migration section of the [CHANGELOG](https://github.com/stiefenm/beo-mozart-protocol/blob/main/CHANGELOG.md#migrating-from-021).

```rust
use beo_mozart::rtp_bede::SILENCE_FRAME;
use beo_mozart::session::{EndReason, Session, SessionConfig, SessionEvent};

let mut config = SessionConfig::new(
    "192.168.1.20",
    "my-bridge",
    "2738.0000001.87654321@products.bang-olufsen.com",
);
// Needs the `watcher` feature; without it prepare() fails with InvalidInput.
config.watch_playback = false;
let session = Session::new(config);

// Runs the session steps up to the speaker's session-request. No RTP yet.
let (prepared, mut events) = session.prepare().await?;

// A clone of the handle can end the session from any task.
let handle = prepared.handle();
let on_stop_button = move || handle.stop();

// Read the events in their own task. SessionEvent is #[non_exhaustive],
// so the match needs a wildcard arm.
tokio::spawn(async move {
    while let Some(event) = events.recv().await {
        match event {
            SessionEvent::Started => println!("first RTP packet taken for sending"),
            SessionEvent::PausedBySpeaker => println!("speaker paused (advisory)"),
            SessionEvent::ResumedBySpeaker => println!("speaker resumed"),
            SessionEvent::Ended { reason } => println!("ended: {reason:?}"),
            _ => {}
        }
    }
});

// Later, when the audio is ready: 10 s of dual-mono silence, then the
// source ends with an empty Vec.
let mut frames_left = 1000;
let source = move || {
    if frames_left == 0 {
        return Vec::new();
    }
    frames_left -= 1;
    let mut frame = Vec::with_capacity(312);
    frame.extend_from_slice(&SILENCE_FRAME);
    frame.extend_from_slice(&SILENCE_FRAME);
    frame
};
match prepared.start(source).await? {
    EndReason::ConsumerStop => println!("stopped through the handle"),
    EndReason::SourceEnded => println!("the source ended"),
    other => println!("the speaker ended the session: {other:?}"),
}
```

The same code is the compiled example in the crate documentation (`cargo test -p beo-mozart --features tokio --doc` compiles it; it is not run, because it needs a speaker).

**Delivery contract** (code-derived: `session/events.rs`, `session/supervisor.rs` and their tests):

- The receiver is a bounded tokio channel of 64 events. One slot is reserved for `Ended`, so a consumer that never reads cannot block the teardown; other events that do not fit are dropped with a warning.
- `Ended` is always the last event, and the channel closes after it, so `recv()` returns `None` afterwards.
- Events are advisory. A pause by the speaker never ends the session: `PausedBySpeaker` is a notice, RTP keeps flowing, and what to do about the pause is the consumer's decision.
- Drop means stop, best effort. Dropping the `PreparedSession`, or dropping the future of `start()` (and of `run` and `run_with_source`), ends the session like `SessionHandle::stop()`, with `EndReason::ConsumerStop`. The Disconnect is sent by a supervisor task, which needs a running tokio runtime; while the runtime is shutting down, the XMPP connections are shut down and the background tasks aborted without a Disconnect. Before this API, dropping the future of `run_with_source` never sent the Disconnect. To end a session cleanly, call `stop()` and wait for `Ended`.
- Dropping only the event receiver does not end the session.
- A prepared session has no timeout in the library. It ends when the speaker leaves, when you stop it or when something fails.

**End reasons.** `start()` returns `Ok(reason)` for every end that is not an error, and `Err` when the reason is `Error`.

| `EndReason` | When it appears | Needs the watcher |
|---|---|---|
| `ConsumerStop` | `SessionHandle::stop()`, or dropping the `PreparedSession` or the `start()` future | no |
| `SourceEnded` | your source returned an empty `Vec` | no |
| `SpeakerDisconnect` | the speaker sent a Disconnect and the library could not name a cause; without the watcher this is every Disconnect from the speaker | no |
| `Standby` | the speaker's Disconnect, followed by its power state `networkStandby` | yes |
| `SourceSwitch` | the speaker's Disconnect, with its active source changed away from `beolink` after `prepare()` returned | yes |
| `Error(String)` | a clock task stopped, the RTP sender gave up, or every XMPP connection closed without a Disconnect | no |

The enum is `#[non_exhaustive]`, so a `match` needs a wildcard arm. With the watcher, `Ended` for a Disconnect comes up to 750 ms after it (plus up to one second when the library has to read the power state over REST). The reasons `Standby` and `SourceSwitch` and the pause events come from the speaker's notification WebSocket and REST playback state, which are plain, unauthenticated messages on the local network, so any host on it can forge them (code-derived).

**What was shown live** (Beosound Level 6476 and Beosound Emerge 2738, firmware 6.5.0.26, 2026-12-10; details and run counts in [Session Flow, section 20.6](protocols/session-flow.md#206-limits)):

- Per speaker, the library's hold, stop and takeover runs showed `ConsumerStop` on both the Level and the Emerge.
- `SourceEnded`, `Standby` and `SourceSwitch` were shown through the library on both speakers: on the Level in 1, 2 and 1 runs, on the Emerge in 1 run each (the Emerge's `SourceEnded` run was the ear test below, without the watcher).
- The pause and resume events, the event timing and the session staying open through a pause were shown through the library on the Level (6476) only, one run per trigger (REST, the device's button, the B&O app). They were not shown on the Emerge, and nothing is inferred for it.
- `SpeakerDisconnect` was shown on the Level (one run, without the watcher) and on the Emerge (without the watcher, with an earlier library build).
- `Error` was shown live once, on the Emerge, by a power cut during a held session (below). A REST reboot of the Emerge produced a Disconnect first, so that session ended with `SpeakerDisconnect`.

**A speaker that loses power.** In one run on the Emerge (held session, watcher on, library without liveness settings) a power cut produced no Disconnect and no FIN or RST on TCP 5222; the connections stayed half-open and the library reported no event for 300 s ([Session Flow, section 20.6](protocols/session-flow.md#206-limits)). Since then the library sets TCP keepalive (first probe after 10 s idle, 3 probes 5 s apart) and, on Linux and Android, `TCP_USER_TIMEOUT` of 20 s on every XMPP connection to the speaker. It is designed to end such a session with `Error("XMPP connections closed without Disconnect")` at most about 27 s after the speaker's last packet (25 s in the kernel, then a 2 s wait for a replacement connection; other platforms may take longer). In one live re-run on the Emerge (held session, watcher on) the session ended with that error 15.0 s after the speaker's last packet. `SessionHandle::stop` during the detection window was not measured, and a power cut during streaming, a power cut on the Level and a Wi-Fi loss were not tested. On platforms other than Linux and Android the bound is longer; if you need a tighter bound, run your own timeout and call `stop()`.

**The watcher (opt-in).** `PausedBySpeaker`, `ResumedBySpeaker` and the reasons `Standby` and `SourceSwitch` need two things: the crate feature `watcher` (it adds the optional dependencies tokio-tungstenite, futures-util and serde_json; without the feature the crate gains no dependency) and `config.watch_playback = true` (default `false`). `watch_playback` needs `speaker_ip` to be an IP address. Without the `watcher` feature, `prepare()` returns an `InvalidInput` I/O error when `watch_playback` is set, before anything is advertised or bound. Without `watch_playback` the library has no pause signal, because the speaker sends no XMPP stanza for a pause on a session that does not send `_notification-subscribe`, which this library does not (observed on the Level for REST, the device's button and the B&O app; REST only on the Emerge; [Session Flow, section 19](protocols/session-flow.md#19-speaker-side-pause-and-resume)). With the watcher, the event follows the speaker's WebSocket notification, or the REST playback state (polled every 500 ms) while the WebSocket is down. In the Level's runs the library's event followed the speaker's own notification by at most 115 microseconds; the REST fallback's bound is from the design and unit tests and was not forced live ([Session Flow, section 20.5](protocols/session-flow.md#205-session-events-and-their-timing)).

**Hold and takeover.** A prepared session stayed valid for holds of 30 s, 300 s and 1800 s on both speakers, with no Disconnect during the hold; holds over 30 minutes were not tested ([Session Flow, section 20.2](protocols/session-flow.md#202-how-long-a-prepared-session-stays-valid)). In one ear test per speaker (a 20 s hold, then a tone) the speaker stayed silent until `start()` and played the tone from the RTP that followed, after the default 3 s silence preroll; the `session` example's `--tone <hz>` option makes that check repeatable. Preparing took both speakers away from an idle line input about 0.6 to 0.7 s after the `session-request`, so call `prepare()` when Play is imminent, not early; a speaker that plays a network stream was not tested ([Session Flow, section 20.3](protocols/session-flow.md#203-prepare-while-another-source-plays)).

**Example flags.** `examples/session.rs` takes `--hold <secs>`, `--stop-at <secs>` and `--watch` (see "Run a session"). It prints one line per event, for example `event: <host unix ms> <offset ms> Started`, and ends with `end_reason: ConsumerStop` (or the reason, or the error). Ctrl-C after `prepare()` returned calls `stop()`, so the run ends with `ConsumerStop` and a Disconnect; a second Ctrl-C exits at once with code 130. A hold ends early when the session ends during it. The live evidence for hold, takeover, end causes and event timing is in [Session Flow, section 20](protocols/session-flow.md#20-prepared-sessions-and-session-events).

## Encoding audio

`run_with_source` calls your closure once per 10 ms of audio. Each call must return one 312-byte frame, made of two 156-byte LC3plus HR halves (dual mono), and an empty `Vec` ends the stream (code-derived). For the preroll at the start of a session the library itself sends `rtp_bede::SILENCE_FRAME`, one 156-byte silence frame per channel (code-derived).

**The `codec` module.** `codec::Lc3PlusStereoEncoder` holds two LC3plus HR mono encoders (48 kHz, 10 ms frames, high-resolution mode). Its `encode_interleaved` takes 960 interleaved 16-bit samples (480 per channel, left sample first) and returns the 312 bytes `run_with_source` expects: the left channel's 156-byte frame, then the right channel's. `encode_planar` takes the two channels as two 480-sample slices. A slice of another length panics. Zero samples encode to `rtp_bede::SILENCE_FRAME` in each half. For mono audio, `codec::Lc3PlusEncoder` encodes one 156-byte frame; send it in both halves (code-derived; tests in `codec`). Which half a speaker plays on its left has not been tested ([Codec Details, Open Questions](protocols/codecs.md#open-questions)). The module was added in version 0.2.1.

The source closure, copied by hand:

```rust
use beo_mozart::codec::Lc3PlusStereoEncoder;

let mut encoder = Lc3PlusStereoEncoder::new();
// `pcm` holds the next 960 interleaved samples (10 ms); at the end of the audio
// the source returns an empty Vec instead.
let source = move || encoder.encode_interleaved(&pcm).to_vec();
```

`beo-stream` uses the same encoders: `Lc3PlusStereoEncoder` for stereo WAV files and `Lc3PlusEncoder` for mono files, the tone and stdin; the `beo-tools` crate re-exports `Lc3PlusEncoder` under its old path (code-derived). The source is [crates/beo-mozart/src/codec.rs](https://github.com/stiefenm/beo-mozart-protocol/blob/main/crates/beo-mozart/src/codec.rs). The reference flow for producing frames and handing them to the library's modules is [crates/beo-tools/src/bin/beo_stream.rs](https://github.com/stiefenm/beo-mozart-protocol/blob/main/crates/beo-tools/src/bin/beo_stream.rs); the tool itself is described in [beo-stream](tools/beo-stream.md). `beo-stream` drives the individual modules (`ptp_master`, `sptp`, `xmpp`, `heartbeat`, `rtp_bede`) rather than `Session` (code-derived). Build options for the codec are in [Codec Details](protocols/codecs.md#availability).

## API reference

The crate is not on crates.io, so docs.rs has no copy, and the book does not host rustdoc. In a clone of the repository, build and open it with:

```sh
cargo doc -p beo-mozart --no-deps --features watcher --open
```

## Open Questions

- Which handshake stanzas a speaker needs: see [Session Flow, Open Questions](protocols/session-flow.md#open-questions).
- What the `ver` value in the `_beocore._tcp` record does: see [mDNS Service Advertising, Open Questions](protocols/mdns-services.md#open-questions).
- The `DEFAULT_EPOCH_NS` fallback, used when no PTP Sync arrives within 5 s, has not been tested on hardware: see [PTP Clock Synchronization, Open Questions](protocols/ptp-clock.md#open-questions).
- `Session::run_with_source` has hardware records on a Beosound Level (2026-12-01, mdns-sd backend) and on a Beosound Emerge 2738 and a Beosound Level 6476 (2026-12-09, avahi backend, firmware 6.5.0.26); other models and firmware versions are untested with it.
- Which half of the payload a speaker plays on its left: untested; see [Codec Details, Open Questions](protocols/codecs.md#open-questions).
- The prepared-session pause and resume events, their timing and the session staying open through a pause were shown through the library on a Beosound Level 6476 only; `SourceEnded`, `Standby` and `SourceSwitch` on the Level and, one run each, on the Beosound Emerge 2738. `EndReason::Error` was shown live once, by a power cut of the Emerge during a held session: before the liveness settings the session did not end within 300 s, after them it ended with the error 15 s after the speaker's last packet ([Session Flow, section 20.6](protocols/session-flow.md#206-limits)).
- `Session` with the avahi backend was run against speakers on one Linux laptop with avahi-daemon (2026-12-09, 2 of 2 runs per speaker, see the mDNS backend paragraph above). Untested: other hosts (for example Raspberry Pi OS on aarch64) and the mdns-sd fallback of `Auto` on a host without avahi-daemon.
