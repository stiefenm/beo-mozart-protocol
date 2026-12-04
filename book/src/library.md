# Using the beo-mozart library

The `beo-mozart` crate is a Rust implementation of the Beolink Multiroom session steps documented in this book: mDNS advertisement, PTP master, SPTP responder, XMPP handshake, heartbeat and RTP/BEDE sender. The `beo-stream` tool is built on it. This page tells you how to depend on the crate, how to run its example session, and what it does not contain (an audio encoder).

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
| `mdns` | [mDNS Service Advertising](protocols/mdns-services.md) |
| `heartbeat` | [TCP Heartbeat](protocols/heartbeat.md) |
| `session` | [Session Flow](protocols/session-flow.md) (runs all of the above in order) |

The crate is async only behind the `tokio` feature: `Session` and the `run_*` functions need it, the packet builders and parsers do not.

## Add it as a dependency

The crate is version 0.2.0, needs Rust 1.88 or newer, and is not published on crates.io (code-derived: `crates/beo-mozart/Cargo.toml`). Depend on it as a git dependency pinned to the release tag, not to a branch:

```toml
[dependencies]
beo-mozart = { git = "https://github.com/stiefenm/beo-mozart-protocol", tag = "v0.2.0", default-features = false, features = ["tokio"] }
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

`default-features = false` skips the default `codec-lc3plus` feature. That feature compiles the C library liblc3 (through the `liblc3-sys` crate), and no code in `beo-mozart` calls it (code-derived). Leave it off unless you want the C build for your own purposes. The `tokio` feature enables `Session` and the async `run_*` functions; without it they are not compiled in (code-derived: they sit behind `#[cfg(feature = "tokio")]`).

The changes from 0.1.0 to 0.2.0, including the breaking ones, are listed in [CHANGELOG.md](https://github.com/stiefenm/beo-mozart-protocol/blob/main/CHANGELOG.md).

## Run a session

The repository contains a runnable example that drives `Session::run_with_source` end to end against one speaker. In a clone of the repository:

```sh
cargo run --release -p beo-mozart --features tokio --example session -- \
    192.168.1.20 2738.0000001.87654321@products.bang-olufsen.com 10
```

The three arguments are the speaker's IP address, the speaker's JID and the number of seconds to stream. The JID comes from `GET http://<speaker_ip>/api/v1/beolink/self` (field `jid`) or from `beo-discover info --ip <speaker_ip> --json`. The example streams dual-mono silence for the given seconds, then closes the session, and prints four lines on stdout: `result`, `elapsed_s`, `frames` and `ended_by`. The exit code is 0 when the session ended with `Ok`, 1 when it ended with an error and 2 for a usage error (code-derived: `examples/session.rs`).

The example uses UDP ports 3319, 3320 and 3195 and TCP port 5222: it binds UDP 3319 (`PTP_EVENT_PORT`), UDP 3195 (`SPTP_PORT`) and TCP 5222, and sends PTP general messages to port 3320 (`PTP_GENERAL_PORT`) from an ephemeral port (code-derived). `beo-stream` uses the same ports, so the two must not run at the same time.

Evidence (live test, 2026-12-01, Beosound Level): a session run with `Session::run_with_source` was discovered by the speaker, completed, and sent exactly one `Disconnect` at the end of the source. The record, with its limits, is in [mDNS Services](protocols/mdns-services.md#platform-limitation-avahi-daemon-and-userspace-mdns). That is the only hardware record of `Session::run_with_source` itself. Runs of `beo-stream`, which drives the same modules, are recorded for a Beosound Emerge (2026-12-02) and a Beosound Level (2026-12-03) in [Session Flow](protocols/session-flow.md#4-bidirectional-handshake).

The core of the example, copied by hand (see the full file for argument checking and output):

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

**Playout lead.** `SessionConfig::new` sets `lead_ms` to 0, and the example does not change it. To stamp every packet N ms after its send time, set `config.lead_ms` to N (-1000 to 1000, `rtp_bede::MIN_LEAD_MS` to `rtp_bede::MAX_LEAD_MS`) before `Session::new(config)`; when N is outside that range, `run_with_source` returns an error before anything is advertised or sent (code-derived). A negative N stamps every packet that many ms before its send time, for a sync group in which the speaker plays later than the other players (code-derived). If the magnitude of N exceeds the speaker's playout offset L, packets arrive after their play time. The expected result is dropouts or silence; this is untested. It is the same knob as `beo-stream --lead-ms` ([beo-stream](tools/beo-stream.md)). The speaker plays at stamp + L. L is the speaker's own value and was not measured, and whether the audible output moves by N has not been measured ([RTP/BEDE, Render Delay Compensation](protocols/rtp-bede.md#render-delay-compensation)). The field was added in version 0.2.0 and does not exist in 0.1.0 (code-derived).

The full example is [examples/session.rs](https://github.com/stiefenm/beo-mozart-protocol/blob/main/crates/beo-mozart/examples/session.rs). A second example, [examples/discover.rs](https://github.com/stiefenm/beo-mozart-protocol/blob/main/crates/beo-mozart/examples/discover.rs), browses mDNS for `_beocore._tcp` for 10 seconds (`cargo run -p beo-mozart --example discover`). No hardware record exists for it.

## Encoding audio

The crate contains no LC3plus encoder. `run_with_source` calls your closure once per 10 ms of audio. Each call must return one 312-byte frame, made of two 156-byte LC3plus HR halves (dual mono), and an empty `Vec` ends the stream (code-derived). For the preroll at the start of a session the library itself sends `rtp_bede::SILENCE_FRAME`, one 156-byte silence frame per channel (code-derived).

The encoder that `beo-stream` uses is `Lc3PlusEncoder` in the `beo-tools` crate, behind its `codec-lc3plus` feature ([crates/beo-tools/src/lib.rs](https://github.com/stiefenm/beo-mozart-protocol/blob/main/crates/beo-tools/src/lib.rs)). The reference flow for producing frames and handing them to the library's modules is [crates/beo-tools/src/bin/beo_stream.rs](https://github.com/stiefenm/beo-mozart-protocol/blob/main/crates/beo-tools/src/bin/beo_stream.rs); the tool itself is described in [beo-stream](tools/beo-stream.md). `beo-stream` drives the individual modules (`ptp_master`, `sptp`, `xmpp`, `heartbeat`, `rtp_bede`) rather than `Session` (code-derived). Build options for the codec are in [Codec Details](protocols/codecs.md#availability).

## API reference

The crate is not on crates.io, so docs.rs has no copy, and the book does not host rustdoc. In a clone of the repository, build and open it with:

```sh
cargo doc -p beo-mozart --no-deps --features tokio --open
```

## Open Questions

- Which handshake stanzas a speaker needs: see [Session Flow, Open Questions](protocols/session-flow.md#open-questions).
- What the `ver` value in the `_beocore._tcp` record does: see [mDNS Service Advertising, Open Questions](protocols/mdns-services.md#open-questions).
- The `DEFAULT_EPOCH_NS` fallback, used when no PTP Sync arrives within 5 s, has not been tested on hardware: see [PTP Clock Synchronization, Open Questions](protocols/ptp-clock.md#open-questions).
- `Session::run_with_source` has one public hardware record (Beosound Level, 2026-12-01); other models and firmware versions are untested with it.
