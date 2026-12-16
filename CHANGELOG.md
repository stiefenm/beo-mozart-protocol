# Changelog

All notable changes to this project are recorded in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crates follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html); before 1.0.0 a minor version may contain breaking changes. The version number and the release tag cover the `beo-mozart` and `beo-tools` crates; `liblc3-sys` keeps its own version.

## [0.3.0] - 2026-12-16

### Breaking changes

- In `beo-tools`, the mDNS helpers deprecated in 0.2.1 are removed: `advertise_mdns`, `MdnsHandle` and `sweep_stale_advertisers`. The replacements are `advertise_services_with`, `MdnsAdvertisement` and `sweep_stale_publishers` in `beo_mozart::mdns`. What to change is in "Migrating from 0.2.1" below.
- Dropping a `PreparedSession`, or the future of `PreparedSession::start`, `Session::run` or `Session::run_with_source`, now sends a Disconnect to the speaker (best effort, from a supervisor task that needs a running tokio runtime). In 0.2.1, dropping the future of `run_with_source` sent none.
- A silent close of every XMPP connection (no Disconnect from the speaker) now ends the session with `EndReason::Error`, and `start`, `run` and `run_with_source` return `Err`. In 0.2.1 the session kept running.
- The mdns-sd backend of `beo_mozart::mdns` publishes the `_bangolufsen._tcp` instance `<name>-<run id>` and the TXT keys of the avahi backend, with no `jid` key. `build_bangolufsen_txt_records` ignores its `jid` argument and returns no `jid` pair.
- `beo-stream --preroll-ms` defaults to 3000 ms; in 0.2.1 it was 2000 ms. The library default `SessionConfig::preroll_secs` (3.0) is unchanged.
- The per-packet log lines of the PTP master and the SPTP responder (`PTP Sync+FU`, `PTP Announce`, `PTP Delay_Resp`, `SPTP: req from`) are at `debug`; in 0.2.1 a sample of them was at `info`.
- The two waits before the speaker's `session-request` end on events instead of after a fixed time (the wait before the outbound XMPP connection, 5 s in 0.2.1, ends on the speaker's own negotiation-request and is capped at 5 s; the 2 s sleep after the PTP master started is gone). A session of a speaker that does not send that negotiation-request still waits 5 s.

### Migrating from 0.2.1

This section is for any caller that depends on `beo-mozart` or `beo-tools` at the 0.2.1 tag. The list above says which behaviours differ, and each paragraph below says what to do about it. The API items named here were compiled in a scratch crate against the 0.3.0 tree.

To use the new session API, call `Session::prepare`. It runs the session up to the speaker's `session-request` and returns a `PreparedSession` and a `SessionEvents` receiver. No audio goes out until `PreparedSession::start` is called with the payload source; `start` returns the `EndReason`. `Session::run` and `Session::run_with_source` stay as wrappers over `prepare` plus `start` with their signatures unchanged, so a caller that does not need the split can stay on them; the behaviour changes listed above apply to them. The details are in the library page of the book, "Prepare, events and stop", and in docs/session-flow.md, section 20.

Read the session's events from the `SessionEvents` receiver. A `SessionEvent` is `Started`, `PausedBySpeaker`, `ResumedBySpeaker` or `Ended { reason }`, with `Ended` always last. `SessionEvent` and `EndReason` are `#[non_exhaustive]`, so a `match` on either needs a wildcard arm. The receiver is bounded: read it, because `Started` and the pause events are dropped when it is full.

Pause and resume events, and the end reasons `Standby` and `SourceSwitch`, come only from the watcher: build with the cargo feature `watcher` (which needs `tokio`) and set `SessionConfig::watch_playback` to `true`. Without both, there are no pause events and a speaker Disconnect is reported as `SpeakerDisconnect`. With `watch_playback` set and no `watcher` feature, `prepare` returns an `InvalidInput` error. A pause by the speaker never ends the session; what to do about it is the caller's decision.

To stop a session from another task, call `PreparedSession::handle` before `start` to get a `SessionHandle`, which can be cloned, and call `SessionHandle::stop`. The session then ends with `EndReason::ConsumerStop`.

If your code calls `advertise_mdns`, `MdnsHandle` or `sweep_stale_advertisers` from `beo-tools`, switch to `beo_mozart::mdns`: call `advertise_services_with` and keep the returned `MdnsAdvertisement` for as long as the advertisement is to last, and call `sweep_stale_publishers` where the old sweep ran. If your code calls `build_bangolufsen_txt_records`, note that the function ignores its `jid` argument and returns no `jid` pair, so do not read one from the result.

If your code relied on dropping a future or a `PreparedSession` to leave the speaker's session open, it no longer can: the drop now sends a Disconnect, so hold the `PreparedSession` or the future for as long as the session is to live, and end it with `SessionHandle::stop` or by returning an empty `Vec` from the source. A restart loop that treated a silent close of the XMPP connections as a session that was still running now gets `EndReason::Error` and an `Err`, and can retry or report it. The silent close is detected through TCP keepalive and a user timeout; by design a vanished speaker ends the session at most about 27 s after its last packet, and one live power cut of an Emerge ended it after 15 s (docs/session-flow.md, section 20.6).

To keep the old `beo-stream` preroll, pass `--preroll-ms 2000`; a library caller sets `SessionConfig::preroll_secs` to the value it wants. Preroll and `lead_ms` values that depend on the speaker model belong in the caller's own settings, not in this library. The per-packet PTP and SPTP lines are now at `debug`: a caller that read them from the log at `info` enables `debug` logging for them. `Session` and `beo-stream` log one `clock liveness:` line at `info` every 10 minutes with the packet totals.

If your code listed the TXT keys of the mdns-sd backend or looked for its `-mdns` instance name, read the instance name and the keys the avahi backend publishes. The `_beocore._tcp` record is unchanged.

### Added

- The `session` example takes `--tone <hz>`: it streams a LC3plus-encoded sine tone (0.3 of full scale, dual mono) instead of silence, so a listener can tell when the speaker starts to play, and prints `first_tone_frame_ms:` when the session takes the first tone frame.

- `beo_mozart::timing` module: `TimingMark` (`#[non_exhaustive]`, 18 named milestones of a session start), `SessionTimeline` (first-write-wins marks with offsets from the creation of the timeline: `new`, `mark`, `get`, `interval`, `snapshot`, `start_unix_ms`) and `TimingEntry`. It uses the standard library only.
- `SessionConfig::timeline` (`Option<Arc<SessionTimeline>>`, default `None`): `Session::run_with_source` records the timing marks of its steps into it. With `None` the behaviour is unchanged.
- `examples/session.rs` prints `timing: <name> <offset_ms>` lines for the marks reached.
- `beo-stream --timing` prints a per-step table of the session start on stderr at the end of every run, with the waits of the start (mDNS settle sleep, BMCA wait, XMPP outbound wait, preroll) as their own rows: a wait of a fixed length is printed as `(fixed N s)`, a wait that ends on an event as `(timeout N s)` with its cap. `beo-stream --timing-json <PATH>` writes one `beo-stream-timing/1` record per run. Both poll the speaker's REST playback state (`GET /api/v1/playback/state`, every 100 ms) for a `rest_playback_started` mark, which is the REST state and not audible sound. Without either flag nothing changes.
- `Session::prepare`, which runs the session steps up to the speaker's `session-request` and returns a `PreparedSession` and a `SessionEvents` receiver, and `PreparedSession::start`, which sends the audio and returns the `EndReason`. `PreparedSession::handle` returns a cloneable `SessionHandle`, and `SessionHandle::stop` ends the session from any task. New types in `beo_mozart::session`: `SessionEvent` (`Started`, `PausedBySpeaker`, `ResumedBySpeaker`, `Ended { reason }`), `EndReason` (`SpeakerDisconnect`, `Standby`, `SourceSwitch`, `ConsumerStop`, `SourceEnded`, `Error(String)`), `SessionEvents`, `PreparedSession` and `SessionHandle`. Both enums are `#[non_exhaustive]`. The events come through a bounded channel of 64; `Ended` is always the last event and the channel closes after it. A pause never ends the session.
- `SessionConfig::watch_playback` (default `false`) and the cargo feature `watcher`, which requires `tokio` and adds the optional dependencies `tokio-tungstenite`, `futures-util` and `serde_json`. With both, a session watches the speaker's playback state (notification WebSocket, with a REST poll as fallback) from `prepare()` on, reports `PausedBySpeaker` and `ResumedBySpeaker`, and names a speaker Disconnect `Standby` or `SourceSwitch` when the speaker's power or source state says so. Without the feature, `prepare()` returns an `InvalidInput` I/O error when `watch_playback` is set. Without `watch_playback`, a speaker Disconnect is reported as `SpeakerDisconnect` and the session has no pause events.
- `XmppSession::connections_lost`, a `watch::Receiver<bool>` that turns `true` when every XMPP connection of the session has closed without a Disconnect.
- `TimingMark::StartCalled` (`start_called`), set when `PreparedSession::start` is called.
- `TimingMark::SpeakerHandshakeDone` (`speaker_handshake_done`), set when the library has answered the target speaker's own negotiation-request on an inbound connection addressed to our JID, and `TimingMark::FirstTargetDelayReq` (`first_target_delay_req`), set when the first PTP Delay_Req from the target speaker reaches the library's PTP master. `beo-stream --timing` shows them as the steps `speaker_handshake` and `target_follows_clock`.
- `examples/session.rs` takes `--preroll <secs>` (`SessionConfig::preroll_secs`), `--lead-ms <ms>` (`SessionConfig::lead_ms`), `--tone-marker` and `--tone-marker-at-ms <ms>` (a pulse pattern at the start of the tone or at an offset into it, for a microphone analysis) and `--timing-json <path>` (one `beo-stream-timing/1` record with `"tool": "session-example"`), and prints `wait_variant:`, `preroll_ms:` and `lead_ms:` lines before anything is bound. `serde_json` is a dev-dependency of `beo-mozart` for the record.
- The test-only environment variable `BEO_DEBUG_WAIT_VARIANT` (`outbound=event|immediate|fixed`, `bmca=event|zero|fixed`, and in `beo-stream` `settle=fixed|none`), read by `beo-stream` and by the `session` example, selects the waits of a session start for one run; `outbound=fixed,bmca=fixed,settle=fixed` is the start as it was in 0.2.1. `beo-stream` prints `wait variant (test-only): <name>` when it is set, and every `beo-stream-timing/1` record has the field `wait_variant`. The library reads no environment variable for the waits.
- `tools/mic_onset.py content` finds the start of our own audio in a microphone recording (a marker pattern in a test tone, the onset of the steady tone and a clean-start check; record `mic-content/1`), separately from the speaker's own start-up burst. `tools/rtp_gap.py` reports the largest gap between the RTP packets of a run in a capture taken on the sending host (record `rtp-gap/1`). `tools/timing_summary.py` also reads `mic-content/1` records.
- A `deny` job in the CI workflow runs `cargo deny check` against `deny.toml` (licences, advisories, bans and sources), and `beo-tools` and `liblc3-sys` declare `license = "MIT OR Apache-2.0"` in their manifests.
- `examples/session.rs` takes `--hold <secs>`, `--stop-at <secs>` and `--watch`, and prints one `event: <host unix ms> <offset ms> <event>` line per session event, a `prepared_ms:` line and an `end_reason:` line. Ctrl-C after `prepare()` returned calls `SessionHandle::stop` (a second Ctrl-C exits at once with code 130), and a `--hold` ends early when the session ends during it.
- `beo-pcap anonymize --findings-report <PATH>` writes a private per-finding report (mode 0600) with the input frame, protocol, class, offset and matched bytes of every self-audit finding.
- `pause_probe.py --observe` (records a pause and resume made by the device's button or the B&O app without sending a write request), `--log-only <seconds>` (logs the WebSocket frames and REST changes only) and `--poll-power` (also polls `GET /api/v1/state/power`).
- Measurement helpers in `tools/`, Python 3 standard library only, each with a `--self-test`: `pause_probe.py` (drives a REST pause and resume and logs the speaker's WebSocket notifications and REST playback state), `mic_onset.py` (finds the onset of a click or tone in a microphone recording, measures the repeatability of the click synchronisation and checks that the recording is audible) and `timing_summary.py` (min, median and max tables from `beo-stream --timing-json` records and `mic_onset.py` records).

### Changed

- A session start no longer has two fixed waits. The wait before the outbound XMPP connection, 5 s before, now ends when the library has answered the speaker's own negotiation-request on an inbound connection addressed to our JID (`speaker_handshake_done`), and is capped at the old 5 s. The 2 s sleep after the PTP master started is gone. `Session` and `beo-stream` use the same code for both, and `beo-stream` no longer sleeps 1 s after the mDNS advertisement. In live runs on one Beosound Emerge 2738 and one Beosound Level 6476 (firmware 6.5.0.26) with the `session` example, the first RTP packet of a cold start went out 0.95 to 1.37 s after the start (16 runs, 2026-12-15) against 7.5 to 8.3 s with the fixed waits (4 runs, 2026-12-09). What the change rests on, and its limits (docs/session-flow.md, section 18, "Shorter start"): with no wait before the outbound connection the speakers sent no session-request in 8 of 8 runs, so that wait stays as an event wait; the wait on the handshake was chosen after its A/B runs although one of its 11 runs failed, because the fixed 5 s failed as often on the same speaker; removing the 2 s sleep rests on 18 microphone runs with a 3000 ms preroll, made after a first series had been inconclusive; `beo-stream` ran twice without the settle sleep and, with all three changes together, once per speaker (2026-12-15, silence input: the first RTP packet went out 1.11 s and 1.25 s after the start, the REST lookup of the speaker's JID included, with no gap in the RTP sent); a `beo-stream` run of 10 minutes or more was not made, so its `clock liveness:` line has not been seen against a speaker. Other models and firmware versions were not tested: a speaker that does not send the negotiation-request gets the old 5 s. The time to audible sound with the default 3000 ms preroll was not measured in the final runs; it is estimated at 5.80 s (Emerge) and 5.87 s (Level) for a cold start and 4.72 s (Emerge) and 4.67 s (Level) for a prepared start (medians of 8 runs each), above the targets of 5 s and 2 s this work had.
- The per-packet log lines of the PTP master and the SPTP responder (`PTP Sync+FU`, `PTP Announce`, `PTP Delay_Resp`, `SPTP: req from`) are now at `debug` level, every packet; in 0.2.1 a sample of them was logged at `info`. A `Session` and `beo-stream` log one `clock liveness:` line at `info` every 10 minutes with the packet totals and their increase since the previous line. `PTP Master: listening` and `SPTP: responder listening` stay at `info`.
- `beo-stream --preroll-ms` now defaults to 3000 ms; before, it defaulted to 2000 ms. The library default, `SessionConfig::preroll_secs` 3.0 s, is unchanged, so `beo-stream` and a library session now start with the same preroll (a test compares the two defaults). The value rests on live tests of 2026-12-15 on one Beosound Emerge 2738 and one Beosound Level 6476 (firmware 6.5.0.26, microphone recordings of a tone): the smallest preroll at which every run started cleanly was 2000 ms for a start right after the session is set up (Emerge 2000, Level 1500) and 370 ms for a prepared session started after a 30 s hold (Emerge 370, Level 0), judged by a rule that tolerates a level drop in the first 5 s of the tone, and 3000 ms is the next value above 2000 ms in the list of values that was used. To keep the old `beo-stream` behaviour pass `--preroll-ms 2000`; a library user who wants the documented minimum sets `config.preroll_secs = 2.0`. The runs, the rule and the limits are in docs/sptp-clock.md, "Convergence Behavior".
- The `tokio` feature of `beo-mozart` now depends on `socket2` (0.6, already in the dependency tree through tokio), used to set the TCP keepalive options on the XMPP connections.
- `Session::run` and `Session::run_with_source` are wrappers over `prepare` plus `start`. Their signatures are unchanged, and the behaviour changes of the Breaking changes list apply to them.
- The lint job of the CI workflow also builds the `beo-tools` documentation with rustdoc, warnings denied. The `parse_avahi_browse` doc no longer links a private item.
- Dropping the future of `run`, `run_with_source` or `PreparedSession::start`, or dropping a `PreparedSession`, now ends the session with a Disconnect (best effort: the Disconnect is sent by a supervisor task, which needs a running tokio runtime). Before, dropping the future of `run_with_source` did not send a Disconnect.
- A silent close of every XMPP connection (no Disconnect from the speaker) now ends the session with an error (`EndReason::Error`, and `Err` from `start`, `run` and `run_with_source`). Before, only a Disconnect from the speaker or the end of the source ended the session, so a silent close left it running. A speaker that loses power or drops off the network leaves the connections half-open (no FIN, no RST), so every XMPP connection to the speaker now has TCP keepalive (first probe after 10 s idle, 3 probes 5 s apart) and, on Linux and Android, `TCP_USER_TIMEOUT` of 20 s. A vanished speaker is designed to end the session with the same error at most about 27 s after its last packet (25 s in the kernel, then a 2 s wait in which a replacement connection keeps the link; other platforms may take longer). A live power cut run before these settings existed produced no event in 300 s; with them, one live power cut (Emerge, held session) ended the session with the error 15 s after the speaker's last packet.
- `beo-pcap anonymize` rewrites the mDNS hostname and the `fn=` and `name=` TXT values of a publisher host named with `--host`, and no longer scans RTP audio payload as text.
- The mdns-sd backend now publishes the same `_bangolufsen._tcp` instance name (`<name>-<run id>`) and the same TXT keys in the same order as the avahi backend; its `_bangolufsen._tcp` TXT record has no `jid` key. Before, the mdns-sd backend published the instance `<name>-mdns` and a trailing `jid` key. The `_beocore._tcp` record is unchanged. `mdns::build_bangolufsen_txt_records` no longer returns a `jid` pair and ignores its `jid` argument.

### Removed

- In `beo-tools`: the mDNS helpers deprecated in 0.2.1 are removed, `advertise_mdns`, `MdnsHandle` and `sweep_stale_advertisers`. Use `beo_mozart::mdns` instead: `advertise_services_with` (keep the returned `MdnsAdvertisement`) and `sweep_stale_publishers`.
- `beo-mozart` no longer depends on `deku` and `winnow`; nothing in the crate used them.

### Open points

These are not shown, or not met, in this release. Each points to the question that holds the detail.

- The start targets are missed by estimate with the defaults: 5.80 s (Emerge) and 5.87 s (Level) to audible sound for a cold start against the target of 5 s, and 4.72 s (Emerge) and 4.67 s (Level) for a prepared start against 2 s (medians of 8 runs each). The final series was made without a microphone, and the prepared figure extrapolates from runs at shorter prerolls (docs/session-flow.md, Open Questions, the cold and prepared start questions).
- The speaker's pause and resume events, their timing and the session staying open through a pause were shown live on the Beosound Level 6476 only; the Beosound Emerge 2738 half is open. `SpeakerDisconnect` was shown on the Emerge only without the watcher and with an earlier library build (docs/session-flow.md, section 20.6).
- `EndReason::Error` was shown live once: an Emerge power cut during a held session. A power cut on the Level and a Wi-Fi loss were not tested (docs/session-flow.md, section 20.6).
- `beo-stream` was not run for 10 minutes or longer against a speaker, so its `clock liveness:` line was not seen live (book page `beo-stream`, Open Questions).
- Speakers other than the Level 6476 and the Emerge 2738 on firmware 6.5.0.26 were not tested; a speaker that does not send the negotiation-request gets the old 5 s wait (docs/session-flow.md, Open Questions).
- The channel order of the 312-byte stereo payload is unverified: which half a speaker plays on its left has not been tested (docs/codecs.md, Open Questions).

## [0.2.1] - 2026-12-04

### Added

- `mdns::MdnsBackend` (`Auto`, `Avahi`, `MdnsSd`; `#[non_exhaustive]`, default `Auto`), `mdns::advertise_services_with` and `MdnsAdvertisement::backend`: advertising through avahi-daemon (`avahi-publish-service` child processes) or through the in-process mdns-sd responder. `Auto` uses avahi when `avahi-publish-service` is on `PATH` and avahi-daemon's socket accepts a connection, and falls back to mdns-sd otherwise or when the publishers exit right after their start.
- `SessionConfig::mdns_backend` (default `MdnsBackend::Auto`), used by `Session::run_with_source`.
- `mdns::sweep_stale_publishers`: terminates the `avahi-publish-service` processes that an ended program left behind and leaves the publishers of a running program alone.
- On Linux the avahi publishers get SIGTERM from the kernel when the advertising program ends (`PR_SET_PDEATHSIG`), so a killed program leaves no publisher behind. A local test on 2026-12-04 checked this after `kill -TERM` and `kill -KILL`; it was not tested against a speaker.
- `codec` module in `beo-mozart`, behind the default `codec-lc3plus` feature: `Lc3PlusStereoEncoder` encodes 10 ms of 48 kHz 16-bit stereo PCM, interleaved (`encode_interleaved`) or as two channel slices (`encode_planar`), into the 312-byte dual-mono payload that `Session::run_with_source` and the `rtp_bede` senders send. The left channel's 156-byte frame comes first; which half a speaker plays on its left has not been tested. Zero input gives `rtp_bede::SILENCE_FRAME` in each half.
- `codec::Lc3PlusEncoder` (mono) and the constants `SAMPLES_PER_FRAME` (480), `FRAME_BYTES` (156) and `STEREO_FRAME_BYTES` (312).

### Changed

- On a host where avahi-daemon is reachable, `Session::run_with_source` advertises through `avahi-publish-service` instead of mdns-sd. Set `mdns_backend` to `MdnsBackend::MdnsSd` for the previous behaviour. This path of `Session` has not been run against a speaker.
- `beo-stream` uses the library publisher, with the same publisher arguments and the same backend log lines. Its start-up sweep no longer terminates the publishers of another running program that uses the library. On Linux a forced exit or `kill -KILL` leaves no publisher. When avahi-daemon's socket does not accept a connection, it uses mdns-sd without starting the publishers.
- `beo_tools::Lc3PlusEncoder` is a re-export of `beo_mozart::codec::Lc3PlusEncoder`; its API is unchanged.
- `beo-stream play` encodes stereo WAV files with `Lc3PlusStereoEncoder`; the payloads are byte-identical to before.
- Release binaries are built with one job per target. macOS builds are best effort: a release no longer waits for or fails on macOS, and a release can lack some macOS binaries. The v0.2.0 release lacks `beo-sniff` for `x86_64-apple-darwin` and `beo-discover` for `aarch64-apple-darwin`.

### Deprecated

- In `beo-tools`: `advertise_mdns`, `MdnsHandle` and `sweep_stale_advertisers`. Use `beo_mozart::mdns` (`advertise_services_with`, `MdnsAdvertisement`, `sweep_stale_publishers`) instead.

## [0.2.0] - 2026-12-04

### Breaking changes

- `session::SessionConfig` is `#[non_exhaustive]` and has the new public field `lead_ms: i32`. Outside the crate, build it with `SessionConfig::new` and then set its fields; a struct literal or `..` update syntax no longer compiles.
- `xmpp::XmppSessionInfo` and `rtp_bede::RtpSenderStats` are `#[non_exhaustive]`: read their fields as before, create `RtpSenderStats` with `RtpSenderStats::default()`, and use `..` in patterns that destructure them.
- The error enum `BeoMozartError` is `#[non_exhaustive]`: a `match` on it outside the crate needs a wildcard arm (`_ => ...`).

### Added

- `SessionConfig::lead_ms`: the BEDE playout lead for `Session`, -1000 to 1000 ms, default 0. A value outside the range makes `Session::run_with_source` return an `InvalidInput` I/O error before anything is advertised or sent; it is never clamped. Whether the audible output moves by the lead has not been measured, and a negative lead has not been tested on hardware.
- In `rtp_bede`: `MIN_LEAD_MS` (-1000), `initial_ptp_counter_ns_signed` and, with the `tokio` feature, `run_rtp_sender_with_lead_signed` and `run_rtp_sender_with_stats_signed` for a signed lead. The unsigned functions and `MAX_LEAD_MS` keep their signatures and output.
- `tools/bede_lead.py`: a Python 3 standard-library script that measures the BEDE stamps of a capture against the leader's SPTP clock and reproduces the figures in [docs/rtp-bede.md](docs/rtp-bede.md#render-delay-compensation).
- Library documentation: a "Using the library" section in the README, the book page "Using the beo-mozart library", and a "Getting started" section in the crate documentation.

### Changed

- `beo-stream --lead-ms` and `BEO_LEAD_MS` accept -1000 to 1000 ms instead of 0 to 1000. A negative value stamps each packet before its send time; its audible effect is untested on hardware.
- The documentation states the measured BEDE timing: the native leader in the reference capture adds no render delay and stamps about 4 ms behind its own SPTP clock, and the library stamps the send time plus the lead. See [docs/rtp-bede.md](docs/rtp-bede.md#render-delay-compensation).

### Deprecated

- `SessionConfig::render_delay_ms` and `XmppSessionInfo::render_delay_ms` (`#[deprecated]`), and the `render_delay_ms` parameter of `compute_bede_ptp_bytes` and of the `run_rtp_sender` functions (documented; pass 0). Behaviour is unchanged: `Session` never read the configuration field, and the XMPP value is always 0. Shift playout with the lead instead.

### Fixed

- `beo-pcap` (decode, stats, audit), `beo-sniff` and `beo-discover` exit with status 0, instead of panicking with a broken-pipe error, when the program reading their output exits early (for example `| head`).

## [0.1.0] - 2026-12-04

### Added

- First public release: the `beo-mozart` library, the tools `beo-discover`, `beo-sniff`, `beo-pcap` and `beo-stream`, the protocol documentation and the sanitized reference capture. The release assets are pre-built tools for Linux and macOS, and for Windows only `beo-discover` and `beo-sniff`.

[0.3.0]: https://github.com/stiefenm/beo-mozart-protocol/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/stiefenm/beo-mozart-protocol/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/stiefenm/beo-mozart-protocol/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/stiefenm/beo-mozart-protocol/releases/tag/v0.1.0
