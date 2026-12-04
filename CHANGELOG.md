# Changelog

All notable changes to this project are recorded in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crates follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html); before 1.0.0 a minor version may contain breaking changes. The version number and the release tag cover the `beo-mozart` and `beo-tools` crates; `liblc3-sys` keeps its own version.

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

[0.2.0]: https://github.com/stiefenm/beo-mozart-protocol/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/stiefenm/beo-mozart-protocol/releases/tag/v0.1.0
