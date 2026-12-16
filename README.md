# Bang & Olufsen Mozart Audio Protocol

Wire-level protocol documentation for the Bang & Olufsen Mozart platform's audio streaming protocol — the transport used for Beolink Multiroom audio between Mozart-generation speakers.

As far as the authors know, no earlier public documentation of these protocols exists. B&O's official [Mozart Open API](https://github.com/bang-olufsen/mozart-open-api) is a REST API with a WebSocket notification channel for device control; its README and API documentation do not describe the audio transport.

## Getting started

1. **Read the documentation.** The rendered site is at <https://stiefenm.github.io/beo-mozart-protocol/>; the same pages are in [`docs/`](docs/) on GitHub.
2. **Build the tools.** Clone the repository with its submodule (the LC3plus codec is built from it), follow the prerequisites in [TESTING.md](TESTING.md), then build all four tools with one command:

   ```bash
   git clone --recurse-submodules https://github.com/stiefenm/beo-mozart-protocol.git
   cd beo-mozart-protocol
   cargo build --release -p beo-tools --features codec-lc3plus,pcap-analysis
   ```

3. **Find your speaker.** Run `./target/release/beo-discover scan`. If no speaker appears, or streaming times out, run `./target/release/beo-discover probe` and read [Multicast on WLAN](book/src/troubleshooting/multicast.md).
4. **Report what you found.** Fill in the [Device Compatibility Report](https://github.com/stiefenm/beo-mozart-protocol/issues/new?template=device-compatibility.yml) form. [TESTING.md](TESTING.md) explains what to include and how to redact it.

## What's documented

| Protocol | Port | Direction | Status |
|----------|------|-----------|--------|
| [Session Flow (XMPP/Beocore)](docs/session-flow.md) | 5222 | bidirectional (two TCP connections) | Documented; the capture starts after the XMPP connections were open |
| [SPTP Virtual Clock](docs/sptp-clock.md) | 3195 | unicast | Documented |
| [RTP/BEDE Audio Transport](docs/rtp-bede.md) | 30000 | leader → listener | Documented |
| [PTP Clock Sync](docs/ptp-clock.md) | 3319/3320 | multicast and unicast | Documented |
| [Heartbeat](docs/heartbeat.md) | 1234 | leader → listener | Documented; purpose open |
| [mDNS Services](docs/mdns-services.md) | 5353 | multicast | Documented |
| [Codec Negotiation](docs/codecs.md) | (via XMPP) | — | LC3plus HR decodes the capture; negotiation not in the capture; LPCM24 and Opus are [open questions](docs/codecs.md#open-questions) |
| [REST API (official)](https://github.com/bang-olufsen/mozart-open-api) | 80 | → speaker | Official Mozart Open API |

## CLI Tools

Four command-line tools for discovering, streaming to, and analyzing B&O Mozart speakers. Full documentation is in the [mdBook CLI Tools chapter](book/src/tools/README.md).

| Tool | Description |
|------|-------------|
| `beo-discover` | Discover Mozart speakers via mDNS; query device details via REST API |
| `beo-stream` | Stream audio (sine tone, WAV file, or stdin) using the full Beolink Multiroom protocol |
| `beo-pcap` | Decode and analyze Mozart protocol traffic from `.pcap` capture files (Linux/macOS) |
| `beo-sniff` | Monitor live PTP, SPTP, and RTP/BEDE traffic — no root required |

Pre-built binaries for Linux and macOS are available on [GitHub Releases](https://github.com/stiefenm/beo-mozart-protocol/releases). macOS builds are best effort: a release can lack some macOS binaries (v0.2.0 lacks two); build those from source.

## Using the library

The [`beo-mozart`](crates/beo-mozart) crate (version 0.3.0, Rust 1.88 or newer, not published on crates.io) implements the steps of [Building an Integration](#building-an-integration) below, and the `beo-stream` tool is built on it (code-derived). Depend on it as a git dependency pinned to the release tag:

```toml
[dependencies]
beo-mozart = { git = "https://github.com/stiefenm/beo-mozart-protocol", tag = "v0.3.0", default-features = false, features = ["tokio"] }
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

`default-features = false` skips the default `codec-lc3plus` feature. That feature compiles the C library liblc3 (a C compiler is needed) and enables the crate's LC3plus encoder, the `codec` module, added in version 0.2.1; add `"codec-lc3plus"` to `features` to use it (code-derived). The `tokio` feature enables `Session` and the async `run_*` functions.

Changes between versions, including breaking ones, are listed in [CHANGELOG.md](CHANGELOG.md). Version 0.2.0 makes `SessionConfig` `#[non_exhaustive]`, so build it with `SessionConfig::new` and then set its fields; a `match` on the error enum `BeoMozartError` now needs a wildcard arm. Version 0.3.0 has breaking changes; how to move from 0.2.1 is in [Migrating from 0.2.1](CHANGELOG.md#migrating-from-021).

| Module | Implements |
|--------|------------|
| `clock` | [SPTP Virtual Clock](docs/sptp-clock.md) (packed timestamps) |
| `sptp` | [SPTP Virtual Clock](docs/sptp-clock.md) (Sync and Follow_Up builders, responder) |
| `ptp_master` | [PTP Clock Sync](docs/ptp-clock.md) |
| `xmpp` | [Session Flow](docs/session-flow.md) (stanza builders and session runner) |
| `rtp_bede` | [RTP/BEDE Audio Transport](docs/rtp-bede.md) |
| `codec` | [Codec Negotiation](docs/codecs.md) (LC3plus HR encoders, feature `codec-lc3plus`) |
| `mdns` | [mDNS Services](docs/mdns-services.md) |
| `heartbeat` | [Heartbeat](docs/heartbeat.md) |
| `session` | [Session Flow](docs/session-flow.md) (runs all of the above in order) |

**Encoding audio.** `Session::run_with_source` takes a closure that returns one pre-encoded 312-byte dual-mono LC3plus frame (two 156-byte halves, 10 ms of audio) per call; an empty `Vec` ends the stream (code-derived). With the `codec-lc3plus` feature, [`codec::Lc3PlusStereoEncoder`](crates/beo-mozart/src/codec.rs) encodes 10 ms of interleaved 48 kHz 16-bit stereo PCM (960 samples) into that frame, the left channel's half first; which half a speaker plays on its left has not been tested. `beo-stream` uses the same encoder, and [`beo_stream.rs`](crates/beo-tools/src/bin/beo_stream.rs) is the reference flow for producing and sending frames.

**Prepare, events and stop.** `Session::prepare` sets a session up to the speaker's `session-request` ahead of Play, returns a stream of session events (the first RTP packet, the end and its reason, and with the opt-in `watcher` feature the speaker's pause and resume) and a handle that stops the session from any task; the audio starts with `start()`. See [Prepare, events and stop](book/src/library.md#prepare-events-and-stop) and [Session Flow, section 20](docs/session-flow.md#20-prepared-sessions-and-session-events) for the live evidence.

The long form, with the runnable session example and its evidence, is [book/src/library.md](book/src/library.md).

## Reading guide

**Start here** if you want to understand how B&O Mozart speakers stream audio:

1. **[Session Flow](docs/session-flow.md)** — Read this first. It walks through the XMPP session establishment, from mDNS discovery to the first RTP packet, and says for each step whether it comes from the capture, from the library or from a dated live test.

2. **[RTP/BEDE Audio Transport](docs/rtp-bede.md)** — How audio data flows: RTP packet format, BEDE header extensions, LC3plus encoding, and the silence frames the capture shows during a pause.

3. **[SPTP Virtual Clock](docs/sptp-clock.md)** — The PTP-like timing exchange seen during audio sessions. Explains the packed timestamp format and the Delay_Req / Sync / Follow_Up exchange.

4. **[PTP Clock Sync](docs/ptp-clock.md)** — IEEE 1588-style messages on non-standard ports. In the capture they run before and after the audio session. How the PTP clock relates to the SPTP and RTP clocks is partly open.

**Supporting docs** (read as needed):

- **[Codec Negotiation](docs/codecs.md)** — LC3plus HR encoding parameters, liblc3 integration, and what is known about LPCM24 and Opus (both open).
- **[mDNS Services](docs/mdns-services.md)** — Service discovery: `_beocore._tcp` and `_bangolufsen._tcp` TXT records, including the `ver` value.
- **[Heartbeat](docs/heartbeat.md)** — The one-byte TCP stream on port 1234; what the speaker does with it is open.

**For contributors and testers:**

- **[COMPATIBILITY.md](COMPATIBILITY.md)** — Device compatibility matrix. Check which devices are verified, report your own test results.
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — How to contribute: traceable-claims convention, editorial style, submitting device reports.

## Building an Integration

This is the sequence the `beo-stream` tool implements: resolve the speaker's identity via REST, advertise your presence via mDNS, adopt the current PTP grandmaster's epoch and take over, run the SPTP responder, complete the XMPP handshake, then send the heartbeat and the RTP audio. The reference capture shows only the later part of a session (from the ConnectRequest to the Disconnect); the earlier steps rest on the library's code and on dated live runs, and each step below says which. In four live runs against a Beosound Emerge (2026-11-30, firmware 6.5.0.26) the first RTP packet went out 8.1, 8.4, 9.5 and 13.0 s after the mDNS step; those runs had fixed waits of 1 s, 2 s and 5 s in the setup. With the waits as they are in the code now, the library's `Session` sent its first RTP packet 0.95 to 1.37 s after the start in 16 live runs against an Emerge and a Level (2026-12-15, firmware 6.5.0.26; [session-flow.md, section 18](docs/session-flow.md#shorter-start-2026-12-14-and-2026-12-15)); `beo-stream` with the same waits, one run per speaker, sent its first RTP packet 1.11 s (Emerge) and 1.25 s (Level) after the start (2026-12-15).

```mermaid
sequenceDiagram
    participant L as Leader
    participant S as Speaker
    participant G as PTP grandmaster (any device)

    Note over L: 1. REST + mDNS (library)
    L->>S: GET /api/v1/beolink/self (speaker JID)
    L->>S: _beocore._tcp + _bangolufsen._tcp (mDNS)
    Note over L,S: Speaker discovers leader via mDNS (live runs)

    Note over L: 2. Adopt grandmaster epoch + take over (library)
    G->>L: PTP Sync (224.0.0.107:3319, multicast, any source)
    L->>S: Announce (Priority1=0, every 2s)
    L->>S: Sync + Follow_Up (every 1s)
    Note over L,S: No wait here (0.2.1 slept 2 s after starting its PTP master)

    Note over L,S: 3. XMPP (burst from the library, the rest from the capture)
    S->>L: TCP connect :5222, stream:stream (live runs)
    L->>S: stream:stream + disco#info + unsubscribe + negotiation-request
    Note over L,S: Library waits for the speaker's handshake (at most 5 s)
    L->>S: ConnectRequest (outbound :5222)
    S->>L: _notification-subscribe
    L->>S: FullStatus
    S->>L: session-request (receiverAddress, port 30000)
    L->>S: session result

    Note over L,S: 4. Audio stream
    L->>S: RTP, LC3plus HR (about 98 packets/s in the capture, library sends a silence preroll first)
    S->>L: SPTP Delay_Req (port 3195)
    L->>S: SPTP Sync + Follow_Up
    L->>S: Heartbeat 0x0A every 5 s (TCP :1234)
```

### 1. REST Identity + mDNS Service Publishing

First, resolve the speaker's JID via `GET /api/v1/beolink/self` — this also serves as an early reachability check (code-derived). Then advertise two mDNS services, as the library does: `_beocore._tcp` (port 5222) and `_bangolufsen._tcp` (port 80). The capture holds the `_bangolufsen._tcp` records of both speakers (SRV port 80) but no `_beocore._tcp` record. The library's `_beocore._tcp` record includes `jid`, `ver` and `renderDelayMs=0` (the library has no DAC pipeline of its own; code-derived). Whether a speaker needs each service or each key was not tested. mDNS is published before observing the PTP grandmaster; this is the order the code uses and it does no harm, but it is not required to make the speaker send PTP. In a live test on 2026-12-01 a Beosound Level (6476) alone on the LAN in network standby already sent PTP, both before and after our mDNS advertisement. The Beosound Emerge alone, other models and other firmware are untested (see [docs/session-flow.md](docs/session-flow.md#25-sptp-responder-port-3195)). See [docs/mdns-services.md](docs/mdns-services.md) for the TXT record fields.

### 2. PTP Grandmaster Epoch + Takeover (ports 3319/3320)

**Adopt the current grandmaster's epoch, then take over** (code-derived). Listen on 224.0.0.107:3319 for up to 5 s and take the first valid PTP Sync from any source. Do not filter by the target's address: in the capture exactly one speaker, the Emerge, announces itself as grandmaster and sends all Sync messages, and the other speaker only sends Delay_Req. In the beo-stream logs of the 2026-12-01 hardware runs the grandmaster was the other speaker on the network, and in one run the target speaker itself. Read both seconds and nanoseconds and compute the epoch with checked arithmetic. If no Sync arrives within 5 s, the library starts from `DEFAULT_EPOCH_NS` (1500 s); this fallback is untested on hardware (see the [open question](docs/ptp-clock.md#open-questions)). What the epoch counts is not established, and neither is whether a speaker would slave cleanly to a different epoch (see [docs/ptp-clock.md](docs/ptp-clock.md#epoch-adoption)); the library adopts the epoch so that its Sync values continue the grandmaster's clock.

Then send PTP Announce messages with Priority1=0 every 2 seconds, and Sync/Follow\_Up every 1 second from the adopted epoch (code-derived). The Emerge in the capture announces Priority1=126. In the hardware run of 2026-11-29 (Beosound Level as target, firmware not recorded) the Level sent Delay_Req to the library and audio played; a takeover against a speaker that announces a value below 126 was not tested. The library goes on to the XMPP step without a wait; version 0.2.1 slept 2 seconds after starting its PTP master, and live A/B runs of 2026-12-15 on an Emerge and a Level (3 runs per speaker each way) started cleanly in every run with and without it ([docs/session-flow.md, section 18](docs/session-flow.md#shorter-start-2026-12-14-and-2026-12-15)). See [docs/ptp-clock.md](docs/ptp-clock.md#epoch-adoption) for packet layouts and non-standard port details.

### 3. XMPP Handshake (port 5222)

The library starts its SPTP responder (port 3195) before this step (code-derived). Whether a speaker checks SPTP connectivity before it sends `session-request` is not shown: in a successful run on 2026-12-01 the Level sent its `session-request` 68 ms before its first SPTP Delay_Req (see [docs/session-flow.md](docs/session-flow.md#25-sptp-responder-port-3195)).

When the speaker connects to leader:5222 and opens a stream, the library sends three stanzas as a burst on that same inbound connection (code-derived; the capture starts after the connections were open and holds no handshake):

```xml
<!-- Library sends these 3 stanzas as a burst on the INBOUND connection -->
<iq id="100" to="{speaker_jid}" from="{leader_jid}" type="get">
  <query xmlns="http://jabber.org/protocol/disco#info"/>
</iq>
<iq id="101" to="{speaker_jid}" from="{leader_jid}" type="set">
  <_notification-unsubscribe xmlns="beocore.notifications.1"/>
</iq>
<iq id="102" to="{speaker_jid}" from="{leader_jid}" type="get">
  <negotiation-request xmlns="beocore.player.2">
    <fps/><rtp>
      <header>urn:ietf:params:rtp-hdrext:toffset</header>
      <codec id="lc3plus"><rate>48000</rate></codec>
      <codec id="lpcm24"><rate>48000</rate></codec>
    </rtp><sptp/>
  </negotiation-request>
</iq>
```

With this burst the Level went on to send `_notification-subscribe` and `session-request` in the live runs of 2026-12-01. An A/B live test with the library's test-only switch `BEO_DEBUG_NO_REVERSE_HANDSHAKE=1` (burst suppressed in 2 of 5 runs per device, captured on the wire) showed that the Beosound Emerge 2738 (2026-12-02) and the Beosound Level 6476 (2026-12-03), both on firmware 6.5.0.26, sent `_notification-subscribe` and `session-request` without the burst in every run, see [docs/session-flow.md](docs/session-flow.md#4-bidirectional-handshake). The library still sends it; what it is for and whether other models or firmware need it is open. After the burst, the library opens a separate outbound connection to speaker:5222 and sends `ConnectRequest` (capture, frame 183). The speaker then sends `_notification-subscribe` (frame 186), the leader responds with `FullStatus` (frames 188-190), and the speaker sends `session-request` containing the RTP target address (frame 191). See [docs/session-flow.md](docs/session-flow.md) for the complete stanza sequence and its open questions.

### 4. Audio Streaming (ports 30000 + 3195)

Once the session is established, send RTP to the address in `session-request`. The library first sends silence frames (zero-valued PCM through the LC3plus encoder) for 3 seconds by default (`SessionConfig::preroll_secs` in the library, `--preroll-ms` in `beo-stream`); the native leader in the capture sends no preroll, its first 3,460 RTP payloads are all different. Live tests on a Beosound Level (2026-11-30 and 2026-12-01) started cleanly with a 2 s or 3 s preroll and chopped the first 1 to 1.5 s without one. The smallest preroll with which both speakers still started cleanly in microphone runs on 2026-12-15 (one Beosound Emerge and one Beosound Level, firmware 6.5.0.26) was 2000 ms for a start right after the session is set up and 370 ms for a prepared session started after a 30 s hold (the Level alone managed 1500 ms and 0 ms), judged by a rule that tolerates a level drop in the first 5 s of the tone; both can be set (see [docs/sptp-clock.md](docs/sptp-clock.md#convergence-behavior) for the runs, the rule and the limits). In the capture the listener sends SPTP Delay_Req on UDP port 3195 in an initial run of 10 exchanges and then in groups about every 3.2 s; respond with SPTP Sync + Follow\_Up. See [docs/sptp-clock.md](docs/sptp-clock.md) for SPTP timestamp format and [docs/rtp-bede.md](docs/rtp-bede.md) for the BEDE header extension layout.

### 5. Heartbeat (port 1234)

In the capture the leader opens a TCP connection to the listener's port 1234 73 ms after the ConnectRequest and sends a single `0x0A` byte, then another every 5 seconds (15 bytes, intervals of 4.98 to 5.02 s); the listener sends no data on it. The library does the same (code-derived). What the speaker does with the heartbeat is not determined (see [docs/heartbeat.md](docs/heartbeat.md), which also records sessions that worked without it). The library does not read from the heartbeat connection, so it does not see a FIN, and it stops only on a write error (code-derived; see [docs/heartbeat.md](docs/heartbeat.md#fin-behavior)).

### Prerequisites and Caveats

- **LC3plus HR codec required.** The capture's payloads decode as LC3plus HR. The library builds [google/liblc3](https://github.com/google/liblc3) with `LC3_PLUS=1`; the Debian package `liblc3-1` (1.1.3) also exports the `lc3_hr_*` functions and decoded the whole capture in HR mode. See [docs/codecs.md](docs/codecs.md#availability).
- **`renderDelayMs`.** The `_beocore._tcp` TXT record advertises `renderDelayMs=12` on a Beosound Level (live scan 2026-11-30) and `renderDelayMs=17` on a Beosound Emerge (live `avahi-browse` 2026-12-04). The native leader in the reference capture does not add a render delay to the BEDE stamp: it stamps about 4 ms behind its own SPTP clock (reproduce with `python3 -I tools/bede_lead.py captures/session-lifecycle.pcap`). The library stamps the send time too (render delay always 0; its render-delay fields and parameters are deprecated). To shift playout use the lead (`beo-stream --lead-ms`, or `SessionConfig::lead_ms` in the library, added in version 0.2.0). What a speaker uses `renderDelayMs` for is open. See [docs/rtp-bede.md](docs/rtp-bede.md#render-delay-compensation).

## Key Findings

### SPTP timestamp format

The SPTP "Virtual Clock" on port 3195 uses a packed 64-bit format:

```mermaid
packet-beta
    0-31: "Seconds (32 bit)"
    32-63: "Nanoseconds (32 bit)"
```

Upper 32 bits = seconds, lower 32 bits = sub-second nanoseconds (0–999,999,999).

### Session establishment

The library establishes a session with a **bidirectional XMPP handshake**:
1. Accept the speaker's inbound XMPP connection
2. Send `disco#info` + `_notification-unsubscribe` + `negotiation-request` **back** on the same connection
3. Open a separate outbound connection to the speaker
4. Send `ConnectRequest` on the outbound connection

With this sequence the Level sent `session-request` in the live runs of 2026-12-01. The reference capture does not contain steps 1 and 2. In the A/B live test (2026-12-02 Emerge, 2026-12-03 Level, firmware 6.5.0.26) both speakers sent `session-request` without step 2 in 2 of 2 runs each, so step 2 was not needed on these devices; whether other models or firmware need it is open (see [docs/session-flow.md](docs/session-flow.md#open-questions)).

### RTP BEDE header extensions

Audio packets use RFC 5285 one-byte header extensions:

| ID | Length | Content |
|----|--------|---------|
| 1 | 10 bytes | 2-byte prefix (`0x03F9` in all 7,042 packets) + 8-byte counter in nanoseconds |
| 2 | 1 byte | `0x28` (40) in all 7,042 packets, the volume value the speaker reported in the capture (the meaning is an inference) |
| 3 | 1 byte | Flags: `0x00` in 5,410 packets, `0x01` in one contiguous run of 1,632 packets that covers the pause |

### The 0x03F9 prefix

The 2-byte prefix in BEDE extension ID=1 has the value `0x03F9` in every packet of the capture; its meaning is not established. Dynastrom patent US10979757B2 describes a segmented time (a segment number plus an audio presentation time) as reference time, a similar structure, but whether this prefix is such a segment number is not shown. This is informational only.

## Tested devices

| Device | Model | Evidence |
|--------|-------|----------|
| Beosound Level | 6476 | Leader in the reference capture (firmware 6.2.0.44, recorded 2026-06-13); target of library sessions with audible output, 2026-11-29 to 2026-12-01 (advertised 6.5.0.26 on 2026-11-30) |
| Beosound Emerge | 2738 | Listener in the reference capture (firmware 6.2.0.44); target of library sessions on 2026-11-30 (firmware 6.5.0.26): session established, REST reported playback started, audible output confirmed by the maintainer by ear |

See [COMPATIBILITY.md](COMPATIBILITY.md) for the full device compatibility matrix, including expected-compatible Mozart-platform devices and community test results.

## Reference capture

`captures/session-lifecycle.pcap` is an anonymized copy of a real Beosound Level / Beosound Emerge session, made with `beo-pcap anonymize`. The documented claims were verified against the original capture and reproduce on this file.


## Protocol stack

```mermaid
flowchart TD
    SRC["Audio source"]

    subgraph Leader["Leader (audio source)"]
        XMPP["XMPP\n:5222"]
        SPTP["SPTP\n:3195"]
        PTP["PTP\n:3319"]
        RTP["RTP\n:30000"]
    end

    Speaker["Speaker\n(Beosound Level, Emerge, ...)"]

    SRC -->|"PCM audio"| Leader
    XMPP --> Speaker
    SPTP --> Speaker
    PTP --> Speaker
    RTP --> Speaker
```

> **Note:** Arrows show which side runs each protocol in a session started by the library
> (code-derived), not message direction. XMPP uses two separate TCP connections, SPTP is
> bidirectional (the listener sends Delay_Req, the leader responds with Sync + Follow_Up;
> capture), and PTP differs by session: in the capture the listener (the Emerge) is the
> grandmaster and the leader sends it Delay_Req, while with the library as leader the library
> takes over as grandmaster and the Level sent Delay_Req to it (live run, 2026-11-29).

## Discovery History

**SPTP timestamp misinterpretation:** An early analysis read SPTP as running at 4.29× realtime. Reading the packed `(sec << 32) | ns` value as a flat nanosecond counter produces exactly that factor (`2³²/10⁹ ≈ 4.295`), and in the capture the SPTP clock advances at 1.0× (slope 0.99995 against capture time; see [docs/sptp-clock.md](docs/sptp-clock.md)).

**Codec confusion:** An early analysis suggested Opus from the payload size (312 bytes every 10 ms, about 250 kbps). The payload is two 156-byte halves, and each half decodes as an LC3plus HR frame with liblc3 (see [docs/codecs.md](docs/codecs.md)); no Opus payload type appears in the capture.

## Related patents

- **US 12,328,468 B2** — "Synchronization with synthesized audio clock" (assigned to Dynastrom ApS, later Roku, Inc.)
- **US 10,979,757 B2** — "Synchronization with synthesized audio clock" (assigned to Dynastrom ApS, later Roku, Inc.)
- **US 2018/0012632 A1** — "Audio time synchronization using prioritized schedule" (Dynastrom ApS)

Titles and assignees from the Google Patents record pages, checked 2026-12-02. These references are informational. This documentation is based on independent packet capture analysis. The framing "describes a similar mechanism" is used throughout — see Legal Basis.

## Open questions

Each protocol document has its own Open Questions section documenting unresolved observations. Key open areas include:

- [ ] LPCM24 (PT=96) playback — an early, undated test produced no audio; whether it works in any scenario is unknown
- [ ] Opus codec — used in an audioTransport v1? No v1 session has been captured
- [ ] SpeakerLink (`_speakerlink._tcp`, port 8999) — advertised in the capture, which holds no traffic to that port; the protocol is not determined
- [ ] audioTransport v1 vs v2 differences
- [ ] DPL stereo pairing — the transport and codec are not determined

## Legal Basis

This documentation is based on observing the network traffic that commercially available B&O products exchange on the local network, recorded with standard packet-capture tools. No device firmware or program code was accessed or modified, no technical protection measure was circumvented, and no proprietary source code or confidential documentation was used.

**United States (DMCA §1201(f)):** 17 U.S.C. §1201(f) permits identifying and analyzing the elements of a program that are necessary for interoperability with independently created software. This project documents wire-level protocols so that independent software can interoperate with B&O Mozart platform devices.

**European Union (Directive 2009/24/EC):** The directive's interoperability provisions (Article 6) protect obtaining the information necessary for independently created programs to work together with existing ones. This project only describes the data the devices exchange on the network and reproduces no program code.

Patent references in this documentation use the framing "describes a similar mechanism" and do not constitute an admission that this project implements or derives from patented technology.

## Acknowledgements

Development was AI-assisted, and every protocol claim was verified against packet captures and hardware.

## License

This project is dual-licensed under MIT and Apache 2.0. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
