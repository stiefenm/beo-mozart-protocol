# Codec Details

**Evidence for this page.** Every capture-derived value on this page was first
verified on the original capture of a Beolink session between two speakers
(both advertise `fv=6.2.0.44` in their mDNS TXT records; recorded 2026-06-13)
and reproduces on the anonymized reference capture
`captures/session-lifecycle.pcap`, which is the capture cited below. The
capture holds no XMPP negotiation exchange (none of its 71 XMPP payloads
contains the text `negotiation`, `lc3plus`, `lpcm24` or `codec`), so the
negotiation stanzas on this page are the ones the `beo-mozart` library builds
(code-derived). Statements about the audio come from the capture's 7,042 RTP
packets: each 156-byte half of every payload was decoded with the Debian package
`liblc3-1` (version 1.1.3, the liblc3 library of Google) on 2026-12-02. Live
tests are dated where the date is known.

## Codec Negotiation

Codec capabilities are listed in `negotiation-request` / `negotiation-result` IQ
stanzas during the XMPP session establishment. In the hardware runs of
2026-12-01 the Beosound Level sent a negotiation-request and the library
answered it with the negotiation-result below, and the session went on to the
session-request (firmware not recorded; the Level advertised 6.5.0.26 on
2026-11-30). The request lists two codecs and the result lists two payload
types. Which one a speaker selects is not shown by the capture, whose RTP
packets all use payload type 97 (see [session-flow.md](session-flow.md#8-codec-negotiation)).

### negotiation-request (Speaker -> Leader)

The form the library builds (code-derived, `build_negotiation_request`); the
direction is that of the 2026-12-01 runs:

```xml
<iq id="3" to="{leader_jid}" from="{speaker_jid}" type="get">
  <negotiation-request xmlns="beocore.player.2">
    <fps/>
    <rtp>
      <header>urn:ietf:params:rtp-hdrext:toffset</header>
      <codec id="lc3plus"><rate>48000</rate></codec>
      <codec id="lpcm24"><rate>48000</rate></codec>
    </rtp>
    <sptp/>
  </negotiation-request>
</iq>
```

### negotiation-result (Leader -> Speaker)

The library's result (code-derived, `build_negotiation_result`; its tests check
these attributes):

```xml
<iq id="3" to="{speaker_jid}" from="{leader_jid}" type="result">
  <negotiation-result xmlns="beocore.player.2">
    <streaming-v2>
      <rtp ssrc="1297046098" port="30000">
        <header id="1" urn="urn:ietf:params:rtp-hdrext:toffset"/>
        <payload id="96" codec="lpcm24" rate="48000"/>
        <payload id="97" codec="lc3plus" rate="48000"/>
      </rtp>
      <sptp port="3195"/>
    </streaming-v2>
  </negotiation-result>
</iq>
```

The result the library sends includes:
- **SSRC** for the RTP stream (decimal, 1297046098 = 0x4D4F5A52, the library's
  constant; the native leader's SSRC in the capture is `0x66DAE2A0`)
- **RTP port** 30000 (the capture's RTP packets go to port 30000; the packets'
  source port is 48088, so the meaning of this attribute is not determined, see
  [session-flow.md](session-flow.md#8-codec-negotiation))
- **SPTP port** 3195 (the port SPTP uses in the capture)
- **Header extension** URN for timestamp offset (ID=1; the capture's extension
  element with ID 1 is the PTP presentation timestamp, see [rtp-bede.md](rtp-bede.md))
- **Payload types** with codec IDs and sample rates

Whether a speaker accepts other ports or payload type numbers is untested.

## LC3plus HR (PT=97) -- Primary Codec

The capture's RTP packets all carry payload type 97, and both 156-byte halves
of all 7,042 payloads decode without error as LC3plus HR frames at 48 kHz and
10 ms (see Parameters). LC3plus is specified in ETSI TS 103 634 ("Digital
Enhanced Cordless Telecommunications (DECT); Low Complexity Communication Codec
plus (LC3plus)"). The name `lc3plus` is the codec ID in the negotiation stanzas
above.

### Parameters

| Parameter | Value | Evidence |
|---|---|---|
| RTP Payload Type | 97 (dynamic) | capture: 7,042 of 7,042 packets |
| Sample Rate | 48,000 Hz | decode check |
| Frame Duration | 10 ms | decode check; PTP counter step of 10 ms per sequence number |
| Samples per Frame | 480 | `lc3_hr_frame_samples(true, 10000, 48000)` returns 480 |
| Mode | High Resolution (HR) | decode check, see below |
| Channels | Dual mono (2 mono frames per packet) | capture: 312-byte payload, halves decode separately |
| Mono Frame Size | 156 bytes | capture: 312 / 2 |
| Stereo Payload Size | 312 bytes (2 x 156) | capture: 7,042 of 7,042 packets |
| Bitrate per Channel | ~124.8 kbps | arithmetic |
| Total Bitrate | ~249.6 kbps | arithmetic |
| Frames per Second | 100 nominal | capture: 98.2 received per second ([rtp-bede.md](rtp-bede.md#stream-behavior)) |

**Decode check (2026-12-02).** With liblc3 in HR mode at 48 kHz and 10 ms, the
first 156 bytes and the last 156 bytes of every one of the 7,042 payloads decode
with return code 0 (no lost-frame concealment, no error); 5,388 frames per half
yield non-zero PCM and the rest are silence. With the same library in standard
(non-HR) mode, 3,350 frames of the first half and 3,375 of the second half are
reported as lost (return code 1). Other parameter sets were not tried, so the
check shows that HR mode at 48 kHz and 10 ms fits the data, not that no other
setting does.

### Stereo Encoding: Dual Mono

The library encodes each channel independently as a 156-byte LC3plus HR frame
and the stereo payload is the two frames concatenated (code-derived:
`codec::Lc3PlusStereoEncoder` in `beo-mozart`, which `beo-stream` uses for
stereo files). In the capture the two halves decode separately and
differ in 5,414 of 7,042 packets, which fits two independent channels:

```
+-------------------+-------------------+
|   First frame     |   Second frame    |
|   (156 bytes)     |   (156 bytes)     |
+-------------------+-------------------+
|<------------ 312 bytes ------------->|
```

Which half carries the left channel in the capture is not established (see
Open Questions). The library's encoder puts the left input channel's frame
first; which half a speaker plays on its left has not been tested.

For mono content (for example a tone generator) the library duplicates the same
mono frame for both halves (code-derived, `beo_stream.rs`):

```
payload = encode_mono(pcm) ++ encode_mono(pcm)
```

### Bitrate Calculation

```
156 bytes/frame * 8 bits/byte * 100 frames/second = 124,800 bps per channel
312 bytes/frame * 8 bits/byte * 100 frames/second = 249,600 bps stereo
```

Every payload in the capture is exactly 312 bytes, in the 5,418 distinct
payloads and in the pause alike, so the capture shows a constant frame size
whether the content is silence or music.

### LC3 vs LC3plus

The differences between LC3 and LC3plus, and the format of the HR mode, are
described in the standard (ETSI TS 103 634); this page does not restate them. In
the decode check above, the same library in non-HR mode failed on about half of
the capture's frames.

### Library

The library uses **liblc3** (Google's C library) through a Rust FFI binding
(`liblc3-sys`, code-derived). The encoder is initialized with:

```rust
lc3_hr_setup_encoder(
    true,           // high_resolution = true (HR mode)
    10000,          // frame_duration_us = 10ms
    48000,          // sample_rate_hz = 48kHz
    0,              // sr_pcm_hz = 0 (same as sample_rate_hz)
    memory_ptr,
)
```

The FFI wrapper's test checks that one frame has 480 samples
(`lc3_hr_frame_samples`) and the encoder is driven with `lc3_encode`, as the
`liblc3-sys` source shows. PCM input is S16LE (signed 16-bit little-endian) in
the `beo-stream` path.

### Availability

`liblc3-sys` compiles the vendored liblc3 sources with the `LC3_PLUS=1` define
(`crates/liblc3-sys/build.rs`; the repository's `vendor/liblc3` submodule), which
its build script describes as enabling the `lc3_hr_*` functions. The Debian
package `liblc3-1` (version 1.1.3, tested on 2026-12-02) also exports
`lc3_hr_setup_encoder`, `lc3_hr_setup_decoder` and the other `lc3_hr_*`
functions, and it decoded the whole capture in HR mode. Whether other package
managers provide a build with these functions was not checked. The HR decode
functions are `lc3_hr_setup_decoder` followed by `lc3_decode`; the exported symbol list of
that package has no `lc3_hr_encode` or `lc3_hr_decode`.

To build from source as the repository does:

```
git clone https://github.com/google/liblc3
cd liblc3
make LC3_PLUS=1
```

Then link the resulting static library via FFI. The liblc3 package is licensed
Apache-2.0 (Debian copyright file of `liblc3-1`).

## LPCM24 (PT=96) -- Negotiated, Not Used

Linear PCM 24-bit is offered in the library's negotiation-result. Payload type
96 does not appear in the reference capture (all 7,042 packets are payload type
97), and no audio of this type was produced in the tests described below:

| Parameter | Value |
|---|---|
| RTP Payload Type | 96 (dynamic), as offered in the library's result |
| Sample Rate | 48,000 Hz, as offered |
| Bit Depth | 24 bits |
| Format | Linear PCM (uncompressed) |
| Status | Offered; no playback seen |

### Testing Results

In an early test (date and firmware not recorded) LPCM24-encoded frames sent with
PT=96 were accepted by the speaker without an error and produced no audio
output. Whether the speaker supports only LC3plus (PT=97) for Beolink multiroom
playout, or LPCM24 for other uses, is not determined (see Open Questions).

## Opus

No Opus payload type or codec ID appears in the reference capture, in the
library's negotiation stanzas, or in the 2026-12-01 negotiation of the hardware
runs. The capture's payloads decode as LC3plus HR (decode check above). No
audioTransport v1 session has been captured (see Open Questions).

## DPL Stereo Pairing

The speakers advertise `_speakerlink._tcp` on port 8999 (TXT keys `hn`, `ip`,
`nt`, `pn`, `pp`, `pv`, `sn`, `tn`) in the reference capture, which holds no
traffic to that port. Earlier notes called this service the transport of the DPL
(Digital Processing Loudspeaker) stereo pairing and gave a codec and bitrate for
it; no capture or test record of this project shows that (see Open Questions).

## Silence Frames

In the reference capture the pause is filled with silence frames: the same
312-byte payload repeats 1,625 times, and its first 156 bytes decode in HR mode
to a frame of all-zero PCM. It is zero except for six bytes at offsets 148 to
153 (`1c 12 7c a5 06 80`) and equals two copies of the library's `SILENCE_FRAME`
constant (see [rtp-bede.md](rtp-bede.md#stream-behavior)). The library produces
its silence frame by running zero-valued PCM through the LC3plus encoder
(code-derived, source comment of `SILENCE_FRAME`).

The library sends silence frames (code-derived, `session.rs`):
- As preroll before audio content starts (default 3000 ms:
  `SessionConfig::preroll_secs` 3.0 s in the library, `--preroll-ms 3000` in
  `beo-stream`; the smallest value that still started cleanly in live tests is
  in [sptp-clock.md](sptp-clock.md#convergence-behavior));
  the native leader in the capture sends no preroll, its first 3,460 payloads
  are all different
- As an endless silence stream when no audio source is supplied

The native leader's pause in the capture is described in
[rtp-bede.md](rtp-bede.md#stream-behavior). What silence frames do for SPTP
convergence is in [sptp-clock.md](sptp-clock.md#convergence-behavior).

## Open Questions

**Q: Does LPCM24 (PT=96) produce audio in any scenario?**
An early, undated test that sent LPCM24-encoded frames with PT=96 resulted in
no audio output on Beosound Level and Beosound Emerge. Whether LPCM24 is
supported in diagnostic modes, SpeakerLink connections, or specific firmware
versions is unknown.

**Q: Was Opus used in audioTransport v1?**
The `beocore.player.2` namespace implies a v1 exists. No audioTransport v1
session has been captured. Opus is not mentioned in any v2 negotiation recorded
by this project.

**Q: What is the SpeakerLink protocol on port 8999, and what does DPL stereo pairing use?**
Earlier notes described a binary WebSocket protocol after an HTTP 101 upgrade and
LC3plus at about 500 kbps per channel. No capture or test record of this project
holds SpeakerLink traffic, so the transport, codec and frame format are all
unknown.

**Q: Which half of the 312-byte payload is the left channel, and does a speaker rely on the layout?**
The capture shows two separately decodable halves that differ in most packets
and no channel labels.

**Q: What does a speaker select from the negotiation-result, and does it accept other payload types or ports?**
The capture holds no negotiation exchange. The RTP packets use payload type 97
and port 30000 and the library offers exactly those.
