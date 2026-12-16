# RTP Audio Transport (BEDE)

**Port:** UDP 30000 (unicast, leader to listener)
**Direction:** Leader -> Listener (unidirectional audio stream)
**Rate:** about 98 packets/second in the reference capture (one packet per 10 ms of audio time, 7,042 packets in 71.7 s)

## Overview

B&O Mozart speakers use standard RTP (RFC 3550) with RFC 5285 one-byte header
extensions for multiroom audio transport. In the reference capture the leader
sends every RTP packet from one UDP source port (48088) to the receiver address
and port 30000 given in the session-request (see
[session-flow.md](session-flow.md#7-session-request)). The "BEDE" magic bytes
(0xBEDE) in the extension header identify the RFC 5285 one-byte format.

**Evidence for this page.** Every capture-derived value on this page was first
verified on the original capture of a Beolink session between two speakers
(both advertise `fv=6.2.0.44` in their mDNS TXT records; recorded 2026-06-13)
and reproduces on the anonymized reference capture
`captures/session-lifecycle.pcap`, which is the capture cited below: 7,042 RTP
packets from the leader (the Beosound Level) to the listener (the Beosound
Emerge); the capture holds placeholder addresses, which this page does not
quote. Packet numbers are `beo-pcap decode`
numbers (UDP packets only); "frame" means the Wireshark frame number, which
also counts TCP, ARP and IGMP frames. Statements marked "code-derived" come from
the `beo-mozart` crate and are not observations of a B&O speaker. The capture
holds no XMPP negotiation exchange, so statements about what the negotiation
announces are code-derived or listed in Open Questions.

Audio is encoded as **LC3plus HR** at 48 kHz with 10ms frames, producing
312-byte stereo payloads. The capture shows payload type 97 and a 312-byte
payload in all 7,042 packets; the codec identity and frame layout come from the
negotiation stanzas and the encoder in `beo-mozart`, and the audio produced by
that encoder was played by a Beosound Level in the hardware runs of 2026-11-30
and 2026-12-01 (see [codecs.md](codecs.md)).

## RTP Header (Bytes 0-11)

```mermaid
packet-beta
    0-1: "V=2"
    2: "P"
    3: "X=1"
    4-7: "CC=0"
    8: "M=0"
    9-15: "PT=97"
    16-31: "Sequence Number (u16 BE)"
    32-63: "RTP Timestamp (u32 BE, 1MHz)"
    64-95: "SSRC (u32 BE)"
```

Fixed values (all 7,042 packets of the reference capture):

| Field | Bits | Value | Meaning |
|---|---|---|---|
| V (version) | 2 | 2 | RTP version 2 |
| P (padding) | 1 | 0 | No padding |
| X (extension) | 1 | 1 | Extension header present |
| CC (CSRC count) | 4 | 0 | No CSRC identifiers |
| M (marker) | 1 | 0 | Not set |
| PT (payload type) | 7 | 97 | Dynamic payload type; LC3plus HR in the negotiation stanzas (code-derived, see [codecs.md](codecs.md)) |

**First two bytes are `0x9061`** (V=2, X=1, PT=97) in every packet of the capture.

### Sequence Number

The 16-bit sequence number is 13,215 in the first packet and 20,385 in the last.
It never decreases, but 95 steps are larger than 1: 129 sequence numbers
between the first and last packet are absent from the capture (7,042 packets
over a span of 7,171). The capture holds no packet twice, no reordering, and no
retransmission. Why the numbers are absent (loss on the path, drops at the
capture point, or numbers the leader never sent) is not established.

### Timestamp

32-bit RTP timestamp at **1 MHz clock rate** (microsecond ticks). It advances by
10,000 ticks (10 ms) per sequence number, give or take one tick (see
[PTP Timestamp Relationship](#ptp-timestamp-relationship)). It is the BEDE
nanosecond counter rounded to microseconds:

```
rtp_ts = ((ptp_counter_ns + 500) / 1000) as u32
```

This holds for all 7,042 packets of the capture. The BEDE counter is always a
multiple of 500 ns, so the rounding goes up on every half microsecond.

### SSRC

32-bit synchronization source identifier, constant within a session: the
capture holds one SSRC, `0x66DAE2A0`, in all 7,042 packets. The library
generates its own SSRC (`0x4D4F5A52`, "MOZR" in ASCII) and announces it in the
XMPP negotiation-result, written as a decimal number (code-derived; the capture
holds no negotiation-result).

## RFC 5285 BEDE Extension Header (Bytes 12-31)

### Extension Profile (Bytes 12-15)

```
Byte 12-13: 0xBEDE    (RFC 5285 one-byte header profile identifier)
Byte 14-15: 0x0004    (extension length: 4 x 32-bit words = 16 bytes)
```

All 7,042 packets carry `BE DE 00 04` at these bytes. The 0xBEDE magic is
defined by RFC 5285 for one-byte header extensions. The length field (0x0004)
indicates 4 words of extension data follow (16 bytes total, bytes 16-31).

### Extension Elements (Bytes 16-31)

Each element uses the RFC 5285 one-byte format:

```mermaid
packet-beta
    0-3: "ID (1-14)"
    4-7: "L-1 (length-1)"
```

Where ID is the element identifier (1-14) and L-1 is the data length minus 1.
The capture holds elements 1, 2 and 3 in this order in every packet.

#### ID=1: PTP Presentation Timestamp (10 bytes)

```
Byte 16:     0x19       (ID=1, length=10 encoded as L-1=9)
Bytes 17-18: 0x03F9     (segment number / format tag, constant)
Bytes 19-26: 8 bytes    (64-bit PTP timestamp in nanoseconds, big-endian)
```

**Breakdown of the 10-byte field:**

```
Offset  Size  Field
------  ----  ------------------------------------------
 0-1     2    Prefix: 0x03F9
 2-9     8    PTP nanosecond counter (big-endian u64)
```

The prefix `0x03F9` (decimal 1017) is the same in all 7,042 packets of the
capture, including the pause and the resume. Its meaning is not determined (see
Open Questions). Only one session is in the capture, so the capture does not
show whether the value differs between sessions.

Dynastrom patent US10979757B2 ("Synchronization with synthesized audio clock")
describes a similar mechanism: a segmented time, a segment number plus an audio
presentation time, serves as the reference time of a distributed audio system.
The 0x03F9 value in the capture has the same form (a constant number, then a
time); the patent text does not name the value, so the match is not shown. These references are
informational. See Open Questions.

The 8-byte nanosecond counter advances in 1.0x real time: its slope against the
capture clock is 0.99994, and between two received packets it advances by
10,000,000 ns per sequence number (see below). The first packet carries
1,467,770,825,500 ns (1467.771 s). What the counter counts from (a boot time
or another origin) is not established (see Open Questions).

#### ID=2: Volume Level (1 byte)

```
Byte 27:     0x20       (ID=2, length=1 encoded as L-1=0)
Byte 28:     volume     (observed value: 0x28 = 40 decimal)
```

Byte 28 is 0x28 (40) in all 7,042 packets. The listener's answer to the
GetVolume query in the same capture is also 40 (range 0 to 90, see
[session-flow.md](session-flow.md#10-volume-iq-handling)). The capture holds one
volume value, so it does not show whether the byte follows the volume setting
(see Open Questions).

#### ID=3: Flags (1 byte)

```
Byte 29:     0x30       (ID=3, length=1 encoded as L-1=0)
Byte 30:     flags      (0x00 in 5,410 packets, 0x01 in 1,632 packets)
```

In the capture the flags byte is 0x00 in the first packet and in every packet
before and after the pause. It is 0x01 in one unbroken run of 1,632 packets
(frames 4053 to 5834): the run starts 2 frames before the PROGRESS_INFORMATION
`pause` notification (frame 4055) and ends 3 frames before the SOURCE `play`
notification that ends the pause (frame 5837); the run begins 25 ms and ends
27 ms before those two notifications. The first 0x01 packet is not the first
packet of the session. What the flag signals is not established (see Open
Questions).

#### Padding (1 byte)

```
Byte 31:     0x00       (alignment padding to 4-byte boundary)
```

Byte 31 is 0x00 in all 7,042 packets. The extension data totals 15 bytes
(1+10+1+1+1+1). One padding byte is added to reach 16 bytes (4 words), matching
the length field 0x0004.

## BEDE Extension Block (Bytes 12-31)

```mermaid
packet-beta
    0-15: "0xBEDE (RFC 5285 one-byte profile)"
    16-31: "Length = 0x0004 (4 words = 16 bytes)"
    32-39: "0x19 (ID=1, L-1=9, len=10)"
    40-55: "Prefix 0x03F9"
    56-119: "PTP nanoseconds (u64 BE)"
    120-127: "0x20 (ID=2, L-1=0, len=1)"
    128-135: "Volume (0x28 = 40 in the capture)"
    136-143: "0x30 (ID=3, L-1=0, len=1)"
    144-151: "Flags (0x00; 0x01 during the pause)"
    152-159: "0x00 (padding)"
```

The example values below are the first packet of the reference capture (packet
179, frame 194):

```
Offset  Hex    Field                        Example Value
------  -----  ---------------------------  -------------------------
 0      90     V=2, P=0, X=1, CC=0
 1      61     M=0, PT=97
 2-3           Sequence Number              33 9F (13215)
 4-7           RTP Timestamp (1MHz)         57 7C 67 CA (u32 BE)
 8-11          SSRC                         66 DA E2 A0
12-13   BE DE  RFC 5285 One-Byte Profile
14-15   00 04  Extension Length (4 words)
16      19     Ext ID=1, len=10
17-18   03 F9  PTP prefix
19-26          PTP nanoseconds (u64 BE)     00 00 01 55 BD F5 6B 1C
27      20     Ext ID=2, len=1
28      28     Volume (40 decimal)
29      30     Ext ID=3, len=1
30      00     Flags (0x00)
31      00     Padding
```

## PTP Timestamp Relationship

The RTP timestamp and PTP extension timestamp carry the same moment in
different units, and the capture shows this relation for every packet:

```
rtp_ts_header = ((ptp_ns + 500) / 1000) as u32   (microseconds, rounded, 32 bits)
bede_ptp      = 0x03F9 || ptp_ns.to_be_bytes()   (nanoseconds, 64 bits)
```

In all 7,042 packets, `ptp_ns - rtp_ts * 1000` is 0 (1,541 packets) or -500
(5,501 packets), because `ptp_ns` is always a multiple of 500 ns. Rounding
down (truncation) would give a different timestamp in 5,501 of the packets. The
`beo-mozart` function `compute_rtp_ts` divides by 1000 and truncates; it
produces a timestamp one tick lower than the capture for the half-microsecond
values (code-derived; the library's own counter has no such values).

**Increment per frame:**

| Counter | Increment per 10ms Frame |
|---|---|
| RTP timestamp | +10,000 (microsecond ticks) |
| PTP nanoseconds | +10,000,000 (nanosecond ticks) |

Measured between consecutive received packets, the PTP value advances by
10,000,000 ns times the sequence-number difference exactly in 6,959 of 7,041
pairs and by that amount plus or minus 500 ns in the other 82 (42 at -500 ns, 40
at +500 ns). The RTP timestamp, being the rounded PTP value, moves by 10,000
ticks per sequence number or one tick off that. Both counters keep running in
step with the sequence number through the pause and across the absent sequence
numbers.

The relation to the SPTP clock is in
[sptp-clock.md](sptp-clock.md#relationship-to-rtp-ptp-timestamps): the BEDE
nanosecond value and the SPTP timestamp are on the same clock in the capture.

## Audio Payload (Bytes 32+)

The payload is **312 bytes** in all 7,042 packets. It is LC3plus HR encoded
stereo audio, laid out as two 156-byte frames (code-derived layout, see
[codecs.md](codecs.md)):

- 156 bytes for the first frame (mono frame)
- 156 bytes for the second frame (mono frame)
- Total: 312 bytes per 10ms frame
- Bitrate: 312 bytes x 8 bits x 100 frames/s = 249.6 kbps (arithmetic)

The stereo encoding uses "dual mono": the library encodes each channel
independently as a 156-byte LC3plus HR frame and concatenates the two frames.
In `beo-mozart` this is `codec::Lc3PlusStereoEncoder`, which puts the left
input channel's frame first (code-derived, see
[codecs.md](codecs.md#stereo-encoding-dual-mono)); which half a speaker plays
on its left has not been tested. For mono content the library duplicates the
same frame. In the capture the two 156-byte halves are identical in 1,628
packets (the pause packets and three neighbours) and differ in the other 5,414.
Which half carries the left channel in the capture is not established (see
Open Questions).

See [codecs.md](codecs.md) for codec details.

## Total Packet Size

```
  12 bytes  RTP fixed header (V, PT, seq, ts, SSRC)
+  4 bytes  Extension profile + length (BEDE, 0x0004)
+ 16 bytes  Extension data (ID=1 + ID=2 + ID=3 + padding)
+ 312 bytes LC3plus HR stereo payload
-----------
= 344 bytes total RTP payload (+ UDP/IP headers)
```

Observed on the wire as 386 bytes including UDP/IP headers
(344 + 8 UDP + 20 IP + 14 Ethernet = 386). All 7,042 frames of the capture have
this length (UDP length 352, IP length 372), TTL 64 and DSCP 0x2E (the IP
`dsfield` byte reads 0xb8).

## Stream Behavior

### Continuous Stream

The RTP stream runs continuously at about 98 packets/second (mean interval
10.18 ms, 71.7 s from first to last packet; the median interval is 7.8 ms
because packets arrive in bursts, and the longest gap is 178 ms). During the
pause the leader keeps sending at the same rate (1,632 packets in the 16.6 s
pause, 98 per second). The payload of 1,625 of those packets is one and the same
312 bytes: two copies of a 156-byte frame that is zero except for six bytes at
offsets 148 to 153 (`1c 12 7c a5 06 80`). That is byte for byte the
`SILENCE_FRAME` constant of `beo-mozart` (an LC3plus HR encoding of zero
samples, per its source comment), so the pause carries the codec's silence
frame. In the capture the stream ends with the session: the last RTP packet is
5 ms after the Disconnect, which the listener sent (see
[session-flow.md](session-flow.md#12-disconnect-flow)). Whether other events end
the stream (a leave request, for example) was not tested.

Whether the silence stream keeps the clock synchronized and lets audio resume
without delay is not shown by the capture, which contains one pause. SPTP
exchanges continue through the pause (see
[sptp-clock.md](sptp-clock.md#lifecycle)). See Open Questions.

### Packet Duplication

The capture holds no duplicated packets: no sequence number appears twice and
no two datagrams are byte-identical. Duplication of the first packets of a
session is not seen in the reference capture (see Open Questions).

### Render Delay Compensation

**The native leader.** In the reference capture (Beosound Level leading,
Beosound Emerge listening) the BEDE ID=1 value (bytes 19-26, 64-bit
nanoseconds) is the leader's own SPTP clock at send time minus about 4 ms:
-4.56 ms against the Sync values and -4.14 ms against the Follow_Up values (SPTP
carries `(sec << 32) | ns` on UDP 3195, see [sptp-clock.md](sptp-clock.md)).
Both figures are given because which event the Sync value marks is not
established. The method is a minimum-delay envelope: per 5 s window, the largest
(stamp minus capture time) over the RTP packets minus the largest (SPTP value
minus capture time) over the Sync, or the Follow_Up, messages. Keeping the
least-delayed packet of each stream cancels the network delay, assuming RTP and
SPTP share the same minimum path delay. The offset is constant over the session:
13 of 15 five-second windows lie within -4.63 to -4.47 ms against Sync (the other
two read -3.37 ms at 40 s and -4.30 ms at 65 s) with no trend, and the BEDE
slope against capture time (0.99994) matches the slope of a linear fit of the
Sync values (0.99995). The stamp carries no `renderDelayMs` and is not pushed
ahead by a buffer: it is behind the clock, not ahead of it. Why the leader
stamps about 4 ms behind its clock is not determined (see Open Questions). Five
further native captures, which are not published, show the same offset without
drift.

**Reproduce.** `python3 -I tools/bede_lead.py captures/session-lifecycle.pcap`
prints the figures above in its two "envelope lead" lines (sign: stamp minus
clock, negative means the stamp is behind). The point comparison in
[sptp-clock.md](sptp-clock.md#relationship-to-rtp-ptp-timestamps) (median
6.6 ms) includes each packet's network delay and the 10 ms frame step, which the
envelope removes.

**Late arrival and the listener's playout point.** Packets reach the capture up
to about 251 ms after their stamp against the Sync fit (about 255 ms against the
nearest preceding Sync; frame 6292). A listener that played each packet at its
stamp could not have played those packets, so the listener plays at stamp + L,
where L is the speaker's own choice. L is not on the wire: no byte of the
reference capture contains a delay, latency or buffer field name, the library's
XMPP stanzas carry none, and the capture does not contain the negotiation
exchange. If every packet was played (the session was reported smooth when
listening, which was not measured), L is at least about 250 ms. L was not
measured, and the capture point is not recorded.

**`renderDelayMs`.** The `_beocore._tcp` TXT record advertises 12 on a Beosound
Level (live scan 2026-11-30, firmware 6.5.0.26) and 17 on a Beosound Emerge
2738 (live `avahi-browse` 2026-12-04, firmware 6.5.0.26). No capture shows the
value applied to the BEDE stamp; what a speaker uses it for is open (see Open
Questions).

**The `beo-mozart` library** (code-derived, plus one live test). The BEDE stamp
is a counter seeded once at the clock reading plus `lead_ms` when the sender
starts and advanced 10 ms per packet, so the stamp is the send time plus
`lead_ms` while the 10 ms loop keeps pace:

```
bede_ptp_ns = ptp_counter_ns + lead_ms * 1_000_000
```

The deprecated render-delay term of `compute_bede_ptp_bytes` is always 0.
`lead_ms` defaults to 0 and is the way to shift playout time: `beo-stream
--lead-ms` or `BEO_LEAD_MS` (-1000 to 1000 ms); `SessionConfig::lead_ms` for
`Session` (same range, default 0, a value outside it is an error and is never
clamped); or `rtp_bede::run_rtp_sender_with_lead_signed` /
`run_rtp_sender_with_stats_signed` for callers that drive the sender
themselves. The unsigned `run_rtp_sender_with_lead` / `run_rtp_sender_with_stats`
take a lead of 0 or more. A negative lead stamps each packet before its send
time; the counter saturates at 0 (code-derived). The listener plays at stamp +
L, so a lead of -X leaves a packet L - X instead of L to arrive. With X larger
than L, packets arrive after their play time; the expected result is dropouts or
silence; that case is untested. Measured for a negative lead (live test,
2026-12-15, one Beosound Level 6476, firmware 6.5.0.26, the library's `Session`
through its `session` example, a prepared session started 30 s after
`prepare()` returned, 500 ms preroll, microphone recordings of a 4000 Hz tone,
3 runs per value and 1 control run with lead 0): a lead of -250 moved the
audible start 261.5 ms earlier and a lead of -500 moved it 505.1 ms earlier
(medians against the control), and the recorded tone had no level drop in any
of the six runs apart from the test tone's own marker gaps. The time from the
send of a frame to its sound at the microphone was 954.5 ms at lead 0, 698.3 ms
at -250 and 445.0 ms at -500 (medians). That time includes more than L (the
decoder, the speaker's output path and the sound's way to the microphone, less
the unmeasured playback latency of the host's synchronisation click), so it is
not a measurement of L; it shows that the Level's output followed the stamp by
the lead's magnitude within about 13 ms. On one Beosound Emerge 2738 a single
run at -250 started about 268 ms earlier than two control runs, and its
recording was too weak to judge whether the start was clean. Not measured: a
lead beyond -500, a negative lead on a start right after the session is set
up, a negative lead through `beo-stream`, and alignment with other players.
`SessionConfig::lead_ms`, `MIN_LEAD_MS` and the `_signed` functions were added
in version 0.2.0 of the `beo-mozart` crate. The render delay is always 0: the
XMPP session code never reads a value from the speaker, and the render-delay
fields and parameters are deprecated with no change in behaviour. Live test: a
capture of a `beo-stream` session (lead 0) to a Beosound Level 6476, firmware
6.5.0.26, on 2026-12-04, 3,560 packets, not published, puts the stamp -0.75 ms
against the library's own SPTP replies (envelope), median -1.3 ms, with no
drift. The library does not reproduce the native -4 ms, because its cause is
unknown. The library advertises `renderDelayMs=0` in its own `_beocore._tcp`
record (`build_beocore_txt_records`).

## Hex Dump: Real Packet from Capture

The first 32 bytes of the first RTP packet of the reference capture (packet
179, frame 194). The bytes are the capture's own; the payload is omitted:

```
0000   90 61 33 9f 57 7c 67 ca  66 da e2 a0 be de 00 04   .a3.W|g.f.......
0010   19 03 f9 00 00 01 55 bd  f5 6b 1c 20 28 30 00 00   ......U..k. (0..
0020   [312 bytes LC3plus payload...]
```

Decoded:
- `9061`: RTPv2, X=1, PT=97
- `339f`: seq=13215
- `577c67ca`: rtp_ts=1467770826
- `66dae2a0`: SSRC=0x66DAE2A0 (session SSRC from Beosound Level)
- `bede0004`: RFC 5285 one-byte, 4 extension words
- `19`: ID=1, length=10
- `03f9`: PTP prefix
- `00000155bdf56b1c`: PTP = 1,467,770,825,500 ns = 1467.771s (rounds to the rtp_ts above)
- `20`: ID=2, length=1
- `28`: volume=40
- `30`: ID=3, length=1
- `00`: flags=0x00
- `00`: padding

## SPTP Wire Format (Cross-Reference)

The SPTP clock synchronization protocol uses a 44-byte packet layout. The wire
format diagram and field-level detail are in [sptp-clock.md](sptp-clock.md#44-byte-packet-layout).

Bytes 36-43 of the SPTP packets carry a `(sec<<32)|ns` packed timestamp. In the
reference capture it is on the same clock and epoch as the BEDE PTP nanosecond
value in extension ID=1 (after unit conversion): the two agree within about 15
ms and have the same slope (see
[sptp-clock.md](sptp-clock.md#relationship-to-rtp-ptp-timestamps)).

## Open Questions

**Q: What is the exact semantics of the 0x03F9 prefix in BEDE extension ID=1?**
The value is the same in all 7,042 packets of the reference capture,
including the pause and the resume. The capture holds one session, so it does
not show whether it differs between sessions or tracks. It may be a fixed format
tag or a session-level identifier in the sense of Dynastrom patent
US10979757B2, but its exact role is not determined.

**Q: What does the BEDE extension ID=3 flags byte signal?**
It is 0x01 in one unbroken run of 1,632 packets that covers the pause of the
reference capture (it starts before the pause notification and ends before the
resume notification), and 0x00 everywhere else. Earlier notes described 0x01 as
a first-packet value; the capture does not show that. Whether the byte marks
the paused state, the silence stream or something else, whether it is
set in other situations (a track change, a seek), and whether the listener acts
on it, is not determined.

**Q: Does the volume byte (extension ID=2) follow the speaker volume?**
The byte is 40 in the whole capture and the listener reports volume 40. No
capture shows a volume change during a session, so whether the byte tracks the
volume, and whether the listener uses it, is not known.

**Q: What does the BEDE nanosecond counter count from?**
It reads 1467.771 s in the first packet. An earlier description called it the
leader's uptime; no capture or test establishes that.

**Q: Why are 129 sequence numbers absent from the capture?**
The sequence numbers are in order and the PTP counter advances over the gaps as
if the packets had been sent. Network loss, drops at the capture point, and
numbers the leader skips would all look like this.

**Q: Why does the BEDE counter move in steps of 500 ns (42 pairs at -500 ns and
40 at +500 ns off the nominal 10 ms)?**
The counter is always a multiple of 500 ns. The capture does not show whether
this reflects the leader's clock or its timestamping.

**Q: Does the leader repeat the first packets of a session?**
Earlier notes said the first packets of a session may be sent twice. The
reference capture shows no duplicate; no other capture was checked.

**Q: Does the silence stream keep the listener clock synchronized and let audio
resume without delay?**
The leader sends silence frames during the pause and SPTP continues. The
capture holds one pause and no run without the silence stream, so a benefit is
not shown.

**Q: Which half of the 312-byte payload is the left channel?**
The capture does not show it, and the two halves differ in 5,414 packets.

**Q: What playout offset L does each speaker model use?**
Answered: the native leader does not add a render delay to the BEDE stamp; it
stamps about 4 ms behind its own SPTP clock (see
[Render Delay Compensation](#render-delay-compensation)). Open: the listener
plays at stamp + L, and L is not on the wire and was not measured. If every late
packet of the reference session was played, L is at least about 250 ms. L also
bounds a negative lead: below -L, packets arrive after their play time, and how
negative a lead a speaker tolerates was not measured.

**Q: What does a speaker use `renderDelayMs` for?**
Answered: a Beosound Emerge 2738 advertises 17 (live `avahi-browse` 2026-12-04,
firmware 6.5.0.26), a Beosound Level 12 (2026-11-30). Open: no capture shows the
value applied to the BEDE stamp, and what a speaker does with it was not
measured.

**Q: Why does the native leader stamp about 4 ms behind its SPTP clock?**
The offset is constant over the reference session (-4.56 ms against Sync,
-4.14 ms against Follow_Up), but the capture does not show its cause. The
library stamps the send time and does not reproduce it.

**Q: Does LPCM24 (PT=96) produce audio output in any known scenario?**
An early, undated test (date and firmware not recorded) that sent LPCM24-encoded
frames with PT=96 to Beosound Level and Emerge resulted in no audio output
although the speaker accepted the packets. PT=96 does not appear in the
reference capture. Whether this is a limitation of Beolink multiroom
specifically (vs. diagnostic modes or Speakerlink) is unknown.
