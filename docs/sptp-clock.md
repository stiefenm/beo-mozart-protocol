# SPTP Virtual Clock Protocol

**Port:** UDP 3195 (unicast, bidirectional)
**Active:** During audio sessions only. In the reference capture, from 93 ms after the first RTP packet to 0.82 s before the session was closed, including through a 16.6 s pause (see [Lifecycle](#lifecycle))
**Direction:** Listener initiates Delay_Req, Leader responds with Sync + Follow_Up

## Overview

SPTP is a PTP-like timing protocol seen only during active Beolink audio
sessions. It runs on UDP port 3195 between the leader and listener speakers.
Despite its PTP v2 framing (version byte `0x02`), it is **not standard IEEE
1588**: it has three message types, a fixed 44-byte layout and an 8-byte packed
timestamp, where the IEEE 1588 messages in the same capture (UDP 3319/3320) use
a 6-byte seconds field and a 4-byte nanoseconds field. SPTP values are on the
same clock as the RTP presentation timestamps (see
[Relationship to RTP PTP Timestamps](#relationship-to-rtp-ptp-timestamps)).

**Evidence for this page.** Every capture-derived value on this page was first
verified on the original capture of a Beolink session between two speakers
(both advertise `fv=6.2.0.44` in their mDNS TXT records; recorded 2026-06-13)
and reproduces on the anonymized reference capture
`captures/session-lifecycle.pcap`, which is the capture cited below. Packet
numbers are `beo-pcap decode` numbers (UDP packets only); "frame" means the
Wireshark frame number, which also counts TCP, ARP and IGMP frames. In that
capture one speaker (the leader) sends the RTP stream and answers SPTP, and the
other (the listener) sends the Delay_Req. Statements marked "code-derived" come
from the `beo-mozart` crate and are not observations of a B&O speaker; hardware
tests are dated and name the firmware where it was recorded.

The leader sends from and receives on UDP port 3195 in the reference capture:
every Sync and Follow_Up leaves from port 3195 and every Delay_Req is addressed
to it. The listener sends from an ephemeral source port (one port for the whole
session). The library advertises `<sptp port="3195"/>` in its XMPP
negotiation-result (code-derived); the reference capture does not contain the
negotiation exchange, so that stanza is not capture-traced. Whether a speaker
accepts another port in that element is untested (see Open Questions).

## Timestamp Format: Packed (sec << 32) | ns

The 8-byte timestamp field at bytes 36-43 uses a **packed 64-bit format**:

```
Bits 63..32:  seconds      (upper 32 bits)
Bits 31..0:   nanoseconds  (lower 32 bits, range 0..999_999_999)
```

This is **NOT NTP format** (which uses 2^32 fractional seconds in the lower
half). It is also not raw nanoseconds. The seconds and nanoseconds are simply
concatenated into a single u64:

```
packed_value = (seconds << 32) | nanoseconds
```

In the reference capture the lower 32 bits are below 1,000,000,000 in all 150
Sync and Follow_Up packets (maximum 962,159,688), and the packed value never
decreases from one packet to the next. `crates/beo-mozart/tests/sptp_pcap_verify.rs`
asserts the same on the capture.

### Encoding Example

For a timestamp of 1500.750 seconds (arithmetic example, not a capture value):

```
seconds     = 1500  = 0x000005DC
nanoseconds = 750_000_000 = 0x2CB41780

packed = (0x000005DC << 32) | 0x2CB41780
       = 0x000005DC2CB41780
```

Captured example: the first Sync of the capture (pkt 191, frame 216, sequence
number 1) carries `00 00 05 bb 34 9b fe e3` in bytes 36-43, which is seconds
`0x000005BB` (1467) and nanoseconds `0x349BFEE3` (882,638,563).

### Decoding

```
seconds     = packed >> 32
nanoseconds = packed & 0xFFFFFFFF
wall_time   = seconds * 1_000_000_000 + nanoseconds
```

> **Note:** The SPTP timestamp format was misinterpreted as a flat nanosecond
> counter in early analysis. See [Discovery History](https://github.com/stiefenm/beo-mozart-protocol#discovery-history) for details.

## Message Types

| Type | Value | Direction | Purpose |
|------|-------|-----------|---------|
| Sync | 0x00 | Leader -> Listener | Leader's clock value |
| Delay_Req | 0x01 | Listener -> Leader | Listener starts an exchange |
| Follow_Up | 0x08 | Leader -> Listener | Later clock value of the same exchange |

The reference capture holds 75 of each and no other message type on port 3195.

## 44-Byte Packet Layout

```
Offset  Size  Field                Example Values
------  ----  -------------------  ----------------------------------------
 0       1    Message Type         0x00 (Sync), 0x01 (Delay_Req), 0x08 (FU)
 1       1    PTP Version          0x02 (always)
 2-3     2    Message Length       0x002C (44, big-endian)
 4-5     2    Flags                0x0000
 6-7     2    Subtype              See table below (big-endian)
 8-29   22    Reserved             Zeros
30-31    2    Sequence Number      big-endian u16, echoed in response pair
32-35    4    Reserved             Zeros
36-43    8    Timestamp            Packed (sec<<32)|ns, big-endian u64
```

All 225 SPTP packets in the reference capture are 44 bytes long, carry version
`0x02`, length `0x002C` and flags `0x0000`, and have zeros in bytes 8-29 and
32-35. The Delay_Req carries zeros in the timestamp field (bytes 36-43).

```mermaid
packet-beta
    0-7: "Msg Type (0x00/0x01/0x08)"
    8-15: "PTP Version (0x02)"
    16-31: "Message Length (0x002C = 44)"
    32-47: "Flags (0x0000)"
    48-63: "Subtype (0x2600/0x2400/0x0600)"
    64-239: "Reserved (22 bytes)"
    240-255: "Sequence Number (u16 BE)"
    256-287: "Reserved (4 bytes)"
    288-351: "Timestamp: (sec<<32)|ns (u64 BE)"
```

### Subtype Field (bytes 6-7)

| Message Type | Subtype Value |
|---|---|
| Sync (0x00) | 0x2600 |
| Delay_Req (0x01) | 0x2400 |
| Follow_Up (0x08) | 0x0600 |

## Exchange Pattern

The listener initiates every exchange, and the leader sends nothing on port
3195 except replies. Each exchange is a Delay_Req/Sync/Follow_Up triplet. All
75 exchanges in the reference capture are complete triplets and appear in this
order:

```
Listener                    Leader
   |                           |
   |--- Delay_Req (seq=N) --->|
   |                           |
   |<-- Sync (seq=N) ---------|  (same seq, 1.2-32 ms after the Delay_Req, median 1.6 ms)
   |                           |
   |<-- Follow_Up (seq=N) ----|  (same seq, later clock value, 75 us-3.9 ms after the Sync)
   |                           |
```

The sequence number from the Delay_Req is echoed in both responses (75 of 75).
The Follow_Up carries a later clock value than the Sync of the same exchange: 131
to 1,086 microseconds later (median 164 microseconds; 59 of 75 exchanges within
150-450 microseconds). The capture does not show which event the Sync value
marks (see Open Questions).

The listener sets the rate, and it is not constant. In the reference capture (75
exchanges in 70.8 s) it has two phases:

- **Initial run:** 10 exchanges 38-44 ms apart (0.4 s), the first one 93 ms
  after the first RTP packet.
- **Steady groups:** one group of exchanges every 2.97-3.30 s (median 3.2 s).
  18 of the 22 groups have 3 exchanges, 2 groups have 4, one has 2 and one has 1.
  The exchanges inside a group are 48-118 ms apart (median 100 ms). After the initial run the average is 0.95
  exchanges per second (1.06 per second over the whole capture).

Sequence numbers start at 1 and rise by one per exchange; the capture holds 75
exchanges over the sequence numbers 1 to 76, and no frame carries the number 25. Whether the cadence is the same
for other firmware versions or other sessions is not known (see Open Questions).

## Lifecycle

1. **Start:** The first Delay_Req (pkt 190) is sent 93 ms after the first RTP
   packet (pkt 179). The first RTP packet follows the XMPP session result by
   1 ms (frame 193 to frame 194).

2. **Active:** Exchanges continue at the cadence above for the 70.8 s of the
   session. No SPTP packet appears outside the session.

3. **Pause and resume:** SPTP continues unchanged. In the reference capture the
   leader reports `PROGRESS_INFORMATION` state `pause` (frame 4055, 70.30 s
   from the start of the capture) and a `SOURCE` notification with state `play`
   16.6 s later (frame 5837, 86.88 s; `PROGRESS_INFORMATION` state `play` follows
   in frame 5945). In between, the listener sent 18
   Delay_Req in 6 groups of 3 at the usual cadence, each answered by a Sync and
   a Follow_Up. RTP also continued: 1,632 packets with BEDE timestamps still
   advancing in real time, 1,625 of them with an identical payload (outside the
   pause no two payloads are identical). No new session-request was exchanged
   between pause and resume; the capture holds one. This is one pause of one
   radio source on the leader; other sources, longer pauses and other firmware
   are untested (see Open Questions).

4. **End:** The last Delay_Req (pkt 7743) is 0.82 s before the XMPP Disconnect
   request (frame 8001), and RTP ends at the Disconnect. With groups 3.2 s
   apart the next group would not have been due before the Disconnect, so the
   capture shows no explicit stop of SPTP.

## Convergence Behavior

The reference capture shows the listener starting an initial run of 10
exchanges within 0.4 s of the first RTP packet and then settling into the
steady groups. What the speaker does with these exchanges internally cannot be
seen in a capture. The native leader in the capture sends no silence preroll:
its first 3,460 RTP payloads are all different, whereas silence during the pause
is one payload repeated 1,625 times, so audio frames begin with the first RTP
packet.

- **With silence preroll (library):** The library's `Session` and the beo-stream
  tool send silence RTP frames before the audio (default 3000 ms:
  `SessionConfig::preroll_secs` 3.0 s, `--preroll-ms 3000`). Live tests on a
  Beosound Level (2026-11-30 and 2026-12-01, firmware not recorded, judged by ear
  and on 2026-11-30 also with a microphone level trace): with a 2 s preroll
  (the beo-stream default then) or a 3 s preroll the audio started cleanly
  after an idle gap, including mono, stereo and piped streams on 2026-12-01.

- **Without preroll (library):** The same Level on 2026-11-30: the first stream
  after an idle gap chopped for about 1-1.5 s at the start (about six dropouts of
  roughly 30 ms each), while back-to-back streams were clean.

- **How short a preroll can be (live test, 2026-12-15):** one Beosound Emerge
  2738 and one Beosound Level 6476, firmware 6.5.0.26, in one room, each on and
  idle before a run. The runs went through the library's `Session` (the
  `session` example) with the waits it ships with. Each run played a 4000 Hz
  tone at speaker volume 30 and was recorded with a microphone. The preroll was
  stepped down from 2000 ms through 1000, 500, 250 and 0 ms, 3 runs per value,
  until a value had an unclean run; then the value halfway to the last clean
  one was tried (1500 ms, 370 ms). The smallest value without an unclean run
  was then run 5 more times, and when one of those was unclean (the Emerge at
  1500 ms) the next clean value above it was run 5 more times instead.

  | Start | Emerge | Level | Documented minimum (the larger of the two) |
  |-------|--------|-------|--------------------------------------------|
  | Right after the session is set up (`run`, `run_with_source`, or `start()` right after `prepare()`) | 2000 ms | 1500 ms | 2000 ms |
  | Prepared session, `start()` 30 s after `prepare()` returned | 370 ms | 0 ms | 370 ms |

  Each of the four values had 8 clean runs of 8. Below them, for the first
  kind of start the Emerge had 1 unclean run of 8 at 1500 ms and 1 of 3 at
  1000 ms, and the Level 1 of 3 at 1000 ms; for the prepared start the Emerge
  had 1 of 3 at 250 ms. Lower values were not run for the first kind of
  start. The Level's prepared start was clean at every value down to 0.

  *What counted as a clean start.* A run was clean when from 5 s to 15 s after
  the tone became audible no 20 ms window of the recording was more than 10 dB
  under the tone's level and the 0.5 s moving median was never more than 6 dB
  under it, the capture showed no gap in the RTP that was sent (largest spacing
  11.3 to 12.0 ms), and the run completed. A level drop in the first 5 s of the
  tone does not make a run unclean under this rule. The rule was defined on
  the same day after an earlier series of runs, and it was chosen as the one
  that counts after these runs had been made. The rule that had been fixed
  before the runs checks 0.8 s to 5 s after a marker that is placed 4 s into the
  content and heard as three short gaps, with the same thresholds. Under that rule the step-down was finished only for the
  Emerge's first kind of start (2000 ms) and the Level's prepared start (0 ms);
  for the other two it was not run to the end, so it gives no minimum for both
  speakers. The two rules disagreed on 2 of the 73 valid runs.

  *Limits.* One unit per model, one firmware, one room, one day. No run
  started from network standby (the first run of each speaker found it in
  network standby and woke it 30 s before the run), and no hold other than 30 s
  was tried. Both
  documented minima are the Emerge's. In one listening run per speaker and
  kind of start at these four values (same day, volume 25) a listener first
  reported a short stutter about 2 s into the tone in all four (later put at
  2 to 4 s after the tone became audible), and called all four clean once told
  that the test tone has three short gaps there on purpose. The recordings of the two Emerge listening runs show level drops
  6.5 s and later after the tone began, which the rule counts as unclean;
  whether the speaker's output dropped or only the level at the microphone is
  not established.

  *The default.* 3000 ms is the next value above 2000 ms in the list of values
  (0, 250, 500, 1000, 2000, 3000 ms and on in steps of 1000 ms to 8000 ms), and it is used
  for both kinds of start. To start sooner, set `SessionConfig::preroll_secs` or
  `beo-stream --preroll-ms` to a smaller value.

> **Recommended:** Before taking over as PTP grandmaster, observe the current
> grandmaster's Sync on 224.0.0.107:3319, from any source, and start the bridge
> clock at that epoch, so the takeover does not move the clock. With this
> procedure beo-stream produced audio on a Beosound Level on 2026-11-29 and
> 2026-12-01 (firmware not recorded). Whether starting at a different epoch
> breaks audio has not been tested (see Open Questions). See
> [Epoch Adoption](ptp-clock.md#epoch-adoption) for the procedure.

## Relationship to RTP PTP Timestamps

SPTP and the RTP BEDE extension ID=1 timestamp are on the same clock: the same
epoch, and both advance in real time (slope against capture time 0.99995 for
SPTP and 0.99994 for RTP over 70 s). At the same capture instant the two values
differ by -1.5 to +14.7 ms (median 6.6 ms), the spread of network delay and of
the 10 ms RTP frame step at the capture point. At the first RTP packet the RTP
timestamp reads 1,467.77 s, and the first Sync, 96 ms later in capture time,
reads 1,467.88 s. The capture does not show where this epoch comes from; that it
is the leader's uptime is not established (see Open Questions).

The idle PTP clock in the same capture has a different epoch. The grandmaster's
multicast Sync on 224.0.0.107:3319 (sent by the listener in this capture) reads
87.58 to 87.67 s ahead of the SPTP clock throughout the session, a constant
offset within the capture timing, and it also advances in real time (slope
0.99998). The idle PTP ran from the start of the capture, 35 s before the
session, to its end, 17 s after it.

| Clock | Format | Port | Rate | Epoch in the reference capture |
|---|---|---|---|---|
| SPTP | packed (sec<<32)\|ns | 3195 | 1.0x | reference |
| RTP PTP (BEDE ID=1) | 64-bit nanoseconds | 30000 | 1.0x | same as SPTP (within 15 ms) |
| Idle PTP | IEEE 1588 6+4 bytes | 3319/3320 | 1.0x | 87.6 s ahead of SPTP |

In the library the PTP master timestamps, the SPTP replies and the RTP
timestamps are all derived from one clock (`BridgeClock`, code-derived). That
clock starts at the epoch observed from the current grandmaster, or at
`DEFAULT_EPOCH_NS` if no Sync arrived within 5 s (code-derived; see
[Epoch Adoption](ptp-clock.md#epoch-adoption)). Live sessions with this
arrangement produced audio on 2026-11-29 and 2026-12-01 (Beosound Level as
target, firmware not recorded).

The following diagram shows the three clocks as observed in the reference
capture:

```mermaid
flowchart TD
    PTP["Idle PTP\nUDP 3319/3320 multicast 224.0.0.107\nIEEE 1588: 48-bit sec + 32-bit ns\nRunning before, during and after the session"]

    SPTP["SPTP\nUDP 3195 unicast\n(sec << 32) | ns — NOT NTP\nSession only"]

    BEDE["RTP PTP (BEDE ext ID=1)\nUDP 30000\n64-bit nanoseconds\nSession only"]

    PTP -.->|"1.0x rate, epoch 87.6 s ahead of SPTP"| SPTP
    SPTP -.->|"same value, different encoding"| BEDE
```

## Related Patents

Dynastrom patent US10979757B2 ("Synchronization with synthesized audio clock")
describes a similar mechanism: each device generates a virtual clock from the
timing of the audio codec of the received stream, and a segmented time (a
segment number plus an audio presentation time) serves as the reference time.
Patent US12328468B2 is a later member of the same family under the same title.
These references are informational. This documentation is based on independent
packet capture analysis.

## Implementation Notes

### Timestamp Computation Recipe

Code-derived (`beo-mozart`: `ptp_master::observe_grandmaster_on`,
`clock::BridgeClock`). Use the epoch of the current PTP grandmaster, observed on
the multicast group (see [Epoch Adoption](ptp-clock.md#epoch-adoption)), or
`DEFAULT_EPOCH_NS` when no Sync arrives within 5 s. Your SPTP value at time T
equals the bridge clock (epoch plus elapsed nanoseconds) packed as
`(sec<<32)|ns`.

```
1. Observe: Listen on 224.0.0.107:3319, take the first valid Sync from any source (5 s timeout)
2. Extract: seconds from bytes 34-39 (6B BE), nanoseconds from bytes 40-43 (4B BE);
            skip the Sync if nanoseconds >= 1_000_000_000
3. Epoch:  epoch_ns = seconds * 1_000_000_000 + nanoseconds (checked; skip the Sync on overflow)
           fallback: DEFAULT_EPOCH_NS (1_500_000_000_000) when no valid Sync arrives
4. Clock:  ptp_ns = epoch_ns + monotonic_elapsed_ns
5. SPTP:   sptp_value = (ptp_ns / 1_000_000_000) << 32 | (ptp_ns % 1_000_000_000)
6. RTP:    rtp_ptp_ns = ptp_ns + playout lead  (same value, different encoding in BEDE extension;
           lead is 0 unless configured)
```

Example using the packed encoding shown above (`BridgeClock::get_sptp_packed`):

```rust
/// SPTP timestamp in packed (sec<<32)|ns format.
///
/// Same clock as PTP but encoded differently.
pub fn get_sptp_packed(&self) -> u64 {
    let ptp_ns = self.get_ptp_ns();
    let sec = ptp_ns / 1_000_000_000;
    let frac = ptp_ns % 1_000_000_000;
    (sec << 32) | frac
}
```

The library's SPTP responder (code-derived) listens on port 3195, discards
datagrams shorter than 44 bytes and anything that is not a Delay_Req (msg_type
0x01), and answers each Delay_Req with a Sync and then a Follow_Up. Each reply
reads the bridge clock separately, converted to packed format, so the Follow_Up
value is later than the Sync value by the time between the two reads.

## Open Questions

**Q: Does SPTP stop in cases other than the one captured?**
In the reference capture SPTP continued through one 16.6 s pause of a radio
source and through the resume, with no new session-request. No capture or dated
live test shows SPTP stopping during a pause. Other sources, longer pauses and
other firmware are untested.

**Q: Is the cadence of the exchanges the same on other firmware versions and in
other sessions?**
The reference capture shows an initial run of 10 exchanges followed by groups
every 3.2 s. Other rates between 0.8 and 3 exchanges per second were stated
earlier on this page without a capture or dated test behind them and are not
kept as facts.

**Q: What does the Sync timestamp mark, and does the listener use SPTP to
schedule playout?**
The Follow_Up value is always later than the Sync value (131 to 1,086 us in the
capture). Which event the Sync value marks, for example the arrival of the
Delay_Req, and whether the listener schedules playout from SPTP, cannot be seen
in a capture.

**Q: Where does the SPTP and RTP epoch come from, and why does it differ from
the idle PTP epoch?**
In the reference capture the RTP timestamp reads 1,467.77 s at the first RTP
packet, the SPTP clock agrees with it, and the idle PTP grandmaster clock is
87.6 s ahead of both. That the
epoch is the leader's uptime in seconds since boot is not established.

**Q: How long must a silence preroll be?**
For one Beosound Emerge 2738 and one Beosound Level 6476 (firmware 6.5.0.26,
live test of 2026-12-15) the smallest preroll with 8 clean starts of 8 was
2000 ms (Emerge) and 1500 ms (Level) for a start right after the session is
set up, and 370 ms (Emerge) and 0 ms (Level) for a prepared session started
30 s after it was prepared; the default is 3000 ms (see
[Convergence Behavior](#convergence-behavior)). Still open: other models and
firmware and other units of these two models; a start from network standby
(no microphone run started there); a hold other than 30 s; and why the Emerge
needs more than the Level. The minima also depend on which rule for a clean
start counts: the rule that had been fixed before the runs gave a minimum for
only two of the four cases. Whether a negative playout lead can stand in for
part of the preroll is open too: on the Level a lead of -250 and -500 ms moved
the audible start earlier by its magnitude in a prepared start, on the Emerge
the one run could not be judged
([rtp-bede.md, Render Delay Compensation](rtp-bede.md#render-delay-compensation)).
Preroll bounds of 5 s minimum and 10 s recommended, and an audio delay of
10-25 s without preroll, were stated earlier on this page without a capture or
dated test behind them. Whether the active idle PTP shortens convergence is
not known either.

**Q: Does starting the bridge clock at a different epoch break audio?**
The recommendation to adopt the grandmaster's epoch rests on sessions that worked
with it. A start at `DEFAULT_EPOCH_NS` while another grandmaster is running, and
the claim that a clock jump at takeover moves SPTP timestamps outside the
speaker's buffering window, have not been tested here.

**Q: Does a speaker accept an SPTP port other than 3195?**
The reference capture shows port 3195 and the library advertises it in the
negotiation-result. No other value has been tried.
