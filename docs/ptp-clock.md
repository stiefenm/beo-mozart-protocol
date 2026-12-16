# PTP Clock Synchronization

**Ports:** UDP 3319 (event) / 3320 (general)
**Multicast:** 224.0.0.107
**Active:** In the reference capture from its first packet (35 s before the audio session) to its last (17 s after the session ended), including through the 16.6 s pause

## Overview

B&O Mozart speakers exchange IEEE 1588 PTP v2 messages (version byte `0x02`:
Announce, Sync, Follow_Up, Delay_Req, Delay_Resp) on non-standard ports. This
"idle PTP" runs before, during and after an audio session in the reference
capture. One speaker (the Emerge) multicasts Announce, Sync and Follow_Up; the
other (the Level) sends Delay_Req to it and gets Delay_Resp back. The SPTP
virtual clock and the RTP PTP timestamps in the same capture are on a different
epoch, 87.6 s behind the idle PTP clock (see
[Relationship to Other Clocks](#relationship-to-other-clocks)).

**Evidence for this page.** Every capture-derived value on this page was first
verified on the original capture of a Beolink session between two speakers
(both advertise `fv=6.2.0.44` in their mDNS TXT records; recorded 2026-06-13)
and reproduces on the anonymized reference capture
`captures/session-lifecycle.pcap`, which is the capture cited below. The
capture's clock identities are placeholders; this page writes them as
`00:09:a7:ff:fe:xx:xx:xx`. "Frame" means the Wireshark frame number. Statements
marked "code-derived" come from the `beo-mozart` crate and are not observations
of a B&O speaker; hardware records are dated and name the firmware where it was
recorded. Counts are from the whole capture (123.9 s of PTP traffic) unless a
window is named.

## Non-Standard Port Assignment

| Standard PTP | B&O Mozart | Purpose |
|---|---|---|
| UDP 319 | UDP **3319** | Event messages (Sync, Delay_Req) |
| UDP 320 | UDP **3320** | General messages (Follow_Up, Delay_Resp, Announce) |

> **Note:** In the reference capture, Announce goes to the general port (3320),
> as the IEEE 1588 message classification has it: 58 Announce messages, all
> multicast, UDP 3320 to 3320.

The ports are the standard ones plus 3000. In IEEE 1588 over UDP/IPv4, the
default multicast group is 224.0.1.129 and 224.0.0.107 is the group for peer
delay messages (IEEE 1588-2008, Annex D). The reference capture sends Sync,
Follow_Up and Announce to 224.0.0.107 (300 multicast packets, all to that
group). Why B&O chose these ports and this group is not known.

## Message Types

### Sync (Port 3319, Multicast + Unicast)

Layout observed in all 242 Sync messages of the capture (121 multicast, 121
unicast to the other speaker):

```
Offset  Size  Field                Value
------  ----  -------------------  ----------------------------------------
 0       1    Type+Transport       0x80 (transport=8, type=0x0 Sync)
 1       1    PTP Version          0x02
 2-3     2    Message Length       44 (big-endian)
 4-7     4    Domain + flags       0x00000200 (multicast), 0x00000600 (unicast)
 8-19   12    Reserved             Zeros
20-27    8    Source Clock ID       (EUI-64 clock identity)
28-29    2    Source Port Number   1 (big-endian)
30-31    2    Sequence Number      (big-endian, incrementing)
32       1    Control              0x00 (Sync)
33       1    Log Message Interval 0x00
34-39    6    Timestamp Seconds    (big-endian, 48-bit)
40-43    4    Timestamp Nanos      (big-endian, 32-bit)
```

Sent to the multicast group (224.0.0.107:3319) and, with the same sequence
number and the same timestamp value, to the other speaker by unicast. Interval
between multicast Syncs: median 1.015 s, minimum 0.92 s, maximum 2.00 s (121
messages). The unicast copy carries flags `0x0600`, the multicast one `0x0200`.

### Follow_Up (Port 3320, Multicast Only)

Same layout as Sync but:
- Byte 0: `0x88` (transport=8, type=0x8 Follow_Up)
- Byte 32: control = `0x02`
- Flags `0x00000200`
- Carries a timestamp 38 to 148 microseconds later than the Sync of the same
  sequence number (median 57 microseconds, 120 pairs). What the Follow_Up
  timestamp marks is not established (see Open Questions).

All 121 Follow_Up messages go to the multicast group; none is sent by unicast
(the library sends a unicast Follow_Up as well, code-derived). Each follows its
multicast Sync with the same sequence number: in capture time the gap is 47
microseconds to 68 ms, median 819 microseconds, and 19 of 120 gaps lie between
150 and 450 microseconds.

### Announce (Port 3320, Multicast Only)

```
Offset  Size  Field                Value
------  ----  -------------------  ----------------------------------------
 0       1    Type+Transport       0x8B (transport=8, type=0xB Announce)
 1       1    PTP Version          0x02
 2-3     2    Message Length       64 (big-endian)
 4-7     4    Flags                0x00000200
 ...          (common header)
32       1    Control              0x05
33       1    Log Message Interval 0x01 (2-second interval)
34-43   10    Timestamp            Zeros (the Announce carries no clock value)
44-46    3    Bytes                00 00 A7 (in all 58 messages)
47       1    grandmasterPriority1 126 (Emerge; the Level sends no Announce)
48       1    clockClass           248
49       1    clockAccuracy        0xFE (unknown)
50-51    2    clockVariance        0x7060 (big-endian)
52       1    grandmasterPriority2 128
53-60    8    grandmasterClockId   (EUI-64, equals the sender's clock identity)
61-62    2    stepsRemoved         0 (big-endian)
63       1    timeSource           0xA0 (internal oscillator)
```

Interval: median 2.037 s, minimum 2.001 s, maximum 4.107 s (58 messages, one
sender). In IEEE 1588 the Announce fields feed the best master clock algorithm
(BMCA). The capture has one announcer, so it does not show two speakers
comparing their values (see [Speaker as PTP Grandmaster](#speaker-as-ptp-grandmaster)).
The library sends Priority1 0, clockVariance `0xFFFF` and its own clock
identity (code-derived).

### Delay_Req (Port 3319, Unicast)

In the capture the Level sends 105 Delay_Req by unicast to the Emerge (the
speaker that sends Announce and Sync), UDP 3319 to 3319, at a median interval
of 1.12 s:
- Byte 0: `0x81` (lower nibble `0x01`, Delay_Req)
- Byte 32: control = `0x01`, byte 33 = `0x7F`
- Domain + flags (bytes 4-7): `0x00001E00`
- The sender's sourcePortIdentity at bytes 20-29 (its clock identity and port 1)
- A timestamp at bytes 34-43 (a seconds-plus-nanoseconds value, 1526.364 s in
  the first message)
- The message is 96 bytes, not 44: bytes 44-95 carry 52 further bytes that
  differ from message to message (104 distinct values in 105 messages) and are
  not decoded

### Delay_Resp (Port 3320, Unicast)

Response from the master to a Delay_Req. In the capture the Emerge sends 100
Delay_Resp (UDP 3320 to 3320, unicast) against 105 Delay_Req; every Delay_Resp
carries the sequence number of one Delay_Req and 5 Delay_Req have no response.
Flags are `0x00000600`:

```
Offset  Size  Field                Value
------  ----  -------------------  ----------------------------------------
 0       1    Type+Transport       0x89 (transport=8, type=0x9 Delay_Resp)
 2-3     2    Message Length       54
32       1    Control              0x03
34-43   10    Timestamp            (the master's clock value, 1526.387 s in the first message)
44-51    8    Requester Clock ID   (copied from Delay_Req)
52-53    2    Requester Port       1 (copied from Delay_Req)
```

## Timestamp Format

Unlike SPTP's packed format, PTP timestamps use the **standard IEEE 1588
format**. In the capture the nanoseconds field is below 1,000,000,000 in all
242 Sync messages, and the seconds field runs from 1520.371 s (first Sync) to
1644.259 s (last Sync):

```
Bytes 34-39:  seconds     (48-bit big-endian, 6 bytes)
Bytes 40-43:  nanoseconds (32-bit big-endian, 4 bytes)
```

The seconds field is 48 bits (6 bytes), not 32 bits. To read it as a u64:

```
let mut sec_buf = [0u8; 8];
sec_buf[2..8].copy_from_slice(&msg[34..40]);  // pad with 2 leading zeros
let seconds = u64::from_be_bytes(sec_buf);
let nanoseconds = u32::from_be_bytes([msg[40], msg[41], msg[42], msg[43]]);
```

## Speaker as PTP Grandmaster

In the reference capture the Emerge announces itself as grandmaster. All 58
Announce messages, all 242 Sync and all 121 Follow_Up come from the Emerge, and
the `grandmasterIdentity` of every Announce is the Emerge's own clock identity
(`00:09:a7:ff:fe:xx:xx:xx`). Its Announce fields are:
- **Priority1 = 126**
- **clockClass = 248**
- **clockAccuracy = 0xFE** (unknown)
- **clockVariance = 0x7060**
- **Priority2 = 128**
- **timeSource = 0xA0** (internal oscillator)
- **stepsRemoved = 0**

The Level sends no Announce and no Sync in the capture. It sends Delay_Req to
the Emerge and gets Delay_Resp back, which is the behavior of a slave clock in
IEEE 1588. In
other hardware runs the other speaker, or the speaker the bridge targeted, was
the grandmaster (see [Open Questions](#open-questions)); a speaker is therefore
not always the grandmaster.

In IEEE 1588 the best master is chosen by comparing the announced values in this
order: Priority1, clockClass, clockAccuracy, clockVariance, Priority2, then the
clock identity. The capture contains one announcer, so it does not show how two
B&O speakers resolve this comparison, and whether B&O speakers apply the
standard order is not tested.

## BMCA Takeover (Becoming Grandmaster)

The library takes over as grandmaster by advertising **Priority1 = 0**
(code-derived: `build_ptp_announce`, checked by a unit test), below the
Emerge's 126:

```
Announce: grandmasterPriority1 = 0
          clockClass = 248
          clockAccuracy = 0xFE
          grandmasterClockId = our_id
          stepsRemoved = 0
```

In the hardware run of 2026-11-29 (Beosound Level as target, firmware not
recorded), a capture showed the bridge as the Sync source and the Level sending
Delay_Req to it, and audio played (see [Epoch Adoption](#epoch-adoption)). The
delay between the first Announce and the first Delay_Req was not recorded, and a
takeover against a speaker that announces a value below 126 was not tested.

### Clock Identity

The clock identity is an 8-byte EUI-64 value. In the reference capture both
speakers' clock identities are the OUI `00:09:a7`, then `ff:fe`, then the last
three bytes of the MAC address the speaker advertises as `wa` in its
`_bangolufsen._tcp` TXT record (checked on both speakers):

```
wa:     00:09:a7:xx:xx:xx
EUI-64: 00:09:a7:ff:fe:xx:xx:xx
```

The library uses a fixed identity (code-derived, `OUR_CLOCK_ID`):
```
00:00:00:FF:FE:4D:4F:5A    ("MOZ" embedded)
```

## Epoch Adoption

The library adopts the epoch of the **current PTP grandmaster** and then takes
over as grandmaster at that epoch (code-derived, see
[BMCA Takeover](#bmca-takeover-becoming-grandmaster)). The grandmaster's clock
reads 1,520 s at the start of the reference capture; the library's fallback
constant is 1,500 s. What the epoch counts is not established (earlier notes
called it the speaker's uptime since boot), and neither is whether a speaker
slaves cleanly to a different epoch or jumps (see
[Open Questions](#open-questions)). The library starts at the adopted epoch so
that its Sync values continue the grandmaster's clock.

### Why the target speaker's Sync is not used

In IEEE 1588 the other clocks act as slaves of the elected grandmaster. In the
reference capture only the grandmaster, the Emerge, multicasts Sync on
224.0.0.107:3319 (all 121 multicast Sync messages).

- **Hardware record (live test, Beosound Level and Beosound Emerge,
  2026-11-29):** the Emerge's Announce named its own clock identity as
  grandmaster, and it multicast Sync about once per second, also in network
  standby. The Level sent no multicast PTP, also while powered on with line-in
  started.
- Filtering Sync by the target speaker's source address therefore times out
  whenever the target is a slave (consequence of the two records above).
- The grandmaster was not always the same device. In the beo-stream Step 3 logs
  of the 2026-12-01 hardware runs it was the other speaker on the network, and
  in one run the target speaker itself. So the target can be the grandmaster,
  but this cannot be relied on.

### Procedure

Code-derived (`ptp_master::observe_grandmaster_on`):

1. Bind UDP 3319 and join multicast 224.0.0.107. A bind failure is an error,
   not "no grandmaster".
2. Wait up to 5 s (the timeout beo-stream and the library `Session` use) for
   the first Sync (`msg_type & 0x0F == 0x00`) from **any source address**. Do
   not filter by IP.
3. Skip packets that fail the header checks: at least 44 bytes, versionPTP
   nibble 2, messageLength 44. All 242 Sync messages in
   `captures/session-lifecycle.pcap` (121 multicast and 121 unicast) carry
   version 2 and length 44.
4. Extract the seconds field from bytes 34-39 (6-byte big-endian, zero-extended
   to u64) and the nanoseconds field from bytes 40-43 (4-byte big-endian u32).
   Skip the Sync if nanoseconds is 1_000_000_000 or more.
5. Compute `epoch_ns = seconds * 1_000_000_000 + nanoseconds` with **checked**
   multiplication and addition. Skip the Sync on overflow: the 48-bit seconds
   field comes from an unauthenticated datagram.
6. Log the adopted grandmaster's source address and clock identity
   (sourcePortIdentity, bytes 20-27).
7. If no valid Sync arrives within 5 s, start from `DEFAULT_EPOCH_NS`
   (1_500_000_000_000 ns, i.e. 1500 s, a beo-mozart constant). This fallback has
   not been exercised on hardware; see [Open Questions](#open-questions).
8. Take over: Announce with Priority1 = 0 every 2 s and Sync plus Follow_Up
   every 1 s from the adopted epoch (see
   [BMCA Takeover](#bmca-takeover-becoming-grandmaster)).

> **Important:** Extract both the seconds and the nanoseconds. Truncating to
> whole seconds leaves an offset of up to 999 ms from the grandmaster's clock
> (arithmetic). Whether that offset is audible was not tested.

```
Announce messages carry timestamp = 0 on port 3320 (58 of 58 in the capture).
Sync messages on port 3319 carry the grandmaster's clock value.
```

The procedure does not authenticate the sender: any LAN host whose valid Sync
arrives first is adopted. That is why beo-stream (Step 3) and the library log
the adopted source and clock identity.

**Hardware record (live test, 2026-11-29):** with the Level as target,
beo-stream adopted the Emerge's epoch and took over as grandmaster. A capture
showed the bridge as the Sync source and the Level sending Delay_Req, and audio
played (commit 04d720f).

### Measured Example

Values of the grandmaster in the reference capture:

```
Speaker: Beosound Emerge (grandmaster)
Clock ID: 00:09:a7:ff:fe:xx:xx:xx   (MAC-derived EUI-64; device-specific octets redacted)
PTP value: 1520.371 s at the first Sync, 1644.259 s at the last (123.9 s of capture)
PTP rate: 0.99998x against the capture clock (slope over the 121 multicast Sync)
```

## Idle PTP Behavior

The idle PTP ran **continuously** through the whole reference capture:

| Window of the capture | Multicast Sync per second | Announce per second | All PTP packets per second |
|---|---|---|---|
| Before the session (35.1 s) | 0.97 | 0.43 | 4.68 |
| Audio playing (71.7 s) | 0.98 | 0.47 | 5.22 |
| Audio paused (16.6 s, inside the session) | 0.97 | 0.48 | 5.07 |
| After the Disconnect (17.1 s) | 0.99 | 0.53 | 5.14 |

The packet counts include Sync, Follow_Up, Announce and the Level's Delay_Req
and Delay_Resp. The Sync rate stays near one per second in every window; the
Announce and Delay_Req rates vary by up to 35 percent between windows (one
Announce gap of 4.1 s occurs). The last PTP packet is 17.1 s after the
Disconnect, at the end of the capture, so the capture does not show whether the
idle PTP stops later.

In the hardware run of 2026-11-29 the Emerge multicast Sync about once per
second also in network standby, and the Level sent no multicast PTP (see
[Epoch Adoption](#epoch-adoption)). Behavior when a speaker sleeps is not
tested (see Open Questions).

## Relationship to Other Clocks

The three clocks in the reference capture all advance in real time, with slopes
against the capture clock of 0.99998 (idle PTP), 0.99995 (SPTP) and 0.99994
(RTP). They do not share one epoch:

- SPTP and the RTP BEDE extension ID=1 timestamp are on the same clock: the
  values differ by -1.5 to +14.7 ms at the same capture instant (see
  [sptp-clock.md](sptp-clock.md#relationship-to-rtp-ptp-timestamps)). At the
  first RTP packet the RTP timestamp reads 1,467.77 s.
- The idle PTP clock, the grandmaster's multicast Sync, reads 87.58 to 87.67 s
  ahead of the SPTP clock throughout the session, a constant offset within the
  capture timing. That Sync is sent by the speaker that is also the SPTP
  listener.

What the epoch of either clock counts, and why the two differ, is not
established (see Open Questions).

| Clock | Format | Port | Rate | Epoch in the reference capture |
|---|---|---|---|---|
| Idle PTP | IEEE 1588 6+4 bytes | 3319/3320 | 0.99998x | 87.6 s ahead of SPTP |
| SPTP | packed (sec<<32)\|ns | 3195 | 0.99995x | reference |
| RTP PTP (BEDE ID=1) | 64-bit nanoseconds | 30000 | 0.99994x | same as SPTP (within 15 ms) |

```mermaid
flowchart TD
    PTP["Idle PTP\nUDP 3319/3320 multicast 224.0.0.107\nIEEE 1588: 48-bit sec + 32-bit ns\nRunning before, during and after the session"]
    SPTP["SPTP\nUDP 3195 unicast\n(sec << 32) | ns\nSession only"]
    RTP["RTP PTP (BEDE ext ID=1)\nUDP 30000\n64-bit nanoseconds\nSession only"]

    PTP -.->|"1.0x rate, epoch 87.6 s ahead of SPTP"| SPTP
    SPTP -.->|"same value, different encoding"| RTP
```

When beo-stream or the library is the leader, the library derives its PTP
master timestamps, SPTP replies and RTP timestamps from one clock (`BridgeClock`,
code-derived), started at the epoch adopted from the current grandmaster's Sync,
or at `DEFAULT_EPOCH_NS` if no Sync arrived within 5 s (see
[Epoch Adoption](#epoch-adoption) and `ptp_master::observe_grandmaster_on`).
Live sessions with this arrangement produced audio on 2026-11-29 and
2026-12-01 (Beosound Level as target, firmware not recorded).

## Implementation Notes

The steps of the library's PTP master (code-derived; the hardware records above
are the evidence that the sequence worked on the Beosound Level):

1. **Bind** to `0.0.0.0:3319`, join multicast `224.0.0.107`
2. **Adopt the epoch** as described in [Epoch Adoption](#epoch-adoption):
   observe for up to 5 s, fall back to `DEFAULT_EPOCH_NS`
3. **Send Announce** every 2 seconds (Priority1=0 to win BMCA)
4. **Send Sync** every 1 second to multicast and unicast
5. **Send Follow_Up** after Sync on port 3320 (the library sends it to both
   multicast and unicast; the native grandmaster in the capture sends multicast
   only)
6. **Respond to Delay_Req** with Delay_Resp containing receive timestamp
7. No wait before starting SPTP and the XMPP steps. Version 0.2.1 of the
   library slept 2 s here; in live A/B runs of 2026-12-15 (one Beosound Emerge
   2738 and one Beosound Level 6476, firmware 6.5.0.26, 3000 ms preroll, 3
   microphone runs per variant and speaker) the audio started cleanly in all 18
   runs with the 2 s sleep, with a wait for the speaker's first Delay_Req
   capped at 2 s, and with no wait
   ([session-flow.md, section 18](session-flow.md#shorter-start-2026-12-14-and-2026-12-15)).
   Other models, firmware versions and a shorter preroll were not tested

## Open Questions

**Q: What is the significance of `clockVariance` in Announce packets?**
The Emerge announces `0x7060` in all 58 Announce messages of the capture. Its
role in B&O's BMCA decision is not documented. Standard PTP uses clockVariance
for oscillator quality ranking, but whether B&O speakers use it is unverified.

**Q: What does the PTP epoch count?**
The grandmaster's clock reads 1520.371 s at the first Sync of the capture.
Earlier notes called this the speaker's uptime since boot; no capture or test
shows that. The SPTP and RTP clock of the same session reads about 87.6 s less.

**Q: Why is the idle PTP clock 87.6 s ahead of SPTP and RTP in the capture?**
The offset is constant within the capture timing. Whether it is a property of
the two clocks or of how the leader started its session clock is not
determined.

**Q: Does external NTP synchronization affect the PTP clock?**
B&O speakers with internet access may synchronize to NTP. This has not been
tested.

**Q: What decides which Mozart speaker becomes PTP grandmaster?**
On 2026-11-29 the Emerge was grandmaster while the Level was powered on with
line-in started. On 2026-11-30 the Level was grandmaster when woken via line-in,
and the Emerge when the Level was in network standby. On 2026-12-01 it was
usually the non-target speaker and once the target. The capture shows only the
Emerge announcing. Whether power or source state changes BMCA participation, and
how two announcing B&O speakers compare their values, is untested.

**Q: Does a speaker slave cleanly to a bridge that starts at `DEFAULT_EPOCH_NS`,
or to any epoch that differs from the grandmaster's?**
Every recorded hardware run had a grandmaster to adopt, so the fallback path is
untested, and a clock jump or an audio failure from a different epoch was never
observed or ruled out.

**Q: How long does a speaker take to follow a new grandmaster?**
The 2026-11-29 capture showed the Level sending Delay_Req to the bridge; the
delay after the first Announce was not recorded.

**Q: What do the 52 extra bytes of the Delay_Req carry, and why do 5 of 105
Delay_Req get no Delay_Resp?**
The Delay_Req is 96 bytes in the capture and its bytes 44-95 differ between
messages. They are not decoded. The unanswered requests may be a property of
the speaker or of the capture; this is not determined.

**Q: What does the Follow_Up timestamp mark?**
It is 38 to 148 microseconds later than the Sync timestamp of the same sequence
number. Which event either value marks is not established.

**Q: Does the idle PTP stop when a speaker sleeps, and does the Level ever send
Announce?**
The capture ends 17.1 s after the Disconnect with the idle PTP still running,
and the Level sends no Announce in it. Sleep behavior was not tested.
