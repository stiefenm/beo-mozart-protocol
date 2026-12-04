# beo-stream

Stream audio to a B&O Mozart speaker using the full 8-step Beolink Multiroom session protocol. Supports streaming a sine wave tone, a WAV file, or raw PCM from stdin.

## Prerequisites

### Build Requirement: LC3plus HR Codec

`beo-stream` requires the LC3plus HR codec, which must be enabled at build time:

```sh
cargo build --release --bin beo-stream --features codec-lc3plus
```

The codec is provided via [google/liblc3](https://github.com/google/liblc3) compiled with `LC3_PLUS=1`. See [docs/codecs.md](../protocols/codecs.md) for liblc3 build instructions.

### Runtime Dependency: avahi-publish-service (Linux, preferred)

`beo-stream` advertises its mDNS services through the beo-mozart library's publisher with `MdnsBackend::Auto`. It uses `avahi-publish-service` when the program is on `PATH` and avahi-daemon's socket (`/run/avahi-daemon/socket`, or `/var/run/avahi-daemon/socket`) accepts a connection. Otherwise, or when the publishers exit within 300 ms of their start, it uses the in-process mdns-sd library. Until 2026-12-01 the fallback advertised nothing, because its services were registered without addresses (observed on Linux; expected from the mdns-sd source but not tested on macOS and Windows; see [mDNS Services](../protocols/mdns-services.md), "Platform Limitation"). That is fixed, and the fallback also withdraws its services on exit (the advertisement is removed when the handle is dropped; see "Withdraw on exit" in [mDNS Services](../protocols/mdns-services.md)). Hardware record (live test, Beosound Level, 2026-12-01): `beo-stream pipe` with `avahi-publish-service` hidden from `PATH` logged `mDNS: using mdns-sd library`, the speaker connected inbound, 10 s of mono silence streamed, and the run ended with `Stream ended at end of input; session closed` and exit code 0. That run was on the build before the withdrawal fix, so its advertisement stayed in the speaker's cache afterwards. Not tested: SIGINT and SIGTERM on the mdns-sd path (the earlier signal runs used `avahi-publish-service`). On Linux, install the avahi tools to use the tested path.

```sh
# Debian/Ubuntu
sudo apt install avahi-utils

# Fedora/RHEL
sudo dnf install avahi-tools
```

Only Linux with avahi has been tested with a speaker. On macOS and Windows `beo-stream` would use the mdns-sd fallback; no run on either platform is documented, so whether it works there is an open question.

At start-up (Step 2) `beo-stream` first terminates this user's leftover `avahi-publish-service` processes from earlier runs that ended without cleanup. The sweep is scoped: same user only, and only the publishers whose instance names are exactly those the library uses (a `_beocore._tcp` instance starting with `9999.0000001.`, or the `_bangolufsen._tcp` instance `beo-stream-<digits>`). Publishers started by beo-mozart 0.2.1 or later carry the environment variable `BEO_MOZART_AVAHI_OWNER` with the process id of the program that started them; such a publisher is terminated only when its parent is no longer that program, so the publishers of a running program that uses the library (another `beo-stream`, or an application built on the library) are never touched. Publishers without the variable (from `beo-stream` before 0.2.1) are terminated unless their parent is a running `beo-stream`. It logs how many processes it terminated. After spawning the two publishers `beo-stream` waits 300 ms and checks that both are still alive; if one died right away (for example because `avahi-daemon` is not running) the failure is logged and advertising falls back to the in-process mdns-sd library instead of silently advertising nothing. On exit the publishers receive SIGTERM so they withdraw their entries, and are killed and reaped if they do not stop within 500 ms. On Linux the publishers run in their own process group, so a Ctrl+C in the terminal reaches only `beo-stream`, which withdraws them after the XMPP Disconnect; and they get SIGTERM from the kernel when `beo-stream` ends without cleanup (`PR_SET_PDEATHSIG`).

## How It Works: The 8-Step Protocol

Each streaming session goes through these steps (shown in the stderr output):

| Step | Description |
|------|-------------|
| Step 1/8 | Resolve speaker JID via REST API — early fail if speaker is unreachable |
| Step 2/8 | Advertise mDNS services (`_beocore._tcp` + `_bangolufsen._tcp`) via avahi or mdns-sd |
| Step 3/8 | Observe the PTP grandmaster — listens up to 5 s for a Sync on 224.0.0.107:3319 and adopts its epoch (a fixed epoch if none is heard) |
| Step 4/8 | Start PTP master — sends Announce + Sync/Follow\_Up to win BMCA |
| Step 5/8 | Start SPTP responder — must be running before XMPP negotiation |
| Step 6/8 | XMPP session negotiation — completes the bidirectional handshake |
| Step 7/8 | Start TCP heartbeat (port 1234, every 5 s) |
| Step 8/8 | Start RTP audio sender — silence preroll, then audio |

The code advertises mDNS before it observes PTP. That order is not required to make a
speaker send PTP: in a live test on 2026-12-01 a Beosound Level alone on the LAN in
network standby already sent PTP, both before and after the mDNS advertisement (see
[Session Flow](../protocols/session-flow.md), "SPTP Responder"). The Emerge alone, other
models and other firmware are untested.

Setup contains fixed waits: 1 s after the mDNS advertisement (Step 2), 2 s
after the PTP master starts (Step 4) and 5 s for the speaker to discover the
advertisement and connect (Step 6), plus up to 5 s of grandmaster observation
in Step 3. In four runs against an Emerge (2026-11-30, firmware 6.5.0.26) the first RTP packet
went out 8.1, 8.4, 9.5 and 13.0 s after the mDNS step. The audio follows the silence preroll
(2 s by default).

## Subcommands

### tone

Generate and stream a pure sine wave to the speaker.

```sh
# Stream 440 Hz (concert A4) to a speaker by IP
beo-stream tone --ip 192.168.1.10

# Custom frequency
beo-stream tone --ip 192.168.1.10 --freq 880.0

# Resolve speaker by friendly name (exact, case-insensitive)
beo-stream tone --name Kitchen
```

A silence preroll is sent before the tone begins so the speaker has time to lock the PTP clock.

### play

Stream a WAV file to the speaker.

**WAV requirements:** 48 kHz / 16-bit / mono or stereo PCM. Convert with ffmpeg if needed:

```sh
# Convert any audio file to the required format
ffmpeg -i song.mp3 -ar 48000 -ac 1 -c:a pcm_s16le song_48k.wav

# Then stream
beo-stream play song_48k.wav --ip 192.168.1.10

# Stereo (also supported)
ffmpeg -i song.mp3 -ar 48000 -ac 2 -c:a pcm_s16le song_stereo.wav
beo-stream play song_stereo.wav --ip 192.168.1.10
```

### pipe

Read raw PCM from stdin and stream to the speaker. Reads exactly 960 bytes (480 × i16 little-endian) per 10 ms frame.

```sh
# Stream any audio via ffmpeg
ffmpeg -i song.mp3 -f s16le -ar 48000 -ac 1 - | beo-stream pipe --ip 192.168.1.10

# Stream from a microphone (Linux ALSA)
arecord -f S16_LE -r 48000 -c 1 | beo-stream pipe --ip 192.168.1.10
```

## Silence Preroll (`--preroll-ms`)

Before the real audio, beo-stream sends a short burst of LC3plus silence, so the
onset glitch at session start lands on inaudible silence instead of the first ~1.5 s
of audio. The cause of the glitch is not established; candidates are the clocks locking
(PTP/SPTP) and the speaker's WiFi link waking from power save.

```sh
# Default: 2000 ms of silence preroll (on)
beo-stream tone --ip 192.168.1.10

# Tune or disable
beo-stream tone --ip 192.168.1.10 --preroll-ms 1000
beo-stream tone --ip 192.168.1.10 --preroll-ms 0     # off (previous behaviour)
```

**Default `2000` ms (on).** The preroll is a measure of this tool, not a copy of the
reference leader: the first 3,460 RTP payloads of `captures/session-lifecycle.pcap`
are all different, so the capture shows the leader sending audio frames, not repeated
silence frames, from its first packet (see [SPTP Clock](../protocols/sptp-clock.md),
"Convergence Behavior").

**Verified on hardware (2026-11-30, Beosound Level, A/B runs with and without preroll; onset judged by a microphone envelope detector and by ear).**
With the target speaker just out of an idle gap, the first stream otherwise
stutters for ~1–1.5 s at the start (about six ~30 ms micro-dropouts). In a 2×2 test
(two idle-gap trials with and two without the preroll, 3 s preroll), the trials
with the preroll started cleanly and both trials without it stuttered, as judged by a
microphone envelope detector and by ear. The default of 2 s was then checked once
after an idle gap and was clean. The sample is small.

This addresses the **onset** stutter. The preroll was not tested against the occasional
single mid-stream dropout on a weak WiFi link; the playout lead below is the optional
knob for that, and it is unverified.

## Playout Lead (`--lead-ms`) — unverified tunable

An optional knob for streams that stutter over a weak or jittery WiFi link.

```sh
beo-stream tone --ip 192.168.1.10 --lead-ms 100
BEO_LEAD_MS=100 beo-stream play song_48k.wav --ip 192.168.1.10
beo-stream tone --ip 192.168.1.10 --lead-ms -50
```

**What it does.** Every packet is stamped to play `N` ms after the moment it is sent. The RTP
timestamp and the BEDE playout value are both derived from one counter; the counter starts `N` ms
ahead of the live clock, so the two shift together and stay `N` ms ahead. A speaker that honours the
stamps then has `N` ms of extra slack for late or bursty arrival, at the price of `N` ms of added
latency. The stamp is the send time plus `N` ms: the counter starts at the clock plus `N` and
advances 10 ms per packet (code-derived). With `0` the stamp is about the send time, which is what
the native leader does (about 4 ms behind its own clock, no send-ahead; see
[Render Delay Compensation](../protocols/rtp-bede.md#render-delay-compensation)).

A negative `N` stamps every packet `|N|` ms before it is sent; the counter starts `|N|` ms behind
the live clock and saturates at 0 (code-derived). It is meant for a multiroom sync group in which
the B&O speaker plays later than the other players. The speaker plays at stamp + L, so the packet
has L - `|N|` instead of L to arrive. L is not on the wire and was not measured; in the reference
capture packets reached the capture up to about 251 ms after their stamp. A negative lead larger in
magnitude than L makes packets arrive after their play time. The expected result is dropouts or
silence; this is **untested**.

**Defaults and limits.** `0` (off) is the default and is identical to the behaviour without the
flag. The accepted range is -1000 to 1000 ms. Both bounds are sanity limits, not measured ones.
Negative values work as `--lead-ms -250`, `--lead-ms=-250` or `BEO_LEAD_MS=-250`. The `--lead-ms`
flag wins over the `BEO_LEAD_MS` environment variable. An invalid or out-of-range value is an
error, never silently ignored.

**Why it exists.**

- The native leader in `captures/session-lifecycle.pcap` stamps each packet with a BEDE playout value
  close to its own SPTP clock at the moment the packet appears in the capture (median about 6 ms
  behind the clock, no send-ahead), so the default of 0 matches native behaviour. With network delay
  removed (minimum-delay envelope) the stamp is 4.1 to 4.6 ms behind the leader's SPTP readings,
  constant over the session. Method: see "How the lead figures are measured" below.
- In that same capture, packets were seen at the capture point well after their BEDE stamp (99th
  percentile about 108 ms, maximum about 255 ms, same method). The project's tester reported the
  original session as smooth when listening; that was not measured, and the capture holds no audio
  quality record. If that report is right, the receiving speaker tolerates late arrival.
- Hardware record (Beosound Level and Beosound Emerge, 2026-11-30, firmware not recorded for these
  runs): ping tests with RTP-sized packets (344-byte payload, 50 packets/s, 400 packets) from the test
  host showed a heavy delay tail on the Level's WiFi path (RTT p99 106 ms, max 168 ms) against
  p99 10.5 ms for the Emerge, and the speaker's own `GET /api/v1/network` reported RSSI -61 dBm
  for the Level against about -28 dBm for the Emerge.

The working hypothesis is that Level's playout buffer is smaller than its link's delay tail. A lead
would then add the missing slack. **This hypothesis is unconfirmed.**

### How the lead figures are measured

The capture figures above can be reproduced from `captures/session-lifecycle.pcap` with the
documented field layouts (see [SPTP Clock](../protocols/sptp-clock.md) and
[RTP and BEDE](../protocols/rtp-bede.md)):

1. Take every SPTP Sync and Follow_Up message (UDP port 3195, message types 0x00 and 0x08) and read
   the 64-bit timestamp at payload offset 36 as `(seconds << 32) | nanoseconds`. Pair each value
   with the capture time of its frame. These are the leader's clock readings.
2. Take every RTP packet to UDP port 30000 and read the BEDE ID=1 value (8 bytes, big-endian,
   starting at payload offset 19) as the packet's stamp in nanoseconds.
3. For each RTP packet, interpolate the leader's clock linearly between the two readings that
   surround the packet's capture time, and subtract the stamp. A positive result means the packet
   was seen in the capture after its stamp.

Run on 6,949 of the 7,042 RTP packets (the rest fall outside the span of the clock readings), on
2026-12-02: median +6.2 ms (the stamp lies about 6 ms behind the clock), 99th percentile
+107.8 ms, maximum +254.6 ms, minimum -21.7 ms. Using only Sync or only Follow_Up readings moves the
median to +6.5 or +5.9 ms and the maximum to +254.9 or +254.4 ms. The figures are relative to
the leader's own clock readings as seen at the capture point; where that capture point sat is not
recorded.

A second method removes the network delay. `python3 -I tools/bede_lead.py captures/session-lifecycle.pcap`
takes, per 5 s window, the least-delayed RTP packet (largest stamp minus capture time) and the
least-delayed Sync or Follow_Up reading (largest clock value minus capture time) and subtracts them;
this cancels the network delay if RTP and SPTP share the same minimum path delay. It prints
-4.56 ms against Sync and -4.14 ms against Follow_Up in the script's sign (stamp minus clock), that
is +4.56 and +4.14 ms in this page's sign (clock minus stamp) as medians over the windows; 13 of
15 windows lie within 4.47 to 4.63 ms against Sync, with no trend. The interpolation median above (+6.2 ms, clock minus stamp) is larger
because it includes each packet's network delay.

**What has been checked**

- On the wire (packet capture against an Emerge, 2026-11-30, a build carrying the lead feature
  before it was merged; no later wire measurement is recorded, the flag parsing of the merged code
  has unit tests): with `--lead-ms 250` the BEDE playout value moved from −1.4 ms (lead 0) to
  +248.5 ms relative to the sender's own clock, the RTP-timestamp-to-BEDE relation was unchanged,
  the session established, and the speaker reported `playback: started` for the whole run.
- On the wire with lead 0 (packet capture of `beo-stream` to a Beosound Level 6476, firmware
  6.5.0.26, 2026-12-04, 3,560 packets, not published): the stamp is 0.75 ms behind the sender's own
  SPTP replies (envelope method, clock minus stamp +0.75 ms), median 1.3 ms behind, with no drift.
  This was a wire measurement only; it says nothing about the audible effect.

**What has NOT been checked (open questions)**

- That a lead reduces audible stutter. There is no acoustic measurement. The speaker exposes no
  remote underrun or dropout signal that could stand in for one (WebSocket port 9339, REST, and the
  XMPP `maxFeedbackInterval` field were all tested on an Emerge and showed nothing), so the effect has
  to be judged by ear.
- The largest and the most negative lead a speaker accepts. The -1000 and 1000 ms caps are sanity
  limits, not measured ones. Development notes say that an SPTP clock epoch far from the speaker's
  gives no audible output, and no dated test of that is retained (see Open Questions in
  [Session Flow](../protocols/session-flow.md)); whether a large *lead* does the same is untested.
- **A negative lead.** No negative lead has been sent to a speaker. Whether it moves audible
  playout earlier by `|N|`, and from which magnitude dropouts start (expected once `|N|` exceeds
  L), is untested, and so is group alignment with squeezelite or other players.
- Behaviour with other speakers in a multiroom group. A lead adds latency, and group alignment with
  it has not been tested.
- Behaviour on a Beosound Level as the receiver. The lead was exercised only against an Emerge
  (2026-11-30). Level sessions established on 2026-12-01 without a lead; no run with a lead
  against a Level is recorded.

If you try it, start small (for example 50–200 ms) and tune by ear. For a negative lead, start
close to 0 and listen for dropouts.

## Options Reference

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--ip` | string | — | Speaker IP address |
| `--name` | string | — | Speaker friendly name, hostname or JID for mDNS resolution. Exact, case-insensitive match only; ambiguity is an error (use `--ip`) |
| `--freq` | Hz (float) | `440.0` | Sine wave frequency (tone subcommand only) |
| `--preroll-ms` | ms | `2000` | Silence preroll before audio; removes the session-start onset stutter. `0` = off |
| `--lead-ms` | ms (-1000 to 1000) | `0` | Optional playout lead; **unverified tunable**, see above; negative values stamp earlier (untested). Also `BEO_LEAD_MS`; the flag wins |
| `<file>` | path | — | WAV file to stream (play subcommand only, positional) |

Either `--ip` or `--name` is required for all subcommands.

Matching is exact and case-insensitive: the value must equal the speaker's friendly name (the name set in the B&O app), its mDNS hostname (with or without `.local`) or its JID. A partial name never matches. If several speakers match, the command fails and lists them; use `--ip` to pick one. This host's own `beo-stream` advertisement is never a candidate. An empty name is an error.

## Platform Notes

- **Linux (tested):** `avahi-utils` (`avahi-publish-service`) is used when present and avahi-daemon is reachable, and is the tested path; without it `beo-stream` falls back to the in-process mdns-sd responder (see Runtime Dependency above)
- **macOS:** untested (open question). The code would use the in-process mdns-sd responder
- **Windows:** untested (open question). The code would use the in-process mdns-sd responder

## Example Session Output

```
Step 1/8: Resolving speaker JID via REST...
Step 1/8: Speaker JID = 6476.0000001.12345678@products.bang-olufsen.com
Step 2/8: Advertising mDNS services...
Step 2/8: mDNS services advertised (JID = 9999.0000001.82228918@products.bang-olufsen.com)
Step 3/8: Observing PTP grandmaster epoch (timeout 5 s)...
Step 3/8: Adopted grandmaster epoch (16952464607879 ns) from 192.168.1.10:3319 (clock id 00:00:00:ff:fe:00:00:01); taking over as master
Step 3/8: Clock initialised (epoch_ns = 16952464607879)
Step 4/8: Starting PTP master...
Step 4/8: PTP master running
Step 5/8: Starting SPTP responder...
Step 5/8: SPTP responder running
Step 6/8: XMPP session negotiation...
Step 6/8: XMPP established — receiver=192.168.1.10:30000 codec=lc3plus render_delay=0ms
Step 7/8: Starting TCP heartbeat (port 1234)...
Step 7/8: Heartbeat spawned
Step 8/8: Starting RTP audio sender...
Step 8/8: silence preroll = 2000 ms (200 frames) before audio
Streaming: 00:00:10  1000 pkts  0 errors  ^C to stop
```

The step lines and the progress line match the strings in `beo_stream.rs`. The progress line is shown as it appears with stderr redirected to a file, every 10 s (see below). Library log lines (`INFO ...`) that appear between the step lines are left out. Hostnames, JIDs, addresses and the clock id are placeholders, and the numeric values are examples, not reference values.

### Progress line

The last line is the progress line, in the form `Streaming: HH:MM:SS  <pkts> pkts  <errors> errors  ^C to stop`. Both numbers are measured inside the RTP sender:

- **pkts** is the number of RTP packets sent, including the silence preroll.
- **errors** is the number of failed RTP sends. A failed send is counted, logged and skipped, and streaming continues. The run stops with an error only after 300 consecutive failures (`MAX_CONSECUTIVE_SEND_ERRORS`, about 3 s at 100 packets/s), which means the network path is gone.

On a terminal the line is redrawn in place every second, and log messages are printed on their own line above it. With stderr redirected to a file or pipe, no carriage-return line is written. Instead a plain status line in the same format is printed every 10 s.

### Pipe input and stereo WAV files

`beo-stream pipe` never blocks the RTP sender. If stdin has no frame ready when a packet is due, a silence frame is sent in its place and the underrun is logged (first occurrence, then every 100th). The 10 ms timeline keeps running, so a slow producer shows up as short gaps, not as a stalled stream.

A stereo WAV file whose sample count is not a whole number of stereo frames (truncated or corrupt) is rejected before the session starts, with an `ffmpeg` re-encode hint.

## Stopping a stream

| How the stream ends | Output | Exit code |
|---------------------|--------|-----------|
| Ctrl+C (SIGINT) | `Interrupted by SIGINT: closing session (send the signal again to force quit)`, then `Session closed after interrupt` | 130 |
| `kill` (SIGTERM) | `Interrupted by SIGTERM: ...`, then `Session closed after interrupt` | 143 |
| SIGHUP (terminal closed) | `Interrupted by SIGHUP: ...`, then `Session closed after interrupt` | 129 |
| End of input (end of the WAV file, end of the pipe) | `Stream ended at end of input; session closed` | 0 |
| The speaker sends a Disconnect (for example `POST /api/v1/beolink/leave` on the speaker) | `Speaker ended the session` | 0 |
| An error (speaker unreachable, XMPP failure, 300 consecutive send failures) | `Error: ...` | 1 |

On a signal, `beo-stream` stops sending RTP, ends the XMPP session with a Disconnect (waiting at most 3 s), withdraws the mDNS advertisement and reaps the avahi publishers, then exits. The same cleanup runs at end of input and when the speaker leaves. If the signal arrives while the session is still being set up, the setup step is abandoned and the same exit code is used.

A second signal during the cleanup forces an immediate exit with the same code and prints `Forced exit`. A forced exit or `kill -KILL` runs no cleanup. On the avahi path on Linux it still leaves no `avahi-publish-service` process: the kernel sends the publishers SIGTERM when `beo-stream` ends (`PR_SET_PDEATHSIG`), and they withdraw their entries. A local test on 2026-12-04 (a development host with avahi-daemon 0.8, no speaker involved) checked this with a small program that calls the same library function as `beo-stream` (`advertise_services_with` with `MdnsBackend::Auto`), not with `beo-stream` itself: after `kill -TERM` (exit code 143) and after `kill -KILL` (exit code 137) no publisher of the program was left and `avahi-browse` no longer listed its `_bangolufsen._tcp` instance. The sweep at the start of the next run still terminates publishers left by versions before 0.2.1. On the mdns-sd fallback path no goodbye is sent, and the `_beocore._tcp` instance can stay in the speakers' mDNS cache for up to its 4500 s TTL (75 minutes). Entries of earlier runs were still cached in each of the three Level runs that failed this way on 2026-12-01 (a correlation; the mechanism is not established), so a stale entry can stop later sessions; see [Stale per-run mDNS entries](../protocols/session-flow.md) in the session-flow page and "Withdraw on exit" in [mDNS Service Advertising](../protocols/mdns-services.md). Rebooting the speaker cleared such entries.

**What has been observed on hardware (Emerge, 2026-11-30, firmware 6.5.0.26):** SIGINT and SIGTERM sent mid-stream gave exit codes 130 and 143, the `Disconnect sent` log line, and no `avahi-publish-service` process afterwards. A WAV played to the end exited 0 with `Stream ended at end of input; session closed`. `POST /api/v1/beolink/leave` on the speaker (answered 202) made `beo-stream` log `Disconnect received from speaker`, print `Speaker ended the session` and exit 0. The exit code 129 for SIGHUP, the forced exit on a second signal and `kill -KILL` of `beo-stream` follow from the code and were not run in these tests. The sweep's selection rules are covered by unit tests of `beo-mozart`; the case of a live owner (a second program's start-up sweep leaving the publishers of a running program alone) and the end of the publishers after `kill -TERM` and `kill -KILL` of their owner were checked by the local test of 2026-12-04 described above, with the library and without a speaker.

## Open Questions

- **Where was the capture taken, and how late did the packets arrive at the receiver?** The method
  under "How the lead figures are measured" gives the time between a packet's stamp and the moment
  the packet appears in the capture. The capture point (leader host, listener host or a third
  host) is not recorded, so the figures do not say how late packets were at the speaker.
  The envelope method reproduces about 4.6 ms (stamp behind the clock) from the public capture, so
  the earlier private figure (about 4.7 ms) and the public interpolation figure (about 6 ms)
  measure different things: without and with network delay.
- **Was the native session smooth?** The project's tester reported it as smooth when listening.
  The capture holds no audio quality record and no acoustic measurement was made.
- **Does an Emerge alone on the LAN send PTP without a peer?** The live test of 2026-12-01 covered
  the Level only; the code advertises mDNS first and the Emerge was not tested without it.
- The questions listed under "What has NOT been checked" in the Playout Lead section above.
