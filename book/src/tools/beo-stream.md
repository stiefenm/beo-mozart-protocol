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

At start-up (Step 2) `beo-stream` first terminates this user's leftover `avahi-publish-service` processes from earlier runs that ended without cleanup. The sweep is scoped: same user only, and only the publishers whose instance names are exactly those the library uses (a `_beocore._tcp` instance starting with `9999.0000001.`, or the `_bangolufsen._tcp` instance `beo-stream-<digits>`), plus the two shapes that only a test-only `BEO_DEBUG_MDNS_VARIANT` run publishes (`beo-stream-<digits>` as a `_beocore._tcp` instance and `beo-stream-mdns` as a `_bangolufsen._tcp` instance). Publishers started by beo-mozart 0.2.1 or later carry the environment variable `BEO_MOZART_AVAHI_OWNER` with the process id of the program that started them; such a publisher is terminated only when its parent is no longer that program, so the publishers of a running program that uses the library (another `beo-stream`, or an application built on the library) are never touched. Publishers without the variable (from `beo-stream` before 0.2.1) are terminated unless their parent is a running `beo-stream`. It logs how many processes it terminated. After spawning the two publishers `beo-stream` waits 300 ms and checks that both are still alive; if one died right away (for example because `avahi-daemon` is not running) the failure is logged and advertising falls back to the in-process mdns-sd library instead of silently advertising nothing. On exit the publishers receive SIGTERM so they withdraw their entries, and are killed and reaped if they do not stop within 500 ms. On Linux the publishers run in their own process group, so a Ctrl+C in the terminal reaches only `beo-stream`, which withdraws them after the XMPP Disconnect; and they get SIGTERM from the kernel when `beo-stream` ends without cleanup (`PR_SET_PDEATHSIG`).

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

Setup contains two waits that end on an event: up to 5 s of grandmaster
observation in Step 3, and in Step 6 the wait before the outbound XMPP
connection, which ends when the speaker's handshake on its inbound connection
is done (at most 5 s). In 0.2.1 and earlier setup also slept 1 s after the mDNS
advertisement (Step 2) and 2 s after the PTP master started (Step 4), and the
Step 6 wait was a fixed 5 s; with those waits the first RTP packet went out
8.1, 8.4, 9.5 and 13.0 s after the mDNS step in four runs against an Emerge
(2026-11-30, firmware 6.5.0.26). The live runs behind the change are in
[Session Flow, section 18](../protocols/session-flow.md#shorter-start-2026-12-14-and-2026-12-15);
`beo-stream` itself ran once per speaker with the three changes together
(2026-12-15, see [Session-Start Timing](#session-start-timing---timing)). The
audio follows the silence preroll (3 s by default).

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
# Default: 3000 ms of silence preroll (on)
beo-stream tone --ip 192.168.1.10

# Tune or disable
beo-stream tone --ip 192.168.1.10 --preroll-ms 2000  # the documented minimum, see below
beo-stream tone --ip 192.168.1.10 --preroll-ms 0     # off (previous behaviour)
```

**Default `3000` ms (on)**, the same value as the library's `SessionConfig::preroll_secs`
(3.0 s). Up to version 0.2.1 the default of `beo-stream` was `2000`; pass `--preroll-ms 2000`
to keep it. The preroll is a measure of this tool, not a copy of the
reference leader: the first 3,460 RTP payloads of `captures/session-lifecycle.pcap`
are all different, so the capture shows the leader sending audio frames, not repeated
silence frames, from its first packet (see [SPTP Clock](../protocols/sptp-clock.md),
"Convergence Behavior").

**Documented minimum: `2000` ms (live test, 2026-12-15).** On one Beosound Emerge 2738 and
one Beosound Level 6476 (firmware 6.5.0.26, each on and idle before a run, a 4000 Hz tone
recorded with a microphone) the smallest preroll at which every run started cleanly was
2000 ms on the Emerge and 1500 ms on the Level, 8 clean runs of 8 each; at 1000 ms each
speaker had 1 unclean run of 3, and the Emerge had 1 of 8 at 1500 ms. The default is the
next value above the larger of the two in the list of values that was used. Three things
limit this. The runs went through the library's `Session` (the `session` example), which
runs the same session steps; `beo-stream` itself was not stepped down. A run counted as clean when
the recorded level had no drop from 5 s to 15 s after the tone became audible, the RTP that
was sent had no gap and the run completed; a level drop in the first 5 s of the tone does
not count under this rule, and the rule was chosen as the one that counts after the runs
had been made. And it is one unit per model, one firmware, one room. The runs, the rule in
full and the limits are in [SPTP Clock](../protocols/sptp-clock.md#convergence-behavior).

**Verified on hardware (2026-11-30, Beosound Level, A/B runs with and without preroll; onset judged by a microphone envelope detector and by ear).**
With the target speaker just out of an idle gap, the first stream otherwise
stutters for ~1–1.5 s at the start (about six ~30 ms micro-dropouts). In a 2×2 test
(two idle-gap trials with and two without the preroll, 3 s preroll), the trials
with the preroll started cleanly and both trials without it stuttered, as judged by a
microphone envelope detector and by ear. A 2 s preroll, the default then, was checked once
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
silence; that case is **untested**.

Leads of -250 and -500 ms were measured on one Beosound Level 6476 (live test, 2026-12-15, firmware
6.5.0.26), through the library's `Session` (the `session` example), not through `beo-stream`; both
use the same sender code. In a prepared session started 30 s after it was set up, with a 500 ms
preroll and a 4000 Hz tone recorded by a microphone (3 runs per value, 1 control run with lead 0),
-250 moved the audible start 261.5 ms earlier and -500 moved it 505.1 ms earlier (medians against
the control), and the recorded tone had no level drop in any of the six runs apart from the test
tone's own marker gaps. The time from the send of a frame to its sound at the microphone was
954.5 ms at lead 0, 698.3 ms at -250 and 445.0 ms at -500. On a Beosound Emerge 2738 one run at
-250 started about 268 ms earlier than two control runs, but its recording was too weak to judge
whether the start was clean. Not measured: a lead beyond -500, a negative lead on a start right
after the session is set up, and any group alignment with other players.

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
- **A negative lead beyond what was measured.** -250 and -500 ms moved the audible start earlier
  by their magnitude on one Level (2026-12-15, see above). From which magnitude dropouts start
  (expected once `|N|` exceeds L) is untested, and so are a clean start with a negative lead on
  an Emerge, a negative lead through `beo-stream` itself, and group alignment with squeezelite or
  other players.
- Behaviour with other speakers in a multiroom group. A lead adds latency, and group alignment with
  it has not been tested.
- A positive lead on a Beosound Level. `beo-stream` with a positive lead was exercised only
  against an Emerge (2026-11-30). The Level runs of 2026-12-15 used negative leads through the
  library's `Session`.

If you try it, start small (for example 50–200 ms) and tune by ear. For a negative lead, start
close to 0 and listen for dropouts.

## Session-Start Timing (`--timing`)

`--timing` prints, at the end of every run, where the time of the session start went. `--timing-json <PATH>` writes the same data as one machine-readable record per run (add `--timing` to get the table as well). Without either flag no timeline is created, no extra request is sent and the run is unchanged. Both flags work with every subcommand and can be given before or after it.

```sh
beo-stream --timing tone --ip 192.168.1.10
beo-stream --timing --timing-json runs/run-01.json tone --ip 192.168.1.10
```

**Milestones and steps.** The table has a "Milestones" block, one row per milestone reached with its offset from the start of the session and the time since the previous milestone, and a "Steps" block with the duration between two milestones. The start is the moment `beo-stream` has the speaker's IP address and begins Step 1; resolving `--name` is not included. The milestones come from the library (`beo_mozart::timing`, see [Using the beo-mozart library](../library.md)): the library's XMPP, PTP and SPTP code sets `xmpp_listener_ready`, `speaker_inbound_connected`, `speaker_handshake_done` (the library has answered the speaker's own negotiation-request on an inbound connection addressed to our JID), `xmpp_outbound_delay_done`, `connect_request_sent`, `session_request_received`, `first_target_delay_req` (the first PTP Delay_Req from the target speaker reached our PTP master) and `first_sptp_delay_req`. `beo-stream` itself sets `speaker_jid_resolved`, `mdns_advertised`, `mdns_settle_done`, `grandmaster_observed`, `bmca_sleep_done`, `sptp_responder_started`, `first_rtp_packet` (the sender asks for its first frame), `preroll_end` (the first frame that comes from the audio source instead of the silence preroll) and `rest_playback_started`. The steps overlap: the speaker connects to the XMPP listener while the outbound wait is running, so the step durations do not add up to the total.

**Waits in this tool's start path** (code-derived from `beo_stream.rs` and the library's XMPP and PTP modules; these are the constants, not measurements). Each is its own row in the table. A wait of a fixed length is printed as `(fixed N s)`, a wait that ends on an event as `(timeout N s)` with its cap, and a wait that does not run has no suffix:

| Row | Wait | Printed as |
|-----|------|------------|
| mDNS settle sleep | none; `beo-stream` 0.2.1 and earlier slept 1 s here after the advertisement (Step 2) | `mDNS settle sleep` |
| grandmaster observation | up to 5 s; ends earlier when a grandmaster's Sync arrives (Step 3) | `grandmaster observation (timeout 5.00 s)` |
| BMCA wait | none; a fixed 2 s after the PTP master started (Step 4) in 0.2.1 and earlier | `BMCA wait` |
| XMPP outbound wait | ends when the speaker's handshake on an inbound connection is done (`speaker_handshake_done`), at most 5 s; a fixed 5 s in 0.2.1 and earlier (Step 6) | `XMPP outbound wait (timeout 5.00 s)` |
| preroll | the configured `--preroll-ms` (default 3000) of silence before audio | `preroll (fixed 3.00 s)` |

A run in which the outbound wait reached its cap shows a duration of about 5 s in that row and no `speaker_handshake_done` milestone before `xmpp_outbound_delay_done`. Two rows describe the events the waits were tested against: `speaker handshake (inbound connection to its negotiation-request answered)`, from `speaker_inbound_connected` to `speaker_handshake_done`, and `target speaker follows our clock (first Delay_Req)`, from `grandmaster_observed` to `first_target_delay_req`. Nothing waits for the second by default; in the live runs of 2026-12-15 (through the library's `Session`) it came 1.0 to 3.1 s (Emerge) and 4.0 to 16.0 s (Level) after the grandmaster observation in the 32 runs with the defaults.

**Why the settle sleep and the 2 s wait are gone.** The library's `Session` never had the settle sleep. On 2026-12-15 one `beo-stream` run per speaker without it (Beosound Emerge 2738 and Beosound Level 6476, firmware 6.5.0.26, with the 2 s wait still in place) reached the session-request 2.67 s and 4.05 s after the start and completed with no gap in the RTP sent. The outbound wait and the wait after the PTP master were compared in A/B runs through the library's `Session`, which uses the same code as `beo-stream` for both ([Session Flow, section 18](../protocols/session-flow.md#shorter-start-2026-12-14-and-2026-12-15)). With its current defaults (all three changes together) `beo-stream` ran once per speaker later the same day (`pipe`, 15 s of silence, speaker volume 3, each speaker woken from network standby about 30 s before): both runs reached the session-request and ran to the end of the input, the first RTP packet went out 1.11 s (Emerge) and 1.25 s (Level) after the start, with the REST lookup of the JID (0.03 s) included, and the largest gap in the RTP sent was 11.5 ms. Through the `Session` example, which has no REST lookup, the first RTP packet went out 0.95 to 1.37 s after the start in 16 runs. One run per speaker says nothing about how often such a start fails, and nobody listened to these two runs.

**Test-only switches.** Two environment variables change the start for test runs. Neither has a command-line flag, and an empty or unknown value is an error that lists the accepted values.

- `BEO_DEBUG_WAIT_VARIANT=<key>=<value>[,<key>=<value>...]` selects the waits of one run. Keys: `outbound` with `event` (the default), `immediate` (no wait; in 8 of 8 live runs on 2026-12-14 the speaker then sent no session-request) or `fixed` (sleep 5 s, the behaviour of 0.2.1); `bmca` with `zero` (the default, no wait), `event` (until the target speaker's first PTP Delay_Req, at most 2 s) or `fixed` (sleep 2 s, the old behaviour); and, in `beo-stream` only, `settle` with `none` (the default) or `fixed` (the 1 s sleep). A key that is left out keeps its default, and a repeated key is an error. `BEO_DEBUG_WAIT_VARIANT=outbound=fixed,bmca=fixed,settle=fixed` is the start as it was before. When the variable is set, `beo-stream` prints `wait variant (test-only): <name>` on stderr before any network step. The table header (`waits ...`) and the record field `wait_variant` carry the effective name in the form `outbound=<v>,bmca=<v>,settle=<v>` in every run, also when the variable is unset.
- `BEO_DEBUG_MDNS_VARIANT=<name>` advertises one of six mDNS variants instead of the normal advertisement (`control`, `beocore-instance-name`, `beocore-no-jid`, `beocore-jid-mismatch`, `bangolufsen-instance-mdns`, `bangolufsen-jid`), always through the avahi backend with no fallback. It exists for the test of which advertised fields a speaker reads ([mDNS services](../protocols/mdns-services.md#which-advertised-fields-a-speaker-reads)). `beo-stream` prints `mDNS variant (test-only): <name>` on stderr, and the record carries the name as `mdns_variant`.

**What the numbers describe.** They describe the start path of `beo-stream`, not the one of `Session` or of any other program. Both default to a 3000 ms preroll (`--preroll-ms`, `SessionConfig::preroll_secs` 3.0 s; a test in `beo_stream.rs` compares the two defaults) and both run the same outbound wait and no wait after the PTP master; `beo-stream` also does the REST JID lookup and polls the REST playback state. The record names the preroll and the waits it was taken with, so records of different configurations are not mixed up by accident.

**`rest_playback_started` is not sound.** With timing on, `beo-stream` polls `GET /api/v1/playback/state` on the speaker every 100 ms (1 s request timeout, body read up to 64 KiB) from the moment the XMPP session is established and sets `rest_playback_started` at the first poll whose `state.value` is `started`. That is the speaker's REST playback state. It is not the instant a listener hears sound, and how far the two are apart is not established by this tool. The audible offset is measured with a microphone: `tools/mic_onset.py` finds the onset in a recording and `tools/mic_onset.py click-repeat` measures the repeatability of the click synchronisation (see the header of the script for its limits). The record keeps the first state value the poll read (`rest_poll.first_state`) and the number of failed polls (`rest_poll.errors`); a first state of `started` means the speaker already reported `started` when the first poll ran; what that says about the speaker's state before the session is not established.

**Every way a run can end.** The table is printed and the record written when the run completes, when the speaker leaves, when a signal interrupts it and when it fails. A run that fails before the first milestone (for example the speaker's REST API is unreachable) still produces both, with no marks and every mark listed under "Not reached". A milestone that was not reached is never shown as zero. A record that cannot be written is reported as a warning on stderr and does not change the exit status.

Example output (the numbers are placeholders `x.xxx`, not measured values, and the speaker address is a placeholder; the real table has one row per milestone and step that was reached):

```
Session-start timing (beo-stream 0.x.y, tone, speaker 192.168.1.10)
  outcome: completed; preroll 3000 ms; lead 0 ms; mDNS backend avahi, variant none; waits outbound=event,bmca=zero,settle=none
  grandmaster: observed
  REST poll: first state "<state>", 0 failed polls
Milestones (offset from start, since previous):
  speaker JID resolved                                   x.xxx s  +x.xxx s
  mDNS advertised                                        x.xxx s  +x.xxx s
  ...
Steps:
  REST JID lookup                                        x.xxx s
  mDNS advertise                                         x.xxx s
  mDNS settle sleep                                      x.xxx s
  grandmaster observation (timeout 5.00 s)               x.xxx s
  BMCA wait                                              x.xxx s
  target speaker follows our clock (first Delay_Req)     x.xxx s
  XMPP outbound wait (timeout 5.00 s)                    x.xxx s
  speaker handshake (inbound connection to its negotiation-request answered)  x.xxx s
  preroll (fixed 3.00 s)                                 x.xxx s
  ...
Not reached: <names of the milestones that were not reached>
Note: "REST playback state started" is the speaker's REST playback state ...
```

**The record (`beo-stream-timing/1`).** One JSON object per run with these fields: `schema`, `tool`, `version`, `subcommand`, `speaker_ip`, `t0_unix_ms` (wall-clock start), `preroll_ms`, `lead_ms`, `wait_variant` (the effective wait variants, `outbound=<v>,bmca=<v>,settle=<v>`), `fixed_waits_ms` (`mdns_settle`, `bmca_sleep`, `xmpp_outbound_delay`, each the length in milliseconds when that wait is fixed in this run and null when it ends on an event or does not run, and `grandmaster_timeout`), `mdns_backend` (`avahi`, `mdns-sd` or null when not reached), `mdns_variant` (the test-only variant name or null), `grandmaster_observed` (true, false or null), `rest_poll` (`interval_ms`, `first_state`, `errors`), `outcome` (`completed` at end of input, `speaker_left`, `interrupted`, `error`), `error` (text or null), `marks` (`name`, `offset_ms` with three decimals, `unix_ms`), `missing` (the names of the marks not reached) and `intervals` (`name`, `from` as `start` or a mark name, `to`, `duration_ms`, `fixed_ms` or null, `timeout_ms` or null: the cap of a wait that ends on an event). An interval whose start or end mark was not reached, or whose end is earlier than its start, is left out of the record.

Aggregate several records of one configuration into a min/median/max table with the standard-library helper `tools/timing_summary.py`; runs whose outcome is not `completed` are counted and left out of the figures:

```sh
python3 -I tools/timing_summary.py --label "<speaker> <state>" runs/*.json
```

The measured baseline (Beosound Emerge 2738 and Beosound Level 6476, firmware 6.5.0.26, 2026-12-09: 5 runs per speaker from the idle-and-on state and 5 from network standby, the `Session` example as a separate comparison, and the microphone offset from REST `started` to the first sound) is in [Session Flow, section 18](../protocols/session-flow.md#18-session-start-timing). That baseline was taken with the three fixed waits and a 2000 ms preroll, so its totals do not describe the current defaults; the runs with the current waits are in the same section under [Shorter start](../protocols/session-flow.md#shorter-start-2026-12-14-and-2026-12-15).

## Options Reference

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--ip` | string | — | Speaker IP address |
| `--name` | string | — | Speaker friendly name, hostname or JID for mDNS resolution. Exact, case-insensitive match only; ambiguity is an error (use `--ip`) |
| `--freq` | Hz (float) | `440.0` | Sine wave frequency (tone subcommand only) |
| `--preroll-ms` | ms | `3000` | Silence preroll before audio; removes the session-start onset stutter. `0` = off. Documented minimum `2000`, see [Silence Preroll](#silence-preroll---preroll-ms) |
| `--lead-ms` | ms (-1000 to 1000) | `0` | Optional playout lead; **unverified tunable**, see above; negative values stamp earlier (-250 and -500 measured on one Level through the library, see above). Also `BEO_LEAD_MS`; the flag wins |
| `--timing` | flag | off | Print the per-step session-start timing table on stderr at the end of the run; see [Session-Start Timing](#session-start-timing---timing) |
| `--timing-json` | path | — | Write one `beo-stream-timing/1` record (JSON) per run to the path; does not print the table by itself |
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
Step 8/8: silence preroll = 3000 ms (300 frames) before audio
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
- **How reliably does `beo-stream` start with its current default waits?** With its current defaults
  (all three changes together) `beo-stream` ran once per speaker on 2026-12-15 (Beosound Emerge 2738
  and Beosound Level 6476, firmware 6.5.0.26) and started both times, see
  [Session-Start Timing](#session-start-timing---timing). The code of the two waits is shared with
  the library's `Session`. How often such a start fails over many runs is not measured.
- **Does a long `beo-stream` run print the clock liveness line?** The tool logs one
  `clock liveness:` line at `info` every 10 minutes (code-derived, `ptp_master::CLOCK_SUMMARY_PERIOD`
  of 600 s). `beo-stream` was never run for 10 minutes or longer against a speaker, so the line has
  not been seen live.
- **Does a start reach our audio in under 5 s cold and under 2 s prepared?** Not with the defaults, by
  estimate. The question and its figures are in
  [Session Flow, Open Questions](../protocols/session-flow.md#open-questions); both targets are
  missed there and remain open.
- The questions listed under "What has NOT been checked" in the Playout Lead section above.
