# Testing with Real Devices

This guide covers how to use the `beo-tools` CLI binaries to test B&O Mozart
platform devices: `beo-discover` for mDNS discovery and device info,
`beo-stream` for audio streaming, `beo-pcap` for pcap file analysis, and
`beo-sniff` for live traffic inspection.

## Prerequisites

- **Rust toolchain** (stable, 1.88 or newer): install via [rustup](https://rustup.rs/).
  `beo-stream` uses `slice::as_chunks`, which was stabilised in Rust 1.88.0; the library
  uses the unsigned `is_multiple_of`, stable since 1.87.0 (both versions are the `since`
  values in the Rust standard library source). Both crates declare `rust-version = "1.88"`,
  the version CI builds and tests, so an older cargo stops with a clear message. The 1.88 floor was derived from the
  APIs used, and confirmed on 2026-12-01 by building and testing with
  rustc 1.88.0 (6b00bc388 2025-06-23): `cargo +1.88 test --workspace --features
  beo-tools/codec-lc3plus` gave 278 passed, 0 failed. Older toolchains were not tried,
  and cargo's `rust-version` field rejects them
- **A B&O Mozart platform speaker** on the same network
- **Multicast between the speakers and your computer**: mDNS (224.0.0.251:5353) must
  pass. On 2026-12-01 the speakers did not answer multicast mDNS queries, never opened
  their inbound XMPP connection and the session timed out. `beo-stream` also listens
  for PTP on 224.0.0.107 for up to 5 s and starts from a fixed epoch when it hears none
  (untested on hardware). Check mDNS with `beo-discover probe` before streaming. If it
  lists no speaker, see [Multicast on WLAN](book/src/troubleshooting/multicast.md)
- **A C compiler** (`gcc` or `clang`) and the `vendor/liblc3` git submodule: the LC3plus
  codec is compiled from Google's liblc3 sources (needed by `beo-stream` only). After
  cloning, run `git submodule update --init vendor/liblc3`
- **libpcap-dev** (for `beo-pcap` only): `sudo apt-get install libpcap-dev`
- **avahi-utils** (Linux): `beo-stream` advertises itself with `avahi-publish-service`,
  and `beo-discover` uses `avahi-browse` alongside its own mDNS browse:
  `sudo apt-get install avahi-utils`
- **ffmpeg** (optional): converts audio files for `beo-stream play` and `pipe`

Build all four tools with one command:

```bash
cargo build --release -p beo-tools --features codec-lc3plus,pcap-analysis
```

Two of the tools are only built when their feature is enabled. Without the
feature, `cargo build` completes without error and leaves the binary out:

| Feature | Enables | Needs |
|---------|---------|-------|
| `codec-lc3plus` | `beo-stream` | a C compiler and the `vendor/liblc3` submodule |
| `pcap-analysis` | `beo-pcap` | libpcap-dev |

`beo-discover` and `beo-sniff` are always built. Binaries are placed in
`target/release/`.

## Quick Start (beo-discover)

`beo-discover` discovers B&O Mozart speakers on the local network via mDNS and
queries their REST endpoint for device details.

### Step-by-step

**1. Scan for all speakers on the network:**

```bash
./target/release/beo-discover scan
```

Example output (the serial-bearing parts of the hostnames and JIDs and the IP
addresses are replaced by placeholders; every other character is as printed):

```
Scanning for speakers (10s timeout)...
Found 2 speaker(s):

  Beosound-Level-12345678.local (192.168.1.10)
  JID: 6476.0000001.12345678@products.bang-olufsen.com
  Firmware: 6.5.0.26

  Beosound-Emerge-87654321.local (192.168.1.20)
  JID: 2738.0000001.87654321@products.bang-olufsen.com
  Firmware: 6.5.0.26
```

The `Scanning ...` line goes to stderr, the rest to stdout. The order of the
speakers can differ from run to run. A speaker that does not advertise a
firmware version is listed with `Firmware: unknown`.

**2. Get structured JSON output (for issue reports):**

```bash
./target/release/beo-discover scan --json
```

Example output:

```json
[
  {
    "hostname": "Beosound-Emerge-87654321.local",
    "ip": "192.168.1.20",
    "jid": "2738.0000001.87654321@products.bang-olufsen.com",
    "firmware": "6.5.0.26"
  },
  {
    "hostname": "Beosound-Level-12345678.local",
    "ip": "192.168.1.10",
    "jid": "6476.0000001.12345678@products.bang-olufsen.com",
    "firmware": "6.5.0.26"
  }
]
```

Each entry has exactly four keys:

| Key | Content |
|-----|---------|
| `hostname` | mDNS hostname of the speaker |
| `ip` | IPv4 address |
| `jid` | XMPP JID; its first field is the model number (`6476` and `2738` above) |
| `firmware` | the `fv` value from the speaker's `_bangolufsen._tcp` TXT record, or `null` when the device does not advertise one |

**3. Query a specific speaker by IP address:**

```bash
./target/release/beo-discover info --ip 192.168.1.20
```

Example output:

```
Speaker: Kitchen (192.168.1.20)
JID: 2738.0000001.87654321@products.bang-olufsen.com
```

`info` reads `GET /api/v1/beolink/self` on the speaker. That endpoint returns
only `friendlyName` and `jid`; it does not carry the firmware version or the
`audioTransport` version. With `--json`, `info` prints these keys: `hostname`,
`ip`, `jid`, `friendly_name` and `raw` (the unmodified REST response). The
speaker does not report its hostname over REST, so `hostname` in `info --json`
is derived from the IP address (`192-168-1-20.local`); take the real hostname
from `scan --json`.

**4. Query a specific speaker by name:**

```bash
./target/release/beo-discover info --name Kitchen
```

The name must equal the speaker's friendly name (the name set in the B&O app),
its mDNS hostname (with or without `.local`) or its JID. Matching is exact and
case-insensitive; a partial name such as `Kitchen Sp` or `Beosound` matches
nothing. If more than one speaker matches, the command fails and lists them;
use `--ip` to pick one. If nothing matches, the error lists the names it found.

## Streaming Test (beo-stream)

`beo-stream` sends audio to a B&O Mozart speaker via the full Beolink multiroom
session: XMPP negotiation, PTP/SPTP clock sync, and RTP/LC3plus transport. It
needs the `codec-lc3plus` build (see Prerequisites). On Linux it prefers
`avahi-publish-service` for the mDNS advertisement and falls back to the in-process
mdns-sd library when the program is missing, when avahi-daemon's socket
(`/run/avahi-daemon/socket`) does not accept a connection, or when the publishers
exit within 300 ms of their start; the avahi path is the one tested with a speaker.
The fallback advertised nothing before 2026-12-01 (its services had no addresses);
it is fixed.
Hardware record (live test, Beosound Level, 2026-12-01): `beo-stream pipe` with
`avahi-publish-service` hidden from `PATH` took the mdns-sd fallback, the speaker
connected inbound, 10 s of silence streamed, exit code 0. SIGINT and SIGTERM on
that path were not tested.

Set the speaker to a low volume before the first run.

Hardware record (live test, Beosound Level, 2026-12-01): the speaker started in
network standby (`networkStandby`), with no REST call made to it before the run.
`beo-stream pipe` streamed 10 s of silence; `GET /api/v1/state/power` read
`networkStandby` through Step 8/8 and `on` from about 12 s after the start; exit
code 0. This is a single run on one model; the Beosound Emerge is untested.

**Note:** `beo-stream` sends 3000 ms of silence (the preroll) before the audio
starts, so that the glitch at session start lands on silence. Change it with
`--preroll-ms <MS>`; `--preroll-ms 0` turns it off. The smallest values at which
no live test run was unclean were 2000 ms on one Beosound Emerge and
1500 ms on one Beosound Level (firmware 6.5.0.26, 2026-12-15; the runs, the rule
and the limits are in [docs/sptp-clock.md](docs/sptp-clock.md#convergence-behavior)).
Both `--preroll-ms` and
`--lead-ms` are accepted before or after the subcommand. See the
[beo-stream page](book/src/tools/beo-stream.md) for the options.

### Step-by-step

**1. Sine wave tone test (no audio file required):**

```bash
./target/release/beo-stream tone --ip 192.168.1.20
```

Plays a 440 Hz sine wave until you stop it (see "Stopping a stream"). Use it to
verify session establishment and the end-to-end audio path. `--name Kitchen`
works in place of `--ip` and follows the exact-match rule from the
`beo-discover` section.

**2. Play a WAV file:**

```bash
./target/release/beo-stream play test.wav --ip 192.168.1.20
```

The WAV file must be **48 kHz / 16-bit PCM, mono or stereo**. Convert any audio
file with ffmpeg:

```bash
# mono
ffmpeg -i input.wav -ar 48000 -ac 1 -c:a pcm_s16le output.wav
# stereo
ffmpeg -i input.wav -ar 48000 -ac 2 -c:a pcm_s16le output.wav
```

A file with other parameters, or a truncated or corrupt file, is refused with an
error before any session is started. At the end of the file the session is
closed and the program exits with code 0.

**3. Pipe audio from ffmpeg (any source format):**

```bash
ffmpeg -i song.mp3 -f s16le -ar 48000 -ac 1 - | ./target/release/beo-stream pipe --ip 192.168.1.20
```

This accepts any format that ffmpeg can decode: MP3, FLAC, AAC, OGG, and so on.
The `-f s16le -ar 48000 -ac 1` flags produce raw signed 16-bit little-endian
mono PCM at 48 kHz on stdout; `pipe` reads that format only. If stdin has no
data ready when a packet is due, a silence frame is sent instead and the
underrun is logged, so a slow source gives short gaps and the stream keeps
running.

### Expected Behavior

Start-up prints one line per step on stderr (the library log lines that appear
in between are left out here). Sample from an Emerge (2026-11-30, firmware
6.5.0.26), addresses, identifiers and the clock id replaced by placeholders.
The preroll line shows 2000 ms, the default of `beo-stream` then; a run with
the current default prints `3000 ms (300 frames)`:

```
beo-stream tone: freq=440 Hz -> 192.168.1.20
Step 1/8: Resolving speaker JID via REST...
Step 1/8: Speaker JID = 2738.0000001.87654321@products.bang-olufsen.com
Step 2/8: Advertising mDNS services...
Step 2/8: mDNS services advertised (JID = 9999.0000001.82228918@products.bang-olufsen.com)
Step 3/8: Observing PTP grandmaster epoch (timeout 5 s)...
Step 3/8: Adopted grandmaster epoch (16952464607879 ns) from 192.168.1.20:3319 (clock id 00:00:00:ff:fe:00:00:01); taking over as master
Step 3/8: Clock initialised (epoch_ns = 16952464607879)
Step 4/8: Starting PTP master...
Step 4/8: PTP master running
Step 5/8: Starting SPTP responder...
Step 5/8: SPTP responder running
Step 6/8: XMPP session negotiation...
Step 6/8: XMPP established — receiver=192.168.1.20:30000 codec=lc3plus render_delay=0ms
Step 7/8: Starting TCP heartbeat (port 1234)...
Step 7/8: Heartbeat spawned
Step 8/8: Starting RTP audio sender...
Step 8/8: silence preroll = 2000 ms (200 frames) before audio
Streaming: 00:00:10  1000 pkts  0 errors  ^C to stop
```

- **Setup time:** the first RTP packet went out 8.1, 8.4, 9.5 and 13.0 seconds
  after the mDNS step in four runs against an Emerge (2026-11-30, firmware 6.5.0.26). Those runs had fixed
  waits in the setup: 1 s after advertising (Step 2), 2 s after starting the PTP master
  (Step 4) and 5 s before the outbound XMPP connection (Step 6), plus up to
  5 s of grandmaster observation in Step 3. The current code has no wait in
  Steps 2 and 4, and the Step 6 wait ends when the speaker's handshake is done
  (at most 5 s). With these waits `beo-stream` sent its first RTP packet 1.11 s
  (Emerge) and 1.25 s (Level) after the start, one run per speaker
  (2026-12-15); the library's `Session` sent it 0.95 to 1.37 s
  after the start in 16 runs (2026-12-15, see
  [session-flow.md, section 18](docs/session-flow.md#shorter-start-2026-12-14-and-2026-12-15)).
  The tone becomes audible after the preroll.
- **Progress line:** `Streaming: HH:MM:SS  <pkts> pkts  <errors> errors  ^C to stop`.
  `pkts` counts the RTP packets sent, preroll included, one per 10 ms.
  `errors` counts failed RTP sends; a failed send is logged and skipped. On a
  terminal the line is redrawn every second. With stderr redirected to a file or
  pipe, a plain line is printed every 10 seconds instead (the sample above).
- The speaker's volume is controlled via its REST API or physical controls.

### Stopping a stream

- **Ctrl+C or `kill`:** SIGINT, SIGTERM and SIGHUP all close the session
  cleanly. RTP stops, the XMPP session ends with a Disconnect, the mDNS
  advertisement is withdrawn and the avahi publishers are reaped (the withdrawal
  on SIGINT and SIGTERM was checked on the avahi path only; on the mdns-sd
  fallback path it has not been run against a speaker). The exit code
  is 130 (SIGINT), 143 (SIGTERM) or 129 (SIGHUP). Output:

  ```
  Interrupted by SIGINT: closing session (send the signal again to force quit)
  Session closed after interrupt
  ```

  Exit codes 130 and 143 and the absence of leftover `avahi-publish-service`
  processes were checked mid-stream against an Emerge on 2026-11-30. SIGHUP's
  129 follows from the code and was not run on hardware.
- **Second signal:** forces an immediate exit (`Forced exit`, same exit code).
  The code path is not exercised in a hardware run. A forced exit or `kill -KILL`
  runs no cleanup. On the avahi path on Linux no `avahi-publish-service` process
  is left: the kernel sends the publishers SIGTERM when the program ends
  (`PR_SET_PDEATHSIG`). Checked locally on 2026-12-04 without a speaker, with a
  small program calling the same library function as `beo-stream`: after
  `kill -TERM` (143) and `kill -KILL` (137) no publisher was left and
  `avahi-browse` no longer listed the instance. The sweep at the start of the
  next `beo-stream` run removes publishers of versions before 0.2.1. On the mdns-sd
  fallback path no goodbye is sent and the `_beocore._tcp` instance can stay in
  the speakers' cache for up to its 4500 s TTL (75 minutes). Entries of earlier
  runs were still cached in each of the three Level runs that failed this way on
  2026-12-01 (a correlation; the mechanism is not established), so a stale entry
  can stop later sessions (see `docs/session-flow.md`, "Stale per-run mDNS entries").
- **End of input** (end of the WAV file, end of a pipe): the session is closed
  and the exit code is 0. Output: `Stream ended at end of input; session closed`.
- **Speaker ends the session** (for example `POST /api/v1/beolink/leave` on the
  speaker): `beo-stream` prints `Speaker ended the session` and exits with
  code 0. Observed against an Emerge on 2026-11-30: the speaker's REST call was
  answered with 202 and `beo-stream` exited 0 within the same second.
- Errors exit with code 1.

## Pcap Analysis (beo-pcap)

`beo-pcap` reads Wireshark/tcpdump capture files and decodes Mozart protocol
packets: RTP/BEDE frames, SPTP messages and PTP messages. It needs the
`pcap-analysis` build feature and libpcap.

### Installing libpcap-dev

`beo-pcap` requires the system libpcap library at build time:

```bash
# Debian / Ubuntu
sudo apt-get install libpcap-dev

# Fedora / RHEL (command not tested)
sudo dnf install libpcap-devel

# macOS (Homebrew; command not tested)
brew install libpcap
```

Then build with the `pcap-analysis` feature (the command under Prerequisites
already includes it):

```bash
cargo build --release -p beo-tools --features pcap-analysis
```

### Step-by-step

The repository ships an anonymized copy of a real session,
`captures/session-lifecycle.pcap`: identifiers are replaced, and traffic of
unrelated hosts, SSDP and ICMP are removed (made with `beo-pcap anonymize`; the
file still holds 6 ARP frames and 1 IGMP frame). The documented claims were verified against the original
capture and reproduce on this file. You can use it to try both commands.

**1. Decode all Mozart packets in a capture file:**

```bash
./target/release/beo-pcap decode captures/session-lifecycle.pcap
```

Prints one line per packet: number, protocol, UDP ports, payload length and the
key fields of that protocol (message type for PTP, sequence number for SPTP,
sequence number and RTP timestamp for RTP/BEDE). Traffic that is not Mozart
protocol, such as mDNS (UDP port 5353), is printed as `Unknown` with the first 8
payload bytes. Selected lines from the capture above:

```
#1       PTP-Event     src=3319   dst=3319   len=44     msg_type=0x00(Sync)
#3       PTP-General   src=3320   dst=3320   len=44     msg_type=0x08(Follow_Up)
#4       PTP-General   src=3320   dst=3320   len=64     msg_type=0x0B(Announce)
#190     SPTP          src=36739  dst=3195   len=44     seq=1
#191     SPTP          src=3195   dst=36739  len=44     seq=1
#179     RTP/BEDE      src=48088  dst=30000  len=344    seq=13215 ts=1467770826
#43      Unknown       src=5353   dst=5353   len=367    first8=[00 00 84 00 00 00 00 01]
```

The count `decode: 7925 UDP packets processed` is printed to stderr after the last packet line.

**2. Show aggregate statistics:**

```bash
./target/release/beo-pcap stats captures/session-lifecycle.pcap
```

Output for the shipped capture:

```
Session Duration:   123.887s
Total Packets:      7925
Protocol Breakdown:
  PTP:              626 (7.9%)
  SPTP:             225 (2.8%)
  RTP/BEDE:         7042 (88.9%)
  Unknown:          32 (0.4%)
RTP Statistics:
  Sequence gaps:    95
  Avg inter-packet: 10.18ms
  Jitter (avg):     5246.7us
```

The statistics are the session duration, the packet count per protocol and, for
the RTP stream, the number of gaps in the sequence numbers, the average
inter-packet time and the average jitter. They do not include LC3plus frame
counts or clock offsets.

## Live Sniffing (beo-sniff)

`beo-sniff` listens for live Mozart protocol traffic on the local network using
standard UDP sockets. No root privileges or libpcap are required, and it is
always built.

### Step-by-step

**1. Sniff PTP messages (multicast 224.0.0.107, port 3319):**

```bash
./target/release/beo-sniff ptp
```

Joins the PTP multicast group `224.0.0.107` and listens on UDP port 3319. It
prints one line per packet with the time since start, the message type, the
source address and the length. Sample from a speaker acting as PTP
grandmaster (the address is replaced by a placeholder; each Sync is printed
twice, just as the shipped capture starts with two Sync packets in a row):

```
Listening for PTP on 224.0.0.107:3319... ^C to stop
+0.088s  PTP  Sync  from 192.168.1.20:3319  len=44
+0.088s  PTP  Sync  from 192.168.1.20:3319  len=44
+1.119s  PTP  Sync  from 192.168.1.20:3319  len=44
```

No Sync lines appear when no device on the network is acting as PTP
grandmaster.

**2. Sniff SPTP (B&O proprietary PTP, UDP port 3195):**

```bash
./target/release/beo-sniff sptp
```

Prints one line per SPTP packet with the time since start, the sequence number
(bytes 30-31 of the payload), the source address and the length. SPTP is
unicast, so the command only sees datagrams sent to port 3195 of the machine it
runs on. It does not decode the timestamps; for those use `beo-pcap` on a
capture.

**3. Sniff the RTP audio stream (default UDP port 30000):**

```bash
./target/release/beo-sniff rtp --port 30000
```

Prints one line per RTP packet with the time since start, sequence number, RTP
timestamp, payload type (PT=97 for LC3plus HR), the source address and the
length. `--port` defaults to 30000.

All `beo-sniff` commands use plain UDP sockets and work without elevated
privileges. The PTP command joins its multicast group itself. Only one process
can bind each port at a time, so `beo-sniff ptp` and `beo-sniff sptp` fail with a
port-in-use error while `beo-stream` is running on the same host. Status lines
go to stderr, packet lines to stdout.

## Reporting Results

Submit test results with the [Device Compatibility Report](https://github.com/stiefenm/beo-mozart-protocol/issues/new?template=device-compatibility.yml)
issue form on GitHub.

**Required evidence:** the complete output of `beo-discover scan --json`,
pasted into the issue. It already contains the firmware version (`firmware`,
taken from the `fv` value of the `_bangolufsen._tcp` TXT record) and the
model number, which is the first field of the JID (for example `6476` in
`6476.0000001.12345678@products.bang-olufsen.com`; this holds for both tested
devices).

**Redact before pasting.** The issue is public. In `jid` and in `hostname`,
replace the item number with `0000001` and the serial number with `00000001`.
If your report covers a second speaker of the same model, use `00000002` for
its serial so the two stay distinguishable. Keep the model number and the
firmware. A redacted entry looks like this:

```json
[
  {
    "hostname": "Beosound-Level-00000001.local",
    "ip": "192.168.1.10",
    "jid": "6476.0000001.00000001@products.bang-olufsen.com",
    "firmware": "6.5.0.26"
  }
]
```

**Optional evidence:** a pcap of the session. It supports the report but does
not replace the scan output. Anonymize it before you attach it:

```bash
beo-pcap anonymize <in> <out>        # add --host <your-ip> when your computer sends the stream
beo-pcap audit <out>
```

To try `audit` without a speaker, run it on the shipped capture:
`beo-pcap audit captures/session-lifecycle.pcap` prints `audit: no findings`. Do not
run `anonymize` on that file: it is already anonymized, and on 2026-12-02 the
anonymizer's own audit rejected a second pass with 13 findings, deleted the output and
exited with code 1.

Anonymization is best-effort, so a clean audit is not a guarantee. Review
`<out>` yourself before you attach it, as described in the
[anonymize section of the beo-pcap page](book/src/tools/beo-pcap.md#anonymize).
Attach only `<out>`. Never attach the mapping file (`--mapping`), because it
lists your real identifiers. `beo-pcap` has no Windows build: on Windows run it
under WSL, or skip the pcap.

The form asks for the following:

- **Device name and model number** (the model number is the first field of the `jid`)
- **Firmware version** — the `firmware` value in the scan output
- **Test method**: beo-discover only, beo-stream live session or pcap
- **Result**: Working / Partial / Not working
- **`beo-discover scan --json` output** — the full JSON block, redacted as above
- **What was tested** (optional): mDNS discovery, XMPP session, RTP audio, SPTP clock
- **audioTransport version** (optional): the `version` of an `audioTransport` element in the XMPP traffic of a pcap, if your capture holds one (the reference capture holds none; see the Open Questions of `docs/session-flow.md`)
- **pcap** (optional): an anonymized capture
- **Notes** (optional): any behavior that differs from the documented protocol

The form does not ask for a serial number or item number.

Reports without `beo-discover scan --json` output cannot be added to the
compatibility matrix.
