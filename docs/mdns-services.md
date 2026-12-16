# mDNS Service Advertising

B&O Mozart speakers advertise multiple mDNS services for discovery and control.
The reference capture holds four of them (`_bangolufsen._tcp`,
`_googlecast._tcp`, `_speakerlink._tcp`, `_googlezone._tcp`) and no
`_beocore._tcp` record, because the capture starts after the XMPP connections
were open. The library advertises `_beocore._tcp` (XMPP control plane) and
`_bangolufsen._tcp` (REST API) when it acts as a leader, and the hardware runs
of 2026-12-01 completed with both. Whether a speaker requires each service was
not tested (see Open Questions).

**Evidence for this page.** Every capture-derived value on this page was first
verified on the original capture of a Beolink session between two speakers
(both advertise `fv=6.2.0.44` in their mDNS TXT records; recorded 2026-06-13)
and reproduces on the anonymized reference capture
`captures/session-lifecycle.pcap` (32 mDNS frames; the original holds 45).
Values quoted from the capture's TXT records are the capture's placeholders:
the serial, item number, MAC octets, host names, IPv6 addresses and the `pt`
time stamp are not the devices' real values, and this page writes MAC addresses
with `xx` octets. Statements marked "code-derived" come from the `beo-mozart`
and `beo-tools` crates and are not observations of a B&O speaker; live tests are
dated and name the firmware where it was recorded.

## Speaker-Advertised Services

Services seen in the reference capture (SRV port and TXT keys read from the
speakers' own mDNS records, both speakers advertise the same set):

| Service | Port | Seen in capture | Notes |
|---|---|---|---|
| `_bangolufsen._tcp` | 80 | yes (TTL 4500 s, with A and AAAA records) | Device information; `bu=/api/v1/` points to the REST API |
| `_speakerlink._tcp` | 8999 | yes | TXT keys `hn`, `ip`, `nt`, `pn`, `pp`, `pv`, `sn`, `tn`; protocol not determined |
| `_googlecast._tcp` | 8009 | yes | TXT keys include `md` (model name), `fn`, `ve`, `ca`, `st`; the service name is the Google Cast receiver |
| `_googlezone._tcp` | 10001 | yes | Purpose not determined |
| `_beocore._tcp` | 5222 | no | XMPP (the capture's TCP 5222 connections); library and live-scan records below |

Other services named in earlier notes (AirPlay on port 7000, Tidal Connect on
port 2019) are in no capture or test record of this project (see Open
Questions).

## _beocore._tcp (Port 5222)

The service for Beolink peer discovery. In the hardware record below, the
Beosound Level opened a TCP connection to port 5222 of the leader 63 ms after it
announced the instance (live test, 2026-12-01); the XMPP handshake that follows
is in [session-flow.md](session-flow.md). The capture has no `_beocore._tcp`
record, so what a speaker advertises under this service comes from the live scan
of 2026-11-30 (Beosound Level, firmware 6.5.0.26, same keys as below) and from
the library.

### TXT Records

The keys below are the ones the library publishes (code-derived,
`build_beocore_txt_records`); the live scan of the Level on 2026-11-30 showed the
same keys.

| Key | Example Value | Description |
|---|---|---|
| `ver` | `dSsQBJenapvOryzvtU90IM7SI+o=` | Capability verification hash (XEP-0115 format) |
| `txtvers` | `1` | TXT record version |
| `spotify` | `1` | Spotify Connect capability flag |
| `renderDelayMs` | `12` | Render delay in milliseconds (12 on a Level in the 2026-11-30 scan, 17 on an Emerge on 2026-12-04; the library advertises 0) |
| `node` | `beocore` | Service node identifier |
| `name` | `Kitchen` | Friendly name |
| `jid` | `6476.0000001.12345678@products.bang-olufsen.com` | XMPP JID (Jabber ID): `{model}.{item number}.{serial}`; identifiers are placeholders |
| `hash` | `sha-1` | Hash algorithm for ver |
| `connectiontype` | `WIRELESS` | Network connection type |

### Critical Fields

**`renderDelayMs`** carries a render delay in milliseconds. The Beosound Level
advertised 12 in the live scan of 2026-11-30 (firmware 6.5.0.26); a Beosound
Emerge 2738 advertised 17 in a live `avahi-browse` on 2026-12-04 (firmware
6.5.0.26). The native leader in the reference capture does not add the value to
the BEDE stamp, and the library sends a render delay of 0 (its render-delay
fields are deprecated). What a speaker does with the value is open (see
[rtp-bede.md](rtp-bede.md#render-delay-compensation)).

**`jid`** follows the format `{model}.{itemNumber}.{serial}@products.bang-olufsen.com`.
The XMPP stanzas of the reference capture carry such JIDs in their `to` and
`from` attributes (placeholders in the sanitized capture, see
[session-flow.md](session-flow.md#23-jid-format)).

**`ver`** has the form of an XEP-0115 Entity Capabilities verification string
(base64 of 20 bytes). Whether speakers compare it with the disco#info features,
or need a valid value to accept a peer, is untested (see Open Questions).

#### ver Hash Computation (XEP-0115)

XEP-0115 section 5.1 defines the verification string
([XEP-0115 §5](https://xmpp.org/extensions/xep-0115.html)). This is the standard
procedure, not an observation of a B&O speaker:

1. Construct an empty string S
2. For each identity (sorted by category/type/xml:lang using "i;octet" collation),
   append: `CATEGORY/TYPE/LANG/NAME<`
3. Sort all advertised features alphabetically
4. For each feature, append: `FEATURE_NAMESPACE<`
5. Compute SHA-1 of S encoded as UTF-8
6. Base64-encode the binary digest (no line wrapping, per RFC 4648 §4)

The library advertises the value `dSsQBJenapvOryzvtU90IM7SI+o=` in its
`_beocore._tcp` record (code-derived, `xmpp::VER`). Its source comment says the
value was observed verbatim in announcements of a Beosound Level and a Beosound
Emerge; the reference capture holds no `_beocore._tcp` record, so that
observation is not traced to a capture here. Whether echoing the value matters
is untested.

**Note:** The input that produces this hash on real B&O speakers is not known.
Recomputed on 2026-12-02 with the procedure above, the library's own identity
(`client/product//beo-mozart`) and its seven disco#info features give
`uBV0RIiOlzY2vA6vrmImE1/A1bY=`, not the advertised value (code-derived
computation). See Open Questions.

## _bangolufsen._tcp (Port 80)

The service whose TXT record carries the device information and the base URL of
the REST API (`bu=/api/v1/`). The REST endpoints this project has used are
listed below.

### TXT Records

These keys are in all 9 `_bangolufsen._tcp` records of the reference capture
(from the Beosound Level and the Beosound Emerge); the values below are the
Emerge's, with placeholders as described at the top of this page: `xx` octets
replace the device-specific part of each MAC (the `00:09:A7` B&O prefix is
kept), and the serial and item number are placeholders of the same length. The
four MAC values `wa`, `ua`, `ea` and `ba` are four different MACs on each
device.

| Key | Example Value | Description |
|---|---|---|
| `wa` | `00:09:A7:xx:xx:xx` | MAC address; the PTP clock identity of both speakers is built from this MAC (see [ptp-clock.md](ptp-clock.md#clock-identity)) |
| `ua` | `00:09:A7:xx:xx:xx` | MAC address (meaning of the key not determined) |
| `tn` | `2738` | Type number (model ID; `6476` on the Level) |
| `sr` | `s` | Role letter; `s` in every record of both speakers, including those sent during the session; other letters are not seen |
| `sn` | `87654321` | Serial number (8 digits) |
| `pp` | `0` | Meaning not determined (`0` in every record) |
| `in` | `0000001` | Item number (7 digits) |
| `hr` | `g` | One letter; `g` on the Level and `e` on the Emerge, meaning not determined |
| `fv` | `6.2.0.44` | Firmware version |
| `fn` | `Kitchen` | Friendly name (placeholder in the capture) |
| `fb` | `rel` | Build type (`rel` in the capture) |
| `ea` | `00:09:A7:xx:xx:xx` | MAC address (meaning of the key not determined) |
| `cf` | `0` | Meaning not determined (`0` in every record) |
| `bu` | `/api/v1/` | Base URL for REST API |
| `ba` | `00:09:A7:xx:xx:xx` | MAC address (meaning of the key not determined) |
| `pt` | `2000-01-01T00:00:00Z` | A time stamp; the value in the capture is a placeholder, meaning not determined |

### REST Endpoints

Endpoints this project has called on a Beosound Level (live tests; firmware 6.5.0.26 on
2026-11-30, not recorded on 2026-12-01) and, on 2026-12-09, on a Beosound Level 6476
and a Beosound Emerge 2738 (both firmware 6.5.0.26), reached through the `bu` base URL:

| Endpoint | Method | Result recorded |
|---|---|---|
| `/api/v1/beolink/self` | GET | Own JID (`jid` field); used by `beo-discover` and `beo-stream`, every hardware run |
| `/api/v1/beolink/peers` | GET | Answered 200 on 2026-11-30 (list of Beolink peers; it still listed an older `beo-stream` JID) |
| `/api/v1/playback/state` | GET | Answered 200 on 2026-11-30. On 2026-12-09 (Level and Emerge) `beo-stream --timing` polled it every 100 ms and used the first `started` as its `rest_playback_started` mark (see [session-flow.md, section 18](session-flow.md#18-session-start-timing)); during a REST pause it read `paused`, then `started` after the play command (see [section 19](session-flow.md#19-speaker-side-pause-and-resume)) |
| `/api/v1/playback/command/pause` | POST | Answered HTTP 201 with body `{}` on 2026-12-09 while the speaker played as the listener of a library session (Level and Emerge, 2 of 2 runs each); the playback state then read `paused` ([section 19](session-flow.md#19-speaker-side-pause-and-resume)) |
| `/api/v1/playback/command/play` | POST | Answered HTTP 201 with body `{}` on 2026-12-09 after such a pause (Level and Emerge, 2 of 2 runs each); the playback state then read `started` again |
| `/api/v1/state/power` | GET | Read `on` or `networkStandby` before each run of the timing and pause series of 2026-12-09 (Level and Emerge) |
| `/api/v1/state/standby` | PUT | Answered HTTP 200 on 2026-12-09; the power state then read `networkStandby` (Level and Emerge, 5 of 5 standby entries each) |
| `/api/v1/sound/volume/level` | PUT | Body `{"level": N}`; answered HTTP 201 on 2026-12-09, and a speaker in network standby read power `on` afterwards (Level and Emerge) |
| `/api/v1/beolink/leave` | POST | Answered HTTP 202 on 2026-12-01; the speaker then sent a Disconnect (see [session-flow.md](session-flow.md#123-rest-triggered-leave)) |

**Response headers** (recorded on 2026-12-09, Level and Emerge, firmware
6.5.0.26): responses under `/api/v1/` carried `Server: nginx/1.24.0`,
`X-Mozart-Version: 6.5.0.26`, `X-Mozart-API-Version: 1` and `X-Mozart-Serial`,
whose value equals the serial part of the speaker's JID. The page at `/` carried
`Server: nginx/1.24.0` and none of the `X-Mozart-*` headers. The endpoint
`/api/v1/beolink/expand/{jid}`, named in earlier notes, is not in any record of
this project (see Open Questions).

## Advertising as a Beolink Leader

The library advertises both `_beocore._tcp` and `_bangolufsen._tcp` (code-derived,
`beo_mozart::mdns::advertise_services` and `beo_mozart::mdns::advertise_services_with`), and the 2026-12-01 hardware runs with
both completed. Whether a speaker needs both, or only `_beocore._tcp`, was not
tested: no run hid only one of them (see Open Questions).

### _beocore._tcp Advertisement

```
Service name:  {our_jid}
Service type:  _beocore._tcp
Port:          5222

TXT records:
  ver=dSsQBJenapvOryzvtU90IM7SI+o=
  txtvers=1
  spotify=1
  renderDelayMs=0
  node=beocore
  name=MyLeader
  jid={our_jid}
  hash=sha-1
  connectiontype=WIRELESS
```

### _bangolufsen._tcp Advertisement

```
Service name:  {our_name}-{run_id}
Service type:  _bangolufsen._tcp
Port:          80

TXT records:
  wa=00:00:00:00:00:01
  ua=00:00:00:00:00:02
  tn=9999
  sr=s
  sn={run_id}
  pp=0
  in=0000001
  hr=g
  fv=6.2.0.44
  fn=MyLeader
  fb=rel
  ea=00:00:00:00:00:03
  cf=0
  bu=/api/v1/
  ba=00:00:00:00:00:04
```

Both backends publish the same records for this service (code-derived, one
`ServiceSpec` feeds both; wire-checked on 2026-12-09, see
[Which Advertised Fields a Speaker Reads](#which-advertised-fields-a-speaker-reads)):
the instance name `{our_name}-{run_id}`, port 80, and the fifteen TXT keys shown,
in that order, without a `jid` key. Both use the JID as the `_beocore._tcp`
instance name. What still differs between the backends is in the same section:
the SRV target host, the address records, the number of announcements, the
`_services._dns-sd._udp.local` records and the withdrawal mechanics. The shape
the mdns-sd backend published before and the test that chose the current one are
described there too.

The library's `tn=9999` and dummy MAC addresses mark its advertisement as a
non-speaker device (design intent, code-derived). It uses `fv=6.2.0.44`, the
version in the reference capture; whether a speaker checks `fv` is untested.

### JID Generation

Our JID follows the B&O format:
```
9999.0000001.{run_id}@products.bang-olufsen.com
```

Where `run_id = unix_epoch_secs % 100_000_000` (code-derived,
`build_bangolufsen_txt_records`). The model `9999` and item `0000001` are
synthetic values; the type numbers of the two tested speakers are `6476` and
`2738`.

### Implementation: avahi-publish-service (Recommended)

On Linux, `avahi-publish-service` is the **recommended** method for mDNS
advertisement. It uses the system avahi-daemon which integrates with the
OS network stack. Every `beo-stream` hardware run before 2026-12-01 used
`avahi-publish-service`. The library's mdns-sd path advertised nothing until
2026-12-01 because its services had no addresses (see
[Alternative: mdns-sd](#alternative-mdns-sd-rust)). Once both announce, the
tested speakers connected with either (2026-12-09, see
[Which Advertised Fields a Speaker Reads](#which-advertised-fields-a-speaker-reads)).

The library implements this path as `MdnsBackend::Avahi` of
`beo_mozart::mdns::advertise_services_with`; `MdnsBackend::Auto`, the default of
that function and of `Session`, chooses it when `avahi-publish-service` is on
`PATH` and avahi-daemon is reachable (code-derived). The tested speakers
connected with this backend and with the mdns-sd backend alike (see
[Which Advertised Fields a Speaker Reads](#which-advertised-fields-a-speaker-reads)).
The example invocations
below are the library's arguments, shortened (it passes every TXT key listed
above):

```bash
# _beocore._tcp
avahi-publish-service \
  "9999.0000001.12345678@products.bang-olufsen.com" \
  _beocore._tcp 5222 \
  "ver=dSsQBJenapvOryzvtU90IM7SI+o=" \
  "txtvers=1" \
  "jid=9999.0000001.12345678@products.bang-olufsen.com" \
  "name=MyLeader" \
  "node=beocore" \
  "hash=sha-1" \
  "connectiontype=WIRELESS"

# _bangolufsen._tcp
avahi-publish-service \
  "MyLeader-12345678" \
  _bangolufsen._tcp 80 \
  "fn=MyLeader" \
  "fv=6.2.0.44" \
  "bu=/api/v1/" \
  "tn=9999"
```

### Alternative: mdns-sd (Rust)

The [mdns-sd](https://crates.io/crates/mdns-sd) crate (v0.20+) provides
cross-platform mDNS service advertisement without requiring a system daemon.
Unlike `avahi-publish-service`, which is Linux-only and requires avahi-daemon
to be running, mdns-sd handles the mDNS multicast directly from your process.
The crate is designed to be cross-platform. In this project it has been run only
on Linux; macOS and Windows are untested (see the scope sentence of
**Addresses must be set.** below).

Register both `_beocore._tcp` and `_bangolufsen._tcp` with the same TXT record
values shown above. The crate API accepts a `ServiceInfo` struct with name, type,
port, and the TXT properties. The library passes them as an ordered list of
key/value pairs, the same pairs in the same order as the arguments of
`avahi-publish-service` (a `HashMap` would publish them in an arbitrary order).
Both backends are built from one `ServiceSpec`, and a unit test compares the
avahi arguments with the `ServiceInfo` values field by field (code-derived).

**Addresses must be set.** In mdns-sd 0.20 an empty IP string passed to
`ServiceInfo::new` is an empty address set, not automatic detection. Call
`.enable_addr_auto()` (or pass explicit addresses). Without addresses
`register()` still returns `Ok`, but the daemon never announces the service and
never answers queries for it; it logs the skip only at debug level.

Evidence, from local experiments on 2026-12-01 (Linux host, mdns-sd 0.20.0 and
0.20.3): without `enable_addr_auto()` there were zero announcement packets and
nothing in `avahi-browse`. With it, the host announced on the WLAN interface
(PTR, SRV, TXT and an A record) twice, one second apart, and `avahi-browse -rpt`
resolved the service, while avahi-daemon was running.
`beo_mozart::mdns::advertise_services` calls `enable_addr_auto()` since
2026-12-01 (`crates/beo-mozart/src/mdns.rs`); before that fix the library
advertisement sent nothing.

Scope of that finding: it was observed on Linux, with avahi-daemon running and
in a network namespace without it. The mdns-sd 0.20 source fills in addresses
only for a service with addr_auto set, so macOS and Windows are expected to
behave the same, but this was not tested there.

Auto mode announces on every interface that has an address, including loopback
and virtual bridges, and adds AAAA records (6 interfaces and 11 AAAA records on
the test host); see Open Questions.

## Which Advertised Fields a Speaker Reads

**Question.** Does a speaker still connect inbound to the host's XMPP listener
and send `session-request` when one field of the advertisement differs from a
working one: the `_beocore._tcp` instance name, its `jid` TXT key, or the
`_bangolufsen._tcp` instance name and `jid` key? And which name does the
speaker's inbound stream header (the `to` attribute) address when the instance
name and the `jid` value differ from each other?

**Method (live test, 2026-12-09).** One field was changed at a time against a
working control (V0, the avahi output of the library as documented above). All
runs used the avahi backend, so the comparison is between fields, not between
backends. Each run: `beo-stream` with 10 s of silence as input, speaker volume
set low, a packet capture of the speaker's XMPP traffic and of mDNS. A run counts
as a success when the speaker connects inbound to TCP 5222 and sends
`session-request` within 60 s. Per device, two runs of each variant, with a
control run before and after each variant run (five control runs per device); a
variant run is counted only when both of its neighbouring control runs succeeded.
The rule for the verdict was fixed before the first run. Every run has its own
capture.

| Variant | What it changed against V0 |
|---|---|
| V0 | Control: `_beocore._tcp` instance = the JID, TXT `jid` = the JID; `_bangolufsen._tcp` instance `{our_name}-{run_id}`, fifteen keys, no `jid` key |
| V1 | `_beocore._tcp` instance `beo-stream-{run_id}` instead of the JID (TXT `jid` still the JID) |
| V2 | `_beocore._tcp` TXT without the `jid` key |
| V3 | `_beocore._tcp` TXT `jid` = a second, different JID (instance still the JID) |
| V4 | `_bangolufsen._tcp` instance `beo-stream-mdns`, the shape the mdns-sd backend published up to version 0.2.1 (`{slug}-mdns`) |
| V5 | `_bangolufsen._tcp` TXT with a trailing `jid` key, as the mdns-sd backend published up to version 0.2.1 |

**Beosound Level 6476, firmware 6.5.0.26, 2026-12-09** (live test):

| Variant | Result |
|---|---|
| V0 control | session-request in 5 of 5 runs |
| V1 instance name differs | session-request in 2 of 2 runs |
| V2 no `jid` key | session-request in 0 of 2 runs (no inbound connection) |
| V3 `jid` value differs | session-request in 0 of 2 runs (inbound connection, no session-request) |
| V4 `_bangolufsen._tcp` instance `beo-stream-mdns` | session-request in 2 of 2 runs |
| V5 `_bangolufsen._tcp` with `jid` key | session-request in 2 of 2 runs |

**Beosound Emerge 2738, firmware 6.5.0.26, 2026-12-09** (live test):

| Variant | Result |
|---|---|
| V0 control | session-request in 5 of 5 runs |
| V1 instance name differs | session-request in 2 of 2 runs |
| V2 no `jid` key | session-request in 0 of 2 runs (no inbound connection) |
| V3 `jid` value differs | session-request in 0 of 2 runs (inbound connection, no session-request) |
| V4 `_bangolufsen._tcp` instance `beo-stream-mdns` | session-request in 2 of 2 runs |
| V5 `_bangolufsen._tcp` with `jid` key | session-request in 2 of 2 runs |

**What the inbound stream header addressed.** In V1 (instance name differs, TXT
`jid` = the current JID) both speakers addressed the inbound stream to the
current JID, which is the TXT `jid` value and not the instance name (2 of 2 runs
per device). In V3 (instance = the current JID, TXT `jid` = a second JID) both
speakers addressed the inbound stream to the second JID, the TXT `jid` value (2
of 2 runs per device). They then sent `disco#info` and `negotiation-request` but
no `_notification-subscribe` and no `session-request`, on either connection. In
V2 no inbound connection was made at all in 2 of 2 runs per device; the only
connection was the host's outbound one, on which the speaker handshook and sent
no `session-request`. So, in these runs, the speakers read the `jid` TXT key of
`_beocore._tcp`, took the stream address from it, and did not connect without
it. The `_beocore._tcp` instance name could differ from the JID without
changing the result, and the `_bangolufsen._tcp` instance name and `jid` key did
not change it.

**Limits.** Two models, one firmware (6.5.0.26), one date (2026-12-09), one
host, the avahi backend and silence as audio input. Nothing was varied beyond
the five fields; the SRV host name was not varied. Hiding one of the two
services entirely was not tested (see Open Questions). The Level series ran
after a reboot of the Level and after a change on the WLAN access point, the
Emerge series did not; both series gave the same result on every field. Whether
other firmware or other Mozart-platform models behave alike is open. The runs say
what the speakers did, not why: that a speaker that finds a mismatched `jid`
sends no `session-request` does not show that it compares the two names.

**Resulting alignment of the two backends.** Rule: a field that mattered keeps
the value that connected; a field that did not matter takes the candidate
closest to what the real speakers advertise (read-only `avahi-browse` of both
speakers, 2026-12-09: `_beocore._tcp` instance = the JID with a `jid` key equal
to it; `_bangolufsen._tcp` instance `Beosound-<model>-<serial>`, no `jid` key).
All five fields therefore keep the control value. Both backends now publish the
same records (code-derived, and compared on the wire for one run of each backend
per device):

- `_beocore._tcp`: instance = the JID, port 5222, the nine TXT keys listed above
  in that order, `jid` = the JID.
- `_bangolufsen._tcp`: instance `{our_name}-{run_id}`, port 80, the fifteen TXT
  keys listed above in that order, no `jid` key.
- TTLs: 4500 s for PTR and TXT records, 120 s for SRV records (seen on the wire
  for both backends; the library sets no TTL, so these are the daemons' values).

Each speaker then connected inbound and sent `session-request`, on the stream
addressed to the current JID, with the avahi backend in 2 of 2 runs and with the
mdns-sd backend in 2 of 2 runs (Level and Emerge, firmware 6.5.0.26, 2026-12-09;
live test).

**What still differs between the backends** (one avahi and one mdns-sd run per
device on the wire, 2026-12-09), all of it in what the daemon does and not in a
field the library fills:

| Difference | avahi | mdns-sd | Reason |
|---|---|---|---|
| SRV target host | the host name avahi-daemon announces | `beo-stream.local` (`{slug}.local.`) | avahi-daemon owns the host name and the library passes none; mdns-sd needs one and the library derives it from the name. Not varied in the matrix; the speakers connected in 8 of 8 confirmation runs |
| Address records | IPv4 and IPv6 frames, one A and four AAAA records in the compared runs, no link-local | IPv4 and IPv6 frames, one A record and more AAAA records, including link-local addresses of the host's other interfaces | mdns-sd announces every address of every interface it selects (`enable_addr_auto()`); avahi-daemon its own address set |
| Announcements | three in the compared Emerge run, after three probes | two in the compared Emerge run, after probes | behaviour of the two daemons; the library has no setting for it in mdns-sd 0.20.0 |
| `_services._dns-sd._udp.local` PTR records | announced and withdrawn for both service types | not sent, neither announced nor withdrawn | behaviour of the two daemons |
| Withdrawal | goodbye burst (TTL 0) for PTR, SRV and TXT and the meta PTRs when the publisher ends; the A and AAAA records are re-announced with TTL 120, not withdrawn | goodbye burst (TTL 0) for PTR, SRV, TXT, A and AAAA when the advertisement is dropped | avahi withdraws when each publisher gets SIGTERM, mdns-sd when the guard is dropped and the daemon shut down |

The speakers connected with both backends in every confirmation run, so none of
these differences stopped a session in the tested runs. Whether a speaker reads
the `_services._dns-sd._udp.local` records or needs a third announcement was not
varied and is open.

## Discovery Behavior

In the hardware record below (Beosound Level, 2026-12-01), the speaker reacted to
a newly announced `_beocore._tcp` instance as follows:

1. The speaker's first inbound connection attempt to the advertised IPv4
   address and port 5222 followed the first announcement by 63 ms
2. The first four attempts were answered with a TCP reset by the host and the
   fifth was accepted
3. The XMPP exchange that follows is in [session-flow.md](session-flow.md)
   (section 3 documents the library's stream header, code-derived)

In the 2026-12 runs the speakers read the `jid` TXT record (see
[Which Advertised Fields a Speaker Reads](#which-advertised-fields-a-speaker-reads));
what they key their peer table by is not determined (see Open Questions). The library's XMPP listener answers
a connection from a host that is not the target speaker with a stream header and
holds the socket open without processing IQs, up to a fixed number of held
connections (code-derived, `NON_TARGET_LIMIT` in `xmpp.rs`). Whether the second
speaker of a two-speaker network connects to the advertised instance was not
recorded.

## WiFi Sleep Impact

Not characterised by any capture or dated test of this project. Earlier notes
said that speakers enter WiFi sleep mode within 1-2 minutes of inactivity, that
all TCP ports become unreachable then, and that the heartbeat on port 1234 acts
as a keepalive; none of these has a record (see Open Questions). The one dated
observation on this topic: in the hardware run of 2026-11-29 the Beosound Emerge
multicast PTP Sync about once per second in network standby (see
[ptp-clock.md](ptp-clock.md#epoch-adoption)).

## Open Questions

**Q: What exact feature set and identity fields do B&O speakers use to compute the `ver` hash `dSsQBJenapvOryzvtU90IM7SI+o=`?**
The library source records the value as observed in announcements of a
Beosound Level and a Beosound Emerge; no capture in this repository holds a
`_beocore._tcp` record. XEP-0115 SHA-1 computations with the known disco#info
features produced no match, including the library's own identity and features on
2026-12-02. The exact input set is unknown.

**Q: Does `spotify=1` in the _beocore._tcp TXT record affect speaker behavior?**
The live scan of the Level on 2026-11-30 showed `spotify=1`. The effect of
advertising `spotify=0` has not been tested.

**Q: Do B&O speakers treat _beocore._tcp peers differently based on the advertised ver hash?**
Unknown whether an unrecognized ver value causes speakers to skip discovery or
proceed with a full disco#info exchange. The library's `ver` does not match the
hash of its own disco#info answer (see Note above) and sessions still completed.

**Q: Does a speaker need both `_beocore._tcp` and `_bangolufsen._tcp` to connect?**
No run hid only one service, so the need for each is unknown. The matrix of
2026-12-09 changed fields of both services but did not hide either one (see
[Which Advertised Fields a Speaker Reads](#which-advertised-fields-a-speaker-reads)).

**Q: Which other services do speakers advertise, and what do `_speakerlink._tcp` and `_googlezone._tcp` carry?**
Earlier notes listed AirPlay (port 7000) and Tidal Connect (port 2019) services,
and described `_speakerlink._tcp` (port 8999) as a WebSocket protocol for stereo
pairing. No capture or test record of this project shows the AirPlay and Tidal
entries or the SpeakerLink protocol, and `_googlezone._tcp` (port 10001) is in
the capture without any traffic to it.

**Q: What do the `sr`, `hr`, `pp`, `cf` and `pt` TXT keys of `_bangolufsen._tcp` mean?**
The capture shows `sr=s` throughout, `hr=g` (Level) and `hr=e` (Emerge), `pp=0`,
`cf=0` and a placeholder time stamp for `pt`. Earlier notes gave `l` (listener)
and `r` (leader) as further `sr` values; no record shows them.

**Q: Does the REST endpoint `beolink/expand/{jid}` exist, and do the REST response headers differ on other firmware or models?**
Earlier notes listed `beolink/expand/{jid}`, `playback/command/pause` and
`playback/command/play` together with the response headers `X-Mozart-Serial`,
`X-Mozart-Version`, `X-Mozart-API-Version` and `Server: nginx/1.24.0`. Narrowed on
2026-12-09 (live test, Beosound Level 6476 and Beosound Emerge 2738, firmware
6.5.0.26): `playback/command/pause` and `playback/command/play` answered HTTP 201
(see [REST Endpoints](#rest-endpoints)), and the four headers were recorded on
responses under `/api/v1/`, with `X-Mozart-Version: 6.5.0.26` and
`X-Mozart-API-Version: 1`. Open: whether `beolink/expand/{jid}` exists (no test
called it), what the value of `X-Mozart-API-Version` refers to, and whether other
firmware or models send the same headers.

**Q: What happens when a speaker sleeps?**
The claims of earlier notes (WiFi sleep after 1-2 minutes, ports unreachable,
mDNS announcements persisting briefly) have no capture or test record. The
heartbeat's role in keeping a speaker awake is untested (see
[heartbeat.md](heartbeat.md)). One dated observation of network standby (live
test, 2026-12-09, Beosound Emerge 2738 and Beosound Level 6476, firmware
6.5.0.26): 180 s after `PUT /api/v1/state/standby` each speaker was listed by the
discovery probe, answered REST with `networkStandby` and completed a session, in
5 of 5 cycles each (see
[session-flow.md, section 18](session-flow.md#18-session-start-timing)). Longer
standby periods were not tested.

**Q: Does a speaker ever connect to an address other than the host's address on the speaker's network?**
Auto mode announces on every interface that has an address and adds AAAA
records. The XMPP listener in `crates/beo-mozart/src/xmpp.rs` binds IPv4 only.
Whether a speaker ever uses an AAAA or bridge address is untested. Restricting
the announcements to the speaker-facing interface was deferred on 2026-12-01.
In the hardware runs of 2026-12-01 the Beosound Level connected only to the
host's IPv4 address on its own network (every inbound connection in the captures
of the end-of-source and the speaker-initiated-Disconnect runs). The captures are
filtered to IPv4 and the listener is IPv4-only, so an IPv6 attempt would not have
been visible; the question stays open.

**Q: Is a service registered with Python `zeroconf` visible next to a running avahi-daemon?**
An earlier test saw `avahi-browse` not list a service registered through
Python `zeroconf`. It was not repeated after the mdns-sd cause was found, and
the cause is unknown.

**Q: Which rule makes the Beosound Level ignore a freshly advertised peer while an older per-run instance is still cached?**
The Level connected inbound only to the JIDs of earlier runs and never opened a
connection for the current one (see "Withdraw on exit"). Whether it keys its
peer table by JID, by host, or is affected by the cache TTL is unknown. Narrowed
on 2026-12-09 (live test, Level and Emerge, firmware 6.5.0.26): the stream a
speaker opens is addressed to the value of the `jid` TXT key of the
`_beocore._tcp` record, not to its instance name (2 of 2 runs per device with a
differing instance name, 2 of 2 with a differing `jid` value), and a speaker
whose `jid` value differed from the instance sent no `session-request` (see
[Which Advertised Fields a Speaker Reads](#which-advertised-fields-a-speaker-reads)).
That test did not set up a stale entry (the host sent goodbyes at the end of each
run, but whether a speaker dropped its cached instance was not checked), so it
does not show what the Level does with an older cached instance. After the
failures, the other speaker on the network was seen querying for both the fresh
and the stale instance, so it had received the fresh announcement; no packet from
the Level mentions the fresh JID, which does not show whether it received it.

**Q: Does the Beosound Level honour the goodbye records (TTL 0) that the library now sends?**
The runs on the withdrawal build succeeded back to back, and the host sent
record packets about 200 ms after the Disconnect, consistent with goodbyes.
`tcpdump -vv` text output does not print TTLs and no pcap was kept, so TTL 0 is
not verified at packet level. Narrowed on 2026-12-09: the captures of all 30
matrix runs (avahi backend) and all 8 confirmation runs (both backends, Level
and Emerge) show mDNS frames with TTL 0 sent by the host when a run ended, and
the wire comparison of one avahi run and one mdns-sd run per device shows TTL 0
for the PTR, SRV and TXT records of both services, so the host side is verified
at packet level. Whether a speaker honours them is shown only as far as the
control runs that followed other runs on the same speaker succeeded (the four
control runs after other runs, of five per device, all did); a stale entry was
not tested.

**Q: Does a stale entry from a process that could not send goodbyes (for example after SIGKILL) reproduce the failure on its own?**
Not tested. A killed process cannot withdraw its instance.

**Q: Does a `Session` that advertises through avahi-daemon reach an XMPP session with a speaker on other hosts, and does its mdns-sd fallback?**
`Session` uses the avahi backend since version 0.2.1 when avahi-daemon is
reachable. Narrowed on 2026-12-09 (live test): `examples/session.rs`, which runs
`Session::run_with_source` with `SessionConfig::new` (so `MdnsBackend::Auto`),
used the avahi backend on a Linux laptop with avahi-daemon (log line
`mDNS: using avahi-publish-service`), and the speaker sent `session-request` in
2 of 2 runs on a Beosound Emerge 2738 and 2 of 2 runs on a Beosound Level 6476
(firmware 6.5.0.26); all four runs ended with exit code 0 (see
[session-flow.md, section 18](session-flow.md#session-path)). Open: other hosts
(for example Raspberry Pi OS on aarch64), and the mdns-sd fallback of `Auto` on a
host without avahi-daemon.

**Q: Does the `beo-stream` mdns-sd path withdraw its advertisement on SIGINT and SIGTERM?**
The earlier SIGINT and SIGTERM hardware runs used `avahi-publish-service`. That
the in-process guard is dropped, and the goodbye sent, on those signals on the
mdns-sd path has not been tested on hardware.

### Platform Limitation: avahi-daemon and Userspace mDNS

**Advertising (corrected 2026-12-01).** An earlier version of this page
attributed the invisible mdns-sd advertisement to avahi-daemon. The observation
was real; the cause was the empty address set described under
[Alternative: mdns-sd](#alternative-mdns-sd-rust). The 2026-12-01 experiments
showed mdns-sd announcing, and `avahi-browse` resolving the service, while
avahi-daemon held UDP 5353. The address-less service stayed silent also in a
network namespace without avahi-daemon. mdns-sd shares UDP 5353 with
avahi-daemon (SO_REUSEADDR and SO_REUSEPORT) and announces by multicast. The
earlier Python `zeroconf` observation was not re-examined and its cause is
unknown (see Open Questions).

**Recommendation.** The library (`Session`, through `advertise_services_with`
with `MdnsBackend::Auto`) and `beo-stream` prefer `avahi-publish-service` when it
is on `PATH` and avahi-daemon's socket (`/run/avahi-daemon/socket` or
`/var/run/avahi-daemon/socket`) accepts a connection, because that path has the
longer hardware track record: every `beo-stream` hardware run before 2026-12-01
used it. Otherwise they use mdns-sd with `enable_addr_auto()`, which was run
against a speaker for the first time on 2026-12-01 (by `Session` and by the
`beo-stream` fallback); see the hardware records below. Both backends work next
to a running avahi-daemon (see the corrected cause above); the preference
reflects the track record, not a failure of mdns-sd.

Hardware record (live test, Beosound Level, 2026-12-01): a session run with the
library advertisement (`Session::run_with_source`, 10 s of silence, build before
the withdrawal fix described next) was discovered by the speaker. The host
announced both services by multicast (the capture shows PTR, SRV and TXT records
for the `_beocore._tcp` instance, SRV port 5222, twice one second apart) and
`avahi-browse -rpt _beocore._tcp` resolved the instance. The speaker's first
inbound connection attempt followed the first announcement by 63 ms. The first
four attempts were answered with a TCP reset by the host; the cause was not
examined. The library advertises the services before it binds its XMPP listener
on port 5222 (code order of `Session::run_with_source`: advertise first, bind
after the grandmaster observation and a 2 s wait), so nothing listened for the
first seconds; this fits the resets but is deduced from the code, not measured.
The fifth attempt, 1.6 s after the first announcement, was accepted. The
speaker connected to the host's IPv4 address on the speaker's network, port 5222
(the only host address in the capture), the session completed, and exactly one
`Disconnect` went out at end of source. A `beo-stream` run on the same build with
`avahi-publish-service` hidden from `PATH` (the mdns-sd fallback) also completed
a session (recorded on the beo-stream tool page).
The capture filter is `host <speaker_ip>`, which matches IPv4 only, and the XMPP
listener binds IPv4 only, so a speaker attempt to an AAAA address would not
appear in these records (see Open Questions).

**Withdraw on exit.** The PTR and TXT records that mdns-sd 0.20.0 advertises
carry a TTL of 4500 s (SRV and A records 120 s), according to its source. The
library session uses a new JID, and therefore a new `_beocore._tcp` instance
name, on every run. An instance that is not withdrawn stays in the speaker's
mDNS cache for up to 75 minutes. Dropping an mdns-sd `ServiceDaemon` handle does
not withdraw anything and does not stop the daemon thread (observed in a
loopback experiment on 2026-12-01: no removal within 8 s after the drop, removal
after about 1 s after `shutdown()`; the 0.20.0 source has no `Drop`
implementation). Services must therefore be withdrawn explicitly before the
process exits, by sending goodbye records. `beo_mozart::mdns::advertise_services`
returns an `MdnsAdvertisement` guard whose drop calls `shutdown()` since
2026-12-01 (`crates/beo-mozart/src/mdns.rs`). The `avahi-publish-service` path
withdraws when the publisher is terminated with SIGTERM; back-to-back runs on
that path succeeded in earlier tests, which is a correlation and not a test of
the speaker's cache. On Linux the library starts its publishers with
`PR_SET_PDEATHSIG`, so the kernel sends them SIGTERM when the advertising program
ends, also after `kill -KILL` (code-derived). Local test (2026-12-04, development
host with avahi-daemon 0.8, no speaker involved): after `kill -TERM` and after
`kill -KILL` of a small program that advertised through
`advertise_services_with` with `MdnsBackend::Auto`, no publisher of that program
was left and `avahi-browse` no longer listed its `_bangolufsen._tcp` instance.
The mdns-sd backend cannot send goodbyes when the process is killed.

Hardware record (live test, Beosound Level, 2026-12-01): without the withdrawal,
the library path failed on later runs. On the build without withdrawal, two
session runs that followed two successful ones within a few minutes ended with
"timed out waiting for session-request (60s)". In both, the speaker's inbound
connections were addressed to the JIDs of earlier runs, none to the current JID;
the speaker then handshook on our outbound connection and never sent
`_notification-subscribe` or `session-request` (see
[session-flow.md](session-flow.md), section 14). A session run on the withdrawal
build from the same state (entries from earlier runs already cached) failed the
same way, so the fix does not repair entries that are already cached.
Rebooting the Level cleared them. From a clean cache, three back-to-back runs of
the withdrawal build (5 s apart, no reboot between them) all completed, each with
one inbound connection addressed to the current JID. With the build before the
fix, from a clean cache, the first run completed and the second failed with the
same signature. The sample is small (three passes and one failing pair from a
clean cache, plus three failures with stale entries present); the pattern is
consistent, not statistical.

**Browsing (a separate question).** On 2026-11-29, `beo-discover scan` reported
"No speakers found" while `avahi-browse` listed every B&O device. The cause of
the browsing failure was not investigated; the advertising cause above concerns
registration only.

`beo-discover` therefore does the same thing for discovery that `beo-stream`
does for advertising: it shells out to **`avahi-browse`** (`avahi-browse -rpt
_beocore._tcp`) and merges those results with whatever `mdns-sd` returned
(union by JID). This makes `scan` and `--name` resolution reliable on avahi
hosts while leaving the pure-`mdns-sd` path intact on platforms without avahi
(e.g. macOS). Install `avahi-utils` if `avahi-browse` is missing. `beo-discover
scan` also browses `_bangolufsen._tcp` to read the `fv` TXT value (firmware
version, for example `6.5.0.26` on the tested Beosound Level) and joins it to the
`_beocore._tcp` speaker by hostname, then by IP address; it appears as the
`firmware` key of the scan JSON (`null` when not advertised). The scan also
filters out this host's own advertised leader service (the synthetic `9999.*`
JID) so a running `beo-stream` session does not list itself as a speaker.
