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
2026-11-30, not recorded on 2026-12-01), reached through the `bu` base URL:

| Endpoint | Method | Result recorded |
|---|---|---|
| `/api/v1/beolink/self` | GET | Own JID (`jid` field); used by `beo-discover` and `beo-stream`, every hardware run |
| `/api/v1/beolink/peers` | GET | Answered 200 on 2026-11-30 (list of Beolink peers; it still listed an older `beo-stream` JID) |
| `/api/v1/playback/state` | GET | Answered 200 on 2026-11-30 |
| `/api/v1/beolink/leave` | POST | Answered HTTP 202 on 2026-12-01; the speaker then sent a Disconnect (see [session-flow.md](session-flow.md#123-rest-triggered-leave)) |

Endpoints named in earlier notes (`/api/v1/beolink/expand/{jid}`,
`/api/v1/playback/command/pause`, `/api/v1/playback/command/play`) and the
response headers listed there (`X-Mozart-*`, `Server`) are not in any record of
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

The service name depends on the library's backend (code-derived): the avahi
backend publishes `{our_name}-{run_id}` with the fifteen TXT keys shown; the
mdns-sd backend publishes `{slug}-mdns` (`our_name` lower-cased, spaces replaced
by hyphens) and adds a `jid={our_jid}` key. Both use the JID as the
`_beocore._tcp` service name.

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
[Alternative: mdns-sd](#alternative-mdns-sd-rust)). How speakers respond to the
two once both announce has not been measured.

The library implements this path as `MdnsBackend::Avahi` of
`beo_mozart::mdns::advertise_services_with`; `MdnsBackend::Auto`, the default of
that function and of `Session`, chooses it when `avahi-publish-service` is on
`PATH` and avahi-daemon is reachable (code-derived). The example invocations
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
port, and a `HashMap<String, String>` for TXT records — the same key/value pairs
used with `avahi-publish-service`.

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

## Discovery Behavior

In the hardware record below (Beosound Level, 2026-12-01), the speaker reacted to
a newly announced `_beocore._tcp` instance as follows:

1. The speaker's first inbound connection attempt to the advertised IPv4
   address and port 5222 followed the first announcement by 63 ms
2. The first four attempts were answered with a TCP reset by the host and the
   fifth was accepted
3. The XMPP exchange that follows is in [session-flow.md](session-flow.md)
   (section 3 documents the library's stream header, code-derived)

Whether the speaker reads the `jid` TXT record, and what it keys its peer table
by, is not determined (see Open Questions). The library's XMPP listener answers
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
No run hid only one service, so the need for each is unknown.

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

**Q: Do the REST endpoints `beolink/expand/{jid}`, `playback/command/pause` and `playback/command/play` exist, and which headers do REST responses carry?**
Earlier notes listed them together with the response headers `X-Mozart-Serial`,
`X-Mozart-Version`, `X-Mozart-API-Version` and `Server: nginx/1.24.0`. No test of
this project called them or recorded the headers.

**Q: What happens when a speaker sleeps?**
The claims of earlier notes (WiFi sleep after 1-2 minutes, ports unreachable,
mDNS announcements persisting briefly) have no capture or test record. The
heartbeat's role in keeping a speaker awake is untested (see
[heartbeat.md](heartbeat.md)).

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
peer table by JID, by host, or is affected by the cache TTL is unknown. After the
failures, the other speaker on the network was seen querying for both the fresh
and the stale instance, so it had received the fresh announcement; no packet from
the Level mentions the fresh JID, which does not show whether it received it.

**Q: Does the Beosound Level honour the goodbye records (TTL 0) that the library now sends?**
The runs on the withdrawal build succeeded back to back, and the host sent
record packets about 200 ms after the Disconnect, consistent with goodbyes.
`tcpdump -vv` text output does not print TTLs and no pcap was kept, so TTL 0 is
not verified at packet level.

**Q: Does a stale entry from a process that could not send goodbyes (for example after SIGKILL) reproduce the failure on its own?**
Not tested. A killed process cannot withdraw its instance.

**Q: Does a `Session` that advertises through avahi-daemon reach an XMPP session with a speaker?**
Not tested. `Session` uses the avahi backend since version 0.2.1 when
avahi-daemon is reachable; its arguments are those of the `beo-stream` hardware
runs. No run of `Session` with that backend against a speaker is recorded,
neither on a host with avahi-daemon (for example Raspberry Pi OS on aarch64) nor
with the mdns-sd fallback on a host without it.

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
