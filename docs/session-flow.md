# XMPP/Beocore Session Establishment

**Port:** TCP 5222 (bidirectional — two separate connections)
**Direction:** Bidirectional (speaker connects to leader inbound; leader connects to speaker outbound)
**Active:** During session setup and maintenance

**Status:** The reference capture is a native Beolink session between a Beosound
Level (6476, leader) and a Beosound Emerge (2738, listener); both advertise
firmware 6.2.0.44 (recorded 2026-06-13). Sessions started by this project's
library were verified in live tests on a Beosound Level as target between
2026-11-29 and 2026-12-01 (the Level advertised firmware 6.5.0.26 on 2026-11-30).
An A/B live test of the reverse handshake of Section 4 ran on 2026-12-02 (Beosound
Emerge 2738) and 2026-12-03 (Beosound Level 6476), both on firmware 6.5.0.26
(see Section 4). The session-start timing (Section 18) and a pause through the
speaker's REST API (Section 19) were measured on both speakers on 2026-12-09,
firmware 6.5.0.26.

**Evidence on this page.** Statements marked *capture* were first verified on the
original capture and reproduces on the anonymized reference capture
`captures/session-lifecycle.pcap`; "frame" is the Wireshark frame number, and
stanzas quoted from the capture keep its placeholders for JIDs and addresses.
Statements marked *code-derived* describe what the `beo-mozart` crate sends or
expects. Statements marked *live test* carry their date. The reference capture
starts after both XMPP connections were already established: it holds no stream
header, no disco#info, no unsubscribe, no negotiation exchange and no
`_beocore._tcp` mDNS record, so those parts rest on the library and on live
sessions with it, not on the capture. Statements that a speaker "requires" or
"never" does something are listed in [Open Questions](#open-questions) unless a
capture or a dated test shows them.

---

## 1. Overview

A Beolink audio session between a **leader** (audio source) and a **listener**
(audio receiver) requires two simultaneous XMPP connections on port 5222:

| Connection | Direction | Initiated by | Purpose |
|------------|-----------|--------------|---------|
| **Inbound** | Speaker -> Leader on leader:5222 | Speaker | _notification-subscribe, session-request, the leader's GetVolume queries and replies, Disconnect (capture); disco#info, unsubscribe, negotiation (library sessions, live test) |
| **Outbound** | Leader -> Speaker on speaker:5222 | Leader | ConnectRequest, PROGRESS_INFORMATION notifications (capture) |

The stanzas on both connections are plain text, without TLS (capture; the capture
starts after the streams were opened). The library opens its streams with a bare
`<stream:stream xmlns="jabber:client" ...>` tag and sends IQ stanzas immediately,
with no SASL step and no resource binding, and speakers accepted this in live
sessions (code-derived; live test, 2026-12-01).

### Connection lifecycle summary

```
1. Leader publishes _beocore._tcp and _bangolufsen._tcp via mDNS   (library; not in the capture)
2. Speaker discovers leader, connects to leader:5222 (inbound)      (live test; connection already open in the capture)
3. Leader mirrors stream:stream, sends bidirectional handshake      (library; not in the capture)
4. Leader opens connection to speaker:5222 (outbound)               (library; connection already open in the capture)
5. Leader sends ConnectRequest on outbound connection               (capture, frame 183)
6. Speaker sends _notification-subscribe on inbound connection      (capture, frame 186)
7. Leader responds with FullStatus                                  (capture, frames 188-190)
8. Speaker sends session-request (contains RTP target address)      (capture, frame 191)
9. Leader responds with session result + GetVolume/GetVolumeMuted/GetVolumeRange
                                                                    (capture, frames 193-212)
10. Speaker sends negotiation-request                               (library sessions; not in the capture)
11. Leader responds with negotiation-result (codec parameters)      (library sessions; not in the capture)
12. RTP audio begins to session-request address:port                (capture, frame 194, 1 ms after frame 193)
```

```mermaid
sequenceDiagram
    box "Leader (audio source)"
    participant L as Leader
    end
    box "Network"
    participant N as mDNS :5353
    end
    box "Speaker (listener)"
    participant S as Speaker
    end

    L->>N: Publish _beocore._tcp :5222 + _bangolufsen._tcp :80 (library)
    N-->>S: mDNS discovery (multicast)

    S->>L: TCP connect to leader:5222 (inbound)
    Note over S,L: Inbound connection established

    rect rgb(240, 248, 255)
        Note over L,S: XMPP bidirectional handshake (library sessions, not in the reference capture - see detail diagram below)
        S->>L: stream:stream + disco#info + _notification-unsubscribe (XMPP :5222)
        L->>S: stream:stream mirrored + disco#info result + unsubscribe result (XMPP :5222)
        L->>S: disco#info get + _notification-unsubscribe set + negotiation-request (burst, XMPP :5222)
        S->>L: disco#info result + unsubscribe result + negotiation-result (XMPP :5222)
    end

    L->>S: TCP connect to speaker:5222 (outbound)
    Note over L,S: Outbound connection established

    L->>S: IQ set: ConnectRequest (source, jid) (outbound, XMPP :5222)
    S-->>L: IQ result: connected=1

    S->>L: IQ set: _notification-subscribe (inbound, XMPP :5222)
    L-->>S: IQ result: FullStatus (SOURCE + PROGRESS + VOLUME)

    S->>L: IQ get: session-request (receiverAddress, receiverPort=30000) (inbound, XMPP :5222)
    L-->>S: IQ result: session + GetVolume/GetVolumeMuted/GetVolumeRange (inbound, XMPP :5222)

    S->>L: IQ get: negotiation-request (codecs, sptp) (inbound, XMPP :5222 - library sessions, not in the reference capture)
    L-->>S: IQ result: negotiation-result (ssrc, LC3plus PT=97, SPTP :3195) (library sessions, not in the reference capture)

    L->>S: RTP audio UDP to receiverAddress:30000
    S->>L: SPTP clock sync UDP :3195
    L->>S: message: PROGRESS_INFORMATION every ~1s (outbound, XMPP :5222)
```

---

## 2. mDNS Prerequisites

A speaker opens its inbound XMPP connection only after it has discovered the leader
through mDNS (live test, 2026-12-01: while the library's advertisement was invisible,
or while neither speaker answered multicast mDNS queries, the speaker never
connected). The library publishes the two services below (code-derived). The
reference capture contains neither of them, because the speakers' XMPP
connections already existed; its mDNS records are the speakers' own
`_bangolufsen._tcp`, `_speakerlink._tcp`, `_googlecast._tcp` and `_googlezone._tcp`
services.

### 2.1 `_beocore._tcp` (port 5222)

This is the primary discovery service. In live sessions the speaker connected to
the advertised port (5222) after it saw this record (live test, 2026-12-01). The TXT
keys below are the ones the library publishes (code-derived); a live scan of a
Beosound Level on 2026-11-30 (firmware 6.5.0.26) showed the same keys.

```
Service name: {JID}
Service type: _beocore._tcp
Port:         5222
TXT records:
  ver=dSsQBJenapvOryzvtU90IM7SI+o=
  txtvers=1
  spotify=1
  renderDelayMs=0
  node=beocore
  name={friendly_name}
  jid={JID}
  hash=sha-1
  connectiontype=WIRELESS
```

The `ver` field has the form of an XEP-0115 Entity Capabilities verification
string (base64 of 20 bytes). The library advertises the value
`dSsQBJenapvOryzvtU90IM7SI+o=`, which its source records as observed verbatim in
announcements of a Beosound Level and a Beosound Emerge. Whether speakers compare
it with the features returned in disco#info is untested (see Open Questions).

The `renderDelayMs` field carries a render delay in milliseconds. A live scan of a
Beosound Level on 2026-11-30 (firmware 6.5.0.26) showed `renderDelayMs=12`. The
library advertises 0 and sessions with that value worked (code-derived; live test,
2026-12-01). A Beosound Emerge 2738 advertised `renderDelayMs=17` in a live
`avahi-browse` on 2026-12-04 (firmware 6.5.0.26). What a speaker uses the value
for is open (see [rtp-bede.md](rtp-bede.md#render-delay-compensation)).

### 2.2 `_bangolufsen._tcp` (port 80)

This secondary service provides REST API discoverability and device metadata. The
library publishes it with the instance name `{friendly_name}-{run_id}` (shown
below) and no `jid` TXT key, with both its avahi and its mdns-sd backend
(code-derived; both backends were compared on the wire on 2026-12-09, see
[mdns-services.md](mdns-services.md#which-advertised-fields-a-speaker-reads)). The
speakers in the reference capture publish the same service type on port 80 under
instance names of the form `Beosound-<product name>-<serial>`
(`Beosound-Level-12345678` and `Beosound-Emerge-87654321` after redaction).

```
Service name: {friendly_name}-{run_id}
Service type: _bangolufsen._tcp
Port:         80
TXT records:
  wa=00:00:00:00:00:01
  ua=00:00:00:00:00:02
  tn={model_number}
  sr=s
  sn={serial_number}
  pp=0
  in={item_number}
  hr=g
  fv=6.2.0.44
  fn={friendly_name}
  fb=rel
  ea=00:00:00:00:00:03
  cf=0
  bu=/api/v1/
  ba=00:00:00:00:00:04
```

The speakers' own records in the capture carry the same TXT keys plus `pt` (a
timestamp, `2000-01-01T00:00:00Z` in the capture). Key fields: `fn` (friendly name),
`fv` (firmware version, `6.2.0.44` in the capture) and `bu` (REST API base URI,
`/api/v1/` in the capture). Whether a speaker needs this second service in order
to connect is untested (see Open Questions).

### 2.3 JID Format

All Beocore addressing uses JIDs (Jabber IDs) in the format:

```
{model}.{item_number}.{serial}@products.bang-olufsen.com
```

Examples:
- Beosound Level: `6476.0000001.12345678@products.bang-olufsen.com`
- Beosound Emerge: `2738.0000001.87654321@products.bang-olufsen.com`
- Library (synthetic): `9999.0000001.{run_id}@products.bang-olufsen.com`, where
  `run_id` is the Unix time in seconds modulo 100,000,000 (code-derived)

The Level and Emerge examples are the JIDs in the `from` and `to` attributes of
the capture's stanzas (frame 183), with the item number and serial replaced by
placeholders of the same length (identifiers are redacted).

The library uses the JID of its `_beocore._tcp` record as the `from` attribute of
all its XMPP stanzas (code-derived).

### 2.4 Avahi example

The library's avahi backend publishes the two services with
`avahi-publish-service`. `beo-stream` uses it, and `Session` does too when
avahi-daemon is reachable (code-derived); this is the equivalent command line:

```bash
avahi-publish-service \
  "${JID}" \
  "_beocore._tcp" \
  "5222" \
  "ver=dSsQBJenapvOryzvtU90IM7SI+o=" \
  "txtvers=1" \
  "spotify=1" \
  "renderDelayMs=0" \
  "node=beocore" \
  "name=${NAME}" \
  "jid=${JID}" \
  "hash=sha-1" \
  "connectiontype=WIRELESS"

avahi-publish-service \
  "${NAME}-${RUN_ID}" \
  "_bangolufsen._tcp" \
  "80" \
  "fn=${NAME}" \
  "fv=6.2.0.44" \
  "bu=/api/v1/" \
  "sn=${SERIAL}" \
  "tn=${MODEL}"
```

---

### 2.5 SPTP Responder (port 3195)

The library starts its SPTP responder before the XMPP handshake and after the PTP
master (step order AdvertiseMdns, InitClock, StartPtp, StartSptp, StartXmpp,
StartHeartbeat, StartRtp; code-derived, and the log of the 2026-12-01 hardware
runs shows this order). The library publishes the mDNS services *before* the SPTP
responder starts; mDNS publication is **not** what makes a speaker send PTP (see
the hardware record below). Whether a speaker checks SPTP connectivity before it
sends `session-request` is not shown: in a successful run on 2026-12-01 the Level
sent its `session-request` 68 ms before its first SPTP Delay_Req (live test, debug
record of the missing session-request). Whether the responder must already be
running at that point is untested (see Open Questions).

**Hardware record (live test, 2026-12-01; firmware not recorded for this run, both
speakers advertised 6.5.0.26 on 2026-11-30):** passive `tcpdump` of UDP to
224.0.0.107 on the same WLAN, 60 s per run, nothing sent by the host.

| Run | Devices on LAN | Host mDNS advertisement | PTP packets (60 s) | Sender |
|-----|----------------|-------------------------|--------------------|--------|
| a | Beosound Level and Beosound Emerge, both `networkStandby`, no session | none | 250 (ports 3319 and 3320) | Emerge only; the Level sent none |
| b1 | Beosound Level only, `networkStandby` | none | 174 | Level |
| b2 | Beosound Level only, `networkStandby` | `_beocore._tcp` + `_bangolufsen._tcp`, no session | 178 | Level (unchanged from b1) |

- A Level (6476) alone on the LAN sends PTP in network standby without any
  multiroom peer and without our mDNS advertisement. The earlier claim that
  PTP transmission depends on a multiroom peer being visible is refuted for
  the Level.
- With two speakers present, exactly one device sent PTP; the other stayed
  silent. In the reference capture the sending speaker is the grandmaster: its
  Announce names its own clock identity as grandmaster (priority1 126), and the
  other speaker sends only Delay_Req. Whether the single sender of the 2026-12-01
  runs was also the grandmaster was not checked. What decides which speaker wins
  is an open question in [ptp-clock.md](ptp-clock.md#open-questions).
- **Open:** the Emerge (2738) alone, other models and other firmware versions
  are untested. Do not generalise beyond the Level.

### 2.6 Speaker JID Resolution

Before sending `ConnectRequest` (Section 5), the library needs the speaker's real
JID, because the `to` attribute of the ConnectRequest carries it (capture, frame
183). The library obtains it through the REST API (code-derived; the response
carries `friendlyName` and `jid`, see [TESTING.md](https://github.com/stiefenm/beo-mozart-protocol/blob/main/TESTING.md)):

```
GET http://{speaker_ip}/api/v1/beolink/self
→ {"friendlyName":"Study","jid":"2738.0000001.87654321@products.bang-olufsen.com"}
```

The `friendlyName` in the example is an illustrative value.

### 2.7 mDNS Implementation Note

`beo-stream` and `Session` select the backend with `MdnsBackend::Auto`: they
prefer `avahi-publish-service` when it is on `PATH` and avahi-daemon's socket
accepts a connection, and use the mdns-sd library otherwise or when the
publishers exit right after their start (code-derived). An mdns-sd-registered
service works only if it carries addresses: an
mdns-sd service registered with an empty address set is never announced, which
kept the library's mdns-sd advertisement invisible until the fix of 2026-12-01 (see
[mdns-services.md](mdns-services.md), sections "Alternative: mdns-sd" and
"Platform Limitation"). After the fix a session completed with the mdns-sd
fallback on 2026-12-01 (live test, avahi hidden). Both backends publish the same
instance names, ports and TXT pairs in the same order. On 2026-12-09 (live test,
firmware 6.5.0.26) the Beosound Level 6476 and the Beosound Emerge 2738 each
connected inbound and sent `session-request` in 2 of 2 runs with the avahi
backend and in 2 of 2 runs with the mdns-sd backend. The backends still differ in
the SRV target host, the address records, the number of announcements, the
`_services._dns-sd._udp.local` records and the withdrawal mechanics; the reasons
are in [mdns-services.md](mdns-services.md#which-advertised-fields-a-speaker-reads).
Whether speakers treat the two differently in some other way is not shown by
these runs.

---

## 3. Inbound Connection (Speaker -> Leader)

After mDNS discovery, the speaker opens a TCP connection to the leader on port
5222 (live test, 2026-12-01). In the reference capture this connection already
exists. It carries the speaker's `_notification-subscribe` and `session-request`,
the leader's answers to both, and the leader's volume queries (frames 186-212).
The stanzas in Sections 3.1 to 3.6 are the exchange the library expects and
sends (code-derived; stanza ids are examples); the capture does not contain
them.

### 3.1 Speaker sends stream:stream

```xml
<stream:stream xmlns="jabber:client" version="1.0"
  xmlns:stream="http://etherx.jabber.org/streams"
  from="{speaker_jid}" to="{leader_jid}">
```

### 3.2 Leader mirrors stream:stream

The library responds with a bare `<stream:stream>` tag (code-derived) and speakers
proceeded with the handshake in live sessions (2026-12-01). The crate's source
documents the constraints below as ones B&O speakers enforce; no retained capture
or dated test shows what a speaker does on a deviating header (see Open Questions).

**Sent by the library** (speaker proceeds with disco#info):
```xml
<stream:stream xmlns="jabber:client" version="1.0"
  xmlns:stream="http://etherx.jabber.org/streams"
  from="{leader_jid}" to="{speaker_jid}">
```

**Not sent by the library** (documented in the crate's source as rejected by speakers; untested here):
```xml
<?xml version='1.0'?><stream:stream from="..." to="..." id="..."
  xmlns="jabber:client" xmlns:stream="http://etherx.jabber.org/streams"
  version="1.0"><stream:features/>
```

The library follows these rules (code-derived):
- No `<?xml version='1.0'?>` declaration
- No `<stream:features>` element
- No `id` attribute
- Attribute order: `xmlns`, `version`, `xmlns:stream`, `from`, `to`

### 3.3 Speaker sends disco#info request

```xml
<iq id="1" to="{leader_jid}" from="{speaker_jid}" type="get">
  <query xmlns="http://jabber.org/protocol/disco#info"/>
</iq>
```

### 3.4 Leader responds with disco#info result

```xml
<iq id="1" to="{speaker_jid}" from="{leader_jid}" type="result">
  <query xmlns="http://jabber.org/protocol/disco#info">
    <identity category="client" name="{leader_name}" type="product"/>
    <feature var="beocore.player.1"/>
    <feature var="beocore.notifications.1"/>
    <feature var="beocore.tunnel.1"/>
    <feature var="beocore.product.1"/>
    <feature var="beocore.configuration.1"/>
    <feature var="beocore.leaderless.1"/>
    <feature var="beocore.player.2"/>
  </query>
</iq>
```

### 3.5 Speaker sends _notification-unsubscribe

The speaker clears any stale subscriptions from a previous session:

```xml
<iq id="2" to="{leader_jid}" from="{speaker_jid}" type="set">
  <_notification-unsubscribe xmlns="beocore.notifications.1"/>
</iq>
```

### 3.6 Leader acknowledges unsubscribe

```xml
<iq id="2" to="{speaker_jid}" from="{leader_jid}" type="result">
  <_notification-unsubscribe xmlns="beocore.notifications.1"/>
</iq>
```

### 3.7 Non-Target Speaker Handling

In a multi-speaker network, a speaker other than the target can also open a TCP
connection to port 5222 of the leader: in the live runs of 2026-12-01 the Emerge
connected inbound once or twice per run while the Level was the target (debug
record of the missing session-request). The library handles such non-target
connections as follows (code-derived):

**Protocol:** When a non-target speaker connects, respond with the bare `stream:stream`
open tag (identical format to the target speaker handshake in Section 3.2), but do
not proceed with IQ stanza processing: no disco#info answer, no bidirectional
handshake burst, no session.

```xml
<!-- Non-target: respond with this, then stop -->
<stream:stream xmlns="jabber:client" version="1.0"
  xmlns:stream="http://etherx.jabber.org/streams"
  from="{leader_jid}" to="{non_target_speaker_jid}">
```

**Why the library does this:** its design notes name a retry loop of silent
non-target speakers as the reason. No retained capture or dated test shows that
loop (see Open Questions); the library answers anyway.

**After the response:** The library keeps the non-target connection open and
ignores all further data from it, for at most 300 s of idle time, and holds at
most 32 such connections (code-derived).

**Identifying non-target speakers:** The `from` JID in the incoming `stream:stream`
identifies the connecting speaker. Cross-reference against the intended target JID
to determine whether to proceed with the full handshake or stop after the bare
`stream:stream` response.

See [mdns-services.md](mdns-services.md) for the mDNS discovery mechanism that
triggers these inbound connections.

---

## 4. Bidirectional Handshake

After receiving the speaker's initial stanzas on the inbound connection, the
library sends its own disco#info request, unsubscribe and negotiation-request
**back to the speaker on the same inbound connection** (code-derived). With this
sequence the Level went on to send `_notification-subscribe` and `session-request`
in the live runs of 2026-12-01 (debug record of the missing session-request). The
reference capture does not contain this handshake.

**A/B live test (2026-12-02 and 2026-12-03).** The earlier finding that a speaker
never sends `session-request` without this burst has no retained capture of the
failing case. A dated test now checks it. The library's test-only switch
`BEO_DEBUG_NO_REVERSE_HANDSHAKE=1` (an environment variable of `beo-stream`, no
command-line flag) suppresses the three stanzas below, while the library still
answers the speaker's own disco#info, unsubscribe and negotiation-request. Each
device ran A (burst sent), B (burst suppressed), A, B, A with 10 s of silence at
speaker volume 3, and each run was captured on the wire. In all 10 valid runs the
speaker's inbound stream was addressed to the current JID. In the B runs none of
the three stanzas (ids 100, 101, 102) was on the wire.

| Device, firmware, date | A runs (burst sent) | B runs (burst suppressed) |
|---|---|---|
| Beosound Emerge 2738, 6.5.0.26, 2026-12-02 | 3 of 3: `_notification-subscribe` and `session-request` | 2 of 2: `_notification-subscribe` and `session-request` |
| Beosound Level 6476, 6.5.0.26, 2026-12-03 | 3 of 3: `_notification-subscribe` and `session-request` | 2 of 2: `_notification-subscribe` and `session-request` |

On these two devices and this firmware the speaker therefore sent
`_notification-subscribe` and `session-request` without the burst. In every run,
with or without the burst, the speaker first sent its own disco#info, unsubscribe
and negotiation-request on the inbound stream. The library answered them, and in
the B runs these answers were the only stanzas the library sent on that stream
before `_notification-subscribe`. The library still sends the burst by default.
Whether other models or firmware versions behave the same, and what the burst is
for, is open (see Open Questions).

### 4.1 Leader sends disco#info request to speaker

```xml
<iq id="100" to="{speaker_jid}" from="{leader_jid}" type="get">
  <query xmlns="http://jabber.org/protocol/disco#info"/>
</iq>
```

### 4.2 Leader sends _notification-unsubscribe to speaker

```xml
<iq id="101" to="{speaker_jid}" from="{leader_jid}" type="set">
  <_notification-unsubscribe xmlns="beocore.notifications.1"/>
</iq>
```

### 4.3 Leader sends negotiation-request to speaker (Negotiation Round 1)

> **Negotiation Round 1 — capability/parameter exchange.** This is the leader-initiated
> negotiation during the handshake burst (code-derived). The stanza lists the codecs,
> the RTP header extension and the `fps` element the library offers.

```xml
<iq id="102" to="{speaker_jid}" from="{leader_jid}" type="get">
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

All three stanzas are sent as a single burst. In the live runs of 2026-12-01 the
Level answered the burst, including a negotiation-result (debug record of the
missing session-request).

### 4.4 Speaker responds to leader's disco#info

The speaker answers the disco#info request. The content of its answer is not
recorded in this project's test records.

### 4.5 Speaker responds to leader's negotiation-request

The speaker answers with a negotiation-result. The content of the speaker's own
answer is not recorded in this project's test records. The library's
negotiation-result, sent when the speaker asks for one, is shown in Section 8.2.

---

## 5. Outbound Connection (Leader -> Speaker)

After the inbound handshake, the library opens a second TCP connection to the
speaker on port 5222 (code-derived). In the reference capture both connections
already exist.

### 5.1 Leader sends stream:stream

```xml
<stream:stream xmlns="jabber:client" version="1.0"
  xmlns:stream="http://etherx.jabber.org/streams"
  from="{leader_jid}" to="{speaker_jid}">
```

### 5.2 Speaker responds with stream:stream

The speaker answers with its own `stream:stream` header (live test, 2026-12-01).

### 5.3 ConnectRequest

The leader sends a ConnectRequest on the outbound connection to tell the speaker
which source to play (capture, frame 183; the capture's id is 9):

```xml
<iq id="99" to="{speaker_jid}" from="{leader_jid}" type="set">
  <ConnectRequest xmlns="beocore.player.1">
    <uniqueSourceId>
      <source>{source_type}</source>
      <jid>{leader_jid}</jid>
    </uniqueSourceId>
  </ConnectRequest>
</iq>
```

The `<source>` element identifies the content type. Values with a trace:

| source_type | Description | Evidence |
|-------------|-------------|----------|
| `radio` | B&O Radio | capture, frame 183 |
| `generator` | Tone generator | sent by the library (code-derived) |

Other source types are not documented (see Open Questions).

### 5.4 Speaker responds with connected=1

```xml
<iq id="99" to="{leader_jid}" from="{speaker_jid}" type="result">
  <ConnectRequest xmlns="beocore.player.1">
    <connected>1</connected>
  </ConnectRequest>
</iq>
```

After `connected=1` (capture, frame 185) the speaker sends its notification
subscription on the inbound connection (capture, frame 186, 2 microseconds
after frame 185).

---

## 6. Notification Subscribe and FullStatus

After ConnectRequest succeeds, the speaker subscribes to the leader's status
notifications on the **inbound** connection.

### 6.1 Speaker sends _notification-subscribe

Quoted from the capture (frame 186, whitespace added; the capture's id is 7):

```xml
<iq id="3" to="{leader_jid}" from="{speaker_jid}" type="set">
  <_notification-subscribe xmlns="beocore.notifications.1">
    <_notification-filter>
      <Filter><Filter>
        <includeKindFilter><item>playing</item><item>source</item></includeKindFilter>
        <excludeTypeFilter></excludeTypeFilter>
      </Filter></Filter>
    </_notification-filter>
  </_notification-subscribe>
</iq>
```

### 6.2 Leader responds with FullStatus

The native leader in the reference capture answers with a FullStatus (frames
188-190) holding a SOURCE item with `_capabilities`, a PROGRESS_INFORMATION item, a
VOLUME item, a NOW_PLAYING_NET_RADIO item (for the radio source) and a
SOFTWARE_UPDATE_STATE item. The example below is the library's FullStatus for the
tone generator (code-derived). It has the same items except NOW_PLAYING_NET_RADIO,
and its `_capabilities` also lists an `audioTransport` element (version 2, codec
support for lc3plus and lpcm24) that the native FullStatus in the capture does not
contain. The library sends all of it, and the Level sent `session-request` after it
in the live runs of 2026-12-01. Whether the speaker requires each item or element
was not tested (see Open Questions).

```xml
<iq id="3" to="{speaker_jid}" from="{leader_jid}" type="result">
  <_notification-subscribe xmlns="beocore.notifications.1">
    <FullStatus>
      <status>
        <item>
          <type>SOURCE</type>
          <kind>source</kind>
          <data>
            <primary>{source_type}:{leader_jid}</primary>
            <primaryJid>{leader_jid}</primaryJid>
            <primaryExperience>
              <source>
                <id>{source_type}:{leader_jid}</id>
                <friendlyName>{source_friendly_name}</friendlyName>
                <sourceType><type>{SOURCE_TYPE}</type></sourceType>
                <category>{CATEGORY}</category>
                <inUse>1</inUse>
                <profile></profile>
                <linkable>1</linkable>
                <recommendedIrMapping></recommendedIrMapping>
                <contentProtection>
                  <schemeList><item>NONE</item></schemeList>
                </contentProtection>
                <embeddedBinary>
                  <schemeList></schemeList>
                </embeddedBinary>
                <product>
                  <jid>{leader_jid}</jid>
                  <friendlyName>{leader_name}</friendlyName>
                </product>
              </source>
              <lastUsed>{ISO_8601_TIMESTAMP}</lastUsed>
              <state>play</state>
              <listener></listener>
              <_capabilities>
                <supportedNotifications>
                  <item>
                    <type>SOURCE</type>
                    <kind>source</kind>
                  </item>
                  <item>
                    <type>SOURCE_EXPERIENCE_CHANGED</type>
                    <kind>source</kind>
                  </item>
                  <item>
                    <type>PLAY_QUEUE_CHANGED</type>
                    <kind>playing</kind>
                  </item>
                  <item>
                    <type>NOW_PLAYING_ENDED</type>
                    <kind>playing</kind>
                  </item>
                  <item>
                    <type>STREAMING_STATUS</type>
                    <kind>streaming</kind>
                  </item>
                  <item>
                    <type>PROGRESS_INFORMATION</type>
                    <kind>playing</kind>
                  </item>
                </supportedNotifications>
                <audioTransport version="2">
                  <codecSupport>
                    <codec id="lc3plus"><rate>48000</rate></codec>
                    <codec id="lpcm24"><rate>48000</rate></codec>
                  </codecSupport>
                </audioTransport>
              </_capabilities>
            </primaryExperience>
          </data>
        </item>
        <item>
          <type>PROGRESS_INFORMATION</type>
          <kind>playing</kind>
          <data>
            <state>play</state>
            <position>0</position>
            <seekSupported>0</seekSupported>
          </data>
        </item>
        <item>
          <type>VOLUME</type>
          <kind>renderer</kind>
          <data>
            <speaker>
              <level>30</level>
              <muted>0</muted>
              <range>
                <minimum>0</minimum>
                <maximum>100</maximum>
              </range>
            </speaker>
          </data>
        </item>
        <item>
          <type>SOFTWARE_UPDATE_STATE</type>
          <kind>device</kind>
          <data><state>idle</state></data>
        </item>
      </status>
    </FullStatus>
  </_notification-subscribe>
</iq>
```

### FullStatus field mapping

The SOURCE item's `<sourceType>` and `<category>` values depend on the content type:

| source_type | friendlyName | sourceType.type | category | Evidence |
|-------------|-------------|-----------------|----------|----------|
| `generator` | Tone Generator | `TONE GENERATOR` | `MUSIC` | library (code-derived) |
| `radio` | B&O Radio | `BEO RADIO` | `RADIO` | capture, frame 188 |

In the capture's SOURCE item `<primary>` is `{source_type}:{leader_jid}` (here
`radio:` followed by the Level's JID), `<primaryJid>` is the leader's JID,
`<inUse>` and `<linkable>` are `1`, `<state>` is `play`, and `<_capabilities>` lists
the supported notification types. The library sets the same values. That each of
them is required is untested (see Open Questions).

---

## 7. Session Request

In the reference capture the speaker sends a session-request (frame 191) 8 ms after
the last segment of the FullStatus. It carries the RTP target address and port. The
first RTP packet follows the leader's session result by 1.1 ms (frame 194) and is
addressed to that address and port. Whether audio can start without a
session-request is not tested.

### 7.1 Speaker sends session-request

Quoted from the capture (frame 191; the capture's id is 8, addresses and JIDs are
placeholders):

```xml
<iq id="4" to="{leader_jid}" from="{speaker_jid}" type="get">
  <session-request xmlns="beocore.player.2"
    receiverAddress="{speaker_ip}"
    receiverPort="30000"
    sourceId="{source_type}"/>
</iq>
```

The `receiverAddress` is the address that receives the RTP packets in the capture
(the destination of all 7,042 RTP packets). The `receiverPort` is 30000 in the
capture. The `sourceId` is the bare source type, `radio` in the capture, without a
JID. The request is `type="get"`.

### 7.2 Leader responds with session-ack

```xml
<iq id="4" to="{speaker_jid}" from="{leader_jid}" type="result">
  <session xmlns="beocore.player.2"
    id="{session_id}"
    maxFeedbackInterval="0"/>
</iq>
```

In the capture (frame 193) the session `id` is the speaker's JID, an underscore and
the id of the session-request (`{speaker_jid}_8`), and `maxFeedbackInterval` is 0.
The `connectionId` of the later Disconnect (Section 12) is this session id.

### 7.3 Leader sends volume queries

Immediately after the session-ack, the leader queries the speaker's volume state:

```xml
<iq id="5" to="{speaker_jid}" from="{leader_jid}" type="set">
  <GetVolume xmlns="beocore.product.1"/>
</iq>
<iq id="6" to="{speaker_jid}" from="{leader_jid}" type="set">
  <GetVolumeMuted xmlns="beocore.product.1"/>
</iq>
<iq id="7" to="{speaker_jid}" from="{leader_jid}" type="set">
  <GetVolumeRange xmlns="beocore.product.1"/>
</iq>
```

In the capture all three queries are in the same TCP segment as the session result
(frame 193), on the inbound connection.

---

## 8. Codec Negotiation

The reference capture contains no negotiation-request and no negotiation-result
(its XMPP payloads hold none). The stanzas in this section are the ones the library
builds (`build_negotiation_request` and `build_negotiation_result` in
`crates/beo-mozart/src/xmpp.rs`, code-derived). In the live runs of 2026-12-01 the
Level sent a negotiation-request and the library answered it with the
negotiation-result below, and the session went on to `session-request` (debug
record of the missing session-request; firmware not recorded, the Level advertised
6.5.0.26 on 2026-11-30). How many negotiation rounds a speaker needs, in which
order they come relative to the session-request, and which connection carries
the speaker's own request are not shown by the capture (see Open Questions).

### 8.1 Negotiation-request

```xml
<iq id="8" to="{leader_jid}" from="{speaker_jid}" type="get">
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

This is the form the library sends during its handshake burst (Section 4.3). The
library has a second form that adds `<ip>` and `<ssrc>` elements (code-derived).

Fields:
- `<fps/>` — meaning not determined (see Open Questions)
- `<header>` — RTP header extension URN. The RTP packets in the capture use the
  one-byte extension profile 0xBEDE with extension ID 1 (see [rtp-bede.md](rtp-bede.md))
- `<codec id="lc3plus">` — LC3plus at 48 kHz; all 7,042 RTP packets in the capture
  have payload type 97
- `<codec id="lpcm24">` — Linear PCM 24-bit at 48 kHz; payload type 96 is not seen
  in the capture
- `<sptp/>` — SPTP marker; SPTP runs on UDP 3195 in the capture

### 8.2 Leader responds with negotiation-result

```xml
<iq id="8" to="{speaker_jid}" from="{leader_jid}" type="result">
  <negotiation-result xmlns="beocore.player.2">
    <streaming-v2>
      <rtp ssrc="{leader_ssrc}" port="30000">
        <header id="1" urn="urn:ietf:params:rtp-hdrext:toffset"/>
        <payload id="96" codec="lpcm24" rate="48000"/>
        <payload id="97" codec="lc3plus" rate="48000"/>
      </rtp>
      <sptp port="3195"/>
    </streaming-v2>
  </negotiation-result>
</iq>
```

This is the library's result (code-derived; its tests check these attributes).

Fields:
- `ssrc` — the SSRC the library puts in its RTP packets, written as a decimal number
- `port="30000"` — the library sends 30000. The native leader's RTP packets in the
  capture have source port 48088, so the meaning of this attribute is not
  determined (see Open Questions)
- `<header id="1">` — RTP extension ID 1, the ID used in the capture's RTP packets
- `<payload id="96">` — payload type 96 offered for LPCM 24-bit (not seen in the capture)
- `<payload id="97">` — payload type 97 for LC3plus (the only payload type in the capture)
- `<sptp port="3195"/>` — SPTP on UDP port 3195 (the port used in the capture)

---

## 9. XMPP Namespaces

Namespaces and the stanzas seen under them in the reference capture (frames 183-8007):

| Namespace | Stanzas in the capture | Other stanzas |
|-----------|------------------------|---------------|
| `beocore.player.1` | ConnectRequest, Disconnect | none |
| `beocore.player.2` | session-request, session | negotiation-request, negotiation-result (library, Section 8) |
| `beocore.notifications.1` | _notification-subscribe, _notification-unsubscribe, _notification (PROGRESS_INFORMATION), FullStatus | none |
| `beocore.product.1` | GetVolume, GetVolumeMuted, GetVolumeRange | none |
| `beocore.configuration.1` | none | listed in the library's disco#info answer (Section 3.4) |
| `beocore.tunnel.1` | none | listed in the library's disco#info answer |
| `beocore.leaderless.1` | none | listed in the library's disco#info answer |
| `http://jabber.org/protocol/disco#info` | none | `query` in the library's disco#info exchange (Sections 3.3, 3.4, 4.1) |

The purposes of `beocore.configuration.1`, `beocore.tunnel.1` and
`beocore.leaderless.1` are not known (see Open Questions).

---

## 10. Volume IQ Handling

The leader queries and the speaker responds with volume state. In the capture the
three queries use `type="set"` (not `type="get"`) and the speaker answers each with
`type="result"` (frames 193, 196 and 212). The ids in the examples are illustrative;
the capture's are 10, 11 and 12. The values in the responses are the capture's:
volume 40, not muted, range 0 to 90.

### 10.1 GetVolume

Request:
```xml
<iq id="5" to="{speaker_jid}" from="{leader_jid}" type="set">
  <GetVolume xmlns="beocore.product.1"/>
</iq>
```

Response:
```xml
<iq id="5" to="{leader_jid}" from="{speaker_jid}" type="result">
  <GetVolume xmlns="beocore.product.1">
    <volume>40</volume>
  </GetVolume>
</iq>
```

### 10.2 GetVolumeMuted

Request:
```xml
<iq id="6" to="{speaker_jid}" from="{leader_jid}" type="set">
  <GetVolumeMuted xmlns="beocore.product.1"/>
</iq>
```

Response:
```xml
<iq id="6" to="{leader_jid}" from="{speaker_jid}" type="result">
  <GetVolumeMuted xmlns="beocore.product.1">
    <muted>0</muted>
  </GetVolumeMuted>
</iq>
```

### 10.3 GetVolumeRange

Request:
```xml
<iq id="7" to="{speaker_jid}" from="{leader_jid}" type="set">
  <GetVolumeRange xmlns="beocore.product.1"/>
</iq>
```

Response:
```xml
<iq id="7" to="{leader_jid}" from="{speaker_jid}" type="result">
  <GetVolumeRange xmlns="beocore.product.1">
    <range>
      <minimum>0</minimum>
      <maximum>90</maximum>
    </range>
  </GetVolumeRange>
</iq>
```

---

## 11. PROGRESS_INFORMATION Notifications

During the session the leader sends progress notifications to the speaker on the
**outbound** connection. These are XMPP `<message>` stanzas (not IQ). The capture
holds 56 of them; the first follows the session result by 0.36 s. The median interval is
1.00 s, the shortest 0.41 s and the longest 17.62 s. Quoted from the capture
(JIDs are placeholders):

```xml
<message to="{speaker_jid}" from="{leader_jid}">
  <body>
    <_notification xmlns="beocore.notifications.1">
      <NOTIFICATION>
        <type>PROGRESS_INFORMATION</type>
        <kind>playing</kind>
        <data>
          <state>play</state>
          <position>{seconds_elapsed}</position>
          <totalDuration>0</totalDuration>
          <playQueueId>radio</playQueueId>
        </data>
      </NOTIFICATION>
    </_notification>
  </body>
</message>
```

Fields:
- `<state>` — `play` in 55 messages and `pause` in one (the capture's pause)
- `<position>` — playback position in whole seconds: 15 in the first message and
  69 in the last; the pause message repeats the previous value, 49
- `<totalDuration>` — 0 in all 56 messages (the source is a radio stream)
- `<playQueueId>` — `radio` in all 56 messages

---

## 12. Disconnect Flow

In the reference capture the listener sends the Disconnect (frame 8001) on the
**inbound** connection, the one the speaker opened to leader:5222, and the leader
answers with a result (frame 8004). The Disconnect uses the `beocore.player.1`
namespace and its `connectionId` is the session id from the session result of
Section 7.2. The leader's own Disconnect at the end of a session is in Sections 19
and 20.4.

### 12.1 Speaker sends Disconnect

Quoted from the capture (frame 8001; the capture's id is 9):

```xml
<iq id="999" to="{leader_jid}" from="{speaker_jid}" type="set">
  <Disconnect xmlns="beocore.player.1">
    <connectionId>{session_id}</connectionId>
  </Disconnect>
</iq>
```

### 12.2 Leader acknowledges Disconnect

```xml
<iq id="999" to="{speaker_jid}" from="{leader_jid}" type="result">
  <Disconnect xmlns="beocore.player.1"></Disconnect>
</iq>
```

What the capture shows around the Disconnect (frame 8001):
- The last RTP packet follows it by 5 ms (frame 8002).
- The last SPTP packet precedes it by 0.81 s, so SPTP had already stopped.
- The last heartbeat byte precedes it by 1.64 s; the leader closes the heartbeat
  connection with a FIN 9 ms after the Disconnect (frame 8005).
- The speaker then sends `_notification-unsubscribe` on the inbound connection
  (frame 8006) and the leader answers with a result (frame 8007).
- Neither XMPP connection is closed in the 17 s of capture that follow.

In the library's live test (Section 12.3) the leader also stops sending RTP after
the Disconnect and the session ends with `Ok`.

### 12.3 REST-triggered leave

A Beolink leave is triggered by calling the REST API on the **listener** (not the
leader):

```
POST http://{speaker_ip}/api/v1/beolink/leave
```

In the live test below this made the speaker send a Disconnect on the XMPP
connection. Whether the speaker stops accepting RTP at that moment was not
measured. The capture does not record what triggered its Disconnect.

Hardware record (live test, Beosound Level, 2026-12-01): with a session streaming
silence from the leader, `POST /api/v1/beolink/leave` on the Level answered HTTP
202. The speaker's `Disconnect` (`type="set"`, `beocore.player.1`) arrived on the
*inbound* connection (speaker's ephemeral port to leader:5222), before the REST
call was recorded as returned (the trigger line in the run notes is stamped 4 ms
after the Disconnect was logged). The leader answered with the `type="result"` Disconnect and closed its
side of that connection with `</stream:stream>` and FIN, and sent no Disconnect of
its own; the session ended with `Ok` before the end of the source. The speaker sent
one more stanza on that connection 6 ms later (`_notification-unsubscribe`,
`type="set"`), which the leader's host reset because its side was already closed.
About 60 ms after the Disconnect the speaker began opening new connections to
leader:5222 at growing intervals (four attempts in the next 0.8 s, each answered
with a TCP reset). The leader closed its outbound connection about
200 ms after the Disconnect (`</stream:stream>` and FIN); the speaker answered
with FIN 8 ms later. The capture ends 0.8 s after the Disconnect, shorter than
planned, so nothing later is recorded. This was the first run after a reboot of the
Level. `PUT /api/v1/state/standby` was not tried in this run; in an earlier attempt
it was sent only after that run had already failed (HTTP 200, volume reset to 40),
so this run did not show whether standby produces an XMPP Disconnect; Section 20.4
does.

---

## 13. Heartbeat (Port 1234)

See [heartbeat.md](heartbeat.md) for protocol details. In the reference capture
the leader connects to `{speaker_ip}:1234` 0.07 s after the ConnectRequest and
sends a single `0x0A` byte every 5 seconds: 15 bytes with intervals of 4.98 s to
5.02 s. The first byte follows the session result by 0.06 s, the last precedes the
Disconnect by 1.64 s, and the leader closes the connection 9 ms after the
Disconnect.

What the speaker does with the heartbeat is not determined (see Open Questions
and heartbeat.md). heartbeat.md records sessions that worked without it in live
testing (date and firmware not recorded there).

---

## 14. Failure Modes Seen in Live Tests

The two entries below come from live runs on 2026-12-01 against a Beosound Level
(firmware not recorded; the Level advertised 6.5.0.26 on 2026-11-30). Failure
modes that appear only in development notes, without a retained capture or dated
test, are listed in [Open Questions](#open-questions): an incomplete FullStatus,
an XML declaration in the stream header, a session source that differs between
FullStatus and ConnectRequest, and an SPTP clock epoch far from the speaker's.
The reverse handshake is not among them: in the A/B test of Section 4, leaving it
out did not prevent `session-request`.

### ConnectRequest answered but no session-request

**Symptom:** ConnectRequest succeeds (returns `<connected>1</connected>`), but
speaker never sends session-request.

**Observation:** In the successful run with a packet capture, the inbound connection's `stream:stream` header
carried a `to` attribute equal to the JID that the ConnectRequest names. In the failing
runs the speaker's inbound connections were addressed to JIDs of earlier runs. Whether
the speaker requires the `to` attribute to match the ConnectRequest JID is not known
(see [mdns-services.md](mdns-services.md), Open Questions). The next entry describes a
case where the match was missing.

### Stale per-run mDNS entries in the speaker -> no session-request

**Symptom:** Speaker connects inbound and the mutual handshake completes, the
ConnectRequest returns `<connected>1</connected>`, but no `_notification-subscribe`
and no `session-request` arrive; the leader times out after 60 s. The inbound
`stream:stream` headers of the speaker carry `to=` the JID of an *earlier* run, not
the current one. On our outbound connection the speaker itself sends disco#info
(id 0), unsubscribe (id 1) and negotiation-request (id 2) for the current JID,
which are answered, and then nothing follows.

**Probable cause (correlational):** A leader that generates a new JID per run, and
therefore a new `_beocore._tcp` instance name, and does not withdraw its mDNS advertisement on exit
leaves one entry per run in the speaker's cache. The PTR and TXT records carry a TTL
of 4500 s, so such an entry can stay for up to 75 minutes (see
[mdns-services.md](mdns-services.md), "Withdraw on exit"). The speaker keeps
reconnecting to every cached peer, including peers whose process is gone (retries
at growing intervals up to 5 s), and in the failing runs connected only to those.
With no stale entries the speaker's first inbound connection followed our first
announcement by 63 ms.

In the failing runs examined at packet level the speaker's inbound streams were
addressed to earlier JIDs. Whether the speaker requires that address to match the ConnectRequest JID, and
whether the cached entries are what keeps it from using the fresh one, is unknown.

**Mitigation (effect on the speaker's cache not verified at packet level):** Send
goodbye records for both services before the process exits. The library does this
since 2026-12-01 (`MdnsAdvertisement` drop). Whether the speaker honours the goodbyes
as TTL 0 is open (see mdns-services.md, Open Questions). The mitigation does not
repair entries that are already cached; rebooting the speaker cleared them.

Hardware record (live test, Beosound Level, 2026-12-01): on the build without
withdrawal, two session runs failed with this signature (the second about two
minutes after the first), and so did a run of the withdrawal build while entries of
earlier runs were still cached. From a clean cache the withdrawal build completed
three back-to-back runs (5 s apart, no reboot), each with one inbound connection
addressed to the current JID, while the build without withdrawal completed the
first run and failed the second. The sample is small, and the rule by which the
Level prefers an old JID, whether it honours goodbye records as TTL 0, and the
case of a killed process are open (see mdns-services.md, Open Questions).

---

## 15. Complete Stanza Sequence Diagram

The diagram shows the stanza sequence with the two TCP connections as separate
participants. Messages marked `[C]` are in the reference capture. Messages marked `[K]`
are what the library sends or expects (code-derived) and are not in the capture,
which starts after both connections were open (Section 1).

```mermaid
sequenceDiagram
    participant L as Leader
    participant SI as Inbound :5222
    participant SO as Outbound :5222
    participant S as Speaker

    Note over S,SI: Speaker initiates TCP to leader:5222 (inbound connection) [K]
    S->>SI: stream:stream (from=speaker, to=leader) [K]
    SI->>S: stream:stream (bare, no XML decl, no features, no id attr) [K]

    S->>SI: IQ get: disco#info [K]
    SI->>S: IQ result: disco#info (7 beocore features) [K]
    S->>SI: IQ set: _notification-unsubscribe [K]
    SI->>S: IQ result: _notification-unsubscribe [K]

    Note over L,SI: Leader's burst on the inbound connection [K]
    par Leader sends 3 stanzas as burst (inbound, :5222)
        L->>SI: IQ get: disco#info [K]
    and
        L->>SI: IQ set: _notification-unsubscribe [K]
    and
        L->>SI: IQ get: negotiation-request (fps, rtp, sptp) [K]
    end

    Note over L,SO: Leader initiates TCP to speaker:5222 (outbound connection) [K]
    L->>SO: stream:stream (from=leader, to=speaker) [K]
    SO->>L: stream:stream (mirrored) [K]

    L->>SO: IQ set: ConnectRequest (source, jid) [C]
    SO->>L: IQ result: connected=1 [C]

    S->>SI: IQ set: _notification-subscribe [C]
    SI->>S: IQ result: FullStatus (SOURCE, PROGRESS, VOLUME, ...) [C]

    S->>SI: IQ get: session-request (receiverAddress, receiverPort=30000) [C]
    SI->>S: IQ result: session (id, maxFeedbackInterval=0) [C]
    SI->>S: IQ set: GetVolume, GetVolumeMuted, GetVolumeRange (same segment as the result) [C]
    S->>SI: IQ result: volume, muted, range [C]

    Note over L,S: Negotiation-request and negotiation-result: library sessions, order not shown [K]

    Note over L,S: Audio session begins
    L->>S: RTP audio UDP to receiverAddress:30000 (1.1 ms after the session result) [C]
    S->>L: SPTP Delay_Req UDP :3195, leader answers Sync + Follow_Up [C]
    L->>SO: message: PROGRESS_INFORMATION about every 1 s (outbound, :5222) [C]
    L->>S: heartbeat byte 0x0A every 5 s to speaker:1234 [C]

    Note over L,S: Teardown
    S->>SI: IQ set: Disconnect (inbound, :5222) [C]
    SI->>S: IQ result: Disconnect [C]
    S->>SI: IQ set: _notification-unsubscribe, leader answers result [C]
```

---

## 16. Implementation Notes

The reference capture is a native session between a Beosound Level (6476, leader)
and a Beosound Emerge (2738, listener), both on firmware 6.2.0.44. The
compatibility matrix ([COMPATIBILITY.md](https://github.com/stiefenm/beo-mozart-protocol/blob/main/COMPATIBILITY.md)) lists both devices
with the firmware of each source ("pcap + live", maintainer testing); audible output
is recorded for the Level only. The library's sessions with a Level as target are described in the
sections above with their dates.

---

## 17. Multi-Speaker Operation

The reference capture holds one leader and one listener. No capture or dated test
of a session with more than one listener is retained, so how a leader manages
several listeners, whether their XMPP, RTP and heartbeat connections are
independent, and how closely the speakers play in sync are not documented here.
These questions are listed in [Open Questions](#open-questions).

What the capture shows for the one listener: it sends its own session-request with
its own `receiverAddress`, and the session id contains its JID (Section 7). The
leader sends the RTP packets to that address, and opens its own heartbeat
connection to that speaker.

---

## 18. Session-Start Timing

The milestone, step, first-sound and session-path tables of this section
describe the start as it was measured on 2026-12-09, with three fixed waits in
the code. The defaults of all three waits were changed on 2026-12-15, after A/B
runs on 2026-12-14 and 2026-12-15; the A/B results, the two new marks and the
times with the current defaults are in
[Shorter start](#shorter-start-2026-12-14-and-2026-12-15) at the end of the
section.

**Scope (live test, 2026-12-09, UTC).** Beosound Emerge 2738 and Beosound Level
6476, both reporting firmware 6.5.0.26 (`X-Mozart-Version`), one Linux host on the
same WLAN as the speakers. The runs used `beo-stream` (reporting version 0.2.1,
built from the unreleased code that contains the mDNS alignment of the same day,
see [mdns-services.md](mdns-services.md#which-advertised-fields-a-speaker-reads))
with the avahi backend, `--timing-json`, a 2000 ms preroll (the `beo-stream`
default at the time; the default is 3000 ms now) and 15 s of
mono silence as input (`pipe`). Runs per speaker: 5 of 5 valid from the
idle-and-on state, 5 of 5 valid from network standby (0 aborted), 2 runs of the
library's `Session` example and 3 microphone runs. A run counts as valid when it
completed, the speaker sent `session-request`, the first RTP packet was sent, and
no process or XMPP listener of the run was left. Every run has its own packet
capture. In two idle-on runs per speaker the `session_request_received` and
`first_rtp_packet` marks matched the capture within 1 ms.

Times are seconds from the start of the run, the moment `beo-stream` has the
speaker's address and begins its first step (the REST JID lookup). The marks and
steps are those of `beo_mozart::timing` and `beo-stream --timing` (described in
the [beo-stream documentation](https://github.com/stiefenm/beo-mozart-protocol/blob/main/book/src/tools/beo-stream.md#session-start-timing---timing)).
`rest_playback_started` is the first 100 ms poll of `GET /api/v1/playback/state`
that reads `started`: the speaker's own playback state, not audible sound (see
[First sound](#first-sound) below).

**Start states.**

- *Idle and on:* power `on`, playback not `started`, volume 3, runs at least 30 s
  apart (10:09 to 10:25 UTC). The first run of each speaker found it in network
  standby; it was woken by `PUT /api/v1/sound/volume/level` and the run started 30 s
  after power read `on`.
- *Network standby:* `PUT /api/v1/state/standby`, then 180 s with no REST call; the
  discovery probe listed the speaker and one `GET /api/v1/state/power` read
  `networkStandby` immediately before every run (13:02 to 13:41 UTC). Volume 40, the
  value the speakers reported in standby (not written by the runs).

### Milestones

Idle and on (5 of 5 runs per speaker):

| Milestone | Emerge min | Emerge median | Emerge max | Level min | Level median | Level max |
|---|---|---|---|---|---|---|
| `session_request_received` | 8.72 | 8.96 | 9.06 | 8.80 | 9.02 | 9.16 |
| `first_rtp_packet` | 8.72 | 8.96 | 9.06 | 8.80 | 9.03 | 9.16 |
| `first_sptp_delay_req` | 8.77 | 9.01 | 9.11 | 8.85 | 9.07 | 9.20 |
| `rest_playback_started` | 9.33 | 9.67 | 9.77 | 9.61 | 9.73 | 9.97 |
| `preroll_end` | 10.72 | 10.96 | 11.06 | 10.80 | 11.03 | 11.16 |

Network standby (5 of 5 valid runs per speaker, 0 aborted):

| Milestone | Emerge min | Emerge median | Emerge max | Level min | Level median | Level max |
|---|---|---|---|---|---|---|
| `session_request_received` | 8.76 | 8.98 | 9.24 | 8.42 | 8.66 | 9.30 |
| `first_rtp_packet` | 8.76 | 8.98 | 9.25 | 8.42 | 8.66 | 9.30 |
| `first_sptp_delay_req` | 8.80 | 9.02 | 9.28 | 8.46 | 8.70 | 9.34 |
| `rest_playback_started` | 9.47 | 9.60 | 9.95 | 9.13 | 9.37 | 9.91 |
| `preroll_end` | 10.76 | 10.98 | 11.25 | 10.42 | 10.66 | 11.30 |

From network standby every run completed and reached `rest_playback_started`
with silence as input, as from the idle-and-on state. The Emerge medians of the
two states differ by 0.02 s (8.96 and 8.98 s to `session_request_received`); the
Level's standby median is 0.36 s lower than its idle-on median (8.66 and 9.02 s).
The ranges overlap in both cases.

### Steps

Median (min to max) in seconds, 5 runs per cell. *Fixed* steps are waits in the
code of `beo-stream` and the library (code-derived); they measured the same in
every run. The other steps are measured. The steps overlap (the speaker can
connect while the outbound delay is still running), so they do not add up to the
total.

| Step | From, to | Kind | Emerge idle-on | Emerge standby | Level idle-on | Level standby |
|---|---|---|---|---|---|---|
| REST JID lookup | start, `speaker_jid_resolved` | measured | 0.02 (0.02 to 0.02) | 0.02 (0.01 to 0.02) | 0.01 (0.01 to 0.02) | 0.01 (0.01 to 0.02) |
| mDNS advertisement | `speaker_jid_resolved`, `mdns_advertised` | measured | 0.31 (0.31 to 0.31) | 0.31 (0.31 to 0.31) | 0.31 (0.31 to 0.32) | 0.31 (0.31 to 0.31) |
| mDNS settle sleep | `mdns_advertised`, `mdns_settle_done` | fixed 1 s (`beo-stream` only) | 1.00 | 1.00 | 1.00 | 1.00 |
| Grandmaster observation | `mdns_settle_done`, `grandmaster_observed` | measured; ends at the first grandmaster Sync, timeout 5 s | 0.59 (0.34 to 0.68) | 0.63 (0.41 to 0.89) | 0.67 (0.43 to 0.80) | 0.31 (0.07 to 0.96) |
| BMCA sleep | `grandmaster_observed`, `bmca_sleep_done` | fixed 2 s | 2.00 | 2.00 | 2.00 | 2.00 |
| XMPP outbound delay | `xmpp_listener_ready`, `xmpp_outbound_delay_done` | fixed 5 s | 5.00 | 5.00 | 5.00 | 5.00 |
| Speaker inbound wait | `xmpp_listener_ready`, `speaker_inbound_connected` | measured | 0.13 (0.10 to 0.33) | 0.33 (0.04 to 3.19) | 0.11 (0.06 to 3.12) | 0.59 (0.07 to 3.04) |
| XMPP handshake | `speaker_inbound_connected`, `session_request_received` | measured | 4.91 (4.71 to 4.92) | 4.69 (1.83 to 4.99) | 4.91 (1.91 to 4.97) | 4.44 (1.98 to 4.95) |
| ConnectRequest to session-request | `connect_request_sent`, `session_request_received` | measured | 0.02 (0.01 to 0.03) | 0.01 (0.01 to 0.01) | 0.01 (0.01 to 0.02) | 0.01 (0.01 to 0.01) |
| First RTP after session-request | `session_request_received`, `first_rtp_packet` | measured | 0.00 | 0.00 | 0.00 | 0.00 |
| First SPTP Delay_Req | `sptp_responder_started`, `first_sptp_delay_req` | measured | 5.09 (5.07 to 5.10) | 5.06 (5.06 to 5.07) | 5.07 (5.07 to 5.08) | 5.06 (5.06 to 5.07) |
| Preroll | `first_rtp_packet`, `preroll_end` | fixed 2 s (the `--preroll-ms` default at the time; 3000 ms now) | 2.00 | 2.00 | 2.00 | 2.00 |
| REST `started` after first RTP | `first_rtp_packet`, `rest_playback_started` | measured | 0.71 (0.51 to 0.71) | 0.71 (0.61 to 0.71) | 0.71 (0.61 to 0.81) | 0.71 (0.61 to 0.71) |

What the tables show, without a cause:

- The three fixed waits before the session request (1 s, 2 s and 5 s) make up
  8.00 s of the 8.72 to 9.16 s from the start to `session_request_received` in the
  idle-on runs. The preroll follows the first RTP packet.
- Apart from the XMPP handshake and the speaker inbound wait, which both overlap
  the 5 s outbound delay, the measured step before the session request with the
  largest median is the grandmaster observation (0.59, 0.63 and 0.67 s in three
  of the four columns; the Level's standby median, 0.31 s, equals that of the
  mDNS advertisement). Its values range from 0.07 to 0.96 s over all 20 runs.
- In every run the session request arrived 0.01 to 0.03 s after the ConnectRequest
  was sent and about 0.02 to 0.05 s after the outbound delay ended. Whether the
  speaker sends it in reaction to the ConnectRequest is not shown.
- The speaker's inbound connection arrived about 3 s after the listener was ready
  in 4 of the 20 runs (Level idle-on 1 of 5, Emerge standby 2 of 5, Level standby
  1 of 5) and 0.04 to 0.68 s after it in the others. The session request did not
  move with it, so the XMPP handshake step is shorter by the same amount in those
  runs.
- `rest_playback_started` followed the first RTP packet by 0.51 to 0.81 s and came
  before the end of the preroll in every run.

### First sound

REST `started` is the speaker's own state report, not the moment sound comes out.
The offset between the two was measured with a microphone on 2026-12-09 (live
test), 3 runs per speaker, in separately labelled runs that are not part of the
tables above: speaker volume 30, a 1 kHz tone at 0.25 of full scale from the first
frame of the input (15 s) instead of silence, idle-and-on start state, the host's
internal microphone (a host microphone, not a phone), the same firmware and
`beo-stream` build.

**Method.** The host records the room. About 3 s after the recording starts it
plays a 40 ms, 3 kHz click on its own audio output and logs the wall-clock time of
the click command; then the `beo-stream` run starts with `--timing-json`.
`tools/mic_onset.py analyze` finds the click and, after it, the first 5 ms window
whose 1 kHz band power is 30 dB above the noise floor of the recording ("first
sound"). It places that window on the host clock through the click and subtracts
the marks of the run's timing record. An audibility gate on every run (1 kHz band
over the noise floor) passed with 47.9 to 55.1 dB.

| Offset of the first sound | Emerge median (min to max), n = 3 | Level median (min to max), n = 3 |
|---|---|---|
| after REST `started` (`rest_playback_started`) | 0.88 (0.88 to 0.93) s | 0.89 (0.87 to 0.94) s |
| after `first_rtp_packet` | 1.59 (1.54 to 1.59) s | 1.58 (1.46 to 1.60) s |
| relative to `preroll_end` (negative = before) | -0.41 (-0.46 to -0.41) s | -0.42 (-0.54 to -0.40) s |
| from the start of the run | 10.54 (10.23 to 10.58) s | 10.89 (10.83 to 11.44) s |

**Precision and bias.** The precision of the click synchronisation was measured,
not assumed: two click-repeat trials of 10 clicks each (one before the first
microphone run, one after the last; `tools/mic_onset.py click-repeat`) gave a
spread of 34.33 ms and 18.52 ms (standard deviation 9.46 ms and 6.25 ms). The
precision stated for the offsets is the larger spread, 34.33 ms. The click path
also has a constant playback latency on the host (player start-up and output
buffer) that the click synchronisation does not cancel and the click-repeat trials
cannot see. It was not measured. It makes the measured audible instant early by
that amount, so every offset in the table is a **lower bound**: the sound came at
least that long after the mark.

**What the first sound is.** In the recordings the first sound is a short burst.
In two calibration recordings (one per speaker), read by eye and not measured, a
gap and then the steady tone followed about 2 s (Emerge) and 3 s (Level) after the
burst. The offsets in the table are those of the burst, not of the steady tone.
What the burst is, and whether it comes the same way at other volumes, from
network standby or on other firmware, is open.

### Session path

The `Session` example (`crates/beo-mozart/examples/session.rs`) drives
`Session::run_with_source`, not the `beo-stream` start path. It ran 2 times per
speaker from the idle-and-on state on 2026-12-09 (live test, 4 of 4 runs exit 0)
with 15 s of the library's silence frame. Its log shows the avahi backend
(`mDNS: using avahi-publish-service`). The two paths differ in more than one
step: the example has no mDNS settle sleep, uses a 3.0 s preroll
(`SessionConfig::preroll_secs` default) instead of the 2.0 s that `beo-stream`
defaulted to at the time (both default to 3.0 s now), takes the speaker JID as
an argument instead of a REST lookup, and does not poll REST (no
`rest_playback_started`). Its times are seconds from just before `Session::new`.
The `beo-stream` column is the idle-on median of the same mark, as context, not as
a before-and-after comparison.

| Mark | Emerge run 1 | Emerge run 2 | Emerge `beo-stream` median | Level run 1 | Level run 2 | Level `beo-stream` median |
|---|---|---|---|---|---|---|
| `mdns_advertised` | 0.313 | 0.313 | 0.33 | 0.314 | 0.314 | 0.33 |
| `grandmaster_observed` | 1.305 | 1.141 | 1.93 | 0.502 | 0.993 | 2.00 |
| `speaker_inbound_connected` | 3.974 | 3.978 | 4.10 | 4.067 | 4.127 | 4.10 |
| `session_request_received` | 8.339 | 8.181 | 8.96 | 7.538 | 8.021 | 9.02 |
| `first_rtp_packet` | 8.340 | 8.183 | 8.96 | 7.540 | 8.022 | 9.03 |
| `preroll_end` | 11.340 | 11.183 | 10.96 | 10.540 | 11.023 | 11.03 |

### Reproduce

Addresses are placeholders. One baseline run, one record per run, and the
aggregation over the runs of one speaker and start state:

```sh
head -c 1440000 /dev/zero | \
    beo-stream --timing --timing-json runs/emerge-idle-on-01.json pipe --ip 192.168.1.10
python3 -I tools/timing_summary.py --label "Emerge idle-on" runs/emerge-idle-on-*.json
```

`head -c 1440000 /dev/zero` is 15 s of 48 kHz mono 16-bit silence. With the
current defaults this run measures the shorter start of the last subsection. To
repeat the conditions of 2026-12-09, set
`BEO_DEBUG_WAIT_VARIANT=outbound=fixed,bmca=fixed,settle=fixed` and pass
`--preroll-ms 2000`; the same holds for the microphone run below. For the
network-standby state, send `PUT /api/v1/state/standby`, wait until
`GET /api/v1/state/power` reads `networkStandby`, then 180 s, and start the run
without another REST write.

One microphone run (the recording must begin with quiet: the noise floor is
taken from its first 0.5 s; the microphone used here produced a start-up
transient, so the first 2.0 s of every recording were cut before the analysis):

```sh
pw-record --rate 48000 --channels 1 --format s16 run.wav &
sleep 3
python3 -I tools/mic_onset.py click --freq 3000 --ms 40 --out click.json
sox -n -t raw -r 48000 -e signed -b 16 -c 1 - synth 15 sine 1000 vol 0.25 | \
    beo-stream --timing-json run.json pipe --ip 192.168.1.10
kill %1
sox run.wav run.trim.wav trim 2.0
python3 -I tools/mic_onset.py analyze --wav run.trim.wav --click-json click.json \
    --click-freq 3000 --threshold-db 30 --timing-json run.json --out run.mic.json
python3 -I tools/timing_summary.py --label "Emerge microphone" runs/*.mic.json
```

The click-repeat trial records ten clicks about 1 s apart in one recording and
runs `python3 -I tools/mic_onset.py click-repeat --wav trials.wav --click-json
c01.json ... c10.json --click-freq 3000 --threshold-db 30 --out repeat.json`.

### Limits

Two models, one firmware (6.5.0.26), one date, one host and one network; 5 runs
per speaker and start state, 2 `Session` runs and 3 microphone runs per speaker.
The idle-on and standby series ran about three hours apart, and the test setup
was moved to another room in between, so five runs per state do not separate an
effect of the start state from the time of day or the room. Network standby was
tested only 180 s after a REST standby entry; no speaker left the WLAN in these
runs (an earlier drop-off of the Level in network standby is recorded in the
[multicast troubleshooting page](https://github.com/stiefenm/beo-mozart-protocol/blob/main/book/src/troubleshooting/multicast.md#open-questions)),
and longer standby periods are untested. Why the grandmaster observation varies,
why the speaker's inbound connection is sometimes about 3 s late, and why the
Level's grandmaster observation was shorter from standby are not shown by these
runs.

### Shorter start (2026-12-14 and 2026-12-15)

**Scope (live tests, 2026-12-14 and 2026-12-15, UTC).** The same two speakers
(Beosound Emerge 2738 and Beosound Level 6476, firmware 6.5.0.26), one Linux
host on the same WLAN. The tables above describe the start as it was on 2026-12-09, with three fixed waits before the
session-request. On these two days the waits were compared in A/B runs and the
defaults of all three were changed, the shortest preroll with a clean start was measured with
a microphone, and a final series of 32 runs timed the start with the defaults
the code now has. Unless a paragraph says otherwise, the runs used the
library's `Session` example (`crates/beo-mozart/examples/session.rs`), not
`beo-stream`. In a *cold* start the example calls `start()` as soon as
`prepare()` returned, and times are milliseconds from just before
`Session::new` (the origin). In a *prepared* start it calls `start()` 30 s
after `prepare()` returned, and times are milliseconds from that call
(`start_called`).

#### The waits before the session-request

| Wait | On 2026-12-09 | Now | Cap | Variants compared | Result |
|---|---|---|---|---|---|
| mDNS settle sleep (`beo-stream` only) | fixed 1 s after the advertisement | not run | none | `fixed`, `none` | `none`: 2 `beo-stream` runs, 2026-12-15 |
| Grandmaster observation | ends on the first Sync heard, timeout 5 s | unchanged | 5 s | none | kept; no run with another timeout |
| Wait after the PTP master started ("BMCA wait") | fixed 2 s | not run | 2 s, in the `event` variant only | `zero`, `event`, `fixed` | `zero`: 18 microphone runs, 2026-12-15 |
| XMPP outbound wait (before our outbound connection and the ConnectRequest) | fixed 5 s | ends when the speaker's handshake on an inbound connection addressed to our JID is done (`speaker_handshake_done`) | 5 s | `event`, `immediate`, `fixed` | `event`: 30 runs, 2026-12-14 |

The variants are selected with the test-only environment variable
`BEO_DEBUG_WAIT_VARIANT`, which the example and `beo-stream` read (see the
[beo-stream documentation](https://github.com/stiefenm/beo-mozart-protocol/blob/main/book/src/tools/beo-stream.md#session-start-timing---timing)).
`outbound=fixed`, `bmca=fixed` and, in `beo-stream`, `settle=fixed` bring the
old waits back for one run. Both results rest on two models with one firmware.
Whether another model or firmware sends the negotiation-request that ends the
outbound wait is open; when it does not, the wait runs to its 5 s cap, which is
the old timing (see [Open Questions](#open-questions)).

**XMPP outbound wait (A/B, 2026-12-14, 17:35 to 18:57 UTC).** Cold starts from
the idle-and-on state, 15 s of silence, speaker volume 3, preroll 3000 ms, the
2 s wait after the PTP master still in place. Thirty runs in three variants:
`fixed` (sleep 5 s, the old behaviour), `event` (end on the speaker's
handshake, at most 5 s) and `immediate` (no wait).

| Variant | Emerge, valid / failed | Level, valid / failed | Emerge, origin to session-request | Level, origin to session-request |
|---|---|---|---|---|
| `fixed` | 5 / 0 | 5 / 1 | 7742.6 (7557.7 to 7874.0) | 7585.7 (7571.7 to 8250.2) |
| `event` | 5 / 0 | 5 / 1 | 4239.5 (4088.7 to 4268.7) | 4085.8 (2795.1 to 4239.8) |
| `immediate` | 0 / 3 | 0 / 5 | no session-request | no session-request |

Median (min to max) in milliseconds over the valid runs. With `event` the
session-request came about 3.5 s earlier on both speakers. In all 10 valid
`event` runs the wait ended on the handshake and not on the cap: 1391.2 ms
(Emerge) and 928.9 ms (Level) after the XMPP listener was ready (medians).
With `immediate` all 8 runs failed to reach a session-request within 60 s. In
7 of them our ConnectRequest went out while no inbound stream from the speaker
was open, the speaker accepted it, and its inbound connection to our current
JID arrived 0.1 to 1.4 s later; in the eighth (Level) no inbound stream to our
current JID was seen. So on these speakers a ConnectRequest sent before the
speaker's inbound handshake was not followed by a session-request, and waiting
for that handshake was enough in the valid runs.

One `event` run and one `fixed` run failed on the Level, both with the symptom
of [Section 14](#14-failure-modes-seen-in-live-tests): every inbound stream the
Level opened was addressed to a JID of an earlier run and none to the JID of
the current run. What makes the Level do this is not established. The rule
that had been fixed before the runs let a variant win only if every one of its
runs reached a session-request; under it no variant won, and the fixed 5 s
would have stayed. `event` was chosen after the data had been seen, because
the failure occurred as often with the old fixed wait on the same speaker
(1 run of 6 each) and therefore does not separate the two variants.

In these runs the speaker's inbound connection came at most 1609 ms after the
listener was ready in the 20 valid `event` and `fixed` runs; on 2026-12-09 it
was about 3 s late in 4 of 20 runs. The session-request came 14.0 ms (Emerge)
and 17.2 ms (Level) after our ConnectRequest (medians of the valid runs), so
the marks show no step between the two that could be shortened; which XMPP
round trips overlap was not analysed in a capture.

**Wait after the PTP master started (A/B, 2026-12-15).** This wait could affect
how the audio starts, so the variants were compared with a microphone (method
below), from the idle-and-on state with a 3000 ms preroll and the outbound
wait on `event`. The variants: `fixed` (sleep 2 s, the old behaviour), `event`
(end on the target speaker's first PTP Delay_Req to our PTP master, at most
2 s) and `zero` (no wait).

A first series (08:34 to 08:53 UTC, speaker volume 25, 15 s of tone, 18 valid
runs) had 4 unclean runs of 9 on the Emerge, spread over all three variants
including the `fixed` control. By the rule fixed before the runs the comparison
was confounded and `fixed` stayed. The measurement was then changed: speaker
volume 30, 25 s of tone, and a clean rule that tolerates a level drop in the
first 5 s of the tone (it is described below). Read again with that rule, the
first series has the same 4 unclean runs. Why the Emerge had unclean runs in
the first series and none in the second is not established.

The second series (09:40 to 10:01 UTC, 3 runs per variant and speaker, the new
rule defined before its first run) had 18 clean runs of 18:

| Variant | Emerge, origin to session-request | Level, origin to session-request | Emerge, first RTP packet to steady tone | Level, first RTP packet to steady tone |
|---|---|---|---|---|
| `fixed` | 4107.1 | 4012.3 | 4734.2 | 4683.2 |
| `event` | 4144.0 | 4156.7 | 4739.3 | 4677.9 |
| `zero` | 1065.9 | 1139.0 | 4727.6 | 4680.8 |

Medians of 3 runs in milliseconds. Without the wait the session-request came
about 3.0 s (Emerge) and 2.9 s (Level) earlier, and the time from the first
RTP packet to the audible steady tone did not depend on the variant (all 18
values: 4724.6 to 4763.6 ms on the Emerge, 4659.6 to 4698.2 ms on the Level).
The `event` variant ran to its 2 s cap in 12 of 12 runs over both series,
because the speaker's first Delay_Req came later than that: 2.0 to 2.1 s
(Emerge) and 4 to 6 s (Level) after the grandmaster observation. So waiting
for that Delay_Req would have changed nothing against the fixed 2 s on these
speakers. `zero` is the result under the changed measurement only; the series
measured with the rule fixed in advance did not decide for it (the comparison
was confounded and `fixed` stayed). It holds for a 3000 ms
preroll; the A/B was not repeated with a shorter one.

**mDNS settle sleep (`beo-stream`, 2026-12-15, 10:01 to 10:04 UTC).** One
`beo-stream` run per speaker without the 1 s sleep (`settle=none`, with
`outbound=event` and `bmca=fixed`, silence, volume 3): both reached the
session-request (2669.5 ms and 4052.8 ms after the start of the run),
completed, and their captures show no gap in the RTP sent. The sleep was
removed on these two runs. The `Session` path never had it (4 runs on
2026-12-09 and every `Session` run since). `beo-stream` with the combination it
now defaults to (`outbound=event`, `bmca=zero`, `settle=none`, preroll
3000 ms) ran once per speaker afterwards (2026-12-15, 17:14 to 17:15 UTC;
`pipe`, 15 s of silence, volume 3, each speaker woken from network standby
about 30 s before the run):

| | Emerge | Level |
|---|---|---|
| Session-request after the start | 1105.4 ms | 1243.9 ms |
| First RTP packet after the start | 1106.6 ms | 1245.1 ms |
| of which REST lookup of the JID | 34.7 ms | 33.0 ms |
| Outbound wait (ended on the speaker's handshake) | 635.0 ms | 158.6 ms |
| Largest gap in the RTP sent (1800 packets) | 11.5 ms | 11.5 ms |

Both runs ran to the end of the input and logged no warning. It is one run per
speaker, with nobody listening and no microphone.

**Grandmaster observation.** Not varied. It ended 23.9 to 966.5 ms after the
mDNS advertisement in 31 of the 32 final runs and after 2531.4 ms in one. The
5 s timeout stays; the largest gap between two multicast Syncs in the
reference capture is 2.00 s ([ptp-clock.md](ptp-clock.md)).

#### Two new marks

`beo_mozart::timing` has 18 marks in all: the 15 of the build measured on
2026-12-09, `start_called` (set at the top of `PreparedSession::start`) and
two new ones:

- `speaker_handshake_done`, set by the XMPP code when it has written our
  negotiation-result in answer to the target speaker's own negotiation-request
  ([Section 8](#8-codec-negotiation)) on an inbound connection whose stream header is addressed to our JID. It is the
  end of the speaker's handshake burst and the event the outbound wait ends on.
- `first_target_delay_req`, set by the PTP master when the first PTP Delay_Req
  from the target speaker's address arrives on UDP 3319. It shows that the
  speaker follows our clock. Nothing in a session start waits for it by
  default (only the test-only `bmca=event` variant does), and it stays unset
  when the speaker sends none before the run ends.

`bmca_sleep_done` and `xmpp_outbound_delay_done` keep their names: the first
now follows the start of the PTP master at once (at most 0.1 ms later in the
32 final runs), the second marks the end of the outbound wait.

The Level's first Delay_Req came 4012.0 to 16017.4 ms after the grandmaster
observation in the 16 final runs (median 4108.7 ms), the Emerge's 1032.7 to
3083.5 ms (median 1942.6 ms). In the Level's 8 cold runs of that series it came
0.46 to 2.81 s after our first content frame had been sent. Why the Level
follows our clock that late, and whether it matters for its sound, is open.

#### Method: the start of our audio

The first sound after a start is the speaker's own short burst (see
[First sound](#first-sound)), so the time of the first sound of any kind is not
the time our audio starts. These runs therefore played a 4000 Hz tone as the
content (`--tone 4000` of the example), recorded the room with a microphone and
aligned the recording to the host clock with a click played on the host
(`tools/mic_onset.py click` and `content`; the constant playback latency of
the click path is not cancelled, so an audible instant is early by it, as on
2026-12-09). Three intervals are read per run:

- **C**: from the first RTP packet to the audible steady tone;
- **H**: from the first content frame (the end of the preroll) to the audible
  steady tone;
- **D**: from our send of one marked content frame to its sound. The marker is
  a pattern in the tone (100 ms of silence, 100 ms of tone, twice, then silence
  and the steady tone again) placed 4 s or 22 s into the content with
  `--tone-marker-at-ms`.

On 2026-12-14 (12 calibration runs, both speakers, preroll 0 and 3000 ms,
volume 25, the old waits) D was 906.3 to 915.2 ms in all 12 runs, independent
of the preroll and of the speaker. In 14 earlier runs of that day a marker
placed at the very start of the content (`--tone-marker`; prerolls of 0, 3000
and 6000 ms) was audible in none, although the captures show it in the stream
that was sent: the head of the content is not heard. With a 3000 ms preroll the steady tone was heard 1643.5 to
1653.1 ms after the first tone frame was sent, so with D at about 910 ms the
first 733 to 738 ms of the content were not audible; with no preroll the tone
was heard after 2251.3 to 2514.5 ms and about 1.5 s of content were not
audible. Whether the speaker mutes, fades in or drops these first frames is
open. On 2026-12-15 (volume 30, the new waits) D was 959.3 ms (Emerge, median
of 38 runs) and 950.4 ms (Level, 34 runs) and H 1728.3 ms and 1691.7 ms; the
40 to 50 ms difference in D between the two days was not examined.

**Clean start.** A run counts as clean when, from 5 s to 15 s after the steady
tone became audible, no 20 ms window of the recording is more than 10 dB under
the tone's level and the 0.5 s moving median is never more than 6 dB under it,
the capture taken on the host shows no gap over 30 ms in the RTP that was sent
(`tools/rtp_gap.py`), and the run completed. A level drop in the first 5 s of
the tone does not make a run unclean under this rule. The rule was defined on
2026-12-15 after the first series above and was chosen as the one that counts
after the preroll runs had been made. The rule that had been fixed before the
runs checks 0.8 s to 5 s after the marker with the same thresholds; the two
rules disagreed on 2 of the 73 valid preroll runs. One adjustment of the
detection settings had been allowed in advance; it was not used.

#### Preroll: minimum and default

The preroll was stepped down with the waits above in place (2026-12-15, 73
valid runs, 8 clean runs of 8 at each minimum):

| Start | Emerge | Level |
|---|---|---|
| Cold | 2000 ms | 1500 ms |
| Prepared (`start()` 30 s after `prepare()` returned) | 370 ms | 0 ms |

The default stays 3000 ms for both kinds of start
(`SessionConfig::preroll_secs` 3.0, `beo-stream --preroll-ms 3000`); a caller
sets a smaller value in the same two places. The runs below each minimum, the
rule and the limits are in
[sptp-clock.md, Convergence Behavior](sptp-clock.md#convergence-behavior).

#### Results with the defaults (2026-12-15)

The final series (14:50 to 16:08 UTC) ran the `Session` example with the
defaults (outbound wait on the handshake, no wait after the PTP master,
preroll 3000 ms, lead 0), 15 s of silence at speaker volume 3: per speaker 5
cold and 5 prepared starts from idle-and-on and 3 cold and 3 prepared starts
from network standby (standby entered over REST, then 180 s without a REST
call). All 32 runs were valid and the largest RTP send gap was 11.0 to 16.3 ms.
**This series had no microphone.** What it measured is the network side:

| Interval (ms), median (min to max), n = 8 | Emerge | Level |
|---|---|---|
| Cold: origin to session-request | 1072.1 (968.7 to 1354.6) | 1183.8 (944.6 to 1367.0) |
| Cold: origin to first RTP packet | 1073.3 (970.1 to 1355.9) | 1185.1 (945.8 to 1368.4) |
| Cold: origin to first content frame | 4073.1 (3969.9 to 4355.7) | 4184.6 (3945.6 to 4368.9) |
| Prepared: `start()` to first RTP packet | 1.3 (1.1 to 1.4) | 1.2 (1.2 to 2.0) |
| Prepared: `start()` to first content frame | 3001.4 (3001.1 to 3001.9) | 3000.9 (3000.6 to 3001.3) |

The outbound wait ended 302.4 ms after the listener was ready (median of the
32 runs; 103.3 to 727.3 ms in 31 of them and 1917.3 ms in one), never near its
5 s cap. From network standby the first RTP packet of a cold start came after
1065.4 ms (Emerge) and 1313.2 ms (Level), from idle-and-on after 1081.2 ms and
1143.1 ms (medians of 3 and 5 runs; the ranges overlap on both speakers). In
one prepared run from standby the Emerge's session-request came 4824.0 ms after
the origin, against 944.6 to 1762.3 ms in the 31 other runs; in that run the
grandmaster observation took 2531.4 ms and the Emerge's inbound connection came
1562.6 ms after the listener was ready (35.4 to 651.7 ms in the others). The
cause is not established. The delay lies before `start()` and does not enter
the prepared time; in a cold start it would have.

**Time to our audio: an estimate.** The targets were a cold start under 5 s and
a prepared start under 2 s from the caller's start to our audio, judged by the
median of 8 runs. Because the final series was not recorded, the time to our
audio is estimated per run as the measured time to the first RTP packet plus a
value of C that was measured in other runs of the same day:

| Estimated time to our audio (ms), median (min to max), n = 8 | Emerge | Level | Target | Under the target |
|---|---|---|---|---|
| Cold | 5800.9 (5697.7 to 6083.5) | 5865.9 (5626.6 to 6049.2) | 5000 | no (estimate) |
| Prepared | 4724.0 (4723.8 to 4724.1) | 4674.3 (4674.3 to 4675.1) | 2000 | no (estimate) |

- *Cold:* C is 4727.6 ms (Emerge) and 4680.8 ms (Level), the medians of three
  clean microphone runs per speaker at the same settings on the same morning
  (the `zero` rows of the table above; volume 30, idle-and-on). Those three
  runs themselves measured a cold time of 5794.9 ms (Emerge) and 5821.0 ms
  (Level).
- *Prepared:* C is 4722.7 ms (Emerge) and 4673.1 ms (Level): 3000 ms plus the
  median H of 9 prepared microphone runs per speaker at prerolls of 500 to
  2000 ms (1722.7 ms and 1673.1 ms). No prepared start was recorded at 3000 ms,
  so this C is extrapolated. Applied to the cold runs, the same arithmetic was
  off by 29.2 ms (Emerge) and 3.8 ms (Level).

The spread inside a row is only the spread of the network side, because every
run of a row gets the same C. Not covered by the estimate: a run whose tone
starts late (3 of the 39 valid cold microphone runs of the day started more
than 300 ms late, by 0.67 s and 1.79 s on the Emerge and 1.33 s on the Level),
a start from network standby (never recorded with a microphone), and another
speaker volume. No run of the final series is under its target by the
estimate. The check that had been fixed before the series requires a measured
C in the series itself and therefore gives no verdict; the answer above is an
estimate, not that check.

**Why the defaults miss the targets.** With a 3000 ms preroll the steady tone
is heard about 4.7 s after the first RTP packet: the preroll plus H, about
1.7 s that pass in the speaker between our first content frame and the audible
tone. That alone leaves 272 ms (Emerge) and 319 ms (Level) of the 5 s for
everything before the first RTP packet, and the fastest cold run needed
970.1 ms and 945.8 ms. For a prepared start it is more than twice the 2 s.

**Measured with a shorter preroll** (microphone runs of 2026-12-15, a setting
the caller makes; these are not the defaults):

| Start | Setting | Emerge | Level |
|---|---|---|---|
| Cold | preroll 2000 ms | 4850.1 (4770.6 to 5549.2), 8 runs, 3 over 5000 | 4944.9 (4686.6 to 6204.0), 3 runs, 1 over 5000 |
| Cold | preroll 1500 ms | 1 unclean run of 8 | 4304.6 (4247.8 to 5766.9), 8 runs, 1 over 5000 |
| Prepared | preroll 500 ms | 2212.0 (2209.0 to 2216.9), 3 runs | 2196.5 (2182.9 to 2197.2), 3 runs |
| Prepared | preroll 370 ms | 2086.7 (2072.1 to 2094.1), 8 runs, all over 2000 | not run |
| Prepared | preroll 0 | not run | 1828.2 (1697.3 to 1979.5), 8 runs, all under 2000 |
| Prepared | preroll 500 ms, lead -250 | 1925.8, 1 run, recording too weak to judge clean | 1929.2, 3 runs |
| Prepared | preroll 500 ms, lead -500 | not run | 1685.6, 3 runs |

Median (min to max) in milliseconds, clean runs unless noted. A cold start
under 5 s by the median was measured on both speakers at 2000 ms, with single
runs over 5 s. A prepared start under 2 s was measured on the Level only (no
preroll, or a negative playout lead); on the Emerge no setting with a clean
start came under 2 s. The lead runs are described in
[rtp-bede.md, Render Delay Compensation](rtp-bede.md#render-delay-compensation).

#### Against 2026-12-09

Same program (the `Session` example), cold, idle-and-on, preroll 3.0 s:

| Origin to first RTP packet (s) | Emerge | Level |
|---|---|---|
| 2026-12-09, fixed waits (2 runs each) | 8.340 and 8.183 | 7.540 and 8.022 |
| 2026-12-15, defaults (5 runs each), median (min to max) | 1.081 (0.970 to 1.233) | 1.143 (1.076 to 1.314) |

The first RTP packet goes out about 7.2 s (Emerge) and 6.6 s (Level) earlier.
The two waits that were fixed took 7.0 s then; in the final series
the first took at most 0.1 ms, and the outbound wait had a median of 297.1 ms
(Emerge) and 281.4 ms (Level) over the 8 cold runs of each speaker. The time to
sound is not compared: on 2026-12-09 the
microphone runs timed the first sound of any kind, which is the burst, and
the runs here time the start of our content.

#### The burst before our audio

On 2026-12-14 the burst was found in 7 of 12 calibration recordings, 1477.5 to
1668.5 ms after the first RTP packet (median 1561.7 ms in 5 of the 6 Emerge
runs, with a preroll of 0 and of 3000 ms alike; 1486.1 ms and 1668.5 ms in 2 of
the 6 Level runs, both with 3000 ms). On the Emerge it is therefore not tied
to the end of the preroll. On
2026-12-15 it was found in 28 of the 34 Level recordings of the preroll runs,
mostly 2.4 to 3.0 s after the first RTP packet, and in a minority of the
Emerge recordings. These positions are reported as the analysis tool found
them and were not examined further. The tool looks for the burst in the
1000 Hz and 2000 Hz bands, which the 4000 Hz content tone does not occupy, and
our audio is told apart from it by its band, not by its time: in the 2026-12-14
recordings the burst came before our tone was audible, in some 2026-12-15 runs
with a short preroll after it (for example 2634.7 ms after the first RTP packet
in a prepared Level run with no preroll, whose steady tone was audible after
1978.2 ms). It is not our audio. What it is stays unexplained.

#### Limits of these runs

One unit per model, one firmware (6.5.0.26), one host, one network, one room
and two days. Both changes to the waits were decided after their data had been
seen, as described above. The time to our audio with the defaults is an
estimate. No microphone run started from network standby, and no prepared
start was recorded at 3000 ms. `beo-stream` ran with its new defaults once per
speaker, for 18 s each.
A prepared start was tried with a 30 s hold only. The stale-JID failure
occurred in 2 of 30 runs on 2026-12-14 and, on 2026-12-15, in 2 of the 43 Level
runs of the preroll and lead series (1 of 35 and 1 of 8), every time on the
Level, and not in the 32 final runs; its cause is open.

---

## 19. Speaker-Side Pause and Resume

**The REST trigger was tested on both speakers (2026-12-09), the device's button and
the B&O app on the Level only (2026-12-10, paragraph "Device button and B&O app"
below).** A pause by the button or the app on the Emerge was not tested, and nothing
on this page is claimed about it (see [Open Questions](#open-questions)).

**What was done (live test, 2026-12-09, UTC).** Beosound Emerge 2738 and Beosound
Level 6476, both on firmware 6.5.0.26, 2 runs per speaker (4 of 4 valid). In each
run `beo-stream pipe` streamed 60 s of silence to the speaker (volume 3), so the
speaker played as the listener of a library session. Once the speaker reported
`started`, 10 s of playback were observed, then `POST /api/v1/playback/command/pause`
was sent, 10 s later `POST /api/v1/playback/command/play`, and 10 s more were
observed. Watched at the same time: the REST playback state
(`GET /api/v1/playback/state`, polled every 100 ms), the speaker's WebSocket
notification channel on port 9339 (path `/`), and a packet capture of all traffic
between host and speaker, including both XMPP connections on TCP 5222, SPTP and
RTP. The rule that decides the finding was fixed before the first run.

**Finding.** For both speakers, in 2 of 2 runs each: the pause and the play
command were accepted (HTTP 201, body `{}`); the REST state and the WebSocket
showed `paused` after the pause command and `started` again after the play
command; and the speaker sent **no XMPP stanza** on either TCP 5222 connection in
the 10 s before the pause command, in the 10 s after it, or in the 10 s after the
play command. The pause did not end the session: the speaker sent no Disconnect
of its own, `beo-stream` kept sending RTP throughout (1000 to 1006 packets per
10 s in each window), and every run ended at the end of the input with the
leader's Disconnect, which the speaker answered, and exit code 0.

**Latencies** in milliseconds from the command (host clock). The REST poll runs
every 100 ms, so a polled latency can be up to 100 ms later than the change; the
WebSocket time is when the frame was completely received.

| Run | Pause: HTTP response | Pause: first WebSocket `paused` | Pause: first polled `paused` | Play: HTTP response | Play: first WebSocket `started` | Play: first polled `started` |
|---|---|---|---|---|---|---|
| Emerge 1 | 18.8 | 19.7 | 51.6 | 14.1 | 656 | 731 |
| Emerge 2 | 13.7 | 20.4 | 63.8 | 14.2 | 644 | 656 |
| Level 1 | 17.1 | 18.9 | 111 | 15.3 | 657 | 695 |
| Level 2 | 12.3 | 16.2 | 96.7 | 13.2 | 713 | 786 |

**WebSocket events.** Between the pause command and the play command the only
event on the channel was `WebSocketEventPlaybackState` with the value `paused`
(16 to 20 ms after the command); after the play command the only event was
`WebSocketEventPlaybackState` with `started` (644 to 713 ms). No
`WebSocketEventPlaybackProgress`, `WebSocketEventSourceChange` or
`WebSocketEventNotification` event came in these windows. At the start of
playback the channel carried `WebSocketEventNotification` (`beolinkPeers`) 12.4 to
12.6 s before the pause command, and `WebSocketEventPlaybackState` (`started`),
`WebSocketEventPlaybackMetadata` and `WebSocketEventBeolinkJoinResult` about 10 s
before it, in every run (and `WebSocketEventBattery` in one Level run).

**XMPP.** The capture of every run holds only the session handshake on TCP 5222
(stream headers, the library's reverse handshake with `disco#info`,
`_notification-unsubscribe` and `negotiation-request`, ConnectRequest,
`_notification-subscribe`, `session-request`, the volume queries and their
replies), all more than 10 s before the pause command, and the Disconnect
exchange at the end. In the windows around the pause and the
resume neither the speaker nor the leader sent a stanza: no `message` stanza, no
stanza with a playback-state word, and no `PROGRESS_INFORMATION` or `SOURCE`
notification. For comparison, the pause notifications of the reference capture
(`PROGRESS_INFORMATION` with state `pause` and `play`, and a `SOURCE`
notification; Section 11 and [sptp-clock.md](sptp-clock.md#lifecycle)) were sent
by the **leader** to the listener, for one pause of a radio source on the leader.
The REST pause of these runs was a pause on the listener, and no notification of
that kind appeared in either direction.

**SPTP and RTP** (reported, not counted as a pause signal). The speaker's SPTP
Delay_Req count was 9 in the 10 s before the pause command and 9 between pause
and play in every run, and 18, 22 (Emerge) and 18, 18 (Level) in the 10 s after
the play command. Why the count was higher after the play command is not shown.
RTP is what `beo-stream` sends; it did not stop.

**Push-endpoint search** (read-only, both speakers, 2026-12-09, both in network
standby at the time). A WebSocket upgrade request to
`http://{speaker_ip}:9339/remoteControl` was accepted (`101 Switching Protocols`,
`Server: Boost.Beast/322`); nothing was sent on it in 5 s while the speaker was
idle, and it was not watched during a pause. The same upgrade request to
`http://{speaker_ip}/` returned the HTML setup page (200, no upgrade), and to
`http://{speaker_ip}/api/v1/` a 404 JSON error. `GET /api/v1/playback/state` with
`Accept: text/event-stream` returned the ordinary JSON state (200,
`Content-Type: application/json`) and closed: no event stream. No other push
endpoint was found by these requests; nothing else was probed.

**Device button and B&O app (live test, 2026-12-10, UTC).** Beosound Level 6476
only, firmware 6.5.0.26. A person paused and resumed the playback by hand, once per
run, with the device's own button or in the B&O app. In each run `beo-stream pipe`
streamed silence to the speaker (volume 3) and the same three channels as above were
watched, but the probe sent no write request: it only read the REST state and the
WebSocket (before a run the driver wrote only the volume, 3, which also woke the
Level from network standby when needed). Four cells, 2 runs each (8 of 8 valid): button or app, each with
and without the leader's notification subscription. In the subscribe variant the
leader sent one `_notification-subscribe` iq to the speaker after the speaker's
`connected` (a test-only switch of `beo-stream`; the library does not send it). The
trigger time is the first WebSocket `paused` or `started` frame (the polled value
for one resume, see below), so the speaker's delay from the press or the tap to its
own notification was not measured. The rule
that decides the finding was fixed before the first run: a speaker stanza counts for
the pause when it starts within 10 s after the trigger and either carries a state
word (`pause`, `stop`, or `PROGRESS_INFORMATION`, `SOURCE`) or has a signature that
does not occur in the 10 s before it.

Without the subscription (button 2 of 2 runs, app 2 of 2): REST or the WebSocket
showed `paused` and then `started` in every run, and the speaker sent no stanza in
the 10 s after the pause or the 10 s after the resume. The session did not end in any
of the 10 runs of this paragraph (8 cell runs and 2 supplementary runs, below): the
speaker sent no Disconnect of its own.

With the subscription: the speaker answered the iq with `type="result"` in all 4
subscribe runs. It then sent `message` stanzas of namespace
`beocore.notifications.1`, a `_notification` of type `PROGRESS_INFORMATION` with the
state `play` at the start of the session, `pause` after the pause and `play` after the
resume, in 4 of 4 subscribe runs. By the rule, the app cell is in-band (2 of 2: the
`pause` stanza came 13 and 15 ms after the first WebSocket `paused`, the `play` stanza
12 and 14 ms after the first `started`). The button cell is mixed: in 1 of 2 runs the
`pause` stanza fell in the window (15 ms after the WebSocket frame); in the other run
it came 689 ms before the WebSocket frame, outside the window, so the cell counts 1
of 2. A subscribe run holds 17 speaker stanzas against 12 or 13 in a plain run.

Two runs contain a speaker silence (no packet from the speaker for 6.81 s in the
second plain button run and 7.74 s in the second subscribe button run). The second
gap started 2 s after a watchdog script of the test network restored the access
point's automatic channel, which it had changed a minute earlier; a link is not
shown, and no action is recorded for the first gap (the script keeps only its last
action). Both runs stay in their cells. In the
second subscribe button run the REST poll read `started` 2595 ms before the
WebSocket frame. Two supplementary runs, one per button cell, were added after these
results were known and are not counted in the cells: the plain run again showed no
speaker stanza (also not for an extra pause and resume of about 14 s before the
counted one), and the subscribe run showed a `pause` stanza 18 ms after the
WebSocket `paused` and a `play` stanza 11 ms after the WebSocket `started`.

So for the Level on this firmware, with the leader's `_notification-subscribe` the
speaker reports a pause and a resume in band, by the button and by the app (by
the pre-registered rule the button cell is `mixed`, as above). In
4 of the 5 subscribe runs (the 4 of the cells and the supplementary run; all but the
second button run) the `pause` stanza came 13 to 18 ms and the `play` stanza 11 to
18 ms after the speaker's own WebSocket notification; in the second button run the
`pause` stanza came 689 ms and the `play` stanza 1.54 s before it. Without the
subscription it sends nothing in band, as in the REST trigger above. The library
does not send the subscription; it takes pause and resume from the WebSocket
(Section 20.5).

**Limits.** REST trigger: two models, one firmware, one date (2026-12-09), 2 runs
per speaker. Button and app: the Level only, one firmware, one date (2026-12-10),
2 runs per cell, pauses of about 9 to 20 s. Both: one source (a `beo-stream` pipe
session with silence), the speaker as listener of a library session. Not tested: a
pause by the button or the app on the Emerge, the subscription on the Emerge, other
sources, longer pauses, other firmware or models, and what `/remoteControl` carries
during a pause (see [Open Questions](#open-questions)). This section describes what
the speakers did; how the library reports a pause is in Section 20.5.

---

## 20. Prepared Sessions and Session Events

This section covers what a program has to know when it separates the setup of a
session from the first audio: how long a prepared session stays valid, what
preparing does to a speaker that plays something else, what ends a session and what
the speaker sends then, and when the library's session events arrive. The library
names used below (`prepare()`, `start()`, `Started`, `PausedBySpeaker`,
`ResumedBySpeaker`, `Ended`) are the API of beo-mozart 0.3.0; the speaker facts were
measured with this library as the leader of the session.

**Scope of the live tests in this section.** Beosound Level 6476 and Beosound
Emerge 2738, both reporting firmware 6.5.0.26 (`X-Mozart-Version`), one Linux host
on the same local network, 2026-12-10 (UTC), speaker volume 3 and silence as audio,
except the by-ear test of Section 20.2 (volume 25, a 440 Hz tone). Every
result is stated per speaker. Where a test ran on one speaker only, the text says
which one, and nothing is carried over to the other speaker.

### 20.1 Prepare and start

`prepare()` runs the session steps up to the speaker's `session-request` and the
start of the heartbeat: the mDNS advertisement, the clock (PTP master and SPTP
responder), the XMPP handshake of Sections 3 to 7 and the heartbeat of Section 13.
It returns when the speaker's `session-request` has been answered. In the 16 hold,
stop and takeover runs of Section 20.2 and 20.3, `prepare()` returned 7.4 to 9.4 s
after the start of the run (Level 7.4 to 9.0 s, Emerge 7.4 to 9.4 s), close to the
`session_request_received` times of Section 18 (7.5 to 9.3 s). Those runs
(2026-12-10) had the fixed waits of that time. With the waits as they are since
2026-12-15 the session-request came 0.94 to 1.76 s after the start in 31 of the
32 runs of the final series in Section 18
([Shorter start](#shorter-start-2026-12-14-and-2026-12-15)) and after 4.82 s
in one.

No RTP packet is sent until `start()` is called, and the library puts no timeout on
a prepared session. It ends when the speaker leaves, when the consumer stops it or
when something fails. While the session is prepared the library keeps the clock
tasks, the XMPP connections and the heartbeat running. The first RTP packet leaves
when `start()` is called; in the hold runs it left 30.0, 300.0 and 1800.0 s after
`prepare()` returned.

### 20.2 How long a prepared session stays valid

**What was done (live test, 2026-12-10, UTC).** Beosound Level 6476 and Beosound
Emerge 2738, firmware 6.5.0.26, one speaker after the other. Per speaker: 2 runs
with a hold of 30 s, 2 runs with 300 s and 1 run with 1800 s (5 hold runs), one
run in which the consumer stopped the session 20 s into a 60 s hold, and 2 runs
described in Section 20.3. In a hold run the library called `prepare()`, waited the
hold time without sending RTP, called `start()`, streamed silence for about 15 s and
then stopped the session through the handle. Watched beside it: the REST playback
state and power state (`GET`, polled every 100 ms), the notification WebSocket on
port 9339 and a packet capture of all traffic between host and speaker, including
the XMPP connections on TCP 5222. The rule that decides the result was fixed before
the first run: a hold counts as survived when no `Ended` event and no Disconnect of
the speaker came before the hold ended and a `Started` event followed `start()`. A
second 1800 s run was planned only if the first one differed from the 300 s runs; it
did not, so each speaker has one.

**Finding.**

| Speaker | Hold | Runs | Prepared session after the hold | Power left `on` during the hold | Speaker state `started` within 5 s after the first RTP packet |
|---|---|---|---|---|---|
| Level 6476 | 30 s | 2 | survived 2 of 2 | 2 of 2 | 2 of 2 |
| Level 6476 | 300 s | 2 | survived 2 of 2 | 2 of 2 | 2 of 2 |
| Level 6476 | 1800 s | 1 | survived 1 of 1 | 1 of 1 | 1 of 1 |
| Emerge 2738 | 30 s | 2 | survived 2 of 2 | 2 of 2 | 2 of 2 |
| Emerge 2738 | 300 s | 2 | survived 2 of 2 | 2 of 2 | 2 of 2 |
| Emerge 2738 | 1800 s | 1 | survived 1 of 1 | 1 of 1 | 1 of 1 |

For both speakers, in every hold run, the speaker sent no Disconnect and the library
reported no `Ended` during the hold. A `Started` event followed `start()`, the
speaker streamed for about 15 s and the session ended through the handle. The power
state read `on` on REST and on the WebSocket throughout every hold, so neither
speaker fell back to network standby during the 30 minute hold with an XMPP session
open. Both speakers were in network standby before their first run and were woken
by a volume write; both read `on` at every later run.

A hold is not a quiet period on the wire. The speaker's packets (all protocols, from
its address) came at a median gap of 0.01 s on the Level and 0.007 to 0.014 s on the
Emerge; in the 1800 s runs the capture holds 44230 (Level) and 43720 (Emerge)
speaker packets. In the hold runs the longest gap between two speaker packets was
1.28 s on the Level and 1.03 s on the Emerge. During each 1800 s hold a change of
the access point's 2.4 GHz channel by a watchdog script of the test network fell
inside the hold (recorded by that script, which keeps only its last action); the
session survived it on both speakers and the capture shows no speaker silence over
2 s in either run.

**What the state reading does not show.** In every hold run the speaker's playback
state already read `started` before any RTP packet: 27.8, 29.3, 299.4, 299.5 and
1799.5 s before the first RTP packet on the Level, 29.3, 29.5, 299.5, 299.5 and
1799.4 s before it on the Emerge (the five hold runs of each speaker). So "state
`started` within 5 s after the first RTP packet" is true because the state was
already `started`; it does not show that audio from the RTP start made the speaker
play. No microphone check was made (volume 3, silence). The Section 18 runs cannot
separate the two instants, because the speaker's `session-request` and the first RTP
packet are 0 to 0.01 s apart there.

**By ear.** One run per speaker (2026-12-10, firmware 6.5.0.26, volume 25, the
`session` example with `--tone 440`) held a prepared session for 20 s and then
called `start()`. A listener at the speaker heard nothing during the hold and heard
the 440 Hz tone after `start()`, starting cleanly, on both the Level and the Emerge.
The capture shows no RTP packet before `start()`; the first one left 1.2 ms (Level)
and 1.6 ms (Emerge) after it. The library sends 3 s of silence first
(`SessionConfig::preroll_secs`), so the tone began 3.0 s after the first RTP packet.
So on these two speakers a prepared session stays silent until `start()` and plays
from the RTP that follows it, with the default preroll. The instant at which sound
began was not measured (no microphone), a start without preroll was not tried by ear,
and holds other than 20 s were not checked by ear.

**Limits.** Two models, one firmware, one day, one run at 1800 s per speaker; silence
at volume 3 with no listener-side source other than the library session. Holds over
30 minutes were not tested, and nothing is stated about them. Other firmware and
other models were not tested.

### 20.3 Prepare while another source plays

**What was done (live test, 2026-12-10, UTC).** Beosound Level 6476 and Beosound
Emerge 2738, firmware 6.5.0.26, 2 runs per speaker. Before each run the speaker's
active source was set to the line input (`POST /api/v1/playback/sources/active/lineIn`,
HTTP 201); REST showed source `lineIn` and playback state `started` for at least 5 s
before the run. Then the library called `prepare()`, held 30 s, called `start()` and
stopped the session 45 s after `prepare()` returned. Watched: REST source and
playback state (every 100 ms) and the WebSocket source-change events. The rule was
fixed before the first run: a takeover at the `session-request` is a change of the
active source away from `lineIn` before the first RTP packet.

**Finding.** For both speakers, in 2 of 2 runs each, preparing took the speaker away
from the line input: the active source changed to `beolink` before any RTP packet.

| Speaker | WebSocket source change after the library received the `session-request` | REST `source.id` changed | Source change before the first RTP packet |
|---|---|---|---|
| Level 6476 | 0.635 s and 0.645 s | 0.677 s and 0.703 s | 29.4 s (both runs) |
| Emerge 2738 | 0.703 s and 0.621 s | 0.788 s and 0.627 s | 29.3 s and 29.4 s |

During the hold the REST playback state read `started` throughout on both speakers:
the state of the line input just before the change, then the state of `beolink`.
The library sends its connect request and receives the `session-request` within
0.007 to 0.02 s of each other in these runs, so the data cannot say whether the
speaker switches on the connect request, on the `session-request` or on the setup
between them. After the change the active source reads `beolink`; a later change
away from `beolink` is what Section 20.4 calls a source switch.

**Consumers call `prepare()` only when Play is imminent.** Preparing changes the
speaker's active source about 0.6 to 0.7 s after the `session-request`, and a
prepared session can stay open for at least 30 minutes without any audio (Section
20.2, tested from an idle `beolink` source, not after a takeover). So a program
should prepare when a start is about to happen, for example when a track is queued,
and not early.

**Limits.** The line input was idle and silent: it is not a streaming source. The
results say what preparing does to a speaker whose active source is an idle line
input. What it does to a speaker that plays a network stream (a music service, radio,
Cast or AirPlay) was not tested, and nothing here covers that case. 2 runs per
speaker. In one Level run (the first takeover run) the speaker sent no packet for
8.64 s; the gap started after the session had ended, and its cause is not shown.

### 20.4 How a session ends

Times are from the trigger (T) or from the speaker's `set` Disconnect (D). A
Disconnect counts as the speaker's own only when it is an `iq` of type `set`; the
`result` Disconnect is the answer to the other side's. Triggers were sent by REST.
"Held" is a prepared session before `start()`, "streaming" one that sends RTP.

| Cause | Speaker, runs | What the speaker sends, in this order | Delays |
|---|---|---|---|
| Consumer stop through the handle | Level 8, Emerge 8 (the hold, stop-in-hold and takeover runs of Sections 20.2 and 20.3) | One Disconnect from the library on the wire, then a Disconnect stanza from the speaker | speaker's Disconnect 8 to 19 ms after the library's on the Level (0.84 s in the stop-in-hold run), 4 to 6 ms on the Emerge |
| Standby (`PUT /api/v1/state/standby`) | Level 4, Emerge 4 | `set` Disconnect, then WebSocket power state `networkStandby`, then REST power `networkStandby`; no source change | D: held 35 and 38 ms (Level), 26 and 30 ms (Emerge) after T; streaming 2034 and 2035 ms (Level), 2025 and 2031 ms (Emerge). WebSocket 442 to 460 ms after D, REST 487 to 659 ms after D (polled every 100 ms) |
| Switch to a network radio station (`POST /api/v1/playback/preset/1/trigger`, HTTP 204) | Level 4, Emerge 4 | WebSocket source change to `netRadio`, then `set` Disconnect; power stays `on` | source change 171 to 180 ms (Level) and 118 to 141 ms (Emerge) after T; D 231 to 247 ms (Level) and 187 to 210 ms (Emerge) after T; the source change came 60 to 73 ms (Level) and 51 to 71 ms (Emerge) before D; REST `source.id` within 13 ms before to 29 ms after D (Level) and 72 ms before to 28 ms after D (Emerge) |
| Beolink leave (`POST /api/v1/beolink/leave`, HTTP 202) | Level 1 (library run); Emerge not tested in this section | `set` Disconnect | the library, without the watcher, ended 224 ms after D |
| Reboot (`PUT /api/v1/state/reboot`, HTTP 200) | Emerge 1 (held); Level not rebooted | `set` Disconnect, then WebSocket power state `networkStandby`; then REST stopped answering | D 2023 ms after T, before the HTTP answer (2.26 s); WebSocket 436 ms after D; the speaker's packets stopped for 24.1 s and resumed about 30 s after T, and the REST polls failed meanwhile |
| Power cut (plug pulled) | Emerge 2 (held); Level not tested | nothing: no Disconnect, no FIN or RST on TCP 5222 | before the liveness settings: no end within 300 s; with them: `Error` 15.0 s after the last packet (Section 20.6) |
| End of the source | Level 1 (library run, with the watcher), Emerge 1 (the ear test of Section 20.2, without the watcher) | the library ended with `Ended(SourceEnded)`; the wire was not examined | not measured |

Both speakers, 16 of 16 standby and switch runs: the speaker sent a `set` Disconnect
in every one. The Disconnect alone does not tell standby from a switch. What does is
the order of the WebSocket facts: a switch has a source change to an id other than
`beolink` shortly before the Disconnect, with power `on`; a standby has the power
state `networkStandby` after the Disconnect and no source change. A REST power read
750 ms after D read `networkStandby` in 8 of 8 standby runs and `on` in 8 of 8
switch runs; the slowest REST `networkStandby` came 659 ms after D, so the margin is
small. The delay from T to D differs by phase (standby: about 30 ms held and about
2.03 s streaming; switch: 187 to 247 ms in both phases); that is stated, not
explained.

A REST reboot looks like a standby until the speaker disappears: Disconnect, then
power state `networkStandby` 436 ms later. The reboot run is one run on the Emerge.

### 20.5 Session events and their timing

**Started.** The library emits `Started` when the sender takes its first RTP frame,
the same hook that sets the `first_rtp_packet` mark, so it marks the first RTP packet
sent to within one loop iteration. The gaps of Section 18 follow it: in those runs
the speaker's REST playback state read `started` 0.51 to 0.81 s after the first RTP
packet, and the first sound came a median 1.59 s (Emerge) and 1.58 s (Level) after
it, as a lower bound measured with a host microphone. In a prepared session that
holds before `start()` the state reads `started` long before the first RTP packet
(Section 20.2), so the state is not a signal for the start of RTP there.

**Pause and resume.** The speaker sends no XMPP stanza for a pause or resume on a
session in which the leader does not send `_notification-subscribe` to the speaker
(Section 19: both speakers for a REST pause, the Level for the device button and the
B&O app). The library therefore takes `PausedBySpeaker` and
`ResumedBySpeaker` from the speaker's notification WebSocket on port 9339
(`WebSocketEventPlaybackState`, `paused` and `started`), or from the REST playback
state while the WebSocket is down. They are emitted only when the consumer enables
the watcher; without it the library has no pause signal.

**Measured delays (Level 6476 only, live test, 2026-12-10).** One run per trigger
that the library saw: a pause and resume by REST, by the device's button and by the
B&O app. A second client received the same WebSocket frame, and the library's event
followed it by 20 and 56 microseconds (button), -18 and 40 microseconds (app, the
event came first) and 52 and 115 microseconds (REST), pause and resume each. The
documented time is therefore at most 1 ms after the speaker's own notification. That is
the library's handling, not the speaker's reaction: no latency from the press or the
tap to the speaker's notification was measured. In the REST run the pause event came
21 ms after the pause command and the resume event 774 ms after the play command (the
speaker's WebSocket `started` came 773.7 ms after it; Section 19 measured 644 to 713
ms for the same command).

**REST fallback bound.** While only the REST fallback is up, the event comes after
up to 500 ms of polling plus the HTTP time. This bound is from the library's design
and its unit tests; it was not forced in a live run. The polled latencies of Section
19 (a 100 ms poll) were 51.6 to 111 ms for a pause and 656 to 786 ms for a resume.

**A pause never ends the session.** In the button run (a pause of 25.3 s), the app
run (20.4 s) and the REST run, the session stayed open: 2537, 2043 and 1084 RTP
packets went to the speaker between the pause and the resume (about 100 per second),
no `Ended` came before the resume, and the handle's stop ended each session with
`Ended(ConsumerStop)` as the last event. Level only.

**Ended with a reason.** Without the watcher every Disconnect from the speaker ends
the session with `SpeakerDisconnect`. With the watcher the library waits after the
Disconnect, up to a settle window of 750 ms (plus up to one second when it has to
read the power state over REST), and reports `Standby` when the power state is
`networkStandby` and `SourceSwitch` when the source changed away from `beolink` after
`prepare()` returned. Level, one run each: standby while streaming ended with
`Ended(Standby)` 655 ms after the Disconnect (the WebSocket power state came 453 ms
after it); a switch ended with `Ended(SourceSwitch)` 202 ms after the Disconnect (the
source change came 65 ms before it); a REST leave without the watcher ended with
`SpeakerDisconnect` 224 ms after the Disconnect. A standby 30 s into a hold ended the
session with `Ended(Standby)` 656 ms after the Disconnect and with no `Started`;
`start()` then returned without sending RTP.

### 20.6 Limits

Two models, one firmware (6.5.0.26), one day (2026-12-10). Run counts per speaker:
5 hold runs, 1 stop-in-hold run, 2 takeover runs, 2 standby and 2 switch runs per
phase; on the Emerge also 1 reboot run and 2 power cut runs (held).

**Mostly Level.** The pause and resume events through the library with the watcher
were shown on the Level only (3 runs: REST, button and app, one each), and so were the
documented time of a pause event and the session staying open through a pause. On
the Emerge the runs through the library with the watcher were the standby and switch
runs (1 run each, 2026-12-10, library after the review fixes) and the two power cut
runs of Section 20.4. The standby run ended with `Standby` (the WebSocket power state
`networkStandby` came 455 ms after the Disconnect, `Ended` 655 ms after it) and the
switch run with `SourceSwitch` (the source change came 72 ms before the Disconnect,
`Ended` 202 ms after it). The Emerge's pause and resume events through the watcher
were not shown live, and nothing about them is inferred from the Level. Its
`SourceEnded` was shown once, without the watcher (the ear test of Section 20.2);
that reason does not depend on the watcher. One button run was invalid because the
second client could not connect to the WebSocket; its repeat is the run reported
above.

**End reasons shown live, per speaker.**

| Reason | Level 6476 | Emerge 2738 |
|---|---|---|
| `ConsumerStop` | shown (3 event runs, 8 runs of Sections 20.2 and 20.3) | shown (8 runs of Sections 20.2 and 20.3) |
| `SourceEnded` | shown (1 run) | shown (1 run, the ear test of Section 20.2, without the watcher) |
| `SpeakerDisconnect` | shown (1 run, without the watcher) | shown only without the watcher and with an earlier library build, 9 runs after standby, switch and reboot |
| `Standby` | shown (2 runs: streaming and held) | shown (1 run, streaming) |
| `SourceSwitch` | shown (1 run) | shown (1 run) |
| `Error` | not shown | shown (1 run: power cut during a held session, with the liveness settings) |

The wire facts that the `Standby` and `SourceSwitch` rules use (Disconnect, then
power state; source change before the Disconnect) were measured on both speakers
(Section 20.4). The reasons themselves were shown through the library on both
speakers, in 1 to 2 runs each; the Level's runs used the library before the review
fix that makes a power fact count only after the baseline, the Emerge's runs the
library after it.

**The `Error` reason, shown live once after a fix.** The library ends with an error when both
XMPP connections close without a Disconnect. Before the liveness settings below, no live
run reached that state. A REST
reboot of the Emerge (1 run, held) produced a Disconnect first, and the session
ended with `SpeakerDisconnect` at 2.2 s. A power cut of the Emerge (1 run, held, with
the watcher on, 2026-12-10) produced no Disconnect and no FIN or RST on TCP 5222 from
the speaker: the connections stayed half-open, the library emitted no event for 300
s, and the PTP master kept sending to the speaker's address. So in a held session on
the Emerge, with the library as it was in that run (no liveness settings on the
XMPP sockets), a speaker that lost power did not end the session. `SessionHandle::stop`
after that power cut was not measured (the test driver's interrupt did not reach the
example, so the run says nothing about it). After the liveness settings were added, a
second power cut of the Emerge during a held session ended the session with
`Error("XMPP connections closed without Disconnect")` 15.0 s after the speaker's last
packet (`Emerge-powercut-held-03`, see Section 20.6).

**Since that run the library ends such a session by design.** Every XMPP connection
to the speaker has TCP keepalive (first probe after 10 s idle, 3 probes 5 s apart)
and, on Linux and Android, `TCP_USER_TIMEOUT` of 20 s. A vanished speaker is designed
to fail the blocked reads at most about 25 s after its last packet on an idle
connection (other platforms use their own probe interval and count and may take
longer); the library then waits 2 s with no open connection, so that a replacement
connection keeps the link, and ends the session with `Error("XMPP connections closed
without Disconnect")`, about 27 s after the last packet in all. One live re-run
(Emerge, held session, watcher on, firmware 6.5.0.26, 2026-12-10) showed it: after the
plug was pulled, both XMPP reads failed with "Connection timed out" 12.4 s and 13.0 s
after the speaker's last packet, and the session ended with that error 15.0 s after it
(`Emerge-powercut-held-03`). The same run was still holding the prepared session 60 s after
`prepare()` returned, with the keepalive active, and the plug was pulled 70.9 s later. The tests cover the socket options, a write to a
stalled peer, and the path from failed reads to `Ended`. A power cut during streaming,
a power cut on the Level and a Wi-Fi loss were not tested.

**Untested.** Holds over 30 minutes; sources other than the idle line input
(Section 20.3) and a network radio preset (Section 20.4); standby by the device's
button, the remote, the app or a timer (only the REST request was used); a Beolink
leave on the Emerge; other firmware and other models; volumes other than 3 (the
ear test of Section 20.2 used 25); a measured instant of audible onset (no microphone
in these runs; the ear test says only that the tone came after `start()`).

---

## Appendix A: RTP Packet Format

RTP packet layout and BEDE extension details are documented in [rtp-bede.md](rtp-bede.md). The capture's RTP packets use payload type 97, source port 48088 and destination port 30000.

---

## Appendix B: SPTP Clock Sync

SPTP message format and exchange pattern are documented in [sptp-clock.md](sptp-clock.md).

---

## Open Questions

**Q: What is the reverse handshake of Section 4 for, and do other models or
firmware versions need it?**
The library sends it by default. In the A/B live test the Beosound Emerge 2738
(2026-12-02) and the Beosound Level 6476 (2026-12-03), both on firmware 6.5.0.26,
sent `_notification-subscribe` and `session-request` without it (Section 4). Open:
its purpose, whether other Mozart-platform models or firmware versions need it,
whether it matters when the speaker's inbound stream is not addressed to the
current JID (no run varied this together with the burst), and whether it has an
effect later in the session (no run was longer than 10 s of audio).

**Q: Which stanzas does a speaker require before it sends `session-request`?**
Open: the bare stream header and what a deviating header does (Section 3.2), an
XML declaration in the header, the items and elements of the FullStatus
(Section 6.2), a matching `sourceId` and `primary`, and an SPTP responder that is
already running (Section 2.5). The development notes record failures for some of
these, but no capture or dated test is retained.

**Q: What does the negotiation exchange (Section 8) do?**
The reference capture contains none. Open: whether the exchange is required, how
many rounds there are, their order relative to the session-request, the content of
the speaker's own answers, on which connection the speaker's own disco#info,
unsubscribe and negotiation-request arrive (the debug record of the 2026-12-01 runs
has them on the leader's outbound connection; in the 10 captured A/B runs of
2026-12-02 and 2026-12-03 they arrived on the speaker's inbound stream), and what `port` in the
negotiation-result means (the native RTP source port in the capture is 48088).

**Q: Does a speaker use `ver` in the `_beocore._tcp` TXT record, and does it need
the `_bangolufsen._tcp` service?**
The library advertises the observed `ver` value and both services. Narrowed on
2026-12-09 (live test, Beosound Emerge 2738 and Beosound Level 6476, firmware
6.5.0.26): a different `_bangolufsen._tcp` instance name and a `jid` key on that
service did not change whether the speaker sent `session-request` (2 of 2 runs
per device each; see [mdns-services.md](mdns-services.md#which-advertised-fields-a-speaker-reads)).
No run varied `ver` or hid the `_bangolufsen._tcp` service, so both parts of the
question stay open.

**Q: Does a speaker ignore RTP sent without an XMPP session?**
No capture or dated test of RTP sent without a session is retained.

**Q: Do non-target speakers retry in a loop when their stream header is not
answered (Section 3.7)?**
No capture of the loop is retained.

**Q: Does the speaker require the inbound stream `to` attribute to match the
ConnectRequest JID?**
See Section 14 and [mdns-services.md](mdns-services.md). Narrowed on 2026-12-09
(live test, Beosound Emerge 2738 and Beosound Level 6476, firmware 6.5.0.26): the
speaker addressed its inbound stream to the value of the `jid` TXT key of
`_beocore._tcp`, not to the instance name (2 of 2 runs per device with a
different instance name). When that value was a second JID, different from the
one the library used on its connections, the stream was addressed to the second
JID and no `_notification-subscribe` and no `session-request` followed (2 of 2
runs per device); see
[mdns-services.md](mdns-services.md#which-advertised-fields-a-speaker-reads).
These runs show the outcome, not that the speaker compares the two values; the
question stays open.

**Q: Does an SPTP clock epoch far from the speaker's break audio?**
The "Recommended" epoch adoption of [sptp-clock.md](sptp-clock.md#convergence-behavior)
worked in live runs. The development notes say that a different epoch gives no
audible output; no dated test of that is retained.

**Q: Can the leader start a Disconnect, and does standby produce one?**
Yes to both for the tested firmware. A leader-initiated Disconnect is on the wire in
every run that ended through the library's stop: 16 of 16 runs (Beosound Level 6476
and Beosound Emerge 2738, firmware 6.5.0.26, 2026-12-10), each with exactly one
Disconnect from the library and the speaker's own Disconnect 4 to 19 ms later (0.84 s
in one Level run); and at the end of the input in the runs of Section 19. A standby
by `PUT /api/v1/state/standby` produced a Disconnect from the speaker in 8 of 8 runs
(4 per speaker, held and streaming sessions; Section 20.4). Open: standby by the
device's button, the remote or a timer, and other firmware or models.

**Q: Does a speaker signal a pause or a resume in band, on the XMPP connections?**
Not unless the leader subscribes, for the tested firmware. For a pause through the
speaker's REST API the answer on 2026-12-09 was no (Section 19; Beosound Emerge 2738
and Beosound Level 6476, firmware 6.5.0.26, 2 of 2 runs each): the REST state and the
WebSocket channel on port 9339 showed the pause and the resume, and the speaker sent
no stanza on TCP 5222. On 2026-12-10 the Level sent no stanza either for a pause by
its button or by the app without the subscription (4 of 4 runs). With the leader's
`_notification-subscribe` sent to the speaker on the outbound connection (the mirror
of Section 6.1), the Level answered with a result and sent a `PROGRESS_INFORMATION`
notification with the state `pause` and again with `play`, in 4 of 4 runs (the app
cell in band by the rule, the button cell mixed; Section 19). Open: the Emerge with
the subscription, the button or the app on the Emerge, other sources, longer
pauses, other firmware and models.

**Q: Does a pause by the device's button or by the B&O app produce an XMPP stanza
or end the session?**
For the Level on firmware 6.5.0.26 (2026-12-10, 2 runs per cell): without the
subscription no stanza, with it a `PROGRESS_INFORMATION` stanza (previous question);
in none of the 10 runs did the speaker send a Disconnect, and the library's session
events keep the session open through a pause (Section 20.5). Open: the same on the
Emerge, other sources, other firmware and models.

**Q: What does `ws://{speaker_ip}:9339/remoteControl` carry during playback?**
It accepted a WebSocket upgrade and sent nothing in 5 s while the speaker was idle
(Section 19). It was not watched during a pause or a session.

**Q: How long can a prepared session be held, and what does preparing do to a speaker
that plays a network stream?**
A prepared session survived a silent hold of 30 s, 300 s and 1800 s on both speakers
(Section 20.2; 5 runs each, firmware 6.5.0.26, 2026-12-10). Open: holds over 30
minutes. Preparing took both speakers away from an idle line input about 0.6 to 0.7
s after the `session-request` (Section 20.3). Open: what it does to a speaker that
plays a music service, radio, Cast or AirPlay.

**Q: What happens to a session when a speaker loses power or leaves the Wi-Fi?**
A power cut of the Emerge during a held session left both XMPP connections half-open:
no Disconnect, no FIN or RST, and no `Ended` from the library within 300 s (1 run,
firmware 6.5.0.26, 2026-12-10, library without liveness settings; Section 20.6). The
library now sets TCP keepalive and `TCP_USER_TIMEOUT` on its XMPP connections and is
designed to end such a session with the `Error` reason at most about 27 s after the
speaker's last packet (25 s in the kernel, 2 s debounce). In one live re-run (Emerge,
held session, 2026-12-10) it ended with that error 15.0 s after the speaker's last
packet. Open: a power cut during streaming, on the Level and on other models, a Wi-Fi
loss, and what `SessionHandle::stop` does during the detection window. A REST reboot of
the Emerge sent a Disconnect first, so it does not reach the error end.

**Q: What is the heartbeat for (Section 13)?**
See [heartbeat.md](heartbeat.md).

**Q: What stanzas use `beocore.configuration.1`, `beocore.tunnel.1`, and
`beocore.leaderless.1` namespaces?**
The library's disco#info answer lists them. No stanza under them appears in the
reference capture, and the speaker's own disco#info answer is not recorded.

**Q: What does `<fps/>` in negotiation-request mean?**
The element is present in the library's negotiation-request. Its semantics are
not determined, and the capture has no negotiation-request.

**Q: What are the differences between audioTransport v1 and v2?**
The negotiation uses `beocore.player.2`, implying a v1 exists, but no v1
session has been captured. The native FullStatus in the capture carries no
`audioTransport` element.

**Q: Are there source types beyond `radio` and `generator`?**
Only `radio` (capture) and `generator` (library) are traced. Line-in, Bluetooth,
AirPlay and Chromecast have not been observed in Beolink session captures.

**Q: How does a leader manage several listeners, and how well do they stay in sync?**
The reference capture holds one listener. Whether sessions to several listeners
are independent, whether speakers drift over long sessions, and what BMCA
recovery does when the grandmaster disappears has not been captured or measured.

**Q: What is the short burst a speaker plays before our audio?**
After a session start both speakers play a short sound of their own before our
content is audible (Section 18, First sound and Shorter start). On 2026-12-09 it
came 1.59 s (Emerge) and 1.58 s (Level) after the first RTP packet (medians of 3
runs); on 2026-12-14 1.48 to 1.67 s after it in the 7 of 12 recordings where
the analysis found it, on the Emerge with and without a preroll; on 2026-12-15
mostly 2.4 to 3.0 s after it in 28 of 34 Level recordings and in a minority of
the Emerge recordings. It is not our audio. What it is, why it is not found in
every recording, why its position differs between the days, and whether it
comes at other volumes, from network standby or on other firmware are open.

**Q: Why is the head of our content not heard, and how long is the speaker's
delay on other models?**
With a 3000 ms preroll the steady tone became audible 1.64 to 1.65 s after our
first content frame on 2026-12-14 and 1.73 s (Emerge) and 1.68 s (Level) after
it on 2026-12-15 (medians of 3 runs each), while a marked frame later in the
content was heard 0.91 s (2026-12-14) and 0.95 to 0.96 s (2026-12-15) after it
was sent. So about 0.7 s at the head of the content is not audible; with no
preroll it was about 1.5 s. Whether the speaker mutes, fades in or drops these
frames is not established, nor is the difference of about 40 ms (33 to 51 ms by
preroll value) between the two days. Both figures come from one Emerge 2738 and
one Level 6476 on firmware 6.5.0.26; no other model was measured.

**Q: Why does the Level follow our clock several seconds after our PTP master
starts?**
The Level's first PTP Delay_Req to the library's PTP master came 4.0 to 16.0 s
after the grandmaster observation in the 16 Level runs of the final series of
2026-12-15 (median 4.1 s) and a median of 6.0 s after it in the 34 preroll runs
(2.0 to 12.0 s); the Emerge's came after 1.0 to 3.1 s. In 13 of 14 cold Level
runs with a microphone the tone was audible before that first Delay_Req (by 0.4
to 8.8 s), and 12 of those 13 starts were clean. What the Level waits for, which
clock it plays against until then, and whether a late Delay_Req has an audible
effect in some runs are open.

**Q: Do other models and firmware versions send the events the session-start
waits end on?**
The wait before the outbound XMPP connection ends when the library has answered
the speaker's own negotiation-request on an inbound connection addressed to our
JID. The Emerge 2738 and the Level 6476 on firmware 6.5.0.26 sent it in every
valid run (2026-12-14 and 2026-12-15). A speaker that sends no
negotiation-request, or sends it only after our ConnectRequest, makes the wait
run to its 5 s cap, which is the timing of the fixed wait it replaced. The
first Delay_Req of the target speaker ends no wait by default; as a test
variant it ended the wait after the PTP master with a 2 s cap, and on these two
speakers it always came after the cap. Whether a start without that wait is
clean on other models, with a preroll under 3000 ms, or on a network without
another grandmaster is untested.

**Q: Why does the Level sometimes open inbound streams addressed only to JIDs
of earlier runs?**
In 2 of 30 runs on 2026-12-14 and in 2 of the 43 Level runs of the preroll and
lead series on 2026-12-15 (1 of 35 and 1 of 8), all on the Level, every inbound
stream was addressed to a JID an earlier run had advertised, none to the JID of
the current run, and no session-request came (the symptom of Section 14). It
did not occur in the 32 final runs of 2026-12-15. It happened with the fixed 5 s
wait and with the wait on the handshake alike. The cause is not established, and
no run tried a longer wait or a retry inside the same session (a failed run was
repeated as a new session).

**Q: Can a cold start with the default preroll reach our audio in under 5 s?**
Not with the 3000 ms default, by estimate: 5.80 s (Emerge) and 5.87 s (Level),
median of 8 runs each on 2026-12-15, 0.80 s and 0.87 s over (Section 18,
Shorter start; the series had no microphone, the time from the first RTP packet
to the audible tone comes from three microphone runs per speaker of the same
morning). The preroll and about 1.7 s between our first content frame and the
audible tone take 4.7 s of it. With a 2000 ms preroll the measured median was
4.85 s (Emerge, 8 runs, 3 of them over 5 s) and 4.94 s (Level, 3 runs, 1 over).
Open: the time from network standby (not recorded with a microphone), and
whether a smaller default would start cleanly on other units.

**Q: Can a prepared start reach our audio in under 2 s?**
Not with the 3000 ms default, by estimate: 4.72 s (Emerge) and 4.67 s (Level)
on 2026-12-15, 2.72 s and 2.67 s over; this estimate extrapolates from prepared
microphone runs at prerolls of 500 to 2000 ms, because no prepared start was
recorded at 3000 ms. On the Level a prepared start with no preroll measured
1.83 s (8 runs, all clean, slowest 1.98 s), and 1.93 s and 1.69 s with a 500 ms
preroll and a lead of -250 and -500 ms (3 runs each). On the Emerge no setting
with a clean start was measured under 2 s: 2.09 s at the smallest clean preroll
(370 ms, 8 runs), and one run with a lead of -250 ms at 1.93 s whose recording
could not be judged. Whether a negative lead gives the Emerge a clean start
under 2 s is open.

**Q: Does `beo-stream` start as fast as `Session` with the current waits?**
`beo-stream` uses the same code for the two waits, and its 1 s settle sleep was
removed after two runs without it (2026-12-15). With all three changes together
it ran once per speaker (2026-12-15): the first RTP packet went out 1.11 s
(Emerge) and 1.25 s (Level) after the start, inside the range of the `Session`
runs (0.95 to 1.37 s) with its REST lookup of 0.03 s included. How reliably it
starts with the current defaults is not measured: that is one run per speaker.
