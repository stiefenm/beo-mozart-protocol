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
(see Section 4).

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
library's avahi backend publishes it with the instance name
`{friendly_name}-{run_id}` (shown below); its mdns-sd backend uses
`{slug}-mdns` (the name lower-cased, spaces replaced by hyphens) and adds a `jid`
TXT key (code-derived). The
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
fallback on 2026-12-01 (live test, avahi hidden). Whether speakers treat avahi-
and mdns-sd-announced services differently in any other way has not been
measured.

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
Section 7.2. Whether the leader can also start a disconnect is not shown (see Open
Questions).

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
so whether standby produces an XMPP Disconnect remains unconfirmed.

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
The library advertises the observed `ver` value and both services; no test varies
either.

**Q: Does a speaker ignore RTP sent without an XMPP session?**
No capture or dated test of RTP sent without a session is retained.

**Q: Do non-target speakers retry in a loop when their stream header is not
answered (Section 3.7)?**
No capture of the loop is retained.

**Q: Does the speaker require the inbound stream `to` attribute to match the
ConnectRequest JID?**
See Section 14 and [mdns-services.md](mdns-services.md).

**Q: Does an SPTP clock epoch far from the speaker's break audio?**
The "Recommended" epoch adoption of [sptp-clock.md](sptp-clock.md#convergence-behavior)
worked in live runs. The development notes say that a different epoch gives no
audible output; no dated test of that is retained.

**Q: Can the leader start a Disconnect, and does standby produce one?**
In the capture and in the live test of Section 12.3 the speaker sends the
Disconnect. A leader-initiated Disconnect has not been captured, and
`PUT /api/v1/state/standby` was not observed to produce one.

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
