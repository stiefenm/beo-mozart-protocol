# Multicast on WLAN

A Beolink Multiroom session needs multicast traffic to work between the sender and the speaker. When it does not, `beo-stream` fails after a long wait with no hint about the network. This page describes the symptom, a diagnostic that needs no audio, and the network settings worth checking. The cause of the failures seen so far is not established; see [Open Questions](#open-questions).

Evidence labels used on this page follow the project convention: **observed** (seen on hardware, with date), **code-derived** (follows from a specification or from the code, not seen on hardware), **hypothesis** and **untested**.

## Symptom

In the failure observed on 2026-12-01 (session attempts against a Beosound Level; neither the Level nor the Beosound Emerge answered multicast mDNS queries; firmware not recorded), the session did not establish and `beo-stream` stopped after 60 s with:

```
timed out waiting for session-request (60s)
```

The speaker never opened its inbound connection to the sender on TCP port 5222, so no `session-request` arrived (see [Session Flow](../protocols/session-flow.md) for the two-connection layout). Unicast traffic to the speaker, such as the REST API on port 80 and the outbound XMPP connection, still worked. A different failure with the same timeout, caused by stale mDNS entries of earlier runs, is described in [Session Flow](../protocols/session-flow.md), "Stale per-run mDNS entries".

## Why multicast matters

The speaker learns about the sender through mDNS, which uses the multicast group 224.0.0.251 on UDP port 5353 (see [mDNS Service Advertising](../protocols/mdns-services.md)). Clock traffic uses PTP multicast on 224.0.0.107, UDP ports 3319 and 3320 (see [PTP Clock Synchronization](../protocols/ptp-clock.md)).

This page does not claim that PTP depends on mDNS. That idea was tested on 2026-12-01 with a Beosound Level alone on the LAN and refuted for the Level (see [Session Flow](../protocols/session-flow.md), "SPTP Responder").

## Diagnostic without audio

`beo-discover probe` sends one legacy-unicast mDNS query for `_beocore._tcp.local` from an ephemeral UDP port to 224.0.0.251:5353 and lists every host that answers. It starts no session and sends no audio. Because the query comes from a port other than 5353, responders reply by unicast to that port (RFC 6762 section 6.7).

```sh
beo-discover probe                      # wait 3 s for replies
beo-discover probe --timeout 5          # wait 5 s
beo-discover probe --interface 192.168.1.50   # send from one interface (multi-homed hosts)
beo-discover probe --json
```

The exit code tells the outcomes apart:

| Exit code | Meaning |
|-----------|---------|
| 0 | At least one host answered |
| 1 | Socket or send error (the message names the failing step) |
| 2 | Usage error, reported by the argument parser |
| 3 | No host answered within the timeout |

**Example: no responder** (observed 2026-12-02, Linux host, wireless interface, address and port shown as the tool printed them):

```
$ beo-discover probe --timeout 5
Sent PTR query for _beocore._tcp.local to 224.0.0.251:5353 from 0.0.0.0:33569
No responder within 5 s
$ echo $?
3
```

```
$ beo-discover probe --timeout 5 --json
{
  "query": "_beocore._tcp.local",
  "timeout_s": 5,
  "responders": []
}
```

This run is only an example of the output format. The speakers' state at the time (powered, network standby, asleep) was not established, so it does not show that multicast failed on that network. **Confirmed on hardware.** Evidence level: **observed** (2026-12-04, local time). On the maintainer's network, with a Beosound Level (6476) and a Beosound Emerge (2738), both reporting firmware 6.5.0.26 in the `beo-discover scan --json` output, the first probe run listed both speakers and exited 0. Neither speaker had to be woken for the check: both answered `GET /api/v1/state/power` with `on` just before the run, and the check sent no audio and did not change any speaker setting. A cross-check with `avahi-browse -tr _beocore._tcp` resolved the same two services on port 5222. Addresses and JIDs below are placeholders.

```
$ beo-discover probe --timeout 5
Sent PTR query for _beocore._tcp.local to 224.0.0.251:5353 from 0.0.0.0:34696
  192.168.1.20  answers: 1  instances: 2738.0000001.87654321@products.bang-olufsen.com._beocore._tcp.local
  192.168.1.10  answers: 1  instances: 6476.0000001.12345678@products.bang-olufsen.com._beocore._tcp.local
$ echo $?
0
```

This confirms the probe's positive case on these two devices in this network state. It does not show how a speaker in `networkStandby` or asleep behaves, and it does not explain the earlier failures; the cause stays in [Open Questions](#open-questions).

**Asleep speaker or multicast problem?** The probe cannot tell a speaker that is not answering because of its power state from one that is not reachable by multicast. Check the speaker's power state by unicast first:

```sh
curl -s http://192.168.1.10/api/v1/state/power
```

The REST API listens on port 80. The values seen so far are `networkStandby` and `on` (see [TESTING.md](https://github.com/stiefenm/beo-mozart-protocol/blob/main/TESTING.md) for the hardware record). A reply shows the speaker is reachable by unicast. A speaker in `networkStandby` answered the probe on 2026-12-09 (observed: a Beosound Emerge 2738 and a Beosound Level 6476, firmware 6.5.0.26, each listed by `beo-discover probe --timeout 8` after a 180 s settle that began once the speaker read `networkStandby` following `PUT /api/v1/state/standby`, in 5 of 5 cycles; see [Session Flow, section 18](../protocols/session-flow.md#18-session-start-timing)). After longer standby periods it has not been established. If REST answers but the probe finds no responder, follow up with the host firewall cross-check below.

## Host firewall

The speakers answer the probe by unicast, from their UDP port 5353 to the probe's ephemeral port. A stateful, default-deny firewall on the host may not match that reply to the outgoing multicast query and may drop it. A "no responder" result can therefore come from the local firewall and not from the WLAN.

Cross-check with the system's own mDNS browser, which uses port 5353 and multicast replies:

```sh
avahi-browse -art            # Linux
dns-sd -B _beocore._tcp      # macOS
```

If the browser lists the speakers while the probe reports none, suspect the host firewall and allow incoming UDP replies from source port 5353. If the browser lists nothing either, the cause is more likely on the network. Note that a browser may also show speakers from its cache, so a freshly started browse is more informative than a long-running one.

Evidence level: **code-derived** (the reply path follows from RFC 6762 section 6.7). A firewall dropping these replies has not been observed on hardware.

## Network settings to check

mDNS (224.0.0.251) and PTP (224.0.0.107) use link-local multicast groups. They are never routed, and every switch and access point between the sender and the speaker has to forward them. Home routers, mesh systems and managed switches have several features that change how multicast is delivered. The entries below are general network background. None of them has been tested with Mozart speakers, so for this platform each one is a **hypothesis** unless marked otherwise.

- **Same network segment.** The sender and the speaker must be on the same subnet and VLAN. Guest networks and client or AP isolation usually block traffic between WLAN clients, multicast included.
- **Multicast delivery on the WLAN.** An access point buffers group-addressed frames for clients in power-save mode and sends them after a DTIM beacon; some access points convert multicast to unicast per client instead. Both paths are separate from ordinary unicast delivery. If a speaker answers unicast (ping, the REST API) but not the probe, suspect the multicast path to that client rather than the speaker.
- **IGMP snooping.** Switches and access points with IGMP snooping forward a multicast group only to ports whose clients joined it. Link-local groups such as 224.0.0.251 and 224.0.0.107 are meant to be flooded (RFC 4541), but implementations differ.
- **Reconnecting as a test.** Restarting the WLAN, or making the speaker reconnect, helps to tell a network fault from a speaker fault: if the probe finds the speaker again afterwards and later loses it, the network's multicast delivery is the more likely suspect. This is a diagnostic step, not a fix.
- **Wired Ethernet.** If the speaker has an Ethernet port, a cable takes WLAN multicast handling out of the path entirely.

## Open Questions

**Q: Which network conditions stop multicast from reaching a speaker?**
Failures in which a speaker on WLAN answered unicast but not multicast queries have been seen, but no single network setting has been isolated as the cause. Reports with the network equipment involved are welcome through the issue forms.

**Q: Does the Level stay reachable over a long standby?**
On 2026-12-02 the Level was reported to drop off the WLAN in network standby (ping and REST failed). A 7-minute check later that day did not reproduce this. On 2026-12-09 the Level (and the Emerge) stayed reachable by the probe and by REST after a 180 s settle in `networkStandby` (entered by a REST standby request) in 5 of 5 cycles each ([Session Flow, section 18](../protocols/session-flow.md#18-session-start-timing)). Longer periods are untested.

**Q: Does a host firewall drop the probe's unicast replies in practice?**
The reply path suggests it can (see [Host firewall](#host-firewall)), but no such case has been captured.
