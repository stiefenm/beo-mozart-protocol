# Multicast on WLAN

A Beolink Multiroom session needs multicast traffic to work between the sender and the speaker. When it does not, `beo-stream` fails after a long wait with no hint about the network. This page describes the symptom, a diagnostic that needs no audio, and the workarounds that have been tried. The cause is not established; see [Open Questions](#open-questions).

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

This run is only an example of the output format. The speakers' state at the time (powered, network standby, asleep) was not established, so it does not show that multicast failed on that network. **Confirmed on hardware.** Evidence level: **observed** (2026-12-04, local time). On the maintainer's network, with a Beosound Level (6476) and a Beosound Emerge (2738), both reporting firmware 6.5.0.26 in the `beo-discover scan --json` output, the first probe run listed both speakers and exited 0. Neither speaker had to be woken for the check: both answered `GET /api/v1/state/power` with `on` just before the run, and the check sent no audio and did not change any speaker setting. A cross-check with `avahi-browse -tr _beocore._tcp` resolved the same two services on port 5222. The same result was seen in 3 of 3 runs on 2026-12-02 after the router change described under [Observed cases](#observed-cases). Addresses and JIDs below are placeholders.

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

The REST API listens on port 80. The values seen so far are `networkStandby` and `on` (see [TESTING.md](https://github.com/stiefenm/beo-mozart-protocol/blob/main/TESTING.md) for the hardware record). A reply shows the speaker is reachable by unicast. Whether a speaker in `networkStandby` answers the probe has not been established. If REST answers but the probe finds no responder, follow up with the host firewall cross-check below.

## Host firewall

The speakers answer the probe by unicast, from their UDP port 5353 to the probe's ephemeral port. A stateful, default-deny firewall on the host may not match that reply to the outgoing multicast query and may drop it. A "no responder" result can therefore come from the local firewall and not from the WLAN.

Cross-check with the system's own mDNS browser, which uses port 5353 and multicast replies:

```sh
avahi-browse -art            # Linux
dns-sd -B _beocore._tcp      # macOS
```

If the browser lists the speakers while the probe reports none, suspect the host firewall and allow incoming UDP replies from source port 5353. If the browser lists nothing either, the cause is more likely on the network. Note that a browser may also show speakers from its cache, so a freshly started browse is more informative than a long-running one.

Evidence level: **code-derived** (the reply path follows from RFC 6762 section 6.7). A firewall dropping these replies has not been observed on hardware.

## Workarounds

Each entry carries its own evidence level. None of them is a confirmed fix.

- **2.4 GHz WLAN standard changed from Wi-Fi 6 to Wi-Fi 4.** Observed to fix the failure once on 2026-12-01 (FRITZ!Box 5530 Fiber with two FRITZ!Repeaters, one SSID for both bands). Before the change neither speaker answered multicast mDNS queries (0 of 8, while 13 other hosts on the network did); after it both answered 4 of 4 and the inbound connection appeared. The change also re-associated every client, so which of the two effects mattered is not separated. Evidence level: **hypothesis**. On 2026-12-02, with the 2.4 GHz band still on Wi-Fi 4 (802.11n), the Level again did not answer, and after a router firmware update it answered with the same setting (both **observed**; see [Observed cases](#observed-cases)). So Wi-Fi 4 alone did not decide the outcome in that case.
- **Router firmware update from a beta to the stable release, with reboot.** Observed once on 2026-12-02 (FRITZ!Box 5530 Fiber, FRITZ!OS 8.24 beta to 8.25 stable): the Level, silent before, answered the probe in every run afterwards. The reboot and a power cycle of the Level fell in the same window, so the cause is not separated. Cost: the reboot disconnects every client briefly, and the beta cannot practically be restored. Evidence level: **hypothesis**.
- **IPTV optimisation (AVM TR-064 parameter `X_AVM-DE_IPTVoptimize`) switched on.** Observed on 2026-12-02 to have no effect on the failure (0 of 7 probe runs listed the Level afterwards). Evidence level: **observed** (no effect).
- **5 GHz WLAN standard set to Wi-Fi 5.** The maintainer's notes of 2026-12-01 list the tested speakers as 802.11 a/b/g/n/ac (no Wi-Fi 6); this was not checked against B&O's specification. Evidence level: **unverified hypothesis**, not tried.
- **Wired Ethernet to the speaker.** The maintainer's notes of 2026-12-01 list a 10/100 Ethernet port on both tested models (not checked against B&O's specification), which would avoid WLAN multicast handling. Evidence level: **untested hypothesis**.

## Observed cases

### 2026-12-02: one speaker does not answer multicast queries

**Setup.** The router is a FRITZ!Box 5530 Fiber (FRITZ!OS 8.24 beta at the start, 8.25 at the end). Two FRITZ!Repeater 1200 AX (firmware 8.51) each keep a 2.4 GHz and a 5 GHz uplink to the router at the same time. At the start there was one SSID for both bands, and the router's 2.4 GHz band ran Wi-Fi 4 (802.11n). Both speakers report firmware 6.5.0.26 in the `X-Mozart-Version` header of the REST API. At the start the Beosound Level was on the router's own 2.4 GHz access point, the Beosound Emerge on a 5 GHz access point of repeater 2, and the host running the probe on a 5 GHz access point of repeater 1.

**Failure.** Evidence level: **observed** (2026-12-02). The probe listed the Emerge in every run and the Level in none, across many runs, including runs after a power cycle of the Level alone. The Level answered unicast (ping and the REST API). The Level's own multicast traffic reached the host, and each packet arrived twice. Queries sent from port 5353 (as `avahi-browse` does) also went unanswered by the Level, while the Emerge and about 15 other hosts on the LAN answered. No session was run in this state, so this entry makes no statement about `beo-stream`.

**Changes, in order.**

| # | Change | Level | Emerge | Result |
|---|--------|-------|--------|--------|
| 1 | Level power-cycled by hand, nothing else changed | 0 of 4 runs | 4 of 4 | no effect |
| 2 | IPTV optimisation switched on for both bands through the AVM TR-064 interface (parameter `X_AVM-DE_IPTVoptimize`; the router's web interface has no such option) | 0 of 7 runs | 7 of 7 | no effect, kept |
| 3 | Host pinned to the router's own 5 GHz access point, then to its 2.4 GHz access point (the Level's radio) | 0 of 3, then 0 of 3 runs | 3 of 3 each | no effect, reverted |
| 4 | Router updated from FRITZ!OS 8.24 beta to 8.25 stable and rebooted; the Level was power-cycled at about the same time | 4 of 4 runs | 4 of 4 | both answer |

**Kept, and result.** The final configuration is FRITZ!OS 8.25 stable on the router, IPTV optimisation on, Wi-Fi 4 still set on the 2.4 GHz band, one SSID for both bands. Evidence level: **observed** (2026-12-02): in three rounds after the update (3 of 3 pinned runs each, for both speakers), the plain probe listed both speakers and exited 0. After the update both speakers were on 2.4 GHz access points (the Level on the router, the Emerge on repeater 2); the Level's duplicated multicast packets were not seen again. The Level also stayed reachable in `networkStandby` for about 7 minutes and answered the probe 3 of 3 afterwards; this does not show stability over a longer standby.

```
$ beo-discover probe --timeout 5
Sent PTR query for _beocore._tcp.local to 224.0.0.251:5353 from 0.0.0.0:54685
  192.168.1.10  answers: 1  instances: 6476.0000001.12345678@products.bang-olufsen.com._beocore._tcp.local
  192.168.1.20  answers: 1  instances: 2738.0000001.87654321@products.bang-olufsen.com._beocore._tcp.local
$ echo $?
0
```

**Cause.** **hypothesis**: resolved after router firmware change (beta to stable) with reboot; individual cause not separated. The update included a reboot, which re-associated every client, and a power cycle of the Level in the same window, and the beta cannot practically be restored, so no single change was reproduced. The 2.4 GHz band, Wi-Fi 4, the repeater uplinks and IPTV optimisation were each in place before and after, or had no effect, so none of them explains the result on its own. The router's multicast handling is listed as an open question only.

## Open Questions

**Q: Why did multicast stop reaching the speakers on 2026-12-01?**
The failure was seen once and went away after a WLAN change that also re-associated every client. The cause is unknown until the failure is reproduced, for example by switching the 2.4 GHz band back to Wi-Fi 6 and repeating the probe. On 2026-12-02 a failure with the 2.4 GHz band already on Wi-Fi 4 occurred (see [Observed cases](#observed-cases)), so Wi-Fi 4 was not a fix there. Whether the two failures share a cause is open; no round tested it.

**Q: Did the router's multicast handling play a part in the 2026-12-02 failure?**
After the firmware update the router's WLAN carried IGMPv3 membership reports from the Level for 224.0.0.251. They were not captured before the update, so nothing is known about the state on the beta. This is an observation, not a cause.

**Q: Why did each multicast packet of the Level arrive twice while it was failing?**
The duplicates were seen in one capture during the failure and in none of the captures after the update. The reason is unknown.

**Q: Does the Level stay reachable over a long standby?**
On the same day the Level was reported to drop off the WLAN in network standby (ping and REST failed). A 7-minute check after the update did not reproduce this. Longer periods are untested.

**Q: Does a host firewall drop the probe's unicast replies in practice?**
The reply path suggests it can (see [Host firewall](#host-firewall)), but no such case has been captured.
