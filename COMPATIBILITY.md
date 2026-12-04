# Device Compatibility

Compatibility of B&O Mozart platform devices, from maintainer tests and community reports.

To contribute: fill in the [Device Compatibility Report](https://github.com/stiefenm/beo-mozart-protocol/issues/new?template=device-compatibility.yml)
form. It requires the output of `beo-discover scan --json`.

## Verified Devices

| Device | Model | Firmware | audioTransport | Test Method | Status | Source | Notes |
|--------|-------|----------|----------------|-------------|--------|--------|-------|
| Beosound Level | 6476 | 6.2.0.44 (pcap, 2026-06-13); 6.5.0.26 (advertised 2026-11-30, the day before the live runs of 2026-12-01) | not recorded | pcap + live | ✅ | maintainer testing | Leader in the reference capture. Live: library sessions with audible output on 2026-11-29 and 2026-12-01 (mono, stereo and piped streams clean on 2026-12-01) |
| Beosound Emerge | 2738 | 6.2.0.44 (pcap, 2026-06-13); 6.5.0.26 (live, 2026-11-30) | not recorded | pcap + live | ✅ | maintainer testing | Listener in the reference capture. Live (2026-11-30): library session established, the speaker's REST API reported playback started, and the maintainer confirmed audible output by ear |
| Beosound Level | 6476 | 6.5.0.26 (reported 2026-12-04) | | beo-discover | ❓ | [#1](https://github.com/stiefenm/beo-mozart-protocol/issues/1) | Report-path dry run by the maintainer. Reported as Working, but only mDNS discovery was tested, so no session or audio is claimed |

The Firmware column gives the `fv` value of the speaker's mDNS record and where it comes
from: the reference capture holds `fv=6.2.0.44` for both speakers (recorded 2026-06-13),
and the scan output of 2026-11-30 shows 6.5.0.26. The audioTransport column is empty
because the reference capture holds no `audioTransport` element (see the Open Questions
of [session-flow.md](docs/session-flow.md#open-questions)).

The Source column says where a row comes from. The seed rows above are maintainer
testing. A community row links the issue it came from (`#N`).

## Expected Compatible (Mozart Platform, Untested)

The following devices are listed as supported devices in the README of B&O's
[Mozart Open API](https://github.com/bang-olufsen/mozart-open-api) (checked 2026-12-02).
That list is the only basis for expecting them to be compatible. None of them has been tested.

| Device | Notes |
|--------|-------|
| Beosound Balance | Listed in the Mozart Open API; untested |
| Beosound A5 | Listed in the Mozart Open API; untested |
| Beosound A9 (5th gen) | Listed in the Mozart Open API; untested |
| Beosound Theatre | Listed in the Mozart Open API; untested |
| Beolab 8 | Listed in the Mozart Open API; untested |
| Beolab 28 | Listed in the Mozart Open API; untested |
| Beoconnect Core | Listed in the Mozart Open API; untested |

## Status Legend

| Symbol | Meaning |
|--------|---------|
| ✅ | Working — full session + audio verified |
| ⚠️ | Partial — session establishes but audio issues |
| ❌ | Not working |
| ❓ | Untested, or not fully recorded (see Notes) |
