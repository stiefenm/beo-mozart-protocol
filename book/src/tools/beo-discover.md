# beo-discover

Discover B&O Mozart speakers on the local network via mDNS, query device details via the REST API, and check whether speakers answer a multicast mDNS query.

## Prerequisites

The tool uses the `_beocore._tcp` mDNS service (port 5353) for discovery and the Mozart REST API (port 80) for device details.

On Linux, `scan` and `--name` resolution also use `avahi-browse` (package `avahi-utils`) when it is installed. On 2026-11-29, on one Linux host running `avahi-daemon`, the in-process browse found no speakers while `avahi-browse` listed all of them; the cause was not investigated (see [mDNS Services](../protocols/mdns-services.md), "Browsing"). Install `avahi-utils` on Linux so `scan` can merge the `avahi-browse` results.

## Subcommands

### scan

Scan the local network for Mozart speakers. Listens for `_beocore._tcp.local.` mDNS announcements for the specified timeout period. It also browses `_bangolufsen._tcp.local.` to read each speaker's firmware version (TXT key `fv`) and joins it to the speaker by hostname, then IP address.

```sh
# Scan with default 10-second timeout
beo-discover scan

# Scan with custom timeout
beo-discover scan --timeout 30

# Output as JSON (one array, suitable for jq)
beo-discover scan --json
beo-discover scan --json | jq '.[0].ip'
```

**Example output (human-readable; shape from real runs of 2026-11-30 and 2026-12-02, serial-bearing parts and addresses replaced by placeholders):**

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

The firmware line reads `Firmware: unknown` when the device does not advertise `fv`.

**Example JSON output:**

```json
[
  {
    "hostname": "Beosound-Level-12345678.local",
    "ip": "192.168.1.10",
    "jid": "6476.0000001.12345678@products.bang-olufsen.com",
    "firmware": "6.5.0.26"
  },
  {
    "hostname": "Beosound-Emerge-87654321.local",
    "ip": "192.168.1.20",
    "jid": "2738.0000001.87654321@products.bang-olufsen.com",
    "firmware": "6.5.0.26"
  }
]
```

### info

Query a specific speaker's REST API (`GET /api/v1/beolink/self`) for detailed device information. Resolves the speaker by IP address or by mDNS name.

```sh
# Query by IP address
beo-discover info --ip 192.168.1.10

# Query by friendly name (resolves via _beocore._tcp; exact, case-insensitive)
beo-discover info --name Kitchen

# Output as JSON (includes full raw REST response)
beo-discover info --ip 192.168.1.10 --json
```

**Example output (human-readable):**

```
Speaker: Kitchen (192.168.1.10)
JID: 6476.0000001.12345678@products.bang-olufsen.com
```

### probe

Check, without audio and without a session, whether speakers answer a multicast mDNS query from this host. The command sends one legacy-unicast PTR query for `_beocore._tcp.local` from an ephemeral UDP port to `224.0.0.251:5353` and lists every host whose reply carries the query ID with the response bit set. Use it when `beo-stream` stops with `timed out waiting for session-request (60s)`; see [Multicast on WLAN](../troubleshooting/multicast.md) for how to read the result.

```sh
beo-discover probe [--timeout <SECONDS>] [--interface <IPV4>] [--json]

# Default: wait 3 seconds for replies
beo-discover probe

# Wait longer, and send from one interface on a multi-homed host
beo-discover probe --timeout 5 --interface 192.168.1.50

# Machine-readable output
beo-discover probe --json
```

**Exit codes:**

| Code | Meaning |
|------|---------|
| 0 | At least one host answered |
| 1 | Socket or send error (the message names the failing step) |
| 2 | Usage error, reported by the argument parser (not by `probe`) |
| 3 | No host answered within the timeout |

**Example output (no responder; observed 2026-12-02, speaker state not established):**

```
Sent PTR query for _beocore._tcp.local to 224.0.0.251:5353 from 0.0.0.0:33569
No responder within 5 s
```

**JSON fields:** `query` (the name asked for), `timeout_s`, and `responders`, an array of objects with `ip`, `answers` (the reply's answer count) and `instances` (PTR targets decoded from the reply; empty when decoding failed). A no-responder run prints `"responders": []` and exits with code 3.

The query ID is random per run, and replies with a different ID, or without the response bit, are ignored. A hardware run with responders is not yet recorded here.

## Options Reference

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--json` | flag | off | Output structured JSON to stdout |
| `--timeout` | seconds | `10` (`scan`), `3` (`probe`) | Scan duration for `scan`; reply wait for `probe` |
| `--interface` | IPv4 address | — | Local interface address that sends the query (for `probe`; multi-homed hosts) |
| `--ip` | string | — | Speaker IP address (for `info` subcommand) |
| `--name` | string | — | Speaker friendly name, hostname or JID for mDNS lookup (for `info` subcommand). Exact, case-insensitive match only; ambiguity is an error (use `--ip`) |

Either `--ip` or `--name` is required for the `info` subcommand. If both are provided, `--ip` takes precedence.

Matching is exact and case-insensitive: the value must equal the speaker's friendly name (the name set in the B&O app), its mDNS hostname (with or without `.local`) or its JID. A partial name never matches. If several speakers match, the command fails and lists them; use `--ip` to pick one. This host's own `beo-stream` advertisement is never a candidate. An empty name is an error. Resolution tries `avahi-browse` first (5 s limit), then an in-process mdns-sd browse of up to 10 s.

## JSON Fields

`scan --json` emits an array of objects with exactly these keys:

| Field | Description |
|-------|-------------|
| `hostname` | Speaker mDNS hostname (e.g. `Beosound-Level-12345678.local`; the serial-bearing part is a placeholder here) |
| `ip` | IPv4 address |
| `jid` | XMPP JID of the speaker (e.g. `6476.0000001.12345678@products.bang-olufsen.com`) |
| `firmware` | Firmware version: the `fv` TXT value of the speaker's `_bangolufsen._tcp` record (e.g. `6.5.0.26`), or `null` when the device does not advertise it. The value is what the device advertises on the LAN; it is not verified. |

`info --json` returns an object with `hostname`, `ip`, `jid`, `friendly_name` and `raw` (the full `GET /api/v1/beolink/self` response).

## Status Output

Progress and error messages go to **stderr**. JSON data goes to **stdout**. This allows clean piping:

```sh
beo-discover scan --json 2>/dev/null | jq '.[] | .ip'
```
