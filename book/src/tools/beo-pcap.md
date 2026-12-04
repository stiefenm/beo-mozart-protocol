# beo-pcap

Decode and analyze B&O Mozart protocol traffic from `.pcap` capture files. Classifies packets by protocol (PTP, SPTP, RTP/BEDE) and extracts key fields such as sequence numbers and timestamps.

## Prerequisites

### Build Requirement: pcap-analysis Feature

`beo-pcap` requires the `pcap-analysis` feature and `libpcap` at build time:

```sh
# Linux: install libpcap development headers
sudo apt install libpcap-dev   # Debian/Ubuntu
sudo dnf install libpcap-devel # Fedora/RHEL (not tested here)

# macOS (not tested here): libpcap ships with the system SDK; Homebrew provides it too
brew install libpcap

# Build beo-pcap
cargo build --release --bin beo-pcap --features pcap-analysis
```

### Platform Notes

`beo-pcap` is available on **Linux and macOS only**. The release workflow skips this tool on Windows, with the comment that libpcap is Linux/macOS only. On Windows, run it under WSL (Windows Subsystem for Linux, not tested here) or on a Linux or macOS machine; Wireshark can still open `.pcap` files directly.

## Subcommands

### decode

Print one line per UDP packet with protocol classification, ports, and key fields. Non-UDP frames (TCP, ICMP) are skipped.

```sh
# Decode a capture file
beo-pcap decode session-lifecycle.pcap

# Output as NDJSON (one JSON object per line, suitable for jq)
beo-pcap decode session-lifecycle.pcap --json
beo-pcap decode session-lifecycle.pcap --json | jq 'select(.protocol == "RTP/BEDE") | .detail'
```

**Example output (human-readable):** selected lines of `beo-pcap decode captures/session-lifecycle.pcap`, run on 2026-12-02. The packet number counts UDP packets only. A count line, `decode: 7925 UDP packets processed`, goes to stderr after the last packet line.

```
#1       PTP-Event     src=3319   dst=3319   len=44     msg_type=0x00(Sync)
#4       PTP-General   src=3320   dst=3320   len=64     msg_type=0x0B(Announce)
#179     RTP/BEDE      src=48088  dst=30000  len=344    seq=13215 ts=1467770826
#190     SPTP          src=36739  dst=3195   len=44     seq=1
```

**Example NDJSON output** (same capture, `--json`, packets 179 and 190):

```json
{"pkt":179,"protocol":"RTP/BEDE","src_port":48088,"dst_port":30000,"len":344,"detail":"seq=13215 ts=1467770826"}
{"pkt":190,"protocol":"SPTP","src_port":36739,"dst_port":3195,"len":44,"detail":"seq=1"}
```

### stats

Print session statistics: duration, packet counts per protocol, and RTP jitter.

```sh
beo-pcap stats captures/session-lifecycle.pcap
```

**Example output** (the shipped capture, as printed by the binary):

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

### anonymize

Write a shareable copy of a capture: only Mozart protocol traffic, with every identifier replaced by a placeholder of the same length.

```sh
beo-pcap anonymize raw.pcap shareable.pcap
beo-pcap anonymize raw.pcap shareable.pcap --host 192.0.2.30 --keep-port 8080 --mapping private-mapping.json
beo-pcap audit shareable.pcap --mapping private-mapping.json
```

> **Anonymization is best-effort. Review the output yourself before sharing it.**
> Open `shareable.pcap` in Wireshark and search it (Edit, Find Packet, "String") for your speakers' serial numbers, the names you gave your speakers, your network name and the names of other devices on your network. The tool cannot know every name you chose. mDNS frames that name other vendors' devices are dropped (see below), but a name that is not a service instance, such as a host name, is not recognised.

**What is kept.** A frame is kept only if it is between the selected hosts (or from them to multicast or broadcast) and uses one of these protocols:

| Protocol | Port |
|----------|------|
| PTP event and general | UDP 3319, 3320 |
| SPTP | UDP 3195 |
| RTP/BEDE audio | UDP 30000 |
| mDNS | UDP 5353 |
| XMPP | TCP 5222 |
| Heartbeat | TCP 1234 |
| ARP, IGMP | - |

`--keep-port <PORT>` adds one more UDP and TCP port (repeatable). SSDP (port 1900) is never kept, `--keep-port 1900` is refused, because its UUIDs carry serial numbers. `--host <IPV4>` selects the hosts to keep (repeatable); without it every host that sends from a B&O hardware address is used. Use `--host` to add a sender that is not a B&O device, for example the computer running `beo-stream`.

**What is rewritten.** Every replacement has the same length as the original, lengths and timestamps of frames do not change, and IPv4, UDP and TCP checksums are recomputed. RTP, SPTP and PTP payload bytes are not searched; only the fields that carry an identifier are rewritten.

| Identifier | Placeholder |
|------------|-------------|
| Hardware address (Ethernet, ARP, text in mDNS) | `00:09:a7:00:00:NN` (below or above the B&O range: `00:00:00:00:00:NN` and `02:00:00:00:00:NN`); case and separator of text forms are kept |
| PTP clock identity | the EUI-64 form of the placeholder hardware address (`ff:fe` after the third octet) |
| IPv4 address (header, ARP, mDNS, text) | the same-length filler `10.0.0.N`, `192.168.1.N`, `192.168.10.N` or `192.168.100.N` (this differs from the prose pages, which use `192.168.1.10`, `192.168.1.20` and `xx` octets) |
| IPv6 address | `fe80::209:a7ff:fe00:N` and prefix `2001:db8:0:N::` |
| JID item number | `0000001` |
| Serial number | `12345678` for the first device of model 6476, `87654321` for the first device of model 2738, `00000001`, `00000002`, ... for any other device (also a second device of the same model) |
| Googlecast tokens, UUID labels | zeros ending in a counter, dashes kept |
| Friendly names (4 characters or more) | `Spk`, a device letter, then `x` padding |
| Provisioning timestamps | `2000-01-01T00:00:00Z` |

The same original always gets the same placeholder. Friendly names shorter than four characters cannot carry a placeholder and are left as they are; the tool prints a warning when that happens.

**What is dropped.** Each dropped frame is counted by reason: `unrelated_host`, `port_not_allowed`, `ssdp`, `icmp`, `non_ipv4` (this includes all IPv6 frames), `fragment`, `truncated`, `reverse_dns` (an mDNS frame that carries a reverse-lookup name), `foreign_mdns` (an mDNS frame that names a service instance of a device that is not B&O, see below), and `unparsed` (a frame the tool cannot walk safely).

**Other devices in mDNS.** The speakers browse the network, so their mDNS frames can list other devices (a lighting bridge, a media player, smart plugs, devices with names you chose). Such a frame is dropped whole. A service instance name, `<instance>._<service>._tcp.<domain>`, counts as B&O when its service is `_beocore`, `_bangolufsen` or `_speakerlink`, when its instance name starts with a B&O product family (`Beosound-`, `Beolab-`, `Beoplay-`, `Beovision-`, `Beoconnect-`, `Beocenter-` or `Beosystem-`, any capitalisation), or when it is a UUID that ends the name of such an instance sent by a selected host (the Cast zone of that speaker). Every other instance is foreign, in a question, a record name or a record target. Service types without an instance (`_http._tcp.local`) and host names are not instances and are kept. The rule is conservative: an instance of another service that a B&O device names itself, for example a Spotify Connect or Tidal Connect entry, is dropped too.

**The anonymizer audits itself.** After writing the output, the tool runs the audit below with the mapping it holds in memory. If anything is found it deletes the output and writes no mapping file; the error lists the class, frame and offset of each finding, never the value.

**The mapping file.** `--mapping` writes a JSON file that lists every original value next to its placeholder. **The mapping file contains the real identifiers. Never share it, attach it or commit it.** It is created readable by you only. Without `--mapping` no such file exists.

### audit

Look for identifiers that should not be in a capture.

```sh
beo-pcap audit shareable.pcap
beo-pcap audit shareable.pcap --mapping private-mapping.json
```

The audit looks where identifiers live: hardware addresses in Ethernet and ARP fields, the IPv4 header, PTP clock identity fields, mDNS A and AAAA data, and text patterns (JIDs, serial labels, `sn=`/`in=` values, hardware address and IPv4 text, tokens, names, timestamps) in UDP and TCP payloads other than RTP, SPTP and PTP. It also reassembles each TCP stream, so an identifier split across two segments is reported as `straddling`. It reports a `foreign_mdns` finding for every mDNS frame that names a service instance of a device that is not B&O (the same rule the anonymizer drops by). The audit leaves UUID-named instances to the token check, because after anonymization every UUID is a placeholder. With `--mapping` it also looks for every original in the mapping.

Findings are printed as `frame <N>: <class> at offset <X>` without the matched value. Exit status: 0 when clean, 1 when findings were printed, 2 when the file could not be read.

A clean audit is not a guarantee. Anonymization is best-effort: review the output yourself, as described above, before sharing it.

## Options Reference

| Flag / Argument | Description |
|-----------------|-------------|
| `<file>` | Path to the `.pcap` file (positional, required) |
| `--json` | Output each packet as a JSON object (NDJSON format, decode subcommand only) |
| `--host <IPV4>` | anonymize: host whose traffic is kept (repeatable) |
| `--keep-port <PORT>` | anonymize: also keep this UDP/TCP port (repeatable) |
| `--mapping <PATH>` | anonymize: write the private mapping; audit: look for its originals |

## Protocol Classification

Packets are classified based on port numbers and payload inspection:

| Protocol | Classification Criteria |
|----------|------------------------|
| SPTP | Port 3195 (source or destination) |
| PTP-Event | Port 3319 |
| PTP-General | Port 3320 |
| RTP/BEDE | Payload type byte (byte[1] & 0x7F) == 97 |
| Unknown | Does not match any of the above |

## Using with the Reference Capture

The repository includes `captures/session-lifecycle.pcap`, an anonymized copy of a real Beolink Multiroom session between a Beosound Level and a Beosound Emerge: 124 s of capture with 8,104 frames, of which 7,925 are UDP packets and 7,042 are RTP packets. It was made with `beo-pcap anonymize`: identifiers are replaced, and traffic of unrelated hosts, SSDP and ICMP are removed. The documented claims were verified against the original capture and reproduce on this file:

```sh
beo-pcap stats captures/session-lifecycle.pcap
beo-pcap decode captures/session-lifecycle.pcap > decode.txt
grep SPTP decode.txt | head -20
beo-pcap decode captures/session-lifecycle.pcap --json | jq 'select(.protocol == "SPTP")'
```

`decode` panics with "Broken pipe" when its output is piped into a command that exits early, such as `head` or `grep -q` (seen on 2026-12-02), so the example above writes the output to a file first. The same happens with `--json` and `head`.
