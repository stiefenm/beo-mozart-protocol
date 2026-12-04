# Contributing

## Traceable Claims Convention

Every protocol claim in this repository must be traceable to:
- A packet capture (`.pcap` file), with specific packet numbers cited, OR
- A live test with a real Mozart-platform device, with firmware version noted

Claims that cannot be traced are marked as Open Questions, not stated as facts.
If you observe something that seems certain but lacks a capture, it goes in Open Questions until evidence is attached.

## Submitting Protocol Corrections

If you observe behavior that contradicts the documentation, use the [Protocol Correction](https://github.com/stiefenm/beo-mozart-protocol/issues/new?template=protocol-correction.yml) issue form. It asks for:

1. The document and section, and the quoted claim
2. Your observation (what you saw instead)
3. The evidence type and the evidence itself (see the form for the accepted types)
4. The device, model number and firmware

Without evidence, the claim cannot be updated — it may become an Open Question instead.

## Device Compatibility Reports

Use the [Device Compatibility Report](https://github.com/stiefenm/beo-mozart-protocol/issues/new?template=device-compatibility.yml)
issue form. Its required fields are the device name, model number, firmware
version, test method, result and the `beo-discover scan --json` output. The
audioTransport version (from the XMPP traffic of a pcap, if you have one), the list of what was tested, the
pcap and the notes are optional.

Required evidence is the complete output of `beo-discover scan --json`. It
carries the firmware version and, in the JID, the model number. A pcap is
optional supplementary evidence; it does not replace the scan output. Reports
without `beo-discover scan --json` output cannot be added to the compatibility
matrix. [TESTING.md](TESTING.md) explains how to produce the report.

Verified results are transferred to COMPATIBILITY.md by maintainers. The
maintainer adds the row and links the issue it came from in the Source column.

## How changes reach this repository

The public `main` branch is generated from the maintainer's development
repository by a sync. Pull requests are welcome and are reviewed here, but an
accepted change is applied in the development repository and reaches `main`
with the next sync. The pull request is then closed with a link to that sync.
Only sync pull requests are merged into `main` directly, so a change merged by
any other route would be overwritten by the next sync.

## Privacy: redact device identifiers

Published pages (`docs/`, `book/src/`) and the test fixtures in `crates/` must not
carry real device identifiers. Replace them, keeping the length and role of each
value so the format stays readable:

- JIDs: `{model}.0000001.12345678@products.bang-olufsen.com` (item number
  `0000001`; serial `12345678`, `87654321`, `00000001` or `00000002`). Model
  numbers such as 6476 and 2738 are shared by all units of a model and stay.
- B&O MACs and EUI-64 clock IDs: `00:09:A7:xx:xx:xx`, `00:09:a7:ff:fe:xx:xx:xx`.
- Serial numbers and item numbers in TXT records: placeholders of the same length.
- Lab LAN addresses (`192.168.13.x`) in published pages.

Where a page says a value came from a capture, keep that statement and note that
identifiers are redacted. The shipped capture is anonymized with `beo-pcap
anonymize` and audited in CI. Anonymize your own captures the same way and review
the result yourself before you share it, because anonymization is best-effort.

Re-run the gate before sending a change that touches a public text file:

```bash
bash scripts/check-privacy.sh              # scan every public text file
bash scripts/check-privacy.sh --self-test  # check the gate's own patterns
```

It exits 1 and prints the file and the match for every finding.

## Editorial Style

- **English only** — all documentation, code comments, and issue text
- **Practical reference style** — explain what the protocol does and how to implement it; no discovery stories or narrative about how a finding was made
- **Open Questions section** — reserved for genuinely unresolved observations only; do not add speculation
- **Patent references** — use the phrase "describes a similar mechanism" — not "implements" or "uses" or "is based on". Example: "Dynastrom patent US10979757B2 describes a similar mechanism — a segmented time (a segment number plus an audio presentation time) used as reference time."
- **Hex dumps and XML stanzas** — include from captures without paraphrasing the wire format; redact device identifiers as described under Privacy above
- **Firmware versions** — always include firmware version when reporting device behavior (from mDNS TXT `fv=` field; it appears as `firmware` in the `beo-discover scan --json` output)
