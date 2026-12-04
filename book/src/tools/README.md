# CLI Tools

The `beo-tools` crate provides four command-line utilities for working with B&O Mozart speakers on the local network. Each tool can be built from source or downloaded as a pre-built binary from [GitHub Releases](https://github.com/stiefenm/beo-mozart-protocol/releases).

| Tool | Purpose |
|------|---------|
| [beo-discover](beo-discover.md) | Discover B&O Mozart speakers via mDNS and query device details |
| [beo-stream](beo-stream.md) | Stream audio (tone, WAV file, or stdin) to a speaker using the full Beolink Multiroom protocol |
| [beo-pcap](beo-pcap.md) | Decode and analyze Mozart protocol traffic from `.pcap` capture files |
| [beo-sniff](beo-sniff.md) | Monitor live PTP, SPTP, and RTP/BEDE traffic on the local network |

## Building from Source

All tools are part of the `beo-tools` crate in the workspace:

```sh
# Build beo-discover and beo-sniff (beo-stream and beo-pcap are left out without their features)
cargo build --release --package beo-tools

# Build with LC3plus support (required for beo-stream)
cargo build --release --package beo-tools --features codec-lc3plus

# Build with pcap analysis support (required for beo-pcap)
cargo build --release --package beo-tools --features pcap-analysis

# Build with all features
cargo build --release --package beo-tools --all-features
```

Binaries are placed in `target/release/`.

## Pre-built Binaries

Download pre-built binaries for Linux (x86_64/aarch64) and macOS (arm64/x86_64) from the [GitHub Releases](https://github.com/stiefenm/beo-mozart-protocol/releases) page. Windows binaries are available for `beo-discover` and `beo-sniff`; `beo-stream` requires avahi (Linux/macOS only) and `beo-pcap` requires libpcap (Linux/macOS only). macOS builds are best effort: a release can lack some macOS binaries (v0.2.0 lacks `beo-sniff` for x86_64 and `beo-discover` for arm64); build those from source.
