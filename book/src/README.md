# B&O Mozart Protocol Documentation

This book documents the Bang & Olufsen Mozart platform's wire-level audio transport protocols; as far as the authors know, no earlier public documentation exists. It is derived from packet captures of real Beolink Multiroom sessions between a Beosound Level and a Beosound Emerge. Every claim is traceable to the reference capture `captures/session-lifecycle.pcap` (7,042 RTP packets) or to dated live device testing, and what is neither is listed as an open question.

The documentation covers XMPP session establishment, SPTP virtual clock synchronization, RTP/BEDE audio transport, PTP clock messages, the TCP heartbeat, mDNS service discovery, and LC3plus HR codec details. A set of CLI tools — `beo-discover`, `beo-stream`, `beo-pcap`, and `beo-sniff` — lets you inspect and interact with Mozart devices directly. The `beo-mozart` Rust library implements the same session sequence; see [Using the beo-mozart library](library.md).

The reference capture is an anonymized copy of the original session, made with `beo-pcap anonymize`. The documented claims were verified against the original capture and reproduce on the anonymized file.

Source and contributions: [github.com/stiefenm/beo-mozart-protocol](https://github.com/stiefenm/beo-mozart-protocol)
