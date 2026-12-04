# beo-sniff

Monitor live B&O Mozart protocol traffic on the local network. Listens for PTP, SPTP, or RTP/BEDE packets and prints one line per received packet.

## Prerequisites

No special privileges required. `beo-sniff` uses standard UDP sockets — **no root or `CAP_NET_RAW`** is needed. This works because the ports (UDP 3195, 3319 and 30000 by default) are above 1023, so any process can bind them.

Build:

```sh
cargo build --release --bin beo-sniff
```

## Subcommands

### ptp

Listen for PTP messages on the multicast group `224.0.0.107:3319`. Joins the multicast group and prints one line per received PTP message.

```sh
beo-sniff ptp
```

Press `^C` to stop.

**Example output** (a run on 2026-12-02 on a LAN where one device sent Sync; the address is replaced):

```
Listening for PTP on 224.0.0.107:3319... ^C to stop
+0.370s  PTP  Sync  from 192.168.1.20:3319  len=44
+0.370s  PTP  Sync  from 192.168.1.20:3319  len=44
+1.393s  PTP  Sync  from 192.168.1.20:3319  len=44
```

The socket is bound to port 3319 only, so only messages sent to that port appear (Sync here). Announce and Follow_Up are sent to port 3320 in the reference capture and are not shown. Each Sync appears twice, as it does at the start of the reference capture (packets 1 and 2 of `beo-pcap decode`).

**Note:** Only one process can bind to port 3319 at a time. If another PTP listener (e.g. `beo-stream`) is running, `beo-sniff ptp` will fail with a port-in-use error.

### sptp

Listen for SPTP (virtual clock) packets on UDP port 3195.

```sh
beo-sniff sptp
```

Press `^C` to stop.

**Example output** (not a live run: the lines are built from the first SPTP packets of the reference capture, in the format of the source; addresses are placeholders). A leader host receives the listener's Delay_Req, and a listener host receives the leader's Sync and Follow_Up from port 3195:

```
Listening for SPTP on port 3195... ^C to stop
+0.000s  SPTP  seq=1  from 192.168.1.20:36739  len=44
+0.000s  SPTP  seq=1  from 192.168.1.10:3195  len=44
```

The SPTP sequence number is extracted from bytes [30..32] of the payload (big-endian u16). `len` is the UDP payload length (44 in the capture).

### rtp

Listen for RTP/BEDE audio packets on a configurable UDP port (default 30000).

```sh
# Listen on default port 30000
beo-sniff rtp

# Listen on a custom port
beo-sniff rtp --port 30001
```

Press `^C` to stop.

**Example output** (not a live run: the lines are built from the first three RTP packets of the reference capture, with the times at which the capture recorded them; the address is a placeholder):

```
Listening for RTP/BEDE on port 30000... ^C to stop
+0.000s  RTP  seq=13215  ts=1467770826  PT=97  from 192.168.1.10:48088  len=344
+0.001s  RTP  seq=13216  ts=1467780826  PT=97  from 192.168.1.10:48088  len=344
+0.019s  RTP  seq=13217  ts=1467790826  PT=97  from 192.168.1.10:48088  len=344
```

Fields: `seq` = RTP sequence number, `ts` = RTP timestamp (it increases by 10,000 per packet in the capture), `PT` = payload type (97 in the capture, which decodes as LC3plus HR), `len` = UDP payload length.

## Options Reference

| Flag | Subcommand | Type | Default | Description |
|------|-----------|------|---------|-------------|
| `--port` | `rtp` | u16 | `30000` | UDP port to listen on |

## Progress Display

When no packets arrive for more than 2 seconds, `beo-sniff` prints a progress line to stderr every second:

```
RTP: 00:00:02  0 pkts  0 errors  ^C to stop
RTP: 00:00:03  0 pkts  0 errors  ^C to stop
```

(`beo-sniff rtp --port 39999` on 2026-12-02 with nothing sending to that port; the label is `PTP`, `SPTP` or `RTP` by subcommand, and on a terminal the line is redrawn in place.)

The progress line is suppressed while packets are actively arriving to avoid interleaving with packet output. Press `^C` to stop at any time.

## Port Conflicts

Each subcommand binds to a specific port:

| Subcommand | Port | Conflict source |
|-----------|------|----------------|
| `ptp` | 3319 | Another PTP listener or `beo-stream` |
| `sptp` | 3195 | Another SPTP listener or `beo-stream` |
| `rtp` | 30000 (default) | Active `beo-stream` sender on the same machine |

If you get "port already in use", stop any competing process or use `--port` to choose a different port (for `rtp` only).
