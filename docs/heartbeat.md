# TCP Heartbeat

**Port:** TCP 1234
**Direction:** Leader connects to speaker:1234
**Interval:** Every 5 seconds (4.98 to 5.02 s in the reference capture)
**Payload:** Single byte `0x0A`

## Overview

The leader keeps a TCP connection to the listener on port 1234 and sends a
single `0x0A` byte every 5 seconds. In the reference capture this runs for the
duration of the audio session: the connection opens 49 ms after the XMPP
session-request and the last byte is sent 1.64 s before the Disconnect.

**Evidence for this page.** Every capture-derived value on this page was first
verified on the original capture of a Beolink session between two speakers
(both advertise `fv=6.2.0.44` in their mDNS TXT records; recorded 2026-06-13)
and reproduces on the anonymized reference capture
`captures/session-lifecycle.pcap`, which is the capture cited below. "Frame"
means the Wireshark frame number. In that capture the leader is the Beosound
Level (it opens the connection) and the listener is the Beosound Emerge.
Statements marked "code-derived" come from the `beo-mozart` crate and are not
observations of a B&O speaker; live tests are dated where the date is known.

## Protocol

### Connection

The leader opens a TCP connection to `{speaker_ip}:1234` from an ephemeral port.
In the capture the listener answers the SYN with a SYN-ACK 13 ms later and sends
no application data on this connection at any time: its only frames are the
SYN-ACK, 15 pure ACKs of the heartbeat bytes (ACK latency 0.9 to 15.2 ms, median
1.2 ms) and one ACK of the leader's FIN. The destination address is the RTP destination.

### Message Format

```mermaid
packet-beta
    0-7: "0x0A (heartbeat byte, sent every 5s)"
```

All 15 data segments in the capture carry one byte, `0x0A`. The data flows in
one direction only; the listener only acknowledges.

### Timing

Measured on the reference capture (times relative to the SYN):

```
T+0.000s   SYN (leader to speaker:1234), 73 ms after the ConnectRequest
T+0.013s   SYN-ACK
T+0.025s   ACK
T+0.027s   Send 0x0A (initial heartbeat), 59 ms after the session result
T+5.0s     Send 0x0A
T+10.0s    Send 0x0A
...        15 bytes in 71.7 s, interval 4.98 to 5.02 s
T+end      FIN from the leader, 9 ms after the Disconnect
```

The last byte is sent 1.64 s before the Disconnect, and the connection is closed
by a FIN from the leader 9 ms after it (frame 8005); the listener acknowledges
that FIN (frame 8008), and the capture holds no FIN from the listener on this
connection.

## FIN Behavior

**What the capture shows.** The listener sends no FIN on the heartbeat
connection in the 71.7 s of the capture. A FIN from the listener (frame 206,
source port 1234) appears 1.3 ms after the first heartbeat byte, but on a
different TCP connection: its destination is another ephemeral port of the
leader, the capture holds no SYN for it (it was opened before the capture
started), and the leader answers it with a RST 16 ms later (frame 210). Whether
this FIN relates to the heartbeat connection that was just opened is not
established (see Open Questions).

**What the library does (code-derived).** The `beo-mozart` heartbeat source
documents that the speaker sends a TCP FIN after the first byte and that this is
normal; the source has no date or firmware for that observation, and the
capture does not show it on the heartbeat connection. The library never reads
from the socket, so a FIN is not seen, and it stops only on a write error.

**Practical implementation guidance (follows from the library's design):** a
peer FIN shows as a read event: a readable condition on the socket (for
example `EPOLL_IN`, a `poll` readable flag, or a zero-byte `read()`). The
library does not close its write half or reconnect when this happens, because it
does not read. If your implementation does read:

- Ignore a FIN read event (zero-byte read or EPOLL_IN with no data)
- Continue writing `0x0A` every 5s without resetting the interval
- Do not close the socket from your end
- Do not reconnect because of a FIN alone
- Stop the heartbeat when the session ends or a write fails

## Purpose

The purpose of the heartbeat is not determined. The capture shows its timing and
nothing the listener does in reaction to it: the listener only acknowledges the
bytes. The questions about its purpose (session health monitoring, WiFi
keepalive, NAT keepalive) are in Open Questions.

## Error Handling

The library continues the session when the heartbeat connection fails (connect
refused, write error); this is code-derived (`run_heartbeat`: a failed connect is
returned as an error that the session code logs and ignores, a failed write ends
the heartbeat):

```rust
async fn heartbeat_loop(addr: String) {
    let target = format!("{}:1234", addr);
    match TcpStream::connect(&target).await {
        Ok(mut stream) => {
            if stream.write_all(&[0x0A]).await.is_err() {
                return;  // Initial write failed, stop heartbeat
            }
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                if stream.write_all(&[0x0A]).await.is_err() {
                    break;  // Connection lost, stop heartbeat
                }
            }
        }
        Err(_) => {
            // Continue session without heartbeat
        }
    }
}
```

## Lifecycle

| Session Event | Heartbeat State |
|---|---|
| Session establishing | Not started |
| session-request received | Connection opens 49 ms later (capture); the library starts it at that point (code-derived) |
| Audio playing | Running (0x0A every 5s) |
| Audio paused | Running (3 bytes inside the 16.6 s pause in the capture) |
| Session teardown | Leader FIN 9 ms after the Disconnect (capture) |
| Speaker unreachable | Write error, loop exits (code-derived) |

The heartbeat target address is the same IP as the RTP target (the
`receiverAddress` in the XMPP session-request): in the capture the SYN goes to
the RTP destination address, port 1234.

## Open Questions

**Q: What is the purpose of the heartbeat?**
It may serve session health monitoring, WiFi keepalive or NAT keepalive; the
capture does not distinguish between these, and no test of this project was
designed to. Whether the 0x0A byte specifically (rather than any TCP traffic)
matters is not determined.

**Q: What is the speaker-side timeout for detecting missing heartbeats?**
The timeout cannot be determined from packet captures alone. Live testing with
delayed heartbeats would be required.

**Q: Does the speaker terminate the session if no heartbeat is received within a specific period?**
Sessions have been observed working without heartbeat (in live testing; date
and firmware not recorded), but whether speakers have a hard timeout is unknown.

**Q: Does the speaker send a FIN after the first heartbeat byte?**
The library source says so; the capture shows a speaker FIN 1.3 ms after the
first byte on another connection, not on the heartbeat connection. Whether the
FIN replaces an older heartbeat connection from the same leader, and whether it
occurs when the leader is not a B&O speaker, is not determined.
