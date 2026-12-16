#!/usr/bin/env python3
"""Find the largest inter-arrival gap of the RTP stream in a packet capture.

The session example sends RTP from a 10 ms loop to the speaker's UDP port 30000. A gap in
the arrival times of that stream in a capture taken on the sending host means the sender
stalled, whatever the microphone heard afterwards. This tool reads a classic pcap file and
reports the largest gap between consecutive UDP packets to the port, after the first
packet. A gap strictly over the threshold (default 30 ms) makes the capture unclean.

Usage:
    python3 -I tools/rtp_gap.py --pcap run.pcap --out gap.json [--port 30000] [--dst <ipv4>] [--max-gap-ms 30]
    python3 -I tools/rtp_gap.py --self-test

Input: a classic pcap file as `tcpdump -w run.pcap` writes it (both byte orders, microsecond
and nanosecond magic), link types 1 (Ethernet, also with 802.1Q tags), 101 (raw IP), 113
(Linux cooked) and 276 (Linux cooked v2). IPv4 only; only the first fragment of a datagram
is looked at. A pcapng file is refused; capture with `tcpdump -w`, not with a pcapng writer.
Files over 512 MiB are refused.

Record "rtp-gap/1" (written to --out): schema, pcap (basename), port, dst (null without
--dst), max_gap_threshold_ms, packets (the selected UDP packets), first_ts and last_ts (Unix
seconds of the first and last selected packet), max_gap_ms, gaps_over (a list of {at_s,
gap_ms} for every gap strictly over the threshold; at_s is the arrival time of the packet
before the gap, in seconds after the first packet), clean (true when gaps_over is empty;
null with fewer than 2 packets) and reason (null, or too_few_packets).

Standard library only; it runs under `python3 -I`.

Exit status: 0 the record was written (also for an unclean or too-short capture), 2 unusable
input or arguments.
"""
import argparse
import contextlib
import io
import ipaddress
import json
import os
import struct
import sys
import tempfile

SCHEMA = "rtp-gap/1"
MAX_PCAP_BYTES = 512 * 1024 * 1024
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
# classic pcap magic as it appears in the file: (byte order, nanoseconds per timestamp unit)
MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000),
    b"\xa1\xb2\xc3\xd4": (">", 1000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),
    b"\xa1\xb2\x3c\x4d": (">", 1),
}
LINKTYPES = (1, 101, 113, 276)
VLAN_TYPES = (0x8100, 0x88A8, 0x9100)


class ToolError(Exception):
    """Unusable input (exit 2)."""


def read_packets(path):
    """Yield (timestamp in ns, link type, frame bytes) for every record of a classic pcap file.

    Every length is checked against the bytes left in the file, so a cut or corrupt file is
    a ToolError and not a long read.
    """
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise ToolError("cannot read %s: %s" % (path, exc))
    if size > MAX_PCAP_BYTES:
        raise ToolError("%s is larger than 512 MiB" % path)
    with open(path, "rb") as fh:
        head = fh.read(24)
        if head[:4] == PCAPNG_MAGIC:
            raise ToolError("%s is a pcapng file; capture a classic pcap with `tcpdump -w`" % path)
        if len(head) < 24 or head[:4] not in MAGICS:
            raise ToolError("%s is not a classic pcap file (bad magic or shorter than the 24-byte header)" % path)
        end, unit_ns = MAGICS[head[:4]]
        linktype = struct.unpack(end + "I", head[20:24])[0] & 0x0FFFFFFF
        if linktype not in LINKTYPES:
            raise ToolError("%s has link type %d; supported are %s"
                            % (path, linktype, ", ".join(str(t) for t in LINKTYPES)))
        while True:
            rec = fh.read(16)
            if not rec:
                return
            if len(rec) < 16:
                raise ToolError("%s ends inside a record header (cut or corrupt)" % path)
            sec, frac, incl, _orig = struct.unpack(end + "IIII", rec)
            if incl > size - fh.tell():
                raise ToolError("%s has a record of %d bytes past the end of the file (cut or corrupt)"
                                % (path, incl))
            yield sec * 1_000_000_000 + frac * unit_ns, linktype, fh.read(incl)


def udp_destination(linktype, frame):
    """(destination IPv4 bytes, destination port) of a UDP datagram start, or None."""
    if linktype == 1:
        off = 12
        if len(frame) < off + 2:
            return None
        ethertype = struct.unpack_from(">H", frame, off)[0]
        tags = 0
        while ethertype in VLAN_TYPES and tags < 4:
            off += 4
            tags += 1
            if len(frame) < off + 2:
                return None
            ethertype = struct.unpack_from(">H", frame, off)[0]
        ip_off = off + 2
    elif linktype == 101:
        ethertype, ip_off = 0x0800, 0
    elif linktype == 113:
        if len(frame) < 16:
            return None
        ethertype, ip_off = struct.unpack_from(">H", frame, 14)[0], 16
    else:  # 276
        if len(frame) < 20:
            return None
        ethertype, ip_off = struct.unpack_from(">H", frame, 0)[0], 20
    if ethertype != 0x0800 or len(frame) < ip_off + 20 or frame[ip_off] >> 4 != 4:
        return None
    ihl = (frame[ip_off] & 0x0F) * 4
    if ihl < 20 or len(frame) < ip_off + ihl + 4 or frame[ip_off + 9] != 17:
        return None
    if struct.unpack_from(">H", frame, ip_off + 6)[0] & 0x1FFF:
        return None  # a later fragment carries no UDP header
    return frame[ip_off + 16:ip_off + 20], struct.unpack_from(">H", frame, ip_off + ihl + 2)[0]


def analyze_pcap(path, port, dst, max_gap_ms):
    if not 1 <= port <= 65535:
        raise ToolError("--port must be 1..65535")
    # `not (0 < x < inf)` also refuses nan, which every comparison treats as false: a nan
    # threshold would never be exceeded and every capture would be clean.
    if not 0 < max_gap_ms < float("inf"):
        raise ToolError("--max-gap-ms must be a positive finite number")
    dst_bytes = None
    if dst is not None:
        try:
            dst_bytes = ipaddress.IPv4Address(dst).packed
        except ValueError:
            raise ToolError("--dst %r is not an IPv4 address" % dst)
    limit_ns = max_gap_ms * 1e6
    first = prev = None
    packets = 0
    max_gap_ns = None
    gaps_over = []
    for ts, linktype, frame in read_packets(path):
        hit = udp_destination(linktype, frame)
        if hit is None or hit[1] != port or (dst_bytes is not None and hit[0] != dst_bytes):
            continue
        packets += 1
        if first is None:
            first = ts
        else:
            gap = ts - prev
            if max_gap_ns is None or gap > max_gap_ns:
                max_gap_ns = gap
            if gap > limit_ns:
                gaps_over.append({"at_s": round((prev - first) / 1e9, 6), "gap_ms": round(gap / 1e6, 3)})
        prev = ts
    enough = packets >= 2
    return {
        "schema": SCHEMA,
        "pcap": os.path.basename(path),
        "port": port,
        "dst": dst,
        "max_gap_threshold_ms": max_gap_ms,
        "packets": packets,
        "first_ts": None if first is None else round(first / 1e9, 6),
        "last_ts": None if prev is None else round(prev / 1e9, 6),
        "max_gap_ms": round(max_gap_ns / 1e6, 3) if enough else None,
        "gaps_over": gaps_over,
        "clean": (not gaps_over) if enough else None,
        "reason": None if enough else "too_few_packets",
    }


# ------------------------------------------------------------------------- self-test


class SelfTestFailure(Exception):
    pass


def check(cond, message):
    if not cond:
        raise SelfTestFailure(message)


def _ipv4_udp(dport, dst=(10, 0, 0, 2), sport=40000, frag=0, payload=b"\x80\x61" + b"\x00" * 30):
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, frag, 64, 17, 0,
                     bytes((10, 0, 0, 1)), bytes(dst))
    return ip + udp


def _frame(linktype, ip, ethertype=0x0800, vlan=False):
    if linktype == 1:
        eth = b"\x00" * 12
        if vlan:
            eth += struct.pack(">HH", 0x8100, 5)
        return eth + struct.pack(">H", ethertype) + ip
    if linktype == 101:
        return ip
    if linktype == 113:
        return struct.pack(">HHH8sH", 0, 1, 6, b"\x00" * 8, ethertype) + ip
    if linktype == 276:
        return struct.pack(">HHIHBB8s", ethertype, 0, 1, 1, 0, 6, b"\x00" * 8) + ip
    raise ValueError(linktype)


def _write_pcap(path, packets, linktype=1, nano=False, big=False):
    """packets: list of (ts_ns, frame bytes)."""
    end = ">" if big else "<"
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = struct.pack(end + "IHHiIII", magic, 2, 4, 0, 0, 65535, linktype)
    for ts_ns, frame in packets:
        sec, rem = divmod(ts_ns, 1_000_000_000)
        out += struct.pack(end + "IIII", sec, rem if nano else rem // 1000, len(frame), len(frame))
        out += frame
    with open(path, "wb") as fh:
        fh.write(out)


def _run_main(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def _gap_run(tmp, name, packets, extra=(), **kw):
    path = os.path.join(tmp, name)
    _write_pcap(path, packets, **kw)
    out = os.path.join(tmp, name + ".json")
    code, _, err = _run_main(["--pcap", path, "--out", out, *extra])
    check(code == 0, "%s: exit code %d: %s" % (name, code, err))
    with open(out, encoding="utf-8") as fh:
        return json.load(fh)


def self_test():
    t0 = 1_700_000_000_000_000_000  # Unix ns
    ms = 1_000_000

    def stream(count, step_ms=10, linktype=1, start=0):
        return [(t0 + (start + i * step_ms) * ms, _frame(linktype, _ipv4_udp(30000))) for i in range(count)]

    with tempfile.TemporaryDirectory() as tmp:
        rec = _gap_run(tmp, "steady.pcap", stream(100))
        check(rec["schema"] == "rtp-gap/1", "rtp-gap/1 schema")
        check(rec["packets"] == 100, "100 packets, got %r" % rec["packets"])
        check(rec["max_gap_ms"] == 10.0, "max gap 10 ms, got %r" % rec["max_gap_ms"])
        check(rec["gaps_over"] == [] and rec["clean"] is True and rec["reason"] is None, "a steady stream is clean")
        check(rec["pcap"] == "steady.pcap" and rec["port"] == 30000 and rec["dst"] is None
              and rec["max_gap_threshold_ms"] == 30.0, "record header: %r" % rec)
        check(abs(rec["first_ts"] - 1_700_000_000.0) < 1e-6 and abs(rec["last_ts"] - 1_700_000_000.99) < 1e-6,
              "first and last timestamps: %r %r" % (rec["first_ts"], rec["last_ts"]))

        # one 45 ms gap after packet 50 (arrival 0.5 s)
        packets = stream(51) + stream(50, start=500 + 45)
        rec = _gap_run(tmp, "gap.pcap", packets)
        check(rec["clean"] is False and rec["max_gap_ms"] == 45.0, "a 45 ms gap: %r" % rec)
        check(len(rec["gaps_over"]) == 1 and abs(rec["gaps_over"][0]["at_s"] - 0.5) < 1e-6
              and rec["gaps_over"][0]["gap_ms"] == 45.0, "gaps_over: %r" % rec["gaps_over"])
        rec = _gap_run(tmp, "gap-wide.pcap", packets, ["--max-gap-ms", "50"])
        check(rec["clean"] is True and rec["max_gap_threshold_ms"] == 50.0, "a 45 ms gap under --max-gap-ms 50")
        rec = _gap_run(tmp, "gap-edge.pcap", packets, ["--max-gap-ms", "45"])
        check(rec["clean"] is True, "a gap exactly on the threshold is not over it")

        # every supported link type, byte order and time resolution reads the same stream
        for linktype in (1, 101, 113, 276):
            for nano, big in ((False, False), (True, False), (False, True), (True, True)):
                name = "lt%d-%d%d.pcap" % (linktype, nano, big)
                rec = _gap_run(tmp, name, stream(60, linktype=linktype), linktype=linktype, nano=nano, big=big)
                check(rec["packets"] == 60 and rec["max_gap_ms"] == 10.0 and rec["clean"] is True,
                      "%s: %r" % (name, rec))

        # other ports, IPv6, ARP and non-UDP frames are ignored, and a gap in the selected stream
        # is still a gap while other traffic continues; a VLAN-tagged frame is read
        mixed = []
        for i in range(100):
            ts = t0 + i * 10 * ms
            if not 30 <= i < 34:  # 40 ms without a selected packet
                mixed.append((ts, _frame(1, _ipv4_udp(30000), vlan=(i % 2 == 1))))
            mixed.append((ts + 1 * ms, _frame(1, _ipv4_udp(30001))))  # another port
            mixed.append((ts + 2 * ms, _frame(1, b"\x60" + b"\x00" * 60, ethertype=0x86DD)))  # IPv6
            mixed.append((ts + 3 * ms, _frame(1, b"\x00" * 28, ethertype=0x0806)))  # ARP
            tcp = bytearray(_ipv4_udp(30000))
            tcp[9] = 6  # protocol TCP, same bytes at the port position
            mixed.append((ts + 4 * ms, _frame(1, bytes(tcp))))
        rec = _gap_run(tmp, "mixed.pcap", mixed)
        check(rec["packets"] == 96, "only the selected packets are counted: %r" % rec["packets"])
        check(rec["max_gap_ms"] == 50.0 and rec["clean"] is False and len(rec["gaps_over"]) == 1,
              "the gap shows while other traffic runs: %r" % rec)
        check(abs(rec["gaps_over"][0]["at_s"] - 0.29) < 1e-6, "gap position: %r" % rec["gaps_over"])

        # --dst selects one destination; a later fragment is not a datagram start, a first fragment is
        two = []
        for i in range(50):
            two.append((t0 + i * 10 * ms, _frame(1, _ipv4_udp(30000, dst=(10, 0, 0, 2)))))
            two.append((t0 + i * 10 * ms + 5 * ms, _frame(1, _ipv4_udp(30000, dst=(10, 0, 0, 3)))))
        rec = _gap_run(tmp, "dst.pcap", two, ["--dst", "10.0.0.3"])
        check(rec["packets"] == 50 and rec["dst"] == "10.0.0.3" and rec["max_gap_ms"] == 10.0, "--dst: %r" % rec)
        rec = _gap_run(tmp, "nodst.pcap", two)
        check(rec["packets"] == 100 and rec["max_gap_ms"] == 5.0, "both destinations without --dst: %r" % rec)
        frag = [(t0, _frame(1, _ipv4_udp(30000, frag=0x2000))),  # first fragment, more fragments follow
                (t0 + 10 * ms, _frame(1, _ipv4_udp(30000, frag=0x00B9))),  # later fragment
                (t0 + 20 * ms, _frame(1, _ipv4_udp(30000)))]
        rec = _gap_run(tmp, "frag.pcap", frag)
        check(rec["packets"] == 2 and rec["max_gap_ms"] == 20.0, "fragments: %r" % rec)
        rec = _gap_run(tmp, "port.pcap", stream(20), ["--port", "30001"])
        check(rec["packets"] == 0 and rec["port"] == 30001, "--port: %r" % rec)

        # fewer than 2 matching packets: no verdict
        for name, packets in (("none.pcap", []), ("one.pcap", stream(1))):
            rec = _gap_run(tmp, name, packets)
            check(rec["clean"] is None and rec["reason"] == "too_few_packets" and rec["max_gap_ms"] is None
                  and rec["gaps_over"] == [], "%s: %r" % (name, rec))
        check(rec["packets"] == 1 and rec["first_ts"] == rec["last_ts"], "one packet: first and last agree")

        # unusable files are exit 2 with a message, never a hang or a trace
        with open(os.path.join(tmp, "ng.pcapng"), "wb") as fh:
            fh.write(struct.pack("<IIIHHq", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1) + struct.pack("<I", 28))
        code, _, err = _run_main(["--pcap", os.path.join(tmp, "ng.pcapng"), "--out", os.path.join(tmp, "x.json")])
        check(code == 2 and "tcpdump -w" in err, "pcapng is refused naming tcpdump -w: %d %r" % (code, err))
        good = os.path.join(tmp, "steady.pcap")
        with open(good, "rb") as fh:
            blob = fh.read()
        for name, content in (("empty.pcap", b""), ("short.pcap", blob[:10]), ("magic.pcap", b"\x00" * 64),
                              ("cut.pcap", blob[:-5]),
                              ("huge.pcap", blob[:24] + struct.pack("<IIII", 1, 0, 0x7FFFFFFF, 0x7FFFFFFF) + b"\x00" * 8),
                              ("link.pcap", blob[:20] + struct.pack("<I", 9999) + blob[24:])):
            path = os.path.join(tmp, name)
            with open(path, "wb") as fh:
                fh.write(content)
            code, _, err = _run_main(["--pcap", path, "--out", os.path.join(tmp, "x.json")])
            check(code == 2 and err.startswith("error:"), "%s is refused: %d %r" % (name, code, err))
        code, _, err = _run_main(["--pcap", os.path.join(tmp, "missing.pcap"), "--out", os.path.join(tmp, "x.json")])
        check(code == 2, "a missing file is exit 2")
        code, _, err = _run_main(["--pcap", good, "--out", os.path.join(tmp, "x.json"), "--dst", "not-an-ip"])
        check(code == 2, "a bad --dst is exit 2")
        # a threshold that no gap can exceed (nan, inf) or that every gap exceeds is refused,
        # not turned into a silent pass
        for bad in ("nan", "inf", "-inf", "0", "-5"):
            code, _, err = _run_main(["--pcap", good, "--out", os.path.join(tmp, "x.json"),
                                      "--max-gap-ms=%s" % bad])
            check(code == 2 and "--max-gap-ms" in err, "--max-gap-ms %s is refused: %d %r" % (bad, code, err))
        global MAX_PCAP_BYTES
        saved, MAX_PCAP_BYTES = MAX_PCAP_BYTES, 100
        try:
            code, _, err = _run_main(["--pcap", good, "--out", os.path.join(tmp, "x.json")])
        finally:
            MAX_PCAP_BYTES = saved
        check(code == 2 and "512 MiB" in err, "a file over the size limit is refused: %d %r" % (code, err))

    print("self-test ok")
    return 0


# ------------------------------------------------------------------------------ main


def main(argv=None):
    parser = argparse.ArgumentParser(description="Largest inter-arrival gap of the RTP stream in a pcap.")
    parser.add_argument("--self-test", action="store_true", help="run on synthetic captures and exit")
    parser.add_argument("--pcap", help="classic pcap file")
    parser.add_argument("--out", help="rtp-gap/1 record to write")
    parser.add_argument("--port", type=int, default=30000, help="UDP destination port (default 30000)")
    parser.add_argument("--dst", help="only packets to this IPv4 address")
    parser.add_argument("--max-gap-ms", type=float, default=30.0, help="gap threshold (default 30)")
    args = parser.parse_args(argv)
    if args.self_test:
        try:
            return self_test()
        except (SelfTestFailure, ToolError, KeyError) as exc:
            print("self-test FAILED: %s" % (exc,))
            return 1
    if not args.pcap or not args.out:
        parser.error("--pcap and --out are required")
    try:
        record = analyze_pcap(args.pcap, args.port, args.dst, args.max_gap_ms)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2)
            fh.write("\n")
    except (ToolError, OSError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    print("rtp-gap: %d packets, max gap %s ms, clean %s"
          % (record["packets"], record["max_gap_ms"], json.dumps(record["clean"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
