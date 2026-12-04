#!/usr/bin/env python3
"""Measure the lead of the BEDE ID=1 presentation timestamp against the sender's clocks.

For every RTP packet on UDP 30000 that carries a BEDE header extension, the script
reads the ID=1 element (2-byte prefix, then the 64-bit nanosecond stamp) and compares
the stamp with the RTP sender's own SPTP clock, read from its Sync and Follow_Up
messages on UDP 3195 (value format `(seconds << 32) | nanoseconds`). It also compares
the stamp with the idle PTP clock (IEEE 1588 Sync/Follow_Up on UDP 3319/3320) when
that clock is present in the capture.

Usage:
    python3 -I tools/bede_lead.py captures/session-lifecycle.pcap [--dump]

Standard library only; it runs under `python3 -I -S`. The pcap parser is manual
(Ethernet, Linux cooked capture, IPv4, UDP; classic pcap, micro- or nanosecond).

Sign convention: lead = BEDE stamp minus leader clock. A negative lead means the
stamp is behind the clock; a positive lead means the stamp is ahead of it.

Output lines that carry the documented figures:
  * The two "envelope lead" lines. Per 5 s window the script takes the largest
    (stamp minus capture time) over the RTP packets and the largest (SPTP value minus
    capture time) over the Sync, and separately the Follow_Up, messages, then
    subtracts. Keeping only the least-delayed packet of each stream cancels the
    network delay, provided RTP and SPTP share the same minimum path delay. The
    summary line gives the median over the windows, against Sync and against FU.
  * The "lead vs SPTP Sync-fit" line: the stamp against a linear fit of the Sync
    values over capture time, with mean, median, min and max (each with its frame
    number). Its minimum shows the latest-arriving packet relative to its stamp.

The "lead vs idle-PTP GM" line compares the stamp with a different clock (the idle
PTP clock, about 87.6 s ahead of the SPTP clock in the reference capture). It is not
a timing figure for a native leader.

With --dump the script writes `<input>.leads.tsv` next to the input file (per-packet
lead against the nearest preceding Sync).
"""
import struct, sys, statistics as st
from collections import defaultdict


def read_pcap(path):
    with open(path, 'rb') as f:
        data = f.read()
    magic = data[:4]
    if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1'):
        e = '<'
    else:
        e = '>'
    nano = magic in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d')
    linktype = struct.unpack(e + 'I', data[20:24])[0]
    off = 24
    n = 0
    while off + 16 <= len(data):
        ts_s, ts_u, incl, orig = struct.unpack(e + 'IIII', data[off:off + 16])
        off += 16
        pkt = data[off:off + incl]
        off += incl
        n += 1
        t = ts_s + ts_u * (1e-9 if nano else 1e-6)
        yield n, t, linktype, pkt


def udp_of(linktype, pkt):
    if linktype == 1:
        et = struct.unpack('>H', pkt[12:14])[0]
        p = 14
        while et in (0x8100, 0x88a8):
            et = struct.unpack('>H', pkt[p + 2:p + 4])[0]
            p += 4
        if et != 0x0800:
            return None
        ip = pkt[p:]
    elif linktype == 113:
        if struct.unpack('>H', pkt[14:16])[0] != 0x0800:
            return None
        ip = pkt[16:]
    else:
        return None
    if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 17:
        return None
    ihl = (ip[0] & 15) * 4
    src = '.'.join(map(str, ip[12:16]))
    dst = '.'.join(map(str, ip[16:20]))
    u = ip[ihl:]
    sp, dp, ln = struct.unpack('>HHH', u[:6])
    return src, dst, sp, dp, u[8:ln]


def ptp1588_ts(b, o=34):
    sec = int.from_bytes(b[o:o + 6], 'big')
    ns = int.from_bytes(b[o + 6:o + 10], 'big')
    return sec * 10**9 + ns


def linfit(xs, ys):
    mx, my = st.fmean(xs), st.fmean(ys)
    sxx = sum((x - mx) ** 2 for x in xs)
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    a = sxy / sxx if sxx else 1.0
    return a, my - a * mx


def main(path, dump=False):
    rtp = []           # (frame, t, src, dst, seq, rtpts, bede_ns, prefix, flags)
    sptp = []          # (frame, t, src, dst, type, seq, ts_ns)
    ptp_sync = {}      # (src, seq) -> (frame, t, origin_ns)
    ptp_fu = {}        # (src, seq) -> (frame, t, precise_ns)
    announces = defaultdict(list)
    t0 = None
    for n, t, lt, pkt in read_pcap(path):
        if t0 is None:
            t0 = t
        r = udp_of(lt, pkt)
        if not r:
            continue
        src, dst, sp, dp, pl = r
        if dp == 30000 and len(pl) >= 32 and pl[0] >> 6 == 2 and pl[12:14] == b'\xbe\xde':
            seq, rts = struct.unpack('>HI', pl[2:8])
            # walk one-byte extension elements
            ext = pl[16:16 + 4 * struct.unpack('>H', pl[14:16])[0]]
            i = 0
            bede = prefix = flags = None
            while i < len(ext):
                if ext[i] == 0:
                    i += 1
                    continue
                eid, L = ext[i] >> 4, (ext[i] & 15) + 1
                d = ext[i + 1:i + 1 + L]
                if eid == 1 and L == 10:
                    prefix = d[:2].hex()
                    bede = int.from_bytes(d[2:10], 'big')
                elif eid == 3:
                    flags = d[0]
                i += 1 + L
            pt = pl[1] & 0x7f
            rtp.append((n, t, src, dst, seq, rts, bede, prefix, flags, pt))
        elif (sp == 3195 or dp == 3195) and len(pl) == 44:
            ty = pl[0] & 0x0f
            seq = struct.unpack('>H', pl[30:32])[0]
            v = struct.unpack('>Q', pl[36:44])[0]
            sptp.append((n, t, src, dst, ty, seq, (v >> 32) * 10**9 + (v & 0xffffffff)))
        elif dp in (3319, 3320) and len(pl) >= 44 and (pl[1] & 0x0f) == 2:
            ty = pl[0] & 0x0f
            seq = struct.unpack('>H', pl[30:32])[0]
            if ty == 0:
                ptp_sync[(src, seq)] = (n, t, ptp1588_ts(pl))
            elif ty == 8:
                ptp_fu[(src, seq)] = (n, t, ptp1588_ts(pl))
            elif ty == 0xb and len(pl) >= 64:
                announces[(src, dst)].append((n, pl[47], pl[53:61].hex(), pl[20:28].hex()))

    print(f'## {path}  (t0={t0:.6f})')
    # --- PTP grandmaster(s)
    for k, v in announces.items():
        prios = sorted(set(x[1] for x in v)); gms = sorted(set(x[2] for x in v))
        print(f'Announce {k[0]}->{k[1]}: n={len(v)} frames {v[0][0]}..{v[-1][0]} prio1={prios} GM={gms}')
    # idle-PTP mapping per master IP: GM_time = t*a + b, from Sync/FU pairs
    ptp_maps = {}
    by_src = defaultdict(list)
    for (src, seq), (fn, tf, prec) in ptp_fu.items():
        s = ptp_sync.get((src, seq))
        if s:
            by_src[src].append((s[1], prec, s[0], fn))  # Sync capture time, precise origin
    for src, L in by_src.items():
        L.sort()
        offs = [p / 1e9 - ts for ts, p, *_ in L]
        a, b = linfit([x[0] for x in L], [x[1] / 1e9 for x in L])
        ptp_maps[src] = (L, offs)
        print(f'idle-PTP master {src}: {len(L)} Sync/FU pairs frames {L[0][2]}..{L[-1][3]}  '
              f'GM-cap offset median {st.median(offs):.6f}s range {min(offs):.6f}..{max(offs):.6f}  slope {a:.6f}')

    if not rtp:
        print('no RTP'); return
    # group RTP by stream
    streams = defaultdict(list)
    for r in rtp:
        streams[(r[2], r[3])].append(r)
    for (src, dst), R in streams.items():
        R = [r for r in R if r[6] is not None]
        if len(R) < 10:
            continue
        print(f'\n-- RTP stream {src}->{dst}: {len(R)} pkts frames {R[0][0]}..{R[-1][0]} '
              f'PT={sorted(set(r[9] for r in R))} prefix={sorted(set(r[7] for r in R))}')
        # RTP ts vs BEDE
        rel = [r[6] - r[5] * 1000 for r in R]
        print(f'   bede_ns - rtp_ts*1000: {sorted(set(rel))[:5]}{"..." if len(set(rel))>5 else ""} '
              f'(mod 2^32*1000 effects ignored)')
        bs = R[0][6] - (R[0][1] - t0) * 1e9
        # BEDE vs capture-time (slope)
        a, b = linfit([r[1] for r in R], [r[6] / 1e9 for r in R])
        print(f'   BEDE slope vs capture clock {a:.6f}; first BEDE {R[0][6]/1e9:.6f}s at cap {R[0][1]-t0:.6f}s')
        # SPTP for this leader (leader == RTP src)
        S = [s for s in sptp if s[2] == src and s[4] in (0, 8)]
        D = [s for s in sptp if s[3] == src and s[4] == 1]
        if S:
            dreq = {s[5]: s for s in D}
            sy = {s[5]: s for s in S if s[4] == 0}
            fu = {s[5]: s for s in S if s[4] == 8}
            print(f'   SPTP: {len(D)} Delay_Req, {len(sy)} Sync, {len(fu)} FU from leader {src}; '
                  f'first frame {S[0][0]}')
            for name, M in (('Sync', sy), ('FU', fu)):
                xs = sorted(M.values(), key=lambda s: s[1])
                offs = [s[6] / 1e9 - s[1] for s in xs]  # leader clock minus capture time at receipt
                print(f'   SPTP {name} (leaderclock - captime): median {st.median(offs):.6f} '
                      f'min {min(offs):.6f} max {max(offs):.6f} spread {1e3*(max(offs)-min(offs)):.3f}ms')
            # use FU and Sync max offset envelope? use per-sample nearest Sync offset (Sync value ~ send time)
            xs = sorted(sy.values(), key=lambda s: s[1])
            sa, sb = linfit([s[1] for s in xs], [s[6] / 1e9 for s in xs])
            resid = [s[6] / 1e9 - (sa * s[1] + sb) for s in xs]
            print(f'   SPTP Sync fit slope {sa:.7f}, resid rms {1e3*st.pstdev(resid):.3f}ms max|{1e3*max(map(abs,resid)):.3f}|ms')
            # Also the 'min offset' envelope: one-way delay > 0 => leader clock at capture = value + d
            # lead vs SPTP (linear fit of Sync values)
            leads = [(r[6] / 1e9 - (sa * r[1] + sb)) * 1e3 for r in R]
            report_leads('lead vs SPTP Sync-fit', R, leads, t0)
            # lead vs nearest-preceding SPTP Sync (local, extrapolate at slope 1)
            import bisect
            st_t = [s[1] for s in xs]
            leads2 = []
            for r in R:
                i = bisect.bisect_right(st_t, r[1]) - 1
                if i < 0:
                    i = 0
                s = xs[i]
                leads2.append((r[6] / 1e9 - (s[6] / 1e9 + (r[1] - s[1]))) * 1e3)
            report_leads('lead vs nearest prev SPTP Sync (slope 1)', R, leads2, t0)
            # min-delay envelope: per 5 s window, max(value - captime) for RTP-BEDE and SPTP Sync/FU
            W = defaultdict(lambda: [None, None, None])
            for r in R:
                k = int((r[1] - R[0][1]) // 5); x = r[6] / 1e9 - r[1]
                W[k][0] = x if W[k][0] is None else max(W[k][0], x)
            for s_ in S:
                k = int((s_[1] - R[0][1]) // 5); y = s_[6] / 1e9 - s_[1]
                j = 1 if s_[4] == 0 else 2
                W[k][j] = y if W[k][j] is None else max(W[k][j], y)
            env = [(k, 1e3 * (v[0] - v[1]), 1e3 * (v[0] - v[2])) for k, v in sorted(W.items()) if None not in v]
            print('      envelope lead (max(BEDE-cap) - max(Sync-cap)) / (.. - max(FU-cap)) per 5s, ms:',
                  ' '.join(f'{k*5}s:{a:.2f}/{b:.2f}' for k, a, b in env))
            if env:
                print(f'      envelope lead vs Sync: median {st.median([e[1] for e in env]):.3f} ms; vs FU: median {st.median([e[2] for e in env]):.3f} ms')
        else:
            print('   no SPTP from this RTP sender')
        for msrc, (L, offs) in ptp_maps.items():
            a, b = linfit([x[0] for x in L], [x[1] / 1e9 for x in L])
            leads = [(r[6] / 1e9 - (a * r[1] + b)) * 1e3 for r in R]
            report_leads(f'lead vs idle-PTP GM {msrc}', R, leads, t0)
        if dump:
            with open(path + '.leads.tsv', 'w') as f:
                f.write('frame\tcap_t\tseq\trtp_ts\tbede_ns\tflags\tlead_sptp_ms\n')
                for r, l in zip(R, leads2 if S else [0] * len(R)):
                    f.write(f'{r[0]}\t{r[1]-t0:.6f}\t{r[4]}\t{r[5]}\t{r[6]}\t{r[8]}\t{l:.3f}\n')


def report_leads(name, R, leads, t0):
    n = len(leads)
    q = sorted(leads)
    k = max(1, n // 10)
    first = leads[:k]; last = leads[-k:]
    print(f'   {name}: mean {st.fmean(leads):.3f} ms, median {st.median(leads):.3f}, '
          f'min {q[0]:.3f} (frame {R[leads.index(q[0])][0]}), max {q[-1]:.3f} (frame {R[leads.index(q[-1])][0]}), '
          f'p5 {q[n//20]:.3f} p95 {q[19*n//20]:.3f}')
    print(f'      first 10% mean {st.fmean(first):.3f}, last 10% mean {st.fmean(last):.3f}; '
          f'first 5 pkts {[round(x,2) for x in leads[:5]]}')
    # per 5s bins
    bins = defaultdict(list)
    for r, l in zip(R, leads):
        bins[int((r[1] - R[0][1]) // 5)].append(l)
    print('      5s bins (min/median):', ' '.join(f'{b*5}s:{min(v):.1f}/{st.median(v):.1f}' for b, v in sorted(bins.items())))


USAGE = 'usage: python3 -I tools/bede_lead.py <capture.pcap> [--dump]'


if __name__ == '__main__':
    if len([a for a in sys.argv[1:] if a != '--dump']) < 1 or sys.argv[1] == '--dump':
        print(USAGE, file=sys.stderr)
        sys.exit(2)
    main(sys.argv[1], '--dump' in sys.argv)
