#!/usr/bin/env python3
"""Find the onset of a tone in a microphone recording and map it to the host clock.

A speaker's REST playback state changing to "started" is an automatic marker, but it is
not the moment sound comes out. To measure the gap, record the room with a host
microphone while a test tone starts, and align the recording to wall-clock time with a
click played on the host's own sound output. This tool does the arithmetic. It has five
subcommands:

  click         Play a short sine burst on the host (closed player list: pw-play, aplay)
                and write its wall-clock start to click.json.
  analyze       Find the click onset and the later tone onset in a recording (Goertzel
                band power per window against a noise floor taken from the first
                seconds), map the tone onset to wall-clock time, and, given a
                beo-stream-timing/1 record, report it relative to the run start and to
                three marks. Writes a "mic-onset/1" record.
  content       Find the start of OUR audio, not the speaker's own start-up burst: the first
                content-band pulse train (three 100 ms pulses, 100 ms gaps, then a continuous
                tone from 600 ms) after the click. The burst is reported separately and
                counts toward nothing. Writes a "mic-content/1" record. Needs a tone made
                with the example's --tone-marker.
  click-repeat  Run `click` three or more times in one recording, then measure the
                precision of the click-to-wall-clock mapping from those clicks alone:
                the spread and the standard deviation of the residuals. Writes a
                "mic-click-repeat/1" record.
  gate          Check that a recorded tone is audible to the microphone: the tone-band
                power over the loudest 2 s against the median band power of the first
                second (the noise floor). Exit 0 when the margin is met, 3 when not.

Usage:
    python3 -I tools/mic_onset.py click --out click.json [--freq 2000] [--ms 20] [--player pw-play]
    python3 -I tools/mic_onset.py analyze --wav run.wav --click-json click.json --out result.json \\
        [--tone-freq 1000] [--click-freq 2000] [--window-ms 5] [--threshold-db 20] \\
        [--floor-s 0.5] [--min-gap-ms 200] [--timing-json run.json]
    python3 -I tools/mic_onset.py content --wav run.wav --click-json click.json --out content.json \\
        [--content-freq 4000] [--burst-freqs 1000,2000] [--click-freq 3000] [--window-ms 20] \\
        [--threshold-db 30] [--floor-s 0.5] [--min-gap-ms 200] [--marker-gap-db 6] \\
        [--n-s 5] [--ref-s 3] [--check-from-s 0.8] [--drop-db 10] [--median-s 0.5] \\
        [--median-drop-db 6] [--timing-json run.json]
    python3 -I tools/mic_onset.py click-repeat --wav trials.wav --click-json c01.json c02.json c03.json \\
        --out repeat.json [--click-freq 2000] [--window-ms 5] [--threshold-db 20] \\
        [--floor-s 0.5] [--min-gap-ms 300]
    python3 -I tools/mic_onset.py gate --wav gate.wav [--freq 1000] [--margin-db 15] [--window-ms 50]
    python3 -I tools/mic_onset.py --self-test

Recording and playing is left to the operator (for example `pw-record --rate 48000
--channels 1 --format s16 run.wav`); this tool only reads WAV files. The recording must
start with at least --floor-s of quiet, before the click.

Onset estimate: a coarse pass over non-overlapping windows finds the first window whose
band power exceeds the floor by --threshold-db; a fine pass with 1 ms steps around it
places the onset inside the window from the ratio of the band amplitude to the amplitude
of a fully covered window. The click burst must therefore be at least one window long.

Two error terms that this tool does not remove:
  * The precision of the click sync is not a property of the tool. It is measured with
    `click-repeat` during the live runs, and the figure belongs to that measurement.
  * The click path has a constant host playback latency (player start-up and the output
    buffer) that the click sync does not cancel. The click is heard later than the
    wall-clock time it was started at, so a measured audible instant is early by that
    latency, and an offset from a mark to audible sound is a lower bound by it. The
    repeat measurement cannot see this constant part. Every record carries it as
    "bias_note".

Records:
  mic-onset/1        schema, wav, click_pos_s, tone_pos_s, tone_unix_ms, window_ms,
                     threshold_db, bias_note, and with --timing-json also
                     audible_from_start_ms, audible_after_first_rtp_ms,
                     audible_after_preroll_end_ms, audible_after_rest_started_ms
                     (null when that mark is missing).
  mic-content/1      schema, wav, click_pos_s, content_freq, burst_freqs, window_ms,
                     threshold_db, marker_gap_db, bias_note, marker_found, content_pos_s,
                     content_unix_ms, burst_pos_s, burst_band, burst_unix_ms,
                     content_band_max_db (the strongest content-band window between the
                     click and the content onset, in dB over the noise floor: it shows whether
                     the speaker's own sound has energy at the content frequency; with
                     --band-window-rtp-gap-json and --band-window-tail-ms only the 20 ms windows
                     completely inside [first RTP packet, last RTP packet + tail] count),
                     band_window_from_s and band_window_to_s (that window in WAV time, null
                     without the option), with --late-marker-ms late_marker_ms,
                     late_marker_found, late_marker_pos_s, late_marker_unix_ms (the rising edge
                     of pulse 1, from which the clean rule counts; content_band_max_db is null
                     then and the content_*_ms offsets are null), steady_onset_pos_s,
                     steady_onset_unix_ms, steady_level_db, d_ms_late (late marker minus the
                     example's late_marker_frame_unix_ms), c_ms_steady (steady onset minus the
                     first RTP packet) and h_ms (steady onset minus first_tone_frame_unix_ms),
                     all null without the option, the clean
                     rule (below): n_s, ref_s, check_from_s, drop_db, median_s,
                     median_drop_db, reference_db, min_window_rel_db, min_median_rel_db,
                     first_violation_s, clean, unclean_reason, and
                     with --timing-json also content_from_start_ms, content_after_first_rtp_ms,
                     content_after_preroll_end_ms, content_after_start_called_ms,
                     burst_from_start_ms, burst_after_first_rtp_ms (null when the mark or the
                     onset is missing). Exit 0 whenever the record is written, also when the
                     marker is not found.
  mic-click-repeat/1 schema, wav, n, click_freq, residuals_ms, spread_ms, stdev_ms,
                     bias_note.

Clean rule of `content` (pre-registered; every record carries its numbers): the content
band is read in 20 ms windows. R is the median window power over [onset + N, onset + N + 3 s]
with N = 5 s. A run is unclean when a window in [onset + 0.8 s, onset + N] is strictly more
than 10 dB below R, or the 500 ms moving median there is strictly more than 6 dB below R
(exactly 10 dB, or 6 dB, is not a violation). A recording that ends before onset + N + 3 s
(too_short; also a check span with no window in it), a marker that was not found
(marker_not_found) and a reference level that does not reach the detection threshold
(reference_too_low) are unclean, never clean. The reasons are checked in the order
marker_not_found, too_short, reference_too_low, window_drop, median_drop.

Clean rule v2 of `content` (--clean-rule v2; post-data, decided on 2026-12-15 and defined in
writing before it was applied; the registered rule above stays the default and its record is
unchanged): t0 is the steady-tone onset (steady_onset_pos_s; it needs --timing-json with a
first_rtp_packet mark). A drop in the tolerance window [t0, t0 + 5 s) is allowed and only
reported (settle_min_window_rel_db and settle_min_median_rel_db over [t0 + 0.8 s, t0 + 5 s],
settle_first_violation_s, settle_last_violation_s). The check span is [t0 + 5 s, t0 + 15 s],
cut at the last RTP packet minus 0.5 s (--v2-rtp-gap-json) and at the end of the recording;
checked_s is its covered length. R is the median window power over the checked span. A run is
unclean when a window of the span is strictly more than 10 dB below R (window_drop) or the
500 ms moving median inside it is strictly more than 6 dB below R (median_drop);
first_violation_s counts from t0. The reasons, in order: no_steady_onset, too_short (the span is
not fully covered; with --v2-allow-partial: under 3 s covered), reference_too_low (R under the
guard floor plus the detection threshold; the guard floor is the lower of the noise floor of
the first 0.5 s and the median window power between the click + 0.3 s and the first RTP packet,
guard_floor_db in the record, so a sound in the first half second cannot fail a normal tone;
amendment of 2026-12-15), window_drop, median_drop. The marker is not part of the verdict: a late
marker that is not found leaves d_ms_late null and nothing else. The record carries
clean_rule "v2", tolerance_s, check_s, checked_s, check_from_pos_s, check_to_pos_s; n_s, ref_s
and check_from_s are null.

Standard library only; it runs under `python3 -I`. The only subprocess is the closed-list
player of `click`, started with an argument list. WAV files over 200 MiB and JSON files
over 1 MiB are refused.

Exit status: 0 ok, 1 nothing found or the self-test failed, 2 unusable input or
arguments, 3 the gate margin is not met.
"""
import argparse
import array
import contextlib
import io
import json
import math
import os
import random
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import wave

BIAS_NOTE = "click path host playback latency not cancelled; audible instant early by it"
MAX_WAV_BYTES = 200 * 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024
PLAYERS = ("pw-play", "aplay")
RATE = 48000

CONTENT = "mic-content/1"
PULSE_MS = 100.0  # one pulse, one gap: the content marker is 3 x (100 ms on, 100 ms off), then continuous
MIN_PULSE_WINDOWS = 3
CONTENT_FREQ = 4000.0
BURST_FREQS = (1000.0, 2000.0)
CONTENT_CLICK_FREQ = 3000.0
CONTENT_WINDOW_MS = 20.0
CONTENT_THRESHOLD_DB = 30.0
FLOOR_S = 0.5
MIN_GAP_MS = 200.0
MARKER_GAP_DB = 6.0
# The clean rule; the numbers are written into every record.
N_S = 5.0  # the start has to be over this long after the content onset
REF_S = 3.0  # reference level R: median content power over [onset + N, onset + N + REF]
CHECK_FROM_S = 0.8  # the marker's last gap ends at 0.6 s and the continuous tone needs a short rise
DROP_DB = 10.0  # a 20 ms window strictly more than this far below R is a dropout
MEDIAN_S = 0.5
MEDIAN_DROP_DB = 6.0  # the moving median strictly more than this far below R is a level step
# Clean rule v2 (added 2026-12-15, after the first runs had been seen; docs/session-flow.md,
# section 18): opt-in with --clean-rule v2.
V2_TOLERANCE_S = 5.0  # a drop in [t0, t0 + this) is allowed; t0 is the steady-tone onset
V2_CHECK_S = 10.0  # the check span is [t0 + tolerance, t0 + tolerance + this]
V2_END_GUARD_S = 0.5  # the span ends this long before the last RTP packet (the natural end of the tone)
V2_MIN_PARTIAL_S = 3.0  # with --v2-allow-partial at least this much of the span must be covered
V2_QUIET_FROM_S = 0.3  # guard floor (amendment): the room level is also read from the click + this ...
V2_QUIET_MIN_WINDOWS = 25  # ... to the first RTP packet, when that stretch has at least this many windows


class ToolError(Exception):
    """Unusable input (exit 2)."""


class NotFound(Exception):
    """No click or tone in the recording (exit 1)."""


# ----------------------------------------------------------------------------- files


def read_json(path, what):
    try:
        size = os.path.getsize(path)
        if size > MAX_JSON_BYTES:
            raise ToolError("%s %s is larger than 1 MiB" % (what, path))
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ToolError("cannot read %s %s: %s" % (what, path, exc))
    if not isinstance(doc, dict):
        raise ToolError("%s %s is not a JSON object" % (what, path))
    return doc


def write_json(path, doc):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")


def read_click(path):
    doc = read_json(path, "click record")
    t = doc.get("t_click_unix_ns")
    if not isinstance(t, int) or isinstance(t, bool) or t <= 0:
        raise ToolError("click record %s has no integer t_click_unix_ns" % path)
    return t


def read_wav(path):
    """Return (rate, samples) with channel 0 of a 16-bit PCM WAV as an array of ints."""
    try:
        if os.path.getsize(path) > MAX_WAV_BYTES:
            raise ToolError("WAV %s is larger than 200 MiB" % path)
        with wave.open(path, "rb") as wf:
            if wf.getsampwidth() != 2:
                raise ToolError("WAV %s has %d-bit samples; only 16-bit PCM is read"
                                % (path, 8 * wf.getsampwidth()))
            channels = wf.getnchannels()
            rate = wf.getframerate()
            raw = wf.readframes(wf.getnframes())
    except (OSError, EOFError, wave.Error) as exc:
        raise ToolError("cannot read WAV %s: %s" % (path, exc))
    if rate < 8000:
        raise ToolError("WAV %s has sample rate %d, need at least 8000" % (path, rate))
    samples = array.array("h")
    samples.frombytes(raw[: len(raw) - len(raw) % 2])
    if sys.byteorder == "big":
        samples.byteswap()
    if channels > 1:
        samples = samples[0::channels]
    return rate, samples


# --------------------------------------------------------------------------- analysis


def goertzel(samples, freq, rate):
    """Power of one frequency in a block of samples (Goertzel recurrence)."""
    coeff = 2.0 * math.cos(2.0 * math.pi * freq / rate)
    s1 = 0.0
    s2 = 0.0
    for x in samples:
        s0 = x + coeff * s1 - s2
        s2 = s1
        s1 = s0
    return s1 * s1 + s2 * s2 - coeff * s1 * s2


def band_powers(samples, rate, freq, win_n):
    """Goertzel power of non-overlapping windows."""
    return [goertzel(samples[i * win_n:(i + 1) * win_n], freq, rate)
            for i in range(len(samples) // win_n)]


def floor_of(powers, n_floor):
    return max(statistics.median(powers[:n_floor]), 1e-6)


def first_over(powers, thr, start):
    for i in range(start, len(powers)):
        if powers[i] > thr:
            return i
    return None


def find_onsets(powers, thr, start, gap_windows):
    """Every onset at least gap_windows apart, each ending only when the band falls quiet."""
    onsets = []
    i = start
    n = len(powers)
    while i < n:
        if powers[i] > thr:
            onsets.append(i)
            i += gap_windows
            while i < n and powers[i] > thr:
                i += 1
        else:
            i += 1
    return onsets


def refine_onset(samples, rate, freq, win_n, coarse_start, thr):
    """Onset in seconds near a coarse window start, from 1 ms steps and the amplitude ratio.

    A window that starts before the burst and covers x of its win_n samples has a band
    amplitude of about x/win_n times that of a fully covered window; the onset is then
    start + win_n * (1 - ratio).
    """
    hop = max(1, round(rate / 1000))
    lo = max(0, coarse_start - win_n)
    hi = max(lo, min(len(samples) - win_n, coarse_start + 3 * win_n))
    starts = sorted(set(range(lo, hi + 1, hop)) | {coarse_start})
    powers = [goertzel(samples[s:s + win_n], freq, rate) for s in starts]
    k0 = next((k for k, p in enumerate(powers) if p > thr), None)
    if k0 is None:
        return coarse_start / rate
    p_max = max(p for s, p in zip(starts, powers) if starts[k0] <= s <= starts[k0] + win_n + hop)
    ratio = min(1.0, math.sqrt(powers[k0] / p_max)) if p_max > 0 else 1.0
    return (starts[k0] + win_n * (1.0 - ratio)) / rate


def _params(rate, window_ms, floor_s):
    win_n = max(8, round(rate * window_ms / 1000.0))
    n_floor = max(1, int(floor_s * rate / win_n))
    return win_n, n_floor


def _check_freq(rate, *freqs):
    for f in freqs:
        if not 0 < f < rate / 2:
            raise ToolError("frequency %s Hz is not below half the sample rate (%d Hz)" % (f, rate))


def _mark_offset(timing, key):
    want = key.replace("_", "").lower()
    for mark in timing.get("marks") or []:
        if isinstance(mark, dict) and isinstance(mark.get("name"), str):
            if mark["name"].replace("_", "").lower() == want:
                off = mark.get("offset_ms")
                if isinstance(off, (int, float)) and not isinstance(off, bool):
                    return float(off)
    return None


def locate_click(samples, rate, click_freq, win_n, n_floor, threshold_db, floor_s):
    """Click onset in seconds: the first click-band window over the floor, refined."""
    cp = band_powers(samples, rate, click_freq, win_n)
    if len(cp) <= n_floor:
        raise ToolError("recording is shorter than the %.2f s noise-floor span" % floor_s)
    thr_c = floor_of(cp, n_floor) * 10.0 ** (threshold_db / 10.0)
    ci = first_over(cp, thr_c, n_floor)
    if ci is None:
        raise NotFound("no click onset: no window in the %g Hz band exceeds the floor by %g dB"
                       % (click_freq, threshold_db))
    return refine_onset(samples, rate, click_freq, win_n, ci * win_n, thr_c)


def analyze_wav(wav, t_click_ns, tone_freq, click_freq, window_ms, threshold_db,
                floor_s, min_gap_ms, timing):
    rate, samples = read_wav(wav)
    _check_freq(rate, tone_freq, click_freq)
    win_n, n_floor = _params(rate, window_ms, floor_s)
    ratio = 10.0 ** (threshold_db / 10.0)

    click_pos = locate_click(samples, rate, click_freq, win_n, n_floor, threshold_db, floor_s)

    tp = band_powers(samples, rate, tone_freq, win_n)
    thr_t = floor_of(tp, n_floor) * ratio
    start = max(n_floor, -(-int(click_pos * rate + min_gap_ms * rate / 1000.0) // win_n))
    ti = first_over(tp, thr_t, start)
    if ti is None:
        raise NotFound("no tone onset: no window in the %g Hz band exceeds the floor by %g dB "
                       "at least %g ms after the click" % (tone_freq, threshold_db, min_gap_ms))
    tone_pos = refine_onset(samples, rate, tone_freq, win_n, ti * win_n, thr_t)

    tone_unix_ms = t_click_ns / 1e6 + (tone_pos - click_pos) * 1000.0
    record = {
        "schema": "mic-onset/1",
        "wav": os.path.basename(wav),
        "click_pos_s": round(click_pos, 4),
        "tone_pos_s": round(tone_pos, 4),
        "tone_unix_ms": round(tone_unix_ms, 3),
        "window_ms": window_ms,
        "threshold_db": threshold_db,
        "bias_note": BIAS_NOTE,
        "tone_freq": tone_freq,
        "click_freq": click_freq,
        "floor_s": floor_s,
    }
    if timing is not None:
        t0 = timing.get("t0_unix_ms")
        if not isinstance(t0, (int, float)) or isinstance(t0, bool):
            raise ToolError("timing record has no numeric t0_unix_ms")
        record["audible_from_start_ms"] = round(tone_unix_ms - t0, 1)
        for field, mark in (("audible_after_first_rtp_ms", "first_rtp_packet"),
                            ("audible_after_preroll_end_ms", "preroll_end"),
                            ("audible_after_rest_started_ms", "rest_playback_started")):
            off = _mark_offset(timing, mark)
            record[field] = None if off is None else round(tone_unix_ms - (t0 + off), 1)
    return record


def click_repeat_wav(wav, click_ns, click_freq, window_ms, threshold_db, floor_s, min_gap_ms):
    click_ns = sorted(click_ns)
    rate, samples = read_wav(wav)
    _check_freq(rate, click_freq)
    win_n, n_floor = _params(rate, window_ms, floor_s)
    cp = band_powers(samples, rate, click_freq, win_n)
    if len(cp) <= n_floor:
        raise ToolError("recording is shorter than the %.2f s noise-floor span" % floor_s)
    thr = floor_of(cp, n_floor) * 10.0 ** (threshold_db / 10.0)
    gap_windows = max(1, round(min_gap_ms / window_ms))
    onsets = find_onsets(cp, thr, n_floor, gap_windows)
    if len(onsets) != len(click_ns):
        raise NotFound("found %d click onsets in %s but %d click files were given"
                       % (len(onsets), os.path.basename(wav), len(click_ns)))
    pos = [refine_onset(samples, rate, click_freq, win_n, i * win_n, thr) for i in onsets]
    residuals = [(p - pos[0]) * 1000.0 - (t - click_ns[0]) / 1e6 for p, t in zip(pos, click_ns)]
    return {
        "schema": "mic-click-repeat/1",
        "wav": os.path.basename(wav),
        "n": len(residuals),
        "click_freq": click_freq,
        "residuals_ms": [round(r, 3) for r in residuals],
        "spread_ms": round(max(residuals) - min(residuals), 3),
        "stdev_ms": round(statistics.stdev(residuals), 3),
        "bias_note": BIAS_NOTE,
    }


def gate_wav(wav, freq, window_ms):
    rate, samples = read_wav(wav)
    _check_freq(rate, freq)
    win_n = max(8, round(rate * window_ms / 1000.0))
    powers = band_powers(samples, rate, freq, win_n)
    n_noise = max(1, int(1.0 * rate / win_n))
    span = max(1, int(2.0 * rate / win_n))
    if len(powers) < n_noise + span:
        raise ToolError("recording is too short: the gate needs 1 s of noise plus a 2 s span")
    noise = max(statistics.median(powers[:n_noise]), 1e-6)
    sums = [sum(powers[:span])]
    for i in range(1, len(powers) - span + 1):
        sums.append(sums[-1] + powers[i + span - 1] - powers[i - 1])
    best = max(range(len(sums)), key=sums.__getitem__)
    signal = max(statistics.median(powers[best:best + span]), 1e-12)
    return 10.0 * math.log10(signal / noise)


# ------------------------------------------------------------------------- content


def marker_match(powers, k, u, thr, gap_ratio):
    """True when the content marker starts at window k.

    The marker is three pulses of u windows (100 ms), each followed by a gap of u windows,
    then a continuous tone. The median of each pulse segment and of the first 2 x u windows
    of the continuous tone (600 to 800 ms) must reach thr; the median of the middle windows
    of each gap segment must be gap_ratio or more below both neighbouring segment medians.
    The edge windows of a gap are left out because the on and off edges fall inside them.
    """
    if k + 8 * u > len(powers):
        return False
    trim = max(1, u // 5)

    # An even-sized segment has two middle values; take the lower one where the segment must
    # be loud and the upper one where it must be quiet, so a half-and-half segment never
    # passes as either.
    def loud(a, b):
        return statistics.median_low(powers[a:b])

    def quiet(a, b):
        return statistics.median_high(powers[a:b])

    segs = [loud(k + 2 * i * u, k + (2 * i + 1) * u) for i in range(3)] + [loud(k + 6 * u, k + 8 * u)]
    if min(segs) < thr:
        return False
    for i in range(3):
        gap = quiet(k + (2 * i + 1) * u + trim, k + (2 * i + 2) * u - trim)
        if gap * gap_ratio > min(segs[i], segs[i + 1]):
            return False
    return True


def window_violation(rel_db, drop_db=DROP_DB):
    """One window against the reference: strictly more than drop_db below it. Exactly on
    the limit is not a violation."""
    return rel_db < -drop_db


def median_violation(rel_db, median_drop_db=MEDIAN_DROP_DB):
    """The moving median against the reference: strictly more than median_drop_db below it."""
    return rel_db < -median_drop_db


def clean_rule(cp, rate, win_n, onset_s, floor_c, thr_c, n_s=N_S, ref_s=REF_S,
               check_from_s=CHECK_FROM_S, drop_db=DROP_DB, median_s=MEDIAN_S,
               median_drop_db=MEDIAN_DROP_DB):
    """Apply the clean rule to the content-band powers cp; onset_s is None when the marker
    was not found. Returns the rule fields of the record.

    R is the median content power over the windows fully inside [onset + n, onset + n + ref].
    The check covers the windows fully inside [onset + check_from, onset + n]: a window
    violates when window_violation says so, and so does the moving median over median_s
    worth of windows at every position fully inside that span. first_violation_s is the
    start of the first violating window, or the centre of the first violating median span
    (where the median first sees the low part), relative to the onset. The reasons, in
    order: marker_not_found, too_short (also a check span with no window in it),
    reference_too_low (R under the detection threshold: the tone died before the reference
    span, and a level rule against noise would pass anything), window_drop, median_drop;
    when both violations occur the earlier one in time decides. A run is clean only when none
    of them applies.
    """
    fields = {"n_s": n_s, "ref_s": ref_s, "check_from_s": check_from_s, "drop_db": drop_db,
              "median_s": median_s, "median_drop_db": median_drop_db, "reference_db": None,
              "min_window_rel_db": None, "min_median_rel_db": None, "first_violation_s": None,
              "clean": False, "unclean_reason": None}
    if onset_s is None:
        fields["unclean_reason"] = "marker_not_found"
        return fields

    def span(a, b):
        """Window indices fully inside [onset + a, onset + b]: (first, end)."""
        return (math.ceil((onset_s + a) * rate / win_n - 1e-9),
                math.floor((onset_s + b) * rate / win_n + 1e-9))

    r0, r1 = span(n_s, n_s + ref_s)
    c0, c1 = span(check_from_s, n_s)
    # an empty check span (check_from_s not before n_s, or a span narrower than one window)
    # checked nothing, and a verdict that checked nothing is not clean
    if r1 > len(cp) or r1 <= r0 or c1 <= c0:
        fields["unclean_reason"] = "too_short"
        return fields
    ref = statistics.median(cp[r0:r1])
    fields["reference_db"] = round(_db(ref, floor_c), 2)
    if ref < thr_c:
        fields["unclean_reason"] = "reference_too_low"
        return fields

    rels = [_db(cp[i], ref) for i in range(c0, c1)]
    first_window = next((i for i, rel in zip(range(c0, c1), rels) if window_violation(rel, drop_db)), None)
    m = max(1, int(round(median_s * rate / win_n)))
    med_rels = [_db(statistics.median(cp[j:j + m]), ref) for j in range(c0, c1 - m + 1)]
    first_median = next((j for j, rel in zip(range(c0, c1), med_rels)
                         if median_violation(rel, median_drop_db)), None)
    if rels:
        fields["min_window_rel_db"] = round(min(rels), 2)
    if med_rels:
        fields["min_median_rel_db"] = round(min(med_rels), 2)
    t_window = None if first_window is None else first_window * win_n / rate - onset_s
    t_median = None if first_median is None else (first_median + m / 2.0) * win_n / rate - onset_s
    if t_window is not None and (t_median is None or t_window <= t_median):
        fields["unclean_reason"] = "window_drop"
        fields["first_violation_s"] = round(t_window, 3)
    elif t_median is not None:
        fields["unclean_reason"] = "median_drop"
        fields["first_violation_s"] = round(t_median, 3)
    else:
        fields["clean"] = True
    return fields


def clean_rule_v2(cp, rate, win_n, t0_s, floor_c, thr_c, end_cap_s=None, tolerance_s=V2_TOLERANCE_S,
                  check_s=V2_CHECK_S, allow_partial=False, settle_from_s=CHECK_FROM_S, drop_db=DROP_DB,
                  median_s=MEDIAN_S, median_drop_db=MEDIAN_DROP_DB):
    """Clean rule v2 on the content-band powers cp; t0_s is the steady-tone onset in
    seconds, or None when it is not known.

    The check covers the windows fully inside [t0 + tolerance, t0 + tolerance + check], cut at
    end_cap_s (the last RTP packet minus the guard) and at the end of cp. R is the median power
    of those windows. window_violation and median_violation are applied as in the registered
    rule; the moving median takes every position fully inside the span. Times are relative to
    t0. The windows fully inside [t0 + settle_from, t0 + tolerance] give the settle facts, which
    decide nothing. The reasons, in order: no_steady_onset, too_short, reference_too_low,
    window_drop, median_drop (the earlier violation in time decides between the last two).
    """
    fields = {"clean_rule": "v2", "n_s": None, "ref_s": None, "check_from_s": None,
              "tolerance_s": tolerance_s, "check_s": check_s, "checked_s": None,
              "check_from_pos_s": None, "check_to_pos_s": None, "drop_db": drop_db,
              "median_s": median_s, "median_drop_db": median_drop_db, "reference_db": None,
              "min_window_rel_db": None, "min_median_rel_db": None, "first_violation_s": None,
              "settle_min_window_rel_db": None, "settle_min_median_rel_db": None,
              "settle_first_violation_s": None, "settle_last_violation_s": None,
              "clean": False, "unclean_reason": None}
    if t0_s is None:
        fields["unclean_reason"] = "no_steady_onset"
        return fields
    w = win_n / rate
    m = max(1, int(round(median_s * rate / win_n)))

    def first_win(t):
        return max(0, math.ceil(t / w - 1e-9))

    def end_win(t):
        return max(0, math.floor(t / w + 1e-9))

    span_from = t0_s + tolerance_s
    span_to = min(span_from + check_s, len(cp) * w)
    if end_cap_s is not None:
        span_to = min(span_to, end_cap_s)
    c0, c1 = first_win(span_from), min(len(cp), end_win(span_to))
    checked = max(0, c1 - c0) * w
    fields["checked_s"] = round(checked, 3)
    fields["check_from_pos_s"] = round(c0 * w, 4)
    fields["check_to_pos_s"] = round(max(c0, c1) * w, 4)
    # windows fully inside a span of check_s: one window less than check_s / w when t0 is not on a
    # window edge, so the full span is "covered" from check_s minus one window on
    need = V2_MIN_PARTIAL_S if allow_partial else check_s - w
    if checked < need - 1e-9:
        fields["unclean_reason"] = "too_short"
        return fields
    ref = statistics.median(cp[c0:c1])
    fields["reference_db"] = round(_db(ref, floor_c), 2)
    if ref < thr_c:
        fields["unclean_reason"] = "reference_too_low"
        return fields

    def scan(a, b):
        """Window and median levels against R over the windows a..b: (min window, min median,
        first violation time, last violation time, first violation kind); times from t0."""
        rels = [_db(cp[i], ref) for i in range(a, b)]
        meds = [_db(statistics.median(cp[j:j + m]), ref) for j in range(a, b - m + 1)]
        events = [(i * w - t0_s, "window_drop") for i, rel in zip(range(a, b), rels)
                  if window_violation(rel, drop_db)]
        events += [((j + m / 2.0) * w - t0_s, "median_drop") for j, rel in zip(range(a, b), meds)
                   if median_violation(rel, median_drop_db)]
        events.sort(key=lambda e: (e[0], e[1] != "window_drop"))
        return (min(rels) if rels else None, min(meds) if meds else None,
                events[0][0] if events else None, events[-1][0] if events else None,
                events[0][1] if events else None)

    min_w, min_m, first_t, _, kind = scan(c0, c1)
    fields["min_window_rel_db"] = None if min_w is None else round(min_w, 2)
    fields["min_median_rel_db"] = None if min_m is None else round(min_m, 2)
    s0, s1 = first_win(t0_s + settle_from_s), min(c0, end_win(span_from))
    if s1 > s0:
        set_w, set_m, set_first, set_last, _ = scan(s0, s1)
        fields["settle_min_window_rel_db"] = None if set_w is None else round(set_w, 2)
        fields["settle_min_median_rel_db"] = None if set_m is None else round(set_m, 2)
        fields["settle_first_violation_s"] = None if set_first is None else round(set_first, 3)
        fields["settle_last_violation_s"] = None if set_last is None else round(set_last, 3)
    if first_t is not None:
        fields["unclean_reason"] = kind
        fields["first_violation_s"] = round(first_t, 3)
    else:
        fields["clean"] = True
    return fields


def _db(power, ref):
    return 10.0 * math.log10(max(power, 1e-12) / max(ref, 1e-12))


def content_wav(wav, t_click_ns, timing, content_freq=CONTENT_FREQ, burst_freqs=BURST_FREQS,
                click_freq=CONTENT_CLICK_FREQ, window_ms=CONTENT_WINDOW_MS,
                threshold_db=CONTENT_THRESHOLD_DB, floor_s=FLOOR_S, min_gap_ms=MIN_GAP_MS,
                marker_gap_db=MARKER_GAP_DB, rule=None, band_window=None, late_marker_ms=None, v2=None):
    """band_window: None, or (first_unix_ms, last_unix_ms, tail_ms): the content_band_max_db
    statistic then counts only the windows fully inside [first, last + tail].

    v2: None (the registered clean rule), or a dict for clean rule v2 with tolerance_s,
    check_s, allow_partial and last_rtp_unix_ms (None, or the last RTP packet, which caps the
    check span). The steady-tone onset is then computed also without late_marker_ms and is the
    instant the rule counts from; the marker is not part of the verdict.

    late_marker_ms: None, or the content offset in ms of the late marker of the session
    example's --tone-marker-at-ms. The content then is a steady tone with the
    pattern gap, pulse, gap, pulse, gap, tone at that offset; marker_match finds it from
    the 100 ms before it (the steady tone is its first loud segment), the audible rising
    edge of pulse 1 is the late marker's instant (content_pos, which the clean rule counts
    from), and the steady-tone onset and D, C and H are reported."""
    rate, samples = read_wav(wav)
    _check_freq(rate, content_freq, click_freq, *burst_freqs)
    win_n, n_floor = _params(rate, window_ms, floor_s)
    u = int(round(PULSE_MS / window_ms))
    if u < MIN_PULSE_WINDOWS:
        raise ToolError("--window-ms %g is too long for 100 ms pulses (at most %.0f)"
                        % (window_ms, PULSE_MS / MIN_PULSE_WINDOWS))
    ratio = 10.0 ** (threshold_db / 10.0)
    gap_ratio = 10.0 ** (marker_gap_db / 10.0)

    click_pos = locate_click(samples, rate, click_freq, win_n, n_floor, threshold_db, floor_s)
    start = max(n_floor, -(-int(click_pos * rate + min_gap_ms * rate / 1000.0) // win_n))

    cp = band_powers(samples, rate, content_freq, win_n)
    floor_c = floor_of(cp, n_floor)
    thr_c = floor_c * ratio
    k = next((i for i in range(start, len(cp) - 8 * u + 1)
              if marker_match(cp, i, u, thr_c, gap_ratio)), None)
    content_pos = None
    if k is not None and late_marker_ms is not None:
        # the first pulse is the third unit of the matched pattern; its rising edge is measured
        # against a threshold halfway (geometric mean) between gap 1 and pulse 1, never below
        # the detection threshold, so a ringing room does not move the edge into the gap
        trim = max(1, u // 5)
        gap_p = statistics.median_high(cp[k + u + trim:k + 2 * u - trim])
        pulse_p = statistics.median_low(cp[k + 2 * u:k + 3 * u])
        thr_edge = max(thr_c, math.sqrt(gap_p * pulse_p))
        content_pos = refine_onset(samples, rate, content_freq, win_n, (k + 2 * u) * win_n, thr_edge)
    elif k is not None:
        content_pos = refine_onset(samples, rate, content_freq, win_n, k * win_n, thr_c)
    end = len(cp) if k is None else k
    band_from_s = band_to_s = None
    first_win = start
    if band_window is not None:
        first_ms, last_ms, tail_ms = band_window
        band_from_s = click_pos + (first_ms - t_click_ns / 1e6) / 1000.0
        band_to_s = click_pos + (last_ms + tail_ms - t_click_ns / 1e6) / 1000.0
        first_win = max(start, -(-int(round(band_from_s * rate)) // win_n))
        end = min(end, int(round(band_to_s * rate)) // win_n)  # windows completely inside
    content_band_max_db = None
    if end > first_win and late_marker_ms is None:
        content_band_max_db = round(_db(max(cp[first_win:end]), floor_c), 2)

    # steady-tone onset (late marker mode): the first stretch of at least 4 windows (80 ms)
    # at or above the steady level minus 10 dB, after the first RTP packet when it is known
    steady_pos = steady_db = None
    steady_after_rtp = False
    pos_first_rtp = None
    if late_marker_ms is not None or v2 is not None:
        t0_unix = timing.get("t0_unix_ms") if timing is not None else None
        first_off = _mark_offset(timing, "first_rtp_packet") if timing is not None else None
        lo_w = start
        if isinstance(t0_unix, (int, float)) and first_off is not None:
            steady_after_rtp = True
            pos_first = click_pos + (t0_unix + first_off - t_click_ns / 1e6) / 1000.0
            pos_first_rtp = pos_first
            lo_w = max(start, -(-int(round(pos_first * rate)) // win_n))
        rel = [_db(p, floor_c) for p in cp]
        loud = sorted(rel[lo_w:])[-400:]
        if loud:
            steady_db = statistics.median(loud)
            thr_s = steady_db - 10.0
            for i in range(lo_w, len(rel) - 3):
                if all(rel[i + j] >= thr_s for j in range(4)):
                    steady_pos = i * win_n / rate
                    break

    burst_pos = None
    burst_band = None
    for freq in burst_freqs:
        bp = band_powers(samples, rate, freq, win_n)
        thr_b = floor_of(bp, n_floor) * ratio
        for i in range(start, len(bp)):
            if content_pos is not None and i * win_n >= content_pos * rate:
                break  # the burst is what comes before our audio
            if bp[i] >= thr_b:
                pos = refine_onset(samples, rate, freq, win_n, i * win_n, thr_b)
                if burst_pos is None or pos < burst_pos:
                    burst_pos, burst_band = pos, freq
                break

    def unix_ms(pos):
        return None if pos is None else t_click_ns / 1e6 + (pos - click_pos) * 1000.0

    content_unix_ms = unix_ms(content_pos)
    burst_unix_ms = unix_ms(burst_pos)
    record = {
        "schema": CONTENT,
        "wav": os.path.basename(wav),
        "click_pos_s": round(click_pos, 4),
        "content_freq": content_freq,
        "burst_freqs": list(burst_freqs),
        "window_ms": window_ms,
        "threshold_db": threshold_db,
        "marker_gap_db": marker_gap_db,
        "bias_note": BIAS_NOTE,
        "marker_found": content_pos is not None,
        "content_pos_s": None if content_pos is None else round(content_pos, 4),
        "content_unix_ms": None if content_unix_ms is None else round(content_unix_ms, 3),
        "burst_pos_s": None if burst_pos is None else round(burst_pos, 4),
        "burst_band": burst_band,
        "burst_unix_ms": None if burst_unix_ms is None else round(burst_unix_ms, 3),
        "content_band_max_db": content_band_max_db,
        "band_window_from_s": None if band_from_s is None else round(band_from_s, 4),
        "band_window_to_s": None if band_to_s is None else round(band_to_s, 4),
        "late_marker_ms": late_marker_ms,
        "late_marker_found": None if late_marker_ms is None else content_pos is not None,
        "late_marker_pos_s": None if late_marker_ms is None or content_pos is None else round(content_pos, 4),
        "late_marker_unix_ms": None,
        "steady_onset_pos_s": None if steady_pos is None else round(steady_pos, 4),
        "steady_onset_unix_ms": None,
        "steady_level_db": None if steady_db is None else round(steady_db, 2),
        "d_ms_late": None,
        "c_ms_steady": None,
        "h_ms": None,
    }
    if v2 is None:
        record.update(clean_rule(cp, rate, win_n, content_pos, floor_c, thr_c, **(rule or {})))
    else:
        end_cap = None
        if v2.get("last_rtp_unix_ms") is not None:
            end_cap = click_pos + (v2["last_rtp_unix_ms"] - t_click_ns / 1e6) / 1000.0 - V2_END_GUARD_S
        passed = {k: v for k, v in (rule or {}).items() if k in ("drop_db", "median_s", "median_drop_db")}
        # guard floor: the lower of the registered floor and the room level just before our stream
        guard_floor = floor_c
        if pos_first_rtp is not None:
            q0 = math.ceil((click_pos + V2_QUIET_FROM_S) * rate / win_n - 1e-9)
            q1 = min(len(cp), math.floor(pos_first_rtp * rate / win_n + 1e-9))
            if q1 - q0 >= V2_QUIET_MIN_WINDOWS:
                guard_floor = min(floor_c, max(statistics.median(cp[q0:q1]), 1e-6))
        record["guard_floor_db"] = round(_db(guard_floor, floor_c), 2)
        record.update(clean_rule_v2(cp, rate, win_n, steady_pos if steady_after_rtp else None, floor_c,
                                    guard_floor * ratio,
                                    end_cap_s=end_cap, tolerance_s=v2["tolerance_s"], check_s=v2["check_s"],
                                    allow_partial=v2["allow_partial"], **passed))
    if timing is not None:
        t0 = timing.get("t0_unix_ms")
        if not isinstance(t0, (int, float)) or isinstance(t0, bool):
            raise ToolError("timing record has no numeric t0_unix_ms")

        def rel(ms, mark=None):
            if ms is None:
                return None
            if mark is None:
                return round(ms - t0, 1)
            off = _mark_offset(timing, mark)
            return None if off is None else round(ms - (t0 + off), 1)

        # in late marker mode the marker is not the start of our audio: no content offsets
        shown = None if late_marker_ms is not None else content_unix_ms
        record["content_from_start_ms"] = rel(shown)
        record["content_after_first_rtp_ms"] = rel(shown, "first_rtp_packet")
        record["content_after_preroll_end_ms"] = rel(shown, "preroll_end")
        record["content_after_start_called_ms"] = rel(shown, "start_called")
        record["burst_from_start_ms"] = rel(burst_unix_ms)
        record["burst_after_first_rtp_ms"] = rel(burst_unix_ms, "first_rtp_packet")
        if late_marker_ms is not None or v2 is not None:
            steady_unix = unix_ms(steady_pos)
            if late_marker_ms is not None:
                record["late_marker_unix_ms"] = None if content_unix_ms is None else round(content_unix_ms, 3)
            record["steady_onset_unix_ms"] = None if steady_unix is None else round(steady_unix, 3)

            def num(key):
                v = timing.get(key)
                return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None

            sent = num("late_marker_frame_unix_ms")
            if late_marker_ms is not None and content_unix_ms is not None and sent is not None:
                record["d_ms_late"] = round(content_unix_ms - sent, 1)
            first_off = _mark_offset(timing, "first_rtp_packet")
            if steady_unix is not None and first_off is not None:
                record["c_ms_steady"] = round(steady_unix - (t0 + first_off), 1)
            first_tone = num("first_tone_frame_unix_ms")
            if steady_unix is not None and first_tone is not None:
                record["h_ms"] = round(steady_unix - first_tone, 1)
    return record


# ---------------------------------------------------------------------------- click


def write_click_wav(path, freq, ms):
    n = int(RATE * ms / 1000.0)
    amp = 0.8 * 32767
    body = array.array("h", [int(amp * math.sin(2.0 * math.pi * freq * i / RATE)) for i in range(n)])
    body.extend([0] * (RATE // 10))  # trailing silence so the player does not cut the burst
    if sys.byteorder == "big":
        body.byteswap()
    with wave.open(path, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(RATE)
        wf.writeframes(body.tobytes())


def cmd_click(args):
    if args.player not in PLAYERS:
        raise ToolError("player must be one of %s" % ", ".join(PLAYERS))
    if shutil.which(args.player) is None:
        raise ToolError("player %s not found in PATH" % args.player)
    if not 100 <= args.freq <= 10000 or not 5 <= args.ms <= 200:
        raise ToolError("--freq must be 100..10000 Hz and --ms 5..200")
    with tempfile.TemporaryDirectory() as tmp:
        wav = os.path.join(tmp, "click.wav")
        write_click_wav(wav, args.freq, args.ms)
        argv = [args.player, wav] if args.player == "pw-play" else [args.player, "-q", wav]
        t_click = time.time_ns()
        try:
            proc = subprocess.run(argv, stdin=subprocess.DEVNULL, timeout=15, check=False)
            code = proc.returncode
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ToolError("player failed: %s" % exc)
        t_exit = time.time_ns()
    write_json(args.out, {
        "schema": "mic-click/1",
        "t_click_unix_ns": t_click,
        "t_player_exit_unix_ns": t_exit,
        "player_exit": code,
        "freq": args.freq,
        "ms": args.ms,
        "player": args.player,
    })
    if code != 0:
        print("player exited with status %d" % code, file=sys.stderr)
        return 1
    return 0


# -------------------------------------------------------------------------- commands


def cmd_analyze(args):
    timing = None
    if args.timing_json:
        timing = read_json(args.timing_json, "timing record")
        if timing.get("schema") != "beo-stream-timing/1":
            raise ToolError("%s is not a beo-stream-timing/1 record" % args.timing_json)
    record = analyze_wav(args.wav, read_click(args.click_json), args.tone_freq, args.click_freq,
                         args.window_ms, args.threshold_db, args.floor_s, args.min_gap_ms, timing)
    write_json(args.out, record)
    print("tone onset %.4f s after the recording start, %.1f ms after the click"
          % (record["tone_pos_s"], (record["tone_pos_s"] - record["click_pos_s"]) * 1000.0))
    return 0


def cmd_content(args):
    timing = None
    if args.timing_json:
        timing = read_json(args.timing_json, "timing record")
        if timing.get("schema") != "beo-stream-timing/1":
            raise ToolError("%s is not a beo-stream-timing/1 record" % args.timing_json)
    try:
        burst_freqs = tuple(float(f) for f in args.burst_freqs.split(",") if f.strip())
    except ValueError:
        raise ToolError("--burst-freqs must be a comma list of numbers, got %r" % args.burst_freqs)
    if args.late_marker_ms is not None and not args.late_marker_ms > 0:
        raise ToolError("--late-marker-ms must be positive")
    band_window = None
    given = (args.band_window_rtp_gap_json is not None, args.band_window_tail_ms is not None)
    if any(given):
        if not all(given) or timing is None:
            raise ToolError("the band window needs --timing-json, --band-window-rtp-gap-json and "
                            "--band-window-tail-ms together")
        if args.band_window_tail_ms < 0:
            raise ToolError("--band-window-tail-ms must not be negative")
        gap = read_json(args.band_window_rtp_gap_json, "rtp-gap record")
        if gap.get("schema") != "rtp-gap/1":
            raise ToolError("%s is not an rtp-gap/1 record" % args.band_window_rtp_gap_json)
        last_ts = gap.get("last_ts")
        if not isinstance(last_ts, (int, float)) or isinstance(last_ts, bool):
            raise ToolError("the rtp-gap record has no numeric last_ts")
        off = _mark_offset(timing, "first_rtp_packet")
        t0 = timing.get("t0_unix_ms")
        if off is None or not isinstance(t0, (int, float)) or isinstance(t0, bool):
            raise ToolError("the timing record has no first_rtp_packet mark or no numeric t0_unix_ms")
        band_window = (t0 + off, last_ts * 1000.0, args.band_window_tail_ms)
    v2 = None
    v2_given = (args.v2_tolerance_s is not None or args.v2_check_s is not None or args.v2_allow_partial
                or args.v2_rtp_gap_json is not None)
    if args.clean_rule == "v2":
        if timing is None:
            raise ToolError("--clean-rule v2 needs --timing-json (t0 is the steady onset after the first RTP packet)")
        tolerance_s = V2_TOLERANCE_S if args.v2_tolerance_s is None else args.v2_tolerance_s
        check_s = V2_CHECK_S if args.v2_check_s is None else args.v2_check_s
        if tolerance_s < 0 or not check_s > 0:
            raise ToolError("--v2-tolerance-s must not be negative and --v2-check-s must be positive")
        last_rtp_unix_ms = None
        if args.v2_rtp_gap_json is not None:
            gap = read_json(args.v2_rtp_gap_json, "rtp-gap record")
            if gap.get("schema") != "rtp-gap/1":
                raise ToolError("%s is not an rtp-gap/1 record" % args.v2_rtp_gap_json)
            last_ts = gap.get("last_ts")
            if not isinstance(last_ts, (int, float)) or isinstance(last_ts, bool):
                raise ToolError("the rtp-gap record has no numeric last_ts")
            last_rtp_unix_ms = last_ts * 1000.0
        v2 = {"tolerance_s": tolerance_s, "check_s": check_s, "allow_partial": bool(args.v2_allow_partial),
              "last_rtp_unix_ms": last_rtp_unix_ms}
    elif v2_given:
        raise ToolError("the --v2-* options need --clean-rule v2")
    elif not args.check_from_s < args.n_s:
        raise ToolError("--check-from-s must be smaller than --n-s: the check span is "
                        "[onset + check-from, onset + n]")
    record = content_wav(args.wav, read_click(args.click_json), timing,
                         content_freq=args.content_freq, burst_freqs=burst_freqs,
                         click_freq=args.click_freq, window_ms=args.window_ms,
                         threshold_db=args.threshold_db, floor_s=args.floor_s,
                         min_gap_ms=args.min_gap_ms, marker_gap_db=args.marker_gap_db,
                         rule={"n_s": args.n_s, "ref_s": args.ref_s, "check_from_s": args.check_from_s,
                               "drop_db": args.drop_db, "median_s": args.median_s,
                               "median_drop_db": args.median_drop_db},
                         band_window=band_window, late_marker_ms=args.late_marker_ms, v2=v2)
    write_json(args.out, record)
    if record["marker_found"]:
        print("content onset %.4f s after the recording start, %.1f ms after the click"
              % (record["content_pos_s"], (record["content_pos_s"] - record["click_pos_s"]) * 1000.0))
    else:
        print("content marker not found")
    print("clean: %s%s" % (json.dumps(record["clean"]),
                           "" if record["clean"] else " (%s)" % record["unclean_reason"]))
    if v2 is not None:
        print("clean rule v2: steady onset %s s, checked %s s from %s s"
              % (record["steady_onset_pos_s"], record["checked_s"], record["check_from_pos_s"]))
    if record["burst_pos_s"] is not None:
        print("burst onset %.4f s (%g Hz band)" % (record["burst_pos_s"], record["burst_band"]))
    return 0


def cmd_click_repeat(args):
    if len(args.click_json) < 3:
        raise ToolError("click-repeat needs at least 3 click files, got %d" % len(args.click_json))
    clicks = [read_click(p) for p in args.click_json]
    record = click_repeat_wav(args.wav, clicks, args.click_freq, args.window_ms,
                              args.threshold_db, args.floor_s, args.min_gap_ms)
    write_json(args.out, record)
    print("click-repeat: n=%d spread %.2f ms stdev %.2f ms"
          % (record["n"], record["spread_ms"], record["stdev_ms"]))
    return 0


def cmd_gate(args):
    margin = gate_wav(args.wav, args.freq, args.window_ms)
    ok = margin >= args.margin_db
    print(json.dumps({"freq": args.freq, "margin_db": round(margin, 1),
                      "margin_required_db": args.margin_db, "pass": ok}))
    return 0 if ok else 3


# ------------------------------------------------------------------------- self-test


class SelfTestFailure(Exception):
    pass


def check(cond, message):
    if not cond:
        raise SelfTestFailure(message)


def synth(path, seconds, events, noise_dbfs=-46.0, seed=1, rate=RATE):
    """Write a mono WAV (48 kHz unless rate is given): Gaussian noise plus sine bursts
    (start_s, dur_s, hz, peak_dbfs)."""
    rng = random.Random(seed)
    sigma = 32768.0 * 10.0 ** (noise_dbfs / 20.0)
    total = int(seconds * rate)
    buf = [rng.gauss(0.0, sigma) for _ in range(total)]
    for start_s, dur_s, hz, peak_dbfs in events:
        n0 = int(round(start_s * rate))
        amp = 32768.0 * 10.0 ** (peak_dbfs / 20.0)
        for i in range(int(dur_s * rate)):
            if 0 <= n0 + i < total:
                buf[n0 + i] += amp * math.sin(2.0 * math.pi * hz * i / rate)
    pcm = array.array("h", [max(-32768, min(32767, int(round(v)))) for v in buf])
    if sys.byteorder == "big":
        pcm.byteswap()
    with wave.open(path, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(rate)
        wf.writeframes(pcm.tobytes())


def marker_events(start_s, hz, peak_dbfs, total_s, shape=()):
    """Events of a marker tone: three 100 ms pulses 100 ms apart, then a continuous tone to
    start_s + total_s. shape is a list of (rel_start_s, dur_s, delta_db) that change the level
    of the continuous part (a dip or a step), rel_start_s counted from start_s."""
    events = [(start_s + 0.2 * i, 0.1, hz, peak_dbfs) for i in range(3)]
    cursor = 0.6
    for rel, dur, delta in sorted(shape):
        events.append((start_s + cursor, rel - cursor, hz, peak_dbfs))
        events.append((start_s + rel, dur, hz, peak_dbfs + delta))
        cursor = rel + dur
    events.append((start_s + cursor, total_s - cursor, hz, peak_dbfs))
    return events


def _run_main(argv):
    """Run main with captured output; return (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


CR = 16000  # sample rate of the content cases, so the self-test stays fast


def _content_wav(path, seconds, events, seed=1):
    """A 16 kHz recording with a 3 kHz click at 1.0 s plus the given events."""
    synth(path, seconds, [(1.000, 0.020, 3000, -20.0)] + events, seed=seed, rate=CR)


def _content_run(tmp, wav, extra=()):
    """Run `content` on wav with the click record of the content cases; return the record."""
    out = os.path.join(tmp, "content-out.json")
    code, _, err = _run_main(["content", "--wav", wav, "--click-json", os.path.join(tmp, "cclick.json"),
                              "--out", out, *extra])
    check(code == 0, "content exit code %d: %s" % (code, err))
    with open(out, encoding="utf-8") as fh:
        return json.load(fh)


def self_test_content(tmp):
    def p(name):
        return os.path.join(tmp, name)

    t0_ms = 1_700_000_000_000
    write_json(p("cclick.json"), {"schema": "mic-click/1", "t_click_unix_ns": (t0_ms + 5000) * 1_000_000})
    burst = [(2.600, 0.300, 1000, -20.0), (2.600, 0.300, 2000, -20.0)]

    # marker tone only: the start of our audio is the first pulse
    _content_wav(p("c1.wav"), 6.0, marker_events(3.0, 4000, -20.0, 2.5))
    rec = _content_run(tmp, p("c1.wav"))
    check(rec["schema"] == "mic-content/1", "mic-content/1 schema")
    check(rec["marker_found"] is True, "marker found in a plain marker tone")
    check(abs(rec["content_pos_s"] - 3.0) < 0.010, "content onset %s vs 3.000" % rec["content_pos_s"])
    check(abs(rec["click_pos_s"] - 1.0) < 0.010, "click onset %s vs 1.000" % rec["click_pos_s"])
    check(rec["burst_pos_s"] is None and rec["burst_band"] is None, "no burst reported without a burst")
    check(rec["bias_note"] == BIAS_NOTE, "bias note in the content record")

    # the speaker's burst (1 kHz and 2 kHz) 0.4 s before our audio is reported apart from it
    _content_wav(p("c2.wav"), 6.0, burst + marker_events(3.0, 4000, -20.0, 2.5))
    rec = _content_run(tmp, p("c2.wav"))
    check(abs(rec["burst_pos_s"] - 2.6) < 0.010, "burst onset %s vs 2.600" % rec["burst_pos_s"])
    check(rec["burst_band"] in (1000.0, 2000.0), "burst band %s" % rec["burst_band"])
    check(abs(rec["content_pos_s"] - 3.0) < 0.010, "content onset with a burst %s vs 3.000" % rec["content_pos_s"])

    # a single 300 ms 4 kHz burst right before the marker does not match the pulse train
    _content_wav(p("c3.wav"), 6.0, [(2.600, 0.300, 4000, -20.0)] + marker_events(3.0, 4000, -20.0, 2.5))
    rec = _content_run(tmp, p("c3.wav"))
    check(rec["marker_found"] and abs(rec["content_pos_s"] - 3.0) < 0.010,
          "a 4 kHz burst is not the marker: content %s" % rec["content_pos_s"])
    check(rec["content_band_max_db"] > 20.0,
          "content_band_max_db %s shows the 4 kHz burst" % rec["content_band_max_db"])

    # the burst alone: no marker, nothing in the content band
    _content_wav(p("c4.wav"), 6.0, burst)
    rec = _content_run(tmp, p("c4.wav"))
    check(rec["marker_found"] is False and rec["content_pos_s"] is None
          and rec["content_unix_ms"] is None, "no marker in a burst-only recording")
    check(abs(rec["burst_pos_s"] - 2.6) < 0.010, "burst-only onset %s vs 2.600" % rec["burst_pos_s"])
    check(rec["content_band_max_db"] < 10.0,
          "content band quiet in a 1 kHz and 2 kHz burst: %s dB" % rec["content_band_max_db"])

    # band-noise window narrowed to the RTP span (post-data change): first RTP packet at
    # 4.0 s of the recording (click at 1.0 s = t0 + 5000 ms), last RTP packet at 6.0 s, tail 3000 ms
    write_json(p("wtiming.json"), {"schema": "beo-stream-timing/1", "t0_unix_ms": t0_ms,
                                   "marks": [{"name": "first_rtp_packet", "offset_ms": 8000.0}]})
    write_json(p("wgap.json"), {"schema": "rtp-gap/1", "first_ts": (t0_ms + 8000) / 1000.0,
                                "last_ts": (t0_ms + 10000) / 1000.0})
    win = ["--timing-json", p("wtiming.json"), "--band-window-rtp-gap-json", p("wgap.json"),
           "--band-window-tail-ms", "3000"]
    out_of_span = [(2.0, 0.3, 4000, -20.0), (10.5, 0.3, 4000, -20.0)]
    _content_wav(p("w1.wav"), 12.0, out_of_span)
    rec = _content_run(tmp, p("w1.wav"))
    check(rec["content_band_max_db"] > 20.0, "without the window option bursts anywhere count")
    check(rec["band_window_from_s"] is None and rec["band_window_to_s"] is None,
          "no window fields without the option")
    rec = _content_run(tmp, p("w1.wav"), win)
    check(rec["content_band_max_db"] < 10.0,
          "bursts before the first and after the end of the window do not count: %s" % rec["content_band_max_db"])
    check(abs(rec["band_window_from_s"] - 4.0) < 0.010 and abs(rec["band_window_to_s"] - 9.0) < 0.010,
          "window %s to %s vs 4.0 to 9.0" % (rec["band_window_from_s"], rec["band_window_to_s"]))
    _content_wav(p("w2.wav"), 12.0, [(8.5, 0.3, 4000, -20.0)])  # inside the 3 s tail
    rec = _content_run(tmp, p("w2.wav"), win)
    check(rec["content_band_max_db"] > 20.0, "a burst inside the tail counts: %s" % rec["content_band_max_db"])
    _content_wav(p("w3.wav"), 12.0, [(9.2, 0.3, 4000, -20.0)])  # just after the end of the tail
    rec = _content_run(tmp, p("w3.wav"), win)
    check(rec["content_band_max_db"] < 10.0, "a burst after the tail does not count: %s" % rec["content_band_max_db"])
    _content_wav(p("w4.wav"), 12.0, [(5.0, 0.3, 4000, -20.0)])  # inside the RTP span
    rec = _content_run(tmp, p("w4.wav"), win)
    check(rec["content_band_max_db"] > 20.0, "a burst inside the span counts: %s" % rec["content_band_max_db"])
    # the window needs all three inputs, a first_rtp_packet mark and an rtp-gap/1 record
    write_json(p("cbad.json"), {"schema": "other/1"})
    for bad, label in ((["--band-window-rtp-gap-json", p("wgap.json"), "--timing-json", p("wtiming.json")], "no tail"),
                       (["--band-window-tail-ms", "3000", "--timing-json", p("wtiming.json")], "no gap record"),
                       (["--band-window-rtp-gap-json", p("wgap.json"), "--band-window-tail-ms", "3000"], "no timing record"),
                       (["--timing-json", p("cbad.json"),
                         "--band-window-rtp-gap-json", p("wgap.json"), "--band-window-tail-ms", "3000"], "bad timing schema")):
        try:
            _run_main(["content", "--wav", p("w1.wav"), "--click-json", p("cclick.json"),
                       "--out", p("x.json"), *bad])
        except ToolError:
            pass
        else:
            raise SelfTestFailure("band window accepted with %s" % label)
    write_json(p("wtiming0.json"), {"schema": "beo-stream-timing/1", "t0_unix_ms": t0_ms, "marks": []})
    write_json(p("wgapbad.json"), {"schema": "other/1", "last_ts": 1.0})
    for tj, gj, label in ((p("wtiming0.json"), p("wgap.json"), "no first_rtp_packet mark"),
                          (p("wtiming.json"), p("wgapbad.json"), "gap record of another schema")):
        try:
            _run_main(["content", "--wav", p("w1.wav"), "--click-json", p("cclick.json"), "--out", p("x.json"),
                       "--timing-json", tj, "--band-window-rtp-gap-json", gj, "--band-window-tail-ms", "3000"])
        except ToolError:
            pass
        else:
            raise SelfTestFailure("band window accepted with %s" % label)

    # late marker: steady tone from 3.0 s, then gap 5.0-5.1, pulse 5.1-5.2, gap, pulse 5.3-5.4,
    # gap 5.4-5.5 and steady tone again to 14 s. Click at 1.0 s = t0 + 5000 ms.
    def late_events(tail_db=None):
        ev = [(3.0, 2.0, 4000, -20.0), (5.1, 0.1, 4000, -20.0), (5.3, 0.1, 4000, -20.0),
              (5.5, 8.5, 4000, -20.0)]
        if tail_db is not None:  # a decaying room: the gaps are not silent
            ev.append((5.0, 0.5, 4000, tail_db))
        return ev

    # timing: first RTP at t0+2500 ms, first tone frame at t0+5500, pulse frame at t0+7450
    ltiming = {"schema": "beo-stream-timing/1", "t0_unix_ms": t0_ms,
               "first_tone_frame_unix_ms": t0_ms + 5500.0, "late_marker_frame_unix_ms": t0_ms + 7450.0,
               "marks": [{"name": "first_rtp_packet", "offset_ms": 2500.0}]}
    write_json(p("ltiming.json"), ltiming)
    late = ["--late-marker-ms", "4000", "--timing-json", p("ltiming.json")]
    _content_wav(p("l1.wav"), 14.0, late_events())
    rec = _content_run(tmp, p("l1.wav"), late)
    check(rec["late_marker_found"] is True and rec["marker_found"] is True, "late marker found")
    check(abs(rec["late_marker_pos_s"] - 5.1) < 0.010, "late marker onset %s vs 5.100" % rec["late_marker_pos_s"])
    check(abs(rec["content_pos_s"] - rec["late_marker_pos_s"]) < 1e-9, "the clean rule counts from the late marker")
    check(abs(rec["d_ms_late"] - 1650.0) < 10.0, "D %s vs 1650" % rec["d_ms_late"])
    check(abs(rec["steady_onset_pos_s"] - 3.0) < 0.025, "steady onset %s vs 3.000" % rec["steady_onset_pos_s"])
    check(abs(rec["h_ms"] - 1500.0) < 25.0, "H %s vs 1500" % rec["h_ms"])
    check(abs(rec["c_ms_steady"] - 4500.0) < 25.0, "C %s vs 4500" % rec["c_ms_steady"])
    check(rec["clean"] is True, "a late marker followed by a steady tone is clean: %s" % rec["unclean_reason"])
    check(rec["content_from_start_ms"] is None and rec["content_after_first_rtp_ms"] is None
          and rec["content_after_preroll_end_ms"] is None and rec["content_after_start_called_ms"] is None,
          "the late marker is not reported as a content onset")
    # gaps that are not silent (a ringing room, 12 dB under the pulses, above the detection threshold) are
    # still found at the pulse edge, not at the start of the gap
    _content_wav(p("l2.wav"), 14.0, late_events(tail_db=-32.0))
    rec = _content_run(tmp, p("l2.wav"), late)
    check(rec["late_marker_found"] is True, "late marker with a non-silent gap found")
    check(abs(rec["late_marker_pos_s"] - 5.1) < 0.015, "late marker onset with a floor in the gap %s" % rec["late_marker_pos_s"])
    # a 20 ms spike and a quiet start (20 dB under the steady level) before the steady tone are not its onset
    ev = [(2.5, 0.02, 4000, -20.0), (3.0, 0.3, 4000, -40.0), (3.3, 1.7, 4000, -20.0), (5.1, 0.1, 4000, -20.0),
          (5.3, 0.1, 4000, -20.0), (5.5, 8.5, 4000, -20.0)]
    _content_wav(p("l5.wav"), 14.0, ev)
    rec = _content_run(tmp, p("l5.wav"), late)
    check(abs(rec["steady_onset_pos_s"] - 3.3) < 0.025, "steady onset after a spike and a quiet start %s vs 3.300" % rec["steady_onset_pos_s"])
    # only the steady tone, no marker: not found, unclean, the steady onset is still reported
    _content_wav(p("l3.wav"), 14.0, [(3.0, 11.0, 4000, -20.0)])
    rec = _content_run(tmp, p("l3.wav"), late)
    check(rec["late_marker_found"] is False and rec["clean"] is False and rec["unclean_reason"] == "marker_not_found",
          "no late marker is marker_not_found")
    check(abs(rec["steady_onset_pos_s"] - 3.0) < 0.025, "steady onset without a marker %s" % rec["steady_onset_pos_s"])
    check(rec["d_ms_late"] is None, "no D without a late marker")
    # a dropout after the marker is unclean by the rule, counted from the late marker
    ev = [(3.0, 2.0, 4000, -20.0), (5.1, 0.1, 4000, -20.0), (5.3, 0.1, 4000, -20.0),
          (5.5, 1.5, 4000, -20.0), (7.2, 6.8, 4000, -20.0)]  # silence 7.0 to 7.2 s
    _content_wav(p("l4.wav"), 14.0, ev)
    rec = _content_run(tmp, p("l4.wav"), late)
    check(rec["late_marker_found"] is True and rec["clean"] is False and rec["unclean_reason"] == "window_drop",
          "a dropout after the late marker is unclean: %s" % rec["unclean_reason"])
    # without the option the record carries no late fields as values
    rec = _content_run(tmp, p("c1.wav"))
    check(rec["late_marker_found"] is None and rec["d_ms_late"] is None and rec["h_ms"] is None,
          "no late fields without the option")
    # a negative or odd value is an error
    try:
        _run_main(["content", "--wav", p("l1.wav"), "--click-json", p("cclick.json"), "--out", p("x.json"),
                   "--late-marker-ms", "-5"])
    except ToolError:
        pass
    else:
        raise SelfTestFailure("a negative --late-marker-ms was accepted")

    # offsets to the marks of a timing record; a missing mark gives null
    timing = {"schema": "beo-stream-timing/1", "t0_unix_ms": t0_ms,
              "marks": [{"name": "first_rtp_packet", "offset_ms": 100.0},
                        {"name": "preroll_end", "offset_ms": 150.0},
                        {"name": "start_called", "offset_ms": 50.0}]}
    write_json(p("ctiming.json"), timing)
    rec = _content_run(tmp, p("c2.wav"), ["--timing-json", p("ctiming.json")])
    for field, expect in (("content_from_start_ms", 7000.0), ("content_after_first_rtp_ms", 6900.0),
                          ("content_after_preroll_end_ms", 6850.0), ("content_after_start_called_ms", 6950.0),
                          ("burst_from_start_ms", 6600.0), ("burst_after_first_rtp_ms", 6500.0)):
        check(rec[field] is not None and abs(rec[field] - expect) < 10.0,
              "%s %s vs %.1f" % (field, rec[field], expect))
    timing["marks"] = timing["marks"][:2]
    write_json(p("ctiming2.json"), timing)
    rec = _content_run(tmp, p("c2.wav"), ["--timing-json", p("ctiming2.json")])
    check(rec["content_after_start_called_ms"] is None, "a missing mark gives null")
    check(rec["content_after_first_rtp_ms"] is not None, "the other marks are kept")
    rec = _content_run(tmp, p("c4.wav"), ["--timing-json", p("ctiming.json")])
    check(rec["content_from_start_ms"] is None and rec["content_after_first_rtp_ms"] is None,
          "no marker gives null offsets")
    check(abs(rec["burst_from_start_ms"] - 6600.0) < 10.0, "the burst offset is kept without a marker")
    write_json(p("cbad.json"), {"schema": "other/1"})
    try:
        _run_main(["content", "--wav", p("c1.wav"), "--click-json", p("cclick.json"),
                   "--out", p("x.json"), "--timing-json", p("cbad.json")])
    except ToolError:
        pass
    else:
        raise SelfTestFailure("a timing record of another schema was accepted by content")


def self_test_clean(tmp):
    def p(name):
        return os.path.join(tmp, name)

    write_json(p("cclick.json"), {"schema": "mic-click/1", "t_click_unix_ns": 1_700_000_005_000 * 1_000_000})

    # the two comparisons are strict: exactly on the limit is not a violation
    check(window_violation(-10.0) is False and window_violation(-10.01) is True,
          "window_violation is strict at -10 dB")
    check(median_violation(-6.0) is False and median_violation(-6.01) is True,
          "median_violation is strict at -6 dB")
    check(window_violation(-8.0, 7.5) is True and median_violation(-4.0, 3.5) is True,
          "the limits are parameters")

    def run(name, seconds, total_s, shape=(), extra=()):
        _content_wav(p(name), seconds, marker_events(3.0, 4000, -20.0, total_s, shape))
        return _content_run(tmp, p(name), extra)

    rec = run("k1.wav", 14.0, 10.0)
    check(rec["clean"] is True and rec["unclean_reason"] is None, "a clean tone is clean: %s" % rec["unclean_reason"])
    for field, expect in (("n_s", 5.0), ("ref_s", 3.0), ("check_from_s", 0.8), ("drop_db", 10.0),
                          ("median_s", 0.5), ("median_drop_db", 6.0)):
        check(rec[field] == expect, "the rule number %s is in the record: %r" % (field, rec[field]))
    check(rec["reference_db"] > 30.0, "reference level over the floor: %s" % rec["reference_db"])
    check(rec["min_window_rel_db"] > -1.0 and rec["min_median_rel_db"] > -1.0,
          "a steady tone has no dip: %s %s" % (rec["min_window_rel_db"], rec["min_median_rel_db"]))
    check(rec["first_violation_s"] is None, "no violation time on a clean run")

    rec = run("k2.wav", 14.0, 10.0, [(2.0, 0.04, -12.0)])
    check(rec["clean"] is False and rec["unclean_reason"] == "window_drop",
          "a 40 ms dip of -12 dB is unclean: %s %s" % (rec["clean"], rec["unclean_reason"]))
    check(abs(rec["first_violation_s"] - 2.0) < 0.05, "violation time %s vs 2.0" % rec["first_violation_s"])
    check(rec["min_window_rel_db"] < -10.0, "min window %s" % rec["min_window_rel_db"])
    rec = run("k3.wav", 14.0, 10.0, [(2.0, 0.04, -9.0)])
    check(rec["clean"] is True, "a 40 ms dip of -9 dB is clean: %s %s" % (rec["unclean_reason"], rec["min_window_rel_db"]))
    check(-10.0 < rec["min_window_rel_db"] < -8.0, "the -9 dB dip is measured: %s" % rec["min_window_rel_db"])

    rec = run("k4.wav", 14.0, 10.0, [(2.0, 1.0, -7.0)])
    check(rec["clean"] is False and rec["unclean_reason"] == "median_drop",
          "a 1 s step of -7 dB is unclean: %s %s" % (rec["clean"], rec["unclean_reason"]))
    check(rec["min_median_rel_db"] < -6.0 and rec["min_window_rel_db"] > -10.0,
          "step minima %s %s" % (rec["min_median_rel_db"], rec["min_window_rel_db"]))
    check(abs(rec["first_violation_s"] - 2.0) < 0.1, "step time %s vs 2.0" % rec["first_violation_s"])
    rec = run("k5.wav", 14.0, 10.0, [(2.0, 1.0, -5.0)])
    check(rec["clean"] is True, "a 1 s step of -5 dB is clean: %s" % rec["unclean_reason"])

    # a recording that ends before onset + N + 3 s, and no marker at all, are never clean
    rec = run("k6.wav", 9.0, 6.0)
    check(rec["clean"] is False and rec["unclean_reason"] == "too_short",
          "a recording ending at onset + 6 s is too short: %s %s" % (rec["clean"], rec["unclean_reason"]))
    _content_wav(p("k7.wav"), 14.0, [(2.600, 0.300, 1000, -20.0)])
    rec = _content_run(tmp, p("k7.wav"))
    check(rec["clean"] is False and rec["unclean_reason"] == "marker_not_found",
          "no marker is never clean: %s %s" % (rec["clean"], rec["unclean_reason"]))
    check(rec["reference_db"] is None and rec["first_violation_s"] is None, "no marker, no levels")
    # the tone dies after the marker: the reference span holds noise, which a level rule must not call clean
    rec = run("k8.wav", 14.0, 4.5)
    check(rec["clean"] is False and rec["unclean_reason"] == "reference_too_low",
          "a tone that stops before the reference span is unclean: %s %s" % (rec["clean"], rec["unclean_reason"]))

    # a check span with no window in it checked nothing and is never clean
    fields = clean_rule([1.0] * 700, 16000, 320, 3.0, 0.001, 0.01, check_from_s=5.0)
    check(fields["clean"] is False and fields["unclean_reason"] == "too_short",
          "check_from_s == n_s is too_short: %s %s" % (fields["clean"], fields["unclean_reason"]))
    fields = clean_rule([1.0] * 700, 16000, 320, 3.0, 0.001, 0.01, check_from_s=6.0)
    check(fields["clean"] is False and fields["unclean_reason"] == "too_short",
          "check_from_s > n_s is too_short: %s %s" % (fields["clean"], fields["unclean_reason"]))
    fields = clean_rule([1.0] * 700, 16000, 320, 3.0, 0.001, 0.01)
    check(fields["clean"] is True, "the same steady powers are clean with the default span: %s" % fields["unclean_reason"])
    for bad in ("5", "6"):
        try:
            _run_main(["content", "--wav", p("k1.wav"), "--click-json", p("cclick.json"), "--out", p("x.json"),
                       "--check-from-s", bad])
        except ToolError:
            pass
        else:
            raise SelfTestFailure("--check-from-s %s with --n-s 5 was accepted" % bad)

    # the rule numbers are options
    rec = run("k9.wav", 14.0, 10.0, [(2.0, 0.04, -9.0)], ["--drop-db", "8"])
    check(rec["clean"] is False and rec["unclean_reason"] == "window_drop" and rec["drop_db"] == 8.0,
          "--drop-db 8 makes the -9 dB dip unclean: %s" % rec["unclean_reason"])


def self_test_v2(tmp):
    """Clean rule v2 (added 2026-12-15): t0 is the steady-tone onset, a drop in
    [t0, t0 + tolerance) is allowed, the check span is [t0 + tolerance, t0 + tolerance + check]
    with the reference taken inside it, and the marker is not part of the verdict."""
    def p(name):
        return os.path.join(tmp, name)

    t0_ms = 1_700_000_000_000
    write_json(p("cclick.json"), {"schema": "mic-click/1", "t_click_unix_ns": (t0_ms + 5000) * 1_000_000})
    # click at 1.0 s of the recording = t0 + 5000 ms; first RTP packet at 2.0 s; first tone frame
    # sent at 2.5 s; the tone is audible from 3.0 s (H 500 ms, C 1000 ms); marker frame sent at 9.2 s
    timing = {"schema": "beo-stream-timing/1", "t0_unix_ms": t0_ms,
              "first_tone_frame_unix_ms": t0_ms + 6500.0, "late_marker_frame_unix_ms": t0_ms + 13200.0,
              "marks": [{"name": "first_rtp_packet", "offset_ms": 6000.0}]}
    write_json(p("v2timing.json"), timing)
    # short spans keep the self-test fast: tolerance 2 s, check 4 s, so the check span is 5.0 to 9.0 s
    v2 = ["--clean-rule", "v2", "--v2-tolerance-s", "2", "--v2-check-s", "4", "--timing-json", p("v2timing.json")]
    late = v2 + ["--late-marker-ms", "7000"]

    def tone(shape=(), marker_at=10.0, end=13.0):
        """Steady 4 kHz tone from 3.0 s with level changes (abs_start_s, dur_s, delta_db; a delta of
        None is silence) and the late marker pattern (gap, pulse, gap, pulse, gap) at marker_at."""
        ev, cursor = [], 3.0
        cuts = sorted(shape)
        if marker_at is not None:
            cuts += [(marker_at, 0.1, None), (marker_at + 0.2, 0.1, None), (marker_at + 0.4, 0.1, None)]
        for start, dur, delta in sorted(cuts, key=lambda c: c[0]):
            ev.append((cursor, start - cursor, 4000, -20.0))
            if delta is not None:
                ev.append((start, dur, 4000, -20.0 + delta))
            cursor = start + dur
        ev.append((cursor, end - cursor, 4000, -20.0))
        return ev

    def run(name, events, extra=late, seconds=14.0):
        _content_wav(p(name), seconds, events)
        return _content_run(tmp, p(name), extra)

    # a steady tone with the marker after the check span: clean, and the record says which rule
    rec = run("v1.wav", tone())
    check(rec["clean_rule"] == "v2" and rec["clean"] is True and rec["unclean_reason"] is None,
          "v2: a steady tone is clean: %s" % rec["unclean_reason"])
    check(abs(rec["steady_onset_pos_s"] - 3.0) < 0.025, "v2: t0 %s vs 3.000" % rec["steady_onset_pos_s"])
    check(rec["tolerance_s"] == 2.0 and rec["check_s"] == 4.0, "v2: the rule numbers are in the record")
    check(rec["n_s"] is None and rec["ref_s"] is None and rec["check_from_s"] is None,
          "v2: the registered span numbers are null")
    check(rec["drop_db"] == 10.0 and rec["median_s"] == 0.5 and rec["median_drop_db"] == 6.0,
          "v2: the registered thresholds are kept")
    check(3.97 <= rec["checked_s"] <= 4.0, "v2: checked_s %s vs 4.0" % rec["checked_s"])
    check(abs(rec["check_from_pos_s"] - 5.0) < 0.03 and abs(rec["check_to_pos_s"] - 9.0) < 0.03,
          "v2: span %s to %s vs 5.0 to 9.0" % (rec["check_from_pos_s"], rec["check_to_pos_s"]))
    check(rec["reference_db"] > 30.0 and rec["min_window_rel_db"] > -1.0 and rec["first_violation_s"] is None,
          "v2: levels of a steady tone: %s %s" % (rec["reference_db"], rec["min_window_rel_db"]))
    check(rec["late_marker_found"] is True and abs(rec["late_marker_pos_s"] - 10.1) < 0.010,
          "v2: the late marker after the span is still found: %s" % rec["late_marker_pos_s"])
    check(abs(rec["d_ms_late"] - 900.0) < 10.0 and abs(rec["h_ms"] - 500.0) < 25.0
          and abs(rec["c_ms_steady"] - 1000.0) < 25.0, "v2: D, H and C are read as before: %s %s %s"
          % (rec["d_ms_late"], rec["h_ms"], rec["c_ms_steady"]))
    check(rec["settle_min_window_rel_db"] > -1.0 and rec["settle_first_violation_s"] is None
          and rec["settle_last_violation_s"] is None, "v2: no settle drop in a steady tone")

    # a 200 ms silence 1.0 s after t0 lies in the tolerance window: allowed, and reported as a fact
    rec = run("v2.wav", tone([(4.0, 0.2, None)]))
    check(rec["clean"] is True, "v2: a drop inside the tolerance window is allowed: %s" % rec["unclean_reason"])
    check(rec["settle_min_window_rel_db"] < -10.0, "v2: the settle drop is reported: %s" % rec["settle_min_window_rel_db"])
    check(abs(rec["settle_first_violation_s"] - 1.0) < 0.3 and abs(rec["settle_last_violation_s"] - 1.2) < 0.3,
          "v2: settle violation times %s %s vs 1.0 and 1.2" % (rec["settle_first_violation_s"], rec["settle_last_violation_s"]))
    check(rec["min_window_rel_db"] > -1.0, "v2: the check span itself has no dip: %s" % rec["min_window_rel_db"])

    # the same silence 2.5 s after t0 lies in the check span: window_drop, counted from t0
    rec = run("v3.wav", tone([(5.5, 0.2, None)]))
    check(rec["clean"] is False and rec["unclean_reason"] == "window_drop",
          "v2: a drop in the check span is unclean: %s" % rec["unclean_reason"])
    check(abs(rec["first_violation_s"] - 2.5) < 0.05, "v2: violation time from t0 %s vs 2.5" % rec["first_violation_s"])

    # the boundary is t0 + tolerance: a 40 ms silence that ends 60 ms before it is allowed, one that
    # starts 60 ms after it is not
    rec = run("v4.wav", tone([(4.90, 0.04, None)]))
    check(rec["clean"] is True, "v2: a dip just before t0 + tolerance is allowed: %s" % rec["unclean_reason"])
    rec = run("v5.wav", tone([(5.06, 0.04, None)]))
    check(rec["clean"] is False and rec["unclean_reason"] == "window_drop",
          "v2: a dip just after t0 + tolerance is unclean: %s" % rec["unclean_reason"])

    # level steps in the check span: -7 dB for 1 s is a median_drop, -5 dB is not; a -12 dB dip of
    # 40 ms is a window_drop, -9 dB is not (the registered thresholds, strict)
    rec = run("v6.wav", tone([(6.0, 1.0, -7.0)]))
    check(rec["clean"] is False and rec["unclean_reason"] == "median_drop" and rec["min_median_rel_db"] < -6.0,
          "v2: a 1 s step of -7 dB is a median_drop: %s %s" % (rec["unclean_reason"], rec["min_median_rel_db"]))
    check(abs(rec["first_violation_s"] - 3.0) < 0.3, "v2: step time %s vs 3.0" % rec["first_violation_s"])
    rec = run("v7.wav", tone([(6.0, 1.0, -5.0)]))
    check(rec["clean"] is True, "v2: a 1 s step of -5 dB is clean: %s" % rec["unclean_reason"])
    rec = run("v8.wav", tone([(6.0, 0.04, -12.0)]))
    check(rec["clean"] is False and rec["unclean_reason"] == "window_drop", "v2: a -12 dB dip is a window_drop")
    rec = run("v9.wav", tone([(6.0, 0.04, -9.0)]))
    check(rec["clean"] is True and -10.0 < rec["min_window_rel_db"] < -8.0,
          "v2: a -9 dB dip is clean and measured: %s %s" % (rec["unclean_reason"], rec["min_window_rel_db"]))

    # the marker is not part of the verdict: no marker at all is still judged by the span, D is null
    rec = run("v10.wav", tone(marker_at=None))
    check(rec["late_marker_found"] is False and rec["clean"] is True and rec["unclean_reason"] is None,
          "v2: a marker that is not found does not make the run unclean: %s" % rec["unclean_reason"])
    check(rec["d_ms_late"] is None and rec["h_ms"] is not None, "v2: no D without the marker, H is kept")
    # a marker inside the tolerance window (the old recordings) is found and its gaps do not count
    rec = run("v11.wav", tone(marker_at=4.0))
    check(rec["late_marker_found"] is True and rec["clean"] is True,
          "v2: a marker inside the tolerance window: %s %s" % (rec["late_marker_found"], rec["unclean_reason"]))
    check(rec["settle_min_window_rel_db"] < -10.0, "v2: the marker gaps show in the settle facts")
    # without --late-marker-ms (a head-marker recording) the steady onset is still t0
    rec = run("v10.wav", tone(marker_at=None), v2)
    check(rec["late_marker_found"] is None and rec["clean"] is True and abs(rec["steady_onset_pos_s"] - 3.0) < 0.025
          and abs(rec["c_ms_steady"] - 1000.0) < 25.0, "v2 without the late marker option: %s" % rec["unclean_reason"])

    # coverage: the tone and the recording end 3.5 s into the check span
    short = tone(marker_at=None, end=8.5)
    rec = run("v12.wav", short, seconds=8.5)
    check(rec["clean"] is False and rec["unclean_reason"] == "too_short" and rec["checked_s"] < 3.6,
          "v2: a span that is not covered is too_short: %s %s" % (rec["unclean_reason"], rec["checked_s"]))
    rec = run("v12.wav", short, late + ["--v2-allow-partial"], seconds=8.5)
    check(rec["clean"] is True and 3.4 <= rec["checked_s"] <= 3.5,
          "v2: the covered part is used with --v2-allow-partial: %s %s" % (rec["unclean_reason"], rec["checked_s"]))
    rec = run("v13.wav", tone(marker_at=None, end=7.9), late + ["--v2-allow-partial"], seconds=7.9)
    check(rec["clean"] is False and rec["unclean_reason"] == "too_short",
          "v2: under 3 s covered is too_short also with --v2-allow-partial: %s" % rec["unclean_reason"])
    # the last RTP packet (8.6 s of the recording) caps the span 0.5 s before it, so the end of the
    # tone 0.1 s after the last packet is not read as a drop
    write_json(p("v2gap.json"), {"schema": "rtp-gap/1", "first_ts": (t0_ms + 6000) / 1000.0,
                                 "last_ts": (t0_ms + 12600) / 1000.0})
    capped = late + ["--v2-rtp-gap-json", p("v2gap.json")]
    ended = tone(marker_at=None, end=8.7)
    rec = run("v14.wav", ended, capped + ["--v2-allow-partial"])
    check(rec["clean"] is True and abs(rec["check_to_pos_s"] - 8.1) < 0.03 and 3.06 <= rec["checked_s"] <= 3.1,
          "v2: span capped at the last RTP packet minus 0.5 s: %s %s %s"
          % (rec["unclean_reason"], rec["check_to_pos_s"], rec["checked_s"]))
    rec = run("v14.wav", ended, late + ["--v2-allow-partial"])
    check(rec["clean"] is False and rec["unclean_reason"] == "window_drop",
          "v2: without the cap the end of the tone is a drop: %s" % rec["unclean_reason"])
    rec = run("v14.wav", ended, capped)
    check(rec["clean"] is False and rec["unclean_reason"] == "too_short", "v2: a capped span is too_short without the partial option")

    # the tone dies 0.5 s into the check span: the reference would be noise
    rec = run("v15.wav", tone(marker_at=None, end=5.5))
    check(rec["clean"] is False and rec["unclean_reason"] == "reference_too_low",
          "v2: a tone that stops in the span is reference_too_low: %s" % rec["unclean_reason"])

    # guard floor (amendment): a 4 kHz sound in the first 0.5 s raises the registered floor estimate;
    # the guard then takes the lower level between the click + 0.3 s and the first RTP packet, so a
    # normal tone is not reference_too_low, while a tone that is weak against both estimates still is
    rec = run("v1.wav", tone())
    check(-3.0 <= rec["guard_floor_db"] <= 0.0, "v2: guard floor of a quiet recording %s" % rec["guard_floor_db"])
    raised = [(0.0, 0.5, 4000, -45.0)]
    rec = run("v18.wav", raised + tone())
    check(rec["guard_floor_db"] < -10.0 and rec["reference_db"] < 30.0,
          "v2: the floor estimate is raised and the guard floor is not: %s %s" % (rec["guard_floor_db"], rec["reference_db"]))
    check(rec["clean"] is True, "v2: a raised floor estimate does not fail a normal tone: %s" % rec["unclean_reason"])
    weak = [(c[0], c[1], c[2], c[3] - 28.0) for c in tone(marker_at=None)]
    rec = run("v19.wav", weak)
    check(rec["clean"] is False and rec["unclean_reason"] == "reference_too_low" and rec["reference_db"] < 30.0,
          "v2: a tone that is weak against both estimates is reference_too_low: %s %s" % (rec["unclean_reason"], rec["reference_db"]))
    # the stretch before the first RTP packet is shorter than 0.5 s: the registered floor alone
    write_json(p("v2timing_early.json"), dict(timing, marks=[{"name": "first_rtp_packet", "offset_ms": 5600.0}]))
    rec = run("v18.wav", raised + tone(), ["--clean-rule", "v2", "--v2-tolerance-s", "2", "--v2-check-s", "4",
                                           "--timing-json", p("v2timing_early.json"), "--late-marker-ms", "7000"])
    check(rec["guard_floor_db"] == 0.0 and rec["clean"] is False and rec["unclean_reason"] == "reference_too_low",
          "v2: without 0.5 s before the first RTP packet the registered floor is used: %s %s" % (rec["guard_floor_db"], rec["unclean_reason"]))

    # v2 needs the timing record and its first RTP mark
    try:
        _run_main(["content", "--wav", p("v1.wav"), "--click-json", p("cclick.json"), "--out", p("x.json"),
                   "--clean-rule", "v2"])
    except ToolError:
        pass
    else:
        raise SelfTestFailure("--clean-rule v2 was accepted without --timing-json")
    write_json(p("v2timing0.json"), {"schema": "beo-stream-timing/1", "t0_unix_ms": t0_ms, "marks": []})
    rec = _content_run(tmp, p("v1.wav"), ["--clean-rule", "v2", "--timing-json", p("v2timing0.json"),
                                          "--late-marker-ms", "7000"])
    check(rec["clean"] is False and rec["unclean_reason"] == "no_steady_onset",
          "v2: no first RTP mark is no_steady_onset: %s" % rec["unclean_reason"])
    for bad in (["--v2-tolerance-s", "-1"], ["--v2-check-s", "0"]):
        try:
            _run_main(["content", "--wav", p("v1.wav"), "--click-json", p("cclick.json"), "--out", p("x.json"),
                       "--clean-rule", "v2", "--timing-json", p("v2timing.json"), *bad])
        except ToolError:
            pass
        else:
            raise SelfTestFailure("%s was accepted" % " ".join(bad))
    # the v2 options without the rule are an error, so a typo cannot silently give the registered rule
    try:
        _run_main(["content", "--wav", p("v1.wav"), "--click-json", p("cclick.json"), "--out", p("x.json"),
                   "--v2-allow-partial"])
    except ToolError:
        pass
    else:
        raise SelfTestFailure("a v2 option was accepted without --clean-rule v2")

    # the default numbers (tolerance 5 s, check 10 s) on a 20 s recording, marker after the span
    rec = run("v16.wav", tone([(7.0, 0.2, None)], marker_at=18.3, end=19.6),
              ["--clean-rule", "v2", "--timing-json", p("v2timing.json"), "--late-marker-ms", "22000"], seconds=20.0)
    check(rec["tolerance_s"] == 5.0 and rec["check_s"] == 10.0 and 9.97 <= rec["checked_s"] <= 10.0,
          "v2: default numbers %s %s %s" % (rec["tolerance_s"], rec["check_s"], rec["checked_s"]))
    check(rec["clean"] is True and rec["late_marker_found"] is True and rec["settle_min_window_rel_db"] < -10.0,
          "v2: a drop 4 s after t0 is allowed with the default numbers: %s" % rec["unclean_reason"])
    rec = run("v17.wav", tone([(8.5, 0.2, None)], marker_at=18.3, end=19.6),
              ["--clean-rule", "v2", "--timing-json", p("v2timing.json"), "--late-marker-ms", "22000"], seconds=20.0)
    check(rec["clean"] is False and rec["unclean_reason"] == "window_drop" and abs(rec["first_violation_s"] - 5.5) < 0.05,
          "v2: a drop 5.5 s after t0 is unclean with the default numbers: %s %s" % (rec["unclean_reason"], rec["first_violation_s"]))

    # the registered rule is the default and its record is unchanged: no clean_rule key, same verdicts
    rec = _content_run(tmp, p("v1.wav"), ["--timing-json", p("v2timing.json"), "--late-marker-ms", "7000"])
    check("clean_rule" not in rec and "checked_s" not in rec and "guard_floor_db" not in rec and rec["n_s"] == 5.0,
          "the registered record has no v2 fields")
    check(rec["clean"] is False and rec["unclean_reason"] == "too_short",
          "the registered rule on a marker 3 s before the end is too_short: %s" % rec["unclean_reason"])


def self_test():
    with tempfile.TemporaryDirectory() as tmp:
        def p(name):
            return os.path.join(tmp, name)

        # --- analyze: a 20 ms 2 kHz click at 1.000 s and a 1 kHz tone from 1.750 s
        synth(p("run.wav"), 3.0, [(1.000, 0.020, 2000, -20.0), (1.750, 1.250, 1000, -20.0)])
        t0_ms = 1_700_000_000_000
        t_click_ns = (t0_ms + 5000) * 1_000_000
        write_json(p("click.json"), {"schema": "mic-click/1", "t_click_unix_ns": t_click_ns})
        timing = {
            "schema": "beo-stream-timing/1", "t0_unix_ms": t0_ms,
            "marks": [{"name": "first_rtp_packet", "offset_ms": 100.0},
                      {"name": "preroll_end", "offset_ms": 150.0},
                      {"name": "rest_playback_started", "offset_ms": 300.0}],
        }
        write_json(p("timing.json"), timing)
        code, _, err = _run_main(["analyze", "--wav", p("run.wav"), "--click-json", p("click.json"),
                                  "--out", p("result.json"), "--timing-json", p("timing.json")])
        check(code == 0, "analyze exit code %d: %s" % (code, err))
        with open(p("result.json"), encoding="utf-8") as fh:
            rec = json.load(fh)
        check(rec["schema"] == "mic-onset/1", "mic-onset/1 schema")
        check(abs(rec["click_pos_s"] - 1.000) < 0.010, "click onset %.4f s vs 1.000" % rec["click_pos_s"])
        check(abs(rec["tone_pos_s"] - 1.750) < 0.010, "tone onset %.4f s vs 1.750" % rec["tone_pos_s"])
        check(rec["bias_note"] == BIAS_NOTE, "bias note in the record")
        for field, expect in (("audible_from_start_ms", 5750.0), ("audible_after_first_rtp_ms", 5650.0),
                              ("audible_after_preroll_end_ms", 5600.0),
                              ("audible_after_rest_started_ms", 5450.0)):
            check(abs(rec[field] - expect) < 10.0, "%s %.1f vs %.1f" % (field, rec[field], expect))
        timing["marks"] = timing["marks"][:2]
        write_json(p("timing2.json"), timing)
        code, _, err = _run_main(["analyze", "--wav", p("run.wav"), "--click-json", p("click.json"),
                                  "--out", p("result2.json"), "--timing-json", p("timing2.json")])
        check(code == 0, "analyze with a missing mark: %s" % err)
        with open(p("result2.json"), encoding="utf-8") as fh:
            check(json.load(fh)["audible_after_rest_started_ms"] is None, "missing mark gives null")
        # a wrong timing schema and a recording without a tone
        write_json(p("bad.json"), {"schema": "other/1"})
        try:
            _run_main(["analyze", "--wav", p("run.wav"), "--click-json", p("click.json"),
                       "--out", p("x.json"), "--timing-json", p("bad.json")])
        except ToolError:
            pass
        else:
            raise SelfTestFailure("a timing record of another schema was accepted")
        synth(p("notone.wav"), 3.0, [(1.000, 0.020, 2000, -20.0)])
        try:
            _run_main(["analyze", "--wav", p("notone.wav"), "--click-json", p("click.json"),
                       "--out", p("x.json")])
        except NotFound:
            pass
        else:
            raise SelfTestFailure("a recording without a tone was accepted")

        # --- gate: tone 26 dB above the noise floor passes, 16 dB below it fails
        synth(p("gate_hi.wav"), 5.0, [(1.5, 3.5, 1000, -20.0)])
        synth(p("gate_lo.wav"), 5.0, [(1.5, 3.5, 1000, -62.0)])
        code, out, _ = _run_main(["gate", "--wav", p("gate_hi.wav")])
        check(code == 0 and json.loads(out)["pass"] is True, "gate passes a -20 dBFS tone: %s" % out)
        code, out, _ = _run_main(["gate", "--wav", p("gate_lo.wav")])
        check(code == 3 and json.loads(out)["pass"] is False, "gate fails a -62 dBFS tone: %s" % out)
        check(json.loads(out)["margin_db"] < 15.0, "weak tone margin below 15 dB")

        # --- click-repeat: five clicks, shifts +0 +12 -7 +20 +3 ms, record times 1 s apart
        shifts = [0, 12, -7, 20, 3]
        synth(p("trials.wav"), 7.0,
              [(k + 1 + s / 1000.0, 0.020, 2000, -20.0) for k, s in enumerate(shifts)])
        names = []
        for k in range(5):
            name = p("c%02d.json" % (k + 1))
            write_json(name, {"schema": "mic-click/1", "t_click_unix_ns": t_click_ns + k * 1_000_000_000})
            names.append(name)
        code, _, err = _run_main(["click-repeat", "--wav", p("trials.wav"), "--click-json", *names,
                                  "--out", p("repeat.json")])
        check(code == 0, "click-repeat exit code %d: %s" % (code, err))
        with open(p("repeat.json"), encoding="utf-8") as fh:
            rep = json.load(fh)
        check(rep["schema"] == "mic-click-repeat/1" and rep["n"] == 5, "mic-click-repeat/1 record")
        check(abs(rep["spread_ms"] - 27.0) < 2.0, "spread %.2f ms vs 27" % rep["spread_ms"])
        check(len(rep["residuals_ms"]) == 5 and rep["stdev_ms"] > 0, "residuals and stdev")
        check(rep["bias_note"] == BIAS_NOTE, "bias note in the repeat record")
        try:
            _run_main(["click-repeat", "--wav", p("trials.wav"), "--click-json", *names[:4],
                       "--out", p("x.json")])
        except NotFound as exc:
            check("5" in str(exc) and "4" in str(exc), "count mismatch names both counts: %s" % exc)
        else:
            raise SelfTestFailure("four click files for five clicks were accepted")
        try:
            _run_main(["click-repeat", "--wav", p("trials.wav"), "--click-json", *names[:2],
                       "--out", p("x.json")])
        except ToolError:
            pass
        else:
            raise SelfTestFailure("two click files were accepted")

        # --- input hygiene: stereo WAV reads channel 0, other widths are refused
        with wave.open(p("w8.wav"), "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(1)
            wf.setframerate(RATE)
            wf.writeframes(b"\x80" * 100)
        try:
            read_wav(p("w8.wav"))
        except ToolError:
            pass
        else:
            raise SelfTestFailure("8-bit WAV was accepted")
        with wave.open(p("st.wav"), "wb") as wf:
            wf.setnchannels(2)
            wf.setsampwidth(2)
            wf.setframerate(RATE)
            wf.writeframes(struct.pack("<hhhh", 1, -1, 2, -2))
        check(list(read_wav(p("st.wav"))[1]) == [1, 2], "stereo WAV reads channel 0")

        self_test_content(tmp)
        self_test_clean(tmp)
        self_test_v2(tmp)
    print("self-test ok")
    return 0


# ------------------------------------------------------------------------------ main


def build_parser():
    parser = argparse.ArgumentParser(description="Microphone onset finder with a click sync.")
    parser.add_argument("--self-test", action="store_true", help="run on synthetic recordings and exit")
    sub = parser.add_subparsers(dest="command")

    c = sub.add_parser("click", help="play a click and record its wall-clock start")
    c.add_argument("--out", required=True)
    c.add_argument("--freq", type=float, default=2000.0)
    c.add_argument("--ms", type=float, default=20.0)
    c.add_argument("--player", default="pw-play", choices=PLAYERS)

    a = sub.add_parser("analyze", help="find the click and the tone in a recording")
    a.add_argument("--wav", required=True)
    a.add_argument("--click-json", required=True)
    a.add_argument("--out", required=True)
    a.add_argument("--tone-freq", type=float, default=1000.0)
    a.add_argument("--click-freq", type=float, default=2000.0)
    a.add_argument("--window-ms", type=float, default=5.0)
    a.add_argument("--threshold-db", type=float, default=20.0)
    a.add_argument("--floor-s", type=float, default=0.5)
    a.add_argument("--min-gap-ms", type=float, default=200.0)
    a.add_argument("--timing-json")

    o = sub.add_parser("content", help="find the start of our audio (marker tone), apart from the burst")
    o.add_argument("--wav", required=True)
    o.add_argument("--click-json", required=True)
    o.add_argument("--out", required=True)
    o.add_argument("--content-freq", type=float, default=CONTENT_FREQ)
    o.add_argument("--burst-freqs", default=",".join("%g" % f for f in BURST_FREQS),
                   help="comma list of the bands the speaker's own burst is known to use")
    o.add_argument("--click-freq", type=float, default=CONTENT_CLICK_FREQ)
    o.add_argument("--window-ms", type=float, default=CONTENT_WINDOW_MS)
    o.add_argument("--threshold-db", type=float, default=CONTENT_THRESHOLD_DB)
    o.add_argument("--floor-s", type=float, default=FLOOR_S)
    o.add_argument("--min-gap-ms", type=float, default=MIN_GAP_MS)
    o.add_argument("--marker-gap-db", type=float, default=MARKER_GAP_DB,
                   help="each gap of the marker must be this far below the pulses around it")
    o.add_argument("--n-s", type=float, default=N_S, help="clean rule: the start must hold this long")
    o.add_argument("--ref-s", type=float, default=REF_S, help="clean rule: length of the reference span")
    o.add_argument("--check-from-s", type=float, default=CHECK_FROM_S,
                   help="clean rule: the check starts this long after the content onset")
    o.add_argument("--drop-db", type=float, default=DROP_DB,
                   help="clean rule: a window strictly further below the reference is a dropout")
    o.add_argument("--median-s", type=float, default=MEDIAN_S, help="clean rule: moving-median span")
    o.add_argument("--median-drop-db", type=float, default=MEDIAN_DROP_DB,
                   help="clean rule: the moving median strictly further below the reference is a step")
    o.add_argument("--timing-json")
    o.add_argument("--band-window-rtp-gap-json",
                   help="rtp-gap/1 record: count content_band_max_db only from the first RTP packet "
                        "(first_rtp_packet mark of --timing-json) to its last_ts plus --band-window-tail-ms")
    o.add_argument("--late-marker-ms", type=float,
                   help="the content has the late marker of the session example's --tone-marker-at-ms "
                        "at this content offset (steady tone, gap, pulse, gap, pulse, gap, tone); "
                        "the rising edge of pulse 1 is the instant the clean rule counts from, and "
                        "D, C and H are reported")
    o.add_argument("--clean-rule", choices=("registered", "v2"), default="registered",
                   help="registered (default): the frozen rule counted from the marker; v2 ("
                        "post-data): a drop in the first --v2-tolerance-s after the steady-tone onset "
                        "is allowed, then --v2-check-s are checked; needs --timing-json")
    o.add_argument("--v2-tolerance-s", type=float, help="clean rule v2: tolerance window, default %g" % V2_TOLERANCE_S)
    o.add_argument("--v2-check-s", type=float, help="clean rule v2: length of the check span, default %g" % V2_CHECK_S)
    o.add_argument("--v2-rtp-gap-json",
                   help="clean rule v2: rtp-gap/1 record of the run; the check span ends %g s before its "
                        "last packet" % V2_END_GUARD_S)
    o.add_argument("--v2-allow-partial", action="store_true",
                   help="clean rule v2: use the covered part of the check span (at least %g s) instead of "
                        "calling a short recording too_short (re-analysis of old recordings)" % V2_MIN_PARTIAL_S)
    o.add_argument("--band-window-tail-ms", type=float,
                   help="tail after the last RTP packet that the narrowed window still counts")

    r = sub.add_parser("click-repeat", help="measure the precision of the click sync")
    r.add_argument("--wav", required=True)
    r.add_argument("--click-json", required=True, nargs="+")
    r.add_argument("--out", required=True)
    r.add_argument("--click-freq", type=float, default=2000.0)
    r.add_argument("--window-ms", type=float, default=5.0)
    r.add_argument("--threshold-db", type=float, default=20.0)
    r.add_argument("--floor-s", type=float, default=0.5)
    r.add_argument("--min-gap-ms", type=float, default=300.0)

    g = sub.add_parser("gate", help="check that a tone is audible to the microphone")
    g.add_argument("--wav", required=True)
    g.add_argument("--freq", type=float, default=1000.0)
    g.add_argument("--margin-db", type=float, default=15.0)
    g.add_argument("--window-ms", type=float, default=50.0)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        try:
            return self_test()
        except (SelfTestFailure, ToolError, NotFound) as exc:
            print("self-test FAILED: %s" % exc)
            return 1
    if args.command is None:
        parser.error("a subcommand or --self-test is required")
    for name in ("window_ms", "floor_s"):
        if hasattr(args, name) and getattr(args, name) <= 0:
            parser.error("--%s must be positive" % name.replace("_", "-"))
    handlers = {"click": cmd_click, "analyze": cmd_analyze, "content": cmd_content,
                "click-repeat": cmd_click_repeat, "gate": cmd_gate}
    return handlers[args.command](args)


def _entry():
    try:
        code = main()
    except ToolError as exc:
        print("error: %s" % exc, file=sys.stderr)
        code = 2
    except NotFound as exc:
        print("not found: %s" % exc, file=sys.stderr)
        code = 1
    sys.exit(code)


if __name__ == "__main__":
    _entry()
