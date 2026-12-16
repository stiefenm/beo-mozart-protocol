#!/usr/bin/env python3
"""Aggregate per-run timing records into min, median and max per step (Markdown tables).

Reads the JSON records that the measurement runs write and prints one set of tables per
label, so a series of cold-start runs becomes the min/median/max table of a baseline.

Usage:
    python3 -I tools/timing_summary.py --label "<speaker> <state>" FILE [FILE ...]
    python3 -I tools/timing_summary.py --self-test

Accepted records (anything else is refused, exit status 2, naming the file):
  beo-stream-timing/1  written by `beo-stream --timing-json`. Every record is counted;
                       only those whose "outcome" is "completed" are aggregated, and the
                       other outcomes are listed with their counts. Two tables follow the
                       heading: the intervals ("intervals[].duration_ms", a step with a
                       fixed wait is marked with its "fixed_ms") and the milestones
                       ("marks[].offset_ms", measured from the start of the run). When the
                       timing records of one label carry more than one "wait_variant", a
                       note under the heading names the variants and their counts: a table
                       that mixes variants is not one condition.
  mic-onset/1          written by `mic_onset.py analyze`. One table over the four
                       audible_* fields (milliseconds in the file, seconds here); a null
                       value is not counted in n.
  mic-content/1        written by `mic_onset.py content`. One table over the content_* fields
                       and burst_from_start_ms (milliseconds in the file, seconds here); a
                       null value is not counted in n. A line `clean: <k> of <n>` counts the
                       records whose "clean" is true; a null or false record counts only in n.

Output columns: `| step | n | min s | median s | max s |`. Values are seconds with two
decimals; n is the number of records that have the value. Steps appear in the order of
first appearance. The median of an even count is the mean of the two middle values.

Standard library only; it runs under `python3 -I`. Files over 1 MiB are refused.
"""
import argparse
import contextlib
import io
import json
import os
import statistics
import sys
import tempfile

TIMING = "beo-stream-timing/1"
MIC = "mic-onset/1"
CONTENT = "mic-content/1"
MAX_BYTES = 1024 * 1024
MIC_FIELDS = (
    "audible_from_start_ms",
    "audible_after_first_rtp_ms",
    "audible_after_preroll_end_ms",
    "audible_after_rest_started_ms",
)
CONTENT_FIELDS = (
    "content_from_start_ms",
    "content_after_first_rtp_ms",
    "content_after_preroll_end_ms",
    "content_after_start_called_ms",
    "burst_from_start_ms",
)


class SummaryError(Exception):
    """A file that cannot be summarised (exit 2)."""


def num(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def load_record(path):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            raise SummaryError("%s: larger than 1 MiB" % path)
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise SummaryError("%s: cannot read as JSON (%s)" % (path, exc))
    if not isinstance(doc, dict) or doc.get("schema") not in (TIMING, MIC, CONTENT):
        raise SummaryError("%s: unknown schema %r (expected %s, %s or %s)"
                           % (path, doc.get("schema") if isinstance(doc, dict) else None,
                              TIMING, MIC, CONTENT))
    return doc


def _rows(series):
    """series: ordered {name: [seconds]} plus {name: fixed_ms}; returns table lines."""
    lines = ["| step | n | min s | median s | max s |", "|---|---|---|---|---|"]
    for name, (values, fixed) in series.items():
        label = name if fixed is None else "%s (fixed %.2f s)" % (name, fixed / 1000.0)
        if values:
            lines.append("| %s | %d | %.2f | %.2f | %.2f |"
                         % (label, len(values), min(values), statistics.median(values), max(values)))
        else:
            lines.append("| %s | 0 | - | - | - |" % label)
    return lines


def _collect(items, name_key, value_key, fixed_key=None):
    series = {}
    for rows in items:
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get(name_key), str):
                continue
            values, fixed = series.setdefault(row[name_key], ([], None))
            seconds = num(row.get(value_key))
            if seconds is not None:
                values.append(seconds / 1000.0)
            if fixed_key and fixed is None and num(row.get(fixed_key)) is not None:
                series[row[name_key]] = (values, num(row.get(fixed_key)))
    return series


def summarize(label, records):
    out = []
    timing = [r for r in records if r["schema"] == TIMING]
    mic = [r for r in records if r["schema"] == MIC]
    content = [r for r in records if r["schema"] == CONTENT]
    if timing:
        done = [r for r in timing if r.get("outcome") == "completed"]
        out.append("### %s: %d completed of %d" % (label, len(done), len(timing)))
        variants = {}
        for r in timing:
            if isinstance(r.get("wait_variant"), str):
                variants[r["wait_variant"]] = variants.get(r["wait_variant"], 0) + 1
        if len(variants) > 1:
            out.append("")
            out.append("Note: the timing records of this label carry %d wait variants (%s); "
                       "split them by variant before comparing."
                       % (len(variants), ", ".join("%s %d" % kv for kv in sorted(variants.items()))))
        excluded = {}
        for r in timing:
            if r.get("outcome") != "completed":
                key = str(r.get("outcome"))
                excluded[key] = excluded.get(key, 0) + 1
        if excluded:
            out.append("")
            out.append("Excluded runs: " + ", ".join("%s %d" % kv for kv in sorted(excluded.items())))
        out.append("")
        out.append("Intervals:")
        out.append("")
        out.extend(_rows(_collect([r.get("intervals") or [] for r in done],
                                  "name", "duration_ms", "fixed_ms")))
        out.append("")
        out.append("Milestones (from the start of the run):")
        out.append("")
        out.extend(_rows(_collect([r.get("marks") or [] for r in done], "name", "offset_ms")))
    if mic:
        if out:
            out.append("")
        out.append("### %s: audible offsets, %d microphone records" % (label, len(mic)))
        out.append("")
        series = {}
        for field in MIC_FIELDS:
            series[field] = ([num(r.get(field)) / 1000.0 for r in mic if num(r.get(field)) is not None], None)
        out.extend(_rows(series))
    if content:
        if out:
            out.append("")
        out.append("### %s: content offsets, %d microphone records" % (label, len(content)))
        out.append("")
        series = {}
        for field in CONTENT_FIELDS:
            series[field] = ([num(r.get(field)) / 1000.0 for r in content if num(r.get(field)) is not None], None)
        out.extend(_rows(series))
        out.append("")
        out.append("clean: %d of %d" % (sum(1 for r in content if r.get("clean") is True), len(content)))
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------------- self-test


class SelfTestFailure(Exception):
    pass


def check(cond, message):
    if not cond:
        raise SelfTestFailure(message)


def _table(text, heading):
    """Return {step: [cells...]} of the table after the line that starts with heading."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(heading))
    rows = {}
    for line in lines[start + 1:]:
        if line.startswith("|---") or not line.strip() or line.startswith("| step"):
            continue
        if not line.startswith("|"):
            if rows:
                break
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        rows[cells[0]] = cells[1:]
    return rows


def self_test():
    def record(outcome, bmca, wait, first_rtp):
        return {
            "schema": TIMING, "outcome": outcome,
            "intervals": [
                {"name": "bmca_sleep", "from": "a", "to": "b", "duration_ms": bmca, "fixed_ms": 2000},
                {"name": "request_to_first_rtp", "from": "b", "to": "c", "duration_ms": wait, "fixed_ms": None},
            ],
            "marks": [{"name": "first_rtp_packet", "offset_ms": first_rtp, "unix_ms": 1}],
        }

    records = [
        record("completed", 2000.0, 3000.0, 8000.0),
        record("completed", 2040.0, 3500.0, 8500.0),
        record("completed", 2100.0, 2500.0, 7500.0),
        record("completed", 2200.0, 4000.0, 9000.0),
        record("error", 99999.0, 100.0, 1.0),  # must be excluded from the figures
    ]
    mic = [
        {"schema": MIC, "audible_from_start_ms": 5000.0, "audible_after_first_rtp_ms": 800.0,
         "audible_after_preroll_end_ms": 600.0, "audible_after_rest_started_ms": 300.0},
        {"schema": MIC, "audible_from_start_ms": 5200.0, "audible_after_first_rtp_ms": 900.0,
         "audible_after_preroll_end_ms": 700.0, "audible_after_rest_started_ms": None},
        {"schema": MIC, "audible_from_start_ms": 5400.0, "audible_after_first_rtp_ms": 1000.0,
         "audible_after_preroll_end_ms": 800.0, "audible_after_rest_started_ms": 500.0},
    ]
    crecs = [
        {"schema": CONTENT, "content_from_start_ms": 9000.0, "content_after_first_rtp_ms": 1500.0,
         "content_after_preroll_end_ms": 1200.0, "content_after_start_called_ms": None,
         "burst_from_start_ms": 8000.0, "clean": True},
        {"schema": CONTENT, "content_from_start_ms": 9400.0, "content_after_first_rtp_ms": 1700.0,
         "content_after_preroll_end_ms": 1400.0, "content_after_start_called_ms": None,
         "burst_from_start_ms": None, "clean": False},
        {"schema": CONTENT, "content_from_start_ms": None, "content_after_first_rtp_ms": None,
         "content_after_preroll_end_ms": None, "content_after_start_called_ms": None,
         "burst_from_start_ms": 8200.0, "clean": None},
    ]
    text = summarize("Test speaker idle", records + mic + crecs)
    check("### Test speaker idle: 4 completed of 5" in text, "heading with counts")
    check("Excluded runs: error 1" in text, "excluded outcome listed")
    intervals = _table(text, "Intervals:")
    check(intervals["bmca_sleep (fixed 2.00 s)"] == ["4", "2.00", "2.07", "2.20"],
          "bmca_sleep row: %r" % (intervals.get("bmca_sleep (fixed 2.00 s)"),))
    check(intervals["request_to_first_rtp"] == ["4", "2.50", "3.25", "4.00"],
          "request_to_first_rtp row: %r" % (intervals.get("request_to_first_rtp"),))
    marks = _table(text, "Milestones")
    check(marks["first_rtp_packet"] == ["4", "7.50", "8.25", "9.00"], "milestone row: %r" % marks)
    audible = _table(text, "### Test speaker idle: audible")
    check(audible["audible_from_start_ms"] == ["3", "5.00", "5.20", "5.40"],
          "mic row: %r" % (audible.get("audible_from_start_ms"),))
    check(audible["audible_after_rest_started_ms"][0] == "2", "a null value is not counted in n")
    rows = _table(text, "### Test speaker idle: content")
    check(rows["content_after_first_rtp_ms"] == ["2", "1.50", "1.60", "1.70"],
          "content row: %r" % (rows.get("content_after_first_rtp_ms"),))
    check(rows["burst_from_start_ms"] == ["2", "8.00", "8.10", "8.20"],
          "burst row: %r" % (rows.get("burst_from_start_ms"),))
    check(rows["content_after_start_called_ms"][0] == "0", "an all-null field has n 0")
    check("clean: 1 of 3" in text, "clean count")
    check("wait variants" not in text, "no variant note without wait_variant fields")
    mixed = [dict(records[0], wait_variant="outbound=cap"), dict(records[1], wait_variant="outbound=cap"),
             dict(records[2], wait_variant="outbound=handshake")]
    note = [line for line in summarize("Mixed", mixed).splitlines() if line.startswith("Note:")]
    check(len(note) == 1 and "outbound=cap 2" in note[0] and "outbound=handshake 1" in note[0],
          "wait-variant mix note: %r" % (note,))
    same = [dict(r, wait_variant="outbound=cap") for r in records[:3]]
    check("Note:" not in summarize("Same", same), "no note for a single variant")

    with tempfile.TemporaryDirectory() as tmp:
        good = os.path.join(tmp, "good.json")
        with open(good, "w", encoding="utf-8") as fh:
            json.dump(records[0], fh)
        check(load_record(good)["schema"] == TIMING, "a timing record loads")
        for name, content in (("unknown.json", '{"schema": "other/1"}'),
                              ("noschema.json", "{}"),
                              ("list.json", "[1, 2]"),
                              ("broken.json", "{not json")):
            path = os.path.join(tmp, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(content)
            try:
                load_record(path)
            except SummaryError as exc:
                check(name in str(exc), "the error names the file %s" % name)
            else:
                raise SelfTestFailure("%s was accepted" % name)
        big = os.path.join(tmp, "big.json")
        with open(big, "w", encoding="utf-8") as fh:
            fh.write('{"schema": "%s", "pad": "%s"}' % (TIMING, "x" * MAX_BYTES))
        try:
            load_record(big)
        except SummaryError:
            pass
        else:
            raise SelfTestFailure("a file over 1 MiB was accepted")
        with contextlib.redirect_stderr(io.StringIO()):
            code = main(["--label", "x", os.path.join(tmp, "unknown.json")])
        check(code == 2, "exit status 2 on an unknown schema")
        newer = os.path.join(tmp, "content2.json")
        with open(newer, "w", encoding="utf-8") as fh:
            json.dump({"schema": "mic-content/2"}, fh)
        with contextlib.redirect_stderr(io.StringIO()):
            code = main(["--label", "x", newer])
        check(code == 2, "exit status 2 on mic-content/2")
        good_content = os.path.join(tmp, "content1.json")
        with open(good_content, "w", encoding="utf-8") as fh:
            json.dump(crecs[0], fh)
        check(load_record(good_content)["schema"] == CONTENT, "a mic-content/1 record loads")
    print("self-test ok")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Aggregate timing records into min/median/max tables.")
    parser.add_argument("--label", help='heading label, for example "<speaker> <state>"')
    parser.add_argument("--self-test", action="store_true", help="run on synthetic records and exit")
    parser.add_argument("files", nargs="*",
                        help="beo-stream-timing/1, mic-onset/1 and mic-content/1 records")
    args = parser.parse_args(argv)
    if args.self_test:
        try:
            return self_test()
        except (SelfTestFailure, SummaryError, KeyError, StopIteration) as exc:
            print("self-test FAILED: %r" % (exc,))
            return 1
    if not args.label or not args.files:
        parser.error("--label and at least one FILE are required")
    try:
        records = [load_record(path) for path in args.files]
    except SummaryError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    sys.stdout.write(summarize(args.label, records))
    return 0


if __name__ == "__main__":
    sys.exit(main())
