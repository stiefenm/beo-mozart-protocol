#!/usr/bin/env python3
"""Time how a speaker reports a REST pause and resume (REST poll and WebSocket channel).

While a Beolink session is already streaming to the speaker (for example `beo-stream`
running in another terminal), this driver

  * opens the speaker's WebSocket notification channel (ws://<ip>:9339/) and logs every
    text frame with the host wall-clock time,
  * polls GET /api/v1/playback/state every --poll-ms and logs every change of
    state.value with the host wall-clock time,
  * waits until the playback state is "started", observes --before seconds of steady
    playback, sends POST /api/v1/playback/command/pause, waits --hold seconds, sends
    POST /api/v1/playback/command/play, and observes --after seconds more,
  * writes one JSON record (schema "pause-probe/1") with the command times, the HTTP
    status of each command and the latency from each command to the first "paused" and
    the first "started" seen on each channel.

Two passive modes send no write request at all:

  * --observe: for a pause and resume that the owner triggers (device button or B&O app).
    It waits for "started", observes --before seconds, prints to stderr that it waits for
    a pause on the speaker, takes the trigger time from the first WebSocket "paused" frame
    (the first polled "paused" when the WebSocket saw none), then waits up to
    --wait-trigger seconds for the first "started" after it (the resume trigger, same
    rule) and observes --after seconds. The record carries the observed trigger times in
    pause.t_cmd_unix_ns and play.t_cmd_unix_ns, so a script written for the driven mode reads
    it unchanged. A button or app pause has no command time: the latency from the
    trigger to the speaker's own notification stays unmeasured, and trigger_source says
    where the time came from.
  * --log-only <seconds>: waits for no state; for that many seconds it logs every
    WebSocket frame (--ws-log) and every REST change and writes a record with mode "log".

--poll-power (any mode) also polls GET /api/v1/state/power at the --poll-ms cadence.

Usage:
    python3 -I tools/pause_probe.py --ip <speaker-ip> --out run.pause.json \\
        [--ws-log run.ws.jsonl] [--before 10] [--hold 10] [--after 10] \\
        [--wait-started 60] [--poll-ms 100] [--http-port 80] [--ws-port 9339] \\
        [--poll-power]
    python3 -I tools/pause_probe.py --ip <speaker-ip> --out run.pause.json --observe \\
        [--wait-trigger 300] [--before 10] [--after 10] [--wait-started 60] [--ws-log ...]
    python3 -I tools/pause_probe.py --ip <speaker-ip> --out run.log.json --log-only 120 \\
        --poll-power [--ws-log run.ws.jsonl]
    python3 -I tools/pause_probe.py --self-test

Safety:
  * The only write requests this tool sends are POST /api/v1/playback/command/pause and
    POST /api/v1/playback/command/play, to the address given with --ip, and only after
    the playback state "started" was observed. The play command is sent only when the
    pause was accepted (HTTP 2xx) or the speaker was seen paused, so a failed pause is
    not followed by a blind resume.
  * Observe and log-only modes send only GET requests and the WebSocket upgrade.
  * Everything the speaker sends is untrusted input: a WebSocket frame that announces
    more than 1 MiB is rejected without reading its payload, REST bodies are read up to
    64 KiB (command responses 4 KiB), and every socket has a 1 s timeout on reads.
  * Standard library only; it runs under `python3 -I`. No shell, no eval, no subprocess:
    speaker text is stored as data and never interpreted.

Record "pause-probe/1" (times are host wall-clock nanoseconds since the Unix epoch,
latencies are milliseconds after the command was sent, null when never seen, and always
null in observe and log mode, where no command was sent):
    schema, mode ("command", "observe" or "log"), ip, t_start_unix_ns, wait_started_ok,
    t_started_unix_ns, before_s, hold_s, after_s,
    trigger_source ("ws", "poll" or null; observe mode: where the pause trigger time came
    from), resume_trigger_source (the same for the resume),
    pause / play: {t_cmd_unix_ns, t_resp_unix_ns, status, body, error}; in observe mode
    t_cmd_unix_ns is the observed trigger time and the other fields are null; log mode
    has log_s and pause / play null,
    first_ws_paused_after_pause_ms, first_poll_paused_after_pause_ms,
    first_ws_started_after_play_ms, first_poll_started_after_play_ms,
    ws_event_counts (count per eventType), ws_states ([t_unix_ns, value] per playback
    state event), poll_changes ([t_unix_ns, value] per change of the polled state),
    rest_changes ([{t_unix_ns, field, value}] per change of state.value or source.id of the
    playback state, and of power.value with --poll-power; the first reading counts as a
    change), poll_errors (count), errors (list of strings, capped).

A poll latency is bounded by the poll interval; the polled time is the time the
response arrived. The WebSocket time is the time the frame was completely received.

Exit status: 0 run completed, 2 bad arguments, 3 "started" never observed (no command
sent), 4 a command was not accepted, 5 observe mode saw no pause within --wait-trigger,
6 observe mode saw no resume within --wait-trigger, 1 self-test failure.
"""
import argparse
import base64
import hashlib
import http.client
import http.server
import contextlib
import io
import ipaddress
import json
import os
import queue
import socket
import struct
import sys
import tempfile
import threading
import time

SCHEMA = "pause-probe/1"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_FRAME = 1 << 20  # 1 MiB cap on one announced WebSocket payload
MAX_POLL_BODY = 64 * 1024
MAX_CMD_BODY = 4096
MAX_ERRORS = 100
COMMANDS = ("pause", "play")
# Observe mode: a polled "paused" or "started" without a WebSocket frame for it counts as
# the trigger only after this long, so a WebSocket frame that is a few ms behind the poll
# still wins.
POLL_FALLBACK_GRACE_S = 1.0


class WsError(Exception):
    """Protocol violation or failed handshake on the WebSocket channel."""


class FrameTooLarge(WsError):
    """A frame (or an assembled message) exceeds the payload cap."""


def parse_frame(buf, max_payload=MAX_FRAME):
    """Parse one complete frame from the start of buf.

    Returns (opcode, fin, payload, consumed) or None while the frame is incomplete.
    The announced length is checked as soon as the header is complete, so an oversize
    payload is never waited for or buffered.
    """
    if len(buf) < 2:
        return None
    b0, b1 = buf[0], buf[1]
    if b0 & 0x70:
        raise WsError("reserved bits set without a negotiated extension")
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    if opcode in (3, 4, 5, 6, 7) or opcode > 10:
        raise WsError("reserved opcode %d" % opcode)
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    pos = 2
    if length == 126:
        if len(buf) < 4:
            return None
        length = struct.unpack(">H", bytes(buf[2:4]))[0]
        pos = 4
    elif length == 127:
        if len(buf) < 10:
            return None
        length = struct.unpack(">Q", bytes(buf[2:10]))[0]
        pos = 10
    if length > max_payload:
        raise FrameTooLarge("frame announces %d bytes, cap is %d" % (length, max_payload))
    if opcode >= 8 and (length > 125 or not fin):
        raise WsError("invalid control frame")
    key = b""
    if masked:
        if len(buf) < pos + 4:
            return None
        key = bytes(buf[pos:pos + 4])
        pos += 4
    if len(buf) < pos + length:
        return None
    payload = bytes(buf[pos:pos + length])
    if masked:
        payload = bytes(b ^ key[i & 3] for i, b in enumerate(payload))
    return opcode, fin, payload, pos + length


def build_frame(opcode, payload=b"", fin=True, mask=None):
    """Build one frame (server style when mask is None, client style with a 4-byte key)."""
    n = len(payload)
    b0 = (0x80 if fin else 0) | opcode
    mbit = 0x80 if mask is not None else 0
    if n < 126:
        head = bytes([b0, mbit | n])
    elif n < 65536:
        head = bytes([b0, mbit | 126]) + struct.pack(">H", n)
    else:
        head = bytes([b0, mbit | 127]) + struct.pack(">Q", n)
    if mask is None:
        return head + payload
    return head + mask + bytes(b ^ mask[i & 3] for i, b in enumerate(payload))


class WsConn:
    """Minimal RFC 6455 client over an already upgraded socket.

    Bytes that arrive before a frame is complete stay buffered, so a read timeout
    (socket.timeout) never loses data and the caller can simply retry.
    """

    def __init__(self, sock, pre=b"", max_payload=MAX_FRAME):
        self.sock = sock
        self.buf = bytearray(pre)
        self.max_payload = max_payload
        self._msg_op = None
        self._msg = bytearray()

    def _read_frame(self):
        while True:
            parsed = parse_frame(self.buf, self.max_payload)
            if parsed is not None:
                opcode, fin, payload, used = parsed
                del self.buf[:used]
                return opcode, fin, payload
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("connection closed")
            self.buf += chunk

    def send_frame(self, opcode, payload=b""):
        if len(payload) > 125:
            raise WsError("control payload too long")
        self.sock.sendall(build_frame(opcode, payload, True, os.urandom(4)))

    def recv_message(self):
        """Return (opcode, payload): 1 text, 2 binary, 8 close. Ping is answered here."""
        while True:
            opcode, fin, payload = self._read_frame()
            if opcode == 9:
                self.send_frame(10, payload)
                continue
            if opcode == 10:
                continue
            if opcode == 8:
                return 8, payload
            if opcode in (1, 2):
                if self._msg_op is not None:
                    raise WsError("data frame inside a fragmented message")
                self._msg_op = opcode
                self._msg = bytearray()
            elif self._msg_op is None:
                raise WsError("continuation frame without a start frame")
            if len(self._msg) + len(payload) > self.max_payload:
                raise FrameTooLarge("assembled message exceeds %d bytes" % self.max_payload)
            self._msg += payload
            if fin:
                op, data = self._msg_op, bytes(self._msg)
                self._msg_op = None
                self._msg = bytearray()
                return op, data

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def ws_connect(ip, port, timeout=3.0, max_payload=MAX_FRAME):
    sock = socket.create_connection((ip, port), timeout=timeout)
    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        host = "[%s]" % ip if ":" in ip else ip
        request = (
            "GET / HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\n"
            "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n" % (host, port, key)
        )
        sock.sendall(request.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            if len(buf) > 16384:
                raise WsError("handshake response too long")
            chunk = sock.recv(4096)
            if not chunk:
                raise WsError("connection closed during the handshake")
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        status = lines[0].split(" ", 2)
        if len(status) < 2 or status[1] != "101":
            raise WsError("handshake status %r" % lines[0][:80])
        headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
        expected = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        if headers.get("sec-websocket-accept") != expected:
            raise WsError("Sec-WebSocket-Accept does not match the key")
        sock.settimeout(1.0)
        return WsConn(sock, rest, max_payload)
    except BaseException:
        sock.close()
        raise


class Recorder:
    """Thread-safe store for what the two observer threads see."""

    def __init__(self):
        self.lock = threading.Lock()
        self.ws_states = []  # (t_unix_ns, value) per playback state event
        self.poll_changes = []  # (t_unix_ns, value) per change
        self.poll_last = None
        self.rest_changes = []  # (t_unix_ns, field, value) per change of a REST field
        self.rest_last = {}
        self.poll_errors = 0
        self.counts = {}
        self.errors = []

    def error(self, message):
        with self.lock:
            if len(self.errors) < MAX_ERRORS:
                self.errors.append(message)

    def count_event(self, event_type):
        with self.lock:
            self.counts[event_type] = self.counts.get(event_type, 0) + 1

    def ws_state(self, t_ns, value):
        with self.lock:
            self.ws_states.append((t_ns, value))

    def poll_value(self, t_ns, value):
        with self.lock:
            if value != self.poll_last:
                self.poll_changes.append((t_ns, value))
                self.poll_last = value

    def rest_value(self, t_ns, field, value):
        with self.lock:
            if field not in self.rest_last or self.rest_last[field] != value:
                self.rest_changes.append((t_ns, field, value))
                self.rest_last[field] = value

    def rest_snapshot(self):
        with self.lock:
            return [{"t_unix_ns": t, "field": f, "value": v} for t, f, v in self.rest_changes]

    def first_after(self, value, after_ns):
        """Earliest (ws_ns, poll_ns) of a state `value` seen strictly after `after_ns`."""
        with self.lock:
            ws = [t for t, v in self.ws_states if v == value and t > after_ns]
            poll = [t for t, v in self.poll_changes if v == value and t > after_ns]
        return (min(ws) if ws else None, min(poll) if poll else None)

    def poll_error(self, message):
        with self.lock:
            self.poll_errors += 1
            if len(self.errors) < MAX_ERRORS:
                self.errors.append("poll: " + message)

    def is_started(self):
        with self.lock:
            ws_now = self.ws_states[-1][1] if self.ws_states else None
            return ws_now == "started" or self.poll_last == "started"

    def first_started_ns(self):
        with self.lock:
            times = [t for t, v in self.ws_states + self.poll_changes if v == "started"]
            return min(times) if times else None

    def snapshot(self):
        with self.lock:
            return (
                list(self.ws_states),
                list(self.poll_changes),
                dict(self.counts),
                self.poll_errors,
                list(self.errors),
            )


def _event_fields(text):
    """Return (eventType, value) from a notification text, None for what is absent."""
    try:
        doc = json.loads(text)
    except ValueError:
        return None, None
    if not isinstance(doc, dict):
        return None, None
    event_type = doc.get("eventType")
    if not isinstance(event_type, str):
        event_type = None
    data = doc.get("eventData")
    value = data.get("value") if isinstance(data, dict) else None
    if not isinstance(value, str):
        value = None
    return event_type, value


def ws_thread(ip, port, rec, stop, ready, log_path):
    log = None
    conn = None
    try:
        if log_path:
            log = open(log_path, "w", encoding="utf-8")
        try:
            conn = ws_connect(ip, port)
        except (OSError, WsError, EOFError) as exc:
            rec.error("ws connect: %s" % exc)
            return
        finally:
            ready.set()
        while not stop.is_set():
            try:
                opcode, payload = conn.recv_message()
            except socket.timeout:
                continue
            t_ns = time.time_ns()
            if opcode == 8:
                rec.error("ws: server sent a close frame")
                try:
                    conn.send_frame(8, payload[:2])
                except (OSError, WsError):
                    pass
                break
            if opcode == 2:
                if log:
                    log.write(json.dumps({"t_unix_ns": t_ns, "binary_len": len(payload)}) + "\n")
                    log.flush()
                continue
            text = payload.decode("utf-8", errors="replace")
            event_type, value = _event_fields(text)
            rec.count_event(event_type or "(not an event)")
            if event_type and "PlaybackState" in event_type and value is not None:
                rec.ws_state(t_ns, value)
            if log:
                entry = {"t_unix_ns": t_ns, "text": text}
                if event_type is not None:
                    entry["eventType"] = event_type
                if value is not None:
                    entry["value"] = value
                log.write(json.dumps(entry) + "\n")
                log.flush()
    except FrameTooLarge as exc:
        rec.error("ws: %s; connection closed without reading the payload" % exc)
    except (WsError, EOFError, OSError) as exc:
        if not stop.is_set():
            rec.error("ws: %s" % exc)
    finally:
        ready.set()
        if conn is not None:
            conn.close()
        if log is not None:
            log.close()


class RestClient:
    """GET-only JSON client that reuses one connection and drops it on any error."""

    def __init__(self, ip, port):
        self.ip = ip
        self.port = port
        self.conn = None

    def get_json(self, path):
        try:
            if self.conn is None:
                self.conn = http.client.HTTPConnection(self.ip, self.port, timeout=1.0)
            self.conn.request("GET", path)
            resp = self.conn.getresponse()
            body = resp.read(MAX_POLL_BODY)
            if len(body) >= MAX_POLL_BODY:
                self.close()
            if resp.status != 200:
                raise ValueError("HTTP %d" % resp.status)
            return json.loads(body)
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.conn is not None:
            self.conn.close()
        self.conn = None


def poll_thread(ip, port, rec, stop, interval_s, poll_power=False):
    playback = RestClient(ip, port)
    power = RestClient(ip, port) if poll_power else None
    next_t = time.monotonic()
    while not stop.is_set():
        try:
            doc = playback.get_json("/api/v1/playback/state")
            value = doc["state"]["value"]
            if not isinstance(value, str):
                raise ValueError("state.value is not a string")
            t_ns = time.time_ns()
            rec.poll_value(t_ns, value)
            rec.rest_value(t_ns, "state.value", value)
            source = doc.get("source")
            source_id = source.get("id") if isinstance(source, dict) else None
            if isinstance(source_id, str):
                rec.rest_value(t_ns, "source.id", source_id)
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError,
                AttributeError) as exc:
            rec.poll_error(str(exc)[:120])
        if power is not None:
            try:
                value = power.get_json("/api/v1/state/power")["value"]
                if not isinstance(value, str):
                    raise ValueError("power value is not a string")
                rec.rest_value(time.time_ns(), "power.value", value)
            except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError) as exc:
                rec.poll_error("power: " + str(exc)[:120])
        next_t += interval_s
        delay = next_t - time.monotonic()
        if delay > 0:
            stop.wait(delay)
        else:
            next_t = time.monotonic()
    playback.close()
    if power is not None:
        power.close()


def send_command(ip, port, name):
    if name not in COMMANDS:
        raise ValueError("command not allowed: %r" % name)
    t_cmd = time.time_ns()
    status = None
    body = ""
    error = None
    try:
        conn = http.client.HTTPConnection(ip, port, timeout=5.0)
        try:
            conn.request("POST", "/api/v1/playback/command/" + name, body=b"",
                         headers={"Content-Length": "0"})
            resp = conn.getresponse()
            status = resp.status
            body = resp.read(MAX_CMD_BODY).decode("utf-8", errors="replace")
        finally:
            conn.close()
    except (OSError, http.client.HTTPException) as exc:
        error = str(exc)[:120]
    return {
        "t_cmd_unix_ns": t_cmd,
        "t_resp_unix_ns": time.time_ns(),
        "status": status,
        "body": body,
        "error": error,
    }


def _first_after_ms(events, value, t_cmd):
    times = [t for t, v in events if v == value and t >= t_cmd]
    return round((min(times) - t_cmd) / 1e6, 3) if times else None


def _accepted(cmd):
    return cmd["status"] is not None and 200 <= cmd["status"] < 300


def _start_observers(ip, http_port, ws_port, poll_ms, ws_log, poll_power):
    """Start the WebSocket and poll threads; return (rec, stop, threads, t_start_ns)."""
    rec = Recorder()
    stop = threading.Event()
    ready = threading.Event()
    t_start = time.time_ns()
    threads = [
        threading.Thread(target=ws_thread, args=(ip, ws_port, rec, stop, ready, ws_log), daemon=True),
        threading.Thread(target=poll_thread,
                         args=(ip, http_port, rec, stop, poll_ms / 1000.0, poll_power), daemon=True),
    ]
    for th in threads:
        th.start()
    ready.wait(4.0)
    return rec, stop, threads, t_start


def _wait_for_started(rec, wait_started):
    deadline = time.monotonic() + wait_started
    while time.monotonic() < deadline:
        if rec.is_started():
            return True
        time.sleep(0.02)
    return False


def _stop_observers(stop, threads):
    stop.set()
    for th in threads:
        th.join(3.0)


def _build_record(mode, ip, t_start, rec, started_ok, before, hold, after, pause, play):
    ws_states, poll_changes, counts, poll_errors, errors = rec.snapshot()
    record = {
        "schema": SCHEMA,
        "mode": mode,
        "ip": ip,
        "t_start_unix_ns": t_start,
        "wait_started_ok": started_ok,
        "t_started_unix_ns": rec.first_started_ns(),
        "before_s": before,
        "hold_s": hold,
        "after_s": after,
        "trigger_source": None,
        "resume_trigger_source": None,
        "pause": pause,
        "play": play,
        "first_ws_paused_after_pause_ms": None,
        "first_poll_paused_after_pause_ms": None,
        "first_ws_started_after_play_ms": None,
        "first_poll_started_after_play_ms": None,
        "ws_event_counts": counts,
        "ws_states": [list(e) for e in ws_states],
        "poll_changes": [list(e) for e in poll_changes],
        "rest_changes": rec.rest_snapshot(),
        "poll_errors": poll_errors,
        "errors": errors,
    }
    if mode != "command":
        # Observe mode takes its trigger time from the first WebSocket frame itself, so
        # a latency against that time would be 0.0 (or a poll lag), not a measurement.
        # The four latency fields stay null; the trigger times and trigger_source remain.
        return record
    if pause is not None and pause["t_cmd_unix_ns"] is not None:
        t = pause["t_cmd_unix_ns"]
        record["first_ws_paused_after_pause_ms"] = _first_after_ms(ws_states, "paused", t)
        record["first_poll_paused_after_pause_ms"] = _first_after_ms(poll_changes, "paused", t)
    if play is not None and play["t_cmd_unix_ns"] is not None:
        t = play["t_cmd_unix_ns"]
        record["first_ws_started_after_play_ms"] = _first_after_ms(ws_states, "started", t)
        record["first_poll_started_after_play_ms"] = _first_after_ms(poll_changes, "started", t)
    return record


def run_probe(ip, http_port, ws_port, before, hold, after, wait_started, poll_ms, ws_log,
              poll_power=False):
    rec, stop, threads, t_start = _start_observers(ip, http_port, ws_port, poll_ms, ws_log,
                                                   poll_power)
    started_ok = _wait_for_started(rec, wait_started)

    pause = play = None
    if started_ok:
        time.sleep(before)
        pause = send_command(ip, http_port, "pause")
        time.sleep(hold)
        with rec.lock:
            seen_paused = any(v == "paused" for _, v in rec.ws_states + rec.poll_changes)
        if _accepted(pause) or seen_paused:
            play = send_command(ip, http_port, "play")
            time.sleep(after)
        else:
            rec.error("pause was not accepted and no paused state was seen; play not sent")
    else:
        rec.error("playback state 'started' not observed within %.0f s; no command sent" % wait_started)

    _stop_observers(stop, threads)
    return _build_record("command", ip, t_start, rec, started_ok, before, hold, after, pause, play)


def _await_trigger(rec, value, after_ns, timeout_s):
    """Wait for the first state `value` after `after_ns`; return (t_ns, "ws"|"poll"|None).

    The first WebSocket frame wins. A polled value counts only when no WebSocket frame
    for it arrived within POLL_FALLBACK_GRACE_S of the poll seeing it (or at the end of
    the wait).
    """
    deadline = time.monotonic() + timeout_s
    poll_seen = None
    while True:
        ws_ns, poll_ns = rec.first_after(value, after_ns)
        if ws_ns is not None:
            return ws_ns, "ws"
        if poll_ns is not None:
            if poll_seen is None:
                poll_seen = time.monotonic()
            if time.monotonic() - poll_seen >= POLL_FALLBACK_GRACE_S:
                return poll_ns, "poll"
        if time.monotonic() >= deadline:
            return (poll_ns, "poll") if poll_ns is not None else (None, None)
        time.sleep(0.02)


def _observed(t_ns):
    """The pause / play object of an observed trigger: only the trigger time is known."""
    return {"t_cmd_unix_ns": t_ns, "t_resp_unix_ns": None, "status": None, "body": None,
            "error": None}


def run_observe(ip, http_port, ws_port, before, after, wait_started, wait_trigger, poll_ms,
                ws_log, poll_power=False):
    """Watch an owner-triggered pause and resume; send nothing. Returns (record, exit code)."""
    rec, stop, threads, t_start = _start_observers(ip, http_port, ws_port, poll_ms, ws_log,
                                                   poll_power)
    started_ok = _wait_for_started(rec, wait_started)
    pause = play = None
    trigger_source = resume_source = None
    code = 0
    if not started_ok:
        rec.error("playback state 'started' not observed within %.0f s; nothing observed"
                  % wait_started)
        code = 3
    else:
        time.sleep(before)
        print("pause-probe: observing; waits for a pause on the speaker (up to %.0f s). "
              "Pause it now (device button or B&O app), then resume it." % wait_trigger,
              file=sys.stderr, flush=True)
        t_wait = time.time_ns()
        t_pause, trigger_source = _await_trigger(rec, "paused", t_wait, wait_trigger)
        if t_pause is None:
            rec.error("no pause observed within %.0f s" % wait_trigger)
            code = 5
        else:
            pause = _observed(t_pause)
            print("pause-probe: pause observed (%s); waiting for the resume (up to %.0f s)."
                  % (trigger_source, wait_trigger), file=sys.stderr, flush=True)
            t_play, resume_source = _await_trigger(rec, "started", t_pause, wait_trigger)
            if t_play is None:
                rec.error("no resume observed within %.0f s" % wait_trigger)
                code = 6
            else:
                play = _observed(t_play)
                time.sleep(after)
    _stop_observers(stop, threads)
    record = _build_record("observe", ip, t_start, rec, started_ok, before, None, after,
                           pause, play)
    record["trigger_source"] = trigger_source
    record["resume_trigger_source"] = resume_source
    return record, code


def run_log_only(ip, http_port, ws_port, log_s, poll_ms, ws_log, poll_power=False):
    """Passively log WebSocket frames and REST changes for `log_s` seconds; send nothing."""
    rec, stop, threads, t_start = _start_observers(ip, http_port, ws_port, poll_ms, ws_log,
                                                   poll_power)
    time.sleep(log_s)
    _stop_observers(stop, threads)
    record = _build_record("log", ip, t_start, rec, None, None, None, None, None, None)
    record["log_s"] = log_s
    return record


# --------------------------------------------------------------------------------------
# Self-test: loopback fakes of the REST API and the WebSocket channel, no speaker needed.
# --------------------------------------------------------------------------------------


class SelfTestFailure(Exception):
    pass


def check(cond, message):
    if not cond:
        raise SelfTestFailure(message)


class ScriptSock:
    """Socket stand-in: recv replays a script of byte chunks and timeouts."""

    TIMEOUT = object()

    def __init__(self, script):
        self.script = list(script)
        self.sent = []
        self.recv_calls = 0

    def recv(self, n):
        self.recv_calls += 1
        if not self.script:
            raise AssertionError("recv called after the script ended")
        item = self.script.pop(0)
        if item is ScriptSock.TIMEOUT:
            raise socket.timeout("scripted timeout")
        if len(item) > n:
            self.script.insert(0, item[n:])
            item = item[:n]
        return item

    def sendall(self, data):
        self.sent.append(bytes(data))

    def close(self):
        pass


def _selftest_frames():
    mask = b"\x01\x02\x03\x04"
    text200 = b"a" * 200
    big = b"b" * 70000
    # a 16-bit length, a 64-bit length, a masked server frame, a binary frame, a ping
    # between the fragments of a text message, and a close frame
    stream = b"".join([
        build_frame(1, text200),
        build_frame(1, big),
        build_frame(1, b"masked", mask=mask),
        build_frame(2, b"\x00\x01\x02"),
        build_frame(1, b"hel", fin=False),
        build_frame(9, b"hb"),
        build_frame(0, b"lo ", fin=False),
        build_frame(0, b"world"),
        build_frame(8, b"\x03\xe8"),
    ])

    def run(script, label):
        sock = ScriptSock(script)
        conn = WsConn(sock)
        got = []
        while True:
            op, data = conn.recv_message()
            got.append((op, data))
            if op == 8:
                break
        check(got[0] == (1, text200), label + ": 16-bit length text frame")
        check(got[1] == (1, big), label + ": 64-bit length text frame")
        check(got[2] == (1, b"masked"), label + ": masked payload")
        check(got[3] == (2, b"\x00\x01\x02"), label + ": binary frame")
        check(got[4] == (1, b"hello world"), label + ": fragmented message")
        check(got[5] == (8, b"\x03\xe8"), label + ": close frame")
        pongs = [s for s in sock.sent if s[:1] == b"\x8a"]
        check(len(pongs) == 1, label + ": exactly one pong")
        pong = pongs[0]
        check(pong[1] & 0x80 and pong[1] & 0x7F == 2, label + ": pong is masked, length 2")
        key = pong[2:6]
        check(bytes(b ^ key[i & 3] for i, b in enumerate(pong[6:])) == b"hb", label + ": pong payload")

    run([stream], "one chunk")
    # one byte per read with a timeout between every 7th byte: nothing may be lost
    script = []
    for i in range(0, len(stream), 1):
        script.append(stream[i:i + 1])
        if i % 7 == 0:
            script.append(ScriptSock.TIMEOUT)

    sock = ScriptSock(script)
    conn = WsConn(sock)
    got = []
    while True:
        try:
            op, data = conn.recv_message()
        except socket.timeout:
            continue
        got.append((op, data))
        if op == 8:
            break
    check(got[1] == (1, big) and got[4] == (1, b"hello world"),
          "byte-wise delivery with timeouts keeps every frame")

    # oversize: a header announcing 2 MiB is rejected before any payload is read
    header = bytes([0x81, 127]) + struct.pack(">Q", 2 << 20)
    sock = ScriptSock([header + b"x" * 10])
    conn = WsConn(sock)
    try:
        conn.recv_message()
    except FrameTooLarge:
        pass
    else:
        raise SelfTestFailure("2 MiB frame was not rejected")
    check(sock.recv_calls == 1, "oversize frame rejected without further reads")
    check(len(conn.buf) < 64, "oversize payload was not buffered")

    # exactly at the cap is accepted, one byte above is rejected
    conn = WsConn(ScriptSock([build_frame(1, b"c" * MAX_FRAME)]))
    check(len(conn.recv_message()[1]) == MAX_FRAME, "frame of exactly 1 MiB accepted")
    conn = WsConn(ScriptSock([bytes([0x81, 127]) + struct.pack(">Q", MAX_FRAME + 1)]))
    try:
        conn.recv_message()
    except FrameTooLarge:
        pass
    else:
        raise SelfTestFailure("frame of 1 MiB + 1 was not rejected")

    # a message assembled from fragments is capped as well
    conn = WsConn(ScriptSock([build_frame(1, b"d" * 60, fin=False), build_frame(0, b"d" * 60)]),
                  max_payload=100)
    try:
        conn.recv_message()
    except FrameTooLarge:
        pass
    else:
        raise SelfTestFailure("oversize assembled message was not rejected")

    # protocol violations
    for label, raw in (
        ("fragmented control frame", build_frame(9, b"x", fin=False)),
        ("reserved bits", bytes([0xC1, 0])),
        ("orphan continuation", build_frame(0, b"x")),
    ):
        conn = WsConn(ScriptSock([raw]))
        try:
            conn.recv_message()
        except WsError:
            pass
        else:
            raise SelfTestFailure(label + " was not rejected")


class FakeSpeaker:
    def __init__(self):
        self.lock = threading.Lock()
        self.state = "stopped"
        self.source = "beolink"
        self.power = "on"
        self.listeners = []
        self.commands = []
        self.writes = []  # (method, path) of every request that is not a GET
        self.gets = []  # path of every GET

    def _set(self, attr, value, event_type, data):
        with self.lock:
            setattr(self, attr, value)
            listeners = list(self.listeners)
        for q in listeners:
            q.put((event_type, data))

    def set_state(self, value):
        self._set("state", value, "WebSocketEventPlaybackState", {"value": value})

    def set_source(self, value):
        self._set("source", value, "WebSocketEventSourceChange", {"id": value})

    def set_power(self, value):
        self._set("power", value, "WebSocketEventPowerState", {"value": value})

    def get_state(self):
        with self.lock:
            return self.state

    def get_source(self):
        with self.lock:
            return self.source

    def get_power(self):
        with self.lock:
            return self.power


def _fake_rest(speaker):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, body):
            data = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            speaker.gets.append(self.path)
            if self.path == "/api/v1/playback/state":
                self._send({"state": {"value": speaker.get_state()},
                            "source": {"id": speaker.get_source()}})
            elif self.path == "/api/v1/state/power":
                self._send({"value": speaker.get_power()})
            else:
                self.send_error(404)

        def do_PUT(self):
            length = int(self.headers.get("Content-Length", "0"))
            if length:
                self.rfile.read(length)
            speaker.writes.append(("PUT", self.path))
            self.send_error(405)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            if length:
                self.rfile.read(length)
            speaker.writes.append(("POST", self.path))
            name = self.path.rsplit("/", 1)[-1]
            if self.path in ("/api/v1/playback/command/pause", "/api/v1/playback/command/play"):
                speaker.commands.append((time.time_ns(), name))
                speaker.set_state("paused" if name == "pause" else "started")
                self._send({})
            else:
                self.send_error(404)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _fake_ws(speaker, results):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(10.0)
    done = threading.Event()

    def recv_exact(conn, n):
        data = b""
        while len(data) < n:
            chunk = conn.recv(n - len(data))
            if not chunk:
                raise EOFError
            data += chunk
        return data

    def receiver(conn):
        try:
            while True:
                b0, b1 = recv_exact(conn, 2)
                length = b1 & 0x7F
                key = recv_exact(conn, 4) if b1 & 0x80 else b""
                payload = recv_exact(conn, length)
                if key:
                    payload = bytes(b ^ key[i & 3] for i, b in enumerate(payload))
                if b0 & 0x0F == 10:
                    results["pong"] = (bool(b1 & 0x80), payload)
                    results["pong_event"].set()
        except (EOFError, OSError):
            pass

    def serve():
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        try:
            buf = b""
            while b"\r\n\r\n" not in buf:
                buf += conn.recv(4096)
            key = None
            for line in buf.decode("latin-1").split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
            conn.sendall(
                ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                 "Sec-WebSocket-Accept: %s\r\n\r\n" % accept).encode()
            )
            q = queue.Queue()
            with speaker.lock:
                speaker.listeners.append(q)
                initial = speaker.state

            def event(event_type, data):
                return json.dumps({"eventType": event_type, "eventData": data}).encode()

            threading.Thread(target=receiver, args=(conn,), daemon=True).start()
            conn.sendall(build_frame(1, event("WebSocketEventPlaybackState", {"value": initial})))
            pad = b'{"eventType":"WebSocketEventNotification","eventData":{"pad":"'
            tail = b'"}}'
            msg200 = pad + b"x" * (200 - len(pad) - len(tail)) + tail
            conn.sendall(build_frame(1, msg200))
            msg70k = pad + b"y" * (70000 - len(pad) - len(tail)) + tail
            conn.sendall(build_frame(1, msg70k))
            part = [b'{"eventType":"WebSocketEventFrag', b'mented","eventData":', b'{"value":"f"}}']
            conn.sendall(build_frame(1, part[0], fin=False))
            conn.sendall(build_frame(9, b"hb-ping"))
            conn.sendall(build_frame(0, part[1], fin=False))
            conn.sendall(build_frame(0, part[2]))
            while not done.is_set():
                try:
                    event_type, data = q.get(timeout=0.05)
                except queue.Empty:
                    continue
                conn.sendall(build_frame(1, event(event_type, data)))
        except (OSError, EOFError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    def shutdown():
        done.set()
        srv.close()

    return srv.getsockname()[1], shutdown


def _fake_stack():
    """Start the fake REST server and WebSocket channel; return (speaker, ports, close)."""
    speaker = FakeSpeaker()
    rest = _fake_rest(speaker)
    results = {"pong_event": threading.Event()}
    ws_port, ws_shutdown = _fake_ws(speaker, results)

    def close():
        ws_shutdown()
        rest.shutdown()
        rest.server_close()

    return speaker, rest.server_address[1], ws_port, close


def _run_main(argv):
    """Run main() with its output captured; return (exit code, stderr text)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(argv)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 2
    return code, err.getvalue()


def _passive_case(timers, extra, tmp, name):
    """Run main() against a fresh fake with scheduled state changes (no command)."""
    speaker, http_port, ws_port, close = _fake_stack()
    out_path = os.path.join(tmp, name + ".json")
    ws_path = os.path.join(tmp, name + ".ws.jsonl")
    scheduled = [threading.Timer(delay, getattr(speaker, method), args=(value,))
                 for delay, method, value in timers]
    try:
        for timer in scheduled:
            timer.start()
        code, err = _run_main(["--ip", "127.0.0.1", "--http-port", str(http_port),
                               "--ws-port", str(ws_port), "--out", out_path,
                               "--ws-log", ws_path, "--poll-ms", "50"] + extra)
    finally:
        for timer in scheduled:
            timer.cancel()
        close()
    record = None
    if os.path.exists(out_path):
        with open(out_path, encoding="utf-8") as fh:
            record = json.load(fh)
    frames = []
    if os.path.exists(ws_path):
        with open(ws_path, encoding="utf-8") as fh:
            frames = [json.loads(line) for line in fh if line.strip()]
    return speaker, code, err, record, frames


def _selftest_passive():
    with tempfile.TemporaryDirectory() as tmp:
        # observe: the fake pauses and resumes on its own schedule, nobody sends a command
        speaker, code, err, rec, _ = _passive_case(
            [(0.2, "set_state", "started"), (1.2, "set_state", "paused"),
             (2.0, "set_state", "started")],
            ["--observe", "--before", "0.3", "--after", "0.3", "--wait-started", "10",
             "--wait-trigger", "10"], tmp, "observe")
        check(code == 0, "observe exit code 0, got %r: %s" % (code, err))
        check("waits for a pause" in err, "observe prints that it waits for a pause: %r" % err)
        check(rec["mode"] == "observe", "observe record mode")
        check(rec["trigger_source"] == "ws" and rec["resume_trigger_source"] == "ws",
              "trigger sources are ws: %r %r" % (rec["trigger_source"], rec["resume_trigger_source"]))
        ws_paused = min(t for t, v in rec["ws_states"] if v == "paused")
        check(rec["pause"]["t_cmd_unix_ns"] == ws_paused,
              "pause.t_cmd_unix_ns is the first WebSocket paused")
        ws_started = min(t for t, v in rec["ws_states"] if v == "started" and t > ws_paused)
        check(rec["play"]["t_cmd_unix_ns"] == ws_started,
              "play.t_cmd_unix_ns is the first WebSocket started after the pause")
        for key in ("pause", "play"):
            check(all(rec[key][f] is None for f in ("t_resp_unix_ns", "status", "body", "error")),
                  key + ": response fields are null")
        check(all(rec[k] is None for k in ("first_ws_paused_after_pause_ms",
                                           "first_poll_paused_after_pause_ms",
                                           "first_ws_started_after_play_ms",
                                           "first_poll_started_after_play_ms")),
              "observe leaves the four latency fields null: %r" % {
                  k: rec[k] for k in rec if k.startswith("first_")})
        check(speaker.writes == [] and speaker.commands == [],
              "observe sent no POST or PUT: %r" % speaker.writes)

        # observe, no pause within --wait-trigger: exit 5, pause null
        speaker, code, err, rec, _ = _passive_case(
            [(0.2, "set_state", "started")],
            ["--observe", "--before", "0.1", "--after", "0.1", "--wait-started", "10",
             "--wait-trigger", "0.6"], tmp, "observe-timeout")
        check(code == 5, "observe without a pause exits 5, got %r: %s" % (code, err))
        check(rec["mode"] == "observe" and rec["pause"] is None and rec["play"] is None
              and rec["trigger_source"] is None, "observe timeout record")
        check(speaker.writes == [], "observe timeout sent no write request")

        # observe, pause but no resume: exit 6, pause set, play null
        speaker, code, err, rec, _ = _passive_case(
            [(0.2, "set_state", "started"), (0.7, "set_state", "paused")],
            ["--observe", "--before", "0.1", "--after", "0.1", "--wait-started", "10",
             "--wait-trigger", "0.8"], tmp, "observe-noresume")
        check(code == 6, "observe without a resume exits 6, got %r: %s" % (code, err))
        check(rec["pause"] is not None and rec["play"] is None, "observe no-resume record")
        check(speaker.writes == [], "observe no-resume sent no write request")

        # log-only with --poll-power: source and power change during the window
        speaker, code, err, rec, frames = _passive_case(
            [(0.5, "set_source", "radio:1"), (1.0, "set_power", "networkStandby"),
             (1.3, "set_state", "started")],
            ["--log-only", "2", "--poll-power"], tmp, "log")
        check(code == 0, "log-only exit code 0, got %r: %s" % (code, err))
        check(rec["mode"] == "log" and rec["pause"] is None and rec["play"] is None,
              "log-only record")
        by_field = {}
        for change in rec["rest_changes"]:
            by_field.setdefault(change["field"], []).append(change["value"])
        check(by_field == {"state.value": ["stopped", "started"],
                           "source.id": ["beolink", "radio:1"],
                           "power.value": ["on", "networkStandby"]},
              "one REST change entry per change: %r" % by_field)
        types = [f.get("eventType") for f in frames]
        for want in ("WebSocketEventSourceChange", "WebSocketEventPowerState",
                     "WebSocketEventPlaybackState"):
            check(want in types, "the WebSocket log holds %s frames: %r" % (want, types))
        check("/api/v1/state/power" in speaker.gets, "the power endpoint was polled")
        check(speaker.writes == [], "log-only sent no POST or PUT")

        # --observe and --log-only exclude each other
        code, _ = _run_main(["--ip", "127.0.0.1", "--out", os.path.join(tmp, "x.json"),
                             "--observe", "--log-only", "1"])
        check(code == 2, "--observe with --log-only is a usage error, got %r" % code)


def self_test():
    _selftest_frames()

    speaker = FakeSpeaker()
    rest = _fake_rest(speaker)
    results = {"pong_event": threading.Event()}
    ws_port, ws_shutdown = _fake_ws(speaker, results)
    threading.Timer(0.3, speaker.set_state, args=("started",)).start()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "ws.jsonl")
            rec = run_probe("127.0.0.1", rest.server_address[1], ws_port,
                            before=0.3, hold=0.5, after=0.5, wait_started=10.0,
                            poll_ms=50, ws_log=log_path)
            with open(log_path, encoding="utf-8") as fh:
                lines = [json.loads(line) for line in fh if line.strip()]
    finally:
        ws_shutdown()
        rest.shutdown()
        rest.server_close()

    check(rec["schema"] == SCHEMA, "schema field")
    check(rec.get("mode") == "command" and rec.get("trigger_source") is None,
          "command mode record")
    check(rec["wait_started_ok"] is True, "wait_started_ok")
    check(rec["errors"] == [], "no errors recorded: %r" % rec["errors"])
    check(rec["poll_errors"] == 0, "no poll errors")
    check(rec["pause"]["status"] == 200 and rec["play"]["status"] == 200, "both commands HTTP 200")
    for field in ("first_ws_paused_after_pause_ms", "first_poll_paused_after_pause_ms",
                  "first_ws_started_after_play_ms", "first_poll_started_after_play_ms"):
        check(rec[field] is not None, field + " is set")
    gap = rec["pause"]["t_cmd_unix_ns"] - rec["t_started_unix_ns"]
    check(gap >= 0.3e9, "pause sent at least 0.3 s after started (gap %.3f s)" % (gap / 1e9))
    check([c[1] for c in speaker.commands] == ["pause", "play"], "fake saw pause then play")
    check(rec["ws_event_counts"].get("WebSocketEventPlaybackState", 0) >= 4,
          "four or more playback state events: %r" % rec["ws_event_counts"])
    check(results["pong_event"].wait(3.0), "fake received a pong")
    check(results["pong"] == (True, b"hb-ping"), "pong is masked and echoes the ping payload")
    lengths = sorted(len(entry.get("text", "")) for entry in lines)
    check(200 in lengths and 70000 in lengths, "200-byte and 70000-byte frames logged")
    check(any(entry.get("eventType") == "WebSocketEventFragmented" and entry.get("value") == "f"
              for entry in lines), "fragmented message logged as one event")
    check(len(rec["poll_changes"]) >= 3, "poll saw stopped, started, paused, started")
    json.dumps(rec)  # the record is JSON-serialisable

    _selftest_passive()
    print("self-test ok")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Time a REST pause and resume on a speaker.")
    parser.add_argument("--ip", help="speaker IP address")
    parser.add_argument("--out", help="JSON record to write")
    parser.add_argument("--ws-log", help="JSON-lines log of every WebSocket text frame")
    parser.add_argument("--before", type=float, default=0.0, help="seconds of steady playback to observe first")
    parser.add_argument("--hold", type=float, default=10.0, help="seconds to stay paused")
    parser.add_argument("--after", type=float, default=10.0, help="seconds to observe after resume")
    parser.add_argument("--wait-started", type=float, default=60.0, help="seconds to wait for 'started'")
    parser.add_argument("--poll-ms", type=float, default=100.0, help="REST poll interval")
    parser.add_argument("--poll-power", action="store_true",
                        help="also poll GET /api/v1/state/power every --poll-ms")
    parser.add_argument("--http-port", type=int, default=80)
    parser.add_argument("--ws-port", type=int, default=9339)
    passive = parser.add_mutually_exclusive_group()
    passive.add_argument("--observe", action="store_true",
                         help="send no command; time a pause and resume the owner triggers "
                              "(device button or B&O app)")
    passive.add_argument("--log-only", type=float, metavar="SECONDS",
                         help="send no command and wait for no state; log WebSocket frames "
                              "and REST changes for this many seconds")
    parser.add_argument("--wait-trigger", type=float, default=300.0,
                        help="observe mode: seconds to wait for the pause, and again for the resume")
    parser.add_argument("--self-test", action="store_true", help="run against loopback fakes and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        try:
            return self_test()
        except (SelfTestFailure, AssertionError) as exc:
            print("self-test FAILED: %s" % exc)
            return 1
    if not args.ip or not args.out:
        parser.error("--ip and --out are required")
    try:
        ip = str(ipaddress.ip_address(args.ip))
    except ValueError:
        parser.error("--ip is not an IP address")
    for name in ("http_port", "ws_port"):
        if not 1 <= getattr(args, name) <= 65535:
            parser.error("--%s out of range" % name.replace("_", "-"))
    for name in ("before", "hold", "after", "wait_started", "wait_trigger"):
        if getattr(args, name) < 0:
            parser.error("--%s must not be negative" % name.replace("_", "-"))
    if args.poll_ms < 10:
        parser.error("--poll-ms must be at least 10")
    if args.log_only is not None and args.log_only <= 0:
        parser.error("--log-only must be a positive number of seconds")

    def write_record(record):
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2)
            fh.write("\n")

    if args.log_only is not None:
        record = run_log_only(ip, args.http_port, args.ws_port, args.log_only, args.poll_ms,
                              args.ws_log, args.poll_power)
        write_record(record)
        print("pause-probe: wrote %s" % args.out)
        return 0
    if args.observe:
        record, code = run_observe(ip, args.http_port, args.ws_port, args.before, args.after,
                                   args.wait_started, args.wait_trigger, args.poll_ms,
                                   args.ws_log, args.poll_power)
        write_record(record)
        if code:
            print("observe mode: %s; see %s" % (
                {3: "playback state 'started' not observed", 5: "no pause observed",
                 6: "no resume observed"}[code], args.out), file=sys.stderr)
            return code
        print("pause-probe: wrote %s" % args.out)
        return 0

    record = run_probe(ip, args.http_port, args.ws_port, args.before, args.hold, args.after,
                       args.wait_started, args.poll_ms, args.ws_log, args.poll_power)
    write_record(record)
    if not record["wait_started_ok"]:
        print("playback state 'started' not observed; no command sent", file=sys.stderr)
        return 3
    if not _accepted(record["pause"]) or (record["play"] is not None and not _accepted(record["play"])):
        print("a command was not accepted; see %s" % args.out, file=sys.stderr)
        return 4
    print("pause-probe: wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
