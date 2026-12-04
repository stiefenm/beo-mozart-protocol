//! Checks that `beo-pcap decode` exits cleanly when the command reading its output
//! stops early (`head`, `grep -q`), in text and in `--json` mode.
//!
//! The decode output of the shipped capture is far larger than a pipe buffer, so the
//! writer must hit a closed pipe after the reader has gone.
#![cfg(feature = "pcap-analysis")]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

const CAPTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../captures/session-lifecycle.pcap"
);

/// Run `beo-pcap decode` with `extra` args, read exactly one stdout line, close the read
/// end, and assert the process still ends with success and no panic text. Returns the line.
fn decode_and_close_pipe(extra: &[&str]) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_beo-pcap"))
        .arg("decode")
        .arg(CAPTURE)
        .args(extra)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn beo-pcap decode");

    // The reader lives only inside this statement, so the read end of the pipe is
    // closed as soon as the first line has been read.
    let mut first = String::new();
    BufReader::new(child.stdout.take().expect("child stdout is piped"))
        .read_line(&mut first)
        .expect("read the first output line");

    let out = child.wait_with_output().expect("wait for beo-pcap");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "beo-pcap decode must exit 0 on a closed pipe; status: {:?}, stderr: {}",
        out.status,
        stderr
    );
    assert!(
        !stderr.contains("panicked"),
        "beo-pcap decode must not panic on a closed pipe; stderr: {stderr}"
    );
    first
}

#[test]
fn decode_into_a_closed_pipe_exits_cleanly() {
    let first = decode_and_close_pipe(&[]);
    assert!(
        first.starts_with('#'),
        "first text line starts with '#': {first:?}"
    );
}

#[test]
fn decode_json_into_a_closed_pipe_exits_cleanly() {
    let first = decode_and_close_pipe(&["--json"]);
    assert!(
        first.starts_with('{'),
        "first JSON line starts with '{{': {first:?}"
    );
}
