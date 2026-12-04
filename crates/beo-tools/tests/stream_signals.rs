//! Signal handling of the `beo-stream` binary.
//!
//! The binary is started as `tone --name <unresolvable>`, which keeps it in speaker
//! resolution. That phase produces no mDNS advertisement, PTP or XMPP traffic and needs
//! no speaker. A signal sent after 1.5 s must end the process within 8 s with the shell
//! convention exit code (128 + signal number) and an "Interrupted by SIG..." message on
//! stderr.
//!
//! The child runs with an empty `PATH`, so `avahi-browse` cannot be started. Without that
//! the result would depend on the LAN: with avahi running and speakers present,
//! avahi-browse answers within a second with "no such speaker" and the process exits
//! with code 1 before the signal is sent. With no `avahi-browse` the resolver falls back
//! to up to 10 s of in-process mdns-sd queries, which is the phase these tests target.
//!
//! Requirements: a unix host (the tests use the system `kill` command and unix signal
//! numbers) where mDNS queries can be sent (local multicast only; no reply is needed).

#![cfg(unix)]

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Spawn beo-stream in speaker resolution, signal it after 1.5 s and return its exit
/// code and stderr. Kills the child and fails the test when it outlives 8 s.
fn run_and_signal(signal: &str) -> (Option<i32>, String) {
    let mut child: Child = Command::new(env!("CARGO_BIN_EXE_beo-stream"))
        .args(["tone", "--name", "zz-no-such-speaker-zz"])
        .env("PATH", "/nonexistent-beo-stream-test-path")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn beo-stream");

    std::thread::sleep(Duration::from_millis(1500));
    let status = Command::new("kill")
        .args(["-s", signal, &child.id().to_string()])
        .status()
        .expect("run kill");
    assert!(status.success(), "kill -s {signal} failed");

    let deadline = Instant::now() + Duration::from_secs(8);
    let exit = loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("beo-stream did not exit within 8 s after SIG{signal}");
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };

    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("piped stderr")
        .read_to_string(&mut stderr)
        .expect("read stderr");
    (exit.code(), stderr)
}

#[test]
fn test_sigterm_during_name_resolution_exits_143() {
    let (code, stderr) = run_and_signal("TERM");
    assert_eq!(code, Some(143), "stderr was:\n{stderr}");
    assert!(
        stderr.contains("Interrupted by SIGTERM"),
        "stderr was:\n{stderr}"
    );
}

#[test]
fn test_sigint_during_name_resolution_exits_130() {
    let (code, stderr) = run_and_signal("INT");
    assert_eq!(code, Some(130), "stderr was:\n{stderr}");
    assert!(
        stderr.contains("Interrupted by SIGINT"),
        "stderr was:\n{stderr}"
    );
}
