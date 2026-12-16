//! Timing record of a failed `beo-stream` run, through the binary.
//!
//! The binary is started as `--timing --timing-json <file> tone --ip 127.0.0.1`. Nothing
//! needs to run on the host: 127.0.0.1 has no speaker REST server on port 80, so Step 1
//! (the JID lookup) fails at once, before any mark is set, before any mDNS advertisement
//! and before any port is bound. The run must still print the timing table on stderr and
//! write a `beo-stream-timing/1` record with outcome `error`, no marks and all 17 marks
//! listed as missing: an absent mark is reported as not reached, never as zero. The record
//! also names the wait variants the run used (`wait_variant`), here the defaults
//! (`outbound=event,bmca=zero,settle=none`).
//!
//! The child runs with an empty `PATH` so no external program (avahi) can be started.
//!
//! Requirements: no speaker. The test assumes nothing serves the speaker REST API on
//! 127.0.0.1 port 80 of the host running it.

use std::process::{Command, Stdio};

/// Removes the test directory when dropped, also when an assertion fails.
struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn test_timing_json_record_of_a_failed_run_has_no_marks() {
    let dir = std::env::temp_dir().join(format!("beo-stream-timing-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let _cleanup = TempDir(dir.clone());
    let record_path = dir.join("rec.json");

    let output = Command::new(env!("CARGO_BIN_EXE_beo-stream"))
        .arg("--timing")
        .arg("--timing-json")
        .arg(&record_path)
        .args(["tone", "--ip", "127.0.0.1"])
        .env("PATH", "/nonexistent-beo-stream-test-path")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run beo-stream");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    assert!(
        !output.status.success(),
        "a failed Step 1 must exit non-zero; stderr was:\n{stderr}"
    );
    assert!(
        stderr.contains("Session-start timing"),
        "the table is printed on stderr; stderr was:\n{stderr}"
    );
    assert!(
        stderr.contains("Not reached:"),
        "unset marks are listed; stderr was:\n{stderr}"
    );

    let text = std::fs::read_to_string(&record_path)
        .unwrap_or_else(|e| panic!("record not written: {e}; stderr was:\n{stderr}"));
    let record: serde_json::Value = serde_json::from_str(&text).expect("the record is valid JSON");
    assert_eq!(record["schema"], "beo-stream-timing/1");
    assert_eq!(record["tool"], "beo-stream");
    assert_eq!(record["subcommand"], "tone");
    assert_eq!(record["speaker_ip"], "127.0.0.1");
    assert_eq!(record["outcome"], "error");
    assert!(
        record["error"].is_string(),
        "the error text is recorded: {record}"
    );
    assert_eq!(
        record["marks"].as_array().expect("marks array").len(),
        0,
        "no mark was reached: {record}"
    );
    let missing = record["missing"].as_array().expect("missing array");
    assert_eq!(missing.len(), 17, "all marks are missing: {record}");
    assert!(missing.iter().any(|m| m == "speaker_jid_resolved"));
    assert!(missing.iter().any(|m| m == "rest_playback_started"));
    assert!(missing.iter().any(|m| m == "speaker_handshake_done"));
    assert!(missing.iter().any(|m| m == "first_target_delay_req"));
    assert_eq!(
        record["wait_variant"], "outbound=event,bmca=zero,settle=none",
        "the record names the effective variant also when the variable is unset: {record}"
    );
    assert!(record["intervals"]
        .as_array()
        .expect("intervals")
        .is_empty());
}

/// Run the binary as `tone --ip 127.0.0.1` with `BEO_DEBUG_WAIT_VARIANT` set to `value`,
/// with an empty `PATH` and no stdin, and return (success, stderr).
fn run_with_wait_variant(value: &str) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_beo-stream"))
        .args(["tone", "--ip", "127.0.0.1"])
        .env("PATH", "/nonexistent-beo-stream-test-path")
        .env("BEO_DEBUG_WAIT_VARIANT", value)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run beo-stream");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn test_wait_variant_marker_line() {
    let (success, stderr) = run_with_wait_variant("outbound=immediate,bmca=zero,settle=none");
    assert!(
        stderr.contains("wait variant (test-only): outbound=immediate,bmca=zero,settle=none"),
        "the marker line names the effective variant; stderr was:\n{stderr}"
    );
    // Step 1 (the JID lookup) still fails on 127.0.0.1: the variant did not stop the run
    // before the network step, and it did not start a session either.
    assert!(!success, "Step 1 must fail on 127.0.0.1; stderr:\n{stderr}");
    assert!(
        stderr.contains("Step 1/8"),
        "the run reached Step 1; stderr was:\n{stderr}"
    );
}

#[test]
fn test_wait_variant_rejects_bad_value() {
    let (success, stderr) = run_with_wait_variant("bogus");
    assert!(
        !success,
        "a bad value must exit non-zero; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("BEO_DEBUG_WAIT_VARIANT"),
        "the error names the variable; stderr was:\n{stderr}"
    );
    for word in ["outbound", "bmca", "settle", "immediate", "zero", "none"] {
        assert!(
            stderr.contains(word),
            "the error lists {word}; stderr was:\n{stderr}"
        );
    }
    assert!(
        !stderr.contains("Step 2/8"),
        "no network step runs; stderr was:\n{stderr}"
    );
    assert!(
        !stderr.contains("Step 1/8"),
        "not even the first step runs; stderr was:\n{stderr}"
    );
}
