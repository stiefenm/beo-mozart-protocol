//! Shared utilities for beo-tools CLI binaries.
//!
//! Provides speaker resolution (--ip / --name flags), the LC3plus HR encoder
//! (re-exported from `beo_mozart::codec`), progress line formatting, and mDNS
//! advertising used across all four beo-tools binaries.

use std::collections::HashSet;
use std::process::{Command, Stdio};
use std::time::Duration;

use mdns_sd::{ServiceDaemon, ServiceEvent};

#[cfg(feature = "pcap-analysis")]
pub mod anonymize;

// ── Closed-pipe handling ──────────────────────────────────────────────────────

/// Whether `e`, or any error in its cause chain, is an [`std::io::Error`] of kind
/// [`std::io::ErrorKind::BrokenPipe`].
pub fn is_broken_pipe(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::BrokenPipe)
    })
}

/// Turn a closed-pipe failure into success and pass every other result through unchanged.
///
/// A reader that stops early (`head`, `grep -q`) is not an error of the tool: the
/// output it wanted has been delivered. Only [`std::io::ErrorKind::BrokenPipe`] is
/// swallowed; any other error still reaches the caller and the exit code.
pub fn quiet_on_broken_pipe(result: anyhow::Result<()>) -> anyhow::Result<()> {
    match result {
        Err(e) if is_broken_pipe(&e) => Ok(()),
        other => other,
    }
}

// ── Speaker resolution ────────────────────────────────────────────────────────

/// Resolve a target speaker's IP address from CLI flags.
///
/// - `(Some(ip), _)` — validates the address with [`std::net::IpAddr`] and
///   returns it directly. Input validation prevents injection.
/// - `(None, Some(name))` — looks the speaker up on the LAN and returns its IP.
///   `name` must equal, case-insensitively and exactly, the speaker's friendly
///   name, its mDNS hostname (with or without `.local`) or its JID; a partial name
///   never matches, several matches are an error, and this host's own beo-stream
///   advertisement is never a candidate (see [`match_speaker_name`]). A blank name
///   is rejected before any discovery starts. avahi-browse is tried first, then
///   mdns-sd for up to 10 seconds.
/// - `(None, None)` — returns an error asking the caller to provide either flag.
pub async fn resolve_speaker_ip(ip: Option<&str>, name: Option<&str>) -> anyhow::Result<String> {
    match (ip, name) {
        (Some(ip), _) => {
            // Validate before use — prevents injection in URL construction.
            ip.parse::<std::net::IpAddr>()
                .map_err(|_| anyhow::anyhow!("Invalid IP address: {}", ip))?;
            Ok(ip.to_string())
        }
        (None, Some(name)) => {
            let name = name.trim();
            if name.is_empty() {
                anyhow::bail!("--name must not be empty");
            }
            discover_speaker_by_name(name).await
        }
        (None, None) => anyhow::bail!("Provide --ip or --name to specify the target speaker"),
    }
}

/// How long the mdns-sd fallback browses before giving up.
const MDNS_SD_BROWSE: Duration = Duration::from_secs(10);
/// After the first exact match, keep listening this long so a second, identically
/// named speaker can still answer and trigger the ambiguity error.
const MDNS_SD_SETTLE: Duration = Duration::from_secs(2);

/// Discover a speaker by name and return its IP address.
///
/// Tries `avahi-browse -rpt _beocore._tcp` first (it asks the running avahi-daemon,
/// so on a Linux host with avahi it is fast and reliable; on 2026-11-29 the in-process
/// mdns-sd browse found no speakers on such a host while `avahi-browse` listed every
/// B&O device, and the cause was not investigated, see docs/mdns-services.md,
/// "Platform Limitation"). If that yields no candidates (no avahi, daemon down,
/// nothing found) it falls back to an in-process mdns-sd browse of
/// `_beocore._tcp.local.` with a 10 second deadline.
/// Both blocking steps run on the blocking thread pool, never on a runtime worker,
/// and both are bounded by a timeout.
///
/// Selection uses [`match_speaker_name`]: exact, case-insensitive, unambiguous.
async fn discover_speaker_by_name(target_name: &str) -> anyhow::Result<String> {
    let name = target_name.trim().to_string();

    let avahi = tokio::task::spawn_blocking(avahi_browse_beocore)
        .await
        .map_err(|e| anyhow::anyhow!("avahi-browse task failed: {}", e))?;
    if avahi.iter().any(|s| !is_self_advertisement(&s.jid, &s.ip)) {
        return match_speaker_name(&avahi, &name)
            .map(|s| s.ip.clone())
            .map_err(|e| {
                e.context(format!(
                    "speaker '{}' not resolved (via avahi-browse)",
                    name
                ))
            });
    }

    let needle = name.clone();
    let found = tokio::task::spawn_blocking(move || mdns_sd_collect(&needle))
        .await
        .map_err(|e| anyhow::anyhow!("mdns-sd task failed: {}", e))??;

    match_speaker_name(&found, &name)
        .map(|s| s.ip.clone())
        .map_err(|e| {
            e.context(format!(
                "speaker '{}' not resolved (tried avahi-browse, then mdns-sd for {} s)",
                name,
                MDNS_SD_BROWSE.as_secs()
            ))
        })
}

/// Browse `_beocore._tcp.local.` with mdns-sd and collect every resolved speaker.
///
/// Stops at the 10 second deadline, or [`MDNS_SD_SETTLE`] after the first exact
/// name match appears. Always shuts the daemon down before returning (Pitfall 4).
fn mdns_sd_collect(name: &str) -> anyhow::Result<Vec<DiscoveredSpeaker>> {
    let daemon =
        ServiceDaemon::new().map_err(|e| anyhow::anyhow!("Failed to create mDNS daemon: {}", e))?;
    let receiver = match daemon.browse("_beocore._tcp.local.") {
        Ok(r) => r,
        Err(e) => {
            daemon.shutdown().ok();
            anyhow::bail!("Failed to browse _beocore._tcp: {}", e);
        }
    };

    let started = std::time::Instant::now();
    let deadline = started + MDNS_SD_BROWSE;
    let mut seen = HashSet::new();
    let mut found: Vec<DiscoveredSpeaker> = Vec::new();
    let mut first_match: Option<std::time::Instant> = None;

    while std::time::Instant::now() < deadline {
        if let Some(t) = first_match {
            if t.elapsed() >= MDNS_SD_SETTLE {
                break;
            }
        }
        let Ok(ServiceEvent::ServiceResolved(info)) =
            receiver.recv_timeout(Duration::from_millis(500))
        else {
            continue;
        };
        if !seen.insert(info.get_fullname().to_string()) {
            continue;
        }
        let addrs: Vec<_> = info.get_addresses().iter().collect();
        let Some(ip) = addrs
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| addrs.first())
            .map(|a| a.to_string())
        else {
            continue;
        };
        let prop = |key: &str| {
            info.get_properties()
                .iter()
                .find(|p| p.key() == key)
                .map(|p| p.val_str().to_string())
        };
        let jid = prop("jid").unwrap_or_else(|| {
            info.get_fullname()
                .split("._beocore")
                .next()
                .unwrap_or_default()
                .to_string()
        });
        let speaker = DiscoveredSpeaker {
            hostname: info.get_hostname().trim_end_matches('.').to_string(),
            ip,
            jid,
            name: prop("name"),
            firmware: None,
        };
        if first_match.is_none() && speaker_matches(&speaker, name) {
            first_match = Some(std::time::Instant::now());
        }
        found.push(speaker);
    }

    daemon.shutdown().ok();
    Ok(found)
}

/// Strip a trailing dot and a `.local` suffix and lowercase (hostname comparison key).
fn host_key(h: &str) -> String {
    let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
    h.strip_suffix(".local").map(str::to_string).unwrap_or(h)
}

/// Exact, case-insensitive equality of `name` with the speaker's friendly name,
/// hostname (with or without `.local`) or JID.
fn speaker_matches(s: &DiscoveredSpeaker, name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    s.name
        .as_deref()
        .is_some_and(|n| n.trim().eq_ignore_ascii_case(&lower))
        || host_key(&s.hostname) == host_key(&lower)
        || s.jid.eq_ignore_ascii_case(&lower)
}

/// Pick the one speaker called `name` out of `candidates`.
///
/// A candidate matches only on case-insensitive **equality** with its friendly name
/// (the `name` TXT entry), its mDNS hostname (with or without the `.local` suffix) or
/// its JID — never on a substring. Candidates that are this host's own beo-stream
/// advertisement ([`is_self_advertisement`]) are ignored. Entries with the same JID
/// count once.
///
/// # Errors
///
/// - an empty (or blank) `name`
/// - no match, listing what was found (friendly name, hostname, IP)
/// - several matches, listing every one and recommending `--ip`
pub fn match_speaker_name<'a>(
    candidates: &'a [DiscoveredSpeaker],
    name: &str,
) -> anyhow::Result<&'a DiscoveredSpeaker> {
    let name = name.trim();
    if name.is_empty() {
        anyhow::bail!("--name must not be empty");
    }
    let real: Vec<&DiscoveredSpeaker> = candidates
        .iter()
        .filter(|s| !is_self_advertisement(&s.jid, &s.ip))
        .collect();

    let mut matches: Vec<&DiscoveredSpeaker> = Vec::new();
    for s in real.iter().copied().filter(|s| speaker_matches(s, name)) {
        if !matches.iter().any(|m| m.jid == s.jid) {
            matches.push(s);
        }
    }

    let describe = |s: &DiscoveredSpeaker| {
        format!(
            "{} (hostname {}, ip {})",
            s.name.as_deref().unwrap_or("<no friendly name>"),
            s.hostname,
            s.ip
        )
    };
    match matches.as_slice() {
        [one] => Ok(one),
        [] => {
            let seen = if real.is_empty() {
                "no speakers were found".to_string()
            } else {
                format!(
                    "found: {}",
                    real.iter()
                        .map(|s| describe(s))
                        .collect::<Vec<_>>()
                        .join("; ")
                )
            };
            anyhow::bail!(
                "no speaker named '{}' (an exact, case-insensitive friendly name, hostname or JID is required); {}",
                name,
                seen
            )
        }
        many => anyhow::bail!(
            "'{}' matches {} speakers: {}; use --ip to select one",
            name,
            many.len(),
            many.iter()
                .map(|s| describe(s))
                .collect::<Vec<_>>()
                .join("; ")
        ),
    }
}

/// A B&O speaker discovered on the local network via mDNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredSpeaker {
    /// mDNS hostname with the trailing dot stripped (e.g. `Beosound-Level-....local`).
    pub hostname: String,
    /// IPv4 address as a string.
    pub ip: String,
    /// The speaker's JID (the `_beocore._tcp` service instance name).
    pub jid: String,
    /// User-set friendly name (the `name` TXT entry of `_beocore._tcp`), when advertised.
    pub name: Option<String>,
    /// Firmware version (the `fv` TXT entry of `_bangolufsen._tcp`), when known.
    pub firmware: Option<String>,
}

/// One resolved `avahi-browse -rpt` record (a single service instance on one interface).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvahiRecord {
    /// Service instance name, unescaped (for `_beocore._tcp` this is the speaker's JID).
    pub instance: String,
    /// mDNS hostname with the trailing dot stripped.
    pub hostname: String,
    /// IPv4 address as a string.
    pub ip: String,
    /// Service port.
    pub port: u16,
    /// TXT entries as `(key, value)` pairs, unescaped, in advertised order.
    pub txt: Vec<(String, String)>,
}

impl AvahiRecord {
    /// Value of the first TXT entry named `key`, if present.
    pub fn txt_value(&self, key: &str) -> Option<&str> {
        self.txt
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// Parse the stdout of `avahi-browse -rpt <type>` into resolved IPv4 records.
///
/// Resolved records start with `=` and are `;`-separated:
/// `=;iface;proto;name;type;domain;host;addr;port;"k=v" "k=v" ...`. Lines that
/// start with `+` (unresolved announcements), IPv6 records (one record exists per
/// protocol; IPv4 matches the scan's address preference) and malformed lines are
/// ignored. Instance, hostname and TXT entries are unescaped with
/// [`avahi_unescape`]. The TXT part is everything after the ninth `;`, so a `;`
/// inside a TXT value does not split the entry.
pub fn parse_avahi_browse(stdout: &str) -> Vec<AvahiRecord> {
    let mut records = Vec::new();
    for line in stdout.lines() {
        if !line.starts_with('=') {
            continue;
        }
        let f: Vec<&str> = line.splitn(10, ';').collect();
        if f.len() < 9 || f[2] != "IPv4" {
            continue;
        }
        let instance = avahi_unescape(f[3]);
        let hostname = avahi_unescape(f[6]).trim_end_matches('.').to_string();
        let ip = f[7].to_string();
        if ip.is_empty() || instance.is_empty() {
            continue;
        }
        let port = f[8].parse::<u16>().unwrap_or(0);
        let txt = f.get(9).map(|t| parse_txt_entries(t)).unwrap_or_default();
        records.push(AvahiRecord {
            instance,
            hostname,
            ip,
            port,
            txt,
        });
    }
    records
}

/// Tokenise the TXT part of an `avahi-browse -p` line: space-separated double-quoted
/// strings, each unescaped and split at the first `=`.
fn parse_txt_entries(txt: &str) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    let b = txt.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'"' {
            i += 1;
            continue;
        }
        i += 1;
        let start = i;
        while i < b.len() && b[i] != b'"' {
            // A backslash escapes the next byte (`\"`, `\\`); `\DDD` is covered by
            // skipping only the backslash and its first following byte.
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 1;
            }
            i += 1;
        }
        let raw = &txt[start..i.min(b.len())];
        i += 1; // closing quote
        let token = avahi_unescape(raw);
        match token.split_once('=') {
            Some((k, v)) => entries.push((k.to_string(), v.to_string())),
            None => entries.push((token, String::new())),
        }
    }
    entries
}

/// Run `cmd` with piped stdout and kill it if it is still running after `timeout`.
///
/// Returns `None` when the program cannot be spawned or the timeout elapsed (the
/// child is killed and reaped first). stdout is drained on a helper thread so a
/// chatty child cannot block on a full pipe while we poll.
fn run_with_timeout(mut cmd: Command, timeout: Duration) -> Option<std::process::Output> {
    use std::io::Read as _;

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });

    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(_) => break None,
        }
        if std::time::Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    match status {
        Some(status) => Some(std::process::Output {
            status,
            stdout: reader.join().unwrap_or_default(),
            stderr: Vec::new(),
        }),
        None => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            None
        }
    }
}

/// Browse `service_type` with `avahi-browse -rpt` and return its resolved IPv4 records.
///
/// `avahi-browse` asks the running avahi-daemon. On 2026-11-29 the in-process mdns-sd
/// browse reported no speakers on a Linux host running avahi-daemon while this
/// command listed every B&O device; the cause was not investigated (see
/// docs/mdns-services.md, "Platform Limitation"). A missing binary, a failed spawn
/// or an elapsed `timeout` all give an empty vector, so callers on hosts without
/// avahi (for example macOS) simply see no results.
pub fn avahi_browse(service_type: &str, timeout: Duration) -> Vec<AvahiRecord> {
    // -r resolve addresses, -p parseable output, -t terminate after the cache dump.
    let mut cmd = Command::new("avahi-browse");
    cmd.args(["-rpt", service_type]);
    match run_with_timeout(cmd, timeout) {
        Some(output) => parse_avahi_browse(&String::from_utf8_lossy(&output.stdout)),
        None => Vec::new(),
    }
}

/// Discover `_beocore._tcp` speakers by shelling out to `avahi-browse`.
///
/// This is the discovery path that worked on Linux hosts running `avahi-daemon`:
/// on 2026-11-29 `beo-discover scan` (in-process `mdns-sd` browse) reported no
/// speakers on such a host while `avahi-browse` listed every B&O device, and
/// the cause was not investigated (see docs/mdns-services.md, "Platform Limitation").
/// `avahi-browse` asks the running daemon instead. This mirrors how advertising
/// prefers `avahi-publish-service`.
///
/// Bounded by a 5 second timeout. Returns an empty vector if `avahi-browse` is not
/// installed, the daemon is not running, it timed out, or no speakers are found.
pub fn avahi_browse_beocore() -> Vec<DiscoveredSpeaker> {
    let mut seen = HashSet::new();
    let mut speakers = Vec::new();
    for r in avahi_browse("_beocore._tcp", Duration::from_secs(5)) {
        if seen.insert(r.instance.clone()) {
            let name = r.txt_value("name").map(str::to_string);
            let firmware = r.txt_value("fv").map(str::to_string);
            speakers.push(DiscoveredSpeaker {
                hostname: r.hostname,
                ip: r.ip,
                jid: r.instance,
                name,
                firmware,
            });
        }
    }
    speakers
}

/// Firmware version advertised by one speaker's `_bangolufsen._tcp` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareInfo {
    /// mDNS hostname (shared with the speaker's `_beocore._tcp` record).
    pub hostname: String,
    /// IPv4 address of the record.
    pub ip: String,
    /// The `fv` TXT value.
    pub firmware: String,
}

/// Collect a [`FirmwareInfo`] for every record that carries a non-empty `fv` TXT value.
pub fn firmware_from_records(records: &[AvahiRecord]) -> Vec<FirmwareInfo> {
    records
        .iter()
        .filter_map(|r| {
            let fv = r.txt_value("fv").filter(|v| !v.is_empty())?;
            Some(FirmwareInfo {
                hostname: r.hostname.clone(),
                ip: r.ip.clone(),
                firmware: fv.to_string(),
            })
        })
        .collect()
}

/// Fill [`DiscoveredSpeaker::firmware`] from `fw`.
///
/// A speaker's `_beocore._tcp` and `_bangolufsen._tcp` records share the hostname and
/// the address. Match on the hostname first (case-insensitive, trailing dot ignored),
/// then fall back to an equal IP. Unmatched speakers keep their current value.
pub fn attach_firmware(speakers: &mut [DiscoveredSpeaker], fw: &[FirmwareInfo]) {
    fn norm(h: &str) -> String {
        h.trim_end_matches('.').to_ascii_lowercase()
    }
    for s in speakers.iter_mut() {
        let host = norm(&s.hostname);
        let found = fw
            .iter()
            .find(|f| norm(&f.hostname) == host)
            .or_else(|| fw.iter().find(|f| f.ip == s.ip));
        if let Some(f) = found {
            s.firmware = Some(f.firmware.clone());
        }
    }
}

/// True when a discovered `_beocore._tcp` entry is this host's own advertisement.
///
/// A running `beo-stream` advertises `_beocore._tcp` with a synthetic JID (the `9999.`
/// prefix from `generate_jid`) that resolves to this machine or to loopback. A
/// discovery tool must never list or select itself as a speaker.
pub fn is_self_advertisement(jid: &str, ip: &str) -> bool {
    jid.starts_with("9999.") || ip.starts_with("127.") || ip == "::1"
}

/// Unescape an `avahi-browse -p` field.
///
/// avahi escapes special bytes two ways: `\<char>` for a literal character
/// (`\.` → `.`, `\\` → `\`) and `\DDD` (three decimal digits) for an arbitrary
/// byte (`\064` → `@`, `\032` → space). Both must be handled.
fn avahi_unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1].is_ascii_digit()
            && b[i + 2].is_ascii_digit()
            && b[i + 3].is_ascii_digit()
        {
            let n = (b[i + 1] - b'0') as u16 * 100
                + (b[i + 2] - b'0') as u16 * 10
                + (b[i + 3] - b'0') as u16;
            out.push(n as u8);
            i += 4;
        } else if b[i] == b'\\' && i + 1 < b.len() {
            out.push(b[i + 1]);
            i += 2;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ── LC3plus HR encoder ────────────────────────────────────────────────────────

/// The LC3plus HR mono encoder now lives in `beo_mozart::codec`; this re-export keeps the
/// old path.
#[cfg(feature = "codec-lc3plus")]
pub use beo_mozart::codec::Lc3PlusEncoder;

// ── Progress line ─────────────────────────────────────────────────────────────

/// Set while a `\r` progress line is the last thing on stderr (no trailing newline).
static PROGRESS_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// ANSI sequence written before a log line: carriage return plus "erase entire line".
const CLEAR_LINE: &[u8] = b"\r\x1b[2K";

/// `true` when stderr is an interactive terminal.
///
/// Used to choose between the in-place `\r` progress line (terminal) and plain
/// newline-terminated status lines (redirected to a file or pipe).
pub fn stderr_is_terminal() -> bool {
    use std::io::IsTerminal as _;
    std::io::stderr().is_terminal()
}

/// Format the progress text (without any carriage return or newline).
///
/// `{label}: HH:MM:SS  {pkt_count} pkts  {error_count} errors  ^C to stop`
fn format_progress(
    label: &str,
    elapsed: std::time::Duration,
    pkt_count: u64,
    error_count: u64,
) -> String {
    let total_secs = elapsed.as_secs();
    let h = total_secs / 3600;
    let m = (total_secs % 3600) / 60;
    let s = total_secs % 60;
    format!(
        "{}: {:02}:{:02}:{:02}  {} pkts  {} errors  ^C to stop",
        label, h, m, s, pkt_count, error_count
    )
}

/// Write a single-line progress indicator to stderr.
///
/// Uses `\r` to overwrite the current line. Format:
/// `{label}: HH:MM:SS  {pkt_count} pkts  {error_count} errors  ^C to stop`
///
/// Marks the line as active so that [`ProgressClearingWriter`] and
/// [`finish_progress_line`] know it has to be cleared or terminated. Only call this
/// when stderr is a terminal ([`stderr_is_terminal`]); otherwise use
/// [`progress_status_line`].
pub fn progress_line(label: &str, elapsed: std::time::Duration, pkt_count: u64, error_count: u64) {
    use std::io::Write as _;
    PROGRESS_ACTIVE.store(true, std::sync::atomic::Ordering::SeqCst);
    eprint!(
        "\r{}",
        format_progress(label, elapsed, pkt_count, error_count)
    );
    std::io::stderr().flush().ok();
}

/// Print the same text as [`progress_line`] as a normal newline-terminated line.
///
/// For stderr that is not a terminal (log files, pipes): no carriage return is
/// written, so the output stays readable in a file.
pub fn progress_status_line(
    label: &str,
    elapsed: std::time::Duration,
    pkt_count: u64,
    error_count: u64,
) {
    eprintln!(
        "{}",
        format_progress(label, elapsed, pkt_count, error_count)
    );
}

/// Terminate the progress line, if one is showing, so the next message starts on a
/// fresh line. A no-op when no progress line is active.
pub fn finish_progress_line() {
    finish_progress_line_on(&PROGRESS_ACTIVE, &mut std::io::stderr());
}

fn finish_progress_line_on<W: std::io::Write>(active: &std::sync::atomic::AtomicBool, out: &mut W) {
    if active.swap(false, std::sync::atomic::Ordering::SeqCst) {
        let _ = out.write_all(b"\n");
        let _ = out.flush();
    }
}

/// Writer that clears an active progress line before a log message is written.
///
/// With `tty` set and the progress line active it first writes `\r` plus the ANSI
/// erase-line sequence and clears the active flag, so the log message lands on its own
/// line and the next progress tick redraws below it. Without a terminal it passes bytes
/// through untouched.
pub struct ClearingWriter<'a, W: std::io::Write> {
    inner: W,
    tty: bool,
    active: &'a std::sync::atomic::AtomicBool,
}

impl<W: std::io::Write> std::io::Write for ClearingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.tty && self.active.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.inner.write_all(CLEAR_LINE)?;
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// `tracing_subscriber` writer factory that keeps log lines from landing in the middle
/// of the `\r` progress line.
///
/// Pass it to `tracing_subscriber::fmt().with_writer(...)`. Whether stderr is a terminal
/// is decided once, in [`ProgressClearingWriter::stderr`].
#[derive(Debug, Clone, Copy)]
pub struct ProgressClearingWriter {
    tty: bool,
}

impl ProgressClearingWriter {
    /// Writer factory for the process's stderr.
    pub fn stderr() -> Self {
        Self {
            tty: stderr_is_terminal(),
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ProgressClearingWriter {
    type Writer = ClearingWriter<'static, std::io::Stderr>;

    fn make_writer(&'a self) -> Self::Writer {
        ClearingWriter {
            inner: std::io::stderr(),
            tty: self.tty,
            active: &PROGRESS_ACTIVE,
        }
    }
}

// ── mDNS advertising ──────────────────────────────────────────────────────────
//
// Deprecated shims. The avahi publisher, its start-up sweep and its exit handling
// live in `beo_mozart::mdns` since 0.2.1; beo-stream calls the library directly.

/// Handle returned by [`advertise_mdns`] that keeps the chosen mDNS strategy alive.
///
/// Deprecated: [`advertise_mdns`] now returns [`MdnsHandle::Library`] wrapping a
/// [`beo_mozart::mdns::MdnsAdvertisement`], which withdraws the services with either
/// backend on drop. Use `beo_mozart::mdns::advertise_services_with` and keep the
/// `MdnsAdvertisement` instead.
///
/// Dropping this handle stops mDNS advertisement:
/// - [`MdnsHandle::Avahi`] — sends SIGTERM to every child in the vector (so an
///   avahi-publish-service child withdraws its entry group), waits up to 500 ms, then
///   kills and reaps whatever is left. No zombie remains. Nothing in beo-tools creates
///   this variant any more.
/// - [`MdnsHandle::Library`] — drops the [`beo_mozart::mdns::MdnsAdvertisement`], which
///   withdraws the services (avahi publishers terminated, or mdns-sd goodbyes).
#[deprecated(
    since = "0.2.1",
    note = "use beo_mozart::mdns::advertise_services_with and keep the MdnsAdvertisement"
)]
pub enum MdnsHandle {
    /// Child processes that are terminated and reaped on drop.
    Avahi(Vec<std::process::Child>),
    /// The library's advertisement guard. Dropping it withdraws the services.
    Library(beo_mozart::mdns::MdnsAdvertisement),
}

#[allow(deprecated)]
impl Drop for MdnsHandle {
    fn drop(&mut self) {
        match self {
            MdnsHandle::Avahi(children) => terminate_and_reap(children),
            MdnsHandle::Library(_advertisement) => {
                // Nothing to do here: the field is dropped right after this body runs
                // and `MdnsAdvertisement::drop` withdraws the services.
            }
        }
    }
}

/// Grace period between SIGTERM and SIGKILL for [`MdnsHandle::Avahi`] children.
const CHILD_TERM_GRACE: Duration = Duration::from_millis(500);

/// Send SIGTERM to `pid` via `kill -TERM <pid>` (argv only, no shell).
///
/// Returns the failure description when the command could not run or reported failure.
fn send_sigterm(pid: u32) -> Result<(), String> {
    match Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("kill exited with {status}")),
        Err(e) => Err(e.to_string()),
    }
}

/// Terminate and reap child processes: SIGTERM, up to [`CHILD_TERM_GRACE`] of polling,
/// then `Child::kill` and `wait`. Children that already exited are only reaped, never
/// signalled (their pid could have been reused).
fn terminate_and_reap(children: &mut [std::process::Child]) {
    let mut alive = Vec::new();
    for (i, child) in children.iter_mut().enumerate() {
        if matches!(child.try_wait(), Ok(None)) {
            let _ = send_sigterm(child.id());
            alive.push(i);
        }
    }
    let deadline = std::time::Instant::now() + CHILD_TERM_GRACE;
    while !alive.is_empty() && std::time::Instant::now() < deadline {
        alive.retain(|&i| matches!(children[i].try_wait(), Ok(None)));
        if !alive.is_empty() {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    for i in alive {
        let _ = children[i].kill();
        let _ = children[i].wait();
    }
}

/// Terminate this user's left-over `avahi-publish-service` processes for `our_name`.
///
/// Deprecated shim: delegates to `beo_mozart::mdns::sweep_stale_publishers`, which
/// spares the publishers of any running program that uses the library (they carry
/// `BEO_MOZART_AVAHI_OWNER=<pid>`) and keeps the old parent-name rule for unmarked
/// publishers of beo-stream before 0.2.1. Returns the number of processes signalled;
/// always `0` on non-Linux hosts.
#[deprecated(since = "0.2.1", note = "use beo_mozart::mdns::sweep_stale_publishers")]
pub fn sweep_stale_advertisers(our_name: &str) -> usize {
    beo_mozart::mdns::sweep_stale_publishers(our_name)
}

/// Advertise the two mDNS services the library advertises for Beolink Multiroom
/// participation (whether a speaker needs both is untested, see
/// `docs/mdns-services.md`).
///
/// Deprecated shim: calls `beo_mozart::mdns::advertise_services_with` with
/// `MdnsBackend::Auto` (which sweeps stale publishers, then uses
/// avahi-publish-service when it is on PATH and avahi-daemon is reachable, and the
/// mdns-sd responder otherwise) and returns the result as [`MdnsHandle::Library`].
/// Every beo-stream hardware run before 2026-12-01 used the avahi path, as
/// `docs/mdns-services.md` states.
///
/// # Returns
///
/// An [`MdnsHandle`] that must be kept alive (bound to a variable) for as long as
/// mDNS advertisement is required. When the handle is dropped, advertisement stops.
#[deprecated(
    since = "0.2.1",
    note = "use beo_mozart::mdns::advertise_services_with(jid, name, MdnsBackend::Auto)"
)]
#[allow(deprecated)]
pub fn advertise_mdns(our_jid: &str, our_name: &str) -> anyhow::Result<MdnsHandle> {
    let advertisement = beo_mozart::mdns::advertise_services_with(
        our_jid,
        our_name,
        beo_mozart::mdns::MdnsBackend::Auto,
    )
    .map_err(|e| anyhow::anyhow!("mDNS advertising failed: {}", e))?;
    Ok(MdnsHandle::Library(advertisement))
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {

    // ── Closed-pipe handling ─────────────────────────────────────────────────

    #[test]
    fn quiet_on_broken_pipe_swallows_broken_pipe() {
        let e = anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        assert!(super::quiet_on_broken_pipe(Err(e)).is_ok());
    }

    #[test]
    fn quiet_on_broken_pipe_keeps_other_errors() {
        let e = anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert!(super::quiet_on_broken_pipe(Err(e)).is_err());
    }

    #[test]
    fn quiet_on_broken_pipe_finds_wrapped_broken_pipe() {
        use anyhow::Context as _;
        let e = anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            .context("writing the record");
        assert!(super::is_broken_pipe(&e));
        assert!(super::quiet_on_broken_pipe(Err(e)).is_ok());
        let other = Err::<(), _>(std::io::Error::from(std::io::ErrorKind::NotFound))
            .context("writing the record")
            .unwrap_err();
        assert!(!super::is_broken_pipe(&other));
    }

    #[test]
    fn quiet_on_broken_pipe_passes_ok() {
        assert!(super::quiet_on_broken_pipe(Ok(())).is_ok());
    }

    // ── Terminal-aware progress ──────────────────────────────────────────────

    #[test]
    fn test_progress_clearing_writer_prefixes_clear_sequence_when_tty_and_active() {
        use std::io::Write as _;
        use std::sync::atomic::{AtomicBool, Ordering};

        let active = AtomicBool::new(true);
        let mut sink: Vec<u8> = Vec::new();
        {
            let mut w = super::ClearingWriter {
                inner: &mut sink,
                tty: true,
                active: &active,
            };
            w.write_all(b"log\n").unwrap();
            w.write_all(b"second\n").unwrap();
        }
        assert_eq!(sink, b"\r\x1b[2Klog\nsecond\n");
        assert!(
            !active.load(Ordering::SeqCst),
            "flag must be cleared by the clear"
        );
    }

    #[test]
    fn test_progress_clearing_writer_passes_through_when_not_tty() {
        use std::io::Write as _;
        use std::sync::atomic::{AtomicBool, Ordering};

        let active = AtomicBool::new(true);
        let mut sink: Vec<u8> = Vec::new();
        {
            let mut w = super::ClearingWriter {
                inner: &mut sink,
                tty: false,
                active: &active,
            };
            w.write_all(b"log\n").unwrap();
        }
        assert_eq!(sink, b"log\n");
        assert!(
            active.load(Ordering::SeqCst),
            "non-tty writer must not touch the flag"
        );

        // A tty writer with no active progress line also writes exactly the log bytes.
        let idle = AtomicBool::new(false);
        let mut sink2: Vec<u8> = Vec::new();
        {
            let mut w = super::ClearingWriter {
                inner: &mut sink2,
                tty: true,
                active: &idle,
            };
            w.write_all(b"log\n").unwrap();
        }
        assert_eq!(sink2, b"log\n");
    }

    #[test]
    fn test_finish_progress_line_clears_active_flag() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let active = AtomicBool::new(true);
        let mut sink: Vec<u8> = Vec::new();
        super::finish_progress_line_on(&active, &mut sink);
        assert_eq!(sink, b"\n");
        assert!(!active.load(Ordering::SeqCst));

        // Idempotent: a second finish writes nothing.
        super::finish_progress_line_on(&active, &mut sink);
        assert_eq!(sink, b"\n");
    }

    #[test]
    fn test_format_progress_keeps_d17_format() {
        let text = super::format_progress("Streaming", std::time::Duration::from_secs(83), 8302, 0);
        assert_eq!(text, "Streaming: 00:01:23  8302 pkts  0 errors  ^C to stop");
    }
    #[allow(deprecated)]
    use super::MdnsHandle;
    use super::{
        attach_firmware, avahi_unescape, firmware_from_records, is_self_advertisement,
        match_speaker_name, parse_avahi_browse, resolve_speaker_ip, DiscoveredSpeaker,
        FirmwareInfo,
    };

    #[cfg(feature = "codec-lc3plus")]
    use super::Lc3PlusEncoder;

    #[test]
    fn test_avahi_unescape_decimal_and_char() {
        // '.' is escaped as `\.`, '@' as the decimal `\064`.
        assert_eq!(
            avahi_unescape("6476\\.0000001\\.12345678\\064products\\.bang-olufsen\\.com"),
            "6476.0000001.12345678@products.bang-olufsen.com"
        );
        // Decimal space escape and a literal backslash.
        assert_eq!(avahi_unescape("a\\032b"), "a b");
        assert_eq!(avahi_unescape("a\\\\b"), "a\\b");
        // No escapes pass through unchanged.
        assert_eq!(avahi_unescape("plain-text"), "plain-text");
        // A trailing lone backslash is preserved rather than panicking.
        assert_eq!(avahi_unescape("x\\"), "x\\");
    }

    const FIXTURE_BANGOLUFSEN: &str = "=;wlan0;IPv4;Beosound-Level-12345678;_bangolufsen._tcp;local;Beosound-Level-12345678.local;192.168.1.10;80;\"wa=00:00:00:00:00:01\" \"tn=6476\" \"sr=s\" \"sn=12345678\" \"fv=6.5.0.26\" \"fn=Lounge\" \"fb=rel\" \"bu=/api/v1/\"";
    const FIXTURE_BEOCORE: &str = "=;wlan0;IPv4;6476\\.0000001\\.12345678\\064products\\.bang-olufsen\\.com;_beocore._tcp;local;Beosound-Level-12345678.local;192.168.1.10;5222;\"ver=abc\" \"txtvers=1\" \"node=beocore\" \"name=Lounge\" \"jid=6476.0000001.12345678@products.bang-olufsen.com\" \"hash=sha-1\"";

    #[test]
    fn test_parse_avahi_browse_extracts_txt_and_firmware() {
        let stdout = format!(
            "+;wlan0;IPv4;Beosound-Level-12345678;_bangolufsen._tcp;local\n\
             {FIXTURE_BANGOLUFSEN}\n\
             =;wlan0;IPv6;Beosound-Level-12345678;_bangolufsen._tcp;local;Beosound-Level-12345678.local;fe80::1;80;\"fv=9.9.9.9\"\n\
             {FIXTURE_BEOCORE}\n"
        );
        let records = parse_avahi_browse(&stdout);
        assert_eq!(
            records.len(),
            2,
            "'+' and IPv6 lines must be ignored: {records:?}"
        );

        let bo = &records[0];
        assert_eq!(bo.instance, "Beosound-Level-12345678");
        assert_eq!(bo.hostname, "Beosound-Level-12345678.local");
        assert_eq!(bo.ip, "192.168.1.10");
        assert_eq!(bo.port, 80);
        assert_eq!(bo.txt_value("fv"), Some("6.5.0.26"));
        assert_eq!(bo.txt_value("fn"), Some("Lounge"));
        assert_eq!(bo.txt_value("bu"), Some("/api/v1/"));
        assert_eq!(bo.txt_value("missing"), None);

        let core = &records[1];
        assert_eq!(
            core.instance,
            "6476.0000001.12345678@products.bang-olufsen.com"
        );
        assert_eq!(core.port, 5222);
        assert_eq!(core.txt_value("name"), Some("Lounge"));
        assert_eq!(
            core.txt_value("jid"),
            Some("6476.0000001.12345678@products.bang-olufsen.com")
        );
    }

    #[test]
    fn test_parse_avahi_browse_txt_with_semicolon_and_escapes() {
        let line = "=;eth0;IPv4;X;_t._tcp;local;h.local;10.0.0.1;1;\"a=b;c\" \"q=say \\\"hi\\\"\" \"sp=a\\032b\" \"flag\"";
        let r = &parse_avahi_browse(line)[0];
        assert_eq!(r.txt_value("a"), Some("b;c"));
        assert_eq!(r.txt_value("q"), Some("say \"hi\""));
        assert_eq!(r.txt_value("sp"), Some("a b"));
        assert_eq!(r.txt_value("flag"), Some(""));
    }

    fn speaker(hostname: &str, ip: &str) -> DiscoveredSpeaker {
        DiscoveredSpeaker {
            hostname: hostname.to_string(),
            ip: ip.to_string(),
            jid: format!("6476.0000001.{ip}@products.bang-olufsen.com"),
            name: None,
            firmware: None,
        }
    }

    #[test]
    fn test_attach_firmware_matches_by_hostname_then_ip() {
        let mut speakers = vec![
            speaker("Beosound-Level-12345678.local", "192.168.1.10"),
            speaker("other-host.local", "192.168.1.20"),
            speaker("lonely.local", "192.168.1.30"),
        ];
        let fw = vec![
            FirmwareInfo {
                hostname: "beosound-level-12345678.LOCAL.".to_string(),
                ip: "10.9.9.9".to_string(),
                firmware: "6.5.0.26".to_string(),
            },
            FirmwareInfo {
                hostname: "different.local".to_string(),
                ip: "192.168.1.20".to_string(),
                firmware: "6.2.0.44".to_string(),
            },
        ];
        attach_firmware(&mut speakers, &fw);
        assert_eq!(speakers[0].firmware.as_deref(), Some("6.5.0.26"));
        assert_eq!(speakers[1].firmware.as_deref(), Some("6.2.0.44"));
        assert_eq!(speakers[2].firmware, None);
    }

    #[test]
    fn test_firmware_from_records_skips_records_without_fv() {
        let stdout = format!("{FIXTURE_BANGOLUFSEN}\n{FIXTURE_BEOCORE}\n");
        let fw = firmware_from_records(&parse_avahi_browse(&stdout));
        assert_eq!(fw.len(), 1);
        assert_eq!(fw[0].firmware, "6.5.0.26");
        assert_eq!(fw[0].hostname, "Beosound-Level-12345678.local");
        assert_eq!(fw[0].ip, "192.168.1.10");
    }

    fn named(name: &str, hostname: &str, ip: &str, jid: &str) -> DiscoveredSpeaker {
        DiscoveredSpeaker {
            hostname: hostname.to_string(),
            ip: ip.to_string(),
            jid: jid.to_string(),
            name: Some(name.to_string()),
            firmware: None,
        }
    }

    fn level_and_emerge() -> Vec<DiscoveredSpeaker> {
        vec![
            named(
                "Lounge",
                "Beosound-Level-12345678.local",
                "192.168.1.10",
                "6476.0000001.12345678@products.bang-olufsen.com",
            ),
            named(
                "Study",
                "Beosound-Emerge-87654321.local",
                "192.168.1.20",
                "2738.0000001.87654321@products.bang-olufsen.com",
            ),
        ]
    }

    #[test]
    fn test_match_speaker_name_exact_friendly_name() {
        let c = level_and_emerge();
        assert_eq!(match_speaker_name(&c, "Lounge").unwrap().ip, "192.168.1.10");
        assert_eq!(
            match_speaker_name(&c, "  Study ").unwrap().ip,
            "192.168.1.20"
        );
    }

    #[test]
    fn test_match_speaker_name_is_case_insensitive() {
        let c = level_and_emerge();
        assert_eq!(match_speaker_name(&c, "lounge").unwrap().ip, "192.168.1.10");
        assert_eq!(match_speaker_name(&c, "LOUNGE").unwrap().ip, "192.168.1.10");
    }

    #[test]
    fn test_match_speaker_name_accepts_hostname_with_or_without_local() {
        let c = level_and_emerge();
        for n in [
            "Beosound-Level-12345678",
            "beosound-level-12345678.LOCAL",
            "Beosound-Level-12345678.local.",
            "6476.0000001.12345678@products.bang-olufsen.com",
        ] {
            assert_eq!(match_speaker_name(&c, n).unwrap().ip, "192.168.1.10", "{n}");
        }
    }

    #[test]
    fn test_match_speaker_name_rejects_substring() {
        let c = level_and_emerge();
        for n in ["Level", "Beosound", "6476", "Class", "lass"] {
            let err = match_speaker_name(&c, n).unwrap_err().to_string();
            assert!(err.contains("no speaker named"), "{n}: {err}");
        }
    }

    #[test]
    fn test_match_speaker_name_ambiguous_lists_candidates() {
        let c = vec![
            named(
                "Kitchen",
                "Beosound-Level-11111111.local",
                "192.168.1.11",
                "6476.0.11111111@p",
            ),
            named(
                "kitchen",
                "Beosound-Emerge-22222222.local",
                "192.168.1.22",
                "2738.0.22222222@p",
            ),
        ];
        let err = match_speaker_name(&c, "Kitchen").unwrap_err().to_string();
        assert!(err.contains("Beosound-Level-11111111.local"), "{err}");
        assert!(err.contains("Beosound-Emerge-22222222.local"), "{err}");
        assert!(err.contains("--ip"), "{err}");
    }

    #[test]
    fn test_match_speaker_name_same_jid_counts_once() {
        let a = named("Kitchen", "k.local", "192.168.1.11", "6476.0.1@p");
        let c = vec![a.clone(), a];
        assert_eq!(
            match_speaker_name(&c, "Kitchen").unwrap().ip,
            "192.168.1.11"
        );
    }

    #[test]
    fn test_match_speaker_name_rejects_empty() {
        let c = level_and_emerge();
        for n in ["", "   "] {
            let err = match_speaker_name(&c, n).unwrap_err().to_string();
            assert!(err.contains("empty"), "{err}");
        }
    }

    #[test]
    fn test_match_speaker_name_excludes_self_advertisement() {
        let c = vec![named(
            "beo-stream",
            "myhost.local",
            "192.168.1.99",
            "9999.0000001.12345678@products.bang-olufsen.com",
        )];
        let err = match_speaker_name(&c, "beo-stream")
            .unwrap_err()
            .to_string();
        assert!(err.contains("no speaker named"), "{err}");
        let lo = vec![named("Loop", "lo.local", "127.0.0.1", "6476.0.1@p")];
        assert!(match_speaker_name(&lo, "Loop").is_err());
    }

    #[test]
    fn test_is_self_advertisement() {
        assert!(is_self_advertisement(
            "9999.0000001.12345678@products.bang-olufsen.com",
            "192.168.1.5"
        ));
        assert!(is_self_advertisement("6476.0.1@p", "127.0.0.1"));
        assert!(is_self_advertisement("6476.0.1@p", "::1"));
        assert!(!is_self_advertisement(
            "6476.0000001.12345678@products.bang-olufsen.com",
            "192.168.1.10"
        ));
    }

    #[tokio::test]
    async fn test_resolve_speaker_ip_rejects_blank_name_without_discovery() {
        let res = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            resolve_speaker_ip(None, Some("   ")),
        )
        .await
        .expect("blank name must be rejected before any discovery starts");
        let err = res.unwrap_err().to_string();
        assert!(err.contains("empty"), "{err}");
    }

    #[cfg(target_os = "linux")]
    fn proc_gone(pid: u32, within: std::time::Duration) -> bool {
        let end = std::time::Instant::now() + within;
        while std::time::Instant::now() < end {
            if !std::path::Path::new(&format!("/proc/{pid}")).exists() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        !std::path::Path::new(&format!("/proc/{pid}")).exists()
    }

    #[cfg(target_os = "linux")]
    fn spawn_sleep(secs: &str) -> std::process::Child {
        std::process::Command::new("sleep")
            .arg(secs)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("failed to spawn sleep — required for this test")
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[allow(deprecated)]
    fn test_mdns_handle_drop_reaps_children() {
        let child = spawn_sleep("300");
        let pid = child.id();
        drop(MdnsHandle::Avahi(vec![child]));
        assert!(
            proc_gone(pid, std::time::Duration::from_secs(1)),
            "pid {pid} still has a /proc entry after drop (zombie or alive)"
        );
    }

    /// Verify that dropping `MdnsHandle::Avahi` kills the child processes.
    ///
    /// Spawns a harmless `sleep 300` process, wraps it in `MdnsHandle::Avahi`,
    /// drops the handle, then checks the process has been killed by reading
    /// `/proc/{pid}/status` — a Zombie state counts as terminated for our purposes
    /// since the process is no longer running.
    ///
    /// On Linux, after `kill()` the child becomes a Zombie (Z state) until the
    /// parent calls `wait()`. We check for both "no proc entry" (waited) and
    /// "Zombie" state (killed, awaiting wait).
    #[test]
    #[allow(deprecated)]
    fn test_mdns_handle_avahi_drop_kills_children() {
        let child = std::process::Command::new("sleep")
            .arg("300")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("failed to spawn sleep — required for this test");

        let pid = child.id();
        let handle = MdnsHandle::Avahi(vec![child]);

        // Confirm the process is alive before drop. Under load a freshly spawned child can
        // still be in D (uninterruptible wait, e.g. while exec pages in the binary), so any
        // live state counts: S, R or D.
        let status_before =
            std::fs::read_to_string(format!("/proc/{}/status", pid)).unwrap_or_default();
        assert!(
            status_before.contains("State:\tS")
                || status_before.contains("State:\tR")
                || status_before.contains("State:\tD"),
            "sleep process (pid={}) should be alive (S, R or D) before drop, got: {}",
            pid,
            status_before
                .lines()
                .find(|l| l.starts_with("State:"))
                .unwrap_or("(no state line)")
        );

        // Drop the handle — this should kill the child.
        drop(handle);

        // After kill(), the process is either:
        // - Gone entirely (no /proc entry) — if something else waited for it
        // - A Zombie (Z state) — killed but not yet waited on
        // Either way it is no longer running, which is what we verify. Poll for up to 2 s
        // instead of a fixed short sleep, so a loaded machine does not fail the test.
        let running = |st: &str| {
            st.contains("State:\tS") || st.contains("State:\tR") || st.contains("State:\tD")
        };
        let mut status_after = String::new();
        for _ in 0..40 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            status_after =
                std::fs::read_to_string(format!("/proc/{}/status", pid)).unwrap_or_default();
            if !running(&status_after) {
                break;
            }
        }
        let is_still_running = running(&status_after);
        assert!(
            !is_still_running,
            "sleep process (pid={}) should not be running after MdnsHandle::Avahi drop; state: {}",
            pid,
            status_after
                .lines()
                .find(|l| l.starts_with("State:"))
                .unwrap_or("(process gone)")
        );
    }

    /// Verify the LC3plus encoder can be created and successfully encodes 480 zero
    /// samples, producing a 156-byte output frame.
    ///
    /// Even silence is encoded into a valid LC3 bitstream (not all zeros).
    #[cfg(feature = "codec-lc3plus")]
    #[test]
    fn test_lc3plus_encoder_creates_and_encodes() {
        let mut enc = Lc3PlusEncoder::new();

        // 480 zero samples = 10 ms silence at 48 kHz mono
        let samples = vec![0i16; 480];
        let output = enc.encode(&samples);

        assert_eq!(
            output.len(),
            Lc3PlusEncoder::FRAME_BYTES,
            "encoded output must be exactly {} bytes, got {}",
            Lc3PlusEncoder::FRAME_BYTES,
            output.len(),
        );
        // LC3 bitstream for silence is not all zeros — the codec writes header bits
        // and spectral data regardless of input level.
        assert!(
            output.iter().any(|&b| b != 0),
            "encoded LC3plus frame must not be all-zero bytes (codec always writes bitstream structure)"
        );
    }
}
