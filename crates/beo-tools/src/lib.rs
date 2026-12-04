//! Shared utilities for beo-tools CLI binaries.
//!
//! Provides speaker resolution (--ip / --name flags), LC3plus HR audio encoding,
//! progress line formatting, and mDNS advertising used across all four beo-tools binaries.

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

/// Safe wrapper around the liblc3 LC3plus High-Resolution encoder.
///
/// Initialises a single-channel (mono) encoder at 48 kHz with 10 ms frames.
/// Each call to [`Lc3PlusEncoder::encode`] converts 480 PCM i16 samples into a
/// 156-byte LC3plus HR bitstream frame.
///
/// # LC3plus HR parameters
///
/// | Parameter | Value | Notes |
/// |-----------|-------|-------|
/// | `hrmode`  | `true`  | LC3plus High-Resolution mode |
/// | `dt_us`   | 10 000  | 10 ms frame |
/// | `sr_hz`   | 48 000  | 48 kHz sample rate |
/// | samples   | 480     | 48 000 × 0.010 s |
/// | `nbytes`  | 156     | Output frame size observed in B&O Mozart captures |
///
/// # Safety
///
/// The struct owns the encoder backing memory in a `Vec<u8>` with 8-byte
/// alignment via [`std::alloc`]. The `encoder` pointer points into that `Vec`.
/// Both are dropped together when the struct is dropped, so the pointer
/// remains valid for the struct's lifetime.
#[cfg(feature = "codec-lc3plus")]
pub struct Lc3PlusEncoder {
    /// Opaque encoder handle (pointer into `_mem`).
    encoder: liblc3_sys::lc3_encoder_t,
    /// Backing memory for the encoder context.
    _mem: AlignedEncoder,
    /// liblc3 encoder is not thread-safe — prevent shared references across threads.
    _not_sync: std::marker::PhantomData<std::cell::Cell<()>>,
}

/// Heap-allocated, 8-byte-aligned memory block for the LC3plus encoder context.
#[cfg(feature = "codec-lc3plus")]
struct AlignedEncoder {
    ptr: *mut u8,
    layout: std::alloc::Layout,
}

#[cfg(feature = "codec-lc3plus")]
impl AlignedEncoder {
    /// Allocate `size` bytes with 8-byte alignment, zero-initialised.
    ///
    /// # Panics
    ///
    /// Panics if allocation fails (OOM).
    fn new(size: usize) -> Self {
        // Safety: size > 0 (checked by caller), align = 8 is a power of two.
        let layout = std::alloc::Layout::from_size_align(size, 8)
            .expect("valid layout for LC3plus encoder memory");
        // Safety: layout is valid; alloc_zeroed never returns null on success.
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!ptr.is_null(), "LC3plus encoder memory allocation failed");
        Self { ptr, layout }
    }
}

#[cfg(feature = "codec-lc3plus")]
impl Drop for AlignedEncoder {
    fn drop(&mut self) {
        // Safety: ptr was allocated with this layout; only called once.
        unsafe { std::alloc::dealloc(self.ptr, self.layout) };
    }
}

// Safety: AlignedEncoder owns its memory exclusively; no other pointers alias it.
#[cfg(feature = "codec-lc3plus")]
unsafe impl Send for AlignedEncoder {}

// Safety: Lc3PlusEncoder wraps AlignedEncoder + a pointer into it; both live together.
#[cfg(feature = "codec-lc3plus")]
unsafe impl Send for Lc3PlusEncoder {}

#[cfg(feature = "codec-lc3plus")]
impl Default for Lc3PlusEncoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "codec-lc3plus")]
impl Lc3PlusEncoder {
    /// LC3plus HR frame duration in microseconds (10 ms).
    const DT_US: std::os::raw::c_int = 10_000;
    /// LC3plus HR sample rate in Hz.
    const SR_HZ: std::os::raw::c_int = 48_000;
    /// Number of PCM samples per 10 ms frame at 48 kHz.
    pub const SAMPLES_PER_FRAME: usize = 480;
    /// Output frame size in bytes (observed in B&O Mozart packet captures).
    pub const FRAME_BYTES: usize = 156;

    /// Create a new LC3plus HR mono encoder for 48 kHz / 10 ms frames.
    ///
    /// Allocates the required encoder context memory and initialises the encoder.
    ///
    /// # Panics
    ///
    /// Panics if liblc3 returns a zero context size or a null encoder handle
    /// (indicates a bug in the parameter values passed to liblc3).
    pub fn new() -> Self {
        // Safety: these are valid LC3plus HR parameters per liblc3 documentation.
        let size = unsafe { liblc3_sys::lc3_hr_encoder_size(true, Self::DT_US, Self::SR_HZ) };
        assert!(
            size > 0,
            "lc3_hr_encoder_size(true, {}, {}) returned 0 — invalid parameters",
            Self::DT_US,
            Self::SR_HZ,
        );

        let mem = AlignedEncoder::new(size as usize);

        // Safety: mem.ptr is valid, zero-initialised, aligned to 8 bytes, and
        // at least `size` bytes long. Parameters are the same as above.
        let encoder = unsafe {
            liblc3_sys::lc3_hr_setup_encoder(
                true, // hrmode: LC3plus High-Resolution
                Self::DT_US,
                Self::SR_HZ,
                0, // sr_pcm_hz = 0 → matches sr_hz
                mem.ptr,
            )
        };
        assert!(
            !encoder.is_null(),
            "lc3_hr_setup_encoder returned null — encoder setup failed"
        );

        Self {
            encoder,
            _mem: mem,
            _not_sync: std::marker::PhantomData,
        }
    }

    /// Encode 480 PCM i16 mono samples into a 156-byte LC3plus HR bitstream.
    ///
    /// # Arguments
    ///
    /// * `samples` — exactly 480 signed 16-bit PCM samples (mono, 48 kHz, 10 ms)
    ///
    /// # Returns
    ///
    /// A `Vec<u8>` of exactly [`Self::FRAME_BYTES`] (156) bytes.
    ///
    /// # Panics
    ///
    /// Panics if:
    /// - `samples.len()` != 480 (asserted before the FFI call)
    /// - `lc3_encode` returns non-zero (indicates codec error)
    pub fn encode(&mut self, samples: &[i16]) -> Vec<u8> {
        assert_eq!(
            samples.len(),
            Self::SAMPLES_PER_FRAME,
            "LC3plus encode expects exactly {} samples, got {}",
            Self::SAMPLES_PER_FRAME,
            samples.len(),
        );

        let mut out = vec![0u8; Self::FRAME_BYTES];

        // Safety:
        // - self.encoder is a valid handle initialised in new()
        // - LC3_PCM_FORMAT_S16 matches the i16 slice passed in
        // - samples.as_ptr() is valid for samples.len() elements
        // - stride=1 is correct for mono (no interleaving)
        // - nbytes=156 matches the allocated output buffer
        // - out.as_mut_ptr() is valid for FRAME_BYTES bytes
        let ret = unsafe {
            liblc3_sys::lc3_encode(
                self.encoder,
                liblc3_sys::lc3_pcm_format::LC3_PCM_FORMAT_S16,
                samples.as_ptr() as *const std::ffi::c_void,
                1, // stride = 1 (mono)
                Self::FRAME_BYTES as std::os::raw::c_int,
                out.as_mut_ptr(),
            )
        };
        assert_eq!(
            ret, 0,
            "lc3_encode returned {} (error); expected 0 (success)",
            ret
        );

        out
    }
}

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

/// Handle returned by [`advertise_mdns`] that keeps the chosen mDNS strategy alive.
///
/// Dropping this handle stops mDNS advertisement:
/// - [`MdnsHandle::Avahi`] — sends SIGTERM to every avahi-publish-service child (so it
///   withdraws its entry group), waits up to 500 ms, then kills and reaps whatever is
///   left. No zombie remains.
/// - [`MdnsHandle::Library`] — drops the [`beo_mozart::mdns::MdnsAdvertisement`], which
///   sends goodbye records for both services and stops the in-process mDNS responder.
///   A bare `mdns_sd::ServiceDaemon` does neither on drop (it has no `Drop`
///   implementation), which left every run's `_beocore._tcp` instance cached on the
///   speakers.
pub enum MdnsHandle {
    /// Avahi strategy: holds the spawned `avahi-publish-service` child processes.
    /// Terminating these processes stops the mDNS advertisements.
    Avahi(Vec<std::process::Child>),
    /// Library strategy: holds the `mdns-sd` advertisement guard from
    /// `beo_mozart::mdns::advertise_services`. Dropping it withdraws the services.
    Library(beo_mozart::mdns::MdnsAdvertisement),
}

impl Drop for MdnsHandle {
    fn drop(&mut self) {
        match self {
            MdnsHandle::Avahi(children) => terminate_and_reap(children),
            MdnsHandle::Library(_advertisement) => {
                // Nothing to do here: the field is dropped right after this body runs
                // and `MdnsAdvertisement::drop` sends the goodbyes and stops the daemon.
            }
        }
    }
}

/// Grace period between SIGTERM and SIGKILL for avahi children.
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

/// Spawn `cmds` in order and verify that none of them dies right away.
///
/// If a spawn fails, the children already started are terminated and reaped and the
/// error is returned. After all are running, waits `settle` and checks each child: if
/// one has already exited (typically because avahi-daemon is not running) the others
/// are terminated and reaped and an error naming the exit status is returned.
fn spawn_verified(
    cmds: Vec<Command>,
    settle: Duration,
) -> anyhow::Result<Vec<std::process::Child>> {
    let mut children: Vec<std::process::Child> = Vec::new();
    for mut cmd in cmds {
        let program = cmd.get_program().to_string_lossy().into_owned();
        match cmd.spawn() {
            Ok(child) => children.push(child),
            Err(e) => {
                terminate_and_reap(&mut children);
                anyhow::bail!("{} failed to start: {}", program, e);
            }
        }
    }

    std::thread::sleep(settle);

    let mut early_exit = None;
    for child in children.iter_mut() {
        if let Ok(Some(status)) = child.try_wait() {
            early_exit = Some(status);
            break;
        }
    }
    if let Some(status) = early_exit {
        terminate_and_reap(&mut children);
        anyhow::bail!(
            "avahi-publish-service exited right after start ({}); \
             is avahi-daemon running? (systemctl status avahi-daemon)",
            status
        );
    }
    Ok(children)
}

/// True when `argv` is one of the two `avahi-publish-service` processes that
/// [`spawn_avahi_services`] starts for `our_name`.
///
/// Matches on the exact instance names it uses: the basename of `argv[0]` is
/// `avahi-publish-service` AND either `argv[1]` starts with the synthetic JID prefix
/// `9999.0000001.` and `argv[2]` is `_beocore._tcp`, or `argv[1]` is `our_name`, a
/// dash and only digits (the run id) and `argv[2]` is `_bangolufsen._tcp`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_beo_stream_advertiser(argv: &[String], our_name: &str) -> bool {
    let basename = |s: &str| s.rsplit('/').next().unwrap_or(s).to_string();
    let (Some(prog), Some(instance), Some(service)) = (argv.first(), argv.get(1), argv.get(2))
    else {
        return false;
    };
    if basename(prog) != "avahi-publish-service" {
        return false;
    }
    let own_beocore = instance.starts_with("9999.0000001.") && service == "_beocore._tcp";
    let own_bangolufsen = service == "_bangolufsen._tcp"
        && instance
            .strip_prefix(our_name)
            .and_then(|rest| rest.strip_prefix('-'))
            .is_some_and(|run_id| !run_id.is_empty() && run_id.bytes().all(|b| b.is_ascii_digit()));
    own_beocore || own_bangolufsen
}

/// Whether the stale-advertiser sweep may terminate the process with `argv`.
///
/// It must be a beo-stream advertiser ([`is_beo_stream_advertiser`]) AND its parent must
/// not be a running `beo-stream`. A live beo-stream's publishers are its direct
/// children; the publishers of a killed run are re-parented to init or a user
/// subreaper (for example `systemd --user`), so only those are swept.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn should_sweep(argv: &[String], parent_argv: Option<&[String]>, our_name: &str) -> bool {
    if !is_beo_stream_advertiser(argv, our_name) {
        return false;
    }
    let parent_is_beo_stream = parent_argv
        .and_then(|p| p.first())
        .is_some_and(|p0| p0.rsplit('/').next().unwrap_or(p0) == "beo-stream");
    !parent_is_beo_stream
}

/// Argv of process `pid` from `/proc/<pid>/cmdline` (NUL-separated); `None` when it is
/// gone or unreadable, or the command line is empty (kernel threads, zombies).
#[cfg(target_os = "linux")]
fn read_cmdline(pid: u32) -> Option<Vec<String>> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let argv: Vec<String> = raw
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    if argv.is_empty() {
        None
    } else {
        Some(argv)
    }
}

/// First whitespace-separated field of the `key:` line in a `/proc/<pid>/status` text.
#[cfg(target_os = "linux")]
fn status_field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .and_then(|rest| rest.split_whitespace().next())
}

/// PIDs of processes owned by this process's real uid whose argv satisfies `pred`.
///
/// Iterates the numeric entries of `/proc`; entries that cannot be read (processes exit
/// while scanning) are skipped.
#[cfg(target_os = "linux")]
fn find_own_processes(pred: impl Fn(&[String]) -> bool) -> Vec<u32> {
    let Ok(self_status) = std::fs::read_to_string("/proc/self/status") else {
        return Vec::new();
    };
    let Some(my_uid) = status_field(&self_status, "Uid:").map(str::to_string) else {
        return Vec::new();
    };
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    for entry in dir.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
            continue;
        };
        if status_field(&status, "Uid:") != Some(my_uid.as_str()) {
            continue;
        }
        if let Some(argv) = read_cmdline(pid) {
            if pred(&argv) {
                pids.push(pid);
            }
        }
    }
    pids
}

/// Argv of the parent of `pid` (`PPid:` of `/proc/<pid>/status`); `None` when the parent
/// is gone or unreadable.
#[cfg(target_os = "linux")]
fn parent_argv(pid: u32) -> Option<Vec<String>> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let ppid: u32 = status_field(&status, "PPid:")?.parse().ok()?;
    if ppid == 0 {
        return None;
    }
    read_cmdline(ppid)
}

/// Terminate this user's leftover beo-stream `avahi-publish-service` processes.
///
/// Targets only processes owned by the same real uid whose argv matches the exact
/// instance names beo-stream publishes ([`is_beo_stream_advertiser`]) and whose parent
/// is not a running `beo-stream`. Signals are sent with `kill -TERM <pid>` (no shell).
/// The number of processes signalled is logged at info, a failed `kill` at warn.
/// Returns the number of processes signalled; always `0` on non-Linux hosts.
///
/// The sweep runs at start-up (Step 2), before this run binds its exclusive ports, so a
/// second beo-stream started while one is running reaches it; the live-parent check
/// guarantees it never touches the running instance's publishers (that second run then
/// fails at its own port binds and withdraws only its own advertisement). Runs that were
/// SIGKILLed leave their publishers behind and are cleaned up here on the next start.
#[cfg(target_os = "linux")]
pub fn sweep_stale_advertisers(our_name: &str) -> usize {
    let mut swept = 0usize;
    for pid in find_own_processes(|argv| is_beo_stream_advertiser(argv, our_name)) {
        let Some(argv) = read_cmdline(pid) else {
            continue;
        };
        let parent = parent_argv(pid);
        if !should_sweep(&argv, parent.as_deref(), our_name) {
            continue;
        }
        match send_sigterm(pid) {
            Ok(()) => {
                swept += 1;
                tracing::debug!(pid, instance = %argv[1], "terminated stale avahi-publish-service");
            }
            Err(e) => {
                tracing::warn!(pid, error = %e, "failed to terminate stale avahi-publish-service");
            }
        }
    }
    if swept > 0 {
        tracing::info!(
            count = swept,
            "mDNS: terminated stale beo-stream avahi-publish-service process(es)"
        );
    }
    swept
}

/// Terminate this user's leftover beo-stream `avahi-publish-service` processes.
///
/// Not supported off Linux (no `/proc`): always returns `0`.
#[cfg(not(target_os = "linux"))]
pub fn sweep_stale_advertisers(_our_name: &str) -> usize {
    0
}

/// Advertise the two mDNS services the library advertises for Beolink Multiroom participation
/// (whether a speaker needs both is untested, see `docs/mdns-services.md`).
///
/// First sweeps this user's stale beo-stream avahi publishers
/// ([`sweep_stale_advertisers`]), then uses runtime detection to choose the best
/// available strategy:
/// 1. **Avahi** (`avahi-publish-service` on PATH): preferred on Linux with avahi-daemon
///    because every beo-stream hardware run before 2026-12-01 used it, as
///    `docs/mdns-services.md` states. The
///    children are verified: if one exits right after spawning (for example
///    avahi-daemon is not running) the failure is logged and strategy 2 is used instead.
/// 2. **mdns-sd library**: cross-platform Rust fallback when avahi is not available or
///    its publishers failed. It calls `beo_mozart::mdns::advertise_services`, the same
///    code `Session` uses, which advertised nothing in an earlier version because its
///    services had no addresses.
///
/// The chosen strategy is logged at `INFO` level.
///
/// # Threat model
///
/// All avahi CLI args are derived from `generate_jid()` and constants —
/// no user-controlled input reaches the CLI. [`MdnsHandle::drop`] terminates and reaps
/// the child processes spawned by the current session on normal exit.
///
/// # Returns
///
/// An [`MdnsHandle`] that must be kept alive (bound to a variable) for as long as
/// mDNS advertisement is required. When the handle is dropped, advertisement stops.
pub fn advertise_mdns(our_jid: &str, our_name: &str) -> anyhow::Result<MdnsHandle> {
    sweep_stale_advertisers(our_name);

    // Detect whether avahi-publish-service is available.
    let avahi_available = Command::new("avahi-publish-service")
        .arg("--help")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok();

    if avahi_available {
        match spawn_avahi_services(our_jid, our_name) {
            Ok(children) => {
                tracing::info!("mDNS: using avahi-publish-service");
                return Ok(MdnsHandle::Avahi(children));
            }
            Err(e) => {
                tracing::warn!(error = %e, "mDNS: avahi-publish-service failed, falling back to mdns-sd");
            }
        }
    }

    tracing::info!("mDNS: using mdns-sd library");
    let advertisement = beo_mozart::mdns::advertise_services(our_jid, our_name)
        .map_err(|e| anyhow::anyhow!("mdns-sd advertise_services failed: {}", e))?;
    Ok(MdnsHandle::Library(advertisement))
}

/// Spawn the two `avahi-publish-service` child processes for Beolink Multiroom.
///
/// Spawns:
/// - `_beocore._tcp` on port 5222 with Mozart capability TXT records
/// - `_bangolufsen._tcp` on port 80 with device identity TXT records
///
/// Both processes have stdout/stderr redirected to `/dev/null` (a pipe nobody reads
/// could SIGPIPE a later avahi status message). They are started through
/// [`spawn_verified`] with a 300 ms settle time, so a child that dies immediately is
/// reported as an error instead of silently advertising nothing.
///
/// # Security
///
/// All arguments are derived from `our_jid` (validated by
/// `xmpp::validate_jid()` upstream), `our_name` (a static string), and
/// constants. No user-controlled input is passed to the shell.
fn spawn_avahi_services(our_jid: &str, our_name: &str) -> anyhow::Result<Vec<std::process::Child>> {
    let ver = beo_mozart::xmpp::VER;

    let run_id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        % 100_000_000;

    let mut beocore = Command::new("avahi-publish-service");
    beocore
        .args([
            our_jid,
            "_beocore._tcp",
            "5222",
            &format!("ver={}", ver),
            "txtvers=1",
            "spotify=1",
            "renderDelayMs=0",
            "node=beocore",
            &format!("name={}", our_name),
            &format!("jid={}", our_jid),
            "hash=sha-1",
            "connectiontype=WIRELESS",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let mut bangolufsen = Command::new("avahi-publish-service");
    bangolufsen
        .args([
            &format!("{}-{}", our_name, run_id),
            "_bangolufsen._tcp",
            "80",
            "wa=00:00:00:00:00:01",
            "ua=00:00:00:00:00:02",
            "tn=9999",
            "sr=s",
            &format!("sn={}", run_id),
            "pp=0",
            "in=0000001",
            "hr=g",
            "fv=6.2.0.44",
            &format!("fn={}", our_name),
            "fb=rel",
            "ea=00:00:00:00:00:03",
            "cf=0",
            "bu=/api/v1/",
            "ba=00:00:00:00:00:04",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    spawn_verified(vec![beocore, bangolufsen], Duration::from_millis(300))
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
    use super::{
        attach_firmware, avahi_unescape, firmware_from_records, is_self_advertisement,
        match_speaker_name, parse_avahi_browse, resolve_speaker_ip, DiscoveredSpeaker,
        FirmwareInfo, MdnsHandle,
    };
    use super::{is_beo_stream_advertiser, should_sweep, spawn_verified};

    #[cfg(target_os = "linux")]
    use super::{find_own_processes, parent_argv};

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

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn test_is_beo_stream_advertiser_matches_own_beocore_and_bangolufsen() {
        assert!(is_beo_stream_advertiser(
            &argv(&[
                "avahi-publish-service",
                "9999.0000001.12345678@products.bang-olufsen.com",
                "_beocore._tcp",
                "5222",
                "ver=abc",
            ]),
            "beo-stream"
        ));
        assert!(is_beo_stream_advertiser(
            &argv(&[
                "/usr/bin/avahi-publish-service",
                "beo-stream-12345678",
                "_bangolufsen._tcp",
                "80",
                "tn=9999",
            ]),
            "beo-stream"
        ));
    }

    #[test]
    fn test_is_beo_stream_advertiser_ignores_unrelated_publishers() {
        for a in [
            argv(&["avahi-publish-service", "My Printer", "_ipp._tcp", "631"]),
            argv(&[
                "avahi-publish-service",
                "beo-stream-12345678",
                "_http._tcp",
                "80",
            ]),
            argv(&[
                "avahi-publish-service",
                "beo-stream-",
                "_bangolufsen._tcp",
                "80",
            ]),
            argv(&[
                "avahi-publish-service",
                "beo-stream-12ab",
                "_bangolufsen._tcp",
                "80",
            ]),
            argv(&[
                "avahi-publish-service",
                "9999.0000002.1@x",
                "_beocore._tcp",
                "5222",
            ]),
            argv(&[
                "avahi-publish-service",
                "6476.0000001.1@x",
                "_beocore._tcp",
                "5222",
            ]),
            argv(&[
                "avahi-browse",
                "beo-stream-12345678",
                "_bangolufsen._tcp",
                "80",
            ]),
            argv(&["sleep", "300"]),
            argv(&[]),
        ] {
            assert!(!is_beo_stream_advertiser(&a, "beo-stream"), "{a:?}");
        }
    }

    #[test]
    fn test_should_sweep_skips_advertiser_with_live_beo_stream_parent() {
        let adv = argv(&[
            "avahi-publish-service",
            "9999.0000001.12345678@products.bang-olufsen.com",
            "_beocore._tcp",
            "5222",
        ]);
        let live1 = argv(&[
            "/opt/beo/target/release/beo-stream",
            "tone",
            "--ip",
            "192.168.1.10",
        ]);
        let live2 = argv(&["beo-stream", "pipe"]);
        assert!(!should_sweep(&adv, Some(&live1), "beo-stream"));
        assert!(!should_sweep(&adv, Some(&live2), "beo-stream"));

        assert!(should_sweep(&adv, None, "beo-stream"));
        assert!(should_sweep(
            &adv,
            Some(&argv(&["/usr/lib/systemd/systemd", "--user"])),
            "beo-stream"
        ));
        assert!(should_sweep(
            &adv,
            Some(&argv(&["/sbin/init"])),
            "beo-stream"
        ));

        let other = argv(&["avahi-publish-service", "My Printer", "_ipp._tcp", "631"]);
        assert!(!should_sweep(&other, None, "beo-stream"));
        assert!(!should_sweep(
            &other,
            Some(&argv(&["/sbin/init"])),
            "beo-stream"
        ));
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
    fn test_find_own_processes_finds_spawned_child() {
        let mut child = spawn_sleep("31337");
        let pids = find_own_processes(|a| a == ["sleep", "31337"]);
        let found = pids.contains(&child.id());
        let _ = child.kill();
        let _ = child.wait();
        assert!(found, "spawned sleep {} not in {pids:?}", child.id());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_mdns_handle_drop_reaps_children() {
        let child = spawn_sleep("300");
        let pid = child.id();
        drop(MdnsHandle::Avahi(vec![child]));
        assert!(
            proc_gone(pid, std::time::Duration::from_secs(1)),
            "pid {pid} still has a /proc entry after drop (zombie or alive)"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_spawn_verified_kills_survivor_when_one_child_exits() {
        let mut sleeper = std::process::Command::new("sleep");
        sleeper
            .arg("299")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let failing = std::process::Command::new("false");

        // Find the sleeper's pid after the fact: it is the only `sleep 299` child of
        // this process whose /proc entry must disappear. Spawn order is fixed, so we
        // snapshot candidates before and compare after.
        let before = find_own_processes(|a| a == ["sleep", "299"]);
        let err = spawn_verified(
            vec![sleeper, failing],
            std::time::Duration::from_millis(300),
        )
        .expect_err("a child that exits right away must make spawn_verified fail");
        let msg = err.to_string();
        assert!(msg.contains("exit"), "{msg}");
        assert!(msg.contains("avahi-daemon"), "{msg}");

        // Any `sleep 299` that appeared during the call must be gone (killed and reaped).
        let end = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            let leaked: Vec<u32> = find_own_processes(|a| a == ["sleep", "299"])
                .into_iter()
                .filter(|p| !before.contains(p))
                .collect();
            if leaked.is_empty() {
                break;
            }
            assert!(
                std::time::Instant::now() < end,
                "survivor(s) left behind: {leaked:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_parent_argv_reads_live_parent() {
        let mut child = spawn_sleep("31337");
        let parent = parent_argv(child.id());
        let _ = child.kill();
        let _ = child.wait();
        let own: Vec<String> = std::env::args().collect();
        assert_eq!(parent, Some(own));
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
