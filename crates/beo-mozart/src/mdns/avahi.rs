//! The avahi-daemon backend of [`super::advertise_services_with`].
//!
//! The services are published by two `avahi-publish-service` child processes,
//! which register them with the host's avahi-daemon. This module finds out
//! whether that path is usable ([`probe`]), builds the command lines
//! ([`avahi_publish_commands`]), starts and owns the children
//! ([`AvahiPublishers`]) and terminates publishers that an earlier, ended
//! program left behind ([`sweep`]).
//!
//! Lifetime of the children (code-derived):
//!
//! - They are spawned by a dedicated thread that the handle owns. Dropping the
//!   handle stops that thread, which sends SIGTERM to each child, waits up to
//!   [`CHILD_TERM_GRACE`], then kills and reaps what is left.
//! - On Linux each child runs in its own process group, so a terminal Ctrl+C
//!   reaches only the owning program, and it gets SIGTERM from the kernel when
//!   the spawning thread ends (`PR_SET_PDEATHSIG`). That covers an owner that
//!   is killed and runs no destructor.
//! - Every child carries `BEO_MOZART_AVAHI_OWNER=<owner pid>` in its
//!   environment, which lets [`sweep`] tell a live owner's publishers from
//!   left-over ones.
//!
//! The module installs no signal handler.

use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use tracing::warn;

use super::{run_id_now, slug, MdnsVariant, ServiceRecord, ServiceSpec};

/// Program name of the avahi publisher.
pub(super) const PUBLISHER: &str = "avahi-publish-service";

/// The avahi-daemon client socket, at its current and its legacy path.
#[cfg_attr(not(unix), allow(dead_code))]
const SOCKET_PATHS: [&str; 2] = ["/run/avahi-daemon/socket", "/var/run/avahi-daemon/socket"];

/// Upper bound for the daemon socket check in [`probe`].
#[cfg_attr(not(unix), allow(dead_code))]
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// How long the publishers must stay alive after their start before they are
/// accepted (a publisher exits right away when it cannot reach avahi-daemon).
pub(super) const SETTLE: Duration = Duration::from_millis(300);

/// Grace period between SIGTERM and SIGKILL when the publishers are stopped.
const CHILD_TERM_GRACE: Duration = Duration::from_millis(500);

/// Environment variable that carries the owner's pid in every publisher.
pub(super) const OWNER_ENV: &str = "BEO_MOZART_AVAHI_OWNER";

// ── Probe ────────────────────────────────────────────────────────────────

/// What [`probe`] found out about the avahi path on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AvahiProbe {
    /// An executable `avahi-publish-service` is in one of the `PATH` entries.
    pub(super) publisher_on_path: bool,
    /// avahi-daemon's client socket accepted a connection within
    /// [`PROBE_TIMEOUT`].
    pub(super) daemon_reachable: bool,
}

/// Check the avahi path without starting a process.
///
/// The `PATH` check is a file scan (unix permission bits); the daemon check
/// connects to the client socket in a helper thread and gives up after
/// [`PROBE_TIMEOUT`]. Both are `false` off unix.
pub(super) fn probe() -> AvahiProbe {
    AvahiProbe {
        publisher_on_path: publisher_on_path(),
        daemon_reachable: daemon_reachable(),
    }
}

fn publisher_on_path() -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Some(path) = std::env::var_os("PATH") else {
            return false;
        };
        std::env::split_paths(&path).any(|dir| {
            std::fs::metadata(dir.join(PUBLISHER))
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn daemon_reachable() -> bool {
    #[cfg(unix)]
    {
        let (tx, rx) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("beo-mozart-avahi-probe".into())
            .spawn(move || {
                let reachable = SOCKET_PATHS
                    .iter()
                    .any(|p| std::os::unix::net::UnixStream::connect(p).is_ok());
                let _ = tx.send(reachable);
            });
        if spawned.is_err() {
            return false;
        }
        // A connect that hangs leaves the helper thread behind until it
        // returns; the caller does not wait for it.
        rx.recv_timeout(PROBE_TIMEOUT).unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

// ── Command lines ────────────────────────────────────────────────────────

/// The arguments of the two publishers (without the program name), one per
/// record of `spec`: the instance, the service type, the port as a decimal
/// string, then `key=value` for each TXT pair.
///
/// For [`MdnsVariant::Control`](super::MdnsVariant::Control) that is
/// `_beocore._tcp` (instance = JID, port 5222) and `_bangolufsen._tcp`
/// (instance = `<name>-<run_id>`, port 80, no `jid` key).
pub(super) fn avahi_publish_args(spec: &ServiceSpec) -> [Vec<String>; 2] {
    let args = |record: &ServiceRecord| {
        let mut args = vec![
            record.instance.clone(),
            record.service_type.to_string(),
            record.port.to_string(),
        ];
        args.extend(
            record
                .txt
                .iter()
                .map(|(key, value)| format!("{key}={value}")),
        );
        args
    };
    [args(&spec.beocore), args(&spec.bangolufsen)]
}

/// The two publisher commands for `our_jid` and `our_name` in `variant`, with
/// one run id (unix seconds modulo 100 000 000) for both.
///
/// Returns an error naming the record when an instance cannot be passed as the
/// leading positional argument ([`check_publisher_arg`]).
pub(super) fn avahi_publish_commands(
    our_jid: &str,
    our_name: &str,
    variant: MdnsVariant,
) -> Result<Vec<Command>, String> {
    let spec = ServiceSpec::new(our_jid, our_name, run_id_now(), variant);
    for record in [&spec.beocore, &spec.bangolufsen] {
        check_publisher_arg(&record.instance)
            .map_err(|e| format!("{} instance: {e}", record.service_type))?;
    }
    Ok(avahi_publish_args(&spec)
        .into_iter()
        .map(|args| {
            let mut cmd = Command::new(PUBLISHER);
            cmd.args(args);
            cmd
        })
        .collect())
}

/// Reject a value that cannot be passed as the leading positional argument
/// of `avahi-publish-service`: an empty one, or one that starts with `-`
/// (getopt would read it as an option).
pub(super) fn check_publisher_arg(value: &str) -> Result<(), String> {
    if value.is_empty() {
        Err("empty value is not usable as an avahi-publish-service argument".to_string())
    } else if value.starts_with('-') {
        Err(format!(
            "{value:?} starts with '-' and is not usable as an avahi-publish-service argument"
        ))
    } else {
        Ok(())
    }
}

/// Configure a publisher command: no stdio, the owner marker, and on Linux
/// its own process group plus SIGTERM when the spawning thread ends.
pub(super) fn prepare_publisher_command(cmd: &mut Command) {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let owner = std::process::id();
    cmd.env(OWNER_ENV, owner.to_string());

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;

        cmd.process_group(0);
        let owner_pid = owner as libc::pid_t;
        let death_signal = libc::SIGTERM as libc::c_ulong;
        let unused: libc::c_ulong = 0;
        // SAFETY: the closure runs in the forked child before exec, where only
        // async-signal-safe calls are allowed. It calls only prctl and getppid
        // and builds its errors from raw OS codes; it does not allocate, lock
        // or log, and it captures only plain integers. PR_SET_PDEATHSIG is tied
        // to the thread that forks the child: the kernel sends SIGTERM when
        // that thread ends, which is why the publishers are spawned by a thread
        // the handle owns. The getppid check closes the race with an owner
        // that ended between fork and prctl.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, death_signal, unused, unused, unused) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != owner_pid {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
    }
}

// ── Start and stop ───────────────────────────────────────────────────────

/// Send SIGTERM to `pid` via `kill -TERM <pid>` (argv only, no shell).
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

/// Terminate and reap child processes: SIGTERM, up to [`CHILD_TERM_GRACE`] of
/// polling, then `Child::kill` and `wait`. Children that already exited are
/// only reaped, never signalled (their pid could have been reused).
fn terminate_and_reap(children: &mut [Child]) {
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
/// If a spawn fails, the children already started are terminated and reaped
/// and the error is returned. After all are running, waits `settle` and checks
/// each child: if one has already exited (typically because avahi-daemon is
/// not running) the others are terminated and reaped and an error naming the
/// exit status is returned.
fn spawn_verified(cmds: Vec<Command>, settle: Duration) -> Result<Vec<Child>, String> {
    let mut children: Vec<Child> = Vec::new();
    for mut cmd in cmds {
        let program = cmd.get_program().to_string_lossy().into_owned();
        match cmd.spawn() {
            Ok(child) => children.push(child),
            Err(e) => {
                terminate_and_reap(&mut children);
                return Err(format!("{program} failed to start: {e}"));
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
        return Err(format!(
            "avahi-publish-service exited right after start ({status}); \
             is avahi-daemon running? (systemctl status avahi-daemon)"
        ));
    }
    Ok(children)
}

/// Running publishers, owned by a dedicated thread.
///
/// The thread spawns the children (so that on Linux their parent-death signal
/// is tied to it, not to a caller's thread that may end earlier), reports the
/// result, then blocks until the handle is dropped and terminates and reaps
/// them. Dropping the handle joins the thread, so the withdrawal is complete
/// when the drop returns.
pub(super) struct AvahiPublishers {
    pids: Vec<u32>,
    stop: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl AvahiPublishers {
    /// Start `cmds` (each prepared with [`prepare_publisher_command`]) on a
    /// new thread and wait until they have survived `settle`.
    pub(super) fn start(cmds: Vec<Command>, settle: Duration) -> Result<Self, String> {
        let (report_tx, report_rx) = mpsc::channel::<Result<Vec<u32>, String>>();
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("beo-mozart-avahi".into())
            .spawn(move || {
                let mut cmds = cmds;
                for cmd in &mut cmds {
                    prepare_publisher_command(cmd);
                }
                match spawn_verified(cmds, settle) {
                    Ok(mut children) => {
                        let pids = children.iter().map(Child::id).collect();
                        if report_tx.send(Ok(pids)).is_ok() {
                            // Nothing is ever sent: the handle drops the sender,
                            // which ends this wait.
                            let _ = stop_rx.recv();
                        }
                        terminate_and_reap(&mut children);
                    }
                    Err(e) => {
                        let _ = report_tx.send(Err(e));
                    }
                }
            })
            .map_err(|e| format!("cannot start the avahi publisher thread: {e}"))?;

        match report_rx.recv() {
            Ok(Ok(pids)) => Ok(Self {
                pids,
                stop: Some(stop_tx),
                thread: Some(thread),
            }),
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => {
                let _ = thread.join();
                Err("the avahi publisher thread ended without a result".to_string())
            }
        }
    }

    /// Process ids of the running publishers.
    pub(super) fn pids(&self) -> &[u32] {
        &self.pids
    }
}

impl std::fmt::Debug for AvahiPublishers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AvahiPublishers")
            .field("pids", &self.pids)
            .finish_non_exhaustive()
    }
}

impl Drop for AvahiPublishers {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                warn!("the avahi publisher thread panicked while withdrawing the advertisement");
            }
        }
    }
}

// ── Stale-publisher sweep ────────────────────────────────────────────────

/// True when `instance` is `our_name`, a dash and only digits (the run id).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_name_dash_run_id(instance: &str, our_name: &str) -> bool {
    instance
        .strip_prefix(our_name)
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|run_id| !run_id.is_empty() && run_id.bytes().all(|b| b.is_ascii_digit()))
}

/// True when `argv` is one of the publishers this module starts for
/// `our_name`.
///
/// The basename of `argv[0]` is `avahi-publish-service` AND `argv[2]` (the
/// service type) and `argv[1]` (the instance) are one of:
///
/// - `_beocore._tcp` with an instance that starts with the synthetic JID
///   prefix `9999.0000001.`;
/// - `_bangolufsen._tcp` with the instance `our_name`, a dash and only digits
///   (the run id);
/// - the two shapes that only a test-only [`MdnsVariant`] run publishes:
///   `_beocore._tcp` with the instance `our_name`, a dash and only digits
///   (`beocore-instance-name`), and `_bangolufsen._tcp` with the instance
///   `<slug>-mdns` (`bangolufsen-instance-mdns`; `slug` = `our_name`
///   lower-cased, spaces replaced by hyphens).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_library_publisher(argv: &[String], our_name: &str) -> bool {
    let basename = |s: &str| s.rsplit('/').next().unwrap_or(s).to_string();
    let (Some(prog), Some(instance), Some(service)) = (argv.first(), argv.get(1), argv.get(2))
    else {
        return false;
    };
    if basename(prog) != PUBLISHER {
        return false;
    }
    match service.as_str() {
        "_beocore._tcp" => {
            instance.starts_with("9999.0000001.") || is_name_dash_run_id(instance, our_name)
        }
        "_bangolufsen._tcp" => {
            is_name_dash_run_id(instance, our_name)
                || *instance == format!("{}-mdns", slug(our_name))
        }
        _ => false,
    }
}

/// The owner marker of a publisher, read from its environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum OwnerMarker {
    /// `BEO_MOZART_AVAHI_OWNER=<pid>`: started by this library.
    Owner(u32),
    /// No marker: started by a beo-stream before 0.2.1 (or by something else).
    Absent,
    /// The environment could not be read, or the marker is not a pid.
    Unreadable,
}

/// Whether the sweep may terminate the publisher with `argv`.
///
/// It must match [`is_library_publisher`]. Then:
/// - a marked publisher is stale only when its parent pid is known and
///   differs from the marked owner (the owner ended and it was re-parented);
/// - an unmarked one is stale when its parent is not a running `beo-stream`
///   (the rule of beo-stream 0.2.0 and earlier);
/// - one whose environment is unreadable is never swept.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn should_sweep(
    argv: &[String],
    marker: OwnerMarker,
    ppid: Option<u32>,
    parent_argv: Option<&[String]>,
    our_name: &str,
) -> bool {
    if !is_library_publisher(argv, our_name) {
        return false;
    }
    match marker {
        OwnerMarker::Owner(owner) => ppid.is_some_and(|p| p != owner),
        OwnerMarker::Absent => {
            let parent_is_beo_stream = parent_argv
                .and_then(|p| p.first())
                .is_some_and(|p0| p0.rsplit('/').next().unwrap_or(p0) == "beo-stream");
            !parent_is_beo_stream
        }
        OwnerMarker::Unreadable => false,
    }
}

/// Argv of process `pid` from `/proc/<pid>/cmdline` (NUL-separated); `None`
/// when it is gone or unreadable, or the command line is empty.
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

/// First whitespace-separated field of the `key:` line in a
/// `/proc/<pid>/status` text.
#[cfg(target_os = "linux")]
fn status_field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .and_then(|rest| rest.split_whitespace().next())
}

/// PIDs of processes owned by this process's real uid whose argv satisfies
/// `pred`. Entries that cannot be read (processes exit while scanning) are
/// skipped.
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

/// Parent pid of `pid` (`PPid:` of `/proc/<pid>/status`); `None` when it is
/// gone or unreadable, or the parent is 0.
#[cfg(target_os = "linux")]
fn parent_pid(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let ppid: u32 = status_field(&status, "PPid:")?.parse().ok()?;
    (ppid != 0).then_some(ppid)
}

/// Argv of the parent of `pid`; `None` when the parent is gone or unreadable.
#[cfg(all(target_os = "linux", test))]
fn parent_argv(pid: u32) -> Option<Vec<String>> {
    read_cmdline(parent_pid(pid)?)
}

/// The owner marker in `/proc/<pid>/environ`.
#[cfg(target_os = "linux")]
fn read_owner_marker(pid: u32) -> OwnerMarker {
    let Ok(raw) = std::fs::read(format!("/proc/{pid}/environ")) else {
        return OwnerMarker::Unreadable;
    };
    let prefix = format!("{OWNER_ENV}=");
    for entry in raw.split(|&b| b == 0) {
        if let Some(value) = entry.strip_prefix(prefix.as_bytes()) {
            return std::str::from_utf8(value)
                .ok()
                .and_then(|v| v.parse().ok())
                .map_or(OwnerMarker::Unreadable, OwnerMarker::Owner);
        }
    }
    OwnerMarker::Absent
}

/// Terminate this user's left-over publishers for `our_name` (see
/// [`should_sweep`]) with SIGTERM. Returns the number signalled; always 0 off
/// Linux.
#[cfg(target_os = "linux")]
pub(super) fn sweep(our_name: &str) -> usize {
    let mut swept = 0usize;
    for pid in find_own_processes(|argv| is_library_publisher(argv, our_name)) {
        let Some(argv) = read_cmdline(pid) else {
            continue;
        };
        let marker = read_owner_marker(pid);
        let ppid = parent_pid(pid);
        let parent = ppid.and_then(read_cmdline);
        if !should_sweep(&argv, marker, ppid, parent.as_deref(), our_name) {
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
            "mDNS: terminated stale avahi-publish-service process(es)"
        );
    }
    swept
}

/// Not supported off Linux (no `/proc`): always returns 0.
#[cfg(not(target_os = "linux"))]
pub(super) fn sweep(_our_name: &str) -> usize {
    0
}

// ── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xmpp::VER;

    const TEST_JID: &str = "9999.0000001.12345678@products.bang-olufsen.com";

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    /// The two publisher argument vectors of `variant` for the fixed test JID,
    /// the name `beo-stream` and the run id 12345678.
    fn variant_args(variant: MdnsVariant) -> [Vec<String>; 2] {
        avahi_publish_args(&ServiceSpec::new(TEST_JID, "beo-stream", 12345678, variant))
    }

    #[test]
    fn test_avahi_publish_args_golden() {
        let [beocore, bangolufsen] = avahi_publish_args(&ServiceSpec::new(
            TEST_JID,
            "beo-stream",
            12345678,
            MdnsVariant::Control,
        ));
        let ver = format!("ver={}", VER);
        assert_eq!(
            beocore,
            argv(&[
                TEST_JID,
                "_beocore._tcp",
                "5222",
                &ver,
                "txtvers=1",
                "spotify=1",
                "renderDelayMs=0",
                "node=beocore",
                "name=beo-stream",
                "jid=9999.0000001.12345678@products.bang-olufsen.com",
                "hash=sha-1",
                "connectiontype=WIRELESS",
            ])
        );
        assert_eq!(
            bangolufsen,
            argv(&[
                "beo-stream-12345678",
                "_bangolufsen._tcp",
                "80",
                "wa=00:00:00:00:00:01",
                "ua=00:00:00:00:00:02",
                "tn=9999",
                "sr=s",
                "sn=12345678",
                "pp=0",
                "in=0000001",
                "hr=g",
                "fv=6.2.0.44",
                "fn=beo-stream",
                "fb=rel",
                "ea=00:00:00:00:00:03",
                "cf=0",
                "bu=/api/v1/",
                "ba=00:00:00:00:00:04",
            ])
        );
    }

    /// One factor at a time: `beocore-no-jid` removes exactly the `jid=`
    /// element of the `_beocore._tcp` publisher and leaves the other service
    /// untouched.
    #[test]
    fn test_variant_beocore_no_jid_removes_only_the_jid_element() {
        let [control_beocore, control_bangolufsen] = variant_args(MdnsVariant::Control);
        let [beocore, bangolufsen] = variant_args(MdnsVariant::BeocoreNoJid);

        let without_jid: Vec<String> = control_beocore
            .iter()
            .filter(|a| !a.starts_with("jid="))
            .cloned()
            .collect();
        assert_eq!(control_beocore.len() - 1, without_jid.len());
        assert_eq!(beocore, without_jid);
        assert!(!beocore.iter().any(|a| a.starts_with("jid=")));
        // The instance is still the JID.
        assert_eq!(beocore[0], TEST_JID);
        assert_eq!(bangolufsen, control_bangolufsen);
    }

    #[test]
    fn test_variant_beocore_instance_name_changes_only_the_beocore_instance() {
        let [control_beocore, control_bangolufsen] = variant_args(MdnsVariant::Control);
        let [beocore, bangolufsen] = variant_args(MdnsVariant::BeocoreInstanceName);

        assert_eq!(beocore[0], "beo-stream-12345678");
        assert_ne!(beocore[0], control_beocore[0]);
        // Everything after the instance is control, the `jid=` element included.
        assert_eq!(beocore[1..], control_beocore[1..]);
        assert!(beocore.contains(&format!("jid={TEST_JID}")));
        assert_eq!(bangolufsen, control_bangolufsen);
    }

    #[test]
    fn test_variant_beocore_jid_mismatch_changes_only_the_jid_value() {
        let [control_beocore, control_bangolufsen] = variant_args(MdnsVariant::Control);
        let [beocore, bangolufsen] = variant_args(MdnsVariant::BeocoreJidMismatch);

        let differing: Vec<usize> = (0..beocore.len())
            .filter(|&i| beocore[i] != control_beocore[i])
            .collect();
        assert_eq!(beocore.len(), control_beocore.len());
        assert_eq!(
            differing.len(),
            1,
            "exactly one element differs: {beocore:?}"
        );
        assert_eq!(
            beocore[differing[0]],
            "jid=9999.0000001.62345678@products.bang-olufsen.com"
        );
        // The instance is still the JID, so instance and `jid` now disagree.
        assert_eq!(beocore[0], TEST_JID);
        assert_eq!(bangolufsen, control_bangolufsen);
    }

    #[test]
    fn test_variant_bangolufsen_instance_mdns_changes_only_the_bangolufsen_instance() {
        let [control_beocore, control_bangolufsen] = variant_args(MdnsVariant::Control);
        let [beocore, bangolufsen] = variant_args(MdnsVariant::BangolufsenInstanceMdns);

        assert_eq!(bangolufsen[0], "beo-stream-mdns");
        assert_eq!(bangolufsen[1..], control_bangolufsen[1..]);
        assert_eq!(beocore, control_beocore);

        // The stem is the slug: lower-cased, spaces replaced by hyphens.
        let [_, spaced] = avahi_publish_args(&ServiceSpec::new(
            TEST_JID,
            "Beo Stream",
            12345678,
            MdnsVariant::BangolufsenInstanceMdns,
        ));
        assert_eq!(spaced[0], "beo-stream-mdns");
    }

    #[test]
    fn test_variant_bangolufsen_jid_appends_only_the_jid_element() {
        let [control_beocore, control_bangolufsen] = variant_args(MdnsVariant::Control);
        let [beocore, bangolufsen] = variant_args(MdnsVariant::BangolufsenJid);

        let mut expected = control_bangolufsen.clone();
        expected.push(format!("jid={TEST_JID}"));
        assert_eq!(bangolufsen, expected);
        assert_eq!(beocore, control_beocore);
    }

    /// One factor at a time: against control, every other variant changes
    /// exactly one of the two publishers and leaves the other untouched.
    #[test]
    fn test_every_non_control_variant_changes_exactly_one_publisher() {
        let control = variant_args(MdnsVariant::Control);
        for variant in MdnsVariant::ALL {
            if variant == MdnsVariant::Control {
                continue;
            }
            let args = variant_args(variant);
            let changed = (0..2).filter(|&i| args[i] != control[i]).count();
            assert_eq!(
                changed,
                1,
                "{} must change exactly one record",
                variant.name()
            );
        }
    }

    #[test]
    fn test_avahi_beocore_txt_matches_builder() {
        let [beocore, _] = avahi_publish_args(&ServiceSpec::new(
            TEST_JID,
            "Test Name",
            1,
            MdnsVariant::Control,
        ));
        let from_builder: Vec<String> =
            super::super::build_beocore_txt_records(TEST_JID, "Test Name")
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
        assert_eq!(&beocore[3..], from_builder.as_slice());
    }

    #[test]
    fn test_rejects_avahi_arg_starting_with_dash() {
        for bad in ["", "-x"] {
            assert!(
                check_publisher_arg(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
        for good in ["beo-stream", TEST_JID] {
            assert!(
                check_publisher_arg(good).is_ok(),
                "{good:?} must be accepted"
            );
        }
    }

    #[test]
    fn test_avahi_probe_returns_quickly() {
        let start = std::time::Instant::now();
        let result = probe();
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "probe took {elapsed:?}: {result:?}"
        );
    }

    #[test]
    fn test_is_library_publisher_matches_own_instances() {
        assert!(is_library_publisher(
            &argv(&[
                "avahi-publish-service",
                "9999.0000001.12345678@products.bang-olufsen.com",
                "_beocore._tcp",
                "5222",
                "ver=abc",
            ]),
            "beo-stream"
        ));
        assert!(is_library_publisher(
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

    /// The two instance shapes that only a BEO_DEBUG_MDNS_VARIANT run publishes.
    #[test]
    fn test_is_library_publisher_matches_variant_instances() {
        assert!(is_library_publisher(
            &argv(&[
                "avahi-publish-service",
                "beo-stream-12345678",
                "_beocore._tcp",
                "5222",
            ]),
            "beo-stream"
        ));
        assert!(is_library_publisher(
            &argv(&[
                "avahi-publish-service",
                "beo-stream-mdns",
                "_bangolufsen._tcp",
                "80",
            ]),
            "beo-stream"
        ));
        // The stem of the `-mdns` shape is the slug of the name.
        assert!(is_library_publisher(
            &argv(&[
                "avahi-publish-service",
                "beo-stream-mdns",
                "_bangolufsen._tcp",
                "80",
            ]),
            "Beo Stream"
        ));
    }

    #[test]
    fn test_is_library_publisher_ignores_unrelated() {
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
                "other-mdns",
                "_bangolufsen._tcp",
                "80",
            ]),
            argv(&[
                "avahi-publish-service",
                "beo-stream-12ab",
                "_beocore._tcp",
                "5222",
            ]),
            argv(&[
                "avahi-publish-service",
                "beo-stream-",
                "_beocore._tcp",
                "5222",
            ]),
            argv(&[
                "avahi-publish-service",
                "beo-stream-mdns",
                "_beocore._tcp",
                "5222",
            ]),
            argv(&[
                "avahi-publish-service",
                "beo-stream-mdns",
                "_http._tcp",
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
            assert!(!is_library_publisher(&a, "beo-stream"), "{a:?}");
        }
    }

    #[test]
    fn test_should_sweep_rules() {
        let name = "beo-stream";
        let adv = argv(&[
            "avahi-publish-service",
            "9999.0000001.12345678@products.bang-olufsen.com",
            "_beocore._tcp",
            "5222",
        ]);
        let init = argv(&["/sbin/init"]);
        let user_manager = argv(&["/usr/lib/systemd/systemd", "--user"]);
        let live_beo_stream = argv(&["/opt/beo/target/release/beo-stream", "tone"]);
        let other_program = argv(&["/usr/bin/mozart-bridge"]);

        // Marked: kept while the owner is the parent, swept once re-parented.
        let owner = OwnerMarker::Owner(4242);
        assert!(!should_sweep(
            &adv,
            owner,
            Some(4242),
            Some(&other_program),
            name
        ));
        assert!(should_sweep(&adv, owner, Some(1), Some(&init), name));
        assert!(should_sweep(
            &adv,
            owner,
            Some(777),
            Some(&user_manager),
            name
        ));
        assert!(!should_sweep(&adv, owner, None, None, name));

        // Unmarked (beo-stream 0.2.0 and earlier): the parent-name rule.
        let absent = OwnerMarker::Absent;
        assert!(!should_sweep(
            &adv,
            absent,
            Some(10),
            Some(&live_beo_stream),
            name
        ));
        assert!(!should_sweep(
            &adv,
            absent,
            Some(10),
            Some(&argv(&["beo-stream", "pipe"])),
            name
        ));
        assert!(should_sweep(
            &adv,
            absent,
            Some(777),
            Some(&user_manager),
            name
        ));
        assert!(should_sweep(&adv, absent, Some(1), Some(&init), name));
        assert!(should_sweep(&adv, absent, None, None, name));

        // Unreadable environment: never swept.
        assert!(!should_sweep(
            &adv,
            OwnerMarker::Unreadable,
            Some(1),
            Some(&init),
            name
        ));

        // Not one of ours: never swept.
        let other = argv(&["avahi-publish-service", "My Printer", "_ipp._tcp", "631"]);
        assert!(!should_sweep(&other, absent, Some(1), Some(&init), name));
        assert!(!should_sweep(
            &other,
            OwnerMarker::Owner(4242),
            Some(1),
            Some(&init),
            name
        ));
    }

    #[cfg(target_os = "linux")]
    fn proc_gone(pid: u32, within: Duration) -> bool {
        let end = std::time::Instant::now() + within;
        while std::time::Instant::now() < end {
            if !std::path::Path::new(&format!("/proc/{pid}")).exists() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        !std::path::Path::new(&format!("/proc/{pid}")).exists()
    }

    /// Process state letter (field 3 of `/proc/<pid>/stat`), `None` when gone.
    #[cfg(target_os = "linux")]
    fn proc_state(pid: u32) -> Option<char> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        stat.rsplit_once(')')?
            .1
            .split_whitespace()
            .next()?
            .chars()
            .next()
    }

    #[cfg(target_os = "linux")]
    fn sleep_cmd(secs: &str) -> Command {
        let mut cmd = Command::new("sleep");
        cmd.arg(secs);
        cmd
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_find_own_processes_finds_spawned_child() {
        let mut child = sleep_cmd("31337")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to spawn sleep");
        let pids = find_own_processes(|a| a == ["sleep", "31337"]);
        let found = pids.contains(&child.id());
        let _ = child.kill();
        let _ = child.wait();
        assert!(found, "spawned sleep {} not in {pids:?}", child.id());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_parent_argv_reads_live_parent() {
        let mut child = sleep_cmd("31337")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to spawn sleep");
        let parent = parent_argv(child.id());
        let _ = child.kill();
        let _ = child.wait();
        let own: Vec<String> = std::env::args().collect();
        assert_eq!(parent, Some(own));
    }

    /// Dropping the handle terminates and reaps every publisher.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_publishers_drop_reaps_children() {
        let publishers = AvahiPublishers::start(
            vec![sleep_cmd("300"), sleep_cmd("300")],
            Duration::from_millis(100),
        )
        .expect("two sleep children must start");
        let pids = publishers.pids().to_vec();
        assert_eq!(pids.len(), 2);
        for &pid in &pids {
            assert!(
                matches!(proc_state(pid), Some('S' | 'R' | 'D')),
                "pid {pid} must be alive before the drop"
            );
        }
        drop(publishers);
        for pid in pids {
            assert!(
                proc_gone(pid, Duration::from_secs(2)),
                "pid {pid} still has a /proc entry after the drop (zombie or alive)"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_start_fails_and_reaps_when_one_child_exits() {
        let before = find_own_processes(|a| a == ["sleep", "299"]);
        let err = AvahiPublishers::start(
            vec![sleep_cmd("299"), Command::new("false")],
            Duration::from_millis(300),
        )
        .expect_err("a child that exits right away must make the start fail");
        assert!(err.contains("exit"), "{err}");
        assert!(err.contains("avahi-daemon"), "{err}");

        let end = std::time::Instant::now() + Duration::from_secs(1);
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
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The kernel ends a publisher when the thread that spawned it ends, even
    /// though nobody kills it. Mutation check: without the `pre_exec` hook the
    /// child keeps sleeping and this fails.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_pdeathsig_terminates_child_when_spawning_thread_exits() {
        let pid = std::thread::spawn(|| {
            let mut cmd = sleep_cmd("300");
            prepare_publisher_command(&mut cmd);
            let child = cmd.spawn().expect("failed to spawn sleep");
            let pid = child.id();
            // Dropping a `Child` neither kills nor waits for it.
            drop(child);
            pid
        })
        .join()
        .expect("spawning thread panicked");

        let end = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            match proc_state(pid) {
                None | Some('Z') => break,
                Some(state) => {
                    assert!(
                        std::time::Instant::now() < end,
                        "pid {pid} still in state {state} 2 s after its spawning thread ended"
                    );
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_owner_marker_and_process_group() {
        let mut cmd = sleep_cmd("300");
        prepare_publisher_command(&mut cmd);
        let mut child = cmd.spawn().expect("failed to spawn sleep");
        let pid = child.id();

        let environ = std::fs::read(format!("/proc/{pid}/environ")).unwrap_or_default();
        let expected = format!("{OWNER_ENV}={}", std::process::id());
        let has_marker = environ.split(|&b| b == 0).any(|e| e == expected.as_bytes());
        let marker = read_owner_marker(pid);
        let pgrp: Option<u32> = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| {
                s.rsplit_once(')')
                    .and_then(|(_, rest)| rest.split_whitespace().nth(2))
                    .and_then(|v| v.parse().ok())
            });

        let _ = child.kill();
        let _ = child.wait();

        assert!(has_marker, "{expected} not in the child's environment");
        assert_eq!(marker, OwnerMarker::Owner(std::process::id()));
        assert_eq!(pgrp, Some(pid), "the child must lead its own process group");
    }

    /// End to end through the host's avahi-daemon with a test service type
    /// that no B&O product browses: the instance is resolved by avahi-browse
    /// while the handle lives and is gone after the drop.
    #[test]
    #[ignore = "needs avahi-daemon and avahi-browse; announces one test service on the LAN"]
    fn test_avahi_publisher_on_this_host() {
        let instance = format!("beo-mozart-avahi-test-{}", std::process::id());
        let browse = || -> String {
            Command::new("timeout")
                .args(["5", "avahi-browse", "-rpt", "_beomozarttest._tcp"])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default()
        };
        let listed_within = |want: bool, within: Duration| -> bool {
            let end = std::time::Instant::now() + within;
            loop {
                if browse().contains(&instance) == want {
                    return true;
                }
                if std::time::Instant::now() >= end {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        };

        let mut cmd = Command::new(PUBLISHER);
        cmd.args([
            instance.as_str(),
            "_beomozarttest._tcp",
            "5222",
            "node=test",
        ]);
        let publishers = AvahiPublishers::start(vec![cmd], SETTLE).expect("publisher must start");
        let pid = publishers.pids()[0];

        let seen = listed_within(true, Duration::from_secs(5));
        drop(publishers);
        assert!(seen, "avahi-browse never listed {instance}");
        assert!(
            listed_within(false, Duration::from_secs(5)),
            "avahi-browse still lists {instance} 5 s after the drop"
        );
        #[cfg(target_os = "linux")]
        assert!(
            proc_gone(pid, Duration::from_secs(5)),
            "publisher {pid} still exists after the drop"
        );
        let _ = pid;
    }
}
