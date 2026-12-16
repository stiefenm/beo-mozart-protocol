//! mDNS service advertisement and JID generation.
//!
//! This module advertises the two DNS-SD services the library announces on
//! the local network (code-derived):
//!
//! - `_beocore._tcp` on port 5222 — the XMPP control plane
//! - `_bangolufsen._tcp` on port 80 — the REST API surface
//!
//! ## Backends
//!
//! Two backends publish them, chosen at runtime by [`MdnsBackend`] in
//! [`advertise_services_with`] (code-derived):
//!
//! - **avahi**: two `avahi-publish-service` child processes register the
//!   services with the host's avahi-daemon. [`MdnsBackend::Auto`] picks it
//!   when `avahi-publish-service` is on `PATH` and avahi-daemon's socket
//!   accepts a connection, and falls back to mdns-sd when it does not or when
//!   the publishers exit right after their start.
//! - **mdns-sd**: the in-process responder of the `mdns-sd` crate, on every
//!   platform. [`advertise_services`] always uses it.
//!
//! Both backends build their records from one private description, so they
//! publish the same service types, instance names, ports and TXT keys in the
//! same order: `_beocore._tcp` with the JID as instance, and
//! `_bangolufsen._tcp` with the instance `<name>-<run id>` and no `jid` key.
//! They differ in the SRV host name, the interfaces and address records, and
//! how the records are withdrawn (see [`advertise_services_with`]).
//!
//! The library installs no signal handler. Dropping the [`MdnsAdvertisement`]
//! withdraws the services with either backend; a program that wants an
//! orderly end on SIGINT or SIGTERM handles the signal itself and lets the
//! guard drop (see [`MdnsAdvertisement`] for what happens when it does not).
//!
//! In a live test (2026-12-01) a Beosound Level connected to port 5222 63 ms
//! after the library's first announcement of the `_beocore._tcp` service
//! (`docs/mdns-services.md`, section "Platform Limitation: avahi-daemon and
//! Userspace mDNS"). Which TXT keys a speaker reads is not shown. The XMPP
//! handshake follows the connection; see the [`xmpp`][crate::xmpp] module.
//!
//! The `ver` TXT value is the constant [`crate::xmpp::VER`] (code-derived).
//! XEP-0115 defines `ver` as a hash over a disco#info identity and its
//! features; the constant is not the hash of the library's own disco#info
//! answer (see [`crate::xmpp::VER`] and `docs/mdns-services.md`, section
//! "ver Hash Computation (XEP-0115)"). Whether a speaker compares the value
//! is untested.
//!
//! ## Information disclosure
//!
//! mDNS advertisement is inherently visible to all devices on the LAN. The
//! library announces by multicast DNS, so every host on the link can read the
//! TXT records it advertises.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mdns_sd::{ServiceDaemon, ServiceInfo};
use tracing::{debug, info, warn};

use crate::xmpp::VER;
use crate::BeoMozartError;

mod avahi;

/// How long dropping an [`MdnsAdvertisement`] waits for the daemon to finish
/// sending its goodbye packets.
const WITHDRAW_TIMEOUT: Duration = Duration::from_secs(1);

// ── JID generation ────────────────────────────────────────────────────────

/// Generate a unique JID for this library instance.
///
/// Format: `9999.0000001.{run_id}@products.bang-olufsen.com`
///
/// where `run_id = unix_epoch_secs % 100_000_000`.
///
/// The model prefix `9999` and item number `0000001` are synthetic values
/// that do not conflict with real B&O product JIDs.
pub fn generate_jid() -> String {
    format!("9999.0000001.{}@products.bang-olufsen.com", run_id_now())
}

// ── TXT record builders ──────────────────────────────────────────────────

/// Build TXT record key-value pairs for the `_beocore._tcp` service.
///
/// The `ver` value is taken from [`crate::xmpp::VER`]. That constant is not
/// part of the library's disco#info answer and is not the XEP-0115 hash of it;
/// see its documentation.
///
/// Returns a vector of `(key, value)` string pairs suitable for passing to
/// the `mdns-sd` [`ServiceInfo`] constructor.
pub fn build_beocore_txt_records(jid: &str, name: &str) -> Vec<(String, String)> {
    vec![
        ("ver".to_string(), VER.to_string()),
        ("txtvers".to_string(), "1".to_string()),
        ("spotify".to_string(), "1".to_string()),
        ("renderDelayMs".to_string(), "0".to_string()),
        ("node".to_string(), "beocore".to_string()),
        ("name".to_string(), name.to_string()),
        ("jid".to_string(), jid.to_string()),
        ("hash".to_string(), "sha-1".to_string()),
        ("connectiontype".to_string(), "WIRELESS".to_string()),
    ]
}

/// Build TXT record key-value pairs for the `_bangolufsen._tcp` service.
///
/// Dummy MAC addresses (`00:00:00:00:00:0X`) and `tn=9999` identify this as
/// a non-speaker device. The `fv` (firmware version) matches a version the
/// speakers recognize.
///
/// Returns the fifteen pairs both backends publish, in wire order, without a
/// `jid` key. The `jid` argument is not used and is kept for the signature:
/// the real speakers' records carry no `jid` key on this service, and a live
/// matrix on two speakers (firmware 6.5.0.26) showed that adding it changes
/// nothing a speaker reacts to, so the default advertisement stays on the
/// shape of the real speakers.
///
/// Returns a vector of `(key, value)` string pairs.
pub fn build_bangolufsen_txt_records(_jid: &str, name: &str) -> Vec<(String, String)> {
    bangolufsen_txt(name, run_id_now())
}

/// The run id of this advertisement: unix seconds modulo 100 000 000, the
/// number in the JID of [`generate_jid`], in the `sn` TXT value and in the
/// `_bangolufsen._tcp` instance name `<name>-<run id>`.
fn run_id_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
        % 100_000_000
}

/// The fifteen `_bangolufsen._tcp` TXT pairs without a `jid` key, in wire
/// order, as both backends publish them. [`MdnsVariant::BangolufsenJid`] is
/// the only shape that appends a `jid` pair.
fn bangolufsen_txt(name: &str, run_id: u64) -> Vec<(String, String)> {
    vec![
        ("wa".to_string(), "00:00:00:00:00:01".to_string()),
        ("ua".to_string(), "00:00:00:00:00:02".to_string()),
        ("tn".to_string(), "9999".to_string()),
        ("sr".to_string(), "s".to_string()),
        ("sn".to_string(), run_id.to_string()),
        ("pp".to_string(), "0".to_string()),
        ("in".to_string(), "0000001".to_string()),
        ("hr".to_string(), "g".to_string()),
        ("fv".to_string(), "6.2.0.44".to_string()),
        ("fn".to_string(), name.to_string()),
        ("fb".to_string(), "rel".to_string()),
        ("ea".to_string(), "00:00:00:00:00:03".to_string()),
        ("cf".to_string(), "0".to_string()),
        ("bu".to_string(), "/api/v1/".to_string()),
        ("ba".to_string(), "00:00:00:00:00:04".to_string()),
    ]
}

/// `our_name` lower-cased with spaces replaced by hyphens: the host name of
/// the mdns-sd backend and the instance stem of the `-mdns` shape.
fn slug(our_name: &str) -> String {
    our_name.to_lowercase().replace(' ', "-")
}

// ── Test-only advertisement variants ─────────────────────────────────────

/// One advertisement variant of the live matrix of mDNS fields (test-only).
///
/// Every variant except [`MdnsVariant::Control`] changes exactly one field
/// against the control, which is the avahi output of the library's default
/// run. The matrix measures which advertised fields a speaker reads; see
/// `docs/mdns-services.md`. Every variant keeps the synthetic
/// `9999.0000001.<run_id>` identity, `tn=9999` and the dummy MAC values, so a
/// variant cannot be mistaken for a B&O product.
///
/// Production code uses [`advertise_services_with`]; variants are published
/// through [`advertise_services_with_variant`] with [`MdnsBackend::Avahi`]
/// only.
#[doc(hidden)]
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MdnsVariant {
    /// The default advertisement of both backends (the avahi output of earlier
    /// releases).
    Control,
    /// The `_beocore._tcp` instance is `<our_name>-<run_id>` instead of the
    /// JID; the `jid` TXT key keeps the JID.
    BeocoreInstanceName,
    /// The `_beocore._tcp` TXT record has no `jid` key.
    BeocoreNoJid,
    /// The `_beocore._tcp` `jid` TXT value is a second synthetic JID that
    /// differs from the instance (see [`mismatch_jid`]).
    BeocoreJidMismatch,
    /// The `_bangolufsen._tcp` instance is `<slug>-mdns` (the mdns-sd shape).
    BangolufsenInstanceMdns,
    /// The `_bangolufsen._tcp` TXT record ends with a `jid` key (the mdns-sd
    /// shape).
    BangolufsenJid,
}

impl MdnsVariant {
    /// Every variant, in matrix order.
    pub const ALL: [MdnsVariant; 6] = [
        MdnsVariant::Control,
        MdnsVariant::BeocoreInstanceName,
        MdnsVariant::BeocoreNoJid,
        MdnsVariant::BeocoreJidMismatch,
        MdnsVariant::BangolufsenInstanceMdns,
        MdnsVariant::BangolufsenJid,
    ];

    /// The name used on the command line and in logs.
    pub fn name(self) -> &'static str {
        match self {
            MdnsVariant::Control => "control",
            MdnsVariant::BeocoreInstanceName => "beocore-instance-name",
            MdnsVariant::BeocoreNoJid => "beocore-no-jid",
            MdnsVariant::BeocoreJidMismatch => "beocore-jid-mismatch",
            MdnsVariant::BangolufsenInstanceMdns => "bangolufsen-instance-mdns",
            MdnsVariant::BangolufsenJid => "bangolufsen-jid",
        }
    }

    /// The variant called `name`. The comparison is exact: case-sensitive,
    /// and the library does not trim.
    pub fn from_name(name: &str) -> Option<MdnsVariant> {
        MdnsVariant::ALL.into_iter().find(|v| v.name() == name)
    }
}

/// The second synthetic JID of [`MdnsVariant::BeocoreJidMismatch`]:
/// `9999.0000001.<(run_id + 50000000) % 100000000>@products.bang-olufsen.com`.
/// It stays in the `9999.0000001.` family and differs from the JID of the same
/// run id by half the run-id range.
fn mismatch_jid(run_id: u64) -> String {
    format!(
        "9999.0000001.{}@products.bang-olufsen.com",
        (run_id + 50_000_000) % 100_000_000
    )
}

/// One advertised DNS-SD record as plain data, so that a backend only maps it
/// to its own API.
struct ServiceRecord {
    /// The service type without the `.local.` suffix, for example
    /// `_beocore._tcp`.
    service_type: &'static str,
    port: u16,
    instance: String,
    /// TXT key and value pairs in wire order.
    txt: Vec<(String, String)>,
}

/// The two records the library advertises for one run.
struct ServiceSpec {
    beocore: ServiceRecord,
    bangolufsen: ServiceRecord,
}

impl ServiceSpec {
    /// The records of `variant` for `our_jid` and `our_name`; `run_id` is the
    /// run id of this advertisement ([`run_id_now`]).
    ///
    /// [`MdnsVariant::Control`] is what both backends publish by default; it
    /// reproduces what the avahi backend published before the variants
    /// existed.
    fn new(our_jid: &str, our_name: &str, run_id: u64, variant: MdnsVariant) -> ServiceSpec {
        let mut beocore = ServiceRecord {
            service_type: "_beocore._tcp",
            port: 5222,
            instance: our_jid.to_string(),
            txt: build_beocore_txt_records(our_jid, our_name),
        };
        let mut bangolufsen = ServiceRecord {
            service_type: "_bangolufsen._tcp",
            port: 80,
            instance: format!("{our_name}-{run_id}"),
            txt: bangolufsen_txt(our_name, run_id),
        };
        match variant {
            MdnsVariant::Control => {}
            MdnsVariant::BeocoreNoJid => beocore.txt.retain(|(key, _)| key != "jid"),
            MdnsVariant::BeocoreInstanceName => {
                beocore.instance = format!("{our_name}-{run_id}");
            }
            MdnsVariant::BeocoreJidMismatch => {
                for (key, value) in &mut beocore.txt {
                    if key == "jid" {
                        *value = mismatch_jid(run_id);
                    }
                }
            }
            MdnsVariant::BangolufsenInstanceMdns => {
                bangolufsen.instance = format!("{}-mdns", slug(our_name));
            }
            MdnsVariant::BangolufsenJid => {
                bangolufsen
                    .txt
                    .push(("jid".to_string(), our_jid.to_string()));
            }
        }
        ServiceSpec {
            beocore,
            bangolufsen,
        }
    }
}

// ── Backend selection ─────────────────────────────────────────────────────

/// Which mDNS backend [`advertise_services_with`] uses.
///
/// The enum is `#[non_exhaustive]`: a `match` on it outside this crate needs a
/// wildcard arm, so later versions can add backends without a breaking
/// release. The default is [`MdnsBackend::Auto`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum MdnsBackend {
    /// avahi-daemon when it is usable, mdns-sd otherwise (the default).
    ///
    /// Uses `avahi-publish-service` when the program is on `PATH` and
    /// avahi-daemon's socket (`/run/avahi-daemon/socket` or
    /// `/var/run/avahi-daemon/socket`) accepts a connection within 500 ms.
    /// Falls back to mdns-sd when either check fails, when the publishers exit
    /// within 300 ms of their start, or when the JID or name is empty or starts
    /// with `-`. Off unix both checks fail, so it always uses mdns-sd.
    #[default]
    Auto,
    /// `avahi-publish-service` through avahi-daemon, without a fallback.
    ///
    /// Needs only the program on `PATH`; the socket is not checked. When the
    /// program is missing, the publishers exit within 300 ms or an argument is
    /// not usable, [`advertise_services_with`] returns an error.
    Avahi,
    /// The in-process `mdns-sd` responder, as [`advertise_services`] uses it.
    /// Never touches avahi.
    MdnsSd,
}

/// The outcome of [`select_backend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Selection {
    /// Start the avahi publishers; on failure use mdns-sd if `fallback`.
    Avahi { fallback: bool },
    /// Use mdns-sd.
    MdnsSd,
    /// The requested backend cannot be used, for the given reason.
    Unavailable(&'static str),
}

/// The selection rule of [`MdnsBackend`], given what [`avahi::probe`] found.
fn select_backend(requested: MdnsBackend, probe: avahi::AvahiProbe) -> Selection {
    match requested {
        MdnsBackend::Auto if probe.publisher_on_path && probe.daemon_reachable => {
            Selection::Avahi { fallback: true }
        }
        MdnsBackend::Auto => Selection::MdnsSd,
        MdnsBackend::Avahi if probe.publisher_on_path => Selection::Avahi { fallback: false },
        MdnsBackend::Avahi => Selection::Unavailable("avahi-publish-service is not on PATH"),
        MdnsBackend::MdnsSd => Selection::MdnsSd,
    }
}

// ── mDNS service advertisement ────────────────────────────────────────────

/// A live mDNS advertisement of the `_beocore._tcp` and `_bangolufsen._tcp`
/// services, returned by [`advertise_services_with`] and
/// [`advertise_services`]. [`MdnsAdvertisement::backend`] tells which backend
/// publishes them.
///
/// **Dropping it withdraws the advertisement**, with either backend:
///
/// - **avahi**: each `avahi-publish-service` child gets SIGTERM, so it
///   withdraws its entry from avahi-daemon; after up to 500 ms whatever is
///   left is killed, and every child is reaped. The drop blocks for about
///   0.6 s at most.
/// - **mdns-sd**: the `mdns-sd` daemon does not withdraw on its own: a
///   [`ServiceDaemon`] has no `Drop` implementation, its thread keeps
///   announcing after the last handle is gone, and no goodbye record (TTL 0)
///   is sent unless `ServiceDaemon::shutdown` is called (verified for
///   `mdns-sd` 0.20.0 on the loopback interface). This guard calls
///   `shutdown`, which sends the goodbyes for every registered service on
///   every interface and then stops the daemon thread. The drop blocks for at
///   most one second while the daemon sends the goodbyes, so the packets are
///   on the wire even when the process exits right afterwards.
///
/// Without a withdrawal the `_beocore._tcp` instance of this run, whose name
/// is the per-run JID, stays in the speakers' mDNS caches for the PTR/TXT
/// record TTL of 4500 s (75 min) and a speaker keeps trying to connect to it.
///
/// **When the process is killed** and no destructor runs (SIGKILL, abort, a
/// signal without a handler): on Linux the kernel sends SIGTERM to the avahi
/// publishers when the thread that owns them ends (`PR_SET_PDEATHSIG`), so
/// they still withdraw; on other platforms they keep running. The mdns-sd
/// backend cannot send goodbyes then, and its records age out of the speaker
/// caches. The library installs no signal handler: a program that wants an
/// orderly end handles SIGINT and SIGTERM itself and lets this guard drop.
///
/// The type is `Send` and `Sync`.
pub struct MdnsAdvertisement {
    inner: Advertiser,
}

/// The backend that keeps an [`MdnsAdvertisement`] alive.
enum Advertiser {
    MdnsSd(ServiceDaemon),
    Avahi(avahi::AvahiPublishers),
}

impl MdnsAdvertisement {
    /// Wrap a daemon that already has its services registered.
    fn from_daemon(daemon: ServiceDaemon) -> Self {
        Self {
            inner: Advertiser::MdnsSd(daemon),
        }
    }

    /// The backend that publishes the services: [`MdnsBackend::Avahi`] or
    /// [`MdnsBackend::MdnsSd`], never [`MdnsBackend::Auto`].
    pub fn backend(&self) -> MdnsBackend {
        match self.inner {
            Advertiser::MdnsSd(_) => MdnsBackend::MdnsSd,
            Advertiser::Avahi(_) => MdnsBackend::Avahi,
        }
    }
}

impl std::fmt::Debug for MdnsAdvertisement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("MdnsAdvertisement");
        d.field("backend", &self.backend());
        if let Advertiser::Avahi(publishers) = &self.inner {
            d.field("publisher_pids", &publishers.pids());
        }
        d.finish_non_exhaustive()
    }
}

impl Drop for MdnsAdvertisement {
    fn drop(&mut self) {
        let daemon = match &self.inner {
            Advertiser::MdnsSd(daemon) => daemon,
            // The publishers are withdrawn by their own drop, right after this
            // body runs.
            Advertiser::Avahi(_) => return,
        };
        match daemon.shutdown() {
            Ok(status) => {
                // The daemon sends the goodbyes while it handles the exit
                // command and answers afterwards, so waiting for the answer is
                // what keeps the packets from being lost at process exit.
                if status.recv_timeout(WITHDRAW_TIMEOUT).is_err() {
                    warn!(
                        "mDNS daemon did not confirm shutdown within {:?}; \
                         the goodbye packets may not have been sent",
                        WITHDRAW_TIMEOUT
                    );
                }
            }
            // The daemon thread already exited: nothing is left to withdraw.
            Err(mdns_sd::Error::DaemonShutdown) => debug!("mDNS daemon already stopped"),
            // Any other failure (command queue full, loopback signal socket
            // error) means the exit command was not delivered, so no goodbye
            // went out and the speakers may keep this run's entry cached.
            Err(e) => {
                warn!("mDNS goodbye not sent: {e}; speakers may keep this run's entry cached")
            }
        }
    }
}

/// Advertise `_beocore._tcp` and `_bangolufsen._tcp` services on the local network.
///
/// This function always uses the in-process mdns-sd responder;
/// [`advertise_services_with`] selects the backend at runtime.
///
/// Creates a [`ServiceDaemon`] and registers both services. The advertisement
/// stays up as long as the returned [`MdnsAdvertisement`] is alive; dropping
/// it sends goodbye records for both services and stops the daemon.
///
/// The hostname is derived from `our_name`: lower-cased with spaces replaced
/// by hyphens, and `.local.` appended per mDNS convention.
///
/// The records are the ones [`advertise_services_with`] describes for both
/// backends.
///
/// Addresses come from every interface mdns-sd selects (IPv4 and IPv6,
/// including loopback and virtual bridges) and follow address changes. The
/// XMPP listener accepts IPv4 only. Restricting announcements to the
/// speaker-facing interface is deferred.
/// A successful `register()` does not by itself prove an announcement, which
/// is why the `test_service_infos_have_addresses_or_addr_auto` unit test
/// guards the address set.
///
/// # Errors
///
/// Returns [`BeoMozartError::Mdns`] if the daemon cannot be created or if
/// service registration fails.
pub fn advertise_services(
    our_jid: &str,
    our_name: &str,
) -> Result<MdnsAdvertisement, BeoMozartError> {
    advertise_with_mdns_sd(our_jid, our_name)
}

/// The mdns-sd registration shared by [`advertise_services`] and
/// [`advertise_services_with`].
fn advertise_with_mdns_sd(
    our_jid: &str,
    our_name: &str,
) -> Result<MdnsAdvertisement, BeoMozartError> {
    let daemon = ServiceDaemon::new().map_err(|e| BeoMozartError::Mdns(e.to_string()))?;
    // From here on the guard owns the daemon, so a failed `register` below
    // still shuts the daemon down instead of leaking its thread. (The handle
    // used for `register` is a clone; a `ServiceDaemon` has no `Drop`.)
    let advertisement = MdnsAdvertisement::from_daemon(daemon.clone());

    let spec = ServiceSpec::new(our_jid, our_name, run_id_now(), MdnsVariant::Control);
    let hostname = format!("{}.local.", slug(our_name));
    for info in build_service_infos(&spec, &hostname)? {
        daemon
            .register(info)
            .map_err(|e| BeoMozartError::Mdns(e.to_string()))?;
    }

    Ok(advertisement)
}

/// Advertise `_beocore._tcp` and `_bangolufsen._tcp` with the backend chosen
/// by `backend` (see [`MdnsBackend`] for the rule).
///
/// For [`MdnsBackend::Auto`] and [`MdnsBackend::Avahi`] the call first
/// terminates left-over publishers of an ended program
/// ([`sweep_stale_publishers`]), then checks the avahi path. The chosen
/// backend is logged at info (`mDNS: using avahi-publish-service` or
/// `mDNS: using mdns-sd library`); a failed avahi start that falls back is
/// logged at warn.
///
/// The call blocks for up to about one second (the probe plus the 300 ms the
/// publishers must survive), so async code calls it from a blocking context,
/// for example `tokio::task::spawn_blocking`.
///
/// Both backends publish the same records: `_beocore._tcp` on port 5222 with
/// the instance `our_jid`, and `_bangolufsen._tcp` on port 80 with the
/// instance `<our_name>-<run_id>` (run id = unix seconds modulo 100 000 000)
/// and a TXT record without a `jid` key; the TXT keys are the same and in the
/// same order. They differ only in what is not a record field the library
/// chooses:
///
/// - the SRV host name: avahi-daemon announces its own host name, mdns-sd
///   announces `<slug>.local.` (`slug` = `our_name` lower-cased, spaces
///   replaced by hyphens);
/// - the interfaces and address records: mdns-sd announces on every
///   interface that has an address, avahi-daemon on its own set of
///   interfaces;
/// - the withdrawal: dropping the advertisement ends the avahi publishers,
///   which withdraw their entries, or shuts the mdns-sd daemon down, which
///   sends the goodbyes.
///
/// # Errors
///
/// Returns [`BeoMozartError::Mdns`] when the mdns-sd daemon cannot be created
/// or a registration fails, and, for [`MdnsBackend::Avahi`] only, when
/// `avahi-publish-service` is not on `PATH`, `our_jid` or `our_name` is empty
/// or starts with `-`, or the publishers do not start or exit within 300 ms.
pub fn advertise_services_with(
    our_jid: &str,
    our_name: &str,
    backend: MdnsBackend,
) -> Result<MdnsAdvertisement, BeoMozartError> {
    advertise_services_with_variant(our_jid, our_name, backend, MdnsVariant::Control)
}

/// [`advertise_services_with`] for one [`MdnsVariant`] (test-only).
///
/// A variant other than [`MdnsVariant::Control`] needs
/// [`MdnsBackend::Avahi`]; with any other backend the call returns
/// [`BeoMozartError::Mdns`] naming the variant, before the sweep and before
/// any publisher starts. With [`MdnsVariant::Control`] it is exactly
/// [`advertise_services_with`].
///
/// # Errors
///
/// The errors of [`advertise_services_with`], and the refusal above.
#[doc(hidden)]
pub fn advertise_services_with_variant(
    our_jid: &str,
    our_name: &str,
    backend: MdnsBackend,
    variant: MdnsVariant,
) -> Result<MdnsAdvertisement, BeoMozartError> {
    if variant != MdnsVariant::Control && backend != MdnsBackend::Avahi {
        return Err(BeoMozartError::Mdns(format!(
            "mDNS variant {} needs MdnsBackend::Avahi",
            variant.name()
        )));
    }
    if backend != MdnsBackend::MdnsSd {
        avahi::sweep(our_name);
        let probe = avahi::probe();
        match select_backend(backend, probe) {
            Selection::Avahi { fallback } => match start_avahi(our_jid, our_name, variant) {
                Ok(publishers) => {
                    info!("mDNS: using avahi-publish-service");
                    return Ok(MdnsAdvertisement {
                        inner: Advertiser::Avahi(publishers),
                    });
                }
                Err(e) if fallback => {
                    warn!(error = %e, "mDNS: avahi-publish-service failed, falling back to mdns-sd");
                }
                Err(e) => return Err(BeoMozartError::Mdns(e)),
            },
            Selection::MdnsSd => {
                if probe.publisher_on_path && !probe.daemon_reachable {
                    info!("mDNS: avahi-daemon not reachable, not using avahi-publish-service");
                }
            }
            Selection::Unavailable(reason) => return Err(BeoMozartError::Mdns(reason.to_string())),
        }
    }

    info!("mDNS: using mdns-sd library");
    advertise_with_mdns_sd(our_jid, our_name)
}

/// Check the arguments and start the two avahi publishers.
fn start_avahi(
    our_jid: &str,
    our_name: &str,
    variant: MdnsVariant,
) -> Result<avahi::AvahiPublishers, String> {
    avahi::check_publisher_arg(our_jid).map_err(|e| format!("JID: {e}"))?;
    avahi::check_publisher_arg(our_name).map_err(|e| format!("name: {e}"))?;
    avahi::AvahiPublishers::start(
        avahi::avahi_publish_commands(our_jid, our_name, variant)?,
        avahi::SETTLE,
    )
}

/// Terminate this user's `avahi-publish-service` processes for `our_name`
/// that an ended program left behind. Returns the number of processes sent
/// SIGTERM; always 0 off Linux (it reads `/proc`).
///
/// [`advertise_services_with`] calls it for [`MdnsBackend::Auto`] and
/// [`MdnsBackend::Avahi`]. A process qualifies only when all of these hold:
///
/// - it belongs to the same real uid and runs `avahi-publish-service`;
/// - it publishes one of the two instances the avahi backend uses: a
///   `_beocore._tcp` instance whose name starts with `9999.0000001.`, or the
///   `_bangolufsen._tcp` instance `<our_name>-<digits>`; or one of the two
///   shapes that only a test-only [`MdnsVariant`] run publishes: a
///   `_beocore._tcp` instance `<our_name>-<digits>`, or the
///   `_bangolufsen._tcp` instance `<slug>-mdns` (`slug` = `our_name`
///   lower-cased, spaces replaced by hyphens);
/// - when its environment holds `BEO_MOZART_AVAHI_OWNER=<pid>` (set by this
///   library): its parent is not that pid, so its owner has ended. The
///   publishers of a running program are never touched;
/// - when the variable is absent (publishers of beo-stream before 0.2.1): its
///   parent is not a running `beo-stream`.
///
/// A process whose environment cannot be read is never terminated.
pub fn sweep_stale_publishers(our_name: &str) -> usize {
    avahi::sweep(our_name)
}

/// Build the two [`ServiceInfo`] entries the mdns-sd backend registers from
/// `spec`, the same records the avahi backend publishes: `_beocore._tcp`
/// (instance = JID, port 5222) and `_bangolufsen._tcp` (instance =
/// `<name>-<run id>`, port 80, no `jid` key), the TXT pairs in the order of
/// the record, both on `hostname`.
fn build_service_infos(
    spec: &ServiceSpec,
    hostname: &str,
) -> Result<[ServiceInfo; 2], BeoMozartError> {
    Ok([
        service_info(&spec.beocore, hostname)?,
        service_info(&spec.bangolufsen, hostname)?,
    ])
}

/// The only place a [`ServiceInfo`] is constructed in this crate.
fn service_info(record: &ServiceRecord, hostname: &str) -> Result<ServiceInfo, BeoMozartError> {
    ServiceInfo::new(
        &format!("{}.local.", record.service_type),
        &record.instance,
        hostname,
        // In mdns-sd 0.20 an empty string is an EMPTY address set. Only
        // `enable_addr_auto()` makes the daemon fill in the host's interface
        // addresses at registration and keep them current. Without it
        // `register()` succeeds but nothing is ever announced.
        "",
        record.port,
        // A slice of pairs keeps the order and drops a repeated key; a
        // `HashMap` would publish the keys in random order.
        record.txt.as_slice(),
    )
    .map(|info| info.enable_addr_auto())
    .map_err(|e| BeoMozartError::Mdns(e.to_string()))
}

// ── Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xmpp::VER;

    // ── generate_jid tests ────────────────────────────────────────────────

    #[test]
    fn test_generate_jid_format() {
        let jid = generate_jid();
        assert!(
            jid.starts_with("9999.0000001."),
            "JID must start with '9999.0000001.'. Got: {}",
            jid
        );
        assert!(
            jid.ends_with("@products.bang-olufsen.com"),
            "JID must end with '@products.bang-olufsen.com'. Got: {}",
            jid
        );
    }

    #[test]
    fn test_generate_jid_run_id_is_epoch_mod() {
        let jid = generate_jid();
        let prefix = "9999.0000001.";
        let suffix = "@products.bang-olufsen.com";
        let start = jid.find(prefix).unwrap() + prefix.len();
        let end = jid.find(suffix).unwrap();
        let run_id_str = &jid[start..end];

        // run_id = epoch_secs % 100_000_000 → at most 8 digits, all numeric
        assert!(
            run_id_str.len() <= 8,
            "run_id must be at most 8 digits (epoch % 100_000_000). Got: '{}'",
            run_id_str
        );
        assert!(
            run_id_str.chars().all(|c| c.is_ascii_digit()),
            "run_id must be all digits. Got: '{}'",
            run_id_str
        );

        let run_id: u64 = run_id_str.parse().unwrap();
        assert!(
            run_id < 100_000_000,
            "run_id must be < 100_000_000. Got: {}",
            run_id
        );
    }

    // ── build_beocore_txt_records tests ───────────────────────────────────

    #[test]
    fn test_build_beocore_txt_records_has_jid() {
        let records = build_beocore_txt_records("test@jid", "TestName");
        let find = |k: &str| {
            records
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(
            find("jid"),
            Some("test@jid"),
            "beocore TXT must have jid key"
        );
    }

    #[test]
    fn test_build_beocore_txt_records_ver_matches_constant() {
        let records = build_beocore_txt_records("test@jid", "TestName");
        let ver_value = records
            .iter()
            .find(|(k, _)| k == "ver")
            .map(|(_, v)| v.as_str())
            .expect("beocore TXT must have ver key");
        assert_eq!(
            ver_value, VER,
            "beocore TXT 'ver' must equal xmpp::VER constant"
        );
    }

    #[test]
    fn test_build_beocore_txt_records_contains_required_keys() {
        let records = build_beocore_txt_records("test@jid", "TestName");
        let keys: Vec<&str> = records.iter().map(|(k, _)| k.as_str()).collect();
        for required in &[
            "ver",
            "txtvers",
            "spotify",
            "renderDelayMs",
            "node",
            "name",
            "jid",
            "hash",
            "connectiontype",
        ] {
            assert!(
                keys.contains(required),
                "beocore TXT records missing key '{}'. Keys: {:?}",
                required,
                keys
            );
        }
    }

    #[test]
    fn test_build_beocore_txt_records_name_value() {
        let records = build_beocore_txt_records("test@jid", "TestName");
        let find = |k: &str| {
            records
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(find("name"), Some("TestName"));
        assert_eq!(find("txtvers"), Some("1"));
        assert_eq!(find("node"), Some("beocore"));
    }

    // ── build_bangolufsen_txt_records tests ───────────────────────────────

    #[test]
    fn test_build_bangolufsen_txt_records_contains_required_keys() {
        let records = build_bangolufsen_txt_records("test@jid", "TestName");
        let keys: Vec<&str> = records.iter().map(|(k, _)| k.as_str()).collect();
        for required in &["fn", "fv", "fb", "bu", "cf", "tn", "sr", "pp", "hr"] {
            assert!(
                keys.contains(required),
                "bangolufsen TXT records missing key '{}'. Keys: {:?}",
                required,
                keys
            );
        }
    }

    /// The published `_bangolufsen._tcp` record has no `jid` key, and
    /// `build_bangolufsen_txt_records` returns exactly its keys.
    #[test]
    fn test_build_bangolufsen_txt_records_matches_the_published_keys() {
        let records = build_bangolufsen_txt_records(TEST_JID, "Test Name");
        let keys: Vec<&str> = records.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            keys,
            [
                "wa", "ua", "tn", "sr", "sn", "pp", "in", "hr", "fv", "fn", "fb", "ea", "cf", "bu",
                "ba"
            ]
        );
        assert!(!keys.contains(&"jid"));
        let spec = ServiceSpec::new(TEST_JID, "Test Name", 12345678, MdnsVariant::Control);
        let published: Vec<&str> = spec
            .bangolufsen
            .txt
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(keys, published);
    }

    #[test]
    fn test_build_bangolufsen_txt_records_values() {
        let records = build_bangolufsen_txt_records("test@jid", "TestName");
        let find = |k: &str| {
            records
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(find("fn"), Some("TestName"), "fn must be the name arg");
        assert_eq!(find("fv"), Some("6.2.0.44"), "fv must be 6.2.0.44");
        assert_eq!(find("bu"), Some("/api/v1/"), "bu must be /api/v1/");
        assert_eq!(find("tn"), Some("9999"), "tn must be 9999");
    }

    // ── MdnsVariant tests ─────────────────────────────────────────────────

    #[test]
    fn test_variant_from_name_is_exact_and_round_trips() {
        for variant in MdnsVariant::ALL {
            assert_eq!(MdnsVariant::from_name(variant.name()), Some(variant));
        }
        assert_eq!(
            MdnsVariant::from_name("beocore-no-jid"),
            Some(MdnsVariant::BeocoreNoJid)
        );
        // No trimming and no case folding inside the library.
        for bad in ["CONTROL", "Control", " control", "control ", "", "bogus"] {
            assert_eq!(MdnsVariant::from_name(bad), None, "{bad:?}");
        }
        let names: Vec<&str> = MdnsVariant::ALL.iter().map(|v| v.name()).collect();
        assert_eq!(
            names,
            [
                "control",
                "beocore-instance-name",
                "beocore-no-jid",
                "beocore-jid-mismatch",
                "bangolufsen-instance-mdns",
                "bangolufsen-jid",
            ]
        );
    }

    /// A non-control variant needs the avahi backend; the refusal happens
    /// before the sweep and before any publisher starts.
    #[test]
    fn test_variant_with_other_backend_is_refused_before_anything_starts() {
        for backend in [MdnsBackend::MdnsSd, MdnsBackend::Auto] {
            let err = advertise_services_with_variant(
                TEST_JID,
                "Test Name",
                backend,
                MdnsVariant::BeocoreNoJid,
            )
            .expect_err("a variant must be refused for a backend other than Avahi");
            let text = err.to_string();
            assert!(matches!(err, BeoMozartError::Mdns(_)), "{text}");
            assert!(text.contains("beocore-no-jid"), "{text}");
            assert!(text.contains("MdnsBackend::Avahi"), "{text}");
        }
    }

    #[test]
    fn test_mismatch_jid_stays_in_the_family_and_differs() {
        assert_eq!(
            mismatch_jid(12345678),
            "9999.0000001.62345678@products.bang-olufsen.com"
        );
        assert_ne!(mismatch_jid(12345678), TEST_JID);
        // The run id wraps inside the 8-digit range.
        assert_eq!(
            mismatch_jid(99_999_999),
            "9999.0000001.49999999@products.bang-olufsen.com"
        );
        for run_id in [0, 1, 50_000_000, 99_999_999] {
            let jid = mismatch_jid(run_id);
            assert!(jid.starts_with("9999.0000001."), "{jid}");
            assert!(jid.ends_with("@products.bang-olufsen.com"), "{jid}");
            assert_ne!(
                jid,
                format!("9999.0000001.{run_id}@products.bang-olufsen.com")
            );
        }
    }

    // ── ServiceInfo construction tests ──────────────────────────

    const TEST_JID: &str = "9999.0000001.12345678@products.bang-olufsen.com";

    fn control_spec() -> ServiceSpec {
        ServiceSpec::new(TEST_JID, "Test Name", 12345678, MdnsVariant::Control)
    }

    #[test]
    fn test_service_infos_have_addresses_or_addr_auto() {
        let infos = build_service_infos(&control_spec(), "test-name.local.").unwrap();
        for info in &infos {
            assert!(
                info.is_addr_auto() || !info.get_addresses().is_empty(),
                "service {} has no addresses and addr_auto is off: mdns-sd would never \
                 announce it",
                info.get_type()
            );
        }
    }

    #[test]
    fn test_service_infos_types_ports_hostname_and_jid() {
        let infos = build_service_infos(&control_spec(), "test-name.local.").unwrap();
        assert_eq!(infos[0].get_type(), "_beocore._tcp.local.");
        assert_eq!(infos[0].get_port(), 5222);
        assert_eq!(infos[1].get_type(), "_bangolufsen._tcp.local.");
        assert_eq!(infos[1].get_port(), 80);
        for info in &infos {
            assert_eq!(info.get_hostname(), "test-name.local.");
        }
        // The `_beocore._tcp` record carries the jid key, the
        // `_bangolufsen._tcp` record does not.
        assert_eq!(infos[0].get_property_val_str("jid"), Some(TEST_JID));
        assert_eq!(infos[1].get_property_val_str("jid"), None);
        // mdns-sd DNS-escapes dots inside the instance label.
        let escaped_jid = TEST_JID.replace('.', "\\.");
        assert!(
            infos[0].get_fullname().starts_with(&escaped_jid),
            "fullname: {}",
            infos[0].get_fullname()
        );
        assert!(
            infos[1].get_fullname().starts_with("Test Name-12345678."),
            "fullname: {}",
            infos[1].get_fullname()
        );
    }

    /// Both backends build their records from one `ServiceSpec`, so the
    /// avahi arguments and the mdns-sd `ServiceInfo`s agree record by record:
    /// service type, instance, port and the TXT pairs in the same order.
    /// A change to either mapping that makes one backend publish something
    /// else (a different instance, a reordered or extra TXT key) fails here.
    #[test]
    fn test_backends_publish_the_same_records() {
        let spec = control_spec();
        let avahi_args = avahi::avahi_publish_args(&spec);
        let infos = build_service_infos(&spec, "test-name.local.").unwrap();
        assert_eq!(avahi_args.len(), infos.len());
        for (args, info) in avahi_args.iter().zip(infos.iter()) {
            let (instance, service_type, port, txt) = (&args[0], &args[1], &args[2], &args[3..]);
            assert_eq!(info.get_type(), format!("{service_type}.local."));
            assert_eq!(info.get_port().to_string(), *port);
            assert_eq!(
                info.get_fullname(),
                format!("{}.{service_type}.local.", instance.replace('.', "\\.")),
                "instance of {service_type}"
            );
            let published: Vec<String> = info
                .get_properties()
                .iter()
                .map(|p| format!("{}={}", p.key(), p.val_str()))
                .collect();
            assert_eq!(published, txt, "TXT pairs of {service_type}");
        }
        // The shape the speakers connected to in the live matrix.
        assert_eq!(avahi_args[0][0], TEST_JID);
        assert_eq!(avahi_args[1][0], "Test Name-12345678");
        assert!(infos[0].get_property_val_str("jid").is_some());
        assert!(infos[1].get_property_val_str("jid").is_none());
    }

    // ── Backend selection tests ──────────────────────────────────────────

    #[test]
    fn test_select_backend_table() {
        use MdnsBackend::{Auto, Avahi, MdnsSd};
        let probe = |publisher_on_path, daemon_reachable| avahi::AvahiProbe {
            publisher_on_path,
            daemon_reachable,
        };
        let cases = [
            (Auto, (true, true), Selection::Avahi { fallback: true }),
            (Auto, (true, false), Selection::MdnsSd),
            (Auto, (false, true), Selection::MdnsSd),
            (Auto, (false, false), Selection::MdnsSd),
            (Avahi, (true, true), Selection::Avahi { fallback: false }),
            (Avahi, (true, false), Selection::Avahi { fallback: false }),
            (MdnsSd, (true, true), Selection::MdnsSd),
            (MdnsSd, (true, false), Selection::MdnsSd),
            (MdnsSd, (false, true), Selection::MdnsSd),
            (MdnsSd, (false, false), Selection::MdnsSd),
        ];
        for (requested, (on_path, reachable), want) in cases {
            assert_eq!(
                select_backend(requested, probe(on_path, reachable)),
                want,
                "{requested:?} with publisher_on_path={on_path} daemon_reachable={reachable}"
            );
        }
        for reachable in [true, false] {
            match select_backend(Avahi, probe(false, reachable)) {
                Selection::Unavailable(reason) => assert!(reason.contains("PATH"), "{reason}"),
                other => panic!("Avahi without the program on PATH gave {other:?}"),
            }
        }
        assert_eq!(MdnsBackend::default(), Auto);
    }

    /// Losing an auto trait would be a breaking change for callers that move
    /// the guard into a task or share it.
    #[test]
    fn test_mdns_advertisement_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<MdnsAdvertisement>();
    }

    #[test]
    fn test_advertisement_reports_its_backend() {
        let advertisement = MdnsAdvertisement::from_daemon(ServiceDaemon::new().unwrap());
        assert_eq!(advertisement.backend(), MdnsBackend::MdnsSd);
        assert!(format!("{advertisement:?}").contains("MdnsSd"));
    }

    // ── MdnsAdvertisement withdrawal tests ────────────────────────────────

    /// A one-key record of a test service type that no B&O speaker reacts to.
    fn test_record(service_type: &'static str, instance: &str) -> ServiceRecord {
        ServiceRecord {
            service_type,
            port: 5222,
            instance: instance.to_string(),
            txt: vec![("node".to_string(), "test".to_string())],
        }
    }

    /// Poll `daemon` until its thread has exited (or `within` elapses).
    fn daemon_is_shut_down(daemon: &ServiceDaemon, within: Duration) -> bool {
        use mdns_sd::DaemonStatus;

        let deadline = std::time::Instant::now() + within;
        while std::time::Instant::now() < deadline {
            match daemon.status() {
                // The command channel is closed once the thread has returned.
                Err(_) => return true,
                Ok(rx) => {
                    if let Ok(DaemonStatus::Shutdown) = rx.recv_timeout(Duration::from_millis(100))
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Dropping the guard must stop the daemon: `mdns-sd` itself does nothing
    /// on drop (no `Drop` impl), which left every run's advertisement behind.
    /// Mutation check: replacing the body of `Drop::drop` with `{}` makes this fail.
    #[test]
    fn test_dropping_advertisement_shuts_the_daemon_down() {
        let daemon = ServiceDaemon::new().unwrap();
        let observer = daemon.clone();
        assert!(
            !daemon_is_shut_down(&observer, Duration::from_millis(200)),
            "the daemon must be running before the guard is dropped"
        );

        drop(MdnsAdvertisement::from_daemon(daemon));

        assert!(
            daemon_is_shut_down(&observer, Duration::from_secs(3)),
            "dropping MdnsAdvertisement must shut the mdns-sd daemon down"
        );
    }

    /// Control for the test above: dropping a bare `ServiceDaemon` handle (what
    /// `advertise_services` returned before this guard existed) leaves the
    /// daemon thread running.
    #[test]
    fn test_dropping_a_bare_daemon_handle_does_not_stop_it() {
        let daemon = ServiceDaemon::new().unwrap();
        let observer = daemon.clone();
        drop(daemon);
        assert!(
            !daemon_is_shut_down(&observer, Duration::from_millis(500)),
            "mdns-sd 0.20 has no Drop impl; if this fails the guard may no longer be needed"
        );
        let _ = observer.shutdown();
    }

    /// End to end on the loopback interface only (no packet leaves this host,
    /// non-B&O service type): a browser sees the service, and sees it removed
    /// after the guard is dropped. TTLs are 75 minutes, so a removal within
    /// seconds can only come from a goodbye packet.
    #[test]
    #[ignore = "needs multicast on the loopback interface; sends only loopback mDNS packets of a test service type"]
    fn test_dropping_advertisement_sends_goodbye_on_loopback() {
        use mdns_sd::{IfKind, ServiceEvent};

        fn loopback_only(daemon: &ServiceDaemon) {
            daemon.disable_interface(IfKind::All).unwrap();
            daemon.enable_interface(IfKind::LoopbackV4).unwrap();
        }

        let ty = "_beomozarttest._tcp.local.";
        let instance = format!("beo-mozart-goodbye-test-{}", std::process::id());

        let browser = ServiceDaemon::new().unwrap();
        loopback_only(&browser);
        let events = browser.browse(ty).unwrap();

        let daemon = ServiceDaemon::new().unwrap();
        loopback_only(&daemon);
        let info = service_info(
            &test_record("_beomozarttest._tcp", &instance),
            "beo-mozart-goodbye-test.local.",
        )
        .unwrap();
        daemon.register(info).unwrap();
        let advertisement = MdnsAdvertisement::from_daemon(daemon);

        let wait_for = |want_removed: bool| {
            let deadline = std::time::Instant::now() + Duration::from_secs(8);
            while let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) {
                match events.recv_timeout(left) {
                    Ok(ServiceEvent::ServiceResolved(r))
                        if !want_removed && r.get_fullname().contains(&instance) =>
                    {
                        return true
                    }
                    Ok(ServiceEvent::ServiceRemoved(_, name))
                        if want_removed && name.contains(&instance) =>
                    {
                        return true
                    }
                    Ok(_) => {}
                    Err(_) => return false,
                }
            }
            false
        };

        assert!(
            wait_for(false),
            "the browser never resolved the advertised test service"
        );
        drop(advertisement);
        assert!(
            wait_for(true),
            "the browser never saw a goodbye after the advertisement was dropped"
        );
        let _ = browser.shutdown();
    }

    /// Needs a multicast-capable interface; sends one mDNS announcement of a
    /// test service type that no B&O speaker reacts to.
    #[test]
    #[ignore = "needs a multicast-capable interface and sends one mDNS announcement"]
    fn test_service_info_is_announced_on_the_network() {
        use mdns_sd::DaemonEvent;

        let instance = format!("beo-mozart-test-{}", std::process::id());
        let info = service_info(
            &test_record("_beomozarttest._tcp", &instance),
            "beo-mozart-test.local.",
        )
        .unwrap();

        let daemon = ServiceDaemon::new().unwrap();
        let monitor = daemon.monitor().unwrap();
        daemon.register(info).unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut announced_on = None;
        while let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) {
            match monitor.recv_timeout(left) {
                Ok(DaemonEvent::Announce(name, intf)) if name.contains(&instance) => {
                    announced_on = Some(intf);
                    break;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        let _ = daemon.shutdown();
        let intf = announced_on.expect("no DaemonEvent::Announce within 5 s");
        eprintln!("Announce interface: {intf}");
    }
}
