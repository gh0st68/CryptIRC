//! Guest IRC is deliberately separate from account auth, storage and irc_core.
use crate::guest_files::{Files, FRAME_MAX_BYTES};
use crate::guest_limits::{Admission, Limited, Limits, Pacer, PrefixLimiter, Slot, Telemetry, UpstreamBudget};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, Query, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use cryptirc::ircproto::CaseMapping;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use std::{
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    os::unix::fs::PermissionsExt,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::watch,
    time::{timeout, Instant},
};

const IO_LIMIT: Duration = Duration::from_secs(3);
/// At most this many of a network's addresses are tried for one join (as 0.5.51 did
/// for TwistedNET), one after another when attempts fail.
const MAX_DIAL_ADDRESSES: usize = 6;
/// At most this many attempts are open at once for one join, each paid for from the
/// guest connection budget.
const MAX_CONCURRENT_DIALS: usize = 3;
/// Between starting attempts to a network's addresses (the join keeps its own limit).
const CONNECT_STAGGER: Duration = Duration::from_millis(750);
/// How long an attempt may take while other addresses wait (the last one tried has the
/// rest of the join's limit), so stalled attempts cannot keep later addresses out.
const ATTEMPT_LIMIT: Duration = Duration::from_secs(3);
const IRC_LIMIT: usize = 8192;
const MAX_TEXT_BYTES: usize = 380;
/// Longest server-assigned nickname this client tracks. Input nicknames stay at 30.
const MAX_SERVER_NICK: usize = 64;

/// Most IRC networks Guest Chat offers at once.
pub(crate) const MAX_NETWORKS: usize = 10;
const MAX_NETWORK_NAME: usize = 40;
const TWISTEDNET_ID: &str = "twistednet";
const OPERATOR_ID: &str = "operator";

/// Where a guest network connects. Only the admin panel or the host operator
/// chooses this; guests choose among the configured networks by id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Server {
    /// irc.twistednet.org:6697, verified TLS, public addresses only.
    TwistedNet,
    /// An admin-entered server: hostname or IP, verified TLS always.
    Custom { host: String, port: u16, tls_name: String },
    /// CRYPTIRC_GUEST_IRC_ADDR (and friends): managed on the host, panel locked.
    Operator,
}

#[derive(Clone)]
pub(crate) struct Network {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) server: Server,
    /// The WEBIRC password for this network. Never leaves the server except to it.
    webirc: Option<String>,
    target: Target,
    /// Changes whenever the server or WEBIRC setting changes: sessions opened on
    /// an older revision are ended.
    rev: u64,
    /// Changes on every saved edit, a rename included: an admin form opened before
    /// any other change to this network cannot overwrite it.
    edit: u64,
}

/// One admin edit of the guest network list (PUT /admin/settings `guest_network`).
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum NetworkOp {
    Add {
        name: String,
        #[serde(default)]
        preset: Option<String>,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        port: Option<u16>,
        #[serde(default)]
        tls_name: Option<String>,
        #[serde(default)]
        webirc_password: Option<String>,
    },
    Update {
        id: String,
        /// The network's `rev` from the admin list the form was opened with.
        rev: String,
        name: String,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        port: Option<u16>,
        #[serde(default)]
        tls_name: Option<String>,
        webirc: WebircChange,
        #[serde(default)]
        webirc_password: Option<String>,
    },
    Remove {
        id: String,
        /// The network's `rev` from the admin list that was shown.
        rev: String,
    },
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WebircChange {
    Keep,
    Clear,
    Set,
}

type Rejection = (StatusCode, String);
fn reject(status: StatusCode, message: &str) -> Rejection {
    (status, message.to_owned())
}

pub(crate) struct Service {
    networks: watch::Sender<Arc<Vec<Network>>>,
    next_rev: AtomicU64,
    /// Makes the public revision tokens differ between runs of the server, so a
    /// page loaded before a restart never matches a network configured after it.
    boot: u64,
    pub(crate) operator_locked: bool,
    /// CRYPTIRC_REAL_IP_HEADER names one trusted header, so a visitor address can
    /// be vouched for. Fixed for the life of the process.
    webirc_ready: bool,
    enabled: watch::Sender<bool>,
    pub(crate) files: Files,
    pub(crate) chat_unsaved: AtomicBool,
    /// Guest Chat started off because an older build changed its saved switch after a
    /// rollback (the admin panel says so until the next saved settings change).
    pub(crate) reset_by_older: AtomicBool,
    /// Guest Chat was switched on while host settings chose its IRC server, and they
    /// no longer do: the panel's list started off (the panel says so until Guest Chat
    /// is switched on or off there).
    pub(crate) on_for_host_only: AtomicBool,
    /// Increases with every saved admin settings change in this run (`settings_run`
    /// names the run), so the panel can tell a newer view of the card from an older one.
    settings_version: AtomicU64,
    /// Increases whenever the network list is replaced (see `list_rev`).
    list_version: AtomicU64,
    pub(crate) uploads_unsaved: AtomicBool,
    limits: Limits,
    admission: Arc<Admission>,
    /// Guest-owned connect-attempt limiter: per wider prefix first, then per
    /// address bucket inside that prefix.
    connect_attempts: PrefixLimiter,
    /// Aggregate pacing of everything guests send through the web host's IRC egress.
    /// New connections are spent only at the dial boundary, with bounded shares.
    upstream_connects: UpstreamBudget,
    egress: Pacer,
    pub(crate) telemetry: Telemetry,
    /// Attachment links point here when downloads are hosted on a separate origin.
    files_base: Option<String>,
    files_host: Option<String>,
    /// The operator asked for an isolated download origin that could not be used:
    /// attachments stay unavailable rather than falling back to this origin.
    files_misconfigured: bool,
}

#[derive(Clone)]
pub(crate) struct Target {
    dial: Dial,
    tls: Option<(String, tokio_native_tls::TlsConnector)>,
}

#[derive(Clone)]
enum Dial {
    /// irc.twistednet.org, resolved on each connect, public IPv4 only.
    TwistedNet,
    /// A fixed numeric address (host operator or an IP entered in the panel).
    Fixed(SocketAddr),
    /// A hostname entered in the panel, resolved on each connect.
    Host(String, u16),
}

impl Service {
    pub(crate) fn disabled_at_boot(data: &str, uploads: bool) -> bool {
        match std::fs::symlink_metadata(Self::disable_path(data, uploads)) {
            Ok(_) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => {
                tracing::error!("Cannot read guest disable marker; leaving feature off: {e}");
                true
            }
        }
    }

    fn disable_path(data: &str, uploads: bool) -> std::path::PathBuf {
        std::path::Path::new(data).join(if uploads {
            "guest-uploads.disabled"
        } else {
            "guest-chat.disabled"
        })
    }

    // Call under the admin settings lock. The marker is authoritative even when
    // admin_settings.json is inaccessible, corrupt, or restored from an old copy.
    pub(crate) fn persist_disable(data: &str, uploads: bool, disabled: bool) -> io::Result<()> {
        let path = Self::disable_path(data, uploads);
        if disabled {
            use std::os::unix::fs::OpenOptionsExt;
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => file.sync_all()?,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        } else {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e),
            }
        }
        let result = std::fs::File::open(data).and_then(|dir| dir.sync_all());
        if !disabled && result.is_err() {
            if let Err(e) = Self::persist_disable(data, uploads, true) {
                tracing::error!(
                    "Could not restore guest restart protection (uploads={uploads}): {e}"
                );
            }
        }
        result
    }

    fn build(
        mut networks: Vec<Network>,
        operator_locked: bool,
        webirc_ready: bool,
        enabled: bool,
        uploads: bool,
        limits: Limits,
        files: Result<Option<(String, String)>, ()>,
    ) -> Self {
        let (files_base, files_host, files_misconfigured) = match files {
            Ok(Some((base, host))) => (Some(base), Some(host), false),
            Ok(None) => (None, None, false),
            Err(()) => (None, None, true),
        };
        for (n, network) in networks.iter_mut().enumerate() {
            network.rev = n as u64 + 1;
            network.edit = n as u64 + 1;
        }
        let next_rev = networks.len() as u64 + 1;
        // `enabled` is the saved preference. It stays as saved even when no network
        // can be offered right now; guests are admitted only while both hold.
        let available = networks.iter().any(|n| n.usable(webirc_ready));
        Self {
            files: Files::new(enabled && available, uploads),
            networks: watch::channel(Arc::new(networks)).0,
            next_rev: AtomicU64::new(next_rev),
            boot: rand::random(),
            operator_locked,
            webirc_ready,
            enabled: watch::channel(enabled).0,
            chat_unsaved: AtomicBool::new(false),
            reset_by_older: AtomicBool::new(false),
            on_for_host_only: AtomicBool::new(false),
            settings_version: AtomicU64::new(1),
            list_version: AtomicU64::new(1),
            uploads_unsaved: AtomicBool::new(false),
            admission: Admission::new(limits),
            connect_attempts: PrefixLimiter::new(Duration::from_secs(60), 30, 10, 2048),
            upstream_connects: UpstreamBudget::new(limits.connects_per_minute),
            egress: Pacer::new(limits.lines_per_minute, (limits.lines_per_minute / 4).clamp(2, 20)),
            telemetry: Telemetry::default(),
            limits,
            files_base,
            files_host,
            files_misconfigured,
        }
    }

    /// Guest attachment downloads on their own origin (`CRYPTIRC_GUEST_FILES_BASE_URL`):
    /// Ok(None) when unset, Err when set but unusable (uploads then stay unavailable).
    pub(crate) fn files_origin(value: Option<&str>, app_base: &str) -> Result<Option<(String, String)>, ()> {
        let Some(value) = value.map(str::trim).filter(|v| !v.is_empty()) else { return Ok(None) };
        let url = reqwest::Url::parse(value).map_err(|_| ())?;
        let app = reqwest::Url::parse(app_base).ok();
        let loopback = url.host_str().is_some_and(|h| h == "127.0.0.1" || h == "localhost" || h == "[::1]");
        let host = url.host_str().ok_or(())?.to_ascii_lowercase();
        let ok = (url.scheme() == "https" || (url.scheme() == "http" && loopback))
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && app.as_ref().is_none_or(|app| app.origin() != url.origin());
        if !ok {
            return Err(());
        }
        let host = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host,
        };
        // The parsed form (lowercase host, no default port) is what browsers report,
        // so the guest page can match attachment links exactly.
        Ok(Some((format!("{}/guest/files/", url.as_str().trim_end_matches('/')), host)))
    }

    /// `saved` is admin_settings.json. Host operator settings win over the panel's list.
    pub(crate) fn from_env(enabled: bool, uploads: bool, saved: Option<&serde_json::Value>, base_url: &str) -> Self {
        let webirc_ready = crate::webirc_header_ready();
        let operator_locked = Self::operator_configured();
        let networks = if operator_locked {
            Self::operator_network(webirc_ready).into_iter().collect()
        } else {
            saved_networks(saved)
        };
        let files = Self::files_origin(std::env::var("CRYPTIRC_GUEST_FILES_BASE_URL").ok().as_deref(), base_url);
        if files.is_err() {
            tracing::error!("CRYPTIRC_GUEST_FILES_BASE_URL must be an https origin other than CRYPTIRC_BASE_URL; guest attachments are unavailable");
        }
        Self::build(networks, operator_locked, webirc_ready, enabled, uploads, Limits::from_env(), files)
    }

    /// The host operator manages Guest Chat's server (and the panel list is locked).
    pub(crate) fn operator_configured() -> bool {
        std::env::var_os("CRYPTIRC_GUEST_IRC_ADDR").is_some()
            || std::env::var_os("CRYPTIRC_GUEST_IRC_TLS_NAME").is_some()
            || std::env::var_os("CRYPTIRC_GUEST_WEBIRC_PASSWORD_FILE").is_some()
    }

    /// The single network the host operator configured, or None when it is unusable.
    fn operator_network(webirc_ready: bool) -> Option<Network> {
        let mut target = match std::env::var("CRYPTIRC_GUEST_IRC_ADDR") {
            Ok(addr) => Target::new(
                &addr,
                std::env::var("CRYPTIRC_GUEST_IRC_TLS_NAME").ok().as_deref(),
            )
            .map_err(|e| {
                tracing::warn!("Guest Chat unavailable: {}", e);
            })
            .ok(),
            Err(_) => None,
        };
        let webirc_password = match std::env::var_os("CRYPTIRC_GUEST_WEBIRC_PASSWORD_FILE") {
            Some(path) => match read_webirc_password(std::path::Path::new(&path)) {
                Ok(secret) => Some(secret),
                Err(_) => {
                    tracing::warn!(
                        "Guest Chat unavailable: cannot load a valid WEBIRC credential file"
                    );
                    target = None;
                    None
                }
            },
            None => None,
        };
        if webirc_password.is_some()
            && (!webirc_ready || target.as_ref().is_some_and(|t| t.tls.is_none()))
        {
            tracing::error!("Guest Chat unavailable: WEBIRC requires a verified TLS destination and an explicit trusted forwarding header");
            target = None;
        }
        let target = target?;
        let name = target
            .tls
            .as_ref()
            .map(|(name, _)| name.clone())
            .unwrap_or_else(|| "IRC".to_owned());
        Some(Network {
            id: OPERATOR_ID.into(),
            name,
            server: Server::Operator,
            webirc: webirc_password,
            target,
            rev: 0,
            edit: 0,
        })
    }

    /// Slot, pacing and isolation status for the admin panel. Counts only.
    pub(crate) fn status(&self) -> serde_json::Value {
        let mut value = self.telemetry.snapshot(&self.admission);
        value["uploads_isolated"] = json!(self.files_base.is_some());
        value["uploads_misconfigured"] = json!(self.files_misconfigured);
        value
    }

    /// The Host a guest download must arrive on, when downloads are isolated.
    /// Spend one new upstream IRC connection for `owner`; call only immediately
    /// before dialing, after the guest's connect request was validated.
    fn reserve_dial(&self, owner: &str, now: std::time::Instant) -> bool {
        match self.upstream_connects.take(owner, now) {
            Ok(()) => true,
            Err(Limited::Shared) => {
                Telemetry::bump(&self.telemetry.refused_upstream_rate);
                self.telemetry.warn_once_per_minute(
                    "Guest Chat is pacing new IRC connections; some guests were asked to retry",
                );
                false
            }
            Err(_) => {
                Telemetry::bump(&self.telemetry.refused_upstream_share);
                false
            }
        }
    }

    pub(crate) fn files_host(&self) -> Option<&str> {
        self.files_host.as_deref()
    }

    pub(crate) fn available(&self) -> bool {
        self.networks.borrow().iter().any(|n| n.usable(self.webirc_ready))
    }
    pub(crate) fn active(&self) -> bool {
        self.available() && *self.enabled.borrow()
    }
    /// Whether `/guest/ws` without a network choice (pages before 0.5.52) can join: only
    /// the host operator's fixed server without WEBIRC, as `upgrade_with` checks.
    pub(crate) fn legacy_joinable(&self) -> bool {
        *self.enabled.borrow()
            && self
                .networks
                .borrow()
                .iter()
                .find(|n| n.usable(self.webirc_ready))
                .is_some_and(|n| n.server == Server::Operator && n.webirc.is_none())
    }
    pub(crate) fn webirc_ready(&self) -> bool {
        self.webirc_ready
    }
    /// Names this run of the server for `settings_version` (not a secret).
    pub(crate) fn settings_run(&self) -> String {
        format!("{:x}", self.boot)
    }
    /// See `settings_version`. Fits a JavaScript number exactly.
    pub(crate) fn settings_version(&self) -> u64 {
        self.settings_version.load(Ordering::Acquire)
    }
    pub(crate) fn settings_saved(&self) {
        self.settings_version.fetch_add(1, Ordering::AcqRel);
    }
    /// Names the network list in use (also whose it is: a restart can add or remove a
    /// host override). A switch-on sends back the one its panel showed, so Guest Chat
    /// is only ever switched on for a list the admin saw.
    pub(crate) fn list_rev(&self) -> String {
        format!("{:x}.l{}", self.boot, self.list_version.load(Ordering::Acquire))
    }
    /// The admin's on/off choice, whether or not a network can be offered right now.
    pub(crate) fn preferred(&self) -> bool {
        *self.enabled.borrow()
    }
    /// An opaque token for one saved state of a network, for admin forms.
    fn edit_rev(&self, edit: u64) -> String {
        format!("{:x}.e{edit}", self.boot)
    }
    /// An opaque token for one network configuration. The guest page sends back the
    /// token it showed, so a join never uses settings the visitor was not shown.
    fn public_rev(&self, rev: u64) -> String {
        format!("{:x}.{rev}", self.boot)
    }

    /// What the public guest page may show: usable networks, only while Guest Chat is on.
    pub(crate) fn public_networks(&self) -> serde_json::Value {
        if !self.active() {
            return json!([]);
        }
        json!(self
            .networks
            .borrow()
            .iter()
            .filter(|n| n.usable(self.webirc_ready))
            .map(|n| {
                json!({
                    "id": n.id,
                    "name": n.name,
                    "webirc": n.webirc.is_some(),
                    "rev": self.public_rev(n.rev),
                })
            })
            .collect::<Vec<_>>())
    }

    /// The admin panel's view. A WEBIRC password is only ever reported as set or not set.
    pub(crate) fn admin_networks(&self) -> serde_json::Value {
        json!(self
            .networks
            .borrow()
            .iter()
            .map(|n| {
                let (kind, host, port, tls_name) = match &n.server {
                    Server::TwistedNet => (
                        "twistednet",
                        Some("irc.twistednet.org"),
                        Some(6697),
                        Some("irc.twistednet.org"),
                    ),
                    Server::Custom { host, port, tls_name } => (
                        "custom",
                        Some(host.as_str()),
                        Some(*port),
                        Some(tls_name.as_str()),
                    ),
                    Server::Operator => ("operator", None, None, None),
                };
                json!({
                    "id": n.id,
                    "name": n.name,
                    "kind": kind,
                    "host": host,
                    "port": port,
                    "tls_name": tls_name,
                    "webirc_set": n.webirc.is_some(),
                    "usable": n.usable(self.webirc_ready),
                    "rev": self.edit_rev(n.edit),
                })
            })
            .collect::<Vec<_>>())
    }

    /// Check one admin edit against the current list and return the list it makes.
    /// Nothing changes until the caller has saved it and calls `install_networks`.
    /// Call with the admin settings lock held.
    /// The new list, and whether an update removed a saved WEBIRC password because the
    /// network's server changed (the admin is told).
    pub(crate) fn network_change(&self, op: NetworkOp) -> Result<(Vec<Network>, bool), Rejection> {
        if self.operator_locked {
            return Err(reject(
                StatusCode::CONFLICT,
                "The Guest Chat networks are managed on this host.",
            ));
        }
        let mut list: Vec<Network> = self.networks.borrow().iter().cloned().collect();
        let mut webirc_removed = false;
        match op {
            NetworkOp::Add {
                name,
                preset,
                host,
                port,
                tls_name,
                webirc_password,
            } => {
                if list.len() >= MAX_NETWORKS {
                    return Err((
                        StatusCode::CONFLICT,
                        format!("Guest Chat offers at most {MAX_NETWORKS} networks. Remove one first."),
                    ));
                }
                let name = network_name(&name, &list, None)?;
                let server = match preset.as_deref() {
                    Some("twistednet") => {
                        if host.is_some() || port.is_some() || tls_name.is_some() {
                            return Err(reject(
                                StatusCode::BAD_REQUEST,
                                "The TwistedNET preset has a fixed server.",
                            ));
                        }
                        if list.iter().any(|n| n.server == Server::TwistedNet) {
                            return Err(reject(
                                StatusCode::CONFLICT,
                                "TwistedNET is already in the list.",
                            ));
                        }
                        Server::TwistedNet
                    }
                    Some(_) => {
                        return Err(reject(
                            StatusCode::BAD_REQUEST,
                            "Choose an approved Guest Chat preset.",
                        ))
                    }
                    None => custom_server(host.as_deref(), port, tls_name.as_deref())?,
                };
                let webirc = match webirc_password.as_deref().map(str::trim) {
                    None | Some("") => None,
                    Some(secret) => Some(self.new_webirc(secret)?),
                };
                let id = if server == Server::TwistedNet {
                    TWISTEDNET_ID.to_owned()
                } else {
                    new_network_id(&list)
                };
                let target = server_target(&server)?;
                list.push(Network {
                    id,
                    name,
                    server,
                    webirc,
                    target,
                    rev: self.next_rev.fetch_add(1, Ordering::Relaxed),
                    edit: self.next_rev.fetch_add(1, Ordering::Relaxed),
                });
            }
            NetworkOp::Update {
                id,
                rev: seen,
                name,
                host,
                port,
                tls_name,
                webirc,
                webirc_password,
            } => {
                let Some(at) = list.iter().position(|n| n.id == id) else {
                    return Err(reject(
                        StatusCode::NOT_FOUND,
                        "That network is no longer in the list. Reopen the Admin Panel.",
                    ));
                };
                // Another admin saved a change to this network since the form was
                // opened: never write the form's older values back.
                if seen != self.edit_rev(list[at].edit) {
                    return Err(reject(
                        StatusCode::CONFLICT,
                        "This network was changed since you opened it. Reopen it to edit.",
                    ));
                }
                let name = network_name(&name, &list, Some(&id))?;
                let old = &list[at];
                let server = match &old.server {
                    Server::TwistedNet => {
                        if host.is_some() || port.is_some() || tls_name.is_some() {
                            return Err(reject(
                                StatusCode::BAD_REQUEST,
                                "The TwistedNET preset has a fixed server.",
                            ));
                        }
                        Server::TwistedNet
                    }
                    Server::Custom { .. } => {
                        custom_server(host.as_deref(), port, tls_name.as_deref())?
                    }
                    Server::Operator => {
                        return Err(reject(
                            StatusCode::CONFLICT,
                            "The Guest Chat networks are managed on this host.",
                        ))
                    }
                };
                let server_changed = server != old.server;
                let password = webirc_password.as_deref().map(str::trim).filter(|p| !p.is_empty());
                let secret = match webirc {
                    WebircChange::Keep | WebircChange::Clear if password.is_some() => {
                        return Err(reject(
                            StatusCode::BAD_REQUEST,
                            "Choose Set to change the WEBIRC password.",
                        ))
                    }
                    // A saved password only ever goes to the server it was entered for:
                    // a new server starts without one unless it is entered again.
                    WebircChange::Keep if server_changed => {
                        webirc_removed = old.webirc.is_some();
                        None
                    }
                    WebircChange::Keep => old.webirc.clone(),
                    WebircChange::Clear => None,
                    WebircChange::Set => match password {
                        Some(secret) => Some(self.new_webirc(secret)?),
                        None => {
                            return Err(reject(
                                StatusCode::BAD_REQUEST,
                                "Enter the WEBIRC password.",
                            ))
                        }
                    },
                };
                let target = if server_changed {
                    server_target(&server)?
                } else {
                    old.target.clone()
                };
                let rev = if server_changed || secret != old.webirc {
                    self.next_rev.fetch_add(1, Ordering::Relaxed)
                } else {
                    old.rev
                };
                list[at] = Network {
                    id,
                    name,
                    server,
                    webirc: secret,
                    target,
                    rev,
                    edit: self.next_rev.fetch_add(1, Ordering::Relaxed),
                };
            }
            NetworkOp::Remove { id, rev: seen } => {
                let Some(at) = list.iter().position(|n| n.id == id) else {
                    return Err(reject(
                        StatusCode::NOT_FOUND,
                        "That network is no longer in the list. Reopen the Admin Panel.",
                    ));
                };
                if seen != self.edit_rev(list[at].edit) {
                    return Err(reject(
                        StatusCode::CONFLICT,
                        "This network was changed since the list was shown. Check it, then remove it again.",
                    ));
                }
                list.remove(at);
            }
        }
        // Unusable networks (WEBIRC without the header) still count: Guest Chat shows
        // that it is on but cannot offer them, and they can be edited or removed.
        if *self.enabled.borrow() && list.is_empty() {
            return Err(reject(
                StatusCode::CONFLICT,
                "Turn off Guest Chat before removing its last network.",
            ));
        }
        Ok((list, webirc_removed))
    }

    fn new_webirc(&self, secret: &str) -> Result<String, Rejection> {
        if !self.webirc_ready {
            return Err(reject(
                StatusCode::CONFLICT,
                "To forward visitor IPs, the host must first set CRYPTIRC_REAL_IP_HEADER to x-real-ip or x-forwarded-for (the header its reverse proxy writes).",
            ));
        }
        webirc_token(secret).ok_or_else(|| {
            reject(
                StatusCode::BAD_REQUEST,
                "A WEBIRC password is 1 to 128 visible characters, without spaces, and cannot start with ':'.",
            )
        })
    }

    /// Replace the list after it was saved. Sessions on a network that was removed,
    /// or whose server or WEBIRC setting changed, are ended.
    pub(crate) fn install_networks(&self, list: Vec<Network>) {
        debug_assert!(!self.operator_locked);
        // A join takes its network from the list, then reads whether attachments are on.
        // Attachments come on before the list that allows them is published, and go off
        // after the list that ends them is, so no join sees a usable network with them off.
        let on = *self.enabled.borrow() && list.iter().any(|n| n.usable(self.webirc_ready));
        if on {
            self.files.set_chat(true);
        }
        self.list_version.fetch_add(1, Ordering::AcqRel);
        self.networks.send_replace(Arc::new(list));
        if !on {
            self.files.set_chat(false);
        }
    }

    /// The admin_settings.json form of a list. WEBIRC passwords are included: that
    /// file is private to the service (written with mode 0600).
    pub(crate) fn saved_form(list: &[Network]) -> serde_json::Value {
        json!(list
            .iter()
            .filter_map(|n| match &n.server {
                Server::TwistedNet => Some(json!({
                    "id": n.id, "name": n.name, "preset": "twistednet",
                    "webirc_password": n.webirc,
                })),
                Server::Custom { host, port, tls_name } => Some(json!({
                    "id": n.id, "name": n.name, "host": host, "port": port,
                    "tls_name": tls_name, "webirc_password": n.webirc,
                })),
                Server::Operator => None,
            })
            .collect::<Vec<_>>())
    }

    /// The list a settings file describes (including a 0.5.51 `guest_irc_server`), in
    /// the `guest_networks` form.
    pub(crate) fn saved_list_form(saved: &serde_json::Value) -> serde_json::Value {
        Self::saved_form(&saved_networks(Some(saved)))
    }

    /// `legacy_preset` of the panel list a settings file holds (under a host override
    /// the list in use is the host's, not that one).
    pub(crate) fn saved_legacy_preset(saved: &serde_json::Value) -> &'static str {
        Self::legacy_preset(&saved_networks(Some(saved)))
    }

    /// `legacy_preset` of the list in use now.
    pub(crate) fn legacy_preset_now(&self) -> &'static str {
        Self::legacy_preset(&self.networks.borrow())
    }

    /// The single-server setting of 0.5.51 and earlier, kept current so a rollback
    /// to an older build offers TwistedNET only if this list offers it the same way
    /// (that build cannot send WEBIRC), and nothing else. A list that build cannot
    /// serve is "panel": 0.5.51 offers nothing for it and never writes that value
    /// itself, so any later change by it is recognisable after a re-upgrade.
    pub(crate) fn legacy_preset(list: &[Network]) -> &'static str {
        if list
            .iter()
            .any(|n| n.server == Server::TwistedNet && n.webirc.is_none())
        {
            "twistednet"
        } else if list.is_empty() {
            "none"
        } else {
            "panel"
        }
    }

    pub(crate) fn set(&self, enabled: bool) {
        self.files.set_chat(enabled && self.available());
        // Send a new watch version on any transition. Even an off/on pair that happens
        // before a guest wakes must invalidate that guest's earlier subscription.
        self.enabled.send_if_modified(|old| {
            let changed = *old != enabled;
            *old = enabled;
            changed
        });
    }

    /// Called only with the admin settings write lock held. A receiver lives
    /// from admission until the guest's IRC transport has dropped.
    pub(crate) async fn disable_and_drain(&self) -> bool {
        self.set(false);
        timeout(IO_LIMIT, async {
            while self.enabled.receiver_count() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok()
    }
}

trait Transport: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Transport for T {}

fn read_webirc_password(path: &std::path::Path) -> anyhow::Result<String> {
    let mut text = String::new();
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file() && metadata.permissions().mode() & 0o077 == 0,
        "WEBIRC credential is not a private file"
    );
    file.take(131).read_to_string(&mut text)?;
    let token = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text);
    webirc_token(token).ok_or_else(|| anyhow::anyhow!("invalid WEBIRC credential"))
}

/// One IRC parameter: 1 to 128 visible ASCII characters, not starting with ':'.
fn webirc_token(token: &str) -> Option<String> {
    ((1..=128).contains(&token.len())
        && !token.starts_with(':')
        && token.bytes().all(|b| b.is_ascii_graphic()))
    .then(|| token.to_owned())
}

impl Network {
    /// A WEBIRC network is offered only while the host names a trusted client-address
    /// header; without one the visitor's address could not be vouched for.
    fn usable(&self, webirc_ready: bool) -> bool {
        self.webirc.is_none() || webirc_ready
    }
}

/// A display name guests choose by: trimmed, 1 to 40 characters, no control
/// characters, and different from the other networks' names (ignoring case).
fn network_name(name: &str, list: &[Network], editing: Option<&str>) -> Result<String, Rejection> {
    // Runs of spaces show as one space in the picker: store them as one, so two names
    // that look the same are the same name.
    let collapsed = name.split_whitespace().collect::<Vec<_>>().join(" ");
    let name = collapsed.as_str();
    // Control, bidi and zero-width characters could make one name look like another.
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
    };
    if name.is_empty() || name.chars().count() > MAX_NETWORK_NAME || name.chars().any(hidden) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Enter a network name of 1 to {MAX_NETWORK_NAME} characters."),
        ));
    }
    let folded = name.to_lowercase();
    if list
        .iter()
        .any(|n| Some(n.id.as_str()) != editing && n.name.to_lowercase() == folded)
    {
        return Err(reject(
            StatusCode::CONFLICT,
            "Another network already has that name.",
        ));
    }
    Ok(name.to_owned())
}

/// A DNS hostname in lowercase without a trailing dot, or None. Single-label names
/// (a container or LAN host) are allowed; an all-digit last label is not a hostname.
fn dns_name(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let labels_ok = name.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    });
    // A name ending in a number (decimal, or 0x hex) is an IPv4 address in an older
    // spelling (127.1, 2130706433, 0x7f000001) to the resolver: IP addresses are
    // entered as four numbers, so they get the certificate name they need.
    let last_numeric = name.rsplit('.').next().is_some_and(|label| {
        label.bytes().all(|c| c.is_ascii_digit())
            || label.strip_prefix("0x").is_some_and(|hex| hex.bytes().all(|c| c.is_ascii_hexdigit()))
    });
    ((1..=253).contains(&name.len()) && labels_ok && !last_numeric).then_some(name)
}

/// An address Guest Chat may dial for an admin-entered server. Private, LAN, tailnet
/// and loopback addresses are allowed (the owner's choice); verified TLS is not optional.
fn custom_ip_ok(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && ip != IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// An IP address in canonical form ("[v6]" brackets are accepted), or None.
fn ip_literal(host: &str) -> Option<IpAddr> {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<IpAddr>().ok().map(canonical_ip)
}

/// A hostname (lowercase; an explicit trailing dot is kept, so the resolver treats it
/// as absolute), or an IP address in canonical form.
fn canonical_host(host: &str) -> Option<String> {
    match ip_literal(host) {
        Some(ip) => custom_ip_ok(ip).then(|| ip.to_string()),
        None if host.starts_with('[') => None,
        None => dns_name(host).map(|name| if host.ends_with('.') { name + "." } else { name }),
    }
}

fn custom_server(host: Option<&str>, port: Option<u16>, tls_name: Option<&str>) -> Result<Server, Rejection> {
    let host = host.map(str::trim).filter(|h| !h.is_empty()).ok_or_else(|| {
        reject(
            StatusCode::BAD_REQUEST,
            "Enter the IRC server's hostname or IP address.",
        )
    })?;
    let host = canonical_host(host).ok_or_else(|| {
        reject(
            StatusCode::BAD_REQUEST,
            "Enter a hostname (like irc.example.net) or an IP address.",
        )
    })?;
    let port = port.unwrap_or(6697);
    if port == 0 {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "Enter a port from 1 to 65535.",
        ));
    }
    // The name the certificate is checked against: a hostname, or an IP address
    // when the certificate is issued for that IP (entered explicitly).
    let tls_name = match tls_name.map(str::trim).filter(|t| !t.is_empty()) {
        // Verified exactly as entered: an IPv4-mapped IPv6 name stays IPv6 here
        // (certificates list those as different addresses).
        Some(name) => match name
            .strip_prefix('[')
            .and_then(|n| n.strip_suffix(']'))
            .unwrap_or(name)
            .parse::<IpAddr>()
            .ok()
        {
            Some(ip) if custom_ip_ok(canonical_ip(ip)) => Some(ip.to_string()),
            Some(_) => None,
            None if name.starts_with('[') => None,
            None => dns_name(name),
        }
        .ok_or_else(|| {
            reject(
                StatusCode::BAD_REQUEST,
                "The TLS certificate name must be a hostname, like irc.example.net, or the IP address the certificate is issued for.",
            )
        })?,
        None => match dns_name(&host) {
            Some(name) if host.parse::<IpAddr>().is_err() => name,
            _ => {
                return Err(reject(
                    StatusCode::BAD_REQUEST,
                    "Enter the TLS certificate name: the hostname the server's certificate is issued for (or this IP address, if the certificate is issued for the IP).",
                ))
            }
        },
    };
    Ok(Server::Custom {
        host,
        port,
        tls_name,
    })
}

fn server_target(server: &Server) -> Result<Target, Rejection> {
    match server {
        Server::TwistedNet => Target::twistednet(),
        Server::Custom {
            host,
            port,
            tls_name,
        } => Target::custom(host, *port, tls_name),
        Server::Operator => Err(anyhow::anyhow!("operator networks come from the host")),
    }
    .map_err(|e| {
        tracing::error!("Cannot prepare a Guest Chat network: {e}");
        reject(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not prepare TLS for the Guest Chat server.",
        )
    })
}

fn valid_network_id(id: &str) -> bool {
    (1..=24).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

fn new_network_id(list: &[Network]) -> String {
    loop {
        let id = format!("n{:010x}", rand::random::<u64>() & 0xff_ffff_ffff);
        if !list.iter().any(|n| n.id == id) {
            return id;
        }
    }
}

/// The panel's saved list from admin_settings.json. An entry that cannot be used
/// is left out (and logged without its password); the rest are still offered.
/// Settings from 0.5.51 and earlier only had `guest_irc_server`.
fn saved_networks(saved: Option<&serde_json::Value>) -> Vec<Network> {
    let Some(saved) = saved else {
        return Vec::new();
    };
    match saved.get("guest_networks") {
        Some(serde_json::Value::Array(items)) => {
            let mut list: Vec<Network> = Vec::new();
            for (n, item) in items.iter().enumerate() {
                if list.len() == MAX_NETWORKS {
                    tracing::error!("Guest Chat: ignoring saved networks beyond the first {MAX_NETWORKS}");
                    break;
                }
                match saved_network(item, &list) {
                    Ok(network) => list.push(network),
                    Err(e) => tracing::error!("Guest Chat: not offering saved network {}: {e}", n + 1),
                }
            }
            list
        }
        Some(_) => {
            tracing::error!("Guest Chat: saved guest_networks is not a list; no networks are offered");
            Vec::new()
        }
        None => match saved.get("guest_irc_server").and_then(|v| v.as_str()) {
            Some("twistednet") => match Target::twistednet() {
                Ok(target) => vec![Network {
                    id: TWISTEDNET_ID.into(),
                    name: "TwistedNET".into(),
                    server: Server::TwistedNet,
                    webirc: None,
                    target,
                    rev: 0,
                    edit: 0,
                }],
                Err(e) => {
                    tracing::error!("Cannot configure the TwistedNET guest preset: {e}");
                    Vec::new()
                }
            },
            _ => Vec::new(),
        },
    }
}

fn saved_network(item: &serde_json::Value, earlier: &[Network]) -> anyhow::Result<Network> {
    #[derive(Deserialize)]
    struct Saved {
        id: String,
        name: String,
        #[serde(default)]
        preset: Option<String>,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        port: Option<u16>,
        #[serde(default)]
        tls_name: Option<String>,
        #[serde(default)]
        webirc_password: Option<String>,
    }
    let saved = Saved::deserialize(item).map_err(|_| anyhow::anyhow!("unreadable entry"))?;
    anyhow::ensure!(
        valid_network_id(&saved.id) && saved.id != OPERATOR_ID && !earlier.iter().any(|n| n.id == saved.id),
        "invalid or repeated id"
    );
    let name = network_name(&saved.name, earlier, None).map_err(|(_, e)| anyhow::anyhow!(e))?;
    let server = match saved.preset.as_deref() {
        Some("twistednet") => {
            anyhow::ensure!(
                saved.id == TWISTEDNET_ID
                    && saved.host.is_none()
                    && saved.port.is_none()
                    && saved.tls_name.is_none(),
                "invalid TwistedNET entry"
            );
            Server::TwistedNet
        }
        Some(_) => anyhow::bail!("unknown preset"),
        None => {
            anyhow::ensure!(saved.id != TWISTEDNET_ID && saved.port.is_some(), "invalid server entry");
            custom_server(saved.host.as_deref(), saved.port, saved.tls_name.as_deref())
                .map_err(|(_, e)| anyhow::anyhow!(e))?
        }
    };
    let webirc = match saved.webirc_password {
        Some(secret) => Some(webirc_token(&secret).ok_or_else(|| anyhow::anyhow!("invalid WEBIRC password"))?),
        None => None,
    };
    let target = server_target(&server).map_err(|(_, e)| anyhow::anyhow!(e))?;
    Ok(Network {
        id: saved.id,
        name,
        server,
        webirc,
        target,
        rev: 0,
        edit: 0,
    })
}

fn webirc_address(ip: IpAddr) -> String {
    // A leading ':' is the IRC trailing-parameter marker; use a hexadecimal
    // first hextet even when the canonical IPv6 display would start with '::'.
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => v6
            .segments()
            .iter()
            .map(|segment| format!("{segment:x}"))
            .collect::<Vec<_>>()
            .join(":"),
    }
}

fn tls_connector() -> anyhow::Result<tokio_native_tls::TlsConnector> {
    Ok(native_tls::TlsConnector::builder()
        .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
        .build()?
        .into())
}

impl Target {
    fn twistednet() -> anyhow::Result<Self> {
        Ok(Self {
            dial: Dial::TwistedNet,
            tls: Some(("irc.twistednet.org".into(), tls_connector()?)),
        })
    }
    /// A server entered in the admin panel: always verified TLS against `tls_name`.
    fn custom(host: &str, port: u16, tls_name: &str) -> anyhow::Result<Self> {
        let dial = match host.parse::<IpAddr>() {
            Ok(ip) => Dial::Fixed(SocketAddr::new(ip, port)),
            Err(_) => Dial::Host(host.to_owned(), port),
        };
        Ok(Self {
            dial,
            tls: Some((tls_name.to_owned(), tls_connector()?)),
        })
    }
    fn new(addr: &str, tls_name: Option<&str>) -> anyhow::Result<Self> {
        let addr: SocketAddr = addr
            .parse()
            .map_err(|_| anyhow::anyhow!("CRYPTIRC_GUEST_IRC_ADDR must be a numeric IP:port"))?;
        anyhow::ensure!(
            addr.port() != 0 && !addr.ip().is_unspecified() && !addr.ip().is_multicast(),
            "invalid Guest Chat destination"
        );
        let tls = match tls_name {
            Some(name) if !name.is_empty() => {
                anyhow::ensure!(
                    name.len() <= 253
                        && name.split('.').all(|label| !label.is_empty()
                            && label.len() <= 63
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || c == b'-')),
                    "invalid CRYPTIRC_GUEST_IRC_TLS_NAME"
                );
                Some((name.to_owned(), tls_connector()?))
            }
            None if addr.ip().is_loopback() => None,
            _ => {
                anyhow::bail!("CRYPTIRC_GUEST_IRC_TLS_NAME is required for non-loopback Guest Chat")
            }
        };
        Ok(Self {
            dial: Dial::Fixed(addr),
            tls,
        })
    }

    /// `another_dial` is asked before an address is tried while another attempt is still
    /// open: connections held at the same time are each paid for from the guest budget.
    async fn connect(&self, another_dial: &(dyn Fn() -> bool + Sync)) -> anyhow::Result<Box<dyn Transport>> {
        let candidates: Vec<SocketAddr> = match &self.dial {
            Dial::Fixed(addr) => vec![*addr],
            Dial::Host(host, port) => {
                let usable: Vec<_> = tokio::net::lookup_host((host.as_str(), *port))
                    .await?
                    // Unmap v4-in-v6 only: a link-local IPv6 address keeps its interface scope.
                    .map(|addr| match addr {
                        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
                            None => addr,
                        },
                        v4 => v4,
                    })
                    .filter(|addr| custom_ip_ok(addr.ip()))
                    .fold(Vec::new(), |mut seen: Vec<SocketAddr>, addr| {
                        // Repeated results (also v4 and its mapped v6) count once.
                        if !seen.contains(&addr) {
                            seen.push(addr);
                        }
                        seen
                    });
                // Both families get a turn before the cap, so addresses of one that
                // cannot be reached never crowd out the other.
                let usable: Vec<_> = interleave_families(usable).into_iter().take(MAX_DIAL_ADDRESSES).collect();
                anyhow::ensure!(!usable.is_empty(), "Guest Chat network has no usable address");
                usable
            }
            Dial::TwistedNet => {
                // Only this fixed TLS identity/port is configurable from the GUI.
                let public: Vec<_> = tokio::net::lookup_host(("irc.twistednet.org.", 6697))
                    .await?
                    .filter(|addr| matches!(addr.ip(), IpAddr::V4(ip) if public_guest_ipv4(ip)))
                    .fold(Vec::new(), |mut seen: Vec<SocketAddr>, addr| {
                        if !seen.contains(&addr) {
                            seen.push(addr);
                        }
                        seen
                    })
                    .into_iter()
                    .take(MAX_DIAL_ADDRESSES)
                    .collect();
                anyhow::ensure!(
                    !public.is_empty(),
                    "TwistedNET guest preset has no usable public address"
                );
                public
            }
        };
        // Nothing is written to any address before its certificate is verified.
        race(candidates, another_dial, |addr| self.connect_to(addr)).await
    }

    async fn connect_to(&self, addr: SocketAddr) -> anyhow::Result<Box<dyn Transport>> {
        let stream = TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        socket2::SockRef::from(&stream).set_tcp_keepalive(
            &socket2::TcpKeepalive::new()
                .with_time(Duration::from_secs(60))
                .with_interval(Duration::from_secs(15))
                .with_retries(3),
        )?;
        Ok(match &self.tls {
            Some((name, connector)) => Box::new(connector.connect(name, stream).await?),
            None => Box::new(stream),
        })
    }
}

/// Tries a network's addresses for one join. One address gets the join's whole time
/// limit. With several, the next one is tried as soon as the current attempts have
/// failed (free: nothing is left open), or alongside them after CONNECT_STAGGER if one
/// is slow (at most MAX_CONCURRENT_DIALS at once), paid for from the guest connection
/// budget like the first (`another_dial`). An attempt started while other addresses wait
/// gets ATTEMPT_LIMIT. The first connection `attempt` completes is used and the rest
/// are dropped.
async fn race<T, Fut>(
    candidates: Vec<SocketAddr>,
    another_dial: &(dyn Fn() -> bool + Sync),
    attempt: impl Fn(SocketAddr) -> Fut,
) -> anyhow::Result<T>
where
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    async fn limited<T>(
        attempt: impl std::future::Future<Output = anyhow::Result<T>>,
        others_wait: bool,
    ) -> anyhow::Result<T> {
        if !others_wait {
            return attempt.await;
        }
        timeout(ATTEMPT_LIMIT, attempt)
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("no answer in time; trying another address")))
    }
    let mut pending = candidates.into_iter();
    let mut running = futures_util::stream::FuturesUnordered::new();
    let mut concurrent_allowed = true;
    let mut last = None;
    loop {
        if running.is_empty() {
            match pending.next() {
                Some(addr) => running.push(limited(attempt(addr), pending.len() > 0)),
                None => break,
            }
        }
        tokio::select! {
            Some(result) = running.next() => match result {
                Ok(transport) => return Ok(transport),
                Err(e) => last = Some(e),
            },
            _ = tokio::time::sleep(CONNECT_STAGGER), if concurrent_allowed && pending.len() > 0 && running.len() < MAX_CONCURRENT_DIALS => {
                if another_dial() {
                    if let Some(addr) = pending.next() {
                        running.push(limited(attempt(addr), pending.len() > 0));
                    }
                } else {
                    concurrent_allowed = false;
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no address to connect to")))
}

/// Alternates address families, starting with the resolver's first (as Happy Eyeballs
/// does), keeping the resolver's order within each family.
fn interleave_families(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let first_v6 = addrs.first().is_some_and(|a| a.is_ipv6());
    let (first, other): (Vec<_>, Vec<_>) = addrs.into_iter().partition(|a| a.is_ipv6() == first_v6);
    let (mut first, mut other) = (first.into_iter(), other.into_iter());
    let mut out = Vec::new();
    loop {
        match (first.next(), other.next()) {
            (None, None) => return out,
            (a, b) => out.extend(a.into_iter().chain(b)),
        }
    }
}

fn public_guest_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_loopback()
        && !ip.is_documentation()
        && !ip.is_multicast()
        && a != 0
        && a < 240
        && !(a == 100 && (64..=127).contains(&b))
        && !(a == 192 && b == 0 && c == 0)
        && !(a == 198 && matches!(b, 18 | 19))
}

#[derive(Deserialize)]
pub(crate) struct WsQuery {
    /// One of the configured networks (`guest_networks` ids); the first when omitted.
    network: Option<String>,
    /// The network's `rev` token the page showed. Required for a WEBIRC network.
    rev: Option<String>,
}

/// Ends when the network a session uses is removed, or its server or WEBIRC
/// setting changes. Subscribe before choosing the network so no edit is missed.
async fn network_changed(
    networks: &mut watch::Receiver<Arc<Vec<Network>>>,
    id: &str,
    rev: u64,
    webirc_ready: bool,
) {
    loop {
        if networks.changed().await.is_err() {
            return;
        }
        if !networks
            .borrow_and_update()
            .iter()
            .any(|n| n.id == id && n.rev == rev && n.usable(webirc_ready))
        {
            return;
        }
    }
}

/// `/guest/ws`, the endpoint of 0.5.51 and earlier pages: it never takes a network
/// choice (an older server ignores one, so newer pages use `/guest/ws2`, which an
/// older server does not have). Only the host operator's fixed server without WEBIRC
/// is joined here.
pub(crate) async fn upgrade_legacy(
    state: State<crate::AppState>,
    peer: ConnectInfo<SocketAddr>,
    Query(query): Query<WsQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if query.network.is_some() || query.rev.is_some() {
        return StatusCode::CONFLICT.into_response();
    }
    upgrade_with(state, peer, query, headers, ws, false).await
}

/// `/guest/ws2`: a join to one listed network, with the settings token the page showed.
pub(crate) async fn upgrade(
    state: State<crate::AppState>,
    peer: ConnectInfo<SocketAddr>,
    Query(query): Query<WsQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if query.network.is_none() || query.rev.is_none() {
        return StatusCode::CONFLICT.into_response();
    }
    upgrade_with(state, peer, query, headers, ws, true).await
}

async fn upgrade_with(
    State(state): State<crate::AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    query: WsQuery,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
    chosen: bool,
) -> Response {
    let mut policy = state.guest.enabled.subscribe();
    if !*policy.borrow_and_update() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let webirc_ready = state.guest.webirc_ready;
    let mut networks = state.guest.networks.subscribe();
    let network = {
        let list = networks.borrow_and_update();
        let mut usable = list.iter().filter(|n| n.usable(webirc_ready));
        match query.network.as_deref() {
            Some(id) => usable.find(|n| n.id == id).cloned(),
            None => usable.next().cloned(),
        }
    };
    let Some(network) = network else {
        // Switched on but nothing can be offered is the same as off; an unknown id is not found.
        return if state.guest.available() { StatusCode::NOT_FOUND } else { StatusCode::FORBIDDEN }
            .into_response();
    };
    // The page must have shown this exact configuration (including whether the
    // visitor's IP is shared) before a join can use it.
    // Without a token (the older endpoint), only the host operator's fixed destination
    // without WEBIRC is joined, as older pages and simple clients did; never a panel network.
    match query.rev.as_deref() {
        Some(seen) if chosen && seen == state.guest.public_rev(network.rev) => {}
        None if !chosen && network.server == Server::Operator && network.webirc.is_none() => {}
        _ => return StatusCode::CONFLICT.into_response(),
    }
    // Accountless requests do not use cookies. Still prevent other websites from
    // using their visitors' browsers to spend this instance's guest budget.
    if let Some(origin) = headers.get(header::ORIGIN) {
        let expected = reqwest::Url::parse(&state.base_url)
            .ok()
            .map(|u| u.origin().ascii_serialization());
        if origin
            .to_str()
            .ok()
            .zip(expected.as_deref())
            .is_none_or(|(actual, expected)| actual != expected || actual == "null")
        {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    let webirc = match &network.webirc {
        Some(secret) => {
            let Some(ip) = crate::guest_webirc_ip(peer.ip(), &headers, crate::client_ip_config())
            else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            Some((secret.clone(), ip))
        }
        None => None,
    };
    // Custom proxies must overwrite the client-address headers. When the headers
    // a trusted proxy passed disagree, no guest is admitted under a guessed address.
    if crate::guest_forwarding_ambiguous(peer.ip(), &headers, crate::client_ip_config()) {
        Telemetry::bump(&state.guest.telemetry.refused_ambiguous);
        state.guest.telemetry.warn_once_per_minute(
            "Guest Chat refused a visitor whose forwarded client address was ambiguous; make the reverse proxy overwrite X-Real-IP / X-Forwarded-For",
        );
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let key = crate::client_ip(&headers).unwrap_or_else(|| "noip".into());
    let guest = state.guest.clone();
    let now = std::time::Instant::now();
    // Prefix quota first: refused attempts store nothing, and each prefix has its
    // own address table, so one network cannot lock others out.
    if guest.connect_attempts.check(&key, now).is_err() {
        Telemetry::bump(&guest.telemetry.refused_rate);
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let guest_guard: Slot = match guest.admission.acquire(&key) {
        Ok(slot) => slot,
        Err(why) => {
            guest.telemetry.refusal(why);
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    Telemetry::bump(&guest.telemetry.admitted);
    let file_prefix = if guest.files.active() && !guest.files_misconfigured {
        let prefix = guest.files_base.clone().or_else(|| {
            reqwest::Url::parse(&state.base_url).ok().map(|url| {
                format!(
                    "{}{}/guest/files/",
                    url.origin().ascii_serialization(),
                    state.base_path.trim_end_matches('/')
                )
            })
        });
        prefix.filter(|prefix| {
            (prefix.starts_with("https://") || prefix.starts_with("http://"))
                && prefix.len() + 36 <= MAX_TEXT_BYTES
                && !prefix.chars().any(|c| c.is_control() || c.is_whitespace())
        })
    } else {
        None
    };
    let frame_cap = if file_prefix.is_some() {
        FRAME_MAX_BYTES
    } else {
        2048
    };
    let owner = guest_guard.key.clone();
    ws.max_frame_size(frame_cap)
        .max_message_size(frame_cap)
        .on_upgrade(move |mut socket| async move {
            let _guard = guest_guard;
            let (id, rev) = (network.id.clone(), network.rev);
            let ended = tokio::select! {
                biased;
                _ = policy.changed() => Some("Guest Chat was disabled by an administrator."),
                _ = network_changed(&mut networks, &id, rev, webirc_ready) =>
                    Some("An administrator changed or removed this IRC network. Join again to continue."),
                _ = session(&mut socket, network.target, guest, file_prefix, webirc, &owner) => None,
            };
            // The losing session future and its TCP/TLS transport have dropped.
            drop(policy);
            drop(networks);
            if let Some(message) = ended {
                error(&mut socket, message).await;
            }
            let _ = timeout(IO_LIMIT, socket.send(Message::Close(None))).await;
        })
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Connect { nick: String, channel: String },
    Msg { text: String },
}

fn nick_ok(s: &str) -> bool {
    let special = |c| {
        matches!(
            c,
            b'[' | b']' | b'\\' | b'`' | b'_' | b'^' | b'{' | b'}' | b'|'
        )
    };
    let mut chars = s.bytes();
    s.len() <= 30
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || special(c))
        && chars.all(|c| c.is_ascii_alphanumeric() || special(c) || c == b'-')
}

/// A nickname the IRC server assigned (001 or a forced NICK). The server may use
/// forms guests cannot type (a leading digit, a UID, a longer name); track any
/// single safe IRC token so echo, kick and attachment checks stay correct.
fn server_nick(s: &str) -> Option<&str> {
    let s = s.strip_prefix(':').unwrap_or(s);
    ((1..=MAX_SERVER_NICK).contains(&s.len())
        && !s.starts_with(['#', '&', '$', '+', '!', ':'])
        && s.chars().all(|c| {
            !c.is_control() && !c.is_whitespace() && !matches!(c, ',' | '!' | '@' | '*' | '?' | '\u{7}')
        }))
    .then_some(s)
}

fn channel_ok(s: &str) -> bool {
    (2..=50).contains(&s.len())
        && s.starts_with('#')
        && s[1..]
            .chars()
            .all(|c| !c.is_control() && !c.is_whitespace() && !matches!(c, ',' | ':' | '\u{7}'))
}

fn text_ok(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= MAX_TEXT_BYTES && !s.chars().any(char::is_control)
}

fn chat_budget(channel: &str, userhost: &str, nick: &str) -> usize {
    // Reserve the largest input nickname (or the longer server-assigned one) so a
    // later NICK won't invalidate the budget.
    let overhead = 1 + nick.len().max(30) + 1 + userhost.len() + " PRIVMSG  :\r\n".len() + channel.len();
    MAX_TEXT_BYTES.min(512usize.saturating_sub(overhead))
}

fn irc_eq(mapping: CaseMapping, a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || mapping.fold(a) == mapping.fold(b)
}

// Keep incomplete input in the reader, not the read future: select! cancels
// that future whenever a WS event arrives. Limit memory even without a newline.
struct IrcReader<R> {
    input: BufReader<R>,
    partial: Vec<u8>,
}
impl<R: AsyncRead + Unpin> IrcReader<R> {
    async fn line(&mut self) -> io::Result<String> {
        loop {
            let available = self.input.fill_buf().await?;
            if available.is_empty() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let lf = available.iter().position(|&b| b == b'\n');
            let take = lf.map_or(available.len(), |i| i + 1);
            if self.partial.len() + take > IRC_LIMIT {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.partial.extend_from_slice(&available[..take]);
            self.input.consume(take);
            if lf.is_some() {
                let line = String::from_utf8_lossy(&self.partial)
                    .trim_end_matches(['\r', '\n'])
                    .to_owned();
                self.partial.clear();
                return Ok(line);
            }
        }
    }
}

async fn write_irc(out: &mut (impl AsyncWrite + Unpin), line: &str) -> anyhow::Result<()> {
    timeout(IO_LIMIT, out.write_all(line.as_bytes())).await??;
    Ok(())
}

async fn send(socket: &mut WebSocket, value: serde_json::Value) -> bool {
    matches!(
        timeout(IO_LIMIT, socket.send(Message::Text(value.to_string()))).await,
        Ok(Ok(()))
    )
}
async fn error(socket: &mut WebSocket, message: &str) {
    send(socket, json!({"type":"error","message":message})).await;
}

fn split_line(line: &str) -> (&str, &str, &str) {
    let mut rest = line;
    if rest.starts_with('@') {
        rest = rest.split_once(' ').map_or("", |(_, rest)| rest);
    }
    let (from, rest) = rest
        .strip_prefix(':')
        .map_or(("", rest), |r| r.split_once(' ').unwrap_or(("", "")));
    let rest = rest.trim_start_matches(' ');
    let (cmd, args) = rest.split_once(' ').unwrap_or((rest, ""));
    (from, cmd, args.trim_start_matches(' '))
}

async fn session(
    socket: &mut WebSocket,
    target: Target,
    guest: Arc<Service>,
    file_prefix: Option<String>,
    webirc: Option<(String, IpAddr)>,
    owner: &str,
) {
    let handshake = timeout(Duration::from_secs(5), socket.next()).await;
    let cmd = match handshake {
        Ok(Some(Ok(Message::Text(value)))) if value.len() <= 2048 => {
            serde_json::from_str::<Command>(&value).ok()
        }
        _ => None,
    };
    let Some(Command::Connect { nick, channel }) = cmd else {
        return;
    };
    if !nick_ok(&nick) || !channel_ok(&channel) {
        error(
            socket,
            "Enter a valid IRC nickname and a channel beginning with #.",
        )
        .await;
        return;
    }
    // The dial boundary: only a valid connect request spends the shared upstream
    // allowance, and only within this address's and prefix's share of it.
    if !guest.reserve_dial(owner, std::time::Instant::now()) {
        error(
            socket,
            "Guest Chat is busy connecting other guests. Wait a minute, then try again.",
        )
        .await;
        return;
    }
    let setup = async {
        let another_dial = || guest.reserve_dial(owner, std::time::Instant::now());
        let mut transport = timeout(Duration::from_secs(8), target.connect(&another_dial)).await??;
        if let Some((secret, ip)) = &webirc {
            let address = webirc_address(*ip);
            // Use the numeric address as the hostname too; let the IRC server own cloaking.
            // Do not assert :secure; this does not prove every hop to the browser used TLS.
            write_irc(
                &mut transport,
                &format!("WEBIRC {secret} cgiirc {address} {address}\r\n"),
            )
            .await?;
        }
        if file_prefix.is_some() {
            write_irc(&mut transport, "CAP REQ :echo-message\r\nCAP END\r\n").await?;
        }
        write_irc(
            &mut transport,
            &format!("NICK {nick}\r\nUSER guest 0 * :CryptIRC Guest\r\n"),
        )
        .await?;
        Ok::<_, anyhow::Error>(transport)
    };
    tokio::pin!(setup);
    let transport = loop {
        tokio::select! {
            biased;
            frame = socket.next() => match frame {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {},
                _ => return,
            },
            result = &mut setup => break result,
        }
    };
    let Ok(transport) = transport else {
        error(socket, "The guest IRC network is unavailable.").await;
        return;
    };
    let (input, mut out) = tokio::io::split(transport);
    let mut reader = IrcReader {
        input: BufReader::new(input),
        partial: Vec::new(),
    };

    relay(
        socket,
        &mut reader,
        &mut out,
        &nick,
        &channel,
        &guest,
        file_prefix.as_deref(),
        owner,
    )
    .await;
    let _ = write_irc(&mut out, "QUIT :Guest session ended\r\n").await;
}

async fn relay(
    socket: &mut WebSocket,
    input: &mut IrcReader<impl AsyncRead + Unpin>,
    out: &mut (impl AsyncWrite + Unpin),
    nick: &str,
    channel: &str,
    guest: &Service,
    file_prefix: Option<&str>,
    owner: &str,
) {
    let files = &guest.files;
    let idle = guest.limits.idle;
    let mut last_line: Option<std::time::Instant> = None;
    let mut actual_nick = nick.to_owned();
    let mut registered = false;
    let mut joined = false;
    let mut casemapping = CaseMapping::default();
    let ready_by = Instant::now() + Duration::from_secs(25);
    let mut last_ws = Instant::now();
    let mut ping = tokio::time::interval(Duration::from_secs(20));
    ping.tick().await;
    let mut sends = Vec::with_capacity(8);
    let mut last_chat = Instant::now();
    let mut last_irc_pong = Instant::now();
    let irc_challenge = uuid::Uuid::new_v4().to_string();
    let mut echo = false;
    let mut userhost = String::new();
    // Drop on every relay exit, including a cancelled WebSocket session, before QUIT.
    let uploads = file_prefix.map(|_| files.session(owner));
    let mut pending: Option<(crate::guest_files::Pending<'_>, String, Instant)> = None;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(ready_by), if !joined => { error(socket, "The IRC network did not let you join in time.").await; return; }
            _ = ping.tick() => {
                if last_ws.elapsed() >= Duration::from_secs(60) || !matches!(timeout(IO_LIMIT, socket.send(Message::Ping(Vec::new()))).await, Ok(Ok(()))) { return; }
                if joined {
                    if last_chat.elapsed() >= idle {
                        Telemetry::bump(&guest.telemetry.ended_idle);
                        error(socket, &format!("Guest session ended after {} minutes of inactivity.", idle.as_secs() / 60)).await; return;
                    }
                    if last_irc_pong.elapsed() >= Duration::from_secs(80) {
                        error(socket, "The guest IRC network stopped responding.").await; return;
                    }
                    if write_irc(out, &format!("PING :{irc_challenge}\r\n")).await.is_err() { return; }
                }
            }
            _ = tokio::time::sleep_until(pending.as_ref().map_or(ready_by, |p| p.2)), if pending.is_some() => {
                pending = None;
                if !send(socket, json!({"type":"notice","message":"The IRC server did not confirm the attachment. Its link was revoked."})).await { return; }
            }
            frame = socket.next() => {
                last_ws = Instant::now();
                if matches!(&frame, Some(Ok(Message::Text(_) | Message::Binary(_)))) {
                    let now = Instant::now();
                    sends.retain(|t| now.duration_since(*t) < Duration::from_secs(5));
                    if sends.len() == 8 { error(socket, "Too many guest messages.").await; return; }
                    sends.push(now);
                }
                match frame {
                    Some(Ok(Message::Text(value))) if value.len() <= 2048 => {
                        match serde_json::from_str::<Command>(&value) {
                            Ok(Command::Msg { text }) if joined && text_ok(&text) => {
                                if text.len() > chat_budget(channel, &userhost, &actual_nick) {
                                    if !send(socket, json!({"type":"notice","message":"This message is too long for the IRC network."})).await { return; }
                                    continue;
                                }
                                if !guest.egress.take(last_line, guest.admission.in_use(), std::time::Instant::now()) {
                                    Telemetry::bump(&guest.telemetry.lines_deferred);
                                    if !send(socket, json!({"type":"notice","message":"Guest Chat is busy. Your message was not sent; wait a few seconds before resending. Many rapid sends end the session."})).await { return; }
                                    continue;
                                }
                                if write_irc(out, &format!("PRIVMSG {channel} :{text}\r\n")).await.is_err() { return; }
                                last_line = Some(std::time::Instant::now());
                                last_chat = Instant::now();
                                if !send(socket, json!({"type":"queued","text":text})).await { return; }
                            }
                            _ => { error(socket, "Guest Chat accepts channel messages only (up to 380 bytes)." ).await; return; }
                        }
                    }
                    Some(Ok(Message::Binary(bytes))) if joined => {
                        let result = match file_prefix.zip(uploads.as_ref()) {
                            None => Err("Guest uploads are off for this session."),
                            Some(_) if !files.active() => Err("Guest uploads are off."),
                            Some(_) if !echo => Err("The IRC server does not support guest attachments."),
                            Some(_) if pending.is_some() => Err("An attachment is awaiting confirmation."),
                            Some((prefix, session)) => session.add(bytes).map(|file| { let link = format!("{prefix}{}", file.id); (file, link) }),
                        };
                        match result {
                            Ok((file, link)) => {
                                if link.len() > chat_budget(channel, &userhost, &actual_nick) {
                                    if !send(socket, json!({"type":"notice","message":"The attachment link is too long for the IRC network."})).await { return; }
                                    continue;
                                }
                                if !guest.egress.take(last_line, guest.admission.in_use(), std::time::Instant::now()) {
                                    Telemetry::bump(&guest.telemetry.lines_deferred);
                                    if !send(socket, json!({"type":"notice","message":"Guest Chat is busy. The attachment was not sent; wait a few seconds before resending. Many rapid sends end the session."})).await { return; }
                                    continue;
                                }
                                if write_irc(out, &format!("PRIVMSG {channel} :{link}\r\n")).await.is_err() { return; }
                                last_line = Some(std::time::Instant::now());
                                pending = Some((file, link, Instant::now() + Duration::from_secs(8)));
                            }
                            Err(message) => if !send(socket, json!({"type":"notice","message":message,"uploads":file_prefix.is_some() && echo && files.active()})).await { return; },
                        }
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    _ => return,
                }
            }
            result = input.line() => {
                let Ok(line) = result else { error(socket, "Disconnected from the guest IRC network.").await; return; };
                let (from, cmd, args) = split_line(&line);
                let host = from.split_once('!').map(|(_, suffix)| suffix);
                let from = from.split('!').next().unwrap_or("");
                match cmd {
                    "CAP" if !registered => {
                        if let Some((head, caps)) = args.split_once(" :") {
                            echo |= head.split_ascii_whitespace().nth(1) == Some("ACK")
                                && caps.split_ascii_whitespace().any(|cap| cap == "echo-message");
                        }
                    }
                    "PONG" if args.split_ascii_whitespace().last().is_some_and(|arg| arg.trim_start_matches(':') == irc_challenge) => {
                        last_irc_pong = Instant::now();
                    }
                    "PING" if !args.is_empty() && args.len() < 500 && !args.chars().any(char::is_control) => {
                        if write_irc(out, &format!("PONG {args}\r\n")).await.is_err() { return; }
                    }
                    "001" if !registered => {
                        let Some(assigned) = server_nick(args.split_whitespace().next().unwrap_or("")) else {
                            Telemetry::bump(&guest.telemetry.ended_nick);
                            error(socket, "The IRC server assigned a nickname this guest client cannot use.").await; return;
                        };
                        actual_nick = assigned.to_owned();
                        registered = true;
                        if write_irc(out, &format!("JOIN {channel}\r\n")).await.is_err() { return; }
                    }
                    "005" if registered => {
                        let params = args.split_once(" :").map_or(args, |(params, _)| params);
                        if let Some(value) = params.split_ascii_whitespace().find_map(|param| param.strip_prefix("CASEMAPPING=")) {
                            casemapping = CaseMapping::from_token(value);
                        }
                    }
                    "JOIN" if registered && !joined && irc_eq(casemapping, from, &actual_nick) && irc_eq(casemapping, args.trim_start_matches(':'), channel) => {
                        let Some(host) = host else { error(socket, "The IRC welcome was incomplete.").await; return; };
                        userhost = host.to_owned();
                        joined = true;
                        last_irc_pong = Instant::now();
                        last_chat = Instant::now();
                        let uploads = file_prefix.is_some() && echo && files.active();
                        if !send(socket, json!({"type":"ready","nick":actual_nick,"channel":channel,"uploads":uploads,"file_prefix":if uploads { file_prefix } else { None }})).await { return; }
                    }
                    "PRIVMSG" if joined => {
                        if let Some((dest, text)) = args.split_once(' ').map(|(dest, text)| (dest, text.trim_start_matches(' ').strip_prefix(':').unwrap_or(text.trim_start_matches(' ')))) {
                            if !irc_eq(casemapping, dest, channel) || from.is_empty() { continue; }
                            if echo && irc_eq(casemapping, from, &actual_nick) {
                                if pending.as_ref().is_some_and(|(_, link, deadline)| text == link && Instant::now() < *deadline) {
                                    let (file, link, _) = pending.take().unwrap();
                                    if file.publish() {
                                        last_chat = Instant::now();
                                        if !send(socket, json!({"type":"message","from":actual_nick,"text":link})).await { return; }
                                    }
                                }
                            } else {
                                if text.starts_with('\u{1}') { continue; }
                                let text: String = text.chars().filter(|c| !c.is_control()).collect();
                                if !send(socket, json!({"type":"message","from":from,"text":text})).await { return; }
                            }
                        }
                    }
                    "NICK" if irc_eq(casemapping, from, &actual_nick) => {
                        // A forced change can use any form the server allows. Track it,
                        // or end the session cleanly when it is not one IRC token.
                        let Some(next) = server_nick(args.split_ascii_whitespace().next().unwrap_or("")) else {
                            Telemetry::bump(&guest.telemetry.ended_nick);
                            error(socket, "The IRC server changed your nickname to one this guest client cannot track.").await; return;
                        };
                        actual_nick = next.to_owned();
                        if joined && !send(socket, json!({"type":"nick","nick":actual_nick})).await { return; }
                    }
                    "CHGHOST" if irc_eq(casemapping, from, &actual_nick) => {
                        if let Some((user, host)) = args.split_once(' ') { userhost = format!("{user}@{host}"); }
                    }
                    "PART" if joined && irc_eq(casemapping, from, &actual_nick) && args.split_ascii_whitespace().next().is_some_and(|c| irc_eq(casemapping, c.trim_start_matches(':'), channel)) => {
                        error(socket, "You are no longer in the IRC channel.").await; return;
                    }
                    "442" if joined && args.split_ascii_whitespace().nth(1).is_some_and(|c| irc_eq(casemapping, c, channel)) => {
                        error(socket, "You are no longer in the IRC channel.").await; return;
                    }
                    "KICK" if joined && args.split_whitespace().nth(1).is_some_and(|n| irc_eq(casemapping, n, &actual_nick)) => {
                        error(socket, "You were removed from the IRC channel.").await; return;
                    }
                    "432" | "433" | "436" | "437" if !registered => { error(socket, "That nickname is unavailable. Try a different one.").await; return; }
                    "403" | "405" | "470" | "471" | "473" | "474" | "475" | "476" | "477" | "489" if !joined => {
                        error(socket, "The IRC network refused the channel join.").await; return;
                    }
                    "404" | "407" | "439" | "482" | "485" | "486" | "531" | "573" if joined => {
                        if !send(socket, json!({"type":"notice","message":"The IRC server rejected a channel message."})).await { return; }
                    }
                    "ERROR" => { error(socket, "Disconnected from the guest IRC network.").await; return; }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leading_ipv6_colons_never_become_irc_parameter_markers() {
        let ip = "::1".parse::<IpAddr>().unwrap();
        let wire = webirc_address(ip);
        assert!(!wire.starts_with(':'));
        assert_eq!(wire.parse::<IpAddr>().unwrap(), ip);
    }

    #[test]
    fn guest_identity_and_message_use_single_irc_parameters() {
        assert!(nick_ok("Guest-1") && channel_ok("#chat-1") && text_ok("ordinary chat"));
        for nick in ["", "3guest", "guest name", "guest\r\n", "guest,other"] {
            assert!(!nick_ok(nick));
        }
        for channel in ["chat", "#", "#a,#b", "#a\r\n", "#a b", "#:a"] {
            assert!(!channel_ok(channel));
        }
        assert!(!text_ok("\r\n") && !text_ok(&"é".repeat(191)));
    }

    #[test]
    fn guest_protocol_has_no_raw_commands_or_client_destination() {
        assert!(serde_json::from_str::<Command>(
            r##"{"type":"connect","nick":"Guest","channel":"#test"}"##
        )
        .is_ok());
        assert!(serde_json::from_str::<Command>(
            r##"{"type":"connect","nick":"Guest","channel":"#test","server":"elsewhere"}"##
        )
        .is_err());
        assert!(serde_json::from_str::<Command>(r#"{"type":"raw","line":"WHO"}"#).is_err());
    }

    #[test]
    fn server_assigned_nicknames_are_tracked_when_they_are_one_irc_token() {
        // Ordinary and server-only forms (leading digit, UID, longer than input rules).
        for nick in ["Guest-1", "Guest12345", "0ABCDEFGH", "Visitor_with_a_long_server_assigned_name_1234"] {
            assert_eq!(server_nick(nick), Some(nick), "{nick}");
            assert_eq!(server_nick(&format!(":{nick}")), Some(nick));
        }
        for nick in ["", "two words", "nick\r\n", "#chan", "a,b", "a!b@c", &"n".repeat(65)] {
            assert_eq!(server_nick(nick), None, "{nick:?}");
        }
        // The input rules are unchanged.
        assert!(!nick_ok("0ABCDEFGH"));
    }

    #[test]
    fn dial_reservation_is_bounded_per_source_and_counted() {
        use std::sync::atomic::Ordering;
        let service = Service::build(Vec::new(), false, false, true, false, Limits::default(), Ok(None));
        let now = std::time::Instant::now() + Duration::from_secs(1);
        assert!(service.reserve_dial("192.0.2.1", now));
        assert!(service.reserve_dial("192.0.2.1", now));
        assert!(!service.reserve_dial("192.0.2.1", now), "one address gets a bounded share");
        assert_eq!(service.telemetry.refused_upstream_share.load(Ordering::Relaxed), 1);
        assert_eq!(service.telemetry.refused_upstream_rate.load(Ordering::Relaxed), 0);
        assert!(service.reserve_dial("2001:db8:1:2::/64", now), "other networks are still served");
        assert_eq!(service.status()["refused_upstream_share"], 1);
    }

    #[test]
    fn chat_budget_reserves_room_for_a_longer_server_nickname() {
        // Use a host long enough to exercise the IRC frame bound, not MAX_TEXT_BYTES.
        let userhost = format!("guest@{}.example.net", "h".repeat(100));
        let short = chat_budget("#chat", &userhost, "Guest");
        assert_eq!(short, chat_budget("#chat", &userhost, &"n".repeat(30)));
        let long = chat_budget("#chat", &userhost, &"n".repeat(60));
        assert_eq!(short - long, 30);
    }

    #[test]
    fn isolated_attachment_origin_must_be_a_different_https_origin() {
        let app = "https://chat.example.net";
        assert_eq!(Service::files_origin(None, app), Ok(None));
        assert_eq!(Service::files_origin(Some("  "), app), Ok(None));
        assert_eq!(
            Service::files_origin(Some("https://files.example.net/"), app),
            Ok(Some(("https://files.example.net/guest/files/".into(), "files.example.net".into())))
        );
        assert_eq!(
            Service::files_origin(Some("https://Files.example.net:8443/cryptirc"), app),
            Ok(Some(("https://files.example.net:8443/cryptirc/guest/files/".into(), "files.example.net:8443".into())))
        );
        assert_eq!(
            Service::files_origin(Some("https://files.example.net:443"), app),
            Ok(Some(("https://files.example.net/guest/files/".into(), "files.example.net".into()))),
            "the default port is dropped, as browsers do"
        );
        for bad in [
            "https://chat.example.net/files",
            "http://files.example.net",
            "https://user@files.example.net",
            "https://files.example.net/?a=b",
            "not a url",
        ] {
            assert_eq!(Service::files_origin(Some(bad), app), Err(()), "{bad}");
        }
        assert!(Service::files_origin(Some("http://127.0.0.1:9100"), "http://127.0.0.1:9001").is_ok());
    }

    #[test]
    fn non_loopback_requires_tls_name() {
        assert!(Target::new("127.0.0.1:6667", None).is_ok());
        assert!(Target::new("192.0.2.1:6667", None).is_err());
        assert!(Target::new("localhost:6667", None).is_err());
    }

    #[tokio::test]
    async fn brief_disable_invalidates_previous_guest_subscription() {
        let service = Service::build(Vec::new(), false, false, true, false, Limits::default(), Ok(None));
        let old = service.enabled.subscribe();
        service.set(false);
        service.set(true);
        assert!(old.has_changed().unwrap());
        assert!(!service.enabled.subscribe().has_changed().unwrap());
    }

    fn service(webirc_ready: bool, enabled: bool) -> Service {
        Service::build(Vec::new(), false, webirc_ready, enabled, false, Limits::default(), Ok(None))
    }
    fn add_custom(name: &str, host: &str, webirc: Option<&str>) -> NetworkOp {
        NetworkOp::Add {
            name: name.into(),
            preset: None,
            host: Some(host.into()),
            port: None,
            tls_name: None,
            webirc_password: webirc.map(Into::into),
        }
    }
    /// An edit made from a form showing the current settings (as the panel sends it).
    fn update_on(service: &Service, id: &str, name: &str, host: Option<&str>, webirc: WebircChange, password: Option<&str>) -> NetworkOp {
        let rev = service
            .networks
            .borrow()
            .iter()
            .find(|n| n.id == id)
            .map(|n| service.edit_rev(n.edit))
            .unwrap_or_default();
        NetworkOp::Update {
            id: id.into(),
            rev,
            name: name.into(),
            host: host.map(Into::into),
            port: None,
            tls_name: None,
            webirc,
            webirc_password: password.map(Into::into),
        }
    }
    /// A removal from a list showing the current settings.
    fn remove_on(service: &Service, id: &str) -> NetworkOp {
        let rev = service
            .networks
            .borrow()
            .iter()
            .find(|n| n.id == id)
            .map(|n| service.edit_rev(n.edit))
            .unwrap_or_default();
        NetworkOp::Remove { id: id.into(), rev }
    }
    fn apply(service: &Service, op: NetworkOp) -> Result<(), StatusCode> {
        let (list, _) = service.network_change(op).map_err(|(status, _)| status)?;
        service.install_networks(list);
        Ok(())
    }
    fn current(service: &Service) -> Vec<Network> {
        service.networks.borrow().iter().cloned().collect()
    }

    #[test]
    fn custom_servers_take_hostnames_or_ips_and_always_verify_tls() {
        let custom = |host: &str, port: Option<u16>, tls: Option<&str>| custom_server(Some(host), port, tls);
        assert_eq!(
            custom(" IRC.Example.NET ", None, None).unwrap(),
            Server::Custom { host: "irc.example.net".into(), port: 6697, tls_name: "irc.example.net".into() }
        );
        assert_eq!(
            custom("IRC.Example.NET.", None, None).unwrap(),
            Server::Custom { host: "irc.example.net.".into(), port: 6697, tls_name: "irc.example.net".into() },
            "an absolute name stays absolute for the resolver; the certificate name has no dot"
        );
        assert_eq!(
            custom("10.0.0.5", Some(7000), Some("irc.example.net")).unwrap(),
            Server::Custom { host: "10.0.0.5".into(), port: 7000, tls_name: "irc.example.net".into() }
        );
        for (host, wire) in [
            ("[2001:db8::1]", "2001:db8::1"),
            ("::ffff:192.0.2.1", "192.0.2.1"),
            ("100.64.1.2", "100.64.1.2"),
            ("127.0.0.1", "127.0.0.1"),
            ("192.168.1.10", "192.168.1.10"),
        ] {
            assert!(
                matches!(custom(host, None, Some("irc.lab")).unwrap(), Server::Custom { host, .. } if host == wire),
                "{host}"
            );
        }
        assert!(custom("0xircd.example.net", None, None).is_ok() && custom("irc.0xg", None, None).is_ok(), "names that only look hex-like");
        assert_eq!(custom("ircd", None, None).unwrap(), Server::Custom {
            host: "ircd".into(), port: 6697, tls_name: "ircd".into()
        }, "a single-label container or LAN name");
        assert!(custom("10.0.0.5", None, None).is_err(), "an IP needs a certificate name");
        assert_eq!(
            custom("10.0.0.5", None, Some("10.0.0.5")).unwrap(),
            Server::Custom { host: "10.0.0.5".into(), port: 6697, tls_name: "10.0.0.5".into() },
            "a certificate issued for the IP is checked against the IP, when entered"
        );
        assert!(matches!(custom("::1", None, Some("[::1]")).unwrap(), Server::Custom { tls_name, .. } if tls_name == "::1"));
        assert!(
            matches!(custom("192.0.2.10", None, Some("::ffff:192.0.2.10")).unwrap(), Server::Custom { tls_name, .. } if tls_name == "::ffff:192.0.2.10"),
            "the certificate name is kept as entered"
        );
        for bad_name in ["0.0.0.0", "[irc.lab]", "irc lab", "1.2.3", "*.example.net"] {
            assert!(custom("10.0.0.5", None, Some(bad_name)).is_err(), "{bad_name}");
        }
        assert!(custom("irc.example.net", Some(0), None).is_err());
        assert!(custom_server(None, None, None).is_err() && custom_server(Some("  "), None, None).is_err());
        for bad in [
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "255.255.255.255",
            "ff02::1",
            "irc example.net",
            "irc.example.net:6697",
            "-bad.example.net",
            "bad-.example.net",
            "1.2.3",
            "irc..example.net",
            "http://irc.example.net",
            "[irc.example.net]",
            "irc.example.net\r\nQUIT",
            "irc_example.net",
            "127.1",
            "2130706433",
            "0x7f000001",
            "0X7F000001",
            "10.0x1",
            "irc.0x",
        ] {
            assert!(custom(bad, None, Some("irc.example.net")).is_err(), "{bad}");
        }
        assert!(custom(&format!("{}.net", "a".repeat(64)), None, None).is_err());
    }

    #[test]
    fn network_edits_bump_the_revision_only_when_the_connection_changes() {
        let service = service(true, false);
        apply(&service, NetworkOp::Add {
            name: "TwistedNET".into(), preset: Some("twistednet".into()),
            host: None, port: None, tls_name: None, webirc_password: None,
        }).unwrap();
        assert_eq!(apply(&service, NetworkOp::Add {
            name: "Again".into(), preset: Some("twistednet".into()),
            host: None, port: None, tls_name: None, webirc_password: None,
        }), Err(StatusCode::CONFLICT));
        assert_eq!(apply(&service, NetworkOp::Add {
            name: "Fixed".into(), preset: Some("twistednet".into()),
            host: Some("irc.example.net".into()), port: None, tls_name: None, webirc_password: None,
        }), Err(StatusCode::BAD_REQUEST), "the preset's server cannot be changed");
        assert_eq!(apply(&service, NetworkOp::Add {
            name: "Elsewhere".into(), preset: Some("other".into()),
            host: None, port: None, tls_name: None, webirc_password: None,
        }), Err(StatusCode::BAD_REQUEST));
        apply(&service, add_custom("Lab", "irc.lab.example", None)).unwrap();
        assert_eq!(apply(&service, add_custom(" lab ", "other.example", None)), Err(StatusCode::CONFLICT), "names differ ignoring case");
        for name in ["", "   ", "Lab\u{202E}", "La\u{200B}b", "Bell\u{7}", &"n".repeat(41)] {
            assert_eq!(apply(&service, add_custom(name, "other.example", None)), Err(StatusCode::BAD_REQUEST), "{name:?}");
        }
        assert_eq!(apply(&service, add_custom("lab  ", "other.example", None)), Err(StatusCode::CONFLICT));
        apply(&service, add_custom("Lab \u{a0} Two", "two.example", None)).unwrap();
        assert_eq!(current(&service).last().unwrap().name, "Lab Two", "space runs are stored as one space");
        assert_eq!(apply(&service, add_custom("lab two", "three.example", None)), Err(StatusCode::CONFLICT));
        let two = current(&service).last().unwrap().id.clone();
        apply(&service, remove_on(&service, &two)).unwrap();
        apply(&service, add_custom("Réseau Ünïcode", "unicode.example", None)).unwrap();
        let unicode = current(&service).last().unwrap().id.clone();
        apply(&service, remove_on(&service, &unicode)).unwrap();
        let lab = current(&service)[1].clone();
        assert!(lab.id.starts_with('n') && valid_network_id(&lab.id) && lab.id != TWISTEDNET_ID);

        apply(&service, update_on(&service, &lab.id, "Lab Net", Some("irc.lab.example"), WebircChange::Keep, None)).unwrap();
        let renamed = current(&service)[1].clone();
        assert_eq!((renamed.name.as_str(), renamed.rev), ("Lab Net", lab.rev), "a new name keeps sessions");

        apply(&service, update_on(&service, &lab.id, "Lab Net", Some("irc.lab.example"), WebircChange::Set, Some(" s3cret "))).unwrap();
        let with_webirc = current(&service)[1].clone();
        assert_eq!(with_webirc.webirc.as_deref(), Some("s3cret"));
        assert_ne!(with_webirc.rev, renamed.rev);

        apply(&service, update_on(&service, &lab.id, "Lab Net", Some("irc.lab.example"), WebircChange::Keep, None)).unwrap();
        assert_eq!(current(&service)[1].rev, with_webirc.rev, "keeping the password keeps sessions");
        // A saved password never follows the network to another server: the move is
        // saved without it (and moved back here, without it, it stays off).
        let moving = update_on(&service, &lab.id, "Lab Net", Some("irc.elsewhere.example"), WebircChange::Keep, None);
        let (moved_list, removed) = service.network_change(moving).unwrap();
        assert!(removed, "the admin is told the password was removed");
        service.install_networks(moved_list);
        assert_eq!(current(&service)[1].webirc, None, "moved without its password");
        apply(&service, update_on(&service, &lab.id, "Lab Net", Some("irc.lab.example"), WebircChange::Keep, None)).unwrap();
        assert_eq!(current(&service)[1].webirc, None);
        apply(&service, update_on(&service, &lab.id, "Lab Net", Some("irc.lab.example"), WebircChange::Set, Some("s3cret"))).unwrap();
        let with_webirc = current(&service)[1].clone();
        assert_eq!(
            apply(&service, update_on(&service, &lab.id, "Lab Net", Some("irc.lab.example"), WebircChange::Keep, Some("other"))),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            apply(&service, update_on(&service, &lab.id, "Lab Net", Some("irc.lab.example"), WebircChange::Set, Some("  "))),
            Err(StatusCode::BAD_REQUEST)
        );
        for bad in [":colon", "two words", &"x".repeat(129), "tab\there", "ünicode"] {
            assert_eq!(
                apply(&service, update_on(&service, &lab.id, "Lab Net", Some("irc.lab.example"), WebircChange::Set, Some(bad))),
                Err(StatusCode::BAD_REQUEST),
                "{bad:?}"
            );
        }
        apply(&service, update_on(&service, &lab.id, "Lab Net", Some("irc.moved.example"), WebircChange::Set, Some("n3w"))).unwrap();
        let moved = current(&service)[1].clone();
        assert_eq!(moved.server, Server::Custom {
            host: "irc.moved.example".into(), port: 6697, tls_name: "irc.moved.example".into()
        });
        assert_eq!(moved.webirc.as_deref(), Some("n3w"));
        assert_ne!(moved.rev, with_webirc.rev);

        apply(&service, update_on(&service, &lab.id, "Lab Net", Some("irc.moved.example"), WebircChange::Clear, None)).unwrap();
        assert_eq!(current(&service)[1].webirc, None);
        assert_eq!(
            apply(&service, update_on(&service, TWISTEDNET_ID, "TwistedNET", Some("irc.example.net"), WebircChange::Keep, None)),
            Err(StatusCode::BAD_REQUEST),
            "the preset's server is fixed"
        );
        apply(&service, update_on(&service, TWISTEDNET_ID, "Twisted", None, WebircChange::Set, Some("pw"))).unwrap();
        assert_eq!(current(&service)[0].webirc.as_deref(), Some("pw"), "WEBIRC works with the preset too");
        assert_eq!(apply(&service, remove_on(&service, "nmissing")), Err(StatusCode::NOT_FOUND));
        assert_eq!(apply(&service, update_on(&service, "nmissing", "X", Some("x.example"), WebircChange::Keep, None)), Err(StatusCode::NOT_FOUND));
        apply(&service, remove_on(&service, &lab.id.clone())).unwrap();
        assert_eq!(current(&service).len(), 1);
    }

    #[test]
    fn the_list_is_bounded_and_its_last_network_stays_while_guest_chat_is_on() {
        let service = service(true, false);
        for n in 0..MAX_NETWORKS {
            apply(&service, add_custom(&format!("Net {n}"), &format!("irc{n}.example"), None)).unwrap();
        }
        assert_eq!(apply(&service, add_custom("One more", "more.example", None)), Err(StatusCode::CONFLICT));
        let ids: Vec<_> = current(&service).iter().map(|n| n.id.clone()).collect();
        for id in &ids[1..] {
            apply(&service, remove_on(&service, &id.clone())).unwrap();
        }
        service.set(true);
        assert!(service.active());
        assert_eq!(apply(&service, remove_on(&service, &ids[0].clone())), Err(StatusCode::CONFLICT));
        service.set(false);
        apply(&service, remove_on(&service, &ids[0].clone())).unwrap();
        assert!(!service.available());
    }

    #[test]
    fn webirc_needs_the_host_to_name_its_client_address_header() {
        let service = service(false, false);
        assert_eq!(apply(&service, add_custom("Lab", "irc.lab.example", Some("pw"))), Err(StatusCode::CONFLICT));
        apply(&service, add_custom("Lab", "irc.lab.example", None)).unwrap();
        let id = current(&service)[0].id.clone();
        assert_eq!(
            apply(&service, update_on(&service, &id, "Lab", Some("irc.lab.example"), WebircChange::Set, Some("pw"))),
            Err(StatusCode::CONFLICT)
        );
        // A saved WEBIRC network from a host that later lost the header setting is not offered.
        let saved = json!({"guest_networks": [
            {"id": "nwebirc", "name": "Forwarding", "host": "irc.lab.example", "port": 6697,
             "tls_name": "irc.lab.example", "webirc_password": "pw"},
        ]});
        let unready = Service::build(saved_networks(Some(&saved)), false, false, true, false, Limits::default(), Ok(None));
        assert!(!unready.available() && !unready.active());
        assert!(unready.preferred(), "the saved switch is kept, not silently turned off");
        assert_eq!(unready.public_networks(), json!([]));
        assert_eq!(unready.admin_networks()[0]["usable"], false);
        let ready = Service::build(saved_networks(Some(&saved)), false, true, true, false, Limits::default(), Ok(None));
        assert!(ready.active());
        let public = ready.public_networks();
        assert_eq!(public.as_array().unwrap().len(), 1);
        assert_eq!((&public[0]["id"], &public[0]["name"], &public[0]["webirc"]), (&json!("nwebirc"), &json!("Forwarding"), &json!(true)));
        assert_eq!(public[0].as_object().unwrap().len(), 4, "id, name, webirc and rev only: {public}");
    }

    #[test]
    fn older_pages_offer_only_what_the_older_endpoint_joins() {
        let operator = |webirc: Option<&str>| Network {
            id: OPERATOR_ID.into(),
            name: "irc.lab.example".into(),
            server: Server::Operator,
            webirc: webirc.map(str::to_owned),
            target: Target::new("127.0.0.1:6697", Some("irc.lab.example")).unwrap(),
            rev: 0,
            edit: 0,
        };
        let plain = Service::build(vec![operator(None)], true, true, true, false, Limits::default(), Ok(None));
        assert!(plain.legacy_joinable());
        plain.set(false);
        assert!(!plain.legacy_joinable(), "off is off for older pages too");
        let forwarding = Service::build(vec![operator(Some("pw"))], true, true, true, false, Limits::default(), Ok(None));
        assert!(forwarding.active() && !forwarding.legacy_joinable(), "the older endpoint never sends WEBIRC");
        let saved = json!({"guest_networks": [
            {"id": "nlab", "name": "Lab", "host": "irc.lab.example", "port": 6697, "tls_name": "irc.lab.example"},
        ]});
        let panel = Service::build(saved_networks(Some(&saved)), false, true, true, false, Limits::default(), Ok(None));
        assert!(panel.active() && !panel.legacy_joinable(), "the older endpoint never joins a panel network");
    }

    /// Counts attempts open at once (an attempt is open until its future is dropped).
    struct Open(Arc<std::sync::Mutex<(usize, usize)>>);
    impl Open {
        fn new(count: &Arc<std::sync::Mutex<(usize, usize)>>) -> Self {
            let mut c = count.lock().unwrap();
            c.0 += 1;
            c.1 = c.1.max(c.0);
            Open(count.clone())
        }
    }
    impl Drop for Open {
        fn drop(&mut self) {
            self.0.lock().unwrap().0 -= 1;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_attempts_do_not_keep_a_later_address_out() {
        let addrs: Vec<SocketAddr> = (1..=6).map(|n| format!("192.0.2.{n}:6697").parse().unwrap()).collect();
        let healthy = addrs[4];
        let open = Arc::new(std::sync::Mutex::new((0, 0)));
        let started = Instant::now();
        let winner = timeout(
            Duration::from_secs(8),
            race(addrs.clone(), &|| true, |addr| {
                let open = Open::new(&open);
                async move {
                    let _open = open;
                    if addr == healthy {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        Ok(addr)
                    } else {
                        std::future::pending().await
                    }
                }
            }),
        )
        .await
        .expect("a healthy address is reached within the join's limit")
        .unwrap();
        assert_eq!(winner, healthy);
        assert!(started.elapsed() < Duration::from_secs(6), "{:?}", started.elapsed());
        assert_eq!(open.lock().unwrap().1, MAX_CONCURRENT_DIALS, "never more attempts open at once");
        assert_eq!(open.lock().unwrap().0, 0, "the stalled attempts are closed");

        // Without budget for attempts alongside, the next address waits for the current
        // attempt, which still ends after ATTEMPT_LIMIT.
        let open = Arc::new(std::sync::Mutex::new((0, 0)));
        let winner = timeout(
            Duration::from_secs(8),
            race(vec![addrs[0], healthy], &|| false, |addr| {
                let open = Open::new(&open);
                async move {
                    let _open = open;
                    if addr == healthy { Ok(addr) } else { std::future::pending().await }
                }
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner, healthy);
        assert_eq!(open.lock().unwrap().1, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_last_address_keeps_the_joins_whole_limit() {
        let only: SocketAddr = "192.0.2.1:6697".parse().unwrap();
        let slow = race(vec![only], &|| true, |addr| async move {
            tokio::time::sleep(Duration::from_secs(6)).await;
            Ok::<_, anyhow::Error>(addr)
        });
        assert_eq!(timeout(Duration::from_secs(8), slow).await.unwrap().unwrap(), only);
        // With several addresses: the first fails at once, so the second is the last one
        // tried and may take longer than ATTEMPT_LIMIT.
        let (refused, slow_ok): (SocketAddr, SocketAddr) = ("192.0.2.1:6697".parse().unwrap(), "192.0.2.2:6697".parse().unwrap());
        let started = Instant::now();
        let joined = race(vec![refused, slow_ok], &|| true, |addr| async move {
            if addr == refused {
                anyhow::bail!("connection refused");
            }
            tokio::time::sleep(ATTEMPT_LIMIT + Duration::from_secs(2)).await;
            Ok(addr)
        });
        assert_eq!(timeout(Duration::from_secs(8), joined).await.unwrap().unwrap(), slow_ok);
        assert!(started.elapsed() > ATTEMPT_LIMIT);
    }

    #[test]
    fn address_families_take_turns_before_the_cap() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let (v6a, v6b, v6c, v4a, v4b) = (a("[2001:db8::1]:6697"), a("[2001:db8::2]:6697"), a("[2001:db8::3]:6697"), a("192.0.2.1:6697"), a("192.0.2.2:6697"));
        assert_eq!(interleave_families(vec![v6a, v6b, v6c, v4a]), vec![v6a, v4a, v6b, v6c]);
        assert_eq!(interleave_families(vec![v4a, v6a, v4b, v6b]), vec![v4a, v6a, v4b, v6b]);
        assert_eq!(interleave_families(vec![v4a, v4b]), vec![v4a, v4b]);
        assert_eq!(interleave_families(vec![]), Vec::<SocketAddr>::new());
        // Three unreachable IPv6 addresses no longer keep the IPv4 one out of the first three.
        assert!(interleave_families(vec![v6a, v6b, v6c, v4a]).into_iter().take(3).any(|x| x == v4a));
    }

    #[test]
    fn saved_lists_round_trip_and_older_settings_still_load() {
        let service = service(true, false);
        apply(&service, NetworkOp::Add {
            name: "TwistedNET".into(), preset: Some("twistednet".into()),
            host: None, port: None, tls_name: None, webirc_password: Some("tn-pass".into()),
        }).unwrap();
        apply(&service, NetworkOp::Add {
            name: "Lab".into(), preset: None, host: Some("10.1.2.3".into()), port: Some(7000),
            tls_name: Some("irc.lab.example".into()), webirc_password: None,
        }).unwrap();
        let list = current(&service);
        let saved = json!({"guest_networks": Service::saved_form(&list)});
        let loaded = saved_networks(Some(&saved));
        assert_eq!(loaded.len(), 2);
        for (a, b) in list.iter().zip(&loaded) {
            assert_eq!((&a.id, &a.name, &a.server, &a.webirc), (&b.id, &b.name, &b.server, &b.webirc));
        }
        assert_eq!(Service::legacy_preset(&list), "panel", "an older build cannot send TwistedNET's WEBIRC");
        assert_eq!(Service::legacy_preset(&list[1..]), "panel", "nor reach the custom servers");
        assert_eq!(Service::legacy_preset(&[]), "none");
        apply(&service, update_on(&service, TWISTEDNET_ID, "TwistedNET", None, WebircChange::Clear, None)).unwrap();
        assert_eq!(Service::legacy_preset(&current(&service)), "twistednet");

        let legacy = saved_networks(Some(&json!({"guest_irc_server": "twistednet"})));
        assert_eq!(legacy.len(), 1);
        assert_eq!((legacy[0].id.as_str(), legacy[0].server.clone(), legacy[0].webirc.clone()), (TWISTEDNET_ID, Server::TwistedNet, None));
        assert!(saved_networks(Some(&json!({"guest_irc_server": "none"}))).is_empty());
        assert!(saved_networks(None).is_empty());
        assert!(
            saved_networks(Some(&json!({"guest_irc_server": "twistednet", "guest_networks": []}))).is_empty(),
            "the list wins over the older setting"
        );
        assert!(saved_networks(Some(&json!({"guest_networks": {"id": "x"}}))).is_empty());

        let mixed = json!({"guest_networks": [
            {"id": "nok", "name": "Good", "host": "irc.good.example", "port": 6697, "tls_name": "irc.good.example", "future_field": 1},
            {"id": "nok", "name": "Repeated id", "host": "irc.other.example", "port": 6697, "tls_name": "irc.other.example"},
            {"id": "operator", "name": "Operator", "host": "irc.x.example", "port": 6697, "tls_name": "irc.x.example"},
            {"id": "BAD", "name": "Bad id", "host": "irc.x.example", "port": 6697, "tls_name": "irc.x.example"},
            {"id": "nhost", "name": "Bad host", "host": "0.0.0.0", "port": 6697, "tls_name": "irc.x.example"},
            {"id": "nport", "name": "No port", "host": "irc.x.example", "tls_name": "irc.x.example"},
            {"id": "npass", "name": "Bad password", "host": "irc.x.example", "port": 6697, "tls_name": "irc.x.example", "webirc_password": ":x"},
            {"id": "twistednet", "name": "Not the preset", "host": "irc.x.example", "port": 6697, "tls_name": "irc.x.example"},
            {"id": "npreset", "name": "Unknown preset", "preset": "elsewhere"},
            {"id": "ngood", "name": "good", "host": "irc.x.example", "port": 6697, "tls_name": "irc.x.example"},
            "not an object",
            {"id": "nlast", "name": "Last", "host": "irc.last.example", "port": 6697, "tls_name": "irc.last.example"},
        ]});
        let kept: Vec<_> = saved_networks(Some(&mixed)).into_iter().map(|n| n.id).collect();
        assert_eq!(kept, ["nok", "nlast"], "bad entries (including a repeated name) are left out, the rest are offered");

        let many = json!({"guest_networks": (0..MAX_NETWORKS + 3).map(|n| json!({
            "id": format!("n{n}"), "name": format!("Net {n}"), "host": format!("irc{n}.example"),
            "port": 6697, "tls_name": format!("irc{n}.example"),
        })).collect::<Vec<_>>()});
        assert_eq!(saved_networks(Some(&many)).len(), MAX_NETWORKS);
    }

    #[test]
    fn views_never_include_a_webirc_password() {
        let service = service(true, false);
        apply(&service, add_custom("Lab", "irc.lab.example", Some("very-secret-pass"))).unwrap();
        let admin = service.admin_networks().to_string();
        assert!(!admin.contains("very-secret-pass") && !admin.contains("very"));
        assert_eq!(service.admin_networks()[0]["webirc_set"], true);
        assert_eq!(service.public_networks(), json!([]), "nothing is listed while Guest Chat is off");
        service.set(true);
        let public = service.public_networks().to_string();
        assert!(!public.contains("very-secret-pass") && !public.contains("irc.lab.example"), "{public}");
    }

    impl Service {
        fn public_networks_unfiltered_rev(&self, at: usize) -> String {
            self.public_rev(self.networks.borrow()[at].rev)
        }
    }

    #[test]
    fn network_edits_from_the_panel_are_single_strict_operations() {
        for good in [
            r#"{"op":"add","name":"Lab","host":"irc.lab.example"}"#,
            r#"{"op":"add","name":"TwistedNET","preset":"twistednet"}"#,
            r#"{"op":"update","id":"nabc","rev":"1.2","name":"Lab","host":"irc.lab.example","webirc":"keep"}"#,
            r#"{"op":"remove","id":"nabc","rev":"1.e2"}"#,
        ] {
            assert!(serde_json::from_str::<NetworkOp>(good).is_ok(), "{good}");
        }
        for bad in [
            r#"{"op":"add","name":"Lab","host":"irc.lab.example","server":"x"}"#,
            r#"{"op":"update","id":"nabc","name":"Lab"}"#,
            r#"{"op":"update","id":"nabc","name":"Lab","host":"irc.lab.example","webirc":"keep"}"#,
            r#"{"op":"update","id":"nabc","name":"Lab","webirc":"show"}"#,
            r#"{"op":"replace_all","networks":[]}"#,
            r#"{"op":"remove"}"#,
            r#"{"op":"remove","id":"nabc"}"#,
        ] {
            assert!(serde_json::from_str::<NetworkOp>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn unusable_networks_can_still_be_edited_while_guest_chat_is_on() {
        let saved = json!({"guest_networks": [
            {"id": "na", "name": "A", "host": "a.example", "port": 6697, "tls_name": "a.example", "webirc_password": "pa"},
            {"id": "nb", "name": "B", "host": "b.example", "port": 6697, "tls_name": "b.example", "webirc_password": "pb"},
        ]});
        let service = Service::build(saved_networks(Some(&saved)), false, false, true, false, Limits::default(), Ok(None));
        assert!(service.preferred() && !service.available());
        apply(&service, update_on(&service, "na", "A renamed", Some("a.example"), WebircChange::Keep, None)).unwrap();
        apply(&service, remove_on(&service, "nb")).unwrap();
        assert_eq!(apply(&service, remove_on(&service, "na")), Err(StatusCode::CONFLICT), "never an empty list while on");
        assert_eq!(
            Service::saved_list_form(&json!({"guest_irc_server": "twistednet"})),
            json!([{"id": "twistednet", "name": "TwistedNET", "preset": "twistednet", "webirc_password": null}])
        );
        assert_eq!(Service::saved_list_form(&json!({})), json!([]));
    }

    #[test]
    fn an_edit_from_a_form_opened_before_a_server_change_is_refused() {
        let service = service(true, false);
        apply(&service, add_custom("Lab", "a.example", None)).unwrap();
        let id = current(&service)[0].id.clone();
        let stale = update_on(&service, &id, "Lab renamed", Some("a.example"), WebircChange::Keep, None);
        apply(&service, update_on(&service, &id, "Lab", Some("b.example"), WebircChange::Keep, None)).unwrap();
        assert_eq!(apply(&service, stale), Err(StatusCode::CONFLICT), "the older form would move it back to a.example");
        let stale = update_on(&service, &id, "Lab", Some("b.example"), WebircChange::Keep, None);
        let stale_remove = remove_on(&service, &id);
        apply(&service, update_on(&service, &id, "Lab B", Some("b.example"), WebircChange::Keep, None)).unwrap();
        assert_eq!(apply(&service, stale), Err(StatusCode::CONFLICT), "the older form would undo the rename");
        assert_eq!(apply(&service, stale_remove), Err(StatusCode::CONFLICT), "a removal from an older list is checked too");
        let token = service.admin_networks()[0]["rev"].as_str().unwrap().to_owned();
        assert_ne!(token, service.public_networks_unfiltered_rev(0), "admin and guest tokens are separate");
        apply(&service, NetworkOp::Remove { id, rev: token }).unwrap();
    }

    #[test]
    fn join_tokens_change_with_the_configuration_and_between_runs() {
        let service = service(true, true);
        apply(&service, add_custom("Lab", "irc.lab.example", None)).unwrap();
        let token = |s: &Service| s.public_networks()[0]["rev"].as_str().unwrap().to_owned();
        let first = token(&service);
        let id = current(&service)[0].id.clone();
        apply(&service, update_on(&service, &id, "Lab renamed", Some("irc.lab.example"), WebircChange::Keep, None)).unwrap();
        assert_eq!(token(&service), first, "a rename keeps the token");
        apply(&service, update_on(&service, &id, "Lab renamed", Some("irc.lab.example"), WebircChange::Set, Some("pw"))).unwrap();
        assert_ne!(token(&service), first, "turning on WEBIRC changes it");
        let saved = json!({"guest_networks": Service::saved_form(&current(&service))});
        let [a, b] = [0, 1].map(|_| Service::build(saved_networks(Some(&saved)), false, true, true, false, Limits::default(), Ok(None)));
        assert_ne!(token(&a), token(&b), "a page from before a restart never matches");
    }

    #[tokio::test]
    async fn only_sessions_on_a_changed_or_removed_network_are_ended() {
        let service = service(true, false);
        apply(&service, add_custom("A", "a.example", None)).unwrap();
        apply(&service, add_custom("B", "b.example", None)).unwrap();
        let [a, b] = [0, 1].map(|n| current(&service)[n].clone());
        let watch_a = {
            let mut rx = service.networks.subscribe();
            rx.borrow_and_update();
            let (id, rev) = (a.id.clone(), a.rev);
            tokio::spawn(async move { network_changed(&mut rx, &id, rev, true).await })
        };
        let quiet = |task: &tokio::task::JoinHandle<()>| !task.is_finished();
        apply(&service, update_on(&service, &a.id, "A renamed", Some("a.example"), WebircChange::Keep, None)).unwrap();
        apply(&service, update_on(&service, &b.id, "B", Some("b2.example"), WebircChange::Keep, None)).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(quiet(&watch_a), "renaming A or editing B leaves A's sessions alone");
        apply(&service, update_on(&service, &a.id, "A renamed", Some("a2.example"), WebircChange::Keep, None)).unwrap();
        timeout(Duration::from_secs(2), watch_a).await.expect("a server change ends A's sessions").unwrap();

        let a = current(&service)[0].clone();
        let mut rx = service.networks.subscribe();
        rx.borrow_and_update();
        let removed = tokio::spawn(async move { network_changed(&mut rx, &a.id, a.rev, true).await });
        apply(&service, remove_on(&service, &current(&service)[0].id.clone())).unwrap();
        timeout(Duration::from_secs(2), removed).await.expect("removal ends its sessions").unwrap();
    }

    #[test]
    fn guest_preset_refuses_nonpublic_addresses_before_tcp() {
        for addr in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.1.2.3",
            "100.100.100.200",
            "192.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!public_guest_ipv4(addr.parse().unwrap()), "{addr}");
        }
        assert!(public_guest_ipv4("172.235.36.236".parse().unwrap()));
    }
}
