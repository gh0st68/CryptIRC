//! Guest IRC is deliberately separate from account auth, storage and irc_core.
use crate::guest_files::{Files, FRAME_MAX_BYTES};
use crate::guest_limits::{Admission, Limited, Limits, Pacer, PrefixLimiter, Slot, Telemetry, UpstreamBudget};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, State,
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
    sync::{atomic::AtomicBool, Arc},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::watch,
    time::{timeout, Instant},
};

const IO_LIMIT: Duration = Duration::from_secs(3);
const IRC_LIMIT: usize = 8192;
const MAX_TEXT_BYTES: usize = 380;
/// Longest server-assigned nickname this client tracks. Input nicknames stay at 30.
const MAX_SERVER_NICK: usize = 64;

pub(crate) struct Service {
    target: std::sync::RwLock<Option<Target>>,
    pub(crate) operator_locked: bool,
    webirc_password: Option<String>,
    enabled: watch::Sender<bool>,
    pub(crate) files: Files,
    pub(crate) chat_unsaved: AtomicBool,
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
    addr: Option<SocketAddr>,
    tls: Option<(String, tokio_native_tls::TlsConnector)>,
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
        target: Option<Target>,
        operator_locked: bool,
        webirc_password: Option<String>,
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
        Self {
            files: Files::new(enabled, uploads),
            target: std::sync::RwLock::new(target),
            operator_locked,
            webirc_password,
            enabled: watch::channel(enabled).0,
            chat_unsaved: AtomicBool::new(false),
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

    pub(crate) fn from_env(enabled: bool, uploads: bool, preset: Option<&str>, base_url: &str) -> Self {
        let operator_locked = std::env::var_os("CRYPTIRC_GUEST_IRC_ADDR").is_some()
            || std::env::var_os("CRYPTIRC_GUEST_IRC_TLS_NAME").is_some()
            || std::env::var_os("CRYPTIRC_GUEST_WEBIRC_PASSWORD_FILE").is_some();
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
        if webirc_password.is_some() {
            let explicit_proxy = matches!(
                crate::client_ip_config().header,
                crate::RealIpHeader::XRealIp | crate::RealIpHeader::XForwardedFor
            );
            if !explicit_proxy || target.as_ref().is_some_and(|t| t.tls.is_none()) {
                tracing::error!("Guest Chat unavailable: WEBIRC requires a verified TLS destination and an explicit trusted forwarding header");
                target = None;
            }
        }
        if !operator_locked && preset == Some("twistednet") {
            target = Target::twistednet()
                .map_err(|e| tracing::error!("Cannot configure the TwistedNET guest preset: {e}"))
                .ok();
        }
        let enabled = enabled && target.is_some();
        let files = Self::files_origin(std::env::var("CRYPTIRC_GUEST_FILES_BASE_URL").ok().as_deref(), base_url);
        if files.is_err() {
            tracing::error!("CRYPTIRC_GUEST_FILES_BASE_URL must be an https origin other than CRYPTIRC_BASE_URL; guest attachments are unavailable");
        }
        Self::build(target, operator_locked, webirc_password, enabled, uploads, Limits::from_env(), files)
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
        self.target.read().unwrap().is_some()
    }
    pub(crate) fn preset(&self) -> &'static str {
        if self.operator_locked {
            "operator"
        } else if self.available() {
            "twistednet"
        } else {
            "none"
        }
    }
    pub(crate) fn preset_change(
        &self,
        id: &str,
    ) -> Result<Option<Target>, (StatusCode, &'static str)> {
        if self.operator_locked {
            return Err((
                StatusCode::CONFLICT,
                "The Guest Chat server is managed on this host.",
            ));
        }
        if self.active() {
            return Err((
                StatusCode::CONFLICT,
                "Turn off Guest Chat before changing its server.",
            ));
        }
        match id {
            "none" => Ok(None),
            "twistednet" => Target::twistednet().map(Some).map_err(|e| {
                tracing::error!("Cannot prepare the TwistedNET guest preset: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not prepare TLS for the Guest Chat server.",
                )
            }),
            _ => Err((
                StatusCode::BAD_REQUEST,
                "Choose an approved Guest Chat server.",
            )),
        }
    }
    pub(crate) fn install_preset(&self, target: Option<Target>) {
        debug_assert!(!self.operator_locked && !self.active());
        *self.target.write().unwrap() = target;
    }
    pub(crate) fn active(&self) -> bool {
        self.available() && *self.enabled.borrow()
    }
    pub(crate) fn webirc_enabled(&self) -> bool {
        self.active() && self.webirc_password.is_some()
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
    anyhow::ensure!(
        (1..=128).contains(&token.len())
            && !token.starts_with(':')
            && token.bytes().all(|b| b.is_ascii_graphic()),
        "invalid WEBIRC credential"
    );
    Ok(token.to_owned())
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

impl Target {
    fn twistednet() -> anyhow::Result<Self> {
        let connector = native_tls::TlsConnector::builder()
            .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
            .build()?;
        Ok(Self {
            addr: None,
            tls: Some(("irc.twistednet.org".into(), connector.into())),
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
                Some((
                    name.to_owned(),
                    native_tls::TlsConnector::builder()
                        .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
                        .build()?
                        .into(),
                ))
            }
            None if addr.ip().is_loopback() => None,
            _ => {
                anyhow::bail!("CRYPTIRC_GUEST_IRC_TLS_NAME is required for non-loopback Guest Chat")
            }
        };
        Ok(Self {
            addr: Some(addr),
            tls,
        })
    }

    async fn connect(&self) -> anyhow::Result<Box<dyn Transport>> {
        let stream = if let Some(addr) = self.addr {
            TcpStream::connect(addr).await?
        } else {
            // Only this fixed TLS identity/port is configurable from the GUI.
            let public: Vec<_> = tokio::net::lookup_host(("irc.twistednet.org.", 6697))
                .await?
                .filter(|addr| matches!(addr.ip(), IpAddr::V4(ip) if public_guest_ipv4(ip)))
                .take(6)
                .collect();
            anyhow::ensure!(
                !public.is_empty(),
                "TwistedNET guest preset has no usable public address"
            );
            TcpStream::connect(public.as_slice()).await?
        };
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

pub(crate) async fn upgrade(
    State(state): State<crate::AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let mut policy = state.guest.enabled.subscribe();
    if !*policy.borrow_and_update() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(target) = state.guest.target.read().unwrap().clone() else {
        return StatusCode::FORBIDDEN.into_response();
    };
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
    let webirc_ip = if state.guest.webirc_password.is_some() {
        let Some(ip) = crate::guest_webirc_ip(peer.ip(), &headers, crate::client_ip_config())
        else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        Some(ip)
    } else {
        None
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
            let disabled = tokio::select! {
                biased;
                _ = policy.changed() => true,
                _ = session(&mut socket, target, guest, file_prefix, webirc_ip, &owner) => false,
            };
            // The losing session future and its TCP/TLS transport have dropped.
            drop(policy);
            if disabled {
                error(&mut socket, "Guest Chat was disabled by an administrator.").await;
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
    webirc_ip: Option<IpAddr>,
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
        let mut transport = timeout(Duration::from_secs(8), target.connect()).await??;
        if let (Some(secret), Some(ip)) = (guest.webirc_password.as_deref(), webirc_ip) {
            let address = webirc_address(ip);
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
        let service = Service::build(None, false, None, true, false, Limits::default(), Ok(None));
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
        let service = Service::build(None, false, None, true, false, Limits::default(), Ok(None));
        let old = service.enabled.subscribe();
        service.set(false);
        service.set(true);
        assert!(old.has_changed().unwrap());
        assert!(!service.enabled.subscribe().has_changed().unwrap());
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
