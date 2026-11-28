//! Guest IRC is deliberately separate from account auth, storage and irc_core.
use crate::guest_files::{Files, FRAME_MAX_BYTES};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use cryptirc::ircproto::CaseMapping;
use dashmap::DashMap;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use std::{
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    os::unix::fs::PermissionsExt,
    sync::{atomic::AtomicBool, Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::{watch, Semaphore, SemaphorePermit},
    time::{timeout, Instant},
};

const IO_LIMIT: Duration = Duration::from_secs(3);
const IRC_LIMIT: usize = 8192;
const MAX_TEXT_BYTES: usize = 380;
const MAX_GUESTS: usize = 64;
const MAX_PER_IP: usize = 3;

pub(crate) struct Service {
    target: std::sync::RwLock<Option<Target>>,
    pub(crate) operator_locked: bool,
    webirc_password: Option<String>,
    enabled: watch::Sender<bool>,
    pub(crate) files: Files,
    pub(crate) chat_unsaved: AtomicBool,
    pub(crate) uploads_unsaved: AtomicBool,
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

    pub(crate) fn from_env(enabled: bool, uploads: bool, preset: Option<&str>) -> Self {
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
        Self {
            files: Files::new(enabled, uploads),
            target: std::sync::RwLock::new(target),
            operator_locked,
            webirc_password,
            enabled: watch::channel(enabled).0,
            chat_unsaved: AtomicBool::new(false),
            uploads_unsaved: AtomicBool::new(false),
        }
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

fn ip_counts() -> &'static DashMap<String, usize> {
    static COUNTS: OnceLock<DashMap<String, usize>> = OnceLock::new();
    COUNTS.get_or_init(DashMap::new)
}

struct GuestGuard {
    _permit: SemaphorePermit<'static>,
    ip: String,
}

impl GuestGuard {
    fn acquire(ip: String) -> Option<Self> {
        static CAP: Semaphore = Semaphore::const_new(MAX_GUESTS);
        let permit = CAP.try_acquire().ok()?;
        {
            let mut count = ip_counts().entry(ip.clone()).or_insert(0);
            if *count >= MAX_PER_IP {
                return None;
            }
            *count += 1;
        }
        Some(Self {
            _permit: permit,
            ip,
        })
    }
}

impl Drop for GuestGuard {
    fn drop(&mut self) {
        if let Some(mut count) = ip_counts().get_mut(&self.ip) {
            *count -= 1;
        }
        ip_counts().remove_if(&self.ip, |_, &n| n == 0);
    }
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
    let ip = crate::client_ip(&headers);
    let Some(guest_guard) = GuestGuard::acquire(ip.clone().unwrap_or_else(|| "noip".into())) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if state
        .auth
        .check_ip_rate_limit("guest_connect", ip.as_deref())
        .is_err()
    {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let file_prefix = if state.guest.files.active() {
        reqwest::Url::parse(&state.base_url).ok().and_then(|url| {
            let prefix = format!(
                "{}{}/guest/files/",
                url.origin().ascii_serialization(),
                state.base_path.trim_end_matches('/')
            );
            (matches!(url.scheme(), "http" | "https")
                && prefix.len() + 36 <= MAX_TEXT_BYTES
                && !prefix.chars().any(|c| c.is_control() || c.is_whitespace()))
            .then_some(prefix)
        })
    } else {
        None
    };
    let frame_cap = if file_prefix.is_some() {
        FRAME_MAX_BYTES
    } else {
        2048
    };
    let guest = state.guest.clone();
    let owner = guest_guard.ip.clone();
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

fn chat_budget(channel: &str, userhost: &str) -> usize {
    // Reserve the largest supported nickname so NICK won't invalidate the budget.
    let overhead = 1 + 30 + 1 + userhost.len() + " PRIVMSG  :\r\n".len() + channel.len();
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
        &guest.files,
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
    files: &Files,
    file_prefix: Option<&str>,
    owner: &str,
) {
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
                    if last_chat.elapsed() >= Duration::from_secs(30 * 60) {
                        error(socket, "Guest session ended after 30 minutes of inactivity.").await; return;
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
                                if text.len() > chat_budget(channel, &userhost) {
                                    if !send(socket, json!({"type":"notice","message":"This message is too long for the IRC network."})).await { return; }
                                    continue;
                                }
                                if write_irc(out, &format!("PRIVMSG {channel} :{text}\r\n")).await.is_err() { return; }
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
                                if link.len() > chat_budget(channel, &userhost) {
                                    if !send(socket, json!({"type":"notice","message":"The attachment link is too long for the IRC network."})).await { return; }
                                    continue;
                                }
                                if write_irc(out, &format!("PRIVMSG {channel} :{link}\r\n")).await.is_err() { return; }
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
                        let assigned = args.split_whitespace().next().unwrap_or("");
                        if !nick_ok(assigned) {
                            error(socket, "The IRC server assigned a nickname this guest client cannot use.").await; return;
                        }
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
                        if !send(socket, json!({"type":"ready","nick":actual_nick,"channel":channel,"uploads":file_prefix.is_some() && echo && files.active()})).await { return; }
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
                    "NICK" if irc_eq(casemapping, from, &actual_nick) && nick_ok(args.trim_start_matches(':')) => {
                        actual_nick = args.trim_start_matches(':').to_owned();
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
    fn non_loopback_requires_tls_name() {
        assert!(Target::new("127.0.0.1:6667", None).is_ok());
        assert!(Target::new("192.0.2.1:6667", None).is_err());
        assert!(Target::new("localhost:6667", None).is_err());
    }

    #[tokio::test]
    async fn brief_disable_invalidates_previous_guest_subscription() {
        let service = Service {
            target: std::sync::RwLock::new(None),
            operator_locked: false,
            webirc_password: None,
            enabled: watch::channel(true).0,
            files: Files::new(false, false),
            chat_unsaved: AtomicBool::new(false),
            uploads_unsaved: AtomicBool::new(false),
        };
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
