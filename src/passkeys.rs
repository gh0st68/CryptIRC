use crate::{
    auth, auth_busy_response, bearer_token, client_ip, run_auth_kdf, AppState, AuthOkBody, Msg,
};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;
use webauthn_rs::prelude::*;

const MAX_PASSKEYS: usize = 10;
/// Pending ceremonies are kept in two pools: unauthenticated login starts and (password
/// verified) registrations, so a flood of one never crowds out the other. A full pool drops
/// its OLDEST pending ceremony to make room (P2-AUTH-1): it used to refuse every new one —
/// a burst of login starts made every passkey login and enrollment fail for 5 minutes.
const MAX_PENDING_LOGINS: usize = 2048;
const MAX_PENDING_REGISTRATIONS: usize = 512;
/// Registrations one account may have pending at once (a newer one replaces its oldest).
const MAX_PENDING_REGISTRATIONS_PER_USER: usize = 4;
const CHALLENGE_TTL: Duration = Duration::from_secs(300);
/// DS-2-2: an unknown passkey user handle rescans the account files at most this often.
const HANDLE_RESCAN_INTERVAL: Duration = Duration::from_secs(30);
const LOGIN_FAILED: &str = "Unable to sign in with a passkey.";
const SESSION_EXPIRED: &str = "Sign in again to manage passkeys.";
const INVALID_CHALLENGE: &str = "This passkey request expired. Start again.";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Passkeys {
    handle: Uuid,
    entries: Vec<Entry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    id: Uuid,
    name: String,
    credential: Passkey,
    counter: u32,
    added_at: i64,
}

struct PendingRegistration {
    username: String,
    token: String,
    epoch: u64,
    handle: Uuid,
    name: String,
    password_verified: (String, i64),
    registration: PasskeyRegistration,
}

struct PendingLogin {
    authentication: DiscoverableAuthentication,
}

enum Ceremony {
    Register(Box<PendingRegistration>),
    Login(Box<PendingLogin>),
}

pub(crate) struct Service {
    webauthn: Option<Webauthn>,
    pending: Mutex<HashMap<Uuid, (Instant, Ceremony)>>,
    /// DS-2-2: passkey user handle -> account, so a passkey login that names no username
    /// (or an email) finds its account without reading every user file. Registration adds
    /// entries; an unknown handle triggers a full rescan at most once per
    /// HANDLE_RESCAN_INTERVAL (so a restored backup still converges). login_finish re-checks
    /// the account's own handle, so a stale entry never signs anyone in.
    handles: Mutex<HashMap<Uuid, String>>,
    /// When the last rescan started; held while one runs, so logins waiting on it re-check.
    handle_scan: tokio::sync::Mutex<Option<Instant>>,
}

impl Service {
    pub(crate) fn new(base_url: &str) -> Self {
        let webauthn = secure_url(base_url).and_then(|origin| {
            let rp_id = origin.host_str()?;
            WebauthnBuilder::new(rp_id, &origin)
                .ok()?
                .rp_name("CryptIRC")
                .build()
                .ok()
        });
        Self {
            webauthn,
            pending: Mutex::new(HashMap::new()),
            handles: Mutex::new(HashMap::new()),
            handle_scan: tokio::sync::Mutex::new(None),
        }
    }

    fn remember_handle(&self, handle: Uuid, username: &str) {
        if let Ok(mut handles) = self.handles.lock() {
            handles.insert(handle, username.to_owned());
        }
    }

    fn handle_owner(&self, handle: Uuid) -> Option<String> {
        self.handles.lock().ok()?.get(&handle).cloned()
    }

    fn start(&self, ceremony: Ceremony) -> Option<Uuid> {
        let mut pending = self.pending.lock().ok()?;
        let now = Instant::now();
        pending.retain(|_, (expires, _)| now < *expires);
        match &ceremony {
            Ceremony::Login(_) => {
                evict_oldest(&mut pending, MAX_PENDING_LOGINS, |c| {
                    matches!(c, Ceremony::Login(_))
                });
            }
            Ceremony::Register(new) => {
                evict_oldest(&mut pending, MAX_PENDING_REGISTRATIONS_PER_USER, |c| {
                    matches!(c, Ceremony::Register(r) if r.username == new.username)
                });
                evict_oldest(&mut pending, MAX_PENDING_REGISTRATIONS, |c| {
                    matches!(c, Ceremony::Register(_))
                });
            }
        }
        let id = Uuid::new_v4();
        pending.insert(id, (now + CHALLENGE_TTL, ceremony));
        Some(id)
    }

    fn take(&self, id: Uuid) -> Option<Ceremony> {
        let (expires, pending) = self.pending.lock().ok()?.remove(&id)?;
        (Instant::now() < expires).then_some(pending)
    }
}

/// Drop the oldest pending ceremonies of one kind until fewer than `cap` of them remain, so
/// the one about to be added fits. Every ceremony lives CHALLENGE_TTL, so the earliest
/// expiry is the oldest start.
fn evict_oldest(
    pending: &mut HashMap<Uuid, (Instant, Ceremony)>,
    cap: usize,
    kind: impl Fn(&Ceremony) -> bool,
) {
    let mut count = pending.values().filter(|(_, c)| kind(c)).count();
    while count >= cap.max(1) {
        let Some(oldest) = pending
            .iter()
            .filter(|(_, (_, c))| kind(c))
            .min_by_key(|(_, (expires, _))| *expires)
            .map(|(id, _)| *id)
        else {
            return;
        };
        pending.remove(&oldest);
        count -= 1;
    }
}

// Match the externally configured origin, including its port, independent of
// reverse-proxy headers. Loopback development uses the DNS name localhost.
pub(crate) fn secure_url(base_url: &str) -> Option<Url> {
    let url = Url::parse(base_url).ok()?;
    let host = url.host_str()?;
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    (url.scheme() == "https" || (url.scheme() == "http" && host == "localhost")).then_some(url)
}

pub(crate) fn origin_allowed(base_url: &str, headers: &HeaderMap, required: bool) -> bool {
    let Some(origin) = secure_url(base_url) else {
        return false;
    };
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let Some(provided) = origins.next() else {
        return !required;
    };
    origins.next().is_none()
        && provided
            .to_str()
            .is_ok_and(|s| s == origin.origin().ascii_serialization())
}

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/passkeys", get(list).delete(remove))
        .route("/auth/passkeys/register/start", post(register_start))
        .route("/auth/passkeys/register/finish", post(register_finish))
        .route("/auth/passkeys/login/start", post(login_start))
        .route("/auth/passkeys/login/finish", post(login_finish))
        .layer(DefaultBodyLimit::max(16_384))
        .layer(middleware::from_fn(no_store))
}

async fn no_store(req: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

fn error(status: StatusCode, message: &str) -> Response {
    (
        status,
        Json(Msg {
            message: message.into(),
        }),
    )
        .into_response()
}

fn get_webauthn<'a>(state: &'a AppState, headers: &HeaderMap) -> Result<&'a Webauthn, Response> {
    let Some(webauthn) = state.passkeys.webauthn.as_ref() else {
        return Err(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Passkeys require a configured HTTPS origin.",
        ));
    };
    if !origin_allowed(&state.base_url, headers, true) {
        return Err(error(
            StatusCode::FORBIDDEN,
            "Passkey request origin does not match this server.",
        ));
    }
    Ok(webauthn)
}

fn account(state: &AppState, headers: &HeaderMap) -> Result<(String, String), Response> {
    let token =
        bearer_token(headers).ok_or_else(|| error(StatusCode::UNAUTHORIZED, SESSION_EXPIRED))?;
    let username = state
        .auth
        .validate_session(&token)
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, SESSION_EXPIRED))?;
    Ok((username, token))
}

async fn list(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, Response> {
    let (username, _) = account(&state, &headers)?;
    let user = state
        .auth
        .get_user(&username)
        .await
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, SESSION_EXPIRED))?;
    let passkeys: Vec<_> = user
        .passkeys
        .iter()
        .flat_map(|keys| &keys.entries)
        .map(|entry| json!({"id": entry.id, "name": entry.name, "added_at": entry.added_at}))
        .collect();
    Ok(Json(
        json!({"available": state.passkeys.webauthn.is_some(), "passkeys": passkeys}),
    ))
}

#[derive(Deserialize)]
struct RegisterStart {
    name: String,
    password: String,
}

async fn register_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RegisterStart>,
) -> Result<Json<Value>, Response> {
    let webauthn = get_webauthn(&state, &headers)?;
    let (username, token) = account(&state, &headers)?;
    let epoch = state.auth.account_epoch(&username);
    let name = body.name.trim();
    if name.is_empty()
        || name.chars().count() > 64
        || name.chars().any(char::is_control)
        || body.password.is_empty()
        || body.password.len() > 1024
    {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "Enter a passkey name and your current password.",
        ));
    }
    let ip = client_ip(&headers);
    let auth = state.auth.clone();
    let login = username.clone();
    let password = body.password;
    let verified = run_auth_kdf(move || async move {
        auth.verify_current_password(&login, &password, ip.as_deref())
            .await
    })
    .await
    .ok_or_else(auth_busy_response)?
    .map_err(|_| {
        error(
            StatusCode::UNAUTHORIZED,
            "Unable to verify the current password.",
        )
    })?;
    let user = state
        .auth
        .get_user(&username)
        .await
        .filter(|u| u.verified && !u.disabled)
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, SESSION_EXPIRED))?;
    let (handle, exclude) = match user.passkeys {
        Some(keys) if keys.entries.len() >= MAX_PASSKEYS => {
            return Err(error(
                StatusCode::CONFLICT,
                "Remove a passkey before adding another.",
            ));
        }
        Some(keys) => (
            keys.handle,
            Some(
                keys.entries
                    .iter()
                    .map(|e| e.credential.cred_id().clone())
                    .collect(),
            ),
        ),
        None => (Uuid::new_v4(), None),
    };
    let (options, registration) = webauthn
        .start_passkey_registration(handle, &username, &username, exclude)
        .map_err(|_| auth_busy_response())?;
    let mut options = serde_json::to_value(options).map_err(|_| auth_busy_response())?;
    // A discoverable passkey allows opening the authenticator picker before the
    // user identifies an account, so the login start endpoint discloses nothing.
    options["publicKey"]["authenticatorSelection"]["residentKey"] = json!("required");
    options["publicKey"]["authenticatorSelection"]["requireResidentKey"] = json!(true);
    let pending = PendingRegistration {
        username,
        token,
        epoch,
        handle,
        name: name.into(),
        password_verified: verified,
        registration,
    };
    let id = state
        .passkeys
        .start(Ceremony::Register(Box::new(pending)))
        .ok_or_else(auth_busy_response)?;
    Ok(Json(json!({"id": id, "options": options})))
}

#[derive(Deserialize)]
struct RegisterFinish {
    id: Uuid,
    credential: RegisterPublicKeyCredential,
}

async fn register_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RegisterFinish>,
) -> Result<StatusCode, Response> {
    let webauthn = get_webauthn(&state, &headers)?;
    let (username, token) = account(&state, &headers)?;
    let Some(Ceremony::Register(pending)) = state.passkeys.take(body.id) else {
        return Err(error(StatusCode::BAD_REQUEST, INVALID_CHALLENGE));
    };
    if pending.username != username || pending.token != token {
        return Err(error(StatusCode::UNAUTHORIZED, SESSION_EXPIRED));
    }
    let credential = webauthn
        .finish_passkey_registration(&body.credential, &pending.registration)
        .map_err(|_| {
            error(
                StatusCode::BAD_REQUEST,
                "The new passkey could not be verified.",
            )
        })?;
    let lock = state.auth.user_lock(&username);
    let (_guards, held) = state.auth.lock_with_admin(&[&lock]).await;
    let held = held.map_err(|_| auth_busy_response())?;
    let mut user = state
        .auth
        .get_user(&username)
        .await
        .filter(|u| {
            u.verified
                && !u.disabled
                && (u.password_hash.as_str(), u.created_at)
                    == (
                        pending.password_verified.0.as_str(),
                        pending.password_verified.1,
                    )
        })
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, SESSION_EXPIRED))?;
    if !state.auth.account_ticket_live(&username, pending.epoch)
        || !state.auth.session_valid_now(&token, &username)
    {
        return Err(error(StatusCode::UNAUTHORIZED, SESSION_EXPIRED));
    }
    let keys = user.passkeys.get_or_insert_with(|| Passkeys {
        handle: pending.handle,
        entries: vec![],
    });
    if keys.handle != pending.handle
        || keys.entries.len() >= MAX_PASSKEYS
        || keys
            .entries
            .iter()
            .any(|e| e.credential.cred_id() == credential.cred_id())
    {
        return Err(error(
            StatusCode::CONFLICT,
            "The passkey list changed. Start again.",
        ));
    }
    keys.entries.push(Entry {
        id: Uuid::new_v4(),
        name: pending.name,
        credential,
        counter: 0,
        added_at: chrono::Utc::now().timestamp(),
    });
    let handle = keys.handle;
    state
        .auth
        .write_user_atomic(&held, &username, &user)
        .await
        .map_err(|_| auth_busy_response())?;
    state.passkeys.remember_handle(handle, &username);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Remove {
    id: Uuid,
}

async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Remove>,
) -> Result<StatusCode, Response> {
    get_webauthn(&state, &headers)?;
    let (username, token) = account(&state, &headers)?;
    let lock = state.auth.user_lock(&username);
    let (_guards, held) = state.auth.lock_with_admin(&[&lock]).await;
    let held = held.map_err(|_| auth_busy_response())?;
    let mut user = state
        .auth
        .get_user(&username)
        .await
        .filter(|u| u.verified && !u.disabled)
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, SESSION_EXPIRED))?;
    if !state.auth.session_valid_now(&token, &username) {
        return Err(error(StatusCode::UNAUTHORIZED, SESSION_EXPIRED));
    }
    if let Some(keys) = user.passkeys.as_mut() {
        keys.entries.retain(|e| e.id != body.id);
        if keys.entries.is_empty() {
            user.passkeys = None;
        }
        state
            .auth
            .write_user_atomic(&held, &username, &user)
            .await
            .map_err(|_| auth_busy_response())?;
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn login_start(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    let webauthn = get_webauthn(&state, &headers)?;
    check_login_rate(&state, &headers, "passkey_start")?;
    let (options, authentication) = webauthn
        .start_discoverable_authentication()
        .map_err(|_| auth_busy_response())?;
    let pending = PendingLogin { authentication };
    let id = state
        .passkeys
        .start(Ceremony::Login(Box::new(pending)))
        .ok_or_else(auth_busy_response)?;
    Ok(Json(json!({"id": id, "options": options})))
}

fn check_login_rate(state: &AppState, headers: &HeaderMap, action: &str) -> Result<(), Response> {
    if state
        .auth
        .check_ip_rate_limit(action, client_ip(headers).as_deref())
        .is_err()
    {
        return Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts. Try again shortly.",
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
struct LoginFinish {
    id: Uuid,
    username: String,
    credential: PublicKeyCredential,
}

async fn login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LoginFinish>,
) -> Result<Json<AuthOkBody>, Response> {
    let webauthn = get_webauthn(&state, &headers)?;
    check_login_rate(&state, &headers, "passkey_finish")?;
    let refuse = || error(StatusCode::UNAUTHORIZED, LOGIN_FAILED);
    let Some(Ceremony::Login(pending)) = state.passkeys.take(body.id) else {
        return Err(refuse());
    };
    let (handle, credential_id) = webauthn
        .identify_discoverable_authentication(&body.credential)
        .map_err(|_| refuse())?;
    if body.username.len() > 320 {
        return Err(refuse());
    }
    // DS-2-2: no username, or an email: the account comes from the passkey's user handle
    // (an index, not a scan of every account); an email must then be that account's email.
    let email = body
        .username
        .contains('@')
        .then(|| body.username.trim().to_lowercase());
    let username = if body.username.trim().is_empty() || email.is_some() {
        find_account_by_handle(&state.passkeys, &state.auth, &state.data_dir, handle)
            .await
            .ok_or_else(refuse)?
    } else {
        body.username.trim().to_ascii_lowercase()
    };
    if !auth::is_safe_username(&username) {
        return Err(refuse());
    }
    let lock = state.auth.user_lock(&username);
    let (_guards, held) = state.auth.lock_with_admin(&[&lock]).await;
    let held = held.map_err(|_| auth_busy_response())?;
    let epoch = state.auth.account_epoch(&username);
    let mut user = state
        .auth
        .get_user(&username)
        .await
        .filter(|u| u.verified && !u.disabled)
        .filter(|u| email.as_ref().map_or(true, |e| u.email == *e))
        .ok_or_else(refuse)?;
    let keys = user
        .passkeys
        .as_mut()
        .filter(|k| k.handle == handle)
        .ok_or_else(refuse)?;
    let entry = keys
        .entries
        .iter_mut()
        .find(|e| e.credential.cred_id().as_slice() == credential_id)
        .ok_or_else(refuse)?;
    let result = webauthn
        .finish_discoverable_authentication(
            &body.credential,
            pending.authentication,
            &[DiscoverableKey::from(&entry.credential)],
        )
        .map_err(|_| refuse())?;
    if !result.user_verified()
        || ((entry.counter != 0 || result.counter() != 0) && result.counter() <= entry.counter)
    {
        return Err(refuse());
    }
    entry.credential.update_credential(&result);
    entry.counter = result.counter();
    user.last_login = chrono::Utc::now().timestamp();
    state
        .auth
        .write_user_atomic(&held, &username, &user)
        .await
        .map_err(|_| auth_busy_response())?;
    let token = state
        .auth
        .issue_session_if_live(&username, epoch)
        .ok_or_else(refuse)?;
    Ok(Json(AuthOkBody { token, username }))
}

/// DS-2-2: the account a passkey user handle belongs to. A known handle is answered from
/// memory. An unknown one rescans the account files, at most once per
/// HANDLE_RESCAN_INTERVAL: forged handles cost one scan per interval in total instead of
/// one each, and a login that waited on a running scan sees its result.
async fn find_account_by_handle(
    passkeys: &Service,
    accounts: &auth::AuthManager,
    data_dir: &str,
    handle: Uuid,
) -> Option<String> {
    if let Some(username) = passkeys.handle_owner(handle) {
        return Some(username);
    }
    let mut last_scan = passkeys.handle_scan.lock().await;
    if let Some(username) = passkeys.handle_owner(handle) {
        return Some(username);
    }
    if last_scan.is_some_and(|at| at.elapsed() < HANDLE_RESCAN_INTERVAL) {
        return None;
    }
    *last_scan = Some(Instant::now());
    let path = std::path::Path::new(data_dir).join("users");
    if let Ok(mut entries) = tokio::fs::read_dir(path).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            let path = entry.path();
            let Some(username) = path.file_stem().and_then(|name| name.to_str()) else {
                continue;
            };
            if !path.extension().is_some_and(|ext| ext == "json") || !auth::is_safe_username(username) {
                continue;
            }
            if let Some(keys) = accounts.get_user(username).await.and_then(|user| user.passkeys) {
                passkeys.remember_handle(keys.handle, username);
            }
        }
    }
    passkeys.handle_owner(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service() -> Service {
        Service::new("https://chat.example.com")
    }

    fn login(s: &Service) -> Ceremony {
        let (_, authentication) = s
            .webauthn
            .as_ref()
            .expect("webauthn")
            .start_discoverable_authentication()
            .expect("login challenge");
        Ceremony::Login(Box::new(PendingLogin { authentication }))
    }

    fn register(s: &Service, user: &str) -> Ceremony {
        let (_, registration) = s
            .webauthn
            .as_ref()
            .expect("webauthn")
            .start_passkey_registration(Uuid::new_v4(), user, user, None)
            .expect("registration challenge");
        Ceremony::Register(Box::new(PendingRegistration {
            username: user.into(),
            token: "token".into(),
            epoch: 0,
            handle: Uuid::new_v4(),
            name: "key".into(),
            password_verified: (String::new(), 0),
            registration,
        }))
    }

    fn pause() {
        std::thread::sleep(Duration::from_millis(2));
    }

    /// DS-2-2: a passkey login without a username finds its account from the handle index.
    /// An unknown (forged) handle rescans the account files at most once per interval, so a
    /// flood of them can no longer keep the server reading every account; registration
    /// makes a new handle known at once, and a later rescan still picks up files added
    /// behind the server's back.
    #[tokio::test]
    async fn handle_lookup_scans_at_most_once_per_interval() {
        let dir = std::env::temp_dir().join(format!("cryptirc-handles-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("users")).unwrap();
        let data_dir = dir.to_str().unwrap();
        let accounts = auth::AuthManager::new(data_dir).unwrap();
        let write_user = |name: &str, handle: Uuid| {
            let user = json!({
                "username": name, "email": format!("{name}@example.com"), "password_hash": "x",
                "verified": true, "created_at": 1, "admin": false, "can_upload": false, "last_login": 0,
                "lastfm_user": "", "lastfm_key": "", "disabled": false, "sessions_valid_after": 0,
                "passkeys": {"handle": handle, "entries": []}, "mcp_token_hash": null
            });
            std::fs::write(dir.join("users").join(format!("{name}.json")), user.to_string()).unwrap();
        };
        let (alice, bob, carol) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        write_user("alice", alice);
        let s = service();
        assert_eq!(find_account_by_handle(&s, &accounts, data_dir, alice).await.as_deref(), Some("alice"),
                   "the first lookup scans and finds the account");
        assert_eq!(find_account_by_handle(&s, &accounts, data_dir, Uuid::new_v4()).await, None);
        // bob's file appears after that scan: forged handles inside the interval did not
        // rescan, so bob is not found yet (nothing re-read the account files).
        write_user("bob", bob);
        for _ in 0..50 {
            assert_eq!(find_account_by_handle(&s, &accounts, data_dir, Uuid::new_v4()).await, None);
        }
        assert_eq!(find_account_by_handle(&s, &accounts, data_dir, bob).await, None,
                   "no rescan inside the interval");
        // Registration makes a handle known at once.
        write_user("carol", carol);
        s.remember_handle(carol, "carol");
        assert_eq!(find_account_by_handle(&s, &accounts, data_dir, carol).await.as_deref(), Some("carol"));
        // Once the interval has passed, an unknown handle rescans and finds bob.
        *s.handle_scan.lock().await = Some(Instant::now() - HANDLE_RESCAN_INTERVAL);
        assert_eq!(find_account_by_handle(&s, &accounts, data_dir, bob).await.as_deref(), Some("bob"));
        assert_eq!(find_account_by_handle(&s, &accounts, data_dir, alice).await.as_deref(), Some("alice"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// P2-AUTH-1: a full login pool drops its oldest pending login instead of refusing new
    /// starts, and a flood of login starts never touches pending registrations.
    #[test]
    fn login_flood_evicts_the_oldest_and_never_blocks_registration() {
        let s = service();
        let registration = s.start(register(&s, "alice")).expect("registration");
        let first = s.start(login(&s)).expect("first login");
        pause();
        let second = s.start(login(&s)).expect("second login");
        for _ in 2..MAX_PENDING_LOGINS {
            s.start(login(&s)).expect("fill");
        }
        let newest = s.start(login(&s)).expect("a start is still accepted when the pool is full");
        assert!(s.take(first).is_none(), "the oldest pending login made room");
        assert!(matches!(s.take(second), Some(Ceremony::Login(_))), "the others are kept");
        assert!(matches!(s.take(newest), Some(Ceremony::Login(_))));
        assert!(
            matches!(s.take(registration), Some(Ceremony::Register(_))),
            "registrations have their own pool"
        );
        assert!(s.start(register(&s, "bob")).is_some());
    }

    /// P2-AUTH-1: registrations are bounded per account (a newer one replaces that account's
    /// oldest) and in total, without refusing anyone.
    #[test]
    fn registrations_are_bounded_per_account_and_in_total() {
        let s = service();
        let mut alice = Vec::new();
        for _ in 0..MAX_PENDING_REGISTRATIONS_PER_USER {
            alice.push(s.start(register(&s, "alice")).expect("alice"));
            pause();
        }
        let bob = s.start(register(&s, "bob")).expect("bob");
        let newer = s.start(register(&s, "alice")).expect("alice again");
        assert!(s.take(alice[0]).is_none(), "alice's oldest registration was replaced");
        for id in &alice[1..] {
            assert!(s.take(*id).is_some());
        }
        assert!(s.take(newer).is_some());
        assert!(s.take(bob).is_some(), "another account's registration is kept");

        let s = service();
        let oldest = s.start(register(&s, "user0")).expect("first");
        pause();
        for i in 1..MAX_PENDING_REGISTRATIONS {
            s.start(register(&s, &format!("user{i}"))).expect("fill");
        }
        let last = s.start(register(&s, "late")).expect("accepted when the pool is full");
        assert!(s.take(oldest).is_none(), "the oldest registration made room");
        assert!(s.take(last).is_some());
        assert!(s.start(login(&s)).is_some(), "logins are unaffected");
    }
}
