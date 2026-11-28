//! Bounded, in-memory attachment capabilities for accountless IRC guests.
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub(crate) const FILE_MAX_BYTES: usize = 1024 * 1024;
pub(crate) const FRAME_MAX_BYTES: usize = FILE_MAX_BYTES + 81;
const FILE_COUNT: usize = 32;
const FILES_PER_IP: usize = 2;
const DOWNLOADS_PER_FILE: u8 = 24;
const TTL: Duration = Duration::from_secs(15 * 60);
const UPLOAD_INTERVAL: Duration = Duration::from_secs(30);
const DOWNLOAD_WINDOW: Duration = Duration::from_secs(60);
const DOWNLOAD_REQUESTS_PER_IP: u8 = 10;
const DOWNLOAD_BUCKETS: usize = 512;

struct File {
    bytes: Bytes,
    name: String,
    until: Instant,
    owner: String,
    session: Uuid,
    downloads: u8,
    published: bool,
}
pub(crate) struct Files(Mutex<Store>);
struct Store {
    chat: bool,
    uploads: bool,
    files: HashMap<Uuid, File>,
    last_upload: HashMap<String, Instant>,
    download_buckets: HashMap<String, (Instant, u8)>,
}
impl Store {
    fn prune(&mut self, now: Instant) {
        self.files.retain(|_, f| f.until > now);
        self.last_upload.retain(|_, until| *until > now);
        self.download_buckets.retain(|_, (until, _)| *until > now);
    }
}

impl Files {
    pub(crate) fn new(chat: bool, uploads: bool) -> Self {
        Self(Mutex::new(Store {
            chat,
            uploads,
            files: HashMap::new(),
            last_upload: HashMap::new(),
            download_buckets: HashMap::new(),
        }))
    }
    pub(crate) fn preferred(&self) -> bool {
        self.0.lock().unwrap().uploads
    }
    pub(crate) fn active(&self) -> bool {
        let s = self.0.lock().unwrap();
        s.chat && s.uploads
    }
    pub(crate) fn set_chat(&self, enabled: bool) {
        let mut s = self.0.lock().unwrap();
        s.chat = enabled;
        if !enabled {
            s.files.clear();
        }
    }
    pub(crate) fn set_uploads(&self, enabled: bool) {
        let mut s = self.0.lock().unwrap();
        s.uploads = enabled;
        if !enabled {
            s.files.clear();
        }
    }
    pub(crate) fn expire(&self) {
        self.0.lock().unwrap().prune(Instant::now());
    }
    pub(crate) fn session<'a>(&'a self, owner: &'a str) -> UploadSession<'a> {
        UploadSession {
            files: self,
            owner,
            id: Uuid::new_v4(),
        }
    }
    fn add(&self, frame: Vec<u8>, owner: &str, session: Uuid) -> Result<Pending<'_>, &'static str> {
        let offset = frame
            .iter()
            .take(81)
            .position(|&b| b == b'\n')
            .ok_or("Invalid file header.")?;
        let name = std::str::from_utf8(&frame[..offset]).map_err(|_| "Invalid file name.")?;
        if name.is_empty()
            || name.starts_with('.')
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b' '))
        {
            return Err("Invalid file name.");
        }
        let len = frame.len() - offset - 1;
        if len == 0 || len > FILE_MAX_BYTES {
            return Err("Choose a file up to 1 MiB.");
        }
        let name = name.to_owned();
        let mut s = self.0.lock().unwrap();
        if !(s.chat && s.uploads) {
            return Err("Guest uploads are off.");
        }
        let now = Instant::now();
        s.prune(now);
        if s.last_upload.contains_key(owner) {
            return Err("Wait 30 seconds between guest uploads from this address.");
        }
        if s.files.values().filter(|f| f.owner == owner).count() >= FILES_PER_IP {
            return Err("This address already has two active guest attachments.");
        }
        if s.last_upload.len() >= 128 || s.files.len() >= FILE_COUNT {
            return Err("Guest attachment storage is busy. Try again later.");
        }
        let id = Uuid::new_v4();
        s.files.insert(
            id,
            File {
                bytes: Bytes::from(frame).slice(offset + 1..),
                name,
                until: now + TTL,
                owner: owner.into(),
                session,
                downloads: DOWNLOADS_PER_FILE,
                published: false,
            },
        );
        s.last_upload.insert(owner.into(), now + UPLOAD_INTERVAL);
        Ok(Pending {
            files: self,
            id,
            committed: false,
        })
    }
    fn download(&self, id: Uuid, get: bool, ip: &str) -> Result<(String, Bytes), StatusCode> {
        let mut s = self.0.lock().unwrap();
        let now = Instant::now();
        if !(s.chat
            && s.uploads
            && s.files
                .get(&id)
                .is_some_and(|f| f.until > now && f.published && f.downloads > 0))
        {
            return Err(StatusCode::NOT_FOUND);
        }
        // Only live capabilities allocate a bucket. A full guest table cannot
        // evict a login bucket or reset any active download limit.
        if s.download_buckets.len() >= DOWNLOAD_BUCKETS && !s.download_buckets.contains_key(ip) {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let bucket = s
            .download_buckets
            .entry(ip.to_owned())
            .or_insert((now + DOWNLOAD_WINDOW, 0));
        if bucket.0 <= now {
            *bucket = (now + DOWNLOAD_WINDOW, 0);
        }
        if bucket.1 >= DOWNLOAD_REQUESTS_PER_IP {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        bucket.1 += 1;
        let f = s.files.get_mut(&id).expect("live file under the same lock");
        if get {
            f.downloads -= 1;
        }
        Ok((f.name.clone(), f.bytes.clone()))
    }
}

/// One WebSocket owns its attachments; guests sharing an IP never share ownership.
pub(crate) struct UploadSession<'a> {
    files: &'a Files,
    owner: &'a str,
    id: Uuid,
}
impl UploadSession<'_> {
    pub(crate) fn add(&self, frame: Vec<u8>) -> Result<Pending<'_>, &'static str> {
        self.files.add(frame, self.owner, self.id)
    }
}
impl Drop for UploadSession<'_> {
    fn drop(&mut self) {
        self.files
            .0
            .lock()
            .unwrap()
            .files
            .retain(|_, f| f.session != self.id);
    }
}

/// Dropping an unconfirmed IRC send (rejection, timeout, disconnect, admin disable)
/// revokes the capability and frees its slot. Pending files aren't downloadable.
pub(crate) struct Pending<'a> {
    files: &'a Files,
    pub(crate) id: Uuid,
    committed: bool,
}
impl Pending<'_> {
    pub(crate) fn publish(mut self) -> bool {
        let mut s = self.files.0.lock().unwrap();
        let Some(file) = s.files.get_mut(&self.id) else {
            return false;
        };
        file.published = true;
        self.committed = true;
        true
    }
}
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.files.0.lock().unwrap().files.remove(&self.id);
        }
    }
}

pub(crate) async fn download(
    State(state): State<crate::AppState>,
    Path(id): Path<Uuid>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    // With an isolated download origin, files are never served from the app origin.
    if !download_host_ok(state.guest.files_host(), &headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let ip = crate::client_ip(&headers);
    let (name, bytes) =
        match state
            .guest
            .files
            .download(id, method == Method::GET, ip.as_deref().unwrap_or("noip"))
        {
            Ok(file) => file,
            Err(status) => return status.into_response(),
        };
    (
        [
            (header::CONTENT_TYPE, "application/octet-stream".into()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
            (header::CACHE_CONTROL, "private, no-store".into()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".into()),
            // Even if a browser rendered the bytes, they get an opaque origin and no
            // subresources: the security middleware adds a second, sandboxing CSP.
            (header::HeaderName::from_static(crate::DOWNLOAD_SANDBOX_MARKER), "1".into()),
            (header::HeaderName::from_static("cross-origin-resource-policy"), "same-origin".into()),
        ],
        bytes,
    )
        .into_response()
}

/// The request's Host must name the isolated download origin when one is configured.
fn download_host_ok(isolated: Option<&str>, headers: &HeaderMap) -> bool {
    let Some(expected) = isolated else { return true };
    headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|host| host.eq_ignore_ascii_case(expected))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn file() -> Vec<u8> {
        b"note.txt\nhi".to_vec()
    }
    #[test]
    fn attachments_require_opt_in_and_confirmation_then_are_revoked_on_disable() {
        let files = Files::new(true, false);
        let guest = files.session("peer");
        assert!(guest.add(file()).is_err());
        files.set_uploads(true);
        assert!(guest.add(b"note\".txt\nhi".to_vec()).is_err());
        let pending = guest.add(file()).unwrap();
        let id = pending.id;
        assert_eq!(files.download(id, true, "peer"), Err(StatusCode::NOT_FOUND));
        assert!(guest.add(file()).is_err());
        assert!(pending.publish());
        assert_eq!(
            files.download(id, true, "peer").unwrap().1,
            Bytes::from_static(b"hi")
        );
        files.set_chat(false);
        assert_eq!(files.download(id, true, "peer"), Err(StatusCode::NOT_FOUND));
    }
    #[test]
    fn limits_count_across_sessions_and_rejected_pending_files_are_removed() {
        let files = Files::new(true, true);
        let guest = files.session("peer");
        let a = guest.add(file()).unwrap();
        let id = a.id;
        drop(a);
        assert!(!files.0.lock().unwrap().files.contains_key(&id));
        assert!(guest.add(file()).is_err());
        for _ in 0..FILES_PER_IP {
            files.0.lock().unwrap().last_upload.clear();
            assert!(guest.add(file()).unwrap().publish());
        }
        files.0.lock().unwrap().last_upload.clear();
        assert!(guest.add(file()).is_err());
        let another = files.session("another");
        let b = another.add(file()).unwrap();
        let id = b.id;
        assert!(b.publish());
        assert!(files.download(id, false, "peer").is_ok());
        for n in 0..DOWNLOADS_PER_FILE {
            assert!(files.download(id, true, &format!("reader-{n}")).is_ok());
        }
        assert_eq!(files.download(id, true, "peer"), Err(StatusCode::NOT_FOUND));
    }
    #[test]
    fn isolated_downloads_require_the_files_host() {
        let mut headers = HeaderMap::new();
        assert!(download_host_ok(None, &headers), "no isolation: unchanged");
        assert!(!download_host_ok(Some("files.example.net"), &headers));
        headers.insert(header::HOST, "chat.example.net".parse().unwrap());
        assert!(!download_host_ok(Some("files.example.net"), &headers));
        headers.insert(header::HOST, "Files.Example.net".parse().unwrap());
        assert!(download_host_ok(Some("files.example.net"), &headers));
    }

    #[test]
    fn closing_a_guest_purges_only_that_sessions_uploads() {
        let files = Files::new(true, true);
        let first = files.session("shared-ip");
        let other = files.session("shared-ip");
        let one = first.add(file()).unwrap();
        let one_id = one.id;
        assert!(one.publish());
        files.0.lock().unwrap().last_upload.clear();
        let two = other.add(file()).unwrap();
        let two_id = two.id;
        assert!(two.publish());
        drop(first);
        assert_eq!(
            files.download(one_id, true, "reader"),
            Err(StatusCode::NOT_FOUND)
        );
        assert!(files.download(two_id, true, "reader").is_ok());
        assert!(files
            .0
            .lock()
            .unwrap()
            .last_upload
            .contains_key("shared-ip"));
    }
}
